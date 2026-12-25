//! Four-level page tables.
//!
//! The upper half belongs to the kernel and is the same in every table: its 256 top-level entries
//! are filled in once at boot and only copied afterwards. The lower half belongs to one program.
//!
//! Whoever changes a table keeps other changes out with a lock of its own. The processors read
//! along at any time and ask nobody, so entries are only ever stored whole.

use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering::{Relaxed, Release};

use super::frame::Frame;
use super::memcg::{Charge, Kind};
use super::{reserve, tlb};
use super::{DIRECT_MAP, KERNEL_PA, MMIO, PAGE, STACKS, phys_to_virt};
use crate::arch::boot::BootInfo;
use crate::arch::cpu;
use crate::sync::KCell;

const P: u64 = 1;
const W: u64 = 1 << 1;
const U: u64 = 1 << 2;
const PWT: u64 = 1 << 3;
const PCD: u64 = 1 << 4;
const A: u64 = 1 << 5;
const D: u64 = 1 << 6;
const HUGE: u64 = 1 << 7;
const G: u64 = 1 << 8;
const COW: u64 = 1 << 9;
const SHARED: u64 = 1 << 10;
const EXTRA: u64 = 1 << 11;
/// Only together with P = 0, where the hardware ignores it: the page is on the swap disk. Present
/// entries of programs never have the bit, because it would mean "global" there.
const SWAPPED: u64 = 1 << 8;
const NX: u64 = 1 << 63;
const ADDR: u64 = 0x000f_ffff_ffff_f000;

pub const USER_END: u64 = 0x0000_7fff_ffff_f000;

/// Physical address of the kernel's own top-level table, whose lower half stays empty.
static KERNEL_PML4: AtomicU64 = AtomicU64::new(0);

fn kernel_root() -> u64 {
    KERNEL_PML4.load(Relaxed)
}

static NEXT_MMIO: KCell<u64> = KCell::new(MMIO);

/// A last-level page table entry. A and D are set from the start. A is cleared to find out whether
/// a page is still in use (`PageTable::age`); D means nothing here.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Pte(pub u64);

#[allow(dead_code)]
impl Pte {
    pub const EMPTY: Pte = Pte(0);

    /// A page of user memory. `user = false` keeps the page but makes any access fault (PROT_NONE).
    pub fn user(pa: u64, user: bool, write: bool, exec: bool) -> Pte {
        let mut v = pa | P | A | D;
        v |= if user { U } else { 0 };
        v |= if write { W } else { 0 };
        v |= if exec { 0 } else { NX };
        Pte(v)
    }

    pub fn kernel_data(pa: u64) -> Pte {
        Pte(pa | P | W | A | D | G | NX)
    }

    /// Read-only, like the code of the kernel.
    pub fn kernel_text(pa: u64) -> Pte {
        Pte(pa | P | A | D | G)
    }

    /// The page is in this slot of the swap disk. The number is stored inverted: a processor that
    /// speculates past the missing P (L1TF) then finds an address with no memory behind it.
    pub fn swapped(slot: u32) -> Pte {
        Pte(!((slot as u64) << 12) & ADDR | SWAPPED)
    }
    pub fn slot(self) -> Option<u32> {
        (self.0 & (P | SWAPPED) == SWAPPED).then_some(((!self.0 & ADDR) >> 12) as u32)
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
    pub fn present(self) -> bool {
        self.0 & P != 0
    }
    pub fn pa(self) -> u64 {
        self.0 & ADDR
    }
    pub fn is_user(self) -> bool {
        self.0 & U != 0
    }
    pub fn writable(self) -> bool {
        self.0 & W != 0
    }
    pub fn executable(self) -> bool {
        self.0 & NX == 0
    }
    /// Shared with others and to be copied before the first write.
    pub fn cow(self) -> bool {
        self.0 & COW != 0
    }
    /// Belongs to a shared mapping: writes are meant for everybody.
    pub fn shared(self) -> bool {
        self.0 & SHARED != 0
    }
    pub fn extra(self) -> bool {
        self.0 & EXTRA != 0
    }

    fn with(self, bit: u64, on: bool) -> Pte {
        Pte(if on { self.0 | bit } else { self.0 & !bit })
    }
    pub fn set_user(self, on: bool) -> Pte {
        self.with(U, on)
    }
    pub fn set_writable(self, on: bool) -> Pte {
        self.with(W, on)
    }
    pub fn set_executable(self, on: bool) -> Pte {
        self.with(NX, !on)
    }
    pub fn set_cow(self, on: bool) -> Pte {
        self.with(COW, on)
    }
    pub fn set_shared(self, on: bool) -> Pte {
        self.with(SHARED, on)
    }
    pub fn set_extra(self, on: bool) -> Pte {
        self.with(EXTRA, on)
    }
}

impl core::fmt::Debug for Pte {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Pte({:#x})", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoMem;

type Table = [AtomicU64; 512];

/// # Safety
/// `pa` must be a page table, and stay one while the result is in use.
unsafe fn table<'a>(pa: u64) -> &'a Table {
    // SAFETY: promised by the caller.
    unsafe { &*(phys_to_virt(pa) as *const Table) }
}

fn index(va: u64, level: u32) -> usize {
    (va >> (12 + 9 * level)) as usize & 511
}

/// The entry for `va`, making tables on the way if `make`.
///
/// # Safety
/// `root` must be a top-level table that nobody else is changing.
unsafe fn walk<'a>(root: u64, va: u64, make: bool) -> Result<Option<&'a AtomicU64>, NoMem> {
    let mut pa = root;
    for level in (1..=3).rev() {
        // SAFETY: entries of live tables point to live tables.
        let slot = unsafe { &table(pa)[index(va, level)] };
        let mut e = slot.load(Relaxed);
        if e & P == 0 {
            if !make {
                return Ok(None);
            }
            // Programs can do without a page, but not the kernel's own mappings.
            let t = if va < DIRECT_MAP { reserve::table_frame() } else { Frame::zeroed() }.ok_or(NoMem)?;
            // The real permissions are in the last level.
            e = t.into_pa() | P | W | A | if va < DIRECT_MAP { U } else { 0 };
            // Whoever sees the entry sees the zeros in the table.
            slot.store(e, Release);
        }
        assert!(e & HUGE == 0, "{va:#x} lies in a huge page");
        pa = e & ADDR;
    }
    // SAFETY: as above.
    Ok(Some(unsafe { &table(pa)[index(va, 0)] }))
}

/// Stores a last-level entry. What its page holds is seen by everyone who sees the entry.
fn put(slot: &AtomicU64, pte: Pte) -> Pte {
    let old = slot.load(Relaxed);
    slot.store(pte.0, Release);
    Pte(old)
}

/// The page table of one program. Holds references to its table frames, not to the pages it maps:
/// those belong to whoever put the entries in.
pub struct PageTable {
    root: u64,
}

impl PageTable {
    pub fn new() -> Option<Self> {
        let root = reserve::table_frame()?.into_pa();
        // SAFETY: a fresh table, and the kernel's, whose top level nobody changes.
        let (new, kernel) = unsafe { (table(root), table(kernel_root())) };
        for i in 256..512 {
            new[i].store(kernel[i].load(Relaxed), Relaxed);
        }
        Some(PageTable { root })
    }

    /// The physical address for CR3.
    pub fn root(&self) -> u64 {
        self.root
    }

    pub fn get(&self, va: u64) -> Pte {
        debug_assert!(va < USER_END);
        // SAFETY: changes need `&mut self`.
        match unsafe { walk(self.root, va, false) } {
            Ok(Some(e)) => Pte(e.load(Relaxed)),
            _ => Pte::EMPTY,
        }
    }

    /// Returns the entry that was there.
    pub fn set(&mut self, va: u64, pte: Pte) -> Result<Pte, NoMem> {
        assert!(va < USER_END && va % PAGE as u64 == 0);
        // SAFETY: `&mut self`.
        let e = unsafe { walk(self.root, va, true) }?.unwrap();
        Ok(put(e, pte))
    }

    pub fn clear(&mut self, va: u64) -> Pte {
        assert!(va < USER_END);
        // SAFETY: `&mut self`.
        match unsafe { walk(self.root, va, false) } {
            Ok(Some(e)) => put(e, Pte::EMPTY),
            _ => Pte::EMPTY,
        }
    }

    /// Has the page been used since the last call? Whoever has the translation cached may go on
    /// using it unnoticed for a while, which only makes the answer a guess.
    pub fn age(&mut self, va: u64) -> bool {
        assert!(va < USER_END);
        // SAFETY: `&mut self`. The processors set A in one piece, as we clear it.
        match unsafe { walk(self.root, va, false) } {
            Ok(Some(e)) => e.fetch_and(!A, Relaxed) & A != 0,
            _ => false,
        }
    }

    /// Visits every entry in `[start, end)` that is not empty, in order. `f` may change it.
    pub fn for_each(&mut self, start: u64, end: u64, mut f: impl FnMut(u64, &mut Pte)) {
        assert!(end <= USER_END);
        let mut va = start & !(PAGE as u64 - 1);
        while va < end {
            let mut pa = self.root;
            let mut level = 3;
            let skip = loop {
                // SAFETY: `&mut self`; `f` gets a copy of the entry, not the table.
                let slot = unsafe { &table(pa)[index(va, level)] };
                let e = slot.load(Relaxed);
                if level == 0 {
                    if e != 0 {
                        let mut pte = Pte(e);
                        f(va, &mut pte);
                        if pte.0 != e {
                            slot.store(pte.0, Release);
                        }
                    }
                    break 0;
                }
                if e & P == 0 {
                    break level;
                }
                pa = e & ADDR;
                level -= 1;
            };
            let step = 1u64 << (12 + 9 * skip);
            va = (va & !(step - 1)) + step;
        }
    }

    /// The first page in `[start, end)` whose entry is not empty.
    pub fn next_used(&self, start: u64, end: u64) -> Option<u64> {
        assert!(end <= USER_END);
        let mut va = start & !(PAGE as u64 - 1);
        while va < end {
            let mut pa = self.root;
            let mut level = 3;
            while level > 0 {
                // SAFETY: changes need `&mut self`.
                let e = unsafe { &table(pa)[index(va, level)] }.load(Relaxed);
                if e & P == 0 {
                    break;
                }
                pa = e & ADDR;
                level -= 1;
            }
            if level == 0 {
                // SAFETY: as above.
                let rest = unsafe { &table(pa)[index(va, 0)..] };
                if let Some(i) = rest.iter().position(|e| e.load(Relaxed) != 0) {
                    return Some(va + (i * PAGE) as u64).filter(|va| *va < end);
                }
                level = 1;
            }
            let step = 1u64 << (12 + 9 * level);
            va = (va & !(step - 1)) + step;
        }
        None
    }

    /// Calls `f` with every entry in `[start, end)` that points to a last-level table, or that did
    /// before its P bit was cleared.
    fn each_last(&mut self, start: u64, end: u64, mut f: impl FnMut(&AtomicU64)) {
        let mut va = start & !((1 << 21) - 1);
        while va < end {
            let mut pa = self.root;
            let mut level = 3;
            let skip = loop {
                // SAFETY: `&mut self`.
                let slot = unsafe { &table(pa)[index(va, level)] };
                let e = slot.load(Relaxed);
                if level == 1 {
                    if e != 0 {
                        f(slot);
                    }
                    break 1;
                }
                if e & P == 0 {
                    break level;
                }
                pa = e & ADDR;
                level -= 1;
            };
            let step = 1u64 << (12 + 9 * skip);
            va = (va & !(step - 1)) + step;
        }
    }

    /// Gives back last-level tables without entries in `[start, end)`. `shoot` has to make every
    /// processor forget the way to them.
    pub fn free_empty(&mut self, start: u64, end: u64, shoot: impl FnOnce()) {
        let mut any = false;
        self.each_last(start, end, |slot| {
            let e = slot.load(Relaxed);
            // SAFETY: the entry points to a live table.
            if unsafe { table(e & ADDR) }.iter().all(|e| e.load(Relaxed) == 0) {
                // Out of reach, but not forgotten.
                slot.store(e & !P, Release);
                any = true;
            }
        });
        if !any {
            return;
        }
        shoot();
        self.each_last(start, end, |slot| {
            let e = slot.load(Relaxed);
            if e & P == 0 {
                slot.store(0, Release);
                // SAFETY: the table's only reference was in this entry, and nobody walks it now.
                drop(unsafe { Frame::from_pa(e & ADDR) });
            }
        });
    }

    /// Gives back all tables below the top level. No processor may have this table loaded, and
    /// none may load it before this returns.
    pub fn free_tables(&mut self) {
        /// # Safety
        /// The table must not be in use any more.
        unsafe fn free(slot: &AtomicU64, level: u32) {
            let e = slot.load(Relaxed);
            if e & P == 0 {
                return;
            }
            slot.store(0, Relaxed);
            // SAFETY: exclusive by promise; each entry holds the only reference to its table.
            unsafe {
                if level > 1 {
                    table(e & ADDR).iter().for_each(|s| free(s, level - 1));
                }
                drop(Frame::from_pa(e & ADDR));
            }
        }
        // SAFETY: `&mut self`, and not loaded. The upper half is not ours to free.
        unsafe { table(self.root)[..256].iter().for_each(|s| free(s, 3)) };
    }
}

impl Drop for PageTable {
    fn drop(&mut self) {
        assert!(cpu::read_cr3() & ADDR != self.root, "a page table in use is dropped");
        self.free_tables();
        // SAFETY: `new` left us the reference.
        drop(unsafe { Frame::from_pa(self.root) });
    }
}

/// Forget the cached translation of one page of the active table. Like everything else that is
/// called flush here, this is about the running processor alone. For all of them see `tlb`.
pub fn flush(va: u64) {
    cpu::invlpg(va);
}

/// Forget all cached translations of user memory.
pub fn flush_all() {
    // SAFETY: reloads the table that is active anyway.
    unsafe { cpu::write_cr3(cpu::read_cr3()) };
}

/// Switches to the kernel's own table, which has no user memory at all.
pub fn activate_kernel() {
    // SAFETY: it maps the kernel like every other table.
    unsafe { cpu::write_cr3(kernel_root()) };
}

/// Maps one page of kernel memory. None if there is no memory for the tables.
///
/// The heap, the stacks, and device registers each have a lock of their own, under which this is
/// called. They have no page table in common: those that they share were all made at boot.
pub fn kernel_map(va: u64, pte: Pte) -> Option<()> {
    // SAFETY: the caller has the lock of this part of the address space.
    let e = unsafe { walk(kernel_root(), va, true) }.ok()??;
    assert!(put(e, pte).is_empty(), "{va:#x} is mapped already");
    Some(())
}

pub fn kernel_unmap(va: u64) -> Pte {
    // SAFETY: as above.
    let e = unsafe { walk(kernel_root(), va, false) }.unwrap().expect("not mapped");
    put(e, Pte::EMPTY)
}

/// Maps device registers, uncached. The mapping stays.
pub fn mmio_map(pa: u64, len: usize) -> *mut u8 {
    let first = pa & !(PAGE as u64 - 1);
    let pages = (pa + len as u64 - first).div_ceil(PAGE as u64);
    NEXT_MMIO.with(|n| {
        let va = core::mem::replace(n, *n + (pages + 1) * PAGE as u64);
        for i in 0..pages {
            let at = i * PAGE as u64;
            let pte = Pte((first + at) | P | W | PWT | PCD | A | D | G | NX);
            kernel_map(va + at, pte).expect("no memory for page tables");
        }
        (va + pa - first) as *mut u8
    })
}

unsafe extern "C" {
    static __kernel_start: u8;
    static __text_end: u8;
    static __rodata_end: u8;
    static __kernel_end: u8;
}

/// Replaces the loader's page tables: the kernel image with the right permissions, all RAM in the
/// direct map, nothing else.
pub fn init(boot: &BootInfo) {
    let root = Frame::zeroed().unwrap().into_pa();
    KERNEL_PML4.store(root, Relaxed);
    // Every top-level entry of the kernel half exists from the start, so that tables made later
    // see everything the kernel maps later.
    for i in 256..512 {
        let t = Frame::zeroed().expect("no memory for page tables").into_pa();
        // SAFETY: a fresh table.
        unsafe { table(root)[i].store(t | P | W | A, Relaxed) };
    }

    let end = boot.memory().iter().filter(|e| e.kind == 1).map(|e| e.base + e.len).max().unwrap();
    for pa in (0..end).step_by(1 << 21) {
        let va = DIRECT_MAP + pa;
        // SAFETY: tables under construction, reached through the loader's direct map.
        unsafe {
            let l3 = &table(table(root)[index(va, 3)].load(Relaxed) & ADDR)[index(va, 2)];
            if l3.load(Relaxed) == 0 {
                let t = Frame::zeroed().expect("no memory for page tables").into_pa();
                l3.store(t | P | W | A, Relaxed);
            }
            table(l3.load(Relaxed) & ADDR)[index(va, 1)].store(pa | P | W | A | D | HUGE | G | NX, Relaxed);
        }
    }

    let at = |p: *const u8| p as u64;
    let (start, text, rodata, end) =
        (at(&raw const __kernel_start), at(&raw const __text_end), at(&raw const __rodata_end), at(&raw const __kernel_end));
    for va in (start..end).step_by(PAGE) {
        let flags = match va {
            _ if va < text => 0,
            _ if va < rodata => NX,
            _ => NX | W,
        };
        kernel_map(va, Pte((va - start + KERNEL_PA) | P | A | D | G | flags)).expect("no memory for page tables");
    }
    activate_kernel();
    flush_all();
}

pub const STACK_PAGES: usize = 8;
const STACK_SLOT: u64 = (STACK_PAGES as u64 + 1) * PAGE as u64;

/// Unused stacks that keep their pages, so that short-lived tasks start quickly.
const SPARE_STACKS: usize = 64;
/// Slots of old stacks are used again once so many have gathered.
const STALE_STACKS: usize = 16;

struct StackPool {
    /// Free slots with their pages, at most `SPARE_STACKS`.
    ready: Vec<u64>,
    /// Free slots without pages.
    bare: Vec<u64>,
    /// The same, but some CPU may still remember the pages.
    stale: Vec<u64>,
    /// Number of slots that exist.
    slots: u64,
}

static STACK_POOL: KCell<StackPool> = KCell::new(StackPool { ready: Vec::new(), bare: Vec::new(), stale: Vec::new(), slots: 0 });

/// A kernel stack with an unmapped page below it.
pub struct KernelStack {
    slot: u64,
    /// The frames stay when the stack goes back to the pool, so it is not they that are counted.
    _charge: Charge,
}

impl KernelStack {
    pub fn new() -> Option<Self> {
        let charge = Charge::now(STACK_PAGES * PAGE, Kind::KernelStack).ok()?;
        let slot = STACK_POOL.with(|p| {
            if let Some(slot) = p.ready.pop() {
                return Some(slot);
            }
            if p.bare.is_empty() && p.stale.len() >= STALE_STACKS {
                tlb::shoot_kernel();
                let StackPool { bare, stale, .. } = p;
                bare.append(stale);
            }
            let slot = match p.bare.last() {
                Some(&s) => s,
                None => {
                    // Room for every slot in each list, so that giving a stack back cannot fail.
                    p.ready.try_reserve(SPARE_STACKS).ok()?;
                    for list in [&mut p.bare, &mut p.stale] {
                        list.try_reserve(p.slots as usize + 1 - list.len()).ok()?;
                    }
                    p.slots
                }
            };
            map_stack(slot)?;
            if p.bare.pop().is_none() {
                p.slots += 1;
            }
            Some(slot)
        })?;
        Some(KernelStack { slot, _charge: charge })
    }

    pub fn top(&self) -> u64 {
        STACKS + (self.slot + 1) * STACK_SLOT
    }
}

impl Drop for KernelStack {
    fn drop(&mut self) {
        STACK_POOL.with(|p| {
            if p.ready.len() < SPARE_STACKS {
                p.ready.push(self.slot);
            } else {
                unmap_stack(self.slot, STACK_PAGES);
                p.stale.push(self.slot);
            }
        });
    }
}

/// Address of page `i` of a slot. Page 0 is never mapped.
fn stack_page(slot: u64, i: usize) -> u64 {
    STACKS + slot * STACK_SLOT + (i * PAGE) as u64
}

/// All pages or, without a trace, none.
fn map_stack(slot: u64) -> Option<()> {
    for i in 1..=STACK_PAGES {
        let mapped = reserve::kernel_frame().and_then(|f| {
            kernel_map(stack_page(slot, i), Pte::kernel_data(f.pa()))?;
            core::mem::forget(f);
            Some(())
        });
        if mapped.is_none() {
            unmap_stack(slot, i - 1);
            tlb::shoot_kernel(); // the slot stays among those that can be used at once
            return None;
        }
    }
    Some(())
}

/// Gives back the first `pages` pages of a slot.
fn unmap_stack(slot: u64, pages: usize) {
    for i in 1..=pages {
        let old = kernel_unmap(stack_page(slot, i));
        // SAFETY: `map_stack` left this frame's reference in the page table.
        drop(unsafe { Frame::from_pa(old.pa()) });
    }
}

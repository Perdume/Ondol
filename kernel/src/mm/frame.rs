//! Physical memory in 4 KiB frames, each with a reference count.
//!
//! Free frames form one list. Each CPU keeps a few of them at hand, so that the lock of the list is
//! needed only once every [`BATCH`] frames.
//!
//! Besides the count, every frame has notes for those who have to find it again when memory is
//! short: where programs have it mapped (`home`), where on the swap disk its content belongs
//! (`slot`), and which group pays for it (`bill`). They all go with the last reference.

use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};

use super::{PAGE, memcg, phys_to_virt};
use crate::arch::boot::BootInfo;
use crate::arch::percpu::{MAX_CPUS, cpu_id};
use crate::sync::{KCell, Once, Padded};

/// One per frame of RAM.
struct Meta {
    refs: AtomicU32,
    /// The next frame in the list of free ones, under the lock of the pool. In a frame of the swap
    /// cache, the next one with the same hash, under the lock of the swap table.
    next: AtomicU32,
    /// See [`Home`]; 0 if no program has it as a private page. A hint: whoever follows it looks
    /// at the page table before believing it.
    home: AtomicU64,
    /// The low half of the number of the space that had it to itself last. A hint too.
    owner: AtomicU32,
    /// Its place on the swap disk, with flags, or 0. Belongs to `swap`, which writes it under its
    /// own lock.
    slot: AtomicU32,
    /// Who pays for it and as what, or 0. Belongs to `memcg`.
    bill: AtomicU32,
}

impl Meta {
    const fn new(refs: u32, next: u32) -> Meta {
        Meta {
            refs: AtomicU32::new(refs),
            next: AtomicU32::new(next),
            home: AtomicU64::new(0),
            owner: AtomicU32::new(0),
            slot: AtomicU32::new(0),
            bill: AtomicU32::new(0),
        }
    }
}

/// Where programs have a private page: at one address in the spaces of one family, that is, in
/// those that came from each other by fork alone (see `space::kin`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Home {
    pub family: u32,
    pub va: u64,
}

/// Families have 29 bits, page numbers of programs 35.
const PAGE_BITS: u32 = 35;
pub const FAMILIES: u32 = 1 << (64 - PAGE_BITS);

/// What the clock hand of `reclaim` sees of a frame that programs may have.
pub struct Glance {
    pub home: Home,
    pub owner: u32,
    pub slot: u32,
    pub bill: u32,
}

/// Looks at frame number `pfn` without taking hold of it. By the time the caller uses the answer
/// the frame may be something else, so it is good for hints only.
pub fn glance(pfn: u32) -> Option<Glance> {
    let m = meta(pfn);
    let home = m.home.load(Ordering::Relaxed);
    (home != 0).then(|| Glance {
        home: Home { family: (home >> PAGE_BITS) as u32, va: (home & ((1 << PAGE_BITS) - 1)) << 12 },
        owner: m.owner.load(Ordering::Relaxed),
        slot: m.slot.load(Ordering::Relaxed),
        bill: m.bill.load(Ordering::Relaxed),
    })
}

/// Frame numbers are below this.
pub fn count() -> u32 {
    LEN.load(Ordering::Relaxed)
}

const NONE: u32 = u32::MAX;
/// Instead of the next frame: this one is at hand somewhere and not in the list.
const AT_HAND: u32 = u32::MAX - 1;
/// Reference count of frames that are never handed out: holes, firmware, the kernel itself.
const RESERVED: u32 = u32::MAX;

/// The array of `Meta`, set up once by `init`.
static META: AtomicPtr<Meta> = AtomicPtr::new(null_mut());
static LEN: AtomicU32 = AtomicU32::new(0);
static TOTAL: AtomicUsize = AtomicUsize::new(0);
/// Frames in the list; written under its lock.
static FREE: AtomicUsize = AtomicUsize::new(0);

struct Pool {
    head: u32,
}

static POOL: KCell<Pool> = KCell::new(Pool { head: NONE });

/// How many frames move between the pool and a CPU at a time.
const BATCH: usize = 16;

/// Free frames that a CPU has at hand.
struct Hand {
    n: usize,
    frames: [u32; 2 * BATCH],
}

static HANDS: [Padded<KCell<Hand>>; MAX_CPUS] =
    [const { Padded(KCell::new(Hand { n: 0, frames: [0; 2 * BATCH] })) }; MAX_CPUS];

static ZERO: Once<Frame> = Once::new();

fn meta(pfn: u32) -> &'static Meta {
    assert!(pfn < LEN.load(Ordering::Relaxed), "frame {pfn:#x} is not RAM");
    // SAFETY: in bounds of the array that `init` set up, which stays and is made of atomics.
    unsafe { &*META.load(Ordering::Relaxed).add(pfn as usize) }
}

impl Pool {
    fn push(&mut self, pfn: u32) {
        meta(pfn).next.store(self.head, Ordering::Relaxed);
        self.head = pfn;
        FREE.store(FREE.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    }

    fn pop(&mut self) -> Option<u32> {
        let pfn = self.head;
        if pfn == NONE {
            return None;
        }
        self.head = meta(pfn).next.swap(AT_HAND, Ordering::Relaxed);
        FREE.store(FREE.load(Ordering::Relaxed) - 1, Ordering::Relaxed);
        Some(pfn)
    }
}

impl Hand {
    fn take(&mut self) -> Option<u32> {
        self.n = self.n.checked_sub(1)?;
        Some(self.frames[self.n])
    }

    /// Takes one, fetching more from the pool if there is none.
    fn take_or_fetch(&mut self) -> Option<u32> {
        if self.n == 0 {
            POOL.with(|p| {
                while self.n < BATCH
                    && let Some(pfn) = p.pop()
                {
                    self.frames[self.n] = pfn;
                    self.n += 1;
                }
            });
        }
        self.take()
    }

    fn put(&mut self, pfn: u32) {
        if self.n == self.frames.len() {
            self.put_back(BATCH);
        }
        self.frames[self.n] = pfn;
        self.n += 1;
    }

    fn put_back(&mut self, n: usize) {
        POOL.with(|p| {
            for _ in 0..n.min(self.n) {
                p.push(self.take().unwrap());
            }
        });
    }
}

/// A reference to a frame. The frame goes back to the pool with its last reference.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Frame(u32);

impl Frame {
    /// A frame with arbitrary content, or None if memory is exhausted.
    pub fn alloc() -> Option<Frame> {
        // If this CPU and the pool have nothing left, another CPU may still have something at hand.
        let found = HANDS[cpu_id()].with(|h| h.take_or_fetch());
        let pfn = found.or_else(|| HANDS.iter().find_map(|h| h.with(|h| h.take())))?;
        let was = meta(pfn).refs.swap(1, Ordering::Relaxed);
        assert!(was == 0, "free frame {pfn:#x} is in use");
        Some(Frame(pfn))
    }

    pub fn zeroed() -> Option<Frame> {
        let f = Frame::alloc()?;
        // SAFETY: nobody else knows this frame yet.
        unsafe { core::ptr::write_bytes(f.ptr(), 0, PAGE) };
        Some(f)
    }

    pub fn pa(&self) -> u64 {
        (self.0 as u64) << 12
    }

    pub fn ptr(&self) -> *mut u8 {
        phys_to_virt(self.pa())
    }

    pub fn number(&self) -> u32 {
        self.0
    }

    /// Notes where a program has it now, as a page of its own.
    pub fn set_home(&self, home: Home, owner: usize) {
        debug_assert!(home.family < FAMILIES && home.va >> 12 < 1 << PAGE_BITS);
        let m = meta(self.0);
        m.owner.store(owner as u32, Ordering::Relaxed);
        m.home.store((home.family as u64) << PAGE_BITS | home.va >> 12, Ordering::Relaxed);
    }

    /// Has it ever been a page of a program's own since it was taken?
    pub fn has_home(&self) -> bool {
        meta(self.0).home.load(Ordering::Relaxed) != 0
    }

    /// The word that `swap` keeps here.
    pub(super) fn slot(&self) -> &AtomicU32 {
        &meta(self.0).slot
    }

    /// The word that `memcg` keeps here.
    pub(super) fn bill(&self) -> &AtomicU32 {
        &meta(self.0).bill
    }

    /// The link in the swap cache. Whoever takes the frame out of there calls `unlink`, for free
    /// frames that are not in the list must say so.
    pub(super) fn link(&self) -> &AtomicU32 {
        &meta(self.0).next
    }

    pub(super) fn unlink(&self) -> u32 {
        meta(self.0).next.swap(AT_HAND, Ordering::Relaxed)
    }

    /// 1 means that this handle is the only one. It stays that way only as long as nobody can get
    /// at another one, so look while holding the lock of wherever this frame can be found.
    pub fn refs(&self) -> u32 {
        meta(self.0).refs.load(Ordering::Acquire)
    }

    /// Copies out of the frame. Programs on other CPUs may write to it meanwhile; then the result
    /// is some mixture.
    pub fn load(&self, off: usize, to: &mut [u8]) {
        assert!(off <= PAGE && to.len() <= PAGE - off);
        // SAFETY: in bounds. `to` is kernel memory of the caller's and not part of a frame that
        // programs can see. No reference to the frame's content is made.
        unsafe { core::ptr::copy_nonoverlapping(self.ptr().add(off), to.as_mut_ptr(), to.len()) };
    }

    /// Copies into the frame, which programs and other CPUs may be using.
    pub fn store(&self, off: usize, from: &[u8]) {
        assert!(off <= PAGE && from.len() <= PAGE - off);
        // SAFETY: as above.
        unsafe { core::ptr::copy_nonoverlapping(from.as_ptr(), self.ptr().add(off), from.len()) };
    }

    /// Copies from frame to frame, or within one, where the two parts may overlap.
    pub fn copy(from: &Frame, off: usize, to: &Frame, at: usize, len: usize) {
        assert!(len <= PAGE && off <= PAGE - len && at <= PAGE - len);
        // SAFETY: in bounds, and `copy` minds overlaps.
        unsafe { core::ptr::copy(from.ptr().add(off), to.ptr().add(at), len) };
    }

    /// Fills a part with zeros, like `store`.
    pub fn clear(&self, at: usize, len: usize) {
        assert!(len <= PAGE && at <= PAGE - len);
        // SAFETY: as above.
        unsafe { core::ptr::write_bytes(self.ptr().add(at), 0, len) };
    }

    pub fn bytes(&self) -> &[u8; PAGE] {
        // SAFETY: a frame of RAM in the direct map, alive as long as `self`.
        unsafe { &*(self.ptr() as *const [u8; PAGE]) }
    }

    /// # Safety
    /// Nobody may hold another reference to the content while this one is in use, on any CPU, and
    /// no program may have the frame mapped. For other frames there are `load` and `store`.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn bytes_mut(&self) -> &mut [u8; PAGE] {
        // SAFETY: promised by the caller.
        unsafe { &mut *(self.ptr() as *mut [u8; PAGE]) }
    }

    /// Gives up the handle but keeps the reference, for page tables.
    pub fn into_pa(self) -> u64 {
        let pa = self.pa();
        core::mem::forget(self);
        pa
    }

    /// # Safety
    /// Takes over exactly one reference given up by [`Frame::into_pa`].
    pub unsafe fn from_pa(pa: u64) -> Frame {
        assert!(pa % PAGE as u64 == 0);
        let f = Frame((pa >> 12) as u32);
        assert!((1..RESERVED).contains(&f.refs()), "frame {pa:#x} has no reference to take over");
        f
    }
}

impl Clone for Frame {
    fn clone(&self) -> Frame {
        let was = meta(self.0).refs.fetch_add(1, Ordering::Relaxed);
        assert!((1..RESERVED - 1).contains(&was));
        Frame(self.0)
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        // What was done with the frame through this handle happens before it is used again.
        let was = meta(self.0).refs.fetch_sub(1, Ordering::Release);
        assert!((1..RESERVED).contains(&was), "frame {:#x} freed twice", self.0);
        if was == 1 {
            fence(Ordering::Acquire);
            let m = meta(self.0);
            debug_assert!(m.slot.load(Ordering::Relaxed) == 0, "a frame of the swap cache is freed");
            if m.home.load(Ordering::Relaxed) != 0 {
                m.home.store(0, Ordering::Relaxed);
            }
            let bill = m.bill.load(Ordering::Relaxed);
            if bill != 0 {
                m.bill.store(0, Ordering::Relaxed);
                memcg::refund(bill);
            }
            HANDS[cpu_id()].with(|h| h.put(self.0));
        }
    }
}

impl core::fmt::Debug for Frame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Frame({:#x})", self.pa())
    }
}

/// Physically contiguous frames for device queues. Never given back.
pub fn alloc_contig(pages: usize) -> Option<u64> {
    for h in &HANDS {
        h.with(|h| h.put_back(h.n));
    }
    let n = pages as u32;
    let first = POOL.with(|p| {
        // Only frames in the list are ours to take: others that are free may be on their way out.
        let is_free = |pfn| {
            let m = meta(pfn);
            m.refs.load(Ordering::Relaxed) == 0 && m.next.load(Ordering::Relaxed) != AT_HAND
        };
        let mut run = 0;
        let last = (0..LEN.load(Ordering::Relaxed)).find(|&pfn| {
            run = if is_free(pfn) { run + 1 } else { 0 };
            run == n
        })?;
        let first = last + 1 - n;
        // Rebuild the list without these frames.
        let mut list = core::mem::replace(&mut p.head, NONE);
        FREE.store(0, Ordering::Relaxed);
        while list != NONE {
            let next = meta(list).next.swap(AT_HAND, Ordering::Relaxed);
            if !(first..first + n).contains(&list) {
                p.push(list);
            }
            list = next;
        }
        Some(first)
    })?;
    for pfn in first..first + n {
        meta(pfn).refs.store(1, Ordering::Relaxed);
    }
    let pa = (first as u64) << 12;
    // SAFETY: the frames were free and are ours now.
    unsafe { core::ptr::write_bytes(phys_to_virt(pa), 0, pages * PAGE) };
    Some(pa)
}

/// Free frames, not counting the few that CPUs have at hand. Costs next to nothing.
pub fn free_at_least() -> usize {
    FREE.load(Ordering::Relaxed)
}

pub fn free_pages() -> usize {
    free_at_least() + HANDS.iter().map(|h| h.with(|h| h.n)).sum::<usize>()
}

/// All RAM the kernel manages, including what is in use.
pub fn total_pages() -> usize {
    TOTAL.load(Ordering::Relaxed)
}

/// A frame full of zeros that everybody shares. Must never be written.
pub fn zero_page() -> Frame {
    (*ZERO).clone()
}

/// Takes over all usable RAM above 1 MiB, except the kernel image. Runs on the loader's page
/// tables, whose direct map covers 4 GiB.
pub fn init(boot: &BootInfo) {
    let usable = |lo: u64, hi: u64| {
        let fits = |e: &crate::arch::boot::E820| e.kind == 1 && e.base <= lo && hi <= e.base + e.len;
        let clashes = |e: &crate::arch::boot::E820| e.kind != 1 && e.base < hi && lo < e.base + e.len;
        lo >= 1 << 20 && boot.memory().iter().any(fits) && !boot.memory().iter().any(clashes)
    };
    let end = boot.memory().iter().filter(|e| e.kind == 1).map(|e| e.base + e.len).max().expect("no RAM");
    let len = (end.min(1 << 43) / PAGE as u64) as u32;
    let kernel = boot.kernel_pa..(boot.kernel_pa + boot.kernel_len).next_multiple_of(PAGE as u64);

    // The array itself goes to the first hole behind the kernel that takes it.
    let bytes = (len as u64 * size_of::<Meta>() as u64).next_multiple_of(PAGE as u64);
    let mut at = kernel.end;
    while !usable(at, at + bytes) {
        at += PAGE as u64;
        assert!(at + bytes <= end.min(1 << 32), "no room for the frame table");
    }
    let table = at..at + bytes;

    let array = phys_to_virt(at) as *mut Meta;
    for pfn in 0..len as usize {
        // SAFETY: inside the hole found above; `ptr::write` because the memory holds garbage.
        unsafe { array.add(pfn).write(Meta::new(RESERVED, NONE)) };
    }
    META.store(array, Ordering::Relaxed);
    LEN.store(len, Ordering::Relaxed);
    // From high to low, so that the list starts with low addresses.
    for pfn in (0..len).rev() {
        let pa = (pfn as u64) << 12;
        if usable(pa, pa + PAGE as u64) {
            TOTAL.fetch_add(1, Ordering::Relaxed);
            if !kernel.contains(&pa) && !table.contains(&pa) {
                meta(pfn).refs.store(0, Ordering::Relaxed);
                POOL.with(|p| p.push(pfn));
            }
        }
    }
    ZERO.set(Frame::zeroed().expect("no RAM"));
}

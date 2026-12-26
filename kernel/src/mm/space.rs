//! Address spaces: demand paging, copy-on-write, fork, and the operations behind the memory
//! system calls. Design and the Linux behaviour it follows: docs/MM.md.
//!
//! Three rules hold everywhere. Nothing sleeps while `m` is locked, so work that may sleep
//! (reading a file page, returning a shared page, reclaiming memory) happens between two locks and
//! then checks `seq` to see whether the mappings changed meanwhile. Other threads of the space run
//! on other processors at the same time, so whatever takes a page or a right away shoots down
//! their translations before `m` is unlocked. And a frame is let go only after that: until then
//! somebody may still write to it. See docs/SMP_PROC.md, section 2.
//!
//! An entry that is not present may name a slot of the swap disk (`swap`, docs/SWAP.md). Such a
//! page counts as `swapped` instead of `rss`, and the next fault brings it back.

use crate::arch;
use crate::errno::{Errno, Res};
use crate::mm::frame::{self, FAMILIES, Frame, Home};
use crate::mm::memcg::{self, Charge, Kind};
use crate::mm::paging::{self, PageTable, Pte};
use crate::mm::reserve::{self, relieve, user_frame};
use crate::mm::swap::{self, AROUND, Whereabouts, Wanted, Writer};
use crate::mm::tlb;
use crate::mm::vma::{Back, Map, Shm, Vma, VmaFlags};
use crate::proc;
use crate::sched;
use crate::sync::KCell;
use crate::vfs::{self, Inode, NOEXEC, Place};
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::mem::ManuallyDrop;
use core::ops::{Bound, Range};
use core::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release, SeqCst};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize};

pub use crate::mm::vma::{Access, Backing, MapFlags, PAGE, Prot, STACK_GAP};

#[cfg(test)]
#[path = "../../../tests/mm/host/src/audit.rs"]
mod audit;

pub const USER_MIN: u64 = 0x1_0000;
pub const USER_END: u64 = 0x7fff_ffff_f000;
const STACK_TOP: u64 = 0x7fff_ffff_e000;
const STACK_START_SIZE: u64 = 33 * PAGE;
/// Pages of a file mapped together on one read fault.
const FAULT_AROUND: u64 = 16;
/// Pages swapped out together if none of them has been used lately. They share a shootdown, and
/// lie next to each other on the disk.
const TOGETHER: usize = 16;
/// As much is taken from a killed process at a time.
const REAP_BYTES: u64 = 2 << 20;

// Page table entries. The low bits are the hardware's; bits 9 to 11 are ours.
const P: u64 = 1;
const W: u64 = 1 << 1;
const U: u64 = 1 << 2;
const A: u64 = 1 << 5;
const D: u64 = 1 << 6;
const NX: u64 = 1 << 63;
/// Private mapping of a frame that others may hold too: a store must copy, unless we turn out to
/// be the only holder.
const COW: u64 = 1 << 9;
/// The frame belongs to a shared object.
const SHARED: u64 = 1 << 10;
/// Shared, and stores may go straight in. For a file this entry was counted by `map_shared`.
const DIRECT: u64 = 1 << 11;
/// A private frame that only this entry (and passing pins) refers to.
const OWN: u64 = 0;
const PA: u64 = 0x000f_ffff_ffff_f000;

fn entry(pa: u64, prot: Prot, state: u64) -> Pte {
    let mut e = pa | P | A | state;
    if prot != Prot::NONE {
        e |= U;
    }
    if prot.w() && (state == OWN || state & DIRECT != 0) {
        e |= W | D;
    }
    if !prot.x() {
        e |= NX;
    }
    Pte(e)
}
fn state(e: Pte) -> u64 {
    e.0 & (COW | SHARED | DIRECT)
}
/// The frame behind a present entry, without touching its reference count.
fn peek(e: Pte) -> ManuallyDrop<Frame> {
    // SAFETY: every present user entry owns one reference, which stays with the entry.
    ManuallyDrop::new(unsafe { Frame::from_pa(e.0 & PA) })
}
/// Take over the reference of an entry that is no longer in any table.
fn take(e: Pte) -> Frame {
    ManuallyDrop::into_inner(peek(e))
}
/// Let go of whatever an entry stood for that is no longer in any table.
fn discard(e: Pte) {
    match e.slot() {
        Some(slot) => swap::release(slot),
        None => swap::let_go(take(e)),
    }
}
/// Does a present entry lead to this frame?
fn leads_to(e: Pte, pfn: u32) -> bool {
    e.0 & P != 0 && (e.0 & PA) >> 12 == pfn as u64
}

fn round_up(x: u64) -> Option<u64> {
    Some(x.checked_add(PAGE - 1)? & !(PAGE - 1))
}
fn aligned(x: u64) -> bool {
    x.is_multiple_of(PAGE)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fault {
    pub signo: i32,
    pub si_code: i32,
}

impl Fault {
    /// No mapping there.
    const MAPERR: Fault = Fault { signo: 11, si_code: 1 };
    /// Mapped, but not for this kind of access.
    const ACCERR: Fault = Fault { signo: 11, si_code: 2 };
    /// Past the end of the file, or the file could not be read.
    const BUS: Fault = Fault { signo: 7, si_code: 2 };
    /// Out of memory: the process has to go. Not catchable.
    pub const OOM: Fault = Fault { signo: 9, si_code: 0x80 };

    /// What a system call reports when it runs into this fault.
    pub fn errno(self) -> Errno {
        if self == Fault::OOM { Errno::ENOMEM } else { Errno::EFAULT }
    }
}

/// Resource limits in bytes, `u64::MAX` for none.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub stack: u64,
    pub data: u64,
    pub as_: u64,
    /// Locked into memory. No limit for those who may lock as much as they like.
    pub locked: u64,
}

impl Limits {
    pub const DEFAULT: Limits = Limits { stack: 8 << 20, data: u64::MAX, as_: u64::MAX, locked: u64::MAX };
}

/// Sizes in pages, for /proc.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SpaceStats {
    pub size: u64,
    pub rss: u64,
    pub swapped: u64,
    pub locked: u64,
    pub shared: u64,
    pub text: u64,
    pub data: u64,
    pub stack: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MapKind {
    Anon,
    Heap,
    Stack,
    File,
}

/// Where the program's arguments, its environment and the auxiliary vector lie: first byte and the one behind the last.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct ArgSpan {
    pub args: (u64, u64),
    pub env: (u64, u64),
    pub auxv: (u64, u64),
}

/// See `Space::key`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Key {
    Private(usize, u64),
    Shm(u64, u64),
    File(u64, u64),
}

pub struct MapInfo {
    pub start: u64,
    pub end: u64,
    pub prot: Prot,
    pub shared: bool,
    pub off: u64,
    pub file: Option<Arc<Place>>,
    pub kind: MapKind,
}

pub struct Space {
    /// Later spaces have higher numbers, and no number is used twice.
    id: usize,
    /// Spaces that came from each other by fork have the same, see `kin`.
    family: u32,
    /// Physical address of the page table. Never changes, so activation needs no lock.
    root: u64,
    presence: Arc<Presence>,
    /// From when the first task enters until all memory is given back.
    used: AtomicBool,
    /// When it was chosen to die for its memory, 0 if it was not.
    condemned: AtomicU64,
    /// What it had for itself has been taken away since then.
    reaped: AtomicBool,
    /// For /proc. It is kept here and not with the process, so that whoever reads the arguments
    /// while the process starts another program never looks for the new ones in the old memory.
    args: KCell<ArgSpan>,
    m: KCell<Inner>,
}

/// Who is in an address space.
struct Presence {
    /// Processors that have the page table loaded. `tlb` looks after it.
    cpus: AtomicU64,
    /// Tasks that run in the space.
    users: AtomicUsize,
}

impl Presence {
    /// Is the running task the only one that could use the space now? Then no other processor
    /// can load it before we return to user mode, for only we could make another user.
    fn is_private(&self) -> bool {
        match self.users.load(Acquire) {
            0 => true,
            1 => self.cpus.load(SeqCst) & tlb::this_cpu() != 0,
            _ => false,
        }
    }
    fn shoot(&self, r: Range<u64>) {
        tlb::shoot(&self.cpus, r.start, r.end);
    }
    fn shoot_tables(&self) {
        tlb::shoot_tables(&self.cpus);
    }
}

struct Inner {
    /// The numbers of the space and of its family, which go into the notes of its frames.
    id: usize,
    family: u32,
    pt: PageTable,
    presence: Arc<Presence>,
    /// Everybody has left. Nothing may be brought in any more.
    closed: bool,
    /// Its memory is being taken away. Nobody gets any more, and nobody will miss what is gone:
    /// all who run here have been killed.
    doomed: bool,
    map: Map,
    /// Changes whenever `map` does.
    seq: u64,
    brk_lo: u64,
    brk: u64,
    /// Mappings are placed downwards from here.
    base: u64,
    stack_top: u64,
    lim: Limits,
    pages: u64,
    data: u64,
    rss: u64,
    /// Entries that name a slot of the swap disk.
    swapped: u64,
    /// New mappings are locked into memory (MCL_FUTURE).
    lock_new: bool,
    /// For the space itself. Pages, page tables and the list of mappings are paid for one by one.
    _paid: Charge,
}

/// What has become of a page that was to be swapped out.
pub(super) enum Evicted {
    /// On its way or gone, with so many frames free already.
    Away(usize),
    /// Somebody needs it.
    Stays,
    /// Others may have it, too.
    Shared,
    /// Not mapped where it should be.
    Elsewhere,
}

/// Everything taken out of a space whose release may sleep. Declared before `m` is locked, so that
/// it is dropped after it is unlocked. By then the translations are gone everywhere, and no store
/// can reach a shared page any more after `unmap_shared` has looked at it.
struct Trash {
    maps: Vec<Vma>,
    direct: Vec<(Arc<Inode>, u64, Frame)>,
}

impl Trash {
    const fn new() -> Trash {
        Trash { maps: Vec::new(), direct: Vec::new() }
    }
}

impl Drop for Trash {
    fn drop(&mut self) {
        for (inode, idx, f) in self.direct.drain(..) {
            inode.unmap_shared(idx, &f);
        }
    }
}

/// All live spaces, for truncation and for choosing whom to kill.
struct Registry {
    next: usize,
    next_family: u32,
    live: BTreeMap<usize, Weak<Space>>,
    /// Those that somebody has entered, by family.
    kin: BTreeMap<(u32, usize), Weak<Space>>,
}

static SPACES: KCell<Registry> =
    KCell::new(Registry { next: 1, next_family: 0, live: BTreeMap::new(), kin: BTreeMap::new() });
static KERNEL: KCell<Option<Arc<Space>>> = KCell::new(None);
/// The number of the kernel's own space, which nobody ever leaves for good.
const KERNEL_ID: usize = 0;

/// Call `f` on every live space, without holding a lock while it runs. A space that is being
/// forked meanwhile is seen after its parent.
pub(super) fn each_space(mut f: impl FnMut(Arc<Space>)) {
    let mut at = 0;
    while let Some((id, s)) =
        SPACES.with(|r| r.live.range((Bound::Excluded(at), Bound::Unbounded)).next().map(|(i, s)| (*i, s.upgrade())))
    {
        at = id;
        if let Some(s) = s {
            f(s);
        }
    }
}

/// The next space of a family behind number `after`, with its number. None instead of the space if
/// it is just going away.
///
/// A private page is made in one space, and only fork passes it on, at the same address. So whoever
/// has it is found here, unless mremap has moved it since: then somebody keeps a reference that
/// nobody accounts for, and the page stays in memory. Families whose numbers coincide do no harm,
/// for the page table has the last word.
///
/// Spaces are listed only after somebody has entered them. Letting go of the last reference to one
/// that has been left again frees memory and nothing else. One that was never entered may still
/// have files, and the callers here must not close files.
pub(super) fn kin(family: u32, after: usize) -> Option<(usize, Option<Arc<Space>>)> {
    SPACES.with(|r| {
        let (&(_, id), s) = r.kin.range((Bound::Excluded((family, after)), Bound::Included((family, usize::MAX)))).next()?;
        Some((id, s.upgrade()))
    })
}

/// The space with this number, if it is among those that `kin` knows.
pub(super) fn member(family: u32, id: u32) -> Option<Arc<Space>> {
    SPACES.with(|r| r.kin.get(&(family, id as usize)).and_then(Weak::upgrade))
}

/// What the page table work of a fault needs from outside the lock before it can go on.
enum Step {
    Done,
    Fail(Fault),
    /// A frame with any contents.
    Frame,
    /// A frame of zeros.
    Zeros,
    Table,
    Page(Want),
    /// A page has to come from the swap disk.
    Swap(Wanted),
    /// Somebody else is reading this slot already.
    Coming(u32),
}

/// A frame that was fetched for a fault while `m` was not locked.
#[derive(Default)]
struct Spare {
    frame: Option<Frame>,
    zeros: bool,
    /// What has just come from the swap disk. Holding it keeps it in memory until it is mapped.
    held: Option<Frame>,
}

impl Spare {
    fn take(&mut self) -> Option<Frame> {
        self.frame.take()
    }
    fn take_zeros(&mut self) -> Option<Frame> {
        if self.zeros { self.frame.take() } else { None }
    }
    fn fetch(&mut self, zeros: bool) -> Result<(), Fault> {
        let f = match self.frame.take() {
            Some(f) => f,
            None => user_frame()?,
        };
        if zeros {
            wipe(&f);
        }
        (self.frame, self.zeros) = (Some(f), zeros);
        Ok(())
    }
}

/// A file page to be brought in at `va`.
struct Want {
    inode: Arc<Inode>,
    idx: u64,
    how: How,
    /// Valid only while the space still has this `seq`, and the file this `epoch`: a page that was
    /// looked up before the file was cut must not come back after `truncated` has been here.
    seq: u64,
    epoch: u64,
    /// Neighbouring pages that the same mapping takes whole from the file.
    around: Range<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum How {
    /// Map the cached frame itself, read-only.
    Share { state: u64 },
    /// Copy the first `keep` bytes into a frame of our own.
    Copy { keep: usize },
    /// Shared mapping about to be written.
    Direct,
}

impl Space {
    pub fn new(lim: Limits) -> Res<Arc<Space>> {
        let stack_top = STACK_TOP - (arch::rand_u64() & 0x3f_ffff) * PAGE;
        let room = lim.stack.clamp(128 << 20, USER_END / 6 * 5) + STACK_GAP;
        let base = stack_top - round_up(room).ok_or(Errno::ENOMEM)? - (arch::rand_u64() & 0xfff_ffff) * PAGE;
        Space::build(lim, stack_top, base)
    }

    fn build(lim: Limits, stack_top: u64, base: u64) -> Res<Arc<Space>> {
        let (id, family) = SPACES.with(|r| {
            r.next += 1;
            r.next_family = (r.next_family + 1) % FAMILIES;
            (r.next, r.next_family)
        });
        Ok(Space::register(Inner::new(id, family, lim, stack_top, base)?))
    }

    /// Makes a space of its contents and lets `each_space` see it.
    fn register(m: Inner) -> Arc<Space> {
        let s = Space::with(m);
        SPACES.with(|r| r.live.insert(s.id, Arc::downgrade(&s)));
        s
    }

    fn with(m: Inner) -> Arc<Space> {
        Arc::new(Space {
            id: m.id,
            family: m.family,
            root: m.pt.root(),
            presence: m.presence.clone(),
            used: AtomicBool::new(false),
            condemned: AtomicU64::new(0),
            reaped: AtomicBool::new(false),
            args: KCell::new(ArgSpan::default()),
            m: KCell::new(m),
        })
    }

    /// The space of kernel tasks and of tasks that have finished: nothing mapped, never freed.
    pub fn kernel() -> Arc<Space> {
        if let Some(s) = KERNEL.with(|k| k.clone()) {
            return s;
        }
        // Not registered: there is nothing to cut and nobody to kill.
        let m = Inner::new(KERNEL_ID, 0, Limits::DEFAULT, STACK_TOP, STACK_TOP).expect("no memory for the first page table");
        let s = Space::with(m);
        KERNEL.with(|k| k.get_or_insert(s).clone())
    }

    /// A task is going to run in this space.
    pub fn enter(&self) {
        self.presence.users.fetch_add(1, AcqRel);
        if !self.used.swap(true, Relaxed) && self.id != KERNEL_ID {
            SPACES.with(|r| {
                if let Some(s) = r.live.get(&self.id).cloned() {
                    r.kin.insert((self.family, self.id), s);
                }
            });
        }
    }

    /// A task has gone to another space. The last one to go gives all memory back before this
    /// returns, no matter who still holds a reference to look in from outside. May sleep.
    pub fn leave(&self) {
        if self.presence.users.fetch_sub(1, AcqRel) == 1 && self.id != KERNEL_ID {
            self.clear();
        }
    }

    /// Tasks that run in this space.
    pub fn users(&self) -> usize {
        self.presence.users.load(Acquire)
    }

    /// Gives everything back. Nobody runs here, and nobody will.
    fn clear(&self) {
        assert!(self.presence.cpus.load(SeqCst) == 0, "an address space is loaded but nobody is in it");
        self.m.with(|m| {
            m.closed = true;
            m.seq += 1;
        });
        // A few at a time: a list of all of them would need memory just when it may be short.
        let mut at = 0;
        while let Some((r, inode, first)) = self.m.with(|m| m.next_direct(at)) {
            let mut batch = [const { None }; 64];
            self.m.with(|m| m.take_direct(r.clone(), &mut batch));
            for (i, f) in batch.into_iter().enumerate() {
                if let Some(f) = f {
                    inode.unmap_shared(first + i as u64, &f);
                }
            }
            at = r.end;
        }
        let map = self.m.with(|m| m.empty());
        drop(map); // may let go of files
        SPACES.with(|r| r.kin.remove(&(self.family, self.id)));
        self.used.store(false, Release); // after its frames are free, see `reserve::sacrifice`
    }

    pub fn set_limits(&self, lim: Limits) {
        self.m.with(|m| m.lim = lim);
    }

    /// Load this space's page table. Takes no lock.
    pub fn activate(&self) {
        tlb::activate(self.root, &self.presence.cpus);
    }

    // --- running out of memory (see `reserve`) -------------------------------------------------

    pub(super) fn is_in_use(&self) -> bool {
        self.used.load(Acquire)
    }
    pub fn resident_pages(&self) -> u64 {
        self.m.with(|m| m.rss)
    }
    /// Those on the swap disk included.
    pub(super) fn all_pages(&self) -> u64 {
        self.m.with(|m| m.rss + m.swapped)
    }
    pub(super) fn is_reaped(&self) -> bool {
        self.reaped.load(Acquire)
    }
    pub(super) fn condemned(&self) -> Option<u64> {
        Some(self.condemned.load(Relaxed)).filter(|t| *t != 0)
    }
    /// False if that has happened before.
    pub(super) fn condemn(&self, now: u64) -> bool {
        self.condemned.compare_exchange(0, now.max(1), Relaxed, Relaxed).is_ok()
    }

    /// Takes away the private pages of a space whose tasks have all been killed, whatever they are
    /// doing. They may be asleep with a lock that somebody holds who waits for memory. What they
    /// have pinned stays until they let go of it. Shared pages stay as well: those of files take
    /// locks to give back, and the others belong to an object that is there all the same.
    pub(super) fn reap(&self) {
        self.m.with(|m| {
            m.doomed = true;
            m.seq += 1; // nor may anything come in that was fetched before
        });
        let mut at = 0;
        while let Some(next) = self.m.with(|m| m.reap_from(at)) {
            at = next;
            sched::breathe();
        }
        self.reaped.store(true, Release);
    }

    // --- swapping out (see `reclaim`) ----------------------------------------------------------

    /// Swaps out the page at `va`, if it is frame `pfn`, belongs to this space alone and has not
    /// been used for a while. Its neighbours go with it if the same is true of them.
    pub(super) fn evict(&self, va: u64, pfn: u32, writer: &mut Writer) -> Evicted {
        self.m.with(|m| m.evict(va, pfn, writer))
    }

    /// Is frame `pfn` mapped at `va`, and if so, does it have to stay? Clears the mark that says
    /// that it was used.
    pub(super) fn look_at(&self, va: u64, pfn: u32) -> Option<bool> {
        self.m.with(|m| {
            if !leads_to(m.pt.get(va), pfn) {
                return None;
            }
            Some(!m.may_swap(va) || m.pt.age(va))
        })
    }

    /// Takes shared frame `pfn` away from `va` if it is there, leaving the number of its slot, which
    /// goes to `slot`. False if that is not possible.
    pub(super) fn put_away(&self, va: u64, pfn: u32, slot: &mut Option<u32>) -> bool {
        self.m.with(|m| {
            let e = m.pt.get(va);
            if !leads_to(e, pfn) {
                return true;
            }
            // Whoever has it alone now has written to it just now.
            if state(e) != COW || !m.may_swap(va) {
                return false;
            }
            *slot = swap::adopt(&peek(e));
            slot.is_some_and(|slot| m.send_away(va, e, slot))
        })
    }

    /// Unmaps some pages of files that have not been used for a while, from `at` on, so that the
    /// page cache can let go of them. Returns how many, and where to go on. May sleep.
    fn shed(&self, at: u64) -> (usize, Option<u64>) {
        let mut trash = Trash::new();
        self.m.with(|m| m.shed(at, &mut trash))
    }

    // --- mapping -------------------------------------------------------------------------------

    /// Reserve a growing stack at a random place and return its top.
    pub fn stack(&self) -> Res<u64> {
        let top = self.m.with(|m| m.stack_top);
        let flags = MapFlags::FIXED | MapFlags::GROWSDOWN;
        self.map(top - STACK_START_SIZE, STACK_START_SIZE, Prot::RW, flags, Backing::Anon)?;
        Ok(top)
    }

    /// Before a system call that may add mappings. The list of them grows with the space locked, where nothing can
    /// be swapped out to make way for it. May sleep.
    pub fn make_way(&self) {
        let more = self.m.with(|m| m.map.lacks());
        if more > 0 {
            let _ = memcg::make_way(more, true);
        }
    }

    pub fn map(&self, hint: u64, len: u64, prot: Prot, flags: MapFlags, back: Backing) -> Res<u64> {
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let len = round_up(len).filter(|l| *l <= USER_END).ok_or(Errno::ENOMEM)?;
        let shared = flags.has(MapFlags::SHARED);
        let back = match back {
            Backing::Anon if shared => Back::Shm { obj: Shm::new(len / PAGE), off: 0 },
            Backing::Anon => Back::Anon,
            Backing::File { file, off, valid } => Back::File { file, off, valid, shared },
        };
        if flags.has(MapFlags::GROWSDOWN) && !matches!(back, Back::Anon) {
            return Err(Errno::EINVAL);
        }
        let mut trash = Trash::new();
        let (va, locked) =
            self.m.with(|m| m.map(hint, len, prot, flags, back, &mut trash).map(|va| (va, m.lock_new)))?;
        drop(trash);
        if flags.has(MapFlags::POPULATE) || locked {
            let _ = self.populate(va, len, None);
        }
        Ok(va)
    }

    pub fn unmap(&self, va: u64, len: u64) -> Res<()> {
        let end = user_range(va, len).filter(|e| *e > va).ok_or(Errno::EINVAL)?;
        let mut trash = Trash::new();
        self.m.with(|m| m.detach(va..end, &mut trash))
    }

    /// Changes everything up to the first hole or refusal, then reports it, as Linux does.
    pub fn protect(&self, va: u64, len: u64, prot: Prot) -> Res<()> {
        if !aligned(va) {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(());
        }
        let end = user_range(va, len).filter(|e| *e > va).ok_or(Errno::ENOMEM)?;
        self.m.with(|m| m.protect(va..end, prot))
    }

    /// For PROT_GROWSDOWN: the start of the growing mapping that contains `va`.
    pub fn grows_down_from(&self, va: u64) -> Option<u64> {
        self.m.with(|m| m.map.find(va).filter(|v| v.flags.grows_down).map(|v| v.start))
    }

    pub fn remap(&self, old: u64, old_len: u64, new_len: u64, flags: u32, new: u64) -> Res<u64> {
        const MAYMOVE: u32 = 1;
        const FIXED: u32 = 2;
        const DONTUNMAP: u32 = 4;
        let bad = Err(Errno::EINVAL);
        if flags & !7 != 0 || flags & (FIXED | DONTUNMAP) != 0 && flags & MAYMOVE == 0 || !aligned(old) {
            return bad;
        }
        let (Some(old_len), Some(new_len)) = (round_up(old_len), round_up(new_len)) else { return bad };
        if new_len == 0 || new_len > USER_END || flags & DONTUNMAP != 0 && old_len != new_len {
            return bad;
        }
        let fixed = flags & FIXED != 0;
        if fixed {
            let clash = |end: u64| old < end && new < old.saturating_add(old_len);
            match user_range(new, new_len) {
                Some(end) if !clash(end) && new >= USER_MIN => {}
                _ => return bad,
            }
        }
        let mut trash = Trash::new();
        self.m.with(|m| {
            let v = m.map.find(old).ok_or(Errno::EFAULT)?;
            let (v_end, shared) = (v.end, v.back.is_shared());
            let old_end = user_range(old, old_len).ok_or(Errno::EINVAL)?;
            if old_len == 0 && !shared {
                return bad;
            }
            let mut len = old_len;
            if new_len <= old_len && flags & DONTUNMAP == 0 {
                // Cutting the tail is all there is to shrinking in place, across any mappings.
                if fixed && old + new_len > v_end {
                    return Err(Errno::EFAULT);
                }
                m.detach(old + new_len..old_end, &mut trash)?;
                if !fixed {
                    return Ok(old);
                }
                len = new_len;
            }
            if old + len > v_end {
                return Err(Errno::EFAULT);
            }
            if !fixed && flags & DONTUNMAP == 0 && len != 0 && m.extend(old, old + len, new_len)? {
                return Ok(old);
            }
            if flags & MAYMOVE == 0 {
                return Err(Errno::ENOMEM);
            }
            let to = if fixed { new } else { m.place(new_len)? };
            m.shift(old..old + len, to, new_len, flags & DONTUNMAP != 0, &mut trash)?;
            Ok(to)
        })
    }

    /// Locks the range into memory or unlocks it. ENOMEM if there are holes in it or it would be more
    /// than allowed. Pages that are not there yet come with `populate`.
    pub fn lock(&self, va: u64, len: u64, on: bool) -> Res<()> {
        self.m.with(|m| {
            let r = va..va + len;
            if r.is_empty() {
                return Ok(());
            }
            if !m.map.covers(r.clone()) {
                return Err(Errno::ENOMEM);
            }
            if on {
                let new = m.map.overlapping(r.clone()).iter().filter(|v| !v.flags.locked);
                let new = new.map(|v| (v.end.min(r.end) - v.start.max(r.start)) / PAGE).sum();
                m.room_to_lock(new).map_err(|_| Errno::ENOMEM)?;
            }
            m.change(r, |v| v.flags.locked = on)
        })
    }

    /// The same for all there is (`now`) and all that will be mapped (`later`).
    pub fn lock_all(&self, now: Option<bool>, later: bool) -> Res<()> {
        self.m.with(|m| {
            if now == Some(true) {
                m.room_to_lock(m.pages - m.locked_pages()).map_err(|_| Errno::ENOMEM)?;
            }
            if let Some(on) = now {
                m.change(0..USER_END, |v| v.flags.locked = on)?;
            }
            m.lock_new = later;
            Ok(())
        })
    }

    pub fn msync(&self, va: u64, len: u64, flags: u32) -> Res<()> {
        const ASYNC: u32 = 1;
        const SYNC: u32 = 4;
        if flags & !7 != 0 || flags & (ASYNC | SYNC) == ASYNC | SYNC || !aligned(va) {
            return Err(Errno::EINVAL);
        }
        let end = round_up(len).and_then(|l| va.checked_add(l)).ok_or(Errno::ENOMEM)?;
        // The mapped frames are the cache itself, so there is nothing to carry over.
        self.walk(va..end, |v, _| {
            if let Back::File { file, shared: true, .. } = &v.back
                && flags & SYNC != 0
            {
                file.pages().fsync()?;
            }
            Ok(())
        })
    }

    /// Visit the mappings in a range one by one, without the lock; ENOMEM at the end if there
    /// were holes.
    fn walk(&self, r: Range<u64>, mut f: impl FnMut(Vma, Range<u64>) -> Res<()>) -> Res<()> {
        let (mut at, mut holes) = (r.start, false);
        while at < r.end {
            let Some(v) = self.m.with(|m| m.map.next(at).filter(|v| v.start < r.end).cloned()) else {
                return Err(Errno::ENOMEM);
            };
            holes |= v.start > at;
            let part = v.start.max(at)..v.end.min(r.end);
            at = part.end;
            f(v, part)?;
        }
        if holes { Err(Errno::ENOMEM) } else { Ok(()) }
    }

    pub fn advise(&self, va: u64, len: u64, advice: u32) -> Res<()> {
        let known = matches!(advice, 0..=4 | 8 | 10 | 11 | 14..=23);
        let end = round_up(len).and_then(|l| va.checked_add(l));
        let (true, true, Some(end)) = (known, aligned(va), end) else { return Err(Errno::EINVAL) };
        self.walk(va..end, |v, part| {
            let private_anon = matches!(v.back, Back::Anon);
            match advice {
                // Freeing lazily or at once is the same to a program that follows the rules.
                4 | 8 => {
                    if advice == 8 && !private_anon {
                        return Err(Errno::EINVAL);
                    }
                    let mut trash = Trash::new();
                    self.m.with(|m| m.zap(part, &mut trash))
                }
                10 => self.m.with(|m| m.set_flags(part, |f| f.dont_fork = true)),
                11 => self.m.with(|m| m.set_flags(part, |f| f.dont_fork = false)),
                18 if !private_anon => Err(Errno::EINVAL),
                18 => self.m.with(|m| m.set_flags(part, |f| f.wipe_on_fork = true)),
                19 => self.m.with(|m| m.set_flags(part, |f| f.wipe_on_fork = false)),
                22 => self.populate(part.start, part.end - part.start, Some(Access::Read)),
                23 => self.populate(part.start, part.end - part.start, Some(Access::Write)),
                _ => Ok(()),
            }
        })
    }

    /// Bring pages in ahead of use. Without `access`, writable private pages are made ready for
    /// writing and mappings without permissions are skipped.
    pub fn populate(&self, va: u64, len: u64, access: Option<Access>) -> Res<()> {
        self.walk(va..va + len, |v, part| {
            let how = access.unwrap_or(if v.prot.w() && !v.back.is_shared() { Access::Write } else { Access::Read });
            if access.is_none() && !v.prot.allows(how) {
                return Ok(());
            }
            for va in part.step_by(PAGE as usize) {
                self.fault(va, how).map_err(Fault::errno)?;
                if va.is_multiple_of(64 * PAGE) && proc::breathe() {
                    return Err(Errno::EINTR);
                }
            }
            Ok(())
        })
    }

    /// `populate` for everything, as far as it goes.
    pub fn populate_all(&self) {
        let _ = self.populate(0, USER_END, None);
    }

    /// Has every page that is on the swap disk brought back. EINTR after a signal.
    pub(super) fn bring_back(&self) -> Res<()> {
        let mut at = 0;
        while let Some(va) = self.m.with(|m| m.next_swapped(at)) {
            match self.satisfy(va, |m, spare| m.step_back(va, spare)) {
                // Those who are being killed need nothing any more, and what they have goes with them.
                Err(Fault::OOM) if self.condemned().is_none() => return Err(Errno::ENOMEM),
                Err(Fault::OOM) => return Ok(()),
                Err(_) => return Err(Errno::EIO),
                Ok(()) => {}
            }
            at = va + PAGE;
            if proc::breathe() {
                return Err(Errno::EINTR);
            }
        }
        Ok(())
    }

    /// Where the heap starts: at the first page after the program.
    pub fn set_brk(&self, end: u64) {
        let base = end.next_multiple_of(PAGE);
        self.m.with(|m| (m.brk_lo, m.brk) = (base, base));
    }

    /// Returns the new break, or the old one if it could not be moved.
    pub fn brk(&self, new: u64) -> u64 {
        let mut trash = Trash::new();
        let (old, new, locked) = self.m.with(|m| {
            let old = m.brk;
            let _ = m.move_brk(new, &mut trash);
            (old, m.brk, m.lock_new)
        });
        if locked && new > old {
            let from = old & !(PAGE - 1);
            let _ = self.populate(from, new.next_multiple_of(PAGE) - from, None);
        }
        new
    }

    /// Is every page of the range mapped?
    #[cfg(any(test, feature = "selftest"))]
    pub fn covers(&self, va: u64, len: u64) -> bool {
        self.m.with(|m| m.map.covers(va..va + len))
    }

    /// Is the page in memory? `None` if nothing is mapped there.
    pub fn resident(&self, va: u64) -> Option<bool> {
        self.m.with(|m| m.map.find(va).is_some().then(|| m.pt.get(va).0 & P != 0))
    }

    /// How many pages of `r` are in memory. Takes time for those, not for the size of the range.
    pub fn resident_in(&self, r: Range<u64>) -> u64 {
        let mut n = 0;
        self.m.with(|m| m.pt.for_each(r.start, r.end, |_, e| n += (e.0 & P != 0) as u64));
        n
    }

    // --- faults --------------------------------------------------------------------------------

    /// Make `access` to the page of `va` possible, or say why it is not.
    pub fn fault(&self, va: u64, access: Access) -> Result<(), Fault> {
        let va = va & !(PAGE - 1);
        if va >= USER_END {
            return Err(Fault::MAPERR);
        }
        self.satisfy(va, |m, spare| m.step(va, access, spare))
    }

    /// Gets what `step` asks for until it is done with the page at `va`.
    fn satisfy(&self, va: u64, step: impl Fn(&mut Inner, &mut Spare) -> Step) -> Result<(), Fault> {
        let mut spare = Spare::default();
        loop {
            match self.m.with(|m| step(m, &mut spare)) {
                Step::Done => return Ok(()),
                Step::Fail(f) => return Err(f),
                Step::Frame => spare.fetch(false)?,
                Step::Zeros => spare.fetch(true)?,
                Step::Table => reserve::room_for_tables()?,
                Step::Page(w) => self.fetch(va, &w, &mut spare)?,
                Step::Swap(w) => {
                    let f = spare.take().map_or_else(user_frame, Ok)?;
                    w.read(&f, self.id).map_err(|_| Fault::BUS)?;
                    spare.held = Some(f);
                }
                Step::Coming(slot) => swap::wait_for(slot),
            }
        }
    }

    /// Bring in one file page. The caller looks again afterwards, so losing a race is harmless.
    fn fetch(&self, va: u64, w: &Want, spare: &mut Spare) -> Result<(), Fault> {
        if w.how == How::Direct {
            return self.fetch_direct(va, w);
        }
        let mut own = match w.how {
            How::Copy { .. } => Some(spare.take().map_or_else(user_frame, Ok)?),
            _ => None,
        };
        let page = match w.inode.page(w.idx) {
            Ok(p) => p,
            Err(Errno::ENOMEM) => return relieve(false),
            Err(_) => return Err(Fault::BUS),
        };
        let (f, state) = match (w.how, page) {
            // A shared mapping must see later writes to the hole, so the hole needs a real page.
            (How::Share { state: SHARED }, None) => return self.fetch_direct(va, w),
            (How::Share { state }, page) => (page.unwrap_or_else(frame::zero_page), state),
            (How::Copy { keep }, page) => {
                let mine = own.take().expect("allocated above");
                match page {
                    Some(p) => fill(&mine, &p, keep),
                    None => wipe(&mine),
                }
                (mine, OWN)
            }
            (How::Direct, _) => unreachable!("handled above"),
        };
        if self.m.with(|m| m.settle(va, w, f, state)).is_err() {
            return reserve::room_for_tables();
        }
        if state != OWN {
            self.fetch_around(va, w, state);
        }
        Ok(())
    }

    fn fetch_direct(&self, va: u64, w: &Want) -> Result<(), Fault> {
        let f = match w.inode.map_shared(w.idx) {
            Ok(f) => f,
            Err(Errno::ENOMEM) => return relieve(false),
            Err(_) => return Err(Fault::BUS),
        };
        let r = self.m.with(|m| m.settle(va, w, f.clone(), SHARED | DIRECT));
        if !matches!(r, Ok(true)) {
            w.inode.unmap_shared(w.idx, &f);
        }
        if r.is_err() { reserve::room_for_tables() } else { Ok(()) }
    }

    /// Map the neighbours of a page that was just read.
    fn fetch_around(&self, va: u64, w: &Want, state: u64) {
        if !reserve::is_plenty() {
            return;
        }
        for at in w.around.clone().step_by(PAGE as usize) {
            match self.m.with(|m| (m.seq == w.seq).then(|| m.pt.get(at).0 == 0)) {
                Some(true) => {}
                Some(false) => continue,
                None => return,
            }
            match w.inode.page(w.idx.wrapping_add((at / PAGE).wrapping_sub(va / PAGE))) {
                Ok(Some(f)) => {
                    if !matches!(self.m.with(|m| m.settle(at, w, f, state)), Ok(true)) {
                        return;
                    }
                }
                Ok(None) => {}
                Err(_) => return,
            }
        }
    }

    pub fn args(&self) -> ArgSpan {
        self.args.get()
    }

    pub fn set_args(&self, span: ArgSpan) {
        self.args.set(span);
    }

    // --- fork ----------------------------------------------------------------------------------

    /// A copy that shares every private page until one side writes to it.
    pub fn fork(&self) -> Res<Arc<Space>> {
        for _ in 0..3 {
            let (lim, top, base, rss) = self.m.with(|m| (m.lim, m.stack_top, m.base, m.rss));
            reserve::make_room(rss as usize / 256)?;
            let id = SPACES.with(|r| {
                r.next += 1;
                r.next
            });
            let mut child = Some(Inner::new(id, self.family, lim, top, base)?);
            // The child is registered before the parent is unlocked. So when a file is cut,
            // `truncated` finds the page in the parent before it was copied, or finds the child.
            let done = self.m.with(|p| {
                p.copy_into(child.as_mut().unwrap())?;
                Ok(Space::register(child.take().unwrap()))
            });
            match done {
                Ok(child) => {
                    child.set_args(self.args());
                    return Ok(child);
                }
                Err(Errno::ENOMEM) => drop(child),
                Err(e) => return Err(e),
            }
            relieve(true).map_err(Fault::errno)?;
        }
        Err(Errno::ENOMEM)
    }

    // --- looking in ----------------------------------------------------------------------------

    /// The frame behind `va` with a reference held, faulting it in first if need be. For `write`
    /// it is a frame that stores may go to; it stays so until the pin is dropped (see `copy_into`).
    pub fn pin(&self, va: u64, write: bool) -> Res<Frame> {
        let access = if write { Access::Write } else { Access::Read };
        if va >= USER_END {
            return Err(Errno::EFAULT);
        }
        let need = if write { P | U | W } else { P | U };
        loop {
            let e = self.m.with(|m| {
                let e = m.pt.get(va & !(PAGE - 1));
                (e.0 & need == need).then(|| Frame::clone(&peek(e)))
            });
            match e {
                Some(f) => return Ok(f),
                None => self.fault(va, access).map_err(Fault::errno)?,
            }
        }
    }

    /// The aligned word at `va` in one piece, or `None` if its page has to be brought in first.
    /// Neither sleeps nor faults.
    pub fn word(&self, va: u64) -> Option<u32> {
        self.m.with(|m| {
            let e = m.pt.get(va & !(PAGE - 1));
            // SAFETY: the entry holds a reference as long as `m` is locked, and `va` is aligned,
            // so the word lies inside the frame. User code writes it at the same time, hence the
            // atomic access.
            (e.0 & (P | U) == P | U)
                .then(|| unsafe { &*peek(e).ptr().add((va % PAGE) as usize).cast::<AtomicU32>() }.load(SeqCst))
        })
    }

    /// A name for the memory word at `va` that is equal exactly where the memory is the same.
    pub fn key(&self, va: u64) -> Res<Key> {
        self.m.with(|m| {
            let v = m.map.find(va).ok_or(Errno::EFAULT)?;
            Ok(match &v.back {
                Back::Shm { obj, off } => Key::Shm(obj.id, off + (va - v.start)),
                Back::File { file, off, shared: true, .. } => Key::File(file.id, off + (va - v.start)),
                _ => self.private_key(va),
            })
        })
    }

    /// The same for memory that is known to belong to this space alone.
    pub fn private_key(&self, va: u64) -> Key {
        Key::Private(self.id, va)
    }

    pub fn stats(&self) -> SpaceStats {
        self.m.with(|m| {
            let locked = m.locked_pages();
            let mut s = SpaceStats { size: m.pages, rss: m.rss, swapped: m.swapped, locked, data: m.data, ..Default::default() };
            let Inner { pt, map, .. } = m;
            for v in map.iter() {
                if !matches!(v.back, Back::Anon) {
                    pt.for_each(v.start, v.end, |_, e| s.shared += u64::from(state(*e) != OWN));
                }
                if v.flags.grows_down {
                    s.stack += v.pages();
                } else if v.prot.x() {
                    s.text += v.pages();
                }
            }
            s
        })
    }

    pub fn maps(&self) -> Res<Vec<MapInfo>> {
        self.m.with(|m| {
            let mut out = Vec::new();
            out.try_reserve_exact(m.map.len()).map_err(|_| Errno::ENOMEM)?;
            for v in m.map.iter() {
                let (off, file, kind) = match &v.back {
                    Back::File { file, off, .. } => (*off, Some(file.clone()), MapKind::File),
                    Back::Shm { off, .. } => (*off, None, MapKind::Anon),
                    Back::Anon if v.start < m.brk && v.end > m.brk_lo => (0, None, MapKind::Heap),
                    Back::Anon if v.start < m.stack_top && v.end >= m.stack_top => (0, None, MapKind::Stack),
                    Back::Anon => (0, None, MapKind::Anon),
                };
                let shared = v.back.is_shared();
                out.push(MapInfo { start: v.start, end: v.end, prot: v.prot, shared, off, file, kind });
            }
            Ok(out)
        })
    }
}

impl Drop for Space {
    /// May sleep, but only if nobody ever entered and writable shared file pages are mapped.
    fn drop(&mut self) {
        SPACES.with(|r| r.live.remove(&self.id));
        if !self.m.with(|m| m.closed) {
            self.clear();
        }
    }
}

/// End of a page-aligned user range, or None if it does not lie in user space.
fn user_range(va: u64, len: u64) -> Option<u64> {
    let end = va.checked_add(round_up(len)?)?;
    (aligned(va) && end <= USER_END).then_some(end)
}

impl Drop for Inner {
    /// For copies that were never finished. Otherwise there is nothing left to do here.
    fn drop(&mut self) {
        self.empty();
    }
}

impl Inner {
    fn new(id: usize, family: u32, lim: Limits, stack_top: u64, base: u64) -> Res<Inner> {
        Ok(Inner {
            id,
            family,
            pt: PageTable::new().ok_or(Errno::ENOMEM)?,
            presence: Arc::new(Presence { cpus: AtomicU64::new(0), users: AtomicUsize::new(0) }),
            closed: false,
            doomed: false,
            map: Map::new(),
            seq: 0,
            brk_lo: 0,
            brk: 0,
            base,
            stack_top,
            lim,
            pages: 0,
            data: 0,
            rss: 0,
            swapped: 0,
            lock_new: false,
            _paid: Charge::now(size_of::<Space>(), Kind::Slab)?,
        })
    }

    /// Lets go of every page and hands out the mappings. Pages counted by `map_shared` must be
    /// gone already.
    fn empty(&mut self) -> Map {
        self.pt.for_each(0, USER_END, |_, e| discard(core::mem::replace(e, Pte(0))));
        self.pt.free_tables();
        (self.pages, self.data, self.rss, self.swapped) = (0, 0, 0, 0);
        core::mem::replace(&mut self.map, Map::new())
    }

    fn tally(&mut self, v: &Vma, add: bool) {
        let (p, d) = (v.pages(), if v.is_data() { v.pages() } else { 0 });
        if add {
            (self.pages, self.data) = (self.pages + p, self.data + d);
        } else {
            (self.pages, self.data) = (self.pages - p, self.data - d);
        }
    }

    /// May the space grow by so many pages in total and of private writable data?
    fn room(&self, pages: u64, data: u64) -> Res<()> {
        let over = |now: u64, more: u64, lim: u64| more > 0 && now.saturating_add(more).saturating_mul(PAGE) > lim;
        if over(self.pages, pages, self.lim.as_) || over(self.data, data, self.lim.data) {
            return Err(Errno::ENOMEM);
        }
        Ok(())
    }

    fn locked_pages(&self) -> u64 {
        self.map.iter().filter(|v| v.flags.locked).map(Vma::pages).sum()
    }

    /// May so many more pages be locked into memory?
    fn room_to_lock(&self, more: u64) -> Res<()> {
        let fits = self.lim.locked == u64::MAX
            || more == 0
            || (self.locked_pages() + more).saturating_mul(PAGE) <= self.lim.locked;
        if fits { Ok(()) } else { Err(Errno::EAGAIN) }
    }

    /// A free place for `len` bytes: downwards from the base, or above it if all is full.
    fn place(&self, len: u64) -> Res<u64> {
        self.map
            .gap_down(len, USER_MIN..self.base)
            .or_else(|| self.map.gap_down(len, self.base..USER_END))
            .ok_or(Errno::ENOMEM)
    }

    fn map(&mut self, hint: u64, len: u64, prot: Prot, flags: MapFlags, back: Back, trash: &mut Trash) -> Res<u64> {
        let va = if flags.has(MapFlags::FIXED | MapFlags::NOREPLACE) {
            if !aligned(hint) {
                return Err(Errno::EINVAL);
            }
            user_range(hint, len).ok_or(Errno::ENOMEM)?;
            if hint < USER_MIN {
                return Err(Errno::EPERM);
            }
            if flags.has(MapFlags::NOREPLACE) && !self.map.is_free(hint..hint + len) {
                return Err(Errno::EEXIST);
            }
            hint
        } else {
            let hint = hint & !(PAGE - 1);
            if flags.has(MapFlags::LOW32) {
                self.map.gap_down(len, 0x4000_0000..0x8000_0000).ok_or(Errno::ENOMEM)?
            } else if hint >= USER_MIN && user_range(hint, len).is_some_and(|end| self.map.fits(hint..end)) {
                hint
            } else {
                self.place(len)?
            }
        };
        let r = va..va + len;
        let vflags = VmaFlags {
            grows_down: flags.has(MapFlags::GROWSDOWN),
            never_write: flags.has(MapFlags::RDONLY_FD) && back.is_shared(),
            locked: flags.has(MapFlags::LOCKED) || self.lock_new,
            ..Default::default()
        };
        let v = Vma { start: r.start, end: r.end, prot, flags: vflags, back };
        // Pages that are about to be replaced do not count twice.
        let (mut old, mut old_data) = (0, 0);
        for o in self.map.overlapping(r.clone()) {
            let n = (o.end.min(r.end) - o.start.max(r.start)) / PAGE;
            old += n;
            old_data += if o.is_data() { n } else { 0 };
        }
        let data = if v.is_data() { v.pages() } else { 0 };
        self.room(v.pages() - old, data.saturating_sub(old_data))?;
        if data > most_pages() && !flags.has(MapFlags::NORESERVE) {
            return Err(Errno::ENOMEM);
        }
        if v.flags.locked {
            self.room_to_lock(v.pages())?;
        }
        self.map.reserve(3)?;
        // The page tables will be needed again in a moment.
        self.detach_pages(r, trash)?;
        self.tally(&v, true);
        self.map.insert(v);
        self.seq += 1;
        Ok(va)
    }

    /// Remove every page in the range from the page table, keeping the mappings.
    /// Fails before changing anything.
    fn zap(&mut self, r: Range<u64>, trash: &mut Trash) -> Res<()> {
        let Inner { pt, map, rss, swapped, .. } = self;
        let clip = |v: &Vma| (v.start.max(r.start), v.end.min(r.end));
        let mut direct = 0;
        for v in map.overlapping(r.clone()) {
            if let Back::File { shared: true, .. } = v.back {
                let (from, to) = clip(v);
                pt.for_each(from, to, |_, e| direct += usize::from(e.0 & DIRECT != 0));
            }
        }
        trash.direct.try_reserve(direct).map_err(|_| Errno::ENOMEM)?;
        // First nobody can reach the pages any more, and only then they are let go. In between the
        // entries remember them: an entry without P means nothing to the processor.
        let private = self.presence.is_private();
        if !private {
            let (mut any, mut here) = (false, false);
            pt.for_each(r.start, r.end, |_, e| {
                here |= e.0 & P != 0;
                e.0 &= !P;
                any = true;
            });
            if !any {
                return Ok(());
            }
            if here {
                self.presence.shoot(r.clone());
            }
        }
        let (mut gone, mut away) = (0, 0);
        for v in map.overlapping(r.clone()) {
            let (from, to) = clip(v);
            pt.for_each(from, to, |va, e| {
                let old = core::mem::replace(e, Pte(0));
                *if old.slot().is_some() { &mut away } else { &mut gone } += 1;
                match &v.back {
                    Back::File { file, off, .. } if old.0 & DIRECT != 0 => {
                        trash.direct.push((file.pages().clone(), (off + (va - v.start)) / PAGE, take(old)));
                    }
                    _ => discard(old),
                }
            });
        }
        *rss -= gone;
        *swapped -= away;
        if private && gone > 0 {
            self.presence.shoot(r); // just this processor, if any
        }
        Ok(())
    }

    /// Unmap a range. Fails before changing anything.
    fn detach(&mut self, r: Range<u64>, trash: &mut Trash) -> Res<()> {
        self.detach_pages(r.clone(), trash)?;
        self.free_empty(r);
        Ok(())
    }

    fn free_empty(&mut self, r: Range<u64>) {
        self.pt.free_empty(r.start, r.end, || self.presence.shoot_tables());
    }

    /// Like `detach`, but keeps the page tables, though they may be empty.
    fn detach_pages(&mut self, r: Range<u64>, trash: &mut Trash) -> Res<()> {
        let n = self.map.overlapping(r.clone()).len();
        if n == 0 || r.is_empty() {
            return Ok(());
        }
        self.map.reserve(2)?;
        trash.maps.try_reserve(n).map_err(|_| Errno::ENOMEM)?;
        self.zap(r.clone(), trash)?;
        self.map.split(r.start);
        self.map.split(r.end);
        let first = trash.maps.len();
        trash.maps.extend(self.map.drain(r.clone()));
        for v in &trash.maps[first..] {
            self.tally(v, false);
        }
        self.seq += 1;
        Ok(())
    }

    fn protect(&mut self, r: Range<u64>, prot: Prot) -> Res<()> {
        let (mut at, mut less) = (r.start, false);
        let done = loop {
            if at >= r.end {
                break Ok(());
            }
            match self.protect_one(at..r.end, prot, &mut less) {
                Ok(end) => at = end,
                Err(e) => break Err(e),
            }
        };
        if less {
            self.presence.shoot(r.start..at);
        } else if self.presence.cpus.load(Relaxed) & tlb::this_cpu() != 0 {
            // New rights need not be announced: whoever does not know of them yet faults, finds
            // the entry in order, and tries again. We save ourselves that.
            tlb::forget(r.start, at);
        }
        done
    }

    /// The part of `r` that lies in its first mapping. Returns where that ends. `less` is set if
    /// some page has lost a right.
    fn protect_one(&mut self, r: Range<u64>, prot: Prot, less: &mut bool) -> Res<u64> {
        let v = self.map.find(r.start).ok_or(Errno::ENOMEM)?;
        let part = r.start..v.end.min(r.end);
        if v.prot == prot {
            return Ok(part.end);
        }
        if prot.w() && v.flags.never_write {
            return Err(Errno::EACCES);
        }
        if prot.x()
            && let Back::File { file, .. } = &v.back
            && file.mount.has(NOEXEC)
        {
            return Err(Errno::EACCES);
        }
        let after = Vma { prot, ..v.clone() }.is_data();
        if after && !v.is_data() {
            self.room(0, (part.end - part.start) / PAGE)?;
        }
        self.change(part.clone(), |v| v.prot = prot)?;
        self.pt.for_each(part.start, part.end, |_, e| {
            if e.0 & P == 0 {
                return; // swapped out; it gets its rights when it comes back
            }
            let new = entry(e.0 & PA, prot, state(*e));
            *less |= e.0 & !new.0 & (W | U) != 0 || new.0 & !e.0 & NX != 0;
            *e = new;
        });
        Ok(part.end)
    }

    /// Change the description of one part of a mapping.
    fn change(&mut self, r: Range<u64>, mut f: impl FnMut(&mut Vma)) -> Res<()> {
        self.map.reserve(2)?;
        self.map.split(r.start);
        self.map.split(r.end);
        let data = &mut self.data;
        self.map.update(r, |v| {
            *data -= if v.is_data() { v.pages() } else { 0 };
            f(v);
            *data += if v.is_data() { v.pages() } else { 0 };
        });
        self.seq += 1;
        Ok(())
    }

    fn set_flags(&mut self, r: Range<u64>, mut f: impl FnMut(&mut VmaFlags)) -> Res<()> {
        // The mapping was looked up under an earlier borrow; only touch what is still there.
        if self.map.is_free(r.clone()) {
            return Ok(());
        }
        self.change(r, |v| f(&mut v.flags))
    }

    /// Grow the mapping that ends at `end` in place, so that `start` has `len` bytes after it.
    /// `Ok(false)` if there is something in the way.
    fn extend(&mut self, start: u64, end: u64, len: u64) -> Res<bool> {
        let Some(v) = self.map.find(start) else { return Err(Errno::EFAULT) };
        let more = match user_range(start, len) {
            Some(e) if v.end == end && e > end && self.map.is_free(end..e) => end..e,
            _ => return Ok(false),
        };
        let v = Vma { start: more.start, end: more.end, back: v.back.advance(end - v.start), ..v.clone() };
        self.room(v.pages(), if v.is_data() { v.pages() } else { 0 })?;
        if v.flags.locked {
            self.room_to_lock(v.pages())?;
        }
        self.map.reserve(1)?;
        self.tally(&v, true);
        self.map.insert(v);
        self.seq += 1;
        Ok(true)
    }

    /// Move the pages of `from` (part of one mapping) to a new mapping of `len` bytes at `to`.
    fn shift(&mut self, from: Range<u64>, to: u64, len: u64, keep: bool, trash: &mut Trash) -> Res<()> {
        let v = self.map.find(from.start).ok_or(Errno::EFAULT)?;
        let back = v.back.advance(from.start - v.start);
        let mut n = Vma { start: to, end: to + len, back, ..v.clone() };
        n.flags.grows_down = false;
        let size = if keep { 0 } else { from.end - from.start } / PAGE;
        let more = n.pages().saturating_sub(size);
        self.room(more, if n.is_data() { more } else { 0 })?;
        if n.flags.locked {
            self.room_to_lock(more)?;
        }
        self.detach(to..to + len, trash)?;
        // With these in hand nothing after the move can fail.
        self.map.reserve(3)?;
        trash.maps.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        if !self.carry(from.clone(), to) {
            return Err(Errno::ENOMEM);
        }
        // Until here a store through the old address still reached the page, which is harmless.
        self.presence.shoot(from.clone());
        self.rehome(to..to + (from.end - from.start).min(len));
        self.tally(&n, true);
        self.map.insert(n);
        self.seq += 1;
        if !keep {
            self.detach(from, trash)?;
        }
        Ok(())
    }

    /// Notes where pages are now that have been moved and belong to this space alone. What others
    /// have, too, is still where it was for them.
    fn rehome(&mut self, r: Range<u64>) {
        let Inner { pt, id, family, .. } = self;
        pt.for_each(r.start, r.end, |va, e| {
            if e.0 & P != 0 && state(*e) == OWN {
                peek(*e).set_home(Home { family: *family, va }, *id);
            }
        });
    }

    /// Move page table entries; on failure everything is back where it was.
    fn carry(&mut self, from: Range<u64>, to: u64) -> bool {
        const BATCH: usize = 64;
        let mut at = from.start;
        while at < from.end {
            let part = at..from.end.min(at + BATCH as u64 * PAGE);
            let mut got = [(0, Pte(0)); BATCH];
            let mut n = 0;
            self.pt.for_each(part.start, part.end, |va, e| {
                got[n] = (va, core::mem::replace(e, Pte(0)));
                n += 1;
            });
            for i in 0..n {
                let (va, e) = got[i];
                if self.pt.set(va - from.start + to, e).is_err() {
                    // The old tables are all still there, so putting entries back cannot fail.
                    for (va, e) in &got[i..n] {
                        let _ = self.pt.set(*va, *e);
                    }
                    self.uncarry(from.start, to, va);
                    return false;
                }
            }
            at = part.end;
        }
        true
    }

    fn uncarry(&mut self, from: u64, to: u64, end: u64) {
        for va in (from..end).step_by(PAGE as usize) {
            let e = self.pt.clear(va - from + to);
            if e.0 != 0 {
                let _ = self.pt.set(va, e);
            }
        }
        // Other processors may have looked at the new place already.
        self.presence.shoot(to..to + (end - from));
        self.free_empty(to..to + (end - from));
    }

    fn move_brk(&mut self, new: u64, trash: &mut Trash) -> Res<()> {
        let no = Err(Errno::ENOMEM);
        if new < self.brk_lo || new > USER_END || new - self.brk_lo > self.lim.data {
            return no;
        }
        let (Some(old_end), Some(new_end)) = (round_up(self.brk), round_up(new)) else { return no };
        if new_end < old_end {
            self.detach(new_end..old_end, trash)?;
        } else if new_end > old_end {
            // One more page must be free, so that the heap never touches its neighbour.
            if new_end + PAGE > USER_END || !self.map.is_free(old_end..new_end + PAGE) {
                return no;
            }
            let flags = VmaFlags { locked: self.lock_new, ..Default::default() };
            let v = Vma { start: old_end, end: new_end, prot: Prot::RW, flags, back: Back::Anon };
            self.room(v.pages(), v.pages())?;
            if v.pages() > most_pages() || flags.locked && self.room_to_lock(v.pages()).is_err() {
                return no;
            }
            self.map.reserve(1)?;
            self.tally(&v, true);
            self.map.insert(v);
            self.seq += 1;
        }
        self.brk = new;
        Ok(())
    }

    /// Let the stack above `va` grow down to it.
    fn grow_stack(&mut self, va: u64) -> Result<(), Fault> {
        let v = self.map.next(va).filter(|v| v.flags.grows_down).ok_or(Fault::MAPERR)?;
        let (start, end, locked) = (v.start, v.end, v.flags.locked);
        let near = |b: &Vma| b.prot != Prot::NONE && !b.flags.grows_down && va - b.end < STACK_GAP;
        if va < USER_MIN || end - va > self.lim.stack || self.map.below(va).is_some_and(near) {
            return Err(Fault::MAPERR);
        }
        let more = (start - va) / PAGE;
        self.room(more, 0).map_err(|_| Fault::MAPERR)?;
        if locked {
            self.room_to_lock(more).map_err(|_| Fault::MAPERR)?;
        }
        self.map.grow_down(start, va);
        self.pages += more;
        self.seq += 1;
        Ok(())
    }

    /// Do as much of a fault as is possible without sleeping.
    fn step(&mut self, va: u64, access: Access, spare: &mut Spare) -> Step {
        if self.closed {
            return Step::Fail(Fault::MAPERR);
        }
        if self.doomed {
            return Step::Fail(Fault::OOM);
        }
        if self.map.find(va).is_none()
            && let Err(f) = self.grow_stack(va)
        {
            return Step::Fail(f);
        }
        let Some(v) = self.map.find(va) else { return Step::Fail(Fault::MAPERR) };
        if !v.prot.allows(access) {
            return Step::Fail(Fault::ACCERR);
        }
        let (prot, pos, write) = (v.prot, va - v.start, access == Access::Write);
        let e = self.pt.get(va);
        if e.0 & P != 0 {
            if !write || e.0 & W != 0 {
                paging::flush(va); // another thread brought it in, or our TLB is behind
                return Step::Done;
            }
            if e.0 & COW != 0 {
                return self.unshare(va, e, prot, spare);
            }
        }
        if let Some(slot) = e.slot() {
            return self.swap_in(va, slot, prot, write, spare);
        }
        let (f, state) = match &v.back {
            Back::File { file, off, valid, shared } if *shared || pos < *valid => {
                let keep = (valid - pos).min(PAGE);
                let how = match (shared, write) {
                    (true, true) => How::Direct,
                    (true, false) => How::Share { state: SHARED },
                    (false, false) if keep == PAGE => How::Share { state: COW },
                    (false, _) => How::Copy { keep: keep as usize },
                };
                let window = va & !(FAULT_AROUND * PAGE - 1);
                let whole = v.start.saturating_add(valid & !(PAGE - 1)).min(v.end);
                let around = window.max(v.start)..(window + FAULT_AROUND * PAGE).min(whole);
                let (inode, idx) = (file.pages().clone(), (off + pos) / PAGE);
                // Before the page is looked up: a cut in between shows as another number.
                let epoch = inode.epoch();
                return self.step_file(va, prot, Want { inode, idx, how, seq: self.seq, epoch, around }, spare);
            }
            Back::Shm { obj, off } => {
                let new = || spare.take_zeros().inspect(|f| memcg::recast(f, Kind::Shmem));
                match obj.page((off + pos) / PAGE, new) {
                    Err(()) => return Step::Fail(Fault::BUS),
                    Ok(Some(f)) => (f, SHARED | DIRECT),
                    Ok(None) => return Step::Zeros,
                }
            }
            _ if !write => (frame::zero_page(), COW),
            _ => {
                let Some(f) = spare.take_zeros() else { return Step::Zeros };
                (f, OWN)
            }
        };
        match self.install(va, f, prot, state) {
            Ok(()) => Step::Done,
            Err(paging::NoMem) => Step::Table,
        }
    }

    /// A fault on a file page. If the file has it at hand, that is the end of it. `Inode::cached`
    /// may be believed without further checks while `m` is locked: whoever cuts the file empties
    /// its index first and comes to us afterwards.
    fn step_file(&mut self, va: u64, prot: Prot, w: Want, spare: &mut Spare) -> Step {
        let done = match w.how {
            How::Direct => return Step::Page(w), // has to be counted, which may sleep
            How::Share { state } => match w.inode.cached(w.idx) {
                Some(f) => self.put_cached(va, prot, f, state).map(|()| self.put_around(va, prot, &w, state)),
                None => return Step::Page(w),
            },
            How::Copy { keep } => match w.inode.cached(w.idx) {
                Some(from) => {
                    let Some(f) = spare.take() else { return Step::Frame };
                    fill(&f, &from, keep);
                    self.put_cached(va, prot, f, OWN)
                }
                None => return Step::Page(w),
            },
        };
        match done {
            Ok(()) => Step::Done,
            Err(paging::NoMem) => Step::Table,
        }
    }

    /// Installs a page unless there is one already that serves as well.
    fn put_cached(&mut self, va: u64, prot: Prot, f: Frame, st: u64) -> Result<(), paging::NoMem> {
        if self.may_replace(va, st) { self.install(va, f, prot, st) } else { Ok(()) }
    }

    fn put_around(&mut self, va: u64, prot: Prot, w: &Want, state: u64) {
        if !reserve::is_plenty() {
            return;
        }
        for at in w.around.clone().step_by(PAGE as usize) {
            if self.pt.get(at).0 == 0
                && let Some(f) = w.inode.cached(w.idx.wrapping_add((at / PAGE).wrapping_sub(va / PAGE)))
                && self.install(at, f, prot, state).is_err()
            {
                return;
            }
        }
    }

    /// A store to a frame that others may hold.
    fn unshare(&mut self, va: u64, e: Pte, prot: Prot, spare: &mut Spare) -> Step {
        let old = peek(e);
        // A page that comes from a file and that nobody pays for is not to be had for nothing.
        let paid = memcg::group_of(&old) != 0 || !memcg::is_grouped();
        if paid && if swap::slot_of(&old).is_none() { old.refs() == 1 } else { swap::claim(&old, 1, false) } {
            // Everyone else has let go, so it is ours without a copy. Nobody can take hold of it
            // again meanwhile: the way to it leads through this entry, or did through the swap
            // cache until `claim` took it out.
            old.set_home(Home { family: self.family, va }, self.id);
            let _ = self.pt.set(va, entry(e.0 & PA, prot, OWN));
            paging::flush(va);
            return Step::Done;
        }
        let Some(f) = spare.take() else { return Step::Frame };
        fill(&f, &old, PAGE as usize);
        match self.install(va, f, prot, OWN) {
            Ok(()) => Step::Done,
            Err(paging::NoMem) => Step::Table,
        }
    }

    /// Brings a page back from the swap disk, whether the program may use it now or not.
    fn step_back(&mut self, va: u64, spare: &mut Spare) -> Step {
        if self.doomed {
            return Step::Fail(Fault::OOM);
        }
        let found = self.map.find(va).filter(|_| !self.closed).map(|v| v.prot);
        match (found, self.pt.get(va).slot()) {
            (Some(prot), Some(slot)) => self.swap_in(va, slot, prot, false, spare),
            _ => Step::Done, // gone meanwhile
        }
    }

    /// A fault on a page that is on the swap disk, or was.
    fn swap_in(&mut self, va: u64, slot: u32, prot: Prot, write: bool, spare: &mut Spare) -> Step {
        let held = spare.held.take();
        let f = match swap::look(slot) {
            Whereabouts::Here(f) => f,
            Whereabouts::Coming => return Step::Coming(slot),
            Whereabouts::Away => {
                return match self.wanted(va, slot) {
                    Some(w) => Step::Swap(w),
                    None => Step::Fail(Fault::OOM),
                };
            }
        };
        drop(held); // the cache has it, or it was not needed
        let done = if (write || swap::is_tight()) && swap::claim(&f, 1, true) {
            self.install(va, f, prot, OWN)
        } else if !write {
            // As long as nobody writes to it, the copy on the disk stays good, and the page can go
            // again without being written.
            self.install(va, f, prot, COW)
        } else {
            let Some(mine) = spare.take() else {
                spare.held = Some(f);
                return Step::Frame;
            };
            fill(&mine, &f, PAGE as usize);
            drop(f);
            self.install(va, mine, prot, OWN)
        };
        match done {
            Ok(()) => Step::Done,
            Err(paging::NoMem) => Step::Table,
        }
    }

    /// What to read for a fault on a page in `slot`: it, and those next to it that went out together
    /// with it.
    fn wanted(&self, va: u64, slot: u32) -> Option<Wanted> {
        let window = va & !(AROUND as u64 * PAGE - 1);
        let (lo, hi) = self.map.find(va).map_or((va, va + PAGE), |v| {
            (window.max(v.start), (window + AROUND as u64 * PAGE).min(v.end))
        });
        let (mut first, mut end) = (va, va + PAGE);
        if reserve::has_room(AROUND) {
            let goes_with = |at: u64| {
                self.pt.get(at).slot().is_some_and(|s| s as u64 + va / PAGE == slot as u64 + at / PAGE)
            };
            while first > lo && goes_with(first - PAGE) {
                first -= PAGE;
            }
            while end < hi && goes_with(end) {
                end += PAGE;
            }
        }
        let (main, len) = ((va - first) / PAGE, (end - first) / PAGE);
        Wanted::new(slot - main as u32, len as usize, main as usize, Home { family: self.family, va })
    }

    /// Put a frame in place, giving back what was there.
    fn install(&mut self, va: u64, f: Frame, prot: Prot, state: u64) -> Result<(), paging::NoMem> {
        let e = entry(f.pa(), prot, state);
        if state == OWN {
            f.set_home(Home { family: self.family, va }, self.id);
        }
        let old = self.pt.get(va);
        debug_assert!(old.0 & DIRECT == 0, "a counted shared page was replaced");
        if let Some(slot) = old.slot() {
            self.pt.set(va, e)?; // cannot fail, for the table is there
            let _ = f.into_pa();
            (self.rss, self.swapped) = (self.rss + 1, self.swapped - 1);
            swap::release(slot);
            return Ok(());
        }
        if old.0 != 0 && old.0 & PA != f.pa() {
            // Another frame. One thread must not see what is written to the new one while another
            // still reads the old one, so there is a moment without any.
            self.pt.clear(va);
            self.presence.shoot(va..va + PAGE);
        }
        self.pt.set(va, e)?; // fails only if there was no table, and so no old entry either
        let _ = f.into_pa(); // the entry holds the reference now
        if old.0 == 0 {
            self.rss += 1;
        } else {
            paging::flush(va);
            swap::let_go(take(old));
        }
        Ok(())
    }

    /// Only a better page may take the place of another: a private copy that of the shared
    /// original, a counted shared page that of an uncounted one.
    fn may_replace(&self, va: u64, st: u64) -> bool {
        let old = self.pt.get(va);
        old.0 == 0
            || match st {
                OWN => state(old) == COW,
                s if s & DIRECT != 0 => state(old) == SHARED,
                _ => false,
            }
    }

    /// Install a page that was fetched without the lock, if it is still wanted.
    fn settle(&mut self, va: u64, w: &Want, f: Frame, st: u64) -> Result<bool, paging::NoMem> {
        if self.seq != w.seq || w.inode.epoch() != w.epoch {
            return Ok(false);
        }
        let Some(prot) = self.map.find(va).map(|v| v.prot) else { return Ok(false) };
        if !self.may_replace(va, st) {
            return Ok(false);
        }
        self.install(va, f, prot, st).map(|()| true)
    }

    fn copy_into(&mut self, c: &mut Inner) -> Res<()> {
        c.map.reserve(self.map.len())?;
        (c.brk_lo, c.brk) = (self.brk_lo, self.brk);
        let Inner { pt, map, presence, .. } = self;
        let (mut r, mut less) = (Ok(()), false);
        for v in map.iter().filter(|v| !v.flags.dont_fork) {
            c.tally(v, true);
            // Locks are not inherited.
            c.map.insert(Vma { flags: VmaFlags { locked: false, ..v.flags }, ..v.clone() });
            // Shared pages come back from their object when the child touches them.
            if v.flags.wipe_on_fork || v.back.is_shared() {
                continue;
            }
            pt.for_each(v.start, v.end, |va, e| {
                if r.is_err() {
                    return;
                }
                if let Some(slot) = e.slot() {
                    if !swap::hold(slot) {
                        r = Err(Errno::ENOMEM);
                    } else if c.pt.set(va, *e).is_err() {
                        swap::release(slot);
                        r = Err(Errno::ENOMEM);
                    } else {
                        c.swapped += 1;
                    }
                    return;
                }
                let old = peek(*e);
                let (f, st) = if state(*e) == OWN && old.refs() > 1 {
                    // Pinned: a system call of another thread is about to store into it. Sharing
                    // it would let the parent's next write move the parent to a new frame and
                    // leave the system call's data with the child only.
                    match reserve::copy_frame() {
                        Some(f) => {
                            fill(&f, &old, PAGE as usize);
                            (f, OWN)
                        }
                        None => return r = Err(Errno::ENOMEM),
                    }
                } else {
                    less |= e.0 & W != 0;
                    *e = entry(e.0 & PA, v.prot, COW);
                    (Frame::clone(&old), COW)
                };
                if c.install(va, f, v.prot, st).is_err() {
                    r = Err(Errno::ENOMEM);
                }
            });
            if r.is_err() {
                break;
            }
        }
        // Our other threads must not write to what the child has now. It cannot run before we
        // return, so what they wrote until here was written before the fork.
        if less {
            presence.shoot(0..USER_END);
        }
        r
    }

    /// Drop the pages of `inode` from page `first` on, private copies included.
    fn cut(&mut self, inode: &Arc<Inode>, first: u64, trash: &mut Trash) -> Res<()> {
        let mut at = 0;
        while let Some(v) = self.map.next(at) {
            at = v.end;
            if let Back::File { file, off, valid, .. } = &v.back
                && Arc::ptr_eq(file.pages(), inode)
            {
                let from = v.start + (first * PAGE).saturating_sub(*off);
                let to = v.end.min(v.start.saturating_add(*valid));
                if from < to {
                    self.zap(from..to, trash)?;
                }
            }
        }
        Ok(())
    }

    /// The first page from `at` on that is on the swap disk.
    fn next_swapped(&self, mut at: u64) -> Option<u64> {
        while let Some(va) = self.pt.next_used(at, USER_END).filter(|_| !self.closed) {
            if self.pt.get(va).slot().is_some() {
                return Some(va);
            }
            at = va + PAGE;
        }
        None
    }

    /// May the page at `va` be swapped out, as far as its mapping goes?
    fn may_swap(&self, va: u64) -> bool {
        self.map.find(va).is_some_and(|v| !v.flags.locked && !v.back.is_shared())
    }

    /// Puts the number of its slot in the place of a page that is in the swap cache. False if the
    /// slot cannot be counted.
    fn send_away(&mut self, va: u64, e: Pte, slot: u32) -> bool {
        if !swap::hold(slot) {
            return false;
        }
        let _ = self.pt.set(va, Pte::swapped(slot)); // the table is there
        self.presence.shoot(va..va + PAGE);
        (self.rss, self.swapped) = (self.rss - 1, self.swapped + 1);
        drop(take(e)); // not the last one: that is the cache's
        true
    }

    fn evict(&mut self, va: u64, pfn: u32, writer: &mut Writer) -> Evicted {
        let e = self.pt.get(va);
        if !leads_to(e, pfn) {
            return Evicted::Elsewhere;
        }
        if !self.may_swap(va) {
            return Evicted::Stays;
        }
        let f = peek(e);
        let alone = f.refs() == 1 + swap::slot_of(&f).is_some() as u32;
        match swap::slot_of(&f) {
            _ if !alone && state(e) == OWN => Evicted::Stays, // pinned
            _ if !alone => Evicted::Shared,
            _ if self.pt.age(va) => Evicted::Stays,
            Some(slot) if self.send_away(va, e, slot) => Evicted::Away(writer.finish_off(slot)),
            Some(_) => Evicted::Stays,
            None => self.evict_window(va, memcg::group_of(&f), writer),
        }
    }

    /// Swaps out the page at `va`, which only its entry refers to, and those around it of which the
    /// same is true.
    fn evict_window(&mut self, va: u64, group: u32, writer: &mut Writer) -> Evicted {
        let window = va & !(TOGETHER as u64 * PAGE - 1);
        let Some((lo, hi)) = self.map.find(va).map(|v| (v.start, v.end)) else { return Evicted::Stays };
        let range = window.max(lo)..(window + TOGETHER as u64 * PAGE).min(hi);
        let mut pages = [(0, Pte(0)); TOGETHER];
        let mut n = 0;
        self.pt.for_each(range.start, range.end, |at, e| {
            // Room for the one that this is about must be left.
            if n + (at < va) as usize >= writer.room() || e.0 & (P | A) != P || e.0 & (SHARED | DIRECT) != 0 {
                return;
            }
            let f = peek(*e);
            if f.refs() == 1 && memcg::group_of(&f) == group {
                pages[n] = (at, *e);
                n += 1;
            }
        });
        let mut slots = [0; TOGETHER];
        let n = swap::assign(group, &mut slots[..n]);
        if n == 0 {
            return Evicted::Stays;
        }
        for ((at, _), slot) in pages[..n].iter().zip(slots) {
            let _ = self.pt.set(*at, Pte::swapped(slot)); // the table is there
        }
        // Until here programs could write to them. From here on the content stands still.
        self.presence.shoot(range);
        for ((at, e), slot) in pages[..n].iter().zip(slots) {
            let f = take(*e);
            f.set_home(Home { family: self.family, va: *at }, self.id); // some came from a file
            writer.take_over(f, slot);
        }
        (self.rss, self.swapped) = (self.rss - n as u64, self.swapped + n as u64);
        Evicted::Away(0)
    }

    /// The part of `reap` that is done in one go. Returns where to go on.
    fn reap_from(&mut self, at: u64) -> Option<u64> {
        let v = self.map.next(at).filter(|_| !self.closed)?;
        let (from, end, shared) = (v.start.max(at), v.end, v.back.is_shared());
        let Some(from) = self.pt.next_used(from, end).filter(|_| !shared) else { return Some(end) };
        let to = end.min(from + REAP_BYTES);
        // Private pages leave nothing behind that has to be given back outside, so this needs no
        // memory and cannot fail.
        let _ = self.zap(from..to, &mut Trash::new());
        Some(to)
    }

    /// See `Space::shed`.
    fn shed(&mut self, mut at: u64, trash: &mut Trash) -> (usize, Option<u64>) {
        let mut idle = [0; 64];
        let mut n = 0;
        while let Some(v) = self.map.next(at).filter(|_| !self.closed) {
            let (from, end) = (v.start.max(at), v.end);
            let files = matches!(v.back, Back::File { .. }) && !v.flags.locked;
            let Some(from) = self.pt.next_used(from, end).filter(|_| files) else {
                at = end;
                continue;
            };
            // One last-level table at a time, so that this ends soon.
            at = end.min((from & !(REAP_BYTES - 1)) + REAP_BYTES);
            self.pt.for_each(from, at, |va, e| {
                // Its own pages are for the swap disk. The rest is in the page cache, too.
                if e.0 & P == 0 || state(*e) == OWN || n == idle.len() || peek(*e).has_home() {
                    return;
                }
                if e.0 & A == 0 {
                    idle[n] = va;
                    n += 1;
                } else {
                    e.0 &= !A;
                }
            });
            break;
        }
        let mut done = 0;
        for va in idle.into_iter().take(n) {
            done += self.zap(va..va + PAGE, trash).is_ok() as usize;
        }
        (done, self.map.next(at).map(|_| at))
    }

    /// The next stretch of up to 64 pages of a shared file mapping at or above `at`.
    fn next_direct(&self, mut at: u64) -> Option<(Range<u64>, Arc<Inode>, u64)> {
        loop {
            let v = self.map.next(at)?;
            if let Back::File { file, off, shared: true, .. } = &v.back {
                let lo = v.start.max(at);
                return Some((lo..v.end.min(lo + 64 * PAGE), file.pages().clone(), (off + (lo - v.start)) / PAGE));
            }
            at = v.end;
        }
    }

    fn take_direct(&mut self, r: Range<u64>, out: &mut [Option<Frame>; 64]) {
        self.pt.for_each(r.start, r.end, |va, e| {
            if e.0 & DIRECT != 0 {
                out[((va - r.start) / PAGE) as usize] = Some(take(core::mem::replace(e, Pte(0))));
            }
        });
    }
}

/// The first `keep` bytes of `from`, and then zeros. `to` is fresh from the allocator; `from` may
/// be written to by user code at the same time.
fn fill(to: &Frame, from: &Frame, keep: usize) {
    Frame::copy(from, 0, to, 0, keep);
    // SAFETY: nobody else has seen `to` yet.
    let fresh = unsafe { to.bytes_mut() };
    fresh[keep..].fill(0);
}

fn wipe(f: &Frame) {
    // SAFETY: only called on frames fresh from the allocator, before anyone else sees them.
    unsafe { f.bytes_mut() }.fill(0);
}

/// Unmaps about `want` pages of files that nobody has used for a while. The page cache still has
/// them, but it can let go of them now. Goes on where it stopped the last time. May sleep, and close
/// files, so the caller must not hold any lock.
pub(super) fn shed_files(want: usize) -> usize {
    static AT: KCell<(usize, u64)> = KCell::new((0, 0));
    let (mut id, mut at) = AT.get();
    // The first time round may only find marks to clear, and starts in the middle.
    let (mut done, mut rounds) = (0, 0);
    while done < want && rounds < 3 {
        let next = SPACES.with(|r| r.live.range(id..).next().map(|(i, s)| (*i, s.upgrade())));
        let Some((i, s)) = next else {
            (id, at) = (0, 0);
            rounds += 1;
            continue;
        };
        if i != id {
            (id, at) = (i, 0);
        }
        let (n, more) = s.map_or((0, None), |s| s.shed(at));
        done += n;
        (id, at) = more.map_or((id + 1, 0), |at| (id, at));
        sched::breathe();
    }
    AT.set((id, at));
    done
}

/// More private data than this can never be in use at the same time.
fn most_pages() -> u64 {
    (frame::total_pages() + swap::total()) as u64
}

/// A file became shorter: whoever maps the lost part gets SIGBUS from now on. To be called after
/// the file system has cut the file and `Inode::epoch` has changed. When this returns, no
/// processor can reach the lost pages any more.
pub fn truncated(inode: &Arc<Inode>, new_len: u64) {
    let first = new_len.div_ceil(PAGE);
    each_space(|s| {
        loop {
            let mut trash = Trash::new();
            if s.m.with(|m| m.cut(inode, first, &mut trash)).is_ok() {
                break;
            }
            // No memory for the list of pages to give back. Those collected so far are given back
            // when `trash` goes, and that frees some.
            drop(trash);
            let _ = vfs::shrink(64);
        }
    });
}

//! Pages of programs on a disk. docs/SWAP.md has the whole picture; this is the part that knows
//! about places on the disk, called slots, and about pages that are in memory and there.
//!
//! A slot is counted by everything that needs its content: every page table entry that names it,
//! the cache while a frame stands for it, a write that is under way, and a fault that is about to
//! read it. The cache holds the frames that belong to a slot. It is what keeps a page single while
//! some of those who share it have it mapped and others do not, while it is on its way to the disk,
//! and when two of them want it back at once.
//!
//! Everything that writing takes was set aside before: at boot the pool below, and by `on` requests in
//! the queue of the disk and a place in the line of those who wait for it. Only then can it be relied on when
//! there is no memory for anything else.
//!
//! One lock guards it all. It comes after `Space::m` and before the lists of free frames.

use crate::arch;
use crate::drivers::{Call, Partition};
use crate::errno::{Errno, Res};
use crate::mm::frame::{self, Frame, Home};
use crate::mm::space::each_space;
use crate::mm::{PAGE, memcg, phys_to_virt, reclaim, reserve};
use crate::{proc, sched, vfs};
use crate::sync::{KCell, Once, SleepMutex, WaitQueue};
use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::mem::ManuallyDrop;
use core::sync::atomic::Ordering::{Relaxed, Release, SeqCst};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use ondol_fs::{Disk, Io};

#[cfg(test)]
#[path = "../../../tests/mm/host/src/audit_swap.rs"]
pub mod audit;

/// Pages written at a time.
pub const BATCH: usize = 32;
/// Pages read at a time: the one that is wanted and those around it.
pub const AROUND: usize = 8;
/// Writes that can be under way at a time. Each has a task that waits for it.
const SEATS: usize = 4;
/// What is set aside at boot. It can keep track of nearly 2 GiB; what a disk has beyond that is not used.
const POOL: usize = 2 << 20;
const BUCKETS: usize = 1 << 14;
const CLUSTER: usize = 64;
/// Buckets that `off` looks through at a time, with interrupts kept out.
const SWEEP: usize = 256;

// What the table knows about a slot: how many need it, and which group pays for it. 0 is free.
const COUNT_BITS: u32 = 20;
const COUNT: u32 = (1 << COUNT_BITS) - 1;
const _: () = assert!(memcg::MAX_GROUPS <= 1 << (32 - COUNT_BITS));

// What a frame in the cache knows about itself (`Frame::slot`): its slot and these.
/// The content is not there yet.
const READING: u32 = 1 << 31;
/// The disk is reading the frame.
const WRITING: u32 = 1 << 30;
/// The disk does not have the content yet.
const DIRTY: u32 = 1 << 29;
const SLOT: u32 = DIRTY - 1;

/// A write on its way: the frames, with a reference to each and a count of each slot.
struct Batch {
    pages: [Option<(Frame, u32)>; BATCH],
    len: usize,
    /// So many of them have been handed to the disk.
    done: usize,
}

struct Seat {
    taken: AtomicBool,
    call: Call,
    batch: UnsafeCell<Batch>,
}

// SAFETY: `taken` lets one task at a time have the batch, and `Writer` is the proof of it.
unsafe impl Sync for Seat {}

/// What lies at the start of the pool. Behind it are the buckets, the slots and the clusters, which
/// belong to the `Table` while there is a disk.
struct Pool {
    seats: [Seat; SEATS],
    pa: u64,
}

/// Bytes before the slots.
const FIXED: usize = size_of::<Pool>().next_multiple_of(PAGE) + BUCKETS * size_of::<u32>();
/// Every cluster takes four bytes for each slot and one for itself.
const MOST_CLUSTERS: usize = (POOL - FIXED) / (CLUSTER * size_of::<u32>() + 1);
const _: () = assert!(MOST_CLUSTERS * CLUSTER < SLOT as usize);

struct Table {
    /// Slots are given out.
    open: bool,
    /// By slot. Number 0 is never given out: 0 stands for none, and a header may be there.
    slots: &'static mut [u32],
    /// Free slots in every group of `CLUSTER`.
    free: &'static mut [u8],
    /// Clusters without any used one.
    whole: usize,
    /// Where to look for the next slot, so that pages that go together lie together.
    next: usize,
    /// The first frame with each hash, 0 for none. Every frame here is one reference.
    heads: &'static mut [u32],
}

/// What the first page of the disk says (`mkswap`).
const MAGIC: &[u8; 10] = b"SWAPSPACE2";

/// The disk that is in use, and the name by which it was turned on.
#[derive(Clone)]
struct Area {
    disk: Partition,
    name: Arc<[u8]>,
}

static POOL_AT: Once<&'static Pool> = Once::new();
static AREA: KCell<Option<Area>> = KCell::new(None);
static TABLE: KCell<Option<Table>> = KCell::new(None);
/// Whoever turns a disk on or off has this.
static CHANGE: SleepMutex<()> = SleepMutex::new(());
/// Pages may go out: there is a disk, it is not being turned off, and it has never failed to take one.
/// What is there can be read all the same.
static OPEN: AtomicBool = AtomicBool::new(false);
/// Those who wait for a page that somebody else is reading.
static ARRIVED: WaitQueue = WaitQueue::new();

static TOTAL: AtomicUsize = AtomicUsize::new(0);
static USED: AtomicUsize = AtomicUsize::new(0);
/// Requests of the disk that are set aside.
static REQUESTS: AtomicUsize = AtomicUsize::new(0);
static CACHED: AtomicUsize = AtomicUsize::new(0);
static PAGES_IN: AtomicU64 = AtomicU64::new(0);
static PAGES_OUT: AtomicU64 = AtomicU64::new(0);

/// Pages, for /proc.
pub struct Stats {
    pub total: usize,
    pub used: usize,
    /// In memory and on the disk.
    pub cached: usize,
    pub pages_in: u64,
    pub pages_out: u64,
}

pub fn stats() -> Stats {
    Stats {
        total: total(),
        used: USED.load(Relaxed),
        cached: CACHED.load(Relaxed),
        pages_in: PAGES_IN.load(Relaxed),
        pages_out: PAGES_OUT.load(Relaxed),
    }
}

/// Bytes of memory and requests of the disk that nobody else can take.
pub fn set_aside() -> (usize, usize) {
    (if POOL_AT.get().is_some() { POOL } else { 0 }, REQUESTS.load(Relaxed))
}

/// The disk for /proc/swaps: its name, and pages in all and in use.
pub fn area() -> Option<(Arc<[u8]>, usize, usize)> {
    AREA.with(|a| a.as_ref().map(|a| (a.name.clone(), total(), USED.load(Relaxed))))
}

pub fn is_on(part: &Partition) -> bool {
    AREA.with(|a| a.as_ref().is_some_and(|a| a.disk.overlaps(part)))
}

fn disk() -> Partition {
    AREA.with(|a| a.as_ref().map(|a| a.disk)).expect("there is no swap disk")
}

/// Pages that fit on the disk, 0 without one.
pub fn total() -> usize {
    TOTAL.load(Relaxed)
}

/// Is there a place for another page?
pub fn has_place() -> bool {
    USED.load(Relaxed) < total() && OPEN.load(Relaxed)
}

/// So full that a page that has come back should give up its place, though it may have to be
/// written again.
pub fn is_tight() -> bool {
    USED.load(Relaxed) > total() / 2
}

/// Sets the memory aside, whether there will be a disk or not: later there may not be so much in one piece.
pub fn init() {
    let Some(pa) = frame::alloc_contig(POOL / PAGE) else {
        kprintln!("swap: no memory to keep track of it");
        return;
    };
    let at = phys_to_virt(pa).cast::<Pool>();
    // SAFETY: whole pages that belong to us for good.
    POOL_AT.set(unsafe {
        at.write(Pool { seats: [const { Seat::new() }; SEATS], pa });
        &*at
    });
}

impl Table {
    /// Lays it out in the pool, with nothing in it.
    ///
    /// # Safety
    /// There must be no other one.
    unsafe fn new(pool: &'static Pool, clusters: usize) -> Table {
        let slots = clusters * CLUSTER;
        assert!(clusters <= MOST_CLUSTERS);
        let at = phys_to_virt(pool.pa);
        // SAFETY: three arrays that do not overlap, neither with each other nor with the `Pool`, in memory
        // that belongs to us for good and, says the caller, to nobody else right now. The alignment is
        // that of a page and falls. All bytes are values of these types.
        let (heads, map, free) = unsafe {
            let map = at.add(FIXED).cast::<u32>();
            (
                core::slice::from_raw_parts_mut(at.add(FIXED - BUCKETS * size_of::<u32>()).cast::<u32>(), BUCKETS),
                core::slice::from_raw_parts_mut(map, slots),
                core::slice::from_raw_parts_mut(map.add(slots).cast::<u8>(), clusters),
            )
        };
        heads.fill(0);
        map.fill(0);
        free.fill(CLUSTER as u8);
        (map[0], free[0]) = (1, CLUSTER as u8 - 1);
        Table { open: true, slots: map, free, whole: clusters - 1, next: 1, heads }
    }
}

/// `swapon`. EINVAL if `mkswap` has not been there, EBUSY if it is in use, for this or for something else.
/// There can only be one at a time.
pub fn on(disk: Partition, name: &[u8]) -> Res<()> {
    let _one = CHANGE.lock();
    if AREA.with(|a| a.is_some()) || vfs::is_mounted(&disk) {
        return Err(Errno::EBUSY);
    }
    if disk.is_read_only() {
        return Err(Errno::EROFS);
    }
    let pool = *POOL_AT.get().ok_or(Errno::ENOMEM)?;
    let head = Frame::zeroed().ok_or(Errno::ENOMEM)?;
    disk.read(0, core::slice::from_ref(&head)).map_err(|_| Errno::EIO)?;
    let b = head.bytes();
    let word = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    let (version, last, bad) = (word(1024), word(1028) as u64, word(1032));
    if &b[PAGE - MAGIC.len()..] != MAGIC || version != 1 || bad != 0 || last >= disk.blocks() {
        return Err(Errno::EINVAL);
    }
    let clusters = ((last as usize + 1) / CLUSTER).min(MOST_CLUSTERS);
    if clusters == 0 {
        return Err(Errno::EINVAL);
    }
    REQUESTS.store(disk.prepare_for_swap(SEATS), Relaxed);
    AREA.with(|a| *a = Some(Area { disk, name: name.into() }));
    // SAFETY: only `on` makes one, and `off` has taken away the last before it let go of `CHANGE`.
    drop(TABLE.replace(Some(unsafe { Table::new(pool, clusters) })));
    TOTAL.store(clusters * CLUSTER - 1, Relaxed);
    OPEN.store(true, Release);
    kprintln!("swap: {disk}, {} MiB", clusters * CLUSTER / 256);
    Ok(())
}

/// `swapoff`: brings back everything that is on the disk. ENOMEM if there is not enough memory for that, or
/// EINTR after a signal; then everything stays as it was.
pub fn off(part: &Partition) -> Res<()> {
    let _one = CHANGE.lock();
    let disk = AREA.with(|a| a.as_ref().map(|a| a.disk)).filter(|d| d.minor == part.minor).ok_or(Errno::EINVAL)?;
    let was_open = OPEN.swap(false, SeqCst);
    table(|t| t.open = false);
    if let Err(e) = bring_back() {
        table(|t| t.open = true);
        OPEN.store(was_open, Relaxed);
        return Err(e);
    }
    TOTAL.store(0, Relaxed);
    let gone = TABLE.replace(None);
    REQUESTS.store(0, Relaxed);
    disk.done_with_swap();
    let area = AREA.with(|a| a.take());
    drop((gone, area));
    kprintln!("swap: {disk} is off");
    Ok(())
}

/// Returns when no slot is in use any more.
fn bring_back() -> Res<()> {
    let away = USED.load(Relaxed).saturating_sub(CACHED.load(Relaxed));
    if away > frame::free_pages() + vfs::cached_pages() {
        return Err(Errno::ENOMEM);
    }
    while USED.load(Relaxed) > 0 {
        let mut r = Ok(());
        each_space(|s| {
            if r.is_ok() {
                r = s.bring_back();
            }
        });
        r?;
        for from in (0..BUCKETS).step_by(SWEEP) {
            table(|t| t.sweep(from..from + SWEEP));
        }
        if proc::breathe() {
            return Err(Errno::EINTR);
        }
        // What is left belongs to writes under way, or to somebody who is just going away.
        sched::rest_until(arch::now_ns() + 1_000_000);
    }
    // Whoever had the last slot may still be on his way out of the queue of the disk.
    let pool = POOL_AT.get().expect("there is a disk");
    while pool.seats.iter().any(|s| s.taken.load(SeqCst)) {
        sched::rest_until(arch::now_ns() + 1_000_000);
    }
    Ok(())
}

/// Once a second, from the timer interrupt.
pub fn tick() {
    if let Some(pool) = POOL_AT.get()
        && pool.seats.iter().any(|s| s.taken.load(Relaxed))
        && let Some(disk) = AREA.with(|a| a.as_ref().map(|a| a.disk))
    {
        disk.poke_swappers();
    }
}

/// The frame with this number, which the cache holds, without touching its count.
fn held(number: u32) -> ManuallyDrop<Frame> {
    // SAFETY: the cache owns a reference to every frame in its chains, and keeps it.
    ManuallyDrop::new(unsafe { Frame::from_pa((number as u64) << 12) })
}

fn bucket(slot: u32) -> usize {
    (slot.wrapping_mul(0x9e37_79b1) >> (32 - BUCKETS.trailing_zeros())) as usize
}

impl Table {
    // --- slots ----------------------------------------------------------------------------------

    /// A free slot, next to the last one if possible. Its count is 1.
    fn take(&mut self, group: u32) -> Option<u32> {
        if !self.open {
            return None;
        }
        let mut at = self.next;
        if at == self.slots.len() || at.is_multiple_of(CLUSTER) || self.slots[at] != 0 {
            at = self.search(at / CLUSTER % self.free.len())?;
        }
        self.next = at + 1;
        let left = &mut self.free[at / CLUSTER];
        self.whole -= (*left as usize == CLUSTER) as usize;
        *left -= 1;
        self.slots[at] = group << COUNT_BITS | 1;
        USED.fetch_add(1, Relaxed);
        Some(at as u32)
    }

    /// The start of a free cluster from `from` on, or any free slot if there is none.
    fn search(&self, from: usize) -> Option<usize> {
        let n = self.free.len();
        let round = || (from..n).chain(0..from);
        if self.whole > 0
            && let Some(c) = round().find(|&c| self.free[c] as usize == CLUSTER)
        {
            return Some(c * CLUSTER);
        }
        let c = round().find(|&c| self.free[c] > 0)?;
        (c * CLUSTER..(c + 1) * CLUSTER).find(|&i| self.slots[i] == 0)
    }

    fn count(&self, slot: u32) -> u32 {
        self.slots[slot as usize] & COUNT
    }

    /// One more who needs it. False if there are too many already.
    fn add(&mut self, slot: u32) -> bool {
        let s = &mut self.slots[slot as usize];
        assert!(slot != 0 && *s & COUNT != 0, "swap slot {slot} is not in use");
        let fits = *s & COUNT < COUNT;
        *s += fits as u32;
        fits
    }

    /// One less. The last one frees it.
    fn put(&mut self, slot: u32) {
        let s = &mut self.slots[slot as usize];
        assert!(slot != 0 && *s & COUNT != 0, "swap slot {slot} freed twice");
        *s -= 1;
        if *s & COUNT == 0 {
            memcg::unswap(*s >> COUNT_BITS);
            *s = 0;
            let left = &mut self.free[slot as usize / CLUSTER];
            *left += 1;
            self.whole += (*left as usize == CLUSTER) as usize;
            USED.fetch_sub(1, Relaxed);
        }
    }

    // --- the cache ------------------------------------------------------------------------------

    fn find(&self, slot: u32) -> Option<ManuallyDrop<Frame>> {
        let mut at = self.heads[bucket(slot)];
        while at != 0 {
            let f = held(at);
            if f.slot().load(Relaxed) & SLOT == slot {
                return Some(f);
            }
            at = f.link().load(Relaxed);
        }
        None
    }

    /// Lets `f` stand for the slot from now on. False if too many need it already.
    fn enter(&mut self, f: Frame, slot: u32, flags: u32) -> bool {
        debug_assert!(f.slot().load(Relaxed) == 0 && self.find(slot).is_none());
        if !self.add(slot) {
            return false;
        }
        f.slot().store(slot | flags, Relaxed);
        let head = &mut self.heads[bucket(slot)];
        f.link().store(*head, Relaxed);
        *head = (f.into_pa() >> 12) as u32;
        CACHED.fetch_add(1, Relaxed);
        true
    }

    /// Takes out the frame that stands for the slot, with the reference of the cache.
    fn remove(&mut self, slot: u32) -> Frame {
        let f = self.find(slot).expect("not in the swap cache");
        let next = f.unlink();
        let head = &mut self.heads[bucket(slot)];
        if *head == f.number() {
            *head = next;
        } else {
            let mut at = held(*head);
            while at.link().load(Relaxed) != f.number() {
                at = held(at.link().load(Relaxed));
            }
            at.link().store(next, Relaxed);
        }
        f.slot().store(0, Relaxed);
        CACHED.fetch_sub(1, Relaxed);
        self.put(slot);
        ManuallyDrop::into_inner(f)
    }

    /// Lets go of a frame that only the cache holds, for a slot that only the cache needs.
    fn tidy(&mut self, slot: u32) {
        // A frame that is being read or written has another reference: that of whoever does it.
        if self.count(slot) == 1 && self.find(slot).is_some_and(|f| f.refs() == 1) {
            drop(self.remove(slot));
        }
    }
}

impl Table {
    /// Takes out what is in these chains and needed by no page table entry that names the slot. Whoever has
    /// the frame mapped keeps it.
    fn sweep(&mut self, buckets: core::ops::Range<usize>) {
        for b in buckets {
            let mut at = self.heads[b];
            while at != 0 {
                let f = held(at);
                at = f.link().load(Relaxed);
                let word = f.slot().load(Relaxed);
                if word & (READING | WRITING) == 0 && self.count(word & SLOT) == 1 {
                    drop(self.remove(word & SLOT));
                }
            }
        }
    }
}

/// There is a table as long as there are slots to ask about.
fn table<R>(f: impl FnOnce(&mut Table) -> R) -> R {
    TABLE.with(|t| f(t.as_mut().expect("a page is swapped out, but there is no swap disk")))
}

// --- for page tables ----------------------------------------------------------------------------

/// Another page table entry names the slot. False if it cannot be counted.
#[must_use]
pub fn hold(slot: u32) -> bool {
    table(|t| t.add(slot))
}

/// An entry that named the slot is gone.
pub fn release(slot: u32) {
    table(|t| {
        // As long as the entry was counted, the slot was in use, and so it is if others remain.
        let last = t.count(slot) == 1;
        t.put(slot);
        if !last {
            t.tidy(slot);
        }
    });
}

/// Lets go of a page that a program had mapped, and with it of its place on the disk if nobody
/// else needs that.
pub fn let_go(f: Frame) {
    if f.slot().load(Relaxed) == 0 {
        return; // and if it has just been given one, the cache still has a reference
    }
    TABLE.with(|t| {
        let slot = f.slot().load(Relaxed) & SLOT;
        drop(f);
        // If the disk has been turned off since we looked, there is no slot.
        if slot != 0
            && let Some(t) = t
        {
            t.tidy(slot);
        }
    });
}

/// Makes `f` the caller's alone, if nobody else needs it or its slot, so that it may be written to.
/// `mine` says how many references the caller knows of, and `named` whether a page table entry of
/// his names the slot, too. To be called with the lock of the page table that led to the frame.
pub fn claim(f: &Frame, mine: u32, named: bool) -> bool {
    TABLE.with(|t| {
        let word = f.slot().load(Relaxed);
        let Some(t) = t.as_mut().filter(|_| word != 0) else { return f.refs() == mine };
        let slot = word & SLOT;
        let writing = (word & WRITING != 0) as u32;
        // The others that count the slot: neither the cache, nor a write, nor the caller.
        let others = t.count(slot) - 1 - writing - named as u32;
        // They can read it from the disk later, if it is there.
        let needed = others > 0 && word & (DIRTY | WRITING) != 0;
        if f.refs() != mine + 1 + writing || needed {
            return false;
        }
        // A write that is under way goes on. It holds the slot, so nothing else gets there before
        // it is over, and what it writes does not matter any more.
        drop(t.remove(slot));
        true
    })
}

/// Where a page is that a page table entry says is swapped out.
pub enum Whereabouts {
    Here(Frame),
    /// Somebody is reading it. Wait with `wait_for`.
    Coming,
    Away,
}

pub fn look(slot: u32) -> Whereabouts {
    table(|t| match t.find(slot) {
        Some(f) if f.slot().load(Relaxed) & READING != 0 => Whereabouts::Coming,
        Some(f) => Whereabouts::Here(Frame::clone(&f)),
        None => Whereabouts::Away,
    })
}

/// Sleeps until nobody reads this slot any more.
pub fn wait_for(slot: u32) {
    ARRIVED.wait(|| (!matches!(look(slot), Whereabouts::Coming)).then_some(()));
}

// --- reading ------------------------------------------------------------------------------------

/// Pages to be read: slots that follow each other and belong to pages that do. As long as this is
/// there, nobody else gets the slots.
pub struct Wanted {
    first: u32,
    len: usize,
    /// The one that is really needed.
    main: usize,
    /// Of the first page.
    home: Home,
}

impl Wanted {
    /// `home` belongs to the page in slot `first + main`. The caller has a page table with entries
    /// for all of them locked. None if one cannot be counted.
    pub fn new(first: u32, len: usize, main: usize, home: Home) -> Option<Wanted> {
        assert!(main < len && len <= AROUND);
        let home = Home { va: home.va - (main * PAGE) as u64, ..home };
        let mut w = Wanted { first, len: 0, main, home };
        table(|t| {
            while w.len < len && t.add(first + w.len as u32) {
                w.len += 1;
            }
        });
        (w.len > main).then_some(w)
    }

    /// Reads them into the cache, the needed one into `frame` unless somebody was faster. The
    /// others are only read if there is plenty of memory.
    pub fn read(&self, frame: &Frame, owner: usize) -> Res<()> {
        let mut frames = [const { None }; AROUND];
        for (i, f) in frames[..self.len].iter_mut().enumerate() {
            *f = if i == self.main { Some(frame.clone()) } else { reserve::spare_frame() };
            if let Some(f) = f {
                f.set_home(Home { va: self.home.va + (i * PAGE) as u64, ..self.home }, owner);
            }
        }
        table(|t| {
            for (i, f) in frames.iter_mut().enumerate() {
                let slot = self.first + i as u32;
                if let Some(x) = f
                    && (t.find(slot).is_some() || !t.enter(x.clone(), slot, READING))
                {
                    *f = None;
                }
            }
        });
        let needed = frames[self.main].is_some();
        let mut good = self.transfer(&frames);
        if good.is_err() && self.len > 1 {
            // Whatever is wrong with the others must not matter.
            let others = core::array::from_fn(|i| if i == self.main { None } else { frames[i].take() });
            self.arrived(&others, false);
            good = self.transfer(&frames);
        }
        self.arrived(&frames, good.is_ok());
        if needed { good.map_err(|_| Errno::EIO) } else { Ok(()) }
    }

    fn transfer(&self, frames: &[Option<Frame>; AROUND]) -> Result<(), Io> {
        let mut which = [0; AROUND];
        let mut n = 0;
        for i in (0..AROUND).filter(|&i| frames[i].is_some()) {
            which[n] = i;
            n += 1;
        }
        let place = |k: usize| (self.first as u64 + which[k] as u64, frames[which[k]].as_ref().map_or(0, |f| f.pa()));
        disk().swap_read(n, place)?;
        PAGES_IN.fetch_add(n as u64, Relaxed);
        Ok(())
    }

    fn arrived(&self, frames: &[Option<Frame>; AROUND], good: bool) {
        table(|t| {
            for (i, f) in frames.iter().enumerate() {
                let Some(f) = f else { continue };
                if good {
                    f.slot().fetch_and(!READING, Relaxed);
                } else {
                    drop(t.remove(self.first + i as u32));
                }
            }
        });
        ARRIVED.wake_all();
    }
}

impl Drop for Wanted {
    fn drop(&mut self) {
        for i in 0..self.len {
            release(self.first + i as u32);
        }
    }
}

// --- writing ------------------------------------------------------------------------------------

impl Seat {
    const fn new() -> Seat {
        let batch = Batch { pages: [const { None }; BATCH], len: 0, done: 0 };
        Seat { taken: AtomicBool::new(false), call: Call::new(), batch: UnsafeCell::new(batch) }
    }
}

/// Gives slots to pages of this group that only one page table entry refers to each, which is what
/// the slot is counted for. Says how many got one: all of them, unless the group may not swap that
/// much or the disk is full.
pub fn assign(group: u32, to: &mut [u32]) -> usize {
    table(|t| {
        for (i, to) in to.iter_mut().enumerate() {
            if !memcg::try_swap(group) {
                return i;
            }
            let Some(slot) = t.take(group) else {
                memcg::unswap(group);
                return i;
            };
            *to = slot;
        }
        to.len()
    })
}

/// The slot of a frame that is in the cache. To be asked with the lock of a page table that has it.
pub fn slot_of(f: &Frame) -> Option<u32> {
    Some(f.slot().load(Relaxed) & SLOT).filter(|s| *s != 0)
}

/// From `Glance::slot`: is the disk busy with the frame?
pub fn is_busy(word: u32) -> bool {
    word & (READING | WRITING) != 0
}

/// From `Glance::slot`: the slot, if the frame is in the cache.
pub fn slot_in(word: u32) -> Option<u32> {
    Some(word & SLOT).filter(|s| *s != 0)
}

/// Gives a slot to a page that several share, and enters it in the cache, where it stays while they
/// lose it one by one. The caller holds the lock of a page table that has it. The slot it has if
/// it has one already; None if there is none to be had.
pub fn adopt(f: &Frame) -> Option<u32> {
    table(|t| {
        let word = f.slot().load(Relaxed);
        if word != 0 {
            return Some(word & SLOT);
        }
        let group = memcg::group_of(f);
        if !memcg::try_swap(group) {
            return None;
        }
        let Some(slot) = t.take(group) else {
            memcg::unswap(group);
            return None;
        };
        t.enter(f.clone(), slot, DIRTY);
        t.put(slot); // from here on the cache alone counts it
        Some(slot)
    })
}

/// The right to write one batch.
pub struct Writer {
    seat: &'static Seat,
}

impl Writer {
    /// None if as many writes are under way as there can be, or there is nowhere to write to.
    pub fn new() -> Option<Writer> {
        let pool = POOL_AT.get().filter(|_| has_place())?;
        let seat = pool.seats.iter().find(|s| !s.taken.swap(true, SeqCst))?;
        let w = Writer { seat };
        // `off` closes first and then looks at the seats. So either it waits for this one, or we see that
        // there is no disk any more.
        OPEN.load(SeqCst).then_some(w)
    }

    fn batch(&mut self) -> &mut Batch {
        // SAFETY: `taken` was ours to set, so this is the only `Writer` of the seat, and it is
        // borrowed mutably.
        unsafe { &mut *self.seat.batch.get() }
    }

    /// How many more pages fit in.
    pub fn room(&mut self) -> usize {
        BATCH - self.batch().len
    }

    fn push(&mut self, f: Frame, slot: u32) {
        let b = self.batch();
        b.pages[b.len] = Some((f, slot));
        b.len += 1;
    }

    /// Takes over a page that has its slot from `assign`. No processor can reach it any more, and
    /// the lock of the page table that had it is still held, so that whoever misses it finds it in
    /// the cache.
    pub fn take_over(&mut self, f: Frame, slot: u32) {
        let ours = f.clone();
        table(|t| {
            let entered = t.add(slot) && t.enter(f, slot, DIRTY | WRITING);
            assert!(entered, "a new swap slot has too many users");
        });
        self.push(ours, slot);
    }

    /// The page in this slot has been unmapped wherever it was found. If that was everywhere, it is
    /// written now, for which there must be room. If it need not be, because the disk has it or
    /// nobody wants it, it goes at once. Returns how many frames are free now: one or none.
    pub fn finish_off(&mut self, slot: u32) -> usize {
        let mut write = None;
        let freed = table(|t| {
            // Nothing keeps the slot from having been given to somebody else by now. Then this is
            // about a page of his, which is as good as any.
            let Some(f) = t.find(slot) else { return 0 };
            let word = f.slot().load(Relaxed);
            if f.refs() != 1 || word & (READING | WRITING) != 0 {
                return 0;
            }
            if word & DIRTY == 0 || t.count(slot) == 1 {
                drop(t.remove(slot));
                return 1;
            }
            if t.add(slot) {
                f.slot().store(word | WRITING, Relaxed);
                write = Some(Frame::clone(&f));
            }
            0
        });
        if let Some(f) = write {
            self.push(f, slot);
        }
        freed
    }

    /// Writes them all and returns when that is done, with the number of frames that are free now.
    pub fn write(mut self) -> usize {
        let call = &self.seat.call;
        let b = self.batch();
        if b.len == 0 {
            return 0;
        }
        call.renew();
        let Batch { pages, len, done } = b;
        let place = |i: usize| pages[i].as_ref().map_or((0, 0), |(f, slot)| (*slot as u64, f.pa()));
        let disk = disk(); // it stays as long as there are slots
        let good = disk.wait_for_swap(|| {
            let (over, others) = disk.swap_turn(call, *len, done, place);
            if others {
                reclaim::outside(|| disk.tell_all());
            }
            over
        });
        if good.is_err() && OPEN.swap(false, Relaxed) {
            kprintln!("swap: the disk does not take any more pages");
        }
        self.settle(good.is_ok())
    }

    /// Lets go of the pages after the disk is done with them.
    fn settle(&mut self, good: bool) -> usize {
        let b = self.batch();
        let mut freed = 0;
        for (f, slot) in b.pages[..b.len].iter_mut().filter_map(Option::take) {
            PAGES_OUT.fetch_add(good as u64, Relaxed);
            freed += table(|t| {
                let word = f.slot().load(Relaxed);
                if word & SLOT != slot {
                    // Taken out of the cache meanwhile, because somebody wanted to write to it.
                    drop(f);
                    t.put(slot);
                    return 0;
                }
                f.slot().store(slot | if good { 0 } else { DIRTY }, Relaxed);
                t.put(slot);
                // Only the cache and we have it, and it is on the disk or of no use to anybody.
                if f.refs() == 2 && (good || t.count(slot) == 1) {
                    drop(t.remove(slot));
                    return 1;
                }
                0
            });
        }
        (b.len, b.done) = (0, 0);
        freed
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        assert!(self.batch().len == 0, "pages on their way to the disk were forgotten");
        self.seat.taken.store(false, Release);
    }
}

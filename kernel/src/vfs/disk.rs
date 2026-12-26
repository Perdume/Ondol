//! What the file system crate needs from the kernel: pages, locks, and a partition, with counters for
//! /proc.

use crate::arch;
use crate::drivers::Partition;
use crate::mm::frame::{self, Frame};
use crate::mm::{reclaim, swap};
use crate::sync::{Guard, KCell, SleepMutex, WaitQueue};
use super::Held;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use ondol_fs::{BLOCK, Disk, Event, Host, Io, Lock, Page};

/// The page cache stops growing when fewer pages than this are free, and reuses its own. The
/// kernel heap needs the rest. User pages stop earlier, so a write can always go on.
const CACHE_RESERVE: usize = 512;

/// Pages to take out of the index when the cache wants to reuse some.
const RELEASE: usize = 64;

impl Page for Frame {
    fn zeroed() -> Option<Self> {
        if frame::free_at_least() > CACHE_RESERVE {
            return Frame::zeroed();
        }
        reclaim::wake();
        // The cache is about to look for pages that nobody else holds, and will ask again.
        if super::index::release(RELEASE).0 > 0 {
            return None;
        }
        // It may have none. The caller holds a lock of the file system, so all that can help here
        // are pages of programs.
        reclaim::swap_out(swap::BATCH, None);
        if frame::free_at_least() > CACHE_RESERVE { Frame::zeroed() } else { None }
    }
    fn bytes(&self) -> &[u8; BLOCK] {
        Frame::bytes(self)
    }
    unsafe fn bytes_mut(&self) -> &mut [u8; BLOCK] {
        // SAFETY: promised by the caller.
        unsafe { Frame::bytes_mut(self) }
    }
    fn copy_in(&self, at: usize, from: &[u8]) {
        self.store(at, from);
    }
    fn copy_out(&self, at: usize, to: &mut [u8]) {
        self.load(at, to);
    }
    fn copy_from(&self, from: &Self) {
        Frame::copy(from, 0, self, 0, BLOCK);
    }
    fn refs(&self) -> u32 {
        Frame::refs(self)
    }
}

/// Runs the file system for the kernel.
pub(crate) struct Kernel;

impl Host for Kernel {
    type Page = Frame;
    type Lock<T: Send + 'static> = StateLock<T>;
    type Event = Progress;

    fn now() -> i64 {
        arch::realtime_ns() as i64
    }
    fn nudge() {
        NUDGED.store(u32::MAX, Ordering::SeqCst);
        WORK.wake_all();
    }
}

/// Held for as long as an operation needs in memory: usually next to nothing, but cutting a long
/// file or copying a large transaction takes too long to spin.
pub(crate) struct StateLock<T>(SleepMutex<T>);

impl<T: Send + 'static> Lock<T> for StateLock<T> {
    type Guard<'a> = Held<Guard<'a, T>>;

    fn new(value: T) -> Self {
        StateLock(SleepMutex::new(value))
    }
    fn lock(&self) -> Held<Guard<'_, T>> {
        Held::new(self.0.lock())
    }
}

/// Counts what happens, and wakes those who wait for it.
pub(crate) struct Progress {
    count: AtomicU64,
    waiting: WaitQueue,
}

impl Event for Progress {
    fn new() -> Self {
        Progress { count: AtomicU64::new(0), waiting: WaitQueue::new() }
    }
    fn seen(&self) -> u64 {
        self.count.load(Ordering::SeqCst)
    }
    fn wait(&self, seen: u64) {
        self.waiting.wait(|| (self.seen() != seen).then_some(()));
    }
    fn raise(&self) {
        self.count.fetch_add(1, Ordering::SeqCst);
        self.waiting.wake_all();
    }
}

/// Every disk with a file system has a task that writes for all others, so that a slow one does not keep
/// anybody waiting who has nothing to do with it. A bit for each: those that should look after their
/// volumes, and those that should write everything home, because memory is short.
static NUDGED: AtomicU32 = AtomicU32::new(0);
static WANTED: AtomicU32 = AtomicU32::new(0);
static WORK: WaitQueue = WaitQueue::new();
/// Those that are writing everything home, and what has come of it so far.
static WRITING: AtomicU32 = AtomicU32::new(0);
static WRITTEN: Progress = Progress { count: AtomicU64::new(0), waiting: WaitQueue::new() };

/// Sleeps until there is something to do on this disk, or until this moment. Says if everything should
/// be written home, and then expects `finished`.
pub(super) fn wait_for_work(disk: u32, until: u64) -> bool {
    let bit = 1 << disk;
    let _ = WORK.wait_until(false, Some(until), || {
        let nudged = NUDGED.fetch_and(!bit, Ordering::SeqCst) & bit != 0;
        (nudged || WANTED.load(Ordering::SeqCst) & bit != 0).then_some(())
    });
    WANTED.fetch_and(!bit, Ordering::SeqCst) & bit != 0
}

/// Everything on this disk is home that was not when it was asked for.
pub(super) fn finished(disk: u32) {
    WRITING.fetch_and(!(1 << disk), Ordering::SeqCst);
    WRITTEN.raise();
}

/// Has what is on this disk written home soon.
pub(super) fn want_home(disk: u32) {
    let bit = 1 << disk;
    if WRITING.fetch_or(bit, Ordering::SeqCst) & bit == 0 {
        WANTED.fetch_or(bit, Ordering::SeqCst);
        WORK.wake_all();
    }
}

/// How long a disk may take for one request before we stop counting on it.
const PATIENCE_NS: u64 = 1_000_000_000;

/// Waits until one of the disks has everything home that was asked for. False if there is none, or if they
/// are too slow for that to be of any use.
pub(super) fn wait_for_home() -> bool {
    let before = WRITING.load(Ordering::SeqCst);
    let mut seen = WRITTEN.seen();
    while before != 0 && WRITING.load(Ordering::SeqCst) & before == before {
        let until = arch::now_ns() + PATIENCE_NS;
        if WRITTEN.waiting.wait_until(false, Some(until), || (WRITTEN.seen() != seen).then_some(())).is_err() {
            return false;
        }
        seen = WRITTEN.seen();
    }
    before != 0
}

/// Transfers in one direction since the volume was mounted.
#[derive(Clone, Copy, Default)]
pub(super) struct Traffic {
    pub calls: u64,
    pub blocks: u64,
    pub ns: u64,
}

pub(crate) struct Counted {
    part: Partition,
    read: KCell<Traffic>,
    written: KCell<Traffic>,
}

impl Counted {
    pub fn new(part: Partition) -> Counted {
        Counted { part, read: KCell::new(Traffic::default()), written: KCell::new(Traffic::default()) }
    }

    /// What was read from the disk and what was written to it.
    pub(super) fn traffic(&self) -> (Traffic, Traffic) {
        (self.read.get(), self.written.get())
    }
}

fn count<R>(to: &KCell<Traffic>, blocks: usize, transfer: impl FnOnce() -> R) -> R {
    let start = arch::now_ns();
    let r = transfer();
    to.with(|t| {
        t.calls += 1;
        t.blocks += blocks as u64;
        t.ns += arch::now_ns() - start;
    });
    r
}

impl Disk<Frame> for Counted {
    fn blocks(&self) -> u64 {
        self.part.blocks()
    }
    fn read(&self, at: u64, pages: &[Frame]) -> Result<(), Io> {
        count(&self.read, pages.len(), || self.part.read(at, pages))
    }
    fn write(&self, pages: &[(u64, Frame)]) -> Result<(), Io> {
        count(&self.written, pages.len(), || self.part.write(pages))?;
        if WRITING.load(Ordering::Relaxed) & 1 << self.part.disk() != 0 {
            WRITTEN.raise();
        }
        Ok(())
    }
    fn flush(&self) -> Result<(), Io> {
        self.part.flush()
    }
}

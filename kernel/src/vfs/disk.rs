//! What the file system crate needs from the kernel: pages, locks, and the root partition, with
//! counters for /proc.

use crate::arch;
use crate::drivers::Partition;
use crate::mm::frame::{self, Frame};
use crate::sync::{Guard, KCell, SleepMutex, WaitQueue};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
        // The cache is about to look for pages that nobody else holds, and will ask again.
        super::index::release(RELEASE);
        None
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
        NUDGED.store(true, Ordering::SeqCst);
        WORK.wake_all();
    }
}

/// Held for as long as an operation needs in memory: usually next to nothing, but cutting a long
/// file or copying a large transaction takes too long to spin.
pub(crate) struct StateLock<T>(SleepMutex<T>);

impl<T: Send + 'static> Lock<T> for StateLock<T> {
    type Guard<'a> = Guard<'a, T>;

    fn new(value: T) -> Self {
        StateLock(SleepMutex::new(value))
    }
    fn lock(&self) -> Guard<'_, T> {
        self.0.lock()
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

static NUDGED: AtomicBool = AtomicBool::new(false);
static WORK: WaitQueue = WaitQueue::new();

/// Sleeps until the file system asks for its `maintain`, or until this moment.
pub(super) fn wait_for_work(until: u64) {
    let _ = WORK.wait_until(false, Some(until), || NUDGED.swap(false, Ordering::SeqCst).then_some(()));
}

/// Transfers in one direction since boot.
#[derive(Clone, Copy)]
pub(super) struct Traffic {
    pub calls: u64,
    pub blocks: u64,
    pub ns: u64,
}

const NOTHING: Traffic = Traffic { calls: 0, blocks: 0, ns: 0 };
static READ: KCell<Traffic> = KCell::new(NOTHING);
static WRITTEN: KCell<Traffic> = KCell::new(NOTHING);

/// What was read from the disk and what was written to it.
pub(super) fn traffic() -> (Traffic, Traffic) {
    (READ.get(), WRITTEN.get())
}

pub(crate) struct Counted(pub Partition);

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
        self.0.blocks()
    }
    fn read(&self, at: u64, pages: &[Frame]) -> Result<(), Io> {
        count(&READ, pages.len(), || self.0.read(at, pages))
    }
    fn write(&self, pages: &[(u64, Frame)]) -> Result<(), Io> {
        count(&WRITTEN, pages.len(), || self.0.write(pages))
    }
    fn flush(&self) -> Result<(), Io> {
        self.0.flush()
    }
}

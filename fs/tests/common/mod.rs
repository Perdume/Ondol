//! Shared by the host tests: pages, a disk that remembers every write, a model of what the
//! filesystem should contain, and a checker that reads the raw image by itself.
#![allow(dead_code)]

pub mod check;
pub mod model;

use ondol_fs::{BLOCK, Disk, Format, Fs, Host, Io, Limits, Page, format};
use std::cell::{Cell, RefCell, UnsafeCell};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicIsize, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

pub type TestFs = Fs<Std, SimDisk>;
pub type Block = [u8; BLOCK];

/// Enough for everything a test does.
pub const PLENTY: Limits = Limits { cache_pages: 8192 };

/// Pages that a mounted filesystem sets aside, on a disk of this many blocks.
pub fn set_aside(blocks: usize) -> isize {
    let log = (blocks / 16).clamp(256, 2048);
    (log / 2 - 2).min(500) as isize + 64 + 3
}

// ---------------------------------------------------------------- the system around it

/// What one test sees of the world. Threads that it starts have to `enter` the same.
pub struct World {
    live: AtomicIsize,
    budget: AtomicIsize,
    cap: AtomicIsize,
    clock: AtomicI64,
    /// Added to the clock whenever somebody looks at it.
    step: AtomicI64,
    nudges: AtomicUsize,
}

thread_local! {
    static WORLD: RefCell<Arc<World>> = RefCell::new(Arc::new(World {
        live: AtomicIsize::new(0),
        budget: AtomicIsize::new(isize::MAX),
        cap: AtomicIsize::new(isize::MAX),
        clock: AtomicI64::new(1_000),
        step: AtomicI64::new(0),
        nudges: AtomicUsize::new(0),
    }));
    /// Locks this thread holds.
    static LOCKS: Cell<usize> = const { Cell::new(0) };
}

pub fn world() -> Arc<World> {
    WORLD.with(|w| w.borrow().clone())
}

pub fn enter(w: Arc<World>) {
    WORLD.with(|x| *x.borrow_mut() = w);
}

/// A number in the world of this thread.
pub struct Knob(fn(&World) -> &AtomicIsize);

impl Knob {
    pub fn get(&self) -> isize {
        self.0(&world()).load(SeqCst)
    }
    pub fn set(&self, v: isize) {
        self.0(&world()).store(v, SeqCst)
    }
}

/// Pages alive, to find leaks.
pub static LIVE: Knob = Knob(|w| &w.live);
/// Allocations that still succeed.
pub static BUDGET: Knob = Knob(|w| &w.budget);
/// Most pages alive at a time.
pub static CAP: Knob = Knob(|w| &w.cap);

pub fn now() -> i64 {
    let w = world();
    w.clock.fetch_add(w.step.load(SeqCst), SeqCst)
}

pub fn set_now(t: i64) {
    world().clock.store(t, SeqCst);
}

/// From now on the clock never shows the same time twice.
pub fn let_time_pass() {
    world().step.store(1, SeqCst);
}

pub fn nudges() -> usize {
    world().nudges.load(SeqCst)
}

/// The host of the tests.
pub struct Std;

impl Host for Std {
    type Page = Mem;
    type Lock<T: Send + 'static> = StdLock<T>;
    type Event = StdEvent;
    fn now() -> i64 {
        now()
    }
    fn nudge() {
        world().nudges.fetch_add(1, SeqCst);
    }
}

pub struct StdLock<T>(Mutex<T>);

pub struct StdGuard<'a, T>(MutexGuard<'a, T>);

impl<T: Send> ondol_fs::Lock<T> for StdLock<T> {
    type Guard<'a>
        = StdGuard<'a, T>
    where
        T: 'a;
    fn new(value: T) -> Self {
        StdLock(Mutex::new(value))
    }
    fn lock(&self) -> StdGuard<'_, T> {
        assert_eq!(LOCKS.replace(1), 0, "the filesystem locks twice");
        StdGuard(self.0.lock().unwrap())
    }
}

impl<T> std::ops::Deref for StdGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}
impl<T> std::ops::DerefMut for StdGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}
impl<T> Drop for StdGuard<'_, T> {
    fn drop(&mut self) {
        LOCKS.set(0);
    }
}

/// Fails if somebody waits for the disk, or for another task, with the filesystem locked.
fn may_sleep() {
    assert_eq!(LOCKS.get(), 0, "waits while holding the lock");
}

pub struct StdEvent(Mutex<u64>, Condvar);

impl ondol_fs::Event for StdEvent {
    fn new() -> Self {
        StdEvent(Mutex::new(0), Condvar::new())
    }
    fn seen(&self) -> u64 {
        *self.0.lock().unwrap()
    }
    fn wait(&self, seen: u64) {
        may_sleep();
        let count = self.0.lock().unwrap();
        let (_count, late) = self.1.wait_timeout_while(count, Duration::from_secs(20), |c| *c == seen).unwrap();
        assert!(!late.timed_out(), "nobody wakes this task");
    }
    fn raise(&self) {
        *self.0.lock().unwrap() += 1;
        self.1.notify_all();
    }
}

// ---------------------------------------------------------------- memory

#[repr(C, align(4096))]
struct Raw(UnsafeCell<Block>, Arc<World>);

// SAFETY: shared pages are copied byte by byte, with atomics.
unsafe impl Sync for Raw {}

/// A page on the host heap.
#[derive(Clone)]
pub struct Mem(Arc<Raw>);

impl Drop for Raw {
    fn drop(&mut self) {
        self.1.live.fetch_sub(1, SeqCst);
    }
}

impl Mem {
    fn cells(&self) -> &[std::sync::atomic::AtomicU64; BLOCK / 8] {
        // SAFETY: same size and at least the alignment.
        unsafe { &*(self.0.0.get() as *const _) }
    }
    /// What a program does that has the page mapped.
    pub fn store(&self, at: usize, v: u8) {
        self.copy_in(at, &[v]);
    }
}

impl Page for Mem {
    fn zeroed() -> Option<Self> {
        let w = world();
        if w.budget.load(SeqCst) != isize::MAX && w.budget.fetch_sub(1, SeqCst) <= 0 {
            w.budget.store(0, SeqCst);
            return None;
        }
        if w.live.load(SeqCst) >= w.cap.load(SeqCst) {
            return None;
        }
        w.live.fetch_add(1, SeqCst);
        Some(Mem(Arc::new(Raw(UnsafeCell::new([0; BLOCK]), w))))
    }
    fn bytes(&self) -> &Block {
        // SAFETY: the filesystem promises to do this only with pages that nobody else changes.
        unsafe { &*self.0.0.get() }
    }
    unsafe fn bytes_mut(&self) -> &mut Block {
        // SAFETY: as above.
        unsafe { &mut *self.0.0.get() }
    }
    fn copy_in(&self, at: usize, from: &[u8]) {
        assert!(at + from.len() <= BLOCK);
        use std::sync::atomic::Ordering::Relaxed;
        let (mut at, mut from) = (at, from);
        while !from.is_empty() {
            let (word, off) = (&self.cells()[at / 8], at % 8);
            let n = (8 - off).min(from.len());
            if n == 8 {
                word.store(u64::from_le_bytes(from[..8].try_into().unwrap()), Relaxed);
            } else {
                let mut new = [0; 8];
                new[off..off + n].copy_from_slice(&from[..n]);
                let mask = (!0u64 >> (64 - 8 * n)) << (8 * off);
                let _ = word.try_update(Relaxed, Relaxed, |old| Some(old & !mask | u64::from_le_bytes(new)));
            }
            (at, from) = (at + n, &from[n..]);
        }
    }
    fn copy_out(&self, at: usize, to: &mut [u8]) {
        assert!(at + to.len() <= BLOCK);
        let mut done = 0;
        while done < to.len() {
            let (i, off) = ((at + done) / 8, (at + done) % 8);
            let n = (8 - off).min(to.len() - done);
            let word = self.cells()[i].load(std::sync::atomic::Ordering::Relaxed).to_le_bytes();
            to[done..done + n].copy_from_slice(&word[off..off + n]);
            done += n;
        }
    }
    fn copy_from(&self, from: &Self) {
        for (to, from) in self.cells().iter().zip(from.cells()) {
            to.store(from.load(std::sync::atomic::Ordering::Relaxed), std::sync::atomic::Ordering::Relaxed);
        }
    }
    fn refs(&self) -> u32 {
        Arc::strong_count(&self.0) as u32
    }
}

// ---------------------------------------------------------------- random numbers

#[derive(Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    pub fn fill(&mut self, buf: &mut [u8]) {
        for c in buf.chunks_mut(8) {
            let v = self.next().to_le_bytes();
            c.copy_from_slice(&v[..c.len()]);
        }
    }
}

// ---------------------------------------------------------------- disk

/// A whole disk image. Cloning shares the blocks.
pub type Image = Vec<Arc<Block>>;

#[derive(Clone)]
pub enum DiskEvent {
    /// From here on this may be on the disk.
    Write(u64, Arc<Block>),
    /// From here on all writes before are, except for these. They had not finished when the
    /// flush started. Given as places in the list of events.
    Flush(Vec<usize>),
}

#[derive(Default)]
pub struct DiskState {
    pub image: Image,
    pub events: Vec<DiskEvent>,
    pub record: bool,
    pub reads: u64,
    pub writes: u64,
    pub flushes: u64,
    /// Fail every write and flush once this many have been done.
    pub fail_writes_after: Option<u64>,
    /// Fail every read from now on.
    pub fail_reads: bool,
    /// What happens elsewhere during a flush, by the number of the flush.
    pub meanwhile: BTreeMap<u64, Box<dyn FnOnce() + Send>>,
    /// Flushes silently do nothing (to see whether the crash test notices).
    pub lie_about_flush: bool,
    /// Writes going on: the block, and which event it is.
    writing: BTreeMap<u64, usize>,
    /// Reads going on.
    reading: Vec<Reading>,
    next_read: u64,
}

struct Reading {
    id: u64,
    at: u64,
    /// Which of the blocks were being written at some time during the read. It gets garbage for
    /// those. That may happen when a block is freed and used again while somebody reads it.
    torn: Vec<bool>,
}

#[derive(Default)]
struct Medium {
    state: Mutex<DiskState>,
    /// Requests take a while, a different one each time, so that threads get in each other's way.
    slow: AtomicBool,
}

#[derive(Clone)]
pub struct SimDisk(Arc<Medium>);

impl SimDisk {
    pub fn new(blocks: usize) -> Self {
        let zero = Arc::new([0; BLOCK]);
        Self::from_image(vec![zero; blocks])
    }
    pub fn from_image(image: Image) -> Self {
        let state = Mutex::new(DiskState { image, ..Default::default() });
        SimDisk(Arc::new(Medium { state, ..Default::default() }))
    }
    pub fn state(&self) -> MutexGuard<'_, DiskState> {
        self.0.state.lock().unwrap()
    }
    pub fn image(&self) -> Image {
        self.state().image.clone()
    }
    pub fn start_recording(&self) {
        let mut d = self.state();
        d.record = true;
        d.events.clear();
    }
    pub fn events(&self) -> usize {
        self.state().events.len()
    }
    pub fn flushes(&self) -> u64 {
        self.state().flushes
    }
    pub fn be_slow(&self) {
        self.0.slow.store(true, SeqCst);
    }
    fn take_a_while(&self) {
        may_sleep();
        if self.0.slow.load(SeqCst) {
            thread_local! { static R: RefCell<Rng> = RefCell::new(Rng(LIVE.get() as u64)) }
            match R.with(|r| r.borrow_mut().below(8)) {
                0 => std::thread::sleep(Duration::from_micros(200)),
                1..4 => std::thread::yield_now(),
                _ => {}
            }
        }
    }
    fn write_allowed(d: &mut DiskState) -> Result<(), Io> {
        match &mut d.fail_writes_after {
            Some(0) => Err(Io),
            Some(n) => {
                *n -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }
}

impl Disk<Mem> for SimDisk {
    fn blocks(&self) -> u64 {
        self.state().image.len() as u64
    }
    fn read(&self, at: u64, pages: &[Mem]) -> Result<(), Io> {
        may_sleep();
        let blocks = at..at + pages.len() as u64;
        let id;
        {
            let mut d = self.state();
            if d.fail_reads {
                return Err(Io);
            }
            d.reads += 1;
            d.next_read += 1;
            id = d.next_read;
            let torn = blocks.clone().map(|b| d.writing.contains_key(&b)).collect();
            d.reading.push(Reading { id, at, torn });
        }
        self.take_a_while();
        let mut d = self.state();
        let i = d.reading.iter().position(|r| r.id == id).unwrap();
        let r = d.reading.swap_remove(i);
        for ((b, p), torn) in blocks.zip(pages).zip(r.torn) {
            p.copy_in(0, if torn { &[0xBD; BLOCK] } else { &d.image[b as usize][..] });
        }
        Ok(())
    }
    fn write(&self, pages: &[(u64, Mem)]) -> Result<(), Io> {
        may_sleep();
        for (at, p) in pages {
            let mut d = self.state();
            Self::write_allowed(&mut d)?;
            let b = Arc::new(*p.bytes());
            d.writes += 1;
            let event = if d.record { d.events.len() } else { usize::MAX };
            if d.record {
                d.events.push(DiskEvent::Write(*at, b.clone()));
            }
            for r in &mut d.reading {
                if let Some(torn) = at.checked_sub(r.at).and_then(|i| r.torn.get_mut(i as usize)) {
                    *torn = true;
                }
            }
            assert!(d.writing.insert(*at, event).is_none(), "block {at} is written twice at a time");
            d.image[*at as usize] = b.clone();
            drop(d);
            self.take_a_while();
            assert!(p.bytes() == &*b, "block {at} changes while it is written");
        }
        let mut d = self.state();
        for (at, _) in pages {
            d.writing.remove(at);
        }
        Ok(())
    }
    fn flush(&self) -> Result<(), Io> {
        may_sleep();
        let (mut missed, start, meanwhile) = {
            let mut d = self.state();
            Self::write_allowed(&mut d)?;
            d.flushes += 1;
            let n = d.flushes;
            (d.writing.values().copied().collect::<Vec<_>>(), d.events.len(), d.meanwhile.remove(&n))
        };
        if let Some(f) = meanwhile {
            f();
        }
        self.take_a_while();
        let mut d = self.state();
        if d.record && !d.lie_about_flush {
            missed.extend((start..d.events.len()).filter(|&i| matches!(d.events[i], DiskEvent::Write(..))));
            d.events.push(DiskEvent::Flush(missed));
        }
        Ok(())
    }
}

/// A write that no flush has covered yet.
#[derive(Clone)]
pub struct Pending {
    event: usize,
    pub at: u64,
    pub data: Arc<Block>,
}

/// Goes one event on. `durable` is what is certainly on the disk, `pending` what may be.
pub fn advance(durable: &mut Image, pending: &mut Vec<Pending>, event: usize, e: &DiskEvent) {
    match e {
        DiskEvent::Write(at, data) => pending.push(Pending { event, at: *at, data: data.clone() }),
        DiskEvent::Flush(missed) => pending.retain(|p| {
            let covered = !missed.contains(&p.event);
            if covered {
                durable[p.at as usize] = p.data.clone();
            }
            !covered
        }),
    }
}

/// How a crash treats the writes that no flush has covered yet.
#[derive(Clone, Copy, Debug)]
pub enum Lost {
    /// None reached the disk.
    All,
    /// All reached the disk.
    Nothing,
    /// Each 512-byte sector was written or not, by this seed.
    Random(u64),
    /// Whole blocks were written or not, by this seed.
    Blocks(u64),
    /// All but one block reached the disk, by this seed.
    One(u64),
    /// All reached the disk, but the last one was cut off at some byte. Disks write whole
    /// sectors, so this is worse than what happens.
    Torn(u64),
}

/// The disk after the power went out behind `unflushed`, which came after `durable`.
pub fn crash(durable: &Image, unflushed: &[Pending], lost: Lost) -> Image {
    let mut img = durable.clone();
    match lost {
        Lost::All => {}
        Lost::Nothing => {
            for Pending { at, data: b, .. } in unflushed {
                img[*at as usize] = b.clone();
            }
        }
        Lost::Blocks(seed) => {
            let mut r = Rng(seed);
            for Pending { at, data: b, .. } in unflushed {
                if r.chance(50) {
                    img[*at as usize] = b.clone();
                }
            }
        }
        Lost::One(seed) => {
            let miss = Rng(seed).below(unflushed.len().max(1) as u64) as usize;
            for (_, Pending { at, data: b, .. }) in unflushed.iter().enumerate().filter(|(i, _)| *i != miss) {
                img[*at as usize] = b.clone();
            }
        }
        Lost::Torn(seed) => {
            let mut r = Rng(seed);
            // Most of what matters is at the start of a block.
            let most = [64, 512, BLOCK as u64][r.below(3) as usize];
            for (i, Pending { at, data: b, .. }) in unflushed.iter().enumerate() {
                let mut new = **b;
                if i + 1 == unflushed.len() {
                    let cut = r.below(most) as usize;
                    new[cut..].copy_from_slice(&img[*at as usize][cut..]);
                }
                img[*at as usize] = Arc::new(new);
            }
        }
        Lost::Random(seed) => {
            let mut r = Rng(seed);
            // Often lose only a little, which is the harder case for a checksum.
            let keep = [50, 90, 98][r.below(3) as usize];
            for Pending { at, data: b, .. } in unflushed {
                let mut cur = *img[*at as usize];
                for s in 0..8 {
                    if r.chance(keep) {
                        cur[s * 512..][..512].copy_from_slice(&b[s * 512..][..512]);
                    }
                }
                img[*at as usize] = Arc::new(cur);
            }
        }
    }
    img
}

/// A formatted disk and its mounted filesystem.
pub fn fresh(blocks: usize) -> (SimDisk, TestFs) {
    let disk = SimDisk::new(blocks);
    format::<Mem, _>(&disk, &Format { uuid: *b"ondol-test-uuid!", now: now(), ..Default::default() }).expect("format");
    let (fs, rec) = Fs::mount(disk.clone(), PLENTY).expect("mount");
    assert_eq!(rec, Default::default(), "a new filesystem has nothing to recover");
    (disk, fs)
}

/// Mounts an image and gives back the disk under it too.
pub fn remount(image: Image) -> (SimDisk, TestFs, ondol_fs::Recovery) {
    let disk = SimDisk::from_image(image);
    let (fs, rec) = Fs::mount(disk.clone(), PLENTY).expect("mount");
    (disk, fs, rec)
}

pub fn read_all(fs: &TestFs, ino: u32) -> Vec<u8> {
    let size = fs.attr(ino).unwrap().size as usize;
    let mut v = vec![0xAA; size];
    let mut at = 0;
    while at < size {
        let n = fs.read(ino, at as u64, &mut v[at..]).unwrap();
        assert!(n > 0, "read stops before the end");
        at += n;
    }
    assert_eq!(fs.read(ino, size as u64, &mut [0; 8]).unwrap(), 0);
    v
}

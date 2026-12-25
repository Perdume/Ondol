//! Virtio block devices over PCI, modern interface, legacy interrupts, and for each device one queue
//! (docs/FS.md section 6; the numbers are from the VIRTIO 1.1 specification).
//!
//! Any number of tasks have requests in the queue at the same time. Its lock is held only to fill
//! descriptors in and to take finished requests out, and whoever holds it does the latter for
//! everybody. `tests/disk/protocol.py` goes through every order in which that can happen.

use super::virtio::{self, Bell, DEVICE_WRITES, Desc, MAX_QUEUE, NEXT, Ring, Transport};
use crate::arch::{irq_register, now_ns};
use crate::mm::frame::alloc_contig;
use crate::mm::phys_to_virt;
use crate::sync::{KCell, Once, WaitQueue};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr::null;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use ondol_fs::{BLOCK, Io};

const DEVICES: [u16; 2] = [0x1001, 0x1042];

// Feature bits.
const SIZE_MAX: u64 = 1 << 1;
const SEG_MAX: u64 = 1 << 2;
const READ_ONLY: u64 = 1 << 5;
const BLK_SIZE: u64 = 1 << 6;
const FLUSH: u64 = 1 << 9;

const SECTORS_PER_BLOCK: u64 = BLOCK as u64 / 512;
/// Data segments in a request, so that two of the largest fit in the queue.
const MAX_SEGMENTS: usize = MAX_QUEUE as usize / 2 - 2;
/// Descriptors that are kept for writing to a swap disk: one request with as many pages as
/// `mm::swap` writes at a time. Without them the way to free memory could be blocked by requests
/// whose makers wait for memory themselves.
const FOR_SWAP: u16 = 32 + 2;
/// Disks beyond these are left alone. There are no numbers for more, and `mkimage` makes names for as many.
const MAX_DISKS: usize = 16;
/// How long to wait before looking at the queue even without an interrupt.
const LOOK_AGAIN: u64 = 1_000_000_000;
/// The device is given up when it has not finished anything for this long.
const GIVE_UP: u64 = 30_000_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Op {
    Read = 0,
    Write = 1,
    Flush = 4,
}

/// The parts of a request that are not data. The device reads the first three and writes the last.
#[repr(C)]
struct Slot {
    op: u32,
    zero: u32,
    sector: u64,
    status: u8,
    _pad: [u8; 15],
}

/// What the requests of one call to `carry_out` have in common. It lives on the stack of the
/// caller or in the memory of `mm::swap`, which stays until `left` is zero. All of it is only used
/// with the queue locked.
#[derive(Default)]
pub struct Call {
    /// Requests that the device has.
    left: AtomicU32,
    failed: AtomicBool,
}

impl Call {
    pub const fn new() -> Call {
        Call { left: AtomicU32::new(0), failed: AtomicBool::new(false) }
    }

    /// Makes it ready for the next use. The one before must be over.
    pub fn renew(&self) {
        assert!(self.left.load(Ordering::Relaxed) == 0, "the disk still works on the last call");
        self.failed.store(false, Ordering::Relaxed);
    }
}

/// Our notes on a request that the device has.
#[derive(Clone, Copy)]
struct Request {
    call: *const Call,
    /// Its last descriptor, and how many it has.
    last: u16,
    len: u16,
}

const NO_REQUEST: Request = Request { call: null(), last: 0, len: 0 };

/// The ring, and what we know about the requests in it.
struct Queue {
    ring: Ring,
    slots: *mut Slot,
    slots_pa: u64,
    /// Free descriptors are a list: its start, its length, and what follows each. In a request
    /// `next` says the same about its descriptors.
    free: u16,
    room: u16,
    /// So many of them are not for ordinary requests.
    kept: u16,
    next: [u16; MAX_QUEUE as usize],
    /// By first descriptor, like the slots.
    requests: [Request; MAX_QUEUE as usize],
    /// When the device last finished something, or got something to do.
    alive: u64,
    /// The device stopped answering and was switched off.
    dead: bool,
}

// SAFETY: the slots are in frames that belong to the queue for good. The pointers in `requests` lead to
// a `Call`, which is made of atomics and outlives its requests.
unsafe impl Send for Queue {}

impl Queue {
    fn new(ring: Ring) -> Queue {
        const { assert!(size_of::<Slot>() * MAX_QUEUE as usize <= 2 * BLOCK) };
        let slots_pa = alloc_contig(2).expect("no memory for the disk queue");
        Queue {
            room: ring.size,
            ring,
            slots: phys_to_virt(slots_pa) as *mut Slot,
            slots_pa,
            free: 0,
            kept: 0,
            next: core::array::from_fn(|i| i as u16 + 1),
            requests: [NO_REQUEST; MAX_QUEUE as usize],
            alive: 0,
            dead: false,
        }
    }

    /// Adds a request whose data is the blocks at these physical addresses. There must be room for
    /// two descriptors more than that.
    fn push(&mut self, call: &Call, op: Op, sector: u64, data: impl ExactSizeIterator<Item = u64>) {
        let (head, len) = (self.free, data.len() as u16 + 2);
        assert!(len <= self.room, "the disk queue has no room");
        let slot = Slot { op: op as u32, zero: 0, sector, status: 0xff, _pad: [0; 15] };
        // SAFETY: there is a slot for every descriptor, and the device has given this one back.
        unsafe { self.slots.add(head as usize).write_volatile(slot) };
        let slot = self.slots_pa + head as u64 * size_of::<Slot>() as u64;
        let status = core::mem::offset_of!(Slot, status);
        let to_or_from = if op == Op::Read { DEVICE_WRITES } else { 0 };
        let data = data.map(|pa| (pa, BLOCK, to_or_from | NEXT));
        let parts = core::iter::once((slot, status, NEXT)).chain(data);
        let (mut at, mut last) = (head, head);
        for (addr, len, flags) in parts.chain([(slot + status as u64, 1, DEVICE_WRITES)]) {
            let next = self.next[at as usize];
            let d = Desc { addr, len: len as u32, flags, next };
            self.ring.describe(at, d);
            (last, at) = (at, next);
        }
        self.free = at;
        self.room -= len;
        self.requests[head as usize] = Request { call, last, len };
        call.left.fetch_add(1, Ordering::Relaxed);
        self.ring.push(head);
    }

    /// Makes the new requests visible. True if the device wants to be told.
    fn publish(&mut self) -> bool {
        if self.ring.is_news() && self.ring.is_idle() {
            self.alive = now_ns();
        }
        self.ring.publish()
    }

    /// Takes finished requests out, whosever they are. Says how many.
    fn reap(&mut self) -> u32 {
        if self.dead {
            return 0;
        }
        let mut count = 0;
        while let Some((head, _)) = self.ring.pop() {
            let known = self.requests.get(head as usize).is_some_and(|r| r.len > 0);
            assert!(known, "the disk finished a request that it did not have: {head}");
            // SAFETY: in bounds, as the array of requests is not larger.
            let good = unsafe { (&raw const (*self.slots.add(head as usize)).status).read_volatile() == 0 };
            self.finish(head as u16, good);
            count += 1;
        }
        if count > 0 {
            self.alive = now_ns();
        }
        count
    }

    /// Tells the caller about a request, and takes its descriptors back.
    fn finish(&mut self, head: u16, good: bool) {
        let r = core::mem::replace(&mut self.requests[head as usize], NO_REQUEST);
        self.next[r.last as usize] = self.free;
        self.free = head;
        self.room += r.len;
        // SAFETY: `left` still counts this request, so the caller has not returned. It looks at
        // `left` only with the queue locked, which it is until we are done here.
        let call = unsafe { &*r.call };
        if !good {
            call.failed.store(true, Ordering::Relaxed);
        }
        call.left.fetch_sub(1, Ordering::Relaxed);
    }

    /// Whether requests have been waiting for the device for too long.
    fn is_stuck(&self) -> bool {
        !self.dead && !self.ring.is_idle() && now_ns().saturating_sub(self.alive) > GIVE_UP
    }
}

pub struct Device {
    transport: Transport,
    bell: Bell,
    /// In blocks of 4096 bytes.
    pub blocks: u64,
    max_segments: usize,
    has_cache: bool,
    pub read_only: bool,
    queue: KCell<Queue>,
    /// Everybody who waits for the device: for a request to finish, or for room to make one.
    progress: WaitQueue,
    /// The same for those who write to it as a swap disk. They have a line of their own, with room
    /// for all of them from the start, so that getting in line takes no memory.
    swappers: WaitQueue,
}

static DISKS: Once<Vec<Device>> = Once::new();

/// In the order in which they are on the bus.
pub fn disks() -> &'static [Device] {
    DISKS.get().map_or(&[], |d| d.as_slice())
}

/// Starts all virtio disks. The errors are reasons for a panic: nobody attaches a disk for us to go
/// on without it.
pub fn init() -> Result<(), &'static str> {
    let mut disks = Vec::new();
    while let Some(f) = virtio::find(DEVICES, disks.len()) {
        if disks.len() == MAX_DISKS {
            kprintln!("disk: more than {MAX_DISKS} disks, using the first");
            break;
        }
        let transport = Transport::open(&f)?;
        disks.push(start(transport).inspect_err(|_| transport.give_up())?);
    }
    if disks.is_empty() {
        return Err("there is no virtio disk");
    }
    DISKS.set(disks);
    // One handler for all on a line, and only now: it looks for the disks in the list.
    let lines = self::disks().iter().fold(0u32, |all, d| all | 1 << d.transport.irq);
    (0..16).filter(|i| lines & 1 << i != 0).for_each(|i| irq_register(i, interrupt));
    self::disks().iter().for_each(|d| d.transport.go());
    Ok(())
}

/// Everything up to the point where the device may be used.
fn start(t: Transport) -> Result<Device, &'static str> {
    let features = t.negotiate(SIZE_MAX | SEG_MAX | READ_ONLY | BLK_SIZE | FLUSH)?;
    let config = &t.config;
    let has = |f: u64| features & f != 0;
    let sectors = config.read::<u32>(0) as u64 | (config.read::<u32>(4) as u64) << 32;
    if has(SIZE_MAX) && (config.read::<u32>(8) as usize) < BLOCK {
        return Err("it wants segments below 4096 bytes");
    }
    if has(BLK_SIZE) && config.read::<u32>(20) as usize > BLOCK {
        return Err("it has sectors above 4096 bytes");
    }
    let max_segments = if has(SEG_MAX) { config.read::<u32>(12).max(1) as usize } else { 1 };
    let max_segments = max_segments.min(MAX_SEGMENTS);
    let (ring, bell) = t.queue(0, 3)?;
    Ok(Device {
        transport: t,
        bell,
        blocks: sectors / SECTORS_PER_BLOCK,
        max_segments,
        has_cache: has(FLUSH),
        read_only: has(READ_ONLY),
        queue: KCell::new(Queue::new(ring)),
        progress: WaitQueue::new(),
        swappers: WaitQueue::new(),
    })
}

fn interrupt() {
    for d in disks().iter().filter(|d| d.transport.has_news()) {
        d.queue.with(|q| q.reap());
        // Even if there was nothing: another CPU may have been faster, and that one tells nobody
        // but itself in time.
        d.tell();
    }
}

impl Device {
    /// Moves `count` blocks and returns when the device has done all of it. `get(i)` gives the
    /// disk block and the physical address of the memory of the i-th.
    pub fn transfer(&self, op: Op, count: usize, get: impl Fn(usize) -> (u64, u64)) -> Result<(), Io> {
        if op == Op::Write && self.read_only {
            return Err(Io);
        }
        let mut done = 0;
        self.carry_out(|q, call| {
            let keep = q.kept;
            self.feed(q, call, op, count, &mut done, keep, &get)
        })
    }

    /// Makes requests for the blocks from `done` on, as long as there are more than `keep` free
    /// descriptors. True if these were all.
    #[allow(clippy::too_many_arguments)]
    fn feed(&self, q: &mut Queue, call: &Call, op: Op, count: usize, done: &mut usize, keep: u16, get: &impl Fn(usize) -> (u64, u64)) -> bool {
        while *done < count {
            let at = *done;
            let most = (count - at).min(self.max_segments).min(q.room.saturating_sub(2 + keep) as usize);
            if most == 0 {
                return false;
            }
            let first = get(at).0;
            let run = (1..most).take_while(|&k| get(at + k).0 == first + k as u64).count() + 1;
            q.push(call, op, first * SECTORS_PER_BLOCK, (0..run).map(|k| get(at + k).1));
            *done += run;
        }
        true
    }

    /// Makes everything written so far survive a power cut. Requests that `transfer` has
    /// returned for are finished, which is what the device needs to include them.
    pub fn flush(&self) -> Result<(), Io> {
        let mut pushed = !self.has_cache;
        self.carry_out(|q, call| {
            if !pushed && q.room >= 2 + q.kept {
                q.push(call, Op::Flush, 0, core::iter::empty());
                pushed = true;
            }
            pushed
        })
    }

    /// Lets `push` put requests in the queue until it says that these were all, and waits for them.
    fn carry_out(&self, mut push: impl FnMut(&mut Queue, &Call) -> bool) -> Result<(), Io> {
        let call = Call::default();
        // All of this happens in the condition, that is, after getting in line. What finishes after
        // the look at the queue wakes us then.
        let mut look = || {
            let (over, others) = self.turn(&call, &mut push);
            if others {
                // The interrupt will do it, but only when some CPU leaves the kernel.
                self.tell();
            }
            over
        };
        loop {
            match self.progress.wait_until(false, Some(now_ns() + LOOK_AGAIN), &mut look) {
                Ok(r) => return r,
                Err(_) => self.check(),
            }
        }
    }

    /// Takes finished requests out and lets `push` make more. The result once `call` is over, and
    /// whether requests of others were among the finished ones.
    fn turn(&self, call: &Call, mut push: impl FnMut(&mut Queue, &Call) -> bool) -> (Option<Result<(), Io>>, bool) {
        let (over, ring, others) = self.queue.with(|q| {
            let had = call.left.load(Ordering::Relaxed);
            let reaped = q.reap();
            let others = reaped > had - call.left.load(Ordering::Relaxed);
            if q.dead {
                call.failed.store(true, Ordering::Relaxed);
            }
            let all = q.dead || push(q, call);
            (all && call.left.load(Ordering::Relaxed) == 0, q.publish(), others)
        });
        if ring {
            self.bell.ring();
        }
        let result = || if call.failed.load(Ordering::Relaxed) { Err(Io) } else { Ok(()) };
        (over.then(result), others)
    }

    /// Everybody looks at the queue again.
    fn tell(&self) {
        self.progress.wake_all();
        self.swappers.wake_all();
    }

    // --- swapping out ---------------------------------------------------------------------------

    /// Before the first `swap_turn`: sets descriptors aside, and room in line for so many tasks.
    /// Returns how many of the largest requests fit into what is set aside.
    pub fn prepare_for_swap(&self, tasks: usize) -> usize {
        self.swappers.reserve(tasks);
        self.queue.with(|q| {
            // Ordinary requests must be able to go on, too, with three descriptors at least.
            if q.ring.size >= 16 {
                q.kept = FOR_SWAP.min(q.ring.size / 4);
            }
            (q.kept / 3).min(1) as usize
        })
    }

    /// Nobody swaps to it any more.
    pub fn done_with_swap(&self) {
        self.queue.with(|q| q.kept = 0);
        self.tell();
    }

    /// Goes on with writing `count` blocks, `done` of which have been handed over already, and
    /// takes out what the device has finished. Neither sleeps nor wakes anybody nor uses the heap.
    /// The result once all is over; and if the second part of the answer is true, others have to
    /// hear about theirs (`tell_all`).
    pub fn swap_turn(&self, call: &'static Call, count: usize, done: &mut usize, get: impl Fn(usize) -> (u64, u64)) -> (Option<Result<(), Io>>, bool) {
        if self.read_only {
            return (Some(Err(Io)), false);
        }
        self.turn(call, |q, call| self.feed(q, call, Op::Write, count, done, 0, &get))
    }

    pub fn tell_all(&self) {
        self.tell();
    }

    /// Sleeps until `turn` says that a `swap_turn` was the last one. There is no deadline, for that
    /// would take memory: `poke_swappers` ends the sleep now and then.
    pub fn wait_for_swap<R>(&self, mut turn: impl FnMut() -> Option<R>) -> R {
        self.swappers.wait(|| {
            let r = turn();
            if r.is_none() && self.queue.with(|q| q.is_stuck()) {
                self.check();
                return turn();
            }
            r
        })
    }

    /// Once a second, in case an interrupt was lost or the device does not answer any more.
    pub fn poke_swappers(&self) {
        self.swappers.wake_all();
    }

    /// Switches the device off if it does not answer any more. Every request then ends with an
    /// error, as do all that come later.
    fn check(&self) {
        let gave_up = self.queue.with(|q| {
            if q.reap() > 0 || !q.is_stuck() {
                return false;
            }
            // After this it no longer touches anybody's memory, so the callers may go.
            self.transport.reset();
            for head in 0..q.ring.size {
                if q.requests[head as usize].len > 0 {
                    q.finish(head, false);
                }
            }
            q.dead = true;
            true
        });
        if gave_up {
            kprintln!("disk: no answer for {} s, giving up on it", GIVE_UP / 1_000_000_000);
        }
        self.tell();
    }

    pub fn describe(&self) -> String {
        let cache = if self.has_cache { "write cache" } else { "no write cache" };
        let access = if self.read_only { ", read-only" } else { "" };
        format!("{} MiB, {cache}{access}", self.blocks / 256)
    }
}

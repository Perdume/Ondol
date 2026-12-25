//! The virtio block device over PCI, modern interface, one queue, legacy interrupts
//! (docs/FS.md section 6; the numbers are from the VIRTIO 1.1 specification).
//!
//! Any number of tasks have requests in the queue at the same time. Its lock is held only to fill
//! descriptors in and to take finished requests out, and whoever holds it does the latter for
//! everybody. `tests/disk/protocol.py` goes through every order in which that can happen.

use super::pci::{self, Function};
use crate::arch::{irq_register, now_ns};
use crate::mm::frame::alloc_contig;
use crate::mm::phys_to_virt;
use crate::sync::{KCell, Once, WaitQueue};
use core::ptr::null;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering, fence};
use ondol_fs::{BLOCK, Io};

const VENDOR: u16 = 0x1af4;
/// The transitional and the modern block device. Both speak the modern interface.
const DEVICES: [u16; 2] = [0x1001, 0x1042];
const VENDOR_CAPABILITY: u8 = 0x09;

// Device status bits.
const ACKNOWLEDGE: u8 = 1;
const DRIVER: u8 = 2;
const DRIVER_OK: u8 = 4;
const FEATURES_OK: u8 = 8;
const FAILED: u8 = 128;

// Feature bits.
const SIZE_MAX: u64 = 1 << 1;
const SEG_MAX: u64 = 1 << 2;
const READ_ONLY: u64 = 1 << 5;
const BLK_SIZE: u64 = 1 << 6;
const FLUSH: u64 = 1 << 9;
const VERSION_1: u64 = 1 << 32;

// Descriptor flags.
const NEXT: u16 = 1;
const DEVICE_WRITES: u16 = 2;

const SECTORS_PER_BLOCK: u64 = BLOCK as u64 / 512;
const MAX_QUEUE: u16 = 256;
/// Data segments in a request, so that two of the largest fit in the queue.
const MAX_SEGMENTS: usize = MAX_QUEUE as usize / 2 - 2;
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

/// A mapped group of device registers.
#[derive(Clone, Copy)]
struct Regs {
    at: *mut u8,
    len: u32,
}

// SAFETY: device registers, mapped for good on every CPU, and every use of them is a single access
// that the device takes from any CPU. After `start` only three are used. The bell may be rung by
// anybody at any time. Reading the interrupt register clears it, and only the handler does that. The
// status is written once more when the device is given up, with the queue locked.
unsafe impl Send for Regs {}
// SAFETY: as above.
unsafe impl Sync for Regs {}

impl Regs {
    fn place<T>(&self, off: u32) -> *mut T {
        assert!(off as usize + size_of::<T>() <= self.len as usize, "register {off:#x} is out of range");
        // SAFETY: inside the mapping.
        unsafe { self.at.add(off as usize) as *mut T }
    }
    fn read<T: Copy>(&self, off: u32) -> T {
        // SAFETY: a register of our device, naturally aligned as the specification lays them out.
        unsafe { self.place::<T>(off).read_volatile() }
    }
    fn write<T: Copy>(&self, off: u32, v: T) {
        // SAFETY: as above.
        unsafe { self.place::<T>(off).write_volatile(v) }
    }
    /// 64-bit registers are written in two halves.
    fn write_address(&self, off: u32, v: u64) {
        self.write(off, v as u32);
        self.write(off + 4, (v >> 32) as u32);
    }
}

/// Notification registers: one per queue, `unit` bytes apart.
struct Notify {
    regs: Regs,
    unit: u32,
}

/// The common registers.
mod common {
    pub const DEVICE_FEATURE_SELECT: u32 = 0;
    pub const DEVICE_FEATURE: u32 = 4;
    pub const DRIVER_FEATURE_SELECT: u32 = 8;
    pub const DRIVER_FEATURE: u32 = 12;
    pub const CONFIG_VECTOR: u32 = 16;
    pub const STATUS: u32 = 20;
    pub const QUEUE_SELECT: u32 = 22;
    pub const QUEUE_SIZE: u32 = 24;
    pub const QUEUE_VECTOR: u32 = 26;
    pub const QUEUE_ENABLE: u32 = 28;
    pub const QUEUE_NOTIFY_OFF: u32 = 30;
    pub const QUEUE_DESC: u32 = 32;
    pub const QUEUE_DRIVER: u32 = 40;
    pub const QUEUE_DEVICE: u32 = 48;
}

#[repr(C)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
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
/// caller, which stays until `left` is zero. All of it is only used with the queue locked.
#[derive(Default)]
struct Call {
    /// Requests that the device has.
    left: AtomicU32,
    failed: AtomicBool,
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

/// Memory shared with the device, and what we know about it. The device can write to some of it, so
/// nothing that matters is only there.
struct Queue {
    size: u16,
    desc: *mut Desc,
    avail: *mut u16,
    used: *mut u16,
    slots: *mut Slot,
    slots_pa: u64,
    /// Requests ever handed over, and those of them that the device knows of.
    pushed: u16,
    published: u16,
    /// Requests ever taken out.
    reaped: u16,
    /// Free descriptors are a list: its start, its length, and what follows each. In a request
    /// `next` says the same about its descriptors.
    free: u16,
    room: u16,
    next: [u16; MAX_QUEUE as usize],
    /// By first descriptor, like the slots.
    requests: [Request; MAX_QUEUE as usize],
    /// When the device last finished something, or got something to do.
    alive: u64,
    /// The device stopped answering and was switched off.
    dead: bool,
}

// SAFETY: the pointers to shared memory lead to frames that belong to the queue for good. Those in
// `requests` lead to a `Call`, which is made of atomics and outlives its requests.
unsafe impl Send for Queue {}

impl Queue {
    fn new(size: u16) -> (Queue, [u64; 3]) {
        // Descriptors fit in one page, the two rings in another, the slots in two.
        const { assert!(size_of::<Desc>() * MAX_QUEUE as usize <= BLOCK) };
        const { assert!(size_of::<Slot>() * MAX_QUEUE as usize <= 2 * BLOCK) };
        const RINGS: u64 = 1024;
        const { assert!(6 + 2 * MAX_QUEUE as u64 <= RINGS && RINGS + 6 + 8 * MAX_QUEUE as u64 <= BLOCK as u64) };
        let pa = alloc_contig(4).expect("no memory for the disk queue");
        let (avail, used, slots) = (pa + 4096, pa + 4096 + RINGS, pa + 8192);
        let q = Queue {
            size,
            desc: phys_to_virt(pa) as *mut Desc,
            avail: phys_to_virt(avail) as *mut u16,
            used: phys_to_virt(used) as *mut u16,
            slots: phys_to_virt(slots) as *mut Slot,
            slots_pa: slots,
            pushed: 0,
            published: 0,
            reaped: 0,
            free: 0,
            room: size,
            next: core::array::from_fn(|i| i as u16 + 1),
            requests: [NO_REQUEST; MAX_QUEUE as usize],
            alive: 0,
            dead: false,
        };
        (q, [pa, avail, used])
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
            // SAFETY: a free descriptor, and the device does not look before `publish`.
            unsafe { self.desc.add(at as usize).write_volatile(d) };
            (last, at) = (at, next);
        }
        self.free = at;
        self.room -= len;
        self.requests[head as usize] = Request { call, last, len };
        call.left.fetch_add(1, Ordering::Relaxed);
        // SAFETY: inside the ring.
        unsafe { self.avail.add(2 + (self.pushed % self.size) as usize).write_volatile(head) };
        self.pushed = self.pushed.wrapping_add(1);
    }

    /// Makes the new requests visible. True if the device wants to be told.
    fn publish(&mut self) -> bool {
        if self.published == self.pushed {
            return false;
        }
        if self.published == self.reaped {
            self.alive = now_ns();
        }
        self.published = self.pushed;
        fence(Ordering::SeqCst);
        // SAFETY: the index field of the available ring and the flags of the used ring. The device
        // clears the flag before it looks at the index for the last time, so in this order one of us
        // sees what the other did.
        unsafe {
            self.avail.add(1).write_volatile(self.pushed);
            fence(Ordering::SeqCst);
            self.used.read_volatile() & 1 == 0
        }
    }

    /// Takes finished requests out, whosever they are. Says how many.
    fn reap(&mut self) -> u32 {
        if self.dead {
            return 0;
        }
        // SAFETY: the index field of the used ring.
        let done = unsafe { self.used.add(1).read_volatile() };
        fence(Ordering::SeqCst);
        let mut count = 0;
        while self.reaped != done {
            let at = 2 + 4 * (self.reaped % self.size) as usize;
            // SAFETY: inside the ring. The numbers there are 32 bits wide, and ours fit in 16.
            let head = unsafe { self.used.add(at).read_volatile() };
            // SAFETY: in bounds, as the array of requests is not larger.
            let good = |head: u16| unsafe { (&raw const (*self.slots.add(head as usize)).status).read_volatile() == 0 };
            let known = self.requests.get(head as usize).is_some_and(|r| r.len > 0);
            assert!(known, "the disk finished a request that it did not have: {head}");
            self.finish(head, good(head));
            self.reaped = self.reaped.wrapping_add(1);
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
        !self.dead && self.published != self.reaped && now_ns().saturating_sub(self.alive) > GIVE_UP
    }
}

pub struct Device {
    common: Regs,
    notify: Regs,
    /// The register in `notify` that belongs to our queue.
    bell: u32,
    isr: Regs,
    /// In blocks of 4096 bytes.
    pub blocks: u64,
    max_segments: usize,
    has_cache: bool,
    read_only: bool,
    queue: KCell<Queue>,
    /// Everybody who waits for the device: for a request to finish, or for room to make one.
    progress: WaitQueue,
}

static DEVICE: Once<Device> = Once::new();

pub fn device() -> &'static Device {
    &DEVICE
}

/// Starts the first virtio disk. The errors are reasons for a panic: without it nothing can run.
pub fn init() -> Result<(), &'static str> {
    let f = pci::find(&|vendor, device| vendor == VENDOR && DEVICES.contains(&device)).ok_or("no virtio disk")?;
    f.enable();
    let irq = f.irq();
    if irq > 15 {
        return Err("the disk has no interrupt line");
    }
    let (common, _) = registers(&f, 1).ok_or("no common registers")?;
    let (notify, cap) = registers(&f, 2).ok_or("no notification registers")?;
    let (isr, _) = registers(&f, 3).ok_or("no interrupt register")?;
    let (config, _) = registers(&f, 4).ok_or("no disk registers")?;
    let notify = Notify { regs: notify, unit: f.read32(cap + 16) };
    match start(common, notify, isr, config) {
        Ok(d) => DEVICE.set(d),
        Err(why) => {
            common.write(common::STATUS, FAILED);
            return Err(why);
        }
    }
    irq_register(irq, interrupt);
    common.write(common::STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
    Ok(())
}

/// The registers that the capability of this type describes, and where that capability is.
fn registers(f: &Function, kind: u8) -> Option<(Regs, u8)> {
    f.capabilities(VENDOR_CAPABILITY).filter(|at| f.read8(at + 3) == kind).find_map(|at| {
        let len = f.read32(at + 12);
        let regs = f.map_bar(f.read8(at + 4), f.read32(at + 8), len)?;
        Some((Regs { at: regs, len }, at))
    })
}

fn reset(common: Regs) {
    common.write(common::STATUS, 0u8);
    while common.read::<u8>(common::STATUS) != 0 {
        core::hint::spin_loop();
    }
}

/// Everything up to the point where the device may be used.
fn start(common: Regs, notify: Notify, isr: Regs, config: Regs) -> Result<Device, &'static str> {
    reset(common);
    common.write(common::STATUS, ACKNOWLEDGE);
    common.write(common::STATUS, ACKNOWLEDGE | DRIVER);

    let mut offered = 0u64;
    for half in 0..2u32 {
        common.write(common::DEVICE_FEATURE_SELECT, half);
        offered |= (common.read::<u32>(common::DEVICE_FEATURE) as u64) << (32 * half);
    }
    if offered & VERSION_1 == 0 {
        return Err("the disk only speaks the legacy interface");
    }
    let features = offered & (VERSION_1 | SIZE_MAX | SEG_MAX | READ_ONLY | BLK_SIZE | FLUSH);
    for half in 0..2u32 {
        common.write(common::DRIVER_FEATURE_SELECT, half);
        common.write(common::DRIVER_FEATURE, (features >> (32 * half)) as u32);
    }
    common.write(common::STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK);
    if common.read::<u8>(common::STATUS) & FEATURES_OK == 0 {
        return Err("the disk does not accept our features");
    }

    let has = |f: u64| features & f != 0;
    let sectors = config.read::<u32>(0) as u64 | (config.read::<u32>(4) as u64) << 32;
    if has(SIZE_MAX) && (config.read::<u32>(8) as usize) < BLOCK {
        return Err("the disk wants segments below 4096 bytes");
    }
    if has(BLK_SIZE) && config.read::<u32>(20) as usize > BLOCK {
        return Err("the disk has sectors above 4096 bytes");
    }
    let max_segments = if has(SEG_MAX) { config.read::<u32>(12).max(1) as usize } else { 1 };
    let max_segments = max_segments.min(MAX_SEGMENTS);

    common.write(common::CONFIG_VECTOR, 0xffffu16);
    common.write(common::QUEUE_SELECT, 0u16);
    let size = common.read::<u16>(common::QUEUE_SIZE).min(MAX_QUEUE);
    if size < 3 || !size.is_power_of_two() {
        return Err("the disk has no usable queue");
    }
    let (queue, [desc, driver, device]) = Queue::new(size);
    let bell = common.read::<u16>(common::QUEUE_NOTIFY_OFF) as u32 * notify.unit;
    if bell.saturating_add(2) > notify.regs.len {
        return Err("the notification register is out of range");
    }
    common.write(common::QUEUE_SIZE, size);
    common.write(common::QUEUE_VECTOR, 0xffffu16);
    common.write_address(common::QUEUE_DESC, desc);
    common.write_address(common::QUEUE_DRIVER, driver);
    common.write_address(common::QUEUE_DEVICE, device);
    common.write(common::QUEUE_ENABLE, 1u16);
    Ok(Device {
        common,
        notify: notify.regs,
        bell,
        isr,
        blocks: sectors / SECTORS_PER_BLOCK,
        max_segments,
        has_cache: has(FLUSH),
        read_only: has(READ_ONLY),
        queue: KCell::new(queue),
        progress: WaitQueue::new(),
    })
}

/// The line may be shared, and reading the register is also what releases it.
fn interrupt() {
    if let Some(d) = DEVICE.get()
        && d.isr.read::<u8>(0) & 1 != 0
    {
        d.queue.with(|q| q.reap());
        // Even if there was nothing: another CPU may have been faster, and that one tells nobody
        // but itself in time.
        d.progress.wake_all();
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
            while done < count {
                let most = (count - done).min(self.max_segments).min(q.room.saturating_sub(2) as usize);
                if most == 0 {
                    return false;
                }
                let first = get(done).0;
                let run = (1..most).take_while(|&k| get(done + k).0 == first + k as u64).count() + 1;
                q.push(call, op, first * SECTORS_PER_BLOCK, (0..run).map(|k| get(done + k).1));
                done += run;
            }
            true
        })
    }

    /// Makes everything written so far survive a power cut. Requests that `transfer` has
    /// returned for are finished, which is what the device needs to include them.
    pub fn flush(&self) -> Result<(), Io> {
        let mut pushed = !self.has_cache;
        self.carry_out(|q, call| {
            if !pushed && q.room >= 2 {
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
            let (over, ring, others) = self.queue.with(|q| {
                let had = call.left.load(Ordering::Relaxed);
                let reaped = q.reap();
                let others = reaped > had - call.left.load(Ordering::Relaxed);
                if q.dead {
                    call.failed.store(true, Ordering::Relaxed);
                }
                let all = q.dead || push(q, &call);
                (all && call.left.load(Ordering::Relaxed) == 0, q.publish(), others)
            });
            if ring {
                self.notify.write(self.bell, 0u16);
            }
            if others {
                // The interrupt will do it, but only when some CPU leaves the kernel.
                self.progress.wake_all();
            }
            over.then(|| call.failed.load(Ordering::Relaxed))
        };
        loop {
            match self.progress.wait_until(false, Some(now_ns() + LOOK_AGAIN), &mut look) {
                Ok(failed) => return if failed { Err(Io) } else { Ok(()) },
                Err(_) => self.check(),
            }
        }
    }

    /// Switches the device off if it does not answer any more. Every request then ends with an
    /// error, as do all that come later.
    fn check(&self) {
        let gave_up = self.queue.with(|q| {
            if q.reap() > 0 || !q.is_stuck() {
                return false;
            }
            // After this it no longer touches anybody's memory, so the callers may go.
            reset(self.common);
            for head in 0..q.size {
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
        self.progress.wake_all();
    }

    pub fn describe(&self) {
        let cache = if self.has_cache { "write cache" } else { "no write cache" };
        let access = if self.read_only { ", read-only" } else { "" };
        kprintln!("disk: virtio, {} MiB, {cache}{access}", self.blocks / 256);
    }
}

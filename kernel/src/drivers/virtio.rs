//! What all virtio devices over PCI have in common: finding their registers in the modern layout,
//! agreeing on features, and the rings through which they get their work (VIRTIO 1.1).

use super::pci::{self, Function};
use crate::mm::frame::alloc_contig;
use crate::mm::phys_to_virt;
use alloc::vec::Vec;
use core::cell::Cell;
use core::sync::atomic::{Ordering, fence};

const VENDOR: u16 = 0x1af4;
const VENDOR_CAPABILITY: u8 = 0x09;

// Device status bits.
const ACKNOWLEDGE: u8 = 1;
const DRIVER: u8 = 2;
const DRIVER_OK: u8 = 4;
const FEATURES_OK: u8 = 8;
const FAILED: u8 = 128;

/// The feature that every modern device has.
pub const VERSION_1: u64 = 1 << 32;

// Descriptor flags.
pub const NEXT: u16 = 1;
pub const DEVICE_WRITES: u16 = 2;

/// The longest ring that we use.
pub const MAX_QUEUE: u16 = 256;
const PAGE: usize = 4096;

/// The device with one of these numbers, the transitional and the modern one, that has `before` others in
/// front of it on the bus. Both speak the modern interface.
pub fn find(devices: [u16; 2], before: usize) -> Option<Function> {
    let left = Cell::new(before);
    pci::find(&|vendor, device| {
        if vendor != VENDOR || !devices.contains(&device) {
            return false;
        }
        left.replace(left.get().saturating_sub(1)) == 0
    })
}

/// A mapped group of device registers.
#[derive(Clone, Copy)]
pub struct Regs {
    at: *mut u8,
    len: u32,
}

// SAFETY: device registers, mapped for good on every CPU, and every use of them is a single access
// that the device takes from any CPU. Once a device runs only three are used. The bell may be rung by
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

    pub fn read<T: Copy>(&self, off: u32) -> T {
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

/// The registers of one device.
#[derive(Clone, Copy)]
pub struct Transport {
    common: Regs,
    notify: Regs,
    /// The notification registers of the queues are this many bytes apart.
    unit: u32,
    isr: Regs,
    pub config: Regs,
    /// The line of the interrupt controller.
    pub irq: u8,
}

/// Tells the device that there is something in a queue.
pub struct Bell {
    notify: Regs,
    at: u32,
    queue: u16,
}

impl Bell {
    pub fn ring(&self) {
        self.notify.write(self.at, self.queue);
    }
}

/// The registers that the capability of this type describes, and where that capability is.
fn registers(f: &Function, kind: u8) -> Option<(Regs, u8)> {
    f.capabilities(VENDOR_CAPABILITY).filter(|at| f.read8(at + 3) == kind).find_map(|at| {
        let len = f.read32(at + 12);
        let regs = f.map_bar(f.read8(at + 4), f.read32(at + 8), len)?;
        Some((Regs { at: regs, len }, at))
    })
}

impl Transport {
    pub fn open(f: &Function) -> Result<Transport, &'static str> {
        f.enable();
        let irq = f.irq();
        if irq > 15 {
            return Err("it has no interrupt line");
        }
        let (common, _) = registers(f, 1).ok_or("it has no common registers")?;
        let (notify, cap) = registers(f, 2).ok_or("it has no notification registers")?;
        let (isr, _) = registers(f, 3).ok_or("it has no interrupt register")?;
        let (config, _) = registers(f, 4).ok_or("it has no registers of its own")?;
        Ok(Transport { common, notify, unit: f.read32(cap + 16), isr, config, irq })
    }

    /// Stops the device. After this it no longer touches any memory.
    pub fn reset(&self) {
        self.common.write(common::STATUS, 0u8);
        while self.common.read::<u8>(common::STATUS) != 0 {
            core::hint::spin_loop();
        }
    }

    /// Starts to talk to the device, and agrees on those of the `wanted` features that it offers. Gives them
    /// back.
    pub fn negotiate(&self, wanted: u64) -> Result<u64, &'static str> {
        let c = &self.common;
        self.reset();
        c.write(common::STATUS, ACKNOWLEDGE);
        c.write(common::STATUS, ACKNOWLEDGE | DRIVER);
        let mut offered = 0u64;
        for half in 0..2u32 {
            c.write(common::DEVICE_FEATURE_SELECT, half);
            offered |= (c.read::<u32>(common::DEVICE_FEATURE) as u64) << (32 * half);
        }
        if offered & VERSION_1 == 0 {
            return Err("it only speaks the legacy interface");
        }
        let features = offered & (VERSION_1 | wanted);
        for half in 0..2u32 {
            c.write(common::DRIVER_FEATURE_SELECT, half);
            c.write(common::DRIVER_FEATURE, (features >> (32 * half)) as u32);
        }
        c.write(common::STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK);
        if c.read::<u8>(common::STATUS) & FEATURES_OK == 0 {
            return Err("it does not accept our features");
        }
        c.write(common::CONFIG_VECTOR, 0xffffu16);
        Ok(features)
    }

    /// Sets up a queue with room for at least `least` descriptors.
    pub fn queue(&self, number: u16, least: u16) -> Result<(Ring, Bell), &'static str> {
        let c = &self.common;
        c.write(common::QUEUE_SELECT, number);
        let size = c.read::<u16>(common::QUEUE_SIZE).min(MAX_QUEUE);
        if size < least || !size.is_power_of_two() {
            return Err("it has no usable queue");
        }
        let at = c.read::<u16>(common::QUEUE_NOTIFY_OFF) as u32 * self.unit;
        if at.saturating_add(2) > self.notify.len {
            return Err("a notification register is out of range");
        }
        let (ring, [desc, driver, device]) = Ring::new(size).ok_or("there is no memory for its queue")?;
        c.write(common::QUEUE_SIZE, size);
        c.write(common::QUEUE_VECTOR, 0xffffu16);
        c.write_address(common::QUEUE_DESC, desc);
        c.write_address(common::QUEUE_DRIVER, driver);
        c.write_address(common::QUEUE_DEVICE, device);
        c.write(common::QUEUE_ENABLE, 1u16);
        Ok((ring, Bell { notify: self.notify, at, queue: number }))
    }

    /// From now on the device works.
    pub fn go(&self) {
        self.common.write(common::STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
    }

    /// Tells the device that we cannot use it.
    pub fn give_up(&self) {
        self.common.write(common::STATUS, FAILED);
    }

    /// Whether the device wanted to say something about its queues. Reading that is also what releases the
    /// interrupt line, which others may share.
    pub fn has_news(&self) -> bool {
        self.isr.read::<u8>(0) & 1 != 0
    }
}

/// A piece of memory for the device.
#[repr(C)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

/// Memory shared with the device through which it gets descriptors and gives them back. It can write to
/// some of that, so nothing that matters is only there.
pub struct Ring {
    pub size: u16,
    desc: *mut Desc,
    avail: *mut u16,
    used: *mut u16,
    /// Requests ever handed over, and those of them that the device knows of.
    pushed: u16,
    published: u16,
    /// Requests ever taken out.
    reaped: u16,
    quiet: bool,
}

// SAFETY: the pointers lead to frames that belong to the ring for good.
unsafe impl Send for Ring {}

impl Ring {
    /// Gives out the physical addresses of the three parts, too.
    fn new(size: u16) -> Option<(Ring, [u64; 3])> {
        // Descriptors fit in one page, and the two rings in another.
        const { assert!(size_of::<Desc>() * MAX_QUEUE as usize <= PAGE) };
        const RINGS: u64 = 1024;
        const { assert!(6 + 2 * MAX_QUEUE as u64 <= RINGS && RINGS + 6 + 8 * MAX_QUEUE as u64 <= PAGE as u64) };
        let pa = alloc_contig(2)?;
        let (avail, used) = (pa + PAGE as u64, pa + PAGE as u64 + RINGS);
        let ring = Ring {
            size,
            desc: phys_to_virt(pa) as *mut Desc,
            avail: phys_to_virt(avail) as *mut u16,
            used: phys_to_virt(used) as *mut u16,
            pushed: 0,
            published: 0,
            reaped: 0,
            quiet: false,
        };
        Some((ring, [pa, avail, used]))
    }

    /// Fills in a descriptor that the device does not have.
    pub fn describe(&mut self, at: u16, d: Desc) {
        assert!(at < self.size);
        // SAFETY: inside the table, and the device does not look before `publish`.
        unsafe { self.desc.add(at as usize).write_volatile(d) };
    }

    /// Hands over the request that begins with descriptor `head`.
    pub fn push(&mut self, head: u16) {
        // SAFETY: inside the ring.
        unsafe { self.avail.add(2 + (self.pushed % self.size) as usize).write_volatile(head) };
        self.pushed = self.pushed.wrapping_add(1);
    }

    /// Is there anything to publish?
    pub fn is_news(&self) -> bool {
        self.published != self.pushed
    }

    /// Makes the new requests visible. True if the device wants to be told.
    pub fn publish(&mut self) -> bool {
        if !self.is_news() {
            return false;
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

    /// Has the device finished a request that has not been taken out yet?
    pub fn is_finished(&self) -> bool {
        // SAFETY: the index field of the used ring.
        self.reaped != unsafe { self.used.add(1).read_volatile() }
    }

    /// Takes the next finished request out: its first descriptor, and how much the device has written.
    pub fn pop(&mut self) -> Option<(u32, u32)> {
        if !self.is_finished() {
            return None;
        }
        fence(Ordering::SeqCst);
        let at = 2 + 4 * (self.reaped % self.size) as usize;
        // SAFETY: inside the ring, whose entries are two numbers of 32 bits.
        let entry = unsafe { self.used.add(at).cast::<[u32; 2]>().read_volatile() };
        self.reaped = self.reaped.wrapping_add(1);
        Some((entry[0], entry[1]))
    }

    /// Has the device given everything back that it knows of?
    pub fn is_idle(&self) -> bool {
        self.published == self.reaped
    }

    /// Says whether the device should interrupt us when it is done with something. Whoever turns that on
    /// has to look at the ring once more.
    pub fn set_quiet(&mut self, quiet: bool) {
        // SAFETY: the flags of the available ring.
        unsafe { self.avail.write_volatile(quiet as u16) };
        fence(Ordering::SeqCst);
        self.quiet = quiet;
    }

    pub fn is_quiet(&self) -> bool {
        self.quiet
    }
}

/// A ring whose descriptors have a buffer each, for good. What goes through is copied once.
pub struct Buffers {
    pub ring: Ring,
    count: u16,
    bytes: usize,
    at: *mut u8,
    pa: u64,
}

// SAFETY: the buffers are in frames that belong to the ring for good.
unsafe impl Send for Buffers {}

impl Buffers {
    /// So many buffers of so many bytes, but not more than the ring has descriptors.
    pub fn new(ring: Ring, count: u16, bytes: usize) -> Option<Buffers> {
        let count = count.min(ring.size);
        let pa = alloc_contig((count as usize * bytes).div_ceil(PAGE))?;
        Some(Buffers { ring, count, bytes, at: phys_to_virt(pa) as *mut u8, pa })
    }

    pub fn all(&self) -> core::ops::Range<u16> {
        0..self.count
    }

    /// Hands buffer `i` to the device, of which `len` bytes count.
    pub fn push(&mut self, i: u16, len: usize, flags: u16) {
        assert!(i < self.count && len <= self.bytes);
        let addr = self.pa + (i as usize * self.bytes) as u64;
        self.ring.describe(i, Desc { addr, len: len as u32, flags, next: 0 });
        self.ring.push(i);
    }

    /// Hands all of a buffer to the device, for it to write there.
    pub fn offer(&mut self, i: u16) {
        self.push(i, self.bytes, DEVICE_WRITES);
    }

    /// Hands over every buffer, before the device has seen any.
    pub fn offer_all(&mut self) {
        self.all().for_each(|i| self.offer(i));
        self.ring.publish();
    }

    /// The next buffer that the device has given back, and how many bytes it says there are in it.
    pub fn pop(&mut self) -> Option<(u16, usize)> {
        let (i, len) = self.ring.pop()?;
        assert!(i < self.count as u32, "a device gave back a buffer that it did not have: {i}");
        Some((i as u16, (len as usize).min(self.bytes)))
    }

    /// Moves all buffers that the device has given back to `free`.
    pub fn reap(&mut self, free: &mut Vec<u16>) {
        while let Some((i, _)) = self.pop() {
            free.push(i);
        }
    }

    /// A buffer that the device does not have.
    pub fn buffer(&mut self, i: u16) -> &mut [u8] {
        assert!(i < self.count);
        // SAFETY: inside our frames, and only the owner of the ring asks for buffers of its own.
        unsafe { core::slice::from_raw_parts_mut(self.at.add(i as usize * self.bytes), self.bytes) }
    }
}

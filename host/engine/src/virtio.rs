//! What all virtio devices on the PCI bus have in common: configuration space, registers in the modern layout, rings,
//! and the interrupt line (VIRTIO 1.1). kernel/src/drivers/virtio.rs is the other side.

use crate::vm::{Memory, Vm};
use std::sync::atomic::Ordering::{Acquire, SeqCst};
use std::sync::atomic::{AtomicU16, fence};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

/// Where the registers of the devices begin, and how many bytes each has.
pub const WINDOW: u64 = 0xe000_0000;
pub const EACH: u64 = 0x4000;
/// The parts of it, of a page each.
const ISR: u32 = 0x1000;
const CONFIG: u32 = 0x2000;
const NOTIFY: u32 = 0x3000;

const DRIVER_OK: u8 = 4;
const VERSION_1: u64 = 1 << 32;
const LONGEST_QUEUE: u16 = 256;

const NEXT: u16 = 1;
const DEVICE_WRITES: u16 = 2;

/// A lock that does not care whether somebody has panicked: a panic ends the process anyway.
pub fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What makes one kind of device different from another.
pub trait Backend: Send + Sync {
    /// The number of the kind: 2 is a disk, 3 a console.
    fn kind(&self) -> u16;
    fn class(&self) -> u32;
    fn features(&self) -> u64;
    fn config(&self) -> &[u8];
    fn queues(&self) -> usize;
    /// There is something in this queue.
    fn notify(&self, vm: &Vm, me: &Device, queue: usize);
    fn reset(&self);
    /// The machine ends.
    fn stop(&self);
}

/// One request: a list of pieces to read from, and one of pieces to write to.
#[derive(Default)]
pub struct Chain {
    pub head: u16,
    pub from: Vec<(u64, u32)>,
    pub to: Vec<(u64, u32)>,
}

pub struct Queue {
    size: u16,
    desc: u64,
    avail: u64,
    used: u64,
    seen: u16,
    done: u16,
}

impl Queue {
    /// None if it is not all in memory, or not where the standard allows it: the rest relies on that.
    fn new(m: &Memory, s: &Setup) -> Option<Queue> {
        let [desc, avail, used] = s.at;
        let n = s.size as usize;
        let fits = |at: u64, len: usize, align: u64| at % align == 0 && m.at(at, len).is_some();
        (fits(desc, 16 * n, 16) && fits(avail, 6 + 2 * n, 2) && fits(used, 6 + 8 * n, 4))
            .then_some(Queue { size: s.size, desc, avail, used, seen: 0, done: 0 })
    }

    pub fn pop(&mut self, m: &Memory) -> Option<Chain> {
        let index = m.word::<u16>(self.avail + 2)?;
        if index == self.seen {
            return None;
        }
        fence(Acquire);
        let head = m.word::<u16>(self.avail + 4 + 2 * (self.seen % self.size) as u64)?;
        self.seen = self.seen.wrapping_add(1);
        let mut c = Chain { head, ..Chain::default() };
        let mut at = head;
        for _ in 0..self.size {
            let mut d = [0; 16];
            m.read(self.desc + 16 * (at % self.size) as u64, &mut d);
            let addr = u64::from_le_bytes(d[..8].try_into().unwrap());
            let len = u32::from_le_bytes(d[8..12].try_into().unwrap());
            let flags = u16::from_le_bytes([d[12], d[13]]);
            // What is not memory is left out: the request is too short then.
            if m.at(addr, len as usize).is_some() {
                if flags & DEVICE_WRITES != 0 { &mut c.to } else { &mut c.from }.push((addr, len));
            }
            if flags & NEXT == 0 {
                break;
            }
            at = u16::from_le_bytes([d[14], d[15]]);
        }
        Some(c)
    }

    /// Gives a request back, of which `len` bytes have been written. True if the driver wants to hear of it.
    pub fn push(&mut self, vm: &Vm, head: u16, len: u32) -> bool {
        let at = self.used + 4 + 8 * (self.done % self.size) as u64;
        vm.write_word(at, head as u32);
        vm.write_word(at + 4, len);
        self.done = self.done.wrapping_add(1);
        fence(SeqCst);
        vm.write_word(self.used + 2, self.done);
        fence(SeqCst);
        vm.memory.word::<u16>(self.avail).is_some_and(|flags| flags & 1 == 0)
    }
}

#[derive(Default, Clone, Copy)]
struct Setup {
    size: u16,
    on: bool,
    /// Descriptors, available ring, used ring
    at: [u64; 3],
}

#[derive(Default)]
struct Registers {
    feature_select: u32,
    driver_select: u32,
    driver_features: u64,
    status: u8,
    queue: u16,
    setup: Vec<Setup>,
}

pub struct Device {
    pub irq: u8,
    pub backend: Box<dyn Backend>,
    space: Mutex<[u32; 64]>,
    registers: Mutex<Registers>,
    queues: Vec<Mutex<Option<Queue>>>,
    isr: Mutex<u8>,
    /// Goes up with every reset.
    pub life: AtomicU16,
}

impl Device {
    pub fn new(number: usize, irq: u8, backend: Box<dyn Backend>) -> Device {
        let mut s = [0; 64];
        let kind = backend.kind() as u32;
        s[0] = (0x1040 + kind) << 16 | 0x1af4;
        s[1] = 1 << 20; // there is a list of capabilities
        s[2] = backend.class() << 8 | 1;
        s[4] = (WINDOW + EACH * number as u64) as u32;
        s[11] = kind << 16 | 0x1af4;
        s[13] = 0x40;
        s[15] = 1 << 8 | irq as u32;
        let config = backend.config().len() as u32;
        let mut at = 0x40;
        for (kind, offset, len, words) in [(1, 0, 56, 4), (3, ISR, 1, 4), (4, CONFIG, config, 4), (2, NOTIFY, 0x1000, 5)] {
            let next = if kind == 2 { 0 } else { at + 4 * words };
            s[at / 4] = kind << 24 | (4 * words as u32) << 16 | (next as u32) << 8 | 9;
            s[at / 4 + 2] = offset;
            s[at / 4 + 3] = len;
            if kind == 2 {
                s[at / 4 + 4] = 4; // bytes between the registers of two queues
            }
            at = next;
        }
        let queues = backend.queues();
        Device {
            irq,
            backend,
            space: Mutex::new(s),
            registers: Mutex::new(Registers { setup: fresh(queues), ..Registers::default() }),
            queues: (0..queues).map(|_| Mutex::new(None)).collect(),
            isr: Mutex::new(0),
            life: AtomicU16::new(0),
        }
    }

    pub fn read_space(&self, reg: usize) -> u32 {
        lock(&self.space)[reg]
    }

    /// The registers always answer where they were at first. Nobody has a reason to move them.
    pub fn write_space(&self, reg: usize, mask: u32, v: u32) {
        let may = match reg {
            1 => 0x0507,
            4 => !(EACH as u32 - 1),
            15 => 0xff,
            _ => 0,
        } & mask;
        let mut s = lock(&self.space);
        s[reg] = s[reg] & !may | v & may;
    }

    pub fn queue(&self, n: usize) -> MutexGuard<'_, Option<Queue>> {
        lock(&self.queues[n])
    }

    /// Something has been given back.
    pub fn interrupt(&self, vm: &Vm) {
        let mut isr = lock(&self.isr);
        *isr |= 1;
        vm.board.lines.set(vm, self.irq as usize, self as *const Device as usize, true);
    }

    pub fn read(&self, vm: &Vm, at: u32, len: usize) -> u32 {
        match at & 0xf000 {
            ISR => {
                let mut isr = lock(&self.isr);
                vm.board.lines.set(vm, self.irq as usize, self as *const Device as usize, false);
                core::mem::take(&mut *isr) as u32
            }
            CONFIG => {
                let mut b = [0; 4];
                let from = self.backend.config().get((at - CONFIG) as usize..).unwrap_or_default();
                b.iter_mut().zip(from).take(len).for_each(|(b, f)| *b = *f);
                u32::from_le_bytes(b)
            }
            0 => self.read_register(at),
            _ => 0,
        }
    }

    pub fn write(&self, vm: &Vm, at: u32, v: u32) {
        match at & 0xf000 {
            NOTIFY => {
                let q = ((at - NOTIFY) / 4) as usize;
                if q < self.queues.len() {
                    self.backend.notify(vm, self, q);
                }
            }
            0 => self.write_register(vm, at, v),
            _ => {}
        }
    }

    fn read_register(&self, at: u32) -> u32 {
        let r = lock(&self.registers);
        let q = r.setup.get(r.queue as usize).copied().unwrap_or_default();
        let half = |v: u64, second: bool| (v >> if second { 32 } else { 0 }) as u32;
        let features = self.backend.features() | VERSION_1;
        match at {
            0 => r.feature_select,
            4 if r.feature_select < 2 => half(features, r.feature_select == 1),
            8 => r.driver_select,
            12 if r.driver_select < 2 => half(r.driver_features, r.driver_select == 1),
            16 | 26 => 0xffff,
            18 => self.queues.len() as u32,
            20 => r.status as u32,
            22 => r.queue as u32,
            24 => q.size as u32,
            28 => q.on as u32,
            30 => r.queue as u32,
            32..56 => half(q.at[(at as usize - 32) / 8], at % 8 == 4),
            _ => 0,
        }
    }

    fn write_register(&self, vm: &Vm, at: u32, v: u32) {
        let mut r = lock(&self.registers);
        let queue = r.queue as usize;
        let put = |old: &mut u64, second: bool| {
            let shift = if second { 32 } else { 0 };
            *old = *old & !(0xffff_ffff << shift) | (v as u64) << shift;
        };
        match at {
            0 => r.feature_select = v,
            8 => r.driver_select = v,
            12 if r.driver_select < 2 => {
                let second = r.driver_select == 1;
                put(&mut r.driver_features, second);
            }
            20 if v as u8 == 0 => {
                *r = Registers { setup: fresh(self.queues.len()), ..Registers::default() };
                self.life.fetch_add(1, SeqCst);
                self.queues.iter().for_each(|q| *lock(q) = None);
                self.backend.reset();
                let mut isr = lock(&self.isr);
                *isr = 0;
                vm.board.lines.set(vm, self.irq as usize, self as *const Device as usize, false);
            }
            20 => {
                let started = v as u8 & DRIVER_OK & !r.status != 0;
                r.status = v as u8;
                if started {
                    for (q, s) in self.queues.iter().zip(&r.setup).filter(|(_, s)| s.on) {
                        *lock(q) = Queue::new(&vm.memory, s);
                    }
                }
            }
            22 => r.queue = v as u16,
            24..56 => {
                let Some(q) = r.setup.get_mut(queue) else { return };
                match at {
                    24 if (v as u16).is_power_of_two() && v as u16 <= LONGEST_QUEUE => q.size = v as u16,
                    28 => q.on = v & 1 != 0,
                    32.. => put(&mut q.at[(at as usize - 32) / 8], at % 8 == 4),
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

fn fresh(queues: usize) -> Vec<Setup> {
    vec![Setup { size: LONGEST_QUEUE, ..Setup::default() }; queues]
}

/// Lets a thread sleep until there is something to do.
#[derive(Default)]
pub struct Bell {
    rung: Mutex<bool>,
    changed: Condvar,
}

impl Bell {
    pub fn ring(&self) {
        *lock(&self.rung) = true;
        self.changed.notify_one();
    }

    pub fn wait(&self) {
        let mut rung = lock(&self.rung);
        while !core::mem::take(&mut *rung) {
            rung = self.changed.wait(rung).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

impl<T: Backend + ?Sized> Backend for std::sync::Arc<T> {
    fn kind(&self) -> u16 {
        (**self).kind()
    }
    fn class(&self) -> u32 {
        (**self).class()
    }
    fn features(&self) -> u64 {
        (**self).features()
    }
    fn config(&self) -> &[u8] {
        (**self).config()
    }
    fn queues(&self) -> usize {
        (**self).queues()
    }
    fn notify(&self, vm: &Vm, me: &Device, queue: usize) {
        (**self).notify(vm, me, queue);
    }
    fn reset(&self) {
        (**self).reset();
    }
    fn stop(&self) {
        (**self).stop();
    }
}

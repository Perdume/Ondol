//! Everything around the processors: interrupt controllers, the PCI bus, and the few old parts of a PC that the
//! kernel looks at (kernel/src/arch).

use crate::End;
use crate::apic::{self, Clock, Lines};
use crate::boot::Boot;
use crate::console::Console;
use crate::net::Card;
use crate::disk::Disk;
use crate::virtio::{Bell, Device, EACH, WINDOW, lock};
use crate::vm::Vm;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Something that takes bytes and may be slow. A thread writes to it, so that no processor has to wait.
pub struct Sink {
    to: Mutex<Option<Box<dyn Write + Send>>>,
    waiting: Mutex<Vec<u8>>,
    bell: Bell,
}

/// More than this makes the serial port busy. Twice as much is thrown away: whoever writes on has not looked.
const MUCH: usize = 1 << 20;

impl Sink {
    pub fn new(to: Option<Box<dyn Write + Send>>) -> Sink {
        Sink { to: Mutex::new(to), waiting: Mutex::default(), bell: Bell::default() }
    }

    fn put(&self, b: &[u8]) {
        let mut w = lock(&self.waiting);
        let first = w.is_empty();
        if w.len() < 2 * MUCH {
            w.extend_from_slice(b);
        }
        drop(w);
        if first {
            self.bell.ring();
        }
    }

    fn has_room(&self) -> bool {
        lock(&self.waiting).len() < MUCH
    }

    /// Until the machine ends, and everything is written.
    pub fn run(&self, stopping: &AtomicBool) {
        let mut to = lock(&self.to).take();
        loop {
            self.bell.wait();
            let last = stopping.load(SeqCst);
            loop {
                let b = core::mem::take(&mut *lock(&self.waiting));
                if b.is_empty() {
                    break;
                }
                if let Some(w) = &mut to
                    && w.write_all(&b).and_then(|()| w.flush()).is_err()
                {
                    to = None; // nobody is there any more
                }
            }
            if last {
                return;
            }
        }
    }
}

const RECEIVES: u8 = 1;
const SENT: u8 = 2;
/// As many bytes as a 16550 holds.
const FIFO: usize = 16;

/// COM1.
#[derive(Default)]
struct Uart {
    interrupts: u8,
    line: u8,
    modem: u8,
    scratch: u8,
    divisor: [u8; 2],
    received: VecDeque<u8>,
    /// Nobody has been told yet that everything is sent.
    sent: bool,
}

impl Uart {
    fn reason(&self) -> u8 {
        if self.interrupts & RECEIVES != 0 && !self.received.is_empty() {
            4
        } else if self.interrupts & SENT != 0 && self.sent {
            2
        } else {
            1
        }
    }
}

/// Channel 2 of the timer, the only one that anybody uses.
struct Timer {
    /// Low byte of the count, once it has come.
    low: Option<u8>,
    count: u16,
    started: Option<Instant>,
    gate: u8,
}

pub struct Board {
    pub clock: Clock,
    pub lines: Lines,
    pub boot: Boot,
    pub devices: Vec<Device>,
    consoles: Vec<Option<Arc<Console>>>,
    cards: Vec<Option<Arc<Card>>>,
    pub disks: Vec<Option<Arc<Disk>>>,
    pub serial: Sink,
    pub log: Sink,
    pub words: Sink,
    uart: Mutex<Uart>,
    /// The serial port has taken something in.
    room: Condvar,
    timer: Mutex<Timer>,
    clock_register: Mutex<u8>,
    pci_address: Mutex<u32>,
    /// What can be read at port 0x511 by its number, which one has been chosen, and how far it has been read.
    texts: Vec<(u16, Vec<u8>)>,
    text: Mutex<(u16, usize)>,
}

const SERIAL_LINE: usize = 4;
/// The lines that devices on the PCI bus share.
pub const PCI_LINES: [u8; 4] = [5, 9, 10, 11];

pub struct Parts {
    pub disks: Vec<Disk>,
    pub console: Option<Console>,
    pub card: Option<Card>,
    pub serial: Option<Box<dyn Write + Send>>,
    pub log: Option<Box<dyn Write + Send>>,
    pub words: Option<Box<dyn Write + Send>>,
    pub texts: Vec<(String, String)>,
}

impl Board {
    pub fn new(cpus: usize, boot: Boot, p: Parts) -> Board {
        let mut b = Board {
            clock: Clock::new(cpus),
            lines: Lines::new(),
            boot,
            devices: Vec::new(),
            consoles: Vec::new(),
            cards: Vec::new(),
            disks: Vec::new(),
            serial: Sink::new(p.serial),
            log: Sink::new(p.log),
            words: Sink::new(p.words),
            uart: Mutex::default(),
            room: Condvar::new(),
            timer: Mutex::new(Timer { low: None, count: 0, started: None, gate: 0 }),
            clock_register: Mutex::new(0),
            pci_address: Mutex::new(0),
            texts: directory(p.texts),
            text: Mutex::default(),
        };
        for d in p.disks {
            let d = Arc::new(d);
            b.add(Box::new(d.clone()));
            b.disks.push(Some(d));
            b.consoles.push(None);
            b.cards.push(None);
        }
        if let Some(c) = p.console {
            let c = Arc::new(c);
            b.add(Box::new(c.clone()));
            b.disks.push(None);
            b.consoles.push(Some(c));
            b.cards.push(None);
        }
        if let Some(c) = p.card {
            let c = Arc::new(c);
            b.add(Box::new(c.clone()));
            b.disks.push(None);
            b.consoles.push(None);
            b.cards.push(Some(c));
        }
        b
    }

    fn add(&mut self, d: Box<dyn crate::virtio::Backend>) {
        let n = self.devices.len();
        self.devices.push(Device::new(n, PCI_LINES[n % PCI_LINES.len()], d));
    }

    pub fn card(&self, device: usize) -> Option<&Card> {
        self.cards.get(device)?.as_deref()
    }

    pub fn console(&self, device: usize) -> Option<&Console> {
        self.consoles.get(device)?.as_deref()
    }

    pub fn stop(&self) {
        self.clock.stop();
        self.devices.iter().for_each(|d| d.backend.stop());
        [&self.serial, &self.log, &self.words].iter().for_each(|s| s.bell.ring());
        self.room.notify_all();
    }

    /// For the log of the kernel.
    pub fn note(&self, text: &str) {
        self.log.put(text.as_bytes());
    }

    // --- memory ---------------------------------------------------------------------------------

    pub fn read_memory(&self, vm: &Vm, pa: u64, len: usize) -> u32 {
        match pa {
            apic::IO..apic::IO_END => self.lines.read(pa),
            _ => match self.registers(pa) {
                Some((d, at)) => d.read(vm, at, len),
                None => !0,
            },
        }
    }

    pub fn write_memory(&self, vm: &Vm, pa: u64, _len: usize, v: u32) {
        match pa {
            apic::IO..apic::IO_END => self.lines.write(vm, pa, v),
            _ => {
                if let Some((d, at)) = self.registers(pa) {
                    d.write(vm, at, v);
                }
            }
        }
    }

    fn registers(&self, pa: u64) -> Option<(&Device, u32)> {
        let at = pa.checked_sub(WINDOW)?;
        self.devices.get((at / EACH) as usize).map(|d| (d, (at % EACH) as u32))
    }

    // --- ports ----------------------------------------------------------------------------------

    pub fn port_in(&self, vm: &Vm, port: u16, size: usize) -> u32 {
        match port {
            0x3f8..=0x3ff => self.serial_in(vm, port - 0x3f8) as u32,
            0x61 => {
                let t = lock(&self.timer);
                let over = t.started.is_some_and(|s| s.elapsed().as_nanos() as u64 * 1_193_182 / 1_000_000_000 >= t.count as u64);
                (t.gate & 3 | (over as u8) << 5) as u32
            }
            0x71 => read_clock(*lock(&self.clock_register) & 0x7f) as u32,
            0xe8 | 0xe9 => port as u32,
            0x511 if !self.texts.is_empty() => {
                let mut t = lock(&self.text);
                t.1 += 1;
                let b = self.texts.iter().find(|x| x.0 == t.0).and_then(|x| x.1.get(t.1 - 1));
                b.copied().unwrap_or(0) as u32
            }
            0xcf8 if size == 4 => *lock(&self.pci_address),
            0xcfc..=0xcff => {
                let shift = 8 * (port as u32 & 3);
                let Some((function, reg)) = self.pci_target() else { return !0 };
                let v = match function {
                    0 => HOST_BRIDGE.get(reg).copied().unwrap_or(0),
                    n => self.devices.get(n - 1).map_or(!0, |d| d.read_space(reg)),
                };
                v >> shift
            }
            // The keyboard controller has nothing to say, and is never busy. The old interrupt controllers are quiet.
            0x60 | 0x64 | 0x20 | 0x21 | 0xa0 | 0xa1 | 0x604 => 0,
            _ => !0,
        }
    }

    pub fn port_out(&self, vm: &Vm, port: u16, size: usize, v: u32) {
        let b = v as u8;
        match port {
            0x3f8..=0x3ff => self.serial_out(vm, port - 0x3f8, b),
            0xe9 => self.log.put(&[b]),
            0xe8 => self.words.put(&[b]),
            0x43 if b >> 6 == 2 => {
                let mut t = lock(&self.timer);
                (t.low, t.started) = (None, None);
            }
            0x42 => {
                let mut t = lock(&self.timer);
                match t.low.take() {
                    None => t.low = Some(b),
                    Some(low) => {
                        t.count = u16::from_le_bytes([low, b]);
                        t.started = Some(Instant::now());
                    }
                }
            }
            0x61 => lock(&self.timer).gate = b,
            0x510 => *lock(&self.text) = (v as u16, 0),
            0x70 => *lock(&self.clock_register) = b,
            0xcf8 if size == 4 => *lock(&self.pci_address) = v,
            0xcf9 if b & 4 != 0 => vm.stop(End::Reset),
            0x64 if b == 0xfe => vm.stop(End::Reset),
            0xcfc..=0xcff => {
                let shift = 8 * (port as u32 & 3);
                let mask = if size == 4 { !0 } else { (1u32 << (8 * size)) - 1 };
                if let Some((n @ 1.., reg)) = self.pci_target()
                    && let Some(d) = self.devices.get(n - 1)
                {
                    d.write_space(reg, mask << shift, v << shift);
                }
            }
            0x604 if v & 1 << 13 != 0 => vm.stop(End::PowerOff),
            _ => {}
        }
    }

    /// Which device on the bus, and which of its registers.
    fn pci_target(&self) -> Option<(usize, usize)> {
        let a = *lock(&self.pci_address);
        // One bus, and one function each.
        (a >> 31 != 0 && a >> 16 & 0xff == 0 && a >> 8 & 7 == 0).then_some(((a >> 11 & 31) as usize, (a >> 2 & 63) as usize))
    }

    // --- serial port ----------------------------------------------------------------------------

    fn serial_in(&self, vm: &Vm, reg: u16) -> u8 {
        let mut u = lock(&self.uart);
        let divisor = u.line & 0x80 != 0;
        let v = match reg {
            0 | 1 if divisor => u.divisor[reg as usize],
            0 => {
                self.room.notify_all();
                u.received.pop_front().unwrap_or(0)
            }
            1 => u.interrupts,
            2 => {
                let r = u.reason();
                if r == 2 {
                    u.sent = false;
                }
                0xc0 | r
            }
            3 => u.line,
            4 => u.modem,
            5 => (!u.received.is_empty()) as u8 | if self.serial.has_room() { 0x60 } else { 0 },
            6 => 0xb0,
            _ => u.scratch,
        };
        self.serial_line(vm, &u);
        v
    }

    fn serial_out(&self, vm: &Vm, reg: u16, v: u8) {
        let mut u = lock(&self.uart);
        match reg {
            0 | 1 if u.line & 0x80 != 0 => u.divisor[reg as usize] = v,
            0 => {
                self.serial.put(&[v]);
                u.sent = false;
                self.serial_line(vm, &u);
                u.sent = true;
            }
            1 => {
                u.sent |= v & SENT & !u.interrupts != 0;
                u.interrupts = v & 15;
            }
            2 if v & 2 != 0 => u.received.clear(),
            3 => u.line = v,
            4 => u.modem = v,
            7 => u.scratch = v,
            _ => {}
        }
        self.serial_line(vm, &u);
    }

    fn serial_line(&self, vm: &Vm, u: &Uart) {
        self.lines.set(vm, SERIAL_LINE, 0, u.reason() != 1 && u.modem & 8 != 0);
    }

    /// Somebody types. False if the machine has ended.
    fn type_in(&self, vm: &Vm, mut b: &[u8]) -> bool {
        let mut u = lock(&self.uart);
        while !b.is_empty() {
            if vm.stopping.load(SeqCst) {
                return false;
            }
            let n = b.len().min(FIFO.saturating_sub(u.received.len()));
            u.received.extend(&b[..n]);
            b = &b[n..];
            self.serial_line(vm, &u);
            if !b.is_empty() {
                u = self.room.wait(u).unwrap_or_else(PoisonError::into_inner);
            }
        }
        true
    }
}

/// Gives the serial port what comes from outside. This may outlive the machine, as `console::receive` does.
pub fn type_from(vm: Weak<Vm>, mut from: Box<dyn Read + Send>) {
    let mut b = [0; 4096];
    loop {
        let n = match from.read(&mut b) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            r => r.unwrap_or(0),
        };
        let Some(vm) = vm.upgrade() else { return };
        if n == 0 || !vm.board.type_in(&vm, &b[..n]) {
            return;
        }
    }
}

const HOST_BRIDGE: [u32; 4] = [0x1237_8086, 0, 0x0600_0002, 0];

/// The texts as QEMU's `fw_cfg` has them: 0 is a signature, 0x19 the list.
fn directory(texts: Vec<(String, String)>) -> Vec<(u16, Vec<u8>)> {
    if texts.is_empty() {
        return Vec::new();
    }
    let mut list = (texts.len() as u32).to_be_bytes().to_vec();
    let mut all = vec![(0, b"QEMU".to_vec())];
    for (n, (name, text)) in (0x20..).zip(texts) {
        list.extend((text.len() as u32).to_be_bytes());
        list.extend((n as u16).to_be_bytes());
        list.extend([0; 2]);
        list.extend(name.bytes().chain(core::iter::repeat(0)).take(56));
        all.push((n, text.into_bytes()));
    }
    all.push((0x19, list));
    all
}

/// A register of the battery-backed clock: UTC, 24 hours, in decimal.
fn read_clock(reg: u8) -> u8 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, s) = (now / 86400, now % 86400);
    // The civil calendar, in years that begin in March and eras of 400 of them.
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + (month <= 2) as u64;
    let v = match reg {
        0 => s % 60,
        2 => s / 60 % 60,
        4 => s / 3600,
        6 => (days + 4) % 7 + 1,
        7 => doy - (153 * mp + 2) / 5 + 1,
        8 => month,
        9 => year % 100,
        0x32 => year / 100,
        0x0a => return 0x26,
        0x0b => return 0x02,
        0x0d => return 0x80,
        _ => return 0,
    } as u8;
    v / 10 << 4 | v % 10
}

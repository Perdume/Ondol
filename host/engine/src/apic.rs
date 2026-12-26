//! The local APIC of each processor with its timer, and the IOAPIC.

use crate::vm::{Mailbox, Vm};
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

const LOCAL: u64 = 0xfee0_0000;
pub const IO: u64 = 0xfec0_0000;
pub const IO_END: u64 = IO + 4096;



/// The register at this physical address.
pub fn offset(pa: u64) -> Option<u32> {
    (LOCAL..LOCAL + 4096).contains(&pa).then(|| (pa - LOCAL) as u32)
}

/// What only its own processor touches.
pub struct Apic {
    id: usize,
    priority: u32,
    spurious: u32,
    serving: [u32; 8],
    /// Timer, thermal, performance, LINT0, LINT1, error
    lines: [u32; 6],
    command_high: u32,
    command: u32,
    divide: u32,
    initial: u32,
    started: Instant,
    destination: [u32; 2],
}

const MASKED: u32 = 1 << 16;

fn highest(bits: impl DoubleEndedIterator<Item = u32> + ExactSizeIterator) -> Option<u8> {
    bits.enumerate().rev().find(|(_, w)| *w != 0).map(|(i, w)| (i * 32) as u8 + 31 - w.leading_zeros() as u8)
}

impl Apic {
    pub fn new(id: usize) -> Apic {
        Apic {
            id,
            priority: 0,
            spurious: 0xff,
            serving: [0; 8],
            lines: [MASKED; 6],
            command_high: 0,
            command: 0,
            divide: 0,
            initial: 0,
            started: Instant::now(),
            destination: [0, !0],
        }
    }

    pub fn reset(&mut self) {
        *self = Apic::new(self.id);
    }

    /// Takes the most important interrupt that waits, if it is more important than what is being served.
    pub fn accept(&mut self, mail: &Mailbox) -> Option<u8> {
        if self.spurious & 1 << 8 == 0 {
            return None;
        }
        let vector = highest(mail.requested.iter().map(|w| w.load(SeqCst)))?;
        let now = highest(self.serving.iter().copied()).unwrap_or(0).max(self.priority as u8);
        if vector >> 4 <= now >> 4 {
            return None;
        }
        let (word, bit) = ((vector >> 5) as usize, 1 << (vector & 31));
        mail.requested[word].fetch_and(!bit, SeqCst);
        self.serving[word] |= bit;
        Some(vector)
    }

    /// In nanoseconds: before it is divided, the timer counts one in each.
    fn period(&self) -> u64 {
        let divide = match self.divide & 0b1011 {
            0b1011 => 1,
            d => 2 << (d & 3 | d >> 1 & 4),
        };
        self.initial as u64 * divide
    }

    pub fn read(&self, vm: &Vm, reg: u32) -> u32 {
        let mail = &vm.cpus[self.id];
        let word = (reg >> 4 & 7) as usize;
        match reg {
            0x20 => (self.id as u32) << 24,
            0x30 => 0x5_0014,
            0x80 | 0xa0 => self.priority,
            0xd0 => self.destination[0],
            0xe0 => self.destination[1],
            0xf0 => self.spurious,
            0x100..0x180 => self.serving[word],
            0x180..0x200 => mail.level[word].load(Relaxed),
            0x200..0x280 => mail.requested[word].load(Relaxed),
            0x300 => self.command,
            0x310 => self.command_high,
            0x320..=0x370 => self.lines[(reg - 0x320 >> 4) as usize],
            0x380 => self.initial,
            0x390 => {
                let period = self.period();
                if period == 0 {
                    return 0;
                }
                let mut gone = self.started.elapsed().as_nanos() as u64;
                if self.lines[0] & 1 << 17 != 0 {
                    gone %= period;
                }
                ((period.saturating_sub(gone)) as u128 * self.initial as u128 / period as u128) as u32
            }
            0x3e0 => self.divide,
            _ => 0,
        }
    }

    pub fn write(&mut self, vm: &Vm, reg: u32, v: u32) {
        match reg {
            0x80 => {
                self.priority = v & 0xff;
                vm.cpus[self.id].kick();
            }
            0xb0 => self.end_of_interrupt(vm),
            0xd0 => self.destination[0] = v,
            0xe0 => self.destination[1] = v,
            0xf0 => {
                self.spurious = v;
                vm.cpus[self.id].kick();
            }
            0x300 => {
                self.command = v & !(1 << 12);
                self.send(vm, v);
            }
            0x310 => self.command_high = v,
            0x320..=0x370 => {
                self.lines[(reg - 0x320 >> 4) as usize] = v;
                if reg == 0x320 {
                    self.arm(vm);
                }
            }
            0x380 => {
                self.initial = v;
                self.started = Instant::now();
                self.arm(vm);
            }
            0x3e0 => {
                self.divide = v;
                self.arm(vm);
            }
            _ => {}
        }
    }

    fn arm(&self, vm: &Vm) {
        let period = self.period();
        let alarm = (period != 0 && self.lines[0] & MASKED == 0).then(|| Alarm {
            at: self.started + Duration::from_nanos(period),
            every: (self.lines[0] & 1 << 17 != 0).then(|| Duration::from_nanos(period.max(100_000))),
            vector: self.lines[0] as u8,
        });
        vm.board.clock.set(self.id, alarm);
    }

    fn end_of_interrupt(&mut self, vm: &Vm) {
        let Some(vector) = highest(self.serving.iter().copied()) else { return };
        let (word, bit) = ((vector >> 5) as usize, 1 << (vector & 31));
        self.serving[word] &= !bit;
        let mail = &vm.cpus[self.id];
        if mail.level[word].load(SeqCst) & bit != 0 {
            vm.board.lines.served(vm, vector);
        }
        if mail.requested.iter().any(|w| w.load(SeqCst) != 0) {
            mail.kick();
        }
    }

    fn send(&self, vm: &Vm, v: u32) {
        let all = 0..vm.cpus.len();
        let to: Vec<usize> = match v >> 18 & 3 {
            0 => {
                let to = (self.command_high >> 24) as usize;
                if to == 0xff { all.collect() } else { vec![to] }
            }
            1 => vec![self.id],
            2 => all.collect(),
            _ => all.filter(|i| *i != self.id).collect(),
        };
        for i in to {
            let Some(mail) = vm.cpus.get(i) else { continue };
            match v >> 8 & 7 {
                0 | 1 => vm.interrupt(i, v as u8, false),
                4 => {
                    mail.nmi.store(true, SeqCst);
                    mail.kick();
                }
                // Only the kind that begins something counts.
                5 if v & 1 << 14 != 0 => {
                    mail.init.store(true, SeqCst);
                    mail.kick();
                }
                6 => {
                    mail.start.store(1 << 8 | v & 0xff, SeqCst);
                    mail.kick();
                }
                _ => {}
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Alarm {
    at: Instant,
    every: Option<Duration>,
    vector: u8,
}

/// The timers of all processors, with a thread that waits for the next of them.
pub struct Clock {
    alarms: Mutex<(Vec<Option<Alarm>>, bool)>,
    changed: Condvar,
}

impl Clock {
    pub fn new(cpus: usize) -> Clock {
        Clock { alarms: Mutex::new((vec![None; cpus], false)), changed: Condvar::new() }
    }

    fn set(&self, cpu: usize, a: Option<Alarm>) {
        self.alarms.lock().unwrap().0[cpu] = a;
        self.changed.notify_one();
    }

    pub fn stop(&self) {
        self.alarms.lock().unwrap().1 = true;
        self.changed.notify_one();
    }

    pub fn run(&self, vm: &Vm) {
        let mut a = self.alarms.lock().unwrap();
        while !a.1 {
            let now = Instant::now();
            for (cpu, slot) in a.0.iter_mut().enumerate() {
                let Some(alarm) = slot else { continue };
                if alarm.at > now {
                    continue;
                }
                vm.interrupt(cpu, alarm.vector, false);
                match alarm.every {
                    Some(every) => {
                        alarm.at += every;
                        if alarm.at < now {
                            alarm.at = now + every; // we have slept too long; nobody gets them all at once
                        }
                    }
                    None => *slot = None,
                }
            }
            let wait = a.0.iter().flatten().map(|x| x.at.saturating_duration_since(now)).min().unwrap_or(crate::os::LONG);
            a = self.changed.wait_timeout(a, wait).unwrap().0;
        }
    }
}

const PINS: usize = 24;

struct Pins {
    select: u32,
    id: u32,
    table: [u64; PINS],
    /// Who holds which line up. More than one may have the same.
    holders: Vec<(usize, usize)>,
}

/// The IOAPIC.
pub struct Lines {
    pins: Mutex<Pins>,
}

const LEVEL: u64 = 1 << 15;
/// Delivered, and not yet served.
const REMOTE: u64 = 1 << 14;

impl Lines {
    pub fn new() -> Lines {
        Lines { pins: Mutex::new(Pins { select: 0, id: 0, table: [MASKED as u64; PINS], holders: Vec::new() }) }
    }

    pub fn read(&self, at: u64) -> u32 {
        let p = self.pins.lock().unwrap();
        match (at & 0xff, p.select) {
            (0, s) => s,
            (0x10, 0) => p.id,
            (0x10, 1) => (PINS as u32 - 1) << 16 | 0x11,
            (0x10, r @ 0x10..0x40) => (p.table[(r as usize - 0x10) / 2] >> (32 * (r & 1))) as u32,
            _ => 0,
        }
    }

    pub fn write(&self, vm: &Vm, at: u64, v: u32) {
        let mut p = self.pins.lock().unwrap();
        match (at & 0xff, p.select) {
            (0, _) => p.select = v & 0xff,
            (0x10, 0) => p.id = v,
            (0x10, r @ 0x10..0x40) => {
                let i = (r as usize - 0x10) / 2;
                let e = &mut p.table[i];
                if r & 1 == 0 {
                    let kept = if v as u64 & LEVEL != 0 { *e & REMOTE } else { 0 };
                    *e = *e & !0xffff_ffff | v as u64 & !(REMOTE | 1 << 12) | kept;
                } else {
                    *e = *e & 0xffff_ffff | (v as u64) << 32;
                }
                p.look(vm, i);
            }
            _ => {}
        }
    }

    /// `who`, any number that is only theirs, holds the line up or lets it go.
    pub fn set(&self, vm: &Vm, line: usize, who: usize, up: bool) {
        let mut p = self.pins.lock().unwrap();
        let was = p.is_up(line);
        p.holders.retain(|h| *h != (line, who));
        if up {
            p.holders.push((line, who));
        }
        if p.table[line] & LEVEL != 0 {
            p.look(vm, line);
        } else if up && !was && p.table[line] & MASKED as u64 == 0 {
            let e = p.table[line];
            vm.interrupt((e >> 56) as usize, e as u8, false);
        }
    }

    fn served(&self, vm: &Vm, vector: u8) {
        let mut p = self.pins.lock().unwrap();
        for i in 0..PINS {
            if p.table[i] as u8 == vector && p.table[i] & REMOTE != 0 {
                p.table[i] &= !REMOTE;
                p.look(vm, i);
            }
        }
    }
}

impl Pins {
    fn is_up(&self, line: usize) -> bool {
        self.holders.iter().any(|h| h.0 == line)
    }

    /// A line that stays up interrupts again and again, but only once until it is served.
    fn look(&mut self, vm: &Vm, i: usize) {
        let up = self.is_up(i);
        let e = &mut self.table[i];
        if up && *e & (LEVEL | REMOTE | MASKED as u64) == LEVEL {
            *e |= REMOTE;
            vm.interrupt((*e >> 56) as usize, *e as u8, true);
        }
    }
}

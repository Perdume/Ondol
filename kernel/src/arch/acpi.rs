//! Just enough ACPI to find the processors and interrupt controllers, and to switch the machine off.

use core::sync::atomic::{AtomicU32, Ordering};

use super::percpu::MAX_CPUS;
use super::pvh;
use crate::sync::Once;

use super::io::{inb, inw, outb, outw};
use crate::launcher::{self, Word};
use crate::mm::phys_bytes;

/// PM1a control port (low half) and the sleep type of S5 (high half).
static POWER: AtomicU32 = AtomicU32::new(0);

fn u32_at(pa: u64) -> u32 {
    u32::from_le_bytes(phys_bytes(pa, 4).try_into().unwrap())
}

fn table(pa: u64) -> Option<&'static [u8]> {
    let len = u32_at(pa + 4) as usize;
    if !(36..1 << 20).contains(&len) {
        return None;
    }
    let t = phys_bytes(pa, len);
    (t.iter().fold(0u8, |a, b| a.wrapping_add(*b)) == 0).then_some(t)
}

/// A table of the root table's, by its signature.
fn named(name: &[u8; 4]) -> Option<&'static [u8]> {
    let ebda = (u16::from_le_bytes(phys_bytes(0x40e, 2).try_into().unwrap()) as u64) << 4;
    // A host that has started us directly says where it is. Otherwise the firmware has left it where
    // it always does.
    let told = pvh::direct().map(|d| d.rsdp).filter(|&pa| pa > 0 && pa <= (1 << 32) - 20);
    let rsdp = told
        .into_iter()
        .chain((0xe_0000..0x10_0000).step_by(16))
        .chain((ebda..ebda + 1024).step_by(16))
        .filter(|&pa| pa >= 0x8_0000)
        .find(|&pa| {
            let b = phys_bytes(pa, 20);
            &b[..8] == b"RSD PTR " && b.iter().fold(0u8, |a, b| a.wrapping_add(*b)) == 0
        })?;
    let rsdt = table(u32_at(rsdp + 16) as u64)?;
    let at = rsdt[36..]
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()) as u64)
        .find(|&pa| phys_bytes(pa, 4) == name)?;
    table(at)
}

/// How to switch off.
fn find_power() -> Option<u32> {
    let fadt = named(b"FACP")?;
    let field = |at: usize| u32::from_le_bytes(fadt[at..at + 4].try_into().unwrap());
    let (smi_cmd, enable, pm1a) = (field(48) as u16, fadt[52], field(64) as u16);
    // SAFETY: the FADT names these ports as the ACPI hardware. Taking over from the firmware is
    // what the specification asks an OS to do first.
    unsafe {
        if smi_cmd != 0 && enable != 0 && inw(pm1a) & 1 == 0 {
            outb(smi_cmd, enable);
            for _ in 0..100_000 {
                if inw(pm1a) & 1 != 0 {
                    break;
                }
            }
        }
    }
    // The S5 sleep type is the first element of the package \_S5 in the DSDT.
    let dsdt = table(field(40) as u64)?;
    let at = dsdt.windows(4).position(|w| w == b"_S5_")? + 4;
    let p = &dsdt[at..at + 8];
    if p[0] != 0x12 {
        return None; // not a package
    }
    let e = 2 + (p[1] >> 6) as usize + 1; // past the package length and the element count
    let typ = if p[e] == 0x0a { p[e + 1] } else { p[e] }; // byte prefix, or Zero/One
    Some((typ as u32) << 16 | pm1a as u32)
}

pub const MAX_IOAPICS: usize = 4;

#[derive(Clone, Copy, Default)]
pub struct IoApic {
    pub pa: u64,
    /// The interrupt number of its first pin.
    pub first: u32,
}

/// How one of the 16 old interrupt lines arrives.
#[derive(Clone, Copy, Default)]
pub struct Line {
    pub gsi: u32,
    pub level: bool,
    pub active_low: bool,
}

/// What the firmware says about processors and interrupt controllers.
pub struct Machine {
    pub lapic: u64,
    cpus: [u8; MAX_CPUS],
    cpu_len: usize,
    /// Processors beyond what the kernel has room for.
    pub left_out: usize,
    ioapics: [IoApic; MAX_IOAPICS],
    ioapic_len: usize,
    lines: [Line; 16],
}

static MACHINE: Once<Machine> = Once::new();

pub fn machine() -> &'static Machine {
    &MACHINE
}

impl Machine {
    /// APIC ids of the processors that can be used, the running one among them.
    pub fn cpus(&self) -> &[u8] {
        &self.cpus[..self.cpu_len]
    }

    pub fn ioapics(&self) -> &[IoApic] {
        &self.ioapics[..self.ioapic_len]
    }

    pub fn line(&self, irq: u8) -> Line {
        self.lines[irq as usize]
    }

    /// Reads the MADT. Without one there is a single processor and the old interrupt controller.
    fn find() -> Machine {
        let mut m = Machine {
            lapic: 0xfee0_0000,
            cpus: [0; MAX_CPUS],
            cpu_len: 0,
            left_out: 0,
            ioapics: Default::default(),
            ioapic_len: 0,
            lines: core::array::from_fn(|i| Line { gsi: i as u32, level: false, active_low: false }),
        };
        let Some(t) = named(b"APIC").filter(|t| t.len() >= 44) else { return m };
        let word = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        m.lapic = word(t, 36) as u64;
        let mut rest = &t[44..];
        while let &[kind, len, ..] = rest {
            let len = len as usize;
            if len < 2 || len > rest.len() {
                break;
            }
            let (e, tail) = rest.split_at(len);
            rest = tail;
            match kind {
                0 if len >= 8 && word(e, 4) & 1 != 0 => match m.cpus.get_mut(m.cpu_len) {
                    Some(c) => {
                        *c = e[3];
                        m.cpu_len += 1;
                    }
                    None => m.left_out += 1,
                },
                1 if len >= 12 && m.ioapic_len < MAX_IOAPICS => {
                    m.ioapics[m.ioapic_len] = IoApic { pa: word(e, 4) as u64, first: word(e, 8) };
                    m.ioapic_len += 1;
                }
                // The old lines are active high and edge-triggered unless it says otherwise.
                2 if len >= 10 && e[2] == 0 && e[3] < 16 => {
                    m.lines[e[3] as usize] = Line { gsi: word(e, 4), active_low: e[8] & 3 == 3, level: e[8] >> 2 & 3 == 3 };
                }
                5 if len >= 12 => m.lapic = u64::from_le_bytes(e[4..12].try_into().unwrap()),
                _ => {}
            }
        }
        m
    }
}

/// Runs while the boot loader's map of the first 4 GiB is still there.
pub fn init() {
    MACHINE.set(Machine::find());
    POWER.store(find_power().unwrap_or(0x604), Ordering::Relaxed);
}

/// Switches the machine off. Whoever calls this has made sure the disk has everything.
pub fn power_off() -> ! {
    super::smp::stop_others();
    launcher::say(Word::PowerOff);
    let p = POWER.load(Ordering::Relaxed);
    // SAFETY: SLP_TYP and SLP_EN in the PM1a control register: the end.
    unsafe { outw(p as u16, (p >> 16 << 10 | 1 << 13) as u16) };
    // It may take a moment.
    let end = super::now_ns() + 1_000_000_000;
    while super::now_ns() < end {
        core::hint::spin_loop();
    }
    super::uart::print_unlogged(format_args!("this machine does not switch off\n"));
    halt()
}

pub fn reboot() -> ! {
    super::smp::stop_others();
    launcher::say(Word::Reboot);
    reset()
}

/// Lets the machine begin again without a word about it.
pub fn reset() -> ! {
    // SAFETY: the keyboard controller pulses the CPU's reset line; if there is none, the chipset's
    // reset register does it.
    unsafe {
        for _ in 0..100_000 {
            if inb(0x64) & 2 == 0 {
                break;
            }
        }
        outb(0x64, 0xfe);
        outb(0xcf9, 0x06);
    }
    halt()
}

pub fn halt() -> ! {
    loop {
        // SAFETY: interrupts off, then sleep for good.
        unsafe { core::arch::asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

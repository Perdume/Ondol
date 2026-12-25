//! Device interrupts: the IOAPIC, or the two 8259 controllers where the firmware describes none.
//!
//! Lines keep their old numbers 0..15 and arrive as vectors 32..47, all of them at the boot
//! processor. A handler runs with interrupts off on a processor that holds no `KCell`, but the
//! others go on, so it has to lock what it shares with them.

use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use super::io::{inb, outb};
use super::percpu::cpu_at;
use super::{acpi, apic, mmio_map};
use crate::sync::KCell;

pub const BASE: u8 = 32;
/// Where the 8259s deliver what they should not send any more.
const UNUSED: u8 = 0xe0;

const CMD: [u16; 2] = [0x20, 0xa0];
const DATA: [u16; 2] = [0x21, 0xa1];

type Handler = fn();
static HANDLERS: [[AtomicPtr<()>; 4]; 16] = [const { [const { AtomicPtr::new(core::ptr::null_mut()) }; 4] }; 16];

/// The registers of each IOAPIC: a selector and a window, used one after the other.
static IOAPICS: KCell<[u64; acpi::MAX_IOAPICS]> = KCell::new([0; acpi::MAX_IOAPICS]);
/// One bit per line that goes through an IOAPIC.
static ROUTED: AtomicU64 = AtomicU64::new(0);

fn setup_8259(base: u8, mask: u16) {
    // SAFETY: the PICs belong to this module. The standard sequence, then the masks.
    unsafe {
        for (i, wiring) in [(0, 4u8), (1, 2u8)] {
            outb(CMD[i], 0x11);
            outb(DATA[i], base + 8 * i as u8);
            outb(DATA[i], wiring);
            outb(DATA[i], 0x01);
        }
        outb(DATA[0], mask as u8);
        outb(DATA[1], (mask >> 8) as u8);
    }
}

/// Silences the 8259s, whose vectors are those of CPU exceptions until now.
pub fn init_early() {
    setup_8259(UNUSED, !0);
}

/// Whether the 8259s have to do.
pub fn is_legacy() -> bool {
    acpi::machine().ioapics().is_empty()
}

/// Needs the kernel's page tables.
pub fn init() {
    if is_legacy() {
        return setup_8259(BASE, !(1 << 2)); // all masked but the line between the two
    }
    IOAPICS.with(|regs| {
        for (r, io) in regs.iter_mut().zip(acpi::machine().ioapics()) {
            *r = mmio_map(io.pa, 0x20) as u64;
            for pin in 0..pins(*r) {
                redirect(*r, pin, MASKED, 0);
            }
        }
    });
}

const MASKED: u32 = 1 << 16;
const ACTIVE_LOW: u32 = 1 << 13;
const LEVEL: u32 = 1 << 15;

fn access(regs: u64, index: u32, write: Option<u32>) -> u32 {
    // SAFETY: the caller holds the lock on the IOAPICs, which `init` has mapped.
    unsafe {
        (regs as *mut u32).write_volatile(index);
        let window = (regs + 0x10) as *mut u32;
        match write {
            Some(v) => {
                window.write_volatile(v);
                v
            }
            None => window.read_volatile(),
        }
    }
}

fn pins(regs: u64) -> u32 {
    (access(regs, 1, None) >> 16 & 0xff) + 1
}

fn redirect(regs: u64, pin: u32, low: u32, apic_id: u32) {
    access(regs, 0x10 + 2 * pin, Some(low | MASKED)); // never half of the old and half of the new
    access(regs, 0x11 + 2 * pin, Some(apic_id << 24));
    access(regs, 0x10 + 2 * pin, Some(low));
}

/// Calls `f` on every interrupt of line `irq`. PCI devices may share a line, so handlers must
/// cope with interrupts that are not theirs.
pub fn irq_register(irq: u8, f: Handler) {
    let slots = &HANDLERS[irq as usize];
    let new = f as *mut ();
    let free = |s: &&AtomicPtr<()>| {
        s.compare_exchange(core::ptr::null_mut(), new, Ordering::AcqRel, Ordering::Relaxed).is_ok()
    };
    slots.iter().find(free).expect("too many handlers on one IRQ");

    if is_legacy() {
        let i = (irq >> 3) as usize;
        // SAFETY: unmasks one line of our own controller. Drivers start one after the other.
        return unsafe { outb(DATA[i], inb(DATA[i]) & !(1 << (irq & 7))) };
    }
    let line = acpi::machine().line(irq);
    let (at, io) = (acpi::machine().ioapics().iter().enumerate())
        .filter(|(_, io)| io.first <= line.gsi)
        .max_by_key(|(_, io)| io.first)
        .expect("no IOAPIC for an interrupt line");
    let mut low = (BASE + irq) as u32;
    low |= if line.level { LEVEL } else { 0 };
    low |= if line.active_low { ACTIVE_LOW } else { 0 };
    ROUTED.fetch_or(1 << irq, Ordering::Relaxed);
    IOAPICS.with(|regs| redirect(regs[at], line.gsi - io.first, low, cpu_at(0).apic_id()));
}

/// Called with interrupts off from the trap entry.
pub fn handle(irq: u8) {
    let routed = ROUTED.load(Ordering::Relaxed) & 1 << irq != 0;
    if !routed && !is_real(irq) {
        return;
    }
    crate::sched::count_interrupt();
    for f in &HANDLERS[irq as usize] {
        let f = f.load(Ordering::Acquire);
        if !f.is_null() {
            // SAFETY: `irq_register` made the pointer from a `Handler`.
            unsafe { core::mem::transmute::<*mut (), Handler>(f)() };
        }
    }
    if routed {
        // Only now: the device has let go of the line, or a level interrupt would come again.
        return apic::eoi();
    }
    // SAFETY: end of interrupt on our own controllers.
    unsafe {
        if irq >= 8 {
            outb(CMD[1], 0x20);
        }
        outb(CMD[0], 0x20);
    }
}

/// Lines 7 and 15 of the 8259s also report noise. The in-service register tells it apart.
fn is_real(irq: u8) -> bool {
    if irq & 7 != 7 {
        return true;
    }
    let i = (irq >> 3) as usize;
    // SAFETY: reads our own controller's in-service register; if it was noise from the second
    // controller, the first one did see a real interrupt from it.
    unsafe {
        outb(CMD[i], 0x0b);
        let real = inb(CMD[i]) & 0x80 != 0;
        if !real && i == 1 {
            outb(CMD[0], 0x20);
        }
        real
    }
}

//! The local APIC: interrupts between processors, and each processor's own timer.

use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use super::cpu::rdtsc;
use super::percpu::{MAX_CPUS, cpu, cpu_at, cpu_id, online_mask};
use super::{acpi, mmio_map, time};

pub const TIMER: u8 = 0xf0;
/// Look at the run queue. The way back to user mode and the idle loop do the rest.
pub const RESCHEDULE: u8 = 0xf1;
/// Somebody waits for translations to be forgotten.
pub const TLB: u8 = 0xf2;
pub const SPURIOUS: u8 = 0xff;

const ID: usize = 0x20;
const TPR: usize = 0x80;
const EOI: usize = 0xb0;
const SVR: usize = 0xf0;
const ICR: usize = 0x300;
const ICR_HIGH: usize = 0x310;
const LVT_TIMER: usize = 0x320;
const LVT_THERMAL: usize = 0x330;
const LVT_PERF: usize = 0x340;
const LVT_LINT0: usize = 0x350;
const LVT_LINT1: usize = 0x360;
const LVT_ERROR: usize = 0x370;
const TIMER_COUNT: usize = 0x380;
const TIMER_NOW: usize = 0x390;
const TIMER_DIVIDE: usize = 0x3e0;

const MASKED: u32 = 1 << 16;
const PERIODIC: u32 = 1 << 17;
const NMI: u32 = 4 << 8;
const INIT: u32 = 5 << 8;
const STARTUP: u32 = 6 << 8;
const EXTINT: u32 = 7 << 8;
const ENABLED: u32 = 1 << 8;
const BUSY: u32 = 1 << 12;
const ASSERT: u32 = 1 << 14;
const ALL_BUT_SELF: u32 = 3 << 18;

static REGS: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
/// Timer counts between two ticks.
static PER_TICK: AtomicU32 = AtomicU32::new(0);

fn read(reg: usize) -> u32 {
    // SAFETY: the registers are mapped before anybody asks, and are the same address for every
    // processor, each of which sees its own.
    unsafe { REGS.load(Ordering::Relaxed).add(reg).cast::<u32>().read_volatile() }
}

fn write(reg: usize, v: u32) {
    // SAFETY: as above.
    unsafe { REGS.load(Ordering::Relaxed).add(reg).cast::<u32>().write_volatile(v) };
}

/// Maps the registers and switches the boot processor's APIC on. `legacy`: the old interrupt
/// controller keeps the devices, and its line goes through this APIC.
pub fn init(legacy: bool) {
    REGS.store(mmio_map(acpi::machine().lapic, 4096), Ordering::Relaxed);
    init_this();
    if legacy {
        write(LVT_LINT0, EXTINT);
    }
    calibrate();
}

/// The part that every processor does for itself.
pub fn init_this() {
    cpu().set_apic_id(read(ID) >> 24);
    write(SVR, ENABLED | SPURIOUS as u32);
    write(TPR, 0);
    for lvt in [LVT_TIMER, LVT_THERMAL, LVT_PERF, LVT_LINT0, LVT_ERROR] {
        write(lvt, MASKED);
    }
    write(LVT_LINT1, NMI);
    eoi(); // whatever the firmware left behind
}

pub fn eoi() {
    write(EOI, 0);
}

fn command(to: u32, what: u32) {
    // The halves are written one after the other: interrupts are off, and NMIs do not send any.
    while read(ICR) & BUSY != 0 {
        core::hint::spin_loop();
    }
    write(ICR_HIGH, to << 24);
    write(ICR, what);
}

/// Interrupts processor `to`. Takes no locks, so it may be called with any of them held.
pub fn send_ipi(to: usize, vector: u8) {
    command(cpu_at(to).apic_id(), ASSERT | vector as u32);
}

/// Interrupts every processor in `mask` except the running one.
pub fn send_ipi_mask(mask: u64, vector: u8) {
    let others = online_mask() & !(1 << cpu_id());
    let mask = mask & others;
    if mask == others && mask.count_ones() > 1 {
        return command(0, ALL_BUT_SELF | ASSERT | vector as u32);
    }
    let mut left = mask;
    while left != 0 {
        send_ipi(left.trailing_zeros() as usize, vector);
        left &= left - 1;
    }
}

/// Reaches the others even where interrupts are off. They ask `smp::must_stop` and stop.
pub(super) fn nmi_others() {
    for id in (0..MAX_CPUS).filter(|&i| i != cpu_id() && online_mask() & 1 << i != 0) {
        command(cpu_at(id).apic_id(), ASSERT | NMI);
    }
}

/// Puts a processor back to where it waits for `start_at`.
pub(super) fn reset(apic_id: u32) {
    command(apic_id, ASSERT | INIT);
}

/// The same for all others, also those that the kernel has no room for.
pub(super) fn reset_others() {
    command(0, ALL_BUT_SELF | ASSERT | INIT);
}

/// Lets a processor that has been reset begin at a page below 1 MiB, in real mode.
pub(super) fn start_at(apic_id: u32, page: u32) {
    command(apic_id, ASSERT | STARTUP | page);
}

/// Finds out how fast the timer counts, by the TSC. The ticks need not be exact: the time of day
/// never comes from them.
fn calibrate() {
    write(TIMER_DIVIDE, 0b0011); // by 16
    write(LVT_TIMER, MASKED);
    write(TIMER_COUNT, u32::MAX);
    // The host may take the CPU away between two instructions, so every reading of the counter has
    // the time before and after it.
    let look = || {
        let before = rdtsc();
        let left = read(TIMER_NOW);
        (before, left, rdtsc())
    };
    let wait = time::tsc_khz() * 10; // 10 ms
    let mut best = (u64::MAX, 1);
    for _ in 0..50 {
        let a = look();
        let mut b = look();
        while b.0 - a.0 < wait {
            core::hint::spin_loop();
            b = look();
        }
        let error = a.2 - a.0 + b.2 - b.0;
        let ticks = (b.0 + b.2 - a.0 - a.2) / 2;
        let counted = a.1.wrapping_sub(b.1) as u64;
        if error < best.0 {
            best = (error, counted * time::tsc_khz() * 1000 / ticks);
        }
        if error < ticks / 256 {
            break;
        }
        write(TIMER_COUNT, u32::MAX);
    }
    write(TIMER_COUNT, 0);
    PER_TICK.store((best.1 / time::TICK_HZ).clamp(1, u32::MAX as u64) as u32, Ordering::Relaxed);
}

/// Starts the running processor's ticks.
pub fn start_timer() {
    write(TIMER_DIVIDE, 0b0011);
    write(LVT_TIMER, PERIODIC | TIMER as u32);
    write(TIMER_COUNT, PER_TICK.load(Ordering::Relaxed));
}

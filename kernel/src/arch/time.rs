//! Clocks: every processor's APIC interrupts it 100 times a second, the TSC tells the time.

use core::sync::atomic::{AtomicU64, Ordering};

use super::cpu::rdtsc;
use super::io::{inb, outb};
use crate::sched;
use crate::sync::Padded;

const PIT_HZ: u64 = 1_193_182;
pub const TICK_HZ: u64 = 100;

static TSC_START: AtomicU64 = AtomicU64::new(0);
/// Nanoseconds per TSC tick, as a fraction of 2^32.
static NS_PER_TICK: AtomicU64 = AtomicU64::new(0);
/// Unix time at `now_ns() == 0`, in nanoseconds.
static EPOCH: AtomicU64 = AtomicU64::new(0);

/// The latest answer of `now_ns`.
static LATEST: Padded<AtomicU64> = Padded(AtomicU64::new(0));

/// Nanoseconds since boot, as this processor sees it. Another one may be a little ahead or behind.
/// For the time that something takes: unlike `now_ns`, it touches nothing that others write, and
/// every system call asks more than once.
pub fn cpu_ns() -> u64 {
    let t = rdtsc().saturating_sub(TSC_START.load(Ordering::Relaxed));
    (t as u128 * NS_PER_TICK.load(Ordering::Relaxed) as u128 >> 32) as u64
}

/// Nanoseconds since boot. Never goes back, on whichever processor, even if the TSC does (one
/// processor's may be a little behind another's).
pub fn now_ns() -> u64 {
    let ns = cpu_ns();
    ns.max(LATEST.fetch_max(ns, Ordering::Relaxed))
}

/// Nanoseconds since 1970.
pub fn realtime_ns() -> u64 {
    EPOCH.load(Ordering::Relaxed) + now_ns()
}

/// When `now_ns` was 0, in nanoseconds since 1970.
pub fn boot_ns() -> u64 {
    EPOCH.load(Ordering::Relaxed)
}

/// Not for times before the machine was started, that is, less than `now_ns`.
pub fn set_realtime(ns: u64) {
    EPOCH.store(ns.saturating_sub(now_ns()), Ordering::Relaxed);
}

const COUNT: u16 = (PIT_HZ / 100) as u16;

/// Lower and upper bound of the TSC ticks that `COUNT` periods of the PIT (10 ms) take.
///
/// The host may take the CPU away between any two instructions, so a single difference of two
/// readings may be far off either way. But the counter starts between the readings around the
/// port write, and ends between the last look that saw it running and the first that did not.
fn measure() -> (u64, u64) {
    // SAFETY: the PIT and the speaker gate belong to this module.
    unsafe {
        outb(0x61, inb(0x61) & !2 | 1); // gate on, speaker off
        outb(0x43, 0xb0); // channel 2, one shot
        outb(0x42, COUNT as u8);
        let before = rdtsc();
        outb(0x42, (COUNT >> 8) as u8);
        let after = rdtsc();
        let mut running = after;
        loop {
            let look = rdtsc();
            if inb(0x61) & 0x20 != 0 {
                return (running.saturating_sub(after), rdtsc().saturating_sub(before));
            }
            running = look;
        }
    }
}

pub fn init() {
    // All measurements are of the same number, so it lies in the intersection of the bounds. On a
    // quiet host the first is good to a few microseconds; a busy one takes a few more.
    let (mut lo, mut hi) = measure();
    for _ in 0..50 {
        if hi - lo <= lo / 4096 {
            break;
        }
        let (l, h) = measure();
        (lo, hi) = if l > hi || h < lo { (l, h) } else { (lo.max(l), hi.min(h)) };
    }
    let ticks = (lo + (hi - lo) / 2).max(1);
    let ns = COUNT as u64 * 1_000_000_000 / PIT_HZ;
    NS_PER_TICK.store((ns << 32) / ticks, Ordering::Relaxed);
    TSC_START.store(rdtsc(), Ordering::Relaxed);
    EPOCH.store(read_rtc() * 1_000_000_000, Ordering::Relaxed);
}

pub fn tsc_khz() -> u64 {
    (1_000_000u64 << 32) / NS_PER_TICK.load(Ordering::Relaxed)
}

/// The battery-backed clock counts whole seconds, so at first ours is up to one behind. This waits for the
/// next one to begin and puts that right, unless a program has set the time meanwhile.
pub fn find_second() {
    const LOOK_NS: u64 = 5_000_000;
    let (first, epoch) = (cmos(0), EPOCH.load(Ordering::Relaxed));
    let mut before = now_ns();
    // A clock that stands still is not worth waiting for.
    let end = before + 2_000_000_000;
    while before < end {
        sched::rest_until(before + LOOK_NS);
        let now = now_ns();
        if cmos(0) != first {
            // It began between the two looks.
            let new = (read_rtc() * 1_000_000_000).saturating_sub(before + (now - before) / 2);
            if new > epoch && EPOCH.compare_exchange(epoch, new, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                crate::alarm::clock_was_set();
            }
            return;
        }
        before = now;
    }
}

fn cmos(reg: u8) -> u8 {
    // SAFETY: the RTC belongs to this module. While other processors run, only one task uses it.
    unsafe {
        outb(0x70, reg);
        inb(0x71)
    }
}

/// Seconds since 1970 from the battery-backed clock, which QEMU keeps in UTC.
fn read_rtc() -> u64 {
    let read = || {
        while cmos(0x0a) & 0x80 != 0 {
            core::hint::spin_loop();
        }
        [0u8, 2, 4, 7, 8, 9, 0x32].map(cmos)
    };
    let mut t = read();
    loop {
        let again = read(); // twice the same: not caught in the middle of an update
        if again == t {
            break;
        }
        t = again;
    }
    let status = cmos(0x0b);
    let pm = t[2] & 0x80 != 0;
    t[2] &= 0x7f;
    if status & 4 == 0 {
        t = t.map(|v| (v >> 4) * 10 + (v & 15));
    }
    let [s, mi, mut h, d, mo, y, c] = t.map(u64::from);
    if status & 2 == 0 {
        h = h % 12 + if pm { 12 } else { 0 };
    }
    let year = y + if (19..=22).contains(&c) { c * 100 } else { 2000 };
    days_from_civil(year, mo, d) * 86400 + h * 3600 + mi * 60 + s
}

/// Days from 1970-01-01 to a date of the Gregorian calendar.
fn days_from_civil(y: u64, m: u64, d: u64) -> u64 {
    let y = if m <= 2 { y - 1 } else { y }; // years start in March, so leap days come last
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    365 * y + y / 4 - y / 100 + y / 400 + doy - 719_468
}

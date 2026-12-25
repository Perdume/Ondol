//! Clocks, sleeping, timers.

use super::{fetch, set_u64, store, store_opt, u64_at};
use crate::arch::{now_ns, realtime_ns, set_realtime};
use crate::errno::{Errno, Res};
use crate::proc::{self, current};
use crate::sched::{self, Wake};

const SEC: u64 = 1_000_000_000;

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_PROCESS_CPUTIME: i32 = 2;
const CLOCK_THREAD_CPUTIME: i32 = 3;
const CLOCK_MONOTONIC_RAW: i32 = 4;
const CLOCK_REALTIME_COARSE: i32 = 5;
const CLOCK_MONOTONIC_COARSE: i32 = 6;
const CLOCK_BOOTTIME: i32 = 7;
const CLOCK_REALTIME_ALARM: i32 = 8;
const CLOCK_BOOTTIME_ALARM: i32 = 9;
const CLOCK_TAI: i32 = 11;

/// A pair of seconds and a fraction that counts `per_sec` to the second, in nanoseconds. Times
/// beyond 292 years become that.
fn parse(b: &[u8; 16], per_sec: u64) -> Res<u64> {
    let (sec, frac) = (u64_at(b, 0), u64_at(b, 8));
    if sec > i64::MAX as u64 || frac >= per_sec {
        return Err(Errno::EINVAL);
    }
    Ok(sec.saturating_mul(SEC).saturating_add(frac * (SEC / per_sec)).min(i64::MAX as u64))
}

pub fn timespec(va: u64) -> Res<u64> {
    parse(&fetch(va)?, SEC)
}

fn timeval(va: u64) -> Res<u64> {
    parse(&fetch(va)?, 1_000_000)
}

fn split(ns: u64, per_sec: u64) -> [u8; 16] {
    let mut b = [0; 16];
    set_u64(&mut b, 0, ns / SEC);
    set_u64(&mut b, 8, ns % SEC / (SEC / per_sec));
    b
}

pub fn timespec_bytes(ns: u64) -> [u8; 16] {
    split(ns, SEC)
}

pub fn timeval_bytes(ns: u64) -> [u8; 16] {
    split(ns, 1_000_000)
}

fn read_clock(id: i32) -> Res<u64> {
    Ok(match id {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE | CLOCK_REALTIME_ALARM | CLOCK_TAI => realtime_ns(),
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME | CLOCK_BOOTTIME_ALARM => now_ns(),
        CLOCK_PROCESS_CPUTIME => {
            let t = current().times();
            t.user + t.system
        }
        CLOCK_THREAD_CPUTIME => {
            let (user, system) = sched::current().times();
            user + system
        }
        // The CPU clock of another process or thread: its number, inverted, above three bits
        // that say which kind.
        id if id < 0 => {
            let who = !(id >> 3) as u32;
            match (id & 7, who) {
                (2, 0) => return read_clock(CLOCK_PROCESS_CPUTIME),
                (6, 0) => return read_clock(CLOCK_THREAD_CPUTIME),
                (2, _) => {
                    let t = proc::by_number(who).ok_or(Errno::EINVAL)?.times();
                    t.user + t.system
                }
                (6, _) => {
                    let (user, system) = proc::thread_by_number(who).ok_or(Errno::EINVAL)?.times();
                    user + system
                }
                _ => return Err(Errno::EINVAL),
            }
        }
        _ => return Err(Errno::EINVAL),
    })
}

pub fn clock_gettime(id: u64, out: u64) -> Res<u64> {
    store(out, &timespec_bytes(read_clock(id as i32)?))?;
    Ok(0)
}

pub fn clock_getres(id: u64, out: u64) -> Res<u64> {
    read_clock(id as i32)?;
    store_opt(out, &timespec_bytes(1))?;
    Ok(0)
}

pub fn clock_settime(id: u64, new: u64) -> Res<u64> {
    if id as i32 != CLOCK_REALTIME {
        return Err(Errno::EINVAL);
    }
    set_clock(timespec(new)?)?;
    Ok(0)
}

fn set_clock(ns: u64) -> Res<()> {
    // Nanoseconds since 1970 have to fit in 63 bits for another 30 years after this, and the machine
    // cannot have been started before 1970.
    if ns / SEC >= (i64::MAX as u64) / SEC - 30 * 365 * 86_400 || ns < now_ns() {
        return Err(Errno::EINVAL);
    }
    if !proc::rules_machine() {
        return Err(Errno::EPERM);
    }
    set_realtime(ns);
    crate::alarm::clock_was_set();
    Ok(())
}

pub fn gettimeofday(tv: u64, tz: u64) -> Res<u64> {
    store_opt(tv, &timeval_bytes(realtime_ns()))?;
    store_opt(tz, &[0; 8])?; // the kernel lives in UTC
    Ok(0)
}

pub fn settimeofday(tv: u64) -> Res<u64> {
    if tv != 0 {
        set_clock(timeval(tv)?)?;
    }
    Ok(0)
}

pub fn time(out: u64) -> Res<u64> {
    let now = realtime_ns() / SEC;
    store_opt(out, &now.to_le_bytes())?;
    Ok(now)
}

/// Sleeps until `end` and reports how much was left if a signal came first.
fn sleep_to(end: u64, remaining: u64) -> Res<u64> {
    if sched::sleep_until(end) == Wake::Timeout {
        return Ok(0);
    }
    store_opt(remaining, &timespec_bytes(end.saturating_sub(now_ns())))?;
    Err(Errno::ERESTART_BLOCK)
}

pub fn nanosleep(request: u64, remaining: u64) -> Res<u64> {
    let ns = timespec(request)?;
    sleep_to(proc::deadline(ns), remaining)
}

pub fn clock_nanosleep(a: &[u64; 6]) -> Res<u64> {
    const TIMER_ABSTIME: u32 = 1;
    let id = a[0] as i32;
    if !matches!(id, CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME | CLOCK_TAI) {
        return Err(Errno::EINVAL);
    }
    let ns = timespec(a[2])?;
    if a[1] as u32 & TIMER_ABSTIME == 0 {
        return sleep_to(proc::deadline(ns), a[3]);
    }
    let end = now_ns().saturating_add(ns.saturating_sub(read_clock(id)?));
    match sched::sleep_until(end) {
        Wake::Timeout => Ok(0),
        _ => Err(Errno::ERESTARTNOHAND),
    }
}

fn itimer_bytes((left, interval): (u64, u64)) -> [u8; 32] {
    let mut b = [0; 32];
    b[..16].copy_from_slice(&timeval_bytes(interval));
    b[16..].copy_from_slice(&timeval_bytes(left));
    b
}

fn itimer_index(which: u64) -> Res<usize> {
    if which as u32 > 2 { Err(Errno::EINVAL) } else { Ok(which as u32 as usize) }
}

pub fn getitimer(which: u64, out: u64) -> Res<u64> {
    let which = itimer_index(which)?;
    store(out, &itimer_bytes(current().itimer(which)))?;
    Ok(0)
}

pub fn setitimer(which: u64, new: u64, old: u64) -> Res<u64> {
    let (interval, value) = if new == 0 { (0, 0) } else { (timeval(new)?, timeval(new + 16)?) };
    let which = itimer_index(which)?;
    let before = current().set_itimer(which, value, interval);
    store_opt(old, &itimer_bytes(before))?;
    Ok(0)
}

pub fn alarm(seconds: u64) -> Res<u64> {
    let (left, _) = current().set_itimer(proc::ITIMER_REAL, seconds as u32 as u64 * SEC, 0);
    Ok(left.div_ceil(SEC))
}

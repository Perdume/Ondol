//! Interval timers, CPU limits, and end times of interrupted sleeps.
//!
//! Lock order: a process's `itimers`, then `ALARMS`. Nothing else is locked inside either, so
//! clocks are read before and signals sent after.

use alloc::collections::BTreeSet;
use core::sync::atomic::{AtomicU64, Ordering};

use super::signal::{self, SIGALRM, SIGKILL, SIGPROF, SIGVTALRM, SIGXCPU, SigInfo};
use super::{Process, RLIM_INFINITY, RLIMIT_CPU, find};
use crate::arch::now_ns;
use crate::sched;
use crate::sync::KCell;

pub const ITIMER_REAL: usize = 0;

/// One of a process's three timers. The first runs in real time, the second in user CPU time,
/// the third in user and system CPU time; all in nanoseconds.
#[derive(Clone, Copy, Default)]
pub struct Itimer {
    /// When it goes off on its own clock; 0 means it is not running.
    expires: u64,
    interval: u64,
}

impl Itimer {
    /// Time left and interval; both 0 if it is not running.
    fn left(&self, now: u64) -> (u64, u64) {
        if self.expires == 0 {
            return (0, 0);
        }
        // A timer that is due but has not been noticed yet still has a moment to go.
        (self.expires.saturating_sub(now).max(1000), self.interval)
    }
}

/// Every real-time timer that is running: when it goes off, and whose it is. Changes together
/// with the timer itself, inside the process's lock.
static ALARMS: KCell<BTreeSet<(u64, u32)>> = KCell::new(BTreeSet::new());
/// The first of them, for a look in passing. Changes only inside `ALARMS`.
static FIRST: AtomicU64 = AtomicU64::new(u64::MAX);

/// Moves the alarm of process `pid`; 0 stands for none.
fn move_alarm(pid: u32, from: u64, to: u64) {
    ALARMS.with(|a| {
        if from != 0 {
            a.remove(&(from, pid));
        }
        if to != 0 {
            a.insert((to, pid));
        }
        FIRST.store(a.first().map_or(u64::MAX, |x| x.0), Ordering::Release);
    });
}

/// Takes out an alarm that is due by `now`. Only one CPU gets it.
fn due_alarm(now: u64) -> Option<(u64, u32)> {
    ALARMS.with(|a| {
        let first = a.first().copied().filter(|x| x.0 <= now)?;
        a.remove(&first);
        FIRST.store(a.first().map_or(u64::MAX, |x| x.0), Ordering::Release);
        Some(first)
    })
}

impl Process {
    fn itimer_clock(&self, which: usize) -> u64 {
        match which {
            ITIMER_REAL => now_ns(),
            1 => self.times().user,
            _ => {
                let t = self.times();
                t.user + t.system
            }
        }
    }

    /// Time left and interval; both 0 if the timer is off.
    pub fn itimer(&self, which: usize) -> (u64, u64) {
        let now = self.itimer_clock(which);
        self.itimers.with(|t| t[which].left(now))
    }

    /// Sets a timer and returns what `itimer` would have said before.
    pub fn set_itimer(&self, which: usize, value: u64, interval: u64) -> (u64, u64) {
        let now = self.itimer_clock(which);
        let expires = if value == 0 { 0 } else { now.saturating_add(value) };
        self.itimers.with(|t| {
            let old = core::mem::replace(&mut t[which], Itimer { expires, interval });
            if which == ITIMER_REAL {
                move_alarm(self.pid, old.expires, expires);
            }
            old.left(now)
        })
    }

    /// The process has ended, and with it its timers.
    pub fn stop_timers(&self) {
        self.itimers.with(|t| {
            move_alarm(self.pid, t[ITIMER_REAL].expires, 0);
            *t = Default::default();
        });
    }

    /// Has the timer gone off by `now`? Then it is set again or switched off. Several CPUs may
    /// ask at the same time; one of them is told yes.
    fn expire(&self, which: usize, now: u64) -> bool {
        self.itimers.with(|t| {
            let t = &mut t[which];
            if t.expires == 0 || t.expires > now {
                return false;
            }
            let old = t.expires;
            // Expirations that were missed do not pile up.
            t.expires = match (now - old).checked_div(t.interval) {
                Some(missed) => old.saturating_add((missed + 1).saturating_mul(t.interval)),
                None => 0,
            };
            if which == ITIMER_REAL {
                move_alarm(self.pid, old, t.expires);
            }
            true
        })
    }
}

/// Runs on every timer interrupt, on every CPU.
pub fn tick(now: u64) {
    crate::klog::tick();
    crate::alarm::tick(now);
    while now >= FIRST.load(Ordering::Acquire)
        && let Some((_, pid)) = due_alarm(now)
    {
        // The timer may have been set anew since, or the number belong to somebody else by now.
        // `expire` looks at the timer itself.
        if let Some(p) = find(pid)
            && p.expire(ITIMER_REAL, now)
        {
            signal::send(&p, SigInfo::kernel(SIGALRM));
        }
    }

    let t = sched::current();
    if t.is_kernel() {
        return;
    }
    let p = t.proc();
    for (which, sig) in [(1, SIGVTALRM), (2, SIGPROF)] {
        if p.itimers.with(|t| t[which].expires) != 0 && p.expire(which, p.itimer_clock(which)) {
            signal::send(p, SigInfo::kernel(sig));
        }
    }
    let (soft, hard) = p.rlimit(RLIMIT_CPU as u32);
    if soft != RLIM_INFINITY {
        let used = p.itimer_clock(2) / 1_000_000_000;
        // Once per second from there on, however many threads are running.
        let warn = || used > p.cpu_warned.fetch_max(used, Ordering::Relaxed);
        if used >= hard {
            signal::send(p, SigInfo::kernel(SIGKILL));
        } else if used >= soft && warn() {
            signal::send(p, SigInfo::kernel(SIGXCPU));
        }
    }
}

/// When a sleep of `timeout` nanoseconds that begins now has to end. If the running system call
/// is the restart of one that was interrupted, this is the end time of the first attempt.
pub fn deadline(timeout: u64) -> u64 {
    let t = sched::current();
    let th = t.th();
    let end = th.resume_deadline.take().unwrap_or_else(|| now_ns().saturating_add(timeout));
    th.deadline.store(end, Ordering::Relaxed);
    end
}

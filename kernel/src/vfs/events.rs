//! Files that stand for something that happens: eventfd, timerfd, signalfd and pidfd.

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use core::any::Any;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use super::abi::*;
use super::{File, Stat, Status};
use crate::alarm::{Alarm, Bell};
use crate::arch::{now_ns, realtime_ns};
use crate::errno::{Errno, Res};
use crate::mm::user::Uio;
use crate::proc::{Process, signal};
use crate::sched::POLL;
use crate::sync::{KCell, WaitQueue};

fn plain_stat() -> Res<Stat> {
    Ok(Stat { dev: DEV_ANON, mode: 0o600, nlink: 1, ..Stat::default() })
}

/// Waits in `q` for a value, or not at all with O_NONBLOCK.
fn await_in<R>(st: &Status, q: &WaitQueue, mut look: impl FnMut() -> Option<R>) -> Res<R> {
    if let Some(r) = look() {
        return Ok(r);
    }
    if st.nonblock() {
        return Err(Errno::EAGAIN);
    }
    q.wait_int(None, look).map_err(|_| Errno::ERESTARTSYS)
}

// --- eventfd --------------------------------------------------------------------------------

/// A number that programs add to and take away.
pub struct EventFd {
    st: Status,
    /// Every read takes only one.
    single: bool,
    count: KCell<u64>,
    news: AtomicU64,
    changed: WaitQueue,
}

impl EventFd {
    pub fn new(count: u32, single: bool, flags: u32) -> Res<Arc<EventFd>> {
        Ok(Arc::new(EventFd {
            st: Status::new(O_RDWR | flags)?,
            single,
            count: KCell::new(count as u64),
            news: AtomicU64::new(0),
            changed: WaitQueue::new(),
        }))
    }

    fn tell(&self, news: u64) {
        self.news.fetch_add(news, Ordering::Relaxed);
        self.changed.wake_all();
        POLL.wake_all();
    }
}

impl File for EventFd {
    fn status(&self) -> &Status {
        &self.st
    }

    fn stat(&self) -> Res<Stat> {
        plain_stat()
    }

    fn read(&self, u: &mut Uio) -> Res {
        if u.remaining() < 8 {
            return Err(Errno::EINVAL);
        }
        let take = || {
            self.count.with(|c| {
                let n = if self.single { (*c).min(1) } else { *c };
                *c -= n;
                (n > 0).then_some(n)
            })
        };
        let n = await_in(&self.st, &self.changed, take)?;
        self.tell(NEWS_OUT);
        u.put(&n.to_le_bytes())
    }

    fn write(&self, u: &mut Uio) -> Res {
        if u.remaining() < 8 {
            return Err(Errno::EINVAL);
        }
        let mut b = [0; 8];
        if u.fill(&mut b)? < 8 {
            return Err(Errno::EFAULT);
        }
        let n = u64::from_le_bytes(b);
        if n == u64::MAX {
            return Err(Errno::EINVAL);
        }
        let add = || {
            self.count.with(|c| {
                *c = c.checked_add(n).filter(|&s| s < u64::MAX)?;
                Some(())
            })
        };
        await_in(&self.st, &self.changed, add)?;
        self.tell(NEWS_IN);
        Ok(8)
    }

    fn poll(&self) -> u32 {
        let c = self.count.get();
        let mut e = 0;
        if c > 0 {
            e |= POLLIN | POLLRDNORM;
        }
        if c < u64::MAX - 1 {
            e |= POLLOUT | POLLWRNORM;
        }
        e
    }

    fn news(&self) -> u64 {
        self.news.load(Ordering::Relaxed)
    }

    fn label(&self) -> String {
        "anon_inode:[eventfd]".into()
    }
}

// --- timerfd --------------------------------------------------------------------------------

struct Timer {
    /// When it goes off next, on the `now_ns` clock; 0: never.
    next: u64,
    interval: u64,
    /// The same for a point in time of day, which moves when the clock is set.
    day: Option<u64>,
    /// How often it went off since anybody read.
    ticks: u64,
    /// A `read` fails once after the clock was set.
    cancel_on_set: bool,
    cancelled: bool,
    news: u64,
    bell: Bell,
}

impl Timer {
    /// Counts what is over by now. Like Linux, sets the bell for the next time only when asked: a
    /// program that does not look need not be woken again and again.
    fn advance(&mut self, now: u64) {
        if self.next == 0 || now < self.next {
            return;
        }
        let n = (now - self.next).checked_div(self.interval).map_or(1, |n| n + 1);
        self.ticks += n;
        self.news += NEWS_IN;
        self.next = if self.interval == 0 { 0 } else { self.next.saturating_add(n.saturating_mul(self.interval)) };
        self.day = self.day.filter(|_| self.next != 0).map(|d| d.saturating_add(n.saturating_mul(self.interval)));
    }
}

pub struct TimerFd {
    st: Status,
    /// Counts the time of day.
    is_day: bool,
    timer: KCell<Timer>,
    rung: WaitQueue,
    me: Weak<TimerFd>,
}

/// Where the time of day `day` is on the `now_ns` clock.
fn from_day(day: u64) -> u64 {
    (now_ns() + day.saturating_sub(realtime_ns())).max(1)
}

impl TimerFd {
    pub fn new(is_day: bool, flags: u32) -> Res<Arc<TimerFd>> {
        let st = Status::new(O_RDWR | flags)?;
        Ok(Arc::new_cyclic(|me| TimerFd {
            st,
            is_day,
            timer: KCell::new(Timer {
                next: 0,
                interval: 0,
                day: None,
                ticks: 0,
                cancel_on_set: false,
                cancelled: false,
                news: 0,
                bell: Bell::new(),
            }),
            rung: WaitQueue::new(),
            me: me.clone(),
        }))
    }

    /// Time left and interval.
    pub fn left(&self) -> (u64, u64) {
        let now = now_ns();
        self.timer.with(|t| {
            t.advance(now);
            let me: Weak<dyn Alarm> = self.me.clone();
            t.bell.set(t.next, me);
            (if t.next == 0 { 0 } else { (t.next - now).max(1) }, t.interval)
        })
    }

    /// `first` is the time from now on or, if `absolute`, a point on the clock; 0 switches it off.
    pub fn set(&self, first: u64, interval: u64, absolute: bool, cancel_on_set: bool) -> (u64, u64) {
        let old = self.left();
        let day = (absolute && self.is_day && first != 0).then_some(first);
        let next = match (first, day) {
            (0, _) => 0,
            (_, Some(d)) => from_day(d),
            _ if absolute => first,
            _ => now_ns().saturating_add(first),
        };
        self.timer.with(|t| {
            (t.next, t.interval, t.day, t.ticks) = (next, interval, day, 0);
            (t.cancel_on_set, t.cancelled) = (cancel_on_set && day.is_some(), false);
            let me: Weak<dyn Alarm> = self.me.clone();
            t.bell.set(next, me);
        });
        old
    }

    fn tell(&self) {
        self.rung.wake_all();
        POLL.wake_all();
    }
}

impl Alarm for TimerFd {
    fn ring(&self) {
        let now = now_ns();
        self.timer.with(|t| {
            t.bell.rung();
            t.advance(now);
        });
        self.tell();
    }

    fn clock_was_set(&self) {
        self.timer.with(|t| {
            t.cancelled |= t.cancel_on_set;
            if let Some(d) = t.day {
                t.next = from_day(d);
                let me: Weak<dyn Alarm> = self.me.clone();
                t.bell.set(t.next, me);
            }
        });
        self.tell();
    }
}

impl File for TimerFd {
    fn status(&self) -> &Status {
        &self.st
    }

    fn stat(&self) -> Res<Stat> {
        plain_stat()
    }

    fn read(&self, u: &mut Uio) -> Res {
        if u.remaining() < 8 {
            return Err(Errno::EINVAL);
        }
        let take = || {
            let now = now_ns();
            self.timer.with(|t| {
                if core::mem::take(&mut t.cancelled) {
                    return Some(Err(Errno::ECANCELED));
                }
                t.advance(now);
                if t.ticks == 0 {
                    return None;
                }
                let me: Weak<dyn Alarm> = self.me.clone();
                t.bell.set(t.next, me);
                Some(Ok(core::mem::take(&mut t.ticks)))
            })
        };
        let n = await_in(&self.st, &self.rung, take)??;
        u.put(&n.to_le_bytes())
    }

    fn poll(&self) -> u32 {
        let now = now_ns();
        self.timer.with(|t| if t.ticks > 0 || t.cancelled || t.next != 0 && t.next <= now { POLLIN | POLLRDNORM } else { 0 })
    }

    fn news(&self) -> u64 {
        let now = now_ns();
        self.timer.with(|t| {
            t.advance(now);
            t.news
        })
    }

    fn special(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn label(&self) -> String {
        "anon_inode:[timerfd]".into()
    }
}

// --- signalfd -------------------------------------------------------------------------------

/// How many there are. Without any, nobody has to be told of signals that wait.
static SIGNALFDS: AtomicUsize = AtomicUsize::new(0);

/// A signal waits that nobody was woken for.
pub fn signal_waits() {
    if SIGNALFDS.load(Ordering::Relaxed) > 0 {
        POLL.wake_all();
    }
}

/// Hands out the signals of a set that wait for whoever reads.
pub struct SignalFd {
    st: Status,
    pub mask: AtomicU64,
}

impl SignalFd {
    pub fn new(mask: u64, flags: u32) -> Res<Arc<SignalFd>> {
        let st = Status::new(O_RDWR | flags)?;
        SIGNALFDS.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(SignalFd { st, mask: AtomicU64::new(mask) }))
    }
}

impl Drop for SignalFd {
    fn drop(&mut self) {
        SIGNALFDS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// `struct signalfd_siginfo` out of a `siginfo_t`.
fn signalfd_info(b: &[u8; signal::SIGINFO_SIZE]) -> [u8; 128] {
    let word = |at: usize| i32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    let (signo, code) = (word(0) as u32, word(8));
    let mut out = [0; 128];
    let mut copy = |to: usize, from: usize, n: usize| out[to..to + n].copy_from_slice(&b[from..from + n]);
    copy(0, 0, 4); // signal
    copy(4, 4, 4); // errno
    copy(8, 8, 4); // code
    if code > 0 && matches!(signo, signal::SIGSEGV | signal::SIGBUS | signal::SIGILL | signal::SIGFPE) {
        copy(72, 16, 8); // address
        return out;
    }
    copy(12, 16, 4); // process
    copy(16, 20, 4); // user
    if signo == signal::SIGCHLD && code > 0 {
        copy(40, 24, 4); // status
        copy(56, 32, 8); // user and system time
        copy(64, 40, 8);
    } else {
        copy(44, 24, 4); // the value, as a number and as a pointer
        copy(48, 24, 8);
    }
    out
}

impl File for SignalFd {
    fn status(&self) -> &Status {
        &self.st
    }

    fn stat(&self) -> Res<Stat> {
        plain_stat()
    }

    fn read(&self, u: &mut Uio) -> Res {
        if u.remaining() < 128 {
            return Err(Errno::EINVAL);
        }
        let take = || signal::fetch(self.mask.load(Ordering::Relaxed));
        let mut next = Some(await_in(&self.st, &POLL, take)?);
        let mut done = 0;
        while let Some(info) = next {
            match u.put(&signalfd_info(&info.to_bytes())) {
                Ok(n) => done += n,
                Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
            }
            next = if u.remaining() >= 128 { take() } else { None };
        }
        Ok(done)
    }

    fn poll(&self) -> u32 {
        if signal::pending_set() & self.mask.load(Ordering::Relaxed) != 0 { POLLIN | POLLRDNORM } else { 0 }
    }

    fn special(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn label(&self) -> String {
        "anon_inode:[signalfd]".into()
    }
}

// --- pidfd ----------------------------------------------------------------------------------

/// Stands for a process, even when its number belongs to another one. Ready to read once it has ended.
pub struct PidFd {
    st: Status,
    pub process: Arc<Process>,
}

impl PidFd {
    pub fn new(process: Arc<Process>, flags: u32) -> Res<Arc<PidFd>> {
        Ok(Arc::new(PidFd { st: Status::new(O_RDWR | flags)?, process }))
    }
}

impl File for PidFd {
    fn status(&self) -> &Status {
        &self.st
    }

    fn stat(&self) -> Res<Stat> {
        plain_stat()
    }

    fn poll(&self) -> u32 {
        if self.process.is_zombie() { POLLIN | POLLRDNORM } else { 0 }
    }

    fn special(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn label(&self) -> String {
        "anon_inode:[pidfd]".into()
    }
}

//! The kernel's own messages, kept for `dmesg`.
//!
//! `add` takes this file's lock and no other, and wakes nobody, so `kprintln!` works anywhere:
//! inside the scheduler and with any lock held.  Readers are woken from the timer interrupt.

use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::now_ns;
use crate::errno::{Errno, Res};
use crate::proc::space;
use crate::sync::{KCell, WaitQueue};

const SIZE: usize = 16 << 10;

/// Whole lines in a ring. Positions count all bytes ever written.
struct Log {
    buf: [u8; SIZE],
    end: usize,
    /// Where `SYSLOG_ACTION_READ` goes on.
    read: usize,
    /// Older lines have been cleared away, as far as `SYSLOG_ACTION_READ_ALL` is concerned.
    cleared: usize,
    in_line: bool,
}

static LOG: KCell<Log> = KCell::new(Log { buf: [0; SIZE], end: 0, read: 0, cleared: 0, in_line: false });
static READERS: WaitQueue = WaitQueue::new();
/// Something has been added since the readers were woken last.
static NEWS: AtomicBool = AtomicBool::new(false);

impl Log {
    fn push(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.buf[self.end % SIZE] = b;
            self.end += 1;
        }
    }

    /// The first whole line at or after `from` that is still there.
    fn line_from(&self, from: usize) -> usize {
        if self.end <= SIZE || from >= self.end - SIZE {
            return from.min(self.end);
        }
        let oldest = self.end - SIZE;
        self.next_line(oldest)
    }

    fn next_line(&self, from: usize) -> usize {
        (from..self.end).find(|i| self.buf[i % SIZE] == b'\n').map_or(self.end, |i| i + 1)
    }

    /// Appends up to `room` bytes from position `from` on to `out`, which has the capacity.
    fn copy(&self, from: usize, room: usize, out: &mut Vec<u8>) {
        let to = self.end.min(from + room);
        let mut at = from;
        while at < to {
            let i = at % SIZE;
            let n = (to - at).min(SIZE - i);
            out.extend_from_slice(&self.buf[i..i + n]);
            at += n;
        }
    }
}

impl Write for Log {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for part in s.split_inclusive('\n') {
            if !self.in_line {
                self.in_line = true;
                let us = now_ns() / 1000;
                write!(self, "<6>[{:5}.{:06}] ", us / 1_000_000, us % 1_000_000)?;
            }
            self.push(part.as_bytes());
            self.in_line = !part.ends_with('\n');
        }
        Ok(())
    }
}

pub fn add(args: fmt::Arguments) {
    LOG.with(|l| {
        let _ = l.write_fmt(args);
    });
    NEWS.store(true, Ordering::Release);
}

/// Runs on every timer interrupt.
pub fn tick() {
    if NEWS.load(Ordering::Relaxed) && NEWS.swap(false, Ordering::Acquire) {
        READERS.wake_all();
    }
}

/// `syslog(2)`. Everybody may read; the rest is for root.
pub fn syslog(action: u32, buf: u64, len: i32) -> Res<u64> {
    if !matches!(action, 3 | 10) && crate::proc::current().cred().euid != 0 {
        return Err(Errno::EPERM);
    }
    // What goes to the program is copied twice: it must be one piece of the log, and user memory
    // cannot be touched while others wait to write a message.
    let mut out = Vec::new();
    let room = (len.max(0) as usize).min(SIZE);
    if matches!(action, 2..=4) {
        if buf == 0 || len < 0 {
            return Err(Errno::EINVAL);
        }
        if room == 0 {
            return Ok(0);
        }
        out.try_reserve_exact(room).map_err(|_| Errno::ENOMEM)?;
    }
    Ok(match action {
        0 | 1 | 6 | 7 => 0,
        2 => {
            // Two readers never get the same line: it is taken in the same step that finds it.
            let from = READERS
                .wait_int(None, || {
                    LOG.with(|l| {
                        let from = l.line_from(l.read);
                        l.copy(from, room, &mut out);
                        l.read = from + out.len();
                        (!out.is_empty()).then_some(from)
                    })
                })
                .map_err(|_| Errno::ERESTARTSYS)?;
            if let Err(e) = space().copy_out(buf, &out) {
                // Not delivered, unless somebody else has read on by now.
                LOG.with(|l| if l.read == from + out.len() { l.read = from });
                return Err(e);
            }
            out.len() as u64
        }
        3 | 4 => {
            // The newest lines that fit.
            LOG.with(|l| {
                let mut at = l.line_from(l.cleared);
                while l.end - at > room {
                    at = l.next_line(at);
                }
                l.copy(at, room, &mut out);
            });
            space().copy_out(buf, &out)?;
            if action == 4 {
                LOG.with(|l| l.cleared = l.end);
            }
            out.len() as u64
        }
        5 => {
            LOG.with(|l| l.cleared = l.end);
            0
        }
        8 if (1..=8).contains(&len) => 0,
        9 => LOG.with(|l| (l.end - l.line_from(l.read)) as u64),
        10 => SIZE as u64,
        _ => return Err(Errno::EINVAL),
    })
}

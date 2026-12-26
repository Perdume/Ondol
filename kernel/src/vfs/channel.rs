//! /dev/ondol/chN: the channels to the host that programs use (docs/CHANNELS.md). CH1 is not among them, it
//! belongs to `share`. A channel is a stream of bytes in each direction, and one program at a time has it.

use super::abi::*;
use super::{File, Stat, Status};
use crate::drivers::{Port, port};
use crate::errno::{Errno, Res};
use crate::mm::pieces::Pieces;
use crate::mm::user::Uio;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

/// From the range for local use. The minor number is that of the channel.
pub const MAJOR: u32 = 240;

/// As much as one call moves without looking up.
const MOST: usize = 64 * 1024;

/// Channels in use, one bit each.
static TAKEN: AtomicU32 = AtomicU32::new(0);

struct Channel {
    st: Status,
    port: &'static Port,
    bit: u32,
}

pub(super) fn open(minor: u32, st: Status) -> Res<Arc<dyn File>> {
    let name = match minor {
        0 => "ondol.ch0",
        2 => "ondol.ch2",
        _ => return Err(Errno::ENXIO),
    };
    if !crate::proc::rules_machine() {
        return Err(Errno::EPERM);
    }
    let (port, bit) = (port(name).ok_or(Errno::ENXIO)?, 1 << minor);
    if TAKEN.fetch_or(bit, Ordering::Acquire) & bit != 0 {
        return Err(Errno::EBUSY);
    }
    let c = Channel { st, port, bit };
    port.open();
    Ok(Arc::new(c))
}

impl Drop for Channel {
    fn drop(&mut self) {
        TAKEN.fetch_and(!self.bit, Ordering::Release);
    }
}

impl File for Channel {
    fn status(&self) -> &Status {
        &self.st
    }

    fn stat(&self) -> Res<Stat> {
        Ok(Stat::default())
    }

    /// Ends when the host has closed its side and everything from there has been read.
    fn read(&self, u: &mut Uio) -> Res {
        while u.remaining() > 0 {
            let mut to = Pieces::pin(u, MOST)?;
            let got = self.port.take(to.len(), &mut |b| to.store(b));
            u.back(to.len() - got);
            drop(to);
            if got > 0 {
                return Ok(got);
            }
            if !self.port.is_connected() && !self.port.has_data(false) {
                break;
            }
            if self.st.nonblock() {
                return Err(Errno::EAGAIN);
            }
            if !self.port.wait_for_data(true) {
                return Err(Errno::ERESTARTSYS);
            }
        }
        Ok(0)
    }

    fn write(&self, u: &mut Uio) -> Res {
        let mut done = 0;
        while u.remaining() > 0 {
            let r = if !self.port.is_connected() {
                Err(Errno::EPIPE)
            } else {
                Pieces::pin(u, MOST).and_then(|mut from| {
                    let sent = self.port.put(from.len(), &mut |b| from.load(b));
                    u.back(from.len() - sent);
                    drop(from);
                    done += sent;
                    match sent {
                        0 if self.st.nonblock() => Err(Errno::EAGAIN),
                        0 if !self.port.wait_for_room(true) => Err(Errno::ERESTARTSYS),
                        _ => Ok(()),
                    }
                })
            };
            match r {
                Ok(()) => {}
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
            }
        }
        Ok(done)
    }

    fn poll(&self) -> u32 {
        let (r, w) = (self.st.readable(), self.st.writable());
        let mut e = 0;
        if r && self.port.has_data(true) {
            e |= POLLIN | POLLRDNORM;
        }
        if !self.port.is_connected() {
            return e | POLLHUP;
        }
        if w && self.port.has_room(true) {
            e |= POLLOUT | POLLWRNORM;
        }
        e
    }

    fn news(&self) -> u64 {
        self.port.news()
    }
}

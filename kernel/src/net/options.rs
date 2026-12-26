//! What can be set on a socket, whatever its kind.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};

use super::socket::Socket;
use crate::errno::{Errno, Res};
use crate::mm::heap::footprint;
use crate::mm::memcg::{Charge, Kind, Payer};
use crate::proc;
use crate::sync::KCell;

pub const SOL_IP: u32 = 0;
pub const SOL_SOCKET: u32 = 1;
pub const SOL_IPV6: u32 = 41;

#[derive(Clone, Copy)]
pub struct Options {
    pub reuse_address: bool,
    pub reuse_port: bool,
    pub keep_alive: bool,
    pub broadcast: bool,
    pub urgent_inline: bool,
    pub dont_route: bool,
    pub pass_credentials: bool,
    pub linger: Option<u32>,
    /// In nanoseconds.
    pub receive_timeout: Option<u64>,
    pub send_timeout: Option<u64>,
    /// Sizes of the buffers in bytes, if the program has set them.
    pub send_buffer: Option<usize>,
    pub receive_buffer: Option<usize>,
    pub low_water: usize,
    pub priority: u32,
    pub mark: u32,
    pub ttl: Option<u8>,
    pub multicast_ttl: u8,
    pub multicast_loop: bool,
    pub tos: u8,
    pub v6_only: bool,
    pub mtu_discover: u32,
    /// Programs that send raw packets bring the IP header themselves.
    pub own_header: bool,
    pub free_bind: bool,
    /// Whoever receives a packet also wants to know its TTL, in a control message of this level and kind.
    pub tell_ttl: Option<(u32, u32)>,
}

/// What every socket has.
pub struct Common {
    options: KCell<Options>,
    /// An error to be told by the next call, or by SO_ERROR.
    error: AtomicI32,
    /// Who made it, and its number in /proc as long as it has descriptors.
    pub uid: u32,
    pub ino: AtomicU64,
    /// Whose memory everything is that comes for this socket, and the socket itself.
    pub payer: Payer,
    _paid: Charge,
}

/// The largest buffers that a program can ask for, before Linux doubles the number.
pub const LARGEST_BUFFER: usize = 4 << 20;
/// Without any wish.
pub const USUAL_BUFFER: usize = 212_992;

impl Common {
    /// For a new socket, which takes `bytes` itself. May sleep.
    pub fn new(bytes: usize) -> Res<Common> {
        let paid = Charge::small(footprint(bytes))?;
        Ok(Common {
            options: KCell::new(Options {
                reuse_address: false,
                reuse_port: false,
                keep_alive: false,
                broadcast: false,
                urgent_inline: false,
                dont_route: false,
                pass_credentials: false,
                linger: None,
                receive_timeout: None,
                send_timeout: None,
                send_buffer: None,
                receive_buffer: None,
                low_water: 1,
                priority: 0,
                mark: 0,
                ttl: None,
                multicast_ttl: 1,
                multicast_loop: true,
                tos: 0,
                v6_only: false,
                mtu_discover: 1,
                own_header: false,
                free_bind: false,
                tell_ttl: None,
            }),
            error: AtomicI32::new(0),
            uid: proc::current().cred().euid,
            ino: AtomicU64::new(0),
            payer: Payer::mine(),
            _paid: paid,
        })
    }

    /// The same for a connection as its listening socket has. Does not sleep.
    pub fn heir(&self, bytes: usize) -> Res<Common> {
        let (options, payer) = (KCell::new(self.get()), self.payer.clone());
        let paid = payer.charge(footprint(bytes), Kind::Slab)?;
        Ok(Common { options, error: AtomicI32::new(0), uid: self.uid, ino: AtomicU64::new(0), payer, _paid: paid })
    }

    pub fn get(&self) -> Options {
        self.options.get()
    }

    pub fn fail(&self, e: Errno) {
        self.error.store(e.0, Ordering::SeqCst);
    }

    pub fn has_error(&self) -> bool {
        self.error.load(Ordering::SeqCst) != 0
    }

    /// Tells the error once.
    pub fn check(&self) -> Res<()> {
        match self.error.swap(0, Ordering::SeqCst) {
            0 => Ok(()),
            e => Err(Errno(e)),
        }
    }
}

pub fn number(b: &[u8]) -> Res<i32> {
    // IP options may come as a single byte.
    match b {
        [a, b, c, d, ..] => Ok(i32::from_le_bytes([*a, *b, *c, *d])),
        [a, ..] => Ok(*a as i32),
        [] => Err(Errno::EINVAL),
    }
}

/// An option of this machine's root only.
fn privileged() -> Res<()> {
    if proc::current().cred().euid == 0 { Ok(()) } else { Err(Errno::EPERM) }
}

fn time(b: &[u8]) -> Res<Option<u64>> {
    let word = |at: usize| b.get(at..at + 8).map(|w| i64::from_le_bytes(w.try_into().unwrap())).ok_or(Errno::EINVAL);
    let (sec, micro) = (word(0)?, word(8)?);
    if !(0..1_000_000).contains(&micro) {
        return Err(Errno::EDOM);
    }
    let ns = (sec.max(0) as u64).saturating_mul(1_000_000_000).saturating_add(micro as u64 * 1000);
    Ok(Some(ns).filter(|&t| t != 0))
}

/// Sets an option of the socket or IP layer. None if there is no such option.
pub fn set(s: &dyn Socket, level: u32, name: u32, b: &[u8]) -> Option<Res<()>> {
    let o = &s.common().options;
    let v = match (level, name) {
        (SOL_SOCKET, 13 | 20 | 21 | 25) => 0,
        _ => match number(b) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        },
    };
    if level == SOL_SOCKET && b.len() < 4 && name != 25 {
        return Some(Err(Errno::EINVAL));
    }
    let on = v != 0;
    let buffer = |v: i32, least: usize| Some(((v.max(0) as usize).min(LARGEST_BUFFER) * 2).max(least));
    let r = match (level, name) {
        (SOL_SOCKET, 2) => o.with(|o| o.reuse_address = on),
        (SOL_SOCKET, 5) => o.with(|o| o.dont_route = on),
        (SOL_SOCKET, 6) => o.with(|o| o.broadcast = on),
        (SOL_SOCKET, 7) => o.with(|o| o.send_buffer = buffer(v, 4608)),
        (SOL_SOCKET, 8) => o.with(|o| o.receive_buffer = buffer(v, 2304)),
        (SOL_SOCKET, 9) => o.with(|o| o.keep_alive = on),
        (SOL_SOCKET, 10) => o.with(|o| o.urgent_inline = on),
        (SOL_SOCKET, 12) => o.with(|o| o.priority = v as u32),
        (SOL_SOCKET, 13) => {
            if b.len() < 8 {
                return Some(Err(Errno::EINVAL));
            }
            let seconds = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
            let on = b[..4] != [0; 4];
            o.with(|o| o.linger = on.then_some(seconds))
        }
        (SOL_SOCKET, 15) => o.with(|o| o.reuse_port = on),
        (SOL_SOCKET, 16) => o.with(|o| o.pass_credentials = on),
        (SOL_SOCKET, 18) => o.with(|o| o.low_water = (v.max(1)) as usize),
        (SOL_SOCKET, 20 | 21) => match time(b) {
            Ok(t) => o.with(|o| if name == 20 { o.receive_timeout = t } else { o.send_timeout = t }),
            Err(e) => return Some(Err(e)),
        },
        (SOL_SOCKET, 32 | 33) => {
            if let Err(e) = privileged() {
                return Some(Err(e));
            }
            o.with(|o| if name == 32 { o.send_buffer = buffer(v, 4608) } else { o.receive_buffer = buffer(v, 2304) })
        }
        (SOL_SOCKET, 36) => {
            if let Err(e) = privileged() {
                return Some(Err(e));
            }
            o.with(|o| o.mark = v as u32)
        }
        (SOL_IP, 1) | (SOL_IPV6, 67) => o.with(|o| o.tos = v as u8),
        (SOL_IP, 2) | (SOL_IPV6, 16) => {
            if v != -1 && !(1..=255).contains(&v) {
                return Some(Err(Errno::EINVAL));
            }
            o.with(|o| o.ttl = (v != -1).then_some(v as u8))
        }
        (SOL_IP, 3) => o.with(|o| o.own_header = on),
        (SOL_IP, 10) | (SOL_IPV6, 23) => {
            if !(0..=5).contains(&v) {
                return Some(Err(Errno::EINVAL));
            }
            o.with(|o| o.mtu_discover = v as u32)
        }
        (SOL_IP, 12) => o.with(|o| o.tell_ttl = on.then_some((SOL_IP, 2))),
        // The number of the option is that of the message, except in the newer way to ask.
        (SOL_IPV6, 8 | 51) => o.with(|o| o.tell_ttl = on.then_some((SOL_IPV6, if name == 51 { 52 } else { name }))),
        (SOL_IP, 15) => o.with(|o| o.free_bind = on),
        (SOL_IP, 24) => (), // ports are found late anyway
        (SOL_IP, 33) | (SOL_IPV6, 18) => o.with(|o| o.multicast_ttl = v as u8),
        (SOL_IP, 34) | (SOL_IPV6, 19) => o.with(|o| o.multicast_loop = on),
        (SOL_IPV6, 26) => {
            if s.is_bound() {
                return Some(Err(Errno::EINVAL));
            }
            o.with(|o| o.v6_only = on)
        }
        _ => return None,
    };
    Some(Ok(r))
}

/// Reads one.
pub fn get(s: &dyn Socket, level: u32, name: u32) -> Option<Vec<u8>> {
    let o = s.common().get();
    let time = |t: Option<u64>| {
        let t = t.unwrap_or(0);
        [t / 1_000_000_000, t % 1_000_000_000 / 1000].iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>()
    };
    let v = match (level, name) {
        (SOL_SOCKET, 1 | 29 | 34) => 0,
        (SOL_SOCKET, 2) => o.reuse_address as u32,
        (SOL_SOCKET, 3) => s.kind(),
        (SOL_SOCKET, 4) => s.common().check().map_or_else(|e| e.0 as u32, |()| 0),
        (SOL_SOCKET, 5) => o.dont_route as u32,
        (SOL_SOCKET, 6) => o.broadcast as u32,
        (SOL_SOCKET, 7) => s.send_buffer() as u32,
        (SOL_SOCKET, 8) => s.receive_buffer() as u32,
        (SOL_SOCKET, 9) => o.keep_alive as u32,
        (SOL_SOCKET, 10) => o.urgent_inline as u32,
        (SOL_SOCKET, 12) => o.priority,
        (SOL_SOCKET, 13) => {
            return Some([o.linger.is_some() as u32, o.linger.unwrap_or(0)].iter().flat_map(|w| w.to_le_bytes()).collect());
        }
        (SOL_SOCKET, 15) => o.reuse_port as u32,
        (SOL_SOCKET, 16) => o.pass_credentials as u32,
        // Who the peer is, which only AF_UNIX knows.
        (SOL_SOCKET, 17) => return Some([0, u32::MAX, u32::MAX].iter().flat_map(|w| w.to_le_bytes()).collect()),
        (SOL_SOCKET, 18) => o.low_water as u32,
        (SOL_SOCKET, 19) => 1,
        (SOL_SOCKET, 20) => return Some(time(o.receive_timeout)),
        (SOL_SOCKET, 21) => return Some(time(o.send_timeout)),
        (SOL_SOCKET, 30) => s.is_listening() as u32,
        (SOL_SOCKET, 36) => o.mark,
        (SOL_SOCKET, 38) => s.protocol(),
        (SOL_SOCKET, 39) => s.family() as u32,
        (SOL_IP, 1) | (SOL_IPV6, 67) => o.tos as u32,
        (SOL_IP, 2) | (SOL_IPV6, 16) => o.ttl.unwrap_or(super::ip::TTL) as u32,
        (SOL_IP, 3) => o.own_header as u32,
        (SOL_IP, 10) | (SOL_IPV6, 23) => o.mtu_discover,
        (SOL_IP, 12) | (SOL_IPV6, 8 | 51) => o.tell_ttl.is_some() as u32,
        (SOL_IP, 15) => o.free_bind as u32,
        (SOL_IP, 33) | (SOL_IPV6, 18) => o.multicast_ttl as u32,
        (SOL_IP, 34) | (SOL_IPV6, 19) => o.multicast_loop as u32,
        (SOL_IPV6, 26) => o.v6_only as u32,
        _ => return None,
    };
    Some(v.to_le_bytes().to_vec())
}

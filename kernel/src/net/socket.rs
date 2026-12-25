//! Sockets as files, and what all kinds of them have in common.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU64, Ordering};

use super::addr::{AF_INET, AF_INET6, AF_UNIX};
use super::options::{self, Common};
use super::{NetNs, tcp, udp, unix};
use crate::errno::{Errno, Res};
use crate::mm::user::Uio;
use crate::proc::{self, signal};
use crate::sched::Wake;
use crate::sync::WaitQueue;
use crate::vfs::abi::*;
use crate::vfs::{File, Stat, Status};

pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;
pub const SOCK_RAW: u32 = 3;
pub const SOCK_SEQPACKET: u32 = 5;

pub const MSG_OOB: u32 = 1;
pub const MSG_PEEK: u32 = 2;
pub const MSG_CTRUNC: u32 = 8;
pub const MSG_TRUNC: u32 = 0x20;
pub const MSG_DONTWAIT: u32 = 0x40;
pub const MSG_WAITALL: u32 = 0x100;
pub const MSG_ERRQUEUE: u32 = 0x2000;
pub const MSG_NOSIGNAL: u32 = 0x4000;
pub const MSG_MORE: u32 = 0x8000;

/// Whether and how long a call may sleep.
#[derive(Clone, Copy)]
pub struct Wait {
    pub nonblock: bool,
    /// On the `now_ns` clock.
    deadline: Option<u64>,
}

impl Wait {
    pub fn new(nonblock: bool, timeout: Option<u64>) -> Wait {
        Wait { nonblock, deadline: timeout.map(|t| crate::arch::now_ns().saturating_add(t)) }
    }

    /// Sleeps in `q` until `look` has something. Without the right to sleep it is `now`.
    pub fn until<R>(&self, q: &WaitQueue, now: Errno, mut look: impl FnMut() -> Option<R>) -> Res<R> {
        if let Some(r) = look() {
            return Ok(r);
        }
        if self.nonblock {
            return Err(now);
        }
        q.wait_int(self.deadline, look).map_err(|why| match why {
            Wake::Signal if self.deadline.is_none() => Errno::ERESTARTSYS,
            Wake::Signal => Errno::EINTR,
            _ => now,
        })
    }
}

/// Who sent a message.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Credentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

impl Credentials {
    pub fn own() -> Credentials {
        let p = proc::current();
        let c = p.cred();
        Credentials { pid: p.pid, uid: c.euid, gid: c.egid }
    }
}

/// What goes along with the bytes of a message.
#[derive(Default)]
pub struct Message {
    /// To whom or from whom: a socket address.
    pub address: Option<Vec<u8>>,
    pub flags: u32,
    pub files: Vec<Arc<dyn File>>,
    pub credentials: Option<Credentials>,
    /// The TTL of a packet that has come.
    pub ttl: Option<u8>,
}

/// What the kinds of sockets do in their own way.
#[allow(unused_variables)]
pub trait Socket: Send + Sync {
    fn common(&self) -> &Common;
    /// The namespace in which it was made.
    fn ns(&self) -> &Arc<NetNs>;
    fn family(&self) -> u16;
    fn kind(&self) -> u32;
    fn protocol(&self) -> u32;
    fn is_bound(&self) -> bool;
    fn is_listening(&self) -> bool {
        false
    }
    fn send_buffer(&self) -> usize;
    fn receive_buffer(&self) -> usize;
    fn bind(&self, address: &[u8]) -> Res<()>;
    fn listen(&self, backlog: usize) -> Res<()> {
        Err(Errno::EOPNOTSUPP)
    }
    /// The next connection and the address of its other end.
    fn accept(&self, w: Wait) -> Res<(Arc<dyn Socket>, Vec<u8>)> {
        Err(Errno::EOPNOTSUPP)
    }
    fn connect(&self, address: &[u8], w: Wait) -> Res<()>;
    fn name(&self) -> Vec<u8>;
    fn peer(&self) -> Res<Vec<u8>>;
    fn shutdown(&self, reading: bool, writing: bool) -> Res<()>;
    fn send(&self, u: &mut Uio, m: Message, w: Wait) -> Res;
    /// Says how many bytes came, or would have with MSG_TRUNC, and what came along.
    fn receive(&self, u: &mut Uio, flags: u32, w: Wait) -> Res<(usize, Message)>;
    /// Options of the protocol. None if it does not know them.
    fn get_option(&self, level: u32, name: u32) -> Option<Res<Vec<u8>>> {
        None
    }
    fn set_option(&self, level: u32, name: u32, value: &[u8]) -> Option<Res<()>> {
        None
    }
    /// An option that every kind of socket has was set.
    fn changed(&self) {}
    fn poll(&self) -> u32;
    fn news(&self) -> u64;
    /// Bytes that can be read, and bytes that have not arrived at the other end.
    fn waiting(&self) -> Res;
    fn unsent(&self) -> usize {
        0
    }
    /// The last descriptor is closed. Must not sleep.
    fn close(&self);
}

/// A socket as an open file.
pub struct SockFile {
    st: Status,
    pub socket: Arc<dyn Socket>,
    ino: u64,
}

impl SockFile {
    /// `st` is from `status`, so that no connection is lost because there is no memory for it.
    pub fn new(socket: Arc<dyn Socket>, st: Status) -> Arc<SockFile> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let ino = NEXT.fetch_add(1, Ordering::Relaxed);
        socket.common().ino.store(ino, Ordering::Relaxed);
        Arc::new(SockFile { st, socket, ino })
    }

    pub fn status(flags: u32) -> Res<Status> {
        Status::new(O_RDWR | flags & O_NONBLOCK)
    }

    pub fn wait_to_send(&self, flags: u32) -> Wait {
        Wait::new(self.st.nonblock() || flags & MSG_DONTWAIT != 0, self.socket.common().get().send_timeout)
    }

    pub fn wait_to_receive(&self, flags: u32) -> Wait {
        Wait::new(self.st.nonblock() || flags & MSG_DONTWAIT != 0, self.socket.common().get().receive_timeout)
    }

    pub fn send(&self, u: &mut Uio, m: Message) -> Res {
        let flags = m.flags;
        let r = self.socket.send(u, m, self.wait_to_send(flags));
        super::run(self.socket.ns());
        if r == Err(Errno::EPIPE) && flags & MSG_NOSIGNAL == 0 && self.socket.kind() != SOCK_DGRAM {
            proc::raise(signal::SIGPIPE);
        }
        r
    }

    pub fn receive(&self, u: &mut Uio, flags: u32) -> Res<(usize, Message)> {
        let r = self.socket.receive(u, flags, self.wait_to_receive(flags));
        super::run(self.socket.ns());
        r
    }
}

impl SockFile {
    pub fn set_option(&self, level: u32, name: u32, value: &[u8]) -> Res<()> {
        let s = &*self.socket;
        if let Some(r) = s.set_option(level, name, value) {
            return r;
        }
        let r = options::set(s, level, name, value).unwrap_or(Err(Errno::ENOPROTOOPT));
        if r.is_ok() {
            s.changed();
        }
        r
    }

    pub fn get_option(&self, level: u32, name: u32) -> Res<Vec<u8>> {
        let s = &*self.socket;
        s.get_option(level, name).or_else(|| options::get(s, level, name).map(Ok)).unwrap_or(Err(Errno::ENOPROTOOPT))
    }
}

impl Drop for SockFile {
    fn drop(&mut self) {
        self.socket.common().ino.store(0, Ordering::Relaxed);
        self.socket.close();
        super::run(self.socket.ns());
    }
}

impl File for SockFile {
    fn status(&self) -> &Status {
        &self.st
    }

    fn stat(&self) -> Res<Stat> {
        Ok(Stat { dev: DEV_SOCK, ino: self.ino, mode: S_IFSOCK | 0o777, nlink: 1, ..Stat::default() })
    }

    fn read(&self, u: &mut Uio) -> Res {
        Ok(self.receive(u, 0)?.0)
    }

    fn write(&self, u: &mut Uio) -> Res {
        self.send(u, Message::default())
    }

    fn poll(&self) -> u32 {
        self.socket.poll()
    }

    fn news(&self) -> u64 {
        self.socket.news()
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> Res {
        const TIOCOUTQ: u32 = 0x5411;
        const SIOCATMARK: u32 = 0x8905;
        const SIOCGPGRP: u32 = 0x8904;
        let word = |v: usize| proc::space().put(arg, &(v as u32)).map(|()| 0);
        match cmd {
            FIONREAD => word(self.socket.waiting()?),
            TIOCOUTQ => word(self.socket.unsent()),
            SIOCATMARK | SIOCGPGRP => word(0),
            _ => super::iface::ioctl(self.socket.ns(), self.socket.family() == AF_INET6, cmd, arg).unwrap_or(Err(Errno::ENOTTY)),
        }
    }

    fn special(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn label(&self) -> String {
        alloc::format!("socket:[{}]", self.ino)
    }
}

/// Makes a socket.
pub fn socket(family: u32, kind: u32, protocol: u32) -> Res<Arc<dyn Socket>> {
    let v6 = family == AF_INET6 as u32;
    if kind > 10 {
        return Err(Errno::EINVAL);
    }
    if family == AF_UNIX as u32 {
        return match (kind, protocol) {
            (_, 2..) => Err(Errno::EPROTONOSUPPORT),
            // Raw means datagrams here, as BSD had it.
            (SOCK_RAW, _) => Ok(unix::new(SOCK_DGRAM)?),
            (SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET, _) => Ok(unix::new(kind)?),
            _ => Err(Errno::ESOCKTNOSUPPORT),
        };
    }
    if family != AF_INET as u32 && !v6 {
        return Err(Errno::EAFNOSUPPORT);
    }
    const ICMP: u32 = super::ip::ICMP as u32;
    const ICMP6: u32 = super::ip::ICMP6 as u32;
    match (kind, protocol) {
        (SOCK_STREAM, 0 | 6) => Ok(tcp::new(v6)?),
        (SOCK_DGRAM, 0 | 17) => Ok(udp::new(udp::Kind::Udp, v6)?),
        (SOCK_DGRAM, ICMP) if !v6 => Ok(udp::new(udp::Kind::Ping, v6)?),
        (SOCK_DGRAM, ICMP6) if v6 => Ok(udp::new(udp::Kind::Ping, v6)?),
        (SOCK_RAW, 1..=255) => {
            if proc::current().cred().euid != 0 {
                return Err(Errno::EPERM);
            }
            Ok(udp::new(udp::Kind::Raw(protocol as u8), v6)?)
        }
        (SOCK_STREAM | SOCK_DGRAM | SOCK_RAW, _) => Err(Errno::EPROTONOSUPPORT),
        _ => Err(Errno::ESOCKTNOSUPPORT),
    }
}

pub fn socketpair(family: u32, kind: u32, protocol: u32) -> Res<(Arc<dyn Socket>, Arc<dyn Socket>)> {
    if family == AF_INET as u32 || family == AF_INET6 as u32 {
        return Err(Errno::EOPNOTSUPP);
    }
    if family != AF_UNIX as u32 {
        return Err(Errno::EAFNOSUPPORT);
    }
    match (kind, protocol) {
        (_, 2..) => Err(Errno::EPROTONOSUPPORT),
        (SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET, _) => unix::pair(kind),
        (SOCK_RAW, _) => unix::pair(SOCK_DGRAM),
        _ => Err(Errno::ESOCKTNOSUPPORT),
    }
}

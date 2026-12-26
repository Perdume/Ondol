//! System calls about sockets.

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::{fetch, space, store, u32_at, u64_at};
use crate::errno::{Errno, Res};
use crate::mm::user::Uio;
use crate::net::socket::{Credentials, MSG_CTRUNC, MSG_DONTWAIT, SOCK_DGRAM};
use crate::net::{self, Message, SockFile};
use crate::proc::{self, current};
use crate::vfs::abi::{O_CLOEXEC, O_NONBLOCK};
use crate::vfs::epoll::special;
use crate::vfs::{FdTable, File};

/// The longest address: `struct sockaddr_storage`.
const MOST_ADDRESS: usize = 128;
/// `struct msghdr`, and the same with the number of bytes behind it.
const MSGHDR: usize = 56;
const MMSGHDR: u64 = 64;
/// The most messages in one call.
const MOST_MESSAGES: usize = 1024;
/// The longest extra data that may come along with a message, and the most open files in there.
const MOST_CONTROL: usize = 65536;
const MOST_FILES: usize = 253;

const SOL_SOCKET: u32 = 1;
const SCM_RIGHTS: u32 = 1;
const SCM_CREDENTIALS: u32 = 2;
/// `struct cmsghdr`.
const CMSGHDR: usize = 16;

const MSG_WAITFORONE: u32 = 0x1_0000;
const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;

pub fn call(nr: u64, a: &[u64; 6]) -> Res<u64> {
    let fd = a[0] as i32;
    match nr {
        41 => socket(a[0] as u32, a[1] as u32, a[2] as u32),
        42 => connect(fd, a[1], a[2]),
        43 => accept(fd, a[1], a[2], 0),
        44 => sendto(fd, a),
        45 => recvfrom(fd, a),
        46 => sendmsg(&*Sock::get(fd)?, a[1], a[2] as u32).map(|n| n as u64),
        47 => recvmsg(&*Sock::get(fd)?, a[1], a[2] as u32).map(|n| n as u64),
        48 => shutdown(fd, a[1]),
        49 => {
            let s = Sock::get(fd)?;
            s.socket.bind(&address_in(a[1], a[2])?).map(|()| 0)
        }
        50 => Sock::get(fd)?.socket.listen(a[1] as u32 as usize).map(|()| 0),
        51 => address_out(&Sock::get(fd)?.socket.name(), a[1], a[2]),
        52 => address_out(&Sock::get(fd)?.socket.peer()?, a[1], a[2]),
        53 => socketpair(a[0] as u32, a[1] as u32, a[2] as u32, a[3]),
        54 => setsockopt(fd, a),
        55 => getsockopt(fd, a),
        288 => accept(fd, a[1], a[2], a[3] as u32),
        299 => recvmmsg(fd, a),
        307 => sendmmsg(fd, a),
        _ => Err(Errno::ENOSYS),
    }
}

fn files() -> Arc<FdTable> {
    current().files.with(|f| f.clone())
}

/// The open file behind a descriptor, which is a socket.
struct Sock(Arc<dyn File>);

impl Sock {
    fn get(fd: i32) -> Res<Sock> {
        let f = files().get(fd)?;
        if f.status().is_path() {
            return Err(Errno::EBADF);
        }
        special::<SockFile>(&*f).ok_or(Errno::ENOTSOCK)?;
        Ok(Sock(f))
    }
}

impl core::ops::Deref for Sock {
    type Target = SockFile;
    fn deref(&self) -> &SockFile {
        special(&*self.0).expect("a socket stays one")
    }
}

/// Splits the flags off a type.
fn kind_of(kind: u32) -> Res<(u32, u32)> {
    const FLAGS: u32 = O_NONBLOCK | O_CLOEXEC;
    if kind & !(FLAGS | 0xf) != 0 { Err(Errno::EINVAL) } else { Ok((kind & 0xf, kind & FLAGS)) }
}

fn socket(family: u32, kind: u32, protocol: u32) -> Res<u64> {
    let (kind, flags) = kind_of(kind)?;
    let st = SockFile::status(flags)?;
    let s = net::socket(family, kind, protocol)?;
    let files = files();
    Ok(files.reserve(0)?.fill(SockFile::new(s, st), flags & O_CLOEXEC != 0) as u64)
}

fn socketpair(family: u32, kind: u32, protocol: u32, out: u64) -> Res<u64> {
    let (kind, flags) = kind_of(kind)?;
    let (s, t) = (SockFile::status(flags)?, SockFile::status(flags)?);
    let (a, b) = net::socketpair(family, kind, protocol)?;
    let (a, b): (Arc<dyn File>, Arc<dyn File>) = (SockFile::new(a, s), SockFile::new(b, t));
    let files = files();
    let (x, y) = files.install_pair(a, b, flags & O_CLOEXEC != 0)?;
    let numbers = [x, y].map(i32::to_le_bytes);
    if let Err(e) = store(out, numbers.as_flattened()) {
        let _ = files.close(x);
        let _ = files.close(y);
        return Err(e);
    }
    Ok(0)
}

fn address_in(at: u64, len: u64) -> Res<Vec<u8>> {
    if len as i32 as usize > MOST_ADDRESS {
        return Err(Errno::EINVAL);
    }
    let mut b = alloc::vec![0; len as usize];
    space().copy_in(at, &mut b)?;
    Ok(b)
}

/// Writes an address as far as there is room for it, and how long it is.
fn address_out(b: &[u8], at: u64, len: u64) -> Res<u64> {
    let space = space();
    let room = space.get::<i32>(len)?;
    if room < 0 {
        return Err(Errno::EINVAL);
    }
    space.copy_out(at, &b[..b.len().min(room as usize)])?;
    space.put(len, &(b.len() as u32))?;
    Ok(0)
}

fn connect(fd: i32, at: u64, len: u64) -> Res<u64> {
    let s = Sock::get(fd)?;
    let address = address_in(at, len)?;
    let r = s.socket.connect(&address, s.wait_to_send(0));
    net::run(s.socket.ns());
    r.map(|()| 0)
}

fn accept(fd: i32, at: u64, len: u64, flags: u32) -> Res<u64> {
    if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    let s = Sock::get(fd)?;
    let files = files();
    let seat = files.reserve(0)?;
    let st = SockFile::status(flags)?;
    let (child, address) = s.socket.accept(s.wait_to_receive(0))?;
    let file = SockFile::new(child, st);
    if at != 0 {
        address_out(&address, at, len)?;
    }
    Ok(seat.fill(file, flags & O_CLOEXEC != 0) as u64)
}

fn shutdown(fd: i32, how: u64) -> Res<u64> {
    let s = Sock::get(fd)?;
    let (reading, writing) = match how as u32 {
        0 => (true, false),
        1 => (false, true),
        2 => (true, true),
        _ => return Err(Errno::EINVAL),
    };
    let r = s.socket.shutdown(reading, writing);
    net::run(s.socket.ns());
    r.map(|()| 0)
}

fn setsockopt(fd: i32, a: &[u64; 6]) -> Res<u64> {
    let s = Sock::get(fd)?;
    let len = a[4] as i32;
    if len < 0 {
        return Err(Errno::EINVAL);
    }
    let mut b = alloc::vec![0; (len as usize).min(4096)];
    space().copy_in(a[3], &mut b)?;
    s.set_option(a[1] as u32, a[2] as u32, &b).map(|()| 0)
}

fn getsockopt(fd: i32, a: &[u64; 6]) -> Res<u64> {
    let s = Sock::get(fd)?;
    let space = space();
    let room = space.get::<i32>(a[4])?;
    if room < 0 {
        return Err(Errno::EINVAL);
    }
    let v = s.get_option(a[1] as u32, a[2] as u32)?;
    let n = v.len().min(room as usize);
    space.copy_out(a[3], &v[..n])?;
    space.put(a[4], &(n as u32))?;
    Ok(0)
}

// --- messages ---------------------------------------------------------------------------------

fn sendto(fd: i32, a: &[u64; 6]) -> Res<u64> {
    let s = Sock::get(fd)?;
    let mut u = Uio::from_buf(&space(), a[1], a[2] as usize, false)?;
    let address = if a[4] != 0 { Some(address_in(a[4], a[5])?) } else { None };
    s.send(&mut u, Message { address, flags: a[3] as u32, ..Message::default() }).map(|n| n as u64)
}

fn recvfrom(fd: i32, a: &[u64; 6]) -> Res<u64> {
    let s = Sock::get(fd)?;
    let mut u = Uio::from_buf(&space(), a[1], a[2] as usize, true)?;
    let (n, m) = s.receive(&mut u, a[3] as u32)?;
    if a[4] != 0 {
        address_out(&m.address.unwrap_or_default(), a[4], a[5])?;
    }
    Ok(n as u64)
}

/// `struct msghdr`.
struct Header {
    name: u64,
    name_len: u32,
    iov: u64,
    iov_len: usize,
    control: u64,
    control_len: usize,
}

impl Header {
    fn read(at: u64) -> Res<Header> {
        let b = fetch::<MSGHDR>(at)?;
        let h = Header {
            name: u64_at(&b, 0),
            name_len: u32_at(&b, 8),
            iov: u64_at(&b, 16),
            iov_len: u64_at(&b, 24) as usize,
            control: u64_at(&b, 32),
            control_len: u64_at(&b, 40) as usize,
        };
        if (h.name_len as i32) < 0 {
            return Err(Errno::EINVAL);
        }
        if h.iov_len > 1024 {
            return Err(Errno::EMSGSIZE);
        }
        Ok(h)
    }
}

fn sendmsg(s: &SockFile, at: u64, flags: u32) -> Res {
    let h = Header::read(at)?;
    let space = space();
    let address = if h.name != 0 && h.name_len > 0 {
        Some(address_in(h.name, (h.name_len as usize).min(MOST_ADDRESS) as u64)?)
    } else {
        None
    };
    let mut u = Uio::from_iovec(&space, h.iov, h.iov_len, false)?;
    let mut m = Message { address, flags, ..Message::default() };
    if h.control_len > 0 {
        if h.control_len > MOST_CONTROL {
            return Err(Errno::ENOBUFS);
        }
        let mut b = alloc::vec![0; h.control_len];
        space.copy_in(h.control, &mut b)?;
        read_control(&b, &mut m, s.socket.family() == net::AF_UNIX)?;
    }
    s.send(&mut u, m)
}

/// Reads what comes along with a message: open files, and who sends it.
fn read_control(mut b: &[u8], m: &mut Message, unix: bool) -> Res<()> {
    while b.len() >= CMSGHDR {
        let (len, level, kind) = (u64_at(b, 0) as usize, u32_at(b, 8), u32_at(b, 12));
        if len < CMSGHDR || len > b.len() {
            return Err(Errno::EINVAL);
        }
        let data = &b[CMSGHDR..len];
        match (level, kind) {
            (SOL_SOCKET, SCM_RIGHTS) if unix => {
                let files = files();
                for fd in data.chunks_exact(4) {
                    if m.files.len() >= MOST_FILES {
                        return Err(Errno::EINVAL);
                    }
                    m.files.push(files.get(u32_at(fd, 0) as i32)?);
                }
            }
            (SOL_SOCKET, SCM_CREDENTIALS) if unix => {
                if data.len() != 12 {
                    return Err(Errno::EINVAL);
                }
                let who = Credentials { pid: u32_at(data, 0), uid: u32_at(data, 4), gid: u32_at(data, 8) };
                let p = current();
                let c = p.cred();
                let honest = who.pid == p.id.own() && [c.uid, c.euid, c.suid].contains(&who.uid) && [c.gid, c.egid, c.sgid].contains(&who.gid);
                if !honest && c.euid != 0 {
                    return Err(Errno::EPERM);
                }
                let pid = proc::by_number(who.pid).ok_or(Errno::ESRCH)?.pid;
                m.credentials = Some(Credentials { pid, ..who });
            }
            // These mean nothing elsewhere, and are passed over.
            (SOL_SOCKET, SCM_RIGHTS | SCM_CREDENTIALS) => {}
            _ => return Err(Errno::EINVAL),
        }
        b = &b[len.next_multiple_of(8).min(b.len())..];
    }
    Ok(())
}

fn recvmsg(s: &SockFile, at: u64, flags: u32) -> Res {
    let h = Header::read(at)?;
    let space = space();
    let mut u = Uio::from_iovec(&space, h.iov, h.iov_len, true)?;
    let (n, m) = s.receive(&mut u, flags & !MSG_CMSG_CLOEXEC)?;
    if h.name != 0 {
        let b = m.address.unwrap_or_default();
        space.copy_out(h.name, &b[..b.len().min(h.name_len as usize)])?;
        space.put(at + 8, &(b.len() as u32))?;
    }
    let mut out = Control { at: h.control, room: if h.control == 0 { 0 } else { h.control_len }, used: 0, cut: false };
    if let Some(c) = m.credentials.filter(|_| s.socket.common().get().pass_credentials) {
        let b = [proc::number_of(c.pid), c.uid, c.gid].map(u32::to_le_bytes);
        out.put(SOL_SOCKET, SCM_CREDENTIALS, b.as_flattened())?;
    }
    if let (Some(ttl), Some((level, kind))) = (m.ttl, s.socket.common().get().tell_ttl) {
        out.put(level, kind, &(ttl as u32).to_le_bytes())?;
    }
    if !m.files.is_empty() {
        let files = files();
        let most = out.room.saturating_sub(out.used + CMSGHDR) / 4;
        let mut numbers = Vec::new();
        for f in m.files.iter().take(most) {
            match files.install(f.clone(), flags & MSG_CMSG_CLOEXEC != 0) {
                Ok(fd) => numbers.extend(fd.to_le_bytes()),
                Err(_) => break,
            }
        }
        out.cut |= numbers.len() < 4 * m.files.len();
        if !numbers.is_empty() {
            out.put(SOL_SOCKET, SCM_RIGHTS, &numbers)?;
        }
    }
    let flags = m.flags | flags & MSG_CMSG_CLOEXEC | if out.cut { MSG_CTRUNC } else { 0 };
    space.put(at + 48, &flags)?;
    space.put(at + 40, &(out.used as u64))?;
    Ok(n)
}

/// The place for what comes along with a message.
struct Control {
    at: u64,
    room: usize,
    used: usize,
    /// Something did not fit.
    cut: bool,
}

impl Control {
    fn put(&mut self, level: u32, kind: u32, data: &[u8]) -> Res<()> {
        let left = self.room - self.used;
        if left < CMSGHDR {
            self.cut = true;
            return Ok(());
        }
        let len = (CMSGHDR + data.len()).min(left);
        self.cut |= len < CMSGHDR + data.len();
        let mut b = Vec::with_capacity(len);
        b.extend((len as u64).to_le_bytes());
        b.extend(level.to_le_bytes());
        b.extend(kind.to_le_bytes());
        b.extend(&data[..len - CMSGHDR]);
        store(self.at + self.used as u64, &b)?;
        self.used = (self.used + len.next_multiple_of(8)).min(self.room);
        Ok(())
    }
}

fn sendmmsg(fd: i32, a: &[u64; 6]) -> Res<u64> {
    let s = Sock::get(fd)?;
    let mut done = 0;
    while done < (a[2] as u32 as u64).min(MOST_MESSAGES as u64) {
        let at = a[1] + done * MMSGHDR;
        match sendmsg(&s, at, a[3] as u32).and_then(|n| space().put(at + MSGHDR as u64, &(n as u32))) {
            Ok(()) => done += 1,
            Err(_) if done > 0 => break,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

fn recvmmsg(fd: i32, a: &[u64; 6]) -> Res<u64> {
    let s = Sock::get(fd)?;
    let mut flags = a[3] as u32;
    let until = if a[4] == 0 { None } else { Some(crate::arch::now_ns().saturating_add(super::time::timespec(a[4])?)) };
    if s.socket.kind() == SOCK_DGRAM {
        s.socket.common().check()?;
    }
    let mut done = 0;
    while done < (a[2] as u32 as u64).min(MOST_MESSAGES as u64) {
        let at = a[1] + done * MMSGHDR;
        match recvmsg(&s, at, flags & !MSG_WAITFORONE).and_then(|n| space().put(at + MSGHDR as u64, &(n as u32))) {
            Ok(()) => done += 1,
            Err(_) if done > 0 => break,
            Err(e) => return Err(e),
        }
        if flags & MSG_WAITFORONE != 0 {
            flags |= MSG_DONTWAIT;
        }
        if until.is_some_and(|t| crate::arch::now_ns() >= t) {
            break;
        }
    }
    Ok(done)
}

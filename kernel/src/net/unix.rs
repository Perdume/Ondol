//! Sockets between programs of this machine (AF_UNIX): streams, datagrams and streams of messages.
//! They can carry open files and tell who the other side is.
//!
//! What was sent lies with its receiver. No socket is locked while another one is, so everything
//! that concerns both sides happens in two steps, in an order in which nobody sees anything wrong.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::addr::{AF_UNIX, AF_UNSPEC};
use super::options::{Common, SOL_SOCKET, USUAL_BUFFER};
use super::queue::{self, Queue};
use super::socket::*;
use super::{NetNs, current_ns};
use crate::arch::rand_u64;
use crate::errno::{Errno, Res};
use crate::mm::memcg::{Charge, Payer};
use crate::mm::pieces::Pieces;
use crate::mm::reserve;
use crate::mm::user::Uio;
use crate::proc;
use crate::sched::POLL;
use crate::sync::{KCell, WaitQueue};
use crate::syscall::{find_socket, make_socket};
use crate::vfs::abi::*;
use crate::vfs::{File, Place};

/// What a message counts for besides its bytes, where messages stay apart.
const OVERHEAD: usize = 704;
/// How many messages of strangers wait in a socket at most.
const STRANGERS: usize = 10;
/// Bytes that move under one lock.
const STEP: usize = 64 << 10;

/// What an inode of a socket keeps: whose it is.
#[derive(Default)]
pub struct UnixSlot(KCell<Weak<UnixSock>>);

#[derive(Clone)]
enum Name {
    None,
    /// Bound to a file. The inode keeps the way from there to here.
    File(Vec<u8>, #[allow(dead_code)] Arc<Place>),
    /// Known by any bytes, without a file.
    Abstract(Vec<u8>),
}

impl Name {
    /// As a `struct sockaddr_un`.
    fn bytes(&self) -> Vec<u8> {
        let mut v = AF_UNIX.to_le_bytes().to_vec();
        match self {
            Name::None => {}
            Name::File(path, _) => {
                v.extend(path);
                v.push(0);
            }
            Name::Abstract(name) => {
                v.push(0);
                v.extend(name);
            }
        }
        v
    }
}

/// Which sockets there are, and those with names that are no files.
#[derive(Default)]
pub struct Names {
    all: BTreeMap<u64, Weak<UnixSock>>,
    by_name: BTreeMap<Vec<u8>, Weak<UnixSock>>,
}

struct Msg {
    /// Bytes of it that are still there.
    left: usize,
    files: Vec<Arc<dyn File>>,
    from: Vec<u8>,
    who: Credentials,
    /// The sender pays for the bytes, too.
    _paid: Charge,
}

struct State {
    rx: Queue,
    msgs: VecDeque<Msg>,
    /// Connections that wait to be accepted, if this socket listens, and how many may.
    waiting: VecDeque<Arc<UnixSock>>,
    backlog: Option<usize>,
    peer: Option<Arc<UnixSock>>,
    /// Had a connection, and may have it still.
    connected: bool,
    /// Its last descriptor is closed.
    closed: bool,
    /// Nothing comes any more; nothing goes any more.
    no_more_in: bool,
    no_more_out: bool,
    /// Who the peer was when the connection was made, and its name.
    peer_who: Option<Credentials>,
    peer_name: Vec<u8>,
    /// Somebody was told that there is no room.
    told_full: bool,
}

pub struct UnixSock {
    id: u64,
    kind: u32,
    ns: Arc<NetNs>,
    common: Common,
    name: KCell<Name>,
    s: KCell<State>,
    /// Those who wait for something to read or accept, and for room in this socket's queue.
    readers: WaitQueue,
    writers: WaitQueue,
    news: AtomicU64,
    me: Weak<UnixSock>,
}

impl State {
    fn used(&self, stream: bool) -> usize {
        self.rx.len() + if stream { 0 } else { self.msgs.len() * OVERHEAD }
    }

    /// Will a read find something, the end included?
    fn is_readable(&self) -> bool {
        !self.msgs.is_empty() || self.no_more_in
    }
}

fn make(kind: u32, ns: Arc<NetNs>, common: Common) -> Arc<UnixSock> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let sock = Arc::new_cyclic(|me| UnixSock {
        id,
        kind,
        ns,
        common,
        name: KCell::new(Name::None),
        s: KCell::new(State {
            rx: Queue::new(&queue::UNIX, Payer::Running),
            msgs: VecDeque::new(),
            waiting: VecDeque::new(),
            backlog: None,
            peer: None,
            connected: false,
            closed: false,
            no_more_in: false,
            no_more_out: false,
            peer_who: None,
            peer_name: AF_UNIX.to_le_bytes().to_vec(),
            told_full: false,
        }),
        readers: WaitQueue::new(),
        writers: WaitQueue::new(),
        news: AtomicU64::new(0),
        me: me.clone(),
    });
    sock.ns.unix.with(|n| n.all.insert(id, sock.me.clone()));
    sock
}

pub fn new(kind: u32) -> Res<Arc<UnixSock>> {
    Ok(make(kind, current_ns(), Common::new(size_of::<UnixSock>())?))
}

pub fn pair(kind: u32) -> Res<(Arc<dyn Socket>, Arc<dyn Socket>)> {
    let (a, b) = (new(kind)?, new(kind)?);
    let who = Credentials::own();
    for (x, y) in [(&a, &b), (&b, &a)] {
        x.s.with(|s| (s.peer, s.connected, s.peer_who) = (Some(y.clone()), true, Some(who)));
    }
    Ok((a, b))
}

impl Drop for UnixSock {
    fn drop(&mut self) {
        self.ns.unix.with(|n| n.all.remove(&self.id));
    }
}

/// What an address says.
enum Address {
    Any,
    File(Vec<u8>),
    Abstract(Vec<u8>),
}

fn parse(b: &[u8]) -> Res<Address> {
    if b.len() < 2 || b.len() > 110 || u16::from_le_bytes([b[0], b[1]]) != AF_UNIX {
        return Err(Errno::EINVAL);
    }
    Ok(match b[2..] {
        [] => Address::Any,
        [0, ref name @ ..] => Address::Abstract(name.to_vec()),
        ref path => Address::File(path.split(|c| *c == 0).next().unwrap_or(path).to_vec()),
    })
}

impl UnixSock {
    fn is_stream(&self) -> bool {
        self.kind == SOCK_STREAM
    }

    fn tell(&self, news: u64) {
        self.news.fetch_add(news, Ordering::Relaxed);
        POLL.wake_all();
    }

    /// The socket at this address.
    fn find(&self, address: &[u8]) -> Res<Arc<UnixSock>> {
        let found = match parse(address)? {
            Address::Any => return Err(Errno::EINVAL),
            Address::Abstract(name) => self.ns.unix.with(|n| n.by_name.get(&name).and_then(Weak::upgrade)),
            Address::File(path) => find_socket(&path)?.unix.0.with(|w| w.upgrade()),
        };
        let sock = found.filter(|f| !f.s.with(|s| s.closed)).ok_or(Errno::ECONNREFUSED)?;
        if sock.kind != self.kind {
            return Err(Errno::EPROTOTYPE);
        }
        Ok(sock)
    }

    /// Everything that has to do with a connection to a listening socket.
    fn connect_stream(&self, address: &[u8], w: Wait) -> Res<()> {
        let me = self.me.upgrade().ok_or(Errno::EINVAL)?;
        let who = Credentials::own();
        loop {
            let there = self.find(address)?;
            let their_name = there.name.with(|n| n.clone());
            let child = make(self.kind, there.ns.clone(), there.common.heir(size_of::<UnixSock>())?);
            let my_name = self.name.with(|n| n.bytes());
            child.name.replace(their_name.clone());
            child.s.with(|s| (s.peer, s.connected, s.peer_who, s.peer_name) = (Some(me.clone()), true, Some(who), my_name));
            let their_who = there.s.with(|s| s.peer_who);
            self.s.with(|s| match (s.connected, s.backlog) {
                (true, _) => Err(Errno::EISCONN),
                (_, Some(_)) => Err(Errno::EINVAL),
                _ => {
                    (s.peer, s.connected, s.peer_who) = (Some(child.clone()), true, their_who);
                    s.peer_name = their_name.bytes();
                    Ok(())
                }
            })?;
            // From the moment that it is in there the other side may use the connection.
            let entered = there.s.with(|s| match s.backlog {
                Some(most) if !s.closed && !s.no_more_in => {
                    let free = s.waiting.len() <= most && s.waiting.try_reserve(1).is_ok();
                    if free {
                        s.waiting.push_back(child.clone());
                    }
                    Ok(free)
                }
                _ => Err(Errno::ECONNREFUSED),
            });
            if entered == Ok(true) {
                there.readers.wake_one();
                there.tell(NEWS_IN);
                self.tell(NEWS_IN | NEWS_OUT);
                return Ok(());
            }
            let undone = self.s.with(|s| {
                (s.connected, s.peer_who) = (false, None);
                s.peer_name = Name::None.bytes();
                s.peer.take()
            });
            child.s.with(|s| s.peer.take());
            drop(undone);
            entered?;
            let room = || there.s.with(|s| (s.backlog.is_none_or(|most| s.waiting.len() <= most) || s.closed).then_some(()));
            w.until(&there.writers, Errno::EAGAIN, room)?;
        }
    }

    /// Whom to send to, and the size that its queue may have.
    fn receiver(&self, address: Option<&Vec<u8>>) -> Res<Arc<UnixSock>> {
        let connected = self.kind != SOCK_DGRAM;
        let (peer, was, out) = self.s.with(|s| (s.peer.clone(), s.connected, s.no_more_out));
        if connected {
            if address.is_some() && self.is_stream() {
                return Err(if was { Errno::EISCONN } else { Errno::EOPNOTSUPP });
            }
            if out {
                return Err(Errno::EPIPE);
            }
            return peer.ok_or(if was { Errno::EPIPE } else { Errno::ENOTCONN });
        }
        if out {
            return Err(Errno::EPIPE);
        }
        let there = match address {
            Some(a) => self.find(a)?,
            None => peer.ok_or(Errno::ENOTCONN)?,
        };
        let theirs = there.s.with(|s| s.peer.clone());
        if theirs.is_some_and(|p| !core::ptr::eq(&*p, self)) {
            return Err(Errno::EPERM);
        }
        Ok(there)
    }

    /// Is there room in this socket for `n` more bytes from somebody whose buffer is `limit` long? For
    /// streams: how much?
    fn room(&self, s: &State, limit: usize, n: usize, stranger: bool) -> usize {
        if self.is_stream() {
            // A few bytes of room are not worth waking anybody.
            let room = limit.saturating_sub(s.rx.len());
            return if room >= n.min(limit / 4) { room.min(n) } else { 0 };
        }
        let full = s.used(false) >= limit || stranger && s.msgs.len() > STRANGERS;
        if full { 0 } else { n.max(1) }
    }

    /// One piece of a stream, or one message. Gives back what is left to send of it.
    fn put(&self, from: &mut Pieces, m: &mut Option<Msg>, limit: usize, stranger: bool) -> Res<Option<usize>> {
        let len = from.len();
        self.s.with(|s| {
            if s.closed {
                return Err(if self.kind == SOCK_DGRAM { Errno::ECONNREFUSED } else { Errno::EPIPE });
            }
            if s.no_more_in {
                return Err(Errno::EPIPE);
            }
            let n = match self.room(s, limit, len, stranger) {
                0 => {
                    s.told_full = true;
                    return Ok(None);
                }
                n => n.min(len),
            };
            if s.msgs.try_reserve(1).is_err() || !s.rx.append(from, n) {
                return Err(Errno::ENOMEM);
            }
            let joins = |last: &Msg, m: &Msg| last.files.is_empty() && m.files.is_empty() && last.who == m.who;
            let Some(mut new) = m.take() else { return Ok(Some(0)) };
            new.left = n;
            match s.msgs.back_mut() {
                Some(last) if self.is_stream() && joins(last, &new) => last.left += n,
                _ => s.msgs.push_back(new),
            }
            Ok(Some(n))
        })
    }

    /// The file descriptors are gone: everything that waits here is, too.
    fn abandon(&self) {
        let (peer, waiting, msgs, rx) = self.s.with(|s| {
            s.closed = true;
            (s.no_more_in, s.no_more_out) = (true, true);
            let rx = core::mem::replace(&mut s.rx, Queue::new(&queue::UNIX, Payer::Running));
            (s.peer.take(), core::mem::take(&mut s.waiting), core::mem::take(&mut s.msgs), rx)
        });
        self.readers.wake_all();
        self.writers.wake_all();
        if let Some(p) = peer
            && self.kind != SOCK_DGRAM
        {
            if !msgs.is_empty() {
                p.common.fail(Errno::ECONNRESET);
            }
            p.s.with(|s| (s.no_more_in, s.no_more_out) = (true, true));
            p.readers.wake_all();
            p.tell(NEWS_IN | NEWS_OUT);
        }
        for child in waiting {
            // Nobody has read what was sent to it, if only the greeting.
            if let Some(p) = child.s.with(|s| s.peer.clone()) {
                p.common.fail(Errno::ECONNRESET);
            }
            child.abandon();
        }
        drop((msgs, rx));
        POLL.wake_all();
    }

    /// For /proc/net/unix.
    fn line(&self) -> alloc::string::String {
        let (kind, listening, connected) = self.s.with(|s| (self.kind, s.backlog.is_some(), s.connected));
        let state = if connected { 3 } else { 1 };
        let mut name = self.name.with(|n| match n {
            Name::None => Vec::new(),
            Name::File(p, _) => p.clone(),
            Name::Abstract(n) => [b"@", n.as_slice()].concat(),
        });
        name.iter_mut().filter(|c| **c == 0).for_each(|c| *c = b'@');
        let sep = if name.is_empty() { "" } else { " " };
        let flags = if listening { 0x10000 } else { 0 };
        let name = alloc::string::String::from_utf8_lossy(&name);
        alloc::format!("{:016x}: 00000002 00000000 {flags:08X} {kind:04X} {state:02X} {:5}{sep}{name}\n", self.id, self.id)
    }
}

/// /proc/net/unix.
pub fn show(ns: &NetNs) -> alloc::string::String {
    let all: Vec<Arc<UnixSock>> = ns.unix.with(|n| n.all.values().filter_map(Weak::upgrade).collect());
    let mut out = alloc::string::String::from("Num       RefCount Protocol Flags    Type St Inode Path\n");
    all.iter().for_each(|s| out += &s.line());
    out
}

pub fn count(ns: &NetNs) -> usize {
    ns.unix.with(|n| n.all.len())
}

impl Socket for UnixSock {
    fn common(&self) -> &Common {
        &self.common
    }

    fn ns(&self) -> &Arc<NetNs> {
        &self.ns
    }

    fn family(&self) -> u16 {
        AF_UNIX
    }

    fn kind(&self) -> u32 {
        self.kind
    }

    fn protocol(&self) -> u32 {
        0
    }

    fn is_bound(&self) -> bool {
        self.name.with(|n| !matches!(n, Name::None))
    }

    fn is_listening(&self) -> bool {
        self.s.with(|s| s.backlog.is_some())
    }

    fn send_buffer(&self) -> usize {
        self.common.get().send_buffer.unwrap_or(USUAL_BUFFER)
    }

    fn receive_buffer(&self) -> usize {
        self.common.get().receive_buffer.unwrap_or(USUAL_BUFFER)
    }

    fn bind(&self, address: &[u8]) -> Res<()> {
        let address = parse(address)?;
        if self.is_bound() {
            return Err(Errno::EINVAL);
        }
        let take = |name: &Vec<u8>| {
            self.ns.unix.with(|n| {
                let free = n.by_name.get(name).is_none_or(|w| w.strong_count() == 0);
                if free {
                    n.by_name.insert(name.clone(), self.me.clone());
                }
                free
            })
        };
        let name = match address {
            Address::File(path) => {
                let file = make_socket(&path)?;
                file.unix.0.replace(self.me.clone());
                Name::File(path, file)
            }
            Address::Abstract(name) if take(&name) => Name::Abstract(name),
            Address::Abstract(_) => return Err(Errno::EADDRINUSE),
            Address::Any => loop {
                let name = alloc::format!("{:05x}", rand_u64() & 0xfffff).into_bytes();
                if take(&name) {
                    break Name::Abstract(name);
                }
            },
        };
        self.name.replace(name);
        Ok(())
    }

    fn listen(&self, backlog: usize) -> Res<()> {
        if self.kind == SOCK_DGRAM {
            return Err(Errno::EOPNOTSUPP);
        }
        if !self.is_bound() {
            return Err(Errno::EINVAL);
        }
        let who = Credentials::own();
        self.s.with(|s| {
            if s.connected {
                return Err(Errno::EINVAL);
            }
            (s.backlog, s.peer_who) = (Some(backlog), Some(who));
            Ok(())
        })?;
        self.writers.wake_all();
        Ok(())
    }

    fn accept(&self, w: Wait) -> Res<(Arc<dyn Socket>, Vec<u8>)> {
        if self.kind == SOCK_DGRAM {
            return Err(Errno::EOPNOTSUPP);
        }
        let next = || {
            self.s.with(|s| match s.waiting.pop_front() {
                Some(c) => Some(Ok(c)),
                None if s.backlog.is_none() || s.no_more_in => Some(Err(Errno::EINVAL)),
                None => None,
            })
        };
        let child = w.until(&self.readers, Errno::EAGAIN, next)??;
        self.writers.wake_all();
        let name = child.s.with(|s| s.peer_name.clone());
        Ok((child, name))
    }

    fn connect(&self, address: &[u8], w: Wait) -> Res<()> {
        if self.kind != SOCK_DGRAM {
            return self.connect_stream(address, w);
        }
        let old;
        if address.len() >= 2 && u16::from_le_bytes([address[0], address[1]]) == AF_UNSPEC {
            old = self.s.with(|s| {
                (s.connected, s.peer_name) = (false, Name::None.bytes());
                s.peer.take()
            });
        } else {
            let there = self.find(address)?;
            let theirs = there.s.with(|s| s.peer.clone());
            if theirs.is_some_and(|p| !core::ptr::eq(&*p, self)) {
                return Err(Errno::EPERM);
            }
            let name = there.name.with(|n| n.bytes());
            old = self.s.with(|s| {
                (s.connected, s.peer_name) = (true, name);
                s.peer.replace(there)
            });
        }
        drop(old);
        Ok(())
    }

    fn name(&self) -> Vec<u8> {
        self.name.with(|n| n.bytes())
    }

    fn peer(&self) -> Res<Vec<u8>> {
        self.s.with(|s| if s.connected { Ok(s.peer_name.clone()) } else { Err(Errno::ENOTCONN) })
    }

    fn shutdown(&self, reading: bool, writing: bool) -> Res<()> {
        let peer = self.s.with(|s| {
            s.no_more_in |= reading;
            s.no_more_out |= writing;
            s.peer.clone()
        });
        if let Some(p) = peer
            && self.kind != SOCK_DGRAM
        {
            p.s.with(|s| {
                s.no_more_in |= writing;
                s.no_more_out |= reading;
            });
            p.readers.wake_all();
            p.writers.wake_all();
            p.tell(NEWS_IN | NEWS_OUT);
        }
        self.readers.wake_all();
        self.writers.wake_all();
        self.tell(NEWS_IN | NEWS_OUT);
        Ok(())
    }

    fn send(&self, u: &mut Uio, m: Message, w: Wait) -> Res {
        if m.flags & MSG_OOB != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        let there = self.receiver(m.address.as_ref())?;
        if self.kind == SOCK_DGRAM {
            self.common.check()?;
        }
        let limit = self.send_buffer();
        let who = m.credentials.unwrap_or_else(Credentials::own);
        let stream = self.is_stream();
        let total = u.remaining();
        if !stream && total > limit - 32 {
            return Err(Errno::EMSGSIZE);
        }
        let stranger = self.kind == SOCK_DGRAM && !there.s.with(|s| s.peer.as_ref().is_some_and(|p| core::ptr::eq(&**p, self)));
        let from = if self.kind == SOCK_DGRAM { self.name.with(|n| n.bytes()) } else { Vec::new() };
        let mut files = m.files;
        let mut done = 0;
        if stream && total == 0 {
            return Ok(0);
        }
        loop {
            let mut bytes = match Pieces::pin(u, if stream { STEP } else { total }) {
                Ok(p) => p,
                Err(e) if done == 0 => return Err(e),
                Err(_) => return Ok(done),
            };
            let len = bytes.len();
            if !stream && len < total {
                return Err(Errno::EFAULT);
            }
            let paid = match Charge::object::<Msg>(from.len()) {
                Ok(c) => c,
                Err(e) if done == 0 => return Err(e),
                Err(_) => return Ok(done),
            };
            let mut msg = Some(Msg { left: len, files: core::mem::take(&mut files), from: from.clone(), who, _paid: paid });
            let put = there.put(&mut bytes, &mut msg, limit, stranger);
            drop(bytes);
            let r = match put {
                Ok(Some(n)) => {
                    u.back(len - n);
                    done += n;
                    there.readers.wake_all();
                    there.tell(NEWS_IN);
                    if done == total {
                        return Ok(done);
                    }
                    continue;
                }
                Ok(None) => {
                    u.back(len);
                    let want = if stream { len } else { total };
                    let open = || {
                        let room = |s: &mut State| s.closed || s.no_more_in || there.room(s, limit, want, stranger) > 0;
                        (self.s.with(|s| s.no_more_out) || there.s.with(room)).then_some(())
                    };
                    w.until(&there.writers, Errno::EAGAIN, open)
                }
                Err(Errno::ENOMEM) => {
                    u.back(len);
                    reserve::make_room(STEP / crate::mm::PAGE)
                }
                Err(e) => Err(e),
            };
            files = msg.map(|m| m.files).unwrap_or_default();
            if let Err(e) = r.and_then(|()| self.s.with(|s| if s.no_more_out { Err(Errno::EPIPE) } else { Ok(()) })) {
                return if done > 0 { Ok(done) } else { Err(e) };
            }
        }
    }

    fn receive(&self, u: &mut Uio, flags: u32, w: Wait) -> Res<(usize, Message)> {
        if flags & (MSG_OOB | MSG_ERRQUEUE) != 0 {
            return Err(if flags & MSG_OOB != 0 { Errno::EOPNOTSUPP } else { Errno::EAGAIN });
        }
        let stream = self.is_stream();
        let peek = flags & MSG_PEEK != 0;
        let (mut out, mut done) = (Message::default(), 0);
        if stream && u.remaining() == 0 {
            return Ok((0, out));
        }
        loop {
            let look = || {
                let r = self.s.with(|s| match s.msgs.front() {
                    Some(m) => Some(Ok(Some(if stream { s.rx.len() } else { m.left }))),
                    None if self.kind != SOCK_DGRAM && !s.connected => {
                        Some(Err(if stream { Errno::EINVAL } else { Errno::ENOTCONN }))
                    }
                    None => None,
                });
                r.or_else(|| match self.common.check() {
                    Err(e) => Some(Err(e)),
                    Ok(()) => self.s.with(|s| (s.msgs.is_empty() && s.no_more_in).then_some(Ok(None))),
                })
            };
            let len = match w.until(&self.readers, Errno::EAGAIN, look).and_then(|r| r) {
                Ok(Some(n)) => n,
                Ok(None) => break, // the end
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            };
            let mut to = match Pieces::pin(u, if stream { len.min(STEP) } else { len }) {
                Ok(p) => p,
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            };
            let room = to.len();
            let mut stop = !stream;
            let mut gone = Vec::new();
            // How much was taken, how much there was, and whether there was anything: somebody else may
            // have been faster.
            let (n, whole, found) = self.s.with(|s| {
                let (mut n, mut whole, found) = (0, 0, !s.msgs.is_empty());
                for m in s.msgs.iter_mut() {
                    if out.credentials.is_some_and(|c| c != m.who) && self.common.get().pass_credentials {
                        stop = true;
                        break;
                    }
                    let k = m.left.min(room - n);
                    s.rx.show(n, &mut to, k);
                    n += k;
                    whole += m.left;
                    out.credentials = Some(m.who);
                    out.address = (self.kind == SOCK_DGRAM).then(|| m.from.clone());
                    let files = if peek { m.files.clone() } else { core::mem::take(&mut m.files) };
                    if !files.is_empty() {
                        out.files = files;
                        stop = true;
                    }
                    if !peek && stream {
                        m.left -= k;
                    }
                    if stop || n == room {
                        break;
                    }
                }
                if !peek {
                    s.rx.drop_front(if stream { n } else { whole });
                    if stream {
                        while s.msgs.front().is_some_and(|m| m.left == 0) {
                            gone.extend(s.msgs.pop_front());
                        }
                    } else {
                        gone.extend(s.msgs.pop_front());
                    }
                }
                (n, whole, found)
            });
            drop(to);
            u.back(room - n);
            if !found {
                continue;
            }
            if !peek {
                self.made_room();
            }
            drop(gone);
            done += n;
            if !stream {
                if whole > n {
                    out.flags |= MSG_TRUNC;
                }
                return Ok((if flags & MSG_TRUNC != 0 { whole } else { n }, out));
            }
            let more = self.s.with(|s| !s.msgs.is_empty());
            if stop || peek || u.remaining() == 0 || !more && flags & MSG_WAITALL == 0 {
                break;
            }
        }
        Ok((done, out))
    }

    fn get_option(&self, level: u32, name: u32) -> Option<Res<Vec<u8>>> {
        const SO_PEERCRED: u32 = 17;
        if (level, name) != (SOL_SOCKET, SO_PEERCRED) {
            return None;
        }
        let who = self.s.with(|s| s.peer_who).unwrap_or(Credentials { pid: 0, uid: u32::MAX, gid: u32::MAX });
        Some(Ok([proc::number_of(who.pid), who.uid, who.gid].iter().flat_map(|w| w.to_le_bytes()).collect()))
    }

    fn poll(&self) -> u32 {
        let mut e = 0;
        let dgram = self.kind == SOCK_DGRAM;
        let peer = self.s.with(|s| {
            if s.backlog.is_some() {
                e = if s.waiting.is_empty() { 0 } else { POLLIN | POLLRDNORM };
                return None;
            }
            if s.is_readable() {
                e |= POLLIN | POLLRDNORM;
            }
            if s.no_more_in {
                e |= POLLRDHUP;
            }
            if s.no_more_in && s.no_more_out || !dgram && !s.connected {
                e |= POLLHUP;
            }
            if s.peer.is_none() {
                e |= POLLOUT | POLLWRNORM | POLLWRBAND;
            }
            s.peer.clone()
        });
        if self.common.has_error() {
            e |= POLLERR;
        }
        let limit = self.send_buffer();
        if let Some(p) = peer
            && p.s.with(|s| {
                let ok = s.closed || s.used(self.is_stream()) * 4 <= limit;
                s.told_full |= !ok;
                ok
            })
        {
            e |= POLLOUT | POLLWRNORM | POLLWRBAND;
        }
        e
    }

    fn news(&self) -> u64 {
        self.news.load(Ordering::Relaxed)
    }

    fn waiting(&self) -> Res {
        self.s.with(|s| {
            if s.backlog.is_some() {
                return Err(Errno::EINVAL);
            }
            Ok(if self.is_stream() { s.rx.len() } else { s.msgs.front().map_or(0, |m| m.left) })
        })
    }

    fn unsent(&self) -> usize {
        let peer = self.s.with(|s| s.peer.clone());
        peer.map_or(0, |p| p.s.with(|s| s.rx.len()))
    }

    fn close(&self) {
        let name = self.name.replace(Name::None);
        if let Name::Abstract(n) = &name {
            // An accepted connection shows the name of the socket that listens, but does not own it.
            self.ns.unix.with(|t| {
                if t.by_name.get(n).is_some_and(|w| core::ptr::eq(w.as_ptr(), self)) {
                    t.by_name.remove(n);
                }
            });
        }
        drop(name);
        self.abandon();
    }
}

impl UnixSock {
    /// Something was taken out of the queue. Those who send are told once there is room worth it.
    fn made_room(&self) {
        let (tell, peer) = self.s.with(|s| {
            let low = s.used(self.is_stream()) * 4 <= USUAL_BUFFER;
            (low && core::mem::take(&mut s.told_full), s.peer.clone())
        });
        self.writers.wake_all();
        if tell {
            if let Some(p) = peer {
                p.news.fetch_add(NEWS_OUT, Ordering::Relaxed);
            }
            POLL.wake_all();
        }
    }
}

//! TCP connections as sockets.

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::loss::Phase;
use super::tcb::{Config, Listen, NEVER, SECOND, State, Tcb};
use super::{Bound, Entry, Key, TIMERS, Wait, key};
use crate::arch::now_ns;
use crate::errno::{Errno, Res};
use crate::mm::pieces::Pieces;
use crate::mm::user::Uio;
use crate::mm::{PAGE, reserve};
use crate::net::addr::{AF_INET, AF_INET6, AF_UNSPEC, nowhere};
use crate::net::ip::count;
use crate::net::options::{Common, number};
use crate::net::socket::{MSG_ERRQUEUE, MSG_MORE, MSG_OOB, MSG_PEEK, MSG_TRUNC, MSG_WAITALL, Message, SOCK_STREAM, Socket, Wait as Pause};
use crate::net::udp::{may_bind, some_ports};
use crate::net::{End, Ip, NetNs, current_ns, run, wake_by};
use crate::sched::POLL;
use crate::sync::{KCell, WaitQueue};
use crate::vfs::abi::*;

/// Bytes that move under one lock.
const STEP: usize = 64 << 10;
/// The longest line in front of `accept`.
pub const MOST_WAITING: usize = 4096;

pub struct TcpSock {
    id: u64,
    pub(super) ns: Arc<NetNs>,
    pub(super) v6: bool,
    pub(super) common: Common,
    pub(super) t: KCell<Tcb>,
    readers: WaitQueue,
    writers: WaitQueue,
    news: AtomicU64,
    /// The time under which it is in `TIMERS`.
    pub(super) armed: AtomicU64,
    /// `connect` was called, and nobody has been told how it went.
    connecting: AtomicBool,
    /// Where the program has bound it.
    place: KCell<Option<End>>,
    me: Weak<TcpSock>,
}

pub fn new(v6: bool) -> Arc<TcpSock> {
    let ns = current_ns();
    let t = Tcb::new(ns.clone(), v6, Config::new(), now_ns());
    TcpSock::make(ns, v6, Common::new(), t)
}

impl TcpSock {
    pub(super) fn make(ns: Arc<NetNs>, v6: bool, common: Common, t: Tcb) -> Arc<TcpSock> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Arc::new_cyclic(|me| TcpSock {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            ns,
            v6,
            common,
            t: KCell::new(t),
            readers: WaitQueue::new(),
            writers: WaitQueue::new(),
            news: AtomicU64::new(0),
            armed: AtomicU64::new(NEVER),
            connecting: AtomicBool::new(false),
            place: KCell::new(None),
            me: me.clone(),
        })
    }

    pub(super) fn only6(&self) -> bool {
        self.v6 && self.common.get().v6_only
    }

    /// Does something with the connection, and then what follows from it for others. No lock may be held.
    pub(super) fn with<R>(&self, f: impl FnOnce(&mut Tcb) -> R) -> R {
        let (r, after, deadline, end) = self.t.with(|t| {
            let r = f(t);
            let after = core::mem::take(&mut t.after);
            if let Some(e) = after.fail {
                self.common.fail(e); // whoever sees the end must see the reason too
            }
            let end = after.gone.then(|| {
                let wait = after.wait.then(|| self.rest_of(t));
                (key(t.local, t.remote), wait, t.orphan, t.parent.take())
            });
            (r, after, t.deadline(), end)
        });
        if let Some((k, wait, orphan, parent)) = end {
            self.leave(k, wait);
            if orphan {
                self.unbind();
            }
            // The handshake was never completed.
            if let Some(l) = parent.and_then(|p| p.upgrade()) {
                l.t.with(|t| t.listen.iter_mut().for_each(|w| w.half -= 1));
            }
        }
        if after.read {
            self.readers.wake_all();
        }
        if after.write {
            self.writers.wake_all();
        }
        if after.news != 0 {
            self.news.fetch_add(after.news, Ordering::Relaxed);
            POLL.wake_all();
        }
        self.set_timer(deadline);
        run();
        r
    }

    /// Makes sure that the timers are looked at by then. If that happens earlier, nothing is lost.
    fn set_timer(&self, at: u64) {
        if at >= self.armed.load(Ordering::SeqCst) {
            return;
        }
        TIMERS.with(|t| {
            let old = self.armed.load(Ordering::SeqCst);
            if at < old {
                t.remove(&(old, self.id));
                t.insert((at, self.id), self.me.clone());
                self.armed.store(at, Ordering::SeqCst);
            }
        });
        wake_by(at);
    }

    fn rest_of(&self, t: &Tcb) -> Wait {
        let now = now_ns();
        let window = t.rcv_right.wrapping_sub(t.rcv_nxt) >> t.scale_in;
        Wait {
            snd_nxt: t.nxt,
            rcv_nxt: t.rcv_nxt,
            window: window.min(0xffff) as u16,
            stamps: t.stamps_ok.then(|| (t.stamp(now).wrapping_sub((now / super::MS) as u32), t.stamp_recent)),
            since: now,
            until: now + super::WAIT,
            reuse: self.common.get().reuse_address,
            uid: self.common.uid,
        }
    }

    /// Leaves the table, or leaves something there that remembers the connection.
    fn leave(&self, k: Key, wait: Option<Wait>) {
        let now = now_ns();
        let old = self.ns.tcp.with(|t| {
            if !matches!(t.conns.get(&k), Some(Entry::Live(s)) if core::ptr::eq(&**s, self)) {
                return None;
            }
            match wait {
                Some(w) if t.waiting < super::MOST_WAITS => {
                    let old = t.conns.insert(k, Entry::Wait(w));
                    t.waiting += 1;
                    t.wait_on(k, now);
                    old
                }
                _ => t.conns.remove(&k),
            }
        });
        drop(old);
        wake_by(super::NEXT_WAIT.load(Ordering::SeqCst));
    }

    /// Gives back the port.
    fn unbind(&self) {
        let mut gone = None;
        self.ns.tcp.with(|t| {
            let port = t.bound.iter().find(|(_, v)| v.iter().any(|b| core::ptr::eq(&*b.sock, self))).map(|(p, _)| *p);
            if let Some(port) = port
                && let Some(v) = t.bound.get_mut(&port)
            {
                let i = v.iter().position(|b| core::ptr::eq(&*b.sock, self));
                gone = i.map(|i| v.swap_remove(i));
                if v.is_empty() {
                    t.bound.remove(&port);
                }
            }
        });
        self.place.set(None);
        drop(gone);
    }

    /// Breaks the connection off.
    pub(super) fn abort(&self) {
        self.with(|t| {
            t.orphan = true;
            t.send_reset(now_ns());
            t.die(None);
        });
    }

    fn take_port(&self, ip: Ip, port: u16) -> Res<()> {
        let me = self.me.upgrade().ok_or(Errno::EINVAL)?;
        let port = self.ns.tcp.with(|t| {
            let port = match port {
                0 => some_ports()
                    .find(|p| !t.bound.contains_key(p) && t.on_port(*p).next().is_none())
                    .ok_or(Errno::EADDRINUSE)?,
                p if t.is_taken(self, ip, p, false) => return Err(Errno::EADDRINUSE),
                p => p,
            };
            t.bound.entry(port).or_default().push(Bound { sock: me, ip, listening: false });
            Ok(port)
        })?;
        self.place.set(Some(End { ip, port }));
        self.t.with(|t| t.local = End { ip, port });
        Ok(())
    }

    /// An address given by a program, in the terms of this socket's family.
    fn parse(&self, address: &[u8]) -> Res<End> {
        let mut e = End::parse(address, self.v6)?;
        if e.ip == Ip::ANY6 {
            e.ip = Ip::LOOPBACK6;
        } else if e.ip == Ip::ANY4 {
            e.ip = Ip::v4(0x7f00_0001);
        }
        if e.ip.is_multicast() || e.ip == Ip::BROADCAST || self.only6() && e.ip.is_v4() {
            return Err(Errno::ENETUNREACH);
        }
        Ok(e)
    }

    /// Starts a connection.
    fn begin(&self, to: End) -> Res<()> {
        let me = self.me.upgrade().ok_or(Errno::EINVAL)?;
        let now = now_ns();
        let bound = self.place.get().unwrap_or(nowhere(self.v6));
        let from = Some(bound.ip).filter(|i| !i.is_any());
        if from.is_some_and(|f| f.is_v4() != to.ip.is_v4()) {
            return Err(Errno::ENETUNREACH);
        }
        let source = self.ns.path(to.ip, from)?.source;
        let config = self.t.with(|t| t.config);
        let mut fresh = Tcb::new(self.ns.clone(), self.v6, config, now);
        fresh.remote = to;
        fresh.state = State::SynSent;
        let (old, port) = self.ns.tcp.with(|t| {
            let port = match bound.port {
                0 => some_ports()
                    .find(|p| !t.bound.contains_key(p) && t.is_free(&(*p, source, to.ip, to.port), now))
                    .ok_or(Errno::EADDRNOTAVAIL)?,
                p if t.is_free(&(p, source, to.ip, to.port), now) => p,
                _ => return Err(Errno::EADDRNOTAVAIL),
            };
            Ok((t.enter((port, source, to.ip, to.port), me), port))
        })?;
        drop(old);
        fresh.local = End { ip: source, port };
        let found = fresh.find_path();
        self.connecting.store(true, Ordering::SeqCst);
        count(&self.ns.counts.tcp_active);
        let old = self.t.replace(fresh);
        drop(old);
        self.with(|t| match found {
            Ok(()) => t.send_syn(now),
            Err(e) => t.die(Some(e)),
        });
        Ok(())
    }

    fn state(&self) -> State {
        self.t.with(|t| t.state)
    }

    /// Tells how an attempt to connect went.
    fn outcome(&self) -> Res<()> {
        self.connecting.store(false, Ordering::SeqCst);
        self.common.check()?;
        if self.state() == State::Closed { Err(Errno::ECONNABORTED) } else { Ok(()) }
    }
}

impl Socket for TcpSock {
    fn common(&self) -> &Common {
        &self.common
    }

    fn family(&self) -> u16 {
        if self.v6 { AF_INET6 } else { AF_INET }
    }

    fn kind(&self) -> u32 {
        SOCK_STREAM
    }

    fn protocol(&self) -> u32 {
        6
    }

    fn is_bound(&self) -> bool {
        self.place.get().is_some()
    }

    fn is_listening(&self) -> bool {
        self.state() == State::Listen
    }

    fn send_buffer(&self) -> usize {
        self.t.with(|t| t.config.send_buffer.unwrap_or(t.send_limit()))
    }

    fn receive_buffer(&self) -> usize {
        self.t.with(|t| t.config.receive_buffer.unwrap_or(t.rcv_limit))
    }

    fn changed(&self) {
        let o = self.common.get();
        self.with(|t| {
            let c = &mut t.config;
            (c.receive_buffer, c.send_buffer) = (o.receive_buffer, o.send_buffer);
            (c.ttl, c.tos) = (o.ttl.unwrap_or(crate::net::ip::TTL), o.tos);
            if let Some(b) = o.receive_buffer {
                t.rcv_limit = (b / 2).max(2048);
            }
            if t.config.keep_alive != o.keep_alive {
                t.config.keep_alive = o.keep_alive;
                t.arm_keep(now_ns());
            }
        });
    }

    fn bind(&self, address: &[u8]) -> Res<()> {
        let e = End::parse(address, self.v6)?;
        may_bind(e.port)?;
        if e.ip.is_multicast() || !self.common.get().free_bind && !self.ns.is_bindable(e.ip) {
            return Err(Errno::EADDRNOTAVAIL);
        }
        if self.state() != State::Closed || self.place.get().is_some() {
            return Err(Errno::EINVAL);
        }
        self.take_port(e.ip, e.port)
    }

    fn listen(&self, backlog: usize) -> Res<()> {
        let backlog = backlog.min(MOST_WAITING);
        if self.t.with(|t| t.listen.as_mut().map(|l| l.backlog = backlog)).is_some() {
            return Ok(());
        }
        if self.state() != State::Closed {
            return Err(Errno::EINVAL);
        }
        if !self.is_bound() {
            self.take_port(nowhere(self.v6).ip, 0)?;
        }
        let local = self.t.with(|t| {
            t.listen = Some(Listen { backlog, ready: Default::default(), half: 0 });
            t.state = State::Listen;
            t.eof = false;
            t.local
        });
        let ok = self.ns.tcp.with(|t| {
            if t.is_taken(self, local.ip, local.port, true) {
                return false;
            }
            let mine = t.bound.get_mut(&local.port).and_then(|v| v.iter_mut().find(|b| core::ptr::eq(&*b.sock, self)));
            mine.map(|b| b.listening = true).is_some()
        });
        if !ok {
            self.t.with(|t| (t.listen, t.state) = (None, State::Closed));
            return Err(Errno::EADDRINUSE);
        }
        Ok(())
    }

    fn accept(&self, w: Pause) -> Res<(Arc<dyn Socket>, Vec<u8>)> {
        let next = || {
            self.t.with(|t| match &mut t.listen {
                Some(l) => l.ready.pop_front().map(Ok),
                None => Some(Err(Errno::EINVAL)),
            })
        };
        let child = w.until(&self.readers, Errno::EAGAIN, next)??;
        let peer = child.t.with(|t| t.remote);
        Ok((child, peer.bytes(self.v6)))
    }

    fn connect(&self, address: &[u8], w: Pause) -> Res<()> {
        if address.len() >= 2 && u16::from_le_bytes([address[0], address[1]]) == AF_UNSPEC {
            self.with(|t| {
                t.send_reset(now_ns());
                t.die(None);
            });
            self.unbind();
            let config = self.t.with(|t| t.config);
            let old = self.t.replace(Tcb::new(self.ns.clone(), self.v6, config, now_ns()));
            drop(old);
            return Ok(());
        }
        let to = self.parse(address)?;
        let connecting = self.connecting.load(Ordering::SeqCst);
        let mut late = Errno::EINPROGRESS;
        match self.state() {
            State::SynSent | State::SynRcvd => late = Errno::EALREADY,
            State::Closed if connecting => return self.outcome(),
            State::Closed => {
                self.begin(to)?;
                if w.nonblock {
                    // Even if it is done already: programs rely on that they have to wait.
                    return Err(late);
                }
            }
            _ if connecting => return self.outcome(),
            _ => return Err(Errno::EISCONN),
        }
        let done = || (!matches!(self.state(), State::SynSent | State::SynRcvd)).then_some(());
        w.until(&self.writers, late, done)?;
        self.outcome()
    }

    fn name(&self) -> Vec<u8> {
        self.t.with(|t| t.local).bytes(self.v6)
    }

    fn peer(&self) -> Res<Vec<u8>> {
        self.t.with(|t| match t.state {
            State::Closed | State::Listen | State::SynSent => Err(Errno::ENOTCONN),
            _ => Ok(t.remote),
        }).map(|e| e.bytes(self.v6))
    }

    fn shutdown(&self, reading: bool, writing: bool) -> Res<()> {
        match self.state() {
            State::Closed => return Err(Errno::ENOTCONN),
            State::Listen => {
                if reading {
                    self.stop_listening();
                }
                return Ok(());
            }
            _ => {}
        }
        self.with(|t| {
            if t.state == State::SynSent {
                return t.die(None);
            }
            if reading {
                t.no_more_in = true;
            }
            if writing {
                t.close_out(now_ns());
            }
            (t.after.read, t.after.write) = (true, true);
            t.after.news += NEWS_IN + NEWS_OUT;
        });
        Ok(())
    }

    fn send(&self, u: &mut Uio, m: Message, w: Pause) -> Res {
        if m.flags & MSG_OOB != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        let mut done = 0;
        // What is there to say if nothing goes any more?
        let broken = || Err(self.common.check().err().unwrap_or(Errno::EPIPE));
        loop {
            // How much there is room for. None if the connection does not take any more.
            let room = || {
                self.t.with(|t| match t.state {
                    State::SynSent | State::SynRcvd => None,
                    _ if !t.is_open_out() => Some(None),
                    _ if t.has_room() => Some(Some(t.send_limit() - t.tx.len())),
                    _ => None,
                })
            };
            let room = match w.until(&self.writers, Errno::EAGAIN, room) {
                Ok(Some(n)) if !self.common.has_error() => n,
                Ok(_) => return if done > 0 { Ok(done) } else { broken() },
                Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
            };
            if u.remaining() == 0 {
                return Ok(done);
            }
            let mut from = match Pieces::pin(u, room.clamp(1, STEP)) {
                Ok(p) => p,
                Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
            };
            let n = from.len();
            let last = u.remaining() == 0;
            let more = m.flags & MSG_MORE != 0;
            // None if there is no memory.
            let put = self.with(|t| {
                if !t.is_open_out() {
                    return Some(false);
                }
                if !t.tx.append(&mut from, n) {
                    return None;
                }
                if last && !more {
                    t.mark_push();
                }
                let cork = t.config.cork;
                t.config.cork |= more;
                t.output(now_ns());
                t.config.cork = cork;
                Some(true)
            });
            drop(from);
            match put {
                Some(true) => done += n,
                Some(false) => u.back(n),
                None => {
                    u.back(n);
                    match reserve::make_room(STEP / PAGE) {
                        // It may also be that all sockets together have too much.
                        Ok(()) if !w.nonblock => crate::sched::rest_until(now_ns() + SECOND / 50),
                        _ if done > 0 => return Ok(done),
                        r => return Err(r.err().unwrap_or(Errno::EAGAIN)),
                    }
                    if crate::proc::signal::signal_pending() {
                        return if done > 0 { Ok(done) } else { Err(Errno::ERESTARTSYS) };
                    }
                }
            }
        }
    }

    fn receive(&self, u: &mut Uio, flags: u32, w: Pause) -> Res<(usize, Message)> {
        if flags & (MSG_OOB | MSG_ERRQUEUE) != 0 {
            return Err(if flags & MSG_OOB != 0 { Errno::EINVAL } else { Errno::EAGAIN });
        }
        let (peek, discard) = (flags & MSG_PEEK != 0, flags & MSG_TRUNC != 0);
        let mut done = 0;
        let mut wanted = u.remaining();
        while wanted > 0 {
            let look = || {
                let found = self.t.with(|t| match t.state {
                    _ if t.rx.len() > done && peek || t.rx.len() > 0 && !peek => Some(Ok(t.rx.len())),
                    State::Listen => Some(Err(Errno::ENOTCONN)),
                    _ => None,
                });
                found.or_else(|| match self.common.check() {
                    Err(e) => Some(Err(e)),
                    Ok(()) => self.t.with(|t| match t.state {
                        _ if t.rx.len() > 0 => None,
                        _ if t.eof || t.no_more_in => Some(Ok(0)),
                        State::Closed => Some(Err(Errno::ENOTCONN)),
                        _ => None,
                    }),
                })
            };
            let len = match w.until(&self.readers, Errno::EAGAIN, look).and_then(|r| r) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            };
            let n = if discard {
                self.with(|t| {
                    let n = t.rx.len().min(wanted);
                    t.rx.drop_front(n);
                    t.was_read(n, now_ns());
                    n
                })
            } else {
                let skip = if peek { done } else { 0 };
                let mut to = match Pieces::pin(u, (len - skip.min(len)).clamp(1, STEP)) {
                    Ok(p) => p,
                    Err(_) if done > 0 => break,
                    Err(e) => return Err(e),
                };
                let n = self.with(|t| {
                    let n = t.rx.len().saturating_sub(skip).min(to.len());
                    t.rx.show(skip, &mut to, n);
                    if !peek {
                        t.rx.drop_front(n);
                        t.was_read(n, now_ns());
                    }
                    n
                });
                let room = to.len();
                drop(to);
                u.back(room - n);
                n
            };
            done += n;
            wanted -= n;
            let left = self.t.with(|t| t.rx.len()).saturating_sub(if peek { done } else { 0 });
            if left == 0 && (flags & MSG_WAITALL == 0 || peek) {
                break;
            }
        }
        Ok((done, Message::default()))
    }

    fn get_option(&self, level: u32, name: u32) -> Option<Res<Vec<u8>>> {
        const IP_MTU: u32 = 14;
        const SOL_TCP: u32 = 6;
        let word = |v: u32| Some(Ok(v.to_le_bytes().to_vec()));
        if (level, name) == (crate::net::options::SOL_IP, IP_MTU) {
            let mtu = self.t.with(|t| t.path.as_ref().map(|p| p.mtu as u32));
            return Some(mtu.ok_or(Errno::ENOTCONN).map(|m| m.to_le_bytes().to_vec()));
        }
        if level != SOL_TCP {
            return None;
        }
        let c = self.t.with(|t| t.config);
        match name {
            1 => word(c.no_delay as u32),
            2 => word(self.t.with(|t| if t.is_synchronized() { t.mss() } else { t.mss_peer }) as u32),
            3 => word(c.cork as u32),
            4 => word(c.keep_idle),
            5 => word(c.keep_interval),
            6 => word(c.keep_count),
            7 => word(c.syn_count),
            8 => word(c.linger2),
            9 | 10 | 23 => word(0),
            11 => Some(Ok(self.t.with(|t| info(t)))),
            12 => word(c.quick_ack as u32),
            13 => Some(Ok(b"cubic\0\0\0\0\0\0\0\0\0\0\0".to_vec())),
            18 => word(c.user_timeout),
            25 => word(c.not_sent_low),
            _ => Some(Err(Errno::ENOPROTOOPT)),
        }
    }

    fn set_option(&self, level: u32, name: u32, value: &[u8]) -> Option<Res<()>> {
        const SOL_TCP: u32 = 6;
        if level != SOL_TCP {
            return None;
        }
        if name == 13 {
            let name = value.split(|c| *c == 0).next().unwrap_or(value);
            return Some(if name == b"cubic" { Ok(()) } else { Err(Errno::ENOENT) });
        }
        if value.len() < 4 {
            return Some(Err(Errno::EINVAL));
        }
        let v = match number(value) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let within = |lo: i32, hi: i32| if (lo..=hi).contains(&v) { Ok(v as u32) } else { Err(Errno::EINVAL) };
        let r = self.with(|t| {
            let c = &mut t.config;
            match name {
                1 => c.no_delay = v != 0,
                2 => c.max_segment = if v == 0 { None } else { Some(within(88, 32767)? as u16) },
                3 => c.cork = v != 0,
                4 => c.keep_idle = within(1, 32767)?,
                5 => c.keep_interval = within(1, 32767)?,
                6 => c.keep_count = within(1, 127)?,
                7 => c.syn_count = within(1, 127)?,
                8 => c.linger2 = v.clamp(0, 120) as u32,
                9 | 10 | 23 | 30 => {}
                12 => c.quick_ack = v != 0,
                18 => c.user_timeout = within(0, i32::MAX)?,
                25 => c.not_sent_low = v as u32,
                _ => return Err(Errno::ENOPROTOOPT),
            }
            match name {
                // What was held back may go now.
                1 | 3 if v != 0 && name == 1 || v == 0 && name == 3 => t.output(now_ns()),
                4 => t.arm_keep(now_ns()),
                12 if v != 0 && t.ack_due != super::tcb::AckDue::No => t.send_ack(now_ns()),
                _ => {}
            }
            Ok(())
        });
        Some(r)
    }

    fn poll(&self) -> u32 {
        let mut e = if self.common.has_error() { POLLERR } else { 0 };
        self.t.with(|t| {
            if let Some(l) = &t.listen {
                e |= if l.ready.is_empty() { 0 } else { POLLIN | POLLRDNORM };
                return;
            }
            let no_more_in = t.eof || t.no_more_in;
            if t.state == State::Closed || no_more_in && t.fin {
                e |= POLLHUP;
            }
            if no_more_in {
                e |= POLLIN | POLLRDNORM | POLLRDHUP;
            }
            if matches!(t.state, State::SynSent | State::SynRcvd) {
                return;
            }
            if t.rx.len() > 0 {
                e |= POLLIN | POLLRDNORM;
            }
            if !t.is_open_out() || t.has_room() {
                e |= POLLOUT | POLLWRNORM;
            }
        });
        e
    }

    fn news(&self) -> u64 {
        self.news.load(Ordering::Relaxed)
    }

    fn waiting(&self) -> Res {
        self.t.with(|t| if t.state == State::Listen { Err(Errno::EINVAL) } else { Ok(t.rx.len()) })
    }

    fn unsent(&self) -> usize {
        self.t.with(|t| t.tx.len())
    }

    fn close(&self) {
        let now = now_ns();
        if self.state() == State::Listen {
            self.stop_listening();
        }
        let linger = self.common.get().linger;
        let closed = self.with(|t| {
            t.orphan = true;
            if linger == Some(0) || t.rx.len() > 0 {
                // Something is lost, and the other side has to know (RFC 1122, 4.2.2.13).
                t.send_reset(now);
                t.die(None);
            } else if t.state == State::SynSent {
                t.die(None);
            } else {
                t.close_out(now);
                if t.state == State::FinWait2 {
                    t.end_at = now + t.config.linger2 as u64 * SECOND;
                }
            }
            t.state == State::Closed
        });
        if closed {
            self.unbind();
        }
    }
}

impl TcpSock {
    /// Turns away everybody who is in line, and those who are about to be.
    fn stop_listening(&self) {
        let (list, port) = self.t.with(|t| {
            t.state = State::Closed;
            (t.listen.take(), t.local.port)
        });
        let half: Vec<Arc<TcpSock>> = self.ns.tcp.with(|t| {
            if let Some(v) = t.bound.get_mut(&port) {
                v.iter_mut().filter(|b| core::ptr::eq(&*b.sock, self)).for_each(|b| b.listening = false);
            }
            let live = |e: &Entry| if let Entry::Live(s) = e { Some(s.clone()) } else { None };
            t.on_port(port).filter_map(|(_, e)| live(e)).collect()
        });
        for c in half {
            let mine = |t: &mut Tcb| t.parent.as_ref().is_some_and(|p| core::ptr::eq(p.as_ptr(), self));
            if c.t.with(mine) {
                c.abort();
            }
        }
        for c in list.into_iter().flat_map(|l| l.ready) {
            c.abort();
        }
        self.readers.wake_all();
        POLL.wake_all();
    }
}

/// `struct tcp_info`, as far as we know what belongs there.
pub fn info(t: &Tcb) -> Vec<u8> {
    let mut v = Vec::with_capacity(104);
    let phase = match t.phase {
        Phase::Open => (t.sacked > 0) as u8,
        Phase::Recovery => 3,
        Phase::Loss => 4,
    };
    let options = t.stamps_ok as u8 | (t.sack_ok as u8) << 1 | ((t.scale_in > 0) as u8) << 2;
    v.extend([t.state as u8, phase, t.retries as u8, t.probes as u8, t.backoff as u8, options, t.scale_out | t.scale_in << 4, 0]);
    let us = |ns: u64| (ns / 1000).min(u32::MAX as u64) as u32;
    let since = |at: u64| ((now_ns().saturating_sub(at)) / 1_000_000) as u32;
    let min_rtt = if t.min_rtt == NEVER { 0 } else { us(t.min_rtt) };
    let words = [
        us(t.rto), 40_000, t.mss() as u32, t.rcv_mss as u32,
        t.flight.len() as u32, t.sacked as u32, t.lost as u32, t.again as u32, 0,
        since(t.last_sent), 0, since(t.heard), since(t.heard),
        t.path.as_ref().map_or(0, |p| p.mtu as u32), t.rcv_limit as u32, us(t.srtt), us(t.rttvar),
        t.ssthresh.min(i32::MAX as u32), t.cwnd, t.mss() as u32, 3, 0, t.rcv_limit as u32, t.total_again,
    ];
    words.iter().for_each(|w| v.extend(w.to_le_bytes()));
    v.resize(148, 0);
    v.extend(min_rtt.to_le_bytes());
    v
}

/// /proc/net/tcp and tcp6.
pub fn show(ns: &NetNs, v6: bool) -> String {
    struct Line {
        local: End,
        remote: End,
        state: u8,
        out: usize,
        inn: usize,
        timer: (u8, u64),
        retries: u32,
        uid: u32,
        ino: u64,
    }
    let now = now_ns();
    let mut lines = Vec::new();
    let mut live: Vec<Arc<TcpSock>> = Vec::new();
    ns.tcp.with(|t| {
        live.extend(t.bound.values().flatten().filter(|b| b.listening).map(|b| b.sock.clone()));
        for (k, e) in &t.conns {
            match e {
                Entry::Live(s) => live.push(s.clone()),
                Entry::Wait(w) if v6 != k.1.is_v4() => lines.push(Line {
                    local: End { ip: k.1, port: k.0 },
                    remote: End { ip: k.2, port: k.3 },
                    state: 6,
                    out: 0,
                    inn: 0,
                    timer: (3, w.until),
                    retries: 0,
                    uid: w.uid,
                    ino: 0,
                }),
                Entry::Wait(_) => {}
            }
        }
    });
    let live = live.iter().filter(|s| s.v6 == v6).map(|s| {
        let (uid, ino) = (s.common.uid, s.common.ino.load(Ordering::Relaxed));
        s.t.with(|t| {
            let (out, inn) = match &t.listen {
                Some(l) => (l.backlog, l.ready.len()),
                None => (t.tx.len(), t.rx.len()),
            };
            let timer = match (t.rto_at, t.keep_at, t.probe_at) {
                (NEVER, NEVER, NEVER) => (0, now),
                (NEVER, NEVER, p) => (4, p),
                (NEVER, k, _) => (2, k),
                (r, ..) => (1, r),
            };
            Line { local: t.local, remote: t.remote, state: t.state as u8, out, inn, timer, retries: t.retries, uid, ino }
        })
    });
    let mut lines: Vec<Line> = live.chain(lines).collect();
    lines.sort_by_key(|l| l.state != State::Listen as u8);
    let mut out = String::from(if v6 {
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    } else {
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode                                                     \n"
    });
    for (i, l) in lines.iter().enumerate() {
        let _ = writeln!(
            out,
            "{i:4}: {}:{:04X} {}:{:04X} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} 1 0000000000000000 20 4 30 10 -1",
            l.local.ip.hex(v6), l.local.port, l.remote.ip.hex(v6), l.remote.port, l.state, l.out, l.inn,
            l.timer.0, l.timer.1.saturating_sub(now) / 10_000_000, l.retries, l.uid, 0, l.ino,
        );
    }
    out
}

/// How many sockets listen.
pub fn listeners(ns: &NetNs) -> usize {
    ns.tcp.with(|t| t.bound.values().flatten().filter(|b| b.listening).count())
}

/// How many sockets have no descriptor any more, for /proc/net/sockstat.
pub fn orphans(ns: &NetNs) -> usize {
    let live: Vec<Arc<TcpSock>> = ns.tcp.with(|t| {
        t.conns.values().filter_map(|e| if let Entry::Live(s) = e { Some(s.clone()) } else { None }).collect()
    });
    live.iter().filter(|s| s.t.with(|t| t.orphan)).count()
}

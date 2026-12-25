//! TCP (RFC 9293): which connections there are, who gets a segment, and when timers are due.
//!
//! The table and a connection are never locked together. Segments come one after the other, since the
//! lane is worked on by one CPU at a time; programs and timers run at the same time as that.

mod cubic;
mod loss;
mod segment;
mod sock;
mod tcb;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use self::segment::*;
use self::sock::TcpSock;
pub use self::sock::{new, orphans, show};
use self::tcb::{MS, NEVER, SECOND, State, Tcb, Verdict, WAIT};
use super::ip::{self, Head, Trouble, count};
use super::packet::{be32, checksum_with};
use super::udp::overlap;
use super::{End, Ip, NetNs, Packet, wake_by};
use crate::arch::now_ns;
use crate::sync::KCell;
use crate::vfs::abi::NEWS_IN;

/// Our port, both addresses, their port.
type Key = (u16, Ip, Ip, u16);

fn key(local: End, remote: End) -> Key {
    (local.port, local.ip, remote.ip, remote.port)
}

/// What stays of a connection after both sides have closed it, on the side that did so first: enough to
/// acknowledge the other side's last segment again.
#[derive(Clone)]
struct Wait {
    snd_nxt: u32,
    rcv_nxt: u32,
    window: u16,
    /// Our clock runs ahead of the machine's by this much. None without timestamps.
    stamps: Option<(u32, u32)>,
    since: u64,
    until: u64,
    reuse: bool,
    uid: u32,
}

enum Entry {
    Live(Arc<TcpSock>),
    Wait(Wait),
}

/// A socket that holds a port because it was bound to it.
struct Bound {
    sock: Arc<TcpSock>,
    ip: Ip,
    listening: bool,
}

#[derive(Default)]
pub struct Table {
    conns: BTreeMap<Key, Entry>,
    bound: BTreeMap<u16, Vec<Bound>>,
    /// Those that wait, the oldest first. An entry whose time has moved comes a second time.
    waits: VecDeque<(u64, Key)>,
    waiting: usize,
}

/// More than this many ends of connections are not remembered.
const MOST_WAITS: usize = 16384;

/// When the first of `waits` is over.
static NEXT_WAIT: AtomicU64 = AtomicU64::new(NEVER);

/// Connections by the time at which they want to be looked at, and their number.
static TIMERS: KCell<BTreeMap<(u64, u64), Weak<TcpSock>>> = KCell::new(BTreeMap::new());

impl Table {
    fn on_port(&self, port: u16) -> impl Iterator<Item = (&Key, &Entry)> {
        self.conns.range((port, Ip::ANY6, Ip::ANY6, 0)..=(port, Ip::HIGHEST, Ip::HIGHEST, u16::MAX))
    }

    /// Would somebody mind if `sock` was bound to this?
    fn is_taken(&self, sock: &TcpSock, ip: Ip, port: u16, listening: bool) -> bool {
        let (o, only6) = (sock.common.get(), sock.only6());
        let bound = self.bound.get(&port).into_iter().flatten().filter(|b| !core::ptr::eq(&*b.sock, sock)).any(|b| {
            let theirs = b.sock.common.get();
            let shared = o.reuse_port && theirs.reuse_port && sock.common.uid == b.sock.common.uid;
            let both = o.reuse_address && theirs.reuse_address && !(b.listening && listening) && !(b.listening && !shared);
            !(shared || both) && overlap((ip, only6), (b.ip, b.sock.only6()))
        });
        bound
            || !listening
                && self.on_port(port).any(|(k, e)| {
                    let reuse = match e {
                        Entry::Live(s) => core::ptr::eq(&**s, sock) || s.common.get().reuse_address,
                        Entry::Wait(w) => w.reuse,
                    };
                    !(o.reuse_address && reuse) && overlap((ip, only6), (k.1, false))
                })
    }

    /// Can a new connection have this key? What is left of an old one gives way once nothing of it can be
    /// on its way any more: at once within this machine, else if timestamps tell old from new.
    fn is_free(&self, k: &Key, now: u64) -> bool {
        match self.conns.get(k) {
            None => true,
            Some(Entry::Live(_)) => false,
            Some(Entry::Wait(w)) => w.stamps.is_some() && now - w.since > SECOND,
        }
    }

    /// Enters a connection. What was there before comes back, to be dropped later.
    fn enter(&mut self, k: Key, sock: Arc<TcpSock>) -> Option<Entry> {
        let old = self.conns.insert(k, Entry::Live(sock));
        self.waiting -= matches!(old, Some(Entry::Wait(_))) as usize;
        old
    }

    /// The listening socket that fits best.
    fn listener(&self, h: &Head, port: u16, from: u16) -> Option<Arc<TcpSock>> {
        let fit = |b: &&Bound| match b.ip {
            _ if !b.listening => 0,
            i if i == h.dst => 2,
            Ip::ANY4 if h.dst.is_v4() => 1,
            Ip::ANY6 if !(h.dst.is_v4() && b.sock.only6()) => 1,
            _ => 0,
        };
        let all = self.bound.get(&port)?;
        let best = all.iter().map(|b| fit(&b)).max().filter(|f| *f > 0)?;
        let equal: Vec<&Bound> = all.iter().filter(|b| fit(b) == best).collect();
        let hash = h.src.as_v4().wrapping_add(from as u32).wrapping_mul(0x9e37_79b1) >> 16;
        Some(equal[hash as usize % equal.len()].sock.clone())
    }

    fn wait_on(&mut self, k: Key, now: u64) {
        if let Some(Entry::Wait(w)) = self.conns.get_mut(&k) {
            w.until = now + WAIT;
            self.waits.push_back((w.until, k));
            NEXT_WAIT.fetch_min(w.until, Ordering::SeqCst);
        }
    }

    /// How many connections there are, how many of them have ended, and how many sockets are bound.
    pub fn count(&self) -> (usize, usize) {
        (self.conns.len() - self.waiting, self.waiting)
    }
}

/// Lets the ends of connections go whose time is over.
fn end_waits(ns: &NetNs, now: u64) {
    if now < NEXT_WAIT.load(Ordering::SeqCst) {
        return;
    }
    ns.tcp.with(|t| {
        while let Some(&(until, k)) = t.waits.front()
            && until <= now
        {
            t.waits.pop_front();
            if matches!(t.conns.get(&k), Some(Entry::Wait(w)) if w.until <= now) {
                t.conns.remove(&k);
                t.waiting -= 1;
            }
        }
        NEXT_WAIT.store(t.waits.front().map_or(NEVER, |w| w.0), Ordering::SeqCst);
    });
}

pub fn next_timer() -> u64 {
    TIMERS.with(|t| t.first_key_value().map_or(NEVER, |e| e.0.0)).min(NEXT_WAIT.load(Ordering::SeqCst))
}

/// Does what is due. Says when to come back.
pub fn timers(now: u64) -> u64 {
    end_waits(&super::HOST, now);
    loop {
        let due = TIMERS.with(|t| {
            let first = t.first_entry().filter(|e| e.key().0 <= now)?;
            let sock = first.remove().upgrade();
            // From here on it may set a new one.
            sock.iter().for_each(|s| s.armed.store(NEVER, Ordering::SeqCst));
            Some(sock)
        });
        match due {
            Some(Some(sock)) => sock.with(|t| t.on_timer(now_ns())),
            Some(None) => {}
            None => return next_timer(),
        }
    }
}

/// Answers a segment that belongs to nothing here.
fn refuse(ns: &Arc<NetNs>, h: &Head, s: &Segment) {
    if s.has(RST) {
        return;
    }
    let (seq, ack, flags) = if s.has(ACK) { (s.ack, 0, RST) } else { (0, s.end(), RST | ACK) };
    count(&ns.counts.tcp_rst_out);
    reply(ns, h, s, seq, ack, flags, 0, None);
}

/// Sends a segment that no connection sends.
#[allow(clippy::too_many_arguments)]
fn reply(ns: &Arc<NetNs>, h: &Head, s: &Segment, seq: u32, ack: u32, flags: u8, window: u16, stamps: Option<(u32, u32)>) {
    let Ok(path) = ns.path(h.src, Some(h.dst)) else { return };
    let o = Options { stamps, ..Options::default() };
    let len = HEADER + o.len();
    let Some(mut p) = Packet::new(0) else { return };
    let b = p.push(len);
    write_header(b, (s.to, s.from), seq, ack, flags, window, len);
    o.write(&mut b[HEADER..]);
    if !path.local {
        let sum = checksum_with(h.dst, h.src, ip::TCP, p.data());
        p.data_mut()[16..18].copy_from_slice(&sum.to_ne_bytes());
    }
    count(&ns.counts.tcp_out);
    let _ = ns.send(&path, &ip::Send { dst: h.src, protocol: ip::TCP, ttl: ip::TTL, tos: 0, whole: true }, p);
}

/// To whom a segment goes.
enum Found {
    Connection(Arc<TcpSock>),
    Listener(Arc<TcpSock>),
    /// The connection is over, but its last acknowledgement has to be sent again.
    Over(Wait),
    Dealt,
    Nobody,
}

fn find(ns: &NetNs, h: &Head, s: &Segment, now: u64) -> Found {
    let k = (s.to, h.dst, h.src, s.from);
    ns.tcp.with(|t| {
        match t.conns.get_mut(&k) {
            Some(Entry::Live(c)) => return Found::Connection(c.clone()),
            Some(Entry::Wait(w)) => {
                let theirs = s.options.stamps.map(|o| o.0);
                let newer = w.stamps.zip(theirs).map(|(a, b)| b.wrapping_sub(a.1) as i32);
                let old = newer.is_some_and(|n| n < 0);
                let is_syn = s.flags & (SYN | RST | ACK) == SYN;
                if is_syn && !old && (after(s.seq, w.rcv_nxt) || newer.is_some_and(|n| n > 0)) {
                    // Somebody begins anew with the same ports.
                    t.conns.remove(&k);
                    t.waiting -= 1;
                } else if s.has(RST) {
                    if !old && s.seq == w.rcv_nxt {
                        t.conns.remove(&k);
                        t.waiting -= 1;
                    }
                    return Found::Dealt;
                } else {
                    let answer = Found::Over(w.clone());
                    let harmless = !old && s.seq == w.rcv_nxt && s.end() == s.seq;
                    t.wait_on(k, now);
                    return if harmless { Found::Dealt } else { answer };
                }
            }
            None => {}
        }
        match t.listener(h, s.to, s.from) {
            Some(l) => Found::Listener(l),
            None => Found::Nobody,
        }
    })
}

/// A segment has come in.
pub fn input(ns: &Arc<NetNs>, h: &Head, p: Packet) {
    count(&ns.counts.tcp_in);
    let Some(s) = Segment::parse(p.data()).filter(|_| p.trusted || checksum_with(h.src, h.dst, ip::TCP, p.data()) == 0) else {
        count(&ns.counts.tcp_bad);
        return;
    };
    let now = now_ns();
    match find(ns, h, &s, now) {
        Found::Connection(c) => to_connection(ns, c, h, &s, now),
        Found::Listener(l) if s.flags & (SYN | ACK | RST) == SYN => begin(ns, &l, h, &s, now),
        Found::Listener(_) | Found::Nobody => refuse(ns, h, &s),
        Found::Over(w) => {
            let stamps = w.stamps.map(|(offset, recent)| (((now / MS) as u32).wrapping_add(offset), recent));
            reply(ns, h, &s, w.snd_nxt, w.rcv_nxt, ACK, w.window, stamps);
        }
        Found::Dealt => {}
    }
}

/// Somebody wants a connection.
fn begin(ns: &Arc<NetNs>, l: &Arc<TcpSock>, h: &Head, s: &Segment, now: u64) {
    /// Handshakes that a socket has under way at the same time.
    const MOST_HALF: usize = 1024;
    let config = l.t.with(|t| {
        let config = t.config;
        let room = t.listen.as_mut().filter(|w| w.ready.len() <= w.backlog && w.half < MOST_HALF)?;
        room.half += 1;
        Some(config)
    });
    let Some(config) = config else { return }; // it will ask again
    let mut t = Tcb::new(ns.clone(), l.v6, config, now);
    (t.local, t.remote) = (End { ip: h.dst, port: s.to }, End { ip: h.src, port: s.from });
    t.parent = Some(Arc::downgrade(l));
    t.state = State::SynRcvd;
    t.negotiate(s, now);
    let ok = t.find_path().is_ok();
    let k = key(t.local, t.remote);
    let child = TcpSock::make(ns.clone(), l.v6, l.common.heir(), t);
    if !ok {
        return l.t.with(|t| t.listen.iter_mut().for_each(|w| w.half -= 1));
    }
    let old = ns.tcp.with(|t| t.enter(k, child.clone()));
    drop(old);
    child.with(|t| t.send_syn(now));
}

fn to_connection(ns: &Arc<NetNs>, c: Arc<TcpSock>, h: &Head, s: &Segment, now: u64) {
    // The last step of the handshake has to wait until there is a place in the line.
    if s.has(ACK) && !s.has(RST) {
        let parent = c.t.with(|t| if t.state == State::SynRcvd { t.parent.clone() } else { None });
        if let Some(l) = parent.and_then(|p| p.upgrade())
            && l.t.with(|t| t.listen.as_ref().is_some_and(|w| w.ready.len() > w.backlog))
        {
            return;
        }
    }
    let (verdict, parent) = c.with(|t| {
        let v = t.input(s, now);
        let done = !matches!(t.state, State::SynRcvd | State::Closed);
        (v, if done { t.parent.take() } else { None })
    });
    if verdict == Verdict::Reset {
        refuse(ns, h, s);
    }
    let Some(parent) = parent else { return };
    // The handshake is complete.
    count(&ns.counts.tcp_passive);
    let entered = parent.upgrade().is_some_and(|l| {
        l.with(|t| {
            let Some(w) = &mut t.listen else { return false };
            w.half -= 1;
            w.ready.push_back(c.clone());
            t.after.read = true;
            t.after.news += NEWS_IN;
            true
        })
    });
    if !entered {
        c.abort();
    }
}

/// ICMP has something to say about a segment of ours.
pub fn trouble(ns: &Arc<NetNs>, src: Ip, dst: Ip, b: &[u8], t: Trouble) {
    let k = (super::packet::be16(b, 0), src, dst, super::packet::be16(b, 2));
    let found = ns.tcp.with(|t| match t.conns.get(&k) {
        Some(Entry::Live(c)) => Some(c.clone()),
        _ => None,
    });
    if let Some(c) = found {
        c.with(|x| x.trouble(be32(b, 4), t, now_ns()));
    }
}

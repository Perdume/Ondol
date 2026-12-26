//! TCP (RFC 9293): which connections there are, who gets a segment, and when timers are due.
//!
//! The table and a connection are never locked together. Segments come one after the other, since the
//! lane is worked on by one CPU at a time; programs and timers run at the same time as that.

mod conn;
mod half;
mod loss;
mod segment;
mod sock;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use self::conn::{Agreed, MS, NEVER, SECOND, Tcb, Verdict, WAIT};
#[cfg(feature = "selftest")]
pub use self::half::selftest;
pub use self::half::{Halves, MOST as MOST_HALF};
use self::segment::*;
use self::sock::TcpSock;
pub use self::sock::{MOST_WAITING, listeners, new, orphans, show};
use super::ip::{self, Head, Trouble, count};
use super::packet::{be32, checksum_with};
use super::udp::overlap;
use super::{End, Ip, NetNs, Packet};
use crate::arch::now_ns;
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

/// Connections by the time at which they want to be looked at, and their number.
pub type Timers = BTreeMap<(u64, u64), Weak<TcpSock>>;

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
            let both = o.reuse_address && theirs.reuse_address && !b.listening;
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
        }
    }

    /// How many connections there are, how many of them have ended, and how many sockets are bound.
    pub fn count(&self) -> (usize, usize) {
        (self.conns.len() - self.waiting, self.waiting)
    }
}

/// Lets the ends of connections go whose time is over.
fn end_waits(ns: &NetNs, now: u64) {
    if now < ns.next_wait.load(Ordering::SeqCst) {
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
        ns.next_wait.store(t.waits.front().map_or(NEVER, |w| w.0), Ordering::SeqCst);
    });
}

/// Does what is due. Says when to come back.
pub fn timers(ns: &Arc<NetNs>, now: u64) -> u64 {
    end_waits(ns, now);
    half::timers(ns, now);
    loop {
        let due = ns.timers.with(|t| {
            let first = t.first_entry().filter(|e| e.key().0 <= now)?;
            let sock = first.remove().upgrade();
            // From here on it may set a new one.
            sock.iter().for_each(|s| s.armed.store(NEVER, Ordering::SeqCst));
            Some(sock)
        });
        match due {
            Some(Some(sock)) => sock.with(|t| t.on_timer(now_ns())),
            Some(None) => {}
            None => break,
        }
    }
    let first = ns.timers.with(|t| t.first_key_value().map_or(NEVER, |e| e.0.0));
    first.min(ns.next_wait.load(Ordering::SeqCst)).min(ns.next_half.load(Ordering::SeqCst))
}

/// Answers a segment that belongs to nothing here.
fn refuse(ns: &Arc<NetNs>, h: &Head, s: &Segment) {
    if s.has(RST) {
        return;
    }
    let (seq, ack, flags) = if s.has(ACK) { (s.ack, 0, RST) } else { (0, s.end(), RST | ACK) };
    count(&ns.counts.tcp_rst_out);
    let (local, remote) = ends(h, s);
    reply(ns, local, remote, seq, ack, flags, 0, &Options::default());
}

/// Our end and the other one, for a segment that has come in.
fn ends(h: &Head, s: &Segment) -> (End, End) {
    (End { ip: h.dst, port: s.to }, End { ip: h.src, port: s.from })
}

/// Sends a segment that no connection sends.
#[allow(clippy::too_many_arguments)]
fn reply(ns: &Arc<NetNs>, local: End, remote: End, seq: u32, ack: u32, flags: u8, window: u16, o: &Options) {
    let Ok(path) = ns.path(remote.ip, Some(local.ip)) else { return };
    let len = HEADER + o.len();
    let Some(mut p) = Packet::new(0) else { return };
    let b = p.push(len);
    write_header(b, (local.port, remote.port), seq, ack, flags, window, len);
    o.write(&mut b[HEADER..]);
    if !path.local {
        let sum = checksum_with(local.ip, remote.ip, ip::TCP, p.data());
        p.data_mut()[16..18].copy_from_slice(&sum.to_ne_bytes());
    }
    count(&ns.counts.tcp_out);
    let _ = ns.send(&path, &ip::Send { dst: remote.ip, protocol: ip::TCP, ttl: ip::TTL, tos: 0, whole: true }, p);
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
    let (local, remote) = ends(h, s);
    let k = key(local, remote);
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
        Found::Connection(c) => {
            if c.with(|t| t.input(&s, p, now)) == Verdict::Reset {
                refuse(ns, h, &s);
            }
        }
        Found::Listener(l) if s.flags & (SYN | ACK | RST) == SYN => begin(ns, &l, h, &s, now),
        Found::Listener(l) => match half::check(ns, h, &s, now) {
            half::Answer::Good(a) => complete(ns, &l, h, &s, p, &a, now),
            half::Answer::Stranger => refuse(ns, h, &s),
            half::Answer::Dealt => {}
        },
        Found::Nobody => refuse(ns, h, &s),
        Found::Over(w) => {
            let stamps = w.stamps.map(|(offset, recent)| (((now / MS) as u32).wrapping_add(offset), recent));
            let (local, remote) = ends(h, &s);
            reply(ns, local, remote, w.snd_nxt, w.rcv_nxt, ACK, w.window, &Options { stamps, ..Options::default() });
        }
        Found::Dealt => {}
    }
}

/// Is there a place in the line in front of `accept`? With what the socket wants for its connections.
fn has_place(l: &TcpSock) -> Option<conn::Config> {
    l.t.with(|t| t.listen.as_ref().is_some_and(|w| w.ready.len() <= w.backlog).then_some(t.config))
}

/// Somebody wants a connection.
fn begin(ns: &Arc<NetNs>, l: &Arc<TcpSock>, h: &Head, s: &Segment, now: u64) {
    let Some(config) = has_place(l) else { return }; // it will ask again
    let Some((room, _)) = config.buffers() else { return };
    half::ask(ns, l.id, l.common.uid, room.min(65535) as u16, config.max_segment, h, s, now);
}

/// The handshake is complete: only now is there a connection.
fn complete(ns: &Arc<NetNs>, l: &Arc<TcpSock>, h: &Head, s: &Segment, p: Packet, a: &Agreed, now: u64) {
    let Some(config) = has_place(l) else { return }; // it will be reminded
    let Ok(common) = l.common.heir(size_of::<TcpSock>()) else { return };
    let mut t = Tcb::new(ns.clone(), l.v6, config, common.payer.clone(), now);
    (t.local, t.remote) = ends(h, s);
    if t.adopt(a, now).is_err() {
        return; // no memory. The record is still there
    }
    half::done(ns, h, s);
    let k = key(t.local, t.remote);
    let child = TcpSock::make(ns.clone(), l.v6, common, t);
    let old = ns.tcp.with(|t| t.enter(k, child.clone()));
    drop(old);
    count(&ns.counts.tcp_passive);
    child.with(|t| {
        t.arm_keep(now);
        t.input(s, p, now)
    });
    let entered = l.with(|t| {
        let Some(w) = &mut t.listen else { return false };
        w.ready.push_back(child.clone());
        t.after.read = true;
        t.after.news += NEWS_IN;
        true
    });
    if !entered {
        child.abort();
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

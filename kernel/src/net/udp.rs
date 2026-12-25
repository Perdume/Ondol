//! Sockets that send and receive single packets: UDP (RFC 768), pings, and raw IP.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::addr::{AF_INET, AF_INET6, AF_UNSPEC, nowhere};
use super::iface::{Kind as Link, Path};
use super::ip::{self, Head, ICMP, ICMP6, Send, Trouble, UDP, count};
use super::options::{Common, USUAL_BUFFER};
use super::packet::{be16, checksum, checksum_with, put16, put32};
use super::queue::{self, Queue};
use super::socket::*;
use super::{End, Ip, NetNs, Packet, current_ns};
use crate::arch::{now_ns, rand_u64};
use crate::errno::{Errno, Res};
use crate::mm::memcg::{Charge, Kind as Pays};
use crate::mm::pieces::Pieces;
use crate::mm::user::Uio;
use crate::proc;
use crate::sched::POLL;
use crate::sync::{KCell, WaitQueue};
use crate::vfs::abi::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Udp,
    /// ICMP echo requests, and the answers to them. The identifier takes the place of the port.
    Ping,
    Raw(u8),
}

const HEADER: usize = 8;
/// The longest message: what fits in an IPv4 packet.
const LONGEST: usize = 65535 - 20 - HEADER;
/// What a message counts for besides its bytes.
const OVERHEAD: usize = 256;
/// Frames that wait for the card before senders have to wait as well.
const CROWDED: usize = 256;

/// Senders wait here for the card.
static ROOM: WaitQueue = WaitQueue::new();

/// The card has sent something.
pub fn card_moved(backlog: usize) {
    if backlog <= CROWDED / 2 {
        ROOM.wake_all();
    }
}

struct Got {
    len: usize,
    from: End,
    ttl: u8,
    number: u64,
    _paid: Charge,
}

struct State {
    local: End,
    peer: Option<End>,
    /// In the table.
    bound: bool,
    rx: Queue,
    got: VecDeque<Got>,
    next: u64,
    no_more_in: bool,
    no_more_out: bool,
    /// ICMP types that a raw socket does not want to hear of.
    filter: [u32; 8],
}

pub struct Dgram {
    ns: Arc<NetNs>,
    kind: Kind,
    v6: bool,
    common: Common,
    s: KCell<State>,
    readers: WaitQueue,
    news: AtomicU64,
    me: Weak<Dgram>,
}

#[derive(Default)]
pub struct Table {
    udp: BTreeMap<u16, Vec<Arc<Dgram>>>,
    ping: BTreeMap<u16, Vec<Arc<Dgram>>>,
    raw: Vec<Arc<Dgram>>,
}

impl Table {
    fn of(&mut self, kind: Kind) -> &mut BTreeMap<u16, Vec<Arc<Dgram>>> {
        if kind == Kind::Ping { &mut self.ping } else { &mut self.udp }
    }

    /// Every socket, for /proc.
    pub fn all(&self, raw: bool) -> Vec<Arc<Dgram>> {
        if raw { self.raw.clone() } else { self.udp.values().flatten().cloned().collect() }
    }
}

pub fn new(kind: Kind, v6: bool) -> Res<Arc<Dgram>> {
    let ns = current_ns();
    let common = Common::new(size_of::<Dgram>())?;
    let payer = common.payer.clone();
    let s = Arc::new_cyclic(|me| Dgram {
        ns: ns.clone(),
        kind,
        v6,
        common,
        s: KCell::new(State {
            local: nowhere(v6),
            peer: None,
            bound: false,
            rx: Queue::new(&queue::UDP, payer),
            got: VecDeque::new(),
            next: 0,
            no_more_in: false,
            no_more_out: false,
            filter: [0; 8],
        }),
        readers: WaitQueue::new(),
        news: AtomicU64::new(0),
        me: me.clone(),
    });
    if let Kind::Raw(_) = kind {
        ns.udp.with(|t| t.raw.push(s.clone()));
    }
    Ok(s)
}

/// Would a socket at `at` (which takes only IPv6 if `only6`) get packets for `ip`? 1 if it takes
/// any address, 2 if it is this one.
fn takes(at: Ip, only6: bool, ip: Ip) -> u32 {
    match at {
        _ if at == ip => 2,
        Ip::ANY4 if ip.is_v4() => 1,
        Ip::ANY6 if !(only6 && ip.is_v4()) => 1,
        _ => 0,
    }
}

/// Do two sockets with the same port want the same packets?
pub fn overlap(a: (Ip, bool), b: (Ip, bool)) -> bool {
    let any = |x: Ip| x.is_any();
    match (any(a.0), any(b.0)) {
        (false, false) => a.0 == b.0,
        (true, false) => takes(a.0, a.1, b.0) > 0,
        (false, true) => takes(b.0, b.1, a.0) > 0,
        // Two that take everything, unless one is for IPv4 and the other for the rest.
        (true, true) => a.0 == b.0 || !(a.1 || b.1),
    }
}

/// Goes through the ports that are given to those who do not ask for one, beginning anywhere.
pub fn some_ports() -> impl Iterator<Item = u16> {
    const FIRST: u32 = super::show::PORTS.0;
    const COUNT: u32 = super::show::PORTS.1 - FIRST + 1;
    let start = rand_u64() as u32 % COUNT;
    (0..COUNT).map(move |i| (FIRST + (start + i) % COUNT) as u16)
}

/// Is a program allowed to have this port?
pub fn may_bind(port: u16) -> Res<()> {
    if port != 0 && port < 1024 && proc::current().cred().euid != 0 { Err(Errno::EACCES) } else { Ok(()) }
}

impl NetNs {
    /// Can a socket be bound to this address?
    pub fn is_bindable(&self, ip: Ip) -> bool {
        ip.is_any() || ip.is_multicast() || self.ifaces.with(|l| l.is_ours(ip) || l.is_broadcast(ip))
    }
}

impl Dgram {
    fn only6(&self) -> bool {
        self.v6 && self.common.get().v6_only
    }

    fn tell(&self, news: u64) {
        self.news.fetch_add(news, Ordering::Relaxed);
        self.readers.wake_all();
        POLL.wake_all();
    }

    /// Puts the socket into the table, with the port given or, if that is 0, any that is free.
    fn enter(&self, ip: Ip, port: u16) -> Res<()> {
        let me = self.me.upgrade().ok_or(Errno::EINVAL)?;
        let (o, only6) = (self.common.get(), self.only6());
        self.ns.udp.with(|t| {
            let table = t.of(self.kind);
            let free = |port: u16| {
                table.get(&port).is_none_or(|v| {
                    v.iter().all(|x| {
                        let theirs = x.common.get();
                        o.reuse_address && theirs.reuse_address
                            || o.reuse_port && theirs.reuse_port
                            || !overlap((ip, only6), (x.s.with(|s| s.local.ip), x.only6()))
                    })
                })
            };
            let port = match port {
                0 => some_ports().find(|p| !table.contains_key(p)).ok_or(Errno::EADDRINUSE)?,
                p if free(p) => p,
                _ => return Err(Errno::EADDRINUSE),
            };
            self.s.with(|s| {
                if s.bound {
                    return Err(Errno::EINVAL);
                }
                (s.local, s.bound) = (End { ip, port }, true);
                Ok(())
            })?;
            table.entry(port).or_default().push(me);
            Ok(())
        })
    }

    fn leave(&self) {
        let port = self.s.with(|s| s.local.port);
        let mut gone = Vec::new();
        self.ns.udp.with(|t| {
            let list = if let Kind::Raw(_) = self.kind { Some(&mut t.raw) } else { t.of(self.kind).get_mut(&port) };
            if let Some(v) = list {
                gone.extend(v.extract_if(.., |x| core::ptr::eq(&**x, self)));
                if v.is_empty() && !matches!(self.kind, Kind::Raw(_)) {
                    t.of(self.kind).remove(&port);
                }
            }
        });
    }

    fn is_raw(&self) -> bool {
        matches!(self.kind, Kind::Raw(_))
    }

    /// How well a packet fits: 0 is not at all.
    fn fits(&self, h: &Head, from: u16) -> u32 {
        let (local, peer) = self.s.with(|s| (s.local.ip, s.peer));
        let at = takes(local, self.only6(), h.dst);
        let peer = match peer {
            None => 1,
            Some(p) if p.ip == h.src && (self.is_raw() || p.port == from) => 3,
            Some(_) => 0,
        };
        at * peer
    }

    /// Leaves a message with the socket. False if it has no room.
    fn put(&self, from: End, ttl: u8, data: &[u8]) -> bool {
        let limit = self.receive_buffer();
        let ok = self.s.with(|s| {
            if s.no_more_in || s.rx.len() + s.got.len() * OVERHEAD + data.len() > limit || s.got.try_reserve(1).is_err() {
                return false;
            }
            let Ok(paid) = self.common.payer.charge(size_of::<Got>(), Pays::Sock) else { return false };
            if !s.rx.append_bytes(data) {
                return false;
            }
            s.got.push_back(Got { len: data.len(), from, ttl, number: s.next, _paid: paid });
            s.next += 1;
            true
        });
        if ok {
            self.tell(NEWS_IN);
        } else {
            count(&self.ns.counts.udp_bad);
        }
        ok
    }

    /// An address given by a program, in the terms of this socket's family.
    fn parse(&self, address: &[u8]) -> Res<End> {
        let mut e = End::parse(address, self.v6)?;
        if self.v6 && e.ip == Ip::ANY6 {
            e.ip = Ip::LOOPBACK6;
        } else if e.ip == Ip::ANY4 {
            e.ip = Ip::v4(0x7f00_0001);
        }
        if self.only6() && e.ip.is_v4() {
            return Err(Errno::ENETUNREACH);
        }
        Ok(e)
    }

    /// The way to `to`, for a socket that may be bound to an address.
    fn way(&self, to: Ip) -> Res<Path> {
        let local = self.s.with(|s| s.local.ip);
        let from = Some(local).filter(|l| !l.is_any() && !l.is_multicast() && *l != Ip::BROADCAST);
        if from.is_some_and(|f| f.is_v4() != to.is_v4()) {
            return Err(Errno::ENETUNREACH);
        }
        self.ns.path(to, from)
    }

    fn send_packet(&self, path: &Path, to: End, mut p: Packet) -> Res<()> {
        let o = self.common.get();
        let whole = matches!(o.mtu_discover, 2 | 3);
        let ttl = if to.ip.is_multicast() { o.multicast_ttl } else { o.ttl.unwrap_or(ip::TTL) };
        let send = |protocol| Send { dst: to.ip, protocol, ttl, tos: o.tos, whole };
        match self.kind {
            Kind::Udp => {
                let port = self.s.with(|s| s.local.port);
                let h = p.push(HEADER);
                put16(h, 0, port);
                put16(h, 2, to.port);
                let len = p.len();
                put16(p.data_mut(), 4, len as u16);
                if !path.local {
                    let sum = match checksum_with(path.source, to.ip, UDP, p.data()) {
                        0 => 0xffff,
                        s => s,
                    };
                    p.data_mut()[6..8].copy_from_slice(&sum.to_ne_bytes());
                }
                count(&self.ns.counts.udp_out);
                self.ns.send(path, &send(UDP), p)
            }
            Kind::Ping => {
                let request = if to.ip.is_v4() { 8 } else { 128 };
                if p.len() < HEADER || p.data()[..2] != [request, 0] {
                    return Err(Errno::EINVAL);
                }
                let id = self.s.with(|s| s.local.port);
                put16(p.data_mut(), 4, id);
                self.ns.send_icmp(path, to.ip, p);
                Ok(())
            }
            Kind::Raw(protocol) => {
                if o.own_header || protocol == 255 {
                    return self.ns.send_with_header(path, to.ip, p);
                }
                if protocol == ICMP6 && p.len() >= 4 {
                    self.ns.send_icmp(path, to.ip, p);
                    return Ok(());
                }
                self.ns.send(path, &send(protocol), p)
            }
        }
    }
}

impl NetNs {
    /// Sends a packet whose IP header a program has made. It may leave out what it does not know.
    fn send_with_header(self: &Arc<NetNs>, path: &Path, dst: Ip, mut p: Packet) -> Res<()> {
        let total = p.len();
        if total < 20 || total > path.mtu || p.data()[0] >> 4 != 4 {
            return Err(Errno::EINVAL);
        }
        let len = (p.data()[0] & 15) as usize * 4;
        if len < 20 || len > total {
            return Err(Errno::EINVAL);
        }
        let b = p.data_mut();
        put16(b, 2, total as u16);
        if b[12..16] == [0; 4] {
            put32(b, 12, path.source.as_v4());
        }
        b[10..12].fill(0);
        let sum = checksum(&b[..len]);
        b[10..12].copy_from_slice(&sum.to_ne_bytes());
        debug_assert!(dst.is_v4());
        self.pass_on(path, p);
        Ok(())
    }
}

impl Socket for Dgram {
    fn common(&self) -> &Common {
        &self.common
    }

    fn ns(&self) -> &Arc<NetNs> {
        &self.ns
    }

    fn family(&self) -> u16 {
        if self.v6 { AF_INET6 } else { AF_INET }
    }

    fn kind(&self) -> u32 {
        if self.is_raw() { SOCK_RAW } else { SOCK_DGRAM }
    }

    fn protocol(&self) -> u32 {
        match self.kind {
            Kind::Udp => UDP as u32,
            Kind::Ping => if self.v6 { ICMP6 as u32 } else { ICMP as u32 },
            Kind::Raw(p) => p as u32,
        }
    }

    fn is_bound(&self) -> bool {
        self.s.with(|s| s.bound)
    }

    fn send_buffer(&self) -> usize {
        self.common.get().send_buffer.unwrap_or(USUAL_BUFFER)
    }

    fn receive_buffer(&self) -> usize {
        self.common.get().receive_buffer.unwrap_or(USUAL_BUFFER)
    }

    fn bind(&self, address: &[u8]) -> Res<()> {
        let e = End::parse(address, self.v6)?;
        if self.kind == Kind::Udp {
            may_bind(e.port)?;
        }
        if !self.common.get().free_bind && !self.ns.is_bindable(e.ip) {
            return Err(Errno::EADDRNOTAVAIL);
        }
        if self.is_raw() {
            self.s.with(|s| s.local.ip = e.ip);
            return Ok(());
        }
        self.enter(e.ip, e.port)
    }

    fn connect(&self, address: &[u8], _: Wait) -> Res<()> {
        if address.len() >= 2 && u16::from_le_bytes([address[0], address[1]]) == AF_UNSPEC {
            self.s.with(|s| s.peer = None);
            return Ok(());
        }
        let to = self.parse(address)?;
        let path = self.way(to.ip)?;
        if self.ns.ifaces.with(|l| l.is_broadcast(to.ip)) && !self.common.get().broadcast {
            return Err(Errno::EACCES);
        }
        if !self.is_raw() && !self.is_bound() {
            self.enter(nowhere(self.v6).ip, 0)?;
        }
        self.s.with(|s| {
            s.peer = Some(to);
            if s.local.ip.is_any() {
                s.local.ip = path.source;
            }
        });
        Ok(())
    }

    fn name(&self) -> Vec<u8> {
        self.s.with(|s| s.local).bytes(self.v6)
    }

    fn peer(&self) -> Res<Vec<u8>> {
        Ok(self.s.with(|s| s.peer).ok_or(Errno::ENOTCONN)?.bytes(self.v6))
    }

    fn shutdown(&self, reading: bool, writing: bool) -> Res<()> {
        let connected = self.s.with(|s| {
            s.no_more_in |= reading;
            s.no_more_out |= writing;
            s.peer.is_some()
        });
        self.tell(NEWS_IN | NEWS_OUT);
        if connected { Ok(()) } else { Err(Errno::ENOTCONN) }
    }

    fn send(&self, u: &mut Uio, m: Message, w: Wait) -> Res {
        self.common.check()?;
        if m.flags & MSG_OOB != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        let len = u.remaining();
        if len > LONGEST {
            return Err(Errno::EMSGSIZE);
        }
        let to = match &m.address {
            Some(a) => self.parse(a)?,
            None => self.s.with(|s| s.peer).ok_or(Errno::EDESTADDRREQ)?,
        };
        if self.s.with(|s| s.no_more_out) {
            return Err(Errno::EPIPE);
        }
        if self.kind == Kind::Udp && to.port == 0 {
            return Err(Errno::EINVAL);
        }
        let path = self.way(to.ip)?;
        if self.ns.ifaces.with(|l| l.is_broadcast(to.ip)) && !self.common.get().broadcast {
            return Err(Errno::EACCES);
        }
        if !self.is_raw() && !self.is_bound() {
            self.enter(nowhere(self.v6).ip, 0)?;
        }
        if let Link::Card(nic) = &path.kind {
            w.until(&ROOM, Errno::EAGAIN, || (nic.backlog() < CROWDED).then_some(()))?;
        }
        let mut p = Packet::new(len).ok_or(Errno::ENOBUFS)?;
        if len > 0 && u.fill(p.data_mut())? < len {
            return Err(Errno::EFAULT);
        }
        self.send_packet(&path, to, p)?;
        Ok(len)
    }

    fn receive(&self, u: &mut Uio, flags: u32, w: Wait) -> Res<(usize, Message)> {
        if flags & (MSG_OOB | MSG_ERRQUEUE) != 0 {
            return Err(if flags & MSG_OOB != 0 { Errno::EOPNOTSUPP } else { Errno::EAGAIN });
        }
        loop {
            let look = || {
                if let Err(e) = self.common.check() {
                    return Some(Err(e));
                }
                self.s.with(|s| match s.got.front() {
                    Some(g) => Some(Ok(Some((g.len, g.from, g.ttl, g.number)))),
                    None if s.no_more_in => Some(Ok(None)),
                    None => None,
                })
            };
            let Some((len, from, ttl, number)) = w.until(&self.readers, Errno::EAGAIN, look)?? else {
                return Ok((0, Message::default()));
            };
            // First a place for the bytes, then the bytes. Meanwhile somebody else may take them.
            let mut to = Pieces::pin(u, len)?;
            let n = to.len().min(len);
            let mine = self.s.with(|s| {
                if s.got.front().is_none_or(|g| g.number != number) {
                    return false;
                }
                s.rx.show(0, &mut to, n);
                if flags & MSG_PEEK == 0 {
                    s.got.pop_front();
                    s.rx.drop_front(len);
                }
                true
            });
            if !mine {
                u.back(to.len());
                continue;
            }
            let cut = if n < len { MSG_TRUNC } else { 0 };
            let m = Message { address: Some(from.bytes(self.v6)), flags: cut, ttl: Some(ttl), ..Message::default() };
            return Ok((if flags & MSG_TRUNC != 0 { len } else { n }, m));
        }
    }

    fn get_option(&self, level: u32, name: u32) -> Option<Res<Vec<u8>>> {
        const IP_MTU: u32 = 14;
        let peer = self.s.with(|s| s.peer);
        match (level, name) {
            (super::options::SOL_IP, IP_MTU) => {
                let mtu = peer.ok_or(Errno::ENOTCONN).and_then(|p| self.way(p.ip)).map(|p| p.mtu as u32);
                Some(mtu.map(|m| m.to_le_bytes().to_vec()))
            }
            _ => None,
        }
    }

    fn set_option(&self, level: u32, name: u32, value: &[u8]) -> Option<Res<()>> {
        const SOL_RAW: u32 = 255;
        const SOL_UDP: u32 = 17;
        const SOL_ICMP6: u32 = 58;
        match (level, name) {
            (SOL_RAW, 1) if self.kind == Kind::Raw(ICMP) => Some(super::options::number(value).map(|v| {
                self.s.with(|s| s.filter[0] = v as u32);
            })),
            (SOL_ICMP6, 1) if self.kind == Kind::Raw(ICMP6) => {
                let given = value.chunks_exact(4).map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
                self.s.with(|s| s.filter.iter_mut().zip(given).for_each(|(f, w)| *f = w));
                Some(Ok(()))
            }
            // Where the checksum is, which the kernel puts into every ICMPv6 message anyway.
            (SOL_RAW | super::options::SOL_IPV6, 7) if self.kind == Kind::Raw(ICMP6) => Some(Ok(())),
            (SOL_UDP, 1) => Some(Ok(())), // UDP_CORK, which only puts writes together
            _ => None,
        }
    }

    fn poll(&self) -> u32 {
        let mut e = POLLOUT | POLLWRNORM;
        if self.common.has_error() {
            e |= POLLERR;
        }
        self.s.with(|s| {
            if !s.got.is_empty() || s.no_more_in {
                e |= POLLIN | POLLRDNORM;
            }
            if s.no_more_in {
                e |= POLLRDHUP;
            }
            if s.no_more_in && s.no_more_out {
                e |= POLLHUP;
            }
        });
        e
    }

    fn news(&self) -> u64 {
        self.news.load(Ordering::Relaxed)
    }

    fn waiting(&self) -> Res {
        Ok(self.s.with(|s| s.got.front().map_or(0, |g| g.len)))
    }

    fn close(&self) {
        self.leave();
    }
}

/// A line of /proc/net/udp: both ends, whether it is connected, and the bytes that wait.
impl Dgram {
    pub fn show(&self) -> (End, End, bool, usize, bool) {
        let port = match self.kind {
            Kind::Raw(p) => Some(p as u16),
            _ => None,
        };
        self.s.with(|s| {
            let local = End { ip: s.local.ip, port: port.unwrap_or(s.local.port) };
            (local, s.peer.unwrap_or(nowhere(self.v6)), s.peer.is_some(), s.rx.len(), self.v6)
        })
    }
}

/// Sockets of a port that a packet may be for, the best one first.
fn candidates(ns: &NetNs, kind: Kind, port: u16, h: &Head, from: u16) -> Vec<Arc<Dgram>> {
    let all = ns.udp.with(|t| t.of(kind).get(&port).cloned()).unwrap_or_default();
    let mut v: Vec<(u32, Arc<Dgram>)> = all.into_iter().map(|s| (s.fits(h, from), s)).filter(|s| s.0 > 0).collect();
    v.sort_by_key(|s| core::cmp::Reverse(s.0));
    if let Some(best) = v.first().map(|s| s.0) {
        // Those that share a port with SO_REUSEPORT each get the packets of some senders.
        let equal = v.iter().take_while(|s| s.0 == best && s.1.common.get().reuse_port).count();
        if equal > 1 {
            let hash = h.src.as_v4().wrapping_add(from as u32).wrapping_mul(0x9e37_79b1) >> 16;
            v.swap(0, hash as usize % equal);
        }
    }
    v.into_iter().map(|s| s.1).collect()
}

/// A UDP packet has come. Gives it back if it is for nobody.
pub fn input(ns: &Arc<NetNs>, h: &Head, p: Packet, to_all: bool) -> Option<Packet> {
    let b = p.data();
    let bad = || count(&ns.counts.udp_bad);
    if b.len() < HEADER {
        bad();
        return None;
    }
    let (from, to, len) = (be16(b, 0), be16(b, 2), be16(b, 4) as usize);
    if len < HEADER || len > b.len() || !p.trusted && b[6..8] != [0, 0] && checksum_with(h.src, h.dst, UDP, &b[..len]) != 0 {
        bad();
        return None;
    }
    let list = candidates(ns, Kind::Udp, to, h, from);
    if list.is_empty() {
        count(&ns.counts.udp_no_port);
        return Some(p);
    }
    count(&ns.counts.udp_in);
    for s in list.iter().take(if to_all { usize::MAX } else { 1 }) {
        s.put(End { ip: h.src, port: from }, h.ttl, &b[HEADER..len]);
    }
    None
}

/// The answer to a ping has come.
pub fn ping_in(ns: &Arc<NetNs>, h: &Head, p: &Packet) {
    for s in candidates(ns, Kind::Ping, be16(p.data(), 4), h, 0) {
        s.put(End { ip: h.src, port: 0 }, h.ttl, p.data());
    }
}

/// Gives a copy to every raw socket that wants it. True if there was one. `len` bytes of header are in
/// front of the packet; for IPv4 they belong to what these sockets see.
pub fn raw_in(ns: &Arc<NetNs>, h: &Head, p: &mut Packet, len: usize) -> bool {
    let list = ns.udp.with(|t| {
        t.raw.iter().filter(|s| s.kind == Kind::Raw(h.protocol) && s.v6 != h.dst.is_v4()).cloned().collect::<Vec<_>>()
    });
    let mut known = false;
    for s in list {
        let kind = p.data().first().copied().unwrap_or(0) as usize;
        let unwanted = |s: &Dgram| s.s.with(|s| s.filter)[kind / 32] >> (kind % 32) & 1 != 0;
        if s.fits(h, 0) == 0 || matches!(h.protocol, ICMP | ICMP6) && unwanted(&s) {
            continue;
        }
        known = true;
        let back = if h.dst.is_v4() { len } else { 0 };
        p.unpull(back);
        s.put(End { ip: h.src, port: 0 }, h.ttl, p.data());
        p.pull(back);
    }
    known
}

/// ICMP says that a packet of ours, from `src` to `dst`, has met trouble.
pub fn trouble(ns: &Arc<NetNs>, src: Ip, dst: Ip, b: &[u8], t: Trouble) {
    let (from, to) = (be16(b, 0), be16(b, 2));
    let h = Head { src: dst, dst: src, protocol: UDP, ttl: 0, tos: 0 };
    if let Some(s) = candidates(ns, Kind::Udp, from, &h, to).first()
    {
        if let Trouble::TooBig(mtu) = t {
            ns.narrow(dst, mtu, now_ns());
        }
        let asked = !matches!(t, Trouble::TooBig(_)) || matches!(s.common.get().mtu_discover, 2 | 3);
        if s.s.with(|s| s.peer.is_some()) && !matches!(t, Trouble::Other) && asked {
            s.common.fail(t.errno());
            s.tell(NEWS_IN | NEWS_OUT);
        }
    }
}

/// Is there a socket for ICMP?
pub fn anybody_pings(ns: &NetNs) -> bool {
    ns.udp.with(|t| !t.ping.is_empty() || !t.raw.is_empty())
}

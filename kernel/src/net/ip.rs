//! IPv4 (RFC 791) and IPv6 (RFC 8200): sending in pieces if need be, putting pieces together, and handing
//! packets to whom they are for. ICMP is here too.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::iface::{Kind, LO, Path};
use super::neighbour::{ADVERTISEMENT, SOLICITATION};
use super::packet::{be16, be32, checksum, checksum_with, put16, put32};
use super::{Ip, NetNs, Packet, tcp, udp};
use crate::arch::now_ns;
use crate::errno::{Errno, Res};

pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP6: u8 = 58;

const V4_HEADER: usize = 20;
pub const V6_HEADER: usize = 40;
/// Flags in the word with the place of a fragment.
const DONT_FRAGMENT: u16 = 0x4000;
const MORE: u16 = 0x2000;
/// What can follow an IPv6 header before the packet of the transport.
const HOP_BY_HOP: u8 = 0;
const ROUTING: u8 = 43;
const FRAGMENT: u8 = 44;
const FOR_DESTINATION: u8 = 60;

/// For /proc/net/snmp.
#[derive(Default)]
pub struct Counts {
    pub ip_in: AtomicU64,
    pub ip_bad: AtomicU64,
    pub ip_out: AtomicU64,
    pub ip_no_route: AtomicU64,
    pub reassembled: AtomicU64,
    pub reassembly_wanted: AtomicU64,
    pub reassembly_failed: AtomicU64,
    pub fragmented: AtomicU64,
    pub tcp_active: AtomicU64,
    pub tcp_passive: AtomicU64,
    pub tcp_failed: AtomicU64,
    pub tcp_resets: AtomicU64,
    pub tcp_in: AtomicU64,
    pub tcp_out: AtomicU64,
    pub tcp_again: AtomicU64,
    pub tcp_bad: AtomicU64,
    pub tcp_rst_out: AtomicU64,
    pub udp_in: AtomicU64,
    pub udp_no_port: AtomicU64,
    pub udp_bad: AtomicU64,
    pub udp_out: AtomicU64,
}

pub fn count(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// What a packet says about itself.
#[derive(Clone, Copy, Debug)]
pub struct Head {
    pub src: Ip,
    pub dst: Ip,
    pub protocol: u8,
    pub ttl: u8,
    pub tos: u8,
}

/// How a transport wants its packet sent.
#[derive(Clone, Copy)]
pub struct Send {
    pub dst: Ip,
    pub protocol: u8,
    pub ttl: u8,
    pub tos: u8,
    /// It may not be sent in pieces.
    pub whole: bool,
}

pub const TTL: u8 = 64;

fn v4_header(b: &mut [u8], h: &Head, total: usize, id: u16, place: u16) {
    b[0] = 0x45;
    b[1] = h.tos;
    put16(b, 2, total as u16);
    put16(b, 4, id);
    put16(b, 6, place);
    b[8] = h.ttl;
    b[9] = h.protocol;
    put32(b, 12, h.src.as_v4());
    put32(b, 16, h.dst.as_v4());
    b[10..12].fill(0);
    let sum = checksum(&b[..V4_HEADER]);
    b[10..12].copy_from_slice(&sum.to_ne_bytes());
}

/// Puts an IPv6 header in front of a packet.
pub fn v6_header(p: &mut Packet, h: &Head) {
    let len = p.len();
    let b = p.push(V6_HEADER);
    put32(b, 0, 6 << 28 | (h.tos as u32) << 20);
    put16(b, 4, len as u16);
    (b[6], b[7]) = (h.protocol, h.ttl);
    b[8..24].copy_from_slice(&h.src.octets());
    b[24..40].copy_from_slice(&h.dst.octets());
}

impl NetNs {
    pub fn path(&self, dst: Ip, from: Option<Ip>) -> Res<Path> {
        let mut r = self.ifaces.with(|l| l.path(dst, from));
        match &mut r {
            Ok(p) if !p.local => p.mtu = self.width(dst, p.link),
            Ok(_) => {}
            Err(_) => count(&self.counts.ip_no_route),
        }
        r
    }

    /// Sends the packet of a transport, whose checksum is already in it unless it stays here. Takes
    /// only the last locks of the order, so sockets may be locked. If it stays here, somebody has to
    /// call `run` afterwards.
    pub fn send(self: &Arc<NetNs>, path: &Path, s: &Send, mut p: Packet) -> Res<()> {
        static NEXT_ID: AtomicU32 = AtomicU32::new(0);
        count(&self.counts.ip_out);
        let (v4, len) = (s.dst.is_v4(), p.len());
        let head = Head { src: path.source, dst: s.dst, protocol: s.protocol, ttl: s.ttl, tos: s.tos };
        if len + if v4 { V4_HEADER } else { V6_HEADER } <= path.mtu {
            if v4 {
                let id = NEXT_ID.fetch_add(1, Ordering::Relaxed) as u16;
                v4_header(p.push(V4_HEADER), &head, V4_HEADER + len, id, if s.whole { DONT_FRAGMENT } else { 0 });
            } else {
                v6_header(&mut p, &head);
            }
            self.pass_on(path, p);
            return Ok(());
        }
        if s.whole || len > LONGEST {
            return Err(Errno::EMSGSIZE);
        }
        // Every piece but the last is a multiple of 8 bytes long.
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let step = (path.mtu - if v4 { V4_HEADER } else { V6_HEADER + 8 }) / 8 * 8;
        count(&self.counts.fragmented);
        for (i, part) in p.data().chunks(step).enumerate() {
            let mut q = Packet::of(part).ok_or(Errno::ENOBUFS)?;
            let (at, more) = (i * step, (i + 1) * step < len);
            if v4 {
                let place = (at / 8) as u16 | if more { MORE } else { 0 };
                v4_header(q.push(V4_HEADER), &head, V4_HEADER + part.len(), id as u16, place);
            } else {
                let b = q.push(8);
                b[0] = s.protocol;
                put16(b, 2, at as u16 | more as u16);
                put32(b, 4, id);
                v6_header(&mut q, &Head { protocol: FRAGMENT, ..head });
            }
            self.pass_on(path, q);
        }
        Ok(())
    }

    pub(super) fn pass_on(self: &Arc<NetNs>, path: &Path, mut p: Packet) {
        match path.kind {
            Kind::Loopback => {
                p.trusted = true;
                let len = p.len() as u64;
                self.ifaces.with(|l| {
                    let t = &mut l.list[0].traffic;
                    (t.tx, t.rx) = ([t.tx[0] + 1, t.tx[1] + len], [t.rx[0] + 1, t.rx[1] + len]);
                });
                self.arrive(LO, p);
            }
            Kind::Card(_) | Kind::Veth(..) => self.send_to_neighbour(path, p),
        }
    }

    /// Works on a packet out of the lane.
    pub(super) fn receive(self: &Arc<NetNs>, iface: u32, mut p: Packet) {
        if iface == LO {
            let v6 = p.data().first().is_some_and(|v| v >> 4 == 6);
            return if v6 { self.ip6_in(iface, p, false) } else { self.ip_in(iface, p, false) };
        }
        if p.len() < 14 {
            return;
        }
        let to: [u8; 6] = p.data()[..6].try_into().unwrap();
        let kind = be16(p.data(), 12);
        let len = p.len() as u64;
        let ours = self.ifaces.with(|l| {
            let i = l.by_index(iface).filter(|i| i.up)?;
            i.traffic.rx = [i.traffic.rx[0] + 1, i.traffic.rx[1] + len];
            Some(to[0] & 1 != 0 || to == i.mac)
        });
        if ours != Some(true) {
            return;
        }
        p.pull(14);
        match kind {
            0x0800 => self.ip_in(iface, p, to[0] & 1 != 0),
            0x86dd => self.ip6_in(iface, p, to[0] & 1 != 0),
            0x0806 => self.arp_in(iface, &p),
            _ => {}
        }
    }

    /// `to_all`: the frame was for everybody, so nobody gets an answer that says no.
    fn ip_in(self: &Arc<NetNs>, iface: u32, mut p: Packet, to_all: bool) {
        count(&self.counts.ip_in);
        let b = p.data();
        let bad = || count(&self.counts.ip_bad);
        if b.len() < V4_HEADER || b[0] >> 4 != 4 {
            return bad();
        }
        let (len, total) = ((b[0] & 15) as usize * 4, be16(b, 2) as usize);
        if len < V4_HEADER || total < len || total > b.len() || !p.trusted && checksum(&b[..len]) != 0 {
            return bad();
        }
        let head = Head { src: Ip::v4(be32(b, 12)), dst: Ip::v4(be32(b, 16)), protocol: b[9], ttl: b[8], tos: b[1] };
        let (id, place) = (be16(b, 4), be16(b, 6));
        let (for_us, for_all, spoofed) = self.ifaces.with(|l| {
            let all = l.is_broadcast(head.dst) || head.dst.is_multicast();
            // Nobody can be called like that. Only who asks everybody may have no address yet.
            let nobody = head.src.is_multicast() || l.is_broadcast(head.src) || head.src.as_v4() >> 24 == 0 && !all;
            (l.is_ours(head.dst), all, nobody || iface != LO && (l.is_ours(head.src) || head.src.is_loopback()))
        });
        if !(for_us || for_all) || spoofed || iface != LO && head.dst.is_loopback() {
            return; // not for us, and this machine does not pass on packets of others
        }
        p.truncate(total);
        let mut header = [0; 60];
        header[..len].copy_from_slice(&p.data()[..len]);
        p.pull(len);
        if place & (MORE | 0x1fff) != 0 {
            let piece = Piece { id: id as u32, at: (place & 0x1fff) as usize * 8, more: place & MORE != 0 };
            let Some(whole) = self.reassemble(&head, piece, p, &header[..len]) else { return };
            return self.deliver(iface, head, whole, len, to_all || for_all);
        }
        self.deliver(iface, head, p, len, to_all || for_all);
    }

    fn ip6_in(self: &Arc<NetNs>, iface: u32, mut p: Packet, to_all: bool) {
        count(&self.counts.ip_in);
        let b = p.data();
        let bad = || count(&self.counts.ip_bad);
        if b.len() < V6_HEADER || b[0] >> 4 != 6 || V6_HEADER + be16(b, 4) as usize > b.len() {
            return bad();
        }
        let total = V6_HEADER + be16(b, 4) as usize;
        let ip = |at: usize| Ip::v6(b[at..at + 16].try_into().unwrap());
        let mut head = Head { src: ip(8), dst: ip(24), protocol: b[6], ttl: b[7], tos: (be16(b, 0) >> 4) as u8 };
        // Addresses that stand for IPv4 ones have no business on a wire.
        if head.src.is_v4() || head.dst.is_v4() || head.src.is_multicast() {
            return bad();
        }
        let (for_us, for_all, spoofed) = self.ifaces.with(|l| {
            let all = head.dst.is_multicast() && l.listens(iface, head.dst);
            (l.is_ours(head.dst), all, iface != LO && (l.is_ours(head.src) || head.src.is_loopback()))
        });
        if !(for_us || for_all) || spoofed || iface != LO && head.dst.is_loopback() {
            return;
        }
        p.truncate(total);
        let mut header = [0; V6_HEADER];
        header.copy_from_slice(&p.data()[..V6_HEADER]);
        let mut whole = false;
        let mut at = V6_HEADER;
        loop {
            let Some((protocol, next)) = extension(head.protocol, p.data(), at) else { return bad() };
            if next == at {
                break;
            }
            if head.protocol != FRAGMENT {
                (head.protocol, at) = (protocol, next);
                continue;
            }
            let (place, id) = (be16(p.data(), at + 2), be32(p.data(), at + 4));
            (head.protocol, header[6]) = (protocol, protocol);
            if place & !6 == 0 {
                at = next; // the only piece
                continue;
            }
            if core::mem::replace(&mut whole, true) {
                return bad(); // pieces of pieces
            }
            p.pull(next);
            let piece = Piece { id, at: (place & !7) as usize, more: place & 1 != 0 };
            let Some(mut q) = self.reassemble(&head, piece, p, &header) else { return };
            q.unpull(V6_HEADER);
            (p, at) = (q, V6_HEADER);
            head.protocol = p.data()[6];
        }
        p.pull(at);
        self.deliver(iface, head, p, at, to_all || for_all);
    }

    /// Hands a whole packet to whom it is for. `len` bytes of header are still in front of it.
    fn deliver(self: &Arc<NetNs>, iface: u32, h: Head, mut p: Packet, len: usize, to_all: bool) {
        let known = udp::raw_in(self, &h, &mut p, len);
        match h.protocol {
            TCP if !to_all => tcp::input(self, &h, p),
            UDP => {
                if let Some(mut p) = udp::input(self, &h, p, to_all) {
                    self.unreachable(&h, &mut p, len, if h.dst.is_v4() { 3 } else { 4 });
                }
            }
            ICMP if h.dst.is_v4() => self.icmp_in(iface, &h, p, to_all),
            ICMP6 if !h.dst.is_v4() => self.icmp_in(iface, &h, p, to_all),
            _ if !known && !to_all && h.dst.is_v4() => self.unreachable(&h, &mut p, len, 2),
            _ => {}
        }
    }
}

/// Looks at what is `at` that place of an IPv6 packet. If it is one of the headers that may come before the
/// packet of the transport, says what follows it, and where. None if the packet is no good.
fn extension(protocol: u8, b: &[u8], at: usize) -> Option<(u8, usize)> {
    if !matches!(protocol, HOP_BY_HOP | ROUTING | FRAGMENT | FOR_DESTINATION) {
        return Some((protocol, at));
    }
    let h = b.get(at..at + 8)?;
    if protocol == FRAGMENT {
        return Some((h[0], at + 8));
    }
    let end = at + (h[1] as usize + 1) * 8;
    let h = b.get(at..end)?;
    if protocol == ROUTING {
        return (h[3] == 0).then_some((h[0], end)); // it has been everywhere that it should go
    }
    // Options: those that we do not know, which are all, say whether that matters.
    let mut rest = &h[2..];
    while let [kind, after @ ..] = rest {
        rest = match (kind, after) {
            (0, _) => after,
            (1..64, [n, ..]) => after.get(1 + *n as usize..)?,
            _ => return None,
        };
    }
    Some((h[0], end))
}

// --- pieces ---------------------------------------------------------------------------------

/// How long the pieces of a packet wait for each other; how many packets can be incomplete, and what their
/// pieces may take up, all together. Whoever wants to fill this up drives out the oldest ones, which mostly
/// are their own: what comes in good order is whole after a moment.
pub const PATIENCE: u64 = 15_000_000_000;
pub const MOST_INCOMPLETE: usize = 64;
pub const PIECES: usize = 256 << 10;
/// What a piece costs beyond its bytes.
const OVERHEAD: usize = 256;
/// What fits behind the header.
const LONGEST: usize = 65535 - V4_HEADER;

/// What a piece says about itself.
pub struct Piece {
    pub id: u32,
    pub at: usize,
    pub more: bool,
}

struct Pieces {
    /// By their place in the packet. They do not overlap.
    parts: BTreeMap<usize, Packet>,
    /// The bytes that are there, and how many there will be once the last piece has come.
    have: usize,
    total: Option<usize>,
    /// What the first piece says.
    header: Vec<u8>,
    head: Head,
    until: u64,
}

type Key = (Ip, Ip, u8, u32);

#[derive(Default)]
pub struct Fragments {
    waiting: BTreeMap<Key, Pieces>,
    bytes: usize,
}

impl Fragments {
    /// How many packets are not complete, and the bytes that their pieces take up.
    pub fn count(&self) -> (usize, usize) {
        (self.waiting.len(), self.bytes)
    }

    fn remove(&mut self, key: &Key) -> Option<Pieces> {
        let p = self.waiting.remove(key)?;
        self.bytes -= p.have + p.parts.len() * OVERHEAD;
        Some(p)
    }
}

impl NetNs {
    /// Keeps a piece until the others are there. Then gives out the packet, with its header in front.
    /// Pieces that overlap are an attack, and spoil the packet.
    pub(super) fn reassemble(self: &Arc<NetNs>, h: &Head, piece: Piece, p: Packet, header: &[u8]) -> Option<Packet> {
        count(&self.counts.reassembly_wanted);
        let (Piece { id, at, more }, n) = (piece, p.len());
        if n == 0 || more && !n.is_multiple_of(8) || at + n > LONGEST {
            count(&self.counts.reassembly_failed);
            return None;
        }
        let until = now_ns() + PATIENCE;
        // The pieces of an IPv6 packet need not agree on what comes next, only the first one counts.
        let key = (h.src, h.dst, if h.dst.is_v4() { h.protocol } else { FRAGMENT }, id);
        let mut dropped = Vec::new();
        let done = self.fragments.with(|f| {
            while (f.bytes + n + OVERHEAD > PIECES || f.waiting.len() == MOST_INCOMPLETE && !f.waiting.contains_key(&key))
                && let Some(oldest) = f.waiting.iter().min_by_key(|e| e.1.until).map(|e| *e.0)
            {
                dropped.extend(f.remove(&oldest));
            }
            let q = f.waiting.entry(key).or_insert_with(|| Pieces {
                parts: BTreeMap::new(),
                have: 0,
                total: None,
                header: Vec::new(),
                head: *h,
                until,
            });
            if q.parts.get(&at).is_some_and(|old| old.len() == n) {
                return None; // the network has delivered it twice
            }
            let before = q.parts.range(..at + n).next_back();
            let overlaps = before.is_some_and(|(a, old)| a + old.len() > at);
            let end_known = q.total.is_some_and(|t| at + n > t || !more && at + n != t);
            let beyond = !more && q.parts.last_key_value().is_some_and(|(a, _)| *a > at);
            if overlaps || end_known || beyond {
                dropped.extend(f.remove(&key));
                return None;
            }
            if !more {
                q.total = Some(at + n);
            }
            if at == 0 {
                (q.header, q.head) = (header.to_vec(), *h);
            }
            q.have += n;
            q.parts.insert(at, p);
            f.bytes += n + OVERHEAD;
            if q.total == Some(q.have) { f.remove(&key) } else { None }
        });
        for _ in dropped {
            count(&self.counts.reassembly_failed);
        }
        let Some(q) = done else {
            self.wake_by(until, &self.next_piece);
            return None;
        };
        let len = q.header.len();
        let mut whole = Packet::new(len + q.have)?;
        let b = whole.data_mut();
        b[..len].copy_from_slice(&q.header);
        for (at, part) in &q.parts {
            b[len + at..len + at + part.len()].copy_from_slice(part.data());
        }
        if h.dst.is_v4() {
            put16(b, 2, (len + q.have) as u16);
            put16(b, 6, 0);
        } else {
            put16(b, 4, q.have as u16);
        }
        whole.pull(len);
        count(&self.counts.reassembled);
        Some(whole)
    }
}

/// Gives up on packets whose pieces do not come. Says when to come back.
pub fn timers(ns: &Arc<NetNs>, now: u64) -> u64 {
    let next = ns.next_piece.load(Ordering::SeqCst);
    if now < next {
        return next;
    }
    ns.next_piece.store(u64::MAX, Ordering::SeqCst);
    let mut late = Vec::new();
    let next = ns.fragments.with(|f| {
        let keys: Vec<Key> = f.waiting.iter().filter(|e| e.1.until <= now).map(|e| *e.0).collect();
        late.extend(keys.iter().filter_map(|k| f.remove(k)));
        f.waiting.values().map(|p| p.until).min().unwrap_or(u64::MAX)
    });
    ns.next_piece.fetch_min(next, Ordering::SeqCst);
    for q in late {
        count(&ns.counts.reassembly_failed);
        // The sender hears of it if we know what it was about. Nobody complains about a complaint.
        if let Some(first) = q.parts.get(&0)
            && !is_complaint(q.head.protocol, first.data())
            && let Some(mut p) = Packet::new(q.header.len() + first.len())
        {
            let (a, b) = p.data_mut().split_at_mut(q.header.len());
            a.copy_from_slice(&q.header);
            b.copy_from_slice(first.data());
            const TIME_EXCEEDED: u8 = 11;
            const TIME_EXCEEDED6: u8 = 3;
            ns.complain(&q.head, p.data(), if q.head.dst.is_v4() { TIME_EXCEEDED } else { TIME_EXCEEDED6 }, 1);
        }
    }
    next
}

// --- ICMP -----------------------------------------------------------------------------------

const UNREACHABLE: u8 = 3;
const UNREACHABLE6: u8 = 1;
/// Complaints per second to other machines.
const COMPLAINTS: u64 = 100;

/// Whether this is an ICMP message about another packet. If those were answered with their like, two machines
/// could go on forever (RFC 1122, 3.2.2; RFC 4443, 2.4).
fn is_complaint(protocol: u8, message: &[u8]) -> bool {
    match (protocol, message.first()) {
        (ICMP, Some(kind)) => matches!(kind, 3 | 4 | 5 | 11 | 12),
        (ICMP6, Some(kind)) => *kind < 128 || *kind == 137,
        _ => false,
    }
}

/// What became of a packet that we have sent, as far as we were told.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trouble {
    /// Nobody listens there, or it is forbidden.
    Refused,
    NoHost,
    NoNet,
    NoProtocol,
    /// It was too large for a part of the way, which takes this much.
    TooBig(usize),
    Other,
}

impl Trouble {
    pub fn errno(self) -> Errno {
        match self {
            Trouble::Refused => Errno::ECONNREFUSED,
            Trouble::NoHost | Trouble::Other => Errno::EHOSTUNREACH,
            Trouble::NoNet => Errno::ENETUNREACH,
            Trouble::NoProtocol => Errno::ENOPROTOOPT,
            Trouble::TooBig(_) => Errno::EMSGSIZE,
        }
    }

    fn from(kind: u8, code: u8, mtu: u16) -> Option<Trouble> {
        Some(match (kind, code) {
            (UNREACHABLE, 0 | 6 | 9 | 11) => Trouble::NoNet,
            (UNREACHABLE, 2) => Trouble::NoProtocol,
            (UNREACHABLE, 3) => Trouble::Refused,
            (UNREACHABLE, 4) => Trouble::TooBig((mtu as usize).max(576)),
            (UNREACHABLE, _) => Trouble::NoHost,
            (11 | 12, _) => Trouble::Other,
            _ => return None,
        })
    }

    fn from6(kind: u8, code: u8, mtu: u32) -> Option<Trouble> {
        Some(match (kind, code) {
            (UNREACHABLE6, 0) => Trouble::NoNet,
            (UNREACHABLE6, 4) => Trouble::Refused,
            (UNREACHABLE6, _) => Trouble::NoHost,
            (2, _) => Trouble::TooBig(mtu as usize),
            (4, 1) => Trouble::NoProtocol,
            (3 | 4, _) => Trouble::Other,
            _ => return None,
        })
    }
}

impl NetNs {
    /// Tells the sender that its packet cannot be delivered. The header is still in front of `p`.
    fn unreachable(self: &Arc<NetNs>, h: &Head, p: &mut Packet, len: usize, code: u8) {
        p.unpull(len);
        self.complain(h, p.data(), if h.dst.is_v4() { UNREACHABLE } else { UNREACHABLE6 }, code);
    }

    /// Sends an ICMP message about the packet `what`, with the beginning of it.
    fn complain(self: &Arc<NetNs>, h: &Head, what: &[u8], kind: u8, code: u8) {
        if h.src.is_any() || h.src.is_multicast() || h.src == Ip::BROADCAST {
            return;
        }
        let Ok(path) = self.path(h.src, Some(h.dst)) else { return };
        let now = now_ns();
        let allowed = path.local
            || self.complaints.with(|(since, left)| {
                let new = (now - *since) * COMPLAINTS / 1_000_000_000;
                if new > 0 {
                    (*since, *left) = (now, (*left + new).min(COMPLAINTS));
                }
                let ok = *left > 0;
                *left -= ok as u64;
                ok
            });
        if !allowed {
            return;
        }
        // As much as fits into the smallest packet that everybody takes.
        let room = if h.src.is_v4() { 576 - V4_HEADER } else { 1280 - V6_HEADER } - 8;
        let what = &what[..what.len().min(room)];
        let Some(mut p) = Packet::new(8 + what.len()) else { return };
        p.data_mut()[..2].copy_from_slice(&[kind, code]);
        p.data_mut()[8..].copy_from_slice(what);
        self.send_icmp(&path, h.src, p);
    }

    /// Puts the checksum in and sends an ICMP message.
    pub(super) fn send_icmp(self: &Arc<NetNs>, path: &Path, dst: Ip, mut p: Packet) {
        let protocol = if dst.is_v4() { ICMP } else { ICMP6 };
        p.data_mut()[2..4].fill(0);
        let sum = if dst.is_v4() { checksum(p.data()) } else { checksum_with(path.source, dst, protocol, p.data()) };
        p.data_mut()[2..4].copy_from_slice(&sum.to_ne_bytes());
        let _ = self.send(path, &Send { dst, protocol, ttl: TTL, tos: 0, whole: false }, p);
    }

    fn icmp_in(self: &Arc<NetNs>, iface: u32, h: &Head, p: Packet, to_all: bool) {
        let b = p.data();
        let good = if h.dst.is_v4() { checksum(b) } else { checksum_with(h.src, h.dst, ICMP6, b) } == 0;
        if b.len() < 8 || !good {
            return;
        }
        if !h.dst.is_v4() && matches!(b[0], SOLICITATION | ADVERTISEMENT) {
            return self.discovery_in(iface, h, b);
        }
        let (request, reply) = if h.dst.is_v4() { (8, 0) } else { (128, 129) };
        if b[0] == request {
            // Nobody is told about pings that everybody gets.
            if !to_all
                && let Ok(path) = self.path(h.src, Some(h.dst))
                && let Some(mut q) = Packet::of(b)
            {
                q.data_mut()[0] = reply;
                self.send_icmp(&path, h.src, q);
            }
            return;
        }
        if b[0] == reply {
            return udp::ping_in(self, h, &p);
        }
        // Everything else that matters is about a packet of ours, whose beginning is in there.
        let trouble = if h.dst.is_v4() {
            Trouble::from(b[0], b[1], be16(b, 6))
        } else {
            Trouble::from6(b[0], b[1], be32(b, 4))
        };
        if let Some(t) = trouble {
            self.trouble(&b[8..], t);
        }
    }

    /// Something has happened to a packet of ours that began like this.
    fn trouble(self: &Arc<NetNs>, b: &[u8], t: Trouble) {
        let (src, dst, protocol, len) = match b.first().map(|v| v >> 4) {
            Some(4) if b.len() >= V4_HEADER => {
                (Ip::v4(be32(b, 12)), Ip::v4(be32(b, 16)), b[9], (b[0] & 15) as usize * 4)
            }
            Some(6) if b.len() >= V6_HEADER => {
                (Ip::v6(b[8..24].try_into().unwrap()), Ip::v6(b[24..40].try_into().unwrap()), b[6], V6_HEADER)
            }
            _ => return,
        };
        if b.len() < len + 8 {
            return;
        }
        match protocol {
            TCP => tcp::trouble(self, src, dst, &b[len..], t),
            UDP => udp::trouble(self, src, dst, &b[len..], t),
            // Whoever sends large pings wants to know how large they can be.
            ICMP | ICMP6 if udp::anybody_pings(self) => {
                if let Trouble::TooBig(mtu) = t {
                    self.narrow(dst, mtu, now_ns());
                }
            }
            _ => {}
        }
    }

    /// Nobody has answered to the address that this packet should have gone to next.
    pub(super) fn no_way(self: &Arc<NetNs>, p: &Packet) {
        self.trouble(p.data(), Trouble::NoHost);
    }
}

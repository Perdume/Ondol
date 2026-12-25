//! IPv4: sending in pieces if need be, putting pieces together, and handing packets to whom they are
//! for (RFC 791). IPv6 (RFC 8200) exists between programs of this machine only. ICMP is here too.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};

use super::iface::{Kind, LO, Path};
use super::packet::{HANDY, be16, be32, checksum, checksum_with, put16, put32};
use super::{Ip, NetNs, Packet, arrive, tcp, udp, wake_by};
use crate::arch::now_ns;
use crate::errno::{Errno, Res};
use crate::sync::KCell;

pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP6: u8 = 58;

const V4_HEADER: usize = 20;
const V6_HEADER: usize = 40;
/// Flags in the word with the place of a fragment.
const DONT_FRAGMENT: u16 = 0x4000;
const MORE: u16 = 0x2000;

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

impl NetNs {
    pub fn path(&self, dst: Ip, from: Option<Ip>) -> Res<Path> {
        let r = self.ifaces.with(|l| l.path(dst, from));
        if r.is_err() {
            count(&self.counts.ip_no_route);
        }
        r
    }

    /// Sends the packet of a transport, whose checksum is already in it unless it stays here. Takes
    /// only the last locks of the order, so sockets may be locked. If it stays here, somebody has to
    /// call `run` afterwards.
    pub fn send(self: &Arc<NetNs>, path: &Path, s: &Send, mut p: Packet) -> Res<()> {
        static NEXT_ID: AtomicU16 = AtomicU16::new(0);
        count(&self.counts.ip_out);
        let head = Head { src: path.source, dst: s.dst, protocol: s.protocol, ttl: s.ttl, tos: s.tos };
        if !s.dst.is_v4() {
            let len = p.len();
            let b = p.push(V6_HEADER);
            put32(b, 0, 6 << 28 | (s.tos as u32) << 20);
            put16(b, 4, len as u16);
            (b[6], b[7]) = (s.protocol, s.ttl);
            b[8..24].copy_from_slice(&head.src.octets());
            b[24..40].copy_from_slice(&head.dst.octets());
            self.pass_on(path, p);
            return Ok(());
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let total = V4_HEADER + p.len();
        if total <= path.mtu {
            v4_header(p.push(V4_HEADER), &head, total, id, if s.whole { DONT_FRAGMENT } else { 0 });
            self.pass_on(path, p);
            return Ok(());
        }
        if s.whole || total > 65535 {
            return Err(Errno::EMSGSIZE);
        }
        // Every piece but the last is a multiple of 8 bytes long.
        let step = (path.mtu - V4_HEADER) / 8 * 8;
        count(&self.counts.fragmented);
        for (i, part) in p.data().chunks(step).enumerate() {
            let mut q = Packet::of(part).ok_or(Errno::ENOBUFS)?;
            let more = if (i + 1) * step < p.len() { MORE } else { 0 };
            v4_header(q.push(V4_HEADER), &head, V4_HEADER + part.len(), id, (i * step / 8) as u16 | more);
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
                arrive(self, LO, p);
            }
            Kind::Card(_) => self.send_to_neighbour(path, p),
        }
    }

    /// Works on a packet out of the lane.
    pub(super) fn receive(self: &Arc<NetNs>, iface: u32, mut p: Packet) {
        if iface == LO {
            return self.ip_in(iface, p, false);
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
            0x0806 => self.arp_in(iface, &p),
            _ => {}
        }
    }

    /// `to_all`: the frame was for everybody, so nobody gets an answer that says no.
    fn ip_in(self: &Arc<NetNs>, iface: u32, mut p: Packet, to_all: bool) {
        count(&self.counts.ip_in);
        let b = p.data();
        if b.first().is_some_and(|v| v >> 4 == 6) {
            // Only from this machine.
            if !p.trusted || b.len() < V6_HEADER {
                return;
            }
            let ip = |at: usize| Ip::v6(b[at..at + 16].try_into().unwrap());
            let head = Head { src: ip(8), dst: ip(24), protocol: b[6], ttl: b[7], tos: (be16(b, 0) >> 4) as u8 };
            p.pull(V6_HEADER);
            return self.deliver(head, p, V6_HEADER, false);
        }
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
            (l.is_ours(head.dst), all, iface != LO && (l.is_ours(head.src) || head.src.is_loopback()))
        });
        if !(for_us || for_all) || spoofed || iface != LO && head.dst.is_loopback() {
            return; // not for us, and this machine does not pass on packets of others
        }
        p.truncate(total);
        p.pull(len);
        if place & (MORE | 0x1fff) != 0 {
            let Some((whole, len)) = self.reassemble(&head, id, place, p, len) else { return };
            return self.deliver(head, whole, len, to_all || for_all);
        }
        self.deliver(head, p, len, to_all || for_all);
    }

    /// Hands a whole packet to whom it is for. `len` bytes of header are still in front of it.
    fn deliver(self: &Arc<NetNs>, h: Head, mut p: Packet, len: usize, to_all: bool) {
        let known = udp::raw_in(self, &h, &mut p, len);
        match h.protocol {
            TCP if !to_all => tcp::input(self, &h, p),
            UDP => {
                if let Some(mut p) = udp::input(self, &h, p, to_all) {
                    self.unreachable(&h, &mut p, len, if h.dst.is_v4() { 3 } else { 4 });
                }
            }
            ICMP if h.dst.is_v4() => self.icmp_in(&h, p, to_all),
            ICMP6 if !h.dst.is_v4() => self.icmp_in(&h, p, to_all),
            _ if !known && !to_all && h.dst.is_v4() => self.unreachable(&h, &mut p, len, 2),
            _ => {}
        }
    }
}

// --- pieces ---------------------------------------------------------------------------------

/// How long the pieces of a packet wait for each other, and what they may take up, all together.
const PATIENCE: u64 = 30_000_000_000;
const PIECES: usize = 4 << 20;

struct Pieces {
    /// By their place in the packet. They do not overlap.
    parts: BTreeMap<usize, Packet>,
    /// The bytes that are there, and how many there will be once the last piece has come.
    have: usize,
    total: Option<usize>,
    /// The header of the first piece.
    header: Vec<u8>,
    head: Head,
    until: u64,
}

type Key = (Ip, Ip, u8, u16);

#[derive(Default)]
pub struct Fragments {
    waiting: BTreeMap<Key, Pieces>,
    bytes: usize,
}

static NEXT: AtomicU64 = AtomicU64::new(u64::MAX);

/// What a piece costs beyond its bytes.
const OVERHEAD: usize = 256;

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
    /// Keeps a piece until the others are there. Then gives out the packet, with its header in
    /// front, and the length of that. Pieces that overlap are an attack, and spoil the packet.
    fn reassemble(self: &Arc<NetNs>, h: &Head, id: u16, place: u16, mut p: Packet, len: usize) -> Option<(Packet, usize)> {
        count(&self.counts.reassembly_wanted);
        let (at, more, n) = ((place & 0x1fff) as usize * 8, place & MORE != 0, p.len());
        if n == 0 || more && !n.is_multiple_of(8) || at + n > 65535 - V4_HEADER {
            count(&self.counts.reassembly_failed);
            return None;
        }
        let now = now_ns();
        let key = (h.src, h.dst, h.protocol, id);
        let mut dropped = Vec::new();
        let done = self.fragments.with(|f| {
            while f.bytes + n + OVERHEAD > PIECES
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
                until: now + PATIENCE,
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
                p.unpull(len);
                q.header = p.data()[..len].to_vec();
                p.pull(len);
            }
            q.have += n;
            q.parts.insert(at, p);
            f.bytes += n + OVERHEAD;
            let complete = q.total == Some(q.have);
            NEXT.fetch_min(q.until, Ordering::SeqCst);
            if complete { f.remove(&key) } else { None }
        });
        wake_by(now + PATIENCE);
        for _ in dropped {
            count(&self.counts.reassembly_failed);
        }
        let q = done?;
        let len = q.header.len();
        let mut whole = Packet::new(len + q.have)?;
        whole.data_mut()[..len].copy_from_slice(&q.header);
        for (at, part) in &q.parts {
            whole.data_mut()[len + at..len + at + part.len()].copy_from_slice(part.data());
        }
        put16(whole.data_mut(), 2, (len + q.have) as u16);
        put16(whole.data_mut(), 6, 0);
        whole.pull(len);
        count(&self.counts.reassembled);
        Some((whole, len))
    }
}

/// Gives up on packets whose pieces do not come. Says when to come back.
pub fn timers(ns: &Arc<NetNs>, now: u64) -> u64 {
    let next = NEXT.load(Ordering::SeqCst);
    if now < next {
        return next;
    }
    let mut late = Vec::new();
    let next = ns.fragments.with(|f| {
        let keys: Vec<Key> = f.waiting.iter().filter(|e| e.1.until <= now).map(|e| *e.0).collect();
        late.extend(keys.iter().filter_map(|k| f.remove(k)));
        let next = f.waiting.values().map(|p| p.until).min().unwrap_or(u64::MAX);
        NEXT.store(next, Ordering::SeqCst);
        next
    });
    for q in late {
        count(&ns.counts.reassembly_failed);
        // The sender hears of it if we know what it was about.
        if let Some(first) = q.parts.get(&0)
            && let Some(mut p) = Packet::new(q.header.len() + first.len())
        {
            let (a, b) = p.data_mut().split_at_mut(q.header.len());
            a.copy_from_slice(&q.header);
            b.copy_from_slice(first.data());
            const TIME_EXCEEDED: u8 = 11;
            ns.complain(&q.head, p.data(), TIME_EXCEEDED, 1);
        }
    }
    next
}

// --- ICMP -----------------------------------------------------------------------------------

const UNREACHABLE: u8 = 3;
const UNREACHABLE6: u8 = 1;
/// Complaints per second to other machines.
const COMPLAINTS: u64 = 100;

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
}

impl NetNs {
    /// Tells the sender that its packet cannot be delivered. The header is still in front of `p`.
    fn unreachable(self: &Arc<NetNs>, h: &Head, p: &mut Packet, len: usize, code: u8) {
        p.unpull(len);
        self.complain(h, p.data(), if h.dst.is_v4() { UNREACHABLE } else { UNREACHABLE6 }, code);
    }

    /// Sends an ICMP message about the packet `what`, with the beginning of it.
    fn complain(self: &Arc<NetNs>, h: &Head, what: &[u8], kind: u8, code: u8) {
        static TOKENS: KCell<(u64, u64)> = KCell::new((0, COMPLAINTS));
        if h.src.is_any() || h.src.is_multicast() || h.src == Ip::BROADCAST {
            return;
        }
        let Ok(path) = self.path(h.src, Some(h.dst)) else { return };
        let now = now_ns();
        let allowed = path.local
            || TOKENS.with(|(since, left)| {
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
        let what = &what[..what.len().min(576 - V4_HEADER - 8)];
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

    fn icmp_in(self: &Arc<NetNs>, h: &Head, p: Packet, to_all: bool) {
        let b = p.data();
        if b.len() < 8 || h.dst.is_v4() && checksum(b) != 0 {
            return;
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
            (b[0] == UNREACHABLE6).then_some(if b[1] == 4 { Trouble::Refused } else { Trouble::NoHost })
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
            _ => {}
        }
    }

    /// Nobody has answered to the address that this packet should have gone to next.
    pub(super) fn no_way(self: &Arc<NetNs>, p: &Packet) {
        self.trouble(p.data(), Trouble::NoHost);
    }
}

/// The most data for one TCP segment on this way, without options.
pub fn segment(path: &Path, v6: bool) -> usize {
    const TCP_HEADER: usize = 20;
    let header = if v6 { V6_HEADER } else { V4_HEADER };
    path.mtu - header - TCP_HEADER
}

/// The largest payload of a TCP packet that this machine sends, whatever the way would take.
pub const LARGEST: usize = HANDY;

//! Who has which address on the wire: ARP (RFC 826) for IPv4, neighbour discovery (RFC 4861) for IPv6.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::iface::{Kind, Path};
use super::ip::{Head, ICMP6, v6_header};
use super::packet::{be16, be32, checksum_with, put16, put32};
use super::{Ip, NetNs, Packet, wake_by};
use crate::arch::now_ns;

const ARP: u16 = 0x0806;
const IPV4: u16 = 0x0800;
const IPV6: u16 = 0x86dd;
const EVERYBODY: [u8; 6] = [0xff; 6];
const LEN: usize = 28;

/// ICMPv6: who has this address, and: I have.
pub const SOLICITATION: u8 = 135;
pub const ADVERTISEMENT: u8 = 136;
/// Nobody passes these messages on, which shows: it is still what it was when they were sent.
const NEAR: u8 = 255;

/// For how long an answer is good. After that somebody is asked again, while it is still used.
const GOOD: u64 = 30_000_000_000;
/// Time between questions, and how many are asked before giving up: on a bad line many get lost.
const AGAIN: u64 = 300_000_000;
const TRIES: u32 = 10;
/// Packets that wait for one answer.
const WAITING: usize = 64;
const MOST: usize = 1024;

struct Neighbour {
    mac: Option<[u8; 6]>,
    /// When that was heard.
    heard: u64,
    /// Questions asked since, and when to ask the next one; 0: nothing to ask.
    tries: u32,
    next: u64,
    waiting: VecDeque<Packet>,
    /// How to ask: the way over which it was wanted.
    kind: Kind,
    own: ([u8; 6], Ip),
}

/// By interface and address.
#[derive(Default)]
pub struct Table(BTreeMap<(u32, Ip), Neighbour>);

fn arp(request: bool, own: ([u8; 6], Ip), to: ([u8; 6], Ip)) -> Option<Packet> {
    let mut p = Packet::new(LEN)?;
    let b = p.data_mut();
    b[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, if request { 1 } else { 2 }]);
    b[8..14].copy_from_slice(&own.0);
    put32(b, 14, own.1.as_v4());
    b[18..24].copy_from_slice(&if request { [0; 6] } else { to.0 });
    put32(b, 24, to.1.as_v4());
    Some(p)
}

/// One of the two messages about `about`, from `own`, with the hardware address of that.
fn discovery(kind: u8, flags: u32, own: ([u8; 6], Ip), dst: Ip, about: Ip) -> Option<Packet> {
    let mut p = Packet::new(32)?;
    let b = p.data_mut();
    b[0] = kind;
    put32(b, 4, flags);
    b[8..24].copy_from_slice(&about.octets());
    // Whose hardware address that is: the sender's, or that of what it is about.
    (b[24], b[25]) = (if kind == SOLICITATION { 1 } else { 2 }, 1);
    b[26..32].copy_from_slice(&own.0);
    let sum = checksum_with(own.1, dst, ICMP6, p.data());
    p.data_mut()[2..4].copy_from_slice(&sum.to_ne_bytes());
    v6_header(&mut p, &Head { src: own.1, dst, protocol: ICMP6, ttl: NEAR, tos: 0 });
    Some(p)
}

/// The hardware address for a multicast address.
fn group(ip: Ip) -> [u8; 6] {
    let b = ip.octets();
    if ip.is_v4() { [1, 0, 0x5e, b[13] & 0x7f, b[14], b[15]] } else { [0x33, 0x33, b[12], b[13], b[14], b[15]] }
}

fn ethertype(ip: Ip) -> u16 {
    if ip.is_v4() { IPV4 } else { IPV6 }
}

impl NetNs {
    /// Puts the Ethernet header in front of a packet and sends it.
    fn transmit(&self, iface: u32, kind: &Kind, from: [u8; 6], to: [u8; 6], ethertype: u16, mut p: Packet) {
        let h = p.push(14);
        h[..6].copy_from_slice(&to);
        h[6..12].copy_from_slice(&from);
        put16(h, 12, ethertype);
        let len = p.len() as u64;
        let sent = match kind {
            Kind::Loopback => false,
            Kind::Card(nic) => nic.send(&p),
            Kind::Veth(there, index) => there.upgrade().is_some_and(|there| {
                let taken = there.arrive(*index, p);
                self.touched.with(|t| {
                    if !t.iter().any(|x| Arc::ptr_eq(x, &there)) {
                        t.push(there.clone());
                    }
                });
                taken
            }),
        };
        self.ifaces.with(|l| {
            if let Some(i) = l.by_index(iface) {
                if sent {
                    i.traffic.tx = [i.traffic.tx[0] + 1, i.traffic.tx[1] + len];
                } else {
                    i.traffic.tx_dropped += 1;
                }
            }
        });
    }

    /// Asks who has address `ip`: everybody, or whoever had it before.
    fn ask(&self, iface: u32, ip: Ip, n: &Neighbour) {
        // The last questions go to everybody, in case the address has moved.
        let known = n.mac.filter(|_| n.tries < TRIES / 2);
        let (to, ethertype, p) = if ip.is_v4() {
            (known.unwrap_or(EVERYBODY), ARP, arp(true, n.own, ([0; 6], ip)))
        } else {
            let dst = if known.is_some() { ip } else { ip.solicited() };
            (known.unwrap_or(group(dst)), IPV6, discovery(SOLICITATION, 0, n.own, dst, ip))
        };
        if let Some(p) = p {
            self.transmit(iface, &n.kind, n.own.0, to, ethertype, p);
        }
    }

    /// Sends an IP packet to the next machine on the way, once it is known where that is.
    pub(super) fn send_to_neighbour(&self, path: &Path, p: Packet) {
        let (iface, hop) = (path.iface, path.hop);
        let ethertype = ethertype(hop);
        if hop.is_multicast() {
            return self.transmit(iface, &path.kind, path.mac, group(hop), ethertype, p);
        }
        if self.ifaces.with(|l| l.is_broadcast(hop)) {
            return self.transmit(iface, &path.kind, path.mac, EVERYBODY, ethertype, p);
        }
        let now = now_ns();
        let mut timer = 0;
        let mut p = Some(p);
        let mac = self.neighbours.with(|t| {
            if t.0.len() >= MOST && !t.0.contains_key(&(iface, hop)) {
                t.0.retain(|_, n| n.next != 0 || now.saturating_sub(n.heard) < GOOD);
            }
            let n = t.0.entry((iface, hop)).or_insert_with(|| Neighbour {
                mac: None,
                heard: 0,
                tries: 0,
                next: 0,
                waiting: VecDeque::new(),
                kind: path.kind.clone(),
                own: (path.mac, path.own),
            });
            if n.next == 0 && (n.mac.is_none() || now.saturating_sub(n.heard) > GOOD) {
                self.ask(iface, hop, n);
                (n.tries, n.next) = (1, now + AGAIN);
                timer = n.next;
                self.next_neighbour.fetch_min(timer, Ordering::SeqCst);
            }
            if n.mac.is_none() && n.waiting.len() < WAITING {
                n.waiting.extend(p.take());
            }
            n.mac
        });
        if timer != 0 {
            wake_by(timer);
        }
        if let (Some(mac), Some(p)) = (mac, p) {
            self.transmit(iface, &path.kind, path.mac, mac, ethertype, p);
        }
    }

    /// An ARP message has come in.
    pub(super) fn arp_in(&self, iface: u32, p: &Packet) {
        let b = p.data();
        if b.len() < LEN || b[..6] != [0, 1, 8, 0, 6, 4] {
            return;
        }
        let (request, from, target) = (be16(b, 6) == 1, Ip::v4(be32(b, 14)), Ip::v4(be32(b, 24)));
        let who = [b[8], b[9], b[10], b[11], b[12], b[13]];
        let Some((kind, mac, own)) = self.ifaces.with(|l| {
            let i = l.by_index(iface)?;
            Some((i.kind.clone(), i.mac, Ip::v4(i.address?.0)))
        }) else {
            return;
        };
        if from == own || who[0] & 1 != 0 {
            return; // somebody else thinks to be us, or this cannot be anybody
        }
        let for_us = target == own;
        let waiting = if from == Ip::ANY4 { VecDeque::new() } else { self.heard_of(iface, from, who, &kind, (mac, own), for_us) };
        if request
            && for_us
            && let Some(p) = arp(false, (mac, own), (who, from))
        {
            self.transmit(iface, &kind, mac, who, ARP, p);
        }
        for p in waiting {
            self.transmit(iface, &kind, mac, who, IPV4, p);
        }
    }

    /// `ip` has said where it is. Returns what waits for that. If it is `new` to us, we want to know it only
    /// if it wants something from us.
    fn heard_of(&self, iface: u32, ip: Ip, who: [u8; 6], kind: &Kind, own: ([u8; 6], Ip), new: bool) -> VecDeque<Packet> {
        let now = now_ns();
        self.neighbours.with(|t| {
            if new && !t.0.contains_key(&(iface, ip)) && t.0.len() < MOST {
                let kind = kind.clone();
                let n = Neighbour { mac: None, heard: 0, tries: 0, next: 0, waiting: VecDeque::new(), kind, own };
                t.0.insert((iface, ip), n);
            }
            let Some(n) = t.0.get_mut(&(iface, ip)) else { return VecDeque::new() };
            (n.mac, n.heard, n.next, n.tries) = (Some(who), now, 0, 0);
            core::mem::take(&mut n.waiting)
        })
    }

    /// A message of neighbour discovery has come in, whose checksum is right.
    pub(super) fn discovery_in(&self, iface: u32, h: &Head, b: &[u8]) {
        if h.ttl != NEAR || b.len() < 24 || b[1] != 0 {
            return;
        }
        let about = Ip::v6(b[8..24].try_into().unwrap());
        let ask = b[0] == SOLICITATION;
        // The one option that matters.
        let mut options = &b[24..];
        let mut who = None;
        while options.len() >= 8 && options[1] != 0 && options.len() >= options[1] as usize * 8 {
            if options[0] == if ask { 1 } else { 2 } {
                who = <[u8; 6]>::try_from(&options[2..8]).ok();
            }
            options = &options[options[1] as usize * 8..];
        }
        let who = who.filter(|w| w[0] & 1 == 0);
        let Some((kind, mac, own)) = self.ifaces.with(|l| {
            let i = l.by_index(iface)?;
            let own = i.wide.iter().map(|w| w.0).find(|&w| !ask || w == about)?;
            Some((i.kind.clone(), i.mac, own))
        }) else {
            return;
        };
        // An answer is about the one who sends it, or about somebody for whom it speaks.
        let from = if ask { h.src } else { about };
        if about.is_multicast() || self.ifaces.with(|l| l.is_ours(from)) {
            return;
        }
        let mut waiting = VecDeque::new();
        if let Some(who) = who.filter(|_| !from.is_any()) {
            waiting = self.heard_of(iface, from, who, &kind, (mac, own), ask);
        }
        if ask {
            const SOLICITED: u32 = 1 << 30;
            const OVERRIDE: u32 = 1 << 29;
            // Whoever asks without an address wants to know if it may take this one.
            let (dst, flags) = if h.src.is_any() { (Ip::EVERYBODY6, OVERRIDE) } else { (h.src, SOLICITED | OVERRIDE) };
            let known = self.neighbours.with(|t| t.0.get(&(iface, dst)).and_then(|n| n.mac));
            let to = if dst.is_multicast() { Some(group(dst)) } else { who.or(known) };
            if let (Some(to), Some(p)) = (to, discovery(ADVERTISEMENT, flags, (mac, own), dst, own)) {
                self.transmit(iface, &kind, mac, to, IPV6, p);
            }
        }
        if let Some(who) = who {
            for p in waiting {
                self.transmit(iface, &kind, mac, who, IPV6, p);
            }
        }
    }

    /// What the table says, for /proc: address, interface and, if known, the hardware address.
    pub(super) fn neighbours(&self) -> Vec<(Ip, u32, Option<[u8; 6]>)> {
        self.neighbours.with(|t| t.0.iter().map(|((i, a), n)| (*a, *i, n.mac)).collect())
    }
}

/// Asks again where no answer has come, and gives up on those that never answer. Says when to come
/// back.
pub fn timers(ns: &Arc<NetNs>, now: u64) -> u64 {
    let next = ns.next_neighbour.load(Ordering::SeqCst);
    if now < next {
        return next;
    }
    let mut lost = Vec::new();
    let next = ns.neighbours.with(|t| {
        t.0.retain(|&(iface, ip), n| {
            if n.next == 0 || now < n.next {
                return true;
            }
            if n.tries >= TRIES {
                lost.extend(core::mem::take(&mut n.waiting));
                return false;
            }
            ns.ask(iface, ip, n);
            n.tries += 1;
            n.next = now + AGAIN;
            true
        });
        let next = t.0.values().map(|n| n.next).filter(|&n| n != 0).min().unwrap_or(u64::MAX);
        ns.next_neighbour.store(next, Ordering::SeqCst);
        next
    });
    for p in lost {
        ns.no_way(&p);
    }
    next
}

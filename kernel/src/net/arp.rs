//! Who has which address on the wire (RFC 826).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::iface::{Kind, Path};
use super::packet::{be16, be32, put16, put32};
use super::{NetNs, Packet, wake_by};
use crate::arch::now_ns;

const ETHERTYPE: u16 = 0x0806;
const EVERYBODY: [u8; 6] = [0xff; 6];
const LEN: usize = 28;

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
    own: ([u8; 6], u32),
}

/// By interface and address.
#[derive(Default)]
pub struct Table(BTreeMap<(u32, u32), Neighbour>);

/// The earliest `next` of all.
static NEXT: AtomicU64 = AtomicU64::new(u64::MAX);

pub fn next_timer() -> u64 {
    NEXT.load(Ordering::SeqCst)
}

fn message(request: bool, own: ([u8; 6], u32), to: ([u8; 6], u32)) -> Option<Packet> {
    let mut p = Packet::new(LEN)?;
    let b = p.data_mut();
    b[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, if request { 1 } else { 2 }]);
    b[8..14].copy_from_slice(&own.0);
    put32(b, 14, own.1);
    b[18..24].copy_from_slice(&if request { [0; 6] } else { to.0 });
    put32(b, 24, to.1);
    Some(p)
}

impl NetNs {
    /// Puts the Ethernet header in front of a packet and sends it.
    fn transmit(&self, iface: u32, kind: &Kind, from: [u8; 6], to: [u8; 6], ethertype: u16, mut p: Packet) {
        let Kind::Card(nic) = kind else { return };
        let h = p.push(14);
        h[..6].copy_from_slice(&to);
        h[6..12].copy_from_slice(&from);
        put16(h, 12, ethertype);
        let (sent, len) = (nic.send(&p), p.len() as u64);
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
    fn ask(&self, iface: u32, ip: u32, n: &Neighbour) {
        // The last questions go to everybody, in case the address has moved.
        let to = n.mac.filter(|_| n.tries < TRIES / 2).unwrap_or(EVERYBODY);
        if let Some(p) = message(true, n.own, ([0; 6], ip)) {
            self.transmit(iface, &n.kind, n.own.0, to, ETHERTYPE, p);
        }
    }

    /// Sends an IP packet to the next machine on the way, once it is known where that is.
    pub(super) fn send_to_neighbour(&self, path: &Path, p: Packet) {
        const IP: u16 = 0x0800;
        let (iface, hop) = (path.iface, path.hop);
        if hop >> 28 == 14 {
            let b = hop.to_be_bytes();
            return self.transmit(iface, &path.kind, path.mac, [1, 0, 0x5e, b[1] & 0x7f, b[2], b[3]], IP, p);
        }
        if self.ifaces.with(|l| l.is_broadcast(super::Ip::v4(hop))) {
            return self.transmit(iface, &path.kind, path.mac, EVERYBODY, IP, p);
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
                NEXT.fetch_min(timer, Ordering::SeqCst);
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
            self.transmit(iface, &path.kind, path.mac, mac, IP, p);
        }
    }

    /// An ARP message has come in.
    pub(super) fn arp_in(&self, iface: u32, p: &Packet) {
        let b = p.data();
        if b.len() < LEN || b[..6] != [0, 1, 8, 0, 6, 4] {
            return;
        }
        let (request, who, from, target) = (be16(b, 6) == 1, &b[8..14], be32(b, 14), be32(b, 24));
        let Ok(who) = <[u8; 6]>::try_from(who) else { return };
        let Some((kind, own_mac, own)) = self.ifaces.with(|l| {
            let i = l.by_index(iface)?;
            Some((i.kind.clone(), i.mac, i.address?.0))
        }) else {
            return;
        };
        if from == own || who[0] & 1 != 0 {
            return; // somebody else thinks to be us, or this cannot be anybody
        }
        let for_us = target == own;
        let now = now_ns();
        let mut waiting = VecDeque::new();
        if from != 0 {
            self.neighbours.with(|t| {
                if for_us && !t.0.contains_key(&(iface, from)) && t.0.len() < MOST {
                    let (kind, own) = (kind.clone(), (own_mac, own));
                    let n = Neighbour { mac: None, heard: 0, tries: 0, next: 0, waiting: VecDeque::new(), kind, own };
                    t.0.insert((iface, from), n);
                }
                if let Some(n) = t.0.get_mut(&(iface, from)) {
                    (n.mac, n.heard, n.next, n.tries) = (Some(who), now, 0, 0);
                    waiting = core::mem::take(&mut n.waiting);
                }
            });
        }
        if request
            && for_us
            && let Some(p) = message(false, (own_mac, own), (who, from))
        {
            self.transmit(iface, &kind, own_mac, who, ETHERTYPE, p);
        }
        for p in waiting {
            self.transmit(iface, &kind, own_mac, who, 0x0800, p);
        }
    }

    /// What the table says, for /proc: address, interface and, if known, the hardware address.
    pub(super) fn neighbours(&self) -> Vec<(u32, u32, Option<[u8; 6]>)> {
        self.neighbours.with(|t| t.0.iter().map(|((i, a), n)| (*a, *i, n.mac)).collect())
    }
}

/// Asks again where no answer has come, and gives up on those that never answer. Says when to come
/// back.
pub fn timers(ns: &Arc<NetNs>, now: u64) -> u64 {
    if now < next_timer() {
        return next_timer();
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
        NEXT.store(next, Ordering::SeqCst);
        next
    });
    for p in lost {
        ns.no_way(&p);
    }
    next
}

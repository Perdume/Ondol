//! Those who have asked for a connection and have not yet answered our answer.
//!
//! Nobody gets a socket or a buffer for a question: anybody can ask, under any address. All that is kept
//! is a small record in a table of fixed size, for a few seconds. When the table is full, the oldest record
//! goes. That does no harm to those who mean it: the number that our answer begins with is a cookie, from
//! which the record can be told again when the last step of the handshake comes (Bernstein, 1996).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::conn::{Agreed, DEFAULT_MSS, MS, NEVER, SCALE, SECOND, stamp_offset, words};
use super::segment::*;
use super::{Key, key, reply};
use crate::net::ip::{Head, count};
use crate::net::{End, NetNs, hash};

/// Records in a namespace, and of one listening socket: a flood on one port leaves room for the others.
pub const MOST: usize = 1024;
const MOST_EACH: usize = MOST / 4 * 3;
/// With that many of them, those come first who can do without a record.
const CROWD: usize = MOST / 4 * 3;
/// When our answer goes out again, counted from the first time, and when we stop waiting.
const AGAIN: [u64; 2] = [SECOND, 3 * SECOND];
const PATIENCE: u64 = 7 * SECOND;
/// For how long after a record had to go its cookie is good.
const LATE: u64 = 30 * SECOND;

/// Cookies know sizes of segments only roughly.
const SIZES: [u16; 8] = [DEFAULT_MSS, 1200, 1220, 1360, 1400, 1440, 1460, 8960];
/// The clock of cookies has periods of 64 s.
const PERIOD: u64 = 64 * SECOND;

pub struct Half {
    agreed: Agreed,
    /// The listening socket, and whose it is.
    of: u64,
    pub uid: u32,
    born: u64,
    /// How often our answer has gone out, and when it goes again.
    sent: usize,
    next: u64,
}

#[derive(Default)]
pub struct Halves {
    all: BTreeMap<Key, Half>,
    /// By `next`, and by `born`.
    timers: BTreeSet<(u64, Key)>,
    ages: BTreeSet<(u64, Key)>,
    each: BTreeMap<u64, usize>,
    /// When a record had to go before its time.
    full_at: Option<u64>,
}

impl Halves {
    fn enter(&mut self, k: Key, h: Half) {
        self.timers.insert((h.next, k));
        self.ages.insert((h.born, k));
        *self.each.entry(h.of).or_default() += 1;
        self.all.insert(k, h);
    }

    fn remove(&mut self, k: &Key) -> Option<Half> {
        let h = self.all.remove(k)?;
        self.timers.remove(&(h.next, *k));
        self.ages.remove(&(h.born, *k));
        if let Some(n) = self.each.get_mut(&h.of) {
            *n -= 1;
            if *n == 0 {
                self.each.remove(&h.of);
            }
        }
        Some(h)
    }

    /// Makes room for one more of socket `of`.
    fn make_room(&mut self, of: u64, now: u64) {
        let own = self.each.get(&of).is_some_and(|n| *n >= MOST_EACH);
        if !own && self.all.len() < MOST {
            return;
        }
        // If it has too many itself, they are most of all, so this does not take long.
        let oldest = self.ages.iter().map(|a| a.1).find(|k| !own || self.all.get(k).is_some_and(|h| h.of == of));
        if let Some(k) = oldest {
            self.remove(&k);
            self.full_at = Some(now);
        }
    }

    /// All that are there, for /proc: the two ends, whose, attempts, when the next one is due.
    pub fn list(&self) -> Vec<(End, End, u32, usize, u64)> {
        let end = |ip, port| End { ip, port };
        self.all.iter().map(|(k, h)| (end(k.1, k.0), end(k.2, k.3), h.uid, h.sent - 1, h.next)).collect()
    }
}

// --- cookies --------------------------------------------------------------------------------------

/// The 23 bits that nobody can guess, and what the whole is moved by.
fn marks(local: End, remote: End, irs: u32, rest: u32) -> (u32, u32) {
    let [a, b] = words(local, remote);
    (hash::secret(&[a, b, irs as u64, rest as u64, 2]) as u32 >> 9, hash::secret(&[a, b, 3]) as u32)
}

/// The number that our side begins with: 5 bits of time, 3 of the segment size, whether the clock in our
/// answer tells the rest, and the marks.
fn cookie(local: End, remote: End, irs: u32, mss: u16, told: bool, now: u64) -> u32 {
    let size = SIZES.iter().rposition(|s| *s <= mss).unwrap_or(0) as u32;
    let rest = ((now / PERIOD) as u32 & 31) << 27 | size << 24 | (told as u32) << 23;
    let (mark, base) = marks(local, remote, irs, rest);
    (rest | mark).wrapping_add(base)
}

/// What the cookie `iss` says, if it is one of ours and not old: segment size, and whether the clock told more.
fn read_cookie(local: End, remote: End, irs: u32, iss: u32, now: u64) -> Option<(u16, bool)> {
    let (_, base) = marks(local, remote, irs, 0);
    let c = iss.wrapping_sub(base);
    let rest = c >> 23 << 23;
    let age = ((now / PERIOD) as u32).wrapping_sub(rest >> 27) & 31;
    let good = age <= 1 && marks(local, remote, irs, rest).0 == c & 0x7f_ffff;
    good.then_some((SIZES[(rest >> 24 & 7) as usize], rest >> 23 & 1 == 1))
}

/// The lowest bits of our clock in the first answer: whether it takes SACK, and the bits that it shifts
/// windows by; 15: it does not.
fn clock_with(now: u64, offset: u32, scale: Option<u8>, sack_ok: bool) -> u32 {
    let clock = ((now / MS) as u32).wrapping_add(offset);
    let bits = scale.unwrap_or(15) as u32 | (sack_ok as u32) << 4;
    let v = clock & !63 | bits;
    // It must not run ahead of what comes later.
    if after(v, clock) { v.wrapping_sub(64) } else { v }
}

// --- the handshake --------------------------------------------------------------------------------

/// Answers a question for a connection, for the first time or again.
fn answer(ns: &Arc<NetNs>, k: &Key, a: &Agreed, mss: u16, now: u64) {
    let (local, remote) = (End { ip: k.1, port: k.0 }, End { ip: k.2, port: k.3 });
    let offset = stamp_offset(local, remote);
    let options = Options {
        mss: Some(mss),
        scale: a.scale.map(|_| SCALE),
        sack_ok: a.sack_ok,
        stamps: a.stamps.map(|theirs| (clock_with(now, offset, a.scale, a.sack_ok), theirs)),
        ..Options::default()
    };
    reply(ns, local, remote, a.iss, a.irs.wrapping_add(1), SYN | ACK, a.window, &options);
}

/// The segment size to tell somebody at the other end of the way to `remote`.
fn own_mss(ns: &NetNs, k: &Key, wish: Option<u16>) -> Option<u16> {
    let path = ns.path(k.2, Some(k.1)).ok()?;
    let mss = path.link.min(65535) - if k.2.is_v4() { 40 } else { 60 };
    Some(wish.map_or(mss, |w| mss.min(w as usize)) as u16)
}

/// Somebody wants a connection to the socket `of`, whose user is `uid`.
#[allow(clippy::too_many_arguments)]
pub fn ask(ns: &Arc<NetNs>, of: u64, uid: u32, window: u16, wish: Option<u16>, h: &Head, s: &Segment, now: u64) {
    let (local, remote) = (End { ip: h.dst, port: s.to }, End { ip: h.src, port: s.from });
    let o = &s.options;
    // Nobody sends such things who wants an answer.
    if s.from == 0 || s.has(FIN) || o.broken || h.src.is_any() || h.src.is_multicast() || h.src == crate::net::Ip::BROADCAST {
        return count(&ns.counts.tcp_bad);
    }
    let k = key(local, remote);
    let Some(mss) = own_mss(ns, &k, wish) else { return };
    let theirs = o.mss.filter(|m| *m != 0).unwrap_or(DEFAULT_MSS);
    let stamps = o.stamps.map(|s| s.0);
    let agreed = ns.half.with(|t| {
        if let Some(old) = t.all.get(&k) {
            if old.agreed.irs == s.seq {
                return old.agreed; // it has not heard us
            }
            t.remove(&k);
        }
        let plain = stamps.is_none();
        let crowd = t.all.len() >= CROWD || t.each.get(&of).is_some_and(|n| *n >= CROWD / 2);
        let more = !(plain && crowd);
        let agreed = Agreed {
            irs: s.seq,
            iss: cookie(local, remote, s.seq, theirs, !plain, now),
            mss: theirs,
            scale: o.scale.filter(|_| more),
            sack_ok: o.sack_ok && more,
            stamps,
            at: Some(now),
            window,
        };
        t.make_room(of, now);
        t.enter(k, Half { agreed, of, uid, born: now, sent: 1, next: now + AGAIN[0] });
        agreed
    });
    ns.wake_by(now + AGAIN[0], &ns.next_half);
    answer(ns, &k, &agreed, mss, now);
}

/// What a segment to a listening socket is that is no question.
pub enum Answer {
    /// The last step of a handshake.
    Good(Agreed),
    /// It has nothing to do with us.
    Stranger,
    Dealt,
}

/// Looks at a segment to a listening socket. The record stays until `done`.
pub fn check(ns: &NetNs, h: &Head, s: &Segment, now: u64) -> Answer {
    let (local, remote) = (End { ip: h.dst, port: s.to }, End { ip: h.src, port: s.from });
    let k = key(local, remote);
    ns.half.with(|t| {
        if let Some(half) = t.all.get(&k) {
            let a = half.agreed;
            let first = a.irs.wrapping_add(1);
            if s.has(RST) {
                if s.seq == first {
                    t.remove(&k);
                }
                return Answer::Dealt;
            }
            // Data may have overtaken the last step.
            let near = !before(s.seq, first) && before(s.seq, first.wrapping_add(a.window.max(1) as u32));
            return if s.flags & (SYN | ACK) == ACK && s.ack == a.iss.wrapping_add(1) && near { Answer::Good(a) } else { Answer::Stranger };
        }
        if s.has(RST) {
            return Answer::Dealt;
        }
        if s.flags & (SYN | ACK) != ACK || t.full_at.is_none_or(|at| now - at > LATE) {
            return Answer::Stranger;
        }
        // Was there a record of it?
        let (irs, iss) = (s.seq.wrapping_sub(1), s.ack.wrapping_sub(1));
        let Some((mss, told)) = read_cookie(local, remote, irs, iss, now) else { return Answer::Stranger };
        let (mut scale, mut sack_ok, mut stamps) = (None, false, None);
        if told {
            let Some((theirs, ours)) = s.options.stamps else { return Answer::Stranger };
            scale = Some((ours & 15) as u8).filter(|s| *s < 15);
            (sack_ok, stamps) = (ours & 16 != 0, Some(theirs));
        }
        Answer::Good(Agreed { irs, iss, mss, scale, sack_ok, stamps, at: None, window: 0 }) // the window is forgotten
    })
}

/// A handshake is complete, so its record is not needed any more.
pub fn done(ns: &NetNs, h: &Head, s: &Segment) {
    let k = key(End { ip: h.dst, port: s.to }, End { ip: h.src, port: s.from });
    ns.half.with(|t| t.remove(&k));
}

/// A socket does not listen any more.
pub fn forget(ns: &NetNs, of: u64) {
    ns.half.with(|t| {
        let keys: Vec<Key> = t.all.iter().filter(|e| e.1.of == of).map(|e| *e.0).collect();
        keys.iter().for_each(|k| drop(t.remove(k)));
    });
}

/// Answers again whom our first answer may not have reached, and gives up on those who never say anything.
pub fn timers(ns: &Arc<NetNs>, now: u64) {
    if now < ns.next_half.load(Ordering::SeqCst) {
        return;
    }
    let mut again = Vec::new();
    ns.half.with(|t| {
        while let Some(&(at, k)) = t.timers.first()
            && at <= now
        {
            let Some(h) = t.all.get_mut(&k).filter(|h| h.sent <= AGAIN.len()) else {
                t.remove(&k);
                count(&ns.counts.tcp_failed);
                continue;
            };
            t.timers.pop_first();
            h.sent += 1;
            h.next = h.born + AGAIN.get(h.sent - 1).copied().unwrap_or(PATIENCE);
            t.timers.insert((h.next, k));
            again.push((k, h.agreed));
        }
        ns.next_half.store(t.timers.first().map_or(NEVER, |f| f.0), Ordering::SeqCst);
    });
    for (k, a) in again {
        if let Some(mss) = own_mss(ns, &k, None) {
            count(&ns.counts.tcp_again);
            answer(ns, &k, &a, mss, now);
        }
    }
}

#[cfg(feature = "selftest")]
pub fn selftest() {
    use crate::net::Ip;
    let (local, remote) = (End { ip: Ip::v4(0x0a00_0001), port: 80 }, End { ip: Ip::v4(0x0a00_0002), port: 1234 });
    let now = 1000 * SECOND;
    for (mss, known) in [(100, 536), (536, 536), (1199, 536), (1220, 1220), (1460, 1460), (9000, 8960)] {
        for told in [false, true] {
            let c = cookie(local, remote, 77, mss, told, now);
            assert_eq!(read_cookie(local, remote, 77, c, now + PERIOD), Some((known, told)));
            assert_eq!(read_cookie(local, remote, 77, c, now + 2 * PERIOD), None);
            assert_eq!(read_cookie(local, remote, 78, c, now), None);
            assert_eq!(read_cookie(remote, local, 77, c, now), None);
            assert_eq!(read_cookie(local, remote, 77, c ^ 1, now), None);
        }
    }
    for i in 0..200 {
        let now = now + i * MS;
        let v = clock_with(now, 5, Some(7), true);
        let clock = (now / MS) as u32 + 5;
        assert!(!after(v, clock) && clock - v < 64 && v & 31 == 7 | 16);
    }
    let mut t = Halves::default();
    let agreed = Agreed { irs: 0, iss: 0, mss: 0, scale: None, sack_ok: false, stamps: None, at: None, window: 0 };
    for i in 0..5000u32 {
        let k = key(local, End { ip: Ip::v4(i), port: 1 });
        t.make_room((i % 2) as u64, i as u64);
        t.enter(k, Half { agreed, of: (i % 2) as u64, uid: 0, born: i as u64, sent: 1, next: i as u64 });
        assert!(t.all.len() <= MOST && t.timers.len() == t.all.len() && t.ages.len() == t.all.len());
    }
    assert_eq!((t.all.len(), t.each.len()), (MOST, 2));
    for i in 0..5000u32 {
        t.make_room(3, i as u64);
        t.enter(key(remote, End { ip: Ip::v4(i), port: 1 }), Half { agreed, of: 3, uid: 0, born: 9999, sent: 1, next: 1 });
    }
    assert!(t.each[&3] == MOST_EACH && t.each[&0] + t.each[&1] == MOST - MOST_EACH);
}

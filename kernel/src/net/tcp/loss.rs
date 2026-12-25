//! What is lost? smoltcp can send again, but it takes its time to find out that it has to: a second at
//! least, twice that after the first time, until it has measured anew. So this is decided here, from the
//! same segments: with a timeout that follows the way (RFC 6298, measured with RFC 7323's timestamps), and
//! by looking at what overtakes what (RFC 8985, for the first segment on the way only).

use alloc::collections::VecDeque;

use super::conn::{MS, NEVER, SECOND};
use super::segment::{after, before};

const MIN_RTO: u64 = 200 * MS;
const MAX_RTO: u64 = 120 * SECOND;
/// Segments that are told apart. Of more than that, the last ones count as one.
const MOST: usize = 256;

/// Something on its way.
struct Flight {
    end: u32,
    /// When it was sent last, and whether that was not the first time.
    at: u64,
    again: bool,
}

pub struct Loss {
    /// What the other side has not acknowledged, and what was never sent, begin here.
    pub una: u32,
    pub nxt: u32,
    sent: VecDeque<Flight>,
    /// The time to the other side and back, how much it varies, and the shortest ever, in ns.
    pub srtt: u64,
    pub rttvar: u64,
    pub min_rtt: u64,
    pub backoff: u32,
    pub rto_at: u64,
    /// When what was overtaken counts as lost.
    pub reo_at: u64,
    /// The other side has something from behind `una`; or has said for so many times that it waits for `una`.
    pub sacked: bool,
    dups: u32,
    /// smoltcp knows that the first one is lost.
    told: bool,
}

/// What an acknowledgement means.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum News {
    /// Something has arrived over there.
    Progress,
    /// It says once more what is known already. smoltcp would take three of these for a loss, though they
    /// come from mere disorder as well.
    Again,
    Other,
}

impl Loss {
    pub fn new(iss: u32) -> Loss {
        Loss {
            una: iss,
            nxt: iss,
            sent: VecDeque::new(),
            srtt: 0,
            rttvar: 0,
            min_rtt: NEVER,
            backoff: 0,
            rto_at: NEVER,
            reo_at: NEVER,
            sacked: false,
            dups: 0,
            told: false,
        }
    }

    pub fn is_idle(&self) -> bool {
        self.sent.is_empty()
    }

    pub fn flights(&self) -> usize {
        self.sent.len()
    }

    /// The time after which something without an answer is lost.
    pub fn rto(&self) -> u64 {
        if self.srtt == 0 { SECOND } else { (self.srtt + (4 * self.rttvar).max(10 * MS)).max(MIN_RTO) }
    }

    /// The same, for the next attempt.
    pub fn patience(&self, attempts: u32) -> u64 {
        (self.rto() << attempts.min(10)).min(MAX_RTO)
    }

    /// Something goes out. Was all of it sent before?
    pub fn on_send(&mut self, seq: u32, end: u32, now: u64) -> bool {
        if self.sent.is_empty() || self.rto_at == NEVER {
            self.rto_at = now + self.patience(self.backoff);
        }
        if !after(end, self.nxt) {
            for f in self.sent.iter_mut().filter(|f| after(f.end, seq) && !after(f.end, end)) {
                (f.at, f.again) = (now, true);
            }
            return true;
        }
        let again = before(seq, self.nxt);
        self.nxt = end;
        if self.sent.len() < MOST && self.sent.try_reserve(1).is_ok() {
            self.sent.push_back(Flight { end, at: now, again });
        } else if let Some(last) = self.sent.back_mut() {
            (last.end, last.at) = (end, now);
        }
        false
    }

    /// Did the first segment on the way go out at that time?
    pub fn head_went_at(&self, now: u64) -> bool {
        self.sent.front().is_some_and(|f| f.at == now)
    }

    fn measure(&mut self, rtt: u64) {
        let rtt = rtt.max(MS / 10);
        if self.srtt == 0 {
            (self.srtt, self.rttvar) = (rtt, rtt / 2);
        } else {
            self.rttvar = (3 * self.rttvar + self.srtt.abs_diff(rtt)) / 4;
            self.srtt = (7 * self.srtt + rtt) / 8;
        }
        self.min_rtt = self.min_rtt.min(rtt);
    }

    /// An acknowledgement that is neither old nor of something never sent. `rtt`: how long ago that was sent
    /// which it answers, if it says so; `pure`: it brings nothing else, not even another window; `sacked`:
    /// something behind `ack` has arrived.
    pub fn on_ack(&mut self, ack: u32, rtt: Option<u64>, pure: bool, sacked: bool, now: u64) -> News {
        if after(ack, self.una) {
            let mut own = None;
            while let Some(f) = self.sent.front().filter(|f| !after(f.end, ack)) {
                own = if f.again { None } else { Some(now - f.at) };
                self.sent.pop_front();
            }
            if let Some(r) = rtt.or(own) {
                self.measure(r);
            }
            self.una = ack;
            (self.backoff, self.dups, self.told, self.sacked) = (0, 0, false, sacked);
            self.reo_at = NEVER;
            self.rto_at = if self.sent.is_empty() { NEVER } else { now + self.rto() };
            return News::Progress;
        }
        if self.sent.is_empty() {
            return News::Other;
        }
        self.sacked |= sacked;
        if !pure {
            return News::Other;
        }
        self.dups += 1;
        if self.told { News::Other } else { News::Again }
    }

    /// Is the first segment on the way lost? If that is not certain yet, `reo_at` says when to ask again.
    pub fn is_overtaken(&mut self, now: u64) -> bool {
        self.reo_at = NEVER;
        if self.told || !self.sacked && self.dups < 3 {
            return false;
        }
        let Some(first) = self.sent.front() else { return false };
        let at = first.at + self.srtt + (self.srtt / 4).max(2 * self.rttvar);
        if now < at {
            self.reo_at = at;
            return false;
        }
        self.told = true;
        true
    }

    /// Nothing has come for too long, and everything has been sent again.
    pub fn on_timeout(&mut self, now: u64) {
        self.backoff += 1;
        self.rto_at = now + self.patience(self.backoff);
        self.reo_at = NEVER;
        (self.told, self.dups, self.sacked) = (false, 0, false);
    }

    /// The connection is over.
    pub fn stop(&mut self) {
        self.sent = VecDeque::new();
        (self.una, self.rto_at, self.reo_at) = (self.nxt, NEVER, NEVER);
    }
}

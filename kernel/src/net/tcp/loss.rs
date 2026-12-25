//! What acknowledgements tell: how long the way is (RFC 6298), what was lost (RFC 6675, RFC 8985),
//! whether that was a mistake (RFC 4015, RFC 2883), and how much may be sent (RFC 5681, RFC 6937).

use super::segment::*;
use super::tcb::{Flight, MIN_RTO, MS, NEVER, SECOND, State, Tcb};
use crate::errno::Errno;
use crate::net::ip::Trouble;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    /// All is well, or may still turn out to be.
    Open,
    /// Something was lost and is sent again, while other packets keep arriving.
    Recovery,
    /// Nothing arrived any more, so everything is taken for lost.
    Loss,
}

/// Proportional rate reduction: sends in step with what arrives.
#[derive(Clone, Copy, Default)]
pub struct Prr {
    pub delivered: u32,
    pub out: u32,
    prior: u32,
}

/// The packet that was sent last of all those that have arrived.
#[derive(Clone, Copy, Default)]
pub struct Rack {
    sent: u64,
    end: u32,
    rtt: u64,
    /// The highest number that has arrived.
    top: Option<u32>,
    /// Packets do overtake each other here; by how many quarters of the shortest round trip we allow
    /// for that; since when; and how many recoveries more that holds.
    reordered: bool,
    steps: u32,
    stepped: u32,
    keep: u32,
}

/// How it was before we thought that something was lost.
#[derive(Clone, Copy)]
pub struct Undo {
    cwnd: u32,
    ssthresh: u32,
    /// When something was first sent again, on the clock of the timestamps. 0 if nothing was.
    pub stamp: u32,
    /// How many were sent again without the other side having told us that this was needless.
    pub count: i32,
    pub any: bool,
}

/// What one acknowledgement brought.
#[derive(Default)]
struct News {
    /// Packets that were acknowledged in order, and packets that arrived in any way.
    acked: u32,
    delivered: u32,
    sacked: u32,
    /// How long ago the first of those was sent that were sent only once.
    first: Option<u64>,
    /// The other side got something it had already.
    twice: bool,
}

impl Tcb {
    /// Works on the acknowledgement in a segment.
    pub(super) fn on_ack(&mut self, s: &Segment, now: u64) {
        let wnd = (s.window as u32) << if s.has(SYN) { 0 } else { self.scale_out };
        let was = self.wnd;
        if after(s.ack, self.una) || after(s.seq, self.wl1) || s.seq == self.wl1 && (wnd > self.wnd || wnd == 0) {
            (self.wnd, self.wl1) = (wnd, s.seq);
            self.max_wnd = self.max_wnd.max(wnd);
        }
        self.probes = 0;
        let mut n = News::default();
        let lost_before = self.lost;
        let advanced = after(s.ack, self.una);
        self.take_sacks(s, now, &mut n);
        if advanced {
            self.take_acked(s.ack, now, &mut n);
        }
        if self.flight.is_empty() && !advanced {
            return;
        }
        if n.acked + n.sacked > 0 {
            self.measure(s, now, &n);
        }
        if advanced {
            (self.backoff, self.retries, self.soft_error) = (0, 0, None);
            self.rto_at = if self.flight.is_empty() { NEVER } else { now + self.rto };
            if self.flight.front().is_some_and(|f| f.sacked) {
                self.forget_sacks();
            }
        }
        if !self.sack_ok {
            self.count_duplicates(s, advanced, wnd == was);
        }
        self.settle_tail_probe(s, &n);
        if advanced || n.twice {
            self.look_for_mistakes(s, advanced);
        }
        self.look_for_losses(now);
        if self.phase != Phase::Open && !before(self.una, self.high) {
            if self.phase == Phase::Recovery {
                self.cwnd = self.ssthresh;
            }
            self.phase = Phase::Open;
            self.undo = None;
            self.rack.keep = self.rack.keep.saturating_sub(1);
            if self.rack.keep == 0 {
                self.rack.steps = 1;
            }
        }
        if self.phase == Phase::Open && self.lost > 0 {
            self.enter_recovery();
        }
        match self.phase {
            Phase::Recovery => self.reduce(&n, advanced && self.lost <= lost_before),
            _ if n.acked > 0 => self.grow_window(n.acked, now),
            _ => {}
        }
        if !before(self.una, self.round) {
            (self.round, self.peak) = (self.nxt, self.pipe() as u32);
        }
    }

    /// Something has arrived. Remembers the one that was sent last.
    fn arrived(&mut self, f: Flight, s: &Segment, now: u64) {
        let rtt = now - f.sent;
        if f.tries > 0 {
            // It may have been the first one that arrived, not the last.
            let stamp = s.options.stamps.filter(|_| self.stamps_ok).map_or(0, |t| t.1);
            let sent = self.stamp(f.sent);
            if stamp != 0 && before(stamp, sent) || rtt < self.min_rtt && self.min_rtt != NEVER {
                return;
            }
        } else if self.rack.top.is_some_and(|top| before(f.end, top)) {
            self.rack.reordered = true;
        }
        if self.rack.top.is_none_or(|top| after(f.end, top)) {
            self.rack.top = Some(f.end);
        }
        if f.sent > self.rack.sent || f.sent == self.rack.sent && after(f.end, self.rack.end) {
            (self.rack.sent, self.rack.end, self.rack.rtt) = (f.sent, f.end, rtt);
        }
    }

    fn take_sacks(&mut self, s: &Segment, now: u64, n: &mut News) {
        if !self.sack_ok {
            return;
        }
        for (i, &(from, to)) in s.options.sacks().iter().enumerate() {
            if !before(from, to) {
                continue;
            }
            let inside = |r: &Range| !before(from, r.0) && !after(to, r.1);
            if i == 0 && (before(from, s.ack) || s.options.sacks().get(1).is_some_and(inside)) {
                // It has something twice.
                n.twice = true;
                self.on_twice();
                if before(from, s.ack) {
                    continue;
                }
            }
            if before(from, self.una) || after(to, self.nxt) {
                continue;
            }
            let first = self.flight.partition_point(|f| before(f.seq, from));
            for i in first..self.flight.len() {
                let f = self.flight[i];
                if after(f.end, to) {
                    break;
                }
                if f.sacked {
                    continue;
                }
                self.arrived(f, s, now);
                self.lost -= f.lost as usize;
                self.again -= f.again as usize;
                self.sacked += 1;
                let g = &mut self.flight[i];
                (g.sacked, g.lost, g.again) = (true, false, false);
                n.sacked += 1;
                n.delivered += 1;
                if f.tries == 0 && n.first.is_none() {
                    n.first = Some(now - f.sent);
                }
            }
        }
    }

    /// The other side has everything before `ack`.
    fn take_acked(&mut self, ack: u32, now: u64, n: &mut News) {
        let mut in_order = None;
        while let Some(&f) = self.flight.front() {
            if after(f.end, ack) {
                if before(f.seq, ack) {
                    let g = &mut self.flight[0];
                    (g.seq, g.flags) = (ack, g.flags & !SYN);
                }
                break;
            }
            self.flight.pop_front();
            self.sacked -= f.sacked as usize;
            self.lost -= f.lost as usize;
            self.again -= f.again as usize;
            n.acked += 1;
            if !f.sacked {
                n.delivered += 1;
                let none = Segment { from: 0, to: 0, seq: 0, ack, flags: 0, window: 0, options: Options::default(), data: &[] };
                self.arrived(f, &none, now);
                if f.tries == 0 && in_order.is_none() {
                    in_order = Some(now - f.sent);
                }
            }
        }
        n.first = in_order.or(n.first);
        self.una = ack;
        let end = self.written();
        let upto = if after(ack, end) { end } else { ack };
        if after(upto, self.base) {
            self.tx.drop_front(upto.wrapping_sub(self.base) as usize);
            self.base = upto;
        }
    }

    /// The other side has forgotten what it had acknowledged out of order, which it may (RFC 2018, 8).
    fn forget_sacks(&mut self) {
        for f in self.flight.iter_mut().filter(|f| f.sacked) {
            (f.sacked, f.lost) = (false, true);
            self.lost += 1;
        }
        self.sacked = 0;
    }

    /// Learns from the time that a packet took.
    fn measure(&mut self, s: &Segment, now: u64, n: &News) {
        let echo = s.options.stamps.filter(|t| self.stamps_ok && t.1 != 0 && n.acked > 0);
        let by_echo = || echo.map(|t| self.stamp(now).wrapping_sub(t.1)).filter(|d| *d < 1 << 24).map(|d| (d as u64).max(1) * MS);
        let Some(rtt) = n.first.or_else(by_echo) else { return };
        let rtt = rtt.max(1000);
        if rtt <= self.min_rtt || now - self.min_rtt_at > 300 * SECOND {
            (self.min_rtt, self.min_rtt_at) = (rtt, now);
        }
        if self.srtt == 0 {
            (self.srtt, self.rttvar) = (rtt, rtt / 2);
        } else {
            self.rttvar = (3 * self.rttvar + self.srtt.abs_diff(rtt)) / 4;
            self.srtt = (7 * self.srtt + rtt) / 8;
        }
        self.rto = (self.srtt + (4 * self.rttvar).max(MIN_RTO)).min(120 * SECOND);
    }

    /// Without SACK all there is to go by are acknowledgements that say the same again.
    fn count_duplicates(&mut self, s: &Segment, advanced: bool, same_window: bool) {
        if advanced {
            self.duplicates = 0;
            if self.phase == Phase::Recovery && before(self.una, self.high) {
                self.lose(0); // the next hole
            }
        } else if s.data.is_empty() && same_window && !s.has(SYN | FIN) && !self.flight.is_empty() {
            self.duplicates = (self.duplicates + 1).min(self.flight.len() as u32 - 1);
            if self.duplicates == 3 && self.phase == Phase::Open {
                self.lose(0);
            }
        }
    }

    // --- losses -------------------------------------------------------------------------------

    fn lose(&mut self, i: usize) {
        let Some(f) = self.flight.get_mut(i).filter(|f| !f.sacked) else { return };
        if f.again {
            f.again = false;
            self.again -= 1;
        }
        if !f.lost {
            f.lost = true;
            self.lost += 1;
        }
    }

    /// How much later than others a packet may arrive before it counts as lost.
    fn allowance(&self) -> u64 {
        let r = &self.rack;
        if !r.reordered && (self.phase != Phase::Open || self.sacked >= 3) || self.min_rtt == NEVER {
            return 0;
        }
        (self.min_rtt / 4 * r.steps.max(1) as u64).min(self.srtt)
    }

    /// A packet is lost if one that was sent a good while later has arrived.
    pub(super) fn look_for_losses(&mut self, now: u64) {
        self.reo_at = NEVER;
        if !self.sack_ok || self.rack.sent == 0 {
            return;
        }
        let (rack, allowed) = (self.rack, self.allowance());
        let mut wait = 0;
        for i in 0..self.flight.len() {
            let f = &self.flight[i];
            if f.sacked || f.lost && !f.again {
                continue;
            }
            if f.sent > rack.sent || f.sent == rack.sent && !after(rack.end, f.end) {
                if f.tries == 0 {
                    break; // everything behind it was sent even later
                }
                continue;
            }
            let due = f.sent + rack.rtt + allowed;
            if due <= now {
                self.lose(i);
            } else {
                wait = wait.max(due - now);
            }
        }
        if wait > 0 {
            self.reo_at = now + wait;
        }
        if self.phase == Phase::Open && self.lost > 0 {
            self.enter_recovery();
        }
    }

    /// Packets are overdue by now that were only late when the last acknowledgement came.
    pub(super) fn give_up_on_late(&mut self, now: u64) {
        let was = self.phase;
        self.look_for_losses(now);
        if was == Phase::Open && self.phase == Phase::Recovery {
            self.reduce(&News { delivered: 1, ..News::default() }, false);
        }
        self.output(now);
    }

    fn remember_undo(&mut self) {
        self.undo = Some(Undo { cwnd: self.cwnd, ssthresh: self.ssthresh, stamp: 0, count: 0, any: false });
    }

    /// ICMP has said something about segment `seq` of ours.
    pub(super) fn trouble(&mut self, seq: u32, t: Trouble, now: u64) {
        if before(seq, self.una) || !before(seq, self.nxt) {
            return; // anybody could say that
        }
        if let Trouble::TooBig(mtu) = t {
            let header = if self.remote.ip.is_v4() { 40 } else { 60 };
            if mtu - header < self.mss_path {
                self.path_limit = mtu - header;
                self.mss_path = self.path_limit;
                let most = self.mss() as u32;
                for i in 0..self.flight.len() {
                    if self.flight[i].end.wrapping_sub(self.flight[i].seq) > most {
                        self.lose(i);
                    }
                }
                self.output(now);
            }
            return;
        }
        if t == Trouble::Other {
            return;
        }
        match self.state {
            State::SynSent | State::SynRcvd => self.die(Some(t.errno())),
            _ => self.soft_error = Some(t.errno()),
        }
    }

    fn enter_recovery(&mut self) {
        self.remember_undo();
        self.phase = Phase::Recovery;
        self.high = self.nxt;
        self.tlp = None;
        self.prr = Prr { delivered: 0, out: 0, prior: self.cwnd };
        self.ssthresh = self.cubic.loss(self.cwnd);
    }

    /// During recovery, about as many go out as arrive, and less if there were too many.
    fn reduce(&mut self, n: &News, going_well: bool) {
        self.prr.delivered += n.delivered;
        let (pipe, target) = (self.pipe() as u32, self.ssthresh);
        let p = &self.prr;
        let more = if pipe > target {
            (p.delivered as u64 * target as u64).div_ceil(p.prior.max(1) as u64) as i64 - p.out as i64
        } else {
            let more = (p.delivered as i64 - p.out as i64).max(n.delivered as i64) + going_well as i64;
            more.min((target - pipe) as i64)
        };
        let least = (p.out == 0) as i64;
        self.cwnd = pipe + more.max(least) as u32;
    }

    fn grow_window(&mut self, acked: u32, now: u64) {
        let slow_start = self.cwnd < self.ssthresh;
        if !(self.limited || slow_start && self.cwnd < 2 * self.peak) {
            return;
        }
        let mut acked = acked;
        if slow_start {
            let step = acked.min(self.ssthresh - self.cwnd);
            self.cwnd += step;
            acked -= step;
        }
        if acked > 0 {
            let shortest = if self.min_rtt == NEVER { 0 } else { self.min_rtt / MS };
            self.cwnd += self.cubic.grow(self.cwnd, acked, now / MS, shortest);
        }
        self.cwnd = self.cwnd.min(1 << 16);
    }

    // --- mistakes -----------------------------------------------------------------------------

    /// The other side got something twice: it was sent again without need, or the network did it.
    fn on_twice(&mut self) {
        if let Some(u) = &mut self.undo
            && u.count > 0
        {
            u.count -= 1;
            // So we have to be more patient. Once in each round trip.
            if !before(self.una, self.rack.stepped) {
                self.rack.stepped = self.nxt;
                self.rack.steps = (self.rack.steps.max(1) + 1).min(255);
                self.rack.keep = 16;
                self.rack.reordered = true;
            }
        }
    }

    /// Were things only late that we took for lost? Then everything is as it was before.
    fn look_for_mistakes(&mut self, s: &Segment, advanced: bool) {
        let Some(u) = self.undo else { return };
        let echo = s.options.stamps.filter(|_| self.stamps_ok).map_or(0, |t| t.1);
        let original = advanced && if u.stamp == 0 { true } else { echo != 0 && before(echo, u.stamp) };
        let needless = u.any && u.count == 0;
        if !(original || needless) || self.phase == Phase::Open {
            return;
        }
        for f in self.flight.iter_mut().filter(|f| f.lost && !f.again) {
            f.lost = false;
            self.lost -= 1;
        }
        self.cwnd = self.cwnd.max(u.cwnd);
        self.ssthresh = self.ssthresh.max(u.ssthresh);
        self.phase = Phase::Open;
        self.rack.reordered = true;
        self.undo = None;
    }

    // --- timers -------------------------------------------------------------------------------

    /// Nothing has come back for two round trips. If the last packets were lost, nobody will tell us, so
    /// one more is sent to find out.
    pub(super) fn probe_tail(&mut self, now: u64) {
        if self.phase != Phase::Open || self.flight.is_empty() || self.tlp.is_some() {
            return;
        }
        let nxt = self.nxt;
        let saved = self.cwnd;
        self.cwnd = self.pipe() as u32 + 1;
        self.output(now);
        self.cwnd = saved;
        let mut old = false;
        if self.nxt == nxt {
            old = true;
            self.send_again(self.flight.len() - 1, now);
        }
        self.tlp = Some((self.nxt, old));
        self.tlp_at = NEVER;
        self.rto_at = now + self.rto;
    }

    fn settle_tail_probe(&mut self, s: &Segment, n: &News) {
        let Some((high, old)) = self.tlp else { return };
        if before(s.ack, high) {
            return;
        }
        self.tlp = None;
        // If only one of the two has arrived, the other one was lost, and that has to have consequences.
        if old && !n.twice && self.phase == Phase::Open {
            self.ssthresh = self.cubic.loss(self.cwnd);
            self.cwnd = self.ssthresh;
        }
    }

    pub(super) fn on_rto(&mut self, now: u64) {
        self.rto_at = NEVER;
        if self.flight.is_empty() {
            return;
        }
        let limit = match self.state {
            State::SynSent => self.config.syn_count,
            State::SynRcvd => 5,
            _ if self.orphan => 8,
            _ => 15,
        };
        self.retries += 1;
        if self.retries > limit || self.has_no_patience(now) {
            return self.die(Some(self.soft_error.unwrap_or(Errno::ETIMEDOUT)));
        }
        // The way may have changed.
        let _ = self.find_path();
        if self.is_synchronized() {
            if self.phase == Phase::Open || !before(self.una, self.high) && self.retries == 1 {
                self.remember_undo();
                self.ssthresh = self.cubic.loss(self.cwnd);
                self.cubic.reset();
            }
            self.phase = Phase::Loss;
            self.high = self.nxt;
            self.tlp = None;
            self.duplicates = 0;
        }
        if self.flight.front().is_some_and(|f| f.sacked) {
            self.forget_sacks();
        }
        for i in 0..self.flight.len() {
            self.lose(i);
        }
        self.cwnd = 1;
        self.backoff += 1;
        self.output(now);
    }
}

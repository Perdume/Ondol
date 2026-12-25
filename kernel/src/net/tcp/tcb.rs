//! One side of a connection: its state (RFC 9293), what it sends, what it takes in, its timers.
//!
//! All of this happens with the connection locked. What concerns others, like waking somebody or
//! leaving the table, is noted in `after` and done once it is not.

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use super::cubic::Cubic;
use super::loss::{Phase, Prr, Rack, Undo};
use super::segment::*;
use super::sock::TcpSock;
use crate::arch::rand_u64;
use crate::errno::Errno;
use crate::net::iface::Path;
use crate::net::packet::checksum_with;
use crate::net::queue::{self, Queue};
use crate::net::{End, NetNs, Packet, ip};
use crate::vfs::abi::{NEWS_IN, NEWS_OUT};

/// The numbers are those of /proc/net/tcp.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum State {
    Established = 1,
    SynSent = 2,
    SynRcvd = 3,
    FinWait1 = 4,
    FinWait2 = 5,
    Closed = 7,
    CloseWait = 8,
    LastAck = 9,
    Listen = 10,
    Closing = 11,
}

pub const MS: u64 = 1_000_000;
pub const SECOND: u64 = 1000 * MS;
/// No time at all: the timer is off.
pub const NEVER: u64 = u64::MAX;

pub const MIN_RTO: u64 = 200 * MS;
const MAX_RTO: u64 = 120 * SECOND;
const DELAY: u64 = 40 * MS;
/// How long the last bytes of a write wait for more if the program has asked for that.
const CORK: u64 = 200 * MS;
/// How long the ends of a connection that is over are remembered.
pub const WAIT: u64 = 60 * SECOND;
/// Packets that may go out before the first answer (RFC 6928).
const FIRST_WINDOW: u32 = 10;
/// The segment size of somebody who does not name one.
const DEFAULT_MSS: u16 = 536;
const SMALLEST_MSS: usize = 48;

pub const RECEIVE_BUFFER: usize = 256 << 10;
pub const SEND_BUFFER: usize = 128 << 10;
/// Up to where buffers grow by themselves.
pub const MOST_BUFFER: usize = 4 << 20;
/// Our windows are counted in units of this many bits.
const SCALE: u8 = 7;
/// Gaps in what has come in.
const GAPS: usize = 256;

/// A segment on its way, or lost.
#[derive(Clone, Copy, Debug)]
pub struct Flight {
    pub seq: u32,
    pub end: u32,
    pub flags: u8,
    /// How often it was sent again, and when it was sent last.
    pub tries: u8,
    pub sent: u64,
    /// The other side has it, though not all before it.
    pub sacked: bool,
    pub lost: bool,
    /// It was lost, was sent again and is on its way.
    pub again: bool,
}

/// What a program can set.
#[derive(Clone, Copy)]
pub struct Config {
    pub no_delay: bool,
    pub cork: bool,
    pub quick_ack: bool,
    pub keep_alive: bool,
    pub keep_idle: u32,
    pub keep_interval: u32,
    pub keep_count: u32,
    pub syn_count: u32,
    /// In ms. 0 is none.
    pub user_timeout: u32,
    /// How long to wait for the other side's FIN once nobody here does, in seconds.
    pub linger2: u32,
    pub max_segment: Option<u16>,
    pub not_sent_low: u32,
    pub ttl: u8,
    pub tos: u8,
    pub receive_buffer: Option<usize>,
    pub send_buffer: Option<usize>,
}

impl Config {
    pub fn new() -> Config {
        Config {
            no_delay: false,
            cork: false,
            quick_ack: true,
            keep_alive: false,
            keep_idle: 7200,
            keep_interval: 75,
            keep_count: 9,
            syn_count: 6,
            user_timeout: 0,
            linger2: 60,
            max_segment: None,
            not_sent_low: u32::MAX,
            ttl: ip::TTL,
            tos: 0,
            receive_buffer: None,
            send_buffer: None,
        }
    }
}

/// What to do once the connection is not locked any more.
#[derive(Default)]
pub struct After {
    pub read: bool,
    pub write: bool,
    pub news: u64,
    pub fail: Option<Errno>,
    /// It leaves the table. `wait`: something stays there that remembers it.
    pub gone: bool,
    pub wait: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AckDue {
    No,
    /// With the next data, or after a while.
    Later,
    Now,
}

/// What `input` wants the caller to do with the segment.
#[derive(PartialEq, Eq, Debug)]
pub enum Verdict {
    Done,
    /// It belongs to no connection that we know of.
    Reset,
}

pub struct Tcb {
    pub ns: Arc<NetNs>,
    pub v6: bool,
    pub local: End,
    pub remote: End,
    pub path: Option<Path>,
    pub state: State,
    pub config: Config,

    // What goes out. `tx` begins with the byte `base`.
    pub tx: Queue,
    pub base: u32,
    pub iss: u32,
    pub una: u32,
    pub nxt: u32,
    /// What the other side takes, counted from `una`; the most it ever took; and the segment that said so.
    pub wnd: u32,
    pub max_wnd: u32,
    pub wl1: u32,
    pub flight: VecDeque<Flight>,
    /// How many of those are sacked, lost, and sent again.
    pub sacked: usize,
    pub lost: usize,
    pub again: usize,
    /// Nothing more will be written, so a FIN follows; and it was sent.
    pub fin: bool,
    fin_sent: bool,
    /// The end of the last segment that was smaller than it could have been.
    small: u32,
    /// The write that ends here is complete.
    push: u32,
    pub mss_peer: usize,
    pub mss_path: usize,
    /// What a router has told us about the way.
    pub path_limit: usize,

    // How long the way is, in ns.
    pub srtt: u64,
    pub rttvar: u64,
    pub min_rtt: u64,
    pub min_rtt_at: u64,
    pub rto: u64,
    pub backoff: u32,
    pub retries: u32,
    pub soft_error: Option<Errno>,

    // How much may be on the way, in packets.
    pub cwnd: u32,
    pub ssthresh: u32,
    pub cubic: Cubic,
    pub phase: Phase,
    /// What was sent when the phase began.
    pub high: u32,
    pub prr: Prr,
    pub undo: Option<Undo>,
    pub limited: bool,
    /// The most packets on the way in this round, and where the round ends.
    pub peak: u32,
    pub round: u32,
    pub last_sent: u64,
    pub rack: Rack,
    /// Up to where a tail loss probe went, and whether it was something sent before.
    pub tlp: Option<(u32, bool)>,
    pub duplicates: u32,

    pub sack_ok: bool,
    pub stamps_ok: bool,
    stamp_offset: u32,
    pub stamp_recent: u32,
    stamp_recent_at: u64,
    pub scale_out: u8,
    pub scale_in: u8,

    // What comes in. `rx` ends before `rcv_nxt`.
    pub rx: Queue,
    pub rcv_nxt: u32,
    /// The end of the window that the other side knows of.
    pub rcv_right: u32,
    /// Up to where the last segment that went out acknowledged.
    pub rcv_acked: u32,
    /// What came early, in order, and the same with the latest first.
    ahead: Vec<Range>,
    recent: Vec<Range>,
    twice: Option<Range>,
    fin_at: Option<u32>,
    pub eof: bool,
    pub rcv_limit: usize,
    grow_from: u32,
    pub rcv_mss: usize,
    pub ack_due: AckDue,
    /// Acknowledgements that still go out at once.
    quick: u32,
    /// The program has said that it will not read any more.
    pub no_more_in: bool,
    /// No descriptor is left.
    pub orphan: bool,
    /// When a segment from outside the window was last answered.
    odd_at: u64,
    pub heard: u64,

    // When something is to be done.
    pub rto_at: u64,
    pub tlp_at: u64,
    pub reo_at: u64,
    pub probe_at: u64,
    pub ack_at: u64,
    pub keep_at: u64,
    pub end_at: u64,
    pub cork_at: u64,
    /// Questions without an answer: about the window, and whether anybody is there.
    pub probes: u32,
    keep_probes: u32,

    pub parent: Option<Weak<TcpSock>>,
    pub listen: Option<Listen>,
    pub after: After,
    pub total_again: u32,
    pub born: u64,
}

/// What a listening socket has.
pub struct Listen {
    pub backlog: usize,
    pub ready: VecDeque<Arc<TcpSock>>,
    /// Connections whose handshake is not complete.
    pub half: usize,
}

impl Tcb {
    pub fn new(ns: Arc<NetNs>, v6: bool, config: Config, now: u64) -> Tcb {
        let iss = rand_u64() as u32;
        let nowhere = crate::net::addr::nowhere(v6);
        Tcb {
            ns,
            v6,
            local: nowhere,
            remote: nowhere,
            path: None,
            state: State::Closed,
            config,
            tx: Queue::new(&queue::TCP),
            base: iss.wrapping_add(1),
            iss,
            una: iss,
            nxt: iss,
            wnd: 0,
            max_wnd: 0,
            wl1: 0,
            flight: VecDeque::new(),
            sacked: 0,
            lost: 0,
            again: 0,
            fin: false,
            fin_sent: false,
            small: iss,
            push: iss,
            mss_peer: DEFAULT_MSS as usize,
            mss_path: DEFAULT_MSS as usize,
            path_limit: usize::MAX,
            srtt: 0,
            rttvar: 0,
            min_rtt: NEVER,
            min_rtt_at: 0,
            rto: SECOND,
            backoff: 0,
            retries: 0,
            soft_error: None,
            cwnd: FIRST_WINDOW,
            ssthresh: u32::MAX,
            cubic: Cubic::default(),
            phase: Phase::Open,
            high: iss,
            prr: Prr::default(),
            undo: None,
            limited: false,
            peak: 0,
            round: iss,
            last_sent: 0,
            rack: Rack::default(),
            tlp: None,
            duplicates: 0,
            sack_ok: true,
            stamps_ok: true,
            stamp_offset: rand_u64() as u32,
            stamp_recent: 0,
            stamp_recent_at: 0,
            scale_out: 0,
            scale_in: SCALE,
            rx: Queue::new(&queue::TCP),
            rcv_nxt: 0,
            rcv_right: 0,
            rcv_acked: 0,
            ahead: Vec::new(),
            recent: Vec::new(),
            twice: None,
            fin_at: None,
            eof: false,
            rcv_limit: config.receive_buffer.map_or(RECEIVE_BUFFER, |b| (b / 2).max(2048)),
            grow_from: 0,
            rcv_mss: DEFAULT_MSS as usize,
            ack_due: AckDue::No,
            quick: 16,
            no_more_in: false,
            orphan: false,
            odd_at: 0,
            heard: now,
            rto_at: NEVER,
            tlp_at: NEVER,
            reo_at: NEVER,
            probe_at: NEVER,
            ack_at: NEVER,
            keep_at: NEVER,
            end_at: NEVER,
            cork_at: NEVER,
            probes: 0,
            keep_probes: 0,
            parent: None,
            listen: None,
            after: After::default(),
            total_again: 0,
            born: now,
        }
    }

    /// The earliest time at which something is to be done.
    pub fn deadline(&self) -> u64 {
        let t = [self.rto_at, self.tlp_at, self.reo_at, self.probe_at, self.ack_at, self.keep_at, self.end_at, self.cork_at];
        t.into_iter().min().unwrap_or(NEVER)
    }

    /// Our clock, as the other side sees it in the options.
    pub fn stamp(&self, now: u64) -> u32 {
        ((now / MS) as u32).wrapping_add(self.stamp_offset).max(1)
    }

    /// The number behind the last byte that a program has written.
    pub fn written(&self) -> u32 {
        self.base.wrapping_add(self.tx.len() as u32)
    }

    /// Bytes that were written and never sent.
    pub fn unsent(&self) -> usize {
        // A FIN that was sent counts as one more.
        (self.written().wrapping_sub(self.nxt) as i32).max(0) as usize
    }

    /// Packets on their way, as far as we can tell.
    pub fn pipe(&self) -> usize {
        (self.flight.len() + self.again).saturating_sub(self.sacked + self.lost + self.duplicates as usize)
    }

    pub fn is_synchronized(&self) -> bool {
        !matches!(self.state, State::Closed | State::Listen | State::SynSent | State::SynRcvd)
    }

    /// May the program still write?
    pub fn is_open_out(&self) -> bool {
        matches!(self.state, State::Established | State::CloseWait) && !self.fin
    }

    // --- what goes out ------------------------------------------------------------------------

    /// Looks up the way, and how large segments can be on it.
    pub fn find_path(&mut self) -> Result<(), Errno> {
        let local = Some(self.local.ip).filter(|l| !l.is_any());
        let path = self.ns.path(self.remote.ip, local)?;
        self.mss_path = ip::segment(&path, !self.remote.ip.is_v4()).min(self.path_limit);
        if let Some(m) = self.config.max_segment {
            self.mss_path = self.mss_path.min(m as usize);
        }
        self.path = Some(path);
        Ok(())
    }

    /// What fits into a segment besides the options that every segment has.
    pub fn mss(&self) -> usize {
        let options = if self.stamps_ok { 12 } else { 0 };
        (self.mss_peer.min(self.mss_path) - options).min(ip::LARGEST)
    }

    /// The blocks that tell the other side what has come early, as many as fit into `room` bytes.
    fn sacks(&self, o: &mut Options, room: usize) {
        if !self.sack_ok || room < 12 {
            return;
        }
        let most = ((room - 4) / 8).min(if self.stamps_ok { 3 } else { 4 });
        for r in self.twice.iter().chain(&self.recent).take(most) {
            o.sacks[o.sack_count] = *r;
            o.sack_count += 1;
        }
    }

    /// Decides how much the other side may send, and never takes back what was promised.
    fn window(&mut self, syn: bool) -> u16 {
        let open = self.rcv_right.wrapping_sub(self.rcv_nxt);
        let open = if open as i32 > 0 { open } else { 0 };
        let mut free = self.rcv_limit.saturating_sub(self.rx.len()) as u32;
        if queue::TCP.pages() > queue::most_pages() / 4 * 3 {
            free = 0; // others need the memory
        }
        let worth = self.rcv_limit.div_ceil(2).min(self.rcv_mss) as u32;
        let size = if free < open || free - open < worth && !syn { open } else { free };
        let field = if syn {
            size.min(0xffff)
        } else {
            size.div_ceil(1 << self.scale_in).min(0xffff)
        };
        let right = self.rcv_nxt.wrapping_add(if syn { field } else { field << self.scale_in });
        if after(right, self.rcv_right) {
            self.rcv_right = right;
        }
        field as u16
    }

    /// Sends one segment, with `len` bytes that were written.
    fn emit(&mut self, seq: u32, len: usize, flags: u8, now: u64) {
        let Some(path) = self.path.take() else { return };
        let syn = flags & SYN != 0;
        let mut o = Options::default();
        if self.stamps_ok {
            o.stamps = Some((self.stamp(now), if flags & ACK != 0 { self.stamp_recent } else { 0 }));
        }
        if syn {
            o.mss = Some(self.mss_path.min(0xffff) as u16);
            o.sack_ok = self.sack_ok;
            o.scale = (self.scale_in > 0).then_some(self.scale_in);
        } else {
            let most = self.mss_peer.min(self.mss_path);
            // Without data there is always room: options are at most 40 bytes long.
            let room = if len == 0 { 40 } else { most.saturating_sub(len) };
            let room = room.min(40).saturating_sub(o.len());
            self.sacks(&mut o, room);
        }
        let window = self.window(syn);
        let told_all = !self.sack_ok || o.sack_count > 0 || self.recent.is_empty() && self.twice.is_none();
        if let Some(mut p) = Packet::new(len) {
            if len > 0 {
                self.tx.load_at(seq.wrapping_sub(self.base) as usize, p.data_mut());
            }
            let size = HEADER + o.len();
            let h = p.push(size);
            let ack = if flags & ACK != 0 { self.rcv_nxt } else { 0 };
            write_header(h, (self.local.port, self.remote.port), seq, ack, flags, window, size);
            o.write(&mut h[HEADER..]);
            if !path.local {
                let sum = checksum_with(self.local.ip, self.remote.ip, ip::TCP, p.data());
                p.data_mut()[16..18].copy_from_slice(&sum.to_ne_bytes());
            }
            ip::count(&self.ns.counts.tcp_out);
            let s = ip::Send { dst: self.remote.ip, protocol: ip::TCP, ttl: self.config.ttl, tos: self.config.tos, whole: true };
            let _ = self.ns.send(&path, &s, p);
        }
        self.path = Some(path);
        if flags & ACK != 0 && told_all {
            (self.ack_due, self.ack_at, self.rcv_acked) = (AckDue::No, NEVER, self.rcv_nxt);
            self.twice = None;
            self.quick = self.quick.saturating_sub(1);
        }
    }

    pub fn send_ack(&mut self, now: u64) {
        self.emit(self.nxt, 0, ACK, now);
        // A question about the window may have used up what was due.
        (self.ack_due, self.ack_at) = (AckDue::No, NEVER);
        self.twice = None;
    }

    /// Sends `RST`, if there is anybody to send it to.
    pub fn send_reset(&mut self, now: u64) {
        if self.is_synchronized() || self.state == State::SynRcvd {
            self.emit(self.nxt, 0, RST | ACK, now);
        }
    }

    /// Sends segment `i` of those on the way once more.
    pub fn send_again(&mut self, i: usize, now: u64) {
        let f = self.flight[i];
        let extra = (f.flags & SYN != 0) as u32 + (f.flags & FIN != 0) as u32;
        let mut len = (f.end.wrapping_sub(f.seq) - extra) as usize;
        if len > self.mss() {
            // Segments have become smaller since.
            self.split(i);
            len = self.mss();
        }
        let f = &mut self.flight[i];
        f.tries = f.tries.saturating_add(1);
        f.sent = now;
        if f.lost && !f.again {
            f.again = true;
            self.again += 1;
        }
        let (seq, flags) = (f.seq, f.flags | if f.flags == SYN && self.state == State::SynSent { 0 } else { ACK });
        self.total_again += 1;
        ip::count(&self.ns.counts.tcp_again);
        let stamp = self.stamp(now);
        if let Some(u) = &mut self.undo {
            u.count += 1;
            u.any = true;
            if u.stamp == 0 {
                u.stamp = stamp;
            }
        }
        self.last_sent = now;
        self.emit(seq, len, flags, now);
    }

    /// Cuts segment `i` in two, the first of which has the size that segments have now.
    fn split(&mut self, i: usize) {
        let cut = self.flight[i].seq.wrapping_add(self.mss() as u32);
        let mut rest = self.flight[i];
        rest.seq = cut;
        self.flight[i].end = cut;
        self.flight[i].flags &= !(FIN | PSH);
        self.flight.insert(i + 1, rest);
        self.sacked += rest.sacked as usize;
        self.lost += rest.lost as usize;
        self.again += rest.again as usize;
    }

    /// Sends something new: `len` bytes, or a SYN or FIN.
    fn send_new(&mut self, len: usize, flags: u8, now: u64) {
        let seq = self.nxt;
        let extra = (flags & SYN != 0) as u32 + (flags & FIN != 0) as u32;
        let end = seq.wrapping_add(len as u32 + extra);
        self.flight.push_back(Flight { seq, end, flags, tries: 0, sent: now, sacked: false, lost: false, again: false });
        self.nxt = end;
        self.fin_sent |= flags & FIN != 0;
        self.last_sent = now;
        self.emit(seq, len, flags, now);
    }

    /// Sends the first segment of the connection.
    pub fn send_syn(&mut self, now: u64) {
        let ack = if self.state == State::SynRcvd { ACK } else { 0 };
        self.send_new(0, SYN | ack, now);
        self.arm(now);
    }

    /// Sends what may be sent: first what was lost, then what is new.
    pub fn output(&mut self, now: u64) {
        if self.path.is_none() || matches!(self.state, State::Closed | State::Listen) {
            return;
        }
        let mut from = 0;
        while self.lost > self.again && self.pipe() < self.cwnd as usize {
            let Some(i) = (from..self.flight.len()).find(|&i| self.flight[i].lost && !self.flight[i].again) else { break };
            self.send_again(i, now);
            self.prr.out += 1;
            from = i + 1;
        }
        if !self.is_synchronized() {
            return self.arm(now);
        }
        if self.flight.is_empty() && self.last_sent != 0 && now - self.last_sent > self.rto {
            // What was measured long ago says little about now (RFC 9293, 3.8.1).
            let halves = ((now - self.last_sent) / self.rto).min(20) as u32;
            self.cwnd = (self.cwnd >> halves).max(self.cwnd.min(FIRST_WINDOW));
        }
        self.limited = false;
        self.cork_at = NEVER;
        let mss = self.mss();
        // Room for the blocks that say what came early.
        let sacks = if self.sack_ok { self.recent.len().min(3) } else { 0 };
        let mss = if sacks > 0 { mss - 4 - 8 * sacks } else { mss };
        loop {
            let left = self.unsent();
            if left == 0 {
                break;
            }
            if self.pipe() >= self.cwnd as usize {
                self.limited = true;
                break;
            }
            let window = self.una.wrapping_add(self.wnd).wrapping_sub(self.nxt) as i32;
            if window <= 0 {
                break;
            }
            let n = mss.min(left).min(window as usize);
            if n < mss {
                if n < left {
                    // The window is nearly closed. Wait until it is worth it (RFC 9293, 3.8.6.2.1).
                    if n < self.max_wnd as usize / 2 {
                        break;
                    }
                } else if !self.fin {
                    // The last bytes. Others may follow (RFC 896, and Minshall's version of it).
                    if self.config.cork {
                        self.cork_at = now + CORK;
                        break;
                    }
                    if !self.config.no_delay && after(self.small, self.una) {
                        break;
                    }
                }
                self.small = self.nxt.wrapping_add(n as u32);
            }
            let last = n == left;
            let end = self.nxt.wrapping_add(n as u32);
            let push = last || before(self.nxt, self.push) && !before(end, self.push);
            let flags = ACK | if push { PSH } else { 0 } | if last && self.fin { FIN } else { 0 };
            self.send_new(n, flags, now);
            self.prr.out += 1;
        }
        if self.fin && !self.fin_sent && self.unsent() == 0 {
            self.send_new(0, FIN | ACK, now);
        }
        self.peak = self.peak.max(self.pipe() as u32);
        self.arm(now);
    }

    /// The end of what a program has written in one go.
    pub fn mark_push(&mut self) {
        self.push = self.written();
    }

    /// Sends the last bytes although more may follow.
    fn uncork(&mut self, now: u64) {
        let saved = self.config;
        self.config = Config { cork: false, no_delay: true, ..saved };
        self.output(now);
        self.config = saved;
        self.cork_at = NEVER;
    }

    /// Sees to it that a timer runs if there is something to wait for.
    pub fn arm(&mut self, now: u64) {
        if self.flight.is_empty() {
            (self.rto_at, self.tlp_at, self.reo_at) = (NEVER, NEVER, NEVER);
            if self.unsent() > 0 && self.cork_at == NEVER {
                if self.probe_at == NEVER {
                    self.probe_at = now + self.patience(self.probes);
                }
            } else {
                self.probe_at = NEVER;
            }
            return;
        }
        self.probe_at = NEVER;
        if self.rto_at == NEVER {
            self.rto_at = now + self.patience(self.backoff);
        }
        self.tlp_at = NEVER;
        let calm = self.phase == Phase::Open && self.sacked == 0 && self.lost == 0 && self.backoff == 0 && self.tlp.is_none();
        if calm && self.sack_ok && self.srtt > 0 && self.is_synchronized() {
            // A single packet may be waiting for a delayed acknowledgement.
            let extra = if self.flight.len() == 1 { MIN_RTO } else { 2 * MS };
            let at = self.last_sent + 2 * self.srtt + extra;
            if at < self.rto_at {
                self.tlp_at = at.max(now + MS);
            }
        }
    }

    /// The time until the next attempt, after `n` of them.
    fn patience(&self, n: u32) -> u64 {
        (self.rto << n.min(12)).min(MAX_RTO)
    }

    // --- what comes in ------------------------------------------------------------------------

    /// Takes over what the first segment of the other side says.
    pub fn negotiate(&mut self, s: &Segment, now: u64) {
        let o = &s.options;
        self.rcv_nxt = s.seq.wrapping_add(1);
        (self.rcv_right, self.rcv_acked, self.grow_from) = (self.rcv_nxt, self.rcv_nxt, self.rcv_nxt);
        self.mss_peer = (o.mss.filter(|m| *m != 0).unwrap_or(DEFAULT_MSS) as usize).max(SMALLEST_MSS + 40);
        self.sack_ok &= o.sack_ok;
        self.stamps_ok &= o.stamps.is_some();
        if let (true, Some((theirs, _))) = (self.stamps_ok, o.stamps) {
            (self.stamp_recent, self.stamp_recent_at) = (theirs, now);
        }
        match o.scale {
            Some(s) => self.scale_out = s,
            None => (self.scale_out, self.scale_in) = (0, 0),
        }
        self.rcv_mss = self.mss();
        self.wnd = s.window as u32;
        (self.max_wnd, self.wl1) = (self.wnd, s.seq);
    }

    /// Answers a segment that cannot be right, but not too often: two sides that do this to each other
    /// would never stop.
    fn object(&mut self, s: &Segment, now: u64) {
        if s.data.is_empty() || s.has(SYN) {
            if now - self.odd_at < SECOND / 2 && self.odd_at != 0 {
                return;
            }
            self.odd_at = now;
        }
        self.send_ack(now);
    }

    /// A segment has come for this connection.
    pub fn input(&mut self, s: &Segment, now: u64) -> Verdict {
        match self.state {
            State::Closed | State::Listen => return Verdict::Reset,
            State::SynSent => return self.input_syn_sent(s, now),
            _ => {}
        }
        // Protection against numbers that have wrapped around (RFC 7323, 5).
        if let (true, Some((theirs, _))) = (self.stamps_ok, s.options.stamps) {
            const DAYS_24: u64 = 24 * 86400 * SECOND;
            let old = (self.stamp_recent.wrapping_sub(theirs) as i32) > 1 && now - self.stamp_recent_at < DAYS_24;
            let harmless = s.flags & !PSH == ACK && s.data.is_empty() && s.seq == self.rcv_nxt && s.ack == self.una;
            if old && !harmless && !s.has(RST) {
                self.note_twice(s.seq, s.end());
                self.object(s, now);
                return Verdict::Done;
            }
        }
        // Is it in the window?
        let right = if after(self.rcv_right, self.rcv_nxt) { self.rcv_right } else { self.rcv_nxt };
        if before(s.end(), self.rcv_acked) || after(s.seq, right) {
            if !s.has(RST) {
                self.note_twice(s.seq, s.end());
                self.object(s, now);
            }
            return Verdict::Done;
        }
        if s.has(RST) {
            // Only the exact number will do, or anybody could guess it (RFC 5961, 3).
            if s.seq != self.rcv_nxt {
                self.object(s, now);
                return Verdict::Done;
            }
            let e = match self.state {
                State::SynRcvd => Errno::ECONNREFUSED,
                State::CloseWait => Errno::EPIPE,
                _ => Errno::ECONNRESET,
            };
            self.die(Some(e));
            return Verdict::Done;
        }
        if s.has(SYN) {
            if self.state == State::SynRcvd && s.seq.wrapping_add(1) == self.rcv_nxt {
                // Our answer was lost, or theirs came twice.
                if self.flight.front().is_some_and(|f| now - f.sent > MIN_RTO) {
                    self.send_again(0, now);
                }
            } else {
                self.object(s, now); // RFC 5961, 4
            }
            return Verdict::Done;
        }
        if !s.has(ACK) {
            return Verdict::Done;
        }
        if self.state == State::SynRcvd {
            if !after(s.ack, self.una) || after(s.ack, self.nxt) {
                return Verdict::Reset;
            }
            self.establish((s.window as u32) << self.scale_out);
            self.arm_keep(now);
        }
        self.heard = now;
        self.keep_probes = 0;
        if after(s.ack, self.nxt) || before(s.ack, self.una.wrapping_sub(self.max_wnd.max(65535))) {
            self.object(s, now); // RFC 5961, 5
            return Verdict::Done;
        }
        if let (true, Some((theirs, _))) = (self.stamps_ok, s.options.stamps)
            && !after(s.seq, self.rcv_acked)
            && !before(theirs, self.stamp_recent)
        {
            (self.stamp_recent, self.stamp_recent_at) = (theirs, now);
        }
        let before_room = self.has_room();
        self.on_ack(s, now);
        if !before_room && self.has_room() {
            self.after.write = true;
            self.after.news += NEWS_OUT;
        }
        // Has our FIN arrived?
        if self.fin_sent && self.una == self.nxt && self.flight.is_empty() {
            match self.state {
                State::FinWait1 => {
                    self.state = State::FinWait2;
                    self.after.write = true;
                    if self.orphan {
                        self.end_at = now + self.config.linger2 as u64 * SECOND;
                    }
                }
                State::Closing => {
                    self.finish(true);
                    return Verdict::Done;
                }
                State::LastAck => {
                    self.finish(false);
                    return Verdict::Done;
                }
                _ => {}
            }
        }
        if !s.data.is_empty() || s.has(FIN) {
            if matches!(self.state, State::Established | State::FinWait1 | State::FinWait2) {
                if self.orphan && after(s.seq.wrapping_add(s.data.len() as u32), self.rcv_nxt) {
                    // Nobody will ever read this (RFC 9293, 3.6.1).
                    self.send_reset(now);
                    self.die(None);
                    return Verdict::Done;
                }
                self.take(s, now);
                if self.state == State::Closed {
                    return Verdict::Done;
                }
            } else {
                // Something that we have already.
                self.note_twice(s.seq, s.end());
                self.ack_due = AckDue::Now;
            }
        }
        self.output(now);
        self.acknowledge(now);
        Verdict::Done
    }

    fn input_syn_sent(&mut self, s: &Segment, now: u64) -> Verdict {
        let acked = s.has(ACK);
        if acked && (!after(s.ack, self.iss) || after(s.ack, self.nxt)) {
            return if s.has(RST) { Verdict::Done } else { Verdict::Reset };
        }
        if s.has(RST) {
            if acked {
                self.die(Some(Errno::ECONNREFUSED));
            }
            return Verdict::Done;
        }
        if !s.has(SYN) {
            return Verdict::Done;
        }
        self.negotiate(s, now);
        self.heard = now;
        if !acked {
            // Both sides have begun at once.
            self.state = State::SynRcvd;
            self.flight.clear();
            (self.sacked, self.lost, self.again) = (0, 0, 0);
            (self.nxt, self.rto_at) = (self.iss, NEVER);
            self.send_syn(now);
            return Verdict::Done;
        }
        self.on_ack(s, now);
        self.establish(s.window as u32); // in a SYN it is not scaled
        self.ack_due = AckDue::Now;
        self.output(now);
        self.acknowledge(now);
        self.arm_keep(now);
        Verdict::Done
    }

    /// The handshake is complete.
    fn establish(&mut self, window: u32) {
        self.state = State::Established;
        (self.wnd, self.max_wnd) = (window, window);
        (self.round, self.small, self.push) = (self.nxt, self.nxt, self.nxt);
        self.after.write = true;
        self.after.news += NEWS_OUT;
    }

    /// Is there enough room for a program to write?
    pub fn has_room(&self) -> bool {
        self.tx.len() * 3 <= self.send_limit() * 2 && self.unsent() < self.config.not_sent_low as usize
    }

    /// What may wait to be sent or acknowledged. Follows the window.
    pub fn send_limit(&self) -> usize {
        match self.config.send_buffer {
            Some(b) => b / 2,
            None => (2 * self.cwnd as usize * self.mss()).clamp(SEND_BUFFER, MOST_BUFFER),
        }
    }

    /// Remembers what came for the second time, to tell the other side (RFC 2883).
    fn note_twice(&mut self, seq: u32, end: u32) {
        if self.sack_ok && before(seq, end) {
            let end = if before(end, self.rcv_nxt) || after(seq, self.rcv_nxt) { end } else { self.rcv_nxt };
            self.twice = Some((seq, end)).filter(|r| before(r.0, r.1));
        }
    }

    /// Takes the data out of a segment.
    fn take(&mut self, s: &Segment, now: u64) {
        let (mut seq, mut data) = (s.seq, s.data);
        let mut fin = s.has(FIN);
        self.rcv_mss = self.rcv_mss.max(data.len());
        if before(seq, self.rcv_nxt) {
            let old = self.rcv_nxt.wrapping_sub(seq) as usize;
            self.ack_due = AckDue::Now;
            self.note_twice(seq, if old < data.len() { self.rcv_nxt } else { s.end() });
            if old >= data.len() + fin as usize {
                return;
            }
            data = &data[old.min(data.len())..];
            seq = self.rcv_nxt;
        }
        let room = self.rcv_right.wrapping_sub(seq) as i32;
        if data.len() as i64 > room.max(0) as i64 {
            data = &data[..room.max(0) as usize];
            fin = false;
            self.ack_due = AckDue::Now;
        }
        let end = seq.wrapping_add(data.len() as u32);
        if fin {
            self.fin_at = Some(end);
        }
        let place = self.rx.len() + seq.wrapping_sub(self.rcv_nxt) as usize;
        if !data.is_empty() {
            let known = self.ahead.iter().any(|r| !before(seq, r.0) && !after(end, r.1));
            if known && seq != self.rcv_nxt {
                self.note_twice(seq, end);
            } else if !self.rx.store_at(place, data) || self.ahead.len() >= GAPS && seq != self.rcv_nxt {
                return; // no memory. It will come again
            }
        }
        if seq != self.rcv_nxt {
            self.ack_due = AckDue::Now;
            if !data.is_empty() {
                self.remember(seq, end);
            }
            return;
        }
        if !data.is_empty() {
            let had = self.rcv_nxt;
            let mut reached = end;
            let filled = self.ahead.first().is_some_and(|r| !after(r.0, reached));
            while let Some(r) = self.ahead.first().copied()
                && !after(r.0, reached)
            {
                if after(r.1, reached) {
                    reached = r.1;
                }
                self.ahead.remove(0);
            }
            if filled || !self.ahead.is_empty() {
                self.ack_due = AckDue::Now;
                self.recent.retain(|r| after(r.1, reached));
            }
            self.rcv_nxt = reached;
            self.rx.extend(reached.wrapping_sub(had) as usize);
            self.grow();
            self.after.read = true;
            self.after.news += NEWS_IN;
            if self.ack_due != AckDue::Now {
                // Every second segment, and some at the beginning, are acknowledged at once.
                let much = self.rcv_nxt.wrapping_sub(self.rcv_acked) as usize > self.rcv_mss;
                self.ack_due = if much || self.quick > 0 && self.config.quick_ack { AckDue::Now } else { AckDue::Later };
            }
        }
        if self.fin_at == Some(self.rcv_nxt) {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.eof = true;
            self.ack_due = AckDue::Now;
            self.after.read = true;
            self.after.news += NEWS_IN;
            match self.state {
                State::Established => self.state = State::CloseWait,
                State::FinWait1 => self.state = State::Closing,
                State::FinWait2 => {
                    self.send_ack(now);
                    self.finish(true);
                }
                _ => {}
            }
        }
    }

    /// Enters a range into the list of what came early.
    fn remember(&mut self, seq: u32, end: u32) {
        let (mut lo, mut hi) = (seq, end);
        self.ahead.retain(|r| {
            let apart = after(r.0, hi) || before(r.1, lo);
            if !apart {
                lo = if before(r.0, lo) { r.0 } else { lo };
                hi = if after(r.1, hi) { r.1 } else { hi };
            }
            apart
        });
        let at = self.ahead.iter().position(|r| after(r.0, lo)).unwrap_or(self.ahead.len());
        self.ahead.insert(at, (lo, hi));
        self.recent.retain(|r| before(r.0, lo) || after(r.1, hi));
        self.recent.insert(0, (lo, hi));
        self.recent.truncate(4);
    }

    /// Lets the window grow while the program keeps up with what comes.
    fn grow(&mut self) {
        if self.config.receive_buffer.is_some() || self.rcv_limit >= MOST_BUFFER {
            return;
        }
        if self.rcv_nxt.wrapping_sub(self.grow_from) as usize >= self.rcv_limit {
            self.grow_from = self.rcv_nxt;
            if self.rx.len() < self.rcv_limit / 2 && queue::TCP.pages() < queue::most_pages() / 2 {
                self.rcv_limit *= 2;
            }
        }
    }

    /// Sends the acknowledgement that is due, or sees to it that it goes out soon.
    fn acknowledge(&mut self, now: u64) {
        match self.ack_due {
            AckDue::Now => self.send_ack(now),
            AckDue::Later if self.ack_at == NEVER => self.ack_at = now + DELAY,
            _ => {}
        }
    }

    /// A program has taken `n` bytes. Tells the other side if there is much more room than it knows.
    pub fn was_read(&mut self, n: usize, now: u64) {
        if n == 0 || self.eof || !matches!(self.state, State::Established | State::FinWait1 | State::FinWait2) {
            return;
        }
        let open = self.rcv_right.wrapping_sub(self.rcv_nxt).min(i32::MAX as u32) as usize;
        let free = self.rcv_limit.saturating_sub(self.rx.len());
        if free >= 2 * open && free - open >= self.rcv_mss.min(self.rcv_limit / 2) {
            self.send_ack(now);
        }
    }

    // --- the end ------------------------------------------------------------------------------

    fn stop_timers(&mut self) {
        (self.rto_at, self.tlp_at, self.reo_at, self.probe_at) = (NEVER, NEVER, NEVER, NEVER);
        (self.ack_at, self.keep_at, self.end_at, self.cork_at) = (NEVER, NEVER, NEVER, NEVER);
    }

    /// Both sides are done. `wait`: our last acknowledgement may get lost, so it may have to be sent again.
    fn finish(&mut self, wait: bool) {
        self.state = State::Closed;
        self.stop_timers();
        self.after.gone = true;
        self.after.wait = wait;
        (self.after.read, self.after.write) = (true, true);
        self.after.news += NEWS_IN + NEWS_OUT;
    }

    /// The connection is broken.
    pub fn die(&mut self, e: Option<Errno>) {
        match self.state {
            State::Closed => return,
            State::SynSent | State::SynRcvd => ip::count(&self.ns.counts.tcp_failed),
            State::Established | State::CloseWait => ip::count(&self.ns.counts.tcp_resets),
            _ => {}
        }
        self.finish(false);
        self.after.fail = e;
        self.eof = true;
        self.tx = Queue::new(&queue::TCP);
        (self.base, self.una) = (self.nxt, self.nxt);
        self.flight.clear();
        (self.sacked, self.lost, self.again) = (0, 0, 0);
    }

    /// The program will not write any more.
    pub fn close_out(&mut self, now: u64) {
        if self.fin {
            return;
        }
        match self.state {
            State::Established => self.state = State::FinWait1,
            State::CloseWait => self.state = State::LastAck,
            State::SynRcvd => self.state = State::FinWait1,
            _ => return,
        }
        self.fin = true;
        self.after.write = true;
        self.after.news += NEWS_OUT;
        self.output(now);
    }

    // --- timers -------------------------------------------------------------------------------

    pub fn arm_keep(&mut self, now: u64) {
        let on = self.config.keep_alive && self.is_synchronized();
        self.keep_at = if on { (self.heard + self.config.keep_idle as u64 * SECOND).max(now + MS) } else { NEVER };
    }

    /// Something may be due.
    pub fn on_timer(&mut self, now: u64) {
        if self.end_at <= now {
            return self.finish(false);
        }
        if self.ack_at <= now {
            // The program did not answer quickly, so there is nothing to wait for next time.
            self.send_ack(now);
        }
        if self.cork_at <= now {
            self.uncork(now);
        }
        if self.reo_at <= now {
            self.give_up_on_late(now);
        }
        if self.tlp_at <= now {
            self.tlp_at = NEVER;
            self.probe_tail(now);
        }
        if self.rto_at <= now {
            self.on_rto(now);
        }
        if self.probe_at <= now {
            self.on_probe(now);
        }
        if self.keep_at <= now {
            self.on_keep(now);
        }
    }

    /// The other side does not answer. How long has that been so?
    pub fn has_no_patience(&self, now: u64) -> bool {
        self.config.user_timeout > 0 && now.saturating_sub(self.heard) > self.config.user_timeout as u64 * MS
    }

    /// The window has been closed for a while. The message that opens it may be lost.
    fn on_probe(&mut self, now: u64) {
        self.probe_at = NEVER;
        let limit = if self.orphan { 8 } else { 15 };
        if self.probes >= limit || self.has_no_patience(now) {
            return self.die(Some(self.soft_error.unwrap_or(Errno::ETIMEDOUT)));
        }
        let window = self.una.wrapping_add(self.wnd).wrapping_sub(self.nxt) as i32;
        let n = self.unsent().min(self.mss()).min(window.max(0) as usize);
        self.probes += 1;
        if n > 0 {
            self.send_new(n, ACK | PSH, now);
        } else {
            // An old number, to which there must be an answer.
            self.emit(self.una.wrapping_sub(1), 0, ACK, now);
        }
        self.arm(now);
    }

    /// Nothing has been heard for a long time.
    fn on_keep(&mut self, now: u64) {
        let due = self.heard + self.config.keep_idle as u64 * SECOND;
        if due > now || !self.flight.is_empty() || self.unsent() > 0 {
            self.keep_at = due.max(now + SECOND);
            return;
        }
        if self.keep_probes >= self.config.keep_count || self.keep_probes > 0 && self.has_no_patience(now) {
            self.send_reset(now);
            return self.die(Some(self.soft_error.unwrap_or(Errno::ETIMEDOUT)));
        }
        self.keep_probes += 1;
        self.emit(self.una.wrapping_sub(1), 0, ACK, now);
        self.keep_at = now + self.config.keep_interval as u64 * SECOND;
    }
}

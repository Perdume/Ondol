//! One side of a connection.
//!
//! The states, the buffers, cutting data into segments, sending them again and the congestion window are
//! smoltcp's: every connection has an interface and a socket of smoltcp's for itself, which the lock of the
//! connection covers.  They live in a small world of their own, a wire between 10.0.0.1 and 10.0.0.2, whatever
//! the real addresses are.  Here is what stands between that world and the network: numbers and windows are
//! translated, what makes no sense or is a trick does not get through, and what smoltcp leaves to others is
//! done: what counts as lost (`loss`), when to give up, whether the other side is still there.
//!
//! All of this happens with the connection locked. What concerns others, like waking somebody or leaving
//! the table, is noted in `after` and done once it is not.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

use smoltcp::iface::{self, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{self, ChecksumCapabilities, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{self as smol, CongestionControl, SocketBuffer};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};

use super::loss::{Loss, News};
use super::segment::*;
use super::sock::TcpSock;
use crate::arch::{now_ns, rand_u64};
use crate::errno::{Errno, Res};
use crate::mm::pieces::Pieces;
use crate::mm::{PAGE, frame};
use crate::net::iface::Path;
use crate::net::ip::{self, Trouble, count};
use crate::net::packet::{HANDY, be32, checksum_with, put16, put32};
use crate::mm::memcg::Payer;
use crate::net::queue::{self, Claim};
use crate::net::{End, NetNs, Packet, hash};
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

/// How long an acknowledgement waits for something that it can go along with.
const DELAY: u64 = 40 * MS;
/// How long the last bytes of a write wait for more if the program has asked for that.
const CORK: u64 = 200 * MS;
/// How long the ends of a connection that is over are remembered.
pub const WAIT: u64 = 60 * SECOND;
/// The segment size of somebody who does not name one, and the smallest that we believe.
pub const DEFAULT_MSS: u16 = 536;
const SMALLEST_MSS: usize = 48;
/// Our windows are counted in units of this many bits.
pub const SCALE: u8 = 7;
/// Acknowledgements at the beginning that do not wait.
const QUICK: u32 = 16;
/// Attempts before giving up on somebody who does not answer.
const ATTEMPTS: u32 = 15;
const ATTEMPTS_ORPHAN: u32 = 8;

const RECEIVE_BUFFER: usize = 256 << 10;
const SEND_BUFFER: usize = 128 << 10;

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

    /// How large the buffers of a new connection are: less if there is little memory, or if others have
    /// much of it already. None: there is nothing left for another one.
    pub fn buffers(&self) -> Option<(usize, usize)> {
        let (used, most) = (queue::TCP.pages(), queue::most_pages());
        let limit = match used {
            _ if used >= most => return None,
            _ if used >= most / 4 * 3 => 8 << 10,
            _ if used >= most / 2 => 32 << 10,
            _ if frame::total_pages() < (256 << 20) / PAGE => 64 << 10,
            _ => usize::MAX,
        };
        // Linux counts its own overhead, and so programs ask for twice as much as they need.
        let size = |wish: Option<usize>, usual| wish.map_or(usual, |b: usize| (b / 2).max(2048)).min(limit);
        Some((size(self.receive_buffer, RECEIVE_BUFFER), size(self.send_buffer, SEND_BUFFER)))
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

/// What `input` wants the caller to do with the segment.
#[derive(PartialEq, Eq, Debug)]
pub enum Verdict {
    Done,
    /// It belongs to no connection that we know of.
    Reset,
}

/// What a listening socket has.
pub struct Listen {
    pub backlog: usize,
    pub ready: VecDeque<Arc<TcpSock>>,
}

/// What both sides have agreed on before there was a connection here (`half`).
#[derive(Clone, Copy, Debug)]
pub struct Agreed {
    /// The first numbers of the other side and of ours.
    pub irs: u32,
    pub iss: u32,
    pub mss: u16,
    /// How many bits it shifts its windows by. None: neither side does.
    pub scale: Option<u8>,
    pub sack_ok: bool,
    /// Its clock.
    pub stamps: Option<u32>,
    /// When our answer went out, if we remember.
    pub at: Option<u64>,
    /// The window in our answer.
    pub window: u16,
}

/// smoltcp's side.
struct Engine {
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    _memory: Claim,
}

impl Engine {
    fn socket(&mut self) -> &mut smol::Socket<'static> {
        self.sockets.get_mut(self.handle)
    }
}

pub struct Tcb {
    ns: Arc<NetNs>,
    pub local: End,
    pub remote: End,
    pub path: Option<Path>,
    pub state: State,
    pub config: Config,
    payer: Payer,
    engine: Option<Box<Engine>>,
    /// The size of the buffers, and how many bits smoltcp shifts the window by.
    pub room: (usize, usize),
    shift: u8,

    // Our numbers.
    iss: u32,
    /// How much they are ahead of smoltcp's, once it has chosen some.
    delta: Option<u32>,
    pub loss: Loss,
    /// Bytes that programs have written. This and `taken` may wrap around, as the numbers do.
    written: u32,
    /// The end of the last segment that was smaller than it could have been.
    small: u32,
    /// Nothing more will be written.
    pub fin: bool,
    pub mss_peer: usize,
    pub mss_path: usize,
    /// What the other side takes: as it says it, and in bytes.
    window: u16,
    pub wnd: u32,
    /// Where it was when it said that.
    wl1: u32,
    wl2: u32,
    pub scale_out: u8,
    pub scale_in: u8,
    pub sack_ok: bool,
    pub stamps_ok: bool,
    stamp_offset: u32,
    pub stamp_recent: u32,

    // The other side's numbers.
    irs: u32,
    pub rcv_nxt: u32,
    /// The end of the window that it knows of, and what we have acknowledged.
    pub rcv_right: u32,
    rcv_acked: u32,
    taken: u32,
    /// Its FIN is there, but not all that comes before it.
    fin_at: Option<u32>,
    pub eof: bool,
    /// Bytes that somebody wanted to look at in one piece. They come before those in smoltcp's buffer.
    front: VecDeque<u8>,
    quick: u32,
    /// When a segment that cannot be right was last answered.
    odd_at: u64,
    pub heard: u64,
    /// The program has said that it will not read any more.
    pub no_more_in: bool,
    /// No descriptor is left.
    pub orphan: bool,
    /// Something will never be read: once the other side has what was written, it gets RST.
    broken_off: bool,

    // When something is to be done.
    pub probe_at: u64,
    pub keep_at: u64,
    pub end_at: u64,
    cork_at: u64,
    /// Questions without an answer: about the window, and whether anybody is there.
    pub probes: u32,
    keep_probes: u32,
    pub retries: u32,
    soft_error: Option<Errno>,

    /// What smoltcp says stays here: somebody else has said it already.
    mute: bool,
    pub listen: Option<Listen>,
    pub after: After,
    pub total_again: u32,
    pub last_sent: u64,
}

// --- the wire between smoltcp and us --------------------------------------------------------------

const OURS: IpAddress = IpAddress::v4(10, 0, 0, 1);
const THEIRS: IpAddress = IpAddress::v4(10, 0, 0, 2);
/// The header that packets have in there.
const INNER: usize = 20;
/// The longest answer without data.
const ANSWER: usize = INNER + 60;

struct Wire<'a> {
    t: &'a mut Tcb,
    input: Option<Packet>,
    now: u64,
}

struct Incoming(Packet);

/// Without a packet, only what is short can be sent.
struct Outgoing<'a> {
    t: &'a mut Tcb,
    packet: Option<Packet>,
    now: u64,
}

impl phy::RxToken for Incoming {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0.data())
    }
}

impl phy::TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        if let Some(mut p) = self.packet {
            p.truncate(len);
            let r = f(p.data_mut());
            self.t.leave(p, self.now);
            return r;
        }
        let mut b = [0; ANSWER];
        let r = f(&mut b[..len]);
        if let Some(p) = Packet::of(&b[..len]) {
            self.t.leave(p, self.now);
        }
        r
    }
}

impl phy::Device for Wire<'_> {
    type RxToken<'b>
        = Incoming
    where
        Self: 'b;
    type TxToken<'b>
        = Outgoing<'b>
    where
        Self: 'b;

    fn receive(&mut self, _: Instant) -> Option<(Incoming, Outgoing<'_>)> {
        let p = self.input.take()?;
        Some((Incoming(p), Outgoing { t: self.t, packet: None, now: self.now }))
    }

    fn transmit(&mut self, _: Instant) -> Option<Outgoing<'_>> {
        let packet = Packet::new(self.t.inner_mtu())?;
        Some(Outgoing { t: self.t, packet: Some(packet), now: self.now })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.t.inner_mtu();
        c.checksum = ChecksumCapabilities::ignored();
        c
    }
}

fn instant(ns: u64) -> Instant {
    Instant::from_micros((ns / 1000) as i64)
}

fn clock() -> u32 {
    (now_ns() / MS) as u32
}

/// A buffer of `n` bytes.
fn buffer(n: usize) -> Option<SocketBuffer<'static>> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).ok()?;
    v.resize(n, 0);
    Some(SocketBuffer::new(v))
}

/// What the clock in our segments is ahead of the machine's by. It differs from pair to pair, so that it does
/// not tell how long the machine has been running (RFC 7323, 5.4).
pub fn stamp_offset(local: End, remote: End) -> u32 {
    let [a, b] = words(local, remote);
    hash::secret(&[a, b, 1]) as u32
}

/// Both ends as numbers, for a hash.
pub fn words(local: End, remote: End) -> [u64; 2] {
    let half = |e: End| {
        let b = e.ip.octets();
        let (a, b) = (u128::from_ne_bytes(b) as u64, (u128::from_ne_bytes(b) >> 64) as u64);
        hash::secret(&[a, b, e.port as u64])
    };
    [half(local), half(remote)]
}

impl Tcb {
    pub fn new(ns: Arc<NetNs>, v6: bool, config: Config, payer: Payer, now: u64) -> Tcb {
        let nowhere = crate::net::addr::nowhere(v6);
        Tcb {
            ns,
            local: nowhere,
            remote: nowhere,
            path: None,
            state: State::Closed,
            config,
            payer,
            engine: None,
            room: (0, 0),
            shift: 0,
            iss: 0,
            delta: None,
            loss: Loss::new(0),
            written: 0,
            small: 0,
            fin: false,
            mss_peer: DEFAULT_MSS as usize,
            mss_path: DEFAULT_MSS as usize,
            window: 0,
            wnd: 0,
            wl1: 0,
            wl2: 0,
            scale_out: 0,
            scale_in: SCALE,
            sack_ok: true,
            stamps_ok: true,
            stamp_offset: 0,
            stamp_recent: 0,
            irs: 0,
            rcv_nxt: 0,
            rcv_right: 0,
            rcv_acked: 0,
            taken: 0,
            fin_at: None,
            eof: false,
            front: VecDeque::new(),
            quick: QUICK,
            odd_at: 0,
            heard: now,
            no_more_in: false,
            orphan: false,
            broken_off: false,
            probe_at: NEVER,
            keep_at: NEVER,
            end_at: NEVER,
            cork_at: NEVER,
            probes: 0,
            keep_probes: 0,
            retries: 0,
            soft_error: None,
            mute: false,
            listen: None,
            after: After::default(),
            total_again: 0,
            last_sent: 0,
        }
    }

    // --- the way ------------------------------------------------------------------------------

    fn header(&self) -> usize {
        if self.remote.ip.is_v4() { 40 } else { 60 }
    }

    /// Looks up the way, and how large segments can be on it. If that has changed, smoltcp hears of it.
    pub fn find_path(&mut self, now: u64) -> Res<()> {
        let local = Some(self.local.ip).filter(|l| !l.is_any());
        let path = self.ns.path(self.remote.ip, local)?;
        let mtu = path.mtu.min(HANDY - INNER - HEADER + self.header());
        let mss = (mtu - self.header()).min(self.config.max_segment.map_or(usize::MAX, usize::from)).max(SMALLEST_MSS);
        self.path = Some(path);
        if mss != self.mss_path {
            self.mss_path = mss;
            if let Some(mut e) = self.engine.take() {
                e.iface = self.interface(now);
                self.engine = Some(e);
            }
        }
        Ok(())
    }

    fn inner_mtu(&self) -> usize {
        INNER + HEADER + self.mss_path
    }

    /// The largest segment that we want to get. A narrow place on the way there may not be on the way back.
    fn mss_in(&self) -> u16 {
        let mtu = self.path.as_ref().map_or(0, |p| p.link.min(65535));
        mtu.saturating_sub(self.header()).min(self.config.max_segment.map_or(usize::MAX, usize::from)) as u16
    }

    /// The most data in a segment.
    pub fn mss(&self) -> usize {
        self.mss_peer.min(self.mss_path) - if self.stamps_ok { 12 } else { 0 }
    }

    fn interface(&mut self, now: u64) -> Interface {
        let mut config = iface::Config::new(HardwareAddress::Ip);
        config.random_seed = rand_u64();
        let mut i = Interface::new(config, &mut Wire { t: self, input: None, now }, instant(now));
        i.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(OURS, 24)); // there is room for two
        });
        i
    }

    /// Our clock, as the other side sees it.
    pub fn stamp(&self, now: u64) -> u32 {
        ((now / MS) as u32).wrapping_add(self.stamp_offset)
    }

    /// Gets what a connection needs.
    fn equip(&mut self, now: u64) -> Res<()> {
        let (rx, tx) = self.config.buffers().ok_or(Errno::ENOBUFS)?;
        let pages = rx.div_ceil(PAGE) + tx.div_ceil(PAGE) + 1;
        let memory = queue::TCP.claim(pages, &self.payer).ok_or(Errno::ENOBUFS)?;
        let (a, b) = (buffer(rx).ok_or(Errno::ENOBUFS)?, buffer(tx).ok_or(Errno::ENOBUFS)?);
        let mut s = smol::Socket::new(a, b);
        s.set_congestion_control(CongestionControl::Reno);
        s.set_tsval_generator(Some(clock));
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(s);
        let iface = self.interface(now);
        self.engine = Some(Box::new(Engine { iface, sockets, handle, _memory: memory }));
        self.room = (rx, tx);
        // This is how smoltcp chooses it.
        self.shift = (usize::BITS - rx.leading_zeros()).saturating_sub(16) as u8;
        self.stamp_offset = stamp_offset(self.local, self.remote);
        Ok(())
    }

    /// Begins a connection to `remote`.
    pub fn connect(&mut self, now: u64) -> Res<()> {
        self.find_path(now)?;
        self.equip(now)?;
        // A number that nobody can guess, though it grows with time for each pair (RFC 6528).
        let [a, b] = words(self.local, self.remote);
        self.iss = (hash::secret(&[a, b, 0]) as u32).wrapping_add((now >> 12) as u32);
        self.loss = Loss::new(self.iss);
        let (from, to) = (self.local.port, self.remote.port);
        if let Some(e) = &mut self.engine {
            let context = e.iface.context();
            let r = e.sockets.get_mut::<smol::Socket>(e.handle).connect(
                context,
                (THEIRS, to),
                IpListenEndpoint { addr: Some(OURS), port: from },
            );
            r.map_err(|_| Errno::EADDRNOTAVAIL)?;
        }
        self.state = State::SynSent;
        self.flush(now);
        Ok(())
    }

    /// Takes over a connection that both sides have agreed on, up to the point at which our answer to the
    /// first segment has been sent.
    pub fn adopt(&mut self, a: &Agreed, now: u64) -> Res<()> {
        self.find_path(now)?;
        self.equip(now)?;
        let port = self.local.port;
        self.iss = a.iss;
        self.loss = Loss::new(a.iss);
        let first = Segment {
            from: self.remote.port,
            to: port,
            seq: a.irs,
            ack: 0,
            flags: SYN,
            window: 0, // it is told anew at once
            options: Options {
                mss: Some(a.mss),
                scale: a.scale,
                sack_ok: a.sack_ok,
                stamps: a.stamps.map(|s| (s, 0)),
                ..Options::default()
            },
            header: 0,
            len: 0,
        };
        if let Some(e) = &mut self.engine {
            e.socket().listen(port).map_err(|_| Errno::EINVAL)?;
        }
        self.state = State::SynRcvd;
        self.negotiate(&first);
        let p = Packet::new(0).ok_or(Errno::ENOBUFS)?;
        self.feed(&first, p, now);
        self.mute = true;
        self.flush(a.at.unwrap_or(now));
        self.mute = false;
        let right = self.rcv_nxt.wrapping_add(a.window as u32);
        if after(right, self.rcv_right) {
            self.rcv_right = right;
        }
        self.delta.map(drop).ok_or(Errno::ENOBUFS)
    }

    /// Takes over what the first segment of the other side says.
    fn negotiate(&mut self, s: &Segment) {
        let o = &s.options;
        self.irs = s.seq;
        self.rcv_nxt = s.seq.wrapping_add(1);
        (self.rcv_acked, self.rcv_right) = (self.rcv_nxt, self.rcv_nxt);
        self.mss_peer = (o.mss.filter(|m| *m != 0).unwrap_or(DEFAULT_MSS) as usize).max(SMALLEST_MSS);
        self.sack_ok &= o.sack_ok;
        self.stamps_ok &= o.stamps.is_some();
        self.stamp_recent = o.stamps.map_or(0, |s| s.0);
        match o.scale {
            Some(s) => self.scale_out = s,
            None => (self.scale_out, self.scale_in, self.shift) = (0, 0, 0),
        }
        (self.window, self.wnd) = (s.window, s.window as u32); // in a SYN it is not scaled
        (self.wl1, self.wl2) = (s.seq, s.ack);
    }

    // --- what goes out ------------------------------------------------------------------------

    pub fn is_synchronized(&self) -> bool {
        !matches!(self.state, State::Closed | State::Listen | State::SynSent | State::SynRcvd)
    }

    /// May the program still write?
    pub fn is_open_out(&self) -> bool {
        matches!(self.state, State::Established | State::CloseWait) && !self.fin
    }

    fn ask<R>(&self, f: impl FnOnce(&smol::Socket<'static>) -> R) -> Option<R> {
        self.engine.as_ref().map(|e| f(e.sockets.get(e.handle)))
    }

    /// Bytes that were written and not acknowledged.
    pub fn queued(&self) -> usize {
        self.ask(|s| s.send_queue()).unwrap_or(0)
    }

    /// Bytes that were written and never sent.
    pub fn unsent(&self) -> usize {
        // A FIN that was sent counts as one more.
        (self.iss.wrapping_add(1).wrapping_add(self.written).wrapping_sub(self.loss.nxt) as i32).max(0) as usize
    }

    /// Is there enough room for a program to write?
    pub fn has_room(&self) -> bool {
        self.queued() * 3 <= self.room.1 * 2 && self.unsent() < self.config.not_sent_low as usize
    }

    /// Takes the next `n` bytes that a program writes, or as many as there is room for.
    pub fn write(&mut self, from: &mut Pieces, n: usize) -> usize {
        let Some(e) = &mut self.engine else { return 0 };
        let mut done = 0;
        // The room may be in two pieces.
        for _ in 0..2 {
            let r = e.socket().send(|b| {
                let k = b.len().min(n - done);
                from.load(&mut b[..k]);
                (k, k)
            });
            done += r.unwrap_or(0);
        }
        self.written = self.written.wrapping_add(done as u32);
        done
    }

    /// Something was written. `more`: the program says that more will follow at once.
    pub fn push(&mut self, more: bool, now: u64) {
        if more && self.unsent() < self.mss() {
            if self.cork_at == NEVER {
                self.cork_at = now + CORK;
            }
            return;
        }
        self.output(now);
    }

    /// Sends what may be sent.
    pub fn output(&mut self, now: u64) {
        self.cork_at = NEVER;
        self.flush(now);
        self.settle(now);
    }

    fn flush(&mut self, now: u64) {
        self.flush_as_of(now, now);
    }

    /// Lets smoltcp send all it wants to, as if it was `then`.
    fn flush_as_of(&mut self, then: u64, now: u64) {
        /// More segments than any buffer holds.
        const MOST: usize = 4096;
        for _ in 0..MOST {
            let Some(mut e) = self.engine.take() else { return };
            // A small segment waits as long as another small one is on its way (Minshall's version of RFC 896).
            let wait = !self.config.no_delay && after(self.small, self.loss.una);
            e.socket().set_nagle_enabled(wait);
            let Engine { iface, sockets, .. } = &mut *e;
            let r = iface.poll_egress(instant(then), &mut Wire { t: self, input: None, now }, sockets);
            self.engine = Some(e);
            if r == PollResult::None {
                break;
            }
        }
    }

    /// A packet of smoltcp's goes out into the real world.
    fn leave(&mut self, mut p: Packet, now: u64) {
        p.pull(INNER);
        let (offset, mss, shift) = (self.stamp_offset, self.mss_in(), self.shift);
        let b = p.data_mut();
        let Some(s) = Segment::parse(b) else { return };
        let delta = *self.delta.get_or_insert(self.iss.wrapping_sub(s.seq));
        let (seq, end) = (s.seq.wrapping_add(delta), s.end().wrapping_add(delta));
        put32(b, 4, seq);
        let mut window = s.window;
        if !s.has(SYN) {
            window = (((s.window as u32) << shift) >> self.scale_in) as u16;
            put16(b, 14, window);
        }
        let mut at = HEADER;
        while at < s.header {
            match b[at] {
                0 => break,
                1 => at += 1,
                kind => {
                    match kind {
                        2 => put16(b, at + 2, mss),
                        3 => b[at + 2] = SCALE,
                        8 => {
                            let own = be32(b, at + 2).wrapping_add(offset);
                            put32(b, at + 2, own);
                        }
                        _ => {}
                    }
                    at += b[at + 1].max(2) as usize;
                }
            }
        }
        if s.has(ACK) {
            let right = s.ack.wrapping_add(if s.has(SYN) { window as u32 } else { (window as u32) << self.scale_in });
            if after(right, self.rcv_right) || self.rcv_acked == self.rcv_right {
                self.rcv_right = right;
            }
            self.rcv_acked = s.ack;
            self.quick = self.quick.saturating_sub(1);
        }
        if end != seq {
            if s.len > 0 && s.len < self.mss() {
                self.small = end;
            }
            if s.len > 0 && after(end, self.loss.una.wrapping_add(self.wnd)) {
                // A byte that asks whether the window is still closed. Nothing is lost if it does not arrive.
                if after(end, self.loss.nxt) {
                    self.loss.nxt = end;
                }
            } else if self.loss.on_send(seq, end, now) {
                self.total_again += 1;
                count(&self.ns.counts.tcp_again);
            }
            self.last_sent = now;
        }
        if !self.mute {
            self.send(p);
        }
    }

    /// Sends a segment that is complete but for its checksum.
    fn send(&self, mut p: Packet) {
        let Some(path) = &self.path else { return };
        p.data_mut()[16..18].fill(0);
        if !path.local {
            let sum = checksum_with(self.local.ip, self.remote.ip, ip::TCP, p.data());
            p.data_mut()[16..18].copy_from_slice(&sum.to_ne_bytes());
        }
        count(&self.ns.counts.tcp_out);
        let s = ip::Send { dst: self.remote.ip, protocol: ip::TCP, ttl: self.config.ttl, tos: self.config.tos, whole: true };
        let _ = self.ns.send(path, &s, p);
    }

    /// Sends a segment without data that smoltcp knows nothing about.
    fn say(&self, seq: u32, flags: u8, now: u64) {
        let o = Options { stamps: self.stamps_ok.then(|| (self.stamp(now), self.stamp_recent)), ..Options::default() };
        let len = HEADER + o.len();
        let Some(mut p) = Packet::new(0) else { return };
        let b = p.push(len);
        let open = (self.rcv_right.wrapping_sub(self.rcv_nxt) as i32).max(0) as u32;
        let window = (open >> self.scale_in).min(0xffff) as u16;
        write_header(b, (self.local.port, self.remote.port), seq, self.rcv_nxt, flags, window, len);
        o.write(&mut b[HEADER..]);
        self.send(p);
    }

    /// Sends `RST`, if there is anybody to send it to.
    pub fn send_reset(&mut self, now: u64) {
        if self.is_synchronized() || self.state == State::SynRcvd {
            self.say(self.loss.nxt, RST | ACK, now);
        }
    }

    // --- what comes in ------------------------------------------------------------------------

    /// Gives a segment to smoltcp, with only those options that matter to it. `p` holds its data.
    fn feed(&mut self, s: &Segment, mut p: Packet, now: u64) {
        let syn = s.has(SYN);
        let o = Options {
            mss: s.options.mss.filter(|_| syn),
            scale: s.options.scale.filter(|_| syn),
            sack_ok: s.options.sack_ok && syn,
            stamps: s.options.stamps.filter(|_| self.stamps_ok),
            ..Options::default()
        };
        let len = HEADER + o.len();
        let h = p.push(len);
        let ack = if s.has(ACK) { s.ack.wrapping_sub(self.delta.unwrap_or(0)) } else { 0 };
        write_header(h, (self.remote.port, self.local.port), s.seq, ack, s.flags, s.window, len);
        o.write(&mut h[HEADER..]);
        let total = p.len() + INNER;
        let h = p.push(INNER);
        h[0] = 0x45;
        put16(h, 2, total as u16);
        (h[8], h[9]) = (ip::TTL, ip::TCP);
        h[12..16].copy_from_slice(&[10, 0, 0, 2]);
        h[16..20].copy_from_slice(&[10, 0, 0, 1]);
        let Some(mut e) = self.engine.take() else { return };
        let delay = if self.quick > 0 && self.config.quick_ack { None } else { Some(Duration::from_micros(DELAY / 1000)) };
        e.socket().set_ack_delay(delay);
        let Engine { iface, sockets, .. } = &mut *e;
        iface.poll_ingress_single(instant(now), &mut Wire { t: self, input: Some(p), now }, sockets);
        self.engine = Some(e);
    }

    /// The same for a segment without data, that says nothing but what is known.
    fn feed_plain(&mut self, flags: u8, now: u64) {
        let s = Segment {
            from: self.remote.port,
            to: self.local.port,
            seq: self.rcv_nxt,
            ack: self.loss.una,
            flags,
            window: self.window,
            options: Options { stamps: Some((self.stamp_recent, 0)), ..Options::default() },
            header: 0,
            len: 0,
        };
        if let Some(p) = Packet::new(0) {
            self.feed(&s, p, now);
        }
    }

    /// Answers a segment that cannot be right, but not too often: two sides that do this to each other
    /// would never stop.
    fn object(&mut self, now: u64) {
        if now - self.odd_at >= SECOND / 2 || self.odd_at == 0 {
            self.odd_at = now;
            self.say(self.loss.nxt, ACK, now);
        }
    }

    /// A segment has come for this connection. `p` holds it.
    pub fn input(&mut self, s: &Segment, p: Packet, now: u64) -> Verdict {
        let v = match self.state {
            State::Closed | State::Listen => Verdict::Reset,
            State::SynSent => self.input_first(s, p, now),
            _ => self.input_later(*s, p, now),
        };
        self.settle(now);
        v
    }

    /// The first segment of the other side, or so we hope.
    fn input_first(&mut self, s: &Segment, mut p: Packet, now: u64) -> Verdict {
        let acked = s.has(ACK);
        if acked && s.ack != self.loss.nxt {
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
        self.negotiate(s);
        self.heard = now;
        if acked {
            self.loss.on_ack(s.ack, self.echo(s, now), false, false, now);
            (self.retries, self.soft_error) = (0, None);
        } // else both sides have begun at once
        p.pull(s.header);
        p.truncate(0);
        self.feed(&Segment { flags: s.flags & (SYN | ACK), len: 0, ..*s }, p, now);
        self.flush(now);
        self.arm_keep(now);
        Verdict::Done
    }

    /// How long ago we sent what this answers, by its own account.
    fn echo(&self, s: &Segment, now: u64) -> Option<u64> {
        let (_, ours) = s.options.stamps.filter(|_| self.stamps_ok)?;
        let ago = self.stamp(now).wrapping_sub(ours);
        (ours != 0 && ago < 600_000).then_some(ago as u64 * MS)
    }

    fn input_later(&mut self, mut s: Segment, mut p: Packet, now: u64) -> Verdict {
        let right = if after(self.rcv_right, self.rcv_nxt) { self.rcv_right } else { self.rcv_nxt };
        if s.has(RST) {
            // Only the exact number will do, or anybody could guess it (RFC 5961, 3).
            if s.seq == self.rcv_nxt {
                self.die(Some(match self.state {
                    State::SynRcvd => Errno::ECONNREFUSED,
                    State::CloseWait => Errno::EPIPE,
                    _ => Errno::ECONNRESET,
                }));
            } else if after(s.seq, self.rcv_nxt) && !after(s.seq, right) {
                self.object(now);
            }
            return Verdict::Done;
        }
        if s.has(SYN) {
            if self.state != State::SynRcvd || !s.has(ACK) || s.seq.wrapping_add(1) != self.rcv_nxt {
                self.object(now); // RFC 5961, 4
                return Verdict::Done;
            }
            // Both have begun at once, and this is the answer to our half of it.
            (s.seq, s.flags) = (self.rcv_nxt, ACK);
        }
        if !s.has(ACK) {
            return Verdict::Done;
        }
        if self.state == State::SynRcvd && s.ack != self.iss.wrapping_add(1) {
            return Verdict::Reset;
        }
        self.heard = now;
        (self.keep_probes, self.probes) = (0, 0);
        let oldest = self.loss.una.wrapping_sub(self.wnd.max(65535));
        if after(s.ack, self.loss.nxt) || before(s.ack, oldest) || after(s.seq, right) {
            self.object(now); // RFC 5961, 5
            return Verdict::Done;
        }
        p.pull(s.header);
        s.flags &= ACK | FIN;
        let mut answer = false;
        if s.end() == s.seq {
            // Another segment may have overtaken it. What asks for an answer is older than that.
            answer = before(s.seq, self.rcv_acked);
            if before(s.seq, self.rcv_nxt) {
                s.seq = self.rcv_nxt;
            }
        } else if self.eof || !after(s.end(), self.rcv_nxt) {
            // Something that we have already.
            answer = true;
            p.truncate(0);
            (s.seq, s.len, s.flags) = (self.rcv_nxt, 0, ACK);
        } else if self.orphan && after(s.seq.wrapping_add(s.len as u32), self.rcv_nxt) {
            // Nobody will ever read this (RFC 9293, 3.6.1). What it acknowledges counts.
            self.broken_off = true;
            p.truncate(0);
            (s.seq, s.len, s.flags) = (self.rcv_nxt, 0, ACK);
        }
        self.take(s, p, now);
        if self.fin_at == Some(self.rcv_nxt) && !self.eof {
            self.feed_plain(ACK | FIN, now);
        }
        if answer {
            self.say(self.loss.nxt, ACK, now);
        }
        self.flush(now);
        self.look_for_loss(now);
        Verdict::Done
    }

    /// A segment that is in order as far as we can tell: does everything that follows from it.
    fn take(&mut self, mut s: Segment, p: Packet, now: u64) {
        let stamp = s.options.stamps.map(|o| o.0).filter(|_| self.stamps_ok);
        let late = stamp.is_some_and(|t| before(t, self.stamp_recent));
        if let Some(t) = stamp.filter(|_| !late) {
            self.stamp_recent = t;
        }
        // An old segment does not know how large the window is now.
        let old = late || before(s.ack, self.loss.una) || before(s.seq, self.wl1) || s.seq == self.wl1 && before(s.ack, self.wl2);
        let same = old || s.window == self.window && (s.window as u32) << self.scale_out == self.wnd;
        if old {
            s.window = self.window;
        } else {
            self.window = s.window;
            (self.wl1, self.wl2) = (s.seq, s.ack);
        }
        let empty = s.end() == s.seq;
        if before(s.ack, self.loss.una) {
            if empty {
                return;
            }
            s.ack = self.loss.una; // smoltcp would drop the data too
        }
        if s.has(FIN) && after(s.seq, self.rcv_nxt) {
            // smoltcp would forget it. Those who hear that something is missing send that again sooner.
            self.fin_at = Some(s.end().wrapping_sub(1));
            s.flags = ACK;
            if s.len == 0 {
                self.say(self.loss.nxt, ACK, now);
            }
        }
        let sacked = s.options.sacks().iter().any(|r| after(r.1, s.ack) && !after(r.1, self.loss.nxt));
        let first = self.state == State::SynRcvd;
        // The clock in the first answer has other things to tell (`half`).
        let rtt = if first { None } else { self.echo(&s, now) };
        let news = self.loss.on_ack(s.ack, rtt, empty && same, sacked, now);
        if news == News::Progress {
            (self.retries, self.soft_error) = (0, None);
        }
        self.wnd = (self.window as u32) << self.scale_out;
        if news != News::Again {
            self.feed(&s, p, now);
        }
    }

    /// Sends the first segment on the way again if others have overtaken it.
    fn look_for_loss(&mut self, now: u64) {
        if self.loss.is_overtaken(now) {
            // Three of these make smoltcp do that. The first may count as a change of the window.
            for _ in 0..4 {
                if !self.loss.head_went_at(now) {
                    self.feed_plain(ACK, now);
                    self.flush(now);
                }
            }
        }
    }

    // --- what programs read -------------------------------------------------------------------

    /// Bytes that can be read.
    pub fn readable(&self) -> usize {
        self.front.len() + self.ask(|s| s.recv_queue()).unwrap_or(0)
    }

    /// Calls `f` for bytes from the front until it has seen `n`, and lets them go.
    fn read_with(&mut self, n: usize, mut f: impl FnMut(&[u8])) -> usize {
        let mut done = 0;
        while done < n && !self.front.is_empty() {
            let (b, _) = self.front.as_slices();
            let k = b.len().min(n - done);
            f(&b[..k]);
            self.front.drain(..k);
            done += k;
        }
        if self.front.is_empty() && self.front.capacity() > 0 {
            self.front = VecDeque::new();
        }
        let Some(e) = &mut self.engine else { return done };
        let from_front = done;
        // The buffer may begin at its end and go on at its beginning.
        for _ in 0..2 {
            let r = e.socket().recv(|b| {
                let k = b.len().min(n - done);
                f(&b[..k]);
                (k, k)
            });
            done += r.unwrap_or(0);
        }
        self.taken = self.taken.wrapping_add((done - from_front) as u32);
        done
    }

    /// Moves up to `n` bytes to a program.
    pub fn read(&mut self, to: &mut Pieces, n: usize, now: u64) -> usize {
        let done = self.read_with(n, |b| to.store(b));
        self.was_read(done, now);
        done
    }

    pub fn discard(&mut self, n: usize, now: u64) -> usize {
        let done = self.read_with(n, |_| {});
        self.was_read(done, now);
        done
    }

    /// Shows up to `n` bytes, from the one at `skip` on, and keeps them.
    pub fn show(&mut self, skip: usize, to: &mut Pieces, n: usize, now: u64) -> usize {
        let most = self.readable();
        if skip + n > self.front.len() {
            // smoltcp shows only what lies in one piece.
            let more = self.ask(|s| s.recv_queue()).unwrap_or(0);
            let mut front = core::mem::take(&mut self.front);
            if front.try_reserve(more).is_ok() {
                self.read_with(more, |b| front.extend(b));
            }
            self.front = front;
            self.was_read(more, now);
        }
        let n = n.min(most.min(self.front.len()).saturating_sub(skip));
        let (a, b) = self.front.as_slices();
        let first = a.len().saturating_sub(skip).min(n);
        if first > 0 {
            to.store(&a[skip..skip + first]);
        }
        let at = (skip + first).saturating_sub(a.len());
        to.store(&b[at..at + n - first]);
        n
    }

    /// Tells the other side if there is much more room than it knows.
    fn was_read(&mut self, n: usize, now: u64) {
        if n > 0 && matches!(self.state, State::Established | State::FinWait1 | State::FinWait2) {
            self.flush(now);
        }
    }

    /// The program wants to hear from the other side as soon as possible.
    pub fn acknowledge(&mut self, now: u64) {
        self.quick = QUICK;
        self.flush_as_of(now + DELAY, now);
    }

    // --- what has changed ---------------------------------------------------------------------

    /// Looks at what smoltcp has made of it all, and notes who has to know.
    fn settle(&mut self, now: u64) {
        let Some((state, queued, queued_out)) = self.ask(|s| (s.state(), s.recv_queue(), s.send_queue())) else { return };
        if matches!(self.state, State::Closed | State::Listen) {
            return;
        }
        if self.broken_off && queued_out == 0 {
            self.send_reset(now);
            return self.die(None);
        }
        if self.state != State::SynSent || state != smol::State::SynSent {
            let eof = matches!(state, smol::State::CloseWait | smol::State::LastAck | smol::State::Closing | smol::State::TimeWait);
            self.eof |= eof;
            let nxt = self.irs.wrapping_add(1 + self.eof as u32).wrapping_add(self.taken).wrapping_add(queued as u32);
            if nxt != self.rcv_nxt {
                self.rcv_nxt = nxt;
                self.after.read = true;
                self.after.news += NEWS_IN;
            }
        }
        let new = match state {
            smol::State::SynSent => State::SynSent,
            smol::State::SynReceived => State::SynRcvd,
            smol::State::Established => State::Established,
            smol::State::FinWait1 => State::FinWait1,
            smol::State::FinWait2 => State::FinWait2,
            smol::State::CloseWait => State::CloseWait,
            smol::State::Closing => State::Closing,
            smol::State::LastAck => State::LastAck,
            smol::State::TimeWait => {
                // It has said that it is done, and must hear that we know, though it may be told once more.
                self.flush_as_of(now + DELAY, now);
                return self.finish(true);
            }
            smol::State::Closed | smol::State::Listen => return self.finish(false),
        };
        if new != self.state {
            if matches!(self.state, State::SynSent | State::SynRcvd) && !matches!(new, State::SynSent | State::SynRcvd) {
                self.after.write = true;
                self.after.news += NEWS_OUT;
            }
            if new == State::FinWait2 {
                self.after.write = true;
                if self.orphan {
                    self.end_at = now + self.config.linger2 as u64 * SECOND;
                }
            }
            self.state = new;
        }
        self.arm(now);
    }

    /// Notes whether a program can write again. `before`: whether it could.
    pub fn compare_room(&mut self, before: bool) {
        if !before && self.has_room() {
            self.after.write = true;
            self.after.news += NEWS_OUT;
        }
    }

    // --- timers -------------------------------------------------------------------------------

    /// Asks about the window as long as it is closed and there is something to send.
    fn arm(&mut self, now: u64) {
        let closed = self.wnd == 0 && self.is_synchronized() && self.queued() > 0;
        if !closed {
            self.probe_at = NEVER;
        } else if self.probe_at == NEVER {
            self.probe_at = now + self.loss.patience(self.probes);
        }
    }

    pub fn arm_keep(&mut self, now: u64) {
        let on = self.config.keep_alive && !matches!(self.state, State::Closed | State::Listen);
        self.keep_at = if on { (self.heard + self.config.keep_idle as u64 * SECOND).max(now + MS) } else { NEVER };
    }

    /// The earliest time at which something is to be done.
    pub fn deadline(&mut self, now: u64) -> u64 {
        if matches!(self.state, State::Closed | State::Listen) {
            return NEVER;
        }
        let corked = self.cork_at != NEVER;
        let smol = match &mut self.engine {
            Some(e) => e.iface.poll_at(instant(now), &e.sockets).map_or(NEVER, |t| t.total_micros() as u64 * 1000),
            None => NEVER,
        };
        // What it wants to do at once it has just tried to, so something is missing, like memory.
        let smol = if smol > now { smol } else if corked { NEVER } else { now + MS };
        let own = [self.loss.rto_at, self.loss.reo_at, self.probe_at, self.keep_at, self.end_at, self.cork_at];
        own.into_iter().fold(smol, u64::min)
    }

    /// Something may be due.
    pub fn on_timer(&mut self, now: u64) {
        if matches!(self.state, State::Closed | State::Listen) {
            return;
        }
        if self.end_at <= now {
            return self.finish(false);
        }
        if self.cork_at <= now {
            self.cork_at = NEVER;
        }
        if self.loss.reo_at <= now {
            self.look_for_loss(now);
        }
        if self.loss.rto_at <= now {
            self.on_timeout(now);
        }
        if self.probe_at <= now {
            self.on_probe(now);
        }
        if self.keep_at <= now {
            self.on_keep(now);
        }
        if self.cork_at == NEVER {
            self.flush(now);
        }
        self.settle(now);
    }

    /// The other side does not answer. How long has that been so?
    fn has_no_patience(&self, now: u64) -> bool {
        self.config.user_timeout > 0 && now.saturating_sub(self.heard) > self.config.user_timeout as u64 * MS
    }

    fn give_up(&mut self) {
        self.die(Some(self.soft_error.unwrap_or(Errno::ETIMEDOUT)));
    }

    /// No answer has come to what was sent.
    fn on_timeout(&mut self, now: u64) {
        self.loss.rto_at = NEVER;
        if self.loss.is_idle() {
            return;
        }
        let limit = match self.state {
            State::SynSent => self.config.syn_count,
            State::SynRcvd => 5,
            _ if self.orphan => ATTEMPTS_ORPHAN,
            _ => ATTEMPTS,
        };
        self.retries += 1;
        if self.retries > limit || self.has_no_patience(now) {
            return self.give_up();
        }
        // The way may have changed.
        let _ = self.find_path(now);
        if self.wnd > 0 || !self.is_synchronized() {
            self.send_again(now);
        } // else `on_probe` asks
        self.loss.on_timeout(now);
    }

    /// Makes smoltcp send again whatever is on the way.
    fn send_again(&mut self, now: u64) {
        // Its own timer is set for later than ours, and something else may be due before that.
        for _ in 0..4 {
            let Some(e) = &mut self.engine else { return };
            let Some(at) = e.iface.poll_at(instant(now), &e.sockets) else { break };
            self.flush_as_of((at.total_micros() as u64 * 1000 + 999).max(now), now);
            if self.loss.head_went_at(now) {
                return;
            }
        }
    }

    /// The window has been closed for a while. The message that opens it may be lost.
    fn on_probe(&mut self, now: u64) {
        self.probe_at = NEVER;
        if self.probes >= if self.orphan { ATTEMPTS_ORPHAN } else { ATTEMPTS } || self.has_no_patience(now) {
            return self.give_up();
        }
        self.probes += 1;
        // An old number, to which there must be an answer.
        self.say(self.loss.una.wrapping_sub(1), ACK, now);
        self.arm(now);
    }

    /// Nothing has been heard for a long time.
    fn on_keep(&mut self, now: u64) {
        let due = self.heard + self.config.keep_idle as u64 * SECOND;
        if due > now || !self.is_synchronized() || self.queued() > 0 {
            self.keep_at = due.max(now + SECOND);
            return;
        }
        if self.keep_probes >= self.config.keep_count || self.keep_probes > 0 && self.has_no_patience(now) {
            self.send_reset(now);
            return self.give_up();
        }
        self.keep_probes += 1;
        self.say(self.loss.una.wrapping_sub(1), ACK, now);
        self.keep_at = now + self.config.keep_interval as u64 * SECOND;
    }

    /// ICMP has something to say about the segment that began with `seq`.
    pub fn trouble(&mut self, seq: u32, t: Trouble, now: u64) {
        if before(seq, self.loss.una) || !before(seq, self.loss.nxt) {
            return; // anybody could say that
        }
        match t {
            Trouble::TooBig(mtu) => {
                self.ns.narrow(self.remote.ip, mtu, now);
                let had = self.mss_path;
                if self.find_path(now).is_ok() && self.mss_path < had {
                    // None of the large ones has arrived.
                    self.send_again(now);
                }
            }
            Trouble::Other => {}
            _ if matches!(self.state, State::SynSent | State::SynRcvd) => self.die(Some(t.errno())),
            _ => self.soft_error = Some(t.errno()),
        }
        self.settle(now);
    }

    // --- the end ------------------------------------------------------------------------------

    /// The program will not write any more.
    pub fn close_out(&mut self, now: u64) {
        if self.fin || !matches!(self.state, State::Established | State::CloseWait | State::SynRcvd) {
            return;
        }
        self.fin = true;
        if let Some(e) = &mut self.engine {
            e.socket().close();
        }
        self.after.write = true;
        self.after.news += NEWS_OUT;
        self.output(now);
    }

    /// The program has closed the connection without reading everything. The other side has to know that
    /// something is lost (RFC 1122, 4.2.2.13), but first it gets what was written: RST would make it
    /// forget that nothing is missing, and a packet that is lost now would never be sent again.
    pub fn break_off(&mut self, now: u64) {
        self.broken_off = true;
        self.settle(now);
    }

    /// Both sides are done. `wait`: our last acknowledgement may get lost, so it may have to be sent again.
    pub fn finish(&mut self, wait: bool) {
        self.state = State::Closed;
        self.loss.stop();
        (self.probe_at, self.keep_at, self.end_at, self.cork_at) = (NEVER, NEVER, NEVER, NEVER);
        self.after.gone = true;
        self.after.wait = wait;
        (self.after.read, self.after.write) = (true, true);
        self.after.news += NEWS_IN + NEWS_OUT;
        if self.orphan || self.ask(|s| s.recv_queue()) == Some(0) {
            self.engine = None;
        }
    }

    /// The connection is broken.
    pub fn die(&mut self, e: Option<Errno>) {
        match self.state {
            State::Closed => return,
            State::SynSent | State::SynRcvd => count(&self.ns.counts.tcp_failed),
            State::Established | State::CloseWait => count(&self.ns.counts.tcp_resets),
            _ => {}
        }
        self.finish(false);
        self.after.fail = e;
        self.eof = true;
    }
}

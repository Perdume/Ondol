//! A network for the guest that needs no rights on the host: what the guest sends ends here, and goes on through
//! ordinary sockets of this process. For the guest it looks like QEMU's network `user`:
//!
//! - It is 10.0.2.15 (by its own configuration), its router is 10.0.2.2, and 10.0.2.3 answers questions about names
//!   the way the host would.
//! - It can begin TCP connections and send UDP. Nobody can begin anything with it from outside.
//! - Addresses that only mean something on the host itself, such as 127.0.0.1, cannot be reached through any of these.
//!
//! IPv4 only. The guest is not trusted: everything that comes from it is checked, and what it can use up has a limit.

use crate::net::Wire;
use crate::virtio::lock;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddrV4, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

const ROUTER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
const NAMES: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);
/// The hardware address of both.
const OURS: [u8; 6] = [0x52, 0x55, 10, 0, 2, 2];

const ETHERNET: usize = 14;
const IP: usize = 20;
const MTU: usize = 1500;

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;

/// How many of each there may be, and how many frames may wait for the guest: datagrams have a quarter of the room.
const CONNECTIONS: usize = 512;
const FLOWS: usize = 256;
const QUESTIONS: usize = 32;
const FRAMES: usize = 1 << 14;

const STACK: usize = 128 << 10;

/// Bytes on the way in one direction of a connection.
const BUFFER: usize = 256 << 10;
const SCALE: u8 = 3;
const FIRST_WAIT: Duration = Duration::from_millis(300);
const TRIES: u32 = 10;

#[derive(Default)]
struct Inbox {
    frames: VecDeque<Vec<u8>>,
    closed: bool,
}

pub struct Share {
    me: Weak<Share>,
    inbox: Mutex<Inbox>,
    came: Condvar,
    /// The hardware address of the guest, once it has said something.
    guest: Mutex<[u8; 6]>,
    connections: Mutex<HashMap<Key, Arc<Connection>>>,
    flows: Mutex<HashMap<SocketAddrV4, Arc<Flow>>>,
    questions: AtomicUsize,
    secret: RandomState,
    began: Instant,
}

/// The guest's end and the other one.
type Key = (SocketAddrV4, SocketAddrV4);

/// A port of the guest from which it has sent datagrams, and with whom it talks from there.
struct Flow {
    socket: UdpSocket,
    peers: Mutex<HashSet<SocketAddrV4>>,
}

fn spawn(f: impl FnOnce() + Send + 'static) -> bool {
    std::thread::Builder::new().name("share".into()).stack_size(STACK).spawn(f).is_ok()
}

fn half(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn word(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn address(b: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3])
}

/// The sum of the Internet protocols, not yet folded.
fn sum(b: &[u8]) -> u32 {
    let mut pairs = b.chunks_exact(2);
    let all: u32 = pairs.by_ref().map(|p| half(p, 0) as u32).sum();
    all + pairs.remainder().first().map_or(0, |&b| (b as u32) << 8)
}

fn checksum(mut s: u32) -> [u8; 2] {
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    (!(s as u16)).to_be_bytes()
}

/// May the guest talk to it through us? Not to what only the host itself can reach.
fn is_outside(a: Ipv4Addr) -> bool {
    !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || a.is_broadcast() || a.is_link_local() || a.octets()[0] == 0)
}

impl Share {
    #[allow(clippy::new_ret_no_self)]
    pub fn new() -> Arc<Share> {
        Arc::new_cyclic(|me| Share {
            me: me.clone(),
            inbox: Mutex::default(),
            came: Condvar::new(),
            guest: Mutex::new([0xff; 6]),
            connections: Mutex::default(),
            flows: Mutex::default(),
            questions: AtomicUsize::new(0),
            secret: RandomState::new(),
            began: Instant::now(),
        })
    }

    fn is_closed(&self) -> bool {
        lock(&self.inbox).closed
    }

    fn deliver(&self, frame: Vec<u8>) {
        let mut i = lock(&self.inbox);
        if !i.closed && i.frames.len() < FRAMES {
            i.frames.push_back(frame);
            self.came.notify_one();
        }
    }

    fn is_full(&self) -> bool {
        lock(&self.inbox).frames.len() >= FRAMES / 4
    }

    /// Sends the guest what follows an IP header, in as many pieces as it takes.
    fn give(&self, protocol: u8, from: Ipv4Addr, to: Ipv4Addr, body: &[u8]) {
        let piece = (MTU - IP) & !7;
        let guest = *lock(&self.guest);
        let number = if body.len() > MTU - IP { self.secret.hash_one(self.began.elapsed()) as u16 } else { 0 };
        let mut at = 0;
        loop {
            let left = body.len() - at;
            let n = if at == 0 && left <= MTU - IP { left } else { left.min(piece) };
            let more = n < left;
            let mut f = Vec::with_capacity(ETHERNET + IP + n);
            f.extend(guest);
            f.extend(OURS);
            f.extend([8, 0]);
            f.extend([0x45, 0]);
            f.extend(((IP + n) as u16).to_be_bytes());
            f.extend(number.to_be_bytes());
            f.extend(((at / 8) as u16 | if more { 0x2000 } else { 0 }).to_be_bytes());
            f.extend([64, protocol, 0, 0]);
            f.extend(from.octets());
            f.extend(to.octets());
            let c = checksum(sum(&f[ETHERNET..]));
            f[ETHERNET + 10..ETHERNET + 12].copy_from_slice(&c);
            f.extend(&body[at..at + n]);
            self.deliver(f);
            at += n;
            if !more {
                return;
            }
        }
    }

    fn arp(&self, b: &[u8]) {
        // A question for an IPv4 address on Ethernet
        if b.len() < 28 || b[..8] != [0, 1, 8, 0, 6, 4, 0, 1] || ![ROUTER, NAMES].contains(&address(b, 24)) {
            return;
        }
        let mut f = Vec::with_capacity(42);
        f.extend(&b[8..14]);
        f.extend(OURS);
        f.extend([8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
        f.extend(OURS);
        f.extend(&b[24..28]);
        f.extend(&b[8..18]);
        self.deliver(f);
    }

    fn ip(&self, b: &[u8]) {
        if b.len() < IP || b[0] >> 4 != 4 {
            return;
        }
        let (header, total) = ((b[0] & 15) as usize * 4, half(b, 2) as usize);
        // Pieces of a larger packet are not put together here.
        if header < IP || total < header || b.len() < total || half(b, 6) & 0x3fff != 0 {
            return;
        }
        let (from, to, body) = (address(b, 12), address(b, 16), &b[header..total]);
        match b[9] {
            ICMP if (to == ROUTER || to == NAMES) && body.len() >= 8 && body[0] == 8 => {
                let mut answer = body.to_vec();
                answer[..4].fill(0);
                let c = checksum(sum(&answer));
                answer[2..4].copy_from_slice(&c);
                self.give(ICMP, to, from, &answer);
            }
            TCP => self.tcp(from, to, body),
            UDP => self.udp(from, to, body),
            _ => {}
        }
    }

    // --- datagrams ----------------------------------------------------------------------------

    fn udp(&self, from: Ipv4Addr, to: Ipv4Addr, b: &[u8]) {
        if b.len() < 8 || !(8..=b.len()).contains(&(half(b, 4) as usize)) {
            return;
        }
        let guest = SocketAddrV4::new(from, half(b, 0));
        let peer = SocketAddrV4::new(to, half(b, 2));
        let data = &b[8..half(b, 4) as usize];
        if to == NAMES && peer.port() == 53 {
            return self.question(guest, data);
        }
        if to == NAMES || to == ROUTER || !is_outside(to) {
            return;
        }
        let Some(flow) = self.flow(guest) else { return };
        let mut peers = lock(&flow.peers);
        if peers.len() >= 1024 {
            peers.clear();
        }
        peers.insert(peer);
        drop(peers);
        let _ = flow.socket.send_to(data, peer);
    }

    fn datagram(&self, from: SocketAddrV4, guest: SocketAddrV4, data: &[u8]) {
        if self.is_full() {
            return;
        }
        let mut u = Vec::with_capacity(8 + data.len());
        u.extend(from.port().to_be_bytes());
        u.extend(guest.port().to_be_bytes());
        u.extend(((8 + data.len()) as u16).to_be_bytes());
        u.extend([0, 0]);
        u.extend(data);
        let c = checksum(pseudo(*from.ip(), *guest.ip(), UDP, u.len()) + sum(&u));
        // 0 would say that there is none.
        u[6..8].copy_from_slice(if c == [0, 0] { &[0xff, 0xff] } else { &c });
        self.give(UDP, *from.ip(), *guest.ip(), &u);
    }

    fn flow(&self, guest: SocketAddrV4) -> Option<Arc<Flow>> {
        let mut flows = lock(&self.flows);
        if let Some(f) = flows.get(&guest) {
            return Some(f.clone());
        }
        if flows.len() >= FLOWS {
            return None;
        }
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        socket.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
        let flow = Arc::new(Flow { socket, peers: Mutex::default() });
        let (me, f) = (self.me.upgrade()?, flow.clone());
        if !spawn(move || me.answers(guest, &f)) {
            return None;
        }
        flows.insert(guest, flow.clone());
        Some(flow)
    }

    /// Brings back what comes for a port of the guest, until nothing has come for a while.
    fn answers(&self, guest: SocketAddrV4, flow: &Flow) {
        let mut b = vec![0; 65536];
        let mut quiet = 0;
        while quiet < 60 && !self.is_closed() {
            match flow.socket.recv_from(&mut b) {
                Ok((n, std::net::SocketAddr::V4(from))) if lock(&flow.peers).contains(&from) => {
                    quiet = 0;
                    self.datagram(from, guest, &b[..n.min(65507)]);
                }
                Ok(_) => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => quiet += 1,
                // Windows tells us here that nobody listens at a port.
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        lock(&self.flows).remove(&guest);
    }

    // --- names --------------------------------------------------------------------------------

    /// Asks the host, which may know names that no server does.
    fn question(&self, guest: SocketAddrV4, q: &[u8]) {
        let Some((name, kind, end)) = parse_question(q) else { return };
        if self.questions.fetch_add(1, SeqCst) >= QUESTIONS {
            self.questions.fetch_sub(1, SeqCst);
            return; // it will ask again
        }
        let mut answer = q[..end].to_vec();
        let Some(me) = self.me.upgrade() else { return };
        let started = spawn(move || {
            const A: u16 = 1;
            let found = (name.as_str(), 0).to_socket_addrs();
            let (code, all): (u8, Vec<Ipv4Addr>) = match found {
                Ok(all) if kind == A => (0, all.filter_map(|a| if let IpAddr::V4(a) = a.ip() { Some(a) } else { None }).take(16).collect()),
                Ok(_) => (0, Vec::new()),
                Err(e) if is_temporary(&e) => (2, Vec::new()),
                Err(_) => (3, Vec::new()),
            };
            answer[2] = 0x80 | answer[2] & 1;
            answer[3] = 0x80 | code;
            answer[4..12].copy_from_slice(&[0, 1, 0, all.len() as u8, 0, 0, 0, 0]);
            for a in all {
                answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
                answer.extend(a.octets());
            }
            me.datagram(SocketAddrV4::new(NAMES, 53), guest, &answer);
            me.questions.fetch_sub(1, SeqCst);
        });
        if !started {
            self.questions.fetch_sub(1, SeqCst);
        }
    }

    // --- connections --------------------------------------------------------------------------

    fn tcp(&self, from: Ipv4Addr, to: Ipv4Addr, b: &[u8]) {
        let Some(s) = Segment::parse(b) else { return };
        let key = (SocketAddrV4::new(from, half(b, 0)), SocketAddrV4::new(to, half(b, 2)));
        let known = lock(&self.connections).get(&key).cloned();
        if let Some(c) = known {
            return c.take(self, &s);
        }
        if s.flags & RST != 0 {
            return;
        }
        if s.flags & (SYN | ACK) != SYN || !is_outside(to) || to == ROUTER || to == NAMES {
            return self.refuse(key, &s);
        }
        let Some(me) = self.me.upgrade() else { return };
        let mut all = lock(&self.connections);
        if all.len() >= CONNECTIONS {
            drop(all);
            return self.refuse(key, &s);
        }
        let first = self.secret.hash_one((key.0, key.1, self.began.elapsed())) as u32;
        let c = Arc::new(Connection::new(key, first, &s));
        all.insert(key, c.clone());
        drop(all);
        if !spawn(move || c.run(&me)) {
            lock(&self.connections).remove(&key);
        }
    }

    fn refuse(&self, key: Key, s: &Segment) {
        let end = s.seq.wrapping_add(s.len());
        if s.flags & ACK != 0 { self.segment(key, RST, s.ack, 0, 0, &[], &[]) } else { self.segment(key, RST | ACK, 0, end, 0, &[], &[]) }
    }

    #[allow(clippy::too_many_arguments)]
    fn segment(&self, key: Key, flags: u8, seq: u32, ack: u32, window: u16, options: &[u8], data: &[u8]) {
        let (guest, peer) = key;
        let mut t = Vec::with_capacity(20 + options.len() + data.len());
        t.extend(peer.port().to_be_bytes());
        t.extend(guest.port().to_be_bytes());
        t.extend(seq.to_be_bytes());
        t.extend(ack.to_be_bytes());
        t.extend([((20 + options.len()) / 4 << 4) as u8, flags]);
        t.extend(window.to_be_bytes());
        t.extend([0; 4]);
        t.extend(options);
        t.extend(data);
        let c = checksum(pseudo(*peer.ip(), *guest.ip(), TCP, t.len()) + sum(&t));
        t[16..18].copy_from_slice(&c);
        self.give(TCP, *peer.ip(), *guest.ip(), &t);
    }
}

fn pseudo(from: Ipv4Addr, to: Ipv4Addr, protocol: u8, len: usize) -> u32 {
    sum(&from.octets()) + sum(&to.octets()) + protocol as u32 + len as u32
}

/// The name, its kind, and where the question ends.
fn parse_question(q: &[u8]) -> Option<(String, u16, usize)> {
    // One standard question
    if q.len() < 12 || q[2] & 0xf8 != 0 || half(q, 4) != 1 {
        return None;
    }
    let (mut at, mut name) = (12, String::new());
    loop {
        let n = *q.get(at)? as usize;
        at += 1;
        if n == 0 {
            break;
        }
        let label = q.get(at..at + n).filter(|_| n < 64)?;
        if !label.iter().all(|c| c.is_ascii_alphanumeric() || b"-_".contains(c)) || name.len() + n > 253 {
            return None;
        }
        name.extend(label.iter().map(|&c| c as char));
        name.push('.');
        at += n;
    }
    // The dot at the end says that nothing is to be added, but not all hosts know what it means.
    name.pop();
    (q.len() >= at + 4 && !name.is_empty()).then(|| (name, half(q, at), at + 4))
}

/// The host could not find out, which is not the same as that there is no such name.
fn is_temporary(e: &io::Error) -> bool {
    const TRY_AGAIN: i32 = 11002; // Windows
    e.raw_os_error() == Some(TRY_AGAIN) || e.to_string().contains("Temporary failure")
}

impl Wire for Share {
    fn send(&self, f: &[u8]) {
        if f.len() < ETHERNET {
            return;
        }
        *lock(&self.guest) = f[6..12].try_into().unwrap();
        match half(f, 12) {
            0x0800 => self.ip(&f[ETHERNET..]),
            0x0806 => self.arp(&f[ETHERNET..]),
            _ => {}
        }
    }

    fn receive(&self, to: &mut [u8]) -> io::Result<usize> {
        let mut i = lock(&self.inbox);
        loop {
            if i.closed {
                return Ok(0);
            }
            if let Some(f) = i.frames.pop_front() {
                let n = f.len().min(to.len());
                to[..n].copy_from_slice(&f[..n]);
                return Ok(n);
            }
            i = self.came.wait(i).unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn close(&self) {
        lock(&self.inbox).closed = true;
        self.came.notify_all();
        let all: Vec<_> = lock(&self.connections).drain().map(|(_, c)| c).collect();
        all.iter().for_each(|c| c.end());
    }
}

const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 16;

struct Segment<'a> {
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    /// From the options of a SYN
    largest: usize,
    scale: Option<u8>,
    data: &'a [u8],
}

impl Segment<'_> {
    fn parse(b: &[u8]) -> Option<Segment<'_>> {
        let header = (*b.get(12)? >> 4) as usize * 4;
        if header < 20 || b.len() < header {
            return None;
        }
        let mut s = Segment { seq: word(b, 4), ack: word(b, 8), flags: b[13], window: half(b, 14), largest: 536, scale: None, data: &b[header..] };
        let mut o = &b[20..header];
        while let Some(&kind) = o.first() {
            let n = match kind {
                0 => break,
                1 => 1,
                _ => *o.get(1)? as usize,
            };
            match (kind, o.get(..n)?) {
                (1, _) => {}
                (2, [_, _, a, b]) => s.largest = u16::from_be_bytes([*a, *b]) as usize,
                (3, [_, _, v]) => s.scale = Some((*v).min(14)),
                (_, v) if v.len() < 2 => return None,
                _ => {}
            }
            o = &o[n..];
        }
        Some(s)
    }

    /// How far it goes in the numbers of its sender.
    fn len(&self) -> u32 {
        self.data.len() as u32 + (self.flags & SYN != 0) as u32 + (self.flags & FIN != 0) as u32
    }
}

/// A connection of the guest that ends here, and is continued by one of the host. The way to the guest loses nothing,
/// but the guest may, so what it does not confirm is sent again.
struct Connection {
    key: Key,
    state: Mutex<State>,
    changed: Condvar,
}

struct State {
    /// None until the other side has answered.
    host: Option<Arc<TcpStream>>,
    /// The guest has confirmed our SYN.
    open: bool,
    over: bool,

    /// To the guest: the number of the first byte in `out`, how many of these have been sent, and how many may be.
    first: u32,
    out: VecDeque<u8>,
    sent: usize,
    window: usize,
    scale: Option<u8>,
    largest: usize,
    /// The other side has nothing more to say, and the guest has been told, and has confirmed it.
    ended: bool,
    told: bool,
    confirmed: bool,
    repeats: u32,
    waits_since: Instant,
    tries: u32,

    /// From the guest: the number of the byte that comes next, and what the host has not taken yet.
    next: u32,
    from_guest: VecDeque<u8>,
    promised: usize,
    guest_ended: bool,
    passed_on: bool,
}

impl State {
    fn room(&self) -> usize {
        BUFFER - self.from_guest.len()
    }

    /// The number after all that has been sent.
    fn sent_to(&self) -> u32 {
        self.first.wrapping_add((self.sent + self.told as usize) as u32)
    }

    fn waits_for_guest(&self) -> bool {
        !self.open || !self.out.is_empty() || self.told && !self.confirmed
    }
}

impl Connection {
    fn new(key: Key, first: u32, syn: &Segment) -> Connection {
        let state = State {
            host: None,
            open: false,
            over: false,
            first: first.wrapping_add(1),
            out: VecDeque::new(),
            sent: 0,
            window: syn.window as usize,
            scale: syn.scale,
            largest: syn.largest.clamp(64, MTU - IP - 20),
            ended: false,
            told: false,
            confirmed: false,
            repeats: 0,
            waits_since: Instant::now(),
            tries: 0,
            next: syn.seq.wrapping_add(1),
            from_guest: VecDeque::new(),
            promised: BUFFER,
            guest_ended: false,
            passed_on: false,
        };
        Connection { key, state: Mutex::new(state), changed: Condvar::new() }
    }

    fn end(&self) {
        let mut s = lock(&self.state);
        s.over = true;
        if let Some(h) = &s.host {
            let _ = h.shutdown(Shutdown::Both);
        }
        self.changed.notify_all();
    }

    fn say(&self, net: &Share, s: &mut State, flags: u8, seq: u32, data: &[u8]) {
        s.promised = s.room();
        let shift = if s.scale.is_some() { SCALE } else { 0 };
        let window = (s.promised >> shift).min(0xffff) as u16;
        net.segment(self.key, flags | ACK, seq, s.next, window, &[], data);
    }

    fn welcome(&self, net: &Share, s: &State) {
        let mut options = vec![2, 4];
        options.extend(((MTU - IP - 20) as u16).to_be_bytes());
        if s.scale.is_some() {
            options.extend([1, 3, 3, SCALE]);
        }
        // The window in a SYN is never scaled.
        net.segment(self.key, SYN | ACK, s.first.wrapping_sub(1), s.next, 0xffff, &options, &[]);
    }

    fn reset(&self, net: &Share, s: &State) {
        net.segment(self.key, RST | ACK, s.sent_to(), s.next, 0, &[], &[]);
    }

    fn fail(&self, net: &Share, s: &mut State) {
        self.reset(net, s);
        s.over = true;
        if let Some(h) = &s.host {
            let _ = h.shutdown(Shutdown::Both);
        }
        self.changed.notify_all();
    }

    /// Sends what the guest has room for.
    fn pump(&self, net: &Share, s: &mut State) {
        if !s.open || s.over {
            return;
        }
        while s.sent < s.out.len() && s.sent < s.window {
            let n = (s.out.len() - s.sent).min(s.window - s.sent).min(s.largest);
            let data: Vec<u8> = s.out.range(s.sent..s.sent + n).copied().collect();
            let seq = s.first.wrapping_add(s.sent as u32);
            if s.sent == 0 {
                s.waits_since = Instant::now();
            }
            s.sent += n;
            let flags = if s.sent == s.out.len() { PSH } else { 0 };
            self.say(net, s, flags, seq, &data);
        }
        if s.ended && !s.told && !s.confirmed && s.sent == s.out.len() {
            let seq = s.sent_to();
            s.told = true;
            s.waits_since = Instant::now();
            self.say(net, s, FIN, seq, &[]);
        }
    }

    /// Begins again with the first byte that the guest has not confirmed.
    fn repeat(&self, net: &Share, s: &mut State) {
        // What it says about bytes that it has twice is no sign of a loss.
        s.repeats = u32::MAX / 2;
        s.waits_since = Instant::now();
        if !s.open {
            return self.welcome(net, s);
        }
        s.sent = 0;
        s.told = false;
        if s.window == 0 && !s.out.is_empty() {
            // Is there really no room, or has the news of it been lost?
            let seq = s.first;
            let b = s.out[0];
            self.say(net, s, 0, seq, &[b]);
            s.sent = 0;
        }
        self.pump(net, s);
    }

    /// Something has come from the guest.
    fn take(&self, net: &Share, g: &Segment) {
        let mut guard = lock(&self.state);
        let s = &mut *guard;
        if s.over {
            return;
        }
        if g.flags & RST != 0 {
            // A stranger inside the guest cannot be told from the program, so the number has to be right.
            if g.seq == s.next || !s.open {
                drop(guard);
                self.end();
            }
            return;
        }
        if s.host.is_none() {
            return; // the same SYN once more
        }
        if g.flags & SYN != 0 {
            return if s.open { let seq = s.sent_to(); self.say(net, s, 0, seq, &[]) } else { self.welcome(net, s) };
        }
        if g.flags & ACK == 0 {
            return;
        }
        // What has been confirmed: after a repetition also what had been sent before it.
        let most = s.out.len() as u32 + (s.ended && !s.confirmed) as u32;
        let news = g.ack.wrapping_sub(s.first);
        if news <= most {
            s.open = true;
            let window = (g.window as usize) << s.scale.unwrap_or(0);
            let bytes = (news as usize).min(s.out.len());
            if news > 0 {
                (s.tries, s.repeats, s.waits_since) = (0, 0, Instant::now());
                s.out.drain(..bytes);
                s.first = s.first.wrapping_add(bytes as u32);
                s.sent = s.sent.saturating_sub(bytes);
                if news as usize > bytes {
                    // The number of our end is in `first` now.
                    (s.told, s.confirmed) = (false, true);
                    s.first = s.first.wrapping_add(1);
                }
            } else if g.len() == 0 && window == s.window && s.sent > 0 {
                s.repeats += 1;
            } else if window > s.window {
                s.tries = 0;
            }
            s.window = window;
            if s.repeats == 3 && !s.out.is_empty() {
                let n = s.sent.min(s.largest).min(s.out.len());
                let (seq, data) = (s.first, s.out.range(..n).copied().collect::<Vec<u8>>());
                self.say(net, s, 0, seq, &data);
            }
        } else if s.open && (news as i32) > 0 {
            // It confirms what has never been.
            let seq = s.sent_to();
            return self.say(net, s, 0, seq, &[]);
        }
        if g.len() > 0 {
            // Only what comes in order counts. The rest is sent again soon enough.
            let old = s.next.wrapping_sub(g.seq);
            if old as usize <= g.data.len() && !s.guest_ended {
                let new = &g.data[old as usize..];
                let n = new.len().min(s.room());
                s.from_guest.extend(&new[..n]);
                s.next = s.next.wrapping_add(n as u32);
                if g.flags & FIN != 0 && n == new.len() {
                    s.guest_ended = true;
                    s.next = s.next.wrapping_add(1);
                }
            }
            let seq = s.sent_to();
            self.say(net, s, 0, seq, &[]);
        }
        self.pump(net, s);
        self.changed.notify_all();
    }

    /// Everything about a connection from its beginning to its end.
    fn run(self: Arc<Self>, net: &Arc<Share>) {
        let host = TcpStream::connect_timeout(&self.key.1.into(), Duration::from_secs(30));
        let host = match host {
            Ok(h) => Arc::new(h),
            Err(e) => {
                // Without an answer the guest goes on asking until it has had enough itself.
                if e.kind() != ErrorKind::TimedOut {
                    self.reset(net, &lock(&self.state));
                }
                return self.forget(net);
            }
        };
        let _ = host.set_nodelay(true);
        let _ = host.set_write_timeout(Some(Duration::from_millis(500)));
        {
            let mut s = lock(&self.state);
            if s.over || net.is_closed() {
                drop(s);
                return self.forget(net);
            }
            s.host = Some(host.clone());
            s.waits_since = Instant::now();
            self.welcome(net, &s);
        }
        let (me, there, from) = (self.clone(), net.clone(), host.clone());
        let writes = std::thread::Builder::new().name("share".into()).stack_size(STACK).spawn(move || me.to_host(&there, &from));
        if let Ok(t) = writes {
            self.to_guest(net, &host);
            let _ = t.join();
        }
        {
            // The guest gets the rest, also if it is slow.
            let mut s = lock(&self.state);
            while !s.over && !(s.confirmed && s.passed_on) {
                s = self.pause(net, s);
            }
        }
        // For a moment there may still be questions about it.
        std::thread::sleep(Duration::from_millis(500));
        self.end();
        self.forget(net);
    }

    fn forget(&self, net: &Share) {
        lock(&net.connections).remove(&self.key);
    }

    /// Waits until something has changed, but looks after what the guest has not confirmed.
    fn pause<'a>(&self, net: &Share, s: std::sync::MutexGuard<'a, State>) -> std::sync::MutexGuard<'a, State> {
        let (mut s, _) = self.changed.wait_timeout(s, Duration::from_millis(100)).unwrap_or_else(PoisonError::into_inner);
        if !s.over && s.waits_for_guest() && s.waits_since.elapsed() > FIRST_WAIT * (1 << s.tries.min(6)) {
            s.tries += 1;
            if s.tries > TRIES {
                self.fail(net, &mut s);
            } else {
                self.repeat(net, &mut s);
            }
        }
        s
    }

    /// Reads from the host's side as long as the guest keeps up.
    fn to_guest(&self, net: &Share, mut host: &TcpStream) {
        let mut b = vec![0; 32 << 10];
        loop {
            {
                let s = lock(&self.state);
                if s.over {
                    return;
                }
                if s.out.len() + b.len() > BUFFER {
                    drop(self.pause(net, s));
                    continue;
                }
            }
            let r = host.read(&mut b);
            let mut s = lock(&self.state);
            if s.over {
                return;
            }
            match r {
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => {
                    self.fail(net, &mut s);
                    return;
                }
                Ok(n) => {
                    s.out.extend(&b[..n]);
                    s.ended = n == 0;
                    self.pump(net, &mut s);
                    if n == 0 {
                        return;
                    }
                }
            }
        }
    }

    /// Writes to the host's side, and does what has to be done from time to time.
    fn to_host(&self, net: &Share, mut host: &TcpStream) {
        loop {
            let mut s = lock(&self.state);
            while s.from_guest.is_empty() && !s.over && !(s.guest_ended && !s.passed_on) {
                if s.passed_on && s.ended {
                    return;
                }
                s = self.pause(net, s);
            }
            if s.over {
                return;
            }
            if s.from_guest.is_empty() {
                s.passed_on = true;
                let _ = host.shutdown(Shutdown::Write);
                continue;
            }
            let n = s.from_guest.len().min(64 << 10);
            let b: Vec<u8> = s.from_guest.range(..n).copied().collect();
            drop(s);
            let r = host.write(&b);
            let mut s = lock(&self.state);
            let n = match r {
                Ok(n) => n,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                    drop(self.pause(net, s));
                    continue;
                }
                Err(_) if s.over => return,
                Err(_) => return self.fail(net, &mut s),
            };
            s.from_guest.drain(..n);
            // The guest waits for room if it knows of too little.
            if s.promised < BUFFER / 4 && s.room() >= BUFFER / 2 && !s.over {
                let seq = s.sent_to();
                self.say(net, &mut s, 0, seq, &[]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Frames that are nearly right, with lengths and flags that are not. Nothing leaves this process: they are for
    /// addresses that we answer for ourselves, or refuse.
    #[test]
    fn no_frame_from_the_guest_does_any_harm() {
        let net = Share::new();
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut random = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 20) as usize % n
        };
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let host = Arc::new(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
        host.set_nonblocking(true).unwrap();
        let guest = SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 15), 1000);
        let key = (guest, SocketAddrV4::new(ROUTER, 80));
        let mut to = [0; 1600];
        for round in 0..300_000 {
            if round % 50 == 0 {
                let syn = Segment { seq: random(1 << 32) as u32, ack: 0, flags: SYN, window: 5000, largest: 1460, scale: Some(7), data: &[] };
                let c = Connection::new(key, random(1 << 32) as u32, &syn);
                {
                    let mut s = lock(&c.state);
                    s.host = Some(host.clone());
                    s.out.extend(vec![7; random(9000)]);
                    s.ended = random(2) == 0;
                }
                lock(&net.connections).insert(key, Arc::new(c));
            }
            let (first, next) = {
                let all = lock(&net.connections);
                let s = lock(&all[&key].state);
                (s.first, s.next)
            };
            let body = random(120);
            let mut f = vec![0; 14 + 20 + 20 + body];
            f.iter_mut().for_each(|b| *b = random(256) as u8);
            f[12..14].copy_from_slice(if random(20) == 0 { &[8, 6] } else { &[8, 0] });
            f[14] = 0x45;
            f[16..18].copy_from_slice(&((40 + body) as u16).to_be_bytes());
            f[20..22].fill(0);
            f[23] = [TCP, TCP, TCP, UDP, ICMP][random(5)];
            f[26..30].copy_from_slice(&guest.ip().octets());
            f[30..34].copy_from_slice(&[ROUTER, NAMES, Ipv4Addr::LOCALHOST][random(8).min(5) / 2].octets());
            f[34..38].copy_from_slice(&[3, 232, 0, 80]);
            if f[23] == TCP {
                f[38..42].copy_from_slice(&next.wrapping_sub(random(4) as u32 * 30).to_be_bytes());
                f[42..46].copy_from_slice(&first.wrapping_add(random(5) as u32 * 700).to_be_bytes());
                f[46] = (5 + random(3) as u8 * (random(2) as u8)) << 4;
                f[47] = if random(8) == 0 { random(256) as u8 } else { ACK | random(2) as u8 };
            }
            for _ in 0..random(3) {
                let at = random(f.len());
                f[at] = random(256) as u8;
                // but never on its way to somebody else
                f[30..33].copy_from_slice(&[10, 0, 2]);
                f[33] = 2 + f[33] % 2;
            }
            f.truncate(if random(10) == 0 { random(f.len()) } else { f.len() });
            net.send(&f);
            while !lock(&net.inbox).frames.is_empty() {
                assert!(net.receive(&mut to).unwrap() <= ETHERNET + MTU);
            }
        }
    }

    #[test]
    fn a_question_is_read_to_its_end_and_not_further() {
        let mut q = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend(b"\x03www\x05ondol\x04test\0\0\x01\0\x01rest");
        assert_eq!(parse_question(&q), Some(("www.ondol.test".into(), 1, q.len() - 4)));
        for n in 0..q.len() - 4 {
            assert_eq!(parse_question(&q[..n]), None);
        }
    }
}

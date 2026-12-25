//! The network: sockets, TCP, UDP, ICMP, IPv4 (and IPv6 within this machine), ARP. docs/NET.md has
//! the whole picture.
//!
//! Every packet that arrives, from outside or from this machine, goes through one queue, the lane,
//! and one CPU at a time works on it.  Whoever puts something there calls `run` once it holds no
//! lock, so mostly a packet is dealt with by the CPU that sent it, before the call that sent it
//! returns.  What the timers do, and what is left when a CPU has done its share, is up to the
//! kernel's network task.

mod addr;
mod arp;
mod iface;
mod ip;
mod options;
mod packet;
mod queue;
mod show;
pub mod socket;
mod tcp;
mod udp;
mod unix;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub use addr::{AF_UNIX, End, Ip};
pub use packet::Packet;
pub use options::LARGEST_BUFFER;
pub use show::{NetFile, PORTS, text};
pub use socket::{Message, SockFile, socket, socketpair};
pub use tcp::MOST_WAITING;
pub use udp::card_moved;
pub use unix::UnixSlot;

use crate::arch::now_ns;
use crate::sched;
use crate::sync::{KCell, Once, WaitQueue};

/// A network card.
pub trait Nic: Send + Sync {
    fn mac(&self) -> [u8; 6];
    fn mtu(&self) -> usize {
        1500
    }
    /// Sends a frame, now or as soon as there is room. False if it was dropped.
    fn send(&self, frame: &Packet) -> bool;
    /// How many frames wait for room.
    fn backlog(&self) -> usize;
    /// The next frame that has come in.
    fn receive(&self) -> Option<Packet>;
}

/// Everything about the network that a network namespace has for itself.
pub struct NetNs {
    ifaces: KCell<iface::Ifaces>,
    neighbours: KCell<arp::Table>,
    fragments: KCell<ip::Fragments>,
    tcp: KCell<tcp::Table>,
    udp: KCell<udp::Table>,
    unix: KCell<unix::Names>,
    counts: ip::Counts,
}

static HOST: Once<Arc<NetNs>> = Once::new();

impl NetNs {
    fn new() -> NetNs {
        NetNs {
            ifaces: KCell::new(iface::Ifaces::new()),
            neighbours: KCell::default(),
            fragments: KCell::default(),
            tcp: KCell::default(),
            udp: KCell::default(),
            unix: KCell::default(),
            counts: ip::Counts::default(),
        }
    }
}

/// The namespace of the running process.
pub fn current_ns() -> Arc<NetNs> {
    HOST.clone()
}

struct Arrived {
    ns: Arc<NetNs>,
    /// The number of the interface it came in through.
    iface: u32,
    packet: Packet,
}

/// What the lane holds at most. Beyond that packets are lost, as on any network.
const LANE: usize = 4096;
/// Packets that one CPU works on before it lets somebody else do the rest.
const SHARE: usize = 256;

static ARRIVED: KCell<VecDeque<Arrived>> = KCell::new(VecDeque::new());
static BUSY: AtomicBool = AtomicBool::new(false);

/// Puts a packet into the lane. The caller, or somebody it returns to, has to call `run`.
fn arrive(ns: &Arc<NetNs>, iface: u32, packet: Packet) -> bool {
    let a = Arrived { ns: ns.clone(), iface, packet };
    let lost = ARRIVED.with(|q| {
        if q.len() < LANE && q.try_reserve(1).is_ok() {
            q.push_back(a);
            return None;
        }
        Some(a)
    });
    lost.is_none()
}

/// Works on what is in the lane, unless another CPU does. No lock may be held.
pub fn run() {
    loop {
        if ARRIVED.with(|q| q.is_empty()) || BUSY.swap(true, Ordering::SeqCst) {
            return; // whoever is busy looks again before it leaves
        }
        let mut n = 0;
        while n < SHARE
            && let Some(a) = ARRIVED.with(|q| q.pop_front())
        {
            a.ns.receive(a.iface, a.packet);
            n += 1;
        }
        BUSY.swap(false, Ordering::SeqCst);
        if n == SHARE {
            HELP.store(true, Ordering::SeqCst);
            WORK.wake_all();
            return;
        }
    }
}

/// The network task sleeps here.
static WORK: WaitQueue = WaitQueue::new();
/// There is something in the lane or in the card that nobody works on.
static HELP: AtomicBool = AtomicBool::new(false);
/// When the network task wants to wake up at the latest.
static WAKE_AT: AtomicU64 = AtomicU64::new(0);

/// The interface of the card.
static CARD: Once<(Arc<dyn Nic>, u32)> = Once::new();

/// Takes frames out of the card and works on them. Runs in its interrupt, too.
fn drain() {
    let Some((nic, iface)) = CARD.get() else { return };
    let mut n = 0;
    while n < SHARE
        && let Some(p) = nic.receive()
    {
        arrive(&HOST, *iface, p);
        n += 1;
    }
    run();
    if n == SHARE {
        HELP.store(true, Ordering::SeqCst);
        WORK.wake_all();
    }
}

/// The card has something for us.
pub fn interrupt() {
    drain();
}

/// A timer has been set that may be due before the network task wakes up.
fn wake_by(at: u64) {
    if at < WAKE_AT.load(Ordering::SeqCst) {
        WORK.wake_all();
    }
}

/// Timers, and the packets that are left over.
fn work() -> ! {
    loop {
        HELP.store(false, Ordering::SeqCst);
        drain();
        let now = now_ns();
        let next = [tcp::timers(now), arp::timers(&HOST, now), ip::timers(&HOST, now)].into_iter().min().unwrap_or(u64::MAX);
        run();
        WAKE_AT.store(next, Ordering::SeqCst);
        // Somebody may have set an earlier one before it could see that.
        let sooner = || HELP.load(Ordering::SeqCst) || tcp::next_timer() < next || arp::next_timer() < next;
        let _ = WORK.wait_until(false, Some(next), || sooner().then_some(()));
        WAKE_AT.store(0, Ordering::SeqCst);
        sched::breathe();
    }
}

pub fn init() {
    HOST.set(Arc::new(NetNs::new()));
    if let Some(nic) = crate::drivers::network_card() {
        let index = HOST.ifaces.with(|i| i.add_card(nic.clone()));
        CARD.set((nic, index));
    }
    sched::spawn_kernel(|| work());
}

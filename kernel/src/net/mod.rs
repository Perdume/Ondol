//! The network: sockets, TCP, UDP, ICMP, IPv4 and IPv6. docs/NET.md has the whole picture.
//!
//! Every packet that arrives in a network namespace, from outside, from another namespace or from
//! itself, goes through one queue, its lane, and one CPU at a time works on it.  Whoever puts something
//! there calls `run` once it holds no lock, so mostly a packet is dealt with by the CPU that sent it,
//! before the call that sent it returns.  What the timers do, and what is left when a CPU has done its
//! share, is up to the kernel's network task.  Namespaces share no lock, so none waits for another.

mod addr;
mod hash;
mod iface;
mod ip;
mod neighbour;
mod options;
mod packet;
mod pmtu;
mod queue;
mod show;
pub mod socket;
mod tcp;
#[cfg(feature = "selftest")]
mod test;
mod udp;
mod unix;

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub use addr::{AF_UNIX, End, Ip};
pub use packet::Packet;
pub use options::LARGEST_BUFFER;
pub use show::{IfaceFile, NetFile, PORTS, iface_text, ifaces, text};
pub use socket::{Message, SockFile, socket, socketpair};
pub use ip::{MOST_INCOMPLETE, PATIENCE as PIECES_WAIT, PIECES};
pub use queue::most_pages;
pub use tcp::{MOST_HALF, MOST_WAITING};
#[cfg(feature = "selftest")]
pub use test::run_all as selftest;
pub use udp::card_moved;
pub use unix::UnixSlot;

use crate::arch::now_ns;
use crate::errno::Res;
use crate::mm::memcg::Charge;
use crate::proc::{self, ns::fresh_number};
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
    neighbours: KCell<neighbour::Table>,
    fragments: KCell<ip::Fragments>,
    tcp: KCell<tcp::Table>,
    udp: KCell<udp::Table>,
    unix: KCell<unix::Names>,
    pmtu: KCell<pmtu::Table>,
    /// Handshakes under way.
    half: KCell<tcp::Halves>,
    counts: ip::Counts,
    /// Since when, and how many ICMP messages may be sent until a second later.
    complaints: KCell<(u64, u64)>,

    /// What has arrived: the number of the interface that it came in through, and the packet.
    lane: KCell<VecDeque<(u32, Packet)>>,
    /// Somebody works on the lane.
    busy: AtomicBool,
    /// Namespaces into whose lanes somebody has put something from here.
    touched: KCell<Vec<Arc<NetNs>>>,

    /// Connections by the time at which they want to be looked at.
    timers: KCell<tcp::Timers>,
    /// When something is to be done about the ends of connections, handshakes, neighbours and pieces.
    next_wait: AtomicU64,
    next_half: AtomicU64,
    next_neighbour: AtomicU64,
    next_piece: AtomicU64,

    /// For /proc/PID/ns/net.
    pub number: u64,
    _charge: Charge,
}

/// All of them, for the network task.
static ALL: KCell<Vec<Weak<NetNs>>> = KCell::new(Vec::new());

static HOST: Once<Arc<NetNs>> = Once::new();

impl NetNs {
    /// Only with a loopback interface, which is down.
    pub fn new() -> Res<Arc<NetNs>> {
        Ok(NetNs::make(Charge::object::<NetNs>(0)?))
    }

    fn make(_charge: Charge) -> Arc<NetNs> {
        let never = || AtomicU64::new(u64::MAX);
        let ns = Arc::new(NetNs {
            ifaces: KCell::new(iface::Ifaces::new()),
            neighbours: KCell::default(),
            fragments: KCell::default(),
            tcp: KCell::default(),
            udp: KCell::default(),
            unix: KCell::default(),
            pmtu: KCell::default(),
            half: KCell::default(),
            counts: ip::Counts::default(),
            complaints: KCell::default(),
            lane: KCell::default(),
            busy: AtomicBool::new(false),
            touched: KCell::default(),
            timers: KCell::default(),
            next_wait: never(),
            next_half: never(),
            next_neighbour: never(),
            next_piece: never(),
            number: fresh_number(),
            _charge,
        });
        ALL.with(|l| {
            l.retain(|w| w.strong_count() > 0);
            l.push(Arc::downgrade(&ns));
        });
        ns
    }

    /// Something is to be done at `at`, by those who look at `next`.
    fn wake_by(&self, at: u64, next: &AtomicU64) {
        next.fetch_min(at, Ordering::SeqCst);
        wake_by(at);
    }
}

/// The first namespace, which has the card.
pub fn host() -> Arc<NetNs> {
    HOST.clone()
}

/// The namespace of the running process.
pub fn current_ns() -> Arc<NetNs> {
    proc::current().spaces().net
}

/// What a lane holds at most. Beyond that packets are lost, as on any network.
const LANE: usize = 4096;
/// Packets that one CPU works on before it lets somebody else do the rest.
const SHARE: usize = 256;

impl NetNs {
    /// Puts a packet into the lane. The caller, or somebody it returns to, has to call `run`.
    fn arrive(&self, iface: u32, packet: Packet) -> bool {
        let lost = self.lane.with(|q| {
            if q.len() < LANE && q.try_reserve(1).is_ok() {
                q.push_back((iface, packet));
                return None;
            }
            Some(packet)
        });
        lost.is_none()
    }

    /// Works on what is in the lane, unless another CPU does. False if it has done its share.
    fn work(self: &Arc<NetNs>) -> bool {
        loop {
            if self.lane.with(|q| q.is_empty()) || self.busy.swap(true, Ordering::SeqCst) {
                return true; // whoever is busy looks again before it leaves
            }
            let mut n = 0;
            while n < SHARE
                && let Some((iface, packet)) = self.lane.with(|q| q.pop_front())
            {
                self.receive(iface, packet);
                n += 1;
            }
            self.busy.swap(false, Ordering::SeqCst);
            if n == SHARE {
                return false;
            }
        }
    }
}

/// Works on the lane of `ns`, and on those into which that has put something. No lock may be held.
pub fn run(ns: &Arc<NetNs>) {
    /// So many namespaces after one another; two may have a lot to say to each other.
    const TURNS: usize = 16;
    let mut done = ns.work();
    let mut touched = ns.touched.with(core::mem::take);
    for _ in 0..TURNS {
        let Some(other) = touched.pop() else { break };
        done &= other.work();
        touched.extend(other.touched.with(core::mem::take));
    }
    if !done || !touched.is_empty() {
        help();
    }
}

/// Leaves something for the network task to do.
fn help() {
    HELP.store(true, Ordering::SeqCst);
    WORK.wake_all();
}

/// The network task sleeps here.
static WORK: WaitQueue = WaitQueue::new();
/// There is something in a lane or in the card that nobody works on.
static HELP: AtomicBool = AtomicBool::new(false);
/// When the network task wants to wake up at the latest, and the earliest timer that was set since it has
/// looked at them.
static WAKE_AT: AtomicU64 = AtomicU64::new(0);
static SOONER: AtomicU64 = AtomicU64::new(u64::MAX);

/// The interface of the card.
static CARD: Once<(Arc<dyn Nic>, u32)> = Once::new();

/// Takes frames out of the card and works on them. Runs in its interrupt, too.
fn drain() {
    let Some((nic, iface)) = CARD.get() else { return };
    let mut n = 0;
    while n < SHARE
        && let Some(p) = nic.receive()
    {
        HOST.arrive(*iface, p);
        n += 1;
    }
    run(&HOST);
    if n == SHARE {
        help();
    }
}

/// The card has something for us.
pub fn interrupt() {
    drain();
}

/// A timer has been set that may be due before the network task wakes up.
fn wake_by(at: u64) {
    SOONER.fetch_min(at, Ordering::SeqCst);
    if at < WAKE_AT.load(Ordering::SeqCst) {
        WORK.wake_all();
    }
}

/// Timers, and the packets that are left over.
fn work() -> ! {
    loop {
        HELP.store(false, Ordering::SeqCst);
        SOONER.store(u64::MAX, Ordering::SeqCst);
        drain();
        let mut next = u64::MAX;
        for ns in ALL.with(|l| l.clone()).iter().filter_map(|w| w.upgrade()) {
            let now = now_ns();
            next = next.min(tcp::timers(&ns, now)).min(neighbour::timers(&ns, now)).min(ip::timers(&ns, now));
            run(&ns);
        }
        WAKE_AT.store(next, Ordering::SeqCst);
        // Somebody may have set an earlier one, or left something, before it could see that.
        let sooner = || HELP.load(Ordering::SeqCst) || SOONER.load(Ordering::SeqCst) < next;
        let _ = WORK.wait_until(false, Some(next), || sooner().then_some(()));
        WAKE_AT.store(0, Ordering::SeqCst);
        sched::breathe();
    }
}

pub fn init() {
    hash::init();
    HOST.set(NetNs::make(Charge::NONE));
    if let Some(nic) = crate::drivers::network_card() {
        let index = HOST.ifaces.with(|i| i.add_card(nic.clone()));
        CARD.set((nic, index));
    }
    sched::spawn_kernel(|| work());
}

//! The virtio network card: one queue in each direction, no offloading, legacy interrupts.
//!
//! Every descriptor has a buffer of its own for good, so frames are copied once on their way in or out.
//! The card interrupts us for what comes in, and for what has gone out only while frames wait for room.

use super::virtio::{self, Bell, DEVICE_WRITES, Desc, Ring, Transport};
use crate::arch::irq_register;
use crate::mm::frame::alloc_contig;
use crate::mm::{PAGE, phys_to_virt};
use crate::net::{self, Nic, Packet};
use crate::sync::{KCell, Once};
use alloc::collections::VecDeque;
use alloc::sync::Arc;

const DEVICES: [u16; 2] = [0x1000, 0x1041];

// Feature bits.
const MTU: u64 = 1 << 3;
const MAC: u64 = 1 << 5;

/// In front of every frame there is a header, in which there is nothing for us as we did not ask for more.
const HEADER: usize = 12;
/// One frame with its header fits in there.
const BUFFER: usize = 2048;
/// The largest frame without its Ethernet header.
const LARGEST: usize = 1500;
/// Frames that wait for room, at most.
const BACKLOG: usize = 1000;

/// A ring and the buffers of its descriptors.
struct Queue {
    ring: Ring,
    at: *mut u8,
    pa: u64,
}

// SAFETY: the buffers are in frames that belong to the queue for good.
unsafe impl Send for Queue {}

impl Queue {
    fn new(ring: Ring) -> Option<Queue> {
        let pa = alloc_contig((ring.size as usize * BUFFER).div_ceil(PAGE))?;
        Some(Queue { ring, at: phys_to_virt(pa) as *mut u8, pa })
    }

    /// Hands buffer `i` to the card.
    fn push(&mut self, i: u16, len: usize, flags: u16) {
        let addr = self.pa + i as u64 * BUFFER as u64;
        self.ring.describe(i, Desc { addr, len: len as u32, flags, next: 0 });
        self.ring.push(i);
    }

    /// The next buffer that the card has given back, and how many bytes it says there are in it.
    fn pop(&mut self) -> Option<(u16, usize)> {
        let (i, len) = self.ring.pop()?;
        assert!(i < self.ring.size as u32, "the network card gave back a buffer that it did not have: {i}");
        Some((i as u16, (len as usize).min(BUFFER)))
    }

    /// A buffer that the card does not have.
    fn buffer(&mut self, i: u16) -> &mut [u8] {
        assert!(i < self.ring.size);
        // SAFETY: inside our frames, and only the owner of the queue asks for buffers of its own.
        unsafe { core::slice::from_raw_parts_mut(self.at.add(i as usize * BUFFER), BUFFER) }
    }
}

struct Sending {
    q: Queue,
    /// Buffers that the card does not have.
    free: alloc::vec::Vec<u16>,
    backlog: VecDeque<Packet>,
}

impl Sending {
    fn reap(&mut self) {
        while let Some((i, _)) = self.q.pop() {
            self.free.push(i);
        }
    }

    /// Gives a frame to the card. False if there is no room.
    fn put(&mut self, frame: &[u8]) -> bool {
        let Some(i) = self.free.pop() else { return false };
        let b = self.q.buffer(i);
        b[..HEADER].fill(0);
        b[HEADER..HEADER + frame.len()].copy_from_slice(frame);
        self.q.push(i, HEADER + frame.len(), 0);
        true
    }

    /// Moves frames that wait to the card. While some are left, the card has to tell us when there is room.
    fn advance(&mut self) {
        self.reap();
        loop {
            while let Some(p) = self.backlog.pop_front() {
                if !self.put(p.data()) {
                    self.backlog.push_front(p);
                    break;
                }
            }
            self.q.ring.set_quiet(self.backlog.is_empty());
            if self.backlog.is_empty() {
                return;
            }
            // Something may have become free before the card knew that we want to hear of it.
            self.reap();
            if self.free.is_empty() {
                return;
            }
        }
    }
}

pub struct Card {
    transport: Transport,
    mac: [u8; 6],
    mtu: usize,
    rx: KCell<Queue>,
    rx_bell: Bell,
    tx: KCell<Sending>,
    tx_bell: Bell,
}

static CARD: Once<Arc<Card>> = Once::new();

/// Starts the first network card, if there is one.
pub fn network_card() -> Option<Arc<dyn Nic>> {
    let transport = Transport::open(&virtio::find(DEVICES, 0)?).inspect_err(complain).ok()?;
    let card = start(transport).inspect_err(|_| transport.give_up()).inspect_err(complain).ok()?;
    let m = card.mac;
    kprintln!("network: virtio, {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]);
    let card = Arc::new(card);
    CARD.set(card.clone());
    irq_register(transport.irq, interrupt);
    transport.go();
    card.rx_bell.ring();
    Some(card)
}

fn complain(why: &&'static str) {
    kprintln!("network: cannot use the card: {why}");
}

fn start(t: Transport) -> Result<Card, &'static str> {
    let features = t.negotiate(MAC | MTU)?;
    let mut mac = [0; 6];
    if features & MAC != 0 {
        mac = core::array::from_fn(|i| t.config.read::<u8>(i as u32));
    } else {
        crate::arch::fill_random(&mut mac);
        mac[0] = mac[0] & !1 | 2; // made up here, and for one machine only
    }
    let mtu = if features & MTU != 0 { (t.config.read::<u16>(10) as usize).clamp(68, LARGEST) } else { LARGEST };
    const NO_MEMORY: &str = "there is no memory for its buffers";
    let (ring, rx_bell) = t.queue(0, 2)?;
    let mut rx = Queue::new(ring).ok_or(NO_MEMORY)?;
    (0..rx.ring.size).for_each(|i| rx.push(i, BUFFER, DEVICE_WRITES));
    rx.ring.publish();
    let (ring, tx_bell) = t.queue(1, 2)?;
    let mut q = Queue::new(ring).ok_or(NO_MEMORY)?;
    q.ring.set_quiet(true);
    let free = (0..q.ring.size).collect();
    let tx = Sending { q, free, backlog: VecDeque::with_capacity(BACKLOG) };
    Ok(Card { transport: t, mac, mtu, rx: KCell::new(rx), rx_bell, tx: KCell::new(tx), tx_bell })
}

fn interrupt() {
    let Some(c) = CARD.get().filter(|c| c.transport.has_news()) else { return };
    let (ring, left) = c.tx.with(|t| {
        if t.backlog.is_empty() {
            return (false, None);
        }
        t.advance();
        (t.q.ring.publish(), Some(t.backlog.len()))
    });
    if ring {
        c.tx_bell.ring();
    }
    if let Some(n) = left {
        net::card_moved(n);
    }
    net::interrupt();
}

impl Nic for Card {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn send(&self, frame: &Packet) -> bool {
        assert!(HEADER + frame.len() <= BUFFER);
        let (taken, ring) = self.tx.with(|t| {
            if t.backlog.is_empty() && (t.put(frame.data()) || { t.reap(); t.put(frame.data()) }) {
                return (true, t.q.ring.publish());
            }
            let copy = if t.backlog.len() < BACKLOG { frame.copy() } else { None };
            let taken = copy.is_some();
            t.backlog.extend(copy);
            t.advance();
            (taken, t.q.ring.publish())
        });
        if ring {
            self.tx_bell.ring();
        }
        taken
    }

    fn backlog(&self) -> usize {
        self.tx.with(|t| t.backlog.len())
    }

    fn receive(&self) -> Option<Packet> {
        loop {
            // What there is no memory for is lost, as it would be on the way.
            let (packet, ring) = self.rx.with(|q| {
                let (i, len) = q.pop()?;
                let packet = Packet::of(&q.buffer(i)[HEADER.min(len)..len]);
                q.push(i, BUFFER, DEVICE_WRITES);
                Some((packet, q.ring.publish()))
            })?;
            if ring {
                self.rx_bell.ring();
            }
            if packet.is_some() {
                return packet;
            }
        }
    }
}

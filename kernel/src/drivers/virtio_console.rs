//! The virtio console device: ports to whoever runs this machine, one for each channel (docs/CHANNELS.md).
//!
//! A port is two rings with buffers. What comes in stays in those buffers until somebody takes it, so a
//! reader that is late holds back the other end and nothing piles up in between.

use super::virtio::{self, Bell, Buffers, Transport};
use crate::arch::irq_register;
use crate::sched::POLL;
use crate::sync::{KCell, Once, WaitQueue};
use crate::vfs::abi::{NEWS_IN, NEWS_OUT};
use alloc::vec::Vec;
use core::mem::take;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const DEVICES: [u16; 2] = [0x1003, 0x1043];

/// The feature of having more than one port, which have names then.
const MULTIPORT: u64 = 1 << 1;

/// Ports beyond this number are not used.
const MOST_PORTS: u32 = 8;
/// The queues of the messages about the ports. Port 0 has the two in front of them.
const CONTROL: u16 = 2;
const CONTROL_BUFFERS: u16 = 32;
const CONTROL_BYTES: usize = 256;

/// QEMU hands over what comes from a socket in pieces of this size.
const IN_BYTES: usize = 4096;
const IN_BUFFERS: u16 = 64;
const OUT_BYTES: usize = 16384;
const OUT_BUFFERS: u16 = 16;

// Kinds of messages about ports.
const DEVICE_READY: u16 = 0;
const PORT_ADD: u16 = 1;
const PORT_READY: u16 = 3;
const PORT_OPEN: u16 = 6;
const PORT_NAME: u16 = 7;

struct Message {
    port: u32,
    what: u16,
    value: u16,
    name: Vec<u8>,
}

/// The messages about the ports, in both directions. We send one at a time.
struct Control {
    from_device: Buffers,
    to_device: Buffers,
}

impl Control {
    fn receive(&mut self) -> Option<Message> {
        loop {
            let (i, len) = self.from_device.pop()?;
            let m = self.from_device.buffer(i)[..len].split_first_chunk::<8>().map(|(head, name)| Message {
                port: u32::from_le_bytes([head[0], head[1], head[2], head[3]]),
                what: u16::from_le_bytes([head[4], head[5]]),
                value: u16::from_le_bytes([head[6], head[7]]),
                name: name.split(|b| *b == 0).next().unwrap_or_default().to_vec(),
            });
            self.from_device.offer(i);
            if m.is_some() {
                return m;
            }
        }
    }

    fn send(&mut self, port: u32, what: u16, value: u16) {
        let b = self.to_device.buffer(0);
        b[..4].copy_from_slice(&port.to_le_bytes());
        b[4..6].copy_from_slice(&what.to_le_bytes());
        b[6..8].copy_from_slice(&value.to_le_bytes());
        self.to_device.push(0, 8, 0);
    }
}

struct Incoming {
    q: Buffers,
    /// The buffer that is being read, how much is in it, and how much of that has been taken.
    now: Option<(u16, usize, usize)>,
    /// A `poll` was told that there is nothing. It has to hear when there is.
    told_empty: bool,
}

impl Incoming {
    fn is_empty(&self) -> bool {
        self.now.is_none() && !self.q.ring.is_finished()
    }

    /// Calls `f` with what has come, up to `most` bytes, piece by piece. Returns how much that was.
    fn take(&mut self, most: usize, f: &mut dyn FnMut(&[u8])) -> usize {
        let mut done = 0;
        while done < most {
            let Some((i, len, from)) = self.now.or_else(|| self.q.pop().map(|(i, len)| (i, len, 0))) else { break };
            let to = len.min(from + most - done);
            f(&self.q.buffer(i)[from..to]);
            done += to - from;
            self.now = Some((i, len, to)).filter(|_| to < len);
            if self.now.is_none() {
                self.q.offer(i);
            }
        }
        done
    }
}

struct Outgoing {
    q: Buffers,
    /// Buffers that the device does not have.
    free: Vec<u16>,
    told_full: bool,
}

impl Outgoing {
    /// If there is none, the device tells us when there is.
    fn has_room(&mut self) -> bool {
        if self.free.is_empty() {
            self.q.reap(&mut self.free);
        }
        if self.free.is_empty() {
            self.q.ring.set_quiet(false);
            // Something may have become free before the device knew that we want to hear of it.
            self.q.reap(&mut self.free);
        }
        !self.free.is_empty()
    }
}

pub struct Port {
    id: u32,
    name: Vec<u8>,
    incoming: KCell<Incoming>,
    in_bell: Bell,
    outgoing: KCell<Outgoing>,
    out_bell: Bell,
    /// Is there somebody at the other end?
    connected: AtomicBool,
    for_data: WaitQueue,
    for_room: WaitQueue,
    news: AtomicU64,
}

struct Console {
    transport: Transport,
    control: KCell<Control>,
    in_bell: Bell,
    out_bell: Bell,
    /// Woken whenever the device wants something.
    moved: WaitQueue,
    ports: Once<Vec<Port>>,
}

static CONSOLE: Once<Console> = Once::new();

/// The port with this name.
pub fn port(name: &str) -> Option<&'static Port> {
    CONSOLE.get()?.ports.get()?.iter().find(|p| p.name == name.as_bytes())
}

/// Starts the first such device, if there is one. Has to run in a task, because it waits for the device.
pub fn init() {
    let Some(at) = virtio::find(DEVICES, 0) else { return };
    let complain = |why: &&str| kprintln!("channels: cannot use the device: {why}");
    let Ok(t) = Transport::open(&at).inspect_err(complain) else { return };
    let _ = start(t).inspect_err(|_| t.give_up()).inspect_err(complain);
}

fn start(t: Transport) -> Result<(), &'static str> {
    const NO_MEMORY: &str = "there is no memory for its buffers";
    if t.negotiate(MULTIPORT)? & MULTIPORT == 0 {
        return Err("its ports have no names");
    }
    let most = t.config.read::<u32>(4).clamp(1, MOST_PORTS);
    // The queues have to be there before the device starts, and the ports appear after it.
    let mut queues = Vec::new();
    for n in 0..2 * (most as u16 + 1) {
        queues.push(Some(t.queue(n, 2)?));
    }
    let mut queue = |n: u16| queues.get_mut(n as usize).and_then(Option::take).ok_or("it has a port twice");
    let ((in_ring, in_bell), (out_ring, out_bell)) = (queue(CONTROL)?, queue(CONTROL + 1)?);
    let mut from_device = Buffers::new(in_ring, CONTROL_BUFFERS, CONTROL_BYTES).ok_or(NO_MEMORY)?;
    from_device.offer_all();
    let to_device = Buffers::new(out_ring, 1, CONTROL_BYTES).ok_or(NO_MEMORY)?;
    let control = KCell::new(Control { from_device, to_device });
    CONSOLE.set(Console { transport: t, control, in_bell, out_bell, moved: WaitQueue::new(), ports: Once::new() });
    let c = &*CONSOLE;
    irq_register(t.irq, interrupt);
    t.go();

    // The device has said all that it has to say when it gives our message back.
    let mut ports = Vec::new();
    for m in c.ask(u32::MAX, DEVICE_READY, 1).iter().filter(|m| m.what == PORT_ADD) {
        if m.port >= most {
            kprintln!("channels: port {} is not used, only {most} are", m.port);
            continue;
        }
        let first = if m.port == 0 { 0 } else { 2 * m.port as u16 + 2 };
        let ((in_ring, in_bell), (out_ring, out_bell)) = (queue(first)?, queue(first + 1)?);
        let mut q = Buffers::new(in_ring, IN_BUFFERS, IN_BYTES).ok_or(NO_MEMORY)?;
        q.offer_all();
        let incoming = KCell::new(Incoming { q, now: None, told_empty: false });
        let mut q = Buffers::new(out_ring, OUT_BUFFERS, OUT_BYTES).ok_or(NO_MEMORY)?;
        q.ring.set_quiet(true);
        let outgoing = KCell::new(Outgoing { free: q.all().collect(), q, told_full: false });
        let (mut name, mut connected) = (Vec::new(), false);
        for m in c.ask(m.port, PORT_READY, 1).into_iter().filter(|n| n.port == m.port) {
            match m.what {
                PORT_NAME => name = m.name,
                PORT_OPEN => connected = m.value != 0,
                _ => {}
            }
        }
        kprintln!("channels: port {} is {}", m.port, core::str::from_utf8(&name).unwrap_or("?"));
        ports.push(Port {
            id: m.port,
            name,
            incoming,
            in_bell,
            outgoing,
            out_bell,
            connected: AtomicBool::new(connected),
            for_data: WaitQueue::new(),
            for_room: WaitQueue::new(),
            news: AtomicU64::new(0),
        });
    }
    c.ports.set(ports);
    c.listen(); // to what has been said while nobody knew the ports
    Ok(())
}

impl Console {
    /// Sends a message and waits until the device has done what it says. Returns what the device has said
    /// since, as long as the ports are not known. Afterwards the interrupts take care of that.
    fn ask(&self, port: u32, what: u16, value: u16) -> Vec<Message> {
        // One at a time: whoever finds the buffer in use waits for it.
        self.moved.wait(|| {
            self.control.with(|c| {
                while c.to_device.pop().is_some() {}
                c.to_device.ring.is_idle().then(|| {
                    c.send(port, what, value);
                    c.to_device.ring.publish();
                })
            })
        });
        self.out_bell.ring();
        self.moved.wait(|| {
            self.control.with(|c| {
                while c.to_device.pop().is_some() {}
                c.to_device.ring.is_idle().then_some(())
            })
        });
        self.moved.wake_all();
        let mut said = Vec::new();
        while self.ports.get().is_none()
            && let Some(m) = self.next_message()
        {
            said.push(m);
        }
        said
    }

    fn next_message(&self) -> Option<Message> {
        let (m, ring) = self.control.with(|c| (c.receive(), c.from_device.ring.publish()));
        if ring {
            self.in_bell.ring();
        }
        m
    }

    /// Takes note of who comes and goes at the other ends.
    fn listen(&self) {
        let Some(ports) = self.ports.get() else { return };
        while let Some(m) = self.next_message() {
            if let Some(p) = ports.iter().find(|p| p.id == m.port && m.what == PORT_OPEN) {
                p.connected.store(m.value != 0, Ordering::Relaxed);
                p.news.fetch_add(NEWS_IN + NEWS_OUT, Ordering::Relaxed);
                p.for_data.wake_all();
                p.for_room.wake_all();
                POLL.wake_all();
            }
        }
    }
}

fn interrupt() {
    let Some(c) = CONSOLE.get().filter(|c| c.transport.has_news()) else { return };
    c.moved.wake_all();
    c.listen();
    c.ports.get().into_iter().flatten().for_each(Port::moved);
}

impl Port {
    /// The device has done something, maybe with this port.
    fn moved(&self) {
        let (data, told_empty) = self.incoming.with(|i| (!i.is_empty(), !i.is_empty() && take(&mut i.told_empty)));
        if data {
            self.news.fetch_add(NEWS_IN, Ordering::Relaxed);
            self.for_data.wake_all();
        }
        let (room, told_full) = self.outgoing.with(|o| {
            if o.q.ring.is_quiet() || !o.has_room() {
                return (false, false);
            }
            o.q.ring.set_quiet(true);
            (true, take(&mut o.told_full))
        });
        if room {
            self.news.fetch_add(NEWS_OUT, Ordering::Relaxed);
            self.for_room.wake_all();
        }
        if told_empty || told_full {
            POLL.wake_all();
        }
    }

    /// Lets the other end begin to send.
    pub fn open(&self) {
        CONSOLE.ask(self.id, PORT_OPEN, 1);
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    /// Is there something to take? If not, `poll` wants to hear of it if `told`.
    pub fn has_data(&self, told: bool) -> bool {
        self.incoming.with(|i| {
            i.told_empty |= told && i.is_empty();
            !i.is_empty()
        })
    }

    pub fn has_room(&self, told: bool) -> bool {
        self.outgoing.with(|o| {
            let room = o.has_room();
            o.told_full |= told && !room;
            room
        })
    }

    pub fn news(&self) -> u64 {
        self.news.load(Ordering::Relaxed)
    }

    /// Sleeps until there is something to take, or nobody who could send it.
    pub fn wait_for_data(&self, interruptible: bool) -> bool {
        self.for_data.wait_until(interruptible, None, || (self.has_data(false) || !self.is_connected()).then_some(())).is_ok()
    }

    pub fn wait_for_room(&self, interruptible: bool) -> bool {
        self.for_room.wait_until(interruptible, None, || (self.has_room(false) || !self.is_connected()).then_some(())).is_ok()
    }

    /// Takes up to `most` bytes of what has come. `f` gets them piece by piece, with a lock held.
    pub fn take(&self, most: usize, f: &mut dyn FnMut(&[u8])) -> usize {
        let (n, ring) = self.incoming.with(|i| (i.take(most, f), i.q.ring.publish()));
        if ring {
            self.in_bell.ring();
        }
        n
    }

    /// Sends up to `most` bytes, as many as there is room for. `f` fills in one piece after the other, with
    /// a lock held.
    pub fn put(&self, most: usize, f: &mut dyn FnMut(&mut [u8])) -> usize {
        let (n, ring) = self.outgoing.with(|o| {
            let mut done = 0;
            while done < most && (!o.free.is_empty() || { o.q.reap(&mut o.free); !o.free.is_empty() }) {
                let i = o.free.pop().expect("a buffer is free");
                let n = OUT_BYTES.min(most - done);
                f(&mut o.q.buffer(i)[..n]);
                o.q.push(i, n, 0);
                done += n;
            }
            (done, o.q.ring.publish())
        });
        if ring {
            self.out_bell.ring();
        }
        n
    }
}


//! A network card: one queue in each direction, no offloading. What is at the other end of the wire is somebody
//! else's business (`Wire`).

use crate::console::{gather, scatter};
use crate::virtio::{Backend, Bell, Device};
use crate::vm::Vm;
use std::io;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Weak};

const MAC: u64 = 1 << 5;
/// In front of every frame there is a header, which says nothing without offloading.
const HEADER: usize = 12;
/// An Ethernet header with a VLAN tag and 1500 bytes.
const LARGEST: usize = 1518;

const TO_GUEST: usize = 0;
const FROM_GUEST: usize = 1;

/// Ethernet frames without their checksum. Sending and receiving happen in different threads at the same time.
pub trait Wire: Send + Sync {
    /// Takes a frame. The guest cannot send another one before this returns.
    fn send(&self, frame: &[u8]);
    /// Waits for a frame and returns its length: 0 when there will not be any more. One that does not fit is cut.
    fn receive(&self, to: &mut [u8]) -> io::Result<usize>;
    /// The machine has ended. Whoever waits in `send` or `receive` should come back.
    fn close(&self);
}

pub struct Card {
    mac: [u8; 6],
    wire: Arc<dyn Wire>,
    input: Bell,
    output: Bell,
}

impl Card {
    pub fn new(mac: [u8; 6], wire: Arc<dyn Wire>) -> Card {
        Card { mac, wire, input: Bell::default(), output: Bell::default() }
    }

    /// Takes what the guest sends until the machine ends.
    pub fn send(&self, vm: &Vm, me: &Device) {
        let mut b = Vec::with_capacity(HEADER + LARGEST);
        loop {
            self.output.wait();
            loop {
                if vm.stopping.load(SeqCst) {
                    return;
                }
                let life = me.life.load(SeqCst);
                let Some(c) = me.queue(FROM_GUEST).as_mut().and_then(|q| q.pop(&vm.memory)) else { break };
                b.clear();
                // The guest says how long it is, so this may be anything.
                if c.from.iter().map(|p| p.1 as usize).sum::<usize>() <= HEADER + LARGEST {
                    gather(&vm.memory, &c, &mut b);
                }
                if b.len() > HEADER {
                    self.wire.send(&b[HEADER..]);
                }
                let mut q = me.queue(FROM_GUEST);
                if let Some(q) = &mut *q
                    && life == me.life.load(SeqCst)
                    && q.push(vm, c.head, 0)
                {
                    me.interrupt(vm);
                }
            }
        }
    }

    /// Gives the guest a frame with its header, once there is room. False if the machine has ended.
    fn hand_over(&self, vm: &Vm, me: &Device, frame: &[u8]) -> bool {
        loop {
            if vm.stopping.load(SeqCst) {
                return false;
            }
            {
                let mut q = me.queue(TO_GUEST);
                if let Some(ring) = &mut *q
                    && let Some(c) = ring.pop(&vm.memory)
                {
                    let n = scatter(vm, &c, frame);
                    if ring.push(vm, c.head, n as u32) {
                        me.interrupt(vm);
                    }
                    return true;
                }
            }
            self.input.wait();
        }
    }
}

/// Takes frames from the wire to the guest. This may outlive the machine, as only the wire can say that nothing
/// comes any more.
pub fn receive(vm: Weak<Vm>, wire: Arc<dyn Wire>, device: usize) {
    let mut b = [0; HEADER + LARGEST];
    b[10] = 1; // one buffer
    loop {
        let n = match wire.receive(&mut b[HEADER..]) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            r => r.unwrap_or(0),
        };
        let Some(vm) = vm.upgrade() else { return };
        let Some(c) = vm.board.card(device) else { return };
        if n == 0 || !c.hand_over(&vm, &vm.board.devices[device], &b[..HEADER + n]) {
            return;
        }
    }
}

impl Backend for Card {
    fn kind(&self) -> u16 {
        1
    }

    fn class(&self) -> u32 {
        0x02_00_00
    }

    fn features(&self) -> u64 {
        MAC
    }

    fn config(&self) -> &[u8] {
        &self.mac
    }

    fn queues(&self) -> usize {
        2
    }

    fn notify(&self, _: &Vm, _: &Device, queue: usize) {
        if queue == TO_GUEST { &self.input } else { &self.output }.ring();
    }

    fn reset(&self) {}

    fn stop(&self) {
        self.wire.close();
        self.input.ring();
        self.output.ring();
    }
}

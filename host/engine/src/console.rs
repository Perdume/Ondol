//! The ports to whoever runs this machine: a virtio console with one port for each stream (docs/CHANNELS.md).
//! Each port has two threads, because a stream may keep us waiting in either direction.

use crate::virtio::{Backend, Bell, Chain, Device, lock};
use crate::vm::{Memory, Vm};
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex, Weak};

const MULTIPORT: u64 = 1 << 1;

const DEVICE_READY: u16 = 0;
const PORT_ADD: u16 = 1;
const PORT_READY: u16 = 3;
const PORT_OPEN: u16 = 6;
const PORT_NAME: u16 = 7;

/// The queues of the messages about the ports.
const TO_DRIVER: usize = 2;
const TO_DEVICE: usize = 3;

const PIECE: usize = 64 << 10;
/// As many messages to a driver may wait for it to make room. One that behaves has fewer.
const MOST_MESSAGES: usize = 1 << 10;

/// Something to talk through. Reading and writing happen in different threads at the same time.
pub trait Stream: Send + Sync {
    /// 0 at the end.
    fn read(&self, to: &mut [u8]) -> io::Result<usize>;
    fn write_all(&self, from: &[u8]) -> io::Result<()>;
    /// The machine has ended. Whoever waits in `read` or `write_all` should come back.
    fn close(&self);
}

macro_rules! socket {
    ($t:ty) => {
        impl Stream for $t {
            fn read(&self, to: &mut [u8]) -> io::Result<usize> {
                io::Read::read(&mut &*self, to)
            }
            fn write_all(&self, from: &[u8]) -> io::Result<()> {
                io::Write::write_all(&mut &*self, from)
            }
            fn close(&self) {
                let _ = self.shutdown(std::net::Shutdown::Both);
            }
        }
    };
}
socket!(std::net::TcpStream);
#[cfg(unix)]
socket!(std::os::unix::net::UnixStream);

struct Port {
    name: String,
    stream: Arc<dyn Stream>,
    /// The program in the guest has opened it.
    wanted: AtomicBool,
    /// There is somebody at our end.
    connected: AtomicBool,
    input: Bell,
    output: Bell,
}

pub struct Console {
    ports: Vec<Port>,
    config: [u8; 12],
    messages: Mutex<VecDeque<Vec<u8>>>,
}

/// Port 0 is special in some drivers, so ours begin at 1.
fn queues_of(port: usize) -> (usize, usize) {
    (2 * port + 4, 2 * port + 5)
}

impl Console {
    pub fn new(ports: Vec<(String, Arc<dyn Stream>)>) -> Console {
        let mut config = [0; 12];
        config[4..8].copy_from_slice(&(ports.len() as u32 + 1).to_le_bytes());
        let ports = ports.into_iter().map(|(name, stream)| Port {
            name,
            stream,
            wanted: AtomicBool::new(false),
            connected: AtomicBool::new(true),
            input: Bell::default(),
            output: Bell::default(),
        });
        Console { ports: ports.collect(), config, messages: Mutex::default() }
    }

    fn say(&self, port: usize, what: u16, value: u16, name: &str) {
        let mut m = Vec::with_capacity(8 + name.len());
        m.extend((port as u32 + 1).to_le_bytes());
        m.extend(what.to_le_bytes());
        m.extend(value.to_le_bytes());
        m.extend(name.as_bytes());
        let mut all = lock(&self.messages);
        if all.len() < MOST_MESSAGES {
            all.push_back(m);
        }
    }

    /// Hands over what there is to say, as far as there is room.
    fn speak(&self, vm: &Vm, me: &Device) {
        let mut q = me.queue(TO_DRIVER);
        let Some(ring) = &mut *q else { return };
        let mut tell = false;
        loop {
            let mut all = lock(&self.messages);
            if all.is_empty() {
                break;
            }
            let Some(c) = ring.pop(&vm.memory) else { break };
            let m = all.pop_front().expect("we have just looked");
            tell |= ring.push(vm, c.head, scatter(vm, &c, &m) as u32);
        }
        if tell {
            me.interrupt(vm);
        }
    }

    fn listen(&self, vm: &Vm, me: &Device) {
        let mut q = me.queue(TO_DEVICE);
        let Some(ring) = &mut *q else { return };
        let mut tell = false;
        while let Some(c) = ring.pop(&vm.memory) {
            let mut m = [0; 8];
            if gather(&vm.memory, &c, &mut m) == m.len() {
                let port = u32::from_le_bytes([m[0], m[1], m[2], m[3]]) as usize;
                self.hear(port.wrapping_sub(1), u16::from_le_bytes([m[4], m[5]]), u16::from_le_bytes([m[6], m[7]]));
            }
            // The driver takes it as the end of our answer when it gets its message back.
            self.speak(vm, me);
            tell |= ring.push(vm, c.head, 0);
        }
        if tell {
            me.interrupt(vm);
        }
    }

    fn hear(&self, port: usize, what: u16, value: u16) {
        match (what, self.ports.get(port)) {
            (DEVICE_READY, _) if value != 0 => (0..self.ports.len()).for_each(|i| self.say(i, PORT_ADD, 1, "")),
            (PORT_READY, Some(p)) if value != 0 => {
                self.say(port, PORT_NAME, 1, &p.name);
                if p.connected.load(SeqCst) {
                    self.say(port, PORT_OPEN, 1, "");
                }
            }
            (PORT_OPEN, Some(p)) => {
                p.wanted.store(value != 0, SeqCst);
                p.input.ring();
            }
            _ => {}
        }
    }

    fn hang_up(&self, vm: &Vm, me: &Device, port: usize) {
        if self.ports[port].connected.swap(false, SeqCst) {
            self.say(port, PORT_OPEN, 0, "");
            self.speak(vm, me);
        }
    }

    pub fn count(&self) -> usize {
        self.ports.len()
    }

    /// Takes what the guest sends until the machine ends.
    pub fn send(&self, vm: &Vm, me: &Device, port: usize) {
        let p = &self.ports[port];
        let mut b = vec![0; PIECE];
        loop {
            p.output.wait();
            loop {
                let Some(c) = me.queue(queues_of(port).1).as_mut().and_then(|q| q.pop(&vm.memory)) else { break };
                let life = me.life.load(SeqCst);
                // The guest may offer all of its memory, many times over, so it goes piece by piece.
                for &(pa, len) in &c.from {
                    for at in (0..len as usize).step_by(PIECE) {
                        // What nobody wants to have is thrown away, as with a line that has been cut.
                        if !p.connected.load(SeqCst) || vm.stopping.load(SeqCst) {
                            break;
                        }
                        let b = &mut b[..PIECE.min(len as usize - at)];
                        vm.memory.read(pa + at as u64, b);
                        if p.stream.write_all(b).is_err() {
                            self.hang_up(vm, me, port);
                        }
                    }
                }
                let mut q = me.queue(queues_of(port).1);
                if let Some(q) = &mut *q
                    && life == me.life.load(SeqCst)
                    && q.push(vm, c.head, 0)
                {
                    me.interrupt(vm);
                }
            }
            if vm.stopping.load(SeqCst) {
                return;
            }
        }
    }

    /// Gives the guest one piece of what has come. False if the machine has ended.
    fn hand_over(&self, vm: &Vm, me: &Device, port: usize, mut b: &[u8]) -> bool {
        let p = &self.ports[port];
        while !b.is_empty() {
            if vm.stopping.load(SeqCst) {
                return false;
            }
            let mut tell = false;
            if p.wanted.load(SeqCst)
                && let Some(q) = &mut *me.queue(queues_of(port).0)
            {
                while !b.is_empty()
                    && let Some(c) = q.pop(&vm.memory)
                {
                    let n = scatter(vm, &c, b);
                    b = &b[n..];
                    tell |= q.push(vm, c.head, n as u32);
                }
            }
            if tell {
                me.interrupt(vm);
            }
            if !b.is_empty() {
                p.input.wait();
            }
        }
        true
    }
}

/// Copies what comes through a stream to its port. This may outlive the machine: only the stream itself can say
/// that nothing comes any more.
pub fn receive(vm: Weak<Vm>, stream: Arc<dyn Stream>, device: usize, port: usize) {
    let mut b = vec![0; PIECE];
    loop {
        let n = match stream.read(&mut b) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            r => r.unwrap_or(0),
        };
        let Some(vm) = vm.upgrade() else { return };
        let me = &vm.board.devices[device];
        let Some(c) = vm.board.console(device) else { return };
        if n == 0 {
            return c.hang_up(&vm, me, port);
        }
        if !c.hand_over(&vm, me, port, &b[..n]) {
            return;
        }
    }
}

/// Copies the beginning of what the guest sends. Returns how much that is.
pub fn gather(m: &Memory, c: &Chain, to: &mut [u8]) -> usize {
    let mut done = 0;
    for &(pa, len) in &c.from {
        let n = (to.len() - done).min(len as usize);
        m.read(pa, &mut to[done..done + n]);
        done += n;
    }
    done
}

/// Returns how much there was room for.
pub fn scatter(vm: &Vm, c: &Chain, mut b: &[u8]) -> usize {
    let mut done = 0;
    for &(pa, len) in &c.to {
        let n = b.len().min(len as usize);
        vm.write(pa, &b[..n]);
        b = &b[n..];
        done += n;
    }
    done
}

impl Backend for Console {
    fn kind(&self) -> u16 {
        3
    }

    fn class(&self) -> u32 {
        0x07_80_00
    }

    fn features(&self) -> u64 {
        MULTIPORT
    }

    fn config(&self) -> &[u8] {
        &self.config
    }

    fn queues(&self) -> usize {
        2 * (self.ports.len() + 2)
    }

    fn notify(&self, vm: &Vm, me: &Device, queue: usize) {
        match queue {
            0 | 1 => {}
            TO_DRIVER => self.speak(vm, me),
            TO_DEVICE => self.listen(vm, me),
            n => {
                let p = &self.ports[(n - 4) / 2];
                if n % 2 == 0 { &p.input } else { &p.output }.ring();
            }
        }
    }

    fn reset(&self) {
        lock(&self.messages).clear();
        self.ports.iter().for_each(|p| p.wanted.store(false, SeqCst));
    }

    fn stop(&self) {
        for p in &self.ports {
            p.stream.close();
            p.input.ring();
            p.output.ring();
        }
    }
}


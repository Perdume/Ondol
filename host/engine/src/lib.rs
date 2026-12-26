//! Runs Ondol in an ordinary process: no QEMU, no hypervisor, no driver, no rights beyond those of a program
//! (docs/ENGINE.md). The processors of the guest are translated to code for this one while they run.

#[cfg(not(all(target_arch = "x86_64", target_endian = "little")))]
compile_error!("the engine translates x86-64 to x86-64");

mod apic;
mod board;
mod boot;
mod console;
mod cpu;
mod decode;
mod disk;
mod emit;
mod legacy;
mod net;
mod os;
mod state;
mod share;
mod step;
#[cfg(all(test, target_os = "linux"))]
mod tests;
mod translate;
mod virtio;
mod vm;

pub use console::Stream;
pub use cpu::Counts;
pub use disk::Store;
pub use net::Wire;
pub use share::Share;

use board::{Board, Parts};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::mpsc::channel;
use std::thread;
use std::time::Duration;

/// Why a machine has ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    PowerOff,
    /// It wants to be started again, or has fallen over: a triple fault looks the same.
    Reset,
    /// Somebody outside has called `Stop::now`.
    Stopped,
    Failed(String),
}

#[derive(Clone, Default)]
pub struct Disk {
    pub path: PathBuf,
    pub read_only: bool,
    /// Where the bytes are, if not in the file `path`.
    pub store: Option<Arc<dyn Store>>,
}

/// A channel: a name that programs in the guest open, and our end of it.
pub struct Port {
    pub name: String,
    pub stream: Arc<dyn Stream>,
}

/// A network card and what it is connected to.
pub struct Network {
    pub mac: [u8; 6],
    pub wire: Arc<dyn Wire>,
}

/// What a processor of the guest is doing.
#[derive(Clone, Copy, Debug)]
pub struct Registers {
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    /// Where the interrupt table is, and its last byte.
    pub idt: (u64, u16),
    pub user: bool,
    pub halted: bool,
}

/// For others than the thread that calls `run`. Without a running machine nothing happens.
#[derive(Clone, Default)]
pub struct Remote(Arc<Mutex<(bool, Weak<vm::Vm>)>>);

impl Remote {
    fn vm(&self) -> Option<Arc<vm::Vm>> {
        virtio::lock(&self.0).1.upgrade()
    }

    /// Ends the machine, like pulling the plug. Counts also if it has not begun yet.
    pub fn stop(&self) {
        virtio::lock(&self.0).0 = true;
        if let Some(vm) = self.vm() {
            vm.stop(End::Stopped);
        }
    }

    /// Gives every processor an NMI.
    pub fn nmi(&self) {
        for mail in self.vm().iter().flat_map(|vm| &vm.cpus) {
            mail.nmi.store(true, SeqCst);
            mail.kick();
        }
    }

    /// Has something done by processors, each on its own thread, and waits for the answers. Nothing from one that
    /// does not give any.
    fn ask<T: Send + 'static>(
        &self,
        which: Option<usize>,
        f: impl Fn(&mut cpu::Cpu, &mut state::State) -> T + Clone + Send + 'static,
    ) -> Vec<Option<T>> {
        let Some(vm) = self.vm() else { return Vec::new() };
        let ask = |mail: &vm::Mailbox| {
            let ((to, from), f) = (channel(), f.clone());
            virtio::lock(&mail.calls).push(Box::new(move |c, s| _ = to.send(f(c, s))));
            mail.kick();
            from
        };
        let asked: Vec<_> = vm.cpus.iter().enumerate().filter(|(i, _)| which.is_none_or(|w| w == *i)).map(|(_, m)| ask(m)).collect();
        asked.iter().map(|from| from.recv_timeout(Duration::from_secs(1)).ok()).collect()
    }

    /// What each processor is doing now.
    pub fn look(&self) -> Vec<Option<Registers>> {
        self.ask(None, |c, s| c.registers(s))
    }

    /// Lets no processor do anything until it is called with `false`. True if all have listened. The clock of the
    /// machine goes on.
    pub fn pause(&self, on: bool) -> bool {
        self.ask(None, move |c, _| c.paused = on).iter().all(Option::is_some)
    }

    /// Reads memory as the kernel on that processor sees it. None if a page of it is not there.
    pub fn read(&self, cpu: usize, address: u64, len: usize) -> Option<Vec<u8>> {
        let read = move |c: &mut cpu::Cpu, _: &mut state::State| {
            let mut b = vec![0; len];
            let mut at = address;
            let mut left = &mut b[..];
            while !left.is_empty() {
                let n = left.len().min((state::PAGE - at % state::PAGE) as usize);
                let (now, later) = left.split_at_mut(n);
                if !c.inspect(at, now) {
                    return None;
                }
                (at, left) = (at.wrapping_add(n as u64), later);
            }
            Some(b)
        };
        self.ask(Some(cpu), read).pop()??
    }

    /// How often the guest has asked to have what it wrote on each disk for good, and got that.
    pub fn flushes(&self) -> Vec<u64> {
        let Some(vm) = self.vm() else { return Vec::new() };
        vm.board.disks.iter().flatten().map(|d| d.flushes_done.load(SeqCst)).collect()
    }
}

pub struct Machine {
    /// An ELF file with a PVH entry.
    pub kernel: Vec<u8>,
    pub command_line: String,
    pub memory_mib: usize,
    pub cpus: usize,
    /// vda, vdb, and so on
    pub disks: Vec<Disk>,
    pub ports: Vec<Port>,
    pub network: Option<Network>,
    /// What the guest writes to its serial port, and what is typed there.
    pub serial_out: Option<Box<dyn Write + Send>>,
    pub serial_in: Option<Box<dyn Read + Send>>,
    /// The log of the kernel.
    pub log: Option<Box<dyn Write + Send>>,
    /// The guest's words to the launcher, of a byte each (docs/UPDATE.md, section 5).
    pub words: Option<Box<dyn Write + Send>>,
    /// Named texts that a guest finds at port 0x510, as with QEMU: the kernel's selftest does.
    pub texts: Vec<(String, String)>,
    pub remote: Remote,
    /// Called at the end with what each processor has done.
    pub report: Option<fn(&[Counts])>,
}

impl Default for Machine {
    fn default() -> Machine {
        Machine {
            kernel: Vec::new(),
            command_line: String::new(),
            memory_mib: 256,
            cpus: 1,
            disks: Vec::new(),
            ports: Vec::new(),
            network: None,
            serial_out: None,
            serial_in: None,
            log: None,
            words: None,
            texts: Vec::new(),
            remote: Remote::default(),
            report: None,
        }
    }
}

const MOST_CPUS: usize = 16;
/// Above are the registers of devices.
const MOST_MIB: usize = 3072;

fn invalid(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why.into())
}

/// Runs a machine until it ends. The disks have everything by then that the guest has written.
pub fn run(m: Machine) -> io::Result<End> {
    if !(1..=MOST_CPUS).contains(&m.cpus) {
        return Err(invalid(format!("a machine has 1 to {MOST_CPUS} processors")));
    }
    if !(32..=MOST_MIB).contains(&m.memory_mib) {
        return Err(invalid(format!("a machine has 32 to {MOST_MIB} MiB of memory")));
    }
    let memory = vm::Memory::new(m.memory_mib << 20)?;
    let boot = boot::Boot::load(&memory, &m.kernel, &m.command_line, m.cpus).map_err(invalid)?;
    drop(m.kernel);
    let mut disks = Vec::new();
    for d in m.disks {
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", d.path.display()));
        let store = match d.store {
            Some(s) => s,
            None => Arc::new(File::options().read(true).write(!d.read_only).open(&d.path).map_err(named)?),
        };
        disks.push(disk::Disk::new(store, d.read_only).map_err(named)?);
    }
    let streams: Vec<_> = m.ports.iter().map(|p| p.stream.clone()).collect();
    let ports: Vec<_> = m.ports.into_iter().map(|p| (p.name, p.stream)).collect();
    let console = (!ports.is_empty()).then(|| console::Console::new(ports));
    let wire = m.network.as_ref().map(|n| n.wire.clone());
    let card = m.network.map(|n| net::Card::new(n.mac, n.wire));
    let parts = Parts { disks, console, card, serial: m.serial_out, log: m.log, words: m.words, texts: m.texts };
    let vm = Arc::new(vm::Vm::new(memory, m.cpus, Board::new(m.cpus, boot, parts)));
    os::fine_timer();

    let cpus: io::Result<Vec<_>> = (0..m.cpus).map(|i| cpu::Cpu::new(vm.clone(), i)).collect();
    let cpus = cpus?;
    let mut helpers = Vec::new();
    let mut help = |name: &str, f: Box<dyn FnOnce(&vm::Vm) + Send>| {
        let vm = vm.clone();
        let t = thread::Builder::new().name(name.into()).stack_size(256 << 10).spawn(move || f(&vm));
        t.map(|t| helpers.push(t))
    };
    let start = || {
        help("clock", Box::new(|vm| vm.board.clock.run(vm)))?;
        help("serial", Box::new(|vm| vm.board.serial.run(&vm.stopping)))?;
        help("log", Box::new(|vm| vm.board.log.run(&vm.stopping)))?;
        help("words", Box::new(|vm| vm.board.words.run(&vm.stopping)))?;
        for i in 0..vm.board.devices.len() {
            if let Some(d) = vm.board.disks[i].clone() {
                let too = d.clone();
                help("disk", Box::new(move |vm| d.work(vm, &vm.board.devices[i])))?;
                help("flush", Box::new(move |vm| too.run(vm, &vm.board.devices[i])))?;
            }
            if let Some(wire) = wire.clone().filter(|_| vm.board.card(i).is_some()) {
                help("network", Box::new(move |vm| vm.board.card(i).unwrap().send(vm, &vm.board.devices[i])))?;
                let weak = Arc::downgrade(&vm);
                thread::Builder::new().name("wire".into()).stack_size(256 << 10).spawn(move || net::receive(weak, wire, i))?;
            }
            for port in 0..vm.board.console(i).map_or(0, |c| c.count()) {
                help("port", Box::new(move |vm| vm.board.console(i).unwrap().send(vm, &vm.board.devices[i], port)))?;
                let (weak, stream) = (Arc::downgrade(&vm), streams[port].clone());
                thread::Builder::new().spawn(move || console::receive(weak, stream, i, port))?;
            }
        }
        if let Some(from) = m.serial_in {
            let weak = Arc::downgrade(&vm);
            thread::Builder::new().spawn(move || board::type_from(weak, from))?;
        }
        Ok(())
    };
    let mut runs = Vec::new();
    let mut started: io::Result<()> = start();
    if started.is_ok() {
        let mut s = virtio::lock(&m.remote.0);
        s.1 = Arc::downgrade(&vm);
        if s.0 {
            vm.stop(End::Stopped);
        }
        drop(s);
        for c in cpus {
            match thread::Builder::new().name(format!("cpu {}", c.id)).stack_size(4 << 20).spawn(move || c.run()) {
                Ok(t) => runs.push(t),
                Err(e) => {
                    started = Err(e);
                    break;
                }
            }
        }
    }
    if let Err(e) = &started {
        vm.stop(End::Failed(e.to_string()));
    }
    let counts: Vec<_> = runs.into_iter().filter_map(|t| t.join().ok()).collect();
    if counts.is_empty() {
        vm.stop(End::Failed("no processor".into()));
    }
    for t in helpers {
        let _ = t.join();
    }
    if let Some(f) = m.report {
        f(&counts);
    }
    started.map(|()| vm.end())
}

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
mod os;
mod state;
mod step;
mod translate;
mod virtio;
mod vm;

pub use console::Stream;
pub use cpu::Counts;

use board::{Board, Parts};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::thread;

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

pub struct Disk {
    pub path: PathBuf,
    pub read_only: bool,
}

/// A channel: a name that programs in the guest open, and our end of it.
pub struct Port {
    pub name: String,
    pub stream: Arc<dyn Stream>,
}

/// Ends a machine from outside, like pulling the plug.
#[derive(Clone, Default)]
pub struct Stop(Arc<Mutex<(bool, Weak<vm::Vm>)>>);

impl Stop {
    pub fn now(&self) {
        let mut s = virtio::lock(&self.0);
        s.0 = true;
        if let Some(vm) = s.1.upgrade() {
            vm.stop(End::Stopped);
        }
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
    /// What the guest writes to its serial port, and what is typed there.
    pub serial_out: Option<Box<dyn Write + Send>>,
    pub serial_in: Option<Box<dyn Read + Send>>,
    /// The log of the kernel.
    pub log: Option<Box<dyn Write + Send>>,
    /// The guest's words to the launcher, of a byte each (docs/UPDATE.md, section 5).
    pub words: Option<Box<dyn Write + Send>>,
    pub stop: Stop,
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
            serial_out: None,
            serial_in: None,
            log: None,
            words: None,
            stop: Stop::default(),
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
        let file = File::options().read(true).write(!d.read_only).open(&d.path).map_err(named)?;
        disks.push(disk::Disk::new(file, d.read_only).map_err(named)?);
    }
    let streams: Vec<_> = m.ports.iter().map(|p| p.stream.clone()).collect();
    let ports: Vec<_> = m.ports.into_iter().map(|p| (p.name, p.stream)).collect();
    let console = (!ports.is_empty()).then(|| console::Console::new(ports));
    let parts = Parts { disks, console, serial: m.serial_out, log: m.log, words: m.words };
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
    let mut start = || {
        help("clock", Box::new(|vm| vm.board.clock.run(vm)))?;
        help("serial", Box::new(|vm| vm.board.serial.run(&vm.stopping)))?;
        help("log", Box::new(|vm| vm.board.log.run(&vm.stopping)))?;
        help("words", Box::new(|vm| vm.board.words.run(&vm.stopping)))?;
        for i in 0..vm.board.devices.len() {
            if let Some(d) = vm.board.disks[i].clone() {
                help("disk", Box::new(move |vm| d.run(vm, &vm.board.devices[i])))?;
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
        let mut s = virtio::lock(&m.stop.0);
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

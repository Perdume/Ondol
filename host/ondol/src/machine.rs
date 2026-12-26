//! A machine, whoever makes it: QEMU, or the engine that is built in.

use crate::folder::Folder;
use crate::qemu::{self, Qemu};
use ondol_sys::{Child, Stream};
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum Net {
    #[default]
    None,
    /// The guest can reach others through this computer, and nobody can reach it.
    User,
}

pub struct Disk {
    pub file: String,
    pub writable: bool,
}

/// What it is to be like. Its console is a serial port.
///
/// It is started in the folder, and has its files by their names in there: the path of the folder may have anything in
/// it, and nothing has to be quoted.
pub struct Machine {
    pub folder: PathBuf,
    pub kernel: String,
    pub line: String,
    pub memory_mib: u32,
    pub processors: u32,
    pub disks: Vec<Disk>,
    /// The names of its ports (docs/CONTRACT_V5.md, section 4).
    pub ports: Vec<&'static str>,
    pub net: Net,
}

/// What makes a processor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Accel {
    Kvm,
    Whpx,
    /// Every instruction is translated. It works everywhere, and is slower.
    Tcg,
}

impl Accel {
    pub fn name(self) -> &'static str {
        match self {
            Accel::Kvm => "kvm",
            Accel::Whpx => "whpx",
            Accel::Tcg => "tcg",
        }
    }
    pub fn parse(name: &[u8]) -> Option<Accel> {
        [Accel::Kvm, Accel::Whpx, Accel::Tcg].into_iter().find(|a| a.name().as_bytes() == name)
    }
}

/// The end of a text that may never end.
#[derive(Clone, Default)]
pub struct Tail(Arc<Mutex<Vec<u8>>>);

const TAIL: usize = 4 << 10;

impl Tail {
    /// Reads all there is, in a thread of its own.
    pub fn of(mut from: impl Read + Send + 'static) -> Tail {
        let t = Tail::default();
        let mine = t.clone();
        std::thread::spawn(move || {
            let mut b = [0; 4096];
            while let Ok(n @ 1..) = from.read(&mut b) {
                let mut t = mine.0.lock().unwrap_or_else(PoisonError::into_inner);
                t.extend_from_slice(&b[..n]);
                let more = t.len().saturating_sub(TAIL);
                t.drain(..more);
            }
        });
        t
    }

    pub fn text(&self) -> String {
        let t = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&t).chars().filter(|c| !c.is_control() || *c == '\n').collect()
    }
}

pub struct Running {
    /// Until somebody takes it.
    pub process: Option<Child>,
    /// In the order of `Machine::ports`.
    pub ports: Vec<Arc<Stream>>,
    pub accel: Accel,
    /// What the program that is the machine has complained about.
    pub complaints: Tail,
    pub console: Tail,
}

/// What can make a machine here.
pub enum Engine {
    Qemu(Qemu),
}

impl Engine {
    pub fn find(folder: &Folder) -> Result<Engine, String> {
        Qemu::find(folder).map(Engine::Qemu).ok_or_else(|| qemu::HOW_TO_GET_IT.into())
    }

    /// Starts it. It ends when this process ends, and with the calling thread.
    pub fn start(&self, m: &Machine) -> io::Result<Running> {
        match self {
            Engine::Qemu(q) => q.start(m),
        }
    }
}

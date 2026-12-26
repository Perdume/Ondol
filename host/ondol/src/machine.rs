//! A machine, whoever makes it: the engine that is built in, or QEMU.

use crate::builtin;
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

impl Machine {
    /// Nothing on this computer is changed by it.
    pub fn only_reads(&self) -> bool {
        self.net == Net::None && self.disks.iter().all(|d| !d.writable)
    }
}

/// What makes a processor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Accel {
    Kvm,
    Whpx,
    /// QEMU translates every instruction.
    Tcg,
    /// This program does, and faster. It works everywhere.
    Builtin,
}

const NAMES: [(Accel, &str); 4] = [(Accel::Kvm, "kvm"), (Accel::Whpx, "whpx"), (Accel::Tcg, "tcg"), (Accel::Builtin, "builtin")];

impl Accel {
    pub fn name(self) -> &'static str {
        NAMES[self as usize].1
    }
    pub fn parse(name: &[u8]) -> Option<Accel> {
        NAMES.iter().find(|n| n.1.as_bytes() == name).map(|n| n.0)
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
    Builtin,
}

/// Whoever wants to choose by himself writes "qemu" or "builtin" into this variable.
pub const CHOICE: &str = "ONDOL_ENGINE";

impl Engine {
    /// QEMU is better only where it can use what the processor has for virtual machines. Without that, the engine that
    /// is built in is faster, and it is always there.
    pub fn find(folder: &Folder) -> Result<Engine, String> {
        let qemu = || Qemu::find(folder).map(Engine::Qemu);
        let choice = std::env::var_os(CHOICE).unwrap_or_default();
        match choice.to_str() {
            Some("") => Ok(if qemu::accel().0 == Accel::Tcg { None } else { qemu() }.unwrap_or(Engine::Builtin)),
            Some("builtin") => Ok(Engine::Builtin),
            Some("qemu") => qemu().ok_or_else(|| qemu::HOW_TO_GET_IT.into()),
            _ => Err(format!("{CHOICE}={}: qemu나 builtin이어야 합니다.", choice.to_string_lossy())),
        }
    }

    /// What makes the processors, and why it is not something else.
    pub fn accel(&self) -> (Accel, String) {
        let (best, why) = qemu::accel();
        match self {
            Engine::Qemu(_) => (best, why),
            Engine::Builtin if best == Accel::Tcg => (Accel::Builtin, format!("{why} QEMU 없이 내장 엔진으로 명령어를 번역해서 돕니다.")),
            Engine::Builtin => (Accel::Builtin, "내장 엔진으로 명령어를 번역해서 돕니다. 이 컴퓨터의 가상화를 쓸 수 있으니 QEMU가 있으면 더 빨라집니다.".into()),
        }
    }

    /// Starts it. It ends when this process ends, and with the calling thread.
    pub fn start(&self, m: &Machine) -> io::Result<Running> {
        match self {
            Engine::Qemu(q) => q.start(m),
            Engine::Builtin => builtin::start(m),
        }
    }
}

//! A machine for one file that nobody trusts. It can read the system and nothing else, has no network and no way to this
//! computer but one channel, and never sees a second file. It is this process's own, or one that `ondol drop --serve`
//! has kept warm.

use crate::choice;
use crate::folder::{self, Folder};
use crate::link::{self, HELLO};
use crate::machine::{Disk, Engine, Machine, Net, Running};
use ondol_proto::quarantine;
use ondol_proto::{Dec, Enc};
use ondol_sys::{Child, Stream};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The guest gives 96 MiB of it to the program that opens the file. The rest is for the system, and for what that
/// program is made of.
const MEMORY_MIB: u32 = 176;
const PROCESSORS: u32 = 2;
/// Until the guest is ready. Without virtualization, on a busy computer, it may take a while.
pub const BOOT: Duration = Duration::from_secs(45);
const PORT: &str = "ondol.ch2";

/// What is said to `ondol drop --serve`, in frames, and what it says.
pub mod words {
    /// How is it? The answer is `STATE`: a byte, and the number of the process if it is `READY`.
    pub const ASK: u8 = 1;
    /// I want the machine. The answer is `STATE`. If that is `READY`, the machine is mine.
    pub const TAKE: u8 = 2;
    /// For the machine, and from it.
    pub const BYTES: u8 = 3;
    /// The machine has served. Nobody has to answer: once it is gone, the connection ends.
    pub const BURN: u8 = 4;
    pub const STATE: u8 = 129;
    pub const PREPARING: u8 = 0;
    pub const READY: u8 = 1;
}

/// The folder in `state/` of the one that keeps a warm machine. No instance can have this name.
pub fn door(folder: &Folder) -> PathBuf {
    folder.state(".drop")
}

/// Why there is no more to read.
pub enum Stop {
    TimeIsUp,
    /// The machine is gone.
    Gone,
}

pub struct Cell {
    /// Of the machine.
    pub pid: u32,
    stream: Arc<Stream>,
    /// None if it belongs to another process.
    machine: Option<Running>,
    /// What has come from there and has not been read yet, from `at` on.
    came: Vec<u8>,
    at: usize,
}

/// The state of the one that keeps a warm machine, and the machine if it is ready. None if there is nobody.
pub fn ask(folder: &Folder, question: u8) -> Option<(u8, u32, Stream)> {
    let s = ondol_sys::connect(&door(folder)).ok()??;
    s.limit_reads(Some(Duration::from_secs(5))).ok()?;
    let hello = link::receive(&s).ok()??;
    link::send(&s, &Enc::frame().end(question, 0, 0)).ok()?;
    let (h, body) = link::receive(&s).ok()??;
    let mut d = Dec::new(&body);
    let (state, pid) = (d.u8().ok()?, d.u32().ok()?);
    (hello.0.kind == HELLO && h.kind == words::STATE).then_some((state, pid, s))
}

/// The last lines of what a machine has said, for a person.
fn last_words(m: &Running) -> String {
    let last = |t: String| t.trim().lines().rev().take(3).collect::<Vec<_>>().into_iter().rev().map(|l| format!("\n  {l}")).collect::<String>();
    last(m.complaints.text()) + &last(m.console.text())
}

/// A new machine, once it is ready. The thread that has started it has to stay.
pub fn boot(folder: &Folder, engine: &Engine, time: Duration) -> Result<Running, NotReady> {
    let m = Machine {
        folder: folder.root().into(),
        kernel: folder::KERNEL.into(),
        line: "init=/sbin/ondold ondol.root=vda1 ondol.launcher ondol.mode=quarantine".into(),
        memory_mib: MEMORY_MIB,
        processors: PROCESSORS,
        disks: vec![Disk { file: folder::SYSTEM.into(), writable: false }],
        ports: vec![PORT],
        net: Net::None,
    };
    let mut m = engine.start(&m).map_err(|e| NotReady::Failed(format!("검역할 기계를 띄울 수 없습니다: {e}")))?;
    let end = Instant::now() + time;
    let mut hello = [0; quarantine::HELLO.len()];
    let r = read(&m.ports[0], &mut hello, end);
    if r.is_ok() && hello == quarantine::HELLO {
        return Ok(m);
    }
    let pid = m.process.as_ref().map_or(0, Child::pid);
    burn(&mut m);
    choice::doubt(folder);
    // So that everything it has to say is here.
    std::thread::sleep(Duration::from_millis(20));
    Err(match r {
        Ok(()) => NotReady::Strange(pid),
        Err(Stop::TimeIsUp) => NotReady::Failed(format!("검역할 기계가 {}초를 기다려도 대답이 없습니다.{}", time.as_secs(), last_words(&m))),
        Err(Stop::Gone) => NotReady::Failed(format!("검역할 기계가 켜지다가 멈췄습니다.{}", last_words(&m))),
    })
}

pub enum NotReady {
    /// Why there is no machine, for a person.
    Failed(String),
    /// Its first words were not the right ones. It was this process.
    Strange(u32),
}

/// Until it is gone.
pub fn burn(m: &mut Running) {
    if let Some(p) = &mut m.process {
        let _ = p.end();
    }
}

fn read(from: &Stream, b: &mut [u8], end: Instant) -> Result<(), Stop> {
    let mut done = 0;
    while done < b.len() {
        done += some(from, &mut b[done..], end)?;
    }
    Ok(())
}

fn some(from: &Stream, b: &mut [u8], end: Instant) -> Result<usize, Stop> {
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Stop::TimeIsUp);
        }
        match from.limit_reads(Some(left)).and_then(|()| { from }.read(b)) {
            Ok(0) => return Err(Stop::Gone),
            Ok(n) => return Ok(n),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
            Err(_) => return Err(Stop::Gone),
        }
    }
}

impl Cell {
    /// The warm one, if there is one.
    pub fn warm(folder: &Folder) -> Option<Cell> {
        let (state, pid, stream) = ask(folder, words::TAKE)?;
        (state == words::READY).then(|| Cell { pid, stream: Arc::new(stream), machine: None, came: Vec::new(), at: 0 })
    }

    pub fn own(machine: Running) -> Cell {
        let pid = machine.process.as_ref().map_or(0, Child::pid);
        Cell { pid, stream: machine.ports[0].clone(), machine: Some(machine), came: Vec::new(), at: 0 }
    }

    pub fn is_warm(&self) -> bool {
        self.machine.is_none()
    }

    /// To close it is to end whatever is done with this machine.
    #[cfg(windows)]
    pub fn line(&self) -> Arc<Stream> {
        self.stream.clone()
    }

    /// Gives it all of this, in a thread of its own: a machine that has been taken over may not want it.
    pub fn give(&self, parts: [Vec<u8>; 2]) {
        const PIECE: usize = 256 << 10;
        let (to, frames) = (self.stream.clone(), self.is_warm());
        std::thread::spawn(move || {
            parts.iter().flat_map(|p| p.chunks(PIECE)).try_for_each(|p| {
                // An error means that the machine is gone, and then there is nothing more to read, either.
                if frames { link::send(&to, &Enc::frame().raw(p).end(words::BYTES, 0, 0)) } else { (&*to).write_all(p) }
            })
        });
    }

    /// Fills all of `b`.
    pub fn read(&mut self, mut b: &mut [u8], end: Instant) -> Result<(), Stop> {
        if self.machine.is_some() {
            return read(&self.stream, b, end);
        }
        while !b.is_empty() {
            if self.at == self.came.len() {
                let left = end.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(Stop::TimeIsUp);
                }
                // Frames come whole, so after this time none is on the way.
                let got = self.stream.limit_reads(Some(left)).and_then(|()| link::receive(&self.stream));
                (self.came, self.at) = match got {
                    Ok(Some((h, body))) if h.kind == words::BYTES => (body, 0),
                    Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return Err(Stop::TimeIsUp),
                    _ => return Err(Stop::Gone),
                };
            }
            let n = b.len().min(self.came.len() - self.at);
            let (now, later) = b.split_at_mut(n);
            now.copy_from_slice(&self.came[self.at..][..n]);
            (b, self.at) = (later, self.at + n);
        }
        Ok(())
    }

    /// The machine is gone when this comes back.
    pub fn burn(mut self) {
        if let Some(m) = &mut self.machine {
            return burn(m);
        }
        const PATIENCE: Duration = Duration::from_secs(10);
        let _ = link::send(&self.stream, &Enc::frame().end(words::BURN, 0, 0)).and_then(|()| self.stream.limit_reads(Some(PATIENCE)));
        let mut rest = vec![0; 64 << 10];
        while matches!((&*self.stream).read(&mut rest), Ok(1..)) {}
    }
}

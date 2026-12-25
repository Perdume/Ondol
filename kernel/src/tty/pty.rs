//! Pairs of terminals. Programs run on one end, /dev/pts/N, as if it were a real terminal; whoever
//! opened /dev/ptmx has the other end, reads what they print and types what they read.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::Ordering::Relaxed;

use super::{INPUT_SIZE, ICANON, SIGHUP, Sink, Terminal, hang_up};
use crate::errno::{Errno, Res};
use crate::mm::memcg::Charge;
use crate::mm::pieces::Pieces;
use crate::mm::user::Uio;
use crate::proc::signal::{self, SigInfo};
use crate::proc::{self, current};
use crate::sync::{KCell, WaitQueue};
use crate::vfs::abi::*;
use crate::vfs::{File, Stat, Status};

/// Device number of the ends for programs.
pub const MAJOR: u32 = 136;
/// Pairs at any one time, as on Linux.
const MOST: u32 = 4096;

/// What a terminal has when there is somebody at the other end instead of a line.
pub struct Pair {
    pub number: u32,
    pub uid: u32,
    pub gid: u32,
    ends: KCell<Ends>,
    /// The master sleeps here for output, and for room for what it types.
    for_output: WaitQueue,
    for_room: WaitQueue,
}

struct Ends {
    /// How many have the end for programs open.
    programs: u32,
    /// Somebody had it open once and nobody has now.
    left: bool,
    /// Nobody may open it yet (`unlockpt`).
    locked: bool,
    /// The master is gone, and nobody will ever read or type here again.
    over: bool,
}

/// Every pair whose master is open.
static PAIRS: KCell<BTreeMap<u32, Weak<Terminal>>> = KCell::new(BTreeMap::new());

/// Pair `n`.
pub fn number(n: u32) -> Option<Arc<Terminal>> {
    PAIRS.with(|p| p.get(&n)?.upgrade())
}

/// The numbers in use, in order.
pub fn list() -> Vec<u32> {
    PAIRS.with(|p| p.keys().copied().collect())
}

/// Owner and group of the device of pair `n`.
pub fn owner(n: u32) -> Option<(u32, u32)> {
    number(n)?.pair.as_ref().map(|p| (p.uid, p.gid))
}

pub(super) fn find(wanted: impl Fn(&Arc<Terminal>) -> bool) -> Option<Arc<Terminal>> {
    // Not under the lock: the last reference to a terminal could be dropped there.
    let all: Vec<_> = PAIRS.with(|p| p.values().filter_map(Weak::upgrade).collect());
    all.into_iter().find(wanted)
}

impl Pair {
    /// A program opens its end.
    pub(super) fn entered(&self) -> Res<()> {
        self.ends.with(|e| {
            if e.locked || e.over {
                return Err(Errno::EIO);
            }
            e.programs += 1;
            e.left = false;
            Ok(())
        })
    }

    /// A program closes its end.
    pub(super) fn left(&self, term: &Terminal) {
        let last = self.ends.with(|e| {
            e.programs -= 1;
            e.left = e.programs == 0;
            e.left
        });
        if last {
            self.output(term);
        }
    }

    /// There is something to read for the master.
    pub(super) fn output(&self, term: &Terminal) {
        self.for_output.wake_all();
        term.tell_poll();
    }

    /// Programs have read something.
    pub(super) fn consumed(&self, term: &Terminal) {
        self.for_room.wake_all();
        term.tell_poll();
    }
}

struct Master {
    status: Status,
    term: Arc<Terminal>,
    _paid: Charge,
}

/// What a pair costs with the lines that wait in both directions.
const COST: usize = size_of::<Terminal>() + 8192;

/// Opens /dev/ptmx: a new pair.
pub(super) fn open_master(flags: u32) -> Res<Arc<dyn File>> {
    let (cred, status, paid) = (current().cred(), Status::new(flags)?, Charge::small(COST)?);
    let make = |number| {
        let pair = Pair {
            number,
            uid: cred.euid,
            gid: cred.egid,
            ends: KCell::new(Ends { programs: 0, left: false, locked: true, over: false }),
            for_output: WaitQueue::new(),
            for_room: WaitQueue::new(),
        };
        Arc::new(Terminal::new(Sink::Master(VecDeque::new()), makedev(MAJOR, number), Some(pair)))
    };
    loop {
        let free = |p: &BTreeMap<u32, _>| (0..MOST).find(|n| !p.contains_key(n));
        let n = PAIRS.with(|p| free(p)).ok_or(Errno::ENOSPC)?;
        let term = make(n);
        let mine = PAIRS.with(|p| {
            let vacant = !p.contains_key(&n);
            if vacant {
                p.insert(n, Arc::downgrade(&term));
            }
            vacant
        });
        if mine {
            return Ok(Arc::new(Master { status, term, _paid: paid }));
        }
    }
}

const TIOCSIG: u32 = 0x4004_5436;
const TIOCSPTLCK: u32 = 0x4004_5431;
const TIOCGPTN: u32 = 0x8004_5430;
const TIOCGPTLCK: u32 = 0x8004_5439;
const TIOCGPTPEER: u32 = 0x5441;

impl Master {
    fn pair(&self) -> &Pair {
        self.term.pair.as_ref().expect("a master without a pair")
    }

    /// The output that waits, if there is any or never will be again.
    fn waiting(&self) -> Option<usize> {
        let n = self.term.t.with(|t| match &t.sink {
            Sink::Master(q) => q.len(),
            Sink::Serial => 0,
        });
        (n > 0 || self.pair().ends.with(|e| e.left)).then_some(n)
    }

    /// Room for typed bytes. A line that is too long takes no room: the rest of it gets lost.
    fn room(&self) -> usize {
        self.term.t.with(|t| if t.termios.l(ICANON) { INPUT_SIZE } else { INPUT_SIZE - 1 - t.input.len })
    }

    fn wait(&self, q: &WaitQueue, cond: impl FnMut() -> Option<()>) -> Res<()> {
        if self.status.nonblock() {
            return Err(Errno::EAGAIN);
        }
        q.wait_int(None, cond).map_err(|_| Errno::ERESTARTSYS)
    }
}

impl File for Master {
    fn status(&self) -> &Status {
        &self.status
    }

    fn stat(&self) -> Res<Stat> {
        Ok(Stat { mode: S_IFCHR | 0o666, nlink: 1, rdev: makedev(5, 2), ..Stat::default() })
    }

    fn read(&self, u: &mut Uio) -> Res {
        loop {
            match self.waiting() {
                Some(0) => return Err(Errno::EIO),
                Some(n) => {
                    let mut to = Pieces::pin(u, n)?;
                    let got = self.term.t.with(|t| {
                        let Sink::Master(q) = &mut t.sink else { return 0 };
                        let n = q.len().min(to.len());
                        let (a, b) = q.as_slices();
                        let first = n.min(a.len());
                        to.store(&a[..first]);
                        to.store(&b[..n - first]);
                        q.drain(..n);
                        n
                    });
                    u.back(to.len() - got);
                    if got > 0 {
                        self.term.writers.wake_all();
                        self.term.tell_poll();
                        return Ok(got);
                    }
                }
                None => self.wait(&self.pair().for_output, || self.waiting().map(|_| ()))?,
            }
        }
    }

    fn write(&self, u: &mut Uio) -> Res {
        let mut done = 0;
        let mut chunk = [0; 256];
        while u.remaining() > 0 {
            let room = self.room().min(chunk.len());
            if room == 0 {
                match self.wait(&self.pair().for_room, || (self.room() > 0).then_some(())) {
                    Ok(()) => continue,
                    Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
                }
            }
            match u.next(room) {
                Ok(Some(p)) => {
                    let chunk = &mut chunk[..p.len()];
                    p.load(0, chunk);
                    drop(p);
                    self.term.input(chunk);
                    self.pair().for_output.wake_all(); // echoes
                    done += chunk.len();
                }
                Ok(None) => break,
                Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
            }
        }
        Ok(done)
    }

    fn poll(&self) -> u32 {
        let mut e = 0;
        if self.term.t.with(|t| matches!(&t.sink, Sink::Master(q) if !q.is_empty())) {
            e |= POLLIN | POLLRDNORM;
        }
        if self.room() > 0 {
            e |= POLLOUT | POLLWRNORM;
        }
        if self.pair().ends.with(|e| e.left) {
            e |= POLLHUP;
        }
        e
    }

    fn news(&self) -> u64 {
        self.term.news.load(Relaxed)
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> Res {
        let space = proc::space();
        if let Some(r) = self.term.common_ioctl(cmd, arg) {
            return r;
        }
        match cmd {
            TIOCGPTN => space.put(arg, &self.pair().number)?,
            TIOCSPTLCK => {
                let lock = space.get::<i32>(arg)? != 0;
                self.pair().ends.with(|e| e.locked = lock);
            }
            TIOCGPTLCK => space.put(arg, &(self.pair().ends.with(|e| e.locked) as i32))?,
            TIOCGPTPEER => {
                let file = self.term.clone().open(arg as u32, false)?;
                let files = current().files.with(|f| f.clone());
                return Ok(files.install(file, arg as u32 & O_CLOEXEC != 0)? as usize);
            }
            TIOCSIG => {
                let foreground = self.term.foreground();
                if arg == 0 || arg > 64 {
                    return Err(Errno::EINVAL);
                }
                if foreground != 0 {
                    signal::send_group(foreground, SigInfo::kernel(arg as u32));
                }
            }
            super::TIOCGPGRP => space.put(arg, &proc::number_of(self.term.foreground()))?,
            super::TIOCGSID => {
                let sid = self.term.t.with(|t| t.session).ok_or(Errno::ENOTTY)?;
                space.put(arg, &proc::number_of(sid))?;
            }
            super::TIOCOUTQ => space.put(arg, &0u32)?,
            FIONREAD => space.put(arg, &(self.waiting().unwrap_or(0) as u32))?,
            super::TCFLSH | super::TCSBRK | super::TCSBRKP => {}
            _ => return Err(Errno::ENOTTY),
        }
        Ok(0)
    }

    fn label(&self) -> String {
        "/dev/ptmx".into()
    }
}

/// The terminal is gone: programs that still have it open get an error or an end of file, and its
/// session hears of it.
impl Drop for Master {
    fn drop(&mut self) {
        PAIRS.with(|p| p.remove(&self.pair().number));
        self.pair().ends.with(|e| e.over = true); // before the hang-up, see `Terminal::open`
        let (session, foreground) = self.term.t.with(|t| {
            t.hang_up();
            (t.session.take(), core::mem::take(&mut t.foreground))
        });
        self.term.stir();
        if let Some(leader) = session.and_then(proc::find) {
            signal::send(&leader, SigInfo::kernel(SIGHUP));
        }
        hang_up(foreground);
    }
}


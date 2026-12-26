//! Processes and threads: who exists, who belongs to whom, and what they share.
//!
//! A [`Process`] is what `getpid` names: files, credentials, signal handlers, children. A
//! [`Thread`] is the part of a scheduler task that system calls care about. A thread ends in one
//! place only, [`return_to_user`], because a kernel stack that is abandoned halfway would keep
//! whatever its frames own.
//!
//! Two kinds of locks keep this in order, and they are taken in this order (docs/SMP_PROC.md,
//! section 3). [`TREE`] is about who exists: numbers, parents and children, groups and sessions,
//! and the step from living to dead. `Process::sig` is about what the threads of one process have
//! to agree on: which of them there are, signals, stopping and ending. Never are the `sig` of two
//! processes held at once. What the scheduler asks with its own locks held (`signal_pending`) can
//! be answered from atomic copies.

mod elf;
mod exec;
mod exit;
mod fork;
pub mod futex;
pub mod ns;
pub mod signal;
mod timer;

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::Ordering::{Relaxed, SeqCst};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64};

use crate::arch::{self, TrapFrame};
use crate::cmdline;
use crate::errno::{Errno, Res};
use crate::mm::frame;
use crate::mm::memcg::{Charge, Member};
use crate::mm::space::{ArgSpan, Limits, Space};
use crate::sched::{self, Task};
use crate::sync::{KCell, WaitQueue};
use crate::vfs::{self, Exe, FdTable, FsCtx, Place};

pub use exec::{execve, execveat};
pub use exit::{
    Selector, WALL, WCLONE, WCONTINUED, WEXITED, WNOHANG, WNOTHREAD, WNOWAIT, WUNTRACED, Waited, exit_group, exit_one, wait,
};
pub use fork::{VFORK_FLAGS, clone, unshare};
pub use ns::PidNs;
pub use signal::{breathe, fatal_pending, raise, return_to_user, signal_pending, temp_sigmask, user_trap};
pub use timer::{ITIMER_REAL, Itimer, deadline, tick};

pub use crate::syscall::uname;

use ns::{Pid, Spaces};
use signal::{SigAction, SigQueue, SigState};

/// Process and thread numbers go from 1 to here and then start over.
pub const PID_MAX: u32 = 32768;

pub const RLIM_INFINITY: u64 = u64::MAX;
pub const RLIMIT_CPU: usize = 0;
pub const RLIMIT_DATA: usize = 2;
pub const RLIMIT_STACK: usize = 3;
pub const RLIMIT_CORE: usize = 4;
pub const RLIMIT_NPROC: usize = 6;
pub const RLIMIT_NOFILE: usize = 7;
pub const RLIMIT_MEMLOCK: usize = 8;
pub const RLIMIT_AS: usize = 9;
pub const RLIM_COUNT: usize = 16;

/// User and group identities. The effective ones also decide about files.
#[derive(Clone)]
pub struct Cred {
    pub uid: u32,
    pub euid: u32,
    pub suid: u32,
    pub gid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub groups: Arc<[u32]>,
}

/// CPU time in nanoseconds.
#[derive(Clone, Copy, Default)]
pub struct Times {
    pub user: u64,
    pub system: u64,
    pub children_user: u64,
    pub children_system: u64,
}

/// Signal state for /proc, one bit per signal.
pub struct SigMasks {
    pub pending: u64,
    pub blocked: u64,
    pub ignored: u64,
    pub caught: u64,
}

pub struct Process {
    /// Its number in the kernel. What programs call it is in `id`.
    pub pid: u32,
    pub id: Arc<Pid>,
    pub files: KCell<Arc<FdTable>>,
    pub fs: KCell<Arc<KCell<FsCtx>>>,

    spaces: KCell<Spaces>,
    family: InTree<Family>,
    /// Woken when a child has news.
    child_news: WaitQueue,
    /// Woken when a thread is gone, for `execve`.
    thread_gone: WaitQueue,
    /// Stopped threads sleep here.
    resume: WaitQueue,

    /// These two change only with the tree locked.
    pgid: AtomicU32,
    sid: AtomicU32,
    /// Gave up the session's terminal with TIOCNOTTY.
    pub no_tty: AtomicBool,
    /// /proc/PID/oom_score_adj
    pub oom_adj: AtomicI32,
    /// The signal that tells the parent about the end; 0 for none.
    exit_signal: AtomicU32,
    /// The signal that it gets itself when its parent ends; 0 for none.
    pub death_signal: AtomicU32,
    /// It has said that it wants no more rights, which nobody gets here from starting a program anyway.
    pub no_new_rights: AtomicBool,
    /// Counts signals to its whole group, so that `clone` can tell whether the child missed one.
    group_signals: AtomicU32,

    /// Made of the constants below. DYING and STOPPED change only with `sig` locked, ZOMBIE only
    /// with the tree locked.
    flags: AtomicU32,
    /// What `wait` will report. Final once the process is dying.
    status: AtomicI32,
    sig: KCell<SigState>,
    /// Signals for no thread in particular. Changes only with `sig` locked.
    pending: SigQueue,

    cred: KCell<Cred>,
    rlimits: KCell<[(u64, u64); RLIM_COUNT]>,
    comm: KCell<[u8; 16]>,
    exe: KCell<Option<Exe>>,
    start_ns: u64,
    /// Largest resident set, in pages: of this process at its last look, and of its children.
    peak_rss: [AtomicU64; 2],
    itimers: KCell<[Itimer; 3]>,
    cpu_warned: AtomicU64,
    /// Who pays for its memory.
    pub member: Member,
    _paid: Charge,
}

/// The process has to end: each thread does so as soon as it is about to run user code.
const DYING: u32 = 1;
/// Its threads stop, or have stopped, for job control.
const STOPPED: u32 = 2;
/// Only its number and its status are left.
const ZOMBIE: u32 = 4;
/// It has loaded a program of its own.
const EXECED: u32 = 8;

struct Family {
    parent: Weak<Process>,
    /// Living and dead children; a dead one stays until somebody waits for it.
    children: Vec<Arc<Process>>,
    /// Keep the numbers of its group and its session from being used for somebody else.
    group: Option<Arc<Pid>>,
    session: Option<Arc<Pid>>,
}

/// What a thread has of its own. Lives inside its scheduler task. Others look at the atomic parts
/// at any time; the rest is for the thread itself.
pub struct Thread {
    id: KCell<Arc<Pid>>,
    blocked: AtomicU64,
    /// The mask to go back to when a temporary one (`sigsuspend`, `ppoll`) has served, or `NO_MASK`.
    saved_mask: AtomicU64,
    /// Changes only with the process's `sig` locked.
    pending: SigQueue,
    /// Signals `sigtimedwait` is waiting for right now.
    awaited: AtomicU64,
    altstack: KCell<signal::AltStack>,
    /// Vector, error code and address of the last fault, for signal frames.
    fault: KCell<(u64, u64, u64)>,
    /// Where to write 0 and wake a futex when this thread ends.
    clear_tid: AtomicU64,
    /// Parent that sleeps until this thread leaves the shared address space.
    vfork: KCell<Option<Arc<fork::Gate>>>,
    /// End time of the running call's sleep, and the one to take over when it is restarted.
    deadline: AtomicU64,
    resume_deadline: KCell<Option<u64>>,
    /// This thread, not the whole process, has to end with this status, unless it is `STAYS`.
    exiting: AtomicI32,
    /// Has stopped and waits for the end of the stop. Changes only with `sig` locked.
    halted: AtomicBool,
    /// Sleeping where ordinary signals have to wait: only the thread's end interrupts it.
    parked: AtomicBool,
    /// Does nothing, and will be at the edge of user mode when it goes on: as good as frozen.
    rests: AtomicBool,
}

/// No wait status looks like this.
const STAYS: i32 = -1;
/// No mask looks like this, for SIGKILL is never blocked.
const NO_MASK: u64 = u64::MAX;

impl Thread {
    fn new(id: Arc<Pid>, blocked: u64) -> Self {
        Thread {
            id: KCell::new(id),
            blocked: AtomicU64::new(blocked),
            saved_mask: AtomicU64::new(NO_MASK),
            pending: SigQueue::new(),
            awaited: AtomicU64::new(0),
            altstack: KCell::new(signal::AltStack::NONE),
            fault: KCell::new((0, 0, 0)),
            clear_tid: AtomicU64::new(0),
            vfork: KCell::new(None),
            deadline: AtomicU64::new(0),
            resume_deadline: KCell::new(None),
            exiting: AtomicI32::new(STAYS),
            halted: AtomicBool::new(false),
            parked: AtomicBool::new(false),
            rests: AtomicBool::new(false),
        }
    }

    /// The number that it knows itself by.
    pub fn own_number(&self) -> u32 {
        self.id.with(|i| i.own())
    }

    pub fn set_clear_tid(&self, va: u64) {
        self.clear_tid.store(va, Relaxed);
    }

    fn is_exiting(&self) -> bool {
        self.exiting.load(SeqCst) != STAYS
    }
}

/// Who exists and who belongs to whom. There is only this one.
struct Tree {
    pids: BTreeMap<u32, Arc<Process>>,
    tids: BTreeMap<u32, Arc<Task>>,
}

static TREE: KCell<Tree> = KCell::new(Tree { pids: BTreeMap::new(), tids: BTreeMap::new() });

/// A part of a process that belongs to the tree. It can be reached only through the locked tree.
struct InTree<T>(UnsafeCell<T>);

// SAFETY: there is one `Tree`, inside `TREE`. Whoever has a reference to it has the lock, and the
// borrow of the tree lasts as long as that of the content.
unsafe impl<T: Send> Sync for InTree<T> {}

impl<T> InTree<T> {
    fn get<'a>(&'a self, _: &'a Tree) -> &'a T {
        // SAFETY: the tree is locked and lent, so nobody has it mutably.
        unsafe { &*self.0.get() }
    }

    fn get_mut<'a>(&'a self, _: &'a mut Tree) -> &'a mut T {
        // SAFETY: the tree is locked and lent mutably, so nobody else has any part of it.
        unsafe { &mut *self.0.get() }
    }
}

/// As many threads as fit in a quarter of the memory, for each needs about 32 pages of the
/// kernel's. Without a limit, a process that only forks would take the machine down.
fn threads_max() -> usize {
    frame::total_pages() / 128 * 4
}

/// The process of the running task. Kernel tasks have none.
#[track_caller]
pub fn current() -> Arc<Process> {
    sched::current().proc().clone()
}

/// The address space of the running task.
pub fn space() -> Arc<Space> {
    sched::current().space()
}

pub fn find(pid: u32) -> Option<Arc<Process>> {
    TREE.with(|t| t.pids.get(&pid).cloned())
}

/// The number in the kernel of what the running process calls by this one: a process, thread, group or session.
/// One that nobody has if there is no such thing.
pub fn id_of(number: u32) -> u32 {
    current().id.ns.who(number).unwrap_or(i32::MAX as u32)
}

/// Whom the running process calls by this number.
pub fn by_number(number: u32) -> Option<Arc<Process>> {
    find(id_of(number))
}

pub fn thread_by_number(number: u32) -> Option<Arc<Task>> {
    let tid = id_of(number);
    TREE.with(|t| t.tids.get(&tid).cloned())
}

/// What the running process calls the process, thread or group with this number of the kernel's. 0 if it cannot
/// see it.
pub fn number_of(id: u32) -> u32 {
    current().id.ns.number_of(id)
}

pub fn pid_list() -> Vec<u32> {
    TREE.with(|t| t.pids.keys().copied().collect())
}

/// Threads in the whole system, for `sysinfo` and /proc/loadavg.
pub fn thread_total() -> usize {
    TREE.with(|t| t.tids.len())
}

pub fn all() -> Vec<Arc<Process>> {
    TREE.with(|t| t.pids.values().cloned().collect())
}

/// Every process of a group, dead ones that nobody has waited for included.
pub fn group(pgid: u32) -> Vec<Arc<Process>> {
    TREE.with(|t| t.group(pgid).cloned().collect())
}

/// Waits like `wait_int`, but nothing short of the thread's end gets through; then it is None.
fn wait_killable<R>(q: &WaitQueue, mut cond: impl FnMut() -> Option<R>) -> Option<R> {
    let t = sched::current();
    t.th().parked.store(true, SeqCst);
    let r = loop {
        // Every signal wakes us, but `parked` lets us sleep on while it is pending.
        match q.wait_int(None, &mut cond) {
            Ok(r) => break Some(r),
            Err(_) if signal::is_doomed(&t) => break None,
            Err(_) => {}
        }
    };
    t.th().parked.store(false, SeqCst);
    r
}

/// `wait_killable` for somebody who does nothing afterwards but go back to user mode.
fn rest_until(q: &WaitQueue, mut cond: impl FnMut() -> bool) {
    let t = sched::current();
    t.th().rests.store(true, SeqCst);
    wait_killable(q, || cond().then_some(()));
    t.th().rests.store(false, SeqCst);
}

impl Tree {
    fn group(&self, pgid: u32) -> impl Iterator<Item = &Arc<Process>> {
        self.pids.values().filter(move |p| p.pgid() == pgid)
    }

    /// Does any living process belong to this group within this session?
    fn group_exists(&self, pgid: u32, sid: u32) -> bool {
        self.group(pgid).any(|p| p.sid() == sid)
    }

    /// A group is orphaned when no member has a parent in another group of the same session: then
    /// there is no shell left that could continue it, and stopping it would be for ever.
    fn is_orphaned(&self, pgid: u32) -> bool {
        !self.group(pgid).any(|p| {
            !p.is_zombie()
                && p.parent_in(self).is_some_and(|up| up.pgid() != pgid && up.sid() == p.sid())
        })
    }
}

/// May the running process do things to the machine itself: its disks, its clock, its log? Being root in a PID
/// namespace of one's own is not enough.
pub fn rules_machine() -> bool {
    let p = current();
    p.id.ns.is_first() && p.cred.with(|c| c.euid) == 0
}

/// The first process of all.
pub fn init_process() -> Option<Arc<Process>> {
    find(1)
}

/// PID 1's address space, which running out of memory must not take down.
pub fn init_space() -> Option<Arc<Space>> {
    init_process()?.space()
}

/// How many processes were killed because memory had run out.
static OOM_KILLS: AtomicU64 = AtomicU64::new(0);

pub fn oom_kills() -> u64 {
    OOM_KILLS.load(Relaxed)
}

/// Kills every process that uses this address space, and returns the first.
pub fn oom_kill(space: &Arc<Space>, why: &str) -> Option<Arc<Process>> {
    let mut first = None;
    for p in all() {
        if !p.is_dying() && p.space().is_some_and(|s| Arc::ptr_eq(&s, space)) {
            kprintln!("{why}: Killed process {} ({})", p.pid, String::from_utf8_lossy(&p.comm()));
            p.die(signal::SIGKILL as i32);
            OOM_KILLS.fetch_add(1, Relaxed);
            first.get_or_insert(p);
        }
    }
    first
}

impl Process {
    #[allow(clippy::too_many_arguments, reason = "all that a process needs from the start")]
    fn new(
        id: Arc<Pid>,
        parent: Weak<Process>,
        files: Arc<FdTable>,
        fs: Arc<KCell<FsCtx>>,
        spaces: Spaces,
        acts: Arc<KCell<[SigAction; 64]>>,
        cred: Cred,
        member: Member,
        paid: Charge,
    ) -> Process {
        let pid = id.id();
        let mut rlimits = [(RLIM_INFINITY, RLIM_INFINITY); RLIM_COUNT];
        rlimits[RLIMIT_STACK].0 = 8 << 20;
        rlimits[RLIMIT_CORE].0 = 0;
        rlimits[RLIMIT_NPROC] = (threads_max() as u64 / 2, threads_max() as u64 / 2);
        rlimits[RLIMIT_NOFILE] = (1024, 4096);
        rlimits[RLIMIT_MEMLOCK] = (8 << 20, 8 << 20);
        Process {
            pid,
            id,
            files: KCell::new(files),
            fs: KCell::new(fs),
            spaces: KCell::new(spaces),
            family: InTree(UnsafeCell::new(Family { parent, children: Vec::new(), group: None, session: None })),
            child_news: WaitQueue::new(),
            thread_gone: WaitQueue::new(),
            resume: WaitQueue::new(),
            pgid: AtomicU32::new(pid),
            sid: AtomicU32::new(pid),
            no_tty: AtomicBool::new(false),
            oom_adj: AtomicI32::new(0),
            exit_signal: AtomicU32::new(signal::SIGCHLD),
            death_signal: AtomicU32::new(0),
            no_new_rights: AtomicBool::new(false),
            group_signals: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            status: AtomicI32::new(0),
            sig: KCell::new(SigState::new(acts)),
            pending: SigQueue::new(),
            cred: KCell::new(cred),
            rlimits: KCell::new(rlimits),
            comm: KCell::new([0; 16]),
            exe: KCell::new(None),
            start_ns: arch::now_ns(),
            peak_rss: [const { AtomicU64::new(0) }; 2],
            itimers: KCell::new([Itimer::default(); 3]),
            cpu_warned: AtomicU64::new(0),
            member,
            _paid: paid,
        }
    }

    // --- identity -------------------------------------------------------------------------

    fn parent_in(&self, t: &Tree) -> Option<Arc<Process>> {
        self.family.get(t).parent.upgrade()
    }

    pub fn parent(&self) -> Option<Arc<Process>> {
        TREE.with(|t| self.parent_in(t))
    }

    pub fn ppid(&self) -> u32 {
        self.parent().map_or(0, |p| p.pid)
    }

    /// Is it the first process of its PID namespace? Then it gets only the signals that it has asked for, and
    /// nobody there outlives it.
    pub fn is_init(&self) -> bool {
        self.id.own() == 1
    }

    pub fn spaces(&self) -> Spaces {
        self.spaces.with(|s| s.clone())
    }

    pub fn change_spaces(&self, f: impl FnOnce(&mut Spaces)) {
        let mut s = self.spaces();
        f(&mut s);
        drop(self.spaces.replace(s));
    }

    pub fn pgid(&self) -> u32 {
        self.pgid.load(Relaxed)
    }

    pub fn sid(&self) -> u32 {
        self.sid.load(Relaxed)
    }

    /// First process of its session.
    pub fn is_session_leader(&self) -> bool {
        self.sid() == self.pid
    }

    fn uid(&self) -> u32 {
        self.cred.with(|c| c.uid)
    }

    pub fn cred(&self) -> Cred {
        self.cred.with(|c| c.clone())
    }

    /// Looks at the credentials and changes them in one step.
    pub fn change_cred<R>(&self, f: impl FnOnce(&mut Cred) -> R) -> R {
        let (r, other) = self.cred.with(|c| {
            let before = (c.euid, c.egid);
            (f(c), before != (c.euid, c.egid))
        });
        // The parent may have no right to send signals to who it is now.
        if other {
            self.death_signal.store(0, Relaxed);
        }
        self.tell_limits();
        r
    }

    /// Soft and hard limit. Unknown resources are unlimited.
    pub fn rlimit(&self, resource: u32) -> (u64, u64) {
        self.rlimits.with(|l| l.get(resource as usize).copied().unwrap_or((RLIM_INFINITY, RLIM_INFINITY)))
    }

    /// Sets a limit unless `check` has something against it, which gets to see the one in force.
    /// Returns that one.
    pub fn set_rlimit(
        &self,
        resource: u32,
        limit: (u64, u64),
        check: impl FnOnce((u64, u64)) -> Res<()>,
    ) -> Res<(u64, u64)> {
        let old = self.rlimits.with(|l| {
            let l = &mut l[resource as usize];
            check(*l).map(|()| core::mem::replace(l, limit))
        })?;
        self.tell_limits();
        Ok(old)
    }

    /// Passes the limits on to the address space, after either has changed. Of two who do so at
    /// once, the last must not leave it with the limits as they were in between, so everybody
    /// makes sure that they still are the right ones.
    fn tell_limits(&self) {
        let Some(space) = self.space() else { return };
        loop {
            let lim = self.mem_limits();
            space.set_limits(lim);
            let now = self.mem_limits();
            if lim == now {
                break;
            }
        }
    }

    fn mem_limits(&self) -> Limits {
        let is_root = self.cred.with(|c| c.euid) == 0;
        self.rlimits.with(|l| Limits {
            stack: l[RLIMIT_STACK].0,
            data: l[RLIMIT_DATA].0,
            as_: l[RLIMIT_AS].0,
            locked: if is_root { RLIM_INFINITY } else { l[RLIMIT_MEMLOCK].0 },
        })
    }

    // --- state ----------------------------------------------------------------------------

    fn has(&self, flag: u32) -> bool {
        self.flags.load(SeqCst) & flag != 0
    }

    pub fn is_zombie(&self) -> bool {
        self.has(ZOMBIE)
    }

    pub fn is_dying(&self) -> bool {
        self.has(DYING)
    }

    /// Threads that have not ended yet.
    fn tasks(&self) -> Vec<Arc<Task>> {
        self.sig.with(|s| s.threads.clone())
    }

    /// Condemns the process: each thread ends as soon as it is about to run user code.
    fn die(&self, status: i32) {
        self.sig.with(|s| s.die(self, status));
    }

    /// Ends it as if by this signal, whatever it has to say about that.
    pub fn end_by(&self, sig: u32) {
        self.die(sig as i32);
    }

    // --- what /proc shows -----------------------------------------------------------------

    /// The letter `ps` prints.
    pub fn state_char(&self) -> char {
        if self.is_zombie() {
            return 'Z';
        }
        if self.has(STOPPED) {
            return 'T';
        }
        let mut c = 'S';
        for t in self.tasks() {
            match t.state() {
                sched::State::Ready | sched::State::Running => return 'R',
                sched::State::Sleeping { interruptible: false } => c = 'D',
                _ => {}
            }
        }
        c
    }

    /// Device number of the controlling terminal, 0 without one.
    pub fn tty_nr(&self) -> i32 {
        crate::tty::of(self).map_or(0, |t| t.dev() as i32)
    }

    /// Foreground group of the controlling terminal.
    pub fn tpgid(&self) -> Option<u32> {
        crate::tty::of(self).map(|t| t.foreground())
    }

    pub fn times(&self) -> Times {
        self.sig.with(|s| s.times())
    }

    pub fn start_ns(&self) -> u64 {
        self.start_ns
    }

    pub fn nice(&self) -> i32 {
        self.sig.with(|s| s.threads.first().map_or(0, |t| t.nice() as i32))
    }

    pub fn set_nice(&self, nice: i32) {
        self.tasks().iter().for_each(|t| t.set_nice(nice as i8));
    }

    pub fn threads(&self) -> Vec<u32> {
        self.sig.with(|s| s.threads.iter().map(|t| t.tid()).collect())
    }

    /// The processor that a thread runs on or ran on last.
    pub fn cpu_of(&self, tid: u32) -> usize {
        self.sig.with(|s| s.threads.iter().find(|t| t.tid() == tid).map_or(0, |t| t.cpu()))
    }

    /// The program's short name, at most 15 bytes.
    pub fn comm(&self) -> Vec<u8> {
        let c = self.comm.get();
        c[..c.iter().position(|&b| b == 0).unwrap_or(15)].to_vec()
    }

    pub fn set_comm(&self, name: &[u8]) {
        let mut c = [0; 16];
        let n = name.iter().position(|&b| b == 0).unwrap_or(name.len()).min(15);
        c[..n].copy_from_slice(&name[..n]);
        self.comm.set(c);
    }

    /// Arguments, each ended by a NUL, as the program's memory has them now. May sleep.
    pub fn cmdline(&self) -> Vec<u8> {
        self.read_span(|s| s.args)
    }

    /// Like `cmdline`, for the environment.
    pub fn environ(&self) -> Vec<u8> {
        self.read_span(|s| s.env)
    }

    /// Like `cmdline`, for the auxiliary vector, which is not text.
    pub fn auxv(&self) -> Vec<u8> {
        self.read_span(|s| s.auxv)
    }

    fn read_span(&self, which: fn(ArgSpan) -> (u64, u64)) -> Vec<u8> {
        let mut out = Vec::new();
        let Some(space) = self.space() else { return out };
        let (start, end) = which(space.args());
        let len = (end - start) as usize;
        if out.try_reserve_exact(len).is_ok() {
            out.resize(len, 0);
            if space.copy_in(start, &mut out).is_err() {
                out.clear();
            }
        }
        out
    }

    /// The file of the running program.
    pub fn exe(&self) -> Option<Arc<Place>> {
        self.exe.with(|e| e.as_ref().map(|e| (**e).clone()))
    }

    /// The address space, unless the process has ended.
    pub fn space(&self) -> Option<Arc<Space>> {
        self.sig.with(|s| s.threads.first().map(|t| t.space()))
    }

    pub fn sig_masks(&self) -> SigMasks {
        let mut m = SigMasks { pending: self.pending.bits(), blocked: 0, ignored: 0, caught: 0 };
        let acts = self.sig.with(|s| {
            if let Some(t) = s.threads.first() {
                m.pending |= t.th().pending.bits();
                m.blocked = t.th().blocked();
            }
            s.acts.get()
        });
        for (sig, act) in (1..).zip(acts) {
            match act.handler {
                signal::SIG_DFL => {}
                signal::SIG_IGN => m.ignored |= signal::bit(sig),
                _ => m.caught |= signal::bit(sig),
            }
        }
        m
    }

    /// Remembers the largest resident set for `getrusage`.
    fn note_rss(&self) {
        if let Some(space) = self.space() {
            self.peak_rss[0].fetch_max(space.resident_pages(), Relaxed);
        }
    }

    /// Peak resident set in KiB: this process, and the largest child it has waited for.
    pub fn max_rss_kib(&self) -> (u64, u64) {
        self.note_rss();
        let [own, children] = &self.peak_rss;
        (own.load(Relaxed) * 4, children.load(Relaxed) * 4)
    }
}

// --- groups and sessions --------------------------------------------------------------------

/// Does any living process belong to this group within this session?
pub fn group_exists(pgid: u32, sid: u32) -> bool {
    TREE.with(|t| t.group_exists(pgid, sid))
}

/// See `Tree::is_orphaned`.
pub fn is_orphaned(pgid: u32) -> bool {
    TREE.with(|t| t.is_orphaned(pgid))
}

pub fn setsid() -> Res<u32> {
    let p = current();
    TREE.with(|t| {
        if t.group(p.pid).next().is_some() {
            return Err(Errno::EPERM);
        }
        p.sid.store(p.pid, Relaxed);
        p.pgid.store(p.pid, Relaxed);
        p.no_tty.store(false, Relaxed);
        let f = p.family.get_mut(t);
        (f.group, f.session) = (Some(p.id.clone()), Some(p.id.clone()));
        Ok(p.id.own())
    })
}

/// Takes numbers of the kernel's.
pub fn setpgid(pid: u32, pgid: u32) -> Res<()> {
    let me = current();
    let pid = if pid == 0 { me.pid } else { pid };
    let pgid = if pgid == 0 { pid } else { pgid };
    if pgid > i32::MAX as u32 {
        return Err(Errno::EINVAL);
    }
    TREE.with(|t| {
        let p = t.pids.get(&pid).ok_or(Errno::ESRCH)?;
        if !Arc::ptr_eq(p, &me) {
            if !core::ptr::eq(p.family.get(t).parent.as_ptr(), &*me) {
                return Err(Errno::ESRCH);
            }
            if p.sid() != me.sid() {
                return Err(Errno::EPERM);
            }
            if p.has(EXECED) {
                return Err(Errno::EACCES);
            }
        }
        if p.is_session_leader() || (pgid != p.pid && !t.group_exists(pgid, me.sid())) {
            return Err(Errno::EPERM);
        }
        let p = p.clone();
        let id = if pgid == p.pid { Some(p.id.clone()) } else { t.group(pgid).find_map(|m| m.family.get(t).group.clone()) };
        p.family.get_mut(t).group = id;
        p.pgid.store(pgid, Relaxed);
        Ok(())
    })
}

// --- the first process ----------------------------------------------------------------------

const INIT: &[u8] = b"/bin/busybox";

/// Starts PID 1. It begins as a process without a program and loads its own on its first way to
/// user mode, so that opening files and loading work as for everybody else.
pub fn start_init() {
    let id = Pid::take(&PidNs::first()).expect("no number for PID 1");
    let ctx = FsCtx::initial();
    let root = Cred { uid: 0, euid: 0, suid: 0, gid: 0, egid: 0, sgid: 0, groups: Arc::from([0u32; 0]) };
    let acts = Arc::new(KCell::new([SigAction::DEFAULT; 64]));
    let p = Arc::new(Process::new(id.clone(), Weak::new(), FdTable::new(), Arc::new(KCell::new(ctx)), Spaces::first(), acts, root, Member::first(), Charge::NONE));
    // Outside any group or session, so that init can found its own with setsid.
    p.pgid.store(0, Relaxed);
    p.sid.store(0, Relaxed);
    let nowhere = TrapFrame::new_user(0, 0);
    let task = sched::new_task(1, p.clone(), Thread::new(id, 0), Space::kernel(), &nowhere, 0, &arch::cpu::Fpu::new())
        .expect("no memory for PID 1");
    TREE.with(|t| {
        p.sig.with(|s| s.threads.push(task.clone()));
        t.pids.insert(1, p);
        t.tids.insert(1, task.clone());
    });
    sched::start(&task);
}

/// The rest of PID 1's start. Without it the machine has no purpose, so any failure is final.
fn become_init(p: &Process, tf: &mut TrapFrame) {
    let files = p.files.with(|f| f.clone());
    let (path, args): (_, &[&[u8]]) = match cmdline::get().init {
        Some(path) => (path.as_bytes(), &[path.as_bytes()]),
        None => (INIT, &[INIT, b"init"]),
    };
    let mut run = || {
        for _ in 0..3 {
            files.install(vfs::open_console()?, false)?;
        }
        exec::run_kernel(tf, path, args, &[b"HOME=/", b"TERM=linux"])
    };
    if let Err(e) = run() {
        panic!("cannot start {}: {e:?}", String::from_utf8_lossy(path));
    }
    arch::uart::console_to_user();
}

//! Signals: who may send them, how they wait, and what happens on the way back to user mode.
//!
//! All decisions about the signals of a process are made with its `sig` locked: whether a signal
//! is wanted, which thread should look, who takes it. The threads concerned are then interrupted.
//! A thread that is asleep wakes up, one that runs user code comes in, and one that is on its way
//! to sleep or to user mode finds the signal there, because it looks after everybody can see
//! where it is going.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering::{Relaxed, SeqCst};

use super::{DYING, EXECED, NO_MASK, Process, STOPPED, TREE, Thread, Times, exit};
use crate::arch::TrapFrame;
use crate::arch::cpu::Fpu;
use crate::arch::desc::USER_CS;
use crate::errno::{Errno, Res};
use crate::mm::memcg::{self, Charge};
use crate::mm::space::{Access, Space};
use crate::sched::{self, Task};
use crate::sync::KCell;
use crate::vfs::events::signal_waits;

pub const SIGHUP: u32 = 1;
pub const SIGINT: u32 = 2;
pub const SIGQUIT: u32 = 3;
pub const SIGILL: u32 = 4;
pub const SIGTRAP: u32 = 5;
pub const SIGBUS: u32 = 7;
pub const SIGFPE: u32 = 8;
pub const SIGKILL: u32 = 9;
pub const SIGSEGV: u32 = 11;
pub const SIGPIPE: u32 = 13;
pub const SIGALRM: u32 = 14;
pub const SIGCHLD: u32 = 17;
pub const SIGCONT: u32 = 18;
pub const SIGSTOP: u32 = 19;
pub const SIGTSTP: u32 = 20;
pub const SIGTTIN: u32 = 21;
pub const SIGTTOU: u32 = 22;
pub const SIGURG: u32 = 23;
pub const SIGXCPU: u32 = 24;
pub const SIGVTALRM: u32 = 26;
pub const SIGPROF: u32 = 27;
pub const SIGWINCH: u32 = 28;
pub const SIGSYS: u32 = 31;
/// Real-time signals queue up; the ones below are remembered only once.
const FIRST_RT: u32 = 32;

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

pub const SA_NOCLDSTOP: u64 = 1;
pub const SA_NOCLDWAIT: u64 = 2;
const SA_RESTORER: u64 = 0x0400_0000;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;

const SI_USER: i32 = 0;
const SI_KERNEL: i32 = 0x80;
const SI_TKILL: i32 = -6;

/// Restart whatever happens; only `clone` uses it.
pub const ERESTARTNOINTR: Errno = Errno(513);

/// Most signals one queue keeps, as an answer to a sender who never stops.
const QUEUE_MAX: usize = 1024;

pub const fn bit(sig: u32) -> u64 {
    1 << (sig - 1)
}

const UNBLOCKABLE: u64 = bit(SIGKILL) | bit(SIGSTOP);
const STOPS: u64 = bit(SIGSTOP) | bit(SIGTSTP) | bit(SIGTTIN) | bit(SIGTTOU);
const IGNORED_BY_DEFAULT: u64 = bit(SIGCHLD) | bit(SIGCONT) | bit(SIGURG) | bit(SIGWINCH);
/// Caused by the running instruction, so they are delivered before anything else.
const SYNCHRONOUS: u64 = bit(SIGSEGV) | bit(SIGBUS) | bit(SIGILL) | bit(SIGTRAP) | bit(SIGFPE) | bit(SIGSYS);

/// `struct sigaction` as the kernel sees it.
#[derive(Clone, Copy)]
pub struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

impl SigAction {
    pub const DEFAULT: SigAction = SigAction { handler: SIG_DFL, flags: 0, restorer: 0, mask: 0 };

    /// For SIGCHLD: children leave no zombies.
    pub fn discards_children(&self) -> bool {
        self.handler == SIG_IGN || self.flags & SA_NOCLDWAIT != 0
    }

    fn ignores(&self, sig: u32) -> bool {
        self.handler == SIG_IGN || (self.handler == SIG_DFL && IGNORED_BY_DEFAULT & bit(sig) != 0)
    }
}

/// The alternate signal stack.
#[derive(Clone, Copy)]
pub struct AltStack {
    pub sp: u64,
    pub size: u64,
}

impl AltStack {
    pub const NONE: AltStack = AltStack { sp: 0, size: 0 };

    pub fn enabled(&self) -> bool {
        self.size != 0
    }

    pub fn contains(&self, sp: u64) -> bool {
        self.enabled() && sp > self.sp && sp - self.sp <= self.size
    }
}

/// `siginfo_t`: three numbers and what follows them from offset 16 on.
#[derive(Clone, Copy)]
pub struct SigInfo {
    pub signo: u32,
    pub errno: i32,
    pub code: i32,
    fields: [u64; 4],
    /// From a fault, so not even PID 1 may ignore it.
    forced: bool,
    /// The first field begins with the number of a process, in the kernel's terms.
    names_process: bool,
}

pub const SIGINFO_SIZE: usize = 128;

impl SigInfo {
    fn new(signo: u32, code: i32, fields: [u64; 4]) -> Self {
        SigInfo { signo, errno: 0, code, fields, forced: false, names_process: false }
    }

    fn from_process(self) -> Self {
        SigInfo { names_process: true, ..self }
    }

    /// As `p` gets to see it.
    fn seen_by(mut self, p: &Process) -> Self {
        if core::mem::take(&mut self.names_process) {
            let id = p.id.ns.number_of(self.fields[0] as u32);
            self.fields[0] = self.fields[0] >> 32 << 32 | id as u64;
        }
        self
    }

    pub fn kernel(signo: u32) -> Self {
        Self::new(signo, SI_KERNEL, [0; 4])
    }

    /// From `kill`, by the running process.
    pub fn user(signo: u32) -> Self {
        Self::new(signo, SI_USER, [sender(), 0, 0, 0]).from_process()
    }

    /// From `tkill` and `tgkill`.
    pub fn thread(signo: u32) -> Self {
        Self::new(signo, SI_TKILL, [sender(), 0, 0, 0]).from_process()
    }

    fn fault(signo: u32, code: i32, addr: u64) -> Self {
        SigInfo { forced: true, ..Self::new(signo, code, [addr, 0, 0, 0]) }
    }

    /// News about a child; times in 1/100 s.
    pub fn child(signo: u32, code: i32, pid: u32, uid: u32, status: i32, utime: u64, stime: u64) -> Self {
        Self::new(signo, code, [pid as u64 | (uid as u64) << 32, status as u32 as u64, utime, stime]).from_process()
    }

    pub fn from_bytes(b: &[u8; SIGINFO_SIZE]) -> Self {
        let word = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        let mut s = Self::new(word(0) as u32, word(8) as i32, [word(16), word(24), word(32), word(40)]);
        s.errno = (word(0) >> 32) as i32;
        s
    }

    pub fn to_bytes(self) -> [u8; SIGINFO_SIZE] {
        let mut b = [0; SIGINFO_SIZE];
        b[..4].copy_from_slice(&self.signo.to_le_bytes());
        b[4..8].copy_from_slice(&self.errno.to_le_bytes());
        b[8..12].copy_from_slice(&self.code.to_le_bytes());
        for (i, f) in self.fields.iter().enumerate() {
            b[16 + i * 8..24 + i * 8].copy_from_slice(&f.to_le_bytes());
        }
        b
    }
}

fn sender() -> u64 {
    let p = super::current();
    p.pid as u64 | (p.cred().uid as u64) << 32
}

/// Signals that were sent but not delivered yet, oldest first. Changes only with the `sig` of the
/// process locked, but anybody may look at the bits.
pub struct SigQueue {
    bits: AtomicU64,
    list: KCell<Vec<SigInfo>>,
    /// For all but the first of each kind. Those who send many of them pay.
    paid: KCell<Charge>,
}

impl SigQueue {
    pub const fn new() -> Self {
        SigQueue { bits: AtomicU64::new(0), list: KCell::new(Vec::new()), paid: KCell::new(Charge::NONE) }
    }

    pub fn bits(&self) -> u64 {
        self.bits.load(SeqCst)
    }

    fn push(&self, info: SigInfo) -> Res<()> {
        let b = bit(info.signo);
        self.list.with(|list| {
            if self.bits() & b != 0 {
                if info.signo < FIRST_RT && !info.forced {
                    return Ok(());
                }
                let more = (list.len() + 1) * size_of::<SigInfo>();
                if list.len() >= QUEUE_MAX || self.paid.with(|p| p.cover(more)).is_err() {
                    return Err(Errno::EAGAIN);
                }
            }
            list.push(info);
            self.bits.fetch_or(b, SeqCst);
            Ok(())
        })
    }

    /// The most urgent signal of `allowed`: faults first, then the lowest number.
    fn take(&self, allowed: u64) -> Option<SigInfo> {
        let ready = self.bits() & allowed;
        if ready == 0 {
            return None;
        }
        let first = if ready & SYNCHRONOUS != 0 { ready & SYNCHRONOUS } else { ready };
        let sig = first.trailing_zeros() + 1;
        self.list.with(|list| {
            let at = list.iter().position(|i| i.signo == sig)?;
            let info = list.remove(at);
            if !list.iter().any(|i| i.signo == sig) {
                self.bits.fetch_and(!bit(sig), SeqCst);
            }
            Some(info)
        })
    }

    fn drop_all(&self, sigs: u64) {
        if self.bits() & sigs != 0 {
            self.list.with(|list| list.retain(|i| sigs & bit(i.signo) == 0));
            self.bits.fetch_and(!sigs, SeqCst);
        }
    }
}

/// A stop by job control: all threads halt one after the other.
struct Stop {
    sig: u32,
    /// All of them have, and the parent has been told.
    done: bool,
}

/// What the threads of a process have to agree on. See the top of `proc`.
pub(super) struct SigState {
    pub threads: Vec<Arc<Task>>,
    /// Processes may share this, hence the lock of its own.
    pub acts: Arc<KCell<[SigAction; 64]>>,
    stop: Option<Stop>,
    /// Counts SIGCONTs, so that one which comes while a stop is being considered cancels it.
    continues: u64,
    /// A stop, or the end of one, that no `wait` has seen yet.
    pub stop_news: Option<u32>,
    pub continue_news: bool,
    /// Threads that have ended, and children that were waited for.
    pub past_times: Times,
}

impl SigState {
    pub fn new(acts: Arc<KCell<[SigAction; 64]>>) -> Self {
        SigState {
            threads: Vec::new(),
            acts,
            stop: None,
            continues: 0,
            stop_news: None,
            continue_news: false,
            past_times: Times::default(),
        }
    }

    pub fn times(&self) -> Times {
        let mut t = self.past_times;
        for task in &self.threads {
            let (user, system) = task.times();
            t.user += user;
            t.system += system;
        }
        t
    }

    fn action(&self, sig: u32) -> SigAction {
        self.acts.with(|a| a[sig as usize - 1])
    }

    fn set_action(&self, p: &Process, sig: u32, act: SigAction) {
        self.acts.with(|a| a[sig as usize - 1] = act);
        if act.ignores(sig) {
            self.forget(p, bit(sig));
        }
    }

    /// Drops pending signals wherever they wait.
    fn forget(&self, p: &Process, sigs: u64) {
        p.pending.drop_all(sigs);
        for t in &self.threads {
            t.th().pending.drop_all(sigs);
        }
    }

    /// See `Process::die`.
    pub fn die(&mut self, p: &Process, status: i32) {
        if p.is_dying() {
            return;
        }
        p.status.store(status, SeqCst);
        p.flags.fetch_or(DYING, SeqCst);
        self.end_stop(p);
        for t in &self.threads {
            sched::interrupt(t);
            sched::hurry(t);
        }
    }

    /// Lets halted threads go on. False if there was no stop.
    fn end_stop(&mut self, p: &Process) -> bool {
        if self.stop.take().is_none() {
            return false;
        }
        p.flags.fetch_and(!STOPPED, SeqCst);
        self.stop_news = None;
        for t in &self.threads {
            t.th().halted.store(false, SeqCst);
        }
        p.resume.wake_all();
        true
    }

    /// The signal of the stop that has just become complete, for the parent.
    pub fn stop_completed(&mut self) -> Option<u32> {
        let stop = self.stop.as_mut().filter(|s| !s.done)?;
        if self.threads.is_empty() || !self.threads.iter().all(|t| t.th().halted.load(SeqCst)) {
            return None;
        }
        stop.done = true;
        self.stop_news = Some(stop.sig);
        self.stop_news
    }

    /// Wakes a thread for each of these signals of the whole process, if there is one that would
    /// take it. For when the one that was going to can no longer.
    pub fn retarget(&self, p: &Process, sigs: u64) {
        let mut left = p.pending.bits() & sigs;
        while left != 0 {
            let b = left & left.wrapping_neg();
            left &= !b;
            if let Some(t) = self.threads.iter().find(|t| t.th().takes(b)) {
                sched::interrupt(t);
            }
        }
    }
}

impl Thread {
    pub(super) fn blocked(&self) -> u64 {
        self.blocked.load(SeqCst)
    }

    /// Would this thread act on a signal, given as its bit?
    fn takes(&self, b: u64) -> bool {
        !self.is_exiting() && (self.awaited.load(SeqCst) | !self.blocked()) & b != 0
    }

    /// Only for the running thread, a member of `p`.
    fn set_blocked(&self, p: &Process, mask: u64) {
        let more = mask & !self.blocked.swap(mask & !UNBLOCKABLE, SeqCst);
        // Somebody may have sent one of these a moment ago and counted on us. If we do not see it
        // here yet, the sender will see our new mask.
        if p.pending.bits() & more != 0 {
            p.sig.with(|s| s.retarget(p, more));
        }
    }
}

impl Process {
    pub fn action(&self, sig: u32) -> SigAction {
        self.sig.with(|s| s.action(sig))
    }

    /// Changes what a signal does. One that is pending and now ignored disappears. Returns what
    /// it did before.
    pub fn set_action(&self, sig: u32, mut act: SigAction) -> SigAction {
        act.mask &= !UNBLOCKABLE;
        self.sig.with(|s| {
            let before = s.action(sig);
            s.set_action(self, sig, act);
            before
        })
    }

    /// For `execve`: handlers are gone with the old program, "ignore" stays.
    pub(super) fn reset_actions(&self) {
        // A table shared with another process (CLONE_SIGHAND) must not change for that one.
        let fresh = Arc::new(KCell::new([SigAction::DEFAULT; 64]));
        let old = self.sig.with(|s| {
            let acts = s.acts.get().map(|a| SigAction {
                handler: if a.handler == SIG_IGN { SIG_IGN } else { SIG_DFL },
                ..SigAction::DEFAULT
            });
            fresh.set(acts);
            core::mem::replace(&mut s.acts, fresh)
        });
        drop(old);
    }
}

// --- sending --------------------------------------------------------------------------------

/// Sends to a process: some thread that does not block the signal will take it.
pub fn send(p: &Arc<Process>, info: SigInfo) {
    let _ = post(p, None, info);
}

/// Sends to one thread.
pub fn send_thread(t: &Arc<Task>, info: SigInfo) -> Res<()> {
    post(t.proc(), Some(t), info)
}

pub fn send_queued(p: &Arc<Process>, info: SigInfo) -> Res<()> {
    post(p, None, info)
}

fn post(p: &Arc<Process>, to: Option<&Arc<Task>>, info: SigInfo) -> Res<()> {
    if generate(p, to, info)? {
        exit::announce_continue(p);
    }
    Ok(())
}

/// Sends to every process of a group. One that is being forked meanwhile gets it too, see `clone`.
pub fn send_group(pgid: u32, info: SigInfo) {
    let _ = send_many(info, |p| p.pgid() == pgid, |_| true);
}

/// Sends to the processes that `chosen` picks and `allowed` allows, all in one step as seen by
/// `clone`. A signal number of 0 only asks. An error if there are none, or none are allowed.
pub fn send_many(info: SigInfo, chosen: impl Fn(&Process) -> bool, allowed: impl Fn(&Process) -> bool) -> Res<()> {
    let mut result = Err(Errno::ESRCH);
    let mut continued = Vec::new();
    TREE.with(|t| {
        for p in t.pids.values().filter(|p| chosen(p)) {
            if !allowed(p) {
                if result == Err(Errno::ESRCH) {
                    result = Err(Errno::EPERM);
                }
                continue;
            }
            result = Ok(());
            if info.signo != 0 {
                if generate(p, None, info) == Ok(true) {
                    continued.push(p.clone());
                }
                // Afterwards, so that whoever sees the new number also sees the signal.
                p.group_signals.fetch_add(1, SeqCst);
            }
        }
    });
    continued.iter().for_each(exit::announce_continue);
    result
}

/// Leaves a signal with a process, or with one of its threads. True if that has ended a stop, which
/// the parent has to be told: that needs the tree, and so it is up to the caller.
pub(super) fn generate(p: &Process, to: Option<&Arc<Task>>, info: SigInfo) -> Res<bool> {
    p.sig.with(|s| s.generate(p, to, info))
}

impl SigState {
    fn generate(&mut self, p: &Process, to: Option<&Arc<Task>>, info: SigInfo) -> Res<bool> {
        let sig = info.signo;
        if p.is_dying() {
            return Ok(false);
        }
        if to.is_some_and(|t| !self.threads.iter().any(|x| Arc::ptr_eq(x, t))) {
            return Err(Errno::ESRCH); // has just left
        }
        // PID 1 gets only what it asked for; otherwise one stray kill would take the system down. That of
        // another namespace can be killed and stopped by those who are outside.
        let from_outside = bit(sig) & UNBLOCKABLE != 0 && sched::with_proc(|me| !p.id.ns.sees(me)).unwrap_or(true);
        let protected = p.is_init() && !info.forced && (p.pid == 1 || !from_outside);
        let info = info.seen_by(p);
        if sig == SIGKILL {
            if !protected {
                self.die(p, SIGKILL as i32);
            }
            return Ok(false);
        }
        // Stopping and continuing cancel each other, even if the signal itself is blocked.
        let mut continued = false;
        if sig == SIGCONT {
            self.forget(p, STOPS);
            self.continues += 1;
            continued = self.end_stop(p);
            self.continue_news |= continued;
        } else if STOPS & bit(sig) != 0 {
            self.forget(p, bit(SIGCONT));
        }

        let b = bit(sig);
        let act = self.action(sig);
        let dropped = act.ignores(sig) || (protected && act.handler == SIG_DFL);
        let threads = match to {
            Some(t) => core::slice::from_ref(t),
            None => &self.threads,
        };
        // A blocked signal waits even if it is ignored now: that may change until it is unblocked,
        // and `sigtimedwait` can fetch it.
        if dropped && threads.iter().all(|t| (t.th().blocked() | t.th().awaited.load(SeqCst)) & b == 0) {
            return Ok(continued);
        }
        match to {
            Some(t) => t.th().pending.push(info)?,
            None => p.pending.push(info)?,
        }
        match threads.iter().find(|t| t.th().takes(b)) {
            Some(t) => sched::interrupt(t),
            None => signal_waits(),
        }
        Ok(continued)
    }
}

/// May the running process send this signal to `p`?
pub fn may_signal(p: &Process, sig: u32) -> bool {
    let me = super::current();
    let (a, b) = (me.cred(), p.cred());
    a.euid == 0
        || [a.uid, a.euid].iter().any(|id| *id == b.uid || *id == b.suid)
        || (sig == SIGCONT && me.sid() == p.sid())
}

/// Sends to the running thread, for errors that have a signal, like writing to a broken pipe.
pub fn raise(sig: u32) {
    let _ = send_thread(&sched::current(), SigInfo::user(sig));
}

/// A signal the running instruction caused. Blocking or ignoring it does not help: the
/// instruction would only fail again.
fn force(info: SigInfo) {
    let t = sched::current();
    let (p, th) = (t.proc(), t.th());
    let b = bit(info.signo);
    if p.action(info.signo).handler == SIG_IGN || th.blocked() & b != 0 {
        p.set_action(info.signo, SigAction::DEFAULT);
        th.blocked.fetch_and(!b, SeqCst);
    }
    let _ = post(p, Some(&t), info);
}

// --- asking ---------------------------------------------------------------------------------

/// Does this thread have to end as soon as it can?
pub fn is_doomed(t: &Task) -> bool {
    t.proc().is_dying() || t.th().is_exiting()
}

/// Something wants the running thread to go back to the edge of user mode: a signal, a stop, or
/// its end. Sleeping system calls give up then. Takes no lock, for the scheduler asks while it
/// holds its own.
pub fn signal_pending() -> bool {
    let t = sched::current();
    if t.is_kernel() {
        return false;
    }
    if is_doomed(&t) {
        return true;
    }
    let (p, th) = (t.proc(), t.th());
    let wanted = th.awaited.load(SeqCst) | !th.blocked();
    let has_to_rest = || p.has(STOPPED) || is_frozen(p);
    !th.parked.load(SeqCst) && (has_to_rest() || (th.pending.bits() | p.pending.bits()) & wanted != 0)
}

/// Does its cgroup want this process to rest? Then its threads wait at the edge of user mode, and every
/// signal that does not end the process waits with them. docs/CONTAINERS.md, section 4.
fn is_frozen(p: &Process) -> bool {
    memcg::is_frozen(p.member.id())
}

/// Do all threads of this process do nothing, and will they do nothing but go back to user mode when they are
/// let go on?
pub fn rests(p: &Process) -> bool {
    p.sig.with(|s| !s.threads.is_empty() && s.threads.iter().all(|t| t.th().rests.load(SeqCst)))
}

/// The cgroup of this process may have been frozen or thawed, or it may have come from another one.
pub fn frost(p: &Process) {
    if is_frozen(p) {
        p.sig.with(|s| s.threads.iter().for_each(sched::interrupt));
    } else {
        p.resume.wake_all();
    }
}

/// The running thread is going to die: long transfers need not finish.
pub fn fatal_pending() -> bool {
    let t = sched::current();
    if t.is_kernel() {
        return false;
    }
    if is_doomed(&t) {
        return true;
    }
    let (p, th) = (t.proc(), t.th());
    let ready = (th.pending.bits() | p.pending.bits()) & !th.blocked() & !(STOPS | IGNORED_BY_DEFAULT);
    !p.is_init() && (1..=64).any(|s| ready & bit(s) != 0 && p.action(s).handler == SIG_DFL)
}

/// Between the pieces of a long transfer: others may run. True if the running thread is going to
/// die, so that the rest is of no use to anybody.
pub fn breathe() -> bool {
    sched::breathe();
    fatal_pending()
}

/// Would reading (SIGTTIN) or writing (SIGTTOU) in the background go unpunished?
pub fn is_shrugged_off(sig: u32) -> bool {
    let t = sched::current();
    t.th().blocked() & bit(sig) != 0 || t.proc().action(sig).handler == SIG_IGN
}

pub fn pending_set() -> u64 {
    let t = sched::current();
    (t.th().pending.bits() | t.proc().pending.bits()) & t.th().blocked()
}

pub fn blocked() -> u64 {
    sched::current().th().blocked()
}

pub fn set_blocked(mask: u64) {
    let t = sched::current();
    t.th().set_blocked(t.proc(), mask);
}

/// Replaces the mask until the running system call is over. If a handler runs before that, it
/// runs under the temporary mask and returns to the old one.
pub fn temp_sigmask(mask: u64) {
    let t = sched::current();
    let th = t.th();
    let _ = th.saved_mask.compare_exchange(NO_MASK, th.blocked(), Relaxed, Relaxed);
    th.set_blocked(t.proc(), mask);
}

/// Fetches a pending signal of `set` without delivering it, waiting until `deadline`.
pub fn wait_for(set: u64, deadline: Option<u64>) -> Res<SigInfo> {
    let t = sched::current();
    let (p, th) = (t.proc(), t.th());
    let set = set & !UNBLOCKABLE;
    // Looking and saying what we wait for happen in one step, and so do the end of waiting and
    // the last look: whoever sends a signal in between knows whether we will fetch it.
    let look = |then: u64| {
        p.sig.with(|_| {
            let got = th.pending.take(set).or_else(|| p.pending.take(set));
            th.awaited.store(if got.is_none() { then } else { 0 }, SeqCst);
            got
        })
    };
    loop {
        if let Some(info) = look(set) {
            return Ok(info);
        }
        let why = sched::sleep_until(deadline.unwrap_or(u64::MAX));
        if let Some(info) = look(0) {
            return Ok(info);
        }
        match why {
            sched::Wake::Timeout => return Err(Errno::EAGAIN),
            sched::Wake::Signal if signal_pending() => return Err(Errno::EINTR),
            _ => {}
        }
    }
}

/// Codes from 0 up, and tkill's, are the kernel's word; nobody may forge them for others.
pub fn may_forge(i: &SigInfo, to: &Process) -> Res<()> {
    if (i.code >= 0 || i.code == -6) && to.pid != super::current().pid { Err(Errno::EPERM) } else { Ok(()) }
}

/// Takes a signal of `set` that waits for the calling thread, for signalfd.
pub fn fetch(set: u64) -> Option<SigInfo> {
    let t = sched::current();
    let (p, th) = (t.proc(), t.th());
    let set = set & !UNBLOCKABLE;
    p.sig.with(|_| th.pending.take(set).or_else(|| p.pending.take(set)))
}

pub fn altstack() -> AltStack {
    sched::current().th().altstack.get()
}

pub fn set_altstack(s: AltStack) {
    sched::current().th().altstack.set(s);
}

// --- faults ---------------------------------------------------------------------------------

/// An exception in user mode: the memory manager's business, or a signal.
pub fn user_trap(tf: &mut TrapFrame, vec: u64, err: u64, cr2: u64) {
    let t = sched::current();
    let info = match vec {
        0 => SigInfo::fault(SIGFPE, 1, tf.rip),
        1 => SigInfo::fault(SIGTRAP, 2, tf.rip),
        3 => SigInfo::fault(SIGTRAP, SI_KERNEL, 0),
        6 => SigInfo::fault(SIGILL, 2, tf.rip),
        14 => {
            let space = t.space();
            match space.fault(cr2, Access::from_error(err)) {
                Ok(()) => return,
                Err(f) => {
                    if f.signo as u32 == SIGKILL {
                        t.proc().die(SIGKILL as i32);
                        return;
                    }
                    SigInfo::fault(f.signo as u32, f.si_code, cr2)
                }
            }
        }
        16 | 19 => SigInfo::fault(SIGFPE, float_code(vec), tf.rip),
        17 => SigInfo::fault(SIGBUS, 1, 0),
        // Overflow and bound checks, privileged instructions, non-canonical addresses.
        _ => SigInfo::fault(SIGSEGV, SI_KERNEL, 0),
    };
    t.th().fault.set((vec, err, cr2));
    force(info);
}

/// Which arithmetic exception it was, from the unit's own status.
fn float_code(vec: u64) -> i32 {
    let f = sched::fpu();
    let word = |at: usize| u16::from_le_bytes([f.0[at], f.0[at + 1]]);
    let raised = if vec == 16 {
        word(2) & !word(0) // x87 status, control
    } else {
        let mxcsr = word(24);
        mxcsr & !(mxcsr >> 7)
    };
    match raised {
        r if r & 1 != 0 => 7,            // FPE_FLTINV
        r if r & 4 != 0 => 3,            // FPE_FLTDIV
        r if r & 8 != 0 => 4,            // FPE_FLTOVF
        r if r & (0x10 | 0x02) != 0 => 5, // FPE_FLTUND
        r if r & 0x20 != 0 => 6,         // FPE_FLTRES
        _ => 0,
    }
}

// --- back to user mode ----------------------------------------------------------------------

/// The last thing before user code runs: deliver signals, stop, or end.
pub fn return_to_user(tf: &mut TrapFrame) {
    if settle(tf) {
        // Nothing on this stack owns anything any more.
        exit::finish()
    }
}

/// What a thread does next at the edge of user mode.
enum Next {
    /// Look again.
    Again,
    /// Wait for the end of a stop. If this thread was the last to halt, the parent has to hear
    /// that this signal has stopped the process.
    Halt(Option<u32>),
    Handle(SigInfo, SigAction),
    /// Stop the process, unless a SIGCONT has come since.
    Stop { sig: u32, continues: u64 },
}

/// True if the thread has to end.
fn settle(tf: &mut TrapFrame) -> bool {
    let t = sched::current();
    let (p, th) = (t.proc(), t.th());
    if p.pid == 1 && !p.has(EXECED) {
        super::become_init(p, tf);
    }
    if p.member.id() != 0 {
        memcg::throttle();
    }
    loop {
        if is_doomed(&t) {
            return true;
        }
        if is_frozen(p) && !fatal_pending() {
            super::rest_until(&p.resume, || !is_frozen(p) || fatal_pending());
            continue;
        }
        if !p.has(STOPPED) && (th.pending.bits() | p.pending.bits()) & !th.blocked() == 0 {
            restart(tf, th, None);
            match th.saved_mask.swap(NO_MASK, Relaxed) {
                // What comes from here on interrupts the program.
                NO_MASK => return false,
                // This may let something in that has been waiting.
                mask => th.set_blocked(p, mask),
            }
            continue;
        }
        match p.sig.with(|s| s.next(p, th)) {
            Next::Again => {}
            Next::Halt(news) => {
                if let Some(sig) = news {
                    exit::announce_stop(p, sig);
                }
                super::rest_until(&p.resume, || !th.halted.load(SeqCst));
            }
            Next::Handle(info, act) => {
                restart(tf, th, Some(act.flags));
                if enter_handler(&t, tf, act, info).is_err() {
                    // No room for the frame: the program cannot be told, so it ends.
                    p.set_action(SIGSEGV, SigAction::DEFAULT);
                    p.die(SIGSEGV as i32);
                }
            }
            Next::Stop { sig, continues } => {
                // Job control has no meaning without a shell; SIGSTOP always stops.
                if sig == SIGSTOP || !super::is_orphaned(p.pgid()) {
                    p.sig.with(|s| s.begin_stop(p, sig, continues));
                }
            }
        }
    }
}

impl SigState {
    fn next(&mut self, p: &Process, th: &Thread) -> Next {
        if p.is_dying() || th.is_exiting() {
            return Next::Again;
        }
        if self.stop.is_some() {
            th.halted.store(true, SeqCst);
            return Next::Halt(self.stop_completed());
        }
        let allowed = !th.blocked();
        while let Some(info) = th.pending.take(allowed).or_else(|| p.pending.take(allowed)) {
            let sig = info.signo;
            let act = self.action(sig);
            if act.ignores(sig) {
                continue;
            }
            if act.handler != SIG_DFL {
                if act.flags & SA_RESETHAND != 0 {
                    self.set_action(p, sig, SigAction { handler: SIG_DFL, ..act });
                }
                return Next::Handle(info, act);
            }
            // SIGSTOP is only here if it came from outside.
            if p.is_init() && !info.forced && sig != SIGSTOP {
                continue;
            }
            if STOPS & bit(sig) != 0 {
                return Next::Stop { sig, continues: self.continues };
            }
            self.die(p, sig as i32);
            break;
        }
        Next::Again
    }

    fn begin_stop(&mut self, p: &Process, sig: u32, continues: u64) {
        if self.continues != continues || self.stop.is_some() || p.is_dying() {
            return;
        }
        self.stop = Some(Stop { sig, done: false });
        self.continue_news = false;
        p.flags.fetch_or(STOPPED, SeqCst);
        self.threads.iter().for_each(sched::interrupt);
    }
}

/// Turns the private error codes of an interrupted system call into EINTR or another attempt.
/// `handler` has the flags of the handler that is about to run, if any.
fn restart(tf: &mut TrapFrame, th: &Thread, handler: Option<u64>) {
    if tf.orig_rax == u64::MAX {
        return;
    }
    let again = match (tf.rax as i64).wrapping_neg() {
        512 => handler.is_none_or(|flags| flags & SA_RESTART != 0),
        513 => true,
        514 => handler.is_none(),
        516 => {
            if handler.is_none() {
                th.resume_deadline.set(Some(th.deadline.load(Relaxed)));
            }
            handler.is_none()
        }
        _ => return,
    };
    if again {
        tf.rax = tf.orig_rax;
        tf.rip -= 2; // back to the `syscall` instruction
    } else {
        tf.rax = (Errno::EINTR.0 as i64).wrapping_neg() as u64;
    }
    tf.orig_rax = u64::MAX;
}

// Layout of the signal frame, from the stack pointer the handler starts with.
const UC: usize = 8;
const UC_STACK: usize = UC + 16;
const MC: usize = UC + 40;
const MC_SELECTORS: usize = MC + 18 * 8;
const MC_FPSTATE: usize = MC + 23 * 8;
const UC_MASK: usize = UC + 296;
const INFO: usize = 312;
const FRAME: usize = INFO + SIGINFO_SIZE;
/// As Linux does it: the registers as XSAVE has written them, 48 bytes in them that tell so, and four behind.
const FPU_NOTE: usize = 464;
const FPU_MAGIC: (u32, u32) = (0x4650_5853, 0x4650_5845);
/// Flags at `UC`: there is that note, and the frame says which stack segment there was.
const UC_FP_XSTATE: u64 = 1;
const UC_SEGMENTS: u64 = 2 | 4;
/// Bytes below the stack pointer that leaf functions may use.
const RED_ZONE: u64 = 128;

/// The general registers in `mcontext_t` order.
fn context(tf: &mut TrapFrame) -> [&mut u64; 18] {
    [
        &mut tf.r8, &mut tf.r9, &mut tf.r10, &mut tf.r11, &mut tf.r12, &mut tf.r13, &mut tf.r14, &mut tf.r15,
        &mut tf.rdi, &mut tf.rsi, &mut tf.rbp, &mut tf.rbx, &mut tf.rdx, &mut tf.rax, &mut tf.rcx, &mut tf.rsp,
        &mut tf.rip, &mut tf.rflags,
    ]
}

/// Stack that a handler needs at least, for programs that ask.
pub(super) fn least_stack() -> u64 {
    (FRAME + if Fpu::is_extended() { Fpu::SIZE + 4 } else { Fpu::OLD } + 64 + 16) as u64
}

fn enter_handler(t: &Arc<Task>, tf: &mut TrapFrame, act: SigAction, info: SigInfo) -> Res<()> {
    if act.flags & SA_RESTORER == 0 {
        return Err(Errno::EFAULT);
    }
    let (p, th, space) = (t.proc(), t.th(), t.space());
    let old_mask = match th.saved_mask.swap(NO_MASK, Relaxed) {
        NO_MASK => th.blocked(),
        mask => mask,
    };
    // A handler may make its own system calls; the interrupted one starts over after it.
    th.resume_deadline.set(None);

    let alt = th.altstack.get();
    let on_alt = alt.contains(tf.rsp);
    let top = if act.flags & SA_ONSTACK != 0 && alt.enabled() && !on_alt {
        alt.sp.checked_add(alt.size).ok_or(Errno::EFAULT)?
    } else {
        tf.rsp.wrapping_sub(RED_ZONE)
    };
    let fpu = fpu_frame();
    let fp = top.checked_sub(fpu.len() as u64).ok_or(Errno::EFAULT)? & !63;
    let at = (fp.checked_sub(FRAME as u64).ok_or(Errno::EFAULT)? & !15).wrapping_sub(8);
    if on_alt && !alt.contains(at) {
        return Err(Errno::EFAULT); // overflowed the alternate stack
    }

    let mut f = [0u8; FRAME];
    let mut put = |off: usize, v: u64| f[off..off + 8].copy_from_slice(&v.to_le_bytes());
    put(0, act.restorer);
    put(UC, UC_SEGMENTS | if Fpu::is_extended() { UC_FP_XSTATE } else { 0 });
    put(UC_STACK, alt.sp);
    put(UC_STACK + 8, if !alt.enabled() { 2 } else { on_alt as u64 });
    put(UC_STACK + 16, alt.size);
    for (i, r) in context(tf).into_iter().enumerate() {
        put(MC + i * 8, *r);
    }
    put(MC_SELECTORS, tf.cs & 0xffff | (tf.ss & 0xffff) << 48);
    let (vec, err, cr2) = th.fault.get();
    put(MC_SELECTORS + 8, err);
    put(MC_SELECTORS + 16, vec);
    put(MC_SELECTORS + 24, old_mask);
    put(MC_SELECTORS + 32, cr2);
    put(MC_FPSTATE, fp);
    put(UC_MASK, old_mask);
    f[INFO..].copy_from_slice(&info.to_bytes());
    space.copy_out(fp, &fpu)?;
    space.copy_out(at, &f)?;

    let mut mask = th.blocked() | act.mask;
    if act.flags & SA_NODEFER == 0 {
        mask |= bit(info.signo);
    }
    th.set_blocked(p, mask);
    tf.rdi = info.signo as u64;
    tf.rsi = at + INFO as u64;
    tf.rdx = at + UC as u64;
    tf.rax = 0;
    tf.rsp = at;
    tf.rip = act.handler;
    tf.rflags &= !(1 << 10 | 1 << 8); // DF, TF
    tf.orig_rax = u64::MAX;
    Ok(())
}

/// The program's registers for numbers as they go on the stack of a handler.
fn fpu_frame() -> Vec<u8> {
    let fpu = sched::fpu();
    if !Fpu::is_extended() {
        return fpu.0[..Fpu::OLD].to_vec();
    }
    let mut out = Vec::with_capacity(Fpu::SIZE + 4);
    out.extend_from_slice(&fpu.0);
    out.extend_from_slice(&FPU_MAGIC.1.to_le_bytes());
    let note = [FPU_MAGIC.0, out.len() as u32, Fpu::PARTS, 0, Fpu::SIZE as u32];
    for (to, word) in out[FPU_NOTE..].chunks_exact_mut(4).zip(note) {
        to.copy_from_slice(&word.to_le_bytes());
    }
    // Whoever reads them there does not look at the header.
    out[Fpu::OLD] |= 3;
    out
}

/// Takes them back from where the frame says they are.
fn fpu_from(space: &Space, at: u64) -> Res<Fpu> {
    let mut fpu = Fpu::new();
    if at == 0 {
        return Ok(fpu);
    }
    space.copy_in(at, &mut fpu.0[..Fpu::OLD])?;
    let word = |i: usize| u32::from_le_bytes(fpu.0[FPU_NOTE + i..FPU_NOTE + i + 4].try_into().unwrap());
    let mut end = [0; 4];
    let whole = Fpu::is_extended()
        && (word(0), word(4), word(16)) == (FPU_MAGIC.0, Fpu::SIZE as u32 + 4, Fpu::SIZE as u32)
        && space.copy_in(at + Fpu::SIZE as u64, &mut end).is_ok()
        && u32::from_le_bytes(end) == FPU_MAGIC.1;
    let valid = if whole { Fpu::SIZE } else { Fpu::OLD };
    space.copy_in(at + Fpu::OLD as u64, &mut fpu.0[Fpu::OLD..valid])?;
    fpu.sanitize(valid);
    Ok(fpu)
}

/// `rt_sigreturn`: everything back to how the frame describes it.
pub fn sigreturn(tf: &mut TrapFrame) {
    let t = sched::current();
    if restore(&t, tf).is_err() {
        force(SigInfo::fault(SIGSEGV, SI_KERNEL, 0));
    }
    tf.orig_rax = u64::MAX;
}

fn restore(t: &Arc<Task>, tf: &mut TrapFrame) -> Res<()> {
    let space = t.space();
    let mut f = [0u8; INFO];
    // The handler's `ret` has taken the return address off the stack.
    space.copy_in(tf.rsp.wrapping_sub(8), &mut f)?;
    let get = |off: usize| u64::from_le_bytes(f[off..off + 8].try_into().unwrap());
    let fpu = fpu_from(&space, get(MC_FPSTATE))?;
    // Wild values are no danger: the way out forces selectors and flags to safe ones, and a rip
    // or rsp that the CPU rejects comes back as a fault of this program.
    for (i, r) in context(tf).into_iter().enumerate() {
        *r = get(MC + i * 8);
    }
    // Code runs in the one segment there is for it.
    if get(MC_SELECTORS) as u16 | 3 != USER_CS {
        return Err(Errno::EFAULT);
    }
    sched::set_fpu(&fpu);
    t.th().set_blocked(t.proc(), get(UC_MASK));
    let alt = AltStack { sp: get(UC_STACK), size: get(UC_STACK + 16) };
    if get(UC_STACK + 8) as u32 & 2 == 0 && !t.th().altstack.get().contains(tf.rsp) {
        t.th().altstack.set(alt);
    }
    Ok(())
}

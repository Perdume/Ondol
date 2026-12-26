//! Tasks and the scheduler.
//!
//! Every processor has a line of its own, from which it takes what runs next. User code is preempted
//! by the timer; kernel code runs until it sleeps.  Within a line, the task that has had the least CPU
//! time goes first, so a program that mostly waits gets the CPU at once when it wakes up, and endless
//! loops share what is left.
//!
//! Who touches what (docs/SMP_BOOT.md, section 5):
//!
//! - `Task::turn` has a lock. Whoever turns `Sleeping` into `Ready` under it puts the task in a line.
//! - `on_cpu` says that a processor stands on the task's stack. It is still set for a moment when the
//!   task already sleeps or waits in line. Such a task may only stand in the line of that very
//!   processor, and nobody else takes it out. So no processor ever waits for another one here.
//! - `Task::cpu` is the processor it runs on, in whose line it stands or will stand, or where it was
//!   last. Only who runs it, wakes it, or has taken it out of a line changes it.
//! - One lock at a time, and nothing but the heap is used while holding one.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::arch::global_asm;
use core::cell::UnsafeCell;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicI8, AtomicPtr, AtomicU32, AtomicU64, Ordering, fence};

use crate::arch::cpu::{self, Fpu, MSR_FS_BASE, MSR_KERNEL_GS_BASE};
use crate::arch::percpu::{cpu, cpu_at, cpu_id, online_mask};
use crate::arch::{TrapFrame, apic, cpu_ns, desc, now_ns, trap};
use crate::errno::{Errno, Res};
use crate::mm;
use crate::mm::memcg::{Charge, Kind};
use crate::mm::paging::KernelStack;
use crate::mm::space::Space;
use crate::mm::tlb;
use crate::proc::{self, Process, Thread};
use crate::sync::{self, KCell};

/// How far a waking task may lag behind the others, and how far ahead a running one may get.
const SLICE_NS: u64 = 10_000_000;
/// Whoever has been ready for longer than this gets every other turn. Thousands of tasks that
/// always sleep a little and run a little less would otherwise go first forever.
const PATIENCE_NS: u64 = 200_000_000;
/// How often a busy processor looks for a much longer line than its own.
const BALANCE_NS: u64 = 40_000_000;
/// Whether programs may run on all processors. If something goes wrong only then, a kernel with
/// `--features pinned` tells whether that comes from what programs use or from the scheduler: the
/// kernel's own tasks run everywhere all the same.
const SPREAD: bool = !cfg!(feature = "pinned");
/// `PerCpu::running_v` of a processor that has nothing to do.
const IDLING: u64 = u64::MAX;

/// Why a sleep ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wake {
    Woken,
    Signal,
    Timeout,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    New,
    Ready,
    Running,
    Sleeping { interruptible: bool },
    Dead,
}

/// What a new task does first.
enum Start {
    User(Box<TrapFrame>),
    Kernel(fn() -> !),
}

struct Turn {
    state: State,
    /// Number of the current sleep. A wake-up meant for an earlier one does nothing.
    ticket: u64,
    /// The wake-up for the current ticket, if it came before the task was asleep.
    early: Option<Wake>,
    /// Why the last sleep ended.
    wake: Wake,
}

impl Turn {
    /// Ends the sleep. From here on, no wake-up counts any more.
    fn end(&mut self, state: State, why: Wake) {
        if self.state == (State::Sleeping { interruptible: false }) {
            BUSY_SLEEPERS.fetch_sub(1, Ordering::Relaxed);
        }
        self.state = state;
        self.wake = why;
        self.ticket += 1;
        self.early = None;
    }
}

pub struct Task {
    tid: AtomicU32,
    user: Option<(Arc<Process>, Thread)>,
    space: KCell<Arc<Space>>,
    start: KCell<Option<Start>>,
    stack: KernelStack,
    /// Saved kernel stack pointer while not running.
    rsp: UnsafeCell<u64>,
    fpu: UnsafeCell<Fpu>,
    fs_base: AtomicU64,
    gs_base: AtomicU64,
    turn: KCell<Turn>,
    on_cpu: AtomicBool,
    cpu: AtomicU32,
    /// The processors it may run on, one bit each.
    affinity: AtomicU64,
    /// Goes before all others.
    urgent: AtomicBool,
    /// CPU time weighted by priority; decides who runs next.
    vruntime: AtomicU64,
    /// Its key in a line, while it stands in one. Guarded by the lock of that line.
    place: KCell<(u64, u64)>,
    nice: AtomicI8,
    /// Until when its CPU time has been booked. Only the processor that runs it writes this and the
    /// two totals.
    stamp: AtomicU64,
    utime: AtomicU64,
    stime: AtomicU64,
    /// On its way to swap something out, where the heap must not be asked for memory
    /// (`mm::reclaim::InReclaim`).
    reclaiming: AtomicBool,
    /// How many locks of the file system it holds (`mm::reclaim::NoFs`).
    fs_locks: AtomicU32,
    /// Which question to the host was the next one when its system call began (`vfs::questions`).
    began: AtomicU64,
    _paid: Charge,
}

// SAFETY: everything can be shared but `rsp` and `fpu`. Those belong to the processor that runs the
// task, and to the next one after that: `on_cpu` is cleared after they are written (release) and
// looked at before anybody takes the task to another processor (acquire).
unsafe impl Sync for Task {}

/// Adds to a number that only this processor writes.
fn add(a: &AtomicU64, n: u64) {
    a.store(a.load(Ordering::Relaxed) + n, Ordering::Relaxed);
}

impl Task {
    /// The process this thread belongs to. Kernel tasks have none.
    #[track_caller]
    pub fn proc(&self) -> &Arc<Process> {
        &self.user.as_ref().expect("a kernel task has no process").0
    }

    #[track_caller]
    pub fn th(&self) -> &Thread {
        &self.user.as_ref().expect("a kernel task has no thread data").1
    }

    /// Its system call begins.
    pub fn begin(&self, questions: u64) {
        self.began.store(questions, Ordering::Relaxed);
    }

    pub fn began(&self) -> u64 {
        self.began.load(Ordering::Relaxed)
    }

    pub fn tid(&self) -> u32 {
        self.tid.load(Ordering::Relaxed)
    }

    pub fn set_tid(&self, tid: u32) {
        self.tid.store(tid, Ordering::Relaxed);
    }

    pub fn is_kernel(&self) -> bool {
        self.user.is_none()
    }

    pub fn space(&self) -> Arc<Space> {
        self.space.with(|s| s.clone())
    }

    pub fn state(&self) -> State {
        self.turn.with(|t| t.state)
    }

    /// The processor it runs on or ran on last.
    pub fn cpu(&self) -> usize {
        self.cpu.load(Ordering::Relaxed) as usize
    }

    /// CPU time in user and kernel mode, in nanoseconds.
    pub fn times(&self) -> (u64, u64) {
        (self.utime.load(Ordering::Relaxed), self.stime.load(Ordering::Relaxed))
    }

    pub fn nice(&self) -> i8 {
        self.nice.load(Ordering::Relaxed)
    }

    pub fn set_nice(&self, n: i8) {
        self.nice.store(n.clamp(-20, 19), Ordering::Relaxed);
    }

    pub fn fs_base(&self) -> u64 {
        self.fs_base.load(Ordering::Relaxed)
    }

    /// Starts a new sleep. From now on a wake-up under this number counts, even before `block`.
    pub(crate) fn new_ticket(&self) -> u64 {
        self.turn.with(|t| {
            t.early = None;
            t.ticket += 1;
            t.ticket
        })
    }

    /// Ends the sleep numbered `ticket`. False if that sleep is over already.
    pub(crate) fn wake(self: &Arc<Self>, ticket: u64, why: Wake) -> bool {
        let (counts, asleep) = self.turn.with(|t| match t.state {
            _ if t.ticket != ticket => (false, false),
            State::Sleeping { .. } => {
                t.end(State::Ready, why);
                (true, true)
            }
            State::Running | State::Ready if t.early.is_none() => {
                t.early = Some(why);
                (true, false)
            }
            _ => (false, false),
        });
        if asleep {
            place(self.clone(), Entry::Woken);
        }
        counts
    }

    /// Books the time since the last stamp and returns it.
    fn charge(&self, now: u64, user: bool) -> u64 {
        let ns = now.saturating_sub(self.stamp.load(Ordering::Relaxed));
        self.stamp.store(now, Ordering::Relaxed);
        add(if user { &self.utime } else { &self.stime }, ns);
        let nice = self.nice();
        let mut v = ns * 1024;
        for _ in 0..nice.unsigned_abs() {
            v = if nice > 0 { v / 4 * 5 } else { v / 5 * 4 };
        }
        add(&self.vruntime, v / 1024);
        ns
    }

    /// The processors it may run on right now.
    fn allowed(&self) -> u64 {
        if !SPREAD && !self.is_kernel() {
            return 1;
        }
        self.affinity.load(Ordering::SeqCst) & online_mask()
    }

    fn may_run_on(&self, cpu: usize) -> bool {
        self.allowed() & 1 << cpu != 0
    }
}

/// Totals since boot.
#[derive(Clone, Copy, Default)]
pub struct Counters {
    pub user_ns: u64,
    pub system_ns: u64,
    pub idle_ns: u64,
    pub switches: u64,
    pub interrupts: u64,
    pub forks: u64,
}

/// The tasks that wait for one processor.
struct Line {
    /// By `vruntime` and a number that grows with every entry.
    ready: BTreeMap<(u64, u64), Arc<Task>>,
    /// The same by that number alone: `vruntime`, and since when it has been ready.
    by_age: BTreeMap<u64, (u64, u64)>,
    seq: u64,
    /// The next turn belongs to the first in line, if it has waited too long.
    oldest_next: bool,
}

/// How a task gets into a line.
#[derive(Clone, Copy, PartialEq)]
enum Entry {
    Fresh,
    Woken,
    Yielding,
    /// From another processor, or because it must not stay on this one.
    Moved,
}

/// The scheduler's part of what belongs to one processor.
pub struct PerCpu {
    /// Owns a reference, like `idle` and `prev`.
    current: AtomicPtr<Task>,
    /// What runs when there is nothing to do. Never stands in line.
    idle: AtomicPtr<Task>,
    /// The task before the current one, until `finish_switch` has seen to it.
    prev: AtomicPtr<Task>,
    /// It has to go to another processor.
    move_prev: AtomicBool,
    line: KCell<Line>,
    /// Length of the line.
    waiting: AtomicU64,
    /// The least `vruntime` that a running task has reached; new and waking tasks start near it.
    /// Changed under the lock of the line.
    floor: AtomicU64,
    /// `vruntime` of the running task when it was last booked, or `IDLING`.
    running_v: AtomicU64,
    /// Sleeps to be ended at a certain time, with their tickets.
    timers: KCell<(u64, Timers)>,
    next_balance: AtomicU64,
    user_ns: AtomicU64,
    system_ns: AtomicU64,
    idle_ns: AtomicU64,
    switches: AtomicU64,
    interrupts: AtomicU64,
    forks: AtomicU64,
}

/// By time and a number that makes the key unique.
type Timers = BTreeMap<(u64, u64), (Arc<Task>, u64)>;

/// Processors that have nothing to do, one bit each. Whoever clears a bit has work for that
/// processor and will interrupt it.
static IDLE: AtomicU64 = AtomicU64::new(0);
/// Tasks in a sleep that signals do not interrupt; they count as load.
static BUSY_SLEEPERS: AtomicU64 = AtomicU64::new(0);

/// Load averages over 1, 5 and 15 minutes, with 16 fractional bits.
static LOAD: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static NEXT_LOAD: AtomicU64 = AtomicU64::new(0);

/// `poll` and `select` sleep here. Whoever changes what a file has to offer wakes them all.
pub static POLL: crate::sync::WaitQueue = crate::sync::WaitQueue::new();

impl PerCpu {
    pub const fn new() -> Self {
        PerCpu {
            current: AtomicPtr::new(null_mut()),
            idle: AtomicPtr::new(null_mut()),
            prev: AtomicPtr::new(null_mut()),
            move_prev: AtomicBool::new(false),
            line: KCell::new(Line { ready: BTreeMap::new(), by_age: BTreeMap::new(), seq: 0, oldest_next: false }),
            waiting: AtomicU64::new(0),
            floor: AtomicU64::new(0),
            running_v: AtomicU64::new(IDLING),
            timers: KCell::new((0, BTreeMap::new())),
            next_balance: AtomicU64::new(0),
            user_ns: AtomicU64::new(0),
            system_ns: AtomicU64::new(0),
            idle_ns: AtomicU64::new(0),
            switches: AtomicU64::new(0),
            interrupts: AtomicU64::new(0),
            forks: AtomicU64::new(0),
        }
    }

    fn is_idle(&self) -> bool {
        self.running_v.load(Ordering::SeqCst) == IDLING
    }

    /// How many tasks share this processor.
    fn load(&self) -> u64 {
        self.waiting.load(Ordering::Relaxed) + !self.is_idle() as u64
    }

    fn floor(&self) -> u64 {
        self.floor.load(Ordering::Relaxed)
    }

    /// Moves the floor up to the least CPU time of those who want this processor. Without this, a
    /// program that has run alone for a second would have to wait a second for the next one to
    /// catch up.
    fn raise_floor(&self, l: &Line) -> u64 {
        let running = self.running_v.load(Ordering::Relaxed); // the greatest number if idling
        let least = l.ready.first_key_value().map_or(running, |((v, _), _)| running.min(*v));
        let floor = if least == IDLING { self.floor() } else { self.floor().max(least) };
        self.floor.store(floor, Ordering::Relaxed);
        floor
    }

    /// Puts a task that is ready into this line. Returns the key that decides when it is its turn.
    fn insert(&self, t: Arc<Task>, how: Entry) -> u64 {
        let now = cpu_ns();
        self.line.with(|l| {
            let floor = self.raise_floor(l);
            let v = t.vruntime.load(Ordering::Relaxed);
            let v = match how {
                // A child begins where its parent stands. Otherwise forking would be a way to the
                // head of the line, and one that forks all the time would keep everybody else out.
                Entry::Fresh => v.max(floor),
                // Time slept makes up for time used, or a program that wakes once a second would
                // stand in line behind every single one of a thousand busy ones. But it earns no
                // more than a head start of one slice.
                Entry::Woken => {
                    let slept = now.saturating_sub(t.stamp.load(Ordering::Relaxed));
                    v.saturating_sub(slept).max(floor.saturating_sub(SLICE_NS))
                }
                Entry::Yielding => l.ready.first_key_value().map_or(v, |((first, _), _)| v.max(*first)),
                Entry::Moved => v,
            };
            t.vruntime.store(v, Ordering::Relaxed);
            self.enter(l, t, now)
        })
    }

    fn enter(&self, l: &mut Line, t: Arc<Task>, now: u64) -> u64 {
        let v = if t.urgent.load(Ordering::Relaxed) { 0 } else { t.vruntime.load(Ordering::Relaxed) };
        l.seq += 1;
        l.by_age.insert(l.seq, (v, now));
        t.place.set((v, l.seq));
        l.ready.insert((v, l.seq), t);
        self.waiting.store(l.ready.len() as u64, Ordering::Relaxed);
        v
    }

    fn remove(&self, l: &mut Line, key: (u64, u64)) -> Option<Arc<Task>> {
        let t = l.ready.remove(&key)?;
        l.by_age.remove(&key.1);
        self.waiting.store(l.ready.len() as u64, Ordering::Relaxed);
        Some(t)
    }

    /// Takes out the task that runs next.
    fn next(&self) -> Option<Arc<Task>> {
        self.line.with(|l| {
            let first = *l.ready.first_key_value()?.0;
            let mut key = first;
            l.oldest_next = !l.oldest_next;
            if l.oldest_next
                && let Some((&seq, &(v, since))) = l.by_age.first_key_value()
                && cpu_ns().saturating_sub(since) > PATIENCE_NS
            {
                key = (v, seq);
            }
            self.floor.fetch_max(first.0, Ordering::Relaxed);
            self.remove(l, key)
        })
    }
}

/// Sets the task's CPU time to what it is worth on processor `to`: each has its own floor, and what
/// counts is the distance to it.
fn rebase(t: &Task, from: usize, to: usize) {
    if from != to {
        let v = t.vruntime.load(Ordering::Relaxed) + cpu_at(to).sched.floor();
        t.vruntime.store(v.saturating_sub(cpu_at(from).sched.floor()), Ordering::Relaxed);
    }
}

/// Finds a processor for a task that is ready and stands in no line, and makes sure that it is
/// looked at there. The caller has just taken it out of a line or made it ready.
fn place(t: Arc<Task>, how: Entry) {
    let last = t.cpu.load(Ordering::Relaxed) as usize;
    // While a processor stands on its stack, only that one can go on with it.
    let stuck = t.on_cpu.load(Ordering::SeqCst);
    let to = if stuck { last } else { choose(&t, last, how) };
    rebase(&t, last, to);
    t.cpu.store(to as u32, Ordering::Relaxed);
    let v = cpu_at(to).sched.insert(t, how);
    kick(to, v);
    if stuck {
        nudge(); // `finish_switch` over there may have been too early to see it
    }
}

fn choose(t: &Task, last: usize, how: Entry) -> usize {
    let allowed = t.allowed();
    let is_ok = |i: usize| allowed & 1 << i != 0;
    if is_ok(last) && claim(last) {
        return last;
    }
    if let Some(i) = claim_any(allowed) {
        return i;
    }
    if is_ok(last) && how == Entry::Woken {
        return last;
    }
    bits(allowed).min_by_key(|&i| cpu_at(i).sched.load()).expect("a task that may run nowhere")
}

fn bits(mut mask: u64) -> impl Iterator<Item = usize> {
    core::iter::from_fn(move || {
        let i = mask.trailing_zeros() as usize;
        mask &= mask.wrapping_sub(1);
        (i < 64).then_some(i)
    })
}

/// Tries to be the one who gives work to idle processor `i`.
fn claim(i: usize) -> bool {
    IDLE.load(Ordering::SeqCst) & 1 << i != 0 && IDLE.fetch_and(!(1 << i), Ordering::SeqCst) & 1 << i != 0
}

fn claim_any(among: u64) -> Option<usize> {
    bits(IDLE.load(Ordering::SeqCst) & among).find(|&i| claim(i))
}

/// Tells processor `to` that a task with key `v` has joined its line, if that changes anything.
fn kick(to: usize, v: u64) {
    // Pairs with the one in `idle`: either we see that it idles, or it sees the task.
    fence(Ordering::SeqCst);
    let c = cpu_at(to);
    if v < c.sched.running_v.load(Ordering::SeqCst) {
        c.resched.store(true, Ordering::SeqCst);
        if to != cpu_id() {
            apic::send_ipi(to, apic::RESCHEDULE);
        }
    }
}

/// Lets an idle processor look for work, which it will find in this one's line.
fn nudge() {
    if let Some(i) = claim_any(!0) {
        apic::send_ipi(i, apic::RESCHEDULE);
    }
}

/// Takes a task out of the line of `from` that can go on at `to`.
fn take_from(from: usize, to: usize) -> Option<Arc<Task>> {
    let s = &cpu_at(from).sched;
    let t = s.line.with(|l| {
        let fits = |t: &Task| !t.on_cpu.load(Ordering::SeqCst) && t.may_run_on(to);
        let key = *l.ready.iter().find(|(_, t)| fits(t))?.0;
        let t = s.remove(l, key)?;
        t.cpu.store(to as u32, Ordering::Relaxed); // still under the lock, for `find_in_line`
        Some(t)
    })?;
    rebase(&t, from, to);
    Some(t)
}

/// Something to do for processor `me`, from the longest line that has anything for it.
fn steal(me: usize) -> Option<Arc<Task>> {
    let mut left = online_mask() & !(1 << me);
    let waiting = |i: &usize| cpu_at(*i).sched.waiting.load(Ordering::SeqCst);
    while let Some(from) = bits(left).filter(|i| waiting(i) > 0).max_by_key(waiting) {
        if let Some(t) = take_from(from, me) {
            return Some(t);
        }
        left &= !(1 << from);
    }
    None
}

/// A busy processor takes a share of a line that is much longer than its own.
fn balance(me: usize) {
    let mine = cpu_at(me).sched.load();
    let others = bits(online_mask() & !(1 << me)).map(|i| (cpu_at(i).sched.load(), i));
    if let Some((load, from)) = others.max()
        && load >= mine + 2
        && let Some(t) = take_from(from, me)
    {
        let v = cpu_at(me).sched.insert(t, Entry::Moved);
        kick(me, v);
    }
}

/// Runs `f` with the line where `t` stands and its key. None if it does not stand in any.
fn find_in_line<R>(t: &Arc<Task>, mut f: impl FnMut(&PerCpu, &mut Line, (u64, u64)) -> R) -> Option<R> {
    loop {
        let at = t.cpu.load(Ordering::Relaxed);
        let s = &cpu_at(at as usize).sched;
        let r = s.line.with(|l| {
            let key = t.place.get();
            let here = l.ready.get(&key).is_some_and(|x| Arc::ptr_eq(x, t));
            here.then(|| f(s, l, key))
        });
        // On its way to another line it already carries that one's number. If it is not there yet,
        // whoever brings it will see what has changed.
        if r.is_some() || t.cpu.load(Ordering::Relaxed) == at {
            return r;
        }
    }
}

global_asm!(
    r#"
    /* fn(rdi: *mut u64 = where to save rsp, rsi: rsp to load) */
    .text
    .global context_switch
context_switch:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov [rdi], rsp
    mov rsp, rsi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
    "#
);

unsafe extern "C" {
    fn context_switch(save: *mut u64, load: u64);
}

/// The running task, without a reference of its own.
fn me<'a>() -> &'a Task {
    // SAFETY: `current` owns a reference as long as the task runs, and this is part of its running.
    unsafe { cpu().sched.current.load(Ordering::Relaxed).as_ref() }.expect("no task runs yet")
}

pub fn current() -> Arc<Task> {
    let t: *const Task = me();
    // SAFETY: the pointer came out of an `Arc`, which is still there.
    unsafe {
        Arc::increment_strong_count(t);
        Arc::from_raw(t)
    }
}

/// The same early during boot, when there may be none yet.
fn try_me<'a>() -> Option<&'a Task> {
    // SAFETY: as in `me`.
    unsafe { cpu().sched.current.load(Ordering::Relaxed).as_ref() }
}

pub fn current_tid() -> u32 {
    try_me().map_or(0, |t| t.tid())
}

/// Lets `f` look at the process of the running task. None for the kernel's own tasks.
pub fn with_proc<R>(f: impl FnOnce(&Arc<Process>) -> R) -> Option<R> {
    try_me()?.user.as_ref().map(|(p, _)| f(p))
}

/// Is the running task where the heap must not be asked for memory?
#[inline]
pub fn is_reclaiming() -> bool {
    try_me().is_some_and(|t| t.reclaiming.load(Ordering::Relaxed))
}

/// Returns what it was before.
pub fn set_reclaiming(on: bool) -> bool {
    me().reclaiming.swap(on, Ordering::Relaxed)
}

/// Does the running task hold a lock of the file system?
pub fn has_fs_lock() -> bool {
    try_me().is_some_and(|t| t.fs_locks.load(Ordering::Relaxed) > 0)
}

pub fn count_fs_lock() {
    me().fs_locks.fetch_add(1, Ordering::Relaxed);
}

pub fn uncount_fs_lock() {
    let was = me().fs_locks.fetch_sub(1, Ordering::Relaxed);
    assert!(was > 0, "a lock of the file system was given back by another task");
}

fn new(tid: u32, user: Option<(Arc<Process>, Thread)>, space: Arc<Space>, start: Option<Start>) -> Res<Arc<Task>> {
    let paid = Charge::now(size_of::<Task>() + size_of::<TrapFrame>(), Kind::Slab)?;
    let stack = KernelStack::new().ok_or(Errno::ENOMEM)?;
    let top = stack.top();
    let first = [0, 0, 0, 0, 0, 0, task_start as *const () as u64, 0];
    // SAFETY: the stack is mapped, ours, and nobody runs on it.
    unsafe { ((top - 64) as *mut [u64; 8]).write(first) };
    Ok(Arc::new(Task {
        tid: AtomicU32::new(tid),
        user,
        space: KCell::new(space),
        start: KCell::new(start),
        stack,
        rsp: UnsafeCell::new(top - 64),
        fpu: UnsafeCell::new(Fpu::new()),
        fs_base: AtomicU64::new(0),
        gs_base: AtomicU64::new(0),
        turn: KCell::new(Turn { state: State::New, ticket: 0, early: None, wake: Wake::Woken }),
        on_cpu: AtomicBool::new(false),
        cpu: AtomicU32::new(cpu_id() as u32),
        affinity: AtomicU64::new(!0),
        urgent: AtomicBool::new(false),
        vruntime: AtomicU64::new(0),
        place: KCell::new((0, 0)),
        nice: AtomicI8::new(0),
        stamp: AtomicU64::new(cpu_ns()),
        utime: AtomicU64::new(0),
        stime: AtomicU64::new(0),
        reclaiming: AtomicBool::new(false),
        fs_locks: AtomicU32::new(0),
        // Outside of a system call nothing is new enough.
        began: AtomicU64::new(u64::MAX),
        _paid: paid,
    }))
}

/// A thread that will enter user mode with the registers `tf`. It does not run before [`start`].
/// New tasks inherit priority and affinity of the running one.
pub fn new_task(tid: u32, proc: Arc<Process>, th: Thread, space: Arc<Space>, tf: &TrapFrame, fs_base: u64, fpu: &Fpu) -> Res<Arc<Task>> {
    let t = new(tid, Some((proc, th)), space, Some(Start::User(Box::new(tf.clone()))))?;
    // SAFETY: the task is not running and nobody else has it.
    unsafe { *t.fpu.get() = fpu.clone() };
    t.fs_base.store(fs_base, Ordering::Relaxed);
    let me = me();
    t.gs_base.store(me.gs_base.load(Ordering::Relaxed), Ordering::Relaxed);
    t.nice.store(me.nice(), Ordering::Relaxed);
    t.affinity.store(me.affinity.load(Ordering::Relaxed), Ordering::Relaxed);
    Ok(t)
}

/// Makes a new task runnable.
pub fn start(t: &Arc<Task>) {
    t.turn.with(|x| {
        assert!(x.state == State::New);
        x.state = State::Ready;
    });
    let s = &cpu().sched;
    add(&s.forks, 1);
    t.cpu.store(cpu_id() as u32, Ordering::Relaxed);
    t.vruntime.store(me().vruntime.load(Ordering::Relaxed), Ordering::Relaxed);
    place(t.clone(), Entry::Fresh);
}

/// Starts a task without user space. `tid`s of kernel tasks are outside the range of processes.
pub fn spawn_kernel(f: fn() -> !) {
    static NEXT: AtomicU32 = AtomicU32::new(1 << 24);
    let tid = NEXT.fetch_add(1, Ordering::Relaxed);
    let t = new(tid, None, Space::kernel(), Some(Start::Kernel(f))).expect("no memory for a kernel task");
    t.affinity.store(me().affinity.load(Ordering::Relaxed), Ordering::Relaxed);
    start(&t);
}

/// A task that runs user code but belongs to no process, for the selftest.
#[cfg(feature = "selftest")]
pub fn spawn_user(space: Arc<Space>, tf: &TrapFrame) -> Arc<Task> {
    let t = new(1 << 22, None, space, Some(Start::User(Box::new(tf.clone())))).expect("no memory for a task");
    t.affinity.store(me().affinity.load(Ordering::Relaxed), Ordering::Relaxed);
    start(&t);
    t
}

/// Makes `t` the running task of this processor, which has had none.
fn adopt(t: Arc<Task>) {
    t.turn.with(|x| x.state = State::Running);
    t.on_cpu.store(true, Ordering::Relaxed);
    t.cpu.store(cpu_id() as u32, Ordering::Relaxed);
    desc::set_kernel_stack(t.stack.top());
    cpu().sched.current.store(Arc::into_raw(t).cast_mut(), Ordering::Relaxed);
}

/// Turns the boot code into the first task.
pub fn init() {
    let idle = new_idle(0).expect("no memory for the first task");
    cpu().sched.idle.store(Arc::into_raw(idle).cast_mut(), Ordering::Relaxed);
    adopt(new(1 << 23, None, Space::kernel(), None).expect("no memory for the first task"));
}

/// What processor `id` does when there is nothing to do.
pub fn new_idle(id: usize) -> Option<Arc<Task>> {
    let t = new((1 << 23) + 1 + id as u32, None, Space::kernel(), Some(Start::Kernel(idle))).ok()?;
    t.affinity.store(1 << id, Ordering::Relaxed);
    t.turn.with(|x| x.state = State::Running);
    Some(t)
}

/// The same for a processor that has just come up. It stands on the stack of its idle task already
/// and calls [`idle`] next.
pub fn init_other(t: Arc<Task>) {
    cpu().sched.idle.store(Arc::into_raw(t.clone()).cast_mut(), Ordering::Relaxed);
    adopt(t);
}

impl Task {
    pub fn stack_top(&self) -> u64 {
        self.stack.top()
    }
}

extern "C" fn task_start() -> ! {
    finish_switch();
    settle();
    let start = me().start.with(|s| s.take()).expect("task started twice");
    match start {
        Start::Kernel(f) => f(),
        Start::User(first) => {
            // This function never returns, so nothing it still owns would ever be freed. (Moving
            // out of the box would leave its memory to the end of the scope, too.)
            let mut tf = TrapFrame::clone(&first);
            drop(first);
            trap::enter_user(&mut tf)
        }
    }
}

/// The first thing after every switch: sees to the task that ran before, now that nobody stands on
/// its stack.
fn finish_switch() {
    let s = &cpu().sched;
    // SAFETY: `schedule` has just put the reference here that `current` owned.
    let prev = unsafe { Arc::from_raw(s.prev.swap(null_mut(), Ordering::Relaxed)) };
    let moving = s.move_prev.swap(false, Ordering::Relaxed);
    prev.on_cpu.store(false, Ordering::SeqCst);
    if moving {
        place(prev, Entry::Moved);
    } else {
        drop(prev); // if it is dead, this frees its stack
    }
    // Until a moment ago it could not go anywhere else.
    if s.waiting.load(Ordering::Relaxed) > 0 {
        nudge();
    }
}

/// Gives the processor to the next task: one that stands in line, here or elsewhere, else the idle
/// task. Returns when it is the caller's turn again, maybe on another processor. False if the idle
/// task calls and there is nothing to do.
fn schedule() -> bool {
    assert!(sync::cells_lent() == 0, "sleeping while a KCell is lent");
    account(false);
    let id = cpu_id();
    let s = &cpu().sched;
    cpu().resched.store(false, Ordering::SeqCst); // before looking, or a kick could get lost
    let prev = s.current.load(Ordering::Relaxed);
    let idle = s.idle.load(Ordering::Relaxed);
    let next = match s.next().or_else(|| steal(id)) {
        Some(t) => Arc::into_raw(t).cast_mut(),
        None if prev == idle => return false,
        None => {
            // SAFETY: `idle` owns a reference, and `current` gets another one.
            unsafe { Arc::increment_strong_count(idle) };
            idle
        }
    };
    // SAFETY: both tasks are alive: `current` owns a reference to `prev`, and we one to `next`.
    let (p, n) = unsafe { (&*prev, &*next) };
    if prev == idle {
        IDLE.fetch_and(!(1 << id), Ordering::SeqCst);
    }
    n.stamp.store(cpu_ns(), Ordering::Relaxed);
    let v = if next == idle { IDLING } else { n.vruntime.load(Ordering::Relaxed) };
    s.running_v.store(v, Ordering::SeqCst);
    n.turn.with(|t| t.state = State::Running);
    if prev == next {
        // SAFETY: the reference from the line; `current` still has its own.
        drop(unsafe { Arc::from_raw(next) });
        return true;
    }
    n.on_cpu.store(true, Ordering::Relaxed);

    if !p.is_kernel() {
        // SAFETY: the running task's own area; the registers still hold its state.
        unsafe { (*p.fpu.get()).save() };
    }
    if !n.is_kernel() {
        // SAFETY: `next` is not running, so its area is up to date.
        unsafe {
            (*n.fpu.get()).load();
            cpu::wrmsr(MSR_FS_BASE, n.fs_base());
            cpu::wrmsr(MSR_KERNEL_GS_BASE, n.gs_base.load(Ordering::Relaxed));
        }
    }
    n.space().activate();
    desc::set_kernel_stack(n.stack.top());
    add(&s.switches, 1);
    s.prev.store(prev, Ordering::Relaxed);
    s.current.store(next, Ordering::Relaxed);
    // SAFETY: `prev` stays alive until `finish_switch` at least, and if it is ever to run again,
    // whoever wakes it has a reference. The stack pointer of `next` was saved by a switch that is
    // over (or `on_cpu` would be set) or prepared by `new`.
    unsafe { context_switch(p.rsp.get(), *n.rsp.get()) };
    finish_switch();
    true
}

/// What a processor does when there is nothing to do. It uses the kernel's own page table then, so
/// that no program's memory outlives the program because of it.
pub fn idle() -> ! {
    let id = cpu_id(); // this task never moves
    loop {
        // First say so and then look, while `kick` first puts the task in line and then asks.
        IDLE.fetch_or(1 << id, Ordering::SeqCst);
        if schedule() {
            continue;
        }
        tlb::service();
        let from = cpu_ns();
        // SAFETY: nothing is borrowed here. `sti` takes effect after `hlt` has begun, so an
        // interrupt that is already pending ends the halt instead of being missed. The compiler
        // must know that the interrupt changes memory, the line above all.
        unsafe { core::arch::asm!("sti", "hlt", "cli", options(nostack)) };
        add(&cpu().sched.idle_ns, cpu_ns().saturating_sub(from));
    }
}

/// Sleeps under the current ticket until somebody calls `wake`.
pub(crate) fn block(me: &Arc<Task>, interruptible: bool, deadline: Option<u64>) -> Wake {
    let asleep = me.turn.with(|t| {
        let why = match t.early {
            None if deadline.is_some_and(|d| d <= now_ns()) => Some(Wake::Timeout),
            early => early,
        };
        if let Some(why) = why {
            t.end(State::Running, why);
            return Err(why);
        }
        t.state = State::Sleeping { interruptible };
        if !interruptible {
            BUSY_SLEEPERS.fetch_add(1, Ordering::Relaxed);
        }
        Ok(t.ticket)
    });
    let ticket = match asleep {
        Ok(ticket) => ticket,
        Err(why) => return why,
    };
    // From here on others may wake us. As we are still here, they put us in this processor's line.
    let at = cpu_id();
    let timer = deadline.map(|d| {
        cpu().sched.timers.with(|(seq, m)| {
            *seq += 1;
            m.insert((d, *seq), (me.clone(), ticket));
            (d, *seq)
        })
    });
    // Whoever sends a signal first marks it and then calls `interrupt`, so one of us two sees the
    // other.
    let stay = interruptible && proc::signal_pending() && me.turn.with(|t| {
        let first = t.ticket == ticket;
        if first {
            t.end(State::Running, Wake::Signal);
        }
        first
    });
    if !stay {
        schedule();
    }
    if let Some(key) = timer {
        let entry = cpu_at(at).sched.timers.with(|(_, m)| m.remove(&key));
        drop(entry);
    }
    settle();
    me.turn.with(|t| t.wake)
}

/// Sleeps until `deadline` on the `now_ns` clock, or until a signal arrives.
pub fn sleep_until(deadline: u64) -> Wake {
    let me = current();
    me.new_ticket();
    block(&me, true, Some(deadline))
}

/// Sleeps until `deadline`, whatever signals arrive.
pub fn rest_until(deadline: u64) {
    let me = current();
    me.new_ticket();
    block(&me, false, Some(deadline));
}

/// Makes a task notice that there is something for it at the edge of user mode: ends an
/// interruptible sleep, wherever it happens, and calls it in from user mode if it runs on another
/// processor. Nothing happens to one that has not started yet or is dead. Any lock may be held
/// that comes before those of the scheduler.
pub fn interrupt(t: &Arc<Task>) {
    let (asleep, running) = t.turn.with(|x| match x.state {
        State::Sleeping { interruptible: true } => {
            x.end(State::Ready, Wake::Signal);
            (true, None)
        }
        State::Running => (false, Some(t.cpu.load(Ordering::Relaxed) as usize)),
        _ => (false, None),
    });
    if asleep {
        place(t.clone(), Entry::Woken);
    }
    if let Some(at) = running
        && at != cpu_id()
    {
        // If it is on its way out of the kernel, this arrives the moment it is in user mode.
        apic::send_ipi(at, apic::RESCHEDULE);
    }
}

/// Puts a task that has to end before all others. It has little left to do, and what it holds may
/// be what they are waiting for: with thousands of them it would be its turn only much later.
pub fn hurry(t: &Arc<Task>) {
    t.urgent.store(true, Ordering::Relaxed);
    let moved = find_in_line(t, |s, l, key| {
        let since = l.by_age.get(&key.1).map_or(0, |e| e.1);
        if let Some(t) = s.remove(l, key) {
            s.enter(l, t, since);
        }
    });
    if moved.is_some() {
        kick(t.cpu.load(Ordering::Relaxed) as usize, 0);
    }
}

/// Lets others go first, if there are any.
pub fn yield_now() {
    account(false);
    cpu().resched.store(false, Ordering::SeqCst);
    if cpu().sched.waiting.load(Ordering::SeqCst) > 0 {
        let me = current();
        me.turn.with(|t| t.state = State::Ready);
        cpu().sched.insert(me, Entry::Yielding);
        schedule();
    }
    settle();
}

/// Sees to it that the running task is where it may be.
fn settle() {
    while !me().may_run_on(cpu_id()) {
        me().turn.with(|t| t.state = State::Ready);
        cpu().sched.move_prev.store(true, Ordering::Relaxed);
        schedule();
    }
}

/// The processors that `t` may run on, one bit each.
pub fn affinity(t: &Task) -> u64 {
    t.affinity.load(Ordering::Relaxed) & online_mask()
}

/// Restricts `t` to the processors in `mask`. If it is the running task, it is on one of them when
/// this returns.
pub fn set_affinity(t: &Arc<Task>, mask: u64) -> Res<()> {
    if mask & online_mask() == 0 {
        return Err(Errno::EINVAL);
    }
    t.affinity.store(mask, Ordering::SeqCst);
    let at = t.cpu.load(Ordering::Relaxed) as usize;
    if core::ptr::eq(&**t, me()) {
        settle();
    } else if !t.may_run_on(at) {
        match t.state() {
            State::Running => {
                // It goes when it gets to the edge of user mode, or when it sleeps.
                cpu_at(at).resched.store(true, Ordering::SeqCst);
                apic::send_ipi(at, apic::RESCHEDULE);
            }
            State::Ready => {
                let taken = find_in_line(t, |s, l, key| {
                    let free = !t.on_cpu.load(Ordering::SeqCst);
                    if free { s.remove(l, key) } else { None } // else it goes when it runs again
                });
                if let Some(Some(t)) = taken {
                    place(t, Entry::Moved);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// For work that can take long: lets waiting interrupts in, which kernel code otherwise keeps out,
/// and other tasks if the time slice is over. The caller must be ready to sleep.
pub fn breathe() {
    assert!(sync::cells_lent() == 0, "taking interrupts while a KCell is lent");
    account(false);
    // SAFETY: nothing is borrowed here, so the handlers may use everything. `sti` takes effect
    // after the instruction that follows it.
    unsafe { core::arch::asm!("sti", "nop", "cli", options(nostack)) };
    if need_resched() {
        yield_now();
    }
}

pub fn need_resched() -> bool {
    cpu().resched.load(Ordering::Relaxed)
}

/// Ends the running task. Its process data must be in order already: from here on it only owns
/// memory, which the next task frees.
pub fn exit_current() -> ! {
    me().turn.with(|t| t.state = State::Dead);
    schedule();
    unreachable!("a dead task ran again");
}

/// Gives the running task another address space and drops the old one, which may sleep.
pub fn set_space(space: Arc<Space>) {
    space.activate();
    let old = me().space.with(|s| core::mem::replace(s, space));
    drop(old);
}

pub fn set_fs_base(v: u64) {
    me().fs_base.store(v, Ordering::Relaxed);
    // SAFETY: the caller checked that it is a user address; the kernel does not use FS.
    unsafe { cpu::wrmsr(MSR_FS_BASE, v) };
}

pub fn gs_base() -> u64 {
    me().gs_base.load(Ordering::Relaxed)
}

pub fn set_gs_base(v: u64) {
    me().gs_base.store(v, Ordering::Relaxed);
    // SAFETY: as above, for GS. The program gets it with the `swapgs` on the way out.
    unsafe { cpu::wrmsr(MSR_KERNEL_GS_BASE, v) };
}

/// The running program's FPU state.
pub fn fpu() -> Fpu {
    let mut f = Fpu::new();
    f.save();
    f
}

/// Replaces the running program's FPU state. States from user memory must be sanitized.
pub fn set_fpu(f: &Fpu) {
    f.load();
}

pub fn account_user_to_kernel() {
    account(true);
}

pub fn account_kernel_to_user() {
    account(false);
}

/// Books the time up to now as spent in user mode or in the kernel.
fn account(user: bool) {
    let s = &cpu().sched;
    let t = me();
    if s.is_idle() {
        return; // `idle` has its own clock
    }
    let ns = t.charge(cpu_ns(), user);
    s.running_v.store(t.vruntime.load(Ordering::Relaxed), Ordering::Relaxed);
    add(if user { &s.user_ns } else { &s.system_ns }, ns);
}

/// The timer interrupt, on every processor.
pub fn on_tick(now: u64) {
    let s = &cpu().sched;
    while let Some((t, ticket)) = s.timers.with(|(_, m)| {
        let first = m.first_entry()?;
        (first.key().0 <= now).then(|| first.remove())
    }) {
        t.wake(ticket, Wake::Timeout);
    }
    proc::tick(now);
    if cpu_id() == 0 {
        mm::reclaim::tick(now);
    }

    let first = s.line.with(|l| l.ready.first_key_value().map(|((v, _), _)| *v));
    if first.is_some_and(|v| v < s.running_v.load(Ordering::Relaxed)) {
        cpu().resched.store(true, Ordering::Relaxed);
    }
    if first.is_some() {
        nudge();
    }
    if now >= s.next_balance.load(Ordering::Relaxed) {
        s.next_balance.store(now + BALANCE_NS, Ordering::Relaxed);
        if !s.is_idle() {
            balance(cpu_id());
        }
    }
    if cpu_id() == 0 && now >= NEXT_LOAD.load(Ordering::Relaxed) {
        NEXT_LOAD.store(now + 5_000_000_000, Ordering::Relaxed);
        let n = (busy() + BUSY_SLEEPERS.load(Ordering::Relaxed)) << 16;
        // e^(-5/60), e^(-5/300), e^(-5/900) with 16 fractional bits
        for (l, e) in LOAD.iter().zip([60_296, 64_453, 65_173]) {
            let old = l.load(Ordering::Relaxed);
            l.store((old * e + n * (65_536 - e)) >> 16, Ordering::Relaxed);
        }
    }
}

/// Tasks that are running or could run right now.
fn busy() -> u64 {
    bits(online_mask()).map(|i| cpu_at(i).sched.load()).sum()
}

pub fn running() -> usize {
    busy() as usize
}

/// The totals of one processor.
pub fn cpu_counters(i: usize) -> Counters {
    let s = &cpu_at(i).sched;
    let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
    Counters {
        user_ns: get(&s.user_ns),
        system_ns: get(&s.system_ns),
        idle_ns: get(&s.idle_ns),
        switches: get(&s.switches),
        interrupts: get(&s.interrupts),
        forks: get(&s.forks),
    }
}

/// The totals of all of them.
pub fn counters() -> Counters {
    bits(online_mask()).map(cpu_counters).fold(Counters::default(), |a, b| Counters {
        user_ns: a.user_ns + b.user_ns,
        system_ns: a.system_ns + b.system_ns,
        idle_ns: a.idle_ns + b.idle_ns,
        switches: a.switches + b.switches,
        interrupts: a.interrupts + b.interrupts,
        forks: a.forks + b.forks,
    })
}

/// Load averages over 1, 5 and 15 minutes, times 65,536.
pub fn load() -> [u64; 3] {
    LOAD.each_ref().map(|l| l.load(Ordering::Relaxed))
}

pub fn count_interrupt() {
    add(&cpu().sched.interrupts, 1);
}

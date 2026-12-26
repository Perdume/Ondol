//! Sharing between CPUs, each of which runs the kernel without preemption.
//!
//! Interrupts are off in the kernel except while idling, on every CPU. So nothing interrupts the
//! holder of a [`KCell`], and a spinlock is all it needs.  What takes long or sleeps belongs under
//! a [`SleepMutex`].  The order in which locks may be taken is in `docs/SMP.md`; a kernel built
//! with `--features lockcheck` watches over it.
//!
//! Whoever spins calls [`tlb::service`], here as everywhere: the CPU it waits for may itself be
//! waiting for this one to answer a TLB shootdown.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::panic::Location;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicU32, AtomicUsize, Ordering, fence};

use crate::arch::now_ns;
use crate::arch::percpu::{cpu, cpu_count, cpu_id};
use crate::mm::tlb;
use crate::panic;
use crate::sched::{self, Task, Wake};

/// A spinlock held for this long is held forever.
const STUCK_NS: u64 = 20_000_000_000;

/// Cells that this CPU has locked right now. The scheduler insists on none before it runs another
/// task.
pub fn cells_lent() -> u32 {
    cpu().lent.get()
}

/// Lets some time pass in a loop that waits for another CPU.
#[inline]
pub fn relax() {
    tlb::service();
    core::hint::spin_loop();
}

/// Now and then takes its time after a lock was given back: that is where
/// other CPUs can get in between (`--features jitter`).
#[cfg(feature = "jitter")]
#[inline(never)]
fn dawdle() {
    static SALT: AtomicU32 = AtomicU32::new(1);
    let x = (now_ns() as u32 ^ SALT.load(Ordering::Relaxed)).wrapping_mul(0x9e37_79b1);
    let x = (x ^ x >> 15).wrapping_mul(0x85eb_ca77);
    SALT.store(x, Ordering::Relaxed);
    if x >> 27 != 0 {
        return;
    }
    // Most pauses are short. Turns, not time: the clock may not go yet.
    for _ in 0..1 << (x >> 8 & 15).min(11) {
        relax();
    }
}

/// A value behind a spinlock, lent to one closure at a time.
pub struct KCell<T> {
    /// 0: free, else the number of the CPU plus 1.
    owner: AtomicU32,
    #[cfg(feature = "lockcheck")]
    class: check::Class,
    /// Where it was locked last, for the message when things go wrong.
    at: AtomicPtr<Location<'static>>,
    value: UnsafeCell<T>,
}

// SAFETY: `owner` admits one CPU at a time, and that one does not run anything else meanwhile.
// The content moves from CPU to CPU, hence `T: Send`; nobody gets a shared reference to it.
unsafe impl<T: Send> Sync for KCell<T> {}

impl<T> KCell<T> {
    #[track_caller]
    pub const fn new(value: T) -> Self {
        KCell {
            owner: AtomicU32::new(0),
            #[cfg(feature = "lockcheck")]
            class: check::Class::new(Location::caller()),
            at: AtomicPtr::new(null_mut()),
            value: UnsafeCell::new(value),
        }
    }

    /// Nobody else can have it.
    pub fn get_mut(&mut self) -> &mut T {
        self.value.get_mut()
    }

    /// Lends the content to `f`, which must not sleep and must not come back to this cell.
    #[track_caller]
    #[inline]
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let (cpu, here) = (cpu(), Location::caller());
        #[cfg(feature = "lockcheck")]
        check::enter(&self.class, self as *const _ as usize, here);
        let me = cpu_id() as u32 + 1;
        if self.owner.compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed).is_err() {
            self.contend(me);
        }
        self.at.store(here as *const _ as *mut _, Ordering::Relaxed);
        cpu.lent.set(cpu.lent.get() + 1);
        // SAFETY: this CPU owns the lock, and only one call per CPU gets here.
        let r = f(unsafe { &mut *self.value.get() });
        cpu.lent.set(cpu.lent.get() - 1);
        self.owner.store(0, Ordering::Release);
        #[cfg(feature = "lockcheck")]
        check::leave();
        #[cfg(feature = "jitter")]
        dawdle();
        r
    }

    #[cold]
    #[inline(never)]
    #[track_caller]
    fn contend(&self, me: u32) {
        if self.owner.load(Ordering::Relaxed) == me {
            panic!("KCell lent twice, first at {}", self.place());
        }
        let start = now_ns();
        let mut turns = 0u32;
        loop {
            while self.owner.load(Ordering::Relaxed) != 0 {
                relax();
                turns = turns.wrapping_add(1);
                if turns.is_multiple_of(1024) {
                    if panic::is_dying() {
                        return; // its owner has been stopped; the last words matter more
                    }
                    if now_ns() - start > STUCK_NS {
                        let owner = self.owner.load(Ordering::Relaxed).wrapping_sub(1);
                        panic!("spinlock timeout: CPU {owner} has held it since {}", self.place());
                    }
                }
            }
            if self.owner.compare_exchange_weak(0, me, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                return;
            }
        }
    }

    fn place(&self) -> &'static Location<'static> {
        // SAFETY: only ever holds what `Location::caller` returned.
        unsafe { self.at.load(Ordering::Relaxed).as_ref() }.unwrap_or(Location::caller())
    }

    /// Puts in `value` and returns what was there, to be dropped outside of the lock.
    #[track_caller]
    #[inline]
    pub fn replace(&self, value: T) -> T {
        self.with(|v| core::mem::replace(v, value))
    }

    #[track_caller]
    #[inline]
    pub fn take(&self) -> T
    where
        T: Default,
    {
        self.with(core::mem::take)
    }
}

impl<T: Copy> KCell<T> {
    #[track_caller]
    #[inline]
    pub fn get(&self) -> T {
        self.with(|v| *v)
    }

    #[track_caller]
    #[inline]
    pub fn set(&self, value: T) {
        self.with(|v| *v = value)
    }
}

impl<T: Default> Default for KCell<T> {
    #[track_caller]
    fn default() -> Self {
        KCell::new(T::default())
    }
}

/// Keeps what different CPUs write in different cache lines.
#[repr(align(64))]
pub struct Padded<T>(pub T);

impl<T> Deref for Padded<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

/// Something set once during boot and only read afterwards.
pub struct Once<T> {
    /// 0: empty, 1: being set, 2: there.
    state: AtomicU8,
    value: UnsafeCell<Option<T>>,
}

// SAFETY: `state` lets one CPU write, once, before anybody reads. Then all share it.
unsafe impl<T: Send + Sync> Sync for Once<T> {}

impl<T> Once<T> {
    pub const fn new() -> Self {
        Once { state: AtomicU8::new(0), value: UnsafeCell::new(None) }
    }

    pub fn set(&self, value: T) {
        let first = self.state.compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed).is_ok();
        assert!(first, "Once set twice");
        // SAFETY: nobody else writes, and `get` gives out no reference before state 2.
        unsafe { *self.value.get() = Some(value) };
        self.state.store(2, Ordering::Release);
    }

    pub fn get(&self) -> Option<&T> {
        if self.state.load(Ordering::Acquire) != 2 {
            return None;
        }
        // SAFETY: the content never changes once it is there.
        unsafe { (*self.value.get()).as_ref() }
    }
}

impl<T> Deref for Once<T> {
    type Target = T;
    #[track_caller]
    fn deref(&self) -> &T {
        self.get().expect("used before it was initialised")
    }
}

/// Tasks waiting for something to happen.
///
/// Who waits passes the condition along: the queue is entered first and the condition looked at
/// afterwards, so a change in between is not missed.  Who changes something does so first, then
/// calls `wake_one` or `wake_all`, and need not hold any lock while doing it.
pub struct WaitQueue {
    /// Length of the queue, to spare those who wake nobody the lock.
    len: AtomicUsize,
    sleepers: KCell<VecDeque<(Arc<Task>, u64)>>,
}

impl WaitQueue {
    #[track_caller]
    pub const fn new() -> Self {
        WaitQueue { len: AtomicUsize::new(0), sleepers: KCell::new(VecDeque::new()) }
    }

    /// Makes room for `n` sleepers. As long as there are not more of them, getting in line does not
    /// take memory from the heap.
    pub fn reserve(&self, n: usize) {
        self.sleepers.with(|q| q.reserve(n));
    }

    /// Sleeps until `cond` returns something. Signals have to wait. For things sure to happen
    /// soon, like disk I/O.
    ///
    /// `cond` is called several times and must not sleep. It takes the locks it needs itself, and
    /// what has to happen together with the condition coming true happens in there.
    pub fn wait<R>(&self, cond: impl FnMut() -> Option<R>) -> R {
        match self.wait_until(false, None, cond) {
            Ok(r) => r,
            Err(why) => unreachable!("an endless sleep ended with {why:?}"),
        }
    }

    /// The same, interrupted by a signal or when `deadline` (on the `now_ns` clock) passes. If the
    /// condition is true by then, that counts.
    pub fn wait_int<R>(&self, deadline: Option<u64>, cond: impl FnMut() -> Option<R>) -> Result<R, Wake> {
        self.wait_until(true, deadline, cond)
    }

    pub fn wait_until<R>(
        &self,
        interruptible: bool,
        deadline: Option<u64>,
        mut cond: impl FnMut() -> Option<R>,
    ) -> Result<R, Wake> {
        if let Some(r) = cond() {
            return Ok(r);
        }
        let me = sched::current();
        loop {
            let ticket = me.new_ticket();
            self.enlist(&me, ticket);
            let mut found = cond();
            let mut why = Wake::Woken;
            if found.is_none() {
                why = sched::block(&me, interruptible, deadline);
                found = cond();
                if why == Wake::Woken {
                    match found {
                        Some(r) => return Ok(r),
                        None => continue,
                    }
                }
            }
            // We go without having been woken. If somebody took us out of the line all the same,
            // that wake-up belongs to the next one.
            if !self.leave(&me, ticket) {
                me.new_ticket();
                self.wake_one();
            }
            return found.ok_or(why);
        }
    }

    /// Gets in line under `ticket`, for those who wait in several queues at once: get a ticket,
    /// enlist everywhere, look at the conditions, `sched::block`, and `leave` everywhere.
    pub fn enlist(&self, me: &Arc<Task>, ticket: u64) {
        self.sleepers.with(|q| {
            q.push_back((me.clone(), ticket));
            self.len.store(q.len(), Ordering::Relaxed);
        });
        // Pairs with the fence in `wake_one`: either that one sees us, or we see what it changed.
        fence(Ordering::SeqCst);
    }

    /// Gets out of line. False if somebody has taken us out already, in order to wake us.
    pub fn leave(&self, me: &Arc<Task>, ticket: u64) -> bool {
        let entry = self.sleepers.with(|q| {
            let at = q.iter().position(|(t, k)| *k == ticket && Arc::ptr_eq(t, me))?;
            let entry = q.remove(at);
            self.len.store(q.len(), Ordering::Relaxed);
            entry
        });
        entry.is_some()
    }

    /// Wakes the task that has waited longest. False if nobody waits.
    pub fn wake_one(&self) -> bool {
        fence(Ordering::SeqCst);
        if self.len.load(Ordering::Relaxed) == 0 {
            return false;
        }
        while let Some((task, ticket)) = self.sleepers.with(|q| {
            let first = q.pop_front();
            self.len.store(q.len(), Ordering::Relaxed);
            first
        }) {
            if task.wake(ticket, Wake::Woken) {
                return true;
            }
        }
        false
    }

    pub fn wake_all(&self) {
        while self.wake_one() {}
    }

    #[cfg(feature = "selftest")]
    pub fn is_empty(&self) -> bool {
        self.len.load(Ordering::Relaxed) == 0
    }
}

impl Default for WaitQueue {
    #[track_caller]
    fn default() -> Self {
        Self::new()
    }
}

/// How often to look again at a taken [`SleepMutex`] before going to sleep. What it protects is
/// often done sooner than a switch to another task and back takes.
const PATIENCE: u32 = 200;

/// A lock that may be held while sleeping.
pub struct SleepMutex<T> {
    owner: AtomicU32, // 0: free, else tid + 1
    waiters: WaitQueue,
    value: UnsafeCell<T>,
}

// SAFETY: `owner` admits one task at a time, which may run on any CPU, hence `T: Send`.
unsafe impl<T: Send> Sync for SleepMutex<T> {}

impl<T> SleepMutex<T> {
    #[track_caller]
    pub const fn new(value: T) -> Self {
        SleepMutex { owner: AtomicU32::new(0), waiters: WaitQueue::new(), value: UnsafeCell::new(value) }
    }

    #[track_caller]
    pub fn lock(&self) -> Guard<'_, T> {
        let me = sched::current_tid() + 1;
        if !self.grab(me) {
            assert!(self.owner.load(Ordering::Relaxed) != me, "SleepMutex locked twice by one task");
            // Whoever holds it cannot get on with it while the only CPU is busy waiting.
            let turns = if cpu_count() > 1 { PATIENCE } else { 0 };
            if !(0..turns).any(|_| {
                relax();
                self.grab(me)
            }) {
                self.waiters.wait(|| self.grab(me).then_some(()));
            }
        }
        Guard { mutex: self }
    }

    fn grab(&self, me: u32) -> bool {
        self.owner.load(Ordering::Relaxed) == 0
            && self.owner.compare_exchange(0, me, Ordering::SeqCst, Ordering::Relaxed).is_ok()
    }

    /// Does the running task hold this lock?
    #[cfg(feature = "selftest")]
    pub fn held_by_me(&self) -> bool {
        self.owner.load(Ordering::Relaxed) == sched::current_tid() + 1
    }
}

pub struct Guard<'a, T> {
    mutex: &'a SleepMutex<T>,
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the guard owns the lock.
        unsafe { &*self.mutex.value.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard owns the lock and is borrowed mutably.
        unsafe { &mut *self.mutex.value.get() }
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.mutex.owner.store(0, Ordering::Release);
        self.mutex.waiters.wake_one();
    }
}

#[derive(Clone, Copy)]
struct Users {
    readers: u32,
    writing: bool,
    /// Writers in line. New readers stay behind them.
    writers: u32,
}

/// A lock for many readers or one writer, which may sleep while they hold it. A reader must not
/// come back for a second hold: a writer may have got in line in between.
pub struct SleepRw<T> {
    users: KCell<Users>,
    readers: WaitQueue,
    writers: WaitQueue,
    value: UnsafeCell<T>,
}

// SAFETY: `users` admits one writer or any number of readers, on any CPU.
unsafe impl<T: Send + Sync> Sync for SleepRw<T> {}

impl<T> SleepRw<T> {
    #[track_caller]
    pub const fn new(value: T) -> Self {
        SleepRw {
            users: KCell::new(Users { readers: 0, writing: false, writers: 0 }),
            readers: WaitQueue::new(),
            writers: WaitQueue::new(),
            value: UnsafeCell::new(value),
        }
    }

    pub fn read(&self) -> ReadGuard<'_, T> {
        self.readers.wait(|| {
            self.users.with(|u| {
                let ok = !u.writing && u.writers == 0;
                u.readers += ok as u32;
                ok.then_some(())
            })
        });
        ReadGuard { lock: self }
    }

    pub fn write(&self) -> WriteGuard<'_, T> {
        self.users.with(|u| u.writers += 1);
        self.writers.wait(|| {
            self.users.with(|u| {
                let ok = !u.writing && u.readers == 0;
                if ok {
                    u.writing = true;
                    u.writers -= 1;
                }
                ok.then_some(())
            })
        });
        WriteGuard { lock: self }
    }
}

pub struct ReadGuard<'a, T> {
    lock: &'a SleepRw<T>,
}

impl<T> Deref for ReadGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: no writer while there are readers.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> Drop for ReadGuard<'_, T> {
    fn drop(&mut self) {
        let last = self.lock.users.with(|u| {
            u.readers -= 1;
            u.readers == 0
        });
        if last {
            self.lock.writers.wake_one();
        }
    }
}

pub struct WriteGuard<'a, T> {
    lock: &'a SleepRw<T>,
}

impl<T> Deref for WriteGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: nobody else has the lock.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for WriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: nobody else has the lock, and the guard is borrowed mutably.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for WriteGuard<'_, T> {
    fn drop(&mut self) {
        let next = self.lock.users.with(|u| {
            u.writing = false;
            u.writers
        });
        if next > 0 {
            self.lock.writers.wake_one();
        } else {
            self.lock.readers.wake_all();
        }
    }
}

/// Watches the order in which spinlocks are taken (`--features lockcheck`).
///
/// Locks made at the same place in the source form a class. Whoever takes B while holding A draws
/// an arrow from A to B. If the arrows ever form a circle, there is a way for CPUs to wait for each
/// other, and the kernel says so even if this time all went well.
#[cfg(feature = "lockcheck")]
mod check {
    use super::*;
    use crate::arch::percpu::MAX_CPUS;
    use core::sync::atomic::{AtomicBool, AtomicU16};

    const CLASSES: usize = 256;
    const DEPTH: usize = 16;

    pub struct Class {
        made: &'static Location<'static>,
        /// Number of the class, once it is known.
        id: AtomicU16,
    }

    impl Class {
        pub const fn new(made: &'static Location<'static>) -> Self {
            Class { made, id: AtomicU16::new(0) }
        }
    }

    #[derive(Clone, Copy)]
    struct Held {
        class: u16,
        lock: usize,
        at: &'static Location<'static>,
    }

    type Pair = (&'static Location<'static>, &'static Location<'static>);

    struct Order {
        made: [Option<&'static Location<'static>>; CLASSES],
        classes: usize,
        /// Where A was held and B taken, for every arrow from A to B.
        arrows: [[Option<Pair>; CLASSES]; CLASSES],
    }

    struct Local(UnsafeCell<(usize, [Option<Held>; DEPTH])>);
    // SAFETY: every CPU uses only its own.
    unsafe impl Sync for Local {}
    static HELD: [Local; MAX_CPUS] = [const { Local(UnsafeCell::new((0, [None; DEPTH]))) }; MAX_CPUS];

    struct Shared(UnsafeCell<Order>);
    // SAFETY: only used under `BUSY`.
    unsafe impl Sync for Shared {}
    static ORDER: Shared =
        Shared(UnsafeCell::new(Order { made: [None; CLASSES], classes: 1, arrows: [[None; CLASSES]; CLASSES] }));
    static BUSY: AtomicBool = AtomicBool::new(false);

    /// Runs `f` with the graph. A plain spinlock, as a `KCell` would end up here again.
    fn order<R>(f: impl FnOnce(&mut Order) -> R) -> R {
        while BUSY.swap(true, Ordering::Acquire) {
            relax();
        }
        // SAFETY: `BUSY` lets one in at a time.
        let r = f(unsafe { &mut *ORDER.0.get() });
        BUSY.store(false, Ordering::Release);
        r
    }

    impl Order {
        fn class(&mut self, made: &'static Location<'static>) -> u16 {
            let known = self.made[..self.classes].iter().position(|m| *m == Some(made));
            known.unwrap_or_else(|| {
                assert!(self.classes < CLASSES, "lockcheck: too many classes");
                self.made[self.classes] = Some(made);
                self.classes += 1;
                self.classes - 1
            }) as u16
        }

        /// A way from `a` to `b` along the arrows: the class after `a` on it.
        fn way(&self, a: usize, b: usize, seen: &mut [bool; CLASSES]) -> Option<usize> {
            seen[a] = true;
            (1..self.classes)
                .find(|&n| self.arrows[a][n].is_some() && (n == b || !seen[n] && self.way(n, b, seen).is_some()))
        }
    }

    pub fn enter(class: &Class, lock: usize, at: &'static Location<'static>) {
        // SAFETY: this CPU's own, and nothing in here comes back for it.
        let (n, held) = unsafe { &mut *HELD[cpu_id()].0.get() };
        let mut id = class.id.load(Ordering::Relaxed);
        if id == 0 {
            id = order(|o| o.class(class.made));
            class.id.store(id, Ordering::Relaxed);
        }
        for h in held[..*n].iter().flatten() {
            if h.lock == lock {
                break; // `with` has a better message for this
            }
            if panic::is_dying() {
                break;
            }
            let wrong = order(|o| {
                if o.arrows[h.class as usize][id as usize].is_some() {
                    return None;
                }
                if h.class == id {
                    return Some((h.at, at));
                }
                o.arrows[h.class as usize][id as usize] = Some((h.at, at));
                let next = o.way(id as usize, h.class as usize, &mut [false; CLASSES])?;
                o.arrows[id as usize][next]
            });
            if let Some((a, b)) = wrong {
                panic!(
                    "lock order: {at} takes the lock made at {} while holding the one made at {} since {}, \
                     but elsewhere it is the other way round: held at {a}, taken at {b}",
                    class.made,
                    order(|o| o.made[h.class as usize]).unwrap_or(at),
                    h.at
                );
            }
        }
        assert!(*n < DEPTH, "lockcheck: too many locks at once");
        held[*n] = Some(Held { class: id, lock, at });
        *n += 1;
    }

    pub fn leave() {
        // SAFETY: as above.
        unsafe { (*HELD[cpu_id()].0.get()).0 -= 1 };
    }
}

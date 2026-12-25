//! Threads that take turns. One runs at a time, and who is next is drawn from a seed whenever
//! the running one takes or leaves a lock, waits, wakes somebody or uses the disk. The same seed
//! gives the same run, and when everybody waits for somebody else it shows at once.
use std::cell::{Cell, UnsafeCell};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Condvar, Mutex};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Task {
    /// Not started, or at its end.
    Gone,
    Ready,
    /// Until `wake` is called with this number.
    Waits(usize),
    /// Until the clock shows this.
    Sleeps(u64),
}

struct State {
    tasks: Vec<Task>,
    turn: usize,
    clock: u64,
    luck: u64,
    /// How often somebody has asked for a random number. All that threads do together asks for some.
    drawn: u64,
    trace: bool,
}

/// Runs that end draw less than a hundredth of this.
const ENOUGH: u64 = 200_000_000;

static STATE: Mutex<State> = Mutex::new(State { tasks: Vec::new(), turn: 0, clock: 0, luck: 1, drawn: 0, trace: false });
static TURN: [Condvar; 64] = [const { Condvar::new() }; 64];

thread_local! {
    static ME: Cell<usize> = const { Cell::new(0) };
    /// Locks that this thread has.
    static HOLDS: Cell<usize> = const { Cell::new(0) };
}

impl State {
    fn random(&mut self, below: u64) -> u64 {
        // xorshift64*
        self.luck ^= self.luck >> 12;
        self.luck ^= self.luck << 25;
        self.luck ^= self.luck >> 27;
        (self.luck.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) % below
    }

    /// Who runs next. Time passes only when nobody can run.
    fn choose(&mut self) -> Option<usize> {
        self.clock += 1;
        loop {
            let clock = self.clock;
            let can = |t: &Task| *t == Task::Ready || matches!(t, Task::Sleeps(until) if *until <= clock);
            let count = self.tasks.iter().filter(|t| can(t)).count();
            if count > 0 {
                let nth = self.random(count as u64) as usize;
                return self.tasks.iter().enumerate().filter(|(_, t)| can(t)).nth(nth).map(|(i, _)| i);
            }
            self.clock = self.tasks.iter().filter_map(|t| if let Task::Sleeps(u) = t { Some(*u) } else { None }).min()?;
        }
    }
}

/// Room for this many threads. The caller is number 0.
pub fn start(threads: usize, seed: u64) {
    let mut state = STATE.lock().unwrap();
    assert!(threads < TURN.len());
    state.tasks = vec![Task::Gone; threads + 1];
    state.tasks[0] = Task::Ready;
    state.luck = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    state.trace = std::env::var_os("TURNS").is_some();
}

/// A thread that fails takes all others with it, since they would wait for it.
pub fn fail_together() {
    let tell = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |what| {
        tell(what);
        std::process::exit(8);
    }));
}

fn switch(to: Task) {
    let me = ME.get();
    let mut state = STATE.lock().unwrap();
    if state.trace {
        eprintln!("{} thread {me}: {to:?}", state.clock);
    }
    state.tasks[me] = to;
    let Some(next) = state.choose() else {
        if state.tasks.iter().all(|t| *t == Task::Gone) {
            return;
        }
        eprintln!("everybody waits: {:?}", state.tasks);
        std::process::exit(9);
    };
    state.turn = next;
    if next != me {
        TURN[next].notify_one();
        if to == Task::Gone {
            return;
        }
        state = TURN[me].wait_while(state, |s| s.turn != me).unwrap();
    }
    state.tasks[me] = Task::Ready;
}

/// Runs `work` as thread `number`, when its turn comes.
pub fn thread<'s, 'e>(scope: &'s std::thread::Scope<'s, 'e>, number: usize, work: impl FnOnce() + Send + 's) {
    STATE.lock().unwrap().tasks[number] = Task::Ready;
    scope.spawn(move || {
        ME.set(number);
        drop(TURN[number].wait_while(STATE.lock().unwrap(), |s| s.turn != number).unwrap());
        work();
        switch(Task::Gone);
    });
}

/// The caller goes to join the others and has no more turns.
pub fn leave() {
    switch(Task::Gone);
}

pub fn random(below: u64) -> u64 {
    let mut state = STATE.lock().unwrap();
    state.drawn += 1;
    if state.drawn > ENOUGH {
        eprintln!("this goes on for ever: {:?}", state.tasks);
        std::process::exit(10);
    }
    state.random(below)
}

/// Lets others run, as often as not, unless that would be with a lock.
pub fn maybe() {
    if HOLDS.get() == 0 && random(2) == 0 {
        switch(Task::Ready);
    }
}

/// Fails if the caller has a lock. The kernel's are spinlocks, which nobody may sleep with.
fn may_sleep() {
    assert_eq!(HOLDS.get(), 0, "sleeps with a lock");
}

pub fn sleep(turns: u64) {
    may_sleep();
    let until = STATE.lock().unwrap().clock + turns;
    switch(Task::Sleeps(until));
}

fn wake(key: usize) {
    for task in &mut STATE.lock().unwrap().tasks {
        if *task == Task::Waits(key) {
            *task = Task::Ready;
        }
    }
}

pub struct Lock<T> {
    held: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: `held` lets one thread at a time to the value.
unsafe impl<T: Send> Sync for Lock<T> {}

pub struct Guard<'a, T>(&'a Lock<T>);

impl<T> Lock<T> {
    pub const fn new(value: T) -> Self {
        Lock { held: AtomicBool::new(false), value: UnsafeCell::new(value) }
    }
    fn key(&self) -> usize {
        &raw const self.held as usize
    }
    pub fn lock(&self) -> Guard<'_, T> {
        maybe();
        assert_eq!(HOLDS.replace(1), 0, "takes a second lock");
        while self.held.swap(true, SeqCst) {
            switch(Task::Waits(self.key()));
        }
        Guard(self)
    }
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the lock is held.
        unsafe { &*self.0.value.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the lock is held, by this guard alone.
        unsafe { &mut *self.0.value.get() }
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        HOLDS.set(0);
        self.0.held.store(false, SeqCst);
        wake(self.0.key());
        maybe();
    }
}

/// A lock that one may sleep with.
pub struct Door {
    shut: AtomicBool,
    opened: Event,
}

impl Door {
    pub const fn new() -> Self {
        Door { shut: AtomicBool::new(false), opened: Event::new() }
    }
    pub fn within<T>(&self, work: impl FnOnce() -> T) -> T {
        while self.shut.swap(true, SeqCst) {
            self.opened.wait(self.opened.seen());
        }
        let result = work();
        self.shut.store(false, SeqCst);
        self.opened.raise();
        result
    }
}

/// Counts what has happened, so that no wake-up is missed between looking and waiting.
pub struct Event(AtomicU64);

impl Event {
    pub const fn new() -> Self {
        Event(AtomicU64::new(0))
    }
    pub fn seen(&self) -> u64 {
        self.0.load(SeqCst)
    }
    pub fn wait(&self, seen: u64) {
        may_sleep();
        while self.0.load(SeqCst) == seen {
            switch(Task::Waits(&raw const self.0 as usize));
        }
    }
    pub fn raise(&self) {
        self.0.fetch_add(1, SeqCst);
        wake(&raw const self.0 as usize);
        maybe();
    }
}

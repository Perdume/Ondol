//! Tests of the kernel's own machinery, run at boot instead of user space.
//!
//! Build with `--features selftest`; `tests/kernel/run.py` does that and reads the verdict.
//! `-fw_cfg name=opt/ondol/selftest,string=WHAT` chooses what runs: every test whose name
//! contains WHAT, or with `crash:HOW` one of the deaths in `crash.rs`. Without it, all tests.

mod crash;
mod smp;
pub mod user;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::Cell;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::io::{inb, outb, outw};
use crate::arch::{now_ns, percpu, power_off, rand_u64};
use crate::mm::frame::{self, Frame};
use crate::mm::paging::{KernelStack, PageTable, Pte, USER_END};
use crate::mm::space::{Access, Backing, Limits, MapFlags, Prot, Space};
use crate::mm::{PAGE, heap, tlb};
use crate::sched::{self, Task, Wake};
use crate::sync::{KCell, SleepMutex, WaitQueue};

const MS: u64 = 1_000_000;

pub fn run() -> ! {
    let what = option().unwrap_or_default();
    if let Some(how) = what.strip_prefix("crash:") {
        crash::run(how);
    }
    // On the first processor alone: there, one after the other can be relied on.
    let alone: &[(&str, fn())] = &[
        ("frames", frames),
        ("heap", heap_blocks),
        ("page tables", page_tables),
        ("kernel stacks", stacks),
        ("shootdown", shootdown),
        ("clock and sleep", clock),
        ("wait queues", wait_queues),
        ("sleep mutex", mutex),
        ("fair turns", turns),
        ("crowd", crowd),
        ("random numbers", random),
        ("no memory for stacks", no_memory),
        ("interrupted sleep", interrupted),
        ("clock rate", clock_rate),
        ("user exceptions", user::exceptions),
        ("user addresses", user::bad_addresses),
        ("user frames", user::bad_frames),
        ("user return fails", user::failed_return),
        ("user flags", user::flags),
        ("user registers", user::registers),
        ("user preemption", user::preemption),
        ("user quick deaths", user::quick_deaths),
        ("address spaces", address_spaces),
        ("network", crate::net::selftest),
        ("disk", crate::drivers::selftest),
    ];
    let everywhere: &[(&str, fn())] = &[
        ("smp processors", smp::processors),
        ("smp interrupts", smp::interrupts),
        ("smp ring", smp::ring),
        ("smp close calls", smp::close_calls),
        ("smp moving", smp::moving),
        ("smp sharing", smp::sharing),
        ("smp alarms", smp::alarms),
        ("smp births", smp::births),
        ("smp locks", smp::locks),
        ("smp sleep mutex", mutex),
        ("smp turns", turns),
    ];
    let tests = alone.iter().map(|t| (t, 1)).chain(everywhere.iter().map(|t| (t, !0)));
    for (&(name, test), cpus) in tests.filter(|((name, _), _)| name.contains(&*what)) {
        sched::set_affinity(&sched::current(), cpus).unwrap();
        // The first round may leave stacks, slabs and page tables behind for reuse. The second
        // must do without more of them.
        let round = || {
            let (free, bytes) = (frame::free_pages(), heap::bytes_in_use());
            test();
            sched::sleep_until(now_ns() + 30 * MS); // let finished tasks be buried
            (free.saturating_sub(frame::free_pages()), heap::bytes_in_use().saturating_sub(bytes))
        };
        let t = now_ns();
        round();
        let (lost, more) = round();
        kprintln!("selftest: {name}: ok in {} ms", (now_ns() - t) / MS);
        assert!(lost < 16, "{name}: {lost} frames gone");
        assert!(more < 1024, "{name}: {more} heap bytes gone");
    }
    kprintln!("selftest: all ok");
    power_off()
}

/// The runner's choice, from QEMU's configuration device: an index, then the data byte by byte.
fn option() -> Option<String> {
    // SAFETY: nobody else uses this device.
    let select = |key: u16| unsafe { outw(0x510, key) };
    // SAFETY: as above.
    let bytes = |n: u32| (0..n).map(|_| unsafe { inb(0x511) }).collect::<Vec<u8>>();
    let number = |b: &[u8]| b.iter().fold(0, |n, b| n << 8 | *b as u32);
    select(0);
    if bytes(4) != b"QEMU" {
        return None;
    }
    select(0x19); // the directory: a count, then size, key, two spare bytes and name of each file
    let files = number(&bytes(4));
    let name = b"opt/ondol/selftest\0";
    let file = (0..files).map(|_| bytes(64)).filter(|f| f[8..].starts_with(name)).last()?;
    select(number(&file[4..6]) as u16);
    String::from_utf8(bytes(number(&file[..4]))).ok()
}

fn frames() {
    let before = frame::free_pages();
    let mut all = Vec::new();
    for i in 0..5000u64 {
        let f = Frame::alloc().unwrap();
        // SAFETY: a fresh frame.
        unsafe { f.bytes_mut()[..8].copy_from_slice(&i.to_le_bytes()) };
        all.push(f);
    }
    let twins = all.clone();
    for (i, f) in all.iter().enumerate() {
        assert!(f.refs() == 2 && f.bytes()[..8] == (i as u64).to_le_bytes());
    }
    drop(all);
    assert!(twins.iter().all(|f| f.refs() == 1));
    drop(twins);
    assert!(before.saturating_sub(frame::free_pages()) < 40);
    assert!(frame::zero_page().bytes().iter().all(|b| *b == 0));
    let pa = frame::alloc_contig(3).unwrap();
    assert!(pa % PAGE as u64 == 0);
    // Everything there is, and then nothing.
    let mut n = 0;
    let mut head: Option<Frame> = None;
    while let Some(f) = Frame::alloc() {
        // Chain the frames through their own content: the heap could not grow now.
        // SAFETY: a fresh frame.
        unsafe { (f.ptr() as *mut Option<Frame>).write(head.take()) };
        head = Some(f);
        n += 1;
    }
    assert!(n > 50_000 && frame::free_pages() == 0);
    while let Some(f) = head {
        // SAFETY: written above; the value moves out before the frame goes back.
        head = unsafe { (f.ptr() as *const Option<Frame>).read() };
    }
    assert!(frame::free_pages() >= n - 8);
}

fn heap_blocks() {
    let mut live: BTreeMap<u64, (Vec<u8>, u8)> = BTreeMap::new();
    for i in 0..30_000u64 {
        let r = rand_u64();
        if live.len() > 300 || r % 3 == 0 {
            let k = live.range(r >> 32..).next().or(live.iter().next()).map(|(k, _)| *k);
            if let Some((v, tag)) = k.and_then(|k| live.remove(&k)) {
                assert!(v.iter().all(|b| *b == tag), "heap block overwritten");
            }
        } else {
            let size = match r >> 8 & 7 {
                0 => r >> 16 & 0x1_ffff,
                1 | 2 => r >> 16 & 0xfff,
                _ => r >> 16 & 0xff,
            } as usize;
            let tag = i as u8;
            let v = alloc::vec![tag; size + 1];
            assert!(size <= 4064 || v.as_ptr() as usize % PAGE == 0);
            live.insert(r >> 32, (v, tag));
        }
    }
    assert!(live.values().all(|(v, tag)| v.iter().all(|b| b == tag)));
    let big: Result<(), _> = Vec::<u8>::new().try_reserve(1 << 30);
    assert!(big.is_err(), "1 GiB out of 256 MiB");
}

fn page_tables() {
    let before = frame::free_pages();
    let mut t = PageTable::new().unwrap();
    let mut want = BTreeMap::new();
    for _ in 0..2000 {
        let region = [0x1_0000, 0x40_0000, 0x7f12_3456_0000, USER_END - (1 << 24)][rand_u64() as usize % 4];
        let va = region + (rand_u64() % 4096) * PAGE as u64;
        let pte = Pte::user((rand_u64() % 60000) << 12, true, rand_u64() & 1 == 0, rand_u64() & 1 == 0);
        let old = t.set(va, pte).unwrap();
        assert!(old == want.insert(va, pte).unwrap_or(Pte::EMPTY));
        if rand_u64() % 3 == 0 {
            let (&va, &p) = want.iter().next().unwrap();
            assert!(t.clear(va) == p);
            want.remove(&va);
        }
    }
    let mut seen = Vec::new();
    t.for_each(0, USER_END, |va, p| seen.push((va, *p)));
    assert!(seen.iter().copied().eq(want.iter().map(|(a, b)| (*a, *b))));
    assert!(want.iter().all(|(va, p)| t.get(*va) == *p));
    t.for_each(0, USER_END, |_, p| *p = Pte::EMPTY);
    let mut shot = false;
    t.free_empty(0, 1 << 30, || shot = true);
    assert!(shot);
    let cpus = AtomicU64::new(0);
    // This task belongs to the kernel's own space, so nobody misses that one for a moment.
    let kernel = Space::kernel();
    tlb::activate(t.root(), &cpus);
    assert!(now_ns() > 0 && cpus.load(Ordering::Relaxed) == tlb::this_cpu());
    kernel.activate();
    assert!(cpus.load(Ordering::Relaxed) == 0);
    drop(t);
    drop((want, seen));
    assert!(before.saturating_sub(frame::free_pages()) < 40);
}

fn stacks() {
    let many: Vec<_> = (0..40).map(|_| KernelStack::new().unwrap()).collect();
    for s in &many {
        // SAFETY: the pages below the top belong to this stack, which nobody runs on.
        unsafe { core::ptr::write_bytes((s.top() - 32768) as *mut u8, 0xaa, 32768) };
    }
}

/// Every other processor does what it is asked, and has done it when the call returns.
fn shootdown() {
    const TURNS: u64 = 500;
    let others = || (0..percpu::MAX_CPUS).filter(|&i| i != percpu::cpu_id() && percpu::online_mask() >> i & 1 != 0);
    let before: Vec<_> = others().map(tlb::served).collect();
    let t = now_ns();
    for turn in 1..=TURNS {
        tlb::shoot_kernel();
        assert!(others().zip(&before).all(|(i, b)| tlb::served(i) >= b + turn), "answered before the work was done");
    }
    if others().next().is_some() {
        kprintln!("selftest: a shootdown takes {} us", (now_ns() - t) / TURNS / 1000);
    }
}

fn clock() {
    let mut last = now_ns();
    for _ in 0..10_000 {
        let t = now_ns();
        assert!(t >= last);
        last = t;
    }
    for ms in [1, 25, 100] {
        let t = now_ns();
        assert!(sched::sleep_until(t + ms * MS) == Wake::Timeout);
        let slept = now_ns() - t;
        assert!(slept >= ms * MS, "slept {slept} ns instead of {ms} ms");
    }
    // 2025-01-01 .. 2100-01-01
    assert!((1_735_689_600..4_102_444_800).contains(&(crate::arch::realtime_ns() / 1_000_000_000)));
}

/// Waits for a wake-up itself and not for what it stands for, so one that comes earlier is missed.
fn doze(queue: &WaitQueue, deadline: Option<u64>) -> Wake {
    let me = sched::current();
    let ticket = me.new_ticket();
    queue.enlist(&me, ticket);
    let why = sched::block(&me, true, deadline);
    if why != Wake::Woken {
        queue.leave(&me, ticket);
    }
    why
}

static BELL: WaitQueue = WaitQueue::new();
static LINE: KCell<Vec<u32>> = KCell::new(Vec::new());
static SCORE: KCell<Vec<u32>> = KCell::new(Vec::new());

fn wait_queues() {
    fn sleeper() -> ! {
        LINE.with(|l| l.push(sched::current_tid()));
        doze(&BELL, None);
        SCORE.with(|s| s.push(sched::current_tid()));
        sched::exit_current()
    }
    for _ in 0..3 {
        sched::spawn_kernel(sleeper);
    }
    sched::sleep_until(now_ns() + 20 * MS);
    assert!(SCORE.with(|s| s.is_empty()));
    assert!(BELL.wake_one());
    sched::sleep_until(now_ns() + 20 * MS);
    let first = LINE.with(core::mem::take)[0];
    assert!(SCORE.with(|s| s.as_slice() == [first]), "the one that waited longest goes first");
    BELL.wake_all();
    sched::sleep_until(now_ns() + 20 * MS);
    assert!(SCORE.with(core::mem::take).len() == 3);
    assert!(!BELL.wake_one() && BELL.is_empty());
    assert!(doze(&BELL, Some(now_ns() + 15 * MS)) == Wake::Timeout);
    assert!(BELL.is_empty(), "a timed-out sleeper stayed in the queue");
}

static LOCK: SleepMutex<(u32, bool)> = SleepMutex::new((0, false));

fn mutex() {
    fn worker() -> ! {
        for _ in 0..20 {
            let mut g = LOCK.lock();
            assert!(!core::mem::replace(&mut g.1, true), "two in the mutex");
            sched::sleep_until(now_ns() + 1);
            sched::yield_now();
            g.0 += 1;
            g.1 = false;
        }
        sched::exit_current()
    }
    let end = LOCK.lock().0 + 100;
    for _ in 0..5 {
        sched::spawn_kernel(worker);
    }
    while LOCK.lock().0 < end {
        sched::sleep_until(now_ns() + 10 * MS);
    }
    assert!(!LOCK.held_by_me());
}

fn turns() {
    static DONE: KCell<u32> = KCell::new(0);
    fn spinner() -> ! {
        let end = now_ns() + 100 * MS;
        let slices = Cell::new(0);
        while now_ns() < end {
            slices.set(slices.get() + 1);
            sched::yield_now();
        }
        assert!(slices.get() > 10, "starved");
        DONE.with(|d| *d += 1);
        sched::exit_current()
    }
    let before = DONE.get();
    for _ in 0..4 {
        sched::spawn_kernel(spinner);
    }
    while DONE.get() % 4 != 0 || DONE.get() == before {
        sched::sleep_until(now_ns() + 10 * MS);
    }
}

/// A crowd that sleeps briefly, but together wants more than the CPU has, must not keep others out,
/// and somebody told to hurry goes first even if that somebody was about to wait for long.
fn crowd() {
    const CROWD: usize = 100;
    static OVER: AtomicBool = AtomicBool::new(false);
    static LATE: KCell<Option<Arc<Task>>> = KCell::new(None);
    fn spin(ns: u64) {
        let end = now_ns() + ns;
        while now_ns() < end {
            core::hint::spin_loop();
        }
    }
    fn work(ns: u64) {
        spin(ns);
        sched::breathe(); // or nobody would ever wake up
    }
    fn sleeper() -> ! {
        while !OVER.load(Ordering::Relaxed) {
            sched::sleep_until(now_ns() + MS);
            work(MS / 2);
        }
        SCORE.with(|s| s[0] += 1);
        sched::exit_current()
    }
    fn worker() -> ! {
        while !OVER.load(Ordering::Relaxed) {
            work(MS);
            sched::yield_now();
            SCORE.with(|s| s[1] += 1);
        }
        sched::exit_current()
    }
    fn late() -> ! {
        LATE.with(|l| *l = Some(sched::current()));
        spin(30 * MS); // now it has had more than anybody else
        sched::yield_now();
        SCORE.with(|s| s[2] += 1);
        sched::exit_current()
    }
    OVER.store(false, Ordering::Relaxed);
    SCORE.with(|s| *s = alloc::vec![0; 3]);
    for _ in 0..CROWD {
        sched::spawn_kernel(sleeper);
    }
    sched::spawn_kernel(worker);
    sched::sleep_until(now_ns() + 1500 * MS);
    let turns = SCORE.with(|s| s[1]);
    assert!(turns >= 3, "the worker had {turns} turns in 1.5 s");

    sched::spawn_kernel(late);
    while LATE.with(|l| l.is_none()) {
        sched::sleep_until(now_ns() + MS);
    }
    LATE.with(core::mem::take).iter().for_each(sched::hurry);
    sched::sleep_until(now_ns() + MS);
    assert!(SCORE.with(|s| s[2]) == 1, "it did not hurry");
    OVER.store(true, Ordering::Relaxed);
    while SCORE.with(|s| s[0]) < CROWD as u32 {
        sched::sleep_until(now_ns() + 10 * MS);
    }
}

fn random() {
    let mut ones = 0;
    let mut seen = alloc::collections::BTreeSet::new();
    for _ in 0..4096 {
        let r = rand_u64();
        ones += r.count_ones();
        assert!(seen.insert(r), "64-bit random number repeated");
    }
    assert!((129_000..133_000).contains(&ones), "{ones} of 262144 bits set");
}

/// Asks for kernel stacks with ever so little memory left. Whatever the moment at which it runs
/// out, being refused must have no other consequences.
fn no_memory() {
    /// Takes frames without using the heap: each holds the one taken before.
    struct Hog(Option<Frame>);
    impl Hog {
        fn leave(&mut self, free: usize) {
            while frame::free_pages() > free {
                let f = Frame::alloc().unwrap();
                // SAFETY: a fresh frame.
                unsafe { (f.ptr() as *mut Option<Frame>).write(self.0.take()) };
                self.0 = Some(f);
            }
            while frame::free_pages() < free
                && let Some(f) = self.0.take()
            {
                // SAFETY: written above; the value moves out before the frame goes back.
                self.0 = unsafe { (f.ptr() as *const Option<Frame>).read() };
            }
        }
    }
    let mut stacks = Vec::with_capacity(200);
    let mut hog = Hog(None);
    hog.leave(0);
    stacks.extend(core::iter::from_fn(KernelStack::new)); // those that were ready
    let mut refused = 0;
    // Enough of them to need a new page table twice.
    while stacks.len() < 140 {
        for free in 0.. {
            hog.leave(free);
            match KernelStack::new() {
                Some(s) => {
                    // SAFETY: nobody runs on this stack.
                    unsafe { core::ptr::write_bytes((s.top() - 32768) as *mut u8, 0x55, 32768) };
                    stacks.push(s);
                    break;
                }
                None => refused += 1,
            }
        }
    }
    hog.leave(200); // stacks stop long before, but big buffers may take less than this
    let full = Vec::<u8>::new().try_reserve(1 << 20).is_err();
    hog.leave(usize::MAX);
    assert!(full && refused >= 8 * 120);
    stacks.sort_by_key(|s| s.top());
    assert!(stacks.windows(2).all(|w| w[1].top() - w[0].top() >= 36864), "two stacks in one place");
}

fn interrupted() {
    static QUEUE: WaitQueue = WaitQueue::new();
    static TASKS: KCell<Vec<(Arc<sched::Task>, Option<Wake>)>> = KCell::new(Vec::new());
    fn waiter() -> ! {
        let n = TASKS.with(|t| {
            t.push((sched::current(), None));
            t.len() - 1
        });
        let why = doze(&QUEUE, Some(now_ns() + 60_000 * MS));
        TASKS.with(|t| t[n].1 = Some(why));
        sched::exit_current()
    }
    let woken = || TASKS.with(|t| t.iter().map(|(_, w)| *w).collect::<Vec<_>>());
    for _ in 0..4 {
        sched::spawn_kernel(waiter);
    }
    sched::sleep_until(now_ns() + 20 * MS);
    let tasks = TASKS.with(|t| t.iter().map(|(t, _)| t.clone()).collect::<Vec<_>>());
    // The first is interrupted but has not run yet: the wake-up must go to the second.
    sched::interrupt(&tasks[0]);
    assert!(QUEUE.wake_one());
    // The second is awake already: a signal now changes nothing, and nobody else wakes up.
    sched::interrupt(&tasks[1]);
    sched::sleep_until(now_ns() + 20 * MS);
    assert!(woken() == [Some(Wake::Signal), Some(Wake::Woken), None, None], "{:?}", woken());
    QUEUE.wake_all();
    assert!(!QUEUE.wake_one());
    sched::sleep_until(now_ns() + 20 * MS);
    assert!(woken()[2..] == [Some(Wake::Woken); 2]);
    TASKS.with(core::mem::take);
}

/// Our nanoseconds against the seconds of the battery-backed clock.
fn clock_rate() {
    let second = || {
        // SAFETY: reads the seconds; nobody else uses the clock after boot.
        unsafe {
            outb(0x70, 0);
            inb(0x71)
        }
    };
    // When a second began: between the last look at the old one and the first at the new one. The
    // host may take the CPU away in between, so keep the best of a few.
    let edge = || {
        let old = second();
        let mut before = now_ns();
        loop {
            let t = now_ns();
            if second() != old {
                return (before, now_ns());
            }
            before = t;
        }
    };
    let mut slack = u64::MAX;
    for _ in 0..4 {
        let (a, b) = (edge(), edge());
        let (min, max) = (b.0 - a.1, b.1 - a.0);
        slack = slack.min(max - min);
        assert!(min <= 1_001_000_000 && max >= 999_000_000, "a second takes {min} to {max} ns");
        if slack < MS {
            break;
        }
    }
    kprintln!("selftest: clock rate checked to {} us in a second", slack / 1000);
}

/// A load, or a store of `new`, at a user address through the page table and TLB of the processor.
/// The page must be there: the kernel does not survive a page fault.
fn touch(va: u64, new: Option<u8>) -> u8 {
    let (mut value, write) = (new.unwrap_or(0), new.is_some());
    // SAFETY: AC (bit 18) lifts the ban on user memory for these few instructions only.
    unsafe {
        core::arch::asm!(
            "pushfq", "or dword ptr [rsp], 0x40000", "popfq",
            "test {w}, {w}", "jz 2f",
            "mov [{va}], {v}",
            "2: mov {v}, [{va}]",
            "pushfq", "and dword ptr [rsp], ~0x40000", "popfq",
            va = in(reg) va, w = in(reg_byte) write as u8, v = inout(reg_byte) value,
        );
    }
    value
}

/// Two programs related by fork, against a plain array for each. The page tables, the TLB and the
/// write protection are the real ones; the rules are tested on the host (tests/mm/host).
fn address_spaces() {
    const N: u64 = 700;
    const AT: u64 = 0x1fff_0000; // crosses a border between page tables
    const SIZE: u64 = N * PAGE as u64;
    let page = |i: u64| AT + i * PAGE as u64;
    let load = |i: u64| {
        let s = sched::current().space();
        if s.resident(page(i)) != Some(true) {
            s.fault(page(i), Access::Read).unwrap();
        }
        touch(page(i) + i % 4096, None)
    };
    let store = |i: u64, v: u8| {
        sched::current().space().fault(page(i), Access::Write).unwrap();
        touch(page(i) + i % 4096, Some(v));
    };
    let s = Space::new(Limits::DEFAULT).unwrap();
    sched::set_space(s.clone());
    s.map(AT, SIZE, Prot::RW, MapFlags::FIXED, Backing::Anon).unwrap();
    let mut want = alloc::vec![0u8; N as usize];
    let any = |n: u64| rand_u64() % n;
    for i in 0..N {
        assert!(load(i) == 0);
        want[i as usize] = i as u8;
        store(i, i as u8);
    }
    let (mut forking, mut forks) = (0, 0);
    for _ in 0..4000 {
        let (i, v) = (any(N), any(256) as u8);
        match any(100) {
            0..=1 => {
                let t = now_ns();
                let child = s.fork().unwrap();
                (forking, forks) = (forking + now_ns() - t, forks + 1);
                let mut theirs = want.clone();
                for turn in 0..60 {
                    let (i, v) = (any(N), any(256) as u8);
                    let (space, model) = if turn / 10 % 2 == 0 { (&child, &mut theirs) } else { (&s, &mut want) };
                    sched::set_space(space.clone());
                    assert!(load(i) == model[i as usize]);
                    model[i as usize] = v;
                    store(i, v);
                }
                sched::set_space(child.clone());
                assert!((0..N).all(|i| load(i) == theirs[i as usize]), "the child's memory");
                sched::set_space(s.clone());
            }
            2..=4 => {
                let n = 1 + any(40).min(N - i - 1);
                s.advise(page(i), n * PAGE as u64, 4).unwrap();
                want[i as usize..(i + n) as usize].fill(0);
            }
            5 => {
                let away = s.remap(AT, SIZE, SIZE, 3, 0x7000_0000).unwrap();
                assert!(s.covers(away, SIZE) && s.resident(AT).is_none());
                s.remap(away, SIZE, SIZE, 3, AT).unwrap();
            }
            6..=8 => {
                s.protect(page(i), PAGE as u64, Prot::R).unwrap();
                assert!(s.fault(page(i), Access::Write).is_err());
                assert!(load(i) == want[i as usize]);
                s.protect(page(i), PAGE as u64, Prot::RW).unwrap();
            }
            9..=12 => {
                // A kernel store and a program's store to the same page.
                s.put(page(i) + i % 4096, &v).unwrap();
                want[i as usize] = v;
                assert!(touch(page(i) + i % 4096, None) == v);
            }
            13..=50 => {
                want[i as usize] = v;
                store(i, v);
            }
            _ => assert!(load(i) == want[i as usize], "page {i}"),
        }
    }
    assert!((0..N).all(|i| load(i) == want[i as usize]));
    kprintln!("selftest: fork of {N} pages: {} us", forking / forks / 1000);
    sched::set_space(Space::kernel());
    assert!(alloc::sync::Arc::strong_count(&s) == 1);
}

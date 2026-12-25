//! Several processors at once. With one processor these tests still have to pass.

use alloc::vec::Vec;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use super::MS;
use crate::arch::cpu;
use crate::arch::percpu::{MAX_CPUS, cpu_at, cpu_count, cpu_id, online_mask};
use crate::arch::{now_ns, rand_u64};
use crate::mm::tlb;
use crate::sched::{self, Wake};
use crate::sync::{KCell, SleepMutex, WaitQueue};

static JOB: KCell<fn(usize)> = KCell::new(|_| {});
static NEXT: AtomicUsize = AtomicUsize::new(0);
static LEFT: AtomicUsize = AtomicUsize::new(0);
static DONE: WaitQueue = WaitQueue::new();

fn worker() -> ! {
    let job = JOB.get();
    job(NEXT.fetch_add(1, Ordering::SeqCst));
    if LEFT.fetch_sub(1, Ordering::SeqCst) == 1 {
        DONE.wake_all();
    }
    sched::exit_current()
}

fn pin(cpus: u64) {
    sched::set_affinity(&sched::current(), cpus).unwrap();
}

/// Runs `job` in `n` tasks at once, giving each a number, and waits for them. If `pinned`, they are
/// dealt out to the processors, where they stay.
fn all(n: usize, pinned: bool, job: fn(usize)) {
    JOB.set(job);
    NEXT.store(0, Ordering::SeqCst);
    LEFT.store(n, Ordering::SeqCst);
    for i in 0..n {
        if pinned {
            pin(1 << (i % cpu_count())); // the new task inherits it
        }
        sched::spawn_kernel(worker);
    }
    pin(!0);
    DONE.wait(|| (LEFT.load(Ordering::SeqCst) == 0).then_some(()));
}

/// Every processor has its own of what must not be shared, and all are set up alike.
pub fn processors() {
    static SEEN: KCell<Vec<([u64; 6], [u64; 6])>> = KCell::new(Vec::new());
    all(cpu_count(), true, |_| {
        let (mut tr, mut gdt, here) = (0u64, [0u8; 10], 0u8);
        // SAFETY: these only read registers.
        let (cr0, cr4): (u64, u64) = unsafe {
            let (cr0, cr4);
            asm!("mov {}, cr0", "mov {}, cr4", out(reg) cr0, out(reg) cr4);
            asm!("str {:x}", "sgdt [{}]", inout(reg) tr, in(reg) gdt.as_mut_ptr());
            (cr0, cr4)
        };
        assert!(tr != 0);
        let gdt = u64::from_le_bytes(gdt[2..].try_into().unwrap());
        // SAFETY: all of these exist, and reading them changes nothing.
        let msr = |n| unsafe { cpu::rdmsr(n) };
        assert!(msr(cpu::MSR_GS_BASE) == cpu_at(cpu_id()) as *const _ as u64);
        let own = [cpu_id() as u64, cpu_at(cpu_id()).apic_id() as u64, gdt, msr(cpu::MSR_GS_BASE), &raw const here as u64, sched::current_tid() as u64];
        let same = [cr0, cr4, msr(cpu::MSR_EFER), msr(cpu::MSR_STAR), msr(cpu::MSR_LSTAR), msr(cpu::MSR_SFMASK)];
        SEEN.with(|s| s.push((own, same)));
        // Stay until all are here, or the next one gets the same stack.
        while SEEN.with(|s| s.len()) < cpu_count() {
            sched::breathe();
        }
    });
    let seen = SEEN.take();
    assert!(seen.len() == cpu_count());
    for (i, a) in seen.iter().enumerate() {
        for b in &seen[..i] {
            assert!(a.1 == b.1, "set up differently: {:x?} {:x?}", a.1, b.1);
            assert!(a.0.iter().zip(&b.0).all(|(x, y)| x != y), "shared: {:x?} {:x?}", a.0, b.0);
        }
    }
}

/// Everybody interrupts everybody else and waits for the answers. One lost, and this never ends.
pub fn interrupts() {
    all(cpu_count(), true, |_| {
        for i in 0..500 {
            tlb::shoot_kernel();
            if i % 16 == 0 {
                sched::breathe();
            }
        }
    });
}

/// Tasks in a ring wake each other up, with more tokens than one on their way.
pub fn ring() {
    const N: usize = 8;
    const ROUNDS: u64 = 1500;
    static BELLS: [WaitQueue; N] = [const { WaitQueue::new() }; N];
    static TOKENS: [AtomicU64; N] = [const { AtomicU64::new(0) }; N];
    TOKENS.iter().enumerate().for_each(|(i, t)| t.store((i % 3 == 0) as u64, Ordering::SeqCst));
    all(N, false, |i| {
        for round in 0..ROUNDS {
            let take = |t: &AtomicU64| t.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).ok();
            if round % 2 == 0 {
                BELLS[i].wait(|| take(&TOKENS[i]));
            } else {
                // The same with a deadline that is never reached.
                let far = now_ns() + 60_000 * MS;
                assert!(BELLS[i].wait_int(Some(far), || take(&TOKENS[i])).is_ok(), "nobody woke {i}");
            }
            TOKENS[(i + 1) % N].fetch_add(1, Ordering::SeqCst);
            BELLS[(i + 1) % N].wake_one();
        }
    });
    assert!(TOKENS.iter().map(|t| t.swap(0, Ordering::SeqCst)).sum::<u64>() == 3);
}

/// Wake-ups and deadlines that come at the same time: whoever comes first counts, and just once.
pub fn close_calls() {
    static BELL: WaitQueue = WaitQueue::new();
    static WOKEN: AtomicU64 = AtomicU64::new(0);
    static SENT: AtomicU64 = AtomicU64::new(0);
    static ASLEEP: AtomicU64 = AtomicU64::new(0);
    [&WOKEN, &SENT, &ASLEEP].iter().for_each(|a| a.store(0, Ordering::SeqCst));
    all(8, false, |i| {
        for _ in 0..200 {
            if i % 2 == 0 {
                ASLEEP.fetch_add(1, Ordering::SeqCst);
                let me = sched::current();
                let ticket = me.new_ticket();
                BELL.enlist(&me, ticket);
                let why = sched::block(&me, true, Some(now_ns() + rand_u64() % (12 * MS)));
                BELL.leave(&me, ticket);
                WOKEN.fetch_add((why == Wake::Woken) as u64, Ordering::SeqCst);
                ASLEEP.fetch_sub(1, Ordering::SeqCst);
            } else {
                while ASLEEP.load(Ordering::SeqCst) == 0 && LEFT.load(Ordering::SeqCst) > 4 {
                    sched::breathe();
                }
                SENT.fetch_add(BELL.wake_one() as u64, Ordering::SeqCst);
                sched::sleep_until(now_ns() + rand_u64() % MS);
            }
        }
    });
    let (sent, woken) = (SENT.load(Ordering::SeqCst), WOKEN.load(Ordering::SeqCst));
    assert!(sent == woken, "{sent} wake-ups, but {woken} woke up");
}

/// Tasks go where they are told, whether they tell themselves or others do while they run, wait or
/// sleep.
pub fn moving() {
    static VICTIM: KCell<Option<alloc::sync::Arc<sched::Task>>> = KCell::new(None);
    static STOP: AtomicBool = AtomicBool::new(false);
    STOP.store(false, Ordering::SeqCst);
    all(4, false, |i| {
        let any = || rand_u64() as usize % cpu_count();
        match i {
            0 => {
                VICTIM.with(|v| *v = Some(sched::current()));
                while !STOP.load(Ordering::SeqCst) {
                    match rand_u64() % 4 {
                        0 => _ = sched::sleep_until(now_ns() + rand_u64() % MS),
                        1 => sched::yield_now(),
                        _ => sched::breathe(),
                    }
                }
            }
            1 => {
                for n in 0..2000 {
                    let at = any();
                    if let Some(t) = VICTIM.with(|v| v.clone()) {
                        sched::set_affinity(&t, 1 << at).unwrap();
                        if n % 100 == 0 {
                            let end = now_ns() + 2000 * MS;
                            while t.cpu() != at {
                                assert!(now_ns() < end, "it is on {} and should be on {at}", t.cpu());
                                sched::breathe();
                            }
                        }
                    }
                    sched::breathe();
                }
                STOP.store(true, Ordering::SeqCst);
            }
            _ => {
                for _ in 0..3000 {
                    let at = any();
                    pin(1 << at);
                    assert!(cpu_id() == at);
                    if at % 2 == 0 {
                        sched::yield_now();
                        assert!(cpu_id() == at);
                    }
                }
            }
        }
    });
    VICTIM.with(|v| v.take());
    assert!(sched::set_affinity(&sched::current(), !online_mask()).is_err());
}

/// As many busy tasks as processors get one each, and twice as many get half of one each.
pub fn sharing() {
    static HAD: KCell<Vec<u64>> = KCell::new(Vec::new());
    static END: AtomicU64 = AtomicU64::new(0);
    for (many, percent) in [(1, 90), (2, 40)] {
        END.store(now_ns() + 400 * MS, Ordering::SeqCst);
        all(many * cpu_count(), false, |_| {
            while now_ns() < END.load(Ordering::SeqCst) {
                (0..2000).for_each(|_| core::hint::spin_loop());
                sched::breathe();
            }
            HAD.with(|h| h.push(sched::current().times().1 / (4 * MS)));
        });
        let had = HAD.take();
        assert!(had.iter().all(|h| *h >= percent), "{many} for each processor had {had:?} percent of the time");
    }
}

/// Hundreds of sleepers on all processors, each with a time of its own.
pub fn alarms() {
    static WORST: AtomicU64 = AtomicU64::new(0);
    WORST.store(0, Ordering::SeqCst);
    all(300, false, |_| {
        for _ in 0..5 {
            let end = now_ns() + rand_u64() % (60 * MS);
            assert!(sched::sleep_until(end) == Wake::Timeout);
            let late = now_ns().checked_sub(end).expect("woke up too early");
            WORST.fetch_max(late, Ordering::SeqCst);
        }
    });
    let worst = WORST.load(Ordering::SeqCst) / MS;
    assert!(worst < 200, "{worst} ms late");
}

/// Tasks that are born and die on all processors, with stacks that go from one to the next.
pub fn births() {
    static BORN: AtomicU64 = AtomicU64::new(0);
    static DEAD: AtomicU64 = AtomicU64::new(0);
    fn child() -> ! {
        let mut fill = [0u8; 3000]; // uses its stack, which somebody else has just had
        fill.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
        core::hint::black_box(&mut fill);
        if rand_u64() % 4 == 0 {
            sched::yield_now();
        }
        assert!(fill.iter().enumerate().all(|(i, b)| *b == i as u8));
        DEAD.fetch_add(1, Ordering::SeqCst);
        sched::exit_current()
    }
    all(4, false, |_| {
        for _ in 0..400 {
            BORN.fetch_add(1, Ordering::SeqCst);
            sched::spawn_kernel(child);
            while BORN.load(Ordering::SeqCst) > DEAD.load(Ordering::SeqCst) + 60 {
                sched::yield_now();
            }
        }
    });
    while BORN.load(Ordering::SeqCst) > DEAD.load(Ordering::SeqCst) {
        sched::sleep_until(now_ns() + MS);
    }
}

/// A counter under each kind of lock, wanted by everybody.
pub fn locks() {
    static CELL: KCell<[u64; 9]> = KCell::new([0; 9]);
    static MUTEX: SleepMutex<[u64; 9]> = SleepMutex::new([0; 9]);
    fn count(a: &mut [u64; 9]) {
        a.iter_mut().for_each(|n| *n += 1);
        assert!(a.iter().all(|n| *n == a[0]));
    }
    let before = (CELL.get()[0], MUTEX.lock()[0]);
    all(6, false, |_| {
        for i in 0..3000 {
            CELL.with(count);
            let mut m = MUTEX.lock();
            count(&mut m);
            if i % 512 == 0 {
                sched::sleep_until(now_ns() + 1000);
                sched::yield_now();
            }
        }
    });
    assert!((CELL.get()[0], MUTEX.lock()[0]) == (before.0 + 18000, before.1 + 18000));
    assert!(MAX_CPUS >= cpu_count());
}

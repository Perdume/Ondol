//! The kernel's locks, frames and heap (`sync.rs`, `mm/frame.rs`, `mm/heap.rs`) on real CPUs.
//!
//! The files are compiled as they are, with a small world around them (`world.rs`): every
//! thread of this program plays a CPU with one task on it. Under QEMU the CPUs meet rarely; here they meet all
//! the time. Run by `run.py`.
#![allow(dead_code, unused_imports, clippy::all)]

extern crate alloc;

include!("world.rs");

fn cells(n: usize, t: Duration) {
    static C: KCell<(u64, u64)> = KCell::new((0, 0));
    let sum = AtomicU64::new(0);
    C.with(|c| *c = (0, 0));
    on_cpus(n, t, |_, _, go| {
        let mut mine = 0;
        while go() {
            for _ in 0..100 {
                C.with(|c| {
                    assert!(c.0 == c.1);
                    c.0 += 1;
                    c.1 = c.0;
                });
                mine += 1;
            }
        }
        sum.fetch_add(mine, Relaxed);
    });
    assert!(C.with(|c| c.0) == sum.load(Relaxed));
}

/// A bounded buffer: every item arrives once, and nobody sleeps for ever.
fn queues(n: usize, t: Duration) {
    let n = n.max(2); // one makes, one takes
    let (buf, full, empty) = (KCell::new(Vec::new()), WaitQueue::new(), WaitQueue::new());
    let (put, got, sum) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
    let (makers, over) = (AtomicUsize::new(n.div_ceil(2)), AtomicBool::new(false));
    on_cpus(n, t, |i, rng, go| {
        if i % 2 == 0 {
            while go() {
                let v = rng.next() >> 8;
                let end = arch::now_ns() + 20_000;
                let room = || buf.with(|b| (b.len() < 2).then(|| b.push(v)));
                let r = if rng.below(4) == 0 { full.wait_int(Some(end), room) } else { Ok(full.wait(room)) };
                if r.is_ok() {
                    put.fetch_add(1, Relaxed);
                    sum.fetch_add(v, Relaxed);
                    empty.wake_one();
                }
            }
            if makers.fetch_sub(1, SeqCst) == 1 {
                over.store(true, SeqCst);
                empty.wake_all();
            }
        } else {
            loop {
                let end = arch::now_ns() + 10_000;
                let item = || buf.with(|b| b.pop().map(Some)).or_else(|| over.load(SeqCst).then_some(None));
                let r = if rng.below(4) == 0 { empty.wait_int(Some(end), item) } else { Ok(empty.wait(item)) };
                match r {
                    Ok(Some(v)) => {
                        got.fetch_add(1, Relaxed);
                        sum.fetch_sub(v, Relaxed);
                        full.wake_one();
                    }
                    Ok(None) => break,
                    Err(_) => {}
                }
            }
        }
    });
    let left = buf.with(|b| core::mem::take(b));
    assert!(put.load(Relaxed) == got.load(Relaxed) + left.len() as u64);
    assert!(sum.load(Relaxed) == left.iter().fold(0, |a: u64, b| a.wrapping_add(*b)));
    assert!(!full.wake_one() && !empty.wake_one());
    if n >= 4 {
        assert!(got.load(Relaxed) > 100, "hardly anything arrived");
    }
}

fn mutexes(n: usize, t: Duration) {
    let m = SleepMutex::new((0u64, 0u64));
    let sum = AtomicU64::new(0);
    on_cpus(n, t, |_, rng, go| {
        let mut mine = 0;
        while go() {
            let mut g = m.lock();
            assert!(g.0 == g.1);
            g.0 += 1;
            for _ in 0..rng.below(3) * 500 {
                core::hint::spin_loop();
            }
            g.1 += 1;
            mine += 1;
        }
        sum.fetch_add(mine, Relaxed);
    });
    let g = m.lock();
    assert!(g.0 == sum.load(Relaxed) && g.1 == g.0);
}

fn readers_and_writer(n: usize, t: Duration) {
    let m = SleepRw::new((0u64, 0u64));
    let (inside, most, sum) = (AtomicU32::new(0), AtomicU32::new(0), AtomicU64::new(0));
    on_cpus(n, t, |_, rng, go| {
        while go() {
            if rng.below(4) == 0 {
                let mut g = m.write();
                assert!(inside.load(SeqCst) == 0);
                g.0 += 1;
                core::hint::spin_loop();
                g.1 += 1;
                sum.fetch_add(1, Relaxed);
            } else {
                let g = m.read();
                most.fetch_max(inside.fetch_add(1, SeqCst) + 1, Relaxed);
                assert!(g.0 == g.1);
                for _ in 0..rng.below(300) {
                    core::hint::spin_loop();
                }
                assert!(g.0 == g.1);
                inside.fetch_sub(1, SeqCst);
            }
        }
    });
    assert!(m.read().0 == sum.load(Relaxed));
    assert!(n == 1 || most.load(Relaxed) > 1, "readers never shared it");
}

fn frames(n: usize, t: Duration) {
    use mm::{Frame, frame};
    let before = frame::free_pages();
    let shared = KCell::new(Vec::<Frame>::new());
    on_cpus(n, t, |i, rng, go| {
        let mut mine: Vec<(Frame, u64)> = Vec::new();
        while go() {
            for _ in 0..64 {
                match rng.below(8) {
                    0..3 => {
                        if let Some(f) = Frame::alloc() {
                            let tag = rng.next();
                            f.store(rng.below(2) * 4088, &tag.to_le_bytes());
                            unsafe { (f.ptr() as *mut u64).write_volatile(tag) };
                            mine.push((f, tag));
                        }
                    }
                    3..6 if !mine.is_empty() => {
                        let (f, tag) = mine.swap_remove(rng.below(mine.len()));
                        assert!(unsafe { (f.ptr() as *const u64).read_volatile() } == tag, "CPU {i}: not mine any more");
                    }
                    6 => shared.with(|s| {
                        if let Some((f, _)) = mine.last() {
                            s.push(f.clone());
                        }
                    }),
                    _ => {
                        let old = shared.with(|s| (s.len() > 50).then(|| s.swap_remove(0)));
                        drop(old);
                    }
                }
                if mine.len() > 3000 {
                    mine.truncate(100);
                }
            }
        }
    });
    drop(shared.take());
    assert!(frame::free_pages() == before, "{before} frames before, {} now", frame::free_pages());
    // To the last frame, wherever it is at hand.
    let all: Vec<Frame> = std::iter::from_fn(Frame::alloc).collect();
    assert!(all.len() == before && frame::free_pages() == 0);
    drop(all);
    assert!(frame::free_pages() == before);
}

fn heap(n: usize, t: Duration) {
    use mm::{frame, heap::HEAP_ALLOC};
    use std::alloc::{GlobalAlloc, Layout};
    let before = frame::free_pages();
    // Blocks given to another CPU to free.
    let mail = KCell::new(Vec::<(usize, Layout, u8)>::new());
    let free = |(p, l, tag): (usize, Layout, u8)| unsafe {
        let s = std::slice::from_raw_parts(p as *const u8, l.size());
        assert!(s.iter().all(|b| *b == tag), "a block of {} bytes was overwritten", l.size());
        HEAP_ALLOC.dealloc(p as *mut u8, l);
    };
    on_cpus(n, t, |_, rng, go| {
        let mut mine = Vec::new();
        while go() {
            for _ in 0..32 {
                if rng.below(2) == 0 {
                    let size = match rng.below(20) {
                        0 => 4065 + rng.below(40_000),
                        1..4 => 512 + rng.below(3500),
                        _ => 1 + rng.below(512),
                    };
                    let l = Layout::from_size_align(size, 1 << rng.below(5)).unwrap();
                    let p = unsafe { HEAP_ALLOC.alloc(l) };
                    assert!(p as usize % l.align() == 0);
                    if !p.is_null() {
                        let tag = rng.next() as u8;
                        unsafe { p.write_bytes(tag, size) };
                        mine.push((p as usize, l, tag));
                    }
                } else if !mine.is_empty() {
                    let b = mine.swap_remove(rng.below(mine.len()));
                    if rng.below(3) == 0 {
                        let got = mail.with(|m| {
                            m.push(b);
                            (m.len() > 20).then(|| m.swap_remove(0))
                        });
                        got.map(free);
                    } else {
                        free(b);
                    }
                }
                if mine.len() > 1000 {
                    mine.drain(..900).for_each(free);
                }
            }
        }
        mine.drain(..).for_each(free);
    });
    mail.take().into_iter().for_each(free);
    let kept = before.saturating_sub(frame::free_pages());
    assert!(kept < 40 * n + 20, "{kept} frames not given back");
}

fn main() {
    run_all(&[
        ("cells", cells),
        ("queues", queues),
        ("mutexes", mutexes),
        ("readers and writers", readers_and_writer),
        ("frames", frames),
        ("heap", heap),
    ]);
}

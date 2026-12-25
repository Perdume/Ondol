use crate::fake::errno::Errno;
use crate::fake::vfs::{MapKind, Place};
use crate::fake::{self, drivers, frame, machine, memcg, sched};
use crate::fuzz::{Fuzz, load, roll, space, store, swap_off, swap_on, used};
use crate::mm::reclaim;
use crate::mm::swap;
use crate::mm::space::{Backing, Limits, MapFlags, MapKind as SpaceKind, PAGE, Prot, Space};
use crate::mm::user::{Uio, check_range};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

/// Builds `mmfuzz.c` for this machine, which has to run Linux.
fn mmfuzz() -> PathBuf {
    let exe = std::env::temp_dir().join(format!("mmfuzz-host-{}", std::process::id()));
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/../mmfuzz.c");
    let ok = Command::new("cc").args(["-O1", "-w", "-o"]).arg(&exe).arg(src).status().expect("no C compiler").success();
    assert!(ok, "mmfuzz.c does not compile");
    exe
}

fn env(name: &str, or: u64) -> u64 {
    std::env::var(name).map_or(or, |v| v.parse().unwrap())
}

/// Seeds SEED.. (SEEDS of them) with OPS operations each: the text must be the same as on Linux.
#[test]
fn same_as_linux() {
    let _m = machine();
    let (first, seeds, ops) = (env("SEED", 1), env("SEEDS", 40), env("OPS", 1500));
    let exe = mmfuzz();
    for from in (first..first + seeds).step_by(4) {
        let linux: Vec<_> = (from..(from + 4).min(first + seeds))
            .map(|seed| {
                let dir = std::env::temp_dir();
                let mut c = Command::new(&exe);
                c.arg(dir).args([seed.to_string(), ops.to_string(), "-v".into()]).stdout(Stdio::piped());
                (seed, c.spawn().unwrap())
            })
            .collect();
        for (seed, c) in linux {
            let theirs = String::from_utf8(c.wait_with_output().unwrap().stdout).unwrap();
            let ours = Fuzz::main(seed, ops as i64, None);
            compare(seed, &theirs, &ours);
            assert_eq!(used(), 0, "seed {seed} leaks frames");
            // Programs do not notice that their pages come and go.
            let out = swap::stats().pages_out;
            let disk = swap_on(2048, seed);
            let ours = Fuzz::main(seed, ops as i64, Some(seed | 1));
            swap_off(&disk);
            compare(seed, &theirs, &ours);
            assert_eq!(used(), 0, "seed {seed} leaks frames when it swaps");
            assert!(ops < 100 || swap::stats().pages_out > out + ops / 10, "seed {seed} has not swapped");
        }
    }
    let _ = std::fs::remove_file(exe);
}

fn compare(seed: u64, theirs: &str, ours: &str) {
    let (t, o): (Vec<_>, Vec<_>) = (theirs.lines().collect(), ours.lines().collect());
    for i in 0..t.len().max(o.len()) {
        if t.get(i) != o.get(i) {
            let before = t[i.saturating_sub(12)..i].join("\n");
            panic!("seed {seed}, line {i}\n{before}\nLinux: {:?}\nOndol: {:?}", t.get(i), o.get(i));
        }
    }
    assert!(t.last().is_some_and(|l| l.starts_with("mmfuzz seed")), "seed {seed}: the C program did not finish");
}

const PLAIN: MapFlags = MapFlags::NONE;

fn fresh() -> Arc<Space> {
    let s = Space::new(Limits::DEFAULT).unwrap();
    sched::start(&s);
    s
}
/// Leave the machine as it was found, and check that it is.
fn done(s: Arc<Space>) {
    s.audit();
    sched::end(s, &Space::kernel());
    assert_eq!(used(), 0, "leaked frames");
}
fn anon(s: &Space, pages: u64, prot: Prot) -> i64 {
    s.map(0, pages * PAGE, prot, PLAIN, Backing::Anon).unwrap() as i64
}
fn file(pages: u64) -> Arc<Place> {
    let f = Place::new(MapKind::File);
    for i in 0..pages {
        f.write_at(i * PAGE, &[i as u8 + 1; PAGE as usize]).unwrap();
    }
    f
}
fn back(f: &Arc<Place>, off: u64, valid: u64) -> Backing {
    Backing::File { file: f.clone(), off, valid }
}
const SEGV: i64 = -11001;
const DENIED: i64 = -11002;
const BUS: i64 = -7002;
const PG: i64 = PAGE as i64;

/// Memory runs out in the middle of everything. The results differ from Linux then, but nothing
/// may be inconsistent, lost or leaked.
#[test]
fn out_of_memory_anywhere() {
    let _m = machine();
    for seed in env("SEED", 0)..env("SEED", 0) + env("SEEDS", 40) {
        let mut z = Fuzz::new(seed + 7000);
        for i in 0..env("OPS", 1500) {
            let n = if i % 3 == 0 { i64::from(fake::arch::rand_u64() as u32 % 5) } else { -1 };
            frame::set_budget(n);
            z.one();
            frame::set_budget(-1);
            space().audit();
            fake::paging::check_tlb();
        }
        let mapped = z.files.iter().map(|f| f.mapped()).sum::<usize>();
        assert_eq!(space().counted(), mapped);
        z.finish();
        assert_eq!(used(), 0, "seed {seed} leaks frames");
    }
}

/// Another thread of the program changes the mappings whenever the first one sleeps.
#[test]
fn races_at_every_sleep() {
    let _m = machine();
    for seed in env("SEED", 0)..env("SEED", 0) + env("SEEDS", 40) {
        let mut z = Fuzz::new(seed + 9000);
        let mut other = z.thread(seed + 1);
        fake::sync::on_sleep(Some(Box::new(move || {
            other.disturb();
            fake::paging::check_tlb();
        })));
        for _ in 0..env("OPS", 1500) {
            z.one();
            space().audit();
            fake::paging::check_tlb();
        }
        fake::sync::on_sleep(None);
        let mapped = z.files.iter().map(|f| f.mapped()).sum::<usize>();
        assert_eq!(space().counted(), mapped);
        z.finish();
        assert_eq!(used(), 0, "seed {seed} leaks frames");
    }
}

/// Swapping together with all that can go wrong: another thread changes the mappings at every sleep,
/// memory runs out, the disk is too small or breaks, and it is turned off and on again.
#[test]
fn swapping_through_it_all() {
    let _m = machine();
    let (mut out, mut offs) = (swap::stats().pages_out, 0);
    for seed in env("SEED", 0)..env("SEED", 0) + env("SEEDS", 40) {
        let threads = seed % 2 == 0;
        let mut z = Fuzz::new(seed + 11000);
        let mut disk = swap_on(if seed % 3 == 0 { 64 } else { 1024 }, seed);
        z.swap = Some(seed | 1);
        let mut other = z.thread(seed + 1);
        let mut dice = seed | 1;
        let hook = move || {
            let r = roll(&mut dice);
            if threads {
                other.disturb();
                fake::paging::check_tlb();
            }
            if r % 4 == 0 {
                reclaim::swap_out((r >> 8) as usize % 40, None);
            }
        };
        fake::sync::on_sleep(Some(Box::new(hook)));
        for i in 0..env("OPS", 1500) {
            let r = fake::arch::rand_u64();
            let short = !threads && i % 5 == 0;
            frame::set_budget(if short { (r % 8) as i64 } else { -1 });
            memcg::SWAP_LEFT.store(if i % 7 == 0 { r as usize >> 8 & 31 } else { usize::MAX }, Relaxed);
            if i % 400 == 399 {
                // Whatever is under way then stays in memory, and no more follows.
                drivers::GOOD_WRITES.store(r as usize >> 16 & 63, Relaxed);
            }
            z.one();
            z.press();
            frame::set_budget(-1);
            if i % 100 == 99 && swap::off(&disk).is_ok() {
                offs += 1;
                assert_eq!((swap::total(), space().slots().len()), (0, 0));
                swap::audit::audit();
                space().audit();
                drivers::GOOD_WRITES.store(usize::MAX, Relaxed);
                disk = drivers::Partition::swap(disk.blocks);
                swap::on(disk, b"again").unwrap();
            }
            space().audit();
            swap::audit::audit();
            fake::paging::check_tlb();
        }
        memcg::SWAP_LEFT.store(usize::MAX, Relaxed);
        let mapped = z.files.iter().map(|f| f.mapped()).sum::<usize>();
        assert_eq!(space().counted(), mapped);
        fake::sync::on_sleep(None);
        z.finish();
        swap_off(&disk);
        drivers::GOOD_WRITES.store(usize::MAX, Relaxed);
        assert_eq!(used(), 0, "seed {seed} leaks frames");
        let now = swap::stats().pages_out;
        assert!(now > out, "seed {seed} has not swapped");
        out = now;
    }
    assert!(offs > 0);
}

/// Pages that a fork shares go out once and come back once, and whoever has them locked keeps them.
#[test]
fn shared_pages_swap_once() {
    let _m = machine();
    let s = fresh();
    let disk = drivers::Partition::swap(1024);
    swap::on(disk, b"d").unwrap();
    let a = anon(&s, 100, Prot::RW);
    (0..100).for_each(|i| assert_eq!(store(a + i * PG, i as u8 + 1), 0));
    let c = s.fork().unwrap();
    sched::start(&c);
    sched::set_space(s.clone());
    let before = (frame::free_pages(), swap::stats().pages_out);
    s.lock((a + 90 * PG) as u64, 10 * PAGE, true).unwrap();
    let n = reclaim::swap_out(1000, None);
    assert!(n >= 90, "{n}");
    assert_eq!((s.stats().swapped, c.stats().swapped), (90, 90), "the last ten are locked in one of them");
    assert_eq!((swap::stats().used, swap::stats().pages_out - before.1), (90, 90));
    assert_eq!(frame::free_pages() - before.0, 90);
    (0..100).for_each(|i| assert_eq!(load(a + i * PG), i + 1));
    sched::set_space(c.clone());
    (0..100).for_each(|i| assert_eq!(load(a + i * PG), i + 1));
    assert_eq!(frame::free_pages(), before.0, "each came back once");
    // Unchanged pages go without being written again.
    s.lock((a + 90 * PG) as u64, 10 * PAGE, false).unwrap();
    let written = swap::stats().pages_out;
    reclaim::swap_out(90, None);
    assert!(swap::stats().pages_out - written <= 10);
    sched::end(c, &s);
    swap::audit::audit();
    s.unmap(a as u64, 100 * PAGE).unwrap();
    assert_eq!(swap::stats().used, 0);
    swap::off(&disk).unwrap();
    done(s);
}

/// What a system call stores into a pinned page belongs to the process that made the call, even if
/// another thread forks and writes to the page in between.
#[test]
fn pin_and_fork() {
    let _m = machine();
    let s = fresh();
    let a = anon(&s, 2, Prot::RW);
    assert_eq!(store(a, 1), 0);
    let p = s.pin(a as u64, true).unwrap();
    let child = s.fork().unwrap();
    assert_eq!(store(a + 1, 2), 0);
    // SAFETY: nothing else looks at the page now.
    unsafe { p.bytes_mut()[2] = 3 };
    assert_eq!([load(a), load(a + 1), load(a + 2)], [1, 2, 3]);
    drop(p);
    sched::start(&child);
    assert_eq!([load(a), load(a + 1), load(a + 2)], [1, 0, 0]);
    child.audit();
    // A page pinned for reading may be shared, and stays readable after it is unmapped.
    let p = child.pin(a as u64, false).unwrap();
    child.unmap(a as u64, 2 * PAGE).unwrap();
    assert_eq!(p.bytes()[0], 1);
    drop(p);
    assert_eq!(load(a), SEGV);
    sched::end(child, &s);
    done(s);
}

/// One frame copied and one reused when both sides of a fork write.
#[test]
fn fork_copies_once() {
    let _m = machine();
    let s = fresh();
    let a = anon(&s, 10, Prot::RW);
    (0..10).for_each(|i| assert_eq!(store(a + i * PG, 1), 0));
    let before = frame::free_pages();
    let child = s.fork().unwrap();
    let tables = before - frame::free_pages();
    assert!(tables <= 2, "fork copied pages: {tables}");
    (0..10).for_each(|i| assert_eq!(store(a + i * PG, 2), 0));
    assert_eq!(before - frame::free_pages(), tables + 10);
    sched::start(&child);
    (0..10).for_each(|i| assert_eq!((load(a + i * PG), store(a + i * PG, 3)), (1, 0)));
    assert_eq!(before - frame::free_pages(), tables + 10, "the last holder copied");
    sched::end(child, &s);
    assert_eq!(load(a), 2);
    done(s);
}

/// A data segment of an ELF file: file, then zeros, in one mapping.
#[test]
fn file_then_zeros() {
    let _m = machine();
    for cut in [0, 1, PAGE - 1] {
        let (s, f) = (fresh(), file(3));
        let valid = 2 * PAGE + 100 * u64::from(cut != 0) + cut;
        let valid = valid.min(3 * PAGE);
        let a = s.map(0, 6 * PAGE, Prot::RW, PLAIN, back(&f, 0, valid)).unwrap() as i64;
        let want = |i: i64| if (i as u64) < valid { i / PG + 1 } else { 0 };
        let all: Vec<i64> = (0..6 * PG).step_by(33).chain([valid as i64 - 1, valid as i64]).collect();
        all.iter().for_each(|i| assert_eq!(load(a + i), want(*i), "at {i}"));
        assert_eq!(store(a + valid as i64 - 1, 77), 0);
        let to = s.remap(a as u64, 6 * PAGE, 8 * PAGE, 1, 0).unwrap() as i64;
        all.iter().filter(|i| **i != valid as i64 - 1).for_each(|i| assert_eq!(load(to + i), want(*i), "at {i}"));
        assert_eq!(load(to + valid as i64 - 1), 77);
        assert_eq!(load(to + 7 * PG), 0);
        assert_eq!(f.cached(1).map(|_| ()), Some(()));
        let mut b = [0; 1];
        f.read_at(valid - 1, &mut b);
        assert_eq!(i64::from(b[0]), want(valid as i64 - 1), "a private store reached the file");
        // Cutting the file takes the part that came from it, not the zeros.
        f.truncate(PAGE);
        assert_eq!((load(to), load(to + PG), load(to + 5 * PG)), (1, BUS, 0));
        // Pieces of a mapping keep their share of the file. They do not become one again.
        let b = s.map(0, 6 * PAGE, Prot::RW, PLAIN, back(&f, 0, 1000)).unwrap() as i64;
        s.protect((b + PG) as u64, 2 * PAGE, Prot::R).unwrap();
        assert_eq!((load(b + 999), load(b + 1000), load(b + PG), store(b + PG, 1)), (1, 0, 0, DENIED));
        s.protect(b as u64, 6 * PAGE, Prot::RW).unwrap();
        assert_eq!((store(b + PG, 1), store(b + 5 * PG, 1)), (0, 0));
        drop(f);
        done(s);
    }
}

#[test]
fn stack_grows_and_stops() {
    let _m = machine();
    let lim = Limits { stack: 64 * PAGE, ..Limits::DEFAULT };
    let s = Space::new(lim).unwrap();
    sched::start(&s);
    let top = s.stack().unwrap() as i64;
    assert_eq!(store(top - 1, 1), 0);
    assert_eq!(store(top - 50 * PG, 1), 0, "below the first 33 pages");
    assert_eq!((load(top - 64 * PG), load(top - 64 * PG - 1)), (0, SEGV));
    assert_eq!(load(top), SEGV);
    s.set_limits(Limits { stack: 1024 * PAGE, ..lim });
    // Another mapping keeps its distance, unless it is only there to keep others away.
    let low = (top - 600 * PG) as u64;
    s.map(low, PAGE, Prot::R, MapFlags::FIXED, Backing::Anon).unwrap();
    assert_eq!(load(low as i64 + 256 * PG), SEGV);
    assert_eq!(load(low as i64 + 257 * PG), 0);
    s.protect(low, PAGE, Prot::NONE).unwrap();
    assert_eq!(load(low as i64 + 256 * PG), 0);
    assert_eq!(s.stats().stack, 344);
    done(s);
}

#[test]
fn heap() {
    let _m = machine();
    let s = fresh();
    s.set_brk(0x4f_f801);
    let lo = 0x50_0000u64;
    assert_eq!((s.brk(0), s.brk(lo - 1)), (lo, lo));
    assert_eq!(s.brk(lo + 100), lo + 100, "a part of the first page brings all of it");
    assert_eq!((load(lo as i64), store(0x50_0fff, 9)), (0, 0));
    assert_eq!(s.brk(lo + 5 * PAGE), lo + 5 * PAGE);
    assert_eq!(store(0x50_4fff, 5), 0);
    assert_eq!(s.brk(lo + 100), lo + 100);
    assert_eq!((load(0x50_0fff), load(0x50_4fff)), (9, SEGV));
    assert_eq!(s.brk(lo + 5 * PAGE), lo + 5 * PAGE);
    assert_eq!(load(0x50_4fff), 0, "given back and taken again: zeros");
    s.map(0x50_8000, PAGE, Prot::R, MapFlags::FIXED, Backing::Anon).unwrap();
    assert_eq!(s.brk(0x50_7000), 0x50_7000);
    assert_eq!(s.brk(0x50_7001), 0x50_7000, "no page left between heap and mapping");
    s.set_limits(Limits { data: 10 * PAGE, ..Limits::DEFAULT });
    assert_eq!(s.brk(0x51_0000), 0x50_7000);
    let kinds: Vec<_> = s.maps().unwrap().iter().map(|m| (m.start, m.end, m.kind)).collect();
    assert_eq!(kinds, [(0x50_0000, 0x50_7000, SpaceKind::Heap), (0x50_8000, 0x50_9000, SpaceKind::Anon)]);
    done(s);
}

/// Moving many pages needs new page tables. If there is no memory for them, all stay in place.
#[test]
fn move_or_stay() {
    let _m = machine();
    let s = fresh();
    let n = 1300;
    let a = s.map(0x1000_0000, n * PAGE, Prot::RW, MapFlags::FIXED, Backing::Anon).unwrap() as i64;
    (0..n as i64).for_each(|i| assert_eq!(store(a + i * PG + i % PG, i as u8), 0));
    let same = |a: i64| (0..n as i64).all(|i| load(a + i * PG + i % PG) == i & 255);
    let free = frame::free_pages();
    for budget in 0..4 {
        frame::set_budget(budget);
        let r = s.remap(a as u64, n * PAGE, n * PAGE, 3, 0x7000_0000);
        frame::set_budget(-1);
        s.audit();
        if let Ok(to) = r {
            assert!(budget >= 3, "three tables cannot come from {budget} frames");
            assert!(same(to as i64));
            assert_eq!(load(a), SEGV);
        } else {
            assert!(same(a));
            assert_eq!(frame::free_pages(), free, "tables of a failed move stay");
        }
    }
    assert_eq!(load(0x7000_0000), 0);
    done(s);
}

/// The name of a futex word: the same through every mapping of the same memory, else different.
#[test]
fn keys() {
    let _m = machine();
    let (s, f) = (fresh(), file(4));
    let sh = MapFlags::SHARED;
    let p = anon(&s, 4, Prot::RW) as u64;
    let m = s.map(0, 4 * PAGE, Prot::RW, sh, Backing::Anon).unwrap();
    let x = s.map(0, 3 * PAGE, Prot::RW, sh, back(&f, PAGE, u64::MAX)).unwrap();
    let y = s.map(0, 4 * PAGE, Prot::RW, sh, back(&f, 0, u64::MAX)).unwrap();
    let z = s.map(0, 4 * PAGE, Prot::RW, PLAIN, back(&f, 0, u64::MAX)).unwrap();
    let c = s.fork().unwrap();
    let k = |s: &Space, va: u64| s.key(va).unwrap();
    assert_eq!(k(&s, x + 4), k(&s, y + PAGE + 4));
    assert_ne!(k(&s, z), k(&s, y));
    assert_ne!(k(&s, p), k(&s, p + 4));
    assert_ne!(k(&s, p), k(&c, p));
    assert_eq!(k(&s, m + 4096), k(&c, m + 4096));
    assert_eq!(k(&s, y), k(&c, y));
    let moved = s.remap(m, 4 * PAGE, 4 * PAGE, 5, 0).unwrap();
    assert_eq!(k(&s, moved + 8), k(&s, m + 8));
    assert!(s.key(0x1000).is_err());
    drop((c, f));
    done(s);
}

/// Shared file pages are counted once for each writable entry, however they come and go.
#[test]
fn shared_file_pages_are_counted() {
    let _m = machine();
    let (s, f) = (fresh(), file(0));
    f.truncate(200 * PAGE);
    let a = s.map(0, 200 * PAGE, Prot::RW, MapFlags::SHARED, back(&f, 0, u64::MAX)).unwrap() as i64;
    assert_eq!(load(a), 0);
    assert_eq!(f.mapped(), 1, "a hole becomes a real page when it is shared");
    (0..200).for_each(|i| assert_eq!(store(a + i * PG, i as u8), 0));
    assert_eq!((f.mapped(), s.counted()), (200, 200));
    let c = s.fork().unwrap();
    sched::start(&c);
    assert_eq!((load(a + 5 * PG), f.mapped()), (5, 200), "a load maps the page without counting");
    assert_eq!((store(a + 5 * PG, 6), f.mapped()), (0, 201));
    sched::end(c, &s);
    assert_eq!(load(a + 5 * PG), 6);
    assert_eq!(f.mapped(), 200);
    s.protect(a as u64, 10 * PAGE, Prot::NONE).unwrap();
    assert_eq!((load(a), f.mapped()), (DENIED, 200));
    s.advise(a as u64, 10 * PAGE, 4).unwrap();
    assert_eq!(f.mapped(), 190);
    s.unmap((a + 10 * PG) as u64, 10 * PAGE).unwrap();
    assert_eq!(f.mapped(), 180);
    f.truncate(100 * PAGE + 1);
    assert_eq!((f.mapped(), s.counted()), (81, 81));
    assert_eq!((load(a + 100 * PG + 2), load(a + 101 * PG)), (0, BUS));
    sched::end(s, &Space::kernel());
    assert_eq!(f.mapped(), 0);
    drop(f);
    assert_eq!(used(), 0);
}

/// Random pieces of random iovecs, with pieces given back, against a plain model.
#[test]
fn uio_against_a_model() {
    let _m = machine();
    let s = fresh();
    let mut z = Fuzz::new(5);
    let s2 = space();
    s.leave();
    drop(s);
    let area = anon(&s2, 16, Prot::RW) as u64;
    let iov = anon(&s2, 1, Prot::RW) as u64;
    for round in 0..2000 {
        let write = round % 2 == 0;
        let before: Vec<u8> = (0..16 * PAGE).map(|i| (i * 7 + round) as u8).collect();
        s2.copy_out(area, &before).unwrap();
        let n = z.rnd(6) as usize;
        let mut order = Vec::new();
        for i in 0..n as u64 {
            let at = z.rnd(15 * PG) as u64;
            let len = if z.rnd(4) == 0 { 0 } else { z.rnd(PG) as u64 };
            s2.put(iov + 16 * i, &[area + at, len]).unwrap();
            order.extend(at..at + len);
        }
        let mut u = Uio::from_iovec(&s2, iov, n, write).unwrap();
        let mut model = before.clone();
        let mut pos = 0;
        assert_eq!(u.remaining(), order.len());
        while let Some(mut p) = u.next(1 + z.rnd(5000) as usize).unwrap() {
            let len = p.len();
            assert!(len > 0);
            // Use only a part of some pieces.
            let used = if z.rnd(3) == 0 { z.rnd(len as i64 + 1) as usize } else { len };
            for k in 0..used {
                let at = order[pos + k] as usize;
                if write {
                    p.store(k, &[(pos + k) as u8]);
                    model[at] = (pos + k) as u8;
                } else {
                    assert_eq!(p.slice()[k], before[at]);
                }
            }
            u.back(len - used);
            pos += used;
            if pos > 9 && z.rnd(8) == 0 {
                let n = z.rnd(pos as i64 + 1) as usize;
                u.back(n);
                pos -= n;
            }
            assert_eq!((u.done(), u.remaining()), (pos, order.len() - pos));
        }
        let mut after = vec![0; before.len()];
        s2.copy_in(area, &mut after).unwrap();
        assert!(after == model, "round {round}");
    }
    drop(s2);
    z.finish();
    assert_eq!(used(), 0);
}

#[test]
fn copies_stop_at_holes() {
    let _m = machine();
    let s = fresh();
    let a = anon(&s, 3, Prot::RW) as u64;
    s.unmap(a + PAGE, PAGE).unwrap();
    s.protect(a + 2 * PAGE, PAGE, Prot::R).unwrap();
    let (fault, mut b) = (Err(Errno::EFAULT), [7u8; 100]);
    assert_eq!(s.copy_out(a + PAGE - 50, &b), fault);
    assert_eq!(load((a + PAGE) as i64 - 1), 7, "the part before the hole arrives");
    assert_eq!(s.copy_in(a + PAGE - 50, &mut b), fault);
    assert_eq!(s.put(a + 2 * PAGE, &1u8), fault);
    assert_eq!(s.get::<u8>(a + 2 * PAGE), Ok(0));
    for (va, len) in [(u64::MAX, 1), (0x7fff_ffff_f000, 1), (1 << 63, 0), (0x7fff_ffff_e000, 4097)] {
        assert!(check_range(va, len).is_err());
        assert!(Uio::from_buf(&s, va, len, true).is_err());
    }
    let mut u = Uio::from_buf(&s, a + PAGE - 50, 100, true).unwrap();
    assert_eq!((u.put(&[1; 100]), u.done(), u.remaining()), (Ok(50), 50, 50));
    assert_eq!((u.put(&[1; 50]), u.done()), (fault_n(), 50));
    drop(u);
    // Strings
    s.copy_out(a + PAGE - 4, b"abc\0").unwrap();
    assert_eq!(s.cstr(a + PAGE - 4, 4096), Ok(b"abc".to_vec()));
    assert_eq!(s.cstr(a + PAGE - 4, 3), Err(Errno::ENAMETOOLONG));
    s.copy_out(a + PAGE - 4, b"abcd").unwrap();
    assert_eq!(s.cstr(a + PAGE - 4, 4096), Err(Errno::EFAULT));
    assert_eq!(s.cstr(a + PAGE - 4, 4), Err(Errno::ENAMETOOLONG));
    // Frames of the kernel, as sendfile uses them.
    let f = frame::Frame::zeroed().unwrap();
    let mut u = Uio::kernel(vec![(f.clone(), 10, 5), (f, 4000, 96)]);
    let mut b = [1; 200];
    assert_eq!((u.remaining(), u.fill(&mut b), b[100], b[101]), (101, Ok(101), 0, 1));
    drop(u);
    done(s);
}
fn fault_n() -> Result<usize, Errno> {
    Err(Errno::EFAULT)
}

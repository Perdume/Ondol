//! Several threads use the filesystem at once, on a disk that takes its time, and the power is
//! cut at every point of what the disk saw.
//!
//! The clock never shows the same time twice and is read when an operation is applied, so the
//! times in the inodes say in which order the filesystem did things. After a power cut the
//! newest of them says how far it got: everything up to there must be present and nothing after.
//! And it must have got at least as far as every call that had returned promised.
mod common;
use common::*;
use ondol_fs::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

const THREADS: u64 = 4;

/// What one operation made of a file of some thread: its contents, or that it is gone.
#[derive(Clone)]
struct Done {
    stamp: i64,
    thread: u64,
    name: String,
    contents: Option<Vec<u8>>,
}

#[derive(Default)]
struct Journal {
    done: Vec<Done>,
    /// Everything up to this time is promised once the disk has seen that many events.
    promised: Vec<(usize, i64)>,
    syncs: u64,
}

struct Shared {
    fs: TestFs,
    disk: SimDisk,
    journal: Mutex<Journal>,
}

impl Shared {
    fn note(&self, thread: u64, name: &str, stamp: i64, contents: Option<Vec<u8>>) {
        self.journal.lock().unwrap().done.push(Done { stamp, thread, name: name.into(), contents });
    }
    /// A synchronising call has returned, and what it promises is that old.
    fn promise(&self, stamp: i64) {
        let events = self.disk.events();
        let mut j = self.journal.lock().unwrap();
        j.promised.push((events, stamp));
        j.syncs += 1;
    }
}

/// One thread: creates, writes, cuts, renames and removes files in its directory. All threads
/// are in the same tables and bitmaps, and now and then one of them needs a checkpoint.
fn work(s: &Shared, me: u64, seed: u64, count: usize) {
    let mut r = Rng(seed * 100 + me);
    let fs = &s.fs;
    let (dir, _) = fs.lookup(ROOT, format!("d{me}").as_bytes()).unwrap();
    let mut files: BTreeMap<String, (Ino, Vec<u8>)> = BTreeMap::new();
    for _ in 0..count {
        let pick = files.keys().nth(r.below(files.len().max(1) as u64) as usize).cloned();
        match (r.below(100), pick) {
            (0..15, _) | (_, None) => {
                let name = format!("f{}", r.below(8));
                match fs.create(dir, name.as_bytes(), 0o644, 0, 0, 0) {
                    Ok(ino) => {
                        s.note(me, &name, fs.attr(ino).unwrap().mtime, Some(vec![]));
                        files.insert(name, (ino, vec![]));
                    }
                    Err(e) => assert_eq!((e, files.contains_key(&name)), (Errno::EEXIST, true)),
                }
            }
            (15..25, Some(name)) => {
                fs.unlink(dir, name.as_bytes()).unwrap();
                s.note(me, &name, fs.attr(dir).unwrap().mtime, None);
                files.remove(&name);
            }
            (25..30, Some(name)) => {
                let new = format!("f{}", r.below(8));
                fs.rename(dir, name.as_bytes(), dir, new.as_bytes(), 0).unwrap();
                if new != name {
                    let stamp = fs.attr(dir).unwrap().mtime;
                    let f = files.remove(&name).unwrap();
                    s.note(me, &name, stamp, None);
                    s.note(me, &new, stamp, Some(f.1.clone()));
                    files.insert(new, f);
                }
            }
            (30..38, Some(name)) => {
                let (ino, have) = files.get_mut(&name).unwrap();
                have.resize(r.below(60_000) as usize, 0);
                fs.truncate(*ino, have.len() as u64).unwrap();
                s.note(me, &name, fs.attr(*ino).unwrap().mtime, Some(have.clone()));
            }
            (38..75, Some(name)) => {
                let (ino, have) = files.get_mut(&name).unwrap();
                let off = r.below(have.len() as u64 + 5000) as usize;
                let most = if r.chance(20) { 100_000 } else { 6_000 };
                let mut data = vec![0; 1 + r.below(most) as usize];
                r.fill(&mut data);
                have.resize(have.len().max(off + data.len()), 0);
                have[off..off + data.len()].copy_from_slice(&data);
                // At most 26 blocks, so that it is one operation.
                assert_eq!(fs.write(*ino, off as u64, &data).unwrap(), data.len());
                s.note(me, &name, fs.attr(*ino).unwrap().mtime, Some(have.clone()));
            }
            (75..92, Some(name)) => {
                let ino = files[&name].0;
                let stamp = fs.attr(ino).unwrap().ctime;
                fs.fsync(ino).unwrap();
                s.promise(stamp);
            }
            (92..95, _) => {
                // As the kernel does after changing a name.
                let (ticket, stamp) = (fs.ticket(), fs.attr(dir).unwrap().mtime);
                fs.settle(ticket).unwrap();
                s.promise(stamp);
            }
            (_, Some(name)) => {
                let (ino, have) = &files[&name];
                assert!(read_all(fs, *ino) == *have, "thread {me} does not read what it wrote");
                if r.chance(20) {
                    fs.shrink(200);
                }
            }
        }
    }
}

/// Runs the threads, with a background task, and gives what the disk saw.
fn session(seed: u64, blocks: usize, limits: Limits, count: usize) -> (Image, Arc<Shared>) {
    set_now(1_000);
    let (disk, fs) = fresh(blocks);
    for t in 0..THREADS {
        fs.mkdir(ROOT, format!("d{t}").as_bytes(), 0o755, 0, 0).unwrap();
    }
    fs.unmount().unwrap();
    let start = disk.image();
    let disk = SimDisk::from_image(start.clone());
    // Later than anything on the disk.
    set_now(2_000);
    let_time_pass();
    let (fs, _) = TestFs::mount(disk.clone(), limits).unwrap();
    let start = disk.image().into_iter().collect();
    disk.start_recording();
    disk.be_slow();
    let s = Arc::new(Shared { fs, disk, journal: Mutex::default() });
    let over = Arc::new(AtomicBool::new(false));
    let keeper = {
        let (s, over, w) = (s.clone(), over.clone(), world());
        std::thread::spawn(move || {
            enter(w);
            while !over.load(SeqCst) {
                s.fs.maintain().unwrap();
                std::thread::sleep(std::time::Duration::from_micros(300));
            }
        })
    };
    // Reads whatever there is, also while it is being cut and its blocks go to somebody else.
    let reader = {
        let (s, over, w) = (s.clone(), over.clone(), world());
        std::thread::spawn(move || {
            enter(w);
            let mut r = Rng(seed);
            while !over.load(SeqCst) {
                let (dir, _) = s.fs.lookup(ROOT, format!("d{}", r.below(THREADS)).as_bytes()).unwrap();
                if let Ok((ino, _)) = s.fs.lookup(dir, format!("f{}", r.below(8)).as_bytes()) {
                    // It may be gone by now, or even be another one.
                    let _ = s.fs.read(ino, r.below(100_000), &mut vec![0; 30_000]);
                }
                if r.chance(5) {
                    s.fs.shrink(30);
                }
            }
        })
    };
    let workers: Vec<_> = (0..THREADS)
        .map(|t| {
            let (s, w) = (s.clone(), world());
            std::thread::spawn(move || {
                enter(w);
                work(&s, t, seed, count)
            })
        })
        .collect();
    let results: Vec<_> = workers.into_iter().map(|w| w.join()).collect();
    over.store(true, SeqCst);
    keeper.join().unwrap();
    reader.join().unwrap();
    assert!(results.iter().all(|r| r.is_ok()), "seed {seed}: a thread failed");
    s.journal.lock().unwrap().done.sort_by_key(|d| d.stamp);
    (start, s)
}

/// Mounts an image and says what is wrong with it, or how far the filesystem had got.
fn inspect(img: Image, done: &[Done], promised: i64) -> Result<i64, String> {
    let disk = SimDisk::from_image(img);
    let (fs, _) = TestFs::mount(disk.clone(), Limits { cache_pages: 2048 }).map_err(|e| format!("mount: {e:?}"))?;
    let mut have: BTreeMap<(u64, String), Vec<u8>> = BTreeMap::new();
    let mut newest = 0;
    for t in 0..THREADS {
        let (dir, _) = fs.lookup(ROOT, format!("d{t}").as_bytes()).map_err(|e| format!("directory {t}: {e:?}"))?;
        newest = newest.max(fs.attr(dir).unwrap().mtime);
        let mut names = vec![];
        fs.readdir(dir, 0, &mut |n, ino, _, _| {
            names.push((String::from_utf8(n.to_vec()).unwrap(), ino));
            true
        })
        .map_err(|e| format!("directory {t}: {e:?}"))?;
        for (n, ino) in names.into_iter().filter(|(n, _)| !n.starts_with('.')) {
            newest = newest.max(fs.attr(ino).map_err(|e| format!("d{t}/{n}: {e:?}"))?.mtime);
            have.insert((t, n), read_all(&fs, ino));
        }
    }
    if newest < promised {
        return Err(format!("got to {newest}, but {promised} was promised"));
    }
    let mut want: BTreeMap<(u64, String), &Vec<u8>> = BTreeMap::new();
    for d in done.iter().take_while(|d| d.stamp <= newest) {
        let key = (d.thread, d.name.clone());
        match &d.contents {
            Some(c) => want.insert(key, c),
            None => want.remove(&key),
        };
    }
    for (k, w) in &want {
        match have.get(k) {
            None => return Err(format!("d{}/{} is missing at {newest}", k.0, k.1)),
            Some(h) if h != *w => {
                let at = h.iter().zip(w.iter()).position(|(a, b)| a != b);
                return Err(format!("d{}/{} is wrong at {newest}: {} bytes, should be {}, first difference {at:?}", k.0, k.1, h.len(), w.len()));
            }
            _ => {}
        }
    }
    if let Some(k) = have.keys().find(|k| !want.contains_key(k)) {
        return Err(format!("d{}/{} should not exist at {newest}", k.0, k.1));
    }
    fs.checkpoint().map_err(|e| format!("checkpoint: {e:?}"))?;
    check::check(&disk.image())?;
    Ok(newest)
}

fn cut_everywhere(seed: u64, start: Image, s: &Shared) {
    let events = std::mem::take(&mut s.disk.state().events);
    let j = s.journal.lock().unwrap();
    let mut r = Rng(seed ^ 0xc0ffee);
    let (mut durable, mut pending) = (start, Vec::new());
    let (mut cuts, mut steps) = (0, std::collections::BTreeSet::new());
    let flushes = events.iter().filter(|e| matches!(e, DiskEvent::Flush(_))).count();
    // As many as there is time for, all of them on the same session.
    let every = (events.len() / 1200).max(1) as u64;
    for cut in 0..=events.len() {
        if cut > 0 {
            advance(&mut durable, &mut pending, cut - 1, &events[cut - 1]);
        }
        // Around a flush it matters most.
        let edge = [cut.wrapping_sub(1), cut].iter().any(|&i| matches!(events.get(i), Some(DiskEvent::Flush(_))));
        if !edge && r.below(every * 2) != 0 {
            continue;
        }
        let promised = j.promised.iter().filter(|p| p.0 <= cut).map(|p| p.1).max().unwrap_or(0);
        let lost = [Lost::Nothing, Lost::All, Lost::Random(r.next()), Lost::Blocks(r.next()), Lost::One(r.next()), Lost::Torn(r.next())];
        for lost in [lost[r.below(2) as usize], lost[2 + r.below(4) as usize]] {
            let got = inspect(crash(&durable, &pending, lost), &j.done, promised);
            let got = got.unwrap_or_else(|e| panic!("seed {seed}, power cut after event {cut} of {}, {lost:?}: {e}", events.len()));
            cuts += 1;
            steps.insert(got);
        }
    }
    println!(
        "seed {seed}: {} operations, {} synchronising calls with {flushes} flushes, {cuts} power cuts that left {} different states",
        j.done.len(),
        j.syncs,
        steps.len()
    );
    assert!(steps.len() > 20, "the test has become too easy");
}

fn run(seeds: std::ops::Range<u64>, blocks: usize, limits: Limits, count: usize) {
    // For a longer run: CRASH_MORE=20 cargo test --test threads
    let more = std::env::var("CRASH_MORE").map_or(0, |v| v.parse().unwrap());
    for seed in seeds.start..seeds.end + more {
        let (start, s) = session(seed, blocks, limits, count);
        cut_everywhere(seed, start, &s);
    }
}

#[test]
fn four_threads() {
    run(0..3, 4096, PLENTY, 150);
}

/// Pages are dropped and read again all the time, and transactions are as small as they can be.
#[test]
fn four_threads_with_a_small_cache() {
    run(100..103, 4096, Limits { cache_pages: 60 }, 150);
}

/// While one waits for the disk the others go on, and their changes go together.
#[test]
fn commits_are_shared() {
    let (disk, fs) = fresh(4096);
    let files: Vec<Ino> = (0..THREADS).map(|t| fs.create(ROOT, format!("{t}").as_bytes(), 0o644, 0, 0, 0).unwrap()).collect();
    fs.sync().unwrap();
    disk.be_slow();
    let before = disk.flushes();
    const EACH: u64 = 200;
    std::thread::scope(|scope| {
        for &f in &files {
            let (fs, w) = (&fs, world());
            scope.spawn(move || {
                enter(w);
                for i in 0..EACH {
                    fs.write(f, i * 100, &[i as u8; 100]).unwrap();
                    fs.fsync(f).unwrap();
                }
            });
        }
    });
    let flushes = disk.flushes() - before;
    let alone = 2 * THREADS * EACH;
    println!("{flushes} flushes instead of {alone}");
    assert!(flushes < alone * 3 / 4, "{flushes} flushes, {alone} when nothing is shared");
}

/// Those who read the same file at the same time share the requests.
#[test]
fn a_block_is_read_once_for_all() {
    let (disk, fs) = fresh(4096);
    let f = fs.create(ROOT, b"f", 0o644, 0, 0, 0).unwrap();
    let mut data = vec![0; 1024 * BLOCK];
    Rng(1).fill(&mut data);
    assert_eq!(fs.write(f, 0, &data).unwrap(), data.len());
    fs.checkpoint().unwrap();
    disk.state().reads = 0;
    disk.be_slow();
    for _ in 0..4 {
        fs.shrink(usize::MAX);
        let start = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let (fs, w, data, start) = (&fs, world(), &data, &start);
                scope.spawn(move || {
                    enter(w);
                    start.wait();
                    assert!(read_all(fs, f) == *data);
                });
            }
        });
    }
    let n = disk.state().reads / 4;
    println!("{n} requests for 1024 blocks");
    assert!(n < 100, "{n} requests for 1024 blocks");
}

/// While somebody reads a file it is cut, and its blocks become another file. What the read
/// brings must not take the place of what is there now.
#[test]
fn a_block_that_changes_hands_while_it_is_read_keeps_the_new_contents() {
    let (disk, fs) = fresh(1024);
    let old = fs.create(ROOT, b"old", 0o644, 0, 0, 0).unwrap();
    let new = fs.create(ROOT, b"new", 0o644, 0, 0, 0).unwrap();
    const SIZE: usize = 10 * BLOCK;
    fs.write(old, 0, &[1; SIZE]).unwrap();
    // Everything else is taken, so there is no choice of blocks.
    let rest = fs.create(ROOT, b"rest", 0o644, 0, 0, 0).unwrap();
    while fs.write(rest, fs.attr(rest).unwrap().size, &[2; 64 * BLOCK]).is_ok() {}
    assert_eq!(fs.statfs().free_blocks, 0);
    let mut r = Rng(5);
    std::thread::scope(|scope| {
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let (done, back) = std::sync::mpsc::channel::<()>();
        let (fs, w) = (&fs, world());
        scope.spawn(move || {
            enter(w);
            while wait.recv().is_ok() {
                let n = fs.read(old, 0, &mut vec![0; SIZE]).unwrap();
                assert!(n == 0 || n == SIZE);
                done.send(()).unwrap();
            }
        });
        for i in 0..300 {
            let data = vec![i as u8 | 0x80; SIZE];
            fs.checkpoint().unwrap();
            fs.shrink(usize::MAX);
            disk.be_slow();
            go.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_micros(r.below(250)));
            fs.truncate(old, 0).unwrap();
            assert_eq!(fs.write(new, 0, &data).unwrap(), SIZE);
            if r.chance(50) {
                fs.checkpoint().unwrap();
            }
            back.recv().unwrap();
            assert!(read_all(fs, new) == data, "round {i}: the old contents are back");
            fs.truncate(new, 0).unwrap();
            fs.write(old, 0, &[1; SIZE]).unwrap();
        }
    });
    fs.checkpoint().unwrap();
    check::check(&disk.image()).unwrap();
}

/// A change may already be on its way in somebody else's commit when its maker asks for it.
#[test]
fn a_ticket_covers_what_is_on_its_way() {
    let (disk, fs) = fresh(4096);
    disk.start_recording();
    disk.be_slow();
    let start = disk.image();
    let mut r = Rng(3);
    let mut promised = vec![];
    std::thread::scope(|scope| {
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let (fs, w) = (&fs, world());
        scope.spawn(move || {
            enter(w);
            while wait.recv().is_ok() {
                fs.sync().unwrap();
            }
        });
        for i in 0..150 {
            let name = format!("{i}");
            fs.create(ROOT, name.as_bytes(), 0o644, 0, 0, 0).unwrap();
            go.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_micros(r.below(400)));
            fs.settle(fs.ticket()).unwrap();
            promised.push((disk.events(), name));
        }
    });
    let events = std::mem::take(&mut disk.state().events);
    let (mut durable, mut pending) = (start, Vec::new());
    let mut next = promised.into_iter().peekable();
    for (i, e) in events.iter().enumerate() {
        advance(&mut durable, &mut pending, i, e);
        while let Some((_, name)) = next.next_if(|p| p.0 == i + 1) {
            let (_, fs, _) = remount(crash(&durable, &pending, Lost::All));
            assert!(fs.lookup(ROOT, name.as_bytes()).is_ok(), "{name} is not saved");
        }
    }
    assert!(next.next().is_none());
}

/// Stores into mapped pages while others commit: what was stored before a sync began is saved.
/// The values are few, so that a page often holds again what it held a moment ago.
#[test]
fn mapped_pages_are_saved_while_others_commit() {
    let (disk, fs) = fresh(4096);
    let map = fs.create(ROOT, b"map", 0o644, 0, 0, 0).unwrap();
    const PAGES: u64 = 6;
    fs.truncate(map, PAGES * BLOCK as u64).unwrap();
    let other = fs.create(ROOT, b"other", 0o644, 0, 0, 0).unwrap();
    fs.sync().unwrap();
    disk.start_recording();
    disk.be_slow();
    let start = disk.image();
    let over = AtomicBool::new(false);
    let mut promised = vec![];
    std::thread::scope(|scope| {
        for t in 0..3 {
            let (fs, w, over) = (&fs, world(), &over);
            scope.spawn(move || {
                enter(w);
                let mut r = Rng(t);
                while !over.load(SeqCst) {
                    fs.write(other, r.below(50) * 4096, &[t as u8; 4096]).unwrap();
                    match t {
                        0 => fs.sync().unwrap(),
                        1 => fs.fsync(other).unwrap(),
                        _ => fs.fsync(map).unwrap(),
                    }
                }
            });
        }
        let mut r = Rng(9);
        let mut round = || {
            for round in 0..400 {
                // Mapped for a while, sometimes only until just before the sync.
                let pages: Vec<(u64, Mem)> = (0..2).map(|_| r.below(PAGES)).map(|i| (i, fs.map_shared(map, i).unwrap())).collect();
                for (_, p) in &pages {
                    p.store(0, r.below(2) as u8);
                    if r.chance(30) {
                        std::thread::sleep(std::time::Duration::from_micros(r.below(300)));
                        p.store(0, r.below(2) as u8);
                    }
                }
                let early = r.chance(50);
                if early {
                    pages.iter().for_each(|(i, p)| fs.unmap_shared(map, *i, p));
                }
                fs.fsync(map).unwrap();
                promised.push((disk.events(), round, read_all(&fs, map)));
                if !early {
                    pages.iter().for_each(|(i, p)| fs.unmap_shared(map, *i, p));
                }
            }
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut round));
        over.store(true, SeqCst);
        r.unwrap();
    });
    let events = std::mem::take(&mut disk.state().events);
    let (mut durable, mut pending) = (start, Vec::new());
    let mut next = promised.iter().peekable();
    for i in 0..=events.len() {
        if i > 0 {
            advance(&mut durable, &mut pending, i - 1, &events[i - 1]);
        }
        while let Some((_, round, all)) = next.next_if(|p| p.0 == i) {
            let (disk, fs, _) = remount(crash(&durable, &pending, Lost::Random(i as u64)));
            assert!(read_all(&fs, map) == *all, "round {round}: something is not saved");
            if round % 20 == 0 {
                fs.checkpoint().unwrap();
                check::check(&disk.image()).unwrap();
            }
        }
    }
    assert!(next.next().is_none());
}

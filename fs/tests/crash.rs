//! Cuts the power at every point of a session (in long runs of writes at every fourth) and
//! checks what a mount finds afterwards: exactly the state after some prefix of the operations,
//! and not one from before the last sync.
mod common;
use common::{model::*, *};
use ondol_fs::*;
use std::collections::BTreeMap;

/// One operation of a recorded session.
struct Step {
    /// Disk events before and after it.
    before: usize,
    after: usize,
    /// The state must be at least this new once the operation has returned.
    synced: usize,
}

/// A session: what the disk saw, and what the filesystem contained after each operation.
struct Session {
    start: Image,
    events: Vec<DiskEvent>,
    steps: Vec<Step>,
    /// `states[k]` is the content after the first k operations, as a reboot shows it.
    states: Vec<Model>,
    ops: Vec<Op>,
}

/// Runs `count` operations on an image that contains `model`. `next` chooses them. The mount is
/// part of the recording.
fn record(seed: u64, start: Image, mut model: Model, count: usize, next: &mut dyn FnMut(&Model, &mut Rng) -> Op) -> Session {
    let mut r = Rng(seed);
    let disk = SimDisk::from_image(start.clone());
    disk.start_recording();
    let (fs, _) = TestFs::mount(disk.clone(), PLENTY).expect("mount");
    let mut s = Session { start, events: vec![], steps: vec![], states: vec![model.clone()], ops: vec![] };
    let mut changed: BTreeMap<Ino, usize> = BTreeMap::new();
    let mut synced = 0;
    for k in 1..=count {
        // Time moves in jumps, so that some changes are committed by the clock.
        set_now(now() + 1 + r.below(300_000_000) as i64);
        fs.maintain().unwrap();
        let mut op = next(&model, &mut r);
        let before = disk.events();
        let made = run(&fs, &op);
        let after = disk.events();
        match (&mut op, made) {
            (_, Err(Errno::ENOSPC)) => {}
            (Op::Write { data, .. }, Ok(n)) => {
                data.truncate(n as usize);
                model.apply(&op, 0, now()).unwrap();
            }
            _ => assert_eq!(made.map(|_| ()), model.apply(&op, made.unwrap_or(0), now()), "seed {seed} step {k}: {op:?}"),
        }
        // Who has a file open does not outlive a crash, so compare what does.
        let (old, new) = (&s.states[k - 1].nodes, model.rebooted());
        let differs = new.nodes.iter().filter(|(i, n)| old.get(i) != Some(n)).map(|(i, _)| (*i, k));
        changed.extend(differs);
        let any = *old != new.nodes;
        match &op {
            _ if made.is_err() => {}
            Op::Fsync { ino } => synced = synced.max(changed.get(ino).copied().unwrap_or(0)),
            Op::Sync | Op::Checkpoint => synced = k,
            _ if op.syncs() && any => synced = k,
            _ => {}
        }
        s.steps.push(Step { before, after, synced });
        s.states.push(new);
        s.ops.push(op);
    }
    fs.sync().unwrap();
    drop(fs);
    s.events = disk.state().events.clone();
    s
}

impl Session {
    /// The states that may be found when the power goes out after the first `cut` events.
    fn allowed(&self, cut: usize) -> std::ops::RangeInclusive<usize> {
        let done = self.steps.partition_point(|s| s.after <= cut);
        let low = if done == 0 { 0 } else { self.steps[done - 1].synced };
        let running = self.steps.get(done).is_some_and(|s| s.before < cut);
        low..=done + running as usize
    }
}

/// Mounts what the crash left and says which allowed state it is. Also gives the writes that the
/// mount needed.
fn inspect(s: &Session, cut: usize, img: Image) -> Result<(usize, Vec<DiskEvent>, SimDisk, TestFs), String> {
    let disk = SimDisk::from_image(img);
    disk.start_recording();
    let (fs, _) = TestFs::mount(disk.clone(), PLENTY).map_err(|e| format!("mount: {e:?}"))?;
    let events = std::mem::take(&mut disk.state().events);
    disk.state().record = false;
    let allowed = s.allowed(cut);
    let mut why = String::new();
    for k in allowed.clone().rev() {
        match s.states[k].compare(&fs) {
            Ok(()) => {
                fs.checkpoint().map_err(|e| format!("checkpoint: {e:?}"))?;
                check::check(&disk.image()).map_err(|e| format!("like state {k}, but {e}"))?;
                return Ok((k, events, disk, fs));
            }
            Err(e) => why += &format!("\n  not state {k} ({:?}): {e}", k.checked_sub(1).map(|i| short(&s.ops[i]))),
        }
    }
    Err(format!("none of the states {allowed:?}{why}"))
}

fn short(op: &Op) -> String {
    let mut t = format!("{op:?}");
    t.truncate(90);
    t
}

struct Tally {
    crashes: usize,
    nested: usize,
    /// How often the state was older than the newest allowed one.
    older: usize,
}

fn cut_everywhere(seed: u64, s: &Session) -> Tally {
    let mut r = Rng(seed ^ 0xc0ffee);
    let mut t = Tally { crashes: 0, nested: 0, older: 0 };
    let (mut durable, mut open) = (s.start.clone(), Vec::new());
    for cut in 0..=s.events.len() {
        if cut > 0 {
            advance(&mut durable, &mut open, cut - 1, &s.events[cut - 1]);
        }
        // Of a long run of writes some places are enough.
        if open.len() > 20 && matches!(s.events.get(cut), Some(DiskEvent::Write(..))) && r.chance(75) {
            continue;
        }
        let mut variants = vec![Lost::Nothing];
        if !open.is_empty() {
            variants.extend([Lost::Random(r.next()), Lost::Blocks(r.next()), Lost::One(r.next()), Lost::Torn(r.next())]);
        }
        if open.len() == 1 {
            variants.push(Lost::All);
        }
        for lost in variants {
            let img = crash(&durable, &open, lost);
            let found = inspect(s, cut, img.clone());
            let (k, again, disk, fs) = found.unwrap_or_else(|e| panic!("seed {seed}, power cut after event {cut} of {}, {lost:?}: {e}", s.events.len()));
            t.crashes += 1;
            t.older += (k < *s.allowed(cut).end()) as usize;
            if r.below(80) == 0 {
                recovery_can_be_cut(&s.states[k], &img, &again, &mut r)
                    .unwrap_or_else(|e| panic!("seed {seed}, power cut after event {cut}, {lost:?}, and during recovery: {e}"));
                t.nested += 1;
                still_works(&fs, &disk, &s.states[k], &mut r);
            }
        }
    }
    t
}

/// Power cuts while a mount replays the log must not change what the next mount finds.
fn recovery_can_be_cut(want: &Model, img: &Image, events: &[DiskEvent], r: &mut Rng) -> Result<(), String> {
    let (mut durable, mut open) = (img.clone(), Vec::new());
    for (i, e) in events.iter().enumerate() {
        advance(&mut durable, &mut open, i, e);
        // The ends of a long run of writes tell the most.
        if matches!(events.get(i + 1), Some(DiskEvent::Write(..))) && r.chance(80) {
            continue;
        }
        for lost in [Lost::Nothing, Lost::Random(r.next()), Lost::One(r.next())] {
            let (disk, fs, _) = remount(crash(&durable, &open, lost));
            want.compare(&fs).map_err(|e| format!("event {i} of {}, {lost:?}: {e}", events.len()))?;
            fs.checkpoint().map_err(|e| format!("checkpoint: {e:?}"))?;
            check::check(&disk.image())?;
        }
    }
    Ok(())
}

/// The recovered filesystem takes further changes.
fn still_works(fs: &TestFs, disk: &SimDisk, state: &Model, r: &mut Rng) {
    let mut model = state.clone();
    for _ in 0..25 {
        let op = model.random_op(r, 5000);
        let made = run(fs, &op);
        if made != Err(Errno::ENOSPC) {
            assert_eq!(made.map(|_| ()), model.apply(&op, made.unwrap_or(0), now()), "after recovery: {op:?}");
        }
    }
    fs.sync().unwrap();
    let (_, fs, _) = remount(disk.image());
    model.rebooted().compare(&fs).unwrap();
}

/// Small enough for the smallest log, 256 blocks, which the session goes round several times.
const BLOCKS: usize = 2048;

fn sessions(seeds: std::ops::Range<u64>, count: usize, max_write: u64) {
    sessions_with(seeds, count, max_write, isize::MAX);
}

/// `pages` is how many the cache can get, more or less.
fn sessions_with(seeds: std::ops::Range<u64>, count: usize, max_write: u64, pages: isize) {
    // For a longer run: CRASH_MORE=20 cargo test --test crash
    let more = std::env::var("CRASH_MORE").map_or(0, |v| v.parse().unwrap());
    for seed in seeds.start..seeds.end + more {
        set_now(1_000);
        let empty = fresh(BLOCKS).0.image();
        CAP.set(pages.saturating_add(set_aside(BLOCKS)));
        let s = record(seed, empty, Model::new(1_000), count, &mut |m, r| m.random_op(r, max_write));
        CAP.set(isize::MAX);
        let logged = s.events.iter().filter(|e| matches!(e, DiskEvent::Write(at, _) if (3..259).contains(at))).count();
        let laps = logged as f64 / 256.0;
        let t = cut_everywhere(seed, &s);
        println!(
            "seed {seed}: {} power cuts ({} followed by more during recovery), {} lost unsynced work, the log went round {laps:.1} times",
            t.crashes, t.nested, t.older
        );
        assert!(t.crashes > 1000 && t.nested > 10 && t.older > 100 && laps > 2.5, "the test has become too easy");
    }
}

#[test]
fn small_operations_a() {
    sessions(0..1, 600, 6_000);
}

#[test]
fn small_operations_b() {
    sessions(50..51, 600, 6_000);
}

#[test]
fn large_writes_a() {
    sessions(100..101, 400, 150_000);
}

#[test]
fn large_writes_b() {
    sessions(150..151, 400, 150_000);
}

/// The cache has to make room for itself in the middle of operations, also by a checkpoint.
#[test]
fn large_writes_with_little_memory() {
    sessions_with(300..301, 400, 150_000, 90);
}

/// Crash, recover, go on, crash again: what is left in the log from before must not come back.
#[test]
fn life_after_a_crash() {
    let mut r = Rng(77);
    set_now(1_000);
    let (mut image, mut model) = (fresh(BLOCKS).0.image(), Model::new(1_000));
    for round in 0..60 {
        let s = record(1000 + round, image, model, 6 + r.below(30) as usize, &mut |m, r| m.random_op(r, 20_000));
        cut_everywhere(1000 + round, &s);
        // Go on from one of these crashes.
        let cut = r.below(s.events.len() as u64 + 1) as usize;
        let (mut durable, mut open) = (s.start.clone(), Vec::new());
        s.events[..cut].iter().enumerate().for_each(|(i, e)| advance(&mut durable, &mut open, i, e));
        image = crash(&durable, &open, Lost::Blocks(r.next()));
        let (k, ..) = inspect(&s, cut, image.clone()).unwrap_or_else(|e| panic!("round {round}: {e}"));
        model = s.states[k].clone();
    }
}

/// A checkpoint leaves the log nearly full of transactions that are no longer needed, and the
/// next one, if large, overwrites the oldest of them. By then the disk must know the new start of
/// the log, or a mount could replay the first few and stop.
#[test]
fn a_large_commit_right_after_a_checkpoint() {
    set_now(1_000);
    let empty = fresh(BLOCKS).0.image();
    let mut plan: Vec<Op> = Vec::new();
    let mut file = 0;
    let s = record(9, empty, Model::new(1_000), 200, &mut |m, r| {
        let write = |r: &mut Rng, ino, block: u64, blocks: u64| {
            let mut data = vec![0; blocks as usize * BLOCK];
            r.fill(&mut data);
            Op::Write { ino, off: block * BLOCK as u64, data }
        };
        if let Some(&ino) = m.nodes[&ROOT].names.get(&b"big"[..]) {
            file = ino;
        } else {
            return Op::Create { dir: ROOT, name: b"big".to_vec(), mode: 0o644, rdev: 0 };
        }
        if plan.is_empty() {
            // Taken from the end: a few small ones, a large one, the checkpoint, another large one.
            let sync = Op::Fsync { ino: file };
            plan = vec![sync.clone(), write(r, file, 60, 50), write(r, file, 0, 60), Op::Checkpoint];
            plan.extend([sync, write(r, file, 60, 50), write(r, file, 0, 60)]);
            for i in 0..(13 + r.below(5)) as usize {
                let name = b"small".to_vec();
                plan.push(if i % 2 == 0 { Op::Unlink { dir: ROOT, name } } else { Op::Create { dir: ROOT, name, mode: 0o600, rdev: 0 } });
            }
        }
        plan.pop().unwrap()
    });
    // Blocks logged between two moves of the log's start, and right after the second.
    let (mut before, mut since, mut overlaps) = (0, 0, 0);
    let mut first = true;
    for e in &s.events {
        match e {
            DiskEvent::Write(1..3, _) => (before, since, first) = (since, 0, true),
            DiskEvent::Write(3..259, _) => since += 1,
            DiskEvent::Flush(_) if since > 0 && first => {
                overlaps += (before + since > 256 + 8) as usize;
                first = false;
            }
            _ => {}
        }
    }
    let t = cut_everywhere(9, &s);
    println!("{} power cuts, {} lost unsynced work, {overlaps} overlaps", t.crashes, t.older);
    assert!(overlaps >= 4, "the test does not do what it is for");
}

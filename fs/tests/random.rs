//! Random operations against the model, without crashes.
mod common;
use common::{model::*, *};
use ondol_fs::{Errno, RENAME_EXCHANGE, ROOT};

fn session(seed: u64, steps: usize, blocks: usize, limit: Option<usize>, cap: isize) {
    let mut r = Rng(seed);
    set_now(1_000);
    let (disk, fs) = fresh(blocks);
    let mut model = Model::new(now());
    CAP.set(cap);
    let mut worst = 0;
    for step in 0..steps {
        set_now(now() + 1 + r.below(1000) as i64);
        let op = model.random_op(&mut r, 100_000);
        let made = run(&fs, &op);
        let want = model.apply(&op, made.unwrap_or(0), now());
        assert_eq!(made.map(|_| ()), want, "seed {seed} step {step}: {op:?}");
        if let (Op::Write { data, .. }, Ok(n)) = (&op, made) {
            assert_eq!(n as usize, data.len(), "seed {seed} step {step}: short write");
        }
        worst = worst.max(fs.cached_pages());
        if limit.is_some_and(|l| fs.cached_pages() > l) {
            fs.shrink(usize::MAX);
        }
        if step % 97 == 0 {
            model.compare(&fs).unwrap_or_else(|e| panic!("seed {seed} step {step}: {e}"));
        }
        if step % 501 == 0 {
            fs.sync().unwrap();
            CAP.set(isize::MAX);
            let (d2, f2, _) = remount(disk.image());
            model.rebooted().compare(&f2).unwrap_or_else(|e| panic!("seed {seed} step {step} after a remount: {e}"));
            f2.checkpoint().unwrap();
            check::check(&d2.image()).unwrap_or_else(|e| panic!("seed {seed} step {step}: {e}"));
            drop(f2);
            CAP.set(cap);
        }
    }
    model.compare(&fs).unwrap();
    CAP.set(isize::MAX);
}

#[test]
fn matches_the_model() {
    for seed in 0..12 {
        session(seed, 4000, 16384, None, isize::MAX);
    }
}

/// With little memory the cache has to make room for itself. Nobody should notice.
#[test]
fn matches_the_model_when_memory_is_short() {
    for seed in 200..206 {
        session(seed, 3000, 16384, None, set_aside(16384) + 350);
    }
}

#[test]
fn matches_the_model_with_a_cold_cache() {
    for seed in 100..106 {
        session(seed, 3000, 16384, Some(40), isize::MAX);
    }
}

/// Directories of many blocks, where the filesystem remembers which slots a name may be in.
#[test]
fn big_directories() {
    use std::collections::BTreeMap;
    const DIRS: usize = 6;
    for seed in 300..306 {
        let mut r = Rng(seed);
        let (_, fs) = fresh(16384);
        let dirs: Vec<u32> = (0..DIRS).map(|d| fs.mkdir(ROOT, format!("d{d}").as_bytes(), 0o755, 0, 0).unwrap()).collect();
        let mut names: Vec<BTreeMap<String, u32>> = vec![BTreeMap::new(); DIRS];
        for step in 0..30_000 {
            // They grow for a while, and then shrink.
            let grows = step / 5000 % 2 == 0;
            let (d, e) = (r.below(DIRS as u64) as usize, r.below(DIRS as u64) as usize);
            let (a, b) = (format!("n{}", r.below(400)), format!("n{}", r.below(400)));
            match r.below(10) {
                0..=3 if grows => {
                    let made = fs.create(dirs[d], a.as_bytes(), 0o644, 0, 0, 0);
                    match names[d].get(&a) {
                        Some(_) => assert_eq!(made, Err(Errno::EEXIST), "seed {seed} step {step}"),
                        None => _ = names[d].insert(a, made.unwrap()),
                    }
                }
                0..=5 => {
                    let want = names[d].remove(&a).map(|_| ()).ok_or(Errno::ENOENT);
                    assert_eq!(fs.unlink(dirs[d], a.as_bytes()), want, "seed {seed} step {step}: {a} in {d}");
                }
                6 | 7 => {
                    let flags = if r.below(3) == 0 { RENAME_EXCHANGE } else { 0 };
                    let got = fs.rename(dirs[d], a.as_bytes(), dirs[e], b.as_bytes(), flags);
                    let (src, dst) = (names[d].get(&a).copied(), names[e].get(&b).copied());
                    let want = if src.is_none() || flags != 0 && dst.is_none() { Err(Errno::ENOENT) } else { Ok(()) };
                    assert_eq!(got, want, "seed {seed} step {step}: {a} in {d} to {b} in {e}");
                    if let (Ok(()), Some(src)) = (got, src) {
                        names[d].remove(&a);
                        if let Some(dst) = dst.filter(|_| flags != 0) {
                            names[d].insert(a, dst);
                        }
                        names[e].insert(b, src);
                    }
                }
                _ => assert_eq!(fs.lookup(dirs[d], a.as_bytes()).map(|f| f.0).ok(), names[d].get(&a).copied(), "seed {seed} step {step}: {a} in {d}"),
            }
        }
        for (d, names) in names.iter().enumerate() {
            let mut have = BTreeMap::new();
            fs.readdir(dirs[d], 2, &mut |name, ino, _, _| have.insert(String::from_utf8(name.to_vec()).unwrap(), ino).is_none()).unwrap();
            assert_eq!(&have, names, "seed {seed}: {d}");
            // Every slot is used again before there is another block: no more than the names that there can be.
            assert!(fs.attr(dirs[d]).unwrap().size <= 27 * 4096, "seed {seed}: {d} has {} bytes", fs.attr(dirs[d]).unwrap().size);
        }
    }
}

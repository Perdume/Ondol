//! Random operations against the model, without crashes.
mod common;
use common::{model::*, *};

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

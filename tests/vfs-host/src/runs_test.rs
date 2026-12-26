use super::runs::Runs;
use std::collections::BTreeMap;
use std::rc::Rc;

/// Every operation against a plain map. `Rc` counts tell whether what is forgotten is really let go.
#[test]
fn against_a_map() {
    for seed in 1..200u64 {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let span = [70, 200, 5000][(seed % 3) as usize];
        let frames: Vec<Rc<u64>> = (0..span).map(Rc::new).collect();
        let (mut runs, mut model) = (Runs::new(), BTreeMap::new());
        for _ in 0..600 {
            let page = rnd(span);
            match rnd(20) {
                0 => {
                    let gone = model.split_off(&page).len();
                    assert_eq!(runs.cut(page), gone);
                }
                1 => {
                    // It may forget what it likes, but has to tell how many.
                    let gone = runs.reap(rnd(100) as usize, |_| true);
                    let before = model.len();
                    model.retain(|p, _| Rc::strong_count(&frames[*p as usize]) == 2);
                    assert_eq!(before - model.len(), gone);
                }
                2..10 => assert_eq!(runs.put(page, frames[page as usize].clone()), model.insert(page, ()).is_none()),
                _ => assert_eq!(runs.get(page).map(|f| *f), model.get(&page).map(|_| page)),
            }
            assert_eq!(runs.held(), model.len());
        }
        for (p, f) in frames.iter().enumerate() {
            assert_eq!(Rc::strong_count(f) == 2, model.contains_key(&(p as u64)));
        }
    }
}

/// Going round twice without anybody using a page forgets all of them; a used one stays once.
#[test]
fn reaping_goes_round() {
    let mut r = Runs::new();
    for p in (0..100_000).step_by(37) {
        r.put(p, p);
    }
    let n = r.held();
    assert_eq!(r.reap(usize::MAX, |_| true), 0);
    r.get(37 * 5);
    assert_eq!(r.reap(usize::MAX, |_| true), n - 1);
    assert_eq!(r.get(37 * 5), Some(37 * 5));
    r.reap(usize::MAX, |_| true);
    assert_eq!(r.reap(usize::MAX, |_| true), 1);
    assert_eq!(r.held(), 0);
}

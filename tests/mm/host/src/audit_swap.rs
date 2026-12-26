//! What has to hold for the swap disk while nobody swaps. A child module of `swap`.

use super::*;
use crate::fake::drivers;
use std::collections::BTreeMap;

/// Panics if anything is inconsistent. Between two operations nothing is on its way to or from the disk.
pub fn audit() {
    let mut named = BTreeMap::new();
    each_space(|s| s.slots().into_iter().for_each(|n| *named.entry(n).or_insert(0) += 1));
    if TABLE.with(|t| t.is_none()) {
        assert!(named.is_empty(), "pages are swapped out without a disk");
        return;
    }
    table(|t| {
        let mut cached = 0;
        for b in 0..BUCKETS {
            let mut at = t.heads[b];
            while at != 0 {
                let f = held(at);
                at = f.link().load(Relaxed);
                let word = f.slot().load(Relaxed);
                let slot = word & SLOT;
                assert_eq!(bucket(slot), b);
                assert_eq!(word & (READING | WRITING), 0, "slot {slot} is still on its way");
                assert!(f.has_home(), "nobody will find the frame of slot {slot}");
                if word & DIRTY == 0 {
                    assert!(drivers::has(slot as u64, f.bytes()), "slot {slot} is not what the disk has");
                } else if !named.contains_key(&slot) {
                    assert!(f.refs() > 1, "nobody needs slot {slot}");
                }
                *named.entry(slot).or_insert(0) += 1;
                cached += 1;
            }
        }
        named.insert(0, 1); // never given out
        let used = t.slots.iter().filter(|s| **s != 0).count();
        for (i, s) in t.slots.iter().enumerate() {
            assert_eq!(s & COUNT, named.get(&(i as u32)).copied().unwrap_or(0), "count of slot {i}");
        }
        assert_eq!((USED.load(Relaxed), CACHED.load(Relaxed)), (used - 1, cached));
        for (c, free) in t.free.iter().enumerate() {
            let slots = &t.slots[c * CLUSTER..(c + 1) * CLUSTER];
            assert_eq!(*free as usize, slots.iter().filter(|s| **s == 0).count(), "free slots in cluster {c}");
        }
        assert_eq!(t.whole, t.free.iter().filter(|f| **f as usize == CLUSTER).count());
    });
    assert!(POOL_AT.get().unwrap().seats.iter().all(|s| !s.taken.load(Relaxed)));
}

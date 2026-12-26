//! Which frame holds which page of a file: a map from page numbers, made for files with holes and
//! for forgetting what has not been used lately.
//!
//! Nothing here touches the kernel, so `tests/vfs-host` checks it on the host against a plain map.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;

const RUN: u64 = 64;

struct Run<F> {
    /// The slots used since the last look, one bit each.
    used: u64,
    slots: [Option<F>; RUN as usize],
}

pub struct Runs<F> {
    runs: BTreeMap<u64, Box<Run<F>>>,
    held: usize,
    /// Where `reap` goes on.
    hand: u64,
}

impl<F: Clone> Runs<F> {
    pub const fn new() -> Self {
        Runs { runs: BTreeMap::new(), held: 0, hand: 0 }
    }

    /// The number of pages that are here.
    pub fn held(&self) -> usize {
        self.held
    }

    pub fn get(&mut self, page: u64) -> Option<F> {
        let run = self.runs.get_mut(&(page / RUN))?;
        let found = run.slots[(page % RUN) as usize].clone();
        run.used |= (found.is_some() as u64) << (page % RUN);
        found
    }

    /// Enters a page. Returns true if it was not here before.
    pub fn put(&mut self, page: u64, frame: F) -> bool {
        let run = self.runs.entry(page / RUN).or_insert_with(|| Box::new(Run { used: 0, slots: [const { None }; 64] }));
        run.used |= 1 << (page % RUN);
        let new = run.slots[(page % RUN) as usize].replace(frame).is_none();
        self.held += new as usize;
        new
    }

    /// Forgets one page. Returns true if it was here.
    pub fn remove(&mut self, page: u64) -> bool {
        let slot = self.runs.get_mut(&(page / RUN)).and_then(|r| r.slots[(page % RUN) as usize].take());
        self.held -= slot.is_some() as usize;
        slot.is_some()
    }

    /// A number that is above that of every page here, but not by much.
    pub fn end(&self) -> Option<u64> {
        self.runs.last_key_value().map(|(at, _)| (at + 1) * RUN)
    }

    /// Forgets all pages from `first` on. Returns how many there were.
    pub fn cut(&mut self, first: u64) -> usize {
        let mut gone = 0;
        // The run that keeps its beginning comes off as well and goes back in at the end.
        let mut off = self.runs.split_off(&(first / RUN));
        if first % RUN != 0
            && let Some(mut run) = off.remove(&(first / RUN))
        {
            for i in (first % RUN) as usize..RUN as usize {
                gone += run.slots[i].take().is_some() as usize;
            }
            run.used &= (1 << (first % RUN)) - 1;
            if run.slots.iter().any(|s| s.is_some()) {
                self.runs.insert(first / RUN, run);
            }
        }
        gone += off.values().flat_map(|r| &r.slots).filter(|s| s.is_some()).count();
        self.held -= gone;
        gone
    }

    /// Forgets about `want` pages that have not been used since the last time round, going on where
    /// it stopped before, up to the last page at most. Those that may not go stay. Returns how many are gone.
    pub fn reap(&mut self, want: usize, may_go: impl Fn(&F) -> bool) -> usize {
        let mut gone = 0;
        while gone < want {
            let next = self.runs.range_mut(self.hand..).next();
            let Some((&at, run)) = next else {
                self.hand = 0;
                break;
            };
            let mut left = false;
            for (i, slot) in run.slots.iter_mut().enumerate() {
                let Some(f) = slot else { continue };
                if run.used >> i & 1 != 0 || !may_go(f) {
                    left = true;
                } else {
                    *slot = None;
                    gone += 1;
                }
            }
            run.used = 0;
            if !left {
                self.runs.remove(&at);
            }
            self.hand = at + 1;
        }
        self.held -= gone;
        gone
    }
}

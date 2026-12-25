//! Things that want to be told when a certain time comes.

use alloc::collections::BTreeMap;
use alloc::sync::Weak;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::KCell;

pub trait Alarm: Send + Sync {
    /// The time has come. Runs in the timer interrupt.
    fn ring(&self);
    /// Somebody has set the time of day.
    fn clock_was_set(&self) {}
}

type Alarms = BTreeMap<(u64, u64), Weak<dyn Alarm>>;

/// By time, on the `now_ns` clock, and number.
static ALARMS: KCell<Alarms> = KCell::new(BTreeMap::new());
/// The first of them, for a look in passing. Changes only inside `ALARMS`.
static FIRST: AtomicU64 = AtomicU64::new(u64::MAX);

/// A place in the list of alarms. Whoever has it locks it, so it is never in two places.
pub struct Bell {
    id: u64,
    /// 0: not in the list.
    at: u64,
}

impl Bell {
    pub fn new() -> Bell {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Bell { id: NEXT.fetch_add(1, Ordering::Relaxed), at: 0 }
    }

    /// Rings once at `at`, and no longer at the time it was set to before. 0 stands for never.
    pub fn set(&mut self, at: u64, who: Weak<dyn Alarm>) {
        let old = ALARMS.with(|a| {
            let old = if self.at != 0 { a.remove(&(self.at, self.id)) } else { None };
            if at != 0 {
                a.insert((at, self.id), who);
            }
            FIRST.store(a.first_key_value().map_or(u64::MAX, |x| x.0.0), Ordering::Release);
            old
        });
        self.at = at;
        drop(old);
    }

    /// It has rung, and has left the list for that.
    pub fn rung(&mut self) {
        self.at = 0;
    }
}

impl Drop for Bell {
    fn drop(&mut self) {
        if self.at != 0 {
            let old = ALARMS.with(|a| a.remove(&(self.at, self.id)));
            drop(old);
        }
    }
}

/// Runs on every timer interrupt, on every CPU.
pub fn tick(now: u64) {
    while now >= FIRST.load(Ordering::Acquire) {
        let due = ALARMS.with(|a| {
            let due = a.first_entry().filter(|e| e.key().0 <= now).map(|e| e.remove());
            FIRST.store(a.first_key_value().map_or(u64::MAX, |x| x.0.0), Ordering::Release);
            due
        });
        match due {
            Some(who) => {
                if let Some(who) = who.upgrade() {
                    who.ring();
                }
            }
            None => return,
        }
    }
}

/// Tells everybody that the time of day has been set.
pub fn clock_was_set() {
    let all: Vec<_> = ALARMS.with(|a| a.values().cloned().collect());
    all.iter().filter_map(Weak::upgrade).for_each(|a| a.clock_was_set());
}

//! Futexes: sleeping on a word of user memory.
//!
//! Waiters stand in one of many lines, chosen by the word they wait for. A waiter compares the
//! word and gets in line with the line locked, and a waker locks it too, after the word has been
//! changed. So either the waiter sees the change or the waker sees the waiter.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicBool;
use core::sync::atomic::Ordering::{Acquire, Release};

use crate::errno::{Errno, Res};
use crate::mm::space::{Key, Space, USER_END};
use crate::sched::Wake;
use crate::sync::{self, KCell, WaitQueue};

struct Waiter {
    /// Changes only with its line locked.
    key: KCell<Key>,
    /// Wakers name the kinds of waiters they mean; ordinary ones mean all.
    bitset: u32,
    /// Set when it is taken out of its line in order to be woken.
    woken: AtomicBool,
    queue: WaitQueue,
}

const LINES: usize = 64;

/// Waiters for the words of one line, in the order they came.
type Line = Vec<Arc<Waiter>>;

static WAITERS: [KCell<Line>; LINES] = [const { KCell::new(Vec::new()) }; LINES];

fn line(key: Key) -> usize {
    let (object, at) = match key {
        Key::Private(id, va) => (id as u64, va),
        Key::Shm(id, off) => (id ^ 1 << 40, off),
        Key::File(id, off) => (id ^ 1 << 41, off),
    };
    let mixed = (object.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ at / 4).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (mixed >> 58) as usize % LINES
}

/// `private` says that no other process waits for the word, which saves looking up what it is.
fn key(space: &Space, va: u64, private: bool) -> Res<Key> {
    if !va.is_multiple_of(4) {
        return Err(Errno::EINVAL);
    }
    if va >= USER_END {
        return Err(Errno::EFAULT);
    }
    if private { Ok(space.private_key(va)) } else { space.key(va) }
}

/// Calls `f` with whether the word has the expected value, and keeps bringing in its page until
/// that can be told without sleeping: `f` runs inside of `locked`.
fn compare<R>(space: &Space, va: u64, expected: u32, mut locked: impl FnMut(&dyn Fn() -> Option<bool>) -> Option<R>) -> Res<R> {
    loop {
        if let Some(r) = locked(&|| space.word(va).map(|v| v == expected)) {
            return Ok(r);
        }
        drop(space.pin(va, false)?);
    }
}

/// Sleeps until woken, if the word still has the expected value.
pub fn wait(space: &Arc<Space>, va: u64, private: bool, expected: u32, bitset: u32, deadline: Option<u64>) -> Res<()> {
    if bitset == 0 {
        return Err(Errno::EINVAL);
    }
    let key = key(space, va, private)?;
    let me = Arc::new(Waiter { key: KCell::new(key), bitset, woken: AtomicBool::new(false), queue: WaitQueue::new() });
    let same = compare(space, va, expected, |is_same| {
        WAITERS[line(key)].with(|w| {
            let same = is_same()?;
            if same {
                w.push(me.clone());
            }
            Some(same)
        })
    })?;
    if !same {
        return Err(Errno::EAGAIN);
    }
    let Err(why) = me.queue.wait_int(deadline, || me.woken.load(Acquire).then_some(())) else { return Ok(()) };
    // Out of the line again, wherever it may have been moved to. Whoever was faster has woken us.
    while !me.woken.load(Acquire) {
        let out = WAITERS[line(me.key.get())].with(|w| {
            let at = w.iter().position(|x| Arc::ptr_eq(x, &me));
            at.map(|at| w.remove(at))
        });
        if out.is_some() {
            return Err(if why == Wake::Timeout { Errno::ETIMEDOUT } else { Errno::ERESTARTSYS });
        }
        sync::relax(); // it is being moved right now
    }
    Ok(())
}

/// Takes out of the line whoever is to be woken.
fn choose(w: &mut Line, key: Key, count: u32, bitset: u32) -> Line {
    let mut chosen = Vec::new();
    w.retain(|x| {
        let hit = chosen.len() < count as usize && x.bitset & bitset != 0 && x.key.get() == key;
        if hit {
            x.woken.store(true, Release);
            chosen.push(x.clone());
        }
        !hit
    });
    chosen
}

fn wake_all(chosen: &Line) -> usize {
    chosen.iter().for_each(|w| w.queue.wake_all());
    chosen.len()
}

/// Wakes up to `count` waiters, but at least one even if `count` is not positive, and returns how
/// many there were.
pub fn wake(space: &Arc<Space>, va: u64, private: bool, count: i32, bitset: u32) -> Res {
    if bitset == 0 {
        return Err(Errno::EINVAL);
    }
    let key = key(space, va, private)?;
    Ok(wake_all(&WAITERS[line(key)].with(|w| choose(w, key, count.max(1) as u32, bitset))))
}

/// Wakes `count` waiters and lets up to `moved` others wait for the word at `to` instead.
/// With `expected`, only if the word still has that value. Returns how many were woken or moved.
pub fn requeue(space: &Arc<Space>, va: u64, private: bool, count: u32, moved: u32, to: u64, expected: Option<u32>) -> Res {
    let (from, to) = (key(space, va, private)?, key(space, to, private)?);
    let split = |w: &mut Line| {
        let chosen = choose(w, from, count, u32::MAX);
        let mut n = 0;
        let of_word = w.extract_if(.., |x| {
            let goes = n < moved && x.key.get() == from;
            if goes {
                n += 1;
                x.key.set(to);
            }
            goes
        });
        let moving: Line = of_word.collect();
        (chosen, moving)
    };
    let line_from = &WAITERS[line(from)];
    let (chosen, moving) = match expected {
        None => line_from.with(split),
        Some(v) => compare(space, va, v, |is_same| line_from.with(|w| Some(is_same()?.then(|| split(w)))))?
            .ok_or(Errno::EAGAIN)?,
    };
    // For a moment they stand in no line. A wake-up for the new word that comes just now counts
    // as one from before the move; and who gives up now looks for itself until it is found.
    let n = moving.len();
    WAITERS[line(to)].with(|w| w.extend(moving));
    Ok(wake_all(&chosen) + n)
}

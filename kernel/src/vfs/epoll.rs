//! epoll: a set of files that is itself a file, and tells which of them are ready.
//!
//! The set does not hold on to its files: one whose last descriptor is closed drops out.  Nobody is
//! told about single files here either. Whoever waits is woken with `sched::POLL` like every other
//! `poll`, and looks at the whole set.
//!
//! An edge-triggered entry is reported when something has happened to the file since it was reported
//! last. Files count that themselves (`File::news`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::ops::Bound::{Excluded, Unbounded};
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

use super::abi::*;
use super::{File, Stat, Status};
use crate::errno::{Errno, Res};
use crate::mm::memcg::Charge;
use crate::sched::{POLL, Wake};
use crate::sync::{KCell, SleepMutex};

pub const EPOLLET: u32 = 1 << 31;
const EPOLLONESHOT: u32 = 1 << 30;
const EPOLLWAKEUP: u32 = 1 << 29;
const EPOLLEXCLUSIVE: u32 = 1 << 28;
/// What is always reported.
const ALWAYS: u32 = POLLERR | POLLHUP;
/// The flags that say how to report, not what.
const HOW: u32 = EPOLLET | EPOLLONESHOT | EPOLLWAKEUP | EPOLLEXCLUSIVE;
/// How deep sets may lie in each other.
const NESTED: u32 = 4;

/// The descriptor under which a file was added, and the number of the open file.
type Key = (i32, u64);

struct Item {
    file: Weak<dyn File>,
    events: u32,
    data: u64,
    /// `File::news` and the events when it was last reported or seen to have none.
    news: u64,
    state: u32,
    /// Has not been looked at since it was added or changed.
    fresh: bool,
    /// Changes whenever the item does, so that two who wait do not both report the same thing.
    stamp: u32,
    _paid: Charge,
}

/// What an item costs, with its share of the tree.
const ITEM: usize = (size_of::<Key>() + size_of::<Item>()) * 3 / 2;

#[derive(Default)]
struct Set {
    items: BTreeMap<Key, Item>,
    /// The last one that was reported when there were more than asked for.
    last: Option<Key>,
}

pub struct Epoll {
    st: Status,
    set: KCell<Set>,
    /// In how many sets, one in the other, this one lies at most.
    above: AtomicU32,
}

/// An item as it was when a look at the files began.
struct Look {
    key: Key,
    file: Option<Arc<dyn File>>,
    events: u32,
    data: u64,
    news: u64,
    state: u32,
    fresh: bool,
    stamp: u32,
}

/// The parts of `File::news` that matter for these events.
fn part(news: u64, events: u32) -> u64 {
    let input = events & (POLLIN | POLLPRI | POLLRDNORM | POLLRDBAND | POLLRDHUP) != 0;
    let output = events & (POLLOUT | POLLWRNORM | POLLWRBAND) != 0;
    match (input, output) {
        (true, false) => news & 0xffff_ffff,
        (false, true) => news >> 32,
        _ => news,
    }
}

/// Only one at a time puts sets into each other, or two of them could close a circle.
static NESTING: SleepMutex<()> = SleepMutex::new(());

impl Epoll {
    pub fn new(flags: u32) -> Res<Arc<Epoll>> {
        Ok(Arc::new(Epoll { st: Status::new(O_RDWR | flags)?, set: KCell::default(), above: AtomicU32::new(0) }))
    }

    /// Everything that is in the set, beginning behind the one that was reported last.
    fn looks(&self) -> Res<Vec<Look>> {
        let mut v = Vec::new();
        loop {
            let len = self.set.with(|s| s.items.len());
            v.try_reserve(len).map_err(|_| Errno::ENOMEM)?;
            let done = self.set.with(|s| {
                if s.items.len() > v.capacity() {
                    return false;
                }
                let from = s.last.unwrap_or((i32::MIN, 0));
                let after = s.items.range((Excluded(from), Unbounded));
                for (&key, i) in after.chain(s.items.range(..=from)) {
                    let file = i.file.upgrade();
                    let Item { events, data, news, state, fresh, stamp, .. } = *i;
                    v.push(Look { key, file, events, data, news, state, fresh, stamp });
                }
                true
            });
            if done {
                return Ok(v);
            }
        }
    }

    /// The events and the news to report for an item, if any.
    fn check(l: &Look) -> (u32, u64, bool) {
        let Some(f) = l.file.as_ref().filter(|_| l.events & !HOW != 0) else { return (0, l.news, false) };
        // First the news: what comes in between is told once more, and not missed.
        let news = part(f.news(), l.events);
        let state = f.poll() & (l.events | ALWAYS);
        let is_new = l.fresh || l.events & EPOLLET == 0 || news != l.news || state & !l.state != 0;
        (state, news, state != 0 && is_new)
    }

    /// Up to `max` files that are ready: their events and what their owner calls them.
    fn report(&self, max: usize) -> Res<Vec<(u32, u64)>> {
        let mut seen = self.looks()?;
        let mut out = Vec::new();
        out.try_reserve_exact(seen.len().min(max)).map_err(|_| Errno::ENOMEM)?;
        let found: Vec<_> = seen.iter().map(Self::check).collect();
        self.set.with(|s| {
            s.last = None;
            for (l, (state, news, tell)) in seen.iter().zip(found) {
                if out.len() == max {
                    break;
                }
                let Some(i) = s.items.get_mut(&l.key).filter(|i| i.stamp == l.stamp) else { continue };
                if l.file.is_none() {
                    s.items.remove(&l.key);
                    continue;
                }
                if tell {
                    out.push((state, l.data));
                    (i.news, i.fresh, i.stamp) = (news, false, i.stamp.wrapping_add(1));
                    if i.events & EPOLLONESHOT != 0 {
                        i.events &= HOW;
                    }
                    if out.len() == max {
                        s.last = Some(l.key);
                    }
                }
                i.state = state;
            }
        });
        seen.clear(); // may close files, and that locks others
        Ok(out)
    }

    /// Waits until at least one file is ready. `deadline` is on the `now_ns` clock.
    pub fn wait(&self, max: usize, deadline: Option<u64>) -> Res<Vec<(u32, u64)>> {
        let look = || match self.report(max) {
            Ok(v) if v.is_empty() => None,
            r => Some(r),
        };
        match POLL.wait_int(deadline, look) {
            Ok(r) => r,
            // Never begun again on its own, whatever the handler asks for.
            Err(Wake::Signal) => Err(Errno::EINTR),
            Err(_) => Ok(Vec::new()),
        }
    }

    /// The sets directly in this one.
    fn inner(&self) -> Res<Vec<Arc<dyn File>>> {
        let all = self.looks()?;
        Ok(all.into_iter().filter_map(|l| l.file).filter(|f| special::<Epoll>(&**f).is_some()).collect())
    }

    /// How deep the sets in this one lie, unless one of them is `not`.
    fn depth(&self, not: &Epoll, limit: u32) -> Res<u32> {
        if core::ptr::eq(self, not) || limit == 0 {
            return Err(Errno::ELOOP);
        }
        let mut depth = 0;
        for f in self.inner()? {
            let e = special::<Epoll>(&*f).ok_or(Errno::EINVAL)?;
            depth = depth.max(1 + e.depth(not, limit - 1)?);
        }
        Ok(depth)
    }

    /// This set now lies in `n` others.
    fn sink(&self, n: u32) -> Res<()> {
        if self.above.fetch_max(n, Relaxed) < n {
            for f in self.inner()? {
                if let Some(e) = special::<Epoll>(&*f) {
                    e.sink(n + 1)?;
                }
            }
        }
        Ok(())
    }

    pub fn add(&self, fd: i32, file: &Arc<dyn File>, events: u32, data: u64) -> Res<()> {
        if file.inode().is_some_and(|i| i.is_reg() || i.is_dir()) {
            return Err(Errno::EPERM);
        }
        let _nesting = match special::<Epoll>(&**file) {
            Some(e) => {
                if events & EPOLLEXCLUSIVE != 0 {
                    return Err(Errno::EINVAL);
                }
                let one = NESTING.lock();
                let above = self.above.load(Relaxed) + 1;
                if above + e.depth(self, NESTED + 1)? > NESTED {
                    return Err(Errno::ELOOP);
                }
                e.sink(above)?;
                Some(one)
            }
            None => None,
        };
        let item = Item { file: Arc::downgrade(file), events, data, news: 0, state: 0, fresh: true, stamp: 0, _paid: Charge::small(ITEM)? };
        let old = self.set.with(|s| {
            let key = (fd, file.status().id);
            if s.items.contains_key(&key) {
                return Err(Errno::EEXIST);
            }
            // The number may have belonged to another file, which is gone.
            let gone = |i: &Item| i.file.strong_count() == 0;
            let dead: Vec<Key> = s.items.range((fd, 0)..=(fd, u64::MAX)).filter(|(_, i)| gone(i)).map(|(k, _)| *k).collect();
            let old: Vec<Item> = dead.iter().filter_map(|k| s.items.remove(k)).collect();
            s.items.insert(key, item);
            Ok(old)
        })?;
        drop(old);
        POLL.wake_all();
        Ok(())
    }

    pub fn change(&self, fd: i32, file: &Arc<dyn File>, events: u32, data: u64) -> Res<()> {
        self.set.with(|s| {
            let i = s.items.get_mut(&(fd, file.status().id)).ok_or(Errno::ENOENT)?;
            if (events | i.events) & EPOLLEXCLUSIVE != 0 {
                return Err(Errno::EINVAL);
            }
            (i.events, i.data, i.fresh, i.stamp) = (events, data, true, i.stamp.wrapping_add(1));
            Ok(())
        })?;
        POLL.wake_all();
        Ok(())
    }

    pub fn remove(&self, fd: i32, file: &Arc<dyn File>) -> Res<()> {
        let old = self.set.with(|s| s.items.remove(&(fd, file.status().id)));
        old.map(drop).ok_or(Errno::ENOENT)
    }
}

/// The file as what it really is, if it is a `T`.
pub fn special<T: Any>(f: &dyn File) -> Option<&T> {
    f.special()?.downcast_ref()
}

impl File for Epoll {
    fn status(&self) -> &Status {
        &self.st
    }

    fn stat(&self) -> Res<Stat> {
        Ok(Stat { dev: DEV_ANON, mode: 0o600, nlink: 1, ..Stat::default() })
    }

    fn poll(&self) -> u32 {
        match self.looks() {
            Ok(l) if l.iter().any(|l| Self::check(l).2) => POLLIN | POLLRDNORM,
            _ => 0,
        }
    }

    fn news(&self) -> u64 {
        let all = self.looks().unwrap_or_default();
        all.iter().filter_map(|l| Some(part(l.file.as_ref()?.news(), l.events))).fold(0, u64::wrapping_add)
    }

    fn special(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn label(&self) -> String {
        "anon_inode:[eventpoll]".into()
    }
}

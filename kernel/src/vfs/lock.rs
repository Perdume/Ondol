//! Record locks (fcntl), open file description locks and flock.
//!
//! Looking for a lock in the way and taking it is one step under one spinlock. Those who have to wait write down
//! for whom in `BLOCKED`, so that processes waiting in a circle are noticed. Order: `BLOCKED`, then `Locks::held`.

use super::file::fresh_id;
use super::ranges::{Owner, Range, Ranges, Span, span};
use super::File;
use crate::errno::{Errno, Res};
use crate::mm::memcg::Charge;
use crate::sync::{KCell, WaitQueue};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

struct Held {
    ranges: Ranges,
    /// flock holders: open file and whether the lock is exclusive.
    whole: Vec<(u64, bool)>,
    /// For the records in `ranges`, however many there have been at once. The last one to need more pays.
    paid: Charge,
}

/// All locks on one inode.
pub(crate) struct Locks {
    held: KCell<Held>,
    /// Names this file in `BLOCKED`.
    id: u64,
    /// How many are in F_SETLKW. While there are none, whoever unlocks need not look at `BLOCKED`.
    blocked: AtomicUsize,
    /// Woken whenever a lock on this inode is released or weakened.
    waiters: WaitQueue,
}

/// Somebody in F_SETLKW.
struct Blocked {
    ticket: u64,
    owner: Owner,
    /// Who has the lock in the way, and on which file. The line goes when that one unlocks something there: what
    /// stays would be taken for a circle that no longer exists.
    by: Owner,
    on: u64,
}

static BLOCKED: KCell<Vec<Blocked>> = KCell::new(Vec::new());

/// True if `holder` already waits, directly or through others, for `me`.
fn would_deadlock(blocked: &[Blocked], me: Owner, holder: Owner) -> bool {
    let mut cur = holder;
    // The chain is no longer than the list, unless it runs in a circle without `me`.
    for _ in 0..=blocked.len() {
        if cur == me {
            return true;
        }
        match blocked.iter().find(|b| b.owner == cur) {
            Some(b) => cur = b.by,
            None => return false,
        }
    }
    false
}

/// What came of trying to take a record lock.
enum Try {
    /// Done. True if something of the owner's got weaker.
    Taken(bool),
    By(Owner),
    NoRoom,
}

/// A record lock to take, or to give up if `kind` is None.
struct Wish {
    first: u64,
    last: u64,
    kind: Option<bool>,
    owner: Owner,
    pid: u32,
}

impl Locks {
    pub fn new() -> Self {
        Locks {
            held: KCell::new(Held { ranges: Ranges::new(), whole: Vec::new(), paid: Charge::NONE }),
            id: fresh_id(),
            blocked: AtomicUsize::new(0),
            waiters: WaitQueue::new(),
        }
    }

    /// Called when a process closes any descriptor of this file: all its record locks on it go away.
    pub fn drop_table(&self, table: u64) {
        let owner = Owner::Posix(table);
        if self.held.with(|h| h.ranges.drop_owner(owner)) {
            self.weakened(owner);
        }
    }

    /// Called when an open file goes away.
    pub fn drop_file(&self, file: u64) {
        let owner = Owner::Ofd(file);
        let gone = self.held.with(|h| {
            let n = h.whole.len();
            h.whole.retain(|w| w.0 != file);
            h.ranges.drop_owner(owner) | (h.whole.len() != n)
        });
        if gone {
            self.weakened(owner);
        }
    }

    /// Lets the others look again after `owner` has given up something.
    fn weakened(&self, owner: Owner) {
        if self.blocked.load(Ordering::SeqCst) > 0 {
            BLOCKED.with(|b| b.retain(|x| x.by != owner || x.on != self.id));
        }
        self.waiters.wake_all();
    }

    fn attempt(&self, w: &Wish) -> Try {
        self.held.with(|h| {
            if let Some(other) = w.kind.and_then(|write| h.ranges.conflict(w.first, w.last, write, w.owner)) {
                return Try::By(other.owner);
            }
            // `set` leaves at most two more.
            let most = (h.ranges.len() + 2) * size_of::<Range>();
            if h.paid.cover(most).is_err() || !h.ranges.reserve() {
                return Try::NoRoom;
            }
            Try::Taken(h.ranges.set(w.first, w.last, w.kind, w.owner, w.pid))
        })
    }

    /// F_SETLKW: tries until it works.
    fn wait(&self, w: &Wish) -> Res<bool> {
        let ticket = fresh_id();
        self.blocked.fetch_add(1, Ordering::SeqCst);
        let r = self.waiters.wait_int(None, || match self.attempt(w) {
            // Once more, now with `BLOCKED` locked: whoever unlocks afterwards finds our line in it.
            Try::By(_) => BLOCKED.with(|b| {
                b.retain(|x| x.ticket != ticket);
                match self.attempt(w) {
                    Try::By(by) if matches!(w.owner, Owner::Posix(_)) && would_deadlock(b, w.owner, by) => {
                        Some(Err(Errno::EDEADLK))
                    }
                    Try::By(by) => {
                        b.push(Blocked { ticket, owner: w.owner, by, on: self.id });
                        None
                    }
                    other => other.result(),
                }
            }),
            other => other.result(),
        });
        BLOCKED.with(|b| b.retain(|x| x.ticket != ticket));
        self.blocked.fetch_sub(1, Ordering::SeqCst);
        r.unwrap_or(Err(Errno::ERESTARTSYS))
    }

    /// flock(): takes, changes or gives up the lock of open file `me`. False if another one is in the way.
    fn try_flock(&self, me: u64, kind: Option<bool>) -> bool {
        let (done, gave_up) = self.held.with(|h| {
            let had = h.whole.iter().position(|w| w.0 == me);
            if let Some(i) = had
                && Some(h.whole[i].1) == kind
            {
                return (true, false);
            }
            // Changing the kind gives the old lock up first, so a failed change loses it. Linux does the same.
            had.map(|i| h.whole.swap_remove(i));
            let done = match kind {
                Some(exclusive) if h.whole.iter().any(|w| w.1 || exclusive) => false,
                Some(exclusive) => {
                    h.whole.push((me, exclusive));
                    true
                }
                None => true,
            };
            (done, had.is_some())
        });
        if gave_up {
            self.waiters.wake_all();
        }
        done
    }
}

impl Try {
    /// None if somebody is in the way.
    fn result(self) -> Option<Res<bool>> {
        match self {
            Try::Taken(weaker) => Some(Ok(weaker)),
            Try::NoRoom => Some(Err(Errno::ENOLCK)),
            Try::By(_) => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockCmd {
    Get,
    Set,
    SetWait,
}

/// Runs F_GETLK, F_SETLK or F_SETLKW for `start` and `len` as in `struct flock` with an absolute start.
/// `kind` is Some(true) for a write lock, Some(false) for a read lock and None to unlock.
/// Returns the lock in the way for `Get`, or for None one that `owner` has there itself.
pub(crate) fn record_lock(
    file: &Arc<dyn File>,
    cmd: LockCmd,
    kind: Option<bool>,
    start: i64,
    len: i64,
    owner: Owner,
    pid: u32,
) -> Res<Option<Range>> {
    let (first, last) = span(start, len).map_err(|e| match e {
        Span::Negative => Errno::EINVAL,
        Span::Overflow => Errno::EOVERFLOW,
    })?;
    if cmd != LockCmd::Get {
        let allowed = match kind {
            Some(true) => file.status().writable(),
            Some(false) => file.status().readable(),
            None => true,
        };
        if !allowed {
            return Err(Errno::EBADF);
        }
    }
    let Some(locks) = file.locks() else { return Ok(None) };
    let wish = Wish { first, last, kind, owner, pid };
    let weaker = match cmd {
        LockCmd::Get => {
            return Ok(locks.held.with(|h| match kind {
                Some(write) => h.ranges.conflict(first, last, write, owner),
                None => h.ranges.held(first, last, owner),
            }));
        }
        LockCmd::Set => locks.attempt(&wish).result().unwrap_or(Err(Errno::EAGAIN))?,
        LockCmd::SetWait => locks.wait(&wish)?,
    };
    if weaker {
        locks.weakened(owner);
    }
    Ok(None)
}

/// flock(): `kind` as above, for the whole file, owned by the open file.
pub(crate) fn flock(file: &Arc<dyn File>, kind: Option<bool>, wait: bool) -> Res<()> {
    let Some(locks) = file.locks() else { return Ok(()) };
    let me = file.status().id;
    if locks.try_flock(me, kind) {
        return Ok(());
    }
    if !wait {
        return Err(Errno::EAGAIN);
    }
    locks.waiters.wait_int(None, || locks.try_flock(me, kind).then_some(())).map_err(|_| Errno::ERESTARTSYS)
}

//! Byte-range arithmetic for record locks.
//!
//! Nothing here touches the kernel, so `tests/vfs-host` checks it on the host against a per-byte model.

use alloc::vec::Vec;

/// Highest lockable byte: a length of 0 in `struct flock` reaches up to here.
#[cfg(test)]
pub const MAX: u64 = i64::MAX as u64;

/// Who holds a lock. POSIX locks belong to a descriptor table, OFD locks to one open file description.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Owner {
    Posix(u64),
    Ofd(u64),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Range {
    pub start: u64,
    /// Inclusive.
    pub end: u64,
    pub write: bool,
    pub owner: Owner,
    /// Only reported by F_GETLK.
    pub pid: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Span {
    Negative,
    Overflow,
}

/// Turns an absolute start and a `l_len` into inclusive bounds.
pub fn span(start: i64, len: i64) -> Result<(u64, u64), Span> {
    let (first, last) = match len {
        0 => (start, i64::MAX),
        1.. => (start, start.checked_add(len - 1).ok_or(Span::Overflow)?),
        _ => (start.checked_add(len).ok_or(Span::Negative)?, start.checked_sub(1).ok_or(Span::Negative)?),
    };
    if first < 0 { Err(Span::Negative) } else { Ok((first as u64, last as u64)) }
}

/// The locks on one file. Those of one owner stand together, sorted by start; they never overlap and never touch
/// with the same kind. The owners come in the order of their first locks, as F_GETLK in Linux reports them.
pub struct Ranges(Vec<Range>);

impl Ranges {
    pub const fn new() -> Self {
        Ranges(Vec::new())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[cfg(test)]
    pub fn iter(&self) -> core::slice::Iter<'_, Range> {
        self.0.iter()
    }

    /// The first lock that keeps `owner` from locking `start..=end`.
    pub fn conflict(&self, start: u64, end: u64, write: bool, owner: Owner) -> Option<Range> {
        self.0.iter().find(|r| r.owner != owner && r.start <= end && start <= r.end && (r.write || write)).copied()
    }

    /// The first lock that `owner` has somewhere in `start..=end`.
    pub fn held(&self, start: u64, end: u64, owner: Owner) -> Option<Range> {
        self.0.iter().find(|r| r.owner == owner && r.start <= end && start <= r.end).copied()
    }

    /// Makes room for one call of `set`. False if there is no memory for it.
    pub fn reserve(&mut self) -> bool {
        self.0.try_reserve(3).is_ok()
    }

    /// Replaces whatever `owner` holds on `start..=end` with `kind` (None unlocks).
    /// Returns true if something got weaker, that is, if waiters should look again.
    pub fn set(&mut self, start: u64, end: u64, kind: Option<bool>, owner: Owner, pid: u32) -> bool {
        let mut weaker = false;
        let mut pieces = Vec::new();
        let home = self.0.iter().position(|r| r.owner == owner).unwrap_or(self.0.len());
        self.0.retain(|r| {
            if r.owner != owner || r.end < start || end < r.start {
                return true;
            }
            weaker |= kind.is_none_or(|write| r.write && !write);
            if r.start < start {
                pieces.push(Range { end: start - 1, ..*r });
            }
            if end < r.end {
                pieces.push(Range { start: end + 1, ..*r });
            }
            false
        });
        if let Some(write) = kind {
            let mut new = Range { start, end, write, owner, pid };
            let mut absorb = |r: &Range| {
                let same = r.owner == owner && r.write == write;
                if same && r.end.checked_add(1) == Some(new.start) {
                    new.start = r.start;
                    false
                } else if same && new.end.checked_add(1) == Some(r.start) {
                    new.end = r.end;
                    false
                } else {
                    true
                }
            };
            pieces.retain(&mut absorb);
            self.0.retain(&mut absorb);
            pieces.push(new);
        }
        for p in pieces {
            let before = self.0[home..].iter().take_while(|r| r.owner == owner && r.start < p.start).count();
            self.0.insert(home + before, p);
        }
        weaker
    }

    /// Forgets every lock of `owner`. Returns true if there was one.
    pub fn drop_owner(&mut self, owner: Owner) -> bool {
        let before = self.0.len();
        self.0.retain(|r| r.owner != owner);
        self.0.len() != before
    }
}

//! Descriptor tables and the per-process view of the tree.

use super::file::fresh_id;
use super::{File, MountNs, Place, mount};
use crate::errno::{Errno, Res};
use crate::mm::memcg::Charge;
use crate::proc;
use crate::sync::KCell;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicUsize, Ordering};

/// No process has more descriptors than this, whatever its limit says.
pub const MOST: usize = 1 << 20;

/// Which mounts a process sees, its root directory, working directory and umask.
#[derive(Clone)]
pub struct FsCtx {
    pub ns: Arc<MountNs>,
    pub root: Arc<Place>,
    pub cwd: Arc<Place>,
    pub umask: u32,
}

impl FsCtx {
    /// What PID 1 starts with.
    pub fn initial() -> FsCtx {
        let ns = mount::first();
        let root = ns.root();
        FsCtx { ns, cwd: root.clone(), root, umask: 0o022 }
    }

    /// The same places among mounts that nobody else sees.
    pub fn with_own_mounts(mut self) -> Res<FsCtx> {
        let ns = self.ns.copied(&mut [&mut self.root, &mut self.cwd])?;
        Ok(FsCtx { ns, ..self })
    }
}

#[derive(Clone)]
struct Open {
    file: Arc<dyn File>,
    cloexec: bool,
}

#[derive(Clone, Default)]
enum Slot {
    #[default]
    Free,
    /// Promised to a call that is still making the file. To programs it looks free, but nobody gets it.
    Kept,
    Open(Open),
}

impl Slot {
    fn open(&self) -> Option<&Open> {
        match self {
            Slot::Open(o) => Some(o),
            _ => None,
        }
    }
}

/// The descriptors of a process. Threads share one, as do processes made with CLONE_FILES; fork makes a copy.
///
/// Files are always dropped without holding the lock, because dropping one can wake or free other things.
pub struct FdTable {
    /// Owner of the record locks taken through this table.
    pub id: u64,
    /// The processes that use it. Others may hold an `Arc` for a moment, to look at it for /proc, and that
    /// must not keep files open.
    users: AtomicUsize,
    slots: KCell<Slots>,
}

/// The slots themselves, with what the group of the process pays for them.
#[derive(Default)]
struct Slots {
    v: Vec<Slot>,
    paid: Charge,
}

impl Deref for Slots {
    type Target = Vec<Slot>;
    fn deref(&self) -> &Vec<Slot> {
        &self.v
    }
}

impl DerefMut for Slots {
    fn deref_mut(&mut self) -> &mut Vec<Slot> {
        &mut self.v
    }
}

/// What a table costs before it has a slot.
const EMPTY: usize = 128;

impl Slots {
    /// Room for `n` slots in all.
    fn reserve(&mut self, n: usize) -> Res<()> {
        self.paid.cover(EMPTY + n * size_of::<Slot>())?;
        self.v.try_reserve(n.saturating_sub(self.v.len())).map_err(|_| Errno::ENOMEM)
    }
}

impl Drop for FdTable {
    fn drop(&mut self) {
        self.close_all();
    }
}

fn limit() -> usize {
    proc::current().rlimit(7).0.min(MOST as u64) as usize // RLIMIT_NOFILE
}

/// Keeps the lowest free slot from `min` on.
fn keep(slots: &mut Slots, min: usize, max: usize) -> Res<usize> {
    let fd = (min..slots.len()).find(|&i| matches!(slots[i], Slot::Free)).unwrap_or(slots.len().max(min));
    if fd >= max {
        return Err(Errno::EMFILE);
    }
    grow(slots, fd)?;
    slots[fd] = Slot::Kept;
    Ok(fd)
}

/// Makes `fd` a valid index.
fn grow(slots: &mut Slots, fd: usize) -> Res<()> {
    if slots.len() <= fd {
        slots.reserve(fd + 1)?;
        slots.resize_with(fd + 1, Slot::default);
    }
    Ok(())
}

/// A descriptor number that is ours but has no file yet. Free again if dropped.
pub struct Seat<'a> {
    table: &'a FdTable,
    fd: usize,
}

impl Seat<'_> {
    pub fn fill(self, file: Arc<dyn File>, cloexec: bool) -> i32 {
        self.table.slots.with(|s| s[self.fd] = Slot::Open(Open { file, cloexec }));
        let fd = self.fd as i32;
        core::mem::forget(self);
        fd
    }
}

impl Drop for Seat<'_> {
    fn drop(&mut self) {
        self.table.slots.with(|s| s[self.fd] = Slot::Free);
    }
}

impl FdTable {
    /// An empty table with one user.
    pub fn new() -> Arc<Self> {
        Self::with(Slots::default())
    }

    fn with(slots: Slots) -> Arc<Self> {
        Arc::new(FdTable { id: fresh_id(), users: AtomicUsize::new(1), slots: KCell::new(slots) })
    }

    /// Same files, new table with one user. Record locks stay with the old one.
    pub fn clone_for_fork(&self) -> Res<Arc<Self>> {
        let slots = self.slots.with(|s| -> Res<_> {
            let mut copy = Slots::default();
            copy.reserve(s.len())?;
            copy.extend(s.iter().map(|x| x.open().map_or(Slot::Free, |o| Slot::Open(o.clone()))));
            Ok(copy)
        })?;
        Ok(Self::with(slots))
    }

    /// One more process uses this table: clone with CLONE_FILES.
    pub fn enter(&self) {
        self.users.fetch_add(1, Ordering::Relaxed);
    }

    /// A process stops using this table. The last one closes everything, right here: before others learn that
    /// the process is gone, its files must be closed and its record locks free.
    pub fn leave(&self) {
        if self.users.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.close_all();
        }
    }

    /// True if another process uses it as well.
    pub fn is_shared(&self) -> bool {
        self.users.load(Ordering::Acquire) > 1
    }

    fn close_all(&self) {
        for fd in 0..self.len() {
            let _ = self.close(fd as i32);
        }
    }

    pub fn close_on_exec(&self) {
        let marked: Vec<usize> = self.slots.with(|s| (0..s.len()).filter(|&i| s[i].open().is_some_and(|x| x.cloexec)).collect());
        for fd in marked {
            let _ = self.close(fd as i32);
        }
    }

    pub fn get(&self, fd: i32) -> Res<Arc<dyn File>> {
        let fd = usize::try_from(fd).map_err(|_| Errno::EBADF)?;
        self.slots.with(|s| s.get(fd)?.open().map(|x| x.file.clone())).ok_or(Errno::EBADF)
    }

    /// Sets aside the lowest free descriptor from `min` on. For whoever makes a file: first the number, so that
    /// a full table does not leave a new file behind.
    pub fn reserve(&self, min: usize) -> Res<Seat<'_>> {
        let max = limit();
        let fd = self.slots.with(|s| keep(s, min, max))?;
        Ok(Seat { table: self, fd })
    }

    /// Puts a file into the lowest free descriptor.
    pub fn install(&self, file: Arc<dyn File>, cloexec: bool) -> Res<i32> {
        self.install_from(0, file, cloexec)
    }

    pub fn install_from(&self, min: usize, file: Arc<dyn File>, cloexec: bool) -> Res<i32> {
        Ok(self.reserve(min)?.fill(file, cloexec))
    }

    /// Installs both files or neither, for pipe().
    pub fn install_pair(&self, a: Arc<dyn File>, b: Arc<dyn File>, cloexec: bool) -> Res<(i32, i32)> {
        let (x, y) = (self.reserve(0)?, self.reserve(0)?);
        Ok((x.fill(a, cloexec), y.fill(b, cloexec)))
    }

    /// Puts a file into exactly `fd`, closing what was there: dup2.
    pub fn replace(&self, fd: i32, file: Arc<dyn File>, cloexec: bool) -> Res<()> {
        let max = limit();
        let at = usize::try_from(fd).ok().filter(|&f| f < max).ok_or(Errno::EBADF)?;
        let old = self.slots.with(|s| -> Res<_> {
            grow(s, at)?;
            if matches!(s[at], Slot::Kept) {
                return Err(Errno::EBUSY);
            }
            Ok(core::mem::replace(&mut s[at], Slot::Open(Open { file, cloexec })))
        })?;
        self.closed(old);
        Ok(())
    }

    pub fn close(&self, fd: i32) -> Res<()> {
        let at = usize::try_from(fd).map_err(|_| Errno::EBADF)?;
        let old = self.slots.with(|s| {
            let slot = s.get_mut(at).filter(|x| x.open().is_some())?;
            Some(core::mem::take(slot))
        });
        self.closed(old.ok_or(Errno::EBADF)?);
        Ok(())
    }

    /// POSIX: closing any descriptor of a file releases all record locks of the process on it.
    fn closed(&self, old: Slot) {
        if let Some(locks) = old.open().and_then(|o| o.file.locks()) {
            locks.drop_table(self.id);
        }
        drop(old);
    }

    pub fn cloexec(&self, fd: i32) -> Res<bool> {
        let fd = usize::try_from(fd).map_err(|_| Errno::EBADF)?;
        self.slots.with(|s| s.get(fd)?.open().map(|x| x.cloexec)).ok_or(Errno::EBADF)
    }

    pub fn set_cloexec(&self, fd: i32, on: bool) -> Res<()> {
        let fd = usize::try_from(fd).map_err(|_| Errno::EBADF)?;
        self.slots.with(|s| match s.get_mut(fd) {
            Some(Slot::Open(x)) => {
                x.cloexec = on;
                Ok(())
            }
            _ => Err(Errno::EBADF),
        })
    }

    /// Every open descriptor, for /proc.
    pub fn list(&self) -> Vec<(i32, Arc<dyn File>)> {
        self.slots.with(|s| s.iter().enumerate().filter_map(|(i, x)| Some((i as i32, x.open()?.file.clone()))).collect())
    }

    /// One more than the highest descriptor that was ever used.
    pub fn len(&self) -> usize {
        self.slots.with(|s| s.len())
    }
}

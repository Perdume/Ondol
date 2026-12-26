//! Disk file systems that are mounted. There is one for a partition, however often it is mounted.
//!
//! The mounts and the open files of a volume keep it. When the last of them is gone, `retire` brings
//! everything home and forgets it. That may sleep, so it happens at the end of the system call.
//!
//! Each disk with volumes has a task that commits what is old, and writes everything home when memory is
//! short. Nobody else waits for a disk because of memory.

use super::disk::{self, Counted, Kernel};
use super::{edit, tick};
use crate::drivers::Partition;
use crate::errno::{Errno, Res};
use crate::mm::frame;
use crate::sync::{KCell, Once, WaitQueue};
use crate::{arch, sched};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Bound, Deref};
use core::sync::atomic::{AtomicBool, Ordering};

pub(crate) type DiskFs = ondol_fs::Fs<Kernel, Counted>;

pub(crate) struct Volume {
    pub part: Partition,
    /// Never written to.
    pub read_only: bool,
    /// The task that writes for others has a reference, which does not keep the volume.
    tended: AtomicBool,
    /// Nobody uses it any more, and it is about to go.
    leaving: AtomicBool,
    fs: DiskFs,
}

impl Deref for Volume {
    type Target = DiskFs;
    fn deref(&self) -> &DiskFs {
        &self.fs
    }
}

/// The one with the root directory stays for good, and is found without counting who uses it.
static ROOT: Once<Volume> = Once::new();
static OTHERS: KCell<BTreeMap<u32, Arc<Volume>>> = KCell::new(BTreeMap::new());
/// Somebody has let go of a volume who may have been the last.
static LOOK: AtomicBool = AtomicBool::new(false);
/// Wakes those who wait for a volume to go.
static GONE: WaitQueue = WaitQueue::new();

/// Keeps a volume.
pub(crate) struct Handle(Option<Arc<Volume>>);

impl Deref for Handle {
    type Target = Volume;
    fn deref(&self) -> &Volume {
        match &self.0 {
            Some(v) => v,
            None => &ROOT,
        }
    }
}

impl Clone for Handle {
    fn clone(&self) -> Self {
        Handle(self.0.clone())
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if let Some(v) = self.0.take() {
            let last = Arc::strong_count(&v) <= 2 + v.tended.load(Ordering::Relaxed) as usize;
            drop(v);
            if last {
                LOOK.store(true, Ordering::Release);
            }
        }
    }
}

/// The volume with this number, which is that of its partition.
pub(crate) fn volume(number: u32) -> Res<Handle> {
    if number == root().part.minor {
        return Ok(Handle(None));
    }
    OTHERS.with(|o| o.get(&number).cloned()).map(|v| Handle(Some(v))).ok_or(Errno::ENOENT)
}

pub(crate) fn root() -> &'static Volume {
    &ROOT
}

fn next(after: Option<u32>) -> Option<(u32, Handle)> {
    let from = after.map_or(Bound::Unbounded, Bound::Excluded);
    OTHERS.with(|o| o.range((from, Bound::Unbounded)).next().map(|(n, v)| (*n, Handle(Some(v.clone())))))
}

/// All of them, the one with the root directory first. Takes nothing from the heap.
pub(crate) fn volumes() -> impl Iterator<Item = Handle> {
    let others = core::iter::successors(next(None), |(n, _)| next(Some(*n)));
    core::iter::once(Handle(None)).chain(others.map(|(_, v)| v))
}

fn open(part: Partition, read_only: bool) -> Res<Volume> {
    let limits = ondol_fs::Limits { cache_pages: frame::total_pages() / 8 };
    let read_only = read_only || part.is_read_only();
    let how = if read_only { DiskFs::mount_read_only } else { DiskFs::mount };
    let (fs, report) = how(Counted::new(part), limits)?;
    kprintln!("vfs: {part} mounted{}, {report:?}", if read_only { " for reading only" } else { "" });
    tend(part.disk());
    Ok(Volume { part, read_only, tended: AtomicBool::new(false), leaving: AtomicBool::new(false), fs })
}

/// Sees to it that there is a task for this disk.
fn tend(disk: u32) {
    /// Disks that have one, and those of them whose task has not begun.
    static TENDED: KCell<(u32, u32)> = KCell::new((0, 0));
    let bit = 1 << disk;
    let is_new = TENDED.with(|t| {
        let is_new = t.0 & bit == 0;
        *t = (t.0 | bit, if is_new { t.1 | bit } else { t.1 });
        is_new
    });
    if !is_new {
        return;
    }
    sched::spawn_kernel(|| {
        let disk = TENDED.with(|t| {
            let disk = t.1.trailing_zeros();
            t.1 &= !(1 << disk);
            disk
        });
        loop {
            let all = disk::wait_for_work(disk, arch::now_ns() + 1_000_000_000);
            each_on(disk, |v| {
                if let Err(e) = if all { v.checkpoint() } else { v.maintain() } {
                    kprintln!("vfs: background commit on {} failed: errno {}", v.part, e.0);
                }
            });
            if all {
                disk::finished(disk);
            }
            tick();
            sched::breathe();
        }
    });
}

/// Calls `f` for the volumes on a disk, without keeping them.
fn each_on(disk: u32, f: impl Fn(&Volume)) {
    if root().part.disk() == disk {
        f(root());
    }
    let mut after = Bound::Unbounded;
    while let Some(v) = OTHERS.with(|o| {
        let v = o.range((after, Bound::Unbounded)).map(|(_, v)| v).find(|v| v.part.disk() == disk)?;
        v.tended.store(true, Ordering::Relaxed);
        Some(v.clone())
    }) {
        after = Bound::Excluded(v.part.minor);
        f(&v);
        // Both at once for `retire`, and what is no longer in the list goes outside the lock.
        let last = OTHERS.with(|_| {
            v.tended.store(false, Ordering::Relaxed);
            if Arc::strong_count(&v) > 1 { drop(v); None } else { Some(v) }
        });
        drop(last);
    }
}

/// Panics if the disk cannot be mounted: there is nothing to run without it.
pub(super) fn open_root(part: Partition, read_only: bool) {
    match open(part, read_only) {
        Ok(v) => ROOT.set(v),
        Err(e) => panic!("cannot mount the root file system: errno {}", e.0),
    }
}

/// For `mount`, which has the tree locked, so that nobody else comes to the same idea.
pub(super) fn open_volume(part: Partition, read_only: bool) -> Res<Handle> {
    if let Ok(v) = volume(part.minor).and_then(|v| if v.leaving.load(Ordering::Relaxed) { Err(Errno::EBUSY) } else { Ok(v) }) {
        // Whoever wants to write cannot do that with what others have mounted for reading.
        return if v.read_only && !read_only { Err(Errno::EBUSY) } else { Ok(v) };
    }
    if volumes().any(|v| v.part.overlaps(&part)) {
        return Err(Errno::EBUSY);
    }
    let v = Arc::new(open(part, read_only)?);
    OTHERS.with(|o| o.insert(part.minor, v.clone()));
    Ok(Handle(Some(v)))
}

/// Is somebody using a part of the disk that this one overlaps with?
pub(crate) fn is_mounted(part: &Partition) -> bool {
    volumes().any(|v| v.part.overlaps(part))
}

/// May there be something for `retire` to do?
pub(super) fn may_retire() -> bool {
    LOOK.load(Ordering::Acquire)
}

/// Unmounts what nobody uses any more. The caller must not have the tree of names locked.
pub(super) fn retire() {
    while LOOK.swap(false, Ordering::AcqRel) {
        // Whoever finds a volume without holding on to it has this lock. So once nobody has one, nobody
        // can get it any more, except those who go through all of them, and those come here afterwards.
        let tree = edit();
        let idle = |v: &&Arc<Volume>| {
            Arc::strong_count(v) == 1 + v.tended.load(Ordering::Relaxed) as usize && !v.leaving.swap(true, Ordering::Relaxed)
        };
        let idle: Vec<_> = OTHERS.with(|o| o.values().filter(idle).cloned().collect());
        drop(tree);
        for v in idle {
            if let Err(e) = v.unmount() {
                kprintln!("vfs: cannot unmount {}: errno {}", v.part, e.0);
            }
            let gone = OTHERS.with(|o| o.remove(&v.part.minor));
            GONE.wake_all();
            drop((gone, v));
        }
    }
}

/// Waits until nothing on this disk is about to go. The caller must not have the tree of names locked.
pub(super) fn wait_for_leaving(part: &Partition) {
    let leaves = |v: &Arc<Volume>| v.part.overlaps(part) && v.leaving.load(Ordering::Relaxed);
    GONE.wait(|| (!OTHERS.with(|o| o.values().any(leaves))).then_some(()));
}

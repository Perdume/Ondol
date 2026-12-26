//! Virtual file system: names, open files, descriptor tables, devices, /proc and poll.
//!
//! Locks, from the outside in: a file's position, `Inode::wlock`, the tree of names (`names`, `change`,
//! `edit`), and then whatever the disk file system takes for itself. Nobody touches user memory while
//! holding the tree: a page fault may take long. The first two are fine, no page fault takes them.
//! The spinlocks and the rules of the page index are in docs/PAGECACHE.md.

pub mod abi;
mod block;
mod cgroup;
mod channel;
mod dev;
mod disk;
pub mod epoll;
pub mod events;
mod fdtable;
mod file;
mod index;
mod inode;
mod lock;
mod memfile;
mod mount;
mod nsfile;
mod ops;
mod overlay;
mod path;
mod place;
pub mod poll;
mod proc;
mod ranges;
mod runs;
mod share;
mod tmpfs;
mod tree;
mod volume;

pub use fdtable::{FdTable, FsCtx};
pub use file::{File, Status};
pub use inode::{Exe, Inode, MapKind, Stat};
pub use file::open_console;
pub use mount::MountNs;
pub use nsfile::setns;
pub use overlay::provide;
pub(crate) use overlay::{Layers, Paths};
pub use path::open_program;
pub use place::Place;
pub use share::now as questions;

pub(crate) use block::disk_of;
pub(crate) use file::{Entry, Opening, access_of, find_or_create, group_for, make, open_node};
pub(crate) use inode::{Node, stat_node, without_set_id};
pub(crate) use lock::{LockCmd, Locks, flock, record_lock};
pub(crate) use mount::{DISK_FS, NOEXEC, RDONLY, check_ours, check_uncovered, is_handed_in, Request, mount, pivot_root, unmount};
pub(crate) use path::{Base, Found, Last, PATH_MAX, Target, Want, may, may_add, may_change_dir, walk};
pub(crate) use place::Spot;
pub(crate) use ranges::Owner;
pub(crate) use volume::{Handle, is_mounted, volume, volumes};

use crate::errno::{Errno, Res};
use crate::mm::frame;
use crate::mm::reclaim::NoFs;
use crate::sync::{KCell, ReadGuard, SleepMutex, SleepRw, WriteGuard};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

pub(crate) use ondol_fs::Ino;

impl From<ondol_fs::Errno> for Errno {
    fn from(e: ondol_fs::Errno) -> Errno {
        Errno(e.0)
    }
}

/// Shows that the tree of names is locked: it stands still, and the number of a file that was found
/// in it is not given to another one. Its methods are in `ops`.
pub(crate) struct Names {
    /// The volume on which whoever has the lock alone has changed names, or `NONE`.
    changed: AtomicU32,
    /// What is mounted on a file, in any namespace.
    covered: BTreeMap<Node, Vec<Arc<mount::Mount>>>,
    /// Whoever has the lock alone is taking away a file on which something is mounted.
    uncovers: AtomicBool,
}

const NONE: u32 = u32::MAX;

static NAMES: SleepRw<Names> =
    SleepRw::new(Names { changed: AtomicU32::new(NONE), covered: BTreeMap::new(), uncovers: AtomicBool::new(false) });

/// A lock of the file system, held. Whoever is short of memory now must not look for it in the page
/// cache, which would take the same locks (`mm::reclaim::NoFs`).
pub(crate) struct Held<G> {
    guard: G,
    _rule: NoFs,
}

impl<G> Held<G> {
    fn new(guard: G) -> Held<G> {
        Held { guard, _rule: NoFs::enter() }
    }
}

impl<G: Deref> Deref for Held<G> {
    type Target = G::Target;
    fn deref(&self) -> &G::Target {
        &self.guard
    }
}

impl<G: DerefMut> DerefMut for Held<G> {
    fn deref_mut(&mut self) -> &mut G::Target {
        &mut self.guard
    }
}

/// Locks the tree for looking at it, together with others. Must not be called again by who has it.
pub(crate) fn names() -> Held<ReadGuard<'static, Names>> {
    Held::new(NAMES.read())
}

/// Locks the tree for changing attributes, which need not be on the disk soon.
pub(crate) fn edit() -> Held<WriteGuard<'static, Names>> {
    Held::new(NAMES.write())
}

/// Locks the tree and lets `f` change names in it, those of one volume at most. Returns once the change is on
/// the disk; the tree is free for others while we wait for that. If `f` fails, it must not have changed anything.
pub(crate) fn change<R>(f: impl FnOnce(&Names) -> Res<R>) -> Res<R> {
    let mut tree = edit();
    tree.changed.store(NONE, Ordering::Relaxed);
    tree.uncovers.store(false, Ordering::Relaxed);
    let r = f(&tree)?;
    let changed = tree.changed.load(Ordering::Relaxed);
    let volume = if changed == NONE { None } else { Some(volume(changed)?) };
    let ticket = volume.as_ref().map(|v| v.ticket());
    let rest = tree.uncovers.load(Ordering::Relaxed).then(|| mount::take_lost(&mut tree));
    drop(tree);
    drop(rest);
    if let (Some(v), Some(t)) = (volume, ticket) {
        v.settle(t)?;
    }
    Ok(r)
}

/// Inodes whose last `Arc<Inode>` is gone but which the file system still counts as open.
/// Dropping an `Arc<Inode>` must not sleep, so the close happens at the end of the system call.
static CLOSING: KCell<Closing> = KCell::new(Closing { queue: Vec::new(), live: 0 });
struct Closing {
    queue: Vec<(Handle, Ino)>,
    /// Inodes that will need a slot in `queue`. The room is reserved when they are opened.
    live: usize,
}

/// Those in the queue and the one being closed, and namespaces whose mounts are still there.
static UNCLOSED: AtomicUsize = AtomicUsize::new(0);

impl Closing {
    /// Keeps room for one more inode.
    fn expect(&mut self) {
        self.live += 1;
        self.queue.reserve(self.live);
    }

    fn push(&mut self, on: Handle, ino: Ino) {
        self.live -= 1;
        self.queue.push((on, ino));
        UNCLOSED.fetch_add(1, Ordering::Release);
    }
}

/// Mounts the root file system, /proc, /sys and /dev/pts.
pub fn init() {
    let (part, read_only) = crate::drivers::root_disk();
    volume::open_root(part, read_only);
    // Half of what the file system may cache: what the indexes hold it cannot throw out.
    index::set_limit((frame::total_pages() / 16).min(4096));
    tree::init();
    if let Err(e) = mount::mount_at_boot() {
        kprintln!("vfs: cannot mount /proc, /sys and /dev/pts: errno {}", e.0);
    }
}

/// Called at the end of every system call: finishes delayed closes so that space of deleted files returns at
/// once, and unmounts what is no longer used.
pub fn tick() {
    if UNCLOSED.load(Ordering::Acquire) != 0 {
        finish();
    }
    if overlay::is_crowded() {
        overlay::tidy();
        return tick();
    }
    if share::is_crowded() {
        share::tidy();
    }
    share::settle();
    if volume::may_retire() {
        volume::retire();
    }
}

fn finish() {
    static ONE: SleepMutex<()> = SleepMutex::new(());
    // Another CPU may be closing what this call has let go of. Then wait for it here.
    let _one = ONE.lock();
    while let Some((on, ino)) = CLOSING.with(|c| c.queue.pop()) {
        if let Err(e) = on.close(ino) {
            kprintln!("vfs: closing inode {ino} of {} failed: errno {}", on.part, e.0);
        }
        UNCLOSED.fetch_sub(1, Ordering::Release);
    }
    // Its files may go with a mount, but none that is on the disk and has to be closed: those are only kept
    // by the places where something is mounted.
    if mount::end_one() {
        drop(_one);
        tick();
    }
}

/// Gives clean cached pages back to the frame allocator. If there are not enough, the disks are told to
/// make more of them clean, which `wait_for_home` waits for.
pub fn shrink(pages: usize) -> usize {
    let mut freed = index::release(pages).1;
    for v in volumes() {
        if freed < pages {
            let (n, more) = v.give_back(pages - freed);
            freed += n;
            if more && freed < pages {
                disk::want_home(v.part.disk());
            }
        }
    }
    freed
}

/// Waits for what `shrink` has asked of the disks, unless they are too slow. True if it is worth another try.
pub fn wait_for_home() -> bool {
    disk::wait_for_home()
}

/// Pages in the page cache.
pub fn cached_pages() -> usize {
    volumes().map(|v| v.cached_pages()).sum()
}

/// Commits everything and leaves the disks checkpointed. Later changes fail with EROFS.
pub fn shutdown() {
    for v in volumes() {
        if let Err(e) = v.unmount() {
            kprintln!("vfs: cannot unmount {}: errno {}", v.part, e.0);
        }
    }
}

pub fn sync_all() -> Res<()> {
    for v in volumes() {
        v.sync()?;
    }
    Ok(())
}

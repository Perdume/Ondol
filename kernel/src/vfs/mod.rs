//! Virtual file system: names, open files, descriptor tables, devices, /proc and poll.
//!
//! Locks, from the outside in: a file's position, `Inode::wlock`, the tree of names (`names`, `change`,
//! `edit`), and then whatever the disk file system takes for itself. Nobody touches user memory while
//! holding the tree: a page fault may take long. The first two are fine, no page fault takes them.
//! The spinlocks and the rules of the page index are in docs/PAGECACHE.md.

pub mod abi;
mod dev;
mod disk;
pub mod epoll;
pub mod events;
mod fdtable;
mod file;
mod index;
mod inode;
mod lock;
mod mount;
mod ops;
mod path;
mod place;
pub mod poll;
mod proc;
mod ranges;
mod runs;
mod tmpfs;
mod tree;

pub use fdtable::{FdTable, FsCtx};
pub use file::{File, Status};
pub use inode::{Exe, Inode, MapKind, Stat};
pub use file::open_console;
pub use mount::MountNs;
pub use path::open_program;
pub use place::Place;

pub(crate) use file::{Entry, Opening, access_of, find_or_create, group_for, make, open_node};
pub(crate) use inode::{Node, stat_node, without_set_id};
pub(crate) use lock::{LockCmd, Locks, flock, record_lock};
pub(crate) use mount::{NOEXEC, RDONLY, check_uncovered, Request, mount, pivot_root, unmount};
pub(crate) use path::{Base, Found, Last, PATH_MAX, Target, Want, may, may_add, may_change_dir, walk};
pub(crate) use place::Spot;
pub(crate) use ranges::Owner;

use crate::errno::{Errno, Res};
use crate::mm::frame;
use crate::sync::{KCell, Once, ReadGuard, SleepMutex, SleepRw, WriteGuard};
use crate::{arch, sched};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub(crate) type DiskFs = ondol_fs::Fs<disk::Kernel, disk::Counted>;
pub(crate) use ondol_fs::Ino;

impl From<ondol_fs::Errno> for Errno {
    fn from(e: ondol_fs::Errno) -> Errno {
        Errno(e.0)
    }
}

static DISK: Once<DiskFs> = Once::new();

/// The disk file system. It locks for itself, and most calls may sleep.
pub(crate) fn disk() -> &'static DiskFs {
    &DISK
}

/// Shows that the tree of names is locked: it stands still, and the number of a file that was found
/// in it is not given to another one. Its methods are in `ops`.
pub(crate) struct Names {
    /// Whoever has the lock alone has changed names on the disk.
    changed: AtomicBool,
    /// What is mounted on a file, in any namespace.
    covered: BTreeMap<Node, Vec<Arc<mount::Mount>>>,
    /// Whoever has the lock alone is taking away a file on which something is mounted.
    uncovers: AtomicBool,
}

static NAMES: SleepRw<Names> =
    SleepRw::new(Names { changed: AtomicBool::new(false), covered: BTreeMap::new(), uncovers: AtomicBool::new(false) });

/// Locks the tree for looking at it, together with others. Must not be called again by who has it.
pub(crate) fn names() -> ReadGuard<'static, Names> {
    NAMES.read()
}

/// Locks the tree for changing attributes, which need not be on the disk soon.
pub(crate) fn edit() -> WriteGuard<'static, Names> {
    NAMES.write()
}

/// Locks the tree and lets `f` change names in it. Returns once the change is on the disk; the tree is
/// free for others while we wait for that. If `f` fails, it must not have changed anything.
pub(crate) fn change<R>(f: impl FnOnce(&Names) -> Res<R>) -> Res<R> {
    let mut tree = NAMES.write();
    tree.changed.store(false, Ordering::Relaxed);
    tree.uncovers.store(false, Ordering::Relaxed);
    let r = f(&tree)?;
    let ticket = tree.changed.load(Ordering::Relaxed).then(|| disk().ticket());
    let rest = tree.uncovers.load(Ordering::Relaxed).then(|| mount::take_lost(&mut tree));
    drop(tree);
    drop(rest);
    if let Some(t) = ticket {
        disk().settle(t)?;
    }
    Ok(r)
}

/// Inodes whose last `Arc<Inode>` is gone but which the file system still counts as open.
/// Dropping an `Arc<Inode>` must not sleep, so the close happens at the end of the system call.
static CLOSING: KCell<Closing> = KCell::new(Closing { queue: Vec::new(), live: 0 });
struct Closing {
    queue: Vec<Ino>,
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

    fn push(&mut self, ino: Ino) {
        self.live -= 1;
        self.queue.push(ino);
        UNCLOSED.fetch_add(1, Ordering::Release);
    }
}

/// Mounts the root file system, /proc, /sys and /dev/pts. Panics if the disk cannot be mounted: there is nothing to run without it.
pub fn init() {
    let limits = ondol_fs::Limits { cache_pages: frame::total_pages() / 8 };
    match DiskFs::mount(disk::Counted(crate::drivers::root_disk()), limits) {
        Ok((fs, report)) => {
            kprintln!("vfs: root mounted, {report:?}");
            DISK.set(fs);
        }
        Err(e) => panic!("cannot mount the root file system: errno {}", e.0),
    }
    // Half of what the file system may cache: what the indexes hold it cannot throw out.
    index::set_limit((frame::total_pages() / 16).min(4096));
    tree::init();
    if let Err(e) = mount::mount_at_boot() {
        kprintln!("vfs: cannot mount /proc, /sys and /dev/pts: errno {}", e.0);
    }
    sched::spawn_kernel(|| {
        loop {
            disk::wait_for_work(arch::now_ns() + 1_000_000_000);
            tick();
            if let Err(e) = disk().maintain() {
                kprintln!("vfs: background commit failed: errno {}", e.0);
            }
        }
    });
}

/// Called at the end of every system call: finishes delayed closes so that space of deleted files returns at once.
pub fn tick() {
    static ONE: SleepMutex<()> = SleepMutex::new(());
    if UNCLOSED.load(Ordering::Acquire) == 0 {
        return;
    }
    // Another CPU may be closing what this call has let go of. Then wait for it here.
    let _one = ONE.lock();
    while let Some(ino) = CLOSING.with(|c| c.queue.pop()) {
        if let Err(e) = disk().close(ino) {
            kprintln!("vfs: closing inode {ino} failed: errno {}", e.0);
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

/// Gives clean cached pages back to the frame allocator.
pub fn shrink(pages: usize) -> usize {
    index::release(pages);
    disk().shrink(pages)
}

/// Commits everything and leaves the disk checkpointed. Later changes fail with EROFS.
pub fn shutdown() {
    if let Err(e) = disk().unmount() {
        kprintln!("vfs: unmount failed: errno {}", e.0);
    }
}

pub fn sync_all() -> Res<()> {
    Ok(disk().sync()?)
}

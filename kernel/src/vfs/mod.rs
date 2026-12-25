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
mod path;
pub mod poll;
mod proc;
mod ranges;
mod runs;
mod tree;

pub use fdtable::{FdTable, FsCtx};
pub use file::{File, Status};
pub use inode::{Exe, Inode, MapKind, Stat};
pub use file::open_console;
pub use path::open_program;

pub(crate) use file::{Opening, access_of, find_or_create, group_for, make, open_node};
pub(crate) use inode::{Node, inode_of, note_name, stat_node, without_set_id};
pub(crate) use lock::{LockCmd, Locks, flock, record_lock};
pub(crate) use path::{Base, Found, Last, PATH_MAX, Target, Want, dir_path, may, may_change_dir, mount, unmount, walk};
pub(crate) use proc::kind as pseudo_fs;
pub(crate) use ranges::Owner;

use crate::errno::{Errno, Res};
use crate::mm::frame;
use crate::sync::{KCell, Once, ReadGuard, SleepMutex, SleepRw, WriteGuard};
use crate::{arch, sched};
use alloc::vec::Vec;
use core::ops::Deref;
use core::sync::atomic::{AtomicUsize, Ordering};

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
/// in it is not given to another one. Gives access to the disk file system.
pub(crate) struct Names(());

static NAMES: SleepRw<Names> = SleepRw::new(Names(()));

impl Deref for Names {
    type Target = DiskFs;
    fn deref(&self) -> &DiskFs {
        disk()
    }
}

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
    let tree = NAMES.write();
    let r = f(&tree)?;
    let ticket = tree.ticket();
    drop(tree);
    disk().settle(ticket)?;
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

/// Those in the queue and the one being closed.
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
    if let Err(e) = path::mount_at_boot() {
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

//! Types shared with the callers.

/// Bytes in a block, a page and a cache frame.
pub const BLOCK: usize = 4096;

/// Number of an inode. 0 means none.
pub type Ino = u32;

/// The root directory.
pub const ROOT: Ino = 1;

/// Longest file name in bytes.
pub const NAME_MAX: usize = 255;

/// Longest symbolic link target in bytes.
pub const LINK_MAX: usize = 4095;

/// A Linux error number.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Errno(pub i32);

#[allow(missing_docs)]
impl Errno {
    pub const ENOENT: Errno = Errno(2);
    pub const EIO: Errno = Errno(5);
    pub const ENXIO: Errno = Errno(6);
    pub const ENOMEM: Errno = Errno(12);
    pub const EEXIST: Errno = Errno(17);
    pub const ENOTDIR: Errno = Errno(20);
    pub const EISDIR: Errno = Errno(21);
    pub const EINVAL: Errno = Errno(22);
    pub const EFBIG: Errno = Errno(27);
    pub const ENOSPC: Errno = Errno(28);
    pub const EROFS: Errno = Errno(30);
    pub const EMLINK: Errno = Errno(31);
    pub const ENAMETOOLONG: Errno = Errno(36);
    pub const ENOTEMPTY: Errno = Errno(39);
    pub const EPERM: Errno = Errno(1);
}

/// Result of a filesystem call.
pub type Res<T = ()> = Result<T, Errno>;

/// The disk could not do what was asked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Io;

impl From<Io> for Errno {
    fn from(_: Io) -> Errno {
        Errno::EIO
    }
}

/// A reference to one 4096-byte page, aligned to 4096 bytes. `Clone` adds a reference and
/// `Drop` removes one.
///
/// Pages of file contents may be mapped into programs that read and write them at any moment, on
/// any core. The filesystem therefore only ever copies those, with the three `copy` functions.
pub trait Page: Clone + Send + Sync + 'static {
    /// A new page of zeros, or `None` when memory is short. Must not sleep.
    fn zeroed() -> Option<Self>;
    /// The contents of a page that no program can see.
    fn bytes(&self) -> &[u8; BLOCK];
    /// The contents, writable through a shared reference.
    ///
    /// # Safety
    /// No other reference to the contents may be in use while the result is.
    #[allow(clippy::mut_from_ref)]
    unsafe fn bytes_mut(&self) -> &mut [u8; BLOCK];
    /// Overwrites the bytes from `at` on. Others may be reading or writing them, and `from` may
    /// be in this very page or change meanwhile. Each byte of it is read once.
    fn copy_in(&self, at: usize, from: &[u8]);
    /// Reads the bytes from `at` on, while others may be writing them.
    fn copy_out(&self, at: usize, to: &mut [u8]);
    /// Overwrites the whole page with another, which others may be writing.
    fn copy_from(&self, from: &Self);
    /// How many references exist, this one included.
    fn refs(&self) -> u32;
}

/// Keeps a value for one task at a time.
pub trait Lock<T>: Send + Sync {
    /// Access to the value until it is dropped.
    type Guard<'a>: core::ops::DerefMut<Target = T>
    where
        Self: 'a,
        T: 'a;
    /// Puts a value in.
    fn new(value: T) -> Self;
    /// Waits for the turn. It is never long: nobody holds it while waiting for the disk.
    fn lock(&self) -> Self::Guard<'_>;
}

/// Something that happens again and again, and can be waited for without missing it.
pub trait Event: Send + Sync {
    /// One that has not happened yet.
    fn new() -> Self;
    /// How often it has happened.
    fn seen(&self) -> u64;
    /// Sleeps until it has happened more often than `seen`. May return early.
    fn wait(&self, seen: u64);
    /// Makes it happen.
    fn raise(&self);
}

/// What the filesystem needs from the system it runs in.
pub trait Host: Sized + 'static {
    /// Memory.
    type Page: Page;
    /// Mutual exclusion between tasks.
    type Lock<T: Send + 'static>: Lock<T>;
    /// Sleeping and waking.
    type Event: Event;
    /// Nanoseconds since 1970.
    fn now() -> i64;
    /// Asks for [`Fs::maintain`](crate::Fs::maintain) to be called soon. Doing nothing is safe.
    fn nudge();
}

/// A disk of 4096-byte blocks. Calls return when the transfer has finished, and several may be
/// going on at a time, but never two that write to the same block. A block may be written while
/// it is read. Whatever that read gets is not used.
///
/// A finished write may still be lost or torn by a power cut until a `flush` that was called
/// after it has returned. A 512-byte sector is never torn.
pub trait Disk<P>: Send + Sync {
    /// Number of blocks.
    fn blocks(&self) -> u64;
    /// Fills `pages` from the consecutive blocks starting at `at`.
    fn read(&self, at: u64, pages: &[P]) -> Result<(), Io>;
    /// Writes each page to its block, in any order.
    fn write(&self, pages: &[(u64, P)]) -> Result<(), Io>;
    /// Makes every write that has finished before permanent.
    fn flush(&self) -> Result<(), Io>;
}

/// How much memory to use.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Pages the cache may hold before it drops old ones. What cannot be dropped yet, because it
    /// is not home or a program has it mapped, may add to this.
    pub cache_pages: usize,
}

/// Stands for all changes made up to some moment. See [`Fs::ticket`](crate::Fs::ticket).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Ticket(pub(crate) u64);

/// What `stat` reports. Times are nanoseconds since 1970.
#[allow(missing_docs)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Attr {
    pub ino: Ino,
    /// Linux `st_mode`, type bits included.
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    /// Linux `dev_t` of a device node, as given to `create`.
    pub rdev: u32,
    pub size: u64,
    /// In 512-byte units, like `st_blocks`.
    pub blocks: u64,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    /// Goes up each time the inode number is used for a new file.
    pub generation: u32,
    /// A directory that hides those of the same name below it, for whoever lays several trees over each other.
    pub opaque: bool,
}

/// Changes for [`Fs::set_attr`](crate::Fs::set_attr). `None` leaves a field alone.
#[allow(missing_docs)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SetAttr {
    /// Permission bits. The type bits are ignored.
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    pub opaque: Option<bool>,
}

/// What `statfs` reports, in blocks and inodes.
#[allow(missing_docs)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct StatFs {
    pub blocks: u64,
    pub free_blocks: u64,
    pub inodes: u64,
    pub free_inodes: u64,
}

/// `rename` must not replace an existing name.
pub const RENAME_NOREPLACE: u32 = 1;
/// `rename` swaps the two names.
pub const RENAME_EXCHANGE: u32 = 2;

/// The bit in the mode on the disk that says [`Attr::opaque`]. Linux has none there.
pub(crate) const OPAQUE: u32 = 1 << 16;

/// Type bits of a mode.
pub const S_IFMT: u32 = 0o170000;
/// Directory.
pub const S_IFDIR: u32 = 0o040000;
/// Regular file.
pub const S_IFREG: u32 = 0o100000;
/// Symbolic link.
pub const S_IFLNK: u32 = 0o120000;
/// Character device.
pub const S_IFCHR: u32 = 0o020000;
/// Block device.
pub const S_IFBLK: u32 = 0o060000;
/// Named pipe.
pub const S_IFIFO: u32 = 0o010000;
/// Socket.
pub const S_IFSOCK: u32 = 0o140000;

/// The `d_type` value for a mode.
pub const fn dt(mode: u32) -> u8 {
    ((mode & S_IFMT) >> 12) as u8
}
/// `d_type` of a directory.
pub const DT_DIR: u8 = dt(S_IFDIR);
/// `d_type` of a regular file.
pub const DT_REG: u8 = dt(S_IFREG);
/// `d_type` of a symbolic link.
pub const DT_LNK: u8 = dt(S_IFLNK);

/// Called by [`Fs::readdir`](crate::Fs::readdir) for each entry with its name, inode, `DT_*`
/// type and the cookie that continues after it. Returning false stops before this entry.
pub type Entry<'a> = dyn FnMut(&[u8], Ino, u8, u64) -> bool + 'a;

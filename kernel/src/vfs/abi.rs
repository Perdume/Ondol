//! Linux x86_64 numbers that user programs pass to the file system calls.

pub const O_ACCMODE: u32 = 3;
pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_CREAT: u32 = 0o100;
pub const O_EXCL: u32 = 0o200;
pub const O_NOCTTY: u32 = 0o400;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;
pub const O_NONBLOCK: u32 = 0o4000;
pub const O_DSYNC: u32 = 0o10000;
pub const O_ASYNC: u32 = 0o20000;
pub const O_DIRECT: u32 = 0o40000;
pub const O_LARGEFILE: u32 = 0o100000;
pub const O_DIRECTORY: u32 = 0o200000;
pub const O_NOFOLLOW: u32 = 0o400000;
pub const O_NOATIME: u32 = 0o1000000;
pub const O_CLOEXEC: u32 = 0o2000000;
pub const O_SYNC: u32 = 0o4010000;
pub const O_PATH: u32 = 0o10000000;
/// The bit that is new in O_TMPFILE; the full flag also contains O_DIRECTORY.
pub const O_TMPFILE_BIT: u32 = 0o20000000;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFSOCK: u32 = 0o140000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFIFO: u32 = 0o010000;
pub const S_ISVTX: u32 = 0o1000;
pub const S_ISGID: u32 = 0o2000;

pub const AT_FDCWD: i32 = -100;
pub const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
/// Same value as AT_REMOVEDIR; which one it is depends on the call.
pub const AT_EACCESS: u32 = 0x200;
pub const AT_REMOVEDIR: u32 = 0x200;
pub const AT_SYMLINK_FOLLOW: u32 = 0x400;
pub const AT_NO_AUTOMOUNT: u32 = 0x800;
pub const AT_EMPTY_PATH: u32 = 0x1000;
pub const AT_STATX_SYNC_TYPE: u32 = 0x6000;

pub const SEEK_SET: u32 = 0;
pub const SEEK_CUR: u32 = 1;
pub const SEEK_END: u32 = 2;
pub const SEEK_DATA: u32 = 3;
pub const SEEK_HOLE: u32 = 4;

pub const POLLIN: u32 = 0x1;
pub const POLLPRI: u32 = 0x2;
pub const POLLOUT: u32 = 0x4;
pub const POLLERR: u32 = 0x8;
pub const POLLHUP: u32 = 0x10;
pub const POLLNVAL: u32 = 0x20;
pub const POLLRDNORM: u32 = 0x40;
pub const POLLRDBAND: u32 = 0x80;
pub const POLLWRNORM: u32 = 0x100;
pub const POLLWRBAND: u32 = 0x200;
pub const POLLRDHUP: u32 = 0x2000;

/// One more event in `File::news`: something to read, or room to write.
pub const NEWS_IN: u64 = 1;
pub const NEWS_OUT: u64 = 1 << 32;

pub const FIONREAD: u32 = 0x541b;
pub const FIONBIO: u32 = 0x5421;
pub const FIONCLEX: u32 = 0x5450;
pub const FIOCLEX: u32 = 0x5451;

/// `d_type` of a directory entry is the file type part of the mode, shifted.
pub const fn dt_of(mode: u32) -> u8 {
    ((mode & S_IFMT) >> 12) as u8
}
pub const fn mode_of_dt(dt: u8) -> u32 {
    (dt as u32) << 12
}

/// Device numbers in the 32-bit encoding that `st_rdev`, `st_dev` and `mknod` share.
pub const fn makedev(major: u32, minor: u32) -> u32 {
    (minor & 0xff) | (major & 0xfff) << 8 | (minor & !0xff) << 12
}
pub const fn major(dev: u32) -> u32 {
    dev >> 8 & 0xfff
}
pub const fn minor(dev: u32) -> u32 {
    dev & 0xff | dev >> 12 & 0xfff00
}

/// The root file system is the first partition of the only virtio disk.
/// The number of a disk or a part of it, whose low half this is.
pub const fn disk_dev(minor: u32) -> u32 {
    makedev(crate::drivers::MAJOR, minor)
}
pub const DEV_PROC: u32 = makedev(0, 4);
pub const DEV_SYS: u32 = makedev(0, 6);
pub const DEV_PTS: u32 = makedev(0, 7);
pub const DEV_CGROUP: u32 = makedev(0, 8);
pub const DEV_NS: u32 = makedev(0, 8);
pub const DEV_SOCK: u32 = makedev(0, 8);
pub const DEV_ANON: u32 = makedev(0, 5);

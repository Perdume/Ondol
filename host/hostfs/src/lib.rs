//! Shares one folder of the host with the guest. See docs/CHANNELS.md, section 4.
//!
//! The guest may be anybody's. It names files by handles and by single parts of paths, and what it gets a handle
//! for is a folder or a plain file with one name below the shared folder. Links are never followed, and nothing
//! is opened by a path.

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod os;
#[cfg(windows)]
#[path = "windows.rs"]
mod os;
mod server;
#[cfg(all(test, windows))]
mod tests;

pub use server::Server;

use std::io;

/// A Linux error number, which is what the guest understands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Errno(pub u32);

impl Errno {
    pub const EIO: Errno = Errno(5);
    pub const EBADF: Errno = Errno(9);
    pub const EACCES: Errno = Errno(13);
    pub const EEXIST: Errno = Errno(17);
    pub const ENOTDIR: Errno = Errno(20);
    pub const EISDIR: Errno = Errno(21);
    pub const EINVAL: Errno = Errno(22);
    pub const ENFILE: Errno = Errno(23);
    pub const EFBIG: Errno = Errno(27);
    pub const ESTALE: Errno = Errno(116);
}

pub type Result<T> = std::result::Result<T, Errno>;

impl From<io::Error> for Errno {
    fn from(e: io::Error) -> Errno {
        os::errno(&e)
    }
}

impl From<ondol_proto::Bad> for Errno {
    fn from(_: ondol_proto::Bad) -> Errno {
        Errno::EINVAL
    }
}

/// What a folder has in it.
struct Item {
    name: Vec<u8>,
    ino: u64,
    kind: ondol_proto::files::Kind,
}

/// Of the file system, in blocks.
struct Space {
    block: u32,
    all: u64,
    free: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Access {
    Read,
    Write,
}

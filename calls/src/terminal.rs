//! Terminals of a program's own.

use crate::{done, ioctl};
use std::ffi::{c_int, c_long, c_ulong};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::fs::OpenOptionsExt;

const TIOCSCTTY: c_ulong = 0x540e;
const TIOCSWINSZ: c_ulong = 0x5414;
const TIOCSPTLCK: c_ulong = 0x4004_5431;
const TIOCGPTN: c_ulong = 0x8004_5430;
const NOCTTY: i32 = 0o400;

/// A new terminal: our side of it, and the side of the programs.
pub fn open() -> io::Result<(File, File)> {
    let how = || OpenOptions::new().read(true).write(true).custom_flags(NOCTTY).clone();
    let ours = how().open("/dev/ptmx")?;
    let (unlocked, mut number) = (0 as c_int, 0u32);
    // SAFETY: both numbers live until the calls are over.
    unsafe {
        done(ioctl(ours.as_raw_fd(), TIOCSPTLCK, &unlocked) as c_long)?;
        done(ioctl(ours.as_raw_fd(), TIOCGPTN, &mut number) as c_long)?;
    }
    let theirs = how().open(format!("/dev/pts/{number}"))?;
    Ok((ours, theirs))
}

/// Programs in it hear of the new size.
pub fn set_size(t: &File, rows: u16, columns: u16) -> io::Result<()> {
    let size = [rows, columns, 0, 0];
    // SAFETY: a `struct winsize` that lives until the call is over.
    done(unsafe { ioctl(t.as_raw_fd(), TIOCSWINSZ, &size) } as c_long)
}

/// It becomes the terminal of this process, which has to be the head of a session without one.
pub fn take(t: BorrowedFd) -> io::Result<()> {
    // SAFETY: there are no pointers.
    done(unsafe { ioctl(t.as_raw_fd(), TIOCSCTTY, 0) } as c_long)
}

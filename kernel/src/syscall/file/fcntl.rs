//! fcntl and flock.

use super::{files, is_fifo, open_file, space, words_out};
use crate::errno::{Errno, Res};
use crate::proc;
use crate::vfs::abi::*;
use crate::vfs::{FdTable, File, LockCmd, Owner, record_lock};
use alloc::sync::Arc;

const F_DUPFD: u32 = 0;
const F_GETFD: u32 = 1;
const F_SETFD: u32 = 2;
const F_GETFL: u32 = 3;
const F_SETFL: u32 = 4;
const F_GETLK: u32 = 5;
const F_SETLK: u32 = 6;
const F_SETLKW: u32 = 7;
const F_GETOWN: u32 = 9;
const F_OFD_GETLK: u32 = 36;
const F_OFD_SETLK: u32 = 37;
const F_OFD_SETLKW: u32 = 38;
const F_DUPFD_CLOEXEC: u32 = 1030;
const F_GETPIPE_SZ: u32 = 1032;

const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;

pub fn fcntl(fd: i32, cmd: u32, arg: u64) -> Res {
    let t = files();
    let f = t.get(fd)?;
    match cmd {
        F_DUPFD | F_DUPFD_CLOEXEC => {
            if arg >= proc::current().rlimit(7).0 {
                return Err(Errno::EINVAL);
            }
            Ok(t.install_from(arg as usize, f, cmd == F_DUPFD_CLOEXEC)? as usize)
        }
        F_GETFD => Ok(t.cloexec(fd)? as usize),
        F_SETFD => t.set_cloexec(fd, arg & 1 != 0).map(|_| 0),
        F_GETFL => Ok(f.status().flags() as usize),
        _ if f.status().is_path() => Err(Errno::EBADF),
        F_SETFL => {
            if arg as u32 & O_DIRECT != 0 {
                return Err(Errno::EINVAL);
            }
            f.status().change(arg as u32);
            Ok(0)
        }
        F_GETLK => lock(&t, fd, &f, LockCmd::Get, false, arg),
        F_SETLK => lock(&t, fd, &f, LockCmd::Set, false, arg),
        F_SETLKW => lock(&t, fd, &f, LockCmd::SetWait, false, arg),
        F_OFD_GETLK => lock(&t, fd, &f, LockCmd::Get, true, arg),
        F_OFD_SETLK => lock(&t, fd, &f, LockCmd::Set, true, arg),
        F_OFD_SETLKW => lock(&t, fd, &f, LockCmd::SetWait, true, arg),
        F_GETOWN => Ok(0),
        F_GETPIPE_SZ => {
            if is_fifo(&f)? {
                Ok(65536)
            } else {
                Err(Errno::EBADF)
            }
        }
        _ => Err(Errno::EINVAL),
    }
}

/// `struct flock` as four words: type and whence, start, length, process.
fn lock(t: &FdTable, fd: i32, f: &Arc<dyn File>, cmd: LockCmd, ofd: bool, va: u64) -> Res {
    let [head, start, len, pid]: [u64; 4] = super::words_in(va)?;
    if ofd && pid as i32 != 0 {
        return Err(Errno::EINVAL);
    }
    let kind = match head as i16 {
        F_RDLCK => Some(false),
        F_WRLCK => Some(true),
        // Asks for a lock of this very open file, which only its own kind can do.
        F_UNLCK if ofd || cmd != LockCmd::Get => None,
        _ => return Err(Errno::EINVAL),
    };
    let base = match (head >> 16) as i16 as u32 {
        SEEK_SET => 0,
        SEEK_CUR => f.seek(0, SEEK_CUR).unwrap_or(0),
        SEEK_END => f.stat()?.size,
        _ => return Err(Errno::EINVAL),
    };
    let start = (base as i64).checked_add(start as i64).ok_or(Errno::EOVERFLOW)?;
    let owner = if ofd { Owner::Ofd(f.status().id) } else { Owner::Posix(t.id) };
    let pid = proc::current().pid;
    let found = record_lock(f, cmd, kind, start, len as i64, owner, pid)?;
    if cmd != LockCmd::Get {
        // Another thread may have closed the descriptor meanwhile. That took away all locks but this one.
        if !ofd && kind.is_some() && !t.get(fd).is_ok_and(|now| Arc::ptr_eq(&now, f)) {
            record_lock(f, LockCmd::Set, None, start, len as i64, owner, pid)?;
            return Err(Errno::EBADF);
        }
        return Ok(0);
    }
    match found {
        // Only the type changes when nothing is in the way.
        None => space().put(va, &F_UNLCK)?,
        Some(r) => {
            let kind = if r.write { F_WRLCK } else { F_RDLCK };
            let len = if r.end == i64::MAX as u64 { 0 } else { r.end - r.start + 1 };
            let pid = match r.owner {
                Owner::Posix(_) => r.pid,
                Owner::Ofd(_) => u32::MAX,
            };
            words_out(va, &[head & !0xffff_ffff | kind as u64, r.start, len, pid as u64])?;
        }
    }
    Ok(0)
}

pub fn flock(fd: i32, op: u32) -> Res {
    const NB: u32 = 4;
    let kind = match op & !NB {
        1 => Some(false),
        2 => Some(true),
        8 => None,
        _ => return Err(Errno::EINVAL),
    };
    crate::vfs::flock(&open_file(fd)?, kind, op & NB == 0)?;
    Ok(0)
}

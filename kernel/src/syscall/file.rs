//! System calls about files: reading arguments, checking them in the order Linux does, writing results.
//! The work itself is done in `vfs`.

mod fcntl;
mod names;
mod stat;

pub use names::{find_socket, make_socket};

use crate::errno::{Errno, Res};
use crate::mm::frame::{self, Frame};
use crate::mm::space::Space;
use crate::mm::user::Uio;
use crate::vfs::abi::*;
use crate::vfs::{self, FdTable, File, Inode};
use crate::{arch, proc, sched};
use alloc::sync::Arc;
use alloc::vec::Vec;

/// The most that one call transfers.
const MAX_RW: u64 = 0x7fff_f000;

/// Runs a file system call. None if the number is not one of them.
pub fn call(nr: u64, a: &[u64; 6]) -> Option<Res<usize>> {
    loop {
        match call_once(nr, a) {
            // Nothing has happened yet.
            Some(Err(Errno::ECOPYUP)) => {
                if let Err(e) = vfs::provide() {
                    return Some(Err(e));
                }
            }
            r => return r,
        }
    }
}

fn call_once(nr: u64, a: &[u64; 6]) -> Option<Res<usize>> {
    let fd = a[0] as i32;
    let cwd = AT_FDCWD;
    Some(match nr {
        0 => read(fd, a[1], a[2], None),
        1 => write(fd, a[1], a[2], None),
        2 => names::open(cwd, a[0], a[1] as u32, a[2] as u32),
        3 => files().close(fd).map(|_| 0),
        4 => stat::stat(cwd, a[0], a[1], 0),
        5 => stat::fstat(fd, a[1]),
        6 => stat::stat(cwd, a[0], a[1], AT_SYMLINK_NOFOLLOW),
        7 => poll(a[0], a[1], a[2] as i32),
        8 => open_file(fd).and_then(|f| f.seek(a[1] as i64, a[2] as u32)).map(|p| p as usize),
        16 => ioctl(fd, a[1] as u32, a[2]),
        17 => read(fd, a[1], a[2], Some(a[3] as i64)),
        18 => write(fd, a[1], a[2], Some(a[3] as i64)),
        19 => vector(fd, a[1], a[2], None, 0, true),
        20 => vector(fd, a[1], a[2], None, 0, false),
        21 => stat::access(cwd, a[0], a[1] as u32, 0),
        23 => select(a),
        32 => dup(fd),
        33 => dup2(fd, a[1] as i32),
        40 => sendfile(fd, a[1] as i32, a[2], a[3]),
        72 => fcntl::fcntl(fd, a[1] as u32, a[2]),
        73 => fcntl::flock(fd, a[1] as u32),
        74 | 75 => fsync(fd),
        76 => truncate(a[0], a[1] as i64),
        77 => ftruncate(fd, a[1] as i64),
        78 => getdents(fd, a[1], a[2] as u32, true),
        79 => names::getcwd(a[0], a[1]),
        80 => names::chdir(a[0]),
        81 => names::fchdir(fd),
        82 => names::rename(cwd, a[0], cwd, a[1], 0),
        83 => names::mkdir(cwd, a[0], a[1] as u32),
        84 => names::rmdir(cwd, a[0]),
        85 => names::open(cwd, a[0], O_CREAT | O_WRONLY | O_TRUNC, a[1] as u32),
        86 => names::link(cwd, a[0], cwd, a[1], 0),
        87 => names::unlink(cwd, a[0]),
        88 => names::symlink(a[0], cwd, a[1]),
        89 => names::readlink(cwd, a[0], a[1], a[2] as i32),
        90 => stat::chmod(cwd, a[0], a[1] as u32, 0),
        91 => stat::fchmod(fd, a[1] as u32),
        92 => stat::chown(cwd, a[0], a[1] as u32, a[2] as u32, 0),
        93 => stat::fchown(fd, a[1] as u32, a[2] as u32),
        94 => stat::chown(cwd, a[0], a[1] as u32, a[2] as u32, AT_SYMLINK_NOFOLLOW),
        95 => Ok(names::umask(a[0] as u32)),
        132 => stat::utime(a[0], a[1]),
        133 => names::mknod(cwd, a[0], a[1] as u32, a[2] as u32),
        137 => stat::statfs(a[0], a[1]),
        138 => stat::fstatfs(fd, a[1]),
        161 => names::chroot(a[0]),
        162 => vfs::sync_all().map(|_| 0),
        155 => names::pivot_root(a[0], a[1]),
        165 => names::mount(a[0], a[1], a[2], a[3], a[4]),
        166 => names::umount(a[0], a[1] as u32),
        167 => names::swapon(a[0], a[1]),
        168 => names::swapoff(a[0]),
        187 => readahead(fd),
        // Extended attributes: this file system has none.
        189 => stat::set_opaque(a[0], a[1], a[2], a[3], a[4]),
        192 => stat::get_opaque(a[0], a[1], a[2], a[3]),
        188..=199 => Err(Errno::EOPNOTSUPP),
        217 => getdents(fd, a[1], a[2] as u32, false),
        221 => fadvise(fd, a[2] as i64, a[3] as u32),
        235 => stat::utimes(cwd, a[0], a[1]),
        257 => names::open(fd, a[1], a[2] as u32, a[3] as u32),
        258 => names::mkdir(fd, a[1], a[2] as u32),
        259 => names::mknod(fd, a[1], a[2] as u32, a[3] as u32),
        260 => stat::chown(fd, a[1], a[2] as u32, a[3] as u32, a[4] as u32),
        261 => stat::utimes(fd, a[1], a[2]),
        262 => stat::stat(fd, a[1], a[2], a[3] as u32),
        263 => match a[2] as u32 {
            0 => names::unlink(fd, a[1]),
            AT_REMOVEDIR => names::rmdir(fd, a[1]),
            _ => Err(Errno::EINVAL),
        },
        264 => names::rename(fd, a[1], a[2] as i32, a[3], 0),
        265 => names::link(fd, a[1], a[2] as i32, a[3], a[4] as u32),
        266 => names::symlink(a[0], a[1] as i32, a[2]),
        267 => names::readlink(fd, a[1], a[2], a[3] as i32),
        268 => stat::chmod(fd, a[1], a[2] as u32, 0),
        269 => stat::access(fd, a[1], a[2] as u32, 0),
        270 => pselect(a),
        271 => ppoll(a),
        277 => sync_file_range(fd, a[1] as i64, a[2] as i64, a[3] as u32),
        280 => stat::utimensat(fd, a[1], a[2], a[3] as u32),
        285 => fallocate(fd, a[1] as u32, a[2] as i64, a[3] as i64),
        292 => dup3(fd, a[1] as i32, a[2] as u32),
        295 => vector(fd, a[1], a[2], Some(a[3] as i64), 0, true),
        296 => vector(fd, a[1], a[2], Some(a[3] as i64), 0, false),
        306 => open_file(fd).and_then(|_| vfs::sync_all()).map(|_| 0),
        316 => names::rename(fd, a[1], a[2] as i32, a[3], a[4] as u32),
        326 => copy_file_range(fd, a[1], a[2] as i32, a[3], a[4], a[5] as u32),
        // An offset of -1 means the file's own position.
        327 => vector(fd, a[1], a[2], Some(a[3] as i64).filter(|&o| o != -1), a[5] as u32, true),
        328 => vector(fd, a[1], a[2], Some(a[3] as i64).filter(|&o| o != -1), a[5] as u32, false),
        332 => stat::statx(fd, a[1], a[2] as u32, a[3] as u32, a[4]),
        436 => close_range(a[0] as u32, a[1] as u32, a[2] as u32),
        437 => names::openat2(fd, a[1], a[2], a[3]),
        439 => stat::access(fd, a[1], a[2] as u32, a[3] as u32),
        452 => stat::chmod(fd, a[1], a[2] as u32, a[3] as u32),
        _ => return None,
    })
}

fn files() -> Arc<FdTable> {
    proc::current().files.with(|f| f.clone())
}

fn space() -> Arc<Space> {
    sched::current().space()
}

/// The open file behind a descriptor, for everything that an O_PATH descriptor cannot do.
fn open_file(fd: i32) -> Res<Arc<dyn File>> {
    let f = files().get(fd)?;
    if f.status().is_path() { Err(Errno::EBADF) } else { Ok(f) }
}

/// Reads a C structure made of 64-bit words.
fn words_in<const N: usize>(va: u64) -> Res<[u64; N]> {
    let mut raw = [[0u8; 8]; N];
    space().copy_in(va, raw.as_flattened_mut())?;
    Ok(raw.map(u64::from_le_bytes))
}

fn words_out(va: u64, words: &[u64]) -> Res<()> {
    let raw: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    space().copy_out(va, &raw)
}

fn is_fifo(f: &Arc<dyn File>) -> Res<bool> {
    Ok(f.stat()?.mode & S_IFMT == S_IFIFO)
}

/// The inode of a regular file on the disk.
fn regular(f: &Arc<dyn File>) -> Option<&Arc<Inode>> {
    f.inode().filter(|i| i.has_data())
}

fn transfer(f: &Arc<dyn File>, u: &mut Uio, off: Option<u64>, read: bool) -> Res {
    match (off, read) {
        (Some(o), true) => f.pread(u, o),
        (Some(o), false) => f.pwrite(u, o),
        // Pipes and terminals need not think about empty transfers.
        (None, _) if u.remaining() == 0 && !f.inode().is_some_and(|i| i.is_dir()) => Ok(0),
        (None, true) => f.read(u),
        (None, false) => f.write(u),
    }
}

fn check_offset(off: Option<i64>) -> Res<Option<u64>> {
    off.map(|o| u64::try_from(o).map_err(|_| Errno::EINVAL)).transpose()
}

fn read(fd: i32, va: u64, len: u64, off: Option<i64>) -> Res {
    let off = check_offset(off)?;
    let f = open_file(fd)?;
    if !f.status().readable() {
        return Err(Errno::EBADF);
    }
    transfer(&f, &mut Uio::from_buf(&space(), va, len.min(MAX_RW) as usize, true)?, off, true)
}

fn write(fd: i32, va: u64, len: u64, off: Option<i64>) -> Res {
    let off = check_offset(off)?;
    let f = open_file(fd)?;
    if !f.status().writable() {
        return Err(Errno::EBADF);
    }
    transfer(&f, &mut Uio::from_buf(&space(), va, len.min(MAX_RW) as usize, false)?, off, false)
}

/// readv, writev and their relatives with an offset and flags.
fn vector(fd: i32, iov: u64, count: u64, off: Option<i64>, flags: u32, read: bool) -> Res {
    const HIPRI: u32 = 1;
    const DSYNC: u32 = 2;
    const SYNC: u32 = 4;
    let off = check_offset(off)?;
    let f = open_file(fd)?;
    let ok = if read { f.status().readable() } else { f.status().writable() };
    if !ok {
        return Err(Errno::EBADF);
    }
    let mut u = Uio::from_iovec(&space(), iov, count as usize, read)?;
    if flags & !(HIPRI | DSYNC | SYNC) != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    let n = transfer(&f, &mut u, off, read)?;
    if !read
        && n > 0
        && flags & (DSYNC | SYNC) != 0
        && let Some(i) = regular(&f)
    {
        i.fsync()?;
    }
    Ok(n)
}

fn dup(fd: i32) -> Res {
    let t = files();
    Ok(t.install(t.get(fd)?, false)? as usize)
}

fn dup2(old: i32, new: i32) -> Res {
    if old == new {
        files().get(old)?;
        return Ok(new as usize);
    }
    dup3(old, new, 0)
}

fn dup3(old: i32, new: i32, flags: u32) -> Res {
    if flags & !O_CLOEXEC != 0 || old == new {
        return Err(Errno::EINVAL);
    }
    let t = files();
    t.replace(new, t.get(old)?, flags & O_CLOEXEC != 0)?;
    Ok(new as usize)
}

fn close_range(first: u32, last: u32, flags: u32) -> Res {
    const UNSHARE: u32 = 2;
    const CLOEXEC: u32 = 4;
    if first > last || flags & !(UNSHARE | CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & UNSHARE != 0 {
        let own = files().clone_for_fork()?;
        proc::current().files.replace(own).leave();
    }
    let t = files();
    for fd in first..(t.len() as u32).min(last.saturating_add(1)) {
        // Descriptors in the range that are not open do not matter.
        let _ = if flags & CLOEXEC != 0 { t.set_cloexec(fd as i32, true) } else { t.close(fd as i32) };
    }
    Ok(0)
}

fn ioctl(fd: i32, cmd: u32, arg: u64) -> Res {
    let f = open_file(fd)?;
    match cmd {
        FIOCLEX | FIONCLEX => files().set_cloexec(fd, cmd == FIOCLEX).map(|_| 0),
        FIONBIO => {
            f.status().set_nonblock(space().get::<i32>(arg)? != 0);
            Ok(0)
        }
        _ => f.ioctl(cmd, arg),
    }
}

fn fsync(fd: i32) -> Res {
    let f = open_file(fd)?;
    f.sync()?;
    Ok(0)
}

/// Linux promises little here, so doing more is right: the whole file becomes permanent.
fn sync_file_range(fd: i32, off: i64, len: i64, flags: u32) -> Res {
    let f = open_file(fd)?;
    if flags & !7 != 0 || off < 0 || len < 0 || off.checked_add(len).is_none() {
        return Err(Errno::EINVAL);
    }
    f.inode().filter(|i| i.is_reg() || i.is_dir()).ok_or(Errno::ESPIPE)?.fsync()?;
    Ok(0)
}

fn truncate(path: u64, len: i64) -> Res {
    let len = u64::try_from(len).map_err(|_| Errno::EINVAL)?;
    names::writable_file(path)?.truncate_unopened(len)?;
    Ok(0)
}

fn ftruncate(fd: i32, len: i64) -> Res {
    let len = u64::try_from(len).map_err(|_| Errno::EINVAL)?;
    let f = open_file(fd)?;
    regular(&f).filter(|_| f.status().writable()).ok_or(Errno::EINVAL)?.truncate(len)?;
    Ok(0)
}

fn fallocate(fd: i32, mode: u32, off: i64, len: i64) -> Res {
    const KEEP_SIZE: u32 = 1;
    let f = open_file(fd)?;
    if off < 0 || len <= 0 {
        return Err(Errno::EINVAL);
    }
    if mode & !KEEP_SIZE != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    if !f.status().writable() {
        return Err(Errno::EBADF);
    }
    if is_fifo(&f)? {
        return Err(Errno::ESPIPE);
    }
    regular(&f).ok_or(Errno::ENODEV)?.allocate(off as u64, len as u64, mode & KEEP_SIZE != 0)?;
    Ok(0)
}

/// Advice may be ignored, but not without looking at it.
fn fadvise(fd: i32, len: i64, advice: u32) -> Res {
    let f = open_file(fd)?;
    if is_fifo(&f)? {
        return Err(Errno::ESPIPE);
    }
    if advice > 5 || len < 0 { Err(Errno::EINVAL) } else { Ok(0) }
}

fn readahead(fd: i32) -> Res {
    let f = open_file(fd)?;
    if !f.status().readable() {
        return Err(Errno::EBADF);
    }
    regular(&f).map(|_| 0).ok_or(Errno::EINVAL)
}

fn getdents(fd: i32, va: u64, size: u32, old: bool) -> Res {
    let f = open_file(fd)?;
    let size = (size as usize).min(1 << 16);
    let mut out: Vec<u8> = Vec::new();
    let mut full = false;
    // Only descriptors that are not directories have no position, and those fail in the next step.
    let before = f.seek(0, SEEK_CUR).unwrap_or(0);
    f.readdir(&mut |name, ino, kind, next| {
        // The old layout has the type in the very last byte, the new one in front of the name.
        let head = if old { 18 } else { 19 };
        let start = out.len();
        let len = (head + name.len() + 1 + old as usize).next_multiple_of(8);
        if start + len > size {
            full = true;
            return false;
        }
        out.extend_from_slice(&ino.to_le_bytes());
        out.extend_from_slice(&next.to_le_bytes());
        out.extend_from_slice(&(len as u16).to_le_bytes());
        if !old {
            out.push(kind);
        }
        out.extend_from_slice(name);
        out.resize(start + len, 0);
        if old {
            out[start + len - 1] = kind;
        }
        true
    })?;
    if out.is_empty() && full {
        return Err(Errno::EINVAL);
    }
    if let Err(e) = space().copy_out(va, &out) {
        // Entries that the program did not get come again.
        f.seek(before as i64, SEEK_SET)?;
        return Err(e);
    }
    Ok(out.len())
}

/// Feeds cached pages of `from` to `write`, which may sleep. Stops at the end of the file, at a short write
/// and when a signal is about to kill the process.
fn copy_pages(from: &Inode, mut pos: u64, count: u64, mut write: impl FnMut(&mut Uio) -> Res) -> Res {
    let mut done = 0;
    while done < count.min(MAX_RW) && !proc::breathe() {
        let want = (count.min(MAX_RW) - done).min(from.size_from(pos)?.saturating_sub(pos)).min(16 * 4096);
        if want == 0 {
            break;
        }
        let mut pages: Vec<(Frame, usize, usize)> = Vec::new();
        let mut have = 0;
        while have < want {
            let (idx, off) = ((pos + have) / 4096, (pos + have) % 4096);
            let len = (4096 - off).min(want - have);
            match from.page(idx) {
                Ok(p) => pages.push((p.unwrap_or_else(frame::zero_page), off as usize, len as usize)),
                // Another process cut the file or the disk fails: send what is there first.
                Err(_) if done + have > 0 => break,
                Err(Errno::ENXIO) => break,
                Err(e) => return Err(e),
            }
            have += len;
        }
        if have == 0 {
            break;
        }
        match write(&mut Uio::kernel(pages)) {
            Ok(n) => {
                done += n as u64;
                pos += n as u64;
                if (n as u64) < have {
                    break;
                }
            }
            Err(_) if done > 0 => break,
            Err(e) => return Err(e),
        }
    }
    Ok(done as usize)
}

/// The position a call works at: the value behind a pointer, or the file's own if the pointer is null.
fn position(f: &Arc<dyn File>, va: u64) -> Res<u64> {
    if va == 0 {
        return f.seek(0, SEEK_CUR);
    }
    u64::try_from(space().get::<i64>(va)?).map_err(|_| Errno::EINVAL)
}

fn set_position(f: &Arc<dyn File>, va: u64, pos: u64) -> Res<()> {
    if va == 0 { f.seek(pos as i64, SEEK_SET).map(|_| ()) } else { space().put(va, &(pos as i64)) }
}

fn sendfile(out: i32, input: i32, off: u64, count: u64) -> Res {
    let from = open_file(input)?;
    if !from.status().readable() {
        return Err(Errno::EBADF);
    }
    if off != 0 {
        from.seek(0, SEEK_CUR)?;
        position(&from, off)?;
    }
    let to = open_file(out)?;
    if !to.status().writable() {
        return Err(Errno::EBADF);
    }
    if to.stat()?.mode & S_IFMT == S_IFIFO {
        // The state of the pipe comes before everything else, even with nothing to send.
        let state = to.poll();
        if state & POLLERR != 0 {
            proc::raise(proc::signal::SIGPIPE);
            return Err(Errno::EPIPE);
        }
        if state & POLLOUT == 0 && to.status().nonblock() {
            return Err(Errno::EAGAIN);
        }
        if count == 0 {
            return Ok(0);
        }
    } else if to.status().append() {
        return Err(Errno::EINVAL);
    }
    let inode = regular(&from).ok_or(Errno::EINVAL)?;
    let pos = position(&from, off)?;
    let n = copy_pages(inode, pos, count, |u| to.write(u))?;
    set_position(&from, off, pos + n as u64)?;
    Ok(n)
}

fn copy_file_range(input: i32, off_in: u64, out: i32, off_out: u64, len: u64, flags: u32) -> Res {
    let (from, to) = (open_file(input)?, open_file(out)?);
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    if [&from, &to].iter().any(|f| f.inode().is_some_and(|i| i.is_dir())) {
        return Err(Errno::EISDIR);
    }
    let (Some(src), Some(dst)) = (regular(&from), regular(&to)) else { return Err(Errno::EINVAL) };
    if !from.status().readable() || !to.status().writable() || to.status().append() {
        return Err(Errno::EBADF);
    }
    let (at, put) = (position(&from, off_in)?, position(&to, off_out)?);
    let len = len.min(MAX_RW).min(src.size_from(at)?.saturating_sub(at));
    if Arc::ptr_eq(src, dst) && at < put.saturating_add(len) && put < at.saturating_add(len) {
        return Err(Errno::EINVAL);
    }
    let mut pos = put;
    let n = copy_pages(src, at, len, |u| {
        let (n, end) = dst.write_uio(u, Some(pos), to.status().sync())?;
        pos = end;
        Ok(n)
    })?;
    set_position(&from, off_in, at + n as u64)?;
    set_position(&to, off_out, put + n as u64)?;
    Ok(n)
}

/// A wait limit in nanoseconds from seconds and a fraction with `per_second` units.
fn duration(sec: u64, part: u64, per_second: u64) -> Res<u64> {
    if sec > i64::MAX as u64 || part >= per_second {
        return Err(Errno::EINVAL);
    }
    Ok(sec.saturating_mul(1_000_000_000).saturating_add(part * (1_000_000_000 / per_second)))
}

/// Runs a wait whose limit lies in user memory, where the time that was left is stored afterwards.
fn with_limit(va: u64, per_second: u64, wait: impl FnOnce(Option<u64>) -> Res) -> Res {
    if va == 0 {
        return wait(None);
    }
    let [sec, part] = words_in(va)?;
    let limit = match per_second {
        // select() accepts more than a second of microseconds.
        1_000_000 if part as i64 >= 0 && sec as i64 >= 0 => duration(sec.saturating_add(part / 1_000_000), part % 1_000_000, per_second)?,
        _ => duration(sec, part, per_second)?,
    };
    let start = arch::now_ns();
    let r = wait(Some(limit));
    if limit > 0 {
        let left = limit.saturating_sub(arch::now_ns() - start);
        // Like Linux: a limit in read-only memory is no reason to lose the result.
        let _ = words_out(va, &[left / 1_000_000_000, left % 1_000_000_000 / (1_000_000_000 / per_second)]);
    }
    r
}

/// Installs the signal mask that ppoll and pselect use while they wait.
pub fn wait_mask(va: u64, size: u64) -> Res<()> {
    if va != 0 {
        if size != 8 {
            return Err(Errno::EINVAL);
        }
        proc::temp_sigmask(space().get::<u64>(va)?);
    }
    Ok(())
}

fn poll(fds: u64, count: u64, ms: i32) -> Res {
    let limit = u64::try_from(ms).ok().map(|ms| ms * 1_000_000);
    vfs::poll::poll(&files(), fds, count as u32 as usize, limit)
}

fn ppoll(a: &[u64; 6]) -> Res {
    with_limit(a[2], 1_000_000_000, |limit| {
        wait_mask(a[3], a[4])?;
        vfs::poll::poll(&files(), a[0], a[1] as u32 as usize, limit)
    })
}

fn select(a: &[u64; 6]) -> Res {
    with_limit(a[4], 1_000_000, |limit| vfs::poll::select(&files(), a[0] as i32, [a[1], a[2], a[3]], limit))
}

fn pselect(a: &[u64; 6]) -> Res {
    let [mask, size] = if a[5] == 0 { [0, 0] } else { words_in(a[5])? };
    with_limit(a[4], 1_000_000_000, |limit| {
        wait_mask(mask, size)?;
        vfs::poll::select(&files(), a[0] as i32, [a[1], a[2], a[3]], limit)
    })
}

//! Attributes: stat, access, chmod, chown, times, statfs.

use super::names::{at, on_fd, path_arg};
use super::{space, words_in, words_out};
use crate::arch;
use crate::errno::{Errno, Res};
use crate::proc::{Cred, rules_machine};
use crate::vfs::abi::*;
use crate::vfs::{Base, File, NOEXEC, Names, RDONLY, Spot, Stat, Target, Want, check_ours, edit, may, names, stat_node, walk, without_set_id};
use ondol_fs::SetAttr;

const STAT_FLAGS: u32 = AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE;

fn split(ns: i64) -> (u64, u64) {
    (ns.div_euclid(1_000_000_000) as u64, ns.rem_euclid(1_000_000_000) as u64)
}

fn attributes(dirfd: i32, path: u64, flags: u32) -> Res<Stat> {
    let path = path_arg(path, flags)?;
    at(names, dirfd, &path, flags, |_, _, s| stat_node(s.node), |f| f.stat())
}

/// `struct stat` of x86-64.
fn put_stat(va: u64, s: &Stat) -> Res {
    let ((a, an), (m, mn), (c, cn)) = (split(s.atime), split(s.mtime), split(s.ctime));
    let owner = s.mode as u64 | (s.uid as u64) << 32;
    let words = [
        s.dev as u64, s.ino, s.nlink as u64, owner, s.gid as u64, s.rdev as u64, s.size, 4096, s.blocks, //
        a, an, m, mn, c, cn, 0, 0, 0,
    ];
    words_out(va, &words)?;
    Ok(0)
}

pub fn stat(dirfd: i32, path: u64, out: u64, flags: u32) -> Res {
    if flags & !STAT_FLAGS != 0 {
        return Err(Errno::EINVAL);
    }
    put_stat(out, &attributes(dirfd, path, flags)?)
}

pub fn fstat(fd: i32, out: u64) -> Res {
    let f = super::files().get(fd)?;
    put_stat(out, &f.stat()?)
}

pub fn statx(dirfd: i32, path: u64, flags: u32, mask: u32, out: u64) -> Res {
    const RESERVED: u32 = 0x8000_0000;
    const BASIC: u64 = 0x7ff;
    if flags & !STAT_FLAGS != 0 || flags & AT_STATX_SYNC_TYPE == AT_STATX_SYNC_TYPE || mask & RESERVED != 0 {
        return Err(Errno::EINVAL);
    }
    let s = attributes(dirfd, path, flags)?;
    let ((a, an), (m, mn), (c, cn)) = (split(s.atime), split(s.mtime), split(s.ctime));
    let pair = |lo: u32, hi: u32| lo as u64 | (hi as u64) << 32;
    let mut w = [0; 32];
    w[..9].copy_from_slice(&[BASIC | 4096 << 32, 0, pair(s.nlink, s.uid), pair(s.gid, s.mode), s.ino, s.size, s.blocks, 0, a]);
    w[9] = an;
    // Words 10 and 11 are the birth time, which the mask above does not announce.
    w[12..16].copy_from_slice(&[c, cn, m, mn]);
    w[16] = pair(major(s.rdev), minor(s.rdev));
    w[17] = pair(major(s.dev), minor(s.dev));
    words_out(out, &w)?;
    Ok(0)
}

pub fn access(dirfd: i32, path: u64, mode: u32, flags: u32) -> Res {
    if mode & !7 != 0 || flags & !(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    let path = path_arg(path, flags)?;
    if path.is_empty() {
        return at(names, dirfd, &path, flags, |_, c, s| reach(&asking(c, flags), s, mode), |_| Ok(0));
    }
    let mut base = Base::new(dirfd, &path)?;
    base.cred = asking(&base.cred, flags);
    let g = names();
    let want = if flags & AT_SYMLINK_NOFOLLOW != 0 { Want::NoFollow } else { Want::Follow };
    match walk(&g, &base, &path, want)?.target.ok_or(Errno::ENOENT)? {
        Target::Spot(s) => reach(&base.cred, s, mode),
        Target::Place(p) => reach(&base.cred, p.spot(), mode),
        Target::Open(f) => f.place().map_or(Ok(0), |p| reach(&base.cred, p.spot(), mode)),
    }
}

/// Could this user do that? Devices can be written to wherever they are.
fn reach(c: &Cred, at: Spot, mode: u32) -> Res {
    let s = stat_node(at.node)?;
    may(c, &s, mode)?;
    if mode & 1 != 0 && at.mount.has(NOEXEC) && s.mode & S_IFMT == S_IFREG {
        return Err(Errno::EACCES);
    }
    if mode & 2 != 0 && at.mount.has(RDONLY) && matches!(s.mode & S_IFMT, S_IFREG | S_IFDIR | S_IFLNK) {
        return Err(Errno::EROFS);
    }
    Ok(0)
}

/// access() answers for the real user unless told otherwise.
fn asking(c: &Cred, flags: u32) -> Cred {
    let mut c = c.clone();
    if flags & AT_EACCESS == 0 {
        (c.euid, c.egid) = (c.uid, c.gid);
    }
    c
}

/// Changes attributes of a file, which the user must own.
fn change(g: &Names, c: &Cred, at: Spot, set: impl FnOnce(&Stat) -> Res<SetAttr>) -> Res {
    check_ours(g, at)?;
    at.mount.may_change()?;
    let s = stat_node(at.node)?;
    if c.euid != 0 && c.euid != s.uid {
        return Err(Errno::EPERM);
    }
    let set = set(&s)?;
    g.set_attr(at.node, &set)?;
    Ok(0)
}

fn new_mode(c: &Cred, s: &Stat, mode: u32) -> Res<SetAttr> {
    if s.mode & S_IFMT == S_IFLNK {
        return Err(Errno::EOPNOTSUPP);
    }
    let member = c.euid == 0 || c.egid == s.gid || c.groups.contains(&s.gid);
    let mode = mode & 0o7777 & !if member { 0 } else { S_ISGID };
    Ok(SetAttr { mode: Some(mode), ..Default::default() })
}

pub fn chmod(dirfd: i32, path: u64, mode: u32, flags: u32) -> Res {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    let path = path_arg(path, flags)?;
    at(edit, dirfd, &path, flags, |g, c, n| change(g, c, n, |s| new_mode(c, s, mode)), nameless)
}

pub fn fchmod(fd: i32, mode: u32) -> Res {
    on_fd(edit, fd, |g, c, n| change(g, c, n, |s| new_mode(c, s, mode)), nameless)
}

/// Pipes and the like keep no attributes that could be changed.
fn nameless<T>(_: &dyn File) -> Res<T> {
    Err(Errno::EPERM)
}

/// The one extended attribute that there is: the mark of a folder in an upper layer of an overlay that hides what is
/// below it (docs/CONTAINERS.md, section 3). It is there to copy layers, so it is for whoever rules the machine.
fn is_opaque_mark(name: u64) -> Res<()> {
    let name = space().cstr(name, 256)?;
    if name == b"trusted.overlay.opaque" && rules_machine() { Ok(()) } else { Err(Errno::EOPNOTSUPP) }
}

/// lgetxattr
pub fn get_opaque(path: u64, name: u64, out: u64, size: u64) -> Res {
    is_opaque_mark(name)?;
    let path = path_arg(path, 0)?;
    let is = at(names, AT_FDCWD, &path, AT_SYMLINK_NOFOLLOW, |g, _, s| g.is_opaque(s.node), nameless)?;
    match size {
        _ if !is => return Err(Errno::ENODATA),
        0 => {}
        _ => space().put(out, b"y")?,
    }
    Ok(1)
}

/// lsetxattr
pub fn set_opaque(path: u64, name: u64, value: u64, size: u64, flags: u64) -> Res {
    is_opaque_mark(name)?;
    if size != 1 || flags != 0 || space().get::<u8>(value)? != b'y' {
        return Err(Errno::EINVAL);
    }
    let path = path_arg(path, 0)?;
    let set = SetAttr { opaque: Some(true), ..Default::default() };
    at(edit, AT_FDCWD, &path, AT_SYMLINK_NOFOLLOW, |g, c, s| change(g, c, s, |_| Ok(set)), nameless)
}

/// An id of -1 stays as it is. The set-ID bits of a file do not survive a change of owner.
fn new_owner(c: &Cred, s: &Stat, uid: u32, gid: u32) -> Res<SetAttr> {
    let (uid, gid) = (Some(uid).filter(|&u| u != u32::MAX), Some(gid).filter(|&g| g != u32::MAX));
    let gives_away = uid.is_some_and(|u| u != s.uid);
    let foreign = gid.is_some_and(|g| g != s.gid && g != c.egid && !c.groups.contains(&g));
    if c.euid != 0 && (gives_away || foreign) {
        return Err(Errno::EPERM);
    }
    let keeps = matches!(s.mode & S_IFMT, S_IFDIR | S_IFLNK);
    let mode = Some(without_set_id(s.mode)).filter(|&m| !keeps && m != s.mode);
    Ok(SetAttr { uid, gid, mode, ..Default::default() })
}

pub fn chown(dirfd: i32, path: u64, uid: u32, gid: u32, flags: u32) -> Res {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    let path = path_arg(path, flags)?;
    at(edit, dirfd, &path, flags, |g, c, n| change(g, c, n, |s| new_owner(c, s, uid, gid)), nameless)
}

pub fn fchown(fd: i32, uid: u32, gid: u32) -> Res {
    on_fd(edit, fd, |g, c, n| change(g, c, n, |s| new_owner(c, s, uid, gid)), nameless)
}

/// Access and modification time to set. None leaves a time alone.
struct Times {
    atime: Option<i64>,
    mtime: Option<i64>,
    /// Both are the current time, which anyone may set who may write the file.
    now: bool,
}

impl Times {
    fn now() -> Times {
        let t = Some(arch::realtime_ns() as i64);
        Times { atime: t, mtime: t, now: true }
    }

    fn at(a: (i64, i64), m: (i64, i64)) -> Times {
        let ns = |(sec, nsec): (i64, i64)| Some(sec.saturating_mul(1_000_000_000).saturating_add(nsec));
        Times { atime: ns(a), mtime: ns(m), now: false }
    }

    fn set(&self, g: &Names, c: &Cred, at: Spot) -> Res {
        check_ours(g, at)?;
        at.mount.may_change()?;
        let s = stat_node(at.node)?;
        if c.euid != 0 && c.euid != s.uid {
            if !self.now {
                return Err(Errno::EPERM);
            }
            may(c, &s, 2)?;
        }
        g.set_attr(at.node, &SetAttr { atime: self.atime, mtime: self.mtime, ..Default::default() })?;
        Ok(0)
    }
}

pub fn utimensat(dirfd: i32, path: u64, times: u64, flags: u32) -> Res {
    const UTIME_NOW: i64 = 0x3fff_ffff;
    const UTIME_OMIT: i64 = 0x3fff_fffe;
    let t = if times == 0 {
        Times::now()
    } else {
        let [asec, ansec, msec, mnsec] = words_in(times)?.map(|w| w as i64);
        for n in [ansec, mnsec] {
            if !(0..1_000_000_000).contains(&n) && n != UTIME_NOW && n != UTIME_OMIT {
                return Err(Errno::EINVAL);
            }
        }
        if ansec == UTIME_OMIT && mnsec == UTIME_OMIT {
            // Nothing to do, and Linux does not even look at the path.
            return Ok(0);
        }
        let now = Times::now();
        let given = Times::at((asec, ansec), (msec, mnsec));
        let pick = |nsec, given, now| match nsec {
            UTIME_NOW => now,
            UTIME_OMIT => None,
            _ => given,
        };
        Times {
            atime: pick(ansec, given.atime, now.atime),
            mtime: pick(mnsec, given.mtime, now.mtime),
            now: ansec == UTIME_NOW && mnsec == UTIME_NOW,
        }
    };
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    if path == 0 && dirfd != AT_FDCWD {
        // futimens(): the descriptor itself.
        if flags != 0 {
            return Err(Errno::EINVAL);
        }
        return on_fd(edit, dirfd, |g, c, n| t.set(g, c, n), nameless);
    }
    let path = path_arg(path, flags)?;
    at(edit, dirfd, &path, flags, |g, c, n| t.set(g, c, n), nameless)
}

/// Times in seconds and microseconds.
pub fn utimes(dirfd: i32, path: u64, times: u64) -> Res {
    let t = if times == 0 {
        Times::now()
    } else {
        let [asec, ausec, msec, musec] = words_in(times)?.map(|w| w as i64);
        if [ausec, musec].iter().any(|u| !(0..1_000_000).contains(u)) {
            return Err(Errno::EINVAL);
        }
        Times::at((asec, ausec * 1000), (msec, musec * 1000))
    };
    at(edit, dirfd, &path_arg(path, 0)?, 0, |g, c, n| t.set(g, c, n), nameless)
}

/// Times in seconds.
pub fn utime(path: u64, times: u64) -> Res {
    let t = if times == 0 {
        Times::now()
    } else {
        let [a, m] = words_in(times)?.map(|w| w as i64);
        Times::at((a, 0), (m, 0))
    };
    at(edit, AT_FDCWD, &path_arg(path, 0)?, 0, |g, c, n| t.set(g, c, n), nameless)
}

/// `struct statfs`: type, block size, blocks, free, available, inodes, free inodes, id, name length,
/// fragment size, mount flags and four spare words.
fn put_statfs(va: u64, w: [u64; 7], flags: u32) -> Res {
    const VALID: u64 = 0x20;
    let mut out = [0; 15];
    out[..7].copy_from_slice(&w);
    out[8..11].copy_from_slice(&[255, 4096, VALID | flags as u64]);
    words_out(va, &out)?;
    Ok(0)
}

fn numbers(g: &Names, _: &Cred, at: Spot) -> Res<([u64; 7], u32)> {
    let (magic, s) = g.statfs(at.node)?;
    Ok(([magic, 4096, s.blocks, s.free_blocks, s.free_blocks, s.inodes, s.free_inodes], at.mount.flags()))
}

/// Pipes.
fn nowhere(_: &dyn File) -> Res<([u64; 7], u32)> {
    const PIPEFS: u64 = 0x5049_5045;
    Ok(([PIPEFS, 4096, 0, 0, 0, 0, 0], 0))
}

pub fn statfs(path: u64, out: u64) -> Res {
    let (w, flags) = at(names, AT_FDCWD, &path_arg(path, 0)?, 0, numbers, nowhere)?;
    put_statfs(out, w, flags)
}

pub fn fstatfs(fd: i32, out: u64) -> Res {
    let f = super::files().get(fd)?;
    let (w, flags) = match f.place() {
        Some(p) => numbers(&names(), &crate::proc::current().cred(), p.spot())?,
        None => nowhere(&*f)?,
    };
    put_statfs(out, w, flags)
}

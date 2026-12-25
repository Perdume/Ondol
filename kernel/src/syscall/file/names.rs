//! System calls that work on names: open, mkdir, unlink, rename, links, working directory, mounts.

use super::{files, open_file, space, words_in};
use crate::drivers::Partition;
use crate::errno::{Errno, Res};
use crate::mm::swap;
use crate::proc::{self, Cred};
use crate::vfs::abi::*;
use crate::vfs::{
    self, Base, File, Found, Last, Layers, Names, Node, Opening, PATH_MAX, Paths, Place, Request, Spot, Target, Want, access_of, change, check_ours, check_uncovered, find_or_create, is_handed_in,
    group_for, make, may, may_add, may_change_dir, names, open_node, stat_node, walk,
};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Deref;

/// Reads a path. An empty one only passes with AT_EMPTY_PATH, which also allows a null pointer.
pub fn path_arg(va: u64, flags: u32) -> Res<Vec<u8>> {
    let empty_ok = flags & AT_EMPTY_PATH != 0;
    if va == 0 && empty_ok {
        return Ok(Vec::new());
    }
    let path = space().cstr(va, PATH_MAX)?;
    if path.is_empty() && !empty_ok { Err(Errno::ENOENT) } else { Ok(path) }
}

/// Finds what a path means, or the descriptor itself for an empty path. `on_file` runs while the tree is locked
/// with `lock`, which is `names` or `edit`; `on_other` gets what is in no file system, like pipes.
pub fn at<R, G: Deref<Target = Names>>(
    lock: fn() -> G,
    dirfd: i32,
    path: &[u8],
    flags: u32,
    on_file: impl FnOnce(&Names, &Cred, Spot) -> Res<R>,
    on_other: impl FnOnce(&dyn File) -> Res<R>,
) -> Res<R> {
    if path.is_empty() {
        let p = proc::current();
        if dirfd == AT_FDCWD {
            let cwd = p.fs.with(|f| f.clone()).with(|c| c.cwd.clone());
            return on_file(&lock(), &p.cred(), cwd.spot());
        }
        let file = files().get(dirfd)?;
        return match file.place() {
            Some(i) => on_file(&lock(), &p.cred(), i.spot()),
            None => on_other(&*file),
        };
    }
    let base = Base::new(dirfd, path)?;
    let want = if flags & AT_SYMLINK_NOFOLLOW != 0 { Want::NoFollow } else { Want::Follow };
    let g = lock();
    let file = match walk(&g, &base, path, want)?.target.ok_or(Errno::ENOENT)? {
        Target::Spot(s) => return on_file(&g, &base.cred, s),
        Target::Place(p) => return on_file(&g, &base.cred, p.spot()),
        Target::Open(f) => f,
    };
    match file.place() {
        Some(p) => on_file(&g, &base.cred, p.spot()),
        None => {
            drop(g);
            on_other(&*file)
        }
    }
}

/// Finds a file and holds on to it.
fn place_at(dirfd: i32, path: &[u8], want: Want) -> Res<Arc<Place>> {
    let base = Base::new(dirfd, path)?;
    let g = names();
    let found = walk(&g, &base, path, want)?;
    found.target.ok_or(Errno::ENOENT)?.keep(found.dir.node, &found.last)
}

/// The same for a descriptor that must not be O_PATH.
pub fn on_fd<R, G: Deref<Target = Names>>(
    lock: fn() -> G,
    fd: i32,
    on_file: impl FnOnce(&Names, &Cred, Spot) -> Res<R>,
    on_other: impl FnOnce(&dyn File) -> Res<R>,
) -> Res<R> {
    let _open = open_file(fd)?;
    at(lock, fd, b"", AT_EMPTY_PATH, on_file, on_other)
}

fn umask_now() -> u32 {
    proc::current().fs.with(|f| f.clone()).with(|c| c.umask)
}

pub fn umask(new: u32) -> usize {
    proc::current().fs.with(|f| f.clone()).with(|c| core::mem::replace(&mut c.umask, new & 0o777)) as usize
}

pub fn open(dirfd: i32, path: u64, flags: u32, mode: u32) -> Res {
    open_path(dirfd, &path_arg(path, 0)?, flags, mode)
}

fn open_path(dirfd: i32, path: &[u8], mut flags: u32, mode: u32) -> Res {
    if flags & O_PATH != 0 {
        flags &= O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    } else {
        if flags & O_TMPFILE_BIT != 0 {
            let valid = flags & O_DIRECTORY != 0 && flags & O_ACCMODE != O_RDONLY;
            return Err(if valid { Errno::EOPNOTSUPP } else { Errno::EINVAL });
        }
        if flags & (O_CREAT | O_DIRECTORY) == O_CREAT | O_DIRECTORY || flags & O_DIRECT != 0 {
            return Err(Errno::EINVAL);
        }
        flags |= O_LARGEFILE;
    }
    let table = files();
    // Before anything is created: a full table must not leave a new file behind.
    let seat = table.reserve(0)?;
    let base = Base::new(dirfd, path)?;
    let creates = flags & O_CREAT != 0;
    if creates && path.ends_with(b"/") {
        walk(&names(), &base, path, Want::Parent)?;
        return Err(Errno::EISDIR);
    }
    let stay = flags & O_NOFOLLOW != 0 || creates && flags & O_EXCL != 0;
    let want = match (stay, creates) {
        (true, _) => Want::NoFollow,
        (_, true) => Want::Create,
        _ => Want::Follow,
    };
    let find = |g: &Names, create: bool| {
        let found = walk(g, &base, path, want)?;
        if found.target.is_none() && creates && !create {
            return Ok(None);
        }
        find_or_create(g, &base.cred, found, flags, mode & 0o7777 & !umask_now()).map(Some)
    };
    // Most files that O_CREAT is used for exist. Only those that do not need the tree for themselves alone.
    let there = find(&names(), false)?;
    let opening = match there {
        Some(o) => o,
        None => change(|g| find(g, true))?.ok_or(Errno::ENOENT)?,
    };
    let (file, cut) = match opening {
        Opening::File { file, created } => (open_node(&file, flags)?, (!created).then_some(file)),
        Opening::Again(old) => {
            let file = old.place().cloned();
            if flags & O_DIRECTORY != 0 && !file.as_ref().is_some_and(|f| f.is_dir()) {
                return Err(Errno::ENOTDIR);
            }
            if flags & O_PATH == 0
                && let Some(f) = &file
            {
                may(&base.cred, &f.stat()?, access_of(flags))?;
                let (want, has) = (access_of(flags), old.status());
                if f.is_reg() && is_handed_in(f) && (want & 4 != 0 && !has.readable() || want & 2 != 0 && !has.writable()) {
                    return Err(Errno::EACCES);
                }
                if f.is_reg() && access_of(flags) & 2 != 0 {
                    f.mount.may_change()?;
                }
            }
            (old.reopen(flags)?, file)
        }
    };
    if flags & O_TRUNC != 0
        && let Some(f) = cut
        && f.has_data()
    {
        f.truncate_unopened(0)?;
    }
    Ok(seat.fill(file, flags & O_CLOEXEC != 0) as usize)
}

/// `struct open_how`: flags, mode and restrictions on the walk. Asking for a restriction fails, as on kernels
/// that do not know it yet.
pub fn openat2(dirfd: i32, path: u64, how: u64, size: u64) -> Res {
    const KNOWN: u64 = (O_ACCMODE | O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_APPEND | O_NONBLOCK | O_SYNC | O_ASYNC | O_DIRECT) as u64
        | (O_LARGEFILE | O_DIRECTORY | O_NOFOLLOW | O_NOATIME | O_CLOEXEC | O_PATH | O_TMPFILE_BIT) as u64;
    if size < 24 {
        return Err(Errno::EINVAL);
    }
    if size > 4096 {
        return Err(Errno::E2BIG);
    }
    let mut more = alloc::vec![0u8; size as usize - 24];
    space().copy_in(how + 24, &mut more)?;
    if more.iter().any(|&b| b != 0) {
        return Err(Errno::E2BIG);
    }
    let [flags, mode, resolve] = words_in(how)?;
    let creates = flags & O_CREAT as u64 != 0;
    if flags & !KNOWN != 0 || resolve != 0 || mode & !0o7777 != 0 || mode != 0 && !creates {
        return Err(Errno::EINVAL);
    }
    open(dirfd, path, flags as u32, mode as u32)
}

/// The directory and name of something that is about to be created there.
fn vacant<'a>(c: &Cred, found: Found<'a>, slash_ok: bool) -> Res<(Spot<'a>, Vec<u8>)> {
    if found.target.is_some() {
        return Err(Errno::EEXIST);
    }
    let Last::Name(name) = found.last else { return Err(Errno::ENOENT) };
    if found.slash && !slash_ok {
        return Err(Errno::ENOENT);
    }
    may_add(c, found.dir)?;
    Ok((found.dir, name))
}

pub fn mkdir(dirfd: i32, path: u64, mode: u32) -> Res {
    let path = path_arg(path, 0)?;
    let base = Base::new(dirfd, &path)?;
    change(|g| {
        let found = walk(g, &base, &path, Want::Parent)?;
        let (dir, name) = vacant(&base.cred, found, true)?;
        let (gid, pass_on) = group_for(&base.cred, dir.node)?;
        let mode = mode & 0o1777 & !umask_now() | if pass_on { S_ISGID } else { 0 };
        g.mkdir(dir.node, &name, mode, (base.cred.euid, gid))?;
        Ok(0)
    })
}

pub fn mknod(dirfd: i32, path: u64, mode: u32, dev: u32) -> Res {
    let path = path_arg(path, 0)?;
    let base = Base::new(dirfd, &path)?;
    let (kind, dev) = match mode & S_IFMT {
        0 => (S_IFREG, 0),
        k @ (S_IFREG | S_IFIFO | S_IFSOCK) => (k, 0),
        S_IFDIR => return Err(Errno::EPERM),
        k @ (S_IFCHR | S_IFBLK) => (k, dev),
        _ => return Err(Errno::EINVAL),
    };
    change(|g| {
        let found = walk(g, &base, &path, Want::Parent)?;
        let (dir, name) = vacant(&base.cred, found, false)?;
        if matches!(kind, S_IFCHR | S_IFBLK) && base.cred.euid != 0 {
            return Err(Errno::EPERM);
        }
        make(g, &base.cred, dir.node, &name, kind | mode & 0o7777 & !umask_now(), dev)?;
        Ok(0)
    })
}

/// Makes the file that stands for a socket.
pub fn make_socket(path: &[u8]) -> Res<Arc<Place>> {
    let base = Base::new(AT_FDCWD, path)?;
    change(|g| {
        let found = walk(g, &base, path, Want::Parent)?;
        let (dir, name) = vacant(&base.cred, found, false).map_err(|e| if e == Errno::EEXIST { Errno::EADDRINUSE } else { e })?;
        let node = make(g, &base.cred, dir.node, &name, S_IFSOCK | 0o777 & !umask_now(), 0)?;
        Spot { node, ..dir }.keep(dir.node, &Last::Name(name))
    })
}

/// Finds one, for somebody who wants to send something there.
pub fn find_socket(path: &[u8]) -> Res<Arc<Place>> {
    let file = place_at(AT_FDCWD, path, Want::Follow).map_err(|e| if e == Errno::EINVAL { Errno::ECONNREFUSED } else { e })?;
    may(&proc::current().cred(), &file.stat()?, 2)?;
    if file.kind() == S_IFSOCK { Ok(file) } else { Err(Errno::ECONNREFUSED) }
}

pub fn symlink(target: u64, dirfd: i32, path: u64) -> Res {
    let target = path_arg(target, 0)?;
    let path = path_arg(path, 0)?;
    let base = Base::new(dirfd, &path)?;
    change(|g| {
        let found = walk(g, &base, &path, Want::Parent)?;
        let (dir, name) = vacant(&base.cred, found, false)?;
        let gid = group_for(&base.cred, dir.node)?.0;
        g.symlink(dir.node, &name, &target, (base.cred.euid, gid))?;
        Ok(0)
    })
}

pub fn link(old_fd: i32, old: u64, new_fd: i32, new: u64, flags: u32) -> Res {
    if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    let old = path_arg(old, flags)?;
    let new = path_arg(new, 0)?;
    // Holding on to it keeps the number of the file valid between the two walks.
    let file = if old.is_empty() {
        let p = proc::current();
        match old_fd {
            AT_FDCWD => p.fs.with(|f| f.clone()).with(|c| c.cwd.clone()),
            fd => files().get(fd)?.place().cloned().ok_or(Errno::EXDEV)?,
        }
    } else {
        let want = if flags & AT_SYMLINK_FOLLOW != 0 { Want::Follow } else { Want::NoFollow };
        place_at(old_fd, &old, want).map_err(|e| if e == Errno::EINVAL { Errno::EXDEV } else { e })?
    };
    let base = Base::new(new_fd, &new)?;
    change(|g| {
        let found = walk(g, &base, &new, Want::Parent)?;
        let (dir, name) = vacant(&base.cred, found, false)?;
        if !Arc::ptr_eq(dir.mount, &file.mount) || matches!(file.node, Node::Proc(..)) {
            return Err(Errno::EXDEV);
        }
        if file.is_dir() {
            return Err(Errno::EPERM);
        }
        if file.stat()?.nlink == 0 {
            return Err(Errno::ENOENT);
        }
        g.link(file.node, dir.node, &name)?;
        Ok(0)
    })
}

fn is_dir(n: Node) -> Res<bool> {
    Ok(stat_node(n)?.mode & S_IFMT == S_IFDIR)
}

/// The existing file behind a name that is about to go away.
fn victim(target: Option<Target>) -> Res<Spot> {
    match target {
        Some(Target::Spot(s)) => Ok(s),
        Some(Target::Place(_) | Target::Open(_)) => Err(Errno::EPERM),
        None => Err(Errno::ENOENT),
    }
}

pub fn unlink(dirfd: i32, path: u64) -> Res {
    let path = path_arg(path, 0)?;
    let base = Base::new(dirfd, &path)?;
    change(|g| {
        let Found { dir, last, slash, target } = walk(g, &base, &path, Want::Parent)?;
        let Last::Name(name) = last else { return Err(Errno::EISDIR) };
        dir.mount.may_change()?;
        let file = victim(target)?;
        let folder = is_dir(file.node)?;
        if slash {
            return Err(if folder { Errno::EISDIR } else { Errno::ENOTDIR });
        }
        may_change_dir(&base.cred, dir.node, Some(file.node))?;
        if folder {
            return Err(Errno::EISDIR);
        }
        check_uncovered(g, dir, file)?;
        g.unlink(dir.node, &name)?;
        Ok(0)
    })
}

pub fn rmdir(dirfd: i32, path: u64) -> Res {
    let path = path_arg(path, 0)?;
    let base = Base::new(dirfd, &path)?;
    change(|g| {
        let Found { dir, last, target, .. } = walk(g, &base, &path, Want::Parent)?;
        let name = match last {
            Last::Name(n) => n,
            Last::Dot => return Err(Errno::EINVAL),
            Last::DotDot => return Err(Errno::ENOTEMPTY),
            Last::Root => return Err(Errno::EBUSY),
        };
        dir.mount.may_change()?;
        let file = victim(target)?;
        may_change_dir(&base.cred, dir.node, Some(file.node))?;
        if !is_dir(file.node)? {
            return Err(Errno::ENOTDIR);
        }
        check_uncovered(g, dir, file)?;
        g.rmdir(dir.node, &name)?;
        Ok(0)
    })
}

pub fn rename(old_fd: i32, old: u64, new_fd: i32, new: u64, flags: u32) -> Res {
    const NOREPLACE: u32 = ondol_fs::RENAME_NOREPLACE;
    const EXCHANGE: u32 = ondol_fs::RENAME_EXCHANGE;
    if flags & !(NOREPLACE | EXCHANGE) != 0 || flags == NOREPLACE | EXCHANGE {
        return Err(Errno::EINVAL);
    }
    let (old, new) = (path_arg(old, 0)?, path_arg(new, 0)?);
    let (from_base, to_base) = (Base::new(old_fd, &old)?, Base::new(new_fd, &new)?);
    change(|g| rename_in(g, (&from_base, &old), (&to_base, &new), flags))
}

fn rename_in(g: &Names, (from_base, old): (&Base, &[u8]), (to_base, new): (&Base, &[u8]), flags: u32) -> Res {
    const NOREPLACE: u32 = ondol_fs::RENAME_NOREPLACE;
    const EXCHANGE: u32 = ondol_fs::RENAME_EXCHANGE;
    let cred = &from_base.cred;
    let from = walk(g, from_base, old, Want::Parent)?;
    let to = walk(g, to_base, new, Want::Parent)?;
    let (from_dir, to_dir) = (from.dir, to.dir);
    if !Arc::ptr_eq(from_dir.mount, to_dir.mount) {
        return Err(Errno::EXDEV);
    }
    let Last::Name(from_name) = from.last else { return Err(Errno::EBUSY) };
    let Last::Name(to_name) = to.last else {
        return Err(if flags & NOREPLACE != 0 { Errno::EEXIST } else { Errno::EBUSY });
    };
    from_dir.mount.may_change()?;
    if matches!(from_dir.node, Node::Proc(..)) {
        return Err(Errno::EPERM);
    }
    let file = victim(from.target)?;
    let other = match to.target {
        None if flags & EXCHANGE != 0 => return Err(Errno::ENOENT),
        Some(_) if flags & NOREPLACE != 0 => return Err(Errno::EEXIST),
        None => None,
        some => Some(victim(some)?),
    };
    let moves_dir = is_dir(file.node)?;
    let receives_dir = match other {
        Some(o) if flags & EXCHANGE != 0 => is_dir(o.node)?,
        _ => moves_dir,
    };
    if !moves_dir && from.slash || !receives_dir && to.slash {
        return Err(Errno::ENOTDIR);
    }
    may_change_dir(cred, from_dir.node, Some(file.node))?;
    may_change_dir(cred, to_dir.node, other.map(|o| o.node))?;
    check_uncovered(g, from_dir, file)?;
    if let Some(o) = other {
        check_uncovered(g, to_dir, o)?;
    }
    if moves_dir && from_dir != to_dir {
        // Its ".." changes.
        may(cred, &stat_node(file.node)?, 2)?;
    }
    if stat_node(to_dir.node)?.nlink == 0 {
        return Err(Errno::ENOENT);
    }
    g.rename((from_dir.node, &from_name), (to_dir.node, &to_name), flags)?;
    Ok(0)
}

pub fn readlink(dirfd: i32, path: u64, out: u64, size: i32) -> Res {
    if size <= 0 {
        return Err(Errno::EINVAL);
    }
    let path = path_arg(path, AT_EMPTY_PATH)?;
    let not_a_link = if path.is_empty() { Errno::ENOENT } else { Errno::EINVAL };
    if path.is_empty() && dirfd == AT_FDCWD {
        return Err(Errno::ENOENT);
    }
    let read = |g: &Names, _: &Cred, s: Spot| match s.node {
        Node::Proc(_, p) if p.mode() & S_IFMT == S_IFLNK => Ok((s.node, Vec::new())),
        Node::Proc(..) => Err(not_a_link),
        n if stat_node(n)?.mode & S_IFMT == S_IFLNK => Ok((n, g.readlink(n)?)),
        _ => Err(not_a_link),
    };
    let (node, mut text) = at(names, dirfd, &path, AT_SYMLINK_NOFOLLOW, read, |_| Err(not_a_link))?;
    if let Node::Proc(view, p) = node {
        // Locks the tree for itself, to spell the name of an open file.
        text = p.readlink(view)?;
    }
    let n = text.len().min(size as usize);
    space().copy_out(out, &text[..n])?;
    Ok(n)
}

pub fn getcwd(out: u64, size: u64) -> Res {
    let ctx = proc::current().fs.with(|f| f.clone()).with(|c| c.clone());
    let mut path = ctx.cwd.dir_path(&names(), &ctx.root)?;
    path.push(0);
    if path.len() as u64 > size {
        return Err(Errno::ERANGE);
    }
    space().copy_out(out, &path)?;
    Ok(path.len())
}

/// A directory that the caller may enter.
fn enterable(dir: Arc<Place>) -> Res<Arc<Place>> {
    if !dir.is_dir() {
        return Err(Errno::ENOTDIR);
    }
    may(&proc::current().cred(), &dir.stat()?, 1)?;
    Ok(dir)
}

fn dir_at(path: u64) -> Res<Arc<Place>> {
    let dir = place_at(AT_FDCWD, &path_arg(path, 0)?, Want::Follow);
    enterable(dir.map_err(|e| if e == Errno::EINVAL { Errno::ENOTDIR } else { e })?)
}

fn go_to(dir: Arc<Place>) -> Res {
    let ctx = proc::current().fs.with(|f| f.clone());
    let left = ctx.with(|c| core::mem::replace(&mut c.cwd, dir));
    drop(left);
    Ok(0)
}

pub fn chdir(path: u64) -> Res {
    go_to(dir_at(path)?)
}

pub fn fchdir(fd: i32) -> Res {
    let dir = enterable(files().get(fd)?.place().cloned().ok_or(Errno::ENOTDIR)?)?;
    check_ours(&names(), dir.spot())?;
    go_to(dir)
}

fn root_only() -> Res<()> {
    if proc::current().cred().euid == 0 { Ok(()) } else { Err(Errno::EPERM) }
}

pub fn chroot(path: u64) -> Res {
    let dir = dir_at(path)?;
    root_only()?;
    let ctx = proc::current().fs.with(|f| f.clone());
    let left = ctx.with(|c| core::mem::replace(&mut c.root, dir));
    drop(left);
    Ok(0)
}

/// A regular file that the caller may write, for truncate().
pub fn writable_file(path: u64) -> Res<Arc<Place>> {
    let file = place_at(AT_FDCWD, &path_arg(path, 0)?, Want::Follow)?;
    match file.kind() {
        S_IFDIR => return Err(Errno::EISDIR),
        S_IFREG => {}
        _ => return Err(Errno::EINVAL),
    }
    file.mount.may_change()?;
    may(&proc::current().cred(), &file.stat()?, 2)?;
    if file.has_data() { Ok(file) } else { Err(Errno::EPERM) }
}

pub fn mount(what: u64, target: u64, kind: u64, flags: u64, data: u64) -> Res {
    const BIND: u64 = 4096;
    const MOVE: u64 = 8192;
    const REMOUNT: u64 = 32;
    /// Changes how a mount passes others on.
    const OTHER: u64 = 15 << 17;
    let string = |va: u64| if va == 0 { Ok(Vec::new()) } else { space().cstr(va, PATH_MAX) };
    let (kind, what, data) = (string(kind)?, string(what)?, string(data)?);
    let at = place_at(AT_FDCWD, &path_arg(target, 0)?, Want::Follow)?;
    root_only()?;
    // The other path: what to bind or to move, or the disk.
    let from = match flags & (BIND | MOVE) != 0 || kind == vfs::DISK_FS {
        _ if flags & REMOUNT != 0 => None,
        true if what.is_empty() => return Err(Errno::EINVAL),
        true => Some(place_at(AT_FDCWD, &what, Want::Follow)?),
        false => None,
    };
    let plain = flags & (BIND | MOVE | REMOUNT | OTHER) == 0;
    let layers = if plain && kind == b"overlay" { Some(layers(&data)?) } else { None };
    vfs::mount(at, from, Request { what: &what, kind: &kind, flags, data: &data, layers })?;
    Ok(0)
}

/// What the options of an overlay lead to.
fn layers(data: &[u8]) -> Res<Layers> {
    let find = |p: &Vec<u8>| place_at(AT_FDCWD, p, Want::Follow);
    let paths = Paths::parse(data)?;
    let lower = paths.lower.iter().map(find).collect::<Res<_>>()?;
    let upper = paths.upper.as_ref().map(|(u, w)| Ok::<_, Errno>((find(u)?, find(w)?))).transpose()?;
    Ok(Layers { lower, upper, options: String::from_utf8_lossy(data).into_owned() })
}

pub fn umount(target: u64, flags: u32) -> Res {
    const FORCE: u32 = 1;
    const DETACH: u32 = 2;
    const NOFOLLOW: u32 = 8;
    if flags & !(FORCE | DETACH | NOFOLLOW) != 0 {
        return Err(Errno::EINVAL);
    }
    let want = if flags & NOFOLLOW != 0 { Want::NoFollow } else { Want::Follow };
    let at = place_at(AT_FDCWD, &path_arg(target, 0)?, want)?;
    root_only()?;
    vfs::unmount(at, flags & DETACH != 0)?;
    Ok(0)
}

/// The disk that a path means.
fn disk_at(path: &[u8]) -> Res<Partition> {
    let at = place_at(AT_FDCWD, path, Want::Follow)?;
    if at.kind() == S_IFBLK { vfs::disk_of(at.rdev()) } else { Err(Errno::ENOTBLK) }
}

fn machine_only() -> Res<()> {
    if proc::rules_machine() { Ok(()) } else { Err(Errno::EPERM) }
}

pub fn swapon(path: u64, flags: u64) -> Res {
    const KNOWN: u64 = 0x7_ffff;
    machine_only()?;
    if flags & !KNOWN != 0 {
        return Err(Errno::EINVAL);
    }
    let path = path_arg(path, 0)?;
    // A file will not do.
    let disk = disk_at(&path).map_err(|e| if e == Errno::ENOTBLK { Errno::EINVAL } else { e })?;
    swap::on(disk, &path)?;
    Ok(0)
}

pub fn swapoff(path: u64) -> Res {
    machine_only()?;
    let disk = disk_at(&path_arg(path, 0)?).map_err(|e| if e == Errno::ENOTBLK { Errno::EINVAL } else { e })?;
    swap::off(&disk)?;
    Ok(0)
}

pub fn pivot_root(new: u64, old: u64) -> Res {
    root_only()?;
    let (new, old) = (dir_at(new)?, dir_at(old)?);
    vfs::pivot_root(new, old)?;
    Ok(0)
}

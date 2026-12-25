//! System calls that work on names: open, mkdir, unlink, rename, links, working directory, mounts.

use super::{files, open_file, space, words_in};
use crate::errno::{Errno, Res};
use crate::proc::{self, Cred};
use crate::vfs::abi::*;
use crate::vfs::{
    self, Base, File, Found, Ino, Inode, Last, Names, Node, Opening, PATH_MAX, Target, Want, access_of, change, dir_path, edit,
    find_or_create, group_for, inode_of, make, may, may_change_dir, names, note_name, open_node, stat_node, walk,
};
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

/// Finds what a path means, or the descriptor itself for an empty path. `on_node` runs while the tree is locked
/// with `lock`, which is `names` or `edit`; `on_file` gets the files that have no inode, like pipes.
pub fn at<R, G: Deref<Target = Names>>(
    lock: fn() -> G,
    dirfd: i32,
    path: &[u8],
    flags: u32,
    on_node: impl FnOnce(&Names, &Cred, Node) -> Res<R>,
    on_file: impl FnOnce(&dyn File) -> Res<R>,
) -> Res<R> {
    if path.is_empty() {
        let p = proc::current();
        if dirfd == AT_FDCWD {
            let cwd = p.fs.with(|f| f.clone()).with(|c| c.cwd.clone());
            return on_node(&lock(), &p.cred(), cwd.node);
        }
        let file = files().get(dirfd)?;
        return match file.inode() {
            Some(i) => on_node(&lock(), &p.cred(), i.node),
            None => on_file(&*file),
        };
    }
    let base = Base::new(dirfd, path)?;
    let want = if flags & AT_SYMLINK_NOFOLLOW != 0 { Want::NoFollow } else { Want::Follow };
    let g = lock();
    let file = match walk(&g, &base, path, want)?.target()? {
        Target::Node(n) => return on_node(&g, &base.cred, n),
        Target::Inode(i) => return on_node(&g, &base.cred, i.node),
        Target::Open(f) => f,
    };
    match file.inode() {
        Some(i) => on_node(&g, &base.cred, i.node),
        None => {
            drop(g);
            on_file(&*file)
        }
    }
}

/// The same for a descriptor that must not be O_PATH.
pub fn on_fd<R, G: Deref<Target = Names>>(
    lock: fn() -> G,
    fd: i32,
    on_node: impl FnOnce(&Names, &Cred, Node) -> Res<R>,
    on_file: impl FnOnce(&dyn File) -> Res<R>,
) -> Res<R> {
    let _open = open_file(fd)?;
    at(lock, fd, b"", AT_EMPTY_PATH, on_node, on_file)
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
        Opening::Inode { inode, created } => (open_node(&inode, flags)?, (!created).then_some(inode)),
        Opening::Again(old) => {
            let inode = old.inode().cloned();
            if flags & O_DIRECTORY != 0 && !inode.as_ref().is_some_and(|i| i.is_dir()) {
                return Err(Errno::ENOTDIR);
            }
            if flags & O_PATH == 0
                && let Some(i) = &inode
            {
                may(&base.cred, &i.stat()?, access_of(flags))?;
            }
            (old.reopen(flags)?, inode)
        }
    };
    if flags & O_TRUNC != 0
        && let Some(i) = cut
        && i.is_reg()
        && i.disk().is_ok()
    {
        i.truncate_unopened(0)?;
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
fn vacant(g: &Names, c: &Cred, found: Found, slash_ok: bool) -> Res<(Ino, Vec<u8>)> {
    if found.target.is_some() {
        return Err(Errno::EEXIST);
    }
    let (Node::Disk(dir), Last::Name(name)) = (found.dir, found.last) else { return Err(Errno::ENOENT) };
    if found.slash && !slash_ok || g.attr(dir)?.nlink == 0 {
        return Err(Errno::ENOENT);
    }
    may_change_dir(g, c, found.dir, None)?;
    Ok((dir, name))
}

pub fn mkdir(dirfd: i32, path: u64, mode: u32) -> Res {
    let path = path_arg(path, 0)?;
    let base = Base::new(dirfd, &path)?;
    change(|g| {
        let found = walk(g, &base, &path, Want::Parent)?;
        let (dir, name) = vacant(g, &base.cred, found, true)?;
        let (gid, pass_on) = group_for(g, &base.cred, dir)?;
        let mode = mode & 0o1777 & !umask_now() | if pass_on { S_ISGID } else { 0 };
        g.mkdir(dir, &name, mode, base.cred.euid, gid)?;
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
        let (dir, name) = vacant(g, &base.cred, found, false)?;
        if matches!(kind, S_IFCHR | S_IFBLK) && base.cred.euid != 0 {
            return Err(Errno::EPERM);
        }
        make(g, &base.cred, dir, &name, kind | mode & 0o7777 & !umask_now(), dev)?;
        Ok(0)
    })
}

/// Makes the file that stands for a socket.
pub fn make_socket(path: &[u8]) -> Res<Arc<Inode>> {
    let base = Base::new(AT_FDCWD, path)?;
    change(|g| {
        let found = walk(g, &base, path, Want::Parent)?;
        let (dir, name) = vacant(g, &base.cred, found, false).map_err(|e| if e == Errno::EEXIST { Errno::EADDRINUSE } else { e })?;
        let ino = make(g, &base.cred, dir, &name, S_IFSOCK | 0o777 & !umask_now(), 0)?;
        inode_of(g, Node::Disk(ino))
    })
}

/// Finds one, for somebody who wants to send something there.
pub fn find_socket(path: &[u8]) -> Res<Arc<Inode>> {
    let look = |g: &Names, c: &Cred, n: Node| {
        let s = stat_node(g, n)?;
        may(c, &s, 2)?;
        if s.mode & S_IFMT == S_IFSOCK { inode_of(g, n) } else { Err(Errno::ECONNREFUSED) }
    };
    if path.is_empty() {
        return Err(Errno::ENOENT);
    }
    at(names, AT_FDCWD, path, 0, look, |_| Err(Errno::ECONNREFUSED))
}

pub fn symlink(target: u64, dirfd: i32, path: u64) -> Res {
    let target = path_arg(target, 0)?;
    let path = path_arg(path, 0)?;
    let base = Base::new(dirfd, &path)?;
    change(|g| {
        let found = walk(g, &base, &path, Want::Parent)?;
        let (dir, name) = vacant(g, &base.cred, found, false)?;
        let gid = group_for(g, &base.cred, dir)?.0;
        g.symlink(dir, &name, &target, base.cred.euid, gid)?;
        Ok(0)
    })
}

pub fn link(old_fd: i32, old: u64, new_fd: i32, new: u64, flags: u32) -> Res {
    if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    let old = path_arg(old, flags)?;
    let new = path_arg(new, 0)?;
    let how = if flags & AT_SYMLINK_FOLLOW != 0 { 0 } else { AT_SYMLINK_NOFOLLOW };
    // The reference keeps the number of the file valid between the two walks.
    let file = at(names, old_fd, &old, how, |g, _, n| inode_of(g, n), |_| Err(Errno::EXDEV))?;
    let base = Base::new(new_fd, &new)?;
    change(|g| {
        let found = walk(g, &base, &new, Want::Parent)?;
        let (dir, name) = vacant(g, &base.cred, found, false)?;
        let Node::Disk(ino) = file.node else { return Err(Errno::EXDEV) };
        if file.is_dir() {
            return Err(Errno::EPERM);
        }
        if g.attr(ino)?.nlink == 0 {
            return Err(Errno::ENOENT);
        }
        g.link(ino, dir, &name)?;
        Ok(0)
    })
}

fn is_dir(g: &Names, n: Node) -> Res<bool> {
    Ok(stat_node(g, n)?.mode & S_IFMT == S_IFDIR)
}

/// The existing node behind a name that is about to go away.
fn victim(target: Option<Target>) -> Res<Node> {
    match target {
        Some(Target::Node(n)) => Ok(n),
        Some(Target::Inode(_) | Target::Open(_)) => Err(Errno::EPERM),
        None => Err(Errno::ENOENT),
    }
}

pub fn unlink(dirfd: i32, path: u64) -> Res {
    let path = path_arg(path, 0)?;
    let base = Base::new(dirfd, &path)?;
    change(|g| {
        let Found { dir, last, slash, target, .. } = walk(g, &base, &path, Want::Parent)?;
        let Last::Name(name) = last else { return Err(Errno::EISDIR) };
        let node = victim(target)?;
        let folder = is_dir(g, node)?;
        if slash {
            return Err(if folder { Errno::EISDIR } else { Errno::ENOTDIR });
        }
        may_change_dir(g, &base.cred, dir, Some(node))?;
        if folder {
            return Err(Errno::EISDIR);
        }
        let Node::Disk(d) = dir else { return Err(Errno::EPERM) };
        g.unlink(d, &name)?;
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
        let node = victim(target)?;
        may_change_dir(g, &base.cred, dir, Some(node))?;
        if !is_dir(g, node)? {
            return Err(Errno::ENOTDIR);
        }
        match (dir, node) {
            (Node::Disk(d), Node::Disk(_)) => g.rmdir(d, &name)?,
            // Something is mounted there.
            (Node::Disk(_), Node::Proc(_)) => return Err(Errno::EBUSY),
            _ => return Err(Errno::EPERM),
        }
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
    let (from_dir, to_dir) = match (from.dir, to.dir) {
        (Node::Disk(a), Node::Disk(b)) => (a, b),
        (Node::Proc(_), Node::Proc(_)) => return Err(Errno::EPERM),
        _ => return Err(Errno::EXDEV),
    };
    let Last::Name(from_name) = from.last else { return Err(Errno::EBUSY) };
    let Last::Name(to_name) = to.last else {
        return Err(if flags & NOREPLACE != 0 { Errno::EEXIST } else { Errno::EBUSY });
    };
    let node = victim(from.target)?;
    let other = match to.target {
        None if flags & EXCHANGE != 0 => return Err(Errno::ENOENT),
        Some(_) if flags & NOREPLACE != 0 => return Err(Errno::EEXIST),
        None => None,
        some => Some(victim(some)?),
    };
    let moves_dir = is_dir(g, node)?;
    let receives_dir = match other {
        Some(n) if flags & EXCHANGE != 0 => is_dir(g, n)?,
        _ => moves_dir,
    };
    if !moves_dir && from.slash || !receives_dir && to.slash {
        return Err(Errno::ENOTDIR);
    }
    let Node::Disk(ino) = node else { return Err(Errno::EBUSY) };
    let other = match other {
        Some(Node::Proc(_)) => return Err(Errno::EBUSY),
        Some(Node::Disk(i)) => Some(i),
        None => None,
    };
    may_change_dir(g, cred, from.dir, Some(node))?;
    may_change_dir(g, cred, to.dir, other.map(Node::Disk))?;
    if moves_dir && from_dir != to_dir {
        // Its ".." changes.
        may(cred, &stat_node(g, node)?, 2)?;
    }
    if g.attr(to_dir)?.nlink == 0 {
        return Err(Errno::ENOENT);
    }
    g.rename(from_dir, &from_name, to_dir, &to_name, flags)?;
    note_name(ino, to_dir, &to_name);
    if let Some(i) = other
        && flags & EXCHANGE != 0
    {
        note_name(i, from_dir, &from_name);
    }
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
    let read = |g: &Names, _: &Cred, n: Node| match n {
        Node::Disk(ino) if stat_node(g, n)?.mode & S_IFMT == S_IFLNK => Ok((n, g.readlink(ino)?)),
        Node::Proc(p) if p.mode() & S_IFMT == S_IFLNK => Ok((n, Vec::new())),
        _ => Err(not_a_link),
    };
    let (node, mut text) = at(names, dirfd, &path, AT_SYMLINK_NOFOLLOW, read, |_| Err(not_a_link))?;
    if let Node::Proc(p) = node {
        // Locks the tree for itself, to spell the name of an open file.
        text = p.readlink()?;
    }
    let n = text.len().min(size as usize);
    space().copy_out(out, &text[..n])?;
    Ok(n)
}

pub fn getcwd(out: u64, size: u64) -> Res {
    let ctx = proc::current().fs.with(|f| f.clone()).with(|c| c.clone());
    let mut path = dir_path(&names(), ctx.cwd.node, ctx.root.node)?;
    path.push(0);
    if path.len() as u64 > size {
        return Err(Errno::ERANGE);
    }
    space().copy_out(out, &path)?;
    Ok(path.len())
}

/// A directory that the caller may enter.
fn enterable(g: &Names, c: &Cred, n: Node) -> Res<Arc<Inode>> {
    let s = stat_node(g, n)?;
    if s.mode & S_IFMT != S_IFDIR {
        return Err(Errno::ENOTDIR);
    }
    may(c, &s, 1)?;
    inode_of(g, n)
}

fn go_to(dir: Arc<Inode>) -> Res {
    let ctx = proc::current().fs.with(|f| f.clone());
    let left = ctx.with(|c| core::mem::replace(&mut c.cwd, dir));
    drop(left);
    Ok(0)
}

pub fn chdir(path: u64) -> Res {
    go_to(at(names, AT_FDCWD, &path_arg(path, 0)?, 0, enterable, |_| Err(Errno::ENOTDIR))?)
}

pub fn fchdir(fd: i32) -> Res {
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    go_to(at(names, fd, b"", AT_EMPTY_PATH, enterable, |_| Err(Errno::ENOTDIR))?)
}

fn root_only() -> Res<()> {
    if proc::current().cred().euid == 0 { Ok(()) } else { Err(Errno::EPERM) }
}

pub fn chroot(path: u64) -> Res {
    let dir = at(names, AT_FDCWD, &path_arg(path, 0)?, 0, enterable, |_| Err(Errno::ENOTDIR))?;
    root_only()?;
    let ctx = proc::current().fs.with(|f| f.clone());
    let left = ctx.with(|c| core::mem::replace(&mut c.root, dir));
    drop(left);
    Ok(0)
}

/// A regular file that the caller may write, for truncate().
pub fn writable_file(path: u64) -> Res<Arc<Inode>> {
    let check = |g: &Names, c: &Cred, n: Node| {
        let s = stat_node(g, n)?;
        match s.mode & S_IFMT {
            S_IFDIR => return Err(Errno::EISDIR),
            S_IFREG => {}
            _ => return Err(Errno::EINVAL),
        }
        may(c, &s, 2)?;
        match n {
            Node::Disk(_) => inode_of(g, n),
            Node::Proc(_) => Err(Errno::EPERM),
        }
    };
    at(names, AT_FDCWD, &path_arg(path, 0)?, 0, check, |_| Err(Errno::EINVAL))
}

/// Besides the root there are procfs, sysfs and devpts, each in one place at a time.
pub fn mount(target: u64, kind: u64, flags: u64) -> Res {
    const RDONLY: u64 = 1;
    const REMOUNT: u64 = 32;
    let target = path_arg(target, 0)?;
    let kind = if kind == 0 { Vec::new() } else { space().cstr(kind, PATH_MAX)? };
    root_only()?;
    let cover = |g: &Names, _: &Cred, node: Node| {
        if flags & REMOUNT != 0 {
            let mounted = match node {
                Node::Disk(ino) => ino == ondol_fs::ROOT,
                Node::Proc(p) => p.is_root(),
            };
            return if mounted && flags & RDONLY == 0 { Ok(0) } else { Err(Errno::EINVAL) };
        }
        let s = stat_node(g, node)?;
        if s.mode & S_IFMT != S_IFDIR {
            return Err(Errno::ENOTDIR);
        }
        let top = vfs::pseudo_fs(&kind).ok_or(Errno::ENODEV)?.root;
        if s.nlink == 0 {
            // Its number will be that of another file one day.
            return Err(Errno::ENOENT);
        }
        if node == Node::Disk(ondol_fs::ROOT) {
            // Every path begins there without looking for a mount, so nobody could take it off again.
            return Err(Errno::EBUSY);
        }
        vfs::mount(node, top()).map(|_| 0)
    };
    at(edit, AT_FDCWD, &target, 0, cover, |_| Err(Errno::ENOTDIR))
}

pub fn umount(target: u64, flags: u32) -> Res {
    if flags & !0xf != 0 {
        return Err(Errno::EINVAL);
    }
    let target = path_arg(target, 0)?;
    root_only()?;
    let uncover = |_: &Names, _: &Cred, node: Node| match node {
        Node::Proc(p) if p.is_root() => {
            vfs::unmount(p);
            Ok(0)
        }
        Node::Disk(ondol_fs::ROOT) => Err(Errno::EBUSY),
        _ => Err(Errno::EINVAL),
    };
    at(edit, AT_FDCWD, &target, 0, uncover, |_| Err(Errno::EINVAL))
}

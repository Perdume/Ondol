//! Open files: what a descriptor points to.

use super::abi::*;
use super::inode::{inode_of, stat_node};
use super::path::may;
use super::proc::PNode;
use super::{Found, Inode, Last, Locks, Names, Node, Stat, Target, dev, names};
use crate::errno::{Errno, Res};
use crate::mm::pieces::Pieces;
use crate::mm::user::Uio;
use crate::proc::Cred;
use crate::sync::{KCell, SleepMutex};
use crate::{pipe, tty};
use alloc::sync::Arc;
use alloc::string::String;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Access mode and status flags of an open file, shared by every descriptor that refers to it.
pub struct Status {
    flags: AtomicU32,
    /// Never used twice. Owns the file's flock and OFD locks.
    pub id: u64,
}

/// Numbers that are never reused, for descriptor tables and open files.
pub(super) fn fresh_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl Status {
    /// Flags that F_GETFL shows. The rest of what open() takes only matters while opening.
    const KEPT: u32 = O_ACCMODE | O_APPEND | O_NONBLOCK | O_SYNC | O_ASYNC | O_DIRECTORY | O_NOFOLLOW | O_NOATIME | O_PATH | O_LARGEFILE;
    /// Flags that F_SETFL may change.
    const SETTABLE: u32 = O_APPEND | O_NONBLOCK | O_ASYNC | O_NOATIME;

    pub fn new(flags: u32) -> Self {
        Status { flags: AtomicU32::new(flags & Self::KEPT), id: fresh_id() }
    }
    pub fn flags(&self) -> u32 {
        self.flags.load(Ordering::Relaxed)
    }
    pub fn change(&self, flags: u32) {
        self.update(Self::SETTABLE, flags);
    }
    pub fn set_nonblock(&self, on: bool) {
        self.update(O_NONBLOCK, if on { O_NONBLOCK } else { 0 });
    }
    /// Replaces the bits of `which`.
    fn update(&self, which: u32, flags: u32) {
        let _ = self.flags.try_update(Ordering::Relaxed, Ordering::Relaxed, |f| Some(f & !which | flags & which));
    }
    pub fn is_path(&self) -> bool {
        self.flags() & O_PATH != 0
    }
    pub fn readable(&self) -> bool {
        !self.is_path() && matches!(self.flags() & O_ACCMODE, O_RDONLY | O_RDWR)
    }
    pub fn writable(&self) -> bool {
        !self.is_path() && matches!(self.flags() & O_ACCMODE, O_WRONLY | O_RDWR)
    }
    pub fn nonblock(&self) -> bool {
        self.flags() & O_NONBLOCK != 0
    }
    pub fn append(&self) -> bool {
        self.flags() & O_APPEND != 0
    }
    /// Every write must be on the disk before it returns.
    pub fn sync(&self) -> bool {
        self.flags() & O_DSYNC != 0
    }
}

/// Takes a directory entry: name, inode number, type and the cookie behind it.
/// Returns false for an entry that no longer fits.
pub type Entry<'a> = dyn FnMut(&[u8], u64, u8, u64) -> bool + 'a;

/// An open file description. The access mode has been checked before `read` and `write` are called.
/// Dropping one must not sleep.
#[allow(unused_variables)]
pub trait File: Send + Sync {
    fn status(&self) -> &Status;
    fn stat(&self) -> Res<Stat>;
    fn read(&self, u: &mut Uio) -> Res {
        Err(Errno::EINVAL)
    }
    fn write(&self, u: &mut Uio) -> Res {
        Err(Errno::EINVAL)
    }
    fn pread(&self, u: &mut Uio, off: u64) -> Res {
        Err(Errno::ESPIPE)
    }
    fn pwrite(&self, u: &mut Uio, off: u64) -> Res {
        Err(Errno::ESPIPE)
    }
    fn seek(&self, off: i64, whence: u32) -> Res<u64> {
        Err(Errno::ESPIPE)
    }
    /// Everything that is true right now, as POLL* bits.
    fn poll(&self) -> u32 {
        POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM
    }
    /// Counts events: in the lower half those that may have brought something to read, in the
    /// upper half those that may have made room to write. Edge-triggered epoll tells of a file
    /// again when this has changed.
    fn news(&self) -> u64 {
        0
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> Res {
        Err(Errno::ENOTTY)
    }
    /// The size of a pipe, after changing it to at least `new` bytes.
    fn pipe_size(&self, new: Option<usize>) -> Res {
        Err(Errno::EBADF)
    }
    /// The object itself, for calls that are only for one kind of file. See `epoll::special`.
    fn special(&self) -> Option<&dyn Any> {
        None
    }
    fn inode(&self) -> Option<&Arc<Inode>> {
        None
    }
    /// Where locks on this object are kept.
    fn locks(&self) -> Option<&Locks> {
        self.inode().map(|i| &i.locks)
    }
    /// Opens the same object again, for /proc/PID/fd/N.
    fn reopen(&self, flags: u32) -> Res<Arc<dyn File>> {
        Err(Errno::ENXIO)
    }
    /// The text of the /proc/PID/fd/N link.
    fn label(&self) -> String {
        "anon_inode:[file]".into()
    }
    /// Lists the directory from the current position.
    fn readdir(&self, each: &mut Entry) -> Res<()> {
        Err(Errno::ENOTDIR)
    }
}

/// New position for a seek in something of the given size.
fn seek_to(pos: u64, size: u64, off: i64, whence: u32) -> Res<u64> {
    let base = match whence {
        SEEK_SET => 0,
        SEEK_CUR => pos as i64,
        SEEK_END => size as i64,
        SEEK_DATA | SEEK_HOLE => {
            if off < 0 || off as u64 >= size {
                return Err(Errno::ENXIO);
            }
            // The only hole reported is the one behind the end of the file.
            return Ok(if whence == SEEK_DATA { off as u64 } else { size });
        }
        _ => return Err(Errno::EINVAL),
    };
    match base.checked_add(off) {
        Some(p) if p >= 0 => Ok(p as u64),
        Some(_) => Err(Errno::EINVAL),
        None => Err(Errno::EOVERFLOW),
    }
}

pub(crate) struct RegFile {
    st: Status,
    inode: Arc<Inode>,
    pos: SleepMutex<u64>,
}

impl Drop for RegFile {
    fn drop(&mut self) {
        if self.st.writable() {
            self.inode.end_write();
        }
        self.inode.locks.drop_file(self.st.id);
    }
}

impl File for RegFile {
    fn status(&self) -> &Status {
        &self.st
    }
    fn stat(&self) -> Res<Stat> {
        self.inode.stat()
    }
    fn read(&self, u: &mut Uio) -> Res {
        let mut pos = self.pos.lock();
        let n = self.inode.read_uio(u, *pos)?;
        *pos += n as u64;
        Ok(n)
    }
    fn write(&self, u: &mut Uio) -> Res {
        let mut pos = self.pos.lock();
        let at = if self.st.append() { None } else { Some(*pos) };
        let (n, end) = self.inode.write_uio(u, at, self.st.sync())?;
        *pos = end;
        Ok(n)
    }
    fn pread(&self, u: &mut Uio, off: u64) -> Res {
        self.inode.read_uio(u, off)
    }
    fn pwrite(&self, u: &mut Uio, off: u64) -> Res {
        // Linux appends even here when the file was opened with O_APPEND.
        let at = if self.st.append() { None } else { Some(off) };
        Ok(self.inode.write_uio(u, at, self.st.sync())?.0)
    }
    fn seek(&self, off: i64, whence: u32) -> Res<u64> {
        let mut pos = self.pos.lock();
        let size = self.inode.size();
        *pos = seek_to(*pos, size, off, whence)?;
        Ok(*pos)
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> Res {
        if cmd != FIONREAD {
            return Err(Errno::ENOTTY);
        }
        let left = self.inode.size() as i64 - *self.pos.lock() as i64;
        crate::sched::current().space().put(arg, &(left.clamp(i32::MIN as i64, i32::MAX as i64) as i32))?;
        Ok(0)
    }
    fn inode(&self) -> Option<&Arc<Inode>> {
        Some(&self.inode)
    }
    fn reopen(&self, flags: u32) -> Res<Arc<dyn File>> {
        open_node(&self.inode, flags)
    }
    fn label(&self) -> String {
        self.inode.path()
    }
}

pub(crate) struct DirFile {
    st: Status,
    inode: Arc<Inode>,
    pos: SleepMutex<u64>,
}

impl Drop for DirFile {
    fn drop(&mut self) {
        self.inode.locks.drop_file(self.st.id);
    }
}

impl File for DirFile {
    fn status(&self) -> &Status {
        &self.st
    }
    fn stat(&self) -> Res<Stat> {
        self.inode.stat()
    }
    fn read(&self, _: &mut Uio) -> Res {
        Err(Errno::EISDIR)
    }
    fn pread(&self, _: &mut Uio, _: u64) -> Res {
        Err(Errno::EISDIR)
    }
    fn seek(&self, off: i64, whence: u32) -> Res<u64> {
        if whence > SEEK_CUR {
            return Err(Errno::EINVAL);
        }
        let mut pos = self.pos.lock();
        *pos = seek_to(*pos, 0, off, whence)?;
        Ok(*pos)
    }
    fn inode(&self) -> Option<&Arc<Inode>> {
        Some(&self.inode)
    }
    fn reopen(&self, flags: u32) -> Res<Arc<dyn File>> {
        open_node(&self.inode, flags)
    }
    fn label(&self) -> String {
        self.inode.path()
    }
    fn readdir(&self, each: &mut Entry) -> Res<()> {
        let mut pos = self.pos.lock();
        match self.inode.node {
            Node::Disk(ino) => {
                let g = names();
                if g.attr(ino)?.nlink == 0 {
                    return Err(Errno::ENOENT);
                }
                let from = *pos;
                g.readdir(ino, from, &mut |name, i, dt, next| {
                    let fits = each(name, i as u64, dt, next);
                    if fits {
                        *pos = next;
                    }
                    fits
                })?;
            }
            Node::Proc(p) => {
                let from = *pos;
                for (name, node, cookie) in p.list()?.into_iter().filter(|e| e.2 > from) {
                    if !each(&name, node.ino(), dt_of(node.mode()), cookie) {
                        break;
                    }
                    *pos = cookie;
                }
            }
        }
        Ok(())
    }
}

/// O_PATH: stands for a place in the tree and nothing else.
struct PathFile {
    st: Status,
    inode: Arc<Inode>,
}

impl File for PathFile {
    fn status(&self) -> &Status {
        &self.st
    }
    fn stat(&self) -> Res<Stat> {
        self.inode.stat()
    }
    fn inode(&self) -> Option<&Arc<Inode>> {
        Some(&self.inode)
    }
    fn reopen(&self, flags: u32) -> Res<Arc<dyn File>> {
        open_node(&self.inode, flags)
    }
    fn label(&self) -> String {
        self.inode.path()
    }
}

/// A device or FIFO that was opened through a name in the file system. `stat` shows the name's inode,
/// everything else is up to the driver.
pub(crate) struct NodeFile {
    inode: Arc<Inode>,
    inner: Arc<dyn File>,
}

impl Drop for NodeFile {
    fn drop(&mut self) {
        self.inode.locks.drop_file(self.inner.status().id);
    }
}

impl File for NodeFile {
    fn status(&self) -> &Status {
        self.inner.status()
    }
    fn stat(&self) -> Res<Stat> {
        self.inode.stat()
    }
    fn read(&self, u: &mut Uio) -> Res {
        self.inner.read(u)
    }
    fn write(&self, u: &mut Uio) -> Res {
        self.inner.write(u)
    }
    fn pread(&self, u: &mut Uio, off: u64) -> Res {
        self.inner.pread(u, off)
    }
    fn pwrite(&self, u: &mut Uio, off: u64) -> Res {
        self.inner.pwrite(u, off)
    }
    fn seek(&self, off: i64, whence: u32) -> Res<u64> {
        self.inner.seek(off, whence)
    }
    fn poll(&self) -> u32 {
        self.inner.poll()
    }
    fn news(&self) -> u64 {
        self.inner.news()
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> Res {
        self.inner.ioctl(cmd, arg)
    }
    fn pipe_size(&self, new: Option<usize>) -> Res {
        self.inner.pipe_size(new)
    }
    fn special(&self) -> Option<&dyn Any> {
        self.inner.special()
    }
    fn inode(&self) -> Option<&Arc<Inode>> {
        Some(&self.inode)
    }
    fn reopen(&self, flags: u32) -> Res<Arc<dyn File>> {
        open_node(&self.inode, flags)
    }
    fn label(&self) -> String {
        self.inode.path()
    }
}

/// A generated file in /proc. The text is made anew whenever it is read from the start.
struct ProcFile {
    st: Status,
    inode: Arc<Inode>,
    node: PNode,
    pos: SleepMutex<u64>,
    text: KCell<Arc<Vec<u8>>>,
}

impl ProcFile {
    fn at(&self, u: &mut Uio, off: u64) -> Res {
        if off == 0 {
            let fresh = Arc::new(self.node.text()?);
            drop(self.text.replace(fresh));
        }
        let text = self.text.with(|t| t.clone());
        match text.get(off as usize..) {
            Some(rest) if !rest.is_empty() => u.put(&rest[..rest.len().min(u.remaining())]),
            _ => Ok(0),
        }
    }
}

impl File for ProcFile {
    fn status(&self) -> &Status {
        &self.st
    }
    fn stat(&self) -> Res<Stat> {
        self.inode.stat()
    }
    fn read(&self, u: &mut Uio) -> Res {
        let mut pos = self.pos.lock();
        let n = self.at(u, *pos)?;
        *pos += n as u64;
        Ok(n)
    }
    /// A setting is written with one call.
    fn write(&self, u: &mut Uio) -> Res {
        let mut b = [0; 1024];
        let n = u.remaining().min(b.len());
        let mut p = Pieces::pin(u, n)?;
        let b = &mut b[..p.len()];
        p.load(b);
        self.node.write(core::str::from_utf8(b).map_err(|_| Errno::EINVAL)?)?;
        Ok(b.len())
    }
    fn pread(&self, u: &mut Uio, off: u64) -> Res {
        if off != 0 && self.text.with(|t| t.is_empty()) {
            let fresh = Arc::new(self.node.text()?);
            drop(self.text.replace(fresh));
        }
        self.at(u, off)
    }
    fn pwrite(&self, u: &mut Uio, _: u64) -> Res {
        self.write(u)
    }
    fn seek(&self, off: i64, whence: u32) -> Res<u64> {
        if whence > SEEK_CUR {
            return Err(Errno::EINVAL);
        }
        let mut pos = self.pos.lock();
        *pos = seek_to(*pos, 0, off, whence)?;
        Ok(*pos)
    }
    fn inode(&self) -> Option<&Arc<Inode>> {
        Some(&self.inode)
    }
    fn reopen(&self, flags: u32) -> Res<Arc<dyn File>> {
        open_node(&self.inode, flags)
    }
    fn label(&self) -> String {
        self.inode.path()
    }
}

/// Opens an existing file. Permission checks and O_TRUNC are done by the caller.
pub(crate) fn open_node(inode: &Arc<Inode>, flags: u32) -> Res<Arc<dyn File>> {
    let (st, node) = (Status::new(flags), inode.clone());
    if flags & O_PATH != 0 {
        return Ok(Arc::new(PathFile { st, inode: node }));
    }
    let wrap = |inner| -> Res<Arc<dyn File>> { Ok(Arc::new(NodeFile { inode: inode.clone(), inner })) };
    match (inode.kind(), inode.node) {
        (S_IFREG, Node::Proc(p)) => {
            Ok(Arc::new(ProcFile { st, inode: node, node: p, pos: SleepMutex::new(0), text: KCell::new(Arc::default()) }))
        }
        (S_IFREG, _) => {
            if st.writable() {
                node.begin_write()?;
            }
            Ok(Arc::new(RegFile { st, inode: node, pos: SleepMutex::new(0) }))
        }
        (S_IFDIR, _) => {
            if flags & O_ACCMODE != O_RDONLY || flags & (O_TRUNC | O_CREAT) != 0 {
                return Err(Errno::EISDIR);
            }
            Ok(Arc::new(DirFile { st, inode: node, pos: SleepMutex::new(0) }))
        }
        (S_IFCHR, _) => match major(inode.rdev()) {
            1 => wrap(dev::open(minor(inode.rdev()), st)?),
            4 | 5 | tty::pty::MAJOR => wrap(tty::open(major(inode.rdev()), minor(inode.rdev()), flags)?),
            _ => Err(Errno::ENXIO),
        },
        (S_IFIFO, _) => wrap(pipe::open_fifo(&inode.fifo, flags)?),
        (S_IFLNK, _) => Err(Errno::ELOOP),
        _ => Err(Errno::ENXIO),
    }
}

/// Standard input, output and error of PID 1: /dev/console, or the bare device if that name is missing.
pub fn open_console() -> Res<Arc<dyn File>> {
    const FLAGS: u32 = O_RDWR | O_NOCTTY;
    let named = || {
        let g = names();
        let dir = g.lookup(ondol_fs::ROOT, b"dev")?.0;
        let ino = g.lookup(dir, b"console")?.0;
        let inode = inode_of(&g, Node::Disk(ino))?;
        inode.saw(dir, b"console");
        Ok::<_, Errno>(inode)
    };
    match named() {
        Ok(i) if i.kind() == S_IFCHR => open_node(&i, FLAGS),
        _ => tty::open(5, 1, FLAGS),
    }
}

/// The permission bits an open with these flags needs.
pub(crate) fn access_of(flags: u32) -> u32 {
    let mode = match flags & O_ACCMODE {
        O_RDONLY => 4,
        O_WRONLY => 2,
        _ => 6,
    };
    mode | if flags & O_TRUNC != 0 { 2 } else { 0 }
}

/// What an open() found or made, before the file itself is opened without the lock on the tree.
pub(crate) enum Opening {
    Inode { inode: Arc<Inode>, created: bool },
    Again(Arc<dyn File>),
}

/// The part of open() that needs a consistent view of the tree: finds or creates the name and checks permission.
/// To create it, the tree must be locked by `change`.
pub(crate) fn find_or_create(g: &Names, cred: &Cred, found: Found, flags: u32, mode: u32) -> Res<Opening> {
    let Found { dir, last, slash, target, .. } = found;
    if flags & O_CREAT != 0 && flags & O_PATH == 0 {
        if slash && target.is_none() {
            return Err(Errno::EISDIR);
        }
        if target.is_some() && flags & O_EXCL != 0 {
            return Err(Errno::EEXIST);
        }
        if target.is_none() {
            let (Node::Disk(d), Last::Name(name)) = (dir, last) else { return Err(Errno::ENOENT) };
            super::path::may_change_dir(g, cred, dir, None)?;
            let ino = make(g, cred, d, &name, S_IFREG | mode, 0)?;
            let inode = inode_of(g, Node::Disk(ino))?;
            inode.saw(d, &name);
            return Ok(Opening::Inode { inode, created: true });
        }
    }
    let (node, held) = match target.ok_or(Errno::ENOENT)? {
        Target::Open(f) => return Ok(Opening::Again(f)),
        Target::Node(n) => (n, None),
        Target::Inode(i) => (i.node, Some(i)),
    };
    let s = stat_node(g, node)?;
    let kind = s.mode & S_IFMT;
    if kind == S_IFLNK && flags & O_PATH == 0 {
        // Only O_NOFOLLOW leaves a link here.
        return Err(if flags & O_DIRECTORY != 0 { Errno::ENOTDIR } else { Errno::ELOOP });
    }
    if flags & O_DIRECTORY != 0 && kind != S_IFDIR {
        return Err(Errno::ENOTDIR);
    }
    if flags & O_PATH == 0 {
        if kind == S_IFDIR && (flags & O_CREAT != 0 || access_of(flags) & 2 != 0) {
            return Err(Errno::EISDIR);
        }
        may(cred, &s, access_of(flags))?;
        if flags & O_NOATIME != 0 && cred.euid != 0 && cred.euid != s.uid {
            return Err(Errno::EPERM);
        }
    }
    let inode = match held {
        Some(i) => i,
        None => inode_of(g, node)?,
    };
    if let (Node::Disk(d), Last::Name(name), Node::Disk(_)) = (dir, &last, node) {
        inode.saw(d, name);
    }
    Ok(Opening::Inode { inode, created: false })
}

/// Creates a file that is not a directory. A set-group-ID directory passes its group on.
pub(crate) fn make(g: &Names, cred: &Cred, dir: super::Ino, name: &[u8], mode: u32, rdev: u32) -> Res<super::Ino> {
    let gid = group_for(g, cred, dir)?.0;
    Ok(g.create(dir, name, mode, rdev, cred.euid, gid)?)
}

/// The group of a new file in `dir`, and whether the directory passes the set-group-ID bit on.
pub(crate) fn group_for(g: &Names, cred: &Cred, dir: super::Ino) -> Res<(u32, bool)> {
    let d = g.attr(dir)?;
    let inherit = d.mode & S_ISGID != 0;
    Ok((if inherit { d.gid } else { cred.egid }, inherit))
}

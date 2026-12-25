//! In-memory inodes. One disk file is always the same `Arc<Inode>`, so locks, FIFO state and the page index
//! meet in one place.

use super::abi::*;
use super::file::fresh_id;
use super::index::Index;
use super::lock::Locks;
use super::proc::PNode;
use super::{CLOSING, DiskFs, Ino, Names, disk, edit, names, path};
use crate::errno::{Errno, Res};
use crate::mm::user::{Pinned, Uio};
use crate::sync::{KCell, SleepMutex};
use crate::{mm, net, pipe, proc};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ops::{Bound, Deref};
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use ondol_fs::SetAttr;

const PAGE: usize = 4096;
/// Bytes that one call to the filesystem writes, at most.
const AT_ONCE: usize = 16 * PAGE;

/// Names a file without keeping it alive. Disk numbers are only stable while the tree of names is locked,
/// if they were found in it, or while an `Arc<Inode>` for them exists.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Node {
    Disk(Ino),
    Proc(PNode),
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Stat {
    pub dev: u32,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    pub size: u64,
    /// In units of 512 bytes.
    pub blocks: u64,
    /// Nanoseconds since 1970.
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
}

/// How a mapping of this file behaves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MapKind {
    File,
    /// /dev/zero: the same as anonymous memory.
    Zero,
    No,
}

pub struct Inode {
    /// Never used twice, unlike the number on the disk and the address in memory.
    pub id: u64,
    pub node: Node,
    /// File type bits and, for devices, the device number. Neither changes during the life of an inode.
    kind: u32,
    rdev: u32,
    /// The length of a regular file. Changed only under `wlock`: after the file has grown and before it is cut.
    size: AtomicU64,
    pub(super) index: Index,
    pub(crate) locks: Locks,
    /// How many open files can write to it or, below zero, how many processes run it as their program.
    writers: AtomicI32,
    /// Held for a whole write or truncate, so that appends do not mix.
    wlock: SleepMutex<()>,
    pub(crate) fifo: pipe::FifoSlot,
    pub(crate) unix: net::UnixSlot,
    /// Where this file was last seen: parent directory and name. Only used to print a path.
    seen: KCell<Option<(Ino, Vec<u8>)>>,
}

struct Table {
    inodes: BTreeMap<Ino, Weak<Inode>>,
    /// How many have left the table, by the low bits of their number.
    gone: [u64; 64],
}

static TABLE: KCell<Table> = KCell::new(Table { inodes: BTreeMap::new(), gone: [0; 64] });

impl Drop for Inode {
    fn drop(&mut self) {
        if let Node::Disk(ino) = self.node {
            TABLE.with(|t| {
                // Somebody may have opened the file again already, and then that inode is in the table.
                if t.inodes.get(&ino).is_some_and(|w| core::ptr::eq(w.as_ptr(), self)) {
                    t.inodes.remove(&ino);
                }
                t.gone[ino as usize % 64] += 1;
            });
            CLOSING.with(|c| c.push(ino));
        }
    }
}

/// The inode for `node`, whose number must be stable (see `Node`).
pub(crate) fn inode_of(fs: &DiskFs, node: Node) -> Res<Arc<Inode>> {
    let new = |kind, rdev, size| Inode {
        id: fresh_id(),
        node,
        kind,
        rdev,
        size: AtomicU64::new(size),
        index: Index::new(),
        locks: Locks::new(),
        writers: AtomicI32::new(0),
        wlock: SleepMutex::new(()),
        fifo: Default::default(),
        unix: Default::default(),
        seen: KCell::new(None),
    };
    let ino = match node {
        Node::Proc(p) => return Ok(Arc::new(new(p.mode() & S_IFMT, p.rdev(), 0))),
        Node::Disk(ino) => ino,
    };
    loop {
        let (known, gone) = TABLE.with(|t| (t.inodes.get(&ino).and_then(Weak::upgrade), t.gone[ino as usize % 64]));
        if let Some(i) = known {
            return Ok(i);
        }
        fs.open(ino)?;
        CLOSING.with(|c| c.expect());
        // From here on dropping it closes the file.
        let attr = fs.attr(ino);
        let (kind, rdev, size) = attr.as_ref().map_or((0, 0, 0), |a| (a.mode & S_IFMT, a.rdev, a.size));
        let mine = Arc::new(new(kind, rdev, size));
        attr?;
        let entered = TABLE.with(|t| {
            // Somebody else's inode may have come, changed the size and gone since we looked.
            let ok = t.gone[ino as usize % 64] == gone && t.inodes.get(&ino).is_none_or(|w| w.strong_count() == 0);
            if ok {
                t.inodes.insert(ino, Arc::downgrade(&mine));
            }
            ok
        });
        if entered {
            return Ok(mine);
        }
    }
}

fn known(ino: Ino) -> Option<Arc<Inode>> {
    TABLE.with(|t| t.inodes.get(&ino).and_then(Weak::upgrade))
}

/// The open inode with the next higher number, for going through all of them.
pub(super) fn next_inode(after: Ino) -> Option<Arc<Inode>> {
    TABLE.with(|t| t.inodes.range((Bound::Excluded(after), Bound::Unbounded)).find_map(|(_, w)| w.upgrade()))
}

/// Records that `ino` is now called `name` in `dir`, if anybody has it open.
pub(crate) fn note_name(ino: Ino, dir: Ino, name: &[u8]) {
    if let Some(i) = known(ino) {
        i.saw(dir, name);
    }
}

fn disk_stat(fs: &DiskFs, ino: Ino) -> Res<Stat> {
    let a = fs.attr(ino)?;
    Ok(Stat {
        dev: DEV_ROOT,
        ino: ino as u64,
        mode: a.mode,
        nlink: a.nlink,
        uid: a.uid,
        gid: a.gid,
        rdev: a.rdev,
        size: a.size,
        blocks: a.blocks,
        atime: a.atime,
        mtime: a.mtime,
        ctime: a.ctime,
    })
}

/// The mode of a file whose set-user-ID and set-group-ID bits lose their meaning.
pub(crate) fn without_set_id(mode: u32) -> u32 {
    let group_exec = mode & 0o010 != 0;
    mode & !0o4000 & !if group_exec { S_ISGID } else { 0 }
}

pub(crate) fn stat_node(fs: &DiskFs, node: Node) -> Res<Stat> {
    match node {
        Node::Disk(ino) => disk_stat(fs, ino),
        Node::Proc(p) => p.stat(),
    }
}

impl Inode {
    pub(crate) fn saw(&self, dir: Ino, name: &[u8]) {
        self.seen.with(|s| *s = Some((dir, name.to_vec())));
    }

    pub(crate) fn disk(&self) -> Res<Ino> {
        match self.node {
            Node::Disk(ino) => Ok(ino),
            Node::Proc(_) => Err(Errno::EINVAL),
        }
    }

    pub fn kind(&self) -> u32 {
        self.kind
    }
    pub fn rdev(&self) -> u32 {
        self.rdev
    }
    pub fn is_dir(&self) -> bool {
        self.kind == S_IFDIR
    }
    pub fn is_reg(&self) -> bool {
        self.kind == S_IFREG
    }

    /// Device and inode number, for people and programs.
    pub fn dev_ino(&self) -> (u64, u64) {
        match self.node {
            Node::Disk(ino) => (DEV_ROOT as u64, ino as u64),
            Node::Proc(p) => (p.fs().dev as u64, p.ino()),
        }
    }

    pub fn stat(&self) -> Res<Stat> {
        stat_node(disk(), self.node)
    }

    /// The length of a regular file.
    pub fn size(&self) -> u64 {
        self.size.load(Ordering::Acquire)
    }

    pub fn map_kind(&self) -> MapKind {
        match (self.kind, self.node) {
            (S_IFREG, Node::Disk(_)) => MapKind::File,
            (S_IFCHR, _) if self.rdev == makedev(1, 5) => MapKind::Zero,
            _ => MapKind::No,
        }
    }

    /// Makes the file permanent, along with what programs have stored through mappings.
    pub fn fsync(&self) -> Res<()> {
        Ok(disk().fsync(self.disk()?)?)
    }

    /// Reads into kernel memory; used by exec.
    pub fn read_at(&self, off: u64, buf: &mut [u8]) -> Res {
        let mut done = 0;
        while done < buf.len() {
            let at = off + done as u64;
            let start = (at % PAGE as u64) as usize;
            let left = self.size().saturating_sub(at).min((buf.len() - done) as u64) as usize;
            let to = &mut buf[done..][..left.min(PAGE - start)];
            if to.is_empty() {
                break;
            }
            match self.page(at / PAGE as u64) {
                Ok(Some(f)) => f.load(start, to),
                Ok(None) => to.fill(0),
                Err(Errno::ENXIO) => break,
                Err(e) => return Err(e),
            }
            done += to.len();
        }
        Ok(done)
    }

    /// Reads without any lock but the short one of the page index, as long as the pages are cached.
    pub fn read_uio(&self, u: &mut Uio, off: u64) -> Res {
        self.disk()?;
        // The end is checked before the user's memory: reading there returns 0 even with a bad buffer.
        let end = self.size();
        let mut done = 0;
        while off + (done as u64) < end {
            let at = off + done as u64;
            let start = (at % PAGE as u64) as usize;
            let mut piece = match u.next((end - at).min((PAGE - start) as u64) as usize) {
                Ok(Some(p)) => p,
                Ok(None) => break,
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            };
            let want = piece.len();
            match self.page(at / PAGE as u64) {
                Ok(from) => piece.copy_from(from.as_ref(), start),
                Err(e) => {
                    drop(piece);
                    u.back(want);
                    if done > 0 || e == Errno::ENXIO {
                        break; // ENXIO: it has just been cut
                    }
                    return Err(e);
                }
            }
            done += want;
            if proc::breathe() {
                break;
            }
        }
        Ok(done)
    }

    /// Writes at `off`, or at the end of the file if None. Returns the count and the position behind it.
    pub fn write_uio(&self, u: &mut Uio, off: Option<u64>, sync: bool) -> Res<(usize, u64)> {
        let ino = self.disk()?;
        let one_writer = self.wlock.lock();
        let start = off.unwrap_or_else(|| self.size());
        let limit = path::file_size_limit();
        self.drop_privileges(ino)?;
        let mut done = 0;
        while u.remaining() > 0 {
            let at = start + done as u64;
            if at >= limit {
                if done == 0 {
                    proc::raise(25); // SIGXFSZ
                    return Err(Errno::EFBIG);
                }
                break;
            }
            let most = (limit - at).min(AT_ONCE as u64 - at % PAGE as u64) as usize;
            let mut pieces = [const { None::<Pinned> }; AT_ONCE / PAGE + 1];
            let mut want = 0;
            for p in &mut pieces {
                match u.next(most - want) {
                    Ok(next) => *p = next,
                    Err(e) if done == 0 && want == 0 => return Err(e),
                    Err(_) => {}
                }
                let Some(p) = p else { break };
                want += p.len();
            }
            if want == 0 {
                break;
            }
            let put = disk().write_pieces(ino, at, &pieces.each_ref().map(|p| p.as_ref().map_or(&[][..], Pinned::slice)));
            drop(pieces);
            match put {
                Ok(n) => {
                    done += n;
                    self.size.fetch_max(at + n as u64, Ordering::AcqRel);
                    if n < want {
                        u.back(want - n);
                        break;
                    }
                }
                Err(e) => {
                    u.back(want);
                    if done > 0 {
                        break;
                    }
                    return Err(e.into());
                }
            }
            if proc::breathe() {
                break;
            }
        }
        // Others may write while we wait for the disk, and share the next commit.
        drop(one_writer);
        if sync && done > 0 {
            disk().fsync(ino)?;
        }
        Ok((done, start + done as u64))
    }

    /// Writing by anyone but root takes the set-ID bits away.
    fn drop_privileges(&self, ino: Ino) -> Res<()> {
        let is_clean = |mode| without_set_id(mode) == mode;
        if proc::current().cred().euid == 0 || is_clean(disk().attr(ino)?.mode) {
            return Ok(());
        }
        let tree = edit();
        let mode = without_set_id(tree.attr(ino)?.mode);
        tree.set_attr(ino, &SetAttr { mode: Some(mode), ..Default::default() })?;
        Ok(())
    }

    /// Sets the length. Mappings of pages that are now behind the end are taken away.
    pub fn truncate(self: &Arc<Self>, len: u64) -> Res<()> {
        let ino = self.disk()?;
        let _one_writer = self.wlock.lock();
        let old = self.size();
        if len > old && len > path::file_size_limit() {
            proc::raise(25); // SIGXFSZ
            return Err(Errno::EFBIG);
        }
        // The order matters, see docs/PAGECACHE.md, section 3.
        if len < old {
            self.size.store(len, Ordering::Release);
        }
        let r = disk().truncate(ino, len);
        let now = if r.is_ok() { len } else { disk().attr(ino).map_or(old, |a| a.size) };
        self.size.store(now, Ordering::Release);
        if len < old {
            self.index.cut(len.div_ceil(PAGE as u64));
            mm::space::truncated(self, len);
        }
        Ok(r?)
    }

    /// `truncate` for somebody who has not opened the file for writing.
    pub fn truncate_unopened(self: &Arc<Self>, len: u64) -> Res<()> {
        self.begin_write()?;
        let r = self.truncate(len);
        self.end_write();
        r
    }

    /// Grows the file to `len` if it is shorter, checking that the space is there.
    pub fn allocate(&self, off: u64, len: u64, keep_size: bool) -> Res<()> {
        let ino = self.disk()?;
        let _one_writer = self.wlock.lock();
        let end = off.checked_add(len).filter(|&e| e <= i64::MAX as u64).ok_or(Errno::EFBIG)?;
        if end > path::file_size_limit() {
            proc::raise(25); // SIGXFSZ
            return Err(Errno::EFBIG);
        }
        let a = disk().attr(ino)?;
        if end.saturating_sub(a.blocks * 512) > disk().statfs().free_blocks * PAGE as u64 {
            return Err(Errno::ENOSPC);
        }
        if !keep_size && end > a.size {
            disk().truncate(ino, end)?;
            self.size.store(end, Ordering::Release);
        }
        Ok(())
    }

    /// Announces somebody who can write to the file. ETXTBSY while a process runs it.
    pub(crate) fn begin_write(&self) -> Res<()> {
        let more = |n| if n < 0 { None } else { Some(n + 1) };
        self.writers.try_update(Ordering::AcqRel, Ordering::Relaxed, more).map(|_| ()).map_err(|_| Errno::ETXTBSY)
    }

    pub(crate) fn end_write(&self) {
        self.writers.fetch_sub(1, Ordering::AcqRel);
    }

    /// The path for people to read: /proc/PID/{exe,maps,fd}. A name that no longer leads here is marked.
    pub fn path(&self) -> String {
        let bytes = self.path_bytes();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub(crate) fn path_bytes(&self) -> Vec<u8> {
        let ino = match self.node {
            Node::Disk(ino) if !self.is_dir() => Some(ino),
            _ => None,
        };
        let root = Node::Disk(ondol_fs::ROOT);
        let tree: &Names = &names();
        let Some(ino) = ino else {
            let gone = || self.seen.with(|s| s.as_ref().map(|(_, n)| [b"/", &n[..], b" (deleted)"].concat()));
            return path::dir_path(tree, self.node, root).ok().or_else(gone).unwrap_or_else(|| b"(deleted)".to_vec());
        };
        let Some((dir, name)) = self.seen.with(|s| s.clone()) else {
            return b"(unknown)".to_vec();
        };
        let mut p = path::dir_path(tree, Node::Disk(dir), root).unwrap_or_default();
        if p.last() != Some(&b'/') {
            p.push(b'/');
        }
        p.extend_from_slice(&name);
        if !matches!(tree.lookup(dir, &name), Ok((i, _)) if i == ino) {
            p.extend_from_slice(b" (deleted)");
        }
        p
    }
}

/// The program of a process. As long as there is one of these, nobody can open the file for writing.
pub struct Exe(Arc<Inode>);

impl Exe {
    /// ETXTBSY while somebody can write to it.
    pub(super) fn new(inode: Arc<Inode>) -> Res<Exe> {
        let less = |n| if n > 0 { None } else { Some(n - 1) };
        inode.writers.try_update(Ordering::AcqRel, Ordering::Relaxed, less).map_err(|_| Errno::ETXTBSY)?;
        Ok(Exe(inode))
    }
}

impl Clone for Exe {
    fn clone(&self) -> Self {
        self.0.writers.fetch_sub(1, Ordering::AcqRel);
        Exe(self.0.clone())
    }
}

impl Drop for Exe {
    fn drop(&mut self) {
        self.0.writers.fetch_add(1, Ordering::AcqRel);
    }
}

impl Deref for Exe {
    type Target = Arc<Inode>;
    fn deref(&self) -> &Arc<Inode> {
        &self.0
    }
}

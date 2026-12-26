//! In-memory inodes. One disk file is always the same `Arc<Inode>`, so locks, FIFO state and the page index
//! meet in one place.

use super::abi::*;
use super::file::fresh_id;
use super::index::Index;
use super::lock::Locks;
use super::place::Place;
use super::proc::PNode;
use super::tmpfs::{self, Tmp};
use super::{CLOSING, Handle, Ino, edit, overlay, path, share, volume};
use crate::errno::{Errno, Res};
use crate::mm::memcg::Charge;
use crate::mm::user::{Pinned, Uio};
use crate::sync::{KCell, SleepMutex};
use crate::{mm, net, pipe, proc};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ops::{Bound, Deref};
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use ondol_fs::SetAttr;

const PAGE: usize = 4096;
/// Bytes that one call to the filesystem writes, at most.
pub(super) const AT_ONCE: usize = 16 * PAGE;

/// Names a file without keeping it alive. Disk numbers are only stable while the tree of names is locked,
/// if they were found in it, or while an `Arc<Inode>` for them exists.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Node {
    /// A file on a disk: the number of the volume, and its own.
    Disk(u32, Ino),
    /// A file of a tmpfs, whose number comes first.
    Tmp(u32, Ino),
    /// A file of an overlay, whose number comes first.
    Over(u32, u64),
    /// A file of the folder that the host shares, by its handle.
    Host(u64),
    /// Something that is made up when somebody looks. The number says whom a /proc shows: `proc::PidNs::view`.
    Proc(u32, PNode),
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
    /// The names that somebody has found it by and still remembers. Only used to print a path.
    names: KCell<Vec<Weak<Name>>>,
    data: Data,
    /// Paid for by the group of whoever opened it first.
    _charge: Charge,
}

/// What an inode needs outside of itself: its line in the table, and a name with its place in `names`.
const BESIDES: usize = 2 * size_of::<(Key, Weak<Inode>)>() + size_of::<Name>() + 64;

/// Where the contents are.
pub(super) enum Data {
    /// There are none, or they are made up when they are read.
    No,
    Tmp(Box<Tmp>),
    Disk(Handle),
    /// In another inode, `Inode::behind`, which changes when the file is copied.
    Over(Arc<overlay::Entry>),
    /// The host has them.
    Host(Arc<share::Entry>),
}

/// A name in a directory. It follows the file when that is renamed.
pub struct Name(KCell<(Node, Arc<[u8]>)>);

impl Name {
    pub(super) fn get(&self) -> (Node, Arc<[u8]>) {
        self.0.with(|n| n.clone())
    }
}

/// The number of a volume and that of the file, for a file with an index of pages of its own.
pub(super) type Key = (u32, u64);

/// In the place of the number of a volume.
const HOST: u32 = u32::MAX;

pub(super) fn key(node: Node) -> Option<Key> {
    match node {
        Node::Disk(on, ino) => Some((on, ino as u64)),
        Node::Host(file) => Some((HOST, file)),
        _ => None,
    }
}

struct Table {
    inodes: BTreeMap<Key, Weak<Inode>>,
    /// How many have left the table, by the low bits of their number.
    gone: [u64; 64],
}

static TABLE: KCell<Table> = KCell::new(Table { inodes: BTreeMap::new(), gone: [0; 64] });

impl Table {
    fn get(&self, key: Key) -> Option<Arc<Inode>> {
        self.inodes.get(&key).and_then(Weak::upgrade)
    }

    /// Takes this one out. Somebody may have opened the file again already, and then that inode is in the table.
    fn remove(&mut self, key: Key, i: *const Inode) {
        if self.inodes.get(&key).is_some_and(|w| core::ptr::eq(w.as_ptr(), i)) {
            self.inodes.remove(&key);
        }
    }
}

impl Drop for Inode {
    fn drop(&mut self) {
        match (self.node, core::mem::replace(&mut self.data, Data::No)) {
            (Node::Tmp(_, ino), Data::Tmp(t)) => t.forget(ino, self),
            (Node::Disk(on, ino), Data::Disk(volume)) => {
                TABLE.with(|t| {
                    t.remove((on, ino as u64), self);
                    t.gone[ino as usize % 64] += 1;
                });
                CLOSING.with(|c| c.push(volume, ino));
            }
            (Node::Host(file), Data::Host(_entry)) => TABLE.with(|t| t.remove((HOST, file), self)),
            _ => {}
        }
    }
}

/// The inode for `node`, whose number must be stable (see `Node`).
pub(crate) fn inode_of(node: Node) -> Res<Arc<Inode>> {
    let (on, ino) = match node {
        Node::Proc(_, p) => return Ok(Arc::new(Inode::new(node, p.mode() & S_IFMT, p.rdev(), 0, Data::No)?)),
        Node::Tmp(fs, ino) => return tmpfs::of(fs)?.get(ino),
        Node::Over(fs, id) => return overlay::of(fs)?.entry(id)?.inode(),
        Node::Host(file) => return inode_on_host(file),
        Node::Disk(on, ino) => (on, ino),
    };
    let key = (on, ino as u64);
    loop {
        let (known, gone) = TABLE.with(|t| (t.get(key), t.gone[ino as usize % 64]));
        if let Some(i) = known {
            return Ok(i);
        }
        let fs = volume(on)?;
        let mut mine = Inode::new(node, 0, 0, 0, Data::No)?;
        fs.open(ino)?;
        CLOSING.with(|c| c.expect());
        // From here on dropping it closes the file.
        mine.data = Data::Disk(fs.clone());
        let attr = fs.attr(ino)?;
        (mine.kind, mine.rdev) = (attr.mode & S_IFMT, attr.rdev);
        *mine.size.get_mut() = attr.size;
        let mine = Arc::new(mine);
        let entered = TABLE.with(|t| {
            // Somebody else's inode may have come, changed the size and gone since we looked.
            let ok = t.gone[ino as usize % 64] == gone && t.inodes.get(&key).is_none_or(|w| w.strong_count() == 0);
            if ok {
                t.inodes.insert(key, Arc::downgrade(&mine));
            }
            ok
        });
        if entered {
            return Ok(mine);
        }
    }
}

fn inode_on_host(file: u64) -> Res<Arc<Inode>> {
    let key = (HOST, file);
    if let Some(i) = TABLE.with(|t| t.get(key)) {
        return Ok(i);
    }
    let e = share::entry(file)?;
    let mine = Arc::new(Inode::new(e.node(), e.kind(), 0, e.attr()?.size, Data::Host(e))?);
    // Whoever opens the file asks for its length again, so it does not matter how old this one is.
    let faster = TABLE.with(|t| {
        let faster = t.get(key);
        if faster.is_none() {
            t.inodes.insert(key, Arc::downgrade(&mine));
        }
        faster
    });
    Ok(faster.unwrap_or(mine))
}

/// The inode, if anybody has the file open.
fn known(node: Node) -> Option<Arc<Inode>> {
    match node {
        Node::Disk(..) | Node::Host(_) => TABLE.with(|t| t.get(key(node)?)),
        Node::Tmp(..) | Node::Over(..) => inode_of(node).ok(),
        Node::Proc(..) => None,
    }
}

/// The open inode with the next higher key, for going through all of them.
pub(super) fn next_inode(after: Key) -> Option<Arc<Inode>> {
    TABLE.with(|t| t.inodes.range((Bound::Excluded(after), Bound::Unbounded)).find_map(|(_, w)| w.upgrade()))
}

/// Records that a file has got another name in the place of an old one.
pub(super) fn renamed(node: Node, old: (Node, &[u8]), new: (Node, &[u8])) {
    let Some(i) = known(node) else { return };
    for n in i.names.with(|n| n.clone()).iter().filter_map(Weak::upgrade) {
        let new = (new.0, new.1.into());
        // What was there goes when the lock is free again.
        let _old = n.0.with(|n| if n.0 == old.0 && *n.1 == *old.1 { core::mem::replace(n, new) } else { new });
    }
}

fn disk_stat(on: u32, ino: Ino) -> Res<Stat> {
    let a = volume(on)?.attr(ino)?;
    Ok(Stat {
        dev: disk_dev(on),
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

pub(crate) fn stat_node(node: Node) -> Res<Stat> {
    match node {
        Node::Disk(on, ino) => disk_stat(on, ino),
        Node::Tmp(fs, ino) => tmpfs::of(fs)?.get(ino)?.stat(),
        Node::Over(fs, id) => overlay::of(fs)?.entry(id)?.stat(),
        Node::Host(file) => share::entry(file)?.stat(),
        Node::Proc(view, p) => p.stat(view),
    }
}

impl Inode {
    pub(super) fn new(node: Node, kind: u32, rdev: u32, size: u64, data: Data) -> Res<Inode> {
        Ok(Inode {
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
            names: KCell::new(Vec::new()),
            data,
            _charge: Charge::object::<Inode>(BESIDES)?,
        })
    }

    /// Remembers under which name the file was found, for as long as somebody has the result.
    pub(super) fn called(&self, dir: Node, name: &[u8]) -> Arc<Name> {
        let new = Arc::new(Name(KCell::new((dir, name.into()))));
        self.names.with(|all| {
            all.retain(|n| n.strong_count() > 0);
            let same = |n: &Arc<Name>| n.0.with(|n| n.0 == dir && *n.1 == *name);
            if let Some(n) = all.iter().filter_map(Weak::upgrade).find(same) {
                return n;
            }
            all.push(Arc::downgrade(&new));
            new.clone()
        })
    }

    pub(super) fn tmp(&self) -> Option<&Tmp> {
        match &self.data {
            Data::Tmp(t) => Some(t),
            _ => None,
        }
    }

    pub(super) fn host(&self) -> Option<&Arc<share::Entry>> {
        match &self.data {
            Data::Host(e) => Some(e),
            _ => None,
        }
    }

    pub fn is_on_host(&self) -> bool {
        self.host().is_some()
    }

    /// The inode with the contents, if it is another one.
    pub(super) fn behind(&self) -> Option<Arc<Inode>> {
        match &self.data {
            Data::Over(e) => Some(e.real()),
            _ => None,
        }
    }

    /// Before the contents change: in an overlay they have to be in the upper layer. No lock of the file system
    /// may be held. Without `contents` they will be cut to nothing anyway.
    pub fn make_own(&self, contents: bool) -> Res<()> {
        match &self.data {
            Data::Over(e) => e.copy_up(contents),
            _ => Ok(()),
        }
    }

    /// Its volume, and its number there.
    pub(super) fn disk(&self) -> Res<(&Handle, Ino)> {
        match (&self.data, self.node) {
            (Data::Disk(v), Node::Disk(_, ino)) => Ok((v, ino)),
            _ => Err(Errno::EINVAL),
        }
    }

    /// Is it a regular file with contents of its own, not one that is made up when it is read?
    pub fn has_data(&self) -> bool {
        self.kind == S_IFREG && !matches!(self.node, Node::Proc(..))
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
            Node::Disk(on, ino) => (disk_dev(on) as u64, ino as u64),
            Node::Tmp(fs, ino) => (makedev(0, fs) as u64, ino as u64),
            Node::Over(fs, id) => match &self.data {
                Data::Over(e) => e.dev_ino(),
                _ => (makedev(0, fs) as u64, id),
            },
            Node::Host(file) => self.host().map_or((0, file), |e| e.dev_ino()),
            Node::Proc(view, p) => (p.fs().dev as u64, p.ino(view)),
        }
    }

    pub fn stat(&self) -> Res<Stat> {
        match &self.data {
            Data::Tmp(t) => Ok(t.stat(self)),
            Data::Over(e) => e.stat(),
            Data::Host(e) => e.stat(),
            _ => stat_node(self.node),
        }
    }

    /// The length of a regular file.
    pub fn size(&self) -> u64 {
        match self.behind() {
            Some(real) => real.size(),
            None => self.size.load(Ordering::Acquire),
        }
    }

    pub fn map_kind(&self) -> MapKind {
        match (self.kind, self.node) {
            (S_IFREG, Node::Disk(..) | Node::Tmp(..) | Node::Over(..) | Node::Host(_)) => MapKind::File,
            (S_IFCHR, _) if self.rdev == makedev(1, 5) => MapKind::Zero,
            _ => MapKind::No,
        }
    }

    /// Makes the file permanent, along with what programs have stored through mappings.
    pub fn fsync(&self) -> Res<()> {
        match self.node {
            Node::Tmp(..) => Ok(()),
            Node::Over(..) => self.behind().map_or(Ok(()), |real| real.fsync()),
            Node::Host(_) => self.host().map_or(Ok(()), |e| e.sync()),
            _ => {
                let (fs, ino) = self.disk()?;
                Ok(fs.fsync(ino)?)
            }
        }
    }

    /// Reads into kernel memory; used by exec.
    pub fn read_at(&self, off: u64, buf: &mut [u8]) -> Res {
        if let Some(real) = self.behind() {
            return real.read_at(off, buf);
        }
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
        if !self.has_data() {
            return Err(Errno::EINVAL);
        }
        if let Some(real) = self.behind() {
            return real.read_uio(u, off);
        }
        // The end is checked before the user's memory: reading there returns 0 even with a bad buffer.
        let end = self.size_from(off)?;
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
        if !self.has_data() {
            return Err(Errno::EINVAL);
        }
        if let Some(real) = self.behind() {
            return real.write_uio(u, off, sync);
        }
        let one_writer = self.wlock.lock();
        if off.is_none() {
            self.ask_for_size()?;
        }
        let start = off.unwrap_or_else(|| self.size());
        let limit = path::file_size_limit();
        self.drop_privileges()?;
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
            let put = self.store(at, &pieces.each_ref().map(|p| p.as_ref().map_or(&[][..], Pinned::slice)));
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
                    return Err(e);
                }
            }
            if proc::breathe() {
                break;
            }
        }
        // Others may write while we wait for the disk, and share the next commit.
        drop(one_writer);
        if sync && done > 0 {
            self.fsync()?;
        }
        Ok((done, start + done as u64))
    }

    fn store(&self, at: u64, pieces: &[&[u8]]) -> Res<usize> {
        if let Some(e) = self.host() {
            // Programs may change it on the way. The host and the cached pages have to get the same.
            let data = pieces.concat();
            let n = e.write(at, &data)?;
            self.index.overwrite(at, &data[..n]);
            return Ok(n);
        }
        let Some(t) = self.tmp() else {
            let (fs, ino) = self.disk()?;
            return Ok(fs.write_pieces(ino, at, pieces)?);
        };
        if at > self.size() {
            t.clear_behind(self.size());
        }
        let n = t.write(at, pieces)?;
        t.written();
        Ok(n)
    }

    /// Fills a new file, which nobody else has yet, with what is in another one, and makes it permanent.
    pub(super) fn fill_from(self: &Arc<Self>, from: &Inode) -> Res<()> {
        const PAGES: u64 = (AT_ONCE / PAGE) as u64;
        let end = from.size();
        for first in (0..end.div_ceil(PAGE as u64)).step_by(PAGES as usize) {
            if proc::breathe() {
                return Err(Errno::EINTR);
            }
            let some = (first..end.div_ceil(PAGE as u64).min(first + PAGES)).map(|i| from.page(i));
            let some: Vec<_> = some.collect::<Res<_>>()?;
            if some.iter().all(Option::is_none) {
                continue; // it stays a hole
            }
            let some: Vec<_> = some.into_iter().map(|p| p.unwrap_or_else(mm::frame::zero_page)).collect();
            let at = first * PAGE as u64;
            let mut left = (end - at).min(AT_ONCE as u64) as usize;
            let mut parts = Vec::with_capacity(some.len());
            for f in &some {
                let n = left.min(PAGE);
                parts.push(&f.bytes()[..n]);
                left -= n;
            }
            let want: usize = parts.iter().map(|p| p.len()).sum();
            if self.store(at, &parts)? != want {
                return Err(Errno::ENOSPC);
            }
            self.size.store(at + want as u64, Ordering::Release);
        }
        if end != self.size() {
            self.truncate(end)?;
        }
        if end > 0 { self.fsync() } else { Ok(()) }
    }

    /// Writing by anyone but root takes the set-ID bits away.
    fn drop_privileges(&self) -> Res<()> {
        let is_clean = |mode| without_set_id(mode) == mode;
        if proc::current().cred().euid == 0 || is_clean(self.stat()?.mode) {
            return Ok(());
        }
        let tree = edit();
        let mode = without_set_id(self.stat()?.mode);
        tree.set_attr(self.node, &SetAttr { mode: Some(mode), ..Default::default() })
    }

    /// Sets the length. Mappings of pages that are now behind the end are taken away.
    pub fn truncate(self: &Arc<Self>, len: u64) -> Res<()> {
        if !self.has_data() {
            return Err(Errno::EINVAL);
        }
        if let Some(real) = self.behind() {
            return real.truncate(len);
        }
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
        let first = len.div_ceil(PAGE as u64);
        let (r, now) = if let Some(t) = self.tmp() {
            t.clear_behind(len.min(old));
            t.cut(first);
            t.written();
            (Ok(()), len)
        } else if let Some(e) = self.host() {
            let r = e.truncate(len);
            (r, if r.is_ok() { len } else { e.attr().map_or(old, |a| a.size) })
        } else {
            let (fs, ino) = self.disk()?;
            let r = fs.truncate(ino, len);
            (r.map_err(Errno::from), if r.is_ok() { len } else { fs.attr(ino).map_or(old, |a| a.size) })
        };
        self.size.store(now, Ordering::Release);
        if len < old {
            self.index.cut(first);
            if self.host().is_some() {
                self.index.clear_behind(len);
            }
            mm::space::truncated(self, len);
        }
        r
    }

    /// The host may have changed the file. Whoever opens it wants to see it as it is now.
    pub(super) fn refresh(self: &Arc<Self>) -> Res<()> {
        if self.host().is_none() || self.kind != S_IFREG {
            return Ok(());
        }
        let _one_writer = self.wlock.lock();
        let old = self.size();
        self.ask_for_size()?;
        self.index.cut(0);
        if self.size() < old {
            mm::space::truncated(self, self.size());
        }
        Ok(())
    }

    /// Asks the host how long the file is now. With `wlock` held.
    fn ask_for_size(&self) -> Res<()> {
        let Some(e) = self.host() else { return Ok(()) };
        let (old, new) = (self.size(), e.attr()?.size);
        if new != old {
            self.size.store(new, Ordering::Release);
            // The last page had nothing behind the end.
            self.index.cut(old.min(new) / PAGE as u64);
        }
        Ok(())
    }

    /// The length for somebody who has got as far as `at`. If that is all, somebody on the host may have written more.
    pub fn size_from(&self, at: u64) -> Res<u64> {
        if at >= self.size() && self.host().is_some() {
            let _one_writer = self.wlock.lock();
            self.ask_for_size()?;
        }
        Ok(self.size())
    }

    /// `truncate` for somebody who has not opened the file for writing.
    pub fn truncate_unopened(self: &Arc<Self>, len: u64) -> Res<()> {
        self.begin_write()?;
        let r = self.make_own(len > 0).and_then(|()| self.truncate(len));
        self.end_write();
        r
    }

    /// Grows the file to `len` if it is shorter, checking that the space is there.
    pub fn allocate(&self, off: u64, len: u64, keep_size: bool) -> Res<()> {
        if let Some(real) = self.behind() {
            return real.allocate(off, len, keep_size);
        }
        if self.host().is_some() {
            return Err(Errno::EOPNOTSUPP);
        }
        let _one_writer = self.wlock.lock();
        let end = off.checked_add(len).filter(|&e| e <= i64::MAX as u64).ok_or(Errno::EFBIG)?;
        if end > path::file_size_limit() {
            proc::raise(25); // SIGXFSZ
            return Err(Errno::EFBIG);
        }
        if let Some(t) = self.tmp() {
            let old = self.size();
            t.fill(off / PAGE as u64, end.div_ceil(PAGE as u64))?;
            if !keep_size && end > old {
                t.clear_behind(old);
                t.written();
                self.size.store(end, Ordering::Release);
            }
            return Ok(());
        }
        let (fs, ino) = self.disk()?;
        let a = fs.attr(ino)?;
        if end.saturating_sub(a.blocks * 512) > fs.statfs().free_blocks * PAGE as u64 {
            return Err(Errno::ENOSPC);
        }
        if !keep_size && end > a.size {
            fs.truncate(ino, end)?;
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
        if self.writers.fetch_sub(1, Ordering::AcqRel) == 1
            && let Some(e) = self.host()
        {
            e.close();
        }
    }
}

/// The program of a process. As long as there is one of these, nobody can open the file for writing.
pub struct Exe(Arc<Place>);

impl Exe {
    /// ETXTBSY while somebody can write to it.
    pub(super) fn new(file: Arc<Place>) -> Res<Exe> {
        let less = |n| if n > 0 { None } else { Some(n - 1) };
        file.writers.try_update(Ordering::AcqRel, Ordering::Relaxed, less).map_err(|_| Errno::ETXTBSY)?;
        Ok(Exe(file))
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
    type Target = Arc<Place>;
    fn deref(&self) -> &Arc<Place> {
        &self.0
    }
}

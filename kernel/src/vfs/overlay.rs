//! OverlayFS: one tree that is made of several. See docs/CONTAINERS.md, section 3.
//!
//! The layers are directories of other file systems. The lower ones are only read. What changes goes to the
//! upper one: a file is copied there first, and a file of the lower layers that is removed leaves a whiteout.
//!
//! An `Entry` stands for one file, wherever its parts are. It keeps these, and the entry of the directory that
//! it is in. Names change only while the tree of names is locked for it, as in every file system. Copying
//! takes long and happens without that lock: whoever needs a copy first gives up with ECOPYUP, and the system
//! call begins again once `provide` has made it.

use super::abi::*;
use super::inode::{Data, Inode, Node, inode_of, stat_node};
use super::{Entry as Each, Names, Place, Stat, change, edit, names, tmpfs};
use crate::errno::{Errno, Res};
use crate::mm::memcg::Charge;
use crate::sched;
use crate::sync::{KCell, SleepMutex};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use alloc::{format, vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use ondol_fs::{RENAME_EXCHANGE, SetAttr, StatFs};

pub const MAGIC: u64 = 0x794c_7630;
pub const ROOT: u64 = 1;
/// More layers than this cannot be told apart in the position of a listing.
pub const MOST_LAYERS: usize = 64;
/// Entries that nobody uses but that may be wanted again.
const IDLE: usize = 512;
/// Where the layer is in the position of a listing. Below it is the position in that layer.
const LAYER: u32 = 56;

/// An entry is known by what it is made of. A file with several names in a lower layer is one file for each
/// name here, because a copy of it will have one name only.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    File(Node),
    Name(u64, Arc<[u8]>),
}

struct State {
    upper: Option<Arc<Inode>>,
    /// The directory and the name in it. For a file in the upper layer that is only one of its names.
    at: Option<(Arc<Entry>, Arc<[u8]>)>,
    key: Key,
    /// It has no name any more.
    gone: bool,
}

pub struct Entry {
    fs: Arc<OverFs>,
    id: u64,
    kind: u32,
    rdev: u32,
    /// The number that programs see. It stays when the file is copied.
    ino: u64,
    /// The directories of the lower layers that are seen here, from the top down, or one file.
    lower: Vec<Arc<Inode>>,
    state: KCell<State>,
    inode: KCell<Weak<Inode>>,
    _charge: Charge,
}

/// The lines of an entry in the two maps of the table, whose nodes are half full.
const LINES: usize = 2 * (size_of::<(u64, Weak<Entry>)>() + size_of::<(Key, Weak<Entry>)>());

struct Table {
    by_id: BTreeMap<u64, Weak<Entry>>,
    by_key: BTreeMap<Key, Weak<Entry>>,
    /// Those that stay for a while.
    kept: Vec<Arc<Entry>>,
    /// Once there are more of them it is time to throw some out.
    enough: usize,
}

pub struct OverFs {
    pub number: u32,
    /// The upper layer, and the directory where things are made ready before they get their name in it.
    upper: Option<(Arc<Inode>, Arc<Inode>)>,
    options: String,
    /// One file at a time is copied.
    copying: SleepMutex<()>,
    table: KCell<Table>,
    next: AtomicU64,
}

/// The mounted ones. Their mounts keep them.
static ALL: KCell<BTreeMap<u32, Weak<OverFs>>> = KCell::new(BTreeMap::new());
/// Some table has more entries than enough.
static CROWDED: AtomicBool = AtomicBool::new(false);
/// What has to be copied before a task can go on, by the number of the task.
static WANTED: KCell<BTreeMap<u32, Arc<Entry>>> = KCell::new(BTreeMap::new());

pub fn of(number: u32) -> Res<Arc<OverFs>> {
    ALL.with(|a| a.get(&number).and_then(Weak::upgrade)).ok_or(Errno::ENOENT)
}

/// Kept by all mounts of it. The entries keep each other and the file system as long as there is one of these.
pub struct Mounted(pub Arc<OverFs>);

impl Drop for Mounted {
    fn drop(&mut self) {
        let kept = self.0.table.with(|t| core::mem::take(&mut t.kept));
        drop(kept);
    }
}

/// Something of the kernel that means "not there": a character device without a number.
fn is_whiteout(node: Node, kind: u32) -> Res<bool> {
    Ok(kind == S_IFCHR && stat_node(node)?.rdev == 0)
}

/// None if there is no such name.
fn there<T>(r: Res<T>) -> Res<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(Errno::ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

/// What a name stands for in the layers.
struct Parts {
    upper: Option<Node>,
    lower: Vec<Node>,
    kind: u32,
}

impl Entry {
    fn upper(&self) -> Option<Arc<Inode>> {
        self.state.with(|s| s.upper.clone())
    }

    fn at(&self) -> Option<(Arc<Entry>, Arc<[u8]>)> {
        self.state.with(|s| s.at.clone())
    }

    fn is_gone(&self) -> bool {
        self.state.with(|s| s.gone)
    }

    fn is_dir(&self) -> bool {
        self.kind == S_IFDIR
    }

    pub fn node(&self) -> Node {
        Node::Over(self.fs.number, self.id)
    }

    pub fn dev_ino(&self) -> (u64, u64) {
        (makedev(0, self.fs.number) as u64, self.ino)
    }

    /// The file with the contents, as things are now.
    pub fn real(&self) -> Arc<Inode> {
        self.upper().unwrap_or_else(|| self.lower[0].clone())
    }

    pub fn stat(&self) -> Res<Stat> {
        let (upper, gone) = self.state.with(|s| (s.upper.clone(), s.gone));
        let merged = self.lower.len() + upper.is_some() as usize > 1;
        let mut s = upper.as_ref().unwrap_or_else(|| &self.lower[0]).stat()?;
        (s.dev, s.ino) = (makedev(0, self.fs.number), self.ino);
        if gone {
            s.nlink = 0;
        } else if self.is_dir() && merged {
            // Nobody has counted the directories in all layers.
            s.nlink = 1;
        }
        Ok(s)
    }

    /// The one inode for it, for as long as somebody has that.
    pub fn inode(self: &Arc<Self>) -> Res<Arc<Inode>> {
        if let Some(i) = self.inode.with(|i| i.upgrade()) {
            return Ok(i);
        }
        let new = Arc::new(Inode::new(self.node(), self.kind, self.rdev, 0, Data::Over(self.clone()))?);
        let faster = self.inode.with(|i| {
            let faster = i.upgrade();
            if faster.is_none() {
                *i = Arc::downgrade(&new);
            }
            faster
        });
        Ok(faster.unwrap_or(new))
    }

    /// What `name` stands for in this directory.
    fn parts(&self, g: &Names, name: &[u8]) -> Res<Parts> {
        let (upper, gone) = self.state.with(|s| (s.upper.clone(), s.gone));
        if gone {
            return Err(Errno::ENOENT);
        }
        let mut parts = Parts { upper: None, lower: Vec::new(), kind: S_IFDIR };
        if let Some(u) = upper
            && let Some((node, kind)) = there(g.find(u.node, name))?
        {
            if is_whiteout(node, kind)? {
                return Err(Errno::ENOENT);
            }
            parts.upper = Some(node);
            if kind != S_IFDIR || g.is_opaque(node)? {
                return Ok(Parts { kind, ..parts });
            }
        }
        for l in &self.lower {
            let Some((node, kind)) = there(g.find(l.node, name))? else { continue };
            if is_whiteout(node, kind)? {
                break;
            }
            if kind != S_IFDIR {
                // Below a directory it is hidden.
                if parts.upper.is_none() && parts.lower.is_empty() {
                    return Ok(Parts { upper: None, lower: vec![node], kind });
                }
                break;
            }
            parts.lower.push(node);
            if g.is_opaque(node)? {
                break;
            }
        }
        if parts.upper.is_none() && parts.lower.is_empty() { Err(Errno::ENOENT) } else { Ok(parts) }
    }

    /// Would the lower layers show something here if the upper one had nothing?
    fn is_below(&self, g: &Names, name: &[u8]) -> Res<bool> {
        for l in &self.lower {
            if let Some((node, kind)) = there(g.find(l.node, name))? {
                return Ok(!is_whiteout(node, kind)?);
            }
        }
        Ok(false)
    }

    /// The file is in the upper layer from now on.
    fn rises(self: &Arc<Self>, upper: Arc<Inode>) {
        let new = Key::File(upper.node);
        let old = self.state.with(|s| {
            s.upper = Some(upper);
            core::mem::replace(&mut s.key, new.clone())
        });
        self.fs.table.with(|t| {
            t.by_key.remove(&old);
            t.by_key.insert(new, Arc::downgrade(self));
        });
    }

    fn moves(&self, dir: &Arc<Entry>, name: &[u8]) {
        let at = Some((dir.clone(), name.into()));
        drop(self.state.with(|s| core::mem::replace(&mut s.at, at)));
    }

    /// One of its names is gone.
    fn loses(&self) -> Res<()> {
        let left = match self.upper() {
            Some(u) if !self.is_dir() => u.stat()?.nlink > 0,
            _ => false,
        };
        if !left {
            let key = self.state.with(|s| {
                s.gone = true;
                s.key.clone()
            });
            drop(self.fs.table.with(|t| t.by_key.remove(&key)));
        }
        Ok(())
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        let (me, state) = (core::ptr::from_ref(self), self.state.get_mut());
        self.fs.table.with(|t| {
            t.by_id.remove(&self.id);
            // Another one may have come in its place.
            if t.by_key.get(&state.key).is_some_and(|w| core::ptr::eq(w.as_ptr(), me)) {
                t.by_key.remove(&state.key);
            }
        });
        // One after the other: a tree may be deeper than the stack.
        let mut next = state.at.take();
        while let Some((dir, _)) = next {
            next = Arc::into_inner(dir).and_then(|mut d| d.state.get_mut().at.take());
        }
    }
}

/// What to lay over each other.
pub struct Layers {
    pub lower: Vec<Arc<Place>>,
    /// The upper layer and the directory for work.
    pub upper: Option<(Arc<Place>, Arc<Place>)>,
    /// What the list of mounts shows.
    pub options: String,
}

/// The paths in the options of `mount`: the lower layers, the upper one, and where to work.
pub struct Paths {
    pub lower: Vec<Vec<u8>>,
    pub upper: Option<(Vec<u8>, Vec<u8>)>,
}

impl Paths {
    /// A `\` takes the meaning from the next character.
    pub fn parse(text: &[u8]) -> Res<Paths> {
        let split = |text: &[u8], at: u8| {
            let (mut parts, mut quoted) = (vec![Vec::new()], false);
            for &c in text {
                match parts.last_mut() {
                    _ if c == at && !quoted => parts.push(Vec::new()),
                    Some(p) => p.push(c),
                    None => {}
                }
                quoted = c == b'\\' && !quoted;
            }
            parts
        };
        let plain = |text: &[u8]| {
            let (mut out, mut quoted) = (Vec::new(), false);
            for &c in text {
                quoted = c == b'\\' && !quoted;
                if !quoted {
                    out.push(c);
                }
            }
            out
        };
        let (mut lower, mut upper, mut work) = (Vec::new(), None, None);
        for part in split(text, b',').iter().filter(|p| !p.is_empty()) {
            let at = part.iter().position(|&c| c == b'=').ok_or(Errno::EINVAL)?;
            let value = &part[at + 1..];
            match &part[..at] {
                b"lowerdir" => lower = split(value, b':').iter().map(|p| plain(p)).collect(),
                b"upperdir" => upper = Some(plain(value)),
                b"workdir" => work = Some(plain(value)),
                // What these would switch on does not exist here.
                b"index" | b"metacopy" | b"nfs_export" | b"redirect_dir" | b"xino" if value == b"off" => {}
                _ => return Err(Errno::EINVAL),
            }
        }
        if lower.is_empty() || lower.len() > MOST_LAYERS || lower.iter().any(|l| l.is_empty()) {
            return Err(Errno::EINVAL);
        }
        let upper = match (upper, work) {
            (Some(u), Some(w)) => Some((u, w)),
            // Without an upper layer there is nothing to do, unless there are two others.
            (None, None) if lower.len() > 1 => None,
            _ => return Err(Errno::EINVAL),
        };
        Ok(Paths { lower, upper })
    }
}

impl OverFs {
    pub fn new(l: Layers) -> Res<Arc<OverFs>> {
        let all = || l.lower.iter().chain(l.upper.iter().flat_map(|(u, w)| [u, w]));
        for p in all() {
            if !p.is_dir() {
                return Err(Errno::ENOTDIR);
            }
            if !matches!(p.node, Node::Disk(..) | Node::Tmp(..)) {
                return Err(Errno::EINVAL);
            }
        }
        if let Some((upper, work)) = &l.upper {
            check_apart(&names(), &l.lower, upper, work)?;
        }
        let upper = match &l.upper {
            Some((u, w)) => Some((u.inode.clone(), change(|g| workshop(g, w))?)),
            None => None,
        };
        let fs = Arc::new(OverFs {
            number: tmpfs::fresh_number(),
            upper,
            options: l.options,
            copying: SleepMutex::new(()),
            table: KCell::new(Table { by_id: BTreeMap::new(), by_key: BTreeMap::new(), kept: Vec::new(), enough: IDLE }),
            next: AtomicU64::new(ROOT),
        });
        let top = fs.upper.as_ref().map(|u| u.0.clone());
        let first = top.as_ref().unwrap_or(&l.lower[0].inode).clone();
        let key = Key::File(first.node);
        fs.enter(S_IFDIR, 0, first.dev_ino().1, l.lower.iter().map(|p| p.inode.clone()).collect(), State { upper: top, at: None, key, gone: false })?;
        ALL.with(|a| a.insert(fs.number, Arc::downgrade(&fs)));
        Ok(fs)
    }

    pub fn root(&self) -> Res<Arc<Inode>> {
        self.entry(ROOT)?.inode()
    }

    /// The options in the list of mounts.
    pub fn options(&self) -> String {
        self.options.clone()
    }

    pub fn is_read_only(&self) -> bool {
        self.upper.is_none()
    }

    pub fn entry(&self, id: u64) -> Res<Arc<Entry>> {
        self.table.with(|t| t.by_id.get(&id).and_then(Weak::upgrade)).ok_or(Errno::ENOENT)
    }

    /// Adds an entry, unless somebody else has been faster.
    fn enter(self: &Arc<Self>, kind: u32, rdev: u32, ino: u64, lower: Vec<Arc<Inode>>, state: State) -> Res<Arc<Entry>> {
        let _charge = Charge::object::<Entry>(LINES)?;
        let key = state.key.clone();
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (state, inode) = (KCell::new(state), KCell::new(Weak::new()));
        let new = Arc::new(Entry { fs: self.clone(), id, kind, rdev, ino, lower, state, inode, _charge });
        let faster = self.table.with(|t| {
            t.by_id.insert(id, Arc::downgrade(&new));
            let faster = t.by_key.get(&key).and_then(Weak::upgrade);
            if faster.is_none() {
                t.by_key.insert(key, Arc::downgrade(&new));
                t.kept.push(new.clone());
                if t.kept.len() > t.enough {
                    CROWDED.store(true, Ordering::Release);
                }
            }
            faster
        });
        Ok(faster.unwrap_or(new))
    }

    /// The entry for a name.
    fn look(self: &Arc<Self>, g: &Names, dir: &Arc<Entry>, name: &[u8]) -> Res<Arc<Entry>> {
        let parts = dir.parts(g, name)?;
        let top = parts.upper.unwrap_or_else(|| parts.lower[0]);
        let s = stat_node(top)?;
        let many = parts.upper.is_none() && parts.kind != S_IFDIR && s.nlink > 1;
        let key = if many { Key::Name(dir.id, name.into()) } else { Key::File(top) };
        if let Some(e) = self.table.with(|t| t.by_key.get(&key).and_then(Weak::upgrade)) {
            return Ok(e);
        }
        let upper = parts.upper.map(inode_of).transpose()?;
        let lower = parts.lower.into_iter().map(inode_of).collect::<Res<_>>()?;
        let at = Some((dir.clone(), name.into()));
        self.enter(parts.kind, s.rdev, self.number_of(s.dev, s.ino), lower, State { upper, at, key, gone: false })
    }

    /// Numbers of the first layer's file system stay what they are. No two files have the same.
    fn number_of(&self, dev: u32, ino: u64) -> u64 {
        let first = self.table.with(|t| t.by_id.get(&ROOT).and_then(Weak::upgrade)).map(|r| r.real().dev_ino().0);
        if first.is_none_or(|f| f == dev as u64) { ino } else { (dev as u64) << 32 | ino }
    }

    pub fn find(self: &Arc<Self>, g: &Names, dir: u64, name: &[u8]) -> Res<(Node, u32)> {
        let e = self.look(g, &self.entry(dir)?, name)?;
        Ok((e.node(), e.kind))
    }

    pub fn above(&self, dir: u64) -> Res<Node> {
        let e = self.entry(dir)?;
        Ok(e.at().map_or_else(|| e.node(), |(up, _)| up.node()))
    }

    pub fn name_of(&self, id: u64) -> Res<(Node, Vec<u8>)> {
        let (dir, name) = self.entry(id)?.at().ok_or(Errno::ENOENT)?;
        Ok((dir.node(), name.to_vec()))
    }

    /// Lists what the layers have, each name once.
    pub fn list(&self, g: &Names, dir: u64, cookie: u64, each: &mut Each) -> Res<()> {
        let e = self.entry(dir)?;
        if e.is_gone() {
            return Err(Errno::ENOENT);
        }
        // The upper layer has the number 0, whether it is there or not.
        let layers: Vec<_> = core::iter::once(e.upper()).chain(e.lower.iter().cloned().map(Some)).collect();
        let above = e.at().map_or(e.ino, |(up, _)| up.ino);
        let (from, mut at) = ((cookie >> LAYER) as usize, cookie & ((1 << LAYER) - 1));
        for k in from..layers.len() {
            let Some(layer) = &layers[k] else { continue };
            let dev = layer.dev_ino().0 as u32;
            let higher = || layers[..k].iter().flatten();
            loop {
                // A file system must not be called while it lists something.
                let mut some = Vec::new();
                g.list(layer.node, at, &mut |name, ino, dt, next| {
                    some.push((name.to_vec(), ino, dt, next));
                    some.len() < 32
                })?;
                let Some(last) = some.last() else { break };
                at = last.3;
                'names: for (name, ino, dt, next) in some {
                    let dots = matches!(&name[..], b"." | b"..");
                    if dots && higher().next().is_some() {
                        continue;
                    }
                    let ino = match &name[..] {
                        b"." => e.ino,
                        b".." => above,
                        _ => {
                            if dt == dt_of(S_IFCHR) && let Some((node, kind)) = there(g.find(layer.node, &name))? && is_whiteout(node, kind)? {
                                continue;
                            }
                            for h in higher() {
                                if there(g.find(h.node, &name))?.is_some() {
                                    continue 'names;
                                }
                            }
                            self.number_of(dev, ino)
                        }
                    };
                    if !each(&name, ino, dt, (k as u64) << LAYER | next) {
                        return Ok(());
                    }
                }
            }
            at = 0;
        }
        Ok(())
    }

    pub fn readlink(&self, g: &Names, id: u64) -> Res<Vec<u8>> {
        g.readlink(self.entry(id)?.real().node)
    }

    pub fn statfs(&self, g: &Names) -> Res<StatFs> {
        Ok(g.statfs(self.entry(ROOT)?.real().node)?.1)
    }

    // --- changes ----------------------------------------------------------------------------------

    /// A new name in the directory for work.
    fn draft(&self) -> Res<(Node, Vec<u8>)> {
        let work = self.upper.as_ref().ok_or(Errno::EROFS)?.1.node;
        Ok((work, format!("#{:x}", self.next.fetch_add(1, Ordering::Relaxed)).into_bytes()))
    }

    /// Sees to it that the directory, and all above it, are in the upper layer.
    fn own_dir(&self, g: &Names, dir: &Arc<Entry>) -> Res<Arc<Inode>> {
        if self.is_read_only() {
            return Err(Errno::EROFS);
        }
        if dir.is_gone() {
            return Err(Errno::ENOENT);
        }
        let (mut missing, mut e) = (Vec::new(), dir.clone());
        while e.upper().is_none() {
            let up = e.at().ok_or(Errno::EIO)?.0;
            missing.push(core::mem::replace(&mut e, up));
        }
        for e in missing.iter().rev() {
            let (up, name) = e.at().ok_or(Errno::EIO)?;
            let up = up.upper().ok_or(Errno::EIO)?;
            let (s, before) = (e.lower[0].stat()?, up.stat()?);
            // It may be there from an attempt that failed.
            let node = match there(g.find(up.node, &name))? {
                Some((node, _)) => node,
                None => g.mkdir(up.node, &name, s.mode & 0o7777, (s.uid, s.gid))?,
            };
            g.set_attr(node, &attributes(&s))?;
            g.set_attr(up.node, &times(&before))?;
            e.rises(inode_of(node)?);
        }
        dir.upper().ok_or(Errno::EIO)
    }

    /// Makes something new. `how` does it in the directory that it is given.
    pub fn make(self: &Arc<Self>, g: &Names, dir: u64, name: &[u8], how: impl Fn(Node, &[u8]) -> Res<Node>) -> Res<Node> {
        let d = self.entry(dir)?;
        let up = self.own_dir(g, &d)?.node;
        let hide = |node| if d.lower.is_empty() || !is_dir(node)? { Ok(()) } else { g.set_opaque(node) };
        if there(g.find(up, name))?.is_some() {
            // The whiteout stays until the new file takes its place.
            let (work, draft) = self.draft()?;
            let node = how(work, &draft)?;
            hide(node).and_then(|()| self.publish(g, &draft, (up, name))).inspect_err(|_| self.discard(g, &draft))?;
        } else {
            hide(how(up, name)?)?;
        }
        Ok(self.look(g, &d, name)?.node())
    }

    /// Gives something from the directory for work its place, and gets rid of what was there: a file, a whiteout,
    /// or a directory with nothing but whiteouts.
    fn publish(&self, g: &Names, draft: &[u8], to: (Node, &[u8])) -> Res<()> {
        let from = (self.draft()?.0, draft);
        let is_plain = |(dir, name): (Node, &[u8])| Ok::<_, Errno>(there(g.find(dir, name))?.is_none_or(|f| f.1 != S_IFDIR));
        if is_plain(from)? && is_plain(to)? {
            return g.rename(from, to, 0);
        }
        g.rename(from, to, RENAME_EXCHANGE)?;
        remove(g, from.0, draft)
    }

    /// Gets rid of something in the directory for work, after an error that matters more than another one here.
    fn discard(&self, g: &Names, draft: &[u8]) {
        if let Some((_, work)) = &self.upper {
            let _ = remove(g, work.node, draft);
        }
    }

    /// Puts a whiteout where a name was.
    fn hide(&self, g: &Names, at: (Node, &[u8])) -> Res<()> {
        if there(g.find(at.0, at.1))?.is_none() {
            return whiteout(g, at);
        }
        let (work, draft) = self.draft()?;
        whiteout(g, (work, &draft))?;
        self.publish(g, &draft, at).inspect_err(|_| self.discard(g, &draft))
    }

    pub fn link(self: &Arc<Self>, g: &Names, file: u64, dir: u64, name: &[u8]) -> Res<()> {
        let e = self.entry(file)?;
        let Some(real) = e.upper() else { return Err(wants(&e)) };
        self.make(g, dir, name, |dir, name| g.link(real.node, dir, name).map(|()| real.node)).map(|_| ())
    }

    pub fn unlink(self: &Arc<Self>, g: &Names, dir: u64, name: &[u8]) -> Res<()> {
        let d = self.entry(dir)?;
        let e = self.look(g, &d, name)?;
        if e.is_dir() {
            return Err(Errno::EISDIR);
        }
        let up = self.own_dir(g, &d)?.node;
        if d.is_below(g, name)? { self.hide(g, (up, name))? } else { g.unlink(up, name)? }
        e.loses()
    }

    pub fn rmdir(self: &Arc<Self>, g: &Names, dir: u64, name: &[u8]) -> Res<()> {
        let d = self.entry(dir)?;
        let e = self.look(g, &d, name)?;
        if !e.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        self.check_empty(g, &e)?;
        let up = self.own_dir(g, &d)?.node;
        if d.is_below(g, name)? {
            self.hide(g, (up, name))?;
        } else if let Err(Errno::ENOTEMPTY) = g.rmdir(up, name) {
            // Whiteouts of something that is not there any more.
            remove(g, up, name)?;
        }
        e.loses()
    }

    fn check_empty(&self, g: &Names, dir: &Entry) -> Res<()> {
        let mut empty = true;
        self.list(g, dir.id, 0, &mut |name, _, _, _| {
            empty = matches!(name, b"." | b"..");
            empty
        })?;
        if empty { Ok(()) } else { Err(Errno::ENOTEMPTY) }
    }

    /// `flags` is 0 or RENAME_EXCHANGE; the caller has looked after RENAME_NOREPLACE.
    pub fn rename(self: &Arc<Self>, g: &Names, from: (u64, &[u8]), to: (u64, &[u8]), flags: u32) -> Res<()> {
        let swap = flags & RENAME_EXCHANGE != 0;
        let (a, b) = (self.entry(from.0)?, self.entry(to.0)?);
        let (src, dst) = (self.look(g, &a, from.1)?, there(self.look(g, &b, to.1))?);
        if src.is_dir() && g.is_in(b.node(), src.node())? {
            return Err(Errno::EINVAL);
        }
        if let Some(d) = &dst {
            if d.is_dir() && g.is_in(a.node(), d.node())? {
                return Err(if swap { Errno::EINVAL } else { Errno::ENOTEMPTY });
            }
            if d.id == src.id {
                return Ok(());
            }
            match (src.is_dir(), d.is_dir()) {
                _ if swap => {}
                (true, false) => return Err(Errno::ENOTDIR),
                (false, true) => return Err(Errno::EISDIR),
                _ => {}
            }
        } else if swap {
            return Err(Errno::ENOENT);
        }
        for e in [Some(&src), dst.as_ref().filter(|_| swap)].into_iter().flatten() {
            if e.is_dir() && !e.lower.is_empty() {
                // Its lower part would have to stay behind. Programs copy it instead, as between file systems.
                return Err(Errno::EXDEV);
            }
        }
        if let Some(d) = dst.as_ref().filter(|d| !swap && d.is_dir()) {
            self.check_empty(g, d)?;
        }
        for e in [Some(&src), dst.as_ref().filter(|_| swap)].into_iter().flatten() {
            if e.upper().is_none() {
                return Err(wants(e));
            }
        }
        let (up_a, up_b) = (self.own_dir(g, &a)?.node, self.own_dir(g, &b)?.node);
        let (s, d) = ((up_a, from.1), (up_b, to.1));
        for (e, dir) in [(Some(&src), &b), (dst.as_ref().filter(|_| swap), &a)] {
            if let Some(e) = e
                && let Some(u) = e.upper()
                && e.is_dir()
                && !dir.lower.is_empty()
            {
                g.set_opaque(u.node)?;
            }
        }
        if swap {
            g.rename(s, d, RENAME_EXCHANGE)?;
        } else if a.is_below(g, from.1)? {
            // The old place needs a whiteout. If there is one in the new place, they just change places.
            let old = there(g.find(d.0, d.1))?;
            if old.is_none() {
                whiteout(g, d)?;
            }
            g.rename(s, d, RENAME_EXCHANGE).inspect_err(|_| {
                if old.is_none() {
                    let _ = g.unlink(d.0, d.1);
                }
            })?;
            if let Some((node, kind)) = old
                && !is_whiteout(node, kind)?
            {
                self.hide(g, s)?;
            }
        } else if src.is_dir() && there(g.find(d.0, d.1))?.is_some() {
            // A whiteout, or a directory that may have some in it.
            g.rename(s, d, RENAME_EXCHANGE)?;
            remove(g, s.0, s.1)?;
        } else {
            g.rename(s, d, 0)?;
        }
        src.moves(&b, to.1);
        match dst {
            Some(d) if swap => d.moves(&a, from.1),
            Some(d) => d.loses()?,
            None => {}
        }
        Ok(())
    }

    pub fn set_attr(&self, g: &Names, id: u64, set: &SetAttr) -> Res<()> {
        let e = self.entry(id)?;
        let real = match e.upper() {
            Some(u) => u,
            None if self.is_read_only() => return Err(Errno::EROFS),
            None if e.is_dir() => self.own_dir(g, &e)?,
            None => return Err(wants(&e)),
        };
        g.set_attr(real.node, set)
    }

    /// Throws out entries that nobody uses. The tree of names must be locked for it: without that lock nobody
    /// can have the number of one of them.
    fn tidy(&self, _: &mut Names) {
        loop {
            let idle = self.table.with(|t| {
                let (idle, used): (Vec<_>, Vec<_>) = core::mem::take(&mut t.kept).into_iter().partition(|e| Arc::strong_count(e) == 1);
                t.enough = IDLE.max(used.len() * 2);
                t.kept = used;
                idle
            });
            // Then the directories that they were in may be idle, too.
            if idle.is_empty() {
                break;
            }
        }
    }
}

impl Drop for OverFs {
    fn drop(&mut self) {
        ALL.with(|a| a.remove(&self.number));
    }
}

/// Is there a table to be tidied up?
pub fn is_crowded() -> bool {
    CROWDED.load(Ordering::Acquire)
}

pub fn tidy() {
    CROWDED.store(false, Ordering::Release);
    let all: Vec<_> = ALL.with(|a| a.values().filter_map(Weak::upgrade).collect());
    for fs in &all {
        fs.tidy(&mut edit());
    }
}

fn is_dir(node: Node) -> Res<bool> {
    Ok(stat_node(node)?.mode & S_IFMT == S_IFDIR)
}

fn whiteout(g: &Names, at: (Node, &[u8])) -> Res<()> {
    g.create(at.0, at.1, S_IFCHR, 0, (0, 0)).map(|_| ())
}

/// Removes a file, or a directory with nothing in it but files.
fn remove(g: &Names, dir: Node, name: &[u8]) -> Res<()> {
    let (node, kind) = g.find(dir, name)?;
    if kind != S_IFDIR {
        return g.unlink(dir, name);
    }
    for inner in all_in(g, node)? {
        g.unlink(node, &inner)?;
    }
    g.rmdir(dir, name)
}

fn all_in(g: &Names, dir: Node) -> Res<Vec<Vec<u8>>> {
    let mut all = Vec::new();
    g.list(dir, 0, &mut |name, _, _, _| {
        if !matches!(name, b"." | b"..") {
            all.push(name.to_vec());
        }
        true
    })?;
    Ok(all)
}

/// An empty directory in the one that the caller of `mount` has given for work.
fn workshop(g: &Names, at: &Place) -> Res<Arc<Inode>> {
    let node = match there(g.find(at.node, b"work"))? {
        Some((node, S_IFDIR)) => {
            // What a power cut has left.
            for name in all_in(g, node)? {
                remove(g, node, &name)?;
            }
            node
        }
        Some(_) => return Err(Errno::EINVAL),
        None => g.mkdir(at.node, b"work", 0, (0, 0))?,
    };
    inode_of(node)
}

/// The upper layer must be alone: nobody else writes there, and it is not a part of another layer.
fn check_apart(g: &Names, lower: &[Arc<Place>], upper: &Place, work: &Place) -> Res<()> {
    let apart = |a: Node, b: Node| Ok::<_, Errno>(!g.is_in(a, b)? && !g.is_in(b, a)?);
    if !Arc::ptr_eq(&upper.mount, &work.mount) || !apart(upper.node, work.node)? || upper.mount.may_change().is_err() {
        return Err(Errno::EINVAL);
    }
    for l in lower {
        if !apart(l.node, upper.node)? || !apart(l.node, work.node)? {
            return Err(Errno::ELOOP);
        }
    }
    let used: Vec<_> = ALL.with(|a| a.values().filter_map(Weak::upgrade).collect());
    let taken = |fs: &Arc<OverFs>| fs.upper.as_ref().is_some_and(|(u, w)| u.node == upper.node || g.above(w.node) == Ok(work.node));
    if used.iter().any(taken) { Err(Errno::EBUSY) } else { Ok(()) }
}

fn times(s: &Stat) -> SetAttr {
    SetAttr { atime: Some(s.atime), mtime: Some(s.mtime), ..Default::default() }
}

fn attributes(s: &Stat) -> SetAttr {
    SetAttr { mode: Some(s.mode & 0o7777), uid: Some(s.uid), gid: Some(s.gid), ..times(s) }
}

// --- copying ------------------------------------------------------------------------------------

/// Notes that the running task cannot go on without a copy of this file.
fn wants(e: &Arc<Entry>) -> Errno {
    drop(WANTED.with(|w| w.insert(sched::current().tid(), e.clone())));
    Errno::ECOPYUP
}

/// Makes the copy that a system call of the running task has asked for with ECOPYUP.
pub fn provide() -> Res<()> {
    let e = WANTED.with(|w| w.remove(&sched::current().tid())).ok_or(Errno::EIO)?;
    e.copy_up(true)
}

impl Entry {
    /// Copies a file that is not a directory to the upper layer, unless it is there. No lock of the file system may
    /// be held. Without `contents` it will be cut to nothing anyway.
    pub fn copy_up(self: &Arc<Self>, contents: bool) -> Res<()> {
        if self.upper().is_some() {
            return Ok(());
        }
        let fs = &self.fs;
        let _one = fs.copying.lock();
        if self.upper().is_some() {
            return Ok(());
        }
        let from = &self.lower[0];
        let s = from.stat()?;
        let (work, draft) = fs.draft()?;
        let new = change(|g| {
            let owner = (s.uid, s.gid);
            let node = match self.kind {
                S_IFLNK => g.symlink(work, &draft, &g.readlink(from.node)?, owner)?,
                kind => g.create(work, &draft, kind | 0o600, self.rdev, owner)?,
            };
            inode_of(node)
        })?;
        let filled = if contents && self.kind == S_IFREG { new.fill_from(from) } else { Ok(()) };
        filled.and_then(|()| change(|g| self.place_copy(g, &s, &draft, &new))).inspect_err(|_| {
            let _ = change(|g| {
                fs.discard(g, &draft);
                Ok(())
            });
        })
    }

    fn place_copy(self: &Arc<Self>, g: &Names, s: &Stat, draft: &[u8], new: &Arc<Inode>) -> Res<()> {
        let (work, _) = self.fs.draft()?;
        g.set_attr(new.node, &attributes(s))?;
        if self.is_gone() {
            // Somebody still has it open.
            g.unlink(work, draft)?;
        } else {
            let (dir, name) = self.at().ok_or(Errno::EIO)?;
            let up = self.fs.own_dir(g, &dir)?;
            let before = up.stat()?;
            g.rename((work, draft), (up.node, &name), 0)?;
            g.set_attr(up.node, &times(&before))?;
        }
        self.rises(new.clone());
        Ok(())
    }
}

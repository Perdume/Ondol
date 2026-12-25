//! tmpfs: files that are only in memory. See docs/MOUNTS.md, section 4.
//!
//! Everything about a file lies in its `Inode`: attributes, pages, and the names in it if it is a directory.
//! The file system holds those that have a name. One without lives as long as it is open.
//!
//! Names change only while the tree of names is locked for it, like those on the disk. The spinlocks in here
//! are for what others may look at meanwhile.

use super::abi::*;
use super::inode::{Data, Inode, Node};
use super::runs::Runs;
use super::{Entry, Ino, Stat};
use crate::arch;
use crate::errno::{Errno, Res};
use crate::mm::frame::{self, Frame};
use crate::mm::heap::footprint;
use crate::mm::memcg::Charge;
use crate::mm::reserve;
use crate::sync::KCell;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ops::Bound;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use ondol_fs::{RENAME_EXCHANGE, SetAttr, StatFs};

pub const MAGIC: u64 = 0x0102_1994;
const PAGE: usize = 4096;
pub const ROOT: Ino = 1;
/// What one name adds to the size of its directory.
const NAME_SIZE: u64 = 20;
/// Pages that are given back at a time, with interrupts off.
const AT_ONCE: u64 = 1024;

fn now() -> i64 {
    arch::realtime_ns() as i64
}

/// How much a file system may hold, and how much it does. Shared with its files, which may outlive it.
pub struct Room {
    most_pages: AtomicU64,
    pages: AtomicU64,
    most_files: AtomicU64,
    files: AtomicU64,
}

/// A limit as programs see it: 0 if there is none.
fn shown(most: &AtomicU64) -> u64 {
    Some(most.load(Ordering::Relaxed)).filter(|&n| n != u64::MAX).unwrap_or(0)
}

fn take_one(used: &AtomicU64, most: &AtomicU64) -> Res<()> {
    let more = |n| (n < most.load(Ordering::Relaxed)).then_some(n + 1);
    used.try_update(Ordering::Relaxed, Ordering::Relaxed, more).map(|_| ()).map_err(|_| Errno::ENOSPC)
}

/// What `mount` was told: limits in pages and files, and the mode of the root.
#[derive(Clone, Copy, Default)]
pub struct Options {
    pub pages: Option<u64>,
    pub files: Option<u64>,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl Options {
    /// From the text after `-o`.
    pub fn parse(text: &[u8]) -> Res<Options> {
        let mut o = Options::default();
        let text = core::str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
        for part in text.split(',').filter(|p| !p.is_empty()) {
            let (key, value) = part.split_once('=').ok_or(Errno::EINVAL)?;
            let number = || value.parse().map_err(|_| Errno::EINVAL);
            match key {
                "size" if value.ends_with('%') => {
                    let percent: u64 = value.trim_end_matches('%').parse().map_err(|_| Errno::EINVAL)?;
                    o.pages = Some((frame::total_pages() as u64).saturating_mul(percent) / 100);
                }
                "size" => o.pages = Some(amount(value)?.div_ceil(PAGE as u64)),
                "nr_blocks" => o.pages = Some(amount(value)?),
                "nr_inodes" => o.files = Some(amount(value)?),
                "mode" => o.mode = Some(u32::from_str_radix(value, 8).map_err(|_| Errno::EINVAL)? & 0o7777),
                "uid" => o.uid = Some(number()?),
                "gid" => o.gid = Some(number()?),
                _ => return Err(Errno::EINVAL),
            }
        }
        // 0 means no limit, other than the memory that there is.
        o.pages = o.pages.map(|n| if n == 0 { u64::MAX } else { n });
        o.files = o.files.map(|n| if n == 0 { u64::MAX } else { n });
        Ok(o)
    }
}

/// A number with K, M or G behind it.
fn amount(text: &str) -> Res<u64> {
    let digits = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let shift = match &text[digits.len()..] {
        "" => 0,
        "k" | "K" => 10,
        "m" | "M" => 20,
        "g" | "G" => 30,
        _ => return Err(Errno::EINVAL),
    };
    digits.parse::<u64>().ok().and_then(|n| n.checked_mul(1 << shift)).ok_or(Errno::EINVAL)
}

enum Held {
    Named(Arc<Inode>),
    /// Without a name, and somebody has it open.
    Open(Weak<Inode>),
}

struct Files {
    by_number: BTreeMap<Ino, Held>,
    last: Ino,
}

pub struct TmpFs {
    pub number: u32,
    room: Arc<Room>,
    files: KCell<Files>,
}

/// A number for a file system that is on no disk. Programs see it as that of the device.
pub fn fresh_number() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(16);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The mounted ones. Whoever mounts them keeps them.
static ALL: KCell<BTreeMap<u32, Weak<TmpFs>>> = KCell::new(BTreeMap::new());

/// The file system with this number.
pub fn of(number: u32) -> Res<Arc<TmpFs>> {
    ALL.with(|a| a.get(&number).and_then(Weak::upgrade)).ok_or(Errno::ENOENT)
}

/// The names in a directory, and the order in which they came, which a listing follows.
struct Dir {
    parent: Ino,
    names: BTreeMap<Arc<[u8]>, Name>,
    /// Along with each name, what its group pays for it.
    order: BTreeMap<u64, (Arc<[u8]>, Charge)>,
    next: u64,
}

/// For a name that somebody is about to add.
fn pay_for(name: &[u8]) -> Res<Charge> {
    // It is in two maps, whose nodes are about half full when the names come in order.
    const ENTRIES: usize = size_of::<(Arc<[u8]>, Name)>() + size_of::<(u64, Arc<[u8]>, Charge)>();
    Charge::small(ENTRIES * 2 + footprint(2 * size_of::<usize>() + name.len()))
}

#[derive(Clone, Copy)]
struct Name {
    ino: Ino,
    kind: u32,
    cookie: u64,
}

impl Dir {
    fn add(&mut self, name: &[u8], ino: Ino, kind: u32, paid: Charge) {
        let name: Arc<[u8]> = name.into();
        self.order.insert(self.next, (name.clone(), paid));
        self.names.insert(name, Name { ino, kind, cookie: self.next });
        self.next += 1;
    }

    fn remove(&mut self, name: &[u8]) {
        if let Some(n) = self.names.remove(name) {
            self.order.remove(&n.cookie);
        }
    }

    /// Lets a name mean another file.
    fn swap(&mut self, name: &[u8], ino: Ino, kind: u32) {
        if let Some(n) = self.names.get_mut(name) {
            (n.ino, n.kind) = (ino, kind);
        }
    }
}

#[derive(Clone, Copy)]
struct Attr {
    /// Permissions only.
    mode: u32,
    /// See `ondol_fs::Attr`.
    opaque: bool,
    nlink: u32,
    uid: u32,
    gid: u32,
    atime: i64,
    mtime: i64,
    ctime: i64,
}

/// A file's line in the list of all files, in nodes that are half full.
const LINE: usize = 2 * size_of::<(Ino, Arc<Inode>)>();

/// What a file of a tmpfs has besides what every inode has.
pub struct Tmp {
    fs: Weak<TmpFs>,
    room: Arc<Room>,
    attr: KCell<Attr>,
    pages: KCell<Runs<Frame>>,
    dir: KCell<Dir>,
    /// Where a symbolic link leads.
    link: Vec<u8>,
    _paid: Charge,
}

impl Drop for Tmp {
    fn drop(&mut self) {
        self.cut(0);
        self.room.files.fetch_sub(1, Ordering::Relaxed);
    }
}

impl TmpFs {
    pub fn new(o: &Options) -> Res<Arc<TmpFs>> {
        let half = frame::total_pages() as u64 / 2;
        let room = Arc::new(Room {
            most_pages: AtomicU64::new(o.pages.unwrap_or(half)),
            pages: AtomicU64::new(0),
            most_files: AtomicU64::new(o.files.unwrap_or(half)),
            files: AtomicU64::new(0),
        });
        let number = fresh_number();
        let files = KCell::new(Files { by_number: BTreeMap::new(), last: ROOT });
        let fs = Arc::new(TmpFs { number, room, files });
        fs.enter(ROOT, S_IFDIR | o.mode.unwrap_or(0o1777), 0, (o.uid.unwrap_or(0), o.gid.unwrap_or(0)), ROOT, Vec::new())?;
        ALL.with(|a| a.insert(number, Arc::downgrade(&fs)));
        Ok(fs)
    }

    pub fn root(&self) -> Res<Arc<Inode>> {
        self.get(ROOT)
    }

    /// For `mount -o remount`. EINVAL if there is more in it than it may hold from now on.
    pub fn change(&self, o: &Options) -> Res<()> {
        let too_small = |new: Option<u64>, used: &AtomicU64| new.is_some_and(|n| n < used.load(Ordering::Relaxed));
        if too_small(o.pages, &self.room.pages) || too_small(o.files, &self.room.files) {
            return Err(Errno::EINVAL);
        }
        for (new, most) in [(o.pages, &self.room.most_pages), (o.files, &self.room.most_files)] {
            if let Some(n) = new {
                most.store(n, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    pub fn statfs(&self) -> StatFs {
        let r = &self.room;
        // No limit is a 0, as on Linux.
        let left = |most: &AtomicU64, used: &AtomicU64| shown(most).saturating_sub(used.load(Ordering::Relaxed));
        StatFs {
            blocks: shown(&r.most_pages),
            free_blocks: left(&r.most_pages, &r.pages),
            inodes: shown(&r.most_files),
            free_inodes: left(&r.most_files, &r.files),
        }
    }

    /// The file with this number.
    pub fn get(&self, ino: Ino) -> Res<Arc<Inode>> {
        let found = self.files.with(|f| match f.by_number.get(&ino)? {
            Held::Named(i) => Some(i.clone()),
            Held::Open(i) => i.upgrade(),
        });
        found.ok_or(Errno::ENOENT)
    }

    /// Runs `f` on a file, which must be of the right kind: the names of a directory, say.
    fn on<R>(&self, ino: Ino, f: impl FnOnce(&Tmp) -> R) -> Res<R> {
        let i = self.get(ino)?;
        Ok(f(i.tmp().ok_or(Errno::EIO)?))
    }

    fn enter(self: &Arc<Self>, ino: Ino, mode: u32, rdev: u32, owner: (u32, u32), parent: Ino, link: Vec<u8>) -> Res<()> {
        let paid = Charge::object::<Tmp>(LINE + link.len())?;
        take_one(&self.room.files, &self.room.most_files)?;
        let (t, kind) = (now(), mode & S_IFMT);
        let nlink = if kind == S_IFDIR { 2 } else { 1 };
        let attr = Attr { mode: mode & 0o7777, opaque: false, nlink, uid: owner.0, gid: owner.1, atime: t, mtime: t, ctime: t };
        let size = link.len() as u64;
        let tmp = Box::new(Tmp {
            fs: Arc::downgrade(self),
            room: self.room.clone(),
            attr: KCell::new(attr),
            pages: KCell::new(Runs::new()),
            // The first two places of a listing are `.` and `..`.
            dir: KCell::new(Dir { parent, names: BTreeMap::new(), order: BTreeMap::new(), next: 3 }),
            link,
            _paid: paid,
        });
        let inode = Arc::new(Inode::new(Node::Tmp(self.number, ino), kind, rdev, size, Data::Tmp(tmp))?);
        self.files.with(|f| f.by_number.insert(ino, Held::Named(inode)));
        Ok(())
    }

    pub fn lookup(&self, dir: Ino, name: &[u8]) -> Res<(Ino, u32)> {
        self.on(dir, |t| t.dir.with(|d| d.names.get(name).map(|n| (n.ino, n.kind))))?.ok_or(Errno::ENOENT)
    }

    pub fn parent(&self, dir: Ino) -> Res<Ino> {
        self.on(dir, |t| t.dir.with(|d| d.parent))
    }

    /// The name under which `dir` lists a file.
    pub fn name_in(&self, dir: Ino, ino: Ino) -> Res<Vec<u8>> {
        let find = |d: &mut Dir| d.names.iter().find(|(_, n)| n.ino == ino).map(|(name, _)| name.to_vec());
        self.on(dir, |t| t.dir.with(find))?.ok_or(Errno::ENOENT)
    }

    /// Lists a directory from `cookie` on, 0 at first.
    pub fn readdir(&self, dir: Ino, mut cookie: u64, each: &mut Entry) -> Res<()> {
        let i = self.get(dir)?;
        let t = i.tmp().ok_or(Errno::EIO)?;
        if t.attr.get().nlink == 0 {
            return Err(Errno::ENOENT);
        }
        let parent = t.dir.with(|d| d.parent);
        for (at, name, ino) in [(1, &b"."[..], dir), (2, b"..", parent)] {
            if cookie < at {
                if !each(name, ino as u64, dt_of(S_IFDIR), at) {
                    return Ok(());
                }
                cookie = at;
            }
        }
        loop {
            // `each` may take its time, so it does not get to see the names while they are locked.
            let some: Vec<(Arc<[u8]>, Name)> = t.dir.with(|d| {
                let rest = d.order.range((Bound::Excluded(cookie), Bound::Unbounded));
                rest.take(32).filter_map(|(_, (name, _))| Some((name.clone(), *d.names.get(name)?))).collect()
            });
            if some.is_empty() {
                return Ok(());
            }
            for (name, n) in some {
                if !each(&name, n.ino as u64, dt_of(n.kind), n.cookie) {
                    return Ok(());
                }
                cookie = n.cookie;
            }
        }
    }

    /// Something in the directory has changed.
    fn touch(&self, dir: Ino, links: i32) -> Res<()> {
        let t = now();
        self.on(dir, |d| {
            d.attr.with(|a| {
                (a.mtime, a.ctime) = (t, t);
                a.nlink = a.nlink.wrapping_add_signed(links);
            })
        })
    }

    /// Makes a file of any kind. `link` is for symbolic links only.
    pub fn make(self: &Arc<Self>, dir: Ino, name: &[u8], mode: u32, rdev: u32, owner: (u32, u32), link: &[u8]) -> Res<Ino> {
        if self.lookup(dir, name).is_ok() {
            return Err(Errno::EEXIST);
        }
        reserve::make_room(2)?;
        let paid = pay_for(name)?;
        let ino = self.files.with(|f| {
            loop {
                f.last = f.last.wrapping_add(1).max(ROOT + 1);
                if !f.by_number.contains_key(&f.last) {
                    return f.last;
                }
            }
        });
        self.enter(ino, mode, rdev, owner, dir, link.to_vec())?;
        let kind = mode & S_IFMT;
        self.on(dir, |t| t.dir.with(|d| d.add(name, ino, kind, paid)))?;
        self.touch(dir, (kind == S_IFDIR) as i32)?;
        Ok(ino)
    }

    pub fn link(&self, ino: Ino, dir: Ino, name: &[u8]) -> Res<()> {
        if self.lookup(dir, name).is_ok() {
            return Err(Errno::EEXIST);
        }
        reserve::make_room(1)?;
        let paid = pay_for(name)?;
        let i = self.get(ino)?;
        let t = i.tmp().ok_or(Errno::EIO)?;
        t.attr.with(|a| (a.nlink, a.ctime) = (a.nlink + 1, now()));
        self.on(dir, |t| t.dir.with(|d| d.add(name, ino, i.kind(), paid)))?;
        self.touch(dir, 0)
    }

    /// One name less. The last one takes the file along, unless somebody has it open.
    fn bury(&self, ino: Ino) -> Res<()> {
        let i = self.get(ino)?;
        let t = i.tmp().ok_or(Errno::EIO)?;
        let left = t.attr.with(|a| {
            a.nlink = if i.is_dir() { 0 } else { a.nlink - 1 };
            a.ctime = now();
            a.nlink
        });
        let gone = if left > 0 { None } else { self.files.with(|f| f.by_number.insert(ino, Held::Open(Arc::downgrade(&i)))) };
        drop(gone);
        Ok(())
    }

    pub fn unlink(&self, dir: Ino, name: &[u8]) -> Res<()> {
        let (ino, kind) = self.lookup(dir, name)?;
        if kind == S_IFDIR {
            return Err(Errno::EISDIR);
        }
        self.on(dir, |t| t.dir.with(|d| d.remove(name)))?;
        self.touch(dir, 0)?;
        self.bury(ino)
    }

    fn is_empty(&self, dir: Ino) -> Res<bool> {
        self.on(dir, |t| t.dir.with(|d| d.names.is_empty()))
    }

    pub fn rmdir(&self, dir: Ino, name: &[u8]) -> Res<()> {
        let (ino, kind) = self.lookup(dir, name)?;
        if kind != S_IFDIR {
            return Err(Errno::ENOTDIR);
        }
        if !self.is_empty(ino)? {
            return Err(Errno::ENOTEMPTY);
        }
        self.on(dir, |t| t.dir.with(|d| d.remove(name)))?;
        self.touch(dir, -1)?;
        self.bury(ino)
    }

    /// Is `dir` the directory `top`, or somewhere in it?
    fn is_in(&self, mut dir: Ino, top: Ino) -> Res<bool> {
        while dir != top {
            if dir == ROOT {
                return Ok(false);
            }
            dir = self.parent(dir)?;
        }
        Ok(true)
    }

    /// `flags` is 0 or RENAME_EXCHANGE; the caller has looked after RENAME_NOREPLACE.
    pub fn rename(&self, from: (Ino, &[u8]), to: (Ino, &[u8]), flags: u32) -> Res<()> {
        let swap = flags & RENAME_EXCHANGE != 0;
        let (ino, kind) = self.lookup(from.0, from.1)?;
        let other = self.lookup(to.0, to.1).ok();
        if swap && other.is_none() {
            return Err(Errno::ENOENT);
        }
        if kind == S_IFDIR && self.is_in(to.0, ino)? {
            return Err(Errno::EINVAL);
        }
        if let Some((there, its_kind)) = other {
            if its_kind == S_IFDIR && self.is_in(from.0, there)? {
                return Err(if swap { Errno::EINVAL } else { Errno::ENOTEMPTY });
            }
            if there == ino {
                return Ok(());
            }
            match (kind == S_IFDIR, its_kind == S_IFDIR) {
                _ if swap => {}
                (true, false) => return Err(Errno::ENOTDIR),
                (false, true) => return Err(Errno::EISDIR),
                (true, true) if !self.is_empty(there)? => return Err(Errno::ENOTEMPTY),
                _ => {}
            }
        }
        reserve::make_room(1)?;
        let mut paid = if other.is_none() { Some(pay_for(to.1)?) } else { None };
        let names = |dir, f: &mut dyn FnMut(&mut Dir)| self.on(dir, |t| t.dir.with(f));
        match other {
            Some(_) => names(to.0, &mut |d| d.swap(to.1, ino, kind))?,
            None => names(to.0, &mut |d| d.add(to.1, ino, kind, paid.take().unwrap_or(Charge::NONE)))?,
        }
        match other.filter(|_| swap) {
            Some((there, its_kind)) => names(from.0, &mut |d| d.swap(from.1, there, its_kind))?,
            None => names(from.0, &mut |d| d.remove(from.1))?,
        }
        let goes = (kind == S_IFDIR) as i32;
        let comes = other.map_or(0, |o| (o.1 == S_IFDIR) as i32);
        self.touch(from.0, if swap { comes - goes } else { -goes })?;
        self.touch(to.0, goes - comes)?;
        self.moved(ino, to.0)?;
        match other {
            Some((there, _)) if swap => self.moved(there, from.0),
            Some((there, _)) => self.bury(there),
            None => Ok(()),
        }
    }

    /// The file is in another directory now.
    fn moved(&self, ino: Ino, dir: Ino) -> Res<()> {
        self.on(ino, |t| {
            t.attr.with(|a| a.ctime = now());
            t.dir.with(|d| d.parent = dir);
        })
    }

    pub fn set_attr(&self, ino: Ino, set: &SetAttr) -> Res<()> {
        self.on(ino, |t| {
            t.attr.with(|a| {
                a.mode = set.mode.map_or(a.mode, |m| m & 0o7777);
                a.opaque = set.opaque.unwrap_or(a.opaque);
                a.uid = set.uid.unwrap_or(a.uid);
                a.gid = set.gid.unwrap_or(a.gid);
                a.atime = set.atime.unwrap_or(a.atime);
                a.mtime = set.mtime.unwrap_or(a.mtime);
                a.ctime = now();
            })
        })
    }

    pub fn is_opaque(&self, ino: Ino) -> Res<bool> {
        self.on(ino, |t| t.attr.get().opaque)
    }

    pub fn readlink(&self, ino: Ino) -> Res<Vec<u8>> {
        self.on(ino, |t| t.link.clone())
    }

    /// The options in the list of mounts.
    pub fn options(&self) -> alloc::string::String {
        let (pages, files) = (shown(&self.room.most_pages), shown(&self.room.most_files));
        alloc::format!("size={}k,nr_inodes={files}", pages * 4)
    }
}

impl Drop for TmpFs {
    fn drop(&mut self) {
        ALL.with(|a| a.remove(&self.number));
        // Its files go now, one after the other, and those that are open when they are closed.
        while let Some(f) = self.files.with(|f| f.by_number.pop_first()) {
            drop(f);
        }
    }
}

impl Tmp {
    /// The inode with these parts is being dropped.
    pub fn forget(&self, ino: Ino, inode: *const Inode) {
        if let Some(fs) = self.fs.upgrade() {
            fs.files.with(|f| {
                if matches!(f.by_number.get(&ino), Some(Held::Open(w)) if w.as_ptr() == inode) {
                    f.by_number.remove(&ino);
                }
            });
        }
    }

    pub fn stat(&self, i: &Inode) -> Stat {
        let a = self.attr.get();
        let (dev, ino) = i.dev_ino();
        let size = if i.is_dir() { self.dir.with(|d| d.names.len() as u64) * NAME_SIZE } else { i.size() };
        Stat {
            dev: dev as u32,
            ino,
            mode: i.kind() | a.mode,
            nlink: a.nlink,
            uid: a.uid,
            gid: a.gid,
            rdev: i.rdev(),
            size,
            blocks: self.pages.with(|p| p.held() as u64) * (PAGE as u64 / 512),
            atime: a.atime,
            mtime: a.mtime,
            ctime: a.ctime,
        }
    }

    /// The contents have changed.
    pub fn written(&self) {
        let t = now();
        self.attr.with(|a| (a.mtime, a.ctime) = (t, t));
    }

    pub fn page(&self, idx: u64) -> Option<Frame> {
        self.pages.with(|p| p.get(idx))
    }

    /// The page, which is made if there is a hole. `wanted` tells whether the file still reaches that far.
    pub fn own_page(&self, idx: u64, wanted: impl Fn() -> bool) -> Res<Frame> {
        if let Some(f) = self.page(idx) {
            return Ok(f);
        }
        take_one(&self.room.pages, &self.room.most_pages)?;
        let new = reserve::shared_frame();
        // Somebody else may have been faster, or has cut the file.
        let (page, ours) = match &new {
            Err(e) => (Err(*e), false),
            Ok(new) => self.pages.with(|p| match p.get(idx) {
                Some(f) => (Ok(f), false),
                None if !wanted() => (Err(Errno::ENXIO), false),
                None => {
                    p.put(idx, new.clone());
                    (Ok(new.clone()), true)
                }
            }),
        };
        if !ours {
            self.room.pages.fetch_sub(1, Ordering::Relaxed);
        }
        page
    }

    /// Writes from `at` on, as far as there is room.
    pub fn write(&self, at: u64, pieces: &[&[u8]]) -> Res<usize> {
        let mut done = 0;
        for piece in pieces {
            let mut piece = *piece;
            while !piece.is_empty() {
                let pos = at + done as u64;
                let start = (pos % PAGE as u64) as usize;
                let (now, rest) = piece.split_at(piece.len().min(PAGE - start));
                match self.own_page(pos / PAGE as u64, || true) {
                    Ok(f) => f.store(start, now),
                    Err(e) if done == 0 => return Err(e),
                    Err(_) => return Ok(done),
                }
                done += now.len();
                piece = rest;
            }
        }
        Ok(done)
    }

    /// Makes all pages from `first` up to `end`, or none of those that are missing.
    pub fn fill(&self, first: u64, end: u64) -> Res<()> {
        let mut new = Vec::new();
        for idx in first..end {
            if self.page(idx).is_some() {
                continue;
            }
            if let Err(e) = self.own_page(idx, || true) {
                let gone = self.pages.with(|p| new.iter().filter(|&&i| p.remove(i)).count());
                self.room.pages.fetch_sub(gone as u64, Ordering::Relaxed);
                return Err(e);
            }
            new.push(idx);
        }
        Ok(())
    }

    /// The part of the last page behind `len` reads as zeros if the file grows again.
    pub fn clear_behind(&self, len: u64) {
        let start = (len % PAGE as u64) as usize;
        if start != 0
            && let Some(f) = self.page(len / PAGE as u64)
        {
            f.clear(start, PAGE - start);
        }
    }

    /// Gives back the pages from `first` on.
    pub fn cut(&self, first: u64) {
        loop {
            let (gone, from) = self.pages.with(|p| {
                let from = first.max(p.end().unwrap_or(0).saturating_sub(AT_ONCE));
                (p.cut(from), from)
            });
            self.room.pages.fetch_sub(gone as u64, Ordering::Relaxed);
            if from == first {
                break;
            }
        }
    }
}

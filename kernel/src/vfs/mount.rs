//! Mounts and mount namespaces. See docs/MOUNTS.md.
//!
//! A namespace has one mount at the root, and every mount knows what covers which of its directories. All of
//! this belongs to the tree of names: whoever walks has that locked, and whoever mounts has it alone.

use super::abi::*;
use super::inode::{Inode, Name, inode_of};
use super::overlay::{self, Layers, Mounted, OverFs};
use super::place::{Place, Spot};
use super::proc as pseudo;
use super::tmpfs::{self, Options, TmpFs};
use super::{Handle, Names, Node, disk_of, edit, share, volume};
use crate::drivers::Partition;
use crate::errno::{Errno, Res};
use crate::mm::memcg::{self, Charge};
use crate::mm::swap;
use crate::proc::ns::fresh_number;
use crate::proc::{self, PidNs};
use crate::sched;
use crate::sync::{KCell, Once};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// No namespace has more mounts than this.
const MOST: usize = 4096;

/// Flags of a mount, with the values that `mount` takes.
pub const RDONLY: u32 = 1;
pub const NOSUID: u32 = 2;
pub const NODEV: u32 = 4;
pub const NOEXEC: u32 = 8;
const KEPT: u32 = RDONLY | NOSUID | NODEV | NOEXEC;

/// Something that belongs to the tree of names and can be reached only while that is locked.
pub(super) struct InTree<T>(UnsafeCell<T>);

// SAFETY: there is one `Names`, inside `NAMES`. Whoever has a reference to it has the lock, and the borrow of
// it lasts as long as that of the content.
unsafe impl<T: Send + Sync> Sync for InTree<T> {}

impl<T> InTree<T> {
    fn new(value: T) -> Self {
        InTree(UnsafeCell::new(value))
    }

    pub fn get<'a>(&'a self, _: &'a Names) -> &'a T {
        // SAFETY: the tree is locked and lent, so nobody has it mutably.
        unsafe { &*self.0.get() }
    }

    fn get_mut<'a>(&'a self, _: &'a mut Names) -> &'a mut T {
        // SAFETY: the tree is locked and lent mutably, so nobody else has any part of it.
        unsafe { &mut *self.0.get() }
    }
}

/// What a file system lives by, besides its files.
#[derive(Clone)]
enum Source {
    /// Whom a /proc shows. Nothing else that is made up depends on that.
    Lasting(#[allow(dead_code, reason = "keeps it there")] Arc<PidNs>),
    Disk(Handle),
    Memory(Arc<TmpFs>),
    Over(Arc<Mounted>),
    /// There is only one, and it stays.
    Host,
}

pub struct Mount {
    /// Later ones have higher numbers.
    id: u64,
    /// What is seen here.
    pub(super) top: Arc<Inode>,
    /// Its name in the file system, if it is not a directory.
    name: Option<Arc<Name>>,
    source: Source,
    /// What the caller of `mount` said it was. Only for people.
    what: Arc<[u8]>,
    flags: AtomicU32,
    /// Files that are open for writing.
    writers: AtomicU32,
    pub(super) covers: InTree<BTreeMap<Node, Arc<Mount>>>,
    /// Where it is, unless it is the root or has been taken off.
    pub(super) at: InTree<Option<Arc<Place>>>,
    /// The namespace, 0 if it is in none.
    space: InTree<u64>,
    /// The namespace in which it is or was, also after it has been taken off.
    home: InTree<u64>,
    _paid: Charge,
}

/// What a mount costs, with its place and its share of the lists that it is in.
const COST: usize = size_of::<Mount>() + size_of::<Place>() + 128;

impl Mount {
    fn new(top: Arc<Inode>, name: Option<Arc<Name>>, source: Source, what: Arc<[u8]>, flags: u32) -> Res<Arc<Mount>> {
        Ok(Mount::paid(Charge::small(COST + what.len())?, top, name, source, what, flags))
    }

    fn paid(
        paid: Charge,
        top: Arc<Inode>,
        name: Option<Arc<Name>>,
        source: Source,
        what: Arc<[u8]>,
        flags: u32,
    ) -> Arc<Mount> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Arc::new(Mount {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            top,
            name,
            source,
            what,
            flags: AtomicU32::new(flags & KEPT),
            writers: AtomicU32::new(0),
            covers: InTree::new(BTreeMap::new()),
            at: InTree::new(None),
            space: InTree::new(0),
            home: InTree::new(0),
            _paid: paid,
        })
    }

    /// Another view of the same files.
    fn again(&self, paid: Charge, top: Arc<Inode>, name: Option<Arc<Name>>) -> Arc<Mount> {
        Mount::paid(paid, top, name, self.source.clone(), self.what.clone(), self.flags.load(Ordering::Relaxed))
    }

    pub(super) fn root(self: &Arc<Self>) -> Spot<'_> {
        Spot { mount: self, node: self.top.node }
    }

    /// Does it show all of its file system, and not only one directory?
    pub(super) fn is_whole(&self) -> bool {
        match self.top.node {
            Node::Disk(_, ino) => ino == ondol_fs::ROOT,
            Node::Tmp(_, ino) => ino == tmpfs::ROOT,
            Node::Over(_, id) => id == overlay::ROOT,
            Node::Host(file) => file == share::ROOT,
            Node::Proc(_, p) => p.is_root(),
        }
    }

    fn enter(&self, g: &mut Names, space: u64) {
        *self.space.get_mut(g) = space;
        *self.home.get_mut(g) = space;
    }

    pub fn has(&self, flag: u32) -> bool {
        self.flags.load(Ordering::SeqCst) & flag != 0
    }

    /// The flags as `statfs` tells them.
    pub fn flags(&self) -> u32 {
        self.flags.load(Ordering::Relaxed)
    }

    /// EROFS if nothing may be changed through this mount.
    pub fn may_change(&self) -> Res<()> {
        if self.has(RDONLY) { Err(Errno::EROFS) } else { Ok(()) }
    }

    /// Announces a file that is open for writing. Such a mount cannot be made read-only.
    pub fn begin_write(&self) -> Res<()> {
        self.writers.fetch_add(1, Ordering::SeqCst);
        self.may_change().inspect_err(|_| self.end_write())
    }

    pub fn end_write(&self) {
        self.writers.fetch_sub(1, Ordering::SeqCst);
    }

    fn set_flags(&self, new: u32) -> Res<()> {
        let old = self.flags.swap(new & KEPT, Ordering::SeqCst);
        // Whoever opens a file now either sees the flag or is seen here.
        if new & RDONLY != 0 && old & RDONLY == 0 && self.writers.load(Ordering::SeqCst) != 0 {
            self.flags.store(old, Ordering::SeqCst);
            return Err(Errno::EBUSY);
        }
        Ok(())
    }
}

/// A set of mounts that the processes in it see.
pub struct MountNs {
    pub id: u64,
    root: InTree<Arc<Mount>>,
}

impl Drop for MountNs {
    /// Its mounts are taken apart at the end of the system call. That needs a lock that one may have to wait for.
    fn drop(&mut self) {
        // SAFETY: nobody else has a reference to `self` any more.
        let root = unsafe { &*self.root.0.get() }.clone();
        ENDED.with(|e| e.push(root));
        super::UNCLOSED.fetch_add(1, Ordering::Release);
    }
}

/// The roots of namespaces that nobody is in any more.
static ENDED: KCell<Vec<Arc<Mount>>> = KCell::new(Vec::new());

/// Takes apart the mounts of a namespace that has ended. False if there is none.
pub(super) fn end_one() -> bool {
    let Some(root) = ENDED.with(|e| e.pop()) else { return false };
    let rest = take_apart(&mut edit(), &root);
    drop((rest, root));
    super::UNCLOSED.fetch_sub(1, Ordering::Release);
    true
}

/// The mount and all that cover it or each other, each after the one that it covers.
fn all(g: &Names, m: &Arc<Mount>) -> Vec<Arc<Mount>> {
    let mut list = Vec::from([m.clone()]);
    let mut at = 0;
    while at < list.len() {
        let on_it: Vec<_> = list[at].covers.get(g).values().cloned().collect();
        list.extend(on_it);
        at += 1;
    }
    list
}

/// What is left of mounts that were taken apart, to be dropped when no lock is held.
pub(super) type Rest = Vec<(BTreeMap<Node, Arc<Mount>>, Option<Arc<Place>>)>;

/// Takes apart the mounts on files that are gone.
pub(super) fn take_lost(g: &mut Names) -> Rest {
    let gone = |n: &Node| super::stat_node(*n).is_ok_and(|s| s.nlink == 0);
    let lost: Vec<_> = g.covered.iter().filter(|(n, _)| gone(n)).flat_map(|(_, m)| m.clone()).collect();
    lost.iter().flat_map(|m| take_apart(g, m)).collect()
}

/// Whoever takes a name away calls this before. EBUSY if the caller sees something mounted there; if only others
/// do, that goes along with the file.
pub(crate) fn check_uncovered(g: &Names, dir: Spot, file: Spot) -> Res<()> {
    if !Arc::ptr_eq(dir.mount, file.mount) {
        return Err(Errno::EBUSY);
    }
    if let Some(on_it) = g.covered.get(&file.node) {
        let ns = my_ns();
        if on_it.iter().any(|m| ns.has(g, m)) {
            return Err(Errno::EBUSY);
        }
        g.uncovers.store(true, Ordering::Relaxed);
    }
    Ok(())
}

/// Takes a mount off, along with what covers it, and each of these off the others.
pub(super) fn take_apart(g: &mut Names, m: &Arc<Mount>) -> Rest {
    lift(g, m);
    let mut rest = Rest::new();
    for m in all(g, m) {
        *m.space.get_mut(g) = 0;
        let covers = core::mem::take(m.covers.get_mut(g));
        let at = m.at.get_mut(g).take();
        if let Some(p) = &at {
            forget(g, &m, p.inode.node);
        }
        rest.push((covers, at));
    }
    rest
}

/// Strikes a mount off the list of what covers this file.
fn forget(g: &mut Names, m: &Arc<Mount>, node: Node) {
    if let Some(on_it) = g.covered.get_mut(&node) {
        on_it.retain(|o| !Arc::ptr_eq(o, m));
        if on_it.is_empty() {
            g.covered.remove(&node);
        }
    }
}

/// Takes a mount from its place. What covers it stays on it.
fn lift(g: &mut Names, m: &Arc<Mount>) {
    if let Some(p) = m.at.get_mut(g).take() {
        p.mount.covers.get_mut(g).remove(&p.inode.node);
        forget(g, m, p.inode.node);
    }
}

/// Puts a mount with all that covers it on a place that nothing covers.
fn put(g: &mut Names, m: &Arc<Mount>, at: Arc<Place>) {
    let space = *at.mount.space.get(g);
    for m in all(g, m) {
        m.enter(g, space);
    }
    at.mount.covers.get_mut(g).insert(at.inode.node, m.clone());
    g.covered.entry(at.inode.node).or_default().push(m.clone());
    *m.at.get_mut(g) = Some(at);
}

/// Copies a mount, or what is seen of it in `from`, and all that covers it. Each comes with its copy, that of
/// `from` first. `wanted` says which of those that cover the first one come along. Nothing has happened if there is
/// no memory for it.
fn copy(g: &mut Names, from: &Place, wanted: impl Fn(&Names, &Place) -> bool) -> Res<Vec<(Arc<Mount>, Arc<Mount>)>> {
    // For all that may come along. What is left goes back at the end.
    let mut paid = Charge::small(all(g, &from.mount).len() * COST)?;
    let name = if from.is_dir() { None } else { from.name.clone() };
    let mut list = Vec::from([(from.mount.clone(), from.mount.again(paid.split(COST), from.inode.clone(), name))]);
    let mut done = 0;
    while done < list.len() {
        let (old, new) = list[done].clone();
        let mut on_it: Vec<_> = old.covers.get(g).values().cloned().collect();
        on_it.sort_by_key(|m| m.id);
        for m in on_it {
            let Some(at) = m.at.get(g).clone() else { continue };
            if done > 0 || wanted(g, &at) {
                let twin = m.again(paid.split(COST), m.top.clone(), m.name.clone());
                put(g, &twin, at.moved_to(new.clone()));
                list.push((m, twin));
            }
        }
        done += 1;
    }
    Ok(list)
}

static FIRST: Once<Arc<MountNs>> = Once::new();

/// The namespace that the first process begins in.
pub(super) fn first() -> Arc<MountNs> {
    FIRST.clone()
}

fn new_ns(g: &mut Names, root: Arc<Mount>) -> Arc<MountNs> {
    let id = fresh_number();
    for m in all(g, &root) {
        m.enter(g, id);
    }
    Arc::new(MountNs { id, root: InTree::new(root) })
}

impl MountNs {
    /// The root of all mounts.
    pub(super) fn root(&self) -> Arc<Place> {
        Place::root_of(self.root.get(&super::names()))
    }

    /// Was this mount never in here, so that nobody in here may find anything by it? On Linux a directory that was
    /// opened before stays a way out of a container.
    ///
    /// The first namespace is around all others: its programs reach into a container by /proc/PID/root.
    pub(super) fn is_foreign(&self, g: &Names, m: &Mount) -> bool {
        *m.home.get(g) != self.id && !core::ptr::eq(self, &*first())
    }

    /// Was this mount found in here, and is it still?
    fn has(&self, g: &Names, m: &Mount) -> bool {
        *m.space.get(g) == self.id
    }

    /// A namespace with the same mounts as this one has now. `places` move into it.
    pub(super) fn copied(&self, places: &mut [&mut Arc<Place>]) -> Res<Arc<MountNs>> {
        let mut old = Vec::new();
        let mut tree = edit();
        let g = &mut *tree;
        let root = self.root.get(g).clone();
        let pairs = copy(g, &Place::root_of(&root), |_, _| true)?;
        for p in places {
            if let Some((_, new)) = pairs.iter().find(|(m, _)| Arc::ptr_eq(m, &p.mount)) {
                let there = p.moved_to(new.clone());
                old.push(core::mem::replace(&mut **p, there));
            }
        }
        let ns = new_ns(g, pairs[0].1.clone());
        drop(tree);
        Ok(ns)
    }
}

/// Mounts the disk, and what programs cannot do without. Older disks may lack the directories.
pub(super) fn mount_at_boot() -> Res<()> {
    let mut tree = edit();
    let g = &mut *tree;
    let root = disk_mount(volume::root().part, b"", if volume::root().read_only { RDONLY } else { 0 })?;
    let ns = new_ns(g, root.clone());
    FIRST.set(ns);
    let dir = |g: &Names, up: Node, name: &[u8]| match g.find(up, name) {
        Ok((n, _)) => Ok(n),
        Err(Errno::ENOENT) => g.mkdir(up, name, 0o555, (0, 0)),
        Err(e) => Err(e),
    };
    let base = root.top.node;
    let pts = dir(g, base, b"dev").and_then(|dev| dir(g, dev, b"pts"));
    for (at, name) in [(dir(g, base, b"proc"), "proc"), (dir(g, base, b"sys"), "sysfs"), (pts, "devpts")] {
        let (m, at) = (pseudo_mount(name.as_bytes(), b"", 0)?, Spot { mount: &root, node: at? });
        let at = at.keep(base, &super::path::Last::Dot)?;
        put(g, &m, at);
    }
    Ok(())
}

/// The kind that `mount` knows it by.
pub(crate) const DISK_FS: &[u8] = b"ondolfs";

fn disk_mount(part: Partition, what: &[u8], flags: u32) -> Res<Arc<Mount>> {
    let v = volume::open_volume(part, flags & RDONLY != 0)?;
    let what = if what.is_empty() { format!("/dev/{part}").into_bytes() } else { what.into() };
    let flags = flags | if v.read_only { RDONLY } else { 0 };
    Mount::new(inode_of(Node::Disk(part.minor, ondol_fs::ROOT))?, None, Source::Disk(v), what.into(), flags)
}

fn pseudo_mount(kind: &[u8], what: &[u8], flags: u32) -> Res<Arc<Mount>> {
    let k = pseudo::kind(kind).ok_or(Errno::ENODEV)?;
    let what = if what.is_empty() { k.name.as_bytes() } else { what };
    // A /proc shows whom its first user could see.
    let ns = if k.name == "proc" { sched::with_proc(|p| p.id.ns.clone()) } else { None }.unwrap_or_else(PidNs::first);
    // And the groups begin where they do for him.
    let groups = if k.name == "cgroup2" { sched::with_proc(|p| pseudo::PNode::Group(p.spaces().groups.top.serial())) } else { None };
    let top = inode_of(Node::Proc(ns.view, groups.unwrap_or_else(k.root)))?;
    Mount::new(top, None, Source::Lasting(ns), what.into(), flags)
}

/// What `mount` is asked for.
pub(crate) struct Request<'a> {
    pub what: &'a [u8],
    pub kind: &'a [u8],
    pub flags: u64,
    pub data: &'a [u8],
    /// For an overlay.
    pub layers: Option<Layers>,
}

const REMOUNT: u64 = 32;
const BIND: u64 = 4096;
const MOVE: u64 = 8192;
const REC: u64 = 16384;
const UNBINDABLE: u64 = 1 << 17;
const PRIVATE: u64 = 1 << 18;
const SLAVE: u64 = 1 << 19;
const SHARED: u64 = 1 << 20;

/// The spot is the root of a mount, not some directory in it.
fn is_root(s: Spot) -> bool {
    s.node == s.mount.top.node
}

fn my_ns() -> Arc<MountNs> {
    proc::current().fs.with(|f| f.clone()).with(|c| c.ns.clone())
}

/// EXDEV for a directory in the mount of another namespace, see `MountNs::is_foreign`.
pub(crate) fn check_ours(g: &Names, at: Spot) -> Res<()> {
    if at.is_dir() && my_ns().is_foreign(g, at.mount) { Err(Errno::EXDEV) } else { Ok(()) }
}

/// Is it a file, opened before in another namespace, that a new descriptor must not be able to do more with?
pub(crate) fn is_handed_in(at: &Place) -> bool {
    my_ns().is_foreign(&super::names(), &at.mount)
}

/// `mount`. `at` is the directory, `from` the other path if the flags ask for one.
pub(crate) fn mount(at: Arc<Place>, from: Option<Arc<Place>>, r: Request) -> Res<()> {
    let ns = my_ns();
    // This one takes the lock itself.
    let over = match r.layers {
        Some(l) => {
            // Those that nobody uses any more must not stand in the way.
            while end_one() {}
            Some(OverFs::new(l)?)
        }
        None => None,
    };
    if r.kind == DISK_FS
        && let Some(disk) = from.as_ref().and_then(|f| disk_of(f.rdev()).ok())
    {
        volume::wait_for_leaving(&disk);
    }
    let mut tree = edit();
    let g = &mut *tree;
    // What was covered meanwhile, or is the root of everything, is covered further up.
    let at = {
        let top = at.spot().top(g);
        if top == at.spot() { at.clone() } else { Place::root_of(top.mount) }
    };
    if !ns.has(g, &at.mount) {
        return Err(Errno::EINVAL);
    }
    let flags = r.flags as u32;
    if r.flags & REMOUNT != 0 {
        if !is_root(at.spot()) {
            return Err(Errno::EINVAL);
        }
        if let Source::Memory(fs) = &at.mount.source
            && r.flags & BIND == 0
        {
            fs.change(&Options::parse(r.data)?)?;
        }
        if let Source::Disk(v) = &at.mount.source
            && v.read_only
            && flags & RDONLY == 0
        {
            return Err(Errno::EROFS);
        }
        if let Source::Over(m) = &at.mount.source
            && m.0.is_read_only()
            && flags & RDONLY == 0
        {
            return Err(Errno::EROFS);
        }
        return at.mount.set_flags(flags);
    }
    if r.flags & (SHARED | UNBINDABLE | PRIVATE | SLAVE) != 0 {
        // Every mount is private, and always has been.
        let ok = r.flags & (SHARED | UNBINDABLE) == 0 && is_root(at.spot());
        return if ok { Ok(()) } else { Err(Errno::EINVAL) };
    }
    if at.stat()?.nlink == 0 {
        return Err(Errno::ENOENT);
    }
    let fits = |top: &Inode| if top.is_dir() == at.is_dir() { Ok(()) } else { Err(Errno::ENOTDIR) };
    if r.flags & MOVE != 0 {
        let from = from.ok_or(Errno::EINVAL)?;
        let m = from.mount.clone();
        let into_itself = |g: &Names| all(g, &m).iter().any(|m| Arc::ptr_eq(m, &at.mount));
        if !is_root(from.spot()) || !ns.has(g, &m) || m.at.get(g).is_none() {
            return Err(Errno::EINVAL);
        }
        fits(&m.top)?;
        if into_itself(g) {
            return Err(Errno::ELOOP);
        }
        lift(g, &m);
        put(g, &m, at);
        return Ok(());
    }
    let count = all(g, ns.root.get(g)).len();
    if r.flags & BIND != 0 {
        let from = from.ok_or(Errno::EINVAL)?;
        if !ns.has(g, &from.mount) {
            return Err(Errno::EINVAL);
        }
        fits(&from.inode)?;
        let node = from.inode.node;
        let whole = r.flags & REC != 0;
        let pairs = copy(g, &from, |g, p| whole && p.is_in(g, node))?;
        let new = &pairs[0].1;
        if count + pairs.len() > MOST {
            drop(take_apart(g, new));
            return Err(Errno::ENOSPC);
        }
        put(g, new, at);
        return Ok(());
    }
    if count >= MOST {
        return Err(Errno::ENOSPC);
    }
    let what: &[u8] = if r.what.is_empty() { b"none" } else { r.what };
    let m = match r.kind {
        b"" => return Err(Errno::EINVAL),
        b"tmpfs" => {
            let fs = TmpFs::new(&Options::parse(r.data)?)?;
            Mount::new(fs.root()?, None, Source::Memory(fs), what.into(), flags)?
        }
        b"overlay" => {
            let fs = over.ok_or(Errno::EINVAL)?;
            let flags = flags | if fs.is_read_only() { RDONLY } else { 0 };
            Mount::new(fs.root()?, None, Source::Over(Arc::new(Mounted(fs))), what.into(), flags)?
        }
        DISK_FS => {
            let from = from.ok_or(Errno::EINVAL)?;
            if from.kind() != S_IFBLK {
                return Err(Errno::ENOTBLK);
            }
            let disk = disk_of(from.rdev())?;
            if !proc::rules_machine() {
                return Err(Errno::EPERM);
            }
            if swap::is_on(&disk) {
                return Err(Errno::EBUSY);
            }
            disk_mount(disk, what, flags)?
        }
        b"hostfs" => {
            // That it is there does not mean that a container may have it.
            if !proc::rules_machine() {
                return Err(Errno::EPERM);
            }
            Mount::new(share::root()?, None, Source::Host, what.into(), flags)?
        }
        kind => pseudo_mount(kind, what, flags)?,
    };
    fits(&m.top)?;
    if is_root(at.spot()) && at.inode.node == m.top.node {
        // Once more the same on top of itself.
        return Err(Errno::EBUSY);
    }
    put(g, &m, at);
    Ok(())
}

/// `umount2`. Only with `lazy` may somebody be using the mount, or something be mounted on it.
pub(crate) fn unmount(at: Arc<Place>, lazy: bool) -> Res<()> {
    let ns = my_ns();
    let mut tree = edit();
    let g = &mut *tree;
    let m = at.spot().top(g).mount.clone();
    let direct = Arc::ptr_eq(&m, &at.mount);
    if direct && !is_root(at.spot()) || !ns.has(g, &m) {
        return Err(Errno::EINVAL);
    }
    if m.at.get(g).is_none() {
        // There would be nothing left. This way it can at least be switched off.
        return if lazy { Err(Errno::EINVAL) } else { m.set_flags(m.flags() | RDONLY) };
    }
    // The mount that it covers has one reference, the list of what is covered another, and we have one or two.
    let others = Arc::strong_count(&m) - 3 - direct as usize;
    if !lazy && (others > 0 || !m.covers.get(g).is_empty()) {
        return Err(Errno::EBUSY);
    }
    let rest = take_apart(g, &m);
    drop(tree);
    drop((rest, m, at));
    Ok(())
}

/// `pivot_root`: `new` becomes the root of all that have the old one, which goes to `old`.
pub(crate) fn pivot_root(new: Arc<Place>, old: Arc<Place>) -> Res<()> {
    let ctx = proc::current().fs.with(|f| f.clone());
    let (ns, root) = ctx.with(|c| (c.ns.clone(), c.root.clone()));
    let mut tree = edit();
    let g = &mut *tree;
    let old = {
        let top = old.spot().top(g);
        if top == old.spot() { old } else { Place::root_of(top.mount) }
    };
    if !ns.has(g, &new.mount) || !ns.has(g, &root.mount) || !ns.has(g, &old.mount) {
        return Err(Errno::EINVAL);
    }
    if new.stat()?.nlink == 0 || old.stat()?.nlink == 0 {
        return Err(Errno::ENOENT);
    }
    if Arc::ptr_eq(&new.mount, &root.mount) || Arc::ptr_eq(&old.mount, &root.mount) {
        return Err(Errno::EBUSY);
    }
    if !is_root(root.spot()) || !is_root(new.spot()) {
        return Err(Errno::EINVAL);
    }
    if !is_reachable(g, old.spot(), new.spot())? || !is_reachable(g, new.spot(), root.spot())? {
        return Err(Errno::EINVAL);
    }
    lift(g, &new.mount);
    let place = root.mount.at.get(g).clone();
    lift(g, &root.mount);
    put(g, &root.mount, old);
    match place {
        Some(p) => put(g, &new.mount, p),
        None => *ns.root.get_mut(g) = new.mount.clone(),
    }
    // Everybody who was at the old root moves on.
    let mut left = Vec::new();
    for pid in proc::pid_list() {
        let Some(p) = proc::find(pid) else { continue };
        let ctx = p.fs.with(|f| f.clone());
        ctx.with(|c| {
            let c = &mut *c;
            for at in [&mut c.root, &mut c.cwd] {
                if at.spot() == root.spot() {
                    left.push(core::mem::replace(at, new.clone()));
                }
            }
        });
    }
    drop(tree);
    drop((left, root, new));
    Ok(())
}

/// Does the way up from `s` lead through `top`?
fn is_reachable<'a>(g: &'a Names, mut s: Spot<'a>, top: Spot) -> Res<bool> {
    while !Arc::ptr_eq(s.mount, top.mount) {
        let Some(at) = s.mount.at.get(g) else { return Ok(false) };
        s = at.spot();
    }
    let dir = |n| if inode_of(n).is_ok_and(|i| i.is_dir()) { Ok(n) } else { Err(Errno::EINVAL) };
    g.is_in(dir(s.node)?, top.node)
}

/// One line in the list of mounts.
struct Line {
    id: u64,
    up: u64,
    dev: u32,
    /// What is seen of the file system, and where.
    root: Vec<u8>,
    at: Vec<u8>,
    flags: u32,
    kind: &'static str,
    what: Arc<[u8]>,
    options: String,
}

/// The mounts that somebody in `ns` with the root directory `root` can see.
fn lines(ns: &MountNs, root: &Place) -> Vec<Line> {
    let tree = super::names();
    let g = &*tree;
    let mut list = all(g, ns.root.get(g));
    list.sort_by_key(|m| m.id);
    let mut out = Vec::new();
    for m in &list {
        let (at, reached) = Place::root_of(m).path_in(g, root);
        if !reached {
            continue;
        }
        let (kind, options) = match (&m.source, m.top.node) {
            (Source::Memory(fs), _) => ("tmpfs", fs.options()),
            (Source::Over(m), _) => ("overlay", m.0.options()),
            (Source::Host, _) => ("hostfs", String::new()),
            (_, Node::Proc(_, p)) => (p.fs().name, String::new()),
            _ => ("ondolfs", "dirsync,noatime".into()),
        };
        out.push(Line {
            id: m.id,
            up: m.at.get(g).as_ref().map_or(0, |p| p.mount.id),
            dev: m.top.dev_ino().0 as u32,
            root: root_in_fs(g, m),
            at,
            flags: m.flags(),
            kind,
            what: m.what.clone(),
            options,
        });
    }
    out
}

/// The path of what is seen, within the file system.
fn root_in_fs(g: &Names, m: &Mount) -> Vec<u8> {
    if let (None, Node::Proc(_, pseudo::PNode::Group(serial))) = (&m.name, m.top.node) {
        let top = sched::with_proc(|p| p.spaces().groups.top.clone()).unwrap_or_else(memcg::root);
        return super::cgroup::group(serial).map_or(b"/".to_vec(), |g| memcg::path(&g, &top).into_bytes());
    }
    let (mut node, mut out) = (m.top.node, Vec::new());
    if let Some(n) = &m.name {
        let (dir, name) = n.get();
        (node, out) = (dir, [b"/", &name[..]].concat());
    }
    while g.above(node).is_ok_and(|up| up != node) && !matches!(node, Node::Proc(_, p) if p.is_root()) {
        let Ok((up, name)) = g.name_of(node) else { break };
        out = [b"/", &name[..], &out[..]].concat();
        node = up;
    }
    if out.is_empty() { b"/".to_vec() } else { out }
}

/// Characters that separate the columns are written in octal.
fn plain(text: &[u8]) -> String {
    let mut s = String::new();
    for c in String::from_utf8_lossy(text).chars() {
        match c {
            ' ' | '\t' | '\n' | '\\' => s += &format!("\\{:03o}", c as u32),
            _ => s.push(c),
        }
    }
    s
}

fn flag_names(flags: u32) -> String {
    let mut s = String::from(if flags & RDONLY != 0 { "ro" } else { "rw" });
    for (bit, name) in [(NOSUID, ",nosuid"), (NODEV, ",nodev"), (NOEXEC, ",noexec")] {
        if flags & bit != 0 {
            s += name;
        }
    }
    s
}

/// /proc/PID/mounts
pub(super) fn mounts(ns: &MountNs, root: &Place) -> String {
    let line = |l: Line| {
        let options = if l.options.is_empty() { l.options } else { format!(",{}", l.options) };
        format!("{} {} {} {}{options} 0 0\n", plain(&l.what), plain(&l.at), l.kind, flag_names(l.flags))
    };
    lines(ns, root).into_iter().map(line).collect()
}

/// /proc/PID/mountinfo
pub(super) fn mountinfo(ns: &MountNs, root: &Place) -> String {
    let line = |l: Line| {
        let options = if l.options.is_empty() { "rw".into() } else { format!("rw,{}", l.options) };
        let (dev, how) = (format!("{}:{}", major(l.dev), minor(l.dev)), flag_names(l.flags));
        format!("{} {} {dev} {} {} {how} - {} {} {options}\n", l.id, l.up, plain(&l.root), plain(&l.at), l.kind, plain(&l.what))
    };
    lines(ns, root).into_iter().map(line).collect()
}

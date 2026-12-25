//! Turning path names into files.
//!
//! A whole walk happens under one lock of the tree of names, so a rename cannot slip in between two
//! components, and directories on the way need no reference: the numbers of what is in the tree cannot be
//! reused meanwhile. What a link in /proc leads to may have left the tree and is kept by a reference.

use super::abi::*;
use super::inode::{inode_of, stat_node};
use super::proc::{self as pseudo, PNode};
use super::{Exe, File, FsCtx, Ino, Inode, Names, Node, Stat, change, names};
use crate::errno::{Errno, Res};
use crate::proc::{self, Cred};
use crate::sched;
use crate::sync::KCell;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub(crate) const PATH_MAX: usize = 4096;
const NAME_MAX: usize = 255;
const LINKS_MAX: u32 = 40;

/// Disk directories that something else covers, and the root of that. Each of these file systems is
/// in one place at most.
static MOUNTS: KCell<Vec<(Ino, PNode)>> = KCell::new(Vec::new());

pub(super) fn mount_table() -> Vec<(Ino, PNode)> {
    MOUNTS.with(|m| m.clone())
}

fn mounted_on(ino: Ino) -> Option<PNode> {
    MOUNTS.with(|m| m.iter().find(|e| e.0 == ino).map(|e| e.1))
}

/// The directory that this file system covers.
fn covered_by(top: PNode) -> Res<Ino> {
    MOUNTS.with(|m| m.iter().find(|e| e.1 == top).map(|e| e.0)).ok_or(Errno::ENOENT)
}

/// Covers a directory with a file system. The tree must be locked for changing it.
pub(crate) fn mount(at: Node, top: PNode) -> Res<()> {
    let Node::Disk(ino) = at else { return Err(Errno::EBUSY) };
    MOUNTS.with(|m| {
        if m.iter().any(|e| e.0 == ino || e.1 == top) {
            return Err(Errno::EBUSY);
        }
        m.push((ino, top));
        Ok(())
    })
}

pub(crate) fn unmount(top: PNode) {
    MOUNTS.with(|m| m.retain(|e| e.1 != top));
}

/// Mounts what programs cannot do without. Older disks may lack the directories.
pub(super) fn mount_at_boot() -> Res<()> {
    change(|g| {
        let dir = |up, name: &[u8]| match g.lookup(up, name) {
            Ok((ino, _)) => Ok(ino),
            Err(ondol_fs::Errno::ENOENT) => Ok(g.mkdir(up, name, 0o555, 0, 0)?),
            Err(e) => Err(Errno::from(e)),
        };
        let root = |name| pseudo::kind(name).map(|k| (k.root)()).ok_or(Errno::ENODEV);
        mount(Node::Disk(dir(ondol_fs::ROOT, b"proc")?), root(b"proc")?)?;
        mount(Node::Disk(dir(ondol_fs::ROOT, b"sys")?), root(b"sysfs")?)?;
        mount(Node::Disk(dir(dir(ondol_fs::ROOT, b"dev")?, b"pts")?), root(b"devpts")?)
    })
}

/// What to do with a symbolic link in the last component.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Want {
    Follow,
    /// `Follow` for O_CREAT: a file cannot be made under a name with a trailing slash, not even
    /// one that a link brought in.
    Create,
    NoFollow,
    /// For calls that create, remove or rename the name itself. The last component is never followed and a
    /// trailing slash is only reported, because every such call has its own opinion about it.
    Parent,
}

/// The last component of a path.
pub(crate) enum Last {
    Name(Vec<u8>),
    Dot,
    DotDot,
    /// The path is only slashes.
    Root,
}

pub(crate) enum Target {
    Node(Node),
    /// Reached through /proc/PID/{cwd,exe,root}: it may have no name any more.
    Inode(Arc<Inode>),
    /// Reached through /proc/PID/fd: an open file that may have no name at all.
    Open(Arc<dyn File>),
}

pub(crate) struct Found {
    /// Directory that holds the last component.
    pub dir: Node,
    pub last: Last,
    /// The path ended in a slash.
    pub slash: bool,
    pub target: Option<Target>,
    /// Keeps `dir` alive if the walk came there through a link in /proc.
    #[allow(dead_code)]
    pub held: Option<Arc<Inode>>,
}

impl Found {
    /// The file that was found, or ENOENT.
    pub fn target(self) -> Res<Target> {
        self.target.ok_or(Errno::ENOENT)
    }
}

/// Where a walk begins and on whose behalf it happens. Keeps the starting directories alive.
pub(crate) struct Base {
    root: Arc<Inode>,
    start: Arc<Inode>,
    pub cred: Cred,
}

impl Base {
    /// For a path given to a `*at` call. Absolute paths never look at `dirfd`.
    pub fn new(dirfd: i32, path: &[u8]) -> Res<Base> {
        let p = proc::current();
        let ctx = p.fs.with(|f| f.clone()).with(|f| f.clone());
        let start = if path.first() == Some(&b'/') {
            ctx.root.clone()
        } else if dirfd == AT_FDCWD {
            ctx.cwd.clone()
        } else {
            let file = p.files.with(|f| f.clone()).get(dirfd)?;
            file.inode().filter(|i| i.is_dir()).cloned().ok_or(Errno::ENOTDIR)?
        };
        Ok(Base { root: ctx.root, start, cred: p.cred() })
    }
}

/// Checks access for the effective user. `want` is made of 4 (read), 2 (write) and 1 (execute or search).
pub(crate) fn may(c: &Cred, s: &Stat, want: u32) -> Res<()> {
    let ok = if c.euid == 0 {
        want & 1 == 0 || s.mode & S_IFMT == S_IFDIR || s.mode & 0o111 != 0
    } else {
        let shift = if c.euid == s.uid {
            6
        } else if c.egid == s.gid || c.groups.contains(&s.gid) {
            3
        } else {
            0
        };
        s.mode >> shift & want == want
    };
    if ok { Ok(()) } else { Err(Errno::EACCES) }
}

/// Checks that the user may add or remove names in `dir`. With `victim`, also honours the sticky bit.
pub(crate) fn may_change_dir(fs: &Names, c: &Cred, dir: Node, victim: Option<Node>) -> Res<()> {
    if c.euid == 0 {
        return Ok(());
    }
    let d = stat_node(fs, dir)?;
    may(c, &d, 3)?;
    if let Some(v) = victim
        && d.mode & S_ISVTX != 0
        && d.uid != c.euid
        && stat_node(fs, v)?.uid != c.euid
    {
        return Err(Errno::EPERM);
    }
    Ok(())
}

/// Looks up one name, crossing into /proc where it is mounted. Returns the file and its `S_IFMT` bits.
fn child(fs: &Names, dir: Node, name: &[u8]) -> Res<(Node, u32)> {
    match dir {
        Node::Disk(d) => {
            let (ino, dt) = fs.lookup(d, name)?;
            if let Some(top) = mounted_on(ino) {
                return Ok((Node::Proc(top), S_IFDIR));
            }
            Ok((Node::Disk(ino), mode_of_dt(dt)))
        }
        Node::Proc(p) => {
            let c = p.lookup(name).ok_or(Errno::ENOENT)?;
            Ok((Node::Proc(c), c.mode() & S_IFMT))
        }
    }
}

fn parent(fs: &Names, dir: Node, root: Node) -> Res<Node> {
    Ok(match dir {
        d if d == root => d,
        Node::Disk(d) => Node::Disk(fs.lookup(d, b"..")?.0),
        Node::Proc(p) if p.is_root() => Node::Disk(fs.lookup(covered_by(p)?, b"..")?.0),
        Node::Proc(p) => Node::Proc(p.parent()),
    })
}

pub(crate) fn walk(fs: &Names, base: &Base, path: &[u8], want: Want) -> Res<Found> {
    if path.is_empty() {
        return Err(Errno::ENOENT);
    }
    let root = base.root.node;
    let mut cur = base.start.node;
    let mut cur_kind = base.start.kind();
    let mut rest = path.to_vec();
    let mut at = 0;
    let mut links = 0;
    let mut held = None;
    if rest[0] == b'/' {
        (cur, cur_kind) = (root, S_IFDIR);
    }
    loop {
        while rest.get(at) == Some(&b'/') {
            at += 1;
        }
        if at == rest.len() {
            // Only slashes: the root itself. Any other trailing slash is handled with its component.
            return Ok(Found { dir: cur, last: Last::Root, slash: true, target: Some(Target::Node(cur)), held });
        }
        if cur_kind != S_IFDIR {
            return Err(Errno::ENOTDIR);
        }
        if base.cred.euid != 0 {
            may(&base.cred, &stat_node(fs, cur)?, 1)?;
        }
        let len = rest[at..].iter().position(|&c| c == b'/').unwrap_or(rest.len() - at);
        let name = at..at + len;
        at += len;
        let slash = at < rest.len();
        let more = rest[at..].iter().any(|&c| c != b'/');
        if len > NAME_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        match &rest[name.clone()] {
            b"." => {
                if !more {
                    return Ok(Found { dir: cur, last: Last::Dot, slash, target: Some(Target::Node(cur)), held });
                }
                continue;
            }
            b".." => {
                let up = parent(fs, cur, root)?;
                if !more {
                    return Ok(Found { dir: cur, last: Last::DotDot, slash, target: Some(Target::Node(up)), held });
                }
                cur = up;
                continue;
            }
            _ if slash && !more && want == Want::Create => return Err(Errno::EISDIR),
            _ => {}
        }
        let (node, kind) = match child(fs, cur, &rest[name.clone()]) {
            Ok(c) => c,
            Err(Errno::ENOENT) if !more => {
                let last = Last::Name(rest[name].to_vec());
                return Ok(Found { dir: cur, last, slash, target: None, held });
            }
            Err(e) => return Err(e),
        };
        let follow = more || matches!(want, Want::Follow | Want::Create) || (slash && want == Want::NoFollow);
        if kind == S_IFLNK && follow {
            links += 1;
            if links > LINKS_MAX {
                return Err(Errno::ELOOP);
            }
            if let Node::Proc(p) = node
                && let Some(jump) = p.jump()
            {
                let target = jump?;
                let inside = match &target {
                    Target::Inode(i) => Some(i.clone()),
                    Target::Open(f) => f.inode().cloned(),
                    Target::Node(_) => None,
                };
                if !more {
                    if slash && inside.is_none_or(|i| !i.is_dir()) {
                        return Err(Errno::ENOTDIR);
                    }
                    let last = Last::Name(rest[name].to_vec());
                    return Ok(Found { dir: cur, last, slash, target: Some(target), held });
                }
                let inside = inside.ok_or(Errno::ENOTDIR)?;
                (cur, cur_kind) = (inside.node, inside.kind());
                held = Some(inside);
                continue;
            }
            let mut text = match node {
                Node::Disk(ino) => fs.readlink(ino)?,
                Node::Proc(p) => p.readlink()?,
            };
            if text.is_empty() {
                return Err(Errno::ENOENT);
            }
            if text[0] == b'/' {
                (cur, cur_kind) = (root, S_IFDIR);
            }
            text.extend_from_slice(&rest[at..]);
            rest = text;
            at = 0;
            continue;
        }
        if !more {
            if slash && kind != S_IFDIR && want != Want::Parent {
                return Err(Errno::ENOTDIR);
            }
            let last = Last::Name(rest[name].to_vec());
            return Ok(Found { dir: cur, last, slash, target: Some(Target::Node(node)), held });
        }
        (cur, cur_kind) = (node, kind);
    }
}

/// The name under which `dir` lists `ino`.
fn name_in(fs: &Names, dir: Ino, ino: Ino) -> Res<Vec<u8>> {
    let mut found = None;
    fs.readdir(dir, 0, &mut |name, i, _, _| {
        if i == ino && name != b"." && name != b".." {
            found = Some(name.to_vec());
        }
        found.is_none()
    })?;
    found.ok_or(Errno::ENOENT)
}

/// The path of a directory (or of any file in /proc) as seen from `root`, found by climbing.
pub(crate) fn dir_path(fs: &Names, node: Node, root: Node) -> Res<Vec<u8>> {
    let mut parts = Vec::new();
    let mut cur = node;
    while cur != root {
        let (up, name) = match cur {
            Node::Disk(ondol_fs::ROOT) => break,
            Node::Proc(p) if p.is_root() => {
                let at = covered_by(p)?;
                let up = fs.lookup(at, b"..")?.0;
                (Node::Disk(up), name_in(fs, up, at)?)
            }
            Node::Proc(p) => (Node::Proc(p.parent()), p.name()),
            Node::Disk(ino) => {
                if fs.attr(ino)?.nlink == 0 {
                    return Err(Errno::ENOENT);
                }
                let up = fs.lookup(ino, b"..")?.0;
                (Node::Disk(up), name_in(fs, up, ino)?)
            }
        };
        parts.push(name);
        cur = up;
    }
    if parts.is_empty() {
        return Ok(b"/".to_vec());
    }
    let mut out = Vec::new();
    for p in parts.iter().rev() {
        out.push(b'/');
        out.extend_from_slice(p);
    }
    Ok(out)
}

/// Finds the program for exec: a regular file that the user may execute and that nobody can write to.
pub fn open_program(ctx: &FsCtx, path: &[u8]) -> Res<Exe> {
    let start = if path.first() == Some(&b'/') { &ctx.root } else { &ctx.cwd };
    let task = sched::current();
    // The kernel itself starts the first program, before any process exists.
    let root = || Cred { uid: 0, euid: 0, suid: 0, gid: 0, egid: 0, sgid: 0, groups: Arc::from([0; 0]) };
    let cred = if task.is_kernel() { root() } else { task.proc().cred() };
    let base = Base { root: ctx.root.clone(), start: start.clone(), cred };
    let g = names();
    let found = walk(&g, &base, path, Want::Follow)?;
    let seen = match (&found.dir, &found.last) {
        (Node::Disk(d), Last::Name(n)) => Some((*d, n.clone())),
        _ => None,
    };
    let inode = match found.target()? {
        Target::Node(n) => inode_of(&g, n)?,
        Target::Inode(i) => i,
        Target::Open(f) => f.inode().cloned().ok_or(Errno::EACCES)?,
    };
    if !inode.is_reg() {
        return Err(Errno::EACCES);
    }
    may(&base.cred, &stat_node(&g, inode.node)?, 1)?;
    let exe = Exe::new(inode)?;
    if let Some((dir, name)) = seen {
        exe.saw(dir, &name);
    }
    Ok(exe)
}

/// RLIMIT_FSIZE of the current process.
pub(super) fn file_size_limit() -> u64 {
    proc::current().rlimit(1).0.min(i64::MAX as u64)
}

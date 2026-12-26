//! Turning path names into files.
//!
//! A whole walk happens under one lock of the tree of names, so a rename cannot slip in between two
//! components, and directories on the way need no reference: the numbers of what is in the tree cannot be
//! reused meanwhile. What a link in /proc leads to may have left the tree and is kept by a reference.

use super::abi::*;
use super::inode::stat_node;
use super::mount::NOEXEC;
use super::place::{Place, Spot};
use super::proc::PNode;
use super::{Exe, File, FsCtx, MountNs, Names, Node, Stat, names};
use crate::errno::{Errno, Res};
use crate::proc::{self, Cred};
use crate::sched;
use crate::sync::Once;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub(crate) const PATH_MAX: usize = 4096;
const NAME_MAX: usize = 255;
const LINKS_MAX: u32 = 40;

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

pub(crate) enum Target<'a> {
    Spot(Spot<'a>),
    /// Reached through /proc/PID/{cwd,exe,root}: it may have no name any more.
    Place(Arc<Place>),
    /// Reached through /proc/PID/fd: an open file that may have no name at all.
    Open(Arc<dyn File>),
}

impl Target<'_> {
    /// Holds on to what was found by the name `last` in `dir`. Not every open file has a place.
    pub fn keep(self, dir: Node, last: &Last) -> Res<Arc<Place>> {
        match self {
            Target::Spot(s) => s.keep(dir, last),
            Target::Place(p) => Ok(p),
            Target::Open(f) => f.place().cloned().ok_or(Errno::EINVAL),
        }
    }
}

pub(crate) struct Found<'a> {
    /// Directory that holds the last component.
    pub dir: Spot<'a>,
    pub last: Last,
    /// The path ended in a slash.
    pub slash: bool,
    pub target: Option<Target<'a>>,
}

/// Places that a walk came through by links in /proc. They stay until it is over.
struct Kept(Once<Box<(Arc<Place>, Kept)>>);

impl Kept {
    fn keep(&self, p: Arc<Place>) -> &Place {
        let mut last = self;
        while let Some(next) = last.0.get() {
            last = &next.1;
        }
        last.0.set(Box::new((p, Kept(Once::new()))));
        &last.0.0
    }
}

/// Where a walk begins and on whose behalf it happens. Keeps the starting directories alive.
pub(crate) struct Base {
    ns: Arc<MountNs>,
    root: Arc<Place>,
    start: Arc<Place>,
    pub cred: Cred,
    on_the_way: Kept,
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
            file.place().filter(|p| p.is_dir()).cloned().ok_or(Errno::ENOTDIR)?
        };
        Ok(Base { ns: ctx.ns, root: ctx.root, start, cred: p.cred(), on_the_way: Kept(Once::new()) })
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
pub(crate) fn may_change_dir(c: &Cred, dir: Node, victim: Option<Node>) -> Res<()> {
    if c.euid == 0 {
        return Ok(());
    }
    let d = stat_node(dir)?;
    may(c, &d, 3)?;
    if let Some(v) = victim
        && d.mode & S_ISVTX != 0
        && d.uid != c.euid
        && stat_node(v)?.uid != c.euid
    {
        return Err(Errno::EPERM);
    }
    Ok(())
}

/// Checks that the user may make something new in `dir`.
pub(crate) fn may_add(c: &Cred, dir: Spot) -> Res<()> {
    dir.mount.may_change()?;
    if matches!(dir.node, Node::Proc(_, p) if !matches!(p, PNode::Group(_))) || stat_node(dir.node)?.nlink == 0 {
        return Err(Errno::ENOENT);
    }
    may_change_dir(c, dir.node, None)
}

/// Looks up one name and goes to the top of what covers it. Returns the file and its `S_IFMT` bits.
fn child<'a>(g: &'a Names, dir: Spot<'a>, name: &[u8]) -> Res<(Spot<'a>, u32)> {
    let (node, kind) = g.find(dir.node, name)?;
    let at = Spot { mount: dir.mount, node };
    let top = at.top(g);
    Ok((top, if top == at { kind } else { top.mount.top.kind() }))
}

/// The directory above. Nobody gets out of his root directory.
fn parent<'a>(g: &'a Names, mut dir: Spot<'a>, root: Spot) -> Res<Spot<'a>> {
    while dir != root {
        let top = dir.mount.top.node;
        if dir.node != top {
            dir.node = g.above(dir.node)?;
            // Somebody may have moved the directory away from what this mount shows.
            if !dir.mount.is_whole() && !g.is_in(dir.node, top)? {
                return Err(Errno::ENOENT);
            }
            break;
        }
        // From the root of a mount one goes on from where that is.
        let Some(at) = dir.mount.at.get(g) else { break };
        dir = at.spot();
    }
    Ok(dir.top(g))
}

pub(crate) fn walk<'a>(g: &'a Names, base: &'a Base, path: &[u8], want: Want) -> Res<Found<'a>> {
    if path.is_empty() {
        return Err(Errno::ENOENT);
    }
    let root = base.root.spot();
    let mut cur = base.start.spot();
    let mut cur_kind = base.start.kind();
    let mut rest = path.to_vec();
    let mut at = 0;
    let mut links = 0;
    if rest[0] == b'/' {
        (cur, cur_kind) = (root, S_IFDIR);
    } else if base.ns.is_foreign(g, cur.mount) {
        return Err(Errno::EXDEV);
    }
    loop {
        while rest.get(at) == Some(&b'/') {
            at += 1;
        }
        if at == rest.len() {
            // Only slashes: the root itself. Any other trailing slash is handled with its component.
            return Ok(Found { dir: cur, last: Last::Root, slash: true, target: Some(Target::Spot(cur)) });
        }
        if cur_kind != S_IFDIR {
            return Err(Errno::ENOTDIR);
        }
        if base.cred.euid != 0 {
            may(&base.cred, &stat_node(cur.node)?, 1)?;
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
                    return Ok(Found { dir: cur, last: Last::Dot, slash, target: Some(Target::Spot(cur)) });
                }
                continue;
            }
            b".." => {
                let up = parent(g, cur, root)?;
                if !more {
                    return Ok(Found { dir: cur, last: Last::DotDot, slash, target: Some(Target::Spot(up)) });
                }
                cur = up;
                continue;
            }
            _ if slash && !more && want == Want::Create => return Err(Errno::EISDIR),
            _ => {}
        }
        let (spot, kind) = match child(g, cur, &rest[name.clone()]) {
            Ok(c) => c,
            Err(Errno::ENOENT) if !more => {
                let last = Last::Name(rest[name].to_vec());
                return Ok(Found { dir: cur, last, slash, target: None });
            }
            Err(e) => return Err(e),
        };
        let follow = more || matches!(want, Want::Follow | Want::Create) || (slash && want == Want::NoFollow);
        if kind == S_IFLNK && follow {
            links += 1;
            if links > LINKS_MAX {
                return Err(Errno::ELOOP);
            }
            if let Node::Proc(_, p) = spot.node
                && let Some(jump) = p.jump()
            {
                let target = jump?;
                let inside = match &target {
                    Target::Place(p) => Some(p.clone()),
                    Target::Open(f) => f.place().cloned(),
                    Target::Spot(_) => None,
                };
                // A file that is open already may be opened again, but nothing leads to other places.
                if inside.as_ref().is_some_and(|i| (i.is_dir() || matches!(target, Target::Place(_))) && base.ns.is_foreign(g, &i.mount)) {
                    return Err(Errno::EXDEV);
                }
                if !more {
                    if slash && inside.is_none_or(|i| !i.is_dir()) {
                        return Err(Errno::ENOTDIR);
                    }
                    let last = Last::Name(rest[name].to_vec());
                    return Ok(Found { dir: cur, last, slash, target: Some(target) });
                }
                let inside = base.on_the_way.keep(inside.ok_or(Errno::ENOTDIR)?);
                (cur, cur_kind) = (inside.spot(), inside.kind());
                continue;
            }
            let mut text = g.readlink(spot.node)?;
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
            return Ok(Found { dir: cur, last, slash, target: Some(Target::Spot(spot)) });
        }
        (cur, cur_kind) = (spot, kind);
    }
}

/// Finds the program for exec: a regular file that the user may execute and that nobody can write to.
pub fn open_program(ctx: &FsCtx, path: &[u8]) -> Res<Exe> {
    let start = if path.first() == Some(&b'/') { &ctx.root } else { &ctx.cwd };
    let task = sched::current();
    // The kernel itself starts the first program, before any process exists.
    let root = || Cred { uid: 0, euid: 0, suid: 0, gid: 0, egid: 0, sgid: 0, groups: Arc::from([0; 0]) };
    let cred = if task.is_kernel() { root() } else { task.proc().cred() };
    let base = Base { ns: ctx.ns.clone(), root: ctx.root.clone(), start: start.clone(), cred, on_the_way: Kept(Once::new()) };
    let g = names();
    let found = walk(&g, &base, path, Want::Follow)?;
    let file = match found.target.ok_or(Errno::ENOENT)? {
        // Something that is open and has no place, like a pipe.
        Target::Open(f) if f.place().is_none() => return Err(Errno::EACCES),
        t => t.keep(found.dir.node, &found.last)?,
    };
    if !file.is_reg() || file.mount.has(NOEXEC) {
        return Err(Errno::EACCES);
    }
    may(&base.cred, &file.stat()?, 1)?;
    drop(g);
    file.refresh()?;
    Exe::new(file)
}

/// RLIMIT_FSIZE of the current process.
pub(super) fn file_size_limit() -> u64 {
    proc::current().rlimit(1).0.min(i64::MAX as u64)
}

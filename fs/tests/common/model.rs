//! What the filesystem should contain, kept in plain maps.

use super::{Rng, TestFs, read_all};
use ondol_fs::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Node {
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub data: Vec<u8>,
    pub names: BTreeMap<Vec<u8>, Ino>,
    pub parent: Ino,
    pub opens: u32,
}

impl Node {
    fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
}

#[derive(Clone, Debug)]
pub enum Op {
    Create { dir: Ino, name: Vec<u8>, mode: u32, rdev: u32 },
    Mkdir { dir: Ino, name: Vec<u8>, mode: u32 },
    Symlink { dir: Ino, name: Vec<u8>, target: Vec<u8> },
    Link { ino: Ino, dir: Ino, name: Vec<u8> },
    Unlink { dir: Ino, name: Vec<u8> },
    Rmdir { dir: Ino, name: Vec<u8> },
    Rename { od: Ino, on: Vec<u8>, nd: Ino, nn: Vec<u8>, flags: u32 },
    Write { ino: Ino, off: u64, data: Vec<u8> },
    Truncate { ino: Ino, size: u64 },
    SetAttr { ino: Ino, set: SetAttr },
    Open { ino: Ino },
    Close { ino: Ino },
    Fsync { ino: Ino },
    Sync,
    Checkpoint,
}

impl Op {
    /// Whether everything up to and including this is permanent once it returns `Ok`.
    pub fn syncs(&self) -> bool {
        !matches!(self, Op::Write { .. } | Op::Truncate { .. } | Op::SetAttr { .. } | Op::Open { .. } | Op::Close { .. } | Op::Fsync { .. })
    }
}

/// Runs an operation on the filesystem. The value is the new inode, or bytes written. Changes
/// of names are permanent on return, as the kernel makes them.
pub fn run(fs: &TestFs, op: &Op) -> Res<u32> {
    let done = start(fs, op)?;
    if op.syncs() {
        fs.settle(fs.ticket())?;
    }
    Ok(done)
}

fn start(fs: &TestFs, op: &Op) -> Res<u32> {
    match op {
        Op::Create { dir, name, mode, rdev } => fs.create(*dir, name, *mode, *rdev, 3, 4),
        Op::Mkdir { dir, name, mode } => fs.mkdir(*dir, name, *mode, 5, 6),
        Op::Symlink { dir, name, target } => fs.symlink(*dir, name, target, 7, 8),
        Op::Link { ino, dir, name } => fs.link(*ino, *dir, name).map(|_| 0),
        Op::Unlink { dir, name } => fs.unlink(*dir, name).map(|_| 0),
        Op::Rmdir { dir, name } => fs.rmdir(*dir, name).map(|_| 0),
        Op::Rename { od, on, nd, nn, flags } => fs.rename(*od, on, *nd, nn, *flags).map(|_| 0),
        Op::Write { ino, off, data } => {
            // In pieces, as the kernel does it with a buffer that begins somewhere in a page.
            let (one, rest) = data.split_at(data.len().min(*off as usize % 999));
            let pieces: Vec<&[u8]> = core::iter::once(one).chain(rest.chunks(BLOCK)).collect();
            fs.write_pieces(*ino, *off, &pieces).map(|n| n as u32)
        }
        Op::Truncate { ino, size } => fs.truncate(*ino, *size).map(|_| 0),
        Op::SetAttr { ino, set } => fs.set_attr(*ino, set).map(|_| 0),
        Op::Open { ino } => fs.open(*ino).map(|_| 0),
        Op::Close { ino } => fs.close(*ino).map(|_| 0),
        Op::Fsync { ino } => fs.fsync(*ino).map(|_| 0),
        Op::Sync => fs.sync().map(|_| 0),
        Op::Checkpoint => fs.checkpoint().map(|_| 0),
    }
}

#[derive(Clone, Debug)]
pub struct Model {
    pub nodes: BTreeMap<Ino, Node>,
}

type R<T = ()> = Result<T, Errno>;

impl Model {
    pub fn new(now: i64) -> Self {
        let root = Node { mode: S_IFDIR | 0o755, nlink: 2, parent: ROOT, atime: now, mtime: now, ctime: now, ..Default::default() };
        Model { nodes: BTreeMap::from([(ROOT, root)]) }
    }

    fn dir(&self, ino: Ino) -> R<&Node> {
        let n = &self.nodes[&ino];
        if !n.is_dir() {
            Err(Errno::ENOTDIR)
        } else if n.nlink == 0 {
            Err(Errno::ENOENT)
        } else {
            Ok(n)
        }
    }

    fn find(&self, dir: Ino, name: &[u8]) -> R<Ino> {
        self.dir(dir)?.names.get(name).copied().ok_or(Errno::ENOENT)
    }

    fn vacant(&self, dir: Ino, name: &[u8]) -> R {
        match self.find(dir, name) {
            Ok(_) => Err(Errno::EEXIST),
            Err(Errno::ENOENT) if self.dir(dir).is_ok() => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn touch_dir(&mut self, dir: Ino, now: i64) {
        let d = self.nodes.get_mut(&dir).unwrap();
        d.mtime = now;
        d.ctime = now;
    }

    fn drop_name(&mut self, ino: Ino, now: i64) {
        let n = self.nodes.get_mut(&ino).unwrap();
        n.nlink = if n.is_dir() { 0 } else { n.nlink - 1 };
        n.ctime = now;
        self.reap(ino);
    }

    fn reap(&mut self, ino: Ino) {
        if self.nodes[&ino].nlink == 0 && self.nodes[&ino].opens == 0 {
            self.nodes.remove(&ino);
        }
    }

    fn is_above(&self, top: Ino, mut dir: Ino) -> bool {
        loop {
            if dir == top {
                return true;
            }
            if dir == ROOT {
                return false;
            }
            dir = self.nodes[&dir].parent;
        }
    }

    /// Applies an operation. `made` is the inode number the filesystem chose for a new file.
    pub fn apply(&mut self, op: &Op, made: Ino, now: i64) -> R {
        let new = |mode, nlink, parent, uid, gid| Node { mode, nlink, parent, uid, gid, atime: now, mtime: now, ctime: now, ..Default::default() };
        match op {
            Op::Create { dir, name, mode, rdev } => {
                self.vacant(*dir, name)?;
                let mode = if mode & S_IFMT == 0 { mode | S_IFREG } else { *mode };
                assert!(self.nodes.insert(made, Node { rdev: *rdev, ..new(mode, 1, 0, 3, 4) }).is_none(), "inode {made} is in use");
                self.nodes.get_mut(dir).unwrap().names.insert(name.clone(), made);
                self.touch_dir(*dir, now);
            }
            Op::Mkdir { dir, name, mode } => {
                self.vacant(*dir, name)?;
                assert!(self.nodes.insert(made, new(S_IFDIR | mode & 0o7777, 2, *dir, 5, 6)).is_none(), "inode {made} is in use");
                let d = self.nodes.get_mut(dir).unwrap();
                d.names.insert(name.clone(), made);
                d.nlink += 1;
                self.touch_dir(*dir, now);
            }
            Op::Symlink { dir, name, target } => {
                self.vacant(*dir, name)?;
                assert!(self.nodes.insert(made, Node { data: target.clone(), ..new(S_IFLNK | 0o777, 1, 0, 7, 8) }).is_none(), "inode {made} is in use");
                self.nodes.get_mut(dir).unwrap().names.insert(name.clone(), made);
                self.touch_dir(*dir, now);
            }
            Op::Link { ino, dir, name } => {
                self.vacant(*dir, name)?;
                if self.nodes[ino].is_dir() {
                    return Err(Errno::EPERM);
                }
                if self.nodes[ino].nlink == 0 {
                    return Err(Errno::ENOENT);
                }
                let n = self.nodes.get_mut(ino).unwrap();
                n.nlink += 1;
                n.ctime = now;
                self.nodes.get_mut(dir).unwrap().names.insert(name.clone(), *ino);
                self.touch_dir(*dir, now);
            }
            Op::Unlink { dir, name } => {
                let t = self.find(*dir, name)?;
                if self.nodes[&t].is_dir() {
                    return Err(Errno::EISDIR);
                }
                self.nodes.get_mut(dir).unwrap().names.remove(name);
                self.touch_dir(*dir, now);
                self.drop_name(t, now);
            }
            Op::Rmdir { dir, name } => {
                let t = self.find(*dir, name)?;
                if !self.nodes[&t].is_dir() {
                    return Err(Errno::ENOTDIR);
                }
                if !self.nodes[&t].names.is_empty() {
                    return Err(Errno::ENOTEMPTY);
                }
                let d = self.nodes.get_mut(dir).unwrap();
                d.names.remove(name);
                d.nlink -= 1;
                self.touch_dir(*dir, now);
                self.drop_name(t, now);
            }
            Op::Rename { od, on, nd, nn, flags } => {
                if *flags > 2 {
                    return Err(Errno::EINVAL);
                }
                let swap = *flags == RENAME_EXCHANGE;
                let src = self.find(*od, on)?;
                let dst = match self.find(*nd, nn) {
                    Ok(t) => Some(t),
                    Err(Errno::ENOENT) if self.dir(*nd).is_ok() => None,
                    Err(e) => return Err(e),
                };
                if *flags == RENAME_NOREPLACE && dst.is_some() {
                    return Err(Errno::EEXIST);
                }
                if swap && dst.is_none() {
                    return Err(Errno::ENOENT);
                }
                if self.nodes[&src].is_dir() && self.is_above(src, *nd) {
                    return Err(Errno::EINVAL);
                }
                if let Some(t) = dst {
                    if self.nodes[&t].is_dir() && self.is_above(t, *od) {
                        return Err(if swap { Errno::EINVAL } else { Errno::ENOTEMPTY });
                    }
                    if t == src {
                        return Ok(());
                    }
                    if !swap {
                        match (self.nodes[&src].is_dir(), self.nodes[&t].is_dir()) {
                            (true, false) => return Err(Errno::ENOTDIR),
                            (false, true) => return Err(Errno::EISDIR),
                            _ => {}
                        }
                        if !self.nodes[&t].names.is_empty() {
                            return Err(Errno::ENOTEMPTY);
                        }
                    }
                }
                let (sdir, tdir) = (self.nodes[&src].is_dir(), dst.is_some_and(|t| self.nodes[&t].is_dir()));
                self.nodes.get_mut(od).unwrap().names.remove(on);
                self.nodes.get_mut(nd).unwrap().names.insert(nn.clone(), src);
                if sdir {
                    self.nodes.get_mut(&src).unwrap().parent = *nd;
                    self.nodes.get_mut(od).unwrap().nlink -= 1;
                    self.nodes.get_mut(nd).unwrap().nlink += 1;
                }
                self.nodes.get_mut(&src).unwrap().ctime = now;
                self.touch_dir(*od, now);
                self.touch_dir(*nd, now);
                if let Some(t) = dst {
                    if tdir {
                        self.nodes.get_mut(nd).unwrap().nlink -= 1;
                    }
                    if swap {
                        self.nodes.get_mut(od).unwrap().names.insert(on.clone(), t);
                        self.nodes.get_mut(&t).unwrap().ctime = now;
                        if tdir {
                            self.nodes.get_mut(&t).unwrap().parent = *od;
                            self.nodes.get_mut(od).unwrap().nlink += 1;
                        }
                    } else {
                        self.drop_name(t, now);
                    }
                }
            }
            Op::Write { ino, off, data } => {
                let n = self.nodes.get_mut(ino).unwrap();
                if n.is_dir() {
                    return Err(Errno::EISDIR);
                }
                if n.mode & S_IFMT != S_IFREG {
                    return Err(Errno::EINVAL);
                }
                if data.is_empty() {
                    return Ok(());
                }
                let end = *off as usize + data.len();
                if n.data.len() < end {
                    n.data.resize(end, 0);
                }
                n.data[*off as usize..end].copy_from_slice(data);
                n.mtime = now;
                n.ctime = now;
            }
            Op::Truncate { ino, size } => {
                let n = self.nodes.get_mut(ino).unwrap();
                if n.is_dir() {
                    return Err(Errno::EISDIR);
                }
                if n.mode & S_IFMT != S_IFREG {
                    return Err(Errno::EINVAL);
                }
                n.data.resize(*size as usize, 0);
                n.mtime = now;
                n.ctime = now;
            }
            Op::SetAttr { ino, set } => {
                let n = self.nodes.get_mut(ino).unwrap();
                if let Some(m) = set.mode {
                    n.mode = n.mode & S_IFMT | m & 0o7777;
                }
                n.uid = set.uid.unwrap_or(n.uid);
                n.gid = set.gid.unwrap_or(n.gid);
                n.atime = set.atime.unwrap_or(n.atime);
                n.mtime = set.mtime.unwrap_or(n.mtime);
                n.ctime = now;
            }
            Op::Open { ino } => self.nodes.get_mut(ino).unwrap().opens += 1,
            Op::Close { ino } => {
                self.nodes.get_mut(ino).unwrap().opens -= 1;
                self.reap(*ino);
            }
            Op::Fsync { .. } | Op::Sync | Op::Checkpoint => {}
        }
        Ok(())
    }

    /// Forgets the open files, as a reboot does.
    pub fn rebooted(&self) -> Model {
        let mut m = self.clone();
        for n in m.nodes.values_mut() {
            n.opens = 0;
        }
        m.nodes.retain(|_, n| n.nlink != 0);
        m
    }

    /// Fails with a description where the mounted filesystem differs from the model.
    pub fn compare(&self, fs: &TestFs) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        let mut todo = vec![(ROOT, String::from("/"))];
        while let Some((ino, path)) = todo.pop() {
            if !seen.insert(ino) {
                continue;
            }
            let want = self.nodes.get(&ino).ok_or(format!("{path}: inode {ino} should not exist"))?;
            let a = fs.attr(ino).map_err(|e| format!("{path}: attr {e:?}"))?;
            let have = (a.mode, a.nlink, a.uid, a.gid, a.rdev, a.atime, a.mtime, a.ctime);
            let wants = (want.mode, want.nlink, want.uid, want.gid, want.rdev, want.atime, want.mtime, want.ctime);
            if have != wants {
                return Err(format!("{path} (inode {ino}): attributes {have:?}, should be {wants:?}"));
            }
            match want.mode & S_IFMT {
                S_IFDIR => {
                    let mut names = BTreeMap::new();
                    let mut dots = 0;
                    let mut cookie = 0;
                    // Three at a time, so continuing from a cookie is exercised too.
                    loop {
                        let mut got = 0;
                        fs.readdir(ino, cookie, &mut |n, i, k, next| {
                            if got == 3 {
                                return false;
                            }
                            got += 1;
                            cookie = next;
                            if n == b"." || n == b".." {
                                dots += 1;
                                assert_eq!(k, DT_DIR);
                                assert_eq!(i, if n == b"." { ino } else { want.parent });
                            } else {
                                assert!(names.insert(n.to_vec(), (i, k)).is_none(), "a name is listed twice");
                            }
                            true
                        })
                        .map_err(|e| format!("{path}: readdir {e:?}"))?;
                        if got == 0 {
                            break;
                        }
                    }
                    if dots != 2 {
                        return Err(format!("{path}: {dots} dot entries"));
                    }
                    let wants: BTreeMap<_, _> = want.names.iter().map(|(n, i)| (n.clone(), (*i, dt(self.nodes[i].mode)))).collect();
                    if names != wants {
                        return Err(format!("{path}: names {names:?}, should be {wants:?}"));
                    }
                    for (n, (i, k)) in names {
                        if fs.lookup(ino, &n) != Ok((i, k)) {
                            return Err(format!("{path}: lookup disagrees with readdir"));
                        }
                        todo.push((i, format!("{path}{}/", String::from_utf8_lossy(&n))));
                    }
                }
                S_IFREG => {
                    if a.size != want.data.len() as u64 {
                        return Err(format!("{path}: size {}, should be {}", a.size, want.data.len()));
                    }
                    let have = read_all(fs, ino);
                    if let Some(at) = (0..have.len()).find(|&i| have[i] != want.data[i]) {
                        return Err(format!("{path}: byte {at} of {} is {:#x}, should be {:#x}", have.len(), have[at], want.data[at]));
                    }
                }
                S_IFLNK => {
                    let t = fs.readlink(ino).map_err(|e| format!("{path}: readlink {e:?}"))?;
                    if t != want.data || a.size != t.len() as u64 {
                        return Err(format!("{path}: wrong link target"));
                    }
                }
                _ => {}
            }
        }
        let live: BTreeSet<Ino> = self.nodes.iter().filter(|(_, n)| n.nlink > 0).map(|(i, _)| *i).collect();
        if seen != live {
            return Err(format!("reachable inodes {seen:?}, should be {live:?}"));
        }
        Ok(())
    }

    /// A random operation that makes sense for the current state often enough.
    pub fn random_op(&self, r: &mut Rng, max_write: u64) -> Op {
        let pick = |r: &mut Rng, f: &dyn Fn(&Node) -> bool| -> Option<Ino> {
            let c: Vec<Ino> = self.nodes.iter().filter(|(_, n)| f(n)).map(|(i, _)| *i).collect();
            (!c.is_empty()).then(|| c[r.below(c.len() as u64) as usize])
        };
        let name = |r: &mut Rng, dir: Ino| -> Vec<u8> {
            let have: Vec<_> = self.nodes[&dir].names.keys().collect();
            if !have.is_empty() && r.chance(60) {
                return have[r.below(have.len() as u64) as usize].clone();
            }
            let mut n = format!("n{}", r.below(40)).into_bytes();
            if r.chance(5) {
                n.resize(255, b'x');
            }
            n
        };
        let dir = pick(r, &|n| n.is_dir()).unwrap();
        let file = pick(r, &|n| n.mode & S_IFMT == S_IFREG);
        let any = pick(r, &|_| true).unwrap();
        match (r.below(100), file) {
            (0..14, _) => {
                let kind = [0, S_IFREG, S_IFREG, S_IFCHR, S_IFIFO][r.below(5) as usize];
                let rdev = if kind == S_IFCHR { 0x501 } else { 0 };
                Op::Create { dir, name: name(r, dir), mode: kind | 0o644, rdev }
            }
            (14..20, _) => Op::Mkdir { dir, name: name(r, dir), mode: 0o755 },
            (20..24, _) => {
                let len = [1, 7, 132, 133, 1000, 4095][r.below(6) as usize];
                Op::Symlink { dir, name: name(r, dir), target: vec![b'a' + r.below(26) as u8; len] }
            }
            (24..28, _) => Op::Link { ino: any, dir, name: name(r, dir) },
            (28..38, _) => Op::Unlink { dir, name: name(r, dir) },
            (38..42, _) => Op::Rmdir { dir, name: name(r, dir) },
            (42..50, _) => {
                let nd = pick(r, &|n| n.is_dir()).unwrap();
                Op::Rename { od: dir, on: name(r, dir), nd, nn: name(r, nd), flags: [0, 0, 0, 1, 2, 3][r.below(6) as usize] }
            }
            (50..76, Some(ino)) => {
                let size = self.nodes[&ino].data.len() as u64;
                let off = match r.below(6) {
                    0 => 0,
                    1 | 2 => size,
                    3 => r.below(size + 1),
                    4 => r.below(size / 4096 + 1) * 4096,
                    _ => size + r.below(60_000),
                };
                let len = match r.below(5) {
                    0 => 1 + r.below(20),
                    1 => 512,
                    2 => 4096,
                    3 => r.below(9000),
                    _ => r.below(max_write),
                };
                let mut data = vec![0; len as usize];
                r.fill(&mut data);
                Op::Write { ino, off, data }
            }
            (76..82, Some(ino)) => {
                let size = self.nodes[&ino].data.len() as u64;
                let to = match r.below(4) {
                    0 => 0,
                    1 => r.below(size + 1),
                    2 => size + r.below(20_000),
                    _ => size.saturating_sub(r.below(5000)),
                };
                Op::Truncate { ino, size: to }
            }
            (82..86, _) => Op::SetAttr {
                ino: any,
                set: SetAttr { mode: r.chance(50).then_some(0o600), uid: r.chance(50).then_some(9), gid: None, atime: r.chance(50).then_some(5), mtime: r.chance(50).then_some(-7), opaque: None },
            },
            (86..90, _) => Op::Open { ino: any },
            (90..95, _) => match pick(r, &|n| n.opens > 0) {
                Some(ino) => Op::Close { ino },
                None => Op::Open { ino: any },
            },
            (95..98, _) => Op::Fsync { ino: any },
            (98, _) => Op::Sync,
            _ => Op::Checkpoint,
        }
    }
}

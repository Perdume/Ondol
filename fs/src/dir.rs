//! Directories and the operations on names. None of them waits until it is permanent: that is
//! what [`Fs::ticket`] and [`Fs::settle`] are for.

use crate::cache::{Core, Kind, Step, Stop};
use crate::file::Cut;
use crate::fs::Fs;
use crate::hints::Hints;
use crate::layout::*;
use crate::types::*;
use alloc::vec::Vec;

const PAGE: u64 = BLOCK as u64;

/// A name that exists.
#[derive(Clone, Copy)]
struct Found {
    ino: Ino,
    kind: u8,
    /// Which block of the directory it is in, and where that is.
    idx: u64,
    block: u32,
    slot: usize,
}

/// Where a new name goes: a free slot, or a new block at the end.
#[derive(Clone, Copy)]
enum Room {
    /// Which block of the directory it is in, where that is, and the slot.
    Slot(u64, u32, usize),
    Grow,
}

/// The last user of a file, and what must be freed with it.
struct Doomed {
    ino: Ino,
    cut: Cut,
}

fn is_dot(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

impl<P: Page> Core<P> {
    /// A directory that still has a place in the tree.
    fn dir(&mut self, ino: Ino) -> Step<Inode> {
        let n = self.inode(ino)?;
        if !n.is_dir() {
            Err(Errno::ENOTDIR.into())
        } else if n.nlink == 0 {
            Err(Errno::ENOENT.into())
        } else {
            Ok(n)
        }
    }

    fn dir_page(&mut self, ino: Ino, n: &Inode, idx: u64) -> Step<(u32, P)> {
        match self.block_of(n, idx)? {
            0 => Err(Errno::EIO.into()),
            b => {
                let count = if self.is_missing(b) { self.run_of(n, idx, b) } else { 1 };
                Ok((b, self.load_run(b, count, Kind::Dir(ino))?))
            }
        }
    }

    /// Looks for a name, noting on the way where a new one could go.
    fn search(&mut self, ino: Ino, n: &Inode, name: &[u8]) -> Step<(Option<Found>, Room)> {
        let mut maybe = Vec::new();
        if let Some(free) = self.hints.look(ino, n.span(), name, &mut maybe) {
            for at in maybe {
                let (idx, i) = ((at / SLOTS) as u64, at % SLOTS);
                let (block, p) = self.dir_page(ino, n, idx)?;
                if let Some((t, kind, have)) = slot(p.bytes(), i)
                    && have == name
                {
                    return Ok((Some(Found { ino: t, kind, idx, block, slot: i }), Room::Grow));
                }
            }
            let Some(at) = free else { return Ok((None, Room::Grow)) };
            let (idx, i) = ((at / SLOTS) as u64, at % SLOTS);
            let (block, _) = self.dir_page(ino, n, idx)?;
            return Ok((None, Room::Slot(idx, block, i)));
        }
        let mut room = Room::Grow;
        let mut sheet = if Hints::wants(n.span()) { Hints::sheet(n.span()) } else { None };
        for idx in 0..n.span() {
            let (block, p) = self.dir_page(ino, n, idx)?;
            for i in 0..SLOTS {
                let s = slot(p.bytes(), i);
                if let Some(sheet) = &mut sheet {
                    Hints::note(sheet, s.map(|s| s.2));
                }
                match s {
                    Some((t, kind, have)) if have == name => return Ok((Some(Found { ino: t, kind, idx, block, slot: i }), room)),
                    None if matches!(room, Room::Grow) => room = Room::Slot(idx, block, i),
                    _ => {}
                }
            }
        }
        if let Some(sheet) = sheet {
            self.hints.learn(ino, sheet);
        }
        Ok((None, room))
    }

    fn find(&mut self, dir: Ino, name: &[u8]) -> Step<Found> {
        if name.len() > NAME_MAX {
            return Err(Errno::ENAMETOOLONG.into());
        }
        let n = self.dir(dir)?;
        self.search(dir, &n, name)?.0.ok_or(Errno::ENOENT.into())
    }

    /// Checks a name to be created. Gives the place for it.
    fn vacant(&mut self, dir: Ino, name: &[u8]) -> Step<(Inode, Room)> {
        if name.len() > NAME_MAX {
            return Err(Errno::ENAMETOOLONG.into());
        }
        if name.is_empty() || name.iter().any(|&c| c == b'/' || c == 0) {
            return Err(Errno::EINVAL.into());
        }
        let n = self.dir(dir)?;
        if is_dot(name) {
            return Err(Errno::EEXIST.into());
        }
        match self.search(dir, &n, name)? {
            (Some(_), _) => Err(Errno::EEXIST.into()),
            (None, room) => Ok((n, room)),
        }
    }

    /// Blocks needed to add a name there.
    fn room_price(&mut self, n: &Inode, room: Room) -> Step<u32> {
        Ok(match room {
            Room::Slot(..) => 0,
            Room::Grow => 1 + self.missing_pointers(n, n.span())?,
        })
    }

    /// Adds a name and brings the directory's times up to date.
    fn add_name(&mut self, dir: Ino, room: Room, name: &[u8], ino: Ino, kind: u8, now: i64) -> Step {
        let mut n = self.inode(dir)?;
        let (idx, b, i) = match room {
            Room::Slot(idx, b, i) => (idx, b, i),
            Room::Grow => {
                let idx = n.span();
                let (b, _) = self.fill_hole(&mut n, idx)?;
                n.size += PAGE;
                (idx, b, 0)
            }
        };
        self.hints.set(dir, idx as usize * SLOTS + i, Some(name));
        self.modify(b, |d| set_slot(dir, d, i, Some((ino, kind, name))))?;
        n.mtime = now;
        n.ctime = now;
        self.put_inode(dir, &n)
    }

    /// Finds the blocks at the end of a directory that have no names once `f` is gone. `filled` is a block
    /// that gets another name.
    fn plan_trim(&mut self, dir: Ino, f: Found, filled: Option<u32>) -> Step<Option<Cut>> {
        let n = self.dir(dir)?;
        if f.idx + 1 != n.span() {
            return Ok(None);
        }
        let mut keep = n.span();
        while keep > 0 {
            let (b, p) = self.dir_page(dir, &n, keep - 1)?;
            let stays = |i| !(b == f.block && i == f.slot) && slot(p.bytes(), i).is_some();
            if filled == Some(b) || (0..SLOTS).any(stays) {
                break;
            }
            keep -= 1;
        }
        if keep == n.span() { Ok(None) } else { self.plan_cut(&n, keep).map(Some) }
    }

    /// Removes a name, along with the blocks that `plan_trim` has found.
    fn remove_name(&mut self, dir: Ino, f: Found, trim: Option<Cut>, now: i64) -> Step {
        let Some(c) = trim else {
            self.hints.set(dir, f.idx as usize * SLOTS + f.slot, None);
            self.modify(f.block, |d| set_slot(dir, d, f.slot, None))?;
            return self.touch(dir, now);
        };
        let mut n = self.inode(dir)?;
        self.apply_cut(&mut n, &c)?;
        n.size = c.keep * PAGE;
        self.hints.cut(dir, c.keep);
        n.mtime = now;
        n.ctime = now;
        self.put_inode(dir, &n)
    }

    fn touch(&mut self, dir: Ino, now: i64) -> Step {
        self.change(dir, |n| {
            n.mtime = now;
            n.ctime = now;
        })
    }

    fn change(&mut self, ino: Ino, f: impl FnOnce(&mut Inode)) -> Step {
        let mut n = self.inode(ino)?;
        f(&mut n);
        self.put_inode(ino, &n)
    }

    // ------------------------------------------------------------ looking

    /// Finds a name. The second value is its `DT_*` type. `.` and `..` work.
    fn lookup(&mut self, dir: Ino, name: &[u8]) -> Step<(Ino, u8)> {
        if is_dot(name) {
            let n = self.inode(dir)?;
            if !n.is_dir() {
                return Err(Errno::ENOTDIR.into());
            }
            if name == b"." {
                return Ok((dir, DT_DIR));
            }
            // The parent of a removed directory may be gone too.
            self.dir(n.parent)?;
            return Ok((n.parent, DT_DIR));
        }
        self.find(dir, name).map(|f| (f.ino, f.kind))
    }

    /// Lists a directory from `cookie`, and moves that along.
    fn readdir(&mut self, dir: Ino, cookie: &mut u64, each: &mut Entry<'_>) -> Step {
        let n = self.dir(dir)?;
        let start = *cookie;
        // What has been given out is not given again when this starts over.
        let mut each = |name: &[u8], ino, kind, next| {
            let more = each(name, ino, kind, next);
            if more {
                *cookie = next;
            }
            more
        };
        if start == 0 && !each(b".", dir, DT_DIR, 1) || start <= 1 && !each(b"..", n.parent, DT_DIR, 2) {
            return Ok(());
        }
        let mut at = start.saturating_sub(2);
        let per = SLOTS as u64;
        while at / per < n.span() {
            let (_, p) = self.dir_page(dir, &n, at / per)?;
            for i in (at % per) as usize..SLOTS {
                at += 1;
                if let Some((ino, kind, name)) = slot(p.bytes(), i)
                    && !each(name, ino, kind, at + 2)
                {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// The target of a symbolic link.
    fn readlink(&mut self, ino: Ino) -> Step<Vec<u8>> {
        let n = self.inode(ino)?;
        if n.kind() != S_IFLNK {
            return Err(Errno::EINVAL.into());
        }
        let len = n.size as usize;
        if len <= INLINE_LINK {
            return Ok(n.link[..len].to_vec());
        }
        if len > LINK_MAX || n.direct[0] == 0 {
            return Err(Errno::EIO.into());
        }
        Ok(self.load(n.direct[0], Kind::Plain)?.bytes()[..len].to_vec())
    }

    // ------------------------------------------------------------ creating

    /// Makes an inode under a new name. `target` is the text of a symbolic link.
    #[allow(clippy::too_many_arguments)]
    fn make(&mut self, dir: Ino, name: &[u8], mode: u32, rdev: u32, uid: u32, gid: u32, target: &[u8]) -> Step<Ino> {
        self.begin(12, 5)?;
        let (parent, room) = self.vacant(dir, name)?;
        let ino = self.find_inode()?;
        let long = target.len() > INLINE_LINK;
        if self.room_price(&parent, room)? + long as u32 > self.free_blocks {
            return Err(Errno::ENOSPC.into());
        }
        let generation = self.raw_inode(ino)?.generation.wrapping_add(1);
        let now = (self.now)();
        let is_dir = mode & S_IFMT == S_IFDIR;
        self.apply(|core| {
            core.take_inode(ino);
            let mut n = Inode { mode, uid, gid, rdev, generation, atime: now, mtime: now, ctime: now, size: target.len() as u64, nlink: 1, ..Inode::FREE };
            if is_dir {
                n.nlink = 2;
                n.parent = dir;
            }
            if long {
                let (_, p) = core.fill_hole(&mut n, 0)?;
                // SAFETY: no program can see this page, and the lock is held.
                let to = unsafe { p.bytes_mut() };
                to[..target.len()].copy_from_slice(target);
            } else {
                n.link[..target.len()].copy_from_slice(target);
            }
            core.put_inode(ino, &n)?;
            core.add_name(dir, room, name, ino, dt(mode), now)?;
            if is_dir {
                core.change(dir, |d| d.nlink += 1)?;
            }
            Ok(())
        })?;
        Ok(ino)
    }

    /// Creates a regular file, device node, pipe or socket by the type bits of `mode`
    /// (none means a regular file).
    fn create(&mut self, dir: Ino, name: &[u8], mode: u32, rdev: u32, uid: u32, gid: u32) -> Step<Ino> {
        let perm = mode & 0o7777;
        let kind = match mode & S_IFMT {
            0 => S_IFREG,
            k @ (S_IFREG | S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK) => k,
            _ => return Err(Errno::EINVAL.into()),
        };
        let rdev = if matches!(kind, S_IFCHR | S_IFBLK) { rdev } else { 0 };
        self.make(dir, name, kind | perm, rdev, uid, gid, b"")
    }

    /// Creates a directory.
    fn mkdir(&mut self, dir: Ino, name: &[u8], mode: u32, uid: u32, gid: u32) -> Step<Ino> {
        self.make(dir, name, S_IFDIR | mode & 0o7777, 0, uid, gid, b"")
    }

    /// Creates a symbolic link.
    fn symlink(&mut self, dir: Ino, name: &[u8], target: &[u8], uid: u32, gid: u32) -> Step<Ino> {
        match target.len() {
            0 => Err(Errno::ENOENT.into()),
            1..=LINK_MAX => self.make(dir, name, S_IFLNK | 0o777, 0, uid, gid, target),
            _ => Err(Errno::ENAMETOOLONG.into()),
        }
    }

    /// Gives a file one more name.
    fn link(&mut self, ino: Ino, dir: Ino, name: &[u8]) -> Step {
        self.begin(12, 5)?;
        let n = self.inode(ino)?;
        let (parent, room) = self.vacant(dir, name)?;
        if n.is_dir() {
            return Err(Errno::EPERM.into());
        }
        if n.nlink == 0 {
            return Err(Errno::ENOENT.into());
        }
        if n.nlink == u32::MAX {
            return Err(Errno::EMLINK.into());
        }
        if self.room_price(&parent, room)? > self.free_blocks {
            return Err(Errno::ENOSPC.into());
        }
        let now = (self.now)();
        self.apply(|core| {
            core.change(ino, |n| {
                n.nlink += 1;
                n.ctime = now;
            })?;
            core.add_name(dir, room, name, ino, dt(n.mode), now)
        })
    }

    // ------------------------------------------------------------ removing

    /// Plans what happens to a file that loses `names` of its links.
    fn plan_drop(&mut self, ino: Ino, n: &Inode, names: u32) -> Step<Option<Doomed>> {
        if n.nlink > names || self.users.contains_key(&ino) {
            return Ok(None);
        }
        Ok(Some(Doomed { ino, cut: self.plan_cut(n, 0)? }))
    }

    fn bury(&mut self, d: &Doomed) -> Step {
        let mut n = self.inode(d.ino)?;
        self.apply_cut(&mut n, &d.cut)?;
        if n.blocks != 0 {
            return Err(Errno::EIO.into());
        }
        self.hints.forget(d.ino);
        self.put_inode(d.ino, &Inode { generation: n.generation, ..Inode::FREE })?;
        self.give_inode(d.ino);
        Ok(())
    }

    /// Removes a file without names that nobody has open.
    pub fn remove_orphan(&mut self, ino: Ino) -> Step {
        self.prepare(self.geo.map_len as usize + 24, 0)?;
        let n = self.inode(ino)?;
        let doomed = Doomed { ino, cut: self.plan_cut(&n, 0)? };
        self.apply(|core| core.bury(&doomed))
    }

    /// Removes a name that is not a directory.
    fn unlink(&mut self, dir: Ino, name: &[u8]) -> Step {
        self.begin(self.geo.map_len as usize + 24, 0)?;
        if is_dot(name) {
            return Err(Errno::EISDIR.into());
        }
        let f = self.find(dir, name)?;
        let n = self.inode(f.ino)?;
        if n.is_dir() {
            return Err(Errno::EISDIR.into());
        }
        let doomed = self.plan_drop(f.ino, &n, 1)?;
        let trim = self.plan_trim(dir, f, None)?;
        let now = (self.now)();
        self.apply(|core| {
            core.remove_name(dir, f, trim, now)?;
            match &doomed {
                Some(d) => core.bury(d),
                None => core.change(f.ino, |n| {
                    n.nlink -= 1;
                    n.ctime = now;
                }),
            }
        })
    }

    /// Whether a directory has no names in it.
    fn is_empty(&mut self, ino: Ino, n: &Inode) -> Step<bool> {
        for idx in 0..n.span() {
            let (_, p) = self.dir_page(ino, n, idx)?;
            if (0..SLOTS).any(|i| slot(p.bytes(), i).is_some()) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Removes an empty directory.
    fn rmdir(&mut self, dir: Ino, name: &[u8]) -> Step {
        self.begin(self.geo.map_len as usize + 24, 0)?;
        match name {
            b"." => return Err(Errno::EINVAL.into()),
            b".." => return Err(Errno::ENOTEMPTY.into()),
            _ => {}
        }
        let f = self.find(dir, name)?;
        let n = self.inode(f.ino)?;
        if !n.is_dir() {
            return Err(Errno::ENOTDIR.into());
        }
        if !self.is_empty(f.ino, &n)? {
            return Err(Errno::ENOTEMPTY.into());
        }
        let doomed = self.plan_drop(f.ino, &n, 2)?;
        let trim = self.plan_trim(dir, f, None)?;
        let now = (self.now)();
        self.apply(|core| {
            core.remove_name(dir, f, trim, now)?;
            core.change(dir, |d| d.nlink -= 1)?;
            match &doomed {
                Some(d) => core.bury(d),
                None => core.change(f.ino, |n| {
                    n.nlink = 0;
                    n.ctime = now;
                }),
            }
        })
    }

    // ------------------------------------------------------------ renaming

    /// Whether `top` is `dir` or one of the directories above it.
    fn is_above(&mut self, top: Ino, mut dir: Ino) -> Step<bool> {
        for _ in 0..self.geo.inodes {
            if dir == top {
                return Ok(true);
            }
            if dir == ROOT {
                return Ok(false);
            }
            dir = self.inode(dir)?.parent;
        }
        Err(Errno::EIO.into())
    }

    /// Moves a name. `flags` is 0, `RENAME_NOREPLACE` or `RENAME_EXCHANGE`.
    fn rename(&mut self, old_dir: Ino, old: &[u8], new_dir: Ino, new: &[u8], flags: u32) -> Step {
        self.begin(self.geo.map_len as usize + 24, 4)?;
        if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE) != 0 || flags == RENAME_NOREPLACE | RENAME_EXCHANGE || is_dot(old) || is_dot(new) {
            return Err(Errno::EINVAL.into());
        }
        let swap = flags == RENAME_EXCHANGE;
        let src = self.find(old_dir, old)?;
        let (dst, room) = match self.vacant(new_dir, new) {
            Ok(r) => (None, Some(r)),
            Err(Stop::Errno(Errno::EEXIST)) => (Some(self.find(new_dir, new)?), None),
            Err(e) => return Err(e),
        };
        if flags == RENAME_NOREPLACE && dst.is_some() {
            return Err(Errno::EEXIST.into());
        }
        if swap && dst.is_none() {
            return Err(Errno::ENOENT.into());
        }
        let sn = self.inode(src.ino)?;
        if sn.is_dir() && self.is_above(src.ino, new_dir)? {
            return Err(Errno::EINVAL.into());
        }
        let mut dn = None;
        let mut doomed = None;
        if let Some(d) = dst {
            let n = self.inode(d.ino)?;
            if n.is_dir() && self.is_above(d.ino, old_dir)? {
                return Err(if swap { Errno::EINVAL } else { Errno::ENOTEMPTY }.into());
            }
            if d.ino == src.ino {
                return Ok(());
            }
            if !swap {
                match (sn.is_dir(), n.is_dir()) {
                    (true, false) => return Err(Errno::ENOTDIR.into()),
                    (false, true) => return Err(Errno::EISDIR.into()),
                    (true, true) if !self.is_empty(d.ino, &n)? => return Err(Errno::ENOTEMPTY.into()),
                    _ => {}
                }
                doomed = self.plan_drop(d.ino, &n, if n.is_dir() { 2 } else { 1 })?;
            }
            dn = Some(n);
        }
        if let Some((parent, room)) = &room
            && self.room_price(parent, *room)? > self.free_blocks
        {
            return Err(Errno::ENOSPC.into());
        }
        let trim = match room {
            _ if swap => None,
            Some((_, Room::Grow)) if old_dir == new_dir => None,
            Some((_, Room::Slot(_, b, _))) => self.plan_trim(old_dir, src, Some(b))?,
            _ => self.plan_trim(old_dir, src, None)?,
        };
        let now = (self.now)();
        self.apply(|core| {
            match (dst, &room) {
                (Some(d), _) => core.modify(d.block, |b| set_slot(new_dir, b, d.slot, Some((src.ino, src.kind, new))))?,
                (None, Some((_, room))) => core.add_name(new_dir, *room, new, src.ino, src.kind, now)?,
                (None, None) => return Err(Errno::EIO.into()),
            }
            match dst.filter(|_| swap) {
                Some(d) => {
                    core.modify(src.block, |b| set_slot(old_dir, b, src.slot, Some((d.ino, d.kind, old))))?;
                    core.touch(old_dir, now)?;
                }
                None => core.remove_name(old_dir, src, trim, now)?,
            }
            core.touch(new_dir, now)?;
            core.change(src.ino, |n| {
                n.ctime = now;
                if n.is_dir() {
                    n.parent = new_dir;
                }
            })?;
            if sn.is_dir() {
                core.change(old_dir, |n| n.nlink -= 1)?;
                core.change(new_dir, |n| n.nlink += 1)?;
            }
            let (Some(d), Some(dn)) = (dst, dn) else { return Ok(()) };
            if dn.is_dir() {
                core.change(new_dir, |n| n.nlink -= 1)?;
            }
            if swap {
                if dn.is_dir() {
                    core.change(old_dir, |n| n.nlink += 1)?;
                }
                return core.change(d.ino, |n| {
                    n.ctime = now;
                    if n.is_dir() {
                        n.parent = old_dir;
                    }
                });
            }
            match &doomed {
                Some(d) => core.bury(d),
                None => core.change(d.ino, |n| {
                    n.nlink = if n.is_dir() { 0 } else { n.nlink - 1 };
                    n.ctime = now;
                }),
            }
        })
    }
}

impl<H: Host, D: Disk<H::Page>> Fs<H, D> {
    /// Finds a name. The second value is its `DT_*` type. `.` and `..` work.
    pub fn lookup(&self, dir: Ino, name: &[u8]) -> Res<(Ino, u8)> {
        self.run(|core| core.lookup(dir, name))
    }

    /// Lists a directory from `cookie` (0 at first). `each` is called with the lock held, so it
    /// must not wait for the disk or call the filesystem.
    pub fn readdir(&self, dir: Ino, mut cookie: u64, each: &mut Entry<'_>) -> Res {
        self.run(|core| core.readdir(dir, &mut cookie, each))
    }

    /// The target of a symbolic link.
    pub fn readlink(&self, ino: Ino) -> Res<Vec<u8>> {
        self.run(|core| core.readlink(ino))
    }

    /// Creates a regular file, device node, pipe or socket by the type bits of `mode`
    /// (none means a regular file).
    pub fn create(&self, dir: Ino, name: &[u8], mode: u32, rdev: u32, uid: u32, gid: u32) -> Res<Ino> {
        self.run(|core| core.create(dir, name, mode, rdev, uid, gid))
    }

    /// Creates a directory.
    pub fn mkdir(&self, dir: Ino, name: &[u8], mode: u32, uid: u32, gid: u32) -> Res<Ino> {
        self.run(|core| core.mkdir(dir, name, mode, uid, gid))
    }

    /// Creates a symbolic link.
    pub fn symlink(&self, dir: Ino, name: &[u8], target: &[u8], uid: u32, gid: u32) -> Res<Ino> {
        self.run(|core| core.symlink(dir, name, target, uid, gid))
    }

    /// Gives a file one more name.
    pub fn link(&self, ino: Ino, dir: Ino, name: &[u8]) -> Res {
        self.run(|core| core.link(ino, dir, name))
    }

    /// Removes a name that is not a directory.
    pub fn unlink(&self, dir: Ino, name: &[u8]) -> Res {
        self.run(|core| core.unlink(dir, name))
    }

    /// Removes an empty directory.
    pub fn rmdir(&self, dir: Ino, name: &[u8]) -> Res {
        self.run(|core| core.rmdir(dir, name))
    }

    /// Moves a name. `flags` is 0, `RENAME_NOREPLACE` or `RENAME_EXCHANGE`.
    pub fn rename(&self, old_dir: Ino, old: &[u8], new_dir: Ino, new: &[u8], flags: u32) -> Res {
        self.run(|core| core.rename(old_dir, old, new_dir, new, flags))
    }
}

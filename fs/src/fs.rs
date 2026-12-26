//! The filesystem object: making one, mounting one, attributes and open counts.

use crate::cache::{Core, Kind};
use crate::layout::*;
use crate::log::{Buffers, recover};
use crate::types::*;
use alloc::vec::Vec;

/// How to lay out a new filesystem.
#[derive(Clone, Copy, Debug, Default)]
pub struct Format {
    /// Tells this filesystem's log records from those of an earlier one on the same disk.
    pub uuid: [u8; 16],
    /// Creation time in nanoseconds since 1970.
    pub now: i64,
    /// Log blocks. Chosen from the disk size when `None`.
    pub journal: Option<u32>,
    /// Number of inodes. Chosen from the disk size when `None`.
    pub inodes: Option<u32>,
    /// The disk reads as zeros all over, so that nobody has to write them.
    pub blank: bool,
}

/// What mounting had to repair.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Recovery {
    /// Transactions replayed from the log.
    pub transactions: u32,
    /// Distinct blocks written home.
    pub blocks: u32,
    /// Files removed because they were deleted while open.
    pub orphans: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum State {
    Good,
    /// Unmounted, or mounted for reading only. Reading still works.
    Closed,
    /// Something could not be written. What is on the disk is the last good state, so nothing
    /// more may be written and nothing more may be called permanent.
    Failed,
}

/// A mounted filesystem. Any number of tasks may use it at the same time. Most functions may
/// wait for the disk.
pub struct Fs<H: Host, D> {
    pub(crate) disk: D,
    pub(crate) core: H::Lock<Core<H::Page>>,
    /// Happens whenever something is finished that a task may be waiting for.
    pub(crate) progress: H::Event,
    pub(crate) buffers: Buffers<H::Page>,
}

/// Writes an empty filesystem over the whole disk.
pub fn format<P: Page, D: Disk<P>>(disk: &D, options: &Format) -> Res {
    let g = Geometry::choose(disk.blocks(), options).ok_or(Errno::EINVAL)?;
    let page = || P::zeroed().ok_or(Errno::ENOMEM);
    let zero = page()?;
    // Take away the old superblocks first, so that a half-made filesystem is not mistaken for one.
    disk.write(&[(0, zero.clone()), (g.blocks as u64 - 1, zero.clone())])?;
    disk.flush()?;

    let table = if options.blank { g.data_start } else { g.table_start };
    for start in (table..g.data_start).step_by(256) {
        let run: Vec<_> = (start..g.data_start.min(start + 256)).map(|b| (b as u64, zero.clone())).collect();
        disk.write(&run)?;
    }
    let root = page()?;
    let (at, off) = g.inode_at(ROOT);
    let now = options.now;
    let n = Inode { mode: S_IFDIR | 0o755, nlink: 2, parent: ROOT, atime: now, mtime: now, ctime: now, ..Inode::FREE };
    // SAFETY: this page and those below are ours alone.
    n.encode(ROOT, &mut unsafe { root.bytes_mut() }[off..off + INODE]);
    disk.write(&[(at as u64, root)])?;

    for i in 0..g.map_len {
        let p = page()?;
        // SAFETY: as above.
        let m = unsafe { p.bytes_mut() };
        let bits = 8 * BLOCK as u32;
        for b in 0..bits {
            if !g.is_data(i * bits + b) {
                m[b as usize / 8] |= 1 << (b % 8);
            }
        }
        disk.write(&[((g.map_start + i) as u64, p)])?;
    }
    let head = page()?;
    // SAFETY: as above.
    Head { turn: 1, seq: 1, tail: 0 }.encode(&g.uuid, unsafe { head.bytes_mut() });
    disk.write(&[(HEADS as u64, zero), (HEADS as u64 + 1, head)])?;
    disk.flush()?;

    let sb = page()?;
    // SAFETY: as above.
    g.encode(now, unsafe { sb.bytes_mut() });
    disk.write(&[(0, sb.clone()), (g.blocks as u64 - 1, sb)])?;
    disk.flush()?;
    Ok(())
}

impl<H: Host, D: Disk<H::Page>> Fs<H, D> {
    /// Mounts, replaying the log first. `EINVAL` means that there is no filesystem.
    pub fn mount(disk: D, limits: Limits) -> Res<(Self, Recovery)> {
        Self::open_disk(disk, limits, false)
    }

    /// The same without ever writing to the disk. Every change fails with EROFS, and so does this if the
    /// log has something that is not at home yet.
    pub fn mount_read_only(disk: D, limits: Limits) -> Res<(Self, Recovery)> {
        Self::open_disk(disk, limits, true)
    }

    fn open_disk(disk: D, limits: Limits, read_only: bool) -> Res<(Self, Recovery)> {
        let size = disk.blocks();
        if size < MIN_BLOCKS {
            return Err(Errno::EINVAL);
        }
        let sb = H::Page::zeroed().ok_or(Errno::ENOMEM)?;
        let mut geo = None;
        for at in [0, size.min(MAX_BLOCKS) - 1] {
            disk.read(at, core::slice::from_ref(&sb))?;
            geo = geo.or(Geometry::decode(sb.bytes(), size));
        }
        let geo = geo.ok_or(Errno::EINVAL)?;
        let (log, mut report) = recover(&disk, &geo, read_only)?;
        let mut core = Core::new(geo, log, limits, H::now);
        let orphans = scan_inodes(&disk, &mut core)?;
        let buffers = Buffers::new(core.most)?;
        let fs: Self = Fs { disk, core: H::Lock::new(core), progress: H::Event::new(), buffers };
        for i in 0..geo.map_len {
            fs.run(|core| {
                let p: H::Page = core.load_run(geo.map_start + i, geo.map_len - i, Kind::Plain)?;
                core.free_blocks += p.bytes().iter().map(|b| b.count_zeros()).sum::<u32>();
                core.map.push(p);
                Ok(())
            })?;
        }
        if read_only {
            fs.core.lock().state = State::Closed;
        } else {
            for ino in orphans {
                fs.run(|core| core.remove_orphan(ino))?;
                report.orphans += 1;
            }
            fs.sync()?;
        }
        if !fs.attr(ROOT).is_ok_and(|a| a.mode & S_IFMT == S_IFDIR) {
            return Err(Errno::EIO);
        }
        Ok((fs, report))
    }

    /// What it is on.
    pub fn disk(&self) -> &D {
        &self.disk
    }

    /// The attributes of an inode.
    pub fn attr(&self, ino: Ino) -> Res<Attr> {
        let n = self.run(|core| core.inode(ino))?;
        Ok(Attr {
            ino,
            mode: n.mode & !OPAQUE,
            nlink: n.nlink,
            uid: n.uid,
            gid: n.gid,
            rdev: n.rdev,
            size: n.size,
            blocks: n.blocks as u64 * 8,
            atime: n.atime,
            mtime: n.mtime,
            ctime: n.ctime,
            generation: n.generation,
            opaque: n.mode & OPAQUE != 0,
        })
    }

    /// Changes attributes.
    pub fn set_attr(&self, ino: Ino, set: &SetAttr) -> Res {
        self.run(|core| {
            core.begin(1, 0)?;
            let mut n = core.inode(ino)?;
            if let Some(mode) = set.mode {
                n.mode = n.mode & (S_IFMT | OPAQUE) | mode & 0o7777;
            }
            if let Some(opaque) = set.opaque.filter(|_| n.is_dir()) {
                n.mode = n.mode & !OPAQUE | if opaque { OPAQUE } else { 0 };
            }
            n.uid = set.uid.unwrap_or(n.uid);
            n.gid = set.gid.unwrap_or(n.gid);
            n.atime = set.atime.unwrap_or(n.atime);
            n.mtime = set.mtime.unwrap_or(n.mtime);
            n.ctime = (core.now)();
            core.apply(|core| core.put_inode(ino, &n))
        })
    }

    /// Counts one more user of an inode, which keeps a deleted file alive.
    pub fn open(&self, ino: Ino) -> Res {
        self.run(|core| {
            core.inode(ino)?;
            *core.users.entry(ino).or_default() += 1;
            Ok(())
        })
    }

    /// Counts one user less. The last one removes a file that has no names left.
    pub fn close(&self, ino: Ino) -> Res {
        let mut core = self.core.lock();
        let n = core.users.get_mut(&ino).ok_or(Errno::EINVAL)?;
        *n -= 1;
        if *n > 0 {
            return Ok(());
        }
        core.users.remove(&ino);
        if core.raw_inode(ino).is_ok_and(|n| n.nlink > 0) {
            return Ok(());
        }
        core.leaving.push(ino);
        drop(core);
        self.clear_leaving()
    }

    /// Removes the closed files that have no names left, and waits for those that others are
    /// removing. One that has to wait for memory stays on the list, and one still there at the
    /// end is removed by the next mount.
    pub(crate) fn clear_leaving(&self) -> Res {
        loop {
            let mut core = self.core.lock();
            let Some(ino) = core.leaving.pop() else {
                if core.removing == 0 {
                    return Ok(());
                }
                let seen = self.progress.seen();
                drop(core);
                self.progress.wait(seen);
                continue;
            };
            core.removing += 1;
            drop(core);
            let done = self.run(|core| match core.raw_inode(ino)? {
                n if n.mode != 0 && n.nlink == 0 && !core.users.contains_key(&ino) && core.state == State::Good => core.remove_orphan(ino),
                _ => Ok(()),
            });
            let mut core = self.core.lock();
            core.removing -= 1;
            if done == Err(Errno::ENOMEM) {
                core.leaving.push(ino);
            }
            drop(core);
            self.progress.raise();
            match done {
                Err(Errno::ENOMEM) => return Ok(()),
                r => r?,
            }
        }
    }
}

/// Reads the inode table once, as far as it has ever been used. Notes the free ones and gives those without a name.
fn scan_inodes<P: Page, D: Disk<P>>(disk: &D, core: &mut Core<P>) -> Res<Vec<Ino>> {
    let g = core.geo;
    let mut orphans = Vec::new();
    let mut pages = Vec::new();
    for _ in 0..g.table_len.min(32) {
        pages.push(P::zeroed().ok_or(Errno::ENOMEM)?);
    }
    let mut looked = false;
    for start in (0..g.table_len).step_by(pages.len()) {
        let run = pages.len().min((g.table_len - start) as usize);
        disk.read((g.table_start + start) as u64, &pages[..run])?;
        for (p, block) in pages.iter().zip(start..).take(run) {
            let first = block * INODES_PER_BLOCK + 1;
            if !looked && is_blank(p) {
                looked = true;
                if is_unused_from(disk, &g, block)? {
                    (first..=g.inodes).for_each(|ino| core.give_inode(ino));
                    return Ok(orphans);
                }
            }
            if !table_block_ok(first, p.bytes()) {
                return Err(Errno::EIO);
            }
            for (i, ino) in p.bytes().chunks_exact(INODE).zip(first..) {
                if get32(i, 0) == 0 {
                    core.give_inode(ino);
                } else if get32(i, 4) == 0 {
                    orphans.push(ino);
                }
            }
        }
    }
    Ok(orphans)
}

fn is_blank<P: Page>(p: &P) -> bool {
    p.bytes().iter().all(|b| *b == 0)
}

/// Whether no block of the table has ever been used from this one on, which is blank itself. That follows from it: a
/// new file gets the lowest free number, and what is left of a removed one is never blank. But a disk that has lost a
/// block must not lose all files behind it as well, so some of the others are looked at.
fn is_unused_from<P: Page, D: Disk<P>>(disk: &D, g: &Geometry, block: u32) -> Res<bool> {
    let p = P::zeroed().ok_or(Errno::ENOMEM)?;
    let mut step = 1;
    while step < g.table_len - block {
        disk.read((g.table_start + block + step) as u64, core::slice::from_ref(&p))?;
        if !is_blank(&p) {
            return Ok(false);
        }
        step *= 2;
    }
    Ok(true)
}

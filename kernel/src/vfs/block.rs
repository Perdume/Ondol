//! Disks and partitions as files. What is written goes straight to the disk, in whole blocks; `fsync` makes
//! it survive a power cut.

use super::abi::*;
use super::file::seek_to;
use super::{File, Stat, Status, is_mounted};
use crate::drivers::{self, MAJOR, Partition};
use crate::errno::{Errno, Res};
use crate::mm::user::Uio;
use crate::mm::{Frame, reserve, swap};
use crate::sync::SleepMutex;
use crate::{proc, sched};
use alloc::sync::Arc;
use alloc::vec::Vec;
use ondol_fs::{BLOCK, Disk};

/// Blocks that one request moves at most.
const AT_ONCE: usize = 32;

const BLKROGET: u32 = 0x125e;
const BLKGETSIZE: u32 = 0x1260;
const BLKFLSBUF: u32 = 0x1261;
const BLKSSZGET: u32 = 0x1268;
const BLKBSZGET: u32 = 0x8008_1270;
const BLKGETSIZE64: u32 = 0x8008_1272;

pub(crate) struct BlockFile {
    st: Status,
    pub part: Partition,
    pos: SleepMutex<u64>,
}

/// The disk that a device number means. ENXIO if there is none.
pub(crate) fn disk_of(rdev: u32) -> Res<Partition> {
    Some(rdev).filter(|d| major(*d) == MAJOR).and_then(|d| drivers::disk(minor(d))).ok_or(Errno::ENXIO)
}

/// Nobody writes to a disk behind the back of a file system or of the pages that are swapped out to it.
pub(super) fn open(rdev: u32, st: Status) -> Res<Arc<dyn File>> {
    let part = disk_of(rdev)?;
    // An ordinary user may, if the rights of the file say so.
    if !proc::current().id.ns.is_first() {
        return Err(Errno::EPERM);
    }
    if st.writable() {
        if part.is_read_only() {
            return Err(Errno::EROFS);
        }
        if is_mounted(&part) || swap::is_on(&part) {
            return Err(Errno::EBUSY);
        }
    }
    Ok(Arc::new(BlockFile { st, part, pos: SleepMutex::new(0) }))
}

impl BlockFile {
    fn size(&self) -> u64 {
        self.part.blocks() * BLOCK as u64
    }

    /// Moves what the caller wants, a run of blocks at a time. `each` does it for one run: the first block,
    /// the frames, and which bytes in them are meant.
    fn blocks(&self, u: &mut Uio, off: u64, each: impl Fn(&mut Uio, u64, &[Frame], usize, usize) -> Res) -> Res {
        let mut done = 0;
        while u.remaining() > 0 && off + (done as u64) < self.size() {
            let at = off + done as u64;
            let start = (at % BLOCK as u64) as usize;
            let len = u.remaining().min(AT_ONCE * BLOCK - start).min((self.size() - at) as usize);
            let count = (start + len).div_ceil(BLOCK);
            let mut step = || {
                reserve::make_room(count)?;
                let frames: Option<Vec<Frame>> = (0..count).map(|_| Frame::zeroed()).collect();
                each(u, at / BLOCK as u64, &frames.ok_or(Errno::ENOMEM)?, start, len)
            };
            match step() {
                Ok(n) => {
                    done += n;
                    if n < len {
                        break;
                    }
                }
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            }
            if proc::breathe() {
                break;
            }
        }
        Ok(done)
    }

    /// `f` gets each frame's part of the range, and says how much of it was moved.
    fn pieces(frames: &[Frame], start: usize, len: usize, mut f: impl FnMut(&Frame, usize, usize) -> Res) -> Res {
        let mut done = 0;
        while done < len {
            let at = start + done;
            let n = (len - done).min(BLOCK - at % BLOCK);
            match f(&frames[at / BLOCK], at % BLOCK, n) {
                Ok(moved) if moved == n => done += n,
                Ok(moved) => return Ok(done + moved),
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            }
        }
        Ok(done)
    }
}

impl File for BlockFile {
    fn status(&self) -> &Status {
        &self.st
    }
    fn stat(&self) -> Res<Stat> {
        Ok(Stat::default())
    }
    fn read(&self, u: &mut Uio) -> Res {
        let mut pos = self.pos.lock();
        let n = self.pread(u, *pos)?;
        *pos += n as u64;
        Ok(n)
    }
    fn write(&self, u: &mut Uio) -> Res {
        let mut pos = self.pos.lock();
        let n = self.pwrite(u, *pos)?;
        *pos += n as u64;
        Ok(n)
    }
    fn pread(&self, u: &mut Uio, off: u64) -> Res {
        self.blocks(u, off, |u, first, frames, start, len| {
            self.part.read(first, frames).map_err(|_| Errno::EIO)?;
            Self::pieces(frames, start, len, |f, at, n| u.put(&f.bytes()[at..at + n]))
        })
    }
    fn pwrite(&self, u: &mut Uio, off: u64) -> Res {
        /// Two who each change a part of a block must not undo what the other has done.
        static PARTS: SleepMutex<()> = SleepMutex::new(());
        if u.remaining() > 0 && off >= self.size() {
            return Err(Errno::ENOSPC);
        }
        let n = self.blocks(u, off, |u, first, frames, start, len| {
            let whole = start == 0 && len.is_multiple_of(BLOCK);
            let _one = (!whole).then(|| PARTS.lock());
            if !whole {
                self.part.read(first, frames).map_err(|_| Errno::EIO)?;
            }
            let n = Self::pieces(frames, start, len, |f, at, n| {
                // SAFETY: the frame is ours alone.
                u.fill(&mut unsafe { f.bytes_mut() }[at..at + n])
            })?;
            // Whatever could not be fetched must not become zeros on the disk.
            let whole = if n == len { frames.len() } else { (start + n) / BLOCK };
            let out: Vec<_> = (first..).zip(frames[..whole].iter().cloned()).collect();
            self.part.write(&out).map_err(|_| Errno::EIO)?;
            Ok(if n == len { n } else { (whole * BLOCK).saturating_sub(start) })
        })?;
        if self.st.sync() {
            self.sync()?;
        }
        Ok(n)
    }
    fn seek(&self, off: i64, whence: u32) -> Res<u64> {
        let mut pos = self.pos.lock();
        *pos = seek_to(*pos, self.size(), off, whence)?;
        Ok(*pos)
    }
    fn sync(&self) -> Res<()> {
        self.part.flush().map_err(|_| Errno::EIO)
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> Res {
        let space = sched::current().space();
        match cmd {
            BLKROGET => space.put(arg, &(self.part.is_read_only() as i32))?,
            BLKGETSIZE => space.put(arg, &(self.size() / 512))?,
            BLKGETSIZE64 => space.put(arg, &self.size())?,
            BLKSSZGET => space.put(arg, &512i32)?,
            BLKBSZGET => space.put(arg, &(BLOCK as i32))?,
            BLKFLSBUF => self.sync()?,
            _ => return Err(Errno::ENOTTY),
        }
        Ok(0)
    }
}

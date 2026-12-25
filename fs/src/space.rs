//! Free blocks and free inodes.

use crate::cache::{Core, Kind, Step};
use crate::fs::Fs;
use crate::layout::*;
use crate::types::*;

const BITS: u32 = 8 * BLOCK as u32;

fn word(b: &Block, i: usize) -> u64 {
    u64::from_le_bytes(core::array::from_fn(|k| b[8 * i + k]))
}

impl<P: Page> Core<P> {
    /// The first free block at or after `goal`, going round once.
    fn find_free(&self, goal: u32) -> Option<u32> {
        let goal = if self.geo.is_data(goal) { goal } else { self.geo.data_start };
        let words = (self.geo.map_len * BITS / 64) as usize;
        let start = goal as usize / 64;
        for k in 0..=words {
            let w = (start + k) % words;
            let mut free = !word(self.map[w / 512].bytes(), w % 512);
            if k == 0 {
                free &= !0 << (goal % 64);
            }
            if free != 0 {
                return Some(w as u32 * 64 + free.trailing_zeros());
            }
        }
        None
    }

    /// Takes a free block near `goal` and gives it a zeroed page.
    pub fn alloc_block(&mut self, goal: u32) -> Step<(u32, P)> {
        let b = self.find_free(goal).ok_or(Errno::ENOSPC)?;
        self.modify(self.geo.map_start + b / BITS, |m| m[(b % BITS / 8) as usize] |= 1 << (b % 8))?;
        self.free_blocks -= 1;
        self.next_block = b + 1;
        Ok((b, self.fresh(b)?))
    }

    pub fn free_block(&mut self, b: u32) -> Step {
        let bit = 1 << (b % 8);
        let was = self.modify(self.geo.map_start + b / BITS, |m| {
            let byte = &mut m[(b % BITS / 8) as usize];
            let was = *byte & bit != 0;
            *byte &= !bit;
            was
        })?;
        if !was || !self.geo.is_data(b) {
            return Err(Errno::EIO.into());
        }
        self.free_blocks += 1;
        self.forget(b);
        Ok(())
    }

    /// The lowest free inode number. It stays free until `take_inode`.
    pub fn find_inode(&self) -> Res<Ino> {
        let w = self.free_inodes.iter().position(|&w| w != 0).ok_or(Errno::ENOSPC)?;
        Ok(w as u32 * 64 + self.free_inodes[w].trailing_zeros() + 1)
    }

    pub fn take_inode(&mut self, ino: Ino) {
        self.free_inodes[(ino - 1) as usize / 64] &= !(1 << ((ino - 1) % 64));
    }

    pub fn give_inode(&mut self, ino: Ino) {
        self.free_inodes[(ino - 1) as usize / 64] |= 1 << ((ino - 1) % 64);
    }

    /// Reads an inode, free or not.
    pub fn raw_inode(&mut self, ino: Ino) -> Step<Inode> {
        if ino == 0 || ino > self.geo.inodes {
            return Err(Errno::EINVAL.into());
        }
        let (b, at) = self.geo.inode_at(ino);
        let p = self.load(b, Kind::Table)?;
        Ok(Inode::decode(&p.bytes()[at..at + INODE]))
    }

    /// Reads an inode that is in use.
    pub fn inode(&mut self, ino: Ino) -> Step<Inode> {
        let n = self.raw_inode(ino)?;
        if n.mode == 0 { Err(Errno::ENOENT.into()) } else { Ok(n) }
    }

    /// Writes an inode whose table block is cached.
    pub fn put_inode(&mut self, ino: Ino, n: &Inode) -> Step {
        let (b, at) = self.geo.inode_at(ino);
        self.open.touched.insert(ino);
        self.modify(b, |t| n.encode(ino, &mut t[at..at + INODE]))
    }
}

impl<H: Host, D: Disk<H::Page>> Fs<H, D> {
    /// Sizes and free counts.
    pub fn statfs(&self) -> StatFs {
        let core = self.core.lock();
        StatFs {
            blocks: (core.geo.blocks - 1 - core.geo.data_start) as u64,
            free_blocks: core.free_blocks as u64,
            inodes: core.geo.inodes as u64,
            free_inodes: core.free_inodes.iter().map(|w| w.count_ones() as u64).sum(),
        }
    }
}

//! Where in a big directory a name may be, so that a search does not have to look at all of its blocks.

use crate::layout::SLOTS;
use crate::types::Ino;
use alloc::vec::Vec;

/// Blocks from which on a directory is big.
const BIG: u64 = 4;
/// Slots of all directories that are remembered, together.
const MOST: usize = 128 << 10;
/// A slot without a name.
const FREE: u16 = 0;

/// A short sum for every slot of the directories that were searched last. It changes along with the blocks,
/// under the same lock.
pub(crate) struct Hints {
    /// The last one first.
    dirs: Vec<(Ino, Vec<u16>)>,
}

/// Never `FREE`.
fn sum(name: &[u8]) -> u16 {
    let h = name.iter().fold(0x811c_9dc5u32, |h, &c| (h ^ c as u32).wrapping_mul(0x0100_0193));
    ((h >> 16 ^ h) as u16).max(1)
}

impl Hints {
    pub const fn new() -> Hints {
        Hints { dirs: Vec::new() }
    }

    /// Is a directory of this many blocks worth it?
    pub fn wants(blocks: u64) -> bool {
        (BIG..=(MOST / SLOTS) as u64).contains(&blocks)
    }

    /// The slots of the directory that may hold `name`, in order, and the first free one. None if nothing
    /// is known about it.
    pub fn look(&mut self, dir: Ino, blocks: u64, name: &[u8], found: &mut Vec<usize>) -> Option<Option<usize>> {
        let i = self.dirs.iter().position(|d| d.0 == dir)?;
        if self.dirs[i].1.len() as u64 != blocks * SLOTS as u64 {
            self.dirs.remove(i);
            return None;
        }
        self.dirs[..=i].rotate_right(1);
        let (mut free, wanted) = (None, sum(name));
        for (at, &s) in self.dirs[0].1.iter().enumerate() {
            if s == wanted {
                found.push(at);
            } else if s == FREE && free.is_none() {
                free = Some(at);
            }
        }
        Some(free)
    }

    /// Room for what `learn` wants to know. None if there is no memory.
    pub fn sheet(blocks: u64) -> Option<Vec<u16>> {
        let mut sums = Vec::new();
        sums.try_reserve_exact(blocks as usize * SLOTS).ok()?;
        Some(sums)
    }

    /// Adds the next slot to a sheet.
    pub fn note(sheet: &mut Vec<u16>, name: Option<&[u8]>) {
        sheet.push(name.map_or(FREE, sum));
    }

    /// Remembers a directory with all its slots.
    pub fn learn(&mut self, dir: Ino, sheet: Vec<u16>) {
        self.forget(dir);
        while self.dirs.iter().map(|d| d.1.len()).sum::<usize>() + sheet.len() > MOST {
            self.dirs.pop();
        }
        if self.dirs.try_reserve(1).is_ok() {
            self.dirs.insert(0, (dir, sheet));
        }
    }

    /// Slot `at` of the directory has got this name, or none any more. One behind the end comes with the
    /// whole block that it is in.
    pub fn set(&mut self, dir: Ino, at: usize, name: Option<&[u8]>) {
        let Some(i) = self.dirs.iter().position(|d| d.0 == dir) else { return };
        let sums = &mut self.dirs[i].1;
        if at == sums.len() && sums.try_reserve(SLOTS).is_ok() {
            sums.resize(at + SLOTS, FREE);
        }
        match sums.get_mut(at) {
            Some(s) => *s = name.map_or(FREE, sum),
            None => self.forget(dir),
        }
    }

    /// The directory has only this many blocks left.
    pub fn cut(&mut self, dir: Ino, blocks: u64) {
        if let Some(d) = self.dirs.iter_mut().find(|d| d.0 == dir) {
            d.1.truncate(blocks as usize * SLOTS);
        }
    }

    pub fn forget(&mut self, dir: Ino) {
        self.dirs.retain(|d| d.0 != dir);
    }
}

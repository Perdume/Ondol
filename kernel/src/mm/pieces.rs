//! User memory pinned for one transfer.
//!
//! Pipes and the terminal move bytes under a spin lock, where no page may be missing. So the pages
//! come first, all of them, and then everything moves in one go: nobody else's bytes get in between.

use alloc::vec::Vec;

use super::user::{Pinned, Uio};
use crate::errno::Res;

/// Enough for 64 KiB in one buffer, wherever it begins.
const FEW: usize = 17;

/// Pieces of user memory in order, and how far the transfer has come.
pub struct Pieces {
    few: [Option<Pinned>; FEW],
    more: Vec<Pinned>,
    count: usize,
    len: usize,
    /// Where the next byte goes: which piece, and where in it.
    at: (usize, usize),
}

impl Pieces {
    /// Pins the next `max` bytes of `u`. Fewer come back if there are no more or if a page cannot
    /// be had; it is an error only if that is the first one. What the transfer does not use goes
    /// back with `u.back`.
    pub fn pin(u: &mut Uio, max: usize) -> Res<Pieces> {
        let mut p = Pieces { few: [const { None }; FEW], more: Vec::new(), count: 0, len: 0, at: (0, 0) };
        while p.len < max {
            if p.count >= FEW && p.more.try_reserve(1).is_err() {
                break;
            }
            let piece = match u.next(max - p.len) {
                Ok(Some(piece)) => piece,
                Ok(None) => break,
                Err(e) if p.len == 0 => return Err(e),
                Err(_) => break, // what comes before the bad address still counts
            };
            p.len += piece.len();
            if p.count < FEW {
                p.few[p.count] = Some(piece);
            } else {
                p.more.push(piece);
            }
            p.count += 1;
        }
        Ok(p)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// Calls `f` with the pieces that take the next `n` bytes: the piece, where in it, and which
    /// of the bytes.
    fn advance(&mut self, n: usize, mut f: impl FnMut(&mut Pinned, usize, core::ops::Range<usize>)) {
        let mut done = 0;
        while done < n {
            let (i, off) = self.at;
            let p = match i.checked_sub(FEW) {
                None => self.few[i].as_mut(),
                Some(i) => self.more.get_mut(i),
            };
            let p = p.expect("more bytes than were pinned");
            let k = (n - done).min(p.len() - off);
            f(p, off, done..done + k);
            done += k;
            self.at = if off + k == p.len() { (i + 1, 0) } else { (i, off + k) };
        }
    }

    /// Copies to user memory, after what has been copied before.
    pub fn store(&mut self, from: &[u8]) {
        self.advance(from.len(), |p, at, range| p.store(at, &from[range]));
    }

    /// Copies from user memory, after what has been copied before.
    pub fn load(&mut self, to: &mut [u8]) {
        self.advance(to.len(), |p, at, range| p.load(at, &mut to[range]));
    }
}

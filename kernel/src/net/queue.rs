//! Bytes that wait in a socket, in page frames; and how much memory each kind of socket has.
//! TCP keeps its bytes itself, as smoltcp wants them in one piece, but is counted here as well.

use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::mm::memcg::{Charge, Kind, Payer};
use crate::mm::pieces::Pieces;
use crate::mm::{Frame, PAGE, frame, reserve};

/// Counts the frames of one kind of socket.
pub struct Account(AtomicUsize);

pub static TCP: Account = Account(AtomicUsize::new(0));
pub static UDP: Account = Account(AtomicUsize::new(0));
pub static UNIX: Account = Account(AtomicUsize::new(0));

impl Account {
    pub fn pages(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

/// Pages of a socket whose memory is not made of frames that it has got here.
pub struct Claim {
    of: &'static Account,
    pages: usize,
    _paid: Charge,
}

impl Account {
    /// Counts `pages` as long as the claim lives. None if that is too much, or the machine has not enough.
    pub fn claim(&'static self, pages: usize, payer: &Payer) -> Option<Claim> {
        if self.pages() + pages > most_pages() || !reserve::has_room(pages) {
            return None;
        }
        let paid = payer.charge(pages * PAGE, Kind::Sock).ok()?;
        self.0.fetch_add(pages, Ordering::Relaxed);
        Some(Claim { of: self, pages, _paid: paid })
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.of.0.fetch_sub(self.pages, Ordering::Relaxed);
    }
}

/// How many pages one kind of socket may have, all together.
pub fn most_pages() -> usize {
    frame::total_pages() / 8
}

struct Page {
    frame: Frame,
    of: &'static Account,
}

impl Page {
    /// Leaves the kernel what it needs for itself, as pipes do.
    fn new(of: &'static Account, payer: &Payer) -> Option<Page> {
        if of.pages() >= most_pages() || !reserve::has_room(0) {
            return None;
        }
        let paid = payer.charge(PAGE, Kind::Sock).ok()?;
        let frame = Frame::alloc()?;
        paid.pin_to(&frame);
        of.0.fetch_add(1, Ordering::Relaxed);
        Some(Page { frame, of })
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        self.of.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct Queue {
    of: &'static Account,
    payer: Payer,
    pages: VecDeque<Page>,
    /// Where in the first page the front is.
    start: usize,
    len: usize,
}

impl Queue {
    pub const fn new(of: &'static Account, payer: Payer) -> Queue {
        Queue { of, payer, pages: VecDeque::new(), start: 0, len: 0 }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// Makes sure that there are pages for `n` more bytes.
    fn prepare(&mut self, n: usize) -> bool {
        let wanted = (self.start + self.len + n).div_ceil(PAGE);
        while self.pages.len() < wanted {
            if self.pages.try_reserve(1).is_err() {
                return false;
            }
            let Some(p) = Page::new(self.of, &self.payer) else { return false };
            self.pages.push_back(p);
        }
        true
    }

    /// Calls `f` for the pieces of the `n` bytes from `at` on: frame, place in it, which bytes.
    fn each(&self, at: usize, n: usize, mut f: impl FnMut(&Frame, usize, core::ops::Range<usize>)) {
        let mut done = 0;
        while done < n {
            let pos = self.start + at + done;
            let k = (n - done).min(PAGE - pos % PAGE);
            f(&self.pages[pos / PAGE].frame, pos % PAGE, done..done + k);
            done += k;
        }
    }

    /// Adds the next `n` bytes of `from`. False, with nothing added, if there is no memory.
    pub fn append(&mut self, from: &mut Pieces, n: usize) -> bool {
        if !self.prepare(n) {
            return false;
        }
        // SAFETY: the frames belong to this queue alone, which is borrowed mutably.
        self.each(self.len, n, |f, at, r| from.load(unsafe { &mut f.bytes_mut()[at..at + r.len()] }));
        self.len += n;
        true
    }

    pub fn append_bytes(&mut self, from: &[u8]) -> bool {
        if !self.prepare(from.len()) {
            return false;
        }
        self.each(self.len, from.len(), |f, at, r| f.store(at, &from[r]));
        self.len += from.len();
        true
    }

    /// Copies bytes to user memory and leaves them here.
    pub fn show(&self, at: usize, to: &mut Pieces, n: usize) {
        self.each(at, n, |f, at, r| to.store(&f.bytes()[at..at + r.len()]));
    }

    /// Lets the first `n` bytes go.
    pub fn drop_front(&mut self, n: usize) {
        self.len -= n;
        self.start += n;
        while self.start >= PAGE {
            self.pages.pop_front();
            self.start -= PAGE;
        }
        if self.len == 0 {
            self.pages.clear();
            self.start = 0;
        }
    }
}

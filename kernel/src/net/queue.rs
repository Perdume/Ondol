//! Bytes that wait in a socket, in page frames.
//!
//! The front is what leaves next. Behind the bytes that count (`len`) there may be others already,
//! with gaps between them: TCP puts what comes early where it belongs, and moves the end over it
//! once the gap is filled.

use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicUsize, Ordering};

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
    fn new(of: &'static Account) -> Option<Page> {
        if of.pages() >= most_pages() || !reserve::has_room(0) {
            return None;
        }
        let frame = Frame::alloc()?;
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
    pages: VecDeque<Option<Page>>,
    /// Where in the first page the front is.
    start: usize,
    len: usize,
    /// Up to where there are bytes, those behind the end and its gaps included.
    top: usize,
}

impl Queue {
    pub const fn new(of: &'static Account) -> Queue {
        Queue { of, pages: VecDeque::new(), start: 0, len: 0, top: 0 }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// Makes sure that there are pages for `n` bytes from `at` on.
    fn prepare(&mut self, at: usize, n: usize) -> bool {
        if n == 0 {
            return true;
        }
        let (first, last) = ((self.start + at) / PAGE, (self.start + at + n - 1) / PAGE);
        if last >= self.pages.len() {
            if self.pages.try_reserve(last + 1 - self.pages.len()).is_err() {
                return false;
            }
            self.pages.resize_with(last + 1, || None);
        }
        (first..=last).all(|i| {
            if self.pages[i].is_none() {
                self.pages[i] = Page::new(self.of);
            }
            self.pages[i].is_some()
        })
    }

    /// Calls `f` for the pieces of the `n` bytes from `at` on: frame, place in it, which bytes.
    fn each(&self, at: usize, n: usize, mut f: impl FnMut(&Frame, usize, core::ops::Range<usize>)) {
        let mut done = 0;
        while done < n {
            let pos = self.start + at + done;
            let k = (n - done).min(PAGE - pos % PAGE);
            let page = self.pages[pos / PAGE].as_ref().expect("socket data without a frame");
            f(&page.frame, pos % PAGE, done..done + k);
            done += k;
        }
    }

    /// Adds the next `n` bytes of `from`. False, with nothing added, if there is no memory.
    pub fn append(&mut self, from: &mut Pieces, n: usize) -> bool {
        if !self.prepare(self.len, n) {
            return false;
        }
        // SAFETY: the frames belong to this queue alone, which is borrowed mutably.
        self.each(self.len, n, |f, at, r| from.load(unsafe { &mut f.bytes_mut()[at..at + r.len()] }));
        self.len += n;
        self.top = self.top.max(self.len);
        true
    }

    pub fn append_bytes(&mut self, from: &[u8]) -> bool {
        let ok = self.store_at(self.len, from);
        if ok {
            self.len += from.len();
        }
        ok
    }

    /// Puts bytes behind the end, `at` bytes from the front. They do not count yet.
    pub fn store_at(&mut self, at: usize, from: &[u8]) -> bool {
        if !self.prepare(at, from.len()) {
            return false;
        }
        self.each(at, from.len(), |f, at, r| f.store(at, &from[r]));
        self.top = self.top.max(at + from.len());
        true
    }

    /// The next `n` bytes behind the end have been put there, and count from now on.
    pub fn extend(&mut self, n: usize) {
        self.len += n;
    }

    pub fn load_at(&self, at: usize, to: &mut [u8]) {
        debug_assert!(at + to.len() <= self.len);
        self.each(at, to.len(), |f, at, r| f.load(at, &mut to[r]));
    }

    /// Copies bytes to user memory and leaves them here.
    pub fn show(&self, at: usize, to: &mut Pieces, n: usize) {
        self.each(at, n, |f, at, r| to.store(&f.bytes()[at..at + r.len()]));
    }

    /// Lets the first `n` bytes go.
    pub fn drop_front(&mut self, n: usize) {
        self.len -= n;
        self.top -= n;
        self.start += n;
        while self.start >= PAGE {
            self.pages.pop_front();
            self.start -= PAGE;
        }
        if self.top == 0 {
            self.pages.clear();
            self.start = 0;
        }
    }
}

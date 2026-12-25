//! The page index of a file: a short cut to the frames that the disk file system caches.
//!
//! The frames are the very same ones, so what is written through a mapping, by `write` or by the
//! file system shows everywhere at once. The index may forget a page at any time, and the file
//! system is asked again. What must not happen is that it brings back a page that has been cut off
//! the file: whoever asks the file system reads `epoch` before and enters the page only if it is
//! still the same. See docs/PAGECACHE.md, section 3.

use super::inode::{Inode, next_inode};
use super::runs::Runs;
use super::{Ino, Node, disk};
use crate::errno::{Errno, Res};
use crate::mm::frame::Frame;
use crate::mm::reserve;
use crate::sync::KCell;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const PAGE: u64 = 4096;

/// Pages in all indexes together, and how many there may be. A page that is in here cannot be
/// thrown out by the file system.
static HELD: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

pub(super) fn set_limit(pages: usize) {
    MOST.store(pages, Ordering::Relaxed);
}

pub(super) struct Index {
    /// Grows whenever pages are cut off. Written under the lock.
    epoch: AtomicU64,
    runs: KCell<Runs<Frame>>,
}

impl Index {
    pub fn new() -> Self {
        Index { epoch: AtomicU64::new(0), runs: KCell::new(Runs::new()) }
    }

    /// Enters the pages from `first` on that the file system gave out after `epoch` was read.
    fn enter(&self, first: u64, pages: &[Option<Frame>], epoch: u64) {
        // What is in here is only a short cut, and nobody could answer for running out of memory.
        if !reserve::is_left(8) {
            return;
        }
        let new = self.runs.with(|r| {
            if self.epoch.load(Ordering::Relaxed) != epoch {
                return 0;
            }
            let there = (first..).zip(pages).filter_map(|(k, p)| Some((k, p.as_ref()?)));
            let new = there.map(|(k, p)| r.put(k, p.clone()) as usize).sum();
            // Before anybody can take them out again, or the count would go below zero.
            HELD.fetch_add(new, Ordering::Relaxed);
            new
        });
        if new > 0 && HELD.load(Ordering::Relaxed) > MOST.load(Ordering::Relaxed) {
            release(64);
        }
    }

    /// Forgets the pages from `first` on, and everybody who asked the file system before now.
    pub fn cut(&self, first: u64) {
        let gone = self.runs.with(|r| {
            self.epoch.fetch_add(1, Ordering::SeqCst);
            r.cut(first)
        });
        HELD.fetch_sub(gone, Ordering::Relaxed);
    }
}

impl Drop for Index {
    fn drop(&mut self) {
        HELD.fetch_sub(self.runs.with(|r| r.held()), Ordering::Relaxed);
    }
}

/// Lets go of about `pages` pages that have not been used for a while, so that the file system can
/// throw them out. Takes only spinlocks: the file system calls this when it runs out of frames.
pub(super) fn release(pages: usize) -> usize {
    static AT: KCell<Ino> = KCell::new(0);
    let mut gone = 0;
    let mut rounds = 0;
    // The first time round may only clear the marks of what has been used, and starts in the middle.
    while gone < pages && rounds < 4 && HELD.load(Ordering::Relaxed) > 0 {
        let Some(inode) = next_inode(AT.get()) else {
            AT.set(0);
            rounds += 1;
            continue;
        };
        let n = inode.index.runs.with(|r| r.reap(pages - gone));
        HELD.fetch_sub(n, Ordering::Relaxed);
        gone += n;
        if n == 0
            && let Node::Disk(ino) = inode.node
        {
            AT.set(ino);
        }
    }
    gone
}

impl Inode {
    /// Changes whenever pages are cut off this file. Whoever maps a page that came from `page` or
    /// `map_shared` has read this before and looks again when nothing can come in between.
    pub fn epoch(&self) -> u64 {
        self.index.epoch.load(Ordering::SeqCst)
    }

    /// The page, if it can be had without waiting. Takes no more than a spinlock.
    pub fn cached(&self, page: u64) -> Option<Frame> {
        if let Some(t) = self.tmp() {
            // While the file is being cut, its pages are still there for a moment.
            return t.page(page).filter(|_| page < self.size().div_ceil(PAGE));
        }
        self.index.runs.with(|r| r.get(page))
    }

    /// The cached page with file page `page`: None for a hole, ENXIO behind the end of the file.
    pub fn page(&self, page: u64) -> Res<Option<Frame>> {
        if page >= self.size().div_ceil(PAGE) {
            return Err(Errno::ENXIO);
        }
        if let Some(f) = self.cached(page) {
            return Ok(Some(f));
        }
        let ino = match self.node {
            Node::Disk(ino) => ino,
            Node::Tmp(..) => return Ok(None),
            Node::Proc(_) => return Err(Errno::EINVAL),
        };
        let epoch = self.epoch();
        // The next ones will be asked for soon.
        let mut near = [const { None }; 16];
        let known = disk().pages(ino, page, &mut near);
        if known == 0 {
            near[0] = disk().page(ino, page)?;
        }
        self.index.enter(page, &near[..known.max(1)], epoch);
        Ok(near[0].take())
    }

    /// The page for a writable shared mapping. Undone by `unmap_shared` with the same frame.
    pub fn map_shared(&self, page: u64) -> Res<Frame> {
        if let Some(t) = self.tmp() {
            return t.own_page(page, || page < self.size().div_ceil(PAGE));
        }
        let Node::Disk(ino) = self.node else { return Err(Errno::EINVAL) };
        let epoch = self.epoch();
        let f = disk().map_shared(ino, page)?;
        self.index.enter(page, &[Some(f.clone())], epoch);
        Ok(f)
    }

    pub fn unmap_shared(&self, page: u64, frame: &Frame) {
        if let Node::Disk(ino) = self.node {
            disk().unmap_shared(ino, page, frame);
        }
    }
}

//! The page index of a file: a short cut to the frames that the disk file system caches.
//!
//! The frames are the very same ones, so what is written through a mapping, by `write` or by the
//! file system shows everywhere at once. The index may forget a page at any time, and the file
//! system is asked again. What must not happen is that it brings back a page that has been cut off
//! the file: whoever asks the file system reads `epoch` before and enters the page only if it is
//! still the same. See docs/PAGECACHE.md, section 3.

use super::inode::{Inode, Key, key, next_inode};
use super::runs::Runs;
use super::share;
use crate::errno::{Errno, Res};
use crate::mm::frame::Frame;
use crate::mm::reserve;
use crate::sync::KCell;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use ondol_fs::Page;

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

    /// Enters new pages like `enter`, where there are none yet. Returns the one that is at `first` now: only the
    /// pages in here hear of what is written.
    fn adopt(&self, first: u64, pages: Vec<Frame>, epoch: u64) -> Option<Frame> {
        if HELD.load(Ordering::Relaxed) + pages.len() > MOST.load(Ordering::Relaxed) || !reserve::is_left(8) {
            release(pages.len().max(64));
        }
        self.runs.with(|r| {
            if self.epoch.load(Ordering::Relaxed) != epoch {
                return None;
            }
            for (k, p) in (first..).zip(pages) {
                if r.get(k).is_none() {
                    r.put(k, p);
                    HELD.fetch_add(1, Ordering::Relaxed);
                }
            }
            r.get(first)
        })
    }

    /// The host has got this for its file. Whoever asked it before now may have the old contents.
    pub fn overwrite(&self, at: u64, data: &[u8]) {
        self.runs.with(|r| {
            self.epoch.fetch_add(1, Ordering::SeqCst);
            let mut done = 0;
            while done < data.len() {
                let (page, from) = ((at + done as u64) / PAGE, (at + done as u64) % PAGE);
                let n = (data.len() - done).min((PAGE - from) as usize);
                if let Some(f) = r.get(page) {
                    f.store(from as usize, &data[done..done + n]);
                }
                done += n;
            }
        });
    }

    /// The file ends here now, and in the last page there must be nothing behind that.
    pub fn clear_behind(&self, len: u64) {
        if let Some(f) = self.runs.with(|r| r.get(len / PAGE)) {
            let from = (len % PAGE) as usize;
            f.clear(from, PAGE as usize - from);
        }
    }
}

impl Drop for Index {
    fn drop(&mut self) {
        HELD.fetch_sub(self.runs.with(|r| r.held()), Ordering::Relaxed);
    }
}

/// Lets go of about `pages` pages that have not been used for a while, so that the file system can
/// throw them out. Returns how many, and how many of them are free now, because nobody else has the pages of
/// files on the host. Takes only spinlocks: the file system calls this when it runs out of frames.
pub(super) fn release(pages: usize) -> (usize, usize) {
    static AT: KCell<Key> = KCell::new((0, 0));
    let (mut gone, mut freed) = (0, 0);
    let mut rounds = 0;
    // The first time round may only clear the marks of what has been used, and starts in the middle.
    while gone < pages && rounds < 4 && HELD.load(Ordering::Relaxed) > 0 {
        let Some(inode) = next_inode(AT.get()) else {
            AT.set((0, 0));
            rounds += 1;
            continue;
        };
        // A program that has mapped a page of a file on the host would not see any more what others write to it.
        let is_ours = inode.host().is_some();
        let n = inode.index.runs.with(|r| r.reap(pages - gone, |f| !is_ours || f.refs() == 1));
        HELD.fetch_sub(n, Ordering::Relaxed);
        gone += n;
        freed += if is_ours { n } else { 0 };
        if n == 0
            && let Some(at) = key(inode.node)
        {
            AT.set(at);
        }
    }
    (gone, freed)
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
        if let Some(real) = self.behind() {
            return real.page(page);
        }
        if page >= self.size().div_ceil(PAGE) {
            return Err(Errno::ENXIO);
        }
        if let Some(f) = self.cached(page) {
            return Ok(Some(f));
        }
        if self.tmp().is_some() {
            return Ok(None);
        }
        if let Some(e) = self.host() {
            return self.fetch(e, page).map(Some);
        }
        let (fs, ino) = self.disk()?;
        let epoch = self.epoch();
        // The next ones will be asked for soon.
        let mut near = [const { None }; 16];
        let known = fs.pages(ino, page, &mut near);
        if known == 0 {
            near[0] = fs.page(ino, page)?;
        }
        self.index.enter(page, &near[..known.max(1)], epoch);
        Ok(near[0].take())
    }

    /// Gets the page from the host, and some of those behind it.
    fn fetch(&self, e: &share::Entry, page: u64) -> Res<Frame> {
        let epoch = self.epoch();
        // More for somebody who reads one after the other.
        let near = if page > 0 && self.cached(page - 1).is_some() { 64 } else { 16 };
        let count = self.size().div_ceil(PAGE).saturating_sub(page).min(near);
        let mut frames = Vec::with_capacity(count as usize);
        while frames.len() < count as usize {
            // The first one is worth another try.
            let f = <Frame as Page>::zeroed().or_else(|| if frames.is_empty() { <Frame as Page>::zeroed() } else { None });
            let Some(f) = f else { break };
            frames.push(f);
        }
        if frames.is_empty() {
            return Err(if count == 0 { Errno::ENXIO } else { Errno::ENOMEM });
        }
        let len = e.read(page * PAGE, &frames)?;
        // The host may have cut the file.
        frames.truncate(len.div_ceil(PAGE as usize));
        let first = frames.first().ok_or(Errno::ENXIO)?.clone();
        Ok(self.index.adopt(page, frames, epoch).unwrap_or(first))
    }

    /// The page for a writable shared mapping. Undone by `unmap_shared` with the same frame.
    pub fn map_shared(&self, page: u64) -> Res<Frame> {
        if let Some(t) = self.tmp() {
            return t.own_page(page, || page < self.size().div_ceil(PAGE));
        }
        if self.host().is_some() {
            return Err(Errno::ENODEV); // `mmap` has refused it
        }
        let (fs, ino) = self.disk()?;
        let epoch = self.epoch();
        let f = fs.map_shared(ino, page)?;
        self.index.enter(page, &[Some(f.clone())], epoch);
        Ok(f)
    }

    pub fn unmap_shared(&self, page: u64, frame: &Frame) {
        if let Ok((fs, ino)) = self.disk() {
            fs.unmap_shared(ino, page, frame);
        }
    }
}

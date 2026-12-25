//! Address spaces without page tables. Follows the rules for page faults in docs/PAGECACHE.md, section 3, which is
//! what the real `mm/space.rs` has to do as well.

use crate::errno::{Errno, Res};
use crate::mm::Frame;
use crate::mm::frame;
use crate::sync::KCell;
use crate::vfs::{Inode, Place};
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::{Arc, Weak};

pub const PAGE: u64 = 4096;
pub const USER_END: u64 = 1 << 47;

struct Map {
    pages: Range<u64>,
    /// The file and the first page of it, or None for memory without one. Always shared.
    file: Option<(Arc<Inode>, u64)>,
}

struct Pte {
    frame: Frame,
    /// It counts as mapped for writing in the file system.
    write: bool,
}

#[derive(Default)]
struct Inner {
    maps: Vec<Map>,
    ptes: BTreeMap<u64, Pte>,
}

pub struct Space {
    m: KCell<Inner>,
}

static ALL: KCell<Vec<Weak<Space>>> = KCell::new(Vec::new());

/// Taken out of a table: what the file system has to hear about it, once nobody can use it any more.
type Trash = Vec<(Arc<Inode>, u64, Pte)>;

fn throw_away(trash: Trash) {
    for (inode, idx, pte) in trash {
        if pte.write {
            inode.unmap_shared(idx, &pte.frame);
        }
    }
}

impl Space {
    pub fn new() -> Arc<Space> {
        let s = Arc::new(Space { m: KCell::new(Inner::default()) });
        ALL.with(|a| a.push(Arc::downgrade(&s)));
        s
    }

    pub fn map(&self, va: u64, pages: u64, file: Option<(Arc<Inode>, u64)>) {
        let first = va / PAGE;
        self.m.with(|m| m.maps.push(Map { pages: first..first + pages, file }));
    }

    pub fn unmap(&self, va: u64) {
        let first = va / PAGE;
        let (gone, trash) = self.m.with(|m| {
            let at = m.maps.iter().position(|x| x.pages.start == first).unwrap();
            let gone = m.maps.swap_remove(at);
            let mut trash = Trash::new();
            for p in gone.pages.clone() {
                if let Some(pte) = m.ptes.remove(&p)
                    && let Some((i, from)) = &gone.file
                {
                    trash.push((i.clone(), from + p - first, pte));
                }
            }
            (gone, trash)
        });
        throw_away(trash);
        drop(gone);
    }

    pub fn clear(&self) {
        while let Some(first) = self.m.with(|m| m.maps.first().map(|x| x.pages.start)) {
            self.unmap(first * PAGE);
        }
    }

    pub fn is_busy(&self) -> bool {
        self.m.with(|m| !m.ptes.is_empty())
    }

    /// Makes the page present. EFAULT also stands for SIGBUS.
    fn fault(&self, va: u64, write: bool) -> Res<()> {
        let page = va / PAGE;
        loop {
            let slow = self.m.with(|m| -> Res<_> {
                if m.ptes.get(&page).is_some_and(|p| p.write || !write) {
                    return Ok(None);
                }
                let map = m.maps.iter().find(|x| x.pages.contains(&page)).ok_or(Errno::EFAULT)?;
                let Some((inode, from)) = &map.file else {
                    let frame = Frame::zeroed().ok_or(Errno::ENOMEM)?;
                    m.ptes.insert(page, Pte { frame, write: true });
                    return Ok(None);
                };
                let idx = from + page - map.pages.start;
                if !write && let Some(frame) = inode.cached(idx) {
                    m.ptes.insert(page, Pte { frame, write: false });
                    return Ok(None);
                }
                Ok(Some((inode.clone(), idx)))
            })?;
            let Some((inode, idx)) = slow else { return Ok(()) };
            let epoch = inode.epoch();
            // A hole has no frame that others could write to, so reading fills it.
            let there = if write { None } else { inode.page(idx).map_err(bus)? };
            let pte = match there {
                Some(frame) => Pte { frame, write: false },
                None => Pte { frame: inode.map_shared(idx).map_err(bus)?, write: true },
            };
            let mut pte = Some(pte);
            let old = self.m.with(|m| {
                let still = m.maps.iter().any(|x| {
                    x.pages.contains(&page) && x.file.as_ref().is_some_and(|(i, f)| Arc::ptr_eq(i, &inode) && f + page - x.pages.start == idx)
                });
                let better = m.ptes.get(&page).is_none_or(|p| !p.write);
                (still && better && inode.epoch() == epoch).then(|| m.ptes.insert(page, pte.take().unwrap())).flatten()
            });
            // Either ours, which came too late, or the one that it has replaced.
            for p in [pte, old].into_iter().flatten() {
                throw_away(vec![(inode.clone(), idx, p)]);
            }
        }
    }

    /// What a program does with its memory: no other CPU can take the page away in the middle of it.
    fn access<R>(&self, va: u64, write: bool, f: impl Fn(&Frame, usize) -> R) -> Res<R> {
        loop {
            let done = self.m.with(|m| {
                let p = m.ptes.get(&(va / PAGE)).filter(|p| p.write || !write)?;
                Some(f(&p.frame, (va % PAGE) as usize))
            });
            match done {
                Some(r) => return Ok(r),
                None => self.fault(va, write)?,
            }
        }
    }

    pub fn load64(&self, va: u64) -> Res<u64> {
        self.access(va, false, |p, off| {
            let mut b = [0; 8];
            p.load(off, &mut b);
            u64::from_le_bytes(b)
        })
    }
    pub fn store64(&self, va: u64, v: u64) -> Res<()> {
        self.access(va, true, |p, off| p.store(off, &v.to_le_bytes()))
    }

    /// Keeps the page for the kernel.
    pub fn pin(&self, va: u64, write: bool) -> Res<Frame> {
        self.access(va, write, |p, _| p.clone())
    }

    pub fn stats(&self) -> SpaceStats {
        SpaceStats::default()
    }
    pub fn maps(&self) -> Res<Vec<MapInfo>> {
        Ok(self.m.with(|m| m.maps.iter().map(|x| MapInfo::new(x.pages.start * PAGE, x.pages.end * PAGE, x.file.clone())).collect()))
    }
    pub fn resident_in(&self, _: Range<u64>) -> u64 {
        0
    }
}

/// Past the end of the file.
fn bus(e: Errno) -> Errno {
    if e == Errno::ENXIO { Errno::EFAULT } else { e }
}

pub fn truncated(inode: &Arc<Inode>, len: u64) {
    let first = len.div_ceil(PAGE);
    let all: Vec<Arc<Space>> = ALL.with(|a| {
        a.retain(|w| w.strong_count() > 0);
        a.iter().filter_map(Weak::upgrade).collect()
    });
    for s in all {
        let trash = s.m.with(|m| {
            let mut trash = Trash::new();
            for x in &m.maps {
                let Some((i, from)) = x.file.as_ref().filter(|(i, _)| Arc::ptr_eq(i, inode)) else { continue };
                let cut = x.pages.start + first.saturating_sub(*from);
                for page in cut.max(x.pages.start)..x.pages.end {
                    if let Some(pte) = m.ptes.remove(&page) {
                        trash.push((i.clone(), from + page - x.pages.start, pte));
                    }
                }
            }
            trash
        });
        throw_away(trash);
    }
}

#[derive(Default)]
pub struct SpaceStats {
    pub size: u64,
    pub rss: u64,
    pub shared: u64,
    pub text: u64,
    pub data: u64,
    pub stack: u64,
    pub locked: u64,
    pub swapped: u64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MapKind {
    Heap,
    Stack,
    File,
}
pub struct Prot;
#[rustfmt::skip]
impl Prot {
    pub fn r(&self) -> bool { true }
    pub fn w(&self) -> bool { true }
    pub fn x(&self) -> bool { false }
}
pub struct MapInfo {
    pub start: u64,
    pub end: u64,
    pub prot: Prot,
    pub shared: bool,
    pub off: u64,
    pub file: Option<Arc<Place>>,
    pub kind: MapKind,
}
impl MapInfo {
    fn new(start: u64, end: u64, file: Option<(Arc<Inode>, u64)>) -> Self {
        let off = file.as_ref().map_or(0, |f| f.1 * PAGE);
        MapInfo { start, end, prot: Prot, shared: true, off, file: None, kind: MapKind::File }
    }
}

/// Never fails: this world has memory enough.
pub fn _frames() -> usize {
    frame::free_pages()
}

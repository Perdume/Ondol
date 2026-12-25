//! What is mapped where: the sorted list of mappings of one address space.
//! Pure bookkeeping. Page tables, faults and frames live in `space`.

use crate::errno::{Errno, Res};
use crate::mm::frame::Frame;
use crate::mm::memcg::Charge;
use crate::sync::KCell;
use crate::vfs::Place;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{BitOr, Range};
use core::sync::atomic::{AtomicU64, Ordering};

pub const PAGE: u64 = 4096;
/// Distance kept between a growing stack and whatever lies below it.
pub const STACK_GAP: u64 = 256 * PAGE;
const MAX_MAPPINGS: usize = 65530;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    Read,
    Write,
    Exec,
}

impl Access {
    /// From the error code of a page fault.
    pub fn from_error(err: u64) -> Access {
        if err & 16 != 0 {
            Access::Exec
        } else if err & 2 != 0 {
            Access::Write
        } else {
            Access::Read
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Prot(u8);

impl Prot {
    pub const NONE: Prot = Prot(0);
    pub const R: Prot = Prot(1);
    pub const W: Prot = Prot(2);
    pub const X: Prot = Prot(4);
    pub const RW: Prot = Prot(3);

    /// From the PROT_* bits of a system call; the PF_* bits of ELF are in another order.
    pub const fn from_bits(bits: u64) -> Prot {
        Prot((bits & 7) as u8)
    }
    pub const fn r(self) -> bool {
        self.0 & 1 != 0
    }
    pub const fn w(self) -> bool {
        self.0 & 2 != 0
    }
    pub const fn x(self) -> bool {
        self.0 & 4 != 0
    }
    /// x86 cannot express "writable but not readable", so any permission allows loads.
    pub fn allows(self, access: Access) -> bool {
        match access {
            Access::Read => self.0 != 0,
            Access::Write => self.w(),
            Access::Exec => self.x(),
        }
    }
}

impl BitOr for Prot {
    type Output = Prot;
    fn bitor(self, o: Prot) -> Prot {
        Prot(self.0 | o.0)
    }
}

/// How `Space::map` should place and treat a mapping.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MapFlags(u32);

impl MapFlags {
    pub const NONE: MapFlags = MapFlags(0);
    pub const SHARED: MapFlags = MapFlags(1);
    /// Exactly at the hint, replacing whatever is there.
    pub const FIXED: MapFlags = MapFlags(2);
    /// Exactly at the hint, EEXIST if anything is there.
    pub const NOREPLACE: MapFlags = MapFlags(4);
    pub const GROWSDOWN: MapFlags = MapFlags(8);
    pub const POPULATE: MapFlags = MapFlags(16);
    pub const LOW32: MapFlags = MapFlags(32);
    pub const NORESERVE: MapFlags = MapFlags(64);
    /// The file was opened read-only, so a shared mapping may never become writable.
    pub const RDONLY_FD: MapFlags = MapFlags(128);
    /// Stays in memory.
    pub const LOCKED: MapFlags = MapFlags(256);

    pub const fn has(self, f: MapFlags) -> bool {
        self.0 & f.0 != 0
    }
}

impl BitOr for MapFlags {
    type Output = MapFlags;
    fn bitor(self, o: MapFlags) -> MapFlags {
        MapFlags(self.0 | o.0)
    }
}

/// What the caller of `Space::map` wants behind a mapping.
pub enum Backing {
    Anon,
    /// Page `off` of the file is at the start; only the first `valid` bytes come from the file and
    /// the rest reads as zero (ELF bss). `u64::MAX` means the whole mapping is file.
    File { file: Arc<Place>, off: u64, valid: u64 },
}

/// Shared anonymous memory: outlives any one mapping of it, never changes size.
pub struct Shm {
    /// Tells objects apart for as long as the kernel runs, unlike their addresses.
    pub id: u64,
    len: u64,
    pages: KCell<BTreeMap<u64, Frame>>,
}

impl Shm {
    pub fn new(pages: u64) -> Arc<Shm> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        Arc::new(Shm { id, len: pages, pages: KCell::new(BTreeMap::new()) })
    }
    /// The page, Err past the end. If it was never touched it becomes the frame of zeros that `new`
    /// gives, and if that has none either the answer is None. Of several who bring the first
    /// frame at once, one wins, and all see its frame.
    pub fn page(&self, idx: u64, new: impl FnOnce() -> Option<Frame>) -> Result<Option<Frame>, ()> {
        if idx >= self.len {
            return Err(());
        }
        Ok(self.pages.with(|p| {
            if let Some(f) = p.get(&idx) {
                return Some(f.clone());
            }
            let f = new()?;
            p.insert(idx, f.clone());
            Some(f)
        }))
    }
}

#[derive(Clone)]
pub enum Back {
    Anon,
    Shm { obj: Arc<Shm>, off: u64 },
    File { file: Arc<Place>, off: u64, valid: u64, shared: bool },
}

impl Back {
    /// What lies behind the part of the mapping that starts `by` bytes in.
    pub fn advance(&self, by: u64) -> Back {
        match self {
            Back::Anon => Back::Anon,
            Back::Shm { obj, off } => Back::Shm { obj: obj.clone(), off: off + by },
            Back::File { valid, .. } if *valid <= by => Back::Anon,
            Back::File { file, off, valid, shared } => Back::File {
                file: file.clone(),
                off: off + by,
                valid: if *valid == u64::MAX { u64::MAX } else { valid - by },
                shared: *shared,
            },
        }
    }
    /// Would `next` be what `advance(len)` gives, so that both can be one mapping?
    fn continues(&self, len: u64, next: &Back) -> bool {
        match (self, next) {
            (Back::Anon, Back::Anon) => true,
            (Back::Shm { obj: a, off: x }, Back::Shm { obj: b, off: y }) => Arc::ptr_eq(a, b) && x + len == *y,
            (
                Back::File { file: a, off: x, valid: v, shared: s },
                Back::File { file: b, off: y, valid: w, shared: t },
            ) => Arc::ptr_eq(a, b) && x + len == *y && s == t && *v == u64::MAX && *w == u64::MAX,
            _ => false,
        }
    }
    pub fn is_shared(&self) -> bool {
        matches!(self, Back::Shm { .. } | Back::File { shared: true, .. })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct VmaFlags {
    pub grows_down: bool,
    pub dont_fork: bool,
    pub wipe_on_fork: bool,
    /// Shared mapping of a file that was opened read-only.
    pub never_write: bool,
    /// Its pages stay in memory once they are there (mlock).
    pub locked: bool,
}

#[derive(Clone)]
pub struct Vma {
    pub start: u64,
    pub end: u64,
    pub prot: Prot,
    pub flags: VmaFlags,
    pub back: Back,
}

impl Vma {
    pub fn pages(&self) -> u64 {
        (self.end - self.start) / PAGE
    }
    /// Counts against RLIMIT_DATA.
    pub fn is_data(&self) -> bool {
        self.prot.w() && !self.back.is_shared() && !self.flags.grows_down
    }
    /// Lowest address that a new mapping has to stay below.
    fn floor(&self) -> u64 {
        if self.flags.grows_down { self.start.saturating_sub(STACK_GAP) } else { self.start }
    }
    fn joins(&self, next: &Vma) -> bool {
        self.end == next.start
            && self.prot == next.prot
            && self.flags == next.flags
            && self.back.continues(self.end - self.start, &next.back)
    }
}

/// Sorted, non-overlapping, and with no two neighbours that could be one mapping.
/// A `Vec` rather than a `BTreeMap` because its growth can fail without a panic.
pub struct Map {
    v: Vec<Vma>,
    paid: Charge,
}

impl Map {
    pub const fn new() -> Map {
        Map { v: Vec::new(), paid: Charge::NONE }
    }
    pub fn len(&self) -> usize {
        self.v.len()
    }
    pub fn iter(&self) -> core::slice::Iter<'_, Vma> {
        self.v.iter()
    }
    /// Make sure that `extra` mappings can be added without failing.
    pub fn reserve(&mut self, extra: usize) -> Res<()> {
        if self.v.len() + extra > MAX_MAPPINGS {
            return Err(Errno::ENOMEM);
        }
        self.paid.cover((self.v.len() + extra) * size_of::<Vma>())?;
        self.v.try_reserve(extra).map_err(|_| Errno::ENOMEM)
    }
    /// What must be paid for before a system call can add its mappings.
    pub fn lacks(&self) -> usize {
        self.paid.lacks((self.v.len() + 4) * size_of::<Vma>())
    }
    /// Index of the first mapping that ends above `va`.
    fn above(&self, va: u64) -> usize {
        self.v.partition_point(|m| m.end <= va)
    }
    pub fn find(&self, va: u64) -> Option<&Vma> {
        self.v.get(self.above(va)).filter(|m| m.start <= va)
    }
    /// The mapping that contains `va` or else the next one up.
    pub fn next(&self, va: u64) -> Option<&Vma> {
        self.v.get(self.above(va))
    }
    fn indices(&self, r: Range<u64>) -> Range<usize> {
        let lo = self.above(r.start);
        let hi = self.v.partition_point(|m| m.start < r.end);
        lo..hi.max(lo)
    }
    pub fn overlapping(&self, r: Range<u64>) -> &[Vma] {
        &self.v[self.indices(r)]
    }
    pub fn is_free(&self, r: Range<u64>) -> bool {
        self.overlapping(r).is_empty()
    }
    /// Is every page of the range mapped?
    pub fn covers(&self, r: Range<u64>) -> bool {
        let mut at = r.start;
        for m in self.overlapping(r.clone()) {
            if m.start > at {
                return false;
            }
            at = m.end;
        }
        at >= r.end
    }
    /// Make `va` a boundary between mappings. Needs one reserved slot.
    pub fn split(&mut self, va: u64) {
        let i = self.above(va);
        if let Some(m) = self.v.get_mut(i)
            && m.start < va
        {
            let tail = Vma { start: va, back: m.back.advance(va - m.start), ..m.clone() };
            m.end = va;
            self.v.insert(i + 1, tail);
        }
    }
    /// Take out everything inside the range, whose ends must be boundaries.
    pub fn drain(&mut self, r: Range<u64>) -> impl Iterator<Item = Vma> + '_ {
        let i = self.indices(r);
        self.v.drain(i)
    }
    /// Add a mapping to a free range. Needs one reserved slot.
    pub fn insert(&mut self, m: Vma) {
        let (lo, hi) = (m.start, m.end);
        self.v.insert(self.above(lo), m);
        self.merge(lo..hi);
    }
    /// Change every mapping inside the range (ends must be boundaries), then rejoin neighbours.
    pub fn update(&mut self, r: Range<u64>, mut f: impl FnMut(&mut Vma)) {
        let i = self.indices(r.clone());
        self.v[i].iter_mut().for_each(&mut f);
        self.merge(r);
    }
    /// Join what can be joined at the edges of and inside the range.
    fn merge(&mut self, r: Range<u64>) {
        let i = self.indices(r);
        let first = i.start.saturating_sub(1);
        let mut k = i.end.min(self.v.len().saturating_sub(1));
        while k > first {
            if self.v[k - 1].joins(&self.v[k]) {
                self.v[k - 1].end = self.v[k].end;
                self.v.remove(k);
            }
            k -= 1;
        }
    }
    /// Move the start of the mapping at `old` down to `new`.
    pub fn grow_down(&mut self, old: u64, new: u64) {
        let i = self.above(old);
        self.v[i].start = new;
    }
    /// The mapping just below the one that is first above `va`.
    pub fn below(&self, va: u64) -> Option<&Vma> {
        self.above(va).checked_sub(1).map(|i| &self.v[i])
    }
    /// Highest free range of `len` bytes inside `r`, respecting stack gaps.
    pub fn gap_down(&self, len: u64, r: Range<u64>) -> Option<u64> {
        let mut hi = r.end;
        for m in self.v[..self.v.partition_point(|m| m.floor() < r.end)].iter().rev() {
            if hi.checked_sub(m.end.max(r.start)).is_some_and(|room| room >= len) {
                return Some(hi - len);
            }
            hi = hi.min(m.floor());
            if hi <= r.start {
                return None;
            }
        }
        (hi.checked_sub(r.start)? >= len).then(|| hi - len)
    }
    /// Could a mapping be placed exactly here without coming too close to a stack?
    pub fn fits(&self, r: Range<u64>) -> bool {
        self.is_free(r.clone()) && self.next(r.end).is_none_or(|m| r.end <= m.floor())
    }

    #[cfg(test)]
    pub fn check(&self) {
        for w in self.v.windows(2) {
            assert!(w[0].end <= w[1].start, "overlap");
            assert!(!w[0].joins(&w[1]), "unmerged neighbours at {:x}", w[1].start);
        }
        for m in &self.v {
            assert!(m.start < m.end && m.start % PAGE == 0 && m.end % PAGE == 0);
        }
    }
}

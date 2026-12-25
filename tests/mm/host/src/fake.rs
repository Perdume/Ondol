//! The parts of the kernel around memory management, simulated on the host.
#![allow(dead_code)]

/// Tests share one simulated machine, so they take turns.
pub fn machine() -> std::sync::MutexGuard<'static, ()> {
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let g = TURN.lock().unwrap_or_else(|e| e.into_inner());
    frame::reset();
    paging::flush_all();
    sync::reset();
    g
}

pub mod errno {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Errno(pub i32);
    pub type Res<T = usize> = Result<T, Errno>;
    impl Errno {
        pub const EPERM: Errno = Errno(1);
        pub const EINTR: Errno = Errno(4);
        pub const EIO: Errno = Errno(5);
        pub const ENXIO: Errno = Errno(6);
        pub const EBADF: Errno = Errno(9);
        pub const ENOMEM: Errno = Errno(12);
        pub const EACCES: Errno = Errno(13);
        pub const EFAULT: Errno = Errno(14);
        pub const EEXIST: Errno = Errno(17);
        pub const ENODEV: Errno = Errno(19);
        pub const EINVAL: Errno = Errno(22);
        pub const ENAMETOOLONG: Errno = Errno(36);
        pub const EOVERFLOW: Errno = Errno(75);
        pub const EOPNOTSUPP: Errno = Errno(95);
    }
}

pub mod sync {
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    static BORROWS: AtomicUsize = AtomicUsize::new(0);
    type Hook = Box<dyn FnMut()>;
    static HOOK: KCell<Option<Hook>> = KCell::new(None);

    pub struct KCell<T>(RefCell<T>);
    // SAFETY: `machine()` lets one test run at a time.
    unsafe impl<T> Sync for KCell<T> {}
    unsafe impl<T> Send for KCell<T> {}

    impl<T> KCell<T> {
        pub const fn new(v: T) -> Self {
            KCell(RefCell::new(v))
        }
        pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
            let mut g = self.0.try_borrow_mut().expect("nested borrow of a KCell");
            BORROWS.fetch_add(1, SeqCst);
            let r = f(&mut g);
            BORROWS.fetch_sub(1, SeqCst);
            r
        }
        pub fn set(&self, v: T) {
            drop(self.replace(v));
        }
        pub fn replace(&self, v: T) -> T {
            self.with(|c| std::mem::replace(c, v))
        }
    }
    impl<T: Copy> KCell<T> {
        pub fn get(&self) -> T {
            self.with(|c| *c)
        }
    }

    pub fn reset() {
        BORROWS.store(0, SeqCst);
        on_sleep(None);
    }
    /// What "other tasks" do whenever the code under test sleeps.
    pub fn on_sleep(f: Option<Hook>) {
        *HOOK.0.borrow_mut() = f;
    }
    /// Every function that may sleep in the kernel calls this first.
    pub fn may_sleep() {
        assert_eq!(BORROWS.load(SeqCst), 0, "sleeping inside a KCell borrow");
        let f = HOOK.0.borrow_mut().take();
        if let Some(mut f) = f {
            f(); // not nested: the hook is out while it runs
            let mut h = HOOK.0.borrow_mut();
            if h.is_none() {
                *h = Some(f);
            }
        }
    }
}

pub mod arch {
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    static SEED: AtomicU64 = AtomicU64::new(0x1234_5678_9abc_def1);
    pub fn rand_u64() -> u64 {
        let x = SEED.fetch_add(0x9e37_79b9_7f4a_7c15, SeqCst);
        (x ^ x >> 31).wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ x >> 27
    }
    pub fn now_ns() -> u64 {
        0
    }
}

pub mod frame {
    use super::sync::KCell;
    use std::alloc::{Layout, alloc};

    pub const FRAMES: usize = 40_000;

    struct Ram {
        base: usize,
        refs: Vec<u32>,
        free: Vec<usize>,
        /// Allocations that still succeed; -1 for no limit.
        budget: i64,
    }
    static RAM: KCell<Option<Ram>> = KCell::new(None);

    fn ram<R>(f: impl FnOnce(&mut Ram) -> R) -> R {
        RAM.with(|r| {
            f(r.get_or_insert_with(|| {
                let l = Layout::from_size_align(FRAMES * 4096, 4096).unwrap();
                // SAFETY: the size is not zero. Never freed.
                let base = unsafe { alloc(l) } as usize;
                assert!(base != 0);
                // Frame 0 is the shared zero page and holds a reference of its own.
                unsafe { std::ptr::write_bytes(base as *mut u8, 0, 4096) };
                let mut refs = vec![0; FRAMES];
                refs[0] = 1;
                Ram { base, refs, free: (1..FRAMES).rev().collect(), budget: -1 }
            }))
        })
    }
    pub fn reset() {
        ram(|r| r.budget = -1);
    }
    /// Let only `n` more allocations succeed, or all of them if it is negative. Returns what was
    /// left before.
    pub fn set_budget(n: i64) -> i64 {
        ram(|r| std::mem::replace(&mut r.budget, n))
    }
    pub fn starved() -> bool {
        ram(|r| r.budget == 0)
    }
    /// Is this physical address a frame somebody holds?
    pub fn is_live(pa: u64) -> bool {
        ram(|r| r.refs[(pa as usize - r.base) / 4096] > 0)
    }

    pub struct Frame(u64);
    impl Frame {
        pub fn alloc() -> Option<Frame> {
            ram(|r| {
                if r.budget == 0 {
                    return None;
                }
                r.budget -= i64::from(r.budget > 0);
                let i = r.free.pop()?;
                r.refs[i] = 1;
                let pa = r.base + i * 4096;
                // SAFETY: inside the arena; the frame was free.
                unsafe { std::ptr::write_bytes(pa as *mut u8, 0xa5, 4096) };
                Some(Frame(pa as u64))
            })
        }
        pub fn zeroed() -> Option<Frame> {
            let f = Frame::alloc()?;
            // SAFETY: just allocated.
            unsafe { f.bytes_mut() }.fill(0);
            Some(f)
        }
        pub fn pa(&self) -> u64 {
            self.0
        }
        pub fn refs(&self) -> u32 {
            ram(|r| r.refs[(self.0 as usize - r.base) / 4096])
        }
        pub fn ptr(&self) -> *mut u8 {
            assert!(is_live(self.0), "using a free frame");
            self.0 as *mut u8
        }
        pub fn load(&self, off: usize, to: &mut [u8]) {
            assert!(off + to.len() <= 4096);
            // SAFETY: inside a live frame; `to` may be such a frame as well.
            unsafe { std::ptr::copy(self.ptr().add(off), to.as_mut_ptr(), to.len()) };
        }
        pub fn store(&self, off: usize, from: &[u8]) {
            assert!(off + from.len() <= 4096 && self.0 != zero_page().0);
            // SAFETY: as above.
            unsafe { std::ptr::copy(from.as_ptr(), self.ptr().add(off), from.len()) };
        }
        pub fn copy(from: &Frame, off: usize, to: &Frame, at: usize, len: usize) {
            assert!(off + len <= 4096 && at + len <= 4096 && to.0 != zero_page().0);
            // SAFETY: inside two live frames, or two parts of one.
            unsafe { std::ptr::copy(from.ptr().add(off), to.ptr().add(at), len) };
        }
        pub fn clear(&self, at: usize, len: usize) {
            self.store(at, &[0; 4096][..len]);
        }
        pub fn bytes(&self) -> &[u8; 4096] {
            assert!(is_live(self.0), "reading a free frame");
            // SAFETY: inside the arena.
            unsafe { &*(self.0 as *const [u8; 4096]) }
        }
        #[allow(clippy::mut_from_ref)]
        pub unsafe fn bytes_mut(&self) -> &mut [u8; 4096] {
            assert!(is_live(self.0), "writing a free frame");
            assert!(self.0 != zero_page().0, "writing the zero page");
            // SAFETY: inside the arena; the caller keeps it unaliased.
            unsafe { &mut *(self.0 as *mut [u8; 4096]) }
        }
        pub fn into_pa(self) -> u64 {
            let pa = self.0;
            std::mem::forget(self);
            pa
        }
        pub unsafe fn from_pa(pa: u64) -> Frame {
            assert!(is_live(pa), "reviving a free frame");
            Frame(pa)
        }
    }
    impl Clone for Frame {
        fn clone(&self) -> Frame {
            ram(|r| r.refs[(self.0 as usize - r.base) / 4096] += 1);
            Frame(self.0)
        }
    }
    impl Drop for Frame {
        fn drop(&mut self) {
            if self.refs() == 1 {
                super::paging::check_forgotten(self.0);
            }
            ram(|r| {
                let i = (self.0 as usize - r.base) / 4096;
                assert!(r.refs[i] > 0, "double free");
                r.refs[i] -= 1;
                if r.refs[i] == 0 {
                    assert!(i != 0, "the zero page was freed");
                    // SAFETY: inside the arena and no longer referenced.
                    unsafe { std::ptr::write_bytes(self.0 as *mut u8, 0xdd, 4096) };
                    r.free.push(i);
                }
            });
        }
    }
    pub fn free_at_least() -> usize {
        free_pages()
    }
    pub fn free_pages() -> usize {
        ram(|r| if r.budget == 0 { 0 } else { r.free.len() })
    }
    pub fn total_pages() -> usize {
        FRAMES
    }
    pub fn zero_page() -> Frame {
        ram(|r| {
            r.refs[0] += 1;
            Frame(r.base as u64)
        })
    }
}

pub mod paging {
    use super::frame::{self, Frame};
    use super::sync::KCell;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    use std::sync::{Arc, Weak};

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Pte(pub u64);
    #[derive(Debug)]
    pub struct NoMem;

    struct Tree {
        root: Frame,
        leaf: BTreeMap<u64, u64>,
        /// One frame for each 2 MB that has a last-level table.
        tables: BTreeMap<u64, Frame>,
    }
    pub struct PageTable(Arc<RefCell<Tree>>);

    /// The one processor. It remembers all it ever saw until it is told to forget.
    struct Cpu {
        active: Option<Arc<RefCell<Tree>>>,
        /// The set of processors that `activate` got for the active table.
        cpus: *const AtomicU64,
        tlb: BTreeMap<u64, u64>,
        /// Last-level tables it knows the way to.
        walks: BTreeMap<u64, u64>,
    }
    static CPU: KCell<Cpu> =
        KCell::new(Cpu { active: None, cpus: std::ptr::null(), tlb: BTreeMap::new(), walks: BTreeMap::new() });
    static TABLES: KCell<BTreeMap<u64, Weak<RefCell<Tree>>>> = KCell::new(BTreeMap::new());

    impl PageTable {
        pub fn new() -> Option<PageTable> {
            let root = Frame::zeroed()?;
            let pa = root.pa();
            let t = Arc::new(RefCell::new(Tree { root, leaf: BTreeMap::new(), tables: BTreeMap::new() }));
            TABLES.with(|r| r.insert(pa, Arc::downgrade(&t)));
            Some(PageTable(t))
        }
        pub fn root(&self) -> u64 {
            self.0.borrow().root.pa()
        }
        pub fn get(&self, va: u64) -> Pte {
            Pte(self.0.borrow().leaf.get(&va).copied().unwrap_or(0))
        }
        pub fn set(&mut self, va: u64, e: Pte) -> Result<Pte, NoMem> {
            assert!(va < 0x7fff_ffff_f000 && va % 4096 == 0, "bad address {va:x}");
            let mut t = self.0.borrow_mut();
            if !t.tables.contains_key(&(va >> 21)) {
                let f = Frame::zeroed().ok_or(NoMem)?;
                t.tables.insert(va >> 21, f);
            }
            Ok(Pte(t.leaf.insert(va, e.0).unwrap_or(0)))
        }
        pub fn clear(&mut self, va: u64) -> Pte {
            Pte(self.0.borrow_mut().leaf.remove(&va).unwrap_or(0))
        }
        pub fn for_each(&mut self, start: u64, end: u64, mut f: impl FnMut(u64, &mut Pte)) {
            if start >= end {
                return;
            }
            let mut t = self.0.borrow_mut();
            t.leaf.range_mut(start..end).for_each(|(va, e)| {
                let mut p = Pte(*e);
                f(*va, &mut p);
                *e = p.0;
            });
            t.leaf.retain(|_, e| *e != 0);
        }
        pub fn free_empty(&mut self, start: u64, end: u64, shoot: impl FnOnce()) {
            let mut t = self.0.borrow_mut();
            let mut gone = Vec::new();
            for k in start >> 21..(end + 0x1f_ffff) >> 21 {
                if t.leaf.range(k << 21..(k + 1) << 21).next().is_none() {
                    gone.extend(t.tables.remove(&k));
                }
            }
            if !gone.is_empty() {
                shoot();
            }
        }
        pub fn free_tables(&mut self) {
            assert!(!self.is_loaded(), "freeing tables under a processor");
            let mut t = self.0.borrow_mut();
            assert!(t.leaf.is_empty(), "freeing tables with pages in them");
            t.tables.clear();
        }
        fn is_loaded(&self) -> bool {
            CPU.with(|c| c.active.as_ref().is_some_and(|a| Arc::ptr_eq(a, &self.0)))
        }
        pub fn entries(&self) -> Vec<(u64, u64)> {
            self.0.borrow().leaf.iter().map(|(a, e)| (*a, *e)).collect()
        }
    }
    impl Drop for PageTable {
        fn drop(&mut self) {
            assert!(!self.is_loaded(), "the active page table was dropped");
            assert!(self.0.borrow().leaf.is_empty(), "page table dropped with pages in it");
            TABLES.with(|r| r.remove(&self.root()));
        }
    }

    pub(super) fn load(root: u64, cpus: &AtomicU64) {
        let t = TABLES.with(|r| r[&root].upgrade()).expect("loading a page table that is gone");
        CPU.with(|c| {
            if !std::ptr::eq(c.cpus, cpus) {
                cpus.fetch_or(1, SeqCst);
                // SAFETY: a space outlives the time for which it is loaded.
                if let Some(old) = unsafe { c.cpus.as_ref() } {
                    old.fetch_and(!1, SeqCst);
                }
                (c.active, c.cpus) = (Some(t), cpus);
                c.tlb.clear();
                c.walks.clear();
            }
        });
    }
    pub fn flush(va: u64) {
        CPU.with(|c| c.tlb.remove(&va));
    }
    pub(super) fn forget(start: u64, end: u64) {
        CPU.with(|c| c.tlb.retain(|va, _| !(start..end).contains(va)));
    }
    pub fn flush_all() {
        CPU.with(|c| {
            c.tlb.clear();
            c.walks.clear();
        });
    }
    /// A frame is about to be free: nothing may lead there any more. A program with a single
    /// thread is in the kernel meanwhile and cannot use what it remembers, as long as that is
    /// gone when the operation ends, which `check_tlb` looks after.
    pub(super) fn check_forgotten(pa: u64) {
        let threads = super::sched::current().space().users();
        CPU.with(|c| {
            let reached = c.tlb.values().any(|e| e & PA == pa);
            assert!(!reached || threads < 2, "a frame is freed that the processor can still reach");
            assert!(c.walks.values().all(|t| *t != pa), "a table is freed that the processor still walks");
        });
    }
    /// The file system is about to believe that nobody can write to this page.
    pub(super) fn check_unwritable(pa: u64) {
        CPU.with(|c| {
            assert!(c.tlb.values().all(|e| e & PA != pa || e & W == 0), "the page can still be written");
        });
    }

    const PA: u64 = 0x000f_ffff_ffff_f000;
    const P_U: u64 = 5;
    const W: u64 = 2;
    const NX: u64 = 1 << 63;

    /// A user access as the processor does it: the TLB first, then the tables. `None` is a fault.
    pub fn translate(va: u64, write: bool, exec: bool) -> Option<u64> {
        let page = va & !4095;
        let ok = |e: u64| e & P_U == P_U && (!write || e & W != 0) && (!exec || e & NX == 0);
        CPU.with(|c| {
            let e = c.tlb.get(&page).copied().filter(|e| ok(*e)).or_else(|| {
                let t = c.active.as_ref()?.borrow();
                if let Some(f) = t.tables.get(&(page >> 21)) {
                    c.walks.insert(page >> 21, f.pa());
                }
                let e = t.leaf.get(&page).copied().filter(|e| ok(*e));
                match e {
                    Some(e) => c.tlb.insert(page, e),
                    None => c.tlb.remove(&page), // a fault forgets the page
                };
                e
            })?;
            Some((e & 0x000f_ffff_ffff_f000) + va % 4096)
        })
    }
    /// The TLB may know less than the tables, never something else.
    pub fn check_tlb() {
        CPU.with(|c| {
            let Some(t) = c.active.as_ref() else { return };
            for (va, e) in &c.tlb {
                let now = t.borrow().leaf.get(va).copied().unwrap_or(0);
                let same = now & 0x000f_ffff_ffff_f000 == e & 0x000f_ffff_ffff_f000;
                let weaker = e & !now & (P_U | W) == 0 && now & !e & NX == 0;
                assert!(same && weaker, "stale TLB entry for {va:x}: {e:x}, tables say {now:x}");
                assert!(frame::is_live(e & 0x000f_ffff_ffff_f000));
            }
        });
    }
}

/// The interface of `mm::tlb` with a single processor.
pub mod tlb {
    use super::paging;
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

    pub fn this_cpu() -> u64 {
        1
    }
    pub fn activate(root: u64, cpus: &AtomicU64) {
        paging::load(root, cpus);
    }
    pub fn shoot(cpus: &AtomicU64, start: u64, end: u64) {
        if cpus.load(SeqCst) & 1 != 0 {
            paging::forget(start, end);
        }
    }
    pub fn shoot_tables(cpus: &AtomicU64) {
        if cpus.load(SeqCst) & 1 != 0 {
            paging::flush_all();
        }
    }
    pub fn forget(start: u64, end: u64) {
        paging::forget(start, end);
    }
}

pub mod vfs {
    use super::errno::{Errno, Res};
    use super::frame::Frame;
    use super::sync::may_sleep;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum MapKind {
        File,
        Zero,
        No,
    }

    pub const NOEXEC: u32 = 8;
    pub struct Mount;
    impl Mount {
        pub fn has(&self, _: u32) -> bool {
            false
        }
    }
    /// A file as it was found somewhere.
    pub struct Place {
        pub inode: Arc<Inode>,
        pub mount: Mount,
    }
    impl std::ops::Deref for Place {
        type Target = Arc<Inode>;
        fn deref(&self) -> &Arc<Inode> {
            &self.inode
        }
    }
    impl Place {
        pub fn new(kind: MapKind) -> Arc<Place> {
            Arc::new(Place { inode: Inode::new(kind), mount: Mount })
        }
    }

    /// A file that is nothing but its page cache, with the promises of FS.md section 4.
    pub struct Inode {
        /// Never used again, unlike an address.
        pub id: u64,
        kind: MapKind,
        pages: RefCell<Vec<Option<Frame>>>,
        size: Cell<u64>,
        mapped: RefCell<BTreeMap<u64, (u64, usize)>>,
        /// How often the file got shorter.
        epoch: Cell<u64>,
        pub syncs: Cell<usize>,
    }

    impl Inode {
        pub fn new(kind: MapKind) -> Arc<Inode> {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            Arc::new(Inode {
                id: NEXT.fetch_add(1, SeqCst),
                kind,
                pages: RefCell::default(),
                size: Cell::new(0),
                mapped: RefCell::default(),
                epoch: Cell::new(0),
                syncs: Cell::new(0),
            })
        }
        pub fn map_kind(&self) -> MapKind {
            self.kind
        }
        pub fn size(&self) -> u64 {
            self.size.get()
        }
        pub fn epoch(&self) -> u64 {
            self.epoch.get()
        }
        /// Never sleeps.
        pub fn cached(&self, idx: u64) -> Option<Frame> {
            self.pages.borrow().get(idx as usize)?.clone()
        }
        pub fn page(&self, idx: u64) -> Res<Option<Frame>> {
            may_sleep();
            if idx * 4096 >= self.size.get() {
                return Err(Errno::ENXIO);
            }
            Ok(self.pages.borrow()[idx as usize].clone())
        }
        pub fn map_shared(&self, idx: u64) -> Res<Frame> {
            may_sleep();
            if idx * 4096 >= self.size.get() {
                return Err(Errno::EINVAL);
            }
            let f = self.fill_hole(idx)?;
            let mut m = self.mapped.borrow_mut();
            let e = m.entry(idx).or_insert((f.pa(), 0));
            assert_eq!(e.0, f.pa(), "the cached frame changed while mapped");
            e.1 += 1;
            Ok(f)
        }
        pub fn unmap_shared(&self, idx: u64, f: &Frame) {
            may_sleep();
            let mut m = self.mapped.borrow_mut();
            if let Some(e) = m.get_mut(&idx)
                && e.0 == f.pa()
            {
                e.1 -= 1;
                if e.1 == 0 {
                    super::paging::check_unwritable(e.0);
                    m.remove(&idx);
                }
            }
        }
        pub fn fsync(&self) -> Res<()> {
            may_sleep();
            self.syncs.set(self.syncs.get() + 1);
            Ok(())
        }
        fn fill_hole(&self, idx: u64) -> Res<Frame> {
            let mut p = self.pages.borrow_mut();
            let slot = &mut p[idx as usize];
            if slot.is_none() {
                *slot = Some(Frame::zeroed().ok_or(Errno::ENOMEM)?);
            }
            Ok(slot.clone().unwrap())
        }
        pub fn truncate(self: &Arc<Inode>, len: u64) {
            let old = self.size.get();
            self.epoch.set(self.epoch.get() + 1);
            self.size.set(len);
            self.pages.borrow_mut().resize(len.div_ceil(4096) as usize, None);
            if len < old {
                self.mapped.borrow_mut().retain(|i, _| *i < len.div_ceil(4096));
                if let Some(Some(f)) = self.pages.borrow().get((len / 4096) as usize) {
                    // SAFETY: test code, no slice of it is alive.
                    let page = unsafe { f.bytes_mut() };
                    page[(len % 4096) as usize..].fill(0);
                }
                crate::mm::space::truncated(self, len);
            }
        }
        /// Within one page and the file. Returns the length read.
        pub fn read_at(&self, off: u64, to: &mut [u8]) -> usize {
            may_sleep();
            let n = (to.len() as u64).min(self.size.get().saturating_sub(off)).min(4096 - off % 4096) as usize;
            if n > 0 {
                match &self.pages.borrow()[(off / 4096) as usize] {
                    Some(f) => overlapping(&f.bytes()[(off % 4096) as usize..][..n], &mut to[..n]),
                    None => to[..n].fill(0),
                }
            }
            n
        }
        pub fn write_at(&self, off: u64, from: &[u8]) -> Res<()> {
            may_sleep();
            assert!(off % 4096 + from.len() as u64 <= 4096);
            let end = off + from.len() as u64;
            if end > self.size.get() {
                self.size.set(end);
                self.pages.borrow_mut().resize(end.div_ceil(4096) as usize, None);
            }
            let f = self.fill_hole(off / 4096)?;
            // SAFETY: test code, no slice of it is alive.
            let page = unsafe { f.bytes_mut() };
            overlapping(from, &mut page[(off % 4096) as usize..][..from.len()]);
            Ok(())
        }
        /// How many page table entries are counted as writable shared mappings.
        pub fn mapped(&self) -> usize {
            self.mapped.borrow().values().map(|m| m.1).sum()
        }
    }

    /// A program may read a file into a mapping of the same page of that file.
    fn overlapping(from: &[u8], to: &mut [u8]) {
        assert_eq!(from.len(), to.len());
        // SAFETY: equally long, and `copy` allows overlap.
        unsafe { std::ptr::copy(from.as_ptr(), to.as_mut_ptr(), to.len()) }
    }

    /// Says that it helped as long as the simulated shortage can end.
    pub fn shrink(_pages: usize) -> usize {
        may_sleep();
        usize::from(!super::frame::starved())
    }

    pub struct Status(u32);
    impl Status {
        pub fn flags(&self) -> u32 {
            self.0
        }
        pub fn is_path(&self) -> bool {
            self.0 & 0o10000000 != 0
        }
    }
    pub struct File {
        place: Option<Arc<Place>>,
        status: Status,
    }
    impl File {
        pub fn new(place: Option<Arc<Place>>, flags: u32) -> Arc<File> {
            Arc::new(File { place, status: Status(flags) })
        }
        pub fn place(&self) -> Option<&Arc<Place>> {
            self.place.as_ref()
        }
        pub fn inode(&self) -> Option<&Arc<Inode>> {
            self.place().map(|p| &p.inode)
        }
        pub fn status(&self) -> &Status {
            &self.status
        }
    }
}

pub mod proc {
    use super::errno::{Errno, Res};
    use super::sync::KCell;
    use super::vfs::File;
    use crate::mm::space::Space;
    use std::sync::Arc;

    #[derive(Default)]
    pub struct FdTable(pub Vec<Arc<File>>);
    impl FdTable {
        pub fn get(&self, fd: i32) -> Res<Arc<File>> {
            usize::try_from(fd).ok().and_then(|i| self.0.get(i).cloned()).ok_or(Errno::EBADF)
        }
    }
    pub struct Process {
        pub files: KCell<Arc<FdTable>>,
    }
    static PROCESS: KCell<Option<Arc<Process>>> = KCell::new(None);
    pub fn current() -> Arc<Process> {
        PROCESS.with(|p| {
            p.get_or_insert_with(|| Arc::new(Process { files: KCell::new(Arc::default()) })).clone()
        })
    }
    pub fn set_files(f: Vec<Arc<File>>) {
        current().files.with(|t| *t = Arc::new(FdTable(f)));
    }
    pub fn oom_kill(_: &Arc<Space>) {}
    pub fn init_space() -> Option<Arc<Space>> {
        None
    }
    pub fn fatal_pending() -> bool {
        false
    }
    pub fn breathe() -> bool {
        super::sync::may_sleep();
        false
    }
}

pub mod sched {
    use super::sync::{KCell, may_sleep};
    use crate::mm::space::Space;
    use std::sync::Arc;

    pub struct Task {
        space: KCell<Arc<Space>>,
    }
    impl Task {
        pub fn space(&self) -> Arc<Space> {
            self.space.with(|s| s.clone())
        }
    }
    static CURRENT: KCell<Option<Arc<Task>>> = KCell::new(None);
    pub fn current() -> Arc<Task> {
        CURRENT.with(|c| c.clone()).unwrap_or_else(|| {
            let t = Arc::new(Task { space: KCell::new(Space::kernel()) });
            CURRENT.with(|c| *c = Some(t.clone()));
            t
        })
    }
    /// Starts a task in a new space and runs it.
    pub fn start(s: &Arc<Space>) {
        s.enter();
        set_space(s.clone());
    }
    /// The only task of this space ends; `next` runs from now on.
    pub fn end(s: Arc<Space>, next: &Arc<Space>) {
        set_space(next.clone());
        s.leave();
        assert_eq!(Arc::strong_count(&s), 1, "somebody still holds the space");
    }
    pub fn set_space(s: Arc<Space>) {
        s.activate();
        drop(current().space.replace(s));
    }
    pub fn rest_until(_: u64) {
        may_sleep();
    }
}

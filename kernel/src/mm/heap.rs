//! The kernel heap: slabs of small objects, whole mapped pages for the rest.
//!
//! One lock guards it all, but each CPU keeps a few small objects of every size at hand, so most
//! allocations do not need the lock.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;
#[cfg(feature = "selftest")]
use core::sync::atomic::{AtomicUsize, Ordering};

use super::frame::Frame;
use super::paging::{self, Pte};
use super::{HEAP, PAGE, reclaim, reserve, tlb};
use crate::arch::percpu::{MAX_CPUS, cpu_id};
use crate::sync::{KCell, Padded};

/// Object sizes, multiples of 16. Smaller ones are rounded up. The last two fill a slab with two
/// objects and with one.
const CLASSES: [usize; 13] = [16, 32, 48, 64, 96, 128, 192, 256, 384, 512, 1024, 2032, 4064];
const HEADER: usize = 32;
/// Address space for big blocks, in pages: 1 GiB.
const BIG_PAGES: usize = 256 * 1024;
/// Blocks of more pages than `FEW` stay out of the last part of it. They are the ones whose
/// makers can live with a failure.
const FEW: usize = 16;
const FOR_FEW: usize = BIG_PAGES / 8;
/// Empty slabs kept per class, so that a single object does not cost a frame each time.
const SPARE: u32 = 1;
/// Pages of the big-block area that may wait for their addresses to be used again.
const STALE: usize = 2048;

/// Sits at the start of every slab frame. Slabs with free objects are linked.
#[repr(C)]
struct Slab {
    free: *mut Free,
    used: u32,
    class: u32,
    prev: *mut Slab,
    next: *mut Slab,
}

struct Free {
    next: *mut Free,
}

struct Heap {
    partial: [*mut Slab; CLASSES.len()],
    empty: [u32; CLASSES.len()],
    /// One bit per page of the big-block area; 1 is taken.
    taken: [u64; BIG_PAGES / 64],
    /// Those among them that are free, but not yet to be used: a CPU may still remember what was
    /// there. All CPUs are told to forget at once when there are many.
    stale: [u64; BIG_PAGES / 64],
    stale_pages: usize,
    hint: usize,
}

// SAFETY: the pointers lead to slabs, which belong to the heap and not to a CPU.
unsafe impl Send for Heap {}

static HEAP_LOCK: KCell<Heap> = KCell::new(Heap {
    partial: [null_mut(); CLASSES.len()],
    empty: [0; CLASSES.len()],
    taken: [0; BIG_PAGES / 64],
    stale: [0; BIG_PAGES / 64],
    stale_pages: 0,
    hint: 0,
});

/// How many objects of a class move between the heap and a CPU at a time. Big ones are not kept.
const BATCH: usize = 8;
const KEPT_CLASSES: usize = 10;

/// Free objects that a CPU has at hand, by class.
struct Hand {
    n: [usize; KEPT_CLASSES],
    first: [*mut Free; KEPT_CLASSES],
}

// SAFETY: the objects are free and belong to whoever holds the lock of the hand.
unsafe impl Send for Hand {}

static HANDS: [Padded<KCell<Hand>>; MAX_CPUS] =
    [const { Padded(KCell::new(Hand { n: [0; KEPT_CLASSES], first: [null_mut(); KEPT_CLASSES] })) }; MAX_CPUS];

impl Hand {
    fn take(&mut self, class: usize) -> *mut u8 {
        if self.n[class] == 0 {
            HEAP_LOCK.with(|h| {
                while self.n[class] < BATCH {
                    let p = h.small(class);
                    if p.is_null() {
                        break;
                    }
                    self.keep(p, class);
                }
            });
        }
        let p = self.first[class];
        if !p.is_null() {
            // SAFETY: a free object, whose first word is the link.
            self.first[class] = unsafe { (*p).next };
            self.n[class] -= 1;
        }
        p as *mut u8
    }

    fn keep(&mut self, p: *mut u8, class: usize) {
        let p = p as *mut Free;
        // SAFETY: at least 16 bytes that nobody uses.
        unsafe { (*p).next = self.first[class] };
        self.first[class] = p;
        self.n[class] += 1;
    }

    fn put(&mut self, p: *mut u8, class: usize) {
        self.keep(p, class);
        if self.n[class] > 2 * BATCH {
            HEAP_LOCK.with(|h| {
                for _ in 0..BATCH {
                    let p = self.first[class];
                    // SAFETY: a free object of this class that came from the heap.
                    unsafe {
                        self.first[class] = (*p).next;
                        h.small_free(p as *mut u8, class);
                    }
                }
            });
            self.n[class] -= BATCH;
        }
    }
}

pub struct Global;

// tests/sync runs this file as a program that has its own.
#[cfg_attr(target_os = "none", global_allocator)]
pub static HEAP_ALLOC: Global = Global;

fn class_of(layout: Layout) -> Option<usize> {
    // Classes that are powers of two are aligned to their size, but the slab header shifts
    // objects by HEADER, so bigger alignments than that get a big block.
    if layout.align() > HEADER.min(16) {
        return None;
    }
    CLASSES.iter().position(|&c| layout.size() <= c)
}

/// What an object of this size really takes: its class, and its part of the header and of what is left over.
pub const fn footprint(bytes: usize) -> usize {
    let mut i = 0;
    while i < CLASSES.len() {
        if bytes <= CLASSES[i] {
            return PAGE / ((PAGE - HEADER) / CLASSES[i]);
        }
        i += 1;
    }
    bytes.next_multiple_of(PAGE)
}

impl Heap {
    /// # Safety
    /// `slab` must be a live slab that is not linked.
    unsafe fn link(&mut self, slab: *mut Slab) {
        // SAFETY: slabs are only touched here, under the exclusive borrow of the heap.
        unsafe {
            let head = &mut self.partial[(*slab).class as usize];
            (*slab).prev = null_mut();
            (*slab).next = *head;
            if !(*head).is_null() {
                (**head).prev = slab;
            }
            *head = slab;
        }
    }

    /// # Safety
    /// `slab` must be linked.
    unsafe fn unlink(&mut self, slab: *mut Slab) {
        // SAFETY: as above.
        unsafe {
            let (prev, next) = ((*slab).prev, (*slab).next);
            if prev.is_null() {
                self.partial[(*slab).class as usize] = next;
            } else {
                (*prev).next = next;
            }
            if !next.is_null() {
                (*next).prev = prev;
            }
        }
    }

    fn small(&mut self, class: usize) -> *mut u8 {
        let mut slab = self.partial[class];
        if slab.is_null() {
            let Some(frame) = Frame::alloc() else { return null_mut() };
            slab = frame.ptr() as *mut Slab;
            core::mem::forget(frame);
            // SAFETY: a fresh frame; the objects behind the header do not overlap it.
            unsafe {
                slab.write(Slab { free: null_mut(), used: 0, class: class as u32, prev: null_mut(), next: null_mut() });
                let n = (PAGE - HEADER) / CLASSES[class];
                for i in (0..n).rev() {
                    let obj = (slab as *mut u8).add(HEADER + i * CLASSES[class]) as *mut Free;
                    (*obj).next = (*slab).free;
                    (*slab).free = obj;
                }
                self.link(slab);
            }
            self.empty[class] += 1;
        }
        // SAFETY: a linked slab has a free object.
        unsafe {
            let obj = (*slab).free;
            (*slab).free = (*obj).next;
            if (*slab).used == 0 {
                self.empty[class] -= 1;
            }
            (*slab).used += 1;
            if (*slab).free.is_null() {
                self.unlink(slab);
            }
            obj as *mut u8
        }
    }

    /// # Safety
    /// `obj` came from `small(class)` and is not used any more.
    unsafe fn small_free(&mut self, obj: *mut u8, class: usize) {
        let slab = (obj as usize & !(PAGE - 1)) as *mut Slab;
        // SAFETY: the header of the slab that `obj` lies in.
        unsafe {
            assert!((*slab).class as usize == class && (*slab).used > 0, "heap block freed wrongly");
            let was_full = (*slab).free.is_null();
            let obj = obj as *mut Free;
            (*obj).next = (*slab).free;
            (*slab).free = obj;
            (*slab).used -= 1;
            if was_full {
                self.link(slab);
            }
            if (*slab).used == 0 {
                if self.empty[class] >= SPARE {
                    self.unlink(slab);
                    drop(Frame::from_pa(slab as u64 - super::DIRECT_MAP));
                } else {
                    self.empty[class] += 1;
                }
            }
        }
    }

    fn is_taken(&self, i: usize) -> bool {
        self.taken[i / 64] >> (i % 64) & 1 != 0
    }

    /// First run of `n` free pages at or behind `from`.
    fn find(&self, from: usize, n: usize) -> Option<usize> {
        let end = if n > FEW { BIG_PAGES - FOR_FEW } else { BIG_PAGES };
        let (mut run, mut i) = (0, from);
        while i < end {
            if i.is_multiple_of(64) && self.taken[i / 64] == u64::MAX {
                run = 0;
                i += 64;
                continue;
            }
            run = if self.is_taken(i) { 0 } else { run + 1 };
            i += 1;
            if run == n {
                return Some(i - n);
            }
        }
        None
    }

    fn big(&mut self, size: usize) -> *mut u8 {
        let n = size.div_ceil(PAGE);
        // Most callers can live with an error here, but not where small objects are made.
        if !reserve::is_left(n) {
            return null_mut();
        }
        if self.stale_pages >= STALE {
            self.refresh();
        }
        let first = self.find(self.hint, n).or_else(|| {
            self.refresh();
            self.find(0, n)
        });
        let Some(first) = first else { return null_mut() };
        for i in first..first + n {
            let mapped = Frame::alloc().is_some_and(|f| {
                let va = HEAP + (i * PAGE) as u64;
                paging::kernel_map(va, Pte::kernel_data(f.pa())).map(|()| core::mem::forget(f)).is_some()
            });
            if !mapped {
                self.unmap(first, i - first);
                return null_mut();
            }
            self.taken[i / 64] |= 1 << (i % 64);
        }
        self.hint = first + n;
        (HEAP + (first * PAGE) as u64) as *mut u8
    }

    /// Gives back the pages. Their addresses have to wait.
    fn unmap(&mut self, first: usize, n: usize) {
        for i in first..first + n {
            let old = paging::kernel_unmap(HEAP + (i * PAGE) as u64);
            // SAFETY: `big` left this frame's reference in the page table. Another CPU may still
            // have the old translation, but nobody uses the address of a block that is free.
            drop(unsafe { Frame::from_pa(old.pa()) });
            self.taken[i / 64] |= 1 << (i % 64);
            self.stale[i / 64] |= 1 << (i % 64);
        }
        self.stale_pages += n;
    }

    /// Makes addresses of freed blocks usable again.
    fn refresh(&mut self) {
        if self.stale_pages == 0 {
            return;
        }
        tlb::shoot_kernel();
        for (taken, stale) in self.taken.iter_mut().zip(&mut self.stale) {
            *taken &= !core::mem::take(stale);
        }
        (self.stale_pages, self.hint) = (0, 0);
    }
}

/// Bytes handed out right now. For leak hunting.
#[cfg(feature = "selftest")]
static BYTES: AtomicUsize = AtomicUsize::new(0);

// SAFETY: blocks are disjoint, sized and aligned as asked, and stay until freed.
unsafe impl GlobalAlloc for Global {
    /// The defaults of `alloc_zeroed` and `realloc` come here, too.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        reclaim::on_alloc();
        let p = match class_of(layout) {
            Some(c) if c < KEPT_CLASSES => HANDS[cpu_id()].with(|h| h.take(c)),
            Some(c) => HEAP_LOCK.with(|h| h.small(c)),
            None if layout.align() <= PAGE => HEAP_LOCK.with(|h| h.big(layout.size())),
            None => null_mut(),
        };
        #[cfg(feature = "selftest")]
        if !p.is_null() {
            BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        #[cfg(feature = "selftest")]
        BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        match class_of(layout) {
            Some(c) if c < KEPT_CLASSES => HANDS[cpu_id()].with(|h| h.put(p, c)),
            // SAFETY: the caller hands back what `alloc` gave out for this layout.
            Some(c) => HEAP_LOCK.with(|h| unsafe { h.small_free(p, c) }),
            None => {
                let (first, n) = ((p as u64 - HEAP) as usize / PAGE, layout.size().div_ceil(PAGE));
                HEAP_LOCK.with(|h| h.unmap(first, n));
            }
        }
    }
}

#[cfg(feature = "selftest")]
pub fn bytes_in_use() -> usize {
    BYTES.load(Ordering::Relaxed)
}

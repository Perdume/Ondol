//! TLB shootdown: makes other processors forget translations and waits until they have.
//!
//! The protocol and the reasons for its order: docs/SMP_PROC.md, section 1. tests/smp/model.py
//! runs through every way in which the processors can interleave here, and shows for each rule
//! what goes wrong without it.
//!
//! Three rules for the callers. Change the page table first, then shoot, and only then let go of
//! frames. Every loop that waits for another processor calls [`service`], because the kernel runs
//! with interrupts off and the other one may be waiting for us. And nothing here takes a lock or
//! allocates, so all of it may be called with any lock held.

use crate::arch::percpu::{self, MAX_CPUS};
use crate::arch::{self, apic, cpu};
use crate::mm::{PAGE, paging};
use core::ptr;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release, SeqCst};
use core::sync::atomic::{AtomicPtr, AtomicU64, fence};

/// More pages than this are not worth forgetting one by one.
const FEW: u64 = 32 * PAGE as u64;
/// As the start of a range: everything, the kernel's global translations included.
const KERNEL: u64 = u64::MAX;
const PATIENCE_NS: u64 = 20_000_000_000;

/// A request from one processor to another. Only the sender writes the first three, and it does
/// not send another before this one is done, so there is nothing to lock.
#[repr(align(64))]
struct Slot {
    start: AtomicU64,
    end: AtomicU64,
    asked: AtomicU64,
    done: AtomicU64,
}

/// Each processor's part, inside its `percpu::Cpu`.
#[repr(align(64))]
pub struct Cpu {
    /// Bit i: `slots[i]` holds a request that we have not looked at.
    inbox: AtomicU64,
    /// Requests served, for whoever is curious.
    served: AtomicU64,
    /// The processor set of the address space in our CR3.
    active: AtomicPtr<AtomicU64>,
    slots: [Slot; MAX_CPUS],
}

impl Cpu {
    pub const fn new() -> Cpu {
        const EMPTY: Slot =
            Slot { start: AtomicU64::new(0), end: AtomicU64::new(0), asked: AtomicU64::new(0), done: AtomicU64::new(0) };
        Cpu {
            inbox: AtomicU64::new(0),
            served: AtomicU64::new(0),
            active: AtomicPtr::new(ptr::null_mut()),
            slots: [EMPTY; MAX_CPUS],
        }
    }
}

/// This processor as a set, like `Cpu::active` points to.
pub fn this_cpu() -> u64 {
    1 << percpu::cpu_id()
}

/// Loads the page table at `root`, which belongs to the address space whose processors `cpus`
/// lists. The space that was loaded before must still be alive.
///
/// Takes no lock, so the scheduler may call it with its own held.
pub fn activate(root: u64, cpus: &AtomicU64) {
    let mine = &percpu::cpu().tlb;
    let new = ptr::from_ref(cpus).cast_mut();
    let old = mine.active.load(Relaxed);
    if old == new {
        return;
    }
    let bit = this_cpu();
    // In the set before the first translation can be cached, and out of it only when the last one
    // is gone. Then whoever does not find us there need not ask us.
    cpus.fetch_or(bit, SeqCst);
    // SAFETY: the kernel half is the same in every table.
    unsafe { cpu::write_cr3(root) };
    mine.active.store(new, Relaxed);
    // SAFETY: a space is alive while it is loaded, and until here the old one was.
    if let Some(old) = unsafe { old.as_ref() } {
        old.fetch_and(!bit, SeqCst);
    }
}

/// Every processor in `cpus`, this one included, forgets what it knows about user addresses in
/// `[start, end)`. All of them have when this returns.
pub fn shoot(cpus: &AtomicU64, start: u64, end: u64) {
    // Our changes to the page table come first, then the look at who may have seen the old state.
    fence(SeqCst);
    let (me, on) = (this_cpu(), cpus.load(SeqCst));
    if on & me != 0 {
        forget(start, end);
    }
    ask(on & !me, start, end);
}

/// Before frames of page tables are given back: the processors also cache the way through the
/// upper levels, and they walk ahead even in kernel mode.
pub fn shoot_tables(cpus: &AtomicU64) {
    shoot(cpus, 0, u64::MAX);
}

/// Every processor forgets everything, translations of kernel addresses included. To be called
/// before unmapped kernel addresses or the frames behind them are used again. Slow: collect.
pub fn shoot_kernel() {
    fence(SeqCst);
    forget(KERNEL, KERNEL);
    ask(percpu::online_mask() & !this_cpu(), KERNEL, KERNEL);
}

/// Does what other processors have asked of this one. Cheap if there is nothing.
#[inline]
pub fn service() {
    let mine = &percpu::cpu().tlb;
    if mine.inbox.load(Relaxed) != 0 {
        serve(mine);
    }
}

#[cold]
fn serve(mine: &Cpu) {
    for from in bits(mine.inbox.swap(0, SeqCst)) {
        let s = &mine.slots[from];
        let number = s.asked.load(Acquire);
        forget(s.start.load(Relaxed), s.end.load(Relaxed));
        mine.served.fetch_add(1, Relaxed);
        // The sender may give the frames away as soon as it sees this.
        s.done.store(number, Release);
    }
}

/// How many requests processor `id` has served.
#[cfg(feature = "selftest")]
pub fn served(id: usize) -> u64 {
    percpu::cpu_at(id).tlb.served.load(Relaxed)
}

/// This processor alone forgets what it knows about user addresses in `[start, end)`.
pub fn forget(start: u64, end: u64) {
    if start == KERNEL {
        cpu::flush_global();
    } else if end - start > FEW {
        paging::flush_all();
    } else {
        (start..end).step_by(PAGE).for_each(paging::flush);
    }
}

fn ask(targets: u64, start: u64, end: u64) {
    if targets == 0 {
        return;
    }
    let me = percpu::cpu_id();
    for id in bits(targets) {
        let to = &percpu::cpu_at(id).tlb;
        let s = &to.slots[me];
        s.start.store(start, Relaxed);
        s.end.store(end, Relaxed);
        s.asked.store(s.asked.load(Relaxed) + 1, Release);
        to.inbox.fetch_or(1 << me, SeqCst);
    }
    apic::send_ipi_mask(targets, apic::TLB);
    let begun = arch::now_ns();
    for id in bits(targets) {
        let s = &percpu::cpu_at(id).tlb.slots[me];
        let number = s.asked.load(Relaxed);
        let mut turns = 0u32;
        while s.done.load(Acquire) != number {
            // It may itself be waiting for us.
            service();
            core::hint::spin_loop();
            turns = turns.wrapping_add(1);
            if turns.is_multiple_of(1 << 14) && arch::now_ns() - begun > PATIENCE_NS {
                panic!("tlb shootdown timeout: processor {id} does not answer processor {me}");
            }
        }
    }
}

fn bits(mut set: u64) -> impl Iterator<Item = usize> {
    core::iter::from_fn(move || {
        let i = set.trailing_zeros() as usize;
        set &= set.wrapping_sub(1);
        (i < 64).then_some(i)
    })
}

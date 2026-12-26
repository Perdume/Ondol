//! What belongs to one processor.
//!
//! In the kernel, `GS_BASE` points to the running processor's [`Cpu`]; the program's own value waits
//! in `KERNEL_GS_BASE`. `swapgs` on every way in and out keeps it so (see `trap.rs`).

use core::arch::asm;
use core::cell::Cell;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};

use super::cpu::{self, MSR_GS_BASE, MSR_KERNEL_GS_BASE};
use super::desc::Tables;
use crate::mm::tlb;
use crate::sched;

pub const MAX_CPUS: usize = 16;

#[repr(C, align(64))]
pub struct Cpu {
    /// Its own address, for `cpu()`. The assembly in `trap.rs` knows the places of the first three.
    this: AtomicPtr<Cpu>,
    /// Top of the running task's kernel stack, for `syscall`. The CPU does not load it by itself.
    pub(super) kernel_rsp: AtomicU64,
    /// Where the user's rsp waits for a few instructions.
    pub(super) user_rsp: AtomicU64,
    id: AtomicU32,
    apic_id: AtomicU32,
    /// How many `KCell`s this processor holds. Nobody else looks.
    pub lent: Cell<u32>,
    /// An interrupt is being handled.
    pub in_interrupt: AtomicBool,
    /// The running task should let others go first when it gets to it.
    pub resched: AtomicBool,
    pub(super) tables: AtomicPtr<Tables>,
    pub sched: sched::PerCpu,
    pub tlb: tlb::Cpu,
}

// SAFETY: the only field that is not made for sharing is `lent`, which only the processor that owns
// it touches, and with interrupts off.
unsafe impl Sync for Cpu {}

const _: () = {
    assert!(core::mem::offset_of!(Cpu, this) == 0);
    assert!(core::mem::offset_of!(Cpu, kernel_rsp) == 8);
    assert!(core::mem::offset_of!(Cpu, user_rsp) == 16);
};

static CPUS: [Cpu; MAX_CPUS] = [const {
    Cpu {
        this: AtomicPtr::new(core::ptr::null_mut()),
        kernel_rsp: AtomicU64::new(0),
        user_rsp: AtomicU64::new(0),
        id: AtomicU32::new(0),
        apic_id: AtomicU32::new(0),
        lent: Cell::new(0),
        in_interrupt: AtomicBool::new(false),
        resched: AtomicBool::new(false),
        tables: AtomicPtr::new(core::ptr::null_mut()),
        sched: sched::PerCpu::new(),
        tlb: tlb::Cpu::new(),
    }
}; MAX_CPUS];

/// Processors that run the kernel and take interrupts from others.
static ONLINE: AtomicU64 = AtomicU64::new(1);

impl Cpu {
    /// 0 is the one that booted the machine; the others follow in the firmware's order.
    pub fn id(&self) -> usize {
        self.id.load(Ordering::Relaxed) as usize
    }

    pub fn apic_id(&self) -> u32 {
        self.apic_id.load(Ordering::Relaxed)
    }

    pub(super) fn set_apic_id(&self, id: u32) {
        self.apic_id.store(id, Ordering::Relaxed);
    }
}

/// The processor this runs on. Do not keep it across anything that sleeps: the task may wake up on
/// another one.
#[inline(always)]
pub fn cpu() -> &'static Cpu {
    let p: *const Cpu;
    // SAFETY: `install` ran before anything that asks. Not marked `pure`, so that the compiler asks
    // again after a task switch.
    unsafe {
        asm!("mov {}, gs:[0]", out(reg) p, options(nostack, preserves_flags, readonly));
        &*p
    }
}

pub fn cpu_id() -> usize {
    cpu().id()
}

pub fn cpu_at(id: usize) -> &'static Cpu {
    &CPUS[id]
}

/// Bit `i` is set if processor `i` runs and takes interrupts from others.
pub fn online_mask() -> u64 {
    ONLINE.load(Ordering::SeqCst)
}

pub fn cpu_count() -> usize {
    online_mask().count_ones() as usize
}

pub fn set_online(id: usize) {
    ONLINE.fetch_or(1 << id, Ordering::SeqCst);
}

/// For a processor that came up too late.
pub(super) fn set_offline(id: usize) {
    ONLINE.fetch_and(!(1 << id), Ordering::SeqCst);
}

/// Makes `CPUS[id]` the running processor's own. Comes right after the segment registers are
/// loaded, because loading GS clears its base.
pub(super) fn install(id: usize) {
    let c = &CPUS[id];
    c.id.store(id as u32, Ordering::Relaxed);
    c.lent.set(0);
    c.this.store(c as *const Cpu as *mut Cpu, Ordering::Relaxed);
    // SAFETY: from here on GS leads to this processor's data, in kernel mode.
    unsafe {
        cpu::wrmsr(MSR_GS_BASE, c as *const Cpu as u64);
        cpu::wrmsr(MSR_KERNEL_GS_BASE, 0);
    }
}

//! Waking up the other processors.
//!
//! They start in real mode at a page below 1 MiB, and one after the other, so one page of code with
//! one set of parameters is enough. All of low memory is free by now: the kernel never hands it out,
//! and what the boot loader had there is no longer used.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::arch::global_asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::desc::{self, Tables};
use super::percpu::{self, MAX_CPUS, cpu_at, cpu_id, online_mask};
use super::{acpi, apic, cpu, now_ns, trap};
use crate::mm::paging::{self, KernelStack};
use crate::mm::{PAGE, phys_to_virt};
use crate::panic;
use crate::sched::{self, Task};

/// The code page, then a page table of three levels that maps it where it is.
const CODE: u64 = 0x8000;
const PML4: u64 = 0x9000;
const PDPT: u64 = 0xa000;
const PD: u64 = 0xb000;

/// How long a processor may take to show up. A busy host may not run it for a while.
const PATIENCE_NS: u64 = 5_000_000_000;

global_asm!(
    r#"
    .section .rodata.trampoline, "a"
    .global trampoline_start
    .global trampoline_end
    .code16
trampoline_start:
    cli
    cld
    xor ax, ax
    mov ds, ax
    lgdt [{gdtr}]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    .byte 0x66, 0xea            /* jmp 0x08:pm32 */
    .long {code} + (trampoline_pm32 - trampoline_start)
    .word 0x08

    .code32
trampoline_pm32:
    mov eax, 0x10
    mov ds, eax
    mov ss, eax
    mov eax, cr4
    or eax, 0x20                /* PAE */
    mov cr4, eax
    mov eax, {pml4}
    mov cr3, eax
    mov ecx, 0xc0000080         /* EFER: SCE, LME, NXE. The kernel's tables have NX bits. */
    rdmsr
    or eax, 0x901
    wrmsr
    mov eax, cr0
    or eax, 0x80010000          /* PG, WP */
    mov cr0, eax
    .byte 0xea                  /* jmp 0x18:lm64 */
    .long {code} + (trampoline_lm64 - trampoline_start)
    .word 0x18

    .code64
trampoline_lm64:
    mov rsp, [{args}]
    mov rdi, [{args} + 8]
    mov rax, [{args} + 16]
    xor ebp, ebp
    call rax
    ud2

    .org trampoline_start + {gdt_at}
    .quad 0
    .quad 0x00cf9b000000ffff    /* 0x08 32-bit code */
    .quad 0x00cf93000000ffff    /* 0x10 data */
    .quad 0x00af9b000000ffff    /* 0x18 64-bit code */
    .word 31
    .long {code} + {gdt_at}
trampoline_end:
    .text
    "#,
    code = const CODE,
    pml4 = const PML4,
    gdt_at = const GDT_AT,
    gdtr = const CODE + GDT_AT + 32,
    args = const CODE + ARGS_AT,
);

const GDT_AT: u64 = 0x200;
const ARGS_AT: u64 = 0x800;

unsafe extern "C" {
    static trampoline_start: u8;
    static trampoline_end: u8;
}

/// What a new processor finds on its way in.
struct Start {
    id: usize,
    tables: *mut Tables,
    /// For double faults, NMIs and machine checks.
    stacks: [u64; 3],
    idle: Arc<Task>,
}

/// Starts all processors that the firmware knows of. Those that do not come up are left behind.
pub fn start_others() {
    let machine = acpi::machine();
    let me = cpu_at(0).apic_id();
    let others = || machine.cpus().iter().map(|&a| a as u32).filter(move |&a| a != me);
    if others().next().is_some() {
        lay_out();
        apic::reset_others();
        pause(10_000_000);
        let mut id = 1;
        for apic_id in others().take(MAX_CPUS - 1) {
            let Some(start) = prepare(id) else {
                kprintln!("smp: no memory for processor {apic_id}");
                break;
            };
            if start_one(apic_id, start) {
                id += 1;
            } else {
                kprintln!("smp: processor {apic_id} does not answer");
            }
        }
    }
    kprintln!("smp: {} of {} processors", percpu::cpu_count(), machine.cpus().len().max(1) + machine.left_out);
}

/// Puts the code and its page table in place.
fn lay_out() {
    // SAFETY: nobody uses this memory, and the direct map covers it.
    unsafe {
        let len = (&raw const trampoline_end).offset_from(&raw const trampoline_start) as usize;
        assert!(len <= ARGS_AT as usize);
        core::ptr::copy_nonoverlapping(&raw const trampoline_start, phys_to_virt(CODE) as *mut u8, len);
        let table = |pa| phys_to_virt(pa) as *mut [u64; 512];
        *table(PML4) = [0; 512];
        *table(PDPT) = [0; 512];
        *table(PD) = [0; 512];
        // The kernel's half is the same in all tables.
        let mine = table(cpu::read_cr3() & !(PAGE as u64 - 1));
        (&mut (*table(PML4)))[256..].copy_from_slice(&(&*mine)[256..]);
        (*table(PML4))[0] = PDPT | 3;
        (*table(PDPT))[0] = PD | 3;
        (*table(PD))[0] = 0x83; // 2 MiB from address 0, present, writable
    }
}

/// Everything a processor needs before it can run Rust code. None if memory is short.
fn prepare(id: usize) -> Option<Start> {
    let idle = sched::new_idle(id)?;
    let stacks = [KernelStack::new()?, KernelStack::new()?, KernelStack::new()?].map(|s| {
        let top = s.top();
        core::mem::forget(s); // for good
        top
    });
    Some(Start {
        id,
        tables: Box::into_raw(Box::new(Tables::new())),
        stacks,
        idle,
    })
}

fn start_one(apic_id: u32, start: Start) -> bool {
    let id = start.id;
    let args = [start.idle.stack_top(), Box::into_raw(Box::new(start)) as u64, ap_main as *const () as u64];
    // SAFETY: the parameters of the trampoline, which no other processor is reading: each one
    // that was started before has either arrived or been put back to sleep.
    unsafe { (phys_to_virt(CODE + ARGS_AT) as *mut [u64; 3]).write_volatile(args) };
    core::sync::atomic::fence(Ordering::SeqCst);
    let is_up = || online_mask() & 1 << id != 0;
    let page = (CODE >> 12) as u32;
    apic::start_at(apic_id, page);
    pause(200_000);
    if !is_up() {
        apic::start_at(apic_id, page); // the first may get lost; a running processor ignores this
    }
    let end = now_ns() + PATIENCE_NS;
    while !is_up() {
        if now_ns() > end {
            // Whatever it is doing, it must not go on with the next one's parameters. Its own
            // things are lost: it may have touched them.
            apic::reset(apic_id);
            pause(10_000_000);
            percpu::set_offline(id);
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

fn pause(ns: u64) {
    let end = now_ns() + ns;
    while now_ns() < end {
        core::hint::spin_loop();
    }
}

/// Where the trampoline leads: on the stack of the processor's idle task, with the trampoline's
/// page table.
extern "C" fn ap_main(start: *mut Start) -> ! {
    paging::activate_kernel();
    // SAFETY: `start_one` made it for this processor alone.
    let start = unsafe { Box::from_raw(start) };
    // SAFETY: made in `prepare`, for good and for this processor alone.
    unsafe { desc::load(start.id, start.tables, start.stacks) };
    cpu::init();
    cpu::enable_smap();
    trap::init();
    apic::init_this();
    let id = start.id;
    sched::init_other(start.idle.clone());
    drop(start);
    percpu::set_online(id);
    // Until now nobody told this processor when kernel addresses changed hands.
    cpu::flush_global();
    // Ticks that do not all come at the same time.
    pause(id as u64 % 4 * 2_500_000);
    apic::start_timer();
    sched::idle()
}

/// Processors that have stopped for good.
static STOPPED: AtomicU64 = AtomicU64::new(0);
/// Number of the processor that told all others to stop, plus 1.
static STOPPER: AtomicU32 = AtomicU32::new(0);

/// Stops all processors but this one, wherever they are, and waits a moment until they have.
/// If several do this at once, the last one wins, unless one of them is dying.
pub fn stop_others() {
    if online_mask().count_ones() <= 1 {
        return;
    }
    let me = 1 << cpu_id();
    STOPPER.store(cpu_id() as u32 + 1, Ordering::SeqCst);
    apic::nmi_others();
    let end = now_ns() + 100_000_000;
    while STOPPED.load(Ordering::Acquire) | me != online_mask() | me && now_ns() < end {
        core::hint::spin_loop();
    }
}

/// Whether an NMI means that this processor has to stop.
pub fn must_stop() -> bool {
    let by = STOPPER.load(Ordering::SeqCst);
    by != 0 && by != cpu_id() as u32 + 1 && !panic::is_dying_here()
}

/// The other end of `stop_others`.
pub fn stopped() -> ! {
    STOPPED.fetch_or(1 << cpu_id(), Ordering::Release);
    acpi::halt()
}

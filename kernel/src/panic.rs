//! The kernel's last words.

use core::fmt::Arguments;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::arch::percpu::{self, cpu_id};
use crate::arch::{TrapFrame, acpi, boot, cpu, smp, uart};
use crate::launcher::{self, Word};
use crate::mm::{KERNEL, STACKS, HEAP};

/// Number of the CPU that is dying, plus 1.
static DYING: AtomicU32 = AtomicU32::new(0);

/// Whether some CPU is past saving. Then nobody should wait for locks any more.
pub fn is_dying() -> bool {
    DYING.load(Ordering::Relaxed) != 0
}

/// Whether it is this one.
pub fn is_dying_here() -> bool {
    DYING.load(Ordering::Relaxed) == cpu_id() as u32 + 1
}

macro_rules! say {
    ($($arg:tt)*) => { uart::print_loud(format_args!("{}\n", format_args!($($arg)*))) };
}

/// Prints what happened and stops the machine for good. The first CPU to come here speaks, and all
/// others stop, wherever they are.
pub fn die(what: Arguments, tf: Option<&TrapFrame>) -> ! {
    let me = cpu_id() as u32 + 1;
    match DYING.compare_exchange(0, me, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => smp::stop_others(),
        Err(first) if first == me => {
            say!("KERNEL PANIC while panicking: {what}");
            acpi::halt();
        }
        Err(_) => smp::stopped(),
    }
    say!("\nKERNEL PANIC: {what}");
    say!("CPU {} of {}", me - 1, percpu::cpu_count());
    let mut rbp: u64;
    if let Some(t) = tf {
        say!(
            "rip {:#x} cs {:#x} rflags {:#x} rsp {:#x} vec {} err {:#x}\n\
             rax {:#x} rbx {:#x} rcx {:#x} rdx {:#x} rsi {:#x} rdi {:#x} rbp {:#x}\n\
             r8 {:#x} r9 {:#x} r10 {:#x} r11 {:#x} r12 {:#x} r13 {:#x} r14 {:#x} r15 {:#x}",
            t.rip, t.cs, t.rflags, t.rsp, t.vec, t.err, t.rax, t.rbx, t.rcx, t.rdx, t.rsi, t.rdi, t.rbp, t.r8,
            t.r9, t.r10, t.r11, t.r12, t.r13, t.r14, t.r15
        );
        rbp = if t.from_user() { 0 } else { t.rbp };
    } else {
        // SAFETY: reads a register.
        unsafe { core::arch::asm!("mov {}, rbp", out(reg) rbp, options(nomem, nostack)) };
    }
    // From here on addresses are where the kernel was linked, so that its symbols fit. It is no secret
    // any more where it was: nothing will run here again.
    let moved = boot::moved_by();
    say!("cr3 {:#x}, moved by {moved:#x}, stack:", cpu::read_cr3());
    if let Some(t) = tf.filter(|t| !t.from_user() && t.rip >= KERNEL) {
        say!("  {:#x}", t.rip.wrapping_sub(moved));
    }
    // The kernel is built with frame pointers. Follow them as long as they look like a stack.
    for _ in 0..32 {
        let stack = (STACKS..HEAP).contains(&rbp) || rbp >= KERNEL;
        if !stack || rbp % 8 != 0 {
            break;
        }
        // SAFETY: a stack that is in use is mapped; if this guess is wrong, we die a bit earlier.
        let [next, ret] = unsafe { *(rbp as *const [u64; 2]) };
        if ret < KERNEL {
            break;
        }
        say!("  {:#x}", ret.wrapping_sub(moved));
        if next <= rbp {
            break;
        }
        rbp = next;
    }
    if launcher::listens() {
        // Whoever has started this machine starts it again, or the system that worked before.
        launcher::say(Word::Panic);
        acpi::reset()
    }
    acpi::halt()
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    match info.location() {
        Some(l) => die(format_args!("{} at {}:{}", info.message(), l.file(), l.line()), None),
        None => die(format_args!("{}", info.message()), None),
    }
}

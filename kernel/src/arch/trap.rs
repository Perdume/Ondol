//! Traps and system calls: the assembly that saves and restores registers, and what happens next.

use core::arch::global_asm;
use core::mem::offset_of;
use core::sync::atomic::Ordering::Relaxed;

use super::cpu;
use super::desc::{USER_CS, USER_DS};
use super::percpu::cpu;
use super::{apic, irq, smp};
use crate::sched;

/// All user registers, as saved on entry to the kernel. The order is that of the assembly below.
#[repr(C)]
#[derive(Clone, Debug, Default)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    /// System call number, or `u64::MAX` if this is not a system call.
    pub orig_rax: u64,
    pub vec: u64,
    pub err: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

const VEC_SYSCALL: u64 = 256;
const GP: u64 = 13;
const PF: u64 = 14;

/// Flags a program may set for itself: CF PF AF ZF SF TF DF OF AC ID.
const USER_FLAGS: u64 = 0x0024_0dd5;

impl TrapFrame {
    pub fn from_user(&self) -> bool {
        self.cs & 3 == 3
    }

    /// Registers of a program about to start.
    pub fn new_user(rip: u64, rsp: u64) -> Self {
        TrapFrame {
            rip,
            rsp,
            cs: USER_CS as u64,
            ss: USER_DS as u64,
            rflags: cpu::RFLAGS_IF | 2,
            orig_rax: u64::MAX,
            ..Default::default()
        }
    }

    /// Whatever a signal frame or a bug put here, user mode gets user selectors, interrupts on
    /// and no I/O privilege.
    fn sanitize(&mut self) {
        self.cs = USER_CS as u64;
        self.ss = USER_DS as u64;
        self.rflags = self.rflags & USER_FLAGS | cpu::RFLAGS_IF | 2;
    }
}

// In the kernel, GS leads to the processor's own data (`percpu::Cpu`), and the program's GS base waits
// in KERNEL_GS_BASE. The ways between the two worlds are all in this assembly, and each has its `swapgs`:
//
// - `syscall_entry`, first of all. Only an NMI or a machine check can come before it.
// - `trap_common`, if the trap came from user mode, or from the `iretq` that was to lead there: that one
//   runs when GS has been handed over already.
// - `trap_paranoid`, for what can come anywhere, even around the other `swapgs`es. It looks at the base
//   itself. In user mode that is never a kernel address (see `cpu::init`), in the kernel always.
// - `trap_restore`, just before `iretq` to user mode.
global_asm!(
    r#"
    .macro SAVE_REGS
        push rdi
        push rsi
        push rdx
        push rcx
        push rax
        push r8
        push r9
        push r10
        push r11
        push rbx
        push rbp
        push r12
        push r13
        push r14
        push r15
    .endm
    .macro RESTORE_REGS
        pop r15
        pop r14
        pop r13
        pop r12
        pop rbp
        pop rbx
        pop r11
        pop r10
        pop r9
        pop r8
        pop rax
        pop rcx
        pop rdx
        pop rsi
        pop rdi
        add rsp, 24
    .endm

    .section .text.trap, "ax"
    .altmacro
    .macro STUB vec
        .align 16
    stub_\vec:
        .byte 0x0f, 0x1f, 0x00      /* a nop of the length of `clac`, which `init_stubs` puts here */
        .if (\vec == 8) || ((\vec >= 10) && (\vec <= 14)) || (\vec == 17) || (\vec == 21) || (\vec == 29) || (\vec == 30)
        .else
            push 0
        .endif
        push \vec
        .if (\vec == 2) || (\vec == 8) || (\vec == 18)
            jmp trap_paranoid
        .else
            jmp trap_common
        .endif
    .endm
    .set v, 0
    .rept 256
        STUB %v
        .set v, v + 1
    .endr

    .align 16
trap_common:
    push -1
    SAVE_REGS
    test byte ptr [rsp + {cs}], 3
    jnz 2f
    lea rax, [rip + trap_iretq]
    cmp [rsp + {rip}], rax
    jne 3f
2:
    swapgs
3:
    /* The CPU clears IF, TF and NT but lets the user's DF and AC through. AC would switch SMAP off. */
    push 2
    popfq
    xor ebp, ebp
    mov rdi, rsp
    mov rbx, rsp
    and rsp, -16
    call {trap}
    mov rsp, rbx

    /* rsp points to a TrapFrame */
trap_restore:
    RESTORE_REGS
    test byte ptr [rsp + 8], 3
    jz trap_iretq_kernel
    swapgs
    .global trap_iretq
trap_iretq:
    iretq
trap_iretq_kernel:
    iretq

    /* Double faults, NMIs and machine checks, each on a stack of its own. */
    .align 16
trap_paranoid:
    push -1
    SAVE_REGS
    push 2
    popfq
    xor ebp, ebp
    xor r12d, r12d
    mov ecx, {msr_gs_base}
    rdmsr
    test edx, edx
    js 2f
    swapgs
    inc r12d
2:
    mov rdi, rsp
    mov rbx, rsp
    and rsp, -16
    call {trap}
    mov rsp, rbx
    test r12d, r12d
    jz 3f
    swapgs
3:
    RESTORE_REGS
    iretq

    .align 16
    .global syscall_entry
syscall_entry:
    swapgs
    mov gs:[16], rsp
    mov rsp, gs:[8]
    push {user_ss}
    push qword ptr gs:[16]
    push r11
    push {user_cs}
    push rcx
    push 0
    push {vec_syscall}
    push rax
    SAVE_REGS
    cld
    xor ebp, ebp
    mov rdi, rsp
    mov rbx, rsp
    and rsp, -16
    call {syscall}
    mov rsp, rbx
    jmp trap_restore

    /* fn(rdi: *const TrapFrame) -> ! */
    .global resume_user
resume_user:
    mov rsp, rdi
    jmp trap_restore

    .section .data.rel.ro.trap, "aw"    /* addresses, which `boot::slide` changes */
    .align 8
    .global trap_stubs
trap_stubs:
    .macro STUB_ADDR vec
        .quad stub_\vec
    .endm
    .set v, 0
    .rept 256
        STUB_ADDR %v
        .set v, v + 1
    .endr
    .noaltmacro
    .text
    "#,
    trap = sym trap_entry,
    syscall = sym syscall_rust,
    rip = const offset_of!(TrapFrame, rip),
    cs = const offset_of!(TrapFrame, cs),
    msr_gs_base = const cpu::MSR_GS_BASE,
    user_ss = const USER_DS as u64,
    user_cs = const USER_CS as u64,
    vec_syscall = const VEC_SYSCALL,
);

unsafe extern "C" {
    fn syscall_entry();
    static trap_iretq: u8;
    fn resume_user(tf: *const TrapFrame) -> !;
}

#[cfg(not(feature = "selftest"))]
mod program {
    pub use crate::proc::{return_to_user, user_trap as trap};
    pub use crate::syscall::dispatch as system_call;
}

/// The selftest runs programs on tasks without a process and wants to know what happens to them.
#[cfg(feature = "selftest")]
mod program {
    use super::TrapFrame;
    use crate::selftest::user;
    use crate::{proc, sched, syscall};

    pub fn system_call(tf: &mut TrapFrame) {
        // Not in the `match` itself: that would hold the task until the program returns.
        let plain = sched::current().is_kernel();
        match plain {
            true => user::trap(tf, super::VEC_SYSCALL, 0, 0),
            false => syscall::dispatch(tf),
        }
    }
    pub fn trap(tf: &mut TrapFrame, vec: u64, err: u64, cr2: u64) {
        let plain = sched::current().is_kernel();
        match plain {
            true => user::trap(tf, vec, err, cr2),
            false => proc::user_trap(tf, vec, err, cr2),
        }
    }
    pub fn return_to_user(tf: &mut TrapFrame) {
        let plain = sched::current().is_kernel();
        match plain {
            true => user::return_to_user(tf),
            false => proc::return_to_user(tf),
        }
    }
}

/// The CPU lets the user's AC through when it enters the kernel, and AC would switch SMAP off. `trap_common`
/// clears it with all other flags, but that takes a few instructions. With SMAP, there is one that does
/// nothing else, and it comes first. To be called while the kernel's code can still be written to.
pub fn init_stubs() {
    if !cpu::has_smap() {
        return; // the instruction does not exist either
    }
    unsafe extern "C" {
        static trap_stubs: [*mut [u8; 3]; 256];
    }
    // SAFETY: each stub begins with three bytes that are kept for this, and none is running.
    unsafe {
        for stub in trap_stubs {
            assert!(stub.read_unaligned() == [0x0f, 0x1f, 0x00], "a trap stub does not begin with the nop");
            stub.write_unaligned([0x0f, 0x01, 0xca]);
        }
        cpu::serialize();
    }
}

/// Where `syscall` leads. Every processor needs it.
pub fn init() {
    // SAFETY: the entry point is ours. SFMASK clears IF, DF, TF, AC and NT on entry.
    unsafe {
        cpu::wrmsr(cpu::MSR_LSTAR, syscall_entry as *const () as u64);
        cpu::wrmsr(cpu::MSR_STAR, (super::desc::KERNEL_CS as u64) << 32);
        cpu::wrmsr(cpu::MSR_SFMASK, 0x4_4700);
    }
}

extern "C" fn syscall_rust(tf: &mut TrapFrame) {
    sched::account_user_to_kernel();
    program::system_call(tf);
    leave(tf);
}

/// The last stop before user mode, for every way there.
fn leave(tf: &mut TrapFrame) {
    if sched::need_resched() {
        sched::yield_now();
    }
    program::return_to_user(tf);
    // A signal frame may name any address. If it is not canonical, the CPU would raise the fault
    // at our `iretq` (or not, depending on the CPU), so the program gets it here.
    while tf.rip.wrapping_add(1 << 47) >> 48 != 0 {
        tf.orig_rax = u64::MAX;
        program::trap(tf, GP, 0, 0);
        program::return_to_user(tf);
    }
    tf.sanitize();
    sched::account_kernel_to_user();
    // The last thing, and nothing sleeps from here to `iretq`: whatever comes later arrives as an
    // interrupt the moment user mode is reached.
    crate::mm::tlb::service();
}

/// Starts or resumes user code from an arbitrary place on the kernel stack.
pub fn enter_user(tf: &mut TrapFrame) -> ! {
    leave(tf);
    enter_unchecked(tf)
}

pub(crate) fn enter_unchecked(tf: &mut TrapFrame) -> ! {
    // SAFETY: a complete, sanitized user frame; the kernel stack below it is no longer needed.
    unsafe { resume_user(tf) }
}

extern "C" fn trap_entry(tf: &mut TrapFrame) {
    let vec = tf.vec;
    if vec == 2 {
        // On its own stack and maybe in the middle of anything: look, and leave at once.
        return nmi(tf);
    }
    if vec == apic::TLB as u64 {
        // Somebody spins until this is done, so nothing else happens on the way.
        apic::eoi();
        return crate::mm::tlb::service();
    }
    if tf.from_user() {
        sched::account_user_to_kernel();
        match vec {
            8 | 18 => fatal(tf, 0),
            0..=31 => {
                let cr2 = if vec == PF { cpu::read_cr2() } else { 0 };
                if vec == PF && tf.err & 8 != 0 {
                    fatal(tf, cr2); // reserved bit set in a page table: ours, not the program's
                }
                program::trap(tf, vec, tf.err, cr2);
            }
            _ => interrupt(vec as u8),
        }
        leave(tf);
    } else {
        match vec {
            // `leave` makes sure that the iretq to user mode does not fault. Should it do so all
            // the same, it is the program that has to go, not the kernel.
            12 | 13 if tf.rip == &raw const trap_iretq as u64 => bad_iretq(tf),
            0..=31 => fatal(tf, if vec == PF { cpu::read_cr2() } else { 0 }),
            _ => interrupt(vec as u8),
        }
    }
}

/// Handlers are not bound by rules for the task that they interrupt, but must not break them for it either.
struct InInterrupt;

impl InInterrupt {
    fn enter() -> InInterrupt {
        cpu().in_interrupt.store(true, Relaxed);
        InInterrupt
    }
}

impl Drop for InInterrupt {
    fn drop(&mut self) {
        cpu().in_interrupt.store(false, Relaxed);
    }
}

pub fn in_interrupt() -> bool {
    cpu().in_interrupt.load(Relaxed)
}

fn interrupt(vec: u8) {
    const FIRST: u8 = irq::BASE;
    const LAST: u8 = irq::BASE + 15;
    let _inside = InInterrupt::enter();
    match vec {
        FIRST..=LAST => irq::handle(vec - irq::BASE),
        apic::TIMER => {
            apic::eoi();
            sched::count_interrupt();
            sched::on_tick(super::now_ns());
        }
        apic::RESCHEDULE => {
            apic::eoi();
            sched::count_interrupt();
        }
        apic::SPURIOUS => {} // not a real one, so nothing to acknowledge
        _ => {
            apic::eoi();
            kprintln!("stray interrupt {vec}");
        }
    }
}

/// Memory and bus errors come as NMIs, and the reason is in port 0x61. A processor that dies stops
/// the others this way, too. The rest means nothing to us.
///
/// This may be in the middle of anything: no locks, no log, no exceptions (their `iretq` would let
/// the next NMI in, on the same stack).
fn nmi(tf: &TrapFrame) {
    if smp::must_stop() {
        smp::stopped();
    }
    // SAFETY: reading the port changes nothing.
    let reason = unsafe { super::io::inb(0x61) } & 0xc0;
    if reason != 0 {
        fatal(tf, 0);
    }
    super::uart::print_unlogged(format_args!("NMI without a reason at {:#x}\n", tf.rip));
}

/// `tf` holds the user's general registers (already restored when iretq faulted) and its rsp
/// points to the five words iretq wanted.
fn bad_iretq(tf: &TrapFrame) -> ! {
    // SAFETY: the interrupted code was `iretq` on this very stack.
    let frame = unsafe { *(tf.rsp as *const [u64; 5]) };
    let mut user = tf.clone();
    [user.rip, user.cs, user.rflags, user.rsp, user.ss] = frame;
    user.orig_rax = u64::MAX;
    sched::account_user_to_kernel();
    program::trap(&mut user, 13, 0, 0);
    enter_user(&mut user)
}

fn fatal(tf: &TrapFrame, cr2: u64) -> ! {
    const NAMES: [&str; 22] = [
        "divide error", "debug", "NMI", "breakpoint", "overflow", "bound range", "invalid opcode",
        "device not available", "double fault", "coprocessor overrun", "invalid TSS", "segment not present",
        "stack fault", "general protection fault", "page fault", "reserved", "x87 error", "alignment check",
        "machine check", "SIMD error", "virtualization", "control protection",
    ];
    let name = NAMES.get(tf.vec as usize).unwrap_or(&"exception");
    crate::panic::die(format_args!("{name} (err {:#x}, cr2 {cr2:#x})", tf.err), Some(tf))
}

// The assembly above relies on this layout.
const _: () = {
    assert!(offset_of!(TrapFrame, rdi) == 14 * 8);
    assert!(offset_of!(TrapFrame, orig_rax) == 15 * 8);
    assert!(offset_of!(TrapFrame, rip) == 18 * 8);
    assert!(size_of::<TrapFrame>() == 23 * 8);
};

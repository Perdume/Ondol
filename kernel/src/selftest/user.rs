//! Tests of the border to user mode, with a few instructions of assembly as the programs.
//!
//! The programs run on tasks without a process, and `trap.rs` sends what happens to them here.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::arch::{asm, global_asm};

use super::MS;
use crate::arch::cpu::{Fpu, RFLAGS_IF};
use crate::arch::{TrapFrame, now_ns, trap};
use crate::mm::PAGE;
use crate::mm::space::{Limits, Space};
use crate::mm::vma::{Backing, MapFlags, Prot};
use crate::sched;
use crate::sync::{KCell, WaitQueue};

const CODE: u64 = 0x40_0000;
const DATA: u64 = 0x50_0000;
const READ_ONLY: u64 = 0x60_0000;
const STACK_TOP: u64 = DATA + 0x4000;

const AC: u64 = 1 << 18;
const NT: u64 = 1 << 14;
const DF: u64 = 1 << 10;
const TF: u64 = 1 << 8;
const CF: u64 = 1;

const BP: u64 = 3;
const SS: u64 = 12;
const GP: u64 = 13;
const PF: u64 = 14;
const SYSCALL: u64 = 256;

/// One trap of a program, and the flags the kernel ran with when it got here.
struct Seen {
    vec: u64,
    err: u64,
    cr2: u64,
    tf: TrapFrame,
    kernel_flags: u64,
}

static SEEN: KCell<Vec<Seen>> = KCell::new(Vec::new());
static OVER: WaitQueue = WaitQueue::new();

/// A program goes on after a system call other than 0, and after anything else while its rbx
/// counts down. Then it is over.
pub fn trap(tf: &mut TrapFrame, vec: u64, err: u64, cr2: u64) {
    let kernel_flags: u64;
    // SAFETY: reads the flags.
    unsafe { asm!("pushfq", "pop {}", out(reg) kernel_flags) };
    SEEN.with(|s| s.push(Seen { vec, err, cr2, tf: tf.clone(), kernel_flags }));
    if vec == SYSCALL && tf.orig_rax != 0 {
        tf.rax = tf.orig_rax + 1;
        return;
    }
    if vec != SYSCALL && tf.rbx != 0 {
        tf.rbx -= 1;
        return;
    }
    OVER.wake_all();
    sched::exit_current()
}

macro_rules! programs {
    ($($name:ident: $($line:literal),+;)*) => {
        unsafe extern "C" {
            $(static $name: [u8; 0];)*
            static selftest_programs_end: [u8; 0];
        }
        global_asm!(
            ".section .rodata.selftest, \"a\"",
            $(concat!(".global ", stringify!($name)), concat!(stringify!($name), ":"), $($line,)+ "ud2",)*
            ".global selftest_programs_end", "selftest_programs_end:", ".text",
        );
    };
}

programs! {
    p_done: "xor eax, eax", "syscall";
    p_div: "xor ecx, ecx", "div ecx";
    p_ud: "ud2";
    p_cli: "cli";
    p_hlt: "hlt";
    p_out: "out 0x80, al";
    p_cr3: "mov rax, cr3";
    p_wrmsr: "wrmsr";
    p_int3: "nop", "int3";
    p_int80: "int 0x80";
    p_int32: "int 0x20";
    p_int8: "int 8";
    p_int2: "int 2";
    p_ldt: "mov eax, 7", "mov ds, eax";
    p_call_gate: "mov eax, 0x43", "mov ds, eax";
    p_kernel_ds: "mov eax, 0x18", "mov ss, eax";
    p_step: "pushfq", "or qword ptr [rsp], 0x100", "popfq", "nop", "nop";
    p_step_syscall: "pushfq", "or qword ptr [rsp], 0x100", "popfq", "mov eax, 5", "syscall", "nop", "nop";
    p_read: "mov rax, [rdi]";
    p_write: "mov [rdi], rax";
    p_jump: "jmp rdi";
    p_rbp: "mov rbp, rdi", "mov rax, [rbp]";
    p_rsp: "mov rsp, rdi", "push rax";
    p_rsp_syscall: "mov rsp, rdi", "mov eax, 9", "syscall", "xor eax, eax", "syscall";
    p_sysenter: "sysenter";
    p_xgetbv: "xor ecx, ecx", "xgetbv", "mov esi, eax", "xor eax, eax", "syscall";
    p_xsetbv: "xsetbv";
    p_flags: "push rdi", "popfq", "int3", "mov eax, 7", "syscall", "pushfq", "pop rsi", "int3";
    p_iopl: "push 0x3202", "popfq", "pushfq", "pop rsi", "cli";
    // Every register keeps its value across traps, system calls and other programs' turns.
    p_regs:
        "mov eax, 0xa1", "mov ecx, 0xa2", "mov edx, 0xa3", "mov esi, 0xa4", "mov ebp, 0xa5",
        "mov r8d, 0xa6", "mov r9d, 0xa7", "mov r10d, 0xa8", "mov r11d, 0xa9", "mov r12d, 0xaa",
        "mov r13d, 0xab", "mov r14d, 0xac", "mov r15d, 0xad",
        "2:", "dec rdi", "jnz 2b", "int3",
        "mov eax, 0x55", "syscall", "int3", "int3";
    // Counts at [rdi] until the end of time.
    p_count: "2:", "inc qword ptr [rdi]", "jmp 2b";
    // Counts at [rdi] up to rsi, then divides by zero.
    p_count_die: "2:", "inc qword ptr [rdi]", "cmp [rdi], rsi", "jb 2b", "xor ecx, ecx", "div ecx";
}

fn space() -> Arc<Space> {
    let s = Space::new(Limits::DEFAULT).unwrap();
    // SAFETY: between the two labels lie the programs, in read-only data.
    let code = unsafe {
        let (from, to) = (p_done.as_ptr(), selftest_programs_end.as_ptr());
        core::slice::from_raw_parts(from, to.offset_from(from) as usize)
    };
    assert!(code.len() <= PAGE);
    let map = |va, len, prot| assert!(s.map(va, len, prot, MapFlags::FIXED | MapFlags::POPULATE, Backing::Anon) == Ok(va));
    map(CODE, PAGE as u64, Prot::RW);
    s.copy_out(CODE, code).unwrap();
    s.protect(CODE, PAGE as u64, Prot::R | Prot::X).unwrap();
    map(DATA, STACK_TOP - DATA, Prot::RW);
    map(READ_ONLY, PAGE as u64, Prot::R);
    s
}

/// Where a program lies in its page.
macro_rules! offset {
    ($name:ident) => {
        // SAFETY: only the addresses are used.
        unsafe { $name.as_ptr() as u64 - p_done.as_ptr() as u64 }
    };
}

/// Registers to start a program with.
macro_rules! frame {
    ($name:ident $(, $reg:ident = $v:expr)*) => {{
        #[allow(unused_mut)]
        let mut tf = TrapFrame::new_user(CODE + offset!($name), STACK_TOP);
        $(tf.$reg = $v;)*
        tf
    }};
}

/// Runs a program to its end and returns everything it trapped on.
fn play(tf: &TrapFrame) -> Vec<Seen> {
    assert!(SEEN.with(|s| s.is_empty()));
    sched::spawn_user(space(), tf);
    let end = now_ns() + 5000 * MS;
    super::doze(&OVER, Some(end));
    assert!(now_ns() < end, "the program at {:#x} does not end", tf.rip);
    SEEN.with(core::mem::take)
}

macro_rules! run {
    ($name:ident $(, $reg:ident = $v:expr)*) => {
        play(&frame!($name $(, $reg = $v)*))
    };
}

/// The last trap of a program: vector, error code, and where, from the start of the program.
macro_rules! expect {
    ($name:ident $(, $reg:ident = $v:expr)* => $vec:expr, $err:expr, $at:expr) => {{
        let seen = run!($name $(, $reg = $v)*);
        let s = seen.last().unwrap();
        let at = s.tf.rip.wrapping_sub(CODE + offset!($name));
        assert!((s.vec, s.err, at) == ($vec, $err, $at), "{}: vector {} err {:#x} at +{at:#x}, cr2 {:#x}",
            stringify!($name), s.vec, s.err, s.cr2);
        seen
    }};
}

/// What the program may not do, and how the CPU says so.
pub fn exceptions() {
    expect!(p_done => SYSCALL, 0, 4);
    expect!(p_div => 0, 0, 2);
    expect!(p_ud => 6, 0, 0);
    expect!(p_cli => GP, 0, 0);
    expect!(p_hlt => GP, 0, 0);
    expect!(p_out => GP, 0, 0);
    expect!(p_cr3 => GP, 0, 0);
    expect!(p_wrmsr => GP, 0, 0);
    expect!(p_int3 => BP, 0, 2);
    // Only 3 and 4 may be raised by software; the error code names the gate.
    expect!(p_int80 => GP, 0x80 * 8 + 2, 0);
    expect!(p_int32 => GP, 0x20 * 8 + 2, 0);
    expect!(p_int8 => GP, 8 * 8 + 2, 0);
    expect!(p_int2 => GP, 2 * 8 + 2, 0);
    // There is no local descriptor table, and the TSS and kernel segments are out of reach.
    expect!(p_ldt => GP, 4, 5);
    expect!(p_call_gate => GP, 0x40, 5);
    expect!(p_kernel_ds => GP, 0x18, 5);
    // Invalid in long mode for AMD, without a target for Intel.
    assert!([6, GP].contains(&run!(p_sysenter)[0].vec));
    // Programs may ask which registers the kernel keeps for them, but not change that.
    if Fpu::is_extended() {
        let parts = expect!(p_xgetbv => SYSCALL, 0, 11)[0].tf.rsi;
        assert!(parts & !(Fpu::PARTS as u64) == 0 && parts & 3 == 3, "XCR0 is {parts:#x}");
        expect!(p_xsetbv => GP, 0, 0);
    } else {
        expect!(p_xgetbv => 6, 0, 2);
        expect!(p_xsetbv => 6, 0, 0);
    }
}

pub fn bad_addresses() {
    const KERNEL: u64 = 0xffff_ffff_8020_0000;
    const DIRECT: u64 = 0xffff_8000_0020_0000;
    const HOLE: u64 = 0x1234_5678_0000_0000;
    // Error code bits: 1 present, 2 write, 4 user, 16 instruction.
    let fault = |s: Vec<Seen>, va: u64| assert!(s[0].cr2 == va);
    fault(expect!(p_read, rdi = 0 => PF, 4, 0), 0);
    fault(expect!(p_read, rdi = KERNEL => PF, 5, 0), KERNEL);
    fault(expect!(p_read, rdi = DIRECT => PF, 5, 0), DIRECT);
    fault(expect!(p_write, rdi = KERNEL => PF, 7, 0), KERNEL);
    fault(expect!(p_write, rdi = READ_ONLY + 8 => PF, 7, 0), READ_ONLY + 8);
    fault(expect!(p_write, rdi = CODE => PF, 7, 0), CODE);
    // Not a canonical address: #GP, or #SS through the stack registers, on a real CPU. QEMU's
    // translator makes it a page fault, so the rest of the kernel has to cope with both.
    let hole = |s: Vec<Seen>, vec| {
        assert!((s[0].vec, s[0].err) == (vec, 0) || (s[0].vec, s[0].cr2) == (PF, HOLE), "vector {}", s[0].vec);
        s[0].tf.rip
    };
    assert!(hole(run!(p_read, rdi = HOLE), GP) == CODE + offset!(p_read));
    assert!(hole(run!(p_rbp, rdi = HOLE), SS) == CODE + offset!(p_rbp) + 3);
    let s = run!(p_rsp, rdi = HOLE);
    assert!((s[0].vec, s[0].err) == (SS, 0) || s[0].vec == PF && s[0].cr2 == HOLE - 8);
    assert!(hole(run!(p_jump, rdi = HOLE), GP) != 0);
    for (to, err) in [(DATA, 0x15), (KERNEL, 0x15), (0x7000_0000, 0x14)] {
        let s = run!(p_jump, rdi = to);
        assert!((s[0].vec, s[0].err, s[0].cr2, s[0].tf.rip) == (PF, err, to, to), "jump to {to:#x}: {:#x}", s[0].err);
    }
    // The CPU does not care where rsp points until somebody uses it.
    let s = run!(p_rsp_syscall, rdi = HOLE);
    assert!(s.len() == 2 && s[0].tf.rsp == HOLE && s[1].tf.rsp == HOLE);
}

/// Registers that no instruction of the program could have set, as a signal frame might hold.
pub fn bad_frames() {
    const HOLES: [u64; 3] = [1 << 47, 0x1234_5678_0000_0000, 0xffff_7fff_ffff_ffff];
    for rip in HOLES {
        let s = run!(p_done, rip = rip);
        assert!(s.len() == 1 && (s[0].vec, s[0].err, s[0].tf.rip) == (GP, 0, rip), "rip {rip:#x}: vector {}", s[0].vec);
        assert!(s[0].tf.from_user() && s[0].tf.rsp == STACK_TOP);
        // The handler "returns" there again and again; the kernel stack must not grow.
        let s = run!(p_done, rip = rip, rbx = 500);
        assert!(s.len() == 501 && s.iter().all(|s| (s.vec, s.tf.rip) == (GP, rip)));
    }
    expect!(p_done, rsp = HOLES[1] => SYSCALL, 0, 4);
    expect!(p_done, cs = 0x10, ss = 0x18 => SYSCALL, 0, 4);
    expect!(p_done, cs = 0xffff, ss = 0 => SYSCALL, 0, 4);
    let s = expect!(p_cli, rflags = !0 & !TF => GP, 0, 0);
    assert!(s[0].tf.rflags & (3 << 12 | RFLAGS_IF) == RFLAGS_IF, "I/O privilege for everybody");
    let s = expect!(p_iopl => GP, 0, 8);
    assert!(s[0].tf.rsi & (3 << 12 | RFLAGS_IF) == RFLAGS_IF);
}

/// If the way out faults after all, it is the program's fault.
pub fn failed_return() {
    fn leave() -> ! {
        let mut tf = frame!(p_done, r12 = 0x1234, rax = 0x5678, cs = 0x43);
        trap::enter_unchecked(&mut tf)
    }
    sched::spawn_kernel(leave);
    super::doze(&OVER, Some(now_ns() + 1000 * MS));
    let s = SEEN.with(core::mem::take);
    assert!(s.len() == 1 && s[0].vec == GP && s[0].tf.rip == CODE);
    assert!((s[0].tf.rsp, s[0].tf.r12, s[0].tf.rax) == (STACK_TOP, 0x1234, 0x5678));
}

/// The program's flags stay its own: they neither get lost nor reach the kernel.
pub fn flags() {
    for f in [0, CF | DF, NT, AC, AC | NT | DF | CF] {
        let s = run!(p_flags, rdi = f | RFLAGS_IF, rbx = 1);
        assert!(s.iter().map(|s| s.vec).eq([BP, SYSCALL, BP]), "flags {f:#x}: vectors {:?}", s.iter().map(|s| s.vec).collect::<Vec<_>>());
        for s in &s {
            assert!(s.kernel_flags & (AC | NT | DF | TF | RFLAGS_IF) == 0, "vector {}: kernel runs with flags {:#x}", s.vec, s.kernel_flags);
        }
        let keep = AC | DF | CF;
        assert!(s[0].tf.rflags & keep == f & keep && s[2].tf.rsi & keep == f & keep);
    }
    // Single steps come after each instruction of the program and never inside the kernel.
    let s = expect!(p_step, rbx = 1 => 1, 0, 12);
    assert!(s.len() == 2);
    let s = run!(p_step_syscall, rbx = 2);
    assert!(s.iter().map(|s| s.vec).eq([1, SYSCALL, 1, 1]), "{:?}", s.iter().map(|s| s.vec).collect::<Vec<_>>());
}

pub fn registers() {
    // A rival takes the CPU away again and again while the first loop runs.
    sched::spawn_user(space(), &frame!(p_count_die, rdi = DATA, rsi = 3_000_000));
    let mut s = run!(p_regs, rdi = 20_000_000, rbx = 2);
    while !s.iter().any(|s| s.vec == 0) || s.len() < 5 {
        super::doze(&OVER, Some(now_ns() + 3000 * MS));
        s.extend(SEEN.with(core::mem::take));
        assert!(s.len() <= 5);
    }
    s.retain(|s| s.vec != 0);
    let all = |t: &TrapFrame| {
        [t.rax, t.rcx, t.rdx, t.rsi, t.rbp, t.r8, t.r9, t.r10, t.r11, t.r12, t.r13, t.r14, t.r15, t.rdi, t.rsp]
    };
    let mut want = [0; 15];
    want[..13].copy_from_slice(&core::array::from_fn::<u64, 13, _>(|i| 0xa1 + i as u64));
    want[14] = STACK_TOP;
    assert!(s[0].vec == BP && all(&s[0].tf) == want, "{:x?}", all(&s[0].tf));
    // `syscall` itself leaves the return address in rcx and the flags in r11.
    assert!(s[1].vec == SYSCALL && s[1].tf.orig_rax == 0x55);
    (want[0], want[1], want[8]) = (0x56, s[1].tf.rip, s[1].tf.rflags);
    assert!(s[2].vec == BP && all(&s[2].tf) == want, "{:x?}", all(&s[2].tf));
    assert!(all(&s[3].tf) == want);
}

/// A program that has had the CPU to itself for a while gets its share as soon as another starts.
pub fn preemption() {
    let count = |s: &Space| s.get::<u64>(DATA).unwrap();
    let tf = frame!(p_count, rdi = DATA);
    let (old, young) = (space(), space());
    let a = sched::spawn_user(old.clone(), &tf);
    sched::sleep_until(now_ns() + 400 * MS);
    let alone = count(&old);
    let b = sched::spawn_user(young.clone(), &tf);
    sched::sleep_until(now_ns() + 200 * MS);
    let (x, y) = (count(&old) - alone, count(&young));
    KILL.set(true);
    while a.state() != sched::State::Dead || b.state() != sched::State::Dead {
        sched::sleep_until(now_ns() + 10 * MS);
    }
    KILL.set(false);
    assert!(alone > 1000 && x > y / 3 && y > x / 3, "the old one got {x}, the young one {y}");
}

/// Programs on their way back to user mode end while this is set.
static KILL: KCell<bool> = KCell::new(false);

pub fn return_to_user(_tf: &mut TrapFrame) {
    if KILL.get() {
        sched::exit_current()
    }
}

/// Tasks that die right after they were preempted, over and over, on the same few stacks.
pub fn quick_deaths() {
    let mut left = 300;
    let mut alive: Vec<Arc<sched::Task>> = Vec::new();
    while left > 0 || !alive.is_empty() {
        while alive.len() < 6 && left > 0 {
            alive.push(sched::spawn_user(space(), &frame!(p_count_die, rdi = DATA, rsi = 1 + left % 7 * 5000)));
            left -= 1;
        }
        super::doze(&OVER, Some(now_ns() + 10 * MS));
        alive.retain(|t| t.state() != sched::State::Dead);
    }
    let s = SEEN.with(core::mem::take);
    assert!(s.len() == 300 && s.iter().all(|s| s.vec == 0 && s.tf.rcx == 0));
}

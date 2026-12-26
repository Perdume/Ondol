//! Runs the same random instructions on the real processor and in the engine, and compares what they leave.

use crate::board::{Board, Parts};
use crate::boot::Boot;
use crate::cpu::*;
use crate::decode::{Act, Inst, Kind, Seg, decode};
use crate::state::State;
use crate::vm::{Memory, Vm};
use crate::{End, Remote};
use core::arch::{asm, global_asm};
use std::sync::{Arc, Mutex, Once};

const MEMORY: usize = 64 << 20;
/// Everything lies at the same addresses in this process and in the guest.
const BASE: usize = 16 << 20;
const DRIVER: usize = BASE + 0x1000;
const CASES: usize = BASE + 0x10_0000;
const CASE: usize = 1024;
const CODE_LEN: usize = 256;
const WINDOW: usize = 512;
const COUNT: usize = 16384;
const CODE: usize = CASES + COUNT * CASE;
/// Every eighth lies on two pages.
const DATA: usize = CODE + COUNT * CODE_LEN + 4096 - 256;
const END: usize = DATA + COUNT * WINDOW + 4096;

// In a case: what the registers are before and after. RAX to R15, flags, XMM0 to XMM15.
const AFTER: usize = 400;
const FLAGS: usize = 128;
const FAULT: usize = 800;

// The driver finds its variables at BASE: the case, its code, the end, the stack, the way back, two for itself, and
// whether this is the guest.
global_asm!(
    ".global engine_test_driver, engine_test_back, engine_test_recover, engine_test_driver_end",
    ".global engine_test_handlers",
    "engine_test_driver:",
    "push rbx", "push rbp", "push r12", "push r13", "push r14", "push r15",
    "mov [{base} + 40], rsp",
    "fninit",
    "push 0x1f80", "ldmxcsr [rsp]", "pop rax",
    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7",
    "pxor mm\\n, mm\\n",
    ".endr",
    "emms",
    "2:",
    "mov rax, [{base}]",
    "cmp rax, [{base} + 16]",
    "je 9f",
    "mov rsp, [{base} + 24]",
    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
    "movups xmm\\n, [rax + 136 + 16 * \\n]",
    ".endr",
    "push qword ptr [rax + 128]",
    "popfq",
    "mov rcx, [rax + 8]", "mov rdx, [rax + 16]", "mov rbx, [rax + 24]", "mov rsp, [rax + 32]",
    "mov rbp, [rax + 40]", "mov rsi, [rax + 48]", "mov rdi, [rax + 56]", "mov r8, [rax + 64]",
    "mov r9, [rax + 72]", "mov r10, [rax + 80]", "mov r11, [rax + 88]", "mov r12, [rax + 96]",
    "mov r13, [rax + 104]", "mov r14, [rax + 112]", "mov r15, [rax + 120]", "mov rax, [rax]",
    "jmp qword ptr [{base} + 8]",
    "engine_test_back:",
    "mov [{base} + 48], rax",
    "mov rax, [{base}]",
    "mov [rax + 408], rcx", "mov [rax + 416], rdx", "mov [rax + 424], rbx", "mov [rax + 432], rsp",
    "mov [rax + 440], rbp", "mov [rax + 448], rsi", "mov [rax + 456], rdi", "mov [rax + 464], r8",
    "mov [rax + 472], r9", "mov [rax + 480], r10", "mov [rax + 488], r11", "mov [rax + 496], r12",
    "mov [rax + 504], r13", "mov [rax + 512], r14", "mov [rax + 520], r15",
    "mov rsp, [{base} + 24]",
    "pushfq",
    "pop qword ptr [rax + 528]",
    "mov rcx, [{base} + 48]",
    "mov [rax + 400], rcx",
    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
    "movups [rax + 536 + 16 * \\n], xmm\\n",
    ".endr",
    "3:",
    "cld",
    "add qword ptr [{base}], {case}",
    "add qword ptr [{base} + 8], {code}",
    "jmp 2b",
    // RCX has the number of the exception.
    "engine_test_recover:",
    "mov rsp, [{base} + 24]",
    "mov rax, [{base}]",
    "mov [rax + {fault}], rcx",
    "jmp 3b",
    "9:",
    "mov rsp, [{base} + 40]",
    "cmp qword ptr [{base} + 56], 0",
    "jne 4f",
    "pop r15", "pop r14", "pop r13", "pop r12", "pop rbp", "pop rbx",
    "ret",
    "4:",
    "mov edx, 0x604",
    "mov eax, 0x2000",
    "out dx, ax",
    "5: jmp 5b",
    ".balign 16",
    "engine_test_handlers:",
    ".set v, 0",
    ".rept 32",
    ".balign 16",
    "mov ecx, v",
    "jmp engine_test_recover",
    ".set v, v + 1",
    ".endr",
    "engine_test_driver_end:",
    base = const BASE,
    case = const CASE,
    code = const CODE_LEN,
    fault = const FAULT,
);

unsafe extern "C" {
    static engine_test_driver: u8;
    static engine_test_back: u8;
    static engine_test_recover: u8;
    static engine_test_handlers: u8;
    static engine_test_driver_end: u8;
    fn mmap(at: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
    fn sigaction(n: i32, new: *const Action, old: *mut Action) -> i32;
    fn sigaltstack(new: *const Stack, old: *mut Stack) -> i32;
}

#[repr(C)]
struct Action {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}

#[repr(C)]
struct Stack {
    at: *mut u8,
    flags: i32,
    len: usize,
}

fn place(label: *const u8) -> usize {
    label as usize - &raw const engine_test_driver as usize + DRIVER
}

/// A fault in the test: goes on at `recover`, as the guest does.
extern "C" fn on_signal(n: i32, _: *const u8, context: *mut u64) {
    // SAFETY: the registers in `ucontext_t` of x86-64 Linux begin at byte 40: R8 is the first, RCX the 15th, RIP the 17th.
    unsafe {
        let regs = context.add(5);
        let at = *regs.add(16) as usize;
        if !(CODE..CODE + COUNT * CODE_LEN).contains(&at) {
            std::process::abort();
        }
        *regs.add(14) = match n {
            4 => 6,
            8 => 0,
            _ => 13,
        };
        *regs.add(16) = place(&raw const engine_test_recover) as u64;
        *regs.add(17) &= !(1 << 10);
    }
}

/// Memory of this process at the addresses of the guest. One test at a time uses it.
fn native() -> *mut u8 {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: nothing is there yet, or this fails.
        let p = unsafe { mmap(BASE as *mut u8, END - BASE, 7, 0x10_0022, -1, 0) };
        assert_eq!(p as usize, BASE);
        for n in [4, 5, 7, 8, 11] {
            let a = Action { handler: on_signal as extern "C" fn(i32, *const u8, *mut u64) as usize, mask: [0; 16], flags: 0x4800_0004, restorer: 0 };
            // SAFETY: laid out as glibc has it: SIGINFO, ONSTACK, NODEFER.
            assert_eq!(unsafe { sigaction(n, &a, core::ptr::null_mut()) }, 0);
        }
    });
    BASE as *mut u8
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 20) % n
    }
    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
    /// Numbers where something may go wrong.
    fn value(&mut self) -> u64 {
        match self.below(8) {
            0 => 0,
            1 => u64::MAX,
            2 => 1 << self.below(64),
            3 => (1u64 << self.below(64)).wrapping_sub(1),
            4 => self.below(256),
            5 => self.next() as i32 as u64,
            _ => self.next(),
        }
    }
}

/// Registers that lead to memory, and one that is a small index. No instruction may change them.
const BASES: [u8; 4] = [4, 5, 9, 14];
const INDEX: u8 = 13;

fn kept(r: u8) -> bool {
    BASES.contains(&r) || r == INDEX
}

/// Is this one that both sides can run and that touches only what it may?
fn fits(i: &Inst, bytes: &[u8]) -> bool {
    let info = i.info();
    let allowed = matches!(
        info.act,
        Act::Same | Act::Verbatim | Act::Nop | Act::Lea | Act::MovImm | Act::Bswap | Act::XchgAx | Act::Push | Act::PushImm | Act::PushRm
            | Act::Pop | Act::PopRm | Act::BitString | Act::CmpXchg16 | Act::Divide
    );
    if !allowed || i.seg != Seg::None {
        return false;
    }
    // By their nature different every time.
    // On the stack only whole words count here.
    if i.p66 && !i.w && matches!(info.act, Act::Push | Act::PushImm | Act::PushRm | Act::Pop | Act::PopRm) {
        return false;
    }
    // `lzcnt` is something else on processors that have it.
    if i.map == 1 && matches!(i.op, 0xbc | 0xbd) && bytes.contains(&0xf3) {
        return false;
    }
    if i.map == 1 && (i.op == 0x31 || i.op == 0xc7 && i.is_reg) {
        return false;
    }
    if !i.is_reg && i.has_modrm && info.act != Act::Lea {
        if i.base.is_none_or(|b| !BASES.contains(&b)) || i.index.is_some_and(|x| x.0 != INDEX || x.1 > 1) || i.short || !(-128..112).contains(&i.disp) {
            return false;
        }
        if info.act == Act::BitString && i.reg != INDEX {
            return false;
        }
    }
    if i.map == 1 && i.op == 0xf7 {
        return false; // writes to where RDI leads
    }
    let high = |k: Kind, r: u8| if k == Kind::General(1) && !i.has_rex { r & 3 } else { r };
    if matches!(info.reg, Kind::General(_)) && info.reg_use.writes() && kept(high(info.reg, i.reg)) {
        return false;
    }
    let rm_is_register = i.is_reg && info.rm != Kind::Other || matches!(info.act, Act::MovImm | Act::Bswap | Act::XchgAx | Act::Pop);
    if rm_is_register && (info.rm_use.writes() || !matches!(info.act, Act::Same | Act::Push | Act::PushRm)) && kept(i.rm) {
        return false;
    }
    if info.act == Act::Lea && kept(i.reg) {
        return false;
    }
    // `imul rm`, `mul`, `cmpxchg` and so on only change RAX and RDX, which is fine.
    true
}

fn random_instruction(r: &mut Random) -> Vec<u8> {
    loop {
        let mut b = Vec::new();
        match r.below(10) {
            0 | 1 => b.push(0x66),
            2 => b.push(0xf3),
            3 => b.push(0xf2),
            _ => {}
        }
        if r.one_in(30) {
            b.push(0xf0);
        }
        if r.one_in(20) {
            b.push(0x67);
        }
        if r.one_in(2) {
            b.push(0x40 | r.below(16) as u8);
        }
        match r.below(12) {
            0..=5 => {}
            6..=9 => b.push(0x0f),
            10 => b.extend([0x0f, 0x38]),
            _ => b.extend([0x0f, 0x3a]),
        }
        b.push(r.next() as u8);
        let rest: Vec<u8> = match r.below(3) {
            0 => vec![0xc0 | r.next() as u8],
            1 => {
                // [base + disp8] or [base + index * n + disp8]
                let base = [4u8, 5, 1, 6][r.below(4) as usize];
                let reg = (r.next() as u8 & 7) << 3;
                let disp = if r.one_in(2) { r.next() as u8 & 0xf0 } else { r.next() as u8 };
                if base == 4 || r.one_in(3) {
                    let index = if r.one_in(2) { 0x20 } else { 0x28 | (r.below(2) as u8) << 6 };
                    vec![0x44 | reg, index | base, disp]
                } else {
                    vec![0x40 | reg | base, disp]
                }
            }
            _ => vec![r.next() as u8],
        };
        b.extend(rest);
        b.extend(r.value().to_le_bytes());
        let Some(i) = decode(&b, 0) else { continue };
        if fits(&i, &b) {
            b.truncate(i.len as usize);
            if i.info().act == Act::Divide {
                b.extend([0x85, 0xc0]); // nobody knows what is in the flags
            }
            return b;
        }
    }
}

/// `mov r64, imm`
fn set(b: &mut Vec<u8>, reg: u8, v: u64) {
    b.extend([0x48 | reg >> 3, 0xb8 | reg & 7]);
    b.extend(v.to_le_bytes());
}

/// One or a few instructions that belong together.
fn random_step(r: &mut Random, window: usize) -> Vec<u8> {
    let mut b = Vec::new();
    match r.below(16) {
        0 => {
            // A string instruction, inside the window.
            set(&mut b, 6, (window + 40 + r.below(60) as usize) as u64);
            set(&mut b, 7, (window + 60 + r.below(60) as usize) as u64);
            b.push(0xb9);
            b.extend((r.below(6) as u32).to_le_bytes());
            let down = r.one_in(4);
            if down {
                b.push(0xfd);
            }
            match r.below(4) {
                0 => {}
                1 => b.push(0xf2),
                _ => b.push(0xf3),
            }
            if r.one_in(6) {
                b.insert(b.len(), 0x66);
            }
            if r.one_in(3) {
                b.push(0x48);
            }
            b.push([0xa4, 0xa5, 0xa6, 0xa7, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf][r.below(10) as usize]);
            if down {
                b.push(0xfc);
            }
        }
        1 => {
            // A division that mostly works.
            if r.one_in(2) {
                b.extend([0x31, 0xd2]);
            } else {
                b.extend([0x48, 0x99]);
            }
            set(&mut b, 3, r.value() | 1);
            let sub = if r.one_in(2) { 0xf0 } else { 0xf8 };
            match r.below(3) {
                0 => b.extend([0x48, 0xf7, sub | 3]),
                1 => b.extend([0xf7, sub | 3]),
                _ => b.extend([0x48, 0x99, 0xf7, sub | 3]),
            }
            b.extend([0x85, 0xc0]);
        }
        2 | 3 => {
            // Over the next one, or not.
            let next = random_instruction(r);
            b.extend([0x70 | r.below(16) as u8, next.len() as u8]);
            b.extend(next);
        }
        _ => return random_instruction(r),
    }
    b
}

fn write<T>(at: usize, v: T) {
    // SAFETY: inside `native`, which only the test that holds the lock uses.
    unsafe { (at as *mut T).write_unaligned(v) }
}

fn read<T: Copy>(at: usize) -> T {
    // SAFETY: as above.
    unsafe { (at as *const T).read_unaligned() }
}

/// Fills `native` with `count` cases, whose instructions come from `code`. They begin with a stack and a few
/// pointers into a window of their own.
fn prepare(r: &mut Random, count: usize, code: &mut dyn FnMut(&mut Random, usize, usize) -> Vec<u8>) {
    let base = native();
    // SAFETY: ours, as long as that.
    unsafe {
        base.write_bytes(0, END - BASE);
        let len = &raw const engine_test_driver_end as usize - &raw const engine_test_driver as usize;
        core::ptr::copy_nonoverlapping(&raw const engine_test_driver, DRIVER as *mut u8, len);
    }
    let back = place(&raw const engine_test_back);
    write(BASE, [CASES as u64, CODE as u64, (CASES + count * CASE) as u64, (BASE + 0x8_0000) as u64, back as u64]);
    for at in (DATA..DATA + count * WINDOW).step_by(8) {
        write(at, r.value());
    }
    for n in 0..count {
        let (case, window) = (CASES + n * CASE, DATA + n * WINDOW);
        for reg in 0..16u8 {
            let v = match reg {
                INDEX => r.below(16),
                b if BASES.contains(&b) => (window + 0x90 + 16 * r.below(4) as usize) as u64,
                _ => r.value(),
            };
            write(case + 8 * reg as usize, v);
        }
        write(case + FLAGS, r.next() & 0x8d5 | 2);
        for i in 0..32 {
            // Ordinary numbers in some of them, so that arithmetic has something to do.
            let v = match r.below(4) {
                0 => (r.next() as i32 as f64 / 1000.0).to_bits(),
                1 => ((r.next() as i16 as f32).to_bits() as u64) << 32 | (r.next() as i16 as f32).to_bits() as u64,
                _ => r.value(),
            };
            write(case + 136 + 8 * i, v);
        }
        write(case + FAULT, u64::MAX);
        let mut b = code(r, n, window);
        b.extend([0xff, 0x24, 0x25]);
        b.extend((BASE as u32 + 32).to_le_bytes());
        assert!(b.len() <= CODE_LEN);
        b.iter().enumerate().for_each(|(i, b)| write(CODE + n * CODE_LEN + i, *b));
    }
}

fn run_native() {
    // SAFETY: the driver is a function, and the signals of what fails have handlers on a stack of their own.
    unsafe {
        let stack = Box::leak(vec![0u8; 1 << 16].into_boxed_slice());
        let s = Stack { at: stack.as_mut_ptr(), flags: 0, len: stack.len() };
        assert_eq!(sigaltstack(&s, core::ptr::null_mut()), 0);
        asm!("fninit", "call {}", "fninit", "cld", in(reg) DRIVER, out("rax") _, out("rcx") _, out("rdx") _, out("rsi") _, out("rdi") _,
            out("r8") _, out("r9") _, out("r10") _, out("r11") _, clobber_abi("sysv64"));
    }
}

const TABLES: usize = BASE + 0x9000;

/// 64 bits without paging: no real processor can do that, but it makes the test simple.
fn begin(c: &mut Cpu, s: &mut State) {
    c.cr0 = CR0_PE;
    c.efer = EFER_LMA;
    c.cs = Segment { selector: 8, base: 0, long: true, big: false };
    c.gdt = Table { base: TABLES as u64, limit: 23 };
    c.idt = Table { base: TABLES as u64 + 0x1000, limit: 0xfff };
    c.task.base = TABLES as u64 + 0x100;
    s.rip = DRIVER as u64;
    s.regs[4] = BASE as u64 + 0x7_0000;
}

fn machine(memory: Memory, prepare: fn(&mut Cpu, &mut State)) -> (End, Arc<Vm>) {
    let parts = Parts { disks: Vec::new(), console: None, card: None, serial: None, log: None, words: None, texts: Vec::new() };
    let vm = Arc::new(Vm::new(memory, 1, Board::new(1, Boot::for_test(prepare), parts)));
    let c = Cpu::new(vm.clone(), 0).unwrap();
    std::thread::Builder::new().stack_size(8 << 20).spawn(move || c.run()).unwrap().join().unwrap();
    (vm.end(), vm)
}

fn run_engine(before: &[u8]) -> Vec<u8> {
    let m = Memory::new(MEMORY).unwrap();
    let put = |at: usize, b: &[u8]| {
        // SAFETY: the guest does not run yet.
        unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), m.at(at as u64, b.len()).unwrap(), b.len()) }
    };
    put(BASE, before);
    put(BASE + 56, &[1]);
    put(TABLES + 8, &0x00af_9b00_0000_ffffu64.to_le_bytes());
    put(TABLES + 16, &0x00cf_9300_0000_ffffu64.to_le_bytes());
    put(TABLES + 0x100 + 0x24, &(BASE as u64 + 0x6_0000).to_le_bytes());
    for n in 0..32 {
        let to = place(&raw const engine_test_handlers) as u64 + 16 * n as u64;
        let low = to & 0xffff | 8 << 16 | 1 << 32 | 0x8e << 40 | (to >> 16 & 0xffff) << 48;
        put(TABLES + 0x1000 + 16 * n, &low.to_le_bytes());
        put(TABLES + 0x1008 + 16 * n, &(to >> 32).to_le_bytes());
    }
    let (end, vm) = machine(m, begin);
    assert_eq!(end, End::PowerOff);
    let mut after = vec![0; END - BASE];
    vm.memory.read(BASE as u64, &mut after);
    after
}

static ALONE: Mutex<()> = Mutex::new(());

/// Runs all cases on both sides. Returns those that differ, with what is different.
fn differences(count: usize) -> Vec<(usize, String)> {
    // SAFETY: ours, and nobody writes to it now.
    let image = || unsafe { core::slice::from_raw_parts(BASE as *const u8, END - BASE) };
    let before = image().to_vec();
    run_native();
    let engine = run_engine(&before);
    let native = image();
    let mut all = Vec::new();
    for n in 0..count {
        let case = CASES + n * CASE - BASE;
        let get = |m: &[u8], at: usize| u64::from_le_bytes(m[case + at..case + at + 8].try_into().unwrap());
        let mut text = String::new();
        let (f, g) = (get(native, FAULT), get(&engine, FAULT));
        // This process cannot tell the exceptions apart that become the same signal.
        let class = |v: u64| if matches!(v, 11..=14 | 17) { 13 } else { v };
        if class(f) != class(g) {
            text += &format!(" fault {f:x} {g:x}");
        } else if f == u64::MAX {
            for i in 0..49 {
                let mask = if i == 16 { 0x8d5 } else { u64::MAX };
                let (a, b) = (get(native, AFTER + 8 * i) & mask, get(&engine, AFTER + 8 * i) & mask);
                if a != b {
                    let name = if i < 16 { format!("r{i}") } else if i == 16 { "flags".into() } else { format!("xmm{}.{}", (i - 17) / 2, (i - 17) % 2) };
                    text += &format!(" {name} {a:x} {b:x}");
                }
            }
            let w = DATA + n * WINDOW - BASE;
            if let Some(i) = (w..w + WINDOW).find(|i| native[*i] != engine[*i]) {
                text += &format!(" memory+{:#x} {:x} {:x}", i - w, native[i], engine[i]);
            }
        }
        if !text.is_empty() {
            let at = CODE + n * CODE_LEN - BASE;
            let len = native[at..].windows(3).position(|w| w == [0xff, 0x24, 0x25]).unwrap_or(0);
            let code: Vec<String> = native[at..at + len].iter().map(|b| format!("{b:02x}")).collect();
            all.push((n, format!("{text}\n    {}", code.join(" "))));
        }
    }
    all
}

fn report(all: &[(usize, String)]) {
    all.iter().take(12).for_each(|(n, t)| eprintln!("case {n}:{t}"));
    assert!(all.is_empty(), "{} cases differ", all.len());
}

#[test]
fn random_instructions_do_what_the_processor_does() {
    let _alone = ALONE.lock();
    let seed = std::env::var("SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1u64);
    let rounds = std::env::var("ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(4);
    for round in 0..rounds {
        let mut r = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(round) | 1);
        prepare(&mut r, COUNT, &mut |r, _, window| {
            let mut b = Vec::new();
            for _ in 0..1 + r.below(8) {
                let next = random_step(r, window);
                if b.len() + next.len() < CODE_LEN - 8 {
                    b.extend(next);
                }
            }
            b
        });
        report(&differences(COUNT));
    }
}

/// Every opcode with every prefix that the translation leaves as it is has to exist on this processor: what it does
/// not know would end the engine and not the guest's program.
#[test]
fn nothing_reaches_the_processor_that_it_does_not_know() {
    let _alone = ALONE.lock();
    let mut all = Vec::new();
    for map in 0..4u8 {
        for op in 0..=255u8 {
            for prefix in [0, 0x66, 0xf2, 0xf3, 0xf0] {
                for (rex, modrm) in (0xc0..=0xffu8).map(|m| (0x40, m)).chain((0..8u8).flat_map(|reg| [(0x41, 0xc2 | reg << 3), (0x41, 0x46 | reg << 3), (0x48, 0x45 | reg << 3)])) {
                    let mut b = Vec::new();
                    if prefix != 0 {
                        b.push(prefix);
                    }
                    b.push(rex);
                    b.extend(match map {
                        0 => vec![op],
                        1 => vec![0x0f, op],
                        2 => vec![0x0f, 0x38, op],
                        _ => vec![0x0f, 0x3a, op],
                    });
                    b.extend([modrm, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                    let Some(i) = decode(&b, 0) else { continue };
                    if fits(&i, &b) {
                        b.truncate(i.len as usize);
                        if i.info().act == Act::Divide {
                            b.extend([0x85, 0xc0]);
                        }
                        all.push(b);
                    }
                }
            }
        }
    }
    all.dedup();
    let mut unknown = Vec::new();
    for part in all.chunks(COUNT) {
        prepare(&mut Random(7), part.len(), &mut |_, n, _| part[n].clone());
        run_native();
        unknown.extend((0..part.len()).filter(|n| read::<u64>(CASES + n * CASE + FAULT) == 6).map(|n| &part[n]));
    }
    if !unknown.is_empty() {
        unknown.iter().for_each(|b| eprintln!("{b:02x?}"));
        panic!("{} of {} are unknown", unknown.len(), all.len());
    }
    for part in all.chunks(COUNT) {
        prepare(&mut Random(7), part.len(), &mut |_, n, _| part[n].clone());
        report(&differences(part.len()));
    }
}

#[test]
fn a_kernel_that_is_none_does_not_start() {
    let remote = Remote::default();
    remote.stop();
    let m = crate::Machine { kernel: b"not a kernel".to_vec(), remote, ..Default::default() };
    assert!(crate::run(m).is_err());
}

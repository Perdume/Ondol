//! Ways to die. The runner picks one and checks the last words.

use core::arch::asm;

use crate::arch::now_ns;
use crate::mm::frame::Frame;
use crate::mm::paging::{self, Pte};
use crate::mm::{KERNEL, phys_to_virt};
use crate::sched;
use crate::sync::{KCell, Once, SleepMutex};

/// `HOW` or `HOW@CPU`.
pub fn run(how: &str) -> ! {
    let (how, cpu) = how.split_once('@').unwrap_or((how, "0"));
    sched::set_affinity(&sched::current(), 1 << cpu.parse::<u32>().unwrap()).unwrap();
    // SAFETY: none of this is meant to be survived.
    unsafe {
        match how {
            "panic" => panic!("on purpose"),
            "overflow" => {
                core::hint::black_box(dig(1));
            }
            "big-frame" => {
                core::hint::black_box(big_frame(1));
            }
            "bad-stack" => asm!("mov rsp, 0x1000", "push rax", options(noreturn)),
            "hole" => asm!("mov rax, [{}]", in(reg) 0x1234_5678_0000_0000u64, out("rax") _),
            "null" => asm!("mov rax, [{}]", in(reg) 0u64, out("rax") _),
            "invalid" => asm!("ud2"),
            "divide" => asm!("div ecx", in("ecx") 0, inout("eax") 1 => _, inout("edx") 0 => _),
            "breakpoint" => asm!("int3"),
            "debug" => asm!("pushfq", "or qword ptr [rsp], 0x100", "popfq", "nop"),
            "write-text" => (KERNEL as *mut u8).add(0x20_0000).write_volatile(0),
            "write-rodata" => ("text".as_ptr() as *mut u8).write_volatile(0),
            "run-data" => {
                let f = Frame::zeroed().unwrap();
                asm!("call {}", in(reg) phys_to_virt(f.pa()));
            }
            "read-user" | "run-user" => {
                let f = Frame::zeroed().unwrap();
                paging::kernel_map(0x40_0000, Pte::user(f.pa(), true, true, true)).unwrap();
                paging::activate_kernel();
                if how == "read-user" {
                    asm!("mov rax, [{}]", in(reg) 0x40_0000u64, out("rax") _);
                } else {
                    asm!("call {}", in(reg) 0x40_0000u64);
                }
            }
            "memory" => {
                let mut v = alloc::vec::Vec::new();
                loop {
                    v.push(alloc::boxed::Box::new([0u8; 1000]));
                }
            }
            "cell-twice" => CELL.with(|_| CELL.with(|_| ())),
            "sleep-with-cell" => CELL.with(|_| {
                sched::sleep_until(now_ns() + 20_000_000);
            }),
            "lock-twice" => {
                let _a = LOCK.lock();
                let _b = LOCK.lock();
            }
            "once-early" => {
                core::hint::black_box(*ONCE);
            }
            "frame-twice" => {
                let f = Frame::alloc().unwrap();
                drop(Frame::from_pa(f.pa()));
                drop(f);
            }
            "bad-return" => {
                // Not the `iretq` that leads to programs.
                asm!("push 0x18", "push rsp", "push 2", "push 0x7777", "push 0", "iretq", options(noreturn));
            }
            _ => panic!("no such way to die: {how}"),
        }
    }
    panic!("survived {how}");
}

static CELL: KCell<u32> = KCell::new(0);
static LOCK: SleepMutex<u32> = SleepMutex::new(0);
static ONCE: Once<u32> = Once::new();

#[inline(never)]
#[allow(unconditional_recursion)]
fn dig(n: u64) -> u64 {
    core::hint::black_box(dig(n + 1)) + n
}

/// Frames larger than the unmapped page below the stack must not jump over it.
#[inline(never)]
#[allow(unconditional_recursion)]
fn big_frame(n: usize) -> u64 {
    let mut a = [0u8; 20_000];
    a[n % 20_000] = 1;
    core::hint::black_box(&mut a);
    core::hint::black_box(big_frame(n + 1)) + a[n % 7] as u64
}

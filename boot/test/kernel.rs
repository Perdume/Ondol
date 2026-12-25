//! A stand-in kernel that reports, on the debug console, exactly what stage2 handed over.
//! boot/test/run.py builds it, boots it and compares the report with docs/BOOT.md.
#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::{self, Write};

// Record the registers before anything can change them, then switch to our own stack.
global_asm!(
    ".globl _start",
    "_start:",
    "mov [rip + ENTRY + 0], rsp",
    "mov [rip + ENTRY + 8], rbp",
    "mov [rip + ENTRY + 16], rdi",
    "pushfq",
    "pop qword ptr [rip + ENTRY + 24]",
    "mov [rip + ENTRY + 32], cs",
    "mov [rip + ENTRY + 40], ss",
    "mov [rip + ENTRY + 48], ds",
    "mov [rip + ENTRY + 56], es",
    "mov [rip + ENTRY + 64], fs",
    "mov [rip + ENTRY + 72], gs",
    "sidt [rip + ENTRY + 80]",
    "sgdt [rip + ENTRY + 96]",
    "lea rsp, [rip + STACK + 65536]",
    "call report",
    "ud2",
);

#[unsafe(no_mangle)]
static mut ENTRY: [u64; 14] = [0; 14];
#[unsafe(no_mangle)]
static mut STACK: [u8; 65536] = [0; 65536];
static mut BSS: [u64; 1 << 18] = [0; 1 << 18];

const PAD_LEN: usize = include_bytes!(env!("PAD")).len();
#[unsafe(link_section = ".pad")]
#[used]
static mut PAD: [u8; PAD_LEN] = *include_bytes!(env!("PAD"));

struct Debug;
impl Write for Debug {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            // SAFETY: port 0xE9 is QEMU's debug console.
            unsafe { asm!("out 0xE9, al", in("al") b) };
        }
        Ok(())
    }
}
macro_rules! say { ($($t:tt)*) => { let _ = writeln!(Debug, $($t)*); } }

fn rd(va: u64) -> u64 {
    // SAFETY: only called with addresses that stage2 has mapped.
    unsafe { (va as *const u64).read_volatile() }
}

/// Walk the live page tables. Returns (physical address, flags of the last entry, page size).
fn walk(cr3: u64, va: u64) -> Option<(u64, u64, u64)> {
    let mut table = cr3 & !0xfff;
    for shift in [39, 30, 21, 12] {
        let e = rd(table + (va >> shift & 511) * 8);
        if e & 1 == 0 {
            return None;
        }
        if shift == 12 || e & 0x80 != 0 {
            let size = 1u64 << shift;
            return Some(((e & 0x000f_ffff_ffff_f000 & !(size - 1)) | va & (size - 1), e & (1 << 63 | 0x1ff), size));
        }
        table = e & 0x000f_ffff_ffff_f000;
    }
    None
}

/// Every 2 MiB page of [va, va + len) must map to pa onwards, present and writable only.
fn window(cr3: u64, name: &str, va: u64, len: u64) {
    let ok = (0..len >> 21).all(|i| {
        let offset = (i << 21) + 0x1234;
        // 0x60: the CPU sets the accessed and dirty bits by itself.
        walk(cr3, va + offset).is_some_and(|(pa, flags, size)| pa == offset && flags & !0x60 == 0x83 && size == 1 << 21)
    });
    say!("window_{name}={}", ok as u32);
}

#[unsafe(no_mangle)]
extern "C" fn report() -> ! {
    // SAFETY: single CPU, interrupts off; nothing else touches the statics or these registers.
    unsafe {
        let e = (&raw const ENTRY).read_volatile();
        for (name, v) in ["rsp", "rbp", "rdi", "rflags", "cs", "ss", "ds", "es", "fs", "gs"].iter().zip(e) {
            say!("{name}={v:#x}");
        }
        say!("idt_limit={:#x}", e[10] & 0xffff);
        say!("gdt_base={:#x}", e[12] >> 16);
        let (cr0, cr3, cr4, lo, hi): (u64, u64, u64, u32, u32);
        asm!("mov {}, cr0", out(reg) cr0);
        asm!("mov {}, cr3", out(reg) cr3);
        asm!("mov {}, cr4", out(reg) cr4);
        asm!("rdmsr", in("ecx") 0xC000_0080u32, out("eax") lo, out("edx") hi);
        say!("cr0={cr0:#x}");
        say!("cr3={cr3:#x}");
        say!("cr4={cr4:#x}");
        say!("efer={:#x}", (hi as u64) << 32 | lo as u64);

        window(cr3, "identity", 0, 1 << 30);
        window(cr3, "direct", 0xffff_8000_0000_0000, 4 << 30);
        window(cr3, "kernel", 0xffff_ffff_8000_0000, 1 << 30);
        say!("unmapped={}", [1 << 30, 0xffff_8001_0000_0000, 0xffff_ffff_c000_0000, 0xffff_ffff_7fff_f000u64]
            .iter().all(|&va| walk(cr3, va).is_none()) as u32);

        let info = e[2];
        for (i, name) in ["magic", "kernel_pa", "kernel_len", "e820_len"].iter().enumerate() {
            say!("{name}={:#x}", rd(info + i as u64 * 8));
        }
        let n = rd(info + 24) & 0xffff_ffff;
        for i in 0..n.min(64) {
            let at = info + 32 + i * 24;
            say!("e820={:#x},{:#x},{:#x}", rd(at), rd(at + 8), rd(at + 16));
        }
        say!("e820_tail={}", (n.min(64) * 3..(4096 - 32) / 8).all(|i| rd(info + 32 + i * 8) == 0) as u32);

        let bss = &raw mut BSS as *mut u64;
        say!("bss={}", (0..1 << 18).all(|i| bss.add(i).read_volatile() == 0) as u32);
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for i in 0..PAD_LEN {
            h = (h ^ (&raw const PAD as *const u8).add(i).read_volatile() as u64).wrapping_mul(0x100_0000_01b3);
        }
        say!("pad={PAD_LEN},{h:#x}");

        // With REBOOT set, dirty the RAM and reset once: RAM survives a reset, so the
        // second boot shows whether stage2 clears what it promises to clear.
        let mark = (0xffff_8000_0000_0000u64 + (100 << 20)) as *mut u64;
        if option_env!("REBOOT").is_some() && mark.read_volatile() != 0x5ec0_4db0_07 {
            for i in 0..1 << 18 {
                bss.add(i).write_volatile(!0);
            }
            for at in (info..info + 4096).step_by(8) {
                (at as *mut u64).write_volatile(!0);
            }
            mark.write_volatile(0x5ec0_4db0_07);
            say!("reboot");
            asm!("out 0x64, al", in("al") 0xFEu8);
            loop {
                asm!("hlt");
            }
        }
        say!("done");
        asm!("out dx, al", in("dx") 0xF4u16, in("al") 0u8); // isa-debug-exit
    }
    loop {}
}

#[panic_handler]
fn panic(i: &core::panic::PanicInfo) -> ! {
    say!("test kernel panicked: {i}");
    loop {}
}

//! The first instructions, what whoever started us tells us, and the move to a place that nobody can
//! know in advance (docs/BOOT.md).

use core::arch::{asm, global_asm, x86_64::__cpuid};
use core::ptr::null;

use super::cpu;
use crate::mm::{KERNEL, KERNEL_PA, PAGE, phys_to_virt};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct E820 {
    pub base: u64,
    pub len: u64,
    /// 1 is usable RAM, everything else is not.
    pub kind: u32,
    pub attr: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BootInfo {
    magic: u64,
    pub kernel_pa: u64,
    pub kernel_len: u64,
    e820_len: u32,
    _pad: u32,
    e820: [E820; 64],
}

const MAGIC: u64 = 0x4c_4f44_4e4f;

impl BootInfo {
    /// Copies the structure out of low memory.
    pub fn read(pa: u64) -> BootInfo {
        // SAFETY: the loader passes the physical address of a BootInfo below 1 MiB, and its page
        // tables have the direct map.
        let b = unsafe { *(phys_to_virt(pa) as *const BootInfo) };
        assert!(b.magic == MAGIC && b.e820_len as usize <= b.e820.len(), "bad boot information");
        b
    }

    /// For `pvh`, which fills in the memory map.
    pub fn empty() -> BootInfo {
        let none = E820 { base: 0, len: 0, kind: 0, attr: 0 };
        let kernel_len = image().1 - image().0;
        BootInfo { magic: MAGIC, kernel_pa: KERNEL_PA, kernel_len, e820_len: 0, _pad: 0, e820: [none; 64] }
    }

    /// False if there is no room.
    pub fn add(&mut self, e: E820) -> bool {
        let Some(free) = self.e820.get_mut(self.e820_len as usize) else { return false };
        *free = e;
        self.e820_len += 1;
        true
    }

    /// Is all of this in one piece of usable RAM, which nothing else claims a part of?
    pub fn is_ram(&self, from: u64, to: u64) -> bool {
        let m = self.memory();
        m.iter().any(|e| e.kind == 1 && e.base <= from && to <= e.base + e.len)
            && !m.iter().any(|e| e.kind != 1 && e.base < to && from < e.base + e.len)
    }

    pub fn memory(&self) -> &[E820] {
        &self.e820[..self.e820_len as usize]
    }
}

pub const BOOT_STACK: usize = 64 * 1024;

// `_start` gets the physical address of a `BootInfo` in RDI from stage2. `pvh` comes in at `start_here`,
// with 0 there and its own start information in ESI. Both have the kernel mapped where it was linked.
global_asm!(
    r#"
    .section .text.entry, "ax"
    .global _start
_start:
    xor esi, esi
    .global start_here
start_here:
    lea rsp, [rip + boot_stack_top]
    xor ebp, ebp
    mov rbx, rdi
    mov r12, rsi
    call {slide}
    lea rcx, [rip + 2f]
    add rcx, rax
    jmp rcx
2:
    lea rsp, [rip + boot_stack_top]
    mov rdi, rbx
    mov rsi, r12
    call {main}
    ud2

    .section .bss.stack, "aw", @nobits
    .align 16
    .skip {size}
boot_stack_top:
    .text
    "#,
    slide = sym slide,
    main = sym crate::kernel_main,
    size = const BOOT_STACK,
);

// --- the move -----------------------------------------------------------------------------------

/// Where the kernel is linked, and where it begins.
const LINKED: u64 = KERNEL + KERNEL_PA;
/// It moves to somewhere in the last GiB, on any page but those of the last 2 MiB.
const WINDOW: u64 = 0xffff_ffff_c000_0000;
const WINDOW_LEN: u64 = (1 << 30) - (2 << 20);
/// Page tables for the new place, enough for 14 MiB wherever that begins (kernel/linker.ld checks it).
const TABLES: usize = 8;

#[repr(C, align(4096))]
struct Tables {
    directory: [u64; 512],
    pages: [[u64; 512]; TABLES],
}

static mut NEW_TABLES: Tables = Tables { directory: [0; 512], pages: [[0; 512]; TABLES] };

unsafe extern "C" {
    static __kernel_start: u8;
    static __kernel_end: u8;
}

/// Where the kernel begins and ends now.
fn image() -> (u64, u64) {
    (&raw const __kernel_start as u64, &raw const __kernel_end as u64)
}

/// Where the kernel begins now.
#[cfg(feature = "selftest")]
pub fn start() -> u64 {
    image().0
}

/// The physical address of something that is part of the kernel image.
pub fn physical(va: u64) -> u64 {
    va - image().0 + KERNEL_PA
}

/// How far the kernel is from where it was linked. Whoever knows this knows where everything is, so it
/// must not get out while the machine runs.
pub fn moved_by() -> u64 {
    image().0 - LINKED
}

/// Maps the kernel at a place that is different at every start, makes all addresses in its data fit, and
/// returns how far away that is. The caller goes there.
///
/// It runs with the page tables of the loader, without an IDT and before anything else: no locks and no
/// messages. Until it is done, all that it calls or refers to is still where it was linked.
extern "C" fn slide() -> u64 {
    let (start, end) = image();
    let len = end - start;
    let new = WINDOW + chance() % ((WINDOW_LEN - len) / PAGE as u64) * PAGE as u64;
    let by = new - start;
    let pa = |p: *const u8| p as u64 - start + KERNEL_PA;
    let tables = &raw mut NEW_TABLES;
    // SAFETY: nobody else runs. The tables are ours and mapped writable, as is everything now. The
    // loader's own tables are in the first 4 GiB, which its direct map has.
    unsafe {
        for va in (new..new + len).step_by(PAGE) {
            let table = (va >> 21) - (new >> 21);
            (&raw mut (*tables).pages[table as usize][(va >> 12 & 511) as usize]).write(va - new + KERNEL_PA | 3);
        }
        for i in 0..TABLES as u64 {
            let at = (new >> 21 & 511) + i;
            if at < 512 {
                let table = (&raw const (*tables).pages[i as usize]).cast();
                (&raw mut (*tables).directory[at as usize]).write(pa(table) | 3);
            }
        }
        let next = |table: u64| phys_to_virt(table & 0x000f_ffff_ffff_f000).cast::<u64>().add(511);
        let last_gib = next(next(cpu::read_cr3()).read());
        last_gib.write_volatile(pa((&raw const (*tables).directory).cast()) | 3);
        relocate(by);
    }
    by
}

/// Adds `by` to every address in the data of the kernel. The list has them in the format RELR: an even
/// number is the place of one, and an odd one has a bit for each of the 63 words that follow.
///
/// # Safety
/// Once, and only from `slide`.
unsafe fn relocate(by: u64) {
    let (mut at, end): (*const u64, *const u64);
    // The compiler may keep an address in a table that is on the list itself, and look there again.
    // SAFETY: only takes two addresses.
    unsafe { asm!("lea {}, [rip + __relr_start]", "lea {}, [rip + __relr_end]", out(reg) at, out(reg) end, options(nomem, nostack)) };
    let mut next: *mut u64 = null::<u64>().cast_mut();
    // SAFETY: the linker made the list, and all of the places are in the image, which is writable now.
    unsafe {
        let add = |p: *mut u64| p.write_volatile(p.read_volatile().wrapping_add(by));
        while at < end {
            let word = at.read();
            at = at.add(1);
            if word & 1 == 0 {
                next = word as *mut u64;
                add(next);
                next = next.add(1);
            } else {
                for i in (0..63).filter(|i| word >> (i + 1) & 1 != 0) {
                    add(next.add(i));
                }
                next = next.add(63);
            }
        }
    }
}

/// A number that nobody can guess: from the processor's generator if it has one, and from how long
/// things take here in any case.
fn chance() -> u64 {
    let mut x = 0u64;
    for _ in 0..32 {
        // It takes a host by surprise, so its time varies.
        let leaf = __cpuid(1);
        x = (x ^ cpu::rdtsc() ^ leaf.ebx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        x ^= x >> 29;
    }
    if __cpuid(1).ecx & 1 << 30 != 0 {
        for _ in 0..10 {
            let (r, good): (u64, u8);
            // SAFETY: the processor has the instruction.
            unsafe { asm!("rdrand {}", "setc {}", out(reg) r, out(reg_byte) good, options(nomem, nostack)) };
            if good != 0 {
                x ^= r;
                break;
            }
        }
    }
    (x ^ x >> 32).wrapping_mul(0xbf58_476d_1ce4_e5b9) >> 8
}

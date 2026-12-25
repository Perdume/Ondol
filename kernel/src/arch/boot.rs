//! The first instructions, and what the boot loader tells us (docs/BOOT.md).

use core::arch::global_asm;

use crate::mm::phys_to_virt;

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

impl BootInfo {
    /// Copies the structure out of low memory.
    pub fn read(pa: u64) -> BootInfo {
        // SAFETY: the loader passes the physical address of a BootInfo below 1 MiB, and its page
        // tables have the direct map.
        let b = unsafe { *(phys_to_virt(pa) as *const BootInfo) };
        assert!(b.magic == 0x4c_4f44_4e4f && b.e820_len as usize <= b.e820.len(), "bad boot information");
        b
    }

    pub fn memory(&self) -> &[E820] {
        &self.e820[..self.e820_len as usize]
    }
}

pub const BOOT_STACK: usize = 64 * 1024;

global_asm!(
    r#"
    .section .text.entry, "ax"
    .global _start
_start:
    lea rsp, [rip + boot_stack_top]
    xor ebp, ebp
    call {main}
    ud2

    .section .bss.stack, "aw", @nobits
    .align 16
    .skip {size}
boot_stack_top:
    .text
    "#,
    main = sym crate::kernel_main,
    size = const BOOT_STACK,
);

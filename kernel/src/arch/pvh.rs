//! The other way in: the host puts the ELF file in memory itself and starts it at the address in the
//! `XEN_ELFNOTE_PHYS32_ENTRY` note, in 32-bit protected mode without paging and with EBX pointing
//! to an `hvm_start_info` (docs/BOOT.md, section 9). There is no boot sector and no stage2.
//!
//! The entry leaves the machine as stage2 does and goes on to `start_here` in `boot`. Its tables lie in
//! the kernel's own .bss and not below 1 MiB: down there it cannot know where the host has put things.
//!
//! The assembly finds its own data by physical addresses, which kernel/linker.ld gives it: in 32 bits
//! there is nothing relative to the instruction, and what it held as an address would have to move.

use core::arch::global_asm;

use super::boot::{BootInfo, E820};
use crate::cmdline;
use crate::mm::{KERNEL, phys_to_virt};
use crate::sync::Once;

// The assembly has the number written out.
const _: () = assert!(KERNEL == 0xffff_ffff_8000_0000);

// SAFETY notes for the code below: it runs once, on one processor, with interrupts off. Until the
// far jump it only uses physical addresses, afterwards only what the new tables map.
global_asm!(
    r#"
    .section .note.Xen, "a", @note
    .balign 4
    .long 4                     /* size of the name */
    .long 8                     /* size of the value: QEMU reads eight bytes */
    .long 18                    /* XEN_ELFNOTE_PHYS32_ENTRY */
    .asciz "Xen"
    .quad __pvh_start_pa

    .section .rodata.pvh, "a"
    .balign 8
    .global pvh_gdt
    .global pvh_gdtr
pvh_gdt:
    .quad 0
    .quad 0x00cf9b000000ffff    /* 0x08 32-bit code */
    .quad 0x00cf93000000ffff    /* 0x10 data */
    .quad 0x00af9b000000ffff    /* 0x18 64-bit code */
pvh_gdtr:
    .word 31
    .long __pvh_gdt_pa

    /* The top level, three tables for the three windows, and four of 2 MiB pages: 4 GiB. */
    .section .bss.pvh, "aw", @nobits
    .balign 4096
    .global pvh_tables
pvh_tables:
    .skip 8 * 4096

    .section .text.pvh, "ax"
    .code32
    .global pvh_start
pvh_start:
    cli
    cld
    movl $__pvh_gdtr_pa, %eax
    lgdt (%eax)
    movl $0x10, %eax
    mov %eax, %ds
    mov %eax, %es
    mov %eax, %ss
    xorl %eax, %eax
    mov %eax, %fs
    mov %eax, %gs

    /* The loader has cleared .bss, so only what is not zero needs to be written. */
    movl $__pvh_tables_pa, %edi
    leal 0x1003(%edi), %eax
    movl %eax, (%edi)           /* 0 */
    leal 0x2003(%edi), %eax
    movl %eax, 0x800(%edi)      /* 0xffff800000000000 */
    leal 0x3003(%edi), %eax
    movl %eax, 0xff8(%edi)      /* the last 512 GiB */
    leal 0x4003(%edi), %eax
    movl %eax, 0x1000(%edi)     /* 0: 1 GiB */
    movl %eax, 0x3ff0(%edi)     /* 0xffffffff80000000: 1 GiB */
    movl %eax, 0x2000(%edi)     /* 0xffff800000000000: 4 GiB */
    addl $0x1000, %eax
    movl %eax, 0x2008(%edi)
    addl $0x1000, %eax
    movl %eax, 0x2010(%edi)
    addl $0x1000, %eax
    movl %eax, 0x2018(%edi)
    leal 0x4000(%edi), %edx
    movl $0x83, %eax            /* present, writable, 2 MiB */
    movl $2048, %ecx
2:
    movl %eax, (%edx)
    addl $8, %edx
    addl $0x200000, %eax
    decl %ecx
    jnz 2b

    movl $0x20, %eax            /* CR4: PAE only */
    mov %eax, %cr4
    mov %edi, %cr3
    movl $0xc0000080, %ecx      /* EFER: LME, NXE */
    rdmsr
    orl $0x900, %eax
    wrmsr
    movl $0x80010011, %eax      /* CR0: PG, WP, ET, PE */
    mov %eax, %cr0
    ljmp $0x18, $__pvh_long_pa

    .code64
    .global pvh_long
pvh_long:
    leaq 3f(%rip), %rax         /* a physical address, for that is where we are */
    movq $0xffffffff80000000, %rcx
    addq %rcx, %rax
    jmp *%rax
3:
    xorl %edi, %edi
    movl %ebx, %esi             /* clears the upper half as well */
    jmp start_here
    .text
    "#,
    options(att_syntax),
);

/// `struct hvm_start_info` of Xen's public headers, version 1.
#[repr(C)]
#[derive(Clone, Copy)]
struct StartInfo {
    magic: u32,
    version: u32,
    _flags: u32,
    _modules: u32,
    _module_list: u64,
    cmdline: u64,
    rsdp: u64,
    memmap: u64,
    memmap_len: u32,
    _reserved: u32,
}

const START_MAGIC: u32 = 0x336e_c578;

/// What the host handed over, copied out of its hands before anything else uses memory.
pub struct Direct {
    info: BootInfo,
    /// Where the host says the ACPI tables begin; 0 if it does not say.
    pub rsdp: u64,
    line: [u8; cmdline::MAX],
    line_len: usize,
    /// Why this machine cannot be started. Said once there is a way to say it.
    pub fault: Option<&'static str>,
}

static DIRECT: Once<Direct> = Once::new();

/// What the host handed over, if it started the kernel directly.
pub fn direct() -> Option<&'static Direct> {
    DIRECT.get()
}

/// Copies what the host has put at this physical address. Before anything else uses memory.
pub fn take_over(start_info: u64) -> BootInfo {
    DIRECT.set(Direct::read(start_info));
    DIRECT.info
}

/// Copies something out of the first 4 GiB, which is what the tables above map.
fn low<T: Copy>(pa: u64) -> Option<T> {
    let end = pa.checked_add(size_of::<T>() as u64)?;
    // SAFETY: mapped, and only used for types that any bytes are a value of.
    (pa != 0 && end <= 1 << 32).then(|| unsafe { (phys_to_virt(pa) as *const T).read_unaligned() })
}

impl Direct {
    fn read(start_info: u64) -> Direct {
        let mut d = Direct { info: BootInfo::empty(), rsdp: 0, line: [0; cmdline::MAX], line_len: 0, fault: None };
        d.fault = d.fill(start_info).err();
        d
    }

    fn fill(&mut self, start_info: u64) -> Result<(), &'static str> {
        let s: StartInfo = low(start_info).ok_or("no start information")?;
        if s.magic != START_MAGIC || s.version == 0 {
            return Err("the start information has no memory map");
        }
        self.rsdp = s.rsdp;
        for i in 0..s.memmap_len as u64 {
            // An entry is laid out like one of the BIOS, except that the last word means nothing.
            let at = s.memmap.checked_add(i * size_of::<E820>() as u64).ok_or("the memory map is out of reach")?;
            let e: E820 = low(at).ok_or("the memory map is out of reach")?;
            e.base.checked_add(e.len).ok_or("the memory map does not make sense")?;
            if e.len != 0 && !self.info.add(E820 { attr: 1, ..e }) {
                return Err("the memory map is too long");
            }
        }
        if !self.info.is_ram(self.info.kernel_pa, self.info.kernel_pa + self.info.kernel_len) {
            return Err("not enough memory");
        }
        if s.cmdline != 0 {
            loop {
                let b: u8 = low(s.cmdline + self.line_len as u64).ok_or("the command line is out of reach")?;
                if b == 0 {
                    break;
                }
                // Half of it might lack the half that says to be careful.
                *self.line.get_mut(self.line_len).ok_or("the command line is too long")? = b;
                self.line_len += 1;
            }
        }
        Ok(())
    }

    pub fn command_line(&self) -> &[u8] {
        &self.line[..self.line_len]
    }
}

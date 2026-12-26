/* Kernel image: linked at -2 GiB + 2 MiB, loaded at physical 2 MiB (docs/BOOT.md). It runs somewhere
 * else, which `slide` in arch/boot.rs makes possible: every address in the data is listed in .relr.dyn.
 *
 * Whoever loads the ELF file itself (QEMU -kernel) goes by the physical addresses. The disk image
 * does not use them (tools/src/kernel.rs). */
ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    data   PT_LOAD FLAGS(6);
    note   PT_NOTE FLAGS(4);
}

__offset = 0xffffffff80000000;

SECTIONS
{
    . = 0xffffffff80200000;
    __kernel_start = .;

    .text : AT(ADDR(.text) - __offset) {
        KEEP(*(.text.entry))
        *(.text .text.*)
    } :text
    . = ALIGN(4096);
    __text_end = .;

    .rodata : AT(ADDR(.rodata) - __offset) {
        *(.rodata .rodata.*)
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
    } :rodata
    .relr.dyn : AT(ADDR(.relr.dyn) - __offset) {
        __relr_start = .;
        *(.relr.dyn)
        __relr_end = .;
    } :rodata
    .rela.dyn : AT(ADDR(.rela.dyn) - __offset) { *(.rela.dyn) } :rodata
    /* The linker insists on these, though nobody reads them. */
    .dynamic : AT(ADDR(.dynamic) - __offset) { *(.dynamic) } :rodata
    .dynsym : AT(ADDR(.dynsym) - __offset) { *(.dynsym) } :rodata
    .dynstr : AT(ADDR(.dynstr) - __offset) { *(.dynstr) } :rodata
    .hash : AT(ADDR(.hash) - __offset) { *(.hash) } :rodata
    .gnu.hash : AT(ADDR(.gnu.hash) - __offset) { *(.gnu.hash) } :rodata
    /* Where to enter the file, for a loader that starts it directly (arch/pvh.rs). Nothing else may
     * be in this segment. */
    .note.Xen : AT(ADDR(.note.Xen) - __offset) { KEEP(*(.note.Xen)) } :rodata :note
    . = ALIGN(4096);
    __rodata_end = .;

    .data : AT(ADDR(.data) - __offset) { *(.data .data.*) } :data
    .bss : AT(ADDR(.bss) - __offset) {
        *(.bss .bss.*) *(COMMON)
        . = ALIGN(4096);
    } :data
    __kernel_end = .;

    /DISCARD/ : { *(.eh_frame*) *(.comment) *(.note*) *(.gcc_except_table*) }
}

ASSERT(__kernel_end - __kernel_start <= 14 * 1024 * 1024, "too large for the page tables in arch/boot.rs")
ASSERT(SIZEOF(.rela.dyn) == 0, "an address in the kernel is not in the list that slide() works through")

/* Before there are page tables, arch/pvh.rs needs physical addresses, which are plain numbers. */
__pvh_start_pa = ABSOLUTE(pvh_start - __offset);
__pvh_long_pa = ABSOLUTE(pvh_long - __offset);
__pvh_gdt_pa = ABSOLUTE(pvh_gdt - __offset);
__pvh_gdtr_pa = ABSOLUTE(pvh_gdtr - __offset);
__pvh_tables_pa = ABSOLUTE(pvh_tables - __offset);

ENTRY(_start)
SECTIONS {
    . = 0xffffffff80200000;
    .text : { *(.text .text.*) }
    . = ALIGN(4096);
    .rodata : { *(.rodata .rodata.*) }
    . = ALIGN(4096);
    .data : { *(.data .data.* .got .got.*) }
    .pad : { KEEP(*(.pad)) }
    .bss : { *(.bss .bss.* COMMON) }
    /DISCARD/ : { *(.eh_frame*) *(.comment) }
}

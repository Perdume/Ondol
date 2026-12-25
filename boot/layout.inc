; Disk and low-memory layout shared by the MBR and stage2.
; tools/src/layout.rs repeats the disk half; docs/BOOT.md is the specification.

STAGE2_LBA      equ 1
STAGE2_SECTORS  equ 63
HEADER_LBA      equ 64
KERNEL_LBA      equ 65

BOOTINFO        equ 0x1000      ; one page, handed to the kernel
E820_TMP        equ 0x2000      ; one BIOS memory-map entry
CRC_TABLE       equ 0x2400      ; 256 dwords
RM_STACK        equ 0x5000      ; stack while the BIOS runs
PM_STACK        equ 0x7C00      ; stack for everything else
MBR_ADDR        equ 0x7C00
STAGE2_ADDR     equ 0x7E00
BOUNCE          equ 0x10000     ; 32 KiB, 64 KiB aligned so one read never wraps
BOUNCE_SECTORS  equ 64
PAGE_TABLES     equ 0x18000     ; 8 pages

KERNEL_PA       equ 0x200000
KERNEL_VA_HIGH  equ 0xFFFFFFFF
KERNEL_VA_LOW   equ 0x80200000
KERNEL_MAX      equ 0x3FE00000  ; the kernel window maps the first GiB

COM1            equ 0x3F8
DEBUGCON        equ 0xE9

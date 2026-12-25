; Ondol stage2: checks the machine, loads and verifies the kernel, enters long mode.
; Specification and the exact state handed to the kernel: docs/BOOT.md.
;
; Everything runs in flat 32-bit protected mode with interrupts off. `bios` drops to
; real mode for a single BIOS call and comes back. Any CPU exception here is a triple
; fault on purpose: there is no IDT, and the verifier treats a triple fault as a failure.

%include "layout.inc"

SEL_CODE32      equ 0x08
SEL_DATA        equ 0x10
SEL_CODE64      equ 0x18
SEL_CODE16      equ 0x20
SEL_DATA16      equ 0x28

E820_MAX        equ 64
E820_SIZE       equ 24
BOOTINFO_HEAD   equ 32

        bits 16
        org STAGE2_ADDR

        db 'OND2'
entry16:                        ; from the MBR: DL = BIOS drive, DS = ES = SS = 0
        mov [drive], dl
        cli
        lgdt [gdtr]
        lidt [no_idt]
        mov eax, cr0
        or al, 1
        mov cr0, eax
        jmp dword SEL_CODE32:main

        bits 32
main:   mov eax, SEL_DATA
        mov ds, eax
        mov es, eax
        mov ss, eax
        mov fs, eax
        mov gs, eax
        mov esp, PM_STACK
        cld
        call uart_setup
        mov esi, log_start
        call log
        call check_cpu
        call enable_a20
        call read_memory_map
        call make_crc_table
        call read_header
        call check_memory
        call load_kernel
        call check_and_clear
        call build_page_tables
        mov esi, log_jump
        call log
        jmp enter_kernel

; ---------------------------------------------------------------- machine checks

check_cpu:
        mov ebp, lack_cpuid
        pushfd                  ; CPUID exists if EFLAGS.ID can be toggled
        pop eax
        mov ecx, eax
        xor eax, 1 << 21
        push eax
        popfd
        pushfd
        pop eax
        push ecx
        popfd
        xor eax, ecx
        test eax, 1 << 21
        jz .lacks

        mov eax, 1
        cpuid
        mov ebp, lack_pae
        test edx, 1 << 6
        jz .lacks
        mov ebp, lack_fxsr
        test edx, 1 << 24
        jz .lacks
        mov ebp, lack_sse2
        test edx, 1 << 26
        jz .lacks

        mov ebp, lack_long
        mov eax, 0x80000000
        cpuid
        cmp eax, 0x80000001
        jb .lacks
        mov eax, 0x80000001
        cpuid
        test edx, 1 << 29
        jz .lacks
        mov ebp, lack_nx
        test edx, 1 << 20
        jz .lacks
        ret
.lacks: mov esi, err_cpu
        jmp panic2

enable_a20:
        call a20_is_on
        je .done
        mov dword [regs.eax], 0x2401
        mov al, 0x15
        call bios
        call a20_is_on
        je .done
        in al, 0x92             ; "fast A20"; bit 0 would reset the machine
        or al, 2
        and al, 0xFE
        out 0x92, al
        call a20_is_on
        je .done
        mov esi, err_a20
        jmp panic
.done:  ret

; ZF set if physical 0x500 and 0x100500 are different memory.
a20_is_on:
        mov ecx, [0x500]
        mov edx, [0x100500]
        mov dword [0x500], 0x55AA1234
        mov dword [0x100500], 0xAA55CDEF
        wbinvd
        cmp dword [0x500], 0x55AA1234
        mov [0x100500], edx     ; restore in this order: if they alias, 0x500 wins
        mov [0x500], ecx
        ret

; ---------------------------------------------------------------- memory map

; Fill BootInfo's E820 list. The order and overlaps are left as the BIOS gave them.
read_memory_map:
        mov edi, BOOTINFO
        mov ecx, 4096 / 4
        xor eax, eax
        rep stosd
        mov dword [regs.ebx], 0
        xor ebp, ebp            ; entries kept
        mov edi, BOOTINFO + BOOTINFO_HEAD
.next:  mov dword [regs.eax], 0xE820
        mov dword [regs.ecx], E820_SIZE
        mov dword [regs.edx], 'PAMS'            ; "SMAP" as the BIOS wants it
        mov dword [regs.edi], E820_TMP
        mov dword [E820_TMP + 20], 1            ; attributes, if only 20 bytes come back
        mov al, 0x15
        call bios
        test byte [regs.flags], 1
        jnz .end                                ; carry after the last entry is legal
        cmp dword [regs.eax], 'PAMS'
        jne .bad
        cmp dword [regs.ecx], 20
        jb .bad
        cmp dword [regs.ecx], E820_SIZE
        jae .full
        mov dword [E820_TMP + 20], 1
.full:  mov eax, [E820_TMP + 8]                 ; drop empty and disabled entries
        or eax, [E820_TMP + 12]
        jz .skip
        test byte [E820_TMP + 20], 1
        jz .skip
        cmp ebp, E820_MAX
        jae .bad
        mov esi, E820_TMP
        mov ecx, E820_SIZE / 4
        rep movsd
        inc ebp
.skip:  cmp dword [regs.ebx], 0
        jne .next
.end:   test ebp, ebp
        jz .bad
        mov [BOOTINFO + 24], ebp
        ret
.bad:   mov esi, err_e820
        jmp panic

; ---------------------------------------------------------------- kernel image

read_header:
        mov dword [lba], HEADER_LBA
        mov eax, 1
        call read_sectors
        mov esi, BOUNCE
        mov edi, header
        mov ecx, header_size / 4
        rep movsd

        mov esi, err_header
        cmp dword [header.magic], 'ONDO'
        jne panic
        cmp dword [header.magic + 4], 'LKRN'
        jne panic
        push esi
        mov esi, header
        mov ecx, 44
        call crc32
        pop esi
        cmp eax, [header.header_crc]
        jne panic
        cmp dword [header.load_pa], KERNEL_PA
        jne panic
        mov eax, [header.load_pa + 4]           ; every size must fit in 32 bits
        or eax, [header.file_bytes + 4]
        or eax, [header.mem_bytes + 4]
        jnz panic
        mov ecx, [header.file_bytes]
        mov edx, [header.mem_bytes]
        test ecx, ecx
        jz panic
        cmp ecx, edx
        ja panic
        test edx, 4095
        jnz panic
        cmp edx, KERNEL_MAX
        ja panic
        cmp dword [header.entry + 4], KERNEL_VA_HIGH
        jne panic
        mov eax, [header.entry]
        sub eax, KERNEL_VA_LOW
        jb panic
        cmp eax, ecx
        jae panic
        ret

; The kernel's whole range must lie inside one usable entry.
check_memory:
        mov esi, BOOTINFO + BOOTINFO_HEAD
        mov ecx, [BOOTINFO + 24]
.entry: cmp dword [esi + 16], 1
        jne .next
        cmp dword [esi + 4], 0                  ; base above 4 GiB
        jne .next
        cmp dword [esi], KERNEL_PA
        ja .next
        mov eax, [esi]                          ; edx:eax = end of the entry
        xor edx, edx
        add eax, [esi + 8]
        adc edx, [esi + 12]
        jnz .fits
        mov ebx, KERNEL_PA
        add ebx, [header.mem_bytes]
        cmp ebx, eax
        jbe .fits
.next:  add esi, E820_SIZE
        dec ecx
        jnz .entry
        mov esi, err_memory
        jmp panic
.fits:  ret

load_kernel:
        mov dword [lba], KERNEL_LBA
        mov ebx, [header.file_bytes]
        add ebx, 511
        shr ebx, 9                              ; sectors left
        mov edi, KERNEL_PA
.chunk: mov eax, BOUNCE_SECTORS
        cmp eax, ebx
        jbe .read
        mov eax, ebx
.read:  push eax
        call read_sectors
        pop eax
        add [lba], eax
        sub ebx, eax
        mov ecx, eax
        shl ecx, 9 - 2
        mov esi, BOUNCE
        rep movsd
        test ebx, ebx
        jnz .chunk
        ret

; Read EAX (1..64) sectors at [lba] into the bounce buffer. Preserves EBX and EDI.
read_sectors:
        push ebx
        mov ebx, eax
        mov ebp, 3
.try:   mov [dap.count], bx
        mov eax, [lba]
        mov [dap.lba], eax
        mov byte [regs.eax + 1], 0x42
        mov dword [regs.esi], dap
        mov al, [drive]
        mov [regs.edx], al
        mov al, 0x13
        call bios
        test byte [regs.flags], 1
        jz .done
        mov byte [regs.eax + 1], 0              ; reset the disk, then try again
        mov al, [drive]
        mov [regs.edx], al
        mov al, 0x13
        call bios
        dec ebp
        jnz .try
        mov esi, err_read
        jmp panic
.done:  pop ebx
        ret

check_and_clear:
        mov esi, KERNEL_PA
        mov ecx, [header.file_bytes]
        call crc32
        mov esi, err_image
        cmp eax, [header.image_crc]
        jne panic
        mov edi, KERNEL_PA
        add edi, [header.file_bytes]
        mov edx, KERNEL_PA
        add edx, [header.mem_bytes]
        xor eax, eax
        mov ecx, edi                            ; bytes up to a dword boundary
        neg ecx
        and ecx, 3
        rep stosb
        mov ecx, edx
        sub ecx, edi
        shr ecx, 2
        rep stosd
        mov eax, [header.load_pa]
        mov [BOOTINFO + 8], eax
        mov eax, [header.mem_bytes]
        mov [BOOTINFO + 16], eax
        mov dword [BOOTINFO], 'ONDO'
        mov dword [BOOTINFO + 4], 'L'
        ret

; CRC-32 (IEEE 802.3, reflected 0xEDB88320), the same as Python's zlib.crc32.
make_crc_table:
        xor ebx, ebx
.byte:  mov eax, ebx
        mov ecx, 8
.bit:   shr eax, 1
        jnc .even
        xor eax, 0xEDB88320
.even:  dec ecx
        jnz .bit
        mov [CRC_TABLE + ebx * 4], eax
        inc bl
        jnz .byte
        ret

; ESI = data, ECX = length (not 0). Returns EAX. Clobbers EDX.
crc32:  or eax, -1
.byte:  movzx edx, al
        xor dl, [esi]
        inc esi
        shr eax, 8
        xor eax, [CRC_TABLE + edx * 4]
        dec ecx
        jnz .byte
        not eax
        ret

; ---------------------------------------------------------------- long mode

PML4            equ PAGE_TABLES
PDPT_LOW        equ PAGE_TABLES + 0x1000        ; identity, first GiB
PDPT_DIRECT     equ PAGE_TABLES + 0x2000        ; 0xffff800000000000, 4 GiB
PDPT_KERNEL     equ PAGE_TABLES + 0x3000        ; 0xffffffff80000000, first GiB
PDS             equ PAGE_TABLES + 0x4000        ; 4 pages of 2 MiB entries

build_page_tables:
        mov edi, PAGE_TABLES
        mov ecx, 8 * 4096 / 4
        xor eax, eax
        rep stosd
        mov dword [PML4], PDPT_LOW | 3
        mov dword [PML4 + 256 * 8], PDPT_DIRECT | 3
        mov dword [PML4 + 511 * 8], PDPT_KERNEL | 3
        mov dword [PDPT_LOW], PDS | 3
        mov dword [PDPT_KERNEL + 510 * 8], PDS | 3
        mov dword [PDPT_DIRECT], PDS | 3
        mov dword [PDPT_DIRECT + 8], (PDS + 0x1000) | 3
        mov dword [PDPT_DIRECT + 16], (PDS + 0x2000) | 3
        mov dword [PDPT_DIRECT + 24], (PDS + 0x3000) | 3
        mov edi, PDS
        mov eax, 0x83                           ; present, writable, 2 MiB
        mov ecx, 4 * 512
.page:  mov [edi], eax
        add edi, 8
        add eax, 0x200000
        dec ecx
        jnz .page
        ret

enter_kernel:
        mov eax, 1 << 5                         ; CR4: PAE only
        mov cr4, eax
        mov eax, PML4
        mov cr3, eax
        mov ecx, 0xC0000080                     ; EFER: LME, NXE
        rdmsr
        or eax, 1 << 8 | 1 << 11
        wrmsr
        mov eax, 0x80010011                     ; CR0: PG, WP, ET, PE
        mov cr0, eax
        jmp SEL_CODE64:.long
        bits 64
.long:  mov eax, SEL_DATA
        mov ds, eax
        mov es, eax
        mov ss, eax
        xor eax, eax
        mov fs, eax
        mov gs, eax
        mov esp, PM_STACK                       ; zero-extends into RSP
        push 2                                  ; IF = DF = 0
        popfq
        xor ebp, ebp
        mov edi, BOOTINFO
        mov rax, [abs header.entry]
        jmp rax
        bits 32

; ---------------------------------------------------------------- BIOS calls

; Run interrupt AL in real mode with the registers in `regs` (DS = ES = 0) and store
; the results there. Preserves all 32-bit registers.
bios:   pushad
        mov [.number], al
        mov [saved_esp], esp
        lidt [bios_idt]
        jmp SEL_CODE16:.pm16
        bits 16
.pm16:  mov ax, SEL_DATA16                      ; real-mode segment limits
        mov ds, ax
        mov es, ax
        mov fs, ax
        mov gs, ax
        mov ss, ax
        mov eax, cr0
        and al, 0xFE
        mov cr0, eax
        jmp 0:.real
.real:  xor ax, ax
        mov ds, ax
        mov es, ax
        mov fs, ax
        mov gs, ax
        mov ss, ax
        mov sp, RM_STACK
        mov eax, [regs.eax]
        mov ebx, [regs.ebx]
        mov ecx, [regs.ecx]
        mov edx, [regs.edx]
        mov esi, [regs.esi]
        mov edi, [regs.edi]
        sti
        db 0xCD                                 ; int
.number: db 0
        cli
        cld
        mov [cs:regs.eax], eax
        mov [cs:regs.ebx], ebx
        mov [cs:regs.ecx], ecx
        mov [cs:regs.edx], edx
        pushfd
        pop dword [cs:regs.flags]
        lgdt [cs:gdtr]                          ; the BIOS may have used its own
        lidt [cs:no_idt]
        mov eax, cr0
        or al, 1
        mov cr0, eax
        jmp dword SEL_CODE32:.pm32
        bits 32
.pm32:  mov eax, SEL_DATA
        mov ds, eax
        mov es, eax
        mov fs, eax
        mov gs, eax
        mov ss, eax
        mov esp, [saved_esp]
        popad
        ret

; ---------------------------------------------------------------- messages

; Print "KERNEL PANIC: ", the string at ESI and a newline on COM1 and the debug
; console, then stop. panic2 puts the string at EBP after it.
panic:  mov ebp, empty
panic2: push esi
        mov esi, msg_panic
        call print
        pop esi
        call print
        mov esi, ebp
        call print
        mov esi, newline
        call print
.halt:  cli
        hlt
        jmp .halt

print:  lodsb
        test al, al
        jz .done
        out DEBUGCON, al
        mov ah, al
        mov dx, COM1 + 5
        mov ecx, 1 << 20                        ; give up on a dead UART
.wait:  in al, dx
        test al, 0x20
        loopz .wait
        mov dx, COM1
        mov al, ah
        out dx, al
        jmp print
.done:  ret

log:    lodsb                                   ; debug console only
        test al, al
        jz .done
        out DEBUGCON, al
        jmp log
.done:  ret

uart_setup:                                     ; 115200 8N1, FIFOs on, interrupts off
        mov esi, uart_init
.next:  lodsw
        cmp al, 0xFF
        je .done
        movzx edx, al
        add edx, COM1
        mov al, ah
        out dx, al
        jmp .next
.done:  ret

uart_init:  db 1, 0x00, 3, 0x80, 0, 0x01, 1, 0x00, 3, 0x03, 2, 0xC7, 4, 0x03, 0xFF, 0xFF

log_start:  db "stage2: start", 10, 0
log_jump:   db "stage2: kernel verified, entering long mode", 10, 0
msg_panic:  db "KERNEL PANIC: ", 0
newline:    db 13, 10
empty:      db 0
err_cpu:    db "cpu lacks ", 0
err_a20:    db "a20", 0
err_e820:   db "e820", 0
err_read:   db "kernel read", 0
err_header: db "bad kernel header", 0
err_memory: db "not enough memory", 0
err_image:  db "bad kernel image", 0
lack_cpuid: db "cpuid", 0
lack_pae:   db "pae", 0
lack_fxsr:  db "fxsr", 0
lack_sse2:  db "sse2", 0
lack_long:  db "long mode", 0
lack_nx:    db "nx", 0

; ---------------------------------------------------------------- data

        align 8
gdt:    dq 0
        dq 0x00CF9B000000FFFF                   ; 0x08 code32, flat
        dq 0x00CF93000000FFFF                   ; 0x10 data, flat
        dq 0x00AF9B000000FFFF                   ; 0x18 code64
        dq 0x00009B000000FFFF                   ; 0x20 code16, 64 KiB
        dq 0x000093000000FFFF                   ; 0x28 data16, 64 KiB
gdt_end:
gdtr:   dw gdt_end - gdt - 1
        dd gdt
no_idt: dw 0
        dd 0
bios_idt:
        dw 0x3FF
        dd 0

        align 4
dap:    db 16, 0
.count: dw 0
        dw 0, BOUNCE >> 4
.lba:   dq 0

regs:
.eax:   dd 0
.ebx:   dd 0
.ecx:   dd 0
.edx:   dd 0
.esi:   dd 0
.edi:   dd 0
.flags: dd 0
saved_esp: dd 0
lba:    dd 0
drive:  db 0

        align 8
header:                                         ; copy of the first bytes of LBA 64
.magic:      dq 0
.entry:      dq 0
.load_pa:    dq 0
.file_bytes: dq 0
.mem_bytes:  dq 0
.image_crc:  dd 0
.header_crc: dd 0
header_size equ $ - header

        times STAGE2_SECTORS * 512 - ($ - $$) db 0      ; fails if stage2 is too long

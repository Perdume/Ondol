; Ondol master boot record: loads stage2 from LBA 1..63 and jumps to it.
; mkimage fills in the disk signature and the partition table (offset 440 on).

%include "layout.inc"

        bits 16
        org MBR_ADDR

start:  cli
        xor ax, ax
        mov ss, ax
        mov sp, PM_STACK
        mov ds, ax
        mov es, ax
        cld
        jmp 0:.flat             ; some BIOSes enter at 07C0:0000
.flat:  sti
        mov [drive], dl

        mov ah, 0x41            ; are LBA reads available?
        mov bx, 0x55AA
        int 0x13
        jc no_disk
        cmp bx, 0xAA55
        jne no_disk
        test cl, 1
        jz no_disk

        mov bp, 3
.read:  mov word [dap.count], STAGE2_SECTORS    ; the BIOS overwrites it on error
        mov si, dap
        mov dl, [drive]
        mov ah, 0x42
        int 0x13
        jnc loaded
        xor ah, ah              ; reset the disk, then try again
        mov dl, [drive]
        int 0x13
        dec bp
        jnz .read
no_disk:
        mov si, msg_disk
        jmp die

loaded:
        mov si, msg_stage2
        cmp dword [STAGE2_ADDR], 'OND2'
        jne die
        mov dl, [drive]
        jmp 0:STAGE2_ADDR + 4

; Print "KERNEL PANIC: " and the string at SI on COM1 and the debug console, then stop.
die:    push si
        mov si, uart_init
.init:  lodsw                   ; low byte: register, high byte: value
        cmp al, 0xFF
        je .text
        movzx dx, al
        add dx, COM1
        mov al, ah
        out dx, al
        jmp .init
.text:  mov si, msg_panic
        call print
        pop si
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
        xor cx, cx              ; give up on a dead UART after 65536 polls
.wait:  in al, dx
        test al, 0x20
        loopz .wait
        mov dx, COM1
        mov al, ah
        out dx, al
        jmp print
.done:  ret

uart_init:                      ; 115200 8N1, FIFOs on, interrupts off
        db 1, 0x00, 3, 0x80, 0, 0x01, 1, 0x00, 3, 0x03, 2, 0xC7, 4, 0x03, 0xFF, 0xFF
msg_panic:  db "KERNEL PANIC: ", 0
msg_disk:   db "boot disk read", 13, 10, 0
msg_stage2: db "bad stage2", 13, 10, 0

        align 4
dap:    db 16, 0
.count: dw STAGE2_SECTORS
        dw STAGE2_ADDR, 0
        dq STAGE2_LBA
drive:  db 0

        times 440 - ($ - $$) db 0       ; fails to assemble if the code is too long
        times 510 - ($ - $$) db 0
        dw 0xAA55

//! GDT, TSS and IDT.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering};

use alloc::boxed::Box;

use super::{boot, percpu};
use crate::mm::TABLES;
use crate::mm::paging::{self, Pte};

pub const KERNEL_CS: u16 = 0x10;
pub const KERNEL_DS: u16 = 0x18;
/// The same selectors Linux gives to 64-bit programs.
pub const USER_DS: u16 = 0x2b;
pub const USER_CS: u16 = 0x33;
const TSS_SEL: u16 = 0x40;

const IST_STACK: usize = 16 * 1024;

#[repr(C, align(16))]
struct Stack([u8; IST_STACK]);

/// Stacks for the exceptions that may come when the current stack is unusable: double faults, NMIs
/// and machine checks. These are the boot processor's.
static mut BOOT_STACKS: [Stack; 3] = [const { Stack([0; IST_STACK]) }; 3];

#[repr(C, packed(4))]
struct Tss {
    _r0: u32,
    rsp: [u64; 3],
    _r1: u64,
    ist: [u64; 7],
    _r2: u64,
    _r3: u16,
    iomap: u16,
}

/// Every processor has its own: `ltr` marks the TSS as busy in the GDT, and the TSS names stacks.
#[repr(C, align(16))]
pub struct Tables {
    gdt: [u64; 10],
    tss: Tss,
}

/// One page.
type Idt = [[u64; 2]; 256];

#[repr(align(4096))]
struct Shared<T>(UnsafeCell<T>);
// SAFETY: `BOOT` is written during boot and then only by the boot processor, during a task switch
// and with interrupts off. `IDT` is written once, before the other processors start.
unsafe impl<T> Sync for Shared<T> {}

static BOOT: Shared<Tables> = Shared(UnsafeCell::new(Tables::new()));
static IDT: Shared<Idt> = Shared(UnsafeCell::new([[0; 2]; 256]));
/// Where the processors are told that it is.
static IDT_AT: AtomicU64 = AtomicU64::new(0);

impl Tables {
    pub const fn new() -> Self {
        Tables {
            gdt: [
                0,
                0,
                0x00af_9b00_0000_ffff, // 0x10 kernel code
                0x00cf_9300_0000_ffff, // 0x18 kernel data
                0,                     // 0x20 (32-bit user code on Linux; not offered)
                0x00cf_f300_0000_ffff, // 0x28 user data
                0x00af_fb00_0000_ffff, // 0x30 user code
                0,
                0, // 0x40 TSS, two slots
                0,
            ],
            tss: Tss {
                _r0: 0,
                rsp: [0; 3],
                _r1: 0,
                ist: [0; 7],
                _r2: 0,
                _r3: 0,
                iomap: size_of::<Tss>() as u16, // no I/O bitmap: every port is off limits in ring 3
            },
        }
    }
}

unsafe extern "C" {
    static trap_stubs: [u64; 256];
}

/// The boot processor's tables, and the IDT for all. The very first thing the kernel does: before
/// this, `cpu()` does not work, and no exception is caught.
pub fn init() {
    let idt = IDT.0.get();
    // SAFETY: runs once, before interrupts, tasks and other processors.
    unsafe {
        let stubs = &*(&raw const trap_stubs);
        for (vec, &addr) in stubs.iter().enumerate() {
            let ist = match vec {
                8 => 1,
                2 => 2,
                18 => 3,
                _ => 0,
            };
            // Interrupt gates, so IF is off on entry. DPL 3 only for INT3 and INTO.
            let dpl: u64 = if vec == 3 || vec == 4 { 3 } else { 0 };
            (*idt)[vec] = [
                addr & 0xffff | (KERNEL_CS as u64) << 16 | ist << 32 | (0x8e | dpl << 5) << 40 | (addr >> 16 & 0xffff) << 48,
                addr >> 32,
            ];
        }
        IDT_AT.store(idt as u64, Ordering::Relaxed);
        load(0, BOOT.0.get(), boot_stacks());
    }
}

fn boot_stacks() -> [u64; 3] {
    [1, 2, 3].map(|n| (&raw mut BOOT_STACKS).cast::<Stack>().wrapping_add(n) as u64)
}

/// Lets the boot processor use tables that are not part of the kernel image, and makes the IDT appear at a
/// place that is always the same. A program can ask a processor where these are (`sidt`, `sgdt`), unless
/// that is new enough to refuse (UMIP), and it must not learn from this where the kernel is. Other
/// processors start with such tables. Once there is a heap, on the boot processor.
pub fn hide() {
    let idt = boot::physical(IDT.0.get() as u64);
    paging::kernel_map(TABLES, Pte::kernel_text(idt).set_executable(false)).expect("no memory for page tables");
    IDT_AT.store(TABLES, Ordering::Relaxed);
    // SAFETY: the tables stay for good, and nothing has been lent while there is no task.
    unsafe { load(0, Box::into_raw(Box::new(Tables::new())), boot_stacks()) };
}

/// Makes `t` the tables of the running processor, which gets the number `id`. `stacks` are the
/// tops of the stacks for double faults, NMIs and machine checks.
///
/// # Safety
/// The tables and the stacks must stay forever and belong to nobody else.
pub unsafe fn load(id: usize, t: *mut Tables, stacks: [u64; 3]) {
    // SAFETY: promised by the caller.
    unsafe {
        (&raw mut (*t).tss.ist).cast::<[u64; 3]>().write_unaligned(stacks);
        let base = &raw const (*t).tss as u64;
        let limit = size_of::<Tss>() as u64 - 1;
        (*t).gdt[8] = limit | (base & 0xff_ffff) << 16 | 0x89 << 40 | (base >> 24 & 0xff) << 56;
        (*t).gdt[9] = base >> 32;

        let gdtr = pointer(&raw const (*t).gdt as u64, size_of::<[u64; 10]>());
        let idtr = pointer(IDT_AT.load(Ordering::Relaxed), size_of::<Idt>());
        asm!(
            "lgdt [{gdtr}]",
            "push {cs}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ss, {ds:x}",
            "mov ds, {zero:x}",
            "mov es, {zero:x}",
            "mov fs, {zero:x}",
            "mov gs, {zero:x}",
            "ltr {tss:x}",
            // Out of reset the LDT is 64 KiB at address 0, where a program could lay out its own.
            "lldt {zero:x}",
            "lidt [{idtr}]",
            gdtr = in(reg) gdtr.as_ptr(),
            idtr = in(reg) idtr.as_ptr(),
            cs = const KERNEL_CS as u64,
            ds = in(reg) KERNEL_DS as u64,
            zero = in(reg) 0u64,
            tss = in(reg) TSS_SEL as u64,
            tmp = out(reg) _,
        );
    }
    percpu::install(id);
    percpu::cpu().tables.store(t, Ordering::Relaxed);
}

fn pointer(base: u64, size: usize) -> [u16; 5] {
    let b = base.to_le_bytes();
    let w = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
    [size as u16 - 1, w(0), w(2), w(4), w(6)]
}

/// The stack this processor switches to when user code is interrupted or makes a system call.
pub fn set_kernel_stack(top: u64) {
    let c = percpu::cpu();
    c.kernel_rsp.store(top, Ordering::Relaxed);
    // SAFETY: the running processor's own table, and interrupts are off, so it does not read the
    // TSS now.
    unsafe { (&raw mut (*c.tables.load(Ordering::Relaxed)).tss.rsp[0]).write_unaligned(top) };
}

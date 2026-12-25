//! Control registers, model-specific registers, CPU features.

use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::sync::atomic::{AtomicU32, Ordering};

pub const MSR_EFER: u32 = 0xc000_0080;
pub const MSR_STAR: u32 = 0xc000_0081;
pub const MSR_LSTAR: u32 = 0xc000_0082;
pub const MSR_SFMASK: u32 = 0xc000_0084;
pub const MSR_FS_BASE: u32 = 0xc000_0100;
pub const MSR_GS_BASE: u32 = 0xc000_0101;
/// What `swapgs` exchanges the above with: the program's value while the kernel runs.
pub const MSR_KERNEL_GS_BASE: u32 = 0xc000_0102;
const MSR_TSC_AUX: u32 = 0xc000_0103;

pub const RFLAGS_IF: u64 = 1 << 9;

const RDRAND: u32 = 1;
const SMEP: u32 = 2;
const SMAP: u32 = 4;
const UMIP: u32 = 8;
const XSAVE: u32 = 16;
static FEATURES: AtomicU32 = AtomicU32::new(0);
/// What of `Fpu::PARTS` the processor has. 0 if it does not know XSAVE.
static PARTS_ON: AtomicU32 = AtomicU32::new(0);

/// # Safety
/// The register must exist and the value must keep the kernel running.
pub unsafe fn wrmsr(msr: u32, v: u64) {
    // SAFETY: promised by the caller.
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") v as u32, in("edx") (v >> 32) as u32, options(nostack, preserves_flags))
    };
}

/// # Safety
/// The register must exist.
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: promised by the caller.
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) };
    (hi as u64) << 32 | lo as u64
}

pub fn read_cr2() -> u64 {
    let v;
    // SAFETY: reading CR2 has no side effects.
    unsafe { asm!("mov {}, cr2", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

pub fn read_cr3() -> u64 {
    let v;
    // SAFETY: reading CR3 has no side effects.
    unsafe { asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// # Safety
/// The page table must map the running kernel exactly like the current one does.
pub unsafe fn write_cr3(pa: u64) {
    // SAFETY: promised by the caller.
    unsafe { asm!("mov cr3, {}", in(reg) pa, options(nostack, preserves_flags)) };
}

pub fn invlpg(va: u64) {
    // SAFETY: dropping a cached translation is always allowed.
    unsafe { asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)) };
}

pub fn rdtsc() -> u64 {
    // SAFETY: every x86-64 CPU has a time-stamp counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

fn has(f: u32) -> bool {
    FEATURES.load(Ordering::Relaxed) & f != 0
}

/// One random number from the CPU, if it can.
pub fn rdrand() -> Option<u64> {
    if !has(RDRAND) {
        return None;
    }
    for _ in 0..16 {
        let (v, ok): (u64, u8);
        // SAFETY: CPUID says the instruction exists.
        unsafe { asm!("rdrand {}", "setc {}", out(reg) v, out(reg_byte) ok, options(nomem, nostack)) };
        if ok != 0 {
            return Some(v);
        }
    }
    None
}

/// Turns on everything that keeps user code out of the kernel's way. Every processor needs it.
pub fn init() {
    let max = __cpuid(0).eax;
    let l1 = __cpuid(1);
    let rdtscp = __cpuid(0x8000_0000).eax >= 0x8000_0001 && __cpuid(0x8000_0001).edx & 1 << 27 != 0;
    let mut f = 0;
    if l1.ecx & 1 << 30 != 0 {
        f |= RDRAND;
    }
    if l1.ecx & 1 << 26 != 0 {
        f |= XSAVE;
    }
    if max >= 7 {
        let l7 = __cpuid_count(7, 0);
        if l7.ebx & 1 << 7 != 0 {
            f |= SMEP;
        }
        if l7.ebx & 1 << 20 != 0 {
            f |= SMAP;
        }
        if l7.ecx & 1 << 2 != 0 {
            f |= UMIP;
        }
    }
    FEATURES.store(f, Ordering::Relaxed);

    let (mut cr0, mut cr4): (u64, u64);
    // SAFETY: sets architectural protection bits that the kernel is written for. CR4.FSGSBASE
    // stays off, so that user code changes its FS and GS bases through arch_prctl only: the kernel
    // always knows them, and GS never holds a kernel address in user mode, which is what the entry
    // for NMIs relies on.
    unsafe {
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr0 &= !(1 << 2 | 1 << 3 | 1 << 30 | 1 << 29); // EM, TS, CD, NW
        cr0 |= 1 << 1 | 1 << 5 | 1 << 16; // MP, NE, WP
        cr4 |= 1 << 9 | 1 << 10 | 1 << 7; // OSFXSR, OSXMMEXCPT, PGE
        if f & SMEP != 0 {
            cr4 |= 1 << 20;
        }
        if f & UMIP != 0 {
            cr4 |= 1 << 11;
        }
        if f & XSAVE != 0 {
            cr4 |= 1 << 18; // OSXSAVE
        }
        asm!("mov cr0, {}", in(reg) cr0, options(nostack, preserves_flags));
        asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
        asm!("fninit", options(nomem, nostack));
        if f & XSAVE != 0 {
            let parts = __cpuid_count(13, 0).eax & Fpu::PARTS;
            PARTS_ON.store(parts, Ordering::Relaxed);
            asm!("xsetbv", in("ecx") 0, in("eax") parts, in("edx") 0, options(nomem, nostack, preserves_flags));
        }
        wrmsr(MSR_EFER, rdmsr(MSR_EFER) | 1 | 1 << 11); // SCE, NXE
        wrmsr(MSR_FS_BASE, 0);
        if rdtscp {
            wrmsr(MSR_TSC_AUX, super::percpu::cpu_id() as u64); // programs may ask with `rdtscp`
        }
    }
}

/// Forgets all cached translations on this CPU, those of kernel memory included.
pub fn flush_global() {
    // SAFETY: a change of CR4.PGE has exactly this effect, and it is back on at once.
    unsafe {
        let cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        asm!("mov cr4, {}", in(reg) cr4 & !(1 << 7), options(nostack, preserves_flags));
        asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
    }
}

pub fn has_smap() -> bool {
    has(SMAP)
}

/// Code that has been changed is seen from here on.
pub fn serialize() {
    __cpuid(0);
}

/// From now on the kernel cannot touch user pages by accident. Must wait until the boot loader's
/// page tables are gone.
pub fn enable_smap() {
    if has(SMAP) {
        // SAFETY: the kernel reaches user memory through the direct map only.
        unsafe {
            let mut cr4: u64;
            asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            cr4 |= 1 << 21;
            asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
        }
    }
}

pub fn describe() -> &'static str {
    match (has(SMEP), has(SMAP)) {
        (true, true) => "NX WP SMEP SMAP",
        (true, false) => "NX WP SMEP",
        _ => "NX WP",
    }
}

/// CPUID vendor and brand strings, for /proc/cpuinfo.
#[allow(dead_code)]
pub fn brand() -> ([u8; 12], [u8; 48]) {
    let mut vendor = [0; 12];
    let l0 = __cpuid(0);
    for (i, r) in [l0.ebx, l0.edx, l0.ecx].into_iter().enumerate() {
        vendor[i * 4..i * 4 + 4].copy_from_slice(&r.to_le_bytes());
    }
    let mut brand = [0; 48];
    if __cpuid(0x8000_0000).eax >= 0x8000_0004 {
        for leaf in 0..3 {
            let l = __cpuid(0x8000_0002 + leaf);
            for (i, r) in [l.eax, l.ebx, l.ecx, l.edx].into_iter().enumerate() {
                let at = leaf as usize * 16 + i * 4;
                brand[at..at + 4].copy_from_slice(&r.to_le_bytes());
            }
        }
    }
    (vendor, brand)
}

/// The registers for numbers that a program has: x87, SSE and, if the processor has it, AVX. They lie here as
/// XSAVE puts them, which begins like FXSAVE. Programs that want AVX-512 are told by XCR0 that it is off.
#[repr(C, align(64))]
#[derive(Clone)]
pub struct Fpu(pub [u8; Fpu::SIZE]);

impl Fpu {
    /// FXSAVE's part, the header, and the upper halves of the AVX registers.
    pub const SIZE: usize = Self::OLD + 64 + 256;
    /// What FXSAVE saves. The last 48 bytes of it are never used.
    pub const OLD: usize = 512;
    /// Bits of XCR0: x87, SSE, AVX.
    pub const PARTS: u32 = 7;

    /// The state a program starts with: x87 control word 0x37f, MXCSR 0x1f80, and the header says that all
    /// registers are as after a reset.
    pub const fn new() -> Self {
        let mut a = [0; Self::SIZE];
        a[0] = 0x7f;
        a[1] = 0x03;
        a[24] = 0x80;
        a[25] = 0x1f;
        Fpu(a)
    }

    /// Whether there is more to it than FXSAVE knows.
    pub fn is_extended() -> bool {
        PARTS_ON.load(Ordering::Relaxed) != 0
    }

    pub fn save(&mut self) {
        // SAFETY: the area is large enough and aligned. The kernel itself never uses these registers.
        unsafe {
            if Self::is_extended() {
                asm!("xsave64 [{}]", in(reg) self.0.as_mut_ptr(), in("eax") Self::PARTS, in("edx") 0, options(nostack, preserves_flags));
            } else {
                asm!("fxsave64 [{}]", in(reg) self.0.as_mut_ptr(), options(nostack, preserves_flags));
            }
        }
    }

    pub fn load(&self) {
        // SAFETY: as above. Reserved bits in MXCSR or the header would fault, so whoever takes a state from user
        // memory must run `sanitize` first.
        unsafe {
            if Self::is_extended() {
                asm!("xrstor64 [{}]", in(reg) self.0.as_ptr(), in("eax") Self::PARTS, in("edx") 0, options(nostack, preserves_flags, readonly));
            } else {
                asm!("fxrstor64 [{}]", in(reg) self.0.as_ptr(), options(nostack, preserves_flags, readonly));
            }
        }
    }

    /// Makes a state that came from user memory safe to load. If only the old part of it is `valid`, the rest
    /// is as after a reset.
    pub fn sanitize(&mut self, valid: usize) {
        let mask = |from: u32, by: u32| (from & by).to_le_bytes();
        let word = |a: &[u8], at: usize| u32::from_le_bytes([a[at], a[at + 1], a[at + 2], a[at + 3]]);
        let mxcsr = mask(word(&self.0, 24), 0xffff);
        self.0[24..28].copy_from_slice(&mxcsr);
        let parts = if valid < Self::SIZE { 3 } else { word(&self.0, Self::OLD) };
        self.0[Self::OLD..Self::OLD + 64].fill(0);
        self.0[Self::OLD..Self::OLD + 4].copy_from_slice(&mask(parts, PARTS_ON.load(Ordering::Relaxed)));
    }
}

//! Port I/O.
//!
//! The compiler must assume that these touch memory: a port may start a device that reads or writes
//! it, so accesses must not move across.

use core::arch::asm;

/// # Safety
/// Reading some ports changes device state; the caller must own the device.
#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let v: u8;
    // SAFETY: the caller answers for the port.
    unsafe { asm!("in al, dx", out("al") v, in("dx") port, options(nostack, preserves_flags)) };
    v
}

/// # Safety
/// The caller must own the device behind the port.
#[inline]
pub unsafe fn outb(port: u16, v: u8) {
    // SAFETY: as above.
    unsafe { asm!("out dx, al", in("dx") port, in("al") v, options(nostack, preserves_flags)) };
}

/// # Safety
/// See [`inb`].
#[inline]
pub unsafe fn inw(port: u16) -> u16 {
    let v: u16;
    // SAFETY: as above.
    unsafe { asm!("in ax, dx", out("ax") v, in("dx") port, options(nostack, preserves_flags)) };
    v
}

/// # Safety
/// See [`outb`].
#[inline]
pub unsafe fn outw(port: u16, v: u16) {
    // SAFETY: as above.
    unsafe { asm!("out dx, ax", in("dx") port, in("ax") v, options(nostack, preserves_flags)) };
}

/// # Safety
/// See [`inb`].
#[inline]
pub unsafe fn inl(port: u16) -> u32 {
    let v: u32;
    // SAFETY: as above.
    unsafe { asm!("in eax, dx", out("eax") v, in("dx") port, options(nostack, preserves_flags)) };
    v
}

/// # Safety
/// See [`outb`].
#[inline]
pub unsafe fn outl(port: u16, v: u32) {
    // SAFETY: as above.
    unsafe { asm!("out dx, eax", in("dx") port, in("eax") v, options(nostack, preserves_flags)) };
}

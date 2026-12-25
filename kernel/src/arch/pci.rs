//! PCI configuration space through ports 0xCF8/0xCFC.

use super::io::{inl, outl};
use crate::sync::KCell;

/// The address port and the data port work together, so one access at a time.
static PORTS: KCell<()> = KCell::new(());

fn select(bus: u8, dev: u8, func: u8, off: u8) {
    let addr = 1 << 31 | (bus as u32) << 16 | (dev as u32) << 11 | (func as u32) << 8 | (off & 0xfc) as u32;
    // SAFETY: the PCI address port belongs to this module.
    unsafe { outl(0xcf8, addr) };
}

pub fn pci_read32(bus: u8, dev: u8, func: u8, off: u8) -> u32 {
    PORTS.with(|()| {
        select(bus, dev, func, off);
        // SAFETY: reads of configuration space have no side effects on the devices we support.
        unsafe { inl(0xcfc) }
    })
}

pub fn pci_write32(bus: u8, dev: u8, func: u8, off: u8, v: u32) {
    PORTS.with(|()| {
        select(bus, dev, func, off);
        // SAFETY: the caller is the driver of that function.
        unsafe { outl(0xcfc, v) };
    });
}

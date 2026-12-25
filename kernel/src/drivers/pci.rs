//! Finding devices on the PCI bus.

use crate::arch::{mmio_map, pci_read32, pci_write32};

const COMMAND: u8 = 0x04;
const MEMORY: u32 = 1 << 1;
const BUS_MASTER: u32 = 1 << 2;
const NO_INTX: u32 = 1 << 10;
const BRIDGE: u32 = 0x0604;

/// One function of a PCI device.
#[derive(Clone, Copy)]
pub struct Function {
    bus: u8,
    dev: u8,
    func: u8,
}

impl Function {
    pub fn read32(&self, off: u8) -> u32 {
        pci_read32(self.bus, self.dev, self.func, off)
    }

    pub fn read8(&self, off: u8) -> u8 {
        (self.read32(off & !3) >> (8 * (off & 3))) as u8
    }

    /// Vendor in the low half, device in the high half.
    fn id(&self) -> u32 {
        self.read32(0)
    }

    /// Lets the device answer memory accesses, use memory by itself and pull its interrupt line.
    pub fn enable(&self) {
        // The upper half is the status register, where writing zeros changes nothing.
        let command = self.read32(COMMAND) & 0xffff;
        pci_write32(self.bus, self.dev, self.func, COMMAND, (command | MEMORY | BUS_MASTER) & !NO_INTX);
    }

    /// The line of the interrupt controller that the firmware connected.
    pub fn irq(&self) -> u8 {
        self.read8(0x3c)
    }

    /// Maps part of a memory region of the device. None if the region is not memory, not set
    /// up or too small to hold a pointer to this part.
    pub fn map_bar(&self, bar: u8, offset: u32, len: u32) -> Option<*mut u8> {
        if bar > 5 {
            return None;
        }
        let low = self.read32(0x10 + 4 * bar);
        let high = match low & 7 {
            0 => 0,
            4 if bar < 5 => self.read32(0x14 + 4 * bar) as u64,
            _ => return None,
        };
        let base = high << 32 | (low & !15) as u64;
        (base != 0 && len != 0).then(|| mmio_map(base + offset as u64, len as usize))
    }

    /// Offsets of the capability records with this identifier.
    pub fn capabilities(&self, id: u8) -> impl Iterator<Item = u8> {
        let me = *self;
        let has_list = me.read32(COMMAND) & 1 << 20 != 0;
        let first = if has_list { me.read8(0x34) & !3 } else { 0 };
        let next = move |&at: &u8| Some(me.read8(at + 1) & !3);
        core::iter::successors(Some(first), next)
            .take_while(|&at| at != 0)
            .take(48) // a broken list may be a ring
            .filter(move |&at| me.read8(at) == id)
    }
}

/// The first function whose vendor and device number `wanted` accepts.
pub fn find(wanted: &dyn Fn(u16, u16) -> bool) -> Option<Function> {
    find_on(0, wanted)
}

fn find_on(bus: u8, wanted: &dyn Fn(u16, u16) -> bool) -> Option<Function> {
    for dev in 0..32 {
        let several = Function { bus, dev, func: 0 }.read32(0x0c) & 1 << 23 != 0;
        for func in 0..if several { 8 } else { 1 } {
            let f = Function { bus, dev, func };
            let id = f.id();
            if id as u16 == 0xffff {
                continue;
            }
            if wanted(id as u16, (id >> 16) as u16) {
                return Some(f);
            }
            if f.read32(0x08) >> 16 == BRIDGE {
                let behind = f.read8(0x19);
                if behind > bus
                    && let Some(found) = find_on(behind, wanted)
                {
                    return Some(found);
                }
            }
        }
    }
    None
}

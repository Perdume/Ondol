//! The x86-64 machine: processors, entry, traps, interrupts, clocks, serial port, power.

#[macro_use]
pub mod uart;

pub mod acpi;
pub mod apic;
pub mod boot;
pub mod cpu;
pub mod desc;
pub mod io;
pub mod irq;
pub mod pci;
pub mod percpu;
pub mod pvh;
pub mod rand;
pub mod smp;
pub mod time;
pub mod trap;

pub use crate::mm::paging::mmio_map;
pub use acpi::{power_off, reboot};
pub use pci::{pci_read32, pci_write32};
pub use irq::irq_register;
pub use rand::{fill_random, rand_u64};
pub use time::{boot_ns, cpu_ns, now_ns, realtime_ns, set_realtime};
pub use trap::{TrapFrame, in_interrupt};
pub use uart::uart_write;

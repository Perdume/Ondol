//! Memory: physical frames, the kernel heap, page tables, address spaces.

pub mod frame;
pub mod heap;
pub mod memcg;
pub mod paging;
pub mod pieces;
pub mod reclaim;
pub mod reserve;
pub mod space;
pub mod swap;
pub mod tlb;
pub mod user;
pub mod vma;

pub use frame::Frame;

pub const PAGE: usize = 4096;

/// All RAM is mapped here, writable and not executable.
pub const DIRECT_MAP: u64 = 0xffff_8000_0000_0000;
/// Device registers.
pub const MMIO: u64 = 0xffff_c000_0000_0000;
/// Task stacks with unmapped pages between them.
pub const STACKS: u64 = 0xffff_d000_0000_0000;
/// Heap blocks of more than a page.
pub const HEAP: u64 = 0xffff_e000_0000_0000;
/// The kernel image: virtual address minus physical address.
pub const KERNEL: u64 = 0xffff_ffff_8000_0000;

pub fn phys_to_virt(pa: u64) -> *mut u8 {
    (DIRECT_MAP + pa) as *mut u8
}

/// Physical memory as bytes. Only for memory nobody writes to, like firmware tables.
pub fn phys_bytes(pa: u64, len: usize) -> &'static [u8] {
    // SAFETY: during boot the loader maps the first 4 GiB; callers read firmware tables then.
    unsafe { core::slice::from_raw_parts(phys_to_virt(pa), len) }
}

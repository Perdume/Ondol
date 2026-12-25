//! Compiles `kernel/src/mm/{vma,space,user,reserve,reclaim,swap}.rs` and `kernel/src/syscall/mem.rs` as
//! they are, with stand-ins for everything below and beside them. The stand-ins are stricter than the hardware:
//! frames are poisoned, the TLB keeps every entry until told otherwise, and sleeping inside a
//! `KCell` borrow is an error.
#![cfg(test)]
#![allow(dead_code)]

extern crate alloc;

macro_rules! kprintln {
    ($($t:tt)*) => { drop(format!($($t)*)) };
}

mod fake;
mod fuzz;
mod tests;

use fake::{arch, drivers, errno, proc, sched, sync, vfs};

#[path = "."]
mod mm {
    pub use crate::fake::{frame, memcg, paging, tlb};
    pub const PAGE: usize = 4096;
    pub fn phys_to_virt(pa: u64) -> *mut u8 {
        pa as *mut u8
    }
    #[path = "../../../../kernel/src/mm/reclaim.rs"]
    pub mod reclaim;
    #[path = "../../../../kernel/src/mm/reserve.rs"]
    pub mod reserve;
    #[path = "../../../../kernel/src/mm/space.rs"]
    pub mod space;
    #[path = "../../../../kernel/src/mm/swap.rs"]
    pub mod swap;
    #[path = "../../../../kernel/src/mm/user.rs"]
    pub mod user;
    #[path = "../../../../kernel/src/mm/vma.rs"]
    pub mod vma;
}

#[path = "."]
mod syscall {
    #[path = "../../../../kernel/src/syscall/mem.rs"]
    pub mod mem;
}

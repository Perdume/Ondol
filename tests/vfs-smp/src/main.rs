//! The kernel's VFS and file system calls on real CPUs, with everybody after the same files.
//!
//! `kernel/src/vfs`, `kernel/src/syscall/file*`, `sync.rs`, `mm/frame.rs` and `mm/user.rs` are compiled as they
//! are, and so is the file system crate, on a disk in memory. `world.rs` and `space.rs` play the rest of the
//! kernel. Under QEMU a CPU gets into the same few instructions as another one now and then; here it happens
//! thousands of times a second.
//!
//!     cargo run --release [-- SECONDS [TEST [SEED]]]
#![allow(dead_code, unused_imports, deprecated, clippy::all)]

extern crate alloc;

macro_rules! kprintln {
    ($($arg:tt)*) => { eprintln!($($arg)*) };
}

#[path = "../../../kernel/src/alarm.rs"]
mod alarm;
#[path = "../../../kernel/src/errno.rs"]
mod errno;
#[path = "../../../kernel/src/sync.rs"]
mod sync;
mod syscall {
    // `src/syscall` is a link to the kernel's.
    pub mod file;
    pub use crate::world::misc;
}
#[path = "../../../kernel/src/vfs/mod.rs"]
mod vfs;
mod world;
use world::{arch, drivers, net, panic, pipe, proc, sched, tty};

#[path = "."]
mod mm {
    #[path = "../../../kernel/src/mm/frame.rs"]
    pub mod frame;
    #[path = "../../../kernel/src/mm/pieces.rs"]
    pub mod pieces;
    #[path = "space.rs"]
    pub mod space;
    #[path = "../../../kernel/src/mm/user.rs"]
    pub mod user;
    pub use frame::Frame;

    pub const PAGE: usize = 4096;
    pub const RAM: usize = 256 << 20;
    const DIRECT_MAP: u64 = 0x5000_0000_0000;

    pub fn power_on() {
        unsafe extern "C" {
            fn mmap(at: u64, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> u64;
        }
        // SAFETY: a fresh piece of memory at a place that nobody uses.
        assert!(unsafe { mmap(DIRECT_MAP, RAM, 3, 0x2 | 0x20 | 0x10, -1, 0) } == DIRECT_MAP);
    }
    pub fn phys_to_virt(pa: u64) -> *mut u8 {
        (DIRECT_MAP + pa) as *mut u8
    }
    pub mod reserve {
        pub fn make_room(_: usize) -> crate::errno::Res<()> {
            Ok(())
        }
        pub fn is_left(n: usize) -> bool {
            super::frame::free_pages() > n + 64
        }
    }
    pub mod tlb {
        pub fn service() {}
    }
}

mod tests;
use std::time::Duration;

fn main() {
    let arg = |i| std::env::args().nth(i);
    let time = Duration::from_secs_f64(arg(1).map_or(2.0, |a| a.parse().unwrap()));
    let what = arg(2).unwrap_or_default();
    let seed = arg(3).map_or_else(|| arch::realtime_ns() % 1_000_000, |a| a.parse().unwrap());
    std::panic::set_hook(Box::new(|i| {
        let trace = std::backtrace::Backtrace::force_capture().to_string();
        let ours = |l: &&str| l.contains("./src/") || l.contains("/kernel/") || l.contains("/fs/src/");
        eprintln!("{i}\n{}", trace.lines().filter(ours).collect::<Vec<_>>().join("\n"));
        std::process::abort()
    }));
    println!("seed {seed}");
    mm::power_on();
    drivers::power_on();
    sched::become_task(99, None);
    let e820 = |base, len, kind| arch::boot::E820 { base, len, kind };
    mm::frame::init(&arch::boot::BootInfo {
        map: vec![e820(0, 0x9_fc00, 1), e820(0x10_0000, mm::RAM as u64 - 0x10_0000, 1)],
        kernel_pa: 0x20_0000,
        kernel_len: 0x12_3456,
    });
    ondol_fs::format(&drivers::Partition, &ondol_fs::Format::default()).unwrap_or_else(|e| panic!("format: {}", e.0));
    vfs::init();
    tests::run(time, &what, seed);
}

//! Ondol: a small operating system that runs unmodified static Linux programs on x86-64.
#![no_std]
#![no_main]

extern crate alloc;

#[macro_use]
mod arch;
mod alarm;
mod cmdline;
mod drivers;
mod errno;
mod klog;
mod launcher;
mod mm;
mod net;
mod panic;
mod pipe;
mod proc;
mod sched;
#[cfg(feature = "selftest")]
mod selftest;
mod sync;
mod syscall;
mod tty;
mod vfs;

use arch::boot::BootInfo;
use arch::pvh;

/// From `arch::boot`: what stage2 has left, or if there is none, what the host has.
extern "C" fn kernel_main(boot_pa: u64, start_info: u64) -> ! {
    arch::desc::init(); // before the first lock
    arch::uart::init();
    arch::trap::init();
    arch::irq::init_early();
    arch::cpu::init();
    let boot = if boot_pa != 0 { BootInfo::read(boot_pa) } else { pvh::take_over(start_info) };
    if let Some(why) = pvh::direct().and_then(|d| d.fault) {
        panic!("{why}");
    }
    mm::frame::init(&boot);
    arch::acpi::init();
    arch::trap::init_stubs();
    mm::paging::init(&boot);
    arch::desc::hide();
    arch::cpu::enable_smap();
    arch::time::init();
    arch::apic::init(arch::irq::is_legacy());
    arch::irq::init();
    arch::rand::init();
    kprintln!(
        "ondol: {} MiB RAM, TSC {} MHz, {}",
        mm::frame::total_pages() / 256,
        arch::time::tsc_khz() / 1000,
        arch::cpu::describe()
    );
    cmdline::init();
    sched::init();
    arch::apic::start_timer();
    arch::smp::start_others();
    sched::spawn_kernel(bring_up);
    sched::exit_current()
}

/// The rest of the start needs to sleep, so it runs as a task.
fn bring_up() -> ! {
    drivers::init();
    drivers::channels();
    #[cfg(feature = "selftest")]
    selftest::run();
    #[cfg_attr(feature = "selftest", allow(unreachable_code))]
    {
        tty::init();
        proc::ns::init(); // for the /proc that is mounted next
        vfs::init();
        mm::memcg::init();
        mm::reclaim::init();
        net::init();
        arch::uart::enable_input();
        proc::start_init();
        arch::time::find_second();
        sched::exit_current()
    }
}

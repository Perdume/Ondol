//! System calls: from register values to kernel functions and back.

mod events;
pub mod file;
pub mod mem;
pub mod misc;
mod net;
mod proc;
mod signal;
mod time;

pub use file::{find_socket, make_socket};
pub use misc::uname;

use crate::arch::TrapFrame;
use crate::errno::{Errno, Res};
use crate::proc::space;
use crate::mm::reserve;
use crate::vfs;

/// Runs the system call that `tf` asks for and leaves its result in rax.
pub fn dispatch(tf: &mut TrapFrame) {
    if !reserve::admit_syscall() {
        return; // killed
    }
    let a = [tf.rdi, tf.rsi, tf.rdx, tf.r10, tf.r8, tf.r9];
    let result = call(tf, &a);
    // `rt_sigreturn` has just replaced all registers, rax included.
    if let Some(r) = result {
        tf.rax = match r {
            Ok(v) => v,
            Err(e) => (e.0 as i64).wrapping_neg() as u64,
        };
    }
    vfs::tick();
}

fn call(tf: &mut TrapFrame, a: &[u64; 6]) -> Option<Res<u64>> {
    let nr = tf.orig_rax as u32 as u64;
    if makes_things(nr)
        && let Err(e) = reserve::make_room(0)
    {
        return Some(Err(e));
    }
    Some(match nr {
        9 => mem::mmap(*a),
        10 => mem::mprotect(*a),
        11 => mem::munmap(*a),
        12 => mem::brk(*a),
        13 => signal::sigaction(a),
        14 => signal::sigprocmask(a),
        15 => {
            crate::proc::signal::sigreturn(tf);
            return None;
        }
        22 => misc::pipe2(a[0], 0),
        24 => proc::sched_yield(),
        25 => mem::mremap(*a),
        26 => mem::msync(*a),
        27 => mem::mincore(*a),
        28 => mem::madvise(*a),
        34 => signal::pause(),
        35 => time::nanosleep(a[0], a[1]),
        36 => time::getitimer(a[0], a[1]),
        37 => time::alarm(a[0]),
        38 => time::setitimer(a[0], a[1], a[2]),
        39 => proc::getpid(),
        41..=55 | 288 | 299 | 307 => net::call(nr, a),
        56 => proc::clone(tf, a),
        57 => proc::fork(tf),
        58 => proc::vfork(tf),
        59 => proc::execve(tf, a),
        60 => proc::exit(a[0]),
        61 => proc::wait4(a),
        62 => signal::kill(a[0], a[1]),
        63 => misc::sys_uname(a[0]),
        96 => time::gettimeofday(a[0], a[1]),
        97 => proc::getrlimit(a[0], a[1]),
        98 => proc::getrusage(a[0], a[1]),
        99 => misc::sysinfo(a[0]),
        100 => proc::times(a[0]),
        101 => proc::ptrace(a[0], a[1]),
        103 => crate::klog::syslog(a[0] as u32, a[1], a[2] as i32),
        102 | 104 | 107 | 108 => proc::getid(nr),
        105 | 106 | 113 | 114 | 117 | 119 | 122 | 123 => proc::setid(nr, a),
        109 => proc::setpgid(a[0], a[1]),
        110 => proc::getppid(),
        111 => proc::getpgid(0),
        112 => proc::setsid(),
        115 => proc::getgroups(a[0], a[1]),
        116 => proc::setgroups(a[0], a[1]),
        118 | 120 => proc::getresid(nr, a),
        121 => proc::getpgid(a[0]),
        124 => proc::getsid(a[0]),
        127 => signal::sigpending(a[0], a[1]),
        128 => signal::sigtimedwait(a),
        129 => signal::sigqueueinfo(a[0], a[1], a[2]),
        130 => signal::sigsuspend(a[0], a[1]),
        131 => signal::sigaltstack(tf.rsp, a[0], a[1]),
        135 => misc::personality(a[0]),
        140 => proc::getpriority(a[0], a[1]),
        141 => proc::setpriority(a[0], a[1], a[2]),
        143 => proc::sched_getparam(a[0], a[1]),
        144 => proc::sched_setscheduler(a[0], a[1], a[2]),
        145 => proc::sched_getscheduler(a[0]),
        146 | 147 => proc::sched_priority_range(nr, a[0]),
        149 => mem::mlock(*a),
        150 => mem::munlock(*a),
        151 => mem::mlockall(*a),
        152 => mem::munlockall(*a),
        157 => proc::prctl(a),
        158 => proc::arch_prctl(a[0], a[1]),
        160 => proc::setrlimit(a[0], a[1]),
        164 => time::settimeofday(a[0]),
        169 => misc::reboot(a),
        170 | 171 => misc::set_name(nr, a[0], a[1]),
        186 => proc::gettid(),
        200 => signal::tkill(a[0], a[1]),
        201 => time::time(a[0]),
        202 => proc::futex(a),
        203 => proc::sched_setaffinity(a),
        204 => proc::sched_getaffinity(a),
        213 => events::epoll_create_old(a[0]),
        218 => proc::set_tid_address(a[0]),
        227 => time::clock_settime(a[0], a[1]),
        228 => time::clock_gettime(a[0], a[1]),
        229 => time::clock_getres(a[0], a[1]),
        230 => time::clock_nanosleep(a),
        231 => proc::exit_group(a[0]),
        232 => events::epoll_wait(a),
        233 => events::epoll_ctl(a[0], a[1], a[2], a[3]),
        234 => signal::tgkill(a[0], a[1], a[2]),
        247 => proc::waitid(a),
        272 => proc::unshare(a[0]),
        281 => events::epoll_pwait(a),
        282 => events::signalfd(a[0], a[1], a[2], 0),
        283 => events::timerfd_create(a[0], a[1] as u32),
        284 => events::eventfd(a[0], 0),
        286 => events::timerfd_settime(a[0], a[1] as u32, a[2], a[3]),
        287 => events::timerfd_gettime(a[0], a[1]),
        289 => events::signalfd(a[0], a[1], a[2], a[3] as u32),
        290 => events::eventfd(a[0], a[1] as u32),
        291 => events::epoll_create(a[0] as u32),
        293 => misc::pipe2(a[0], a[1] as u32),
        302 => proc::prlimit(a),
        308 => events::setns(a[0], a[1]),
        309 => misc::getcpu(a[0], a[1]),
        318 => misc::getrandom(a[0], a[1], a[2]),
        322 => proc::execveat(tf, a),
        325 => mem::mlock2(*a),
        424 => events::pidfd_send_signal(a[0], a[1], a[2], a[3]),
        434 => events::pidfd_open(a[0], a[1] as u32),
        441 => events::epoll_pwait2(a),
        _ => match file_call(nr, a) {
            Some(r) => r.map(|v| v as u64),
            None => {
                kprintln!("system call {nr} does not exist here ({a:x?})");
                Err(Errno::ENOSYS)
            }
        },
    })
}

fn file_call(nr: u64, a: &[u64; 6]) -> Option<Res<usize>> {
    loop {
        match file::call(nr, a) {
            // Nothing has happened yet.
            Some(Err(Errno::ECOPYUP)) => {
                if let Err(e) = vfs::provide() {
                    return Some(Err(e));
                }
            }
            r => return r,
        }
    }
}

/// Calls after which the kernel has to remember more than before. When memory is short they are
/// the ones to fail, so that everything that ends something still works.
fn makes_things(nr: u64) -> bool {
    matches!(
        nr,
        2 | 9 | 10 | 12 | 22 | 25 | 32 | 33 | 41 | 43 | 53 | 56..=59 | 72 | 73 | 82 | 83 | 85 | 86 | 88 | 129 | 133 | 213
            | 233 | 257..=259 | 264..=266 | 282..=284 | 288..=293 | 297 | 316 | 322 | 434 | 437
    )
}

// --- structures in user memory --------------------------------------------------------------

/// Copies `N` bytes from the program.
fn fetch<const N: usize>(va: u64) -> Res<[u8; N]> {
    let mut b = [0; N];
    space().copy_in(va, &mut b)?;
    Ok(b)
}

/// Copies bytes to the program.
fn store(va: u64, b: &[u8]) -> Res<()> {
    space().copy_out(va, b)
}

/// Like `store`, but a null pointer means that the program does not want to know.
fn store_opt(va: u64, b: &[u8]) -> Res<()> {
    if va == 0 { Ok(()) } else { store(va, b) }
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn set_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn set_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

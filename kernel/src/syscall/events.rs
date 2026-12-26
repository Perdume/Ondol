//! System calls about epoll and about files that stand for events.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::file::wait_mask;
use super::{fetch, set_u32, set_u64, signal::signo, store, store_opt, time, u32_at, u64_at};
use crate::errno::{Errno, Res};
use crate::proc::{self, current, signal};
use crate::vfs::abi::{O_CLOEXEC, O_NONBLOCK};
use crate::vfs::epoll::{Epoll, special};
use crate::vfs::events::{EventFd, PidFd, SignalFd, TimerFd};
use crate::vfs::{FdTable, File};

/// Flags for every call here that makes a descriptor.
const COMMON: u32 = O_CLOEXEC | O_NONBLOCK;

fn files() -> Arc<FdTable> {
    current().files.with(|f| f.clone())
}

fn install(flags: u32, make: impl FnOnce(u32) -> Res<Arc<dyn File>>) -> Res<u64> {
    let files = files();
    let seat = files.reserve(0)?;
    Ok(seat.fill(make(flags & O_NONBLOCK)?, flags & O_CLOEXEC != 0) as u64)
}

pub fn epoll_create(flags: u32) -> Res<u64> {
    if flags & !O_CLOEXEC != 0 {
        return Err(Errno::EINVAL);
    }
    install(flags, |f| Ok(Epoll::new(f)?))
}

pub fn epoll_create_old(size: u64) -> Res<u64> {
    if size as i32 <= 0 { Err(Errno::EINVAL) } else { epoll_create(0) }
}

pub fn epoll_ctl(epfd: u64, op: u64, fd: u64, event: u64) -> Res<u64> {
    const ADD: u32 = 1;
    const DEL: u32 = 2;
    const MOD: u32 = 3;
    // `struct epoll_event` is packed.
    let b = if op as u32 == DEL { [0; 12] } else { fetch::<12>(event)? };
    let (events, data) = (u32_at(&b, 0), u64_at(&b, 4));
    let files = files();
    let (epoll, file) = (files.get(epfd as i32)?, files.get(fd as i32)?);
    if file.status().is_path() {
        return Err(Errno::EBADF);
    }
    if file.inode().is_some_and(|i| i.is_reg() || i.is_dir()) {
        return Err(Errno::EPERM);
    }
    let set = special::<Epoll>(&*epoll).filter(|_| !Arc::ptr_eq(&epoll, &file)).ok_or(Errno::EINVAL)?;
    match op as u32 {
        ADD => set.add(fd as i32, &file, events, data)?,
        DEL => set.remove(fd as i32, &file)?,
        MOD => set.change(fd as i32, &file, events, data)?,
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}

fn epoll_wait_for(epfd: u64, out: u64, max: u64, timeout: Option<u64>) -> Res<u64> {
    let max = max as i32;
    if max <= 0 || max > i32::MAX / 12 {
        return Err(Errno::EINVAL);
    }
    let file = files().get(epfd as i32)?;
    let set = special::<Epoll>(&*file).ok_or(Errno::EINVAL)?;
    let end = timeout.map(|t| crate::arch::now_ns().saturating_add(t));
    let ready = set.wait(max as usize, end)?;
    let bytes: Vec<u8> = ready
        .iter()
        .flat_map(|(events, data)| {
            let mut b = [0; 12];
            set_u32(&mut b, 0, *events);
            set_u64(&mut b, 4, *data);
            b
        })
        .collect();
    store(out, &bytes)?;
    Ok(ready.len() as u64)
}

pub fn epoll_wait(a: &[u64; 6]) -> Res<u64> {
    epoll_wait_for(a[0], a[1], a[2], u64::try_from(a[3] as i32).ok().map(|ms| ms * 1_000_000))
}

pub fn epoll_pwait(a: &[u64; 6]) -> Res<u64> {
    wait_mask(a[4], a[5])?;
    epoll_wait(a)
}

pub fn epoll_pwait2(a: &[u64; 6]) -> Res<u64> {
    let timeout = if a[3] == 0 { None } else { Some(time::timespec(a[3])?) };
    wait_mask(a[4], a[5])?;
    epoll_wait_for(a[0], a[1], a[2], timeout)
}

pub fn eventfd(count: u64, flags: u32) -> Res<u64> {
    const EFD_SEMAPHORE: u32 = 1;
    if flags & !(COMMON | EFD_SEMAPHORE) != 0 {
        return Err(Errno::EINVAL);
    }
    install(flags, |f| Ok(EventFd::new(count as u32, flags & EFD_SEMAPHORE != 0, f)?))
}

pub fn timerfd_create(clock: u64, flags: u32) -> Res<u64> {
    if flags & !COMMON != 0 {
        return Err(Errno::EINVAL);
    }
    // The time of day, the time since the start, and both again as clocks that would wake the machine.
    let is_day = match clock {
        0 | 8 => true,
        1 | 7 | 9 => false,
        _ => return Err(Errno::EINVAL),
    };
    install(flags, |f| Ok(TimerFd::new(is_day, f)?))
}

fn timer_bytes((left, interval): (u64, u64)) -> [u8; 32] {
    let mut b = [0; 32];
    b[..16].copy_from_slice(&time::timespec_bytes(interval));
    b[16..].copy_from_slice(&time::timespec_bytes(left));
    b
}

pub fn timerfd_settime(fd: u64, flags: u32, new: u64, old: u64) -> Res<u64> {
    const ABSOLUTE: u32 = 1;
    const CANCEL_ON_SET: u32 = 2;
    if flags & !(ABSOLUTE | CANCEL_ON_SET) != 0 {
        return Err(Errno::EINVAL);
    }
    let (interval, first) = (time::timespec(new)?, time::timespec(new.wrapping_add(16))?);
    let file = files().get(fd as i32)?;
    let timer = special::<TimerFd>(&*file).ok_or(Errno::EINVAL)?;
    let before = timer.set(first, interval, flags & ABSOLUTE != 0, flags & CANCEL_ON_SET != 0);
    store_opt(old, &timer_bytes(before))?;
    Ok(0)
}

pub fn timerfd_gettime(fd: u64, out: u64) -> Res<u64> {
    let file = files().get(fd as i32)?;
    let timer = special::<TimerFd>(&*file).ok_or(Errno::EINVAL)?;
    store(out, &timer_bytes(timer.left()))?;
    Ok(0)
}

pub fn signalfd(fd: u64, mask: u64, size: u64, flags: u32) -> Res<u64> {
    if size != 8 || flags & !COMMON != 0 {
        return Err(Errno::EINVAL);
    }
    let mask = u64::from_le_bytes(fetch(mask)?);
    if fd as i32 == -1 {
        return install(flags, |f| Ok(SignalFd::new(mask, f)?));
    }
    let file = files().get(fd as i32)?;
    special::<SignalFd>(&*file).ok_or(Errno::EINVAL)?.mask.store(mask, Ordering::Relaxed);
    crate::sched::POLL.wake_all();
    Ok(fd)
}

pub fn setns(fd: u64, kind: u64) -> Res<u64> {
    let file = files().get(fd as i32)?;
    crate::vfs::setns(&*file, kind).map(|()| 0)
}

pub fn pidfd_open(pid: u64, flags: u32) -> Res<u64> {
    if flags & !O_NONBLOCK != 0 || pid as i32 <= 0 {
        return Err(Errno::EINVAL);
    }
    let Some(p) = proc::by_number(pid as u32) else {
        // Threads other than the first cannot be named like this.
        return Err(if proc::thread_by_number(pid as u32).is_some() { Errno::EINVAL } else { Errno::ESRCH });
    };
    install(flags | O_CLOEXEC, |f| Ok(PidFd::new(p, f)?))
}

pub fn pidfd_send_signal(fd: u64, sig: u64, info: u64, flags: u64) -> Res<u64> {
    if flags as u32 != 0 {
        return Err(Errno::EINVAL);
    }
    let file = files().get(fd as i32)?;
    let p = &special::<PidFd>(&*file).ok_or(Errno::EBADF)?.process;
    let sig = signo(sig)?;
    let given = match info {
        0 => signal::SigInfo::user(sig),
        _ => {
            let i = signal::SigInfo::from_bytes(&fetch(info)?);
            if i.signo != sig {
                return Err(Errno::EINVAL);
            }
            signal::may_forge(&i, p)?;
            i
        }
    };
    if p.is_zombie() {
        return Err(Errno::ESRCH);
    }
    if !signal::may_signal(p, sig) {
        return Err(Errno::EPERM);
    }
    if sig != 0 {
        signal::send_queued(p, given)?;
    }
    Ok(0)
}

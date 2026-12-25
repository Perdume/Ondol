//! System calls about signals.

use super::{fetch, set_u32, set_u64, store, store_opt, time, u32_at, u64_at};
use crate::arch::now_ns;
use crate::errno::{Errno, Res};
use crate::proc::signal::{self, AltStack, SIGINFO_SIZE, SIGKILL, SIGSTOP, SigAction, SigInfo};
use crate::proc::{self, current};
use crate::sched;

const SET_SIZE: u64 = 8;

/// A signal number; 0, which only asks whether the target exists, is up to the caller.
fn signo(v: u64) -> Res<u32> {
    if v as u32 > 64 { Err(Errno::EINVAL) } else { Ok(v as u32) }
}

pub fn sigaction(a: &[u64; 6]) -> Res<u64> {
    let [sig, new, old, size, ..] = *a;
    let sig = signo(sig)?;
    if size != SET_SIZE || sig == 0 {
        return Err(Errno::EINVAL);
    }
    let act = if new == 0 { None } else { Some(fetch::<32>(new)?) };
    if act.is_some() && (sig == SIGKILL || sig == SIGSTOP) {
        return Err(Errno::EINVAL);
    }
    let p = current();
    let before = match act {
        None => p.action(sig),
        Some(b) => {
            let [handler, flags, restorer, mask] = [0, 8, 16, 24].map(|at| u64_at(&b, at));
            p.set_action(sig, SigAction { handler, flags, restorer, mask })
        }
    };
    let mut b = [0; 32];
    for (i, v) in [before.handler, before.flags, before.restorer, before.mask].into_iter().enumerate() {
        set_u64(&mut b, i * 8, v);
    }
    store_opt(old, &b)?;
    Ok(0)
}

pub fn sigprocmask(a: &[u64; 6]) -> Res<u64> {
    let [how, new, old, size, ..] = *a;
    if size != SET_SIZE {
        return Err(Errno::EINVAL);
    }
    let before = signal::blocked();
    if new != 0 {
        let set = u64::from_le_bytes(fetch(new)?);
        signal::set_blocked(match how as u32 {
            0 => before | set,
            1 => before & !set,
            2 => set,
            _ => return Err(Errno::EINVAL),
        });
    }
    store_opt(old, &before.to_le_bytes())?;
    Ok(0)
}

pub fn sigpending(out: u64, size: u64) -> Res<u64> {
    if size > SET_SIZE {
        return Err(Errno::EINVAL);
    }
    store(out, &signal::pending_set().to_le_bytes()[..size as usize])?;
    Ok(0)
}

fn sleep_for_signal() -> Res<u64> {
    sched::sleep_until(u64::MAX);
    Err(Errno::ERESTARTNOHAND)
}

pub fn pause() -> Res<u64> {
    sleep_for_signal()
}

pub fn sigsuspend(mask: u64, size: u64) -> Res<u64> {
    if size != SET_SIZE {
        return Err(Errno::EINVAL);
    }
    signal::temp_sigmask(u64::from_le_bytes(fetch(mask)?));
    sleep_for_signal()
}

pub fn sigtimedwait(a: &[u64; 6]) -> Res<u64> {
    let [set, info, timeout, size, ..] = *a;
    if size != SET_SIZE {
        return Err(Errno::EINVAL);
    }
    let set = u64::from_le_bytes(fetch(set)?);
    let end = if timeout == 0 { None } else { Some(now_ns().saturating_add(time::timespec(timeout)?)) };
    let got = signal::wait_for(set, end)?;
    store_opt(info, &got.to_bytes())?;
    Ok(got.signo as u64)
}

pub fn sigaltstack(rsp: u64, new: u64, old: u64) -> Res<u64> {
    const SS_ONSTACK: u32 = 1;
    const SS_DISABLE: u32 = 2;
    const MIN_SIZE: u64 = 2048;
    let before = signal::altstack();
    if new != 0 {
        let b = fetch::<24>(new)?;
        if before.contains(rsp) {
            return Err(Errno::EPERM);
        }
        signal::set_altstack(match u32_at(&b, 8) {
            SS_DISABLE => AltStack::NONE,
            0 | SS_ONSTACK if u64_at(&b, 16) < MIN_SIZE => return Err(Errno::ENOMEM),
            0 | SS_ONSTACK => AltStack { sp: u64_at(&b, 0), size: u64_at(&b, 16) },
            _ => return Err(Errno::EINVAL),
        });
    }
    let mut b = [0; 24];
    set_u64(&mut b, 0, before.sp);
    set_u32(&mut b, 8, if !before.enabled() { SS_DISABLE } else { before.contains(rsp) as u32 });
    set_u64(&mut b, 16, before.size);
    store_opt(old, &b)?;
    Ok(0)
}

// --- sending --------------------------------------------------------------------------------

pub fn kill(pid: u64, sig: u64) -> Res<u64> {
    let (pid, sig) = (pid as i32, signo(sig)?);
    let info = SigInfo::user(sig);
    let me = current();
    let (own, group) = (me.pid, me.pgid());
    let to_group = |g: u32| signal::send_many(info, |p| p.pgid() == g, |p| signal::may_signal(p, sig));
    match pid {
        1.. => {
            let by_thread = || proc::find_thread(pid as u32).map(|t| t.proc().clone());
            let p = proc::find(pid as u32).or_else(by_thread).ok_or(Errno::ESRCH)?;
            if !signal::may_signal(&p, sig) {
                return Err(Errno::EPERM);
            }
            if sig != 0 {
                signal::send(&p, info);
            }
            Ok(())
        }
        0 => to_group(group),
        -1 => signal::send_many(info, |p| p.pid != 1 && p.pid != own, |p| signal::may_signal(p, sig)),
        _ => to_group(pid.unsigned_abs()),
    }
    .map(|()| 0)
}

fn kill_thread(pid: Option<u32>, tid: u64, sig: u64) -> Res<u64> {
    let (tid, sig) = (tid as i32, signo(sig)?);
    if tid <= 0 || pid.is_some_and(|p| p as i32 <= 0) {
        return Err(Errno::EINVAL);
    }
    let Some(t) = proc::find_thread(tid as u32) else {
        // A zombie still has its number, and signals to it get lost without complaint.
        return if proc::find(tid as u32).is_some() { Ok(0) } else { Err(Errno::ESRCH) };
    };
    if pid.is_some_and(|p| p != t.proc().pid) {
        return Err(Errno::ESRCH);
    }
    if !signal::may_signal(t.proc(), sig) {
        return Err(Errno::EPERM);
    }
    if sig != 0 {
        signal::send_thread(&t, SigInfo::thread(sig))?;
    }
    Ok(0)
}

pub fn tkill(tid: u64, sig: u64) -> Res<u64> {
    kill_thread(None, tid, sig)
}

pub fn tgkill(pid: u64, tid: u64, sig: u64) -> Res<u64> {
    kill_thread(Some(pid as u32), tid, sig)
}

/// `rt_sigqueueinfo`: like `kill`, with a value for the receiver.
pub fn sigqueueinfo(pid: u64, sig: u64, info: u64) -> Res<u64> {
    let sig = signo(sig)?;
    let mut i = SigInfo::from_bytes(&fetch::<SIGINFO_SIZE>(info)?);
    i.signo = sig;
    let p = proc::find(pid as u32).ok_or(Errno::ESRCH)?;
    // Codes from 0 up, and tkill's, are the kernel's word; nobody may forge them for others.
    if (i.code >= 0 || i.code == -6) && p.pid != current().pid {
        return Err(Errno::EPERM);
    }
    if !signal::may_signal(&p, sig) {
        return Err(Errno::EPERM);
    }
    if sig != 0 {
        signal::send_queued(&p, i)?;
    }
    Ok(0)
}

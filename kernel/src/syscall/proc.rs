//! System calls about processes, threads, identities and limits.

use core::sync::atomic::Ordering::Relaxed;

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::time::timeval_bytes;
use super::{fetch, set_u64, store, store_opt, time, u64_at};
use crate::arch::{TrapFrame, now_ns, realtime_ns};
use crate::errno::{Errno, Res};
use crate::mm::space::USER_END;
use crate::proc::signal::{SIGCHLD, SigInfo};
use crate::proc::{self, Process, RLIM_COUNT, RLIMIT_NOFILE, Selector, Times, Waited, current, futex, id_of, number_of};
use crate::sched::{self, Task};
use crate::vfs::epoll::special;
use crate::vfs::events::PidFd;

const NS_PER_CLOCK: u64 = 10_000_000;

// --- starting and ending --------------------------------------------------------------------

pub fn fork(tf: &TrapFrame) -> Res<u64> {
    proc::clone(tf, SIGCHLD as u64, 0, 0, 0, 0).map(u64::from)
}

pub fn vfork(tf: &TrapFrame) -> Res<u64> {
    proc::clone(tf, proc::VFORK_FLAGS, 0, 0, 0, 0).map(u64::from)
}

pub fn clone(tf: &TrapFrame, a: &[u64; 6]) -> Res<u64> {
    proc::clone(tf, a[0], a[1], a[2], a[3], a[4]).map(u64::from)
}

pub fn unshare(flags: u64) -> Res<u64> {
    proc::unshare(flags).map(|()| 0)
}

pub fn execve(tf: &mut TrapFrame, a: &[u64; 6]) -> Res<u64> {
    proc::execve(tf, a[0], a[1], a[2]).map(|()| 0)
}

pub fn execveat(tf: &mut TrapFrame, a: &[u64; 6]) -> Res<u64> {
    proc::execveat(tf, a[0] as i32, a[1], a[2], a[3], a[4] as u32).map(|()| 0)
}

pub fn exit(code: u64) -> Res<u64> {
    proc::exit_one(code as i32);
    Ok(0)
}

pub fn exit_group(code: u64) -> Res<u64> {
    proc::exit_group(code as i32);
    Ok(0)
}

fn rusage(t: (u64, u64), max_rss_kib: u64) -> [u8; 144] {
    let mut b = [0; 144];
    b[..16].copy_from_slice(&timeval_bytes(t.0));
    b[16..32].copy_from_slice(&timeval_bytes(t.1));
    set_u64(&mut b, 32, max_rss_kib);
    b
}

fn store_rusage(va: u64, w: Option<&Waited>) -> Res<()> {
    let b = match w {
        Some(w) => rusage((w.times.user + w.times.children_user, w.times.system + w.times.children_system), w.max_rss_kib),
        None => [0; 144],
    };
    store_opt(va, &b)
}

pub fn wait4(a: &[u64; 6]) -> Res<u64> {
    let [pid, status, options, usage, ..] = *a;
    let (pid, options) = (pid as i32, options as u32);
    let allowed = proc::WNOHANG | proc::WUNTRACED | proc::WCONTINUED | proc::WNOTHREAD | proc::WCLONE | proc::WALL;
    if options & !allowed != 0 {
        return Err(Errno::EINVAL);
    }
    let who = match pid {
        i32::MIN => return Err(Errno::ESRCH),
        -1 => Selector::Any,
        0 => Selector::Group(current().pgid()),
        1.. => Selector::Pid(id_of(pid as u32)),
        _ => Selector::Group(id_of(pid.unsigned_abs())),
    };
    let Some(w) = proc::wait(who, options | proc::WEXITED)? else { return Ok(0) };
    store_opt(status, &w.status.to_le_bytes())?;
    store_rusage(usage, Some(&w))?;
    Ok(w.pid as u64)
}

pub fn waitid(a: &[u64; 6]) -> Res<u64> {
    let [kind, id, info, options, usage, _] = *a;
    let options = options as u32;
    let events = proc::WEXITED | proc::WUNTRACED | proc::WCONTINUED;
    let allowed = events | proc::WNOHANG | proc::WNOWAIT | proc::WNOTHREAD | proc::WCLONE | proc::WALL;
    if options & !allowed != 0 || options & events == 0 {
        return Err(Errno::EINVAL);
    }
    let who = match (kind as u32, id as i32) {
        (0, _) => Selector::Any,
        (1, 1..) => Selector::Pid(id_of(id as u32)),
        (2, 0) => Selector::Group(current().pgid()),
        (2, 1..) => Selector::Group(id_of(id as u32)),
        (3, _) => {
            let file = current().files.with(|f| f.clone()).get(id as i32)?;
            let fd = special::<PidFd>(&*file).ok_or(Errno::EBADF)?;
            if file.status().nonblock() && options & proc::WNOHANG == 0 {
                // Says EAGAIN where a caller that does not want to wait would be told nothing.
                let w = proc::wait(Selector::Pid(fd.process.pid), options | proc::WNOHANG | proc::WNOWAIT)?;
                w.ok_or(Errno::EAGAIN)?;
            }
            Selector::Pid(fd.process.pid)
        }
        _ => return Err(Errno::EINVAL),
    };
    let w = proc::wait(who, options)?;
    let b = match &w {
        Some(w) => {
            let (code, value) = w.describe();
            SigInfo::child(SIGCHLD, code, w.pid, w.uid, value, 0, 0).to_bytes()
        }
        None => [0; 128],
    };
    store_opt(info, &b)?;
    if w.is_some() {
        store_rusage(usage, w.as_ref())?;
    }
    Ok(0)
}

// --- numbers and groups ---------------------------------------------------------------------

pub fn getpid() -> Res<u64> {
    Ok(current().id.own() as u64)
}

pub fn getppid() -> Res<u64> {
    Ok(number_of(current().ppid()) as u64)
}

pub fn gettid() -> Res<u64> {
    Ok(sched::current().th().own_number() as u64)
}

pub fn set_tid_address(va: u64) -> Res<u64> {
    sched::current().th().set_clear_tid(va);
    gettid()
}

/// The process a call names; 0 is the caller.
fn target(pid: u64) -> Res<Arc<Process>> {
    match pid as i32 {
        0 => Ok(current()),
        1.. => proc::by_number(pid as u32).ok_or(Errno::ESRCH),
        _ => Err(Errno::ESRCH),
    }
}

pub fn setpgid(pid: u64, pgid: u64) -> Res<u64> {
    // Negative numbers are too large ones for it, and neither exist nor are valid.
    let id = |n: u32| if n == 0 || n > i32::MAX as u32 { n } else { id_of(n) };
    proc::setpgid(id(pid as u32), id(pgid as u32)).map(|()| 0)
}

pub fn getpgid(pid: u64) -> Res<u64> {
    Ok(number_of(target(pid)?.pgid()) as u64)
}

pub fn getsid(pid: u64) -> Res<u64> {
    Ok(number_of(target(pid)?.sid()) as u64)
}

pub fn setsid() -> Res<u64> {
    proc::setsid().map(u64::from)
}

// --- credentials ----------------------------------------------------------------------------

pub fn getid(nr: u64) -> Res<u64> {
    let c = current().cred();
    Ok(match nr {
        102 => c.uid,
        104 => c.gid,
        107 => c.euid,
        _ => c.egid,
    } as u64)
}

pub fn getresid(nr: u64, a: &[u64; 6]) -> Res<u64> {
    let c = current().cred();
    let ids = if nr == 118 { [c.uid, c.euid, c.suid] } else { [c.gid, c.egid, c.sgid] };
    for (id, va) in ids.into_iter().zip(a) {
        store(*va, &id.to_le_bytes())?;
    }
    Ok(0)
}

/// `setuid` and its relatives. Root may become anybody; others may only switch between the real,
/// effective and saved identity they have.
pub fn setid(nr: u64, a: &[u64; 6]) -> Res<u64> {
    const KEEP: u32 = u32::MAX;
    let arg = [a[0] as u32, a[1] as u32, a[2] as u32];
    current().change_cred(|c| {
        let root = c.euid == 0;
        let user = matches!(nr, 105 | 113 | 117 | 122);
        let old = if user { [c.uid, c.euid, c.suid] } else { [c.gid, c.egid, c.sgid] };
        let [real, effective, saved] = old;
        let new = match nr {
            105 | 106 => {
                if arg[0] == KEEP {
                    return Err(Errno::EINVAL);
                }
                if root { [arg[0]; 3] } else { [real, arg[0], saved] }
            }
            113 | 114 => {
                let [r, e, _] = arg;
                let (r2, e2) = (if r == KEEP { real } else { r }, if e == KEEP { effective } else { e });
                // The saved identity follows when the real one is set or the effective one leaves it.
                let s2 = if r != KEEP || (e != KEEP && e2 != real) { e2 } else { saved };
                if !root && r != KEEP && r != real && r != effective {
                    return Err(Errno::EPERM);
                }
                [r2, e2, s2]
            }
            117 | 119 => core::array::from_fn(|i| if arg[i] == KEEP { old[i] } else { arg[i] }),
            // setfsuid, setfsgid: file access follows the effective identity here. The answer is the
            // identity in force, which is how callers find out.
            _ => return Ok(effective as u64),
        };
        let known = |id: u32| old.contains(&id);
        if !root && !(known(new[0]) && known(new[1]) && (known(new[2]) || nr == 113 || nr == 114)) {
            return Err(Errno::EPERM);
        }
        if user {
            [c.uid, c.euid, c.suid] = new;
        } else {
            [c.gid, c.egid, c.sgid] = new;
        }
        Ok(0)
    })
}

pub fn getgroups(size: u64, out: u64) -> Res<u64> {
    let groups = current().cred().groups;
    let size = size as i32;
    if size < 0 || (size > 0 && (size as usize) < groups.len()) {
        return Err(Errno::EINVAL);
    }
    if size > 0 {
        let b: Vec<u8> = groups.iter().flat_map(|g| g.to_le_bytes()).collect();
        store(out, &b)?;
    }
    Ok(groups.len() as u64)
}

pub fn setgroups(size: u64, list: u64) -> Res<u64> {
    let p = current();
    if p.cred().euid != 0 {
        return Err(Errno::EPERM);
    }
    if size > 65536 {
        return Err(Errno::EINVAL);
    }
    let mut b = Vec::new();
    b.try_reserve_exact(size as usize * 4).map_err(|_| Errno::ENOMEM)?;
    b.resize(size as usize * 4, 0u8);
    proc::space().copy_in(list, &mut b)?;
    let groups = b.chunks_exact(4).map(|g| u32::from_le_bytes(g.try_into().unwrap())).collect();
    // The old list is freed only after the lock is released.
    let old = p.change_cred(|c| if c.euid == 0 { Ok(core::mem::replace(&mut c.groups, groups)) } else { Err(Errno::EPERM) });
    old.map(|_| 0)
}

// --- limits and accounting ------------------------------------------------------------------

fn limit_bytes((cur, max): (u64, u64)) -> [u8; 16] {
    let mut b = [0; 16];
    set_u64(&mut b, 0, cur);
    set_u64(&mut b, 8, max);
    b
}

/// Returns the limit that was in force before.
fn change_limit(p: &Process, resource: u64, b: &[u8; 16]) -> Res<(u64, u64)> {
    /// Most descriptors a process can ever be allowed.
    const NR_OPEN: u64 = 1 << 20;
    let new = (u64_at(b, 0), u64_at(b, 8));
    if new.0 > new.1 {
        return Err(Errno::EINVAL);
    }
    let root = current().cred().euid == 0;
    p.set_rlimit(resource as u32, new, |old| {
        if (new.1 > old.1 && !root) || (resource as usize == RLIMIT_NOFILE && new.1 > NR_OPEN) {
            return Err(Errno::EPERM);
        }
        Ok(())
    })
}

fn resource(r: u64) -> Res<u64> {
    if (r as u32 as usize) < RLIM_COUNT { Ok(r as u32 as u64) } else { Err(Errno::EINVAL) }
}

pub fn getrlimit(r: u64, out: u64) -> Res<u64> {
    let r = resource(r)?;
    store(out, &limit_bytes(current().rlimit(r as u32)))?;
    Ok(0)
}

pub fn setrlimit(r: u64, new: u64) -> Res<u64> {
    let r = resource(r)?;
    change_limit(&current(), r, &fetch(new)?)?;
    Ok(0)
}

pub fn prlimit(a: &[u64; 6]) -> Res<u64> {
    let [pid, r, new, old, ..] = *a;
    let r = resource(r)?;
    let new = if new == 0 { None } else { Some(fetch(new)?) };
    let p = target(pid)?;
    let (me, them) = (current().cred(), p.cred());
    let same = [them.uid, them.euid, them.suid] == [me.uid; 3] && [them.gid, them.egid, them.sgid] == [me.gid; 3];
    if me.euid != 0 && p.pid != current().pid && !same {
        return Err(Errno::EPERM);
    }
    let before = match new {
        Some(b) => change_limit(&p, r, &b)?,
        None => p.rlimit(r as u32),
    };
    store_opt(old, &limit_bytes(before))?;
    Ok(0)
}

pub fn getrusage(who: u64, out: u64) -> Res<u64> {
    let p = current();
    let Times { user, system, children_user, children_system } = p.times();
    let (own, children) = p.max_rss_kib();
    let b = match who as i32 {
        0 => rusage((user, system), own),
        -1 => rusage((children_user, children_system), children),
        1 => rusage(sched::current().times(), own),
        _ => return Err(Errno::EINVAL),
    };
    store(out, &b)?;
    Ok(0)
}

pub fn times(out: u64) -> Res<u64> {
    let t = current().times();
    let mut b = [0; 32];
    for (i, ns) in [t.user, t.system, t.children_user, t.children_system].into_iter().enumerate() {
        set_u64(&mut b, i * 8, ns / NS_PER_CLOCK);
    }
    store_opt(out, &b)?;
    Ok(now_ns() / NS_PER_CLOCK)
}

// --- scheduling -----------------------------------------------------------------------------

pub fn sched_yield() -> Res<u64> {
    sched::yield_now();
    Ok(0)
}

fn by_priority_scope(which: u64, who: u64) -> Res<Vec<Arc<Process>>> {
    let who = who as u32;
    let me = current();
    let list: Vec<_> = match which as u32 {
        0 if who == 0 => alloc::vec![me],
        0 => proc::by_number(who).into_iter().collect(),
        1 => proc::group(if who == 0 { me.pgid() } else { id_of(who) }),
        2 => {
            let uid = if who == 0 { me.cred().uid } else { who };
            proc::all().into_iter().filter(|p| p.cred().uid == uid).collect()
        }
        _ => return Err(Errno::EINVAL),
    };
    let list: Vec<_> = list.into_iter().filter(|p| !p.is_zombie()).collect();
    if list.is_empty() { Err(Errno::ESRCH) } else { Ok(list) }
}

pub fn getpriority(which: u64, who: u64) -> Res<u64> {
    let best = by_priority_scope(which, who)?.iter().map(|p| p.nice()).min().unwrap_or(0);
    Ok((20 - best) as u64) // so that no valid answer looks like an error
}

pub fn setpriority(which: u64, who: u64, nice: u64) -> Res<u64> {
    let nice = (nice as i32).clamp(-20, 19);
    let me = current().cred();
    let mut result = Ok(0);
    for p in by_priority_scope(which, who)? {
        let theirs = p.cred();
        if me.euid != 0 && me.euid != theirs.uid && me.euid != theirs.euid {
            result = Err(Errno::EPERM);
        } else if me.euid != 0 && nice < p.nice() {
            result = Err(Errno::EACCES);
        } else {
            p.set_nice(nice);
        }
    }
    result
}

fn thread_exists(tid: u64) -> Res<()> {
    thread(tid).map(|_| ())
}

/// The thread with this number, or the running one.
fn thread(tid: u64) -> Res<Arc<Task>> {
    match tid as i32 {
        0 => Ok(sched::current()),
        1.. => proc::thread_by_number(tid as u32).ok_or(Errno::ESRCH),
        _ => Err(Errno::EINVAL),
    }
}

/// CPUs that do not exist may be asked for, but not they alone.
pub fn sched_setaffinity(a: &[u64; 6]) -> Res<u64> {
    let [tid, len, set, ..] = *a;
    let mut b = [0; 8];
    let n = len.min(8) as usize;
    proc::space().copy_in(set, &mut b[..n])?;
    let t = thread(tid)?;
    let (me, theirs) = (current().cred(), t.proc().cred());
    if me.euid != 0 && me.euid != theirs.uid && me.euid != theirs.euid {
        return Err(Errno::EPERM);
    }
    sched::set_affinity(&t, u64::from_le_bytes(b)).map(|()| 0)
}

pub fn sched_getaffinity(a: &[u64; 6]) -> Res<u64> {
    let [tid, len, set, ..] = *a;
    if len < 8 || len % 8 != 0 {
        return Err(Errno::EINVAL);
    }
    store(set, &sched::affinity(&*thread(tid)?).to_le_bytes())?;
    Ok(8)
}

pub fn sched_getscheduler(tid: u64) -> Res<u64> {
    thread_exists(tid).map(|()| 0) // SCHED_OTHER, the only policy
}

pub fn sched_setscheduler(tid: u64, policy: u64, param: u64) -> Res<u64> {
    let priority = i32::from_le_bytes(fetch(param)?);
    thread_exists(tid)?;
    if policy as u32 == 0 && priority == 0 { Ok(0) } else { Err(Errno::EINVAL) }
}

pub fn sched_getparam(tid: u64, out: u64) -> Res<u64> {
    thread_exists(tid)?;
    store(out, &[0; 4])?;
    Ok(0)
}

pub fn sched_priority_range(nr: u64, policy: u64) -> Res<u64> {
    match policy as u32 {
        0 | 3 | 5 => Ok(0),
        1 | 2 => Ok(if nr == 146 { 99 } else { 1 }),
        _ => Err(Errno::EINVAL),
    }
}

// --- threads --------------------------------------------------------------------------------

pub fn futex(a: &[u64; 6]) -> Res<u64> {
    const CLOCK_REALTIME: u32 = 256;
    const PRIVATE: u32 = 128;
    let [va, op, val, timeout, va2, val3] = *a;
    let (op, val, val3) = (op as u32, val as u32, val3 as u32);
    let space = proc::space();
    let (cmd, private) = (op & !(PRIVATE | CLOCK_REALTIME), op & PRIVATE != 0);
    match cmd {
        // WAIT counts from now, WAIT_BITSET names a point in time.
        0 | 9 => {
            let end = match timeout {
                0 => None,
                t => {
                    let t = time::timespec(t)?;
                    Some(match cmd {
                        0 => proc::deadline(t),
                        _ if op & CLOCK_REALTIME != 0 => now_ns().saturating_add(t.saturating_sub(realtime_ns())),
                        _ => t,
                    })
                }
            };
            let bits = if cmd == 0 { u32::MAX } else { val3 };
            match futex::wait(&space, va, private, val, bits, end) {
                Err(Errno::ERESTARTSYS) if cmd == 0 && end.is_some() => Err(Errno::ERESTART_BLOCK),
                r => r.map(|()| 0),
            }
        }
        1 => futex::wake(&space, va, private, val as i32, u32::MAX).map(|n| n as u64),
        10 => futex::wake(&space, va, private, val as i32, val3).map(|n| n as u64),
        // The place of the timeout holds the second count.
        3 | 4 if (val as i32) < 0 || (timeout as i32) < 0 => Err(Errno::EINVAL),
        3 => futex::requeue(&space, va, private, val, timeout as u32, va2, None).map(|n| n as u64),
        4 => futex::requeue(&space, va, private, val, timeout as u32, va2, Some(val3)).map(|n| n as u64),
        _ => Err(Errno::ENOSYS),
    }
}

pub fn prctl(a: &[u64; 6]) -> Res<u64> {
    const PR_SET_PDEATHSIG: u32 = 1;
    const PR_GET_PDEATHSIG: u32 = 2;
    const PR_SET_NO_NEW_PRIVS: u32 = 38;
    const PR_GET_NO_NEW_PRIVS: u32 = 39;
    const PR_SET_NAME: u32 = 15;
    const PR_GET_NAME: u32 = 16;
    let p = current();
    match a[0] as u32 {
        PR_SET_PDEATHSIG if a[1] <= 64 => {
            p.death_signal.store(a[1] as u32, Relaxed);
            Ok(0)
        }
        PR_GET_PDEATHSIG => {
            store(a[1], &p.death_signal.load(Relaxed).to_le_bytes())?;
            Ok(0)
        }
        PR_SET_NO_NEW_PRIVS if a[1..5] == [1, 0, 0, 0] => {
            p.no_new_rights.store(true, Relaxed);
            Ok(0)
        }
        PR_GET_NO_NEW_PRIVS if a[1..5] == [0; 4] => Ok(p.no_new_rights.load(Relaxed) as u64),
        PR_SET_NAME => {
            // Up to 16 bytes, but only as far as the string goes.
            let mut name = [0; 16];
            let space = proc::space();
            for (i, b) in name.iter_mut().enumerate().take(15) {
                space.copy_in(a[1] + i as u64, core::slice::from_mut(b))?;
                if *b == 0 {
                    break;
                }
            }
            p.set_comm(&name);
            Ok(0)
        }
        PR_GET_NAME => {
            let mut name = [0; 16];
            let c = p.comm();
            name[..c.len()].copy_from_slice(&c);
            store(a[1], &name)?;
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
}

pub fn arch_prctl(code: u64, addr: u64) -> Res<u64> {
    const SET_GS: u32 = 0x1001;
    const SET_FS: u32 = 0x1002;
    const GET_FS: u32 = 0x1003;
    const GET_GS: u32 = 0x1004;
    match code as u32 {
        SET_FS | SET_GS if addr >= USER_END => return Err(Errno::EPERM),
        SET_FS => sched::set_fs_base(addr),
        SET_GS => sched::set_gs_base(addr),
        GET_FS => store(addr, &sched::current().fs_base().to_le_bytes())?,
        GET_GS => store(addr, &sched::gs_base().to_le_bytes())?,
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}

/// Nobody can be traced, as on a Linux with 3 in /proc/sys/kernel/yama/ptrace_scope: neither oneself nor others.
pub fn ptrace(request: u64, pid: u64) -> Res<u64> {
    const TRACEME: u64 = 0;
    const ATTACH: u64 = 16;
    const SEIZE: u64 = 0x4206;
    if request == TRACEME {
        return Err(Errno::EPERM);
    }
    proc::thread_by_number(pid as u32).ok_or(Errno::ESRCH)?;
    // All other requests are for somebody who is traced already.
    Err(if matches!(request, ATTACH | SEIZE) { Errno::EPERM } else { Errno::ESRCH })
}

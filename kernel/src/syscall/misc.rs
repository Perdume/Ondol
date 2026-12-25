//! The machine as a whole: names, memory figures, random numbers, power.

use alloc::string::{String, ToString};

use super::{fetch, set_u32, set_u64, store, store_opt};
use crate::arch::{self, percpu::cpu_id};
use crate::errno::{Errno, Res};
use crate::mm::{PAGE, frame};
use crate::proc::{self, current, signal};
use crate::sched;
use crate::sync::KCell;
use crate::{pipe, vfs};

struct Names {
    host: String,
    domain: String,
}

static NAMES: KCell<Names> = KCell::new(Names { host: String::new(), domain: String::new() });

/// What `uname` and /proc/version tell.
pub struct Uname {
    pub sysname: String,
    pub nodename: String,
    pub release: String,
    pub version: String,
}

pub fn uname() -> Uname {
    let host = NAMES.with(|n| n.host.clone());
    Uname {
        // Programs take this as "which system call interface", and that is Linux's.
        sysname: "Linux".to_string(),
        nodename: if host.is_empty() { "ondol".to_string() } else { host },
        release: concat!("6.1.0-ondol-", env!("CARGO_PKG_VERSION")).to_string(),
        version: "#1 Ondol".to_string(),
    }
}

pub fn sys_uname(out: u64) -> Res<u64> {
    const FIELD: usize = 65;
    let u = uname();
    let domain = domain();
    let mut b = [0; 6 * FIELD];
    for (i, s) in [&u.sysname, &u.nodename, &u.release, &u.version, "x86_64", &domain].into_iter().enumerate() {
        let s = &s.as_bytes()[..s.len().min(FIELD - 1)];
        b[i * FIELD..i * FIELD + s.len()].copy_from_slice(s);
    }
    store(out, &b)?;
    Ok(0)
}

fn must_be_root() -> Res<()> {
    if current().cred().euid == 0 { Ok(()) } else { Err(Errno::EPERM) }
}

/// `sethostname` and `setdomainname`.
pub fn set_name(nr: u64, va: u64, len: u64) -> Res<u64> {
    must_be_root()?;
    if len > 64 {
        return Err(Errno::EINVAL);
    }
    let mut b = [0; 64];
    let b = &mut b[..len as usize];
    proc::space().copy_in(va, b)?;
    let s = String::from_utf8_lossy(b);
    if nr == 170 { set_host(&s)? } else { set_domain(&s)? }
    Ok(0)
}

pub fn domain() -> String {
    let d = NAMES.with(|n| n.domain.clone());
    if d.is_empty() { "(none)".to_string() } else { d }
}

pub fn set_host(name: &str) -> Res<()> {
    if name.len() > 64 {
        return Err(Errno::EINVAL);
    }
    let name = name.to_string();
    drop(NAMES.with(|n| core::mem::replace(&mut n.host, name)));
    Ok(())
}

pub fn set_domain(name: &str) -> Res<()> {
    if name.len() > 64 {
        return Err(Errno::EINVAL);
    }
    let name = name.to_string();
    drop(NAMES.with(|n| core::mem::replace(&mut n.domain, name)));
    Ok(())
}

pub fn sysinfo(out: u64) -> Res<u64> {
    let mut b = [0; 112];
    set_u64(&mut b, 0, arch::now_ns() / 1_000_000_000);
    for (i, l) in sched::load().into_iter().enumerate() {
        set_u64(&mut b, 8 + i * 8, l);
    }
    set_u64(&mut b, 32, (frame::total_pages() * PAGE) as u64);
    set_u64(&mut b, 40, (frame::free_pages() * PAGE) as u64);
    b[80..82].copy_from_slice(&(proc::thread_total() as u16).to_le_bytes());
    set_u32(&mut b, 104, 1);
    store(out, &b)?;
    Ok(0)
}

pub fn getrandom(va: u64, len: u64, flags: u64) -> Res<u64> {
    if flags as u32 & !7 != 0 {
        return Err(Errno::EINVAL);
    }
    let len = len.min(i32::MAX as u64);
    let space = proc::space();
    let mut done = 0;
    let mut chunk = [0; 256];
    while done < len {
        // Short requests are never cut short, long ones may be.
        if done >= 256 && signal::signal_pending() {
            break;
        }
        if done % 4096 == 3840 {
            sched::breathe();
        }
        let n = (len - done).min(256) as usize;
        arch::fill_random(&mut chunk[..n]);
        match space.copy_out(va + done, &chunk[..n]) {
            Ok(()) => done += n as u64,
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(done)
}

pub fn getcpu(cpu: u64, node: u64) -> Res<u64> {
    store_opt(cpu, &(cpu_id() as u32).to_le_bytes())?;
    store_opt(node, &[0; 4])?;
    Ok(0)
}

/// Only the plain Linux personality exists; asking for the current one is allowed.
pub fn personality(p: u64) -> Res<u64> {
    if matches!(p as u32, 0 | u32::MAX) { Ok(0) } else { Err(Errno::EINVAL) }
}

/// Socket calls on a descriptor, which cannot be a socket.
pub fn not_a_socket(fd: u64) -> Res<u64> {
    current().files.with(|f| f.clone()).get(fd as i32)?;
    Err(Errno::ENOTSOCK)
}

pub fn pipe2(out: u64, flags: u32) -> Res<u64> {
    const O_NONBLOCK: u32 = 0x800;
    const O_CLOEXEC: u32 = 0x8_0000;
    if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    let (r, w) = pipe::new(flags)?;
    let files = current().files.with(|f| f.clone());
    let (r, w) = files.install_pair(r, w, flags & O_CLOEXEC != 0)?;
    let mut b = [0; 8];
    set_u32(&mut b, 0, r as u32);
    set_u32(&mut b, 4, w as u32);
    if let Err(e) = store(out, &b) {
        let _ = files.close(r);
        let _ = files.close(w);
        return Err(e);
    }
    Ok(0)
}

pub fn reboot(a: &[u64; 6]) -> Res<u64> {
    const MAGIC: u32 = 0xfee1_dead;
    const MAGIC2: [u32; 4] = [672_274_793, 85_072_278, 369_367_448, 537_993_216];
    must_be_root()?;
    if a[0] as u32 != MAGIC || !MAGIC2.contains(&(a[1] as u32)) {
        return Err(Errno::EINVAL);
    }
    match a[2] as u32 {
        // Whether Ctrl-Alt-Del restarts at once. There is no keyboard to press it on.
        0 | 0x89ab_cdef => Ok(0),
        0x0123_4567 => {
            vfs::shutdown();
            arch::reboot()
        }
        0xa1b2_c3d4 => {
            let _ = fetch::<1>(a[3])?;
            vfs::shutdown();
            arch::reboot()
        }
        // Halting leaves nothing to do either, so the machine may as well go off.
        0xcdef_0123 | 0x4321_fedc => {
            vfs::shutdown();
            arch::power_off()
        }
        _ => Err(Errno::EINVAL),
    }
}

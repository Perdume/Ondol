//! poll, ppoll, select and pselect.
//!
//! Everything that can change the state of a file wakes `sched::POLL`, and a waiting poll looks at all its files
//! again.

use super::abi::*;
use super::{FdTable, File};
use crate::errno::{Errno, Res};
use crate::sched::Wake;
use crate::{proc, sched};
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Looks with `check` until it says that something is ready or the time is over. `timeout` is in nanoseconds.
fn wait(timeout: Option<u64>, mut check: impl FnMut() -> usize) -> Res {
    if timeout == Some(0) {
        return Ok(check());
    }
    match sched::POLL.wait_int(timeout.map(proc::deadline), || Some(check()).filter(|&n| n > 0)) {
        Ok(n) => Ok(n),
        Err(Wake::Signal) => Err(Errno::ERESTART_BLOCK),
        // The last look, which left everything as `check` found it.
        Err(_) => Ok(0),
    }
}

struct Watched {
    file: Option<Arc<dyn File>>,
    events: u32,
    found: u32,
}

/// poll() on an array of `struct pollfd` at `va`.
pub fn poll(files: &Arc<FdTable>, va: u64, count: usize, timeout: Option<u64>) -> Res {
    if count as u64 > proc::current().rlimit(7).0 {
        return Err(Errno::EINVAL);
    }
    let space = sched::current().space();
    let (mut raw, mut set) = (Vec::new(), Vec::<Watched>::new());
    raw.try_reserve_exact(count * 8).map_err(|_| Errno::ENOMEM)?;
    set.try_reserve_exact(count).map_err(|_| Errno::ENOMEM)?;
    raw.resize(count * 8, 0u8);
    space.copy_in(va, &mut raw)?;
    set.extend(raw.chunks_exact(8).map(|c| {
        let fd = i32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        let events = u16::from_le_bytes([c[4], c[5]]) as u32;
        match files.get(fd) {
            Ok(f) if !f.status().is_path() => Watched { file: Some(f), events: events | POLLERR | POLLHUP, found: 0 },
            _ => Watched { file: None, events: 0, found: if fd < 0 { 0 } else { POLLNVAL } },
        }
    }));
    let ready = wait(timeout, || {
        for w in &mut set {
            if let Some(f) = &w.file {
                w.found = f.poll() & w.events;
            }
        }
        set.iter().filter(|w| w.found != 0).count()
    })?;
    for (c, w) in raw.chunks_exact_mut(8).zip(&set) {
        c[6..].copy_from_slice(&(w.found as u16).to_le_bytes());
    }
    space.copy_out(va, &raw)?;
    Ok(ready)
}

const READ: u32 = POLLIN | POLLRDNORM | POLLHUP | POLLERR;
const WRITE: u32 = POLLOUT | POLLWRNORM | POLLERR;

/// select() on up to three bit sets. A null address is an empty set.
pub fn select(files: &Arc<FdTable>, n: i32, sets: [u64; 3], timeout: Option<u64>) -> Res {
    let n = usize::try_from(n).map_err(|_| Errno::EINVAL)?;
    // Like Linux, ignore descriptors that the table could not hold anyway.
    let n = n.min(files.len().next_multiple_of(64).max(64));
    let bytes = n.div_ceil(64) * 8;
    let space = sched::current().space();
    let mut bits = [const { Vec::new() }; 3];
    for (b, va) in bits.iter_mut().zip(sets) {
        b.resize(bytes, 0u8);
        if va != 0 {
            space.copy_in(va, b)?;
        }
    }
    let has = |b: &[u8], fd: usize| b[fd / 8] >> (fd % 8) & 1 != 0;
    let mut watch: Vec<(usize, Arc<dyn File>)> = Vec::new();
    for fd in (0..n).filter(|&fd| bits.iter().any(|b| has(b, fd))) {
        watch.push((fd, files.get(fd as i32)?));
    }
    let mut out = [const { Vec::new() }; 3];
    let ready = wait(timeout, || {
        let mut count = 0;
        for o in &mut out {
            o.clear();
            o.resize(bytes, 0u8);
        }
        for (fd, f) in &watch {
            let state = f.poll();
            for (i, mask) in [READ, WRITE, POLLPRI].into_iter().enumerate() {
                if has(&bits[i], *fd) && state & mask != 0 {
                    out[i][fd / 8] |= 1 << (fd % 8);
                    count += 1;
                }
            }
        }
        count
    })?;
    for (o, va) in out.iter().zip(sets) {
        if va != 0 {
            space.copy_out(va, o)?;
        }
    }
    Ok(ready)
}


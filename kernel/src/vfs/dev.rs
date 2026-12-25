//! Memory devices: null, zero, full, random and urandom.

use super::{File, Stat, Status};
use crate::arch;
use crate::errno::{Errno, Res};
use crate::mm::user::Uio;
use crate::proc;
use alloc::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Null,
    Zero,
    Full,
    Random,
}

struct MemDev {
    st: Status,
    kind: Kind,
}

pub(super) fn open(minor: u32, st: Status) -> Res<Arc<dyn File>> {
    let kind = match minor {
        3 => Kind::Null,
        5 => Kind::Zero,
        7 => Kind::Full,
        8 | 9 => Kind::Random,
        _ => return Err(Errno::ENXIO),
    };
    Ok(Arc::new(MemDev { st, kind }))
}

impl MemDev {
    /// Goes over the user's buffer page by page and stops early at a bad address, like any other read.
    fn fill(&self, u: &mut Uio) -> Res {
        let mut done = 0;
        loop {
            match u.next(4096) {
                Ok(Some(mut p)) => {
                    match self.kind {
                        Kind::Random => {
                            let mut some = [0; 256];
                            for at in (0..p.len()).step_by(some.len()) {
                                let n = some.len().min(p.len() - at);
                                arch::fill_random(&mut some[..n]);
                                p.store(at, &some[..n]);
                            }
                        }
                        _ => p.copy_from(None, 0),
                    }
                    done += p.len();
                }
                Err(e) if done == 0 => return Err(e),
                Ok(None) | Err(_) => return Ok(done),
            }
            if proc::breathe() {
                return Ok(done);
            }
        }
    }
}

impl File for MemDev {
    fn status(&self) -> &Status {
        &self.st
    }
    fn stat(&self) -> Res<Stat> {
        Ok(Stat::default())
    }
    fn read(&self, u: &mut Uio) -> Res {
        if self.kind == Kind::Null { Ok(0) } else { self.fill(u) }
    }
    /// What is written disappears without being looked at.
    fn write(&self, u: &mut Uio) -> Res {
        if self.kind == Kind::Full { Err(Errno::ENOSPC) } else { Ok(u.remaining()) }
    }
    fn pread(&self, u: &mut Uio, _: u64) -> Res {
        self.read(u)
    }
    fn pwrite(&self, u: &mut Uio, _: u64) -> Res {
        self.write(u)
    }
    fn seek(&self, _: i64, _: u32) -> Res<u64> {
        Ok(0)
    }
}

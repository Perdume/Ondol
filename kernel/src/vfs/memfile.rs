//! /proc/PID/mem: the memory of a process as a file. Position and address are the same.

use super::abi::*;
use super::file::seek_to;
use super::proc::allowed;
use super::{File, Stat, Status};
use crate::errno::{Errno, Res};
use crate::mm::space::Space;
use crate::mm::user::Uio;
use crate::proc;
use crate::sched;
use crate::sync::SleepMutex;
use alloc::sync::{Arc, Weak};

pub struct MemFile {
    st: Status,
    /// The memory that the process had when this was opened. It goes when the process does.
    space: Weak<Space>,
    pos: SleepMutex<u64>,
}

impl MemFile {
    pub fn open(pid: u32, st: Status) -> Res<Arc<dyn File>> {
        allowed(pid)?;
        let space = proc::find(pid).ok_or(Errno::ESRCH)?.space().ok_or(Errno::ESRCH)?;
        Ok(Arc::new(MemFile { st, space: Arc::downgrade(&space), pos: SleepMutex::new(0) }))
    }

    /// Moves a little at a time. `one` does it for one part, whose length it is told. EIO if nothing is there.
    fn parts(&self, u: &mut Uio, off: u64, one: impl Fn(&Space, &mut Uio, u64, &mut [u8]) -> Res) -> Res {
        let Some(space) = self.space.upgrade() else { return Ok(0) };
        let mut part = [0; 512];
        let mut done = 0;
        while u.remaining() > 0 {
            let at = off.checked_add(done as u64).ok_or(Errno::EIO)?;
            // Never across two pages, so that the part before a gap still arrives.
            let n = u.remaining().min(part.len() - at as usize % part.len());
            match one(&space, u, at, &mut part[..n]) {
                Ok(n) => done += n,
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            }
            sched::breathe();
        }
        Ok(done)
    }
}

impl File for MemFile {
    fn status(&self) -> &Status {
        &self.st
    }
    fn stat(&self) -> Res<Stat> {
        Ok(Stat::default())
    }
    fn read(&self, u: &mut Uio) -> Res {
        let mut pos = self.pos.lock();
        let n = self.pread(u, *pos)?;
        *pos += n as u64;
        Ok(n)
    }
    fn write(&self, u: &mut Uio) -> Res {
        let mut pos = self.pos.lock();
        let n = self.pwrite(u, *pos)?;
        *pos += n as u64;
        Ok(n)
    }
    fn pread(&self, u: &mut Uio, off: u64) -> Res {
        self.parts(u, off, |space, u, at, part| {
            space.copy_in(at, part).map_err(|_| Errno::EIO)?;
            u.put(part)
        })
    }
    /// Only what the process could change itself. Linux lets a debugger write to the rest as well.
    fn pwrite(&self, u: &mut Uio, off: u64) -> Res {
        self.parts(u, off, |space, u, at, part| {
            let n = u.fill(part)?;
            space.copy_out(at, &part[..n]).map_err(|_| Errno::EIO)?;
            Ok(n)
        })
    }
    fn seek(&self, off: i64, whence: u32) -> Res<u64> {
        if whence > SEEK_CUR {
            return Err(Errno::EINVAL);
        }
        let mut pos = self.pos.lock();
        *pos = seek_to(*pos, 0, off, whence)?;
        Ok(*pos)
    }
}

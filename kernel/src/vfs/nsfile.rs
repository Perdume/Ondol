//! Namespaces as files: what /proc/PID/ns/* leads to, and `setns`, which takes one.

use super::abi::*;
use super::epoll::special;
use super::{File, FsCtx, MountNs, Stat, Status};
use crate::arch;
use crate::errno::{Errno, Res};
use crate::net::NetNs;
use crate::proc::ns::{GroupNs, Uts};
use crate::proc::{self, PidNs, Process};
use crate::sync::KCell;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::any::Any;

#[derive(Clone)]
pub enum Space {
    Cgroup(Arc<GroupNs>),
    Mnt(Arc<MountNs>),
    Net(Arc<NetNs>),
    Pid(Arc<PidNs>),
    Uts(Arc<Uts>),
}

impl Space {
    /// Its name, its number, and what `clone` calls the kind.
    fn describe(&self) -> (&'static str, u64, u64) {
        match self {
            Space::Cgroup(n) => ("cgroup", n.number, 0x200_0000),
            Space::Mnt(n) => ("mnt", n.id, 0x2_0000),
            Space::Net(n) => ("net", n.number, 0x4000_0000),
            Space::Pid(n) => ("pid", n.number, 0x2000_0000),
            Space::Uts(n) => ("uts", n.number, 0x400_0000),
        }
    }
}

/// As long as it is open, the namespace stays.
pub struct NsFile {
    st: Status,
    space: Space,
}

impl NsFile {
    pub fn new(space: Space) -> Res<Arc<NsFile>> {
        Ok(Arc::new(NsFile { st: Status::new(O_RDONLY)?, space }))
    }
}

impl File for NsFile {
    fn status(&self) -> &Status {
        &self.st
    }
    fn stat(&self) -> Res<Stat> {
        let now = arch::realtime_ns() as i64;
        let ino = self.space.describe().1;
        Ok(Stat { dev: DEV_NS, ino, mode: S_IFREG | 0o444, nlink: 1, atime: now, mtime: now, ctime: now, ..Default::default() })
    }
    fn special(&self) -> Option<&dyn Any> {
        Some(self)
    }
    fn reopen(&self, flags: u32) -> Res<Arc<dyn File>> {
        if flags & O_ACCMODE != O_RDONLY {
            return Err(Errno::EPERM);
        }
        Ok(Arc::new(NsFile { st: Status::new(flags)?, space: self.space.clone() }))
    }
    fn label(&self) -> String {
        let (name, number, _) = self.space.describe();
        format!("{name}:[{number}]")
    }
}

/// Takes the running process into the namespace behind `file`, or its next children if that is one for numbers.
pub fn setns(file: &dyn File, kind: u64) -> Res<()> {
    let space = &special::<NsFile>(file).ok_or(Errno::EINVAL)?.space;
    if kind != 0 && kind != space.describe().2 {
        return Err(Errno::EINVAL);
    }
    let p = proc::current();
    // Whoever is in a container does not get out by a file that somebody has left open.
    if p.cred().euid != 0 || !p.id.ns.is_first() {
        return Err(Errno::EPERM);
    }
    match space {
        Space::Cgroup(n) => p.change_spaces(|s| s.groups = n.clone()),
        Space::Net(n) => p.change_spaces(|s| s.net = n.clone()),
        Space::Uts(n) => p.change_spaces(|s| s.uts = n.clone()),
        Space::Pid(n) => {
            p.change_spaces(|s| s.pid_for_children = n.clone());
        }
        Space::Mnt(n) => {
            let ctx = p.fs.with(|f| f.clone());
            // The dead have what the first process has, and somebody may just be looking: only the living count.
            let shares = |q: &Arc<Process>| q.pid != p.pid && !q.is_dying() && q.fs.with(|f| Arc::ptr_eq(f, &ctx));
            if p.threads().len() > 1 || proc::all().iter().any(shares) {
                return Err(Errno::EINVAL);
            }
            let root = n.root();
            let new = FsCtx { ns: n.clone(), cwd: root.clone(), root, umask: ctx.with(|c| c.umask) };
            drop(p.fs.replace(Arc::new(KCell::new(new))));
        }
    }
    Ok(())
}

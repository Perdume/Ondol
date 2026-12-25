//! What can be done with names, whichever file system they are in.
//!
//! These are the methods of the locked tree of names. Whether the user may, and whether the mount is
//! only for reading, has been checked before.

use super::abi::*;
use super::inode::renamed;
use super::{Entry, Names, Node, disk, stat_node, tmpfs};
use crate::errno::{Errno, Res};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use ondol_fs::{SetAttr, StatFs};

/// Who gets a new file: user and group.
pub(crate) type Owner = (u32, u32);

impl Names {
    /// The disk is about to change, and whoever has asked for it has to wait until that is permanent.
    fn on_disk(&self) -> &'static super::DiskFs {
        self.changed.store(true, Ordering::Relaxed);
        disk()
    }

    /// Looks up one name, which is not `.` or `..`. Returns the file and its `S_IFMT` bits.
    pub fn find(&self, dir: Node, name: &[u8]) -> Res<(Node, u32)> {
        Ok(match dir {
            Node::Disk(d) => {
                let (ino, dt) = disk().lookup(d, name)?;
                (Node::Disk(ino), mode_of_dt(dt))
            }
            Node::Tmp(fs, d) => {
                let (ino, kind) = tmpfs::of(fs)?.lookup(d, name)?;
                (Node::Tmp(fs, ino), kind)
            }
            Node::Proc(p) => {
                let c = p.lookup(name).ok_or(Errno::ENOENT)?;
                (Node::Proc(c), c.mode() & S_IFMT)
            }
        })
    }

    /// The directory that holds this one in the same file system. For its root that is itself.
    pub fn above(&self, dir: Node) -> Res<Node> {
        Ok(match dir {
            Node::Disk(d) => Node::Disk(disk().lookup(d, b"..")?.0),
            Node::Tmp(fs, d) => Node::Tmp(fs, tmpfs::of(fs)?.parent(d)?),
            Node::Proc(p) => Node::Proc(p.parent()),
        })
    }

    /// Is `node` the directory `top`, or somewhere in it?
    pub fn is_in(&self, mut node: Node, top: Node) -> Res<bool> {
        while node != top {
            let up = self.above(node)?;
            if up == node {
                return Ok(false);
            }
            node = up;
        }
        Ok(true)
    }

    /// The name of a directory, or of anything in /proc, and where it is.
    pub fn name_of(&self, node: Node) -> Res<(Node, Vec<u8>)> {
        if let Node::Proc(p) = node {
            return Ok((Node::Proc(p.parent()), p.name()));
        }
        if stat_node(node)?.nlink == 0 {
            return Err(Errno::ENOENT);
        }
        let up = self.above(node)?;
        let name = match (up, node) {
            (Node::Tmp(fs, dir), Node::Tmp(_, ino)) => tmpfs::of(fs)?.name_in(dir, ino)?,
            _ => {
                let mut found = None;
                let number = stat_node(node)?.ino;
                self.list(up, 0, &mut |name, i, _, _| {
                    if i == number && name != b"." && name != b".." {
                        found = Some(name.to_vec());
                    }
                    found.is_none()
                })?;
                found.ok_or(Errno::ENOENT)?
            }
        };
        Ok((up, name))
    }

    /// Lists a directory from `cookie` on, 0 at first, until `each` has had enough.
    pub fn list(&self, dir: Node, cookie: u64, each: &mut Entry) -> Res<()> {
        match dir {
            Node::Disk(d) => {
                if disk().attr(d)?.nlink == 0 {
                    return Err(Errno::ENOENT);
                }
                disk().readdir(d, cookie, &mut |name, i, dt, next| each(name, i as u64, dt, next))?;
            }
            Node::Tmp(fs, d) => tmpfs::of(fs)?.readdir(d, cookie, each)?,
            Node::Proc(p) => {
                for (name, node, cookie) in p.list()?.into_iter().filter(|e| e.2 > cookie) {
                    if !each(&name, node.ino(), dt_of(node.mode()), cookie) {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// The text of a symbolic link.
    pub fn readlink(&self, node: Node) -> Res<Vec<u8>> {
        match node {
            Node::Disk(ino) => Ok(disk().readlink(ino)?),
            Node::Tmp(fs, ino) => tmpfs::of(fs)?.readlink(ino),
            Node::Proc(p) => p.readlink(),
        }
    }

    /// Makes a file of any kind but a directory or a link. Nothing can be made in /proc.
    pub fn create(&self, dir: Node, name: &[u8], mode: u32, rdev: u32, owner: Owner) -> Res<Node> {
        Ok(match dir {
            Node::Disk(d) => Node::Disk(self.on_disk().create(d, name, mode, rdev, owner.0, owner.1)?),
            Node::Tmp(fs, d) => Node::Tmp(fs, tmpfs::of(fs)?.make(d, name, mode, rdev, owner, b"")?),
            Node::Proc(_) => return Err(Errno::ENOENT),
        })
    }

    pub fn mkdir(&self, dir: Node, name: &[u8], mode: u32, owner: Owner) -> Res<Node> {
        Ok(match dir {
            Node::Disk(d) => Node::Disk(self.on_disk().mkdir(d, name, mode, owner.0, owner.1)?),
            Node::Tmp(fs, d) => Node::Tmp(fs, tmpfs::of(fs)?.make(d, name, S_IFDIR | mode, 0, owner, b"")?),
            Node::Proc(_) => return Err(Errno::ENOENT),
        })
    }

    pub fn symlink(&self, dir: Node, name: &[u8], target: &[u8], owner: Owner) -> Res<Node> {
        Ok(match dir {
            Node::Disk(d) => Node::Disk(self.on_disk().symlink(d, name, target, owner.0, owner.1)?),
            Node::Tmp(fs, d) => Node::Tmp(fs, tmpfs::of(fs)?.make(d, name, S_IFLNK | 0o777, 0, owner, target)?),
            Node::Proc(_) => return Err(Errno::ENOENT),
        })
    }

    pub fn link(&self, file: Node, dir: Node, name: &[u8]) -> Res<()> {
        match (file, dir) {
            (Node::Disk(i), Node::Disk(d)) => Ok(self.on_disk().link(i, d, name)?),
            (Node::Tmp(a, i), Node::Tmp(b, d)) if a == b => tmpfs::of(a)?.link(i, d, name),
            _ => Err(Errno::EXDEV),
        }
    }

    pub fn unlink(&self, dir: Node, name: &[u8]) -> Res<()> {
        match dir {
            Node::Disk(d) => Ok(self.on_disk().unlink(d, name)?),
            Node::Tmp(fs, d) => tmpfs::of(fs)?.unlink(d, name),
            Node::Proc(_) => Err(Errno::EPERM),
        }
    }

    pub fn rmdir(&self, dir: Node, name: &[u8]) -> Res<()> {
        match dir {
            Node::Disk(d) => Ok(self.on_disk().rmdir(d, name)?),
            Node::Tmp(fs, d) => tmpfs::of(fs)?.rmdir(d, name),
            Node::Proc(_) => Err(Errno::EPERM),
        }
    }

    /// Moves a name. `flags` are those of `renameat2`.
    pub fn rename(&self, from: (Node, &[u8]), to: (Node, &[u8]), flags: u32) -> Res<()> {
        let file = self.find(from.0, from.1)?.0;
        let other = self.find(to.0, to.1).ok().map(|f| f.0);
        match (from.0, to.0) {
            (Node::Disk(a), Node::Disk(b)) => self.on_disk().rename(a, from.1, b, to.1, flags)?,
            (Node::Tmp(a, d), Node::Tmp(b, e)) if a == b => tmpfs::of(a)?.rename((d, from.1), (e, to.1), flags)?,
            (Node::Proc(_), Node::Proc(_)) => return Err(Errno::EPERM),
            _ => return Err(Errno::EXDEV),
        }
        renamed(file, from, to);
        if let Some(o) = other.filter(|_| flags & ondol_fs::RENAME_EXCHANGE != 0) {
            renamed(o, to, from);
        }
        Ok(())
    }

    pub fn set_attr(&self, node: Node, set: &SetAttr) -> Res<()> {
        match node {
            Node::Disk(ino) => Ok(disk().set_attr(ino, set)?),
            Node::Tmp(fs, ino) => tmpfs::of(fs)?.set_attr(ino, set),
            Node::Proc(_) => Err(Errno::EPERM),
        }
    }

    /// The number that tells the kind of file system, and how full it is.
    pub fn statfs(&self, node: Node) -> Res<(u64, StatFs)> {
        const ONDOL: u64 = 0x4f4e_444c; // "ONDL"
        Ok(match node {
            Node::Disk(_) => (ONDOL, disk().statfs()),
            Node::Tmp(fs, _) => (tmpfs::MAGIC, tmpfs::of(fs)?.statfs()),
            Node::Proc(p) => (p.fs().magic, StatFs::default()),
        })
    }
}

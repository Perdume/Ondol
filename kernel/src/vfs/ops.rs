//! What can be done with names, whichever file system they are in.
//!
//! These are the methods of the locked tree of names. Whether the user may, and whether the mount is
//! only for reading, has been checked before.

use super::abi::*;
use super::inode::renamed;
use super::proc::PNode;
use super::{Entry, Handle, Names, Node, cgroup, overlay, share, stat_node, tmpfs, volume};
use crate::errno::{Errno, Res};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use ondol_fs::{SetAttr, StatFs};

/// Who gets a new file: user and group.
pub(crate) type Owner = (u32, u32);

impl Names {
    /// The disk is about to change, and whoever has asked for it has to wait until that is permanent.
    fn on_disk(&self, on: u32) -> Res<Handle> {
        self.changed.store(on, Ordering::Relaxed);
        volume(on)
    }

    /// Looks up one name, which is not `.` or `..`. Returns the file and its `S_IFMT` bits.
    pub fn find(&self, dir: Node, name: &[u8]) -> Res<(Node, u32)> {
        Ok(match dir {
            Node::Disk(on, d) => {
                let (ino, dt) = volume(on)?.lookup(d, name)?;
                (Node::Disk(on, ino), mode_of_dt(dt))
            }
            Node::Tmp(fs, d) => {
                let (ino, kind) = tmpfs::of(fs)?.lookup(d, name)?;
                (Node::Tmp(fs, ino), kind)
            }
            Node::Over(fs, d) => overlay::of(fs)?.find(self, d, name)?,
            Node::Host(d) => share::find(d, name)?,
            Node::Proc(view, p) => {
                let c = p.lookup(view, name).ok_or(Errno::ENOENT)?;
                (Node::Proc(view, c), c.mode() & S_IFMT)
            }
        })
    }

    /// The directory that holds this one in the same file system. For its root that is itself.
    pub fn above(&self, dir: Node) -> Res<Node> {
        Ok(match dir {
            Node::Disk(on, d) => Node::Disk(on, volume(on)?.lookup(d, b"..")?.0),
            Node::Tmp(fs, d) => Node::Tmp(fs, tmpfs::of(fs)?.parent(d)?),
            Node::Over(fs, d) => overlay::of(fs)?.above(d)?,
            Node::Host(d) => share::above(d)?,
            Node::Proc(view, p) => Node::Proc(view, p.parent()),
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
        if let Node::Proc(view, p) = node {
            return Ok((Node::Proc(view, p.parent()), p.name(view)));
        }
        if stat_node(node)?.nlink == 0 {
            return Err(Errno::ENOENT);
        }
        if let Node::Over(fs, id) = node {
            return overlay::of(fs)?.name_of(id);
        }
        if let Node::Host(file) = node {
            return share::name_of(file);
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
            Node::Disk(on, d) => {
                if volume(on)?.attr(d)?.nlink == 0 {
                    return Err(Errno::ENOENT);
                }
                volume(on)?.readdir(d, cookie, &mut |name, i, dt, next| each(name, i as u64, dt, next))?;
            }
            Node::Tmp(fs, d) => tmpfs::of(fs)?.readdir(d, cookie, each)?,
            Node::Over(fs, d) => overlay::of(fs)?.list(self, d, cookie, each)?,
            Node::Host(d) => share::list(d, cookie, each)?,
            Node::Proc(view, p) => {
                for (name, node, cookie) in p.list(view)?.into_iter().filter(|e| e.2 > cookie) {
                    if !each(&name, node.ino(view), dt_of(node.mode()), cookie) {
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
            Node::Disk(on, ino) => Ok(volume(on)?.readlink(ino)?),
            Node::Tmp(fs, ino) => tmpfs::of(fs)?.readlink(ino),
            Node::Over(fs, id) => overlay::of(fs)?.readlink(self, id),
            Node::Host(_) => Err(Errno::EINVAL),
            Node::Proc(view, p) => p.readlink(view),
        }
    }

    /// Makes a file of any kind but a directory or a link. Nothing can be made in /proc, and in a cgroup2 file system only directories.
    pub fn create(&self, dir: Node, name: &[u8], mode: u32, rdev: u32, owner: Owner) -> Res<Node> {
        Ok(match dir {
            Node::Disk(on, d) => Node::Disk(on, self.on_disk(on)?.create(d, name, mode, rdev, owner.0, owner.1)?),
            Node::Tmp(fs, d) => Node::Tmp(fs, tmpfs::of(fs)?.make(d, name, mode, rdev, owner, b"")?),
            // That would be a whiteout.
            Node::Over(..) if mode & S_IFMT == S_IFCHR && rdev == 0 => return Err(Errno::EPERM),
            Node::Over(fs, d) => overlay::of(fs)?.make(self, d, name, |dir, name| self.create(dir, name, mode, rdev, owner))?,
            Node::Host(d) => share::create(d, name, mode)?,
            Node::Proc(_, PNode::Group(_)) => return Err(if mode & S_IFMT == S_IFREG { Errno::EACCES } else { Errno::EPERM }),
            Node::Proc(..) => return Err(Errno::ENOENT),
        })
    }

    pub fn mkdir(&self, dir: Node, name: &[u8], mode: u32, owner: Owner) -> Res<Node> {
        Ok(match dir {
            Node::Disk(on, d) => Node::Disk(on, self.on_disk(on)?.mkdir(d, name, mode, owner.0, owner.1)?),
            Node::Tmp(fs, d) => Node::Tmp(fs, tmpfs::of(fs)?.make(d, name, S_IFDIR | mode, 0, owner, b"")?),
            Node::Over(fs, d) => overlay::of(fs)?.make(self, d, name, |dir, name| self.mkdir(dir, name, mode, owner))?,
            Node::Host(d) => share::create(d, name, S_IFDIR | mode)?,
            Node::Proc(view, PNode::Group(g)) => Node::Proc(view, PNode::Group(cgroup::mkdir(g, name)?)),
            Node::Proc(..) => return Err(Errno::ENOENT),
        })
    }

    pub fn symlink(&self, dir: Node, name: &[u8], target: &[u8], owner: Owner) -> Res<Node> {
        Ok(match dir {
            Node::Disk(on, d) => Node::Disk(on, self.on_disk(on)?.symlink(d, name, target, owner.0, owner.1)?),
            Node::Tmp(fs, d) => Node::Tmp(fs, tmpfs::of(fs)?.make(d, name, S_IFLNK | 0o777, 0, owner, target)?),
            Node::Over(fs, d) => overlay::of(fs)?.make(self, d, name, |dir, name| self.symlink(dir, name, target, owner))?,
            Node::Proc(_, PNode::Group(_)) | Node::Host(_) => return Err(Errno::EPERM),
            Node::Proc(..) => return Err(Errno::ENOENT),
        })
    }

    pub fn link(&self, file: Node, dir: Node, name: &[u8]) -> Res<()> {
        match (file, dir) {
            (Node::Disk(a, i), Node::Disk(b, d)) if a == b => Ok(self.on_disk(a)?.link(i, d, name)?),
            (Node::Tmp(a, i), Node::Tmp(b, d)) if a == b => tmpfs::of(a)?.link(i, d, name),
            (Node::Over(a, i), Node::Over(b, d)) if a == b => overlay::of(a)?.link(self, i, d, name),
            (Node::Host(_), Node::Host(_)) => Err(Errno::EPERM),
            _ => Err(Errno::EXDEV),
        }
    }

    pub fn unlink(&self, dir: Node, name: &[u8]) -> Res<()> {
        match dir {
            Node::Disk(on, d) => Ok(self.on_disk(on)?.unlink(d, name)?),
            Node::Tmp(fs, d) => tmpfs::of(fs)?.unlink(d, name),
            Node::Over(fs, d) => overlay::of(fs)?.unlink(self, d, name),
            Node::Host(d) => share::unlink(d, name, false),
            Node::Proc(..) => Err(Errno::EPERM),
        }
    }

    pub fn rmdir(&self, dir: Node, name: &[u8]) -> Res<()> {
        match dir {
            Node::Disk(on, d) => Ok(self.on_disk(on)?.rmdir(d, name)?),
            Node::Tmp(fs, d) => tmpfs::of(fs)?.rmdir(d, name),
            Node::Over(fs, d) => overlay::of(fs)?.rmdir(self, d, name),
            Node::Host(d) => share::unlink(d, name, true),
            Node::Proc(_, PNode::Group(g)) => cgroup::rmdir(g, name),
            Node::Proc(..) => Err(Errno::EPERM),
        }
    }

    /// Moves a name. `flags` are those of `renameat2`.
    pub fn rename(&self, from: (Node, &[u8]), to: (Node, &[u8]), flags: u32) -> Res<()> {
        let file = self.find(from.0, from.1)?.0;
        let other = self.find(to.0, to.1).ok().map(|f| f.0);
        match (from.0, to.0) {
            (Node::Disk(on, a), Node::Disk(o, b)) if on == o => self.on_disk(on)?.rename(a, from.1, b, to.1, flags)?,
            (Node::Tmp(a, d), Node::Tmp(b, e)) if a == b => tmpfs::of(a)?.rename((d, from.1), (e, to.1), flags)?,
            (Node::Over(a, d), Node::Over(b, e)) if a == b => overlay::of(a)?.rename(self, (d, from.1), (e, to.1), flags)?,
            (Node::Host(d), Node::Host(e)) => share::rename((d, from.1), (e, to.1), flags)?,
            (Node::Proc(..), Node::Proc(..)) => return Err(Errno::EPERM),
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
            Node::Disk(on, ino) => Ok(volume(on)?.set_attr(ino, set)?),
            Node::Tmp(fs, ino) => tmpfs::of(fs)?.set_attr(ino, set),
            Node::Over(fs, id) => overlay::of(fs)?.set_attr(self, id, set),
            Node::Host(file) => share::set_attr(file, set),
            Node::Proc(..) => Err(Errno::EPERM),
        }
    }

    /// Does this directory of an upper layer hide what is below it?
    pub fn is_opaque(&self, node: Node) -> Res<bool> {
        Ok(match node {
            Node::Disk(on, ino) => volume(on)?.attr(ino)?.opaque,
            Node::Tmp(fs, ino) => tmpfs::of(fs)?.is_opaque(ino)?,
            _ => false,
        })
    }

    pub fn set_opaque(&self, node: Node) -> Res<()> {
        self.set_attr(node, &SetAttr { opaque: Some(true), ..Default::default() })
    }

    /// The number that tells the kind of file system, and how full it is.
    pub fn statfs(&self, node: Node) -> Res<(u64, StatFs)> {
        const ONDOL: u64 = 0x4f4e_444c; // "ONDL"
        Ok(match node {
            Node::Disk(on, _) => (ONDOL, volume(on)?.statfs()),
            Node::Tmp(fs, _) => (tmpfs::MAGIC, tmpfs::of(fs)?.statfs()),
            Node::Over(fs, _) => (overlay::MAGIC, overlay::of(fs)?.statfs(self)?),
            Node::Host(_) => (share::MAGIC, share::statfs()?),
            Node::Proc(_, p) => (p.fs().magic, StatFs::default()),
        })
    }
}

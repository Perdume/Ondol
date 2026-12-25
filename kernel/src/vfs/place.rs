//! Places: a file, the mount through which it was found, and its name there.

use super::abi::*;
use super::inode::{Inode, Name, inode_of, stat_node};
use super::mount::Mount;
use super::path::Last;
use super::{Names, Node, names};
use crate::errno::{Errno, Res};
use crate::proc;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Deref;

/// A file in the tree while that is locked. Holds on to nothing.
#[derive(Clone, Copy)]
pub(crate) struct Spot<'a> {
    pub mount: &'a Arc<Mount>,
    pub node: Node,
}

impl PartialEq for Spot<'_> {
    fn eq(&self, o: &Self) -> bool {
        Arc::ptr_eq(self.mount, o.mount) && self.node == o.node
    }
}

/// A file that somebody has open, works in or runs. As long as there is one of these, the mount is in use and
/// the file stays, with or without a name.
pub struct Place {
    pub mount: Arc<Mount>,
    pub inode: Arc<Inode>,
    /// Not known for whoever came by `.` or `..`. A directory does not need it.
    pub(super) name: Option<Arc<Name>>,
    /// For a mapping of a file in an overlay: the inode with the pages. A mapping stays with that one.
    pages: Option<Arc<Inode>>,
}

impl Deref for Place {
    type Target = Arc<Inode>;
    fn deref(&self) -> &Arc<Inode> {
        &self.inode
    }
}

impl<'a> Spot<'a> {
    pub fn is_dir(&self) -> bool {
        stat_node(self.node).is_ok_and(|s| s.mode & S_IFMT == S_IFDIR)
    }

    /// What covers this spot, and what covers that, up to the top.
    pub fn top(mut self, g: &'a Names) -> Spot<'a> {
        while let Some(m) = self.mount.covers.get(g).get(&self.node) {
            self = m.root();
        }
        self
    }

    /// Holds on to the file, which was found by the name `last` in `dir`.
    pub fn keep(self, dir: Node, last: &Last) -> Res<Arc<Place>> {
        let inode = inode_of(self.node)?;
        let name = match last {
            Last::Name(n) => Some(inode.called(dir, n)),
            _ => None,
        };
        Ok(Arc::new(Place { mount: self.mount.clone(), inode, name, pages: None }))
    }
}

impl Place {
    /// The root of a mount.
    pub fn root_of(mount: &Arc<Mount>) -> Arc<Place> {
        Arc::new(Place { mount: mount.clone(), inode: mount.top.clone(), name: None, pages: None })
    }

    pub(crate) fn spot(&self) -> Spot<'_> {
        Spot { mount: &self.mount, node: self.inode.node }
    }

    /// The same file in the copy of its mount.
    pub(super) fn moved_to(&self, mount: Arc<Mount>) -> Arc<Place> {
        Arc::new(Place { mount, inode: self.inode.clone(), name: self.name.clone(), pages: self.pages.clone() })
    }

    /// The same for a mapping.
    pub fn for_mapping(self: &Arc<Self>) -> Arc<Place> {
        match self.inode.behind() {
            None => self.clone(),
            pages => Arc::new(Place { mount: self.mount.clone(), inode: self.inode.clone(), name: self.name.clone(), pages }),
        }
    }

    /// The inode with the pages that a mapping shows.
    pub fn pages(&self) -> &Arc<Inode> {
        self.pages.as_ref().unwrap_or(&self.inode)
    }

    /// The path for people to read, as in /proc/PID/{exe,maps,fd}. A name that no longer leads here is marked.
    pub fn path(&self) -> String {
        String::from_utf8_lossy(&self.path_bytes()).into_owned()
    }

    pub(crate) fn path_bytes(&self) -> Vec<u8> {
        let root = proc::current().fs.with(|f| f.clone()).with(|c| c.root.clone());
        self.path_in(&names(), &root).0
    }

    /// The path as somebody with this root directory sees it, and whether that is above it at all. If not, the
    /// path begins at the root of the mounts.
    pub(crate) fn path_in(&self, g: &Names, root: &Place) -> (Vec<u8>, bool) {
        let mut parts = Vec::new();
        let (mut seen, mut spot) = (self, self.spot());
        let mut note = &b""[..];
        let reached = loop {
            if spot == root.spot() {
                break true;
            }
            if spot.node == spot.mount.top.node {
                let Some(at) = spot.mount.at.get(g) else { break false };
                (seen, spot) = (at, at.spot());
                continue;
            }
            let plain = !matches!(spot.node, Node::Proc(..)) && spot == seen.spot() && !seen.is_dir();
            let up = match (&seen.name, plain) {
                (Some(n), true) => {
                    let (dir, name) = n.get();
                    if !matches!(g.find(dir, &name), Ok((n, _)) if n == spot.node) {
                        note = b" (deleted)";
                    }
                    Ok((dir, name.to_vec()))
                }
                (None, true) => return (b"(unknown)".to_vec(), true),
                _ => g.name_of(spot.node),
            };
            match up {
                Ok((dir, name)) => {
                    parts.push(name);
                    spot.node = dir;
                }
                // A directory that is gone. It was somewhere once, unless that is gone, too.
                Err(_) => {
                    note = b" (deleted)";
                    let Some(n) = seen.name.as_ref().filter(|_| spot == seen.spot()) else { break true };
                    let (dir, name) = n.get();
                    parts.push(name.to_vec());
                    spot.node = dir;
                }
            }
        };
        let mut out = Vec::new();
        for p in parts.iter().rev() {
            out.push(b'/');
            out.extend_from_slice(p);
        }
        if out.is_empty() {
            out.push(b'/');
        }
        out.extend_from_slice(note);
        (out, reached)
    }

    /// Is it the directory `top` of the same file system, or somewhere in it?
    pub(super) fn is_in(&self, g: &Names, top: Node) -> bool {
        let dir = match &self.name {
            Some(n) if !self.is_dir() => n.get().0,
            _ => self.inode.node,
        };
        self.inode.node == top || g.is_in(dir, top).unwrap_or(false)
    }

    /// For `getcwd`: an error if the directory is gone.
    pub(crate) fn dir_path(&self, g: &Names, root: &Place) -> Res<Vec<u8>> {
        if self.stat()?.nlink == 0 {
            return Err(Errno::ENOENT);
        }
        let (path, reached) = self.path_in(g, root);
        Ok(if reached { path } else { [b"(unreachable)", &path[..]].concat() })
    }
}

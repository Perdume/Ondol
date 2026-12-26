//! /proc, /sys and /dev/pts. Nodes are plain values, so nothing here can leak; a node of a process that has gone answers ENOENT.
//!
//! Numbers this kernel does not keep are printed as 0, never made up.

use super::abi::*;
use super::disk::Traffic;
use super::path::Target;
use super::place::Place;
use super::tree::{self, What};
use super::nsfile::{NsFile, Space};
use super::{File, MountNs, Stat, Handle, cached_pages, cgroup, mount, volumes};
use crate::arch::{self, percpu};
use crate::cmdline;
use crate::drivers::{MAJOR, Partition, all_disks};
use crate::errno::{Errno, Res};
use crate::mm::space::{MapInfo, MapKind};
use crate::mm::{frame, memcg, reclaim, reserve, swap};
use crate::net::{self, IfaceFile, NetFile};
use crate::proc::ns::of_view;
use crate::proc::{self, Process};
use crate::sched::{self, Counters};
use crate::tty::pty;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::Ordering::Relaxed;
use ondol_fs::Disk;

/// Files that describe the whole system.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Top {
    Cmdline,
    Cpuinfo,
    Devices,
    Diskstats,
    Filesystems,
    Loadavg,
    Meminfo,
    Mounts,
    Partitions,
    Stat,
    Swaps,
    Uptime,
    Version,
    Vmstat,
}
const TOP: &[(&str, Top)] = &[
    ("cmdline", Top::Cmdline),
    ("cpuinfo", Top::Cpuinfo),
    ("devices", Top::Devices),
    ("diskstats", Top::Diskstats),
    ("filesystems", Top::Filesystems),
    ("loadavg", Top::Loadavg),
    ("meminfo", Top::Meminfo),
    ("mounts", Top::Mounts),
    ("partitions", Top::Partitions),
    ("stat", Top::Stat),
    ("swaps", Top::Swaps),
    ("uptime", Top::Uptime),
    ("version", Top::Version),
    ("vmstat", Top::Vmstat),
];

/// Files of one process.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Pf {
    Auxv,
    Cgroup,
    Cmdline,
    Comm,
    Environ,
    Limits,
    Maps,
    Mem,
    Mountinfo,
    Mounts,
    OomScoreAdj,
    Smaps,
    Stat,
    Statm,
    Status,
}
const PID: &[(&str, Pf)] = &[
    ("auxv", Pf::Auxv),
    ("cgroup", Pf::Cgroup),
    ("cmdline", Pf::Cmdline),
    ("comm", Pf::Comm),
    ("environ", Pf::Environ),
    ("limits", Pf::Limits),
    ("maps", Pf::Maps),
    ("mem", Pf::Mem),
    ("mountinfo", Pf::Mountinfo),
    ("mounts", Pf::Mounts),
    ("oom_score_adj", Pf::OomScoreAdj),
    ("smaps", Pf::Smaps),
    ("stat", Pf::Stat),
    ("statm", Pf::Statm),
    ("status", Pf::Status),
];

/// Links of one process that lead straight to a file, whatever its name is now.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Pl {
    Cwd,
    Exe,
    Root,
}
const LINKS: &[(&str, Pl)] = &[("cwd", Pl::Cwd), ("exe", Pl::Exe), ("root", Pl::Root)];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum PNode {
    Root,
    Top(Top),
    /// /proc/self
    Me,
    /// /proc/thread-self
    MyThread,
    /// /sys and /proc/sys and everything in them
    Tree(tree::Entry),
    /// /sys/class/net, an interface of the network namespace of whoever looks, and a file about it
    Ifaces,
    Iface(u32),
    IfaceFile(u32, IfaceFile),
    /// /proc/net, which leads to the /proc/PID/net of the process that looks, and the files in that
    Net,
    NetDir(u32),
    NetFile(u32, NetFile),
    /// A group of processes and a file about it, in a cgroup2 file system
    Group(u32),
    GroupFile(u32, cgroup::File),
    /// /dev/pts and a terminal in it
    Pts,
    Pty(u32),
    Pid(u32),
    File(u32, Pf),
    Link(u32, Pl),
    Fds(u32),
    Fd(u32, i32),
    /// /proc/PID/ns and the namespaces in it
    Spaces(u32),
    Space(u32, NsKind),
    /// /proc/PID/task and /proc/PID/task/TID with its files
    Tasks(u32),
    Task(u32, u32),
    TaskFile(u32, u32, Pf),
}

/// Kinds of namespaces.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum NsKind {
    Cgroup,
    Mnt,
    Net,
    Pid,
    PidForChildren,
    Uts,
}
const SPACES: &[(&str, NsKind)] = &[
    ("cgroup", NsKind::Cgroup),
    ("mnt", NsKind::Mnt),
    ("net", NsKind::Net),
    ("pid", NsKind::Pid),
    ("pid_for_children", NsKind::PidForChildren),
    ("uts", NsKind::Uts),
];

/// An entry of a listing: name, node, and the cookie that continues behind it.
type Entry = (Vec<u8>, PNode, u64);

fn find(pid: u32) -> Res<Arc<Process>> {
    proc::find(pid).ok_or(Errno::ENOENT)
}

/// The number of a process or thread as this /proc shows it. 0 if it does not.
fn shown(view: u32, id: u32) -> u32 {
    if view == 0 { id } else { of_view(view).map_or(0, |ns| ns.number_of(id)) }
}

/// A decimal number the way /proc spells it: no sign and no leading zero.
fn number(name: &[u8]) -> Option<u32> {
    if name.is_empty() || name.len() > 1 && name[0] == b'0' || !name.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(name).ok()?.parse().ok()
}

fn pick<T: Copy>(table: &[(&str, T)], name: &[u8]) -> Option<T> {
    table.iter().find(|e| e.0.as_bytes() == name).map(|e| e.1)
}

fn name_of<T: PartialEq>(table: &[(&'static str, T)], what: &T) -> &'static str {
    table.iter().find(|e| e.1 == *what).map_or("", |e| e.0)
}

/// The file systems that are made of these nodes: the name for `mount`, what it is called in the list of
/// mounts, the device number, the number that `statfs` tells and the root.
pub struct Kind {
    pub name: &'static str,
    pub dev: u32,
    pub magic: u64,
    pub root: fn() -> PNode,
}

static KINDS: [Kind; 4] = [
    Kind { name: "proc", dev: DEV_PROC, magic: 0x9fa0, root: || PNode::Root },
    Kind { name: "sysfs", dev: DEV_SYS, magic: 0x6265_6572, root: || PNode::Tree(tree::entry("sys").unwrap_or(0)) },
    Kind { name: "devpts", dev: DEV_PTS, magic: 0x1cd1, root: || PNode::Pts },
    Kind { name: "cgroup2", dev: DEV_CGROUP, magic: 0x6367_7270, root: || PNode::Group(0) },
];

/// /sys/class
fn is_class(e: tree::Entry) -> bool {
    tree::entry("sys/class") == Some(e)
}

/// The file system with this name.
pub fn kind(name: &[u8]) -> Option<&'static Kind> {
    KINDS.iter().find(|k| k.name.as_bytes() == name)
}

impl PNode {
    /// The file system it belongs to.
    pub fn fs(self) -> &'static Kind {
        match self {
            PNode::Pts | PNode::Pty(_) => &KINDS[2],
            PNode::Group(_) | PNode::GroupFile(..) => &KINDS[3],
            PNode::Tree(e) if tree::is_in_sys(e) => &KINDS[1],
            PNode::Ifaces | PNode::Iface(_) | PNode::IfaceFile(..) => &KINDS[1],
            _ => &KINDS[0],
        }
    }

    /// Is it the root of its file system?
    pub fn is_root(self) -> bool {
        self == (self.fs().root)()
    }

    /// The device number of a device.
    pub fn rdev(self) -> u32 {
        match self {
            PNode::Pty(n) => makedev(pty::MAJOR, n),
            _ => 0,
        }
    }

    pub fn mode(self) -> u32 {
        match self {
            PNode::Tree(e) => match tree::what(e) {
                What::Dir => S_IFDIR | 0o555,
                What::Value(_) => S_IFREG | 0o444,
                What::Knob(..) | What::Report(..) => S_IFREG | 0o644,
                What::Secret(_) => S_IFREG | 0o400,
            },
            PNode::Group(0) => S_IFDIR | 0o555,
            PNode::Pts | PNode::Group(_) => S_IFDIR | 0o755,
            PNode::GroupFile(_, f) => cgroup::mode(f),
            PNode::Pty(_) => S_IFCHR | 0o620,
            PNode::File(_, Pf::OomScoreAdj | Pf::Comm) => S_IFREG | 0o644,
            PNode::Root | PNode::Pid(_) | PNode::Tasks(_) | PNode::Task(..) | PNode::NetDir(_) => S_IFDIR | 0o555,
            PNode::Ifaces | PNode::Iface(_) => S_IFDIR | 0o555,
            PNode::Spaces(_) => S_IFDIR | 0o511,
            PNode::Fds(_) => S_IFDIR | 0o500,
            PNode::File(_, Pf::Mem) | PNode::TaskFile(_, _, Pf::Mem) => S_IFREG | 0o600,
            PNode::File(_, Pf::Auxv | Pf::Environ) | PNode::TaskFile(_, _, Pf::Auxv | Pf::Environ) => S_IFREG | 0o400,
            PNode::Top(_) | PNode::File(..) | PNode::TaskFile(..) | PNode::NetFile(..) | PNode::IfaceFile(..) => S_IFREG | 0o444,
            PNode::Me | PNode::MyThread | PNode::Net | PNode::Link(..) | PNode::Space(..) => S_IFLNK | 0o777,
            PNode::Fd(pid, fd) => {
                let (r, w) = open_file(pid, fd).map_or((false, false), |f| (f.status().readable(), f.status().writable()));
                S_IFLNK | 0o100 | if r { 0o400 } else { 0 } | if w { 0o200 } else { 0 }
            }
        }
    }

    fn pid(self) -> Option<u32> {
        match self {
            PNode::Pid(p) | PNode::File(p, _) | PNode::Link(p, _) | PNode::Fds(p) | PNode::Fd(p, _) => Some(p),
            PNode::Tasks(p) | PNode::Task(p, _) | PNode::TaskFile(p, ..) => Some(p),
            PNode::NetDir(p) | PNode::NetFile(p, _) | PNode::Spaces(p) | PNode::Space(p, _) => Some(p),
            _ => None,
        }
    }

    pub fn ino(self, view: u32) -> u64 {
        let of = |id: u32, code: u64| (shown(view, id) as u64) << 24 | code;
        match self {
            PNode::Root => 1,
            PNode::Me => 2,
            PNode::MyThread => 3,
            PNode::Pts => 4,
            PNode::Net => 5,
            PNode::Ifaces => 6,
            PNode::Iface(i) => 1 << 40 | (i as u64) << 8,
            PNode::IfaceFile(i, f) => 1 << 40 | (i as u64) << 8 | 1 + f as u64,
            PNode::Pty(n) => 0x1000 + n as u64,
            PNode::Group(g) => (g as u64) << 8 | 1,
            PNode::GroupFile(g, f) => (g as u64) << 8 | 1 + cgroup::number(f),
            PNode::Tree(e) => 0x200 + e as u64,
            PNode::Top(t) => 0x100 + t as u64,
            PNode::Pid(p) => of(p, 1),
            PNode::Fds(p) => of(p, 2),
            PNode::Tasks(p) => of(p, 3),
            PNode::NetDir(p) => of(p, 5),
            PNode::Spaces(p) => of(p, 6),
            PNode::Space(p, k) => of(p, 8 + k as u64),
            PNode::NetFile(p, f) => of(p, 0x80 + f as u64),
            PNode::Link(p, l) => of(p, 0x10 + l as u64),
            PNode::File(p, f) => of(p, 0x20 + f as u64),
            PNode::Task(_, t) => of(t, 4),
            PNode::TaskFile(_, t, f) => of(t, 0x40 + f as u64),
            PNode::Fd(p, fd) => of(p, 0x100000 + fd as u64),
        }
    }

    pub fn stat(self, view: u32) -> Res<Stat> {
        let (uid, gid) = match self.pid() {
            Some(pid) => {
                let p = find(pid)?;
                if let PNode::Fd(_, fd) = self {
                    open_file(pid, fd)?;
                }
                let c = p.cred();
                (c.euid, c.egid)
            }
            None if let PNode::Pty(n) = self => pty::owner(n).ok_or(Errno::ENOENT)?,
            None => (0, 0),
        };
        let mode = self.mode();
        let nlink = match self {
            PNode::Root => 4 + seen_in(view)?.len() as u32,
            PNode::Pid(_) => 6,
            PNode::Tasks(_) => 3,
            // Somebody may still be in a directory that has been removed.
            PNode::Group(g) => memcg::with_serial(g).map_or(0, |g| 2 + memcg::children(&g).len() as u32),
            PNode::Ifaces => 2 + net::ifaces(&net::current_ns()).len() as u32,
            PNode::Tree(e) if mode & S_IFMT == S_IFDIR => 2 + is_class(e) as u32 + tree::list(e).filter(|&e| matches!(tree::what(e), What::Dir)).count() as u32,
            _ if mode & S_IFMT == S_IFDIR => 2,
            _ => 1,
        };
        let now = arch::realtime_ns() as i64;
        let (dev, rdev) = (self.fs().dev, self.rdev());
        Ok(Stat { dev, rdev, ino: self.ino(view), mode, nlink, uid, gid, atime: now, mtime: now, ctime: now, ..Default::default() })
    }

    pub fn lookup(self, view: u32, name: &[u8]) -> Option<PNode> {
        match self {
            PNode::Root => match name {
                b"self" => Some(PNode::Me),
                b"thread-self" => Some(PNode::MyThread),
                b"net" => Some(PNode::Net),
                b"sys" => tree::entry("proc/sys").map(PNode::Tree),
                b"ondol" => tree::entry("proc/ondol").map(PNode::Tree),
                _ => match number(name) {
                    Some(n) => proc::find(of_view(view)?.who(n)?).map(|p| PNode::Pid(p.pid)),
                    None => pick(TOP, name).map(PNode::Top),
                },
            },
            PNode::Tree(e) if is_class(e) => (name == b"net").then_some(PNode::Ifaces),
            PNode::Ifaces => net::ifaces(&net::current_ns()).into_iter().find(|i| i.1.as_bytes() == name).map(|i| PNode::Iface(i.0)),
            PNode::Iface(i) => pick(IfaceFile::ALL, name).map(|f| PNode::IfaceFile(i, f)),
            PNode::Tree(e) => tree::list(e).find(|&e| tree::name(e).as_bytes() == name).map(PNode::Tree),
            PNode::Pts => number(name).filter(|&n| pty::number(n).is_some()).map(PNode::Pty),
            PNode::Group(g) => {
                let here = cgroup::group(g).ok()?;
                match cgroup::files(&here).find(|&f| cgroup::name(f).as_bytes() == name) {
                    Some(f) => Some(PNode::GroupFile(g, f)),
                    None => cgroup::child(&here, name).map(|c| PNode::Group(c.serial())),
                }
            }
            PNode::Pid(pid) => {
                proc::find(pid)?;
                match name {
                    b"fd" => Some(PNode::Fds(pid)),
                    b"task" => Some(PNode::Tasks(pid)),
                    b"net" => Some(PNode::NetDir(pid)),
                    b"ns" => Some(PNode::Spaces(pid)),
                    _ => pick(LINKS, name).map(|l| PNode::Link(pid, l)).or_else(|| pick(PID, name).map(|f| PNode::File(pid, f))),
                }
            }
            PNode::Fds(pid) => {
                let fd = number(name)? as i32;
                open_file(pid, fd).ok().map(|_| PNode::Fd(pid, fd))
            }
            PNode::Spaces(pid) => pick(SPACES, name).map(|k| PNode::Space(pid, k)),
            PNode::NetDir(pid) => {
                proc::find(pid)?;
                pick(NetFile::ALL, name).map(|f| PNode::NetFile(pid, f))
            }
            PNode::Tasks(pid) => {
                let tid = of_view(view)?.who(number(name)?)?;
                proc::find(pid)?.threads().contains(&tid).then_some(PNode::Task(pid, tid))
            }
            PNode::Task(pid, tid) => pick(PID, name).map(|f| PNode::TaskFile(pid, tid, f)),
            _ => None,
        }
    }

    pub fn parent(self) -> PNode {
        match self {
            PNode::Tree(e) => tree::parent(e).map_or(PNode::Root, PNode::Tree),
            PNode::Ifaces => tree::entry("sys/class").map_or(PNode::Ifaces, PNode::Tree),
            PNode::Iface(_) => PNode::Ifaces,
            PNode::IfaceFile(i, _) => PNode::Iface(i),
            PNode::Pts | PNode::Pty(_) => PNode::Pts,
            PNode::Group(g) => PNode::Group(memcg::with_serial(g).and_then(|g| g.above().map(|a| a.serial())).unwrap_or(0)),
            PNode::GroupFile(g, _) => PNode::Group(g),
            PNode::File(p, _) | PNode::Link(p, _) | PNode::Fds(p) | PNode::Tasks(p) | PNode::NetDir(p) | PNode::Spaces(p) => PNode::Pid(p),
            PNode::NetFile(p, _) => PNode::NetDir(p),
            PNode::Space(p, _) => PNode::Spaces(p),
            PNode::Fd(p, _) => PNode::Fds(p),
            PNode::Task(p, _) => PNode::Tasks(p),
            PNode::TaskFile(p, t, _) => PNode::Task(p, t),
            PNode::Root | PNode::Top(_) | PNode::Me | PNode::MyThread | PNode::Net | PNode::Pid(_) => PNode::Root,
        }
    }

    pub fn name(self, view: u32) -> Vec<u8> {
        let s: String = match self {
            PNode::Root | PNode::Pts => String::new(),
            PNode::Top(t) => name_of(TOP, &t).into(),
            PNode::Me => "self".into(),
            PNode::MyThread => "thread-self".into(),
            PNode::Tree(e) => tree::name(e).into(),
            PNode::Pid(n) | PNode::Task(_, n) => shown(view, n).to_string(),
            PNode::Pty(n) => n.to_string(),
            PNode::Group(g) => cgroup::group(g).map_or(String::new(), |g| g.name().into()),
            PNode::GroupFile(_, f) => cgroup::name(f).into(),
            PNode::File(_, f) | PNode::TaskFile(_, _, f) => name_of(PID, &f).into(),
            PNode::Link(_, l) => name_of(LINKS, &l).into(),
            PNode::Fds(_) => "fd".into(),
            PNode::Fd(_, fd) => fd.to_string(),
            PNode::Tasks(_) => "task".into(),
            PNode::Net | PNode::NetDir(_) | PNode::Ifaces => "net".into(),
            PNode::Iface(n) => net::ifaces(&net::current_ns()).into_iter().find(|i| i.0 == n).map_or(String::new(), |i| i.1),
            PNode::IfaceFile(_, f) => name_of(IfaceFile::ALL, &f).into(),
            PNode::Spaces(_) => "ns".into(),
            PNode::Space(_, k) => name_of(SPACES, &k).into(),
            PNode::NetFile(_, f) => name_of(NetFile::ALL, &f).into(),
        };
        s.into_bytes()
    }

    /// The entries of a directory in the order of their cookies. Cookies of processes and descriptors depend
    /// only on their number, so nothing is skipped when others go away during a listing.
    pub fn list(self, view: u32) -> Res<Vec<Entry>> {
        let mut nodes = Vec::new();
        match self {
            PNode::Root => {
                nodes.extend(TOP.iter().map(|t| PNode::Top(t.1)));
                nodes.extend([PNode::Me, PNode::MyThread, PNode::Net]);
                nodes.extend(["proc/ondol", "proc/sys"].into_iter().filter_map(tree::entry).map(PNode::Tree));
            }
            PNode::Tree(e) if is_class(e) => nodes.push(PNode::Ifaces),
            PNode::Iface(i) => nodes.extend(IfaceFile::ALL.iter().map(|f| PNode::IfaceFile(i, f.1))),
            PNode::Tree(e) if matches!(tree::what(e), What::Dir) => nodes.extend(tree::list(e).map(PNode::Tree)),
            PNode::Pid(p) => {
                find(p)?;
                nodes.extend(PID.iter().map(|f| PNode::File(p, f.1)));
                nodes.extend(LINKS.iter().map(|l| PNode::Link(p, l.1)));
                nodes.extend([PNode::Fds(p), PNode::Tasks(p), PNode::NetDir(p), PNode::Spaces(p)]);
            }
            PNode::Spaces(p) => {
                find(p)?;
                nodes.extend(SPACES.iter().map(|k| PNode::Space(p, k.1)));
            }
            PNode::NetDir(p) => {
                find(p)?;
                nodes.extend(NetFile::ALL.iter().map(|f| PNode::NetFile(p, f.1)));
            }
            PNode::Group(g) => {
                if let Some(here) = memcg::with_serial(g) {
                    nodes.extend(cgroup::files(&here).map(|f| PNode::GroupFile(g, f)));
                }
            }
            PNode::Task(p, t) => nodes.extend(PID.iter().map(|f| PNode::TaskFile(p, t, f.1))),
            PNode::Fds(_) | PNode::Tasks(_) | PNode::Pts | PNode::Ifaces => {}
            _ => return Err(Errno::ENOTDIR),
        }
        let mut out: Vec<Entry> = [(b".".to_vec(), self, 1), (b"..".to_vec(), self.parent(), 2)].into();
        out.extend(nodes.into_iter().enumerate().map(|(i, n)| (n.name(view), n, 3 + i as u64)));
        const NUMBERED: u64 = 1000;
        let numbered: Vec<(u64, PNode)> = match self {
            PNode::Root => seen_in(view)?.into_iter().map(|(n, p)| (n as u64, PNode::Pid(p))).collect(),
            PNode::Tasks(p) => {
                let mut tids: Vec<_> = find(p)?.threads().into_iter().map(|t| (shown(view, t) as u64, PNode::Task(p, t))).collect();
                tids.sort_unstable();
                tids
            }
            PNode::Group(g) => {
                let below = memcg::with_serial(g).map_or(Vec::new(), |g| memcg::children(&g));
                let mut below: Vec<_> = below.iter().map(|c| (c.serial() as u64, PNode::Group(c.serial()))).collect();
                below.sort_unstable();
                below
            }
            PNode::Ifaces => net::ifaces(&net::current_ns()).into_iter().map(|(n, _)| (n as u64, PNode::Iface(n))).collect(),
            PNode::Pts => pty::list().into_iter().map(|n| (n as u64, PNode::Pty(n))).collect(),
            PNode::Fds(p) => {
                allowed(p)?;
                let files = find(p)?.files.with(|f| f.clone());
                files.list().into_iter().map(|(fd, _)| (fd as u64, PNode::Fd(p, fd))).collect()
            }
            _ => Vec::new(),
        };
        if !reserve::is_left(numbered.len() / 25) {
            return Err(Errno::ENOMEM);
        }
        out.extend(numbered.into_iter().map(|(n, node)| (node.name(view), node, NUMBERED + n)));
        Ok(out)
    }

    /// Where following a link of a process leads, or None if this is an ordinary link.
    pub fn jump(self) -> Option<Res<Target<'static>>> {
        match self {
            PNode::Link(pid, which) => Some(linked(pid, which).map(Target::Place)),
            PNode::Fd(pid, fd) => Some(allowed(pid).and_then(|_| open_file(pid, fd)).map(Target::Open)),
            PNode::Space(pid, kind) => Some(space(pid, kind).map(|s| Target::Open(s))),
            _ => None,
        }
    }

    /// The text of a link. Must not be called with the tree of names locked for links that `jump` handles.
    pub fn readlink(self, view: u32) -> Res<Vec<u8>> {
        // Whoever is not shown here has no number.
        let shown = |id| Some(shown(view, id)).filter(|&n| n != 0).ok_or(Errno::ENOENT);
        match self {
            PNode::Me => Ok(shown(proc::current().pid)?.to_string().into_bytes()),
            PNode::Net => Ok(b"self/net".to_vec()),
            PNode::MyThread => Ok(format!("{}/task/{}", shown(proc::current().pid)?, shown(sched::current().tid())?).into_bytes()),
            PNode::Link(pid, which) => Ok(linked(pid, which)?.path_bytes()),
            PNode::Space(pid, kind) => Ok(space(pid, kind)?.label().into_bytes()),
            PNode::Fd(pid, fd) => {
                allowed(pid)?;
                Ok(open_file(pid, fd)?.label().into_bytes())
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// The contents of a file.
    pub fn text(self, view: u32) -> Res<Vec<u8>> {
        let s = match self {
            PNode::Top(t) => top(t, view),
            PNode::Tree(e) => tree::read(e)?,
            PNode::GroupFile(g, f) => cgroup::read(g, f)?,
            PNode::File(p, Pf::Cmdline) | PNode::TaskFile(p, _, Pf::Cmdline) => return Ok(find(p)?.cmdline()),
            PNode::File(p, Pf::Environ) | PNode::TaskFile(p, _, Pf::Environ) => {
                allowed(p)?;
                return Ok(find(p)?.environ());
            }
            PNode::File(p, Pf::Auxv) | PNode::TaskFile(p, _, Pf::Auxv) => {
                allowed(p)?;
                return Ok(find(p)?.auxv());
            }
            PNode::NetFile(p, f) => {
                net::text(&find(p)?.spaces().net, f)
            }
            PNode::IfaceFile(i, f) => net::iface_text(&net::current_ns(), i, f).ok_or(Errno::ENODEV)?,
            PNode::File(p, f) => of_process(&*find(p)?, view, p, f)?,
            PNode::TaskFile(p, t, f) => of_process(&*find(p)?, view, t, f)?,
            _ => return Err(Errno::EISDIR),
        };
        Ok(s.into_bytes())
    }

    /// Writes to a file that takes something.
    pub fn write(self, text: &str) -> Res<()> {
        match self {
            PNode::Tree(e) => tree::write(e, text),
            PNode::GroupFile(g, f) => cgroup::write(g, f, text),
            PNode::File(p, Pf::Comm) => {
                let p = find(p)?;
                p.set_comm(text.trim_end_matches('\n').as_bytes());
                Ok(())
            }
            PNode::File(p, Pf::OomScoreAdj) => {
                let p = find(p)?;
                let new = text.trim().parse().map_err(|_| Errno::EINVAL)?;
                if !(-1000..=1000).contains(&new) {
                    return Err(Errno::EINVAL);
                }
                if new < p.oom_adj.load(Relaxed) && proc::current().cred().euid != 0 {
                    return Err(Errno::EACCES);
                }
                p.oom_adj.store(new, Relaxed);
                Ok(())
            }
            _ => Err(Errno::EIO),
        }
    }
}

/// The processes that a /proc shows, by their numbers there. Each comes with the kernel's number.
fn seen_in(view: u32) -> Res<Vec<(u32, u32)>> {
    let ns = of_view(view).ok_or(Errno::ENOENT)?;
    let mut list: Vec<_> = proc::pid_list().into_iter().map(|p| (ns.number_of(p), p)).filter(|p| p.0 != 0).collect();
    list.sort_unstable();
    Ok(list)
}

/// A namespace of a process, as a file.
fn space(pid: u32, kind: NsKind) -> Res<Arc<NsFile>> {
    allowed(pid)?;
    let p = find(pid)?;
    if p.is_zombie() {
        return Err(Errno::ENOENT);
    }
    let own = p.spaces();
    NsFile::new(match kind {
        NsKind::Cgroup => Space::Cgroup(own.groups),
        NsKind::Mnt => Space::Mnt(p.fs.with(|f| f.clone()).with(|c| c.ns.clone())),
        NsKind::Net => Space::Net(own.net),
        NsKind::Pid => Space::Pid(p.id.ns.clone()),
        NsKind::PidForChildren => Space::Pid(own.pid_for_children),
        NsKind::Uts => Space::Uts(own.uts),
    })
}

fn open_file(pid: u32, fd: i32) -> Res<Arc<dyn super::File>> {
    let files = find(pid)?.files.with(|f| f.clone());
    files.get(fd).map_err(|_| Errno::ENOENT)
}

/// EACCES unless the caller may look into this process. Those of other users are only for root, and for the
/// root of a PID namespace only in there.
pub(super) fn allowed(pid: u32) -> Res<()> {
    let (caller, p) = (proc::current(), find(pid)?);
    if !caller.id.ns.sees(&p) {
        return Err(Errno::EACCES);
    }
    let (me, them) = (caller.cred(), p.cred());
    if me.euid == 0 || me.euid == them.uid && them.uid == them.euid { Ok(()) } else { Err(Errno::EACCES) }
}

fn linked(pid: u32, which: Pl) -> Res<Arc<Place>> {
    allowed(pid)?;
    let p = find(pid)?;
    if p.state_char() == 'Z' {
        return Err(Errno::ENOENT);
    }
    let ctx = p.fs.with(|f| f.clone());
    match which {
        Pl::Exe => p.exe().ok_or(Errno::ENOENT),
        Pl::Cwd => Ok(ctx.with(|c| c.cwd.clone())),
        Pl::Root => Ok(ctx.with(|c| c.root.clone())),
    }
}

/// Nanoseconds to the 1/100 second ticks of /proc.
fn ticks(ns: u64) -> u64 {
    ns / 10_000_000
}

/// What a process sees mounted, written down by `how`.
fn mounted(p: &Process, how: fn(&MountNs, &Place) -> String) -> String {
    let ctx = p.fs.with(|f| f.clone()).with(|c| c.clone());
    how(&ctx.ns, &ctx.root)
}

fn meminfo() -> String {
    let (cached, dirty) = (cached_pages(), volumes().map(|v| v.dirty_pages()).sum::<usize>());
    let (total, free, on_disk) = (frame::total_pages(), frame::free_pages(), swap::stats());
    let rows = [
        ("MemTotal", total),
        ("MemFree", free),
        ("MemAvailable", free + cached.saturating_sub(dirty)),
        ("Buffers", 0),
        ("Cached", cached),
        ("SwapCached", on_disk.cached),
        ("SwapTotal", on_disk.total),
        ("SwapFree", on_disk.total.saturating_sub(on_disk.used)),
        ("Dirty", dirty),
        ("Shmem", 0),
        ("SReclaimable", 0),
    ];
    let mut s = String::new();
    for (name, pages) in rows {
        let _ = writeln!(s, "{:<16}{:>8} kB", format!("{name}:"), pages * 4);
    }
    s
}

/// What the processor can do, by the names that Linux has for it. Each bit has its place in a list.
fn cpu_flags() -> String {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    const EDX: &str = "fpu vme de pse tsc msr pae mce cx8 apic - sep mtrr pge mca cmov pat pse36 pn clflush - dts acpi mmx \
        fxsr sse sse2 ss ht tm ia64 pbe";
    const ECX: &str = "pni pclmulqdq dtes64 monitor ds_cpl vmx smx est tm2 ssse3 cid sdbg fma cx16 xtpr pdcm - pcid dca \
        sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave - avx f16c rdrand hypervisor";
    const EXT_EDX: &str = "- - - - - - - - - - - syscall - - - - - - - - nx - mmxext - - fxsr_opt pdpe1gb rdtscp - lm 3dnowext 3dnow";
    const EXT_ECX: &str = "lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch";
    const L7: &str = "fsgsbase tsc_adjust - bmi1 hle avx2 - smep bmi2 erms invpcid rtm - - mpx - - - rdseed adx smap - - \
        clflushopt clwb - - - - sha_ni";
    let (one, ext) = (__cpuid(1), __cpuid(0x8000_0001));
    let seven = if __cpuid(0).eax >= 7 { __cpuid_count(7, 0).ebx } else { 0 };
    let mut s = String::new();
    for (bits, names) in [(one.edx, EDX), (ext.edx, EXT_EDX), (one.ecx, ECX), (ext.ecx, EXT_ECX), (seven, L7)] {
        for (i, name) in names.split_ascii_whitespace().enumerate() {
            if bits & 1 << i != 0 && name != "-" {
                let _ = write!(s, " {name}");
            }
        }
    }
    s
}

fn cpuinfo() -> String {
    use core::arch::x86_64::__cpuid;
    let bytes = |regs: &[u32]| -> String {
        let b: Vec<u8> = regs.iter().flat_map(|r| r.to_le_bytes()).filter(|&c| c != 0).collect();
        String::from_utf8_lossy(&b).trim().into()
    };
    let (v, id) = (__cpuid(0), __cpuid(1));
    let brand = if __cpuid(0x8000_0000).eax >= 0x8000_0004 {
        let regs: Vec<u32> = (0x8000_0002..=0x8000_0004)
            .flat_map(|l| {
                let r = __cpuid(l);
                [r.eax, r.ebx, r.ecx, r.edx]
            })
            .collect();
        bytes(&regs)
    } else {
        "unknown".into()
    };
    let (base, ext) = (id.eax >> 8 & 15, id.eax >> 20 & 255);
    let family = if base == 15 { base + ext } else { base };
    let model = id.eax >> 4 & 15 | if base == 6 || base == 15 { id.eax >> 12 & 0xf0 } else { 0 };
    let vendor = bytes(&[v.ebx, v.edx, v.ecx]);
    let (stepping, count) = (id.eax & 15, percpu::cpu_count());
    let flags = cpu_flags();
    let khz = crate::arch::time::tsc_khz();
    let mut s = String::new();
    for i in 0..count {
        let _ = write!(s, "processor\t: {i}\nvendor_id\t: {vendor}\ncpu family\t: {family}\nmodel\t\t: {model}\n");
        let _ = write!(s, "model name\t: {brand}\nstepping\t: {stepping}\ncpu MHz\t\t: {}.{:03}\n", khz / 1000, khz % 1000);
        let _ = write!(s, "physical id\t: 0\nsiblings\t: {count}\ncore id\t\t: {i}\ncpu cores\t: {count}\n");
        let _ = write!(s, "fpu\t\t: yes\nflags\t\t:{flags}\nclflush size\t: 64\n\n");
    }
    s
}

fn top(t: Top, view: u32) -> String {
    match t {
        Top::Cmdline => format!("{}\n", String::from_utf8_lossy(cmdline::text())),
        Top::Cpuinfo => cpuinfo(),
        Top::Devices => "Character devices:\n  1 mem\n  4 ttyS\n  5 tty\n136 pts\n\nBlock devices:\n254 virtblk\n".into(),
        Top::Diskstats => {
            // Requests, merged requests, sectors and milliseconds, for reads and then for writes.
            let part = |t: Traffic| format!("{} 0 {} {}", t.calls, t.blocks * 8, t.ns / 1_000_000);
            let line = |v: Handle| {
                let (r, w) = v.disk().traffic();
                let busy = (r.ns + w.ns) / 1_000_000;
                format!("{MAJOR:>4} {:>7} {} {} {} 0 {busy} {busy}\n", v.part.minor, v.part, part(r), part(w))
            };
            volumes().map(line).collect()
        }
        Top::Filesystems => "nodev\tproc\nnodev\tsysfs\nnodev\tdevpts\nnodev\ttmpfs\nnodev\toverlay\nnodev\thostfs\nnodev\tcgroup2\n\tondolfs\n".into(),
        Top::Loadavg => {
            let l = sched::load();
            let part = |x: u64| format!("{}.{:02}", x >> 16, ((x & 0xffff) * 100) >> 16);
            let pids = proc::pid_list();
            let last = pids.iter().map(|&p| shown(view, p)).max().unwrap_or(1);
            format!("{} {} {} {}/{} {last}\n", part(l[0]), part(l[1]), part(l[2]), sched::running().max(1), pids.len())
        }
        Top::Meminfo => meminfo(),
        Top::Mounts => mounted(&proc::current(), mount::mounts),
        Top::Partitions => {
            let line = |p: Partition| format!("{MAJOR:>4} {:>8} {:>10} {p}\n", p.minor, p.blocks() * 4);
            format!("major minor  #blocks  name\n\n{}", all_disks().map(line).collect::<String>())
        }
        Top::Stat => {
            let row = |c: &Counters| format!("{} 0 {} {} 0 0 0 0 0 0\n", ticks(c.user_ns), ticks(c.system_ns), ticks(c.idle_ns));
            let c = sched::counters();
            let mut s = format!("cpu  {}", row(&c));
            for i in 0..percpu::cpu_count() {
                let _ = write!(s, "cpu{i} {}", row(&sched::cpu_counters(i)));
            }
            let boot = arch::boot_ns() / 1_000_000_000;
            let _ = write!(s, "intr {}\nctxt {}\nbtime {boot}\n", c.interrupts, c.switches);
            let _ = write!(s, "processes {}\nprocs_running {}\nprocs_blocked 0\n", c.forks, sched::running().max(1));
            s
        }
        Top::Swaps => {
            let mut s = String::from("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n");
            if let Some((name, pages, used)) = swap::area() {
                let name = String::from_utf8_lossy(&name);
                let _ = writeln!(s, "{name:<40}partition\t{}\t\t{}\t\t-2", pages * 4, used * 4);
            }
            s
        }
        Top::Uptime => {
            let part = |ns: u64| format!("{}.{:02}", ns / 1_000_000_000, ns / 10_000_000 % 100);
            format!("{} {}\n", part(arch::now_ns()), part(sched::counters().idle_ns))
        }
        Top::Version => {
            let u = proc::uname();
            format!("{} version {} (ondol) {}\n", u.sysname, u.release, u.version)
        }
        Top::Vmstat => {
            let (r, w) = volumes().map(|v| v.disk().traffic()).fold((0, 0), |a, (r, w)| (a.0 + r.blocks, a.1 + w.blocks));
            let (free, on_disk, [ahead, late]) = (frame::free_pages(), swap::stats(), reclaim::stolen());
            format!(
                "nr_free_pages {free}\npgpgin {}\npgpgout {}\npswpin {}\npswpout {}\npgsteal_kswapd {ahead}\n\
                 pgsteal_direct {late}\noom_kill {}\n",
                r * 4,
                w * 4,
                on_disk.pages_in,
                on_disk.pages_out,
                proc::oom_kills()
            )
        }
    }
}

fn state_name(c: char) -> &'static str {
    match c {
        'R' => "running",
        'S' => "sleeping",
        'D' => "disk sleep",
        'T' => "stopped",
        'Z' => "zombie",
        _ => "unknown",
    }
}

/// One line of /proc/PID/maps, with room for the rest of its entry in smaps.
fn map_line(s: &mut String, m: &MapInfo) -> Res<()> {
    let c = |on: bool, ch: char| if on { ch } else { '-' };
    let (dev, ino) = m.file.as_ref().map_or((0, 0), |f| f.dev_ino());
    let head = format!(
        "{:08x}-{:08x} {}{}{}{} {:08x} {:02x}:{:02x} {ino} ",
        m.start,
        m.end,
        c(m.prot.r(), 'r'),
        c(m.prot.w(), 'w'),
        c(m.prot.x(), 'x'),
        if m.shared { 's' } else { 'p' },
        m.off,
        major(dev as u32),
        minor(dev as u32)
    );
    let label = match (&m.file, m.kind) {
        (Some(f), _) => f.path(),
        (None, MapKind::Heap) => "[heap]".into(),
        (None, MapKind::Stack) => "[stack]".into(),
        _ => String::new(),
    };
    // There can be very many lines and very long names.
    s.try_reserve(head.len() + label.len() + 400).map_err(|_| Errno::ENOMEM)?;
    let _ = if label.is_empty() { writeln!(s, "{head}") } else { writeln!(s, "{head:<73}{label}") };
    Ok(())
}

fn of_process(p: &Process, view: u32, tid: u32, f: Pf) -> Res<String> {
    let of_view = |id| shown(view, id);
    let tid_there = of_view(tid);
    let mut s = String::new();
    let comm = String::from_utf8_lossy(&p.comm()).into_owned();
    let mem = p.space().map(|sp| sp.stats()).unwrap_or_default();
    match f {
        // Not text: `PNode::text` hands them out as they are, and memory is a `MemFile`.
        Pf::Auxv | Pf::Cmdline | Pf::Environ | Pf::Mem => {}
        Pf::Comm => s = format!("{comm}\n"),
        Pf::Cgroup => s = format!("0::{}\n", memcg::path(&p.member.group(), &proc::current().spaces().groups.top)),
        Pf::Mountinfo => s = mounted(p, mount::mountinfo),
        Pf::Mounts => s = mounted(p, mount::mounts),
        Pf::OomScoreAdj => s = format!("{}\n", p.oom_adj.load(Relaxed)),
        Pf::Statm => s = format!("{} {} {} {} 0 {} 0\n", mem.size, mem.rss, mem.shared, mem.text, mem.data + mem.stack),
        Pf::Limits => {
            let _ = writeln!(s, "{:<26}{:<21}{:<21}Units", "Limit", "Soft Limit", "Hard Limit");
            const NAMES: [(&str, &str); 16] = [
                ("cpu time", "seconds"),
                ("file size", "bytes"),
                ("data size", "bytes"),
                ("stack size", "bytes"),
                ("core file size", "bytes"),
                ("resident set", "bytes"),
                ("processes", "processes"),
                ("open files", "files"),
                ("locked memory", "bytes"),
                ("address space", "bytes"),
                ("file locks", "locks"),
                ("pending signals", "signals"),
                ("msgqueue size", "bytes"),
                ("nice priority", ""),
                ("realtime priority", ""),
                ("realtime timeout", "us"),
            ];
            let show = |v: u64| if v == u64::MAX { "unlimited".into() } else { v.to_string() };
            for (i, (name, unit)) in NAMES.iter().enumerate() {
                let (soft, hard) = p.rlimit(i as u32);
                let _ = writeln!(s, "{:<26}{:<21}{:<21}{unit}", format!("Max {name}"), show(soft), show(hard));
            }
        }
        Pf::Maps | Pf::Smaps => {
            let Some(space) = p.space() else { return Ok(s) };
            for m in space.maps()? {
                map_line(&mut s, &m)?;
                if f == Pf::Smaps {
                    let in_memory = space.resident_in(m.start..m.end);
                    let _ = write!(s, "Size:           {:>8} kB\nKernelPageSize: {:>8} kB\n", (m.end - m.start) / 1024, 4);
                    let _ = write!(s, "MMUPageSize:    {:>8} kB\nRss:            {:>8} kB\n", 4, in_memory * 4);
                }
            }
        }
        Pf::Stat => {
            let m = p.sig_masks();
            let t = p.times();
            let _ = write!(s, "{tid_there} ({comm}) {} {} {} {} ", p.state_char(), of_view(p.ppid()), of_view(p.pgid()), of_view(p.sid()));
            let _ = write!(s, "{} {} 0 ", p.tty_nr(), p.tpgid().map_or(-1, |g| of_view(g) as i32));
            // Page fault counts, then CPU times of the process and of its waited-for children.
            let _ = write!(s, "0 0 0 0 {} {} {} {} ", ticks(t.user), ticks(t.system), ticks(t.children_user), ticks(t.children_system));
            let _ = write!(s, "{} {} {} 0 {} ", 20 + p.nice(), p.nice(), p.threads().len().max(1), ticks(p.start_ns()));
            let _ = write!(s, "{} {} {} 0 0 0 0 0 ", mem.size * 4096, mem.rss, u64::MAX);
            // Signals as the old 32-bit masks, wchan, swap, exit signal, CPU, scheduling, delays and addresses.
            let low = |x: u64| x & 0x7fff_ffff;
            let _ = write!(s, "{} {} {} {} 0 0 0 17 {} 0 0 0 0 0 ", low(m.pending), low(m.blocked), low(m.ignored), low(m.caught), p.cpu_of(tid));
            s.push_str("0 0 0 0 0 0 0 0\n");
        }
        Pf::Status => {
            let c = p.cred();
            let m = p.sig_masks();
            let umask = p.fs.with(|f| f.clone()).with(|f| f.umask);
            let state = p.state_char();
            let _ = write!(s, "Name:\t{comm}\nUmask:\t{umask:04o}\nState:\t{state} ({})\n", state_name(state));
            let _ = write!(s, "Tgid:\t{}\nPid:\t{tid_there}\nPPid:\t{}\nTracerPid:\t0\n", of_view(p.pid), of_view(p.ppid()));
            let _ = write!(s, "Uid:\t{0}\t{1}\t{1}\t{1}\nGid:\t{2}\t{3}\t{3}\t{3}\n", c.uid, c.euid, c.gid, c.egid);
            let _ = write!(s, "FDSize:\t{}\nGroups:\t", p.files.with(|f| f.clone()).len());
            for g in c.groups.iter() {
                let _ = write!(s, "{g} ");
            }
            s.push('\n');
            for (name, id) in [("NStgid", p.pid), ("NSpid", tid), ("NSpgid", p.pgid()), ("NSsid", p.sid())] {
                let _ = write!(s, "{name}:");
                for n in proc::ns::of_view(view).map_or(Vec::new(), |top| p.id.ns.numbers_below(&top, id)) {
                    let _ = write!(s, "\t{n}");
                }
                s.push('\n');
            }
            if p.space().is_some() && state != 'Z' {
                let rows = [("VmSize", mem.size), ("VmLck", mem.locked), ("VmRSS", mem.rss), ("VmData", mem.data), ("VmStk", mem.stack), ("VmExe", mem.text), ("VmSwap", mem.swapped)];
                for (name, pages) in rows {
                    let _ = writeln!(s, "{name}:\t{:>8} kB", pages * 4);
                }
            }
            let _ = write!(s, "Threads:\t{}\nSigPnd:\t{:016x}\nSigBlk:\t{:016x}\n", p.threads().len().max(1), m.pending, m.blocked);
            let _ = write!(s, "SigIgn:\t{:016x}\nSigCgt:\t{:016x}\n", m.ignored, m.caught);
            // Root has all of them, and nobody else has any. No program gives its rights to whoever starts it.
            const ALL: u64 = (1 << 41) - 1;
            let (permitted, effective) = ([c.uid, c.euid, c.suid].contains(&0), c.euid == 0);
            for (name, set) in [("CapInh", 0), ("CapPrm", permitted as u64 * ALL), ("CapEff", effective as u64 * ALL), ("CapBnd", ALL), ("CapAmb", 0)] {
                let _ = writeln!(s, "{name}:\t{set:016x}");
            }
            let _ = write!(s, "NoNewPrivs:\t{}\nSeccomp:\t0\n", p.no_new_rights.load(Relaxed) as u32);
        }
    }
    Ok(s)
}

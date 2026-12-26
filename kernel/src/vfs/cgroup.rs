//! The files of a cgroup2 file system. The groups themselves are in `mm::memcg`. docs/CONTAINERS.md,
//! section 4.
//!
//! Like everything in /proc, a node is a plain value: it names its group by a serial number that is never
//! used again, and answers ENOENT or ENODEV once the group has been removed.
//!
//! Groups are the business of whoever rules the machine. In a PID namespace of its own even root can only
//! look, however it has got hold of the files: a container that could write here would have no limits. What it can do
//! is to share out what it has: in a cgroup namespace of its own, the groups below the top belong to it.

use super::abi::*;
use crate::errno::{Errno, Res};
use crate::mm::memcg::{self, Cgroup, Controller, FILES};
use crate::proc::signal::{self, SIGKILL, SigInfo};
use crate::proc;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum File {
    Controllers,
    Events,
    Freeze,
    Kill,
    Procs,
    Stat,
    SubtreeControl,
    Type,
    /// One of a controller.
    Of(memcg::File),
}

/// Names, modes, and whether the root has them.
const OWN: [(&str, File, u32, bool); 8] = [
    ("cgroup.controllers", File::Controllers, 0o444, true),
    ("cgroup.events", File::Events, 0o444, false),
    ("cgroup.freeze", File::Freeze, 0o644, false),
    ("cgroup.kill", File::Kill, 0o200, false),
    ("cgroup.procs", File::Procs, 0o644, true),
    ("cgroup.stat", File::Stat, 0o444, true),
    ("cgroup.subtree_control", File::SubtreeControl, 0o644, true),
    ("cgroup.type", File::Type, 0o444, false),
];

/// The group with this serial number, unless it has been removed.
pub fn group(serial: u32) -> Res<Arc<Cgroup>> {
    memcg::with_serial(serial).ok_or(Errno::ENOENT)
}

/// Those files that a group has. The ones of a controller are there if the group above hands it down.
pub fn files(g: &Cgroup) -> impl Iterator<Item = File> {
    let (root, on) = (g.is_root(), g.controllers());
    let of = FILES.iter().filter(move |f| if root { f.1 == memcg::File::MemoryStat } else { on.contains(&f.1.controller()) });
    OWN.iter().filter(move |f| f.3 || !root).map(|f| f.1).chain(of.map(|f| File::Of(f.1)))
}

pub fn name(f: File) -> &'static str {
    let own = OWN.iter().find(|o| o.1 == f).map(|o| o.0);
    own.or_else(|| FILES.iter().find(|o| File::Of(o.1) == f).map(|o| o.0)).unwrap_or("")
}

pub fn mode(f: File) -> u32 {
    let own = OWN.iter().find(|o| o.1 == f).map(|o| o.2);
    S_IFREG | own.unwrap_or_else(|| if FILES.iter().any(|o| File::Of(o.1) == f && o.2) { 0o644 } else { 0o444 })
}

/// A number for the file within its group.
pub fn number(f: File) -> u64 {
    match f {
        File::Of(f) => 0x20 + f as u64,
        f => OWN.iter().position(|o| o.1 == f).unwrap_or(0) as u64 + 1,
    }
}

fn list(on: &[Controller]) -> String {
    let names: Vec<&str> = on.iter().map(|c| c.name()).collect();
    names.join(" ") + if on.is_empty() { "" } else { "\n" }
}

/// All processes in this group and below it.
fn everybody(g: &Cgroup) -> Vec<Arc<proc::Process>> {
    proc::all().into_iter().filter(|p| !p.is_zombie() && memcg::is_within(p.member.id(), g.id())).collect()
}

pub fn read(serial: u32, f: File) -> Res<String> {
    let g = memcg::with_serial(serial).ok_or(Errno::ENODEV)?;
    Ok(match f {
        File::Controllers => list(g.controllers()),
        File::Events => {
            let all = everybody(&g);
            let frozen = memcg::is_frozen(g.id()) && all.iter().all(|p| signal::rests(p));
            format!("populated {}\nfrozen {}\n", !all.is_empty() as u32, frozen as u32)
        }
        File::Freeze => format!("{}\n", g.is_to_freeze() as u32),
        File::Kill => return Err(Errno::EINVAL),
        File::Procs => {
            // By the numbers of whoever asks. Those that he cannot see are 0, as on Linux.
            let ns = proc::current().id.ns.clone();
            let mut pids: Vec<u32> = memcg::procs(&g).into_iter().map(|p| ns.number_of(p)).collect();
            pids.sort_unstable();
            pids.iter().map(|p| format!("{p}\n")).collect()
        }
        File::Stat => {
            let (below, dying) = memcg::descendants(&g);
            format!("nr_descendants {below}\nnr_dying_descendants {dying}\n")
        }
        File::SubtreeControl => list(g.handed_down()),
        File::Type => String::from("domain\n"),
        File::Of(f) => memcg::read(&g, f),
    })
}

/// How many groups there may be below one that is shared out by those who are in it.
const MOST_SHARES: usize = 128;

/// May the running process change this group itself, or only what is in it?
fn may_rule(g: &Cgroup, itself: bool) -> Res<()> {
    if proc::rules_machine() {
        return Ok(());
    }
    let me = proc::current();
    let top = me.spaces().groups.top.clone();
    let below = memcg::is_within(g.id(), top.id()) && !(itself && g.id() == top.id());
    if me.cred().euid == 0 && !top.is_root() && below { Ok(()) } else { Err(Errno::EPERM) }
}

pub fn write(serial: u32, f: File, text: &str) -> Res<()> {
    let g = memcg::with_serial(serial).ok_or(Errno::ENODEV)?;
    let allowed = may_rule(&g, !matches!(f, File::Procs | File::SubtreeControl));
    if f == File::Procs && proc::current().cred().euid == 0 {
        allowed.map_err(|_| Errno::ENOENT)?;
    }
    allowed?;
    let text = text.trim();
    match f {
        File::Procs => {
            let me = proc::current();
            let p = match text.parse::<u32>().map_err(|_| Errno::EINVAL)? {
                0 => me,
                n => me.id.ns.who(n).and_then(proc::find).ok_or(Errno::ESRCH)?,
            };
            may_rule(&p.member.group(), false).map_err(|_| Errno::ENOENT)?;
            memcg::attach(&g, &p)?;
            signal::frost(&p);
            Ok(())
        }
        File::SubtreeControl => {
            let mut change = Vec::new();
            for word in text.split_ascii_whitespace() {
                let on = match word.as_bytes()[0] {
                    b'+' => true,
                    b'-' => false,
                    _ => return Err(Errno::EINVAL),
                };
                change.push((Controller::named(&word[1..]).ok_or(Errno::EINVAL)?, on));
            }
            memcg::hand_down(&g, &change)
        }
        File::Freeze => {
            let on = match text.parse::<i32>().map_err(|_| Errno::EINVAL)? {
                0 => false,
                1 => true,
                _ => return Err(Errno::ERANGE),
            };
            memcg::freeze(&g, on)?;
            // Who comes in from now on finds out by himself.
            everybody(&g).iter().for_each(|p| signal::frost(p));
            Ok(())
        }
        File::Kill if text == "1" => {
            // It is no mistake if there is nobody.
            let _ = signal::send_many(SigInfo::user(SIGKILL), |p| memcg::is_within(p.member.id(), g.id()), |_| true);
            Ok(())
        }
        File::Kill => Err(if text.parse::<i32>().is_ok() { Errno::ERANGE } else { Errno::EINVAL }),
        File::Of(f) => memcg::write(&g, f, text),
        _ => Err(Errno::EINVAL),
    }
}

pub fn mkdir(serial: u32, name: &[u8]) -> Res<u32> {
    let above = group(serial)?;
    may_rule(&above, false)?;
    let top = &proc::current().spaces().groups.top;
    if !proc::rules_machine() && memcg::descendants(top).0 >= MOST_SHARES {
        return Err(Errno::EAGAIN);
    }
    let name = core::str::from_utf8(name).map_err(|_| Errno::EINVAL)?;
    if OWN.iter().map(|o| o.0).chain(FILES.iter().map(|o| o.0)).any(|n| n == name) {
        return Err(Errno::EEXIST);
    }
    Ok(memcg::create(&above, name)?.serial())
}

pub fn rmdir(serial: u32, name: &[u8]) -> Res<()> {
    let above = group(serial)?;
    may_rule(&above, false)?;
    if files(&above).any(|f| self::name(f).as_bytes() == name) {
        return Err(Errno::ENOTDIR);
    }
    let g = child(&above, name).ok_or(Errno::ENOENT)?;
    memcg::remove(&g)
}

pub fn child(g: &Cgroup, name: &[u8]) -> Option<Arc<Cgroup>> {
    memcg::children(g).into_iter().find(|c| c.name().as_bytes() == name)
}

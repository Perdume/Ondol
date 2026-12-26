//! Namespaces: whom a process can name, what the machine is called for it, and which network it sees. The one
//! for mounts is in `vfs::mount`. See docs/CONTAINERS.md.
//!
//! Inside the kernel a process or thread has one number, the one that it has in the first PID namespace. That one
//! sees everybody. A process in another namespace has a number there, too, and one in every namespace between.
//! Numbers are translated where they come from a program or go to one, and nowhere else.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::Ordering::Relaxed;
use core::sync::atomic::{AtomicU32, AtomicU64};

use super::{PID_MAX, Process, RLIMIT_NPROC, TREE, current, threads_max};
use crate::errno::{Errno, Res};
use crate::mm::memcg::{self, Cgroup, Charge};
use crate::net::{self, NetNs};
use crate::sync::{KCell, Once};

/// Levels of PID namespaces, the first included.
const MOST_LEVELS: usize = 32;

/// A number by which programs can tell two namespaces of a kind apart.
pub fn fresh_number() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0xf000_0001);
    NEXT.fetch_add(1, Relaxed)
}

pub struct PidNs {
    pub number: u64,
    /// Names it in the files of its /proc. 0 is the first one.
    pub view: u32,
    level: usize,
    up: Option<Arc<PidNs>>,
    ids: KCell<Ids>,
    _charge: Charge,
}

/// Who has which number. Spinlock inside that of the tree of processes.
struct Ids {
    /// From the numbers here to those of the first namespace, and back.
    kernel: BTreeMap<u32, u32>,
    here: BTreeMap<u32, u32>,
    next: u32,
    /// Its first process is dead or dying. Nobody comes in any more.
    closed: bool,
}

static FIRST: Once<Arc<PidNs>> = Once::new();

/// Those that somebody uses, by `view`.
static VIEWS: KCell<BTreeMap<u32, Weak<PidNs>>> = KCell::new(BTreeMap::new());

/// Before the first process.
pub fn init() {
    FIRST.set(PidNs::make(0, None, Charge::NONE));
}

/// The namespace that a /proc shows. None if nobody uses it any more.
pub fn of_view(view: u32) -> Option<Arc<PidNs>> {
    VIEWS.with(|v| v.get(&view).and_then(Weak::upgrade))
}

impl Drop for PidNs {
    fn drop(&mut self) {
        VIEWS.with(|v| v.remove(&self.view));
    }
}

impl PidNs {
    fn make(view: u32, up: Option<Arc<PidNs>>, _charge: Charge) -> Arc<PidNs> {
        let ids = KCell::new(Ids { kernel: BTreeMap::new(), here: BTreeMap::new(), next: 1, closed: false });
        let level = up.as_ref().map_or(0, |u| u.level + 1);
        let ns = Arc::new(PidNs { number: fresh_number(), view, level, up, ids, _charge });
        VIEWS.with(|v| v.insert(view, Arc::downgrade(&ns)));
        ns
    }

    pub fn first() -> Arc<PidNs> {
        FIRST.clone()
    }

    /// A new one in this one. Whoever comes first will be its PID 1.
    fn below(self: &Arc<PidNs>) -> Res<Arc<PidNs>> {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        if self.level + 1 >= MOST_LEVELS {
            return Err(Errno::ENOSPC);
        }
        let charge = Charge::object::<PidNs>(0)?;
        Ok(PidNs::make(NEXT.fetch_add(1, Relaxed), Some(self.clone()), charge))
    }

    pub fn is_first(&self) -> bool {
        self.level == 0
    }

    /// Who has this number here, as a number of the kernel.
    pub fn who(&self, number: u32) -> Option<u32> {
        if self.is_first() { Some(number) } else { self.ids.with(|i| i.kernel.get(&number).copied()) }
    }

    /// The number here of whom the kernel calls `id`. 0 if he cannot be seen from here.
    pub fn number_of(&self, id: u32) -> u32 {
        if self.is_first() { id } else { self.ids.with(|i| i.here.get(&id).copied().unwrap_or(0)) }
    }

    pub fn sees(&self, p: &Process) -> bool {
        self.is_first() || self.number_of(p.pid) != 0
    }

    /// Lets nobody in any more.
    pub(super) fn close(&self) {
        self.ids.with(|i| i.closed = true);
    }

    pub(super) fn is_closed(&self) -> bool {
        self.ids.with(|i| i.closed)
    }

    /// This one and those around it, up to the first.
    fn chain(&self) -> impl Iterator<Item = &PidNs> {
        core::iter::successors(Some(self), |n| n.up.as_deref())
    }

    /// The numbers of whom the kernel calls `id`, from the namespace `top`, which is around this one, to this one.
    pub fn numbers_below(&self, top: &PidNs, id: u32) -> Vec<u32> {
        let mut all: Vec<u32> = self.chain().take_while(|n| n.level >= top.level).map(|n| n.number_of(id)).collect();
        all.reverse();
        all
    }

    /// The first process of this one, and those of the ones around it.
    pub(super) fn init_ids(&self) -> impl Iterator<Item = u32> {
        self.chain().filter_map(|n| n.who(1))
    }
}

/// The numbers of a process, a thread, a group or a session. They are free again when nobody has this any more.
pub struct Pid {
    pub ns: Arc<PidNs>,
    /// From the first namespace to `ns`.
    numbers: Vec<u32>,
}

impl Pid {
    /// Numbers for a process or thread that is about to be made in `ns`.
    pub(super) fn new(ns: &Arc<PidNs>) -> Res<Arc<Pid>> {
        let me = current();
        let cred = me.cred();
        let limit = me.rlimit(RLIMIT_NPROC as u32).0;
        if PidNs::first().ids.with(|i| i.here.len()) >= threads_max()
            || cred.euid != 0
                && TREE.with(|t| t.tids.values().filter(|t| t.proc().uid() == cred.uid).count()) as u64 >= limit
        {
            return Err(Errno::EAGAIN);
        }
        Pid::take(ns)
    }

    /// The same without a limit.
    pub(super) fn take(ns: &Arc<PidNs>) -> Res<Arc<Pid>> {
        let around: Vec<&PidNs> = ns.chain().collect();
        let mut p = Pid { ns: ns.clone(), numbers: Vec::with_capacity(around.len()) };
        for n in around.iter().rev() {
            // What it has so far goes again if this fails.
            let number = n.ids.with(|i| i.take(p.numbers.first().copied()))?;
            p.numbers.push(number);
        }
        Ok(Arc::new(p))
    }

    /// What the kernel calls it.
    pub fn id(&self) -> u32 {
        self.numbers[0]
    }

    /// What it calls itself.
    pub fn own(&self) -> u32 {
        self.numbers[self.numbers.len() - 1]
    }
}

impl Drop for Pid {
    fn drop(&mut self) {
        let Some(&id) = self.numbers.first() else { return };
        let levels = self.ns.chain().skip(self.ns.level + 1 - self.numbers.len());
        for (n, number) in levels.zip(self.numbers.iter().rev()) {
            n.ids.with(|i| {
                i.kernel.remove(number);
                i.here.remove(&id);
            });
        }
    }
}

impl Ids {
    /// A number that nobody has, for whom the kernel calls `id`. In the first namespace it is that itself.
    fn take(&mut self, id: Option<u32>) -> Res<u32> {
        if self.closed {
            return Err(Errno::ENOMEM);
        }
        for _ in 0..PID_MAX {
            // After the first round, small numbers stay with the long-lived processes.
            let next = if self.next >= PID_MAX - 1 { 300 } else { self.next + 1 };
            let number = core::mem::replace(&mut self.next, next);
            if !self.kernel.contains_key(&number) {
                let id = id.unwrap_or(number);
                self.kernel.insert(number, id);
                self.here.insert(id, number);
                return Ok(number);
            }
        }
        Err(Errno::EAGAIN)
    }
}

/// What the machine is called.
pub struct Uts {
    pub number: u64,
    names: KCell<Names>,
}

#[derive(Clone)]
struct Names {
    host: String,
    domain: String,
}

/// The longest name.
const NAME_MAX: usize = 64;

impl Uts {
    fn new(names: Names) -> Arc<Uts> {
        Arc::new(Uts { number: fresh_number(), names: KCell::new(names) })
    }

    pub fn host(&self) -> String {
        self.names.with(|n| n.host.clone())
    }

    pub fn domain(&self) -> String {
        self.names.with(|n| n.domain.clone())
    }

    pub fn set_host(&self, name: &str) -> Res<()> {
        self.set(name, |n| &mut n.host)
    }

    pub fn set_domain(&self, name: &str) -> Res<()> {
        self.set(name, |n| &mut n.domain)
    }

    fn set(&self, name: &str, which: fn(&mut Names) -> &mut String) -> Res<()> {
        if name.len() > NAME_MAX {
            return Err(Errno::EINVAL);
        }
        let new = String::from(name);
        drop(self.names.with(|n| core::mem::replace(which(n), new)));
        Ok(())
    }
}

/// Where the tree of cgroups begins for those who belong to it. Root among them may share out what the group at the
/// top has: make groups below it, limit those, and move processes between them. The limits of the top itself are for
/// whoever is outside.
pub struct GroupNs {
    pub number: u64,
    pub top: Arc<Cgroup>,
}

impl GroupNs {
    fn new(top: Arc<Cgroup>) -> Arc<GroupNs> {
        Arc::new(GroupNs { number: fresh_number(), top })
    }
}

/// The namespaces of a process, but for those of its mounts and of its own number.
#[derive(Clone)]
pub struct Spaces {
    pub uts: Arc<Uts>,
    pub net: Arc<NetNs>,
    pub groups: Arc<GroupNs>,
    /// Where its children begin.
    pub pid_for_children: Arc<PidNs>,
}

const CLONE_NEWUTS: u64 = 0x400_0000;
const CLONE_NEWPID: u64 = 0x2000_0000;
const CLONE_NEWNET: u64 = 0x4000_0000;
const CLONE_NEWCGROUP: u64 = 0x200_0000;
/// All that `Spaces` has.
pub const KINDS: u64 = CLONE_NEWUTS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWCGROUP;

impl Spaces {
    /// Those of the first process.
    pub fn first() -> Spaces {
        let names = Names { host: "ondol".into(), domain: "(none)".into() };
        Spaces { uts: Uts::new(names), net: net::host(), groups: GroupNs::new(memcg::root()), pid_for_children: PidNs::first() }
    }

    /// New ones of the kinds that `flags` name, and the same of the others.
    pub fn renewed(&self, flags: u64) -> Res<Spaces> {
        let mut s = self.clone();
        if flags & CLONE_NEWUTS != 0 {
            s.uts = Uts::new(self.uts.names.with(|n| n.clone()));
        }
        if flags & CLONE_NEWNET != 0 {
            s.net = NetNs::new()?;
        }
        if flags & CLONE_NEWCGROUP != 0 {
            s.groups = GroupNs::new(current().member.group());
        }
        if flags & CLONE_NEWPID != 0 {
            s.pid_for_children = self.pid_for_children.below()?;
        }
        Ok(s)
    }
}

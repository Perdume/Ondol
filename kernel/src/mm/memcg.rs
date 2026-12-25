//! Groups of processes with a limit on what they may have together: the memory and pids controllers
//! of cgroup v2. docs/SWAP.md says what is counted and what is not.
//!
//! Every process points to its group (`Member`), and what it takes is counted there and in all
//! groups above, up to but not including the root. The root has no limits and no counters, so a
//! system without groups pays one look at a number for this. What was counted remembers the group
//! by its number and gives back to the same one, whoever has it then: nothing moves when a process
//! does.
//!
//! Counting takes no lock. A group is there as long as anything counts on it: `own` says how much
//! that is, and whoever gives back touches it last.
//!
//! Files of a mounted cgroup2 filesystem lead to `read` and `write` here, directories to
//! `create`, `remove` and `attach`.

use crate::arch;
use crate::errno::{Errno, Res};
use crate::mm::frame::Frame;
use crate::mm::space::Fault;
use crate::mm::{PAGE, reclaim, reserve, swap};
use crate::proc::{self, Process};
use crate::sched;
use crate::sync::{KCell, Once};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ptr::null_mut;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU16, AtomicU32, AtomicU64};

/// The root included. The number has to fit into 12 bits of a swap slot.
pub const MAX_GROUPS: usize = 4096;
/// Levels below the root. Everything that is counted goes up all of them.
const MAX_DEPTH: usize = 32;
/// No limit.
const MAX: u64 = u64::MAX;
/// What does not fit tries to make room for this much more, so that the next one fits.
const EXTRA_PAGES: usize = 32;
/// The longest that a group above `memory.high` has to wait at a time.
const LONGEST_REST_NS: u64 = 100_000_000;

/// What memory is used for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Kind {
    Anon,
    Shmem,
    PageTables,
    KernelStack,
    Pipe,
    #[allow(dead_code, reason = "for the network stack, docs/SWAP.md")]
    Sock,
    Slab,
}

const KINDS: usize = Kind::Slab as usize + 1;

/// Things that happened to a group or to one below it.
#[derive(Clone, Copy)]
enum Event {
    High,
    Max,
    Oom,
    OomKill,
    SwapMax,
    SwapFail,
    PidsMax,
}

const EVENTS: usize = Event::PidsMax as usize + 1;

pub struct Cgroup {
    id: u32,
    name: String,
    depth: usize,
    parent: Option<Arc<Cgroup>>,
    /// Bytes of this group and all below it, now and at most.
    usage: AtomicU64,
    peak: AtomicU64,
    /// Bytes on the swap disk, likewise.
    swap: AtomicU64,
    /// Tasks, dead ones that nobody has waited for included, likewise.
    pids: AtomicU64,
    max: AtomicU64,
    high: AtomicU64,
    swap_max: AtomicU64,
    pids_max: AtomicU64,
    events: [AtomicU64; EVENTS],
    /// Bytes of this group alone, by use.
    kinds: [AtomicU64; KINDS],
    /// All that carries the number of this group: bytes in memory and on the swap disk.
    own: AtomicU64,
    /// Living processes in this very group. Changes with `GROUPS` locked, like the next one.
    procs: AtomicU64,
    /// Not removed.
    online: AtomicBool,
}

/// All groups by number, removed ones that are still counted on included.
static GROUPS: KCell<Vec<Option<Arc<Cgroup>>>> = KCell::new(Vec::new());
static ROOT: Once<Arc<Cgroup>> = Once::new();
/// The same without the lock, for those who know that the group is there.
static AT: [AtomicPtr<Cgroup>; MAX_GROUPS] = [const { AtomicPtr::new(null_mut()) }; MAX_GROUPS];
/// The number of the group above.
static PARENT: [AtomicU16; MAX_GROUPS] = [const { AtomicU16::new(0) }; MAX_GROUPS];

/// Before the first process.
pub fn init() {
    let root = Arc::new(Cgroup::new(0, String::new(), None));
    ROOT.set(root.clone());
    GROUPS.with(|g| g.push(Some(root)));
}

/// The group with this number. The caller knows that something is counted on it, and that this
/// stays so while the answer is in use.
fn at<'a>(id: u32) -> &'a Cgroup {
    // SAFETY: a group stays in `GROUPS` while `own` is not 0 (see `sweep`).
    unsafe { AT[id as usize].load(Acquire).as_ref() }.expect("no such group")
}

/// Is group `id` the group `top` or below it?
pub fn is_within(mut id: u32, top: u32) -> bool {
    while id != top && id != 0 {
        id = PARENT[id as usize].load(Relaxed) as u32;
    }
    id == top
}

impl Cgroup {
    fn new(id: u32, name: String, parent: Option<Arc<Cgroup>>) -> Cgroup {
        let none = || AtomicU64::new(0);
        let unlimited = || AtomicU64::new(MAX);
        Cgroup {
            id,
            name,
            depth: parent.as_ref().map_or(0, |p| p.depth + 1),
            parent,
            usage: none(),
            peak: none(),
            swap: none(),
            pids: none(),
            max: unlimited(),
            high: unlimited(),
            swap_max: unlimited(),
            pids_max: unlimited(),
            events: [const { AtomicU64::new(0) }; EVENTS],
            kinds: [const { AtomicU64::new(0) }; KINDS],
            own: none(),
            procs: none(),
            online: AtomicBool::new(true),
        }
    }

    pub fn is_root(&self) -> bool {
        self.id == 0
    }

    /// This group and those above it, without the root.
    fn chain(&self) -> impl Iterator<Item = &Cgroup> {
        core::iter::successors(Some(self), |g| g.parent.as_deref()).take_while(|g| !g.is_root())
    }

    fn note(&self, what: Event) {
        self.chain().for_each(|g| {
            g.events[what as usize].fetch_add(1, Relaxed);
        });
    }

    fn events(&self, what: Event) -> u64 {
        self.events[what as usize].load(Relaxed)
    }

    /// Adds to a counter here and above. If one goes beyond its limit, everything is as before, and
    /// the error is the group whose limit it was.
    fn count(&self, n: u64, counter: fn(&Cgroup) -> &AtomicU64, limit: fn(&Cgroup) -> &AtomicU64) -> Result<(), &Cgroup> {
        for g in self.chain() {
            let now = counter(g).fetch_add(n, Relaxed) + n;
            if now > limit(g).load(Relaxed) {
                for back in self.chain() {
                    counter(back).fetch_sub(n, Relaxed);
                    if core::ptr::eq(back, g) {
                        break;
                    }
                }
                return Err(g);
            }
        }
        Ok(())
    }

    fn uncount(&self, n: u64, counter: fn(&Cgroup) -> &AtomicU64) {
        self.chain().for_each(|g| {
            counter(g).fetch_sub(n, Relaxed);
        });
    }

    /// Counts `bytes` if they fit. Neither sleeps nor takes a lock.
    fn try_charge(&self, bytes: u64, kind: Kind) -> Result<Charge, &Cgroup> {
        self.count(bytes, |g| &g.usage, |g| &g.max)?;
        for g in self.chain() {
            // Others may be over the limit for a moment, until they find out and take it back.
            g.peak.fetch_max(g.usage.load(Relaxed).min(g.max.load(Relaxed)), Relaxed);
        }
        self.kinds[kind as usize].fetch_add(bytes, Relaxed);
        self.own.fetch_add(bytes, Relaxed);
        Ok(Charge { tag: tag(self.id, kind), bytes })
    }

    /// The same, but makes room if there is none: first by swapping out what the group has, then by
    /// killing one of its processes. An error if the caller has to go himself, or if he can do
    /// without (`refusable`) and swapping did not help. May sleep.
    fn charge(&self, bytes: u64, kind: Kind, refusable: bool) -> Result<Charge, Fault> {
        let mut fruitless = 0;
        loop {
            let full = match self.try_charge(bytes, kind) {
                Ok(c) => return Ok(c),
                Err(g) => g,
            };
            full.note(Event::Max);
            if proc::fatal_pending() {
                return Err(Fault::OOM);
            }
            let want = (bytes as usize).div_ceil(PAGE) + EXTRA_PAGES;
            if reclaim::swap_out(want, Some(full.id)) > 0 {
                fruitless = 0;
                continue;
            }
            fruitless += 1;
            // The first time, somebody else may just have been at it.
            if fruitless < 3 {
                sched::rest_until(arch::now_ns() + 1_000_000);
            } else if refusable {
                return Err(Fault::OOM);
            } else {
                full.kill_one()?;
            }
        }
    }

    /// One process of the group has to go. Returns after a moment, when its memory may be on its way
    /// back; an error if it is the caller or if there is nobody.
    fn kill_one(&self) -> Result<(), Fault> {
        let me = sched::current().space();
        let victim = match reserve::choose_in(self.id) {
            Some(v) => v,
            None => {
                self.note(Event::Oom);
                return Err(Fault::OOM);
            }
        };
        if victim.condemned().is_none() {
            self.note(Event::Oom);
            if reserve::kill(&victim, "Memory cgroup out of memory") {
                self.note(Event::OomKill);
            }
        }
        if Arc::ptr_eq(&victim, &me) {
            return Err(Fault::OOM);
        }
        drop((victim, me)); // see `reserve::sacrifice`
        sched::rest_until(arch::now_ns() + 1_000_000);
        Ok(())
    }

    /// Does what it takes to bring the group below its new limit, as far as that is possible.
    fn squeeze(&self, limit: fn(&Cgroup) -> &AtomicU64, deadly: bool) {
        let mut fruitless = 0;
        loop {
            let over = self.usage.load(Relaxed).saturating_sub(limit(self).load(Relaxed));
            if over == 0 || proc::fatal_pending() {
                return;
            }
            if reclaim::swap_out((over as usize).div_ceil(PAGE).min(1024), Some(self.id)) > 0 {
                fruitless = 0;
            } else if fruitless < 2 {
                fruitless += 1;
                sched::rest_until(arch::now_ns() + 1_000_000);
            } else if !deadly || self.kill_one().is_err() {
                return;
            }
            if proc::breathe() {
                return;
            }
        }
    }

    /// Bytes used for `kind` in this group and all below it.
    fn used_for(&self, kind: Kind) -> u64 {
        GROUPS.with(|all| {
            let below = all.iter().flatten().filter(|g| is_within(g.id, self.id));
            below.map(|g| g.kinds[kind as usize].load(Relaxed)).sum()
        })
    }
}

// --- what is counted ----------------------------------------------------------------------------

/// What a frame remembers: the group, and what it is used for. Never 0, for the root has no tags.
fn tag(id: u32, kind: Kind) -> u32 {
    (kind as u32) << 16 | id
}

fn untag(tag: u32) -> (&'static Cgroup, usize) {
    (at(tag & 0xffff), (tag >> 16) as usize)
}

/// Memory that a group pays for as long as this is there.
#[derive(Debug)]
pub struct Charge {
    /// 0 for the root group.
    tag: u32,
    bytes: u64,
}

impl Charge {
    pub const NONE: Charge = Charge { tag: 0, bytes: 0 };

    /// Counts `bytes` for the group of the running process. ENOMEM if they do not fit. Does not
    /// sleep, so whoever can calls `make_way` first.
    pub fn now(bytes: usize, kind: Kind) -> Res<Charge> {
        match mine() {
            None => Ok(Charge::NONE),
            Some(g) => g.try_charge(bytes as u64, kind).map_err(|_| Errno::ENOMEM),
        }
    }

    /// The same for small things of the kernel that somebody opens or makes. Swaps something out if
    /// that helps, which may sleep, but may be done with a lock of the file system held.
    pub fn small(bytes: usize) -> Res<Charge> {
        let Some(g) = mine() else { return Ok(Charge::NONE) };
        let full = match g.try_charge(bytes as u64, Kind::Slab) {
            Ok(c) => return Ok(c),
            Err(full) => full,
        };
        full.note(Event::Max);
        reclaim::swap_out(swap::BATCH, Some(full.id));
        g.try_charge(bytes as u64, Kind::Slab).map_err(|_| Errno::ENOMEM)
    }

    /// Lets the frame, which must be of this size and not counted yet, carry it.
    pub fn pin_to(self, f: &Frame) {
        debug_assert!(self.tag == 0 || self.bytes == PAGE as u64);
        f.bill().store(self.tag, Relaxed);
        core::mem::forget(self);
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        if self.tag != 0 {
            give_back(self.tag, self.bytes);
        }
    }
}

fn give_back(tag: u32, bytes: u64) {
    let (g, kind) = untag(tag);
    g.uncount(bytes, |g| &g.usage);
    g.kinds[kind].fetch_sub(bytes, Relaxed);
    g.own.fetch_sub(bytes, Release); // after this it may be gone
}

/// The last reference to a frame with this tag is gone. Takes no lock.
pub fn refund(tag: u32) {
    give_back(tag, PAGE as u64);
}

/// The number of the group that pays for the frame.
pub fn group_of(f: &Frame) -> u32 {
    f.bill().load(Relaxed) & 0xffff
}

/// Notes that a frame serves another purpose than it was taken for.
pub fn recast(f: &Frame, kind: Kind) {
    let old = f.bill().load(Relaxed);
    if old == 0 {
        return;
    }
    let (g, was) = untag(old);
    g.kinds[was].fetch_sub(PAGE as u64, Relaxed);
    g.kinds[kind as usize].fetch_add(PAGE as u64, Relaxed);
    f.bill().store(tag(g.id, kind), Relaxed);
}

/// The group of the running process, if it is not the root.
fn mine() -> Option<Arc<Cgroup>> {
    sched::with_proc(|p| (p.member.id() != 0).then(|| p.member.group())).flatten()
}

/// Does the running process belong to a group that pays for its memory?
pub fn is_grouped() -> bool {
    sched::with_proc(|p| p.member.id() != 0).unwrap_or(false)
}

/// Counts a page of the running process, making room if need be.
pub fn page() -> Result<Charge, Fault> {
    mine().map_or(Ok(Charge::NONE), |g| g.charge(PAGE as u64, Kind::Anon, false))
}

/// Before memory is taken that will be counted where nobody may sleep: sees to it that there is
/// room for it now.
pub fn make_way(bytes: usize, refusable: bool) -> Result<(), Fault> {
    match mine() {
        Some(g) => g.charge(bytes as u64, Kind::Slab, refusable).map(drop),
        None => Ok(()),
    }
}

/// At the edge of user mode: whoever belongs to a group above `memory.high` swaps something out
/// first and then waits a little, the longer the further it is above. This slows the group down
/// before it hits `memory.max`. May sleep.
pub fn throttle() {
    let Some(g) = mine() else { return };
    let above = |g: &Cgroup| {
        let high = g.high.load(Relaxed);
        g.usage.load(Relaxed).saturating_sub(high)
    };
    let mut rest = 0;
    for g in g.chain().filter(|g| above(g) > 0) {
        g.note(Event::High);
        reclaim::swap_out((above(g) as usize).div_ceil(PAGE).min(EXTRA_PAGES), Some(g.id));
        // A quarter above the limit is as slow as it gets.
        let part = (g.high.load(Relaxed) / 4).max(PAGE as u64);
        rest = rest.max((above(g) as u128 * LONGEST_REST_NS as u128 / part as u128).min(LONGEST_REST_NS as u128) as u64);
    }
    if rest > 0 && !proc::fatal_pending() {
        // A signal ends it. Whoever sends itself signals all the time is as slow as those take.
        sched::sleep_until(arch::now_ns() + rest);
    }
}

/// May the group have one more page on the swap disk? Then it is counted.
pub fn try_swap(id: u32) -> bool {
    if id == 0 {
        return true;
    }
    let g = at(id);
    if let Err(full) = g.count(PAGE as u64, |g| &g.swap, |g| &g.swap_max) {
        full.note(Event::SwapMax);
        full.note(Event::SwapFail);
        return false;
    }
    g.own.fetch_add(PAGE as u64, Relaxed);
    true
}

pub fn unswap(id: u32) {
    if id != 0 {
        let g = at(id);
        g.uncount(PAGE as u64, |g| &g.swap);
        g.own.fetch_sub(PAGE as u64, Release); // after this it may be gone
    }
}

// --- who belongs where --------------------------------------------------------------------------

/// A process's place in a group. Part of every `Process`.
pub struct Member {
    /// The number of the group, for those who only want to know whether it is the root.
    id: AtomicU32,
    of: KCell<Membership>,
}

struct Membership {
    group: Arc<Cgroup>,
    /// Tasks that are counted for this process: its threads, and itself until its parent has waited
    /// for it.
    tasks: u64,
    /// Not dead yet.
    lives: bool,
}

impl Member {
    /// For the first process.
    pub fn first() -> Member {
        let root = root();
        root.procs.fetch_add(1, Relaxed);
        Member::with(root)
    }

    fn with(group: Arc<Cgroup>) -> Member {
        Member { id: AtomicU32::new(group.id), of: KCell::new(Membership { group, tasks: 1, lives: true }) }
    }

    /// For a child, which begins where its parent is. EAGAIN if the group may not have more tasks.
    pub fn inherit(&self) -> Res<Member> {
        let group = self.group();
        if group.is_root() {
            group.procs.fetch_add(1, Relaxed);
            return Ok(Member::with(group));
        }
        let entered = GROUPS.with(|_| {
            let online = group.online.load(Relaxed);
            group.procs.fetch_add(online as u64, Relaxed);
            online
        });
        // Its parent has died while it was being made, and the group is gone.
        if !entered {
            return Err(Errno::EAGAIN);
        }
        if let Err(full) = group.count(1, |g| &g.pids, |g| &g.pids_max) {
            full.note(Event::PidsMax);
            group.procs.fetch_sub(1, Relaxed);
            return Err(Errno::EAGAIN);
        }
        Ok(Member::with(group))
    }

    pub fn id(&self) -> u32 {
        self.id.load(Relaxed)
    }

    pub fn group(&self) -> Arc<Cgroup> {
        self.of.with(|m| m.group.clone())
    }

    /// Counts another thread. EAGAIN if there may not be any more.
    pub fn add_task(&self) -> Res<NewTask<'_>> {
        self.of.with(|m| {
            m.group.count(1, |g| &g.pids, |g| &g.pids_max).map_err(|full| {
                full.note(Event::PidsMax);
                Errno::EAGAIN
            })?;
            m.tasks += 1;
            Ok::<(), Errno>(())
        })?;
        Ok(NewTask { member: self })
    }

    /// A thread has ended, but not the last one.
    pub fn drop_task(&self) {
        self.of.with(|m| {
            m.tasks -= 1;
            m.group.uncount(1, |g| &g.pids);
        });
    }

    /// The process is dead. It still counts as a task, but does not keep the group from being
    /// removed.
    pub fn retire(&self) {
        self.of.with(|m| {
            if core::mem::take(&mut m.lives) {
                m.group.procs.fetch_sub(1, Relaxed);
            }
        });
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        self.retire();
        self.of.with(|m| m.group.uncount(m.tasks, |g| &g.pids));
    }
}

/// A thread that is counted but does not exist yet.
pub struct NewTask<'a> {
    member: &'a Member,
}

impl NewTask<'_> {
    /// Now it does.
    pub fn keep(self) {
        core::mem::forget(self);
    }
}

impl Drop for NewTask<'_> {
    fn drop(&mut self) {
        self.member.drop_task();
    }
}

// --- the tree, for the cgroup2 filesystem -------------------------------------------------------

/// The group at the top. It has no limits.
pub fn root() -> Arc<Cgroup> {
    (*ROOT).clone()
}

#[allow(dead_code, reason = "the cgroup2 filesystem calls all of this, docs/SWAP.md")]
mod tree {
    use super::*;

    /// Makes a group below `parent`: mkdir. EEXIST if there is one with this name, ENODEV if the
    /// parent has been removed, EAGAIN if there are too many groups or too many levels.
    pub fn create(parent: &Arc<Cgroup>, name: &str) -> Res<Arc<Cgroup>> {
        if name.contains('\n') {
            return Err(Errno::EINVAL);
        }
        if parent.depth >= MAX_DEPTH {
            return Err(Errno::EAGAIN);
        }
        drop(sweep());
        let mut own_name = String::new();
        own_name.try_reserve_exact(name.len()).map_err(|_| Errno::ENOMEM)?;
        own_name.push_str(name);
        GROUPS.with(|all| {
            if !parent.online.load(Relaxed) {
                return Err(Errno::ENODEV);
            }
            if children_of(all, parent).any(|g| g.name == name) {
                return Err(Errno::EEXIST);
            }
            let id = match all.iter().position(Option::is_none) {
                Some(i) => i,
                None if all.len() == MAX_GROUPS => return Err(Errno::EAGAIN),
                None => {
                    all.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
                    all.push(None);
                    all.len() - 1
                }
            };
            let g = Arc::new(Cgroup::new(id as u32, own_name, Some(parent.clone())));
            PARENT[id].store(parent.id as u16, Relaxed);
            AT[id].store(Arc::as_ptr(&g).cast_mut(), Release);
            all[id] = Some(g.clone());
            Ok(g)
        })
    }

    /// Removes a group: rmdir. EBUSY while there are living processes or groups in it. What is still
    /// counted on it stays counted, in the groups above as well, until it is given back.
    pub fn remove(g: &Arc<Cgroup>) -> Res<()> {
        GROUPS.with(|all| {
            if g.is_root() || g.procs.load(Relaxed) > 0 || children_of(all, g).next().is_some() {
                return Err(Errno::EBUSY);
            }
            if !g.online.swap(false, Relaxed) {
                return Err(Errno::ENODEV);
            }
            Ok(())
        })?;
        drop(sweep());
        Ok(())
    }

    fn children_of<'a>(all: &'a [Option<Arc<Cgroup>>], g: &'a Cgroup) -> impl Iterator<Item = &'a Arc<Cgroup>> {
        let is_child = |c: &&Arc<Cgroup>| c.online.load(Relaxed) && c.parent.as_ref().is_some_and(|p| p.id == g.id);
        all.iter().flatten().filter(is_child)
    }

    /// Takes out removed groups that nothing counts on any more, a few at a time.
    fn sweep() -> [Option<Arc<Cgroup>>; 16] {
        let mut gone = [const { None }; 16];
        GROUPS.with(|all| {
            let mut free = gone.iter_mut();
            for (id, place) in all.iter_mut().enumerate() {
                // Nobody can get a new reference: that takes one, or this lock and a group that is
                // online. And who gives back what it counted does not touch it afterwards.
                let over = place.as_ref().is_some_and(|g| {
                    !g.online.load(Relaxed) && g.own.load(Acquire) == 0 && Arc::strong_count(g) == 1
                });
                if over {
                    let Some(to) = free.next() else { break };
                    AT[id].store(null_mut(), Relaxed);
                    *to = place.take();
                }
            }
        });
        gone
    }

    /// The groups right below this one: readdir.
    pub fn children(g: &Cgroup) -> Vec<Arc<Cgroup>> {
        GROUPS.with(|all| children_of(all, g).cloned().collect())
    }

    /// Moves a process with all its threads: a write to `cgroup.procs`. What it has already stays
    /// with the old group. As on Linux, `pids.max` does not keep it out. ESRCH if it has died.
    pub fn attach(to: &Arc<Cgroup>, p: &Process) -> Res<()> {
        let entered = GROUPS.with(|_| {
            let online = to.online.load(Relaxed);
            to.procs.fetch_add(online as u64, Relaxed);
            online
        });
        if !entered {
            return Err(Errno::ENODEV);
        }
        let old = p.member.of.with(|m| {
            if !m.lives {
                return None;
            }
            to.chain().for_each(|g| {
                g.pids.fetch_add(m.tasks, Relaxed);
            });
            m.group.uncount(m.tasks, |g| &g.pids);
            p.member.id.store(to.id, Relaxed);
            Some(core::mem::replace(&mut m.group, to.clone()))
        });
        // Whoever has left is counted out last, or the group could be removed with it inside.
        old.as_ref().unwrap_or(to).procs.fetch_sub(1, Relaxed);
        old.map(drop).ok_or(Errno::ESRCH)
    }

    /// The living processes in this very group: `cgroup.procs`.
    pub fn procs(g: &Cgroup) -> Vec<u32> {
        proc::all().iter().filter(|p| !p.is_zombie() && p.member.id() == g.id).map(|p| p.pid).collect()
    }

    /// The way from the root, as in /proc/<pid>/cgroup behind the "0::".
    pub fn path(g: &Cgroup) -> String {
        let mut names: Vec<&str> = g.chain().map(|g| g.name.as_str()).collect();
        names.push("");
        names.reverse();
        if names.len() == 1 { String::from("/") } else { names.join("/") }
    }
}

#[allow(unused_imports, reason = "as above")]
pub use tree::{attach, children, create, path, procs, remove};

// --- files --------------------------------------------------------------------------------------

/// The files of the memory and pids controllers.
#[allow(dead_code, reason = "opened through the cgroup2 filesystem, docs/SWAP.md")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum File {
    MemoryCurrent,
    MemoryPeak,
    MemoryMax,
    MemoryHigh,
    MemoryStat,
    MemoryEvents,
    SwapCurrent,
    SwapMax,
    SwapEvents,
    PidsCurrent,
    PidsMax,
    PidsEvents,
}

/// Their names, and whether they can be written. The root has only `memory.stat`.
#[allow(dead_code, reason = "as above")]
pub const FILES: [(&str, File, bool); 12] = [
    ("memory.current", File::MemoryCurrent, false),
    ("memory.peak", File::MemoryPeak, false),
    ("memory.max", File::MemoryMax, true),
    ("memory.high", File::MemoryHigh, true),
    ("memory.stat", File::MemoryStat, false),
    ("memory.events", File::MemoryEvents, false),
    ("memory.swap.current", File::SwapCurrent, false),
    ("memory.swap.max", File::SwapMax, true),
    ("memory.swap.events", File::SwapEvents, false),
    ("pids.current", File::PidsCurrent, false),
    ("pids.max", File::PidsMax, true),
    ("pids.events", File::PidsEvents, false),
];

/// What a file says.
#[allow(dead_code, reason = "as above")]
pub fn read(g: &Cgroup, file: File) -> String {
    let number = |a: &AtomicU64| format!("{}\n", a.load(Relaxed));
    let limit = |a: &AtomicU64| match a.load(Relaxed) {
        MAX => String::from("max\n"),
        n => format!("{n}\n"),
    };
    match file {
        File::MemoryCurrent => number(&g.usage),
        File::MemoryPeak => number(&g.peak),
        File::MemoryMax => limit(&g.max),
        File::MemoryHigh => limit(&g.high),
        File::MemoryStat => stat(g),
        File::MemoryEvents => format!(
            "low 0\nhigh {}\nmax {}\noom {}\noom_kill {}\noom_group_kill 0\n",
            g.events(Event::High),
            g.events(Event::Max),
            g.events(Event::Oom),
            g.events(Event::OomKill)
        ),
        File::SwapCurrent => number(&g.swap),
        File::SwapMax => limit(&g.swap_max),
        File::SwapEvents => format!("high 0\nmax {}\nfail {}\n", g.events(Event::SwapMax), g.events(Event::SwapFail)),
        File::PidsCurrent => number(&g.pids),
        File::PidsMax => limit(&g.pids_max),
        File::PidsEvents => format!("max {}\n", g.events(Event::PidsMax)),
    }
}

/// Files that are only cached are not counted, so `file` is shared memory alone.
fn stat(g: &Cgroup) -> String {
    let of = |k| g.used_for(k);
    let (anon, shmem, tables, stacks) = (of(Kind::Anon), of(Kind::Shmem), of(Kind::PageTables), of(Kind::KernelStack));
    let (pipes, sock, slab) = (of(Kind::Pipe), of(Kind::Sock), of(Kind::Slab));
    let kernel = tables + stacks + pipes + slab;
    format!(
        "anon {anon}\nfile {shmem}\nkernel {kernel}\nkernel_stack {stacks}\npagetables {tables}\nsock {sock}\nshmem {shmem}\nslab {slab}\n"
    )
}

/// Writes to a file. EINVAL if it is none that can be written or the text makes no sense. A lower
/// `memory.max` is enforced before this returns, by swapping out and then by killing, so it may
/// sleep for long.
#[allow(dead_code, reason = "as above")]
pub fn write(g: &Cgroup, file: File, text: &str) -> Res<()> {
    if g.is_root() {
        return Err(Errno::EINVAL);
    }
    let text = text.trim();
    match file {
        File::MemoryMax => {
            g.max.store(bytes(text)?, Relaxed);
            g.squeeze(|g| &g.max, true);
        }
        File::MemoryHigh => {
            g.high.store(bytes(text)?, Relaxed);
            g.squeeze(|g| &g.high, false);
        }
        File::SwapMax => g.swap_max.store(bytes(text)?, Relaxed),
        File::PidsMax => {
            let n = if text == "max" { MAX } else { text.parse::<u32>().map_err(|_| Errno::EINVAL)? as u64 };
            if n != MAX && n > proc::PID_MAX as u64 {
                return Err(Errno::EINVAL);
            }
            g.pids_max.store(n, Relaxed);
        }
        _ => return Err(Errno::EINVAL),
    }
    Ok(())
}

/// "max" or a number of bytes, maybe with K, M, G or T behind it. Only whole pages count.
fn bytes(text: &str) -> Res<u64> {
    if text == "max" {
        return Ok(MAX);
    }
    let digits = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let shift = match &text[digits.len()..] {
        "" => 0,
        "K" | "k" => 10,
        "M" | "m" => 20,
        "G" | "g" => 30,
        "T" | "t" => 40,
        _ => return Err(Errno::EINVAL),
    };
    let n: u64 = digits.parse().map_err(|_| Errno::EINVAL)?;
    Ok(n.saturating_mul(1 << shift) & !(PAGE as u64 - 1))
}

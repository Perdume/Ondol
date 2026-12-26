//! Who may still have memory when there is little left.
//!
//! The small allocations of the kernel itself must not fail: that would be a panic. So everything
//! else stops earlier and leaves the rest to them. What can be answered with ENOMEM stops first,
//! then the pages of programs, which somebody has to be killed for, then system calls altogether.
//! The page cache stops last (see `vfs::disk`): writing it back is what makes its pages free.
//!
//! Above all of these a task in the background starts looking for memory (`reclaim`), so that with
//! some luck nobody has to wait. The floors are where luck has run out.

use crate::arch;
use crate::errno::{Errno, Res};
use crate::mm::PAGE;
use crate::mm::frame::{self, Frame};
use crate::mm::memcg::{self, Charge, Kind};
use crate::mm::reclaim;
use crate::mm::space::{Fault, Space, each_space};
use crate::{proc, sched};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

/// The least number of free frames at which something is still granted, in percent of all.
#[derive(Clone, Copy)]
enum Floor {
    /// New tasks and the contents of pipes.
    Refusable = 10,
    /// Pages of programs.
    Programs = MIN,
    /// Page tables, kernel stacks, and entering a system call.
    Critical = 4,
}

/// The background task begins below LOW and stops above HIGH. Below MIN programs have to wait.
const HIGH: isize = 20;
const LOW: isize = 14;
const MIN: isize = 8;
/// Beyond 512 MiB, more memory does not take more to keep things going.
const MOST: usize = 128 << 10;

fn percent(n: isize) -> usize {
    frame::total_pages().min(MOST) * n as usize / 100
}

impl Floor {
    fn has(self, frames: usize) -> bool {
        frame::free_at_least() > percent(self as isize) + frames
    }
}

/// High, low and min, in pages.
pub fn watermarks() -> (usize, usize, usize) {
    (percent(HIGH), percent(LOW), percent(MIN))
}

/// Little enough for the background task to begin.
pub fn is_low() -> bool {
    frame::free_at_least() < percent(LOW)
}

/// Enough for it to stop.
pub fn is_high() -> bool {
    frame::free_at_least() > percent(HIGH)
}

/// Big kernel buffers stop here. What is below is for small ones, which cannot be refused, and for
/// CPUs that looked at the same moment and all found just enough.
const LAST: usize = 256;
/// Pages to look for when somebody waits for them.
const AT_ONCE: usize = 128;
/// How long to wait for a killed process to be gone before looking for another one.
const PATIENCE_NS: u64 = 2_000_000_000;

/// A frame for user data, paid for by the group of the running process. Contents are whatever was
/// there before. An error means that the asking process has to go.
pub fn user_frame() -> Result<Frame, Fault> {
    let charge = memcg::page()?;
    loop {
        if is_low() {
            reclaim::wake();
        }
        if Floor::Programs.has(0)
            && let Some(f) = Frame::alloc()
        {
            charge.pin_to(&f);
            return Ok(f);
        }
        relieve(false)?;
    }
}

/// A zeroed frame for a file that is only in memory, paid for likewise. If there is none, the caller
/// does without.
pub fn shared_frame() -> Res<Frame> {
    make_room(1)?;
    let charge = Charge::now(PAGE, Kind::Shmem)?;
    let f = Frame::zeroed().ok_or(Errno::ENOMEM)?;
    charge.pin_to(&f);
    Ok(f)
}

/// The same as `user_frame` for something that would only be nice to have. Never sleeps.
pub fn spare_frame() -> Option<Frame> {
    if !has_room(64) {
        return None;
    }
    copy_frame()
}

/// The same for the copy of a page that a fork cannot share.
pub fn copy_frame() -> Option<Frame> {
    let charge = Charge::now(PAGE, Kind::Anon).ok()?;
    let f = Frame::alloc()?;
    charge.pin_to(&f);
    Some(f)
}

/// A zeroed frame for a kernel stack. Never sleeps.
pub fn kernel_frame() -> Option<Frame> {
    if Floor::Critical.has(0) { Frame::zeroed() } else { None }
}

/// The same for a page table, which the group of the running process pays for. If there is none,
/// `room_for_tables` may help.
pub fn table_frame() -> Option<Frame> {
    let charge = Charge::now(PAGE, Kind::PageTables).ok()?;
    let f = kernel_frame()?;
    charge.pin_to(&f);
    Some(f)
}

/// Sees to it that a program can have the page tables for one page. May sleep.
pub fn room_for_tables() -> Result<(), Fault> {
    memcg::make_way(3 * PAGE, false)?;
    relieve(false)
}

/// Whether there are `frames` for something that can be refused. Never sleeps.
pub fn has_room(frames: usize) -> bool {
    Floor::Refusable.has(frames)
}

/// Whether big buffers may still take `frames`.
pub fn is_left(frames: usize) -> bool {
    frame::free_at_least() > LAST + frames
}

/// Tries harder than `has_room`: may sleep, and may kill a process that hogs memory. The group of
/// the running process gets no more than its limit, however much there is.
pub fn make_room(frames: usize) -> Res<()> {
    if frames > 0 {
        memcg::make_way(frames * PAGE, true).map_err(Fault::errno)?;
    }
    if has_room(frames) { Ok(()) } else { relieve(true).map_err(Fault::errno) }
}

/// Room for many pages at once, without having to use up what others need.
pub fn is_plenty() -> bool {
    Floor::Refusable.has(4096)
}

/// Every system call may need a little kernel memory that it cannot do without. If even that is
/// about to run out, one process dies here, maybe this one, in which case the answer is false.
pub fn admit_syscall() -> bool {
    if Floor::Critical.has(0) || relieve(false).is_ok() {
        return true;
    }
    let me = sched::current().space();
    if proc::init_space().is_some_and(|i| Arc::ptr_eq(&i, &me)) {
        return true;
    }
    kill(&me, "Out of memory");
    false
}

/// Ends all processes that use this space, and has its memory taken away even before they have
/// ended. False if that has happened before.
pub fn kill(s: &Arc<Space>, why: &str) -> bool {
    let first = s.condemn(arch::now_ns());
    if first && let Some(p) = proc::oom_kill(s, why) {
        reclaim::reap(s, &p);
    }
    first
}

/// Somebody is busy finding memory for everybody.
static BUSY: AtomicBool = AtomicBool::new(false);

/// Gets memory back from somewhere: first from the page cache and the pages of programs that can be
/// swapped out, then from a process that has to die for it. An error means that the caller should
/// do without, or die itself.
///
/// The caller must not hold a lock of the file system. Who does, and is short of memory, calls
/// `reclaim::swap_out` and otherwise makes do with what he has (see `vfs::disk`).
///
/// The largest process goes, if it is large. If there are only small ones, no single one is to
/// blame, and what can be refused is refused. For what cannot, the youngest process pays: in a
/// crowd that keeps multiplying that is always one of the crowd.
pub fn relieve(refusable: bool) -> Result<(), Fault> {
    debug_assert!(!sched::has_fs_lock(), "looking for memory in the page cache with its lock held");
    let floor = if refusable { Floor::Refusable } else { Floor::Programs };
    let mut fruitless = false;
    loop {
        if floor.has(0) {
            return Ok(());
        }
        if proc::fatal_pending() {
            return Err(Fault::OOM);
        }
        // One at a time. A thousand processes that all write back the page cache, or that all
        // look for a victim, would keep the victim from getting anywhere. And the pages of all of
        // them would be swapped out before the first could go on.
        if BUSY.swap(true, Ordering::Acquire) {
            sched::rest_until(arch::now_ns() + 5_000_000);
            continue;
        }
        let r = if fruitless { sacrifice(refusable, floor) } else { Ok(reclaim::find_now(AT_ONCE)) };
        BUSY.store(false, Ordering::Release);
        fruitless = r? == 0;
    }
}

/// Kills somebody, or waits a little for somebody who was killed. An error if it should be the
/// caller, or nobody.
fn sacrifice(refusable: bool, floor: Floor) -> Result<usize, Fault> {
    let me = sched::current().space();
    let victim = choose(&me, refusable).filter(|v| !Arc::ptr_eq(v, &me));
    // Somebody who was dying when the caller looked at the memory may be gone by now. Then there
    // was nobody to wait for, but there is enough again, and nobody else has to go.
    if floor.has(0) {
        return Ok(1);
    }
    let victim = victim.ok_or(Fault::OOM)?;
    kill(&victim, "Out of memory");
    drop((victim, me)); // or its memory would never come back
    sched::rest_until(arch::now_ns() + 1_000_000);
    Ok(0)
}

/// Whom to wait for or to kill.
fn choose(me: &Arc<Space>, refusable: bool) -> Option<Arc<Space>> {
    let mut c = Candidates::new(frame::total_pages() as u64 / 64);
    each_space(|s| c.consider(s)); // they come in order of age
    if let Some(s) = c.dying.filter(|s| !Arc::ptr_eq(s, me)) {
        return Some(s);
    }
    c.biggest.map(|b| b.1).or(c.youngest.filter(|_| !refusable))
}

/// The same within a group that has reached its limit, where somebody is always to blame.
pub fn choose_in(group: u32) -> Option<Arc<Space>> {
    let mut c = Candidates::new(0);
    for p in proc::all() {
        if memcg::is_within(p.member.id(), group)
            && let Some(s) = p.space()
        {
            c.consider(s);
        }
    }
    c.dying.or(c.biggest.map(|b| b.1))
}

struct Candidates {
    init: Option<Arc<Space>>,
    now: u64,
    /// From this size on somebody is to blame.
    large: u64,
    biggest: Option<(u64, Arc<Space>)>,
    youngest: Option<Arc<Space>>,
    /// Has been killed a short while ago, and there may still be something to come.
    dying: Option<Arc<Space>>,
}

impl Candidates {
    fn new(large: u64) -> Candidates {
        let (init, now) = (proc::init_space(), arch::now_ns());
        Candidates { init, now, large, biggest: None, youngest: None, dying: None }
    }

    fn consider(&mut self, s: Arc<Space>) {
        if !s.is_in_use() || self.init.as_ref().is_some_and(|i| Arc::ptr_eq(i, &s)) {
            return;
        }
        match s.condemned() {
            Some(since) if self.now.saturating_sub(since) < PATIENCE_NS && !s.is_reaped() => self.dying = Some(s),
            Some(_) => {}
            None => {
                // What is swapped out counts, or a program could hide behind the disk.
                let size = s.all_pages();
                if size >= self.large && self.biggest.as_ref().is_none_or(|b| size > b.0) {
                    self.biggest = Some((size, s.clone()));
                }
                self.youngest = Some(s);
            }
        }
    }
}

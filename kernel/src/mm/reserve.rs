//! Who may still have memory when there is little left.
//!
//! The small allocations of the kernel itself must not fail: that would be a panic. So everything
//! else stops earlier and leaves the rest to them. What can be answered with ENOMEM stops first,
//! then the pages of programs, which somebody has to be killed for, then system calls altogether.
//! The page cache stops last (see `vfs::disk`): writing it back is what makes its pages free.

use crate::arch;
use crate::errno::Res;
use crate::mm::frame::{self, Frame};
use crate::mm::space::{Fault, Space, each_space};
use crate::{proc, sched, vfs};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

/// The least number of free frames at which something is still granted.
#[derive(Clone, Copy)]
enum Floor {
    /// New tasks and the contents of pipes: 12 MiB of 256.
    Refusable = 3,
    /// Pages of programs: 8 MiB.
    Programs = 2,
    /// Page tables, kernel stacks, and entering a system call: 4 MiB.
    Critical = 1,
}

impl Floor {
    fn has(self, frames: usize) -> bool {
        frame::free_at_least() > self as usize * (frame::total_pages() / 64).clamp(400, 1024) + frames
    }
}

/// Big kernel buffers stop here. What is below is for small ones, which cannot be refused, and for
/// CPUs that looked at the same moment and all found just enough.
const LAST: usize = 256;
/// How long to wait for a killed process to be gone before looking for another one.
const PATIENCE_NS: u64 = 2_000_000_000;

/// A frame for user data. Contents are whatever was there before. An error means that the asking
/// process has to go.
pub fn user_frame() -> Result<Frame, Fault> {
    loop {
        if Floor::Programs.has(0)
            && let Some(f) = Frame::alloc()
        {
            return Ok(f);
        }
        relieve(false)?;
    }
}

/// A zeroed frame for a page table or a kernel stack. Never sleeps.
pub fn kernel_frame() -> Option<Frame> {
    if Floor::Critical.has(0) { Frame::zeroed() } else { None }
}

/// Whether there are `frames` for something that can be refused. Never sleeps.
pub fn has_room(frames: usize) -> bool {
    Floor::Refusable.has(frames)
}

/// Whether big buffers may still take `frames`.
pub fn is_left(frames: usize) -> bool {
    frame::free_at_least() > LAST + frames
}

/// Tries harder than `has_room`: may sleep, and may kill a process that hogs memory.
pub fn make_room(frames: usize) -> Res<()> {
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
    if me.condemn(arch::now_ns()) {
        proc::oom_kill(&me);
    }
    false
}

/// Somebody is busy finding memory for everybody.
static BUSY: AtomicBool = AtomicBool::new(false);

/// Gets memory back from somewhere: first the page cache, then from a process that has to die for
/// it. An error means that the caller should do without, or die itself.
///
/// The largest process goes, if it is large. If there are only small ones, no single one is to
/// blame, and what can be refused is refused. For what cannot, the youngest process pays: in a
/// crowd that keeps multiplying that is always one of the crowd.
pub fn relieve(refusable: bool) -> Result<(), Fault> {
    let floor = if refusable { Floor::Refusable } else { Floor::Programs };
    let mut shrunk = false;
    loop {
        if floor.has(0) {
            return Ok(());
        }
        if proc::fatal_pending() {
            return Err(Fault::OOM);
        }
        // One at a time. A thousand processes that all write back the page cache, or that all
        // look for a victim, would keep the victim from getting anywhere.
        if BUSY.swap(true, Ordering::Acquire) {
            sched::rest_until(arch::now_ns() + 5_000_000);
            continue;
        }
        let r = if shrunk { sacrifice(refusable, floor) } else { Ok(vfs::shrink(512)) };
        BUSY.store(false, Ordering::Release);
        shrunk = r? == 0;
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
    if victim.condemn(arch::now_ns()) {
        proc::oom_kill(&victim);
    }
    drop((victim, me)); // or its memory would never come back
    sched::rest_until(arch::now_ns() + 1_000_000);
    Ok(0)
}

/// Whom to wait for or to kill.
fn choose(me: &Arc<Space>, refusable: bool) -> Option<Arc<Space>> {
    let init = proc::init_space();
    let large = frame::total_pages() as u64 / 64;
    let (mut biggest, mut youngest, mut dying) = (None::<(u64, Arc<Space>)>, None::<Arc<Space>>, None);
    let now = arch::now_ns();
    each_space(|s| {
        if !s.is_in_use() || init.as_ref().is_some_and(|i| Arc::ptr_eq(i, &s)) {
            return;
        }
        match s.condemned() {
            Some(since) if now - since < PATIENCE_NS => dying = Some(s),
            Some(_) => {}
            None => {
                let size = s.resident_pages();
                if size >= large && biggest.as_ref().is_none_or(|b| size > b.0) {
                    biggest = Some((size, s.clone()));
                }
                youngest = Some(s); // they come in order of age
            }
        }
    });
    if let Some(s) = dying.filter(|s| !Arc::ptr_eq(s, me)) {
        return Some(s);
    }
    biggest.map(|b| b.1).or(youngest.filter(|_| !refusable))
}

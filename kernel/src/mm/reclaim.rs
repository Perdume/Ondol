//! Getting memory back from programs that go on living: which pages go to the swap disk, and when.
//! docs/SWAP.md has the reasons; `swap` does the writing, `reserve` decides who has to wait and
//! who has to die if this is not enough.
//!
//! A clock hand goes over all frames. A page that has been used since the hand came by last stays
//! and loses the mark that says so; one that has not is swapped out. The hand finds the page tables
//! that have a frame through the note in it (`frame::Home`) and believes only what it sees there.
//!
//! Two rules keep this from waiting for itself. `InReclaim`: from looking for a page until the disk is
//! done with it, the heap is not asked for anything. `NoFs`: whoever holds a lock of the
//! file system may swap, but nothing is taken from the page cache for it, because that needs these
//! very locks.

use crate::arch;
use crate::errno::{Errno, Res};
use crate::mm::frame::{self, Glance, Home};
use crate::mm::memcg;
use crate::mm::reserve;
use crate::mm::space::{self, Evicted, Space};
use crate::mm::swap::{self, Writer};
use crate::proc::Process;
use crate::sched;
use crate::sync::{KCell, WaitQueue};
use crate::vfs;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::Ordering::{Relaxed, SeqCst};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};

/// Frames that the hand passes at a time, with interrupts kept out and nothing else going on.
const STEP: u32 = 128;
/// After so many steps others may run.
const BREATHER: usize = 8;
/// Pages that the background task gets back at a time.
const PORTION: usize = 64;
/// How long the background task leaves it be when there was nothing to get.
const PAUSE_NS: u64 = 1_000_000_000;
/// Spaces that can wait for the reaper at a time.
const DOOMED: usize = 8;

// --- the two rules ------------------------------------------------------------------------------

/// As long as this is there, the running task must not ask the heap for memory. It may sleep, for the flag
/// belongs to the task, and an interrupt that comes in between is not bound by it. The heap counts who
/// breaks the rule, in every build: `/proc/ondol/reclaim` shows it.
pub struct InReclaim(());

static ENTERED: AtomicU64 = AtomicU64::new(0);
/// Calls of `GlobalAlloc::alloc` and its sisters by a task under the rule, and those by interrupts that came
/// while such a task was running.
static ALLOCS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

impl InReclaim {
    fn enter() -> InReclaim {
        assert!(!sched::set_reclaiming(true), "swapping out in order to swap out");
        ENTERED.fetch_add(1, Relaxed);
        InReclaim(())
    }
}

impl Drop for InReclaim {
    fn drop(&mut self) {
        sched::set_reclaiming(false);
    }
}

/// Does something that is not bound by the rule, though it is done on the way: letting others run, waking
/// them, letting go of what may be the last of its kind. No lock may be held, and nothing be half done.
pub(super) fn outside<R>(f: impl FnOnce() -> R) -> R {
    let was = sched::set_reclaiming(false);
    let r = f();
    sched::set_reclaiming(was);
    r
}

/// From the heap, whenever it is asked for memory.
#[inline]
pub(super) fn on_alloc() {
    if sched::is_reclaiming() {
        note_alloc();
    }
}

#[cold]
#[inline(never)]
fn note_alloc() {
    ALLOCS[arch::in_interrupt() as usize].fetch_add(1, Relaxed);
}

/// A write to `/proc/ondol/reclaim`: `probe` breaks the rule once, to show that this is noticed.
pub fn command(text: &str) -> Res<()> {
    if text != "probe" {
        return Err(Errno::EINVAL);
    }
    let rule = InReclaim::enter();
    let b = core::hint::black_box(Box::new(0u64));
    outside(|| drop(b));
    drop(rule);
    Ok(())
}

/// For `/proc/ondol/reclaim`.
pub fn report() -> String {
    let (bytes, requests) = swap::set_aside();
    let (high, low, min) = reserve::watermarks();
    let [allocs, irq_allocs] = [0, 1].map(|i| ALLOCS[i].load(Relaxed));
    format!(
        "entered {}\nallocs {allocs}\nirq_allocs {irq_allocs}\npool_bytes {bytes}\npool_requests {requests}\n\
         wmark_high {high}\nwmark_low {low}\nwmark_min {min}\n",
        ENTERED.load(Relaxed)
    )
}

/// Comes with every lock of the file system that is held while sleeping. As long as there is one,
/// the page cache is left alone when memory has to be found.
pub struct NoFs(());

impl NoFs {
    pub fn enter() -> NoFs {
        sched::count_fs_lock();
        NoFs(())
    }
}

impl Drop for NoFs {
    fn drop(&mut self) {
        sched::uncount_fs_lock();
    }
}

// --- the clock ----------------------------------------------------------------------------------

/// The hands: one for everybody, one for groups that have reached their limit. The second must not
/// push the first, or a small group would age the pages of all others.
static HANDS: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];

/// Swaps out until about `want` frames are free that were not before, taking only from `group` and
/// those below it if one is given. Returns how many there are. Zero means that there is nothing
/// more to get this way: no disk, no room on it, or no page that may go. May sleep, for the disk;
/// may be called with locks of the file system held.
pub fn swap_out(want: usize, group: Option<u32>) -> usize {
    // Twice around: the first time may only find marks to clear.
    let mut left = 2 * frame::count() as usize + STEP as usize;
    let mut freed = 0;
    let _rule = InReclaim::enter();
    while freed < want && left > 0 {
        let mut writer = match Writer::new() {
            Some(w) => w,
            // Others are writing as much as can be under way. That ends soon, one way or another.
            None if swap::has_place() => {
                outside(|| sched::rest_until(arch::now_ns() + 1_000_000));
                continue;
            }
            None => break,
        };
        freed += gather(&mut writer, want - freed, group, &mut left);
        freed += writer.write();
    }
    freed
}

/// Fills `writer` with pages that nobody needs right now. Returns how many frames became free at
/// once. `left` is how many looks at a page are still allowed.
fn gather(writer: &mut Writer, want: usize, group: Option<u32>, left: &mut usize) -> usize {
    let mut freed = 0;
    let start = writer.room();
    let mut steps = 0;
    while freed + (start - writer.room()) < want && writer.room() > 0 && *left > 0 {
        let mut look = Look { last: None, visits: 0 };
        let end = frame::count();
        let hand = &HANDS[group.is_some() as usize];
        let old = hand.fetch_add(STEP, Relaxed);
        let from = old % end;
        for (i, pfn) in (0..STEP).zip((from..end).chain(0..from)) {
            if writer.room() == 0 {
                // The next one begins here, unless somebody has moved the hand meanwhile.
                let _ = hand.compare_exchange(old.wrapping_add(STEP), old.wrapping_add(i), Relaxed, Relaxed);
                break;
            }
            if let Some(g) = frame::glance(pfn)
                && group.is_none_or(|top| memcg::is_within(g.bill & 0xffff, top))
                && !swap::is_busy(g.slot)
            {
                freed += look.at(pfn, &g, writer);
            }
        }
        *left = left.saturating_sub(STEP as usize + look.visits);
        outside(|| drop(look));
        steps += 1;
        if steps % BREATHER == 0 {
            outside(sched::breathe);
        }
    }
    freed
}

/// One step of the hand.
struct Look {
    /// The space that was asked last. Pages that lie together often belong together.
    last: Option<(u32, Arc<Space>)>,
    /// Page tables looked into.
    visits: usize,
}

impl Look {
    /// Swaps the page out if it can go. Returns how many frames became free at once.
    fn at(&mut self, pfn: u32, g: &Glance, writer: &mut Writer) -> usize {
        // Most pages belong to one space alone, which is noted.
        if let Some(s) = self.owner(g.home.family, g.owner) {
            self.visits += 1;
            match s.evict(g.home.va, pfn, writer) {
                Evicted::Away(freed) => return freed,
                Evicted::Stays => return 0,
                Evicted::Shared | Evicted::Elsewhere => {}
            }
        }
        // First ask all who may share it, for if one of them needs it, it stays. The others are asked all
        // the same: or else it would take as many rounds as there are sharers to clear their marks.
        let (mut mapped, mut used) = (false, false);
        self.family(g.home, |s| {
            let look = s.look_at(g.home.va, pfn);
            mapped |= look.is_some();
            used |= look == Some(true);
            true
        });
        if used {
            return 0;
        }
        let mut slot = swap::slot_in(g.slot).filter(|_| !mapped);
        // Then take it from one after the other. In between it is in the swap cache, where those
        // who have lost it already find it again.
        let gone = self.family(g.home, |s| s.put_away(g.home.va, pfn, &mut slot));
        match slot {
            // Those who hold it without mapping it, like a system call that reads it, or that we do
            // not find, show in the count, and then it stays in memory.
            Some(slot) if gone => writer.finish_off(slot),
            _ => 0,
        }
    }

    fn owner(&mut self, family: u32, owner: u32) -> Option<Arc<Space>> {
        if let Some((id, s)) = &self.last
            && *id == owner
        {
            return Some(s.clone());
        }
        let found = space::member(family, owner)?;
        let old = self.last.replace((owner, found.clone()));
        outside(|| drop(old));
        Some(found)
    }

    /// Calls `f` for every space of the family until it says no. False if it has.
    fn family(&mut self, home: Home, mut f: impl FnMut(&Space) -> bool) -> bool {
        let mut after = 0;
        while let Some((id, s)) = space::kin(home.family, after) {
            after = id;
            self.visits += 1;
            let Some(s) = s else { continue };
            let more = f(&s);
            outside(|| drop(s));
            if !more {
                return false;
            }
        }
        true
    }
}

// --- in the background --------------------------------------------------------------------------

static NEEDED: AtomicBool = AtomicBool::new(false);
static WAKE: WaitQueue = WaitQueue::new();
/// Until when it is no use trying again.
static PAUSE_UNTIL: AtomicU64 = AtomicU64::new(0);

/// Somebody has seen that memory is getting short. Costs next to nothing if that is known.
pub fn wake() {
    if !NEEDED.load(Relaxed) && arch::now_ns() >= PAUSE_UNTIL.load(Relaxed) && !NEEDED.swap(true, SeqCst) {
        WAKE.wake_all();
    }
}

/// Frames that were found in the background, and by those who had to wait for them.
static STOLEN: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// The same numbers for /proc/vmstat.
pub fn stolen() -> [u64; 2] {
    [0, 1].map(|i| STOLEN[i].load(Relaxed))
}

/// `find` for somebody who has to wait, for the disks too if they get anywhere.
pub fn find_now(want: usize) -> usize {
    let n = match find(want) {
        0 if vfs::wait_for_home() => shrink(want),
        n => n,
    };
    STOLEN[1].fetch_add(n as u64, Relaxed);
    n
}

/// Keeps so much free that programs seldom have to wait for it.
fn background() -> ! {
    loop {
        let _ = WAKE.wait_int(None, || NEEDED.load(SeqCst).then_some(()));
        while !reserve::is_high() {
            let n = find(PORTION);
            STOLEN[0].fetch_add(n as u64, Relaxed);
            if n == 0 {
                PAUSE_UNTIL.store(arch::now_ns() + PAUSE_NS, Relaxed);
                break;
            }
            sched::breathe();
        }
        NEEDED.store(false, SeqCst);
    }
}

/// Finds about `want` frames in the page cache or among the pages of programs. Must not be called
/// with a lock of the file system held.
fn find(want: usize) -> usize {
    // A program that reads a large file once must not push out what others work with. So the cache
    // has to give first, down to what a file system needs to run well.
    let cache_first = !swap::has_place() || vfs::cached_pages() > frame::total_pages() / 32;
    if cache_first {
        let n = shrink(want);
        if n > 0 {
            return n;
        }
    }
    match swap_out(want, None) {
        0 if !cache_first => shrink(want),
        n => n,
    }
}

/// From the page cache, with pages that programs have mapped but do not use if need be.
fn shrink(want: usize) -> usize {
    match vfs::shrink(want) {
        0 if space::shed_files(want) > 0 => vfs::shrink(want),
        n => n,
    }
}

/// The timer interrupt of the first processor.
pub fn tick(now: u64) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    if now < NEXT.load(Relaxed) {
        return;
    }
    NEXT.store(now + 1_000_000_000, Relaxed);
    swap::tick();
    if reserve::is_low() {
        wake();
    }
}

// --- the reaper ---------------------------------------------------------------------------------

/// Spaces whose processes have been killed for their memory, and one of these.
static DYING: KCell<[Option<(Arc<Space>, Arc<Process>)>; DOOMED]> = KCell::new([const { None }; DOOMED]);
static REAP: WaitQueue = WaitQueue::new();

/// Has the memory of a killed process taken away soon, even if the process cannot end because it
/// waits for something that waits for memory. If too many are in line already, this one has to end
/// by itself.
pub fn reap(s: &Arc<Space>, p: &Arc<Process>) {
    let added = DYING.with(|d| d.iter_mut().find(|d| d.is_none()).map(|d| *d = Some((s.clone(), p.clone()))));
    if added.is_some() {
        REAP.wake_all();
    }
}

fn reaper() -> ! {
    // Before all others: they have no memory until this is done.
    sched::hurry(&sched::current());
    loop {
        let next = || DYING.with(|d| d.iter_mut().find_map(Option::take));
        if let Ok((s, p)) = REAP.wait_int(None, next) {
            s.reap();
            kprintln!("oom_reaper: reaped process {} ({})", p.pid, String::from_utf8_lossy(&p.comm()));
        }
    }
}

/// Starts the two tasks, and sets aside what swapping takes.
pub fn init() {
    swap::init();
    sched::spawn_kernel(background);
    sched::spawn_kernel(reaper);
}

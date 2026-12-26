//! How threads and processes end, and how parents hear about it.

use alloc::sync::Arc;
use alloc::vec::Vec;

use core::sync::atomic::Ordering::{Relaxed, SeqCst};

use super::signal::{self, SIGCHLD, SIGCONT, SIGHUP, SigInfo};
use super::{Process, STAYS, STOPPED, TREE, Times, Tree, ZOMBIE, futex, init_process};
use crate::arch;
use crate::errno::{Errno, Res};
use crate::mm::space::Space;
use crate::sched::{self, Task};
use crate::vfs::{self, FdTable};
use crate::tty;

// si_code of SIGCHLD.
const CLD_EXITED: i32 = 1;
const CLD_KILLED: i32 = 2;
const CLD_STOPPED: i32 = 5;
const CLD_CONTINUED: i32 = 6;

/// `exit`: the running thread ends when it is about to return to user mode.
pub fn exit_one(code: i32) {
    sched::current().th().exiting.store((code & 0xff) << 8, SeqCst);
}

/// `exit_group`: the same for all threads of the process.
pub fn exit_group(code: i32) {
    sched::current().proc().die((code & 0xff) << 8);
}

/// Takes the running thread apart. The caller must own nothing: this never returns.
pub(super) fn finish() -> ! {
    leave_process();
    sched::exit_current()
}

fn leave_process() {
    let me = sched::current();
    let (p, th) = (me.proc().clone(), me.th());

    // The memory is gone before anybody hears of the end, so whoever waits for this process
    // finds it free again.
    change_space(&me, Space::kernel());

    let (last, stopped) = TREE.with(|t| {
        // Together, so that nobody finds the thread by its number and then misses it here.
        t.tids.remove(&me.tid());
        p.sig.with(|s| {
            let (user, system) = me.times();
            s.past_times.user += user;
            s.past_times.system += system;
            s.threads.retain(|t| !Arc::ptr_eq(t, &me));
            let last = s.threads.is_empty();
            if last {
                // The status is that of the last thread, not of the first (Linux since 5.19).
                // Changes nothing if the process was dying already.
                s.die(&p, Some(th.exiting.load(SeqCst)).filter(|s| *s != STAYS).unwrap_or(0));
            } else {
                s.retarget(&p, u64::MAX);
            }
            (last, s.stop_completed())
        })
    });
    if last {
        end_process(&p);
    } else {
        p.member.drop_task();
        p.thread_gone.wake_all();
        if let Some(sig) = stopped {
            announce_stop(&p, sig);
        }
    }
}

/// Leaves the old address space for another one: the last word to threads that share it, then the
/// switch, then the parent of a `vfork` may have it back.
pub(super) fn change_space(me: &Arc<Task>, new: Arc<Space>) {
    let th = me.th();
    me.proc().note_rss();
    let old = me.space();
    let word = th.clear_tid.swap(0, Relaxed);
    // Nobody can be waiting for the word if nobody shares it.
    if word != 0 && old.users() > 1 {
        let _ = old.put(word, &0u32);
        let _ = futex::wake(&old, word, false, 1, u32::MAX);
    }
    new.enter();
    sched::set_space(new);
    old.leave();
    drop(old);
    let gate = th.vfork.take();
    if let Some(gate) = gate {
        gate.open();
    }
}

fn end_process(p: &Arc<Process>) {
    let status = p.status.load(SeqCst);
    if p.pid == 1 {
        init_ended(status);
    }

    p.stop_timers();
    // Closing files may wake others and take long; the process still counts as alive.
    let files = p.files.replace(FdTable::new());
    files.leave();
    drop(files);
    let init_fs = init_process().expect("PID 1 is gone").fs.with(|f| f.clone());
    let fs = p.fs.replace(init_fs);
    drop(fs);
    let exe = p.exe.take();
    drop(exe);
    if p.is_session_leader() {
        tty::session_ended(p.sid());
    }

    if p.is_init() {
        end_namespace(p);
    }

    // The step from living to dead, as one for everybody else.
    let mut continued = Vec::new();
    let mut gone = Vec::new();
    let (up, init) = TREE.with(|t| {
        let init = reaper(t, p);
        // Groups that this process kept from being orphans: its own and those of its children.
        let mut groups = Vec::new();
        if p.parent_in(t).is_some_and(|up| up.pgid() != p.pgid() && up.sid() == p.sid()) {
            groups.push(p.pgid());
        }
        let children = core::mem::take(&mut p.family.get_mut(t).children);
        for c in &children {
            if c.sid() == p.sid() && c.pgid() != p.pgid() && !groups.contains(&c.pgid()) {
                groups.push(c.pgid());
            }
        }
        p.flags.fetch_or(ZOMBIE, SeqCst);
        p.member.retire();
        for c in children {
            c.family.get_mut(t).parent = Arc::downgrade(&init);
            c.exit_signal.store(SIGCHLD, Relaxed);
            let last = c.death_signal.load(Relaxed);
            if last != 0 && !c.is_zombie() {
                let _ = signal::generate(&c, None, SigInfo::kernel(last));
            }
            init.family.get_mut(t).children.push(c.clone());
            if c.is_zombie() {
                announce_end(t, &c, &mut gone);
            }
        }
        for g in groups {
            if t.is_orphaned(g) && t.group(g).any(|m| m.has(STOPPED)) {
                for m in t.group(g) {
                    // Linux 6.18 hangs up only those that are stopped, though it wakes all.
                    if m.has(STOPPED) {
                        let _ = signal::generate(m, None, SigInfo::kernel(SIGHUP));
                    }
                    if signal::generate(m, None, SigInfo::kernel(SIGCONT)) == Ok(true) {
                        continued.push(m.clone());
                    }
                }
            }
        }
        (announce_end(t, p, &mut gone), init)
    });
    continued.iter().for_each(announce_continue);
    init.child_news.wake_all();
    if let Some(up) = up {
        up.child_news.wake_all();
    }
    sched::POLL.wake_all(); // for pidfds
}

/// Who takes care of the children that this process leaves behind: the first one of its PID namespace.
fn reaper(t: &Tree, p: &Process) -> Arc<Process> {
    let init = p.id.ns.init_ids().filter_map(|id| t.pids.get(&id)).find(|i| i.pid != p.pid && !i.is_zombie());
    init.expect("PID 1 is gone").clone()
}

/// Nobody in a PID namespace outlives its first process, and that sees them all off before it goes itself.
fn end_namespace(p: &Arc<Process>) {
    let ns = &p.id.ns;
    ns.close();
    p.child_news.wait(|| {
        let mut gone = Vec::new();
        let others = TREE.with(|t| {
            let mut others = 0;
            for m in t.pids.values().filter(|m| !Arc::ptr_eq(m, p) && !m.is_zombie() && ns.sees(m)) {
                m.die(signal::SIGKILL as i32);
                others += 1;
            }
            let dead: Vec<_> = p.family.get(t).children.iter().filter(|c| c.is_zombie()).cloned().collect();
            gone.extend(dead.iter().filter_map(|c| bury(t, p, c)));
            others
        });
        (others == 0).then_some(())
    });
}

/// Tells the parent, or makes the zombie vanish if the parent does not want to know. Whom to wake
/// is the answer; what has vanished goes to `gone`, to be let go of without the tree.
fn announce_end(t: &mut Tree, p: &Arc<Process>, gone: &mut Vec<Arc<Process>>) -> Option<Arc<Process>> {
    let up = p.parent_in(t)?;
    let sig = p.exit_signal.load(Relaxed);
    let act = up.action(SIGCHLD);
    // Ignored on purpose, SIGCHLD is not even left pending for a parent that blocks it.
    if sig != 0 && !(sig == SIGCHLD && act.handler == signal::SIG_IGN) {
        let (code, value) = describe(p.status.load(SeqCst));
        let _ = signal::generate(&up, None, child_info(p, sig, code, value));
    }
    if sig == SIGCHLD && act.discards_children() {
        gone.extend(bury(t, &up, p));
    }
    Some(up)
}

pub(super) fn announce_stop(p: &Arc<Process>, sig: u32) {
    announce_change(p, CLD_STOPPED, sig);
}

pub(super) fn announce_continue(p: &Arc<Process>) {
    announce_change(p, CLD_CONTINUED, SIGCONT);
}

/// A stop or continue: parents that asked not to be told get no signal, but `wait` still sees it.
fn announce_change(p: &Arc<Process>, code: i32, value: u32) {
    let up = TREE.with(|t| {
        let up = p.parent_in(t)?;
        let act = up.action(SIGCHLD);
        if act.handler != signal::SIG_IGN && act.flags & signal::SA_NOCLDSTOP == 0 {
            let _ = signal::generate(&up, None, child_info(p, SIGCHLD, code, value as i32));
        }
        Some(up)
    });
    if let Some(up) = up {
        up.child_news.wake_all();
    }
}

fn child_info(p: &Process, sig: u32, code: i32, value: i32) -> SigInfo {
    let t = p.times();
    SigInfo::child(sig, code, p.pid, p.uid(), value, t.user / 10_000_000, t.system / 10_000_000)
}

/// Splits a wait status of a dead process into si_code and si_status.
fn describe(status: i32) -> (i32, i32) {
    if status & 0x7f == 0 { (CLD_EXITED, status >> 8 & 0xff) } else { (CLD_KILLED, status & 0x7f) }
}

/// Removes a zombie for good. Its number may be used again.
fn bury(t: &mut Tree, parent: &Process, p: &Arc<Process>) -> Option<Arc<Process>> {
    parent.family.get_mut(t).children.retain(|c| !Arc::ptr_eq(c, p));
    t.pids.remove(&p.pid)
}

fn init_ended(status: i32) -> ! {
    vfs::shutdown();
    if status != 0 {
        let (_, value) = describe(status);
        let how = if status & 0x7f == 0 { "exited with code" } else { "was killed by signal" };
        panic!("init {how} {value}");
    }
    arch::power_off()
}

// --- waiting --------------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub enum Selector {
    Any,
    Pid(u32),
    Group(u32),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Ended,
    Stopped,
    Continued,
}

pub const WNOHANG: u32 = 1;
pub const WUNTRACED: u32 = 2;
pub const WEXITED: u32 = 4;
pub const WCONTINUED: u32 = 8;
pub const WNOWAIT: u32 = 0x0100_0000;
pub const WNOTHREAD: u32 = 0x2000_0000;
pub const WALL: u32 = 0x4000_0000;
pub const WCLONE: u32 = 0x8000_0000;

/// News about one child.
pub struct Waited {
    /// What the parent calls it. Once the child is buried nobody can tell any more.
    pub pid: u32,
    pub uid: u32,
    pub event: Event,
    /// As `wait4` encodes it.
    pub status: i32,
    pub times: Times,
    pub max_rss_kib: u64,
}

impl Waited {
    /// si_code and si_status for `waitid`.
    pub fn describe(&self) -> (i32, i32) {
        match self.event {
            Event::Ended => describe(self.status),
            Event::Stopped => (CLD_STOPPED, self.status >> 8),
            Event::Continued => (CLD_CONTINUED, SIGCONT as i32),
        }
    }
}

/// Waits for a child to end or, if asked, to stop or continue. `None` only with WNOHANG.
pub fn wait(who: Selector, flags: u32) -> Res<Option<Waited>> {
    let me = super::current();
    let mut look = || TREE.with(|t| scan(t, &me, who, flags)).transpose();
    let found = match me.child_news.wait_int(None, &mut look) {
        Ok(found) => found,
        // It is always the look after the last wake-up that counts, so a signal that is the
        // SIGCHLD of the very child we wait for has not kept us from seeing it.
        Err(_) => return Err(Errno::ERESTARTSYS),
    };
    let (news, buried) = found?;
    drop(buried);
    Ok(news)
}

/// What there is to tell about the children, and one that need not be kept any longer. `Ok(None)`
/// if there is nothing yet.
type Found = (Option<Waited>, Option<Arc<Process>>);

fn scan(t: &mut Tree, me: &Arc<Process>, who: Selector, flags: u32) -> Res<Option<Found>> {
    let mut candidates = false;
    let mut found = None;
    for c in &me.family.get(t).children {
        let selected = match who {
            Selector::Any => true,
            Selector::Pid(pid) => c.pid == pid,
            Selector::Group(g) => c.pgid() == g,
        };
        // Children that announce themselves with another signal than SIGCHLD are "clones".
        let clone = c.exit_signal.load(Relaxed) != SIGCHLD;
        if !selected || (flags & WALL == 0 && clone != (flags & WCLONE != 0)) {
            continue;
        }
        candidates = true;
        if let Some(w) = news_of(me, c, flags) {
            found = Some((w, c.clone()));
            break;
        }
    }
    let Some((news, c)) = found else {
        return match candidates {
            false => Err(Errno::ECHILD),
            true => Ok((flags & WNOHANG != 0).then_some((None, None))),
        };
    };
    if news.event != Event::Ended || flags & WNOWAIT != 0 {
        return Ok(Some((Some(news), None)));
    }
    me.sig.with(|s| {
        s.past_times.children_user += news.times.user + news.times.children_user;
        s.past_times.children_system += news.times.system + news.times.children_system;
    });
    me.peak_rss[1].fetch_max(news.max_rss_kib / 4, Relaxed);
    bury(t, me, &c);
    Ok(Some((Some(news), Some(c))))
}

fn news_of(me: &Process, c: &Process, flags: u32) -> Option<Waited> {
    let keep = flags & WNOWAIT != 0;
    let (event, status) = if c.is_zombie() {
        if flags & WEXITED == 0 {
            return None;
        }
        (Event::Ended, c.status.load(SeqCst))
    } else {
        c.sig.with(|s| {
            if let Some(sig) = s.stop_news.filter(|_| flags & WUNTRACED != 0) {
                if !keep {
                    s.stop_news = None;
                }
                Some((Event::Stopped, (sig as i32) << 8 | 0x7f))
            } else if s.continue_news && flags & WCONTINUED != 0 {
                s.continue_news = keep;
                Some((Event::Continued, 0xffff))
            } else {
                None
            }
        })?
    };
    let max_rss_kib = c.peak_rss.iter().map(|p| p.load(Relaxed) * 4).max().unwrap_or(0);
    Some(Waited { pid: me.id.ns.number_of(c.pid), uid: c.uid(), event, status, times: c.times(), max_rss_kib })
}

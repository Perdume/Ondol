//! `clone` and its two older sisters, `fork` and `vfork`.

use alloc::sync::Arc;
use core::sync::atomic::AtomicBool;
use core::sync::atomic::Ordering::{Relaxed, SeqCst};

use super::ns::{self, Pid, Spaces};
use super::signal::{self, SigAction};
use super::{Process, TREE, Thread, rest_until};
use crate::arch::TrapFrame;
use crate::errno::{Errno, Res};
use crate::mm::memcg::Charge;
use crate::mm::reserve;
use crate::sched::{self, Task};
use crate::sync::{KCell, WaitQueue};
use crate::vfs::FsCtx;

const CLONE_VM: u64 = 0x100;
const CLONE_FS: u64 = 0x200;
const CLONE_FILES: u64 = 0x400;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_PIDFD: u64 = 0x1000;
pub const CLONE_VFORK: u64 = 0x4000;
const CLONE_PARENT: u64 = 0x8000;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;
const CLONE_NEWNS: u64 = 0x2_0000;
const CLONE_NEWPID: u64 = 0x2000_0000;
/// Cgroup, IPC and user namespaces, which do not exist here.
const CLONE_NEW_OTHER: u64 = 0x1800_0000;
/// Those that do. Only root may make one.
const NAMESPACES: u64 = CLONE_NEWNS | ns::KINDS;

/// About what a task takes at most: its stack, a copy of the descriptor table and small things.
const TASK_PAGES: usize = 32;

pub const VFORK_FLAGS: u64 = CLONE_VM | CLONE_VFORK | signal::SIGCHLD as u64;

/// Where the parent of a `vfork` waits until the child has left its address space.
pub struct Gate {
    open: AtomicBool,
    queue: WaitQueue,
}

impl Gate {
    pub fn open(&self) {
        self.open.store(true, SeqCst);
        self.queue.wake_all();
    }
}

/// Creates a process or thread that continues from `tf` with result 0. Returns its number.
pub fn clone(tf: &TrapFrame, flags: u64, stack: u64, parent_tid: u64, child_tid: u64, tls: u64) -> Res<u32> {
    let exit_signal = (flags & 0xff) as u32;
    let needs = |flag, other| flags & flag != 0 && flags & other == 0;
    if needs(CLONE_THREAD, CLONE_SIGHAND)
        || needs(CLONE_SIGHAND, CLONE_VM)
        || flags & (CLONE_NEW_OTHER | CLONE_PIDFD) != 0
        || flags & CLONE_NEWNS != 0 && flags & CLONE_FS != 0
        || flags & CLONE_NEWPID != 0 && flags & CLONE_PARENT != 0
        || flags & NAMESPACES != 0 && flags & CLONE_THREAD != 0
        || exit_signal > 64
    {
        return Err(Errno::EINVAL);
    }
    let thread = flags & CLONE_THREAD != 0;
    let me = sched::current();
    let parent = me.proc();
    let spaces = parent.spaces();
    // Nobody can have a brother of PID 1, or a thread in another namespace.
    if flags & CLONE_PARENT != 0 && parent.is_init()
        || thread && !Arc::ptr_eq(&spaces.pid_for_children, &parent.id.ns)
    {
        return Err(Errno::EINVAL);
    }
    if flags & CLONE_SETTLS != 0 && tls >= crate::mm::space::USER_END
        || flags & NAMESPACES != 0 && parent.cred().euid != 0
    {
        return Err(Errno::EPERM);
    }

    // Everything that can fail or sleep comes first; the tables change at the very end.
    let group_signals = parent.group_signals.load(SeqCst);
    // One that came before may not have been dealt with: the program ran on another CPU and got
    // here before the interrupt did.
    if signal::signal_pending() {
        return Err(signal::ERESTARTNOINTR);
    }
    reserve::make_room(TASK_PAGES)?;
    let spaces = spaces.renewed(flags)?;
    let id = Pid::new(&spaces.pid_for_children)?;
    let space = if flags & CLONE_VM != 0 { me.space() } else { me.space().fork()? };
    if flags & CLONE_CHILD_SETTID != 0 {
        // As on Linux, a bad pointer is the program's problem and no reason to fail.
        let _ = space.put(child_tid, &id.own());
    }

    let th = Thread::new(id.clone(), me.th().blocked());
    if flags & (CLONE_VM | CLONE_VFORK) != CLONE_VM {
        th.altstack.set(me.th().altstack.get());
    }
    if flags & CLONE_CHILD_CLEARTID != 0 {
        th.set_clear_tid(child_tid);
    }
    let gate = (flags & CLONE_VFORK != 0).then(|| Arc::new(Gate { open: AtomicBool::new(false), queue: WaitQueue::new() }));
    drop(th.vfork.replace(gate.clone()));

    let child = if thread { parent.clone() } else { Arc::new(copy_process(parent, id.clone(), spaces, flags)?) };
    let another = if thread { Some(parent.member.add_task()?) } else { None };
    let mut regs = tf.clone();
    regs.rax = 0;
    regs.orig_rax = u64::MAX;
    if stack != 0 {
        regs.rsp = stack;
    }
    let fs_base = if flags & CLONE_SETTLS != 0 { tls } else { me.fs_base() };
    let join = |task: &Arc<Task>| TREE.with(|t| {
        // A signal for the whole group must not miss a child that is about to join it: deal with
        // the signal first, then fork again.
        if parent.group_signals.load(SeqCst) != group_signals {
            return Err(signal::ERESTARTNOINTR);
        }
        // Another thread may have taken one off the list before we looked, and be about to obey it.
        // It does both under this lock.
        if parent.sig.with(|_| parent.is_dying()) {
            return Err(signal::ERESTARTNOINTR);
        }
        // Whoever has closed it looks for those that are left with this lock.
        if id.ns.is_closed() {
            return Err(Errno::ENOMEM);
        }
        child.sig.with(|s| {
            // Who ends all threads of a process has not seen this one. We end, too, so it does
            // not matter that there is none.
            if thread && signal::is_doomed(&me) {
                return Err(signal::ERESTARTNOINTR);
            }
            s.threads.push(task.clone());
            Ok(())
        })?;
        t.tids.insert(id.id(), task.clone());
        if !thread {
            let up = match flags & CLONE_PARENT {
                0 => parent.clone(),
                _ => parent.parent_in(t).unwrap_or(parent.clone()),
            };
            let (group, session) = {
                let f = parent.family.get(t);
                (f.group.clone(), f.session.clone())
            };
            let f = child.family.get_mut(t);
            (f.parent, f.group, f.session) = (Arc::downgrade(&up), group, session);
            up.family.get_mut(t).children.push(child.clone());
            // Read again, for they may have changed since `copy_process`.
            child.pgid.store(parent.pgid(), Relaxed);
            child.sid.store(parent.sid(), Relaxed);
            t.pids.insert(id.id(), child.clone());
        }
        space.enter();
        Ok(())
    });
    let made = sched::new_task(id.id(), child.clone(), th, space.clone(), &regs, fs_base, &sched::fpu())
        .and_then(|task| join(&task).map(|()| task));
    if made.is_err() && !thread {
        child.files.with(|f| f.clone()).leave();
    }
    let task = made?;
    if let Some(t) = another {
        t.keep();
    }
    let number = parent.id.ns.number_of(id.id());
    // Before the child can run: it may share this memory and count on finding the number there.
    if flags & CLONE_PARENT_SETTID != 0 {
        let _ = me.space().put(parent_tid, &number);
    }
    sched::start(&task);
    if let Some(gate) = gate {
        rest_until(&gate.queue, || gate.open.load(SeqCst));
    }
    Ok(number)
}

/// `unshare`: from now on the caller has for itself what it has shared so far.
///
/// Threads always share their directories and descriptors here, so a process with several of them cannot do
/// this: the others would notice.
pub fn unshare(flags: u64) -> Res<()> {
    const KNOWN: u64 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | NAMESPACES;
    let p = super::current();
    if flags & !KNOWN != 0 || flags != 0 && p.sig.with(|s| s.threads.len()) > 1 {
        return Err(Errno::EINVAL);
    }
    if flags & (CLONE_VM | CLONE_SIGHAND) != 0 && sched::current().space().users() > 1 {
        return Err(Errno::EINVAL);
    }
    if flags & NAMESPACES != 0 && p.cred().euid != 0 {
        return Err(Errno::EPERM);
    }
    let spaces = p.spaces().renewed(flags)?;
    let files = p.files.with(|f| f.clone());
    let own = if flags & CLONE_FILES != 0 && files.is_shared() { Some(files.clone_for_fork()?) } else { None };
    if flags & (CLONE_FS | CLONE_NEWNS) != 0 {
        let ctx = p.fs.with(|f| f.clone()).with(|c| c.clone());
        let ctx = if flags & CLONE_NEWNS != 0 { ctx.with_own_mounts()? } else { ctx };
        drop(p.fs.replace(Arc::new(KCell::new(ctx))));
    }
    drop(p.spaces.replace(spaces));
    if let Some(own) = own {
        p.files.replace(own).leave();
    }
    Ok(())
}

fn copy_process(parent: &Arc<Process>, id: Arc<Pid>, spaces: Spaces, flags: u64) -> Res<Process> {
    // With its directories, its signal handlers and its number.
    let paid = Charge::object::<Process>(size_of::<KCell<FsCtx>>() + size_of::<[SigAction; 64]>() + 256)?;
    let member = parent.member.inherit()?;
    let files = if flags & CLONE_FILES != 0 {
        parent.files.with(|f| {
            f.enter();
            f.clone()
        })
    } else {
        parent.files.with(|f| f.clone()).clone_for_fork()?
    };
    let fs = parent.fs.with(|f| f.clone());
    let fs = match flags & (CLONE_FS | CLONE_NEWNS) {
        CLONE_FS => fs,
        CLONE_NEWNS => Arc::new(KCell::new(fs.with(|c| c.clone()).with_own_mounts()?)),
        _ => Arc::new(KCell::new(fs.with(|c| c.clone()))),
    };
    let acts = parent.sig.with(|s| s.acts.clone());
    let acts = if flags & CLONE_SIGHAND != 0 { acts } else { Arc::new(KCell::new(acts.get())) };
    let p = Process::new(id, Arc::downgrade(parent), files, fs, spaces, acts, parent.cred(), member, paid);
    p.no_tty.store(parent.no_tty.load(Relaxed), Relaxed);
    p.oom_adj.store(parent.oom_adj.load(Relaxed), Relaxed);
    p.exit_signal.store((flags & 0xff) as u32, Relaxed);
    p.no_new_rights.store(parent.no_new_rights.load(Relaxed), Relaxed);
    // Always first out and then in, so that the locks of two processes are not held together.
    p.rlimits.set(parent.rlimits.get());
    p.comm.set(parent.comm.get());
    let exe = parent.exe.with(|e| e.clone());
    drop(p.exe.replace(exe));
    Ok(p)
}

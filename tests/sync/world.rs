// What the kernel's files need around them, for the programs that `include!` this: every thread
// plays a CPU with one task on it.

#[path = "../../kernel/src/sync.rs"]
mod sync;

#[path = "../../kernel/src/errno.rs"]
mod errno;

#[path = "../../kernel/src/alarm.rs"]
mod alarm;

mod arch {
    use std::time::Instant;
    /// What went out on the serial line. Two CPUs at once would garble it.
    pub static LINE: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());
    pub fn uart_write(bytes: &[u8]) {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        static BUSY: AtomicBool = AtomicBool::new(false);
        assert!(!BUSY.swap(true, SeqCst), "two CPUs write to the serial line");
        LINE.lock().unwrap().extend_from_slice(bytes);
        BUSY.store(false, SeqCst);
    }
    pub fn now_ns() -> u64 {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_nanos() as u64
    }
    pub mod percpu {
        use std::cell::Cell;
        use std::sync::atomic::{AtomicUsize, Ordering};
        pub const MAX_CPUS: usize = 16;
        pub struct Cpu {
            pub lent: Cell<u32>,
        }
        unsafe impl Sync for Cpu {}
        static CPUS: [Cpu; MAX_CPUS] = [const { Cpu { lent: Cell::new(0) } }; MAX_CPUS];
        thread_local!(static ID: Cell<usize> = const { Cell::new(0) });
        pub static COUNT: AtomicUsize = AtomicUsize::new(1);
        pub fn become_cpu(id: usize) {
            ID.set(id);
        }
        pub fn cpu() -> &'static Cpu {
            &CPUS[cpu_id()]
        }
        pub fn cpu_id() -> usize {
            ID.get()
        }
        pub fn cpu_count() -> usize {
            COUNT.load(Ordering::Relaxed)
        }
    }
    pub mod boot {
        pub struct E820 {
            pub base: u64,
            pub len: u64,
            pub kind: u32,
        }
        pub struct BootInfo {
            pub map: Vec<E820>,
            pub kernel_pa: u64,
            pub kernel_len: u64,
        }
        impl BootInfo {
            pub fn memory(&self) -> &[E820] {
                &self.map
            }
        }
    }
}

/// The timer wakes who reads the kernel's log.
#[path = "../../kernel/src/klog.rs"]
mod klog;

mod drivers {
    pub const MAJOR: u32 = 254;
}

mod panic {
    pub fn is_dying() -> bool {
        false
    }
}

/// Like the real scheduler where `sync.rs` can tell, but a task that sleeps just spins.
mod sched {
    use crate::arch::now_ns;
    use alloc::sync::Arc;
    use std::cell::RefCell;
    use std::sync::Mutex;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Wake {
        Woken,
        Signal,
        Timeout,
    }
    pub static POLL: crate::sync::WaitQueue = crate::sync::WaitQueue::new();
    pub fn breathe() {}

    #[derive(Default)]
    struct Inner {
        ticket: u64,
        woken: Option<Wake>,
        signal: bool,
        over: bool,
    }
    pub struct Task {
        tid: u32,
        s: Mutex<Inner>,
    }
    impl Task {
        /// No CPU time is counted here.
        pub fn is_kernel(&self) -> bool {
            true
        }
        pub fn proc(&self) -> &Arc<crate::proc::Process> {
            unreachable!()
        }
        pub fn th(&self) -> &crate::proc::Thread {
            unreachable!()
        }
        pub fn new_ticket(&self) -> u64 {
            let mut s = self.s.lock().unwrap();
            s.ticket += 1;
            s.woken = None;
            s.over = false;
            s.ticket
        }
        pub fn wake(self: &Arc<Self>, ticket: u64, why: Wake) -> bool {
            let mut s = self.s.lock().unwrap();
            if s.ticket != ticket || s.woken.is_some() || s.over {
                return false;
            }
            s.woken = Some(why);
            true
        }
        /// A signal arrives.
        pub fn poke(&self) {
            self.s.lock().unwrap().signal = true;
        }
    }
    thread_local!(static ME: RefCell<Option<Arc<Task>>> = const { RefCell::new(None) });
    pub fn become_task(tid: u32) -> Arc<Task> {
        let t = Arc::new(Task { tid, s: Mutex::default() });
        ME.with(|m| *m.borrow_mut() = Some(t.clone()));
        crate::proc::start(tid);
        t
    }
    pub fn current() -> Arc<Task> {
        ME.with(|m| m.borrow().clone().unwrap())
    }
    pub fn current_tid() -> u32 {
        ME.with(|m| m.borrow().as_ref().map_or(0, |t| t.tid))
    }
    pub fn block(me: &Arc<Task>, interruptible: bool, deadline: Option<u64>) -> Wake {
        assert!(crate::sync::cells_lent() == 0);
        let start = now_ns();
        loop {
            {
                let mut s = me.s.lock().unwrap();
                let why = if let Some(w) = s.woken {
                    Some(w)
                } else if interruptible && s.signal {
                    s.signal = false;
                    Some(Wake::Signal)
                } else if deadline.is_some_and(|d| d <= now_ns()) {
                    Some(Wake::Timeout)
                } else {
                    None
                };
                if let Some(w) = why {
                    // Asleep no more: a wake-up that comes now is refused, as in the kernel.
                    s.over = true;
                    return w;
                }
            }
            assert!(now_ns() - start < 20_000_000_000, "a wake-up was lost");
            std::thread::yield_now();
        }
    }
}

#[path = "."]
mod mm {
    #[path = "../../kernel/src/mm/frame.rs"]
    pub mod frame;
    #[path = "../../kernel/src/mm/heap.rs"]
    pub mod heap;
    pub use frame::Frame;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    pub const PAGE: usize = 4096;
    pub const RAM: usize = 64 << 20;
    /// Heap addresses are looked up here instead of being used: `paging` below.
    pub const HEAP: u64 = 0x6000_0000_0000;
    pub const DIRECT_MAP: u64 = 0x5000_0000_0000;

    unsafe extern "C" {
        fn mmap(at: u64, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> u64;
        fn memfd_create(name: *const u8, flags: u32) -> i32;
        fn ftruncate(fd: i32, len: i64) -> i32;
    }
    static RAM_FD: std::sync::OnceLock<i32> = std::sync::OnceLock::new();

    /// The "physical" memory: a file, mapped once as a whole and page by page into the heap area.
    pub fn power_on() {
        unsafe {
            let fd = memfd_create(c"ram".as_ptr().cast(), 0);
            assert!(fd >= 0 && ftruncate(fd, RAM as i64) == 0);
            assert!(mmap(DIRECT_MAP, RAM, 3, 0x1 | 0x10, fd, 0) == DIRECT_MAP);
            RAM_FD.set(fd).unwrap();
        }
    }
    pub fn phys_to_virt(pa: u64) -> *mut u8 {
        (DIRECT_MAP + pa) as *mut u8
    }
    #[path = "../../kernel/src/mm/pieces.rs"]
    pub mod pieces;
    /// "User" memory is this program's own.
    pub mod user {
        use crate::errno::Res;
        pub struct Pinned {
            at: *mut u8,
            len: usize,
        }
        impl Pinned {
            pub fn len(&self) -> usize {
                self.len
            }
            pub fn load(&self, at: usize, to: &mut [u8]) {
                assert!(at + to.len() <= self.len);
                unsafe { to.as_mut_ptr().copy_from(self.at.add(at), to.len()) };
            }
            pub fn store(&mut self, at: usize, from: &[u8]) {
                assert!(at + from.len() <= self.len);
                unsafe { self.at.add(at).copy_from(from.as_ptr(), from.len()) };
            }
        }
        pub struct Uio {
            at: *mut u8,
            left: usize,
        }
        impl Uio {
            pub fn from(b: &[u8]) -> Uio {
                Uio { at: b.as_ptr() as *mut u8, left: b.len() }
            }
            pub fn to(b: &mut [u8]) -> Uio {
                Uio { at: b.as_mut_ptr(), left: b.len() }
            }
            pub fn remaining(&self) -> usize {
                self.left
            }
            pub fn next(&mut self, max: usize) -> Res<Option<Pinned>> {
                let n = max.min(self.left).min(super::PAGE - self.at as usize % super::PAGE);
                if n == 0 {
                    return Ok(None);
                }
                let p = Pinned { at: self.at, len: n };
                self.at = unsafe { self.at.add(n) };
                self.left -= n;
                Ok(Some(p))
            }
            pub fn back(&mut self, n: usize) {
                self.at = unsafe { self.at.sub(n) };
                self.left += n;
            }
        }
        /// An address space: again this program's own.
        pub struct Space;
        impl Space {
            pub fn copy_in(&self, va: u64, to: &mut [u8]) -> Res<()> {
                unsafe { to.as_mut_ptr().copy_from(va as *const u8, to.len()) };
                Ok(())
            }
            pub fn copy_out(&self, va: u64, from: &[u8]) -> Res<()> {
                unsafe { (va as *mut u8).copy_from(from.as_ptr(), from.len()) };
                Ok(())
            }
            pub fn get<T: Copy>(&self, va: u64) -> Res<T> {
                Ok(unsafe { (va as *const T).read_unaligned() })
            }
            pub fn put<T: Copy>(&self, va: u64, v: &T) -> Res<()> {
                unsafe { (va as *mut T).write_unaligned(*v) };
                Ok(())
            }
        }
    }
    pub mod reserve {
        pub fn is_left(n: usize) -> bool {
            super::frame::free_at_least() > n + 64
        }
        pub fn has_room(n: usize) -> bool {
            is_left(n)
        }
        pub fn make_room(n: usize) -> crate::errno::Res<()> {
            if has_room(n) { Ok(()) } else { Err(crate::errno::Errno::ENOMEM) }
        }
    }
    /// One group without a limit. It knows how many pages it pays for.
    pub mod memcg {
        use super::{Frame, PAGE};
        use crate::errno::Res;
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        pub static PINNED: AtomicUsize = AtomicUsize::new(0);
        pub enum Kind {
            Pipe,
        }
        pub struct Charge(usize);
        impl Charge {
            pub fn now(bytes: usize, _: Kind) -> Res<Charge> {
                Ok(Charge(bytes))
            }
            pub fn small(bytes: usize) -> Res<Charge> {
                Ok(Charge(bytes))
            }
            pub fn pin_to(self, f: &Frame) {
                assert!(self.0 == PAGE && f.bill().swap(1, Relaxed) == 0, "somebody pays for this page already");
                PINNED.fetch_add(1, Relaxed);
            }
        }
        pub fn refund(bill: u32) {
            assert!(bill == 1 && PINNED.fetch_sub(1, Relaxed) > 0, "nobody has paid for this page");
        }
    }
    pub mod reclaim {
        pub fn on_alloc() {}
    }
    pub static SHOTS: AtomicUsize = AtomicUsize::new(0);
    pub mod tlb {
        pub fn service() {}
        pub fn shoot_kernel() {
            super::SHOTS.fetch_add(1, super::Ordering::Relaxed);
        }
    }
    /// Page tables that insist on what the heap promises: one mapping per address at a time.
    pub mod paging {
        use super::*;
        #[derive(Clone, Copy)]
        pub struct Pte(u64);
        impl Pte {
            pub fn kernel_data(pa: u64) -> Pte {
                Pte(pa)
            }
            pub fn pa(self) -> u64 {
                self.0
            }
        }
        static TABLE: [AtomicU64; 256 * 1024] = [const { AtomicU64::new(0) }; 256 * 1024];
        pub fn kernel_map(va: u64, pte: Pte) -> Option<()> {
            let was = TABLE[(va - HEAP) as usize / PAGE].swap(pte.0 | 1, Ordering::SeqCst);
            assert!(was == 0, "mapped twice");
            let at = unsafe { mmap(va, PAGE, 3, 0x1 | 0x10, *RAM_FD.get().unwrap(), pte.0 as i64) };
            assert!(at == va);
            Some(())
        }
        pub fn kernel_unmap(va: u64) -> Pte {
            let was = TABLE[(va - HEAP) as usize / PAGE].swap(0, Ordering::SeqCst);
            assert!(was != 0, "not mapped");
            // Inaccessible from now on: whoever still uses the block dies.
            assert!(unsafe { mmap(va, PAGE, 0, 0x2 | 0x20 | 0x10, -1, 0) } == va);
            Pte(was & !1)
        }
    }
}

/// Processes with one thread each: task and process N belong together.
#[path = "."]
mod proc {
    use crate::errno::{Errno, Res};
    use crate::sync::KCell;
    use alloc::collections::BTreeMap;
    use alloc::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64};

    #[path = "../../kernel/src/proc/timer.rs"]
    pub mod timer;

    pub const RLIM_INFINITY: u64 = u64::MAX;
    pub const RLIMIT_CPU: usize = 0;
    #[derive(Clone, Copy, Default)]
    pub struct Times {
        pub user: u64,
        pub system: u64,
    }
    pub struct Cred {
        pub uid: u32,
        pub gid: u32,
        pub euid: u32,
        pub egid: u32,
    }
    /// Nobody here has a table of open files.
    pub struct Files;
    impl Files {
        pub fn install(&self, _: Arc<dyn crate::vfs::File>, _: bool) -> Res<i32> {
            Err(Errno::EMFILE)
        }
    }
    pub struct Thread {
        pub deadline: AtomicU64,
        pub resume_deadline: KCell<Option<u64>>,
    }
    pub struct Process {
        pub pid: u32,
        pub no_tty: AtomicBool,
        pub files: KCell<Arc<Files>>,
        itimers: KCell<[timer::Itimer; 3]>,
        cpu_warned: AtomicU64,
        /// Signals that have come, one bit each, and how many.
        pub signals: Mutex<BTreeMap<u32, u64>>,
    }
    impl Process {
        /// Each is a session and a group of its own.
        pub fn sid(&self) -> u32 {
            self.pid
        }
        pub fn pgid(&self) -> u32 {
            self.pid
        }
        pub fn is_session_leader(&self) -> bool {
            true
        }
        pub fn cred(&self) -> Cred {
            Cred { uid: 0, gid: 0, euid: 0, egid: 0 }
        }
        pub fn times(&self) -> Times {
            Times::default()
        }
        pub fn rlimit(&self, _: u32) -> (u64, u64) {
            (RLIM_INFINITY, RLIM_INFINITY)
        }
        /// How often signal `sig` has come since the last look.
        pub fn seen(&self, sig: u32) -> u64 {
            self.signals.lock().unwrap().remove(&sig).unwrap_or(0)
        }
    }
    static ALL: Mutex<BTreeMap<u32, Arc<Process>>> = Mutex::new(BTreeMap::new());
    pub fn start(pid: u32) {
        ALL.lock().unwrap().entry(pid).or_insert_with(|| {
            Arc::new(Process {
                pid,
                no_tty: AtomicBool::new(false),
                files: KCell::new(Arc::new(Files)),
                itimers: KCell::new(Default::default()),
                cpu_warned: AtomicU64::new(0),
                signals: Mutex::default(),
            })
        });
    }
    pub fn find(pid: u32) -> Option<Arc<Process>> {
        assert!(crate::sync::cells_lent() == 0, "the process table's lock comes first");
        ALL.lock().unwrap().get(&pid).cloned()
    }
    pub fn current() -> Arc<Process> {
        ALL.lock().unwrap()[&crate::sched::current_tid()].clone()
    }
    pub fn space() -> crate::mm::user::Space {
        crate::mm::user::Space
    }
    pub fn group_exists(pgid: u32, sid: u32) -> bool {
        pgid == sid
    }
    pub fn group(pgid: u32) -> Vec<Arc<Process>> {
        find(pgid).into_iter().collect()
    }
    /// All are in one namespace.
    pub fn id_of(number: u32) -> u32 {
        number
    }
    pub fn number_of(id: u32) -> u32 {
        id
    }
    pub fn rules_machine() -> bool {
        true
    }
    pub fn is_orphaned(_: u32) -> bool {
        false
    }
    pub fn signal_pending() -> bool {
        false
    }
    pub fn raise(sig: u32) {
        signal::send(&current(), signal::SigInfo(sig));
    }
    pub mod signal {
        pub const SIGHUP: u32 = 1;
        pub const SIGINT: u32 = 2;
        pub const SIGQUIT: u32 = 3;
        pub const SIGKILL: u32 = 9;
        pub const SIGPIPE: u32 = 13;
        pub const SIGALRM: u32 = 14;
        pub const SIGCONT: u32 = 18;
        pub const SIGTSTP: u32 = 20;
        pub const SIGTTIN: u32 = 21;
        pub const SIGTTOU: u32 = 22;
        pub const SIGXCPU: u32 = 24;
        pub const SIGVTALRM: u32 = 26;
        pub const SIGPROF: u32 = 27;
        pub const SIGWINCH: u32 = 28;
        pub struct SigInfo(pub u32);
        impl SigInfo {
            pub fn kernel(sig: u32) -> SigInfo {
                SigInfo(sig)
            }
        }
        pub fn send(p: &super::Process, s: SigInfo) {
            assert!(crate::sync::cells_lent() == 0, "a signal is sent with a lock held");
            *p.signals.lock().unwrap().entry(s.0).or_default() += 1;
        }
        pub fn send_group(pgid: u32, s: SigInfo) {
            super::find(pgid).map(|p| send(&p, s));
        }
        pub fn is_shrugged_off(_: u32) -> bool {
            false
        }
    }
}

/// The part of the file layer that pipes and the terminal see.
#[path = "."]
mod vfs {
    use crate::errno::{Errno, Res};
    use crate::mm::user::Uio;
    use alloc::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

    #[path = "../../kernel/src/vfs/abi.rs"]
    pub mod abi;
    use abi::*;

    pub struct Locks;
    impl Locks {
        pub fn new() -> Locks {
            Locks
        }
        pub fn drop_file(&self, _: u64) {}
    }
    #[derive(Default)]
    pub struct Stat {
        pub dev: u32,
        pub ino: u64,
        pub mode: u32,
        pub nlink: u32,
        pub uid: u32,
        pub gid: u32,
        pub rdev: u32,
        pub size: u64,
    }
    pub struct Status {
        flags: AtomicU32,
        pub id: u64,
    }
    impl Status {
        pub fn new(flags: u32) -> Res<Status> {
            Ok(Status { flags: AtomicU32::new(flags), id: 0 })
        }
        pub fn flags(&self) -> u32 {
            self.flags.load(Relaxed)
        }
        pub fn set_nonblock(&self, on: bool) {
            self.flags.store(self.flags() & !O_NONBLOCK | if on { O_NONBLOCK } else { 0 }, Relaxed);
        }
        pub fn nonblock(&self) -> bool {
            self.flags() & O_NONBLOCK != 0
        }
        pub fn readable(&self) -> bool {
            self.flags() & O_ACCMODE != O_WRONLY
        }
        pub fn writable(&self) -> bool {
            self.flags() & O_ACCMODE != O_RDONLY
        }
    }
    pub trait File: Send + Sync {
        fn status(&self) -> &Status;
        fn stat(&self) -> Res<Stat>;
        fn locks(&self) -> Option<&Locks> {
            None
        }
        fn read(&self, u: &mut Uio) -> Res;
        fn write(&self, u: &mut Uio) -> Res;
        fn poll(&self) -> u32;
        fn news(&self) -> u64 {
            0
        }
        fn pipe_size(&self, _: Option<usize>) -> Res {
            Err(Errno::EBADF)
        }
        fn ioctl(&self, cmd: u32, arg: u64) -> Res;
        fn reopen(&self, _: u32) -> Res<Arc<dyn File>> {
            Err(Errno::ENXIO)
        }
        fn label(&self) -> String;
    }
}

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::*};
use std::time::{Duration, Instant};
use sync::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 16) as usize % n
    }
}

/// Runs `f` on `n` CPUs for a while: `f(cpu, rng, stop)`.
fn on_cpus(n: usize, time: Duration, f: impl Fn(usize, &mut Rng, &dyn Fn() -> bool) + Sync) {
    arch::percpu::COUNT.store(n, Relaxed);
    let end = Instant::now() + time;
    std::thread::scope(|s| {
        for i in 0..n {
            let f = &f;
            s.spawn(move || {
                arch::percpu::become_cpu(i);
                sched::become_task(100 + i as u32);
                let mut rng = Rng(0x9e37_79b9_7f4a_7c15u64.wrapping_mul(i as u64 + 1) ^ std::process::id() as u64);
                f(i, &mut rng, &|| Instant::now() < end);
                assert!(cells_lent() == 0);
            });
        }
    });
}

/// Runs each test with 1, 2, 4 and 8 CPUs: `program [SECONDS [NAME]]`.
fn run_all(all: &[(&str, fn(usize, Duration))]) {
    let secs: f64 = std::env::args().nth(1).map_or(1.0, |a| a.parse().unwrap());
    let what = std::env::args().nth(2).unwrap_or_default();
    std::panic::set_hook(Box::new(|i| {
        eprintln!("{i}");
        std::process::abort()
    }));
    mm::power_on();
    sched::become_task(99);
    let e820 = |base, len, kind| arch::boot::E820 { base, len, kind };
    mm::frame::init(&arch::boot::BootInfo {
        map: vec![e820(0, 0x9_fc00, 1), e820(0x10_0000, mm::RAM as u64 - 0x10_0000, 1)],
        kernel_pa: 0x20_0000,
        kernel_len: 0x12_3456,
    });
    for (name, f) in all.iter().filter(|(n, _)| n.contains(&*what)) {
        for n in [1, 2, 4, 8] {
            f(n, Duration::from_secs_f64(secs));
        }
        println!("ok   {name}");
    }
}

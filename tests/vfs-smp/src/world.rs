//! What the VFS sees of the rest of the kernel. Every thread of this program is a CPU with one task on it.

pub mod arch {
    use std::time::{Instant, SystemTime};
    pub fn now_ns() -> u64 {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_nanos() as u64
    }
    pub fn realtime_ns() -> u64 {
        SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos() as u64
    }
    pub fn boot_ns() -> u64 {
        realtime_ns() - now_ns()
    }
    pub fn fill_random(to: &mut [u8]) {
        to.fill(4);
    }
    pub fn rand_u64() -> u64 {
        4
    }
    pub mod time {
        pub fn tsc_khz() -> u64 {
            1_000_000
        }
    }
    pub mod percpu {
        use std::cell::Cell;
        use std::sync::atomic::{AtomicUsize, Ordering};
        pub const MAX_CPUS: usize = 16;
        pub struct Cpu {
            pub lent: Cell<u32>,
        }
        // SAFETY: every thread uses only the one with its own number.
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

pub mod cmdline {
    pub fn text() -> &'static [u8] {
        b""
    }
}

pub mod launcher {
    use crate::errno::{Errno, Res};
    pub fn command(_: &str) -> Res<()> {
        Err(Errno::ENODEV)
    }
}

pub mod panic {
    pub fn is_dying() -> bool {
        false
    }
}

/// Like the real scheduler as far as the VFS can tell, but a task that sleeps just spins.
pub mod sched {
    use crate::arch::now_ns;
    use crate::mm::space::Space;
    use crate::proc::Process;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::sync::{Arc, Mutex};

    pub static POLL: crate::sync::WaitQueue = crate::sync::WaitQueue::new();

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Wake {
        Woken,
        Signal,
        Timeout,
    }
    #[derive(Default)]
    struct Inner {
        ticket: u64,
        woken: Option<Wake>,
        signal: bool,
        over: bool,
    }
    pub struct Task {
        tid: u32,
        process: Option<Arc<Process>>,
        s: Mutex<Inner>,
    }
    impl Task {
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
        pub fn tid(&self) -> u32 {
            self.tid
        }
        /// Only for the shared folder of the host, which is not here.
        pub fn began(&self) -> u64 {
            0
        }
        pub fn is_kernel(&self) -> bool {
            self.process.is_none()
        }
        pub fn proc(&self) -> &Arc<Process> {
            self.process.as_ref().unwrap()
        }
        pub fn space(&self) -> Arc<Space> {
            self.proc().space.clone()
        }
    }
    thread_local!(static ME: RefCell<Option<Arc<Task>>> = const { RefCell::new(None) });
    pub fn become_task(tid: u32, process: Option<Arc<Process>>) -> Arc<Task> {
        let t = Arc::new(Task { tid, process, s: Mutex::default() });
        ME.with(|m| *m.borrow_mut() = Some(t.clone()));
        t
    }
    /// The CPU has nothing to do any more. A thread that ends would let go of its task when somebody else may be
    /// that CPU already.
    pub fn no_task() {
        drop(ME.with(|m| m.borrow_mut().take()));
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
                    s.over = true;
                    return w;
                }
            }
            assert!(now_ns() - start < 20_000_000_000, "a wake-up was lost, or tasks wait for each other");
            std::thread::yield_now();
        }
    }
    pub fn breathe() -> bool {
        false
    }
    /// None for a task of the kernel.
    pub fn with_proc<R>(f: impl FnOnce(&Arc<Process>) -> R) -> Option<R> {
        current().process.as_ref().map(f)
    }
    pub fn sleep_until(deadline: u64) {
        std::thread::sleep(std::time::Duration::from_nanos(deadline.saturating_sub(now_ns())));
    }
    pub fn spawn_kernel(f: fn() -> !) {
        static CPU: AtomicUsize = AtomicUsize::new(crate::arch::percpu::MAX_CPUS);
        let cpu = CPU.fetch_sub(1, Relaxed) - 1;
        std::thread::spawn(move || {
            crate::arch::percpu::become_cpu(cpu);
            become_task(1 << 24 | cpu as u32, None);
            f()
        });
    }
    #[derive(Default)]
    pub struct Counters {
        pub user_ns: u64,
        pub system_ns: u64,
        pub idle_ns: u64,
        pub switches: u64,
        pub interrupts: u64,
        pub forks: u64,
    }
    pub fn counters() -> Counters {
        Counters::default()
    }
    pub fn cpu_counters(_: usize) -> Counters {
        Counters::default()
    }
    pub fn load() -> [u64; 3] {
        [0; 3]
    }
    pub fn running() -> usize {
        1
    }
}

pub mod proc {
    use crate::mm::space::Space;
    use crate::sync::KCell;
    use crate::vfs::{FdTable, FsCtx, Place};
    use std::sync::Arc;

    pub mod signal {
        pub const SIGILL: u32 = 4;
        pub const SIGBUS: u32 = 7;
        pub const SIGFPE: u32 = 8;
        pub const SIGKILL: u32 = 9;
        pub const SIGSEGV: u32 = 11;
        pub const SIGPIPE: u32 = 13;
        pub const SIGCHLD: u32 = 17;
        pub const SIGINFO_SIZE: usize = 128;
        pub struct SigInfo;
        impl SigInfo {
            pub fn to_bytes(&self) -> [u8; SIGINFO_SIZE] {
                [0; SIGINFO_SIZE]
            }
            pub fn user(_: u32) -> SigInfo {
                SigInfo
            }
        }
        pub fn fetch(_: u64) -> Option<SigInfo> {
            None
        }
        pub fn pending_set() -> u64 {
            0
        }
        pub fn rests(_: &super::Process) -> bool {
            false
        }
        pub fn frost(_: &super::Process) {}
        pub fn send_many(_: SigInfo, _: impl Fn(&super::Process) -> bool, _: impl Fn(&super::Process) -> bool) -> crate::errno::Res<()> {
            Err(crate::errno::Errno::ESRCH)
        }
    }
    /// Everybody is in the first one of each kind.
    pub mod ns {
        use super::Process;
        use crate::mm::memcg::{self, Cgroup};
        use crate::net::NetNs;
        use std::sync::{Arc, OnceLock};
        pub struct PidNs {
            pub number: u64,
            pub view: u32,
        }
        #[rustfmt::skip]
        impl PidNs {
            pub fn first() -> Arc<PidNs> {
                static FIRST: OnceLock<Arc<PidNs>> = OnceLock::new();
                FIRST.get_or_init(|| Arc::new(PidNs { number: 1, view: 0 })).clone()
            }
            pub fn is_first(&self) -> bool { true }
            pub fn who(&self, number: u32) -> Option<u32> { Some(number) }
            pub fn number_of(&self, id: u32) -> u32 { id }
            pub fn sees(&self, _: &Process) -> bool { true }
            pub fn numbers_below(&self, _: &PidNs, id: u32) -> Vec<u32> { vec![id] }
        }
        pub fn of_view(view: u32) -> Option<Arc<PidNs>> {
            (view == 0).then(PidNs::first)
        }
        pub fn fresh_number() -> u64 {
            use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
            static NEXT: AtomicU64 = AtomicU64::new(10);
            NEXT.fetch_add(1, Relaxed)
        }
        pub struct Pid {
            pub ns: Arc<PidNs>,
        }
        pub struct Uts {
            pub number: u64,
        }
        impl Uts {
            pub fn host(&self) -> String {
                String::from("test")
            }
        }
        pub struct GroupNs {
            pub number: u64,
            pub top: Arc<Cgroup>,
        }
        pub struct Spaces {
            pub uts: Arc<Uts>,
            pub net: Arc<NetNs>,
            pub groups: Arc<GroupNs>,
            pub pid_for_children: Arc<PidNs>,
        }
        impl Spaces {
            pub fn first() -> Spaces {
                Spaces { uts: Arc::new(Uts { number: 2 }), net: Arc::new(NetNs { number: 3 }), groups: Arc::new(GroupNs { number: 4, top: memcg::root() }), pid_for_children: PidNs::first() }
            }
        }
    }
    pub use ns::PidNs;
    pub const PID_MAX: u32 = 32768;

    #[derive(Clone)]
    pub struct Cred {
        pub uid: u32,
        pub euid: u32,
        pub suid: u32,
        pub gid: u32,
        pub egid: u32,
        pub sgid: u32,
        pub groups: Arc<[u32]>,
    }
    #[derive(Default)]
    pub struct Times {
        pub user: u64,
        pub system: u64,
        pub children_user: u64,
        pub children_system: u64,
    }
    #[derive(Default)]
    pub struct SigMasks {
        pub pending: u64,
        pub blocked: u64,
        pub ignored: u64,
        pub caught: u64,
    }
    pub struct Uname {
        pub sysname: String,
        pub nodename: String,
        pub release: String,
        pub version: String,
    }
    pub fn uname() -> Uname {
        let s = || String::from("test");
        Uname { sysname: s(), nodename: s(), release: s(), version: s() }
    }

    pub struct Process {
        pub pid: u32,
        pub files: KCell<Arc<FdTable>>,
        pub fs: KCell<Arc<KCell<FsCtx>>>,
        pub space: Arc<Space>,
        pub oom_adj: std::sync::atomic::AtomicI32,
        pub no_new_rights: std::sync::atomic::AtomicBool,
        pub id: ns::Pid,
        pub member: crate::mm::memcg::Member,
    }
    static ALL: KCell<Vec<Arc<Process>>> = KCell::new(Vec::new());

    #[rustfmt::skip]
    impl Process {
        pub fn new(pid: u32, files: Arc<FdTable>, ctx: FsCtx) -> Arc<Process> {
            let p = Arc::new(Process { pid, files: KCell::new(files), fs: KCell::new(Arc::new(KCell::new(ctx))), space: Space::new(), oom_adj: Default::default(), no_new_rights: Default::default(), id: ns::Pid { ns: PidNs::first() }, member: Default::default() });
            ALL.with(|a| a.push(p.clone()));
            p
        }
        /// Not a zombie for a moment: whoever sees it gone sees its files closed.
        pub fn exit(&self) {
            self.files.with(|f| f.clone()).leave();
            self.space.clear();
            let me = ALL.with(|a| {
                let at = a.iter().position(|p| p.pid == self.pid).unwrap();
                a.swap_remove(at)
            });
            drop(me);
        }
        pub fn cred(&self) -> Cred {
            Cred { uid: 0, euid: 0, suid: 0, gid: 0, egid: 0, sgid: 0, groups: Arc::from([0; 0]) }
        }
        pub fn rlimit(&self, which: u32) -> (u64, u64) {
            if which == 7 { (1024, 1024) } else { (u64::MAX, u64::MAX) }
        }
        pub fn auxv(&self) -> Vec<u8> { Vec::new() }
        pub fn exe(&self) -> Option<Arc<Place>> { None }
        pub fn cmdline(&self) -> Vec<u8> { Vec::new() }
        pub fn environ(&self) -> Vec<u8> { Vec::new() }
        pub fn comm(&self) -> Vec<u8> { b"test".to_vec() }
        pub fn threads(&self) -> Vec<u32> { vec![self.pid] }
        pub fn cpu_of(&self, _: u32) -> usize { 0 }
        pub fn space(&self) -> Option<Arc<Space>> { Some(self.space.clone()) }
        pub fn is_zombie(&self) -> bool { false }
        pub fn is_dying(&self) -> bool { false }
        pub fn set_comm(&self, _: &[u8]) {}
        pub fn state_char(&self) -> char { 'R' }
        pub fn sig_masks(&self) -> SigMasks { SigMasks::default() }
        pub fn times(&self) -> Times { Times::default() }
        pub fn ppid(&self) -> u32 { 1 }
        pub fn pgid(&self) -> u32 { 1 }
        pub fn sid(&self) -> u32 { 1 }
        pub fn tty_nr(&self) -> i32 { 0 }
        pub fn tpgid(&self) -> Option<u32> { None }
        pub fn nice(&self) -> i32 { 0 }
        pub fn start_ns(&self) -> u64 { 0 }
        pub fn spaces(&self) -> ns::Spaces { ns::Spaces::first() }
        pub fn change_spaces(&self, f: impl FnOnce(&mut ns::Spaces)) { f(&mut self.spaces()) }
    }
    pub fn current() -> Arc<Process> {
        crate::sched::current().proc().clone()
    }
    pub fn find(pid: u32) -> Option<Arc<Process>> {
        ALL.with(|a| a.iter().find(|p| p.pid == pid).cloned())
    }
    pub fn all() -> Vec<Arc<Process>> {
        ALL.with(|a| a.clone())
    }
    pub fn number_of(id: u32) -> u32 {
        id
    }
    pub fn rules_machine() -> bool {
        true
    }
    pub fn oom_kills() -> u64 {
        0
    }
    pub fn pid_list() -> Vec<u32> {
        ALL.with(|a| a.iter().map(|p| p.pid).collect())
    }
    pub fn raise(sig: u32) {
        panic!("signal {sig}");
    }
    pub fn breathe() -> bool {
        false
    }
    pub fn temp_sigmask(_: u64) {}
    pub fn deadline(timeout: u64) -> u64 {
        crate::arch::now_ns().saturating_add(timeout)
    }
}

/// No terminals and no pipes.
pub mod tty {
    use crate::errno::{Errno, Res};
    use crate::vfs::File;
    use std::sync::Arc;
    pub fn open(_: u32, _: u32, _: u32) -> Res<Arc<dyn File>> {
        Err(Errno::ENXIO)
    }
    pub mod pty {
        pub const MAJOR: u32 = 136;
        pub fn owner(_: u32) -> Option<(u32, u32)> {
            None
        }
        pub fn number(_: u32) -> Option<()> {
            None
        }
        pub fn list() -> Vec<u32> {
            Vec::new()
        }
    }
}
pub mod pipe {
    pub const MOST: usize = 1 << 20;
    use crate::errno::{Errno, Res};
    use crate::vfs::File;
    use std::sync::Arc;
    #[derive(Default)]
    pub struct FifoSlot;
    pub fn open_fifo(_: &FifoSlot, _: u32) -> Res<Arc<dyn File>> {
        Err(Errno::ENXIO)
    }
}

/// No network, but /proc tells about one.
pub mod net {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub enum NetFile {
        Dev,
    }
    impl NetFile {
        pub const ALL: &'static [(&'static str, NetFile)] = &[("dev", NetFile::Dev)];
    }
    pub struct NetNs {
        pub number: u64,
    }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub enum IfaceFile {
        Mtu,
    }
    impl IfaceFile {
        pub const ALL: &'static [(&'static str, IfaceFile)] = &[("mtu", IfaceFile::Mtu)];
    }
    pub fn ifaces(_: &NetNs) -> Vec<(u32, String)> {
        vec![(1, String::from("lo"))]
    }
    pub fn iface_text(_: &NetNs, index: u32, _: IfaceFile) -> Option<String> {
        (index == 1).then(|| String::from("65536\n"))
    }
    pub fn current_ns() -> std::sync::Arc<NetNs> {
        crate::proc::current().spaces().net
    }
    pub fn text(_: &NetNs, _: NetFile) -> String {
        String::new()
    }
    #[derive(Default)]
    pub struct UnixSlot;
    pub const LARGEST_BUFFER: usize = 1;
    pub const MOST_WAITING: usize = 1;
    pub const PORTS: (u32, u32) = (32768, 60999);
    pub const PIECES: usize = 1;
    pub const MOST_INCOMPLETE: usize = 1;
    pub const PIECES_WAIT: u64 = 1;
    pub const MOST_HALF: usize = 1;
    pub fn most_pages() -> usize {
        1
    }
}
pub mod misc {
    use crate::errno::Res;
    pub fn host() -> String {
        String::new()
    }
    pub fn domain() -> String {
        String::new()
    }
    pub fn set_domain(_: &str) -> Res<()> {
        Ok(())
    }
    pub fn set_host(_: &str) -> Res<()> {
        Ok(())
    }
}

/// Two disks in memory: the one with the system, which has a partition, and one without anything on it.
pub mod drivers {
    use crate::mm::Frame;
    use ondol_fs::{Disk, Io};
    use std::fmt;
    use std::sync::Mutex;

    pub const MAJOR: u32 = 254;
    pub const BLOCKS: usize = 32768;
    static DISKS: [Mutex<Vec<u8>>; 2] = [const { Mutex::new(Vec::new()) }; 2];

    pub fn power_on() {
        for d in &DISKS {
            *d.lock().unwrap() = vec![0; BLOCKS * 4096];
        }
    }
    /// A channel to the host. There is none.
    pub enum Port {}
    #[rustfmt::skip]
    impl Port {
        pub fn open(&self) { match *self {} }
        pub fn is_connected(&self) -> bool { match *self {} }
        pub fn has_data(&self, _: bool) -> bool { match *self {} }
        pub fn has_room(&self, _: bool) -> bool { match *self {} }
        pub fn news(&self) -> u64 { match *self {} }
        pub fn wait_for_data(&self, _: bool) -> bool { match *self {} }
        pub fn wait_for_room(&self, _: bool) -> bool { match *self {} }
        pub fn take(&self, _: usize, _: &mut dyn FnMut(&[u8])) -> usize { match *self {} }
        pub fn put(&self, _: usize, _: &mut dyn FnMut(&mut [u8])) -> usize { match *self {} }
    }
    pub fn port(_: &str) -> Option<&'static Port> {
        None
    }
    #[derive(Clone, Copy, Debug)]
    pub struct Partition {
        pub minor: u32,
    }
    impl fmt::Display for Partition {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str(["vda1", "vdb"][self.disk() as usize])
        }
    }
    impl Partition {
        pub fn disk(&self) -> u32 {
            self.minor / 16
        }
        pub fn is_read_only(&self) -> bool {
            false
        }
        pub fn overlaps(&self, o: &Partition) -> bool {
            self.minor == o.minor
        }
        fn bytes(&self) -> std::sync::MutexGuard<'static, Vec<u8>> {
            DISKS[self.disk() as usize].lock().unwrap()
        }
    }
    pub fn all_disks() -> impl Iterator<Item = Partition> {
        [1, 16].into_iter().map(|minor| Partition { minor })
    }
    pub fn disk(minor: u32) -> Option<Partition> {
        all_disks().find(|p| p.minor == minor)
    }
    pub fn root_disk() -> (Partition, bool) {
        (Partition { minor: 1 }, false)
    }
    impl Disk<Frame> for Partition {
        fn blocks(&self) -> u64 {
            BLOCKS as u64
        }
        fn read(&self, at: u64, pages: &[Frame]) -> Result<(), Io> {
            let d = self.bytes();
            for (p, k) in pages.iter().zip(at as usize..) {
                p.store(0, &d[k * 4096..][..4096]);
            }
            Ok(())
        }
        fn write(&self, pages: &[(u64, Frame)]) -> Result<(), Io> {
            let mut d = self.bytes();
            for (k, p) in pages {
                p.load(0, &mut d[*k as usize * 4096..][..4096]);
            }
            Ok(())
        }
        fn flush(&self) -> Result<(), Io> {
            Ok(())
        }
    }
}

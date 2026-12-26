//! What the VFS wants from memory management, in a world that has enough of it: nothing is moved to a disk, and
//! there are no groups but the root. What files and names cost is still counted.

pub mod memcg {
    use crate::errno::{Errno, Res};
    use crate::proc::Process;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::sync::{Arc, OnceLock};

    /// All that somebody pays for now.
    static PAID: AtomicUsize = AtomicUsize::new(0);
    pub fn paid() -> usize {
        PAID.load(Relaxed)
    }
    #[derive(Default)]
    pub struct Charge(usize);
    impl Charge {
        pub const NONE: Charge = Charge(0);
        pub fn small(bytes: usize) -> Res<Charge> {
            PAID.fetch_add(bytes, Relaxed);
            Ok(Charge(bytes))
        }
        pub fn object<T>(besides: usize) -> Res<Charge> {
            Charge::small(size_of::<T>() + besides)
        }
        pub fn cover(&mut self, bytes: usize) -> Res<()> {
            if self.0 < bytes {
                *self = Charge::small(bytes.next_power_of_two())?;
            }
            Ok(())
        }
        pub fn split(&mut self, bytes: usize) -> Charge {
            self.0 = self.0.checked_sub(bytes).expect("nobody has paid for this");
            Charge(bytes)
        }
    }
    impl Drop for Charge {
        fn drop(&mut self) {
            PAID.fetch_sub(self.0, Relaxed);
        }
    }
    pub fn refund(_: u32) {
        panic!("a frame with a bill");
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Controller {
        Memory,
    }
    impl Controller {
        pub fn name(self) -> &'static str {
            "memory"
        }
        pub fn named(name: &str) -> Option<Controller> {
            (name == "memory").then_some(Controller::Memory)
        }
    }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub enum File {
        MemoryStat,
    }
    impl File {
        pub fn controller(self) -> Controller {
            Controller::Memory
        }
    }
    pub const FILES: [(&str, File, bool); 1] = [("memory.stat", File::MemoryStat, false)];

    pub struct Cgroup;
    #[rustfmt::skip]
    impl Cgroup {
        pub fn is_root(&self) -> bool { true }
        pub fn is_to_freeze(&self) -> bool { false }
        pub fn id(&self) -> u32 { 0 }
        pub fn serial(&self) -> u32 { 0 }
        pub fn above(&self) -> Option<&Arc<Cgroup>> { None }
        pub fn name(&self) -> &str { "" }
        pub fn controllers(&self) -> &'static [Controller] { &[Controller::Memory] }
        pub fn handed_down(&self) -> &'static [Controller] { &[] }
    }
    #[derive(Default)]
    pub struct Member;
    impl Member {
        pub fn id(&self) -> u32 {
            0
        }
        pub fn group(&self) -> Arc<Cgroup> {
            root()
        }
    }
    pub fn root() -> Arc<Cgroup> {
        static ROOT: OnceLock<Arc<Cgroup>> = OnceLock::new();
        ROOT.get_or_init(|| Arc::new(Cgroup)).clone()
    }
    pub fn with_serial(serial: u32) -> Option<Arc<Cgroup>> {
        (serial == 0).then(root)
    }
    pub fn is_frozen(_: u32) -> bool {
        false
    }
    pub fn freeze(_: &Cgroup, _: bool) -> Res<()> {
        Ok(())
    }
    pub fn is_within(_: u32, _: u32) -> bool {
        true
    }
    pub fn children(_: &Cgroup) -> Vec<Arc<Cgroup>> {
        Vec::new()
    }
    pub fn descendants(_: &Cgroup) -> (usize, usize) {
        (0, 0)
    }
    pub fn procs(_: &Cgroup) -> Vec<u32> {
        crate::proc::pid_list()
    }
    pub fn path(_: &Cgroup, _: &Cgroup) -> String {
        String::from("/")
    }
    pub fn create(_: &Arc<Cgroup>, _: &str) -> Res<Arc<Cgroup>> {
        Err(Errno::EAGAIN)
    }
    pub fn remove(_: &Arc<Cgroup>) -> Res<()> {
        Err(Errno::EBUSY)
    }
    pub fn attach(_: &Arc<Cgroup>, _: &Process) -> Res<()> {
        Ok(())
    }
    pub fn hand_down(_: &Arc<Cgroup>, _: &[(Controller, bool)]) -> Res<()> {
        Ok(())
    }
    pub fn read(_: &Cgroup, _: File) -> String {
        String::from("anon 0\n")
    }
    pub fn write(_: &Cgroup, _: File, _: &str) -> Res<()> {
        Err(Errno::EINVAL)
    }
}

pub mod swap {
    use crate::drivers::Partition;
    use crate::errno::{Errno, Res};
    use std::sync::Arc;

    pub const BATCH: usize = 32;
    #[derive(Default)]
    pub struct Stats {
        pub total: usize,
        pub used: usize,
        pub cached: usize,
        pub pages_in: u64,
        pub pages_out: u64,
    }
    pub fn stats() -> Stats {
        Stats::default()
    }
    pub fn area() -> Option<(Arc<[u8]>, usize, usize)> {
        None
    }
    pub fn is_on(_: &Partition) -> bool {
        false
    }
    pub fn on(_: Partition, _: &[u8]) -> Res<()> {
        Err(Errno::EINVAL)
    }
    pub fn off(_: &Partition) -> Res<()> {
        Err(Errno::EINVAL)
    }
}

pub mod reclaim {
    use crate::errno::{Errno, Res};
    use std::cell::Cell;

    thread_local!(static NO_FS: Cell<u32> = const { Cell::new(0) });
    /// The kernel keeps this with the task, and here every task has a thread.
    pub struct NoFs(());
    impl NoFs {
        pub fn enter() -> NoFs {
            NO_FS.set(NO_FS.get() + 1);
            NoFs(())
        }
    }
    impl Drop for NoFs {
        fn drop(&mut self) {
            NO_FS.set(NO_FS.get().checked_sub(1).expect("the lock went to another task"));
        }
    }
    pub fn wake() {}
    pub fn swap_out(_: usize, _: Option<u32>) -> usize {
        0
    }
    pub fn stolen() -> [u64; 2] {
        [0; 2]
    }
    pub fn report() -> String {
        String::new()
    }
    pub fn command(_: &str) -> Res<()> {
        Err(Errno::EINVAL)
    }
}

pub mod reserve {
    use crate::errno::{Errno, Res};
    use crate::mm::Frame;
    pub fn make_room(_: usize) -> Res<()> {
        Ok(())
    }
    pub fn is_left(n: usize) -> bool {
        crate::mm::frame::free_pages() > n + 64
    }
    pub fn shared_frame() -> Res<Frame> {
        Frame::zeroed().ok_or(Errno::ENOMEM)
    }
}

pub mod heap {
    pub const fn footprint(bytes: usize) -> usize {
        if bytes < 16 { 16 } else { bytes.next_power_of_two() }
    }
}

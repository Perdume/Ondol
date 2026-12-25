use crate::arch::percpu;
use crate::errno::{Errno, Res};
use crate::mm::frame;
use crate::proc::Process;
use crate::sched::{self, Task};
use crate::vfs::{self, FdTable, File, FsCtx, Inode, abi::*};
use crate::{arch, drivers, syscall};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering::*};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

const PAGE: u64 = 4096;
/// Every thread has its own memory for arguments here.
const ARGS: u64 = 0x10_0000;
const ARG_PAGES: u64 = 16;
const MAPS: u64 = 0x1000_0000;

/// Where the tests have their files.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Place {
    Disk,
    Memory,
    /// An overlay, whose layers are in a tmpfs or on the other disk.
    LayersInMemory,
    LayersOnDisk,
}
/// Not on the first disk, but in `MOUNTED`.
static ELSEWHERE: AtomicBool = AtomicBool::new(false);
const MOUNTED: &str = "/mounted";
/// What is below an overlay.
const LAYERS: &str = "/layers";

impl Place {
    fn enter(self) {
        if self == Place::Disk {
            return;
        }
        alone(|c| {
            c.mkdir(MOUNTED);
            if self == Place::Memory {
                return c.must_mount("some", MOUNTED, "tmpfs", "");
            }
            c.mkdir(LAYERS);
            if self == Place::LayersOnDisk {
                let disk = drivers::disk(16).unwrap();
                ondol_fs::format(&disk, &ondol_fs::Format::default()).unwrap_or_else(|e| panic!("format: {}", e.0));
                let made = c.call(133, [c.path(0, "/vdb"), S_IFBLK as u64 | 0o600, 254 << 8 | 16, 0, 0, 0]);
                made.unwrap_or_else(|e| panic!("mknod: {e:?}"));
                c.must_mount("/vdb", LAYERS, "ondolfs", "");
                c.unlink("/vdb").unwrap_or_else(|e| panic!("{e:?}"));
            } else {
                c.must_mount("some", LAYERS, "tmpfs", "");
            }
            c.mkdir(&format!("{LAYERS}/lower"));
            for k in 0..FILES_BELOW {
                let fd = c.open(&below(k), O_RDWR | O_CREAT | O_EXCL).unwrap_or_else(|e| panic!("{e:?}"));
                (0..CELLS_BELOW).for_each(|i| c.pwrite(fd, i * CELL_STEP, cell_below(k, i)));
                c.close(fd);
            }
            put_layer(c, 0);
        });
        ELSEWHERE.store(true, SeqCst);
    }

    /// Nobody uses it any more, and nothing has changed the lower layer.
    fn leave(self) {
        ELSEWHERE.store(false, SeqCst);
        if self == Place::Disk {
            return;
        }
        alone(|c| {
            c.umount(MOUNTED, 0).unwrap_or_else(|e| panic!("somebody still uses it: {e:?}"));
            c.rmdir(MOUNTED);
            if self == Place::Memory {
                return;
            }
            for k in 0..FILES_BELOW {
                let fd = c.open(&below(k), O_RDONLY).unwrap_or_else(|e| panic!("{e:?}"));
                for i in 0..CELLS_BELOW {
                    assert!(c.pread(fd, i * CELL_STEP) == Some(cell_below(k, i)), "somebody has written to the lower layer");
                }
                assert!(c.pread(fd, CELLS_BELOW * CELL_STEP).is_none());
                c.close(fd);
            }
            c.umount(LAYERS, 0).unwrap_or_else(|e| panic!("somebody still uses the layers: {e:?}"));
            c.rmdir(LAYERS);
        });
    }
}

/// Mounts the overlay with an upper layer that has nothing yet.
fn put_layer(c: &Cpu, number: u64) {
    let of = |what| format!("{LAYERS}/{what}{number}");
    ["upper", "work"].map(|d| c.mkdir(&of(d)));
    c.must_mount("some", MOUNTED, "overlay", &format!("lowerdir={LAYERS}/lower,upperdir={},workdir={}", of("upper"), of("work")));
}

/// Files that the lower layer of an overlay has from the beginning, for `layers`.
const FILES_BELOW: u64 = 6;
const CELLS_BELOW: u64 = 40;
/// So that they are on several pages.
const CELL_STEP: u64 = 520;
fn below(k: u64) -> String {
    format!("{LAYERS}/lower/below{k}")
}
fn cell_below(k: u64, i: u64) -> u64 {
    1 << 32 | k << 16 | i
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        let x = self.0;
        (x ^ x >> 33).wrapping_mul(0xff51_afd7_ed55_8ccd) ^ x >> 29
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 8) % n
    }
}

/// A thread: its CPU, its task, its process, and the way into the kernel.
struct Cpu {
    id: usize,
    rng: Rng,
    task: Arc<Task>,
    p: Arc<Process>,
    args: u64,
    end: Instant,
}

impl Cpu {
    fn go(&self) -> bool {
        Instant::now() < self.end
    }
    fn call(&self, nr: u64, a: [u64; 6]) -> Res {
        let r = syscall::file::call(nr, &a).unwrap();
        vfs::tick();
        assert!(crate::sync::cells_lent() == 0);
        r
    }
    fn path(&self, k: u64, name: &str) -> u64 {
        let at = self.args + k * 256;
        let ours = name.starts_with('/') && !name.starts_with("/proc");
        let dir = if ELSEWHERE.load(Relaxed) && ours { MOUNTED } else { "" };
        let name = [dir, name].concat();
        self.p.space.copy_out(at, &[name.as_bytes(), b"\0"].concat()).unwrap_or_else(|e| panic!("{e:?}"));
        at
    }
    fn open(&self, name: &str, flags: u32) -> Res<i32> {
        self.call(2, [self.path(0, name), flags as u64, 0o644, 0, 0, 0]).map(|n| n as i32)
    }
    fn close(&self, fd: i32) {
        self.call(3, [fd as u64, 0, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("close {fd}: {e:?}"));
    }
    fn unlink(&self, name: &str) -> Res {
        self.call(87, [self.path(0, name), 0, 0, 0, 0, 0])
    }
    fn rename(&self, from: &str, to: &str) -> Res {
        self.call(82, [self.path(0, from), self.path(1, to), 0, 0, 0, 0])
    }
    fn link(&self, from: &str, to: &str) -> Res {
        self.call(86, [self.path(0, from), self.path(1, to), 0, 0, 0, 0])
    }
    fn mount(&self, what: &str, at: &str, kind: &str, flags: u64) -> Res {
        self.call(165, [self.path(0, what), self.path(1, at), self.path(2, kind), flags, 0, 0])
    }
    fn must_mount(&self, what: &str, at: &str, kind: &str, options: &str) {
        let a = [self.path(0, what), self.path(1, at), self.path(2, kind), 0, self.path(3, options), 0];
        self.call(165, a).unwrap_or_else(|e| panic!("mount of {kind} at {at}: {e:?}"));
    }
    fn mkdir(&self, name: &str) {
        self.call(83, [self.path(0, name), 0o755, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("mkdir {name}: {e:?}"));
    }
    fn rmdir(&self, name: &str) {
        self.call(84, [self.path(0, name), 0, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("rmdir {name}: {e:?}"));
    }
    fn umount(&self, at: &str, flags: u64) -> Res {
        self.call(166, [self.path(0, at), flags, 0, 0, 0, 0])
    }
    fn truncate(&self, fd: i32, len: u64) {
        self.call(77, [fd as u64, len, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("ftruncate: {e:?}"));
    }
    /// The 8 bytes at `off`, or None behind the end of the file.
    fn pread(&self, fd: i32, off: u64) -> Option<u64> {
        let at = self.args + 2048;
        match self.call(17, [fd as u64, at, 8, off, 0, 0]) {
            Ok(8) => Some(self.p.space.get::<u64>(at).unwrap_or_else(|e| panic!("{e:?}"))),
            Ok(0) => None,
            r => panic!("pread at {off}: {r:?}"),
        }
    }
    fn pwrite(&self, fd: i32, off: u64, v: u64) {
        let at = self.args + 2048;
        self.p.space.put(at, &v).unwrap_or_else(|e| panic!("{e:?}"));
        let r = self.call(18, [fd as u64, at, 8, off, 0, 0]);
        assert!(r == Ok(8), "pwrite at {off}: {r:?}");
    }
    fn file(&self, fd: i32) -> Res<Arc<dyn File>> {
        self.p.files.with(|f| f.clone()).get(fd)
    }
    /// What `mmap` maps.
    fn pages_of(&self, fd: i32) -> Arc<Inode> {
        let f = self.file(fd).unwrap_or_else(|e| panic!("{e:?}"));
        f.place().unwrap().for_mapping().pages().clone()
    }
    fn lock(&self, fd: i32, cmd: u64, kind: u16, start: u64, len: u64) -> Res {
        let at = self.args + 2048;
        self.p.space.put(at, &[kind as u64, start, len, 0]).unwrap_or_else(|e| panic!("{e:?}"));
        self.call(72, [fd as u64, cmd, at, 0, 0, 0])
    }
}

fn new_process() -> Arc<Process> {
    static PID: AtomicU32 = AtomicU32::new(100);
    let ctx = FsCtx::initial();
    Process::new(PID.fetch_add(1, Relaxed), FdTable::new(), ctx)
}

/// Runs `f` on `n` CPUs. With `threads` they are threads of one process.
fn on_cpus(n: usize, threads: bool, time: Duration, seed: u64, f: impl Fn(&mut Cpu) + Sync) {
    percpu::COUNT.store(n + 1, SeqCst);
    let start = Barrier::new(n);
    let one = new_process();
    std::thread::scope(|s| {
        for id in 0..n {
            let (f, start, one) = (&f, &start, &one);
            s.spawn(move || {
                percpu::become_cpu(id + 1);
                let p = if threads { one.clone() } else { new_process() };
                let task = sched::become_task(id as u32 + 1, Some(p.clone()));
                let args = ARGS + id as u64 * ARG_PAGES * PAGE;
                p.space.map(args, ARG_PAGES, None);
                start.wait();
                let rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(id as u64) | 1);
                let mut c = Cpu { id, rng, task, p: p.clone(), args, end: Instant::now() + time };
                c.rng.next();
                f(&mut c);
                if !threads {
                    p.exit();
                    vfs::tick();
                }
                drop((c, p));
                sched::no_task();
            });
        }
    });
    one.exit();
    vfs::tick();
}

/// Runs something once, as a process of its own.
fn alone(f: impl Fn(&mut Cpu) + Sync) {
    on_cpus(1, false, Duration::from_secs(60), 1, f);
}

/// Runs the file system for one thread, to look at the disk afterwards.
struct Plain;
struct Alone<T>(Mutex<T>);
impl ondol_fs::Host for Plain {
    type Page = crate::mm::Frame;
    type Lock<T: Send + 'static> = Alone<T>;
    type Event = Count;
    fn now() -> i64 {
        0
    }
    fn nudge() {}
}
impl<T: Send + 'static> ondol_fs::Lock<T> for Alone<T> {
    type Guard<'a> = std::sync::MutexGuard<'a, T>;
    fn new(value: T) -> Self {
        Alone(Mutex::new(value))
    }
    fn lock(&self) -> Self::Guard<'_> {
        self.0.lock().unwrap()
    }
}
struct Count(AtomicU64);
impl ondol_fs::Event for Count {
    fn new() -> Self {
        Count(AtomicU64::new(0))
    }
    fn seen(&self) -> u64 {
        self.0.load(SeqCst)
    }
    fn wait(&self, seen: u64) {
        assert!(self.seen() != seen, "nobody is there to wait for");
    }
    fn raise(&self) {
        self.0.fetch_add(1, SeqCst);
    }
}

pub fn run(time: Duration, what: &str, seed: u64) {
    let all: [(&str, fn(usize, Duration, u64)); 10] = [
        ("coherent", coherent),
        ("names", names),
        ("identity", identity),
        ("locks", locks),
        ("exits", exits),
        ("descriptors", descriptors),
        ("append", append),
        ("programs", programs),
        ("mounts", mounts),
        ("layers", layers),
    ];
    let mut before = None;
    for (name, f) in all.iter().filter(|(n, _)| n.contains(what)) {
        for (n, place) in [2, 3, 4].into_iter().flat_map(|n| [Place::Disk, Place::Memory, Place::LayersInMemory, Place::LayersOnDisk].map(|p| (n, p))) {
            if *name == "layers" && !matches!(place, Place::LayersInMemory | Place::LayersOnDisk) {
                continue;
            }
            let began = Instant::now();
            place.enter();
            f(n, time, seed + n as u64);
            place.leave();
            if let Err(e) = vfs::sync_all() {
                panic!("sync: {e:?}");
            }
            vfs::shrink(1 << 20);
            // Whatever a test has used is free again. The first one may leave a little for good.
            let free = frame::free_pages();
            let least = *before.get_or_insert(free);
            assert!(free + 40 >= least, "{least} free frames before, {free} now");
            println!("ok   {name} on {n} CPUs, {place:?}, in {:.1} s", began.elapsed().as_secs_f64());
        }
    }
    vfs::shutdown();
    let again = ondol_fs::Fs::<Plain, _>::mount(crate::drivers::root_disk().0, ondol_fs::Limits { cache_pages: 1000 });
    let (fs, report) = again.unwrap_or_else(|e| panic!("the disk does not mount again: errno {}", e.0));
    let mut names = Vec::new();
    let _ = fs.readdir(ondol_fs::ROOT, 0, &mut |n, _, _, _| {
        names.push(String::from_utf8_lossy(n).into_owned());
        true
    });
    assert!(names.iter().all(|n| [".", "..", "dev", "proc", "sys"].contains(&&**n)), "left on the disk: {names:?}");
    println!("ok   the disk mounts again, {report:?}");
}

// ---------------------------------------------------------------------------------------------------------------

/// What was written through a mapping or with pwrite shows in every other way of looking at it, as soon as the
/// store or the call is over, and what was cut off does not come back.
fn coherent(n: usize, time: Duration, seed: u64) {
    const PAGES: usize = 6;
    #[derive(Default)]
    struct Slot {
        /// `cuts` when this was written, and the value: it can be seen from now on.
        done: Mutex<(u64, u64)>,
        /// Values up to this one were there before the last cut and must be gone.
        floor: AtomicU64,
    }
    let slots: Vec<Vec<Slot>> = (0..PAGES).map(|_| (0..n).map(|_| Slot::default()).collect()).collect();
    // Odd while the file is being cut.
    let cuts = AtomicU64::new(0);
    let checked = AtomicU64::new(0);
    alone(|c| {
        let fd = c.open("/coherent", O_RDWR | O_CREAT | O_TRUNC).unwrap_or_else(|e| panic!("{e:?}"));
        c.truncate(fd, PAGES as u64 * PAGE);
    });
    on_cpus(n, false, time, seed, |c| {
        let mut fd = c.open("/coherent", O_RDWR).unwrap_or_else(|e| panic!("{e:?}"));
        let map = |c: &Cpu, fd| {
            let inode = c.pages_of(fd);
            c.p.space.map(MAPS, PAGES as u64, Some((inode, 0)));
        };
        map(c, fd);
        let mut mine = [0u64; PAGES];
        while c.go() {
            for _ in 0..50 {
                let page = c.rng.below(PAGES as u64) as usize;
                let who = c.rng.below(n as u64) as usize;
                let at = |who: usize| page as u64 * PAGE + 8 * who as u64;
                match c.rng.below(100) {
                    0 if c.id == 0 => {
                        let first = c.rng.below(PAGES as u64);
                        cuts.fetch_add(1, SeqCst);
                        let seen: Vec<Vec<u64>> = slots.iter().map(|p| p.iter().map(|s| s.done.lock().unwrap().1).collect()).collect();
                        c.truncate(fd, first * PAGE);
                        c.truncate(fd, PAGES as u64 * PAGE);
                        for p in first as usize..PAGES {
                            for (s, v) in slots[p].iter().zip(&seen[p]) {
                                s.floor.store(*v, SeqCst);
                            }
                        }
                        cuts.fetch_add(1, SeqCst);
                    }
                    0 if c.id == 1 => {
                        // The index lets go of pages while they are in use.
                        vfs::shrink(8);
                    }
                    1 => {
                        c.close(fd);
                        fd = c.open("/coherent", O_RDWR).unwrap_or_else(|e| panic!("{e:?}"));
                        c.p.space.unmap(MAPS);
                        map(c, fd);
                    }
                    2 => {
                        let _ = c.call(74, [fd as u64, 0, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("fsync: {e:?}"));
                    }
                    3..40 => {
                        let before = cuts.load(SeqCst);
                        mine[page] += 1;
                        let v = mine[page];
                        if c.rng.below(2) == 0 {
                            // Fails while the page is behind the end of the file.
                            if c.p.space.store64(MAPS + at(c.id), v).is_err() {
                                assert!(before % 2 == 1 || cuts.load(SeqCst) != before, "no page {page} to store to");
                                continue;
                            }
                        } else {
                            c.pwrite(fd, at(c.id), v);
                        }
                        *slots[page][c.id].done.lock().unwrap() = (before, v);
                    }
                    _ => {
                        let s = &slots[page][who];
                        let (when, least) = *s.done.lock().unwrap();
                        let before = cuts.load(SeqCst);
                        let floor = s.floor.load(SeqCst);
                        let how = c.rng.below(2);
                        let v = if how == 0 { c.p.space.load64(MAPS + at(who)).ok() } else { c.pread(fd, at(who)) };
                        if before % 2 == 1 || cuts.load(SeqCst) != before {
                            continue; // being cut
                        }
                        let v = v.unwrap_or_else(|| panic!("page {page} is missing"));
                        let how = ["a mapping", "pread"][how as usize];
                        assert!(v == 0 || v > floor, "{how} shows {v} in page {page}, but everything up to {floor} was cut off");
                        assert!(when != before || v >= least, "{how} shows {v} in page {page} after {least} was written");
                        checked.fetch_add(1, Relaxed);
                    }
                }
            }
        }
    });
    assert!(checked.load(Relaxed) > 1000, "only {} looks", checked.load(Relaxed));
    alone(|c| {
        c.unlink("/coherent").unwrap_or_else(|e| panic!("{e:?}"));
    });
}

/// A name that is only ever replaced is always there, O_EXCL has one winner, and names that nobody else uses
/// behave as if one were alone.
fn names(n: usize, time: Duration, seed: u64) {
    let holder = AtomicI32::new(-1);
    alone(|c| {
        let fd = c.open("/always", O_RDWR | O_CREAT).unwrap_or_else(|e| panic!("{e:?}"));
        c.pwrite(fd, 0, 1);
        c.close(fd);
        c.call(83, [c.path(0, "/dir"), 0o755, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("{e:?}"));
    });
    on_cpus(n, false, time, seed, |c| {
        let own = format!("/dir/own{}", c.id);
        let other = format!("/dir/other{}", c.id);
        while c.go() {
            match c.rng.below(8) {
                0 => {
                    let fd = c.open(&own, O_RDWR | O_CREAT | O_EXCL).unwrap_or_else(|e| panic!("{own}: {e:?}"));
                    c.pwrite(fd, 0, c.id as u64 + 2);
                    c.close(fd);
                    c.rename(&own, "/always").unwrap_or_else(|e| panic!("rename: {e:?}"));
                    assert!(c.open(&own, O_RDONLY) == Err(Errno::ENOENT));
                }
                1..4 => {
                    let flags = [O_RDONLY, O_RDWR, O_RDWR | O_CREAT][c.rng.below(3) as usize];
                    let fd = c.open("/always", flags).unwrap_or_else(|e| panic!("/always: {e:?}"));
                    let v = c.pread(fd, 0);
                    assert!(v.is_some_and(|v| v >= 1 && v < 2 + n as u64), "/always holds {v:?}");
                    c.close(fd);
                }
                4 => match c.open("/dir/lock", O_WRONLY | O_CREAT | O_EXCL) {
                    Ok(fd) => {
                        assert!(holder.swap(c.id as i32, SeqCst) == -1, "two made /dir/lock");
                        assert!(holder.swap(-1, SeqCst) == c.id as i32);
                        c.close(fd);
                        c.unlink("/dir/lock").unwrap_or_else(|e| panic!("unlink: {e:?}"));
                    }
                    Err(Errno::EEXIST) => {}
                    Err(e) => panic!("{e:?}"),
                },
                5 => {
                    match c.link("/always", &other) {
                        // The file was replaced after it had been found. Linux says this as well.
                        Err(Errno::ENOENT) => continue,
                        r => r.unwrap_or_else(|e| panic!("link: {e:?}")),
                    };
                    let fd = c.open(&other, O_RDONLY).unwrap_or_else(|e| panic!("{other}: {e:?}"));
                    c.unlink(&other).unwrap_or_else(|e| panic!("unlink: {e:?}"));
                    assert!(c.pread(fd, 0).is_some());
                    let (through, back) = (format!("/proc/{}/fd/{fd}", c.p.pid), c.open(&format!("/proc/{}/fd/{fd}", c.p.pid), O_RDONLY));
                    let back = back.unwrap_or_else(|e| panic!("{through}: {e:?}"));
                    assert!(c.pread(back, 0).is_some());
                    c.close(back);
                    c.close(fd);
                }
                6 => {
                    // A directory that goes away while one is in it.
                    let dir = format!("/dir/d{}", c.id);
                    c.call(83, [c.path(0, &dir), 0o755, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("mkdir: {e:?}"));
                    c.call(80, [c.path(0, &dir), 0, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("chdir: {e:?}"));
                    c.call(84, [c.path(0, &dir), 0, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("rmdir: {e:?}"));
                    assert!(c.open("x", O_RDWR | O_CREAT) == Err(Errno::ENOENT));
                    let link = format!("/proc/{}/cwd/y", c.p.pid);
                    assert!(c.open(&link, O_RDONLY) == Err(Errno::ENOENT));
                    c.call(80, [c.path(0, "/"), 0, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("chdir: {e:?}"));
                }
                _ => {
                    // Others' links, whose processes may be gone.
                    for pid in crate::proc::pid_list() {
                        let which = ["cwd", "root", "fd/3", "maps"][c.rng.below(4) as usize];
                        let link = c.path(0, &format!("/proc/{pid}/{which}"));
                        let _ = c.call(89, [link, c.args + 1024, 200, 0, 0, 0]);
                        let _ = c.call(4, [link, c.args + 1024, 0, 0, 0, 0]);
                    }
                    let fd = c.open("/dir", O_RDONLY | O_DIRECTORY).unwrap_or_else(|e| panic!("{e:?}"));
                    c.call(217, [fd as u64, c.args + PAGE, 8192, 0, 0, 0]).unwrap_or_else(|e| panic!("getdents: {e:?}"));
                    c.close(fd);
                }
            }
        }
        let _ = c.unlink(&own);
    });
    alone(|c| {
        c.unlink("/always").unwrap_or_else(|e| panic!("{e:?}"));
        c.call(84, [c.path(0, "/dir"), 0, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("rmdir /dir: {e:?}"));
    });
}

/// One file is one inode, however often it is opened, closed and removed, and its length is always the right one.
fn identity(n: usize, time: Duration, seed: u64) {
    let files = 3;
    let lengths: Vec<Mutex<u64>> = (0..files).map(|_| Mutex::new(0)).collect();
    on_cpus(n, false, time, seed, |c| {
        while c.go() {
            let k = c.rng.below(files);
            let name = format!("/id{k}");
            match c.rng.below(6) {
                0 => {
                    let mut len = lengths[k as usize].lock().unwrap();
                    let _ = c.unlink(&name);
                    *len = 0;
                }
                1 => {
                    // Nobody else changes it now, but others open and close it all the time.
                    let mut len = lengths[k as usize].lock().unwrap();
                    let fd = c.open(&name, O_RDWR | O_CREAT).unwrap_or_else(|e| panic!("{e:?}"));
                    let end = c.call(8, [fd as u64, 0, SEEK_END as u64, 0, 0, 0]).unwrap_or_else(|e| panic!("{e:?}")) as u64;
                    assert!(end == *len, "{name} has {end} bytes, not {len}");
                    *len = c.rng.below(4 * PAGE);
                    c.truncate(fd, *len);
                    c.close(fd);
                }
                _ => {
                    let (a, b) = match (c.open(&name, O_RDONLY), c.open(&name, O_RDONLY)) {
                        (Ok(a), Ok(b)) => (a, b),
                        (one, other) => {
                            one.into_iter().chain(other).for_each(|fd| c.close(fd));
                            continue;
                        }
                    };
                    let get = |fd| c.pages_of(fd);
                    let (x, y) = (get(a), get(b));
                    // The name may have gone to a new file in between.
                    assert!(Arc::ptr_eq(&x, &y) || x.dev_ino() != y.dev_ino(), "two inodes for one file");
                    c.close(a);
                    c.close(b);
                }
            }
        }
    });
    alone(|c| {
        for k in 0..files {
            let _ = c.unlink(&format!("/id{k}"));
        }
    });
}

/// Nobody has a lock together with somebody it excludes, waiting ends, and a process that is gone has no locks.
fn locks(n: usize, time: Duration, seed: u64) {
    const RANGES: usize = 4;
    const SETLK: u64 = 6;
    const SETLKW: u64 = 7;
    const WHOLE: usize = 1000;
    // Readers count one, writers a thousand.
    let inside: Vec<AtomicU32> = (0..RANGES).map(|_| AtomicU32::new(0)).collect();
    let taken = AtomicU64::new(0);
    alone(|c| {
        c.open("/locks", O_RDWR | O_CREAT).unwrap_or_else(|e| panic!("{e:?}"));
    });
    on_cpus(n, false, time, seed, |c| {
        let mut fd = c.open("/locks", O_RDWR).unwrap_or_else(|e| panic!("{e:?}"));
        while c.go() {
            // Always from low to high, so there is no circle.
            let mut have = Vec::new();
            for r in 0..RANGES {
                let write = c.rng.below(2) == 1;
                let kind = write as u16;
                match c.rng.below(3) {
                    0 => continue,
                    1 => match c.lock(fd, SETLK, kind, r as u64 * 10, 10) {
                        Ok(_) => {}
                        Err(Errno::EAGAIN) => continue,
                        Err(e) => panic!("F_SETLK: {e:?}"),
                    },
                    _ => {
                        c.lock(fd, SETLKW, kind, r as u64 * 10, 10).unwrap_or_else(|e| panic!("F_SETLKW: {e:?}"));
                    }
                }
                let weight = if write { WHOLE as u32 } else { 1 };
                let was = inside[r].fetch_add(weight, SeqCst);
                assert!(if write { was == 0 } else { was < WHOLE as u32 }, "range {r}: {was} inside, one more with write {write}");
                have.push((r, weight));
                taken.fetch_add(1, Relaxed);
            }
            let way = c.rng.below(3);
            for (r, weight) in &have {
                inside[*r].fetch_sub(*weight, SeqCst);
                if way == 0 {
                    c.lock(fd, SETLK, 2, *r as u64 * 10, 10).unwrap_or_else(|e| panic!("F_UNLCK: {e:?}"));
                }
            }
            if way == 1 {
                c.lock(fd, SETLK, 2, 0, 0).unwrap_or_else(|e| panic!("F_UNLCK: {e:?}"));
            } else if way == 2 {
                // Any descriptor of the file will do.
                let other = c.open("/locks", O_RDONLY).unwrap_or_else(|e| panic!("{e:?}"));
                let (stays, goes) = if c.rng.below(2) == 0 { (fd, other) } else { (fd, other) };
                c.close(goes);
                fd = stays;
            }
        }
    });
    assert!(taken.load(Relaxed) > 1000);
    alone(|c| {
        let fd = c.open("/locks", O_RDWR).unwrap_or_else(|e| panic!("{e:?}"));
        c.lock(fd, SETLK, 1, 0, 0).unwrap_or_else(|e| panic!("a lock was left: {e:?}"));
        c.unlink("/locks").unwrap_or_else(|e| panic!("{e:?}"));
    });
}

/// Once the last process with a table is gone its files are closed and its locks are free, no matter who else is
/// looking at the table or at an open file.
fn exits(n: usize, time: Duration, seed: u64) {
    const SETLK: u64 = 6;
    let shown: Mutex<Option<Arc<FdTable>>> = Mutex::new(None);
    let rounds = AtomicU64::new(0);
    let looks = AtomicU64::new(0);
    alone(|c| {
        c.open("/exits", O_RDWR | O_CREAT).unwrap_or_else(|e| panic!("{e:?}"));
    });
    on_cpus(n, false, time, seed, |c| {
        if c.id > 0 {
            while c.go() {
                let Some(table) = shown.lock().unwrap().clone() else { continue };
                let file = table.get(0);
                looks.fetch_add(file.is_ok() as u64, Relaxed);
                for _ in 0..c.rng.below(2000) {
                    std::hint::spin_loop();
                }
            }
            return;
        }
        let fd = c.open("/exits", O_RDWR).unwrap_or_else(|e| panic!("{e:?}"));
        let me = c.p.clone();
        let turn_into = |c: &mut Cpu, p: &Arc<Process>| {
            c.task = sched::become_task(1, Some(p.clone()));
            c.p = p.clone();
        };
        while c.go() {
            let child = new_process();
            child.space.map(c.args, ARG_PAGES, None);
            turn_into(c, &child);
            let theirs = c.open("/exits", O_RDWR).unwrap_or_else(|e| panic!("{e:?}"));
            assert!(theirs == 0);
            c.lock(theirs, SETLK, 1, 0, 0).unwrap_or_else(|e| panic!("{e:?}"));
            let table = child.files.with(|f| f.clone());
            *shown.lock().unwrap() = Some(table.clone());
            // Sometimes there is a second one, as after clone with CLONE_FILES.
            let twin = (c.rng.below(3) == 0).then(|| {
                table.enter();
                let ctx = FsCtx::initial();
                Process::new(child.pid + 1_000_000_000, table.clone(), ctx)
            });
            drop(table);
            for _ in 0..c.rng.below(2000) {
                std::hint::spin_loop();
            }
            child.exit();
            if let Some(twin) = twin {
                turn_into(c, &me);
                assert!(c.lock(fd, SETLK, 1, 0, 0) == Err(Errno::EAGAIN), "a lock went before the last user of the table");
                turn_into(c, &twin);
                twin.exit();
            }
            turn_into(c, &me);
            c.lock(fd, SETLK, 1, 0, 0).unwrap_or_else(|e| panic!("the locks of a process that is gone: {e:?}"));
            c.lock(fd, SETLK, 2, 0, 0).unwrap_or_else(|e| panic!("{e:?}"));
            *shown.lock().unwrap() = None;
            rounds.fetch_add(1, Relaxed);
        }
    });
    assert!(rounds.load(Relaxed) > 100 && looks.load(Relaxed) > 100);
    alone(|c| {
        c.unlink("/exits").unwrap_or_else(|e| panic!("{e:?}"));
    });
}

/// Threads that share a table never get the same number, and nothing is left at the end.
fn descriptors(n: usize, time: Duration, seed: u64) {
    alone(|c| {
        for k in 0..n {
            let fd = c.open(&format!("/fd{k}"), O_RDWR | O_CREAT).unwrap_or_else(|e| panic!("{e:?}"));
            c.pwrite(fd, 0, k as u64);
        }
    });
    on_cpus(n, true, time, seed, |c| {
        let name = format!("/fd{}", c.id);
        let mut mine = Vec::new();
        while c.go() {
            match c.rng.below(5) {
                0 | 1 if mine.len() < 20 => mine.push(c.open(&name, O_RDWR).unwrap_or_else(|e| panic!("{e:?}"))),
                2 if !mine.is_empty() => {
                    let fd = mine[c.rng.below(mine.len() as u64) as usize];
                    mine.push(c.call(32, [fd as u64, 0, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("dup: {e:?}")) as i32);
                }
                3 if mine.len() > 1 => {
                    // Nobody else uses either of the two.
                    let (a, b) = (mine[0], mine[1]);
                    c.call(33, [a as u64, b as u64, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("dup2: {e:?}"));
                }
                _ if !mine.is_empty() => {
                    let fd = mine.swap_remove(c.rng.below(mine.len() as u64) as usize);
                    let v = c.pread(fd, 0);
                    assert!(v == Some(c.id as u64), "descriptor {fd} of {} belongs to {v:?}", c.id);
                    c.close(fd);
                }
                _ => {}
            }
        }
        for fd in mine {
            assert!(c.pread(fd, 0) == Some(c.id as u64));
            c.close(fd);
        }
        let left = c.p.files.with(|f| f.clone()).list();
        assert!(left.len() <= 20 * 4 + 80);
    });
    alone(|c| {
        for k in 0..n {
            c.unlink(&format!("/fd{k}")).unwrap_or_else(|e| panic!("{e:?}"));
        }
    });
}

/// Writes with O_APPEND do not overwrite each other, and writes through one open file do not either.
fn append(n: usize, time: Duration, seed: u64) {
    let counts: Vec<AtomicU64> = (0..n).map(|_| AtomicU64::new(0)).collect();
    alone(|c| {
        c.open("/append", O_RDWR | O_CREAT | O_TRUNC).unwrap_or_else(|e| panic!("{e:?}"));
    });
    on_cpus(n, false, time.min(Duration::from_millis(500)), seed, |c| {
        let fd = c.open("/append", O_WRONLY | O_APPEND).unwrap_or_else(|e| panic!("{e:?}"));
        let at = c.args + PAGE;
        let mut k = 0;
        while c.go() && k < 100_000 {
            // Records of different lengths that say whose they are, which one, and how long.
            let words = 3 + c.rng.below(20);
            let mut rec = vec![(c.id as u64) << 32 | words, k];
            rec.resize(words as usize, c.id as u64 ^ k);
            let raw: Vec<u8> = rec.iter().flat_map(|w| w.to_le_bytes()).collect();
            c.p.space.copy_out(at, &raw).unwrap_or_else(|e| panic!("{e:?}"));
            let r = c.call(1, [fd as u64, at, raw.len() as u64, 0, 0, 0]);
            assert!(r == Ok(raw.len()), "write: {r:?}");
            k += 1;
        }
        counts[c.id].store(k, SeqCst);
    });
    alone(|c| {
        let fd = c.open("/append", O_RDONLY).unwrap_or_else(|e| panic!("{e:?}"));
        let size = c.call(8, [fd as u64, 0, SEEK_END as u64, 0, 0, 0]).unwrap_or_else(|e| panic!("{e:?}")) as u64;
        let inode = c.pages_of(fd);
        let mut raw = vec![0; size as usize];
        assert!(inode.read_at(0, &mut raw) == Ok(raw.len()));
        let words: Vec<u64> = raw.chunks(8).map(|b| u64::from_le_bytes(b.try_into().unwrap())).collect();
        let mut next = vec![0; n];
        let mut at = 0;
        while at < words.len() {
            let (who, len, k) = ((words[at] >> 32) as usize, words[at] as u32 as usize, words[at + 1]);
            assert!(who < n && len >= 3 && k == next[who], "record at word {at}: {who} {len} {k}");
            assert!(words[at + 2..at + len].iter().all(|&w| w == who as u64 ^ k), "torn record at word {at}");
            next[who] += 1;
            at += len;
        }
        for (a, b) in next.iter().zip(&counts) {
            assert!(*a == b.load(SeqCst), "{a} records of {}", b.load(SeqCst));
        }
        c.unlink("/append").unwrap_or_else(|e| panic!("{e:?}"));
    });
}

/// A file is never both run and open for writing.
fn programs(n: usize, time: Duration, seed: u64) {
    let running = AtomicI32::new(0);
    let writing = AtomicI32::new(0);
    alone(|c| {
        let fd = c.open("/program", O_RDWR | O_CREAT).unwrap_or_else(|e| panic!("{e:?}"));
        c.call(91, [fd as u64, 0o755, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("{e:?}"));
    });
    on_cpus(n, false, time.min(Duration::from_millis(500)), seed, |c| {
        let ctx = c.p.fs.with(|f| f.clone()).with(|f| f.clone());
        while c.go() {
            if c.rng.below(2) == 0 {
                let name: &[u8] = if ELSEWHERE.load(Relaxed) { b"/mounted/program" } else { b"/program" };
                match vfs::open_program(&ctx, name) {
                    Ok(exe) => {
                        running.fetch_add(1, SeqCst);
                        assert!(writing.load(SeqCst) == 0, "runs what somebody writes to");
                        let again = exe.clone();
                        drop(exe);
                        assert!(writing.load(SeqCst) == 0, "runs what somebody writes to");
                        running.fetch_sub(1, SeqCst);
                        drop(again);
                    }
                    Err(e) => assert!(e == Errno::ETXTBSY, "{e:?}"),
                }
                vfs::tick();
            } else {
                match c.open("/program", O_RDWR) {
                    Ok(fd) => {
                        writing.fetch_add(1, SeqCst);
                        assert!(running.load(SeqCst) == 0, "writes to what somebody runs");
                        writing.fetch_sub(1, SeqCst);
                        c.close(fd);
                    }
                    Err(e) => assert!(e == Errno::ETXTBSY, "{e:?}"),
                }
            }
        }
    });
    alone(|c| {
        c.unlink("/program").unwrap_or_else(|e| panic!("{e:?}"));
    });
}

/// Mounts come and go under everybody's feet, in several namespaces, and in the end nothing is left of them.
fn mounts(n: usize, time: Duration, seed: u64) {
    const DIRS: u64 = 4;
    const DETACH: u64 = 2;
    let (mounted, wrote) = (AtomicU64::new(0), AtomicU64::new(0));
    // Whoever has one of the directories for a root makes the others in there.
    fn clear(c: &Cpu, n: usize, dir: &str) {
        for who in 0..n {
            let _ = c.unlink(&format!("{dir}/file{who}"));
            let _ = c.unlink(&format!("{dir}/moved{who}"));
        }
        let gone = c.call(84, [c.path(0, dir), 0, 0, 0, 0, 0]);
        if gone == Err(Errno::ENOTEMPTY) {
            (0..DIRS).for_each(|k| clear(c, n, &format!("{dir}/m{k}")));
            let gone = c.call(84, [c.path(0, dir), 0, 0, 0, 0, 0]);
            assert!(gone.is_ok(), "{gone:?} for {dir}");
        }
    }
    let lines = |c: &Cpu| {
        let fd = c.open("/proc/self/mountinfo", O_RDONLY)?;
        let at = c.args + 4 * PAGE;
        let mut len = 0;
        while let len_now @ 1.. = c.call(0, [fd as u64, at, 8 * PAGE, 0, 0, 0])? {
            let mut raw = vec![0; len_now];
            c.p.space.copy_in(at, &mut raw)?;
            len += raw.iter().filter(|&&b| b == b'\n').count();
        }
        c.close(fd);
        Ok::<_, Errno>(len)
    };
    let at_first = Mutex::new(0);
    alone(|c| {
        for k in 0..DIRS {
            c.call(83, [c.path(0, &format!("/m{k}")), 0o755, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("{e:?}"));
        }
        *at_first.lock().unwrap() = lines(c).unwrap_or_else(|e| panic!("{e:?}"));
    });
    on_cpus(n, false, time, seed, |c| {
        let fs = c.p.fs.with(|f| f.clone());
        let own = |fs: &crate::sync::KCell<FsCtx>, ctx: FsCtx| {
            let old = fs.replace(ctx);
            drop(old);
            vfs::tick();
        };
        if c.id > 1 {
            own(&fs, fs.with(|f| f.clone()).with_own_mounts().unwrap());
        }
        let mut held = Vec::new();
        while c.go() {
            let (a, b) = (c.rng.below(DIRS), c.rng.below(DIRS));
            let (da, db) = (format!("/m{a}"), format!("/m{b}"));
            let file = format!("{da}/file{}", c.id);
            let ro = c.rng.below(2);
            let r = match c.rng.below(20) {
                0 | 1 => c.mount("t", &da, "tmpfs", 0).inspect(|_| _ = mounted.fetch_add(1, Relaxed)),
                2 => c.mount(&da, &db, "", 4096),
                3 => c.mount(&da, &db, "", 4096 | 16384),
                4 => c.mount("", &da, "", 4096 | 32 | ro),
                5 => c.mount(&da, &db, "", 8192),
                6 => c.umount(&da, 0),
                7 | 8 => c.umount(&da, DETACH),
                9 => c.call(80, [c.path(0, &da), 0, 0, 0, 0, 0]),
                10 => c.call(80, [c.path(0, "/"), 0, 0, 0, 0, 0]),
                11 => c.call(84, [c.path(0, &da), 0, 0, 0, 0, 0]),
                12 => c.call(83, [c.path(0, &da), 0o755, 0, 0, 0, 0]),
                13 => c.rename(&file, &format!("{db}/moved{}", c.id)),
                14 => {
                    let at = c.args + 4 * PAGE;
                    c.call(89, [c.path(0, "/proc/self/cwd"), at, PAGE, 0, 0, 0]).and(c.call(79, [at, PAGE, 0, 0, 0, 0]))
                }
                15 => lines(c),
                16 if c.id > 1 || c.rng.below(4) == 0 => {
                    own(&fs, fs.with(|f| f.clone()).with_own_mounts().unwrap());
                    let dot = c.path(0, ".");
                    let r = match c.rng.below(3) {
                        0 => c.call(80, [c.path(0, &da), 0, 0, 0, 0, 0]).and_then(|_| c.call(155, [dot, dot, 0, 0, 0, 0])).and_then(|_| c.umount(".", DETACH)),
                        _ => Ok(0),
                    };
                    if c.rng.below(3) == 0 {
                        own(&fs, FsCtx::initial());
                    }
                    r
                }
                17 if held.len() < 8 => c.open(&file, O_RDWR | O_CREAT).map(|fd| {
                    held.push(fd);
                    0
                }),
                18 if !held.is_empty() => {
                    let k = c.rng.below(held.len() as u64) as usize;
                    c.close(held.swap_remove(k));
                    Ok(0)
                }
                _ => match c.open(&file, O_RDWR | O_CREAT | O_TRUNC) {
                    Ok(fd) => {
                        // Whatever happens to the names, the open file is there.
                        for k in 0..3 {
                            c.pwrite(fd, k * PAGE, k + 1);
                        }
                        for k in 0..3 {
                            assert!(c.pread(fd, k * PAGE) == Some(k + 1));
                        }
                        c.close(fd);
                        wrote.fetch_add(1, Relaxed);
                        if c.rng.below(2) == 0 { c.unlink(&file) } else { Ok(0) }
                    }
                    Err(e) => Err(e),
                },
            };
            use Errno as E;
            let expected = [E::ENOENT, E::EROFS, E::EBUSY, E::EINVAL, E::ELOOP, E::EEXIST, E::EXDEV, E::ENOTEMPTY, E::ENOSPC, E::ENOTDIR];
            assert!(r.is_ok() || expected.contains(&r.unwrap_err()), "{r:?}");
        }
        for fd in held {
            c.close(fd);
        }
        own(&fs, FsCtx::initial());
    });
    assert!(mounted.load(Relaxed) > 10 && wrote.load(Relaxed) > 10);
    alone(|c| {
        for k in 0..DIRS {
            let dir = format!("/m{k}");
            while c.umount(&dir, DETACH).is_ok() {}
        }
        for k in 0..DIRS {
            clear(c, n, &format!("/m{k}"));
        }
        let left = lines(c).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(left == *at_first.lock().unwrap(), "{left} mounts are left");
    });
}

/// Whoever is the first to write to a file of the lower layer has it copied, while others open it, write to it as
/// well, rename and unlink it. What was in it is in the copy, and nobody's writing is lost.
fn layers(n: usize, time: Duration, seed: u64) {
    /// A file, whatever its name is, and by CPU the last thing that it has written.
    struct Known {
        names: Vec<String>,
        written: Vec<AtomicU64>,
    }
    let until = Instant::now() + time;
    let mut rounds = 0;
    while Instant::now() < until || rounds == 0 {
        rounds += 1;
        // Every round has an upper layer of its own.
        let known: Vec<Known> = (0..FILES_BELOW)
            .map(|k| Known { names: vec![format!("/below{k}"), format!("/moved{k}")], written: (0..n).map(|_| AtomicU64::new(0)).collect() })
            .collect();
        let gone: Vec<AtomicBool> = (0..FILES_BELOW).map(|_| AtomicBool::new(false)).collect();
        let copied = AtomicU64::new(0);
        // CPU `id` writes cell `id`, and everybody looks at all of them.
        let look = |c: &Cpu, k: u64, fd: i32, exact: bool| {
            for i in 0..CELLS_BELOW {
                let least = known[k as usize].written.get(i as usize).map_or(0, |w| w.load(SeqCst));
                let v = c.pread(fd, i * CELL_STEP).unwrap_or_else(|| panic!("file {k} is too short"));
                let old = cell_below(k, i);
                if i < n as u64 {
                    assert!(v == old && (least == 0 || !exact) || v != old && v >> 32 == 0 && v >= least, "cell {i} of file {k} has {v:#x} after {least}");
                } else {
                    assert!(v == old, "cell {i} of file {k} has {v:#x}");
                }
            }
        };
        on_cpus(n, false, Duration::from_secs(60), seed + rounds, |c| {
            for step in 1..30 {
                let k = c.rng.below(FILES_BELOW);
                let f = &known[k as usize];
                let name = &f.names[c.rng.below(2) as usize];
                let r = match c.rng.below(12) {
                    0 => c.rename(&f.names[0], &f.names[1]),
                    1 => c.rename(&f.names[1], &f.names[0]),
                    // It stays gone: nobody makes one with this name again.
                    2 if c.rng.below(8) == 0 && c.id == 0 => c.unlink(name).inspect(|_| gone[k as usize].store(true, SeqCst)),
                    3 => c.link(&f.names[0], &format!("/link{k}-{}", c.id)).and_then(|_| c.unlink(&format!("/link{k}-{}", c.id))),
                    4..7 => c.open(name, O_RDONLY).map(|fd| {
                        // It may still be the one below, which nobody writes to.
                        look(c, k, fd, false);
                        c.close(fd);
                        0
                    }),
                    how => c.open(name, O_RDWR).map(|fd| {
                        copied.fetch_add(1, Relaxed);
                        look(c, k, fd, true);
                        c.pwrite(fd, c.id as u64 * CELL_STEP, step);
                        f.written[c.id].store(step, SeqCst);
                        look(c, k, fd, true);
                        if how == 7 {
                            c.call(74, [fd as u64, 0, 0, 0, 0, 0]).unwrap_or_else(|e| panic!("fsync: {e:?}"));
                        }
                        c.close(fd);
                        0
                    }),
                };
                assert!(matches!(r, Ok(_) | Err(Errno::ENOENT)), "{r:?}");
            }
        });
        assert!(copied.load(Relaxed) > 0);
        alone(|c| {
            for k in 0..FILES_BELOW {
                let f = &known[k as usize];
                let there: Vec<&String> = f.names.iter().filter(|name| c.open(name, O_RDONLY).map(|fd| {
                    look(c, k, fd, true);
                    c.close(fd);
                }).is_ok()).collect();
                assert!(there.len() == !gone[k as usize].load(SeqCst) as usize, "file {k} has the names {there:?}");
                there.iter().for_each(|name| _ = c.unlink(name).unwrap_or_else(|e| panic!("unlink {name}: {e:?}")));
                f.names.iter().for_each(|name| assert!(c.open(name, O_RDONLY) == Err(Errno::ENOENT)));
            }
        });
        ELSEWHERE.store(false, SeqCst);
        alone(|c| {
            c.umount(MOUNTED, 0).unwrap_or_else(|e| panic!("{e:?}"));
            // Of the upper layer there is only what hides the lower one, and nothing half done.
            let of = |what| format!("{LAYERS}/{what}{}", rounds - 1);
            for k in 0..FILES_BELOW {
                c.unlink(&format!("{}/below{k}", of("upper"))).unwrap_or_else(|e| panic!("no whiteout for file {k}: {e:?}"));
            }
            [of("upper"), of("work") + "/work", of("work")].iter().for_each(|d| c.rmdir(d));
            put_layer(c, rounds);
        });
        ELSEWHERE.store(true, SeqCst);
    }
}

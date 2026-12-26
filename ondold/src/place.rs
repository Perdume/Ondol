//! Where the programs of the host live: namespaces of their own, a root that is an overlay, and a cgroup that keeps
//! enough memory for everybody else. A rewind makes a new one.

use ondol_calls::{self as calls, BIND, PRIVATE, RECURSIVE, Side};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const BOX: &str = "/sys/fs/cgroup/box";
pub const MAIN: &str = "main";
/// What a group hands down.
const DOWN: &str = "+memory +pids";
/// Where the new root is put together. Nobody else sees it.
const ROOT: &str = "/run/root";
/// Longer than any system call that cannot be interrupted takes.
const PATIENCE: Duration = Duration::from_secs(20);

/// Three namespaces, which live as long as this does.
struct Spaces {
    pids: File,
    mounts: File,
    groups: File,
}

impl Spaces {
    fn of(process: &str) -> io::Result<Spaces> {
        let open = |kind: &str| File::open(format!("/proc/{process}/ns/{kind}"));
        Ok(Spaces { pids: open("pid")?, mounts: open("mnt")?, groups: open("cgroup")? })
    }

    /// From now on this process sees these files, and its children are born there.
    fn enter(&self) -> io::Result<()> {
        calls::pids_for_children(self.pids.as_fd())?;
        calls::enter_groups(self.groups.as_fd())?;
        calls::enter_mounts(self.mounts.as_fd())
    }
}

pub struct Place {
    inside: Spaces,
    own: Spaces,
}

fn put(path: &Path, text: &str) -> io::Result<()> {
    fs::write(path, text).inspect_err(|e| eprintln!("ondold: {text:?} to {}: {e}", path.display()))
}

/// Waits for a line in the events of the cgroup.
fn wait_for(line: &str) -> io::Result<()> {
    let (start, mut nap) = (Instant::now(), Duration::from_micros(50));
    while !fs::read_to_string(format!("{BOX}/cgroup.events"))?.lines().any(|l| l == line) {
        if start.elapsed() > PATIENCE {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(nap);
        nap = (nap * 2).min(Duration::from_millis(5));
    }
    Ok(())
}

impl Place {
    /// With this overlay as its root, and the folder of the host in it if there is one.
    pub fn make(overlay: &str, shares: bool) -> io::Result<Place> {
        remove_group(Path::new(BOX));
        fs::create_dir_all(BOX)?;
        fs::create_dir_all(ROOT)?;
        // One process may use up its memory, but not that of the kernel and of this program.
        let total = fs::read_to_string("/proc/meminfo")?.split_whitespace().nth(1).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) << 10;
        put(&Path::new(BOX).join("memory.max"), &format!("{}", total - total / 8))?;
        let own = Spaces::of("self")?;
        calls::new_pids_for_children()?;
        let (mut ready, tell) = io::pipe()?;
        let (mut gate, open) = io::pipe()?;
        let first = match calls::split() {
            Ok(Side::Child) => {
                drop((ready, open));
                // Its cgroups begin where it is now.
                let _ = gate.read(&mut [0]);
                drop(gate);
                match share_out().and_then(|()| furnish(overlay, shares)) {
                    Ok(()) => drop(io::Write::write_all(&mut &tell, b"ready")),
                    Err(e) => {
                        eprintln!("ondold: the root of the programs: {e}");
                        std::process::exit(1);
                    }
                }
                drop(tell);
                rest()
            }
            Ok(Side::Parent(first)) => Ok(first),
            Err(e) => Err(e),
        };
        own.enter()?;
        let first = first?;
        drop((tell, gate));
        put(&Path::new(BOX).join("cgroup.procs"), &first.to_string())?;
        drop(open);
        let mut answer = Vec::new();
        ready.read_to_end(&mut answer)?;
        if answer != b"ready" {
            return Err(io::Error::other("its first process has not come up"));
        }
        Ok(Place { inside: Spaces::of(&first.to_string())?, own })
    }

    /// A new process in there that becomes a program. It is in the group of the session before it does anything. If `what` comes
    /// back, it ends with that exit code.
    pub fn start(&self, session: u32, what: impl FnOnce() -> i32) -> io::Result<i32> {
        let group = group(session);
        let main = group.join(MAIN);
        fs::create_dir_all(&main)?;
        put(&group.join("cgroup.subtree_control"), DOWN)?;
        let (mut gate, open) = io::pipe()?;
        // Whoever is born there does not rule the machine, and could not enter by himself.
        let split = self.inside.enter().and_then(|()| calls::split());
        if split.as_ref().is_ok_and(|s| *s == Side::Child) {
            drop(open);
            let _ = gate.read(&mut [0]);
            drop(gate);
            std::process::exit(what());
        }
        self.own.enter()?;
        let Side::Parent(pid) = split? else { unreachable!() };
        let moved = put(&main.join("cgroup.procs"), &pid.to_string());
        if moved.is_err() {
            let _ = calls::send(pid, 9);
        }
        drop(open);
        moved.map(|()| pid)
    }

    /// Nobody runs any more, and nobody is in the middle of anything.
    pub fn freeze(&self) -> io::Result<()> {
        put(&Path::new(BOX).join("cgroup.freeze"), "1")?;
        wait_for("frozen 1").inspect_err(|_| self.thaw())
    }

    pub fn thaw(&self) {
        if let Err(e) = put(&Path::new(BOX).join("cgroup.freeze"), "0") {
            eprintln!("ondold: thaw: {e}");
        }
    }

    /// Everybody in it is killed, and nobody holds on to its files any more.
    pub fn end(self) -> io::Result<()> {
        put(&Path::new(BOX).join("cgroup.kill"), "1")?;
        wait_for("populated 0")
    }
}

/// The cgroup of a session. Its programs begin in the group `MAIN` in it, so that they can make others next to that one:
/// only a group without processes can share out memory.
pub fn group(session: u32) -> PathBuf {
    Path::new(BOX).join(format!("s{session}"))
}

/// Removes a group and all below it, but not those that somebody is still in.
pub fn remove_group(group: &Path) {
    for below in fs::read_dir(group).into_iter().flatten().flatten() {
        if below.file_type().is_ok_and(|t| t.is_dir()) {
            remove_group(&below.path());
        }
    }
    let _ = fs::remove_dir(group);
}

/// The first process moves out of the box into a group within it, and makes the box one that shares out what it has.
fn share_out() -> Result<(), String> {
    let r = calls::own_groups().and_then(|()| {
        let own = Path::new(BOX).join("init");
        fs::create_dir(&own)?;
        put(&own.join("cgroup.procs"), "0")?;
        put(&Path::new(BOX).join("cgroup.subtree_control"), DOWN)
    });
    r.map_err(|e| format!("cgroups: {e}"))
}

/// Puts the root together, from within.
fn furnish(overlay: &str, shares: bool) -> Result<(), String> {
    let at = |inside: &str| format!("{ROOT}{inside}");
    let mount = |what: &str, inside: &str, kind: &str, flags, options: &str| {
        let r = calls::do_mount(Path::new(what), Path::new(&at(inside)), kind, flags, options);
        r.map_err(|e| format!("{what} at {inside}/: {e}"))
    };
    calls::own_mounts().map_err(|e| format!("mounts: {e}"))?;
    calls::do_mount(Path::new("none"), Path::new("/"), "", PRIVATE | RECURSIVE, "").map_err(|e| format!("mounts: {e}"))?;
    mount("overlay", "", "overlay", 0, overlay)?;
    mount("proc", "/proc", "proc", 0, "")?;
    mount("sysfs", "/sys", "sysfs", 0, "")?;
    mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, "")?;
    mount("/dev", "/dev", "", BIND | RECURSIVE, "")?;
    mount("tmpfs", "/dev/shm", "tmpfs", 0, "mode=1777")?;
    mount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777")?;
    mount("tmpfs", "/run", "tmpfs", 0, "mode=755")?;
    if shares {
        mount("/run/host", "/mnt/host", "", BIND, "")?;
    }
    std::env::set_current_dir(ROOT).and_then(|()| calls::pivot_here()).map_err(|e| format!("pivot_root: {e}"))
}

/// The first process of the namespace: whoever loses his parent becomes its child.
fn rest() -> ! {
    let _ = fs::write("/proc/self/comm", "init");
    // What it has got from its parent is of no use here.
    calls::close_from(3);
    let Ok(mut ends) = calls::ends_of_children() else { std::process::exit(1) };
    loop {
        while calls::ended_child().is_some() {}
        let _ = ends.read(&mut [0; 128]);
    }
}

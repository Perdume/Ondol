//! `ondold`: PID 1 of a machine that the launcher has started. docs/GUEST.md.
//!
//! It has the machine to itself, and runs everything that the host asks for in a place of its own (`Place`): a PID
//! namespace, so that programs there do not rule the machine, whoever they are, and a root that is an overlay on the
//! read-only system. What they change is on the disk of the instance, together with the snapshots (`Store`), where
//! they cannot reach it.
//!
//! There is one thread. It waits for the host and for the programs, and never for one of them alone.

mod guest;
mod place;
mod session;
mod store;

use ondol_calls as calls;
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::process::ExitCode;

/// The first partition of the second disk. The other one is for the swap.
const DATA_DISK: &str = "/dev/vdb1";
const SWAP_DISK: &str = "/dev/vdb2";

fn main() -> ExitCode {
    if std::process::id() != 1 {
        eprintln!("ondold: only the kernel starts this");
        return ExitCode::from(2);
    }
    // The three standard files are there from now on, whatever the kernel has given us.
    while OpenOptions::new().read(true).write(true).open("/dev/null").is_ok_and(|f| std::os::fd::IntoRawFd::into_raw_fd(f) < 3) {}
    let e = match start() {
        Ok(never) => match never {},
        Err(e) => e,
    };
    eprintln!("ondold: {e}");
    calls::sync();
    eprintln!("ondold: the machine stays on: {}", calls::power_off());
    ExitCode::FAILURE
}

enum Never {}

fn mount(what: &str, at: &str, kind: &str, options: &str) -> Result<(), String> {
    calls::do_mount(Path::new(what), Path::new(at), kind, 0, options).map_err(|e| format!("{what} at {at}: {e}"))
}

fn put(path: &str, text: &str) -> Result<(), String> {
    fs::write(path, text).map_err(|e| format!("{path}: {e}"))
}

fn start() -> Result<Never, String> {
    let line = fs::read_to_string("/proc/cmdline").map_err(|e| format!("/proc/cmdline: {e}"))?;
    let has = |word: &str| line.split_whitespace().any(|w| w == word);
    mount("run", "/run", "tmpfs", "mode=755")?;
    mount("cgroup2", "/sys/fs/cgroup", "cgroup2", "")?;
    put("/sys/fs/cgroup/cgroup.subtree_control", "+memory +pids")?;
    calls::turn_on_loopback().map_err(|e| format!("lo: {e}"))?;
    mount(DATA_DISK, "/data", "ondolfs", "")?;
    // It is as well without.
    if let Err(e) = calls::swap_on(Path::new(SWAP_DISK)) {
        eprintln!("ondold: {SWAP_DISK}: {e}");
    }
    let shares = Path::new("/sys/class/virtio-ports").exists() && has("ondol.share");
    if shares {
        fs::create_dir("/run/host").map_err(|e| format!("/run/host: {e}"))?;
        mount("host", "/run/host", "hostfs", "")?;
    }
    if has("ondol.net=user") {
        network()?;
    }
    guest::Guest::new(shares)?.serve()
}

/// What QEMU has for every guest. The name server is in the system's /etc/resolv.conf.
fn network() -> Result<(), String> {
    for words in ["ip addr add 10.0.2.15/24 dev eth0", "ip link set eth0 up", "ip route add default via 10.0.2.2"] {
        let end = std::process::Command::new("/bin/busybox").args(words.split(' ')).status();
        if !end.as_ref().is_ok_and(|s| s.success()) {
            return Err(format!("{words}: {end:?}"));
        }
    }
    Ok(())
}

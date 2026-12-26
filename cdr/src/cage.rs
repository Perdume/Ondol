//! What the process that opens the file is locked into. Somebody who takes it over by way of the file has 96 MiB of
//! memory, a folder of 64 MiB in it, and a channel on which nothing but pixels is believed.

use ondol_calls::{self as calls, BIND, NODEV, NOEXEC, NOSUID, PRIVATE, RDONLY, RECURSIVE, REMOUNT};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

const GROUPS: &str = "/sys/fs/cgroup";
const MEMORY: &str = "100663296";
/// One that has the job, one that has the document, one that draws a page.
const PROCESSES: &str = "8";
/// Where the new root is put together. What is there stays below, where nobody sees it.
const ROOT: &str = "/run";
/// The only place with files.
pub const FOLDER: &str = "/quarantine";

/// A cgroup next to that of this process, or below it if that is the root of all.
pub struct Group(PathBuf);

impl Group {
    pub fn make() -> io::Result<Group> {
        let own = fs::read_to_string("/proc/self/cgroup")?;
        let own = own.trim_end().strip_prefix("0::/").ok_or(io::ErrorKind::InvalidData)?;
        let above = Path::new(own).parent().unwrap_or(Path::new(""));
        let g = Group(Path::new(GROUPS).join(above).join(format!("cdr-{}", std::process::id())));
        fs::create_dir(&g.0)?;
        g.put("memory.max", MEMORY)?;
        g.put("memory.swap.max", "0")?;
        g.put("pids.max", PROCESSES)?;
        Ok(g)
    }

    fn put(&self, name: &str, text: &str) -> io::Result<()> {
        fs::write(self.0.join(name), text)
    }

    pub fn take_in(&self, process: i32) -> io::Result<()> {
        self.put("cgroup.procs", &process.to_string())
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        let _ = self.put("cgroup.kill", "1");
        let mut nap = Duration::from_micros(50);
        while fs::remove_dir(&self.0).is_err() && nap < Duration::from_secs(1) {
            std::thread::sleep(nap);
            nap *= 2;
        }
    }
}

/// From now on this process, which is root and has nothing open but pipes and the channel, is nobody, sees nothing, and
/// can reach nothing. Its three standard files lead nowhere.
pub fn lock() -> io::Result<()> {
    let nowhere = File::options().read(true).write(true).open("/dev/null")?;
    calls::become_standard([nowhere.as_fd(); 3])?;
    drop(nowhere);
    calls::own_network()?;
    calls::own_mounts()?;
    let mount = |kind: &str, at: &Path, flags, options: &str| calls::do_mount(Path::new("none"), at, kind, flags, options);
    mount("", Path::new("/"), PRIVATE | RECURSIVE, "")?;
    let root = Path::new(ROOT);
    let folder = root.join(&FOLDER[1..]);
    let nothing_special = NOSUID | NODEV | NOEXEC;
    mount("tmpfs", root, nothing_special, "size=64k,mode=755")?;
    fs::create_dir(&folder)?;
    mount("tmpfs", &folder, nothing_special, "size=64m,mode=700,uid=65534,gid=65534")?;
    mount("", root, REMOUNT | BIND | RDONLY | nothing_special, "")?;
    std::env::set_current_dir(root)?;
    calls::pivot_here()?;
    std::env::set_current_dir("/")?;
    calls::become_nobody()?;
    calls::end_with_parent()
}

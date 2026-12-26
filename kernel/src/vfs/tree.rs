//! /sys and /proc/sys: files that are always there and tell or set one value each.

use alloc::format;
use alloc::string::{String, ToString};

use super::volume;
use crate::arch::{self, percpu::cpu_count};
use crate::errno::{Errno, Res};
use crate::mm::reclaim;
use crate::proc::{self, uname};
use crate::{launcher, net, pipe};
use crate::sync::Once;
use crate::syscall::misc;
use ondol_fs::Disk;

pub enum What {
    Dir,
    /// The value, without a newline behind it.
    Value(fn() -> String),
    /// A value that root may change.
    Knob(fn() -> String, fn(&str) -> Res<()>),
    /// Lines that only root may read.
    Secret(fn() -> String),
    /// Lines about how reclaiming goes, and a way for root to test that they are true.
    Report(fn() -> String, fn(&str) -> Res<()>),
}

use What::{Dir, Knob, Report, Secret, Value};

/// Every entry with its path. The directory comes before what is in it.
static TREE: &[(&str, What)] = &[
    // For the verifier: docs/CONTRACT_V4.md.
    ("proc/ondol", Dir),
    ("proc/ondol/launcher", Report(String::new, launcher::command)),
    ("proc/ondol/reclaim", Report(reclaim::report, reclaim::command)),
    // The kernel reaches the memory of programs by its own mapping of all memory, and never lifts SMAP. So
    // there is no code that may run with AC set.
    ("proc/ondol/uaccess", Secret(String::new)),
    ("proc/sys", Dir),
    ("proc/sys/fs", Dir),
    ("proc/sys/fs/file-max", Value(|| u64::MAX.to_string())),
    ("proc/sys/fs/nr_open", Value(|| super::fdtable::MOST.to_string())),
    ("proc/sys/fs/pipe-max-size", Value(|| pipe::MOST.to_string())),
    ("proc/sys/kernel", Dir),
    ("proc/sys/kernel/domainname", Knob(misc::domain, misc::set_domain)),
    ("proc/sys/kernel/hostname", Knob(misc::host, misc::set_host)),
    ("proc/sys/kernel/ngroups_max", Value(|| "65536".into())),
    ("proc/sys/kernel/osrelease", Value(|| uname().release)),
    ("proc/sys/kernel/ostype", Value(|| uname().sysname)),
    ("proc/sys/kernel/pid_max", Value(|| proc::PID_MAX.to_string())),
    ("proc/sys/kernel/random", Dir),
    ("proc/sys/kernel/random/boot_id", Value(|| uuid(*BOOT_ID))),
    ("proc/sys/kernel/random/entropy_avail", Value(|| "256".into())),
    ("proc/sys/kernel/random/poolsize", Value(|| "256".into())),
    ("proc/sys/kernel/random/uuid", Value(|| uuid([arch::rand_u64(), arch::rand_u64()]))),
    ("proc/sys/kernel/randomize_va_space", Value(|| "2".into())),
    ("proc/sys/kernel/version", Value(|| uname().version)),
    ("proc/sys/kernel/yama", Dir),
    ("proc/sys/kernel/yama/ptrace_scope", Value(|| "3".into())), // see `ptrace`
    ("proc/sys/net", Dir),
    ("proc/sys/net/core", Dir),
    ("proc/sys/net/core/rmem_max", Value(|| net::LARGEST_BUFFER.to_string())),
    ("proc/sys/net/core/somaxconn", Value(|| net::MOST_WAITING.to_string())),
    ("proc/sys/net/core/wmem_max", Value(|| net::LARGEST_BUFFER.to_string())),
    ("proc/sys/net/ipv4", Dir),
    ("proc/sys/net/ipv4/ip_forward", Value(|| "0".into())),
    ("proc/sys/net/ipv4/ip_local_port_range", Value(|| format!("{}\t{}", net::PORTS.0, net::PORTS.1))),
    ("proc/sys/net/ipv4/ipfrag_high_thresh", Value(|| net::PIECES.to_string())),
    ("proc/sys/net/ipv4/ipfrag_low_thresh", Value(|| net::PIECES.to_string())),
    ("proc/sys/net/ipv4/ipfrag_max_packets", Value(|| net::MOST_INCOMPLETE.to_string())), // ours alone
    ("proc/sys/net/ipv4/ipfrag_time", Value(|| (net::PIECES_WAIT / 1_000_000_000).to_string())),
    ("proc/sys/net/ipv4/tcp_available_congestion_control", Value(|| "reno".into())),
    ("proc/sys/net/ipv4/tcp_congestion_control", Value(|| "reno".into())),
    ("proc/sys/net/ipv4/tcp_fin_timeout", Value(|| "60".into())),
    ("proc/sys/net/ipv4/tcp_max_syn_backlog", Value(|| net::MOST_HALF.to_string())),
    ("proc/sys/net/ipv4/tcp_mem", Value(|| format!("{0}\t{0}\t{0}", net::most_pages()))),
    ("proc/sys/net/ipv4/tcp_sack", Value(|| "1".into())),
    ("proc/sys/net/ipv4/tcp_syncookies", Value(|| "1".into())),
    ("proc/sys/net/ipv4/tcp_timestamps", Value(|| "1".into())),
    ("proc/sys/net/ipv4/tcp_window_scaling", Value(|| "1".into())),
    ("proc/sys/vm", Dir),
    // Memory is promised to whoever asks and found when it is used.
    ("proc/sys/vm/overcommit_memory", Value(|| "1".into())),
    ("sys", Dir),
    ("sys/block", Dir),
    ("sys/block/vda", Dir),
    ("sys/block/vda/dev", Value(|| "254:0".into())),
    ("sys/block/vda/ro", Value(|| "0".into())),
    ("sys/block/vda/vda1", Dir),
    ("sys/block/vda/vda1/dev", Value(|| "254:1".into())),
    ("sys/block/vda/vda1/partition", Value(|| "1".into())),
    ("sys/block/vda/vda1/size", Value(|| (volume::root().part.blocks() * 8).to_string())),
    // Holds what no table can tell: /sys/class/net.
    ("sys/class", Dir),
    ("sys/devices", Dir),
    ("sys/devices/system", Dir),
    ("sys/devices/system/cpu", Dir),
    ("sys/devices/system/cpu/cpu0", Dir),
    ("sys/devices/system/cpu/cpu1", Dir),
    ("sys/devices/system/cpu/cpu2", Dir),
    ("sys/devices/system/cpu/cpu3", Dir),
    ("sys/devices/system/cpu/cpu4", Dir),
    ("sys/devices/system/cpu/cpu5", Dir),
    ("sys/devices/system/cpu/cpu6", Dir),
    ("sys/devices/system/cpu/cpu7", Dir),
    ("sys/devices/system/cpu/kernel_max", Value(|| (arch::percpu::MAX_CPUS - 1).to_string())),
    ("sys/devices/system/cpu/online", Value(cpus)),
    ("sys/devices/system/cpu/possible", Value(cpus)),
    ("sys/devices/system/cpu/present", Value(cpus)),
    ("sys/fs", Dir),
    ("sys/fs/cgroup", Dir),
    ("sys/kernel", Dir),
    ("sys/kernel/mm", Dir),
    ("sys/kernel/mm/transparent_hugepage", Dir),
    // All pages are small ones.
    ("sys/kernel/mm/transparent_hugepage/enabled", Value(|| "always madvise [never]".into())),
];

static BOOT_ID: Once<[u64; 2]> = Once::new();

pub fn init() {
    check();
    BOOT_ID.set([arch::rand_u64(), arch::rand_u64()]);
}

fn cpus() -> String {
    match cpu_count() {
        1 => "0".into(),
        n => format!("0-{}", n - 1),
    }
}

fn uuid(r: [u64; 2]) -> String {
    let (a, b) = (r[0] & !0xf000 | 0x4000, r[1] & !(3 << 62) | 2 << 62);
    format!("{:08x}-{:04x}-{:04x}-{:04x}-{:012x}", a >> 32, a >> 16 & 0xffff, a & 0xffff, b >> 48, b & 0xffff_ffff_ffff)
}

/// An entry, by its place in the table.
pub type Entry = u16;

fn at(e: Entry) -> &'static (&'static str, What) {
    &TREE[e as usize]
}

/// The entry with this path.
pub fn entry(path: &str) -> Option<Entry> {
    TREE.iter().position(|e| e.0 == path).map(|i| i as Entry)
}

/// Does it belong to /sys?
pub fn is_in_sys(e: Entry) -> bool {
    at(e).0.starts_with("sys")
}

pub fn what(e: Entry) -> &'static What {
    &at(e).1
}

pub fn name(e: Entry) -> &'static str {
    at(e).0.rsplit('/').next().unwrap_or("")
}

/// The directory above, unless this is the top of a tree.
pub fn parent(e: Entry) -> Option<Entry> {
    entry(at(e).0.rsplit_once('/')?.0)
}

/// What is in a directory.
pub fn list(dir: Entry) -> impl Iterator<Item = Entry> {
    let cpu = |path: &str| path.strip_prefix("sys/devices/system/cpu/cpu").and_then(|n| n.parse::<usize>().ok());
    let inside = move |path: &str| path.rsplit_once('/').is_some_and(|(up, _)| up == at(dir).0);
    TREE.iter()
        .enumerate()
        .filter(move |(_, e)| inside(e.0) && cpu(e.0).is_none_or(|n| n < cpu_count()))
        .map(|(i, _)| i as Entry)
}

pub fn read(e: Entry) -> Res<String> {
    match what(e) {
        Dir => Err(Errno::EISDIR),
        Value(get) | Knob(get, _) => Ok(get() + "\n"),
        Secret(_) | Report(..) if !proc::rules_machine() => Err(Errno::EACCES),
        Secret(get) | Report(get, _) => Ok(get()),
    }
}

pub fn write(e: Entry, text: &str) -> Res<()> {
    match what(e) {
        Report(..) if !proc::rules_machine() => Err(Errno::EPERM),
        Knob(_, set) | Report(_, set) => set(text.trim_end_matches('\n')),
        _ => Err(Errno::EIO),
    }
}

/// Every directory has to be there for what is in it.
fn check() {
    for (path, _) in TREE {
        if let Some((up, _)) = path.rsplit_once('/')
            && up != "proc"
        {
            assert!(entry(up).is_some_and(|e| matches!(what(e), Dir)), "nothing holds {path}");
        }
    }
}

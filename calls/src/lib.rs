//! What programs in the guest need and the standard library does not have.

pub mod copy;
pub mod terminal;

use std::ffi::{CString, c_char, c_int, c_long, c_ulong, c_void};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::ptr::null;

pub const RDONLY: c_ulong = 1;
pub const NOSUID: c_ulong = 2;
pub const NODEV: c_ulong = 4;
pub const NOEXEC: c_ulong = 8;
pub const REMOUNT: c_ulong = 32;
pub const BIND: c_ulong = 4096;
pub const RECURSIVE: c_ulong = 16384;
pub const PRIVATE: c_ulong = 1 << 18;

unsafe extern "C" {
    fn mount(what: *const c_char, at: *const c_char, kind: *const c_char, flags: c_ulong, data: *const c_void) -> c_int;
    fn umount2(at: *const c_char, flags: c_int) -> c_int;
    fn unshare(flags: c_int) -> c_int;
    fn syscall(number: c_long, ...) -> c_long;
    #[link_name = "sync"]
    fn sync_all();
    fn flock(fd: c_int, how: c_int) -> c_int;
    fn execve(path: *const c_char, args: *const *const c_char, env: *const *const c_char) -> c_int;
    fn signal(n: c_int, how: usize) -> usize;
    fn fork() -> c_int;
    fn reboot(how: c_int) -> c_int;
    fn prctl(what: c_int, ...) -> c_int;
    fn setgroups(count: usize, list: *const u32) -> c_int;
    fn setresgid(real: u32, effective: u32, saved: u32) -> c_int;
    fn setresuid(real: u32, effective: u32, saved: u32) -> c_int;
    fn mmap(at: *mut c_void, len: usize, rights: c_int, flags: c_int, fd: c_int, from: i64) -> *mut c_void;
    fn mknod(path: *const c_char, mode: u32, device: u64) -> c_int;
    fn utimensat(dir: c_int, path: *const c_char, times: *const [i64; 4], flags: c_int) -> c_int;
    fn mlockall(flags: c_int) -> c_int;
    fn setns(fd: c_int, kind: c_int) -> c_int;
    fn setsid() -> c_int;
    fn kill(pid: c_int, n: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, flags: c_int) -> c_int;
    fn sigprocmask(how: c_int, set: *const [u64; 16], old: *mut [u64; 16]) -> c_int;
    fn signalfd(fd: c_int, set: *const [u64; 16], flags: c_int) -> c_int;
    fn poll(fds: *mut Wait, count: c_ulong, timeout: c_int) -> c_int;
    fn fcntl(fd: c_int, what: c_int, ...) -> c_int;
    fn dup2(from: c_int, to: c_int) -> c_int;
    fn lgetxattr(path: *const c_char, name: *const c_char, out: *mut c_void, size: usize) -> isize;
    fn swapon(path: *const c_char, flags: c_int) -> c_int;
    fn socket(family: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn ioctl(fd: c_int, what: c_ulong, ...) -> c_int;
    fn lsetxattr(path: *const c_char, name: *const c_char, value: *const c_void, size: usize, flags: c_int) -> c_int;
}

fn c(s: impl AsRef<[u8]>) -> io::Result<CString> {
    Ok(CString::new(s.as_ref())?)
}

fn done(r: c_long) -> io::Result<()> {
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// mount(2). An empty `kind` or `data` is none.
pub fn do_mount(what: &Path, at: &Path, kind: &str, flags: c_ulong, data: &str) -> io::Result<()> {
    let (what, at) = (c(what.as_os_str().as_encoded_bytes())?, c(at.as_os_str().as_encoded_bytes())?);
    let (kind, data) = (c(kind)?, c(data)?);
    let or_null = |s: &CString| if s.is_empty() { null() } else { s.as_ptr() };
    // SAFETY: all of them are strings that live until the call is over, or null, which it allows.
    done(unsafe { mount(what.as_ptr(), at.as_ptr(), or_null(&kind), flags, or_null(&data).cast()) } as c_long)
}

/// From now on this process has mounts of its own.
pub fn own_mounts() -> io::Result<()> {
    // SAFETY: there are no pointers.
    done(unsafe { unshare(MOUNTS) } as c_long)
}

const MOUNTS: c_int = 0x20000;
/// From now on this process has a network of its own, with nothing in it but an `lo` that is off.
pub fn own_network() -> io::Result<()> {
    const NETWORK: c_int = 0x4000_0000;
    // SAFETY: there are no pointers.
    done(unsafe { unshare(NETWORK) } as c_long)
}

const GROUPS: c_int = 0x0200_0000;
/// From now on the tree of cgroups begins where this process is, and it may make groups below.
pub fn own_groups() -> io::Result<()> {
    // SAFETY: there are no pointers.
    done(unsafe { unshare(GROUPS) } as c_long)
}

/// Sees the cgroups that others see: an open /proc/N/ns/cgroup.
pub fn enter_groups(ns: BorrowedFd) -> io::Result<()> {
    // SAFETY: there are no pointers.
    done(unsafe { setns(ns.as_raw_fd(), GROUPS) } as c_long)
}

/// This process is killed when its parent ends. It has to say so again after it has become somebody else, and an end
/// that came before does not count.
pub fn end_with_parent() -> io::Result<()> {
    const SET_DEATH_SIGNAL: c_int = 1;
    const KILL: c_long = 9;
    // SAFETY: there are no pointers.
    done(unsafe { prctl(SET_DEATH_SIGNAL, KILL) } as c_long)
}

/// Becomes a user that nothing belongs to, and with no way to be anybody else again. Rights apart from those of a
/// user do not exist here: root has all of them, and nobody else any.
pub fn become_nobody() -> io::Result<()> {
    const NOBODY: u32 = 65534;
    const NO_NEW_RIGHTS: c_int = 38;
    // SAFETY: there are no pointers but one to an empty list.
    unsafe {
        done(setgroups(0, null()) as c_long)?;
        done(setresgid(NOBODY, NOBODY, NOBODY) as c_long)?;
        done(setresuid(NOBODY, NOBODY, NOBODY) as c_long)?;
        done(prctl(NO_NEW_RIGHTS, 1 as c_long, 0 as c_long, 0 as c_long, 0 as c_long) as c_long)
    }
}

/// What `ps` calls this process. At most 15 bytes of it are kept.
pub fn call_me(name: &str) -> io::Result<()> {
    const SET_NAME: c_int = 15;
    let name = c(name)?;
    // SAFETY: the name lives until the call is over.
    done(unsafe { prctl(SET_NAME, name.as_ptr()) } as c_long)
}

/// The contents of a file, for as long as this process lives. Nobody else may change the file any more.
pub fn map(f: &std::fs::File) -> io::Result<&'static [u8]> {
    const READ: c_int = 1;
    const PRIVATE: c_int = 2;
    let len = usize::try_from(f.metadata()?.len()).map_err(io::Error::other)?;
    if len == 0 {
        return Ok(&[]);
    }
    // SAFETY: a new mapping where the kernel likes it, which nobody ever takes away.
    unsafe {
        let p = mmap(std::ptr::null_mut(), len, READ, PRIVATE, f.as_raw_fd(), 0);
        if p as isize == -1 { Err(io::Error::last_os_error()) } else { Ok(std::slice::from_raw_parts(p.cast(), len)) }
    }
}

const PIDS: c_int = 0x2000_0000;

/// The next child is the first process of a namespace of its own, which all later children belong to as well.
pub fn new_pids_for_children() -> io::Result<()> {
    // SAFETY: there are no pointers.
    done(unsafe { unshare(PIDS) } as c_long)
}

/// Children belong to this namespace from now on: an open /proc/N/ns/pid.
pub fn pids_for_children(ns: BorrowedFd) -> io::Result<()> {
    // SAFETY: there are no pointers.
    done(unsafe { setns(ns.as_raw_fd(), PIDS) } as c_long)
}

/// Sees the files that others see, and stands at their root: an open /proc/N/ns/mnt.
pub fn enter_mounts(ns: BorrowedFd) -> io::Result<()> {
    // SAFETY: there are no pointers.
    done(unsafe { setns(ns.as_raw_fd(), MOUNTS) } as c_long)
}

/// Makes the working directory the root, and lets go of the old one.
pub fn pivot_here() -> io::Result<()> {
    const PIVOT_ROOT: c_long = 155;
    const DETACH: c_int = 2;
    // SAFETY: strings that live for good.
    unsafe {
        done(syscall(PIVOT_ROOT, c".".as_ptr(), c".".as_ptr()))?;
        done(umount2(c".".as_ptr(), DETACH) as c_long)
    }
}

/// Everything that was written goes to the disk.
pub fn sync() {
    // SAFETY: there are no arguments.
    unsafe { sync_all() }
}

/// Waits until nobody else has the lock. It goes when the file is closed.
pub fn lock(f: &std::fs::File) -> io::Result<()> {
    const EXCLUSIVE: c_int = 2;
    // SAFETY: there are no pointers.
    done(unsafe { flock(f.as_raw_fd(), EXCLUSIVE) } as c_long)
}

/// Becomes another program. Comes back only if that is not possible.
pub fn exec(path: impl AsRef<[u8]>, args: &[impl AsRef<[u8]>], env: &[impl AsRef<[u8]>]) -> io::Error {
    fn strings(l: &[impl AsRef<[u8]>]) -> io::Result<Vec<CString>> {
        l.iter().map(c).collect()
    }
    let pointers = |l: &[CString]| l.iter().map(|s| s.as_ptr()).chain([null()]).collect::<Vec<_>>();
    let (path, args, env) = match (c(path), strings(args), strings(env)) {
        (Ok(p), Ok(a), Ok(e)) => (p, a, e),
        (p, a, e) => return p.err().or(a.err()).or(e.err()).unwrap_or(io::ErrorKind::InvalidInput.into()),
    };
    const PIPE: c_int = 13;
    // SAFETY: lists of strings that end with null and live until the call is over. The runtime of Rust has
    // chosen to ignore SIGPIPE, which others do not expect.
    unsafe {
        signal(PIPE, 0);
        execve(path.as_ptr(), pointers(&args).as_ptr(), pointers(&env).as_ptr());
    }
    io::Error::last_os_error()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    Child,
    /// And the number of the child.
    Parent(i32),
}

/// Goes on twice. The caller must have no other threads.
pub fn split() -> io::Result<Side> {
    // SAFETY: there is no other thread that could have left something half done.
    match unsafe { fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => Ok(Side::Child),
        n => Ok(Side::Parent(n)),
    }
}

/// A child that has ended, if there is one, and how: its exit code, or 128 and the number of the signal.
pub fn ended_child() -> Option<(i32, u32)> {
    const NOHANG: c_int = 1;
    ended(-1, NOHANG)
}

/// Waits for the end of this child, and says the same.
pub fn end_of(child: i32) -> io::Result<u32> {
    loop {
        match ended(child, 0) {
            Some((_, how)) => return Ok(how),
            None if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            None => return Err(io::Error::last_os_error()),
        }
    }
}

fn ended(which: i32, flags: c_int) -> Option<(i32, u32)> {
    let mut status = 0;
    // SAFETY: the number is there for the length of the call.
    match unsafe { waitpid(which, &mut status, flags) } {
        pid @ 1.. if status & 0x7f == 0 => Some((pid, (status >> 8 & 0xff) as u32)),
        pid @ 1.. => Some((pid, 128 + (status & 0x7f) as u32)),
        _ => None,
    }
}

/// Sends a signal to a process.
pub fn send(pid: i32, n: i32) -> io::Result<()> {
    // SAFETY: there are no pointers.
    done(unsafe { kill(pid, n) } as c_long)
}

const CHILD_ENDED: u32 = 17;

/// Something that can be read when a child has ended. The signal does nothing else any more.
pub fn ends_of_children() -> io::Result<std::fs::File> {
    const BLOCK: c_int = 0;
    const CLOSE_ON_EXEC: c_int = 0o2_000_000;
    let mut set = [0u64; 16];
    set[0] = 1 << (CHILD_ENDED - 1);
    // SAFETY: a set of signals that lives until the calls are over, and a new file that nobody else has.
    unsafe {
        done(sigprocmask(BLOCK, &set, std::ptr::null_mut()) as c_long)?;
        match signalfd(-1, &set, CLOSE_ON_EXEC) {
            -1 => Err(io::Error::last_os_error()),
            fd => Ok(OwnedFd::from_raw_fd(fd).into()),
        }
    }
}

/// No signal is held back any more. For a new process, before it becomes another program.
pub fn let_signals_in() -> io::Result<()> {
    const SET: c_int = 2;
    // SAFETY: a set of signals that lives until the call is over.
    done(unsafe { sigprocmask(SET, &[0; 16], std::ptr::null_mut()) } as c_long)
}

/// Becomes the head of a new session, which has no terminal yet.
pub fn new_session() -> io::Result<()> {
    // SAFETY: there are no arguments.
    if unsafe { setsid() } < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Makes these the standard input, output and error of this process. None of them may be one of the three already.
pub fn become_standard(files: [BorrowedFd; 3]) -> io::Result<()> {
    for (to, f) in files.iter().enumerate() {
        // SAFETY: the three belong to nobody in particular.
        if unsafe { dup2(f.as_raw_fd(), to as c_int) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Closes all files from this number on, whoever thinks to own them. For a process that has just split off.
pub fn close_from(first: u32) {
    const CLOSE_RANGE: c_long = 436;
    // SAFETY: whatever still owns one of them in this process is never used again.
    unsafe { syscall(CLOSE_RANGE, first, u32::MAX, 0) };
}

/// Reading and writing never wait, for all who have this open file.
pub fn never_wait(f: impl AsFd) -> io::Result<()> {
    const SET_FLAGS: c_int = 4;
    const NONBLOCK: c_int = 0o4000;
    // SAFETY: there are no pointers.
    done(unsafe { fcntl(f.as_fd().as_raw_fd(), SET_FLAGS, NONBLOCK) } as c_long)
}

/// One of several things to wait for.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Wait {
    fd: c_int,
    events: i16,
    /// What has come of it. 0: nothing.
    pub came: i16,
}

impl Wait {
    pub fn to_read(f: impl AsFd) -> Wait {
        Wait { fd: f.as_fd().as_raw_fd(), events: 1, came: 0 }
    }
    pub fn to_write(f: impl AsFd) -> Wait {
        Wait { fd: f.as_fd().as_raw_fd(), events: 4, came: 0 }
    }
}

/// Waits until something comes of one of them, or until the time is up. The caller keeps the files open.
pub fn wait_for(all: &mut [Wait], time: Option<std::time::Duration>) -> io::Result<()> {
    // Rounded up, or the last bit of the time would be spent awake.
    let ms = time.map_or(-1, |t| t.as_nanos().div_ceil(1_000_000).min(c_int::MAX as u128) as c_int);
    // SAFETY: a list of that many, which lives until the call is over. A number that is no open file is no harm.
    match unsafe { poll(all.as_mut_ptr(), all.len() as c_ulong, ms) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// How much there is to read at once.
pub fn waiting_bytes(f: impl AsFd) -> io::Result<usize> {
    const FIONREAD: c_ulong = 0x541b;
    let mut n: c_int = 0;
    // SAFETY: a number that lives until the call is over.
    done(unsafe { ioctl(f.as_fd().as_raw_fd(), FIONREAD, &mut n) } as c_long)?;
    Ok(n as usize)
}

/// Uses a partition as swap that has been made for it.
pub fn swap_on(partition: &Path) -> io::Result<()> {
    let path = c(partition.as_os_str().as_encoded_bytes())?;
    // SAFETY: a string that lives until the call is over.
    done(unsafe { swapon(path.as_ptr(), 0) } as c_long)
}

/// Turns on `lo`.
pub fn turn_on_loopback() -> io::Result<()> {
    const INET: c_int = 2;
    const DATAGRAM: c_int = 2;
    const SET_FLAGS: c_ulong = 0x8914;
    const UP: i16 = 1;
    /// `struct ifreq`, with the member that this call is about.
    #[repr(C)]
    struct Interface {
        name: [u8; 16],
        flags: i16,
        rest: [u8; 22],
    }
    let mut lo = Interface { name: [0; 16], flags: UP, rest: [0; 22] };
    lo.name[..2].copy_from_slice(b"lo");
    // SAFETY: a new file that nobody else has, and a structure that lives until the call is over.
    unsafe {
        match socket(INET, DATAGRAM, 0) {
            -1 => Err(io::Error::last_os_error()),
            fd => done(ioctl(OwnedFd::from_raw_fd(fd).as_raw_fd(), SET_FLAGS, &lo) as c_long),
        }
    }
}

/// The mark of a folder in an upper layer of an overlay that hides what is below it.
const OPAQUE: &std::ffi::CStr = c"trusted.overlay.opaque";

pub fn is_opaque(folder: &Path) -> io::Result<bool> {
    let path = c(folder.as_os_str().as_encoded_bytes())?;
    let mut value = [0u8; 4];
    // SAFETY: strings and a buffer of that size, which live until the call is over.
    match unsafe { lgetxattr(path.as_ptr(), OPAQUE.as_ptr(), value.as_mut_ptr().cast(), value.len()) } {
        // Not marked, or on a file system without marks.
        -1 if matches!(io::Error::last_os_error().raw_os_error(), Some(61 | 95)) => Ok(false),
        -1 => Err(io::Error::last_os_error()),
        n => Ok(value[..n as usize] == *b"y"),
    }
}

pub fn make_opaque(folder: &Path) -> io::Result<()> {
    let path = c(folder.as_os_str().as_encoded_bytes())?;
    // SAFETY: strings and a byte, which live until the call is over.
    done(unsafe { lsetxattr(path.as_ptr(), OPAQUE.as_ptr(), b"y".as_ptr().cast(), 1, 0) } as c_long)
}

/// Starts the machine again, without a word to anybody.
pub fn restart() -> io::Error {
    end_machine(0x0123_4567)
}

/// Turns the machine off, likewise.
pub fn power_off() -> io::Error {
    end_machine(0x4321_fedc)
}

fn end_machine(how: c_int) -> io::Error {
    // SAFETY: there are no pointers.
    unsafe { reboot(how) };
    io::Error::last_os_error()
}

/// A device, a pipe or a socket with this type, these rights and this number.
pub fn make_node(path: &Path, mode: u32, device: u64) -> io::Result<()> {
    let path = c(path.as_os_str().as_encoded_bytes())?;
    // SAFETY: a string that lives until the call is over.
    done(unsafe { mknod(path.as_ptr(), mode, device) } as c_long)
}

/// Seconds and nanoseconds of the last access and the last change, also of a link itself.
pub fn set_times(path: &Path, times: [i64; 4]) -> io::Result<()> {
    const HERE: c_int = -100;
    const NOFOLLOW: c_int = 0x100;
    let path = c(path.as_os_str().as_encoded_bytes())?;
    // SAFETY: a string and two times that live until the call is over.
    done(unsafe { utimensat(HERE, path.as_ptr(), &times, NOFOLLOW) } as c_long)
}

/// Nothing of this process goes to the swap, now or later.
pub fn stay_in_memory() -> io::Result<()> {
    const CURRENT_AND_FUTURE: c_int = 3;
    // SAFETY: there are no pointers.
    done(unsafe { mlockall(CURRENT_AND_FUTURE) } as c_long)
}

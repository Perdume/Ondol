//! Calls that the standard library does not have.

use std::ffi::{CString, c_char, c_int, c_long, c_ulong, c_void};
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::ptr::null;

pub const RDONLY: c_ulong = 1;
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
    fn mknod(path: *const c_char, mode: u32, device: u64) -> c_int;
    fn utimensat(dir: c_int, path: *const c_char, times: *const [i64; 4], flags: c_int) -> c_int;
    fn mlockall(flags: c_int) -> c_int;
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
    const NEWNS: c_int = 0x20000;
    // SAFETY: there are no pointers.
    done(unsafe { unshare(NEWNS) } as c_long)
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
pub fn exec(path: &str, args: &[String], env: &[String]) -> io::Error {
    let strings = |l: &[String]| l.iter().map(c).collect::<io::Result<Vec<CString>>>();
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

/// Goes on twice: true for the new process. The caller must have no other threads.
pub fn split() -> io::Result<bool> {
    // SAFETY: there is no other thread that could have left something half done.
    match unsafe { fork() } {
        -1 => Err(io::Error::last_os_error()),
        n => Ok(n == 0),
    }
}

/// Starts the machine again, without a word to anybody.
pub fn restart() -> io::Error {
    const AUTOBOOT: c_int = 0x0123_4567;
    // SAFETY: there are no pointers.
    unsafe { reboot(AUTOBOOT) };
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

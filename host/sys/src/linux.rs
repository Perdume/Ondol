//! Linux.

use crate::Event;
use std::ffi::{CString, OsStr, c_char, c_int, c_ulong, c_void};
use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, PipeReader, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

const O_NONBLOCK: i32 = 0o4000;
const O_DIRECTORY: i32 = 0o200000;
const O_TMPFILE: i32 = 0o20_000_000 | O_DIRECTORY;
const AT_FDCWD: c_int = -100;
const AT_SYMLINK_FOLLOW: c_int = 0x400;
const SOL_SOCKET: c_int = 1;
const SO_PEERCRED: c_int = 17;
const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;
const LOCK_EX: c_int = 2;
const LOCK_NB: c_int = 4;
const PR_SET_PDEATHSIG: c_int = 1;
const RLIMIT_NOFILE: c_int = 7;
const TIOCGWINSZ: c_ulong = 0x5413;
const SIG_BLOCK: c_int = 0;
const SIGHUP: c_int = 1;
const SIGINT: c_int = 2;
const SIGKILL: c_ulong = 9;
const SIGTERM: c_int = 15;
const SIGWINCH: c_int = 28;

#[repr(C)]
#[derive(Default)]
struct Peer {
    pid: i32,
    uid: u32,
    gid: u32,
}

/// `struct termios`, the same in glibc and musl.
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    flags: [u32; 4],
    line: u8,
    keys: [u8; 32],
    speeds: [u32; 2],
}

type SignalSet = [u64; 16];

unsafe extern "C" {
    fn getuid() -> u32;
    fn getppid() -> i32;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, len: *mut u32) -> c_int;
    fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
    fn linkat(from_dir: c_int, from: *const c_char, to_dir: c_int, to: *const c_char, flags: c_int) -> c_int;
    fn flock(fd: c_int, how: c_int) -> c_int;
    fn prctl(what: c_int, ...) -> c_int;
    fn fork() -> c_int;
    fn setsid() -> c_int;
    fn dup2(from: c_int, to: c_int) -> c_int;
    fn _exit(code: c_int) -> !;
    fn getrlimit(what: c_int, limit: *mut [u64; 2]) -> c_int;
    fn setrlimit(what: c_int, limit: *const [u64; 2]) -> c_int;
    fn isatty(fd: c_int) -> c_int;
    fn tcgetattr(fd: c_int, t: *mut Termios) -> c_int;
    fn tcsetattr(fd: c_int, when: c_int, t: *const Termios) -> c_int;
    fn cfmakeraw(t: *mut Termios);
    fn ioctl(fd: c_int, what: c_ulong, ...) -> c_int;
    fn sigemptyset(set: *mut SignalSet) -> c_int;
    fn sigaddset(set: *mut SignalSet, n: c_int) -> c_int;
    fn pthread_sigmask(how: c_int, set: *const SignalSet, old: *mut SignalSet) -> c_int;
    fn sigwait(set: *const SignalSet, n: *mut c_int) -> c_int;
}

fn check(r: c_int) -> io::Result<c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

// --- Connections ---------------------------------------------------------------------------------------------------

/// A connection. One thread may read while another one writes.
pub struct Stream(UnixStream);

impl Stream {
    /// A read that takes longer is an error of the kind `WouldBlock`.
    pub fn limit_reads(&self, time: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(time)
    }

    /// Nothing goes in or out any more, also for those who are waiting for it now.
    pub fn close(&self) {
        // It fails only if the other side was faster.
        let _ = self.0.shutdown(Shutdown::Both);
    }

    /// Whoever has opened the other end is this user.
    fn is_ours(&self) -> io::Result<bool> {
        let (mut p, mut len) = (Peer::default(), size_of::<Peer>() as u32);
        // SAFETY: `p` has the size that is given.
        check(unsafe { getsockopt(self.0.as_raw_fd(), SOL_SOCKET, SO_PEERCRED, (&raw mut p).cast(), &mut len) })?;
        // SAFETY: always works.
        Ok(p.uid == unsafe { getuid() })
    }
}

impl Read for &Stream {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        (&self.0).read(b)
    }
}

impl Write for &Stream {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        (&self.0).write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn denied(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

/// The address of a socket cannot be longer than 107 bytes, the path of a folder can. Gives a short one, which is good
/// for as long as the file is open.
fn short(folder: &Path) -> io::Result<(File, PathBuf)> {
    let f = OpenOptions::new().read(true).custom_flags(O_DIRECTORY).open(folder)?;
    let path = PathBuf::from(format!("/proc/self/fd/{}/{SOCKET}", f.as_raw_fd()));
    Ok((f, path))
}

const SOCKET: &str = "sock";

/// What others would call the place where a `Listener` in this folder listens.
pub fn address(folder: &Path) -> io::Result<String> {
    Ok(folder.join(SOCKET).to_string_lossy().into_owned())
}

/// Waits for programs of the same user.
pub struct Listener(UnixListener);

impl Listener {
    /// Makes the folder. Only one process at a time may do this with it, and it clears away what the one before has
    /// left.
    pub fn bind(folder: &Path) -> io::Result<Listener> {
        match DirBuilder::new().mode(0o700).create(folder) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => std::fs::set_permissions(folder, Permissions::from_mode(0o700))?,
            r => r?,
        }
        let (_open, path) = short(folder)?;
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let l = UnixListener::bind(&path)?;
        // Until now the folder has kept others away.
        std::fs::set_permissions(&path, Permissions::from_mode(0o600))?;
        Ok(Listener(l))
    }

    /// The next one. An error of the kind `PermissionDenied` is about that one alone.
    pub fn accept(&self) -> io::Result<Stream> {
        let s = Stream(self.0.accept()?.0);
        // Whoever has got around the permissions of the file is still somebody else.
        if s.is_ours()? { Ok(s) } else { Err(denied("another user")) }
    }
}

/// Connects to who listens in this folder. None if nobody does.
pub fn connect(folder: &Path) -> io::Result<Option<Stream>> {
    let r = short(folder).and_then(|(_open, path)| UnixStream::connect(path));
    let s = match r {
        Ok(s) => Stream(s),
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => return Ok(None),
        Err(e) => return Err(e),
    };
    if s.is_ours()? { Ok(Some(s)) } else { Err(denied("another user listens there")) }
}

// --- Processes -----------------------------------------------------------------------------------------------------

/// A connection with a program that is about to be started.
pub struct Channel {
    ours: UnixStream,
    theirs: UnixStream,
}

impl Channel {
    pub fn new() -> io::Result<Channel> {
        let (ours, theirs) = UnixStream::pair()?;
        Ok(Channel { ours, theirs })
    }

    /// How this very program is told of its end, if it is the one that is started. For `inherited`.
    pub fn name(&self) -> String {
        self.theirs.as_raw_fd().to_string()
    }

    /// How QEMU is told of its end, in the words of `-chardev`.
    pub fn chardev(&self, id: &str) -> String {
        format!("socket,id={id},fd={}", self.theirs.as_raw_fd())
    }

    /// Our end, once the program runs.
    pub fn open(self, _: &Child) -> io::Result<Stream> {
        Ok(Stream(self.ours))
    }
}

/// The end of a channel that this program was started with.
pub fn inherited(name: &str) -> io::Result<Stream> {
    let fd = name.parse().ok().filter(|fd| *fd > 2).ok_or(io::ErrorKind::InvalidInput)?;
    // Nobody else may get it, and it has to be open.
    // SAFETY: changes nothing but the descriptor.
    check(unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) })?;
    // SAFETY: open, and named only once by whoever has started us.
    let s = Stream(UnixStream::from(unsafe { OwnedFd::from_raw_fd(fd) }));
    // An error if it is no socket.
    s.0.peer_addr().map(|_| s)
}

/// A program that ends when this one does, however that happens.
pub struct Child(std::process::Child);

impl Child {
    pub fn pid(&self) -> u32 {
        self.0.id()
    }

    /// What it complains about.
    pub fn complaints(&mut self) -> Option<impl Read + Send + 'static> {
        self.0.stderr.take()
    }

    /// Kills it, if it has not ended, and waits until it is gone.
    pub fn end(&mut self) -> io::Result<ExitStatus> {
        // It fails only if there is nothing to kill.
        let _ = self.0.kill();
        self.0.wait()
    }

    /// True once it has ended.
    pub fn has_ended(&mut self) -> bool {
        !matches!(self.0.try_wait(), Ok(None))
    }
}

/// Starts a program in this folder. It has nothing of ours but its ends of the channels. The calling thread has to stay
/// for as long as the program is to live.
pub fn start(program: &Path, args: &[impl AsRef<OsStr>], folder: &Path, channels: &[&Channel]) -> io::Result<Child> {
    let us = std::process::id() as i32;
    let ends: Vec<RawFd> = channels.iter().map(|c| c.theirs.as_raw_fd()).collect();
    let mut c = Command::new(program);
    c.args(args).env_clear().current_dir(folder).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    let prepare = move || {
        // SAFETY: plain system calls, which are allowed between fork and exec. The descriptors are open.
        unsafe {
            check(prctl(PR_SET_PDEATHSIG, SIGKILL))?;
            if getppid() != us {
                // Too late: we are gone already.
                _exit(1);
            }
            ends.iter().try_for_each(|fd| check(fcntl(*fd, F_SETFD, 0)).map(drop))
        }
    };
    // SAFETY: see there.
    unsafe { c.pre_exec(prepare) };
    c.spawn().map(Child)
}

/// Starts this very program once more, in the background, where it outlives us and our terminal. Of our environment it
/// has only those that are named. Gives what it writes to its standard output.
pub fn start_background(args: &[impl AsRef<OsStr>], environment: &[&str]) -> io::Result<PipeReader> {
    let (ours, theirs) = io::pipe()?;
    let mut c = Command::new(std::env::current_exe()?);
    c.args(args).env_clear().envs(environment.iter().filter_map(|n| Some((n, std::env::var_os(n)?))));
    c.stdin(Stdio::null()).stdout(theirs).stderr(Stdio::null()).current_dir("/");
    let prepare = || {
        // SAFETY: as in `start`. The first child ends at once, so that nobody has to wait for the second one.
        unsafe {
            check(setsid())?;
            if check(fork())? > 0 {
                _exit(0);
            }
        }
        Ok(())
    };
    // SAFETY: see there.
    unsafe { c.pre_exec(prepare) };
    c.spawn()?.wait()?;
    Ok(ours)
}

/// The standard output becomes nothing, so that whoever reads it sees its end.
pub fn close_output() {
    if let Ok(null) = OpenOptions::new().write(true).open("/dev/null") {
        // SAFETY: two open files. The one that was the standard output is closed.
        unsafe { dup2(null.as_raw_fd(), 1) };
    }
}

/// So many files this program may have open. It asks for as many as it can get.
pub fn most_files() -> usize {
    let mut l = [0; 2];
    // SAFETY: `l` is a `struct rlimit`.
    unsafe {
        if getrlimit(RLIMIT_NOFILE, &mut l) == 0 && setrlimit(RLIMIT_NOFILE, &[l[1], l[1]]) == 0 {
            l[0] = l[1];
        }
    }
    usize::try_from(l[0]).unwrap_or(usize::MAX)
}

// --- Files ---------------------------------------------------------------------------------------------------------

/// False if another process has it. The lock goes when the file is closed.
pub fn lock(f: &File) -> io::Result<bool> {
    // SAFETY: an open file.
    match check(unsafe { flock(f.as_raw_fd(), LOCK_EX | LOCK_NB) }) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
        r => r.map(|_| true),
    }
}

/// Only what has been written takes place on the disk. Here all files are like that.
pub fn make_sparse(_: &File) -> io::Result<()> {
    Ok(())
}

/// An ordinary file that is only read. Anything else is an error, and nobody waits for it.
pub fn open_to_read(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(path)?;
    if f.metadata()?.is_file() { Ok(f) } else { Err(io::Error::new(io::ErrorKind::InvalidInput, "보통 파일이 아닙니다")) }
}

/// A file that is being written and has no name yet. If it never gets one, whatever the reason, nothing is left of it.
pub struct Unfinished {
    file: File,
    target: PathBuf,
    /// Where it is until then, on file systems that have no files without a name.
    meanwhile: Option<PathBuf>,
}

impl Unfinished {
    pub fn new(target: &Path) -> io::Result<Unfinished> {
        let folder = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let nameless = OpenOptions::new().write(true).custom_flags(O_TMPFILE).open(folder);
        const EOPNOTSUPP: i32 = 95;
        let (file, meanwhile) = match nameless {
            Err(e) if e.kind() == io::ErrorKind::IsADirectory || e.raw_os_error() == Some(EOPNOTSUPP) => {
                let path = beside(target);
                (OpenOptions::new().write(true).create_new(true).open(&path)?, Some(path))
            }
            r => (r?, None),
        };
        Ok(Unfinished { file, target: target.into(), meanwhile })
    }

    pub fn file(&mut self) -> &mut File {
        &mut self.file
    }

    /// Now it has its name, and what had it before is gone.
    pub fn finish(mut self) -> io::Result<PathBuf> {
        if self.meanwhile.is_none() {
            let own = format!("/proc/self/fd/{}", self.file.as_raw_fd());
            let name = |path: &Path| {
                let (from, to) = (CString::new(own.as_str())?, CString::new(path.as_os_str().as_encoded_bytes())?);
                // SAFETY: strings that live until the call is over.
                check(unsafe { linkat(AT_FDCWD, from.as_ptr(), AT_FDCWD, to.as_ptr(), AT_SYMLINK_FOLLOW) })
            };
            match name(&self.target) {
                // Nothing can get a name that is taken. So it gets another one first.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let path = beside(&self.target);
                    name(&path)?;
                    self.meanwhile = Some(path);
                }
                r => {
                    r?;
                    return Ok(self.target.clone());
                }
            }
        }
        if let Some(path) = &self.meanwhile {
            std::fs::rename(path, &self.target)?;
            self.meanwhile = None;
        }
        Ok(self.target.clone())
    }
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        if let Some(path) = &self.meanwhile {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// A name in the same folder that nobody else has.
fn beside(target: &Path) -> PathBuf {
    static LAST: AtomicU32 = AtomicU32::new(0);
    target.with_file_name(format!(".ondol-{}-{}", std::process::id(), LAST.fetch_add(1, Ordering::Relaxed)))
}

pub fn is_program(path: &Path) -> bool {
    path.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

// --- Terminals -----------------------------------------------------------------------------------------------------

/// The terminal in which this program runs, as it was found.
pub struct Terminal(Termios);

impl Terminal {
    /// From now on every key comes at once and nothing is done with it here. None if the standard input or output is
    /// something else.
    pub fn take() -> io::Result<Option<Terminal>> {
        // SAFETY: plain calls; the structure has room for what the library fills in.
        unsafe {
            if isatty(0) == 0 || isatty(1) == 0 {
                return Ok(None);
            }
            let mut before = std::mem::zeroed();
            check(tcgetattr(0, &mut before))?;
            let mut raw = before;
            cfmakeraw(&mut raw);
            check(tcsetattr(0, 0, &raw))?;
            Ok(Some(Terminal(before)))
        }
    }

    pub fn give_back(&self) {
        // SAFETY: what `tcgetattr` has given. If it fails, there is no terminal any more.
        unsafe { tcsetattr(0, 0, &self.0) };
    }

    /// Rows and columns.
    pub fn size(&self) -> (u16, u16) {
        let mut s = [0u16; 4];
        // SAFETY: `s` is a `struct winsize`.
        unsafe { ioctl(1, TIOCGWINSZ, &raw mut s) };
        (s[0], s[1])
    }

    /// What is typed.
    pub fn read(&self, b: &mut [u8]) -> io::Result<usize> {
        io::stdin().lock().read(b)
    }
}

/// From now on `tell` hears of these things, in a thread of its own. Without it they do what they do to any program.
/// Must be called before other threads are started.
pub fn listen_for_events(mut tell: impl FnMut(Event) + Send + 'static) -> io::Result<()> {
    let mut set: SignalSet = [0; 16];
    // SAFETY: `set` is at least as large as a `sigset_t`. Threads that are started later begin with this mask.
    unsafe {
        sigemptyset(&mut set);
        for n in [SIGHUP, SIGINT, SIGTERM, SIGWINCH] {
            sigaddset(&mut set, n);
        }
        pthread_sigmask(SIG_BLOCK, &set, std::ptr::null_mut());
    }
    std::thread::Builder::new().name("events".into()).spawn(move || {
        loop {
            let mut n = 0;
            // SAFETY: a set that was filled in, and room for the number.
            if unsafe { sigwait(&set, &mut n) } != 0 {
                return;
            }
            tell(match n {
                SIGWINCH => Event::Resized,
                SIGINT => Event::Interrupt,
                n => Event::End(128 + n as u8),
            });
        }
    })?;
    Ok(())
}

/// Waits until `test` is true, for this long.
pub fn wait_until(time: Duration, mut test: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + time;
    loop {
        if test() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

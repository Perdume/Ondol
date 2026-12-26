//! What this program needs from Linux and the standard library does not have.

use std::ffi::{c_char, c_int, c_uint, c_ulong};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::process::Command;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

unsafe extern "C" {
    fn memfd_create(name: *const c_char, flags: c_uint) -> c_int;
    fn prctl(what: c_int, ...) -> c_int;
    fn getppid() -> c_int;
    fn fcntl(fd: c_int, what: c_int, ...) -> c_int;
    fn ioctl(fd: c_int, what: c_ulong, ...) -> c_int;
    fn tcgetattr(fd: c_int, to: *mut Attributes) -> c_int;
    fn tcsetattr(fd: c_int, when: c_int, from: *const Attributes) -> c_int;
    fn sigemptyset(set: *mut SignalSet) -> c_int;
    fn sigaddset(set: *mut SignalSet, n: c_int) -> c_int;
    fn sigwait(set: *const SignalSet, n: *mut c_int) -> c_int;
    fn pthread_sigmask(how: c_int, set: *const SignalSet, old: *mut SignalSet) -> c_int;
}

const GETFD: c_int = 1;
const SETFD: c_int = 2;
const GETFL: c_int = 3;
const SETFL: c_int = 4;

/// `kvm` if this machine has it and lets us use it.
pub fn accelerator() -> &'static str {
    const GET_API_VERSION: c_ulong = 0xae00;
    let kvm = OpenOptions::new().read(true).write(true).open("/dev/kvm");
    // SAFETY: this request has no argument.
    let works = kvm.is_ok_and(|f| unsafe { ioctl(f.as_raw_fd(), GET_API_VERSION, 0) } == 12);
    if works { "kvm" } else { "tcg,thread=multi" }
}

/// A file in memory that has no name and goes with the last process that has it open.
pub fn unnamed_file(content: &[u8]) -> io::Result<File> {
    // SAFETY: a string that lives for good. A result that is no error is a descriptor that belongs to nobody yet.
    let mut f = unsafe {
        match memfd_create(c"ondol-kernel".as_ptr(), 1) {
            -1 => return Err(io::Error::last_os_error()),
            fd => File::from_raw_fd(fd),
        }
    };
    f.write_all(content)?;
    Ok(f)
}

/// Lets the program that `c` starts have this file, under the same number. It must still be open then.
pub fn hand_over(c: &mut Command, f: &impl AsRawFd) {
    use std::os::unix::process::CommandExt;
    let fd = f.as_raw_fd();
    // SAFETY: fcntl may be called between fork and exec.
    unsafe {
        c.pre_exec(move || match fcntl(fd, GETFD) {
            -1 => Err(io::Error::last_os_error()),
            flags if fcntl(fd, SETFD, flags & !1) == -1 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
}

/// The program that `c` starts dies with this one, however that happens. This must be called from the main thread,
/// because what counts is the thread.
pub fn die_with_us(c: &mut Command) {
    use std::os::unix::process::CommandExt;
    const DEATH_SIGNAL: c_int = 1;
    const KILL: c_ulong = 9;
    let us = std::process::id();
    // SAFETY: both may be called between fork and exec.
    unsafe {
        c.pre_exec(move || {
            if prctl(DEATH_SIGNAL, KILL) == -1 {
                return Err(io::Error::last_os_error());
            }
            // It may have happened already.
            if getppid() as u32 == us { Ok(()) } else { Err(io::ErrorKind::Other.into()) }
        });
    }
}

/// `struct termios` of glibc, and more.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Attributes([u8; 128]);

/// How stdin and stdout were before QEMU got them. It puts them back at its end, but not if it is killed.
pub struct Terminal {
    attributes: Option<Attributes>,
    flags: [c_int; 2],
}

impl Terminal {
    pub fn save() -> Terminal {
        let mut a = Attributes([0; 128]);
        // SAFETY: there is room for the attributes, and fcntl gets no pointers.
        unsafe {
            let is_terminal = tcgetattr(0, &mut a) == 0;
            Terminal { attributes: is_terminal.then_some(a), flags: [fcntl(0, GETFL), fcntl(1, GETFL)] }
        }
    }

    pub fn restore(&self) {
        const NOW: c_int = 0;
        // SAFETY: as above. Nothing can be done about an error.
        unsafe {
            if let Some(a) = &self.attributes {
                tcsetattr(0, NOW, a);
            }
            for (fd, flags) in (0..).zip(self.flags) {
                if flags != -1 {
                    fcntl(fd, SETFL, flags);
                }
            }
        }
    }
}

/// `sigset_t`.
#[repr(C)]
struct SignalSet([u64; 16]);

/// The signals that ask this program to end. They wait until somebody listens, so that the terminal is always put
/// back in order.
pub struct Signals(Arc<Mutex<Heard>>);

#[derive(Default)]
struct Heard {
    signal: Option<i32>,
    tell: Option<Sender<i32>>,
}

impl Signals {
    /// Must come before there are any other threads.
    pub fn take() -> Signals {
        const BLOCK: c_int = 0;
        const HANGUP: c_int = 1;
        const INTERRUPT: c_int = 2;
        const TERMINATE: c_int = 15;
        let mut set = SignalSet([0; 16]);
        // SAFETY: the set is large enough, and an old one is not wanted.
        unsafe {
            sigemptyset(&mut set);
            for n in [HANGUP, INTERRUPT, TERMINATE] {
                sigaddset(&mut set, n);
            }
            pthread_sigmask(BLOCK, &set, std::ptr::null_mut());
        }
        let heard = Arc::new(Mutex::new(Heard::default()));
        let ours = heard.clone();
        std::thread::spawn(move || {
            loop {
                let mut n = 0;
                // SAFETY: both live in this thread.
                if unsafe { sigwait(&set, &mut n) } == 0 {
                    let mut h = ours.lock().unwrap();
                    h.signal = Some(n);
                    if let Some(t) = &h.tell {
                        let _ = t.send(n);
                    }
                }
            }
        });
        Signals(heard)
    }

    /// From now on they go there, also one that has come before.
    pub fn send_to(&self, to: Sender<i32>) {
        let mut h = self.0.lock().unwrap();
        if let Some(n) = h.signal {
            let _ = to.send(n);
        }
        h.tell = Some(to);
    }
}

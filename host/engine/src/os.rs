//! The little that has to be asked of the operating system beyond what `std` offers.

use std::fs::File;
use std::io;
use std::time::Duration;

/// Memory in whole pages, all zero.
pub struct Pages {
    start: *mut u8,
    len: usize,
}

// SAFETY: only an address and a length. Who writes there is up to the users.
unsafe impl Send for Pages {}
// SAFETY: as above.
unsafe impl Sync for Pages {}

impl Pages {
    pub fn start(&self) -> *mut u8 {
        self.start
    }

    pub fn len(&self) -> usize {
        self.len
    }
}

#[cfg(unix)]
mod sys {
    use super::*;
    use std::os::unix::fs::FileExt;

    unsafe extern "C" {
        fn mmap(at: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
        fn munmap(at: *mut u8, len: usize) -> i32;
    }

    impl Pages {
        /// `code`: it can be executed, too.
        pub fn new(len: usize, code: bool) -> io::Result<Pages> {
            const RW: i32 = 3;
            const X: i32 = 4;
            const PRIVATE: i32 = 2;
            const ANONYMOUS: i32 = 0x20;
            const NO_RESERVE: i32 = 0x4000;
            // SAFETY: new memory wherever there is room.
            let start = unsafe {
                mmap(core::ptr::null_mut(), len, RW | if code { X } else { 0 }, PRIVATE | ANONYMOUS | NO_RESERVE, -1, 0)
            };
            if start.addr() == usize::MAX { Err(io::Error::last_os_error()) } else { Ok(Pages { start, len }) }
        }
    }

    impl Drop for Pages {
        fn drop(&mut self) {
            // SAFETY: ours, and nobody uses it any more.
            unsafe { munmap(self.start, self.len) };
        }
    }

    pub fn read_at(f: &File, b: &mut [u8], at: u64) -> io::Result<usize> {
        f.read_at(b, at)
    }

    pub fn write_at(f: &File, b: &[u8], at: u64) -> io::Result<usize> {
        f.write_at(b, at)
    }

    pub fn fine_timer() {}
}

#[cfg(windows)]
mod sys {
    use super::*;
    use std::os::windows::fs::FileExt;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(at: *mut u8, len: usize, kind: u32, protect: u32) -> *mut u8;
        fn VirtualFree(at: *mut u8, len: usize, kind: u32) -> i32;
    }

    #[link(name = "winmm")]
    unsafe extern "system" {
        fn timeBeginPeriod(ms: u32) -> u32;
    }

    impl Pages {
        /// `code`: it can be executed, too.
        pub fn new(len: usize, code: bool) -> io::Result<Pages> {
            const COMMIT_RESERVE: u32 = 0x3000;
            const READ_WRITE: u32 = 4;
            const EXECUTE_READ_WRITE: u32 = 0x40;
            // SAFETY: new memory wherever there is room.
            let start = unsafe {
                VirtualAlloc(core::ptr::null_mut(), len, COMMIT_RESERVE, if code { EXECUTE_READ_WRITE } else { READ_WRITE })
            };
            if start.is_null() { Err(io::Error::last_os_error()) } else { Ok(Pages { start, len }) }
        }
    }

    impl Drop for Pages {
        fn drop(&mut self) {
            // SAFETY: ours, and nobody uses it any more.
            unsafe { VirtualFree(self.start, 0, 0x8000) };
        }
    }

    pub fn read_at(f: &File, b: &mut [u8], at: u64) -> io::Result<usize> {
        f.seek_read(b, at)
    }

    pub fn write_at(f: &File, b: &[u8], at: u64) -> io::Result<usize> {
        f.seek_write(b, at)
    }

    /// Lets sleeping threads wake up to the millisecond instead of 64 times a second.
    pub fn fine_timer() {
        // SAFETY: no memory involved. Windows takes it back when the process ends.
        unsafe { timeBeginPeriod(1) };
    }
}

pub use sys::fine_timer;

pub fn read_all_at(f: &File, mut b: &mut [u8], mut at: u64) -> io::Result<()> {
    while !b.is_empty() {
        match sys::read_at(f, b, at) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => (b, at) = (&mut b[n..], at + n as u64),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn write_all_at(f: &File, mut b: &[u8], mut at: u64) -> io::Result<()> {
    while !b.is_empty() {
        match sys::write_at(f, b, at) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => (b, at) = (&b[n..], at + n as u64),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// How long a thread that has nothing to do sleeps at most.
pub const LONG: Duration = Duration::from_secs(3600);

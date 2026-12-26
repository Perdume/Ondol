//! What `ondol` needs from Linux and Windows, in the same words for both. See docs/HOST.md.

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod os;
#[cfg(windows)]
#[path = "windows/mod.rs"]
mod os;

pub use os::*;

use std::time::{Duration, Instant};

/// Something that happens to a program from outside.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    /// The terminal has another size.
    Resized,
    /// Ctrl+C, where it is not a key like any other.
    Interrupt,
    /// The program is to end, and this is the exit code that says why.
    End(u8),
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

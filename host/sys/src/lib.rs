//! What `ondol` needs from Linux and Windows, in the same words for both. See docs/HOST.md.

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod os;
#[cfg(windows)]
#[path = "windows.rs"]
mod os;

pub use os::*;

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

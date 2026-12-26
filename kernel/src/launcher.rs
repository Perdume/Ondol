//! What the program that has started this machine hears from it (docs/UPDATE.md, section 5). It goes one way,
//! a byte at a time, through an I/O port behind which QEMU's debug console puts it into a pipe.

use crate::arch::io::outb;
use crate::cmdline;
use crate::errno::{Errno, Res};

const PORT: u16 = 0xe8;

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Word {
    /// The system works: from now on it is watched.
    Up = b'U',
    /// It still does.
    Alive = b'H',
    /// The end is near, and wanted.
    PowerOff = b'O',
    Reboot = b'R',
    /// It is not.
    Panic = b'P',
}

/// False also as long as nobody knows.
pub fn listens() -> bool {
    cmdline::is_known() && cmdline::get().launcher
}

/// Works anywhere, also while the kernel dies.
pub fn say(w: Word) {
    if listens() {
        // SAFETY: a port of the launcher's own device.
        unsafe { outb(PORT, w as u8) };
    }
}

/// For /proc/ondol/launcher. Programs tell how they are, not the kernel by itself: a kernel in which only the
/// timer still ticks is not well.
pub fn command(text: &str) -> Res<()> {
    if !listens() {
        return Err(Errno::ENXIO);
    }
    match text {
        "up" => say(Word::Up),
        "alive" => say(Word::Alive),
        _ => return Err(Errno::EINVAL),
    }
    Ok(())
}

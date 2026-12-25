//! COM1 (16550) and QEMU's debug console, and `kprintln!` on top of them.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::io::{inb, outb};
use super::percpu::cpu_id;
use crate::panic;

const COM1: u16 = 0x3f8;
const DEBUGCON: u16 = 0xe9;

/// Once user space owns the console, the kernel's own messages go to the debug console only.
static USER_OWNS_CONSOLE: AtomicBool = AtomicBool::new(false);

/// Number of the processor that writes, plus 1: what one writes at a time stays in one piece.
static WRITER: AtomicU32 = AtomicU32::new(0);

/// Runs `f` as the only writer. This is the innermost lock of all, and a special one: it also has to
/// work in an NMI that hit the writer itself, and after the writer has been stopped for good.
fn alone(f: impl FnOnce()) {
    let me = cpu_id() as u32 + 1;
    let mine = loop {
        match WRITER.compare_exchange_weak(0, me, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => break true,
            Err(w) if w == me || panic::is_dying() => break false,
            // Whoever writes does nothing else meanwhile, so this ends soon.
            Err(_) => core::hint::spin_loop(),
        }
    };
    f();
    if mine {
        WRITER.store(0, Ordering::Release);
    }
}

pub fn init() {
    // SAFETY: COM1 belongs to this module.
    unsafe {
        outb(COM1 + 1, 0); // no interrupts yet
        outb(COM1 + 3, 0x80); // divisor latch
        outb(COM1, 1); // 115200 baud
        outb(COM1 + 1, 0);
        outb(COM1 + 3, 0x03); // 8N1
        outb(COM1 + 2, 0x87); // FIFO on and empty, interrupt at 8 bytes or when the line falls silent
        outb(COM1 + 4, 0x0b); // DTR, RTS, OUT2 (gates the interrupt line)
    }
}

/// Start delivering typed bytes to `tty::uart_input`.
pub fn enable_input() {
    super::irq_register(4, on_irq);
    // SAFETY: COM1 belongs to this module.
    unsafe { outb(COM1 + 1, 0x01) };
}

fn on_irq() {
    // SAFETY: COM1 belongs to this module; reading the data port consumes one received byte.
    unsafe {
        inb(COM1 + 2); // acknowledge
        let mut burst = [0; 16];
        loop {
            let mut n = 0;
            while n < burst.len() && inb(COM1 + 5) & 1 != 0 {
                burst[n] = inb(COM1);
                n += 1;
            }
            if n == 0 {
                break;
            }
            crate::tty::uart_input(&burst[..n]);
        }
    }
}

pub fn uart_write(bytes: &[u8]) {
    for part in bytes.chunks(256) {
        alone(|| write_com1(part));
    }
}

fn write_com1(bytes: &[u8]) {
    for &b in bytes {
        // SAFETY: COM1 belongs to this module.
        unsafe {
            while inb(COM1 + 5) & 0x20 == 0 {
                core::hint::spin_loop();
            }
            outb(COM1, b);
        }
    }
}

pub fn console_to_user() {
    USER_OWNS_CONSOLE.store(true, Ordering::Relaxed);
}

/// Writes text to the serial port (with CR LF) and/or the debug console.
struct Out {
    serial: bool,
}

impl Write for Out {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if self.serial {
                if b == b'\n' {
                    write_com1(b"\r");
                }
                write_com1(&[b]);
            }
            // SAFETY: port 0xE9 is QEMU's debug console; on real hardware the write goes nowhere.
            unsafe { outb(DEBUGCON, b) };
        }
        Ok(())
    }
}

pub fn print(args: fmt::Arguments) {
    crate::klog::add(args);
    print_unlogged(args);
}

/// Leaves the log alone: an NMI may come while it is in use.
pub fn print_unlogged(args: fmt::Arguments) {
    let serial = !USER_OWNS_CONSOLE.load(Ordering::Relaxed);
    alone(|| _ = Out { serial }.write_fmt(args));
}

/// For panics: always on both.
pub fn print_loud(args: fmt::Arguments) {
    alone(|| _ = Out { serial: true }.write_fmt(args));
}

/// A line of kernel log.
macro_rules! kprintln {
    ($($arg:tt)*) => {
        $crate::arch::uart::print(format_args!("{}\n", format_args!($($arg)*)))
    };
}

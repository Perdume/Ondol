//! The console, and what else happens to a program from outside.

use super::check;
use crate::Event;
use ondol_win32::*;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::windows::io::IntoRawHandle;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// How often the size of the window is looked at. The console tells only those of a change who read its keys one by one.
const LOOK: Duration = Duration::from_millis(200);

/// The number of one of the standard handles.
type Which = u32;

const INPUT: Which = STD_INPUT_HANDLE as Which;
const OUTPUT: Which = STD_OUTPUT_HANDLE as Which;
const ERROR: Which = STD_ERROR_HANDLE as Which;

fn handle(which: Which) -> HANDLE {
    // SAFETY: gives a handle of the process, or one with which every call fails.
    unsafe { GetStdHandle(which) }
}

/// Some who start a program in a console do not say that its input and output are there.
pub(super) fn complete() {
    for (which, name) in [(INPUT, "CONIN$"), (OUTPUT, "CONOUT$"), (ERROR, "CONOUT$")] {
        if handle(which).is_null()
            && let Ok(f) = OpenOptions::new().read(true).write(true).open(name)
        {
            // SAFETY: an open file, which stays open.
            unsafe { SetStdHandle(which, f.into_raw_handle()) };
        }
    }
}

/// None if it is no console. The terminals of Git Bash and Cygwin are pipes.
fn mode(which: Which) -> Option<u32> {
    let mut m = 0;
    // SAFETY: fails for anything else.
    (unsafe { GetConsoleMode(handle(which), &mut m) } != 0).then_some(m)
}

// --- In ------------------------------------------------------------------------------------------------------------

/// The console in which this program runs, as it was found.
pub struct Terminal {
    input: u32,
    output: u32,
    typed: Mutex<Typed>,
}

#[derive(Default)]
struct Typed {
    /// What nobody has fetched yet, the last byte first.
    rest: Vec<u8>,
    /// The first half of a character that comes in two.
    half: Option<u16>,
}

impl Terminal {
    /// From now on every key comes at once, as a terminal sends it, and nothing is done with it here. The console
    /// understands what terminals understand. None if the standard input or output is something else.
    pub fn take() -> io::Result<Option<Terminal>> {
        let (Some(input), Some(output)) = (mode(INPUT), mode(OUTPUT)) else { return Ok(None) };
        let t = Terminal { input, output, typed: Mutex::default() };
        // The mouse stays with the window, for marking and copying. A program of the guest that wants it says so in its output.
        let keys = input & !(ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_MOUSE_INPUT) as u32;
        let keys = keys | (ENABLE_EXTENDED_FLAGS | ENABLE_VIRTUAL_TERMINAL_INPUT) as u32;
        let words = output | (ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN) as u32;
        // SAFETY: two consoles.
        let r = check(unsafe { SetConsoleMode(handle(INPUT), keys) }).and_then(|()| check(unsafe { SetConsoleMode(handle(OUTPUT), words) }));
        r.inspect_err(|_| t.give_back()).map(|()| Some(t))
    }

    pub fn give_back(&self) {
        // SAFETY: what was there before. If it fails, there is no console any more.
        unsafe {
            SetConsoleMode(handle(INPUT), self.input);
            SetConsoleMode(handle(OUTPUT), self.output);
        }
    }

    /// Rows and columns.
    pub fn size(&self) -> (u16, u16) {
        size()
    }

    /// What is typed.
    pub fn read(&self, b: &mut [u8]) -> io::Result<usize> {
        let mut t = self.typed.lock().unwrap_or_else(PoisonError::into_inner);
        while t.rest.is_empty() {
            let mut units = [0u16; 512];
            let mut n = 0;
            // On older systems ReadFile loses everything but English.
            // SAFETY: there is room for as many units as are asked for.
            check(unsafe { ReadConsoleW(handle(INPUT), units.as_mut_ptr().cast(), units.len() as u32, &mut n, null_mut()) })?;
            let mut got: Vec<u16> = t.half.take().into_iter().chain(units[..n as usize].iter().copied()).collect();
            if got.last().is_some_and(is_first_half) {
                t.half = got.pop();
            }
            t.rest = String::from_utf16_lossy(&got).into_bytes();
            t.rest.reverse();
        }
        let n = b.len().min(t.rest.len());
        let from = t.rest.len() - n;
        b[..n].iter_mut().zip(t.rest.drain(from..).rev()).for_each(|(to, c)| *to = c);
        Ok(n)
    }
}

fn is_first_half(unit: &u16) -> bool {
    (0xd800..0xdc00).contains(unit)
}

/// Rows and columns, or 0 and 0 if there is no console.
fn size() -> (u16, u16) {
    let mut i = CONSOLE_SCREEN_BUFFER_INFO::default();
    // SAFETY: fills in the structure, or fails.
    if unsafe { GetConsoleScreenBufferInfo(handle(OUTPUT), &mut i) } == 0 {
        return (0, 0);
    }
    let side = |a: i16, b: i16| (b as i32 - a as i32 + 1).clamp(1, 1000) as u16;
    (side(i.srWindow.Top, i.srWindow.Bottom), side(i.srWindow.Left, i.srWindow.Right))
}

// --- Out -----------------------------------------------------------------------------------------------------------

/// The standard output or the standard error, for bytes of any kind.
pub struct Output {
    which: Which,
    /// The beginning of a character whose end has not come yet.
    rest: Vec<u8>,
}

impl Output {
    pub fn normal() -> Output {
        Output { which: OUTPUT, rest: Vec::new() }
    }
    pub fn error() -> Output {
        Output { which: ERROR, rest: Vec::new() }
    }
}

impl Write for Output {
    /// They go out at once. A console gets letters, whatever code page it has, and what is no letter becomes a mark.
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if mode(self.which).is_none() {
            return if self.which == OUTPUT {
                let mut o = io::stdout().lock();
                o.write_all(b)?;
                o.flush().map(|()| b.len())
            } else {
                io::stderr().write_all(b).map(|()| b.len())
            };
        }
        self.rest.extend_from_slice(b);
        let units: Vec<u16> = letters(&mut self.rest).encode_utf16().collect();
        let mut left = &units[..];
        while !left.is_empty() {
            // Older consoles refuse large pieces. The halves of a character stay together.
            let mut n = left.len().min(8192);
            if n < left.len() && is_first_half(&left[n - 1]) {
                n -= 1;
            }
            let mut done = 0;
            // SAFETY: `left` has `n` units.
            check(unsafe { WriteConsoleW(handle(self.which), left.as_ptr().cast_mut().cast(), n as u32, &mut done, null_mut()) })?;
            if done == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            left = &left[done as usize..];
        }
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Takes out all but the beginning of a character at the end, which has three bytes at the most.
fn letters(bytes: &mut Vec<u8>) -> String {
    let mut text = String::new();
    loop {
        let (good, bad) = match std::str::from_utf8(bytes) {
            Ok(s) => (s.len(), None),
            Err(e) => (e.valid_up_to(), e.error_len()),
        };
        text.push_str(&String::from_utf8_lossy(&bytes[..good]));
        bytes.drain(..good + bad.unwrap_or(0));
        if bad.is_none() {
            return text;
        }
        text.push(char::REPLACEMENT_CHARACTER);
    }
}

/// The standard output becomes nothing, so that whoever reads it sees its end.
pub fn close_output() {
    if let Ok(null) = OpenOptions::new().write(true).open("NUL") {
        let before = handle(OUTPUT);
        // SAFETY: an open file that stays open, and one that nobody can use any more.
        unsafe {
            if SetStdHandle(OUTPUT, null.into_raw_handle()) != 0 && !before.is_null() && before != INVALID_HANDLE_VALUE {
                CloseHandle(before);
            }
        }
    }
}

/// If Windows has made a console for this program alone, because somebody has clicked on it, that goes away.
pub fn close_own_console() -> bool {
    let mut others = [0; 2];
    // SAFETY: room for as many numbers as is said.
    unsafe { GetConsoleProcessList(others.as_mut_ptr(), others.len() as u32) == 1 && FreeConsole() != 0 }
}

// --- Events --------------------------------------------------------------------------------------------------------

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static ENDING: AtomicBool = AtomicBool::new(false);

/// Runs in a thread that Windows makes for it.
unsafe extern "system" fn hear(what: u32) -> BOOL {
    if what == CTRL_C_EVENT as u32 || what == CTRL_BREAK_EVENT as u32 {
        INTERRUPTED.store(true, Ordering::SeqCst);
        return 1;
    }
    // The window is being closed, or the user leaves. When this function comes back, the process is gone.
    ENDING.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_secs(4));
    0
}

/// From now on `tell` hears of these things, in a thread of its own. Without it they do what they do to any program.
/// Must be called before other threads are started.
pub fn listen_for_events(mut tell: impl FnMut(Event) + Send + 'static) -> io::Result<()> {
    // SAFETY: a function that stays.
    check(unsafe { SetConsoleCtrlHandler(Some(hear), 1) })?;
    std::thread::Builder::new().name("events".into()).spawn(move || {
        let mut before = size();
        loop {
            if INTERRUPTED.swap(false, Ordering::SeqCst) {
                tell(Event::Interrupt);
            }
            if ENDING.swap(false, Ordering::SeqCst) {
                // As if by SIGHUP.
                tell(Event::End(128 + 1));
            }
            let now = size();
            if now != before {
                before = now;
                tell(Event::Resized);
            }
            std::thread::sleep(LOOK);
        }
    })?;
    Ok(())
}

//! Terminals, on the serial line and in pairs (`pty`): line editing, echo, control characters, job
//! control.
//!
//! The session that a terminal controls and its foreground group are part of its state, behind one
//! lock.  Input from the serial line is processed and echoed right in the UART interrupt, which
//! never comes while its CPU holds a lock.  Signals and wake-ups go out after the lock is
//! released: finding out who is meant needs the process tables, whose lock comes first.

#[path = "tty/pty.rs"] // tests/sync includes this file from elsewhere
pub mod pty;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering::Relaxed;

use crate::arch::{now_ns, uart_write};
use crate::errno::{Errno, Res};
use crate::mm::pieces::Pieces;
use crate::mm::user::{Pinned, Uio};
use crate::proc::signal::{self, SIGCONT, SIGHUP, SIGINT, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU, SIGWINCH, SigInfo};
use crate::proc::{self, Process, current};
use crate::sched::{self, POLL, Wake};
use crate::sync::{KCell, Once, WaitQueue};
use crate::vfs::abi::*;
use crate::vfs::{File, Stat, Status};

const MAJOR: u32 = 4;
const MINOR: u32 = 64;

// --- termios --------------------------------------------------------------------------------

const ISTRIP: u32 = 0o40;
const INLCR: u32 = 0o100;
const IGNCR: u32 = 0o200;
const ICRNL: u32 = 0o400;
const IXON: u32 = 0o2000;
const IXANY: u32 = 0o4000;
const IUTF8: u32 = 0o40000;

const OPOST: u32 = 0o1;
const ONLCR: u32 = 0o4;
const OCRNL: u32 = 0o10;
const ONOCR: u32 = 0o20;
const ONLRET: u32 = 0o40;
const TABDLY: u32 = 0o14000;

const ISIG: u32 = 0o1;
const ICANON: u32 = 0o2;
const ECHO: u32 = 0o10;
const ECHOE: u32 = 0o20;
const ECHOK: u32 = 0o40;
const ECHONL: u32 = 0o100;
const NOFLSH: u32 = 0o200;
const TOSTOP: u32 = 0o400;
const ECHOCTL: u32 = 0o1000;
const ECHOKE: u32 = 0o4000;
const IEXTEN: u32 = 0o100000;

const VINTR: usize = 0;
const VQUIT: usize = 1;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;
const VTIME: usize = 5;
const VMIN: usize = 6;
const VSTART: usize = 8;
const VSTOP: usize = 9;
const VSUSP: usize = 10;
const VEOL: usize = 11;
const VREPRINT: usize = 12;
const VWERASE: usize = 14;
const VLNEXT: usize = 15;
const VEOL2: usize = 16;

/// `struct termios` as the kernel knows it: 36 bytes, not the 60 of the C library.
#[derive(Clone, Copy)]
struct Termios {
    iflag: u32,
    oflag: u32,
    cflag: u32,
    lflag: u32,
    line: u8,
    cc: [u8; 19],
}

const TERMIOS_SIZE: usize = 36;

impl Termios {
    const DEFAULT: Termios = Termios {
        iflag: ICRNL | IXON,
        oflag: OPOST | ONLCR,
        cflag: 0o10002 | 0o60 | 0o200 | 0o2000 | 0o4000, // B115200 CS8 CREAD HUPCL CLOCAL
        lflag: ISIG | ICANON | ECHO | ECHOE | ECHOK | IEXTEN | ECHOCTL | ECHOKE,
        line: 0,
        cc: [3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26, 0, 18, 15, 23, 22, 0, 0, 0],
    };

    fn to_bytes(self) -> [u8; TERMIOS_SIZE] {
        let mut b = [0; TERMIOS_SIZE];
        for (i, f) in [self.iflag, self.oflag, self.cflag, self.lflag].into_iter().enumerate() {
            b[i * 4..i * 4 + 4].copy_from_slice(&f.to_le_bytes());
        }
        b[16] = self.line;
        b[17..].copy_from_slice(&self.cc);
        b
    }

    fn from_bytes(b: &[u8; TERMIOS_SIZE]) -> Self {
        let f = |i: usize| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
        Termios { iflag: f(0), oflag: f(1), cflag: f(2), lflag: f(3), line: b[16], cc: b[17..].try_into().unwrap() }
    }

    fn l(&self, flag: u32) -> bool {
        self.lflag & flag != 0
    }

    fn i(&self, flag: u32) -> bool {
        self.iflag & flag != 0
    }

    /// Is `c` this control character? The value 0 switches one off.
    fn is(&self, c: u8, which: usize) -> bool {
        c != 0 && c == self.cc[which]
    }
}

// --- input ----------------------------------------------------------------------------------

const INPUT_SIZE: usize = 64 << 10;

/// Marks on input bytes: the last byte of a line, and an end-of-file character, which ends a
/// line without being part of it. There are marks only while line editing is on.
const LINE_END: u16 = 0x100;
const END_OF_FILE: u16 = 0x200;

/// Typed bytes in order. The last `editing` of them are the line that is not finished yet.
struct Input {
    buf: Option<Box<[u16; INPUT_SIZE]>>,
    head: usize,
    len: usize,
    editing: usize,
}

impl Input {
    const fn new() -> Self {
        Input { buf: None, head: 0, len: 0, editing: 0 }
    }

    fn get(&self, i: usize) -> u16 {
        self.buf.as_ref().map_or(0, |b| b[(self.head + i) % INPUT_SIZE])
    }

    /// Adds a byte to the unfinished line. False if there is no room, and the byte is lost.
    fn push(&mut self, v: u16) -> bool {
        // One place stays free for the end of the line, or a long line could never be read.
        if self.len + (v & (LINE_END | END_OF_FILE) == 0) as usize >= INPUT_SIZE {
            return false;
        }
        let at = (self.head + self.len) % INPUT_SIZE;
        if let Some(b) = &mut self.buf {
            b[at] = v;
        }
        self.len += 1;
        self.editing += 1;
        true
    }

    fn pop_edit(&mut self) -> Option<u8> {
        if self.editing == 0 {
            return None;
        }
        self.len -= 1;
        self.editing -= 1;
        Some(self.get(self.len) as u8)
    }

    fn shift(&mut self) -> u16 {
        let v = self.get(0);
        self.head = (self.head + 1) % INPUT_SIZE;
        self.len -= 1;
        self.editing = self.editing.min(self.len);
        v
    }

    fn clear(&mut self) {
        (self.len, self.editing) = (0, 0);
    }

    /// What FIONREAD tells: the bytes that programs can get, so without end-of-file characters.
    fn count(&self, canonical: bool) -> usize {
        let n = self.available(canonical);
        if canonical { (0..n).filter(|&i| self.get(i) & END_OF_FILE == 0).count() } else { n }
    }

    /// Bytes that a `read` may take now.
    fn available(&self, canonical: bool) -> usize {
        if canonical { self.len - self.editing } else { self.len }
    }

    /// How many bytes the next `read` can get, up to `max`: in canonical mode those of one line.
    /// `None` if there is nothing yet; an end-of-file character on its own is something.
    fn next_read(&self, canonical: bool, max: usize) -> Option<usize> {
        let n = self.available(canonical);
        if n == 0 {
            return None;
        }
        let n = n.min(max);
        if !canonical {
            return Some(n);
        }
        let end = (0..n).map(|i| (i, self.get(i))).find(|(_, v)| v & (LINE_END | END_OF_FILE) != 0);
        Some(end.map_or(n, |(i, v)| i + (v & LINE_END != 0) as usize))
    }

    /// Takes what one `read` gets. The flag tells that it is over, even if nothing came of it.
    fn take(&mut self, canonical: bool, to: &mut Pieces) -> (usize, bool) {
        let mut chunk = [0; 128];
        let (mut n, mut over) = (0, false);
        while !over && self.available(canonical) > 0 {
            let mut k = 0;
            while k < chunk.len() && !over && self.available(canonical) > 0 {
                if self.get(0) & END_OF_FILE == 0 && n + k == to.len() {
                    over = true;
                    break;
                }
                let v = self.shift();
                over = v & (LINE_END | END_OF_FILE) != 0;
                if v & END_OF_FILE == 0 {
                    chunk[k] = v as u8;
                    k += 1;
                }
            }
            to.store(&chunk[..k]);
            n += k;
        }
        (n, over)
    }

    /// Line editing was switched on or off: what is there already must not get lost. Without
    /// line editing there are only bytes, and an end-of-file character is a zero. With it, all
    /// that has come before makes up one line.
    fn change_mode(&mut self, canonical: bool) {
        let (head, len) = (self.head, self.len);
        if let Some(b) = &mut self.buf {
            for i in 0..len {
                b[(head + i) % INPUT_SIZE] &= 0xff;
            }
            if canonical && len > 0 {
                let last = &mut b[(head + len - 1) % INPUT_SIZE];
                *last |= if *last == 0 { END_OF_FILE } else { LINE_END };
            }
        }
        self.editing = 0;
    }
}

/// Where the output of a terminal goes.
enum Sink {
    Serial,
    /// To whoever reads the other end of a pair.
    Master(VecDeque<u8>),
}

/// How much output waits for the reader of the other end.
const OUTPUT_SIZE: usize = 64 << 10;

struct Tty {
    sink: Sink,
    termios: Termios,
    winsize: [u16; 4],
    input: Input,
    /// Cursor column, and the one where the unfinished line begins: tabs need them.
    column: usize,
    line_start: usize,
    /// The next byte loses its special meaning (^V).
    literal: bool,
    /// ^S has stopped the output.
    stopped: bool,
    /// Somebody is in the middle of a `write`. The others wait: what one call writes stays in one
    /// piece, however many pages it lies in.
    writing: bool,
    /// Output on its way to the line: `held` bytes, the first of them for column `held_from`.
    /// Empty whenever the lock is free.
    out: [u8; 256],
    held: usize,
    held_from: usize,
    session: Option<u32>,
    foreground: u32,
    /// Grows with every hang-up. Files opened before are dead.
    generation: u32,
}

/// A terminal as programs see it.
pub struct Terminal {
    t: KCell<Tty>,
    readers: WaitQueue,
    writers: WaitQueue,
    /// Grows whenever there is something new, for edge-triggered epoll.
    news: AtomicU64,
    /// Device number of the side for programs.
    dev: u32,
    pair: Option<pty::Pair>,
}

/// The one on the serial line.
static SERIAL: Once<Arc<Terminal>> = Once::new();

pub fn init() {
    SERIAL.set(Arc::new(Terminal::new(Sink::Serial, makedev(MAJOR, MINOR), None)));
}

impl Terminal {
    fn new(sink: Sink, dev: u32, pair: Option<pty::Pair>) -> Terminal {
        Terminal {
            t: KCell::new(Tty {
                sink,
                termios: Termios::DEFAULT,
                winsize: [0; 4],
                input: Input::new(),
                column: 0,
                line_start: 0,
                literal: false,
                stopped: false,
                writing: false,
                out: [0; 256],
                held: 0,
                held_from: 0,
                session: None,
                foreground: 0,
                generation: 0,
            }),
            readers: WaitQueue::new(),
            writers: WaitQueue::new(),
            news: AtomicU64::new(0),
            dev,
            pair,
        }
    }

    pub fn dev(&self) -> u32 {
        self.dev
    }

    pub fn foreground(&self) -> u32 {
        self.t.with(|t| t.foreground)
    }

    fn tell_poll(&self) {
        self.news.fetch_add(NEWS_IN | NEWS_OUT, Relaxed);
        POLL.wake_all();
    }

    /// Everything may be different now.
    fn stir(&self) {
        self.readers.wake_all();
        self.writers.wake_all();
        self.tell_poll();
    }

    /// Passes on what has been typed.
    fn input(&self, burst: &[u8]) {
        let mut out = Consequences::default();
        let foreground = self.t.with(|t| {
            burst.iter().for_each(|&c| t.receive(c, &mut out));
            t.flush();
            t.foreground
        });
        if foreground != 0 {
            for sig in out.signals.into_iter().filter(|s| *s != 0) {
                signal::send_group(foreground, SigInfo::kernel(sig));
            }
        }
        if out.readable {
            self.readers.wake_all();
        }
        if out.writable {
            self.writers.wake_all();
        }
        if out.readable || out.writable || self.pair.is_some() {
            self.tell_poll();
        }
    }
}

fn is_control(c: u8) -> bool {
    c < 32 || c == 127
}

/// What input asks for besides being stored; done after the lock is released.
#[derive(Default)]
struct Consequences {
    /// Signals for the foreground group in the order in which their keys were pressed first.
    signals: [u32; 3],
    readable: bool,
    writable: bool,
}

impl Consequences {
    fn signal(&mut self, sig: u32) {
        if let Some(slot) = self.signals.iter_mut().find(|s| **s == 0 || **s == sig) {
            *slot = sig;
        }
    }
}

impl Tty {
    /// Puts bytes on their way to the line. `flush` sends them off.
    fn send(&mut self, bytes: &[u8]) {
        if self.held + bytes.len() > self.out.len() {
            self.flush();
        }
        if self.held == 0 {
            self.held_from = self.column;
        }
        self.out[self.held..self.held + bytes.len()].copy_from_slice(bytes);
        self.held += bytes.len();
    }

    fn flush(&mut self) {
        let bytes = &self.out[..core::mem::take(&mut self.held)];
        match &mut self.sink {
            Sink::Serial => uart_write(bytes),
            // Writers have made sure that there is room. Only echoes can be too many.
            Sink::Master(q) => {
                if q.len() + bytes.len() <= OUTPUT_SIZE + 4096 && q.try_reserve(bytes.len()).is_ok() {
                    q.extend(bytes);
                }
            }
        }
    }

    /// How many bytes programs may write now, whatever becomes of them on the way.
    fn room(&self) -> usize {
        match &self.sink {
            Sink::Serial => usize::MAX,
            Sink::Master(q) => OUTPUT_SIZE.saturating_sub(q.len()) / 8, // a tab may become eight blanks
        }
    }

    fn can_write(&self) -> bool {
        !self.stopped && self.room() > 0
    }

    /// Drops what has not been sent off yet.
    fn forget(&mut self) {
        if self.held > 0 {
            (self.held, self.column) = (0, self.held_from);
        }
    }

    /// Writes one byte as OPOST wants it.
    fn output(&mut self, c: u8) {
        let o = self.termios.oflag;
        if o & OPOST == 0 {
            self.send(&[c]);
            return;
        }
        match c {
            b'\n' => {
                self.send(if o & ONLCR != 0 { b"\r\n" } else { b"\n" });
                if o & (ONLCR | ONLRET) != 0 {
                    self.column = 0;
                }
                self.line_start = self.column;
            }
            b'\r' => {
                if o & ONOCR != 0 && self.column == 0 {
                    return;
                }
                let newline = o & OCRNL != 0;
                self.send(if newline { b"\n" } else { b"\r" });
                if !newline || o & ONLRET != 0 {
                    (self.column, self.line_start) = (0, 0);
                }
            }
            b'\t' => {
                let n = 8 - self.column % 8;
                self.send(if o & TABDLY == TABDLY { &b"        "[..n] } else { b"\t" });
                self.column += n;
            }
            8 => {
                self.send(&[8]);
                self.column = self.column.saturating_sub(1);
            }
            _ => {
                self.send(&[c]);
                // UTF-8 continuation bytes take no place of their own.
                if !is_control(c) && !(self.termios.i(IUTF8) && c & 0xc0 == 0x80) {
                    self.column += 1;
                }
            }
        }
    }

    fn output_all(&mut self, s: &[u8]) {
        s.iter().for_each(|&c| self.output(c));
    }

    /// Shows a typed byte; control characters as ^X.
    fn echo(&mut self, c: u8) {
        if self.termios.l(ECHOCTL) && is_control(c) && c != b'\t' {
            // Moves the cursor even without OPOST, which is what counts columns otherwise.
            self.send(&[b'^', c ^ 0x40]);
            self.column += 2;
        } else {
            self.output(c);
        }
    }

    /// Columns that a byte of the unfinished line took when it was echoed at `column`.
    fn width(&self, c: u8, column: usize) -> usize {
        match c {
            b'\t' => 8 - column % 8,
            _ if is_control(c) => 2 * self.termios.l(ECHOCTL) as usize,
            _ => (!self.termios.i(IUTF8) || c & 0xc0 != 0x80) as usize,
        }
    }

    /// Removes the last character of the unfinished line, on the screen too if `show`.
    fn erase(&mut self, show: bool) -> bool {
        let Some(mut c) = self.input.pop_edit() else { return false };
        while self.termios.i(IUTF8) && c & 0xc0 == 0x80 {
            match self.input.pop_edit() {
                Some(b) => c = b,
                None => break,
            }
        }
        if show {
            let mut column = self.line_start;
            for i in self.input.len - self.input.editing..self.input.len {
                column += self.width(self.input.get(i) as u8, column);
            }
            for _ in 0..self.width(c, column) {
                if c == b'\t' {
                    self.send(&[8]);
                    self.column = self.column.saturating_sub(1);
                } else {
                    self.output_all(b"\x08 \x08");
                }
            }
        }
        true
    }

    /// An editing key. True if the byte was one.
    fn edit(&mut self, c: u8) -> bool {
        let t = self.termios;
        let echo = t.l(ECHO);
        if t.is(c, VERASE) {
            if !self.erase(echo && t.l(ECHOE)) {
                return true;
            }
            if echo && !t.l(ECHOE) {
                self.echo(c);
            }
        } else if t.is(c, VKILL) {
            if self.input.editing == 0 {
                return true;
            }
            let visible = echo && t.l(ECHOE) && t.l(ECHOK) && t.l(ECHOKE);
            while self.erase(visible) {}
            if echo && !visible {
                self.echo(c);
                if t.l(ECHOK) {
                    self.output(b'\n');
                }
            }
        } else if t.is(c, VWERASE) && t.l(IEXTEN) {
            // Back over what is no word, then over the word.
            // Letters are those of Latin-1.
            let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || (c >= 0xc0 && c != 0xd7 && c != 0xf7);
            let mut seen = false;
            while self.input.editing > 0 {
                let last = self.input.get(self.input.len - 1) as u8;
                if word(last) {
                    seen = true;
                } else if seen {
                    break;
                }
                self.erase(echo);
            }
        } else if t.is(c, VREPRINT) && t.l(IEXTEN) && echo {
            self.echo(c);
            self.output(b'\n');
            for i in self.input.len - self.input.editing..self.input.len {
                self.echo(self.input.get(i) as u8);
            }
        } else {
            return false;
        }
        true
    }

    fn receive(&mut self, mut c: u8, out: &mut Consequences) {
        let t = self.termios;
        if self.input.buf.is_none() {
            // Allocated on first use, straight on the heap: it is too large for a stack.
            let v = alloc::vec![0u16; INPUT_SIZE].into_boxed_slice();
            self.input.buf = v.try_into().ok();
        }
        if t.i(ISTRIP) {
            c &= 0x7f;
        }
        let literal = core::mem::take(&mut self.literal);
        let mut enter = false;
        if !literal {
            if t.i(IXON) {
                if t.is(c, VSTART) || (self.stopped && t.i(IXANY) && !t.is(c, VSTOP)) {
                    self.stopped = false;
                    out.writable = true;
                    if t.is(c, VSTART) {
                        return;
                    }
                } else if t.is(c, VSTOP) {
                    self.stopped = true;
                    return;
                }
            }
            if t.l(ISIG) {
                let signal = [(VINTR, SIGINT), (VQUIT, SIGQUIT), (VSUSP, SIGTSTP)];
                if let Some((_, sig)) = signal.into_iter().find(|(which, _)| t.is(c, *which)) {
                    if !t.l(NOFLSH) {
                        // What has not been read or shown yet is forgotten.
                        self.input.clear();
                        self.forget();
                    }
                    if t.i(IXON) && self.stopped {
                        self.stopped = false;
                        out.writable = true;
                    }
                    if t.l(ECHO) {
                        self.echo(c);
                    }
                    out.signal(sig);
                    return;
                }
            }
            match c {
                b'\r' if t.i(IGNCR) => return,
                b'\r' if t.i(ICRNL) => (c, enter) = (b'\n', true),
                b'\n' if t.i(INLCR) => c = b'\r',
                _ => {}
            }
        }

        if t.l(ICANON) && !literal {
            if self.edit(c) {
                return;
            }
            if t.is(c, VLNEXT) && t.l(IEXTEN) {
                self.literal = true;
                if t.l(ECHO) && t.l(ECHOCTL) {
                    self.output_all(b"^\x08");
                }
                return;
            }
            let ends = c == b'\n' || t.is(c, VEOL) || (t.is(c, VEOL2) && t.l(IEXTEN));
            if ends || t.is(c, VEOF) {
                let mark = if ends { c as u16 | LINE_END } else { END_OF_FILE };
                if self.input.push(mark) {
                    self.input.editing = 0;
                    out.readable = true;
                }
                if c == b'\n' && (t.l(ECHO) || t.l(ECHONL)) {
                    self.output(b'\n');
                } else if ends && t.l(ECHO) {
                    self.echo(c);
                }
                return;
            }
        }
        if self.input.editing == 0 && t.l(ECHO) {
            self.line_start = self.column;
        }
        if self.input.push(c as u16) && t.l(ECHO) {
            // The return key moves the cursor. A newline that came as such shows as ^J.
            if enter { self.output(c) } else { self.echo(c) }
        }
        if !t.l(ICANON) {
            self.input.editing = 0;
            out.readable = true;
        }
    }

    /// Would a `poll` say that there is input? `least` is how many bytes make it worth while.
    fn has_input(&self, least: usize) -> bool {
        if self.termios.l(ICANON) { self.input.available(true) > 0 } else { self.input.len >= least }
    }
}

/// Takes bytes from the serial line that have come in one go. Runs in the interrupt.
pub fn uart_input(burst: &[u8]) {
    SERIAL.input(burst);
}

// --- session and job control ----------------------------------------------------------------

/// The terminal that controls this session.
fn of_session(sid: u32) -> Option<Arc<Terminal>> {
    let has = |t: &Arc<Terminal>| t.t.with(|t| t.session) == Some(sid);
    if has(&SERIAL) { Some(SERIAL.clone()) } else { pty::find(has) }
}

/// The controlling terminal of a process.
pub fn of(p: &Process) -> Option<Arc<Terminal>> {
    if p.no_tty.load(Relaxed) { None } else { of_session(p.sid()) }
}

/// The leader of a session has ended. If it had a terminal, that hangs up: the foreground job hears
/// about it, and on the serial line, where the next session begins, what is still open belongs to
/// the past. The other end of a pair decides for itself.
pub fn session_ended(sid: u32) {
    let Some(term) = of_session(sid) else { return };
    let foreground = term.t.with(|t| {
        let foreground = t.release(sid)?;
        if matches!(t.sink, Sink::Serial) {
            t.hang_up();
        }
        Some(foreground)
    });
    if let Some(group) = foreground {
        term.stir();
        hang_up(group);
    }
}

impl Tty {
    /// Takes the terminal away from session `sid`, if that has it, and returns what was its
    /// foreground group.
    fn release(&mut self, sid: u32) -> Option<u32> {
        if self.session != Some(sid) {
            return None;
        }
        self.session = None;
        Some(core::mem::take(&mut self.foreground))
    }

    /// Files that are open now are dead from here on.
    fn hang_up(&mut self) {
        self.generation += 1;
        self.input.clear();
        self.stopped = false;
    }

    /// Gives the terminal to session `sid`, whose leader is in `group`.
    fn adopt(&mut self, sid: u32, group: u32) {
        (self.session, self.foreground) = (Some(sid), group);
    }
}

fn hang_up(group: u32) {
    if group != 0 {
        signal::send_group(group, SigInfo::kernel(SIGHUP));
        signal::send_group(group, SigInfo::kernel(SIGCONT));
    }
}

impl Terminal {
    /// Is this the controlling terminal of the process?
    fn controls(&self, p: &Process) -> bool {
        !p.no_tty.load(Relaxed) && self.t.with(|t| t.session) == Some(p.sid())
    }
}

/// Background processes have to wait for their turn: they get `sig`, which normally stops them,
/// and repeat the call when they continue.
fn check_foreground(term: &Terminal, sig: u32) -> Res<()> {
    let p = current();
    if !term.controls(&p) || p.pgid() == term.foreground() {
        return Ok(());
    }
    if signal::is_shrugged_off(sig) {
        return if sig == SIGTTIN { Err(Errno::EIO) } else { Ok(()) };
    }
    if proc::is_orphaned(p.pgid()) {
        return Err(Errno::EIO);
    }
    signal::send_group(p.pgid(), SigInfo::kernel(sig));
    Err(Errno::ERESTARTSYS)
}

// --- files ----------------------------------------------------------------------------------

struct TtyFile {
    term: Arc<Terminal>,
    status: Status,
    /// Opened as /dev/console, which survives hang-ups.
    console: bool,
    generation: u32,
}

/// The right to write, until dropped.
struct Turn<'a>(&'a Terminal);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.t.with(|t| t.writing = false);
        self.0.writers.wake_all();
    }
}

impl Drop for TtyFile {
    fn drop(&mut self) {
        if let Some(pair) = &self.term.pair {
            pair.left(&self.term);
        }
    }
}

/// Opens character device 5:1 (console), 4:64 (ttyS0), 5:0 (the caller's own terminal), 5:2 (the
/// other end of a new pair) or 136:N (the end for programs of pair N).
pub fn open(major: u32, minor: u32, flags: u32) -> Res<Arc<dyn File>> {
    let console = (major, minor) == (5, 1);
    let term = match (major, minor) {
        (5, 1) | (MAJOR, MINOR) => SERIAL.clone(),
        (5, 0) => of(&current()).ok_or(Errno::ENXIO)?,
        (5, 2) => return pty::open_master(flags),
        (pty::MAJOR, n) => pty::number(n).ok_or(Errno::EIO)?,
        _ => return Err(Errno::ENXIO),
    };
    term.open(flags, console)
}

impl Terminal {
    /// Opens the side for programs. The first terminal that the leader of a session opens becomes
    /// that of the session.
    fn open(self: Arc<Self>, flags: u32, console: bool) -> Res<Arc<dyn File>> {
        // In this order: if the master goes away meanwhile, the file is dead from the start, instead of waiting
        // for somebody who is not there any more.
        let (status, generation) = (Status::new(flags)?, self.t.with(|t| t.generation));
        if let Some(pair) = &self.pair {
            pair.entered()?;
        }
        let file = Arc::new(TtyFile { term: self, status, console, generation });
        let p = current();
        if !console && flags & O_NOCTTY == 0 && p.is_session_leader() && of_session(p.sid()).is_none() {
            let (sid, group) = (p.sid(), p.pgid());
            let free = file.term.t.with(|t| {
                let free = t.session.is_none();
                if free {
                    t.adopt(sid, group);
                }
                free
            });
            if free {
                p.no_tty.store(false, Relaxed);
            }
        }
        Ok(file)
    }
}

const TCGETS: u32 = 0x5401;
const TCSETS: u32 = 0x5402;
const TCSETSF: u32 = 0x5404;
const TCSBRK: u32 = 0x5409;
const TCXONC: u32 = 0x540a;
const TCFLSH: u32 = 0x540b;
const TIOCSCTTY: u32 = 0x540e;
const TIOCGPGRP: u32 = 0x540f;
const TIOCSPGRP: u32 = 0x5410;
const TIOCOUTQ: u32 = 0x5411;
const TIOCGWINSZ: u32 = 0x5413;
const TIOCSWINSZ: u32 = 0x5414;
const TIOCNOTTY: u32 = 0x5422;
const TCSBRKP: u32 = 0x5425;
const TIOCGSID: u32 = 0x5429;

impl TtyFile {
    fn is_dead(&self) -> bool {
        self.term.t.with(|t| self.is_past(t))
    }

    /// Has the terminal hung up since this file was opened?
    fn is_past(&self, t: &Tty) -> bool {
        !self.console && self.generation != t.generation
    }

    /// Sleeps in `queue` until the terminal is as `cond` wants it, or hangs up. `end` limits the
    /// wait: false if it has passed.
    fn wait(&self, queue: &WaitQueue, end: Option<u64>, mut cond: impl FnMut(&mut Tty) -> bool) -> Res<bool> {
        if self.status.nonblock() {
            return Err(Errno::EAGAIN);
        }
        match queue.wait_int(end, || self.term.t.with(|t| (self.is_past(t) || cond(t)).then_some(()))) {
            Ok(()) => Ok(true),
            Err(Wake::Timeout) => Ok(false),
            Err(_) => Err(Errno::ERESTARTSYS),
        }
    }

    /// Takes input that is there, one `read` in canonical mode. `None` if there is nothing, or if
    /// the mode is another one by now.
    fn take(&self, u: &mut Uio, canonical: bool) -> Res<Option<usize>> {
        let left = u.remaining();
        loop {
            // The memory for it is found without the lock.
            let Some(n) = self.term.t.with(|t| t.input.next_read(canonical, left)) else { return Ok(None) };
            let mut to = Pieces::pin(u, n)?;
            let taken = self.term.t.with(|t| {
                if t.termios.l(ICANON) != canonical {
                    return Some((0, false));
                }
                // Somebody else may have been faster, and the next line be a longer one. It must
                // not be cut off where the other one ended.
                if canonical && t.input.next_read(true, left) > Some(n) {
                    return None;
                }
                Some(t.input.take(canonical, &mut to))
            });
            let (got, over) = taken.unwrap_or_default();
            u.back(to.len() - got);
            if let Some(pair) = self.term.pair.as_ref().filter(|_| got > 0) {
                pair.consumed(&self.term);
            }
            if taken.is_some() {
                return Ok((got > 0 || over).then_some(got));
            }
        }
    }

    /// Without line editing, VMIN and VTIME decide when a read is complete.
    fn read_raw(&self, u: &mut Uio) -> Res {
        let mut done = 0;
        let mut end = None;
        loop {
            if self.is_dead() {
                return Ok(done);
            }
            check_foreground(&self.term, SIGTTIN).map_err(|e| if done > 0 { Errno::EINTR } else { e })?;
            let (canonical, min, time) = self.term.t.with(|t| {
                let cc = t.termios.cc;
                (t.termios.l(ICANON), cc[VMIN] as usize, cc[VTIME] as u64 * 100_000_000)
            });
            if canonical {
                // Somebody changed the mode while we slept.
                return if done > 0 { Ok(done) } else { self.read_line(u) };
            }
            let before = done;
            while u.remaining() > 0 {
                match self.take(u, false) {
                    Ok(Some(n)) => done += n,
                    Ok(None) => break,
                    Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
                }
            }
            if u.remaining() == 0 || (done > 0 && done >= min) || (min == 0 && time == 0) {
                return Ok(done);
            }
            // With a minimum, the clock runs between bytes; without, from the start.
            if time > 0 && (if min > 0 { done > before } else { end.is_none() }) {
                end = Some(now_ns() + time);
            }
            match self.wait(&self.term.readers, end, |t| t.termios.l(ICANON) || t.input.len > 0) {
                Ok(true) => {}
                Ok(false) => return Ok(done),
                Err(_) if done > 0 => return Ok(done),
                Err(e) => return Err(e),
            }
        }
    }

    fn read_line(&self, u: &mut Uio) -> Res {
        while u.remaining() > 0 && !self.is_dead() {
            check_foreground(&self.term, SIGTTIN)?;
            if !self.term.t.with(|t| t.termios.l(ICANON)) {
                return self.read_raw(u);
            }
            if let Some(n) = self.take(u, true)? {
                return Ok(n);
            }
            self.wait(&self.term.readers, None, |t| !t.termios.l(ICANON) || t.input.available(true) > 0)?;
        }
        Ok(0)
    }

    /// Waits until nobody else is writing.
    fn turn(&self) -> Res<Turn<'_>> {
        let mut mine = false;
        let mut take = |t: &mut Tty| {
            mine = !core::mem::replace(&mut t.writing, true);
            mine
        };
        if !self.term.t.with(&mut take) {
            self.wait(&self.term.writers, None, take)?;
        }
        if mine { Ok(Turn(&self.term)) } else { Err(Errno::EIO) }
    }

    /// Writes what `p` holds, until the output is stopped or the terminal hangs up. Returns how
    /// much went out.
    fn put(&self, p: &Pinned) -> usize {
        let mut chunk = [0; 256];
        let mut done = 0;
        while done < p.len() {
            let chunk = &mut chunk[..(p.len() - done).min(256)];
            p.load(done, chunk);
            let n = self.term.t.with(|t| {
                let n = if t.stopped || self.is_past(t) { 0 } else { chunk.len().min(t.room()) };
                t.output_all(&chunk[..n]);
                t.flush();
                n
            });
            if n == 0 {
                break;
            }
            done += n;
        }
        if done > 0
            && let Some(pair) = &self.term.pair
        {
            pair.output(&self.term);
        }
        done
    }

    fn take_control(&self, steal: bool) -> Res<()> {
        let p = current();
        if !p.is_session_leader() {
            return Err(Errno::EPERM);
        }
        let (sid, group, has_none) = (p.sid(), p.pgid(), p.no_tty.load(Relaxed));
        let may_steal = steal && p.cred().euid == 0;
        self.term.t.with(|t| {
            match t.session {
                Some(s) if s == sid && !has_none => return Ok(()),
                Some(s) if s != sid && !may_steal => return Err(Errno::EPERM),
                _ => {}
            }
            t.adopt(sid, group);
            Ok(())
        })?;
        p.no_tty.store(false, Relaxed);
        Ok(())
    }

    fn give_up_control(&self) -> Res<()> {
        let p = current();
        if !self.term.controls(&p) {
            return Err(Errno::ENOTTY);
        }
        if p.is_session_leader() {
            if let Some(group) = self.term.t.with(|t| t.release(p.sid())) {
                hang_up(group);
            }
        }
        p.no_tty.store(true, Relaxed);
        Ok(())
    }

    fn set_foreground(&self, pgid: i32) -> Res<()> {
        let p = current();
        if !self.term.controls(&p) {
            return Err(Errno::ENOTTY);
        }
        if pgid < 0 {
            return Err(Errno::EINVAL);
        }
        let group = proc::id_of(pgid as u32);
        if !proc::group_exists(group, p.sid()) {
            return Err(if proc::group(group).is_empty() { Errno::ESRCH } else { Errno::EPERM });
        }
        self.term.t.with(|t| {
            if t.session != Some(p.sid()) {
                return Err(Errno::ENOTTY); // lost it meanwhile
            }
            t.foreground = group;
            Ok(())
        })
    }
}

impl Terminal {
    fn set_termios(&self, cmd: u32, arg: u64) -> Res<()> {
        let mut b = [0; TERMIOS_SIZE];
        proc::space().copy_in(arg, &mut b)?;
        let new = Termios::from_bytes(&b);
        self.t.with(|t| {
            if cmd == TCSETSF {
                t.input.clear();
            }
            if new.l(ICANON) != t.termios.l(ICANON) {
                t.input.change_mode(new.l(ICANON));
                t.literal = false;
            }
            t.termios = new;
            if !new.i(IXON) {
                t.stopped = false;
            }
        });
        // Bytes that were part of an unfinished line may be readable now.
        self.stir();
        Ok(())
    }

    /// What works the same at both ends of a pair.
    fn common_ioctl(&self, cmd: u32, arg: u64) -> Option<Res> {
        let space = proc::space();
        let r = match cmd {
            TCGETS => space.copy_out(arg, &self.t.with(|t| t.termios).to_bytes()),
            TCSETS..=TCSETSF => self.set_termios(cmd, arg),
            TIOCGWINSZ => space.put(arg, &self.t.with(|t| t.winsize)),
            TIOCSWINSZ => space.get::<[u16; 4]>(arg).map(|new| {
                let (old, foreground) = self.t.with(|t| (core::mem::replace(&mut t.winsize, new), t.foreground));
                if new != old && foreground != 0 {
                    signal::send_group(foreground, SigInfo::kernel(SIGWINCH));
                }
            }),
            _ => return None,
        };
        Some(r.map(|()| 0))
    }
}

impl File for TtyFile {
    fn status(&self) -> &Status {
        &self.status
    }

    fn stat(&self) -> Res<Stat> {
        // The device node on disk answers instead whenever there is one.
        let rdev = if self.console { makedev(5, 1) } else { self.term.dev };
        Ok(Stat { mode: S_IFCHR | 0o600, nlink: 1, rdev, ..Stat::default() })
    }

    fn read(&self, u: &mut Uio) -> Res {
        if self.term.t.with(|t| t.termios.l(ICANON)) { self.read_line(u) } else { self.read_raw(u) }
    }

    fn write(&self, u: &mut Uio) -> Res {
        if self.term.t.with(|t| t.termios.l(TOSTOP)) {
            check_foreground(&self.term, SIGTTOU)?;
        }
        if self.is_dead() {
            return Err(Errno::EIO);
        }
        let _turn = self.turn()?;
        let mut done = 0;
        let end = loop {
            if self.is_dead() {
                break Errno::EIO;
            }
            if self.term.t.with(|t| !t.can_write()) {
                match self.wait(&self.term.writers, None, |t| t.can_write()) {
                    Ok(_) => continue,
                    Err(e) => break e,
                }
            }
            match u.next(crate::mm::PAGE) {
                Ok(Some(p)) => {
                    let n = self.put(&p);
                    u.back(p.len() - n);
                    done += n;
                    drop(p);
                    // The line is slow. ^C has to get through, and ends a long write.
                    sched::breathe();
                    if u.remaining() > 0 && proc::signal_pending() {
                        break Errno::ERESTARTSYS;
                    }
                }
                Ok(None) => return Ok(done),
                Err(e) => break e,
            }
        };
        if done > 0 { Ok(done) } else { Err(end) }
    }

    fn poll(&self) -> u32 {
        self.term.t.with(|t| {
            if self.is_past(t) {
                return POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM | POLLHUP | POLLERR;
            }
            let cc = &t.termios.cc;
            let least = if cc[VTIME] == 0 { cc[VMIN].max(1) } else { 1 };
            let mut e = if t.has_input(least as usize) { POLLIN | POLLRDNORM } else { 0 };
            if t.can_write() {
                e |= POLLOUT | POLLWRNORM;
            }
            e
        })
    }

    fn news(&self) -> u64 {
        self.term.news.load(Relaxed)
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> Res {
        if self.is_dead() {
            return Err(Errno::EIO);
        }
        let space = proc::space();
        // Changes from the background have to wait like writing does with TOSTOP.
        if matches!(cmd, TCSETS..=TCSETSF | TCSBRK | TCSBRKP | TCXONC | TCFLSH | TIOCSPGRP) {
            check_foreground(&self.term, SIGTTOU)?;
        }
        let word = |v: u32| space.copy_out(arg, &v.to_le_bytes());
        if let Some(r) = self.term.common_ioctl(cmd, arg) {
            return r;
        }
        match cmd {
            // Output is on the wire before `write` returns, so there is nothing to wait for, and
            // the line has no way to send a break.
            TCSBRK | TCSBRKP => {}
            TCXONC => match arg {
                0 => self.term.t.with(|t| t.stopped = true),
                1 => {
                    self.term.t.with(|t| t.stopped = false);
                    self.term.stir();
                }
                2 | 3 => self.term.t.with(|t| {
                    let c = t.termios.cc[if arg == 2 { VSTOP } else { VSTART }];
                    if c != 0 {
                        uart_write(&[c]);
                    }
                }),
                _ => return Err(Errno::EINVAL),
            },
            TCFLSH => match arg {
                0 | 2 => self.term.t.with(|t| t.input.clear()),
                1 => {}
                _ => return Err(Errno::EINVAL),
            },
            TIOCSCTTY => self.take_control(arg == 1)?,
            TIOCNOTTY => self.give_up_control()?,
            TIOCGPGRP | TIOCGSID => {
                if !self.term.controls(&current()) {
                    return Err(Errno::ENOTTY);
                }
                word(proc::number_of(if cmd == TIOCGPGRP { self.term.foreground() } else { current().sid() }))?
            }
            TIOCSPGRP => self.set_foreground(space.get(arg)?)?,
            TIOCOUTQ => word(0)?,
            FIONREAD => word(self.term.t.with(|t| t.input.count(t.termios.l(ICANON))) as u32)?,
            _ => return Err(Errno::ENOTTY),
        }
        Ok(0)
    }

    fn reopen(&self, flags: u32) -> Res<Arc<dyn File>> {
        self.term.clone().open(flags, self.console)
    }

    fn label(&self) -> String {
        match (&self.term.pair, self.console) {
            (Some(p), _) => alloc::format!("/dev/pts/{}", p.number),
            (None, true) => "/dev/console".to_string(),
            (None, false) => "/dev/ttyS0".to_string(),
        }
    }
}

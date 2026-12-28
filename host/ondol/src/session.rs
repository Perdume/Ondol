//! `ondol run` and `ondol shell`: the standard streams here are those of a program in the guest.

use crate::client::{Connection, strange};
use crate::folder::Folder;
use crate::say;
use ondol_proto::commands::{MOST_PIECE, Open, WINDOW, ask, tell};
use ondol_proto::{Dec, Enc};
use ondol_sys::{Event, Output, Terminal};
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Of this computer the program sees no other variables.
const PASSED_ON: [&str; 2] = ["TERM", "LANG"];
/// The exit code of a program that nobody listens to any more: as if by SIGPIPE.
const NOBODY_LISTENS: u8 = 128 + 13;

/// Whoever drags the edge of a window changes its size a hundred times a second, and programs would draw everything anew
/// every time. So changes are collected for this long, and the guest hears of the last one.
const SIZES: Duration = Duration::from_millis(50);

struct Session {
    c: Connection,
    /// A frame must not end up in the middle of another one.
    sending: Mutex<()>,
    /// So much the guest has room for.
    room: Mutex<u32>,
    more_room: Condvar,
    terminal: Option<Terminal>,
}

pub fn shell(folder: &Folder, instance: &str) -> Result<u8, String> {
    session(folder, instance, &[], true)
}

pub fn run(folder: &Folder, instance: &str, args: &[OsString]) -> Result<u8, String> {
    session(folder, instance, args, false)
}

fn session(folder: &Folder, instance: &str, args: &[OsString], is_shell: bool) -> Result<u8, String> {
    let c = Connection::any(folder, instance)?;
    let env = PASSED_ON.iter().filter_map(|n| Some(format!("{n}={}", std::env::var(n).ok()?))).collect::<Vec<_>>();
    let (tell, events) = std::sync::mpsc::channel();
    // From here on the terminal is not as it was, and nothing may end this program without putting it in order.
    let heard = ondol_sys::listen_for_events(move |e| {
        let _ = tell.send(e);
    });
    heard.map_err(|e| format!("시그널을 받을 수 없습니다: {e}"))?;
    // Without a terminal it is a shell that reads its commands from the standard input.
    let terminal = if is_shell { Terminal::take().map_err(|e| format!("터미널을 쓸 수 없습니다: {e}"))? } else { None };
    let s = Arc::new(Session { c, sending: Mutex::new(()), room: Mutex::new(WINDOW), more_room: Condvar::new(), terminal });

    let open = Open {
        terminal: s.terminal.as_ref().map(Terminal::size),
        env: env.iter().map(|e| e.as_bytes()).collect(),
        args: args.iter().map(|a| a.as_encoded_bytes()).collect(),
    };
    let r = match open.frame(0) {
        None => Err("명령이 너무 깁니다. 1 MiB까지입니다.".into()),
        Some(frame) => s.c.send(&frame).and_then(|()| {
            let mine = s.clone();
            std::thread::spawn(move || mine.type_in());
            let mine = s.clone();
            std::thread::spawn(move || mine.follow(&events));
            s.print()
        }),
    };
    s.put_in_order();
    r
}

impl Session {
    fn put_in_order(&self) {
        if let Some(t) = &self.terminal {
            t.give_back();
        }
    }

    fn send(&self, kind: u8, body: Enc) -> Result<(), String> {
        let _whole = self.sending.lock().unwrap_or_else(PoisonError::into_inner);
        self.c.send(&body.end(kind, 0, 0))
    }

    /// Does what the events from outside ask for.
    fn follow(&self, events: &Receiver<Event>) {
        // When the guest is to be told the size, if it has changed.
        let mut due = None::<Instant>;
        loop {
            let e = match due {
                Some(at) => events.recv_timeout(at.saturating_duration_since(Instant::now())),
                None => events.recv().map_err(RecvTimeoutError::from),
            };
            match e {
                Ok(Event::Resized) => due = due.or(Some(Instant::now() + SIZES)),
                // The programs in the guest end because nobody is there any more.
                Ok(e @ (Event::Interrupt | Event::End(_))) => {
                    self.put_in_order();
                    std::process::exit(if let Event::End(code) = e { code.into() } else { 128 + 2 });
                }
                Err(RecvTimeoutError::Timeout) => {
                    if let Some(t) = &self.terminal {
                        let (rows, columns) = t.size();
                        // If the other side is gone, `print` finds out.
                        let _ = self.send(ask::RESIZE, Enc::frame().u16(rows).u16(columns));
                    }
                    due = None;
                }
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    /// From here to the program.
    fn type_in(&self) {
        let mut b = vec![0; MOST_PIECE];
        loop {
            let room = {
                let room = self.room.lock().unwrap_or_else(PoisonError::into_inner);
                *self.more_room.wait_while(room, |r| *r == 0).unwrap_or_else(PoisonError::into_inner)
            };
            let b = &mut b[..MOST_PIECE.min(room as usize)];
            let n = match &self.terminal {
                Some(t) => t.read(b),
                None => io::stdin().lock().read(b),
            };
            let sent = match n {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(0) | Err(_) => {
                    let _ = self.send(ask::IN_END, Enc::frame());
                    return;
                }
                Ok(n) => {
                    *self.room.lock().unwrap_or_else(PoisonError::into_inner) -= n as u32;
                    self.send(ask::IN, Enc::frame().raw(&b[..n]))
                }
            };
            if sent.is_err() {
                return;
            }
        }
    }

    /// From the program to here, until it has ended. Gives its exit code.
    fn print(&self) -> Result<u8, String> {
        let (mut output, mut errors) = (Output::normal(), Output::error());
        let muted = crate::is_muted();
        let (mut out_bell, mut err_bell) = (BellFilter::default(), BellFilter::default());
        let mut scratch = Vec::new();
        loop {
            let (h, body) = self.c.receive()?;
            let number = || Dec::new(&body).u32().map_err(|_| strange());
            match h.kind {
                tell::OUT | tell::ERR => {
                    let (to, filter) = if h.kind == tell::OUT { (&mut output, &mut out_bell) } else { (&mut errors, &mut err_bell) };
                    let written = if muted {
                        match filter.filter(&body, &mut scratch) {
                            Some(filtered) => to.write_all(filtered),
                            None => to.write_all(&body),
                        }
                    } else {
                        to.write_all(&body)
                    };
                    if let Err(e) = written {
                        if e.kind() != io::ErrorKind::BrokenPipe {
                            say(&format!("출력을 쓸 수 없습니다: {e}"));
                        }
                        return Ok(NOBODY_LISTENS);
                    }
                    self.send(ask::CREDIT, Enc::frame().u32(h.len))?;
                }
                tell::CREDIT => {
                    let n = number()?;
                    let mut room = self.room.lock().unwrap_or_else(PoisonError::into_inner);
                    *room = room.saturating_add(n);
                    self.more_room.notify_all();
                }
                // More than 255 there cannot be.
                tell::EXIT => return number().map(|n| n as u8),
                _ => return Err(strange()),
            }
        }
    }
}

/// Strips standalone terminal BEL (`\x07`) bytes while converting OSC BEL terminators (`ESC ] ... BEL`)
/// into ECMA-48 String Terminator (`ESC \`) so terminal titles do not break or beep.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum BellState {
    #[default]
    Normal,
    Esc,
    Osc,
    OscEsc,
}

#[derive(Default)]
struct BellFilter {
    state: BellState,
}

impl BellFilter {
    /// Returns `None` when `input` can be forwarded unmodified.
    fn filter<'a>(&mut self, input: &[u8], out: &'a mut Vec<u8>) -> Option<&'a [u8]> {
        if self.state == BellState::Normal && !input.iter().any(|&b| b == 0x07 || b == 0x1b) {
            return None;
        }
        out.clear();
        out.reserve(input.len());
        for &b in input {
            match self.state {
                BellState::Normal => match b {
                    0x07 => {}
                    0x1b => {
                        out.push(b);
                        self.state = BellState::Esc;
                    }
                    _ => out.push(b),
                },
                BellState::Esc => match b {
                    b']' => {
                        out.push(b);
                        self.state = BellState::Osc;
                    }
                    0x07 => {
                        self.state = BellState::Normal;
                    }
                    0x1b => out.push(b),
                    _ => {
                        out.push(b);
                        self.state = BellState::Normal;
                    }
                },
                BellState::Osc => match b {
                    0x07 => {
                        out.extend_from_slice(b"\x1b\\");
                        self.state = BellState::Normal;
                    }
                    0x1b => {
                        out.push(b);
                        self.state = BellState::OscEsc;
                    }
                    _ => out.push(b),
                },
                BellState::OscEsc => match b {
                    b'\\' => {
                        out.push(b);
                        self.state = BellState::Normal;
                    }
                    0x1b => out.push(b),
                    _ => {
                        out.push(b);
                        self.state = BellState::Osc;
                    }
                },
            }
        }
        Some(out.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::BellFilter;

    fn run_chunks(chunks: &[&[u8]]) -> Vec<u8> {
        let mut f = BellFilter::default();
        let mut scratch = Vec::new();
        let mut all = Vec::new();
        for c in chunks {
            match f.filter(c, &mut scratch) {
                Some(s) => all.extend_from_slice(s),
                None => all.extend_from_slice(c),
            }
        }
        all
    }

    #[test]
    fn bell_filter_strips_standalone_bel() {
        assert_eq!(run_chunks(&[b"hello\x07world\x07!"]), b"helloworld!");
        assert_eq!(run_chunks(&[b"plain text"]), b"plain text");
    }

    #[test]
    fn bell_filter_converts_osc_bel_to_st_across_chunks() {
        assert_eq!(run_chunks(&[b"\x1b]0;ondol\x07hi\x07"]), b"\x1b]0;ondol\x1b\\hi");
        assert_eq!(run_chunks(&[b"\x1b", b"]0;title", b"\x07ok"]), b"\x1b]0;title\x1b\\ok");
        assert_eq!(run_chunks(&[b"\x1b]0;already\x1b\\x\x07"]), b"\x1b]0;already\x1b\\x");
    }
}

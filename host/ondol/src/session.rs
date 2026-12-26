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
        loop {
            let (h, body) = self.c.receive()?;
            let number = || Dec::new(&body).u32().map_err(|_| strange());
            match h.kind {
                tell::OUT | tell::ERR => {
                    let to = if h.kind == tell::OUT { &mut output } else { &mut errors };
                    if let Err(e) = to.write_all(&body) {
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

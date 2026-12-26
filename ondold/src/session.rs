//! One program that the host has asked for, with a terminal or with three pipes.

use crate::place::{MAIN, Place, group, remove_group};
use ondol_calls::{self as calls, Wait, terminal};
use ondol_proto::Enc;
use ondol_proto::commands::{MOST_PIECE, Open, WINDOW, tell};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::rc::Rc;
use std::time::{Duration, Instant};

const HOME: &str = "/root";
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// From SIGHUP to SIGKILL, when nobody is there any more for whom it runs. A program that only notes the signal and goes on
/// with a nap of a second must have the time to wake up and tidy up.
const GRACE: Duration = Duration::from_secs(4);
const SIGHUP: i32 = 1;
const SIGCONT: i32 = 18;

/// Something that the program writes to.
struct Output {
    kind: u8,
    file: Rc<File>,
    /// What is still to come of it once the program has ended. Others may go on writing for ever.
    left: usize,
}

pub struct Session {
    id: u32,
    pid: i32,
    terminal: Option<Rc<File>>,
    input: Option<Rc<File>>,
    /// From the host, and not yet taken by the program: what begins at `taken`.
    waiting: Vec<u8>,
    taken: usize,
    /// No more will come.
    input_ends: bool,
    outputs: Vec<Output>,
    /// What the host has room for.
    credit: u32,
    exit: Option<u32>,
    /// Nobody listens any more. Then is when the rest is killed.
    closing: Option<Instant>,
}

fn file(f: impl Into<OwnedFd>) -> io::Result<Rc<File>> {
    let f = File::from(f.into());
    calls::never_wait(&f)?;
    Ok(Rc::new(f))
}

fn would_wait(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted)
}

impl Session {
    pub fn open(id: u32, o: &Open, place: &Place) -> io::Result<Session> {
        let (terminal, input, outputs, theirs): (_, _, _, [OwnedFd; 3]);
        if let Some((rows, columns)) = o.terminal {
            let (ours, slave) = terminal::open()?;
            terminal::set_size(&ours, rows, columns)?;
            let ours = file(ours)?;
            theirs = [slave.try_clone()?.into(), slave.try_clone()?.into(), slave.into()];
            outputs = vec![(tell::OUT, ours.clone())];
            (terminal, input) = (Some(ours.clone()), ours);
        } else {
            let ((r0, w0), (r1, w1), (r2, w2)): ((PipeReader, PipeWriter), _, _) = (io::pipe()?, io::pipe()?, io::pipe()?);
            theirs = [r0.into(), w1.into(), w2.into()];
            outputs = vec![(tell::OUT, file(r1)?), (tell::ERR, file(r2)?)];
            (terminal, input) = (None, file(w0)?);
        }
        let pid = place.start(id, || become_program(o, &theirs)).inspect_err(|_| remove_group(&group(id)))?;
        Ok(Session {
            id,
            pid,
            terminal,
            input: Some(input),
            waiting: Vec::new(),
            taken: 0,
            input_ends: false,
            outputs: outputs.into_iter().map(|(kind, file)| Output { kind, file, left: usize::MAX }).collect(),
            credit: WINDOW,
            exit: None,
            closing: None,
        })
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// What it waits for.
    pub fn waits(&self, all: &mut Vec<Wait>) {
        if self.credit > 0 || self.closing.is_some() {
            all.extend(self.outputs.iter().map(|o| Wait::to_read(&*o.file)));
        }
        if self.taken < self.waiting.len()
            && let Some(f) = &self.input
        {
            all.push(Wait::to_write(&**f));
        }
    }

    pub fn wakes_at(&self) -> Option<Instant> {
        self.closing
    }

    /// From the host: more for the standard input.
    pub fn input(&mut self, data: &[u8], to: &mut impl Write) -> io::Result<()> {
        self.waiting.drain(..self.taken);
        self.taken = 0;
        self.waiting.extend_from_slice(data);
        self.feed(to)
    }

    pub fn end_input(&mut self, to: &mut impl Write) -> io::Result<()> {
        if self.terminal.is_some() {
            // Ctrl+D is as near as a terminal comes to that.
            return self.input(b"\x04", to);
        }
        self.input_ends = true;
        self.feed(to)
    }

    pub fn resize(&self, rows: u16, columns: u16) {
        if let Some(t) = &self.terminal {
            // It can only fail if the size is no size.
            let _ = terminal::set_size(t, rows, columns);
        }
    }

    pub fn add_credit(&mut self, n: u32) {
        self.credit = self.credit.saturating_add(n);
    }

    /// To all programs that this one has started and that have not gone their own way.
    pub fn signal(&self, n: i32) {
        for pid in fs::read_to_string(group(self.id).join(MAIN).join("cgroup.procs")).unwrap_or_default().lines().flat_map(str::parse) {
            let _ = calls::send(pid, n);
        }
    }

    /// The host does not want it any more.
    pub fn close(&mut self) {
        if self.closing.is_none() {
            self.closing = Some(Instant::now() + GRACE);
            (self.input, self.terminal) = (None, None);
            self.outputs.clear();
            self.signal(SIGHUP);
            self.signal(SIGCONT);
        }
    }

    /// It has ended by itself or by a signal.
    pub fn ended(&mut self, code: u32) {
        self.exit = Some(code);
        self.input = None;
        for o in &mut self.outputs {
            o.left = calls::waiting_bytes(&*o.file).unwrap_or(0);
        }
    }

    /// Does what can be done without waiting. `ready`: something has come of what it waits for. True once it is all
    /// over, and the host has been told.
    pub fn go_on(&mut self, ready: bool, to: &mut impl Write) -> io::Result<bool> {
        if ready || self.exit.is_some() {
            self.feed(to)?;
            while self.pour(to)? && self.exit.is_some() {}
        }
        if let Some(when) = self.closing
            && Instant::now() >= when
        {
            // Those that have not listened, and those that they have started since.
            let _ = fs::write(group(self.id).join("cgroup.kill"), "1");
        }
        let Some(code) = self.exit.filter(|_| self.outputs.is_empty()) else { return Ok(false) };
        if self.closing.is_some() && !self.is_empty() {
            return Ok(false);
        }
        to.write_all(&Enc::frame().u32(code).end(tell::EXIT, self.id, 0))?;
        Ok(true)
    }

    fn is_empty(&self) -> bool {
        fs::read_to_string(group(self.id).join("cgroup.events")).map_or(true, |s| s.contains("populated 0"))
    }

    /// From the host to the program.
    fn feed(&mut self, to: &mut impl Write) -> io::Result<()> {
        let rest = &self.waiting[self.taken..];
        let n = match &self.input {
            // It is not wanted. The host may send on until it hears of the end.
            None => rest.len(),
            Some(_) if rest.is_empty() => 0,
            Some(f) => match (&**f).write(rest) {
                Ok(n) => n,
                Err(e) if would_wait(&e) => 0,
                Err(_) => {
                    self.input = None;
                    rest.len()
                }
            },
        };
        self.taken += n;
        if self.taken == self.waiting.len() {
            self.waiting.clear();
            self.taken = 0;
            if self.input_ends {
                self.input = None;
            }
        }
        if n > 0 && self.exit.is_none() {
            to.write_all(&Enc::frame().u32(n as u32).end(tell::CREDIT, self.id, 0))?;
        }
        Ok(())
    }

    /// From the program to the host, a piece of each. False if there was nothing.
    fn pour(&mut self, to: &mut impl Write) -> io::Result<bool> {
        let mut some = false;
        let (id, credit) = (self.id, &mut self.credit);
        let mut failed = Ok(());
        self.outputs.retain_mut(|o| {
            let most = o.left.min(*credit as usize).min(MOST_PIECE);
            if most == 0 || failed.is_err() {
                return o.left > 0;
            }
            let mut n = 0;
            let frame = Enc::frame().space(most, |b| (&*o.file).read(b).inspect(|got| n = *got));
            match frame {
                Ok(f) if n > 0 => {
                    failed = to.write_all(&f.end(o.kind, id, 0));
                    *credit -= n as u32;
                    o.left = if o.left == usize::MAX { o.left } else { o.left - n };
                    some = true;
                    o.left > 0
                }
                Err(e) if would_wait(&e) => o.left == usize::MAX,
                // Everybody has closed it. A terminal says so with an error.
                _ => false,
            }
        });
        failed.map(|()| some)
    }
}

impl Drop for Session {
    /// Programs that go on by themselves keep the group.
    fn drop(&mut self) {
        remove_group(&group(self.id));
    }
}

/// The last steps of the new process. Comes back only if there is no such program.
fn become_program(o: &Open, files: &[OwnedFd; 3]) -> i32 {
    let ready = || -> io::Result<()> {
        calls::new_session()?;
        calls::become_standard([files[0].as_fd(), files[1].as_fd(), files[2].as_fd()])?;
        if o.terminal.is_some() {
            terminal::take(io::stdin().as_fd())?;
        }
        calls::close_from(3);
        calls::let_signals_in()?;
        std::env::set_current_dir(HOME)
    };
    if let Err(e) = ready() {
        eprintln!("ondold: {e}");
        return 126;
    }
    let shell = [&b"-sh"[..]];
    let args = if o.args.is_empty() { &shell[..] } else { &o.args };
    // After every prompt busybox asks the terminal where the cursor is. If that is row 1 and column 3 or 5, it takes the
    // answer for the beginning of a key, and up to ten letters that come right behind it are lost (read_key.c of 1.38).
    // So the prompt is longer than that in every folder.
    let own = [("HOME", HOME), ("PATH", PATH), ("USER", "root"), ("LOGNAME", "root"), ("SHELL", "/bin/sh"), ("PS1", "ondol:\\w # ")];
    let mut env: Vec<Vec<u8>> = own.iter().map(|(k, v)| format!("{k}={v}").into()).collect();
    env.extend(o.env.iter().map(|e| e.to_vec()));
    let name = if o.args.is_empty() { b"sh" } else { args[0] };
    // Where to look, as a shell does.
    let places: Vec<Vec<u8>> = if name.contains(&b'/') || name.is_empty() {
        vec![name.into()]
    } else {
        PATH.split(':').map(|p| [p.as_bytes(), b"/", name].concat()).collect()
    };
    let mut why = io::Error::from_raw_os_error(2);
    for p in &places {
        let e = calls::exec(p, args, &env);
        // Something else than that it is not there is worth more.
        if !matches!(e.raw_os_error(), Some(2 | 20)) {
            why = e;
        }
    }
    let name = OsStr::from_bytes(name).display();
    if matches!(why.raw_os_error(), Some(2)) {
        eprintln!("ondol: {name}: not found");
        return 127;
    }
    eprintln!("ondol: {name}: {why}");
    126
}

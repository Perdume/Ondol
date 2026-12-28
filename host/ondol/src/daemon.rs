//! The process in the background: one for each instance that runs. The machine belongs to it and ends with it.
//!
//! It passes frames on between the commands and `ondold`, and gives every command a session of its own. It trusts
//! neither side to stop when it should: what a session may have on the way is counted here once more, so nobody can
//! make this process keep more than `WINDOW` of it in each direction. A command that sends too much is cut off, and a
//! guest that does is not the guest that was started: the machine is killed.

use crate::args::Options;
use crate::choice;
use crate::folder::{self, Folder};
use crate::link::{self, Hello, TROUBLE, WAIT};
use crate::machine::{Disk, Machine, Running};
use ondol_hostfs::Server;
use ondol_proto::commands::{VERSION, WINDOW, ask, tell};
use ondol_proto::{COMMANDS, Dec, Enc, FILES, Header, Inbox};
use ondol_sys::{Child, Event, Listener, Stream};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// From the start of the machine until it listens. Without virtualization, on a busy computer, it may take a while.
const BOOT: Duration = Duration::from_secs(60);
/// From the wish to turn it off until it is killed.
const POWER_OFF: Duration = Duration::from_secs(10);
/// A command that has connected says at once what it wants.
const SILENCE: Duration = Duration::from_secs(10);
/// So many commands at a time.
const MOST_CLIENTS: usize = 600;
/// As much as is read from the guest at once.
const PIECE: usize = 64 << 10;
/// After this long without a question of the guest, files of the shared folder are closed that are only open to be
/// faster the next time.
const REST: Duration = Duration::from_millis(300);

/// Comes after the answer to whoever has started this process, which goes to the standard output.
pub const ANSWER_END: u8 = 0;
/// The answer: it works.
pub const STARTED: &str = "+";
/// Another process has the instance.
pub const TAKEN: &str = "=";

/// Runs until the machine has ended. Gives the exit code, which nobody looks at.
pub fn serve(folder: &Folder, instance: &str, options: Options) -> u8 {
    let answer = |text: &str| {
        // Whoever has asked may have gone, and the machine is there for others as well.
        let _ = io::stdout().write_all(&[text.as_bytes(), &[ANSWER_END]].concat()).and_then(|()| io::stdout().flush());
        ondol_sys::close_output();
    };
    match Daemon::start(folder, instance, options) {
        Ok(Some(d)) => d.run(answer),
        Ok(None) => {
            answer(TAKEN);
            1
        }
        Err(why) => {
            answer(&why);
            1
        }
    }
}

/// What a command is in the middle of.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Nothing.
    Free,
    /// A question that the guest answers once.
    Asked,
    /// A program.
    Open,
    /// It has ended.
    Over,
    /// Waits for the end of the machine.
    Down,
}

struct Client {
    stage: Stage,
    out: Sender<Vec<u8>>,
    /// What the guest may still send, and what the command may.
    from_guest: u32,
    to_guest: u32,
}

#[derive(Default)]
struct State {
    clients: HashMap<u32, Client>,
    last_id: u32,
    ready: bool,
    /// The machine is being turned off, or has ended.
    ending: bool,
    /// Commands that have not got everything yet.
    writers: usize,
}

struct Shared {
    state: Mutex<State>,
    changed: Condvar,
    guest: Sender<Vec<u8>>,
    machine: Mutex<Child>,
    hello: Hello,
}

/// A side has said something that it may not say now.
struct Wrong;

struct Daemon {
    shared: Arc<Shared>,
    machine: Running,
    root: Folder,
    /// Is there while this process runs.
    state: std::path::PathBuf,
    /// Locked for as long as this process has the instance.
    disk: File,
}

fn open_disk(folder: &Folder, instance: &str) -> Result<Option<File>, String> {
    let path = folder.path(&folder::disk(instance));
    let bad = |e: io::Error| match e.kind() {
        io::ErrorKind::InvalidData => format!("{}은(는) Ondol의 자료 디스크가 아닙니다. 건드리지 않았습니다.", path.display()),
        _ => format!("자료 디스크 {}을(를) 준비할 수 없습니다: {e}", path.display()),
    };
    let f = File::options().read(true).write(true).create(true).truncate(false).open(&path).map_err(bad)?;
    if !ondol_sys::lock(&f).map_err(bad)? {
        return Ok(None);
    }
    let sparse = ondol_sys::make_sparse(&f).map_err(bad)?;
    ondol_image::instance::prepare(&f, sparse).map_err(bad)?;
    Ok(Some(f))
}

impl Daemon {
    /// None if there already is a process for this instance.
    fn start(folder: &Folder, instance: &str, options: Options) -> Result<Option<Daemon>, String> {
        // The computer is being turned off, for example: that is a wish to turn off the machine.
        let (tell, ends) = channel();
        let heard = ondol_sys::listen_for_events(move |e| {
            if matches!(e, Event::End(_)) {
                let _ = tell.send(());
            }
        });
        heard.map_err(|e| format!("시그널을 받을 수 없습니다: {e}"))?;
        let engine = choice::choose(folder)?.engine;
        let files = options.share.map(|p| Server::new(&p, ondol_sys::most_files().min(16 << 10) / 2).map_err(|e| format!("{}을(를) 나눌 수 없습니다: {e}", p.display())));
        let files = files.transpose()?;
        let Some(disk) = open_disk(folder, instance)? else { return Ok(None) };
        let state = folder.state(instance);
        let above = state.parent().unwrap_or(&state);
        std::fs::create_dir_all(above).map_err(|e| format!("{}을(를) 만들 수 없습니다: {e}", above.display()))?;
        let listener = Listener::bind(&state).map_err(|e| format!("{}에서 명령을 기다릴 수 없습니다: {e}", state.display()))?;

        let mut line = String::from("init=/sbin/ondold ondol.root=vda1 ondol.launcher");
        let mut ports = vec![COMMANDS];
        if files.is_some() {
            ports.push(FILES);
            line += " ondol.share";
        }
        if options.net == crate::machine::Net::User {
            line += " ondol.net=user";
        }
        let (memory_mib, processors) = crate::machine::instance_resources(options.memory_mib, options.cpus, options.low_spec);
        let disks = vec![Disk { file: folder::SYSTEM.into(), writable: false }, Disk { file: folder::disk(instance), writable: true }];
        let m = Machine { folder: folder.root().into(), kernel: folder::KERNEL.into(), line, memory_mib, processors, disks, ports, net: options.net };
        let mut machine = engine.start(&m).map_err(|e| format!("기계를 띄울 수 없습니다: {e}"))?;
        if let Some(files) = files {
            let port = machine.ports.pop().expect("there is one for every name");
            thread::spawn(move || share(files, port));
        }
        let (guest, to_guest) = channel();
        let process = machine.process.take().expect("it has just been started");
        let hello = Hello { machine: process.pid(), daemon: std::process::id(), accel: machine.accel };
        let shared = Arc::new(Shared { state: Mutex::default(), changed: Condvar::new(), guest, machine: Mutex::new(process), hello });
        let (accepting, ending, port) = (shared.clone(), shared.clone(), machine.ports[0].clone());
        thread::spawn(move || accepting.accept(listener));
        thread::spawn(move || ends.iter().for_each(|()| drop(ending.power_off(0))));
        thread::spawn(move || write_all(to_guest, &port));
        Ok(Some(Daemon { shared, machine, root: folder.clone(), state, disk }))
    }

    fn run(self, answer: impl Fn(&str)) -> u8 {
        let port = &self.machine.ports[0];
        let mut inbox = Inbox::default();
        let up = self.wait_for_guest(port, &mut inbox);
        let why = match &up {
            Err(why) => why.clone(),
            Ok(()) => {
                self.shared.lock().ready = true;
                self.shared.changed.notify_all();
                answer(STARTED);
                match self.listen(port, inbox) {
                    Ok(()) if self.shared.lock().ending => "기계를 껐습니다.".into(),
                    Ok(()) => "기계가 갑자기 멈췄습니다. 디스크에 닿은 자료는 그대로 있습니다.".into(),
                    Err(Wrong) => "기계가 규약에 없는 말을 해서 껐습니다. 디스크에 닿은 자료는 그대로 있습니다.".into(),
                }
            }
        };
        let _ = lock(&self.shared.machine).end();
        // From here on somebody else may have the instance.
        let _ = std::fs::remove_dir_all(&self.state);
        drop(self.disk);
        self.shared.end(&why);
        if up.is_err() {
            choice::doubt(&self.root);
            answer(&why);
        }
        0
    }

    /// Until it has said that it listens.
    fn wait_for_guest(&self, port: &Stream, inbox: &mut Inbox) -> Result<(), String> {
        let end = Instant::now() + BOOT;
        let why = loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break format!("{}초를 기다려도 대답이 없습니다", BOOT.as_secs());
            }
            let got = port.limit_reads(Some(left)).and_then(|()| inbox.fill(PIECE, |b| { port }.read(b)));
            match got {
                Ok(0) => break "켜지다가 멈췄습니다".into(),
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
                Err(e) => break e.to_string(),
                Ok(_) => {}
            }
            match inbox.next() {
                Ok(None) => {}
                Ok(Some((Header { kind: tell::READY, id: 0, .. }, body))) if body == [VERSION.to_le_bytes()[0], VERSION.to_le_bytes()[1], 0] => {
                    return port.limit_reads(None).map_err(|e| e.to_string());
                }
                Ok(Some(_)) | Err(_) => break "알아들을 수 없는 말을 합니다".into(),
            }
        };
        // So that everything it has to say is here.
        let _ = lock(&self.shared.machine).end();
        thread::sleep(Duration::from_millis(20));
        let last = |t: String| t.trim().lines().rev().take(3).collect::<Vec<_>>().into_iter().rev().map(|l| format!("\n  {l}")).collect::<String>();
        Err(format!("기계가 켜지지 않습니다: {why}.{}{}", last(self.machine.complaints.text()), last(self.machine.console.text())))
    }

    /// Passes on what the guest says, until it says no more.
    fn listen(&self, port: &Stream, mut inbox: Inbox) -> Result<(), Wrong> {
        loop {
            while let Some((h, body)) = inbox.next().map_err(|_| Wrong)? {
                self.shared.hear(h, body)?;
            }
            if let Ok(0) | Err(_) = inbox.fill(PIECE, |b| { port }.read(b)) {
                return Ok(());
            }
        }
    }
}

/// Answers the guest's questions about the shared folder. It is over with the first thing that is no question: nothing
/// says where the next one would begin.
fn share(mut files: Server, port: Arc<Stream>) {
    let mut inbox = Inbox::default();
    let mut talk = || -> io::Result<()> {
        loop {
            while let Some((h, body)) = inbox.next().map_err(|_| io::ErrorKind::InvalidData)? {
                if let Some(a) = files.answer(&h, body) {
                    link::send(&port, &a)?;
                }
            }
            port.limit_reads(Some(REST))?;
            let mut got = inbox.fill(PIECE, |b| { &*port }.read(b));
            if got.as_ref().is_err_and(|e| matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)) {
                files.rest();
                port.limit_reads(None)?;
                got = inbox.fill(PIECE, |b| { &*port }.read(b));
            }
            if got? == 0 {
                return Ok(());
            }
        }
    };
    // Either way the guest hears of it: its end of the channel is closed.
    let _ = talk();
    port.close();
}

/// Until nobody can send any more, or nobody reads.
fn write_all(from: Receiver<Vec<u8>>, to: &Stream) {
    for frame in from {
        if link::send(to, &frame).is_err() {
            return;
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // This program aborts when a thread panics.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn count(body: &[u8]) -> Result<u32, Wrong> {
    let mut d = Dec::new(body);
    let n = d.u32().map_err(|_| Wrong)?;
    d.end().map(|()| n).map_err(|_| Wrong)
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    fn accept(self: Arc<Self>, listener: Listener) {
        loop {
            match listener.accept() {
                Ok(s) => {
                    let me = self.clone();
                    let t = thread::Builder::new().stack_size(128 << 10).spawn(move || me.client(Arc::new(s)));
                    // Without a thread there is nobody who would answer. The connection goes with the closure.
                    drop(t);
                }
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {}
                // Too many open files, for example: it passes.
                Err(_) => thread::sleep(Duration::from_millis(50)),
            }
        }
    }

    /// One command, from the first word to the last.
    fn client(&self, s: Arc<Stream>) {
        let (out, frames) = channel();
        let _ = out.send(self.hello.frame());
        let id = {
            let mut st = self.lock();
            if st.clients.len() >= MOST_CLIENTS || st.ending {
                return;
            }
            loop {
                st.last_id = st.last_id.wrapping_add(1).max(1);
                if !st.clients.contains_key(&st.last_id) {
                    break;
                }
            }
            let id = st.last_id;
            st.clients.insert(id, Client { stage: Stage::Free, out, from_guest: 0, to_guest: 0 });
            st.writers += 1;
            id
        };
        thread::scope(|scope| {
            let writer = thread::Builder::new().stack_size(64 << 10).spawn_scoped(scope, || {
                write_all(frames, &s);
                // Everything has been said, or nobody wants to hear it.
                s.close();
                self.lock().writers -= 1;
                self.changed.notify_all();
            });
            if writer.is_err() {
                self.lock().writers -= 1;
            }
            let mut first = true;
            let _ = s.limit_reads(Some(SILENCE));
            while let Ok(Some((h, body))) = link::receive(&s) {
                if std::mem::take(&mut first) && s.limit_reads(None).is_err() || self.asked(id, h.kind, body).is_err() {
                    break;
                }
            }
            // The program must not go on for nobody.
            let gone = self.lock().clients.remove(&id);
            if gone.is_some_and(|c| c.stage == Stage::Open) {
                self.tell_guest(ask::CLOSE, id, &[]);
            }
        });
    }

    fn tell_guest(&self, kind: u8, id: u32, body: &[u8]) {
        // It fails only if the guest is gone, and then all hear of that.
        let _ = self.guest.send(Enc::frame().raw(body).end(kind, id, 0));
    }

    /// From a command.
    fn asked(&self, id: u32, kind: u8, body: Vec<u8>) -> Result<(), Wrong> {
        if kind == ask::POWER_OFF {
            return self.power_off(id);
        }
        let mut st = self.lock();
        while !st.ready && !st.ending {
            st = self.changed.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
        // When the machine ends, all are told, and there is nobody to pass anything on to.
        let Some(c) = st.clients.get_mut(&id) else { return Err(Wrong) };
        match (c.stage, kind) {
            (Stage::Free, WAIT) => {
                let _ = c.out.send(Enc::frame().u32(0).end(tell::DONE, 0, 0));
                return Ok(());
            }
            (Stage::Free, ask::OPEN) => (c.stage, c.from_guest, c.to_guest) = (Stage::Open, WINDOW, WINDOW),
            (Stage::Free, ask::SNAP | ask::REWIND | ask::SNAPS) => c.stage = Stage::Asked,
            (Stage::Open, ask::IN) => c.to_guest = c.to_guest.checked_sub(body.len() as u32).ok_or(Wrong)?,
            (Stage::Open, ask::CREDIT) => c.from_guest = c.from_guest.checked_add(count(&body)?).filter(|n| *n <= WINDOW).ok_or(Wrong)?,
            (Stage::Open, ask::IN_END | ask::RESIZE | ask::SIGNAL) => {}
            // It could not know yet.
            (Stage::Over, ask::IN | ask::CREDIT | ask::IN_END | ask::RESIZE | ask::SIGNAL) => return Ok(()),
            _ => return Err(Wrong),
        }
        // In the lock, so that what one says stays in its order.
        self.tell_guest(kind, id, &body);
        Ok(())
    }

    fn power_off(&self, id: u32) -> Result<(), Wrong> {
        let mut st = self.lock();
        if let Some(c) = st.clients.get_mut(&id) {
            if c.stage != Stage::Free {
                return Err(Wrong);
            }
            c.stage = Stage::Down;
        }
        let first = !std::mem::replace(&mut st.ending, true);
        let ready = st.ready;
        drop(st);
        self.changed.notify_all();
        if first {
            // One that does not listen yet has nothing that could be lost.
            if ready {
                self.tell_guest(ask::POWER_OFF, 0, &[]);
                ondol_sys::wait_until(POWER_OFF, || lock(&self.machine).has_ended());
            }
            let _ = lock(&self.machine).end();
        }
        Ok(())
    }

    /// From the guest.
    fn hear(&self, h: Header, body: &[u8]) -> Result<(), Wrong> {
        let mut st = self.lock();
        // Whoever had asked may be gone.
        let Some(c) = st.clients.get_mut(&h.id) else { return Ok(()) };
        match (c.stage, h.kind) {
            (Stage::Open, tell::OUT | tell::ERR) => c.from_guest = c.from_guest.checked_sub(h.len).ok_or(Wrong)?,
            (Stage::Open, tell::CREDIT) => c.to_guest = c.to_guest.checked_add(count(body)?).filter(|n| *n <= WINDOW).ok_or(Wrong)?,
            (Stage::Open, tell::EXIT) => c.stage = Stage::Over,
            (Stage::Asked, tell::DONE | tell::NAMES) => c.stage = Stage::Free,
            _ => return Err(Wrong),
        }
        let _ = c.out.send(Enc::frame().raw(body).end(h.kind, 0, 0));
        Ok(())
    }

    /// Tells everybody that the machine has ended, and waits until they know.
    fn end(&self, why: &str) {
        let mut st = self.lock();
        st.ending = true;
        for (_, c) in st.clients.drain() {
            let last = match c.stage {
                Stage::Down => Enc::frame().u32(0).end(tell::DONE, 0, 0),
                _ => Enc::frame().raw(why.as_bytes()).end(TROUBLE, 0, 0),
            };
            let _ = c.out.send(last);
        }
        self.changed.notify_all();
        let done = self.changed.wait_timeout_while(st, Duration::from_secs(2), |st| st.writers > 0);
        drop(done);
    }
}

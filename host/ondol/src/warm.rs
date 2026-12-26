//! A quarantine machine that is ready before anybody needs it. Whoever takes it has it alone, and once it has seen a
//! file it is killed. Then the next one is started.

use crate::cell::{self, NotReady, words};
use crate::choice;
use crate::folder::Folder;
use crate::json::Json;
use crate::link::{self, Hello};
use crate::machine::{Accel, Engine, Running};
use crate::say;
use ondol_proto::Enc;
use ondol_proto::quarantine::{Job, MOST_FILE};
use ondol_sys::{Child, Event, Listener, Stream};
use std::fs::File;
use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

/// Whoever has connected says at once what he wants.
const SILENCE: Duration = Duration::from_secs(10);
/// How often it is looked at whether the machine is still there.
const LOOK: Duration = Duration::from_millis(200);
/// So many machines in a row that do not come up are enough.
const MOST_FAILURES: u32 = 3;

#[derive(Default)]
struct State {
    ready: Option<Running>,
    /// Those that are being used. The next one waits until they are gone: there are only so many processors, and they
    /// are better used for the file that somebody waits for.
    busy: u32,
    ending: bool,
    /// Why there is no machine. Nobody tries again until somebody has read it.
    #[cfg(windows)]
    trouble: Option<String>,
}

/// Keeps one machine warm in a thread of its own.
pub struct Warmer {
    state: Mutex<State>,
    changed: Condvar,
}

impl Warmer {
    pub fn new() -> Arc<Warmer> {
        Arc::new(Warmer { state: Mutex::default(), changed: Condvar::new() })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // This program aborts when a thread panics.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The machine, if it is ready. Whoever has it says so when it is gone.
    pub fn take(&self) -> Option<Running> {
        let mut st = self.lock();
        let m = st.ready.take()?;
        st.busy += 1;
        drop(st);
        self.changed.notify_all();
        Some(m)
    }

    /// The same, as soon as there is one. The error says why there will be none. None if `stop` says that nobody wants it
    /// any more.
    #[cfg(windows)]
    pub fn wait(&self, stop: impl Fn() -> bool) -> Result<Option<Running>, String> {
        let mut st = self.lock();
        // That was an answer to somebody else, and things may be better now.
        if st.trouble.take().is_some() {
            self.changed.notify_all();
        }
        loop {
            if stop() || st.ending {
                return Ok(None);
            }
            if let Some(m) = st.ready.take() {
                st.busy += 1;
                self.changed.notify_all();
                return Ok(Some(m));
            }
            if let Some(why) = &st.trouble {
                return Err(why.clone());
            }
            st = self.changed.wait_timeout(st, LOOK).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// Until there is one, for whoever comes first. The error says why there will be none.
    #[cfg(windows)]
    pub fn first(&self) -> Result<(), String> {
        let mut st = self.lock();
        while !st.ending && st.ready.is_none() && st.busy == 0 {
            if let Some(why) = &st.trouble {
                return Err(why.clone());
            }
            st = self.changed.wait_timeout(st, LOOK).unwrap_or_else(PoisonError::into_inner).0;
        }
        Ok(())
    }

    pub fn is_gone(&self) {
        self.lock().busy -= 1;
        self.changed.notify_all();
    }

    pub fn end(&self) {
        self.lock().ending = true;
        self.changed.notify_all();
    }

    fn pid(&self) -> Option<u32> {
        self.lock().ready.as_ref().and_then(|m| m.process.as_ref()).map(Child::pid)
    }

    /// The same as `keep`, but when there is a reason why no machine comes up, it is told to those who wait, and whoever
    /// comes after them makes it try again.
    #[cfg(windows)]
    pub fn keep_trying(&self, folder: &Folder) {
        loop {
            let missing = folder.missing();
            let r = if missing.is_empty() { choice::choose(folder).and_then(|c| self.keep(folder, &c.engine)) } else { Err(missing.join(" ")) };
            let Err(why) = r else { return };
            let mut st = self.lock();
            st.trouble = Some(why);
            self.changed.notify_all();
            while st.trouble.is_some() && !st.ending {
                st = self.changed.wait(st).unwrap_or_else(PoisonError::into_inner);
            }
            if st.ending {
                return;
            }
        }
    }

    /// Until `end`. The machines end with the thread that calls this.
    pub fn keep(&self, folder: &Folder, engine: &Engine) -> Result<(), String> {
        let mut failures = 0;
        loop {
            let mut st = self.lock();
            loop {
                if st.ending {
                    if let Some(m) = &mut st.ready {
                        cell::burn(m);
                    }
                    return Ok(());
                }
                let alive = st.ready.as_mut().and_then(|m| m.process.as_mut()).is_some_and(|p| !p.has_ended());
                if !alive {
                    st.ready = None;
                    if st.busy == 0 {
                        break;
                    }
                }
                st = self.changed.wait_timeout(st, LOOK).unwrap_or_else(PoisonError::into_inner).0;
            }
            drop(st);
            match cell::boot(folder, engine, cell::BOOT) {
                Ok(m) => {
                    failures = 0;
                    self.lock().ready = Some(m);
                    self.changed.notify_all();
                }
                Err(why) => {
                    failures += 1;
                    if failures == MOST_FAILURES {
                        return Err(match why {
                            NotReady::Failed(why) => why,
                            NotReady::Strange(_) => "검역할 기계가 알아들을 수 없는 말을 합니다.".into(),
                        });
                    }
                }
            }
        }
    }
}

/// `ondol drop --serve`. Runs until it is told to end.
pub fn serve(folder: &Folder) -> Result<(), String> {
    let warmer = Warmer::new();
    let ending = warmer.clone();
    ondol_sys::listen_for_events(move |e| {
        if !matches!(e, Event::Resized) {
            ending.end();
        }
    })
    .map_err(|e| format!("시그널을 받을 수 없습니다: {e}"))?;
    let missing = folder.missing();
    if !missing.is_empty() {
        return Err(missing.join(" "));
    }
    let engine = choice::choose(folder)?.engine;
    let door = cell::door(folder);
    let bad = |e: io::Error| format!("{}에서 기다릴 수 없습니다: {e}", door.display());
    std::fs::create_dir_all(door.parent().unwrap_or(&door)).map_err(bad)?;
    // It stays there: whoever deletes a lock may take it from somebody who has just got it.
    let lock = File::create(door.with_extension("lock")).map_err(bad)?;
    if !ondol_sys::lock(&lock).map_err(bad)? {
        return Err("이 폴더에는 검역할 기계를 준비해 두는 프로세스가 이미 있습니다.".into());
    }
    let listener = Listener::bind(&door).map_err(bad)?;
    let accepting = warmer.clone();
    thread::spawn(move || accept(&accepting, &listener));
    say("검역할 기계를 하나 미리 켜 두고 기다립니다. Ctrl+C로 끝냅니다.");
    let r = warmer.keep(folder, &engine);
    let _ = std::fs::remove_dir_all(&door);
    r
}

fn accept(warmer: &Arc<Warmer>, listener: &Listener) {
    loop {
        match listener.accept() {
            Ok(s) => {
                let w = warmer.clone();
                thread::spawn(move || answer(&w, s));
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {}
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn answer(warmer: &Warmer, s: Stream) {
    let state = |state: u8, pid: Option<u32>| link::send(&s, &Enc::frame().raw(&[state]).u32(pid.unwrap_or(0)).end(words::STATE, 0, 0));
    let _ = link::send(&s, &Hello { machine: 0, daemon: std::process::id(), accel: Accel::Tcg }.frame());
    let _ = s.limit_reads(Some(SILENCE));
    let Ok(Some((h, _))) = link::receive(&s) else { return };
    match h.kind {
        words::ASK => {
            let pid = warmer.pid();
            let _ = state(if pid.is_some() { words::READY } else { words::PREPARING }, pid);
        }
        words::TAKE => {
            let Some(mut m) = warmer.take() else { return drop(state(words::PREPARING, None)) };
            if state(words::READY, m.process.as_ref().map(Child::pid)).is_ok() && s.limit_reads(None).is_ok() {
                relay(&s, &mut m);
            } else {
                cell::burn(&mut m);
            }
            warmer.is_gone();
            s.close();
        }
        _ => {}
    }
}

/// Passes on what they say to each other until one of them is gone or the machine has served. Nothing is looked at
/// here. The machine is gone when this comes back.
fn relay(s: &Stream, m: &mut Running) {
    let port = m.ports[0].clone();
    thread::scope(|scope| {
        let (send, bytes) = mpsc::channel::<Vec<u8>>();
        // A machine that takes nothing must not keep anybody from hearing that it is to go.
        scope.spawn(|| bytes.into_iter().try_for_each(|b| (&*port).write_all(&b)));
        scope.spawn(|| {
            let mut b = vec![0; 256 << 10];
            while let Ok(n @ 1..) = (&*port).read(&mut b) {
                if link::send(s, &Enc::frame().raw(&b[..n]).end(words::BYTES, 0, 0)).is_err() {
                    return;
                }
            }
            // The other one sees the end, too.
            s.close();
        });
        let mut room = MOST_FILE + Job::LEN as u64;
        while let Ok(Some((h, body))) = link::receive(s) {
            let Some(left) = room.checked_sub(body.len() as u64).filter(|_| h.kind == words::BYTES) else { break };
            room = left;
            let _ = send.send(body);
        }
        cell::burn(m);
        port.close();
        // Both threads have nobody to wait for now, unless nobody reads what the machine has said.
        s.close();
    });
}

/// `ondol drop --status`.
pub fn status(folder: &Folder, json: bool) {
    let (state, pid) = match cell::ask(folder, words::ASK) {
        None => ("off", None),
        Some((words::READY, pid, _)) => ("ready", Some(pid)),
        Some(_) => ("preparing", None),
    };
    if json {
        println!("{}", Json::object([("state", state.into()), ("machine_pid", pid.into())]));
    } else {
        say(match state {
            "off" => "미리 켜 둔 기계가 없습니다. 파일을 검역할 때마다 새로 켭니다.",
            "ready" => "검역할 기계가 준비되어 있습니다.",
            _ => "검역할 기계를 준비하는 중입니다.",
        });
    }
}

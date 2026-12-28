//! What a command does: it finds the process in the background, or starts it, and asks it.

use crate::args::{Options, SERVE};
use crate::choice;
use crate::daemon::{ANSWER_END, STARTED, TAKEN};
use crate::folder::Folder;
use crate::json::Json;
use crate::link::{self, Hello, TROUBLE, WAIT};
use crate::machine::{Accel, Net};
use crate::say;
use ondol_proto::commands::{ask, tell};
use ondol_proto::{Dec, Enc, Header};
use ondol_sys::Stream;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read};
use std::time::Duration;

/// As long as a process may take to be gone that has hung up.
const ENDING: Duration = Duration::from_secs(2);
/// Until the process that somebody else has just started listens, or the one that has the instance is gone.
const PATIENCE: Duration = Duration::from_secs(60);

pub struct Connection {
    pub stream: Stream,
    hello: Hello,
}

impl Connection {
    /// None if the instance is not running.
    fn find(folder: &Folder, instance: &str) -> Result<Option<Connection>, String> {
        let place = folder.state(instance);
        let mut found = Ok(None);
        let answered = ondol_sys::wait_until(ENDING, || {
            let stream = match ondol_sys::connect(&place) {
                Ok(Some(s)) => s,
                Ok(None) => return true,
                Err(e) => {
                    found = Err(format!("기계를 맡은 프로세스와 이어지지 않습니다: {e}"));
                    return true;
                }
            };
            match link::receive_hello(&stream) {
                // It is just ending, and in a moment nobody will be there. Or it does not talk to this user.
                Ok(None) => return false,
                Ok(Some(hello)) => found = Ok(Some(Connection { stream, hello })),
                Err(e) => found = Err(e),
            }
            true
        });
        if answered { found } else { Err("기계를 맡은 프로세스가 대답하지 않고 끊습니다. 다른 사용자의 기계일 수 있습니다.".into()) }
    }

    /// Starts the instance if it is not running. The second one says whether it was.
    fn get(folder: &Folder, instance: &str, options: &Options) -> Result<(Connection, bool), String> {
        if let Some(c) = Connection::find(folder, instance)? {
            return Ok((c, true));
        }
        let missing = folder.missing();
        if !missing.is_empty() {
            return Err(missing.join(" "));
        }
        let mut args: Vec<OsString> = vec![SERVE.into(), "--instance".into(), instance.into()];
        if let Some(share) = &options.share {
            // The other process is somewhere else.
            let whole = ondol_sys::canonical(share).and_then(|p| p.read_dir().map(|_| p));
            args.extend(["--mount".into(), whole.map_err(|e| format!("{}을(를) 나눌 수 없습니다: {e}", share.display()))?.into()]);
        }
        if options.net == Net::User {
            args.extend(["--net".into(), "user".into()]);
        }
        if let Some(mem) = options.memory_mib {
            args.extend(["--memory".into(), mem.to_string().into()]);
        }
        if let Some(cpus) = options.cpus {
            args.extend(["--cpus".into(), cpus.to_string().into()]);
        }
        if options.low_spec {
            args.push("--low-spec".into());
        }
        let mut result = Err("켜진 기계가 다시 사라졌습니다.".into());
        ondol_sys::wait_until(PATIENCE, || {
            let was_there = match start(&args) {
                Ok(taken) => taken,
                Err(e) => {
                    result = Err(e);
                    return true;
                }
            };
            match Connection::find(folder, instance) {
                Ok(Some(c)) => result = Ok((c, was_there)),
                // Whoever has the instance is just ending, or does not listen yet.
                Ok(None) if was_there => return false,
                Ok(None) => {}
                Err(e) => result = Err(e),
            }
            true
        });
        result
    }

    /// For commands that do not care what the machine is like.
    pub fn any(folder: &Folder, instance: &str) -> Result<Connection, String> {
        Connection::get(folder, instance, &Options::default()).map(|(c, _)| c)
    }

    pub fn send(&self, frame: &[u8]) -> Result<(), String> {
        link::send(&self.stream, frame).map_err(lost)
    }

    /// The next frame. The end of the machine is an error, with the reason.
    pub fn receive(&self) -> Result<(Header, Vec<u8>), String> {
        match link::receive(&self.stream).map_err(lost)? {
            Some((h, body)) if h.kind == TROUBLE => Err(String::from_utf8_lossy(&body).into_owned()),
            Some(f) => Ok(f),
            None => Err("기계를 맡은 프로세스가 사라졌습니다.".into()),
        }
    }

    /// Asks something that has one answer.
    fn ask(&self, kind: u8, body: Enc, want: u8) -> Result<Vec<u8>, String> {
        self.send(&body.end(kind, 0, 0))?;
        match self.receive()? {
            (h, body) if h.kind == want => Ok(body),
            _ => Err(strange()),
        }
    }

    /// The error number in the answer. 0: it worked.
    fn ask_to_do(&self, kind: u8, body: Enc) -> Result<u32, String> {
        Dec::new(&self.ask(kind, body, tell::DONE)?).u32().map_err(|_| strange())
    }
}

/// Starts the process that is to have the instance, and waits until the machine is up. True if another process has the
/// instance.
fn start(args: &[OsString]) -> Result<bool, String> {
    let failed = |e: io::Error| format!("기계를 맡을 프로세스를 띄울 수 없습니다: {e}");
    let mut answer = Vec::new();
    BufReader::new(ondol_sys::start_background(args, &["PATH", choice::VARIABLE, crate::machine::LOW_SPEC_VAR]).map_err(failed)?).read_until(ANSWER_END, &mut answer).map_err(failed)?;
    answer.pop_if(|c| *c == ANSWER_END);
    match &*String::from_utf8_lossy(&answer) {
        STARTED => Ok(false),
        TAKEN => Ok(true),
        "" => Err("기계를 맡을 프로세스가 말없이 끝났습니다.".into()),
        why => Err(why.into()),
    }
}

fn lost(e: io::Error) -> String {
    format!("기계를 맡은 프로세스와 끊어졌습니다: {e}")
}

pub fn strange() -> String {
    "기계의 답을 알아들을 수 없습니다.".into()
}

pub fn up(folder: &Folder, instance: &str, options: &Options) -> Result<(), String> {
    let (c, was_there) = Connection::get(folder, instance, options)?;
    c.ask_to_do(WAIT, Enc::frame())?;
    if was_there && (options.share.is_some() || options.net != Net::None || options.memory_mib.is_some() || options.cpus.is_some() || options.low_spec) {
        say("이미 켜져 있던 기계입니다. --mount, --net, --memory, --cpus, --low-spec은 `ondol down` 뒤에 다시 켤 때 쓰입니다.");
    }
    Ok(())
}

pub fn down(folder: &Folder, instance: &str) -> Result<(), String> {
    let Some(c) = Connection::find(folder, instance).or_else(|why| old_one(folder, instance).ok_or(why).map(Some))? else { return Ok(()) };
    c.ask_to_do(ask::POWER_OFF, Enc::frame())?;
    // It says so when the machine is gone. A moment later it is gone itself.
    let _ = (&c.stream).read(&mut [0]);
    Ok(())
}

/// The process of another version can still be told to go.
fn old_one(folder: &Folder, instance: &str) -> Option<Connection> {
    let stream = ondol_sys::connect(&folder.state(instance)).ok()??;
    link::receive(&stream).ok()?.filter(|(h, _)| h.kind == link::HELLO)?;
    Some(Connection { stream, hello: Hello { machine: 0, daemon: 0, accel: Accel::Tcg } })
}

pub fn status(folder: &Folder, instance: &str, json: bool) -> Result<(), String> {
    let c = Connection::find(folder, instance)?;
    let h = c.as_ref().map(|c| &c.hello);
    let address = h.map(|_| ondol_sys::address(&folder.state(instance))).transpose().map_err(|e| e.to_string())?;
    if json {
        let j = Json::object([
            ("instance", instance.into()),
            ("state", if h.is_some() { "up" } else { "down" }.into()),
            ("machine_pid", h.map(|h| h.machine).into()),
            ("daemon_pid", h.map(|h| h.daemon).into()),
            ("accel", h.map(|h| h.accel.name()).into()),
            ("socket", address.into()),
        ]);
        println!("{j}");
    } else if let Some(h) = h {
        say(&format!("{instance}: 켜져 있습니다 ({}, 프로세스 {}).", h.accel.name(), h.machine));
    } else {
        say(&format!("{instance}: 꺼져 있습니다."));
    }
    Ok(())
}

fn named(name: &str) -> Enc {
    Enc::frame().bytes(name.as_bytes())
}

const ENOENT: u32 = 2;
const EEXIST: u32 = 17;
const ENOSPC: u32 = 28;

pub fn snap(folder: &Folder, instance: &str, name: &str) -> Result<(), String> {
    match Connection::any(folder, instance)?.ask_to_do(ask::SNAP, named(name))? {
        0 => Ok(()),
        EEXIST => Err(format!("{name}: 이미 있는 이름입니다.")),
        ENOSPC => Err("자료 디스크가 꽉 차서 스냅샷을 남기지 못했습니다.".into()),
        n => Err(format!("스냅샷을 남기지 못했습니다 (오류 {n}).")),
    }
}

pub fn rewind(folder: &Folder, instance: &str, name: &str) -> Result<(), String> {
    match Connection::any(folder, instance)?.ask_to_do(ask::REWIND, named(name))? {
        0 => Ok(()),
        ENOENT => Err(format!("{name}: 그런 스냅샷이 없습니다. `ondol snaps`로 볼 수 있습니다.")),
        n => Err(format!("되돌리지 못했습니다 (오류 {n}).")),
    }
}

pub fn snaps(folder: &Folder, instance: &str) -> Result<Vec<String>, String> {
    let body = Connection::any(folder, instance)?.ask(ask::SNAPS, Enc::frame(), tell::NAMES)?;
    let names = Dec::new(&body).list(body.len()).map_err(|_| strange())?;
    Ok(names.into_iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect())
}

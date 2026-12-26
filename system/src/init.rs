//! PID 1, until there is a system.

use crate::boot::Boot;
use crate::update;
use ondol_calls::Side;
use ondol_calls::copy::copy;
use ondol_calls::{self as calls, BIND};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const DATA: &str = "/data";
const EPOCHS: &str = "/data/epochs";
/// An epoch that is not complete yet.
const UNFINISHED: &str = "/data/epochs/.new";
/// What programs use: the epoch of this system.
const CURRENT: &str = "/data/current";
/// Runs in a copy of the data of the system before, once for each trial.
const MIGRATE: &str = "/etc/ondol/migrate";
/// Finds out whether the system is well, at each start.
const HEALTH: &str = "/etc/ondol/health";
const LAUNCHER: &str = "/proc/ondol/launcher";
/// How often the launcher hears that the system is alive. It gives up after 15 seconds at the earliest.
const PULSE: Duration = Duration::from_secs(2);

/// Comes back only with an answer that nobody can read any more.
pub fn run() -> Result<(), String> {
    let e = match start() {
        Ok(never) => match never {},
        Err(e) => e,
    };
    eprintln!("ondol-init: this system does not come up: {e}");
    calls::sync();
    Err(format!("ondol-init: and does not go down either: {}", calls::restart()))
}

enum Never {}

fn start() -> Result<Never, String> {
    let boot = Boot::now()?;
    for (at, mode) in [("/tmp", "1777"), ("/run", "755"), ("/dev/shm", "1777")] {
        mount("tmpfs", at, "tmpfs", &format!("mode={mode}"))?;
    }
    mount(&boot.part(4), DATA, "ondolfs", "")?;
    let epoch = data(&boot)?;
    calls::do_mount(&epoch, Path::new(CURRENT), "", BIND, "").map_err(|e| format!("{CURRENT}: {e}"))?;
    if boot.from.is_some() {
        script(MIGRATE, CURRENT)?;
    }
    script(HEALTH, "/")?;
    update::confirm()?;
    say("up").map_err(|e| format!("{LAUNCHER}: {e}"))?;
    aside(stay_alive)?;
    aside(move || clean(&epoch))?;
    let (init, args) = ("/bin/busybox", ["/bin/busybox", "init"]);
    let env: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();
    Err(format!("{init}: {}", calls::exec(init, &args, &env)))
}

fn mount(what: &str, at: &str, kind: &str, options: &str) -> Result<(), String> {
    calls::do_mount(Path::new(what), Path::new(at), kind, 0, options).map_err(|e| format!("{what} at {at}: {e}"))
}

/// Where the data of this system are. A new system gets a copy of what the one before has at this moment. The
/// original stays as it is, so there is always a way back.
fn data(boot: &Boot) -> Result<PathBuf, String> {
    let place = |epoch: u64| Path::new(EPOCHS).join(epoch.to_string());
    let own = place(boot.epoch);
    if let Some(from) = boot.from {
        // A trial before this one may have left something behind.
        remove(&own)?;
        remove(Path::new(UNFINISHED))?;
        copy(&[place(from)], Path::new(UNFINISHED)).map_err(|e| e.to_string())?;
        calls::sync();
        fs::rename(UNFINISHED, &own).map_err(|e| format!("{}: {e}", own.display()))?;
        calls::sync();
    }
    if own.is_dir() { Ok(own) } else { Err(format!("the data of epoch {} are missing", boot.epoch)) }
}

fn remove(path: &Path) -> Result<(), String> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(format!("{}: {e}", path.display())),
        _ => Ok(()),
    }
}

/// Runs a script of the system, if it has one. It has to end well.
fn script(path: &str, folder: &str) -> Result<(), String> {
    if !Path::new(path).exists() {
        return Ok(());
    }
    let path_env = "/sbin:/usr/sbin:/bin:/usr/bin";
    let end = Command::new("/bin/busybox").args(["sh", path]).current_dir(folder).env("PATH", path_env).status();
    match end {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("{path}: {s}")),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

fn say(word: &str) -> io::Result<File> {
    let f = OpenOptions::new().write(true).open(LAUNCHER)?;
    f.write_all_at(word.as_bytes(), 0)?;
    Ok(f)
}

/// Lets another process do something while this one goes on.
fn aside(what: impl FnOnce()) -> Result<(), String> {
    if calls::split().map_err(|e| format!("fork: {e}"))? == Side::Child {
        what();
        std::process::exit(0);
    }
    Ok(())
}

/// Tells the launcher that programs still run. If nobody does, it starts the machine again.
fn stay_alive() {
    // Without these it works as well, only not under every circumstance.
    let _ = fs::write("/proc/self/comm", "ondol-watch");
    let _ = fs::write("/proc/self/oom_score_adj", "-1000");
    let _ = calls::stay_in_memory();
    let launcher = say("alive");
    while launcher.as_ref().is_ok_and(|l| l.write_all_at(b"alive", 0).is_ok()) {
        std::thread::sleep(PULSE);
    }
}

/// Removes all epochs but this one. A system on trial has no other to go back to any more once it is confirmed, and
/// this comes after that. If the power goes in between, the next start does the rest.
fn clean(own: &Path) {
    let _ = fs::write("/proc/self/comm", "ondol-clean");
    for e in fs::read_dir(EPOCHS).into_iter().flatten().flatten() {
        if e.path() != own
            && let Err(e) = remove(&e.path())
        {
            eprintln!("ondol-init: an old epoch stays: {e}");
        }
    }
}

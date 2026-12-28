//! `ondol`: starts a small machine and works with it. docs/HOST.md.
//!
//! The first command for an instance starts a process in the background (`daemon`), to which the machine belongs and
//! which talks to `ondold` in it. All commands talk to that process, and to nobody else.

mod args;
mod builtin;
mod cell;
mod choice;
mod client;
mod daemon;
mod doctor;
mod folder;
mod install;
mod json;
mod link;
mod machine;
mod paper;
mod qemu;
mod quarantine;
mod report;
mod session;
#[cfg(windows)]
mod viewer;
mod warm;

use args::{Args, Command};
use folder::Folder;
use json::Json;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

static MUTED: AtomicBool = AtomicBool::new(false);

pub fn is_muted() -> bool {
    MUTED.load(Ordering::Relaxed)
}

fn env_muted() -> bool {
    ["ONDOL_MUTE", "ONDOL_QUIET"].iter().any(|k| {
        std::env::var(k).ok().is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
    })
}

/// Why a command has not done what it was asked for, for a person.
pub enum Fail {
    /// The command line makes no sense.
    Usage(String),
    /// Something else is wrong.
    Trouble(String),
}

impl From<String> for Fail {
    fn from(s: String) -> Fail {
        Fail::Trouble(s)
    }
}

/// To the person who has typed the command.
pub fn say(text: &str) {
    if !is_muted() {
        eprintln!("ondol: {text}");
    }
}

fn main() -> ExitCode {
    ondol_sys::begin();
    let mut args = std::env::args_os().skip(1).peekable();
    if args.next_if(|a| a == builtin::MACHINE).is_some() {
        return ExitCode::from(builtin::be_a_machine(args));
    }
    #[cfg(windows)]
    let args = window_if_clicked(args.collect());
    match args::parse(args).and_then(run) {
        Ok(code) => ExitCode::from(code),
        Err(Fail::Usage(why)) => {
            eprintln!("ondol: {why}");
            eprintln!("쓰는 법은 `ondol help`에 있습니다.");
            ExitCode::from(2)
        }
        Err(Fail::Trouble(why)) => {
            eprintln!("ondol: {why}");
            ExitCode::from(1)
        }
    }
}

/// Whoever clicks on a program without knowing more wants to see something.
#[cfg(windows)]
fn window_if_clicked(args: Vec<std::ffi::OsString>) -> std::vec::IntoIter<std::ffi::OsString> {
    let clicked = args.is_empty() && ondol_sys::close_own_console();
    if clicked { vec!["drop".into(), "--ui".into()] } else { args }.into_iter()
}

fn run(a: Args) -> Result<u8, Fail> {
    MUTED.store(a.mute || env_muted(), Ordering::Relaxed);
    let folder = Folder::here()?;
    let name = &a.instance;
    let code = match a.command {
        Command::Help => {
            print!("{}", args::HELP);
            0
        }
        Command::Version => {
            println!("ondol {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Command::Up(options) => {
            client::up(&folder, name, &options)?;
            0
        }
        Command::Down => {
            client::down(&folder, name)?;
            0
        }
        Command::Status { json } => {
            client::status(&folder, name, json)?;
            0
        }
        Command::Shell => session::shell(&folder, name)?,
        Command::Run { args } => session::run(&folder, name, &args)?,
        Command::Snap(snapshot) => {
            client::snap(&folder, name, &snapshot)?;
            0
        }
        Command::Rewind(snapshot) => {
            client::rewind(&folder, name, &snapshot)?;
            0
        }
        Command::Snaps { json } => {
            let names = client::snaps(&folder, name)?;
            if json {
                println!("{}", Json::List(names.into_iter().map(|n| Json::object([("name", n.into())])).collect()));
            } else {
                names.iter().for_each(|n| println!("{n}"));
            }
            0
        }
        Command::Doctor { json } => doctor::doctor(&folder, json),
        Command::Install { to } => {
            install::install(&folder, to.as_deref())?;
            0
        }
        Command::Uninstall => {
            install::uninstall(&folder)?;
            0
        }
        Command::Quarantine { file, out, pdf, seconds, json } => {
            let time = std::time::Duration::from_secs(seconds.into());
            quarantine::quarantine(&folder, &quarantine::Order { file: &file, out: &out, pdf, time }, json)
        }
        #[cfg(windows)]
        Command::DropWindow { seconds, warm } => {
            viewer::run(&folder, seconds, warm).map_err(|e| format!("창을 열 수 없습니다: {e}"))?;
            0
        }
        #[cfg(not(windows))]
        Command::DropWindow { .. } => return Err(Fail::Usage("창은 Windows에만 있습니다. 여기서는 `ondol quarantine 파일 --out 사본.pdf`를 써 주세요.".into())),
        Command::DropServer => {
            warm::serve(&folder)?;
            0
        }
        Command::DropStatus { json } => {
            warm::status(&folder, json);
            0
        }
        Command::Serve(options) => daemon::serve(&folder, name, options),
    };
    Ok(code)
}

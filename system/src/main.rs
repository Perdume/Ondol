//! The programs that make a system out of a slot. One file with three names:
//!
//! - `ondol-init` is PID 1 at first. It gets the data ready, finds out whether the system works, and becomes the
//!   init of busybox.
//! - `ondol-update FILE` puts a package into the other slot.
//! - `ondol-boot-confirm` says that this system is the one to start from now on.
//!
//! docs/UPDATE.md has the whole story.

mod boot;
mod copy;
mod init;
mod update;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os().map(|a| a.to_string_lossy().into_owned()).collect();
    let name = args.first().and_then(|a| a.rsplit('/').next()).unwrap_or_default();
    let result = match (name, &args[1.min(args.len())..]) {
        ("ondol-update", [file]) => update::install(file).map(|done| println!("{done}")),
        ("ondol-boot-confirm", []) => update::confirm().map_err(|e| format!("ondol-boot-confirm: {e}")),
        ("ondol-init", []) if std::process::id() == 1 => init::run(),
        ("ondol-init", []) => Err("ondol-init: only the kernel starts this".into()),
        _ => {
            eprintln!("usage: ondol-update FILE | ondol-boot-confirm");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

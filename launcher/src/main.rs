//! ondol-boot: starts what a disk with two slots says, watches it, and goes back to the system before if a new one
//! does not come up. docs/UPDATE.md, section 5; the promises are in docs/CONTRACT_V4.md, 4.5.

mod choice;
mod event;
mod machine;
mod nbd;
mod os;

use choice::{Choice, choose};
use event::{Event, tell};
use machine::{End, Machine};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage: ondol-boot run [--smp N] [--memory MIB] [--watchdog SECONDS] [--attach FILE]... [--qmp SOCKET] [--debug-log FILE] DISK
  DISK is a file made by `mkimage --device`, or nbd+unix:///?socket=PATH.
  The console is here. What happens is told on stderr, one JSON object in a line.";

/// Nothing on the disk can be started.
const NOTHING_TO_START: u8 = 4;
/// So often in a row may the system that has worked before not come up.
const PATIENCE: u32 = 3;

pub struct Options {
    pub smp: u32,
    pub memory: u32,
    pub watchdog: Option<u64>,
    pub attach: Vec<String>,
    pub qmp: Option<PathBuf>,
    pub debug_log: Option<PathBuf>,
    pub disk: String,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Options, String> {
    if args.next().as_deref() != Some("run") {
        return Err("only `run` is known".into());
    }
    let mut o = Options { smp: 4, memory: 256, watchdog: None, attach: Vec::new(), qmp: None, debug_log: None, disk: String::new() };
    while let Some(a) = args.next() {
        if !a.starts_with("--") {
            if !std::mem::replace(&mut o.disk, a).is_empty() {
                return Err("there is only one disk to start from".into());
            }
            continue;
        }
        let value = args.next().ok_or_else(|| format!("{a} needs a value"))?;
        let number = || value.parse::<u32>().ok().filter(|n| *n > 0).ok_or_else(|| format!("{a} {value}: this is no number above zero"));
        match a.as_str() {
            "--smp" => o.smp = number()?,
            "--memory" => o.memory = number()?,
            "--watchdog" => o.watchdog = Some(number()?.into()),
            "--attach" => o.attach.push(value),
            "--qmp" => o.qmp = Some(value.into()),
            "--debug-log" => o.debug_log = Some(value.into()),
            _ => return Err(format!("unknown option {a}")),
        }
    }
    if o.disk.is_empty() { Err("which disk?".into()) } else { Ok(o) }
}

fn main() -> ExitCode {
    let o = match parse(std::env::args().skip(1)) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ondol-boot: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&o) {
        Ok(status) => ExitCode::from(status),
        Err(e) => {
            eprintln!("ondol-boot: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(o: &Options) -> Result<u8, String> {
    let _ours = choice::reserve(&o.disk)?;
    let terminal = os::Terminal::save();
    let signals = os::Signals::take();
    let accel = os::accelerator();
    let watchdog = o.watchdog.unwrap_or(if accel == "kvm" { 15 } else { 60 });
    let mut failures = 0;
    loop {
        // From the disk each time: the system has a say in what comes next.
        let start = match choose(&o.disk)? {
            Choice::Start(s) => s,
            Choice::Nothing => return Ok(NOTHING_TO_START),
        };
        let machine = Machine::start(o, &start, accel, &signals)?;
        let m = start.meta;
        tell(&Event::Start {
            slot: start.slot,
            trial: start.from.is_some(),
            data_epoch: start.epoch,
            seq: m.seq,
            tries_remaining: m.tries,
            accel,
            watchdog,
            pid: machine.pid(),
        });
        let (end, was_up) = machine.watch(Duration::from_secs(watchdog));
        terminal.restore();
        let reason = match end {
            End::Because(reason) => reason,
            End::Signal(n) => return Ok(128 + n),
        };
        tell(&Event::End { reason });
        if reason == "poweroff" {
            return Ok(0);
        }
        // A system on trial has its own count, on the disk.
        failures = if was_up || start.from.is_some() { 0 } else { failures + 1 };
        if failures == PATIENCE {
            eprintln!("ondol-boot: the system in slot {} has not come up {PATIENCE} times in a row", ondol_ab::meta::slot_name(start.slot));
            return Ok(NOTHING_TO_START);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(line: &str) -> Result<Options, String> {
        parse(line.split_whitespace().map(String::from))
    }

    #[test]
    fn command_lines() {
        let o = parsed("run --smp 2 --attach a --watchdog 9 --attach b --qmp q d.img").unwrap();
        assert_eq!((o.smp, o.memory, o.watchdog, o.attach.len(), o.disk.as_str()), (2, 256, Some(9), 2, "d.img"));
        for bad in ["", "d.img", "run", "run --smp", "run --smp 0 d", "run --smp x d", "run --wat 1 d", "run a b", "run d --qmp"] {
            assert!(parsed(bad).is_err(), "{bad}");
        }
    }
}

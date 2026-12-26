//! `ondol-cdr`: opens one file that nobody trusts, and says what is to be seen in it as raw pixels (docs/GUEST.md).
//!
//!     ondol-cdr DEVICE       the channel to the host, in a machine that is there for one file
//!     ondol-cdr --stdio      the same on the standard input and output
//!
//! This process never looks at the file. It locks up another one that does, and answers for it if that one dies before
//! it has said anything.

mod cage;
mod pdf;
mod photo;
mod picture;
mod report;
mod source;
mod worker;
mod zip;

use ondol_calls::{self as calls, Side};
use ondol_proto::quarantine::Answer;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let channel = match (args.next(), args.next()) {
        (Some(a), None) if a == "--stdio" => {
            let own = |f: io::Result<std::os::fd::OwnedFd>| f.map(File::from);
            own(io::stdin().as_fd().try_clone_to_owned()).and_then(|i| Ok((i, own(io::stdout().as_fd().try_clone_to_owned())?)))
        }
        (Some(path), None) => File::options().read(true).write(true).open(path).and_then(|f| Ok((f.try_clone()?, f))),
        _ => {
            eprintln!("usage: ondol-cdr DEVICE | --stdio");
            return ExitCode::from(2);
        }
    };
    match channel.and_then(|(from, to)| serve(from, to)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ondol-cdr: {e}");
            ExitCode::FAILURE
        }
    }
}

fn serve(from: File, mut to: File) -> io::Result<()> {
    let group = cage::Group::make()?;
    let ((mut told, tell), (mut gate, open)) = (io::pipe()?, io::pipe()?);
    let worker = match calls::split()? {
        Side::Parent(pid) => pid,
        Side::Child => {
            drop((told, open));
            // It is in the group before it does anything.
            let ready = gate.read_exact(&mut [0]).and_then(|()| calls::call_me("cdr-worker")).and_then(|()| {
                drop(gate);
                cage::lock()
            });
            let mut saying = tell.try_clone();
            let r = ready.and_then(|()| worker::work(from, to, tell));
            if let (Err(e), Ok(say)) = (&r, &mut saying) {
                let _ = write!(say, "\0{e}");
            }
            std::process::exit(r.is_err() as i32)
        }
    };
    drop((from, tell, gate));
    group.take_in(worker).and_then(|()| (&open).write_all(&[1]))?;
    let mut words = Vec::new();
    told.read_to_end(&mut words)?;
    let end = calls::end_of(worker)?;
    drop(group);
    match (end, words.first_chunk()) {
        (0, _) => Ok(()),
        // It was killed while it had a job and had not begun to answer.
        (128.., Some(id)) if words.len() == id.len() => to.write_all(&Answer { status: source::why(end), id: u64::from_le_bytes(*id), report: 0, pages: 0 }.to_bytes()),
        _ => {
            let why = words.iter().rposition(|b| *b == 0).map_or("", |n| std::str::from_utf8(&words[n + 1..]).unwrap_or(""));
            Err(io::Error::other(format!("the one that opens the file has ended with {end}: {why}")))
        }
    }
}

//! Runs a machine from the command line, with its serial port at the terminal. For tests and for finding out what
//! is wrong; `ondol` itself uses the library.

use ondol_engine::{Disk, End, Machine, Network, Share, run};
use std::process::ExitCode;

const USAGE: &str = "usage: ondol-vm --kernel FILE [--append LINE] [--memory MIB] [--cpus N] [--disk FILE]... [--read-only FILE]...
                [--port NAME=ADDRESS:PORT]... [--network] [--log FILE] [--no-input] [--counts]";

fn machine() -> Result<Machine, String> {
    let mut m = Machine { serial_out: Some(Box::new(std::io::stdout())), ..Machine::default() };
    let mut input = true;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--no-input" => {
                input = false;
                continue;
            }
            "--network" => {
                m.network = Some(Network { mac: [0x52, 0x54, 0, 0x12, 0x34, 0x56], wire: Share::new() });
                continue;
            }
            "--counts" => {
                m.report = Some(|c| c.iter().for_each(|c| eprintln!("{c:?}")));
                continue;
            }
            _ => {}
        }
        let v = args.next().ok_or(USAGE)?;
        let number = || v.parse().map_err(|_| format!("not a number: {v}"));
        let named = |e: std::io::Error| format!("{v}: {e}");
        match a.as_str() {
            "--kernel" => m.kernel = std::fs::read(&v).map_err(named)?,
            "--append" => m.command_line = v,
            "--memory" => m.memory_mib = number()?,
            "--cpus" => m.cpus = number()?,
            "--disk" | "--read-only" => m.disks.push(Disk { path: v.into(), read_only: a == "--read-only", ..Disk::default() }),
            "--port" => {
                let (name, to) = v.split_once('=').ok_or(USAGE)?;
                let stream = std::net::TcpStream::connect(to).map_err(named)?;
                stream.set_nodelay(true).map_err(named)?;
                m.ports.push(ondol_engine::Port { name: name.into(), stream: std::sync::Arc::new(stream) });
            }
            "--log" => m.log = Some(Box::new(std::fs::File::create(&v).map_err(named)?)),
            _ => return Err(USAGE.into()),
        }
    }
    if input {
        m.serial_in = Some(Box::new(std::io::stdin()));
    }
    Ok(m)
}

fn main() -> ExitCode {
    match machine().and_then(|m| run(m).map_err(|e| e.to_string())) {
        Ok(End::PowerOff) => ExitCode::SUCCESS,
        Ok(End::Reset) => ExitCode::from(3),
        Ok(end) => {
            eprintln!("ondol-vm: {end:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("ondol-vm: {e}");
            ExitCode::from(2)
        }
    }
}

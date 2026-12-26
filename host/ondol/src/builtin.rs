//! Machines of the engine that is built in (docs/ENGINE.md), which needs nothing but an ordinary process. Each has one of
//! its own, of this very program, so that a machine can be killed and takes nothing along.

use crate::machine::{Accel, Disk, Machine, Net, Running, Tail};
use crate::say;
use ondol_engine::{End, Network, Port, Share, Stream as Plug};
use ondol_sys::{Channel, Stream};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::sync::Arc;

/// The first word of the command line of such a process. The others are like those that QEMU gets.
pub const MACHINE: &str = "--machine";

/// The card of the guest. Nobody but this process ever sees it.
const MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];

pub fn start(m: &Machine) -> io::Result<Running> {
    let console = Channel::new()?;
    let ports = m.ports.iter().map(|_| Channel::new()).collect::<io::Result<Vec<_>>>()?;
    let all: Vec<&Channel> = std::iter::once(&console).chain(&ports).collect();
    let mut process = ondol_sys::start(&std::env::current_exe()?, &arguments(m, &console, &ports), &m.folder, &all, m.only_reads())?;
    let complaints = process.complaints().map(Tail::of).unwrap_or_default();
    let console = Tail::of(Reader(Arc::new(console.open(&mut process)?)));
    let ports = ports.into_iter().map(|p| p.open(&mut process).map(Arc::new)).collect::<io::Result<_>>()?;
    Ok(Running { process: Some(process), ports, accel: Accel::Builtin, complaints, console })
}

fn arguments(m: &Machine, console: &Channel, ports: &[Channel]) -> Vec<OsString> {
    let mut a: Vec<OsString> = vec![MACHINE.into()];
    let mut add = |name: &str, value: &str| a.extend([name.into(), value.into()]);
    add("--processors", &m.processors.to_string());
    add("--memory", &m.memory_mib.to_string());
    add("--net", if m.net == Net::User { "user" } else { "none" });
    add("--console", &console.name());
    for Disk { file, writable } in &m.disks {
        add(if *writable { "--disk" } else { "--read-only" }, file);
    }
    for (name, c) in m.ports.iter().zip(ports) {
        add("--port", &format!("{name}={}", c.name()));
    }
    add("--kernel", &m.kernel);
    add("--append", &m.line);
    a
}

/// One end of a channel, for the engine, and for whoever reads what comes out of the console.
struct Reader(Arc<Stream>);

impl Read for Reader {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(b)
    }
}

impl Write for Reader {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        (&*self.0).write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Plug for Reader {
    fn read(&self, to: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(to)
    }
    fn write_all(&self, from: &[u8]) -> io::Result<()> {
        (&*self.0).write_all(from)
    }
    fn close(&self) {
        self.0.close();
    }
}

/// What such a process does: it is the machine. Gives the exit code.
pub fn be_a_machine(args: impl Iterator<Item = OsString>) -> u8 {
    let end = read(args).and_then(|m| {
        // All that it needs is open. Whoever breaks out of the guest finds nothing here that he could use.
        ondol_sys::give_up_rights(m.network.is_some()).map_err(|e| format!("권한을 내려놓을 수 없습니다: {e}"))?;
        ondol_engine::run(m).map_err(|e| e.to_string())
    });
    match end {
        // Whoever has started it finds out by himself that it has ended.
        Ok(End::PowerOff | End::Stopped) => 0,
        Ok(End::Reset) => 3,
        Ok(End::Failed(why)) | Err(why) => {
            say(&why);
            1
        }
    }
}

fn read(mut args: impl Iterator<Item = OsString>) -> Result<ondol_engine::Machine, String> {
    let mut m = ondol_engine::Machine::default();
    let wrong = || String::from("이 명령은 온돌이 스스로만 씁니다.");
    let open = |name: &str| ondol_sys::inherited(name).map(|s| Reader(Arc::new(s))).map_err(|e| format!("{name}: {e}"));
    while let Some(name) = args.next() {
        let value = args.next().and_then(|v| v.into_string().ok()).ok_or_else(wrong)?;
        let number = || value.parse().map_err(|_| wrong());
        match name.to_str() {
            Some("--processors") => m.cpus = number()?,
            Some("--memory") => m.memory_mib = number()?,
            Some("--net") if value == "none" => {}
            Some("--net") if value == "user" => m.network = Some(Network { mac: MAC, wire: Share::new() }),
            Some("--console") => m.serial_out = Some(Box::new(open(&value)?)),
            Some(kind @ ("--disk" | "--read-only")) => {
                let read_only = kind == "--read-only";
                let file = File::options().read(true).write(!read_only).open(&value).map_err(|e| format!("{value}: {e}"))?;
                m.disks.push(ondol_engine::Disk { path: value.into(), read_only, store: Some(Arc::new(file)) });
            }
            Some("--port") => {
                let (name, end) = value.split_once('=').ok_or_else(wrong)?;
                m.ports.push(Port { name: name.into(), stream: Arc::new(open(end)?) });
            }
            Some("--kernel") => m.kernel = std::fs::read(&value).map_err(|e| format!("{value}: {e}"))?,
            Some("--append") => m.command_line = value,
            _ => return Err(wrong()),
        }
    }
    Ok(m)
}

//! QEMU with a system in it, for as long as that lives.

use crate::Options;
use crate::choice::Start;
use crate::event::{Event, tell};
use crate::os;
use std::fs::File;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::process::{Child, Command};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

const QEMU: &str = "qemu-system-x86_64";
/// Where the guest has a word for us: kernel/src/launcher.rs.
const PORT: &str = "0xe8";
/// Where the kernel writes its log.
const LOG_PORT: &str = "0xe9";

pub struct Machine {
    qemu: Child,
    started: Instant,
    heard: Receiver<Message>,
}

enum Message {
    /// A byte from the guest.
    Word(u8),
    /// The other end is closed: QEMU is gone.
    Silence,
    /// Somebody wants this program to end.
    Signal(i32),
}

pub enum End {
    Because(&'static str),
    Signal(u8),
}

/// A value within an option of QEMU, where a comma begins the next one.
fn quoted(s: impl std::fmt::Display) -> String {
    s.to_string().replace(',', ",,")
}

/// All but the program. `kernel` and `words` are the numbers of open files.
fn arguments(o: &Options, s: &Start, accel: &str, kernel: i32, words: i32) -> Vec<String> {
    let mut a: Vec<String> = Vec::new();
    let mut add = |options: &[&str]| a.extend(options.iter().map(|s| s.to_string()));
    add(&["-nodefaults", "-no-user-config", "-display", "none", "-no-reboot", "-machine", "pc"]);
    add(&["-accel", accel, "-cpu", if accel == "kvm" { "host" } else { "max" }]);
    add(&["-smp", &o.smp.to_string(), "-m", &format!("{}M", o.memory)]);
    add(&["-chardev", "stdio,id=console,signal=off", "-serial", "chardev:console"]);
    add(&["-chardev", &format!("file,id=launcher,path=/dev/fd/{words}"), "-device", &format!("isa-debugcon,iobase={PORT},chardev=launcher")]);
    if let Some(log) = &o.debug_log {
        add(&["-chardev", &format!("file,id=log,append=on,path={}", quoted(log.display()))]);
        add(&["-device", &format!("isa-debugcon,iobase={LOG_PORT},chardev=log")]);
    }
    if let Some(socket) = &o.qmp {
        add(&["-qmp", &format!("unix:{},server=on,wait=off", quoted(socket.display()))]);
    }
    for (i, disk) in std::iter::once(&o.disk).chain(&o.attach).enumerate() {
        let how = if i == 0 { "cache=writeback" } else { "readonly=on" };
        add(&["-drive", &format!("if=none,id=disk{i},format=raw,{how},file={}", quoted(disk))]);
        add(&["-device", &format!("virtio-blk-pci,drive=disk{i}")]);
    }
    add(&["-kernel", &format!("/dev/fd/{kernel}"), "-append", &command_line(s)]);
    a
}

/// What the kernel and system/src/boot.rs hear.
fn command_line(s: &Start) -> String {
    let root = format!("vda{}@{}+{}", s.slot + 2, s.system.at, s.system.len);
    let from = s.from.map(|n| format!(" ondol.from={n}")).unwrap_or_default();
    format!("init=/sbin/ondol-init ondol.launcher ondol.root={root} ondol.epoch={}{from}", s.epoch)
}

impl Machine {
    pub fn start(o: &Options, s: &Start, accel: &str, signals: &os::Signals) -> Result<Machine, String> {
        let failed = |what: &str, e: std::io::Error| format!("{what}: {e}");
        let kernel = os::unnamed_file(&s.kernel).map_err(|e| failed("the kernel", e))?;
        let (mut from_guest, words) = std::io::pipe().map_err(|e| failed("pipe", e))?;
        let mut c = Command::new(QEMU);
        c.args(arguments(o, s, accel, kernel.as_raw_fd(), words.as_raw_fd()));
        os::hand_over(&mut c, &kernel);
        os::hand_over(&mut c, &words);
        os::die_with_us(&mut c);
        let started = Instant::now();
        let qemu = c.spawn().map_err(|e| failed(&format!("cannot start {QEMU}"), e))?;
        // The only one who still has it open is QEMU.
        drop(words);
        drop::<File>(kernel);
        let (to, heard) = channel();
        let (tell_signal, signal) = channel();
        signals.send_to(tell_signal);
        let too = to.clone();
        std::thread::spawn(move || {
            while let Ok(n) = signal.recv() {
                if too.send(Message::Signal(n)).is_err() {
                    break;
                }
            }
        });
        std::thread::spawn(move || {
            let mut b = [0; 64];
            loop {
                match from_guest.read(&mut b) {
                    Ok(n) if n > 0 => {
                        if b[..n].iter().any(|w| to.send(Message::Word(*w)).is_err()) {
                            return;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    _ => {
                        let _ = to.send(Message::Silence);
                        return;
                    }
                }
            }
        });
        Ok(Machine { qemu, started, heard })
    }

    pub fn pid(&self) -> u32 {
        self.qemu.id()
    }

    /// Waits for its end, and brings it about if nothing is heard from the guest for `patience`: at first until it
    /// says that it is up, and then between two signs of life. Says also whether it ever was up.
    pub fn watch(mut self, patience: Duration) -> (End, bool) {
        let (mut heard, mut up, mut farewell) = (self.started, false, None);
        let end = loop {
            let left = (heard + patience).saturating_duration_since(Instant::now());
            match self.heard.recv_timeout(left) {
                Ok(Message::Word(w)) => {
                    match w {
                        b'U' if !up => {
                            up = true;
                            tell(&Event::Up { ms: self.started.elapsed().as_millis() });
                        }
                        b'O' => farewell = Some("poweroff"),
                        b'R' => farewell = Some("reboot"),
                        b'P' => farewell = None,
                        _ => {}
                    }
                    if up {
                        heard = Instant::now();
                    }
                }
                // Without a word of farewell it was a triple fault or QEMU itself.
                Ok(Message::Silence) => break End::Because(farewell.unwrap_or("crash")),
                Ok(Message::Signal(n)) => break End::Signal(n as u8),
                Err(RecvTimeoutError::Timeout) => break End::Because("watchdog"),
                Err(RecvTimeoutError::Disconnected) => unreachable!("the thread that listens says when it ends"),
            }
        };
        if !matches!(end, End::Because("poweroff" | "reboot")) {
            let _ = self.qemu.kill();
        }
        // After a farewell it still writes to the disk what it has.
        let _ = self.qemu.wait();
        (end, up)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ondol_ab::{Meta, Region};

    #[test]
    fn what_qemu_and_the_guest_hear() {
        let o = Options { smp: 2, memory: 64, watchdog: None, attach: vec!["a,b".into()], qmp: None, debug_log: None, disk: "d".into() };
        let mut s = Start { slot: 1, epoch: 3, from: Some(2), meta: Meta::first(1), kernel: Vec::new(), system: Region { at: 8192, len: 4096 } };
        assert_eq!(command_line(&s), "init=/sbin/ondol-init ondol.launcher ondol.root=vda3@8192+4096 ondol.epoch=3 ondol.from=2");
        s.from = None;
        assert!(command_line(&s).ends_with("ondol.epoch=3"));
        let a = arguments(&o, &s, "kvm", 5, 6);
        assert!(a.contains(&"if=none,id=disk1,format=raw,readonly=on,file=a,,b".to_string()) && a.contains(&"/dev/fd/5".to_string()));
    }
}

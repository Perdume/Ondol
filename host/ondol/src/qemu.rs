//! Machines that QEMU makes.

use crate::folder::Folder;
use crate::machine::{Accel, Disk, Machine, Net, Running, Tail};
use ondol_sys::Channel;
use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

const PROGRAM: &str = if cfg!(windows) { "qemu-system-x86_64.exe" } else { "qemu-system-x86_64" };

pub const HOW_TO_GET_IT: &str = if cfg!(windows) {
    "QEMU가 없습니다. 이 폴더의 setup-qemu-portable.ps1을 돌리면 runtime\\qemu에 넣어 줍니다."
} else {
    "QEMU가 없습니다. qemu-system-x86_64를 설치하거나 이 폴더의 runtime/qemu/에 넣어 주세요."
};

/// Code that TCG has translated may take this many MiB. It would take a quarter of the memory of the host.
const TRANSLATED_MIB: u32 = 32;

pub struct Qemu {
    pub path: PathBuf,
}

impl Qemu {
    /// The one in the folder, or else the first one in PATH.
    pub fn find(folder: &Folder) -> Option<Qemu> {
        let own = folder.root().join("runtime").join("qemu").join(PROGRAM);
        // A relative one would mean something else in every folder.
        let others = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).filter(|p| p.is_absolute()).map(|p| p.join(PROGRAM)).collect::<Vec<_>>());
        std::iter::once(own).chain(others.unwrap_or_default()).find(|p| ondol_sys::is_program(p)).map(|path| Qemu { path })
    }

    /// Such as 8.2.2.
    pub fn version(&self) -> Result<String, String> {
        let bad = |e: String| format!("{}을(를) 돌릴 수 없습니다: {e}", self.path.display());
        let r = Command::new(&self.path).arg("--version").stdin(Stdio::null()).output().map_err(|e| bad(e.to_string()))?;
        let text = String::from_utf8_lossy(&r.stdout);
        let number = text.split_whitespace().skip_while(|w| *w != "version").nth(1).map(|v| v.trim_end_matches(','));
        number.map(String::from).ok_or_else(|| bad(String::from_utf8_lossy(&r.stderr).trim().into()))
    }

    pub fn start(&self, m: &Machine) -> io::Result<Running> {
        let accel = accel().0;
        let console = Channel::for_qemu()?;
        let ports = m.ports.iter().map(|_| Channel::for_qemu()).collect::<io::Result<Vec<_>>>()?;
        let all: Vec<&Channel> = std::iter::once(&console).chain(&ports).collect();
        let mut process = ondol_sys::start(&self.path, &arguments(m, accel, &console, &ports), &m.folder, &all, false)?;
        let complaints = process.complaints().map(Tail::of).unwrap_or_default();
        let console = Tail::of(Reader(console.open(&mut process)?));
        let ports = ports.into_iter().map(|p| p.open(&mut process).map(Arc::new)).collect::<io::Result<_>>()?;
        Ok(Running { process: Some(process), ports, accel, complaints, console })
    }
}

struct Reader(ondol_sys::Stream);

impl io::Read for Reader {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        (&self.0).read(b)
    }
}

const VIRTUAL: Accel = if cfg!(windows) { Accel::Whpx } else { Accel::Kvm };
const ITS_PLACE: &str = if cfg!(windows) { "Windows 하이퍼바이저 플랫폼" } else { "/dev/kvm" };

/// The best that QEMU can use here, and why.
pub fn accel() -> (Accel, String) {
    match ondol_sys::can_virtualize() {
        Ok(()) => (VIRTUAL, format!("{ITS_PLACE}을 쓸 수 있습니다.")),
        Err(e) => (Accel::Tcg, format!("{ITS_PLACE}을 쓸 수 없습니다({e}).")),
    }
}

fn arguments(m: &Machine, accel: Accel, console: &Channel, ports: &[Channel]) -> Vec<OsString> {
    let mut a: Vec<OsString> = Vec::new();
    let mut add = |words: &[&str]| a.extend(words.iter().map(OsString::from));
    add(&["-nodefaults", "-no-user-config", "-display", "none", "-no-reboot", "-machine", "pc"]);
    match accel {
        Accel::Tcg => add(&["-accel", &format!("tcg,thread=multi,tb-size={TRANSLATED_MIB}")]),
        // The interrupt controller of the hypervisor and the older chips of this machine do not get along.
        Accel::Whpx => add(&["-accel", "whpx,kernel-irqchip=off"]),
        a => add(&["-accel", a.name()]),
    }
    add(&["-cpu", "max", "-smp", &m.processors.to_string(), "-m", &format!("{}M", m.memory_mib)]);
    add(&["-chardev", &console.chardev("console"), "-serial", "chardev:console"]);
    add(&["-nic", if m.net == Net::User { "user,model=virtio-net-pci" } else { "none" }]);
    for (i, Disk { file, writable }) in m.disks.iter().enumerate() {
        // Whatever the guest has made permanent is permanent: the cache is that of the host, and a flush goes to the
        // disk. A full disk is told to the guest, and does not stop it.
        let how = if *writable { "read-only=off,werror=report,rerror=report" } else { "read-only=on" };
        add(&["-drive", &format!("if=none,id=disk{i},format=raw,{how},file={file}"), "-device", &format!("virtio-blk-pci,drive=disk{i}")]);
    }
    add(&["-device", "virtio-serial-pci,max_ports=4"]);
    for (i, (name, c)) in m.ports.iter().zip(ports).enumerate() {
        let id = format!("port{i}");
        add(&["-chardev", &c.chardev(&id), "-device", &format!("virtserialport,chardev={id},name={name}")]);
    }
    add(&["-kernel", &m.kernel, "-append", &m.line]);
    a
}

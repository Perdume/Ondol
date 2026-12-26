//! Takes the place of `qemu-system-x86_64` in the tests of this repository, so that they try the engine: the options
//! that they use, and as much of QMP. `tests/as-qemu` belongs in front of PATH for that. Not for anything else.
//!
//! A machine that would start from its disk gets the kernel in `ONDOL_KERNEL` instead, because the engine has no BIOS.

#[cfg(not(unix))]
fn main() {}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    unix::main()
}

#[cfg(unix)]
mod unix {
    use crate::nbd::Nbd;
    use ondol_engine::{Disk, End, Machine, Network, Port, Registers, Remote, Share, Store, Wire, run};
    use std::collections::HashMap;
    use std::fs::File;
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::process::ExitCode;
    use std::sync::atomic::Ordering::Relaxed;
    use std::sync::atomic::{AtomicU64, AtomicUsize};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    /// The processor that the monitor speaks about.
    static CPU: AtomicUsize = AtomicUsize::new(0);
    /// The disks, in their order.
    static THROTTLES: Mutex<Vec<Arc<Counted>>> = Mutex::new(Vec::new());

    /// A disk that counts, and is slow when it is told to be.
    struct Counted {
        name: String,
        store: Arc<dyn Store>,
        read: AtomicU64,
        written: AtomicU64,
        /// Bytes per second that may be written, or 0.
        rate: AtomicU64,
    }

    impl Store for Counted {
        fn size(&self) -> io::Result<u64> {
            self.store.size()
        }

        fn read_at(&self, to: &mut [u8], at: u64) -> io::Result<()> {
            self.read.fetch_add(to.len() as u64, Relaxed);
            self.store.read_at(to, at)
        }

        fn write_at(&self, from: &[u8], at: u64) -> io::Result<()> {
            let began = Instant::now();
            self.written.fetch_add(from.len() as u64, Relaxed);
            let r = self.store.write_at(from, at);
            loop {
                let rate = self.rate.load(Relaxed);
                if rate == 0 || began.elapsed().as_secs_f64() >= from.len() as f64 / rate as f64 {
                    return r;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        fn flush(&self) -> io::Result<()> {
            self.store.flush()
        }
    }

    const MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];

    /// A wire as QEMU puts it through a socket: every frame with its length in front.
    struct Cable(UnixStream);

    impl Wire for Cable {
        fn send(&self, frame: &[u8]) {
            let _ = (&self.0).write_all(&[&(frame.len() as u32).to_be_bytes(), frame].concat());
        }

        fn receive(&self, to: &mut [u8]) -> io::Result<usize> {
            let (mut len, mut rest) = ([0; 4], [0; 256]);
            (&self.0).read_exact(&mut len)?;
            let len = u32::from_be_bytes(len) as usize;
            let n = len.min(to.len());
            (&self.0).read_exact(&mut to[..n])?;
            let mut left = len - n;
            while left > 0 {
                let n = left.min(rest.len());
                (&self.0).read_exact(&mut rest[..n])?;
                left -= n;
            }
            Ok(n)
        }

        fn close(&self) {
            let _ = self.0.shutdown(std::net::Shutdown::Both);
        }
    }

    fn loss() -> u64 {
        std::env::var("ONDOL_LOSS").ok().and_then(|v| v.parse().ok()).unwrap_or(0)
    }

    /// Loses about one of so many frames, in each direction; none if that is 0.
    struct Lossy {
        wire: Arc<dyn Wire>,
        every: u64,
        n: AtomicU64,
    }

    impl Lossy {
        fn loses(&self) -> bool {
            let n = self.n.fetch_add(1, Relaxed).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            self.every != 0 && (n ^ n >> 29).wrapping_mul(0xbf58_476d_1ce4_e5b9) >> 32 & 0xffff_ffff < (1 << 32) / self.every
        }
    }

    impl Wire for Lossy {
        fn send(&self, frame: &[u8]) {
            if !self.loses() {
                self.wire.send(frame);
            }
        }

        fn receive(&self, to: &mut [u8]) -> io::Result<usize> {
            loop {
                let n = self.wire.receive(to)?;
                if n == 0 || !self.loses() {
                    return Ok(n);
                }
            }
        }

        fn close(&self) {
            self.wire.close();
        }
    }

    /// `a=b,c=d,e` with `,,` for a comma.
    fn parts(v: &str) -> HashMap<String, String> {
        let v = v.replace(",,", "\0");
        v.split(',').map(|p| p.split_once('=').unwrap_or(("", p))).map(|(k, v)| (k.into(), v.replace('\0', ","))).collect()
    }

    fn output(path: &str) -> Box<dyn Write + Send> {
        Box::new(File::options().append(true).create(true).open(path).unwrap_or_else(|e| panic!("{path}: {e}")))
    }

    #[derive(Default)]
    struct Options {
        drives: HashMap<String, HashMap<String, String>>,
        characters: HashMap<String, HashMap<String, String>>,
        wires: HashMap<String, String>,
        disks: Vec<String>,
        ports: Vec<(String, String)>,
        qmp: Option<String>,
        log: Option<String>,
        debug_port: u16,
        debug: Option<String>,
        restarts: bool,
        copies: Vec<std::path::PathBuf>,
        kernel: Option<String>,
    }

    fn number(s: &str) -> u16 {
        s.strip_prefix("0x").map_or_else(|| s.parse().ok(), |h| u16::from_str_radix(h, 16).ok()).expect("a number")
    }

    fn sink(m: &mut Machine, port: u16, to: Box<dyn Write + Send>) {
        *(if port == 0xe8 { &mut m.words } else { &mut m.log }) = Some(to);
    }

    fn machine(o: &mut Options, args: &[String]) -> Machine {
        let mut m = Machine::default();
        let mut serial = "stdio".to_string();
        let mut consoles = Vec::new();
        let mut args = args.iter();
        while let Some(a) = args.next() {
            let mut value = || args.next().unwrap_or_else(|| panic!("{a} needs a value")).as_str();
            match a.as_str() {
                "-nographic" | "-nodefaults" | "-no-user-config" => {}
                "-no-reboot" => o.restarts = false,
                "-machine" | "-accel" | "-cpu" | "-monitor" | "-display" | "-d" | "-rtc" => _ = value(),
                "-nic" => {
                    if value().starts_with("user") {
                        m.network = Some(Network { mac: MAC, wire: Arc::new(Lossy { wire: Share::new(), every: loss(), n: AtomicU64::new(1) }) });
                    }
                }
                "-netdev" => {
                    let p = parts(value());
                    o.wires.insert(p["id"].clone(), p["addr.path"].clone());
                }
                "-m" => m.memory_mib = value().trim_end_matches('M').parse().expect("MiB"),
                "-smp" => m.cpus = value().split(',').next().unwrap().parse().expect("a number"),
                "-kernel" => o.kernel = Some(value().into()),
                "-append" => m.command_line = value().into(),
                "-serial" => serial = value().into(),
                "-debugcon" => o.debug = Some(value().strip_prefix("file:").expect("a file").into()),
                "-global" => o.debug_port = value().strip_prefix("isa-debugcon.iobase=").map(number).expect("a port"),
                "-qmp" => o.qmp = Some(value().strip_prefix("unix:").and_then(|v| v.split(',').next()).expect("a socket").into()),
                "-D" => o.log = Some(value().into()),
                "-fw_cfg" => {
                    let p = parts(value());
                    m.texts.push((p["name"].clone(), p["string"].clone()));
                }
                "-drive" => {
                    let p = parts(value());
                    o.drives.insert(p["id"].clone(), p);
                }
                "-chardev" => {
                    let p = parts(value());
                    o.characters.insert(p["id"].clone(), p);
                }
                "-device" => {
                    let p = parts(value());
                    match p[""].as_str() {
                        "virtio-blk-pci" => o.disks.push(p["drive"].clone()),
                        "isa-debugcon" => {
                            let to = output(&o.characters[&p["chardev"]]["path"]);
                            sink(&mut m, number(&p["iobase"]), to);
                        }
                        "virtio-serial-pci" => {}
                        "virtio-net-pci" => {
                            let mut mac = p["mac"].split(':').map(|b| u8::from_str_radix(b, 16).expect("a MAC address"));
                            let stream = UnixStream::connect(&o.wires[&p["netdev"]]).expect("the other end of the wire");
                            m.network = Some(Network { mac: std::array::from_fn(|_| mac.next().unwrap()), wire: Arc::new(Cable(stream)) });
                        }
                        "virtserialport" => consoles.push((p["name"].clone(), p["chardev"].clone())),
                        d => panic!("no such device here: {d}"),
                    }
                }
                _ => panic!("no such option here: {a}"),
            }
        }
        if let Some(d) = &o.debug {
            let _ = File::create(d);
            sink(&mut m, o.debug_port, output(d));
        }
        if let Some(path) = serial.strip_prefix("file:") {
            let _ = File::create(path);
            m.serial_out = Some(output(path));
        } else {
            m.serial_out = Some(Box::new(std::io::stdout()));
            m.serial_in = Some(Box::new(std::io::stdin()));
        }
        THROTTLES.lock().unwrap().clear();
        for d in &o.disks {
            let p = &o.drives[d];
            let mut path: std::path::PathBuf = p["file"].clone().into();
            if p.get("snapshot").is_some_and(|s| s == "on") {
                let copy = std::env::temp_dir().join(format!("as-qemu-{}-{d}", std::process::id()));
                std::fs::copy(&path, &copy).expect("a copy of the disk");
                o.copies.push(copy.clone());
                path = copy;
            }
            let store = path.to_str().and_then(|p| p.strip_prefix("nbd+unix:///?socket="));
            let read_only = p.get("readonly").is_some_and(|s| s == "on");
            let store: Arc<dyn Store> = match store {
                Some(s) => Arc::new(Nbd::connect(s).expect("a disk server")),
                None => {
                    let file = File::options().read(true).write(!read_only).open(&path);
                    Arc::new(file.unwrap_or_else(|e| panic!("{}: {e}", path.display())))
                }
            };
            let store = Arc::new(Counted { name: d.clone(), store, read: 0.into(), written: 0.into(), rate: 0.into() });
            THROTTLES.lock().unwrap().push(store.clone());
            m.disks.push(Disk { path, store: Some(store), read_only });
        }
        o.ports = consoles;
        for (name, character) in &o.ports {
            let c = &o.characters[character];
            let stream = match c.get("fd") {
                // SAFETY: whoever has started us gives us this one for nothing else.
                Some(fd) => unsafe { OwnedFd::from_raw_fd(fd.parse().expect("a number")) }.into(),
                None => UnixStream::connect(&c["path"]).expect("the other end of a port"),
            };
            m.ports.push(Port { name: name.clone(), stream: Arc::new(stream) });
        }
        let kernel = o.kernel.clone().or_else(|| std::env::var("ONDOL_KERNEL").ok()).expect("ONDOL_KERNEL");
        m.kernel = std::fs::read(&kernel).unwrap_or_else(|e| panic!("{kernel}: {e}"));
        m
    }

    /// The text of the monitor's `info registers`, as far as anybody reads it.
    fn describe(n: usize, r: &Registers) -> String {
        let Registers { rip, rsp, rflags, idt, cr0, cr3, cr4, efer, .. } = r;
        let (cpl, hlt) = (if r.user { 3 } else { 0 }, r.halted as u8);
        format!(
            "\\r\\nCPU#{n}\\r\\nRSP={rsp:016x}\\r\\nRIP={rip:016x} RFL={rflags:08x} [-------] CPL={cpl} II=0 A20=1 SMM=0 HLT={hlt}\\r\\n\
             CR0={cr0:08x} CR2=0000000000000000 CR3={cr3:016x} CR4={cr4:08x}\\r\\nIDT= {:016x} {:08x}\\r\\nEFER={efer:016x}\\r\\n",
            idt.0, idt.1
        )
    }

    /// The threads of the processors, by the names that the engine gives them.
    fn threads() -> Vec<(usize, u32)> {
        let mut all = Vec::new();
        for t in std::fs::read_dir("/proc/self/task").into_iter().flatten().flatten() {
            let name = std::fs::read_to_string(t.path().join("comm")).unwrap_or_default();
            if let (Some(n), Ok(id)) = (name.trim().strip_prefix("cpu "), t.file_name().to_string_lossy().parse()) {
                all.push((n.parse().unwrap(), id));
            }
        }
        all.sort();
        all
    }

    fn answer(line: &str, remote: &Remote) -> String {
        let asks = |name: &str| line.contains(&format!("\"{name}\""));
        if asks("human-monitor-command") {
            let words: Vec<&str> = line.split("command-line").nth(1).unwrap_or("").split(['"', ' ', ':', '}']).filter(|w| !w.is_empty()).collect();
            let address = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0);
            match words[..] {
                ["cpu", n] => {
                    CPU.store(n.parse().unwrap(), Relaxed);
                    return "\"\"".into();
                }
                ["gva2gpa", a] => {
                    let there = remote.read(CPU.load(Relaxed), address(a), 1).is_some();
                    return if there { "\"gpa: 0\\r\\n\"" } else { "\"Unmapped\\r\\n\"" }.into();
                }
                ["x", how, a] => {
                    let n: usize = how.trim_matches(|c: char| !c.is_ascii_digit()).parse().unwrap();
                    let b = remote.read(CPU.load(Relaxed), address(a), 8 * n).unwrap_or_default();
                    let line = |w: &[u8]| format!("0: 0x{:016x}\\r\\n", u64::from_le_bytes(w.try_into().unwrap()));
                    return format!("\"{}\"", b.chunks_exact(8).map(line).collect::<String>());
                }
                _ => {}
            }
            let all = remote.look();
            let many = if line.contains("registers -a") { all.len() } else { 1 };
            return format!("\"{}\"", all.iter().take(many).enumerate().filter_map(|(n, r)| r.map(|r| describe(n, &r))).collect::<String>());
        }
        if asks("query-blockstats") {
            let disks = THROTTLES.lock().unwrap();
            let one = |(f, d): (u64, &Arc<Counted>)| {
                let (name, r, w) = (&d.name, d.read.load(Relaxed), d.written.load(Relaxed));
                format!("{{\"device\": \"{name}\", \"stats\": {{\"flush_operations\": {f}, \"rd_bytes\": {r}, \"wr_bytes\": {w}}}}}")
            };
            return format!("[{}]", remote.flushes().into_iter().zip(&*disks).map(one).collect::<Vec<_>>().join(", "));
        }
        if asks("query-block") {
            return "[{\"inserted\": {\"cache\": {\"writeback\": true}}}]".into();
        }
        if asks("query-cpus-fast") {
            let one = |(n, id): (usize, u32)| format!("{{\"cpu-index\": {n}, \"thread-id\": {id}}}");
            return format!("[{}]", threads().into_iter().map(one).collect::<Vec<_>>().join(", "));
        }
        if asks("inject-nmi") {
            remote.nmi();
        }
        if asks("stop") || asks("cont") {
            remote.pause(asks("stop"));
        }
        if asks("block_set_io_throttle") {
            let after = |key: &str| line.split(key).nth(1).unwrap_or("").trim_start_matches(|c: char| !c.is_ascii_digit());
            let number = |s: &str| s.split(|c: char| !c.is_ascii_digit()).next().and_then(|n| n.parse().ok()).unwrap_or(0);
            let disk = number(after("/disk"));
            if let Some(t) = THROTTLES.lock().unwrap().get(disk) {
                t.rate.store(number(after("bps_wr")) as u64, Relaxed);
            }
        }
        if asks("quit") {
            remote.stop();
        }
        "{}".into()
    }

    type Clients = Arc<Mutex<Vec<UnixStream>>>;

    fn serve(path: &str, remote: Remote) -> Clients {
        let _ = std::fs::remove_file(path);
        let all = UnixListener::bind(path).expect("the QMP socket");
        let clients = Clients::default();
        let known = clients.clone();
        std::thread::spawn(move || {
            for c in all.incoming().flatten() {
                let (mut to, from) = (c.try_clone().unwrap(), BufReader::new(c.try_clone().unwrap()));
                let _ = to.write_all(b"{\"QMP\": {\"version\": {}, \"capabilities\": []}}\n");
                known.lock().unwrap().push(c);
                for line in from.lines() {
                    let Ok(line) = line else { break };
                    if to.write_all(format!("{{\"return\": {}}}\n", answer(&line, &remote)).as_bytes()).is_err() {
                        break;
                    }
                }
            }
        });
        clients
    }

    pub fn main() -> ExitCode {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut o = Options { debug_port: 0xe9, restarts: true, ..Options::default() };
        let mut m = machine(&mut o, &args);
        let clients = o.qmp.as_ref().map(|path| serve(path, m.remote.clone()));
        let end = loop {
            let remote = m.remote.clone();
            let end = run(m);
            for c in &o.copies {
                let _ = std::fs::remove_file(c);
            }
            if !matches!(end, Ok(End::Reset)) || !o.restarts {
                break end;
            }
            o.copies.clear();
            o.disks.clear();
            m = machine(&mut o, &args);
            m.remote = remote;
        };
        let reason = match &end {
            Ok(End::PowerOff) => "guest-shutdown",
            Ok(End::Reset) => "guest-reset",
            _ => "host-error",
        };
        for mut c in clients.iter().flat_map(|c| c.lock().unwrap().drain(..).collect::<Vec<_>>()) {
            let _ = c.write_all(format!("{{\"event\": \"SHUTDOWN\", \"data\": {{\"guest\": true, \"reason\": \"{reason}\"}}}}\n").as_bytes());
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
        if let Some(log) = &o.log {
            let mut text = String::new();
            if let Some(d) = &o.debug {
                let _ = File::open(d).and_then(|mut f| f.read_to_string(&mut text));
            }
            let _ = std::fs::write(log, if text.contains("triple fault") { "Triple fault\n" } else { "" });
        }
        match end {
            Ok(End::PowerOff | End::Reset | End::Stopped) => ExitCode::SUCCESS,
            other => {
                eprintln!("as-qemu: {other:?}");
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(unix)]
mod nbd {
    use ondol_engine::Store;
    use std::io::{self, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::Mutex;

    /// A disk that another program serves with the NBD protocol: the one of the tests that cut the power
    /// (nbd_adversary.py).
    pub struct Nbd {
        stream: Mutex<UnixStream>,
        size: u64,
    }

    impl Nbd {
        pub fn connect(path: &str) -> io::Result<Nbd> {
            let mut s = UnixStream::connect(path)?;
            let (mut hello, mut size, mut rest) = ([0; 18], [0; 8], [0; 2]);
            s.read_exact(&mut hello)?;
            if !hello.starts_with(b"NBDMAGICIHAVEOPT") {
                return Err(io::Error::other("this is no disk server"));
            }
            // No zeroes, please, and the export without a name.
            s.write_all(&[&3u32.to_be_bytes()[..], b"IHAVEOPT", &1u32.to_be_bytes(), &0u32.to_be_bytes()].concat())?;
            s.read_exact(&mut size)?;
            s.read_exact(&mut rest)?;
            Ok(Nbd { stream: s.into(), size: u64::from_be_bytes(size) })
        }

        fn ask(&self, what: u16, at: u64, len: usize, from: &[u8], to: &mut [u8]) -> io::Result<()> {
            let mut s = self.stream.lock().unwrap();
            let mut b = Vec::with_capacity(28 + from.len());
            b.extend(0x2560_9513u32.to_be_bytes());
            b.extend(0u16.to_be_bytes());
            b.extend(what.to_be_bytes());
            b.extend(0u64.to_be_bytes());
            b.extend(at.to_be_bytes());
            b.extend((len as u32).to_be_bytes());
            b.extend(from);
            s.write_all(&b)?;
            let mut answer = [0; 16];
            s.read_exact(&mut answer)?;
            if answer[4..8] != [0; 4] {
                return Err(io::Error::other("the disk server refuses"));
            }
            s.read_exact(to)
        }
    }

    impl Store for Nbd {
        fn size(&self) -> io::Result<u64> {
            Ok(self.size)
        }

        fn read_at(&self, to: &mut [u8], at: u64) -> io::Result<()> {
            self.ask(0, at, to.len(), &[], to)
        }

        fn write_at(&self, from: &[u8], at: u64) -> io::Result<()> {
            self.ask(1, at, from.len(), from, &mut [])
        }

        fn flush(&self) -> io::Result<()> {
            self.ask(3, 0, 0, &[], &mut [])
        }
    }
}

#!/usr/bin/env python3
"""Where do the CPUs wait for each other?  Measures the kernel's locks, by the place that takes them.

    python3 tools/lockstat.py prepare DIR     a copy of the sources in DIR whose kernel keeps count
    ... --mkimage DIR/mkimage ...             run any test with it; every `sync` in the guest prints
                                              and clears the counts on the debug console (port 0xE9)
    python3 tools/lockstat.py show LOG [N]    tables from that log, one for each `sync`
    python3 tools/lockstat.py measure DIR [N] boots that kernel on four CPUs, gives it the loads of
                                              docs/LOCKS.md and prints the same tables and a summary

"Spinning" is a CPU that turns around in a KCell; "asleep" is a task in line for a SleepMutex or
SleepRw, while its CPU is free for others.  Both are added up over all CPUs or tasks.
The kernel in this directory has none of this.  The counting itself costs some time, so compare the
numbers with each other, not with those of the real kernel."""
import collections
import pathlib
import re
import shutil
import signal
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent.parent
PARTS = ("boot", "fs", "kernel", "tools", ".cargo", "Cargo.toml", "Cargo.lock", "mkimage", "rust-toolchain.toml")

STAT = r'''
/// tools/lockstat.py
pub mod stat {
    use super::*;
    use crate::arch::percpu::MAX_CPUS;
    use core::cell::Cell;
    use core::fmt::Write;

    type Place = &'static Location<'static>;
    const PLACES: usize = 1024;

    #[derive(Clone, Copy)]
    struct Line {
        at: Option<Place>,
        taken: u64,
        waited: u64,
        ns: u64,
        /// Who had it the last time.
        holder: Option<Place>,
    }

    #[repr(align(64))]
    struct Local([Cell<Line>; PLACES]);
    // SAFETY: every CPU writes only its own; `dump` may read a line that is half new.
    unsafe impl Sync for Local {}
    static LINES: [Local; MAX_CPUS] = [const {
        Local([const { Cell::new(Line { at: None, taken: 0, waited: 0, ns: 0, holder: None }) }; PLACES])
    }; MAX_CPUS];

    pub fn note(at: Place, wait: Option<(u64, Option<Place>)>) {
        let mine = &LINES[cpu_id()].0;
        let mut i = (at as *const _ as usize / 8) % PLACES;
        let mut line = mine[i].get();
        while line.at.is_some_and(|a| !core::ptr::eq(a, at)) {
            i = (i + 1) % PLACES;
            line = mine[i].get();
        }
        line.at = Some(at);
        line.taken += 1;
        if let Some((ns, holder)) = wait {
            line.waited += 1;
            line.ns += ns;
            line.holder = holder;
        }
        mine[i].set(line);
    }

    struct Raw;
    impl Write for Raw {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            for b in s.bytes() {
                // SAFETY: the debug console.
                unsafe { core::arch::asm!("out dx, al", in("dx") 0xe9u16, in("al") b, options(nostack, nomem)) };
            }
            Ok(())
        }
    }

    pub fn dump() {
        let _ = writeln!(Raw, "LOCKSTAT begin {}", now_ns());
        for (cpu, local) in LINES.iter().enumerate() {
            for cell in &local.0 {
                let line = cell.get();
                if let (Some(at), true) = (line.at, line.taken > 0) {
                    cell.set(Line { taken: 0, waited: 0, ns: 0, ..line });
                    let _ = write!(Raw, "LOCKSTAT {cpu} {} {} {} {at} ", line.taken, line.waited, line.ns);
                    let _ = match line.holder {
                        Some(h) if line.waited > 0 => writeln!(Raw, "{h}"),
                        _ => writeln!(Raw, "-"),
                    };
                }
            }
        }
        let _ = writeln!(Raw, "LOCKSTAT end");
    }
}
'''


def change(path, *edits):
    text = path.read_text()
    for old, new in edits:
        text, n = re.subn(old, new, text, flags=re.M)
        if n != 1:
            sys.exit("lockstat: %s has changed, %d places look like %r" % (path, n, old))
    path.write_text(text)


def prepare(into):
    into.mkdir(parents=True, exist_ok=True)
    for name in PARTS:
        src, dst = HERE / name, into / name
        if src.is_dir():
            shutil.rmtree(dst, ignore_errors=True)
            shutil.copytree(src, dst)
        elif src.exists():
            shutil.copy2(src, dst)
    sync = into / "kernel/src/sync.rs"
    change(
        sync,
        # KCell::with
        (r"^( +)if (self\.owner\.compare_exchange\(0, me, .*\)\.is_err\(\)) \{\n +self\.contend\(me\);\n +\}\n",
         r"\1let mut wait = None;\n\1if \2 {\n\1    let (from, holder) = (now_ns(), self.place());\n"
         r"\1    self.contend(me);\n\1    wait = Some((now_ns() - from, Some(holder)));\n\1}\n\1stat::note(here, wait);\n"),
        # SleepMutex::lock
        (r"^( +)if !self\.grab\(me\) \{\n((?:\1    .*\n)+)\1\}\n",
         r"\1let mut wait = None;\n\1if !self.grab(me) {\n\1    let from = now_ns();\n\2"
         r"\1    wait = Some((now_ns() - from, None));\n\1}\n\1stat::note(Location::caller(), wait);\n"),
        # SleepRw::read and write
        *((r"^( +)(pub fn %s\(&self\) -> .*\n(?: +self\.users\.with.*\n)?)( +)(self\.%s\.wait\(\|\| \{\n)((?:.*\n)*?)(\3\}\);\n)" % names,
           r"\1#[track_caller]\n\1\2\3let (from, mut tries) = (now_ns(), 0);\n\3\4\3    tries += 1;\n\5\6"
           r"\3stat::note(Location::caller(), (tries > 1).then(|| (now_ns() - from, None)));\n")
          for names in (("read", "readers"), ("write", "writers"))),
    )
    sync.write_text(sync.read_text() + STAT)
    # The locks of the file system crate, by who takes them there.
    change(into / "kernel/src/vfs/disk.rs", (r"^( +)(fn lock\(&self\) -> Guard<'_, T> \{)$", r"\1#[track_caller]\n\1\2"))
    for path in (into / "kernel/src/syscall").glob("*.rs"):
        if re.search(r"^ +162 => ", path.read_text(), re.M):
            change(path, (r"^( +)162 => (.*),$", r"\g<1>162 => { crate::sync::stat::dump(); \2 }"))
    print(into / "mkimage")


def tables(log):
    """For each `sync` the seconds since the one before, and what every place did: [taken, waited, ns, holders]."""
    text = pathlib.Path(log).read_bytes().decode("latin-1")
    last = 0
    for now, body in re.findall(r"^LOCKSTAT begin (\d+)\n(.*?)^LOCKSTAT end$", text, re.M | re.S):
        rows = collections.defaultdict(lambda: [0, 0, 0, collections.Counter()])
        for _, taken, waited, ns, at, holder in re.findall(r"^LOCKSTAT (\d+) (\d+) (\d+) (\d+) (\S+) (\S+)$", body, re.M):
            row = rows[at.removeprefix("kernel/src/")]
            for i, v in enumerate((taken, waited, ns)):
                row[i] += int(v)
            if int(waited):
                row[3]["asleep" if holder == "-" else holder.removeprefix("kernel/src/")] += int(waited)
        yield (int(now) - last) / 1e9, rows
        last = int(now)


def totals(rows):
    """Locks taken, seconds of CPUs spinning, seconds of tasks asleep."""
    spin, sleep = (sum(n for _, _, n, held in rows.values() if held and ("asleep" in held) == a) / 1e9 for a in (0, 1))
    return sum(r[0] for r in rows.values()), spin, sleep


def show(name, wall, rows, top):
    print("\n%s: %.2f s; %d locks taken, %.3f s spinning on all CPUs together, %.3f s asleep" % (
        (name, wall) + totals(rows)))
    print("%10s %9s %6s %9s %8s  %-30s %s" % ("taken", "waited", "", "ms", "us each", "by", "while held by"))
    for at, (t, w, n, held) in sorted(rows.items(), key=lambda kv: (-kv[1][2], -kv[1][0]))[:top]:
        print("%10d %9d %5.1f%% %9.1f %8.1f  %-30s %s" % (
            t, w, 100 * w / t, n / 1e6, n / 1e3 / max(w, 1), at, held.most_common(1)[0][0] if w else ""))


def together(count, command):
    return "for i in $(seq %d); do %s & done; wait" % (count, command)


LOADS = (  # name, in the guest
    ("1 byte reads and writes, 4 processes", "sh /verify/scale.sh 4 1 1000000"),
    ("4096 byte reads and writes, 4 processes", "sh /verify/scale.sh 4 4096 700000"),
    ("4 compilers build tcc", together(4, "sh /verify/build.sh /tmp/tcc_stage2 /tmp/out.$i")),
    ("8 compilers build tcc", together(8, "sh /verify/build.sh /tmp/tcc_stage2 /tmp/out.$i")),
    ("fork, execve, pipe, exit, 4 shells", "sh /verify/stress.sh 100 7"),
    ("SQLite WAL, 4 writers and 3 others", "sh /verify/bank.sh 7 120"),
    ("16 MiB into each of 4 files", together(4, "dd if=/dev/zero of=/data/big.$i bs=65536 count=256")),
)
BEFORE = (
    "sh /verify/build.sh /bin/tcc /tmp/tcc_stage2",
    "/bin/sqlite3 -batch /data/bank.db 'PRAGMA journal_mode=WAL;'",
    "sed s/NUMBER/7/ /verify/bank.sql | /bin/sqlite3 -batch -bail /data/bank.db",
)


def measure(mkimage, top):
    sys.path.insert(0, str(HERE))
    sys.dont_write_bytecode = True
    import verify_os_v2 as v2

    signal.signal(signal.SIGTERM, lambda *_: sys.exit("lockstat: stopped"))  # and QEMU with it
    with tempfile.TemporaryDirectory(prefix="ondol-lockstat-") as work:
        os_ = v2.Verifier("lockstat", str(mkimage), work, 1.0)
        os_.build()
        vm = v2.Machine(os_.pristine, work, "lockstat", 1.0)
        try:
            vm.wait_prompt()
            vm.run("/bin/busybox --install -s /bin; mkdir -p /data; cd /tmp")
            for command in BEFORE + tuple(c for _, load in LOADS for c in ("sync", load, "sync")):
                out, status = vm.run("{ %s; } > /tmp/out 2>&1" % command, 300)
                if status:
                    sys.exit("lockstat: %s: exit status %d\n%s" % (command, status, vm.run("tail /tmp/out")[0]))
        finally:
            vm.proc.kill()
        parts = list(tables(vm.debugcon))[1::2]
        for (name, _), (wall, rows) in zip(LOADS, parts):
            show(name, wall, rows, top)
        print("\n%-42s %6s %10s %7s %7s  %s" % ("of four CPUs' time", "s", "locks", "spin", "asleep", "most waited for"))
        for (name, _), (wall, rows) in zip(LOADS, parts):
            taken, spin, sleep = totals(rows)
            at, row = max(rows.items(), key=lambda kv: kv[1][2])
            share = 100 / (4 * wall)
            print("%-42s %6.2f %10d %6.2f%% %6.2f%%  %s %.2f%%" % (
                name, wall, taken, spin * share, sleep * share, at, row[2] / 1e9 * share))


if __name__ == "__main__":
    what, args = sys.argv[1:2], sys.argv[2:]
    top = int(args[1]) if len(args) == 2 else 12
    if what == ["prepare"] and len(args) == 1:
        prepare(pathlib.Path(args[0]).resolve())
    elif what == ["show"] and len(args) in (1, 2):
        for number, (wall, rows) in enumerate(tables(args[0])):
            show("#%d" % number, wall, rows, top)
    elif what == ["measure"] and len(args) in (1, 2):
        measure(pathlib.Path(args[0]).resolve() / "mkimage", top)
    else:
        sys.exit(__doc__)

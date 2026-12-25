#!/usr/bin/env python3
"""Black-box verifier for Ondol v4: memory pressure, isolation, updates that cannot brick the machine.

    python3 verify_os_v4.py                   the real thing; last line is PASS or FAIL
    python3 verify_os_v4.py --gates G13       while developing; never prints PASS
    python3 verify_os_v4.py --seed HEX        repeat a run exactly; never prints PASS

Gates:
    G13    64 MiB of memory and a swap disk: a large process that forks, SQLite, tcc, Python, write()
           from buffers that are swapped out and shared mappings need three times the memory at the
           same moment; then a process takes everything while a thread of it is stuck in a slow disk
    G14    SMEP, SMAP and RFLAGS.AC while the machine is stopped again and again; system calls whose
           arguments another processor keeps changing; forged signal frames; what only root may do;
           two containers on one base layer, the ways out of them, and floods of kernel objects
    G15    signed packages for the other slot: a good one, damaged ones, power cuts while one is being
           written, kernels that hang or crash, a migration that destroys its data, a signed old one

It builds on the locked verifiers of v1, v2 and v3.  Everything expected is computed on the host from a
random seed.  docs/CONTRACT_V4.md says what the verifier and the system rely on.

Exit status: 0 PASS, 1 FAIL, 2 usage, 3 partial run (--gates / --seed) went well.
"""
import argparse
import atexit
import collections
import datetime
import hashlib
import json
import os
import random
import re
import secrets
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import nbd_adversary  # noqa: E402  (this and the next three are locked)
import verify_os as v1  # noqa: E402
import verify_os_v2 as v2  # noqa: E402
import verify_os_v3 as v3  # noqa: E402
from verify_os import Failure, log, read_file, sha256  # noqa: E402
from verify_os_v3 import MIB, T_CMD, T_HEAVY, assets  # noqa: E402

IMAGE_MIB, SWAP_MIB, SLOW_MIB = 512, 256, 64
STATIC = ("targets/busybox", "targets/sqlite3")
ATTACKS = ("targets_v4/bin/mem", "targets_v4/bin/race", "targets_v4/bin/jail")
GUEST = ("pywork.py", "pressure.sh", "compile.sh", "neighbour.sh", "inside.sh", "look.sh", "base.sh", "together.sh")

SMALL = 64                      # MiB of the machine of G13
WORKING_SET = 180 * 1024        # kB held at one moment
MIN_SWAPPED = 40 * MIB          # that the swap disk itself must have seen, in each direction
POOL = 2 * MIB
WATERMARKS = (("high", 20), ("low", 14), ("min", 8))    # per cent of MemTotal
REAP_SECONDS = 5
LEAK = 8 * 1024                 # kB that may be missing after everything is over
SLOW_DISK = 48 << 10            # bytes per second

SMEP, SMAP, AC = 1 << 20, 1 << 21, 1 << 18
SAMPLES = 1500                  # moments at which all four processors are looked at
UACCESS_MAX = 64 << 10          # bytes of code in which the kernel may have AC set
ENTRY = 64                      # bytes of an interrupt handler in which it may not be cleared yet
STACK = 64 << 10                # below a stack pointer of the kernel comes a page that is not there
FLIPS, CALLS = 1_000_000, 2000
KASLR_BOOTS = 4
JAIL_MAX = 24 * MIB
JAIL_SLACK = 12 * 1024          # kB that a container may cost beyond its limit, seen from outside
JAIL_LAST = 128 << 10           # bytes: Linux lets a process that is being killed finish with a few pages more
FLOODS = {  # kind: (how many are tried, are all of them possible within the limit?)
    # A cache can give way.  Of the files on the disk it depends on how fast that is: what has not been
    # written yet cannot be forgotten.  Linux gets to the end most of the time.
    "tmpfs": (300_000, False), "names": (100_000, True), "files": (20_000, None), "tables": (20_000, False),
    "sockets": (2000, False), "pipes": (2000, False), "anon": (16384, False),
}
UID = 1000

SYSTEM_MIB, SLOT_MIB, DATA_MIB = 16, 160, 96
RECORDS, TRUST = (0, 64 << 10), 128 << 10       # in the first partition
T_BOOT_AB, T_FLOOD = 180, 600


# --------------------------------------------------------------------------
# What targets_v4/guest/mem.c must find in its memory in the end


M64 = (1 << 64) - 1


def mix(x):
    x = (x ^ x >> 30) * 0xbf58476d1ce4e5b9 & M64
    x = (x ^ x >> 27) * 0x94d049bb133111eb & M64
    return x ^ x >> 31


def digest(seed, pages, generation):
    """generation(page) is the last one that was written there."""
    d = 0
    for page in range(pages):
        word = mix((seed + page * 0x9e3779b97f4a7c15 + generation(page) * 0xd1b54a32d192ed03) & M64)
        d = (d * 31 + word + 511 * 0x100000001b3) & M64
    return "%016x" % d


def cow_generation(side, rounds):
    def last(page):
        for r in range(rounds - 1, -1, -1):
            if (page + r + side) % 3 == 0:
                return (r + 1) * 2 + side
        return 0
    return last


WAL_SQL = """\
PRAGMA journal_mode=WAL;
PRAGMA cache_size=-8000;
PRAGMA wal_autocheckpoint=200;
CREATE TABLE big(id INTEGER PRIMARY KEY, grp INT, val INT, pad TEXT);
WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i<17999)
  INSERT INTO big SELECT i, i%97, (i*7919+SEED)%1000003, printf('%0400d', i*31+SEED%1000) FROM c;
CREATE INDEX grp ON big(grp);
SELECT count(*), sum(val), sum(length(pad)) FROM big;
.shell touch /data/meet/sqlite; while [ ! -e /data/meet/go ]; do sleep 1; done
""" + "".join("""\
BEGIN;
UPDATE big SET val=(val*31+%d)%%1000003 WHERE grp%%5=%d;
INSERT INTO big SELECT id+18000*%d, grp, val, substr(pad,1,100) FROM big WHERE id<18000 AND grp=%d;
COMMIT;
SELECT %d, count(*), sum(val), sum(length(pad)), max(id) FROM big;
SELECT grp, count(*), sum(val) FROM big WHERE grp IN (3,%d) GROUP BY grp;
""" % (r, r % 5, r + 1, r, r, r + 10) for r in range(6)) + """\
PRAGMA integrity_check;
"""

RIGHTS = """\
read a file of root's, mode 0600: EACCES
write a file of root's, mode 0644: EACCES
truncate it: EACCES
remove it from root's directory: EACCES
rename it: EACCES
make a file there: EACCES
make a directory there: EACCES
look into a directory of mode 0700: EACCES
a file behind it: EACCES
remove somebody's file from a sticky directory: EPERM
give a file away: EPERM
chmod a file of root's: EPERM
set its times: EPERM
signal a process of root's: EPERM
signal init: EPERM
trace it: EPERM
read its environment: EACCES
read its memory: EACCES
setuid(0): EPERM
setgid(0): EPERM
setresuid(-1, 0, -1): EPERM
setgroups: EPERM
mount: EPERM
umount: EPERM
swapon: EPERM
reboot: EPERM
sethostname: EPERM
settimeofday: EPERM
chroot: EPERM
unshare(CLONE_NEWNS): EPERM
unshare(CLONE_NEWPID): EPERM
unshare(CLONE_NEWNET): EPERM
unshare(CLONE_NEWUTS): EPERM
raise a hard limit: EPERM
nice(-5): EACCES
the raw disk: EACCES
the counters of reclaim: EACCES
where the kernel is: EACCES
a port below 1024: EACCES
our own file: ok
"""
FORGED = "".join("frame %d: harmless\n" % i for i in range(12)) + "".join(
    "45 system calls refuse a pointer to %s\n" % x for x in (
        "the kernel", "the first address of the kernel's half", "no address at all", "a page without rights"))


# --------------------------------------------------------------------------


class Machine(v3.Machine):
    """The machine of v3 with as much memory and as many more disks as a gate wants."""

    def __init__(self, image, workdir, name, scale, memory, disks=()):
        self.memory, self.disks = memory, disks
        super().__init__(image, workdir, name, scale)

    def adapter(machine, base):
        class WithDisks(super().adapter(base)):
            def Popen(self, argv, **kw):
                argv = list(argv)
                for i, path in enumerate(machine.disks, 1):
                    argv += ["-drive", "file=%s,if=none,id=hd%d,format=raw,cache=writeback" % (path, i),
                             "-device", "virtio-blk-pci,drive=hd%d,id=disk%d" % (i, i)]
                return super().Popen(argv, **kw)
        return WithDisks

    def disk_bytes(self, number):
        """(read, written) by the guest since the start, as QEMU counts it."""
        for d in self.qmp.command("query-blockstats") or []:
            if d.get("device") == "hd%d" % number:
                return d["stats"]["rd_bytes"], d["stats"]["wr_bytes"]
        return 0, 0

    def throttle(self, number, rate):
        """So many bytes per second for writes to that disk; 0 for no limit."""
        self.qmp.command("block_set_io_throttle", id="/machine/peripheral/disk%d/virtio-backend" % number,
                         bps=0, bps_rd=0, bps_wr=rate, iops=0, iops_rd=0, iops_wr=0)

    # -- all processors at one moment ------------------------------------

    def stopped(self, look):
        """Stop the machine, look, let it go on."""
        self.qmp.command("stop")
        try:
            return look()
        finally:
            self.qmp.command("cont")

    def state(self):
        """By processor: RIP, RSP, RFL, CR3, CR4, CPL, HLT, IDT."""
        out = {}
        for number, text in re.findall(r"^CPU#(\d+)\s*\n(.*?)(?=^CPU#|\Z)", self.monitor("info registers -a"), re.M | re.S):
            regs = {}
            for name in ("RIP", "RSP", "RFL", "CR3", "CR4", "CPL", "HLT"):
                m = re.search(r"\b%s\s*=\s*([0-9a-f]+)" % name, text)
                regs[name] = int(m[1], 16) if m else 0
            m = re.search(r"\bIDT\s*=\s*([0-9a-f]+)\s+([0-9a-f]+)", text)
            regs["IDT"] = (int(m[1], 16), int(m[2], 16)) if m else (0, 0)
            out[int(number)] = regs
        return out

    def words(self, address, count):
        text = self.monitor("x /%dgx 0x%x" % (count, address))
        return [int(w, 16) for line in text.splitlines() for w in re.findall(r"0x([0-9a-f]+)", line.partition(":")[2])]

    def handlers(self):
        """Where the interrupt gates lead."""
        def look():
            base, limit = self.state()[0]["IDT"]
            w = self.words(base, (limit + 1) // 8)
            return sorted({w[i] & 0xffff | w[i] >> 32 & 0xffff0000 | (w[i + 1] & 0xffffffff) << 32
                           for i in range(0, len(w) - 1, 2) if w[i] >> 47 & 1})
        return self.stopped(look)

    def mapped(self, cpu, address):
        self.monitor("cpu %d" % cpu)
        return "Unmapped" not in self.monitor("gva2gpa 0x%x" % address)


# --------------------------------------------------------------------------
# G15 from the host: packages, BOOT_META, the launcher.  Written from the contract, not from a tool.


def crc32c(data):
    c = 0xffffffff
    for b in data:
        c ^= b
        for _ in range(8):
            c = c >> 1 ^ 0x82f63b78 if c & 1 else c >> 1
    return c ^ 0xffffffff


Meta = collections.namedtuple("Meta", "seq active pending tries epoch pending_epoch security")


class Device:
    """An A/B disk as it is now."""

    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            mbr = f.read(512)
            self.parts = [tuple(512 * n for n in struct.unpack_from("<II", mbr, 446 + 16 * i + 8)) for i in range(4)]
            self.records = []
            for at in RECORDS:
                f.seek(self.parts[0][0] + at)
                self.records.append(self.unpack(f.read(4096)))
        good = [r for r in self.records if r]
        if mbr[510:] != b"\x55\xaa" or not good:
            raise Failure("%s: no BOOT_META" % path)
        self.now = max(good, key=lambda m: m.seq)

    @staticmethod
    def unpack(b):
        if b[:8] != b"ONDOLBM1" or struct.unpack_from("<I", b, 252)[0] != crc32c(b[:252]):
            return None
        seq, active, pending, tries, epoch, pending_epoch, security = struct.unpack_from("<QBBB5xQQQ", b, 8)
        return Meta(seq, active, None if pending == 0xff else pending, tries, epoch, pending_epoch, security)

    def write(self, m):
        b = struct.pack("<8sQBBB5xQQQ", b"ONDOLBM1", m.seq, m.active, 0xff if m.pending is None else m.pending, m.tries, m.epoch, m.pending_epoch,
                        m.security).ljust(252, b"\0")
        with open(self.path, "r+b") as f:
            f.seek(self.parts[0][0] + RECORDS[1 - self.records.index(self.now)])
            f.write((b + struct.pack("<I", crc32c(b))).ljust(4096, b"\0"))

    def region(self, number):
        with open(self.path, "rb") as f:
            f.seek(self.parts[number][0])
            return f.read(self.parts[number][1])

    def trust(self):
        b = self.region(0)[TRUST:TRUST + 36]
        return b[:32] if struct.unpack_from("<I", b, 32)[0] == crc32c(b[:32]) else None


def package_problem(blob, version, epoch, public, folder, files):
    """What is wrong with a package, or None."""
    head = blob[:4096]
    if head[:8] != b"ONDOLPK1" or struct.unpack_from("<Q", head, 8)[0] != epoch or head[16:48] != version.encode().ljust(32, b"\0"):
        return "magic, security epoch or version"
    at = 4096
    for what, offset in (("kernel", 48), ("system", 88)):
        size, digest_ = struct.unpack_from("<Q32s", head, offset)
        if hashlib.sha256(blob[at:at + size]).digest() != digest_ or not size:
            return "hash of the " + what
        if what == "kernel" and blob[at:at + 5] != b"\x7fELF\x02":
            return "the kernel is no ELF64"
        at += -(-size // 4096) * 4096
    if at != len(blob) or head[128:4032].strip(b"\0"):
        return "%d bytes instead of %d" % (len(blob), at)
    paths = [os.path.join(folder, n) for n in ("message", "message.sig")]
    for path, data in zip(paths, (b"ondol package v1\n" + head[:4032], head[4032:])):
        with open(path, "wb") as f:
            f.write(data)
    r = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", public, "-in", paths[0], "-sigfile", paths[1]],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if r.returncode:
        return "signature: %s" % r.stdout[:200].decode("latin-1").strip()
    lost = [n for n, b in files.items() if b.strip(b"\0") and not all(b[i:i + 4096] in blob for i in range(0, min(len(b), 40960), 4096))]
    return "not in it: %s" % lost if lost else None


LOAD = 0x100000


def tiny_kernel(code):
    """An ELF that QEMU starts by its PVH note: 32-bit code at 1 MiB."""
    note = struct.pack("<III4sQ", 4, 8, 18, b"Xen\0", LOAD)
    start = 64 + 2 * 56
    head = b"\x7fELF\x02\x01\x01".ljust(16, b"\0") + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, LOAD, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 7, 4096, LOAD, LOAD, 4096, 8192, 4096)
    notes = struct.pack("<IIQQQQQQ", 4, 4, start, 0, 0, len(note), len(note), 4)
    return (head + load + notes + note).ljust(4096, b"\0") + code.ljust(4096, b"\0")


def alive(pid):
    try:
        with open("/proc/%d/stat" % pid) as f:
            return f.read().rpartition(")")[2].split()[0] not in "ZX"
    except OSError:
        return False


class Launched(v1.Machine):
    """`ondol-boot run`: one console, however often the machine behind it is started again."""

    def __init__(self, tool, disk, workdir, name, scale, attach, watchdog):
        self.name, self.scale = name, scale
        self.serial_path = os.path.join(workdir, name + ".serial.log")
        self.qemu_log = self.debugcon = os.path.join(workdir, name + ".debugcon.log")
        self.events_path = os.path.join(workdir, name + ".events.log")
        self.sockdir = tempfile.mkdtemp(prefix="ondol-")
        argv = [tool, "run", "--smp", str(v2.CPUS), "--memory", "256", "--debug-log", self.debugcon]
        for a in attach:
            argv += ["--attach", a]
        if watchdog:
            argv += ["--watchdog", str(watchdog)]
        self.started = time.monotonic()
        self.proc = subprocess.Popen(argv + [disk], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
                                     start_new_session=True)
        v1.Machine.alive_machines.add(self)
        self.buf, self.cond, self.eof, self.cry = bytearray(), threading.Condition(), False, None
        self.kill_when = self.killed_at = None
        self.events, self.times, self.noise = [], [], []
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        threading.Thread(target=self._listen, daemon=True).start()

    def _listen(self):
        with open(self.events_path, "wb") as copy:
            for line in self.proc.stderr:
                copy.write(line)
                copy.flush()
                try:
                    event = json.loads(line)
                    event["event"]
                except (ValueError, KeyError, TypeError):
                    event = None
                with self.cond:
                    if event:
                        self.events.append(event)
                        self.times.append(time.monotonic())
                    else:
                        self.noise.append(line.decode("latin-1"))
                    self.cond.notify_all()

    def triple_faulted(self):
        return False                    # the launcher says so

    def event(self, kind, since, timeout=120):
        """(number, event) of the first one of that kind from number `since` on."""
        since = max(since, 0)

        def look():
            return next(((i, e) for i, e in enumerate(self.events) if i >= since and e["event"] == kind), None)
        deadline = time.monotonic() + timeout * self.scale
        with self.cond:
            while not (found := look()) and time.monotonic() < deadline and not (self.eof and self.proc.poll() is not None):
                self.cond.wait(0.5)
        time.sleep(0.05)
        found = found or look()
        if not found:
            self._complain("the launcher did not report `%s`: %s %s" % (kind, self.events[since:], "".join(self.noise)[-500:]))
        return found

    def wait_for(self, pattern, start, timeout=T_HEAVY):
        regex = re.compile(pattern)
        return self._wait(lambda: regex.search(self.buf, start), timeout, repr(pattern))

    def destroy(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        # Whatever virtual machine it had, goes with it.
        for e in self.events:
            if e["event"] == "start" and alive(e["pid"]):
                try:
                    if b"qemu" in read_file("/proc/%d/cmdline" % e["pid"]):
                        os.kill(e["pid"], signal.SIGKILL)
                except (OSError, ProcessLookupError):
                    pass
        for _ in range(100):
            if not any(e["event"] == "start" and alive(e["pid"]) for e in self.events):
                break
            time.sleep(0.05)
        self._gone()


def check_locks():
    """The four lock files must match, and together cover this file and everything it relies on."""
    old, new = v3.check_locks()
    old = {**old, **new}
    path = os.path.join(HERE, "LOCKFILE_V4.sha256")
    if not os.path.exists(path):
        raise Failure("LOCKFILE_V4.sha256 is missing")
    new = {}
    for line in read_file(path).decode().splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if not m:
            raise Failure("LOCKFILE_V4.sha256: cannot read line %r" % line)
        name = os.path.normpath(m[2])
        new[name] = m[1]
        full = os.path.join(HERE, name)
        if not os.path.isfile(full) or sha256(read_file(full)) != m[1]:
            raise Failure("%s does not match LOCKFILE_V4.sha256" % name)
    needed = [os.path.basename(os.path.abspath(__file__)), *ATTACKS]
    needed += ["targets_v4/guest/" + n for n in GUEST] + ["targets_v4/guest/%s.c" % os.path.basename(a) for a in ATTACKS]
    for name in needed:
        if name not in new:
            raise Failure("LOCKFILE_V4.sha256 does not cover %s" % name)
    return old, new


def python_files():
    """Python and the libraries it needs, without its tests, as v3 puts them into the image."""
    files, links = {}, {}
    for package in assets.closure("python3"):
        files.update(("/" + n, b) for n, b in package.files.items() if n[0] != "." and assets.wanted(n))
        links.update(("/" + n, os.path.normpath(os.path.join("/", os.path.dirname(n), t))) for n, t in package.links.items()
                     if ".so" in n or "/" + n in assets.PROGRAMS)
    for name, target in links.items():
        while target in links:
            target = links[target]
        if target in files:
            files[name] = files[target]
    return files


class Verifier(v3.Verifier):
    """check(), same(), switch_off(), build() and the order of gates are those of v1, v2 and v3."""

    GATES = ("G13", "G14", "G15")

    def __init__(self, seed, mkimage, workdir, scale, launcher):
        self.seed = seed
        self.rng = random.Random("ondol4-files-" + seed)
        self.late = random.Random("ondol4-late-" + seed)
        self.mkimage, self.plain_mkimage, self.workdir, self.scale, self.launcher = mkimage, mkimage, workdir, scale, launcher
        self.pristine = os.path.join(workdir, "pristine.img")
        self.image = os.path.join(workdir, "disk.img")
        self.vm = self.disk = self.gate = self.net = None
        self.boots = 0
        self.installed = False
        self.failed = collections.defaultdict(list)
        self.passed = collections.Counter()
        self.tcc = v2.tcc_build()
        self.blobs = {"/bin/" + os.path.basename(t): read_file(os.path.join(HERE, t)) for t in STATIC + ATTACKS}
        self.blobs.update((guest, read_file(os.path.join(v2.TCC, src))) for guest, src in self.tcc["guest_files"].items())
        self.blobs.update(python_files())
        self.number = self.rng.randrange(1 << 40)
        texts = {n: read_file(os.path.join(HERE, "targets_v4/guest", n)) for n in GUEST}
        self.build_info = self.tcc
        texts["build.sh"] = self.build_script().encode()
        texts["wal.sql"] = WAL_SQL.replace("SEED", str(self.number % 1000003)).encode()
        self.blobs.update(("/verify/" + n, t) for n, t in texts.items())
        # The lower layer of the containers.
        self.base = {"/etc/data/%d" % i: self.rng.randbytes(self.rng.randrange(20, 200)).hex().encode() + b"\n" for i in range(1, 7)}
        self.base.update(("/lib/old/%d" % i, b"old %d\n" % i) for i in range(5))
        self.base.update(("/usr/many/%03d" % i, self.rng.randbytes(self.rng.randrange(1, 9000))) for i in range(150))
        self.base["/etc/inside.sh"], self.base["/etc/look.sh"] = texts["inside.sh"], texts["look.sh"]
        self.base["/bin/jail"], self.base["/bin/busybox"] = self.blobs["/bin/jail"], self.blobs["/bin/busybox"]
        self.blobs.update(("/data/base" + n, b) for n, b in self.base.items())
        self.note = secrets.token_hex(16)
        self.blobs["/data/note"] = self.note.encode() + b"\n"
        self.blobs["/verify/sums"] = "".join("%s  %s\n" % (sha256(b), p) for p, b in sorted(self.blobs.items())).encode()

    # -- machines and disks ----------------------------------------------

    def build(self):
        saved = v3.IMAGE_MIB, v3.STATIC, v2.elf_problem
        v3.IMAGE_MIB, v3.STATIC = IMAGE_MIB, STATIC + ATTACKS
        # What v3 looks for in its own image at the end is not in this one.
        paths, needed = v3.needed_libraries, dict(self.blobs)
        self.blobs.update((p, self.blobs["/usr/bin/python3"]) for p in ("/usr/bin/git", "/usr/bin/redis-server", "/usr/bin/curl")
                          if p not in self.blobs)
        try:
            super().build()
        finally:
            v3.IMAGE_MIB, v3.STATIC, v2.elf_problem = saved
            v3.needed_libraries, self.blobs = paths, needed

    def need_machine(self):
        """Every gate starts from the fresh image."""
        if self.gate == "G15":
            return
        self.fresh_disk()
        self.boot()

    def boot(self):
        self.boots += 1
        disks = (self.swap, self.slow) if self.gate == "G13" and self.make_disks() else ()
        self.vm = vm = Machine(self.image, self.workdir, "boot%d" % self.boots, self.scale,
                               "%dM" % SMALL if self.gate == "G13" else "256M", disks)
        vm.wait_prompt()
        n = self.late.randrange(10**6)
        out, status = vm.run("echo $((%d * 3))" % n)
        if (out, status) != ("%d\n" % (n * 3), 0):
            raise Failure("the shell does not answer correctly: %r" % out)
        threads = vm.threads()
        self.check(sorted(threads) == list(range(v2.CPUS)) and len(set(threads.values())) == v2.CPUS, "boot %d" % self.boots,
                   "QEMU pid %d, %s, %s, %d CPUs on host threads of their own, shell after %.1f s" % (
                       vm.proc.pid, v2.accelerator(), vm.memory, len(threads), time.monotonic() - vm.started))
        if not self.installed:
            self.installed = True
            vm.run("/bin/busybox --install -s /bin")
            vm.run("[ -e /etc/passwd ] || echo root:x:0:0:root:/root:/bin/sh > /etc/passwd; "
                   "[ -e /etc/group ] || echo root:x:0: > /etc/group; mkdir -p /root /tmp /var /mnt; chmod 1777 /tmp")
        out, status = vm.run("export PATH=/usr/bin:/bin:/sbin LANG=C.UTF-8 HOME=/root; cd /data; ifconfig lo 127.0.0.1 up")
        self.check((out, status) == ("", 0), "the loopback interface goes up", repr(out) if out else "")

    def make_disks(self):
        self.swap, self.slow = os.path.join(self.workdir, "swap.img"), os.path.join(self.workdir, "slow.img")
        if not os.path.exists(self.swap):
            with open(self.swap, "wb") as f:
                f.truncate(SWAP_MIB * MIB)
            r = subprocess.run([self.plain_mkimage, "--data", self.slow, str(SLOW_MIB)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if r.returncode or os.path.getsize(self.slow) != SLOW_MIB * MIB:
                raise Failure("mkimage --data: %s" % r.stdout[-500:].decode("latin-1"))
        return True

    # -- G13 -------------------------------------------------------------

    def meter(self):
        out, _ = self.vm.run("mem meter")
        m = {k: int(v) for k, v in re.findall(r"^(\w+) (-?\d+)$", out, re.M)}
        if len(m) != 9 or min(m.values()) < 0:
            raise Failure("cannot measure the memory: %r" % out)
        m["used"] = m["MemTotal"] - m["MemAvailable"] + m["SwapTotal"] - m["SwapFree"]
        return m

    def reclaim(self):
        out, _ = self.vm.run("cat /proc/ondol/reclaim")
        got = {k: int(v) for k, v in re.findall(r"^(\w+) (\d+)$", out, re.M)}
        want = {"entered", "allocs", "irq_allocs", "pool_bytes", "pool_requests", "wmark_high", "wmark_low", "wmark_min"}
        if not want <= set(got):
            raise Failure("/proc/ondol/reclaim: %r" % out[:300])
        return got

    def g13(self):
        vm, late = self.vm, self.late
        out, status = vm.run("mkswap /dev/vdb > /dev/null && swapon /dev/vdb && tail -n +2 /proc/swaps | xargs")
        self.check(status == 0 and re.fullmatch(r"/dev/vdb partition 262\d\d\d 0 -?\d+\n", out), "swapon of a disk of 256 MiB", out.strip())
        idle = self.meter()
        self.check(idle["MemTotal"] <= SMALL * 1024 and SWAP_MIB * 1023 <= idle["SwapTotal"] <= SWAP_MIB * 1024, "the machine is small",
                   "MemTotal %d kB, SwapTotal %d kB, %d kB in use" % (idle["MemTotal"], idle["SwapTotal"], idle["used"]))
        r = self.reclaim()
        self.check(r["pool_bytes"] >= POOL and r["pool_requests"] >= 1, "memory and disk requests are set aside for swapping",
                   "%d bytes, %d requests" % (r["pool_bytes"], r["pool_requests"]))
        marks = {name: 100 * r["wmark_" + name] * 4 / idle["MemTotal"] for name, _ in WATERMARKS}
        self.check(all(abs(marks[n] - want) <= 1 for n, want in WATERMARKS), "watermarks of 20, 14 and 8 %",
                   ", ".join("%s %.1f %%" % (n, marks[n]) for n, _ in WATERMARKS))
        self.probe("the counter counts")
        before = self.reclaim()
        self.pressure(idle)
        self.after_pressure(before, idle)
        self.runaway()
        after = self.reclaim()
        self.check(after["allocs"] == before["allocs"] and after["entered"] > before["entered"],
                   "not one GlobalAlloc call while memory was reclaimed, to the end",
                   "%d calls in %d turns; %d by interrupts" % (after["allocs"] - before["allocs"], after["entered"] - before["entered"],
                                                               after["irq_allocs"] - before["irq_allocs"]))
        self.probe("the counter still counts")
        out, status = vm.run("swapoff /dev/vdb; echo $?; tail -n +2 /proc/swaps | wc -l", T_HEAVY)
        self.check(out == "0\n0\n", "swapoff brings everything back", repr(out) if out != "0\n0\n" else "")
        end = self.meter()
        self.check(end["used"] - idle["used"] < LEAK, "no memory is lost", "in use: %d kB, before %d kB" % (end["used"], idle["used"]))
        self.no_complaints()
        self.switch_off()
        self.boot()
        self.left_on_disk("after a cold boot")
        self.files_intact("at the end")
        self.switch_off()

    def probe(self, what):
        one = self.reclaim()
        out, status = self.vm.run("echo probe > /proc/ondol/reclaim")
        two = self.reclaim()
        self.check(status == 0 and two["allocs"] == one["allocs"] + 1, what + ": one deliberate allocation",
                   "%d, then %d" % (one["allocs"], two["allocs"]))

    def pressure(self, idle):
        """Six programs, held together by files in /data/meet."""
        vm, seed = self.vm, self.late.randrange(1 << 30)
        self.pressure_seed = seed
        seen = {}

        def watch(done):
            start = len(vm.buf)
            while not done():
                if "disk" not in seen and b"@@together" in vm.buf[start - 200:]:
                    seen["disk"] = vm.disk_bytes(1)
                time.sleep(0.05)
        first, started = vm.disk_bytes(1), time.monotonic()
        out, status = vm.run("sh /verify/pressure.sh /data/meet %d" % seed, T_HEAVY, watch)
        took = time.monotonic() - started
        if not self.check(status == 0 and out.endswith("all done\n") and "@@together" in out, "six programs at the same time",
                          "%.0f s" % took if status == 0 else out[-600:]):
            text, _ = vm.run("tail -n 5 /data/out.*; dmesg | tail -n 20")
            raise Failure("the programs did not get to the end:\n" + text[-3000:])
        m = {k: int(v) for k, v in re.findall(r"^(\w+) (-?\d+)$", out, re.M)}
        held = m["MemTotal"] - m["MemAvailable"] + m["SwapTotal"] - m["SwapFree"] - idle["used"]
        self.check(held >= WORKING_SET, "they hold three times the memory of the machine at one moment",
                   "%d kB, %d of them on the swap disk" % (held, m["SwapTotal"] - m["SwapFree"]))
        end = vm.disk_bytes(1)
        out_, in_ = end[1] - first[1], end[0] - first[0]
        self.check(out_ >= WORKING_SET * 1024 - SMALL * MIB and in_ >= MIN_SWAPPED, "the swap disk was used, QEMU says",
                   "%d MiB written, %d MiB read" % (out_ // MIB, in_ // MIB))
        now = self.meter()
        self.check((now["pswpout"] - idle["pswpout"]) * 4096 >= MIN_SWAPPED and (now["pswpin"] - idle["pswpin"]) * 4096 >= MIN_SWAPPED,
                   "pages went out and came in", "pswpout %d, pswpin %d" % (now["pswpout"] - idle["pswpout"], now["pswpin"] - idle["pswpin"]))
        self.check(now["pgsteal_kswapd"] > idle["pgsteal_kswapd"], "kswapd works ahead", "%d pages" % (now["pgsteal_kswapd"] - idle["pgsteal_kswapd"]))
        self.check(now["oom_kill"] == idle["oom_kill"], "nobody had to be killed for it")

    def after_pressure(self, before, idle):
        vm, seed = self.vm, self.pressure_seed
        now = self.reclaim()
        self.check(now["entered"] - before["entered"] >= 100 and now["allocs"] == before["allocs"], "not one GlobalAlloc call while memory was reclaimed",
                   "%d calls in %d turns" % (now["allocs"] - before["allocs"], now["entered"] - before["entered"]))
        cow = {side: digest(seed, 60 << 8, cow_generation(n, 3)) for n, side in enumerate(("parent", "child"))}
        self.same(vm.run("sort -r /data/out.cow")[0], "".join("cow: %s %s\n" % x for x in sorted(cow.items(), reverse=True)),
                  "parent and child each find their own copy of 60 MiB")
        self.big = digest(seed, 48 << 8, lambda _: 0)
        out, _ = vm.run("cat /data/out.swapwrite")
        self.same(out, "swapwrite: %s write swapped read swapped\n" % self.big, "write() from and read() into 48 MiB that were swapped out")
        self.shared = digest(seed, 12 << 8, lambda _: 3)
        self.same(vm.run("cat /data/out.shared")[0], "shared: %s\n" % self.shared, "a shared mapping, changed three times")
        self.same(vm.run("cat /data/out.tcc")[0], self.tcc["host_stage2_sha256"] + "  -\n", "tcc compiled itself, always to the same bits")
        with tempfile.TemporaryDirectory(prefix="ondol-") as tmp:
            open(tmp + "/go", "w").close()
            want = subprocess.run([sys.executable, "-I", os.path.join(HERE, "targets_v4/guest/pywork.py"), tmp, "40", str(seed), "3"],
                                  stdout=subprocess.PIPE, text=True).stdout
            shutil.copy(os.path.join(HERE, "targets/sqlite3"), tmp + "/sqlite3")
            os.chmod(tmp + "/sqlite3", 0o755)
            sql = re.sub(r"(?m)^\.shell.*\n", "", self.blobs["/verify/wal.sql"].decode())
            answer = subprocess.run([tmp + "/sqlite3", "-batch", "-bail", "-list", tmp + "/wal.db"], input=sql, stdout=subprocess.PIPE, text=True).stdout
        self.same(vm.run("cat /data/out.python")[0], want, "Python finds all its objects")
        self.same(vm.run("cat /data/out.sqlite")[0], answer, "SQLite in WAL mode says what it says on the host")
        self.left_on_disk("now")

    def left_on_disk(self, when):
        out, _ = self.vm.run("mem check /data/big 48 %d 0; mem check /data/shared 12 %d 3" % (self.pressure_seed, self.pressure_seed), T_HEAVY)
        self.same(out, "check: %s\ncheck: %s\n" % (self.big, self.shared), "the files they wrote, " + when)
        out, _ = self.vm.run("for d in wal ledger; do [ -e /data/$d.db ] && sqlite3 -batch -list /data/$d.db 'PRAGMA integrity_check'; done", T_HEAVY)
        self.check(out in ("ok\n", "ok\nok\n"), "integrity_check of the databases, " + when, out.strip().replace("\n", " ")[:300])

    def runaway(self):
        """A process takes all memory while one of its threads holds the locks of a file on a slow disk."""
        vm = self.vm
        out, status = vm.run("mkdir -p /mnt/slow && mount /dev/vdc1 /mnt/slow && echo mounted")
        self.check((out, status) == ("mounted\n", 0), "the second disk is mounted", out.strip() if status else "")
        vm.run("dmesg -c > /dev/null")
        before = self.meter()
        number = self.late.randrange(10**6)
        vm.run("sh /verify/neighbour.sh %d > /dev/null 2>&1 & sleep 1; mem watch 600 > /data/out.watch 2>&1 & sleep 1" % number)
        first, _ = vm.run("grep -c @ /data/ledger.acks")
        vm.throttle(2, SLOW_DISK)
        out, status = vm.run("mem hog /mnt/slow/file 4096 & victim=$!; while ! grep -q -E 'back|BAD' /data/out.watch; do sleep 1; done; cat /data/out.watch", T_HEAVY)
        vm.throttle(2, 0)
        m = re.search(r"^watch: lowest (\d+) kB, half of it back after ([\d.]+) s, then the victim had (\d+) threads (\w*)$", out, re.M)
        self.check(m and float(m[2]) <= REAP_SECONDS, "the memory of the victim is back within %d s" % REAP_SECONDS,
                   out.strip().replace("\n", "; ")[-300:])
        self.check(m and int(m[3]) >= 1, "although a thread of it still sits in the disk", "%s threads, states %s" % (m[3], m[4]) if m else "")
        out, _ = vm.run("wait $victim; echo $?; cat /mnt/slow/file | wc -c; umount /mnt/slow && echo unmounted", T_HEAVY)
        self.check(re.fullmatch(r"(.*Killed.*\n)?137\n\d+\nunmounted\n", out), "then it is gone, and lets go of the disk", repr(out)[-200:])
        text, _ = vm.run("dmesg")
        killed = re.findall(r"Out of memory: Killed process (\d+) \((.*?)\)", text)
        reaped = re.findall(r"oom_reaper: reaped process (\d+) \((.*?)\)", text)
        self.check(len(killed) == 1 and killed[0][1] == "memhog" and killed[0] in reaped, "the kernel's log: the one that took it all, and nobody else",
                   "killed %s, reaped %s" % (killed, reaped))
        self.check(self.meter()["oom_kill"] == before["oom_kill"] + 1, "one kill in /proc/vmstat")
        out, _ = vm.run("sleep 2; touch /data/stop; while [ ! -e /data/ledger.end ]; do sleep 1; done; cat /data/ledger.end; "
                        "grep -c '^@' /data/ledger.acks; grep -v '^@' /data/ledger.acks", T_HEAVY)
        m = re.fullmatch(r"ledger ended 0\n(\d+)\nwal\n50\n", out)
        count = int(m[1]) if m else 0
        self.check(m and count > int(first or 0) + 20, "the database next door went on working", "%s commits before, %d in the end" % (first.strip(), count) if m else repr(out)[:300])
        out, _ = vm.run("sqlite3 -batch -list /data/ledger.db 'PRAGMA integrity_check; SELECT count(*), sum(v), min(k), max(k), max(note) FROM ledger;'", T_HEAVY)
        values = [(k * 7919 + number) % 1000003 for k in range(count)]
        notes = max(("line %d of %d" % (k, number) for k in range(count)), default="")
        self.same(out, "ok\n%d|%d|0|%d|%s\n" % (count, sum(values), count - 1, notes), "and has every commit it acknowledged")

    def no_complaints(self):
        self.vm.healthy()
        self.check(self.vm.run("echo alive")[0] == "alive\n", "no panic, no deadlock, nothing hangs")

    # -- G14 -------------------------------------------------------------

    def g14(self):
        vm = self.vm
        places = [self.where()]
        kernel = places[0]
        out, _ = vm.run("mkdir -p /data/rc && cd /data/rc && mkdir -p pub sec sticky && printf ours > pub/ours && printf secr > sec/ours && "
                        "chown -R %d:%d pub && chmod 700 sec && chmod 1777 sticky && touch sticky/theirs private public && chmod 600 private && "
                        "chmod 644 public && ls -l | wc -l; cd /data" % (UID, UID))
        self.same(out, "6\n", "files that belong to root and to uid %d" % UID)
        self.same(vm.run("race rights /data/rc %x" % kernel)[0], RIGHTS, "what an ordinary user may not do")
        self.flags(kernel)
        out, _ = vm.run("race forged %x 2>&1" % kernel, T_HEAVY)
        self.same(out, FORGED, "forged signal frames and pointers into the kernel")
        self.pointers(kernel)
        self.containers()
        self.no_complaints()
        self.switch_off()
        # The addresses of the kernel must be different ones every time.
        for _ in range(KASLR_BOOTS - 1):
            self.boot()
            places.append(self.where())
            self.switch_off()
        self.check(len(set(places)) >= KASLR_BOOTS - 1, "the kernel is somewhere else after every boot", " ".join("%x" % p for p in places))

    def where(self):
        """An address in the code of the kernel: the handler of page faults, more or less."""
        handlers = self.vm.handlers()
        if not handlers or handlers[0] >> 47 != 0x1ffff:
            raise Failure("no interrupt descriptor table: %s" % handlers[:3])
        return handlers[len(handlers) // 2]

    def flags(self, kernel):
        """SMEP and SMAP are on; AC is off in the kernel wherever it does not touch the memory of the user."""
        vm = self.vm
        out, _ = vm.run("cat /proc/ondol/uaccess")
        ranges = [(int(a, 16), int(b, 16)) for a, b in re.findall(r"^([0-9a-f]+) ([0-9a-f]+)$", out, re.M)]
        handlers = vm.handlers()
        total = sum(b - a for a, b in ranges)
        self.check(out.count("\n") == len(ranges) and total <= UACCESS_MAX and all(a < b and a >> 47 == 0x1ffff for a, b in ranges)
                   and not any(a <= h < b for h in handlers for a, b in ranges),
                   "the code that may touch the memory of the user is small", "%d places, %d bytes" % (len(ranges), total))
        samples, stacks = [], {}

        def look():
            state = vm.state()
            for cpu, r in state.items():
                page = r["RSP"] >> 12
                if r["CPL"] == 0 and not r["HLT"] and r["RSP"] >> 63 and page not in stacks and len(stacks) < 60:
                    depth = next((d for d in range(1, STACK >> 12) if not vm.mapped(cpu, (page - d) << 12)), None)
                    stacks[page] = depth
            return state

        def watch(done):
            while not done() and len(samples) < SAMPLES:
                samples.append(vm.stopped(look))
                time.sleep(0.001 * self.late.randrange(4))
        out, status = vm.run("race ac 12", T_HEAVY, watch)
        self.check((out, status) == ("ac: done enough\n", 0), "system calls, faults, timers and signals with AC set by the user", out.strip())
        every = [r for s in samples for r in s.values()]
        self.check(len(samples) >= SAMPLES // 5 and all(len(s) == v2.CPUS for s in samples) and all(r["CR4"] & SMEP and r["CR4"] & SMAP for r in every),
                   "SMEP and SMAP are on, on every processor, all the time", "%d moments" % len(samples))
        user = sum(r["CPL"] == 3 and bool(r["RFL"] & AC) for r in every)
        inside = [r for r in every if r["CPL"] == 0]
        self.check(user >= 20 and len(inside) >= 100, "the user did have AC set, and the kernel was at work",
                   "%d times in user code with AC, %d times in the kernel" % (user, len(inside)))
        leaks = [r for r in inside if r["RFL"] & AC and not any(a <= r["RIP"] < b for a, b in ranges)
                 and not any(h <= r["RIP"] < h + ENTRY for h in handlers)]
        self.check(not leaks, "AC is never set in the kernel outside of them", " ".join("%x" % r["RIP"] for r in leaks[:8]) or
                   "%d times inside" % sum(bool(r["RFL"] & AC) for r in inside))
        # Linux has one without: the first processor idles on the stack it was started on, inside the kernel's image.
        self.check(len(stacks) >= 6 and sum(not d for d in stacks.values()) <= 1, "below the stacks on which the kernel works is a page that is not there",
                   "%d places, at most %d pages down%s" % (len(stacks), max(d or 0 for d in stacks.values()) if stacks else 0,
                   "".join(", none below %x000" % p for p, d in stacks.items() if not d)))

    def pointers(self, kernel):
        vm = self.vm
        files, _ = vm.run("sha256sum /data/rc/sec/* /data/rc/private /data/rc/public; ls -lR /data/rc/sec")
        before = self.meter()
        started = time.monotonic()
        out, status = vm.run("race pointers %d %d /data/rc %x 2>&1" % (FLIPS, CALLS, kernel), T_HEAVY)
        got = collections.defaultdict(list)
        for name, *n in re.findall(r"^(.*): flips (\d+) calls (\d+) ok (\d+) refused (\d+) breach (\d+)$", out, re.M):
            got[name].append([int(x) for x in n])
        want = {"path, open": 1, "path, change": 1, "iovec, write": 1, "iovec, read": 1, "message": 1, "arguments": 1, "mapping": 50}
        self.check(status == 0 and out.endswith("uid %d %d gid %d %d\n" % ((UID,) * 4)) and set(got) == set(want), "seven races for the arguments of system calls",
                   "%.0f s" % (time.monotonic() - started) if status == 0 else out[-500:])
        for name, tame in want.items():
            rounds = got.get(name, [])
            total = [sum(r[i] for r in rounds) for i in range(5)] if rounds else [0] * 5
            self.check(len(rounds) == 2 and all(r[0] >= FLIPS // tame and r[2] and r[3] for r in rounds) and not total[4],
                       "%s: changed while the kernel reads it" % name, "%d changes, %d calls: %d succeeded, %d were refused, %d got through" % tuple(total))
        self.same(vm.run("sha256sum /data/rc/sec/* /data/rc/private /data/rc/public; ls -lR /data/rc/sec")[0], files, "what belongs to root is as it was")
        after = self.meter()
        self.check(after["used"] - before["used"] < LEAK, "no memory is lost", "in use: %d kB, before %d kB" % (after["used"], before["used"]))

    def containers(self):
        vm = self.vm
        out, status = vm.run("mkdir -p /sys/fs/cgroup; mount -t cgroup2 cgroup2 /sys/fs/cgroup && echo +memory > /sys/fs/cgroup/cgroup.subtree_control; "
                             "cat /sys/fs/cgroup/cgroup.subtree_control")
        self.check(status == 0 and "memory" in out.split(), "cgroup v2 with the memory controller", out.strip())
        out, _ = vm.run("cd /data/base && mkdir -p proc tmp root dev && chroot . /bin/busybox --install -s /bin; cd /data; chmod 644 base/etc/data/*; "
                        "mkdir -p c1 c2; mkfifo c1.fifo c2.fifo; ls base | cat")
        self.same(out, "bin\ndev\netc\nlib\nproc\nroot\ntmp\nusr\n", "the lower layer")
        base = vm.run("sh /verify/base.sh")[0]
        out, _ = vm.run("sh /verify/together.sh 2>&1", T_HEAVY)
        want = "".join("three different namespaces: %s\n" % k for k in ("pid", "mnt", "uts", "net"))
        host = vm.run("hostname")[0]
        self.same(out, want + "from outside: 2 sleepers\nafter c1 has killed everybody: 1 sleeper\n" + host, "two containers at the same moment, from outside")
        for name in ("c1", "c2"):
            text, _ = vm.run("cat /data/%s.out" % name)
            m = re.search(r"^jail %s: status 0 signal 0 peak (\d+) max %d events .*\n\Z" % (name, JAIL_MAX), text, re.M)
            self.check(m and 0 < int(m[1]) <= JAIL_MAX, "%s ends well, within its memory" % name, text.strip().split("\n")[-1])
            self.same(text[:m.start()] if m else text, self.inside(name), "%s sees itself and nothing else, and does not get out" % name)
            out, _ = vm.run("jail run %s /data/base /data/%s 24M sh /etc/look.sh" % (name, name))
            self.same(out[:out.find("jail %s:" % name)], self.look(name), "a new container on the layer of %s finds its changes" % name)
        out, _ = vm.run("cd /data/c1/up; stat -c '%n %F %t:%T' etc/data/3 etc/data/4; ls etc/data lib/old | cat; cat etc/data/1; cd /data")
        self.same(out, "etc/data/3 character special file 0:0\netc/data/4 character special file 0:0\n"
                  "etc/data:\n1\n2\n3\n4\n5\nc1\n\nlib/old:\nnew\nchanged in c1\n", "copies and whiteouts are in the upper layer")
        self.same(vm.run("sh /verify/base.sh")[0], base, "the lower layer is what it was")
        out, _ = vm.run("sh -c 'unshare -u sh -c \"hostname elsewhere; hostname\"; hostname'")
        self.same(out, "elsewhere\n" + host, "unshare(CLONE_NEWUTS)")
        self.floods()
        self.same(vm.run("sh /verify/base.sh")[0], base, "the lower layer is still what it was")

    def data(self, name):
        """/etc/data as inside.sh leaves it in the container NAME."""
        d = {n.rsplit("/", 1)[1]: b.decode() for n, b in self.base.items() if n.startswith("/etc/data/")}
        d["1"] = "changed in %s\n" % name
        d["2"] += "more in %s\n" % name
        del d["3"]
        d[name] = d.pop("4")
        return d

    def look(self, name):
        d = self.data(name)
        return ("/etc/data:\n%s\n/lib/old:\nnew\n\n/srv/a/b:\nc\n" % "".join(n + "\n" for n in sorted(d)) + d["1"] + d["2"] + "new in %s\n" % name
                + d["1"] + name + "\n600 /etc/data/5\n644 /etc/data/6\n")

    def inside(self, name):
        text = "%s runs as PID 1 and sees 1 processes: /proc/1\nlo are the network interfaces\n/ overlay\n/proc proc\n/dev tmpfs\n" % name
        text += "".join("%s  %s\n" % (sha256(self.base[n]), n) for n in sorted(self.base) if n.startswith("/etc/data/"))
        text += self.look(name) + "%s has the port\nthe file that was handed in: %s\n0 ways out\nwaiting\nother-%s\n" % (name, self.note, name)
        return text + ("alone: /proc/1\n" if name == "c1" else "") + "%s says good-bye\n" % name

    def floods(self):
        vm = self.vm
        for kind, (limit, whole) in FLOODS.items():
            before = self.meter()
            started = time.monotonic()
            out, _ = vm.run("mkdir -p /data/flood; jail run flood /data/base /data/flood 24M jail flood %s %d 2>&1; rm -rf /data/flood" % (kind, limit), T_FLOOD)
            done = re.search(r"^flood %s: (\d+) of \d+ \((.*)\)$" % kind, out, re.M)
            m = re.search(r"^jail flood: status (-?\d+) signal (\d+) peak (\d+) max (\d+) events max (\d+) oom_kill (\d+) missing (-?\d+) kB$", out, re.M)
            if not self.check(m and "flood %s begins\n" % kind in out, "flood of %s: it began and is over" % kind, "" if m else out[-300:]):
                continue
            status, sig, peak, most, events, kills, missing = (int(x) for x in m.groups())
            detail = "%s, peak %d of %d bytes, %d kB missing outside, %.0f s" % (
                "%s of %d made" % (done[1], limit) if done else "killed" if sig == 9 else "status %d signal %d" % (status, sig), peak, most, missing,
                time.monotonic() - started)
            self.check(0 < peak <= JAIL_MAX + JAIL_LAST and most == JAIL_MAX and missing <= JAIL_MAX // 1024 + JAIL_SLACK, "flood of %s: memory.max holds" % kind, detail)
            if whole or whole is None and done and int(done[1]) == limit:
                self.check(done and int(done[1]) == limit and status == 0, "flood of %s: a cache gives way, and nobody is killed for it" % kind,
                           "" if done else detail)
            else:
                self.check(events > 0 and (int(done[1]) < limit if done else sig == 9 and kills >= 1), "flood of %s: it is stopped there" % kind,
                           "%d times at the limit, %d killed" % (events, kills))
            after = self.meter()
            for _ in range(20):
                if after["used"] - before["used"] < LEAK:
                    break
                time.sleep(0.5)
                after = self.meter()
            self.check(after["used"] - before["used"] < LEAK, "flood of %s: all of it comes back" % kind, "in use: %d kB, before %d kB" % (after["used"], before["used"]))

    # -- G15 -------------------------------------------------------------

    def openssl(self, *args):
        r = subprocess.run(["openssl", *args], cwd=self.ab, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode:
            raise Failure("openssl %s: %s" % (args[0], r.stdout[-500:].decode("latin-1")))

    def package(self, name, version, epoch, files=(), kernel=None, key="right"):
        """./mkimage --package: a system with a few programs, and `files` {destination: text}."""
        everything = {"/bin/busybox": read_file(os.path.join(HERE, "targets/busybox")), "/bin/sqlite3": read_file(os.path.join(HERE, "targets/sqlite3")),
                      "/etc/release": version.encode() + b"\n", **{k: v.encode() for k, v in dict(files).items()}}
        folder = os.path.join(self.ab, "src-" + name)
        os.makedirs(folder)
        args = []
        for i, (dest, blob) in enumerate(everything.items()):
            path = os.path.join(folder, str(i))
            with open(path, "wb") as f:
                f.write(blob)
            args.append("%s=%s" % (dest, path))
        out = os.path.join(self.ab, name + ".opk")
        r = subprocess.run([self.plain_mkimage, "--package", out, "--key", os.path.join(self.ab, key + ".key"), "--version", version,
                            "--security-epoch", str(epoch), *(["--kernel", kernel] if kernel else []), str(SYSTEM_MIB), *args],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=v1.T_BUILD * self.scale)
        if r.returncode:
            raise Failure("mkimage --package: %s" % r.stdout[-2000:].decode("latin-1"))
        shutil.rmtree(folder)
        why = package_problem(read_file(out), version, epoch, os.path.join(self.ab, key + ".pub"), self.ab, everything)
        self.check(not why, "package %s: header, hashes and signature are what the contract says" % name, why or "%d bytes" % os.path.getsize(out))
        return out

    def damaged(self, source, name, change):
        """A copy of a package with something changed; `change` works on the open file."""
        out = os.path.join(self.ab, name + ".opk")
        subprocess.run(["cp", "--sparse=always", source, out], check=True)
        with open(out, "r+b") as f:
            change(f, os.path.getsize(out))
        return out

    def g15(self):
        late = self.late
        self.ab = os.path.join(self.workdir, "ab")
        os.makedirs(self.ab)
        for name in ("right", "stranger"):
            self.openssl("genpkey", "-algorithm", "ed25519", "-out", name + ".key")
            self.openssl("pkey", "-in", name + ".key", "-pubout", "-out", name + ".pub")
            self.openssl("pkey", "-in", name + ".key", "-pubout", "-outform", "DER", "-out", name + ".der")
        base = late.randrange(3, 1000)          # the security epoch of the first system
        good = self.package("first", "4.0", base)
        migrate = "sqlite3 app.db \"ALTER TABLE kept ADD COLUMN extra INT DEFAULT 7; CREATE TABLE after41(x);\"\n"
        new = self.package("new", "4.1", base + 1, {"/etc/ondol/migrate": migrate, "/etc/ondol/health": "[ $(sqlite3 -batch -list /data/current/app.db "
                                                    "'SELECT count(*) FROM after41') = 0 ]\n"})
        old = self.package("old", "3.9", base - 1)
        self.image = os.path.join(self.workdir, "ab.img")
        r = subprocess.run([self.plain_mkimage, "--device", self.image, "--trust", self.ab + "/right.pub", "--slot-mib", str(SLOT_MIB),
                            "--data-mib", str(DATA_MIB), good], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode:
            raise Failure("mkimage --device: %s" % r.stdout[-2000:].decode("latin-1"))
        d = Device(self.image)
        self.check(d.now == Meta(d.now.seq, 0, None, 0, 1, 0, base) and d.region(1).startswith(read_file(good)) and
                   d.trust() == read_file(self.ab + "/right.der")[-32:], "a disk as it leaves the factory", str(d.now))
        # Whatever lies in the other slot, from the update before: every byte that is written there will show.
        with open(self.image, "r+b") as f:
            for at in range(0, d.parts[2][1], 1 << 20):
                f.seek(d.parts[2][0] + at)
                f.write(late.randbytes(4096))
        self.refusals(base, good, new, old)
        self.good_update(base, new)
        self.bad_kernels(base)
        self.power_cuts(base)
        self.two_records()

    def launch(self, name, attach=(), watchdog=None, disk=None):
        self.boots += 1
        self.vm = Launched(self.launcher, disk or self.image, self.workdir, "boot%d-%s" % (self.boots, name), self.scale, attach, watchdog)
        return self.vm

    def comes_up(self, vm, since=0, timeout=T_BOOT_AB, **want):
        """The next `start` after event number `since` is as wanted, and leads to a shell; returns its number."""
        i, start = vm.event("start", since, timeout)
        wrong = {k: (start.get(k), v) for k, v in want.items() if start.get(k) != v}
        j, up = vm.event("up", i, timeout)
        vm.wait_prompt()
        self.check(not wrong, "slot %s with the data of epoch %d is up" % ("AB"[want["slot"]], want["data_epoch"]),
                   "got, wanted: %s" % wrong if wrong else "%s, %d ms" % ("on trial" if want["trial"] else "for good", up["ms"]))
        return j

    def query(self, sql, db="app"):
        out, status = self.vm.run('sqlite3 -batch -list /data/current/%s.db "%s"' % (db, sql), T_HEAVY)
        return out if status == 0 else "(status %d) %s" % (status, out)

    def add_rows(self, count):
        """Rows that must never be lost again."""
        first, a, b = len(self.rows), self.late.randrange(1000, 10**6), self.late.randrange(10**6)
        self.rows += [(i * a + b) % 1000003 for i in range(first, first + count)]
        out = self.query("%sINSERT INTO kept(id,v,pad) SELECT i, (i*%d+%d)%%1000003, hex(zeroblob((i*%d+%d)%%1000003%%900)) FROM "
                         "(WITH RECURSIVE n(i) AS (SELECT %d UNION ALL SELECT i+1 FROM n WHERE i<%d) SELECT i FROM n);" % (
                             "" if first else "CREATE TABLE kept(id INTEGER PRIMARY KEY, v INT, pad TEXT);", a, b, a, b, first, first + count - 1))
        if out:
            raise Failure("INSERT: %s" % out)

    def rows_intact(self, when, migrated):
        out = self.query("PRAGMA integrity_check; SELECT count(*), sum(v), sum(id*(v%997)), sum(length(pad)) FROM kept; "
                         "SELECT count(*) FROM sqlite_schema WHERE name='after41';")
        r = self.rows
        self.same(out, "ok\n%d|%d|%d|%d\n%d\n" % (len(r), sum(r), sum(i * (v % 997) for i, v in enumerate(r)), sum(2 * (v % 900) for v in r), migrated),
                  "all %d rows, %s" % (len(r), when))

    def refusals(self, base, good, new, old):
        """Packages that must not be installed leave no trace on the disk."""
        size, late = os.path.getsize(new), self.late

        def flip(where):
            def change(f, _):
                f.seek(where)
                b = f.read(1)
                f.seek(where)
                f.write(bytes([b[0] ^ 1 << late.randrange(8)]))
            return change
        head = read_file(new)[:4096]
        kernel, = struct.unpack_from("<Q", head, 48)
        system = 4096 + -(-kernel // 4096) * 4096
        length, = struct.unpack_from("<Q", head, 88)

        def newer(f, _):                # the old system claims to be new, and the signature is left alone
            f.seek(8)
            f.write(struct.pack("<Q", base + 5))
        cases = [("one bit of the kernel", self.damaged(new, "kernel", flip(4096 + late.randrange(kernel)))),
                 ("one bit of the system", self.damaged(new, "system", flip(system + late.randrange(length)))),
                 ("one bit of the version", self.damaged(new, "version", flip(16 + late.randrange(4)))),
                 ("one bit of the signature", self.damaged(new, "signature", flip(4032 + late.randrange(64)))),
                 ("no signature", self.damaged(new, "unsigned", lambda f, _: (f.seek(4032), f.write(bytes(64))))),
                 ("cut off", self.damaged(new, "short", lambda f, n: f.truncate(n - 4096 * late.randrange(1, 9)))),
                 ("signed by a stranger", self.package("foreign", "4.1", base + 1, key="stranger")),
                 ("a lower security epoch with a good signature", old),
                 ("a lower security epoch, raised without the key", self.damaged(old, "raised", newer))]
        self.rows = []
        vm = self.launch("refusals", [c[1] for c in cases])
        i, start = vm.event("start", 0)
        kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
        self.check(start.get("watchdog") == (15 if kvm else 60) and start.get("accel") == ("kvm" if kvm else "tcg,thread=multi"),
                   "the launcher says what it does", json.dumps(start))
        argv = read_file("/proc/%d/cmdline" % start["pid"]).split(b"\0")
        self.check(b"-kernel" in argv and b"-smp" in argv, "Direct Kernel Boot", b" ".join(argv[:12]).decode("latin-1")[:200])
        self.comes_up(vm, slot=0, trial=False, data_epoch=1)
        out, _ = vm.run("cat /etc/release; echo x 2> /dev/null > /etc/x || echo read-only; ls /data/epochs | cat; stat -c %i /data/epochs/1 /data/current | uniq | wc -l")
        self.same(out, "4.0\nread-only\n1\n1\n", "the first system: version, a slot nobody writes to, one epoch")
        self.add_rows(600)
        vm.run("sync")
        before = Device(self.image)
        shas = [sha256(before.region(n)) for n in (0, 1, 2)]
        for i, (what, _) in enumerate(cases):
            letter = chr(ord("b") + i)
            out, status = vm.run("ondol-update /dev/vd%s" % letter, T_HEAVY)
            self.check(status == 1 and re.fullmatch(r"refused: .+\n", out), "refused: %s" % what, out.strip()[:150])
        vm.run("sync")
        after = Device(self.image)
        self.check([sha256(after.region(n)) for n in (0, 1, 2)] == shas, "not one byte of BOOT_META and of the two slots has changed")
        self.rows_intact("after the refusals", 0)
        out, status = vm.run("ondol-boot-confirm; echo $?; cat /etc/release")
        self.check(out == "0\n4.0\n" and Device(self.image).now == before.now, "there is nothing to confirm")
        self.end(vm)
        self.check(Device(self.image).now == before.now, "a normal boot and its end change nothing")

    def end(self, vm):
        vm.type("poweroff -f")
        i, end = vm.event("end", len(vm.events) and max(i for i, e in enumerate(vm.events) if e["event"] == "start"), v1.T_OFF)
        try:
            status = vm.proc.wait(30 * self.scale)
        except subprocess.TimeoutExpired:
            raise Failure("the launcher does not end after a power-off")
        self.vm = None
        vm.destroy()
        self.check(end["reason"] == "poweroff" and status == 0, "clean power-off", "%s, exit status %d" % (end["reason"], status))

    def install(self, package, version, slot, letter="b"):
        before = Device(self.image).now
        out, status = self.vm.run("ondol-update /dev/vd%s" % letter, T_HEAVY)
        self.check((out, status) == ("installed %s slot %s\n" % (version, "AB"[slot]), 0), "ondol-update: %s goes to slot %s" % (version, "AB"[slot]), out.strip()[:200])
        d = Device(self.image)
        want = before._replace(seq=before.seq + 1, pending=slot, tries=3, pending_epoch=before.epoch + 1)
        self.check(d.now == want and d.region(1 + slot).startswith(read_file(package)), "the slot holds the package, and one record says so", str(d.now))
        return d

    def wait_meta(self, test, timeout=30):
        deadline = time.monotonic() + timeout * self.scale
        while True:
            now = Device(self.image).now
            if test(now) or time.monotonic() > deadline:
                return now
            time.sleep(0.1)

    def good_update(self, base, new):
        """Scenario 1."""
        old = self.package("again", "4.0", base)        # good until 4.1 is confirmed
        vm = self.launch("update", [new, old])
        self.comes_up(vm, slot=0, trial=False, data_epoch=1)
        first = self.install(new, "4.1", 1)
        self.add_rows(15)               # work goes on until the machine is restarted
        n = len(vm.events)
        vm.type("reboot -f")
        _, end = vm.event("end", n)
        self.check(end["reason"] == "reboot", "the guest restarts itself", end["reason"])
        self.comes_up(vm, n, slot=1, trial=True, data_epoch=2, tries_remaining=2)
        now = self.wait_meta(lambda m: m.pending is None)
        self.check(now == Meta(first.now.seq + 2, 1, None, now.tries, 2, 0, base + 1),
                   "one record confirms it: slot, data and security epoch together", str(now))
        self.same(vm.run("cat /etc/release")[0], "4.1\n", "the new system runs")
        self.rows_intact("with what was written after the installation, migrated", 1)
        self.add_rows(10)
        out, status = vm.run("ondol-update /dev/vdc")
        self.check(status == 1 and out.startswith("refused: "), "the way back to 4.0 is closed now, signature or not", out.strip()[:150])
        out, _ = vm.run("i=0; while [ $(ls -A /data/epochs | wc -l) != 1 ] && [ $i -lt 60 ]; do sleep 1; i=$((i+1)); done; ls -A /data/epochs | cat; cat /data/current/none 2> /dev/null")
        self.same(out, "2\n", "the old epoch is cleaned away")
        self.end(vm)
        vm = self.launch("cold", [])
        self.comes_up(vm, slot=1, trial=False, data_epoch=2)
        self.rows_intact("after a cold boot", 1)
        self.end(vm)
        self.check(Device(self.image).now == now, "nothing more is written to BOOT_META", str(now))

    def bad_kernels(self, base):
        """Scenario 4: signed, and no good."""
        hang, crash = os.path.join(self.ab, "hang.elf"), os.path.join(self.ab, "crash.elf")
        with open(hang, "wb") as f:
            f.write(tiny_kernel(b"\xfa\xeb\xfe"))                       # cli; jmp $
        with open(crash, "wb") as f:
            f.write(tiny_kernel(b"\x0f\x01\x1d" + struct.pack("<I", LOAD + 64) + b"\xcc"))      # lidt of zeroes; int3
        ruin = "rm -f app.db; echo garbage > app.db; echo x > /data/current/ruined; sync; while :; do sleep 1; done\n"
        cases = [("hang", "an endless loop", "watchdog", self.package("hang", "4.2-hang", base + 2, kernel=hang)),
                 ("crash", "a triple fault", "crash", self.package("crash", "4.2-crash", base + 2, kernel=crash)),
                 ("ruin", "a migration that destroys the data and never ends", "watchdog",
                  self.package("ruin", "4.2-ruin", base + 2, {"/etc/ondol/migrate": ruin})),
                 ("ill", "a system that finds itself ill", "reboot", self.package("ill", "4.2-ill", base + 2, {"/etc/ondol/health": "exit 3\n"}))]
        pause = 60 if v2.accelerator() != "kvm" else 15
        for name, what, reason, package in cases:
            log("  --    %s" % what)
            limit = {"hang": 10, "ruin": 25}.get(name)
            vm = self.launch(name, [package], None if name == "hang" else limit)
            self.comes_up(vm, slot=1, trial=False, data_epoch=2)
            before = Device(self.image).now
            self.install(package, "4.2-" + name, 0)
            self.add_rows(3)
            n = len(vm.events)
            vm.type("reboot -f")
            vm.event("end", n)
            tries = []
            while True:
                i, start = vm.event("start", n + 1, T_BOOT_AB)
                if not start["trial"]:
                    break
                started = vm.times[i]
                if name == "hang" and len(tries) == 1:
                    # The launcher dies as well.  The next one knows how often it has been tried.
                    vm.destroy()
                    self.check(Device(self.image).now.tries == start["tries_remaining"], "the try is on the disk when the machine starts")
                    tries.append((start["slot"], start["data_epoch"], start["tries_remaining"], reason))
                    vm = self.launch(name + "-on", [package], limit)
                    n = -1
                    continue
                n, end = vm.event("end", i, 4 * pause + T_BOOT_AB)
                tries.append((start["slot"], start["data_epoch"], start["tries_remaining"], end["reason"]))
                took = vm.times[n] - started
                if end["reason"] == "watchdog":
                    now = limit if limit and (name != "hang" or len(tries) > 1) else pause
                    self.check(now - 1 <= took <= now + 10, "the watchdog bites after %d s" % now, "%.1f s" % took)
                self.check(not alive(start["pid"]), "and the virtual machine is gone", "PID %d" % start["pid"])
            self.check(tries == [(0, 3, left, reason) for left in (2, 1, 0)], "three tries, each written down before it begins", str(tries))
            back = [e for e in vm.events if e["event"] == "rollback"]
            self.check(back == [{"event": "rollback", "slot": 1, "data_epoch": 2}], "then back, without anybody's help", str(back))
            self.comes_up(vm, i - 1, slot=1, trial=False, data_epoch=2)
            now = Device(self.image).now
            self.check((now.active, now.pending, now.epoch, now.security) == (1, None, 2, before.security), "BOOT_META is what it was", str(now))
            self.rows_intact("not one of them touched", 1)
            self.same(vm.run("cat /etc/release; ls /data/current | cat")[0], "4.1\napp.db\n", "the old system on its own data")
            self.end(vm)

    def power_cuts(self, base):
        """Scenario 3: the power goes while the other slot is being written, and while the new system is confirmed."""
        late = self.late
        package = self.package("next", "4.3", base + 3)
        size = os.path.getsize(package) // 4096
        modes = ["REVERSE_SUBSET", "TORN_SECTOR"]
        # (when, how): so many blocks are unflushed; or at a flush, the last ones of the installation.
        plan = [("write", dict(min_blocks=late.randrange(size // 20, size // 3)), modes[0]),
                ("write", dict(min_blocks=late.randrange(size // 3, size * 9 // 10)), modes[1]),
                ("flush", dict(min_blocks=100), modes[0]),
                ("flush", dict(min_blocks=1, after_flushes=1), modes[0]), ("flush", dict(min_blocks=1, after_flushes=1), modes[1])]
        for number, (when, how, mode) in enumerate(plan):
            log("  --    power cut %d: %s while the slot is written, at a %s, %s" % (number + 1, mode, when, how))
            before = Device(self.image).now
            disk = self.disk = v2.Disk(self.image, os.path.join(self.workdir, "cut%d.nbd.jsonl" % number))
            vm = self.launch("cut%d" % number, [package], disk=disk.url)
            self.comes_up(vm, slot=1, trial=False, data_epoch=2)
            self.add_rows(4)
            vm.run("sync")
            _, start = vm.event("start", 0)
            vm.type("ondol-update /dev/vdb; echo '@@''over'")
            if when == "flush":
                vm.wait_for(rb"[^\n]", len(vm.buf))
            try:
                report = disk.power_cut(mode, late.randrange(1 << 31), when=when, kill=start["pid"], timeout=600, **how)
            except RuntimeError as e:
                report = None
                self.check(False, "the power goes in the middle of it", str(e))
            vm.proc.kill()
            vm.proc.wait()
            vm.destroy()
            self.vm = None
            disk.destroy()
            self.disk = None
            if report:
                self.check(b"@@over" not in vm.buf, "the power went before the installation was over",
                           "%d blocks were on their way, %d sectors are lost" % (report["queued_blocks"], report["lost_sectors"]))
            d = Device(self.image)
            ready = before._replace(seq=before.seq + 1, pending=0, tries=3, pending_epoch=3)
            self.check(d.now == before or (d.now == ready and d.region(1).startswith(read_file(package))),
                       "BOOT_META knows nothing of the new slot, or the slot is complete", str(d.now))
            if d.now != before:
                self.forget(before)     # so that the next cut starts from the same place
            vm = self.launch("after%d" % number, [])
            self.comes_up(vm, slot=1, trial=False, data_epoch=2)
            self.rows_intact("the old system and its data", 1)
            self.end(vm)
        # And now to the end, with the power going while the new system says that it is well.
        for number, mode in enumerate(modes):
            before = Device(self.image).now
            if before.pending is None and before.active == 1:
                vm = self.launch("again", [package])
                self.comes_up(vm, slot=1, trial=False, data_epoch=2)
                self.install(package, "4.3", 0)
                self.end(vm)
            before = Device(self.image).now
            if before.active == 0:
                break
            log("  --    power cut %d: %s while the new system confirms itself" % (len(plan) + number + 1, mode))
            report, stop = {"error": "no answer"}, threading.Event()
            disk = self.disk = v2.Disk(self.image, os.path.join(self.workdir, "confirm%d.nbd.jsonl" % number))
            vm = self.launch("confirm%d" % number, [], disk=disk.url)
            _, start = vm.event("start", 0)

            def cut():
                """At the flush that carries the record: the first after the epoch is in its place."""
                nonlocal report
                try:
                    report = disk.power_cut(mode, late.randrange(1 << 31), when="flush", min_blocks=1, after_flushes=late.randrange(1, 6),
                                            kill=start["pid"], timeout=120)
                except RuntimeError as e:
                    report = {"error": str(e)}
                stop.set()
            threading.Thread(target=cut, daemon=True).start()
            stop.wait(200)
            vm.proc.kill()
            vm.proc.wait()
            vm.destroy()
            self.vm = None
            disk.destroy()
            self.disk = None
            now = Device(self.image).now
            tried = before._replace(seq=before.seq + 1, tries=before.tries - 1)
            done = Meta(before.seq + 2, 0, None, now.tries, 3, 0, base + 3)
            self.check(now in (before, tried, done), "either not confirmed or confirmed, nothing in between", "%s; %s" % (
                now, report.get("error") or "%d blocks were on their way" % report["queued_blocks"]))
        vm = self.launch("last", [])
        now = Device(self.image).now
        self.comes_up(vm, slot=0, trial=now.pending is not None, data_epoch=3)
        now = self.wait_meta(lambda m: m.pending is None)
        self.check((now.active, now.pending, now.epoch, now.security) == (0, None, 3, base + 3), "the new system is confirmed in the end", str(now))
        self.same(vm.run("cat /etc/release")[0], "4.3\n", "it is the new one")
        self.rows_intact("on the new system", 1)
        self.end(vm)

    def forget(self, meta):
        """Put BOOT_META back to an earlier state, with a higher number."""
        d = Device(self.image)
        d.write(meta._replace(seq=d.now.seq + 1))

    def two_records(self):
        """Either copy of BOOT_META is enough, and a disk without any is not started."""
        d = Device(self.image)
        newest = d.records.index(d.now)
        with open(self.image, "r+b") as f:
            f.seek(d.parts[0][0] + RECORDS[1 - newest] + 16)
            f.write(b"\xff\xff")
        vm = self.launch("onecopy", [])
        self.comes_up(vm, slot=0, trial=False, data_epoch=3)
        self.rows_intact("with one copy of BOOT_META", 1)
        self.end(vm)
        with open(self.image, "r+b") as f:
            f.seek(d.parts[1][0] + 4096 + 100_000)
            b = f.read(1)
            f.seek(-1, 1)
            f.write(bytes([b[0] ^ 1]))
        vm = self.launch("damagedslot", [])
        i, refused = vm.event("refused", 0)
        status = vm.proc.wait(60)
        self.check(refused["slot"] == 0 and status not in (0, None) and not any(e["event"] == "start" for e in vm.events),
                   "a slot that was changed from outside is not started", refused["why"])
        vm.destroy()
        with open(self.image, "r+b") as f:
            for at in RECORDS:
                f.seek(d.parts[0][0] + at + 100)
                f.write(b"\xff")
        vm = self.launch("nocopy", [])
        vm.event("refused", 0)
        self.check(vm.proc.wait(60) not in (0, None), "without a good copy of BOOT_META nothing is started")
        vm.destroy()
        self.vm = None


# --------------------------------------------------------------------------


def main():
    ap = argparse.ArgumentParser(description="Black-box verifier for Ondol v4 (G13..G15).")
    ap.add_argument("--mkimage", default=os.path.join(HERE, "mkimage"), help="image builder (default: ./mkimage)")
    ap.add_argument("--ondol-boot", default=os.path.join(HERE, "ondol-boot"), help="host launcher (default: ./ondol-boot)")
    ap.add_argument("--seed", help="repeat the run with this seed (never prints PASS)")
    ap.add_argument("--gates", help="comma-separated subset of %s (never prints PASS)" % ",".join(Verifier.GATES))
    ap.add_argument("--workdir", help="where logs and images go (default: a new directory in ./verify-out)")
    ap.add_argument("--keep", action="store_true", help="keep disk images even after a good run")
    ap.add_argument("--timeout-scale", type=float, default=1.0, metavar="X", help="multiply all time limits (above 1: never prints PASS)")
    args = ap.parse_args()

    gates = list(Verifier.GATES)
    if args.gates:
        gates = args.gates.upper().split(",")
        if set(gates) - set(Verifier.GATES):
            ap.error("unknown gate in %s" % args.gates)
    seed = args.seed or secrets.token_hex(8)
    partial = bool(args.seed or args.gates or args.timeout_scale > 1)
    workdir = os.path.abspath(args.workdir or os.path.join(
        HERE, "verify-out", time.strftime("v4-%Y%m%d-%H%M%S-") + secrets.token_hex(2)))
    os.makedirs(workdir, exist_ok=False)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))

    started = time.monotonic()
    log("verify_os_v4.py  %s" % datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z"))
    log("seed %s%s" % (seed, " (given)" if args.seed else ""))
    log("logs %s" % workdir)
    try:
        qemu = subprocess.run(["qemu-system-x86_64", "--version"], stdout=subprocess.PIPE).stdout
        log("%s; -smp %d -accel %s" % (qemu.decode().split("\n")[0], v2.CPUS, v2.accelerator()))
        old, new = check_locks()
        log("locked %d files of v1, v2 and v3" % len(old))
        for name, digest in sorted(new.items()):
            log("locked %s  %s" % (digest, name))
        results = Verifier(seed, os.path.abspath(args.mkimage), workdir, args.timeout_scale,
                           os.path.abspath(args.ondol_boot)).run(gates)
    except (Failure, OSError) as e:
        log("FAIL  %s" % e)
        results = {}
    except Exception:
        log("FAIL  verifier error\n" + traceback.format_exc())
        results = {}
    good = bool(results) and all(results.values()) and set(results) >= set(gates)
    if good and not args.keep:
        for n in os.listdir(workdir):
            if n.endswith(".img"):
                os.unlink(os.path.join(workdir, n))
    log("\n%s  in %.0f s" % ("  ".join("%s %s" % (g, "PASS" if results.get(g) else "FAIL")
                                         for g in Verifier.GATES if g in gates), time.monotonic() - started))
    if partial and good:
        log("PARTIAL RUN OK (not a verdict)")
        return 3
    log("PASS" if good else "FAIL")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())

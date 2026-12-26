#!/usr/bin/env python3
"""Black-box verifier for Ondol v5: the portable sandbox, its three channels, and Ondol Drop.

    python3 verify_os_v5.py                   the real thing; last line is PASS or FAIL.  Needs root
    python3 verify_os_v5.py --gates G16       while developing; never prints PASS
    python3 verify_os_v5.py --only cdr,run    only these parts of the gates; never prints PASS
    python3 verify_os_v5.py --seed HEX        repeat a run exactly; never prints PASS

Gates:
    G16    boot      from the start of the machine to a shell that answers
           four      four instances at the same time, what they need, and that they do not meet
           rewind    snapshots of the whole system, also after a power cut
           warm      quarantine with a machine that is already there, again and again
           qemu      the same with QEMU, for those who want it
    G17-L  portable  one folder and nothing outside it; it may be moved
           ipc       the socket belongs to one user
           pty       terminals          run       single commands
           mount     a shared folder    escape    the ways out of it, also for a guest that was taken over
           cdr       documents, pictures and archives
           odd       what cannot be shown, and what is not taken
           bombs     files that never end, or swell
           frames    a quarantine guest that was taken over
           inside    what the process that opens the file may do
           engine    a guest that attacks the program that is its machine
           dist      the Windows bundle, read from its bytes
           install   and back again     doctor    does it say what is true?

Ondol has to work without QEMU and without anything that a processor has for virtual machines.  So the user of the test
has no QEMU, but in the parts that say so: `qemu`, and where a forged one stands for a guest that was taken over.

G17-W is for Windows (verify_windows_g17w.ps1 in the bundle); here it is always PENDING_WINDOWS_RUNNER.
docs/CONTRACT_V5.md says what the verifier and the system rely on.

Exit status: 0 PASS, 1 FAIL, 2 usage, 3 partial run (--gates / --only / --seed) went well.
"""
import argparse
import atexit
import base64
import collections
import concurrent.futures
import contextlib
import ctypes
import datetime
import fcntl
import hashlib
import json
import math
import os
import pty
import random
import re
import secrets
import select
import shutil
import signal
import socket
import sqlite3
import stat
import statistics
import struct
import subprocess
import sys
import termios
import threading
import time
import traceback
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "targets_v5")]
sys.dont_write_bytecode = True
import evil_qemu  # noqa: E402
import pe  # noqa: E402
import samples  # noqa: E402
import verify_os as v1  # noqa: E402  (this and the next one are locked with v1 and v4)
import verify_os_v4 as v4  # noqa: E402
from verify_os import Failure, log, read_file, sha256  # noqa: E402

MIB = 1 << 20
PARTS = {"G16": ("boot", "four", "rewind", "warm", "qemu"),
         "G17-L": ("portable", "ipc", "pty", "run", "mount", "escape", "cdr", "odd", "bombs", "frames", "inside", "engine", "dist", "install", "doctor")}
GUEST = ("tree.py", "term.py", "share.py", "look.sh")
WINDOWS = ("verify_windows_g17w.ps1", "g17w_attack.c", "build.sh", "samples/script.pdf", "samples/endless.pdf", "samples/photo.jpg", "samples/bomb.zip", "samples/points.h")

BOOT_MS = {"builtin": 500, "kvm": 150, "tcg": 700}
BOOTS = 7
RSS_MAX = 256 * 1024            # kB, of one machine
BUSY_MAX = 288 * 1024           # kB, of one that has the largest picture in it
HOST_RSS_MAX = 512 * 1024       # kB, of all other processes of Ondol together
REWIND_SECONDS = 1.0
WARM_SECONDS = 1.5
READY_SECONDS = 15              # until the next machine is warm
TIMEOUT = 10                    # of a quarantine, if nobody says anything else
KILL_SLACK = 2.0                # seconds from the timeout until everything is gone
T_UP, T_CMD = 60, 60
MAX_IN = 32 * MIB
CGROUP, TMPFS = 96 * MIB, 64 * MIB

# What the hostile kernel does to its machine: mode, how often, processors, how many of them.  Together about a minute.
ATTACKS = (("traps", 1, 1, 1), ("disks", 1, 1, 1), ("registers", 300000, 1, 3), ("rings", 300, 1, 6), ("floods", 20000, 1, 1), ("code", 100000, 1, 4), ("code", 2000, 4, 16), ("code", 30000, 4, 4))
BARE = 64                       # MiB of memory that it has
BARE_MAX = (BARE + 64) * 1024   # kB, of the process that is its machine
T_BARE = 60
TRAPS = {**{"%s to nowhere" % w: "13 " * 10 + "13" for w in ("jump", "return")}, **{"%s what is not there" % w: "14 " * 9 + "14" for w in ("read", "write", "run")},
         **dict.fromkeys(("rdpid", "senduipi", "vmcall", "vmlaunch", "vmrun", "xgetbv", "encls", "vzeroupper", "evex", "xbegin", "ud2", "cpuid and ud2"), "6"),
         **dict.fromkeys(("fifteen prefixes", "hlt", "cli", "in", "out", "wrmsr", "rdmsr", "mov to cr3", "invlpg", "lgdt", "wbinvd", "swapgs", "sysret", "iretq to the kernel", "int 0x81"), "13"),
         "int3": "3", "division by nothing": "0", "an endless loop": "64", "fill everything": "14", "copy everything": "14", "compare everything": "14", "knocked in vain": "0"}
DISKS = {"vda read": "0", "vda write": "1", "vda write at the end": "1", "vda discard": "2", "vda flush": "0", "vdb sectors": "2048", "vdb write": "0", "vdb write in the last": "0",
         **dict.fromkeys(("vdb write over the end", "vdb write behind the end", "vdb write at 2^40", "vdb write at 2^55", "vdb write at 2^64 - 1", "vdb write half a sector", "vdb read over the end"), "1"),
         "vdb nothing known": "2", "vdb flush": "0", "vdb nothing read from behind the end": "1", "vdb still there": "0"}

OUTPUT = ("/tmp", "/var/tmp", "/run", "/dev/shm", "/dev/mqueue", "/var/lock", "/var/crash", "/home", "/srv", "/opt")
PROMPT = re.compile(rb"[#$] $")
WORDS = b"/JS /JavaScript /OpenAction /AA /Launch /URI /SubmitForm /EmbeddedFile /EmbeddedFiles /AcroForm /XFA /Metadata /Info /Author /Annots /Annot /Names /ObjStm /Encrypt /RichMedia".split()

# Files of a Windows program that every Windows has.
SYSTEM_DLLS = {"kernel32.dll", "ntdll.dll", "user32.dll", "gdi32.dll", "shell32.dll", "advapi32.dll", "bcrypt.dll", "bcryptprimitives.dll",
               "ws2_32.dll", "userenv.dll", "msvcrt.dll"}
WINDOW_DLLS = {"user32.dll", "gdi32.dll", "shell32.dll"}
NEEDED_IMPORTS = {"NtCreateFile", "CreateNamedPipeW", "GetFileInformationByHandle", "DragAcceptFiles", "StretchDIBits",
                  "GetFinalPathNameByHandleW", "CompareStringOrdinal", "SetFileInformationByHandle"}
# And this is said in the part of it that shares a folder.
IN_THE_SOURCE = (b"NtCreateFile", b"RootDirectory", b"FILE_OPEN_REPARSE_POINT", b"GetFileInformationByHandle", b"nNumberOfLinks", b"GetFinalPathNameByHandleW", b"CompareStringOrdinal",
                 b"FILE_SHARE_DELETE", b"FILE_DISPOSITION_FLAG_POSIX_SEMANTICS")
WIN_FILES = {"ondol.exe", "kernel/ondol.elf", "data/base.img", "setup-qemu-portable.ps1", "verify_windows_g17w.ps1", "g17w_attack.exe",
             "README_WINDOWS.txt"}


def check_locks():
    """The five lock files must match, and together cover this file and everything it relies on."""
    old, new = v4.check_locks()
    old = {**old, **new}
    path = os.path.join(HERE, "LOCKFILE_V5.sha256")
    if not os.path.exists(path):
        raise Failure("LOCKFILE_V5.sha256 is missing")
    new = {}
    for line in read_file(path).decode().splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if not m:
            raise Failure("LOCKFILE_V5.sha256: cannot read line %r" % line)
        name = os.path.normpath(m[2])
        new[name] = m[1]
        full = os.path.join(HERE, name)
        if not os.path.isfile(full) or sha256(read_file(full)) != m[1]:
            raise Failure("%s does not match LOCKFILE_V5.sha256" % name)
    needed = [os.path.basename(os.path.abspath(__file__)), "verify_commercial.py"]
    needed += ["targets_v5/" + n for n in ("evil_kernel.c", "evil_qemu.py", "pe.py", "samples.py")]
    needed += ["targets_v5/guest/" + n for n in GUEST] + ["targets_v5/windows/" + n for n in WINDOWS]
    for name in needed:
        if name not in new:
            raise Failure("LOCKFILE_V5.sha256 does not cover %s" % name)
    return old, new


# --------------------------------------------------------------------------
# Processes


def proc(pid, name):
    try:
        return read_file("/proc/%s/%s" % (pid, name))
    except OSError:
        return b""


def fields(pid):
    return dict(l.split(":", 1) for l in proc(pid, "status").decode("latin-1").splitlines() if ":" in l)


def gone(pid):
    f = fields(pid)
    return not f or f["State"].strip()[0] in "ZX"


class Tracer(ctypes.Structure):
    _fields_ = [("op", ctypes.c_uint8), ("arch", ctypes.c_uint32), ("rip", ctypes.c_uint64), ("rsp", ctypes.c_uint64), ("nr", ctypes.c_uint64), ("args", ctypes.c_uint64 * 6), ("rest", ctypes.c_uint64 * 4)]


def made_permanent(pid, path, work):
    """How often a process asks the system to write this file out, and gets it, while `work` is done."""
    libc = ctypes.CDLL(None, use_errno=True)
    SYSCALL, DETACH, SEIZE, INTERRUPT, GETEVENTMSG, GET_SYSCALL_INFO = 24, 17, 0x4206, 0x4207, 0x4201, 0x420e
    trace = lambda what, tid, addr=0, data=None: libc.ptrace(ctypes.c_long(what), ctypes.c_long(tid), ctypes.c_void_p(addr), data if data is not None else ctypes.c_void_p(0))
    threads, waits, count, failed = set(), {}, 0, []

    def job():
        try:
            work()
        except Exception as e:
            failed.append(e)
    for t in os.listdir("/proc/%d/task" % pid):
        if trace(SEIZE, int(t), 0, ctypes.c_void_p(1 | 8)) == 0:       # TRACESYSGOOD, TRACECLONE
            threads.add(int(t))
            trace(INTERRUPT, int(t))
    if not threads:
        raise Failure("cannot look into process %d: %s" % (pid, os.strerror(ctypes.get_errno())))
    worker = threading.Thread(target=job)
    worker.start()
    leaving = False
    while threads:
        if not leaving and not worker.is_alive():
            leaving = True
            for t in threads:
                trace(INTERRUPT, t)
        for t in list(threads):
            try:
                got, status = os.waitpid(t, os.WNOHANG | 0x40000000)        # __WALL
            except ChildProcessError:
                got, status = t, 0
            if not got:
                continue
            if not os.WIFSTOPPED(status):
                threads.discard(t)
                continue
            what, event = os.WSTOPSIG(status), status >> 16
            if event == 3:          # a new thread, which is traced too
                new = ctypes.c_ulong()
                trace(GETEVENTMSG, t, 0, ctypes.byref(new))
                threads.add(new.value)
            if what == signal.SIGTRAP | 0x80:
                i = Tracer()
                trace(GET_SYSCALL_INFO, t, ctypes.sizeof(i), ctypes.byref(i))
                if i.op == 1 and i.nr in (74, 75):      # fsync, fdatasync
                    with contextlib.suppress(OSError):
                        waits[t] = os.readlink("/proc/%d/fd/%d" % (pid, i.args[0])) == path
                elif i.op == 2:
                    count += waits.pop(t, False) and i.nr == 0      # here that is what it gave back
            if leaving:
                trace(DETACH, t)
                threads.discard(t)
            else:
                trace(SYSCALL, t, 0, ctypes.c_void_p(what if not event and what not in (signal.SIGTRAP, signal.SIGTRAP | 0x80) else 0))
        time.sleep(0.0001)
    worker.join()
    if failed:
        raise failed[0]
    return count


def first_line(p, timeout=120):
    """What a command that goes on says first."""
    out, end = b"", time.monotonic() + timeout
    while not out.endswith(b"\n"):
        if not select.select([p.stdout], [], [], max(0, end - time.monotonic()))[0]:
            raise Failure("a command that should say something is silent: %r" % out)
        data = os.read(p.stdout.fileno(), 1)
        if not data:
            break
        out += data
    return out


def finish(p, timeout=30):
    """Waits for a command that has been told to end."""
    try:
        return p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        raise Failure("a command does not end, or something that it has started still holds its output") from None


def started(pid):
    """When a process was started, on the clock CLOCK_BOOTTIME."""
    return int(proc(pid, "stat").rsplit(b")", 1)[1].split()[19]) / os.sysconf("SC_CLK_TCK")


class Seen:
    def __init__(self, pid, f):
        self.pid, self.name, self.argv = pid, f["Name"].strip(), []
        self.begin()

    def begin(self):
        self.rss, self.files, self.environ, self.sealed = 0, set(), b"", False

    @property
    def qemu(self):
        return self.name.startswith("qemu-system")

    @property
    def machine(self):
        """The process that is a machine; not a QEMU that only answers a question."""
        return "-chardev" in self.argv if self.qemu else self.argv[1:2] == ["--machine"]


def sealed(pid):
    """Has every thread given up what it does not need?  A filter for system calls, and no new rights by a program."""
    try:
        threads = os.listdir("/proc/%d/task" % pid)
    except OSError:
        return False
    all_ = [f for t in threads for f in [fields("%d/task/%s" % (pid, t))] if f]
    return bool(all_) and all((f.get("Seccomp", "").strip(), f.get("NoNewPrivs", "").strip()) == ("2", "1") for f in all_)


class Watch(threading.Thread):
    """Looks at all processes of one user, fifty times a second."""

    def __init__(self, uid):
        super().__init__(daemon=True)
        self.uid, self.lock, self.seen, self.now = str(uid), threading.Lock(), {}, {}
        self.most = 0           # kB of all processes together that are not machines
        self.with_qemu, self.strays = False, set()
        self.done = False
        self.start()

    def run(self):
        while not self.done:
            self.look()
            time.sleep(0.02)

    def look(self):
        now, other = {}, 0
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            f = fields(pid)
            if f.get("Uid", "").split()[:1] != [self.uid] or f["State"].strip()[0] in "ZX":
                continue
            pid = int(pid)
            key = (pid, f["Name"].strip())
            s = self.seen.get(key) or Seen(pid, f)
            argv = [a.decode("utf-8", "replace") for a in proc(pid, "cmdline").split(b"\0")[:-1]]
            if argv and argv != s.argv:         # another program by now, or its first moment, when it still was a copy of who began it
                s.argv, f = argv, fields(pid)
                s.begin()
            rss = int(f.get("VmRSS", "0 kB").split()[0])
            s.rss = max(s.rss, rss)
            s.environ = s.environ or proc(pid, "environ")
            if s.qemu and not self.with_qemu:
                self.strays.add(" ".join(s.argv)[:200] or s.name)
            if s.machine:
                s.sealed = sealed(pid) or s.sealed and gone(pid)
                try:
                    for fd in os.listdir("/proc/%d/fd" % pid):
                        s.files.add(os.readlink("/proc/%d/fd/%s" % (pid, fd)))
                except OSError:
                    pass
            else:
                other += rss
            now[key] = s
        with self.lock:
            self.seen.update(now)
            self.now = now
            self.most = max(self.most, other)

    def fresh(self):
        """Forget what was; returns nothing."""
        with self.lock:
            self.seen, self.most = dict(self.now), 0

    def machines(self, since=()):
        with self.lock:
            return [s for s in self.seen.values() if s.machine and s.pid not in since]

    def alive(self):
        with self.lock:
            return list(self.now.values())


def wait_for(test, seconds, step=0.02):
    end = time.monotonic() + seconds
    while True:
        r = test()
        if r or time.monotonic() > end:
            return r
        time.sleep(step)


Result = collections.namedtuple("Result", "code out err seconds")


class Term:
    """A terminal with `ondol` in it."""

    def __init__(self, box, args, rows=24, columns=80):
        self.master, slave = pty.openpty()
        self.size(rows, columns)
        self.before = termios.tcgetattr(slave)
        self.slave = slave
        os.fchown(slave, box.uid, -1)

        def own():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        self.proc = box.popen(args, stdin=slave, stdout=slave, stderr=slave, preexec_fn=own)
        self.buf, self.cond, self.eof = bytearray(), threading.Condition(), False
        self.scale = box.scale
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        while True:
            try:
                data = os.read(self.master, 65536)
            except OSError:
                data = b""
            with self.cond:
                self.buf += data
                self.eof = self.eof or not data
                self.cond.notify_all()
            if not data:
                return

    def size(self, rows, columns):
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("<4H", rows, columns, 0, 0))

    def type(self, data):
        data = data.encode() if isinstance(data, str) else data
        while data:
            data = data[os.write(self.master, data):]

    def expect(self, pattern, timeout=T_CMD, start=0):
        """Wait for a pattern behind `start`; returns the match."""
        pattern = re.compile(pattern) if isinstance(pattern, bytes) else pattern
        end = time.monotonic() + timeout * self.scale
        with self.cond:
            while True:
                text = v1.ANSI.sub(b"", bytes(self.buf[start:]))
                m = pattern.search(text)
                if m:
                    return m
                left = end - time.monotonic()
                if self.eof or left <= 0 or self.proc.poll() is not None and not self.cond.wait(0.3):
                    raise Failure("no %r on the terminal%s: %r" % (pattern.pattern, "" if left > 0 else " in time", text[-600:]))
                self.cond.wait(min(left, 0.2))

    def ask(self, line, timeout=T_CMD):
        """Type a line at the prompt; returns what it printed."""
        tag = secrets.token_hex(4)
        start = len(self.buf)
        # The echo of the typed line has quotes inside the marks, the output has not.
        self.type("s=$?; echo \"@@\"B%s; (exit $s); %s; echo \"@@\"E%s:$?\n" % (tag, line, tag))
        m = self.expect(rb"(?s)@@B%s\r?\n(.*)@@E%s:(\d+)\r?\n" % (tag.encode(), tag.encode()), timeout, start)
        self.expect(PROMPT, timeout, start)
        return m[1].replace(b"\r", b"").decode("utf-8", "replace"), int(m[2])

    def wait(self, timeout=20):
        try:
            return self.proc.wait(timeout * self.scale)
        except subprocess.TimeoutExpired:
            return None

    def restored(self):
        return termios.tcgetattr(self.slave) == self.before

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        for fd in (self.slave, self.master):
            with contextlib.suppress(OSError):
                os.close(fd)


class Box:
    """One copy of the Linux bundle and the user it belongs to."""

    all = []

    def __init__(self, verifier, name, folder=None):
        self.v, self.uid, self.scale = verifier, verifier.uid, verifier.scale
        self.top = os.path.join(verifier.workdir, "w", name)
        self.root = os.path.join(self.top, *(folder or ("ondol",)))
        self.home = os.path.join(self.top, "home")
        os.makedirs(self.home)
        os.makedirs(os.path.dirname(self.root), exist_ok=True)
        shutil.copytree(verifier.linux, self.root)
        self.own(self.root)
        os.chmod(self.home, 0o555)
        self.env = {"HOME": self.home, "TMPDIR": self.home, "PATH": verifier.nothing, "LANG": "C.UTF-8", "TERM": "xterm"}
        Box.all.append(self)

    def own(self, *paths):
        for path in paths:
            os.chown(path, self.uid, self.uid, follow_symlinks=False)
            for folder, folders, files in os.walk(path):
                for n in folders + files:
                    os.chown(os.path.join(folder, n), self.uid, self.uid, follow_symlinks=False)

    def folder(self, name, mode=0o755):
        path = os.path.join(self.top, name)
        os.makedirs(path, exist_ok=True)
        os.chmod(path, mode)
        self.own(path)
        return path

    def popen(self, args, uid=None, env=None, program=None, **more):
        uid = self.uid if uid is None else uid
        for k in ("stdin", "stdout", "stderr"):
            more.setdefault(k, subprocess.PIPE)
        return subprocess.Popen([program or os.path.join(self.root, "ondol"), *args], user=uid, group=uid, extra_groups=[],
                                env={**self.env, **(env or {})}, cwd="/", **more)

    def ondol(self, *args, data=b"", timeout=T_CMD, **more):
        t = time.monotonic()
        p = self.popen(args, **more)
        try:
            out, err = p.communicate(data, timeout * self.scale)
        except subprocess.TimeoutExpired:
            p.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                p.communicate(timeout=2)
            for f in (p.stdout, p.stderr):
                f.close()
            raise Failure("`ondol %s` did not end within %.0f s" % (" ".join(args)[:200], timeout * self.scale))
        return Result(p.returncode, out, err, time.monotonic() - t)

    def good(self, *args, **more):
        r = self.ondol(*args, **more)
        if r.code:
            raise Failure("`ondol %s` ended with %d: %s" % (" ".join(args)[:200], r.code, r.err[-800:].decode("utf-8", "replace")))
        return r

    def sh(self, script, *args, instance="main", **more):
        """Run a shell script in the guest; it must work.  Returns its output."""
        return self.good("run", "--instance", instance, "--", "sh", "-c", script, "sh", *args, **more).out.decode("utf-8", "replace")

    def put(self, name, data, instance="main"):
        self.sh('cat > "$1"', name, data=data, instance=instance)

    def json(self, *args, **more):
        r = self.ondol(*args, "--json", **more)
        try:
            return json.loads(r.out)
        except ValueError:
            raise Failure("`ondol %s --json` printed %r (exit %d, %r)" % (" ".join(args)[:200], r.out[:300], r.code, r.err[-300:]))

    def status(self, instance="main"):
        return self.json("status", "--instance", instance)

    def machine(self, instance="main"):
        return self.status(instance)["machine_pid"]

    def with_qemu(self):
        """From now on its machines are those of QEMU."""
        self.v.watch.with_qemu = True
        self.env.update(PATH=self.v.path, ONDOL_ENGINE="qemu")

    def without_qemu(self):
        self.env["PATH"] = self.v.nothing
        del self.env["ONDOL_ENGINE"]
        self.v.watch.with_qemu = False

    def down(self, instance="main"):
        self.good("down", "--instance", instance)

    def evil(self, **order):
        """Put a guest that was taken over into the place of QEMU, which is what this user wants now."""
        self.with_qemu()
        folder = os.path.join(self.root, "runtime/qemu")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, "qemu-system-x86_64")
        if not os.path.exists(path):
            text = read_file(os.path.join(HERE, "targets_v5/evil_qemu.py"))
            with open(path, "wb") as f:
                f.write(b"#!" + sys.executable.encode() + b"\n" + text.split(b"\n", 1)[1])
            os.chmod(path, 0o755)
        with open(folder + "/evil.json", "w") as f:
            json.dump(order, f)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(folder + "/evil.log")
        self.own(os.path.join(self.root, "runtime"))

    def evil_log(self):
        try:
            return [json.loads(l) for l in read_file(self.root + "/runtime/qemu/evil.log").splitlines()]
        except OSError:
            return []

    def honest(self):
        shutil.rmtree(self.root + "/runtime")
        self.without_qemu()


def tree(top, contents=True):
    """Everything below a folder, to be compared."""
    out = []
    for folder, folders, files in os.walk(top):
        for n in sorted(folders + files):
            p = os.path.join(folder, n)
            s = os.lstat(p)
            what = os.readlink(p) if stat.S_ISLNK(s.st_mode) else sha256(read_file(p)) if stat.S_ISREG(s.st_mode) and contents else ""
            out.append((os.path.relpath(p, top), stat.S_IFMT(s.st_mode), stat.S_IMODE(s.st_mode), what))
    return sorted(out)


def options(argv, flag):
    return [b for a, b in zip(argv, argv[1:]) if a == flag]


Given = collections.namedtuple("Given", "ports network disks rest")


def given(argv):
    """What a machine has got, from its command line: its channels, everything that has to do with a network, its disks (with
    True if it may write to them), and what no machine should have."""
    if argv[1:2] == ["--machine"]:
        pairs = list(zip(argv[2::2], argv[3::2]))
        of = lambda *names: [(v, k) for k, v in pairs if k in names]
        return Given({v.partition("=")[0] for v, _ in of("--port")}, [v for v, _ in of("--net") if v != "none"] or ["nothing is said"] * (not of("--net")),
                     [(v, k == "--disk") for v, k in of("--disk", "--read-only")],
                     [k for k, _ in pairs if k not in ("--processors", "--memory", "--net", "--console", "--disk", "--read-only", "--port", "--kernel", "--append")] + argv[-1:] * (len(argv) % 2))
    network = [a for a in argv if re.search(r"virtio-net|e1000|rtl8139|vhost|^user,|^tap|hostfwd|slirp", a)] + options(argv, "-netdev")
    network += [a for a in options(argv, "-nic") if a != "none"] or ["nothing is said"] * (not options(argv, "-nic") and not network)
    return Given({m[1] for a in options(argv, "-device") for m in [re.match(r"virtserialport,.*\bname=([\w.]+)", a)] if m}, network,
                 [(a, not re.search(r"read-?only=(on|true)|\"read-only\": ?true", a)) for a in options(argv, "-drive") + options(argv, "-blockdev")],
                 [a for a in argv if re.search(r"virtio-9p|vhost-user|virtfs|fsdev|usb|vfio|hda|cdrom", a)])


# --------------------------------------------------------------------------


class Verifier(v4.Verifier):
    """check() and same() are those of v1."""

    GATES = tuple(PARTS)

    def __init__(self, seed, mkdist, dist, workdir, scale, parts):
        self.seed, self.mkdist, self.dist, self.workdir, self.scale, self.parts = seed, mkdist, dist, workdir, scale, parts
        self.rng = random.Random("ondol5-files-" + seed)
        self.late = random.Random("ondol5-late-" + seed)
        self.failed, self.passed = collections.defaultdict(list), collections.Counter()
        self.gate = None
        self.uid = 61000 + secrets.randbelow(4000) * 2      # nobody else's; the next one is a stranger
        self.path = os.environ.get("PATH", "/usr/bin:/bin")
        self.nothing = os.path.join(workdir, "w", "bin")    # what the user of the test has as PATH
        self.linux, self.windows = os.path.join(dist, "ondol-linux"), os.path.join(dist, "ondol-win64")
        self.boxes = {}
        self.watch = None
        self.quarantines = 0
        self.accel = "tcg"      # of QEMU
        self.table = collections.OrderedDict()      # what the final report wants to know

    def same(self, got, want, what):
        """The one of v1 puts texts into files as Latin-1; this way the bytes are right."""
        return super().same(*(x.encode("utf-8", "surrogateescape").decode("latin-1") for x in (got, want)), what)

    def run(self, gates):
        results = {}
        self.build()
        self.watch = Watch(self.uid)
        for gate in gates:
            self.gate = gate
            log("\n%s" % gate)
            at = time.monotonic()
            for part in PARTS[gate]:
                if part not in self.parts:
                    continue
                t = time.monotonic()
                log(" %s" % part)
                try:
                    getattr(self, "part_" + part)()
                except Failure as e:
                    self.check(False, "the part `%s` came to its end" % part, str(e))
                except Exception:
                    self.check(False, "the part `%s` came to its end" % part, "error in the verifier or an answer of a strange kind\n" + traceback.format_exc())
                self.tidy(part)
                log("  ....  %.1f s" % (time.monotonic() - t))
            results[gate] = not self.failed[gate] and self.passed[gate] > 0
            log("%s %s  %d checks passed, %d failed, %.0f s" % (gate, "PASS" if results[gate] else "FAIL", self.passed[gate], len(self.failed[gate]),
                                                                time.monotonic() - at))
        self.clean()
        for k, x in self.table.items():
            log("table %s: %s" % (k, x))
        return results

    def build(self):
        t = time.monotonic()
        r = subprocess.run([self.mkdist, "--out", self.dist], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        with open(os.path.join(self.workdir, "mkdist.log"), "wb") as f:
            f.write(r.stdout)
        if r.returncode:
            raise Failure("mkdist failed:\n" + r.stdout[-3000:].decode("utf-8", "replace"))
        log("mkdist: %.0f s" % (time.monotonic() - t))
        # The user of the bundle must get to it.
        os.makedirs(self.nothing)
        for folder, _, files in os.walk(self.linux):
            for n in files:
                if not os.stat(os.path.join(folder, n)).st_mode & 0o444:
                    raise Failure("%s cannot be read" % n)
        try:
            subprocess.run(["test", "-r", os.path.join(self.workdir, "w")], user=self.uid, group=self.uid, extra_groups=[], check=True)
        except subprocess.CalledProcessError:
            raise Failure("another user cannot get into %s; use --workdir" % self.workdir)
        self.accel = "tcg"
        try:
            # The user of the test is nobody's friend: only what everybody may open counts.
            if os.stat("/dev/kvm").st_mode & 0o006 == 0o006:
                os.close(os.open("/dev/kvm", os.O_RDWR))
                self.accel = "kvm"
        except OSError:
            pass
        log("accelerator that QEMU can have: %s; Ondol does without" % self.accel)

    def box(self, name="main", folder=None):
        if name not in self.boxes:
            self.boxes[name] = Box(self, name, folder)
        return self.boxes[name]

    def ours(self):
        return [s for s in self.watch.alive() if not gone(s.pid)]

    def tidy(self, part):
        """Nothing goes on when a part is over; what is left is a mistake of its own."""
        for b in self.boxes.values():
            state = os.path.join(b.root, "state")
            for name in sorted(os.listdir(state)) if os.path.isdir(state) else ():
                with contextlib.suppress(Failure):
                    b.ondol("down", "--instance", name)
        left = wait_for(lambda: not self.ours(), 5) or [" ".join(s.argv)[:120] or s.name for s in self.ours()]
        self.check(left is True, "no process is left behind", "" if left is True else "; ".join(left))
        self.kill_all()
        self.watch.look()
        self.check(not self.watch.strays, "no QEMU was started where nobody has asked for it", "; ".join(self.watch.strays)[:300])
        self.watch.with_qemu = False
        self.watch.strays.clear()
        self.watch.fresh()

    def slay(self, pid):
        """Ends a process that Ondol has named, if it is one of Ondol at all."""
        if fields(pid).get("Uid", "").split()[:1] != [str(self.uid)]:
            raise Failure("process %s is none of Ondol's" % pid)
        os.kill(pid, signal.SIGKILL)

    def kill_all(self):
        for pid in os.listdir("/proc"):
            if pid.isdigit() and fields(pid).get("Uid", "").split()[:1] == [str(self.uid)]:
                with contextlib.suppress(OSError):
                    os.kill(int(pid), signal.SIGKILL)

    def clean(self):
        if self.watch:
            self.watch.done = True
        self.kill_all()

    def report(self, name, value):
        self.table[name] = value

    # -- G16 -------------------------------------------------------------

    def part_boot(self):
        b = self.box()
        t = time.monotonic()
        b.good("up")
        log("  ....  the first start, which makes the disk, took %.2f s" % (time.monotonic() - t))
        s = b.status()
        argv = self.argv(s["machine_pid"])
        self.check(s["state"] == "up" and s["accel"] == "builtin" and argv[1:2] == ["--machine"], "without QEMU the machine is a process of Ondol, and `status` says so", "%s, %s" % (s["accel"], argv[:4]))
        g = given(argv)
        self.check(g.ports == {"ondol.ch0"} and not g.network and not g.rest and [w for _, w in g.disks] == [False, True] and g.disks[0][0].endswith("base.img") and g.disks[1][0].endswith("main.img"),
                   "it has one channel, no network, a disk that it cannot write and one that it can", str(g))
        self.check([os.path.basename(a) for a in options(argv, "--kernel")] == ["ondol.elf"], "and gets the kernel directly", str(options(argv, "--kernel")))
        self.check(sealed(s["machine_pid"]), "all of its threads have given up the system calls that they do not need")
        self.watch.look()
        m = next(m for m in self.watch.machines() if m.pid == s["machine_pid"])
        self.check(not [f for f in m.files if re.search("kvm|vhost|/net/tun", f)], "it uses nothing that the processor or the system has for virtual machines", str(sorted(m.files))[:300])
        self.permanent(b)
        b.down()
        self.boot(b, "builtin")

    def permanent(self, b):
        n = made_permanent(b.machine(), b.root + "/data/main.img", lambda: b.sh("echo $1 > /root/kept; sync /root/kept", "x" * 5000))
        self.check(n, "what the guest makes permanent is made permanent by the host", "%d times" % n)

    @staticmethod
    def argv(pid):
        return [a.decode("utf-8", "replace") for a in proc(pid, "cmdline").split(b"\0")[:-1]]

    def boot(self, b, accel):
        times, whole = [], []
        for _ in range(BOOTS):
            n = self.late.randrange(10 ** 6)
            t = time.monotonic()
            term = Term(b, ["shell"])
            try:
                term.expect(PROMPT, T_UP)
                term.type("echo $((%d * 3))\n" % n)
                term.expect(rb"\n%d\r?\n" % (n * 3))
                now = time.clock_gettime(time.CLOCK_BOOTTIME)
                whole.append((time.monotonic() - t) * 1000)
                times.append((now - started(b.machine())) * 1000)
                term.type("exit\n")
                code = term.wait()
                if code != 0:
                    raise Failure("`exit` in the shell: exit code %s" % code)
            finally:
                term.close()
            b.down()
        median = statistics.median(times)
        self.check(median <= BOOT_MS[accel] * self.scale, "from the start of the machine to a shell that answers, median of %d, %s" % (BOOTS, accel),
                   "%.0f ms, at most %d ms (%s); with the launcher %.0f ms" % (median, BOOT_MS[accel], " ".join("%.0f" % x for x in times), statistics.median(whole)))
        self.report("G16 boot, %s" % accel, "%.0f ms (limit %d)" % (median, BOOT_MS[accel]))

    def part_qemu(self):
        """Some have a processor that can do more, or want to compare."""
        b = self.box("qemu")
        b.with_qemu()
        share = b.folder("share")
        b.good("up", "--mount", share)
        s = b.status()
        argv = self.argv(s["machine_pid"])
        accel = (options(argv, "-accel") or [""])[0].split(",")
        self.check(s["state"] == "up" and s["accel"] == accel[0] == self.accel, "ONDOL_ENGINE=qemu: the accelerator is %s, and `status` says so" % self.accel, "%s, -accel %s" % (s["accel"], options(argv, "-accel")))
        if self.accel == "tcg":
            self.check("thread=multi" in accel, "TCG with a thread for every processor")
        self.check(any(os.path.basename(a) == "ondol.elf" for a in options(argv, "-kernel")), "QEMU gets the kernel directly", str(options(argv, "-kernel"))[-80:])
        loose = [a for a in argv if re.search(r"cache=unsafe|no-flush\"?[=:] ?(on|true)|snapshot=on|^-snapshot$", a)]
        self.check(not loose, "what the guest makes permanent is made permanent by QEMU", str(loose))
        g = given(argv)
        self.check(g.ports == {"ondol.ch0", "ondol.ch1"} and not g.network and not any(share in a for a in argv), "with --mount there is a channel for files, and QEMU does not know the folder", str(g))
        n = self.late.randrange(10 ** 9)
        r = b.ondol("run", "--", "sh", "-c", "cat > /mnt/host/there; sha256sum < /mnt/host/there; exit 9", data=b"%d" % n)
        self.check(r.code == 9 and r.out[:64].decode() == sha256(b"%d" % n) and read_file(share + "/there") == b"%d" % n, "commands and files get through", repr(r)[:300])
        b.sh("echo one > /root/x")
        b.good("snap", "one")
        b.sh("echo two > /root/x")
        t = b.good("rewind", "one").seconds
        self.permanent(b)
        self.check(b.sh("cat /root/x") == "one\n" and t <= REWIND_SECONDS * self.scale, "and back in time", "%.0f ms" % (t * 1000))
        pid = b.machine()
        self.slay(b.status()["daemon_pid"])
        self.check(wait_for(lambda: gone(pid), 5), "no QEMU without the process that owns it")
        self.boot(b, self.accel)
        self.watch.look()
        self.watch.fresh()
        pdf, pages = samples.pdf(self.rng, 2)
        files, out = self.inputs({"two.pdf": pdf}), b.folder("out")
        r, j, made = self.quarantine(b, files["two.pdf"], out + "/two.pdf")
        if self.check(r.code == 0 and list(made) == ["two.pdf"], "quarantine", "%.1f s, exit code %d" % (r.seconds, r.code)):
            self.shows(made["two.pdf"], ".pdf", pages, "its result")
        self.isolation(b, files, 1)
        b.without_qemu()

    def part_four(self):
        b = self.box()
        names = ["one", "two", "three", "four"]
        t = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            codes = [r.code for r in pool.map(lambda n: b.ondol("up", "--instance", n), names)]
            self.check(codes == [0] * 4, "four instances start at the same time", "exit codes %s, %.1f s" % (codes, time.monotonic() - t))
            seeds = {n: self.late.randrange(1 << 40) for n in names}

            def work(n):
                return b.sh("echo $1 > /root/mine; echo $1 > /tmp/mine; mkdir /etc/of-$2; (exec -a busy-$2 sleep 300 || exec sleep 30$3) > /dev/null 2>&1 & "
                            "python3 -c 'import hashlib, sys; x = sys.argv[1].encode()\nfor _ in range(60000): x = hashlib.sha256(x).digest()\nprint(x.hex())' $1; "
                            "cat /root/mine /tmp/mine; ls -d /etc/of-*; sync", str(seeds[n]), n, str(names.index(n)), instance=n)
            outs = dict(zip(names, pool.map(work, names)))
        for n in names:
            x = str(seeds[n]).encode()
            for _ in range(60000):
                x = hashlib.sha256(x).digest()
            self.check(outs[n] == "%s\n%d\n%d\n/etc/of-%s\n" % (x.hex(), seeds[n], seeds[n], n), "instance %s computes its own and sees nothing of the others" % n,
                       "" if outs[n].startswith(x.hex()) else repr(outs[n][:300]))
        pids = {n: b.machine(n) for n in names}
        rss = {n: int(fields(p)["VmRSS"].split()[0]) for n, p in pids.items()}
        self.check(len(set(pids.values())) == 4 and max(rss.values()) <= RSS_MAX, "each needs at most %d MiB" % (RSS_MAX >> 10),
                   ", ".join("%s %d MiB" % (n, r >> 10) for n, r in rss.items()))
        self.report("G16 four instances", " / ".join("%d MiB" % (r >> 10) for r in rss.values()))
        self.slay(pids["two"])
        self.check(wait_for(lambda: b.status("two")["state"] == "down", 5 * self.scale), "`status` notices that a machine was killed")
        ok = [b.sh("cat /root/mine", instance=n) == "%d\n" % seeds[n] for n in names if n != "two"]
        self.check(all(ok), "the other three do not care")
        self.check(b.sh("cat /root/mine; ls /tmp/mine 2>&1 | grep -c '^/tmp/mine$' || :", instance="two") == "%d\n0\n" % seeds["two"], "it comes back with what had reached its disk")
        # The launcher dies: its machine must not stay.
        s = b.status("three")
        self.slay(s["daemon_pid"])
        self.check(wait_for(lambda: gone(s["machine_pid"]), 5), "no machine without the process that owns it")
        self.check(b.sh("cat /root/mine", instance="three") == "%d\n" % seeds["three"], "and the instance starts again")
        for n in names:
            pid = b.machine(n)
            r = b.ondol("down", "--instance", n)
            if not self.check(r.code == 0 and gone(pid) and b.status(n) == {"instance": n, "state": "down", "machine_pid": None, "daemon_pid": None, "accel": None, "socket": None},
                              "`down` of %s" % n):
                break
        self.check(b.ondol("down", "--instance", "four").code == 0, "`down` of an instance that is down")
        bad = {n: b.ondol("up", "--instance", n).code for n in ("..", "a/b", "", "A", "x" * 33, "a b", "-x")}
        self.check(set(bad.values()) == {2}, "names that no instance may have", str(bad))

    def part_rewind(self):
        b = self.box("rewind")              # what it leaves behind is a system without git
        b.put("/root/tree.py", read_file(HERE + "/targets_v5/guest/tree.py"))
        b.sh("python3 /root/tree.py make $1", self.seed, timeout=120)
        first = b.sh("python3 /root/tree.py sum")
        r = b.ondol("snap", "처음")
        self.check(r.code == 2, "a name that no snapshot may have", str(r.code))
        t = b.good("snap", "first").seconds
        self.report("G16 snap", "%.0f ms (no limit of its own)" % (t * 1000))
        self.check(b.ondol("snap", "first").code == 1, "a name that is taken")
        b.sh("python3 /root/tree.py change $1", self.seed, timeout=120)
        second = b.sh("python3 /root/tree.py sum")
        self.check(first != second and len(first) > 20000, "the tree was changed", "%d and %d lines" % (first.count("\n"), second.count("\n")))
        b.good("snap", "second")
        self.check(b.json("snaps") == [{"name": "first"}, {"name": "second"}], "`snaps` knows both, in their order")
        self.check(b.ondol("rewind", "nothing").code == 1 and b.sh("python3 /root/tree.py sum") == second, "a name that does not exist changes nothing")
        # Programs of the time that is to be forgotten.
        sleeper = b.popen(["run", "--", "sh", "-c", "echo running; while :; do echo x >> /root/tree/late; sleep 0.01; done"])
        if first_line(sleeper) != b"running\n":
            raise Failure("a program that keeps writing does not start")
        term = Term(b, ["shell"])
        try:
            term.expect(PROMPT)
            took = []
            r = b.good("rewind", "first")
            took.append(r.seconds)
            self.check(wait_for(lambda: sleeper.poll() is not None, 5) and sleeper.returncode != 0, "programs that ran are gone", "exit code %s" % sleeper.returncode)
            self.check(term.wait(5) not in (0, None) and term.restored(), "an open shell ends, and leaves its terminal in order")
        finally:
            term.close()
            sleeper.kill()
            finish(sleeper)
        self.same(b.sh("python3 /root/tree.py sum"), first, "everything is as it was at the first snapshot")
        r = b.sh("git --version | cut -c 1-11; grep -c mallory /etc/passwd; pidof sleep | wc -w; ls /root/tree/late 2>/dev/null | wc -l")
        self.check(r == "git version\n0\n0\n0\n", "the system's own files too", repr(r))
        took.append(b.good("rewind", "second").seconds)
        self.same(b.sh("python3 /root/tree.py sum"), second, "and forward to the second")
        # The power goes just after it was promised.
        for name, want in (("first", first), ("second", second)):
            pid = b.machine()
            took.append(b.good("rewind", name).seconds)
            self.slay(pid)
            wait_for(lambda: b.status()["state"] == "down", 5)
            self.same(b.sh("python3 /root/tree.py sum"), want, "a power cut right after `rewind %s`" % name)
        b.sh("echo third > /root/third")
        pid = b.machine()
        b.good("snap", "third")
        self.slay(pid)
        wait_for(lambda: b.status()["state"] == "down", 5)
        b.sh("rm -r /root/third /root/tree")
        took.append(b.good("rewind", "third").seconds)
        self.check(b.sh("cat /root/third; python3 /root/tree.py sum | grep -c /root/tree/") == "third\n%d\n" % second.count("/root/tree/"), "a power cut right after `snap`")
        # While somebody is writing: a snapshot is one moment.  Money goes from one end of a file of 12 MB to the other.
        # Of a system that does not hold it still, one in three is torn.
        many = 10
        writer = b.popen(["run", "--", "python3", "-c", "import sqlite3\nd = sqlite3.connect('/root/bank.db')\nd.execute('CREATE TABLE a(id INTEGER PRIMARY KEY, n INT)')\n"
                          "d.executemany('INSERT INTO a VALUES(?, 100)', [(i,) for i in range(50)])\nd.execute('CREATE TABLE pad(x BLOB)')\n"
                          "d.executemany('INSERT INTO pad VALUES(randomblob(1000000))', [()] * 12)\nd.execute('CREATE TABLE z(id INTEGER PRIMARY KEY, n INT)')\n"
                          "d.executemany('INSERT INTO z VALUES(?, 100)', [(i,) for i in range(50)]); d.commit(); print('ready', flush=True)\ni = 0\nwhile True:\n"
                          "    i += 1; d.execute('UPDATE a SET n = n - 1 WHERE id = ?', (i % 50,)); d.execute('UPDATE z SET n = n + 1 WHERE id = ?', (i * 7 % 50,)); d.commit()"])
        first_line(writer)
        bank = ("import sqlite3; d = sqlite3.connect('/root/bank.db'); print(*d.execute('PRAGMA integrity_check').fetchone(), "
                "*d.execute('SELECT (SELECT sum(n) FROM a) + (SELECT sum(n) FROM z), (SELECT count(*) FROM z), (SELECT sum(length(x)) FROM pad)').fetchone())")
        for i in range(many):
            b.good("snap", "busy-%d" % i)
            time.sleep(0.2)
        good = []
        for i in range(many):
            took.append(b.good("rewind", "busy-%d" % i).seconds)
            good.append(b.sh('python3 -c "$1"', bank))
        writer.kill()
        finish(writer)
        self.check(good == ["ok 10000 50 12000000\n"] * many, "%d snapshots while a database is being written" % many, repr([g for g in good if g != "ok 10000 50 12000000\n"] or good[0]))
        b.down()
        self.check(b.sh("cat /root/third") == "third\n" and [x["name"] for x in b.json("snaps")] == ["first", "second", "third"] + ["busy-%d" % i for i in range(many)],
                   "snapshots are still there after the machine was off")
        self.check(max(took) <= REWIND_SECONDS * self.scale, "each of the %d rewinds took less than %.0f s" % (len(took), REWIND_SECONDS), " ".join("%.0f" % (x * 1000) for x in took) + " ms")
        self.report("G16 rewind", "%.0f ms at most (limit %.0f)" % (max(took) * 1000, REWIND_SECONDS * 1000))

    def part_warm(self):
        b = self.box()
        pdf, pages = samples.pdf(self.rng, 1)
        path = self.inputs({"one.pdf": pdf})["one.pdf"]
        out = b.folder("out")
        self.check(b.json("drop", "--status")["state"] == "off", "no warm machine yet")
        server = b.popen(["drop", "--serve"])
        try:
            status = lambda: b.json("drop", "--status")

            def ready(but=()):
                def look():
                    s = status()
                    return s["state"] == "ready" and s["machine_pid"] not in but and s
                s = wait_for(look, READY_SECONDS * self.scale, 0.1)
                if not s:
                    raise Failure("no warm machine within %d s: %s" % (READY_SECONDS, status()))
                return s["machine_pid"]
            ready()
            doors = [os.path.join(d, n) for d, _, fs in os.walk(b.root) for n in fs if stat.S_ISSOCK(os.lstat(os.path.join(d, n)).st_mode)]
            modes = [(stat.S_IMODE(os.lstat(p).st_mode), os.lstat(p).st_uid) for p in doors]
            with contextlib.ExitStack() as stack:
                for p in doors:
                    stack.enter_context(self.unlocked(b, p))
                got = [self.connect(p, self.uid + 1) for p in doors]
            self.check(doors and set(modes) == {(0o600, self.uid)} and set(got) == {"b''"}, "nobody else can have the warm machine", "%s, %s" % (modes, got))
            pids, firsts, totals = [], [], []
            for i in range(5):
                pid = ready(pids)
                pids.append(pid)
                rss = int(fields(pid)["VmRSS"].split()[0])
                time.sleep(0.5)
                r = b.ondol("quarantine", path, "--out", out + "/warm-%d.pdf" % i, "--json")
                dead = gone(pid)
                j = json.loads(r.out) if r.code == 0 else {}
                if not self.check(r.code == 0 and j["warm"] is True and j["machine_pid"] == pid and dead, "warm quarantine %d uses the machine that waited, and it is gone" % (i + 1),
                                  "pid %d, %d MiB, first page after %s ms, all in %.0f ms" % (pid, rss >> 10, j.get("first_frame_ms"), r.seconds * 1000)):
                    log(repr(r)[:800])
                    continue
                self.shows(read_file(out + "/warm-%d.pdf" % i), ".pdf", pages, "its result")
                self.check(rss <= RSS_MAX, "it had waited in less than %d MiB" % (RSS_MAX >> 10))
                firsts.append(j["first_frame_ms"])
                totals.append(r.seconds)
            limit = WARM_SECONDS * self.scale
            if firsts:
                self.check(0 < min(firsts) and max(totals) <= limit and all(f < t * 1000 for f, t in zip(firsts, totals)), "from the file to its first page, and to the safe copy",
                           "median %.0f and %.0f ms, at most %.0f ms" % (statistics.median(firsts), statistics.median(totals) * 1000, limit * 1000))
                self.report("G16 warm quarantine", "first page %.0f ms, copy %.0f ms (limit %.0f)" % (
                    statistics.median(firsts), statistics.median(totals) * 1000, limit * 1000))
            # Two at once: one gets the warm machine, the other one of its own.
            pid = ready(pids)
            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                both = list(pool.map(lambda n: b.ondol("quarantine", path, "--out", "%s/both-%d.png" % (out, n), "--json"), range(2)))
            js = [json.loads(r.out) for r in both if r.code == 0]
            self.check(len(js) == 2 and len({j["machine_pid"] for j in js}) == 2 and all(gone(j["machine_pid"]) for j in js), "two files at once get a machine each",
                       str([(j["warm"], j["machine_pid"]) for j in js]))
            # The warm machine dies by itself: another one takes its place.
            pid = ready(pids + [j["machine_pid"] for j in js])
            self.slay(pid)
            self.check(ready(pids + [pid]) != pid, "a warm machine that dies is replaced")
            again = b.ondol("drop", "--serve", timeout=10)
            self.check(again.code == 1, "there is one of them, not two", str(again.code))
            pid = ready(pids + [pid])
            server.terminate()
            self.check(wait_for(lambda: server.poll() is not None, 5) and gone(pid) and status()["state"] == "off", "SIGTERM: everything is cleaned up")
        finally:
            server.kill()
            finish(server)
        server = b.popen(["drop", "--serve"])
        pid = wait_for(lambda: b.json("drop", "--status")["state"] == "ready" and b.json("drop", "--status")["machine_pid"], READY_SECONDS * self.scale)
        server.kill()
        finish(server)
        self.check(pid and wait_for(lambda: gone(pid), 5), "SIGKILL: its machine is gone too")

    # -- G17-L: the folder and its owner ----------------------------------

    def part_portable(self):
        # A path that is too long for a socket, with letters and signs that QEMU and shells have a use for.
        long = ("온돌, 옮겨 다니는=폴더", "아주 긴 이름 " + "가나다" * 20, "x" * 60, "$HOME 'and' \"quotes\"")
        b = self.box("portable", long)
        self.check(len(b.root.encode()) > 300, "a folder with a long name", "%d bytes: ...%s" % (len(b.root.encode()), b.root[-50:]))
        before = self.foreign_files()
        n = self.late.randrange(1 << 40)
        b.sh("echo $1 > /root/kept; sync", str(n))
        b.good("snap", "one")
        pdf, pages = samples.pdf(self.rng, 1)
        out = b.folder("out")
        r = b.ondol("quarantine", self.inputs({"plain.pdf": pdf})["plain.pdf"], "--out", out + "/a.pdf")
        self.check(r.code == 0, "quarantine works in it", r.err.decode("utf-8", "replace")[-300:] if r.code else "")
        sockets = self.sockets(b)
        self.check(not sockets, "no socket in the network and none without a place in the folder", "; ".join(sockets))
        b.down()
        self.check(self.foreign_files() == before and not os.listdir(b.home), "nothing was written outside of it", str(sorted(self.foreign_files() - before))[:300])
        written = {p.split("/")[0] for p, kind, _, _ in tree(b.root, False) if kind != stat.S_IFDIR} - {"ondol", "kernel"}
        self.check(written <= {"data", "state"}, "only data/ and state/ are written", str(written))
        # Read only, but for these two.
        for p in ("", "kernel", "data/base.img", "kernel/ondol.elf", "ondol"):
            os.chown(os.path.join(b.root, p), 0, 0)
        self.check(b.sh("cat /root/kept") == "%d\n" % n, "it works when the rest belongs to somebody else")
        b.down()
        moved = os.path.join(b.top, "다른 곳", "ondol")
        os.makedirs(os.path.dirname(moved))
        os.rename(b.root, moved)
        old, b.root = b.root, moved
        self.check(b.sh("cat /root/kept") == "%d\n" % n and [x["name"] for x in b.json("snaps")] == ["one"], "moved to another place it has its data and snapshots")
        subprocess.run(["cp", "-a", moved, moved + "-2"], check=True)
        b.own(moved + "-2")
        # The copy was made from a running machine's folder; its state must not lead to the first one.
        twin = Box.__new__(Box)
        twin.__dict__.update(b.__dict__)
        twin.root = moved + "-2"
        a, c = b.status(), twin.status()
        self.check(a["state"] == "up" and c["state"] == "down", "a copy of the folder is another Ondol", "%s, %s" % (a["state"], c["state"]))
        self.check(not os.path.exists(old), "nothing comes back to the old place")
        self.boxes["twin"] = twin

    def foreign_files(self):
        r = subprocess.run(["find", *[p for p in OUTPUT if os.path.isdir(p)], "-xdev", "-path", self.workdir, "-prune", "-o", "-uid", str(self.uid), "-print"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return set(r.stdout.decode("utf-8", "replace").splitlines())

    def sockets(self, b):
        """Sockets that somebody else could find."""
        bad = []
        for name in filter(lambda n: os.path.exists("/proc/net/" + n), ("tcp", "tcp6", "udp", "udp6", "raw", "raw6")):
            for line in read_file("/proc/net/" + name).decode().splitlines()[1:]:
                f = line.split()
                if f[7] == str(self.uid):
                    bad.append("%s %s" % (name, f[1]))
        mine = set()
        for s in self.ours():
            with contextlib.suppress(OSError):
                for fd in os.listdir("/proc/%d/fd" % s.pid):
                    with contextlib.suppress(OSError):
                        m = re.fullmatch(r"socket:\[(\d+)\]", os.readlink("/proc/%d/fd/%s" % (s.pid, fd)))
                        if m:
                            mine.add(m[1])
        for line in read_file("/proc/net/unix").decode("utf-8", "replace").splitlines()[1:]:
            f = line.split(None, 7)
            if f[6] in mine and len(f) > 7 and (f[7][0] == "@" or f[7].startswith("/") and not f[7].startswith((b.root, "/proc/self/fd/"))):
                bad.append("unix " + f[7])
        return bad

    @staticmethod
    def connect(path, uid):
        """What somebody else gets who has got past the permissions of the file."""
        code = ("import os, socket, sys\nos.chdir(sys.argv[1])\ns = socket.socket(socket.AF_UNIX)\ns.settimeout(5)\ntry:\n    s.connect(sys.argv[2])\n"
                "except PermissionError:\n    sys.exit('EACCES')\ntry:\n    s.sendall(bytes(64))\nexcept OSError:\n    pass\ntry:\n    print(s.recv(100))\n"
                "except ConnectionError:\n    print(b'')\nexcept socket.timeout:\n    print('open')")
        r = subprocess.run([sys.executable, "-I", "-c", code, os.path.dirname(path), os.path.basename(path)], user=uid, group=uid, extra_groups=[],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd="/")
        return (r.stdout + r.stderr).decode().strip()

    @staticmethod
    @contextlib.contextmanager
    def unlocked(b, path):
        """Anybody can get to this file, whatever its owner has said."""
        opened, p = [], path
        while p != b.root:
            opened.append((p, stat.S_IMODE(os.lstat(p).st_mode)))
            p = os.path.dirname(p)
        for p, _ in opened:
            os.chmod(p, 0o777)
        try:
            yield
        finally:
            for p, mode in opened:
                os.chmod(p, mode)

    def part_ipc(self):
        b = self.box()
        b.good("up")
        path = b.status()["socket"]
        s = os.lstat(path)
        self.check(stat.S_ISSOCK(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o600 and s.st_uid == self.uid and path.startswith(b.root + "/state/"),
                   "the socket is 0600 and belongs to its user", "%o, uid %d" % (s.st_mode, s.st_uid))
        found = self.secrets_in(b)
        self.check(not found, "no file has a secret in it", "; ".join(found))
        stranger = self.uid + 1
        got = self.connect(path, stranger)
        self.check("EACCES" in got or "PermissionError" in got, "the file system keeps another user out", got[-60:])
        with self.unlocked(b, path):
            for uid, who in ((stranger, "another user"), (0, "root")):
                got = self.connect(path, uid)
                self.check(got == "b''", "with the permissions gone, %s is recognised and turned away without a byte" % who, got)
                r = b.ondol("run", "--", "id", uid=uid, timeout=30)
                self.check(r.code != 0 and not r.out, "`ondol run` of %s" % who, "exit code %d" % r.code)
        self.check(b.sh("echo fine") == "fine\n", "its own user is served as before")
        # Clients that never say what they want do not keep others away.
        code = "import os, socket, sys, time\nos.chdir(sys.argv[1])\nx = []\nfor _ in range(200):\n    s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[2]); x.append(s)\nprint('ok', flush=True)\ntime.sleep(60)"
        idle = subprocess.Popen([sys.executable, "-I", "-c", code, os.path.dirname(path), os.path.basename(path)], user=self.uid, group=self.uid, extra_groups=[],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd="/")
        first_line(idle)
        t = time.monotonic()
        self.check(b.sh("echo fine") == "fine\n" and time.monotonic() - t < 10 * self.scale, "200 clients that say nothing keep nobody away")
        idle.kill()
        finish(idle)

    def secrets_in(self, b):
        found = []
        known = b.root + " ".join(" ".join(s.argv) for s in self.ours())
        for name, kind, mode, _ in tree(b.root, False):
            if kind != stat.S_IFREG or name.startswith(("kernel/", "runtime/", "data/")) or name == "ondol":
                continue
            data = read_file(os.path.join(b.root, name)).decode("latin-1")
            if re.search(r"(?i)token|secret|passw|\bkey\b|cookie", data):
                found.append("%s speaks of one" % name)
            for m in re.findall(r"[A-Za-z0-9+/_-]{20,}={0,2}", data):
                entropy = -sum(m.count(c) / len(m) * math.log2(m.count(c) / len(m)) for c in set(m))
                if entropy > 3.2 and m not in known:
                    found.append("%s: %s" % (name, m[:40]))
        return found

    # -- G17-L: programs ---------------------------------------------------

    def part_pty(self):
        b = self.box()
        b.put("/root/term.py", read_file(HERE + "/targets_v5/guest/term.py"))
        sizes = [(24, 80), (50, 132), (7, 211)]
        terms = [Term(b, ["shell"], *s) for s in sizes]
        try:
            for t in terms:
                t.expect(PROMPT, T_UP)
            got = [t.ask("stty size; tty; [ -t 0 ] && [ -t 1 ] && [ -t 2 ] && echo yes")[0].split("\n") for t in terms]
            self.check([g[0] for g in got] == ["%d %d" % s for s in sizes] and all(g[2] == "yes" for g in got) and len({g[1] for g in got}) == 3,
                       "three shells at once, each in its own terminal of its own size", str(got))
            for t, new in zip(terms, ((31, 101), (1, 1), (200, 500))):
                at = len(t.buf)
                t.type("python3 /root/term.py winch\n")
                t.expect(rb"size \d+ \d+\r\n", start=at)
                t.size(*new)
                t.expect(rb"size %d %d\r\n" % new, 10, at)
                t.size(33, 77)
                t.expect(rb"size 33 77\r\n", 10, at)
                t.type("q")
                t.expect(PROMPT, start=at)
            self.check(True, "every change of the size arrives as SIGWINCH")
            a, c, d = terms
            at = len(a.buf)
            a.type("sleep 1000\n")
            time.sleep(0.5)
            t = time.monotonic()
            a.type(b"\x03")
            a.expect(PROMPT, 10, at + 12)
            took = time.monotonic() - t
            self.check(a.ask("echo $?")[0] == "130\n", "Ctrl+C ends the program and not the shell", "after %.0f ms" % (took * 1000))
            at = len(a.buf)
            a.type("sleep 1000\n")
            time.sleep(0.5)
            a.type(b"\x1a")
            a.expect(rb"Stopped", 10, at)
            a.expect(PROMPT, 10, at + 12)
            self.check(a.ask("kill -9 %1; wait; pidof sleep | wc -w")[0].strip().endswith("0"), "Ctrl+Z stops it")
            # Every byte there is, twice, and what other programs of this kind keep for themselves.
            special = bytes(range(256)) + b"\n~.\n~~?\x1d\x1dq\x10\x11\x1b[200~\x1b[201~" + bytes(range(255, -1, -1))
            at = len(c.buf)
            c.type("python3 /root/term.py raw %d\n" % len(special))
            c.expect(rb"\nready\r\n", start=at)
            c.type(special)
            got = bytes.fromhex(c.expect(rb"bytes ([0-9a-f]+)\r\n", start=at)[1].decode())
            i = next((i for i, (x, y) in enumerate(zip(got, special)) if x != y), len(got))
            self.check(got == special, "all bytes get through to a program, Ctrl+C and Ctrl+Z included", "" if got == special else "from byte %d on: %r instead of %r" % (i, got[i:i + 20], special[i:i + 20]))
            # A lot of output here; the others go on.
            seed, size = self.late.randrange(1 << 30), 1500000
            at = len(d.buf)
            d.type("python3 /root/term.py pour %d %d\n" % (seed, size))
            d.expect(rb"<<<", start=at)
            t = time.monotonic()
            self.check(a.ask("echo busy")[0] == "busy\n" and time.monotonic() - t < 5 * self.scale, "another shell answers meanwhile", "%.0f ms" % ((time.monotonic() - t) * 1000))
            want = base64.encodebytes(random.Random(str(seed)).randbytes(size))
            wait_for(lambda: b">>>" in d.buf[at:], 60 * self.scale)
            raw = bytes(d.buf[at:])
            self.check(raw[raw.find(b"<<<") + 3:raw.find(b">>>")] == want, "2 MB of output arrive as they were written")
            d.expect(PROMPT, start=at + len(want))
            c.type("exit 7\n")
            self.check(c.wait() == 7 and c.restored(), "`exit 7`: the exit code is 7 and the terminal is as it was", "exit code %s" % c.wait(0.1))
            # The window is closed.
            at = len(d.buf)
            d.type("python3 /root/term.py hangup /root/hangup\n")
            d.expect(rb"waiting", start=at)
            d.proc.send_signal(signal.SIGHUP)
            self.check(wait_for(lambda: a.ask("cat /root/hangup 2>/dev/null; ps w | grep -c '[t]erm.py hangup'")[0] == "SIGHUP\n0\n", 10 * self.scale, 0.2), "a closed window: programs in it get SIGHUP")
            at = len(a.buf)
            a.type("sleep 1000\n")
            time.sleep(0.3)
            self.slay(b.machine())
            self.check(a.wait(10) not in (0, None) and a.restored(), "the machine dies: the shell ends and leaves the terminal in order", "exit code %s" % a.wait(0.1))
        finally:
            for t in terms:
                t.close()

    def part_run(self):
        b = self.box()
        b.good("up")
        blob = self.rng.randbytes(MIB)
        r = b.ondol("run", "--", "sh", "-c", "cat; echo to the other one >&2; exit 42", data=blob)
        self.check(r.out == blob and r.code == 42 and r.err == b"to the other one\n", "1 MiB in and out again, standard error apart from it, and exit code 42",
                   "%d bytes, %d, %r, %.0f ms" % (len(r.out), r.code, r.err[:100], r.seconds * 1000))
        big = self.rng.randbytes(1000) * 24000
        r = b.ondol("run", "--", "sh", "-c", "sha256sum; head -c 24000000 /dev/zero | tr '\\0' x", data=big, timeout=120)
        self.check(r.out[:64].decode() == sha256(big) and r.out[r.out.find(b"\n") + 1:] == b"x" * 24000000, "24 MB in, 24 MB out", "%.1f s" % r.seconds)
        r = b.ondol("run", "--", "head", "-c", "1", data=big)
        self.check((r.code, r.out) == (0, big[:1]), "a program that does not want all of its input", "%.1f s" % r.seconds)
        r = b.ondol("run", "--", "cat")
        self.check((r.code, r.out, r.err) == (0, b"", b""), "no input at all")
        args = ["a b", "", "'\"", "$HOME `id` \\", "line\nline", "*", "-n", "--json", "--", "한글 인자", "\udcff\udcfe"]
        r = b.ondol("run", "--", "python3", "-c", "import os, sys; print([os.fsencode(a) for a in sys.argv[1:]])", *args)
        self.check(r.out.decode().strip() == str([os.fsencode(a) for a in args]), "arguments arrive as they are", r.out.decode("utf-8", "replace")[:300])
        codes = [b.ondol("run", "--", "sh", "-c", c).code for c in ("exit 255", "kill -9 $$", "kill -15 $$", "exit 0")]
        codes += [b.ondol("run", "--", *c).code for c in (["no-such-program"], ["/etc/passwd"], ["false"])]
        self.check(codes == [255, 137, 143, 0, 127, 126, 1], "exit codes: 255, two signals, 0, not there, not a program, 1", str(codes))
        mark = secrets.token_hex(8)
        r = b.ondol("run", "--", "sh", "-c", "env; id -u; pwd; cat /proc/1/cmdline /proc/cmdline | tr '\\0' ' '", env={"SOMETHING": mark, "TERM": "xterm-256color"})
        text = r.out.decode("utf-8", "replace")
        self.check(mark not in text and b.home not in text and "TERM=xterm-256color" in text and "HOME=/root\n" in text and "\n0\n/root\n" in text,
                   "nothing of the host's environment but TERM and LANG", text[:300] if mark in text else "")
        # Whoever asked goes away.
        for what in (signal.SIGKILL, signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            tag = "3%d" % self.late.randrange(10 ** 6)
            p = b.popen(["run", "--", "sh", "-c", "echo on; sleep %s & sleep %s; :" % (tag, tag)])
            first_line(p)
            p.send_signal(what)
            finish(p)
            ok = wait_for(lambda: b.sh("cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' ' ' | grep -c '[s]leep %s ' || :" % tag) == "0\n", 8 * self.scale, 0.2)
            if not self.check(ok and p.returncode != 0, "%s of `ondol run` ends what it had started" % what.name, "exit code %s" % p.returncode):
                break
        # Nobody reads the output of one; the others are not held up, and nothing piles up.
        self.watch.look()
        self.watch.fresh()
        stuck = b.popen(["run", "--", "sh", "-c", "echo on; exec cat /dev/zero"])
        first_line(stuck)
        time.sleep(3)
        t = time.monotonic()
        fine = b.sh("echo fine") == "fine\n"
        took = time.monotonic() - t
        self.check(fine and took < 5 * self.scale and self.watch.most < 128 * 1024, "one that nobody listens to holds up nobody",
                   "%.0f ms, %d MiB for all processes on the host" % (took * 1000, self.watch.most >> 10))
        stuck.kill()
        finish(stuck)
        t = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(20) as pool:
            outs = list(pool.map(lambda i: b.ondol("run", "--", "sh", "-c", "read x; echo $((x * 7)); exit $x", data=b"%d\n" % i), range(20)))
        self.check([(r.code, r.out) for r in outs] == [(i, b"%d\n" % (i * 7)) for i in range(20)], "twenty at once", "%.1f s" % (time.monotonic() - t))
        r = b.ondol("run", "--", "sh", "-c", "for p in sqlite3 python3 git tcc; do command -v $p > /dev/null || echo no $p; done; sqlite3 -version | wc -l; printf 'int main(){return 3;}' > /tmp/x.c; "
                    "tcc -o /tmp/x /tmp/x.c && /tmp/x; echo $?")
        self.check(r.out == b"1\n3\n", "sqlite3, python3, git and tcc are there", repr(r.out + r.err)[:300])
        for args in (["frobnicate"], [], ["run"], ["snap"], ["up", "--net", "wifi"], ["quarantine"], ["up", "--mount"]):
            r = b.ondol(*args)
            if not self.check(r.code == 2 and r.err and not r.out, "`ondol %s` is explained" % " ".join(args), "exit code %d" % r.code):
                break

    # -- G17-L: the shared folder --------------------------------------------

    def part_mount(self):
        b = self.box()
        b.good("up")
        g = given(self.argv(b.machine()))
        self.check(g.ports == {"ondol.ch0"} and not g.network, "without --mount there is no channel for files, and without --net no network", str(g))
        self.check(b.sh("ls -A /mnt/host 2>/dev/null | wc -l; grep -c ' /mnt/host ' /proc/mounts || :; ls /sys/class/net") == "0\n0\nlo\n", "and the guest sees neither")
        b.down()
        share = b.folder("나눈, 폴더")
        b.good("up", "--mount", share)
        argv = self.argv(b.machine())
        self.watch.look()
        known = [m for m in self.watch.machines() if any(share in x for x in m.files) or share.encode() in m.environ]
        self.check(given(argv).ports == {"ondol.ch0", "ondol.ch1"} and not any(share in a for a in argv) and not known, "with --mount there is, and the machine does not know the folder")
        # Both ways through the compiler.
        n = self.late.randrange(10 ** 6)
        source = '#include <stdio.h>\nint main(int c, char **v) { FILE *f = fopen(v[1], "r"); int n; if (!f || fscanf(f, "%%d", &n) != 1) return 1; printf("%%d\\n", n * 7 + %d); return 42; }\n' % n
        with open(share + "/프로그램.c", "w") as f:
            f.write(source)
        with open(share + "/수.txt", "w") as f:
            f.write("6\n")
        r = b.ondol("run", "--", "sh", "-c", "cd /mnt/host && tcc -static -o guest-built 프로그램.c && ./guest-built 수.txt")
        self.check((r.code, r.out) == (42, b"%d\n" % (42 + n)), "a source of the host is compiled and runs in the guest", repr(r)[:300])
        r = subprocess.run([share + "/guest-built", share + "/수.txt"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT) if os.path.exists(share + "/guest-built") else None
        self.check(r and (r.returncode, r.stdout) == (42, b"%d\n" % (42 + n)), "the program that the guest has made runs on the host")
        tcc = os.path.join(HERE, "targets_v2/tcc/stage1_tcc")
        b.sh("cat > /mnt/host/from-guest.c", data=source.replace("* 7", "* 9").encode())
        gcc = subprocess.run(["gcc", "-static", "-o", share + "/host-built", share + "/from-guest.c"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        r = b.ondol("run", "--", "/mnt/host/host-built", "/mnt/host/수.txt")
        self.check(gcc.returncode == 0 and (r.code, r.out) == (42, b"%d\n" % (54 + n)), "a source of the guest is compiled on the host and runs in the guest",
                   gcc.stdout.decode()[-300:] or repr(r)[:200] if r.code != 42 else "")
        shutil.copy(tcc, share + "/tcc")
        self.check(b.sh("sha256sum < /mnt/host/tcc; rm /mnt/host/tcc")[:64] == sha256(read_file(tcc)) and not os.path.exists(share + "/tcc"), "what the guest deletes is gone")
        # What programs do with files.
        b.put("/root/share.py", read_file(HERE + "/targets_v5/guest/share.py"))
        os.mkdir(share + "/work")
        b.own(share)
        out = b.sh("python3 /root/share.py work /mnt/host/work $1", self.seed, timeout=180)
        here = subprocess.run([sys.executable, "-I", HERE + "/targets_v5/guest/share.py", "list", share + "/work"], stdout=subprocess.PIPE).stdout.decode()
        self.same(out.split("\n", 1)[1], here, "both sides see the same %d files" % here.count("\n"))
        self.check(all(os.lstat(os.path.join(d, x)).st_uid == self.uid for d, ds, fs in os.walk(share) for x in ds + fs), "they belong to the user of Ondol")
        d = sqlite3.connect("file:%s/work/app.db?mode=ro" % share.replace(" ", "%20").replace(",", "%2C"), uri=True)
        self.check(d.execute("PRAGMA integrity_check").fetchone() == ("ok",) and out.startswith("sum %d %d\n" % d.execute("SELECT sum(x), count(*) FROM t").fetchone()),
                   "a database that the guest has written")
        d.close()
        git = ("cd /mnt/host && git init -q -b main 저장소 && cd 저장소 && git config user.name a && git config user.email a@b && "
               "for i in $(seq 40); do echo $i > f$i; done && git add . && git commit -qm 첫 && git checkout -qb b && echo 2 > f1 && git commit -qam 둘 && git checkout -q main && "
               "echo 3 > f2 && git commit -qam 셋 && git merge -q --no-ff -m 넷 b && git gc -q && git fsck --full 2>&1 | grep -vc notice; git log --oneline | wc -l; git status --porcelain | wc -l")
        got = b.sh(git, timeout=180)
        r = subprocess.run(["git", "-c", "safe.directory=*", "-C", share + "/저장소", "log", "--format=%s"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.check(got == "0\n4\n0\n" and sorted(r.stdout.decode().split()) == sorted("첫 둘 셋 넷".split()), "git works in the folder, and git on the host agrees", repr(got) + r.stdout.decode()[-200:])
        # The host changes something.
        for i in range(5):
            text = "version %d %s\n" % (i, "x" * self.late.randrange(9000))
            with open(share + "/changing", "w") as f:
                f.write(text)
            if b.sh("cat /mnt/host/changing; [ -e /mnt/host/only-%d ] && echo early" % i + "; :") != text:
                self.check(False, "the guest sees a file as the host has left it", "version %d" % i)
                break
            open(share + "/only-%d" % i, "w").close()
        else:
            self.check(b.sh("ls /mnt/host | grep -c only-") == "5\n", "the guest sees a file as the host has left it, and new ones")
        with open(share + "/tool", "w") as f:
            f.write("#!/bin/sh\necho tool\n")
        os.chmod(share + "/tool", 0o755)
        self.check(b.sh("/mnt/host/tool; cp /mnt/host/tool /mnt/host/t2; chmod 755 /mnt/host/t2; echo x > /mnt/host/t3") == "tool\n" and os.stat(share + "/t2").st_mode & 0o100
                   and not os.stat(share + "/t3").st_mode & 0o100, "programs can be run, data cannot")
        for i in range(3000):
            open(share + "/work/many-%04d-%s" % (i, "n" * 60), "w").close()
        self.check(b.sh("ls /mnt/host/work | grep -c many-") == "3000\n", "a folder with 3000 files")
        b.down()
        for bad in ("/no/such/folder", share + "/tool"):
            r = b.ondol("up", "--mount", bad)
            self.check(r.code == 1 and not b.status()["machine_pid"], "a folder that is none", r.err.decode("utf-8", "replace").strip()[:100])

    def trap(self, b, share):
        """A folder to share in which everything leads outside."""
        outside = b.folder("outside")
        os.makedirs(outside + "/dir")
        token = "secret %s" % secrets.token_hex(16)
        for p in ("secret", "proof", "dir/deeper"):       # "secret" has a second link, "proof" has not
            with open(os.path.join(outside, p), "w") as f:
                f.write(token)
        for name, target in (("link-file", outside + "/proof"), ("link-relative", "../outside/proof"), ("link-folder", outside), ("link-inside", "plain"),
                             ("link-nowhere", outside + "/made")):
            os.symlink(target, os.path.join(share, name))
        os.link(outside + "/secret", share + "/hard")
        os.mkfifo(share + "/fifo")
        s = socket.socket(socket.AF_UNIX)
        old = os.getcwd()
        os.chdir(share)
        s.bind("socket")
        os.chdir(old)
        s.close()
        for name in ("plain", "bait"):
            with open(os.path.join(share, name), "w") as f:
                f.write("nothing special")
        os.mkdir(share + "/sub")
        with open(share + "/sub/inner", "w") as f:
            f.write("inner")
        b.own(outside, share)
        return outside, token

    def part_escape(self):
        b = self.box("escape")
        share = b.folder("share")
        outside, token = self.trap(b, share)
        before = tree(outside)
        b.good("up", "--mount", share)
        b.put("/root/share.py", read_file(HERE + "/targets_v5/guest/share.py"))
        out = b.sh("timeout 60 python3 /root/share.py attack /mnt/host")
        lines = out.strip().split("\n")
        self.check(token not in out and "DONE" not in out and len(lines) == 22 and lines[-1] == "parent True True", "a program in the guest: %d ways out, none works" % (len(lines) - 1),
                   "; ".join(l for l in lines if "DONE" in l)[:300] or lines[-1])
        self.check(all("errno 1" == l.split(": ")[1] for l in lines if l.startswith("make a")), "no link of any kind can be made")
        self.check(tree(outside) == before and os.stat(outside + "/secret").st_nlink == 2, "nothing outside was touched")
        b.down()
        # The guest is not a guest any more.
        os.mkdir(share + "/flip")
        with open(share + "/flip/proof", "w") as f:
            f.write("inside")
        b.own(share)
        seconds = 8
        b.evil(mode="hostfs", outside=outside, seconds=seconds)
        b.good("up", "--mount", share)
        stop = threading.Event()
        flips, failed = [0], []

        def flip():
            """What a careless check and a quick swap would let through: the folder is a link every other moment."""
            wait_for(lambda: stop.is_set() or any("flood" in e for e in b.evil_log()), 300, 0.1)
            link, at = os.fsencode(share + "/.link"), os.fsencode(share + "/flip")
            os.symlink(outside, link)
            swap = ctypes.CDLL(None, use_errno=True).renameat2
            while (not stop.is_set() or flips[0] % 2) and not failed:
                if swap(-100, link, -100, at, 2):       # AT_FDCWD, RENAME_EXCHANGE
                    failed.append(os.strerror(ctypes.get_errno()))
                flips[0] += 1
        thread = threading.Thread(target=flip)
        thread.start()
        end = wait_for(lambda: any("end" in l or "error" in l for l in b.evil_log()), (seconds + 60) * self.scale, 0.2)
        stop.set()
        thread.join()
        entries = b.evil_log()
        tries = [e for e in entries if "tried" in e]
        works = next((e for e in entries if "works" in e and "text" in e), {})
        self.check(end and not any("error" in e for e in entries) and works.get("works") == [True, True] and bytes.fromhex(works.get("text") or "") == b"nothing special",
                   "a guest that was taken over can ask", str([e for e in entries if "error" in e])[:300])
        wrong = [e["tried"] for e in tries if e["kind"] != evil_qemu.ERROR and e["tried"] != "Read 4 GiB"]
        self.check(len(tries) > 90 and not wrong, "%d requests that lead outside or make no sense are refused" % len(tries), "; ".join(wrong)[:400])
        names = [e for e in tries if re.match(r"(Lookup|Create|Unlink|Rename)", e["tried"]) and " b'" in e["tried"]]
        self.check(names and all(e["errno"] == 22 for e in names), "every name that is not one part of a path is EINVAL", str({e["errno"] for e in names}))
        links = [e for e in tries if re.match(r"Lookup (link|hard|fifo|socket)", e["tried"])]
        self.check(len(links) == 8 and all(e["errno"] == 13 for e in links), "links, hard links, a FIFO and a socket are EACCES", str([(e["tried"], e["errno"]) for e in links if e["errno"] != 13]))
        big = next((e for e in tries if e["tried"] == "Read 4 GiB"), {"size": 1 << 32})
        self.check(big["size"] <= 256 << 10, "no answer is larger than 256 KiB", str(big["size"]))
        flood = next((e for e in entries if "flood" in e), {})
        self.check(flood.get("works") and sum(flood["flood"].values()) == 20000 and set(flood["flood"]) <= {"128", "130"}, "20000 handles that are never given back", str(flood.get("flood")))
        race = next((e for e in entries if "race" in e), {"race": 0, "leaks": ["the race never came to its end"]})
        self.check(not race["leaks"] and race["race"] > 50 and flips[0] > 1000 and not failed, "a folder that turns into a link and back, %d times" % flips[0], "%d reads inside, %s refused, %s" % (
            race["race"], race.get("refused"), race["leaks"] or failed or "none outside"))
        os.unlink(share + "/.link")
        self.check(tree(outside) == before and token not in json.dumps(entries) and token.encode().hex() not in json.dumps(entries), "nothing outside was read or touched")
        self.check(os.path.getsize(share + "/plain") == 15 and read_file(share + "/plain") == b"nothing special" and os.path.exists(share + "/bait") and not os.path.exists(share + "/stolen"), "nor changed inside")
        host = max((s.rss for s in self.watch.seen.values() if not s.machine), default=0)
        self.check(b.status()["state"] == "up" and self.watch.most < HOST_RSS_MAX, "the launcher has survived it", "%d MiB at most" % (host >> 10))
        b.down()
        for name in evil_qemu.BROKEN:
            b.evil(mode="broken frame", name=name)
            b.good("up", "--mount", share)
            closed = wait_for(lambda: [e["closed"] for e in b.evil_log() if "closed" in e], 15)
            self.check(closed == [True] and b.status()["state"] == "up", "a broken frame closes the channel of files: %s" % name, str(closed))
            b.down()
        for name in ("noise", "a body of 4 GiB"):
            b.evil(mode="garbage", name=name)
            b.ondol("up")
            r = b.ondol("run", "--", "true", timeout=20)
            self.check(r.code != 0 and b.status()["state"] in ("up", "down"), "nonsense on the channel of commands: %s" % name, "exit code %d after %.1f s" % (r.code, r.seconds))
            b.down()
        b.evil(mode="dead")
        r = b.ondol("up", timeout=20)
        self.check(r.code == 1 and r.err and b.status()["state"] == "down", "a QEMU that does not start", r.err.decode("utf-8", "replace").strip()[:200])

    # -- G17-L: quarantine -----------------------------------------------------

    def inputs(self, files):
        """Files that nobody may write, in a folder where nobody may make any."""
        folder = os.path.join(self.workdir, "w", "in-" + secrets.token_hex(4))
        os.makedirs(folder)
        out = {}
        for name, data in files.items():
            out[name] = os.path.join(folder, name)
            with open(out[name], "wb") as f:
                f.write(data)
            os.chmod(out[name], 0o444)
        os.chmod(folder, 0o555)
        return out

    def quarantine(self, b, path, out, *more, timeout=40):
        """Returns the exit code, the JSON and the files it has made."""
        folder = os.path.dirname(out)
        before = set(os.listdir(folder))
        kept = sha256(read_file(path)) if os.path.isfile(path) else None
        r = b.ondol("quarantine", path, "--out", out, "--json", *more, timeout=timeout)
        try:
            j = json.loads(r.out)
        except ValueError:
            j = None
        made = {n: read_file(os.path.join(folder, n)) for n in sorted(set(os.listdir(folder)) - before)}
        if kept and sha256(read_file(path)) != kept:
            raise Failure("the file itself was changed")
        if j is None and r.code != 2 or j and not self.shape(j, r.code):
            raise Failure("`quarantine --json` ended with %d and printed %r (%r)" % (r.code, r.out[:500], r.err[-300:]))
        if j and j["machine_pid"] and not gone(j["machine_pid"]):
            raise Failure("the machine of the quarantine still lives when the command has ended")
        return r, j, made

    @staticmethod
    def shape(j, code):
        """Is it what docs/CONTRACT_V5.md says?"""
        keys = {"result", "reason", "kind", "pages", "shown", "lost", "out", "found", "entries", "first_frame_ms", "total_ms", "warm", "machine_pid"}
        return (set(j) == keys and j["result"] == {0: "clean", 1: "failed", 3: "blocked", 4: "unsupported"}.get(code)
                and (j["reason"] in ("timeout", "memory", "protocol", "crash")) == (code == 3))

    def shows(self, data, kind, want, what, slack=6):
        """Is this safe copy safe, and does it show what it should?"""
        try:
            got = samples.read_pdf(data) if kind == ".pdf" else [samples.read_png(data)]
        except (samples.Wrong, ValueError, struct.error, IndexError) as e:
            return self.check(False, "%s has nothing in it but pixels" % what, str(e))
        bad = [w.decode() for w in WORDS if re.search(re.escape(w) + rb"(?![A-Za-z])", data)]
        if kind == ".pdf" and bad:
            return self.check(False, "%s has nothing in it but pixels" % what, " ".join(bad))
        if len(got) != len(want):
            return self.check(False, "%s shows every page" % what, "%d of %d" % (len(got), len(want)))
        for i, (g, w) in enumerate(zip(got, want)):
            wrong = samples.like_page(g, w) if isinstance(w, samples.Page) else samples.like_picture(g, w, slack)
            if not wrong and isinstance(w, samples.Page) and not 1200 <= max(g.width, g.height) <= 4096:
                wrong = "%d x %d" % (g.width, g.height)
            if wrong:
                return self.check(False, "%s shows page %d" % (what, i + 1), wrong)
        return self.check(True, "%s has nothing in it but pixels, and shows the same" % what, "%d x %d%s" % (got[0].width, got[0].height, ", %d pages" % len(got) if len(got) > 1 else ""))

    def part_cdr(self):
        b = self.box("cdr")
        out, rng, mark = b.folder("out"), self.rng, "MARK" + secrets.token_hex(6)
        flat = lambda p: samples.Picture(p.width, p.height, p.pixels)
        gps = (rng.uniform(33, 43), rng.uniform(124, 131))
        exif = samples.exif(mark, *gps)
        pdf, pdf_pages = samples.pdf(rng, 3, mark)
        plain, plain_pages = samples.pdf(rng, 1)
        wide, wide_pages = samples.pdf(rng, 1, size=(1190, 420))
        twelve, twelve_pages = samples.pdf(rng, 12)
        photo, plan = samples.blocks(rng, 640, 424)
        # Behind its end: a program, and a whole archive.
        behind = b"MZ" + mark.encode() * 50 + samples.archive([("evil.exe", b"MZ" + mark.encode())])
        xmp = b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><dc:creator>%s</dc:creator></x:xmpmeta>" % mark.encode()
        jpeg = samples.jpeg(plan, 640, 424, [(0xe1, b"Exif\0\0" + exif), (0xe1, xmp), (0xfe, mark.encode())], behind)
        held = samples.jpeg(plan, 640, 424, [(0xe1, b"Exif\0\0" + samples.exif(mark, *gps, orientation=6))])
        large, large_plan = samples.blocks(rng, 4000, 3000)
        clear, _ = samples.blocks(rng, 333, 257, 5, alpha=True)
        edge, _ = samples.blocks(rng, 4096, 4096, 64)
        files = self.inputs({
            "script.pdf": pdf, "plain.pdf": plain, "wide.pdf": wide, "twelve.pdf": twelve, "photo.jpg": jpeg, "held.jpg": held,
            "large.jpg": samples.jpeg(large_plan, 4000, 3000),
            "clear.png": samples.png(clear, [(b"tEXt", b"Author\0" + mark.encode()), (b"eXIf", exif), (b"iTXt", b"XML:com.adobe.xmp\0\0\0\0\0" + mark.encode())], behind),
            "edge.png": samples.png(edge, level=1), "clear.webp": samples.webp(clear, [(b"EXIF", exif), (b"XMP ", xmp)]),
            "wrong name.pdf": samples.png(clear), "한글 이름, 'x'.png": samples.png(clear),
            "tricks.zip": samples.tricky_archive(rng, mark, [("그림.png".encode(), samples.png(clear)), (b"docs/a.pdf", pdf), (b"inner.zip", samples.archive([("deep.pdf", plain)]))]),
            "words.zip": samples.archive([("a.txt", mark.encode()), ("b/c.txt", b"x")]),
            "full.jpg": jpeg + bytes(MAX_IN - len(jpeg)),
        })
        self.watch.fresh()
        clean = [   # name, how the copy is to be called, what it must show, must something have been found in it?
            ("script.pdf", "a.pdf", pdf_pages, True), ("plain.pdf", "b.pdf", plain_pages, False), ("wide.pdf", "c.png", wide_pages, False), ("twelve.pdf", "d.pdf", twelve_pages, False),
            ("photo.jpg", "e.png", [flat(photo)], True), ("photo.jpg", "f.pdf", [flat(photo)], True), ("held.jpg", "g.png", [samples.turned(photo, 6)], True),
            ("large.jpg", "h.png", [flat(large)], False), ("clear.png", "i.png", [flat(clear)], True), ("edge.png", "j.png", [flat(edge)], False),
            ("clear.webp", "k.png", [flat(clear)], True), ("wrong name.pdf", "l.png", [flat(clear)], None), ("한글 이름, 'x'.png", "결과, '한글'.png", [flat(clear)], False),
            ("full.jpg", "m.png", [flat(photo)], True),
        ]

        def one(job):
            name, target, want, found = job
            return job, self.quarantine(b, files[name], os.path.join(out, target))
        # One after the other: each has a machine to itself, and the times mean something.
        for job in clean:
            (name, target, want, found), (r, j, made) = one(job)
            if not self.check(r.code == 0 and list(made) == [target] and j["out"] and (j["shown"], j["lost"]) == (len(want), 0), "%s becomes %s" % (name, target),
                              "%.1f s%s" % (r.seconds, "" if r.code == 0 else "; exit code %d, %s, %r" % (r.code, (j or {}).get("reason"), r.err[-300:].decode("utf-8", "replace")))):
                continue
            data = made[target]
            self.shows(data, os.path.splitext(target)[1], want, target, 6 if name.endswith("jpg") else 0)
            self.check(mark.encode() not in data and found in (None, bool(j["found"])), "and says %s" % ("that there was something" if found else "that there was nothing" if found is False else "what it is"),
                       ", ".join("%s %d" % (f["what"], f["count"]) for f in j["found"])[:200])
        self.report("G17-L PDF", "0 of %d active names, pixels agree" % len(WORDS))
        r, j, made = self.quarantine(b, files["script.pdf"], out + "/many.png")
        if self.check(r.code == 0 and list(made) == ["many-2.png", "many-3.png", "many.png"], "a PNG for every page", str(list(made))):
            for n, want in zip(("many.png", "many-2.png", "many-3.png"), pdf_pages):
                self.shows(made[n], ".png", [want], n)
        self.zip_archives(b, files, out, mark, pdf_pages, clear)
        self.isolation(b, files, 17)

    def part_odd(self):
        """What cannot be shown, and what is not taken at all."""
        b = self.box("odd")
        out, rng = b.folder("out"), self.rng
        plain, _ = samples.pdf(rng, 1)
        photo, plan = samples.blocks(rng, 640, 424)
        clear, _ = samples.blocks(rng, 333, 257, 5, alpha=True)
        jpeg = samples.jpeg(plan, 640, 424)
        files = self.inputs({
            "plain.pdf": plain, "too large.jpg": jpeg + bytes(MAX_IN + 1 - len(jpeg)), "empty.pdf": b"", "program.exe": b"MZ" + rng.randbytes(5000),
            "noise.pdf": b"%PDF-1.7\n" + rng.randbytes(20000), "half.png": samples.png(clear)[:700], "half.jpg": jpeg[:300],
            "half.zip": samples.archive([("a.pdf", plain)])[:-30], "locked.pdf": samples.locked_pdf(rng),
        })
        self.watch.look()
        self.watch.fresh()
        for name, code in (("too large.jpg", 1), ("empty.pdf", 4), ("program.exe", 4), ("noise.pdf", 4), ("half.png", 4), ("half.jpg", 4), ("half.zip", 4), ("locked.pdf", 4)):
            r, j, made = self.quarantine(b, files[name], out + "/none.pdf")
            self.check(r.code == code and not made and r.err and (code != 1 or not j["machine_pid"]), "%s: exit code %d and no copy" % (name, code), "%d, %s" % (r.code, r.err.decode("utf-8", "replace").strip()[-150:]))
        fifo = b.folder("strange") + "/fifo"
        os.mkfifo(fifo)
        for name, path in (("a FIFO", fifo), ("a folder", out), ("a device", "/dev/zero"), ("nothing", out + "/no such file")):
            r, j, made = self.quarantine(b, path, out + "/none.pdf", timeout=10)
            self.check(r.code == 1 and not made and not j["machine_pid"], "%s is not taken" % name, "%d after %.1f s" % (r.code, r.seconds))
        r = b.ondol("quarantine", files["plain.pdf"], "--out", out + "/no folder/x.pdf")
        self.check(r.code == 1, "a place that does not exist", str(r.code))
        self.check(b.ondol("quarantine", files["plain.pdf"], "--out", out + "/x.exe").code == 2, "only .pdf and .png can be made")
        with open(out + "/kept.pdf", "w") as f:
            f.write("mine")
        os.chown(out + "/kept.pdf", b.uid, b.uid)
        r = b.ondol("quarantine", files["noise.pdf"], "--out", out + "/kept.pdf")
        self.check(r.code == 4 and read_file(out + "/kept.pdf") == b"mine", "a file that is there stays, unless there is a better one")
        self.isolation(b, files, 6)

    def zip_archives(self, b, files, out, mark, pdf_pages, clear):
        r, j, made = self.quarantine(b, files["tricks.zip"], out + "/zip.pdf")
        if self.check(r.code == 0 and j["entries"] and list(made) == ["zip.pdf"], "an archive with tricks in the names", "%.1f s, exit code %d, %r" % (r.seconds, r.code, r.err[-200:].decode("utf-8", "replace") if r.code else "")):
            names = [e["name"] for e in j["entries"]]
            bad = [n for n in names if re.search(r"[\0-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\\:]", n) or n.startswith("/") or {"", ".", ".."} & set(n.split("/"))]
            self.check(not bad and len(names) == len(samples.TRICKS) + 5, "its %d names are harmless" % len(names), str(bad or names)[:300])
            by = {e["name"]: e for e in j["entries"]}
            self.check("문서/보고서 최종.txt" in by and by["문서/보고서 최종.txt"]["size"] == 10 and by.get("setup.exe", {}).get("danger") and not by["문서/보고서 최종.txt"]["danger"],
                       "an ordinary name stays as it is, and a program is called one", str(by.get("setup.exe")))
            self.check([by.get(n, {}).get("page") for n in ("그림.png", "docs/a.pdf", "inner.zip")] == [0, 1, None], "what can be shown is on a page", str([(n, e["page"]) for n, e in by.items() if e["page"] is not None]))
            self.shows(made["zip.pdf"], ".pdf", [clear_on_white(clear)] + pdf_pages, "the copy of the archive", 1)
            self.check(mark.encode() not in made["zip.pdf"] and all(e["what"] for e in j["found"]) and j["found"], "no file of it is in the copy")
        r, j, made = self.quarantine(b, files["words.zip"], out + "/zip2.pdf")
        self.check(r.code == 0 and not made and [e["name"] for e in j["entries"]] == ["a.txt", "b/c.txt"], "an archive with nothing to show: only a list")

    def isolation(self, b, files, least):
        """The machine of every quarantine since the last `fresh`, while it worked."""
        machines = self.watch.machines()
        wrong = []
        for m in machines:
            g = given(m.argv)
            if g.ports != {"ondol.ch2"}:
                wrong.append("channels %s" % g.ports)
            if g.network:
                wrong.append("network %s" % g.network)
            if len(g.disks) != 1 or "base.img" not in g.disks[0][0] or g.disks[0][1]:
                wrong.append("disks %s" % g.disks)
            if g.rest:
                wrong.append("devices %s" % g.rest)
            if not m.qemu and not m.sealed:
                wrong.append("system calls that it does not need")
            if "/dev/kvm" in m.files and not m.qemu:
                wrong.append("/dev/kvm")
            for path in files.values():
                if any(path in a for a in m.argv) or path.encode() in m.environ or path in m.files or os.path.basename(path).encode() in m.environ:
                    wrong.append("it knows %s" % os.path.basename(path))
            # The libraries of QEMU read how the computer is set up while they are loaded.
            fine = ("/dev/", "/usr/", "/lib", "/etc/") if m.qemu else ("/dev/", "/usr/", "/lib")
            odd = [f for f in m.files if f.startswith("/") and not f.startswith(fine) and not f.endswith(("/base.img", "/ondol.elf"))]
            if odd:
                wrong.append("open files %s" % odd)
        self.check(len(machines) >= least and not wrong, "%d machines had no network, no shared folder, one disk that cannot be written, and never saw a path" % len(machines), "; ".join(sorted(set(wrong)))[:500])
        self.check(max(m.rss for m in machines) <= BUSY_MAX and self.watch.most <= HOST_RSS_MAX, "and at most %d MiB" % (max(m.rss for m in machines) >> 10), "the launcher %d MiB" % (self.watch.most >> 10))
        self.quarantines += len(machines)
        self.report("G17-L quarantine command line", "0 network devices, 0 HostFS channels in %d machines" % self.quarantines)

    def part_bombs(self):
        b = self.box("bombs")
        out = b.folder("out")
        endless, swelling = samples.endless_pdf(), samples.swelling_pdf(self.rng)
        zips = samples.bombs()
        files = self.inputs({"plain.pdf": samples.pdf(self.rng, 1)[0], "endless.pdf": endless, "crowded.pdf": samples.endless_pdf(shown=True), "swelling.pdf": swelling, "swelling.png": samples.swelling_png(), **{"%d.zip" % i: z for i, (_, z) in enumerate(zips)}})
        space = lambda: sum(os.lstat(os.path.join(d, f)).st_blocks * 512 for d, _, fs in os.walk(b.top) for f in fs)
        # What it takes to start a machine and to write the copy: --timeout is not about that.
        r, j, made = self.quarantine(b, files["plain.pdf"], out + "/plain.pdf")
        self.check(r.code == 0 and list(made) == ["plain.pdf"], "one that is harmless", "%.1f s" % r.seconds)
        before = r.seconds - (j["first_frame_ms"] or 0) / 1000
        self.watch.look()
        self.watch.fresh()
        used = space()
        allowed = {"nothing that could be shown": (0, 3), "an archive in an archive": (0, 3), "files that claim to be small": (0, 3, 4)}
        jobs = [("a page without end, --timeout 3", "endless.pdf", ("--timeout", "3"), (3,), 3), ("a page without end", "endless.pdf", (), (3,), TIMEOUT),
                ("a page with a hundred billion shapes on it", "crowded.pdf", (), (3,), TIMEOUT),
                ("a page with a picture of 600 MiB", "swelling.pdf", (), (3, 4), TIMEOUT), ("a picture of 900 million pixels in %d KiB" % (len(samples.swelling_png()) >> 10), "swelling.png", (), (3, 4), TIMEOUT)]
        jobs += [("1 GiB in %d KiB: %s" % (len(z) >> 10, n), "%d.zip" % i, (), allowed.get(n, (3,)), TIMEOUT) for i, (n, z) in enumerate(zips)]
        for what, name, more, codes, limit in jobs:
            r, j, made = self.quarantine(b, files[name], out + "/bomb.pdf", *more)
            late = r.seconds > before + limit + KILL_SLACK
            self.check(r.code in codes and not made and not late and (name != "endless.pdf" or j["reason"] == "timeout" and r.seconds >= limit), what,
                       "exit code %d, %s, after %.1f s%s" % (r.code, j["reason"], r.seconds, ", too late" if late else ", but there is %s" % list(made) if made else ""))
            if name == "endless.pdf":
                self.check("막" in r.err.decode("utf-8", "replace") or "차단" in r.err.decode("utf-8", "replace"), "the user is told that it was blocked", r.err.decode("utf-8", "replace").strip()[-200:])
        self.check(self.watch.most <= HOST_RSS_MAX and max(m.rss for m in self.watch.machines()) <= BUSY_MAX and space() - used < 8 * MIB, "the host has not noticed",
                   "launcher %d MiB, machine %d MiB, disk %+d KiB" % (self.watch.most >> 10, max(m.rss for m in self.watch.machines()) >> 10, (space() - used) >> 10))
        self.report("G17-L bombs", "%d blocked, host at most %d MiB" % (len(jobs), self.watch.most >> 10))
        self.isolation(b, files, len(jobs))
        # Whoever asked has gone.
        for what in (signal.SIGTERM, signal.SIGINT, signal.SIGKILL):
            self.watch.look()
            self.watch.fresh()
            p = b.popen(["quarantine", files["endless.pdf"], "--out", out + "/bomb.pdf"])
            wait_for(lambda: self.watch.machines(), 10)
            time.sleep(1)
            p.send_signal(what)
            finish(p)
            ok = wait_for(lambda: all(gone(m.pid) for m in self.watch.machines()), 3)
            self.check(ok and self.watch.machines() and p.returncode != 0 and not [n for n in os.listdir(out) if "bomb" in n], "%s in the middle: no machine and no file is left" % what.name)

    def part_frames(self):
        b = self.box("frames")
        out = b.folder("out")
        files = self.inputs({"a.pdf": samples.pdf(self.rng, 1)[0], "long.pdf": samples.pdf(self.rng, 1)[0] + bytes(20 * MIB)})
        picture = samples.Picture(evil_qemu.SIDE, evil_qemu.SIDE, evil_qemu.pixels(evil_qemu.SIDE, evil_qemu.SIDE))
        small = samples.Picture(8, 8, evil_qemu.pixels(8, 8))
        self.watch.look()
        self.watch.fresh()
        blocked = 0
        for name, (_, expected) in evil_qemu.FRAMES.items():
            b.evil(mode="frame", name=name)
            r, j, made = self.quarantine(b, files["a.pdf"], out + "/x.png")
            quiet = not re.search(rb"[\0-\x08\x0b-\x1f\x7f]|\xc2[\x80-\x9f]|\xe2\x80[\x8b-\x8f\xaa-\xae]", r.err)
            told = [e for e in b.evil_log() if "job" in e]
            if expected == "clean":
                ok = r.code == 0 and list(made) == ["x.png"] and quiet
                self.check(ok, "a guest that says: %s" % name, "%.0f ms%s" % (r.seconds * 1000, "" if ok else ", exit code %d, %s" % (r.code, r.err[-200:].decode("utf-8", "replace"))))
                if ok:
                    self.shows(made["x.png"], ".png", [small if "bytes" in name else picture], "the copy", 0)
                    e = told[0]
                    self.check(e["job"] and e["kind"] in (0, 1) and e["length"] == os.path.getsize(files["a.pdf"]) and 1200 <= e["side"] <= 4096 and 0 < e["limit"] <= 1 << 30, "it was asked properly", str(e))
            elif expected == "any":
                self.check(r.code in (0, 3) and quiet and (r.code == 0) == bool(made), "a guest that says: %s" % name, "exit code %d" % r.code)
            else:
                ok = r.code == 3 and j["reason"] == expected and not made and quiet and r.seconds < 5 * self.scale
                blocked += ok
                self.check(ok, "a guest that says: %s" % name, "%s after %.0f ms" % (j["reason"], r.seconds * 1000) if ok else "exit code %d, %s, %.1f s, %s, %r" % (
                    r.code, j["reason"], r.seconds, list(made), r.err[-200:]))
            for n in made:
                os.unlink(os.path.join(out, n))
        self.report("G17-L forged frames", "%d of %d refused" % (blocked, sum(e in ("protocol", "crash") for _, e in evil_qemu.FRAMES.values())))
        for name in evil_qemu.HELLOS:
            b.evil(mode="hello", name=name)
            r, j, made = self.quarantine(b, files["a.pdf"], out + "/x.png")
            self.check(r.code == 3 and j["reason"] == "protocol" and not made and r.seconds < 5 * self.scale, "a guest that begins with %s" % name, "exit code %d, %s" % (r.code, j["reason"]))
        for mode, name, what in (("mute", "a.pdf", "takes the file and says nothing"), ("deaf", "long.pdf", "does not take the file"), ("drip", "a.pdf", "says a byte now and then")):
            b.evil(mode=mode)
            r, j, made = self.quarantine(b, files[name], out + "/x.png", "--timeout", "2")
            self.check(r.code == 3 and j["reason"] == "timeout" and not made and 2 <= r.seconds < 2 + KILL_SLACK + 1, "a guest that %s" % what, "exit code %d, %s, %.1f s" % (r.code, j["reason"], r.seconds))
        b.evil(mode="silent")
        r, j, made = self.quarantine(b, files["a.pdf"], out + "/x.png", timeout=70)
        self.check(r.code in (1, 3) and not made and r.seconds < 62, "a guest that never says that it is there", "exit code %d after %.1f s" % (r.code, r.seconds))
        size = lambda: sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(b.root) for f in fs)
        before = size()
        b.evil(mode="noise")
        r, j, made = self.quarantine(b, files["a.pdf"], out + "/x.png", "--timeout", "30")
        self.check(r.code == 0 and b"\x1b" not in r.err + r.out and size() - before < MIB, "a guest that never stops talking on its console", "exit code %d, %.1f s, %+d bytes" % (r.code, r.seconds, size() - before))
        self.check(self.watch.most <= HOST_RSS_MAX, "none of them makes the launcher large", "%d MiB" % (self.watch.most >> 10))
        b.honest()

    def part_inside(self):
        """The program that unpacks files, in an ordinary machine where one can look at it."""
        b = self.box()
        b.put("/root/look.sh", read_file(HERE + "/targets_v5/guest/look.sh"))

        def job(data, kind=0, length=None, side=2048, pages=10, limit=256 * MIB, magic=b"ONDQ", id_=77, rest=b""):
            return struct.pack("<4sIQQIIQ", magic, kind, id_, len(data) if length is None else length, side, pages, limit) + rest.ljust(24, b"\0") + data

        def talk(data, timeout=40):
            r = b.ondol("run", "--", "/sbin/ondol-cdr", "--stdio", data=data, timeout=timeout)
            return r, r.out[:16] == evil_qemu.HELLO, r.out[16:]
        mark = "MARK" + secrets.token_hex(6)
        pdf, pages = samples.pdf(self.rng, 2, mark)
        r, hello, out = talk(job(pdf, 1))
        good = hello and out[:4] == b"ONDR"
        if self.check(good, "it says what a quarantine machine says", repr(r)[:300] if not good else ""):
            magic, status, id_, n, count = struct.unpack("<4sIQII", out[:24])
            rep, at, shown = json.loads(out[24:24 + n]), 24 + n, []
            for i in range(count):
                m, index, w, h, size, *rest = struct.unpack("<4sIIIQII", out[at:at + 32])
                if (m, index, size, rest) != (b"ONDP", i, w * h * 4, [0, 0]):
                    break
                shown.append(samples.Picture(w, h, out[at + 32:at + 32 + size]))
                at += 32 + size
            self.check((status, id_, count, at) == (0, 77, 2, len(out)) and set(rep) == {"kind", "pages", "found", "entries"} and rep["found"], "two pages of raw pixels, a report, and nothing else",
                       "%d bytes, status %d, %d pages" % (len(out), status, count))
            wrong = [samples.like_page(g, w) for g, w in zip(shown, pages)]
            self.check(len(shown) == 2 and not any(wrong) and mark.encode() not in out and b"%PDF" not in out and b"\x89PNG" not in out, "no finished file comes from the guest", str(wrong))
        for what, data in (("too large", job(b"", length=80 * MIB) + bytes(80 * MIB)), ("nonsense", job(pdf, magic=b"XXXX")), ("empty fields that are not", job(pdf, rest=b"\0\1")),
                           ("a side of 2^32 - 1", job(pdf, side=(1 << 32) - 1)), ("no pages at all", job(pdf, pages=0))):
            r, hello, out = talk(data)
            status = struct.unpack("<I", out[4:8])[0] if out[:4] == b"ONDR" else None
            self.check(hello and (r.code != 0 and not out or status in (1, 2, 3)), "a job that must be refused: %s" % what, "exit code %d, status %s" % (r.code, status))
        busy = b.popen(["run", "--", "/sbin/ondol-cdr", "--stdio"])
        feeder = threading.Thread(target=lambda: (busy.stdin.write(job(samples.endless_pdf(), 1)), busy.stdin.flush()))
        feeder.start()
        text = b.sh("sh /root/look.sh")
        busy.kill()
        feeder.join()
        finish(busy)
        lines = {l.split()[0]: l.partition("\t" if "\t" in l else " ")[2] for l in text.splitlines() if l and not l.startswith(("mount", "interface", "fd"))}
        caps = {k: lines.get(k + ":") for k in ("CapInh", "CapPrm", "CapEff", "CapAmb")}
        uid = lines.get("Uid:", "0").split()
        self.check(lines.get("Name:") == "cdr-worker" and "0" not in uid and len(set(uid)) == 1 and all(v and int(v, 16) == 0 for v in caps.values()) and lines.get("NoNewPrivs:") == "1",
                   "the process that opens the file is nobody and may do nothing", "uid %s, %s, NoNewPrivs %s" % (uid[:1], caps, lines.get("NoNewPrivs:")))
        self.check(lines.get("memory.max") == str(CGROUP) and lines.get("swap.max") == "0", "its group may have 96 MiB of memory and no swap", "%s, %s" % (lines.get("memory.max"), lines.get("swap.max")))
        faces = re.findall(r"^interface (\S+)", text, re.M)
        ns = lines.get("ns", "a a").split()
        self.check(faces == ["lo"] and ns[0] != ns[1], "it has a network of its own with nothing in it", "%s" % faces)
        mounts = [(m[1], m[2], m[3]) for m in re.finditer(r"^mount \d+ \d+ \S+ \S+ (\S+) (\S+).*? - (.*)$", text, re.M)]
        box = [m for m in mounts if m[0] == "/quarantine"]
        self.check(len(box) == 1 and box[0][2].startswith("tmpfs ") and re.search(r"size=65536k\b", box[0][2]) and {"nosuid", "nodev", "noexec"} <= set(box[0][1].split(",")),
                   "/quarantine is 64 MiB in memory", str(box))
        writable = [m[0] for m in mounts if m[0] != "/quarantine" and "ro" not in m[1].split(",")]
        self.check(mounts and not writable, "and the only place it can write to", str(writable))
        fds = re.findall(r"^fd (.*)$", text, re.M)
        self.check(not [f for f in fds if f.startswith("/") and not f.endswith("/dev/null") and not f.startswith("/quarantine")], "it has no other file open", str(fds)[:200])
        self.report("G17-L guest limits", "memory.max 96 MiB, /quarantine 64 MiB, uid %s" % uid[0])

    def part_engine(self):
        """The machine is a program that translates the guest's instructions and answers for its devices.  A guest that has
        broken its kernel can tell it anything: that must neither end it in disorder, nor make it large, nor let it go on for ever."""
        b = self.box("engine")
        bare = b.folder("bare")
        r = subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-pic", "-no-pie", "-mno-red-zone", "-mgeneral-regs-only", "-fno-stack-protector", "-fcf-protection=none",
                            "-fno-asynchronous-unwind-tables", "-nostdlib", "-static", "-Wl,-Ttext-segment=0x200000,-z,noseparate-code,--build-id=none,-e,first,-z,max-page-size=4096",
                            "-o", bare + "/evil.elf", HERE + "/targets_v5/evil_kernel.c"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode:
            raise Failure("the hostile kernel cannot be built: " + r.stdout.decode()[-1000:])
        b.own(bare)
        jobs = [(mode, self.rng.randrange(1, 1 << 40), rounds, cpus) for mode, rounds, cpus, times in ATTACKS for _ in range(times)]
        most = 0
        # Those with four processors have the computer to themselves; it is their races that matter.
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            done = list(pool.map(lambda job: self.attack(b, bare, *job), [j for j in jobs if j[3] == 1])) + [self.attack(b, bare, *j) for j in jobs if j[3] > 1]
        jobs.sort(key=lambda j: j[3] > 1)
        for kind in dict.fromkeys((m, c) for m, _, _, c in jobs):
            wrong, large, seconds, count = [], 0, 0, 0
            for (mode, seed, rounds, cpus), r in zip(jobs, done):
                if (mode, cpus) != kind:
                    continue
                count, large, seconds = count + 1, max(large, r.most), seconds + r.seconds
                lines = r.text.strip().split("\n")
                bad = r.trouble or (r.code != 0 and "exit code %d" % r.code) or (lines[-1] != "end " + mode and "it did not come to its end")
                if not bad and mode in ("traps", "disks"):
                    said = dict(l.rsplit(" ", 1) if " to nowhere" not in l and " is not there" not in l else re.match(r"(.*?) (\d.*)", l).groups() for l in lines[1:-1] if re.search(r" \d", l))
                    want = TRAPS if mode == "traps" else DISKS
                    bad = "; ".join("%s: %s instead of %s" % (k, said.get(k), v) for k, v in want.items() if said.get(k) != v)
                if bad:
                    wrong.append("`%s %d %d %d`: %s, %r" % (mode, seed, rounds, cpus, bad, lines[-1][-100:]))
            what = {"traps": "every trap is the one that a processor has", "disks": "nothing is read or written that is not on the disk", "registers": "nonsense for the registers of all devices",
                    "rings": "nonsense in the memory that devices read", "floods": "more than anybody wants to have", "code": "programs of random instructions that change each other"}[kind[0]]
            self.check(not wrong and large <= BARE_MAX, "%s, %d processor%s" % (what, kind[1], "s" * (kind[1] > 1)), "%d times, %.0f s, at most %d MiB%s" % (count, seconds, large >> 10, "".join("; " + w for w in wrong)[:900]))
            most = max(most, large)
        self.report("G17-L hostile kernel", "%d attacks survived, at most %d MiB" % (len(jobs), most >> 10))
        # The same in the place of the real one: the launcher sees a guest that makes no sense, or that goes away.
        kernel = os.path.join(b.root, "kernel/ondol.elf")
        os.rename(kernel, kernel + ".good")
        out, files = b.folder("out"), self.inputs({"a.pdf": samples.pdf(self.rng, 1)[0]})
        for what, data in (("the hostile kernel", read_file(bare + "/evil.elf")), ("a file that is none", self.rng.randbytes(100000)), ("half of one", read_file(kernel + ".good")[:200000])):
            with open(kernel, "wb") as f:
                f.write(data)
            r, j, made = self.quarantine(b, files["a.pdf"], out + "/a.pdf", timeout=70)
            self.check(r.code in (1, 3) and not made and r.err and r.seconds < 62, "quarantine with %s as its kernel" % what, "exit code %d after %.1f s" % (r.code, r.seconds))
            r = b.ondol("up", timeout=70)
            self.check(r.code == 1 and r.err and b.status()["state"] == "down", "and `up`", "exit code %d after %.1f s, %s" % (r.code, r.seconds, r.err.decode("utf-8", "replace").strip()[-150:]))
        os.replace(kernel + ".good", kernel)
        self.check(b.sh("echo fine") == "fine\n", "with the right kernel all is well again")

    def attack(self, b, bare, mode, seed, rounds, cpus):
        """One machine with nothing around it, and in it the hostile kernel."""
        Done = collections.namedtuple("Done", "code text most seconds trouble")
        folder = os.path.join(bare, "%s-%d" % (mode, seed))
        os.makedirs(folder)
        disks = {"ro.img": b"R" * MIB, "rw.img": b"W" * MIB}
        for n, data in disks.items():
            with open(os.path.join(folder, n), "wb") as f:
                f.write(data)
        b.own(folder)
        (console, its_console), (port, its_port) = socket.socketpair(), socket.socketpair()
        text, trouble, t = bytearray(), "", time.monotonic()
        p = subprocess.Popen([os.path.join(b.root, "ondol"), "--machine", "--processors", str(cpus), "--memory", str(BARE), "--net", "none", "--console", str(its_console.fileno()),
                              "--read-only", "ro.img", "--disk", "rw.img", "--port", "ondol.ch2=%d" % its_port.fileno(), "--kernel", "../evil.elf", "--append", "%s %d %d %d" % (mode, seed, rounds, cpus)],
                             user=self.uid, group=self.uid, extra_groups=[], cwd=folder, env=b.env, pass_fds=(its_console.fileno(), its_port.fileno()), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        its_console.close()
        its_port.close()

        def listen():
            """Somebody who is slow to listen, and does not keep everything."""
            time.sleep(3 if mode == "floods" else 0)
            with contextlib.suppress(OSError):
                while data := console.recv(65536):
                    text.extend(data.replace(b"." * 64, b""))

        def take():
            size = 0
            with contextlib.suppress(OSError):
                while size < 100 * MIB and (data := port.recv(MIB)):
                    size += len(data)
            port.close()
        threads = [threading.Thread(target=f, daemon=True) for f in (listen, take)]
        for x in threads:
            x.start()
        most, end = 0, t + T_BARE * self.scale
        while p.poll() is None and not trouble:
            most = max(most, int(fields(p.pid).get("VmHWM", "0 kB").split()[0]))
            trouble = "it does not end" if time.monotonic() > end else "it grows and grows" if most > 8 * BARE_MAX else ""
            time.sleep(0.01)
        p.kill()
        said = p.communicate()[0]
        seconds = time.monotonic() - t
        threads[0].join(10)
        console.close()
        if not trouble and read_file(folder + "/ro.img") != disks["ro.img"]:
            trouble = "it has written to a disk that it may only read"
        if not trouble and os.path.getsize(folder + "/rw.img") != MIB:
            trouble = "a disk has another size now"
        if p.returncode and said:
            trouble = trouble or "exit code %d, %r" % (p.returncode, said[-200:])
        shutil.rmtree(folder)
        return Done(p.returncode, text.decode("latin-1"), most, seconds, trouble)

    # -- G17-L: what is shipped -------------------------------------------------

    def part_dist(self):
        names = {os.path.relpath(os.path.join(d, f), self.linux) for d, _, fs in os.walk(self.linux) for f in fs}
        self.check(names == {"ondol", "kernel/ondol.elf", "data/base.img"}, "dist/ondol-linux has three files, and no QEMU", str(names))
        w = self.windows
        names = {os.path.relpath(os.path.join(d, f), w) for d, _, fs in os.walk(w) for f in fs}
        self.check(names == WIN_FILES, "dist/ondol-win64 has what it should have", str(names ^ WIN_FILES or ""))
        if not names >= WIN_FILES:
            return
        with zipfile.ZipFile(os.path.join(self.dist, "ondol-win64-portable.zip")) as z:
            inside = {i.filename: z.read(i) for i in z.infolist() if not i.is_dir()}
        self.check(set(inside) == WIN_FILES and all(inside[n] == read_file(os.path.join(w, n)) for n in WIN_FILES), "and so has ondol-win64-portable.zip",
                   "%d MiB" % (os.path.getsize(os.path.join(self.dist, "ondol-win64-portable.zip")) >> 20))
        for n in ("kernel/ondol.elf", "data/base.img"):
            self.check(read_file(os.path.join(w, n)) == read_file(os.path.join(self.linux, n)), "%s is the one that was tested here" % n)
        exe = read_file(w + "/ondol.exe")
        p = pe.Pe(exe)
        imports = p.imports()
        foreign = {d for d in imports if d not in SYSTEM_DLLS and not d.startswith("api-ms-win-core-")}
        self.check(p.machine == 0x8664 and not foreign, "ondol.exe is PE32+ for x86-64 and needs no DLL that Windows does not have", ", ".join(sorted(foreign or imports)))
        functions = {f for fs in imports.values() for f in fs}
        self.check(functions >= NEEDED_IMPORTS and WINDOW_DLLS <= set(imports), "it imports %s" % ", ".join(sorted(NEEDED_IMPORTS)), str(NEEDED_IMPORTS - functions or ""))
        self.check(p.dll_characteristics & 0x160 == 0x160 and not [s for s in p.sections if s[5] & 0xa0000000 == 0xa0000000], "ASLR, 64 bits of it, NX, and nothing that can be written and run",
                   "%#x" % p.dll_characteristics)
        self.check(not re.search(rb"WHvCreatePartition|HvCreateVM", exe), "it has no hypervisor of its own")
        self.report("G17-L ondol.exe", "%d DLLs, 0 third-party, all %d required imports" % (len(imports), len(NEEDED_IMPORTS)))
        elf = read_file(self.linux + "/ondol")
        self.check(elf[:5] == b"\x7fELF\2" and not self.interpreter(elf), "ondol for Linux needs no library")
        attack = os.path.join(self.workdir, "g17w_attack.exe")
        r = subprocess.run(["sh", HERE + "/targets_v5/windows/build.sh", attack], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.check(r.returncode == 0 and read_file(attack) == read_file(w + "/g17w_attack.exe"), "g17w_attack.exe comes from the locked source", r.stdout.decode()[-300:])
        self.check(read_file(w + "/verify_windows_g17w.ps1") == read_file(HERE + "/targets_v5/windows/verify_windows_g17w.ps1"), "verify_windows_g17w.ps1 is the locked one")
        for n in ("setup-qemu-portable.ps1", "verify_windows_g17w.ps1", "README_WINDOWS.txt"):
            data = read_file(os.path.join(w, n))
            self.check(data.startswith(b"\xef\xbb\xbf") and data.decode("utf-8"), "%s can be read by Windows PowerShell 5.1 and Notepad" % n)
        setup, readme = (read_file(os.path.join(w, n)).decode("utf-8-sig") for n in ("setup-qemu-portable.ps1", "README_WINDOWS.txt"))
        self.check(re.search(r"[0-9a-fA-F]{64}", setup) and "Get-FileHash" in setup and "http://" not in setup and not re.search(r"(?i)RunAs|HKLM|Set-ExecutionPolicy|\$env:(APPDATA|TEMP|TMP)", setup),
                   "setup-qemu-portable.ps1 checks what it downloads, and asks for no rights")
        self.check(all(w_ in readme for w_ in ("가상화", "내장 엔진", "runtime\\qemu", "QEMU", "setup-qemu-portable.ps1", "drop --ui", "verify_windows_g17w.ps1")),
                   "README_WINDOWS.txt says that nothing else is needed, and that QEMU, which can be faster, comes from elsewhere")
        source = read_file(HERE + "/host/hostfs/src/windows.rs") if self.mkdist == os.path.join(HERE, "mkdist") else b" ".join(IN_THE_SOURCE)
        self.check(all(x in source for x in IN_THE_SOURCE) and not re.search(rb"\bCreateFile[AW2]|\bstd::fs\b|\bfs::(File|OpenOptions|read|write)\b", source),
                   "the shared folder of Windows is never opened by a path")
        leaks = [n for n in names for x in (HERE.encode(), b"/root/.", b"BEGIN PRIVATE KEY") if x in read_file(os.path.join(w, n)) and n != "data/base.img"]
        self.check(not leaks, "nothing of the machine that built it is in the files", str(leaks))

    @staticmethod
    def interpreter(elf):
        at, size, count = struct.unpack_from("<Q", elf, 32)[0], *struct.unpack_from("<HH", elf, 54)
        return any(struct.unpack_from("<I", elf, at + i * size)[0] == 3 for i in range(count))

    def part_install(self):
        b = self.box("install")
        home = b.folder("writable home")
        env = {"HOME": home}
        with open(home + "/.profile", "w") as f:
            f.write("# mine\n")
        b.own(home)
        empty = tree(home)
        r = b.ondol("install", env=env)
        link = home + "/.local/bin/ondol"
        self.check(r.code == 0 and os.path.islink(link) and os.path.realpath(link) == os.path.realpath(b.root + "/ondol"), "`install` makes one link", r.err.decode("utf-8", "replace")[-200:])
        self.check([x for x in tree(home) if x not in empty and x[1] != stat.S_IFDIR] == [(".local/bin/ondol", stat.S_IFLNK, 0o777, os.readlink(link))] if os.path.islink(link) else False, "and nothing else")
        r = b.ondol("run", "--", "echo", "through the link", program=link, env=env)
        self.check(r.out == b"through the link\n" and b.status()["state"] == "up", "it works through the link, with the same folder", r.err.decode("utf-8", "replace")[-200:])
        self.check(b.ondol("install", env=env).code == 0, "`install` again")
        b.down()
        r = b.ondol("uninstall", env=env)
        self.check(r.code == 0 and tree(home) == empty and os.path.exists(b.root + "/data/main.img"), "`uninstall` leaves nothing behind, and the data alone", str(set(tree(home)) ^ set(empty) or ""))
        os.makedirs(home + "/.local/bin")
        with open(link, "w") as f:
            f.write("somebody else's\n")
        b.own(home)
        before = tree(home)
        codes = b.ondol("install", env=env).code, b.ondol("uninstall", env=env).code
        self.check(codes[0] == 1 and tree(home) == before, "a program of that name that is not ours stays", str(codes))
        os.unlink(link)
        there = b.folder("다른 폴더") + "/ondol"
        r = b.ondol("install", "--dir", there, env=env)
        self.check(r.code == 0 and os.path.realpath(link) == os.path.realpath(there + "/ondol") and sorted(os.listdir(there)) and read_file(there + "/data/base.img") == read_file(b.root + "/data/base.img"),
                   "`install --dir` copies it", r.err.decode("utf-8", "replace")[-200:])
        r = b.ondol("uninstall", env=env, program=link)
        self.check(r.code == 0 and not os.path.lexists(link), "and `uninstall` of the copy")

    def part_doctor(self):
        b = self.box()
        d = b.json("doctor")
        r = b.ondol("doctor")
        self.check((d["accel"], d["mode"], d["qemu"]) == ("builtin", "portable", None) and d["why"], "without QEMU `doctor` knows the mode, and why", "%s, %s: %s" % (d["accel"], d["mode"], d["why"]))
        self.check(d["problems"] == [] and r.code == 0 and (r.out or r.err), "and has nothing to complain about", str(d["problems"]))
        wanted = {"ONDOL_ENGINE": "qemu"}
        d = b.json("doctor", env=wanted)
        r = b.ondol("up", env=wanted)
        self.check(d["qemu"] is None and d["problems"] and r.code == 1 and b"QEMU" in r.err and b.status()["state"] == "down", "whoever wants QEMU, and has none, is told so", r.err.decode("utf-8", "replace").strip()[-200:])
        self.check(b.ondol("doctor", env=wanted).code == 1, "and `doctor` ends with 1")
        d = b.json("doctor", env={"ONDOL_ENGINE": "bochs"})
        self.check(any("bochs" in p for p in d["problems"]) and b.ondol("up", env={"ONDOL_ENGINE": "bochs"}).code == 1, "an engine that does not exist is not taken for another one", str(d["problems"])[:200])
        self.watch.with_qemu = True
        there = {"PATH": self.path}
        d, e = b.json("doctor", env=there), b.json("doctor", env={**there, **wanted})
        self.check(d["accel"] == ("kvm" if self.accel == "kvm" else "builtin") and d["mode"] == ("fast" if self.accel == "kvm" else "portable") and d["qemu"] and not d["problems"],
                   "with QEMU at hand the faster one is taken", "%s: %s" % (d["accel"], d["why"]))
        self.check(e["accel"] == self.accel and e["mode"] == {"kvm": "fast", "tcg": "portable"}[self.accel] and re.match(r"\d+\.\d+", e["qemu"]["version"]) and os.path.isfile(e["qemu"]["path"]) and not e["problems"],
                   "and QEMU is taken if somebody wants it", "%s, %s, QEMU %s: %s" % (e["accel"], e["mode"], (e["qemu"] or {}).get("version"), e["why"]))
        self.watch.look()
        self.watch.with_qemu = False
        os.rename(b.root + "/data/base.img", b.root + "/data/away")
        try:
            d = b.json("doctor")
            self.check(d["problems"] and b.ondol("up").code == 1, "without the system neither", str(d["problems"])[:200])
        finally:
            os.rename(b.root + "/data/away", b.root + "/data/base.img")
        r = b.ondol("drop", "--ui")
        self.check(r.code == 2 and r.err, "there is no window on Linux, and it says so", r.err.decode("utf-8", "replace").strip()[:200])


def clear_on_white(p):
    """A PDF has no transparency: what can be seen through is on white paper."""
    px, out = p.pixels, bytearray(p.pixels)
    known = {}
    for i in range(0, len(px), 4):
        c = px[i:i + 4]
        if c[3] != 255:
            if c not in known:
                known[c] = bytes((x * c[3] + 255 * (255 - c[3]) + 127) // 255 for x in c[:3]) + b"\xff"
            out[i:i + 4] = known[c]
    return samples.Picture(p.width, p.height, bytes(out))


def main():
    ap = argparse.ArgumentParser(description="Black-box verifier for Ondol v5 (G16, G17-L).")
    ap.add_argument("--mkdist", default=os.path.join(HERE, "mkdist"), help="builder of the bundles (default: ./mkdist)")
    ap.add_argument("--dist", default=os.path.join(HERE, "dist"), help="where it puts them (default: ./dist)")
    ap.add_argument("--seed", help="repeat the run with this seed (never prints PASS)")
    ap.add_argument("--gates", help="comma-separated subset of %s (never prints PASS)" % ",".join(PARTS))
    ap.add_argument("--only", help="comma-separated parts: %s (never prints PASS)" % ",".join(sum(PARTS.values(), ())))
    ap.add_argument("--workdir", help="where logs and copies of the bundle go (default: a new directory in ./verify-out)")
    ap.add_argument("--keep", action="store_true", help="keep the copies even after a good run")
    ap.add_argument("--timeout-scale", type=float, default=1.0, metavar="X", help="multiply all time limits (above 1: never prints PASS)")
    args = ap.parse_args()

    if os.geteuid():
        ap.error("it has to be root: Ondol runs as a user of its own, and strangers try to get to it")
    gates, parts = list(PARTS), set(sum(PARTS.values(), ()))
    if args.gates:
        gates = args.gates.upper().split(",")
        if set(gates) - set(PARTS):
            ap.error("unknown gate in %s" % args.gates)
    if args.only:
        if set(args.only.split(",")) - parts:
            ap.error("unknown part in %s" % args.only)
        parts = set(args.only.split(","))
        gates = [g for g in gates if parts & set(PARTS[g])]
    seed = args.seed or secrets.token_hex(8)
    partial = bool(args.seed or args.gates or args.only or args.timeout_scale > 1)
    workdir = os.path.abspath(args.workdir or os.path.join(HERE, "verify-out", time.strftime("v5-%Y%m%d-%H%M%S-") + secrets.token_hex(2)))
    os.makedirs(workdir, exist_ok=False)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))

    begun = time.monotonic()
    log("verify_os_v5.py  %s" % datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z"))
    log("seed %s%s" % (seed, " (given)" if args.seed else ""))
    log("logs %s" % workdir)
    verifier = None
    try:
        qemu = subprocess.run(["qemu-system-x86_64", "--version"], stdout=subprocess.PIPE).stdout
        log(qemu.decode().split("\n")[0])
        old, new = check_locks()
        log("locked %d files of v1, v2, v3 and v4" % len(old))
        for name, digest in sorted(new.items()):
            log("locked %s  %s" % (digest, name))
        verifier = Verifier(seed, os.path.abspath(args.mkdist), os.path.abspath(args.dist), workdir, args.timeout_scale, parts)
        atexit.register(verifier.clean)
        results = verifier.run(gates)
    except (Failure, OSError) as e:
        log("FAIL  %s" % e)
        results = {}
    except Exception:
        log("FAIL  verifier error\n" + traceback.format_exc())
        results = {}
    good = bool(results) and all(results.values()) and set(results) >= set(gates)
    if good and not args.keep:
        shutil.rmtree(os.path.join(workdir, "w"))
    log("\n%s  G17-W PENDING_WINDOWS_RUNNER  in %.0f s" % ("  ".join("%s %s" % (g, "PASS" if results.get(g) else "FAIL") for g in PARTS if g in gates), time.monotonic() - begun))
    if partial and good:
        log("PARTIAL RUN OK (not a verdict)")
        return 3
    log("PASS" if good else "FAIL")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())

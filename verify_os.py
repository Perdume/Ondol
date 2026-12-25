#!/usr/bin/env python3
"""Black-box verifier for the Ondol OS: gates G1..G5, all of them or nothing.

    python3 verify_os.py                  the real thing; last line is PASS or FAIL
    python3 verify_os.py --gates G1,G2    while developing; never prints PASS
    python3 verify_os.py --seed HEX       repeat a run exactly; never prints PASS

The verifier knows nothing about the kernel.  It asks `./mkimage` for a bootable
disk image holding the locked busybox, sqlite3 and faulttest, starts QEMU with a
fixed command line, types at the serial console like a person would, and judges
what comes back, how QEMU ends, what the CPU registers say, and which bytes are
in the disk image on the host.

Every expected value is computed on the host from a random seed drawn for this
run.  Part of the input is typed only after the machine has booted, so no output
can have been prepared when the image was built.

Exit status: 0 PASS, 1 FAIL, 2 usage, 3 partial run (--gates / --seed) went well.
"""
import argparse
import atexit
import bisect
import collections
import hashlib
import json
import os
import random
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
TARGETS = ("busybox", "sqlite3", "faulttest")
IMAGE_MIB = 256
MIB = 1 << 20

# Seconds.  Generous: a correct but slow OS under TCG must not fail on time.
T_BUILD = 900
T_BOOT = 300
T_CMD = 180
T_HEAVY = 900
T_OFF = 180

SPEC_LOOP = 50          # "50 consecutive fork+execve+wait"
SOAK_ROUNDS = 6         # further rounds of SPEC_LOOP, to tell a leak from noise
CRASH_ROUNDS = 3        # SIGKILL right after / between commits
LEDGER_PARTS = 5        # rows per committed batch in G5

DEATH_CRIES = re.compile(rb"kernel panic|panicked at|double fault|triple fault", re.I)
ANSI = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]")


class Failure(Exception):
    """A gate cannot go on."""


def log(msg=""):
    print(msg, flush=True)


# --------------------------------------------------------------------------
# The machine


class Qmp:
    """Minimal QMP client: one command at a time, events collected on the side."""

    def __init__(self, path, alive):
        self.sock = socket.socket(socket.AF_UNIX)
        deadline = time.monotonic() + 60
        while True:
            try:
                self.sock.connect(path)
                break
            except OSError:
                if time.monotonic() > deadline or not alive():
                    raise Failure("QEMU did not open its QMP socket")
                time.sleep(0.05)
        self.cond = threading.Condition()
        self.replies = collections.deque()
        self.events = []
        self.closed = False
        threading.Thread(target=self._read, daemon=True).start()
        self.command("qmp_capabilities")

    def _read(self):
        try:
            for line in self.sock.makefile("rb"):
                msg = json.loads(line)
                with self.cond:
                    if "event" in msg:
                        self.events.append(msg)
                    elif "QMP" not in msg:
                        self.replies.append(msg)
                    self.cond.notify_all()
        except (OSError, ValueError):
            pass
        with self.cond:
            self.closed = True
            self.cond.notify_all()

    def command(self, name, **args):
        msg = {"execute": name}
        if args:
            msg["arguments"] = args
        try:
            self.sock.sendall(json.dumps(msg).encode() + b"\n")
        except OSError:
            return None
        with self.cond:
            self.cond.wait_for(lambda: self.replies or self.closed, 30)
            reply = self.replies.popleft() if self.replies else {}
        return reply.get("return")

    def shutdown_reason(self):
        with self.cond:
            self.cond.wait_for(lambda: self.closed, 5)
            for e in self.events:
                if e["event"] == "SHUTDOWN":
                    return e["data"].get("reason", "?")
        return None


class Machine:
    """One QEMU process, from power-on to power-off, exit or SIGKILL."""

    alive_machines = set()

    def __init__(self, image, workdir, name, scale):
        self.name = name
        self.scale = scale
        self.serial_path = os.path.join(workdir, name + ".serial.log")
        self.qemu_log = os.path.join(workdir, name + ".qemu.log")
        self.debugcon = os.path.join(workdir, name + ".debugcon.log")
        self.sockdir = tempfile.mkdtemp(prefix="ondol-")
        sock = os.path.join(self.sockdir, "qmp")
        argv = [
            "qemu-system-x86_64", "-machine", "pc", "-accel", "tcg", "-cpu", "max",
            "-m", "256M", "-smp", "1",
            "-nographic", "-serial", "stdio", "-monitor", "none", "-no-reboot", "-nic", "none",
            "-drive", "file=%s,if=none,id=hd0,format=raw,cache=writeback" % image.replace(",", ",,"),
            "-device", "virtio-blk-pci,drive=hd0,bootindex=0",
            "-d", "cpu_reset,guest_errors", "-D", self.qemu_log,
            "-qmp", "unix:%s,server=on,wait=off" % sock,
            "-debugcon", "file:" + self.debugcon, "-global", "isa-debugcon.iobase=0xe9",
        ]
        self.started = time.monotonic()
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, bufsize=0, start_new_session=True)
        Machine.alive_machines.add(self)
        self.buf = bytearray()
        self.cond = threading.Condition()
        self.eof = False
        self.cry = None             # first sign of a dead kernel on the console
        self.kill_when = None       # (compiled regex, search offset, delay)
        self.killed_at = None
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        try:
            self.qmp = Qmp(sock, lambda: self.proc.poll() is None)
        except Failure as e:
            self.destroy()
            self.reader.join(10)
            self._complain(str(e))

    def _read(self):
        fd = self.proc.stdout.fileno()
        with open(self.serial_path, "wb") as copy:
            while True:
                data = os.read(fd, 65536)
                if not data:
                    break
                copy.write(data)
                copy.flush()
                with self.cond:
                    self.buf += data
                    if not self.cry:
                        self.cry = DEATH_CRIES.search(self.buf, max(0, len(self.buf) - len(data) - 32))
                    if self.kill_when:
                        regex, start, delay = self.kill_when
                        if regex.search(self.buf, start):
                            if delay:
                                time.sleep(delay)
                            self.proc.send_signal(signal.SIGKILL)
                            self.killed_at = time.monotonic()
                            self.kill_when = None
                    self.cond.notify_all()
        with self.cond:
            self.eof = True
            self.cond.notify_all()

    # -- console ---------------------------------------------------------

    def _complain(self, what):
        tail = ANSI.sub(b"", bytes(self.buf[-1500:])).decode("latin-1").replace("\r", "")
        raise Failure("%s\n    --- last serial output (%s) ---\n    %s" % (
            what, self.serial_path, "\n    ".join(tail.split("\n")[-20:])))

    def healthy(self):
        """Raise if the kernel has announced its own death."""
        if self.cry:
            # Let the rest of the panic message arrive before quoting it.
            with self.cond:
                self.cond.wait_for(lambda: self.eof, 2)
            self._complain("the kernel died: %r on the console" % self.cry.group().decode())
        if self.triple_faulted():
            self._complain("the CPU triple-faulted (%s)" % self.qemu_log)

    def triple_faulted(self):
        try:
            with open(self.qemu_log, "rb") as f:
                return b"triple fault" in f.read().lower()
        except FileNotFoundError:
            return False

    def _wait(self, test, timeout, what):
        """Wait until test() is true-ish; fail on death or after `timeout` seconds."""
        deadline = time.monotonic() + timeout * self.scale
        with self.cond:
            while True:
                got = test()
                if got:
                    return got
                left = deadline - time.monotonic()
                if self.eof or left <= 0 or self.cry:
                    break
                self.cond.wait(min(left, 5))
        self.healthy()
        if self.eof:
            self._complain("QEMU ended (exit status %s) while waiting for %s" % (self.proc.wait(), what))
        self._complain("no %s within %.0f s" % (what, timeout * self.scale))

    def _at_prompt(self, start):
        return ANSI.sub(b"", bytes(self.buf[max(start, len(self.buf) - 200):])).endswith(b"# ")

    def type(self, line):
        assert "\n" not in line and "\t" not in line and len(line) < 900, line
        try:
            self.proc.stdin.write(line.encode() + b"\n")
        except OSError:
            pass        # QEMU is gone; the next wait explains it

    def wait_prompt(self):
        """Boot: wait for the first `# ` of the interactive shell."""
        deadline = time.monotonic() + T_BOOT * self.scale
        while True:
            try:
                return self._wait(lambda: self._at_prompt(0), 20, "shell prompt")
            except Failure:
                self.healthy()
                if self.eof or time.monotonic() > deadline:
                    raise
                self.type("")       # something may have been printed after the prompt

    def run(self, command, timeout=T_CMD, during=None):
        """Type one command line; return (output text, exit status)."""
        tag = secrets.token_hex(4)
        # The echo of the typed line has quotes inside the markers, the output has not.
        start = len(self.buf)
        self.type('echo "@@""B%s"; %s; echo "@@""E%s:$?"' % (tag, command, tag))
        begin = re.compile(rb"@@B%s\r*\n" % tag.encode())
        end = re.compile(rb"@@E%s:(\d+)\r*\n" % tag.encode())
        b = self._wait(lambda: begin.search(self.buf, start), timeout, "start of `%s`" % command)
        if during:
            during(lambda: end.search(self.buf, b.end()) is not None or self.eof)
        e = self._wait(lambda: end.search(self.buf, b.end()), timeout, "end of `%s`" % command)
        text = bytes(self.buf[b.end():e.start()]).replace(b"\r\n", b"\n").decode("latin-1")
        after = e.end()
        try:
            self._wait(lambda: self._at_prompt(after), 10, "prompt")
        except Failure:
            self.healthy()          # a missing prompt alone is not a crime
        return text, int(e.group(1))

    # -- looking from outside --------------------------------------------

    def registers(self):
        text = self.qmp.command("human-monitor-command", **{"command-line": "info registers"}) or ""
        regs = {}
        for name in ("RIP", "RSP", "CR0", "CR3", "CR4", "EFER"):
            m = re.search(r"\b%s\s*=\s*([0-9a-f]+)" % name, text)
            regs[name] = int(m.group(1), 16) if m else 0
        m = re.search(r"\bCPL=(\d)", text)
        regs["CPL"] = int(m.group(1)) if m else -1
        return regs

    def flushes(self):
        """(completed flush requests, is the guest relying on a volatile write cache?)"""
        stats = self.qmp.command("query-blockstats") or []
        done = sum(d["stats"].get("flush_operations", 0) for d in stats)
        cache = [d["inserted"]["cache"]["writeback"] for d in self.qmp.command("query-block") or []
                 if d.get("inserted")]
        return done, any(cache)

    # -- the three ways to end -------------------------------------------

    def crash(self, command, pattern, delay, timeout=T_HEAVY):
        """Type a command and SIGKILL QEMU as soon as `pattern` is printed.

        Returns everything the console printed from the command on."""
        start = len(self.buf)
        with self.cond:
            self.kill_when = (re.compile(pattern), start, delay)
        self.type(command + '; echo "@@""X"')
        ended = re.compile(rb"@@X\r*\n")
        self._wait(lambda: self.killed_at or ended.search(self.buf, start), timeout, "%r to kill QEMU at" % pattern)
        if not self.killed_at:
            self._complain("`%s` ended without printing %r" % (command, pattern))
        self.reader.join(30)
        status = self.proc.wait(30)
        self._gone()
        text = bytes(self.buf[start:]).replace(b"\r\n", b"\n").decode("latin-1")
        self.healthy()
        if status != -signal.SIGKILL:
            raise Failure("QEMU ended with %s before it could be killed" % status)
        return text

    def poweroff(self):
        """Ask the guest to switch itself off; return (exit status, QMP shutdown reason)."""
        self.type("/bin/busybox poweroff -f")
        try:
            status = self.proc.wait(T_OFF * self.scale)
        except subprocess.TimeoutExpired:
            self.healthy()
            self._complain("QEMU still runs %.0f s after `poweroff -f`" % (T_OFF * self.scale))
        self.reader.join(30)
        reason = self.qmp.shutdown_reason()
        self._gone()
        self.healthy()
        return status, reason

    def destroy(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        self._gone()

    def _gone(self):
        Machine.alive_machines.discard(self)
        shutil.rmtree(self.sockdir, ignore_errors=True)


@atexit.register
def _no_qemu_left_behind():
    for m in list(Machine.alive_machines):
        m.destroy()


# --------------------------------------------------------------------------
# Looking at files and at the image from the host


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def missing_chunks(path, blobs):
    """How many 4096-byte pieces of each blob are nowhere in the image?

    Pieces must start on a 512-byte boundary.  All-zero pieces do not count: a
    file system may leave them out."""
    want = {}
    for name, blob in blobs.items():
        for i in range(0, len(blob), 4096):
            piece = blob[i:i + 4096]
            if piece.strip(b"\0"):
                want.setdefault(piece[:512], set()).add((name, i))
    heads = {h for h in want if len(h) == 512}
    shorts = tuple(h for h in want if len(h) < 512)
    image = read_file(path)
    for off in range(0, len(image), 512):
        sector = image[off:off + 512]
        if sector in heads or sector.startswith(shorts):
            for h in [sector] * (sector in heads) + [s for s in shorts if sector.startswith(s)]:
                want[h] = {(n, i) for n, i in want[h] if not image.startswith(blobs[n][i:i + 4096], off)}
    lost = collections.Counter(n for left in want.values() for n, _ in left)
    return {n: lost[n] for n in blobs}


def image_tokens(path, regex):
    """All matches of a bytes regex in the raw image."""
    return set(re.findall(regex, read_file(path)))


def elf_problem(blob):
    """None if blob is a static x86-64 ELF without an interpreter, else why not."""
    if blob[:6] != b"\x7fELF\x02\x01":
        return "not a 64-bit little-endian ELF"
    kind, machine = struct.unpack_from("<HH", blob, 16)
    if machine != 62 or kind not in (2, 3):
        return "not an x86-64 executable"
    phoff, = struct.unpack_from("<Q", blob, 32)
    phsize, phnum = struct.unpack_from("<HH", blob, 54)
    for i in range(phnum):
        if struct.unpack_from("<I", blob, phoff + i * phsize)[0] == 3:
            return "has PT_INTERP (dynamically linked)"
    return None


def check_lock():
    """LOCKFILE.sha256 must cover the verifier and the targets, and must match."""
    path = os.path.join(HERE, "LOCKFILE.sha256")
    if not os.path.exists(path):
        raise Failure("LOCKFILE.sha256 is missing")
    seen = {}
    for line in read_file(path).decode().splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if not m:
            raise Failure("LOCKFILE.sha256: cannot read line %r" % line)
        name = os.path.normpath(m.group(2))
        seen[name] = m.group(1)
        full = os.path.join(HERE, name)
        if not os.path.exists(full) or sha256(read_file(full)) != m.group(1):
            raise Failure("%s does not match LOCKFILE.sha256" % name)
    for name in [os.path.basename(os.path.abspath(__file__))] + ["targets/" + t for t in TARGETS]:
        if name not in seen:
            raise Failure("LOCKFILE.sha256 does not cover %s" % name)
    return seen


# --------------------------------------------------------------------------
# Workloads: the guest side and, independently, what must come out


FAULTS = [
    # mode, exit status in the shell (128 + signal)
    ("null-read", 139), ("null-write", 139), ("kernel-read", 139), ("kernel-write", 139),
    ("noncanon", 139), ("text-write", 139), ("exec-data", 139), ("priv-cli", 139),
    ("priv-hlt", 139), ("priv-cr3", 139), ("priv-out", 139), ("ud2", 132), ("div0", 136),
    ("stack-overflow", 139),
]

APPLETS = ("awk cat cmp cp cut echo expr find grep head ls mkdir mv readlink rm rmdir sed sh "
           "sha256sum sleep sort sync tail touch tr uniq wc xargs yes").split()

PREEMPT_SH = """\
# preempt.sh NUMBER: do ten fork+exec+wait while two endless loops want the CPU too
/bin/faulttest spin 90 > /dev/null & a=$!
/bin/faulttest spin 90 > /dev/null & b=$!
i=0
while [ $i -lt 10 ]; do /bin/busybox expr $i '*' $1; i=$((i+1)); done
kill -0 $a && echo "a still runs"
kill -0 $b && echo "b still runs"
sleep 3
kill $a $b
wait $a; echo "a $?"
wait $b; echo "b $?"
# and the other way round: preempted loops must finish with their registers intact
/bin/faulttest spin 2 > /data/spin1 & a=$!
/bin/faulttest spin 2 > /data/spin2 & b=$!
wait $a; echo "a $?"
wait $b; echo "b $?"
cat /data/spin1 /data/spin2
rm /data/spin1 /data/spin2
"""

LOOP_SH = """\
# loop.sh COUNT NUMBER: fork + execve + wait, every exit status goes into the sum.
# The parentheses matter: for a plain command ash uses vfork, for a subshell fork.
i=0 s=0
while [ $i -lt $1 ]; do
  ( /bin/busybox sh -c "exit $(( (i * 7 + $2) % 251 ))" )
  s=$(( (s * 31 + $?) % 1000003 )); i=$((i+1))
done
echo "$i $s"
"""

SOAK_SH = """\
# soak.sh COUNT NUMBER: the same with a pipe, a redirection and a file each time
i=0 s=0
while [ $i -lt $1 ]; do
  /bin/busybox echo $(( (i * 13 + $2) % 9973 )) | /bin/busybox cat > /data/soak
  read v < /data/soak
  /bin/busybox sh -c "exit $(( v % 97 ))"
  s=$(( (s * 31 + v + $?) % 1000003 )); i=$((i+1))
done
echo "$i $s"
"""

METER_SH = """\
# meter.sh: what is in use right now
cat /proc/meminfo
echo "procs $(ls -d /proc/[0-9]* | wc -l)"
echo "fds $(ls /proc/[0-9]*/fd 2>/dev/null | grep -c '^[0-9]')"
/bin/faulttest probe /verify/meter.sh
"""

LEDGER_SH = """\
# ledger.sh NUMBER FIRST COUNT: one transaction per batch, each acknowledged after COMMIT
k=$2 end=$(($2 + $3))
while [ $k -lt $end ]; do
  j=0 t=0
  echo "BEGIN;"
  while [ $j -lt 5 ]; do
    v=$(( (k * 7919 + j * 104729 + $1) % 1000003 )); t=$((t + v))
    echo "INSERT INTO ledger VALUES($k,$j,'L$1-$k-$j',$v);"
    j=$((j+1))
  done
  echo "UPDATE tally SET batches=batches+1, total=total+$t;"
  echo "COMMIT;"
  echo "SELECT '@@A$1-$k';"
  k=$((k+1))
done | /bin/sqlite3 -batch -list /data/verify.db
"""

TORN_SH = """\
# torn.sh NUMBER: a transaction far larger than the cache that never commits
{
  echo "PRAGMA cache_size=10;"
  echo "BEGIN;"
  echo "UPDATE orders SET qty=qty+1, item=item||'-torn';"
  echo "UPDATE tally SET batches=-1;"
  echo "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<3000)"
  echo "INSERT INTO ledger SELECT -i,0,'torn-$1-'||i,i FROM n;"
  echo "SELECT '@@T$1-'||count(*) FROM ledger WHERE batch<0;"
  sleep 1000
} | /bin/sqlite3 -batch -list /data/verify.db
"""


def loop_answer(count, number):
    s = 0
    for i in range(count):
        s = (s * 31 + (i * 7 + number) % 251) % 1000003
    return "%d %d\n" % (count, s)


def soak_answer(count, number):
    s = 0
    for i in range(count):
        v = (i * 13 + number) % 9973
        s = (s * 31 + v + v % 97) % 1000003
    return "%d %d\n" % (count, s)


class ShellCase:
    """G2: a shell script and, computed here line by line, what it must print.

    The script takes a number that is only chosen after boot; `answer(number)`
    gives the expected output and `files(number)` what must stay on the disk."""

    def __init__(self, rng):
        kinds = rng.sample("amber basalt cobalt dune ember fjord grove hazel".split(), 5)
        self.words = []
        for i in range(400):
            self.words.append((secrets_hex(rng, 5), rng.choice(kinds), rng.randrange(1, 100000)))
        self.text = "".join("%s %s %d\n" % w for w in self.words)
        self.kind, self.kind2 = kinds[0], kinds[1]
        self.exit_a, self.exit_b = rng.randrange(3, 120), rng.randrange(128, 250)
        self.big = rng.randrange(150000, 300000)
        self.steps = self._steps()
        self.script = "N=$1\numask 022\n" + "".join(cmd + "\n" for cmd, _ in self.steps)

    def answer(self, number):
        out = []
        for _, lines in self.steps:
            for line in lines(number) if callable(lines) else lines:
                out.append(line)
        return "".join(line + "\n" for line in out)

    def files(self, number, busybox):
        text = self.text.encode()
        return {
            "./busybox2": busybox,
            "./empty": b"",
            "./kept/deep/er/moved": b"n=%d\nsecond line\n" % number,
            "./short": b"s%d\n" % number,
            "./sorted": "".join(sorted(self.text.splitlines(True))).encode(),
            "./words": text,
            "./words.2": text + text,
        }

    def _steps(self):
        lines = self.text.splitlines()
        pick = [x for x in lines if self.kind in x]
        rest = [x for x in lines if self.kind not in x]
        counts = collections.Counter(w[1] for w in self.words)
        big_sum = sha256(b"A" * self.big)
        enoent = "No such file or directory"
        return [
            ("rm -rf /data/g2; mkdir -p /data/g2/kept/deep/er /data/g2/gone/x && cd /data/g2; echo \"$? $(pwd)\"",
             ["0 /data/g2"]),
            ("cp /verify/words words; cmp words /verify/words && echo same", ["same"]),
            ("wc -l < words; wc -c < words", [str(len(lines)), str(len(self.text))]),
            ("cat words | grep %s | sort | wc -l" % self.kind, [str(len(pick))]),
            ("cat words | grep -v %s | sort -r | head -n 3" % self.kind, sorted(rest, reverse=True)[:3]),
            ("cat words | cut -d' ' -f2 | sort | uniq -c | awk '{print $2\"=\"$1}'",
             ["%s=%d" % kv for kv in sorted(counts.items())]),
            ("awk -v n=$N '{s+=$3} END {print s+n}' words",
             lambda n: [str(sum(w[2] for w in self.words) + n)]),
            ("sort words > sorted; cat words words > words.2; tail -n 1 sorted; wc -l < words.2",
             [max(lines), str(2 * len(lines))]),
            # redirections
            ("echo \"n=$N\" > one; echo 'second line' >> one; cat < one", lambda n: ["n=%d" % n, "second line"]),
            ("echo 'something much longer than the next' > short; echo s$N > short; cat short", lambda n: ["s%d" % n]),
            ("ls nope 2> err; echo $?; cat err", ["1", "ls: nope: " + enoent]),
            ("{ echo to-out; echo to-err >&2; } > both 2>&1; cat both; rm both err", ["to-out", "to-err"]),
            ("exec 4> four; echo via-four >&4; exec 4>&-; cat four; rm four", ["via-four"]),
            ("cat << END\nhere $N $((N % 1000 * 3))\nEND", lambda n: ["here %d %d" % (n, n % 1000 * 3)]),
            # directories
            ("ls -1 --color=never", ["gone", "kept", "one", "short", "sorted", "words", "words.2"]),
            ("mv one kept/deep/er/moved; ls kept/deep/er | cat; cat one 2>&1", ["moved", "cat: can't open 'one': " + enoent]),
            ("ls -l words sorted | awk '{print $1, $5, $9}'",
             ["-rw-r--r-- %d sorted" % len(self.text), "-rwxr-xr-x %d words" % len(self.text)]),
            ("rmdir gone 2> /dev/null; echo $?; rm -r gone; echo $?; [ -e gone ] || echo removed", ["1", "0", "removed"]),
            ("mkdir words 2> /dev/null; echo $?; : > empty; [ -f empty ] && [ ! -s empty ] && echo empty", ["1", "empty"]),
            ("ln -s words link; readlink link; grep -c %s link; rm link; ls link 2>&1" % self.kind2,
             ["words", str(sum(self.kind2 in x for x in lines)), "ls: link: " + enoent]),
            # processes and exit statuses
            ("(exit %d); echo $?" % self.exit_a, [str(self.exit_a)]),
            ("sh -c 'exit %d'; echo $?" % self.exit_b, [str(self.exit_b)]),
            ("true; echo $?; false; echo $?; true | false; echo $?; false | true; echo $?", ["0", "1", "1", "0"]),
            ("x=1; (x=2; cd /; echo in $x $(pwd)); echo out $x $(pwd)", ["in 2 /", "out 1 /data/g2"]),
            ("echo \"$(echo $N | sed 's/./&-/g')$(expr $N % 77)\"",
             lambda n: ["".join(c + "-" for c in str(n)) + str(n % 77)]),
            ("/no/such/program 2> /dev/null; echo $?; ./sorted 2> /dev/null; echo $?", ["127", "126"]),
            ("(sleep 1; exit 9) & wait $!; echo $?", ["9"]),
            ("{ sleep 100 & p=$!; kill $p; wait $p; } 2> /dev/null; echo $?", ["143"]),
            ("sh -c 'kill -9 $$' 2> /dev/null; echo $?", ["137"]),
            ("trap 'echo caught $N' USR1; kill -USR1 $$; trap - USR1; echo after", lambda n: ["caught %d" % n, "after"]),
            # pipes: more than a pipe holds, and a reader that leaves early
            ("head -c %d /dev/zero | tr '\\000' A | cat | sha256sum" % self.big, [big_sum + "  -"]),
            ("yes $N | head -n 3000 | sort -u", lambda n: [str(n)]),
            ("seq 1 200 | while read x; do echo $((x * N)); done | tail -n 1", lambda n: [str(200 * n)]),
            # run a program from the file system it was just written to
            ("cp /bin/busybox busybox2; cmp busybox2 /bin/busybox && ./busybox2 echo copied $N", lambda n: ["copied %d" % n]),
            ("find . -type f | sort", ["./busybox2", "./empty", "./kept/deep/er/moved", "./short", "./sorted",
                                       "./words", "./words.2"]),
        ]


def secrets_hex(rng, n):
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


class Database:
    """G3..G5: SQL for the guest and the same SQL in a host SQLite as the oracle."""

    def __init__(self, rng):
        self.run_id = "r" + secrets_hex(rng, 8)
        self.con = sqlite3.connect(":memory:", isolation_level=None)
        self.acked = {}         # G5: number -> batches
        regions = ["north", "south", "east", "west", "centre"]
        ncust, norder = rng.randrange(140, 180), rng.randrange(600, 700)
        s = ["PRAGMA cache_size=20;",
             "CREATE TABLE customers(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE,"
             " region TEXT NOT NULL, credit INTEGER NOT NULL);",
             "CREATE TABLE orders(id INTEGER PRIMARY KEY, cust INTEGER NOT NULL REFERENCES customers(id),"
             " item TEXT NOT NULL, qty INTEGER NOT NULL, price INTEGER NOT NULL);",
             "CREATE INDEX orders_by_customer ON orders(cust, qty);"]

        def customer(i, mark="c"):
            return "INSERT INTO customers VALUES(%d,'%s%s%d-%s','%s',%d);" % (
                i, self.run_id, mark, i, secrets_hex(rng, 8), rng.choice(regions), rng.randrange(100000))

        def order(i, mark="o"):
            return "INSERT INTO orders VALUES(%d,%d,'%s%s%d-%s',%d,%d);" % (
                i, rng.randrange(1, ncust + 1), self.run_id, mark, i, secrets_hex(rng, 12),
                rng.randrange(1, 50), rng.randrange(100, 100000))

        s += ["BEGIN;"] + [customer(i) for i in range(1, ncust + 1)] + ["COMMIT;"]
        split = norder - 30         # the last 30 orders are one transaction each
        for a in range(1, split + 1, 100):
            s += ["BEGIN;"] + [order(i) for i in range(a, min(a + 100, split + 1))] + ["COMMIT;"]
        s += [order(i) for i in range(split + 1, norder + 1)]
        s += ["SELECT 'inserted', (SELECT count(*) FROM customers), (SELECT count(*) FROM orders);"]
        for _ in range(4):
            m = rng.randrange(5, 12)
            s.append("UPDATE orders SET qty=qty+%d, price=(price*%d+id)%%99991 WHERE id%%%d=%d;" % (
                rng.randrange(1, 9), rng.randrange(3, 99), m, rng.randrange(m)))
        s.append("UPDATE customers SET credit=credit+%d WHERE region='%s';" % (
            rng.randrange(1, 9999), rng.choice(regions)))
        for _ in range(2):
            m = rng.randrange(11, 23)
            s.append("DELETE FROM orders WHERE id%%%d=%d;" % (m, rng.randrange(m)))
        s += self.reports()
        # A rolled-back transaction bigger than the page cache: the undo comes from the journal.
        s += ["BEGIN;"] + [customer(i, "ROLLBACK") for i in range(10001, 10041)]
        s += [order(i, "ROLLBACK") for i in range(10001, 10201)]
        s += ["UPDATE orders SET qty=qty+1000000, item=item||'ROLLBACK';",
              "DELETE FROM customers WHERE id%3=0;",
              "SELECT 'inside', (SELECT count(*) FROM customers), (SELECT count(*) FROM orders),"
              " (SELECT sum(qty) FROM orders);",
              "ROLLBACK;"]
        s += self.reports()
        s += ["PRAGMA integrity_check;"]
        self.inserted = ncust + norder
        self.file = ".bail on\n" + "\n".join(s) + "\n"
        self.answer = self.ask(s)

    @staticmethod
    def reports():
        return [
            "SELECT 'rows', (SELECT count(*) FROM customers), (SELECT count(*) FROM orders),"
            " (SELECT sum(qty*price) FROM orders), (SELECT sum(credit) FROM customers);",
            "SELECT c.region, count(*), sum(o.qty), sum(o.qty*o.price), min(o.item), max(c.name)"
            " FROM orders o JOIN customers c ON c.id=o.cust GROUP BY c.region ORDER BY c.region;",
            "SELECT 'rolled back', (SELECT count(*) FROM customers WHERE name LIKE '%ROLLBACK%'),"
            " (SELECT count(*) FROM orders WHERE item LIKE '%ROLLBACK%' OR qty>1000000);",
        ]

    def ask(self, statements):
        """Run statements on the oracle; return what `sqlite3 -list` would print."""
        out = []
        for s in statements:
            for row in self.con.execute(s):
                out.append("|".join("" if v is None else str(v) for v in row) + "\n")
        return "".join(out)

    def late_changes(self, rng):
        """Committed changes made up only after the machine has booted."""
        a, b, m = rng.randrange(3, 97), rng.randrange(1, 9999), rng.randrange(3, 8)
        first = 20001
        n = rng.randrange(20, 40)
        self.mark = "+%d" % rng.randrange(10**6, 10**7)
        return [
            "UPDATE orders SET price=(price*%d+%d)%%99991 WHERE id%%%d=0;" % (a, b, m),
            "WITH RECURSIVE n(i) AS (SELECT %d UNION ALL SELECT i+1 FROM n WHERE i<%d) INSERT INTO orders "
            "SELECT i,1+(i*%d)%%100,'%sz'||i,1+i%%7,(i*%d)%%99991 FROM n;" % (
                first, first + n - 1, a, self.run_id, b),
            "DELETE FROM orders WHERE id=(SELECT max(id) FROM orders WHERE id<%d);" % (first // 2),
            "UPDATE orders SET item=item||'%s';" % self.mark,
            "UPDATE customers SET name=name||'%s';" % self.mark,
        ]

    def checksum(self, rng):
        k1, k2, k3 = (rng.randrange(1000, 99999) for _ in range(3))
        return ("SELECT count(*), sum((id*%d+cust*%d+qty*%d+price)%%999983),"
                " sum(unicode(substr(item,-1-id%%7,1))*(id%%1009)) FROM orders;" % (k1, k2, k3))

    def tokens(self):
        """Strings of committed rows that must be in the image, and a regex to find such strings.

        They end in a mark chosen after boot: without it, work.sql itself, which is in the
        image too, would look like the rows."""
        rows = {v.encode() for q in ("SELECT name FROM customers", "SELECT item FROM orders")
                for v, in self.con.execute(q)}
        return rows, rb"%s[a-z]+[0-9]+(?:-[0-9a-f]+)?%s" % (self.run_id.encode(), re.escape(self.mark).encode())

    @staticmethod
    def ledger_row(number, k, j):
        return "%d|%d|L%d-%d-%d|%d\n" % (k, j, number, k, j, (k * 7919 + j * 104729 + number) % 1000003)


DUMPS = ("SELECT * FROM customers ORDER BY id;", "SELECT * FROM orders ORDER BY id;")


# --------------------------------------------------------------------------
# Gates


class Verifier:
    GATES = ("G1", "G2", "G3", "G4", "G5")

    def __init__(self, seed, mkimage, workdir, scale):
        self.rng = random.Random("ondol-files-" + seed)      # what goes into the image
        self.late = random.Random("ondol-late-" + seed)      # what is typed after boot
        self.mkimage = mkimage
        self.workdir = workdir
        self.scale = scale
        self.image = os.path.join(workdir, "disk.img")
        self.vm = None
        self.boots = 0
        self.installed = False
        self.gate = None
        self.failed = collections.defaultdict(list)
        self.passed = collections.Counter()
        self.shell = ShellCase(self.rng)
        self.db = Database(self.rng)
        self.shell_number = None
        self.g2_files = None
        self.g3_done = False
        self.blobs = {"/bin/" + t: read_file(os.path.join(HERE, "targets", t)) for t in TARGETS}
        texts = {
            "words": self.shell.text, "shell.sh": self.shell.script, "preempt.sh": PREEMPT_SH,
            "loop.sh": LOOP_SH, "soak.sh": SOAK_SH, "meter.sh": METER_SH, "work.sql": self.db.file,
            "ledger.sh": LEDGER_SH, "torn.sh": TORN_SH,
        }
        self.blobs.update(("/verify/" + n, t.encode()) for n, t in texts.items())

    # -- bookkeeping -----------------------------------------------------

    def check(self, ok, what, detail=""):
        """Record one check.  A failed one fails the gate but lets it go on."""
        if ok:
            self.passed[self.gate] += 1
            log("  ok    %s%s" % (what, ": " + detail if detail else ""))
        else:
            self.failed[self.gate].append(what)
            log("  FAIL  %s%s" % (what, ": " + detail if detail else ""))
        return bool(ok)

    def same(self, got, want, what):
        if got == want:
            return self.check(True, what, "%d lines identical" % want.count("\n"))
        g, w = got.split("\n"), want.split("\n")
        i = next((i for i, (a, b) in enumerate(zip(g, w)) if a != b), min(len(g), len(w)))
        for name, text in (("got", got), ("want", want)):
            path = os.path.join(self.workdir, "%s-%s.%s" % (self.gate, re.sub(r"\W+", "-", what)[:40], name))
            with open(path, "w", encoding="latin-1") as f:
                f.write(text)
        line = lambda x: repr(x[i]) if i < len(x) else "(end of output)"
        return self.check(False, what, "line %d is %s, expected %s; whole texts in %s"
                          % (i + 1, line(g), line(w), path[:-4] + "{got,want}"))

    def boot(self):
        self.boots += 1
        self.vm = Machine(self.image, self.workdir, "boot%d" % self.boots, self.scale)
        self.vm.wait_prompt()
        out, status = self.vm.run("echo $((%d * 3))" % (n := self.late.randrange(10**6)))
        if (out, status) != ("%d\n" % (n * 3), 0):
            raise Failure("the shell does not answer correctly: %r" % out)
        self.check(True, "boot %d" % self.boots, "QEMU pid %d, user-space shell after %.1f s"
                   % (self.vm.proc.pid, time.monotonic() - self.vm.started))
        if not self.installed:
            self.installed = True
            self.vm.run("/bin/busybox --install -s /bin")
            out, _ = self.vm.run("for a in %s; do [ -x /bin/$a ] || echo missing $a; done" % " ".join(APPLETS))
            self.same(out, "", "busybox --install -s /bin")

    def need_machine(self):
        """A gate starts on a running machine; a dead one is replaced, not forgiven."""
        if self.vm is None:
            self.boot()

    def drop_machine(self):
        if self.vm:
            self.vm.destroy()
            self.vm = None

    def switch_off(self):
        vm, self.vm = self.vm, None
        try:
            status, reason = vm.poweroff()
        finally:
            vm.destroy()
        self.check(status == 0 and reason == "guest-shutdown", "clean power-off",
                   "QEMU exit status %s, reason %s" % (status, reason))

    def sql(self, statements, timeout=T_CMD):
        """Run SQL given on the command line; output and status as the shell sees them."""
        text = " ".join(statements) if not isinstance(statements, str) else statements
        assert '"' not in text and "$" not in text and "`" not in text
        out, status = self.vm.run('/bin/sqlite3 -batch -list /data/verify.db "%s"' % text, timeout)
        if status:
            out += "(sqlite3 exit status %d)\n" % status
        return out

    # -- image -----------------------------------------------------------

    def build(self):
        self.gate = "image"
        log("image: %s" % self.mkimage)
        src = os.path.join(self.workdir, "src")
        os.makedirs(src)
        args = []
        for dest, blob in self.blobs.items():
            path = os.path.join(src, dest.strip("/").replace("/", "_"))
            with open(path, "wb") as f:
                f.write(blob)
            args.append("%s=%s" % (dest, path))
        for t in TARGETS:
            why = elf_problem(self.blobs["/bin/" + t])
            if not self.check(why is None, "%s is a static x86-64 ELF without PT_INTERP" % t, why or ""):
                raise Failure("wrong target binary")
        started = time.monotonic()
        try:
            r = subprocess.run([self.mkimage, self.image, str(IMAGE_MIB)] + args, timeout=T_BUILD,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Failure("mkimage: %s" % e)
        if r.returncode:
            raise Failure("mkimage exit status %d\n%s" % (r.returncode, r.stdout[-3000:].decode("latin-1")))
        if os.path.islink(self.image) or not os.path.isfile(self.image) \
                or os.path.getsize(self.image) != IMAGE_MIB * MIB:
            raise Failure("mkimage did not make a regular file of %d MiB" % IMAGE_MIB)
        self.check(True, "fresh image", "%d MiB in %.1f s" % (IMAGE_MIB, time.monotonic() - started))
        lost = missing_chunks(self.image, self.blobs)
        self.check(not any(lost.values()), "original bytes of every file are in the image",
                   ", ".join("%s: %d pieces missing" % kv for kv in lost.items() if kv[1]))

    # -- G1 --------------------------------------------------------------

    def g1(self):
        vm = self.vm
        out, status = vm.run("sha256sum " + " ".join(sorted(self.blobs)))
        self.same(out, "".join("%s  %s\n" % (sha256(self.blobs[p]), p) for p in sorted(self.blobs)),
                  "sha256sum inside the guest equals the locked files")

        for mode, want in FAULTS:
            out, status = vm.run("/bin/faulttest " + mode)
            self.check(status == want and "about to fault: %s\n" % mode in out and "SURVIVED" not in out,
                       "faulttest %s kills only the process" % mode, "$? is %d, expected %d" % (status, want))
            n = self.late.randrange(10**6)
            out, status = vm.run("/bin/faulttest ok && expr %d + 1" % n)
            if not self.check(out == "ok\n%d\n" % (n + 1) and status == 0, "the next commands run normally",
                              "" if status == 0 else repr(out)):
                break
        out, status = vm.run("/bin/faulttest efault")
        self.check("efault ok\n" in out and status == 0, "system calls refuse kernel pointers",
                   out.strip().split("\n")[-1])

        # Aim at memory the kernel really uses: its own stack and code while it waits for a key.
        for _ in range(200):
            regs = vm.registers()
            if regs["CPL"] == 0 and regs["RSP"] >> 47 == 0x1ffff:
                break
            time.sleep(0.02)
        if self.check(regs["CPL"] == 0 and regs["RSP"] >> 47 == 0x1ffff,
                      "the kernel idles in ring 0 at high addresses", "RIP=%(RIP)#x RSP=%(RSP)#x" % regs):
            for op, addr in (("write", regs["RSP"] & ~7), ("read", regs["RSP"] & ~7), ("write", regs["RIP"] & ~7)):
                out, status = vm.run("/bin/faulttest %s %x" % (op, addr))
                self.check(status == 139 and "about to fault" in out and "SURVIVED" not in out,
                           "user %s of live kernel memory at %#x is refused" % (op, addr), "$? is %d" % status)

        samples = []

        def watch(done):
            while not done() and len(samples) < 400:
                samples.append(vm.registers())
                time.sleep(0.05)

        n = self.late.randrange(100, 10**5)
        out, status = vm.run("sh /verify/preempt.sh %d 2> /dev/null" % n, T_HEAVY, watch)
        self.same(out, "".join("%d\n" % (i * n) for i in range(10)) + "a still runs\nb still runs\n"
                  "a 143\nb 143\na 0\nb 0\nspin begin\nspin done\nspin begin\nspin done\n",
                  "ten commands finish while two loops hog the CPU")
        user = [r for r in samples if r["CPL"] == 3]
        self.check(user and all(r["CR0"] & 0x80000001 == 0x80000001 and r["EFER"] & 0x400 and r["RIP"] >> 47 == 0
                                for r in user),
                   "user code runs in ring 3, long mode, paging on", "%d of %d samples" % (len(user), len(samples)))
        spaces = {r["CR3"] >> 12 for r in user}
        self.check(len(spaces) >= 2, "each process has its own page table", "%d different CR3" % len(spaces))
        self.check(vm.run("echo alive")[0] == "alive\n", "the kernel is still up after all faults")

    # -- G2 --------------------------------------------------------------

    def meter(self):
        out, _ = self.vm.run("sh /verify/meter.sh")
        kb = {k: int(v) for k, v in re.findall(r"^(\w+):\s+(\d+) kB$", out, re.M)}
        probe = re.search(r"^probe fd=(\d+) pid=(\d+) freeram=(\d+) totalram=(\d+)", out, re.M)
        procs = re.search(r"^procs (\d+)$", out, re.M)
        fds = re.search(r"^fds (\d+)$", out, re.M)
        if not (probe and procs and fds and "MemFree" in kb):
            raise Failure("cannot measure memory, processes and files: %r" % out[:600])
        if not 0 < int(procs[1]) or not 0 < int(fds[1]) or not 0 < int(probe[3]) <= int(probe[4]) <= 256 * MIB:
            raise Failure("implausible measurements: %r" % out[-300:])
        # Memory a cache would give back is not leaked.
        return {"kb": sum(kb.get(k, 0) for k in ("MemFree", "Buffers", "Cached", "SReclaimable")),
                "free": kb["MemFree"], "procs": int(procs[1]), "fds": int(fds[1]), "fd": int(probe[1])}

    def g2(self):
        vm = self.vm
        n = self.shell_number = self.late.randrange(10**5, 10**6)
        out, status = vm.run("sh /verify/shell.sh %d" % n, T_HEAVY)
        self.same(out, self.shell.answer(n), "shell script output")
        self.g2_files = self.shell.files(n, self.blobs["/bin/busybox"])
        self.files_intact("files left by the script")

        # Warm caches first, then the 50 iterations of the specification, then more of them:
        # a leak goes on growing with every round, caches and noise do not.
        for script in ("loop", "soak"):
            vm.run("sh /verify/%s.sh %d 1" % (script, SPEC_LOOP), T_HEAVY)
        before = self.meter()
        a = self.late.randrange(10**4)
        started = time.monotonic()
        out, status = vm.run("sh /verify/loop.sh %d %d" % (SPEC_LOOP, a), T_HEAVY)
        self.same(out, loop_answer(SPEC_LOOP, a), "%d x fork+execve+wait" % SPEC_LOOP)
        meters = [before, self.meter()]
        ok = True
        for _ in range(SOAK_ROUNDS):
            a = self.late.randrange(10**4)
            ok &= vm.run("sh /verify/soak.sh %d %d" % (SPEC_LOOP, a), T_HEAVY)[0] == soak_answer(SPEC_LOOP, a)
            meters.append(self.meter())
        execs = SPEC_LOOP * (1 + 3 * SOAK_ROUNDS)
        self.check(ok, "%d x pipe+redirect+fork+execve+wait" % (SPEC_LOOP * SOAK_ROUNDS),
                   "%.1f s for %d processes" % (time.monotonic() - started, execs))
        last = meters[-1]
        lost = before["kb"] - last["kb"]
        self.check(lost < execs * 3, "no memory leak", "available KiB: %s (one page per process would be %d KiB)"
                   % (" ".join(str(m["kb"]) for m in meters), execs * 4))
        self.check(last["procs"] - before["procs"] < 15, "no PID leak",
                   "processes: %s" % " ".join(str(m["procs"]) for m in meters))
        self.check(last["fds"] - before["fds"] < 15 and last["fd"] == before["fd"], "no FD leak",
                   "open files: %s; next free fd: %d, %d" % (
                       " ".join(str(m["fds"]) for m in meters), before["fd"], last["fd"]))

    def files_intact(self, what):
        out, _ = self.vm.run("cd /data/g2 && find . -type f | sort | xargs sha256sum; cd /", T_HEAVY)
        self.same(out, "".join("%s  %s\n" % (sha256(b), p) for p, b in sorted(self.g2_files.items())), what)

    # -- G3 --------------------------------------------------------------

    def g3(self):
        vm, db = self.vm, self.db
        flushes = vm.flushes()[0]
        out, status = vm.run("/bin/sqlite3 -batch -list /data/verify.db < /verify/work.sql", T_HEAVY)
        self.check(status == 0, "sqlite3 exit status", str(status))
        self.same(out, db.answer, "%d inserted rows, UPDATE, DELETE, JOIN+GROUP BY, ROLLBACK, integrity_check"
                  % db.inserted)
        for change in db.late_changes(self.late):
            self.same(self.sql(change), db.ask([change]), "change made up after boot: " + change.split()[0])
        self.database_intact("after G3")
        self.g3_done = not self.failed["G3"]        # the database is fit for G4 and G5
        done, volatile = vm.flushes()
        self.check(done - flushes >= 30 or not volatile, "fsync reaches the disk",
                   "%d virtio-blk flushes during at least 37 commits" % (done - flushes))
        self.switch_off()
        self.on_the_disk(*db.tokens(), "committed rows")

    def on_the_disk(self, want, regex, what):
        """Look at the raw image, with no help from the guest."""
        lost = len(want - image_tokens(self.image, regex))
        # A string may straddle two file system blocks, so a few may escape the search.
        self.check(lost <= max(1, len(want) // 10), what + " are in the image file on the host",
                   "%d of %d strings found" % (len(want) - lost, len(want)))

    def database_intact(self, when):
        db = self.db
        self.same(self.sql("PRAGMA integrity_check;"), "ok\n", "integrity_check " + when)
        for q in DUMPS:
            self.same(self.sql(q, T_HEAVY), db.ask([q]), "every row of %s %s" % (q.split()[3], when))
        q = db.checksum(self.late)
        self.same(self.sql([q] + db.reports()), db.ask([q] + db.reports()),
                  "row counts, checksum, aggregates, no rolled-back row " + when)

    # -- G4 --------------------------------------------------------------

    def g4(self):
        out, _ = self.vm.run("sha256sum /bin/busybox /bin/sqlite3")
        self.same(out, "".join("%s  %s\n" % (sha256(self.blobs[p]), p) for p in ("/bin/busybox", "/bin/sqlite3")),
                  "binaries unchanged after the cold boot")
        self.database_intact("after the cold boot")
        if self.g2_files:
            self.files_intact("files of G2 after the cold boot")

    # -- G5 --------------------------------------------------------------

    def g5(self):
        db, late = self.db, self.late
        setup = ["CREATE TABLE ledger(batch INTEGER, part INTEGER, tag TEXT, val INTEGER, PRIMARY KEY(batch,part));",
                 "CREATE TABLE tally(batches INTEGER, total INTEGER);", "INSERT INTO tally VALUES(0,0);"]
        self.same(self.sql(setup), db.ask(setup), "ledger tables")
        number, first = late.randrange(10**8, 10**9), 0
        # Sooner or later the kill must come at every point of a commit: right after the first
        # acknowledgement, then somewhere among the following transactions.
        for round_ in range(1, CRASH_ROUNDS + 1):
            target = first if round_ == 1 else first + late.randrange(5, 30)
            delay = 0 if round_ == 1 else late.random() * 0.05
            text = self.pull_the_plug("sh /verify/ledger.sh %d %d 400" % (number, first),
                                      rb"@@A%d-%d\r*\n" % (number, target), delay, round_)
            acked = max(int(k) for k in re.findall(r"@@A%d-(\d+)\n" % number, text))
            # All rows acknowledged before the kill must be in the file QEMU left behind.
            want = {b"L%d-%d-%d" % (number, k, j) for k in range(acked + 1) for j in range(LEDGER_PARTS)}
            self.on_the_disk(want, rb"L%d-[0-9]+-[0-9]" % number, "acknowledged rows")
            self.boot()
            first = self.ledger_intact(number, first, acked)
            self.database_intact("after SIGKILL %d" % round_)
            if self.failed["G5"]:
                raise Failure("stopped at the first damage; crash-%s.img is the disk as the kill left it" % round_)
        # Killed in the middle of a huge transaction: it must vanish without a trace.
        self.pull_the_plug("sh /verify/torn.sh %d" % number, rb"@@T%d-3000\r*\n" % number,
                           late.random() * 0.05, "mid-transaction")
        self.boot()
        again = self.ledger_intact(number, first, first - 1)
        self.check(again == first, "the unfinished transaction left nothing", "%d batches" % again)
        self.database_intact("after SIGKILL mid-transaction")
        if self.g2_files:
            self.files_intact("files of G2 after all crashes")
        n = late.randrange(10**6)
        out, status = self.vm.run("echo %d > /data/last && sync && cat /data/last" % n)
        self.check(out == "%d\n" % n and status == 0, "the file system still takes new files")
        self.switch_off()

    def pull_the_plug(self, command, pattern, delay, label):
        vm, self.vm = self.vm, None
        try:
            text = vm.crash(command, pattern, delay)
        finally:
            vm.destroy()
        subprocess.run(["cp", "--sparse=always", self.image, "%s/crash-%s.img" % (self.workdir, label)], check=True)
        self.check(True, "SIGKILL %s" % label, "QEMU pid %d killed %.1f ms after the marker" % (vm.proc.pid, delay * 1000))
        return text

    def ledger_intact(self, number, first, acked):
        """Batches 0..m-1 complete, nothing else, and every acknowledged one among them."""
        out = self.sql("SELECT * FROM ledger ORDER BY batch,part;", T_HEAVY)
        rows = out.count("\n")
        m = rows // LEDGER_PARTS
        want = "".join(Database.ledger_row(number, k, j) for k in range(m) for j in range(LEDGER_PARTS))
        self.same(out, want, "ledger holds whole batches only")
        self.check(m >= acked + 1, "no acknowledged commit is lost",
                   "batches 0..%d acknowledged, 0..%d found" % (acked, m - 1))
        total = sum((k * 7919 + j * 104729 + number) % 1000003 for k in range(m) for j in range(LEDGER_PARTS))
        self.same(self.sql("SELECT * FROM tally;"), "%d|%d\n" % (m, total), "tally agrees with the ledger")
        return m

    # -- everything ------------------------------------------------------

    def run(self, gates):
        results = {}
        for name in ("image",) + self.GATES:
            if name not in gates and name != "image":
                continue
            self.gate = name
            started = time.monotonic()
            if name != "image":
                log("\n%s" % name)
            try:
                if name == "image":
                    self.build()
                elif self.failed["image"]:
                    raise Failure("not run: the image is not what was asked for")
                elif name in ("G4", "G5") and not self.g3_done:
                    raise Failure("not run: needs the database of G3")
                else:
                    self.need_machine()
                    getattr(self, name.lower())()
            except Failure as e:
                self.check(False, name, str(e))
                self.drop_machine()
            except Exception:
                self.check(False, name, "verifier error\n" + traceback.format_exc())
                self.drop_machine()
            results[name] = not self.failed[name]
            log("%s %s  (%d checks ok, %d failed, %.1f s)" % (
                name, "PASS" if results[name] else "FAIL", self.passed[name], len(self.failed[name]),
                time.monotonic() - started))
        self.drop_machine()
        return results


def main():
    ap = argparse.ArgumentParser(description="Black-box verifier for the Ondol OS (G1..G5).")
    ap.add_argument("--mkimage", default=os.path.join(HERE, "mkimage"), help="image builder (default: ./mkimage)")
    ap.add_argument("--seed", help="repeat the run with this seed (never prints PASS)")
    ap.add_argument("--gates", help="comma-separated subset, e.g. G1,G2 (never prints PASS)")
    ap.add_argument("--workdir", help="where logs and images go (default: a new directory in ./verify-out)")
    ap.add_argument("--keep", action="store_true", help="keep disk images even after a good run")
    ap.add_argument("--timeout-scale", type=float, default=1.0, metavar="X", help="multiply all time limits")
    args = ap.parse_args()

    gates = list(Verifier.GATES)
    if args.gates:
        gates = args.gates.upper().split(",")
        if set(gates) - set(Verifier.GATES):
            ap.error("unknown gate in %s" % args.gates)
        if {"G4", "G5"} & set(gates):
            gates.append("G3")
    seed = args.seed or secrets.token_hex(8)
    partial = bool(args.seed or args.gates)
    workdir = os.path.abspath(args.workdir or os.path.join(
        HERE, "verify-out", time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(2)))
    os.makedirs(workdir, exist_ok=False)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))

    started = time.monotonic()
    log("verify_os.py  %s" % time.strftime("%Y-%m-%d %H:%M:%S %z"))
    log("seed %s%s" % (seed, " (given)" if args.seed else ""))
    log("logs %s" % workdir)
    try:
        qemu = subprocess.run(["qemu-system-x86_64", "--version"], stdout=subprocess.PIPE).stdout
        log(qemu.decode().split("\n")[0])
        for name, digest in sorted(check_lock().items()):
            log("locked %s  %s" % (digest, name))
        results = Verifier(seed, os.path.abspath(args.mkimage), workdir, args.timeout_scale).run(gates)
    except (Failure, OSError) as e:
        log("FAIL  %s" % e)
        results = {}
    good = bool(results) and all(results.values()) and set(results) >= set(gates)
    if good and not args.keep:
        for n in os.listdir(workdir):
            if n.endswith(".img"):
                os.unlink(os.path.join(workdir, n))
    log("\n%s  in %.0f s" % ("  ".join("%s %s" % (g, "PASS" if results.get(g) else "FAIL")
                                         for g in sorted(set(gates))), time.monotonic() - started))
    if partial and good:
        log("PARTIAL RUN OK (not a verdict)")
        return 3
    log("PASS" if good else "FAIL")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Black-box verifier for Ondol v2: gates G6..G9 on four CPUs, and G1..G5 again.

    python3 verify_os_v2.py                  the real thing; last line is PASS or FAIL
    python3 verify_os_v2.py --gates G6,G8    while developing; never prints PASS
    python3 verify_os_v2.py --seed HEX       repeat a run exactly; never prints PASS

Gates, in the order they run:
    V1     verify_os.py, untouched, as its own process (G1..G5 on one CPU)
    V1SMP  the same G1..G5 code of verify_os.py, but its QEMU has four CPUs
    G6     four CPUs in ring 3, TLB shootdown, parallel kernel, process storm
    G7     MAP_SHARED, byte-range locks, concurrent SQLite WAL transactions
    G8     power cuts by nbd_adversary.py: unflushed writes dropped, reordered, torn
    G9     tcc compiles itself twice in the guest; a random C project, built in parallel

It builds on the locked verify_os.py: how QEMU is started, the serial console, the
bookkeeping of checks.  Like there, everything expected is computed on the host from
a random seed, and part of the input is chosen only after the machine has booted.

Exit status: 0 PASS, 1 FAIL, 2 usage, 3 partial run (--gates / --seed) went well.
"""
import argparse
import atexit
import base64
import binascii
import collections
import json
import math
import os
import random
import re
import secrets
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import nbd_adversary  # noqa: E402  (locked by LOCKFILE_V2.sha256)
import verify_os as v1  # noqa: E402  (locked by LOCKFILE.sha256)
from verify_os import Failure, elf_problem, log, read_file, sha256  # noqa: E402

CPUS = 4
MEMORY = "512M"
IMAGE_MIB = 512
MIB = 1 << 20

# Seconds.  Generous: a correct but slow OS under TCG must not fail on time.
T_CMD = 300
T_HEAVY = 1800
T_CUT = 60              # until the guest leaves enough unflushed blocks to cut into
LAST_WORDS = 1          # the CPUs outlive the disk by this much
T_V1 = 5400

STRESS_ROUNDS = 3       # of 4 workers x STRESS_LOOP x 3 processes, after a warm-up round
STRESS_LOOP = 50
MIN_SPEEDUP = 1.8       # tlbtest c: four threads against one
MIN_SCALING = 1.5       # system calls: four processes against one.  One big lock: 1.2 at most
SCALING_TRIES = 8

WRITERS, READERS, TRANSFERS, ACCOUNTS = 4, 2, 60, 64
MISSES = 6              # power cuts of G8 that may be repeated because the moment had passed
LEDGER_PARTS = 5        # rows per committed batch in G8
BULK_ROWS = 1500        # rows rewritten by every big transaction in G8

# The debug console belongs to the kernel alone.  On the other one, whole phrases: any text may pass there.
DEATH_CRIES = re.compile(rb"kernel panic|panicked at|double fault|triple fault|soft lockup|hard lockup|"
                         rb"spinlock timeout|deadlock detected", re.I)
DEBUG_CRIES = re.compile(DEATH_CRIES.pattern + rb"|\b(deadlock|lockup|lock timeout)\b", re.I)
CORRUPTION = re.compile(r"malformed|corrupt|disk i/o error|not a database|database or disk is full|"
                        r"unable to open|constraint|readonly", re.I)


# --------------------------------------------------------------------------
# The machine: verify_os.Machine with four CPUs


def accelerator():
    """KVM when this host has it, otherwise TCG with one host thread per CPU."""
    try:
        os.close(os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC))
        return "kvm"
    except OSError:
        return "tcg,thread=multi"


class FourCpus:
    """`subprocess` as verify_os.Machine sees it: QEMU gets other arguments, nothing else changes."""

    def __init__(self, memory, disk):
        self.memory, self.disk = memory, disk

    def __getattr__(self, name):
        return getattr(subprocess, name)

    def Popen(self, argv, **kw):
        argv = list(argv)
        for option, value in (("-smp", str(CPUS)), ("-accel", accelerator()), ("-m", self.memory)):
            argv[argv.index(option) + 1] = value
        if self.disk:
            argv[argv.index("-drive") + 1] = "file=%s,if=none,id=hd0,format=raw,cache=writeback" % self.disk
            argv[argv.index("-device") + 1] += ",write-cache=on"
        return subprocess.Popen(argv, **kw)


class Machine(v1.Machine):
    """One QEMU process with four CPUs."""

    memory = MEMORY

    def __init__(self, image, workdir, name, scale, disk=None):
        self.cpus_log = os.path.join(workdir, name + ".cpus.log")
        v1.subprocess = FourCpus(self.memory, disk)
        try:
            super().__init__(image, workdir, name, scale)
        finally:
            v1.subprocess = subprocess

    def healthy(self):
        super().healthy()
        try:
            cry = DEBUG_CRIES.search(read_file(self.debugcon)) or DEATH_CRIES.search(self.buf)
        except FileNotFoundError:
            cry = None
        if cry:
            self._complain("the kernel complained: %r (%s)" % (cry.group().decode(), self.debugcon))

    def _wait(self, test, timeout, what):
        try:
            return super()._wait(test, timeout, what)
        except Failure:
            # A machine that hangs is asked, once, what its CPUs are doing.
            if self.proc.poll() is None and timeout > 20 and not os.path.exists(self.cpus_log):
                text = self.monitor("info registers -a")
                with open(self.cpus_log, "w") as f:
                    f.write(text)
            raise

    # -- looking from outside --------------------------------------------

    def monitor(self, line):
        return self.qmp.command("human-monitor-command", **{"command-line": line}) or ""

    def cpus(self):
        """What every CPU is doing right now, by CPU number."""
        found = {}
        for number, text in re.findall(r"^CPU#(\d+)\s*\n(.*?)(?=^CPU#|\Z)", self.monitor("info registers -a"),
                                       re.M | re.S):
            regs = {}
            for name in ("RIP", "RSP", "CR0", "CR3", "CR4", "EFER", "CPL", "HLT"):
                m = re.search(r"\b%s\s*=\s*([0-9a-f]+)" % name, text)
                regs[name] = int(m.group(1), 16) if m else -1
            found[int(number)] = regs
        return found

    def threads(self):
        """Host thread of every CPU."""
        return {c["cpu-index"]: c["thread-id"] for c in self.qmp.command("query-cpus-fast") or []}

    def host_time(self):
        """Per CPU: seconds its host thread ran, and seconds it wanted to run but the host was busy."""
        out = {}
        for cpu, tid in self.threads().items():
            try:
                with open("/proc/%d/task/%d/schedstat" % (self.proc.pid, tid)) as f:
                    ran, waited = f.read().split()[:2]
                out[cpu] = (int(ran) / 1e9, int(waited) / 1e9)
            except (OSError, ValueError):
                out[cpu] = (0.0, 0.0)
        return out

    def sampler(self, samples, every=0.02, limit=1500):
        """For run(during=...): collect cpus() until the command ends."""
        def watch(done):
            while not done() and len(samples) < limit:
                samples.append(self.cpus())
                time.sleep(every)
        return watch

    def stopwatch(self, command):
        """Run a command; return its output, status, wall-clock seconds and host_time() differences."""
        seen = {}

        def watch(done):
            before, start = self.host_time(), time.monotonic()
            while not done():
                time.sleep(0.002)
            seen["wall"] = time.monotonic() - start
            after = self.host_time()
            seen["host"] = [(after[c][0] - before[c][0], after[c][1] - before[c][1]) for c in sorted(before)]

        out, status = self.run(command, T_HEAVY, watch)
        return out, status, seen["wall"], seen["host"]

    # -- a command that only a power cut ends ----------------------------

    def start(self, command):
        """Type it; return where its output starts."""
        start = len(self.buf)
        self.type(command)
        return start

    def wait_for(self, pattern, start, timeout=T_HEAVY):
        regex = re.compile(pattern)
        return self._wait(lambda: regex.search(self.buf, start), timeout, repr(pattern))

    def killed(self, start):
        """The machine was SIGKILLed.  Return everything the console printed since `start`."""
        status = self.proc.wait(60)
        self.reader.join(60)
        self._gone()
        self.healthy()
        if status != -signal.SIGKILL:
            raise Failure("QEMU ended with %s before it could be killed" % status)
        return bytes(self.buf[start:]).replace(b"\r\n", b"\n").decode("latin-1")


class V1Machine(Machine):
    """For the gates of verify_os.py: 256 MiB as there, and registers() means any CPU."""

    memory = "256M"
    turn = 0

    def registers(self):
        """verify_os.py knows one CPU.  Show it the next of the four every time."""
        for _ in range(5):
            cpus = self.cpus()
            self.turn += 1
            regs = cpus.get(self.turn % CPUS) or {n: 0 for n in ("RIP", "RSP", "CR0", "CR3", "CR4", "EFER", "CPL")}
            # QEMU reads a running CPU without stopping it: CPL and RIP may be from two moments.
            if not (regs["CPL"] == 3 and regs["RIP"] >> 47):
                break
        return regs


def in_user_mode(regs):
    """Ring 3, paging, long mode, executing at a user address."""
    return (regs["CPL"] == 3 and regs["CR0"] & 0x80000001 == 0x80000001 and regs["EFER"] & 0x400 != 0
            and regs["RIP"] >> 47 == 0)


class Disk(nbd_adversary.Adversary):
    """The disk of G8, with a hand on the power switch.  One for each life of the machine."""

    def __init__(self, image, log):
        self.dir = tempfile.mkdtemp(prefix="ondol-")
        try:
            super().__init__(image, self.dir, log)
        except RuntimeError as e:
            shutil.rmtree(self.dir, ignore_errors=True)
            raise Failure(str(e))
        atexit.register(self.destroy)

    def destroy(self):
        super().destroy()
        atexit.unregister(self.destroy)
        shutil.rmtree(self.dir, ignore_errors=True)


# --------------------------------------------------------------------------
# Scripts for the guest.  What they must print is worked out separately, below.


SCALE_SH = """\
# scale.sh PROCESSES SIZE COUNT: nothing but read and write, in that many processes at once
i=0
while [ $i -lt $1 ]; do
  dd if=/dev/zero of=/dev/null bs=$2 count=$3 2> /data/scale.$i & i=$((i+1))
done
wait
i=0
while [ $i -lt $1 ]; do grep out /data/scale.$i; i=$((i+1)); done
"""

SPIN_SH = """\
# spin.sh SECONDS: one endless calculation for each CPU
for i in 1 2 3 4; do /bin/faulttest spin $1 > /data/spin.$i & done
wait
cat /data/spin.1 /data/spin.2 /data/spin.3 /data/spin.4
"""

STRESS_SH = """\
# stress.sh COUNT NUMBER: four workers at once; each does fork+execve+pipe+exit COUNT times.
# Every tenth time round a process dies of a page fault instead.
worker() {
  i=0 s=0
  while [ $i -lt $1 ]; do
    /bin/busybox echo $(( (i * 13 + $2) % 9973 )) | /bin/busybox cat > /data/stress.$3
    read v < /data/stress.$3
    ( /bin/busybox sh -c "exit $(( v % 97 ))" )
    s=$(( (s * 31 + v + $?) % 1000003 ))
    [ $((i % 10)) = 9 ] && { /bin/faulttest null-write > /dev/null; s=$(( (s + $?) % 1000003 )); }
    i=$((i+1))
  done
  echo "$3 $i $s" > /data/stress.$3
}
rm -f /data/stress.?
for w in 1 2 3 4; do worker $1 $(($2 + w * 1000)) $w & done
wait
cat /data/stress.1 /data/stress.2 /data/stress.3 /data/stress.4
"""

WRITER_SH = """\
# writer.sh WRITER NUMBER COUNT: money transfers.  Each commit is acknowledged by @K.
# Ten to a connection, so that connections come and go while others are at work.
w=$1 s=$2 n=$3 k=0 tries=0
out=/data/writer.$w
: > $out; : > $out.err
while [ ! -e /data/writer.1.err ] || [ ! -e /data/writer.2.err ] || [ ! -e /data/writer.3.err ] ||
      [ ! -e /data/writer.4.err ]; do :; done
while [ $k -lt $n ] && [ $tries -lt $((n + 400)) ]; do
  e=$((k + 10)); [ $e -gt $n ] && e=$n
  {
    echo "PRAGMA busy_timeout=10000; PRAGMA synchronous=FULL; PRAGMA cache_size=8; PRAGMA wal_autocheckpoint=$((w * 15));"
    while [ $k -lt $e ]; do
      a=$(( (k * 17 + w * 5 + s) % ACCOUNTS ))
      b=$(( (a + 1 + k % 7) % ACCOUNTS )); c=$(( (a + 11 + k % 5) % ACCOUNTS ))
      x=$(( (k * 7919 + w * 104729 + s) % 997 + 1 )); y=$(( (k * 31 + w * 7 + s) % 89 + 1 ))
      echo "BEGIN IMMEDIATE;"
      echo "UPDATE acct SET bal=bal-$((x + y)) WHERE id=$a;"
      echo "UPDATE acct SET bal=bal+$x WHERE id=$b;"
      echo "UPDATE acct SET bal=bal+$y WHERE id=$c;"
      echo "INSERT INTO log SELECT n+1,$w,$k,(h*31+$w*1009+$k)%1000003 FROM log ORDER BY n DESC LIMIT 1;"
      echo "COMMIT;"
      echo "SELECT '@$k';"
      echo "SELECT 'total', sum(bal) FROM acct;"
      k=$((k+1))
    done
  } | /bin/sqlite3 -batch -bail -list /data/bank.db >> $out 2>> $out.err
  k=$(grep -c '^@' $out); tries=$((tries+1))
done
[ $k = $n ]
""".replace("ACCOUNTS", str(ACCOUNTS))

READER_SH = """\
# reader.sh READER: snapshots of the whole table until /data/stop appears
while [ ! -e /data/stop ]; do
  /bin/sqlite3 -batch -bail -list /data/bank.db < /verify/reader.sql
done > /data/reader.$1 2> /data/reader.$1.err
"""

SNAPSHOT = "SELECT '%s', (SELECT max(n) FROM log), count(*), sum(bal), sum(bal*(id*id%%997+1)) FROM acct;"
READER_SQL = "PRAGMA busy_timeout=10000;\n" + "".join(
    "BEGIN;\n%s\nWITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<%d) SELECT 'wait',max(i) FROM c;\n"
    "%s\nCOMMIT;\n" % (SNAPSHOT % "first", 500 + 700 * i, SNAPSHOT % "again") for i in range(8))

CHECKPOINTER_SH = """\
# checkpointer.sh: move the log into the database all the time the others are at work
while [ ! -e /data/stop ]; do
  for how in PASSIVE PASSIVE PASSIVE TRUNCATE PASSIVE PASSIVE PASSIVE PASSIVE; do
    echo "$how $(/bin/sqlite3 -batch -list -cmd '.timeout 10000' /data/bank.db "PRAGMA wal_checkpoint($how);")"
  done
done > /data/checkpointer 2> /data/checkpointer.err
"""

BANK_SH = """\
# bank.sh NUMBER COUNT: 4 writers, 2 readers and a checkpointer on one database, all at once
rm -f /data/stop /data/reader.* /data/writer.* /data/checkpointer*
sh /verify/reader.sh 1 & sh /verify/reader.sh 2 & sh /verify/checkpointer.sh &
while [ ! -s /data/reader.1 ] || [ ! -s /data/reader.2 ] || [ ! -s /data/checkpointer ]; do sleep 1; done
p=
for w in 1 2 3 4; do sh /verify/writer.sh $w $1 $2 & p="$p $!"; done
for x in $p; do wait $x; echo "writer $?"; done
: > /data/stop
wait
echo done
"""

WALFILES_SH = """\
# walfiles.sh: the files beside an open WAL database, seen from another process
ls -1 --color=never /data/bank.db /data/bank.db-shm /data/bank.db-wal
wc -c < /data/bank.db-shm
wc -c < /data/bank.db-wal
head -c 4 /data/bank.db-wal | od -An -tx1
"""

LEDGER_SH = """\
# ledger.sh DB NUMBER FIRST: committed batches for ever, each acknowledged after COMMIT
k=$3
{
  echo "PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=25;"
  while :; do
    j=0 t=0
    echo "BEGIN;"
    while [ $j -lt 5 ]; do
      v=$(( (k * 7919 + j * 104729 + $2) % 1000003 )); t=$((t + v))
      echo "INSERT INTO ledger VALUES($k,$j,'$1-$2-$k-$j',$v);"
      j=$((j+1))
    done
    echo "UPDATE tally SET batches=batches+1, total=total+$t;"
    echo "COMMIT;"
    echo "SELECT '@@$1-$k-$(( (k * 31 + $2) % 9973 ))!';"
    k=$((k+1))
  done
} | /bin/sqlite3 -batch -bail -list /data/$1.db
"""

BULK_SH = """\
# bulk.sh DB NUMBER FIRST CHECKPOINT: transactions far larger than the cache, for ever.
# Each replaces all rows by a new generation.  The host needs the pauses to get ready for the cut.
g=$3
{
  echo "PRAGMA synchronous=FULL; PRAGMA cache_size=10; $4"
  while :; do
    echo "BEGIN; DELETE FROM bulk WHERE i%2=$((g % 2)); UPDATE bulk SET gen=$g, val=(i*7919+$g*104729+$2)%1000003, pad=pad||'';"
    echo "WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i<ROWS-1)"
    echo "INSERT INTO bulk SELECT i,$g,(i*7919+$g*104729+$2)%1000003,'$1-$2-'||i||hex(zeroblob(60)) FROM c WHERE i%2=$((g % 2));"
    echo "SELECT '@@open$1-$g-$(( (g * 31 + $2) % 9973 ))!';"
    echo ".shell sleep 1"
    echo "COMMIT;"
    echo "SELECT '@@bulk$1-$g-$(( (g * 31 + $2) % 9973 ))!';"
    [ -n "$4" ] && {
      echo ".shell sleep 1"
      echo "SELECT '@@moving$1!'; PRAGMA wal_checkpoint(TRUNCATE); SELECT '@@moved$1!';"
    }
    g=$((g+1))
  done
} | /bin/sqlite3 -batch -bail -list /data/$1.db
""".replace("ROWS", str(BULK_ROWS))

LIFE_SH = """\
# life.sh KIND DB NUMBER WALBATCH DELBATCH GENERATION: two databases at work until the lights go out
other=wal; [ $2 = wal ] && other=del
case $1 in
ledger) sh /verify/ledger.sh wal $3 $4 & sh /verify/ledger.sh del $3 $5 & ;;
commit) other=none; sh /verify/ledger.sh wal $3 $4 & ;;
bulk) sh /verify/bulk.sh $2 $3 $6 "" & ;;
checkpoint) sh /verify/bulk.sh wal $3 $6 "PRAGMA wal_autocheckpoint=0;" & ;;
esac
[ $1 != ledger ] && [ $other = wal ] && sh /verify/ledger.sh wal $3 $4 &
[ $1 != ledger ] && [ $other = del ] && sh /verify/ledger.sh del $3 $5 &
wait
echo '@@over'
"""

METER_SH = v1.METER_SH.replace("meter.sh", "meter2.sh") + """\
# no children here, they would be counted; kernel threads (parent 2) come and go on Linux
z=0 u=0
for f in /proc/[0-9]*/stat; do
  read -r x < $f || continue
  set -- ${x##*) }
  [ "$1" = Z ] && z=$((z+1))
  [ "$2" != 2 ] && u=$((u+1))
done 2> /dev/null
echo "zombies $z"
echo "programs $u"
"""


MAKE_SH = """\
# make.sh COMPILER: four compilers at work at the same time, then one links
cd /data/project
p=
for f in a b c d; do "$1" -c $f.c -o $f.o & p="$p $!"; done
for x in $p; do wait $x || echo "compiler: exit status $?"; done
"$1" -static -o program a.o b.o c.o d.o || echo "linker: exit status $?"
"""

PROGRAMS_SH = """\
# programs.sh X N [X N...]: the program with each pair of arguments, all at the same time
cd /data/project
i=0
while [ $# -gt 0 ]; do
  { mkdir run.$i; cd run.$i; ../program $1 $2 > ../out.$i; echo "status $?" >> ../out.$i; cd ..; rmdir run.$i; } &
  i=$((i+1)); shift 2
done
wait
j=0
while [ $j -lt $i ]; do cat out.$j; rm out.$j; j=$((j+1)); done
"""

APPLETS = v1.APPLETS + "base64 chmod dd env od seq sleep".split()


def stress_answer(count, number):
    out = ""
    for worker in range(1, 5):
        s = 0
        for i in range(count):
            v = (i * 13 + number + worker * 1000) % 9973
            s = (s * 31 + v + v % 97) % 1000003
            if i % 10 == 9:
                s = (s + 128 + signal.SIGSEGV) % 1000003
        out += "%d %d %d\n" % (worker, count, s)
    return out


class Bank:
    """G7: accounts whose total never changes, and a log that puts all transfers in one order."""

    def __init__(self, rng, number):
        self.number = number
        self.start = [rng.randrange(1000, 10**6) for _ in range(ACCOUNTS)]     # as bank.sql has it
        self.total = sum(self.start)

    def setup(self):
        return ("CREATE TABLE acct(id INTEGER PRIMARY KEY, bal INTEGER NOT NULL);\n"
                "CREATE TABLE log(n INTEGER PRIMARY KEY, w INTEGER, k INTEGER, h INTEGER, UNIQUE(w,k));\n"
                "INSERT INTO log VALUES(0,0,0,%d);\n" % (self.number % 1000003)
                + "BEGIN;\n" + "".join("INSERT INTO acct VALUES(%d,%d);\n" % x for x in enumerate(self.start))
                + "COMMIT;\nSELECT count(*), sum(bal) FROM acct;\n")

    def transfer(self, w, k):
        """The same arithmetic as in writer.sh."""
        a = (k * 17 + w * 5 + self.number) % ACCOUNTS
        x, y = (k * 7919 + w * 104729 + self.number) % 997 + 1, (k * 31 + w * 7 + self.number) % 89 + 1
        return (a, -x - y), ((a + 1 + k % 7) % ACCOUNTS, x), ((a + 11 + k % 5) % ACCOUNTS, y)

    def replay(self, order):
        """Balances and log hash after 0, 1, 2 .. transfers done in this order."""
        bal, h = list(self.start), self.number % 1000003
        bal[0] -= 1             # the transfer made while looking for the -wal file
        bal[1] += 1
        yield list(bal), h
        for w, k in order:
            for account, amount in self.transfer(w, k):
                bal[account] += amount
            h = (h * 31 + w * 1009 + k) % 1000003
            yield list(bal), h

    @staticmethod
    def snapshot(n, bal):
        return "%d|%d|%d|%d" % (n, len(bal), sum(bal), sum(b * (i * i % 997 + 1) for i, b in enumerate(bal)))


class Books:
    """G8: what one database must hold, given what it has acknowledged so far."""

    def __init__(self, name, number):
        self.name, self.number = name, number
        self.batches = 0        # 0 .. batches-1 are in the ledger
        self.generation = 0     # of the bulk table
        self.notes = []

    def setup(self):
        s = "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;\n" if self.name == "wal" else ""
        return s + ("CREATE TABLE ledger(batch INTEGER, part INTEGER, tag TEXT, val INTEGER, PRIMARY KEY(batch,part));\n"
                    "CREATE TABLE tally(batches INTEGER, total INTEGER);\nINSERT INTO tally VALUES(0,0);\n"
                    "CREATE TABLE notes(id INTEGER PRIMARY KEY, note TEXT);\n"
                    "CREATE TABLE bulk(i INTEGER PRIMARY KEY, gen INTEGER, val INTEGER, pad TEXT);\n"
                    "WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i<%d) INSERT INTO bulk "
                    "SELECT i,0,(i*7919+NUMBER)%%1000003,'%s-NUMBER-'||i||hex(zeroblob(60)) FROM c;\n"
                    % (BULK_ROWS - 1, self.name))

    def value(self, k, j):
        return (k * 7919 + j * 104729 + self.number) % 1000003

    def acknowledged(self, text):
        """(batches, generation) that the console proves to be committed."""
        def last(label, floor):
            for k, check in re.findall(r"@@%s-(\d+)-(\d+)!\n" % label, text):
                if (int(k) * 31 + self.number) % 9973 == int(check):
                    floor = max(floor, int(k))
            return floor
        return last(self.name, self.batches - 1) + 1, last("bulk" + self.name, self.generation)

    def ledger(self, batches):
        """The ledger as `sqlite3 -list` prints it."""
        return "".join("%d|%d|%s-%d-%d-%d|%d\n" % (k, j, self.name, self.number, k, j, self.value(k, j))
                       for k in range(batches) for j in range(LEDGER_PARTS))

    def tally(self, batches):
        return "%d|%d\n" % (batches, sum(self.value(k, j) for k in range(batches) for j in range(LEDGER_PARTS)))

    BULK = ("SELECT count(*), min(gen), max(gen), sum(val), sum(val*(i%97+1)), sum(length(pad)),"
            " sum(pad LIKE '%-'||i||'0000%') FROM bulk;")

    def bulk(self, generation):
        val = [(i * 7919 + generation * 104729 + self.number) % 1000003 for i in range(BULK_ROWS)]
        pad = len("%s-%d-" % (self.name, self.number)) + 120
        return "%d|%d|%d|%d|%d|%d|%d\n" % (
            BULK_ROWS, generation, generation, sum(val), sum(v * (i % 97 + 1) for i, v in enumerate(val)),
            sum(pad + len(str(i)) for i in range(BULK_ROWS)), BULK_ROWS)


# --------------------------------------------------------------------------
# G9: a C program nobody has seen before, and what it must print


U32 = 0xffffffff


def s32(x):
    return x - (1 << 32) if x >> 31 else x


def f32(x):
    """Round a double to float.  For + - * / of floats this is the correctly rounded result."""
    return struct.unpack("<f", struct.pack("<f", x))[0]


def wrap(x):
    return x - math.trunc(x / 1024.0) * 1024.0


class Project:
    """Four C files and a header made from a seed: structs, pointers, recursion, malloc, qsort,
    file I/O, integer, float and double arithmetic, checksums.

    expected() is a model of the program in Python.  It shares no code with any compiler."""

    HEADER = """\
#ifndef PROJECT_H
#define PROJECT_H
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "salt.h"	/* #define SALT, written after boot */

struct item {
	struct item *next;
	uint32_t key;
	int weight;
	double score;
	char name[12];
};

struct tree {
	struct tree *left, *right;
	uint32_t key;
	int seen;
};

typedef uint32_t (*int_function)(uint32_t, uint32_t);
typedef double (*real_function)(double, double);
struct table { int_function *ints; real_function *reals; int nints, nreals; };
extern const struct table table_a, table_b, table_c, table_d;

struct item *make_items(int n, uint32_t seed);
struct item *sort_items(struct item *all, int n);
uint32_t file_round_trip(const struct item *list, long *size, long *sum);
struct tree *plant(struct tree *t, uint32_t key);
uint32_t harvest(struct tree *t, uint32_t h);
int height(const struct tree *t);
void cut_down(struct tree *t);
unsigned ackermann(unsigned m, unsigned n);
int permutations(int *v, int k, int n, uint32_t *h);
uint32_t crc(uint32_t c, const void *data, size_t len);
void say(const char *format, ...);

static inline uint32_t mix(uint32_t h, uint32_t v)
{
	h ^= v;
	h *= 16777619u;
	return h ^ h >> 15;
}

static inline double wrap(double x)
{
	return x - (double)(int64_t)(x / 1024.0) * 1024.0;
}
#endif
"""

    MAIN = """
static uint32_t output_crc;

uint32_t crc(uint32_t c, const void *data, size_t len)
{
	const unsigned char *p = data;
	c = ~c;
	while (len--) {
		c ^= *p++;
		for (int i = 0; i < 8; i++)
			c = c >> 1 ^ (0xedb88320u & -(c & 1));
	}
	return ~c;
}

void say(const char *format, ...)
{
	char line[400];
	va_list ap;
	va_start(ap, format);
	int n = vsnprintf(line, sizeof line, format, ap);
	va_end(ap);
	output_crc = crc(output_crc, line, n);
	fputs(line, stdout);
}

static void run_table(char name, const struct table *t, uint32_t x)
{
	uint32_t h = 2166136261u ^ SALT;
	double r = (double)(x % 1000) / 8.0;
	union { double d; uint64_t u; } bits;
	for (int i = 0; i < t->nints; i++)
		h = mix(h, t->ints[i](x + i, h));
	for (int i = 0; i < t->nreals; i++)
		r = wrap(r + t->reals[i](r, (double)(int)(h >> i % 20 & 1023) - 512.0));
	bits.d = r;
	say("%c %08x %016llx %.9f\\n", name, h, (unsigned long long)bits.u, r);
}

int main(int argc, char **argv)
{
	uint32_t x = strtoul(argv[1], 0, 10), h = 0;
	int n = atoi(argv[2]);
	long size, sum;

	run_table('a', &table_a, x);
	run_table('b', &table_b, x);
	run_table('c', &table_c, x);
	run_table('d', &table_d, x);

	struct item *all = make_items(n, x ^ SALT), *list = sort_items(all, n);
	int i = 0;
	for (struct item *p = list; p; p = p->next, i++) {
		h = mix(h, p->key + p->weight);
		if (i < 3 || !p->next)
			say("item %d %s %u %d %.3f\\n", i, p->name, p->key, p->weight, p->score);
	}
	say("sorted %d %08x\\n", i, h);
	h = file_round_trip(list, &size, &sum);
	say("file %ld bytes %08x %ld\\n", size, h, sum);

	struct tree *root = 0;
	for (struct item *p = all; p < all + n; p++)
		root = plant(root, p->key % 5003);
	say("tree %d %08x\\n", height(root), harvest(root, 1));
	cut_down(root);
	free(all);

	int v[6] = { 1, 2, 3, 4, 5, 6 };
	h = SALT;
	i = permutations(v, 0, 6, &h);
	say("recursion %u %d %08x\\n", ackermann(2, x % 40), i, h);
	printf("crc %08x\\n", output_crc);
	return ferror(stdout) ? 1 : (int)(output_crc % 100);
}
"""

    ITEMS = """
struct item *make_items(int n, uint32_t x)
{
	struct item *all = malloc(n * sizeof *all);
	for (struct item *p = all; p != all + n; ++p) {
		x = x * 1103515245u + 12345u;
		p->key = x >> 3;
		p->weight = (int)(x % 2001) - 1000;
		p->score = p->weight / 8.0 + (p->key % 1000) * 0.25;
		sprintf(p->name, "n%05u", p->key % 100000);
		p->next = 0;
	}
	return all;
}

static int by_score(const void *l, const void *r)
{
	const struct item *a = *(struct item *const *)l, *b = *(struct item *const *)r;
	if (a->score != b->score)
		return a->score < b->score ? -1 : 1;
	if (a->key != b->key)
		return a->key < b->key ? -1 : 1;
	return (a > b) - (a < b);
}

struct item *sort_items(struct item *all, int n)
{
	struct item **v = calloc(n, sizeof *v), *first;
	for (int i = 0; i < n; i++)
		v[i] = &all[i];
	qsort(v, n, sizeof *v, by_score);
	for (int i = 0; i + 1 < n; i++)
		v[i]->next = v[i + 1];
	first = v[0];
	free(v);
	return first;
}
"""

    FILES = """
uint32_t file_round_trip(const struct item *list, long *size, long *sum)
{
	char path[40], buf[777], name[16];
	uint32_t c = 0;
	size_t got;
	int weight, n = 0;
	double score;
	sprintf(path, "work.%08x", list->key ^ SALT);
	FILE *f = fopen(path, "w+");
	if (!f)
		return 0;
	for (const struct item *p = list; p; p = p->next)
		fprintf(f, "%s %d %.3f\\n", p->name, p->weight, p->score);
	*size = ftell(f);
	rewind(f);
	while ((got = fread(buf, 1, sizeof buf, f)) > 0)
		c = crc(c, buf, got);
	fclose(f);
	f = fopen(path, "r");
	*sum = 0;
	while (fscanf(f, "%15s %d %lf", name, &weight, &score) == 3)
		*sum += (long)(score * 8.0) + weight + atoi(name + 1) + n++;
	fseek(f, -9, SEEK_END);
	got = fread(buf, 1, 9, f);
	c = crc(c, buf, got);
	fclose(f);
	return remove(path) ? 0 : c;
}
"""

    TREES = """
struct tree *plant(struct tree *t, uint32_t key)
{
	if (!t) {
		t = calloc(1, sizeof *t);
		t->key = key;
	}
	if (key < t->key)
		t->left = plant(t->left, key);
	else if (key > t->key)
		t->right = plant(t->right, key);
	else
		t->seen++;
	return t;
}

uint32_t harvest(struct tree *t, uint32_t h)
{
	if (!t)
		return h;
	h = harvest(t->left, h);
	h = mix(h, t->key * 7 + t->seen);
	return harvest(t->right, h);
}

int height(const struct tree *t)
{
	if (!t)
		return 0;
	int l = height(t->left), r = height(t->right);
	return 1 + (l > r ? l : r);
}

void cut_down(struct tree *t)
{
	if (t) {
		cut_down(t->left);
		cut_down(t->right);
		free(t);
	}
}

unsigned ackermann(unsigned m, unsigned n)
{
	return !m ? n + 1 : !n ? ackermann(m - 1, 1) : ackermann(m - 1, ackermann(m, n - 1));
}

int permutations(int *v, int k, int n, uint32_t *h)
{
	int count = 0, t;
	if (k == n) {
		for (int i = 0; i < n; i++)
			*h = mix(*h, v[i]);
		return 1;
	}
	for (int i = k; i < n; i++) {
		t = v[k], v[k] = v[i], v[i] = t;
		count += permutations(v, k + 1, n, h);
		t = v[k], v[k] = v[i], v[i] = t;
	}
	return count;
}
"""

    def __init__(self, rng, functions=150):
        self.rng = rng
        self.tables = {}
        self.files = {"project.h": self.HEADER}
        for letter, rest in zip("abcd", (self.MAIN, self.ITEMS, self.FILES, self.TREES)):
            ints = [self._int_function("%s_int%d" % (letter, i)) for i in range(functions)]
            reals = [self._real_function("%s_real%d" % (letter, i)) for i in range(functions // 2)]
            self.tables[letter] = [f for _, _, f in ints], [f for _, _, f in reals]
            text = '#include "project.h"\n\n' + "\n".join(c for _, c, _ in ints + reals)
            text += "\nstatic int_function ints[] = { %s };\n" % ", ".join(n for n, _, _ in ints)
            text += "static real_function reals[] = { %s };\n" % ", ".join(n for n, _, _ in reals)
            text += "const struct table table_%s = { ints, reals, %d, %d };\n" % (letter, len(ints), len(reals))
            self.files[letter + ".c"] = text + rest

    # Expressions are pairs: C text, and a Python function of the variables' values.
    # Every int expression has the type uint32_t; an int would make the operators around it signed.

    def _int(self, names, depth):
        rng = self.rng
        if depth == 0 or rng.random() < 0.1:
            if rng.random() < 0.3:
                c = rng.randrange(1 << rng.choice((4, 8, 16, 32)))
                return "%du" % c, lambda v: c
            n = rng.choice(names)
            return n, lambda v: v[n]
        (lt, l), (rt, r) = self._int(names, depth - 1), self._int(names, depth - 1)
        k, c = rng.randrange(1, 31), rng.randrange(2, 1 << rng.choice((4, 9, 20)))
        return rng.choice((
            lambda: ("(%s + %s)" % (lt, rt), lambda v: l(v) + r(v) & U32),
            lambda: ("(%s - %s)" % (lt, rt), lambda v: l(v) - r(v) & U32),
            lambda: ("(%s * %s)" % (lt, rt), lambda v: l(v) * r(v) & U32),
            lambda: ("(%s ^ %s)" % (lt, rt), lambda v: l(v) ^ r(v)),
            lambda: ("(%s & ~%s)" % (lt, rt), lambda v: l(v) & ~r(v) & U32),
            lambda: ("(%s | %s)" % (lt, rt), lambda v: l(v) | r(v)),
            lambda: ("(%s << %d ^ %s)" % (lt, k, rt), lambda v: l(v) << k & U32 ^ r(v)),
            lambda: ("(%s >> %d)" % (lt, k), lambda v: l(v) >> k),
            lambda: ("(%s / %du + %s)" % (lt, c, rt), lambda v: l(v) // c + r(v) & U32),
            lambda: ("(%s %% (%s | 1))" % (lt, rt), lambda v: l(v) % (r(v) | 1)),
            lambda: ("(uint32_t)((int32_t)%s / %d)" % (lt, c), lambda v: self._div(s32(l(v)), c) & U32),
            lambda: ("(uint32_t)((int32_t)%s %% %d)" % (lt, c),
                     lambda v: s32(l(v)) - self._div(s32(l(v)), c) * c & U32),
            lambda: ("(uint32_t)((int32_t)%s >> %d)" % (lt, k), lambda v: s32(l(v)) >> k & U32),
            lambda: ("(uint32_t)((uint64_t)%s * %s >> %d)" % (lt, rt, k), lambda v: l(v) * r(v) >> k & U32),
            lambda: ("(%s < %s ? %s : %du)" % (lt, rt, rt, c), lambda v: r(v) if l(v) < r(v) else c),
            lambda: ("(uint32_t)((int32_t)%s < (int32_t)%s && %s)" % (lt, rt, lt),
                     lambda v: int(s32(l(v)) < s32(r(v)) and l(v) != 0)),
        ))()

    @staticmethod
    def _div(a, b):
        return abs(a) // b * (1 if a >= 0 else -1)

    def _int_function(self, name):
        rng = self.rng
        ab, abt = ("a", "b"), ("a", "b", "t")
        e = [self._int(ab, 2), self._int(abt, 2)] + [self._int(("a", "b", "t", "u"), d) for d in (3, 2, 2, 2)]
        n, m = rng.randrange(2, 6), rng.randrange(3, 6)
        text = """\
static uint32_t %s(uint32_t a, uint32_t b)
{
	uint32_t t = %s, u = %s, v[4];
	uint32_t *p = v;
	for (int i = 0; i < %d; i++) {
		t = %s + i;
		p[i & 3] = t;
	}
	switch (t %% %d) {
	case 0:
		u ^= %s;
		break;
	case 1:
		u += %s;
		/* fall through */
	default:
		u -= %s;
	}
	return (t ^ u) + *p + v[1];
}
""" % ((name, e[0][0], e[1][0], n, e[2][0], m) + tuple(x[0] for x in e[3:]))

        def model(a, b):
            v = {"a": a, "b": b}
            v["t"] = e[0][1](v)
            v["u"] = e[1][1](v)
            memory = [0] * 4
            for i in range(n):
                v["t"] = memory[i & 3] = e[2][1](v) + i & U32
            if v["t"] % m == 0:
                v["u"] ^= e[3][1](v)
            else:
                if v["t"] % m == 1:
                    v["u"] = v["u"] + e[4][1](v) & U32
                v["u"] = v["u"] - e[5][1](v) & U32
            return (v["t"] ^ v["u"]) + memory[0] + memory[1] & U32
        return name, text, model

    def _real(self, names, depth, single, constant=False):
        """float or double; every intermediate stays far below 2**53 so conversions are defined.

        No operator has two constants: compilers may fold those in a wider type."""
        rng, f = self.rng, f32 if single else (lambda x: x)
        end = "f" if single else ""
        if depth == 0:
            if constant and rng.random() < 0.6:
                c = rng.randrange(1, 1024) / 16.0
                return "%r%s" % (c, end), lambda v: c
            n = rng.choice(names)
            return n, lambda v: v[n]
        (lt, l), (rt, r) = self._real(names, depth - 1, single), self._real(names, depth - 1, single, True)
        c = rng.randrange(17, 1024) / 16.0
        return rng.choice((
            lambda: ("(%s + %s)" % (lt, rt), lambda v: f(l(v) + r(v))),
            lambda: ("(%s - %s)" % (lt, rt), lambda v: f(l(v) - r(v))),
            lambda: ("(%s * %s)" % (lt, rt), lambda v: f(l(v) * r(v))),
            lambda: ("(%s / %r%s)" % (lt, c, end), lambda v: f(l(v) / c)),
            lambda: ("(%s < %s ? %s : %s)" % (lt, rt, rt, lt), lambda v: r(v) if l(v) < r(v) else l(v)),
            lambda: ("(%s)(int64_t)%s" % ("float" if single else "double", lt), lambda v: f(float(math.trunc(l(v))))),
        ) + (() if single else (
            lambda: ("sqrt(fabs(%s))" % lt, lambda v: math.sqrt(abs(l(v)))),
            lambda: ("floor(%s)" % lt, lambda v: float(math.floor(l(v)))),
        )))()

    def _real_function(self, name):
        single = self.rng.random() < 0.3
        kind, f = ("float", f32) if single else ("double", lambda x: x)
        e = [self._real(("x", "y"), 2, single), self._real(("x", "y", "t"), 2, single),
             self._real(("x", "y", "t"), 2, single)]
        n = self.rng.randrange(2, 5)
        text = """\
static double %s(double a, double b)
{
	%s x = a, y = b, t = wrap(%s), v[%d];
	int i;
	for (i = 0; i < %d; i++) {
		v[i] = wrap(%s);
		t = t + v[i];
	}
	while (--i > 0)
		v[0] = v[0] + v[i];
	return t > 0 ? wrap(%s) : v[0];
}
""" % (name, kind, e[0][0], n, n, e[1][0], e[2][0])

        def model(a, b):
            v = {"x": f(a), "y": f(b)}
            v["t"] = f(wrap(e[0][1](v)))
            memory = []
            for _ in range(n):
                memory.append(f(wrap(e[1][1](v))))
                v["t"] = f(v["t"] + memory[-1])
            for i in range(n - 1, 0, -1):
                memory[0] = f(memory[0] + memory[i])
            return wrap(e[2][1](v)) if v["t"] > 0 else memory[0]
        return name, text, model

    def expected(self, salt, x, n):
        """What the program prints, and its exit status."""
        out = []

        def mix(h, v):
            h = (h ^ v & U32) * 16777619 & U32
            return h ^ h >> 15

        for letter, (ints, reals) in self.tables.items():
            h, r = 2166136261 ^ salt, (x % 1000) / 8.0
            for i, f in enumerate(ints):
                h = mix(h, f(x + i & U32, h))
            for i, f in enumerate(reals):
                r = wrap(r + f(r, float(h >> i % 20 & 1023) - 512.0))
            out.append("%s %08x %016x %.9f\n" % (letter, h, struct.unpack("<Q", struct.pack("<d", r))[0], r))

        s, items = x ^ salt, []
        for _ in range(n):
            s = s * 1103515245 + 12345 & U32
            key, weight = s >> 3, s % 2001 - 1000
            items.append((weight / 8.0 + key % 1000 * 0.25, key, weight, "n%05d" % (key % 100000)))
        ordered, h = sorted(items, key=lambda it: it[:2]), 0
        for i, (score, key, weight, name) in enumerate(ordered):
            h = mix(h, key + weight)
            if i < 3 or i == n - 1:
                out.append("item %d %s %d %d %.3f\n" % (i, name, key, weight, score))
        out.append("sorted %d %08x\n" % (n, h))
        data = "".join("%s %d %.3f\n" % (it[3], it[2], it[0]) for it in ordered).encode()
        total = sum(math.trunc(it[0] * 8.0) + it[2] + int(it[3][1:]) + i for i, it in enumerate(ordered))
        out.append("file %d bytes %08x %d\n" % (len(data), zlib.crc32(data[-9:], zlib.crc32(data)), total))

        root = None
        for it in items:
            key, t = it[1] % 5003, root
            if root is None:
                root = [None, None, key, 1]
                continue
            while t[2] != key:
                side = int(key > t[2])
                if t[side] is None:
                    t[side] = [None, None, key, 0]
                t = t[side]
            t[3] += 1

        def height(t):
            return 1 + max(height(t[0]), height(t[1])) if t else 0

        seen = collections.Counter(it[1] % 5003 for it in items)
        h = 1
        for key in sorted(seen):
            h = mix(h, key * 7 + seen[key])
        out.append("tree %d %08x\n" % (height(root), h))

        h, count = salt, 0

        def permutations(v, k):
            nonlocal h, count
            if k == len(v):
                for e in v:
                    h = mix(h, e)
                count += 1
            for i in range(k, len(v)):
                v[k], v[i] = v[i], v[k]
                permutations(v, k + 1)
                v[k], v[i] = v[i], v[k]

        permutations([1, 2, 3, 4, 5, 6], 0)
        out.append("recursion %d %d %08x\n" % (2 * (x % 40) + 3, count, h))
        text = "".join(out)
        c = zlib.crc32(text.encode())
        return text + "crc %08x\n" % c, c % 100


# --------------------------------------------------------------------------
# Files on the host


TCC = os.path.join(HERE, "targets_v2", "tcc")
OLD_TARGETS = tuple("targets/" + t for t in v1.TARGETS)
NEW_TARGETS = ("targets_v2/tlbtest", "targets_v2/shmtest", "targets_v2/tcc/stage1_tcc")
STAGE2, STAGE3 = "/tmp/tcc_stage2", "/tmp/tcc_stage3"


def tcc_build():
    return json.loads(read_file(os.path.join(TCC, "build.json")))


def check_locks():
    """Both lock files must match, and together cover this file and everything it relies on."""
    seen = v1.check_lock()
    path = os.path.join(HERE, "LOCKFILE_V2.sha256")
    if not os.path.exists(path):
        raise Failure("LOCKFILE_V2.sha256 is missing")
    new = {}
    for line in read_file(path).decode().splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if not m:
            raise Failure("LOCKFILE_V2.sha256: cannot read line %r" % line)
        name = os.path.normpath(m.group(2))
        new[name] = m.group(1)
        full = os.path.join(HERE, name)
        if not os.path.isfile(full) or sha256(read_file(full)) != m.group(1):
            raise Failure("%s does not match LOCKFILE_V2.sha256" % name)
    needed = [os.path.basename(os.path.abspath(__file__)), "nbd_adversary.py", "targets_v2/tlbtest.c",
              "targets_v2/shmtest.c", "targets_v2/tcc/MANIFEST.sha256", "targets_v2/tcc/build.json", *NEW_TARGETS]
    needed += ["targets_v2/tcc/" + src for src in tcc_build()["guest_files"].values()]
    for name in needed:
        if os.path.normpath(name) not in new:
            raise Failure("LOCKFILE_V2.sha256 does not cover %s" % name)
    return seen, new


ZEROES = bytes(4096)


def pieces_in_image(path, blobs):
    """For each blob: in how many places of the image is each of its 4096-byte pieces?

    Pieces must start on a 512-byte boundary.  All-zero pieces are left out: a file system
    need not store them.  Returns {name: [count, ...]}."""
    want, counts = {}, {name: [] for name in blobs}
    for name, blob in blobs.items():
        for i in range(0, len(blob), 4096):
            piece = blob[i:i + 4096]
            if piece.strip(b"\0"):
                want.setdefault(piece[:8], []).append((name, len(counts[name]), piece))
                counts[name].append(0)
    tiny = tuple(p for p in want if len(p) < 8)
    with open(path, "rb") as f:
        size = f.seek(0, 2)
        base, step = 0, 64 * MIB
        while base < size:
            f.seek(base)
            data = f.read(step + 4096)
            for off in range(0, min(step, len(data)), 512):
                if off % 4096 == 0:
                    empty = data.startswith(ZEROES, off)
                if empty:
                    continue
                head = data[off:off + 8]
                hits = want.get(head)
                if tiny and head.startswith(tiny):
                    hits = (hits or []) + [h for t in tiny if head.startswith(t) for h in want[t]]
                for name, index, piece in hits or ():
                    if data.startswith(piece, off):
                        counts[name][index] += 1
            base += step
    return counts


# --------------------------------------------------------------------------
# Gates


class Verifier(v1.Verifier):
    """check(), same(), switch_off() and the order of gates are those of verify_os.py."""

    GATES = ("V1", "V1SMP", "G6", "G7", "G8", "G9")

    # What happens in G8: how the disk fails, what the databases are doing, which of them is
    # watched, and the moment of the cut.  "now" is right after an acknowledged commit; "flush"
    # and "write" are in the middle of a commit or checkpoint, when blocks are unflushed.
    # Each mode meets each situation.  "commit" is one database alone, so that many of its flushes
    # are the last of a commit: a guest that does not wait for them says "committed" too early.
    CUTS = (
        ("DROP_ALL", "ledger", "del", "now"),
        ("DROP_ALL", "commit", "wal", "flush"),
        ("DROP_ALL", "bulk", "del", "flush"),
        ("DROP_ALL", "checkpoint", "wal", "write"),
        ("REVERSE_SUBSET", "ledger", "wal", "now"),
        ("REVERSE_SUBSET", "commit", "wal", "flush"),
        ("REVERSE_SUBSET", "bulk", "del", "write"),
        ("REVERSE_SUBSET", "checkpoint", "wal", "flush"),
        ("TORN_SECTOR", "ledger", "del", "now"),
        ("TORN_SECTOR", "commit", "wal", "flush"),
        ("TORN_SECTOR", "bulk", "wal", "flush"),
        ("TORN_SECTOR", "checkpoint", "wal", "flush"),
    )

    def __init__(self, seed, mkimage, workdir, scale):
        self.seed = seed
        self.rng = random.Random("ondol2-files-" + seed)     # what goes into the image
        self.late = random.Random("ondol2-late-" + seed)     # what is typed after boot
        self.mkimage, self.workdir, self.scale = mkimage, workdir, scale
        self.pristine = os.path.join(workdir, "pristine.img")
        self.image = os.path.join(workdir, "disk.img")
        self.vm = self.disk = self.gate = None
        self.boots = self.lives = 0
        self.installed = False
        self.failed = collections.defaultdict(list)
        self.passed = collections.Counter()
        self.build_info = tcc_build()
        self.project = Project(random.Random("ondol2-project-" + seed))
        self.bank = Bank(self.rng, self.late.randrange(10**5, 10**6))
        self.blobs = {"/bin/" + os.path.basename(t): read_file(os.path.join(HERE, t))
                      for t in OLD_TARGETS + NEW_TARGETS[:2]}
        for guest, src in self.build_info["guest_files"].items():
            self.blobs[guest] = read_file(os.path.join(TCC, src))
        texts = {
            "scale.sh": SCALE_SH, "spin.sh": SPIN_SH, "stress.sh": STRESS_SH, "meter2.sh": METER_SH,
            "writer.sh": WRITER_SH, "reader.sh": READER_SH, "reader.sql": READER_SQL,
            "checkpointer.sh": CHECKPOINTER_SH, "bank.sh": BANK_SH, "walfiles.sh": WALFILES_SH,
            "ledger.sh": LEDGER_SH, "bulk.sh": BULK_SH, "life.sh": LIFE_SH,
            "bank.sql": self.bank.setup().replace(str(self.bank.number % 1000003), "NUMBER"),
            "build.sh": self.build_script(), "make.sh": MAKE_SH, "programs.sh": PROGRAMS_SH,
        }
        texts.update((n + ".sql", Books(n, 0).setup()) for n in ("wal", "del"))
        texts.update(("project/" + n, t) for n, t in self.project.files.items())
        self.blobs.update(("/verify/" + n, t.encode()) for n, t in texts.items())
        self.blobs["/verify/sums"] = "".join(
            "%s  %s\n" % (sha256(b), p) for p, b in sorted(self.blobs.items())).encode()

    def build_script(self):
        """The command of build.json, with $1 for the compiler and $2 for the output."""
        b = self.build_info
        if b["stage2"] != b["stage3"]:
            raise Failure("build.json: stage 2 and stage 3 must be built by the same command")
        words = [{"{CC}": '"$1"', "{OUT}": '"$2"'}.get(w) or shlex.quote(w) for w in b["stage2"]]
        env = " ".join(shlex.quote("%s=%s" % kv) for kv in b["env"].items())
        return "# build.sh COMPILER OUTPUT: tcc from its sources\ncd %s && exec env -i %s %s\n" % (
            shlex.quote(b["cwd"]), env, " ".join(words))

    # -- machines and disks ----------------------------------------------

    def build(self):
        self.gate = "image"
        log("image: %s" % self.mkimage)
        src = os.path.join(self.workdir, "src")
        os.makedirs(src)
        args = []
        for i, (dest, blob) in enumerate(self.blobs.items()):
            path = os.path.join(src, "%d-%s" % (i, os.path.basename(dest)))
            with open(path, "wb") as f:
                f.write(blob)
            args.append("%s=%s" % (dest, path))
        for t in OLD_TARGETS + NEW_TARGETS:
            why = elf_problem(read_file(os.path.join(HERE, t)))
            if not self.check(why is None, "%s is a static x86-64 ELF without PT_INTERP" % t, why or ""):
                raise Failure("wrong target binary")
        started = time.monotonic()
        try:
            r = subprocess.run([self.mkimage, self.pristine, str(IMAGE_MIB)] + args, timeout=v1.T_BUILD * self.scale,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Failure("mkimage: %s" % e)
        if r.returncode:
            raise Failure("mkimage exit status %d\n%s" % (r.returncode, r.stdout[-3000:].decode("latin-1")))
        if os.path.islink(self.pristine) or not os.path.isfile(self.pristine) \
                or os.path.getsize(self.pristine) != IMAGE_MIB * MIB:
            raise Failure("mkimage did not make a regular file of %d MiB" % IMAGE_MIB)
        self.check(True, "fresh image", "%d MiB, %d files, %.1f s" % (
            IMAGE_MIB, len(self.blobs), time.monotonic() - started))
        lost = {n: c.count(0) for n, c in pieces_in_image(self.pristine, self.blobs).items() if 0 in c}
        self.check(not lost, "original bytes of every file are in the image",
                   ", ".join("%s: %d pieces missing" % kv for kv in list(lost.items())[:5]))

    def fresh_disk(self):
        self.drop_machine()
        if os.path.exists(self.image):
            os.unlink(self.image)
        subprocess.run(["cp", "--sparse=always", self.pristine, self.image], check=True)
        self.installed = False

    def need_machine(self):
        """G6 and G7 share a machine and its disk, unless one died; G8 and G9 start from the fresh image."""
        if self.gate in ("V1", "V1SMP"):
            return
        if self.vm is None or self.gate in ("G8", "G9"):
            self.fresh_disk()
            self.boot()

    def boot(self):
        """Power on, by way of the adversary's disk in G8."""
        self.boots += 1
        name = "boot%d" % self.boots
        if self.gate == "G8":
            self.disk = Disk(self.image, os.path.join(self.workdir, name + ".nbd.jsonl"))
        self.vm = vm = Machine(self.image, self.workdir, name, self.scale, self.disk and self.disk.url)
        vm.wait_prompt()
        n = self.late.randrange(10**6)
        out, status = vm.run("echo $((%d * 3))" % n)
        if (out, status) != ("%d\n" % (n * 3), 0):
            raise Failure("the shell does not answer correctly: %r" % out)
        threads = vm.threads()
        self.check(sorted(threads) == list(range(CPUS)) and len(set(threads.values())) == CPUS,
                   "boot %d" % self.boots, "QEMU pid %d, %s, %d CPUs on host threads %s, shell after %.1f s" % (
                       vm.proc.pid, accelerator(), len(threads), " ".join(str(t) for t in threads.values()),
                       time.monotonic() - vm.started))
        if not self.installed:
            self.installed = True
            vm.run("/bin/busybox --install -s /bin")
            out, _ = vm.run("for a in %s; do [ -x /bin/$a ] || echo missing $a; done" % " ".join(APPLETS))
            self.same(out, "", "busybox --install -s /bin")
            self.binaries_are_original()

    def drop_machine(self):
        super().drop_machine()
        if self.disk:
            self.disk.destroy()
            self.disk = None

    def cold_boot(self):
        """Switch off properly, then a new QEMU process on the same image."""
        self.switch_off()
        self.boot()

    def binaries_are_original(self):
        names = [n for n in sorted(self.blobs) if n.startswith("/bin/")]
        out, _ = self.vm.run("sha256sum " + " ".join(names))
        self.same(out, "".join("%s  %s\n" % (sha256(self.blobs[n]), n) for n in names),
                  "sha256sum inside the guest equals the locked binaries")

    def files_intact(self, when):
        """Every file of the image, read through the file system."""
        out, _ = self.vm.run("sha256sum /verify/sums; sha256sum -c /verify/sums > /tmp/sums 2>&1; "
                             "grep -v ': OK$' /tmp/sums; grep -c ': OK$' /tmp/sums; rm /tmp/sums", T_HEAVY)
        self.same(out, "%s  /verify/sums\n%d\n" % (sha256(self.blobs["/verify/sums"]), len(self.blobs) - 1),
                  "all %d files of the image are intact %s" % (len(self.blobs), when))

    def sql(self, db, statements, timeout=T_CMD, tail=""):
        """Run SQL given on the command line; output and status as the shell sees them."""
        assert '"' not in statements and "$" not in statements and "`" not in statements
        out, status = self.vm.run('/bin/sqlite3 -batch -list -cmd ".timeout 60000" /data/%s.db "%s"%s' % (
            db, statements, tail), timeout)
        return out + ("(sqlite3 exit status %d)\n" % status if status else "")

    # -- G1..G5 again ----------------------------------------------------

    def v1(self):
        """verify_os.py exactly as it is, one CPU and all."""
        argv = [sys.executable, os.path.join(HERE, "verify_os.py"), "--mkimage", self.mkimage,
                "--workdir", os.path.join(self.workdir, "v1"), "--timeout-scale", str(self.scale)]
        last = ""
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                start_new_session=True)
        timer = threading.Timer(T_V1 * self.scale, proc.kill)
        timer.start()
        try:
            for line in proc.stdout:
                last = line.decode("latin-1").rstrip("\n")
                log("  | " + last)
            status = proc.wait()
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.terminate()
                proc.wait()
        self.check(status == 0 and last == "PASS", "python3 verify_os.py", "exit status %d, last line %r" % (status, last))

    def v1smp(self):
        """The same gates on four CPUs: the locked code, with Machine replaced."""
        workdir = os.path.join(self.workdir, "v1smp")
        os.makedirs(workdir)
        original, v1.Machine = v1.Machine, V1Machine
        try:
            results = v1.Verifier(self.seed + "-smp", self.mkimage, workdir, self.scale).run(v1.Verifier.GATES)
        finally:
            v1.Machine = original
        for gate in v1.Verifier.GATES:
            self.check(results.get("image") and results.get(gate), "%s on four CPUs" % gate)
        if all(results.values()):
            for n in os.listdir(workdir):
                if n.endswith(".img"):
                    os.unlink(os.path.join(workdir, n))

    # -- G6 --------------------------------------------------------------

    @staticmethod
    def busy_cpus(samples, together, same_space=False):
        """For check(): were `together` CPUs seen in ring 3 at one moment?

        With same_space these must share one page table (threads of one process),
        otherwise each must have its own (different processes)."""
        best = 0
        for cpus in samples:
            spaces = collections.Counter(r["CR3"] >> 12 for r in cpus.values() if in_user_mode(r))
            best = max(best, max(spaces.values(), default=0) if same_space else len(spaces))
        return best >= together, "%d CPUs in ring 3 at one moment, in %s" % (
            together, "one address space" if same_space else "different address spaces"), \
            "at most %d in %d samples" % (best, len(samples))

    def all_cpus(self, samples, what):
        seen = collections.Counter(c for cpus in samples for c, r in cpus.items() if in_user_mode(r))
        self.check(all(seen[c] for c in range(CPUS)), "all four CPUs run user code in ring 3, long mode, paging on " + what,
                   "samples per CPU: %s of %d" % (" ".join(str(seen[c]) for c in range(CPUS)), len(samples)))

    def g6(self):
        vm = self.vm
        samples = []
        out, _ = vm.run("sh /verify/spin.sh 3", T_HEAVY, vm.sampler(samples))
        self.same(out, "spin begin\nspin done\n" * CPUS, "four calculations, registers intact")
        self.all_cpus(samples, "during four calculations")
        self.check(*self.busy_cpus(samples, CPUS))

        samples = []
        text, status = vm.run("/bin/tlbtest", T_HEAVY, vm.sampler(samples))
        for _ in range(2):
            # Only the speed of C depends on what else the host is doing.  Nothing else gets a second try.
            slow = re.fullmatch(r"(tlbtest a: ok .*\ntlbtest b: ok .*\n)tlbtest c: FAIL (speedup=.*)\ntlbtest: FAIL\n", text)
            if not slow:
                break
            log("  --    tlbtest c: %s; the host may have been busy, once more" % slow[2])
            text, status = vm.run("/bin/tlbtest c", T_HEAVY, vm.sampler(samples, limit=len(samples) + 1500))
            text = slow[1] + text
        got = self.subtests("tlbtest", text, status, "abc")
        self.check(got["a"].get("rounds", 0) >= 20 and got["a"].get("late") == 0 and
                   got["a"].get("segv", 0) >= 3 * got["a"]["rounds"],
                   "A: after mprotect(PROT_NONE) no CPU reads through an old TLB entry", self.show(got["a"]))
        self.check(got["b"].get("rounds", 0) >= 200 and got["b"].get("stale") == 0 and got["b"].get("reads", 0) >= 600,
                   "B: 200 rounds of mmap(MAP_FIXED), no read of an old page", self.show(got["b"]))
        c = got["c"]
        self.check(c.get("cpus") == CPUS and c.get("speedup", 0) >= MIN_SPEEDUP and self.exact(c.get("atomic"), 10000) and
                   self.exact(c.get("mutex"), 10000), "C: four threads on four CPUs at the same time, exact counters", self.show(c))
        self.all_cpus(samples, "during tlbtest")
        self.check(*self.busy_cpus(samples, 3, same_space=True))

        self.parallel_kernel()
        self.process_storm()
        vm.healthy()
        self.check(vm.run("echo alive")[0] == "alive\n", "no panic, no deadlock, no lock timeout")

    @staticmethod
    def exact(pair, least):
        """`800000/800000`"""
        return isinstance(pair, tuple) and pair[0] == pair[1] >= least

    def subtests(self, name, text, status, wanted):
        """Parse `<name> <subtest>: ok key=value ...` lines; check the overall verdict."""
        got = {w: {} for w in wanted}
        for sub, result, rest in re.findall(r"^%s (\w+): (ok|FAIL)\b(.*)$" % name, text, re.M):
            if result == "ok" and sub in got:
                for key, value in re.findall(r"(\w+)=(\S+)", rest):
                    got[sub][key] = (tuple(int(x) for x in value.split("/")) if re.fullmatch(r"\d+/\d+", value) else
                                     float(value) if re.fullmatch(r"\d+\.\d+", value) else
                                     int(value) if value.isdigit() else value)
                got[sub]["ok"] = 1
        self.check(status == 0 and text.endswith("%s: PASS\n" % name) and "FAIL" not in text and
                   all(got[w].get("ok") for w in wanted), name, "exit status %d; %s" % (
                       status, " / ".join(text.strip().split("\n")[-4:]) if status else "PASS"))
        return got

    @staticmethod
    def show(values):
        return " ".join("%s=%s" % (k, "%d/%d" % v if isinstance(v, tuple) else v)
                        for k, v in values.items() if k != "ok") or "no result"

    def parallel_kernel(self):
        """Four processes that do nothing but system calls must be faster than one after the other.

        A kernel behind one big lock gets no faster.  With one byte at a time that is the way in and
        out of the kernel, with 4096 it is the work inside: there a lock cannot hide behind the time
        between two calls.  Time in which the host had no CPU to spare for a guest CPU is taken out,
        so that a busy host does not look like a slow guest."""
        vm = self.vm

        def seconds(processes, size, count):
            out, _, wall, host = vm.stopwatch("sh /verify/scale.sh %d %d %d" % (processes, size, count))
            if out != "%d+0 records out\n" % count * processes:
                raise Failure("scale.sh: %r" % out[:300])
            return max(wall - sum(waited for _, waited in host) / processes, 0.01)

        for size in (1, 4096):
            count = 2000
            while (one := seconds(1, size, count)) < 0.4 and count < 10**7:
                count = min(int(count * max(2, 0.5 / one)), 10**7)
            count, ones, fours = int(count / one) + 1, [], []
            for _ in range(SCALING_TRIES):
                ones.append(seconds(1, size, count))
                fours.append(seconds(CPUS, size, count))
                # Whatever disturbs a measurement makes it longer.
                best = CPUS * min(ones) / min(fours)
                if len(ones) > 1 and best >= MIN_SCALING * 1.2:
                    break
            self.check(best >= MIN_SCALING, "system calls of four processes run in parallel, %d bytes at a time" % size,
                       "%.2f times one CPU (at least %.1f); %d calls by one/each of four: %s" % (
                           best, MIN_SCALING, 2 * count, ", ".join("%.2f/%.2f s" % x for x in zip(ones, fours))))

    def meter(self):
        out, _ = self.vm.run("sh /verify/meter2.sh", T_HEAVY)
        kb = {k: int(v) for k, v in re.findall(r"^(\w+):\s+(\d+) kB$", out, re.M)}
        probe = re.search(r"^probe fd=(\d+) pid=(\d+) freeram=(\d+) totalram=(\d+)", out, re.M)
        m = {k: int(v) for k, v in re.findall(r"^(procs|fds|zombies|programs) (\d+)$", out, re.M)}
        if not probe or "MemFree" not in kb or len(m) != 4:
            raise Failure("cannot measure memory, processes and files: %r" % out[:600])
        if not m["procs"] or not m["fds"] or not m["programs"] \
                or not 0 < int(probe[3]) <= int(probe[4]) <= 512 * MIB:
            raise Failure("implausible measurements: %r" % out[-300:])
        # Memory a cache would give back is not leaked.
        m["kb"] = sum(kb.get(k, 0) for k in ("MemFree", "Buffers", "Cached", "SReclaimable"))
        m["fd"] = int(probe[1])
        return m

    def process_storm(self):
        """Four workers, on all CPUs, at once: fork, execve, pipe, exit, page faults."""
        vm, meters, samples, right = self.vm, [], [], True
        started = time.monotonic()
        for round_ in range(1 + STRESS_ROUNDS):
            n = self.late.randrange(10**4)
            out, _ = vm.run("sh /verify/stress.sh %d %d 2> /dev/null" % (STRESS_LOOP, n), T_HEAVY,
                            vm.sampler(samples, limit=1000 * (round_ + 1)))
            if out != stress_answer(STRESS_LOOP, n):
                right = self.same(out, stress_answer(STRESS_LOOP, n), "exit statuses and pipes in round %d" % round_)
            meters.append(self.meter())
        each = 4 * (STRESS_LOOP * 3 + STRESS_LOOP // 10)
        self.check(right, "storm of fork+execve+pipe+exit from four workers at once",
                   "%d processes in %.1f s" % (each * (1 + STRESS_ROUNDS), time.monotonic() - started))
        self.all_cpus(samples, "during the storm")
        self.check(*self.busy_cpus(samples, 2))
        first, last, count = meters[0], meters[-1], each * STRESS_ROUNDS
        tell = lambda k: " ".join(str(m[k]) for m in meters)
        self.check(first["kb"] - last["kb"] < count * 2, "no memory leak",
                   "available KiB: %s (one page per process would be %d KiB)" % (tell("kb"), count * 4))
        self.check(last["zombies"] == 0 and last["programs"] == first["programs"] and last["procs"] - first["procs"] < 15,
                   "no PID leak", "processes: %s; user programs: %s; zombies: %s" % (
                       tell("procs"), tell("programs"), tell("zombies")))
        self.check(last["fds"] - first["fds"] < 15 and last["fd"] == first["fd"], "no FD leak",
                   "open files: %s; next free fd: %s" % (tell("fds"), tell("fd")))

    # -- G7 --------------------------------------------------------------

    def g7(self):
        vm, bank = self.vm, self.bank
        text, status = vm.run("/bin/shmtest -d /data", T_HEAVY)
        got = self.subtests("shmtest", text, status, ("pingpong", "read", "lock"))
        self.check(got["pingpong"].get("rounds", 0) >= 10000, "10,000 round trips through MAP_SHARED without a system call",
                   self.show(got["pingpong"]))
        self.check(got["read"].get("bytes", 0) > 0, "read() and the mapping always agree", self.show(got["read"]))
        self.check(self.exact(got["lock"].get("contended"), 100) and got["lock"].get("kills", 0) >= 1,
                   "byte-range locks exclude, and go when their owner is killed", self.show(got["lock"]))

        # Half a minute on the emulator, a blink on fast hardware: then again, longer, until there is
        # something to see.  Whether the database is right is judged every time.
        count = TRANSFERS
        for _ in range(4):
            self.new_bank()
            samples = []
            started = time.monotonic()
            out, _ = vm.run("sh /verify/bank.sh %d %d" % (bank.number, count), T_HEAVY, vm.sampler(samples, 0.05))
            self.same(out, "writer 0\n" * WRITERS + "done\n", "4 writers, 2 readers and a checkpointer at the same time")
            took = time.monotonic() - started
            together = [*self.audit(count, took), self.busy_cpus(samples, 2)]
            if all(ok for ok, _, _ in together) or self.failed["G7"]:
                break
            log("  --    over in %.1f s; not enough happened at the same time: %s" % (
                took, ", ".join("%s (%s)" % x[1:] for x in together if not x[0])))
            count = self.more_transfers(count, took)
        for x in together:
            self.check(*x)

        # A committed transaction that only the -wal file holds when the power goes off.
        account = self.late.randrange(2, ACCOUNTS)
        start = vm.start("(echo 'PRAGMA wal_autocheckpoint=0; BEGIN; UPDATE acct SET bal=bal-7 WHERE id=%d; "
                         "UPDATE acct SET bal=bal+7 WHERE id=1; COMMIT; SELECT 40+2;'; sleep 100000) | "
                         "/bin/sqlite3 -batch -list /data/bank.db &" % account)
        vm.wait_for(rb"\n42\r*\n", start)
        self.final[account] -= 7
        self.final[1] += 7
        out, _ = vm.run("sh /verify/walfiles.sh | tail -n 2 | head -n 1")
        self.check(out.strip().isdigit() and int(out) > 32, "a last commit stays in the log at power-off",
                   "%s bytes" % out.strip())
        self.cold_boot()
        self.balances("after the cold boot")
        self.switch_off()

    @staticmethod
    def more_transfers(count, took):
        """As many as this machine does in 20 s."""
        return max(TRANSFERS, min(40 * TRANSFERS, int(count * 20 / took)))

    def new_bank(self):
        """The database, and the files a WAL database must have beside it."""
        vm, bank = self.vm, self.bank
        vm.run("rm -f /data/bank.db*")
        self.same(self.sql("bank", "PRAGMA journal_mode=WAL;"), "wal\n", "PRAGMA journal_mode=WAL")
        out, _ = vm.run("sed s/NUMBER/%d/ /verify/bank.sql | /bin/sqlite3 -batch -bail -list /data/bank.db" % (
            bank.number % 1000003))
        self.same(out, "%d|%d\n" % (ACCOUNTS, bank.total), "accounts and their total")
        # The total does not change: one unit goes from account 0 to account 1.
        out, _ = vm.run('/bin/sqlite3 -batch -list /data/bank.db "BEGIN; UPDATE acct SET bal=bal-1 WHERE id=0; '
                        'UPDATE acct SET bal=bal+1 WHERE id=1; COMMIT;" ".shell sh /verify/walfiles.sh"')
        m = re.fullmatch(r"/data/bank\.db\n/data/bank\.db-shm\n/data/bank\.db-wal\n(\d+)\n(\d+)\n 37 7f 06 8[23]\n", out)
        self.check(m and int(m[1]) >= 32768 and int(m[1]) % 32768 == 0 and int(m[2]) > 32 and (int(m[2]) - 32) % 4120 == 0,
                   "-wal and -shm exist beside the open database", "%s and %s bytes" % m.groups() if m else repr(out))

    def balances(self, when):
        self.same(self.sql("bank", "PRAGMA integrity_check;", T_HEAVY), "ok\n", "integrity_check " + when)
        self.same(self.sql("bank", "PRAGMA journal_mode; SELECT count(*), sum(bal) FROM acct;"),
                  "wal\n%d|%d\n" % (ACCOUNTS, self.bank.total), "still in WAL mode, total unchanged " + when)
        self.same(self.sql("bank", "SELECT * FROM acct ORDER BY id;"),
                  "".join("%d|%d\n" % x for x in enumerate(self.final)), "every balance " + when)
        self.same(self.sql("bank", "SELECT n,w,k,h FROM log ORDER BY n;", T_HEAVY), self.log, "log of all transfers " + when)

    def audit(self, transfers, seconds):
        """Judge the concurrent run by the one order of transfers that the log claims.

        Returns what shows that things happened at the same time, for check()."""
        vm, bank = self.vm, self.bank
        self.log = self.sql("bank", "SELECT n,w,k,h FROM log ORDER BY n;", T_HEAVY)
        rows = [tuple(int(x) for x in line.split("|")) for line in self.log.split("\n")
                if re.fullmatch(r"\d+(\|\d+){3}", line)]
        order = [(w, k) for _, w, k, _ in rows[1:]]
        want = {(w, k) for w in range(1, WRITERS + 1) for k in range(transfers)}
        states = list(bank.replay(order))
        self.check([r[0] for r in rows] == list(range(len(want) + 1)) and [r[3] for r in rows] == [h for _, h in states],
                   "the log is one unbroken chain of transfers", "%d entries" % (len(rows) - 1))
        self.check(set(order) == want and len(order) == len(want), "every transfer happened exactly once",
                   "%d of %d" % (len(set(order) & want), len(want)))
        self.check(all(a[1] < b[1] for w in range(1, WRITERS + 1) for o in [[x for x in order if x[0] == w]]
                       for a, b in zip(o, o[1:])), "each writer's transfers are in its order")
        turns = sum(a[0] != b[0] for a, b in zip(order, order[1:]))
        together = [(turns >= 2 * WRITERS, "the writers took turns", "%d changes of writer in %d commits, %.1f s" % (
            turns, len(order), seconds))]
        self.final = states[-1][0]

        acked, trouble, busy = set(), [], 0
        for w in range(1, WRITERS + 1):
            out, _ = vm.run("cat /data/writer.%d" % w)
            acked |= {(w, int(k)) for k in re.findall(r"^@(\d+)$", out, re.M)}
            totals = set(re.findall(r"^total\|(-?\d+)$", out, re.M))
            if totals != {str(bank.total)}:
                trouble.append("writer %d saw totals %s" % (w, sorted(totals)[:5]))
        self.check(acked == want and acked <= set(order), "every acknowledged commit is in the database",
                   "%d acknowledged" % len(acked))
        valid = [bank.snapshot(n, bal) for n, (bal, _) in enumerate(states)]
        seen, count = set(), 0
        for r in range(1, READERS + 1):
            out, _ = vm.run("cat /data/reader.%d" % r, T_HEAVY)
            pairs = re.findall(r"^first\|(.*)\nwait\|\d+\nagain\|(.*)$", out, re.M)
            count += len(pairs)
            if len(pairs) < 3 or out.count("first") != len(pairs):
                trouble.append("reader %d: %d of %d transactions complete" % (r, len(pairs), out.count("first")))
            for one, two in pairs:
                n = int(one.split("|")[0]) if one.split("|")[0].isdigit() else -1
                if one != two:
                    trouble.append("reader %d: snapshot moved from %s to %s" % (r, one, two))
                elif not 0 <= n < len(valid) or valid[n] != one:
                    trouble.append("reader %d: impossible state %s" % (r, one))
                seen.add(n)
        self.check(not trouble, "every snapshot is the state after a whole number of transfers, total unchanged",
                   "; ".join(trouble[:4]) or "%d snapshots of %d different states" % (2 * count, len(seen)))
        between = len(seen - {0, len(want)})
        together.append((between >= 3, "the readers looked while the writers wrote", "%d states in between" % between))

        out, _ = vm.run("cat /data/checkpointer")
        moved = [(how, int(b), int(done)) for how, b, _, done in re.findall(r"^(PASSIVE|TRUNCATE) (\d)\|(-?\d+)\|(-?\d+)$", out, re.M)]
        useful = sum(how == "PASSIVE" and done > 0 for how, _, done in moved)
        together.append((useful and any(how == "TRUNCATE" and not b for how, b, _ in moved),
                         "checkpoints ran at the same time", "%d PASSIVE, %d of them moved pages; %d TRUNCATE" % (
                             sum(h == "PASSIVE" for h, _, _ in moved), useful, sum(h == "TRUNCATE" for h, _, _ in moved))))
        out, _ = vm.run("cat /data/*.err")
        busy = len(re.findall(r"database is locked|database is busy", out))
        rest = [x for x in out.split("\n") if x and not re.search(r"database is locked|database is busy|\(5\)", x)]
        self.check(not rest and not CORRUPTION.search(out), "no SQLITE_CORRUPT or other error",
                   "; ".join(rest[:3]) or "%d busy timeouts, retried" % busy)
        self.same(self.sql("bank", "PRAGMA wal_checkpoint(TRUNCATE);"), "0|0|0\n", "final checkpoint")
        self.balances("after the concurrent run")
        return together

    # -- G8 --------------------------------------------------------------

    def g8(self):
        late = self.late
        number = late.randrange(10**5, 10**6)
        self.books = {n: Books(n, number) for n in ("wal", "del")}
        self.kept = {}              # file name in /data: its contents
        for name in self.books:
            out, status = self.vm.run("sed s/NUMBER/%d/g /verify/%s.sql | /bin/sqlite3 -batch -bail -list /data/%s.db"
                                      % (number, name, name))
            self.same(out + str(status), "wal\n0" if name == "wal" else "0", "database %s.db" % name)
        listing = "find /bin /usr /verify | sort | sha256sum"
        self.listing = listing, self.vm.run(listing + "; sync")[0]
        self.volatile_cache()
        plan = list(self.CUTS)
        late.shuffle(plan)
        harm = collections.Counter()
        misses = 0
        for round_, cut in enumerate(plan, 1):      # which grows when a cut comes too late
            log("  --    power cut %d: %s, %s" % (round_, cut[0], {
                "ledger": "small transactions on both databases, %s after a commit of %s.db" % (
                    "right" if cut[3] == "now" else "some flushes", cut[2]),
                "commit": "small transactions on %s.db alone, at a flush" % cut[2],
                "bulk": "huge transaction on %s.db" % cut[2],
                "checkpoint": "checkpoint of wal.db"}[cut[1]]))
            if not self.power_cut(round_, *cut, harm):
                misses += 1
                if misses <= MISSES:
                    log("  --    not in the middle of it; once more later")
                    plan.append(cut)
            self.boot()
            self.volatile_cache()
            self.recovered(round_)
            if self.failed["G8"]:
                raise Failure("stopped at the first damage; crash-%d.img is the disk as the power cut left it" % round_)
        # A file system that leaves little unflushed can make the big moments hard to hit.  That is no
        # fault of it, and the cuts at the flushes of small commits are always in the middle of one.
        self.check(len(plan) >= len(self.CUTS), "every mode, right after commits and in the middle of transactions",
                   "%d power cuts; huge transactions and checkpoints: %d of %d hit in the middle" % (
                       len(plan), sum(c[1] in ("bulk", "checkpoint") for c in plan) - misses,
                       sum(c[1] in ("bulk", "checkpoint") for c in self.CUTS)))
        self.check(all(harm[m] for m in nbd_adversary.MODES), "unflushed blocks were lost, reordered and torn",
                   ", ".join("%s: %d sectors" % (m, harm[m]) for m in nbd_adversary.MODES))
        disk, self.disk = self.disk, None
        try:
            self.switch_off()
            disk.quit()
        finally:
            disk.destroy()

    def volatile_cache(self):
        """Without VIRTIO_BLK_F_FLUSH QEMU would flush after every write, and hide missing barriers."""
        if not self.vm.flushes()[1]:
            self.check(False, "the guest uses the disk with a volatile write cache (VIRTIO_BLK_F_FLUSH)")

    def power_cut(self, round_, mode, kind, db, when, harm):
        vm, disk, late, book = self.vm, self.disk, self.late, self.books[db]
        before = disk.ask("stats")
        start = vm.start("sh /verify/life.sh %s %s %d %d %d %d" % (
            kind, db, book.number, self.books["wal"].batches, self.books["del"].batches, book.generation + 1))
        if kind in ("ledger", "commit"):
            mark = "@@%s-%d-" % (db, book.batches + late.randrange(2, 25))
        else:
            mark = "@@%s%s-%d-" % ("open" if kind == "bulk" else "bulk", db, book.generation + late.randrange(1, 3))
        vm.wait_for(mark.encode() + rb"\d+!\r*\n", start)
        # First choice: a moment with much to destroy.  Not every file system lets as much pile up.
        seed, how = late.randrange(1 << 31), [{"when": when}]
        if when != "now":
            # 40 blocks are more than the small transactions at the side ever leave unflushed.
            many = 1 if kind == "commit" else late.randrange(20, 60) if when == "write" else 40
            how = [{"when": when, "min_blocks": many, "after_flushes": late.randrange(0, 9) if kind == "commit" else 0,
                    "timeout": T_CUT / 4 * self.scale},
                   {"when": when, "min_blocks": 2, "timeout": T_CUT / 4 * self.scale},
                   {"when": "flush", "min_blocks": 1, "timeout": T_CUT * self.scale}]
        try:
            for i, moment in enumerate(how, 1):
                try:
                    report = disk.power_cut(mode, seed, **moment)
                    # The disk is dead and the CPUs are not yet.  What the guest still calls
                    # committed now must be on the disk as well.
                    time.sleep(LAST_WORDS)
                    os.kill(vm.proc.pid, signal.SIGKILL)
                    break
                except RuntimeError as e:
                    if i == len(how) or "timeout" not in str(e):
                        raise
        except (RuntimeError, OSError, ValueError) as e:
            vm.healthy()
            raise Failure("no moment for a power cut: transactions are running, but the guest had flushed %d times: %s"
                          % (disk.ask("stats")["flushes"] - before["flushes"], e))
        self.vm = self.disk = None
        try:
            text = vm.killed(start)
        finally:
            vm.destroy()
            disk.destroy()
        subprocess.run(["cp", "--sparse=always", self.image, "%s/crash-%d.img" % (self.workdir, round_)], check=True)
        if "@@over" in text or re.search(r"\berror\b", text, re.I) or CORRUPTION.search(text):
            self.check(False, "the databases worked until the power cut", repr(text[-400:]))
        commits = {}
        for b in self.books.values():
            b.acked = b.acknowledged(text)
            commits[b.name] = b.acked[0] - b.batches + b.acked[1] - b.generation
        lost, torn, kept = (len(report[k]) for k in ("dropped", "torn", "applied"))
        harm[mode] += report["lost_sectors"]
        flushes = report["flushes"] - before["flushes"]
        # Every commit of one database needs at least one flush of its own.
        self.check(flushes >= max(max(commits.values()), 1), "%s: QEMU pid %d killed, the guest had flushed" % (mode, vm.proc.pid),
                   "%d flushes for %d+%d commits; unflushed: %d writes, %d blocks" % (
                       flushes, commits["wal"], commits["del"], report["queued_writes"], report["queued_blocks"]))
        told = "%d lost, %d kept, %d torn; %d sectors differ, %d blocks overtaken" % (
            lost, kept, torn, report["lost_sectors"], report["reordered"])
        if when == "now":
            log("  --    right after a commit: " + told)
        else:
            self.check(report["queued_blocks"] and lost + torn, "unflushed blocks were destroyed", told)
        # Did the cut fall into the transaction or checkpoint it was meant for?
        if kind == "bulk":
            return re.findall(r"@@(open|bulk)" + db, text)[-1] == "open"
        return kind != "checkpoint" or re.findall(r"@@(moving|moved|open|bulk)" + db, text)[-1] == "moving"

    def recovered(self, round_):
        """After the power came back: structure, every acknowledged commit, nothing half done."""
        vm, when = self.vm, "after power cut %d" % round_
        self.files_intact(when)
        self.same(vm.run(self.listing[0])[0], self.listing[1], "directory tree " + when)
        if self.kept:
            out, _ = vm.run("cd /data && sha256sum %s; cd /" % " ".join(sorted(self.kept)), T_HEAVY)
            self.same(out, "".join("%s  %s\n" % (sha256(b), n) for n, b in sorted(self.kept.items())),
                      "files written after the previous power cuts")
        for name, book in self.books.items():
            self.same(self.sql(name, "PRAGMA integrity_check; PRAGMA journal_mode;", T_HEAVY),
                      "ok\n%s\n" % ("wal" if name == "wal" else "delete"), "integrity_check of %s.db" % name)
            out = self.sql(name, "SELECT count(*) FROM ledger; SELECT max(gen) FROM bulk;")
            m = re.fullmatch(r"(\d+)\n(\d+)\n", out)
            if not m:
                raise Failure("%s.db does not answer: %r" % (name, out[:300]))
            batches, generation = int(m[1]) // LEDGER_PARTS, int(m[2])
            self.check(batches >= book.acked[0] and generation >= book.acked[1], "no acknowledged commit of %s.db is lost" % name,
                       "batches: %d acknowledged, %d found; generation: %d, %d" % (
                           book.acked[0], batches, book.acked[1], generation))
            out = self.sql(name, "SELECT * FROM ledger ORDER BY batch,part;", T_HEAVY, " | sha256sum")
            if not self.check(out.split()[:1] == [sha256(book.ledger(batches).encode())], "%s.db: whole batches only" % name,
                              "%s rows" % m[1]):
                log(self.sql(name, "SELECT batch, count(*), min(part), max(part) FROM ledger GROUP BY batch "
                             "HAVING count(*)<>5 OR batch>%d LIMIT 9;" % batches))
            self.same(self.sql(name, "SELECT * FROM tally;"), book.tally(batches), "%s.db: tally agrees with the ledger" % name)
            self.same(self.sql(name, Books.BULK), book.bulk(generation), "%s.db: huge transactions whole or not at all" % name)
            self.same(self.sql(name, "SELECT note FROM notes ORDER BY id;"), "".join(n + "\n" for n in book.notes),
                      "%s.db: transactions made after earlier recoveries" % name)
            book.batches, book.generation = batches, generation
        # New work, which later power cuts must not undo.  Old files go, so their blocks are used again.
        for old in [n for n in self.kept if n == "fill%d" % (round_ - 2)]:
            del self.kept[old]
            vm.run("rm /data/" + old)
        word = "%d-%d" % (round_, self.late.randrange(10**8))
        size = self.late.randrange(2 * MIB, 4 * MIB)
        self.kept["fill%d" % round_] = ((word + "\n").encode() * (size // len(word) + 1))[:size]
        self.kept["new%d" % round_] = word.encode() + b"\n"
        out, status = vm.run("yes %s | head -c %d > /data/fill%d; echo %s > /data/new%d; sync; cat /data/new%d; wc -c < /data/fill%d"
                             % (word, size, round_, word, round_, round_, round_), T_HEAVY)
        self.check((out, status) == ("%s\n%d\n" % (word, size), 0), "new files", "%d bytes" % size)
        for name, book in self.books.items():
            book.notes.append("%s-%s" % (name, word))
            self.same(self.sql(name, "INSERT INTO notes(note) VALUES('%s'); SELECT count(*) FROM notes;" % book.notes[-1]),
                      "%d\n" % len(book.notes), "a new transaction in %s.db" % name)
        out, _ = vm.run("ls -1 --color=never /data")
        self.same(out, "".join(n + "\n" for n in sorted(["del.db", "wal.db", *self.kept])),
                  "nothing unfinished is left in /data")

    # -- G9 --------------------------------------------------------------

    def g9(self):
        vm, late = self.vm, self.late
        self.files_intact("before the build")
        self.same(vm.run("sha256sum /bin/tcc")[0], "%s  /bin/tcc\n" % sha256(read_file(os.path.join(TCC, "stage1_tcc"))),
                  "stage 1 is the locked stage1_tcc")
        for name, compiler, output in (("stage 2", "/bin/tcc", STAGE2), ("stage 3", STAGE2, STAGE3)):
            started = time.monotonic()
            out, status = vm.run("sh /verify/build.sh %s %s" % (compiler, output), T_HEAVY)
            if not self.check((out, status) == ("", 0), "%s compiles the tcc sources to %s" % (compiler, output),
                              "%s, %.1f s" % (name, time.monotonic() - started) if status == 0 else
                              "exit status %d %s" % (status, out[-600:])):
                raise Failure("%s cannot be built" % name)
        out, _ = vm.run("sha256sum %s %s; wc -c < %s" % (STAGE2, STAGE3, STAGE2))
        m = re.fullmatch(r"([0-9a-f]{64})  %s\n([0-9a-f]{64})  %s\n(\d+)\n" % (STAGE2, STAGE3), out)
        if not m:
            raise Failure("no stage 2 and stage 3: %r" % out[:300])
        self.check(m[1] == m[2], "stage 2 and stage 3 are the same, bit for bit", "sha256 %s, %s" % (m[1], m[2]))
        self.check(m[1] == self.build_info["host_stage2_sha256"], "and the same as built on the host",
                   self.build_info["host_stage2_sha256"])
        binaries = {}
        for path, digest in ((STAGE2, m[1]), (STAGE3, m[2])):
            blob = binaries.get(digest)
            if blob is None:
                out, _ = vm.run("base64 " + path, T_HEAVY)
                try:
                    blob = base64.b64decode("".join(out.split()), validate=True)
                except binascii.Error:
                    blob = b""
                binaries[digest] = blob
            why = "not what the guest's sha256sum says" if sha256(blob) != digest else elf_problem(blob)
            self.check(why is None, "%s is a static x86-64 ELF without PT_INTERP" % path, why or "%d bytes" % len(blob))
        blob = binaries[m[1]]
        there = pieces_in_image(self.pristine, {"stage2": blob})["stage2"]
        self.check(len(there) > 20 and len(there) - there.count(0) < len(there) // 4,
                   "it was compiled here, not brought along", "%d of its %d blocks were in the fresh image" % (
                       len(there) - there.count(0), len(there)))

        # A program no compiler has seen, half of it chosen after boot, built and run in parallel.
        salt = late.randrange(1 << 31)
        vm.run("mkdir /data/project; cp /verify/project/* /data/project/; echo '#define SALT %du' > /data/project/salt.h" % salt)
        samples = []
        started = time.monotonic()
        out, status = vm.run("sh /verify/make.sh %s" % STAGE3, T_HEAVY, vm.sampler(samples, 0.01))
        took = time.monotonic() - started
        if not self.check((out, status) == ("", 0), "four %s compile four files at once, then link" % STAGE3,
                          "%.1f s, %d bytes of C" % (took, sum(map(len, self.project.files.values())))
                          if not out else out[-600:]):
            raise Failure("the project cannot be built")
        # Three programs per CPU: they take each other's place, and their floating-point registers.
        cases = [(late.randrange(1 << 32), late.randrange(300, 900)) for _ in range(3 * CPUS)]
        out, _ = vm.run("sh /verify/programs.sh " + " ".join("%d %d" % c for c in cases), T_HEAVY)
        want = [self.project.expected(salt, x, n) for x, n in cases]
        self.same(out, "".join("%sstatus %d\n" % w for w in want), "output and checksums of %d runs at once" % len(cases))

        # Not only the guest says so: the bytes are in the image, twice.
        vm.run("sync", T_HEAVY)
        there = pieces_in_image(self.image, {"stage2": blob})["stage2"]
        few = sum(c < 2 for c in there)
        self.check(few <= len(there) // 10, "both files are in the image on the host",
                   "%d of %d blocks found at least twice" % (len(there) - few, len(there)))

        # And the big one: more compilers than CPUs compile the compiler, all at once.
        # On a fast host once is too short to see what the CPUs do.
        many, builds = 2 * CPUS, 0
        numbers = " ".join(str(i) for i in range(1, many + 1))
        while builds == 0 or (len(samples) < 200 and builds < 20):
            out, status = vm.run("for i in %s; do sh /verify/build.sh %s /tmp/tcc_p$i & done; wait; sha256sum %s" % (
                numbers, STAGE3, " ".join("/tmp/tcc_p%d" % i for i in range(1, many + 1))), T_HEAVY,
                vm.sampler(samples, 0.01))
            builds += 1
            good = "".join("%s  /tmp/tcc_p%d\n" % (m[1], i) for i in range(1, many + 1))
            if out != good or builds == 1:
                if not self.same(out, good, "%d %s compile tcc at once, all to the same bits" % (many, STAGE3)):
                    break
            vm.run("rm /tmp/tcc_p*")
        self.all_cpus(samples, "during %d parallel builds" % (builds + 1))
        self.check(*self.busy_cpus(samples, 3))
        self.files_intact("after the builds")

        self.switch_off()
        self.boot()
        vm = self.vm
        out, _ = vm.run("sha256sum %s %s" % (STAGE2, STAGE3))
        self.same(out, "%s  %s\n%s  %s\n" % (m[1], STAGE2, m[1], STAGE3), "stage 2 and 3 after a cold boot")
        x, n = late.randrange(1 << 32), late.randrange(300, 900)
        out, _ = vm.run("sh /verify/programs.sh %d %d" % (x, n), T_HEAVY)
        self.same(out, "%sstatus %d\n" % self.project.expected(salt, x, n), "the program after a cold boot")
        self.switch_off()


# --------------------------------------------------------------------------


def main():
    ap = argparse.ArgumentParser(description="Black-box verifier for Ondol v2 (G6..G9, and G1..G5 again).")
    ap.add_argument("--mkimage", default=os.path.join(HERE, "mkimage"), help="image builder (default: ./mkimage)")
    ap.add_argument("--seed", help="repeat the run with this seed (never prints PASS)")
    ap.add_argument("--gates", help="comma-separated subset of %s (never prints PASS)" % ",".join(Verifier.GATES))
    ap.add_argument("--workdir", help="where logs and images go (default: a new directory in ./verify-out)")
    ap.add_argument("--keep", action="store_true", help="keep disk images even after a good run")
    ap.add_argument("--timeout-scale", type=float, default=1.0, metavar="X", help="multiply all time limits")
    args = ap.parse_args()

    gates = list(Verifier.GATES)
    if args.gates:
        gates = args.gates.upper().split(",")
        if set(gates) - set(Verifier.GATES):
            ap.error("unknown gate in %s" % args.gates)
    seed = args.seed or secrets.token_hex(8)
    partial = bool(args.seed or args.gates)
    workdir = os.path.abspath(args.workdir or os.path.join(
        HERE, "verify-out", time.strftime("v2-%Y%m%d-%H%M%S-") + secrets.token_hex(2)))
    os.makedirs(workdir, exist_ok=False)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))

    started = time.monotonic()
    log("verify_os_v2.py  %s" % time.strftime("%Y-%m-%d %H:%M:%S %z"))
    log("seed %s%s" % (seed, " (given)" if args.seed else ""))
    log("logs %s" % workdir)
    try:
        qemu = subprocess.run(["qemu-system-x86_64", "--version"], stdout=subprocess.PIPE).stdout
        log("%s; -smp %d -accel %s" % (qemu.decode().split("\n")[0], CPUS, accelerator()))
        old, new = check_locks()
        for name, digest in sorted(old.items()) + sorted(kv for kv in new.items() if kv[0].count("/") < 2):
            log("locked %s  %s" % (digest, name))
        log("locked %d more files of tcc and its sysroot" % sum(n.count("/") >= 2 for n in new))
        results = Verifier(seed, os.path.abspath(args.mkimage), workdir, args.timeout_scale).run(gates)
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

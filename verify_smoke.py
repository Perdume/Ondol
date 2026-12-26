#!/usr/bin/env python3
"""verify_smoke.py: half a minute that tells whether a change has broken something important.

    python3 verify_smoke.py [--mkimage PATH] [--only NAME,...]

For work between two official runs, and never a verdict: the locked verifiers alone say PASS or FAIL.  One boot:
    current    a little of everything the milestone at hand is about
    leaks      the same twice, and the second time leaves no memory, socket or process behind
    reclaim    pages went to the swap disk, and not one call to the heap was made on the way
    update     another machine: a disk with two slots, an update, and its data (tests/v4/update.py twice)
    scaling    system calls of four processes at once against one (G6 of v2, at least 1.5 times)
    product    the launcher in a folder of its own (./mkdist --linux): a program, a snapshot, and a picture in quarantine
"""
import argparse
import hashlib
import os
import re
import secrets
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import verify_os_v2 as v2  # noqa: E402
import verify_os_v3 as v3  # noqa: E402
import verify_os_v4 as v4  # noqa: E402

SWAP_MIB = 64
PY = ("import json, sqlite3, threading, hashlib; d = sqlite3.connect(':memory:'); d.execute('create table t(x)'); "
      "d.executemany('insert into t values(?)', [(i,) for i in range(1000)]); "
      "t = [threading.Thread(target=hashlib.sha256, args=(b'x' * 100000,)) for _ in range(8)]; "
      "[x.start() for x in t]; [x.join() for x in t]; print(json.dumps(d.execute('select sum(x) from t').fetchone()))")
GIT = ("rm -rf /tmp/r; git init -q -b main /tmp/r 2> /dev/null && cd /tmp/r && git config user.name a && git config user.email a@b && echo 1 > f && git add f && "
       "git commit -q -m 1 && git checkout -q -b b && echo 2 > g && git add g && git commit -q -m 2 && git checkout -q main && "
       "git merge -q --no-ff -m m b && git fsck --full 2>&1 | grep -v notice; git log --oneline | wc -l; cd /data; rm -rf /tmp/r")
SUM = hashlib.sha256(b"".join(bytes([i % 251]) * 4096 for i in range(4096))).hexdigest()[:8]
# Twice as much as its group may have in memory, read again after it has been away.
SWAPPED = ("mkdir /sys/fs/cgroup/s; echo 16M > /sys/fs/cgroup/s/memory.max; sh -c 'echo $$ > /sys/fs/cgroup/s/cgroup.procs; exec python3 -c \"$1\"' - \""
           "import hashlib; b = [bytes([i % 251]) * 4096 for i in range(8192)]; "
           "print(hashlib.sha256(b''.join(b[:4096])).hexdigest()[:8], sum(x[9] == i % 251 for i, x in enumerate(b)))\"; "
           "grep '^oom_kill ' /sys/fs/cgroup/s/memory.events; rmdir /sys/fs/cgroup/s")
JAILED = ("mkdir -p /tmp/c/u /tmp/c/w /tmp/c/m; unshare -m -u -n -p -f sh -c 'hostname jail; mount -t overlay o -o lowerdir=/etc,upperdir=/tmp/c/u,workdir=/tmp/c/w /tmp/c/m; "
          "rm /tmp/c/m/group; echo x > /tmp/c/m/new; mount -t proc proc /proc; set -- /proc/[0-9]*; echo $$ $(hostname) $* $(ls -A /tmp/c/u)'; "
          "hostname | grep -c jail; ls /etc/group; rm -r /tmp/c")


class Machine(v4.Machine):
    """The machine of v3 with a disk to swap to."""

    def __init__(self, image, workdir, name, scale, net):
        self.memory, self.disks = v3.MEMORY, (os.path.join(workdir, "swap.img"),)
        with open(self.disks[0], "wb") as f:
            f.truncate(SWAP_MIB << 20)
        super(v4.Machine, self).__init__(image, workdir, name, scale, net)


class Smoke(v3.Verifier):
    def current(self):
        # All at the same time: it takes half as long, and four CPUs have something to share.
        vm = self.vm
        for n, job in enumerate(("python3 -c \"%s\"" % PY, GIT, "ondol-store list; echo $?; ls -1A /store | cat", SWAPPED, JAILED), 1):
            vm.run("{ (%s) > /tmp/%d 2>&1 & }" % (job, n))
        self.net.ask(cmd="attack", rates={"syn": v3.SYN_RATE, "fragment": v3.FRAGMENT_RATE}, port=6379)
        r = self.peer("churn", "--seed", secrets.randbelow(1 << 30), "--count", 32, timeout=60)
        a = self.net.ask(cmd="attack", rates={})["attack"]
        self.check(not r["errors"] and not r["wrong"] and r["turned_away"] <= 1, "32 clients of redis-server during a SYN flood",
                   "%.0f SYNs/s, %d pieces, slowest connection %.1f s %s" % (a.get("syn", 0) / max(1, a.get("seconds", 1)), a["fragments"], r["connect"], r["errors"][:2]))
        for n, (name, want) in enumerate((("python3: json, sqlite3, threads, hashlib", "[499500]\n"), ("git: commit, branch, merge, fsck", "3\n"),
                                          ("ondol-store is there, and /store is empty", "0\n"),
                                          ("a cgroup with half the memory that it needs", "%s 8192\noom_kill 0\n" % SUM),
                                          ("namespaces and an overlay", "1 jail /proc/1 group new\n0\n/etc/group\n")), 1):
            out, _ = vm.run("wait; cat /tmp/%d; rm /tmp/%d" % (n, n))
            self.same(out, want, name)

    def used(self):
        """Memory in use that no cache would give back, processes, and sockets that are not over."""
        kb = self.meter()
        sockets, _ = self.netstat()
        out, _ = self.vm.run("n=0; for p in /proc/[0-9]*/cmdline; do read -r x < $p; [ -n \"$x\" ] && n=$((n+1)); done 2> /dev/null; echo $n")
        return kb["MemTotal"] - kb["MemAvailable"], int(out), sum(s[2] not in ("06", "0A", "03") for s in sockets)

    def settled(self, first):
        for _ in range(10):
            now = self.used()
            if now[1:] == first[1:]:
                break
            time.sleep(0.3)
        return now

    def leaks(self):
        first = self.used()
        self.current()
        now = self.settled(first)
        if now[0] - first[0] >= 8 * v3.MIB:     # what a cache took, it takes once; a leak grows again
            first = now
            self.current()
            now = self.settled(first)
        self.check(now[0] - first[0] < 8 * v3.MIB and now[1:] == first[1:], "nothing is left behind",
                   "%+.1f MiB, processes %d and %d, sockets %d and %d" % ((now[0] - first[0]) / v3.MIB, first[1], now[1], first[2], now[2]))

    def reclaim(self):
        r, out = v4.Verifier.reclaim(self), self.vm.run("grep pswp /proc/vmstat")[0]
        went = int(out.split()[out.split().index("pswpout") + 1])
        self.check(went > 4096 and r["entered"] > 0 and r["allocs"] == 0, "no allocation during reclaim", "%d calls, %d pages swapped out in %d turns" % (
            r["allocs"], went, r["entered"]))

    def update(self):
        out, _ = self.updating.communicate()
        self.check(self.updating.returncode == 0, "an update, and its data", "; ".join(line.strip() for line in out.splitlines() if "FAIL" in line))

    def scaling(self):
        def seconds(processes, count):
            _, _, wall, host = self.vm.stopwatch("sh /verify/scale.sh %d 1 %d" % (processes, count))
            return max(wall - sum(waited for _, waited in host) / processes, 0.01)
        count = int(20000 * 0.4 / seconds(1, 20000)) + 1
        best = max(v2.CPUS * seconds(1, count) / seconds(v2.CPUS, count) for _ in range(3))
        self.check(best >= v2.MIN_SCALING, "system calls of four processes at once", "%.2f times one CPU (at least %.1f)" % (best, v2.MIN_SCALING))


    def product(self):
        root = os.path.join(self.workdir, "product")
        built = subprocess.run([os.path.join(HERE, "mkdist"), "--linux"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if not self.check(built.returncode == 0, "mkdist --linux", built.stdout[-300:] if built.returncode else ""):
            return
        for name in ("ondol", "kernel", "data/base.img"):
            to = os.path.join(root, name)
            os.makedirs(os.path.dirname(to), exist_ok=True)
            subprocess.run(["cp", "-a", "--sparse=always", os.path.join(HERE, "dist/ondol-linux", name), to], check=True)

        def ondol(*args):
            r = subprocess.run([os.path.join(root, "ondol"), *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
            return "%d %s" % (r.returncode, r.stdout.decode(errors="replace").strip())
        chunk = lambda kind, data: struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        with open(root + "/in.png", "wb") as f:
            lines = b"".join(b"\0" + bytes((x * 3 & 255, y * 5 & 255, 77)[c] for x in range(64) for c in range(3)) for y in range(48))
            f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">2I5B", 64, 48, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(lines)) + chunk(b"IEND", b""))
        try:
            got = [ondol("run", "--", "sh", "-c", "echo one > /root/f; uname -s"), ondol("snap", "a"), ondol("run", "--", "sh", "-c", "echo two > /root/f"),
                   ondol("rewind", "a"), ondol("run", "--", "cat", "/root/f")]
            self.same("\n".join(got) + "\n", "0 Linux\n0 \n0 \n0 \n0 one\n", "a program, a snapshot and the way back")
        finally:
            ondol("down")
        said = ondol("quarantine", root + "/in.png", "--out", root + "/out.png")
        with open(root + "/out.png", "rb") if os.path.exists(root + "/out.png") else open(os.devnull, "rb") as f:
            copy = f.read()
        self.check(said[:1] == "0" and copy[:8] == b"\x89PNG\r\n\x1a\n" and copy[16:24] == struct.pack(">2I", 64, 48), "a picture through the quarantine", said)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mkimage", default=os.path.join(HERE, "mkimage"))
    p.add_argument("--only", help="comma-separated: current, leaks, reclaim, scaling, update, product")
    args = p.parse_args()
    parts = args.only.split(",") if args.only else ["current", "leaks", "reclaim", "update", "scaling", "product"]
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    work = tempfile.mkdtemp(prefix="ondol-smoke-")
    s = Smoke(secrets.token_hex(4), os.path.abspath(args.mkimage), work, 1)
    s.blobs["/verify/scale.sh"] = v2.SCALE_SH.encode()
    s.gate = "smoke"
    v3.Machine = Machine
    try:
        s.build()
        started = time.monotonic()          # building the kernel does not count
        s.gate = "smoke"
        shutil.copy(s.pristine, s.image)
        s.installed = False
        s.net = v3.Net(secrets.randbelow(1 << 30), work + "/wire.jsonl")
        s.boot()
        if "update" in parts:           # it mostly waits
            s.updating = subprocess.Popen([sys.executable, os.path.join(HERE, "tests/v4/update.py"), "twice"], stdout=subprocess.PIPE,
                                          stderr=subprocess.STDOUT, text=True)
        s.vm.run("(redis-server --port 6379 --bind 0.0.0.0 --protected-mode no --save '' > /dev/null 2>&1 &); "
                 "until redis-cli ping > /dev/null 2>&1; do sleep 0.2; done")
        s.vm.run("mkswap /dev/vdb > /dev/null; swapon /dev/vdb; mkdir -p /sys/fs/cgroup; mount -t cgroup2 cgroup2 /sys/fs/cgroup; "
                 "echo +memory > /sys/fs/cgroup/cgroup.subtree_control")
        if "leaks" in parts and "current" in parts:
            s.current()
            s.randomized()
            parts.remove("current")
        for part in parts:
            getattr(s, part)()
    except v3.Failure as e:
        s.failed["smoke"].append(str(e))
        print("  FAIL ", e)
    finally:
        s.drop_machine()
        shutil.rmtree(work, ignore_errors=True)
    bad = s.failed["smoke"] + s.failed["image"]
    print("SMOKE %s in %.0f s" % ("OK" if not bad else "FAIL: " + "; ".join(bad), time.monotonic() - started))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

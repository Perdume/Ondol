#!/usr/bin/env python3
"""verify_smoke.py: half a minute that tells whether a change has broken something important.

    python3 verify_smoke.py [--mkimage PATH] [--only NAME,...]

For work between two official runs, and never a verdict: the locked verifiers alone say PASS or FAIL.  One boot:
    current    a little of everything the milestone at hand is about
    leaks      the same twice, and the second time leaves no memory, socket or process behind
    reclaim    nothing was allocated on the way of memory reclaim (from v4 on, when the kernel counts it)
    scaling    system calls of four processes at once against one (G6 of v2, at least 1.5 times)
"""
import argparse
import os
import re
import secrets
import shutil
import signal
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import verify_os_v2 as v2  # noqa: E402
import verify_os_v3 as v3  # noqa: E402

RECLAIM = "/sys/kernel/debug/ondol/reclaim_allocations"
PY = ("import json, sqlite3, threading, hashlib; d = sqlite3.connect(':memory:'); d.execute('create table t(x)'); "
      "d.executemany('insert into t values(?)', [(i,) for i in range(1000)]); "
      "t = [threading.Thread(target=hashlib.sha256, args=(b'x' * 100000,)) for _ in range(8)]; "
      "[x.start() for x in t]; [x.join() for x in t]; print(json.dumps(d.execute('select sum(x) from t').fetchone()))")
GIT = ("rm -rf /tmp/r; git init -q -b main /tmp/r 2> /dev/null && cd /tmp/r && git config user.name a && git config user.email a@b && echo 1 > f && git add f && "
       "git commit -q -m 1 && git checkout -q -b b && echo 2 > g && git add g && git commit -q -m 2 && git checkout -q main && "
       "git merge -q --no-ff -m m b && git fsck --full 2>&1 | grep -v notice; git log --oneline | wc -l; cd /data; rm -rf /tmp/r")


class Smoke(v3.Verifier):
    def current(self):
        # All at the same time: it takes half as long, and four CPUs have something to share.
        vm = self.vm
        for n, job in enumerate(("python3 -c \"%s\"" % PY, GIT, "ondol-store list; echo $?; ls -1A /store | cat"), 1):
            vm.run("{ (%s) > /tmp/%d 2>&1 & }" % (job, n))
        self.net.ask(cmd="attack", rates={"syn": v3.SYN_RATE, "fragment": v3.FRAGMENT_RATE}, port=6379)
        r = self.peer("churn", "--seed", secrets.randbelow(1 << 30), "--count", 32, timeout=60)
        a = self.net.ask(cmd="attack", rates={})["attack"]
        self.check(not r["errors"] and not r["wrong"] and r["turned_away"] <= 1, "32 clients of redis-server during a SYN flood",
                   "%.0f SYNs/s, %d pieces, slowest connection %.1f s %s" % (a.get("syn", 0) / max(1, a.get("seconds", 1)), a["fragments"], r["connect"], r["errors"][:2]))
        for n, (name, want) in enumerate((("python3: json, sqlite3, threads, hashlib", "[499500]\n"), ("git: commit, branch, merge, fsck", "3\n"),
                                          ("ondol-store is there, and /store is empty", "0\n")), 1):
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
        out, status = self.vm.run("cat %s 2> /dev/null" % RECLAIM)
        if status:
            v3.log("  --    reclaim: this kernel does not count allocations during reclaim (v4 will)")
        else:
            self.same(out, "0\n", "no allocation during reclaim")

    def scaling(self):
        def seconds(processes, count):
            _, _, wall, host = self.vm.stopwatch("sh /verify/scale.sh %d 1 %d" % (processes, count))
            return max(wall - sum(waited for _, waited in host) / processes, 0.01)
        count = int(20000 * 0.4 / seconds(1, 20000)) + 1
        best = max(v2.CPUS * seconds(1, count) / seconds(v2.CPUS, count) for _ in range(3))
        self.check(best >= v2.MIN_SCALING, "system calls of four processes at once", "%.2f times one CPU (at least %.1f)" % (best, v2.MIN_SCALING))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mkimage", default=os.path.join(HERE, "mkimage"))
    p.add_argument("--only", help="comma-separated: current, leaks, reclaim, scaling")
    args = p.parse_args()
    parts = args.only.split(",") if args.only else ["current", "leaks", "reclaim", "scaling"]
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    work = tempfile.mkdtemp(prefix="ondol-smoke-")
    s = Smoke(secrets.token_hex(4), os.path.abspath(args.mkimage), work, 1)
    s.blobs["/verify/scale.sh"] = v2.SCALE_SH.encode()
    s.gate = "smoke"
    try:
        s.build()
        started = time.monotonic()          # building the kernel does not count
        s.gate = "smoke"
        shutil.copy(s.pristine, s.image)
        s.installed = False
        s.net = v3.Net(secrets.randbelow(1 << 30), work + "/wire.jsonl")
        s.boot()
        s.vm.run("(redis-server --port 6379 --bind 0.0.0.0 --protected-mode no --save '' > /dev/null 2>&1 &); "
                 "until redis-cli ping > /dev/null 2>&1; do sleep 0.2; done")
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

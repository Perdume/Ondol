"""The list of cases: C programs, shell scripts, SQL, terminal scenarios, random programs."""
import glob
import os
import re
import subprocess
import sys

import tty_cases

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fuzz"))
import gen  # noqa: E402


class Case:
    """`live` cases have no stored answer: this machine's own Linux gives it on the spot."""

    def __init__(self, name, command, timeout=60, driver=None, live=False):
        self.name, self.command, self.timeout, self.driver, self.live = name, command, timeout, driver, live


def collect(here, targets, seed, seeds, scripts):
    build = os.path.join(here, "build")
    files = {"/bin/" + n: os.path.join(targets, n) for n in ("busybox", "sqlite3", "faulttest")}
    files["/t/box"] = os.path.join(here, "sh", "box")
    programs = sorted(os.listdir(build))
    for prog in programs:
        files["/bin/" + prog] = os.path.join(build, prog)
    out = []

    names = subprocess.run([os.path.join(build, "abitest"), "--list"], stdout=subprocess.PIPE, check=True).stdout
    for name in names.decode().split():
        out.append(Case("abi/" + name, "abitest " + name))
    for prog in programs:
        if prog.startswith("vfs_"):
            out.append(Case("vfs/" + prog[4:], prog))
    if "mmabi" in programs:
        out.append(Case("mm/abi", "mmabi /tmp"))

    for kind in ("sh", "sql"):
        for path in sorted(glob.glob(os.path.join(here, kind, "*.sh"))):
            name = os.path.basename(path)[:-3]
            dest = "/t/%s/%s.sh" % (kind, name)
            files[dest] = path
            m = re.search(r"^# timeout (\d+)$", open(path, encoding="utf-8").read(400), re.M)
            out.append(Case("%s/%s" % (kind, name), "/bin/busybox sh /t/box " + dest, int(m.group(1)) if m else 90))

    for name, command, driver in tty_cases.CASES:
        out.append(Case("tty/" + name, command, 60, driver))

    for s in range(seed, seed + seeds):
        out.append(Case("fuzz/fs-%d" % s, "sh -c 'rm -rf /tmp/fz; mkdir /tmp/fz; cd /tmp/fz; fsfuzz %d 1200; cd /; rm -rf /tmp/fz'" % s, 120, live=True))
        out.append(Case("fuzz/proc-%d" % s, "procfuzz %d 500" % s, 120, live=True))
        out.append(Case("fuzz/io-%d" % s, "sh -c 'rm -rf /tmp/io; mkdir /tmp/io; cd /tmp/io; iofuzz %d 3000; cd /; rm -rf /tmp/io'" % s, 120, live=True))
        out.append(Case("fuzz/tty-%d" % s, "ttyfuzz %d 25" % s, 60, tty_cases.typist(gen.keys(s, 25)), live=True))
        if "mmfuzz" in programs:
            out.append(Case("fuzz/mm-%d" % s, "mmfuzz /tmp %d 4000" % s, 120, live=True))
        for kind, make in (("sh", gen.shell), ("sql", gen.sql)):
            path = os.path.join(scripts, "%s-%d.sh" % (kind, s))
            with open(path, "w") as f:
                f.write(make(s))
            dest = "/t/fuzz/%s-%d.sh" % (kind, s)
            files[dest] = path
            out.append(Case("fuzz/%s-%d" % (kind, s), "/bin/busybox sh /t/box " + dest, 240, live=True))
        # All of them at once, each in a folder of its own: the same answers, whatever the interleaving.
        jobs = ["fsfuzz %d 800" % (s + 1000), "fsfuzz %d 800" % (s + 2000),
                "sh /t/fuzz/sh-%d.sh" % s, "sh /t/fuzz/sql-%d.sh" % s]
        if "mmfuzz" in programs:
            jobs.append("mmfuzz . %d 2000" % (s + 1000))
        path = os.path.join(scripts, "mix-%d.sh" % s)
        with open(path, "w") as f:
            f.write("rm -rf /tmp/mix; mkdir /tmp/mix; cd /tmp/mix; umask 022\n")
            for i, job in enumerate(jobs):
                f.write("mkdir %d; (cd %d; exec %s) > out%d 2>&1 </dev/null &\n" % (i, i, job, i))
            f.write("wait\nfor i in %s; do echo \"== $i\"; cat out$i; done; cd /; rm -rf /tmp/mix\n" % " ".join(str(i) for i in range(len(jobs))))
        dest = "/t/fuzz/mix-%d.sh" % s
        files[dest] = path
        out.append(Case("fuzz/mix-%d" % s, "/bin/busybox sh " + dest, 300, live=True))
    return out, files

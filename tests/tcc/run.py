#!/usr/bin/env python3
"""Lets tcc build itself inside Ondol (or, with --target native, in a chroot on this Linux).

python3 run.py [--target ondol|native] [--smp N] [--mem MIB] [--boots N] [--base IMG] [--jobs N]
               [--programs N] [--seed S]

Stage 2 and stage 3 must have the hash build.json promises. After that several compilers run at once,
each building the whole of tcc again, and every result must be the same bytes.

--programs N adds N random C programs from csmith (apt: csmith libcsmith-dev). The guest compiles,
links and runs them, --jobs at a time; every object file, program and output must be the same bytes as
from stage 3 on this Linux.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(TOP, "tests", "abi"))
sys.path.insert(0, os.path.join(TOP, "targets_v2", "build"))
from hostroot import HostRoot  # noqa: E402
from target import Native, Qemu, scratch  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--target", choices=("ondol", "native"), default="ondol")
ap.add_argument("--smp", type=int, default=4)
ap.add_argument("--mem", type=int, default=512)
ap.add_argument("--boots", type=int, default=1, help="repeat on a fresh disk")
ap.add_argument("--jobs", type=int, default=4, help="compilers at once in the last step")
ap.add_argument("--programs", type=int, default=0)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--base", help="reuse this image instead of building one")
ap.add_argument("--mkimage", default=os.path.join(TOP, "mkimage"))
ap.add_argument("--timeout", type=float, default=600)
ap.add_argument("--work", default=None)
a = ap.parse_args()

TCC = os.path.join(TOP, "targets_v2", "tcc")
build = json.load(open(os.path.join(TCC, "build.json")))
files = {guest: os.path.join(TCC, src) for guest, src in build["guest_files"].items()}
files |= {"/bin/" + n: os.path.join(TOP, "targets", n) for n in ("busybox", "sqlite3")}
want = build["host_stage2_sha256"]
work = a.work or scratch()
os.makedirs(work, exist_ok=True)
FUZZ = "/usr/src/random"


def worker(n):
    """The shell script one of the --jobs workers runs: every program whose number is n modulo --jobs."""
    return """cd %s; cc=/tmp/tcc_stage3; mkdir -p /tmp/r; i=%d
while [ -f $i.c ]; do o=/tmp/r/$i
$cc -w -Iinclude -c $i.c -o $o.o && $cc -static -o $o.exe $o.o && $o.exe > $o.out; echo "status $?" >> $o.out
i=$((i+%d)); done
""" % (FUZZ, n, a.jobs)


def random_programs():
    """Adds the programs to `files`; returns {guest path: sha256} as this Linux makes them."""
    top, count, seed = os.path.join(work, "random"), 0, a.seed
    os.makedirs(top, exist_ok=True)
    include = "/usr/include/csmith"
    for name in (n for n in os.listdir(include) if n.endswith(".h")):
        files["%s/include/%s" % (FUZZ, name)] = os.path.join(include, name)
    for n in range(a.jobs):
        with open("%s/worker%d.sh" % (top, n), "w") as f:
            f.write(worker(n))
        files["%s/worker%d.sh" % (FUZZ, n)] = "%s/worker%d.sh" % (top, n)
    host = HostRoot(os.path.join(work, "host"))
    host.stage("stage2", "/bin/tcc", "/tmp/tcc_stage3", check=True)
    os.makedirs(host.root + "/tmp/r")
    expect = {}
    os.makedirs(host.root + FUZZ, exist_ok=True)
    subprocess.run(["cp", "-r", include, host.root + FUZZ + "/include"], check=True)
    sha = lambda data: hashlib.sha256(data).hexdigest()
    while count < a.programs:
        code = subprocess.run(["csmith", "--seed", str(seed), "--max-funcs", "6"] + ["--float"] * (seed % 2),
                              cwd=top, stdout=subprocess.PIPE, check=True).stdout
        seed += 1
        path = "%s/%d.c" % (host.root + FUZZ, count)
        with open(path, "wb") as f:
            f.write(code)
        out = "/tmp/r/%d" % count
        host.run(["/tmp/tcc_stage3", "-w", "-Iinclude", "-c", "%d.c" % count, "-o", out + ".o"], cwd=FUZZ, check=True)
        host.run(["/tmp/tcc_stage3", "-static", "-o", out + ".exe", out + ".o"], cwd=FUZZ, check=True)
        try:  # some programs never end
            done = host.run([out + ".exe"], timeout=0.5, stdout=subprocess.PIPE)
        except subprocess.TimeoutExpired:
            continue
        for end in (".o", ".exe"):
            expect[out + end] = sha(open(host.root + out + end, "rb").read())
        expect[out + ".out"] = sha(done.stdout + b"status %d\n" % done.returncode)
        files["%s/%d.c" % (FUZZ, count)] = "%s/%d.c" % (top, count)
        with open("%s/%d.c" % (top, count), "wb") as f:
            f.write(code)
        count += 1
    return expect


expect = random_programs() if a.programs else {}


def command(stage, cc, out):
    return " ".join(x.replace("{CC}", cc).replace("{OUT}", out) for x in build[stage])


def step(vm, what, line, expect=None):
    # One word per command for Target.run, so hand the line to a shell.
    start = time.monotonic()
    text, code = vm.run("sh -c '%s'" % line, a.timeout)
    text = re.sub(rb"\r", b"", text).decode(errors="replace").strip()
    good = code == 0 and (expect is None or expect(text))
    print("%s %-28s %6.1fs%s" % ("ok " if good else "BAD", what, time.monotonic() - start,
                                 "" if good else "  %s\n%s" % (code, text[-3000:])), flush=True)
    return good


def check_random(text):
    got = {"/tmp/r/" + name: h for h, name in re.findall(r"^([0-9a-f]{64})  \./(\S+)$", text, re.M)}
    wrong = sorted(n for n in expect.keys() | got.keys() if expect.get(n) != got.get(n))
    if wrong:
        print("    differ:", " ".join(wrong[:20]))
    return not wrong


def machine(vm):
    vm.start()
    cd = "cd %s && " % build["cwd"]
    same = lambda n: lambda text: re.findall(r"^([0-9a-f]{64})  ", text, re.M) == [want] * n
    ok = step(vm, "stage2", cd + command("stage2", "/bin/tcc", "/tmp/tcc_stage2"))
    ok = ok and step(vm, "stage3", cd + command("stage3", "/tmp/tcc_stage2", "/tmp/tcc_stage3"))
    ok = ok and step(vm, "sha256", "sha256sum /tmp/tcc_stage2 /tmp/tcc_stage3", same(2))
    many = " ".join("%s & " % command("stage3", "/tmp/tcc_stage3", "/tmp/j%d" % i) for i in range(a.jobs))
    ok = ok and step(vm, "%d at once" % a.jobs, cd + "{ " + many + "wait; }")
    ok = ok and step(vm, "sha256", "sha256sum " + " ".join("/tmp/j%d" % i for i in range(a.jobs)), same(a.jobs))
    if expect:
        ok = ok and step(vm, "%d random programs" % a.programs,
                         "".join("sh %s/worker%d.sh & " % (FUZZ, n) for n in range(a.jobs)) + "wait")
        ok = ok and step(vm, "sha256", "cd /tmp/r && find . -type f | xargs sha256sum", check_random)
    vm.stop()
    return ok


good = True
for n in range(a.boots):
    if a.target == "native":
        vm = Native(files, os.path.join(work, "native"), 1)
    else:
        vm = Qemu(files, os.path.join(work, "vm"), 1, a.mkimage, size=512, base=a.base, extra="-smp %d -m %dM" % (a.smp, a.mem))
    good = machine(vm) and good
print("%s, logs in %s" % ("all good" if good else "BAD", work))
sys.exit(not good)

#!/usr/bin/env python3
"""Runs the stress cases on Ondol: python3 run.py [-j N] [--smp 4 --mem 512M] [--seconds S] [--seed N] [--rounds N] [CASE ...]

Unlike tests/abi there is no Linux to compare with: which process dies when memory runs out may
differ. A case is good if it says so itself, the kernel is still there, and the shell answers.
"""
import argparse
import os
import queue
import re
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(TOP, "tests", "abi"))
from target import Dead, Qemu, Timeout, add_machine_options, machine_options, scratch  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("cases", nargs="*")
ap.add_argument("-j", type=int, default=3)
ap.add_argument("--seconds", type=float, default=5)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--rounds", type=int, default=1, help="repeat with other seeds")
ap.add_argument("--timeout", type=float, default=240)
ap.add_argument("--work", default=None)
add_machine_options(ap)
a = ap.parse_args()

work = a.work or scratch()
os.makedirs(work, exist_ok=True)
binary = os.path.join(work, "stress")
subprocess.run(["musl-gcc", "-static", "-O1", "-Wall", "-Wextra", "-Wno-unused-result", "-Wno-implicit-fallthrough",
                "-Wno-sign-compare", "-o", binary, os.path.join(HERE, "stress.c"), "-lpthread"], check=True)
files = {"/bin/" + n: os.path.join(TOP, "targets", n) for n in ("busybox", "sqlite3")}
files["/bin/stress"] = binary
base = os.path.join(work, "base.img")
Qemu.build(os.path.join(TOP, "mkimage"), base, 256, files)

jobs = queue.Queue()
for r in range(a.rounds):
    for c in a.cases or subprocess.run([binary], stdout=subprocess.PIPE).stdout.decode().split():
        jobs.put((c, a.seed + r))
bad, lock = [], threading.Lock()


def machine(i):
    vm = Qemu(files, os.path.join(work, "vm%d" % i), 1, None, base=base, extra=" ".join(machine_options(a)))
    try:
        vm.start()
        while run_one(vm):
            pass
    except (Dead, Timeout) as e:
        with lock:
            bad.append("boot")
            print("BAD boot: %r, see %s" % (e, vm.work), flush=True)
    vm.stop()


def run_one(vm):
    try:
        case, seed = jobs.get_nowait()
    except queue.Empty:
        return False
    text, code = vm.run("stress %s %g %d" % (case, a.seconds, seed), a.timeout)
    text = re.sub(rb"\r", b"", text).decode(errors="replace")
    good = code == 0 and re.search(r"^ok " + case, text, re.M)
    with lock:
        if not good:
            bad.append(case)
        print("%s %s seed %d%s" % ("ok " if good else "BAD", case, seed, "" if good else ": " + str(code)))
        print("".join("      %s\n" % line for line in text.strip().split("\n")[-(4 if good else 40):]), end="", flush=True)
    if not good and isinstance(code, int):
        vm.restart()
    return True


threads = [threading.Thread(target=machine, args=(i,)) for i in range(a.j)]
for t in threads:
    t.start()
for t in threads:
    t.join()
if not jobs.empty():
    bad.append("%d not run" % jobs.qsize())
print("%s, logs in %s" % ("all good" if not bad else "BAD: " + " ".join(bad), work))
sys.exit(bool(bad))

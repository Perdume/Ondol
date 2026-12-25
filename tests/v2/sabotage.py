#!/usr/bin/env python3
"""Broken systems must fail: run verify_os_v2.py against sabotaged reference Linuxes.

    python3 tests/v2/sabotage.py [-j JOBS] [--logs DIR] [NAME...]

Each case is a real boot of refs/linux/mkimage with one thing broken.  The run must end
with FAIL, the gate that is supposed to catch the defect must say so in the expected
words, and the gates run before it must pass, so we know that it is this defect.
"""
import argparse
import concurrent.futures
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CASES = {
    # sabotage: (gates to run, gate that must fail, what the failing check says)
    "onecpu": ("G6", "G6", "all four CPUs run user code"),
    "noshootdown": ("G6", "G6", r"after mprotect\(PROT_NONE\) no CPU reads"),
    "noack": ("G6", "G6", r"after mprotect\(PROT_NONE\) no CPU reads"),
    "nofutexwake": ("G6", "G6", "C: four threads on four CPUs"),
    "nomprotect": ("G6", "G6", r"after mprotect\(PROT_NONE\) no CPU reads"),
    "bigkernellock": ("G6", "G6", "system calls of four processes run in parallel, 4096 bytes"),
    "leakmem": ("G6", "G6", "no memory leak"),
    "leakproc": ("G6", "G6", "no PID leak"),
    "leakfd": ("G6", "G6", "no FD leak"),
    "segvpanic": ("G6", "G6", "the kernel died"),
    "privmap": ("G7", "G7", "round trips through MAP_SHARED"),
    "nolock": ("G7", "G7", "byte-range locks"),
    "lockleak": ("G7", "G7", "byte-range locks"),
    "ramroot": ("G7", "G7", "G7"),
    "nofsync": ("G8", "G8", "no acknowledged commit|the guest had flushed"),
    "lazydir": ("G8", "G8", "no acknowledged commit"),
    "nobarrier": ("G8", "G8", "no acknowledged commit|the guest had flushed"),
    "noflush": ("G8", "G8", "the guest had flushed(: 0 flushes| 0 times)"),
    "flipstage3": ("G9", "G9", "stage 2 and stage 3 are the same"),
    "flipoutput": ("G9", "G9", "output and checksums"),
    "tmpfs": ("G9", "G9", "both files are in the image"),
    "flipbyte": ("G9", "image", "original bytes"),
    "flipscript": ("G9", "image", "original bytes"),
}
# These are caught by tlbtest or shmtest and then may hang (the machine, or sqlite3 in a
# WAL index that nobody locks): no need to wait for half an hour.
HANGS = {"noshootdown": 0.15, "nolock": 0.15}


def run(name, logs):
    gates, failing, phrase = CASES[name]
    with tempfile.TemporaryDirectory(prefix="ondol-sab-") as work:
        env = {**os.environ, "ONDOL_REF_SABOTAGE": name}
        if name in ("bigkernellock", "noshootdown", "noack", "lockleak", "nofutexwake"):
            os.mkdir(work + "/bin")
            os.symlink(os.path.join(HERE, "tests/v2/broken-qemu"), work + "/bin/qemu-system-x86_64")
            env["PATH"] = work + "/bin:" + env["PATH"]
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, "verify_os_v2.py"), "--workdir", work + "/out", "--gates", gates,
             "--mkimage", os.path.join(HERE, "refs/linux/mkimage"), "--timeout-scale", str(HANGS.get(name, 1))],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    text = r.stdout.decode()
    with open(os.path.join(logs, name + ".log"), "w") as f:
        f.write(text)
    verdict = dict(re.findall(r"^(\w+) (PASS|FAIL)  \(", text, re.M))
    problems = []
    if r.returncode != 1 or text.rstrip().split("\n")[-1] != "FAIL":
        problems.append("exit status %d, last line %r" % (r.returncode, text.rstrip().split("\n")[-1]))
    for g in ["image"] + gates.split(","):
        if g == failing:
            break
        if verdict.get(g) != "PASS":
            problems.append("%s did not pass" % g)
    if verdict.get(failing) != "FAIL" or not re.search(r"^  FAIL  .*(%s)" % phrase, text, re.M):
        problems.append("%s did not fail with %r" % (failing, phrase))
    return name, problems, re.findall(r"^  FAIL  (.{0,150})", text, re.M)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-j", type=int, default=2)
    ap.add_argument("--logs", default=tempfile.gettempdir())
    ap.add_argument("names", nargs="*", default=list(CASES))
    args = ap.parse_args()
    os.makedirs(args.logs, exist_ok=True)
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(args.j) as pool:
        for name, problems, fails in pool.map(lambda n: run(n, args.logs), args.names):
            bad += bool(problems)
            print("%-13s %s" % (name, "NOT CAUGHT: " + "; ".join(problems) if problems else "caught"))
            for f in fails[:8]:
                print("              - " + f)
            sys.stdout.flush()
    print("FAIL" if bad else "all %d defects caught" % len(args.names))
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())

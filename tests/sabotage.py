#!/usr/bin/env python3
"""Broken systems must fail: run verify_os.py against sabotaged reference Linuxes.

    python3 tests/sabotage.py [-j JOBS] [NAME...]

Each case is a real boot of refs/linux/mkimage with one thing broken.  The run must
end with FAIL, and the gate that is supposed to catch the defect must be among the
failed ones.  Gates before it must still pass, so we know it is this defect.
"""
import argparse
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = {
    # sabotage: (gates that must pass, gate that must fail, what the failing check says)
    "ramroot": ("G1 G2", "G3", "committed rows are in the image file"),
    "nofsync": ("G1 G2 G4", "G5", "no acknowledged commit is lost"),
    "lazydir": ("G1 G2 G3 G4", "G5", "no acknowledged commit is lost"),
    "segvpanic": ("", "G1", "the kernel died"),
    "nopreempt": ("", "G1", "ten commands finish"),
    "leakmem": ("G1", "G2", "no memory leak"),
    "leakproc": ("G1", "G2", "no PID leak"),
    "leakfd": ("G1", "G2", "no FD leak"),
    "flipbyte": ("", "image", "original bytes"),
    "flipscript": ("", "image", "original bytes"),
}


def run(name, logs):
    with tempfile.TemporaryDirectory(prefix="ondol-sab-") as work:
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, "verify_os.py"), "--workdir", work + "/out",
             "--mkimage", os.path.join(HERE, "refs/linux/mkimage")],
            env={**os.environ, "ONDOL_REF_SABOTAGE": name}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    text = r.stdout.decode()
    with open(os.path.join(logs, name + ".log"), "w") as f:
        f.write(text)
    passing, failing, phrase = CASES[name]
    verdict = dict(re.findall(r"^(\w+) (PASS|FAIL)  \(", text, re.M))
    problems = []
    if r.returncode != 1 or text.rstrip().split("\n")[-1] != "FAIL":
        problems.append("exit status %d, last line %r" % (r.returncode, text.rstrip().split("\n")[-1]))
    problems += ["%s did not pass" % g for g in passing.split() if verdict.get(g) != "PASS"]
    if verdict.get(failing) != "FAIL" or not re.search(r"^  FAIL  .*" + re.escape(phrase), text, re.M):
        problems.append("%s did not fail with %r" % (failing, phrase))
    return name, problems, re.findall(r"^  FAIL  (.{0,110})", text, re.M)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-j", type=int, default=3)
    ap.add_argument("--logs", default=tempfile.gettempdir())
    ap.add_argument("names", nargs="*", default=list(CASES))
    args = ap.parse_args()
    if not shutil.which("qemu-system-x86_64"):
        sys.exit("needs qemu-system-x86_64")
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(args.j) as pool:
        for name, problems, fails in pool.map(lambda n: run(n, args.logs), args.names):
            bad += bool(problems)
            print("%-10s %s" % (name, "NOT CAUGHT: " + "; ".join(problems) if problems else "caught"))
            for f in fails[:6]:
                print("           - " + f)
            sys.stdout.flush()
    print("FAIL" if bad else "all %d defects caught" % len(args.names))
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())

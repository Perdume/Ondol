#!/usr/bin/env python3
"""Runs the multi-CPU stress programs of this folder in Ondol.

    python3 tests/smp/run.py [--smp 4] [--time 10] [--seed N] [--rounds N] [-j N] [--kernel ELF] [--native] [test ...]
"""
import argparse
import concurrent.futures
import os
import random
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tests", "abi"))
import target  # noqa: E402

FILES = ["map", "cut", "count", "append", "lock", "kill", "name", "fd", "press"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--smp", type=int, default=4)
    ap.add_argument("--thread", default="multi")
    ap.add_argument("--mem", default="512M")
    ap.add_argument("--time", type=int, default=10, help="seconds for each test")
    ap.add_argument("--seed", type=lambda s: int(s, 0), default=random.SystemRandom().getrandbits(32))
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("-j", type=int, default=1, help="machines side by side. Their CPUs stop in the middle of things, "
                    "which finds more than a quiet host does")
    ap.add_argument("--kernel", help="boot this kernel ELF instead of building one")
    ap.add_argument("--extra", default="", help="more QEMU options")
    ap.add_argument("--native", action="store_true")
    ap.add_argument("tests", nargs="*", default=FILES)
    args = ap.parse_args()

    work = tempfile.mkdtemp(prefix="smp-")
    prog = os.path.join(work, "filestress")
    subprocess.run(["musl-gcc", "-static", "-O2", "-Wall", "-Wextra", "-Wno-unused-result", "-o", prog,
                    os.path.join(HERE, "filestress.c"), "-lpthread"], check=True)
    files = {"/bin/busybox": os.path.join(ROOT, "targets", "busybox"), "/bin/filestress": prog}
    base = os.path.join(work, "base.img")
    if not args.native:
        cmd = [os.path.join(ROOT, "mkimage")] + (["--kernel", args.kernel] if args.kernel else [])
        subprocess.run(cmd + [base, "256"] + [f"{d}={s}" for d, s in files.items()], check=True, capture_output=True)

    def machine(k):
        """Runs all tests in one machine and says whether they went well."""
        here = os.path.join(work, f"machine{k}")
        os.mkdir(here)
        if args.native:
            t = target.Native(files, here, 1)
        else:
            t = target.Qemu(files, here, 1, None, base=base,
                            extra=f"-smp {args.smp} -accel tcg,thread={args.thread} -m {args.mem} {args.extra}")
        t.start()
        fine = True
        for i in range(k, k + args.rounds * args.j, args.j):
            for name in args.tests or FILES:
                began = time.monotonic()
                cmd = f"filestress -t {args.time} -s {args.seed + i} -d /tmp {name}"
                out, code = t.run(cmd, 120 + 10 * args.time * args.j)
                text = out.decode(errors="replace").replace("\r", "").strip()
                line = next((x for x in text.split("\n") if re.match(r"filestress \w+:", x)), text[-600:])
                good = code == 0
                fine &= good
                print(f"{'ok  ' if good else 'FAIL'} {time.monotonic() - began:5.1f}s seed {args.seed + i:#x} {line}"
                      + ("" if good else f" (exit {code})"), flush=True)
        t.stop()
        return fine

    with concurrent.futures.ThreadPoolExecutor(args.j) as pool:
        fine = all(list(pool.map(machine, range(args.j))))
    print("logs:", work)
    sys.exit(not fine)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Tries to bring the kernel down from user mode: boots `fuzz.c` under QEMU, one machine per job.

    tests/kernel/fuzz.py [-j JOBS] [--smp 4 --mem 512M] [--seeds N] [--first SEED] [--kernel ELF] [NAME ...]

Jobs: `attack:N` runs one attack from the list in fuzz.c; `calls:SEED` 100 programs that make 300
random system calls each; `elf:SEED` 400 damaged executables; `frames:SEED` 600 random signal
frames. Without names: all attacks and N seeds of each of the others, starting with SEED.

A job is good if the machine is still well at its end, says so, and switches itself off. If the
kernel dies, its stack is printed with names.
"""
import argparse
import concurrent.futures
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ONDOL = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ONDOL, "tests", "abi"))
from target import add_machine_options, machine_options  # noqa: E402

TARGETS = os.path.join(ONDOL, "targets")
KERNEL = os.path.join(ONDOL, "target", "x86_64-unknown-none", "release", "ondol-kernel")
ARGS = {"attack": "attacks %d 1000", "calls": "calls %d 100 300", "elf": "elf %d 400 /bin/faulttest", "frames": "frames %d 600"}


def attacks():
    with open(os.path.join(HERE, "fuzz.c")) as f:
        table = re.search(r"\} attacks\[\] = \{(.*?)\n\};", f.read(), re.S)[1]
    return re.findall(r'\{"([^"]+)"', table)


def mkimage(*args):
    r = subprocess.run([os.path.join(ONDOL, "mkimage"), *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if r.returncode:
        sys.exit("mkimage failed:\n" + r.stdout)


def symbolise(kernel, text):
    """Names for the addresses of a panic. They are return addresses, so look one byte earlier."""
    out = []
    for a in re.findall(r"^  0x([0-9a-f]+)$", text, re.M):
        r = subprocess.run(["addr2line", "-Cfpe", kernel, "%x" % (int(a, 16) - 1)], stdout=subprocess.PIPE, text=True)
        out.append("    " + r.stdout.strip())
    return "\n".join(out)


def run(job, work, kernel, fuzz, options, timeout):
    kind, n = job.split(":")
    base = tempfile.mktemp(prefix=kind + n + "-", dir=work)
    with open(base + ".tab", "w") as f:
        f.write("::sysinit:/bin/fuzz " + ARGS[kind] % int(n) + "\n")
    mkimage("--kernel", kernel, base + ".img", "64", "/bin/busybox=" + os.path.join(TARGETS, "busybox"),
            "/bin/faulttest=" + os.path.join(TARGETS, "faulttest"), "/bin/fuzz=" + fuzz, "/etc/inittab=" + base + ".tab")
    started = time.monotonic()
    p = subprocess.Popen(["qemu-system-x86_64", "-machine", "pc", "-cpu", "max", *options, "-display", "none",
                          "-serial", "file:" + base + ".serial", "-monitor", "none", "-no-reboot", "-nic", "none",
                          "-drive", "file=%s.img,if=virtio,format=raw" % base, "-debugcon", "file:" + base + ".dbg",
                          "-d", "cpu_reset", "-D", base + ".log"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def text(ext):
        try:
            with open(base + ext, "rb") as f:
                return f.read().decode("latin-1").replace("\r\n", "\n")
        except FileNotFoundError:
            return ""

    # The debug console has only the kernel's own words, whatever programs print.
    trouble = None
    try:
        while p.poll() is None and not trouble:
            time.sleep(0.2)
            if "KERNEL PANIC" in text(".dbg"):
                time.sleep(0.5)     # for the rest of it
                said = text(".dbg")
                said = said[said.index("KERNEL PANIC"):]
                trouble = said.split("\n")[0] + "\n" + symbolise(kernel, said)
            elif time.monotonic() - started > timeout:
                trouble = "no end after %d s" % timeout
    finally:
        p.kill()
        p.wait()
    said = re.findall(r"^fuzz: .*", text(".serial"), re.M)
    sick = [s for s in said if "not well" in s]
    if not trouble:
        if "Triple fault" in text(".log"):
            trouble = "triple fault"
        elif sick or "fuzz: ok" not in said:
            trouble = "no good end"
    os.unlink(base + ".img")
    if trouble:
        trouble += "".join("\n    " + s for s in sick + said[-3:]) + "\n    logs: %s.*" % base
    return trouble, time.monotonic() - started


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-j", type=int, default=3)
    ap.add_argument("--seeds", type=int, default=6)
    ap.add_argument("--first", type=int, default=1)
    ap.add_argument("--kernel", help="use this ELF instead of building one")
    ap.add_argument("--timeout", type=float, default=120, metavar="SECONDS", help="for one job")
    add_machine_options(ap)
    ap.add_argument("jobs", nargs="*", metavar="NAME")
    a = ap.parse_args()
    names = attacks()
    seeds = range(a.first, a.first + a.seeds)
    jobs = a.jobs or ["attack:%d" % i for i in range(len(names))] + ["%s:%d" % (k, s) for k in ("calls", "elf", "frames") for s in seeds]
    work = tempfile.mkdtemp(prefix="ondol-fuzz-")
    fuzz = os.path.join(work, "fuzz")
    subprocess.run(["musl-gcc", "-static", "-O1", "-Wall", "-Wno-unused-result", "-Wno-unused-value", "-o", fuzz,
                    os.path.join(HERE, "fuzz.c")], check=True)
    if not a.kernel:
        mkimage("--no-fs", os.path.join(work, "none.img"), "64")
    bad = []
    with concurrent.futures.ThreadPoolExecutor(a.j) as pool:
        running = {pool.submit(run, j, work, a.kernel or KERNEL, fuzz, machine_options(a), a.timeout): j for j in jobs}
        for f in concurrent.futures.as_completed(running):
            job = running[f]
            kind, n = job.split(":")
            trouble, seconds = f.result()
            name = job + (" (%s)" % names[int(n)] if kind == "attack" else "")
            print("%s %-32s %5.1f s%s" % ("FAIL" if trouble else "ok  ", name, seconds, "  " + trouble if trouble else ""), flush=True)
            if trouble:
                bad.append(job)
    print("%d of %d passed" % (len(jobs) - len(bad), len(jobs)))
    if bad:
        print("again: %s --smp %d --mem %s %s" % (os.path.relpath(__file__), a.smp, a.mem, " ".join(bad)))
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())

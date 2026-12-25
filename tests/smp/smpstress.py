#!/usr/bin/env python3
"""Runs the multi-processor stress cases: python3 smpstress.py [--native] [--smp N] [--seconds S] [--rounds N] [CASE ...]

--shake moves all threads from CPU to CPU meanwhile, and --nmi N sends N interrupts per second that
cannot be masked, wherever the CPUs are.
--native runs them on this machine's Linux, in namespaces of their own. A case that fails there is
wrong itself. A case is good if it says so, the kernel is still there, and nothing leaked.
"""
import argparse
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(TOP, "tests", "abi"))
from target import Native, Qemu, scratch  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("cases", nargs="*", help="names or their beginnings, like tlb or futex-")
ap.add_argument("--native", action="store_true")
ap.add_argument("--smp", type=int, default=4)
ap.add_argument("--mem", type=int, default=512, help="MiB")
ap.add_argument("--seconds", type=float, default=3)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--rounds", type=int, default=1, help="repeat with other seeds")
ap.add_argument("--timeout", type=float, default=180)
ap.add_argument("--stop", action="store_true", help="stop at the first failure")
ap.add_argument("--mkimage", default=os.path.join(TOP, "mkimage"))
ap.add_argument("--shake", action="store_true")
ap.add_argument("--nmi", type=int, default=0, metavar="N")
ap.add_argument("--extra", default="", help="more QEMU options")
ap.add_argument("--kernel", help="boot this kernel ELF instead of building one")
ap.add_argument("--work", default=None)
a = ap.parse_args()

work = a.work or scratch()
os.makedirs(work, exist_ok=True)
files, program = {"/bin/busybox": os.path.join(TOP, "targets", "busybox")}, {}
for prog in "smpstress", "roamstress":
    binary = files["/bin/" + prog] = os.path.join(work, prog)
    subprocess.run(["musl-gcc", "-static", "-O1", "-Wall", "-Wextra", "-o", binary, os.path.join(HERE, prog + ".c"), "-lpthread"], check=True)
    program.update((n, prog) for n in subprocess.run([binary], stdout=subprocess.PIPE, check=True).stdout.decode().split())
cases = [n for n in program if not a.cases or any(n.startswith(c) for c in a.cases)]
if a.native:
    vm = Native(files, os.path.join(work, "native"), 1)
else:
    files["/bin/sqlite3"] = os.path.join(TOP, "targets", "sqlite3")
    base = os.path.join(work, "base.img")
    done = subprocess.run([a.mkimage] + (["--kernel", a.kernel] if a.kernel else []) + [base, "256"] + ["%s=%s" % kv for kv in files.items()],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if done.returncode:
        sys.exit("mkimage failed:\n" + done.stdout.decode(errors="replace")[-4000:])
    vm = Qemu(files, os.path.join(work, "vm"), 1, None, base=base, extra="-smp %d -m %d %s" % (a.smp, a.mem, a.extra))

booted = threading.Event()


def prepare():
    """What runs besides the cases. Has to be done again after every boot."""
    booted.set()    # the BIOS and the loader do not survive an NMI
    if a.shake:
        vm.run("sh -c 'smpstress shake > /dev/null 2>&1 &'", 20)


def disturb():
    """Sends NMIs to all CPUs of whichever machine is running."""
    while booted.wait():
        try:
            with socket.socket(socket.AF_UNIX) as s:
                s.connect(qmp)
                f = s.makefile("rw")
                f.readline()
                for n in range(1 << 62):
                    if not booted.is_set():
                        break
                    f.write(json.dumps({"execute": "inject-nmi" if n else "qmp_capabilities"}) + "\n")
                    f.flush()
                    while "return" not in (line := f.readline()):
                        if not line:
                            raise OSError
                    time.sleep(1 / a.nmi)
        except OSError:
            time.sleep(0.1)


if a.shake:
    cases = [c for c in cases if not c.startswith("move-")]     # they move themselves
if a.nmi:
    qmp = os.path.join(work, "qmp")
    vm.extra += " -qmp unix:%s,server=on,wait=off" % qmp
    threading.Thread(target=disturb, daemon=True).start()
vm.start()
prepare()
bad = []
for r in range(a.rounds):
    for case in cases:
        at = time.monotonic()
        # Elsewhere on this machine others use memory too, so only Ondol is asked for leaks.
        text, code = vm.run("%s/bin/%s %s %g %d" % ("/bin/busybox env NOLEAK=1 " if a.native else "", program[case], case, a.seconds, a.seed + r), a.timeout)
        text = text.replace(b"\r", b"").decode(errors="replace").strip()
        good = code == 0 and re.search(r"^ok " + case, text, re.M)
        what = re.sub(r"\s*\nok .*", "", text) if good else str(code)
        print("%s %-15s seed %d  %5.1fs  %s" % ("ok " if good else "BAD", case, a.seed + r, time.monotonic() - at, what), flush=True)
        if not good:
            bad.append(case)
            print("".join("      %s\n" % line for line in text.split("\n")[-40:]), end="", flush=True)
            if a.stop:
                break
            if isinstance(code, int):
                booted.clear()
                vm.restart()
                prepare()
    if bad and a.stop:
        break
vm.stop()
print("%s, logs in %s" % ("all good" if not bad else "BAD: " + " ".join(bad), work))
sys.exit(bool(bad))

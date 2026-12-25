#!/usr/bin/env python3
"""Tests of the kernel's own machinery: boots `kernel/src/selftest.rs` under QEMU.

    tests/kernel/run.py [-j JOBS] [--smp 4 --mem 512M] [--kernel ELF] [NAME ...]    all cases, or those whose name contains NAME

Cases: `all` runs every test in one boot and expects the machine to switch itself off; `crash:HOW`
makes the kernel die in one way and checks its last words (`HOW@CPU` on another CPU); `nmi` disturbs programs and the kernel
with NMIs; `busy host` boots many machines at once and checks that their clocks are right.
"""
import argparse
import concurrent.futures
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

ONDOL = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TARGET = os.path.join(ONDOL, "target", "selftest")
sys.path.insert(0, os.path.join(ONDOL, "tests", "abi"))
from target import add_machine_options, machine_options  # noqa: E402

CRASHES = {
    "panic": "on purpose at ",
    # The stack is gone, so the page fault cannot be delivered and the double fault has its own.
    "overflow": "double fault ",
    "big-frame": "double fault ",
    "bad-stack": "double fault ",
    "hole": "general protection fault (err 0x0",
    "null": "page fault (err 0x0, cr2 0x0)",
    "invalid": "invalid opcode ",
    "divide": "divide error ",
    "breakpoint": "breakpoint ",
    "debug": "debug ",
    # Error code: 1 present, 2 write, 16 instruction.
    # The kernel is somewhere else after every start, so these addresses are looked at below.
    "write-text": "page fault (err 0x3, cr2 0x",
    "write-rodata": "page fault (err 0x3, cr2 0x",
    "run-data": "page fault (err 0x11, cr2 0xffff8000",
    "read-user": "page fault (err 0x1, cr2 0x400000)",
    "run-user": "page fault (err 0x11, cr2 0x400000)",
    "memory": "memory allocation of 1000 bytes failed",
    "cell-twice": "KCell lent twice",
    "sleep-with-cell": "sleeping while a KCell is lent",
    "lock-twice": "SleepMutex locked twice by one task",
    "once-early": "used before it was initialised",
    "frame-twice": "freed twice",
    "bad-return": "general protection fault (err 0x7774",
}


# Those that differ when the CPU that dies is not the one that booted.
ELSEWHERE = ["panic", "overflow", "bad-stack", "null", "bad-return", "cell-twice", "sleep-with-cell"]

NMI = r"NMI without a reason at 0x([0-9a-f]+)\n"


class Failure(Exception):
    pass


def check(ok, what):
    if not ok:
        raise Failure(what)


def build(work):
    env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET")}
    subprocess.run(["cargo", "build", "--release", "--offline", "--quiet", "-p", "ondol-kernel",
                    "--target", "x86_64-unknown-none", "--features", "selftest"],
                   cwd=ONDOL, env=dict(env, CARGO_TARGET_DIR=TARGET), check=True)
    return os.path.join(TARGET, "x86_64-unknown-none", "release", "ondol-kernel")


class Machine:
    """One QEMU with the verifier's options, running the part of the selftest called `what`."""
    options = []

    def __init__(self, work, image, what="", direct=None):
        self.base = tempfile.mktemp(prefix="run-", dir=work)
        argv = ["qemu-system-x86_64", "-machine", "pc", "-cpu", "max", *self.options,
                "-nographic", "-serial", "file:" + self.base + ".serial", "-monitor", "none", "-no-reboot", "-nic", "none",
                "-drive", "file=%s,if=none,id=hd0,format=raw,snapshot=on" % image,
                "-device", "virtio-blk-pci,drive=hd0" + (",bootindex=0" if direct is None else ""),
                "-d", "cpu_reset,guest_errors", "-D", self.base + ".log",
                "-qmp", "unix:%s.qmp,server=on,wait=off" % self.base,
                "-debugcon", "file:" + self.base + ".dbg", "-global", "isa-debugcon.iobase=0xe9"]
        if direct is not None:      # without boot sector and stage2; this is the command line
            argv += ["-kernel", self.kernel, "-append", direct]
        if what:
            argv += ["-fw_cfg", "name=opt/ondol/selftest,string=" + what]
        self.p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.p.kill()
        self.p.wait()

    def text(self, ext=".serial"):
        try:
            with open(self.base + ext, "rb") as f:
                return f.read().decode("latin-1").replace("\r\n", "\n")
        except FileNotFoundError:
            return ""

    def moved_by(self):
        """How far the kernel is from where it was linked, once it has said so."""
        m = re.search(r", moved by 0x([0-9a-f]+), stack:", self.text())
        return int(m[1], 16) if m else 0

    def last_words(self):
        """What follows KERNEL PANIC, once the whole line is there."""
        m = re.search(r"KERNEL PANIC: (.*)\n", self.text())
        return m and m[1]

    def wait(self, timeout, poll=lambda: None):
        """Until the machine switches itself off. A panic or a timeout is a failure."""
        end = time.monotonic() + timeout
        while self.p.poll() is None:
            check(not self.last_words(), "KERNEL PANIC: %s" % self.last_words())
            check(time.monotonic() < end, "no end after %d s:\n%s" % (timeout, self.text()[-300:]))
            poll()
            time.sleep(0.05)
        check(self.p.returncode == 0, "QEMU exit status %d" % self.p.returncode)
        check("Triple fault" not in self.text(".log"), "triple fault")
        # An NMI may report itself in the middle of another line.
        text = re.sub(NMI, "", self.text())
        check(text.endswith("selftest: all ok\n"), "no good end:\n" + text[-300:])


def run_all(work, image):
    with Machine(work, image) as m:
        m.wait(90)
        return "%d tests" % len(re.findall(r"^selftest: .*: ok in", m.text(), re.M))


def section(kernel, name):
    """Where a section of the kernel lies: its first address and the one after its last."""
    text = subprocess.run(["readelf", "-SW", kernel], check=True, capture_output=True, text=True).stdout
    m = re.search(r"\s%s\s+\S+\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)\s" % re.escape(name), text)
    check(m, "the kernel has no section " + name)
    return int(m[1], 16), int(m[1], 16) + int(m[2], 16)


def run_crash(how):
    def run(work, image):
        words = CRASHES[how.split("@")[0]]
        with Machine(work, image, "crash:" + how) as m:
            end = time.monotonic() + 30
            while m.p.poll() is None and not (m.last_words() and m.moved_by()) and time.monotonic() < end:
                time.sleep(0.05)
            check(m.last_words(), "no panic: " + m.text()[-300:])
            check(m.last_words().startswith(words) or words in m.last_words(), "died of: " + m.last_words())
            check(m.moved_by(), "the kernel is where it was linked")
            if how in ("write-rodata", "write-text"):
                name = "." + how.split("-")[1]
                start, end = section(Machine.kernel, name)
                at = int(re.search(r"cr2 0x([0-9a-f]+)", m.last_words())[1], 16) - m.moved_by()
                check(start <= at < end, "%#x is not in %s, %#x to %#x" % (at, name, start, end))
            time.sleep(0.4)     # it must stay stopped, not reset
            check(m.p.poll() is None, "did not stay halted")
            check(m.text().count("KERNEL PANIC") == 1, "panicked while panicking")
            check("Triple fault" not in m.text(".log"), "triple fault")
    return run


def run_nmi(work, image):
    with Machine(work, image, "user") as m:
        sock = socket.socket(socket.AF_UNIX)
        sock.settimeout(10)
        for _ in range(100):
            try:
                sock.connect(m.base + ".qmp")
                break
            except OSError:
                time.sleep(0.05)
        qmp = sock.makefile("rw")
        qmp.readline()

        def command(name):
            qmp.write(json.dumps({"execute": name}) + "\n")
            qmp.flush()
            while "return" not in (answer := json.loads(qmp.readline())):
                check("error" not in answer, str(answer))
        command("qmp_capabilities")

        def disturb():
            if "TSC" in m.text() and "all ok" not in m.text():
                for _ in range(20):
                    try:
                        command("inject-nmi")
                    except (OSError, ValueError):
                        return      # the machine is off
        m.wait(90, disturb)
        seen = [int(rip, 16) for rip in re.findall(NMI, m.text())]
        user = sum(rip < 1 << 47 for rip in seen)
        check(len(seen) >= 50 and user >= 5, "only %d NMIs arrived, %d of them in user mode" % (len(seen), user))
        return "%d NMIs, %d of them in user mode" % (len(seen), user)


def run_direct(work, image):
    """Started as an ELF file by QEMU: the same tests, and a command line that it must not accept."""
    with Machine(work, image, direct="something=else  quiet") as m:
        m.wait(90)
        tests = len(re.findall(r"^selftest: .*: ok in", m.text(), re.M))
    for line, words in (("init=sh", "the command line has a bad value for init"), ("x" * 2049, "the command line is too long")):
        with Machine(work, image, direct=line) as m:
            end = time.monotonic() + 30
            while not m.last_words() and time.monotonic() < end:
                time.sleep(0.05)
            check((m.last_words() or "").startswith(words), "%s... died of: %s" % (line[:20], m.last_words()))
    return "%d tests" % tests


def run_places(work, image):
    """The kernel is somewhere else after every start, with and without a random number generator."""
    seen = []
    for i in range(12):
        # `busy host` has shown that the clocks do not mind; here half of the processors are old ones.
        options = Machine.options + (["-cpu", "qemu64"] if i % 2 else [])
        m = Machine.__new__(Machine)
        m.options = options
        m.__init__(work, image, "crash:panic", direct="" if i % 3 == 0 else None)
        with m:
            end = time.monotonic() + 30
            while not m.moved_by() and time.monotonic() < end:
                time.sleep(0.05)
            seen.append(m.moved_by())
    first, last = 0xffffffffc0000000 - 0xffffffff80200000, 0xffffffffffe00000 - 0xffffffff80200000
    check(all(first <= at < last and at % 4096 == 0 for at in seen), "in the wrong place: " + " ".join("%#x" % at for at in seen))
    # 2^18 places: two equal ones in twelve starts happen once in 4000 runs.
    check(len(set(seen)) == len(seen), "twice in the same place: " + " ".join("%#x" % at for at in seen))
    # All bits vary, apart from those within a page.
    either, both = 0, -1
    for at in seen:
        either, both = either | at - first, both & at - first
    check((either & ~both) >> 12 & 0xffff == 0xffff, "some bits are always the same: %#x, %#x" % (either, both))
    return "%d starts, from %#x to %#x" % (len(seen), min(seen), max(seen))


def run_busy(work, image):
    machines = [Machine(work, image, "clock") for _ in range(4 * os.cpu_count())]
    try:
        for m in machines:
            m.wait(60)
        mhz = [int(re.search(r"TSC (\d+) MHz", m.text())[1]) for m in machines]
    finally:
        for m in machines:
            m.__exit__()
    check(max(mhz) - min(mhz) <= max(mhz) / 500, "the clocks disagree: %s MHz" % sorted(mhz))
    return "%d machines, %d to %d MHz" % (len(mhz), min(mhz), max(mhz))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-j", type=int, default=max(1, os.cpu_count() - 1), metavar="JOBS")
    parser.add_argument("--kernel", metavar="ELF", help="a kernel built with --features selftest")
    add_machine_options(parser)
    parser.add_argument("names", nargs="*", metavar="NAME")
    args = parser.parse_args()
    Machine.options = machine_options(args)
    cases = {"all": run_all, "direct": run_direct, "places": run_places, "nmi": run_nmi, "busy host": run_busy}
    cases.update(("crash:" + how, run_crash(how)) for how in CRASHES)
    for i, how in enumerate(ELSEWHERE if args.smp > 1 else []):
        name = "%s@%d" % (how, 1 + i % (args.smp - 1))
        cases["crash:" + name] = run_crash(name)
    if args.names:
        cases = {k: v for k, v in cases.items() if any(n in k for n in args.names)}
    with tempfile.TemporaryDirectory(prefix="ondol-kernel-") as work:
        image = os.path.join(work, "kernel.img")
        kernel = Machine.kernel = os.path.abspath(args.kernel) if args.kernel else build(work)
        subprocess.run([os.path.join(ONDOL, "mkimage"), "--no-fs", "--kernel", kernel, image, "64"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        failed = 0

        def one(name):
            start = time.monotonic()
            try:
                note, ok = cases[name](work, image) or "", True
            except Failure as e:
                note, ok = str(e), False
            return name, ok, note, time.monotonic() - start

        def report(name, ok, note, seconds):
            nonlocal failed
            failed += not ok
            print("%-4s %-22s %5.1f s  %s" % ("ok" if ok else "FAIL", name, seconds, note), flush=True)

        # The busy host is busy enough by itself.
        with concurrent.futures.ThreadPoolExecutor(args.j) as pool:
            for r in pool.map(one, [n for n in cases if n != "busy host"]):
                report(*r)
        if "busy host" in cases:
            report(*one("busy host"))
    print("%d of %d passed" % (len(cases) - failed, len(cases)))
    return failed != 0


if __name__ == "__main__":
    sys.exit(main())

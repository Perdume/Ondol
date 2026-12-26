#!/usr/bin/env python3
"""The channels between host and guest (docs/CHANNELS.md), from the outside: bytes that go through a program in the guest.

    python3 tests/v5/channels.py            builds the kernel and the tools first
"""
import hashlib
import os
import random
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TARGET = os.environ.get("CARGO_TARGET_DIR", REPO + "/target")
SCRIPT = r"""
exec 3<>/dev/ondol/ch0 4<>/dev/ondol/ch2
(exec 5<>/dev/ondol/ch0) 2>/dev/null && echo WRONG: opened twice
(exec 5<>/dev/ondol/ch1) 2>/dev/null && echo WRONG: opened the channel of the kernel
cat <&3 >&3 & a=$!
cat <&4 >&4 & b=$!
echo ready
wait $a; echo first ended $?
wait $b; echo second ended $?
echo x >&3 2>/dev/null; echo write to nobody $?
poweroff -f
"""


def run(*argv):
    r = subprocess.run(argv, cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if r.returncode:
        sys.exit(r.stdout.decode())


def boot(folder, script, ports, *more):
    """QEMU with a small system whose first program is this script. Gives the process and our ends of the ports."""
    run("cargo", "build", "--release", "--offline", "-q", "-p", "ondol-tools")
    run("cargo", "build", "--release", "--offline", "-q", "-p", "ondol-kernel", "--target", "x86_64-unknown-none")
    top = folder + "/top"
    os.makedirs(top + "/bin")
    os.makedirs(top + "/mnt/host")
    subprocess.run(["cp", REPO + "/targets/busybox", top + "/bin/busybox"], check=True)
    os.chmod(top + "/bin/busybox", 0o755)
    for a in subprocess.run([top + "/bin/busybox", "--list"], stdout=subprocess.PIPE, check=True).stdout.decode().split():
        if a != "busybox":
            os.symlink("busybox", top + "/bin/" + a)
    with open(top + "/init", "w") as f:
        f.write("#!/bin/sh\nexport PATH=/bin\n" + script)
    os.chmod(top + "/init", 0o755)
    run(TARGET + "/release/ondol-mkimage", "--base", folder + "/base.img", top)
    ours, theirs, args = [], [], []
    for name in ports:
        a, b = socket.socketpair()
        os.set_inheritable(b.fileno(), True)
        ours.append(a)
        theirs.append(b)
        args += ["-chardev", "socket,id=%s,fd=%d" % (name.replace(".", "-"), b.fileno()),
                 "-device", "virtserialport,chardev=%s,name=%s" % (name.replace(".", "-"), name)]
    accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg,thread=multi"
    qemu = subprocess.Popen(
        ["qemu-system-x86_64", "-nodefaults", "-no-user-config", "-display", "none", "-no-reboot", "-machine", "pc", "-accel", accel,
         "-cpu", "max", "-smp", "4", "-m", "256M", "-serial", "stdio", "-nic", "none",
         "-drive", "if=none,id=base,format=raw,readonly=on,file=" + folder + "/base.img", "-device", "virtio-blk-pci,drive=base",
         "-device", "virtio-serial-pci,max_ports=4", *args, *more,
         "-kernel", TARGET + "/x86_64-unknown-none/release/ondol-kernel", "-append", "init=/init ondol.root=vda1"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, pass_fds=[b.fileno() for b in theirs])
    for b in theirs:
        b.close()
    return qemu, ours


class Console:
    """What the guest prints, line by line."""

    def __init__(self, qemu):
        self.lines, self.more = [], threading.Condition()
        self.qemu, self.ended = qemu, False
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for line in self.qemu.stdout:
            with self.more:
                self.lines.append(line.decode(errors="replace").rstrip())
                self.more.notify_all()
        with self.more:
            self.ended = True
            self.more.notify_all()

    def wait(self, word, seconds=30):
        with self.more:
            there = lambda: any(word in l for l in self.lines)
            if not self.more.wait_for(lambda: there() or self.ended or any("PANIC" in l for l in self.lines), seconds) or not there():
                raise SystemExit("FAIL: no %r from the guest:\n%s" % (word, "\n".join(self.lines[-40:])))


def there_and_back(s, total, seed, lazy=0.0):
    """Sends so many bytes and expects the same ones back. Returns MiB per second."""
    rnd = random.Random(seed)
    block = rnd.randbytes(1 << 20)
    s.setblocking(False)
    sent = got = 0
    out, back = hashlib.sha256(), hashlib.sha256()
    pending = b""
    began, deadline = time.monotonic(), time.monotonic() + 120
    while got < total:
        if time.monotonic() > deadline:
            raise SystemExit("FAIL: %d of %d bytes came back, %d went out" % (got, total, sent))
        if not pending and sent < total:
            at = rnd.randrange(1 << 19)
            pending = block[at:at + min(total - sent, rnd.choice((1, 17, 4096, 5000, 70000, 1 << 19)))]
        r, w, _ = select.select([s], [s] if pending else [], [], 1)
        if r:
            b = s.recv(rnd.choice((1, 100, 65536, 1 << 20)))
            if not b:
                raise SystemExit("FAIL: the guest is gone")
            back.update(b)
            got += len(b)
            if lazy:
                time.sleep(lazy)
        if w:
            n = s.send(pending)
            out.update(pending[:n])
            sent += n
            pending = pending[n:]
    if out.digest() != back.digest():
        raise SystemExit("FAIL: other bytes came back")
    return total / (1 << 20) / (time.monotonic() - began)


def main():
    with tempfile.TemporaryDirectory(prefix="ondol-channels-") as folder:
        qemu, (ch0, ch1, ch2) = boot(folder, SCRIPT, ["ondol.ch0", "ondol.ch1", "ondol.ch2"])
        try:
            c = Console(qemu)
            c.wait("ready")
            speeds = [None, None]

            def one(i, s, total, lazy=0.0):
                speeds[i] = there_and_back(s, total, i, lazy)

            for sizes, lazy in (((1, 1), 0), ((300000, 5 << 20), 0.002), ((48 << 20, 48 << 20), 0)):
                threads = [threading.Thread(target=one, args=(i, s, n, lazy * i)) for i, (s, n) in enumerate(zip((ch0, ch2), sizes))]
                speeds[:] = [None, None]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                if None in speeds:
                    raise SystemExit("\n".join(c.lines[-20:]))
            print("both channels at once: %.0f and %.0f MiB/s in each direction" % tuple(speeds))
            ch0.close()
            c.wait("first ended 0")
            there_and_back(ch2, 1 << 20, 9)     # the other one goes on
            ch2.close()
            c.wait("second ended 0")
            c.wait("write to nobody 1")
            qemu.wait(20)
            if any("WRONG" in l or "panic" in l for l in c.lines):
                raise SystemExit("FAIL:\n" + "\n".join(c.lines))
        finally:
            qemu.kill()
            qemu.wait()
    print("channels: ok")


if __name__ == "__main__":
    main()

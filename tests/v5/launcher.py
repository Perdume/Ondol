#!/usr/bin/env python3
"""What the launcher does when something around it is not as it should be: a QEMU that does not work although there
seems to be virtualization, a process in the background that is just ending, and a copy of the folder that is made
while a machine is on.

    ./mkdist --linux && python3 tests/v5/launcher.py [FOLDER]     FOLDER: another one than dist/ondol-linux

Needs root for a /dev of its own, in which /dev/kvm is there and can do nothing.
"""
import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEV = r"""
mount -t tmpfs tmpfs /dev && cd /dev || exit 99
for n in "null 1 3" "zero 1 5" "random 1 8" "urandom 1 9" "tty 5 0" "kvm 1 3"; do
    set -- $n "$@"; mknod -m 666 $1 c $2 $3; shift 3
done
ln -s /proc/self/fd fd; mkdir shm pts
exec "$@"
"""
HANGS = "#!/bin/sh\n[ \"$1\" = --version ] && echo 'QEMU emulator version 0.0' && exit\nexec sleep 1000\n"
failures = 0


def check(ok, what, more=""):
    global failures
    failures += not ok
    print("%s  %s%s" % ("ok  " if ok else "FAIL", what, "" if ok else ": %s" % (more,)), flush=True)


class Folder:
    def __init__(self, source, place):
        self.root = place
        subprocess.run(["cp", "-a", "--sparse=always", source, place], check=True)

    def __call__(self, *args, virtual=False, **environment):
        argv = [self.root + "/ondol", *args]
        if virtual:
            argv = ["unshare", "-m", "sh", "-c", DEV, "sh", *argv]
        t = time.monotonic()
        r = subprocess.run(argv, env={"PATH": "/usr/bin:/bin", **environment}, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        return r.returncode, r.stdout, r.stderr, time.monotonic() - t

    def json(self, *args, **more):
        return json.loads(self(*args, "--json", **more)[1])


def engines(o, work):
    d = o.json("doctor")
    check(d["accel"] == "builtin", "without virtualization it is the engine that is built in", d)
    check(not os.path.exists(o.root + "/state/.qemu"), "and no QEMU has been tried")
    if shutil.which("qemu-system-x86_64"):
        d = o.json("doctor", virtual=True)
        check(d["accel"] == "builtin" and "kvm" in d["why"], "a QEMU whose KVM does not work is not used, and its words are there", d)
        r = o("run", "--", "echo", "hi", virtual=True)
        check(r[:2] == (0, "hi\n") and o.json("status")["accel"] == "builtin", "a machine comes up all the same", r)
        o("down")
        r = o("run", "--", "echo", "hi", virtual=True, ONDOL_ENGINE="qemu")
        check(r[0] == 1 and "kvm" in r[2], "whoever asks for QEMU gets it, with its error", r)
        left = subprocess.run(["pgrep", "-f", o.root + "/kernel"], capture_output=True, text=True).stdout
        check(not left, "nothing stays behind", left)
    os.mkdir(work + "/bin")
    with open(work + "/bin/qemu-system-x86_64", "w") as f:
        f.write(HANGS)
    os.chmod(f.name, 0o755)
    path = work + "/bin:/usr/bin:/bin"
    d, first = o("doctor", "--json", virtual=True, PATH=path)[1::2]
    check(json.loads(d)["accel"] == "builtin" and 9 < first < 15, "a QEMU that says nothing is given up after 10 s", (d, first))
    again = o("doctor", "--json", virtual=True, PATH=path)
    check(json.loads(again[1])["accel"] == "builtin" and again[3] < 2, "and is not tried again", again)
    left = subprocess.run(["pgrep", "-f", "sleep 1000"], capture_output=True, text=True).stdout
    check(not left, "it has been killed", left)
    time.sleep(0.01)
    os.utime(f.name)
    again = o("doctor", "--json", virtual=True, PATH=path)
    check(again[3] > 9, "another QEMU in its place is tried", again)


def ending(o):
    """A command comes just when the process in the background goes."""
    check(o("up")[0] == 0, "up")
    load = [subprocess.Popen(["sh", "-c", "while :; do :; done"]) for _ in range(os.cpu_count())]
    bad = {}
    try:
        for i in range(60):
            os.kill(o.json("status")["daemon_pid"], signal.SIGKILL)
            time.sleep((0, 0.0005, 0.002, 0.005)[i % 4])
            r = o("run", "--", "echo", "hi")
            if r[:2] != (0, "hi\n"):
                bad[r[2]] = bad.get(r[2], 0) + 1
                o("up")
    finally:
        for p in load:
            p.kill()
            p.wait()
    check(not bad, "60 commands right after the process in the background was killed", bad)
    check(o("down")[0] == 0, "down")
    # The socket is gone, and the disk is not free yet.
    with open(o.root + "/data/main.img", "r+b") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        threading.Timer(1, f.close).start()
        r = o("run", "--", "echo", "hi")
    check(r[:2] == (0, "hi\n") and 1 <= r[3] < 10, "a command waits for the one that still has the disk", r)
    check(o("down")[0] == 0, "down")


def moving(o, work):
    """A copy of the folder."""
    home, there = work + "/home", work + "/there"
    os.mkdir(home)
    check(o("run", "--", "sh", "-c", "echo keep > /root/k; sync")[0] == 0, "up, with something on its disk")
    r = o("install", "--dir", there, HOME=home)
    check(r[0] == 1 and "ondol down" in r[2] and not os.path.lexists(home + "/.local/bin/ondol"), "the disk of a machine that is on is not copied", r)
    o("down")
    r = o("install", "--dir", there, HOME=home)
    check(r[0] == 0 and os.path.exists(home + "/.local/bin/ondol"), "once it is off it works, although there is half a copy", r)
    a, b = (os.stat(x + "/data/main.img") for x in (o.root, there))
    check(b.st_size == a.st_size and b.st_blocks <= a.st_blocks + 2048, "the holes of the disk are holes in the copy", (a.st_blocks, b.st_blocks))
    o.root, old = there, o.root
    r = o("run", "--", "cat", "/root/k")
    check(r[:2] == (0, "keep\n"), "the copy has the same on its disk", r)
    check(o("down")[0] == 0 and o("uninstall", HOME=home)[0] == 0, "down and uninstall")
    o.root = old


def main():
    source = sys.argv[1] if len(sys.argv) > 1 else REPO + "/dist/ondol-linux"
    work = tempfile.mkdtemp(prefix="ondol-launcher-")
    try:
        o = Folder(source, work + "/o")
        engines(o, work)
        ending(o)
        moving(o, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("%s" % ("PASS" if not failures else "FAIL  %d" % failures))
    return failures != 0


if __name__ == "__main__":
    sys.exit(main())

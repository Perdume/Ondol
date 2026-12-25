#!/usr/bin/env python3
"""Updates (docs/UPDATE.md) where they hurt: what verify_os_v4.py leaves to the word of the system, or does not try.

    tests/v4/update.py [NAME ...]       all cases, or those whose name contains NAME
"""
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BUSYBOX = os.path.join(HERE, "targets/busybox")
ESCAPES = re.compile(rb"\x1b\[[0-9;?]*[a-zA-Z]")
failures = []


def check(good, what, details=""):
    print("  %s  %s%s" % ("ok  " if good else "FAIL", what, "" if good else ": %s" % (details,)), flush=True)
    if not good:
        failures.append(what)


class Launcher:
    def __init__(self, disk, *options):
        self.p = subprocess.Popen([os.path.join(HERE, "ondol-boot"), "run", *options, disk], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, bufsize=0)
        self.out, self.err, self.events, self.at = bytearray(), "", [], 0
        for f in (self._console, self._events):
            threading.Thread(target=f, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.p.kill()
        self.p.wait()

    def _console(self):
        while b := self.p.stdout.read(65536):
            self.out += b

    def _events(self):
        for line in self.p.stderr:
            try:
                self.events.append(json.loads(line))
            except ValueError:
                self.err += line.decode()

    @staticmethod
    def until(look, what, timeout=60):
        end = time.monotonic() + timeout
        while not (found := look()):
            if time.monotonic() > end:
                raise SystemExit("FAIL: waited in vain for " + what)
            time.sleep(0.02)
        return found

    def event(self, kind, number=0):
        """The one with that number among those of its kind."""
        seen = lambda: [e for e in self.events if e["event"] == kind][number:]
        return self.until(seen, "event %s %d: %s %s" % (kind, number, self.events, self.err))[0]

    def prompt(self):
        self.until(lambda: ESCAPES.sub(b"", bytes(self.out[self.at:])).endswith(b"# "), "a prompt after %r" % bytes(self.out[-300:]))

    def type(self, line):
        self.at = len(self.out)
        self.p.stdin.write(line.encode() + b"\n")

    def run(self, line):
        """The output of a command, and its exit status as the last line."""
        self.prompt()
        self.type("echo '<''<'; %s; echo $?'>''>'" % line)
        m = self.until(lambda: re.search(rb"<<\r*\n(.*?)>>\r*\n", bytes(self.out[self.at:]), re.S), "the end of `%s` in %r" % (line, bytes(self.out[self.at:])))
        self.at += m.end()
        return m[1].replace(b"\r", b"").decode()

    def ended(self, timeout=60):
        try:
            return self.p.wait(timeout)
        except subprocess.TimeoutExpired:
            return None


class Lab:
    def __init__(self, folder):
        self.folder, self.count = folder, 0
        for name in ("right", "wrong"):
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", self[name + ".key"]], check=True)
            subprocess.run(["openssl", "pkey", "-in", self[name + ".key"], "-pubout", "-out", self[name + ".pub"]], check=True)
        self.first = self.package("4.0", 5)
        self.next = self.package("4.1", 6)

    def __getitem__(self, name):
        return os.path.join(self.folder, name)

    def package(self, version, security, files=(), key="right", tool=None, slots=16):
        self.count += 1
        args = []
        for i, (dest, text) in enumerate({"/etc/release": version + "\n", **dict(files)}.items()):
            with open(self["%d.%d" % (self.count, i)], "w") as f:
                f.write(text)
            args.append("%s=%s" % (dest, f.name))
        out = self["%d-%s.opk" % (self.count, version)]
        # The tool behind ./mkimage adds nothing by itself.
        kernel = ["--kernel", os.path.join(HERE, "target/x86_64-unknown-none/release/ondol-kernel")] if tool else []
        r = subprocess.run([tool or os.path.join(HERE, "mkimage"), "--package", out, "--key", self[key + ".key"], "--version", version, "--security-epoch",
                            str(security), *kernel, str(slots), "/bin/busybox=" + BUSYBOX, *args], capture_output=True, text=True)
        if r.returncode:
            raise SystemExit(r.stderr)
        return out

    def disk(self, package=None):
        self.count += 1
        out = self["%d.img" % self.count]
        subprocess.run([os.path.join(HERE, "mkimage"), "--device", out, "--trust", self["right.pub"], "--slot-mib", "24", "--data-mib", "48", package or self.first],
                       check=True, capture_output=True)
        return out

    def changed(self, package, name, at, new):
        out = self[name]
        shutil.copyfile(package, out)
        with open(out, "r+b") as f:
            f.seek(at)
            f.write(new)
        return out


def refusals(lab):
    """Each for the right reason."""
    size = os.path.getsize(lab.next)
    with open(lab.next, "rb") as f:
        blob = f.read()
    kernel = int.from_bytes(blob[48:56], "little")
    flip = lambda name, at: lab.changed(lab.next, name, at, bytes([blob[at] ^ 4]))
    short, long = lab.changed(lab.next, "short", 0, b""), lab.changed(lab.next, "long", size, bytes(4096))
    os.truncate(short, size - 4096)
    cases = [
        (flip("kernel", 4096 + 70_000), "its kernel is not the one that was signed"),
        (flip("system", size - 5_000_000), "its system is not the one that was signed"),
        (flip("gap", 4096 + kernel + 3), "there is something behind its kernel that was not signed"),
        (flip("version", 17), "it is not signed by the one whom this system trusts"),
        (flip("signature", 4040), "it is not signed by the one whom this system trusts"),
        (lab.changed(lab.next, "none", 4032, bytes(64)), "it is not signed by the one whom this system trusts"),
        (lab.package("4.1", 6, key="wrong"), "it is not signed by the one whom this system trusts"),
        (short, "its end is missing"),
        (long, "there is something behind its end"),
        (lab.package("3.9", 4), "its security epoch is 4, and nothing below 5 may come back"),
        (lab.package("4.1", 6, slots=32), "it does not fit in a slot"),
        (lab.disk(), "this is no package"),
    ]
    disk = lab.disk()
    with Launcher(disk, *[a for c in cases for a in ("--attach", c[0])]) as l:
        for i, (_, why) in enumerate(cases):
            got = l.run("ondol-update /dev/vd%c 2>&1" % (ord("b") + i))
            check(got == "refused: %s\n1" % why, why, repr(got))
        check(l.run("ondol-update /nothing 2>&1").endswith("No such file or directory (os error 2)\n1"), "a file that is not there")
        got = l.run("cat /dev/vd%c > /data/current/p; ondol-update /data/current/p 2>&1; rm /data/current/p" % (ord("b") + 3))
        check(got == "refused: %s\n0" % cases[3][1], "the same from a file", repr(got))


def twice(lab):
    """One installation over another, and the data that go with the last."""
    disk = lab.disk()
    other = lab.package("4.2", 6)
    make = "cd /data/current && mkdir -p a/b && echo x > a/b/f && ln a/b/f g && ln -s nowhere l && mkfifo p && chown -h 7:8 l a/b/f && chmod 4711 a/b/f && " \
           "chmod 1770 a && touch -d 2001-02-03 a/b/f a && dd if=/dev/zero of=hole bs=1 count=1 seek=9999999 2> /dev/null"
    look = "cd /data/current && find . | sort | while read -r f; do stat -c '%n %a %u %g %h %Y %F %s' $f; done; md5sum g hole; readlink l; cat /etc/release"
    with Launcher(disk, "--attach", lab.next, "--attach", other) as l:
        check(l.run(make) == "0", "files of every kind")
        check(l.run("ondol-update /dev/vdb").startswith("installed 4.1 slot B"), "4.1")
        check(l.run("ondol-update /dev/vdc").startswith("installed 4.2 slot B"), "and 4.2 over it")
        l.run("echo late > /data/current/late")
        before = l.run(look)
        l.prompt()
        l.type("reboot")                    # the long way, through init
        start = l.event("start", 1)
        check((start["slot"], start["trial"], start["data_epoch"]) == (1, True, 2), "the trial", start)
        l.event("up", 1)
        after = l.run(look)
        check(after == before.replace("4.0", "4.2") and "hole" in after and "late" in after, "the copy is like the original", "%s\n%s" % (before, after))
        check(int(l.run("du -k /data/current/hole").split()[0]) < 100, "the hole is still one")
        l.prompt()
        l.type("poweroff")
        check(l.ended() == 0, "the end", l.events)


def interrupted(lab):
    """The launcher and its machine die in the middle of an installation, then during a trial."""
    disk = lab.disk()
    slow = lab.package("4.1", 6, {"/etc/ondol/migrate": "[ ! -e before ] || exit 1; touch before; sync; sleep 5; touch after\n"})
    for wait in (0.05, 0.2, 0.35):
        with Launcher(disk, "--attach", slow) as l:
            l.prompt()
            l.type("ondol-update /dev/vdb")
            time.sleep(wait)
            pid = l.event("start")["pid"]
        l.until(lambda: not os.path.exists("/proc/%d" % pid), "the end of QEMU")
    with Launcher(disk, "--attach", slow) as l:
        start = l.event("start")
        if not start["trial"]:
            check(start["slot"] == 0, "the old system", start)
            check(l.run("ondol-update /dev/vdb").startswith("installed"), "the installation succeeds in the end")
            l.prompt()
            l.type("reboot -f")
            start = l.event("start", 1)
        check((start["trial"], start["tries_remaining"]) == (True, 2), "the first try", start)
        time.sleep(3)
    with Launcher(disk) as l:
        start = l.event("start")
        check((start["trial"], start["tries_remaining"]) == (True, 1), "the second", start)
        l.event("up")
        check(l.run("ls /data/current | cat; ls -A /data/epochs | cat") == "after\nbefore\n2\n0", "begins with data of its own", bytes(l.out[-200:]))


def broken(lab):
    """Systems that cannot work."""
    tool = os.path.join(HERE, "target/release/ondol-mkimage")
    cases = [("a health check that fails", lab.package("5", 6, {"/etc/ondol/health": "echo I am ill; exit 1\n"}), "reboot", b"I am ill"),
             ("no init: the kernel gives up", lab.package("6", 6, tool=tool), "crash", b"cannot start /sbin/ondol-init")]
    for what, package, reason, text in cases:
        disk = lab.disk(package)
        with Launcher(disk) as l:
            status = l.ended()
            check((status, [e["reason"] for e in l.events if e["event"] == "end"]) == (4, [reason] * 3), "%s, three times" % what, "%s %s" % (status, l.events))
            check(l.out.count(text) == 3, "and says so", bytes(l.out[-500:]))
        with Launcher(lab.disk(), "--attach", package) as l:
            l.run("ondol-update /dev/vdb; echo safe > /data/current/f")
            l.prompt()
            l.type("reboot -f")
            check(l.event("rollback") == {"event": "rollback", "slot": 0, "data_epoch": 1}, "%s: back to the system before" % what)
            l.event("up", 1)
            check(l.run("cat /etc/release /data/current/f") == "4.0\nsafe\n0", "which has its data")


def launcher(lab):
    """The launcher itself."""
    disk = lab.disk()
    with Launcher(disk, "--watchdog", "5") as l:
        l.event("up")
        pid = l.event("start")["pid"]
        other = Launcher(disk)
        check(other.ended() == 1 and not other.events and "in use" in other.err, "one at a time", other.err)
        time.sleep(12)
        check(len(l.events) == 2, "nobody is killed for doing nothing", l.events)
        l.run("kill -9 $(pidof ondol-watch || ps | sed -n 's/^ *\\([0-9]*\\).*{ondol-watch}.*/\\1/p')")
        check(l.event("end")["reason"] == "watchdog", "without a sign of life it is over")
        l.event("up", 1)
        check(not os.path.exists("/proc/%d" % pid), "the first machine is gone")
        pid = l.event("start", 1)["pid"]
        l.p.send_signal(signal.SIGTERM)
        check(l.ended() == 128 + signal.SIGTERM and not os.path.exists("/proc/%d" % pid), "a request to end is heard")
    for args, status in ((["run"], 2), (["run", "/nothing"], 1), (["run", lab.first], 4), ([], 2)):
        r = subprocess.run([os.path.join(HERE, "ondol-boot"), *args], capture_output=True, text=True)
        check(r.returncode == status and r.stderr, "ondol-boot %s: %s" % (" ".join(args), r.stderr.split("\n")[0]), r)


def main():
    cases = [refusals, twice, interrupted, broken, launcher]
    wanted = [c for c in cases if not sys.argv[1:] or any(n in c.__name__ for n in sys.argv[1:])]
    with tempfile.TemporaryDirectory(prefix="ondol-update-") as folder:
        lab = Lab(folder)
        for c in wanted:
            print(c.__name__, flush=True)
            c(lab)
    print("%d failed" % len(failures) if failures else "all as it should be")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())

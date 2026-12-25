"""A machine under test, reached only through its serial console.

Two kinds: a chroot on this host (quick, for writing cases) and a QEMU guest
built by a `mkimage` that follows the contract (real Linux or Ondol).
"""
import fcntl
import os
import pty
import re
import select
import shlex
import shutil
import signal
import struct
import subprocess
import tempfile
import termios
import time

ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]")
DEAD = re.compile(rb"kernel panic|panicked at|double fault|triple fault|no bootable device", re.I)


class Dead(Exception):
    """The machine is gone or its kernel gave up."""


class Timeout(Exception):
    pass


class Console:
    """Bytes in, bytes out, and everything seen so far."""

    def __init__(self, fd, log):
        self.fd, self.log, self.buf, self.pos = fd, log, bytearray(), 0
        os.set_blocking(fd, False)

    def send(self, data):
        if isinstance(data, str):
            data = data.encode()
        while data:
            select.select([], [self.fd], [], 5)
            try:
                n = os.write(self.fd, data)
            except BlockingIOError:
                continue
            except OSError as e:
                raise Dead(str(e))
            data = data[n:]

    def pump(self, wait):
        if not select.select([self.fd], [], [], wait)[0]:
            return False
        try:
            got = os.read(self.fd, 65536)
        except BlockingIOError:
            return False
        except OSError:
            raise Dead("console closed")
        if not got:
            raise Dead("console closed")
        self.log.write(got)
        self.log.flush()
        self.buf += got
        return True

    def expect(self, pattern, timeout):
        """Waits for a regex and returns the text before the match."""
        rx = re.compile(pattern if isinstance(pattern, bytes) else pattern.encode())
        end = time.monotonic() + timeout
        scan = self.pos
        while True:
            m = rx.search(self.buf, scan)
            if m:
                text = bytes(self.buf[self.pos:m.start()])
                self.pos = m.end()
                return text, m
            if DEAD.search(self.buf, max(self.pos, len(self.buf) - 4096)):
                self.drain(1.0)
                raise Dead("kernel panic")
            # A long wait must not scan the same megabytes again and again.
            scan = max(self.pos, len(self.buf) - 400)
            left = end - time.monotonic()
            if left <= 0:
                raise Timeout()
            self.pump(min(left, 1.0))

    def drain(self, quiet):
        while self.pump(quiet):
            pass

    def rest(self):
        text = bytes(self.buf[self.pos:])
        self.pos = len(self.buf)
        return text


class Target:
    def __init__(self, files, work, scale):
        self.files, self.work, self.scale = files, work, scale
        os.makedirs(work, exist_ok=True)
        self.con, self.boots, self.seq = None, 0, 0

    def start(self):
        self.boots += 1
        self.boot()
        self.prepare()

    def prepare(self):
        """Turns the first shell into one that answers with markers."""
        self.con.expect(rb"[#$] (\x1b\[6n)?$", 180 * self.scale)
        self.con.send("stty cols 500 2>/dev/null; /bin/busybox stty cols 500 rows 50; PS1=\n")
        self.con.send("export PATH=/bin:/sbin LC_ALL= HOME=/root; cd /\n")
        self.con.send('r() { n=$1; shift; echo "@@B$n@"; "$@"; echo "@@E$n@$?@"; }\n')
        self.sync(120)

    def sync(self, timeout):
        self.seq += 1
        self.con.send('echo "@""@S%d@"\n' % self.seq)
        self.con.expect(b"@@S%d@\r?\n" % self.seq, timeout * self.scale)

    def run(self, command, timeout, driver=None):
        """Runs one command; returns (output, exit code or a word)."""
        self.seq += 1
        n = self.seq
        try:
            self.con.send("r %d %s\n" % (n, command))
            self.con.expect(b"@@B%d@\r?\n" % n, 60 * self.scale)
            if driver:
                driver(self.con)
            text, m = self.con.expect(b"@@E%d@(\\d+)@\r?\n" % n, timeout * self.scale)
            return text, int(m.group(1))
        except Timeout:
            text = self.con.rest()
            self.look_inside()
            if not self.recover():
                self.restart()
            return text, "TIMEOUT"
        except Dead as e:
            text = self.con.rest()
            self.restart()
            return text, "DEAD (%s)" % e

    def look_inside(self):
        """Something took too long: keep what can be seen of the kernel."""

    def recover(self):
        try:
            for key in (b"\x03", b"\x1c", b"\x03"):
                self.con.send(key)
                time.sleep(0.3)
            self.con.send("\nstty sane 2>/dev/null; stty cols 500\n")
            self.sync(20)
            return True
        except (Timeout, Dead):
            return False

    def restart(self):
        self.stop()
        self.start()


class Native(Target):
    """A chroot in its own pid, mount and uts namespaces on this machine's Linux."""

    def boot(self):
        root = os.path.join(self.work, "root")
        shutil.rmtree(root, ignore_errors=True)
        for d in ("bin", "sbin", "dev", "proc", "tmp", "data", "root", "etc"):
            os.makedirs(os.path.join(root, d))
        for name, mode, major, minor in (
            ("null", 0o666, 1, 3), ("zero", 0o666, 1, 5), ("full", 0o666, 1, 7), ("random", 0o666, 1, 8),
            ("urandom", 0o666, 1, 9), ("tty", 0o666, 5, 0), ("console", 0o600, 5, 1),
        ):
            p = os.path.join(root, "dev", name)
            os.mknod(p, 0o020000 | mode, os.makedev(major, minor))
            os.chmod(p, mode)
        with open(os.path.join(root, "etc/passwd"), "w") as f:
            f.write("root:x:0:0:root:/root:/bin/sh\n")
        with open(os.path.join(root, "etc/group"), "w") as f:
            f.write("root:x:0:\n")
        for dest, src in self.files.items():
            p = root + dest
            os.makedirs(os.path.dirname(p), exist_ok=True)
            shutil.copyfile(src, p)
            os.chmod(p, 0o755)
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 500, 0, 0))
        inner = (
            "/bin/busybox mount -t proc proc /proc; /bin/busybox --install -s /bin; /bin/busybox hostname ondol; "
            "ulimit -c 0; ulimit -s 8192; ulimit -n 1024; trap : INT QUIT; "
            "/bin/busybox setsid -c /bin/busybox sh; while :; do /bin/busybox sleep 1; done"
        )
        self.proc = subprocess.Popen(
            ["unshare", "-m", "-p", "-u", "-i", "-f", "--kill-child", "chroot", root, "/bin/busybox", "sh", "-c", inner],
            stdin=slave, stdout=slave, stderr=slave, start_new_session=True, env={"PATH": "/bin:/usr/bin:/usr/sbin", "TERM": "linux"})
        os.close(slave)
        self.con = Console(master, open(os.path.join(self.work, "console.log"), "ab"))

    def stop(self):
        if self.con:
            self.proc.kill()
            self.proc.wait()
            os.close(self.con.fd)
            self.con = None


class Qemu(Target):
    """The contract's QEMU command line on an image from the given mkimage."""

    def __init__(self, files, work, scale, mkimage, size=256, base=None, extra=None):
        super().__init__(files, work, scale)
        self.extra = os.environ.get("ABI_QEMU_EXTRA", "") if extra is None else extra
        self.mkimage, self.size, self.base = mkimage, size, base

    @staticmethod
    def build(mkimage, out, size, files):
        args = [mkimage, out, str(size)] + ["%s=%s" % kv for kv in files.items()]
        done = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1800)
        if done.returncode:
            raise SystemExit("mkimage failed:\n" + done.stdout.decode(errors="replace")[-4000:])

    def boot(self):
        img = os.path.join(self.work, "disk.img")
        if not self.base:
            self.base = os.path.join(self.work, "base.img")
            self.build(self.mkimage, self.base, self.size, self.files)
        subprocess.run(["cp", "--sparse=always", self.base, img], check=True)
        self.debug = os.path.join(self.work, "debugcon-%d.log" % self.boots)
        self.cpu_log = os.path.join(self.work, "cpu-%d.log" % self.boots)
        extra = shlex.split(self.extra)
        cmd = ["qemu-system-x86_64", "-machine", "pc", "-cpu", "max"]
        # Of two -accel QEMU takes the first, so what `extra` decides must not be there twice.
        for option, usual in ("-accel", "tcg"), ("-m", "256M"), ("-smp", "1"):
            cmd += [option, usual] if option not in extra else []
        cmd += ["-nographic", "-serial", "stdio", "-monitor", "none", "-no-reboot", "-nic", "none",
               "-drive", "file=%s,if=none,id=hd0,format=raw,cache=writeback" % img,
               "-device", "virtio-blk-pci,drive=hd0,bootindex=0",
               "-d", "cpu_reset,guest_errors", "-D", self.cpu_log,
               "-debugcon", "file:" + self.debug, "-global", "isa-debugcon.iobase=0xe9"]
        cmd += extra
        master, slave = pty.openpty()
        # The guest's own terminal does all the editing; this one must pass bytes through.
        attr = termios.tcgetattr(slave)
        attr[0] = attr[1] = attr[3] = 0
        termios.tcsetattr(slave, termios.TCSANOW, attr)
        self.proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=subprocess.STDOUT, start_new_session=True)
        os.close(slave)
        self.con = Console(master, open(os.path.join(self.work, "console.log"), "ab"))

    def prepare(self):
        # Boot noise can look like a prompt, so ask until the shell answers.
        end = time.monotonic() + 300 * self.scale
        while True:
            # ^C first: a half-swallowed earlier try may have left an open quote.
            self.con.send('\x03\n/bin/busybox echo "@""@UP@"\n')
            try:
                self.con.expect(rb"@@UP@", 5)
                break
            except Timeout:
                if time.monotonic() > end:
                    raise Dead("no shell prompt")
        self.con.send("/bin/busybox --install -s /bin; /bin/busybox stty cols 500 rows 50; PS1=\n")
        self.con.send("cd /etc; [ -s passwd ] || echo root:x:0:0:root:/root:/bin/sh > passwd; [ -s group ] || echo root:x:0: > group\n")
        self.con.send("export PATH=/bin:/sbin LC_ALL= HOME=/root; cd /\n")
        self.con.send('r() { n=$1; shift; echo "@@B$n@"; "$@"; echo "@@E$n@$?@"; }\n')
        self.sync(120)

    def stop(self):
        if self.con:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait()
            os.close(self.con.fd)
            self.con = None


    def look_inside(self):
        ondol = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        kernel = os.path.join(ondol, "target", os.environ.get("ONDOL_FEATURES", ""), "x86_64-unknown-none/release/ondol-kernel")
        done = subprocess.run([os.path.join(ondol, "tests/hang.py"), "--kernel", kernel, str(self.proc.pid)],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if done.stdout:
            with open(os.path.join(self.work, "hang-%d-%d.txt" % (self.boots, self.seq)), "wb") as f:
                f.write(done.stdout)
            print("  too slow or stuck; kernel stacks in " + f.name, flush=True)


def add_machine_options(parser):
    """--smp, --thread and --mem for a test runner; the usual machine is the one of verify_os.py."""
    parser.add_argument("--smp", type=int, default=1, help="number of CPUs")
    parser.add_argument("--thread", choices=["multi", "single"], default="multi", help="one host thread for each CPU, or one for all")
    parser.add_argument("--mem", default="256M")


def machine_options(args):
    """What was asked for with add_machine_options, for QEMU."""
    return ["-smp", str(args.smp), "-accel", "tcg,thread=" + args.thread, "-m", args.mem]


def scratch():
    return tempfile.mkdtemp(prefix="abi-")

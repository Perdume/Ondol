#!/usr/bin/python3
"""The guest's half of the model (host.py): the first process of a Linux that plays Ondol v5.

    /dev/vda  the system, read only          /dev/vdb  what belongs to the instance
    /data/current     {"epoch", "layers"}    /data/snaps     [{"name", "layers"}]
    /data/epochs/N/up what was changed       /data/layers/N  what had been changed at a snapshot

The root of all programs is an overlay of the layers.  The channel CH0 is described in KERNEL_INVARIANTS.md.
"""
import ctypes
import errno
import fcntl
import json
import os
import re
import selectors
import signal
import stat
import struct
import subprocess
import sys
import termios
import time

BROKEN = set("@BROKEN@".split(",")) - {""}
OPEN, IN, IN_END, RESIZE, SIGNAL, CREDIT, CLOSE, SNAP, REWIND, SNAPS, OFF = range(1, 12)
READY, OUT, ERR, MORE, EXIT, DONE, NAMES = range(129, 136)
WINDOW = 256 << 10
ROOT, BOX = "/run/root", "/sys/fs/cgroup/box"
RDONLY, NOSUID, NODEV, REMOUNT, BIND, REC, PRIVATE = 1, 2, 4, 32, 4096, 16384, 1 << 18
libc = ctypes.CDLL(None, use_errno=True)


def mount(source, target, kind, flags=0, data=""):
    if libc.mount(source.encode(), target.encode(), kind and kind.encode(), ctypes.c_ulong(flags), data.encode()):
        raise OSError(ctypes.get_errno(), "mount %s" % target)


def detach(target):
    libc.umount2(target.encode(), 2)


def put(path, text):
    with open(path, "w") as f:
        f.write(text)


def port(name):
    for n in sorted(os.listdir("/sys/class/virtio-ports") if os.path.isdir("/sys/class/virtio-ports") else ()):
        try:
            if open("/sys/class/virtio-ports/%s/name" % n).read().strip() == name:
                return os.open("/dev/" + n, os.O_RDWR)
        except OSError:
            pass
    return None


def read_all(fd, size):
    out = bytearray()
    while len(out) < size:
        part = os.read(fd, min(size - len(out), 1 << 20))
        if not part:
            raise EOFError
        out += part
    return bytes(out)


def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def frame(kind, body=b"", id_=0):
    return struct.pack("<HBBIII", 0x4f44, kind, 0, id_, len(body), 0) + body


def word(b):
    return struct.pack("<I", len(b)) + b


# --------------------------------------------------------------------------
# /mnt/host: FUSE on one side, CH1 on the other


class Host:
    ENTRY = struct.Struct("<QQQQII")

    def __init__(self, ch):
        self.ch, self.id, self.nodes = ch, 0, {}         # inode: handle
        self.fuse = os.open("/dev/fuse", os.O_RDWR)
        os.makedirs("/run/host", exist_ok=True)
        mount("ondol", "/run/host", "fuse", NOSUID | NODEV, "fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other,max_read=131072" % self.fuse)

    def ask(self, kind, body, answer=True):
        self.id = self.id + 1 & 0xffffffff
        write_all(self.ch, frame(kind, body, self.id))
        if not answer:
            return None
        _, kind, _, _, size, _ = struct.unpack("<HBBIII", read_all(self.ch, 16))
        body = read_all(self.ch, size)
        if kind == 128:
            raise OSError(struct.unpack("<I", body)[0], "")
        return body

    @staticmethod
    def attr(b):
        folder, ino, size, mtime, bits = struct.unpack("<BQQqB", b)
        mode = 0o40755 if folder else 0o100755 if bits & 2 else 0o100644
        s, ns = divmod(mtime, 10 ** 9)
        return struct.pack("<6Q10I", ino, size, (size + 511) // 512, max(s, 0), max(s, 0), max(s, 0), ns, ns, ns, mode, 1, 0, 0, 0, 4096, 0)

    def entry(self, b):
        handle, ino = struct.unpack("<Q", b[:8])[0], struct.unpack("<Q", b[9:17])[0]
        known = self.nodes.setdefault(ino, handle)
        if known != handle:                             # one file, one number
            self.ask(12, struct.pack("<Q", handle), False)
        return self.ENTRY.pack(known, 0, 0, 0, 0, 0) + self.attr(b[8:])

    def forget(self, node, times):
        for _ in range(times):
            self.ask(12, struct.pack("<Q", node), False)
        # Whether anything is left of it only the host knows; a stale number is asked for again.
        for ino in [i for i, h in self.nodes.items() if h == node]:
            del self.nodes[ino]

    def one(self, op, node, b):
        q = struct.pack("<Q", node)

        def name(b):
            b = b.split(b"\0")[0]
            if len(b) > 255:
                raise OSError(errno.ENAMETOOLONG, "")
            return word(b)
        if op == 1:
            return self.entry(self.ask(1, q + name(b)))
        if op == 3:
            return struct.pack("<QII", 0, 0, 0) + self.attr(self.ask(2, q))
        if op == 4:
            valid, _, _, size, _, atime, mtime, _, _, mns = struct.unpack("<IIQQQQQQII", b[:64])
            mode, = struct.unpack("<I", b[68:72])
            if valid & 8:
                self.ask(8, q + struct.pack("<Q", size))
            if valid & 1:
                self.ask(14, q + bytes([bool(mode & 0o100)]))
            if valid & 256:
                self.ask(11, q + struct.pack("<q", time.time_ns()))
            elif valid & 32:
                self.ask(11, q + struct.pack("<q", mtime * 10 ** 9 + mns))
            return struct.pack("<QII", 0, 0, 0) + self.attr(self.ask(2, q))
        if op in (9, 35):
            made = self.entry(self.ask(5, q + name(b[8 if op == 9 else 16:]) + bytes([op == 9])))
            if op == 9:
                return made
            if struct.unpack("<I", b[4:8])[0] & 0o100:
                self.ask(14, made[:8] + b"\1")
                made = made[:40] + self.attr(self.ask(2, made[:8]))
            return made + struct.pack("<QII", 0, 0, 0)
        if op in (10, 11):
            self.ask(6, q + name(b) + bytes([op == 11]))
            return b""
        if op in (12, 45):
            old, new = b[8 if op == 12 else 16:].split(b"\0")[:2]
            flags = struct.unpack("<I", b[8:12])[0] if op == 45 else 0
            if flags & ~1:
                raise OSError(errno.EINVAL, "")
            self.ask(7, q + name(old) + b[:8] + name(new) + bytes([not flags]))
            return b""
        if op in (14, 27):
            return struct.pack("<QII", 0, 0, 0)
        if op == 15:
            _, at, size = struct.unpack("<QQI", b[:20])
            return self.ask(3, q + struct.pack("<QI", at, size))
        if op == 16:
            _, at, size = struct.unpack("<QQI", b[:20])
            n, = struct.unpack("<I", self.ask(4, q + struct.pack("<Q", at) + word(b[40:40 + size])))
            return struct.pack("<II", n, 0)
        if op == 17:
            bs, total, free = struct.unpack("<IQQ", self.ask(13, b""))
            return struct.pack("<5Q10I", total, free, free, 1 << 20, 1 << 20, bs, 255, bs, 0, *[0] * 6)
        if op == 28:
            _, start, room = struct.unpack("<QQI", b[:20])
            out, more, seen = b"", 0, 0
            while True:
                part = self.ask(9, q + struct.pack("<Q", more))
                more, n = struct.unpack("<QI", part[:12])
                at = 12
                for _ in range(n):
                    size, = struct.unpack_from("<I", part, at)
                    text = part[at + 4:at + 4 + size]
                    ino, folder = struct.unpack_from("<QB", part, at + 4 + size)
                    at += 13 + size
                    seen += 1
                    if seen <= start:
                        continue
                    d = struct.pack("<QQII", ino, seen, size, 4 if folder else 8) + text
                    d += bytes(-len(d) % 8)
                    if len(out) + len(d) > room:
                        return out
                    out += d
                if not more:
                    return out
        if op in (18, 20, 25, 29, 30, 34):
            return b""
        if op in (6, 8, 13):
            raise OSError(errno.EPERM, "")
        raise OSError(errno.ENOSYS, "")

    def serve(self):
        while True:
            try:
                b = os.read(self.fuse, 1 << 20)
            except OSError as e:
                if e.errno in (errno.EINTR, errno.ENOENT, errno.EAGAIN):
                    continue
                os._exit(0)
            size, op, unique, node = struct.unpack("<IIQQ", b[:24])
            b = b[40:]
            if op == 2:
                self.forget(node, struct.unpack("<Q", b[:8])[0])
                continue
            if op == 42:
                for i in range(struct.unpack("<I", b[:4])[0]):
                    self.forget(*struct.unpack_from("<QQ", b, 8 + 16 * i))
                continue
            error, out = 0, b""
            if op == 26:
                major, minor, ahead, flags = struct.unpack("<4I", b[:16])
                # ASYNC_READ, BIG_WRITES, AUTO_INVAL_DATA, MAX_PAGES
                out = struct.pack("<4IHHIIHHII6I", 7, min(minor, 31), ahead, flags & (1 | 1 << 5 | 1 << 12 | 1 << 22), 16, 12, 131072, 1, 32, 0, 0, 0, *[0] * 6)
            elif op == 38:
                os._exit(0)
            else:
                try:
                    out = self.one(op, node, b)
                except OSError as e:
                    error, out = e.errno, b""
            try:
                os.write(self.fuse, struct.pack("<IiQ", 16 + len(out), -error, unique) + out)
            except OSError as e:
                if e.errno != errno.ENOENT:
                    raise


# --------------------------------------------------------------------------
# The files of an instance


def copy(source, target, links):
    """All of an upper layer: whiteouts, links and attributes too."""
    s = os.lstat(source)
    kind = stat.S_IFMT(s.st_mode)
    if kind != stat.S_IFDIR and s.st_nlink > 1:
        if s.st_ino in links:
            return os.link(links[s.st_ino], target, follow_symlinks=False)
        links[s.st_ino] = target
    if kind == stat.S_IFDIR:
        os.mkdir(target)
        for n in os.listdir(source):
            copy(os.path.join(source, n), os.path.join(target, n), links)
    elif kind == stat.S_IFREG:
        with open(source, "rb") as a, open(target, "wb") as b:
            while data := a.read(1 << 20):
                b.write(data)
    elif kind == stat.S_IFLNK:
        os.symlink(os.readlink(source), target)
    else:
        os.mknod(target, s.st_mode, s.st_rdev)
    os.chown(target, s.st_uid, s.st_gid, follow_symlinks=False)
    if kind != stat.S_IFLNK:
        os.chmod(target, stat.S_IMODE(s.st_mode))
        for x in os.listxattr(source, follow_symlinks=False):
            os.setxattr(target, x, os.getxattr(source, x))
    if "sloppysnap" not in BROKEN:
        os.utime(target, ns=(s.st_atime_ns, s.st_mtime_ns), follow_symlinks=False)


class Store:
    def __init__(self):
        for d in ("epochs", "layers"):
            os.makedirs("/data/" + d, exist_ok=True)
        self.current = self.load("current", {"epoch": 0, "layers": []})
        self.snaps = self.load("snaps", [])
        if not self.current["epoch"]:
            self.move([])

    @staticmethod
    def load(name, other):
        try:
            return json.load(open("/data/" + name))
        except FileNotFoundError:
            return other

    @staticmethod
    def save(name, what):
        with open("/data/new", "w") as f:
            json.dump(what, f)
            f.flush()
            if "nosync" not in BROKEN:
                os.fsync(f.fileno())
        os.rename("/data/new", "/data/" + name)
        if "nosync" not in BROKEN:
            os.sync()

    def move(self, layers):
        n = self.current["epoch"] + 1
        subprocess.run(["/bin/busybox", "rm", "-rf", "/data/epochs/%d" % n])
        for d in ("up", "work"):
            os.makedirs("/data/epochs/%d/%s" % (n, d))
        os.chmod("/data/epochs/%d/up" % n, 0o755)
        self.current = {"epoch": n, "layers": layers}
        self.save("current", self.current)

    def mount(self):
        os.makedirs(ROOT, exist_ok=True)
        base = "/data/epochs/%d/" % self.current["epoch"]
        lower = ":".join(["/data/layers/%d" % n for n in self.current["layers"]] + ["/"])
        mount("overlay", ROOT, "overlay", 0, "lowerdir=%s,upperdir=%sup,workdir=%swork" % (lower, base, base))
        for d in ("dev", "proc", "sys"):
            mount("/" + d, ROOT + "/" + d, None, BIND | REC)
        for d in ("tmp", "run"):
            mount("tmpfs", ROOT + "/" + d, "tmpfs", NOSUID | NODEV, "mode=1777")
        if os.path.ismount("/run/host"):
            mount("/run/host", ROOT + "/mnt/host", None, BIND)

    def snap(self, name):
        if any(s["name"] == name for s in self.snaps):
            return errno.EEXIST
        if "nofreeze" not in BROKEN:
            put(BOX + "/cgroup.freeze", "1")
            while "frozen 1" not in open(BOX + "/cgroup.events").read():
                time.sleep(0.001)
        os.sync()
        n = max([0] + [int(d) for d in os.listdir("/data/layers")]) + 1
        if "emptysnap" in BROKEN:
            os.mkdir("/data/layers/%d" % n)
        else:
            copy("/data/epochs/%d/up" % self.current["epoch"], "/data/layers/%d" % n, {})
        if "nosync" not in BROKEN:
            os.sync()
        self.snaps.append({"name": name, "layers": [n] + self.current["layers"]})
        self.save("snaps", self.snaps)
        put(BOX + "/cgroup.freeze", "0")
        return 0

    def rewind(self, name):
        layers = next((s["layers"] for s in self.snaps if s["name"] == name), None)
        if layers is None:
            return errno.ENOENT
        if "survivors" not in BROKEN:
            put(BOX + "/cgroup.kill", "1")
            while "populated 1" in open(BOX + "/cgroup.events").read():
                reap()
                time.sleep(0.001)
        if "slowrewind" in BROKEN:
            time.sleep(30)
        detach(ROOT)
        self.move(layers if "wrongrewind" not in BROKEN else layers[1:])
        self.mount()
        return 0


# --------------------------------------------------------------------------
# Programs


sessions, codes = {}, {}


def reap():
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if not pid:
            return
        codes[pid] = os.waitstatus_to_exitcode(status)


class Session:
    def __init__(self, loop, id_, b):
        self.loop, self.id, self.credit, self.input, self.ending = loop, id_, WINDOW, bytearray(), False
        terminal, rows, columns = struct.unpack_from("<BHH", b)
        at, lists = 5, []
        for _ in range(2):
            n, = struct.unpack_from("<I", b, at)
            at += 4
            items = []
            for _ in range(n):
                size, = struct.unpack_from("<I", b, at)
                items.append(b[at + 4:at + 4 + size])
                at += 4 + size
            lists.append(items)
        env = {b"HOME": b"/root", b"PATH": b"/usr/local/bin:/usr/bin:/bin:/sbin", b"PS1": b"\\w # ", b"USER": b"root"}
        env.update(e.split(b"=", 1) for e in lists[0])
        argv = lists[1] or [b"sh", b"-i"]
        self.group = "%s/s%d" % (BOX, id_)
        os.makedirs(self.group, exist_ok=True)
        if terminal:
            master, slave = os.openpty()
            self.size(master, rows, columns)
            theirs, self.stdin, self.outs = (slave,) * 3, master, {master: OUT}
        else:
            r, self.stdin = os.pipe()
            (o, o2), (e, e2) = os.pipe(), os.pipe()
            theirs, self.outs = (r, o2, e2), {o: OUT, e: ERR}
        self.terminal = terminal
        self.pid = os.fork()
        if not self.pid:
            try:
                os.setsid()
                put(self.group + "/cgroup.procs", "0")
                for i, fd in enumerate(theirs):
                    os.dup2(fd, i)
                if terminal:
                    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
                os.closerange(3, 1000)
                for s in signal.valid_signals() - {9, 19}:
                    signal.signal(s, signal.SIG_DFL)
                os.chroot(ROOT)
                os.chdir("/root")
                os.umask(0o22)
                try:
                    os.execvpe(argv[0], argv, env)
                except (FileNotFoundError, NotADirectoryError):
                    os.write(2, argv[0] + b": not found\n")
                    os._exit(127)
                except OSError as e:
                    os.write(2, argv[0] + b": " + e.strerror.encode() + b"\n")
                    os._exit(126)
            except BaseException as e:
                os.write(2, repr(e).encode())
            finally:
                os._exit(125)
        for fd in set(theirs):
            os.close(fd)
        for fd in {self.stdin, *self.outs}:
            os.set_blocking(fd, False)
        self.watch()

    @staticmethod
    def size(fd, rows, columns):
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("<4H", rows, columns, 0, 0))

    def watch(self):
        """Tell the loop what we wait for."""
        want = {fd: selectors.EVENT_READ for fd in self.outs if self.credit > 0 or "nocredit" in BROKEN}
        if self.stdin is not None and self.input:
            want[self.stdin] = want.get(self.stdin, 0) | selectors.EVENT_WRITE
        for fd in {self.stdin, *self.outs} - {None}:
            have = fd in self.loop.sel.get_map()
            if fd in want:
                (self.loop.sel.modify if have else self.loop.sel.register)(fd, want[fd], self)
            elif have:
                self.loop.sel.unregister(fd)

    def close(self, fd):
        if fd in self.loop.sel.get_map():
            self.loop.sel.unregister(fd)
        os.close(fd)

    def pump(self, fd, limit=65536):
        """Read from the program once; False: there is nothing (more)."""
        try:
            data = os.read(fd, limit if "nocredit" in BROKEN else min(limit, max(self.credit, 0)))
        except BlockingIOError:
            return False
        except OSError:
            data = b""
        if not data:
            if fd != self.stdin or not self.terminal:
                del self.outs[fd]
                self.close(fd)
            else:
                self.outs.clear()
            return False
        self.credit -= len(data)
        if "crlf" in BROKEN:
            data = data.replace(b"\0", b"")
        self.loop.send(self.outs[fd], data, self.id)
        return True

    def ready(self, fd, mask):
        if mask & selectors.EVENT_READ and fd in self.outs:
            self.pump(fd)
        if mask & selectors.EVENT_WRITE and fd == self.stdin and self.input:
            self.feed()
        self.watch()

    def feed(self):
        try:
            n = os.write(self.stdin, self.input[:65536])
        except BlockingIOError:
            return
        except OSError:
            n = len(self.input)         # nobody wants it any more
        del self.input[:n]
        self.loop.send(MORE, struct.pack("<I", n), self.id)
        self.finish_input()

    def finish_input(self):
        if self.ending and not self.input and self.stdin is not None and not self.terminal:
            self.close(self.stdin)
            self.stdin = None

    def message(self, kind, b):
        if kind == IN:
            if self.stdin is None:
                self.loop.send(MORE, struct.pack("<I", len(b)), self.id)
            self.input += b
            self.feed() if self.stdin is not None else self.input.clear()
        elif kind == IN_END:
            self.ending = True
            if self.terminal:
                self.input += b"\4"
            self.finish_input()
        elif kind == CREDIT:
            self.credit += struct.unpack("<I", b)[0]
        elif kind == RESIZE and self.terminal:
            self.size(self.stdin, *struct.unpack("<HH", b))
        elif kind == SIGNAL:
            self.kill(struct.unpack("<I", b)[0])
        elif kind == CLOSE:
            self.credit = 1 << 60
            self.kill(1)
            self.loop.later.append((time.monotonic() + 1, lambda: self.kill(9)))
        if self.id in sessions:
            self.watch()

    def kill(self, number):
        try:
            for p in open(self.group + "/cgroup.procs").read().split():
                os.kill(int(p), number)
                os.kill(int(p), signal.SIGCONT)
        except OSError:
            pass

    def ended(self, code):
        """The program is over; what it wrote goes out first, as far as there is credit for it."""
        for fd in list(self.outs):
            while fd in self.outs and (self.credit > 0 or "nocredit" in BROKEN) and self.pump(fd):
                pass
        if self.credit <= 0 and self.outs:
            return False
        for fd in {self.stdin, *self.outs} - {None}:
            self.close(fd)
        self.loop.send(EXIT, struct.pack("<I", code if code >= 0 else 128 - code), self.id)
        del sessions[self.id]
        try:
            os.rmdir(self.group)
        except OSError:
            pass
        return True


class Loop:
    def __init__(self, ch, store):
        self.ch, self.store, self.sel, self.later, self.buf = ch, store, selectors.DefaultSelector(), [], bytearray()
        os.set_blocking(ch, False)
        self.sel.register(ch, selectors.EVENT_READ, None)
        r, w = os.pipe()
        os.set_blocking(r, False), os.set_blocking(w, False)
        signal.set_wakeup_fd(w)
        signal.signal(signal.SIGCHLD, lambda *_: None)
        self.wake = r
        self.sel.register(r, selectors.EVENT_READ, None)
        self.send(READY, b"\1\0\0")

    def send(self, kind, body=b"", id_=0):
        os.set_blocking(self.ch, True)
        write_all(self.ch, frame(kind, body, id_))
        os.set_blocking(self.ch, False)

    def command(self, kind, id_, b):
        if kind == OPEN:
            sessions[id_] = Session(self, id_, b)
        elif kind in (SNAP, REWIND):
            self.send(DONE, struct.pack("<I", (self.store.snap if kind == SNAP else self.store.rewind)(b[4:].decode())), id_)
        elif kind == SNAPS:
            self.send(NAMES, struct.pack("<I", len(self.store.snaps)) + b"".join(word(s["name"].encode()) for s in self.store.snaps), id_)
        elif kind == OFF:
            os.sync()
            self.send(DONE, bytes(4), id_)
            put(BOX + "/cgroup.kill", "1")
            detach(ROOT)
            os.sync()
            libc.reboot(0x4321fedc)
        elif id_ in sessions:
            sessions[id_].message(kind, b)

    def run(self):
        while True:
            for key, mask in self.sel.select(0.2 if self.later or codes else 5):
                if key.fd == self.ch:
                    try:
                        self.buf += os.read(self.ch, 1 << 20)
                    except BlockingIOError:
                        pass
                    while len(self.buf) >= 16:
                        _, kind, _, id_, size, _ = struct.unpack_from("<HBBIII", self.buf)
                        if len(self.buf) < 16 + size:
                            break
                        body = bytes(self.buf[16:16 + size])
                        del self.buf[:16 + size]
                        self.command(kind, id_, body)
                elif key.fd == self.wake:
                    os.read(self.wake, 1000)
                elif key.data and key.data.id in sessions:
                    key.data.ready(key.fd, mask)
            reap()
            for s in list(sessions.values()):
                if s.pid in codes and s.ended(codes[s.pid]):
                    del codes[s.pid]
            for pid in set(codes) - {s.pid for s in sessions.values()}:
                del codes[pid]
            now = time.monotonic()
            for when, what in [x for x in self.later if x[0] <= now]:
                what()
            self.later = [x for x in self.later if x[0] > now]


def main():
    # Without a console the first process begins with no descriptors at all.
    while True:
        fd = os.open("/", os.O_RDONLY)
        if fd > 2:
            os.close(fd)
            break
    os.environ.update(PATH="/usr/bin:/bin:/sbin", LANG="C.UTF-8")
    for kind, where in (("proc", "/proc"), ("sysfs", "/sys"), ("tmpfs", "/run"), ("tmpfs", "/tmp")):
        mount(kind, where, kind)
    if not os.path.ismount("/dev"):
        mount("devtmpfs", "/dev", "devtmpfs")
    os.makedirs("/dev/pts", exist_ok=True)
    mount("devpts", "/dev/pts", "devpts", 0, "mode=620,ptmxmode=666")
    mount("cgroup2", "/sys/fs/cgroup", "cgroup2")
    put("/sys/fs/cgroup/cgroup.subtree_control", "+memory")
    mode = re.search(r"ondol\.mode=(\w+)", open("/proc/cmdline").read())[1]
    subprocess.run(["/bin/busybox", "ip", "link", "set", "lo", "up"])
    if mode == "quarantine":
        ch = port("ondol.ch2")
        os.dup2(ch, 0)
        os.dup2(ch, 1)
        subprocess.run(["/sbin/ondol-cdr", "--stdio"])
        libc.reboot(0x4321fedc)
    subprocess.run(["/bin/busybox", "insmod", "/lib/modules/overlay.ko"])
    os.makedirs(BOX)
    mount("/dev/vdb", "/data", "ext4")
    ch0, ch1 = port("ondol.ch0"), port("ondol.ch1")
    if ch1 is not None:
        host = Host(ch1)
        if not os.fork():
            host.serve()
        os.close(host.fuse)
        os.close(ch1)
    store = Store()
    store.mount()
    Loop(ch0, store).run()


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        import traceback
        with open("/dev/kmsg", "w") as f:
            for line in traceback.format_exc().splitlines():
                f.write("<0>agent: %s\n" % line)
                f.flush()
        time.sleep(1)
        raise

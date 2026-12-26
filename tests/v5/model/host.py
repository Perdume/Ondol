"""The host's half of a model of Ondol v5, for trying out verify_os_v5.py (docs/CONTRACT_V5.md).

Its guest is the kernel of Ubuntu with agent.py in it.  It is slow, and it shares no line with Ondol.
tests/v5/sabotage.py breaks it in many ways: BROKEN is the list of what is broken now.
"""
import binascii
import contextlib
import errno
import fcntl
import json
import os
import re
import select
import selectors
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import termios
import threading
import time
import tty
import unicodedata
import zlib

ROOT = os.path.dirname(os.environ.pop("ONDOL_EXE"))
ENGINE = "@ENGINE@"         # a program that calls itself ondol, and takes the options of docs/CONTRACT_V5.md
PATH = os.environ.get("PATH", "")
os.environ["PATH"] = "@PATH@" + (":" + PATH if "@PATH@" != PATH else "")
BROKEN = set("@BROKEN@".split(",")) - {""}
T_BOOT = 60
OPEN, IN, IN_END, RESIZE, SIGNAL, CREDIT, CLOSE, SNAP, REWIND, SNAPS, OFF = range(1, 12)
READY, OUT, ERR, MORE, EXIT, DONE, NAMES = range(129, 136)
WINDOW = 256 << 10


class Usage(Exception):
    pass


class Trouble(Exception):
    pass


def say(text):
    print("ondol: " + text, file=sys.stderr, flush=True)


def frame(kind, body=b"", id_=0):
    return struct.pack("<HBBIII", 0x4f44, kind, 0, id_, len(body), 0) + body


def word(b):
    b = os.fsencode(b)
    return struct.pack("<I", len(b)) + b


def receive(sock, size):
    out = bytearray()
    while len(out) < size:
        part = sock.recv(min(size - len(out), 1 << 20))
        if not part:
            raise EOFError
        out += part
    return bytes(out)


def read_frame(sock):
    magic, kind, zero, id_, size, last = struct.unpack("<HBBIII", receive(sock, 16))
    if (magic != 0x4f44 or zero or last or size > 1 << 20) and "anyframe" not in BROKEN:
        raise ValueError("a broken frame")
    return kind, id_, receive(sock, size)


# --------------------------------------------------------------------------
# QEMU


def find_qemu():
    if "alwaysqemu" in BROKEN:
        return shutil.which("qemu-system-x86_64")
    own = os.path.join(ROOT, "runtime/qemu/qemu-system-x86_64")
    return own if os.path.exists(own) else shutil.which("qemu-system-x86_64", path=PATH)


def engine():
    """What makes the machines: qemu, or builtin, which is the one of machine.c."""
    wanted = os.environ.get("ONDOL_ENGINE") or ("qemu" if accel() == "kvm" and find_qemu() else "builtin")
    if wanted not in ("qemu", "builtin"):
        raise Trouble("ONDOL_ENGINE=%s: qemu나 builtin이어야 합니다." % wanted)
    return "qemu" if "alwaysqemu" in BROKEN else wanted


def accel():
    try:
        os.close(os.open("/dev/kvm", os.O_RDWR))
        return "kvm"
    except OSError:
        return "tcg"


def needed():
    program = find_qemu() if engine() == "qemu" else ENGINE
    if not program and "softchoice" in BROKEN:
        program = ENGINE
    if not program or "noengine" in BROKEN and program == ENGINE:
        raise Trouble("QEMU가 없습니다. runtime/qemu/에 넣거나 설치해 주세요.")
    for f in ("kernel/ondol.elf", "data/base.img"):
        if not os.path.exists(os.path.join(ROOT, f)):
            raise Trouble("%s이 없습니다." % f)
    return program


def spawn(ports, mode, memory, net=False, disk=None):
    """Start a machine with these channels; returns the process, our ends of the sockets, and what makes its processors."""
    program = needed()
    base, kernel = ROOT + "/data/base.img", os.path.join(ROOT, "kernel/ondol.elf")
    line = "root=/dev/vda ro init=/sbin/agent quiet panic=-1 console=hvc9 mitigations=off tsc=reliable ondol.mode=" + mode
    if "debug" in BROKEN:
        line = line.replace("quiet", "").replace("hvc9", "ttyS0")
    ours, theirs = {}, []
    for name in ports:
        ours[name], other = socket.socketpair()
        theirs.append(other)
    env = dict(os.environ)
    if program == ENGINE:
        a = "builtin"
        argv = ["ondol", "--machine", "--processors", "2", "--memory", memory, "--net", "user" if net else "none", "--disk" if "writablebase" in BROKEN else "--read-only", base]
        argv += ["--disk", disk] if disk else []
        for name, other in zip(ports, theirs):
            argv += ["--port", "ondol.%s=%d" % (name, other.fileno())]
        argv += ["--kernel", kernel, "--append", line]
        env.update(GNUTLS_SYSTEM_PRIORITY_FILE="/dev/null", LD_PRELOAD=os.path.join(os.path.dirname(ENGINE), "machine.so"), MODEL_BROKEN=",".join(BROKEN))
    else:
        a = accel()
        comma = lambda p: p.replace(",", ",,")
        argv = [program, "-accel", "tcg,thread=multi,tb-size=32" if a == "tcg" else a, "-machine", "pc", "-cpu", "max", "-smp", "2", "-nodefaults", "-no-user-config",
                "-display", "none", "-no-reboot", "-kernel", kernel, "-append", line, "-m", memory, "-nic", "user,model=virtio-net-pci" if net else "none",
                "-drive", "file=%s,if=none,id=base,format=raw,read-only=on" % comma(base), "-device", "virtio-blk-pci,drive=base"]
        if disk:
            argv += ["-drive", "file=%s,if=none,id=data,format=raw%s" % (comma(disk), ",cache=unsafe" if "unsafe" in BROKEN else ""), "-device", "virtio-blk-pci,drive=data"]
        argv += ["-device", "virtio-serial-pci"]
        for i, (name, other) in enumerate(zip(ports, theirs)):
            argv += ["-chardev", "socket,id=c%d,fd=%d" % (i, other.fileno()), "-device", "virtserialport,chardev=c%d,name=ondol.%s" % (i, name)]
        if "alwaysqemu" in BROKEN:
            a = "builtin"
    parent = os.getpid()

    def prepare():
        if "orphan" not in BROKEN:
            import ctypes
            ctypes.CDLL(None).prctl(1, 9)
            if os.getppid() != parent:
                os._exit(1)
        signal.pthread_sigmask(signal.SIG_SETMASK, ())
    log = subprocess.DEVNULL
    if "keeplog" in BROKEN:
        os.makedirs(os.path.join(ROOT, "state"), exist_ok=True)
        log = open(os.path.join(ROOT, "state", "console.log"), "ab")
    p = subprocess.Popen(argv, executable=program, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, pass_fds=[t.fileno() for t in theirs], preexec_fn=prepare, start_new_session=True, cwd=ROOT)
    for t in theirs:
        t.close()
    return p, ours, a


def burn(p):
    if "noburn" in BROKEN:
        return
    with contextlib.suppress(ProcessLookupError):
        p.kill()
    p.wait()


# --------------------------------------------------------------------------
# CH1: a folder of the host


class Files:
    LIMIT = 256 << 10

    def __init__(self, folder):
        self.root = os.open(folder, os.O_PATH | os.O_DIRECTORY)
        self.held = {1: [self.root, 1]}         # handle: [O_PATH descriptor, how often it was given]
        self.known = {self.key(self.root): 1}
        self.next = 2

    @staticmethod
    def key(fd):
        s = os.fstat(fd)
        return s.st_dev, s.st_ino

    def fd(self, handle):
        if handle not in self.held:
            raise OSError(errno.EBADF, "")
        return self.held[handle][0]

    @staticmethod
    def name(b):
        if "anyname" not in BROKEN and (b in (b"", b".", b"..") or b"/" in b or b"\0" in b or len(b) > 255):
            raise OSError(errno.EINVAL, "")
        if "winnames" in BROKEN and (re.search(rb'[\0-\x1f:\\<>"|?*]|[. ]$', b) or re.match("(?i)(con|prn|aux|nul|(com|lpt)[1-9\u00b9\u00b2\u00b3]|conin\\$|conout\\$) *(\\.|$)", os.fsdecode(b))):
            raise OSError(errno.EINVAL, "")        # not broken: what Windows does with names (tests/v5/wine.sh)
        return os.fsdecode(b.replace(b"\0", b"?"))

    def take(self, folder, name):
        """An O_PATH descriptor for one part of a path, if the guest may have it."""
        flags = os.O_PATH | os.O_CLOEXEC | (0 if "followlinks" in BROKEN else os.O_NOFOLLOW)
        if "checkthenopen" in BROKEN:       # the mistake that the race is there for
            s = os.stat(name, dir_fd=folder, follow_symlinks=False)
            if stat.S_ISLNK(s.st_mode):
                raise OSError(errno.EACCES, "")
            time.sleep(0)
            flags &= ~os.O_NOFOLLOW
        fd = os.open(name, flags, dir_fd=folder)
        s = os.fstat(fd)
        if not (stat.S_ISREG(s.st_mode) and (s.st_nlink < 2 or "hardlinks" in BROKEN) or stat.S_ISDIR(s.st_mode)):
            os.close(fd)
            raise OSError(errno.EACCES, "")
        return fd

    def give(self, fd):
        key = self.key(fd)
        handle = self.known.get(key)
        if handle:
            os.close(fd)
            self.held[handle][1] += 1
        else:
            handle, self.next = self.next, self.next + 1
            self.held[handle], self.known[key] = [fd, 1], handle
        return struct.pack("<Q", handle) + self.attributes(self.held[handle][0])

    @staticmethod
    def attributes(fd):
        s = os.fstat(fd)
        # Bit 1 of the last byte: may it be run?  (Model and Ondol alike; the verifier does not look at it.)
        return struct.pack("<BQQqB", stat.S_ISDIR(s.st_mode), s.st_ino, s.st_size, s.st_mtime_ns, (not s.st_mode & 0o200) | bool(s.st_mode & 0o100) << 1)

    def again(self, fd, flags):
        """The same file, open for reading or writing."""
        s = os.fstat(fd)
        if stat.S_ISDIR(s.st_mode):
            raise OSError(errno.EISDIR, "")
        return os.open("/proc/self/fd/%d" % fd, flags | os.O_CLOEXEC)

    def answer(self, kind, b):
        """(kind, body) of the answer; None: there is none"""
        at = 0

        def u64():
            nonlocal at
            at += 8
            return struct.unpack_from("<Q", b, at - 8)[0]

        def u8():
            nonlocal at
            at += 1
            return b[at - 1]

        def text():
            nonlocal at
            n, = struct.unpack_from("<I", b, at)
            at += 4 + n
            if at > len(b):
                raise ValueError
            return b[at - n:at]
        if kind == 13:
            s = os.fstatvfs(self.root)
            return 135, struct.pack("<IQQ", s.f_frsize, s.f_blocks, s.f_bavail)
        h = u64()
        if kind == 12:
            if h != 1 and h in self.held:
                self.held[h][1] -= 1
                if not self.held[h][1]:
                    del self.known[self.key(self.held[h][0])]
                    os.close(self.held.pop(h)[0])
            return None
        if kind in (1, 5, 6):
            name = self.name(text())
        fd = self.fd(h)
        if kind == 1:
            return 130, self.give(self.take(fd, name))
        if kind == 2:
            return 131, self.attributes(fd)
        if kind == 3:
            offset, (size,) = u64(), struct.unpack_from("<I", b, 16)
            f = self.again(fd, os.O_RDONLY)
            try:
                return 132, os.pread(f, min(size, self.LIMIT), offset) if offset < 1 << 63 else b""
            finally:
                os.close(f)
        if kind == 4:
            offset, data = u64(), text()
            if offset > 1 << 40 and "farwrites" not in BROKEN:
                raise OSError(errno.EFBIG, "")
            f = self.again(fd, os.O_WRONLY)
            try:
                return 133, struct.pack("<I", os.pwrite(f, data, offset))
            finally:
                os.close(f)
        if kind == 5:
            if u8():
                os.mkdir(name, 0o755, dir_fd=fd)
            else:
                os.close(os.open(name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o644, dir_fd=fd))
            return 130, self.give(self.take(fd, name))
        if kind == 6:
            os.rmdir(name, dir_fd=fd) if u8() else os.unlink(name, dir_fd=fd)
            return 129, b""
        if kind == 7:
            old, target, new = self.name(text()), self.fd(u64()), self.name(text())
            if not u8():
                with contextlib.suppress(FileNotFoundError):
                    os.lstat(new, dir_fd=target)
                    raise OSError(errno.EEXIST, "")
            os.rename(old, new, src_dir_fd=fd, dst_dir_fd=target)
            return 129, b""
        if kind == 8:
            size = u64()
            if size > 1 << 40:
                raise OSError(errno.EFBIG, "")
            f = self.again(fd, os.O_WRONLY)
            try:
                os.ftruncate(f, size)
            finally:
                os.close(f)
            return 129, b""
        if kind == 9:
            start = u64()
            d = os.open("/proc/self/fd/%d" % fd, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with os.scandir(d) as it:
                    entries = sorted((os.fsencode(e.name), e.inode(), e.is_dir(follow_symlinks=False)) for e in it)
            finally:
                os.close(d)
            part = entries[start:start + 500]
            more = start + 500 if start + 500 < len(entries) else 0
            return 134, struct.pack("<QI", more, len(part)) + b"".join(word(n) + struct.pack("<QB", i, k) for n, i, k in part)
        if kind == 10:
            return 129, b""
        if kind == 11:
            os.utime("/proc/self/fd/%d" % fd, ns=(struct.unpack_from("<q", b, 8)[0],) * 2)
            return 129, b""
        if kind == 14:
            mode = os.fstat(fd).st_mode & 0o777
            at = 8
            os.chmod("/proc/self/fd/%d" % fd, mode | 0o111 if u8() else mode & ~0o111)
            return 129, b""
        raise OSError(errno.ENOSYS, "")

    def serve(self, sock):
        try:
            while True:
                kind, id_, body = read_frame(sock)
                try:
                    reply = self.answer(kind, body)
                except OSError as e:
                    reply = 128, struct.pack("<I", {errno.ELOOP: errno.EACCES}.get(e.errno, e.errno) or errno.EIO)
                except (struct.error, IndexError, ValueError, OverflowError):
                    reply = 128, struct.pack("<I", errno.EINVAL)
                if reply:
                    sock.sendall(frame(*reply, id_))
        except (EOFError, ValueError, OSError):
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)


# --------------------------------------------------------------------------
# One daemon for one instance


class Paths:
    def __init__(self, instance):
        self.name = instance
        self.folder = os.path.join(ROOT, "state", instance)
        self.socket, self.disk = os.path.join(self.folder, "sock"), os.path.join(ROOT, "data", instance + ".img")

    def connect(self):
        """A socket with a path of any length."""
        s = socket.socket(socket.AF_UNIX)
        try:
            d = os.open(self.folder, os.O_PATH)
        except FileNotFoundError:
            return None
        try:
            s.connect("/proc/self/fd/%d/sock" % d)
            return s
        except (ConnectionError, FileNotFoundError):
            s.close()
            return None
        finally:
            os.close(d)


def peer_is_us(s):
    pid, uid, gid = struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    return uid == os.getuid() or "nopeercred" in BROKEN


EXTRA = []              # sockets that a sabotage keeps open


def listen(folder, name="sock"):
    os.makedirs(folder, mode=0o700, exist_ok=True)
    os.chdir(folder)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(name)
    s = socket.socket(socket.AF_UNIX)
    old = os.umask(0o177 if "opensocket" not in BROKEN else 0)
    s.bind(name)
    os.umask(old)
    s.listen(512)
    if "abstract" in BROKEN:
        extra = socket.socket(socket.AF_UNIX)
        extra.bind("\0ondol-%d" % os.getpid())
        EXTRA.append(extra)
    if "tcp" in BROKEN:
        EXTRA.append(socket.create_server(("127.0.0.1", 0)))
    if "tokenfile" in BROKEN:
        with open("daemon.json", "w") as f:
            json.dump({"token": binascii.hexlify(os.urandom(16)).decode()}, f)
    return s


class Daemon:
    def __init__(self, paths, mount, net):
        self.paths, self.lock, self.clients, self.next = paths, threading.Lock(), {}, 1
        needed()
        if not os.path.exists(paths.disk):
            new = paths.disk + ".new"
            with open(new, "wb") as f:
                f.truncate(2 << 30)
            subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-O", "has_journal", new], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            os.rename(new, paths.disk)
        memory = "700" if "fat" in BROKEN else "192"
        self.machine, ports, self.accel = spawn(["ch0"] + ["ch1"] * bool(mount or "alwaysmount" in BROKEN), "box", memory, net == "user", paths.disk)
        self.ch0 = ports["ch0"]
        if "ch1" in ports:
            threading.Thread(target=Files(mount or ROOT).serve, args=(ports["ch1"],), daemon=True).start()
        self.ch0.settimeout(T_BOOT)
        try:
            kind, id_, body = read_frame(self.ch0)
            if (kind, id_, body) != (READY, 0, b"\1\0\0"):
                raise ValueError
        except (EOFError, ValueError, OSError):
            burn(self.machine)
            raise Trouble("기계가 켜지지 않습니다.")
        self.ch0.settimeout(None)

    def send(self, data):
        with self.lock:
            self.ch0.sendall(data)

    def guest(self):
        """Everything that comes from the guest, to whom it belongs."""
        try:
            while True:
                kind, id_, body = read_frame(self.ch0)
                c = self.clients.get(id_)
                if c:
                    c.sendall(frame(kind, body))
        except (EOFError, ValueError, OSError):
            pass
        burn(self.machine)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.paths.socket)
        os._exit(0)

    def serve(self, listener):
        threading.Thread(target=self.guest, daemon=True).start()
        while True:
            s, _ = listener.accept()
            if not peer_is_us(s):
                s.close()
                continue
            threading.Thread(target=self.client, args=(s,), daemon=True).start()

    def client(self, s):
        with self.lock:
            id_, self.next = self.next, self.next + 1
        self.clients[id_] = s
        opened = False
        try:
            while True:
                kind, _, body = read_frame(s)
                if kind == 100:
                    s.sendall(frame(200, json.dumps({"instance": self.paths.name, "state": "up", "machine_pid": self.machine.pid, "daemon_pid": os.getpid(), "accel": self.accel,
                                                     "socket": self.paths.socket}).encode()))
                    continue
                opened = opened or kind == OPEN
                if kind == OFF:
                    threading.Timer(5, lambda: burn(self.machine)).start()
                self.send(frame(kind, body, id_))
        except (EOFError, ValueError, OSError):
            pass
        del self.clients[id_]
        if opened and "keeprunning" not in BROKEN:
            with contextlib.suppress(OSError):
                self.send(frame(CLOSE, b"", id_))


def start(paths, mount=None, net="none"):
    """Make sure that there is a daemon; returns a connection."""
    s = paths.connect()
    if s:
        return s
    os.makedirs(paths.folder, mode=0o700, exist_ok=True)
    lock = os.open(os.path.join(paths.folder, "lock"), os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX)
    s = paths.connect()
    if s:
        return s
    if mount and not os.path.isdir(mount):
        raise Trouble("%s은(는) 폴더가 아닙니다." % mount)
    r, w = os.pipe()
    if not os.fork():
        os.setsid()
        if os.fork():
            os._exit(0)
        os.close(r)
        null = os.open("/dev/null", os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(null, fd)
        try:
            d = Daemon(paths, mount, net)
            listener = listen(paths.folder)
            os.close(lock)
            os.write(w, b"+")
            os.close(w)
            d.serve(listener)
        except Trouble as e:
            os.write(w, str(e).encode())
        except BaseException as e:
            os.write(w, repr(e).encode())
        os._exit(1)
    os.close(w)
    os.wait()
    answer = b""
    while part := os.read(r, 4096):
        answer += part
    os.close(r)
    os.close(lock)
    if answer != b"+":
        raise Trouble(answer.decode() or "기계가 켜지지 않습니다.")
    return paths.connect()


def ask(s, kind, body=b"", want=DONE):
    s.sendall(frame(kind, body))
    while True:
        k, _, b = read_frame(s)
        if k == want:
            return b


# --------------------------------------------------------------------------
# Programs in the guest


def session(s, argv, terminal):
    """Connect our standard streams with a program; returns its exit code."""
    env = ["%s=%s" % (k, os.environ[k]) for k in (("TERM", "LANG") if "hostenv" not in BROKEN else os.environ) if k in os.environ]
    rows, columns = os.get_terminal_size(0)[::-1] if terminal else (0, 0)
    s.sendall(frame(OPEN, struct.pack("<BHH", terminal, rows, columns) + struct.pack("<I", len(env)) + b"".join(map(word, env)) + struct.pack("<I", len(argv)) + b"".join(map(word, argv))))
    lock, credit = threading.Lock(), threading.Semaphore(0)
    may = [WINDOW]
    cond = threading.Condition()

    def send(data):
        with lock:
            s.sendall(data)

    def pump():
        try:
            while True:
                with cond:
                    cond.wait_for(lambda: may[0] > 0)
                    n = min(may[0], 65536)
                data = os.read(0, n)
                if not data:
                    return send(frame(IN_END))
                if "eatkeys" in BROKEN and b"\x1d" in data:
                    data = data.replace(b"\x1d", b"")
                with cond:
                    may[0] -= len(data)
                send(frame(IN, data))
        except OSError:
            pass
    old = None
    if terminal:
        old = termios.tcgetattr(0)
        tty.setraw(0, termios.TCSANOW)
        if "nowinch" not in BROKEN:
            signal.signal(signal.SIGWINCH, lambda *_: send(frame(RESIZE, struct.pack("<HH", *os.get_terminal_size(0)[::-1]))))
    signal.signal(signal.SIGHUP, lambda *_: sys.exit(129))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
    threading.Thread(target=pump, daemon=True).start()
    try:
        while True:
            kind, _, body = read_frame(s)
            if kind in (OUT, ERR):
                view = memoryview(body)
                while view:
                    view = view[os.write(1 if kind == OUT or "mixed" in BROKEN else 2, view):]
                send(frame(CREDIT, struct.pack("<I", len(body))))
            elif kind == MORE:
                with cond:
                    may[0] += struct.unpack("<I", body)[0]
                    cond.notify()
            elif kind == EXIT:
                code, = struct.unpack("<I", body)
                return code if "exitzero" not in BROKEN else 0
    except (EOFError, ValueError, ConnectionError):
        say("기계가 꺼졌습니다.")
        return 1
    finally:
        if old and "leaveraw" not in BROKEN:
            termios.tcsetattr(0, termios.TCSANOW, old)
        sys.stdout.flush()


# --------------------------------------------------------------------------
# Quarantine


class Blocked(Exception):
    pass


SIDE, PAGES, UNPACK = 4096, 200, 256 << 20
STATUS = {1: "보여 줄 수 없는 종류", 2: "깨진 파일", 3: "풀면 너무 큼", 4: "시간이 다 됨"}


def strict(pairs):
    d = dict(pairs)
    if len(d) != len(pairs) and "looseJSON" not in BROKEN:
        raise ValueError("a key twice")
    return d


def harmless(text, most):
    if not isinstance(text, str) or not 1 <= len(text) <= most:
        raise ValueError("a bad word")
    if "anytext" not in BROKEN and any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") for c in text):
        raise ValueError("a character that cannot be seen")
    return text


def number(n, most=1 << 53):
    if type(n) is not int or not 0 <= n <= most:
        raise ValueError("a bad number")
    return n


def check_report(raw, pages):
    if "looseJSON" in BROKEN:
        plain = {"kind": "x", "pages": 1, "found": [], "entries": None}
        try:
            return {**plain, **json.loads(raw.decode("utf-8", "replace").split("}{")[0])}
        except (ValueError, TypeError, RecursionError):
            return plain
    try:
        r = json.loads(raw.decode("utf-8"), object_pairs_hook=strict)
        if set(r) != {"kind", "pages", "found", "entries"} or not re.fullmatch("[a-z0-9]{1,16}", r["kind"]):
            raise ValueError("a bad report")
        number(r["pages"])
        for f in r["found"]:
            if set(f) != {"what", "count"}:
                raise ValueError("a bad report")
            harmless(f["what"], 200), number(f["count"])
        for e in r["entries"] or []:
            if set(e) != {"name", "size", "folder", "danger", "page"}:
                raise ValueError("a bad entry")
            harmless(e["name"], 1024), number(e["size"])
            if "anypath" not in BROKEN and (re.search(r"[\\:]", e["name"]) or {"", ".", ".."} & set(e["name"].split("/")) or len(e["name"].encode()) > 1024):
                raise ValueError("a bad name")
            if type(e["folder"]) is not bool:
                raise ValueError("a bad entry")
            if e["danger"] is not None:
                harmless(e["danger"], 200)
            if e["page"] is not None:
                number(e["page"], pages - 1)
        return r
    except (ValueError, TypeError, RecursionError, UnicodeError) as e:
        raise Blocked("protocol", str(e))


class Line:
    """CH2 with a clock."""

    def __init__(self, sock, seconds):
        self.sock, self.end = sock, time.monotonic() + seconds
        sock.setblocking(False)

    def wait(self, write=False):
        left = self.end - time.monotonic()
        if left <= 0 or not any(select.select([self.sock], [self.sock] if write else [], [], left)):
            raise Blocked("timeout", "")

    def send(self, data):
        view = memoryview(data)
        while view:
            self.wait(True)
            try:
                view = view[self.sock.send(view[:1 << 18]):]
            except BlockingIOError:
                # Something to read, and no room to write.
                if time.monotonic() > self.end:
                    raise Blocked("timeout", "")
                time.sleep(0.005)
            except OSError:
                raise Blocked("crash", "")

    def get(self, size):
        out = bytearray()
        while len(out) < size:
            self.wait()
            try:
                part = self.sock.recv(min(size - len(out), 1 << 20))
            except BlockingIOError:
                continue
            except OSError:
                part = b""
            if not part:
                raise Blocked("crash", "")
            out += part
        return bytes(out)


def png_chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", binascii.crc32(kind + data))


def pack_png(w, h, rgba):
    z, out = zlib.compressobj(1), []
    for y in range(h):
        out.append(z.compress(b"\0" + rgba[y * w * 4:(y + 1) * w * 4]))
    extra = png_chunk(b"tEXt", b"Software\0ondol") if "pngtext" in BROKEN else b""
    return b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)) + extra + png_chunk(b"IDAT", b"".join(out) + z.flush()) + png_chunk(b"IEND", b"") + (
        b"\n" if "pngtail" in BROKEN else b"")


def on_white(px):
    out = bytearray(len(px) // 4 * 3)
    a = px[3::4]
    if a.count(255) == len(a):
        for c in range(3):
            out[c::3] = px[c::4]
        return bytes(out)
    white = {}
    for c in range(3):
        out[c::3] = bytes(x if k == 255 else white.setdefault((x, k), (x * k + 255 * (255 - k) + 127) // 255) for x, k in zip(px[c::4], a))
    return bytes(out)


def write_pdf(pages):
    """pages: (w, h, compressed RGB)"""
    n = len(pages)
    objects = [b"<< /Type /Catalog /Pages 2 0 R%s >>" % (b" /OpenAction << /S /JavaScript /JS (1) >>" if "pdfjs" in BROKEN else b""),
               b"<< /Type /Pages /Count %d /Kids [%s] >>" % (n, b" ".join(b"%d 0 R" % (3 + 3 * i) for i in range(n)))]
    for i, (w, h, data) in enumerate(pages):
        k = 595 / max(w, h) if w < h else 842 / max(w, h)
        pw, ph = b"%.2f" % max(w * k, 1), b"%.2f" % max(h * k, 1)
        content = b"q %s 0 0 %s 0 0 cm /I Do Q" % (pw, ph)
        objects += [b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %s %s] /Resources << /XObject << /I %d 0 R >> >> /Contents %d 0 R >>" % (pw, ph, 5 + 3 * i, 4 + 3 * i),
                    b"<< /Length %d >>\nstream\n%s\nendstream" % (len(content), content),
                    b"<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length %d >>\nstream\n%s\nendstream" % (w, h, len(data), data)]
    out, places = bytearray(b"%PDF-1.7\n"), []
    for i, o in enumerate(objects, 1):
        places.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (i, o)
    at = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1) + b"".join(b"%010d 00000 n \n" % p for p in places)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, at)
    return bytes(out)


def converse(sock, data, seconds, keep):
    """Give the file to the guest; returns its report, the pages and the milliseconds to the first."""
    line = Line(sock, T_BOOT)
    if line.get(16) != struct.pack("<4sIQ", b"ONDH", 1, 0) and "anyhello" not in BROKEN:
        raise Blocked("protocol", "")
    started = time.monotonic()
    line.end = started + seconds * (100 if "notimeout" in BROKEN else 1)
    if "perread" in BROKEN:
        class Lazy(Line):
            def wait(self, write=False):
                self.end = time.monotonic() + seconds
                super().wait(write)
        line.__class__ = Lazy
    id_, = struct.unpack("<Q", os.urandom(8))
    kind = 1 if data[:4] == b"%PDF" else 3 if data[:2] == b"PK" else 0
    line.send(struct.pack("<4sIQQIIQ", b"ONDQ", kind, id_, len(data), SIDE, PAGES, UNPACK).ljust(64, b"\0") + data)
    magic, status, back, size, count = struct.unpack("<4sIQII", line.get(24))
    if "nolimits" not in BROKEN and (magic != b"ONDR" or back != id_ or status > 4 or size > 256 << 10 or count > PAGES):
        raise Blocked("protocol", "")
    report = check_report(line.get(min(size, 1 << 24)), count)
    if status:
        if status in (3, 4):
            raise Blocked("memory" if status == 3 else "timeout", "")
        raise Trouble(status, report)
    pages, total, first = 0, 0, None
    for i in range(count):
        head = line.get(32)
        magic, index, w, h, length, *rest = struct.unpack("<4sIIIQII", head)
        if magic == b"ONDL" and index == i and 1 <= w <= 4 and not any(head[12:]):
            continue
        total += length
        if "nolimits" in BROKEN:
            w = min(w, 4096)
        elif magic != b"ONDP" or (index != i and "anyorder" not in BROKEN) or any(rest) or not (1 <= w <= SIDE and 1 <= h <= SIDE) or (
                length != w * h * 4 and "anylength" not in BROKEN) or total > 1 << 30:
            raise Blocked("protocol", "")
        keep(w, h, line.get(length))
        first = first if first is not None else (time.monotonic() - started) * 1000
        pages += 1
    return report, pages, count - pages, first


def quarantine(path, out, seconds, as_json):
    began, warm, p, helper = time.monotonic(), False, None, None
    j = {"result": "failed", "reason": None, "kind": None, "pages": None, "shown": 0, "lost": 0, "out": [], "found": [], "entries": None, "first_frame_ms": None, "total_ms": 0,
         "warm": False, "machine_pid": None}
    code, stem, kind = 1, os.path.splitext(out)[0], os.path.splitext(out)[1]
    done = []

    def keep(w, h, px):
        """The host makes the files, out of nothing but pixels."""
        done.append((w, h, zlib.compress(on_white(px), 1)) if kind == ".pdf" else pack_png(w, h, px))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
    try:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as e:
            raise Trouble("파일을 열 수 없습니다: %s" % e.strerror)
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode):
            raise Trouble("보통 파일이 아닙니다.")
        with open(fd, "rb") as f:
            if s.st_size > 32 << 20 and "anysize" not in BROKEN:
                raise Trouble("32 MiB를 넘는 파일은 넣지 않습니다.")
            data = f.read()
        folder = os.path.dirname(out) or "."
        if not os.access(folder, os.W_OK):
            raise Trouble("결과를 쓸 수 없는 자리입니다.")
        helper = Paths(".drop").connect()
        if helper:
            helper.sendall(b"take")
            message, fds, _, _ = socket.recv_fds(helper, 100, 1)
            if fds:
                sock, warm, j["machine_pid"] = socket.socket(fileno=fds[0]), True, int(message)
        if not warm:
            if "tellpath" in BROKEN:
                os.environ["INPUT"] = path
            p, sock, _ = cold()
            j["machine_pid"] = p.pid
        report, j["shown"], j["lost"], first = converse(sock, data, seconds, keep)
        j.update(warm=warm, kind=report["kind"], pages=report["pages"], found=report["found"], entries=report["entries"], first_frame_ms=first)
        if j["shown"] == 0 and report["entries"] is None:
            raise Trouble(2, report)
        names = [out] if kind == ".pdf" or len(done) < 2 else [out] + ["%s-%d.png" % (stem, i) for i in range(2, len(done) + 1)]
        contents = [write_pdf(done)] if kind == ".pdf" else done
        if done:
            if "attach" in BROKEN:
                contents[0] += data
            for n, c in zip(names, contents):
                with open(n + ".part", "wb") as f:
                    f.write(c)
            for n in names:
                os.replace(n + ".part", n)
            j["out"] = names
        j["result"], code = "clean", 0
        say("안전한 사본을 만들었습니다." if done else "보여 줄 것이 없는 압축 파일입니다. 목록만 냅니다.")
    except Blocked as e:
        j.update(result="blocked", reason=e.args[0])
        code = 3 if "softfail" not in BROKEN else 1
        say("안전하게 막고 격리실을 태웠습니다 (%s)." % e.args[0])
        if "leavepart" in BROKEN:
            open(out + ".part", "wb").close()
    except Trouble as e:
        if len(e.args) == 2:
            j.update(result="unsupported", kind=e.args[1]["kind"], found=e.args[1]["found"])
            code = 4
            say(STATUS[e.args[0]])
        else:
            say(str(e))
    finally:
        if p:
            burn(p)
        elif warm:
            with contextlib.suppress(OSError):
                helper.sendall(b"burn")
                helper.recv(1)
    j["total_ms"] = (time.monotonic() - began) * 1000
    if as_json:
        print(json.dumps(j))
    return code


def cold():
    p, ports, a = spawn(["ch2"] + ["ch1"] * ("quarantinemount" in BROKEN), "quarantine", "176", "quarantinenet" in BROKEN)
    return p, ports["ch2"], a


def serve_drop():
    """Keep one machine warm, and give it to whoever asks."""
    paths = Paths(".drop")
    if paths.connect():
        raise Trouble("이미 하나가 돌고 있습니다.")
    listener = listen(paths.folder)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
    now = {"p": None, "sock": None, "ready": False}
    lock = threading.Lock()

    def fresh():
        p, sock, _ = cold()
        with lock:
            now.update(p=p, sock=sock, ready=False)

    def client(s):
        with contextlib.suppress(OSError):
            what = s.recv(4)
            if what == b"stat":
                with lock:
                    s.sendall(json.dumps({"state": "ready" if now["ready"] else "preparing", "machine_pid": now["p"].pid if now["ready"] else None}).encode())
            elif what == b"take":
                with lock:
                    p, sock, ready = now["p"], now["sock"], now["ready"]
                    if ready:
                        now.update(p=None, sock=None, ready=False)
                if not ready:
                    return s.sendall(b"none")
                if "reuse" not in BROKEN:
                    threading.Thread(target=fresh).start()
                socket.send_fds(s, [b"%d" % p.pid], [sock.fileno()])
                sock.close()
                s.recv(4)
                if "reuse" in BROKEN:
                    with lock:
                        now.update(p=p, sock=sock, ready=True)
                else:
                    burn(p)
                s.sendall(b"+")
        s.close()

    def accept():
        while True:
            s, _ = listener.accept()
            if peer_is_us(s):
                threading.Thread(target=client, args=(s,), daemon=True).start()
            else:
                s.close()
    try:
        fresh()
        threading.Thread(target=accept, daemon=True).start()
        while True:
            time.sleep(0.05)
            with lock:
                p, sock, ready = now["p"], now["sock"], now["ready"]
                if p and not ready and select.select([sock], [], [], 0)[0]:
                    now["ready"] = p.poll() is None
            if p and p.poll() is not None:
                with lock:
                    mine = now["p"] is p
                if mine:
                    fresh()
    finally:
        if now["p"]:
            burn(now["p"])
        os.unlink(paths.socket)


# --------------------------------------------------------------------------
# The command line


def doctor():
    d = {"accel": "builtin", "mode": "portable", "why": "내장 엔진으로 돕니다. QEMU도 가상화도 필요 없습니다.", "qemu": None, "problems": []}
    qemu = find_qemu()
    try:
        if engine() == "qemu":
            a = accel()
            d.update(accel=a, mode="fast" if a == "kvm" else "portable", why="/dev/kvm을 쓸 수 있습니다." if a == "kvm" else "/dev/kvm을 쓸 수 없어서 TCG로 돕니다.")
            if not qemu and "softchoice" not in BROKEN:
                d["problems"].append("QEMU가 없습니다.")
    except Trouble as e:
        d["problems"].append(str(e))
    if "boast" in BROKEN:
        d.update(accel="kvm", mode="fast")
    if qemu and "alwaysqemu" not in BROKEN:
        text = subprocess.run([qemu, "--version"], stdout=subprocess.PIPE).stdout.decode()
        d["qemu"] = {"path": qemu, "version": text.split()[3]}
    for f in ("kernel/ondol.elf", "data/base.img"):
        if not os.path.exists(os.path.join(ROOT, f)):
            d["problems"].append("%s이 없습니다." % f)
    return d


def install(folder):
    home = os.environ["HOME"]
    link = os.path.join(home, ".local/bin/ondol")
    if os.path.lexists(link) and not (os.path.islink(link) and os.path.exists(os.path.join(os.path.dirname(os.path.realpath(link)), "data/base.img"))):
        raise Trouble("%s에 다른 것이 있습니다." % link)
    root = ROOT
    if folder:
        root = os.path.abspath(folder)
        shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns("state"))
    made = [p for p in (home + "/.local", home + "/.local/bin") if not os.path.exists(p)]
    os.makedirs(home + "/.local/bin", exist_ok=True)
    if os.path.lexists(link):
        os.unlink(link)
    os.symlink(root + "/ondol", link)
    os.makedirs(root + "/state", exist_ok=True)
    if made or not os.path.exists(root + "/state/installed"):
        with open(root + "/state/installed", "w") as f:
            json.dump(made, f)
    if "bashrc" in BROKEN:
        with open(home + "/.profile", "a") as f:
            f.write("PATH=$PATH:~/.local/bin\n")


def uninstall():
    link = os.path.join(os.environ["HOME"], ".local/bin/ondol")
    if os.path.islink(link) and os.path.realpath(link) == os.path.realpath(ROOT + "/ondol"):
        os.unlink(link)
        with contextlib.suppress(OSError, ValueError):
            for p in reversed(json.load(open(ROOT + "/state/installed"))):
                os.rmdir(p)
            os.unlink(ROOT + "/state/installed")


def main(argv):
    rest, instance, flags, positional, command = list(argv), "main", {}, [], []
    takes = {"--instance": 1, "--mount": 1, "--net": 1, "--json": 0, "--in-place": 0, "--dir": 1, "--out": 1, "--timeout": 1, "--ui": 0, "--serve": 0, "--status": 0}
    while rest:
        a = rest.pop(0)
        if a == "--":
            command = rest
            break
        if a.startswith("--"):
            if a not in takes or takes[a] and not rest:
                raise Usage("%s은(는) 모르는 선택지이거나 값이 없습니다." % a)
            flags[a] = rest.pop(0) if takes[a] else True
        else:
            positional.append(a)
    if not positional:
        raise Usage("무엇을 할지 적어 주세요: up, down, status, shell, run, snap, rewind, snaps, doctor, install, uninstall, quarantine, drop")
    what, *args = positional
    allowed = {"up": {"--mount", "--net"}, "down": set(), "status": {"--json"}, "shell": set(), "run": set(), "snap": set(), "rewind": set(), "snaps": {"--json"}, "doctor": {"--json"},
               "install": {"--in-place", "--dir"}, "uninstall": set(), "quarantine": {"--out", "--timeout", "--json"}, "drop": {"--ui", "--serve", "--status", "--json"}}
    count = {"snap": 1, "rewind": 1, "quarantine": 1}.get(what, 0)
    instance = flags.pop("--instance", "main")
    if what not in allowed or set(flags) - allowed[what] or len(args) != count or bool(command) != (what == "run"):
        raise Usage("`%s`을(를) 이렇게 쓸 수는 없습니다." % " ".join(argv)[:200])
    if not re.fullmatch("[a-z0-9][a-z0-9-]{0,31}", instance) or what in ("snap", "rewind") and not re.fullmatch("[a-z0-9][a-z0-9-]{0,31}", args[0]):
        raise Usage("이름은 영어 소문자, 숫자, 빼기표 32자까지입니다.")
    paths = Paths(instance)
    if what == "up":
        if flags.get("--net", "none") not in ("none", "user"):
            raise Usage("--net은 none이나 user입니다.")
        start(paths, flags.get("--mount"), flags.get("--net", "none"))
    elif what == "down":
        s = paths.connect()
        if s:
            pid = json.loads(ask(s, 100, want=200))["machine_pid"]
            with contextlib.suppress(EOFError, OSError):
                ask(s, OFF)
            while os.path.exists("/proc/%d" % pid) and open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()[0] != "Z":
                time.sleep(0.01)
            while paths.connect():
                time.sleep(0.01)
    elif what == "status":
        s = paths.connect()
        d = None
        if s:
            with contextlib.suppress(EOFError, OSError):
                d = json.loads(ask(s, 100, want=200))
        d = d or {"instance": instance, "state": "down", "machine_pid": None, "daemon_pid": None, "accel": None, "socket": None}
        print(json.dumps(d) if flags.get("--json") else d["state"])
    elif what in ("shell", "run"):
        return session(start(paths), command, what == "shell")
    elif what in ("snap", "rewind"):
        error, = struct.unpack("<I", ask(start(paths), SNAP if what == "snap" else REWIND, word(args[0])))
        if error:
            raise Trouble({17: "그 이름은 이미 있습니다.", 2: "그런 이름은 없습니다."}.get(error, os.strerror(error)))
    elif what == "snaps":
        b = ask(start(paths), SNAPS, want=NAMES)
        names, at = [], 4
        for _ in range(struct.unpack("<I", b[:4])[0]):
            n, = struct.unpack_from("<I", b, at)
            names.append(b[at + 4:at + 4 + n].decode())
            at += 4 + n
        print(json.dumps([{"name": n} for n in names]) if flags.get("--json") else "\n".join(names))
    elif what == "doctor":
        d = doctor()
        print(json.dumps(d) if flags.get("--json") else "%s (%s): %s" % (d["mode"], d["accel"], d["why"]))
        return 1 if d["problems"] else 0
    elif what == "install":
        install(flags.get("--dir"))
    elif what == "uninstall":
        uninstall()
    elif what == "quarantine":
        out = flags.get("--out", "")
        if not out.endswith((".pdf", ".png")):
            raise Usage("--out에는 .pdf나 .png로 끝나는 이름을 적어 주세요.")
        try:
            seconds = float(flags.get("--timeout", "10"))
            if not 0 < seconds <= 3600:
                raise ValueError
        except ValueError:
            raise Usage("--timeout에는 초를 적어 주세요.")
        return quarantine(args[0], out, seconds, flags.get("--json"))
    elif what == "drop":
        if flags.get("--ui"):
            say("창은 Windows에만 있습니다. `ondol quarantine`을 써 주세요.")
            return 2
        if flags.get("--serve"):
            serve_drop()
        elif flags.get("--status"):
            s = Paths(".drop").connect()
            d = {"state": "off", "machine_pid": None}
            if s:
                s.sendall(b"stat")
                d = json.loads(s.recv(1000) or b"null") or d
            print(json.dumps(d))
        else:
            raise Usage("drop에는 --ui, --serve, --status 가운데 하나를 적어 주세요.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Usage as e:
        say(str(e))
        sys.exit(2)
    except (Trouble, OSError) as e:
        say(str(e))
        sys.exit(1)

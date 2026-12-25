"""abi.py FOLDER: Linux system calls that v3 is about, one line each.

Like work.py it runs on the host too, and both must print the same."""
import ctypes
import errno
import fcntl
import mmap
import os
import select
import signal
import socket
import struct
import sys
import threading
import time

folder = sys.argv[1]
os.makedirs(folder, exist_ok=True)
libc = ctypes.CDLL(None, use_errno=True)
IN, OUT, ET, HUP, RDHUP, ONESHOT = (select.EPOLLIN, select.EPOLLOUT, select.EPOLLET, select.EPOLLHUP,
                                    select.EPOLLRDHUP, select.EPOLLONESHOT)


def error(f, *args):
    try:
        f(*args)
        return "no error"
    except OSError as e:
        return errno.errorcode[e.errno]


def epoll():
    a, b = socket.socketpair()
    ep = select.epoll()
    ep.register(b, IN | ET)
    out = [ep.poll(0)]
    a.send(b"one")
    out.append([e for _, e in ep.poll(5)])
    out.append(ep.poll(0.02))                   # edge triggered: told once, although nobody has read
    a.send(b"two")
    out.append([e for _, e in ep.poll(5)])
    ep.modify(b, IN)
    out.append([[e for _, e in ep.poll(5)] for _ in range(2)])
    out.append(b.recv(100))
    out.append(ep.poll(0))
    ep.modify(b, IN | OUT | ONESHOT)
    out.append([[e for _, e in ep.poll(0)] for _ in range(2)])
    ep.modify(b, IN | OUT | RDHUP)
    a.close()
    out.append([e for _, e in ep.poll(5)])
    out.append(error(ep.register, b, IN))
    r, w = os.pipe()
    ep.register(r, IN)
    ep.register(w, OUT)
    ep.unregister(b)
    out.append([e for _, e in ep.poll(5)])
    os.close(w)
    out.append([e for _, e in ep.poll(5)])
    inner = select.epoll()
    inner.register(r, IN)
    ep.unregister(r)
    ep.register(inner, IN)
    out.append([e for _, e in ep.poll(5)])
    with open(os.path.join(folder, "plain"), "w") as f:
        out.append(error(ep.register, f, IN))
    os.close(r)
    out.append(ep.poll(0))                      # closing the last descriptor takes it out
    return out


def epoll_wakes():
    ep, r, w = select.epoll(), *os.pipe()
    ep.register(r, IN)
    timer = threading.Timer(0.1, os.write, (w, b"x"))
    timer.start()
    t = time.monotonic()
    got = ep.poll(30)
    took = time.monotonic() - t
    timer.join()                                # a thread that is still there would take the signal of poll()
    return len(got), 0.05 < took < 20


def poll():
    r, w = os.pipe()
    p = select.poll()
    p.register(r, select.POLLIN)
    p.register(w, select.POLLOUT)
    out = [[e for _, e in p.poll(1000)]]
    os.write(w, b"x")
    out.append([e for _, e in p.poll(1000)])
    os.close(w)
    p.unregister(w)
    out.append([e for _, e in p.poll(1000)])
    p.register(w, select.POLLOUT)
    out.append([e for _, e in p.poll(1000)])
    # ppoll with a signal that only gets through while it waits
    signal.signal(signal.SIGUSR1, lambda *_: out.append("handler"))
    signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGUSR1])
    os.kill(os.getpid(), signal.SIGUSR1)
    ts, empty = struct.pack("qq", 30, 0), bytes(8)
    n = libc.syscall(271, None, 0, ts, empty, 8)
    out.append((n, errno.errorcode[ctypes.get_errno()], signal.sigpending()))
    signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGUSR1])
    return out


def eventfd():
    fd = os.eventfd(3, os.EFD_NONBLOCK)
    out = [os.eventfd_read(fd), error(os.eventfd_read, fd)]
    os.eventfd_write(fd, 5)
    os.eventfd_write(fd, 6)
    out.append(os.eventfd_read(fd))
    s = os.eventfd(2, os.EFD_SEMAPHORE | os.EFD_NONBLOCK)
    out += [os.eventfd_read(s), os.eventfd_read(s), error(os.eventfd_read, s)]
    os.eventfd_write(fd, 2**64 - 2)
    out.append(error(os.eventfd_write, fd, 1))
    out.append([e for _, e in select.poll().poll(0)])
    p = select.poll()
    p.register(fd, select.POLLIN | select.POLLOUT)
    out.append([e for _, e in p.poll(0)])
    return out


def timerfd():
    fd = os.timerfd_create(time.CLOCK_MONOTONIC, flags=os.TFD_NONBLOCK)
    out = [error(os.read, fd, 8)]
    t = time.monotonic()
    os.timerfd_settime(fd, initial=0.05, interval=0.02)
    os.set_blocking(fd, True)
    n = int.from_bytes(os.read(fd, 8), "little")
    out.append((n >= 1, time.monotonic() - t >= 0.05))
    time.sleep(0.15)
    out.append(int.from_bytes(os.read(fd, 8), "little") >= 5)
    left, every = os.timerfd_gettime(fd)
    out.append((0 <= left <= 0.02, every))
    ep = select.epoll()
    ep.register(fd, IN)
    out.append([e for _, e in ep.poll(5)])
    os.timerfd_settime(fd, initial=0)
    os.set_blocking(fd, False)
    out += [error(os.read, fd, 8), ep.poll(0.03)]
    out.append(error(os.read, fd, 4))
    return out


def signals():
    out = []
    # SA_RESTART: a read goes on after the handler; without it, EINTR
    r, w = os.pipe()
    seen = []
    signal.signal(signal.SIGALRM, lambda *_: (seen.append(1), os.write(w, b"late") if len(seen) == 2 else None))
    signal.siginterrupt(signal.SIGALRM, False)
    signal.setitimer(signal.ITIMER_REAL, 0.05, 0.05)
    buf = ctypes.create_string_buffer(16)
    # Python's handlers only run between its own instructions, so the restarted read needs a second thread.
    timer = threading.Timer(0.3, os.write, (w, b"data"))
    timer.start()
    n = libc.read(r, buf, 16)
    signal.setitimer(signal.ITIMER_REAL, 0)
    timer.join()
    out.append((n >= 4, buf.raw[:4]))
    while select.select([r], [], [], 0)[0]:
        os.read(r, 100)
    signal.siginterrupt(signal.SIGALRM, True)
    signal.signal(signal.SIGALRM, lambda *_: seen.append(2))
    signal.siginterrupt(signal.SIGALRM, True)
    signal.setitimer(signal.ITIMER_REAL, 0.05)
    ctypes.set_errno(0)
    n = libc.read(r, buf, 16)
    out.append((n, errno.errorcode.get(ctypes.get_errno())))
    # queued real-time signals come lowest number first, each with its value
    first = signal.SIGRTMIN
    signal.pthread_sigmask(signal.SIG_BLOCK, [first, first + 1, signal.SIGUSR2])
    for s in (first + 1, first, first, signal.SIGUSR2, signal.SIGUSR2):
        os.kill(os.getpid(), s)
    got = []
    while info := signal.sigtimedwait([first, first + 1, signal.SIGUSR2], 0):
        got.append((info.si_signo - first if info.si_signo >= first else "usr2", info.si_code, info.si_pid == os.getpid()))
    out.append(got)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, [first, first + 1, signal.SIGUSR2])
    # children: SIGCHLD and how they died
    pid = os.fork()
    if pid == 0:
        signal.signal(signal.SIGSEGV, signal.SIG_DFL)
        import faulthandler
        faulthandler.disable()
        ctypes.string_at(0)
        os._exit(1)
    out.append(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
    return out


def altstack():
    """An endless recursion in C: only a handler on its own stack can say so."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.dup2(w, 2)
        import faulthandler
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        faulthandler.enable()
        faulthandler._stack_overflow()
        os._exit(1)
    os.close(w)
    text = b""
    while part := os.read(r, 4096):
        text += part
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), text.splitlines()[0]


def socketpair():
    out = []
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    a.send(b"one"), a.send(b"three")
    out += [b.recv(100), b.recv(2)]
    a, b = socket.socketpair()
    r, w = os.pipe()
    socket.send_fds(a, [b"fd"], [w])
    os.close(w)
    msg, fds, _, _ = socket.recv_fds(b, 10, 1)
    os.write(fds[0], b"through a passed descriptor")
    os.close(fds[0])
    out += [msg, os.read(r, 100), os.read(r, 100)]
    pid, uid, _ = struct.unpack("3i", a.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    out.append((pid == os.getpid(), uid == os.getuid()))
    a.shutdown(socket.SHUT_WR)
    out.append(b.recv(10))
    b.send(b"still")
    out.append(a.recv(10))
    b.close()
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    a2, b2 = socket.socketpair()
    b2.close()
    out += [error(a2.send, b"x"), a2.recv(1)]
    return out


def sendfile():
    data = bytes(i * 7 % 251 for i in range(200_000))
    path = os.path.join(folder, "send")
    with open(path, "wb") as f:
        f.write(data)
    a, b = socket.socketpair()
    got = bytearray()

    def drain():
        while part := b.recv(65536):
            got.extend(part)
    t = threading.Thread(target=drain)
    t.start()
    with open(path, "rb") as f:
        at = 1000
        while n := os.sendfile(a.fileno(), f.fileno(), at, len(data)):
            at += n
        where = f.tell()
        to = open(path + ".copy", "wb")
        while os.sendfile(to.fileno(), f.fileno(), None, 1 << 20):
            pass
        to.close()
    a.close()
    t.join()
    with open(path + ".copy", "rb") as f:
        return got == data[1000:], where, f.read() == data


def flock():
    path = os.path.join(folder, "lock")
    f, g = open(path, "w"), open(path, "w")
    fcntl.flock(f, fcntl.LOCK_SH)
    out = [error(fcntl.flock, g, fcntl.LOCK_SH | fcntl.LOCK_NB), error(fcntl.flock, g, fcntl.LOCK_EX | fcntl.LOCK_NB)]
    fcntl.flock(f, fcntl.LOCK_UN)
    out.append(error(fcntl.flock, g, fcntl.LOCK_EX | fcntl.LOCK_NB))
    out.append(error(fcntl.flock, f, fcntl.LOCK_SH | fcntl.LOCK_NB))
    pid = os.fork()                             # the child shares the open file and with it the lock
    if pid == 0:
        os._exit(0 if error(fcntl.flock, g, fcntl.LOCK_EX | fcntl.LOCK_NB) == "no error" else 1)
    out.append(os.waitpid(pid, 0)[1])
    timer = threading.Timer(0.1, g.close)
    timer.start()
    out.append(error(fcntl.flock, f, fcntl.LOCK_EX))
    timer.join()
    return out


def pipe2():
    r, w = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
    out = [os.get_inheritable(r), os.get_blocking(r), error(os.read, r, 1)]
    total = 0
    try:
        while True:
            total += os.write(w, bytes(4096))
    except BlockingIOError:
        pass
    out.append(total)
    fcntl.fcntl(w, fcntl.F_SETPIPE_SZ, 1 << 20)
    out.append(fcntl.fcntl(w, fcntl.F_GETPIPE_SZ))
    return out


def tcp():
    s = socket.create_server(("127.0.0.1", 0), backlog=8)
    port = s.getsockname()[1]
    c = socket.socket()
    c.setblocking(False)
    out = [errno.errorcode[c.connect_ex(("127.0.0.1", port))]]
    select.select([], [c], [], 10)
    out.append(c.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR))
    a, peer = s.accept()
    out.append((peer == c.getsockname(), c.getpeername() == ("127.0.0.1", port), a.getsockname() == c.getpeername()))
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    out.append(c.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY))
    out.append((s.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), s.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)))
    out.append(error(c.recv, 1))
    c.setblocking(True)
    c.settimeout(0.05)
    try:
        c.recv(1)
    except TimeoutError:
        out.append("timeout")
    c.settimeout(None)
    c.sendall(b"abcdef")
    out += [a.recv(3, socket.MSG_PEEK), a.recv(2), a.recv(100, socket.MSG_DONTWAIT)]
    data = os.urandom(3_000_000)
    got = bytearray()

    def drain():
        while part := a.recv(1 << 16):
            got.extend(part)
    t = threading.Thread(target=drain)
    t.start()
    c.sendall(data)
    c.shutdown(socket.SHUT_WR)
    t.join()
    out.append(got == data)
    out.append(error(c.send, b"x"))
    a.sendall(b"answer after the end of input")
    out.append(c.recv(100))
    a.close()
    out.append(c.recv(100))
    c.close()
    other = socket.socket()
    out.append(error(other.bind, ("127.0.0.1", port)))
    s.close()
    out.append(error(other.connect, ("127.0.0.1", port)))
    # a reset: closing with unread data, or lingering for zero seconds
    s = socket.create_server(("127.0.0.1", 0))
    c = socket.create_connection(s.getsockname())
    a = s.accept()[0]
    a.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    a.close()
    out.append(error(c.recv, 1))
    out.append(error(s.recv, 1))
    out.append(error(socket.socket().getpeername))
    return out


def udp():
    a, b = socket.socket(type=socket.SOCK_DGRAM), socket.socket(type=socket.SOCK_DGRAM)
    a.bind(("127.0.0.1", 0))
    b.connect(a.getsockname())
    b.send(b"first"), b.send(b""), b.send(b"x" * 20000)
    out = [a.recvfrom(100)[0], a.recvfrom(100)[0], len(a.recvfrom(65536)[0])]
    a.sendto(b"back", b.getsockname())
    out.append(b.recv(2))
    out.append(error(b.send, bytes(70000)))
    a.close()
    b.send(b"to nobody")
    time.sleep(0.05)
    out.append(error(b.recv, 1))
    return out


def proc():
    out = [os.path.samefile("/proc/self/exe", sys.executable), os.readlink("/proc/self/cwd") == os.getcwd()]
    fd = os.open(folder, os.O_RDONLY)
    out.append((str(fd) in os.listdir("/proc/self/fd"), os.readlink("/proc/self/fd/%d" % fd) == os.path.realpath(folder)))
    stat = open("/proc/self/stat").read()
    fields = stat[stat.rindex(")") + 2:].split()
    out.append((int(stat.split()[0]) == os.getpid(), int(fields[1]) == os.getppid(), fields[0], len(fields)))
    maps = open("/proc/self/maps").read()
    out += [name in maps for name in ("[heap]", "[stack]", "r-xp", "rw-p")]
    buf = mmap.mmap(-1, 8192)
    at = ctypes.addressof(ctypes.c_char.from_buffer(buf))
    out.append(any(int(l.split("-")[0], 16) <= at < int(l.split("-")[1].split()[0], 16) for l in
                   open("/proc/self/maps").read().splitlines()))
    info = dict(l.split(":", 1) for l in open("/proc/meminfo").read().splitlines())
    out.append([k in info for k in ("MemTotal", "MemFree", "MemAvailable", "Buffers", "Cached")])
    out.append(open("/proc/cpuinfo").read().count("processor\t:") == os.cpu_count())
    out.append((os.path.isdir("/sys"), os.path.isdir("/sys/devices/system/cpu")))
    out.append([open(n, "rb").read(4) for n in ("/dev/null", "/dev/zero")])
    a, b, c = open("/dev/urandom", "rb").read(32), os.getrandom(32), os.getrandom(32)
    out.append(len({a, b, c, bytes(32)}))
    return out


for test in (epoll, epoll_wakes, poll, eventfd, timerfd, signals, altstack, socketpair, sendfile, flock, pipe2, tcp, udp, proc):
    print(test.__name__, test(), flush=True)

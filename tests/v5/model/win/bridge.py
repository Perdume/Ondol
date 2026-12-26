"""The unix side of ondol.c: runs the model of Linux for a program that wine runs.

    bridge.py ONDOL run FOLDER            FOLDER has args (each ends with a 0) and in; out, err and code are made
    bridge.py ONDOL shell FOLDER          `ondol shell` in a terminal; FOLDER/port says where to talk to it
"""
import fcntl
import os
import pty
import select
import signal
import socket
import struct
import subprocess
import sys
import termios

ondol, what, folder = sys.argv[1:4]
env = {**os.environ, "TERM": "xterm", "LANG": "C.UTF-8", "HOME": "/nonexistent"}


def leave(name, data):
    with open(folder + "/" + name + ".new", "wb") as f:
        f.write(data)
    os.rename(folder + "/" + name + ".new", folder + "/" + name)


if what == "run":
    args = open(folder + "/args", "rb").read().split(b"\0")[:-1]
    with open(folder + "/in", "rb") as i, open(folder + "/out", "wb") as o, open(folder + "/err", "wb") as e:
        code = subprocess.run([ondol, *args], stdin=i, stdout=o, stderr=e, env=env, cwd="/").returncode
    leave("code", b"%d" % code)
else:
    server = socket.create_server(("127.0.0.1", 0))
    leave("port", b"%d" % server.getsockname()[1])
    s, _ = server.accept()
    pid, fd = pty.fork()
    if not pid:
        select.select([], [], [], 0.2)
        os.execve(ondol, [ondol, "shell"], env)
    buf = b""
    while True:
        ready = select.select([s, fd], [], [])[0]
        if fd in ready:
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            s.sendall(data)
        if s in ready:
            data = s.recv(4096)
            if not data:
                os.kill(pid, signal.SIGHUP)
                break
            buf += data
            while len(buf) >= 5:                # 0 and bytes, or 1 and a size
                kind, a, b = struct.unpack("<BHH", buf[:5])
                if kind:
                    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("<4H", a, b, 0, 0))
                    buf = buf[5:]
                elif len(buf) >= 5 + a:
                    os.write(fd, buf[5:5 + a])
                    buf = buf[5 + a:]
                else:
                    break
    leave("code", b"%d" % os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))

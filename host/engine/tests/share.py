#!/usr/bin/env python3
"""The guest's way to the network through the engine (host/engine/src/share.rs), with servers on this host.

    PATH=$PWD/host/engine/tests/as-qemu:$PATH python3 host/engine/tests/share.py

ONDOL_LOSS=100 loses about one of 100 frames in each direction; MIB=4 makes that quicker. Datagrams may be lost then.
Needs an address of this host other than 127.0.0.1. With QEMU's own `user` network in place of the engine, the only
difference is that one can reach 127.0.0.1 through 10.0.2.2 there.
"""
import hashlib
import os
import random
import re
import socket
import sys
import tempfile
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO + "/tests/v5")
import channels  # noqa: E402

SIZE = int(os.environ.get("MIB", "64")) << 20
SMALL = min(SIZE, 20000000)
SCRIPT = r"""
mount -t proc proc /proc; mount -t tmpfs tmpfs /tmp
ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up; route add default gw 10.0.2.2
echo ready
a=@HOST@
echo "down $(nc $a @DOWN@ < /dev/null | sha256sum)"
echo "slow $(nc $a @DOWN@ < /dev/null | (sleep 3; sha256sum))"
head -c @SIZE@ /dev/urandom > /tmp/up; echo "sent $(sha256sum < /tmp/up)"
nc $a @UP@ < /tmp/up | sed 's/^/got /'
for i in $(seq 1 40); do (nc $a @ECHO@ < /bin/busybox | cmp - /bin/busybox && echo same $i) & done; wait
nc -w 5 $a @CLOSED@ < /dev/null; echo "closed $?"
nc -w 5 10.0.2.2 @DOWN@ < /dev/null | wc -c | sed 's/^/router /'
nc -w 5 127.0.0.2 @DOWN@ < /dev/null | wc -c | sed 's/^/self /'
nc $a @RESET@ < /dev/null; echo "reset $?"
echo hello | nc -u -w 2 $a @UDP@ | wc -c | sed 's/^/datagram /'
nc -w 2 $a @HALF@ < /tmp/up > /dev/null; echo "gone $?"
echo finished
sleep 3
poweroff -f
"""


def own_address():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("192.0.2.1", 9))     # nothing is sent
        return s.getsockname()[0]


def server(f):
    s = socket.create_server(("0.0.0.0", 0), backlog=64)

    def accept():
        while True:
            c, _ = s.accept()
            threading.Thread(target=one, args=(c,), daemon=True).start()

    def one(c):
        try:
            with c:
                f(c)
        except OSError:
            pass
    threading.Thread(target=accept, daemon=True).start()
    return s.getsockname()[1]


def main():
    data = random.randbytes(1 << 20) * (SIZE >> 20)
    speeds = []

    def down(c):
        began = time.monotonic()
        c.sendall(data)
        c.shutdown(socket.SHUT_WR)
        c.recv(1)
        speeds.append(SIZE / (1 << 20) / (time.monotonic() - began))

    def up(c):
        h, n = hashlib.sha256(), 0
        while b := c.recv(1 << 16):
            h.update(b)
            n += len(b)
        c.sendall(b"%s %d\n" % (h.hexdigest().encode(), n))     # after the guest has said that it has no more

    def echo(c):
        # Reads only when it has got rid of what it has, so both directions fill up.
        while b := c.recv(1 << 16):
            c.sendall(b)

    def reset(c):
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")

    def half(c):
        c.recv(1000)
        time.sleep(30)      # reads no more

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", 0))

    def datagrams():
        while True:
            _, who = udp.recvfrom(65536)
            udp.sendto(bytes(4000), who)     # in three pieces

    threading.Thread(target=datagrams, daemon=True).start()
    with socket.socket() as s:
        s.bind(("0.0.0.0", 0))
        closed = s.getsockname()[1]
    words = {"SIZE": SMALL, "HOST": own_address(), "DOWN": server(down), "UP": server(up), "ECHO": server(echo), "RESET": server(reset),
             "HALF": server(half), "UDP": udp.getsockname()[1], "CLOSED": closed}
    script = re.sub("@([A-Z]+)@", lambda m: str(words[m[1]]), SCRIPT)
    with tempfile.TemporaryDirectory(prefix="ondol-share-") as folder:
        qemu, _ = channels.boot(folder, script, [], "-nic", "user,model=virtio-net-pci")
        try:
            c = channels.Console(qemu)
            c.wait("finished", 100)
            qemu.wait(20)
        finally:
            qemu.kill()
            qemu.wait()
    lines = c.lines
    sent = next(l for l in lines if l.startswith("sent ")).split()[1]
    right = hashlib.sha256(data).hexdigest()
    wrong = [w for w in ["down %s  -" % right, "slow %s  -" % right, "got %s %d" % (sent, SMALL), "closed 1", "router 0", "self 0",
                         *(["datagram 4000"] if "ONDOL_LOSS" not in os.environ else []), *("same %d" % i for i in range(1, 41))] if w not in lines]
    if wrong or not any(l.startswith("reset ") for l in lines) or any("PANIC" in l for l in lines):
        raise SystemExit("\n".join(lines) + "\nFAIL: missing: %s" % wrong)
    print("to the guest: %.0f MiB/s" % speeds[0])
    print("share: ok")


if __name__ == "__main__":
    main()

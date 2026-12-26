#!/usr/bin/env python3
"""What a program sends just before it closes a socket arrives, even over a wire that loses packets and
even if the program has not read everything itself.

    python3 tests/v3/lastwords.py [--linux] [--count N]

A client that dislikes a certificate says so and closes, with the rest of the server's answer unread.
That ends in RST (RFC 1122, 4.2.2.13).  If the packet with the last words is lost, Linux forgets them
at once, so some are missing there.  Ondol sends them again until the other side has them, and RST after that.
"""
import argparse
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PORT, WORDS, ANSWER = 4545, b"goodbye", 3000

# One line for the shell of the guest.
CLIENT = r"""
import socket, sys, threading
def one(i):
    s = socket.create_connection((sys.argv[1], PORT), 60)
    s.recv(10)
    s.sendall(b"WORDS %04d" % i)
    s.close()
def some(first):
    for i in range(first, COUNT, 8): one(i)
ts = [threading.Thread(target=some, args=(i,)) for i in range(8)]
[t.start() for t in ts]
[t.join() for t in ts]
print("sent")
""".strip().replace("PORT", str(PORT)).replace("WORDS", WORDS.decode())


def serve(count):
    """Prints how many of the connections ended how."""
    listener = socket.create_server(("", PORT), backlog=64)
    print("ready", flush=True)
    ends, lock = {}, threading.Lock()

    def one(c):
        c.settimeout(60)
        got, end = b"", "eof"
        try:
            c.sendall(bytes(ANSWER))
            while b := c.recv(100):
                got += b
        except ConnectionResetError:
            end = "reset"
        except TimeoutError:
            end = "silence"
        kind = "%s, then %s" % ("everything" if re.fullmatch(WORDS + rb" \d{4}", got) else "only %d bytes" % len(got), end)
        with lock:
            ends[kind] = ends.get(kind, 0) + 1

    ts = []
    for _ in range(count):
        ts.append(threading.Thread(target=one, args=(listener.accept()[0],)))
        ts[-1].start()
    [t.join() for t in ts]
    print(ends)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--linux", action="store_true")
    p.add_argument("--count", type=int, default=400)
    p.add_argument("--serve", action="store_true", help=argparse.SUPPRESS)
    args = p.parse_args()
    if args.serve:
        return serve(args.count)
    sys.path.insert(0, HERE)
    import verify_os_v3 as v3
    work = "/tmp/ondol-lastwords-%d" % os.getpid()
    os.makedirs(work)
    v3.log = v3.v1.log = v3.v2.log = lambda *a: None
    ver = v3.Verifier("lastwords", os.path.join(HERE, "refs/linux/mkimage" if args.linux else "mkimage"), work, 1)
    server = None
    try:
        ver.build()
        rates = dict(v3.wire.RATES, loss=0.1)
        ver.gate = "play"
        ver.net = v3.Net(random.randrange(1 << 30), work + "/wire.jsonl", rates)
        shutil.copy(ver.pristine, ver.image)
        ver.installed = False
        ver.boot()
        server = subprocess.Popen(ver.net.enter + [sys.executable, os.path.abspath(__file__), "--serve", "--count", str(args.count)],
                                  stdout=subprocess.PIPE, text=True)
        assert server.stdout.readline() == "ready\n"
        out, _ = ver.vm.run("python3 -c 'exec(%s)' %s" % (json.dumps(CLIENT.replace("COUNT", str(args.count))), v3.wire.HOST_IP), 300)
        ends = eval(server.communicate(timeout=90)[0])
    finally:
        if server and server.poll() is None:
            server.kill()
        ver.drop_machine()
        shutil.rmtree(work, ignore_errors=True)
    print(out.strip()[-300:], ends)
    missing = sum(n for k, n in ends.items() if not k.startswith("everything"))
    print("%d of %d without the last words" % (missing, args.count))
    return 1 if missing and not args.linux else 0


if __name__ == "__main__":
    sys.exit(main())

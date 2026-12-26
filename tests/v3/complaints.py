#!/usr/bin/env python3
"""Whom the kernel tells that the rest of a packet never came: whoever sent a question or a datagram, but nobody
who sent an ICMP error himself (RFC 1122, 3.2.2).

    python3 tests/v3/complaints.py [--linux]

--linux   the reference Linux instead of Ondol
"""
import argparse
import json
import os
import random
import select
import shutil
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, HERE)
import net_adversary as wire  # noqa: E402

QUESTIONS = {"echo request": (1, 8), "timestamp request": (1, 13), "datagram": (17, 0)}
ERRORS = {"unreachable": (1, 3), "source quench": (1, 4), "redirect": (1, 5), "time exceeded": (1, 11), "bad parameter": (1, 12)}
PATIENCE = 40       # Linux waits for 30 seconds, Ondol for 15


def peer():
    """On the other end of the wire: sends the first halves, and says which of them came back in a complaint."""
    ear = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    mouth = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    src, dst = socket.inet_aton(wire.HOST_IP), socket.inet_aton(wire.GUEST_IP)
    first = random.randrange(1, 60000)
    idents = {}
    for i, (name, (protocol, kind)) in enumerate({**QUESTIONS, **ERRORS}.items()):
        idents[first + i] = name
        body = struct.pack("!BBHI", kind, 0, 0, 0) + bytes(40)
        mouth.sendto(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), first + i, 0x2000, 64, protocol, 0, src, dst) + body, (wire.GUEST_IP, 0))
    heard = []
    until = time.monotonic() + PATIENCE
    while (left := until - time.monotonic()) > 0 and select.select([ear], [], [], left)[0]:
        data = ear.recv(70000)
        data = data[(data[0] & 15) * 4:]
        if data[0] == 11 and data[1] == 1 and len(data) >= 28:
            heard.append(idents.get(struct.unpack_from("!H", data, 8 + 4)[0], "something else"))
        if len(heard) >= len(QUESTIONS):
            until = min(until, time.monotonic() + 3)
    print(json.dumps(sorted(heard)))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--linux", action="store_true")
    p.add_argument("--peer", action="store_true")
    args = p.parse_args()
    if args.peer:
        return peer()
    import verify_os_v3 as v3
    work = "/tmp/ondol-complaints-%d" % os.getpid()
    os.makedirs(work)
    ver = v3.Verifier("complaints", os.path.join(HERE, "refs/linux/mkimage" if args.linux else "mkimage"), work, 1)
    v3.log = v3.v1.log = v3.v2.log = lambda *a: None
    try:
        ver.build()
        if ver.failed["image"]:
            sys.exit("image: %s" % ver.failed["image"])
        ver.gate = "complaints"
        ver.net = v3.Net(1, work + "/wire.jsonl", {k: 0.0 for k in wire.RATES})
        shutil.copy(ver.pristine, ver.image)
        ver.boot()
        out = subprocess.run(ver.net.enter + [sys.executable, os.path.abspath(__file__), "--peer"], stdout=subprocess.PIPE, check=True).stdout
    finally:
        ver.drop_machine()
        shutil.rmtree(work, ignore_errors=True)
    heard = json.loads(out)
    good = heard == sorted(QUESTIONS)
    print("%s  complaints about: %s" % ("PASS" if good else "FAIL", ", ".join(heard) or "nothing"))
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())

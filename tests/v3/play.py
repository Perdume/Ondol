#!/usr/bin/env python3
"""Boot the image of verify_os_v3.py and run commands in it, to look at one thing at a time.

    python3 tests/v3/play.py [--linux] [--net] [--calm] [--timeout S] [--dir DIR] COMMAND...

--linux   the reference Linux instead of Ondol    --net    with net_adversary.py on eth0 (--calm: lossless)
A COMMAND that starts with @ runs net_peer.py on the other end of the wire instead.
"""
import argparse
import os
import random
import shutil
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, HERE)
import verify_os_v3 as v3  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--linux", action="store_true")
p.add_argument("--net", action="store_true")
p.add_argument("--calm", action="store_true")
p.add_argument("--timeout", type=float, default=600)
p.add_argument("--dir")
p.add_argument("--quiet", action="store_true")
p.add_argument("commands", nargs="*")
args = p.parse_args()
work = args.dir or "/tmp/ondol-play-%d" % os.getpid()
shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)
ver = v3.Verifier("play", os.path.join(HERE, "refs/linux/mkimage" if args.linux else "mkimage"), work, 1)
real, v3.log = v3.log, (lambda *a: None)
v3.v1.log = v3.v2.log = v3.log
ver.build()
if ver.failed["image"]:
    sys.exit("image: %s" % ver.failed["image"])
ver.gate = "play"
try:
    if args.net:
        rates = {k: 0.0 for k in v3.wire.RATES} if args.calm else None
        ver.net = v3.Net(random.randrange(1 << 30), work + "/wire.jsonl", rates)
    ver.fresh_disk() if not args.net else (shutil.copy(ver.pristine, ver.image), setattr(ver, "installed", False))
    ver.boot()
    for bad in ver.failed["play"]:
        print("setup:", bad)
    for c in args.commands:
        t = time.monotonic()
        if c.startswith("@"):
            print("$", c, "\n", ver.peer(*c[1:].split()), "[%.1f s]" % (time.monotonic() - t), flush=True)
            continue
        out, status = ver.vm.run(c, args.timeout)
        print("$ %s\n%s[%d, %.1f s]" % (c, out, status, time.monotonic() - t), flush=True)
    if args.net:
        r = ver.net.ask(cmd="stats")
        r["tcp"].pop("guest_isn"), r["tcp"].pop("guest_syn_options"), r["tcp"].pop("guest_first_flights")
        print(r)
except v3.Failure as e:
    print("FAILURE", e)
    print(open(work + "/boot1.debugcon.log", errors="replace").read()[-3000:])
finally:
    if ver.vm and ver.vm.proc.poll() is None:
        d = work + "/boot1.debugcon.log"
        if not args.linux and os.path.exists(d):
            print("--- debug console\n" + open(d, errors="replace").read()[-2500:])
    ver.drop_machine()
    if not args.dir:
        shutil.rmtree(work, ignore_errors=True)

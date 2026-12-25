#!/usr/bin/env python3
"""Boot the image of verify_os_v4.py and run commands in it, to look at one thing at a time.

    python3 tests/v4/play.py [--linux] [--gate G13|G14|G15] [--timeout S] [--dir DIR] COMMAND...

--linux   the reference Linux instead of Ondol    --gate   with the machine of that gate
A COMMAND that is the name of a method of the verifier, with a colon in front, runs that instead, and
+FILE puts a file of this machine into /tmp of the guest.
"""
import argparse
import base64
import os
import shutil
import sys
import time
import zlib

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, HERE)
if "--linux" in sys.argv:
    os.environ.setdefault("ONDOL_REF_SABOTAGE", "lazydir")    # fsync() is enough here, and this is much faster
    os.environ["PATH"] = os.path.join(HERE, "tests/v4/large") + ":" + os.environ["PATH"]
import verify_os_v4 as v3  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--linux", action="store_true")
p.add_argument("--gate", default="G14")
p.add_argument("--timeout", type=float, default=600)
p.add_argument("--dir")
p.add_argument("--quiet", action="store_true")
p.add_argument("commands", nargs="*")
args = p.parse_args()
work = args.dir or "/tmp/ondol-play-%d" % os.getpid()
shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)
ver = v3.Verifier("play", os.path.join(HERE, "refs/linux/mkimage" if args.linux else "mkimage"), work, 1, os.path.join(HERE, "refs/linux/ondol-boot" if args.linux else "ondol-boot"))
real, v3.log = v3.log, (lambda *a: None)
v3.v1.log = v3.v2.log = v3.log
ver.gate = args.gate
if args.gate != "G15":
    ver.build()
    if ver.failed["image"]:
        sys.exit("image: %s" % ver.failed["image"])
    ver.gate = args.gate
try:
    if args.gate != "G15":          # that one makes its own disks and machines
        ver.fresh_disk()
        ver.boot()
    for bad in ver.failed[args.gate]:
        print("setup:", bad)
    for c in args.commands:
        t = time.monotonic()
        if c.startswith(":"):
            v3.log = v3.v1.log = v3.v2.log = v3.v3.log = real
            v3.v1.Verifier.check.__globals__["log"] = real
            print("$", c, flush=True)
            exec("ver" + c.replace(":", ".", 1))
            print("[%.1f s]" % (time.monotonic() - t), flush=True)
            continue
        if c.startswith("+"):
            with open(c[1:], "rb") as f:
                text = base64.b64encode(zlib.compress(f.read())).decode()
            name = "/tmp/" + os.path.basename(c[1:])
            ver.vm.run("rm -f %s.z" % name)
            for i in range(0, len(text), 700):
                ver.vm.run("echo %s >> %s.z" % (text[i:i + 700], name))
            ver.vm.run("python3 -c 'import sys, zlib, base64; open(sys.argv[1], \"wb\").write("
                       "zlib.decompress(base64.b64decode(open(sys.argv[1] + \".z\").read())))' " + name)
            continue
        out, status = ver.vm.run(c, args.timeout)
        print("$ %s\n%s[%d, %.1f s]" % (c, out, status, time.monotonic() - t), flush=True)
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

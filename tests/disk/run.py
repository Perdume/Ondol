#!/usr/bin/env python3
"""Boots the kernel's self test on an empty partition and checks the image from outside.

    tests/disk/run.py [WORD ...]     only the devices whose options contain one of the words

Needs qemu-system-x86_64, nasm and Rust. Exit code 0 means that everything was right.
"""
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.realpath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
TARGET = "x86_64-unknown-none"
MANY = 1000 + 4 * 300


def pattern(block):
    words = ((((block << 12 | i) * 0x9E3779B97F4A7C15) & (2**64 - 1)) for i in range(512))
    return struct.pack("<512Q", *words)


def build(out):
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(ROOT, "target", "selftest"))
    subprocess.run(["cargo", "build", "-q", "--release", "--offline", "-p", "ondol-kernel",
                    "--target", TARGET, "--features", "selftest"], cwd=ROOT, env=env, check=True)
    kernel = os.path.join(ROOT, "target", "selftest", TARGET, "release", "ondol-kernel")
    subprocess.run([os.path.join(ROOT, "mkimage"), "--no-fs", "--kernel", kernel, out, "64"], check=True,
                   stderr=subprocess.DEVNULL)


def boot(image, log, device, cpus):
    """Returns the console output, up to the power-off or the panic."""
    qemu = subprocess.Popen(
        ["qemu-system-x86_64", "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-m", "256M", "-smp", str(cpus),
         "-nographic", "-serial", "stdio", "-monitor", "none", "-no-reboot", "-nic", "none",
         "-drive", "file=%s,if=none,id=hd0,format=raw,cache=writeback" % image,
         "-fw_cfg", "name=opt/ondol/selftest,string=disk",
         "-device", device + ",drive=hd0,bootindex=0", "-d", "guest_errors", "-D", log],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    timer = threading.Timer(30, qemu.kill)
    timer.start()
    out = b""
    for line in qemu.stdout:
        out += line
        if b"panic" in line.lower():
            threading.Timer(0.5, qemu.kill).start()  # the rest of the message
    timer.cancel()
    qemu.wait()
    return out.decode(errors="replace")


def check_image(image):
    with open(image, "rb") as f:
        mbr = f.read(512)
        kind, first, count = mbr[450], *struct.unpack_from("<II", mbr, 454)
        assert kind == 0x7F and first % 8 == 0 and count % 8 == 0, "unexpected partition table"
        for block in [*range(1, MANY + 1), count // 8 - 1]:
            f.seek(first * 512 + block * 4096)
            assert f.read(4096) == pattern(block), "block %d did not reach the image" % block
        f.seek(first * 512)
        assert not any(f.read(4096)), "block 0 was written"
        f.seek(first * 512 + (MANY + 1) * 4096)
        rest = f.read((count // 8 - 2 - MANY) * 4096)
        assert not any(rest), "blocks were written that nobody asked for"


# The way verify_os.py starts it, a purely modern device, short queues (two data segments per
# request with 4), and a device without a write cache. The same with four CPUs.
DEVICES = ["virtio-blk-pci", "virtio-blk-pci,disable-legacy=on", "virtio-blk-pci,queue-size=8",
           "virtio-blk-pci,queue-size=4", "virtio-blk-pci,write-cache=off"]
CASES = [(d, cpus) for cpus in (1, 4) for d in DEVICES]


def main():
    cases = [c for c in CASES if not sys.argv[1:] or any(w in c[0] for w in sys.argv[1:])]
    with tempfile.TemporaryDirectory(prefix="ondol-disk-") as d:
        empty = os.path.join(d, "empty.img")
        build(empty)

        def test(i):
            device, cpus = cases[i]
            image, log = os.path.join(d, "%d.img" % i), os.path.join(d, "%d.log" % i)
            shutil.copyfile(empty, image)
            out = boot(image, log, device, cpus)
            try:
                took = re.search(r"selftest: disk: ok in (\d+) ms", out)
                assert took and "selftest: all ok" in out, "the self test did not pass"
                with open(log) as f:
                    assert not f.read().strip(), "QEMU complained about the guest"
                check_image(image)
                return "ok   %d CPU  %s (%s ms)" % (cpus, device, took[1])
            except AssertionError as e:
                return "FAIL %d CPU  %s: %s\n%s" % (cpus, device, e, out[-3000:])

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(test, range(len(cases))))
    print("\n".join(results))
    sys.exit(any(r.startswith("FAIL") for r in results))


if __name__ == "__main__":
    main()

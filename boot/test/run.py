#!/usr/bin/env python3
"""Boot tests for stage2 and mkimage, without the real kernel (docs/BOOT.md section 8).

    boot/test/run.py [-j JOBS] [NAME ...]      run all cases, or those whose name contains NAME

Builds the stand-in kernel at several sizes, boots it with the verifier's QEMU command
line and checks what it reports; then damages images and checks the panic message.
Expected values are computed here from docs/BOOT.md, not taken from the tools crate.
"""
import argparse
import concurrent.futures
import os
import random
import struct
import subprocess
import sys
import tempfile
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ONDOL = os.path.dirname(os.path.dirname(HERE))
WORK = tempfile.mkdtemp(prefix="ondol-boot-")
MIB = 1 << 20
CASES = []


def case(fn):
    CASES.append(fn)
    return fn


def check(ok, what):
    if not ok:
        raise AssertionError(what)


def build_kernel(name, pad=0, reboot=False):
    """Compile the test kernel with `pad` pseudo-random bytes at the end of its image."""
    path = os.path.join(WORK, name)
    data = random.Random(pad).randbytes(pad)
    with open(path + ".pad", "wb") as f:
        f.write(data)
    env = dict(os.environ, PAD=path + ".pad", **({"REBOOT": "1"} if reboot else {}))
    subprocess.run(["rustc", "--edition", "2024", "--target", "x86_64-unknown-none", "-O",
                    "-C", "relocation-model=static", "-C", "panic=abort",
                    "-C", "link-arg=-T" + os.path.join(HERE, "kernel.ld"),
                    "-o", path, os.path.join(HERE, "kernel.rs")], env=env, check=True)
    return path, data


def mkimage(kernel, mib=64, out=None):
    out = out or tempfile.mktemp(suffix=".img", dir=WORK)
    subprocess.run([os.path.join(ONDOL, "mkimage"), "--no-fs", "--kernel", kernel, out, str(mib)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return out


def header(image):
    with open(image, "rb") as f:
        f.seek(64 * 512)
        return bytearray(f.read(512))


def poke(image, offset, data):
    with open(image, "r+b") as f:
        f.seek(offset)
        f.write(data)


def reseal(h):
    """Make a changed kernel header pass its own checksum."""
    h[44:48] = struct.pack("<I", zlib.crc32(bytes(h[:44])))
    return h


def boot(image, machine="pc", cpu="max", memory="256M", disk="virtio", reboot=False, errors=(), timeout=40):
    """Run QEMU until the test kernel exits or stage2 panics. Returns (serial, debugcon, log).

    `errors` lists (sector, once) pairs: reads touching that sector fail, always or only once."""
    base = tempfile.mktemp(prefix="run-", dir=WORK)
    source = "file=%s,format=raw,cache=writeback" % image
    if errors:
        source = "driver=raw,file.driver=blkdebug,file.image.driver=file,file.image.filename=" + image
        for i, (sector, once) in enumerate(errors):
            rule = ",file.inject-error.%d." % i
            source += rule + "event=read_aio" + rule + "sector=%d" % sector + rule + "once=" + ("on" if once else "off")
    drive = {"virtio": ["-drive", source + ",if=none,id=hd0",
                        "-device", "virtio-blk-pci,drive=hd0,bootindex=0"],
             "ide": ["-drive", "file=%s,if=none,id=hd0,format=raw" % image, "-device", "ide-hd,drive=hd0,bootindex=0"]}
    argv = ["qemu-system-x86_64", "-machine", machine, "-accel", "tcg", "-cpu", cpu, "-m", memory, "-smp", "1",
            "-nographic", "-serial", "file:" + base + ".serial", "-monitor", "none", "-nic", "none",
            "-d", "cpu_reset,guest_errors", "-D", base + ".log",
            "-debugcon", "file:" + base + ".dbg", "-global", "isa-debugcon.iobase=0xe9",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=4"] + drive[disk] + ([] if reboot else ["-no-reboot"])

    def text(ext):
        try:
            with open(base + ext, "rb") as f:
                return f.read().decode("latin-1")
        except FileNotFoundError:
            return ""
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    end = time.monotonic() + timeout
    try:
        while p.poll() is None and time.monotonic() < end:
            serial = text(".serial")
            at = serial.find("KERNEL PANIC")
            if at >= 0 and "\n" in serial[at:]:
                time.sleep(0.3)         # it must stay stopped, not reset
                check(p.poll() is None, "stage2 did not stay halted after its panic")
                break
            time.sleep(0.05)
        else:
            check(p.poll() is not None, "timed out; debugcon: " + text(".dbg")[-300:])
            check(p.returncode == 1, "QEMU exit status %d: %s" % (p.returncode, p.stderr.read().decode()))
    finally:
        p.kill()
        p.wait()
        p.stderr.close()
    log = text(".log")
    check("Triple fault" not in log, "triple fault")
    return text(".serial"), text(".dbg"), log


def fnv(data):
    h = 0xCBF29CE484222325
    for b in data:
        h = (h ^ b) * 0x100000001B3 & (1 << 64) - 1
    return h


def check_report(dbg, image, pad, ram=256 * MIB):
    """Compare the test kernel's last report with docs/BOOT.md section 5."""
    check("test kernel panicked" not in dbg and dbg.endswith("done\n"), "no complete report: " + dbg[-300:])
    lines = [l.split("=", 1) for l in dbg[dbg.rindex("stage2: start"):].splitlines() if "=" in l]
    got = {k: v for k, v in lines if k != "e820"}
    e820 = [tuple(int(x, 16) for x in v.split(",")) for k, v in lines if k == "e820"]
    h = header(image)
    entry, load, size, mem = struct.unpack_from("<4Q", h, 8)
    want = {"rsp": 0x7C00, "rbp": 0, "rdi": 0x1000, "cs": 0x18, "ss": 0x10, "ds": 0x10, "es": 0x10, "fs": 0, "gs": 0,
            "idt_limit": 0, "cr0": 0x80010011, "cr3": 0x18000, "cr4": 0x20, "efer": 0xD00,
            "window_identity": 1, "window_direct": 1, "window_kernel": 1, "unmapped": 1,
            "magic": 0x4C4F444E4F, "kernel_pa": 0x200000, "kernel_len": mem, "e820_len": len(e820), "e820_tail": 1, "bss": 1}
    for k, v in want.items():
        check(int(got[k], 0) == v, "%s is %s, expected %#x" % (k, got[k], v))
    check(int(got["rflags"], 0) & 0x600 == 0, "IF or DF is set: " + got["rflags"])
    check(0x7E00 <= int(got["gdt_base"], 0) < 0xFC00, "GDT is outside stage2")
    check(got["pad"] == "%d,%#x" % (len(pad), fnv(pad)), "the end of the kernel image differs in memory")
    usable = sum(n for _, n, kind in e820 if kind & 0xFFFFFFFF == 1)
    check(ram - MIB <= usable <= ram, "usable memory is %d bytes" % usable)
    check(all(kind >> 32 & 1 and n for _, n, kind in e820), "an empty or disabled memory-map entry")
    # The disk side, parsed independently of the tools crate.
    check(h[:8] == b"ONDOLKRN" and load == 0x200000 and mem % 4096 == 0 and size <= mem, "kernel header")
    with open(image, "rb") as f:
        f.seek(65 * 512)
        body = f.read(size)
        check(struct.unpack_from("<2I", h, 40) == (zlib.crc32(body), zlib.crc32(bytes(h[:44]))), "checksums")
        check(body.endswith(pad), "image does not end with the padding")
        f.seek(0)
        mbr = f.read(512)
    active, kind, start, count = mbr[446], mbr[450], *struct.unpack_from("<2I", mbr, 454)
    total = os.path.getsize(image) // 512
    check((active, kind, start % 2048, count % 8) == (0x80, 0x7F, 0, 0), "partition entry")
    check(65 * 512 + size <= start * 512 and total - 8 < start + count <= total, "partition bounds")


def expect_panic(image, message, **kw):
    serial, dbg, _ = boot(image, **kw)
    line = "KERNEL PANIC: %s\r\n" % message
    check(line in serial, "serial says %r" % serial[-200:])
    check(line in dbg, "debug console says %r" % dbg[-200:])
    check("cs=" not in dbg, "the kernel ran anyway")


# ---------------------------------------------------------------- booting

SMALL = [None, None]            # built once in main()


@case
def boots():
    image = mkimage(SMALL[0], 128)
    serial, dbg, _ = boot(image)
    check_report(dbg, image, SMALL[1])
    check("PANIC" not in serial and "stage2" not in serial, "stage2 wrote to the console: %r" % serial)


def sized(name, target):
    def run():
        base = struct.unpack_from("<Q", header(mkimage(SMALL[0])), 24)[0] - len(SMALL[1])
        kernel, pad = build_kernel(name, target - base)
        image = mkimage(kernel)
        size = struct.unpack_from("<Q", header(image), 24)[0]
        check(size == target, "wanted a %d byte kernel, got %d" % (target, size))
        check_report(boot(image)[1], image, pad)
    run.__name__ = name
    case(run)


for n, target in [("size_32k_minus_1", 32767), ("size_32k", 32768), ("size_32k_plus_1", 32769),
                  ("size_sector", 40 * 512), ("size_sector_plus_1", 40 * 512 + 1),
                  ("size_last_chunk", 32768 * 3 + 512), ("size_1m", MIB), ("size_16m", 16 * MIB + 7)]:
    sized(n, target)


@case
def clears_dirty_memory():
    kernel, pad = build_kernel("dirty", 5, reboot=True)
    image = mkimage(kernel)
    dbg = boot(image, reboot=True)[1]
    check(dbg.count("stage2: start") == 2 and "reboot\n" in dbg, "the machine did not reset once")
    check_report(dbg, image, pad)


@case
def boots_on_q35():
    image = mkimage(SMALL[0])
    check_report(boot(image, machine="q35")[1], image, SMALL[1])


@case
def boots_from_ide():
    image = mkimage(SMALL[0])
    check_report(boot(image, disk="ide")[1], image, SMALL[1])


@case
def boots_with_6_gib():
    image = mkimage(SMALL[0])
    check_report(boot(image, memory="6G")[1], image, SMALL[1], 6 << 30)


@case
def retries_failed_reads():
    image = mkimage(SMALL[0])
    errors = [(sector, True) for sector in (1, 1, 64, 64, 70, 70)]
    dbg = boot(image, errors=errors)[1]
    check_report(dbg, image, SMALL[1])


@case
def panics_on_a_truncated_disk():
    kernel, _ = build_kernel("truncated", 3 * MIB)
    image = mkimage(kernel)
    os.truncate(image, 2 * MIB)
    expect_panic(image, "kernel read")


@case
def disk_is_never_written():
    image = mkimage(SMALL[0])
    with open(image, "rb") as f:
        before = zlib.crc32(f.read())
    boot(image)
    with open(image, "rb") as f:
        check(zlib.crc32(f.read()) == before, "the image changed while booting")


# ---------------------------------------------------------------- damage

def damaged(name, message, change, **kw):
    def run():
        image = mkimage(SMALL[0])
        change(image)
        expect_panic(image, message, **kw)
    run.__name__ = "panic_" + name
    case(run)


def flip(offset, bit=0):
    def change(image):
        with open(image, "rb") as f:
            f.seek(offset)
            b = f.read(1)[0]
        poke(image, offset, bytes([b ^ 1 << bit]))
    return change


def edit_header(offset, fmt, value):
    def change(image):
        h = header(image)
        struct.pack_into(fmt, h, offset, value)
        poke(image, 64 * 512, reseal(h))
    return change


def flip_last_byte(image):
    flip(65 * 512 + struct.unpack_from("<Q", header(image), 24)[0] - 1, 7)(image)


damaged("image_first_bit", "bad kernel image", flip(65 * 512))
damaged("image_last_bit", "bad kernel image", flip_last_byte)
damaged("header_magic", "bad kernel header", flip(64 * 512))
damaged("header_unsealed", "bad kernel header", flip(64 * 512 + 32, 3))
damaged("header_checksum", "bad kernel header", flip(64 * 512 + 44))
damaged("load_address", "bad kernel header", edit_header(16, "<Q", 0x300000))
damaged("empty_kernel", "bad kernel header", edit_header(24, "<Q", 0))
damaged("file_larger_than_memory", "bad kernel header", edit_header(32, "<Q", 4096))
damaged("unaligned_memory_size", "bad kernel header", edit_header(32, "<Q", (4 << 20) + 1))
damaged("size_over_4g", "bad kernel header", edit_header(32, "<Q", 1 << 32 | 4 << 20))
damaged("beyond_window", "bad kernel header", edit_header(32, "<Q", 1 << 30))
damaged("entry_low", "bad kernel header", edit_header(8, "<Q", 0x200000))
damaged("entry_before_image", "bad kernel header", edit_header(8, "<Q", 0xFFFFFFFF801FFFFF))
damaged("entry_after_image", "bad kernel header", edit_header(8, "<Q", 0xFFFFFFFF80280000))
damaged("needs_more_memory", "not enough memory", edit_header(32, "<Q", 512 << 20))
damaged("stage2_signature", "bad stage2", flip(512))
damaged("stage2_unreadable", "boot disk read", lambda i: None, errors=[(63, False)])
damaged("header_unreadable", "kernel read", lambda i: None, errors=[(64, False)])
damaged("kernel_unreadable", "kernel read", lambda i: None, errors=[(70, False)])
damaged("small_machine", "not enough memory", lambda i: None, memory="4M")
damaged("cpu_without_long_mode", "cpu lacks long mode", lambda i: None, cpu="qemu32,+sse2,+fxsr,+pae")
damaged("cpu_without_nx", "cpu lacks nx", lambda i: None, cpu="qemu64,-nx")
damaged("cpu_without_sse2", "cpu lacks sse2", lambda i: None, cpu="qemu64,-sse2")
damaged("cpu_without_fxsr", "cpu lacks fxsr", lambda i: None, cpu="qemu64,-fxsr")
damaged("cpu_without_pae", "cpu lacks pae", lambda i: None, cpu="qemu64,-pae")


# ---------------------------------------------------------------- mkimage itself

def run_mkimage(args, **kw):
    return subprocess.run([os.path.join(ONDOL, "mkimage")] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)


@case
def mkimage_is_reproducible_and_concurrent():
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        images = list(pool.map(lambda _: mkimage(SMALL[0], 32), range(3)))
    data = [open(i, "rb").read() for i in images]
    check(data[0] == data[1] == data[2] and len(data[0]) == 32 * MIB, "images differ")


@case
def mkimage_works_from_anywhere():
    d = tempfile.mkdtemp(dir=WORK)
    os.symlink(SMALL[0], d + "/k")
    env = dict(os.environ, RUSTFLAGS="--cfg nonsense -C bogus", CARGO_BUILD_TARGET="nowhere", CDPATH="/tmp")
    r = run_mkimage(["--no-fs", "--kernel", "k", "rel.img", "8"], cwd=d, env=env)
    check(r.returncode == 0, r.stderr.decode())
    check(sorted(os.listdir(d)) == ["k", "rel.img"] and os.path.getsize(d + "/rel.img") == 8 * MIB, str(os.listdir(d)))


@case
def mkimage_leaves_nothing_behind_on_failure():
    d = tempfile.mkdtemp(dir=WORK)
    with open(d + "/old.img", "wb") as f:
        f.write(b"precious")
    k = ["--no-fs", "--kernel", SMALL[0]]
    for args in [k + ["old.img", "1"], k + ["old.img", "0"], k + ["old.img", "x"], k + ["old.img"],
                 ["--no-fs", "--kernel", "/no/such/kernel", "old.img", "8"], ["--no-fs", "--kernel", "/bin/true", "old.img", "8"],
                 ["--bogus", "old.img", "8"], ["--kernel", SMALL[0], "old.img", "8", "/a=/no/such/file"],
                 ["--kernel", SMALL[0], "old.img", "8", "a=/bin/true"], [], k + ["no/such/dir/x.img", "8"]]:
        r = run_mkimage(args, cwd=d)
        check(r.returncode != 0 and r.stderr, "accepted %r" % args)
        check(os.listdir(d) == ["old.img"] and open(d + "/old.img", "rb").read() == b"precious", "%r left a mess" % args)


@case
def mkimage_fills_the_filesystem():
    d = tempfile.mkdtemp(dir=WORK)
    small, big = d + "/small", d + "/big"
    with open(small, "wb") as f:
        f.write(b"some text")
    with open(big, "wb") as f:
        f.write(random.Random(1).randbytes(3 * MIB + 5))
    args = ["--kernel", SMALL[0], "full.img", "16", "/etc/inittab=" + small, "/deep/er/big=" + big]
    r = run_mkimage(args, cwd=d)
    check(r.returncode == 0, r.stderr)
    with open(d + "/full.img", "rb") as f:
        full = f.read()
    with open(mkimage(SMALL[0], 16), "rb") as f:
        empty = f.read()
    check(len(full) == 16 * MIB and full[:MIB] == empty[:MIB], "the boot area depends on the files")
    blocks = {full[i:i + 4096] for i in range(MIB, len(full), 4096)}
    for path in (small, big):
        with open(path, "rb") as f:
            while block := f.read(4096):
                check(block.ljust(4096, b"\0") in blocks, "content of %s is not in the image" % path)
    # Too much for the disk, a name taken twice, a name that is a directory or a device.
    before = sorted(os.listdir(d))
    for more in [["/big%d=%s" % (i, big) for i in range(6)], ["/etc/inittab=" + big],
                 ["/bin=" + small], ["/dev/null=" + small], ["/x/../y=" + small], ["/x/=" + small]]:
        r = run_mkimage(["--kernel", SMALL[0], "other.img", "16"] + args[4:] + more, cwd=d)
        check(r.returncode != 0 and r.stderr, "accepted %r" % more)
        check(sorted(os.listdir(d)) == before, "%r left something behind" % more)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-j", type=int, default=os.cpu_count())
    ap.add_argument("names", nargs="*")
    args = ap.parse_args()
    cases = [c for c in CASES if not args.names or any(n in c.__name__ for n in args.names)]
    SMALL[:] = build_kernel("small", 100)
    mkimage(SMALL[0])                   # build the tools before running in parallel
    failed = 0

    def run(fn):
        start = time.monotonic()
        try:
            fn()
            return fn, None, time.monotonic() - start
        except Exception as e:
            return fn, "%s: %s" % (type(e).__name__, e), time.monotonic() - start
    with concurrent.futures.ThreadPoolExecutor(args.j) as pool:
        for fn, error, took in pool.map(run, cases):
            print("%-4s %-42s %5.1f s%s" % ("FAIL" if error else "ok", fn.__name__, took, "  " + error if error else ""), flush=True)
            failed += bool(error)
    print("%d of %d passed" % (len(cases) - failed, len(cases)))
    if failed:
        print("files kept in " + WORK)
    else:
        subprocess.run(["rm", "-rf", WORK])
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

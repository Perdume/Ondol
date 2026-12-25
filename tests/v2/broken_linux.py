#!/usr/bin/env python3
"""진짜 리눅스를 QEMU 4코어(TCG 여러 스레드)로 띄워 프로그램을 돌린다. 원하면 돌고 있는 커널의 기계어를 고쳐 결함을 심는다.

    broken_linux.py [--break 이름[,이름]] [--smp N] [--cpus N] [--accel ACCEL] [--scale 배율] FILE... -- 명령 [-- 명령 ...]
    broken_linux.py --list

FILE은 게스트의 /bin에 그대로 들어간다. 명령마다 나온 글자와 종료 코드를 찍는다. 끝나는 코드는 모든 명령이 0이면 0, 아니면 1.
커널은 $ONDOL_REF_CACHE(기본 ~/.cache/ondol-ref)/smp에 받아 둔다(우분투 6.8.0-163-generic. 고칠 자리의 원래 바이트를 확인하고 나서 고친다).
필요한 것: qemu-system-x86, cpio, apt-get download가 되는 네트워크(처음 한 번).
"""
import argparse
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(os.environ.get("ONDOL_REF_CACHE", os.path.expanduser("~/.cache/ondol-ref")), "smp")
KVER = "6.8.0-163-generic"
RET, RET0 = "c3", "31c0c3"
# 이름: (설명, [(심볼, 거리, 원래 바이트, 새 바이트)]). 원래 바이트가 None이면 확인하지 않음
BREAKS = {
    "no-shootdown": ("여러 코어가 쓰는 주소 공간의 TLB를 아무 데서도 비우지 않음", [("native_flush_tlb_multi", 0, None, RET)]),
    "no-remote-flush": ("IPI를 받은 코어가 아무것도 안 비움", [("flush_tlb_func", 0x6b, "742e", "9090")]),
    "no-ack": ("IPI를 보내고 기다리지 않음", [("native_flush_tlb_multi", 0x2c, "b901000000", "b900000000")]),
    "first-page-only": ("범위의 첫 페이지만 비움", [("flush_tlb_func", 0x24e, "72d9", "9090")]),
    "no-local-flush": ("부른 코어 자신의 TLB를 비우지 않음", [("flush_tlb_func", 0x5c, "743d", "7414")]),
    "no-futex-wake": ("FUTEX_WAKE가 아무도 안 깨움", [("futex_wake", 0, None, RET0)]),
    "locks-leak": ("프로세스가 끝나거나 닫아도 락이 남음", [("locks_remove_posix", 0, None, RET)]),
    "locks-ignored": ("락이 늘 잡힌 것처럼 답하고 기록하지 않음", [("posix_lock_inode", 0, None, RET0)]),
}
INIT = """#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t devtmpfs dev /dev 2>/dev/null
echo 1 > /proc/sys/kernel/printk
stty -echo; PS1=; echo "@@READY@@"
exec sh
"""


def fetch():
    if not os.path.exists(CACHE + "/System.map"):
        os.makedirs(CACHE, exist_ok=True)
        with tempfile.TemporaryDirectory() as tmp:
            for pkg in ("linux-image-", "linux-modules-"):
                subprocess.run(["apt-get", "download", pkg + KVER], cwd=tmp, check=True, stdout=subprocess.DEVNULL)
            for deb in os.listdir(tmp):
                subprocess.run(["dpkg-deb", "-x", deb, "x"], cwd=tmp, check=True)
            shutil.copy(tmp + "/x/boot/vmlinuz-" + KVER, CACHE + "/vmlinuz")
            shutil.copy(tmp + "/x/boot/System.map-" + KVER, CACHE + "/System.map")


def initrd(files, tmp):
    root = tmp + "/root"
    for d in ("bin", "dev", "proc", "sys", "tmp"):
        os.makedirs(root + "/" + d)
    for src in [os.path.join(HERE, "../../targets/busybox")] + files:
        dst = root + "/bin/" + os.path.basename(src)
        shutil.copy(src, dst)
        os.chmod(dst, 0o755)
    with open(root + "/init", "w") as f:
        f.write(INIT)
    os.chmod(root + "/init", 0o755)
    subprocess.run("find . | cpio -o -H newc --quiet > ../initrd", shell=True, cwd=root, check=True)
    return tmp + "/initrd"


class Gdb:
    """QEMU gdbstub에 메모리를 읽고 쓰는 만큼만."""

    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(path)
        self.s.settimeout(20)
        self.buf = b""
        self.cmd("?")

    def cmd(self, c):
        self.s.sendall(b"+$%s#%02x" % (c.encode(), sum(c.encode()) & 255))
        while True:
            m = re.search(rb"\$([^#]*)#..", self.buf)
            if m:
                self.buf = self.buf[m.end():]
                return m.group(1).decode()
            self.buf += self.s.recv(65536)

    def patch(self, name):
        syms = {}
        with open(CACHE + "/System.map") as f:
            for line in f:
                a, _, s = line.split()
                syms.setdefault(s, int(a, 16))
        for sym, off, old, new in BREAKS[name][1]:
            at, n = syms[sym] + off, len(new) // 2
            have = self.cmd("m%x,%x" % (at, n))
            if len(have) != 2 * n or (old and have != old):
                sys.exit("%s+%#x holds %s, not %s" % (sym, off, have, old))
            if self.cmd("M%x,%x:%s" % (at, n, new)) != "OK" or self.cmd("m%x,%x" % (at, n)) != new:
                sys.exit("could not patch " + sym)

    def close(self):
        self.s.sendall(b"+$D#44")
        time.sleep(0.2)
        self.s.close()


class Guest:
    def __init__(self, a, files, tmp):
        self.scale = a.scale
        self.gdb = tmp + "/gdb"
        cmdline = "console=ttyS0 nokaslr panic=-1 quiet" + (" nopti" if a.brk else "") + (" maxcpus=%d" % a.cpus if a.cpus else "")
        self.p = subprocess.Popen(
            ["qemu-system-x86_64", "-machine", "pc", "-accel", a.accel, "-cpu", "max", "-m", "512M", "-smp", str(a.smp),
             "-nographic", "-serial", "stdio", "-monitor", "none", "-no-reboot", "-nic", "none",
             "-kernel", CACHE + "/vmlinuz", "-initrd", initrd(files, tmp), "-append", cmdline,
             "-gdb", "unix:%s,server=on,wait=off" % self.gdb],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.out = b""
        self.until(rb"@@READY@@\r?\n", 180)

    def until(self, rx, limit):
        end = time.monotonic() + limit * self.scale
        while True:
            m = re.search(rx, self.out)
            if m:
                text, self.out = self.out[:m.start()], self.out[m.end():]
                return text.decode(errors="replace").replace("\r", ""), m
            if time.monotonic() > end or not self.pump():
                sys.exit("guest stopped answering:\n" + self.out.decode(errors="replace")[-3000:])

    def pump(self):
        if select.select([self.p.stdout], [], [], 1)[0]:
            got = os.read(self.p.stdout.fileno(), 65536)
            self.out += got
            return bool(got)
        return True

    def run(self, cmd, limit=200):
        self.p.stdin.write(('%s; echo "@@END"" $?@@"\n' % cmd).encode())
        self.p.stdin.flush()
        text, m = self.until(rb"@@END (\d+)@@\r?\n", limit)
        return text, int(m.group(1))


def main():
    if "--list" in sys.argv:
        return print("\n".join("%-16s %s" % (k, v[0]) for k, v in BREAKS.items()))
    argv, cmds = sys.argv[1:], []
    while "--" in argv:
        i = len(argv) - 1 - argv[::-1].index("--")
        argv, cmds = argv[:i], [" ".join(argv[i + 1:])] + cmds
    ap = argparse.ArgumentParser()
    ap.add_argument("--break", dest="brk", default="")
    ap.add_argument("--smp", type=int, default=4)
    ap.add_argument("--cpus", type=int, default=0, help="maxcpus=")
    ap.add_argument("--accel", default="tcg,thread=multi")
    ap.add_argument("--scale", type=float, default=1)
    ap.add_argument("files", nargs="+")
    a = ap.parse_args(argv)
    fetch()
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        g = Guest(a, a.files, tmp)
        try:
            if a.brk:
                gdb = Gdb(g.gdb)
                for name in a.brk.split(","):
                    gdb.patch(name)
                gdb.close()
            for c in cmds:
                t = time.monotonic()
                text, rc = g.run(c)
                bad |= rc != 0
                print("$ %s\n%s[exit %d, %.1fs]" % (c, text, rc, time.monotonic() - t), flush=True)
        finally:
            g.p.kill()
            g.p.wait()
    return bad


if __name__ == "__main__":
    sys.exit(main())

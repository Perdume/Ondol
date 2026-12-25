#!/usr/bin/env python3
"""Where is everybody? Shows the kernel stacks of all tasks in a running Ondol machine.

    tests/hang.py [--kernel ELF] [PID ...]      PIDs of QEMU; all QEMUs of this user if none

For a machine that hangs: nothing is asked of the guest, its memory is read from the outside. The
kernel must be the ELF that the machine runs. A task that sleeps shows where it went to sleep; one
that runs in the kernel shows what is left of its calls, newest guess first. Programs in user mode
show nothing.
"""
import argparse
import collections
import os
import re
import struct
import subprocess
import sys

ONDOL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ELF = os.path.join(ONDOL, "target", "x86_64-unknown-none", "release", "ondol-kernel")
KERNEL = 0xffffffff80000000
STACKS = 0xffffd00000000000
SLOT_PAGES = 9          # one unmapped, eight of stack
ADDR = 0x000ffffffffff000


class Kernel:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.raw = f.read()
        self.segments = []
        phoff, n = struct.unpack_from("<Q", self.raw, 32)[0], struct.unpack_from("<H", self.raw, 56)[0]
        for i in range(n):
            kind, flags, off, va, _, size = struct.unpack_from("<IIQQQQ", self.raw, phoff + 56 * i)
            if kind == 1:
                self.segments.append((va, off, size, flags))
        self.names, self.by_name = [], {}
        for line in subprocess.check_output(["nm", "-n", path], text=True).splitlines():
            at, kind, name = line.split(" ", 2)
            self.by_name[name] = int(at, 16)
            if kind in "tT":
                self.names.append((int(at, 16), name))
        self.lines = {}

    def bytes(self, va, n):
        for at, off, size, _ in self.segments:
            if at <= va and va + n <= at + size:
                return self.raw[off + va - at:off + va - at + n]
        return b""

    def find(self, part):
        return next(at for name, at in self.by_name.items() if part in name)

    def called(self, ret):
        """The target of the direct call that returns to `ret`, True for another call, else None."""
        code = self.bytes(ret - 7, 7) if self.names[0][0] <= ret - 7 else b""
        if len(code) < 7:
            return None
        if code[2] == 0xe8:
            return ret + struct.unpack("<i", code[3:])[0] & (1 << 64) - 1
        # call r/m64 in its various lengths
        for n in range(2, 8):
            if n <= 7 and code[7 - n] == 0xff and code[8 - n] >> 3 & 7 == 2:
                return True
        return None

    def explain(self, addresses):
        """Function and line for each return address, inlined callers included."""
        new = [a for a in set(addresses) if a not in self.lines]
        if new:
            out = subprocess.run(["llvm-symbolizer", "--obj=" + self.path, "--demangle", "--inlines", "--basenames"],
                                 input="".join("%#x\n" % (a - 1) for a in new), text=True, capture_output=True).stdout
            for a, block in zip(new, out.split("\n\n")):
                rows = block.strip().split("\n")
                self.lines[a] = [(re.sub(r"::h[0-9a-f]{16}$|<|>|ondol_kernel::", "", f), l.rsplit(":", 1)[0])
                                 for f, l in zip(rows[::2], rows[1::2])]
        return [self.lines[a] for a in addresses]


class Machine:
    def __init__(self, pid, kernel):
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            argv = f.read().decode().split("\0")
        m = re.match(r"(\d+)([MG]?)", argv[argv.index("-m") + 1])
        self.size = int(m[1]) << {"": 20, "M": 20, "G": 30}[m[2]]
        self.mem = open("/proc/%d/mem" % pid, "rb", 0)
        # The guest's memory is the mapping that has the kernel in the right place.
        va, _, _, _ = kernel.segments[0]
        want = kernel.bytes(va, 256)
        self.base = None
        with open("/proc/%d/maps" % pid) as f:
            for line in f:
                lo, hi = (int(x, 16) for x in line.split()[0].split("-"))
                if hi - lo >= self.size:
                    self.mem.seek(lo + va - KERNEL)
                    if self.mem.read(256) == want:
                        self.base = lo
        if self.base is None:
            raise SystemExit("PID %d: does not run this kernel (give the right one with --kernel)" % pid)
        # It is somewhere else after every start, but not in physical memory. The first trap stub's
        # address in the kernel's own list says where.
        stubs = kernel.by_name["trap_stubs"]
        self.moved = (struct.unpack("<Q", self.read(stubs - KERNEL, 8))[0]
                      - struct.unpack("<Q", kernel.bytes(stubs, 8))[0])

    def read(self, pa, n):
        if pa + n > self.size:
            return bytes(n)
        self.mem.seek(self.base + pa)
        return self.mem.read(n)

    def table(self, pa):
        return struct.unpack("<512Q", self.read(pa & ADDR, 4096))

    def stacks(self, root):
        """The mapped kernel stacks: (address of the lowest page, content)."""
        pages = {}
        top = self.table(root)[STACKS >> 39 & 511]
        for i, l3 in enumerate(self.table(top) if top & 1 else ()):
            for j, l2 in enumerate(self.table(l3) if l3 & 1 else ()):
                for k, l1 in enumerate(self.table(l2) if l2 & 1 else ()):
                    if l1 & 1:
                        pages[(i << 18 | j << 9 | k)] = l1
        for slot in sorted({p // SLOT_PAGES for p in pages}):
            first = slot * SLOT_PAGES + 1
            if all(first + i in pages for i in range(8)):
                yield STACKS + first * 4096, b"".join(self.read(pages[first + i] & ADDR, 4096) for i in range(8))


def chains(kernel, base, data, switch, moved):
    """Calls that lead down from the top of a stack, by following saved frame pointers.

    Below the current end of the stack there may be remains of earlier calls that look the same.
    """
    words = [w - moved if w >> 31 == 0x1ffffffff else w for w in struct.unpack("<%dQ" % (len(data) // 8), data)]
    top = base + len(data)
    found = []
    for i in range(1, len(words)):
        # `context_switch` was called here, with the caller's frame pointer pushed last.
        if words[i] >> 31 == 0x1ffffffff and kernel.called(words[i]) == switch:
            calls, rbp = [words[i]], words[i - 1]
            while base <= rbp < top - 8 and rbp % 8 == 0:
                nxt, ret = words[(rbp - base) // 8], words[(rbp - base) // 8 + 1]
                if ret >> 31 != 0x1ffffffff:
                    break
                calls.append(ret)
                if nxt <= rbp:
                    rbp = nxt or top
                    break
                rbp = nxt
            if rbp == 0 or rbp >= top - 512:
                found.append(tuple(calls))
    if found:
        return found
    # Never slept, or runs: any return address may be real.
    calls = [w for w in words if w >> 31 == 0x1ffffffff and kernel.called(w)]
    return [tuple(calls[:40])] if calls else []


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernel", default=ELF)
    ap.add_argument("pids", nargs="*", type=int, metavar="PID")
    args = ap.parse_args()
    kernel = Kernel(args.kernel)
    switch = kernel.by_name["context_switch"]
    pids = args.pids or [int(p) for p in subprocess.run(["pgrep", "-u", str(os.getuid()), "-f", "^qemu-system-x86_64"],
                                                       capture_output=True, text=True).stdout.split()]
    for pid in pids:
        m = Machine(pid, kernel)
        root = struct.unpack("<Q", m.read(kernel.find("KERNEL_PML4") - KERNEL, 8))[0]
        groups = collections.OrderedDict()
        for base, data in m.stacks(root):
            for calls in chains(kernel, base, data, switch, m.moved)[-2:][::-1]:
                groups.setdefault(calls, []).append((base - STACKS) // (SLOT_PAGES * 4096))
        print("== QEMU %d" % pid)
        for calls, slots in groups.items():
            print("-- %d time%s, stack %s" % (len(slots), "s" * (len(slots) != 1), " ".join(map(str, slots[:12]))))
            for frames in kernel.explain(calls):
                for name, line in frames:
                    print("     %-60s %s" % (name[:60], line))
        if not groups:
            print("   no task is in the kernel")


if __name__ == "__main__":
    sys.exit(main())

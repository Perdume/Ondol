#!/usr/bin/python3
"""ondol-update and ondol-boot-confirm of the reference system.  Contract: docs/CONTRACT_V4.md, 4.4."""
import os
import sys

sys.path.insert(0, "/etc/ref")
import ab  # noqa: E402


class File:
    def __init__(self, path, write=False):
        self.fd = os.open(path, os.O_RDWR if write else os.O_RDONLY)

    def read(self, offset, length):
        out = b""
        while len(out) < length and (b := os.pread(self.fd, length - len(out), offset + len(out))):
            out += b
        return out

    def write(self, offset, data):
        while data:
            n = os.pwrite(self.fd, data, offset)
            data, offset = data[n:], offset + n

    def flush(self):
        os.fsync(self.fd)


with open("/etc/ref/sabotage") as f:
    broken = f.read().strip().split(",")
words = dict(w.split("=", 1) for w in open("/proc/cmdline").read().split() if w.startswith("ondol."))
trial, slot = words["ondol.trial"] == "1", int(words["ondol.slot"])


def update(path):
    disk = ab.Disk(File("/dev/vda", True))
    target = 1 - slot
    start, room = disk.parts[1 + target]
    source = File(path)
    if "nosignature" in broken:
        ab.verify = lambda *a: True
    package = ab.Package(source.read, disk.key, room)
    if "writefirst" in broken:
        disk.disk.write(start, source.read(0, ab.BLOCK))
    if "nohash" not in broken:
        package.check()
    if package.epoch < disk.meta.security and "norollbackcheck" not in broken:
        raise ab.Refused("security epoch %d is older than %d" % (package.epoch, disk.meta.security))
    if trial and disk.meta.pending == slot:
        raise ab.Refused("this system is on trial itself")
    if "metafirst" in broken:
        disk.commit(pending=target, tries=3, pending_epoch=disk.meta.epoch + 1)
    if "inplace" in broken:
        start, _ = disk.parts[1 + slot]
    for at in range(0, package.size, ab.MIB):
        disk.disk.write(start + at, source.read(at, min(ab.MIB, package.size - at)))
    if "noflush" not in broken:
        disk.disk.flush()
    if "metafirst" not in broken:
        disk.commit(pending=target, tries=3, pending_epoch=disk.meta.epoch + 1)
    print("installed %s slot %s" % (package.version, "AB"[target]))


def confirm():
    disk = ab.Disk(File("/dev/vda", True))
    if not trial or disk.meta.pending != slot:
        return
    security = max(disk.meta.security, disk.package(slot).epoch)
    if "keepsecurity" in broken:
        security = disk.meta.security
    if "twosteps" in broken:
        disk.commit(active=slot)
    disk.commit(active=slot, pending=ab.NONE, tries=0, epoch=int(words["ondol.epoch"]), pending_epoch=0, security=security)


try:
    if os.path.basename(sys.argv[0]) == "ondol-boot-confirm":
        confirm()
    elif len(sys.argv) == 2:
        update(sys.argv[1])
    else:
        sys.exit("usage: ondol-update FILE")
except (ab.Refused, OSError) as e:
    print("refused: %s" % e, file=sys.stderr)
    sys.exit(1)

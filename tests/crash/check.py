#!/usr/bin/env python3
"""Check the filesystem of a disk image against docs/FS.md, or list it.

    python3 tests/crash/check.py [--list] IMAGE...
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ofs  # noqa: E402


def volume(path):
    """The root filesystem of a disk image."""
    f = open(path, "rb")                                # noqa: SIM115 (lives as long as the volume)
    first, blocks = ofs.partition(lambda at, count: os.pread(f.fileno(), count, at))
    if first + blocks * ofs.BLOCK > os.path.getsize(path):
        raise ofs.Unreadable("the partition is bigger than the disk")
    vol = ofs.Volume(lambda block: os.pread(f.fileno(), ofs.BLOCK, first + block * ofs.BLOCK), blocks)
    vol.file = f
    return vol


def main():
    paths = [a for a in sys.argv[1:] if a != "--list"]
    if not paths:
        sys.exit(__doc__.strip())
    status = 0
    for path in paths:
        try:
            vol = volume(path)
            problems = vol.check()
        except ofs.Unreadable as why:
            vol, problems = None, [str(why)]
        if vol and "--list" in sys.argv:
            for name, node in sorted(vol.tree().items()):
                extra = " -> " + os.fsdecode(node.target) if node.kind == ofs.LNK else ""
                size = "%d:%d" % (node.rdev >> 8, node.rdev & 255) if node.rdev else node.size
                print("%06o %3d %d:%d %10s %s%s" % (node.mode, node.nlink, node.uid, node.gid, size, name, extra))
        for problem in problems[:50]:
            print("%s: %s" % (path, problem))
        if vol:
            print("%s: %d files, %d transactions to replay, %d deleted but open, %s" % (
                path, len(vol.inodes), vol.transactions, len(vol.orphans),
                "%d PROBLEMS" % len(problems) if problems else "clean"))
        status |= bool(problems)
    sys.exit(status)


if __name__ == "__main__":
    main()

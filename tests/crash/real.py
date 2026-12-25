#!/usr/bin/env python3
"""The real filesystem crate without the kernel, and a power cut at every flush.

    python3 tests/crash/real.py [--work random|shell|sql] [--seeds 0:100] [--calls 150] [--blocks 1024]
                                [--threads 4]

random makes its calls up, shell and sql make those that the real busybox and
sqlite3 made on this machine for random commands and random transactions.
With --threads several threads make random calls at the same time, in the same folder, on a
file that all of them write to, on one that all of them have mapped, and on a few that they
delete, rename and cut under each other's hands. They take turns as the seed decides
(driver/src/turns.rs).

The crate only runs the calls. What the disk should then contain is decided by
expect.py, and the disk is read by ofs.py, which was written from docs/FS.md.
"""
import argparse
import multiprocessing
import os
import random
import struct
import subprocess
import sys
import tempfile
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ofs  # noqa: E402
from calls import random_ops  # noqa: E402
from expect import PAGE, SHARE, Crowd, History, Namespace, observe  # noqa: E402
from explore import FORGETTABLE, Explorer, Report, without_flushes  # noqa: E402
from guest import Ledger, Script, sql_batches  # noqa: E402
from recording import NEVER, Recording  # noqa: E402

TARGET = os.environ.get("CARGO_TARGET_DIR") or os.path.join(tempfile.gettempdir(), "ondol-crash-driver")


def build():
    env = {**os.environ, "CARGO_TARGET_DIR": TARGET}
    subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=os.path.join(HERE, "driver"), env=env, check=True)


class Broken(Exception):
    """The driver has ended with an error."""


def driver(*args, calls=()):
    """calls has a list for each thread."""
    data = b"".join(struct.pack("<II", i, len(op)) + b"".join(
        struct.pack("<I", len(f)) + f for f in (x if isinstance(x, bytes) else str(x).encode() for x in op))
        for i, mine in enumerate(calls) for op in mine)
    done = subprocess.run([os.path.join(TARGET, "release", "crash-driver"), *map(str, args)], input=data,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if done.returncode:
        raise Broken("the driver ended with %d: %s" % (done.returncode, done.stderr.decode()[-600:].strip()))
    return done.stdout


def load(path):
    """{block: data} of a disk image, without the blocks of zeros."""
    with open(path, "rb") as f:
        blocks = enumerate(iter(lambda: f.read(ofs.BLOCK), b""))
        return {i: data for i, data in blocks if data != ofs.ZERO}


class Run:
    """Mount a disk given as {block: data} and make the calls, with memory for so many pages.

    log      the recording. Its marks are the number of calls that have returned or, with several
             threads, a tuple of such numbers and whether everything has been synced after that
    times    for each thread [begun, returned] of its calls, on the clock of the recording
    errors   [(thread, call, errno)], where the mount is call 0
    wrong    what a thread has read and did not expect
    refused  how many calls had to be repeated with more memory
    """

    def __init__(self, image, blocks, calls=((),), pages=None, seed=0):
        self.threads = threads = len(calls)
        self.log, self.times, self.errors = Recording(image.get, blocks), [[] for _ in range(threads + 1)], []
        self.wrong, self.refused = [], 0
        with tempfile.NamedTemporaryFile(dir="/dev/shm" if os.path.isdir("/dev/shm") else None) as f:
            f.truncate(blocks * ofs.BLOCK)
            for block, data in image.items():
                os.pwrite(f.fileno(), data, block * ofs.BLOCK)
            report = driver("run", f.name, threads, seed, *([pages] if pages else []), calls=calls)
        self._parse(report)

    def disk(self):
        """What is on the disk after this, if the power stays on."""
        image = {b: self.log.base(b) for b in range(self.log.blocks) if self.log.base(b) is not None}
        for _, _, offset, data in self.log.writes:
            image[offset // ofs.BLOCK] = data
        return image

    def _parse(self, report):
        log, under_way, at = self.log, {}, 0

        def number(size=4):
            nonlocal at
            at += size
            return int.from_bytes(report[at - size:at], "little")
        while at < len(report):
            kind = number(1)
            if kind == ord("W"):
                request, block = number(), number(8)
                under_way.setdefault(request, []).append(log.sent(block * ofs.BLOCK, report[at:at + ofs.BLOCK]))
                at += ofs.BLOCK
            elif kind == ord("F"):
                under_way[number()] = [log.sent()]
            elif kind in b"wf":
                moment = log.tick()
                for entry in under_way.pop(number(), ()):
                    entry[1] = moment
            elif kind == ord("G"):
                log.read(number(8) * ofs.BLOCK, ofs.BLOCK)
            elif kind == ord("C"):
                self.times[number()].append([log.tick(), NEVER])
            elif kind == ord("R"):
                self._returned(number(), number())
            elif kind == ord("N"):
                self.refused += 1
            elif kind == ord("X"):
                size = number()
                self.wrong.append(report[at:at + size].decode())
                at += size
            else:
                raise ValueError("the report of the driver has %r at %d" % (kind, at - 1))

    def _returned(self, thread, errno):
        self.times[thread][-1][1] = self.log.tick()
        done = [sum(end != NEVER for _, end in mine) for mine in self.times[:-1]]
        self.log.mark((*done, thread == self.threads and any(done)) if self.threads > 1 else done[0])
        if errno:
            self.errors.append((thread, len(self.times[thread]) if thread < self.threads else 0, errno))


def formatted(blocks):
    with tempfile.NamedTemporaryFile() as f:
        f.truncate(blocks * ofs.BLOCK)
        driver("format", f.name)
        return load(f.name)


class During:
    """An oracle whose marks were set by a traced program, for a run that is marked after every call."""

    def __init__(self, oracle, marks):
        self.oracle, self.marks = oracle, sorted((calls, mark) for mark, calls in marks.items())

    def classify(self, vol):
        return self.oracle.classify(vol)

    def accept(self, found, done):
        return self.oracle.accept(found, max((mark for calls, mark in self.marks if calls <= (done or 0)), default=0))


def work(kind, seed, count, blocks):
    """(calls, oracles)"""
    if kind == "random":
        ops = random_ops(random.Random(seed), count, room=min(blocks, 8192) * 2 // 3, more=True)
        return ops, [History(ops)]
    if kind == "shell":
        ops = Script.random(seed, count).ops
        return ops, [History(ops)]
    ledger = Ledger(sql_batches(seed, count), path="/ledger.db")
    traced = ledger.traced()
    return traced.ops, [History(traced.ops), During(ledger, traced.marks)]


def quarrel(rng):
    """A call on one of the files that all threads fight over."""
    path, other = rng.choice(("/q0", "/q1", "/q2")), rng.choice(("/q0", "/q1", "/q2"))
    offset = rng.choice((0, 4096, rng.randrange(100_000)))
    what = rng.choice(("create", "create", "unlink", "link", "rename", "write", "write", "write", "truncate", "truncate",
                       "fsync", "read", "hold", "map", "map", "map", "store", "store", "store", "release", "release"))
    args = {"create": (path,), "unlink": (path,), "fsync": (path,), "hold": (path,), "read": (path, offset),
            "link": (path, other), "rename": (path, other), "truncate": (path, offset),
            "write": (path, offset, rng.randbytes(1) * rng.choice((1, 4096, rng.randrange(1, 40_000)))),
            "map": (path, rng.choice((0, 0, 1, offset // 4096))), "store": (rng.randrange(4096), b"q"),
            "release": (rng.randrange(9),)}
    return ("quarrel", what, *args[what])


def crowded(rng, ops, start, page, others, last):
    """The calls of one of several threads: now and then it writes its share of the common file,
    works on its page of the mapped one, or looks whether a file still reads as it left it. `last`
    is whether the mapped file ends in its page. Gives the calls and the start with the share."""
    start = Namespace.of({**start.snapshot(), "/~": ("f", 0o644, start.share, "/~")})
    world, out, mapped = start.copy(), [], []
    # Each time some kinds of calls are frequent and some do not happen at all.
    common, direct, fights, looks = (rng.choice((0, 0.2, 0.5, 0.7)) for _ in range(4))
    places = rng.sample((0, 2047, 3000, 4095), rng.choice((1, 1, 2, 4)))
    kinds = "map", "store", "unmap", "write", "fsync", "truncate"
    weights = [rng.choice(some) for some in ((1, 5), (10, 30), (0, 5, 20), (0, 3), (2, 10, 20), (0, 3) if last else (0,))]
    for op in ops:
        more = [op]
        if rng.random() < common:
            more.append(("write", "/~", 0, rng.randbytes(1) * SHARE))
            if rng.random() < 0.7:
                more.append(("fsync", "/~"))
        while rng.random() < direct:
            # Few different values in few places: often a page is again as it was some time ago.
            place, value = rng.choice(places), bytes([rng.randrange(2)])
            what = rng.choices(kinds, weights)[0]
            if what == "map" or others not in mapped:
                mapped.append(rng.choice((others, rng.randrange(others + 1))))
                more.append(("map", "/=", mapped[-1]))
            elif what == "unmap":
                more.append((what, "/=", mapped.pop(rng.randrange(len(mapped)))))
            elif what == "truncate":
                more.append((what, "/=", rng.choice((1, 2048, 3500, PAGE))))
            else:
                more.append((what, "/=", *((place, value) if what != "fsync" else ())))
        while rng.random() < fights:
            more.append(quarrel(rng))
        for one in more:
            world.apply(one)
            page = Crowd.changed(page, one)
            out.append(one)
        files = [(name, 0, world.nodes[ino][2]) for name, ino in {**world.names, **world.opened}.items()
                 if world.nodes[ino][0] == "f" and name != "/~"]
        if rng.random() < looks:
            name, offset, data = rng.choice([*files, ("/=", 0, page), ("/=", 0, page)])
            out.append(("check", name, offset, len(data), zlib.crc32(data)))
    return out, start


def crowd(rng, count, room, image, blocks, threads):
    """[calls], [starts], [mapped pages] for threads that go on from this disk."""
    starts, ops, tree = [], [], observe(ofs.Volume(lambda b: image.get(b, ofs.ZERO), blocks))
    pages = [tree["/mapped"][2][PAGE * i:][:PAGE] for i in range(threads)]
    for i, tree in enumerate(Crowd.shares(tree, threads)):
        share = tree.pop("/~")[2]
        start = Namespace.of(tree)
        start.share = share
        mine = random_ops(rng, count, room=(room - 150) // threads, more=True, start=start)
        mine, start = crowded(rng, mine, start, pages[i], i, i == threads - 1)
        ops.append(mine)
        starts.append(start)
    return ops, starts, pages


def explore(seed, kind="random", count=150, blocks=1024, mounts=10, luck=3, forget=None, lives=1, pages=None,
            threads=1):
    image, reports, rng, room = formatted(blocks), [], random.Random(seed), min(blocks, 8192) * 2 // 3
    if threads > 1:
        made = [("create", "/common"), ("write", "/common", 0, bytes(SHARE * threads)),
                ("create", "/mapped"), ("truncate", "/mapped", PAGE * threads - 1000), ("unmount",)]
        image = Run(image, blocks, [made]).disk()
    for life in range(lives):
        starts = None
        if threads > 1:
            ops, starts, pages_then = crowd(rng, count, room, image, blocks, threads)
            calls = [[Crowd.real(i, op) for op in mine] for i, mine in enumerate(ops)]
        elif not life:
            ops, oracles = work(kind, seed, count, blocks)
            calls = [ops]
        else:
            # Go on from a cut in the middle, with other calls.
            start = Namespace.of(observe(ofs.Volume(lambda b: image.get(b, ofs.ZERO), blocks)))
            ops = random_ops(rng, count, room=room, more=True, start=start)
            oracles, calls = [History(ops, start=start)], [ops]
        try:
            run = Run(image, blocks, calls, pages, seed=rng.getrandbits(32))
        except Broken as why:
            reports.append(Report())
            reports[-1].again = reports[-1].refused = 0
            reports[-1].complain(str(why))
            break
        if starts:
            oracles = [Crowd(ops, starts, run.times[:threads], pages_then)]
        log = run.log
        if forget:
            without_flushes(log, forget)
        explorer = Explorer(log, oracles, seed=seed, luck=luck, mounts=mounts, mount=lambda i: Run(i, blocks).log)
        report = explorer.run()
        report.again, report.refused = log.read_again(log.marks[0][1], ofs.Super(image[0]).bitmap), run.refused
        for thread, done, errno in run.errors:
            report.complain("the call %s failed with %d" % (calls[thread][done - 1][:3] if done else "mount", errno))
        for what in run.wrong:
            report.complain(what)
        for thread, mine in enumerate(calls):
            if len(run.times[thread]) != len(mine) or any(end == NEVER for _, end in run.times[thread]):
                report.complain("only %d of %d calls returned" % (len(run.times[thread]), len(mine)))
        reports.append(report)
        if report.findings or life + 1 == lives:
            break
        # Cut this life short at some flush: replay the recording up to there and take what is left.
        # Others may have been sent before it and answered later, or the other way round.
        end = rng.choice(log.flushes)[1]
        log.flushes = [f for f in log.flushes if f[1] <= end]
        log.writes, log.marks = [w for w in log.writes if w[0] < end], [m for m in log.marks if m[0] < end]
        shorter = Explorer(log, [], seed=rng.randrange(1 << 30), luck=1)
        shorter.run()
        image = {**image, **shorter.last}
    total = reports[-1]
    for what in "states", "again", "refused":
        setattr(total, what, sum(getattr(r, what) for r in reports))
    return total


def _one(args):
    seed, options = args
    report = explore(seed, **options)
    return seed, str(report), [repr(f)[:300] for f in report.findings], (report.states, report.again, report.refused)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--seeds", default="0:40")
    parser.add_argument("--work", choices=["random", "shell", "sql"], default="random")
    parser.add_argument("--calls", type=int, default=150, help="calls, commands or transactions")
    parser.add_argument("--blocks", type=int, default=1024)
    parser.add_argument("--lives", type=int, default=1, help="go on working after a power cut this many times")
    parser.add_argument("--pages", type=int, help="memory for so many pages. Around 60 nothing stays cached, and at 20 "
                        "calls fail for want of memory (and are repeated with more)")
    parser.add_argument("--threads", type=int, default=1, help="so many threads, each with --calls calls, --work random")
    parser.add_argument("--luck", type=int, default=3)
    parser.add_argument("--forget", choices=FORGETTABLE,
                        help="pretend that one kind of flush was never sent: there must be findings")
    parser.add_argument("--jobs", type=int, default=os.cpu_count())
    args = parser.parse_args()
    if args.threads > 1 and args.work != "random":
        parser.error("several threads make random calls only")
    build()
    first, last = map(int, args.seeds.split(":"))
    options = dict(kind=args.work, count=args.calls, blocks=args.blocks, luck=args.luck, forget=args.forget,
                   lives=args.lives, pages=args.pages, threads=args.threads)
    started, bad, counts = time.time(), 0, (0, 0, 0)
    with multiprocessing.Pool(args.jobs) as pool:
        for seed, summary, findings, more in pool.imap(_one, [(s, options) for s in range(first, last)]):
            counts = tuple(map(sum, zip(counts, more)))
            if findings:
                bad += 1
                print("seed %d: %s" % (seed, summary), *findings[:5], sep="\n    ", flush=True)
    print("%d seeds, %d power cuts, %d blocks read again, %d calls repeated, %d seeds with findings, %.0f s" % (
        last - first, *counts, bad, time.time() - started))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

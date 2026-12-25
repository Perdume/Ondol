#!/usr/bin/env python3
"""Cut the power again and again while the guest commits, and see whether it kept its word.

    python3 tests/v2/cuts.py [--work wal,delete] [--chains 4] [--lives 6] [--seed N] [--jobs 3]
                             [--writers 1] [--smp 4] [--mode DROP_ALL,TORN_SECTOR] [--ram 64]
                             [--linux] [--deaf N | --hasty] [--keep DIR]

A chain is one disk that lives through many power cuts. In each life the guest boots,
goes on with its transactions where the last life left off, and loses power at a moment
that nbd_adversary.py picks: at a flush, at a write, right after a commit was reported,
or while the guest is still recovering from the cut before. The disk dies first and the
CPUs half a second later: what the guest reports in between counts as well, because a guest
that waits for its flushes has nothing to report by then. Then the host looks at the image,
without the guest's help:

  * the structure of the filesystem (tests/crash/ofs.py, or e2fsck for --linux)
  * SQLite's integrity_check
  * every transaction that was reported is there, whole, and nothing of a later one in
    parts: the contents are compared row by row with a model
  * files that were written and synced before their name was printed have their contents

and the next life has to boot, see the same transactions, and do new ones.

--writers N   processes that write to the database at the same time (from 2 on it takes
              shared memory for WAL)
--mode        what a cut does to the writes that were not flushed. Each cut takes one of these
--ram N       a machine with N MB, and a program beside the work that takes all it can get
--deaf N      the disk answers every Nth flush without doing it: a guest without barriers.
              There must be findings, or this program is blind. 1 is every flush.
--hasty       the disk answers a flush before it does it: a guest that does not wait.
              There must be findings here too, most of the time.
"""
import argparse
import collections
import importlib.util
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ONDOL = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, ONDOL, os.path.join(ONDOL, "tests", "crash")]
import nbd_adversary  # noqa: E402
import ofs  # noqa: E402
import verify_os  # noqa: E402
from bank import COMMITTED, DB, Bank  # noqa: E402
from run import squeezed, squeezers  # noqa: E402


LAST_WORDS = 0.5        # seconds the CPUs outlive the disk
# Blocks that have to be waiting when the power goes. Mostly one: a commit block goes to the
# disk alone, and only a cut at the flush after it tells whether the guest waits for that flush.
PENDING = [1, 1, 1, 1, 1, 1, 2, 5, 9, 20]


# -- the machine ----------------------------------------------------------------------

class Machine(verify_os.Machine):
    """The verifier's QEMU with other numbers in its command line."""

    def __init__(self, url, workdir, name, args):
        start = subprocess.Popen

        def changed(argv, **kw):
            for option, value in (("-m", "%dM" % (args.ram or 512)), ("-smp", str(args.smp)), ("-accel", args.accel)):
                argv[argv.index(option) + 1] = value
            return start(argv, **kw)
        with mock.patch.object(verify_os.subprocess, "Popen", changed):
            super().__init__(url, workdir, name, args.scale)


def broken_server(args, folder):
    """nbd_adversary.py with a hearing problem, or in too much of a hurry."""
    with open(nbd_adversary.__file__) as f:
        source = f.read()
    if args.deaf:
        changes = [("            self.disk.flush()\n            self.flushes += 1\n",
                    "            if (self.flushes + 1) %% %d:\n                self.disk.flush()\n"
                    "            self.flushes += 1\n" % args.deaf)]
    else:
        reply = "sock.sendall(struct.pack(\">IIQ\", REPLY_MAGIC, error, cookie) + answer)"
        changes = [("            error, answer = self._request(kind, flags, offset, length, data)\n            " + reply,
                    "            error, answer = 0, b\"\"\n            if kind == CMD_FLUSH:\n                " + reply +
                    "\n            error, answer = self._request(kind, flags, offset, length, data)\n"
                    "            if kind != CMD_FLUSH:\n                " + reply)]
    for old, new in changes:
        assert source.count(old) == 1
        source = source.replace(old, new)
    path = os.path.join(folder, "broken.py")
    with open(path, "w") as f:
        f.write(source)
    spec = importlib.util.spec_from_file_location("broken", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# -- one chain ------------------------------------------------------------------------

class Finding(Exception):
    pass


class Chain:
    def __init__(self, args, seed, work, base, folder):
        self.args, self.seed, self.work, self.folder = args, seed, work, folder
        self.rng = random.Random("%d chain %s" % (seed, work))
        self.image = os.path.join(folder, "disk.img")
        subprocess.run(["cp", "--sparse=always", base, self.image], check=True)
        self.bank = Bank(args.seed, args.writers, work, args.count)
        self.done = self.bank.nothing           # ((last transaction of each writer), last file)
        self.server = broken_server(args, folder) if args.deaf or args.hasty else nbd_adversary
        self.count = collections.Counter()

    def run(self):
        """What went wrong, or None."""
        life = 0
        try:
            for life in range(1, self.args.lives + 1):
                self.live(life)
            self.live(0)                                # the last one ends well
        except (Finding, verify_os.Failure) as error:
            return "life %d: %s" % (life, error)
        return None

    def live(self, life):
        rng, name = self.rng, "life%d" % life
        log = os.path.join(self.folder, name + ".nbd.jsonl")
        with self.server.Adversary(self.image, self.folder, log) as disk:
            machine = Machine(disk.url, self.folder, name, self.args)
            try:
                plan = {"mode": rng.choice(self.args.mode), "seed": rng.getrandbits(32)}
                early = life > 1 and rng.random() < 0.2
                if early:                               # while it still recovers
                    report = self.cut(disk, plan, when=rng.choice(["write", "flush"]), after_flushes=rng.randrange(3),
                                      timeout=self.args.scale * 5)
                else:
                    machine.wait_prompt()
                    self.see(machine)
                    if not life:
                        return self.finish(machine, disk)
                    machine.type(self.command())
                    late = rng.random() < 0.3
                    if late:
                        marks = rng.randrange(1, 60)
                        machine._wait(lambda: len(COMMITTED.findall(machine.buf)) >= marks, 120, "%d commits" % marks)
                    report = self.cut(disk, plan, when="write" if late else rng.choice(["write", "flush", "flush"]),
                                      min_blocks=1 if late else rng.choice(PENDING),
                                      after_flushes=0 if late else rng.randrange(300), timeout=self.args.scale * 20)
                time.sleep(LAST_WORDS)
                machine.proc.kill()
                machine.proc.wait()
                machine.reader.join(30)
                machine.healthy()
                self.count["cuts"] += 1
                self.count["early cuts"] += early
                waiting = [length for kind in ("applied", "dropped", "torn") for _, length, *_ in report[kind]]
                alone = report["when"] == "flush" and waiting == [ofs.BLOCK]
                for what, n in (("cuts", 1), ("cuts at the flush of one block", alone),
                                ("cuts that lost something", report["lost_sectors"] > 0),
                                ("cuts out of order", report["reordered"] > 0), ("writes torn", len(report["torn"])),
                                ("flushes", report["flushes"])):
                    self.count["%s: %s" % (report["mode"], what)] += n
                if not early and not report["flushes"]:
                    raise Finding("no flush at all")
            finally:
                machine.destroy()
        self.examine(bytes(machine.buf), "%(mode)s, %(when)s, seed %(seed)d" % report)

    def command(self, *count):
        command = self.bank.command(self.done, *count)
        return squeezed(command) if self.args.ram else command

    def cut(self, disk, plan, **how):
        try:
            return disk.power_cut(**plan, **how)
        except RuntimeError as error:
            if "timeout" not in str(error):
                raise
            self.count["cuts at no special moment"] += 1
            return disk.power_cut(**plan)

    def see(self, machine):
        """The guest must see what the host has seen in the image."""
        out, status = machine.run("sqlite3 -batch -list -noheader %s 'PRAGMA integrity_check;"
                                  " SELECT last FROM state ORDER BY writer; SELECT n FROM tally'" % DB)
        last = self.done[0]
        want = "".join("%s\n" % x for x in ["ok", *last, sum(last)])
        if (out, status) != (want, 0):
            raise Finding("the guest sees %r (status %d) and the host has seen %r" % (out, status, want))

    def finish(self, machine, disk):
        """After the last cut: new work, a proper end, and one more look."""
        out, status = machine.run("echo new > /data/new; cat /data/new; " + self.command(20), timeout=600)
        if not out.startswith("new\n") or status:
            raise Finding("no new file: %r (status %d)" % (out[:200], status))
        before = self.done
        machine.poweroff()
        disk.quit()
        self.examine(bytes(machine.buf), "a proper end")
        if self.done != (tuple(n + 20 for n in before[0]), before[1] + 20):
            raise Finding("20 of each were to be done after %s, and now it is %s" % (before, self.done))

    # -- the host's look ----------------------------------------------------------

    def examine(self, console, what):
        said = self.bank.reported(console, self.done)
        try:
            found = self.bank.look(self.files_of_linux() if self.args.linux else self.files_of_ondol())
            problem = self.bank.accept(found, said)
            if problem:
                raise Finding(problem)
        except Finding as error:
            raise Finding("%s (after %s; reported were %s)" % (error, what, said)) from None
        self.done = found[0], said[1]
        self.count["transactions"], self.count["files"] = sum(found[0]), said[1]

    def files_of_ondol(self):
        with open(self.image, "rb") as f:
            first, blocks = ofs.partition(lambda at, count: os.pread(f.fileno(), count, at))
            try:
                vol = ofs.Volume(lambda block: os.pread(f.fileno(), ofs.BLOCK, first + block * ofs.BLOCK), blocks)
                problems = vol.check()
                if problems:
                    raise Finding("the filesystem: " + "; ".join(map(str, problems[:3])))
                self.count["transactions replayed"] += vol.transactions
                return {path: node.data() for path, node in vol.tree().items()
                        if path.startswith("/data/") and node.kind == ofs.REG}
            except ofs.Unreadable as why:
                raise Finding("the filesystem cannot be read: %s" % why) from None

    def files_of_linux(self):
        part, out = os.path.join(self.folder, "part.img"), os.path.join(self.folder, "files")
        shutil.rmtree(out, ignore_errors=True)
        os.mkdir(out)
        with open(self.image, "rb") as f:
            mbr = f.read(512)
        first, sectors = next((int.from_bytes(mbr[at + 8:at + 12], "little"), int.from_bytes(mbr[at + 12:at + 16], "little"))
                              for at in range(446, 510, 16) if mbr[at + 4] == 0x83)
        subprocess.run(["dd", "if=" + self.image, "of=" + part, "bs=1M", "iflag=skip_bytes,count_bytes", "conv=sparse",
                        "skip=%d" % (first * 512), "count=%d" % (sectors * 512)], check=True, stderr=subprocess.DEVNULL)
        subprocess.run(["e2fsck", "-E", "journal_only", "-y", part], capture_output=True)
        fsck = subprocess.run(["e2fsck", "-fn", part], capture_output=True, text=True)
        if fsck.returncode:
            raise Finding("e2fsck: %d %s" % (fsck.returncode, fsck.stdout[-400:]))
        subprocess.run(["debugfs", "-R", "rdump /data " + out, part], capture_output=True, check=True)
        files = {}
        for folder, _, names in os.walk(out):
            for name in names:
                path = os.path.join(folder, name)
                with open(path, "rb") as f:
                    files["/data" + path[len(os.path.join(out, "data")):]] = f.read()
        return files


# -- all of it ------------------------------------------------------------------------

def build(args, folder):
    """An image with the programs and the scripts, installed and switched off properly."""
    files = {"/bin/busybox": "targets/busybox", "/bin/sqlite3": "targets/sqlite3"}
    files = {dest: os.path.join(ONDOL, path) for dest, path in files.items()}
    mode = "wal" if "wal" in args.work else "delete"
    scripts = Bank(args.seed, args.writers, mode, args.count).scripts()
    for name, text in {**scripts, **(squeezers(args.ram) if args.ram else {})}.items():
        path = files["/root/" + name] = os.path.join(folder, "root-" + name)
        with open(path, "w") as f:
            f.write(text)
    image = os.path.join(folder, "base.img")
    subprocess.run([args.mkimage, image, str(args.size)] + ["%s=%s" % f for f in files.items()], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    machine = Machine(image, folder, "install", args)
    try:
        machine.wait_prompt()
        out = machine.run("/bin/busybox --install -s /bin; " + Bank.SETUP)
        assert out == ("", 0), out
        assert machine.poweroff()[0] == 0
    finally:
        machine.destroy()
    return image


def one(job):
    args, seed, work, base = job
    folder = tempfile.mkdtemp(prefix="cuts-")
    try:
        started = time.monotonic()
        chain = Chain(args, seed, work, base, folder)
        finding = chain.run()
        if finding and args.keep:
            shutil.copytree(folder, os.path.join(args.keep, "%s-%d" % (work, seed)), dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("*.sock", "*.ctl"))
        return seed, work, finding, chain.count, time.monotonic() - started
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--work", default="wal,delete", help="SQLite's journal modes: wal, delete, truncate, persist")
    parser.add_argument("--chains", type=int, default=4, help="for each kind of work")
    parser.add_argument("--lives", type=int, default=6)
    parser.add_argument("--writers", type=int, default=1)
    parser.add_argument("--count", type=int, default=6000, help="transactions there are to do for one writer")
    parser.add_argument("--seed", type=int, default=random.randrange(10 ** 6))
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--smp", type=int, default=4)
    parser.add_argument("--mode", default=",".join(nbd_adversary.MODES))
    parser.add_argument("--ram", type=int)
    parser.add_argument("--accel", default="tcg,thread=multi")
    parser.add_argument("--size", type=int, default=128, help="MiB of the image")
    parser.add_argument("--scale", type=float, default=3.0, help="stretch all time limits")
    broken = parser.add_mutually_exclusive_group()
    broken.add_argument("--deaf", type=int, help="ignore every Nth flush: there must be findings")
    broken.add_argument("--hasty", action="store_true", help="answer flushes too early: there must be findings")
    parser.add_argument("--mkimage")
    parser.add_argument("--linux", action="store_true", help="the reference Linux instead of Ondol")
    parser.add_argument("--keep", help="folder for what is left of the chains with findings")
    args = parser.parse_args()
    args.mkimage = args.mkimage or os.path.join(ONDOL, "refs/linux/mkimage" if args.linux else "mkimage")
    if args.linux:
        args.size = max(args.size, 256)
    args.mode = args.mode.split(",")
    if not set(args.mode) <= set(nbd_adversary.MODES):
        parser.error("--mode takes some of " + ",".join(nbd_adversary.MODES))
    print("seed %d" % args.seed, flush=True)
    total, bad = collections.Counter(), 0
    with tempfile.TemporaryDirectory(prefix="cuts-") as folder:
        base = build(args, folder)
        jobs = [(args, args.seed + i, work, base) for i in range(args.chains) for work in args.work.split(",")]
        with ProcessPoolExecutor(args.jobs) as pool:
            for seed, work, finding, count, took in pool.map(one, jobs):
                print("%-8s seed %d: %s (%d cuts, %d transactions, %d files, %.0f s)" % (
                    work, seed, finding or "fine", count["cuts"], count["transactions"], count["files"], took), flush=True)
                total += count
                bad += bool(finding)
    print(", ".join("%d %s" % (n, what) for what, n in sorted(total.items()) if ":" not in what))
    for mode in args.mode:
        print("%s: %s" % (mode, ", ".join("%d %s" % (n, what.split(": ")[1]) for what, n in sorted(total.items())
                                          if what.startswith(mode + ":"))))
    print("%d of %d chains with findings" % (bad, len(jobs)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

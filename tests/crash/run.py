#!/usr/bin/env python3
"""Boot the whole system, let the real busybox or sqlite3 work, and cut the power at every flush.

    python3 tests/crash/run.py [--work shell,large,sql,wal,truncate,persist,mixed,bank,maps,overlap]
                               [--seed 1] [--count 40] [--hold 0.002] [--mounts 5] [--ram 48] [--smp 4]
                               [--writers 4] [--mkimage PATH] [--linux] [--keep DIR]

shell    busybox works on files; every state must be one that its calls went through
large    the same, with up to 300 KB in one write: over holes, over what is there, and across the end
sql      sqlite3 commits transactions; wal, truncate and persist are its other journal modes
mixed    sql, while two shells work on other files
bank     --writers processes that commit to one database in WAL mode, and a shell that syncs files (bank.py)
maps     2 processes with --writers threads each store into a shared mapping and save it with msync (maps.py)
overlap  --writers threads write large pieces to one file and cut it, all at the same time (overlap.py)

The disk is an NBD server (nbd.py) that writes down every request, so what is
examined is what the kernel's own driver sent. With --hold the answers to writes
come late and in random order. From the power cuts that are possible a few are
booted again: the guest must see what ofs.py sees, and its recovery is recorded
and interrupted at every flush as well.

--ram gives the machine that many MB, and lets a third program beside the work take
all of it, over and over: it reads a file larger than the cache, asks for memory until
it is killed, and holds on to what it can get for a second. The kernel then has to drop
pages of the cache and bring changes home early. The number of blocks that were read
again and changed at home says whether that happened.

--linux does the same to the reference Linux, to test this program: e2fsck repairs
every cut before the files are looked at (few cuts, that is slow). Only for sqlite3,
since ext4 does not promise that what was not synced comes back in order.
"""
import argparse
import hashlib
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ONDOL = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, ONDOL]
import ofs  # noqa: E402
import verify_os  # noqa: E402
from bank import Bank  # noqa: E402
from explore import FORGETTABLE, Explorer, without_flushes  # noqa: E402
from guest import MARK, Ledger, Script, large_commands, noise, sql_batches  # noqa: E402
from maps import Maps  # noqa: E402
from nbd import RecordingDisk  # noqa: E402
from overlap import Overlap  # noqa: E402

BUSYBOX, SQLITE3 = (os.path.join(ONDOL, "targets", name) for name in ("busybox", "sqlite3"))
REPORT = Bank, Maps, Overlap         # these say on the console how far they are
HISTORY = "/.ash_history"            # the shell notes what is typed into it
SQUEEZE = """\
while true; do
    cat /root/ballast > /dev/null
    dd if=/dev/zero of=/dev/null bs=%dM count=1 2> /dev/null
    dd if=/dev/zero bs=%dM count=1 2> /dev/null | sleep 1
done
"""


def squeezers(ram):
    """The files of /root that `squeezed` needs."""
    return {"squeeze": SQUEEZE % (ram - 8, ram - 10), "ballast": "ballast\n" * (ram * (1 << 20) // 8)}


def squeezed(command):
    """The same command, while something else takes all the memory it can get."""
    return "sh /root/squeeze & s=$!; (%s); r=$?; kill $s; (exit $r)" % command


class Machine(verify_os.Machine):
    """The verifier's QEMU, on a recording disk. Marks on the console go into the recording."""

    def __init__(self, disk, workdir, name, args, bank=None):
        self._disk, self._marked, self._bank, self._said = disk, 0, bank, None
        start = subprocess.Popen

        def changed(argv, **kw):
            if args.ram:
                argv[argv.index("-m") + 1] = "%dM" % args.ram
            if args.smp > 1:
                argv[argv.index("-smp") + 1] = str(args.smp)
                argv[argv.index("-accel") + 1] = "tcg,thread=multi"
            return start(argv, **kw)
        with mock.patch.object(verify_os.subprocess, "Popen", changed):
            super().__init__(disk.url, workdir, name, args.scale)

    @property
    def buf(self):
        return self._buf

    @buf.setter
    def buf(self, value):
        """Comes here after every piece of output."""
        self._buf = value
        for m in MARK.finditer(value, self._marked):
            self._disk.log.mark(int(m.group(1)))
            self._marked = m.end()
        if self._bank:
            end = value.rfind(b"\n") + 1
            said = self._bank.reported(bytes(value[self._marked:end]), self._said)
            if said != (self._said or self._bank.nothing):
                self._disk.log.mark(said)
            self._said, self._marked = said, max(end, self._marked)


class Rig:
    def __init__(self, args, workdir):
        self.args, self.workdir, self.boots = args, workdir, 0
        self.work, self.files = {}, {}
        rng = random.Random(args.seed)
        for kind in args.work.split(","):
            if kind in ("bank", "maps", "overlap"):
                if kind == "bank":
                    oracle = Bank(args.seed, args.writers, count=args.count)
                    self.files.update(oracle.scripts())
                    command = oracle.command(oracle.nothing)
                else:
                    oracle = (Maps(2, args.writers, args.count) if kind == "maps" else
                              Overlap(args.writers, args.count, args.seed))
                    command = oracle.command()
                self.work[kind] = oracle, squeezed(command) if args.ram else command
                continue
            if kind == "shell":
                oracle, command = Script.random(args.seed, args.count), "sh /root/shell"
            elif kind == "large":
                oracle, command = Script(large_commands(random.Random(args.seed), args.count)), "sh /root/large"
            else:
                mode = kind if kind in ("wal", "truncate", "persist") else "delete"
                oracle = Ledger(sql_batches(args.seed, args.count), mode=mode)
                command = "/bin/sqlite3 -batch -list -noheader /data/ledger.db < /root/" + kind
            if kind == "mixed":
                for name in "noise1", "noise2":
                    self.files[name] = noise(rng, args.count * 4, "/data/" + name)
                command = "sh /root/noise1 & a=$!; sh /root/noise2 & b=$!; %s; r=$?; wait $a $b; (exit $r)" % command
            if args.ram:
                command = squeezed(command)
            self.files[kind] = oracle.text()
            self.work[kind] = oracle, command
        if args.ram:
            self.files.update(squeezers(args.ram))

    def path(self, name):
        return os.path.join(self.workdir, name)

    def build(self):
        """An image with everything on it, installed and switched off properly."""
        files = {"/bin/busybox": BUSYBOX, "/bin/sqlite3": SQLITE3}
        for name, text in self.files.items():
            with open(self.path("root-" + name), "w") as f:
                f.write(text)
            files["/root/" + name] = self.path("root-" + name)
        for name in {"maps", "overlap"} & set(self.work):
            files["/bin/" + name] = self.path(name)
            self.work[name][0].program(files["/bin/" + name])
        image = self.path("disk.img")
        subprocess.run([self.args.mkimage, image, "128"] + ["%s=%s" % f for f in files.items()], check=True,
                       stdout=subprocess.DEVNULL)
        machine = verify_os.Machine(image, self.workdir, "install", self.args.scale)
        try:
            machine.wait_prompt()
            machine.run("/bin/busybox --install -s /bin; mkdir -p /data")
            if "bank" in self.work:
                assert machine.run(Bank.SETUP) == ("", 0)
            machine.poweroff()
        finally:
            machine.destroy()
        return image

    def boot(self, image, commands, name, hold=0.0, bank=None):
        """(the recording of the root partition, [output]). The power goes off at the end."""
        self.boots += 1
        with RecordingDisk(image, self.workdir, hold=hold, seed=self.args.seed) as disk:
            machine = Machine(disk, self.workdir, name, self.args, bank)
            try:
                machine.wait_prompt()
                disk.log.mark("prompt")
                out = [machine.run(command, timeout=200) for command in commands]
            finally:
                machine.destroy()
                machine.reader.join(30)
        return disk.log, out

    # -- Ondol --------------------------------------------------------------

    def explore(self, kind, image):
        oracle, command = self.work[kind]
        started = time.time()
        log, out = self.boot(image, [command], kind, self.args.hold, oracle if isinstance(oracle, REPORT) else None)
        ran = time.time() - started
        first, blocks = ofs.partition(lambda at, count: log.base(at // 4096)[at % 4096:at % 4096 + count])
        part, outside = log.part(first, blocks)
        if self.args.forget:
            without_flushes(part, self.args.forget)
        explorer = Explorer(part, [oracle], seed=self.args.seed, luck=self.args.luck, mounts=self.args.mounts,
                            mount=lambda state: self.again(image, state, first, blocks, oracle))
        report = explorer.run()
        report.findings.sort(key=lambda f: "after a mount" in f.what)
        if outside:
            report.complain("%d writes outside of the root partition, the first %d bytes at %d" % (
                len(outside), outside[0][1], outside[0][0]))
        again = part.read_again("prompt", ofs.Super(part.base(0)).bitmap)
        if self.args.ram and not again:
            report.complain("no block was read twice: the memory was never short")
        self._finished(report, oracle, log, out)
        print("%s: %.0f s in QEMU, %d writes, %d blocks read again, %d changed at home, %s, %.0f s in all" % (
            kind, ran, len(log.writes), again, explorer.homes, report, time.time() - started))
        return report, explorer

    @staticmethod
    def _finished(report, oracle, log, out):
        """Everything must have been done and reported, or there was less to look at than it seems."""
        last = max((what for _, what in log.marks if what != "prompt"), default=0)
        want = (oracle.everything if isinstance(oracle, REPORT) else
                len(oracle.batches if isinstance(oracle, Ledger) else oracle.commands))
        if last != want or out[-1][1]:
            report.complain("the work ended after %s of %s with status %d: %s" % (last, want, out[-1][1],
                                                                                  out[-1][0][-300:]))

    def again(self, image, state, first, blocks, oracle):
        """Boot what a power cut left. The guest must see the same files as we do, and change none."""
        cut = self.path("cut.img")
        with open(image, "rb") as f:
            def original(block):
                f.seek(first + block * ofs.BLOCK)
                return f.read(ofs.BLOCK)
            changed = {block: data for block, data in state.items() if data != original(block)}
        write_image(image, cut, changed, first)
        vol = ofs.Volume(lambda block: state.get(block, ofs.ZERO), blocks)
        files = {path: node for path, node in vol.tree().items() if node.kind == ofs.REG}
        log, out = self.boot(cut, ["cd /; find . -xdev -type f | xargs md5sum", "cd /; find . -xdev | sort"], "again")
        part, _ = log.part(first, blocks)
        problems = []
        got = {path: digest for digest, path in re.findall(r"^([0-9a-f]{32})  \.(/.*)$", out[0][0], re.M)}
        want = {path: hashlib.md5(node.data()).hexdigest() for path, node in files.items()}
        wrong = sorted(p for p in got.keys() | want.keys() if got.get(p) != want.get(p) and p != HISTORY)
        if wrong:
            problems.append("the guest sees other files than ofs.py: %s" % ", ".join(wrong[:5]))
        names = {line[1:] or "/" for line in out[1][0].split("\n") if line.startswith(".")}
        other = sorted((names ^ set(vol.tree())) - {HISTORY})
        if other:
            problems.append("the guest sees other names than ofs.py: %s" % ", ".join(other[:5]))
        return problems, part.until("prompt")


def write_image(original, path, state, first):
    """A copy of the disk with these blocks in its partition."""
    subprocess.run(["cp", "--sparse=always", original, path], check=True)
    with open(path, "r+b") as f:
        for block, data in state.items():
            f.seek(first + block * 4096)
            f.write(data)


# -- the reference Linux --------------------------------------------------------

class LinuxExplorer(Explorer):
    """Looks at a few cuts of an ext4 disk. e2fsck replays the journal."""

    def __init__(self, *args, image, first, size, workdir, **kw):
        super().__init__(*args, **kw)
        self.workdir, self.original = workdir, os.path.join(workdir, "part.img")
        with open(image, "rb") as whole, open(self.original, "wb") as part:
            whole.seek(first)
            part.write(whole.read(size))

    def _is_home(self, block):
        return False

    def _plans(self, count):
        full = dict.fromkeys(range(count), 0xFF)
        yield "nothing", {}
        if count:
            yield "everything", full
            yield "some writes", {i: 0xFF for i in full if self.rng.random() < 0.5}

    def _cut(self, name, overlay, mark):
        self.report.states += 1
        image, folder = os.path.join(self.workdir, "cut.img"), os.path.join(self.workdir, "files")
        write_image(self.original, image, self.image(overlay), 0)
        fsck = subprocess.run(["e2fsck", "-fy", image], capture_output=True, text=True)
        if fsck.returncode & ~1:
            return self._found(name, "e2fsck: %d %s" % (fsck.returncode, fsck.stdout[-200:]), overlay)
        shutil.rmtree(folder, ignore_errors=True)
        os.mkdir(folder)
        subprocess.run(["debugfs", "-R", "rdump /data " + folder, image], capture_output=True, check=True)
        files = {}
        for file in os.listdir(folder + "/data"):
            with open(os.path.join(folder, "data", file), "rb") as f:
                files[file.replace("ledger", "x")] = f.read()
        for oracle in self.oracles:
            why = oracle.accept(oracle.judge(files), mark)
            if why:
                self._found(name, why, overlay)


def linux(rig, kind, image):
    oracle, command = rig.work[kind]
    log, out = rig.boot(image, [command], kind, rig.args.hold)
    mbr = log.base(0)
    first, sectors = next(struct.unpack_from("<II", mbr, at + 8) for at in range(446, 510, 16) if mbr[at + 4] == 0x83)
    part, _ = log.part(first * 512, sectors // 8)
    report = LinuxExplorer(part, [oracle], seed=rig.args.seed, image=image, first=first * 512,
                           size=sectors * 512, workdir=rig.workdir).run()
    rig._finished(report, oracle, log, out)
    print("%s on Linux: %d writes, %s" % (kind, len(log.writes), report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--work", default="shell,sql,mixed", help="any of the works above")
    parser.add_argument("--seed", type=int, default=random.randrange(10 ** 6))
    parser.add_argument("--count", type=int, default=40, help="how many commands and transactions")
    parser.add_argument("--hold", type=float, default=0.002, help="seconds that the disk keeps answers back")
    parser.add_argument("--luck", type=int, default=3)
    parser.add_argument("--ram", type=int, help="MB of memory, of which something else takes as much as it can get")
    parser.add_argument("--smp", type=int, default=4)
    parser.add_argument("--writers", type=int, default=1, help="for bank, maps and overlap")
    parser.add_argument("--mounts", type=int, default=5, help="how many cuts to boot again")
    parser.add_argument("--forget", choices=FORGETTABLE,
                        help="pretend that one kind of flush was never sent: there must be findings")
    parser.add_argument("--scale", type=float, default=1.0, help="stretch all time limits")
    parser.add_argument("--mkimage", default=os.path.join(ONDOL, "mkimage"))
    parser.add_argument("--linux", action="store_true")
    parser.add_argument("--keep", help="folder for the logs and for images of what was found")
    args = parser.parse_args()
    if args.linux:
        args.mkimage, args.work = os.path.join(ONDOL, "refs/linux/mkimage"), "sql"
    print("seed %d" % args.seed, flush=True)
    bad = 0
    with tempfile.TemporaryDirectory(prefix="crash-") as work:
        if args.keep:
            os.makedirs(args.keep, exist_ok=True)
        rig = Rig(args, args.keep or work)
        image = rig.build()
        for kind in rig.work:
            if args.linux:
                report = linux(rig, kind, image)
            else:
                report, explorer = rig.explore(kind, image)
            for finding in report.findings:
                print("    " + repr(finding)[:400])
            bad += len(report.findings)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

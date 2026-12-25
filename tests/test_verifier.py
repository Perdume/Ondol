#!/usr/bin/env python3
"""Fast tests of verify_os.py itself: no QEMU, needs root (chroot) and the target binaries.

    python3 tests/test_verifier.py [-v]

Two questions, asked many times over:
  1. Are the expected values right?  The guest scripts run on the host's own Linux
     (in a chroot, with the locked binaries) for many seeds and must match exactly.
  2. Does a wrong answer get caught?  tests/recording.json holds everything the
     machine answered during a good run on the reference Linux.  Replaying it must
     pass; replaying it with any single answer altered must fail.

Recreate the recording with: tests/record.py (needs the reference image, 3 min).
The end-to-end counterpart with really broken systems is tests/sabotage.py.
"""
import contextlib
import copy
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import verify_os as v  # noqa: E402

TARGETS = os.environ.get("ONDOL_TARGETS", os.path.join(v.HERE, "targets"))
SEEDS = int(os.environ.get("SEEDS", "40"))
RECORDING = os.path.join(HERE, "recording.json.z")


class HostLinux(unittest.TestCase):
    """Expected values against the locked binaries on the host kernel."""

    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="ondol-chroot-")
        for d in ("bin", "verify", "data", "dev", "tmp", "proc"):
            os.mkdir(cls.root + "/" + d)
        for t in v.TARGETS:
            shutil.copy(os.path.join(TARGETS, t), cls.root + "/bin/" + t)
            os.chmod(cls.root + "/bin/" + t, 0o755)
        for name, minor in (("null", 3), ("zero", 5)):
            os.mknod(cls.root + "/dev/" + name, 0o666 | 0o020000, os.makedev(1, minor))
        subprocess.run(["mount", "-t", "proc", "proc", cls.root + "/proc"], check=True)
        cls.sh("/bin/busybox --install -s /bin")

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["umount", cls.root + "/proc"])
        shutil.rmtree(cls.root)

    @classmethod
    def sh(cls, command):
        r = subprocess.run([shutil.which("chroot"), cls.root, "/bin/busybox", "sh", "-c", command], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={"PATH": "/bin", "HOME": "/root"})
        return r.stdout.decode("latin-1"), r.returncode

    def put(self, name, text):
        with open(self.root + "/verify/" + name, "w") as f:
            f.write(text)
        os.chmod(self.root + "/verify/" + name, 0o755)

    def seeds(self):
        for i in range(SEEDS):
            with self.subTest(seed=i):
                yield random.Random("test-%d" % i)

    def test_shell_script(self):
        with open(os.path.join(TARGETS, "busybox"), "rb") as f:
            busybox = f.read()
        for rng in self.seeds():
            case = v.ShellCase(rng)
            self.put("words", case.text)
            self.put("shell.sh", case.script)
            n = rng.randrange(10**5, 10**6)
            self.assertEqual(self.sh("sh /verify/shell.sh %d" % n), (case.answer(n), 0))
            got, _ = self.sh("cd /data/g2 && find . -type f | sort | xargs sha256sum")
            self.assertEqual(got, "".join("%s  %s\n" % (v.sha256(b), p)
                                          for p, b in sorted(case.files(n, busybox).items())))

    def test_loops(self):
        self.put("loop.sh", v.LOOP_SH)
        self.put("soak.sh", v.SOAK_SH)
        for rng in self.seeds():
            n = rng.randrange(10**4)
            self.assertEqual(self.sh("sh /verify/loop.sh 50 %d" % n), (v.loop_answer(50, n), 0))
            self.assertEqual(self.sh("sh /verify/soak.sh 50 %d" % n), (v.soak_answer(50, n), 0))

    def sql(self, db, statements):
        return self.sh('/bin/sqlite3 -batch -list /data/verify.db "%s"' % " ".join(statements))

    def test_database(self):
        self.put("ledger.sh", v.LEDGER_SH)
        for rng in self.seeds():
            db = v.Database(rng)
            for n in os.listdir(self.root + "/data"):
                if n.startswith("verify.db"):
                    os.unlink(self.root + "/data/" + n)
            self.put("work.sql", db.file)
            self.assertGreaterEqual(db.inserted, 500)
            self.assertEqual(self.sh("/bin/sqlite3 -batch -list /data/verify.db < /verify/work.sql"), (db.answer, 0))
            for change in db.late_changes(rng):
                self.assertEqual(self.sql(db, [change]), (db.ask([change]), 0))
            for q in list(v.DUMPS) + [db.checksum(rng)] + db.reports():
                self.assertEqual(self.sql(db, [q]), (db.ask([q]), 0))
            with open(self.root + "/data/verify.db", "rb") as f:
                raw = f.read()
            tokens, regex = db.tokens()
            self.assertGreater(len(tokens), 500)
            self.assertEqual(tokens - set(re.findall(regex, raw)), set())
            self.assertEqual(re.findall(regex, db.file.encode()), [])       # the input is not evidence
            db.con.close()

    def test_ledger(self):
        self.put("ledger.sh", v.LEDGER_SH)
        for rng in list(self.seeds())[:5]:
            for n in os.listdir(self.root + "/data"):
                if n.startswith("verify.db"):
                    os.unlink(self.root + "/data/" + n)
            self.sql(None, ["CREATE TABLE ledger(batch INTEGER, part INTEGER, tag TEXT, val INTEGER,"
                            " PRIMARY KEY(batch,part)); CREATE TABLE tally(batches INTEGER, total INTEGER);"
                            " INSERT INTO tally VALUES(0,0);"])
            number = rng.randrange(10**8, 10**9)
            out, _ = self.sh("sh /verify/ledger.sh %d 0 7; sh /verify/ledger.sh %d 7 4" % (number, number))
            self.assertEqual(out, "".join("@@A%d-%d\n" % (number, k) for k in range(11)))
            out, _ = self.sql(None, ["SELECT * FROM ledger ORDER BY batch,part;"])
            self.assertEqual(out, "".join(v.Database.ledger_row(number, k, j) for k in range(11) for j in range(5)))


class FromTheHost(unittest.TestCase):
    """Looking at images, ELF files and the lock file."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        rng = random.Random(5)
        self.blob = rng.randbytes(4096 * 3) + b"\0" * 4096 + rng.randbytes(1000)
        self.small = b"tiny file\n"
        self.image = self.dir + "/image"

    def write(self, *pieces):
        with open(self.image, "wb") as f:
            f.truncate(1 << 20)
            for off, data in pieces:
                f.seek(off)
                f.write(data)

    def lost(self):
        return v.missing_chunks(self.image, {"blob": self.blob, "small": self.small})

    def test_whole_and_scattered(self):
        self.write((4096, self.blob), (512 * 99, self.small))
        self.assertEqual(self.lost(), {"blob": 0, "small": 0})
        self.write((512 * 1001, self.blob[:4096]), (512 * 41, self.blob[4096:12288]),
                   (512 * 3, self.blob[16384:]), (0, self.small))
        self.assertEqual(self.lost(), {"blob": 0, "small": 0})

    def test_changed_byte(self):
        for i in (0, 511, 512, 5000, 16384, 17383):
            bad = bytearray(self.blob)
            bad[i] ^= 1
            self.write((4096, bad), (512 * 99, self.small))
            self.assertEqual(self.lost(), {"blob": 1, "small": 0}, i)

    def test_absent_or_unaligned(self):
        self.write((4096, self.blob))
        self.assertEqual(self.lost(), {"blob": 0, "small": 1})
        self.write((4097, self.blob), (0, self.small))
        self.assertEqual(self.lost(), {"blob": 4, "small": 0})

    def test_elf(self):
        for t in v.TARGETS:
            with open(os.path.join(TARGETS, t), "rb") as f:
                self.assertIsNone(v.elf_problem(f.read()))
        with open("/bin/ls", "rb") as f:
            self.assertIn("PT_INTERP", v.elf_problem(f.read()))
        self.assertIsNotNone(v.elf_problem(b"#!/bin/sh\n" + b" " * 100))

    def test_lock(self):
        files = {"verify_os.py": b"v", "targets/busybox": b"b", "targets/sqlite3": b"s", "targets/faulttest": b"f"}
        os.mkdir(self.dir + "/targets")

        def lock(entries, contents=files):
            for n, b in contents.items():
                with open(self.dir + "/" + n, "wb") as f:
                    f.write(b)
            with open(self.dir + "/LOCKFILE.sha256", "w") as f:
                f.write("".join("%s  %s\n" % (v.sha256(files[n]), n) for n in entries))
            old, v.HERE = v.HERE, self.dir
            try:
                return v.check_lock()
            finally:
                v.HERE = old

        self.assertEqual(set(lock(files)), set(files))
        for n in files:
            with self.assertRaises(v.Failure):
                lock([x for x in files if x != n])
            with self.assertRaises(v.Failure):
                lock(files, {**files, n: b"changed"})


class ReplayMachine:
    """Answers from a recording instead of QEMU.  `tape` is a list of [kind, value]."""

    tape = None
    pos = 0

    def __init__(self, image, workdir, name, scale):
        self.proc = type("P", (), {"pid": 0})()
        self.started = 0

    @classmethod
    def next(cls, kind):
        if cls.pos >= len(cls.tape) or cls.tape[cls.pos][0] != kind:
            raise v.Failure("the replay left the recording")
        cls.pos += 1
        return copy.deepcopy(cls.tape[cls.pos - 1][1])

    def wait_prompt(self):
        pass

    def run(self, command, timeout=0, during=None):
        if during:
            samples = self.next("samples")
            left = iter(samples)
            self.registers = lambda: next(left)
            count = [len(samples)]

            def done():
                count[0] -= 1
                return count[0] < 0
            during(done)
            del self.registers
        text, status = self.next("run")
        return text, status

    def registers(self):
        return self.next("registers")

    def flushes(self):
        return tuple(self.next("flushes"))

    def crash(self, command, pattern, delay, timeout=0):
        return self.next("crash")

    def poweroff(self):
        return tuple(self.next("poweroff"))

    def destroy(self):
        pass


@unittest.skipUnless(os.path.exists(RECORDING), "no recording")
class Replay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(RECORDING, "rb") as f:
            rec = json.loads(zlib.decompress(f.read()))
        cls.seed, cls.tape, cls.tokens = rec["seed"], rec["tape"], rec["tokens"]
        with open(os.path.join(TARGETS, "busybox"), "rb") as f:
            if v.sha256(f.read()) != rec["busybox"]:
                raise unittest.SkipTest("recorded with another busybox")

    def play(self, tape, seed=None, tokens=None):
        """Run the whole gate logic on a tape; return the set of failed gates."""
        saved = v.Machine, v.image_tokens, v.time.sleep, v.HERE
        tokens = iter(self.tokens if tokens is None else tokens)
        ReplayMachine.tape, ReplayMachine.pos = tape, 0
        v.Machine = ReplayMachine
        v.image_tokens = lambda path, regex: {t.encode() for t in next(tokens)}
        v.time.sleep = lambda s: None
        with tempfile.TemporaryDirectory() as work:
            open(work + "/disk.img", "w").close()
            os.mkdir(work + "/targets")
            for t in v.TARGETS:
                shutil.copy(os.path.join(TARGETS, t), work + "/targets")
            v.HERE = work
            try:
                ver = v.Verifier(seed or self.seed, "", work, 1.0)
                ver.build = lambda: None
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    results = ver.run(v.Verifier.GATES)
            finally:
                v.Machine, v.image_tokens, v.time.sleep, v.HERE = saved
        self.output = out.getvalue()
        self.assertNotIn("verifier error", self.output)
        return {g for g, ok in results.items() if not ok}

    def test_good_tape_passes(self):
        self.assertEqual(self.play(self.tape), set(), msg=getattr(self, "output", ""))

    def test_tape_of_another_run_fails(self):
        self.assertEqual(self.play(self.tape, seed="another"), set(v.Verifier.GATES))

    def altered(self, i, value):
        tape = list(self.tape)
        tape[i] = [tape[i][0], value]
        return tape

    def mutants(self, text, rng):
        lines = text.splitlines(True)
        yield "empty", ""
        yield "one more line", text + "0\n"
        for _ in range(3):
            k = rng.randrange(len(lines))
            yield "line %d dropped" % k, "".join(lines[:k] + lines[k + 1:])
            digits = [m.start() for m in re.finditer(r"[0-9]", text)]
            if digits:
                p = rng.choice(digits)
                yield "digit at %d" % p, text[:p] + str((int(text[p]) + rng.randrange(1, 10)) % 10) + text[p + 1:]
        yield "no final newline", text[:-1]

    def test_every_answer_counts(self):
        """Alter one console answer at a time; every alteration must be noticed."""
        rng = random.Random(1)
        missed, tried = [], 0
        meter = re.compile(r"^MemTotal:", re.M)
        for i, (kind, value) in enumerate(self.tape):
            if kind != "run":
                continue
            text, status = value
            if not text:
                cases = [("unexpected output", "Segmentation fault\n")]
            elif meter.search(text):
                continue            # measurements: see test_leaks
            else:
                cases = list(self.mutants(text, rng))
            for name, mutant in cases:
                if mutant == text:
                    continue
                tried += 1
                if not self.play(self.altered(i, [mutant, status])):
                    missed.append((i, name, text[:70]))
        print("\n%d altered answers, %d not noticed: %s" % (
            tried, len(missed), sorted({m[2].split("\n")[0][:40] for m in missed})))
        # Free-form parts of an answer that nobody promises: --install's chatter, kernel-read's
        # three extra lines, warm-up rounds.  Everything else must be caught.
        free = re.compile(r"\A(kernel-(read|write) 0x|about to fault|efault ok|$|50 \d+$)", re.M)
        self.assertEqual([m for m in missed if not free.match(m[2])], [])
        self.assertEqual(len([m for m in missed if not m[2]]), 1)       # --install itself

    def test_exit_statuses(self):
        for i, (kind, value) in enumerate(self.tape):
            if kind == "run" and "about to fault" in value[0]:
                for status in (0, 1, 7, 127, 137):
                    self.assertEqual(self.play(self.altered(i, [value[0], status])), {"G1"})
                self.assertEqual(self.play(self.altered(i, [value[0] + "SURVIVED\n", value[1]])), {"G1"})

    def meters(self):
        return [i for i, (k, x) in enumerate(self.tape) if k == "run" and x[0].startswith("MemTotal")]

    def leak(self, regex, step):
        """Let the number matched by regex grow by `step` with every measurement but the first."""
        tape = list(self.tape)
        for n, i in enumerate(self.meters()):
            text, status = tape[i][1]
            new = re.sub(regex, lambda m: m.group(1) + str(int(m.group(2)) + n * step), text, flags=re.M)
            self.assertTrue(n == 0 or new != text)
            tape[i] = ["run", [new, status]]
        return self.play(tape)

    def test_leaks(self):
        self.assertEqual(self.leak(r"^(MemFree:\s+)(\d+)", -4 * 150), {"G2"})     # one page per process
        self.assertEqual(self.leak(r"^(procs )(\d+)", 50), {"G2"})
        self.assertEqual(self.leak(r"^(procs )(\d+)", 3), {"G2"})
        self.assertEqual(self.leak(r"^(fds )(\d+)", 50), {"G2"})
        self.assertEqual(self.leak(r"^(probe fd=)(\d+)", 1), {"G2"})
        self.assertEqual(self.leak(r"^(MemFree:\s+)(\d+)", -64), set())           # harmless noise

    def test_registers(self):
        for i, (kind, value) in enumerate(self.tape):
            if kind == "samples":
                for change in ({"CPL": 0}, {"CR0": 0x11}, {"CR3": 0x1000}, {"EFER": 0}):
                    self.assertEqual(self.play(self.altered(i, [{**r, **change} for r in value])), {"G1"}, change)

    def test_power_off(self):
        ends = [i for i, (k, _) in enumerate(self.tape) if k == "poweroff"]
        self.assertEqual(len(ends), 2)
        for i, gate in zip(ends, ("G3", "G5")):
            for end in ([0, "guest-reset"], [1, "guest-shutdown"], [0, None], [-9, None]):
                self.assertIn(gate, self.play(self.altered(i, end)))

    def test_no_flush(self):
        i = max(i for i, (k, _) in enumerate(self.tape) if k == "flushes")
        first = min(i for i, (k, _) in enumerate(self.tape) if k == "flushes")
        self.assertIn("G3", self.play(self.altered(i, [self.tape[first][1][0] + 3, True])))
        self.assertEqual(self.play(self.altered(i, [self.tape[first][1][0], False])), set())

    def test_lost_commit(self):
        """The guest forgets the last acknowledged batch, consistently in both tables."""
        for i, (kind, text) in enumerate(self.tape):
            if kind != "crash" or "@@A" not in text:
                continue
            number, last = re.findall(r"@@A(\d+)-(\d+)\n", text)[-1]
            tape = self.altered(i, text + "@@A%s-%d\n" % (number, int(last) + 5))
            self.assertEqual(self.play(tape), {"G5"})

    def test_nothing_on_the_host_disk(self):
        for i in range(len(self.tokens)):
            tokens = list(self.tokens)
            tokens[i] = []
            self.assertTrue(self.play(self.tape, tokens=tokens))


if __name__ == "__main__":
    unittest.main(warnings="ignore")

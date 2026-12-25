#!/usr/bin/env python3
"""Fast tests of verify_os_v2.py itself: no QEMU, needs root (chroot) and the target binaries.

    python3 tests/v2/test_verifier.py [-v]

  1. Are the expected values right?  The guest scripts run on the host's own Linux, in a
     chroot with the locked binaries, for many seeds and must match the models exactly.
  2. Does a wrong answer get caught?  recording-G*.json.z hold everything the machine
     answered during a good run on the reference Linux (see record.py).  Replaying one must
     pass; replaying it with any single answer altered must fail.

The end-to-end counterpart with really broken systems is tests/v2/sabotage.py.
"""
import concurrent.futures
import contextlib
import functools
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import verify_os_v2 as v  # noqa: E402

SEEDS = int(os.environ.get("SEEDS", "8"))
JOBS = os.cpu_count()


# -- 1. the models against the real programs -------------------------------

class Chroot:
    """The guest's view of the world: its binaries, scripts and tcc's sysroot."""

    def __init__(self, ver):
        self.dir = tempfile.mkdtemp(prefix="ondol-chroot-")
        for d in ("dev", "data", "tmp", "proc"):
            os.mkdir(self.dir + "/" + d)
        for name, blob in ver.blobs.items():
            path = self.dir + name
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(blob)
            os.chmod(path, 0o755)
        for name, minor in (("null", 3), ("zero", 5)):
            os.mknod(self.dir + "/dev/" + name, 0o666 | 0o020000, os.makedev(1, minor))
        self.sh("/bin/busybox --install -s /bin")

    def argv(self, command):
        return [shutil.which("chroot"), self.dir, "/bin/busybox", "sh", "-c", command]

    def sh(self, command, **kw):
        r = subprocess.run(self.argv(command), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, env={"PATH": "/bin", "HOME": "/root"}, **kw)
        return r.stdout.decode("latin-1"), r.returncode


class HostMachine:
    """Enough of a Machine to run the checks of G7 against the chroot."""

    def __init__(self, root):
        self.root = root

    def run(self, command, timeout=0, during=None):
        return self.root.sh(command)

    def sampler(self, *a):
        return None


def against_the_host(seed):
    with tempfile.TemporaryDirectory() as work, contextlib.redirect_stdout(io.StringIO()) as told:
        ver = v.Verifier("host-%d" % seed, "", work, 1.0)
        root = Chroot(ver)
        try:
            n = ver.late.randrange(10**4)
            assert root.sh("sh /verify/stress.sh 20 %d 2> /dev/null" % n)[0] == v.stress_answer(20, n), "stress"
            # G7, from the creation of the database to the audit of the concurrent run.  This is the
            # fastest machine the verifier will ever see; one of the lengths must be long enough.
            ver.vm, ver.gate = HostMachine(root), "G7"
            count = v.TRANSFERS
            for _ in range(4):
                ver.new_bank()
                started = time.monotonic()
                transfers, (out, _) = count, root.sh("sh /verify/bank.sh %d %d" % (ver.bank.number, count))
                count = ver.more_transfers(count, time.monotonic() - started)
                assert out == "writer 0\n" * v.WRITERS + "done\n", out
                together = ver.audit(transfers, 0)
                if all(ok for ok, _, _ in together):
                    break
            for x in together:
                ver.check(*x)
            # G8: both databases, until a SIGKILL
            number = ver.late.randrange(10**5, 10**6)
            for name in ("wal", "del"):
                book = v.Books(name, number)
                root.sh("sed s/NUMBER/%d/g /verify/%s.sql | /bin/sqlite3 -batch -bail -list /data/%s.db" % (number, name, name))
                for script in ("ledger.sh %s %d 0" % (name, number), 'bulk.sh %s %d 1 ""' % (name, number),
                               'bulk.sh %s %d 3 "PRAGMA wal_autocheckpoint=0;"' % (name, number)):
                    p = subprocess.Popen(root.argv("sh /verify/" + script), stdout=subprocess.PIPE, start_new_session=True,
                                         env={"PATH": "/bin"})
                    text = b""
                    while text.count(b"!\n") < 9 and "ledger" in script or text.count(b"@@bulk") < 2 and "bulk" in script:
                        got = os.read(p.stdout.fileno(), 4096)
                        assert got, "%s ended" % script
                        text += got
                    subprocess.run(["pkill", "-KILL", "-s", str(p.pid)])
                    text += p.stdout.read()
                    p.wait()
                    acked = book.acknowledged(text.decode())
                    rows, gen = (int(x) for x in ver.sql(name, "SELECT count(*) FROM ledger; SELECT max(gen) FROM bulk;").split())
                    assert rows // 5 in (acked[0], acked[0] + 1) and gen in (acked[1], acked[1] + 1), (acked, rows, gen)
                    book.batches, book.generation = rows // 5, gen
                assert book.batches >= 9 and book.generation >= 4, vars(book)
                assert ver.sql(name, "SELECT * FROM ledger ORDER BY batch,part;") == book.ledger(book.batches), "ledger"
                assert ver.sql(name, "SELECT * FROM tally;") == book.tally(book.batches), "tally"
                assert ver.sql(name, v.Books.BULK) == book.bulk(book.generation), "bulk"
            # G9: the compiler builds itself, and then the program
            for a, b in (("/bin/tcc", v.STAGE2), (v.STAGE2, v.STAGE3)):
                assert root.sh("sh /verify/build.sh %s %s" % (a, b)) == ("", 0), "build.sh"
            assert v.sha256(v.read_file(root.dir + v.STAGE3)) == ver.build_info["host_stage2_sha256"], "stage 3"
            salt = ver.late.randrange(1 << 31)
            root.sh("mkdir /data/project; cp /verify/project/* /data/project/; "
                    "echo '#define SALT %du' > /data/project/salt.h" % salt)
            assert root.sh("sh /verify/make.sh " + v.STAGE3) == ("", 0), "make.sh"
            cases = [(ver.late.randrange(1 << 32), ver.late.randrange(300, 900)) for _ in range(12)]
            out, _ = root.sh("sh /verify/programs.sh " + " ".join("%d %d" % c for c in cases))
            assert out == "".join("%sstatus %d\n" % ver.project.expected(salt, *c) for c in cases), "programs.sh"
        finally:
            shutil.rmtree(root.dir)
        return ver.failed["G7"], told.getvalue()


class HostLinux(unittest.TestCase):
    def test_models(self):
        with concurrent.futures.ProcessPoolExecutor(JOBS // 2 or 1) as pool:
            for failed, told in pool.map(against_the_host, range(SEEDS)):
                self.assertEqual(failed, [], told)


# -- 2. replay with altered answers ----------------------------------------

class Lost(v.Failure):
    pass


class ReplayMachine:
    """Answers from a recording instead of QEMU.  `tape` is a list of [kind, value]."""

    tape, pos = None, 0

    def __init__(self, *_):
        self.proc = types.SimpleNamespace(pid=1 << 30)
        self.started = 0

    @classmethod
    def next(cls, kind):
        if cls.pos >= len(cls.tape) or cls.tape[cls.pos][0] != kind:
            raise Lost("the replay left the recording")
        cls.pos += 1
        return cls.tape[cls.pos - 1][1]

    def nothing(self, *_, **__):
        pass

    wait_prompt = destroy = healthy = start = wait_for = nothing

    def run(self, command, timeout=0, during=None):
        if during:
            during()
        return tuple(self.next("run"))

    def sampler(self, samples, every=0, limit=0):
        def watch():
            for moment in self.next("samples"):
                samples.append({c: dict(zip(("RIP", "CR0", "CR3", "EFER", "CPL"), r)) for c, r in enumerate(moment)})
        return watch

    def stopwatch(self, command):
        return (*self.run(command), *self.next("watch"))

    def threads(self):
        return dict(self.next("threads"))

    def flushes(self):
        return tuple(self.next("flushes"))

    def killed(self, start):
        return self.next("killed")

    def poweroff(self):
        return tuple(self.next("poweroff"))


class ReplayDisk:
    url = ""

    def __init__(self, *_):
        pass

    def ask(self, *_, **__):
        return ReplayMachine.next("stats")

    def power_cut(self, *_, **__):
        report = ReplayMachine.next("cut")
        return {**report, **{k: range(report[k]) for k in ("dropped", "torn", "applied")}}

    def quit(self):
        return self.ask()

    def destroy(self):
        pass


@functools.cache
def recording(gate):
    with open(os.path.join(HERE, "recording-%s.json.z" % gate), "rb") as f:
        rec = json.loads(zlib.decompress(f.read()))
    v.Project.expected = functools.cache(v.Project.expected)
    v.sha256 = functools.cache(v.sha256)
    ver = v.Verifier(rec["seed"], "", "/nonexistent", 1.0)
    if v.sha256(ver.blobs["/verify/sums"]) != rec["sums"]:
        sys.exit("recording-%s.json.z was made by another version of the verifier; run record.py" % gate)
    return rec, ver.blobs, ver.project, ver.build_info


def play(gate, tape, seed=None):
    """Run the whole logic of a gate on a tape; return whether it passes, and what it says."""
    rec, blobs, project, info = recording(gate)
    v.Machine, v.Disk = ReplayMachine, ReplayDisk
    v.pieces_in_image = lambda path, wanted: ReplayMachine.next("pieces")
    v.subprocess = types.SimpleNamespace(run=lambda *a, **kw: None)
    v.os = types.SimpleNamespace(**{**vars(os), "kill": lambda *a: None})      # there is no process to kill
    v.LAST_WORDS = 0
    v.tcc_build, v.Project, real = lambda: info, lambda rng: project, (v.tcc_build, v.Project)
    ReplayMachine.tape, ReplayMachine.pos = tape, 0
    try:
        with contextlib.redirect_stdout(io.StringIO()) as told, tempfile.TemporaryDirectory() as work:
            ver = v.Verifier(seed or rec["seed"], "", work, 1.0)
            ver.build = lambda: None
            good = ver.run([gate])[gate]
    finally:
        v.tcc_build, v.Project = real
    if "verifier error" in told.getvalue():
        good = None
    return good and ReplayMachine.pos == len(tape), told.getvalue()


def mutants(text, rng):
    lines = text.splitlines(True)
    yield "empty", ""
    yield "one more line", text + "0\n"
    for _ in range(3):
        k = rng.randrange(len(lines))
        yield "line %d dropped" % k, "".join(lines[:k] + lines[k + 1:])
        digits = [m.start() for m in re.finditer(r"[0-9]", text)]
        if digits:
            p = rng.choice(digits)
            yield "digit at %d of %r" % (p, text[max(0, p - 15):p + 15]), \
                text[:p] + str((int(text[p]) + rng.randrange(1, 10)) % 10) + text[p + 1:]
    yield "no final newline", text[:-1]


def alterations(gate):
    """(what, position, new value) for every console answer of a recording."""
    rng = random.Random(gate)
    for i, (kind, value) in enumerate(recording(gate)[0]["tape"]):
        if kind != "run":
            continue
        text, status = value
        for name, mutant in [("unexpected output", "Segmentation fault\n")] if not text else mutants(text, rng):
            if mutant != text:
                yield "%s in %r" % (name, text[:60]), i, [mutant, status]


def try_alteration(gate, i, value):
    tape = list(recording(gate)[0]["tape"])
    tape[i] = [tape[i][0], value]
    return play(gate, tape)


# Answers, or parts of them, that promise nothing.
FREE = re.compile(
    r"in ''$|"                                      # some commands print nothing and are followed by a real check
    r"in 'MemTotal|"                                # measurements: see test_leaks
    r"in '(10000|PASSIVE)|"                         # logs of G7: see test_transactions
    r"in '(tlb|shm)test|"                           # see test_tests
    r"in '4152\\n'$|"                              # how big the -wal file is
    r"digit at \d+ of '\d+\\n\d\\n'|"                 # G8: how many rows; the rows themselves are hashed
    r"(more line|final newline) in '[0-9a-f]{60}'|"    # what follows a hash
    r"in 'f0VMR")


class Replay(unittest.TestCase):
    gates = [g for g in ("G6", "G7", "G8", "G9") if os.path.exists(os.path.join(HERE, "recording-%s.json.z" % g))]

    def all(self, calls):
        with concurrent.futures.ProcessPoolExecutor(JOBS) as pool:
            return list(pool.map(try_alteration, *zip(*calls), chunksize=4))

    def tape(self, gate):
        return recording(gate)[0]["tape"]

    def test_there_are_recordings(self):
        self.assertEqual(self.gates, ["G6", "G7", "G8", "G9"])

    def test_good_tapes_pass(self):
        for gate in self.gates:
            good, told = play(gate, self.tape(gate))
            self.assertTrue(good, told)
            good, told = play(gate, self.tape(gate), "another")
            self.assertFalse(good, told)
            self.assertIsNotNone(good, told)

    def test_every_answer_counts(self):
        """Alter one console answer at a time; every alteration must be noticed, and by a check."""
        for gate in self.gates:
            cases = list(alterations(gate))
            results = self.all([(gate, i, value) for _, i, value in cases])
            crashed = [(c[0], told[-1500:]) for c, (good, told) in zip(cases, results) if good is None]
            missed = [c[0] for c, (good, _) in zip(cases, results) if good]
            print("\n%s: %d altered answers, %d not noticed" % (gate, len(cases), len(missed)))
            self.assertEqual(crashed, [])
            self.assertEqual([m for m in missed if not FREE.search(m)], [], "\n".join(missed))

    def expect(self, gate, *cases):
        """Each case: what, position, new value, and words of the check that must fail (or None: must pass)."""
        results = self.all([(gate, i, value) for _, i, value, _ in cases])
        for (what, _, _, words), (good, told) in zip(cases, results):
            with self.subTest(what):
                if words is None:
                    self.assertTrue(good, told)
                else:
                    self.assertIs(good, False, told)
                    self.assertRegex(told, r"(?m)^  FAIL  .*" + words)

    def places(self, gate, kind, pattern=""):
        return [i for i, (k, x) in enumerate(self.tape(gate)) if k == kind and (not pattern or re.search(pattern, x[0], re.M))]

    def test_cpus(self):
        """One CPU never in user mode; all in kernel mode; all with one page table; no paging."""
        for gate in "G6", "G9":
            tape = self.tape(gate)
            for i in self.places(gate, "samples"):
                def change(cpus, name, value):
                    k = ("RIP", "CR0", "CR3", "EFER", "CPL").index(name)
                    return [[r[:k] + [value] + r[k + 1:] if c in cpus else r for c, r in enumerate(m)] for m in tape[i][1]]
                others = [j for j in self.places(gate, "samples") if j != i]
                if gate == "G9" or len(tape[i][1]) < 5 or tape[i + 1][1][0].startswith("1 50 "):
                    continue        # several commands are judged together
                self.expect(gate, ("CPU 2", i, change([2], "CPL", 0), "all four CPUs run user code"),
                            ("ring 0", i, change(range(4), "CPL", 0), "all four CPUs run user code"),
                            ("no paging", i, change(range(4), "CR0", 0x11), "all four CPUs run user code"),
                            ("no long mode", i, change(range(4), "EFER", 0), "all four CPUs run user code"))
                self.assertTrue(others)

    def test_scaling(self):
        """The processes of a big kernel lock take four times as long as one."""
        tape = self.tape("G6")
        watches = self.places("G6", "watch")
        slow = list(tape)
        for i in watches:
            wall, host = tape[i][1]
            if tape[i - 1][1][0].count("records") == 4:
                slow[i] = ["watch", [wall * 4, host]]
        good, told = play("G6", slow)
        self.assertIsNot(good, True)
        self.assertRegex(told, "FAIL")

    def test_leaks(self):
        meters = self.places("G6", "run", r"^MemTotal")
        self.assertEqual(len(meters), 1 + v.STRESS_ROUNDS)

        def leak(regex, step):
            tape = list(self.tape("G6"))
            for n, i in enumerate(meters):
                text, status = tape[i][1]
                new = re.sub(regex, lambda m: m.group(1) + str(int(m.group(2)) + n * step), text, flags=re.M)
                self.assertTrue(n == 0 or new != text)
                tape[i] = ["run", [new, status]]
            good, told = play("G6", tape)
            return good or re.findall(r"^  FAIL  (.*?):", told, re.M)
        self.assertEqual(leak(r"^(MemFree:\s+)(\d+)", -4 * 620), ["no memory leak"])     # a page per process
        self.assertEqual(leak(r"^(procs )(\d+)", 50), ["no PID leak"])
        self.assertEqual(leak(r"^(zombies )(\d+)", 1), ["no PID leak"])
        self.assertEqual(leak(r"^(programs )(\d+)", 1), ["no PID leak"])
        self.assertEqual(leak(r"^(fds )(\d+)", 50), ["no FD leak"])
        self.assertEqual(leak(r"^(probe fd=)(\d+)", 1), ["no FD leak"])
        self.assertIs(leak(r"^(MemFree:\s+)(\d+)", -128), True)                         # harmless noise

    def test_tests(self):
        """What tlbtest and shmtest say."""
        a, = self.places("G6", "run", "^tlbtest: PASS")
        b, = self.places("G7", "run", "^shmtest: PASS")
        for gate, i, changes in (
                ("G6", a, ((r"late=0", "late=1"), (r"stale=0", "stale=1"), (r"rounds=200", "rounds=199"), (r"cpus=4", "cpus=3"),
                           (r"speedup=\S+", "speedup=1.79"), (r"atomic=8", "atomic=7"), (r"mutex=4", "mutex=3"),
                           (r"segv=\d+", "segv=9"), (r"tlbtest c: ok.*\n", ""), (r"b: ok", "b: FAIL"), (r"PASS", "FAIL"))),
                ("G7", b, ((r"rounds=10000", "rounds=9999"), (r"bytes=\d+", "bytes=0"), (r"contended=6", "contended=5"),
                           (r"kills=\d+", "kills=0"), (r"shmtest lock: ok.*\n", ""), (r"PASS", "FAIL")))):
            text, status = self.tape(gate)[i][1]
            cases = []
            for old, new in changes:
                changed = re.sub(old, new, text)
                self.assertNotEqual(changed, text)
                cases.append((old, i, [changed, status], ""))
            self.expect(gate, *cases, ("status", i, [text, 1], "test"))

    def test_transactions(self):
        """G7: one wrong number anywhere in what the writers and readers saw."""
        rng, cases = random.Random(7), []
        for start, words in ((r"\A10000\n\d+\n@0$", "every acknowledged commit|every snapshot"),
                             (r"\A10000\nfirst\|", "every snapshot")):
            for i in self.places("G7", "run", start):
                text, status = self.tape("G7")[i][1]
                spots = [m.start() for m in re.finditer(r"(?<=[|@\d])\d", re.sub(r"\A10000|^\d+$|wait.*", lambda m: "x" * len(m[0]), text, flags=re.M))]
                for p in rng.sample(spots, 12):
                    cases.append(("%r" % text[max(0, p - 12):p + 9], i, [
                        text[:p] + str((int(text[p]) + rng.randrange(1, 10)) % 10) + text[p + 1:], status], words))
        self.assertGreater(len(cases), 60)
        self.expect("G7", *cases)

    def test_power_cuts(self):
        """G8: a commit the console promised and the disk forgot; a guest that does not flush."""
        tape, cases = self.tape("G8"), []
        for i in self.places("G8", "killed"):
            text = tape[i][1]
            for name, k in {m[0]: int(m[1]) for m in re.findall(r"@@(wal|del|bulkwal|bulkdel)-(\d+)-\d+!\n", text)}.items():
                m = re.findall(r"@@%s-(\d+)-(\d+)!\n" % name, text)[-1]
                # The next number has a check value 31 higher.
                more = "@@%s-%d-%d!\n" % (name, k + 3, (int(m[1]) + 93) % 9973)
                cases.append((more, i, text + more, "no acknowledged commit"))
                if not name.startswith("bulk"):         # those also tell whether the cut came in time
                    cases.append(("torn marker", i, text + more.replace("!", ""), None))
            cases.append(("error", i, text + "Error: disk I/O error\n", "the databases worked"))
        self.assertGreater(len(cases), 30)
        self.expect("G8", *cases)
        stats = self.places("G8", "cut")
        self.assertGreaterEqual(len(stats), 12)
        self.expect("G8", *[("no flushes", i, {**tape[i][1], "flushes": 0}, "the guest had flushed") for i in stats],
                    *[("write through", i, [tape[i][1][0], False], "volatile write cache")
                      for i in self.places("G8", "flushes")])

    def test_image(self):
        """G9: the files are not in the image, or were there from the start."""
        fresh, built = self.places("G9", "pieces")
        many = len(self.tape("G9")[built][1]["stage2"])
        self.expect("G9", ("once", built, {"stage2": [1] * many}, "both files are in the image"),
                    ("before", fresh, {"stage2": [1] * many}, "it was compiled here"))

    def test_power_off(self):
        for gate in "G7", "G8", "G9":
            self.expect(gate, *[(str(end), i, end, "") for i in self.places(gate, "poweroff")
                                for end in ([0, "guest-reset"], [1, "guest-shutdown"], [-9, None])])


if __name__ == "__main__":
    unittest.main(warnings="ignore")

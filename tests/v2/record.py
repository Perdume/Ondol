#!/usr/bin/env python3
"""Record what the machine answers during a good run, for tests/v2/test_verifier.py.

    python3 tests/v2/record.py [GATE...]        (uses refs/linux/mkimage, 5 min)

Every gate gets a tape of its own: tests/v2/recording-G6.json.z and so on.
"""
import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import verify_os_v2 as v  # noqa: E402

GATES = ("G6", "G7", "G8", "G9")
REGISTERS = ("RIP", "CR0", "CR3", "EFER", "CPL")
tape = []


class Recorder(v.Machine):
    def run(self, *a, **kw):
        got = super().run(*a, **kw)
        tape.append(["run", list(got)])
        return got

    def sampler(self, samples, *a, **kw):
        n, inner = len(samples), super().sampler(samples, *a, **kw)

        def watch(done):
            inner(done)
            tape.append(["samples", [[[r[x] for x in REGISTERS] for _, r in sorted(cpus.items())]
                                     for cpus in samples[n:]]])
        return watch

    def stopwatch(self, command):
        n = len(tape)
        out, status, wall, host = super().stopwatch(command)
        tape[n:] = [x for x in tape[n:] if x[0] == "run"]
        tape.append(["watch", [wall, host]])
        return out, status, wall, host

    def threads(self):
        tape.append(["threads", sorted(super().threads().items())])
        return dict(tape[-1][1])

    def flushes(self):
        tape.append(["flushes", list(super().flushes())])
        return tape[-1][1]

    def killed(self, start):
        tape.append(["killed", super().killed(start)])
        return tape[-1][1]

    def poweroff(self):
        tape.append(["poweroff", list(super().poweroff())])
        return tape[-1][1]


class DiskRecorder(v.Disk):
    def ask(self, *a, **kw):
        tape.append(["stats", super().ask(*a, **kw)])
        return tape[-1][1]

    def power_cut(self, *a, **kw):
        n = len(tape)
        report = super().power_cut(*a, **kw)
        del tape[n:]
        # The verifier only counts these lists.
        tape.append(["cut", {**report, **{k: len(report[k]) for k in ("dropped", "torn", "applied")}}])
        return report


def pieces_in_image(path, blobs, real=v.pieces_in_image):
    got = real(path, blobs)
    if v.HERE not in path:
        tape.append(["pieces", got])
    return got


def record(gate):
    seed = "recording-" + gate
    v.Machine, v.Disk, v.pieces_in_image = Recorder, DiskRecorder, pieces_in_image
    with tempfile.TemporaryDirectory() as work:
        ver = v.Verifier(seed, os.path.join(v.HERE, "refs/linux/mkimage"), work, 1.0)
        build = ver.build

        def and_rewind():
            build()
            tape.clear()
        ver.build = and_rewind
        if not all(ver.run([gate]).values()):
            sys.exit("not recorded: the run was not good")
    data = json.dumps({"seed": seed, "sums": v.sha256(ver.blobs["/verify/sums"]), "tape": tape})
    with open(os.path.join(HERE, "recording-%s.json.z" % gate), "wb") as f:
        f.write(zlib.compress(data.encode(), 9))
    print("recorded %d answers of %s" % (len(tape), gate))


if __name__ == "__main__":
    gates = sys.argv[1:] or list(GATES)
    if len(gates) == 1:
        record(gates[0])
    else:
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            sys.exit(any(pool.map(lambda g: subprocess.run([sys.executable, __file__, g]).returncode, gates)))

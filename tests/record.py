#!/usr/bin/env python3
"""Record what the machine answers during a good run, for tests/test_verifier.py.

    python3 tests/record.py [SEED]        (uses refs/linux/mkimage)
"""
import json
import os
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import verify_os as v  # noqa: E402

tape, tokens = [], []


class Recorder(v.Machine):
    def run(self, command, timeout=v.T_CMD, during=None):
        if not during:
            got = super().run(command, timeout)
        else:
            samples, live = [], super().registers

            def sample():
                samples.append(live())
                return samples[-1]
            self.registers = sample
            got = super().run(command, timeout, during)
            del self.registers
            tape.append(["samples", samples])
        tape.append(["run", list(got)])
        return got

    def registers(self):
        tape.append(["registers", super().registers()])
        return tape[-1][1]

    def flushes(self):
        got = super().flushes()
        tape.append(["flushes", list(got)])
        return got

    def crash(self, *a, **kw):
        tape.append(["crash", super().crash(*a, **kw)])
        return tape[-1][1]

    def poweroff(self):
        got = super().poweroff()
        tape.append(["poweroff", list(got)])
        return got


def image_tokens(path, regex, real=v.image_tokens):
    got = real(path, regex)
    tokens.append(sorted(t.decode() for t in got))
    return got


v.Machine, v.image_tokens = Recorder, image_tokens
seed = sys.argv[1] if len(sys.argv) > 1 else "recording"
with tempfile.TemporaryDirectory() as work:
    ver = v.Verifier(seed, os.path.join(v.HERE, "refs/linux/mkimage"), work, 1.0)
    results = ver.run(v.Verifier.GATES)
if not all(results.values()):
    sys.exit("not recorded: the run was not good")
data = json.dumps({"seed": seed, "busybox": v.sha256(ver.blobs["/bin/busybox"]), "tape": tape, "tokens": tokens})
with open(os.path.join(HERE, "recording.json.z"), "wb") as f:
    f.write(zlib.compress(data.encode(), 9))
print("recorded %d answers" % len(tape))

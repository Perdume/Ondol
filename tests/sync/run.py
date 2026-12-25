#!/usr/bin/env python3
"""Parts of the kernel as programs on the host's CPUs: locks, wait queues, frames and heap (host.rs),
pipes, the terminal, the log and timers (io.rs).

    tests/sync/run.py [SECONDS [NAME]]     how long each test runs with 1, 2, 4 and 8 CPUs; which one
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

with tempfile.TemporaryDirectory() as tmp:
    for program in "host", "io":
        exe = os.path.join(tmp, program)
        for features in [], ["--cfg", 'feature="lockcheck"']:
            r = subprocess.run(["rustc", "--edition", "2024", "-O", "-C", "debug-assertions=on", "-A", "warnings", *features,
                                "-o", exe, os.path.join(HERE, program + ".rs")])
            if r.returncode or subprocess.run([exe, *sys.argv[1:]]).returncode:
                sys.exit("FAIL")
print("PASS")

#!/usr/bin/env python3
"""Puts mistakes into a copy of the kernel and looks whether filestress finds them on four CPUs.

    python3 tests/smp/sabotage.py [WORD]     only those whose name contains WORD
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
ELF = "target/x86_64-unknown-none/release/ondol-kernel"

# Name, test that has to notice, more options for run.py, file, what is there, what it becomes.
MISTAKES = [
    ("a lock is checked first and taken in a second step", "lock", [], "kernel/src/vfs/lock.rs",
     "                return Try::By(other.owner);\n            }\n",
     "                return Try::By(other.owner);\n            }\n            Try::NoRoom\n        });\n"
     "        if let Try::By(o) = first { return Try::By(o); }\n        self.held.with(|h| {\n"),
    ("cutting a file leaves the mappings alone", "map", [], "kernel/src/vfs/inode.rs",
     "            mm::space::truncated(self, len);\n", ""),
    ("a page that was cut off meanwhile is mapped", "cut", ["-j", "4"], "kernel/src/mm/space.rs",
     "if self.seq != w.seq || w.inode.epoch() != w.epoch {", "if self.seq != w.seq {"),
    ("a hole that is mapped for reading stays a page of zeros", "map", [], "kernel/src/mm/space.rs",
     "            (How::Share { state: SHARED }, None) => return self.fetch_direct(va, w),\n", ""),
    ("pages that somebody uses are thrown out", "press", ["--mem", "24M"], "fs/src/cache.rs",
     "e.page.refs() == 1", "e.page.refs() <= 3"),
]


def main():
    word = sys.argv[1] if len(sys.argv) > 1 else ""
    missed = 0
    with tempfile.TemporaryDirectory(prefix="smp-sab-") as tmp:
        shutil.copytree(ROOT, os.path.join(tmp, "o"), symlinks=True, ignore=shutil.ignore_patterns("target", "verify-out"))
        here = os.path.join(tmp, "o")

        def run(test, options):
            b = subprocess.run(["cargo", "build", "-q", "--release", "--offline", "-p", "ondol-kernel",
                                "--target", "x86_64-unknown-none"], cwd=here, capture_output=True, text=True)
            if b.returncode:
                sys.exit(b.stderr[-3000:])
            r = subprocess.run([sys.executable, os.path.join(HERE, "run.py"), "--time", "10", "--kernel",
                                os.path.join(here, ELF), *options, *test], capture_output=True, text=True, timeout=300)
            return r.returncode, " / ".join(re.findall(r"FAIL +[\d.]+s seed \w+ (.*)", r.stdout))

        code, why = run(["lock", "map", "cut", "press"], ["-j", "4"])
        if code:
            sys.exit(f"fails without any mistake: {why}")
        for name, test, options, file, good, bad in MISTAKES:
            if word not in name:
                continue
            path = os.path.join(here, file)
            text = open(path).read()
            assert text.count(good) == 1, f"{file} has changed: {good!r}"
            changed = text.replace(good, bad)
            if "let Try::By(o) = first" in bad:
                changed = changed.replace("fn attempt(&self, w: &Wish) -> Try {\n        self.held.with(|h| {",
                                          "fn attempt(&self, w: &Wish) -> Try {\n        let first = self.held.with(|h| {")
            open(path, "w").write(changed)
            code, why = run([test], options)
            open(path, "w").write(text)
            missed += code == 0
            print(f"{'found ' if code else 'MISSED'} {name}{': ' + why[:160] if code else ''}", flush=True)
    sys.exit(missed > 0)


if __name__ == "__main__":
    main()

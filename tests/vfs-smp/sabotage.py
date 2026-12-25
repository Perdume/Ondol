#!/usr/bin/env python3
"""Puts mistakes into a copy of the kernel's VFS and looks whether the tests of this folder find them.

    python3 tests/vfs-smp/sabotage.py [WORD]     only those whose name contains WORD
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
VFS = "kernel/src/vfs/"

# Name, test that has to notice, file, what is there, what it becomes.
MISTAKES = [
    ("a page enters the index whatever was cut meanwhile", "coherent", "index.rs",
     "if self.epoch.load(Ordering::Relaxed) != epoch {", "if epoch == u64::MAX {"),
    ("cutting leaves the index alone", "coherent", "inode.rs",
     "self.index.cut(len.div_ceil(PAGE as u64));", ""),
    ("an inode that goes takes a newer one out of the table", "identity", "inode.rs",
     "is_some_and(|w| core::ptr::eq(w.as_ptr(), self))", "is_some()"),
    ("an inode is entered over one that lives", "identity", "inode.rs",
     "&& t.inodes.get(&ino).is_none_or(|w| w.strong_count() == 0)", ""),
    ("the length was read before somebody else changed it", "identity", "inode.rs",
     "t.gone[ino as usize % 64] == gone &&", "true &&"),
    ("no second look with the list of waiters locked", "locks", "lock.rs",
     "b.retain(|x| x.ticket != ticket);\n                match self.attempt(w) {", "b.retain(|x| x.ticket != ticket);\n                match first {"),
    ("whoever unlocks leaves the lines of the waiters", "locks", "lock.rs",
     "b.retain(|x| x.by != owner || x.on != self.id)", "b.retain(|_| true)"),
    ("closing a file does not wake those who wait for its locks", "locks", "lock.rs",
     "if self.held.with(|h| h.ranges.drop_owner(owner)) {", "if self.held.with(|h| h.ranges.drop_owner(owner)) && owner == Owner::Ofd(0) {"),
    ("two threads may get the same number", "descriptors", "fdtable.rs",
     "    slots[fd] = Slot::Kept;\n", ""),
    ("writers and programs are counted without looking", "programs", "inode.rs",
     "let less = |n| if n > 0 { None } else { Some(n - 1) };", "let less = |n| Some(n - 1);"),
    ("writes with O_APPEND do not wait for each other", "append", "inode.rs",
     "        let one_writer = self.wlock.lock();\n", "        let one_writer = ();\n"),
    ("the last user of a table leaves it to others to close it", "exits", "fdtable.rs",
     "if self.users.fetch_sub(1, Ordering::AcqRel) == 1 {", "if self.users.fetch_sub(1, Ordering::AcqRel) == 0 {"),
]


def main():
    word = sys.argv[1] if len(sys.argv) > 1 else ""
    missed = 0
    with tempfile.TemporaryDirectory(prefix="vfs-smp-") as tmp:
        for part in ["kernel", "fs", "tests/vfs-smp"]:
            shutil.copytree(os.path.join(ROOT, part), os.path.join(tmp, part), symlinks=True,
                            ignore=shutil.ignore_patterns("target"))
        shutil.copy(os.path.join(ROOT, "Cargo.toml"), tmp)
        here = os.path.join(tmp, "tests/vfs-smp")

        def run(test, seconds):
            b = subprocess.run(["cargo", "build", "-q", "--release", "--offline"], cwd=here, capture_output=True, text=True)
            if b.returncode:
                sys.exit(b.stderr[-3000:])
            r = subprocess.run(["target/release/vfs-smp", str(seconds), test], cwd=here, capture_output=True, text=True, timeout=120)
            return r.returncode, next((x for x in r.stderr.split("\n") if x and not x.startswith(("vfs:", "panicked"))), "")

        code, why = run("", 0.3)
        if code:
            sys.exit(f"fails without any mistake: {why}")
        for name, test, file, good, bad in MISTAKES:
            if word not in name:
                continue
            path = os.path.join(tmp, VFS, file)
            text = open(path).read()
            assert text.count(good) == 1, f"{file} has changed: {good!r}"
            changed = text.replace(good, bad)
            if "match first {" in bad:
                changed = changed.replace("wait_int(None, || match self.attempt(w) {\n",
                                          "wait_int(None, || match self.attempt(w) {\n            first @ Try::By(_) => BLOCKED.with(|b| {\n",
                                          1).replace("            Try::By(_) => BLOCKED.with(|b| {\n", "", 1)
            open(path, "w").write(changed)
            code, why = run(test, 3)
            open(path, "w").write(text)
            missed += code == 0
            print(f"{'found ' if code else 'MISSED'} {name}{': ' + why[:140] if code else ''}", flush=True)
    sys.exit(missed > 0)


if __name__ == "__main__":
    main()

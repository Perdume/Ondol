#!/usr/bin/env python3
"""Breaks the filesystem on purpose, one bug at a time, and checks that the tests notice.

    fs/tests/sabotage.py [WORD ...]     only the bugs whose name contains one of the words

Works on copies in a temporary directory. Exit code 0 means that every bug was caught.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

FS = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))

WORKSPACE = """
[workspace]
resolver = "3"
members = ["fs"]
[workspace.package]
version = "0.1.0"
edition = "2024"
rust-version = "1.97"
license = "LicenseRef-Proprietary"
publish = false
[profile.dev]
opt-level = 3
debug = false
"""

# Name, file, what to replace, replacement.
BUGS = [
    # Commit.
    ("the commit block does not wait for the copies", "log.rs", "self.disk.write(&body)?;\n        self.disk.flush()?;", "self.disk.write(&body)?;"),
    ("a commit is reported before it is safe", "log.rs", "self.buffers.seal.clone())])?;\n        self.disk.flush()?;", "self.buffers.seal.clone())])?;"),
    ("a commit does not wait for room in the log", "log.rs", "if core.room() >= len {", "if core.room() >= len || core.room() > 0 {"),
    ("what is freed is forgotten after what is written", "log.rs", "        for b in &t.freed {\n            core.logged.remove(b);\n        }\n        for (i, (b, sum)) in list.into_iter().enumerate() {",
     "        let freed = t.freed.clone();\n        for (i, (b, sum)) in list.into_iter().enumerate() {\n            if freed.contains(&b) { continue }"),
    ("a freed block loses its committed copy at once", "cache.rs", "self.open.freed.insert(b);", "self.logged.remove(&b);"),
    # Waiting for a commit.
    ("fsync does nothing", "log.rs", "        drop(core);\n        self.settle(Ticket(seq))\n    }", "        drop(core);\n        let _ = seq;\n        Ok(())\n    }"),
    ("fsync overlooks what is on its way", "log.rs", ".or(core.closing.as_ref().filter(touched))", ""),
    ("a ticket overlooks what is on its way", "log.rs", "Some(t) => t.seq,", "Some(t) => t.seq - 1,"),
    ("any commit will do", "log.rs", "                self.progress.wait(seen);\n                continue;\n            }\n            core.committing = true;", "                self.progress.wait(seen);\n                return Ok(());\n            }\n            core.committing = true;"),
    ("maintain does not commit", "log.rs", "        } else if old {\n            self.settle(Ticket(seq))?;", "        } else if old {\n            let _ = seq;"),
    # Checkpoint.
    ("the head moves before the home blocks are safe", "log.rs", "        self.disk.flush()?;\n        // Everything is home.", "        // Everything is home."),
    ("a checkpoint does not wait for the head", "log.rs", "self.buffers.head.clone())])?;\n        self.disk.flush()?;", "self.buffers.head.clone())])?;"),
    ("a checkpoint always overwrites the same head", "log.rs", "((HEADS + (turn % 2) as u32) as u64, self", "(HEADS as u64, self"),
    ("changes go home before they are committed", "log.rs", "let changed = core.open.changes(b) || core", "let changed = core"),
    ("changes go home while they are being committed", "log.rs", "core.open.changes(b) || core.closing.as_ref().is_some_and(|t| t.changes(b))", "core.open.changes(b)"),
    ("stores that were never committed go home", "log.rs", "if changed || mapped || core", "let _ = mapped;\n                if changed || core"),
    ("a checkpoint forgets what was committed meanwhile", "log.rs", "core.logged.retain(|_, l| l.seq > done);", "core.logged.clear();"),
    ("a checkpoint gives away the place of what was committed meanwhile", "log.rs", "used: core.log.used - used", "used: 0"),
    # Recovery.
    ("replay does not look for the commit block", "log.rs", "if !commits(last.bytes(), first.bytes()) {", "if false {"),
    ("replay takes any commit block", "layout.rs", "sealed && b[8..36] == txn[8..36] && get32(b, 36) == get32(txn, SEAL)", "sealed"),
    ("replay writes the oldest copy", "log.rs", "newest.insert(home, p);", "newest.entry(home).or_insert(p);"),
    ("replay ignores the sequence number", "layout.rs", "get64(b, 24) == seq && ", "{ let _ = seq; true } && "),
    ("replay ignores the checksum of the first block", "layout.rs", "get64(b, 24) == seq && get32(b, SEAL) == crc(&b[..SEAL])", "get64(b, 24) == seq"),
    ("replay moves the head before the home blocks are safe", "log.rs", "    if report.blocks > 0 {\n        disk.flush()?;\n    }", ""),
    ("replay does not wait for the head", "log.rs", "as u64, first)])?;\n    disk.flush()?;", "as u64, first)])?;"),
    ("sequence numbers go on without a gap after replay", "log.rs", "seq: seq + g.log_len as u64 + 1", "seq"),
    ("deleted open files stay after a crash", "fs.rs", "fs.run(|core| core.remove_orphan(ino))?;", "let _ = ino;"),
    # Memory.
    ("making room forgets what is only in the log", "cache.rs", "\n            && !self.logged.contains_key(&b)", ""),
    ("making room forgets what is on its way", "cache.rs", "\n            && !self.closing.as_ref().is_some_and(|t| t.dirty.contains(&b))\n            && ", "\n            && "),
    ("making room takes pages in use", "cache.rs", "e.page.refs() == 1\n            && ", ""),
    ("a cache full of changes does not make room", "cache.rs", "            self.checkpoint()?;\n        }\n    }", "            return Err(Errno::ENOMEM);\n        }\n    }"),
    ("a full disk does not wait for removals", "cache.rs", "return Err(Stop::Leaving);", "{}"),
    ("a write makes no pages for pointer blocks", "file.rs", "need += (table == 0 && !shared) as u32;", "let _ = shared;"),
    ("a write makes no pages for what is not cached", "file.rs", "pages += (b != 0 && !self.cache.contains_key(&b)) as usize;", "let _ = b;\n            pages += 0;"),
    ("a long write goes on with the wrong data", "file.rs", "                    data.skip(n);\n", "                    data.skip(n.min(BLOCK));\n"),
    ("a full disk is noticed a block late", "file.rs", "return Ok((k, before));", "let _ = before;\n                return Ok((k + 1, need));"),
    # Several at once.
    ("two may read the same block", "cache.rs", "None if self.reading.contains_key(&b) => Err(Stop::Wait),", ""),
    ("a block that changed hands is overwritten by the old contents", "cache.rs", "if core.reading.get(&b) != Some(&me) {", "if false {"),
    # Mapped pages.
    ("saving overlooks that something else is on its way", "log.rs", "m.sum == sum && !closing", "{ let _ = closing; m.sum == sum }"),
    ("unmapping overlooks that something else is on its way", "file.rs", "(closing || m.sum != sum_of(page, end))", "({ let _ = closing; m.sum != sum_of(page, end) })"),
    ("unmapping overlooks changes", "file.rs", "(closing || m.sum != sum_of(page, end))", "closing"),
    ("what is after the end of a mapped file is saved", "log.rs", "clear(to, m.end, BLOCK);", "let _ = m.end;"),
]


def test(original, bug):
    name, file, old, new = bug
    with tempfile.TemporaryDirectory(prefix="ondol-sabotage-") as d:
        shutil.copytree(original, os.path.join(d, "fs"))
        with open(os.path.join(d, "Cargo.toml"), "w") as f:
            f.write(WORKSPACE)
        path = os.path.join(d, "fs", "src", file)
        with open(path) as f:
            source = f.read()
        if source.count(old) != 1:
            return name, "the place to break was found %d times in %s" % (source.count(old), file)
        with open(path, "w") as f:
            f.write(source.replace(old, new))
        # The quick ones first. The others only if those notice nothing.
        for only in (["--lib", "--test", "basic", "--test", "threads"], ["--test", "random", "--test", "crash"]):
            run = subprocess.run(["cargo", "test", "--offline", "-p", "ondol-fs", "--no-fail-fast", *only], cwd=d, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if "could not compile" in run.stdout:
                return name, "does not compile\n" + run.stdout[-1500:]
            failed = [line.split()[1] for line in run.stdout.splitlines() if line.startswith("test ") and line.endswith("FAILED")]
            if run.returncode:
                return name, failed or ["a test program that died"]
        return name, "NOT NOTICED"


def main():
    words = sys.argv[1:]
    bugs = [b for b in BUGS if not words or any(w in b[0] for w in words)]
    bad = 0
    with tempfile.TemporaryDirectory(prefix="ondol-sabotage-") as d, ThreadPoolExecutor(3) as pool:
        # So that the source may change while this runs.
        original = os.path.join(d, "fs")
        shutil.copytree(FS, original, ignore=shutil.ignore_patterns("target"))
        for name, result in pool.map(lambda b: test(original, b), bugs):
            caught = isinstance(result, list)
            bad += not caught
            print("%s  %s: %s" % ("ok  " if caught else "FAIL", name, ", ".join(result) if caught else result), flush=True)
    sys.exit(bad != 0)


if __name__ == "__main__":
    main()

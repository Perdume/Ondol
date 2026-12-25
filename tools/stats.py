#!/usr/bin/env python3
"""List the system calls the kernel implements and count the lines of code, from the sources.

    python3 tools/stats.py                 the files as they are now
    python3 tools/stats.py --since [REV]   and what changed since REV (default: 9f73e1c, Ondol v1)
"""
import argparse
import io
import pathlib
import re
import subprocess
import tarfile
import tempfile

HERE = pathlib.Path(__file__).resolve().parent.parent
V1 = "9f73e1c"
UNISTD = "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"
REFUSED = re.compile(r"Err\(Errno::(EAFNOSUPPORT|EOPNOTSUPP|ENOSYS|EPERM)\)|misc::not_a_socket")
TABLES = (("kernel/src/syscall/mod.rs", "fn call("), ("kernel/src/syscall/file.rs", "pub fn call("))

SYSTEM = [
    ("boot loader (NASM)", False, ["boot/*.asm", "boot/*.inc"]),
    ("kernel (Rust)", False, ["kernel/src/**/*.rs"]),
    ("file system crate (Rust)", False, ["fs/src/**/*.rs"]),
]
AROUND = [
    ("image builder", False, ["tools/**/*.rs", "mkimage"]),
    ("tests", True, ["[!t]*/**/*.rs", "boot/**/*.py", "tests/**/*.py", "tests/**/*.rs", "tests/**/*.c", "tests/**/*.sh"]),
    ("locked verifiers", False, ["verify_os.py", "verify_os_v2.py", "nbd_adversary.py", "targets_v2/*.c"]),
]


def body(root, path, start):
    text = (root / path).read_text()
    text = text[text.index(start):]
    return text[:text.index("\n}\n")]


def arms(text):
    """(number, right-hand side) of every arm of the outer match."""
    for m in re.finditer(r"^        (\d[\d |.=]*) => (.*)$", text, re.M):
        for part in m[1].split("|"):
            lo, _, hi = part.strip().partition("..=")
            for nr in range(int(lo), int(hi or lo) + 1):
                yield nr, m[2]


def system_calls(root):
    """Numbers of the implemented ones, and of those answered with a fixed error."""
    table = [arm for path, start in TABLES for arm in arms(body(root, path, start))]
    refused = {nr for nr, rhs in table if REFUSED.match(rhs)}
    return {nr for nr, rhs in table} - refused, refused


def is_test(root, f):
    f = f.relative_to(root)
    return "selftest" in f.as_posix() or "test" in f.parent.as_posix() or f.name == "test.rs"


def lines(root, tests, globs):
    """Lines, and lines without blank ones and comments."""
    n = code = 0
    for g in globs:
        for f in sorted(root.glob(g)):
            if is_test(root, f) != tests or "target" in f.relative_to(root).parts:
                continue
            for line in f.read_text().splitlines():
                n += 1
                s = line.strip()
                code += bool(s) and not s.startswith(("//", ";", "#!", "# "))
    return n, code


def old_tree(rev, into):
    """This directory as it was at `rev`."""
    git = lambda *a, **kw: subprocess.check_output(["git", *a], **kw)
    top = git("rev-parse", "--show-toplevel", cwd=HERE, text=True).strip()
    tar = git("archive", "%s:%s" % (rev, HERE.relative_to(top)), cwd=top)
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        t.extractall(into, filter="data")
    return pathlib.Path(into)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--since", nargs="?", const=V1, metavar="REV")
    args = ap.parse_args()
    names = {int(n): name for name, n in re.findall(r"#define __NR_(\w+) (\d+)", pathlib.Path(UNISTD).read_text())}
    tell = lambda numbers: " ".join(names[nr] for nr in sorted(numbers))

    with tempfile.TemporaryDirectory() as tmp:
        old = old_tree(args.since, tmp) if args.since else None
        done, refused = system_calls(HERE)
        print(f"system calls implemented: {len(done)}\n{tell(done)}")
        print(f"\nanswered with a fixed error, as Linux does without the feature: {len(refused)}\n{tell(refused)}")
        if old:
            before, _ = system_calls(old)
            print(f"\nsince {args.since}: {len(before)} -> {len(done)}")
            print(f"  new:  {tell(done - before) or 'none'}")
            if before - done:
                print(f"  gone: {tell(before - done)}")

        print("\nlines (total, without blank lines and comments%s):" % ("; then the change since " + args.since if old else ""))

        def row(what, now, then):
            change = "%+9d%+7d" % (now[0] - then[0], now[1] - then[1]) if old else ""
            print(f"  {what:28}{now[0]:7}{now[1]:7}{change}")

        total, was = (0, 0), (0, 0)
        for what, tests, globs in SYSTEM:
            now, then = lines(HERE, tests, globs), lines(old, tests, globs) if old else (0, 0)
            total, was = tuple(map(sum, zip(total, now))), tuple(map(sum, zip(was, then)))
            row(what, now, then)
        row("the system itself", total, was)
        for what, tests, globs in AROUND:
            row(what, lines(HERE, tests, globs), lines(old, tests, globs) if old else (0, 0))


if __name__ == "__main__":
    main()

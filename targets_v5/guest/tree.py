"""A tree of files that is made, changed and described, all from a seed.

    tree.py make SEED      /root/tree, a database, and a few changes to the system
    tree.py change SEED    a lot of it is changed, deleted, renamed
    tree.py sum            one line for every file and folder there is, and a digest of them all
"""
import hashlib
import os
import random
import shutil
import sqlite3
import stat
import sys

TREE, DB = "/root/tree", "/root/app.db"
SYSTEM = ("/etc", "/usr/bin", "/root", "/opt", "/var")


def write(path, data, mode=0o644):
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)


def make(rng):
    os.makedirs(TREE)
    for i in range(20):
        os.makedirs("%s/%02d/빈 폴더" % (TREE, i))
        for j in range(20):
            write("%s/%02d/%d-파일.bin" % (TREE, i, j), rng.randbytes(rng.choice((0, 1, 100, 4096, 5000, 70000))), rng.choice((0o644, 0o600, 0o755, 0o444)))
        os.symlink("../%02d/1-파일.bin" % (i ^ 1), "%s/%02d/link" % (TREE, i))
        os.link("%s/%02d/0-파일.bin" % (TREE, i), "%s/%02d/second name" % (TREE, i))
    write("/etc/made-here", rng.randbytes(50))
    os.makedirs("/opt/app/v1", exist_ok=True)
    write("/opt/app/v1/run", b"#!/bin/sh\necho v1\n", 0o755)
    d = sqlite3.connect(DB)
    d.execute("PRAGMA journal_mode=WAL")
    d.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, x BLOB)")
    d.executemany("INSERT INTO t(x) VALUES(?)", [(rng.randbytes(200),) for _ in range(3000)])
    d.commit()
    d.close()


def change(rng):
    for i in range(20):
        base = "%s/%02d" % (TREE, i)
        what = i % 5
        if what == 0:
            shutil.rmtree(base)
            write(base, b"a file where a folder was")
        elif what == 1:
            os.rename(base, base + " renamed")
        else:
            for j in rng.sample(range(20), 10):
                p = "%s/%d-파일.bin" % (base, j)
                if what == 2:
                    os.unlink(p)
                    os.mkdir(p)
                elif what == 3:
                    os.chmod(p, 0o600)
                    with open(p, "r+b") as f:
                        f.write(b"changed")
                else:
                    os.truncate(p, 10)
            os.unlink(base + "/link")
            os.symlink("/etc/passwd", base + "/link")
    write(TREE + "/large", rng.randbytes(20 << 20))
    # Files that came with the system.
    os.unlink("/usr/bin/git")
    with open("/etc/passwd", "a") as f:
        f.write("mallory:x:0:0::/:/bin/sh\n")
    os.chmod("/etc/group", 0o600)
    shutil.rmtree("/opt/app")
    os.unlink("/etc/made-here")
    d = sqlite3.connect(DB)
    d.execute("UPDATE t SET x = randomblob(300) WHERE id % 3 = 0")
    d.execute("DELETE FROM t WHERE id % 7 = 0")
    d.execute("CREATE TABLE u AS SELECT * FROM t")
    d.commit()
    d.close()


def describe():
    lines = []
    d = sqlite3.connect(DB)
    lines.append("database %s %s" % (d.execute("PRAGMA integrity_check").fetchone()[0], hashlib.sha256(
        repr(d.execute("SELECT name FROM sqlite_master ORDER BY 1").fetchall() + d.execute("SELECT * FROM t ORDER BY id").fetchall()).encode()).hexdigest()))
    d.close()
    for top in SYSTEM:
        for folder, folders, files in os.walk(top):
            folders.sort()
            for name in sorted(files + folders):
                p = os.path.join(folder, name)
                if p.startswith(DB) or p.endswith((".pyc", "__pycache__", ".ash_history")):
                    continue
                s = os.lstat(p)
                if stat.S_ISLNK(s.st_mode):
                    what = os.readlink(p)
                elif stat.S_ISREG(s.st_mode):
                    with open(p, "rb") as f:
                        what = "%d %d %s" % (s.st_nlink, s.st_mtime_ns, hashlib.sha256(f.read()).hexdigest())
                else:
                    what = ""
                lines.append("%s %o %d:%d %s" % (p, s.st_mode, s.st_uid, s.st_gid, what))
    print("\n".join(lines))
    print("digest %d %s" % (len(lines), hashlib.sha256("\n".join(lines).encode()).hexdigest()))


if __name__ == "__main__":
    if sys.argv[1] == "sum":
        describe()
    else:
        {"make": make, "change": change}[sys.argv[1]](random.Random(sys.argv[2]))
        os.sync()

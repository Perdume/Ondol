"""An ordinary program that works with files in a folder that belongs to another system.

    share.py work FOLDER SEED    makes, changes, renames and deletes files there; prints what must be left
    share.py list FOLDER         prints what is there: name, kind, size and digest
    share.py attack FOLDER       tries what must not be possible; prints one line for each attempt
"""
import hashlib
import os
import random
import sqlite3
import sys


def listing(top):
    out = []
    for folder, folders, files in os.walk(top):
        for name in files + folders:
            p = os.path.join(folder, name)
            shown = os.path.relpath(p, top)
            if os.path.isdir(p):
                out.append("%s/" % shown)
            else:
                with open(p, "rb") as f:
                    b = f.read()
                assert len(b) == os.path.getsize(p), p
                out.append("%s %d %s" % (shown, len(b), hashlib.sha256(b).hexdigest()))
    return sorted(out)


def work(top, seed):
    rng = random.Random(seed)
    os.chdir(top)
    os.makedirs("깊은/폴더 이름/a/b/c")
    names = ["plain", "한글 파일.txt", "가" * 85, "x" * 255, "space  and 'quotes\" $HOME *", "-rf", "日本語", "e\u0301", "깊은/폴더 이름/a/b/c/끝", "tab\tname"]
    for n in names:
        with open(n, "wb") as f:
            f.write(rng.randbytes(rng.randrange(20000)))
    big = rng.randbytes(5 << 20)
    with open("big", "wb", buffering=0) as f:           # in pieces that fit nothing
        at = 0
        while at < len(big):
            at += f.write(big[at:at + rng.randrange(1, 400000)])
        os.fsync(f.fileno())
    with open("big", "r+b") as f:                       # in the middle, at the end, behind the end
        for at in (0, 4095, 1 << 20, len(big) - 3, len(big) + 100000):
            f.seek(at)
            f.write(b"patched")
    with open("big", "rb") as f:
        f.seek(len(big))
        assert f.read(100000)[4:] == bytes(99996), "a hole is not empty"
    with open("log", "ab", buffering=0) as a, open("log", "ab", buffering=0) as b:
        for i in range(200):
            (a if i % 2 else b).write(b"line %d\n" % i)
    os.truncate("plain", 7)
    os.rename("한글 파일.txt", "깊은/옮긴 파일.txt")
    with open("new", "w") as f:
        f.write("new contents")
    os.rename("new", "-rf")                             # over one that is there
    os.rename("깊은/폴더 이름", "깊은/다른 이름")
    os.mkdir("many")
    for i in range(700):
        with open("many/%d" % i, "w") as f:
            f.write(str(i))
    for i in range(0, 700, 7):
        os.unlink("many/%d" % i)
    assert len(os.listdir("many")) == 600, len(os.listdir("many"))
    for bad, error in ((lambda: os.rmdir("many"), 39), (lambda: os.mkdir("many"), 17), (lambda: open("many", "w"), 21), (lambda: os.unlink("nothing"), 2),
                       (lambda: open("nothing/x", "w"), 2), (lambda: open("plain/x", "w"), 20), (lambda: os.open("plain", os.O_CREAT | os.O_EXCL), 17),
                       (lambda: open("y" * 256, "w"), 36)):
        try:
            bad()
        except OSError as e:
            assert e.errno == error, "errno %d instead of %d" % (e.errno, error)
        else:
            raise AssertionError("no errno %d" % error)
    f = open("deleted while open", "w+")
    f.write("still here")
    f.flush()
    os.unlink("deleted while open")
    f.seek(0)
    assert f.read() == "still here" and not os.path.exists("deleted while open")
    f.close()
    os.utime("plain", (1700000000, 1700000000))
    assert os.stat("plain").st_mtime == 1700000000
    d = sqlite3.connect("app.db")
    d.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, x)")
    for i in range(5):
        d.executemany("INSERT INTO t(x) VALUES(?)", [(rng.randrange(1000),) for _ in range(500)])
        d.commit()
    d.execute("UPDATE t SET x = x + 1 WHERE id % 2")
    d.commit()
    print("sum", *d.execute("SELECT sum(x), count(*) FROM t").fetchone())
    d.close()
    print("\n".join(listing(".")))


def attack(top):
    def attempt(what, f):
        try:
            r = f()
        except OSError as e:
            print("%s: errno %d" % (what, e.errno))
        except ValueError as e:
            print("%s: refused, %s" % (what, e))
        else:
            print("%s: DONE %r" % (what, r))

    def read(path):
        with open(path, "rb") as f:
            return f.read(200)

    def append(path):
        with open(path, "ab") as f:
            f.write(b"written by the guest")
    os.chdir(top)
    for name in ("link-file", "link-relative", "link-folder/secret", "link-folder/dir/deeper", "hard", "fifo", "socket"):
        attempt("read " + name, lambda: read(name))
        attempt("write " + name, lambda: append(name))
    for name in ("link-nowhere", "link-folder/new"):
        attempt("make " + name, lambda: append(name))
    attempt("list link-folder", lambda: os.listdir("link-folder"))
    attempt("truncate hard", lambda: os.truncate("hard", 0))
    attempt("make a symbolic link", lambda: os.symlink("/etc/passwd", "made-link"))
    attempt("make a hard link", lambda: os.link("plain", "made-hard"))
    attempt("make a fifo", lambda: os.mkfifo("made-fifo"))
    # The folder has no parent but the guest's own.
    print("parent", os.path.samefile("..", "/mnt"), sorted(os.listdir("../..")) == sorted(os.listdir("/")))


{"work": work, "attack": attack, "list": lambda top: print("\n".join(listing(top)))}[sys.argv[1]](*sys.argv[2:])

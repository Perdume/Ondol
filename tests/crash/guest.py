"""Work for the real busybox and sqlite3, and what the disk may look like while they do it.

A Script is run once on this machine under strace. The calls that busybox makes
there are the calls it will make on Ondol, so they say which states a power cut
may leave. A Ledger is a list of SQL transactions: a cut must leave the database
exactly as after one of them, and not before the last one that was reported.
"""
import hashlib
import os
import random
import re
import shutil
import sqlite3
import subprocess
import tempfile

from expect import History, Namespace

HERE = os.path.dirname(os.path.abspath(__file__))
BUSYBOX, SQLITE3 = (os.path.join(HERE, "..", "..", "targets", name) for name in ("busybox", "sqlite3"))
MARK = re.compile(rb"@@M(\d+)\r*\n")

CALLS = ("open,openat,creat,write,writev,pwrite64,truncate,ftruncate,mkdir,mkdirat,rmdir,unlink,unlinkat,rename,"
         "renameat,renameat2,link,linkat,symlink,symlinkat,chmod,fchmod,fchmodat,fsync,fdatasync,sync,lseek,chdir,"
         "fallocate,mknod,mknodat,copy_file_range,sendfile,splice")
LINE = re.compile(r"^(\d+) +(\w+)\((.*)\) += (-?\d+|\?)(.*)$", re.S)
STRING = r'"((?:\\x[0-9a-f]{2})*)"'


def unhex(text):
    return bytes.fromhex(text.replace("\\x", ""))


class Traced(History):
    """What a program did below the data folder, as calls, and how many of them came before each mark."""

    def __init__(self, program, stdin):
        """program and stdin are made from (busybox, data folder, sqlite3)."""
        self.marks = {0: 0}
        with tempfile.TemporaryDirectory(prefix="crash-") as work:
            super().__init__(self._trace(work, program, stdin), root="/data")
            self._same_as(os.path.join(work, "data"))

    # -- strace -------------------------------------------------------------

    def _trace(self, work, program, stdin):
        box, sql, bin_dir, data = [os.path.join(work, name) for name in ("busybox", "sqlite3", "bin", "data")]
        for original, copy in (BUSYBOX, box), (SQLITE3, sql):
            shutil.copy(original, copy)
            os.chmod(copy, 0o755)
        os.mkdir(bin_dir)
        os.mkdir(data)
        subprocess.run([box, "--install", "-s", bin_dir], check=True)
        script, out = os.path.join(work, "input"), os.path.join(work, "trace")
        with open(script, "w") as f:
            f.write(stdin(box, data, sql))
        with open(script) as f:
            subprocess.run([shutil.which("strace"), "-f", "-y", "-xx", "-s", "10000000", "-o", out,
                            "-e", "trace=" + CALLS, "-e", "inject=copy_file_range,sendfile,splice:error=ENOSYS",
                            *program(box, data, sql)],
                           env={"PATH": bin_dir}, cwd="/", stdin=f, stdout=subprocess.DEVNULL, check=True)
        self._data, self._world, ops = data, Namespace(), []
        self._places, self._appends = {}, set()     # of open files, by number, since names change
        self._gone = {}                             # name -> number of the file that had it last
        with open(out) as f:
            for call in self._calls(f):
                for op in self._explain(*call):
                    self._world.apply(op)
                    ops.append(op)
                if call[0] in ("write", "writev"):
                    for n in MARK.findall(self._written(call[1])):
                        self.marks[int(n)] = len(ops)
        return ops

    @staticmethod
    def _calls(lines):
        """(name, arguments, result, rest) of every call that succeeded."""
        begun = {}
        for line in lines:
            pid = line.split(" ", 1)[0]
            if line.rstrip().endswith("<unfinished ...>"):
                begun[pid] = line.rstrip()[:-len("<unfinished ...>")]
                continue
            again = re.match(r"^\d+ +<\.\.\. \w+ resumed>", line)
            if again:
                line = begun.pop(pid) + line[again.end():]
            m = LINE.match(line.rstrip("\n"))
            if m and m.group(4) not in ("-1", "?"):
                yield m.group(2), m.group(3), int(m.group(4)), m.group(5)

    @staticmethod
    def _written(args):
        return b"".join(unhex(s) for s in re.findall(STRING, args.split(", ", 1)[1]))

    def _inside(self, path):
        """The path below the data folder, or None."""
        if path == self._data:
            return "/"
        return path[len(self._data):] if path.startswith(self._data + "/") else None

    def _explain(self, name, args, result, rest):
        def named(text):
            return [unhex(s).decode() for s in re.findall(STRING, text)]

        def paths():
            """Paths given as names. Relative ones only occur together with their folder."""
            out = []
            for folder, text in re.findall(r"(?:(?:AT_FDCWD|\d+)<([^>]*)>, )?" + STRING, args):
                path = unhex(text).decode()
                folder = unhex(folder).decode() if "\\x" in folder else folder
                out.append(self._inside(os.path.normpath(path if path[:1] == "/" else os.path.join(folder, path))))
            return out

        def descriptor(text):
            """The name of an open file. If that was taken from it, another one it has, or None."""
            m = re.match(r"\d+<([^>]*)>(\(deleted\))?", text)
            path = m.group(1) if m else ""
            path = self._inside(unhex(path).decode() if "\\x" in path else path)
            if m and m.group(2):
                return min((p for p, number in names.items() if number == self._gone.get(path)), default=None)
            return path

        names, places = self._world.names, self._places
        if name in ("open", "openat", "creat"):
            path = descriptor("%d%s" % (result, rest))         # where a symbolic link led to
            if path in (None, "/") or "O_WRONLY" not in args and "O_RDWR" not in args and name != "creat":
                return
            if path not in names:
                mode = int(args.rsplit(", ", 1)[1], 8) & 0o7755
                yield "create", path, mode
            elif "O_TRUNC" in args and self._size(path):
                yield "truncate", path, 0
            places[names[path]] = 0
            (self._appends.add if "O_APPEND" in args else self._appends.discard)(names[path])
        elif name in ("write", "writev", "pwrite64"):
            path = descriptor(args)
            if path is None or not result:
                return
            data = self._written(args)[:result]
            assert len(data) == result, args[:200]
            if name == "pwrite64":
                at = int(args.rsplit(", ", 1)[1])
            else:
                at = self._size(path) if names[path] in self._appends else places[names[path]]
                places[names[path]] = at + result
            yield "write", path, at, data
        elif name == "lseek":
            path = descriptor(args)
            if names.get(path) in places:
                places[names[path]] = result
        elif name in ("ftruncate", "truncate"):
            path = descriptor(args) if name == "ftruncate" else self._follow(paths()[0])
            if path is not None:
                yield "truncate", path, int(args.rsplit(", ", 1)[1])
        elif name in ("mkdir", "mkdirat"):
            if paths()[0] is not None:
                yield "mkdir", paths()[0], int(args.rsplit(", ", 1)[1], 8) & 0o7755
        elif name in ("rmdir", "unlink", "unlinkat"):
            if paths()[0] is not None:
                self._gone[paths()[0]] = names[paths()[0]]
                yield "rmdir" if name == "rmdir" or "AT_REMOVEDIR" in args else "unlink", paths()[0]
        elif name in ("rename", "renameat", "renameat2", "link", "linkat"):
            old, new = paths()
            assert (old is None) == (new is None), args
            if old is not None and (name[0] == "l" or names[old] != names.get(new)):
                self._gone[new] = names.get(new)
                yield "rename" if name[0] == "r" else "link", old, new
        elif name in ("symlink", "symlinkat"):
            target = named(args)[0]
            place = self._inside(named(args)[1]) if name == "symlink" or named(args)[1][:1] == "/" else paths()[1]
            if place is not None:
                yield "symlink", place, target
        elif name in ("chmod", "fchmod", "fchmodat"):
            path = descriptor(args) if name == "fchmod" else self._follow(paths()[0])
            if path is not None:
                yield "chmod", path, int(re.search(r", (0\d+)", args).group(1), 8)
        elif name in ("fsync", "fdatasync"):
            if descriptor(args) is not None:
                yield "fsync", descriptor(args)
        elif name == "sync":
            yield "sync",
        elif name != "chdir":
            raise AssertionError("a call I do not know: %s(%s)" % (name, args[:200]))

    def _follow(self, path):
        while path is not None and self._world.nodes[self._world.names[path]][0] == "l":
            target = self._world.nodes[self._world.names[path]][2].decode()
            path = os.path.normpath(os.path.join(os.path.dirname(path), target))
        return path

    def _size(self, path):
        return len(self._world.nodes[self._world.names[path]][2])

    def _same_as(self, folder):
        """The calls must explain what is really there, or something was misread above."""
        real, first = {}, {}
        paths = [folder] + [os.path.join(d, n) for d, ds, fs in os.walk(folder) for n in ds + fs]
        for path in sorted(paths, key=lambda p: p[len(folder):] or "/"):
            info, short = os.lstat(path), path[len(folder):] or "/"
            if os.path.islink(path):
                body = "l", 0o777, os.fsencode(os.readlink(path))
            elif os.path.isdir(path):
                body = "d", info.st_mode & 0o7777
            else:
                with open(path, "rb") as f:
                    body = "f", info.st_mode & 0o7777, f.read()
            real[short] = body + (() if body[0] == "d" else (first.setdefault(info.st_ino, short),))
        want = self.states[-1]
        wrong = sorted(p for p in real.keys() | want.keys() if real.get(p) != want.get(p))
        assert not wrong, "the calls do not explain %s" % ", ".join(wrong[:5])

    def accept(self, found, mark):
        return super().accept(found, self.marks[mark or 0])


class Script(Traced):
    """Shell commands that work below $D ($B is busybox), with a mark after each of them."""

    def __init__(self, commands):
        self.commands = commands
        super().__init__(lambda box, data, sql: [box, "sh"], lambda box, data, sql: self.text(data, box))

    @classmethod
    def random(cls, seed, count):
        return cls(random_commands(random.Random(seed), count))

    def text(self, folder="/data", busybox="/bin/busybox"):
        lines = ["umask 022", "D=%s B=%s" % (folder, busybox)]
        for n, command in enumerate(self.commands, 1):
            lines += ["{ %s; } 2>/dev/null" % command, "echo @@M%d" % n]
        return "\n".join(lines) + "\n"


def large_commands(rng, count):
    """Commands that write a lot with one call: over holes, over what is there, across the end, and
    seldom on a page boundary."""
    names = ["$D/%s" % n for n in "abcd"]
    out = []
    while len(out) < count:
        a, b = rng.sample(names, 2)
        size = rng.choice([65535, 65536, 65537, 69632, 100000, 131072, 200000, 300001])
        put = "dd if=$B of=%s bs=%d count=%d skip=%d seek=%d conv=notrunc%s" % (
            a, size, rng.randrange(1, 3), rng.randrange(3), rng.randrange(3), rng.choice(["", "", ",fsync"]))
        small = "dd if=$B of=%s bs=%d count=1 skip=%d seek=%d conv=notrunc" % (
            a, rng.choice([1, 700, 4096, 20000]), rng.randrange(20), rng.randrange(30))
        out.append(rng.choice([
            put, put, put, small, small,
            "dd if=$B of=%s bs=%d count=1 skip=%d%s" % (a, size, rng.randrange(3), rng.choice(["", " conv=fsync"])),
            "truncate -s 0 %s; truncate -s %d %s" % (a, rng.randrange(700000), a),
            "truncate -s %d %s" % (rng.randrange(700000), a), "truncate -s %d %s" % (rng.randrange(700000), a),
            "truncate -s %d %s; %s" % (rng.randrange(100000), a, put),
            "mv %s %s" % (a, b), "rm %s" % a, "sync"]))
    return out


def noise(rng, count, folder="/data/noise"):
    """Commands to run beside something else. Nobody reports or checks what becomes of these files."""
    lines = ["umask 022", "D=%s B=/bin/busybox" % folder, "mkdir -p $D"]
    lines += ["{ %s; } 2>/dev/null" % command for command in random_commands(rng, count)]
    return "\n".join(lines) + "\n"


def random_commands(rng, count):
    """Commands on few names, so that they meet each other's files. Some fail, here as there."""
    folders = ["$D", "$D/p", "$D/q", "$D/p/r"]
    out = ["mkdir $D/p", "mkdir -p $D/q $D/p/r"]

    def some(kind="abcd"):
        return "%s/%s%d" % (rng.choice(folders), rng.choice(kind), rng.randrange(3))

    def size():
        return rng.choice([0, 1, 50, 4095, 4096, 4097, 20000, 90000, 300000])

    while len(out) < count:
        a, b, c, n, letter = some(), some(), some(), size(), rng.choice("ABCDEFGH")
        out.append(rng.choice([
            "echo %s%d > %s" % (letter * rng.randrange(1, 80), n, a),
            "echo %s >> %s; echo %d >> %s" % (letter, a, n, a),
            "head -c %d /dev/zero | tr '\\0' %s > %s" % (n, letter, a),
            "head -c %d /dev/zero | tr '\\0' %s >> %s" % (n // 8, letter, a),
            "cp %s %s" % (a, b),
            "cat %s %s > %s" % (a, b, c) if c not in (a, b) else "true",
            "dd if=$B of=%s bs=%d count=%d skip=%d" % (a, rng.choice([512, 4096, 10000]), rng.randrange(1, 9), n % 50),
            "dd if=$B of=%s bs=%d count=%d seek=%d conv=notrunc" % (a, rng.choice([1, 700, 4096]), rng.randrange(1, 5),
                                                                   rng.randrange(20)),
            "dd if=$B of=%s bs=3000 count=3 conv=fsync" % a,
            "mv %s %s" % (a, b), "mv %s %s" % (a, b), "ln %s %s" % (a, b), "ln -s %s %s" % (letter * (n % 200 + 1), a),
            "ln -sf target%d %s" % (n, a),
            "truncate -s %d %s" % (n, a), "chmod %s %s" % (rng.choice(["600", "644", "755"]), a),
            "rm %s" % a, "rm %s %s" % (a, b), "sync", "sync",
            "sort %s > %s" % (a, b) if a != b else "true", "gzip -c < %s > %s" % (a, b) if a != b else "true",
            "sed s/%s/xyz/g %s > %s" % (letter, a, b) if a != b else "true",
            "echo %d | tee %s > %s" % (n, a, b) if a != b else "true",
            "install -m 700 $B %s" % a if rng.random() < 0.3 else "true",
            "exec 3> %s; echo %s >&3; rm %s; head -c %d $B >&3; sync; echo %s >&3; exec 3>&-" % (a, letter, a, n, letter),
            "for i in 1 2 3 4 5 6 7 8; do echo $i > %s.$i; done; rm %s.[1-7]" % (a, a),
        ]))
    return [c for c in out if c != "true"]


# -- sqlite3 -----------------------------------------------------------------

def sql_batches(seed, count):
    """Transactions with literal contents only, so that they do the same everywhere."""
    rng = random.Random(seed)
    out = ["BEGIN; CREATE TABLE entry(batch INTEGER, k INTEGER, body TEXT); CREATE TABLE total(rows INTEGER, "
           "last INTEGER); INSERT INTO total VALUES(0, 0); COMMIT;",
           "CREATE INDEX entry_body ON entry(body);"]
    rows = 0
    while len(out) < count:
        n, parts = len(out) + 1, []
        if n % 13 == 0:
            out.append("VACUUM;")
            continue
        for k in range(rng.choice([1, 1, 3, 20])):
            rows += 1
            parts.append("INSERT INTO entry VALUES(%d, %d, '%x' || replace(hex(zeroblob(%d)), '00', '%c'));" % (
                n, k, rng.getrandbits(64), rng.choice([0, 10, 100, 3000, 12000 if k < 3 else 0]), rng.choice("abcdef")))
        if rng.random() < 0.5:
            parts.append("UPDATE entry SET body = body || '+%d' WHERE rowid %% %d = 0;" % (n, rng.randrange(2, 9)))
        if rng.random() < 0.3:
            parts.append("DELETE FROM entry WHERE rowid %% 11 = %d;" % rng.randrange(11))
        parts.append("UPDATE total SET rows = (SELECT count(*) FROM entry), last = %d;" % n)
        out.append("BEGIN; " + " ".join(parts) + " COMMIT;")
    return out


class Ledger:
    """Knows the contents of the database after every batch."""

    def __init__(self, batches, path="/data/ledger.db", mode="delete"):
        """mode is SQLite's journal_mode. delete is what it does when nobody asks."""
        self.batches, self.path, self.mode, self._seen = batches, path, mode, {}
        con = sqlite3.connect(":memory:", isolation_level=None)
        self.after = {self._digest(con): 0}
        for n, batch in enumerate(batches, 1):
            con.executescript(batch)
            self.after[self._digest(con)] = n       # a batch that changes nothing (VACUUM) counts as done
        con.close()

    def text(self):
        first = "PRAGMA journal_mode=%s;\n" % self.mode if self.mode != "delete" else ""
        return first + "".join("%s\nSELECT '@@M' || '%d';\n" % (batch, n) for n, batch in enumerate(self.batches, 1))

    def traced(self):
        """The calls sqlite3 makes for all of this. The random numbers in its journal are never the same twice."""
        name = os.path.basename(self.path)
        return Traced(lambda box, data, sql: [sql, os.path.join(data, name)], lambda box, data, sql: self.text())

    @staticmethod
    def _digest(con):
        digest = hashlib.sha256()
        for (table,) in con.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").fetchall():
            for row in con.execute("SELECT rowid, * FROM %s ORDER BY rowid" % table):
                digest.update(repr((table, row)).encode())
        schema = con.execute("SELECT type, name, sql FROM sqlite_master ORDER BY name").fetchall()
        digest.update(repr(schema).encode())
        return digest.hexdigest()

    def look(self, path):
        """The number of the batch after which the database looks like this, or what is wrong with it."""
        con = sqlite3.connect(path, isolation_level=None)
        try:
            found = [row[0] for row in con.execute("PRAGMA integrity_check")]
            if found != ["ok"]:
                return "integrity_check: %s" % "; ".join(found[:3])
            n = self.after.get(self._digest(con))
            return "the database has not the contents after any batch" if n is None else n
        except sqlite3.Error as error:
            return "sqlite3: %s" % error
        finally:
            con.close()

    def classify(self, vol):
        tree, files = vol.tree(), {}
        for suffix in ("", "-journal", "-wal"):
            if self.path + suffix in tree:
                files["x.db" + suffix] = tree[self.path + suffix].data()
        return self.judge(files)

    def judge(self, files):
        key = tuple(sorted(files.items()))
        if key not in self._seen:
            with tempfile.TemporaryDirectory(dir="/dev/shm" if os.path.isdir("/dev/shm") else None) as work:
                for name, data in files.items():
                    with open(os.path.join(work, name), "wb") as f:
                        f.write(data)
                self._seen[key] = self.look(os.path.join(work, "x.db"))
        return self._seen[key]

    def accept(self, found, mark):
        if isinstance(found, str):
            return found
        if found < (mark or 0):
            return "lost: transaction %d was reported, but the database is as after %d" % (mark, found)
        return None

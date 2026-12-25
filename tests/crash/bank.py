"""Work for several processes at once, and what a power cut must leave of it.

Some writers share one database. The transactions of a writer are numbered, touch only
its own rows but for a common tally, and each is reported once it has committed. Beside
them a shell writes files, syncs each and reports it. After a cut the database has to be
as after some number of transactions of every writer, none of them fewer than reported,
and the files that were reported are there.
"""
import hashlib
import os
import random
import re
import sqlite3
import tempfile

ACCOUNTS, KEEP = 40, 30
DB = "/data/bank.db"
# Everything is said twice: two processes may share a line of the console, and a
# number that was put together from two of them must not count.
COMMITTED = re.compile(rb"@@W(\d+)-(\d+)-W\1-\2;")
SYNCED = re.compile(rb"@@F(\d+)-F\1;")

FILES_SH = """\
# files.sh FROM COUNT: files that are synced one by one. The list says what goes into each.
# There are four ways to write one: little by little, at once, into a hole from behind, and by
# two programs while a third moves the end.
cd /data/files
tail -n +$1 /root/files | head -n $2 | while read n line size; do
  f=$((n %% %d)); w="dd if=whole of=$f.new conv=notrunc"
  yes "$line" | head -c $size > whole
  case $((n %% 4)) in
  0) dd if=whole of=$f.new conv=fsync ;;
  1) dd if=whole of=$f.new bs=400000 conv=fsync ;;
  2) truncate -s 0 $f.new; truncate -s 400000 $f.new; $w bs=70000 skip=1 seek=1; $w bs=70000 count=1 ;;
  3) $w bs=90000 skip=1 seek=1 & $w bs=90000 count=1 & truncate -s 400000 $f.new; wait ;;
  esac 2> /dev/null
  truncate -s $size $f.new
  mv $f.new $f
  sync
  echo "@@F$n-F$n;"
done
""" % KEEP


class Writer:
    """The transactions 1, 2, 3 ... of one process."""

    def __init__(self, seed, number):
        self.seed, self.number = seed, number
        self.con = sqlite3.connect(":memory:", isolation_level=None)
        self.con.executescript(schema([number]))
        self.after = [self.digest(self.con)]

    def transaction(self, n):
        """As one line of SQL."""
        rng, w = random.Random("%d %d %d" % (self.seed, self.number, n)), self.number
        sql = ["BEGIN IMMEDIATE;"]
        for _ in range(rng.randrange(1, 5)):
            a, b, money = rng.randrange(ACCOUNTS), rng.randrange(ACCOUNTS), rng.randrange(1, 300)
            sql.append("UPDATE account SET money = money - %d WHERE writer = %d AND id = %d;" % (money, w, a))
            sql.append("UPDATE account SET money = money + %d WHERE writer = %d AND id = %d;" % (money, w, b))
        for k in range(rng.choice([0, 1, 1, 4, 25])):
            sql.append("INSERT INTO entry VALUES(%d, %d, %d, '%x' || replace(hex(zeroblob(%d)), '00', '%c'));" % (
                w, n, k, rng.getrandbits(60), rng.choice([0, 10, 400, 4000]), rng.choice("abcdef")))
        if rng.random() < 0.1:
            sql.append("UPDATE account SET note = '%x' || replace(hex(zeroblob(%d)), '00', 'n') WHERE writer = %d;" % (
                rng.getrandbits(60), rng.choice([0, 500, 1500]), w))
        sql.append("DELETE FROM entry WHERE writer = %d AND n <= %d;" % (w, n - KEEP))
        sql.append("UPDATE state SET last = %d WHERE writer = %d; UPDATE tally SET n = n + 1; COMMIT;" % (n, w))
        return " ".join(sql)

    def script(self, count, wal):
        """Two lines for each transaction: itself, then the report."""
        lines = []
        for n in range(1, count + 1):
            rng = random.Random("%d %d %d x" % (self.seed, self.number, n))
            checkpoint = " PRAGMA wal_checkpoint(%s);" % rng.choice(["PASSIVE", "FULL", "RESTART", "TRUNCATE"])
            lines.append(self.transaction(n))
            lines.append("SELECT '@@W%d-%d-W%d-%d;';" % (self.number, n, self.number, n) +
                         (checkpoint if wal and rng.random() < 0.05 else ""))
        return "\n".join(lines) + "\n"

    def digest(self, con):
        """What this writer has in the database."""
        digest = hashlib.sha256()
        for sql in ("SELECT id, money, note FROM account WHERE writer = ? ORDER BY id",
                    "SELECT n, k, body FROM entry WHERE writer = ? ORDER BY n, k"):
            digest.update(repr(con.execute(sql, (self.number,)).fetchall()).encode())
        return digest.digest()

    def expected(self, n):
        """The digest after transaction n."""
        while len(self.after) <= n:
            self.con.executescript(self.transaction(len(self.after)))
            self.after.append(self.digest(self.con))
        return self.after[n]


def schema(writers):
    rows = ["INSERT INTO state VALUES(%d, 0);" % w for w in writers]
    rows += ["INSERT INTO account VALUES(%d, %d, 1000, '');" % (w, i) for w in writers for i in range(ACCOUNTS)]
    return ("BEGIN; CREATE TABLE state(writer INTEGER PRIMARY KEY, last INTEGER);"
            " CREATE TABLE tally(n INTEGER); INSERT INTO tally VALUES(0);"
            " CREATE TABLE account(writer INTEGER, id INTEGER, money INTEGER, note TEXT, PRIMARY KEY(writer, id));"
            " CREATE TABLE entry(writer INTEGER, n INTEGER, k INTEGER, body TEXT);"
            " CREATE INDEX entry_of ON entry(writer, n);" + "".join(rows) + " COMMIT;")


class Bank:
    """All of it. What was reported is ((last of each writer), last file)."""

    def __init__(self, seed, writers=1, mode="wal", count=6000):
        self.seed, self.mode, self.count = seed, mode, count
        self.writers = [Writer(seed, w) for w in range(writers)]
        self.nothing, self.everything = ((0,) * writers, 0), ((count,) * writers, count)
        self._digests, self._seen = {}, {}

    def scripts(self):
        """{name: text} for /root of the guest."""
        texts = {"bank%d" % w.number: w.script(self.count, self.mode == "wal") for w in self.writers}
        texts["schema"] = schema(range(len(self.writers)))
        texts["files"] = "".join("%d %s %d\n" % (n, *self.file(n)) for n in range(1, self.count + 1))
        texts["files.sh"] = FILES_SH
        return texts

    SETUP = "mkdir -p /data/files && sqlite3 %s < /root/schema" % DB

    def command(self, done, count=1000000):
        """Go on after `done`, with so many transactions of every writer and so many files."""
        last, file = done
        # A function, because a line of the console has room for 900 characters.
        writer = ("w() { { echo 'PRAGMA busy_timeout=60000; PRAGMA journal_mode=%s; PRAGMA synchronous=FULL;';"
                  " tail -n +$2 /root/bank$1 | head -n %d; } | sqlite3 -batch -list -noheader %s; }; " % (
                      self.mode, 2 * count, DB))
        jobs = ["w %d %d &" % (w, 2 * n + 1) for w, n in enumerate(last)]
        return writer + " ".join(jobs) + " sh /root/files.sh %d %d & wait" % (file + 1, count)

    def file(self, n):
        """(line, size) of file n."""
        rng = random.Random("%d file %d" % (self.seed, n))
        return "%x-%d" % (rng.getrandbits(80), n), rng.choice([1, 100, 5000, 30000, 65536, 200000, 300000])

    def _file_digest(self, n):
        if n not in self._digests:
            line, size = self.file(n)
            self._digests[n] = hashlib.sha256(((line + "\n") * (size // len(line) + 1)).encode()[:size]).digest()
        return self._digests[n]

    def reported(self, console, done=None):
        """What the console tells, after what was `done` before."""
        last, file = done or self.nothing
        last = list(last)
        for w, n in COMMITTED.findall(console):
            last[int(w)] = max(last[int(w)], int(n))
        return tuple(last), max([file] + [int(n) for n in SYNCED.findall(console)])

    # -- after the cut --------------------------------------------------------

    def look(self, files):
        """((last of each writer), {place: digest of the file there}) of {path: contents}, or what is wrong."""
        database = {suffix: files[DB + suffix] for suffix in ("", "-journal", "-wal") if DB + suffix in files}
        key = tuple(sorted((suffix, hashlib.sha256(data).digest()) for suffix, data in database.items()))
        if key not in self._seen:
            self._seen[key] = self._database(database)
        if isinstance(self._seen[key], str):
            return self._seen[key]
        names = {place: "/data/files/%d" % place for place in range(KEEP)}
        return self._seen[key], {place: hashlib.sha256(files[name]).digest()
                                 for place, name in names.items() if name in files}

    def _database(self, files):
        with tempfile.TemporaryDirectory(dir="/dev/shm" if os.path.isdir("/dev/shm") else None) as work:
            for suffix, data in files.items():
                with open(os.path.join(work, "bank.db" + suffix), "wb") as f:
                    f.write(data)
            con = sqlite3.connect(os.path.join(work, "bank.db"), isolation_level=None)
            try:
                found = [row[0] for row in con.execute("PRAGMA integrity_check")]
                if found != ["ok"]:
                    return "integrity_check: %s" % "; ".join(found[:3])
                last = tuple(n for n, in con.execute("SELECT last FROM state ORDER BY writer"))
                tally, = con.execute("SELECT n FROM tally").fetchone()
                if len(last) != len(self.writers) or tally != sum(last):
                    return "the tally is %d and the writers have %s" % (tally, last)
                for writer, n in zip(self.writers, last):
                    if writer.digest(con) != writer.expected(n):
                        return "the rows of writer %d are not those after its transaction %d" % (writer.number, n)
                return last
            except sqlite3.Error as error:
                return "sqlite3: %s" % error
            finally:
                con.close()

    def accept(self, found, said):
        """What is wrong with this state after a cut, or None."""
        if isinstance(found, str):
            return found
        (last, places), (reported, file) = found, said or self.nothing
        lost = ["writer %d reported %d and has %d" % (w, a, b) for w, (a, b) in enumerate(zip(reported, last)) if a > b]
        if lost:
            return "lost: " + ", ".join(lost)
        for n in range(max(1, file - KEEP + 1), file + 1):
            # The place may already have the next file that belongs there.
            if places.get(n % KEEP) not in (self._file_digest(n), self._file_digest(n + KEEP)):
                return "file %d was synced and is %s" % (n, "another" if n % KEEP in places else "gone")
        return None

    def classify(self, vol):
        """For explore.py: look() at a filesystem read by ofs.py."""
        return self.look({path: node.data() for path, node in vol.tree().items()
                          if path.startswith("/data/") and node.kind == 0o100000})

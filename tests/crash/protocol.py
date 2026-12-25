#!/usr/bin/env python3
"""The log protocol of docs/FS.md section 3 as a small model, run under every kind of power cut.

    tests/crash/protocol.py [--seeds A:B] [--steps N] [--bugs]

Operations, one committer, one checkpointer and block reads take turns in random order, as they
do on several CPUs: a turn ends wherever the real code lets go of its lock. After every turn the
power fails in many ways, the model recovers, and what it finds must be the state after some
prefix of the operations, not older than the last fsync that returned. `--bugs` plants the
mistakes that the specification warns about, one at a time, and checks that each is noticed.

This is a check of the specification, not of the code: `real.py` and `run.py` do that.
Only the Python standard library is used. Exit code 0 means that all is well.
"""
import argparse
import random
import sys
from concurrent.futures import ProcessPoolExecutor

LOG = 14            # blocks in the log
MOST = 4            # most copies in one transaction, at most LOG / 2 - 2
BLOCKS = 7          # home blocks: number 0 holds the set of live blocks, like a bitmap
HEAD, JOURNAL, HOME = 0, 10, 100


JUNK = "junk"


class Wrong(Exception):
    pass


class Disk:
    """Blocks of two sectors. `safe` survives; `loose` holds writes that no flush has covered."""

    def __init__(self, blocks):
        self.safe = dict(blocks)
        self.loose = []         # [finished, block, (sector, sector)]

    def submit(self, block, sectors):
        if any(not w[0] and w[1] == block for w in self.loose):
            raise Wrong("two writes to block %d at once" % block)
        w = [False, block, sectors]
        self.loose.append(w)
        return w

    def latest(self, block):
        for _, b, s in reversed(self.loose):
            if b == block:
                return s
        return self.safe[block]

    def flushed(self, covered):
        """A flush that was issued when `covered` had finished has returned."""
        for w in covered:
            if any(w is x for x in self.loose):
                self.safe[w[1]] = w[2]
                self.loose = [x for x in self.loose if x is not w]

    def cut(self, how, r):
        """What is there after a power cut."""
        left = dict(self.safe)
        half = len(self.loose) // 2
        for i, (_, b, s) in enumerate(self.loose):
            old = left[b]
            if how == "drop":
                continue
            elif how == "keep":
                left[b] = s
            elif how == "reverse":              # the first half is lost, some of the rest arrives
                if i >= half and r.random() < 0.7:
                    left[b] = s
            elif how == "torn":                 # the first sector arrives, the second does not
                if r.random() < 0.5:
                    left[b] = (s[0], old[1])
            elif how == "one":                  # only the newest arrives
                if i == len(self.loose) - 1:
                    left[b] = s
            elif how == "junk":                 # worse than promised: a sector can be ruined
                left[b] = r.choice([(JUNK, s[1]), (s[0], JUNK), s, old])
            else:                               # any sector on its own
                left[b] = (s[0] if r.random() < 0.5 else old[0], s[1] if r.random() < 0.5 else old[1])
        return Disk(left)


CUTS = ["drop", "keep", "reverse", "torn", "one", "any", "junk"]


def whole(x):
    return (x, x)


def record(x, kind):
    return x if isinstance(x, tuple) and x[0] == kind else None


def fresh_disk():
    d = {HEAD: whole(("head", 1, 1, 0)), HEAD + 1: whole(None)}
    d.update({JOURNAL + i: whole(None) for i in range(LOG)})
    d.update({HOME + b: whole(0) for b in range(BLOCKS)})
    d[HOME] = whole(frozenset([0, 1, 2]))
    return Disk(d)


# ------------------------------------------------------------------------------ recovery

def recover(disk, bug, stop=None):
    """Mounts. Yields after each turn, so that the power can fail here as well. Returns the log."""
    heads = [record(disk.latest(HEAD + i)[0], "head") for i in range(2)]
    heads = [h for h in heads if h]
    if not heads:
        raise Wrong("no log head")
    _, turn, seq, tail = max(heads, key=lambda h: h[1])
    at, used, newest = tail, 0, {}
    while used + 2 <= LOG:
        d = disk.latest(JOURNAL + at)
        if d[0] != d[1] or not record(d[0], "txn") or d[0][1] != seq:
            break
        homes, values = d[0][2], d[0][3]
        n = len(homes)
        if used + n + 2 > LOG:
            break
        c = record(disk.latest(JOURNAL + (at + n + 1) % LOG)[0], "commit")
        if not c or c[1] != seq or c[2] != d[0]:
            break
        for i in range(n):
            copy = disk.latest(JOURNAL + (at + 1 + i) % LOG)
            if copy != whole(values[i]):
                raise Wrong("transaction %d has a commit block but copy %d is damaged" % (seq, i))
            newest[homes[i]] = copy
        at, used, seq = (at + n + 2) % LOG, used + n + 2, seq + 1
    ws = [disk.submit(HOME + b, c) for b, c in newest.items()]
    yield
    for w in ws:
        w[0] = True
    if ws and bug != "recovery moves the head before the home blocks are safe":
        yield
        disk.flushed(ws)
    # The gap is a second line of defence. The commit block names its descriptor, so remains of an
    # unfinished transaction cannot pass for a new one even without it.
    seq += LOG + 1
    w = disk.submit(HEAD + (turn + 1) % 2, whole(("head", turn + 1, seq, 0)))
    yield
    w[0] = True
    covered = [x for x in disk.loose if x[0]]
    yield
    if bug != "recovery does not wait for the head":
        disk.flushed(covered)
    return turn + 1, seq


def finish(g):
    try:
        while True:
            next(g)
    except StopIteration as e:
        return e.value


def content(disk):
    """The live blocks. A value of two different halves shows as such and equals nothing."""
    live = disk.latest(HOME)
    if live[0] != live[1]:
        raise Wrong("the bitmap is torn")
    got = {0: live[0]}
    got.update({b: disk.latest(HOME + b) for b in live[0] if b})
    return got


# --------------------------------------------------------------------- the mounted filesystem

class Model:
    def __init__(self, disk, r, bug=None):
        self.disk, self.r, self.bug = disk, r, bug
        self.turn, self.seq = finish(recover(disk, bug))
        self.head, self.used = 0, 0
        self.cache = {0: disk.latest(HOME)[0]}      # block -> value
        self.dirty, self.freed = set(), set()       # the open transaction, T
        self.closed = None                          # F: {block: value still to be copied, or None}
        self.frozen = {}                            # copies that a change had to set aside
        self.committed = self.seq - 1               # newest durable transaction
        self.logged = {}                            # C: block -> (seq, place in the log)
        self.busy_commit = self.busy_home = False
        self.reading = {}                           # block -> token of the read under way
        self.counter = 1000
        live = self.cache[0]
        self.states = [{0: live, **{b: disk.latest(HOME + b) for b in live if b}}]
        self.acked = 0

    # Everything between two yields happens under the lock.

    def set(self, b, value):
        f = self.closed
        if f is not None and b in f and b not in self.frozen and self.bug != "a change does not set the closing copy aside":
            self.frozen[b] = self.cache[b]
        self.cache[b] = value
        self.dirty.add(b)
        self.freed.discard(b)

    def load(self, b):
        """Brings a block into the cache. Only one task reads a block at a time."""
        while b not in self.cache:
            if b in self.reading and self.bug != "two tasks read the same block":
                yield
                continue
            token = self.reading[b] = object()
            yield
            got = self.disk.latest(HOME + b)
            yield
            if self.reading.get(b) is token or self.bug == "a read that was overtaken still counts":
                self.reading.pop(b, None)
                if got[0] != got[1]:
                    raise Wrong("read a torn block")
                if b in self.cache[0]:
                    self.cache[b] = got[0]

    def operation(self):
        """One atomic change of one to three blocks, some of them new, some of them freed."""
        r = self.r
        plan = r.choice(["write", "write", "write", "make", "free", "move"])
        while True:
            live = sorted(self.cache[0] - {0})
            picked = r.sample(live, min(len(live), r.randint(1, 2)))
            missing = [b for b in picked if b not in self.cache]
            if missing and plan == "write":
                yield from self.load(missing[0])
                continue
            if len(self.dirty) + 3 > MOST:
                yield from self.commit(self.seq)
                continue
            break
        self.counter += 1
        spare = [b for b in range(1, BLOCKS) if b not in self.cache[0]]
        if plan in ("free", "move") and len(live) > 1:
            b = picked[0]
            self.set(0, self.cache[0] - {b})
            f = self.closed
            if f is not None and b in f and b not in self.frozen and self.bug != "the closing transaction looks its pages up again":
                self.frozen[b] = f[b]       # it has a page of its own; a new user of the block gets another
            self.cache.pop(b, None)
            self.reading.pop(b, None)
            self.dirty.discard(b)
            self.freed.add(b)
            if self.bug == "freeing a block forgets its committed copy at once":
                self.logged.pop(b, None)
            spare.append(b)
        if plan in ("make", "move") and spare:
            b = r.choice(spare)
            self.set(0, self.cache[0] | {b})
            self.reading.pop(b, None)
            self.cache[b] = self.counter
            self.dirty.add(b)
            self.freed.discard(b)
        if plan == "write":
            for b in picked:
                self.set(b, self.counter)
        now = dict(self.states[-1])
        now[0] = self.cache[0]
        now = {b: now[b] for b in now if b == 0 or b in self.cache[0]}
        now.update({b: whole(self.cache[b]) for b in self.cache[0] & self.cache.keys() if b})
        self.states.append(now)

    def commit(self, upto):
        """Returns when transaction `upto` is durable. Whoever finds nobody at it does the work."""
        while self.committed < upto:
            if self.busy_commit:
                yield
                continue
            yield from self.write_transaction()

    def write_transaction(self):
        self.busy_commit = True
        bug, disk = self.bug, self.disk
        seq, homes, freed = self.seq, sorted(self.dirty), set(self.freed)
        n = len(homes)
        self.closed, self.frozen = {b: self.cache[b] for b in homes}, {}
        self.dirty, self.freed = set(), set()
        self.seq += 1
        while LOG - self.used < n + 2:
            yield from self.checkpoint()
        # The copies are taken in two goes, so that changes can come between them.
        values = {}
        for part in (homes[:n // 2], homes[n // 2:]):
            for b in part:
                values[b] = self.frozen.get(b, self.cache.get(b, self.closed[b]))
                self.frozen[b] = values[b]
            yield
        self.closed = None
        txn = ("txn", seq, tuple(homes), tuple(values[b] for b in homes))
        at = self.head
        ws = [disk.submit(JOURNAL + at, whole(txn))]
        ws += [disk.submit(JOURNAL + (at + 1 + i) % LOG, whole(values[b])) for i, b in enumerate(homes)]
        if bug == "the commit block goes along with the body":
            ws.append(disk.submit(JOURNAL + (at + n + 1) % LOG, whole(("commit", seq, txn))))
        yield
        for w in ws:
            w[0] = True
        if bug != "the commit block goes along with the body":
            if bug != "no flush before the commit block":
                covered = [w for w in disk.loose if w[0]]
                yield
                disk.flushed(covered)
            ws = [disk.submit(JOURNAL + (at + n + 1) % LOG, whole(("commit", seq, txn)))]
            yield
            ws[0][0] = True
        if bug != "no flush after the commit block":
            covered = [w for w in disk.loose if w[0]]
            yield
            disk.flushed(covered)
        self.head = (at + n + 2) % LOG
        self.used += n + 2
        for b in freed:
            self.logged.pop(b, None)
        for i, b in enumerate(homes):
            self.logged[b] = (seq, (at + 1 + i) % LOG)
        self.committed = seq
        self.frozen = {}
        self.busy_commit = False

    def checkpoint(self):
        """Copies all committed blocks home and gives their part of the log back."""
        if self.busy_home:
            while self.busy_home:
                yield
            return
        if not self.used:
            return
        self.busy_home = True
        bug, disk = self.bug, self.disk
        tail, seq, freeing = self.head, self.committed + 1, self.used
        todo = sorted(self.logged)
        taken = {}
        while todo:
            part, todo = todo[:2], todo[2:]
            ws, far = [], []
            for b in part:
                if b not in self.logged:
                    continue            # freed since, and that is committed
                taken[b] = self.logged[b][0]
                same = b not in self.dirty and not (self.closed and b in self.closed) and b not in self.frozen
                if bug == "a checkpoint writes what is not committed":
                    same = True
                if same and b in self.cache:
                    ws.append((b, self.cache[b]))
                else:
                    far.append((b, self.logged[b][1]))
            for b, place in far:
                yield
                copy = disk.latest(JOURNAL + place)
                if copy[0] != copy[1] or isinstance(copy[0], tuple):
                    raise Wrong("the log no longer holds the copy")
                ws.append((b, copy[0]))
            ws = [disk.submit(HOME + b, whole(v)) for b, v in ws]
            yield
            for w in ws:
                w[0] = True
        if bug != "a checkpoint moves the head before the home blocks are safe":
            covered = [w for w in disk.loose if w[0]]
            yield
            disk.flushed(covered)
        slot = 0 if bug == "a checkpoint always overwrites the same head" else (self.turn + 1) % 2
        w = disk.submit(HEAD + slot, whole(("head", self.turn + 1, seq, tail)) if bug != "a checkpoint always overwrites the same head"
                        else (("head", self.turn + 1, seq, tail), None))
        yield
        w[0] = True
        if bug != "a checkpoint does not wait for the head":
            covered = [w for w in disk.loose if w[0]]
            yield
            disk.flushed(covered)
        self.turn += 1
        self.used -= freeing
        for b, s in taken.items():
            if b in self.logged and (self.logged[b][0] == s or bug == "a checkpoint forgets what was committed meanwhile"):
                del self.logged[b]
        self.busy_home = False

    def evict(self):
        pinned = self.dirty | self.logged.keys() | (self.closed or {}).keys() | {0}
        if self.bug != "blocks of the commit under way may be evicted":
            pinned |= self.frozen.keys()
        for b in [b for b in self.cache if b not in pinned]:
            if self.r.random() < 0.6:
                del self.cache[b]

    def worker(self):
        r = self.r
        while True:
            for _ in range(r.randint(1, 3)):
                yield from self.operation()
                yield
            if r.random() < 0.6:
                upto = len(self.states) - 1
                need = self.seq if self.dirty or self.freed else self.seq - 1
                if self.bug == "fsync waits for the commit under way only" and self.busy_commit:
                    need = self.seq - 1
                yield from self.commit(need)
                self.acked = max(self.acked, upto)
            yield

    def cleaner(self):
        while True:
            yield
            if self.r.random() < 0.3:
                yield from self.checkpoint()
            if self.r.random() < 0.5:
                self.evict()


def matches(model, disk):
    got = content(disk)
    for k in range(len(model.states) - 1, model.acked - 1, -1):
        if model.states[k] == got:
            return k
    raise Wrong("found %r, which is no state from %d to %d (the newest: %r)" % (got, model.acked, len(model.states) - 1, model.states[-1]))


def check(model, r, bug, tally):
    for how in CUTS:
        left = model.disk.cut(how, r)
        seen = left.safe
        try:
            # The recovery is cut as well, at one of its turns, and done again.
            stop, g, again = r.randint(0, 8), recover(left, bug), None
            for turn, _ in enumerate(g):
                if turn == stop:
                    again = left.cut(r.choice(CUTS), r)
                    finish(recover(again, bug))
                    matches(model, again)
                    tally[1] += 1
                    left = again
                    break
            else:
                pass
            matches(model, left)
        except Wrong as e:
            raise Wrong("cut %r after operation %d: %s" % (how, len(model.states) - 1, e)) from None
        tally[0] += 1
    return seen


def session(seed, steps, bug, tally):
    r = random.Random(seed)
    disk = fresh_disk()
    for life in range(3):
        m = Model(disk, r, bug)
        tasks = [m.worker(), m.worker(), m.worker(), m.cleaner()]
        for _ in range(steps):
            next(r.choice(tasks))
            check(m, r, bug, tally)
        # Go on with what a cut has left.
        disk = m.disk.cut(r.choice(CUTS), r)
        tally[2] += len(m.states)
    return tally


BUGS = [
    "no flush before the commit block",
    "the commit block goes along with the body",
    "no flush after the commit block",
    "a change does not set the closing copy aside",
    "the closing transaction looks its pages up again",
    "blocks of the commit under way may be evicted",
    "freeing a block forgets its committed copy at once",
    "a checkpoint writes what is not committed",
    "a checkpoint moves the head before the home blocks are safe",
    "a checkpoint does not wait for the head",
    "a checkpoint always overwrites the same head",
    "a checkpoint forgets what was committed meanwhile",
    "recovery moves the head before the home blocks are safe",
    "recovery does not wait for the head",
    "a read that was overtaken still counts",
    "fsync waits for the commit under way only",
]


def run(job):
    seed, steps, bug = job
    tally = [0, 0, 0]
    try:
        session(seed, steps, bug, tally)
        return tally, None
    except Wrong as e:
        return tally, "seed %d: %s" % (seed, e)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="0:40")
    ap.add_argument("--steps", type=int, default=300)
    ap.add_argument("--bugs", action="store_true")
    a = ap.parse_args()
    seeds = range(*map(int, a.seeds.split(":")))
    bad = 0
    with ProcessPoolExecutor() as pool:
        for bug in BUGS if a.bugs else [None]:
            results = list(pool.map(run, [(s, a.steps, bug) for s in seeds]))
            found = [f for _, f in results if f]
            if bug:
                bad += not found
                print("%s  %s: %d of %d seeds. %s" % ("ok  " if found else "FAIL", bug, len(found), len(seeds), found[0][:100] if found else ""), flush=True)
            else:
                bad += len(found)
                print(*found, sep="\n", end="\n" if found else "")
                cuts, twice, ops = (sum(t[i] for t, _ in results) for i in range(3))
                print("%d power cuts, %d of them twice, %d operations: %s" % (cuts, twice, ops, "%d WRONG" % bad if bad else "ok"))
    sys.exit(bad != 0)


if __name__ == "__main__":
    main()

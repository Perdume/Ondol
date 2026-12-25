"""Cut the power at every flush of a recorded run and look at what is left.

A cut keeps every write that was answered before the last completed flush was
sent. Every later write is up to luck, one 512 byte sector at a time. Looking
just before each flush completes is enough: a cut any earlier leaves a set of
sectors that is also possible there, and less has been promised.
"""
import random
from bisect import bisect_left
from collections import namedtuple

import ofs
from recording import NEVER

BLOCK, SECTOR = ofs.BLOCK, 512
FULL = 0xFF


class Finding(namedtuple("Finding", "epoch plan what overlay")):
    def __repr__(self):
        return "flush %d, %s: %s" % (self.epoch, self.plan, self.what)


Piece = namedtuple("Piece", "block mask data sent answered")


def pieces(recording):
    """The writes, cut into blocks. mask has a bit for each sector that is written."""
    out = []
    for sent, answered, offset, data in recording.writes:
        assert offset % SECTOR == 0 and len(data) % SECTOR == 0
        if offset % BLOCK == 0 and len(data) == BLOCK:
            out.append(Piece(offset // BLOCK, FULL, data, sent, answered))
            continue
        end = offset + len(data)
        for block in range(offset // BLOCK, (end + BLOCK - 1) // BLOCK):
            low, high = max(offset, block * BLOCK), min(end, (block + 1) * BLOCK)
            first, last = (low - block * BLOCK) // SECTOR, (high - block * BLOCK) // SECTOR
            whole = bytes(low - block * BLOCK) + data[low - offset:high - offset] + bytes((block + 1) * BLOCK - high)
            out.append(Piece(block, (1 << last) - (1 << first), whole, sent, answered))
    out.sort(key=lambda p: p.sent)
    return out


def land(old, piece, mask=FULL):
    """The block after the chosen sectors of a write have reached the disk."""
    mask &= piece.mask
    if mask == FULL:
        return piece.data
    parts = []
    for s in range(8):
        source = piece.data if mask >> s & 1 else old
        parts.append(source[s * SECTOR:(s + 1) * SECTOR])
    return b"".join(parts)


class Report:
    def __init__(self):
        self.findings, self.states, self.distinct, self.epochs, self.mounts, self.orphans = [], 0, 0, 0, 0, 0

    def complain(self, what):
        self.findings.append(Finding(self.epochs, "run", what, None))

    def __str__(self):
        return "%d flushes, %d power cuts, %d different results (%d with deleted open files), %d mounts, %d findings" % (
            self.epochs, self.states, self.distinct, self.orphans, self.mounts, len(self.findings))


class Explorer:
    """oracles have classify(volume), whose answer is remembered, and accept(answer, last mark)."""

    def __init__(self, recording, oracles, seed=0, luck=3, mount=None, mounts=0, stop=20):
        self.log, self.oracles, self.rng = recording, oracles, random.Random(seed)
        self.luck, self.mount, self.stop = luck, mount, stop
        self.durable, self.homes = {}, 0
        self.verdicts, self.contents, self.report = {}, {}, Report()
        self.head_room = None
        self.last = None                # one cut from the last flush that was looked at, to go on from
        self.mount_every = max(1, len(recording.flushes) // mounts) if mounts else 0

    def disk(self, block):
        got = self.durable.get(block)
        if got is None:
            got = self.log.base(block)
            got = self.durable[block] = ofs.ZERO if got is None or got == ofs.ZERO else bytes(got)
        return got

    def run(self):
        self._driver()
        waiting, marks, mark = pieces(self.log), list(self.log.marks), None
        end = self.log.tick()
        done = sorted((f for f in self.log.flushes if f[1] != NEVER), key=lambda f: f[1])
        for sent, answered in done + [(end, end)]:
            while marks and marks[0][0] < answered:
                what = marks.pop(0)[1]
                mark = mark if isinstance(what, str) else what
            self._epoch([p for p in waiting if p.sent < answered], mark)
            if len(self.report.findings) >= self.stop:
                break
            kept = [p for p in waiting if p.answered < sent]
            waiting = [p for p in waiting if not p.answered < sent]
            for piece in kept:
                old = self.disk(piece.block)
                self.durable[piece.block] = land(old, piece)
                self.homes += self._is_home(piece.block) and self.durable[piece.block] != old
        self.report.distinct = len(self.verdicts)
        return self.report

    def _driver(self):
        """Two writes to one block that overlap in time leave either of them, whatever they contained.
        A flush may overlap with writes: it does not cover them, and _epoch() reckons with that."""
        last, together = {}, set()
        for piece in pieces(self.log):
            if last.get(piece.block, 0) > piece.sent:
                together.add(piece.block)
            last[piece.block] = piece.answered
        if together:
            self._found("driver", "two writes to the same block were in flight together, on %d blocks" % len(together))

    def _found(self, plan, what, overlay=None):
        if len(self.report.findings) < self.stop and all(f.what != what for f in self.report.findings):
            self.report.findings.append(Finding(self.report.epochs, plan, what, overlay))

    def _is_home(self, block):
        if self.head_room is None:
            sb = ofs.Super(self.disk(0))
            self.head_room = sb.bitmap
        return block >= self.head_room or block == 0

    # -- one flush ----------------------------------------------------------

    def _plans(self, count):
        """Which sectors of which writes survive: (name, {write: mask}), all others are lost."""
        rng, everything = self.rng, dict.fromkeys(range(count), FULL)
        yield "nothing", {}
        if not count:
            return
        yield "everything", everything
        if count <= 5:
            for bits in range(1, (1 << count) - 1):
                yield "some writes", {i: FULL for i in range(count) if bits >> i & 1}
        else:
            for i in {0, 1, count - 1, *(rng.randrange(count) for _ in range(2 * self.luck))}:
                yield "all but one", {j: FULL for j in range(count) if j != i}
            for i in {0, count - 1, *(rng.randrange(count) for _ in range(self.luck))}:
                yield "only one", {i: FULL}
            for _ in range(self.luck):
                yield "the first few", dict.fromkeys(range(rng.randrange(1, count)), FULL)
            for chance in (0.1, 0.5, 0.9) * self.luck:
                yield "some writes", {i: FULL for i in range(count) if rng.random() < chance}
        for i in [0, count - 1] + [rng.randrange(count) for _ in range(2 * self.luck)]:
            yield "one torn write", {**everything, i: rng.randrange(1, 255)}
        for _ in range(self.luck):
            yield "some sectors", {i: rng.randrange(256) for i in range(count)}

    def _epoch(self, volatile, mark):
        self.report.epochs += 1
        chosen = self.rng.randrange(1 << 30) if self.mount_every and (
            self.report.epochs % self.mount_every == 0) else None
        overlays = []
        for name, plan in self._plans(len(volatile)):
            overlay = {}
            for i in sorted(plan):
                piece = volatile[i]
                old = overlay.get(piece.block)
                overlay[piece.block] = land(self.disk(piece.block) if old is None else old, piece, plan[i])
            overlays.append((name, overlay))
            self._cut(name, overlay, mark)
        self.last = self.image(self.rng.choice(overlays)[1])
        if chosen is not None and not self.report.findings:
            name, overlay = overlays[chosen % len(overlays)]
            self._mounted(name, overlay)

    def _volume(self, overlay):
        def read(block):
            got = overlay.get(block)
            return self.disk(block) if got is None else got
        return ofs.Volume(read, self.log.blocks)

    def _cut(self, name, overlay, mark):
        self.report.states += 1
        try:
            vol = self._volume(overlay)
        except ofs.Unreadable as why:
            return self._found(name, "cannot be mounted: %s" % why, overlay)
        if vol.problems:
            return self._found(name, vol.problems[0], overlay)
        homes = {b: data for b, data in overlay.items() if self._is_home(b)}
        homes.update(vol.replayed)
        key = self.homes, frozenset((b, data) for b, data in homes.items() if self.disk(b) != data)
        verdict = self.verdicts.get(key)
        if verdict is None:
            problems = vol.check()
            self.report.orphans += bool(vol.orphans)
            verdict = self.verdicts[key] = (
                problems[:1], None if problems else [oracle.classify(vol) for oracle in self.oracles],
                None if problems else vol.contents())
        problems, answers, contents = verdict
        if problems:
            return self._found(name, problems[0], overlay)
        if name == "everything" or name == "nothing":
            self.contents.setdefault(vol.last_seq, contents)
        if self.contents.get(vol.last_seq, contents) != contents:
            self._found(name, "differs from the state its last transaction, %d, left" % vol.last_seq, overlay)
        for oracle, answer in zip(self.oracles, answers):
            why = oracle.accept(answer, mark)
            if why:
                self._found(name, why, overlay)

    def image(self, overlay):
        """{block: data} of everything that is not in the base image, or changed since."""
        return {**self.durable, **overlay}

    def _mounted(self, name, overlay):
        """Let the filesystem itself mount this state, and cut the power during that as well."""
        self.report.mounts += 1
        before = portrait(self._volume(overlay))
        base = self.log.base
        image = {b: base(b) for b in range(self.log.blocks) if base(b) is not None}
        image.update(self.image(overlay))
        seen = self.mount(image)
        problems, log = seen if isinstance(seen, tuple) else ([], seen)
        for what in problems + recovery_problems(log, before, self.rng.randrange(1 << 30)):
            self._found(name, "after a mount: " + what, overlay)


def without_flushes(log, kind):
    """The recording of a filesystem that forgets one kind of flush, told by what was written since the last one.

    For testing the tests: there must be findings.
    """
    sb = ofs.Super(log.base(0))
    journal = range(sb.journal, sb.journal + sb.jlen)

    def told_by(piece):
        if kind == "home":
            return piece.block >= sb.bitmap
        if kind == "tail":
            return piece.block in (1, 2)
        if piece.block not in journal:
            return False
        if kind == "commit":
            return piece.data[:8] == ofs.COMMIT_MAGIC or sb.version == 1
        return piece.data[:8] == ofs.TXN_MAGIC
    moments = sorted(piece.sent for piece in pieces(log) if told_by(piece))
    before = [0] + [f[0] for f in log.flushes]
    log.flushes = [f for f, since in zip(log.flushes, before) if bisect_left(moments, since) == bisect_left(moments, f[0])]
    return log


FORGETTABLE = ("body", "commit", "home", "tail")


def portrait(vol):
    """Everything a program could see, exactly."""
    return {path: (node.ino, node.mode, node.nlink, node.uid, node.gid, node.size, node.times, node.rdev,
                   node.target if node.kind == ofs.LNK else [(i, vol.read(b)) for i, b in vol.map[node.ino]])
            for path, node in vol.tree().items()}


class Same:
    """The oracle for a mount: it must change nothing, whenever it is interrupted."""

    def __init__(self, want):
        self.want = want

    def classify(self, vol):
        got = portrait(vol)
        if got == self.want:
            return None
        paths = sorted(p for p in got.keys() | self.want.keys() if got.get(p) != self.want.get(p))
        return "%d paths differ from before, the first is %s" % (len(paths), paths[0])

    def accept(self, answer, mark):
        return answer


def recovery_problems(recording, want, seed=0):
    return [f.what for f in Explorer(recording, [Same(want)], seed=seed, luck=2, stop=3).run().findings]

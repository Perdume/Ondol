"""Large writes and cuts of one file by several threads (overlap.c), and what a power cut must leave.

What was reported is the last round of each thread. In its own region of the file a thread
is alone, so the region is as after some round, not before the reported one, or in the middle
of the write that comes next: whole pages of it, from the start. In the tail everybody writes
and cuts. There each page holds what one write put into it, with zeros after a cut, and
nothing that its writer had replaced by a write that was saved.
"""
import os
import re
import subprocess
from array import array

HERE = os.path.dirname(os.path.abspath(__file__))
FILE, PAGE = "/data/overlap", 4096
REGION, TAIL, EACH = 60, 80, 8              # as in overlap.c
SAVED = re.compile(rb"@@O(\d+)-(\d+)-O\1-\2;")
ZERO = bytes(PAGE)


def stamped(thread, round_, at, length):
    """What a write puts there."""
    first, last = at // 8, (at + length + 7) // 8
    base = (thread + 1) << 56 | round_ << 32
    return array("Q", range(base + first, base + last)).tobytes()[at % 8:at % 8 + length]


class Overlap:
    def __init__(self, threads, rounds, seed):
        self.threads, self.count, self.seed = threads, rounds, seed
        self.nothing, self.everything = (0,) * threads, (rounds,) * threads
        self.tail = threads * REGION * PAGE
        self._regions = {}

    def program(self, path):
        subprocess.run(["musl-gcc", "-static", "-O2", "-Wall", "-Werror", "-o", path, os.path.join(HERE, "overlap.c")],
                       check=True)

    def command(self, file=FILE):
        return "%s %s %d %d %d" % ("/bin/overlap" if file == FILE else "", file, self.threads, self.count, self.seed)

    def reported(self, console, done=None):
        last = list(done or self.nothing)
        for thread, n in SAVED.findall(console):
            last[int(thread)] = max(last[int(thread)], int(n))
        return tuple(last)

    # -- what the program does ------------------------------------------------

    def chance(self, thread, n, k):
        x = (self.seed * 1000003 + thread * 7919 + n * 104729 + k * 1299709) & 0xffffffff
        for _ in range(2):
            x = (x ^ x >> 16) * 0x45d9f3b & 0xffffffff
        return x ^ x >> 16

    def write(self, thread, n):
        """(offset in the region, length) of what the thread writes there in round n."""
        at = self.chance(thread, n, 0) % (REGION * PAGE)
        length = 1 + self.chance(thread, n, 1) % (REGION * PAGE - at)
        return at // PAGE * PAGE if self.chance(thread, n, 2) % 3 == 0 else at, length

    def tail_write(self, thread, n):
        """The pages of the tail that it writes, or None if it cuts."""
        first = self.chance(thread, n, 4) % TAIL
        return range(first, first + 1 + self.chance(thread, n, 5) % (TAIL - first)) if self.chance(thread, n, 3) % 2 else None

    def cut(self, thread, n):
        """Where it cuts the tail, or None if it writes."""
        return None if self.chance(thread, n, 3) % 2 else self.chance(thread, n, 4) % (TAIL * PAGE)

    def rounds(self, file):
        return range(file * EACH + 1, min((file + 1) * EACH, self.count) + 1)

    def region(self, thread, file):
        """The contents of the region after 0, 1, 2 ... rounds with this file."""
        if (thread, file) not in self._regions:
            states = [bytes(REGION * PAGE)]
            for n in self.rounds(file):
                at, length = self.write(thread, n)
                old = states[-1]
                states.append(old[:at] + stamped(thread, n, thread * REGION * PAGE + at, length) + old[at + length:])
            self._regions[thread, file] = states
        return self._regions[thread, file]

    # -- after the cut ----------------------------------------------------------

    def classify(self, vol):
        """{number of the file: contents}"""
        return {int(path.rsplit("-", 1)[1]): node.data() for path, node in vol.tree().items()
                if path.startswith(FILE + "-")}

    def accept(self, found, said):
        said = said or self.nothing
        for file in range((self.count + EACH - 1) // EACH):
            rounds = self.rounds(file)
            done = [min(max(n - rounds[0] + 1, 0), len(rounds)) for n in said]
            if file not in found:
                # It is deleted once everybody is through with it.
                if any(done) and (min(done) < len(rounds) or rounds[-1] == self.count):
                    return "file %d is gone, and %s rounds with it are saved" % (file, done)
                continue
            wrong = self._look(file, found[file], done)
            if wrong:
                return "file %d, saved are %s rounds with it: %s" % (file, done, wrong)
        return None

    def _look(self, file, data, done):
        if len(data) < self.tail and any(done):
            return "it has only %d bytes" % len(data)
        if len(data) > self.tail + TAIL * PAGE:
            return "it has %d bytes" % len(data)
        body = data[:self.tail].ljust(self.tail, b"\0")
        for thread, least in enumerate(done):
            now = body[thread * REGION * PAGE:(thread + 1) * REGION * PAGE]
            states = self.region(thread, file)
            if now not in states[least:] and not any(self._partly(now, thread, file, k) for k in range(least, len(states) - 1)):
                old = [k for k in range(least) if now == states[k]]
                return "lost: the region of thread %d is as after round %d" % (thread, old[-1]) if old else \
                    "the region of thread %d is as after no round" % thread
        return self._tail(file, data[self.tail:], done)

    def _partly(self, now, thread, file, k):
        """Whether these are the first pages of the write after round k, on what was there before."""
        at, length = self.write(thread, self.rounds(file)[k])
        old, new = self.region(thread, file)[k:k + 2]
        ends = range((at // PAGE + 1) * PAGE, at + length, PAGE)
        return any(now == new[:end] + old[end:] for end in ends)

    def _tail(self, file, tail, done):
        # How far a thread was beyond what it had reported is not known.
        rounds = [(t, n) for t in range(self.threads) for n in self.rounds(file)]
        cuts = [(t, n, self.cut(t, n)) for t, n in rounds if self.cut(t, n) is not None]
        last = [self.rounds(file)[0] + n - 1 for n in done]
        for page in range(TAIL):
            now = tail[page * PAGE:(page + 1) * PAGE].ljust(PAGE, b"\0")
            where = self.tail + page * PAGE
            writers = {(t, n) for t, n in rounds if page in (self.tail_write(t, n) or ())}
            saved = {(t, n) for t, n in writers if n <= last[t]}
            kept = len(now.rstrip(b"\0"))
            stamp = None
            if kept:
                stamp = now[7] - 1, int.from_bytes(now[4:7], "little") if kept > 6 else None
                if kept < 8:                    # cut inside the first number: whose it was cannot be told
                    stamp = None
                    if not any(stamped(t, n, where, PAGE)[:kept] == now[:kept] for t, n in writers):
                        return "page %d of the tail has %s" % (page, now[:8].hex())
                elif stamp not in writers or not stamped(*stamp, where, PAGE).startswith(now[:kept]):
                    return "page %d of the tail has %s and %d bytes in all" % (page, now[:8].hex(), kept)
            for t, n, size in cuts:
                if stamp and stamp[0] == t and stamp[1] < n <= last[t] and size <= page * PAGE:
                    return "lost: page %d of the tail is of round %d of thread %d, which had cut it off in round %d" % (
                        page, stamp[1], t, n)
            for t, n in saved:
                if stamp and stamp[0] == t and stamp[1] < n:
                    return "lost: page %d of the tail is of round %d of thread %d, which had saved its round %d" % (
                        page, stamp[1], t, n)
                # What is not there must have been cut away, and not by the same thread before.
                if kept < PAGE - 8 and not any(size <= (page + 1) * PAGE and not (u == t and m < n) for u, m, size in cuts):
                    return "lost: page %d of the tail, saved by thread %d in round %d, ends after %d bytes" % (page, t, n, kept)
        return None

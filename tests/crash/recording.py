"""What reached the disk, in order: writes, flushes, and marks made by the test."""
import threading

NEVER = float("inf")


class Recording:
    """Every request has the moments it was sent and answered, on one clock.

    writes   [sent, answered, offset, data]
    flushes  [sent, answered]
    reads    (moment, offset, length)
    marks    (moment, whatever the test wants to remember)
    base     block number -> 4096 bytes before all of this, or None for zeros
    """

    def __init__(self, base, blocks):
        self.base, self.blocks, self.clock, self._lock = base, blocks, 0, threading.Lock()
        self.writes, self.flushes, self.reads, self.marks = [], [], [], []

    def tick(self):
        with self._lock:
            self.clock += 1
            return self.clock

    def sent(self, offset=None, data=None):
        """A write, or a flush without arguments. Give the result to answered()."""
        if data is None:
            entry = [self.tick(), NEVER]
            self.flushes.append(entry)
        else:
            entry = [self.tick(), NEVER, offset, data]
            self.writes.append(entry)
        return entry

    def answered(self, entry):
        entry[1] = self.tick()

    def write(self, offset, data):
        self.answered(self.sent(offset, data))

    def flush(self):
        self.answered(self.sent())

    def read(self, offset, length):
        self.reads.append((self.tick(), offset, length))

    def read_again(self, mark, first=0):
        """How many blocks were read after the mark although they had been read or written before.
        Who does that has dropped them from memory. Blocks before `first` do not count: a checkpoint
        reads from the log what has changed again in memory."""
        start = next(moment for moment, what in self.marks if what == mark)
        seen, count = set(), 0
        for moment, offset, length, read in sorted([(at, offset, length, True) for at, offset, length in self.reads]
                                                   + [(w[0], w[2], len(w[3]), False) for w in self.writes]):
            blocks = range(max(offset // 4096, first), (offset + length + 4095) // 4096)
            count += read and moment > start and sum(block in seen for block in blocks)
            seen.update(blocks)
        return count

    def mark(self, what):
        self.marks.append((self.tick(), what))

    def until(self, what):
        """Only what was sent before this mark."""
        end = next(moment for moment, mark in self.marks if mark == what)
        early = Recording(self.base, self.blocks)
        early.clock = self.clock
        early.writes = [w for w in self.writes if w[0] < end]
        early.flushes = [f for f in self.flushes if f[0] < end]
        early.reads = [r for r in self.reads if r[0] < end]
        return early

    def part(self, first, blocks):
        """The same story for a partition, and the writes that fell outside of it."""
        assert first % 4096 == 0
        inside, shift = Recording(lambda block: self.base(block + first // 4096), blocks), first // 4096
        inside.clock, inside.flushes, inside.marks = self.clock, list(self.flushes), list(self.marks)
        inside.reads = [(moment, offset - first, length) for moment, offset, length in self.reads
                        if first <= offset < first + blocks * 4096]
        outside = []
        for sent, answered, offset, data in self.writes:
            if first <= offset and offset + len(data) <= first + blocks * 4096:
                inside.writes.append([sent, answered, offset - shift * 4096, data])
            else:
                outside.append((offset, len(data)))
        return inside, outside

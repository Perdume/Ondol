"""Work through shared mappings (maps.c), and what a power cut must leave of it.

What was reported is the last round of each thread. A thread saves its counter in every
round, so on the disk it is not lower than that. A flag that is up belongs to the round
that was going on: the one after the counter or, if that round is not known to be over,
the one of the counter itself.
"""
import os
import re
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
FILE, PAGE, FLAGS = "/data/maps", 4096, 4
SAVED = re.compile(rb"@@M(\d+)-(\d+)-M\1-\2;")


class Maps:
    def __init__(self, processes, threads, rounds):
        self.processes, self.threads, self.count = processes, threads, rounds
        self.nothing = (0,) * processes * threads
        self.everything = (rounds,) * processes * threads

    def program(self, path):
        subprocess.run(["musl-gcc", "-static", "-O2", "-Wall", "-Werror", "-o", path, os.path.join(HERE, "maps.c")],
                       check=True)

    def command(self):
        return "/bin/maps %s %d %d %d" % (FILE, self.processes, self.threads, self.count)

    def reported(self, console, done=None):
        last = list(done or self.nothing)
        for thread, n in SAVED.findall(console):
            last[int(thread)] = max(last[int(thread)], int(n))
        return tuple(last)

    def classify(self, vol):
        """For each thread its counter and the flags that are up, or None if there is no file yet."""
        node = vol.tree().get(FILE)
        return node and self.look(node.data())

    def look(self, data):
        found = []
        for thread in range(len(self.nothing)):
            pages = [data[at:at + PAGE] for at in range(thread * (1 + FLAGS) * PAGE, len(data), PAGE)[:1 + FLAGS]]
            up = [i for i, page in enumerate(pages[1:]) if any(page)]
            found.append((int.from_bytes(pages[0], "little") if pages else 0, up))
        return found

    def accept(self, found, said):
        said = said or self.nothing
        if not found:
            return "the file is gone" if any(said) else None
        for thread, ((n, up), least) in enumerate(zip(found, said)):
            if n < least:
                return "lost: thread %d has saved round %d and is at %d" % (thread, least, n)
            if n > self.count:
                return "thread %d is at round %d of %d" % (thread, n, self.count)
            allowed = {(n + 1) % FLAGS} | ({n % FLAGS} if n > least else set())
            if set(up) - allowed:
                return "lost: thread %d is at round %d, has saved %d, and the flags %s are up" % (thread, n, least, up)
        return None

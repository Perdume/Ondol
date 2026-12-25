"""What the files may look like after a power cut, given the calls that were made.

docs/FS.md promises one thing: after a cut the tree is exactly what the first k
calls produced, and k is not before the last call that had to wait for the disk.
An fsync waits for the last change of its own file, which may be further back.

Several threads make calls at the same time, each on names of its own. Then the
calls have an order in which they took effect, and the promise is the same for it:
whoever began a call after another one had returned comes later. Class Crowd.
"""
from bisect import bisect_left

import ofs

WAITS = {"sync", "create", "mkdir", "symlink", "link", "unlink", "rmdir", "rename"}
CHANGES = {"write", "truncate", "chmod"}


class Namespace:
    """Files as a dictionary. The calls are the ones ToyFS has too."""

    def __init__(self):
        self.nodes, self.names, self._next = {1: ["d", 0o755]}, {"/": 1}, 2
        self.opened = {}

    @classmethod
    def of(cls, snapshot):
        """The files of a snapshot, all closed, as after a mount."""
        world = cls()
        for path in sorted(snapshot):
            *node, first = snapshot[path] if snapshot[path][0] != "d" else (*snapshot[path], path)
            if path == "/":
                world.nodes[1] = node
            elif first != path:
                world.link(first, path)
            else:
                world._add(path, node)
        return world

    def copy(self):
        return self.of(self.snapshot())

    def _add(self, path, node):
        assert path not in self.names, path
        self.nodes[self._next] = node
        self.names[path] = self._next
        self._next += 1

    def apply(self, op):
        if op[1:2] != ("/=",) and op[0] != "quarrel":
            getattr(self, op[0])(*op[1:])

    def create(self, path, mode=0o644):
        self._add(path, ["f", mode, b""])

    def mkdir(self, path, mode=0o755):
        self._add(path, ["d", mode])

    def symlink(self, path, target):
        self._add(path, ["l", 0o777, target.encode()])

    def link(self, old, new):
        assert new not in self.names
        self.names[new] = self.names[old]

    def unlink(self, path):
        del self.names[path]

    rmdir = unlink

    def rename(self, old, new):
        self.names[new] = self.names.pop(old)
        for path in [p for p in self.names if p.startswith(old + "/")]:
            self.names[new + path[len(old):]] = self.names.pop(path)

    def write(self, path, offset, data):
        node = self.nodes[self.opened.get(path) or self.names[path]]
        old = node[2]
        node[2] = old[:offset] + bytes(offset - len(old[:offset])) + data + old[offset + len(data):]

    def truncate(self, path, size):
        node = self.nodes[self.names[path]]
        node[2] = node[2][:size] + bytes(size - len(node[2][:size]))

    def chmod(self, path, mode):
        self.nodes[self.names[path]][1] = mode

    def open(self, path):
        """Later writes to this path go to this file, whatever happens to its name."""
        self.opened[path] = self.names[path]

    def close(self, path):
        del self.opened[path]

    def fsync(self, *_):
        pass

    sync = tick = check = fsync

    def snapshot(self):
        first = {}
        for path in sorted(self.names):
            first.setdefault(self.names[path], path)
        return {path: tuple(self.nodes[ino]) + (() if self.nodes[ino][0] == "d" else (first[ino],))
                for path, ino in self.names.items()}


LETTER = {ofs.DIR: "d", ofs.REG: "f", ofs.LNK: "l"}


def observe(vol, root="/"):
    """The same picture, read from a disk. Paths are relative to root."""
    tree, first, out = vol.tree(), {}, {}
    prefix = root.rstrip("/")
    for path in sorted(tree):
        if path == root or path.startswith(prefix + "/"):
            node, short = tree[path], path[len(prefix):] or "/"
            kind = LETTER.get(node.kind, "%o" % node.kind)
            out[short] = (kind, node.mode & 0o7777)
            if kind != "d":
                body = node.target if kind == "l" else node.data()
                out[short] += (body, first.setdefault(node.ino, short))
    return out


class History:
    """Every state the calls went through, and which of them may be seen after a cut."""

    def __init__(self, ops, root="/", start=None):
        self.ops, self.root, world = ops, root, start.copy() if start else Namespace()
        self.states, self._floor, self._index, changed = [world.snapshot()], [0], {}, {}
        self._writes = []               # (calls before it, a name that the file has then, offset, data)
        for k, op in enumerate(ops, 1):
            ino = world.opened.get(op[1]) or world.names.get(op[1]) if len(op) > 1 else None
            if op[0] in CHANGES:
                changed[ino] = k
            if op[0] == "write" and ino in world.names.values():
                self._writes.append((k - 1, min(p for p, i in world.names.items() if i == ino), *op[2:]))
            floor = k if op[0] in WAITS else changed.get(ino, 0) if op[0] == "fsync" else 0
            self._floor.append(max(self._floor[-1], floor))
            world.apply(op)
            self.states.append(world.snapshot())
        for k, state in enumerate(self.states):
            self._index.setdefault(frozenset(state.items()), []).append(k)

    def floor(self, done):
        """The earliest state allowed once `done` calls have returned."""
        return self._floor[done]

    def locate(self, tree):
        """The numbers k for which tree is the state after k calls. Part of a write k+1 counts as k."""
        exact = self._index.get(frozenset(tree.items()))
        if exact:
            return exact
        return [write[0] for write in self._writes if self._partly(tree, *write)]

    def _partly(self, tree, k, path, offset, data):
        before = self.states[k]
        if tree.keys() != before.keys():
            return False
        old, now = before[path], tree[path]
        if any(tree[p] != before[p] for p in tree if before[p][-1] != path or before[p][0] != "f"):
            return False
        if now[0] != "f" or now[1] != old[1]:
            return False
        ends = [len(now[2]) - offset] if len(now[2]) > len(old[2]) else range(4096 - offset % 4096, len(data), 4096)
        base = old[2] + bytes(max(offset - len(old[2]), 0))
        return any(0 < n < len(data) and now[2] == base[:offset] + data[:n] + base[offset + n:] for n in ends)

    # -- what the explorer asks for ------------------------------------------

    def classify(self, vol):
        return self.locate(observe(vol, self.root))

    def accept(self, found, mark):
        done = mark or 0
        if not found:
            return "the files are not in any state the calls went through"
        if max(found) < self.floor(done):
            return ("lost: call %d had returned (%s) but the files are as after call %d"
                    % (self.floor(done), " ".join(map(str, self.ops[self.floor(done) - 1][:2])), max(found)))
        return None


SHARE = 1000                    # bytes that each thread has in the file of all
PAGE = 4096                     # and in the file that all have mapped


class Crowd:
    """Threads that work in the same folder and on two files that they share.

    Thread 2 calls its files /t2-something. Where it writes to "/~" it means its own SHARE bytes
    of /common, and "/=" is its own page of /mapped. Threads change that page with calls and also
    directly, by stores into a mapping. No store waits for anything, and a store may be saved
    without another one that was made before it to another page. What is promised is only that
    an fsync of the file, or a sync, saves all stores that were made before.

    Calls that begin with "quarrel" are on files that all threads delete, rename and cut under
    each other's hands. What becomes of those is not looked at, only that the disk is in order.

    times[i] has [begun, returned] for each call of thread i. Marks are tuples: how many calls of
    each thread have returned, and whether everything was synced after that.
    """

    def __init__(self, ops, starts, times, pages):
        self.histories = [History(mine, start=start) for mine, start in zip(ops, starts)]
        self.pages = [self._contents(mine, page) for mine, page in zip(ops, pages)]
        self.begun = [[t[0] for t in mine] for mine in times]
        self.ended = [[t[1] for t in mine] for mine in times]
        # An fsync of a file waits for what others have done to it, too.
        shared = [[k for k, op in enumerate(mine, 1) if op[:2] == ("write", "/~")] for mine in ops]
        self.covers = []                # (thread, its call number, what each thread must have by then)
        self.saves = []                 # the same for the mapped pages
        for i, mine in enumerate(ops):
            for k, op in enumerate(mine, 1):
                if k > len(self.begun[i]) or op not in (("fsync", "/~"), ("fsync", "/="), ("sync",)):
                    continue
                past = [bisect_left(ended, self.begun[i][k - 1]) for ended in self.ended]
                if op == ("fsync", "/~"):
                    self.covers.append((i, k, [max((s for s in mine if s <= p), default=0)
                                               for mine, p in zip(shared, past)]))
                else:
                    self.saves.append((i, k, past))

    @staticmethod
    def _contents(ops, page):
        """{what is in the page: the last number of calls after which that is so}"""
        out = {page: 0}
        for k, op in enumerate(ops, 1):
            page = Crowd.changed(page, op)
            out[page] = k
        return out

    @staticmethod
    def changed(page, op):
        """The thread's page after a call. It is shorter than others if the file ends there."""
        if op[1:2] != ("/=",) or op[0] not in ("store", "write", "truncate"):
            return page
        if op[0] == "truncate":
            return page[:op[2]].ljust(op[2], b"\0")
        offset, data = op[2:]
        if op[0] == "store" and offset >= len(page):
            return page                 # beyond the end of the file nothing counts
        return page[:offset].ljust(offset, b"\0") + data + page[offset + len(data):]

    @staticmethod
    def real(number, op):
        """The call with the names that the files have on the disk."""
        if len(op) == 1 or op[0] == "quarrel":
            return op
        if op[1] == "/~":
            return (op[0], "/common", *((SHARE * number + op[2], op[3]) if op[0] == "write" else ()))
        if op[1] == "/=":
            at = op[2:] and (PAGE * number + op[2], *op[3:])
            return (op[0], "/mapped", *(op[2:] if op[0] in ("map", "unmap") else at))

        def named(path):
            return path if path == "/" else "/t%d-%s" % (number, path[1:])
        rest = (named(op[2]), *op[3:]) if op[0] in ("rename", "link") else op[2:]
        return (op[0], named(op[1]), *rest)

    @staticmethod
    def shares(tree, threads):
        """What each thread should know again of the files."""
        out = []
        for i in range(threads):
            prefix, common = "/t%d-" % i, tree["/common"][2]

            def short(path):
                return "/" + path[len(prefix):]
            mine = {short(p): node if node[0] == "d" else (*node[:-1], short(node[-1]))
                    for p, node in tree.items() if p.startswith(prefix)}
            mine["/"], mine["/~"] = tree["/"], ("f", 0o644, common[SHARE * i:SHARE * (i + 1)], "/~")
            out.append(mine)
        return out

    def classify(self, vol):
        """For each thread the numbers k for which its files are as after its k-th call, and the
        last such number for its page. k + 0.5 is a part of the write that comes next."""
        tree = observe(vol)
        threads = len(self.histories)
        strange = [p for p in tree if p not in ("/", "/common", "/mapped") and not p.startswith(("/t", "/q"))]
        if strange or "/common" not in tree or len(tree["/common"][2]) != SHARE * threads:
            return "strange files: %s" % (strange[:3] or "/common")
        pages = [contents.get(tree["/mapped"][2][PAGE * i:][:PAGE]) for i, contents in enumerate(self.pages)]
        found = []
        for history, mine in zip(self.histories, self.shares(tree, len(self.histories))):
            exact = history._index.get(frozenset(mine.items()))
            found.append(exact or [w[0] + 0.5 for w in history._writes if history._partly(mine, *w)])
        return found, pages

    def accept(self, found, mark):
        if isinstance(found, str):
            return found
        found, pages = found
        done = mark or (0,) * len(self.histories) + (False,)
        for i, page in enumerate(pages):
            if page is None:
                return "the mapped page of thread %d has contents that it never had" % i
            for j, k, past in self.saves:
                if done[j] >= k and page < past[i]:
                    return "lost: call %d of thread %d has saved what thread %d stored up to its call %d, " \
                        "and the page is as after call %d" % (k, j, i, past[i], page)
            if done[-1] and page < len(self.histories[i].ops):
                return "lost: the last sync has not saved what thread %d stored after its call %d" % (i, page)
        for i, places in enumerate(found):
            if not places:
                return "the files of thread %d are not in any state its calls went through" % i
        need = [(len(h.ops) if done[-1] else h.floor(done[i]), "its own calls that have returned")
                for i, h in enumerate(self.histories)]
        for i, k, covered in self.covers:
            if done[i] >= k:
                need = [max(n, (c, "call %d of thread %d, an fsync of the common file" % (k, i)))
                        for n, c in zip(need, covered)]
        # The earliest places that fit all needs. A later place of one thread can need more of another.
        places = [None] * len(found)
        while True:
            for i, (least, why) in enumerate(need):
                places[i] = min((k for k in found[i] if k >= least), default=None)
                if places[i] is None:
                    return "lost: thread %d must have its call %d (%s), because of %s, and is as after call %s" % (
                        i, least, " ".join(map(str, self.histories[i].ops[least - 1][:2])), why, max(found[i]))
            before = list(need)
            for j, k in enumerate(places):
                if k:
                    call = int(k + 0.5)
                    for i, ended in enumerate(self.ended):
                        least = bisect_left(ended, self.begun[j][call - 1]) if i != j else 0
                        if least > need[i][0]:
                            need[i] = least, "call %d of thread %d, which began later and is there" % (call, j)
            if need == before:
                return None

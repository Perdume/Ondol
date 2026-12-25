#!/usr/bin/env python3
"""Every interleaving of the page index protocol of docs/PAGECACHE.md, section 3, in the small.

One page of one file. The file system crate owns the page (`home`), the inode keeps a second
reference to the same frame (`index`), and two address spaces may map it (`pte`). Tasks on
different CPUs cut the file and write it again, fault, read, unmap and reclaim memory. A step is
what happens under one lock. In every state reached, whatever the index or a page table refers to
must be the frame the file system would give out now, unless a cut is still under way.

    python3 model.py            the protocol holds, and every sabotaged variant is caught
"""
import sys
from collections import namedtuple

# home: frame in the crate's cache or 0, block: does the file have the page, gen: content on disk,
# size: what the inode says (0 or 1), maps: counted writable mappings of the block.
S = namedtuple("S", "home block size maps index epoch ptes wlock cutting next tasks")
SPACES = 2
END = 99


def refs(s, f):
    held = sum(1 for t in s.tasks for x in t[2:] if x == ("f", f))
    return (s.home == f) + (s.index == f) + sum(p == f for p in s.ptes) + held


def go(s, i, pc, *locs, **kw):
    t = list(s.tasks)
    t[i] = (t[i][0], pc) + locs
    return s._replace(tasks=tuple(t), **kw)


def crate_page(s):
    """What `page` does under the crate's lock: the cached frame, or a new one read from disk."""
    if not s.block:
        return s, 0
    if s.home:
        return s, s.home
    return s._replace(home=s.next, next=s.next + 1), s.next


def put_pte(s, sp, f):
    p = list(s.ptes)
    p[sp] = f
    return tuple(p)


def step(s, i, bug):
    """All states that task `i` can bring about next."""
    kind, pc, *loc = s.tasks[i]
    out = []
    if kind == "cut":  # truncate(0), then write the page again
        if pc == 0 and not s.wlock:
            out.append(go(s, i, 1, wlock=True, cutting=True, size=0))
        elif pc == 1:
            out.append(go(s, i, 2, home=0, block=False, maps=0))
        elif pc == 2:
            epoch = s.epoch if bug == "no epoch step" else s.epoch + 1
            out.append(go(s, i, 3, index=0, epoch=epoch))
        elif 3 <= pc < 3 + SPACES:
            sp = pc - 3
            out.append(go(s, i, pc + 1, ptes=put_pte(s, sp, 0), cutting=pc + 1 < 3 + SPACES))
        elif pc == 3 + SPACES:
            out.append(go(s, i, pc + 1, block=True, home=s.next, next=s.next + 1))
        elif pc == 4 + SPACES:
            out.append(go(s, i, END, size=1, wlock=False))
    elif kind.startswith("fault") or kind == "read":
        sp = int(kind[-1]) if kind != "read" else None
        direct = kind.startswith("faultw")
        if pc == 0:
            out.append(go(s, i, 1, s.epoch))
        elif pc == 1:  # Inode::page: the size, then the index
            e = loc[0]
            if not s.size:
                out.append(go(s, i, END))
            elif direct:
                out.append(go(s, i, 2, e))
            elif s.index:
                out.append(go(s, i, 4, e, ("f", s.index)))
            else:
                out.append(go(s, i, 2, e))
        elif pc == 2:  # the crate
            e = loc[0]
            t, f = crate_page(s)
            if not f:
                out.append(go(t, i, END))
            elif direct:
                out.append(go(t, i, 4, e, ("f", f), maps=t.maps + 1))
            else:
                out.append(go(t, i, 3, e, ("f", f)))
        elif pc == 3:  # remember it in the index
            e, f = loc
            ok = s.epoch == e or bug == "index filled blindly"
            out.append(go(s, i, 4, e, f, index=f[1] if ok and not s.index else s.index))
        elif pc == 4:  # settle, under the lock of the space
            e, f = loc
            if sp is None:
                out.append(go(s, i, END))
            elif s.epoch != e and bug != "mapped blindly":
                out.append(go(s, i, 5 if direct else 0, *((f,) if direct else ())))
            elif s.ptes[sp]:
                out.append(go(s, i, 6 if direct else END, *((f,) if direct else ())))
            else:
                out.append(go(s, i, END, ptes=put_pte(s, sp, f[1])))
        elif pc in (5, 6):  # unmap_shared: only the block's present frame counts
            f = loc[0][1]
            same = s.home == f and s.maps > 0
            out.append(go(s, i, 0 if pc == 5 else END, maps=s.maps - same))
    elif kind.startswith("unmap"):
        sp = int(kind[-1])
        if pc == 0:
            f = s.ptes[sp]
            out.append(go(s, i, 1 if f else END, *((("f", f),) if f else ()), ptes=put_pte(s, sp, 0)))
        elif pc == 1:
            f = loc[0][1]
            out.append(go(s, i, END, maps=s.maps - (s.home == f and s.maps > 0)))
    elif kind == "reclaim":
        if pc == 0:
            out.append(go(s, i, 1, index=0))
        elif pc == 1:
            free = refs(s, s.home) == 1 and not s.maps or bug == "evicts what is in use"
            out.append(go(s, i, END, home=0 if s.home and free else s.home))
    return out


def wrong(s, writable):
    if s.cutting:
        return None
    good = (0, s.home) if s.home else (0,)
    if s.index not in good:
        return "the index holds a frame that is not the file's"
    if any(p not in good for p in s.ptes):
        return "a page table holds a frame that is not the file's"
    if all(t[1] == END for t in s.tasks) and writable and s.maps != sum(map(bool, s.ptes)):
        return "mappings counted wrongly"
    return None


def explore(tasks, bug=None):
    start = S(1, True, 1, 0, 1, 0, (0,) * SPACES, False, False, 2, tuple((k, 0) for k in tasks))
    writable = not any(k.startswith("faultr") for k in tasks)
    seen, todo = {start: None}, [start]
    while todo:
        s = todo.pop()
        moves = [n for i in range(len(tasks)) for n in step(s, i, bug)]
        bad = wrong(s, writable)
        if not moves and any(t[1] != END for t in s.tasks):
            bad = "stuck"
        if bad:
            path = []
            while s:
                path.append(s)
                s = seen[s]
            return len(seen), bad, path[::-1]
        for n in moves:
            # Epochs and frame numbers grow, but no task runs forever: retries need a cut.
            if n not in seen:
                seen[n] = s
                todo.append(n)
    return len(seen), None, None


SCENES = [
    ("cut", "faultr0", "faultr1", "reclaim"),
    ("cut", "faultr0", "read", "reclaim"),
    ("cut", "faultw0", "faultw1", "reclaim"),
    ("cut", "faultw0", "unmap0", "reclaim"),
    ("cut", "cut", "faultw0", "faultw1"),
    ("cut", "cut", "faultr0", "read"),
    ("faultw0", "faultw1", "unmap0", "unmap1", "reclaim"),
]
BUGS = ["no epoch step", "index filled blindly", "mapped blindly", "evicts what is in use"]


def main():
    ok = True
    for tasks in SCENES:
        n, bad, path = explore(tasks)
        print(f"{'ok  ' if not bad else 'FAIL'} {n:8} states  {' '.join(tasks)}" + (f": {bad}" if bad else ""))
        for s in path or ():
            print("     ", s)
        ok &= not bad
    for bug in BUGS:
        caught = next((t for t in SCENES if explore(t, bug)[1]), None)
        print(f"{'ok  ' if caught else 'FAIL'} sabotage '{bug}' " + (f"caught by {' '.join(caught)}" if caught else "not noticed"))
        ok &= bool(caught)
    sys.exit(not ok)


if __name__ == "__main__":
    main()

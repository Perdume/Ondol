#!/usr/bin/env python3
"""Every interleaving of the disk driver's protocol (docs/FS.md section 6), on a small scale.

Several tasks hand requests to one queue with few slots. Whoever holds the queue's lock takes
finished requests out, for everybody. A device takes requests, finishes them in any order,
raises its interrupt, and may stop answering. The interrupt handler runs on yet another core.
There is no timer here: the driver looks at the queue every second anyway, but a wake-up that is
lost must show as a task that sleeps forever, not as a slow disk.

What must hold in every reachable state:
  * nobody sleeps forever,
  * nobody touches a caller's variables, and the device no caller's memory, once it has returned,
  * a call succeeds exactly if all its requests did,
  * after a flush returns, the writes its caller had finished before are on the disk.

    python3 tests/disk/protocol.py          the protocol as it is, all scenes
    python3 tests/disk/protocol.py --bugs   every mistake in BUGS must be noticed
"""
import argparse
import sys
import time
from collections import deque, namedtuple
from concurrent.futures import ProcessPoolExecutor

# Each mistake, the scene that shows it, and what goes wrong.
BUGS = {
    "checks before joining the line": (0, "a completion between the look and the sleep is lost"),
    "handler wakes only for what it took out itself": (1, "somebody else took it out and told nobody"),
    "wakes through the caller's variable": (0, "the caller has returned and its stack is gone"),
    "counts down before noting the failure": (0, "the same, and a failed call could succeed"),
    "looks at the notify flag before publishing": (0, "the device goes to sleep with a request waiting"),
    "flush goes out along with the writes": (0, "it does not cover them"),
    "gives up without resetting the device": (7, "the device writes into memory that was given back"),
    "handler does not take the lock": (0, "two take out the same request"),
}

# A request is (task, call, number within the call, kind).
Task = namedtuple("Task", "pc call todo left failed inside line woken mine")
World = namedtuple("World", "tasks lock hand free avail working used isr mute bell raising device handler took dead kept safe")
# hand: what the lock's holder is doing with a used entry; took: whether the handler took any out.
# mute: the device asks not to be notified; raising: finished, but the interrupt is not up yet.
# kept: writes in the device's cache; safe: writes on the disk.


class Broken(Exception):
    pass


class Scene:
    def __init__(self, name, calls, slots, fails=(), hangs=False, bug=""):
        self.name, self.calls, self.slots, self.fails, self.hangs, self.bug = name, calls, slots, fails, hangs, bug
        self.flushes = any("F" in c for t in calls for c in t)

    def requests(self, t, c):
        return tuple((t, c, k, kind) for k, kind in enumerate(self.calls[t][c]))

    def first(self):
        tasks = tuple(Task("start", 0, (), 0, False, False, False, False, False) for _ in self.calls)
        return World(tasks, None, None, self.slots, (), frozenset(), (), False, False, False, False, "idle", "idle", False,
                     False, frozenset(), frozenset())

    # ---------------------------------------------------------------- helpers

    @staticmethod
    def task(w, t, **new):
        return w._replace(tasks=w.tasks[:t] + (w.tasks[t]._replace(**new),) + w.tasks[t + 1:])

    @staticmethod
    def owner(w, r, what):
        """The variables of the call that made a request."""
        o = w.tasks[r[0]]
        if not o.inside or o.call != r[1]:
            raise Broken(f"{what} of a call that has returned: {r}")
        return o

    @staticmethod
    def wake_all(w):
        return w._replace(tasks=tuple(t._replace(woken=True) if t.line else t for t in w.tasks))

    # ---------------------------------------------------------------- taking finished requests out

    def reap(self, w, me, then):
        """One step of the loop over the used ring. `then(world)` when it is empty."""
        if w.hand is None:
            if not w.used:
                return then(w)
            return w._replace(hand=("got", w.used[0]))
        step, r = w.hand
        o = self.owner(w, r, "a completion touches the variables")
        failed = r[:3] in self.fails
        first, second = ("note", "count") if self.bug != "counts down before noting the failure" else ("count", "note")
        if step == "got":
            # A second one that takes out the same request finds it gone.
            if not w.used or w.used[0] != r:
                raise Broken(f"taken out twice: {r}")
            w = w._replace(used=w.used[1:])
            return w._replace(hand=(first, r))
        if step == "note":
            w = self.task(w, r[0], failed=o.failed or failed)
        if step == "count":
            w = self.task(w, r[0], left=o.left - 1)
            if self.bug.startswith("handler wakes only") and me == "handler":
                w = w._replace(took=True)
            w = w._replace(free=w.free + 1)
            if self.bug.startswith("wakes through") and r[0] != me:
                return w._replace(hand=("tell", r))
        if step == "tell":
            return self.task(w, r[0], woken=True)._replace(hand=None)
        return w._replace(hand=(second, r) if step == first else None)

    # ---------------------------------------------------------------- a task

    def step_task(self, w, i):
        t = w.tasks[i]
        early = self.bug == "checks before joining the line"
        if t.pc == "start":
            if t.call == len(self.calls[i]):
                return []
            todo = self.requests(i, t.call)
            return [self.task(w, i, pc="lock", todo=todo, left=0, failed=False, inside=True)]
        if t.pc == "line":
            return [self.task(w, i, pc="sleep" if early else "lock", line=True, woken=False)]
        if t.pc == "lock":
            return [self.task(w, i, pc="reap")._replace(lock=i)] if w.lock is None else []
        if t.pc == "reap":
            return [self.reap(w, i, lambda w: self.task(w, i, pc="push"))]
        if t.pc == "push":
            if w.dead and t.todo:
                return [self.task(w, i, pc="unlock", todo=(), failed=True)]
            n = min(w.free, len(t.todo))
            if n == 0:
                return [self.task(w, i, pc="unlock")]
            if self.bug.startswith("looks at the notify flag") and not t.mine:
                # `mine` remembers what the flag said, plus one.
                return [self.task(w, i, mine=1 + (not w.mute))]
            w = w._replace(free=w.free - n, avail=w.avail + tuple(r + (w.kept,) for r in t.todo[:n]))
            w = self.task(w, i, todo=t.todo[n:], left=t.left + n)
            if t.mine:
                return [self.task(w, i, pc="unlock", mine=t.mine == 2)]
            return [self.task(w, i, pc="flag")]
        if t.pc == "flag":
            return [self.task(w, i, pc="unlock", mine=not w.mute)]
        if t.pc == "unlock":
            return [self.task(w, i, pc="after")._replace(lock=None)] if w.lock == i else []
        if t.pc == "after":
            # Ring the bell and wake the others, outside the lock.
            if t.mine:
                return [self.task(w, i, mine=False)._replace(bell=True)]
            return [self.task(w, i, pc="look")]
        if t.pc == "look":
            if t.left == 0 and not t.todo:
                return [self.finish(w, i)]
            if early:
                return [self.task(w, i, pc="line")]
            return [self.task(w, i, pc="sleep" if t.line else "line")]
        if t.pc == "sleep":
            if t.woken:
                return [self.task(w, i, pc="lock" if early else "line", line=False, woken=False)]
            if w.device in ("hung", "off"):
                return [self.task(w, i, pc="give up", line=False)]
            return []
        if t.pc == "give up":
            if w.lock is not None:
                return []
            if self.bug == "gives up without resetting the device":
                return [self.finish(self.task(w, i, failed=True, todo=()), i)]
            return [self.task(w, i, pc="empty")._replace(lock=i)]
        if t.pc == "empty":
            return [self.reap(w, i, lambda w: self.task(w, i, pc="reset"))]
        if t.pc == "reset":
            w = w._replace(device="off", isr=False, raising=False)
            for r in sorted(w.working) + [a[:4] for a in w.avail]:
                o = self.owner(w, r, "a reset touches the variables")
                w = self.task(w, r[0], left=o.left - 1, failed=True)._replace(free=w.free + 1)
            w = w._replace(working=frozenset(), avail=(), dead=True, lock=None)
            return [self.task(self.wake_all(w), i, pc="lock")]
        raise AssertionError(t.pc)

    def finish(self, w, i):
        t = w.tasks[i]
        mine = self.requests(i, t.call)
        good = not any(r[:3] in self.fails for r in mine)
        if not t.failed and not good:
            raise Broken("a call succeeds although one of its requests failed")
        if t.failed and good and w.device not in ("hung", "off"):
            raise Broken("a call fails although all its requests succeeded")
        if not t.failed and mine[-1][3] == "F":
            before = [r for c in range(t.call + 1) for r in self.requests(i, c) if r[3] == "W" and r[:3] not in self.fails]
            if not w.safe.issuperset(before):
                raise Broken("a flush returned, but a write before it is not on the disk")
        return self.task(w, i, pc="start", call=t.call + 1, todo=(), left=0, failed=False, inside=False, line=False, woken=False)

    # ---------------------------------------------------------------- the device

    def step_device(self, w):
        out = []
        if w.device in ("hung", "off"):
            return out
        if w.device == "idle" and w.bell:
            out.append(w._replace(device="take", mute=True, bell=False))
        if w.device == "take":
            if w.avail:
                r = w.avail[0]
                out.append(w._replace(avail=w.avail[1:], working=w.working | {r[:4] + ((r[4],) if r[3] == "F" else ())}))
            else:
                out.append(w._replace(device="unmute", mute=False))
        if w.device == "unmute":
            out.append(w._replace(device="take", mute=True) if w.avail else w._replace(device="idle"))
        if w.raising:
            out.append(w._replace(raising=False, isr=True))
        for r in w.working:
            self.owner(w, r, "the device writes into the memory")
            done = w._replace(working=w.working - {r}, used=w.used + (r[:4],), raising=True)
            if r[:3] not in self.fails:
                if r[3] == "W" and self.flushes:
                    done = done._replace(kept=w.kept | {r})
                if r[3] == "F":
                    done = done._replace(safe=w.safe | r[4])
            out.append(done)
        if self.hangs and (w.working or w.avail):
            # It may still finish what it was doing long after we lost patience.
            out.append(w._replace(device="hung"))
        return out

    # ---------------------------------------------------------------- the interrupt handler

    def step_handler(self, w):
        free = self.bug == "handler does not take the lock"
        if w.handler == "idle":
            return [w._replace(handler="lock", isr=False)] if w.isr else []
        if w.handler == "lock":
            if free:
                return [w._replace(handler="peek")]
            return [w._replace(handler="reap", lock="handler")] if w.lock is None else []
        if w.handler == "peek":
            return [w._replace(handler=("got", w.used[0]) if w.used else "wake")]
        if w.handler == "reap":
            return [self.reap(w, "handler", lambda w: w._replace(handler="wake", lock=None))]
        if w.handler == "wake":
            if self.bug.startswith("handler wakes only") and not w.took:
                return [w._replace(handler="idle")]
            return [self.wake_all(w)._replace(handler="idle", took=False)]
        # Without the lock: the entry was read, now it is taken out.
        r = w.handler[1]
        if not w.used or w.used[0] != r:
            raise Broken(f"taken out twice: {r}")
        o = self.owner(w, r, "a completion touches the variables")
        w = self.task(w, r[0], left=o.left - 1, failed=o.failed or r[:3] in self.fails)
        return [w._replace(used=w.used[1:], free=w.free + 1, handler="peek")]

    # ---------------------------------------------------------------- all of it

    def quiet(self, w):
        """A step that no other process can notice or get in the way of. Taking it at once
        instead of in every order leaves all outcomes reachable and most states out."""
        taking = w.hand and w.hand[0] in ("got", "note") and w.lock is not None
        if taking and self.bug not in ("handler does not take the lock", "counts down before noting the failure"):
            if w.lock == "handler":
                return self.step_handler(w)
            return self.step_task(w, w.lock)
        for i, t in enumerate(w.tasks):
            if (
                t.pc in ("start", "unlock")
                or t.pc == "after" and not t.mine
                or t.pc == "look" and t.left == 0 and not t.todo
                or t.pc == "push" and not (t.todo and w.free)
                or t.pc == "sleep" and t.woken
            ):
                n = self.step_task(w, i)
                if n:
                    return n
        if w.device == "take" and w.avail and not self.hangs:
            r = w.avail[0]
            return [w._replace(avail=w.avail[1:], working=w.working | {r[:4] + ((r[4],) if r[3] == "F" else ())})]
        return None

    def explore(self):
        """Visits every state. Returns how many there are and how it breaks, if it does."""
        start = self.first()
        seen, queue = {start: None}, deque([start])

        def path(w):
            steps = 0
            while w is not None:
                w, steps = seen[w], steps + 1
            return steps

        while queue:
            w = queue.popleft()
            try:
                nexts = self.quiet(w)
                if nexts is None:
                    nexts = [n for i in range(len(w.tasks)) for n in self.step_task(w, i)]
                    nexts += self.step_handler(w) + self.step_device(w)
            except Broken as e:
                return len(seen), f"{e} (after {path(w)} steps)"
            for n in nexts:
                if n not in seen:
                    seen[n] = w
                    queue.append(n)
            if not nexts and any(t.pc != "start" for t in w.tasks):
                return len(seen), f"sleeps forever (after {path(w)} steps)"
        return len(seen), None


def scenes(bug=""):
    together = bug == "flush goes out along with the writes"
    commit = ["WWF"] if together else ["WW", "F"]
    return [
        Scene("one task writes and flushes", [commit], 2, bug=bug),
        Scene("two tasks, one slot", [["W", "W"], ["R"]], 1, bug=bug),
        Scene("two tasks, two slots", [["WW"], ["R", "R"]], 2, bug=bug),
        Scene("a commit next to a read", [commit, ["R"]], 2, bug=bug),
        Scene("two commits", [["WF"] if together else ["W", "F"]] * 2, 2, bug=bug),
        Scene("three tasks, one slot", [["R"]] * 3, 1, bug=bug),
        Scene("one request fails", [["WW"], ["R"]], 2, fails=((0, 0, 0),), bug=bug),
        Scene("the device stops answering", [["WW"], ["R"]], 2, hangs=True, bug=bug),
    ]


def run(args):
    bug, i = args
    s = scenes(bug)[i]
    start = time.time()
    states, wrong = s.explore()
    return bug, s.name, states, wrong, time.time() - start


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bugs", action="store_true", help="plant each mistake and see that it is noticed")
    args = ap.parse_args()
    jobs = [(b, i) for b, (i, _) in BUGS.items()] if args.bugs else [("", i) for i in range(len(scenes()))]
    ok = True
    with ProcessPoolExecutor() as pool:
        for bug, name, states, wrong, took in pool.map(run, jobs):
            fine = (wrong is not None) == args.bugs
            ok &= fine
            print(f"{'ok' if fine else 'WRONG':6}{bug + ': ' if bug else ''}{name}: {states} states, {took:.1f} s: {wrong or 'nothing wrong'}", flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

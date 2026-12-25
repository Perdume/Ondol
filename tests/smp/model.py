#!/usr/bin/env python3
"""Checks the TLB shootdown protocol of docs/SMP_PROC.md, section 1, in every possible order.

    python3 model.py            the protocol must hold, and every weakened version must break
    python3 model.py -v         also print the way into each failure

Three cores with x86 store buffers run small programs. The searcher visits every state they can
reach together. The processor may fill a TLB entry at any moment while the address space is
loaded, and may walk the page tables ahead of time, as real ones do. What must never happen:

  * a core reads or writes through a translation whose frame has been given away,
  * the hardware walks a page table that has been given away (it would even write to it),
  * a state from which the machine cannot finish (a deadlock, or cores that spin for ever).
"""
import sys
from collections import deque
from multiprocessing import Pool

CORES = 3
# Shared variables, by index.
CPUS, LOCK = 0, 1
# The entries for two pages, and the one a level higher that leads to a table.
PTE = (2, 3, 4)
TABLE = 2
WAIT = tuple(range(5, 5 + CORES))               # requests, one bit per sender
_n = 5 + CORES


def _slots():
    global _n
    t = [[_n + r * CORES + s for s in range(CORES)] for r in range(CORES)]
    _n += CORES * CORES
    return t


PAGE, ASKED, DONE = _slots(), _slots(), _slots()


def service(me, bugs):
    """tlb::service(), as a subroutine."""
    code = [("rmw", WAIT[me], lambda v: 0, "w")]
    for s in range(CORES):
        if s == me:
            continue
        body = [("ld", "p", PAGE[me][s]), ("ld", "a", ASKED[me][s])]
        ack, flush = ("streg", DONE[me][s], "a"), ("invlpg", "p")
        body += [ack, flush] if "ack before flush" in bugs else [flush, ack]
        code += [("unless", lambda r, s=s: r["w"] >> s & 1, len(body) + 1)] + body
    return code + [("ret",)]


def shoot(me, page, bugs):
    code = [] if "no fence" in bugs else [("fence",)]
    code += [("ld", "t", CPUS), ("setp", page), ("invlpg", "q")]
    for c in range(CORES):
        if c == me:
            continue
        body = [("st", PAGE[c][me], page), ("st", ASKED[c][me], 1),
                ("rmw", WAIT[c], lambda v: v | 1 << me, None), ("ipi", c)]
        if "no request bit" in bugs:
            del body[2]
        code += [("unless", lambda r, c=c: r["t"] >> c & 1, len(body) + 1)] + body
    for c in range(CORES):
        if c != me:
            code += [("unless", lambda r, c=c: r["t"] >> c & 1, 2),
                     ("await", DONE[c][me], 1, "deaf while waiting" not in bugs)]
    return code


def unmap(me, page, bugs, lock=False):
    """Take a page or a table away: entry, shootdown, then the frame goes back."""
    code = [("lock", "deaf in spinlock" not in bugs)] if lock else []
    code += [("st", PTE[page], 0)]
    if "free before acks" in bugs:
        code += [("gone", page)] + shoot(me, page, bugs)
    else:
        code += shoot(me, page, bugs) + [("gone", page)]
    return code + ([("unlock",)] if lock else [])


def visit(me, bugs, pages):
    """Another task's core: loads the address space, runs user code, leaves again."""
    on = [("rmw", CPUS, lambda v: v | 1 << me, None), ("cr3", 1)]
    off = [("cr3", 0), ("rmw", CPUS, lambda v: v & ~(1 << me), None)]
    if "bit after cr3" in bugs:
        on.reverse()
    if "bit cleared first" in bugs:
        off.reverse()
    return on + [("use", p) for p in pages] + off


def user(pages):
    return [("use", p) for p in pages]


# name: (programs, cores that start with the address space loaded)
def scenarios(b):
    return {
        "unmap, a busy core, a core that comes and goes": ([unmap(0, 0, b), user([0]), visit(2, b, [0])], 0b011),
        "drop a page table, a core that comes and goes": ([unmap(0, TABLE, b), user([0]), visit(2, b, [0])], 0b011),
        "two that unmap under one lock, a busy core": ([unmap(0, 0, b, True), unmap(1, 1, b, True), user([0, 1])], 0b111),
        "two that shoot at each other": ([unmap(0, 0, b), user([1]) + unmap(1, 1, b), user([0])], 0b111),
        "three that shoot at each other's pages": ([unmap(0, 0, b), unmap(1, 1, b), visit(2, b, [0, 1])], 0b011),
    }


BUGS = ["no fence", "no request bit", "ack before flush", "free before acks", "bit after cr3",
        "bit cleared first", "deaf while waiting", "deaf in spinlock"]

REGS = {"w": 0, "p": 1, "a": 2, "t": 3, "q": 4}


class Regs:
    __slots__ = ("r",)

    def __init__(self, r):
        self.r = r

    def __getitem__(self, k):
        return self.r[REGS[k]]


class Broken(Exception):
    pass


# A core: (pc, return pc or -1, registers, store buffer, TLB bits, space loaded, interrupt pending)
def successors(state, progs):
    mem, cores, gone = state
    out = []

    def emit(i, core, mem=mem, gone=gone, other=None):
        cs = list(cores)
        cs[i] = core
        if other is not None:
            o = cs[other]
            cs[other] = o[:6] + (True,)
        out.append((mem, tuple(cs), gone))

    for i, (pc, back, regs, buf, tlb, loaded, irq) in enumerate(cores):
        prog, serve_at = progs[i]

        def load(v):
            for a, x in reversed(buf):
                if a == v:
                    return x
            return mem[v]

        def write(v, x):
            m = list(mem)
            m[v] = x
            return tuple(m)

        # The oldest store reaches memory.
        if buf:
            emit(i, (pc, back, regs, buf[1:], tlb, loaded, irq), write(*buf[0]))
        # The processor fills its TLB whenever it likes. The walk reads memory.
        if loaded:
            if tlb >> TABLE & 1 and gone >> TABLE & 1:
                raise Broken("core %d walks a page table after it was taken away" % i)
            for p, entry in enumerate(PTE):
                if not tlb >> p & 1 and mem[entry]:
                    emit(i, (pc, back, regs, buf, tlb | 1 << p, loaded, irq))

        def go(npc=pc + 1, nback=back, nregs=regs, nbuf=buf, ntlb=tlb, nloaded=loaded, nirq=irq, **kw):
            # Steps that only touch registers need no turn of their own.
            while True:
                op = prog[npc]
                if op[0] == "unless":
                    npc += 1 if op[1](Regs(nregs)) else op[2]
                elif op[0] == "setp":
                    nregs, npc = nregs[:REGS["q"]] + (op[1],) + nregs[REGS["q"] + 1:], npc + 1
                elif op[0] == "ret":
                    npc, nback = nback, -1
                else:
                    break
            emit(i, (npc, nback, nregs, nbuf, ntlb, nloaded, nirq), **kw)

        def setreg(k, v):
            r = list(regs)
            r[REGS[k]] = v
            return tuple(r)

        op = prog[pc]
        k = op[0]
        interruptible = back < 0 and k in ("use", "end")
        if irq and interruptible:
            go(serve_at, pc, nirq=False)
        if k == "end":
            continue
        if k == "use":
            p = op[1]
            if tlb >> p & 1:
                if gone >> p & 1:
                    raise Broken("core %d uses page %d after it was taken away" % (i, p))
                go()
            elif not mem[PTE[p]]:
                go()  # a page fault: fine
        elif k == "st":
            go(nbuf=buf + ((op[1], op[2]),))
        elif k == "streg":
            go(nbuf=buf + ((op[1], regs[REGS[op[2]]]),))
        elif k == "ld":
            go(nregs=setreg(op[1], load(op[2])))
        elif k == "invlpg":
            p = regs[REGS[op[1]]]
            go(ntlb=0 if p == TABLE else tlb & ~(1 << p))
        elif k == "gone":
            go(gone=gone | 1 << op[1])
        elif k == "ipi":
            go(other=op[1])
        elif k == "await":
            if load(op[1]) == op[2]:
                go()
            elif op[3]:
                go(serve_at, pc)
        elif buf:
            pass  # what follows waits until the buffer is empty
        elif k == "fence":
            go()
        elif k == "rmw":
            go(mem=write(op[1], op[2](mem[op[1]])), nregs=setreg(op[3], mem[op[1]]) if op[3] else regs)
        elif k == "cr3":
            go(ntlb=0, nloaded=bool(op[1]))
        elif k == "lock":
            if not mem[LOCK]:
                go(mem=write(LOCK, 1))
            elif op[1]:
                go(serve_at, pc)
        elif k == "unlock":
            go(mem=write(LOCK, 0))
        else:
            raise AssertionError(k)
    return out


def check(programs, loaded, bugs):
    """None if all is well, or (what went wrong, states on the way there). And the state count."""
    progs = []
    for i, p in enumerate(programs):
        code = list(p) + [("end",)]
        progs.append((code + service(i, bugs), len(code)))
    mem = [0] * _n
    mem[CPUS] = loaded
    for op in sum(map(list, programs), []):
        if op[0] in ("use", "gone"):
            mem[PTE[op[1]]] = 1
    start = (tuple(mem), tuple((0, -1, (0,) * len(REGS), (), 0, bool(loaded >> i & 1), False) for i in range(CORES)), 0)
    came, todo, order, preds = {start: None}, deque([start]), [], {}

    def way(s):
        w = []
        while s is not None:
            w.append(s)
            s = came[s]
        return w[::-1]

    good = []
    while todo:
        s = todo.popleft()
        order.append(s)
        try:
            nexts = successors(s, progs)
        except Broken as e:
            return (str(e), way(s)), len(came)
        for n in nexts:
            preds.setdefault(n, []).append(s)
            if n not in came:
                came[n] = s
                todo.append(n)
        if all(progs[i][0][c[0]][0] == "end" and not c[3] for i, c in enumerate(s[1])):
            good.append(s)
    # Every state must have a way to the end.
    fine, todo = set(good), deque(good)
    while todo:
        for p in preds.get(todo.popleft(), ()):
            if p not in fine:
                fine.add(p)
                todo.append(p)
    for s in order:
        if s not in fine:
            return ("no way to finish from here", way(s)), len(came)
    return None, len(came)


def trace(way, programs, bugs):
    out = []
    for a, b in zip(way, way[1:]):
        for i in range(CORES):
            if a[1][i] != b[1][i]:
                code = list(programs[i]) + [("end",)] + service(i, bugs)
                x, y = a[1][i], b[1][i]
                what = code[x[0]][0] if x[0] != y[0] else ("tlb fill" if x[4] != y[4] else "store lands")
                out.append("      core %d: %-12s pc %d -> %d  tlb %s" % (i, what, x[0], y[0], bin(y[4])))
                break
    return out


def job(j):
    """One scenario, or one weakened protocol in all scenarios until it breaks."""
    bug, name = j
    if bug is None:
        programs, loaded = scenarios(())[name]
        wrong, n = check(programs, loaded, ())
        return bug, name, n, wrong and wrong[0], wrong and trace(wrong[1], programs, ())
    for name, (programs, loaded) in scenarios((bug,)).items():
        wrong, n = check(programs, loaded, (bug,))
        if wrong:
            return bug, name, n, wrong[0], trace(wrong[1], programs, (bug,))
    return bug, None, n, None, None


def main():
    verbose, bad = "-v" in sys.argv, 0
    jobs = [(None, name) for name in reversed(scenarios(()))] + [(bug, None) for bug in BUGS]
    with Pool() as pool:
        for bug, name, n, wrong, how in pool.imap(job, jobs):
            if bug is None:
                bad += wrong is not None
                print("%-50s %8d states  %s" % (name, n, "BROKEN: " + wrong if wrong else "holds"), flush=True)
            elif wrong:
                print("with %-21s it breaks, as it should: %s (%s)" % ("'%s'" % bug, wrong, name), flush=True)
            else:
                bad += 1
                print("with '%s' nothing breaks: the model is too weak" % bug, flush=True)
            if wrong and (verbose or bug is None):
                print("\n".join(how))
    print("ok" if not bad else "FAIL")
    return bad != 0


if __name__ == "__main__":
    sys.exit(main())

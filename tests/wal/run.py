#!/usr/bin/env python3
"""SQLite in WAL mode with several processes at once: the workload of gate G7, for development.

    python3 tests/wal/run.py [--smp N] [--thread multi] [--writers 4] [--txns 60] [--image FILE] [--native]

Transfers between accounts keep the sum of all balances. Writers log every transfer in the same
transaction, so afterwards the balances can be computed again from the log and compared.
"""
import argparse
import os
import random
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tests", "abi"))
import target  # noqa: E402

ACCOUNTS, START = 64, 1000


def writer_sql(rng, who, txns):
    """What one writer process feeds to sqlite3, and the transfers in it."""
    out, moves = [".timeout 10000", ".bail on"], []
    for t in range(txns):
        a, b, c = rng.sample(range(ACCOUNTS), 3)
        x, y = rng.randint(1, 50), rng.randint(1, 50)
        moves.append((who, t, a, b, c, x, y))
        out.append(
            f"BEGIN IMMEDIATE;UPDATE acct SET bal=bal-{x + y} WHERE id={a};"
            f"UPDATE acct SET bal=bal+{x} WHERE id={b};UPDATE acct SET bal=bal+{y} WHERE id={c};"
            f"INSERT INTO moves VALUES({who},{t},{a},{b},{c},{x},{y});COMMIT;SELECT 'ok {who} {t}';")
    return "\n".join(out) + "\n", moves


def script(args, seed):
    """The guest's shell script, and the balances at the end."""
    rng = random.Random(seed)
    sh = ["cd /data; rm -f b.db* *.sql *.out"]
    sh.append(
        "sqlite3 b.db 'PRAGMA journal_mode=WAL; CREATE TABLE acct(id INTEGER PRIMARY KEY, bal INT NOT NULL);"
        "CREATE TABLE moves(w,t,a,b,c,x,y,PRIMARY KEY(w,t));"
        f"WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<{ACCOUNTS - 1}) INSERT INTO acct SELECT i,{START} FROM n;'")
    bal = [START] * ACCOUNTS
    for w in range(args.writers):
        sql, moves = writer_sql(rng, w, args.txns)
        sh.append(f"cat > w{w}.sql <<'E'\n{sql}E")
        for _, _, a, b, c, x, y in moves:
            bal[a] -= x + y
            bal[b] += x
            bal[c] += y
    read = f"BEGIN;SELECT 'sum '||sum(bal)||' '||count(*) FROM acct;SELECT 'again '||sum(bal) FROM acct;COMMIT;\n"
    sh.append(f"cat > r.sql <<'E'\n.timeout 10000\n{read * 40}E")
    sh.append("touch run")
    for w in range(args.writers):
        sh.append(f"sqlite3 b.db < w{w}.sql > w{w}.out 2>&1 & P$W=$!; W{w}=$!".replace("P$W=$!; ", ""))
    for r in range(args.readers):
        sh.append(f"(while [ -e run ]; do sqlite3 b.db < r.sql; done) > r{r}.out 2>&1 & R{r}=$!")
    sh.append("(n=0; while [ -e run ]; do n=$((n+1)); [ $((n%3)) = 0 ] && m=TRUNCATE || m=PASSIVE;"
              " sqlite3 -cmd '.timeout 10000' b.db \"PRAGMA wal_checkpoint($m);\"; usleep 100000; done) > c.out 2>&1 & C=$!")
    sh.append("ls -l b.db-wal b.db-shm")
    sh.append("wait " + " ".join(f"$W{w}" for w in range(args.writers)))
    sh.append("rm run; wait")
    return "\n".join(sh) + "\n", bal


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--smp", type=int, default=1)
    ap.add_argument("--thread", default="multi")
    ap.add_argument("--writers", type=int, default=4)
    ap.add_argument("--readers", type=int, default=2)
    ap.add_argument("--txns", type=int, default=60)
    ap.add_argument("--mem", default="256M")
    ap.add_argument("--seed", type=lambda s: int(s, 0), default=random.SystemRandom().getrandbits(32))
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--kernel", help="boot this kernel ELF instead of building one")
    ap.add_argument("--extra", default="", help="more QEMU options")
    ap.add_argument("--native", action="store_true", help="this machine's Linux, to check the test itself")
    args = ap.parse_args()

    work = tempfile.mkdtemp(prefix="wal-")
    files = {"/bin/" + n: os.path.join(ROOT, "targets", n) for n in ("busybox", "sqlite3")}
    plans = []
    for i in range(args.rounds):
        text, bal = script(args, args.seed + i)
        path = os.path.join(work, f"w{i}.sh")
        with open(path, "w") as f:
            f.write(text)
        files[f"/root/w{i}.sh"] = path
        plans.append(bal)
    if args.native:
        t = target.Native(files, work, 1)
    else:
        extra = f"-smp {args.smp} -accel tcg,thread={args.thread} -m {args.mem} {args.extra}"
        base = os.path.join(work, "base.img")
        cmd = [os.path.join(ROOT, "mkimage")] + (["--kernel", args.kernel] if args.kernel else [])
        subprocess.run(cmd + [base, "256"] + [f"{d}={s}" for d, s in files.items()], check=True, capture_output=True)
        t = target.Qemu(files, work, 1, None, base=base, extra=extra)
    t.start()
    failed = False
    for i, bal in enumerate(plans):
        seed = args.seed + i
        began = time.monotonic()
        out, code = t.run(f"/bin/busybox sh /root/w{i}.sh", 900)
        took = time.monotonic() - began
        problems = [] if code == 0 else [f"exit code {code}: {out[-600:]!r}"]

        def ask(cmd):
            return t.run(cmd, 300)[0].decode(errors="replace").replace("\r", "")

        ok = 0
        for w in range(args.writers):
            o = ask(f"cat /data/w{w}.out")
            n = len(re.findall(r"^ok ", o, re.M))
            ok += n
            if n != args.txns:
                problems.append(f"writer {w}: {n} of {args.txns}: {o[-300:]!r}")
        sums = 0
        for r in range(args.readers):
            o = ask(f"cat /data/r{r}.out")
            lines = o.split("\n")
            good = {f"sum {ACCOUNTS * START} {ACCOUNTS}", f"again {ACCOUNTS * START}", ""}
            sums += sum(x.startswith("sum ") for x in lines)
            bad = [x for x in lines if x not in good]
            if bad:
                problems.append(f"reader {r}: {bad[:5]}")
        ck = ask("cat /data/c.out")
        checkpoints = len(re.findall(r"^\d+\|\d+\|\d+$", ck, re.M))
        if re.search("rror|malformed", ck):
            problems.append(f"checkpoint: {ck[-300:]!r}")
        final = ask("sqlite3 -list /data/b.db 'PRAGMA integrity_check; SELECT count(*) FROM moves; SELECT group_concat(bal) FROM (SELECT bal FROM acct ORDER BY id)'").split()
        want = ["ok", str(args.writers * args.txns), ",".join(map(str, bal))]
        if final != want:
            problems.append(f"final state: {final} instead of {want}")
        files_seen = "b.db-wal" in out.decode(errors="replace") and "b.db-shm" in out.decode(errors="replace")
        if not files_seen:
            problems.append(f"no -wal or -shm: {out!r}")
        print(f"seed {seed:#x}: {took:.1f}s, {ok} commits, {sums} sums read, {checkpoints} checkpoints, "
              + ("ok" if not problems else "FAILED"), flush=True)
        for p in problems:
            print("  " + p, flush=True)
        failed |= bool(problems)
    t.stop()
    print("console:", os.path.join(work, "console.log"))
    sys.exit(failed)


if __name__ == "__main__":
    main()

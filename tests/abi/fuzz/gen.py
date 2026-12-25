"""Random shell scripts and random SQL. The same seed always gives the same text."""
import random


def shell(seed, lines=40):
    r = random.Random("sh%d" % seed)
    files = ["n", "w", "t", "x"]
    out = [
        "seq 1 %d > n" % r.randint(50, 900),
        "seq 1 200 | awk '{ print (($1 * %d) %% 97) \" \" substr(\"abcdefghijklmnopqrstuvwxyz\", $1 %% 20 + 1, $1 %% 6 + 1) }' > w" % r.randint(3, 90),
        "seq 1 60 | awk '{ printf \"%%d:%%s:%%d\\n\", $1 %% 7, $1 * %d, $1 %% 11 }' > t" % r.randint(2, 50),
        "head -c %d /bin/busybox | od -An -tx1 | head -100 > x" % r.randint(100, 5000),
    ]

    def stage():
        k = r.randint(1, 40)
        return r.choice([
            "sort", "sort -r", "sort -n", "sort -u", "sort -k2", "sort -t: -k2n", "uniq", "uniq -c", "sort | uniq -d",
            "head -n %d" % k, "tail -n %d" % k, "tail -n +%d" % k, "head -c %d" % (k * 9), "tail -c %d" % (k * 9),
            "cut -c1-%d" % r.randint(1, 9), "cut -d' ' -f1", "cut -d: -f%d" % r.randint(1, 3), "tr a-m n-z", "tr -d 0-4", "tr -s 0-9",
            "tr ' ' '\\n'", "grep %d" % r.randint(0, 99), "grep -v %d" % r.randint(0, 9), "grep -c .", "grep -n %d" % r.randint(0, 9),
            "sed 's/%d/<&>/g'" % r.randint(0, 9), "sed -n '%d,%dp'" % (k, k + r.randint(0, 20)), "sed '%dd'" % k, "sed '1!G;h;$!d'",
            "awk '{ s += $1 } END { print s }'", "awk 'NR %% %d == 0'" % r.randint(2, 9), "awk '{ print NF, $NF }'",
            "awk '{ c[length($0)]++ } END { for (i = 0; i < 40; i++) if (c[i]) print i, c[i] }'",
            "wc -l", "wc", "wc -c", "rev", "tac", "nl", "cat -n", "cat", "cat -", "fold -w %d" % r.randint(5, 40), "paste - -",
            "md5sum", "tee copy", "tee copy | cat", "xargs -n %d echo 2>/dev/null" % r.randint(1, 30), "(read a; echo \"$a\"; cat)", "{ cat; echo end; }",
            "while read a b; do echo \"$b $a\"; done", "dd bs=%d 2>/dev/null" % r.choice([1, 7, 512, 4096]), "gzip | gunzip", "od -c", "hexdump -C",
        ])

    def pipe():
        src = r.choice(["cat " + r.choice(files), "cat %s %s" % (r.choice(files), r.choice(files)), "seq %d" % r.randint(1, 3000),
                        "yes %s | head -n %d" % (r.choice("abc"), r.randint(1, 2000)), "echo $((%d*%d))" % (r.randint(1, 999), r.randint(1, 999))])
        return " | ".join([src] + [stage() for _ in range(r.randint(1, 5))])

    for _ in range(lines):
        k = r.randint(0, 13)
        f, g = r.choice(files), r.choice(files)
        if k <= 5:
            out.append(pipe())
        elif k == 6:
            out.append("%s > new%d; wc -c < new%d; mv new%d %s" % (pipe(), k, k, k, f))
        elif k == 7:
            out.append("x=$(%s); echo \"${#x}\"" % pipe())
        elif k == 8:
            out.append("(%s) & wait; echo $?" % pipe())
        elif k == 9:
            out.append("mkdir -p d/%s; cp %s d/%s/; ls -R d; cat d/*/* | cksum" % (r.choice("pqr"), f, r.choice("pqr")))
        elif k == 10:
            out.append("cmp %s %s; echo $?; cat %s >> %s; tail -c 30 %s" % (f, g, f, "app", "app"))
        elif k == 11:
            out.append("for i in %s; do %s; done | md5sum" % (" ".join(str(r.randint(0, 9)) for _ in range(r.randint(1, 5))), pipe()))
        elif k == 12:
            out.append("%s; echo \"status $?\"; rm -f copy app" % pipe())
        else:
            out.append("sh -c 'exit %d'; echo $?; (%s; exit %d); echo $?" % (r.randint(0, 255), pipe(), r.randint(0, 255)))
    return "\n".join(out) + "\n"


def sql(seed, rounds=8):
    r = random.Random("sql%d" % seed)
    out = ["export HOME=/none"]
    tables = ["t1", "t2", "t3"]

    def run(statements, extra=""):
        out.append("sqlite3 -batch -list %s f.db <<'X'\n%s\nX\necho \"rc $?\"" % (extra, "\n".join(statements)))

    def value():
        return r.choice([str(r.randint(-1000, 1000)), "%.3f" % r.uniform(-50, 50), "'%s'" % "".join(r.choice("abcxyz") for _ in range(r.randint(0, 12))),
                         "NULL", "zeroblob(%d)" % r.randint(0, 3000), "'%s'" % ("q" * r.randint(500, 9000) if r.random() < 0.2 else "w")])

    def where():
        return r.choice(["id %% %d = %d" % (r.randint(2, 9), r.randint(0, 3)), "a > %d" % r.randint(-500, 500), "b < 'm'", "a IS NULL", "id < %d" % r.randint(1, 300),
                         "typeof(b) = 'text'", "length(b) > %d" % r.randint(0, 20), "id BETWEEN %d AND %d" % (r.randint(1, 100), r.randint(100, 400))])

    def change():
        t = r.choice(tables)
        return r.choice([
            "INSERT INTO %s(a, b) VALUES (%s, %s), (%s, %s);" % (t, value(), value(), value(), value()),
            "INSERT INTO %s(a, b) SELECT a + 1, b FROM %s WHERE %s LIMIT 150;" % (t, r.choice(tables), where()),
            "WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < %d) INSERT INTO %s(a, b) SELECT i * %d %% 101, 'r' || i FROM s;" % (r.randint(1, 400), t, r.randint(1, 99)),
            "UPDATE %s SET a = a * 2 WHERE %s;" % (t, where()), "UPDATE %s SET b = b || '%s' WHERE %s;" % (t, "z" * r.randint(1, 90), where()),
            "DELETE FROM %s WHERE %s;" % (t, where()),
        ])

    def ask():
        t, u = r.choice(tables), r.choice(tables)
        return r.choice([
            "SELECT count(*), sum(a), total(length(b)), min(b), max(a) FROM (SELECT a, substr(b, 1, 20) AS b FROM %s);" % t,
            "SELECT id, a, length(b) FROM %s WHERE %s ORDER BY id LIMIT 7;" % (t, where()),
            "SELECT typeof(a), count(*) FROM %s GROUP BY 1 ORDER BY 1;" % t,
            "SELECT count(*) FROM %s x JOIN %s y ON x.a = y.a WHERE x.id < 60 AND y.id < 60;" % (t, u),
            "SELECT a, count(*) c FROM %s WHERE a IS NOT NULL GROUP BY a ORDER BY c DESC, a LIMIT 5;" % t,
            "SELECT id FROM %s WHERE b LIKE 'r1%%' ORDER BY b, id LIMIT 5;" % t,
        ])

    mode = r.choice(["delete", "wal", "truncate", "persist"])
    run(["PRAGMA page_size=%d;" % r.choice([512, 1024, 4096, 4096, 16384]), "PRAGMA journal_mode=%s;" % mode] +
        ["CREATE TABLE %s(id INTEGER PRIMARY KEY, a, b);" % t for t in tables] + [change() for _ in range(4)])
    for i in range(rounds):
        body = []
        if r.random() < 0.7:
            body.append("PRAGMA cache_size=%d;" % r.choice([3, 10, 100, 2000]))
        if r.random() < 0.3:
            body.append("CREATE INDEX IF NOT EXISTS i%d ON %s(%s);" % (r.randint(0, 5), r.choice(tables), r.choice(["a", "b", "a, b", "b, a"])))
        for _ in range(r.randint(1, 4)):
            k = r.random()
            if k < 0.4:
                body += ["BEGIN;"] + [change() for _ in range(r.randint(1, 6))] + [r.choice(["COMMIT;", "COMMIT;", "ROLLBACK;"])]
            elif k < 0.6:
                body += ["BEGIN;", change(), "SAVEPOINT s;", change(), r.choice(["ROLLBACK TO s;", "RELEASE s;"]), change(), "COMMIT;"]
            else:
                body.append(change())
            body.append(ask())
        if r.random() < 0.2:
            body.append(r.choice(["VACUUM;", "REINDEX;", "ANALYZE;", "PRAGMA wal_checkpoint;"]))
        body += ["PRAGMA integrity_check;"] + [ask() for _ in range(3)]
        run(body)
        if r.random() < 0.3:
            # Everything after BEGIN is lost when the shell leaves without a COMMIT.
            run(["BEGIN;", change(), change(), change()])
            run(["PRAGMA integrity_check;", ask()])
    run([".sha3sum"])
    out.append("ls")
    return "\n".join(out) + "\n"


def keys(seed, rounds):
    """What somebody types in each round of ttyfuzz: a list of pieces per round."""
    r = random.Random("keys%d" % seed)
    out = []
    for _ in range(rounds):
        pieces = [b""]
        for _ in range(r.randint(0, 16)):
            k = r.randint(0, 19)
            if k < 9:
                pieces[-1] += bytes(r.choice(b"abcXYZ 019.-") for _ in range(r.randint(1, 4)))
            elif k < 12:
                pieces[-1] += r.choice([b"\r", b"\n", b"\n"])
            elif k < 14:
                pieces[-1] += r.choice([b"\x7f", b"\x7f\x7f", b"\x15", b"\x17", b"\x12"])
            elif k < 16:
                pieces[-1] += r.choice([b"\t", b"\x01", b"\x1b[A", b"\xc3\xa9", b"\x00", b"\x08"])
            elif k == 16:
                pieces[-1] += b"\x04"
            elif k == 17:
                pieces[-1] += b"\x16"
                pieces.append(r.choice([b"\x03", b"\x7f", b"a", b"\n"]))
            else:
                pieces += [r.choice([b"\x03", b"\x1c", b"\x1a"]), b""]
        # Whatever stopped the output has to start it again.
        out.append([p for p in pieces if p] + [b"\x11"])
    return out

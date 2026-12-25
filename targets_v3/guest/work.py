"""work.py NUMBER FOLDER: known work for six modules of the standard library.

The verifier runs this very file with the Python of the host as well.  Every line must be the same."""
import asyncio
import hashlib
import json
import os
import random
import socket
import sqlite3
import subprocess
import sys
import threading

number, folder = int(sys.argv[1]), sys.argv[2]
rng = random.Random(number)
os.makedirs(folder, exist_ok=True)


def digest(*things):
    h = hashlib.sha256()
    for t in things:
        h.update(t if isinstance(t, bytes) else repr(t).encode())
    return h.hexdigest()[:24]


def do_json():
    def tree(depth):
        kind = rng.randrange(7 if depth else 5)
        if kind == 0:
            return rng.randrange(-10**18, 10**18)
        if kind == 1:
            return rng.random() * 10 ** rng.randrange(-200, 200)
        if kind == 2:
            return "".join(chr(rng.choice((rng.randrange(32, 127), rng.randrange(0xac00, 0xd7a4), 0x1f600))) for _ in range(9))
        if kind in (3, 4):
            return (None, True, False)[rng.randrange(3)]
        if kind == 5:
            return [tree(depth - 1) for _ in range(6)]
        return {"k%d" % i: tree(depth - 1) for i in range(6)}
    doc = [tree(5) for _ in range(40)]
    text = json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1)
    path = os.path.join(folder, "doc.json")
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    with open(path, encoding="utf-8") as f:
        again = json.load(f)
    return again == doc, digest(text), digest(json.dumps(again, sort_keys=True))


def do_sqlite3():
    path = os.path.join(folder, "work.db")
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(path + suffix):
            os.unlink(path + suffix)
    db = sqlite3.connect(path)
    mode = db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
    db.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT, n INTEGER, b BLOB)")
    rows = [(i, "이름%d" % rng.randrange(1000), rng.randrange(10**9), rng.randbytes(40)) for i in range(4000)]
    with db:
        db.executemany("INSERT INTO t VALUES(?,?,?,?)", rows)
    try:
        with db:
            db.execute("DELETE FROM t")
            raise KeyError
    except KeyError:
        pass
    db.create_function("twist", 1, lambda n: (n * 31 + number) % 65537)
    other = sqlite3.connect(path)
    seen = other.execute("SELECT count(*), sum(n) FROM t").fetchone()
    top = db.execute("SELECT name, count(*), sum(twist(n)) FROM t GROUP BY name ORDER BY 2 DESC, 1 LIMIT 20").fetchall()
    blobs = b"".join(r[0] for r in other.execute("SELECT b FROM t ORDER BY n"))
    ok = db.execute("PRAGMA integrity_check").fetchone()[0]
    other.close()
    db.close()
    return mode, seen, digest(top), digest(blobs), ok


def do_threading():
    lock, cond, total, order = threading.Lock(), threading.Condition(), [0], []
    barrier = threading.Barrier(8)
    seeds = [rng.randrange(1 << 30) for _ in range(8)]

    def work(i):
        r = random.Random(seeds[i])
        barrier.wait()
        for _ in range(400):
            v = r.randrange(1000)
            with lock:
                total[0] += v
        with cond:
            cond.wait_for(lambda: len(order) == i)
            order.append(i)
            cond.notify_all()
    threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    event, timer = threading.Event(), None
    timer = threading.Timer(0.05, event.set)
    timer.start()
    return total[0], order, event.wait(60), threading.active_count() <= 2


def do_hashlib():
    data = rng.randbytes(700_001)
    out = []
    for name in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "sha3_512", "blake2b", "blake2s"):
        h = hashlib.new(name)
        for i in range(0, len(data), 65537):
            h.update(data[i:i + 65537])
        out.append(h.hexdigest()[:16])
    out.append(hashlib.pbkdf2_hmac("sha256", data[:32], data[32:48], 5000).hex()[:16])
    out.append(hashlib.scrypt(data[:20], salt=data[20:36], n=1024, r=8, p=1).hex()[:16])
    path = os.path.join(folder, "blob")
    with open(path, "wb") as f:
        f.write(data)
    with open(path, "rb") as f:
        out.append(hashlib.file_digest(f, "sha256").hexdigest() == hashlib.sha256(data).hexdigest())
    return out


def do_asyncio():
    messages = [[rng.randbytes(rng.randrange(1, 9000)) for _ in range(12)] for _ in range(10)]

    async def serve(reader, writer):
        while head := await reader.read(4):
            while len(head) < 4:
                head += await reader.readexactly(4 - len(head))
            data = await reader.readexactly(int.from_bytes(head, "big"))
            writer.write(hashlib.sha256(data).digest())
            await writer.drain()
        writer.close()

    async def client(connect, mine):
        reader, writer = await connect()
        got = []
        for m in mine:
            writer.write(len(m).to_bytes(4, "big") + m)
            got.append(await reader.readexactly(32) == hashlib.sha256(m).digest())
            await asyncio.sleep(0)
        writer.close()
        await writer.wait_closed()
        return all(got)

    async def main():
        sock = os.path.join(folder, "s")
        if os.path.exists(sock):
            os.unlink(sock)
        tcp = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = tcp.sockets[0].getsockname()[1]
        unix = await asyncio.start_unix_server(serve, sock)
        jobs = [client(lambda: asyncio.open_connection("127.0.0.1", port), m) for m in messages[:5]]
        jobs += [client(lambda: asyncio.open_unix_connection(sock), m) for m in messages[5:]]
        good = await asyncio.gather(*jobs)
        try:
            await asyncio.wait_for(asyncio.sleep(3600), 0.05)
        except asyncio.TimeoutError:
            good.append("timeout")
        p = await asyncio.create_subprocess_exec(sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.read()[::-1]); sys.exit(7)",
                                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        out, _ = await p.communicate(b"ondol %d" % number)
        for s in (tcp, unix):
            s.close()
        return good, out, p.returncode
    return asyncio.run(main())


def do_subprocess():
    data = rng.randbytes(300_000).hex()
    a = subprocess.Popen([sys.executable, "-c", "import sys\nfor l in sys.stdin: sys.stdout.write(l.upper())"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    b = subprocess.Popen([sys.executable, "-c", "import sys,hashlib; print(hashlib.md5(sys.stdin.buffer.read()).hexdigest())"],
                         stdin=a.stdout, stdout=subprocess.PIPE, text=True)
    a.stdout.close()
    a.stdin.write(data)
    a.stdin.close()
    md5 = b.communicate()[0].strip()
    a.wait()
    r = subprocess.run([sys.executable, "-c", "import os,sys; print(os.environ['X'], os.getcwd(), flush=True); print('e', file=sys.stderr); os.kill(os.getpid(), 15)"],
                       env=dict(os.environ, X=str(number)), cwd="/", capture_output=True, text=True)
    try:
        subprocess.run([sys.executable, "-c", "import time; time.sleep(100)"], timeout=0.5)
        late = False
    except subprocess.TimeoutExpired:
        late = True
    return md5 == hashlib.md5(data.upper().encode()).hexdigest(), md5, r.returncode, r.stdout, r.stderr, late


for job in (do_json, do_sqlite3, do_threading, do_hashlib, do_asyncio, do_subprocess):
    print(job.__name__[3:], job(), flush=True)

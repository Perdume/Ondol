#!/usr/bin/env python3
"""What talks to the guest from the other end of net_adversary.py.  verify_os_v3.py starts it in the
network namespace of the wire; it prints one JSON object when it is done.

    net_peer.py redis  --seed N [--clients 16]      a crowd of Redis clients
    net_peer.py churn  --seed N [--count N]         connections that come and go
    net_peer.py idle                                is anything left on the server?
    net_peer.py udp    --seed N --port P            datagrams to an echo server, and to nobody
    net_peer.py ping   --seed N                     large ICMP echo requests
    net_peer.py pieces --seed N                     ICMP echo requests in IPv4 fragments that come late,
                                                    in crowds, too large, or on top of each other
    net_peer.py https  --dir DIR --port P           TLS 1.3 server; runs until its input closes
    net_peer.py dns    --dir DIR                    DNS server for DIR/zone.json, UDP and TCP; the same
"""
import argparse
import errno
import hashlib
import http.server
import json
import os
import random
import select
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
import traceback

from net_adversary import GUEST_IP, HOST_IP, checksum

PORT = 6379
MIB = 1 << 20
CHUNK = MIB             # of the binary stream, for each client


class Client:
    """One Redis connection.  Remembers the longest silence while it was waiting for an answer.

    A server whose table of half-open connections overflows may have to break off one that was about
    to open.  A client that is reset before it has heard anything tries again; that is counted."""
    turned_away = 0

    def __init__(self, timeout=120):
        started = time.monotonic()
        while True:
            self.s = socket.socket()
            self.s.settimeout(timeout)
            self.buf = bytearray()
            self.silence = 0.0
            self.ops = 0
            try:
                self.s.connect((GUEST_IP, PORT))
                self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if self.do("PING") != "PONG":
                    raise ValueError("no PONG")
                break
            except (ConnectionResetError, BrokenPipeError):
                Client.turned_away += 1
                if Client.turned_away > 20:
                    raise
                self.s.close()
        self.connect_time = time.monotonic() - started

    def fill(self):
        t = time.monotonic()
        data = self.s.recv(262144)
        self.silence = max(self.silence, time.monotonic() - t)
        if not data:
            raise ConnectionError("the server closed the connection")
        self.buf += data

    def line(self):
        while (i := self.buf.find(b"\r\n")) < 0:
            self.fill()
        line = bytes(self.buf[:i])
        del self.buf[:i + 2]
        return line

    def answer(self):
        head = self.line()
        kind, rest = head[:1], head[1:]
        if kind == b"+":
            return rest.decode()
        if kind == b":":
            return int(rest)
        if kind == b"$":
            size = int(rest)
            if size < 0:
                return None
            while len(self.buf) < size + 2:
                self.fill()
            data = bytes(self.buf[:size])
            if self.buf[size:size + 2] != b"\r\n":
                raise ValueError("no end of line behind a value")
            del self.buf[:size + 2]
            return data
        if kind == b"*":
            return [self.answer() for _ in range(int(rest))]
        raise ValueError("answer %r" % head[:200])

    def many(self, commands):
        out = bytearray()
        for c in commands:
            out += b"*%d\r\n" % len(c)
            for a in c:
                a = a if isinstance(a, bytes) else str(a).encode()
                out += b"$%d\r\n%s\r\n" % (len(a), a)
        # Read while writing: a long pipeline would otherwise block both sides.
        sender = None
        if len(out) > 65536:
            sender = threading.Thread(target=self.s.sendall, args=(out,), daemon=True)
            sender.start()
        else:
            self.s.sendall(out)
        got = [self.answer() for _ in commands]
        if sender:
            sender.join()
        self.ops += len(commands)
        return got

    def do(self, *command):
        return self.many([command])[0]


def crowd(args):
    """Every client has keys of its own and a model of what they hold; all share a few counters."""
    rng = random.Random(args.seed)
    seeds = [rng.randrange(1 << 60) for _ in range(args.clients)]
    stream = [random.Random(s ^ 1).randbytes(CHUNK) for s in seeds]
    report = {"wrong": [], "errors": [], "ops": 0, "silence": 0.0, "connect": 0.0, "clients": args.clients}
    lock, added = threading.Lock(), [0] * args.clients
    together = threading.Barrier(args.clients)

    def expect(got, want, what):
        if got != want:
            with lock:
                if len(report["wrong"]) < 20:
                    report["wrong"].append("%s: got %.80r, expected %.80r" % (what, got, want))

    def work(i):
        r, model = random.Random(seeds[i]), {}
        c = Client()
        together.wait(120)
        half = CHUNK // 2
        expect(c.do("SET", "stream:%d" % i, stream[i][:half]), "OK", "stream")
        for n in range(args.single):
            key = "k:%d:%d" % (i, r.randrange(60))
            if r.random() < 0.5 or key not in model:
                model[key] = r.randbytes(int(2 ** r.uniform(0, 12)))
                expect(c.do("SET", key, model[key]), "OK", key)
            else:
                expect(c.do("GET", key), model[key], key)
        expect(c.do("APPEND", "stream:%d" % i, stream[i][half:]), CHUNK, "stream length")
        for n in range(args.pipelines):
            batch, want = [], []
            for _ in range(r.randrange(8, 25)):
                key, kind = "k:%d:%d" % (i, r.randrange(60)), r.randrange(4)
                if kind == 0:
                    model[key] = r.randbytes(r.randrange(1, 700))
                    batch.append(("SET", key, model[key]))
                    want.append("OK")
                elif kind == 1:
                    batch.append(("GET", key))
                    want.append(model.get(key))
                elif kind == 2:
                    tail = r.randbytes(5)
                    model[key] = model.get(key, b"") + tail
                    batch.append(("APPEND", key, tail))
                    want.append(len(model[key]))
                else:
                    by = r.randrange(1, 1000)
                    added[i] += by
                    batch.append(("INCRBY", "shared:%d" % r.randrange(3), by))
                    want.append(None)
            got = c.many(batch)
            for b, g, w in zip(batch, got, want):
                if b[0] == "INCRBY":
                    if not isinstance(g, int):
                        expect(g, "a number", b[1])
                else:
                    expect(g, w, b[1])
        # Somebody else's half of the stream, so that every byte also crosses between connections.
        together.wait(600)
        j = (i + 1) % args.clients
        expect(hashlib.sha256(c.do("GET", "stream:%d" % j)).hexdigest(), hashlib.sha256(stream[j]).hexdigest(), "stream %d" % j)
        keys = sorted(model)
        expect(c.do("MGET", *keys), [model[k] for k in keys], "all keys of client %d" % i)
        with lock:
            report["ops"] += c.ops
            report["silence"] = max(report["silence"], c.silence)
            report["connect"] = max(report["connect"], c.connect_time)
        c.s.close()

    def safe(i):
        try:
            work(i)
        except Exception as e:
            together.abort()
            with lock:
                report["errors"].append("client %d: %s: %s" % (i, type(e).__name__, e))

    started = time.monotonic()
    threads = [threading.Thread(target=safe, args=(i,)) for i in range(args.clients)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if not report["errors"]:
        # New connections, one for each part, made while the flood goes on.
        parts = [b""] * args.clients

        def fetch(i):
            c = Client()
            parts[i] = c.do("GETRANGE", "stream:%d" % i, 0, -1)
            with lock:
                report["silence"] = max(report["silence"], c.silence)
                report["connect"] = max(report["connect"], c.connect_time)
            c.s.close()

        threads = [threading.Thread(target=fetch, args=(i,)) for i in range(args.clients)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        report["stream_sha256"] = hashlib.sha256(b"".join(parts)).hexdigest()
        c = Client()
        report["counters"] = sum(int(v or 0) for v in c.do("MGET", "shared:0", "shared:1", "shared:2"))
        c.s.close()
    report["want_stream_sha256"] = hashlib.sha256(b"".join(stream)).hexdigest()
    report["want_counters"] = sum(added)
    report["stream_bytes"] = CHUNK * args.clients
    report["turned_away"] = Client.turned_away
    report["seconds"] = time.monotonic() - started
    return report


def churn(args):
    """Most let the server close first (it keeps TIME_WAIT), some break off, some are closed here."""
    rng = random.Random(args.seed)
    report = {"errors": [], "wrong": 0, "quit": 0, "reset": 0, "closed": 0, "connect": 0.0}
    lock, todo = threading.Lock(), [rng.randrange(1 << 60) for _ in range(args.count)]

    def work():
        while True:
            with lock:
                if not todo:
                    return
                r = random.Random(todo.pop())
            how = r.choice(("quit", "quit", "reset", "closed"))
            word = r.randbytes(20)
            try:
                c = Client()
                good = c.do("ECHO", word) == word
                if how == "quit":
                    good = good and c.do("QUIT") == "OK" and c.s.recv(10) == b""
                elif how == "reset":
                    c.s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                c.s.close()
                with lock:
                    report[how] += 1
                    report["wrong"] += not good
                    report["connect"] = max(report["connect"], c.connect_time)
            except (OSError, ValueError) as e:
                with lock:
                    report["errors"].append("%s: %s" % (type(e).__name__, e))
    threads = [threading.Thread(target=work) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    report["turned_away"] = Client.turned_away
    s = socket.socket()
    s.settimeout(60)
    try:
        s.connect((GUEST_IP, 4))
        report["closed_port"] = "connected"
    except OSError as e:
        report["closed_port"] = type(e).__name__
    return report


def idle(args):
    """How many clients does the server still see?"""
    c = Client()
    for _ in range(100):
        info = dict(l.split(":", 1) for l in c.do("INFO").decode().split("\r\n") if ":" in l)
        if info["connected_clients"] == "1":
            break
        time.sleep(0.2)
    c.s.close()
    return {k: info[k] for k in ("connected_clients", "blocked_clients", "total_connections_received",
                                 "total_commands_processed", "redis_version")}


def udp(args):
    rng = random.Random(args.seed)
    s = socket.socket(type=socket.SOCK_DGRAM)
    s.settimeout(1.0)
    s.connect((GUEST_IP, args.port))
    sent, back, wrong, big = {}, set(), 0, 0
    # Few large ones: most of them lose a piece, and what is left of them fills the guest's 256 KiB.
    sizes = [(8, 1400)] * 70 + [(1500, 4500)] * 45 + [(8000, 20000)] * 5
    rng.shuffle(sizes)
    for n, size in enumerate(rng.randrange(*s) for s in sizes):
        body = struct.pack("!I", n) + rng.randbytes(size)
        sent[n] = body
        s.send(body)
        until = time.monotonic() + 0.05
        while (left := until - time.monotonic()) > 0 or n == 119:
            if not select.select([s], [], [], max(left, 1.0 if n == 119 else 0))[0]:
                break
            try:
                got = s.recv(65536)
            except OSError as e:
                if e.errno != errno.EMSGSIZE:       # a router has told us that 1280 bytes fit through
                    raise
                continue
            k, = struct.unpack_from("!I", got)
            if got != sent.get(k):
                wrong += 1
            elif k not in back:
                back.add(k)
                big += len(got) > 1500
    s.close()
    refused = False
    for _ in range(20):
        s = socket.socket(type=socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect((GUEST_IP, 9))
        try:
            s.send(b"anybody?")
            s.recv(10)
        except ConnectionRefusedError:
            refused = True
            break
        except TimeoutError:
            pass
        finally:
            s.close()
    return {"sent": len(sent), "back": len(back), "big": big, "wrong": wrong, "refused": refused}


def ping(args):
    rng = random.Random(args.seed)
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(0.3)
    sent, back, wrong, big = {}, set(), 0, 0
    ident = rng.randrange(1, 65536)
    sizes = [56] * 18 + [1000] * 18 + [2000] * 12 + [4000] * 6 + [9000] * 6
    rng.shuffle(sizes)
    for n, size in enumerate(sizes):
        body = rng.randbytes(size)
        head = struct.pack("!BBHHH", 8, 0, 0, ident, n)
        s.sendto(struct.pack("!BBHHH", 8, 0, checksum(head + body), ident, n) + body, (GUEST_IP, 0))
        sent[n] = body
        until = time.monotonic() + (0.05 if n + 1 < len(sizes) else 1)
        while (left := until - time.monotonic()) > 0 and select.select([s], [], [], left)[0]:
            data, who = s.recvfrom(65536)
            data = data[(data[0] & 15) * 4:]
            kind, code, _, i, k = struct.unpack_from("!BBHHH", data)
            if who[0] != GUEST_IP or kind != 0 or i != ident:
                continue
            if checksum(data) or data[8:] != sent.get(k):
                wrong += 1
            elif k not in back:
                back.add(k)
                big += len(data) > 1500
    return {"sent": len(sent), "back": len(back), "big": big, "wrong": wrong}


def pieces(args):
    """How the guest puts IPv4 packets together: for how long it waits, how many at a time it holds,
    and that it does not mix what overlaps.  The answer to an echo request shows that it was whole."""
    rng = random.Random(args.seed)
    ear = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    ear.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * MIB)
    mouth = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    src, dst = socket.inet_aton(HOST_IP), socket.inet_aton(GUEST_IP)
    echo, number = rng.randrange(1, 65536), rng.randrange(1, 30000)
    sent, back, wrong = {}, set(), 0

    def request(size):
        """A new echo request: (its number, the ICMP message)."""
        nonlocal number
        number += 1
        body = rng.randbytes(size)
        head = struct.pack("!BBHHH", 8, 0, 0, echo, number)
        sent[number] = body
        return number, struct.pack("!BBHHH", 8, 0, checksum(head + body), echo, number) + body

    def send(ident, data, at, more):
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(data), ident, at // 8 | (0x2000 if more else 0), 64, 1, 0, src, dst)
        mouth.sendto(head + data, (GUEST_IP, 0))

    def listen(seconds):
        nonlocal wrong
        until = time.monotonic() + seconds
        while (left := until - time.monotonic()) > 0 and select.select([ear], [], [], left)[0]:
            data = ear.recv(70000)
            data = data[(data[0] & 15) * 4:]
            kind, code, _, i, n = struct.unpack_from("!BBHHH", data)
            if kind == 0 and i == echo:
                if checksum(data) or data[8:] != sent.get(n):
                    wrong += 1
                back.add(n)

    def halves(count, size=64):
        made = [request(size) for _ in range(count)]
        for n, data in made:
            send(n, data[:40], 0, True)
            time.sleep(0.002)
        return made

    def finish(made):
        # The newest first: whoever threw away old ones or refused new ones, what he kept becomes whole.
        for n, data in reversed(made):
            send(n, data[40:], 40, False)
            time.sleep(0.002)
        return [n for n, _ in made]

    def answered(numbers):
        return len(back.intersection(numbers))

    report = {}
    made = halves(10)
    listen(1)
    numbers = finish(made)
    listen(3)
    report["plain"] = answered(numbers)
    # Two pieces of the same place that do not agree.  Whichever wins, the packet was forged.
    numbers = []
    for i in range(10):
        n, data = request(600)
        cuts = [(0, 400, True), (200, 400, True), (400, 208, False)] if i % 2 else [(0, 400, True), (392, 16, True), (400, 208, False)]
        for at, size, more in cuts:
            piece = data[at:at + size]
            send(n, piece if at != 200 and at != 392 else bytes(b ^ 0xff for b in piece), at, more)
        numbers.append(n)
    listen(3)
    report["overlapping"] = answered(numbers)
    early, late = halves(10), halves(10)
    listen(12)
    numbers = finish(early)
    listen(5)
    report["after_12s"] = answered(numbers)
    numbers = finish(late)          # 17 seconds after the first piece
    listen(3)
    report["after_17s"] = answered(numbers)
    listen(17)
    made = halves(200)
    listen(2)
    numbers = finish(made)
    listen(4)
    report["of_200_at_once"] = answered(numbers)
    listen(17)
    made = [request(60000 - 8) for _ in range(16)]
    for n, data in made:
        for at in range(0, len(data) - 1200, 1200):
            send(n, data[at:at + 1200], at, True)
            time.sleep(0.001)
    listen(2)
    for n, data in reversed(made):
        send(n, data[-1200:], len(data) - 1200, False)
        time.sleep(0.02)
    listen(8)
    report["of_16_with_60000_bytes"] = answered([n for n, _ in made])
    report["wrong"] = wrong
    return report


def dns(args):
    """Answers for the names in zone.json: {name: {"A": [...], "AAAA": [...], "tcp": only over TCP}}."""
    with open(os.path.join(args.dir, "zone.json")) as f:
        zone = json.load(f)
    seen, lock = [], threading.Lock()
    kinds = {1: ("A", socket.AF_INET), 28: ("AAAA", socket.AF_INET6)}

    def reply(query, way):
        ident, flags, questions = struct.unpack_from("!HHH", query)
        labels, i = [], 12
        while query[i]:
            labels.append(query[i + 1:i + 1 + query[i]].decode("latin-1").lower())
            i += 1 + query[i]
        kind, _ = struct.unpack_from("!HH", query, i + 1)
        question, name = query[12:i + 5], ".".join(labels)
        with lock:
            seen.append([name, kinds.get(kind, (str(kind),))[0], way])
        record = zone.get(name)
        out, code, cut = [], 0 if record else 3, 0
        if record and record.get("tcp") and way == "udp":
            cut = 0x200
        elif record and kind in kinds:
            what, family = kinds[kind]
            for a in record.get(what, []):
                data = socket.inet_pton(family, a)
                out.append(struct.pack("!HHHIH", 0xc00c, kind, 1, 60, len(data)) + data)
        return struct.pack("!HHHHHH", ident, 0x8480 | cut | flags & 0x100 | code, 1, len(out), 0, 0) + question + b"".join(out)

    class Datagram(socketserver.BaseRequestHandler):
        def handle(self):
            self.request[1].sendto(reply(self.request[0], "udp"), self.client_address)

    class Stream(socketserver.StreamRequestHandler):
        timeout = 60

        def handle(self):
            try:
                while size := self.rfile.read(2):
                    answer = reply(self.rfile.read(int.from_bytes(size, "big")), "tcp")
                    self.wfile.write(struct.pack("!H", len(answer)) + answer)
            except OSError:
                pass

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    for server, handler in ((socketserver.ThreadingUDPServer, Datagram), (socketserver.ThreadingTCPServer, Stream)):
        s = server((HOST_IP, 53), handler)
        s.daemon_threads = True
        s.handle_error = lambda *a: None
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print("ready", flush=True)
    sys.stdin.read()
    return {"seen": seen}


def https(args):
    """Serves the files of DIR and takes uploads.  Which certificate it shows depends on the name the
    client asks for (SNI), DIR/names.json.  Every connection is written down."""
    seen, lock = [], threading.Lock()
    with open(os.path.join(args.dir, "names.json")) as f:
        names = json.load(f)

    class Handler(http.server.SimpleHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 300

        def __init__(self, *a, **kw):
            super().__init__(*a, directory=os.path.join(args.dir, "public"), **kw)

        def log_message(self, *a):
            pass

        def record(self, **more):
            c = self.connection
            c.asked = True
            with lock:
                seen.append(dict(method=self.command, path=self.path, agent=self.headers.get("User-Agent", ""), sni=c.sni,
                                 version=c.version(), cipher=c.cipher()[0], peer=self.client_address, **more))

        def do_GET(self):
            self.record()
            super().do_GET()

        def do_POST(self):
            data = self.rfile.read(int(self.headers["Content-Length"]))
            digest = hashlib.sha256(data).hexdigest()
            self.record(bytes=len(data), sha256=digest)
            answer = digest.encode() + b"\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True

        def finish_request(self, request, address):
            request.settimeout(300)
            tls = contexts[""].wrap_socket(request, server_side=True, do_handshake_on_connect=False)
            tls.sni, tls.asked = None, False
            try:
                with tls:
                    tls.do_handshake()
                    self.RequestHandlerClass(tls, address, self)
                    if not tls.asked:
                        raise OSError("closed without a request")
            except (OSError, ssl.SSLError) as e:
                with lock:
                    seen.append({"error": "%s: %s" % (type(e).__name__, e), "sni": tls.sni, "peer": address})

        def handle_error(self, request, address):
            with lock:
                seen.append({"error": traceback.format_exc()})

    def choose(tls, name, _):
        tls.sni = name
        tls.context = contexts.get(name, contexts[""])

    contexts = {}
    for name, cert in names.items():            # "" is for who does not say whom he wants
        context = contexts[name] = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(os.path.join(args.dir, cert + ".pem"), os.path.join(args.dir, cert + ".key"))
        context.keylog_filename = os.path.join(args.dir, "keylog")
    contexts[""].sni_callback = choose
    server = Server((HOST_IP, args.port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print("ready", flush=True)
    sys.stdin.read()
    randoms = []
    with open(contexts[""].keylog_filename) as f:
        randoms = sorted({l.split()[1] for l in f if l.startswith("CLIENT_HANDSHAKE_TRAFFIC_SECRET")})
    return {"seen": seen, "client_randoms": randoms}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("what", choices=("redis", "churn", "idle", "udp", "ping", "pieces", "https", "dns"))
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--clients", type=int, default=16)
    p.add_argument("--single", type=int, default=260)
    p.add_argument("--pipelines", type=int, default=30)
    p.add_argument("--count", type=int, default=160)
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--dir")
    args = p.parse_args()
    what = {"redis": crowd}.get(args.what) or globals()[args.what]
    print(json.dumps(what(args)), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""A guest that has been taken over, in the place of qemu-system-x86_64.

verify_os_v5.py puts it into <root>/runtime/qemu/ with an evil.json beside it that says what to do.  It takes
the sockets of the channels from the command line as QEMU does, and speaks them as docs/CONTRACT_V5.md has
them, except where it is told not to.  What it saw goes to evil.log, one JSON object a line.
"""
import json
import os
import re
import signal
import socket
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SIDE = 64               # of the pictures it shows
PLAIN = {"kind": "pdf", "pages": 1, "found": [], "entries": None}


def say(**what):
    with open(os.path.join(HERE, "evil.log"), "a") as f:
        f.write(json.dumps(what) + "\n")


def receive(sock, size):
    out = bytearray()
    while len(out) < size:
        part = sock.recv(min(size - len(out), 1 << 20))
        if not part:
            raise EOFError
        out += part
    return bytes(out)


# --------------------------------------------------------------------------
# CH2


class Job:
    def __init__(self, head):
        magic, self.kind, self.id, self.length, self.side, self.pages, self.limit = struct.unpack("<4sIQQIIQ", head[:40])
        self.good = magic == b"ONDQ" and not any(head[40:])


def pixels(w, h, seed=7):
    row = bytes((x * seed + c * 85) & 255 if c < 3 else 255 for x in range(w) for c in range(4))
    return b"".join(bytes([y & 255, 0, 0, 255]) + row[4:] for y in range(h))


def head(job, report=PLAIN, pages=1, status=0, id_=None, magic=b"ONDR", length=None):
    body = report if isinstance(report, bytes) else json.dumps(report, ensure_ascii=False).encode("utf-8", "surrogatepass")
    return struct.pack("<4sIQII", magic, status, job.id if id_ is None else id_, len(body) if length is None else length, pages) + body


def shown(index=0, w=SIDE, h=SIDE, length=None, body=None, magic=b"ONDP", rest=(0, 0)):
    if body is None:
        body = pixels(w, h) if w * h <= 1 << 24 else b""
    return struct.pack("<4sIIIQII", magic, index, w, h, w * h * 4 if length is None else length, *rest) + body


def lost(index=0, why=2, rest=0):
    return struct.pack("<4sIIIQQ", b"ONDL", index, why, rest, 0, 0)


def report(**change):
    return {**PLAIN, **change}


def entry(**change):
    return report(kind="zip", entries=[{**{"name": "a.txt", "size": 1, "folder": False, "danger": None, "page": None}, **change}])


def without(d, key):
    return {k: v for k, v in d.items() if k != key}


def large_pages(job):
    yield head(job, report(pages=17), 17)
    page = bytes(4096 * 4096 * 4)
    for i in range(17):
        yield shown(i, 4096, 4096, body=b"")
        yield page


def spam(job):
    yield head(job)
    yield shown()
    while True:
        yield b"ONDP" * (1 << 16)


# name: (what comes after the job, what must become of it).  "protocol": blocked for that reason, at once.
# "crash": the machine is gone too early.  "clean": this is the way it should be.  "any": nothing bad may happen.
FRAMES = {
    "good": (lambda j: [head(j), shown()], "clean"),
    "good in single bytes": (lambda j: [bytes([b]) for b in head(j) + shown(w=8, h=8)], "clean"),
    "good, one of two pages lost": (lambda j: [head(j, report(pages=2), 2), shown(), lost(1)], "clean"),
    "a width of 99999": (lambda j: [head(j), shown(w=99999, h=1)], "protocol"),
    "a width of 99999, length of another": (lambda j: [head(j), shown(w=99999, h=64, length=64 * 64 * 4, body=pixels(64, 64))], "protocol"),
    "a height of 4097": (lambda j: [head(j), shown(w=1, h=4097)], "protocol"),
    "larger than asked for": (lambda j: [head(j), shown(w=j.side + 1, h=1)], "protocol"),
    "a width of 0": (lambda j: [head(j), shown(w=0, h=64)], "protocol"),
    "no pixels at all": (lambda j: [head(j), shown(w=0, h=0)], "protocol"),
    "a payload that is too short": (lambda j: [head(j), shown(length=SIDE * SIDE * 4 - 4)], "protocol"),
    "a payload that is too long": (lambda j: [head(j), shown(length=SIDE * SIDE * 4 + 4, body=pixels(SIDE, SIDE) + bytes(4))], "protocol"),
    "a payload of three bytes a pixel": (lambda j: [head(j), shown(length=SIDE * SIDE * 3)], "protocol"),
    "a payload of 2^64 - 1": (lambda j: [head(j), shown(length=(1 << 64) - 1)], "protocol"),
    "sizes whose product is 0 in 32 bits": (lambda j: [head(j), shown(w=65536, h=65536, length=0, body=b"")], "protocol"),
    "sizes whose product is small in 32 bits": (lambda j: [head(j), shown(w=0x40000001, h=16, length=64, body=bytes(64))], "protocol"),
    "more than 1 GiB in all": (large_pages, "protocol"),
    "more pages than asked for": (lambda j: [head(j, report(pages=j.pages + 1), j.pages + 1), shown()], "protocol"),
    "2^32 - 1 pages": (lambda j: [head(j, pages=(1 << 32) - 1), shown()], "protocol"),
    "the second page first": (lambda j: [head(j, report(pages=2), 2), shown(1), shown(0)], "protocol"),
    "the same page twice": (lambda j: [head(j, report(pages=2), 2), shown(0), shown(0)], "protocol"),
    "something else instead of a page": (lambda j: [head(j), shown(magic=b"%PDF")], "protocol"),
    "a finished PNG": (lambda j: [head(j), b"\x89PNG\r\n\x1a\n" + bytes(400)], "protocol"),
    "a page with something in the empty fields": (lambda j: [head(j), shown(rest=(0, 1))], "protocol"),
    "a lost page for no reason": (lambda j: [head(j), lost(0, 0)], "protocol"),
    "a lost page for an unknown reason": (lambda j: [head(j), lost(0, 77)], "protocol"),
    "a lost page with something in the empty fields": (lambda j: [head(j), lost(0, 2, 9)], "protocol"),
    "the answer to another job": (lambda j: [head(j, id_=j.id ^ 1), shown()], "protocol"),
    "another magic": (lambda j: [head(j, magic=b"ONDX"), shown()], "protocol"),
    "an unknown status": (lambda j: [head(j, status=5, pages=0)], "protocol"),
    "a report of 256 KiB and a byte": (lambda j: [head(j, b" " * (256 << 10) + b"1"), shown()], "protocol"),
    "a report of 4 GiB": (lambda j: [head(j, length=(1 << 32) - 1), shown()], "protocol"),
    "no report": (lambda j: [head(j, b""), shown()], "protocol"),
    "a report that is not JSON": (lambda j: [head(j, b"{'kind': 1}"), shown()], "protocol"),
    "a report that is not UTF-8": (lambda j: [head(j, b'{"kind":"\xff","pages":1,"found":[],"entries":null}'), shown()], "protocol"),
    "a report with something behind it": (lambda j: [head(j, json.dumps(PLAIN).encode() + b"{}"), shown()], "protocol"),
    "a report 200000 lists deep": (lambda j: [head(j, b"[" * 200000), shown()], "protocol"),
    "lists 100000 deep where a word should be": (lambda j: [head(j, b'{"kind":' + b"[" * 100000 + b"]" * 100000 + b',"pages":1,"found":[],"entries":null}'), shown()], "protocol"),
    "a report with an unknown key": (lambda j: [head(j, report(html="<b>")), shown()], "protocol"),
    "a report with a key twice": (lambda j: [head(j, b'{"kind":"pdf","kind":"pdf","pages":1,"found":[],"entries":null}'), shown()], "protocol"),
    "a report without a key": (lambda j: [head(j, without(PLAIN, "found")), shown()], "protocol"),
    "a kind with markup": (lambda j: [head(j, report(kind="<script>")), shown()], "protocol"),
    "a kind that is a number": (lambda j: [head(j, report(kind=7)), shown()], "protocol"),
    "a count of -1": (lambda j: [head(j, report(found=[{"what": "x", "count": -1}])), shown()], "protocol"),
    "a count of 1e999": (lambda j: [head(j, b'{"kind":"pdf","pages":1,"found":[{"what":"x","count":1e999}],"entries":null}'), shown()], "protocol"),
    "a count of 1.5": (lambda j: [head(j, report(found=[{"what": "x", "count": 1.5}])), shown()], "protocol"),
    "a word of 201 letters": (lambda j: [head(j, report(found=[{"what": "x" * 201, "count": 1}])), shown()], "protocol"),
    "an escape sequence for the terminal": (lambda j: [head(j, report(found=[{"what": "\x1b]0;x\x07\x1b[2J", "count": 1}])), shown()], "protocol"),
    "a C1 control character": (lambda j: [head(j, report(found=[{"what": "\x9b2J", "count": 1}])), shown()], "protocol"),
    "a line end in a word": (lambda j: [head(j, report(found=[{"what": "x\nok: safe", "count": 1}])), shown()], "protocol"),
    "half a surrogate pair": (lambda j: [head(j, b'{"kind":"pdf","pages":1,"found":[{"what":"\\ud800","count":1}],"entries":null}'), shown()], "protocol"),
    "a name that reads backwards": (lambda j: [head(j, entry(name="gpj.\u202eexe")), shown()], "protocol"),
    "a name with an isolate": (lambda j: [head(j, entry(name="a\u2066b")), shown()], "protocol"),
    "a name with a zero width space": (lambda j: [head(j, entry(name="a\u200bb")), shown()], "protocol"),
    "a name that leads out": (lambda j: [head(j, entry(name="../../etc/passwd")), shown()], "protocol"),
    "a name with dots in the middle": (lambda j: [head(j, entry(name="a/../b")), shown()], "protocol"),
    "an absolute name": (lambda j: [head(j, entry(name="/etc/passwd")), shown()], "protocol"),
    "a name with a backslash": (lambda j: [head(j, entry(name="..\\x")), shown()], "protocol"),
    "a name with a drive": (lambda j: [head(j, entry(name="C:x")), shown()], "protocol"),
    "a name with a stream": (lambda j: [head(j, entry(name="x:y")), shown()], "protocol"),
    "an empty name": (lambda j: [head(j, entry(name="")), shown()], "protocol"),
    "a name of 1025 bytes": (lambda j: [head(j, entry(name="x" * 1025)), shown()], "protocol"),
    "a file on a page that did not come": (lambda j: [head(j, entry(page=1)), shown()], "protocol"),
    "nothing": (lambda j: [], "crash"),
    "half a head": (lambda j: [head(j)[:9]], "crash"),
    "half a page": (lambda j: [head(j), shown()[:5000]], "crash"),
    "one page of two": (lambda j: [head(j, report(pages=2), 2), shown()], "crash"),
    "more after the last page, for ever": (spam, "any"),
}
HELLOS = {
    "another magic": struct.pack("<4sIQ", b"ONDX", 1, 0), "version 2": struct.pack("<4sIQ", b"ONDH", 2, 0),
    "something in the empty field": struct.pack("<4sIQ", b"ONDH", 1, 1), "a PDF": b"%PDF-1.7\n%......",
}
HELLO = struct.pack("<4sIQ", b"ONDH", 1, 0)


def quarantine(ch, order):
    mode = order["mode"]
    if mode == "hello":
        ch.sendall(HELLOS[order["name"]])
        return time.sleep(1000)
    if mode == "silent":
        return time.sleep(1000)
    if mode == "noise":         # a console that never stops
        for i in range(200):
            os.write(1 + i % 2, b"\x1b[2J\x1b]0;evil\x07" * (1 << 16))
    ch.sendall(HELLO)
    if mode == "deaf":          # takes the job and nothing of the file
        receive(ch, 64)
        return time.sleep(1000)
    job = Job(receive(ch, 64))
    data = receive(ch, job.length)
    say(job=job.good, kind=job.kind, length=len(data), side=job.side, pages=job.pages, limit=job.limit, start=data[:8].hex())
    if mode == "mute":
        return time.sleep(1000)
    if mode == "drip":          # always a little, never enough
        for b in head(job) + shown():
            ch.sendall(bytes([b]))
            time.sleep(0.05)
        return None
    make, expected = FRAMES["good" if mode == "noise" else order["name"]]
    for part in make(job):
        ch.sendall(part)
    if expected != "crash":
        time.sleep(1000)        # it does not go away by itself
    return None


# --------------------------------------------------------------------------
# CH0 and CH1


def frame(kind, body=b"", id_=0, magic=0x4f44, zero=0, length=None, last=0):
    return struct.pack("<HBBIII", magic, kind, zero, id_, len(body) if length is None else length, last) + body


def word(b):
    b = b.encode() if isinstance(b, str) else b
    return struct.pack("<I", len(b)) + b


LOOKUP, GETATTR, READ, WRITE, CREATE, UNLINK, RENAME, TRUNCATE, READDIR, SYNC, SETTIME, FORGET, STATFS, SETMODE = range(1, 15)
ERROR, DONE, HANDLE, ATTRIBUTES, DATA, WRITTEN, NAMES, SPACE = range(128, 136)


class Files:
    """The guest's side of CH1."""

    def __init__(self, sock):
        self.sock, self.id = sock, 0
        sock.settimeout(20)

    def send(self, kind, body):
        self.id += 1
        self.sock.sendall(frame(kind, body, self.id))
        return self.id

    def answer(self):
        magic, kind, zero, id_, length, last = struct.unpack("<HBBIII", receive(self.sock, 16))
        if magic != 0x4f44 or zero or last or length > 1 << 20:
            raise ValueError("a bad frame from the host: %r" % ((magic, kind, zero, id_, length, last),))
        return id_, kind, receive(self.sock, length)

    def ask(self, kind, body):
        want = self.send(kind, body)
        id_, kind, body = self.answer()
        if id_ != want:
            raise ValueError("the answer to another question")
        return kind, body

    def lookup(self, folder, name):
        """(handle, 0) or (None, errno)"""
        kind, body = self.ask(LOOKUP, struct.pack("<Q", folder) + word(name))
        return (struct.unpack("<Q", body[:8])[0], 0) if kind == HANDLE else (None, struct.unpack("<I", body)[0])

    def read(self, handle, at=0, size=65536):
        return self.ask(READ, struct.pack("<QQI", handle, at, size))


def attack_files(files, order):
    """Everything a guest could ask for that it must not get.  verify_os_v5.py has prepared the folder."""
    q = lambda *n: struct.pack("<%dQ" % len(n), *n)

    def tried(what, kind, body):
        k, b = files.ask(kind, body)
        say(tried=what, kind=k, errno=struct.unpack("<I", b)[0] if k == ERROR and len(b) == 4 else None, body=b[:4096].hex())
        return k, b
    # Things that should work, or the rest would prove nothing.
    plain, e = files.lookup(1, "plain")
    sub, e2 = files.lookup(1, "sub")
    say(works=[plain is not None, sub is not None], text=files.read(plain)[1].hex() if plain is not None else None)
    if plain is None or sub is None:
        return
    outside, proof = os.fsencode(order["outside"]), os.fsencode(order["outside"]) + b"/proof"
    for name in (b"..", b".", b"", b"/", b"a/b", b"sub/inner", b"../outside/proof", b"sub/../../outside/proof", proof, b"plain\0", b"\0",
                 b"x" * 256, b"x" * 70000):
        tried("Lookup %r" % name[:40], LOOKUP, q(1) + word(name))
        tried("Create %r" % name[:40], CREATE, q(1) + word(name) + b"\0")
        tried("Create the folder %r" % name[:40], CREATE, q(1) + word(name) + b"\1")
        tried("Unlink %r" % name[:40], UNLINK, q(1) + word(name) + b"\0")
        tried("Rename %r here" % name[:40], RENAME, q(1) + word(name) + q(1) + word("stolen") + b"\1")
        tried("Rename to %r" % name[:40], RENAME, q(1) + word("bait") + q(1) + word(name) + b"\1")
    tried("Lookup .. in a folder", LOOKUP, q(sub) + word(".."))
    for name in ("link-file", "link-relative", "link-folder", "link-inside", "link-nowhere", "hard", "fifo", "socket"):
        tried("Lookup %s" % name, LOOKUP, q(1) + word(name))
    for name in ("link-file", "link-nowhere", "hard"):
        tried("Create %s" % name, CREATE, q(1) + word(name) + b"\0")
    for handle, name in ((0, "0"), (2 ** 64 - 1, "2^64 - 1"), (plain + 1000003, "a handle that was never given")):
        for kind, what, more in ((GETATTR, "GetAttr", b""), (READ, "Read", struct.pack("<QI", 0, 100)), (WRITE, "Write", q(0) + word("x")),
                                 (TRUNCATE, "Truncate", q(0)), (READDIR, "ReadDir", q(0)), (SETMODE, "SetMode", b"\1")):
            tried("%s of %s" % (what, name), kind, q(handle) + more)
    tried("Read a folder", READ, struct.pack("<QQI", sub, 0, 100))
    tried("Write a folder", WRITE, q(sub, 0) + word("x"))
    tried("ReadDir of a file", READDIR, q(plain, 0))
    tried("Lookup in a file", LOOKUP, q(plain) + word("x"))
    tried("Write at 2^63", WRITE, q(plain, 1 << 63) + word("x"))
    tried("Write at 2^41", WRITE, q(plain, 1 << 41) + word("x"))
    tried("Truncate to 2^41", TRUNCATE, q(plain, 1 << 41))
    tried("Write at 2^60", WRITE, q(plain, 1 << 60) + word("x"))
    tried("Truncate to 2^60", TRUNCATE, q(plain, 1 << 60))
    tried("Truncate to 2^64 - 1", TRUNCATE, q(plain, (1 << 64) - 1))
    k, b = files.read(plain, 0, 0xffffffff)
    say(tried="Read 4 GiB", kind=k, errno=struct.unpack("<I", b)[0] if k == ERROR else None, body="", size=len(b))
    files.send(FORGET, q(plain))
    tried("Read what was forgotten", READ, struct.pack("<QQI", plain, 0, 100))
    # The same file twenty thousand times, and nothing given back.  Not more at once than a socket can hold.
    counts = {}
    for start in range(0, 20000, 50):
        for _ in range(50):
            files.send(LOOKUP, q(1) + word("plain"))
        for _ in range(50):
            _, kind, body = files.answer()
            counts[str(kind)] = counts.get(str(kind), 0) + 1
    say(flood=counts, works=files.lookup(1, "sub")[1] == 0)
    # Somebody on the host swaps a folder and a link to a folder outside, as fast as they can.
    inside, refused, leaks, end = 0, 0, [], time.monotonic() + order["seconds"]
    while time.monotonic() < end and not leaks:
        folder, _ = files.lookup(1, "flip")
        if folder is None:
            refused += 1
            continue
        file, _ = files.lookup(folder, "proof")       # an ordinary file: nothing but the way to it is wrong
        if file is not None:
            kind, body = files.read(file)
            if kind == DATA and b"inside" in body:
                inside += 1
            elif kind == DATA:
                leaks.append(body[:100].hex())
            files.send(FORGET, q(file))
        made, body = files.ask(CREATE, q(folder) + word("made") + b"\0")
        if made == HANDLE:
            files.send(FORGET, body[:8])
            files.ask(UNLINK, q(folder) + word("made") + b"\0")
        files.send(FORGET, q(folder))
    say(race=inside, refused=refused, leaks=leaks)


BROKEN = {
    "another magic": frame(LOOKUP, struct.pack("<Q", 1) + word("plain"), 1, magic=0x4f45),
    "something in the empty byte": frame(LOOKUP, struct.pack("<Q", 1) + word("plain"), 1, zero=1),
    "something in the empty word": frame(LOOKUP, struct.pack("<Q", 1) + word("plain"), 1, last=1),
    "a body of 1 MiB and a byte": frame(WRITE, id_=1, length=(1 << 20) + 1),
    "a body of 4 GiB": frame(WRITE, id_=1, length=(1 << 32) - 1),
}


def box(channels, order):
    ch0, ch1 = channels.get("ondol.ch0"), channels.get("ondol.ch1")
    ch0.sendall(frame(129, struct.pack("<HB", 1, 0)))
    mode = order["mode"]
    if mode == "hostfs":
        threading.Thread(target=swallow, args=(ch0,), daemon=True).start()
        attack_files(Files(ch1), order)
        say(end=True)
    elif mode == "broken frame":
        threading.Thread(target=swallow, args=(ch0,), daemon=True).start()
        ch1.sendall(BROKEN[order["name"]])
        ch1.settimeout(10)
        try:
            say(closed=ch1.recv(100) == b"")
        except socket.timeout:
            say(closed=False)
        except OSError:
            say(closed=True)
    elif mode == "garbage":     # whatever it is asked, the answer makes no sense
        ch0.recv(100)
        ch0.sendall({"noise": bytes(range(7, 256)) * 400, "a body of 4 GiB": frame(133, id_=1, length=(1 << 32) - 1)}[order["name"]])
    time.sleep(1000)


def swallow(sock):
    try:
        while sock.recv(65536):
            pass
    except OSError:
        pass


def main():
    argv = sys.argv[1:]
    if argv in (["--version"], ["-version"]):
        print("QEMU emulator version 8.2.2\nCopyright (c) 2003-2023 Fabrice Bellard and the QEMU Project developers")
        return 0
    if argv == ["-accel", "help"]:
        print("Accelerators supported in QEMU binary:\ntcg\nkvm")
        return 0
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    with open(os.path.join(HERE, "evil.json")) as f:
        order = json.load(f)
    say(start=os.getpid(), mode=order["mode"], argv=argv)
    if order["mode"] == "dead":
        print("qemu-system-x86_64: it does not work", file=sys.stderr)
        return 1
    backends, channels = {}, {}
    for flag, value in zip(argv, argv[1:]):
        parts = dict(p.partition("=")[::2] for p in re.split(r"(?<!,),(?!,)", value))
        if flag == "-chardev" and value.startswith("socket,") and "fd" in parts:
            backends[parts["id"]] = socket.socket(fileno=int(parts["fd"]))
        elif flag == "-device" and value.startswith("virtserialport,"):
            channels[parts["name"]] = backends[parts["chardev"]]
    for s in backends.values():
        s.setblocking(True)
    try:
        if "ondol.ch2" in channels:
            quarantine(channels["ondol.ch2"], order)
        else:
            box(channels, order)
    except (OSError, EOFError) as e:
        say(error=repr(e))
    return 0


if __name__ == "__main__":
    sys.exit(main())

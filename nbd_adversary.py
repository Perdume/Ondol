#!/usr/bin/env python3
"""A disk that loses, reorders and tears whatever was not flushed: an NBD server for QEMU.

    python3 nbd_adversary.py --image IMG --socket SOCK --control CTL [--log LOG.jsonl]
    python3 nbd_adversary.py --selftest

QEMU connects with  -drive file=nbd+unix:///?socket=SOCK,format=raw,cache=writeback

The disk is kept in two parts.
    durable     the image file itself. It changes when the guest flushes and at no other
                time, so a server that is killed leaves exactly what was flushed.
    unflushed   the (offset, bytes) of every write since the last flush, in order, in
                memory. A read sees them on top of the image.

A power cut stops the disk between two requests: nothing is answered any more. Then one
of three things happens to the unflushed writes, and what is left goes into the image.
    DROP_ALL        all of them are lost.
    REVERSE_SUBSET  they are taken apart into 4 KiB blocks. The older half is lost. Of the
                    younger half the last block stays and each other one stays or not at
                    random: a commit record without the data it stands for. (A single
                    block has nothing to be reordered with, and is lost.)
    TORN_SECTOR     of the writes longer than a sector some, at random and at least one,
                    keep their first half, up to a 512-byte boundary. Everything else is
                    lost. When the middle is also the edge of a 4 KiB block, the tear
                    moves up to 7 sectors towards the front, so that it goes through a
                    block and not between two.

The server prints "ready" when both sockets can be connected to, and lives until a power
cut or "quit", however often its client comes and goes. The control socket takes one JSON
object per line and answers each with one. Several programs can be connected to it.
    {"cmd": "stats"}
    {"cmd": "power_cut", "mode": MODE, "seed": N}
        The answer comes when the image is ready. The server ends when its client is gone;
        until then the connection stays open and silent, because the guest must see a dead
        machine and not a disk that reports errors. Optional:
        "when"          "now" (the default); "write": as soon as "min_blocks" blocks of 4 KiB
                        are unflushed, before the write that completes them is answered;
                        "flush": when a flush arrives and that many are, before it is done
        "min_blocks"    1
        "after_flushes" 0: do that many flushes first
        "timeout"       60: seconds to wait for the moment. If it does not come nothing is
                        cut, the answer is {"ok": false, "error": "timeout", "max_blocks":
                        the most blocks that were unflushed meanwhile}, and the disk goes on
        "kill"          the process ID to SIGKILL at the moment of the cut
    {"cmd": "quit"}
        Ends without a power cut: the unflushed writes are put into the image.

Offers what the protocol calls a write cache (HAS_FLAGS, SEND_FLUSH) and not FUA, TRIM or
WRITE_ZEROES. QEMU then turns those into writes and flushes.
Protocol: https://github.com/NetworkBlockDevice/nbd/blob/master/doc/proto.md
"""
import argparse
import hashlib
import json
import os
import random
import select
import selectors
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

SECTOR, BLOCK = 512, 4096
MODES = ("DROP_ALL", "REVERSE_SUBSET", "TORN_SECTOR")
MOMENTS = ("now", "write", "flush")

FIXED_NEWSTYLE, NO_ZEROES = 1, 2
OPT_EXPORT_NAME, OPT_ABORT, OPT_LIST, OPT_INFO, OPT_GO = 1, 2, 3, 6, 7
REP_ACK, REP_SERVER, REP_INFO, REP_ERR_UNSUP = 1, 2, 3, (1 << 31) + 1
INFO_EXPORT, INFO_BLOCK_SIZE = 0, 3
CMD_READ, CMD_WRITE, CMD_DISC, CMD_FLUSH = 0, 1, 2, 3
HAS_FLAGS, SEND_FLUSH = 1, 4
EINVAL, ENOSPC = 22, 28
OPTION_MAGIC, OPTION_REPLY_MAGIC = 0x49484156454F5054, 0x3E889045565A9
REQUEST_MAGIC, REPLY_MAGIC = 0x25609513, 0x67446698
LARGEST = 32 << 20                  # bytes in one request
LINGER = 60                         # seconds to wait for the client to go after a power cut


# -- what a power cut does to the unflushed writes ------------------------------------

def in_blocks(queue):
    """The writes, cut at the 4 KiB boundaries of the disk."""
    pieces = []
    for offset, data in queue:
        at = 0
        while at < len(data):
            end = min(len(data), at + BLOCK - (offset + at) % BLOCK)
            pieces.append((offset + at, data[at:end]))
            at = end
    return pieces


def tear(offset, length, rng):
    """How many bytes are left of a torn write, or 0 if there is no sector boundary inside."""
    edges = range(offset // SECTOR * SECTOR + SECTOR, offset + length, SECTOR)
    if not edges:
        return 0
    middle = edges[(len(edges) - 1) // 2]
    if middle % BLOCK == 0:
        middle = rng.choice([e for e in edges if middle - BLOCK < e < middle] or [middle])
    return middle - offset


def survivors(mode, queue, rng):
    """What each part of the queue has left, in order: [(offset, data, bytes left)]."""
    if mode == "DROP_ALL":
        return [(offset, data, 0) for offset, data in in_blocks(queue)]
    if mode == "REVERSE_SUBSET":
        pieces = in_blocks(queue)
        lost, last = (len(pieces) + 1) // 2, len(pieces) - 1
        return [(offset, data, len(data) if i >= lost and (i == last or rng.random() < 0.5) else 0)
                for i, (offset, data) in enumerate(pieces)]
    if mode == "TORN_SECTOR":
        left = [tear(offset, len(data), rng) for offset, data in queue]
        long = [i for i, count in enumerate(left) if count]
        torn = {i for i in long if rng.random() < 0.5} or set(rng.sample(long, min(1, len(long))))
        return [(offset, data, left[i] if i in torn else 0) for i, (offset, data) in enumerate(queue)]
    raise ValueError("unknown mode %r" % (mode,))


# -- the disk -------------------------------------------------------------------------

class Disk:
    """The image file and the writes that are not in it yet."""

    def __init__(self, path):
        self.fd = os.open(path, os.O_RDWR)
        self.size = os.fstat(self.fd).st_size
        self._forget()

    def _forget(self):
        self.queue = []
        self.queued_blocks = 0      # pieces of 4 KiB or less; a block written twice counts twice
        self.latest = {}            # block number -> its contents, where the queue has changed it

    def read(self, offset, length):
        data = bytearray(os.pread(self.fd, length, offset))
        if self.latest:
            for number in range(offset // BLOCK, (offset + length - 1) // BLOCK + 1):
                block = self.latest.get(number)
                if block is not None:
                    start, end = max(offset, number * BLOCK), min(offset + length, (number + 1) * BLOCK)
                    data[start - offset:end - offset] = block[start % BLOCK:start % BLOCK + end - start]
        return data

    def write(self, offset, data):
        self.queue.append((offset, data))
        for at, piece in in_blocks([(offset, data)]):
            self.queued_blocks += 1
            number = at // BLOCK
            if number not in self.latest:
                self.latest[number] = bytearray(os.pread(self.fd, BLOCK, number * BLOCK).ljust(BLOCK, b"\0"))
            self.latest[number][at % BLOCK:at % BLOCK + len(piece)] = piece

    def flush(self):
        for offset, data in self.queue:
            os.pwrite(self.fd, data, offset)
        self._forget()

    def power_cut(self, mode, seed):
        """Put what survives into the image and tell what happened."""
        parts = survivors(mode, self.queue, random.Random(seed))
        report = {"mode": mode, "seed": seed, "queued_writes": len(self.queue),
                  "queued_blocks": self.queued_blocks, "queued_bytes": sum(len(data) for _, data in self.queue),
                  "applied": [], "dropped": [], "torn": []}
        for offset, data, left in parts:
            os.pwrite(self.fd, data[:left], offset)
            if left in (0, len(data)):
                report["applied" if left else "dropped"].append([offset, len(data)])
            else:
                report["torn"].append([offset, len(data), left])
        # The lists tell what was done to the writes. These two tell what it did to the disk.
        report["lost_sectors"] = sum(
            os.pread(self.fd, SECTOR, number * BLOCK + at).ljust(SECTOR, b"\0") != block[at:at + SECTOR]
            for number, block in self.latest.items() for at in range(0, BLOCK, SECTOR))
        newest = max((i for i, (_, _, left) in enumerate(parts) if left), default=0)
        report["reordered"] = sum(left < len(data) for _, data, left in parts[:newest])
        self._forget()
        os.fsync(self.fd)
        digest = hashlib.sha256()
        for at in range(0, self.size, 1 << 20):
            digest.update(os.pread(self.fd, 1 << 20, at))
        report["sha256"] = digest.hexdigest()
        return report


# -- the server -----------------------------------------------------------------------

class PowerCut(Exception):
    """The disk has stopped."""


class Quit(Exception):
    pass


class Peer:
    """A connection whose protocol is a generator: `data = yield n` is given the next n bytes,
    and `yield None` the next line."""

    def __init__(self, sock, talk):
        self.sock, self.buffer, self.talk = sock, bytearray(), talk(self)
        self.want = next(self.talk)

    def feed(self, data):
        """Raises StopIteration when the conversation is over."""
        self.buffer += data
        while True:
            count = self.buffer.find(b"\n") + 1 if self.want is None else self.want
            if len(self.buffer) < count or (self.want is None and not count):
                return
            piece = bytes(self.buffer[:count])
            del self.buffer[:count]
            self.want = self.talk.send(piece)


class Server:
    """One thread and one loop, so that a power cut always falls between two requests."""

    def __init__(self, image, socket_path, control_path, log_path=None):
        self.disk = Disk(image)
        self.reads = self.writes = self.flushes = 0
        self.flush_sizes = []       # how many writes each flush made durable
        self.plan = None            # the power cut that waits for its moment
        self.started = time.monotonic()
        self.logfile = open(log_path, "a", buffering=1) if log_path else None
        self.selector = selectors.DefaultSelector()
        self.clients = []
        self.paths = []
        # The control socket comes last: who can connect to it can also connect to the disk.
        self._listen(socket_path, self._client)
        self._listen(control_path, self._control)
        self.log("start", image=os.path.abspath(image), size=self.disk.size)
        print("ready", flush=True)

    def log(self, event, **fields):
        if self.logfile:
            entry = {"t": round(time.monotonic() - self.started, 6), "event": event, **fields}
            self.logfile.write(json.dumps(entry) + "\n")

    def _listen(self, path, talk):
        listener = socket.socket(socket.AF_UNIX)
        try:
            listener.connect(path)
        except FileNotFoundError:
            pass
        except ConnectionRefusedError:              # left by a server that was killed
            os.unlink(path)
        else:
            raise SystemExit("%s is in use" % path)
        listener.close()
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(path)
        listener.listen(8)
        self.paths.append(path)

        def accept():
            sock, _ = listener.accept()
            peer = Peer(sock, talk)
            self.selector.register(sock, selectors.EVENT_READ, lambda: self._receive(peer))
        self.selector.register(listener, selectors.EVENT_READ, accept)

    def _receive(self, peer):
        try:
            data = peer.sock.recv(1 << 20)
            if data:
                return peer.feed(data)
        except (StopIteration, ConnectionError):
            pass
        self.selector.unregister(peer.sock)
        peer.sock.close()
        peer.talk.close()
        if peer in self.clients:
            self.clients.remove(peer)
            self.log("client gone", queued_writes=len(self.disk.queue))

    def run(self):
        try:
            while True:
                wait = max(0, self.plan["deadline"] - time.monotonic()) if self.plan else None
                for key, _ in self.selector.select(wait):
                    key.data()
                if self.plan and time.monotonic() >= self.plan["deadline"]:
                    plan, self.plan = self.plan, None
                    self.log("no power cut", max_blocks=plan["max_blocks"])
                    try:
                        plan["answer"](ok=False, error="timeout", max_blocks=plan["max_blocks"])
                    except OSError:
                        pass                        # who asked is gone
        except PowerCut:
            self._stay_silent()
        except Quit:
            pass
        finally:
            for path in self.paths:
                os.unlink(path)

    def _stay_silent(self):
        """Hold the connection, unread, until the other end is gone."""
        gone = select.poll()
        for peer in self.clients:
            gone.register(peer.sock, 0)             # hang-ups are always told
        end = time.monotonic() + LINGER
        left = len(self.clients)
        while left and time.monotonic() < end:
            for fd, _ in gone.poll(1000):
                gone.unregister(fd)
                left -= 1

    # -- the disk's side -------------------------------------------------------------

    def _client(self, peer):
        """The handshake, then requests one after the other."""
        sock, size, flags = peer.sock, self.disk.size, HAS_FLAGS | SEND_FLUSH
        self.clients.append(peer)
        sock.sendall(b"NBDMAGIC" + struct.pack(">QH", OPTION_MAGIC, FIXED_NEWSTYLE | NO_ZEROES))
        client_flags, = struct.unpack(">I", (yield 4))
        while True:
            magic, option, length = struct.unpack(">QII", (yield 16))
            if magic != OPTION_MAGIC or length > 1 << 16:
                return
            yield length                            # any export name is this disk

            def answer(kind, data=b"", option=option):
                sock.sendall(struct.pack(">QIII", OPTION_REPLY_MAGIC, option, kind, len(data)) + data)
            if option == OPT_EXPORT_NAME:
                sock.sendall(struct.pack(">QH", size, flags) + bytes(0 if client_flags & NO_ZEROES else 124))
                break
            if option == OPT_ABORT:
                answer(REP_ACK)
                return
            if option == OPT_LIST:
                answer(REP_SERVER, struct.pack(">I", 0))
                answer(REP_ACK)
            elif option in (OPT_INFO, OPT_GO):
                answer(REP_INFO, struct.pack(">HQH", INFO_EXPORT, size, flags))
                answer(REP_INFO, struct.pack(">HIII", INFO_BLOCK_SIZE, SECTOR, BLOCK, LARGEST))
                answer(REP_ACK)
                if option == OPT_GO:
                    break
            else:
                answer(REP_ERR_UNSUP)
        self.log("client", queued_writes=len(self.disk.queue))
        while True:
            magic, flags, kind, cookie, offset, length = struct.unpack(">IHHQQI", (yield 28))
            if magic != REQUEST_MAGIC or kind == CMD_DISC or (kind == CMD_WRITE and length > LARGEST):
                return
            data = (yield length) if kind == CMD_WRITE else b""
            error, answer = self._request(kind, flags, offset, length, data)
            sock.sendall(struct.pack(">IIQ", REPLY_MAGIC, error, cookie) + answer)

    def _request(self, kind, flags, offset, length, data):
        """(error, data) to answer with."""
        if flags or kind not in (CMD_READ, CMD_WRITE, CMD_FLUSH):
            return EINVAL, b""
        if kind == CMD_FLUSH:
            self._moment("flush")
            count, blocks = len(self.disk.queue), self.disk.queued_blocks
            self.disk.flush()
            self.flushes += 1
            self.flush_sizes.append(count)
            self.log("flush", number=self.flushes, writes=count, blocks=blocks)
            if self.plan:
                self.plan["after_flushes"] -= 1
            return 0, b""
        if length == 0 or offset + length > self.disk.size or length > LARGEST:
            return ENOSPC if kind == CMD_WRITE and length else EINVAL, b""
        if kind == CMD_READ:
            self.reads += 1
            return 0, self.disk.read(offset, length)
        self.writes += 1
        self.disk.write(offset, data)
        self._moment("write")
        return 0, b""

    # -- the control side ------------------------------------------------------------

    def _control(self, peer):
        def answer(**fields):
            peer.sock.sendall(json.dumps(fields).encode() + b"\n")
        while True:
            line = yield None
            try:
                command = json.loads(line)
                name = command.pop("cmd")
                if name == "stats" and not command:
                    answer(ok=True, **self.stats())
                elif name == "power_cut":
                    if self.plan:
                        raise ValueError("a power cut is already planned")
                    self.plan = self._planned(answer=answer, **command)
                    self._moment(self.plan["when"] if self.plan["when"] != "flush" else None)
                elif name == "quit" and not command:
                    left = len(self.disk.queue)
                    self.disk.flush()
                    os.fsync(self.disk.fd)
                    self.log("quit", unflushed_writes=left, **self.stats())
                    answer(ok=True, unflushed_writes=left)
                    raise Quit
                else:
                    raise ValueError("unknown command")
            except (ValueError, TypeError, KeyError, AttributeError) as error:
                answer(ok=False, error="%s: %s" % (type(error).__name__, error))

    def stats(self):
        queue = self.disk.queue
        return {"reads": self.reads, "writes": self.writes, "flushes": self.flushes,
                "queued_writes": len(queue), "queued_blocks": self.disk.queued_blocks,
                "queued_bytes": sum(len(data) for _, data in queue),
                "flush_sizes": self.flush_sizes, "max_writes_per_flush": max(self.flush_sizes, default=0)}

    @staticmethod
    def _planned(answer, mode, seed, when="now", min_blocks=1, after_flushes=0, timeout=60, kill=None):
        if mode not in MODES or when not in MOMENTS:
            raise ValueError("mode is one of %s and when one of %s" % (", ".join(MODES), ", ".join(MOMENTS)))
        for number in (seed, min_blocks, after_flushes) + (() if kill is None else (kill,)):
            if type(number) is not int:
                raise ValueError("%r is not an integer" % (number,))
        if kill is not None and kill <= 1:
            raise ValueError("process %d is not a virtual machine" % kill)
        return {"answer": answer, "mode": mode, "seed": seed, "when": when, "min_blocks": min_blocks,
                "after_flushes": after_flushes, "deadline": time.monotonic() + timeout, "kill": kill,
                "max_blocks": 0}

    def _moment(self, what):
        """Cut the power if this is what the plan waits for."""
        plan, blocks = self.plan, self.disk.queued_blocks
        if not plan:
            return
        plan["max_blocks"] = max(plan["max_blocks"], blocks)
        if plan["when"] == what and (what == "now" or (
                plan["after_flushes"] <= 0 and blocks >= plan["min_blocks"])):
            self._cut()

    def _cut(self):
        plan = self.plan
        if plan["kill"]:
            try:
                os.kill(plan["kill"], signal.SIGKILL)
            except ProcessLookupError:
                pass                                # it ended by itself just before
        report = {"when": plan["when"], **self.stats(), **self.disk.power_cut(plan["mode"], plan["seed"])}
        self.log("power cut", **report)
        try:
            plan["answer"](ok=True, **report)
        except OSError:
            pass                                    # who asked is gone; the image and the log have it
        raise PowerCut


# -- for programs that import this file ------------------------------------------------

class Adversary:
    """The server as a process of its own, for one life of the virtual machine.

        with Adversary(image, workdir) as disk:
            ... start QEMU with file=disk.url, let it work ...
            report = disk.power_cut("REVERSE_SUBSET", seed, when="flush", min_blocks=2, kill=qemu.pid)
            # or, after the machine has switched itself off: disk.quit()"""

    def __init__(self, image, workdir, log=None):
        self.socket, control = os.path.join(workdir, "nbd.sock"), os.path.join(workdir, "nbd.ctl")
        self.url = "nbd+unix:///?socket=" + self.socket
        argv = [sys.executable, os.path.abspath(__file__), "--image", image, "--socket", self.socket,
                "--control", control]
        self.process = subprocess.Popen(argv + (["--log", log] if log else []), stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE)
        with self.process.stdout as output:
            if output.readline() != b"ready\n":
                raise RuntimeError("nbd_adversary.py ended with status %d" % self.process.wait())
        self._control = socket.socket(socket.AF_UNIX)
        self._control.connect(control)
        self._answers = self._control.makefile("rb")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.destroy()

    def ask(self, cmd, **fields):
        self._control.sendall(json.dumps({"cmd": cmd, **fields}).encode() + b"\n")
        answer = json.loads(self._answers.readline() or b'{"ok": false, "error": "the server is gone"}')
        if not answer.pop("ok"):
            raise RuntimeError("nbd_adversary.py: %s" % answer["error"])
        return answer

    def power_cut(self, mode, seed, **how):
        return self.ask("power_cut", mode=mode, seed=seed, **how)

    def quit(self):
        """After the virtual machine has ended by itself."""
        answer = self.ask("quit")
        self.process.wait()
        return answer

    def destroy(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        self._answers.close()
        self._control.close()


class Client:
    """The smallest NBD client. It does not know what a power cut does."""

    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(path)
        self.sock.settimeout(30)
        magic, options, _ = struct.unpack(">8sQH", self._take(18))
        assert (magic, options) == (b"NBDMAGIC", OPTION_MAGIC)
        self.sock.sendall(struct.pack(">I", FIXED_NEWSTYLE | NO_ZEROES))
        self.sock.sendall(struct.pack(">QIIIH", OPTION_MAGIC, OPT_GO, 6, 0, 0))
        kind = None
        while kind != REP_ACK:
            _, _, kind, length = struct.unpack(">QIII", self._take(20))
            assert kind < 1 << 31, "the server refuses"
            info = self._take(length)
            if kind == REP_INFO and info[:2] == b"\0\0":
                self.size, self.flags = struct.unpack(">QH", info[2:])

    def _take(self, count):
        data = b""
        while len(data) < count:
            more = self.sock.recv(count - len(data))
            if not more:
                raise EOFError
            data += more
        return data

    def send(self, kind, offset=0, length=0, data=b"", flags=0):
        self.sock.sendall(struct.pack(">IHHQQI", REQUEST_MAGIC, flags, kind, 7, offset, length) + data)

    def answer(self, length=0):
        magic, error, cookie = struct.unpack(">IIQ", self._take(16))
        assert (magic, cookie) == (REPLY_MAGIC, 7)
        if error:
            raise OSError(error, os.strerror(error))
        return self._take(length)

    def read(self, offset, length):
        self.send(CMD_READ, offset, length)
        return self.answer(length)

    def write(self, offset, data):
        self.send(CMD_WRITE, offset, len(data), data)
        self.answer()

    def flush(self):
        self.send(CMD_FLUSH)
        self.answer()

    def close(self):
        self.sock.close()


# -- the self-test -------------------------------------------------------------------

def selftest():
    """Does the power cut really destroy what was not flushed, and nothing that was?

    A client that knows nothing of the modes writes like a journal: seven blocks of data in
    one request and one at a time, then a commit record. What is in the image afterwards is
    judged by its bytes alone, not by the server's report."""
    rng = random.Random(1)
    blocks = 64
    checks = 0

    def check(what, good):
        nonlocal checks
        checks += 1
        if not good:
            raise SystemExit("FAIL: %s (seed %d)" % (what, seed))

    def contents():
        with open(image, "rb") as f:
            return f.read()

    def states(new, old, now, places):
        """For each block: a string with one letter per sector, n(ew), o(ld) or ?"""
        return ["".join("n" if now[at:at + SECTOR] == new[at:at + SECTOR] else
                        "o" if now[at:at + SECTOR] == old[at:at + SECTOR] else "?"
                        for at in range(place * BLOCK, (place + 1) * BLOCK, SECTOR)) for place in places]

    with tempfile.TemporaryDirectory(prefix="nbd-") as folder:
        image = os.path.join(folder, "image")
        for seed in range(30):
            mode, flushed = MODES[seed % 3], seed % 2 == 1
            with open(image, "wb") as f:
                f.write(rng.randbytes(blocks * BLOCK))
            with Adversary(image, folder) as server:
                client = Client(server.socket)
                check("the size", client.size == blocks * BLOCK)
                check("only a write cache is offered", client.flags == HAS_FLAGS | SEND_FLUSH)
                model = bytearray(contents())

                def write(place, count):
                    data = rng.randbytes(count * BLOCK)
                    client.write(place * BLOCK, data)
                    model[place * BLOCK:(place + count) * BLOCK] = data

                places = rng.sample(range(8, blocks), 4)
                for place in [0, 1, 2, 3] + places:     # an older version of the same blocks
                    write(place, 1)
                client.flush()
                old = bytes(model)
                check("a flush brings the writes into the image", contents() == old)
                write(0, 4)                         # one long request ...
                for place in places:                # ... and short ones; the last is the commit record
                    write(place, 1)
                order = [0, 1, 2, 3] + places
                new = bytes(model)
                check("without a flush the image stays as it was", contents() == old)
                check("the client reads what it wrote", client.read(0, len(new)) == new)
                check("the server knows what is unflushed", server.ask("stats")["queued_bytes"] == 8 * BLOCK)
                if flushed:
                    client.flush()
                report = server.power_cut(mode, seed)
                now = contents()
                check("a flush was counted", report["flushes"] == 1 + flushed)
                rest = [p for p in range(blocks) if p not in order]
                check("what nobody wrote is untouched", states(new, old, now, rest) == ["n" * 8] * len(rest))
                got = states(new, old, now, order)
                if flushed:
                    check("%s after a flush: everything is there" % mode, now == new)
                elif mode == "DROP_ALL":
                    check("DROP_ALL: nothing is there", now == old)
                elif mode == "REVERSE_SUBSET":
                    check("REVERSE_SUBSET: the older half is lost", got[:4] == ["o" * 8] * 4)
                    check("REVERSE_SUBSET: the commit record is there", got[7] == "n" * 8)
                    check("REVERSE_SUBSET: blocks are whole", set(got) <= {"n" * 8, "o" * 8})
                else:
                    long, short = "".join(got[:4]), got[4:]
                    check("TORN_SECTOR: the long write is lost or torn inside a block",
                          long == "o" * 32 or (long.rstrip("o") == "n" * long.count("n") and 9 <= long.count("n") <= 15))
                    check("TORN_SECTOR: short writes are lost or torn", set(short) <= {"o" * 8, "nnnnoooo"})
                    check("TORN_SECTOR: something is torn", "n" in long + "".join(short))
                client.sock.settimeout(0.05)
                try:
                    client.send(CMD_FLUSH)
                    client.answer()
                    check("nothing is answered after a power cut", False)
                except TimeoutError:
                    check("nothing is answered after a power cut", True)
                client.close()
                check("the server ends when the client is gone", server.process.wait(10) == 0)
                check("and leaves the image alone", contents() == now)
                if not flushed:
                    print("%-14s seed %2d: data %s  commit %s" % (mode, seed, " ".join(got[:7]), got[7]))
    print("%d checks passed (n = the unflushed write, o = what was there before, one letter per sector)" % checks)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--image", help="raw disk image; it is changed")
    parser.add_argument("--socket", help="unix socket for the NBD client")
    parser.add_argument("--control", help="unix socket for the commands")
    parser.add_argument("--log", help="append one JSON object per flush, power cut and connection")
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    if args.selftest:
        return selftest()
    if not (args.image and args.socket and args.control):
        parser.error("--image, --socket and --control are needed")
    Server(args.image, args.socket, args.control, args.log).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())

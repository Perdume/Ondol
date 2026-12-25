#!/usr/bin/env python3
"""Tests of nbd_adversary.py beyond its own --selftest. No QEMU, 15 seconds.

    python3 tests/v2/test_nbd_adversary.py [-v]

The mutants at the end are the reason to believe the self-test: each one breaks the
server in one place, and the self-test must notice.
"""
import collections
import errno
import json
import os
import random
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import nbd_adversary as na  # noqa: E402

BLOCK, SECTOR = na.BLOCK, na.SECTOR


def content(path):
    with open(path, "rb") as f:
        return f.read()


class Case(unittest.TestCase):
    SIZE = 1 << 20

    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="nbd-")
        self.addCleanup(shutil.rmtree, self.folder)
        self.image = os.path.join(self.folder, "image")
        self.rng = random.Random(7)
        with open(self.image, "wb") as f:
            f.write(self.rng.randbytes(self.SIZE))

    def server(self, **kw):
        server = na.Adversary(self.image, self.folder, **kw)
        self.addCleanup(server.destroy)
        return server

    def client(self, server):
        client = na.Client(server.socket)
        self.addCleanup(client.close)
        return client


class Contents(Case):
    def test_reads_see_the_queue_and_the_image_only_what_was_flushed(self):
        """Random requests of any alignment, against the plainest model there is."""
        disk = na.Disk(self.image)
        durable = bytearray(content(self.image))
        queue = []
        for step in range(4000):
            offset = self.rng.randrange(self.SIZE)
            length = min(self.rng.choice([1, 511, 512, 4096, 5000, 40000]), self.SIZE - offset)
            if step % 2:
                offset, length = offset // SECTOR * SECTOR, max(SECTOR, length // SECTOR * SECTOR)
            kind = self.rng.random()
            if kind < 0.5:
                data = self.rng.randbytes(length)
                disk.write(offset, data)
                queue.append((offset, data))
            elif kind < 0.98:
                view = bytearray(durable)
                for at, data in queue:
                    view[at:at + len(data)] = data
                self.assertEqual(disk.read(offset, length), view[offset:offset + length])
            else:
                self.assertEqual(content(self.image), durable)
                disk.flush()
                for at, data in queue:
                    durable[at:at + len(data)] = data
                queue = []
                self.assertEqual(content(self.image), durable)
        os.close(disk.fd)

    def test_power_cut_leaves_what_the_report_says(self):
        for seed in range(150):
            mode = na.MODES[seed % 3]
            before = bytearray(content(self.image))
            disk = na.Disk(self.image)
            queue = []
            for _ in range(self.rng.randrange(1, 12)):
                offset = self.rng.randrange(self.SIZE // SECTOR - 64) * SECTOR
                queue.append((offset, self.rng.randbytes(self.rng.choice([1, 2, 3, 8, 16, 63]) * SECTOR)))
                disk.write(*queue[-1])
            latest = disk.read(0, self.SIZE)
            report = disk.power_cut(mode, seed)
            os.close(disk.fd)
            now = content(self.image)
            # Each sector holds what it held before or what one of the writes brought.
            may = collections.defaultdict(list)
            for offset, data in queue:
                for at in range(0, len(data), SECTOR):
                    may[offset + at].append(data[at:at + SECTOR])
            for at in range(0, self.SIZE, SECTOR):
                self.assertIn(now[at:at + SECTOR], [before[at:at + SECTOR]] + may[at])
            self.assertEqual(report["lost_sectors"],
                             sum(now[at:at + SECTOR] != latest[at:at + SECTOR] for at in range(0, self.SIZE, SECTOR)))
            self.assertGreater(report["lost_sectors"], 0)
            self.assertEqual(sum(length for _, length in report["applied"] + report["dropped"]) +
                             sum(length for _, length, _ in report["torn"]), sum(len(data) for _, data in queue))
            self.assertEqual(report["sha256"], na.hashlib.sha256(now).hexdigest())
            if mode == "DROP_ALL":
                self.assertEqual(now, before)
                self.assertFalse(report["applied"] or report["torn"])
            if mode == "REVERSE_SUBSET":
                self.assertFalse(report["torn"])
                self.assertGreaterEqual(len(report["dropped"]), (report["queued_blocks"] + 1) // 2)
                self.assertEqual(bool(report["applied"]), report["queued_blocks"] > 1)
                self.assertEqual(report["reordered"] > 0, report["queued_blocks"] > 1)
            if mode == "TORN_SECTOR":
                self.assertFalse(report["applied"])
                self.assertEqual(bool(report["torn"]), any(len(data) > SECTOR for _, data in queue))
                for offset, length, left in report["torn"]:
                    self.assertTrue(0 < left < length and left % SECTOR == 0)
                    self.assertLessEqual(length // 2 - 8 * SECTOR, left)
                    self.assertLessEqual(left, length // 2)

    def test_a_tear_goes_through_a_block(self):
        for start in range(0, 8):
            for sectors in range(2, 300):
                left = na.tear(start * SECTOR, sectors * SECTOR, self.rng)
                self.assertEqual(left % SECTOR, 0)
                self.assertTrue(0 < left <= sectors * SECTOR // 2)
                if sectors > 3:
                    self.assertTrue((start * SECTOR + left) % BLOCK, (start, sectors, left))
        self.assertEqual(na.tear(0, SECTOR, self.rng), 0)
        self.assertEqual(na.tear(0, BLOCK, self.rng), BLOCK // 2)

    def test_the_same_seed_does_the_same(self):
        queue = [(i * 3 * SECTOR, self.rng.randbytes(BLOCK)) for i in range(20)]
        for mode in na.MODES:
            outcome = {seed: na.survivors(mode, queue, random.Random(seed)) for seed in (1, 1, 2)}
            self.assertEqual(outcome[1], na.survivors(mode, queue, random.Random(1)))
            self.assertEqual(outcome[1] == outcome[2], mode == "DROP_ALL")

    def test_nothing_unflushed_nothing_lost(self):
        for mode in na.MODES:
            server, before = self.server(), content(self.image)
            report = server.power_cut(mode, 1)
            self.assertEqual([report[k] for k in ("queued_writes", "applied", "dropped", "torn", "lost_sectors")],
                             [0, [], [], [], 0])
            self.assertEqual(server.process.wait(10), 0)
            self.assertEqual(content(self.image), before)

    def test_a_killed_server_leaves_what_was_flushed(self):
        server, before = self.server(), content(self.image)
        client = self.client(server)
        client.write(0, b"a" * BLOCK)
        client.flush()
        client.write(BLOCK, b"b" * BLOCK)
        server.process.send_signal(signal.SIGKILL)
        server.process.wait()
        self.assertEqual(content(self.image), b"a" * BLOCK + before[BLOCK:])
        self.assertEqual(self.client(self.server()).read(0, 2 * BLOCK), b"a" * BLOCK + before[BLOCK:2 * BLOCK])
        with self.assertRaises(RuntimeError):       # but it does not push a living one aside
            na.Adversary(self.image, self.folder)

    def test_quit_keeps_everything(self):
        server, before = self.server(), content(self.image)
        client = self.client(server)
        client.write(BLOCK, b"b" * BLOCK)
        self.assertEqual(server.quit(), {"unflushed_writes": 1})
        self.assertEqual(content(self.image), before[:BLOCK] + b"b" * BLOCK + before[2 * BLOCK:])
        self.assertEqual(os.listdir(self.folder), ["image"])


class Moments(Case):
    """When the power goes out."""

    def later(self, server, *args, **kw):
        """Ask for a power cut on a connection of its own; the answer comes as a future."""
        pool = ThreadPoolExecutor(1)
        self.addCleanup(pool.shutdown)
        future = pool.submit(server.power_cut, *args, **kw)
        time.sleep(0.2)
        self.assertFalse(future.done())
        return future

    def test_write(self):
        server = self.server()
        client = self.client(server)
        client.write(0, b"x" * BLOCK)
        future = self.later(server, "DROP_ALL", 1, when="write", min_blocks=3)
        client.write(BLOCK, b"x" * BLOCK)
        client.flush()
        client.write(0, b"y" * 2 * BLOCK)
        client.send(na.CMD_WRITE, 9 * BLOCK, BLOCK, b"y" * BLOCK)
        report = future.result(10)
        self.assertEqual((report["when"], report["queued_blocks"], report["queued_writes"], report["flushes"]),
                         ("write", 3, 2, 1))
        client.sock.settimeout(0.2)
        with self.assertRaises(TimeoutError):
            client.answer()                 # the write that brought the end is not answered
        self.assertEqual(content(self.image)[:2 * BLOCK], b"x" * 2 * BLOCK)

    def test_write_that_has_happened(self):
        server = self.server()
        self.client(server).write(0, b"x" * BLOCK)
        self.assertEqual(server.power_cut("DROP_ALL", 1, when="write")["queued_blocks"], 1)

    def test_flush(self):
        server = self.server()
        client = self.client(server)
        client.write(0, b"a" * 2 * BLOCK)
        future = self.later(server, "DROP_ALL", 1, when="flush", min_blocks=2, after_flushes=1)
        client.flush()                      # let through
        client.write(0, b"b" * BLOCK)
        client.flush()                      # too little
        client.write(0, b"c" * 2 * BLOCK)
        self.assertFalse(future.done())
        client.send(na.CMD_FLUSH)
        report = future.result(10)
        self.assertEqual((report["flushes"], report["flush_sizes"], report["queued_blocks"]), (2, [1, 1], 2))
        self.assertEqual(content(self.image)[:2 * BLOCK], b"b" * BLOCK + b"a" * BLOCK)

    def test_timeout_and_another_try(self):
        server = self.server()
        client = self.client(server)
        started = time.monotonic()
        threading.Timer(0.1, client.write, (0, b"a" * 2 * BLOCK)).start()
        server._control.sendall(b'{"cmd":"power_cut","mode":"DROP_ALL","seed":1,"when":"write","min_blocks":3,'
                                b'"timeout":0.4}\n')
        self.assertEqual(json.loads(server._answers.readline()), {"ok": False, "error": "timeout", "max_blocks": 2})
        self.assertTrue(0.3 < time.monotonic() - started < 5)
        client.flush()
        client.write(0, b"b" * BLOCK)
        self.assertEqual(server.power_cut("DROP_ALL", 1)["queued_blocks"], 1)

    def test_stats_while_a_cut_is_waiting(self):
        server = self.server()
        future = self.later(server, "DROP_ALL", 1, when="flush")
        other = na.socket.socket(na.socket.AF_UNIX)
        self.addCleanup(other.close)
        other.connect(os.path.join(self.folder, "nbd.ctl"))
        with other.makefile("rb") as answers:
            other.sendall(b'{"cmd":"stats"}\n{"cmd":"power_cut","mode":"DROP_ALL","seed":1}\n')
            self.assertEqual(json.loads(answers.readline()), {
                "ok": True, "reads": 0, "writes": 0, "flushes": 0, "queued_writes": 0, "queued_blocks": 0,
                "queued_bytes": 0, "flush_sizes": [], "max_writes_per_flush": 0})
            self.assertFalse(json.loads(answers.readline())["ok"])
        self.assertFalse(future.done())
        client = self.client(server)
        client.write(0, b"a" * BLOCK)
        client.send(na.CMD_FLUSH)
        future.result(10)

    def test_who_asked_may_leave(self):
        server = self.server()
        client = self.client(server)
        server._control.sendall(b'{"cmd":"power_cut","mode":"DROP_ALL","seed":1,"when":"flush"}\n')
        time.sleep(0.2)
        server._answers.close()
        server._control.close()
        time.sleep(0.2)
        before = content(self.image)
        client.write(0, b"a" * BLOCK)
        client.send(na.CMD_FLUSH)
        time.sleep(0.2)
        client.close()
        self.assertEqual(server.process.wait(10), 0)
        self.assertEqual(content(self.image), before)

    def test_kill_comes_with_the_cut(self):
        server = self.server()
        victim = subprocess.Popen(["sleep", "100"])
        server.power_cut("DROP_ALL", 1, kill=victim.pid)
        self.assertEqual(victim.wait(10), -signal.SIGKILL)

    def test_the_server_waits_for_its_client_to_die(self):
        """A guest that is told of errors would report them, and that is not a power cut."""
        server = self.server()
        client = self.client(server)
        client.send(na.CMD_WRITE, 0, BLOCK, b"x" * 100)     # in the middle of a request
        server.power_cut("DROP_ALL", 1)
        client.sock.settimeout(0.5)
        with self.assertRaises(TimeoutError):
            client.sock.recv(1)
        self.assertIsNone(server.process.poll())
        client.close()
        self.assertEqual(server.process.wait(10), 0)

    def test_log(self):
        log = os.path.join(self.folder, "log")
        server = self.server(log=log)
        client = self.client(server)
        client.write(0, b"a" * BLOCK)
        client.write(BLOCK, b"a" * 2 * BLOCK)
        client.flush()
        client.write(0, b"b" * BLOCK)
        report = server.power_cut("DROP_ALL", 9)
        with open(log) as f:
            events = [json.loads(line) for line in f]
        self.assertEqual([e["event"] for e in events], ["start", "client", "flush", "power cut"])
        self.assertEqual((events[2]["writes"], events[2]["blocks"]), (2, 3))
        self.assertEqual({k: events[3][k] for k in report}, report)


class Protocol(Case):
    def raw(self, server, client_flags):
        sock = na.socket.socket(na.socket.AF_UNIX)
        self.addCleanup(sock.close)
        sock.connect(server.socket)
        sock.settimeout(5)
        self.assertEqual(sock.recv(18, na.socket.MSG_WAITALL), b"NBDMAGICIHAVEOPT\0\3")
        sock.sendall(struct.pack(">I", client_flags))
        return sock

    def test_export_name(self):
        server = self.server()
        for flags, zeroes in ((1, 124), (3, 0)):
            sock = self.raw(server, flags)
            sock.sendall(b"IHAVEOPT" + struct.pack(">II", na.OPT_EXPORT_NAME, 0))
            self.assertEqual(sock.recv(10 + zeroes, na.socket.MSG_WAITALL),
                             struct.pack(">QH", self.SIZE, 5) + bytes(zeroes))
            sock.sendall(struct.pack(">IHHQQI", na.REQUEST_MAGIC, 0, na.CMD_FLUSH, 9, 0, 0))
            self.assertEqual(sock.recv(16, na.socket.MSG_WAITALL), struct.pack(">IIQ", na.REPLY_MAGIC, 0, 9))

    def test_other_options(self):
        sock = self.raw(self.server(), 3)
        for option in (5, 8, 10, 11, 99):           # STARTTLS, STRUCTURED_REPLY, SET_META_CONTEXT, ...
            sock.sendall(b"IHAVEOPT" + struct.pack(">II", option, 3) + b"abc")
            self.assertEqual(sock.recv(20, na.socket.MSG_WAITALL),
                             struct.pack(">QIII", na.OPTION_REPLY_MAGIC, option, na.REP_ERR_UNSUP, 0))
        sock.sendall(b"IHAVEOPT" + struct.pack(">II", na.OPT_ABORT, 0))
        self.assertEqual(sock.recv(20, na.socket.MSG_WAITALL),
                         struct.pack(">QIII", na.OPTION_REPLY_MAGIC, na.OPT_ABORT, na.REP_ACK, 0))
        self.assertEqual(sock.recv(1), b"")

    def test_bad_requests(self):
        client = self.client(self.server())

        def refused(why, kind, offset=0, length=0, data=b"", flags=0):
            client.send(kind, offset, length, data, flags)
            with self.assertRaises(OSError) as caught:
                client.answer()
            self.assertEqual(caught.exception.errno, why)
        refused(errno.EINVAL, na.CMD_READ, self.SIZE - 512, 1024)
        refused(errno.EINVAL, na.CMD_READ, 1 << 63, 512)
        refused(errno.EINVAL, na.CMD_READ, 0, 0)
        refused(errno.ENOSPC, na.CMD_WRITE, self.SIZE - 512, 1024, b"x" * 1024)
        refused(errno.EINVAL, na.CMD_WRITE, 0, 512, b"x" * 512, flags=1)     # FUA was not offered
        for kind in (4, 5, 6, 7, 99):
            refused(errno.EINVAL, kind, 0, 512)
        client.write(self.SIZE - 512, b"x" * 512)
        self.assertEqual(client.read(self.SIZE - 512, 512), b"x" * 512)

    def test_a_client_that_comes_back_finds_the_queue(self):
        server = self.server()
        client = self.client(server)
        client.write(0, b"x" * 512)
        client.close()
        client = self.client(server)
        self.assertEqual(client.read(0, 512), b"x" * 512)
        client.send(na.CMD_DISC)
        self.assertEqual(client.sock.recv(1), b"")
        self.assertEqual(server.ask("stats")["queued_writes"], 1)

    def test_bad_commands(self):
        server = self.server()
        for line in (b"nonsense", b"[]", b"{}", b'{"cmd":"burn"}', b'{"cmd":"power_cut"}',
                     b'{"cmd":"power_cut","mode":"SOFT","seed":1}', b'{"cmd":"power_cut","mode":"DROP_ALL","seed":"1"}',
                     b'{"cmd":"power_cut","mode":"DROP_ALL","seed":1,"when":"soon"}',
                     b'{"cmd":"power_cut","mode":"DROP_ALL","seed":1,"timeout":"x"}',
                     b'{"cmd":"power_cut","mode":"DROP_ALL","seed":1,"kill":-1}',
                     b'{"cmd":"power_cut","mode":"DROP_ALL","seed":1,"wen":"now"}', b'{"cmd":"stats","x":1}'):
            server._control.sendall(line + b"\n")
            self.assertFalse(json.loads(server._answers.readline())["ok"], line)
        self.assertEqual(server.ask("stats")["writes"], 0)

    @unittest.skipUnless(shutil.which("nbdinfo"), "needs libnbd-bin")
    def test_libnbd(self):
        server = self.server()
        for argv in (["--json"], ["--list", "--json"]):
            info = subprocess.run(["nbdinfo", *argv, server.url], capture_output=True, text=True)
            self.assertEqual(info.returncode, 0, info.stderr)
            export = json.loads(info.stdout)["exports"][0]
            self.assertEqual((export["export-size"], export["can_flush"], export["can_fua"], export["can_trim"],
                              export["can_zero"], export["is_read_only"]),
                             (self.SIZE, True, False, False, False, False))

    @unittest.skipUnless(shutil.which("qemu-io"), "needs qemu-utils")
    def test_qemu_io(self):
        """QEMU's client: what it splits, merges and pads must come out right."""
        server = self.server()
        script = ["write -P 1 0 64k", "write -P 2 512 1k", "write -z 8k 4k", "aio_write -P 3 32k 4k",
                  "aio_write -P 4 36k 4k", "aio_flush", "read -v 0 1", "read -P 1 0 512", "read -P 2 512 1k",
                  "read -P 0 8k 4k", "read -P 3 32k 4k", "read -P 4 36k 4k", "write -f -P 5 128k 4k"]
        argv = ["qemu-io", "-f", "raw", "-t", "writeback", server.url]
        for command in script:
            argv += ["-c", command]
        done = subprocess.run(argv, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("fail", (done.stdout + done.stderr).lower())
        self.assertGreater(server.ask("stats")["flushes"], 1)
        server.quit()
        want = bytearray(b"\1" * 65536)
        want[512:1536], want[8192:12288] = b"\2" * 1024, bytes(4096)
        want[32768:36864], want[36864:40960] = b"\3" * 4096, b"\4" * 4096
        self.assertEqual(content(self.image)[:65536], want)
        self.assertEqual(content(self.image)[131072:135168], b"\5" * 4096)


MUTANTS = {
    "a flush is answered but not done": ("        for offset, data in self.queue:\n            os.pwrite", "        for offset, data in []:\n            os.pwrite"),
    "a flush does only the newest write": ("for offset, data in self.queue:", "for offset, data in self.queue[-1:]:"),
    "writes go straight into the image": ("        self.queue.append((offset, data))\n", "        self.queue.append((offset, data))\n        os.pwrite(self.fd, data, offset)\n"),
    "reads do not see the queue": ("if self.latest:", "if False:"),
    "DROP_ALL drops nothing": ("return [(offset, data, 0) for", "return [(offset, data, len(data)) for"),
    "DROP_ALL forgets the last block": ('return [(offset, data, 0) for offset, data in in_blocks(queue)]', 'return [(offset, data, 0) for offset, data in in_blocks(queue)[:-1]] + [(*queue[-1], len(queue[-1][1]))] if queue else []'),
    "REVERSE_SUBSET keeps the older half": ("if i >= lost and", "if i < lost and"),
    "REVERSE_SUBSET drops all": ("len(data) if i >= lost and (i == last or rng.random() < 0.5) else 0", "0"),
    "REVERSE_SUBSET keeps all": ("len(data) if i >= lost and (i == last or rng.random() < 0.5) else 0", "len(data)"),
    "TORN_SECTOR drops the first half": ("os.pwrite(self.fd, data[:left], offset)", "os.pwrite(self.fd, data[left:] if 0 < left < len(data) else data[:left], offset + (left if left < len(data) else 0))"),
    "TORN_SECTOR keeps the rest of the queue": ("(offset, data, left[i] if i in torn else 0)", "(offset, data, left[i] if i in torn else len(data))"),
    "TORN_SECTOR tears nothing": ("left[i] if i in torn else 0", "0"),
    "TORN_SECTOR tears between two blocks": ("if middle % BLOCK == 0:", "if False:"),
    "a power cut is also a flush": ("        parts = survivors(", "        self.flush()\n        parts = survivors("),
    "the server goes on after a power cut": ("        raise PowerCut\n", "        self.plan = None\n"),
    "flushes are not counted": ("self.flushes += 1", "pass"),
    "offers FUA": ("size, flags = peer.sock, self.disk.size, HAS_FLAGS | SEND_FLUSH", "size, flags = peer.sock, self.disk.size, HAS_FLAGS | SEND_FLUSH | 8"),
}


class Mutants(unittest.TestCase):
    """The self-test must fail for every one of these."""

    def test_mutants(self):
        with open(na.__file__) as f:
            source = f.read()

        def survives(change):
            old, new = change
            self.assertEqual(source.count(old), 1, old)
            with tempfile.TemporaryDirectory() as folder:
                path = os.path.join(folder, "mutant.py")
                with open(path, "w") as f:
                    f.write(source.replace(old, new))
                done = subprocess.run([sys.executable, path, "--selftest"], capture_output=True, text=True, timeout=100)
                return done.returncode == 0 or "FAIL: " not in done.stderr and done.stderr[-300:]
        with ThreadPoolExecutor(4) as pool:
            for name, result in zip(MUTANTS, pool.map(survives, MUTANTS.values())):
                with self.subTest(name):
                    self.assertFalse(result, result)


if __name__ == "__main__":
    unittest.main()

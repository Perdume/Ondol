#!/usr/bin/env python3
"""Does the crash checker catch what it is there to catch?

    python3 tests/crash/test_crash.py

ToyFS (toyfs.py) is a second, tiny implementation of docs/FS.md. It lets these
tests run without a kernel, and it can be broken on purpose, one fault at a time.
"""
import os
import random
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ofs  # noqa: E402
import real  # noqa: E402
import toyfs  # noqa: E402
from bank import Bank  # noqa: E402
from calls import random_ops  # noqa: E402
from expect import PAGE, SHARE, Crowd, History, Namespace  # noqa: E402
from explore import FORGETTABLE, Explorer, recovery_problems, without_flushes  # noqa: E402
from guest import Ledger, Script, sql_batches  # noqa: E402
from maps import FLAGS, Maps  # noqa: E402
from nbd import RecordingDisk  # noqa: E402
from overlap import REGION, Overlap  # noqa: E402
from recording import Recording  # noqa: E402

BLOCKS = 1024


def busy_image():
    """A small filesystem with one of everything, unmounted cleanly."""
    disk = toyfs.Disk(BLOCKS)
    toyfs.mkfs(disk)
    fs = toyfs.ToyFS(disk)
    fs.mkdir("/d")
    fs.mkdir("/d/e")
    fs.create("/small")
    fs.write("/small", 0, b"hello")
    fs.create("/d/holes", 0o600)
    fs.write("/d/holes", 5 * 4096 + 7, b"x" * 10)
    fs.create("/d/big")
    fs.write("/d/big", 0, bytes(range(256)) * 16 * 40)
    fs.create("/d/far")
    fs.write("/d/far", (12 + 1024 + 3) * 4096, b"two levels down")
    fs.create("/d/deep")
    fs.write("/d/deep", (12 + 1024 + 1024 ** 2 + 5 * 1024 + 7) * 4096, b"three levels down")
    fs.create("/d/cut")
    fs.write("/d/cut", (12 + 1024 + 1024 ** 2 + 9) * 4096, b"x")
    fs.write("/d/cut", 100, b"stays")
    fs.truncate("/d/cut", 200)
    fs.symlink("/short", "d/e")
    fs.symlink("/long", "y" * 200)
    fs.link("/small", "/d/e/again")
    for i in range(40):
        fs.create("/d/f%02d" % i)
    fs.unlink("/d/f07")
    fs.unmount()
    return disk


class ReadsTheFormat(unittest.TestCase):
    def test_crc32c_known_answers(self):
        self.assertEqual(ofs.crc32c(b"123456789"), 0xE3069283)
        self.assertEqual(ofs.crc32c(bytes(32)), 0x8A9136AA)
        self.assertEqual(ofs.crc32c(b"6789", ofs.crc32c(b"12345")), 0xE3069283)

    def test_reads_back_every_kind_of_file(self):
        vol = ofs.Volume(busy_image().read, BLOCKS)
        self.assertEqual(vol.check(), [])
        tree = vol.tree()
        self.assertEqual(tree["/small"].data(), b"hello")
        self.assertEqual(tree["/d/holes"].data(), bytes(5 * 4096 + 7) + b"x" * 10)
        self.assertEqual(tree["/d/holes"].mode, 0o100600)
        self.assertEqual(tree["/d/big"].data(), bytes(range(256)) * 16 * 40)
        self.assertEqual(tree["/d/far"].data()[-15:], b"two levels down")
        self.assertEqual(tree["/d/deep"].size, (12 + 1024 + 1024 ** 2 + 5 * 1024 + 7) * 4096 + 17)
        self.assertEqual([i for i, _ in vol.map[tree["/d/deep"].ino]], [12 + 1024 + 1024 ** 2 + 5 * 1024 + 7])
        self.assertEqual(tree["/d/deep"].inode.blocks, 4)
        self.assertEqual((tree["/d/cut"].data(), tree["/d/cut"].inode.blocks), (bytes(100) + b"stays" + bytes(95), 1))
        self.assertEqual(tree["/short"].target, b"d/e")
        self.assertEqual(tree["/long"].target, b"y" * 200)
        self.assertEqual(tree["/d/e/again"].ino, tree["/small"].ino)
        self.assertEqual(tree["/small"].nlink, 2)
        self.assertEqual(len([p for p in tree if p.startswith("/d/f")]), 40)
        self.assertNotIn("/d/f07", tree)

    def test_replays_what_was_committed_and_nothing_else(self):
        disk = toyfs.Disk(BLOCKS)
        toyfs.mkfs(disk)
        fs = toyfs.ToyFS(disk)
        fs.create("/a")
        fs.write("/a", 0, b"one")
        fs.fsync()
        fs.write("/a", 0, b"two")                  # never committed
        vol = ofs.Volume(disk.read, BLOCKS)
        self.assertEqual(vol.check(), [])
        self.assertEqual(vol.tree()["/a"].data(), b"one")
        home = ofs.Volume(disk.read, BLOCKS, replay=False)
        self.assertNotIn("/a", home.tree())


class CatchesDamage(unittest.TestCase):
    """Each case damages one thing, with the checksum made right again."""

    @classmethod
    def setUpClass(cls):
        cls.disk = busy_image()
        cls.vol = ofs.Volume(cls.disk.read, BLOCKS)
        assert cls.vol.check() == []
        cls.inos = {path: node.ino for path, node in cls.vol.tree().items()}

    def problems(self, edits):
        def read(block):
            return edits[block] if block in edits else self.disk.read(block)
        return ofs.check(read, BLOCKS)

    def inode(self, path, offset, fmt, value, seal=True):
        ino = path if isinstance(path, int) else self.inos[path]
        block, slot = self.vol.sb.itab + (ino - 1) // 16, (ino - 1) % 16 * 256
        data = bytearray(self.disk.read(block))
        struct.pack_into("<" + fmt, data, slot + offset, value)
        if seal:
            struct.pack_into("<I", data, slot + 252, ofs.crc32c(struct.pack("<I", ino) + data[slot:slot + 252]))
        return self.problems({block: bytes(data)})

    def field(self, path, offset, fmt):
        ino = self.inos[path]
        data = self.disk.read(self.vol.sb.itab + (ino - 1) // 16)
        return struct.unpack_from("<" + fmt, data, (ino - 1) % 16 * 256 + offset)[0]

    def directory(self, path, change, seal=True):
        block = self.field(path, 64, "I")
        data = bytearray(self.disk.read(block))
        change(data)
        if seal:
            struct.pack_into("<I", data, 4092, ofs.crc32c(struct.pack("<I", self.inos[path]) + data[:4092]))
        return self.problems({block: bytes(data)})

    def raw(self, block, offset, value):
        data = bytearray(self.disk.read(block))
        data[offset:offset + len(value)] = value
        return self.problems({block: bytes(data)})

    def caught(self, problems, word):
        self.assertTrue(any(word in p for p in problems), "%r not in %r" % (word, problems[:5]))

    def test_superblock(self):
        self.caught(self.raw(0, 200, b"\1"), "superblock")
        self.caught(self.raw(0, 16, b"\1"), "superblock")
        self.caught(self.raw(BLOCKS - 1, 16, b"\1"), "superblock")

    def test_journal_headers(self):
        both = {1: bytes(4096), 2: bytes(4096)}
        self.caught(self.problems(both), "journal header")

    def test_bitmap(self):
        bitmap, free = self.vol.sb.bitmap, self.vol.sb.data + 600
        byte = self.disk.read(bitmap)[free // 8]
        self.caught(self.raw(bitmap, free // 8, bytes([byte | 1 << free % 8])), "leaked")
        used = self.field("/small", 64, "I")
        byte = self.disk.read(bitmap)[used // 8]
        self.caught(self.raw(bitmap, used // 8, bytes([byte & ~(1 << used % 8)])), "free in the bitmap")
        self.caught(self.raw(bitmap, BLOCKS // 8, b"\0"), "bitmap")
        self.caught(self.raw(bitmap, 4095, b"\x7f"), "bitmap")

    def test_inode_fields(self):
        self.caught(self.inode("/small", 0, "I", 0o100600, seal=False), "CRC")
        self.caught(self.inode("/small", 0, "I", 0o150000 | 0o644 | 0o1000000), "mode")
        self.caught(self.inode("/small", 4, "I", 3), "nlink")
        self.caught(self.inode("/d", 4, "I", 2), "nlink")
        self.caught(self.inode("/small", 4, "I", 0), "nlink")
        self.caught(self.inode("/small", 48, "I", 2), "block count")
        self.caught(self.inode("/small", 56, "I", 1), "parent")
        self.caught(self.inode("/d/e", 56, "I", 1), "parent")
        self.caught(self.inode("/", 56, "I", 2), "parent")
        self.caught(self.inode("/small", 16, "Q", 3), "past the end")
        self.caught(self.inode("/d/big", 16, "Q", 4096), "past the end")
        self.caught(self.inode("/d", 16, "Q", 4097), "size")
        self.caught(self.inode("/d", 16, "Q", 6 * 4096), "hole")
        self.caught(self.inode("/short", 16, "Q", 2), "target")
        self.caught(self.inode("/long", 16, "Q", 4096), "target")
        self.caught(self.inode("/small", 64, "I", BLOCKS - 1), "outside")
        self.caught(self.inode("/small", 120, "I", BLOCKS - 1), "outside")
        self.caught(self.inode("/small", 124, "I", 1), "after the pointers")
        self.caught(self.inode("/small", 64, "I", 5), "outside")
        self.caught(self.inode("/small", 64, "I", self.field("/d/big", 64, "I")), "used twice")
        self.caught(self.inode("/d/f07", 0, "I", 0) if "/d/f07" in self.inos else
                    self.inode("/d/f08", 0, "I", 0), "free")

    def test_free_slots_stay_clean(self):
        free = max(self.inos.values()) + 3
        self.caught(self.inode(free, 16, "Q", 5), "free slot")
        self.caught(self.inode(free, 52, "I", 5, seal=False), "CRC")
        self.assertEqual(self.inode(free, 52, "I", 5), [])      # only a generation: was used once

    def test_unreachable(self):
        def drop(data):
            at = data.index(b"e\0") - 8
            data[at:at + 264] = bytes(264)
        self.caught(self.directory("/d", drop), "not reachable")

    def test_directory_blocks(self):
        def edit(offset, value):
            def change(data):
                data[offset:offset + len(value)] = value
            return change
        self.caught(self.directory("/d", edit(9, b"X"), seal=False), "CRC")
        self.caught(self.directory("/d", edit(0, struct.pack("<I", 200))), "free inode")
        self.caught(self.directory("/d", edit(0, struct.pack("<I", 60000))), "no such inode")
        self.caught(self.directory("/d", edit(4, b"\x08")), "type")
        self.caught(self.directory("/d", edit(5, b"\0")), "name")
        self.caught(self.directory("/d", edit(6, b"\1")), "entry")
        self.caught(self.directory("/d", edit(8 + 100, b"z")), "name")
        self.caught(self.directory("/d", edit(8, b"/")), "name")
        self.caught(self.directory("/d", edit(8, b"\0")), "name")
        self.caught(self.directory("/d", edit(8, b".")), "name")
        self.caught(self.directory("/d", edit(3960, b"z")), "after the entries")

        def twice(data):
            data[264 + 8:264 + 264] = data[8:264]
            data[264 + 5] = data[5]
        self.caught(self.directory("/d", twice), "twice")


class MakesUpCalls(unittest.TestCase):
    def test_everything_fits_on_the_disk(self):
        """Files that are still open take space although their names are gone."""
        for seed in *range(40), 809, 1067:
            world = Namespace()
            for op in random_ops(random.Random(seed), 300, room=682, more=True):
                world.apply(op)
                live = {*world.names.values(), *world.opened.values()}
                blocks = sum(len(n[2]) // 4096 + 1 + (len(n[2]) > 12 * 4096) for i, n in world.nodes.items()
                             if i in live and n[0] == "f")
                self.assertLess(blocks, 600, "seed %d" % seed)


class History_(unittest.TestCase):
    OPS = [("create", "/a"), ("write", "/a", 0, b"x" * 9000), ("fsync", "/a"), ("write", "/a", 9000, b"y"),
           ("rename", "/a", "/b"), ("write", "/b", 0, b"z" * 8192)]

    def where(self, tree):
        return History(self.OPS).locate(tree)

    def test_every_state_is_found(self):
        world = Namespace()
        for done, op in enumerate(self.OPS, 1):
            world.apply(op)
            self.assertIn(done, self.where(world.snapshot()))

    def test_part_of_a_write_counts_as_before_it(self):
        def only(path, data):
            return {"/": ("d", 0o755), path: ("f", 0o644, data, path)}
        self.assertEqual(self.where(only("/a", b"x" * 4096)), [1])
        self.assertEqual(self.where(only("/b", b"z" * 4096 + b"x" * 4904 + b"y")), [5])
        self.assertEqual(self.where(only("/a", b"x" * 4095 + b"!")), [])
        self.assertEqual(self.where(only("/b", b"x" * 4096 + b"z" * 4096 + b"x" * 808 + b"y")), [])
        self.assertEqual(self.where(only("/c", b"")), [])

    def test_part_of_a_write_to_an_open_file_without_its_old_name(self):
        """The file is still there under another name, and a new file may have the old one."""
        ops = [("create", "/a"), ("link", "/a", "/z"), ("open", "/a"), ("unlink", "/a"), ("create", "/a", 0o600),
               ("write", "/a", 0, b"x" * 9000)]
        part = {"/": ("d", 0o755), "/a": ("f", 0o600, b"", "/a"), "/z": ("f", 0o644, b"x" * 4096, "/z")}
        self.assertEqual(History(ops).locate(part), [5])
        part["/a"], part["/z"] = ("f", 0o600, b"x" * 4096, "/a"), ("f", 0o644, b"", "/z")
        self.assertEqual(History(ops).locate(part), [])

    def test_what_must_survive(self):
        history = History(self.OPS)
        self.assertEqual([history.floor(n) for n in range(7)], [0, 1, 1, 2, 2, 5, 5])

    def test_fsync_waits_for_its_own_file(self):
        history = History([("create", "/a"), ("create", "/b"), ("write", "/a", 0, b"a"), ("write", "/b", 0, b"b"),
                           ("fsync", "/a"), ("write", "/a", 1, b"a"), ("fsync", "/b"), ("sync",)])
        self.assertEqual([history.floor(n) for n in range(9)], [0, 1, 2, 2, 2, 3, 3, 4, 8])


class Crowd_(unittest.TestCase):
    """Two threads. Each of their calls comes with the time when it began and when it returned."""

    def judge(self, first, second, seen, done):
        """The verdict on a disk where the files and the page are as after these numbers of calls:
        ((files, page) of the first, (files, page) of the second)."""
        ops, times = [[c[:-1] for c in mine] for mine in (first, second)], [[c[-1] for c in mine] for mine in (first, second)]
        start = Namespace.of({"/": ("d", 0o755), "/~": ("f", 0o644, bytes(SHARE), "/~")})
        crowd = Crowd(ops, [start, start], times, [bytes(PAGE)] * 2)
        found = [history._index[frozenset(history.states[k].items())] for history, (k, _) in zip(crowd.histories, seen)]
        pages = []
        for mine, contents, (_, k) in zip(ops, crowd.pages, seen):
            page = bytes(PAGE)
            for op in mine[:k]:
                page = crowd.changed(page, op)
            pages.append(contents[page])
        return crowd.accept((found, pages), (*done, False))

    def test_what_began_after_another_call_had_returned_is_not_there_without_it(self):
        write, create = ("write", "/~", 0, b"x"), ("create", "/a")
        self.assertIn("began later", self.judge([(*write, (1, 2))], [(*create, (3, 4))], ((0, 0), (1, 1)), (1, 1)))
        self.assertIsNone(self.judge([(*write, (1, 3))], [(*create, (2, 4))], ((0, 0), (1, 1)), (1, 1)))
        self.assertIsNone(self.judge([(*write, (1, 2))], [(*create, (3, 4))], ((1, 1), (1, 1)), (1, 1)))

    def test_an_fsync_saves_what_others_have_written_to_the_file(self):
        write, fsync = ("write", "/~", 0, b"x"), ("fsync", "/~")
        self.assertIn("fsync", self.judge([(*write, (1, 2))], [(*fsync, (3, 4))], ((0, 0), (1, 1)), (1, 1)))
        self.assertIsNone(self.judge([(*write, (1, 2))], [(*fsync, (3, 4))], ((0, 0), (0, 0)), (1, 0)))

    def test_an_fsync_saves_the_stores_before_it(self):
        store, fsync = ("store", "/=", 0, b"x"), ("fsync", "/=")
        for save in fsync, ("sync",):
            self.assertIn("stored", self.judge([(*store, (1, 2))], [(*save, (3, 4))], ((1, 0), (1, 1)), (1, 1)))
            self.assertIsNone(self.judge([(*store, (1, 2))], [(*save, (3, 4))], ((1, 1), (1, 1)), (1, 1)))
            self.assertIsNone(self.judge([(*store, (3, 4))], [(*save, (1, 2))], ((1, 0), (1, 1)), (1, 1)))

    def test_a_store_that_was_undone_is_not_there_after_an_fsync(self):
        calls = [("store", "/=", 0, b"x", (1, 2)), ("store", "/=", 0, b"\0", (3, 4)), ("fsync", "/=", (5, 6))]
        self.assertIsNone(self.judge(calls, [], ((3, 0), (0, 0)), (3, 0)))
        self.assertIn("stored", self.judge(calls, [], ((3, 1), (0, 0)), (3, 0)))
        self.assertIsNone(self.judge(calls, [], ((2, 1), (0, 0)), (2, 0)))

    def test_stores_beyond_the_end_do_not_count(self):
        page = b"x" * 100
        self.assertEqual(Crowd.changed(page, ("store", "/=", 100, b"y")), page)
        self.assertEqual(Crowd.changed(page, ("write", "/=", 101, b"y")), page + b"\0y")
        self.assertEqual(Crowd.changed(page, ("truncate", "/=", 102)), page + b"\0\0")
        self.assertEqual(Crowd.changed(page, ("fsync", "/=")), page)


_formatted = toyfs.Disk(BLOCKS)
toyfs.mkfs(_formatted)


def record(ops, fault=None):
    disk = toyfs.Disk(BLOCKS, _formatted.image)
    fs = toyfs.ToyFS(disk, fault)
    for done, op in enumerate(ops, 1):
        getattr(fs, op[0])(*op[1:])
        disk.log.mark(done)
    return disk.log


def explore(seed, fault=None, length=150):
    ops = random_ops(random.Random(seed), length)

    def mount(image):
        disk = toyfs.Disk(BLOCKS, image)
        toyfs.ToyFS(disk, fault)
        return disk.log
    return Explorer(record(ops, fault), [History(ops)], seed=seed, mount=mount, mounts=15).run()


class FindsLostData(unittest.TestCase):
    def test_a_correct_filesystem_has_no_findings(self):
        for seed in range(4):
            report = explore(seed)
            self.assertEqual(report.findings[:3], [])
            self.assertGreater(report.states, 1000)
            self.assertGreater(report.distinct, 50)

    def test_every_fault_is_found(self):
        for fault in toyfs.FAULTS:
            with self.subTest(fault):
                self.assertTrue(any(explore(seed, fault).findings for seed in range(6)), fault)

    def test_a_commit_block_without_its_transaction_is_called_damage(self):
        """Copies are checked with another polynomial than the blocks inside end in, or old ones would pass."""
        self.assertTrue(any("committed, but the copy" in f.what
                            for seed in range(6) for f in explore(seed, "no-body-flush").findings))

    def test_a_flush_covers_only_what_was_answered_before_it(self):
        """A driver that sends the flush too early is caught even if the disk got everything."""
        ops = random_ops(random.Random(1), 60)
        log = record(ops)
        late = Recording(log.base, log.blocks)
        late.marks, late.flushes = log.marks, log.flushes
        ends = {f[0]: f for f in log.flushes}
        late.writes = [(sent, answered + 1.5 if answered + 1 in ends else answered, offset, data)
                       for sent, answered, offset, data in log.writes]
        report = Explorer(late, [History(ops)]).run()
        self.assertTrue(any("damaged" in f.what for f in report.findings))
        self.assertTrue(any("lost" in f.what for f in report.findings))

    def test_every_kind_of_flush_is_missed(self):
        for kind in FORGETTABLE:
            with self.subTest(kind):
                ops = [random_ops(random.Random(seed), 150) for seed in range(6)]
                self.assertTrue(any(Explorer(without_flushes(record(o), kind), [History(o)]).run().findings
                                    for o in ops))


class RunsTheRealCrate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        real.build()

    def test_little_memory_makes_it_read_again_and_loses_nothing(self):
        plenty = real.explore(3, count=120)
        short = real.explore(3, count=120, pages=60)
        self.assertEqual((plenty.findings, plenty.again), ([], 0))
        self.assertEqual(short.findings, [])
        self.assertGreater(short.again, 50)

    def test_calls_that_ran_out_of_memory_are_made_again(self):
        report = real.explore(3, count=120, pages=20)
        self.assertEqual(report.findings, [])
        self.assertGreater(report.refused, 0)

    def test_threads_lose_nothing(self):
        report = real.explore(3, count=40, threads=3, lives=2)
        self.assertEqual(report.findings, [])
        self.assertEqual(real.explore(4, count=40, threads=3, pages=60).findings, [])

    def test_threads_and_a_flush_that_was_never_sent(self):
        for kind in "body", "commit", "home":
            with self.subTest(kind):
                self.assertTrue(real.explore(3, count=40, threads=3, forget=kind).findings)

    def test_the_same_seed_gives_the_same_run(self):
        calls = [[("create", "/%d" % i), ("write", "/%d" % i, 0, b"x" * 9000), ("sync",)] for i in range(3)]
        disk = real.formatted(BLOCKS)
        one, same, other = (real.Run(disk, BLOCKS, calls, seed=seed).times for seed in (5, 5, 6))
        self.assertEqual(one, same)
        self.assertNotEqual(one, other)


class KnowsWhatProgramsDo(unittest.TestCase):
    """The calls of busybox, taken from strace on this machine."""

    def test_commands_become_calls(self):
        script = Script(["mkdir -p $D/a/b", "echo hello > $D/a/one; echo more >> $D/a/one",
                         "cat $D/a/one $D/a/one > $D/two", "cp $D/two $D/a/three",
                         "dd if=/bin/busybox of=$D/two bs=3 seek=2 count=2 conv=notrunc", "mv $D/two $D/a/b/four",
                         "ln $D/a/one $D/uno; ln -s a/one $D/link", "truncate -s 5000 $D/uno; chmod 600 $D/uno",
                         "head -c 50000 /dev/zero | tr '\\0' x > $D/big", "sync", "rm $D/a/three; rmdir $D/a/b",
                         "rm $D/a/b/four; rmdir $D/a/b"])
        self.assertEqual(script.ops[:5], [("mkdir", "/a", 0o755), ("mkdir", "/a/b", 0o755),
                                          ("create", "/a/one", 0o644), ("write", "/a/one", 0, b"hello\n"),
                                          ("write", "/a/one", 6, b"more\n")])
        end = script.states[-1]
        self.assertEqual(end["/uno"], ("f", 0o600, b"hello\nmore\n".ljust(5000, b"\0"), "/a/one"))
        self.assertEqual(end["/a/one"], end["/uno"])
        self.assertEqual(end["/link"][2], b"a/one")
        self.assertEqual(end["/big"][2], b"x" * 50000)
        self.assertNotIn("/a/b", end)
        self.assertEqual(sorted(script.marks), list(range(13)))
        self.assertEqual(script.marks[12], len(script.ops))
        self.assertEqual(script.floor(script.marks[2]), 3)

    def test_what_is_written_after_the_last_name_is_gone_is_not_seen(self):
        script = Script(["exec 3> $D/a; echo one >&3; rm $D/a; echo two >&3; echo new > $D/a; echo three >&3; exec 3>&-"])
        self.assertEqual([op[0] for op in script.ops], ["create", "write", "unlink", "create", "write"])
        self.assertEqual(script.states[-1]["/a"][2], b"new\n")

    def test_what_is_written_after_one_of_two_names_is_gone_is_seen_under_the_other(self):
        script = Script(["echo old > $D/a; ln $D/a $D/z", "exec 3> $D/a; echo 1 >&3; rm $D/a; echo 2 > $D/a; echo 3 >&3; "
                         "mv $D/a $D/b; echo 4 >&3; exec 3>&-",
                         "exec 3>> $D/b; ln $D/b $D/c; mv $D/z $D/b; echo 5 >&3; exec 3>&-"])
        self.assertEqual({p: n[2] for p, n in script.states[-1].items() if p != "/"},
                         {"/b": b"1\n3\n4\n", "/c": b"2\n5\n"})

    def test_random_scripts_agree_with_the_real_files(self):
        for seed in range(3):
            script = Script.random(seed, 40)                    # raises if the calls do not explain the files
            self.assertGreater(len(script.ops), 40)

    def test_ledger_knows_every_batch(self):
        batches = sql_batches(5, 12)
        ledger = Ledger(batches)
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "x.db")
            con = sqlite3.connect(path, isolation_level=None)
            self.assertEqual(ledger.look(path), 0)
            for n, batch in enumerate(batches, 1):
                con.executescript(batch)
                self.assertEqual(ledger.look(path), n)
            con.execute("DELETE FROM entry WHERE rowid = (SELECT max(rowid) FROM entry)")
            self.assertIn("not the contents after any batch", ledger.look(path))
            con.close()
            with open(path, "r+b") as f:
                f.seek(4096)
                f.write(b"\xff" * 4096)
            self.assertIsInstance(ledger.look(path), str)
        self.assertIsNone(ledger.accept(3, 3))
        self.assertIsNone(ledger.accept(4, 3))
        self.assertIn("lost", ledger.accept(2, 3))


class KnowsWhatTheBankDoes(unittest.TestCase):
    def test_the_command_fits_on_a_line_of_the_console(self):
        for mode in ("wal", "delete"):
            bank = Bank(1, 8, mode)
            self.assertLess(len(bank.command(bank.everything)), 800)


class KnowsWhatMapsSaves(unittest.TestCase):
    """One thread, and what is in its pages after a cut."""

    def judge(self, counter, up, said):
        pages = [counter.to_bytes(PAGE, "little")] + [bytes([i in up]) * PAGE for i in range(FLAGS)]
        maps = Maps(1, 1, 50)
        return maps.accept(maps.look(b"".join(pages)[:-100]), maps.reported(said))

    def test_what_may_be_there(self):
        self.assertIsNone(self.judge(0, [], b""))
        self.assertIsNone(self.judge(9, [], b"@@M0-9-M0-9;\n"))
        self.assertIsNone(self.judge(9, [10 % FLAGS], b"@@M0-9-M0-9;\n"))
        self.assertIsNone(self.judge(10, [10 % FLAGS], b"@@M0-9-M0-9;\n"))

    def test_what_may_not(self):
        self.assertIn("is at 8", self.judge(8, [], b"@@M0-9-M0-9;\n"))
        self.assertIn("flags", self.judge(9, [9 % FLAGS], b"@@M0-9-M0-9;\n"))
        self.assertIn("flags", self.judge(10, [9 % FLAGS], b"@@M0-9-M0-9;\n"))
        self.assertIsNone(self.judge(8, [], b"@@M0-8-M0-8;\n@@M0-9-M1-9;\n"))

    def test_the_program_does_what_it_says(self):
        with tempfile.TemporaryDirectory() as work:
            maps = Maps(2, 2, 12)
            maps.program(work + "/maps")
            out = subprocess.run([work + "/maps", work + "/file", "2", "2", "12"], capture_output=True, check=True).stdout
            self.assertEqual(maps.reported(out), maps.everything)
            with open(work + "/file", "rb") as f:
                self.assertEqual(maps.look(f.read()), [(12, [])] * 4)


class KnowsWhatOverlapLeaves(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """The program on this machine, up to the middle of its last file."""
        cls.oracle = Overlap(3, 20, seed=5)
        with tempfile.TemporaryDirectory() as work:
            cls.oracle.program(work + "/program")
            out = subprocess.run([work + "/program", work + "/overlap", "3", "20", "5"], check=True, stdout=subprocess.PIPE).stdout
            assert cls.oracle.reported(out) == cls.oracle.everything
            names = [name for name in os.listdir(work) if name.startswith("overlap-")]
            assert names == ["overlap-2"], names
            with open(work + "/overlap-2", "rb") as f:
                cls.end = f.read()

    def test_what_is_there_in_the_end(self):
        self.assertIsNone(self.oracle.accept({2: self.end}, self.oracle.everything))
        self.assertIsNone(self.oracle.accept({}, None))
        self.assertIn("gone", self.oracle.accept({}, self.oracle.everything))

    def test_a_region_as_it_was_before(self):
        before = self.oracle.region(1, 2)[3] + self.end[2 * REGION * PAGE:]
        found = {2: self.end[:REGION * PAGE] + before}
        self.assertIsNone(self.oracle.accept(found, (20, 19, 20)))
        self.assertIn("lost: the region of thread 1", self.oracle.accept(found, (20, 20, 20)))

    def test_part_of_the_next_write_but_only_from_its_start(self):
        old, new = self.oracle.region(0, 2)[3:]
        at, length = self.oracle.write(0, 20)
        middle = (at // PAGE + 1 + length // PAGE // 2) * PAGE
        self.assertTrue(at < middle < at + length and old != new)
        for part, fine in ((new[:middle] + old[middle:], True), (old[:middle] + new[middle:], False),
                           (new[:middle + 9] + old[middle + 9:], False)):
            self.assertEqual(self.oracle.accept({2: part + self.end[REGION * PAGE:]}, (19, 20, 20)) is None, fine)

    def test_pages_of_the_tail_that_belong_elsewhere(self):
        pages = [self.end[at:at + PAGE] for at in range(0, len(self.end), PAGE)]
        k = next(k for k in range(3 * REGION, len(pages) - 1) if pages[k][-1] and pages[k + 1][-1])
        pages[k:k + 2] = pages[k + 1], pages[k]
        self.assertIn("page %d of the tail" % (k - 3 * REGION),
                      self.oracle.accept({2: b"".join(pages)}, self.oracle.everything))


class RecordsWhatQemuDoes(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.image = os.path.join(self.dir.name, "disk.img")
        with open(self.image, "wb") as f:
            f.write(b"\x11" * (1 << 20))

    def qemu_io(self, disk, *commands):
        argv = ["qemu-io", "-f", "raw", "-t", "writeback"]
        for command in commands:
            argv += ["-c", command]
        return subprocess.run(argv + [disk.url], capture_output=True, text=True, timeout=60)

    def test_writes_flushes_and_their_order(self):
        with RecordingDisk(self.image, self.dir.name) as disk:
            got = self.qemu_io(disk, "write -P 0x22 4096 8192", "flush", "write -P 0x33 512 512",
                               "read -P 0x22 4096 8192", "read -P 0x33 512 512", "read -P 0x11 0 512")
            self.assertEqual((got.returncode, got.stderr), (0, ""))
            self.assertNotIn("fail", got.stdout)
        log = disk.log
        self.assertEqual([(w[2], w[3]) for w in log.writes], [(4096, b"\x22" * 8192), (512, b"\x33" * 512)])
        self.assertLess(log.writes[0][1], log.flushes[0][0])
        self.assertLess(log.flushes[0][1], log.writes[1][0])
        self.assertEqual(log.base(0), b"\x11" * 4096)
        with open(self.image, "rb") as f:
            self.assertEqual(f.read(), b"\x11" * (1 << 20))             # the original is never touched

    def test_blocks_that_the_guest_had_to_read_again(self):
        """Tells whether a guest dropped blocks from its cache: it reads what it has read or written before."""
        with RecordingDisk(self.image, self.dir.name) as disk:
            self.qemu_io(disk, "write 4096 4096", "read 8192 8192")
            disk.log.mark("prompt")
            self.assertEqual(disk.log.read_again("prompt"), 0)
            self.qemu_io(disk, "read 20480 4096", "read 4096 8192", "read 65536 4096", "read 65536 4096")
        self.assertEqual(disk.log.read_again("prompt"), 3)
        part, _ = disk.log.part(4096, 8)                                # 65536 is behind its end
        self.assertEqual(part.read_again("prompt"), 2)

    def test_answers_can_come_late_and_shuffled(self):
        with RecordingDisk(self.image, self.dir.name, hold=0.05, seed=1) as disk:
            got = self.qemu_io(disk, *["aio_write -P %d %d 4096" % (i + 1, i * 8192) for i in range(8)], "aio_flush",
                               "read -P 3 16384 4096")
            self.assertEqual((got.returncode, got.stderr), (0, ""))
        order = [w[2] for w in sorted(disk.log.writes, key=lambda w: w[1])]
        self.assertEqual(len(order), 8)
        self.assertNotEqual(order, sorted(order))
        self.assertGreater(sum(w[0] < disk.log.writes[0][1] for w in disk.log.writes), 1)

    def test_a_killed_machine_leaves_unanswered_writes(self):
        with RecordingDisk(self.image, self.dir.name, hold=30) as disk:
            io = subprocess.Popen(["qemu-io", "-f", "raw", "-t", "writeback", "-c", "write 0 4096", disk.url],
                                  stdout=subprocess.DEVNULL)
            for _ in range(200):
                if disk.log.writes:
                    break
                time.sleep(0.02)
            io.kill()
            io.wait()
        self.assertEqual([w[1] for w in disk.log.writes], [float("inf")])


if __name__ == "__main__":
    unittest.main()

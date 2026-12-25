"""Read an ONDOL filesystem and check every rule of docs/FS.md.

Written from the document alone, without looking at the fs crate, so that a
misreading on either side shows up as a disagreement. Nothing is ever written:
committed transactions are replayed in memory, the way a mount would.
"""
import struct
import zlib

BLOCK = 4096
ZERO = bytes(BLOCK)
KINDS = {0o010000, 0o020000, 0o040000, 0o060000, 0o100000, 0o120000, 0o140000}
DIR, REG, LNK = 0o040000, 0o100000, 0o120000
SUPER_MAGIC, HEAD_MAGIC, TXN_MAGIC, COMMIT_MAGIC = b"ONDOLFS1", b"ONDOLJHD", b"ONDOLTXN", b"ONDOLCMT"
MAX_FILE_BLOCKS = 12 + 1024 + 1024 ** 2 + 1024 ** 3


def _table():
    table = []
    for n in range(256):
        for _ in range(8):
            n = n >> 1 ^ (0x82F63B78 if n & 1 else 0)
        table.append(n)
    return table


_TABLE = _table()


def crc32c(data, crc=0):
    crc ^= 0xFFFFFFFF
    table = _TABLE
    for byte in data:
        crc = table[(crc ^ byte) & 255] ^ crc >> 8
    return crc ^ 0xFFFFFFFF


def copy_crc(block):
    """The checksum of a copy in the journal: CRC-32 as in zlib, not CRC-32C.

    Inode and directory blocks end in their own CRC-32C, which makes the CRC-32C
    of the whole block a constant: an old copy would pass for the new one.
    """
    return zlib.crc32(block)


def u32(data, at):
    return int.from_bytes(data[at:at + 4], "little")


class Unreadable(Exception):
    """Nothing can be mounted here."""


class Super:
    def __init__(self, data):
        (self.version, self.block, self.blocks, self.journal, self.jlen, self.bitmap, self.bitmap_len, self.itab,
         self.itab_len, self.inodes, self.data, self.zero) = struct.unpack_from("<12I", data, 8)
        self.uuid, self.made = data[56:72], struct.unpack_from("<q", data, 72)[0]
        # Version 1 had no commit block: a transaction counted when all of its checksums were right.
        self.around = 2 if self.version > 1 else 1      # blocks of a transaction besides the copies
        self.max_txn = min(500, self.jlen // 2 - self.around)

    @staticmethod
    def valid(data):
        return data[:8] == SUPER_MAGIC and u32(data, 124) == crc32c(data[:124])

    def complaints(self, room):
        n = self.blocks
        jlen, inodes = min(max(n // 16, 256), 2048), max((n // 4 + 15) // 16 * 16, 64)
        bitmap = 3 + jlen
        itab = bitmap + (n + 32767) // 32768
        data = itab + inodes // 16
        want = dict(version=min(max(self.version, 1), 2), block=BLOCK, journal=3, jlen=jlen, bitmap=bitmap, bitmap_len=itab - bitmap,
                    itab=itab, itab_len=data - itab, inodes=inodes, data=data, zero=0)
        for name, value in want.items():
            if getattr(self, name) != value:
                yield "superblock: %s is %d, not %d" % (name, getattr(self, name), value)
        if not 1024 <= n <= room:
            yield "superblock: %d blocks in a partition of %d" % (n, room)


class Inode:
    __slots__ = ("ino", "raw", "mode", "nlink", "uid", "gid", "size", "times", "blocks", "generation", "parent",
                 "rdev", "direct", "problems")

    def __init__(self, ino, raw):
        self.ino, self.raw = ino, raw
        (self.mode, self.nlink, self.uid, self.gid, self.size, atime, mtime, ctime, self.blocks, self.generation,
         self.parent, self.rdev) = struct.unpack_from("<4IQ3q4I", raw)
        self.times = (atime, mtime, ctime)
        self.direct = [(i, b) for i, b in enumerate(struct.unpack_from("<12I", raw, 64)) if b]
        self.problems = self._complaints()

    kind = property(lambda self: self.mode & 0o170000)

    def _complaints(self):
        if self.raw == ZERO[:256]:
            return []
        if u32(self.raw, 252) != crc32c(self.raw[:252], crc32c(struct.pack("<I", self.ino))):
            return ["inode %d: wrong CRC" % self.ino]
        if not self.mode:
            if any(self.raw[:52]) or any(self.raw[56:252]):
                return ["inode %d: a free slot is not zero" % self.ino]
            return []
        if self.kind not in KINDS or self.mode >> 16:
            return ["inode %d: mode %o" % (self.ino, self.mode)]
        return []


class Node:
    """What a path leads to."""

    def __init__(self, vol, inode):
        self.inode, self._vol = inode, vol
        for name in ("ino", "mode", "nlink", "uid", "gid", "size", "times", "rdev", "kind"):
            setattr(self, name, getattr(inode, name))

    @property
    def target(self):
        if self.size <= 132:
            return self.inode.raw[120:120 + self.size]
        return self.data()

    def data(self):
        out, at = [], 0
        for index, block in self._vol.map[self.ino]:
            if index > at:
                out.append(bytes((index - at) * BLOCK))
            out.append(self._vol.read(block))
            at = index + 1
        data = b"".join(out)
        return data[:self.size] + bytes(self.size - len(data[:self.size]))


_inode_blocks, _dir_blocks, _pointers = {}, {}, {}


class Volume:
    """A partition seen through read(block) -> 4096 bytes, after replaying its journal in memory."""

    def __init__(self, read, room, replay=True):
        self._disk, self.room, self.problems = read, room, []
        self.replayed, self.first_seq, self.last_seq, self.transactions = {}, None, None, 0
        self.inodes, self.orphans, self._walked = {}, [], False
        self.map, self.extra = {}, {}           # ino -> [(index in the file, block)], [indirect blocks]
        self.sb = self._superblock()
        if replay:
            self._replay()

    def read(self, block):
        got = self.replayed.get(block)
        return self._disk(block) if got is None else got

    def _superblock(self):
        first, last = self._disk(0), None
        if Super.valid(first):
            sb = Super(first)
            self.problems += sb.complaints(self.room)
            if self.problems:
                raise Unreadable(self.problems[0])
            last = self._disk(sb.blocks - 1)
        else:
            self.problems.append("superblock: block 0 is damaged")
            last = self._disk(self.room - 1)
            if not Super.valid(last):
                raise Unreadable("superblock: neither copy is good")
            sb = Super(last)
        if last != first:
            self.problems.append("superblock: the two copies differ")
        if any(first[128:]) or any(first[80:124]):
            self.problems.append("superblock: not zero after the fields")
        return sb

    def _headers(self):
        """[(generation, tail sequence number, tail position)] of the good journal headers."""
        for block in (1, 2):
            data = self._disk(block)
            if (data[:8] == HEAD_MAGIC and data[8:24] == self.sb.uuid
                    and u32(data, 124) == crc32c(data[:124])):
                gen, seq, at = struct.unpack_from("<QQI", data, 24)
                yield gen, seq, at

    def _replay(self):
        sb, headers = self.sb, sorted(self._headers())
        if not headers:
            raise Unreadable("no good journal header")
        if len(headers) == 2 and headers[0][0] == headers[1][0]:
            self.problems.append("journal header: both have generation %d" % headers[0][0])
        _, seq, at = headers[-1]
        if at >= sb.jlen:
            raise Unreadable("journal header: tail at %d of %d" % (at, sb.jlen))
        self.first_seq = seq
        while True:
            found = self._transaction(seq, at)
            if not found:
                break
            self.replayed.update(found)
            self.transactions += 1
            seq, at = seq + 1, (at + sb.around + len(found)) % sb.jlen
        self.last_seq = seq - 1

    def _transaction(self, seq, at):
        sb = self.sb
        head = self._disk(sb.journal + at)
        if head[:8] != TXN_MAGIC or head[8:24] != sb.uuid or struct.unpack_from("<Q", head, 24)[0] != seq:
            return None
        if u32(head, 4092) != _head_crc(head):
            return None
        n = u32(head, 32)
        if sb.version > 1 and not self._committed(head, self._disk(sb.journal + (at + 1 + n) % sb.jlen)):
            return None
        if not 1 <= n <= sb.max_txn:
            self.problems.append("transaction %d: %d blocks" % (seq, n))
            return None
        table, found = struct.unpack_from("<%dI" % (2 * n), head, 64), {}
        for i in range(n):
            home, crc = table[2 * i], table[2 * i + 1]
            copy = self._disk(sb.journal + (at + 1 + i) % sb.jlen)
            if copy_crc(copy) != crc:
                if sb.version > 1:
                    self.problems.append("transaction %d: committed, but the copy of block %d is damaged" % (seq, home))
                return None
            if not sb.bitmap <= home < sb.blocks - 1:
                self.problems.append("transaction %d: writes block %d" % (seq, home))
            if home in found:
                self.problems.append("transaction %d: block %d twice" % (seq, home))
            found[home] = copy
        return found

    def _committed(self, head, block):
        """Is this the commit block of the transaction with this header?"""
        if block[:8] != COMMIT_MAGIC or u32(block, 124) != crc32c(block[:124]):
            return False
        # magic, uuid, seq, n, the CRC of the header, time
        if block[8:36] != head[8:36] or block[36:40] != head[4092:] or block[40:48] != head[40:48]:
            return False
        if any(block[48:124]) or any(block[128:512]):       # the other sectors may still be old
            self.problems.append("commit block: not zero after the fields")
        return True

    # -- the tree -----------------------------------------------------------

    def check(self):
        """Everything that is wrong, as sentences. Files deleted while open are in self.orphans."""
        if self._walked:
            return self.problems
        self._walked = True
        sb, say = self.sb, self.problems.append
        for i in range(sb.itab_len):
            data = self.read(sb.itab + i)
            if data == ZERO:
                continue
            key = (i, data)
            slots = _inode_blocks.get(key)
            if slots is None:
                slots = _inode_blocks[key] = [Inode(i * 16 + s + 1, data[s * 256:s * 256 + 256]) for s in range(16)]
            for inode in slots:
                self.problems += inode.problems
                if inode.mode and not inode.problems:
                    self.inodes[inode.ino] = inode
        owner = {}
        for ino, inode in self.inodes.items():
            self._map(inode)
            for block in [b for _, b in self.map[ino]] + self.extra[ino]:
                if block in owner:
                    say("block %d is used twice, by inodes %d and %d" % (block, owner[block], ino))
                owner[block] = ino
        self._bitmap(owner)
        self._names()
        return self.problems

    def _pointer(self, inode, block):
        if self.sb.data <= block < self.sb.blocks - 1:
            return True
        self.problems.append("inode %d: block %d is outside the data area" % (inode.ino, block))
        return False

    def _indirect(self, inode, block):
        if not block or not self._pointer(inode, block):
            return
        self.extra[inode.ino].append(block)
        data = self.read(block)
        found = _pointers.get(data)
        if found is None:
            found = _pointers[data] = [(i, b) for i, b in enumerate(struct.unpack("<1024I", data)) if b]
        yield from found

    def _map(self, inode):
        say, ino, size, kind = self.problems.append, inode.ino, inode.size, inode.kind
        extra = self.extra[ino] = []
        blocks = self.map[ino] = [(i, b) for i, b in inode.direct if self._pointer(inode, b)]

        def walk(table, depth, first):
            for i, block in self._indirect(inode, table):
                if depth > 1:
                    walk(block, depth - 1, first + i * 1024 ** (depth - 1))
                elif self._pointer(inode, block):
                    blocks.append((first + i, block))
        first = 12
        for depth, table in enumerate(struct.unpack_from("<%dI" % (2 if kind == LNK else 3), inode.raw, 112), 1):
            walk(table, depth, first)
            first += 1024 ** depth
        if kind != LNK and any(inode.raw[124:252]):
            say("inode %d: not zero after the pointers" % ino)
        if len(blocks) + len(extra) != inode.blocks:
            say("inode %d: block count is %d, but it has %d" % (ino, inode.blocks, len(blocks) + len(extra)))
        end = (size + BLOCK - 1) // BLOCK
        if end > MAX_FILE_BLOCKS:
            say("inode %d: size %d is too big" % (ino, size))
        if kind == LNK:
            if not 1 <= size <= 4095:
                say("inode %d: a link target of %d bytes" % (ino, size))
            elif size <= 132 and blocks:
                say("inode %d: a short target with a block" % ino)
            elif size > 132 and [i for i, _ in blocks] != [0]:
                say("inode %d: a long target without its block" % ino)
            elif b"\0" in Node(self, inode).target or size <= 132 and any(inode.raw[120 + size:252]):
                say("inode %d: size does not fit the target" % ino)
        elif kind not in (REG, DIR) and (size or blocks):
            say("inode %d: a special file with contents" % ino)
        for i, block in blocks:
            if i >= end:
                say("inode %d: block %d is past the end (size %d)" % (ino, i, size))
            elif i == size // BLOCK and any(self.read(block)[size % BLOCK:]):
                say("inode %d: bytes past the end (size %d) are not zero" % (ino, size))
        if kind == DIR:
            if size % BLOCK:
                say("inode %d: directory size %d" % (ino, size))
            if [i for i, _ in blocks] != list(range(end)):
                say("inode %d: a hole in a directory" % ino)
        elif inode.parent:
            say("inode %d: not a directory but has parent %d" % (ino, inode.parent))

    def _bitmap(self, owner):
        sb = self.sb
        have = bytearray().join(self.read(sb.bitmap + i) for i in range(sb.bitmap_len))
        want = bytearray(b"\0" * (sb.blocks // 8) + b"\xff" * (len(have) - sb.blocks // 8))
        if sb.blocks % 8:
            want[sb.blocks // 8] = 0xFF << sb.blocks % 8 & 0xFF
        want[:sb.data // 8] = b"\xff" * (sb.data // 8)
        for block in [sb.blocks - 1, *range(sb.data // 8 * 8, sb.data), *owner]:
            want[block >> 3] |= 1 << (block & 7)
        if have == want:
            return
        for at, (a, b) in enumerate(zip(have, want)):
            for bit in range(8) if a != b else ():
                block = at * 8 + bit
                if (a ^ b) >> bit & 1:
                    self.problems.append(
                        "bitmap: block %d of inode %d is free in the bitmap" % (block, owner[block]) if block in owner
                        else "bitmap: block %d is leaked" % block if sb.data <= block < sb.blocks - 1
                        else "bitmap: the bit of block %d must be 1" % block)

    def entries(self, inode):
        """[(name, ino, type)] of a directory."""
        out = []
        for _, block in self.map[inode.ino]:
            key = (inode.ino, self.read(block))
            got = _dir_blocks.get(key)
            if got is None:
                got = _dir_blocks[key] = _directory(*key)
            out += got[0]
            self.problems += got[1]
        return out

    def _names(self):
        say, inodes = self.problems.append, self.inodes
        if 1 not in inodes or inodes[1].kind != DIR:
            return say("there is no root directory")
        links, parents, children = dict.fromkeys(inodes, 0), {1: 1}, dict.fromkeys(inodes, 0)
        self._entries = {}
        for ino, inode in inodes.items():
            if inode.kind != DIR:
                continue
            names = self._entries[ino] = {}
            for name, child, kind in self.entries(inode):
                where = "directory %d: %r" % (ino, name)
                if name in names:
                    say(where + " is there twice")
                names[name] = child
                if not 1 <= child <= self.sb.inodes:
                    say(where + ": no such inode as %d" % child)
                elif child not in inodes:
                    say(where + " leads to a free inode, %d" % child)
                else:
                    links[child] += 1
                    if kind != inodes[child].kind >> 12:
                        say(where + ": type %d for mode %o" % (kind, inodes[child].mode))
                    if inodes[child].kind == DIR:
                        children[ino] += 1
                        if child in parents:
                            say(where + ": a directory with two names")
                        parents[child] = ino
        reached, todo = {1}, [1]
        while todo:
            for child in self._entries.get(todo.pop(), {}).values():
                if child in inodes and child not in reached:
                    reached.add(child)
                    todo.append(child)
        for ino, inode in inodes.items():
            if not inode.nlink and not links[ino] and ino != 1:
                self.orphans.append(ino)
                continue
            if ino not in reached:
                say("inode %d is not reachable" % ino)
            want = 2 + children[ino] if inode.kind == DIR else links[ino]
            if inode.nlink != want:
                say("inode %d: nlink is %d, not %d" % (ino, inode.nlink, want))
            if inode.kind == DIR and inode.parent != parents.get(ino, inode.parent):
                say("inode %d: parent is %d, not %d" % (ino, inode.parent, parents[ino]))

    def tree(self):
        """{path: Node}, names as text (surrogateescape)."""
        self.check()
        tree, todo = {"/": Node(self, self.inodes[1])}, [("", 1)]
        while todo:
            prefix, ino = todo.pop()
            for name, child in self._entries.get(ino, {}).items():
                path = prefix + "/" + name.decode("utf-8", "surrogateescape")
                if child in self.inodes and path not in tree and path.count("/") < 200:
                    tree[path] = Node(self, self.inodes[child])
                    if self.inodes[child].kind == DIR:
                        todo.append((path, child))
        return tree

    def contents(self):
        """Every bit that has a meaning, for comparing two states exactly."""
        self.check()
        return {ino: (inode.raw, [self.read(b) for _, b in self.map[ino]]) for ino, inode in self.inodes.items()}


_head_crcs = {}


def _head_crc(head):
    crc = _head_crcs.get(head)
    if crc is None:
        crc = _head_crcs[head] = crc32c(head[:4092])
    return crc


def _directory(ino, data):
    out, problems = [], []
    if u32(data, 4092) != crc32c(data[:4092], crc32c(struct.pack("<I", ino))):
        return out, ["directory %d: wrong CRC" % ino]
    if any(data[3960:4092]):
        problems.append("directory %d: not zero after the entries" % ino)
    for at in range(0, 3960, 264):
        child, kind, length, zero = struct.unpack_from("<IBBH", data, at)
        name = data[at + 8:at + 8 + length]
        if not child:
            if any(data[at:at + 264]):
                problems.append("directory %d: a free entry is not zero" % ino)
            continue
        if zero:
            problems.append("directory %d: entry %r has a value where zero belongs" % (ino, name))
        if (not length or b"/" in name or b"\0" in name or name in (b".", b"..")
                or any(data[at + 8 + length:at + 264])):
            problems.append("directory %d: bad name %r" % (ino, data[at + 8:at + 264].rstrip(b"\0")))
        out.append((name, child, kind))
    return out, problems


def check(read, room):
    """Problems of a disk, whether or not it can be read at all."""
    try:
        return Volume(read, room).check()
    except Unreadable as why:
        return [str(why)]


def partition(read_at):
    """(first byte, blocks) of partition 1, from read_at(offset, length)."""
    mbr = read_at(0, 512)
    flag, kind = mbr[446], mbr[450]
    first, sectors = struct.unpack_from("<II", mbr, 454)
    if mbr[510:] != b"\x55\xaa" or flag != 0x80 or kind != 0x7F:
        raise Unreadable("no ONDOL partition in the MBR")
    if first % 8 or sectors % 8 or not first or not sectors:
        raise Unreadable("partition 1 is not aligned: LBA %d + %d" % (first, sectors))
    if any(mbr[462:510]):
        raise Unreadable("there are other partitions")
    return first * 512, sectors // 8

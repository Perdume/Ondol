"""The smallest thing that writes a disk the way docs/FS.md says.

It exists to test the crash checker, not to be used: slow, no caching limits,
no error handling. FAULTS lists the ways it can be made to break its promises.
"""
import struct

import ofs
from recording import Recording

BLOCK = ofs.BLOCK
UUID = bytes(range(16))
FAULTS = {
    "no-body-flush": "the commit block is sent together with what it stands for",
    "no-commit-flush": "a commit does not wait for the disk",
    "lazy-names": "create, unlink, rename... return before they are on disk",
    "lazy-fsync": "fsync does nothing",
    "no-home-flush": "a checkpoint moves the tail before the blocks are safely home",
    "no-tail-flush": "a checkpoint reuses the journal before the new tail is on disk",
    "home-first": "blocks go home before their transaction is committed",
    "early-checkpoint": "a checkpoint also writes home what is not committed yet",
    "split-rename": "a rename is two transactions",
    "forgets-bitmap": "the bitmap is not part of the transaction",
    "replay-uncommitted": "a mount does not ask for the commit block",
    "replay-one-less": "a mount leaves out the last transaction",
    "replay-tail-first": "a mount moves the tail before the replayed blocks are home",
}


class Disk:
    """A disk in memory that remembers every write, flush and mark."""

    def __init__(self, blocks, image=None):
        self.blocks, self.image = blocks, dict(image or {})
        self.log = Recording(dict(self.image).get, blocks)

    def read(self, block):
        return self.image.get(block, ofs.ZERO)

    def write(self, block, data):
        data = bytes(data)
        self.image[block] = data
        self.log.write(block * BLOCK, data)

    def flush(self):
        self.log.flush()


def seal(head, end):
    struct.pack_into("<I", head, end, ofs.crc32c(head[:end]))
    return bytes(head)


def mkfs(disk):
    n = disk.blocks
    jlen, inodes = min(max(n // 16, 256), 2048), max((n // 4 + 15) // 16 * 16, 64)
    bitmap = 3 + jlen
    itab = bitmap + (n + 32767) // 32768
    data = itab + inodes // 16
    sb = bytearray(BLOCK)
    struct.pack_into("<8s12I16sq", sb, 0, ofs.SUPER_MAGIC, 2, BLOCK, n, 3, jlen, bitmap, itab - bitmap, itab,
                     data - itab, inodes, data, 0, UUID, 1)
    seal(sb, 124)
    disk.write(0, sb)
    disk.write(n - 1, sb)
    disk.write(1, header(1, 1, 0))
    bits = bytearray(BLOCK * (itab - bitmap))
    for block in [*range(data), *range(n - 1, len(bits) * 8)]:
        bits[block >> 3] |= 1 << (block & 7)
    for i in range(itab - bitmap):
        disk.write(bitmap + i, bits[i * BLOCK:(i + 1) * BLOCK])
    root = bytearray(BLOCK)
    root[:256] = Slot(1, bytes(256)).set(mode=0o040755, nlink=2, parent=1).pack()
    disk.write(itab, root)
    disk.flush()


def header(gen, seq, tail):
    head = bytearray(BLOCK)
    struct.pack_into("<8s16sQQI", head, 0, ofs.HEAD_MAGIC, UUID, gen, seq, tail)
    return seal(head, 124)


def commit_block(head):
    """What makes the transaction with this header count."""
    end = bytearray(BLOCK)
    end[:36], end[36:40], end[40:48] = ofs.COMMIT_MAGIC + head[8:36], head[4092:], head[40:48]
    return seal(end, 124)


class Slot:
    """An inode that can be changed."""
    FIELDS = ("mode", "nlink", "uid", "gid", "size", "atime", "mtime", "ctime", "blocks", "generation", "parent",
              "rdev")

    def __init__(self, ino, raw):
        self.ino = ino
        for name, value in zip(self.FIELDS, struct.unpack_from("<4IQ3q4I", raw)):
            setattr(self, name, value)
        # The third indirect block shares its place with the target of a symbolic link.
        self.pointers, self.target = list(struct.unpack_from("<15I", raw, 64)), raw[120:252]

    def set(self, **fields):
        for name, value in fields.items():
            setattr(self, name, value)
        return self

    def pack(self):
        tail = self.target if self.mode >> 12 == 10 else struct.pack("<I", self.pointers[14])
        raw = struct.pack("<4IQ3q4I14I132s", *(getattr(self, name) for name in self.FIELDS), *self.pointers[:14], tail)
        return raw + struct.pack("<I", ofs.crc32c(struct.pack("<I", self.ino) + raw))


class ToyFS:
    def __init__(self, disk, fault=None):
        assert fault is None or fault in FAULTS
        self.disk, self.fault, self.now = disk, fault, 1_700_000_000 * 10 ** 9
        self.sb = ofs.Super(disk.read(0))
        self.mem, self.T, self.C = {}, {}, {}           # T and C are ordered sets
        self._recover()
        for ino in range(1, self.sb.inodes + 1):
            slot = self._slot(ino)
            if slot.mode and not slot.nlink:
                self._begin(8)
                self._erase(slot)
        self.commit()

    # -- journal ------------------------------------------------------------

    def _recover(self):
        disk, sb = self.disk, self.sb
        heads = []
        for block in (1, 2):
            raw = disk.read(block)
            if raw[:8] == ofs.HEAD_MAGIC and ofs.u32(raw, 124) == ofs.crc32c(raw[:124]):
                heads.append((*struct.unpack_from("<QQI", raw, 24), block))
        self.gen, seq, at, self.slot = max(heads)
        last = {}
        while True:
            head = disk.read(sb.journal + at)
            magic, uuid, got, n = struct.unpack_from("<8s16sQI", head)
            if magic != ofs.TXN_MAGIC or uuid != UUID or got != seq or ofs.u32(head, 4092) != ofs.crc32c(head[:4092]):
                break
            end = disk.read(sb.journal + (at + 1 + n) % sb.jlen)
            if end[:512] != commit_block(head)[:512] and self.fault != "replay-uncommitted":
                break
            copies = {}
            for i in range(n):
                home, crc = struct.unpack_from("<2I", head, 64 + 8 * i)
                copies[home] = disk.read(sb.journal + (at + 1 + i) % sb.jlen)
                if ofs.copy_crc(copies[home]) != crc and not self.fault:
                    raise OSError("transaction %d is committed and damaged" % seq)
            before = dict(last)
            last.update(copies)
            seq, at = seq + 1, (at + 2 + n) % sb.jlen
            if self.fault == "replay-one-less":
                last, self.late = before, copies
        self.seq, self.head = seq + sb.jlen, 0
        if self.fault == "replay-tail-first":
            self._move_tail()
        for home, copy in last.items():
            disk.write(home, copy)
        disk.flush()
        self._move_tail()

    def _move_tail(self):
        self.slot = 3 - self.slot
        self.gen += 1
        self.disk.write(self.slot, header(self.gen, self.seq, self.head))
        if self.fault != "no-tail-flush":
            self.disk.flush()
        self.left = self.sb.jlen

    def commit(self):
        if not self.T:
            return
        blocks, sb = [b for b in self.T if self.fault != "forgets-bitmap" or not sb_bitmap(self.sb, b)], self.sb
        assert len(blocks) <= sb.max_txn
        head = bytearray(BLOCK)
        struct.pack_into("<8s16sQIIq", head, 0, ofs.TXN_MAGIC, UUID, self.seq, len(blocks), 0, self.now)
        copies = [bytes(self.mem[b]) for b in blocks]
        for i, (block, copy) in enumerate(zip(blocks, copies)):
            struct.pack_into("<2I", head, 64 + 8 * i, block, ofs.copy_crc(copy))
        if self.fault == "home-first":
            for block, copy in zip(blocks, copies):
                self.disk.write(block, copy)
        for i, data in enumerate([seal(head, 4092), *copies]):
            self.disk.write(sb.journal + (self.head + i) % sb.jlen, data)
        if self.fault != "no-body-flush":
            self.disk.flush()
        self.disk.write(sb.journal + (self.head + 1 + len(blocks)) % sb.jlen, commit_block(head))
        if self.fault != "no-commit-flush":
            self.disk.flush()
        self.seq, self.head = self.seq + 1, (self.head + 2 + len(blocks)) % sb.jlen
        self.left -= 2 + len(blocks)
        self.C.update(self.T)
        self.T = {}
        if self.left < sb.max_txn + 2:
            self.checkpoint()

    def checkpoint(self):
        for block in {**self.C, **self.T} if self.fault == "early-checkpoint" else self.C:
            self.disk.write(block, self.mem[block])
        if self.fault != "no-home-flush":
            self.disk.flush()
        self.C = {}
        self._move_tail()

    def unmount(self):
        self.commit()
        self.checkpoint()

    fsync = sync = lambda self, path=None: None if self.fault == "lazy-fsync" else self.commit()

    def _begin(self, cost):
        self.now += 1000
        if len(self.T) + cost > self.sb.max_txn:
            self.commit()
        elif self.fault == "early-checkpoint" and self.T and self.left < self.sb.jlen * 3 // 4:
            self.checkpoint()

    def _named(self):
        if self.fault != "lazy-names":
            self.commit()

    # -- blocks and inodes --------------------------------------------------

    def _get(self, block):
        if block not in self.mem:
            self.mem[block] = bytearray(self.disk.read(block))
        return self.mem[block]

    def _dirty(self, block):
        self.T[block] = True
        return self._get(block)

    def _alloc(self):
        for i in range(self.sb.bitmap_len):
            bits = self._get(self.sb.bitmap + i)
            for at, byte in enumerate(bits):
                if byte != 255:
                    bit = next(b for b in range(8) if not byte >> b & 1)
                    self._dirty(self.sb.bitmap + i)[at] |= 1 << bit
                    block = (i * BLOCK + at) * 8 + bit
                    self.mem[block] = bytearray(BLOCK)
                    self.T[block] = True
                    return block
        raise OSError("no space")

    def _free(self, block):
        self._dirty(self.sb.bitmap + block // 32768)[block % 32768 // 8] &= ~(1 << block % 8)
        for where in (self.T, self.C, self.mem):
            where.pop(block, None)

    def _slot(self, ino):
        at = (ino - 1) % 16 * 256
        return Slot(ino, bytes(self._get(self.sb.itab + (ino - 1) // 16)[at:at + 256]))

    def _put(self, slot):
        at = (slot.ino - 1) % 16 * 256
        self._dirty(self.sb.itab + (slot.ino - 1) // 16)[at:at + 256] = slot.pack()

    def _new(self, mode, **fields):
        for ino in range(1, self.sb.inodes + 1):
            slot = self._slot(ino)
            if not slot.mode:
                return slot.set(mode=mode, nlink=1, generation=slot.generation + 1, atime=self.now, mtime=self.now,
                                ctime=self.now, **fields)
        raise OSError("no inodes")

    def _where(self, slot, index, make):
        """The block of a file, going through the indirect blocks. 0 is a hole."""
        def fresh():
            slot.blocks += 1
            return self._alloc()
        if index < 12:
            if not slot.pointers[index] and make:
                slot.pointers[index] = fresh()
            return slot.pointers[index]
        depth, index = 1, index - 12
        while index >= 1024 ** depth:
            index -= 1024 ** depth
            depth += 1
        if not slot.pointers[11 + depth] and make:
            slot.pointers[11 + depth] = fresh()
        block = slot.pointers[11 + depth]
        while depth and block:
            depth -= 1
            at = index // 1024 ** depth % 1024 * 4
            table, block = block, struct.unpack_from("<I", self._get(block), at)[0]
            if not block and make:
                block = fresh()
                struct.pack_into("<I", self._dirty(table), at, block)
        return block

    def _shrink(self, slot, size):
        """Free every block past size and clear the rest of the last one."""
        keep = (size + BLOCK - 1) // BLOCK

        def prune(table, first, step):
            left = 0
            for i, block in enumerate(struct.unpack("<1024I", self._get(table))):
                start = first + i * step
                if not block:
                    continue
                if step == 1 and start >= keep or step > 1 and prune(block, start, step // 1024):
                    if step == 1:
                        self._free(block)
                        slot.blocks -= 1
                    struct.pack_into("<I", self._dirty(table), i * 4, 0)
                else:
                    left += 1
            if not left:
                self._free(table)
                slot.blocks -= 1
            return not left
        for i in range(12):
            if slot.pointers[i] and i >= keep:
                self._free(slot.pointers[i])
                slot.pointers[i] = 0
                slot.blocks -= 1
        for i, first, step in (12, 12, 1), (13, 12 + 1024, 1024), (14, 12 + 1024 + 1024 ** 2, 1024 ** 2):
            if slot.pointers[i] and prune(slot.pointers[i], first, step):
                slot.pointers[i] = 0
        last = self._where(slot, size // BLOCK, False) if size % BLOCK else 0
        if last and size < slot.size:
            self._dirty(last)[size % BLOCK:] = bytes(BLOCK - size % BLOCK)
        slot.size = size

    def _erase(self, slot):
        self._shrink(slot, 0)
        raw = Slot(slot.ino, bytes(256)).set(generation=slot.generation)
        self._put(raw)

    # -- names --------------------------------------------------------------

    def _entries(self, folder):
        for i in range(folder.size // BLOCK):
            block = self._where(folder, i, False)
            for at in range(0, 3960, 264):
                child, kind, length = struct.unpack_from("<IBB", self._get(block), at)
                yield block, at, child, kind, bytes(self._get(block)[at + 8:at + 8 + length])

    def _find(self, path):
        ino = 1
        for name in path.encode().split(b"/"):
            if name:
                ino = next(c for _, _, c, _, n in self._entries(self._slot(ino)) if c and n == name)
        return self._slot(ino)

    def _split(self, path):
        folder, name = path.rsplit("/", 1)
        return self._find(folder), name.encode()

    def _seal_dir(self, folder, block):
        data = self._dirty(block)
        struct.pack_into("<I", data, 4092, ofs.crc32c(struct.pack("<I", folder.ino) + data[:4092]))

    def _enter(self, path, slot):
        folder, name = self._split(path)
        spot = next(((b, at) for b, at, child, _, _ in self._entries(folder) if not child), None)
        if not spot:
            spot = self._where(folder, folder.size // BLOCK, True), 0
            folder.size += BLOCK
        block, at = spot
        struct.pack_into("<IBBH256s", self._dirty(block), at, slot.ino, slot.mode >> 12, len(name), 0, name)
        self._seal_dir(folder, block)
        folder.mtime = folder.ctime = self.now
        if slot.mode >> 12 == 4:
            folder.nlink += 1
            slot.parent = folder.ino
        self._put(folder)
        self._put(slot)

    def _leave(self, path):
        folder, name = self._split(path)
        block, at, child = next((b, a, c) for b, a, c, _, n in self._entries(folder) if c and n == name)
        slot = self._slot(child)
        self._dirty(block)[at:at + 264] = bytes(264)
        self._seal_dir(folder, block)
        folder.mtime = folder.ctime = self.now
        if slot.mode >> 12 == 4:
            folder.nlink -= 1
        self._put(folder)
        return slot

    # -- system calls -------------------------------------------------------

    def create(self, path, mode=0o644):
        self._begin(12)
        self._enter(path, self._new(ofs.REG | mode))
        self._named()

    def mkdir(self, path, mode=0o755):
        self._begin(12)
        self._enter(path, self._new(ofs.DIR | mode).set(nlink=2))
        self._named()

    def symlink(self, path, target):
        self._begin(12)
        slot, target = self._new(ofs.LNK | 0o777), target.encode()
        slot.size = len(target)
        if len(target) <= 132:
            slot.target = target
        else:
            self._get(self._where(slot, 0, True))[:len(target)] = target
        self._enter(path, slot)
        self._named()

    def link(self, old, new):
        self._begin(12)
        slot = self._find(old)
        self._enter(new, slot.set(nlink=slot.nlink + 1, ctime=self.now))
        self._named()

    def _drop(self, slot):
        slot.nlink -= 2 if slot.mode >> 12 == 4 else 1
        slot.ctime = self.now
        if slot.nlink:
            self._put(slot)
        else:
            self._erase(slot)

    def unlink(self, path):
        self._begin(24)
        self._drop(self._leave(path))
        self._named()

    rmdir = unlink

    def rename(self, old, new):
        self._begin(24)
        folder, name = self._split(new)
        if any(c and n == name for _, _, c, _, n in self._entries(folder)):
            self._drop(self._leave(new))
        slot = self._leave(old)
        if self.fault == "split-rename":
            self.commit()
        self._enter(new, slot.set(ctime=self.now))
        self._named()

    def write(self, path, offset, data):
        for start in range(0, len(data), 64 * BLOCK):
            piece = data[start:start + 64 * BLOCK]
            count = len(piece) // BLOCK + 2
            self._begin(count + min(count + 4, self.sb.bitmap_len) + 5)
            slot = self._find(path)
            at = offset + start
            done = 0
            while done < len(piece):
                index, skip = divmod(at + done, BLOCK)
                part = piece[done:done + BLOCK - skip]
                self._dirty(self._where(slot, index, True))[skip:skip + len(part)] = part
                done += len(part)
            slot.size = max(slot.size, at + len(piece))
            slot.mtime = slot.ctime = self.now
            self._put(slot)

    def truncate(self, path, size):
        self._begin(24)
        slot = self._find(path)
        self._shrink(slot, size)
        slot.mtime = slot.ctime = self.now
        self._put(slot)


def sb_bitmap(sb, block):
    return sb.bitmap <= block < sb.itab

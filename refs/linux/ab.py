"""Signed packages and A/B disks of docs/CONTRACT_V4.md, section 4, for the reference system.

Used by ./mkimage and ./ondol-boot on the host, and by ondol-ota.py in the guest."""
import hashlib
import struct

BLOCK = 4096
MIB = 1 << 20
DOMAIN = b"ondol package v1\n"
PACKAGE, META = b"ONDOLPK1", b"ONDOLBM1"
META_LBA, META_MIB = 2048, 1
SECOND, TRUST = 64 << 10, 128 << 10     # in the first partition
NONE = 0xff


def _table():
    out = []
    for n in range(256):
        for _ in range(8):
            n = n >> 1 ^ 0x82f63b78 if n & 1 else n >> 1
        out.append(n)
    return out


TABLE = _table()


def crc32c(data):
    c = 0xffffffff
    for b in data:
        c = c >> 8 ^ TABLE[(c ^ b) & 255]
    return c ^ 0xffffffff


# -- Ed25519, verification only, after RFC 8032 --------------------------------------------------

P = 2**255 - 19
Q = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
ROOT = pow(2, (P - 1) // 4, P)


def _add(a, b):
    x = (a[1] - a[0]) * (b[1] - b[0]) % P
    y = (a[1] + a[0]) * (b[1] + b[0]) % P
    c = 2 * a[3] * b[3] * D % P
    d = 2 * a[2] * b[2] % P
    e, f, g, h = y - x, d - c, d + c, y + x
    return e * f % P, g * h % P, f * g % P, e * h % P


def _mul(s, a):
    out = (0, 1, 1, 0)
    while s:
        if s & 1:
            out = _add(out, a)
        a, s = _add(a, a), s >> 1
    return out


def _point(b):
    y = int.from_bytes(b, "little")
    sign, y = y >> 255, y & (1 << 255) - 1
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * ROOT % P
    if (x * x - x2) % P or (x == 0 and sign):
        return None
    x = P - x if x & 1 != sign else x
    return x, y, 1, x * y % P


BASE = _point((4 * pow(5, P - 2, P) % P).to_bytes(32, "little"))


def verify(key, message, signature):
    a, r, s = _point(key), _point(signature[:32]), int.from_bytes(signature[32:], "little")
    if not a or not r or s >= Q:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + key + message).digest(), "little") % Q
    x, y = _mul(s, BASE), _add(r, _mul(h, a))
    return (x[0] * y[2] - y[0] * x[2]) % P == 0 and (x[1] * y[2] - y[1] * x[2]) % P == 0


# -- packages ------------------------------------------------------------------------------------


class Refused(Exception):
    pass


def up(n):
    return -(-n // BLOCK) * BLOCK


class Package:
    """The header, checked against a key.  `read(offset, length)` gives the bytes of the package."""

    def __init__(self, read, key, room=None):
        head = read(0, BLOCK)
        if len(head) != BLOCK or head[:8] != PACKAGE:
            raise Refused("this is no package")
        if not verify(key, DOMAIN + head[:4032], head[4032:]):
            raise Refused("the signature is wrong")
        self.epoch, = struct.unpack_from("<Q", head, 8)
        self.version = head[16:48].rstrip(b"\0").decode()
        self.kernel_len, self.kernel_sha = struct.unpack_from("<Q32s", head, 48)
        self.system_len, self.system_sha = struct.unpack_from("<Q32s", head, 88)
        self.kernel_at, self.system_at = BLOCK, BLOCK + up(self.kernel_len)
        self.size = self.system_at + up(self.system_len)
        if room is not None and self.size > room:
            raise Refused("%d bytes do not fit into the slot" % self.size)
        self.read = read

    def check(self):
        for what, at, size, want in (("kernel", self.kernel_at, self.kernel_len, self.kernel_sha),
                                     ("system", self.system_at, self.system_len, self.system_sha)):
            h = hashlib.sha256()
            for i in range(0, size, MIB):
                h.update(self.read(at + i, min(MIB, size - i)))
            if h.digest() != want:
                raise Refused("the %s is damaged" % what)


# -- BOOT_META -----------------------------------------------------------------------------------


class Meta:
    FIELDS = "<8sQBBB5xQQQ"

    def __init__(self, seq, active, pending, tries, epoch, pending_epoch, security):
        self.seq, self.active, self.pending, self.tries = seq, active, pending, tries
        self.epoch, self.pending_epoch, self.security = epoch, pending_epoch, security

    def pack(self):
        b = struct.pack(self.FIELDS, META, self.seq, self.active, self.pending, self.tries, self.epoch, self.pending_epoch, self.security)
        b = b.ljust(252, b"\0")
        return (b + struct.pack("<I", crc32c(b))).ljust(BLOCK, b"\0")

    @classmethod
    def unpack(cls, b):
        if b[:8] != META or crc32c(b[:252]) != struct.unpack_from("<I", b, 252)[0]:
            return None
        return cls(*struct.unpack_from(cls.FIELDS, b)[1:])


class Disk:
    """`disk` has read(offset, length), write(offset, data) and flush()."""

    def __init__(self, disk):
        self.disk = disk
        mbr = disk.read(0, 512)
        self.parts = [tuple(512 * n for n in struct.unpack_from("<II", mbr, 446 + 16 * i + 8)) for i in range(4)]
        self.at = self.parts[0][0]
        self.records = [Meta.unpack(disk.read(self.at + o, BLOCK)) for o in (0, SECOND)]
        good = [r for r in self.records if r]
        if not good:
            raise Refused("both records of BOOT_META are damaged")
        self.meta = max(good, key=lambda r: r.seq)
        key = disk.read(self.at + TRUST, BLOCK)
        if crc32c(key[:32]) != struct.unpack_from("<I", key, 32)[0]:
            raise Refused("the key is damaged")
        self.key = key[:32]

    def commit(self, **changes):
        """One record, the one that is not in force, and one flush."""
        new = Meta(*(changes.get(k, getattr(self.meta, k)) for k in ("seq", "active", "pending", "tries", "epoch", "pending_epoch", "security")))
        new.seq = self.meta.seq + 1
        old = self.records.index(self.meta)
        self.disk.write(self.at + (0, SECOND)[1 - old], new.pack())
        self.disk.flush()
        self.records[1 - old] = self.meta = new

    def package(self, slot):
        start, size = self.parts[1 + slot]
        return Package(lambda o, n: self.disk.read(start + o, n), self.key, size)

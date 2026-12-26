#!/usr/bin/python3
"""ondol-cdr of the model: opens one file, and says what is in it as pixels (docs/CONTRACT_V5.md, CH2).

The process that talks does not look into the file; the one that does is called cdr-worker.
"""
import binascii  # noqa: F401
import bz2
import ctypes
import errno
import json
import os
import re
import resource  # noqa: F401
import struct
import subprocess
import sys
import unicodedata
import zlib

BROKEN = set("@BROKEN@".split(",")) - {""}
GROUP = "/sys/fs/cgroup/cdr-%d" % os.getpid()
IN = "/quarantine/in"
EACH = 64 << 20
libc = ctypes.CDLL(None, use_errno=True)


class Bad(Exception):
    """args[0]: the status of docs/CONTRACT_V5.md"""


def read_all(fd, size):
    out = bytearray()
    while len(out) < size:
        part = os.read(fd, min(size - len(out), 1 << 20))
        if not part:
            raise EOFError
        out += part
    return bytes(out)


def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def mount(source, target, kind, flags, data=""):
    if libc.mount(source.encode(), target.encode(), kind.encode() if kind else None, ctypes.c_ulong(flags), data.encode()):
        raise OSError(ctypes.get_errno(), target)


def supervise():
    write_all(1, struct.pack("<4sIQ", b"ONDH", 1, 0))
    head = read_all(0, 64)
    magic, kind, id_, size, side, pages, limit = struct.unpack("<4sIQQIIQ", head[:40])
    if magic != b"ONDQ" or any(head[40:]) or not 1 <= side <= 4096 or not pages:
        return 1
    if size > EACH:
        write_all(1, answer(3, id_, b"", 0))
        return 0
    group = GROUP if "nocgroup" not in BROKEN else "/sys/fs/cgroup/loose"
    os.makedirs(group)
    if "nocgroup" not in BROKEN:
        with open(group + "/memory.max", "w") as f:
            f.write("96M")
        with open(group + "/memory.swap.max", "w") as f:
            f.write("0")
    r, w = os.pipe()
    if not (pid := os.fork()):
        os.close(r)
        try:
            os.dup2(w, 3)
            confine(group)
            with open(IN, "wb") as f:
                left = size
                while left:
                    part = os.read(0, min(left, 1 << 20))
                    if not part:
                        os._exit(9)
                    f.write(part)
                    left -= len(part)
            null = os.open("/dev/null", os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(null, fd)
            os.closerange(4, 100)
            give_up_rights()
            try:
                Worker(side, pages, limit).work()
            except Bad as e:
                write_all(3, struct.pack("<II", e.args[0], 0))
            except (MemoryError, RecursionError):
                write_all(3, struct.pack("<II", 3, 0))
            except OSError as e:
                write_all(3, struct.pack("<II", 3 if e.errno == errno.ENOSPC else 2, 0))
        except BaseException as e:
            try:
                write_all(3, struct.pack("<II", 2, 0))
            finally:
                print(repr(e), file=sys.stderr)
        os._exit(0)
    os.close(w)
    try:
        status, count = struct.unpack("<II", read_all(r, 8))
        if status:
            write_all(1, answer(status, id_, b"", 0))
        else:
            n, = struct.unpack("<I", read_all(r, 4))
            write_all(1, answer(0, id_, read_all(r, n), count))
            for i in range(count):
                head = read_all(r, 32)
                write_all(1, head)
                left, = struct.unpack("<Q", head[16:24])
                while head[:4] == b"ONDP" and left:
                    part = os.read(r, min(left, 1 << 20))
                    if not part:
                        return 1
                    write_all(1, part)
                    left -= len(part)
    except EOFError:                    # killed, most likely for its memory
        write_all(1, answer(3, id_, b"", 0))
    os.waitpid(pid, 0)
    os.rmdir(group)
    return 0


def answer(status, id_, report, pages):
    if status:
        report = json.dumps({"kind": "unknown", "pages": 0, "found": [], "entries": None}).encode()
    return struct.pack("<4sIQII", b"ONDR", status, id_, len(report), pages) + report


def confine(group):
    with open(group + "/cgroup.procs", "w") as f:
        f.write("0")
    libc.unshare(0x00020000 | (0x40000000 if "samenet" not in BROKEN else 0))
    mount("none", "/", None, 1 << 18 | 16384)
    mount("tmpfs", "/quarantine", "tmpfs", 2 | 4 | 8, "size=64M,mode=1777")
    if "writable" in BROKEN:
        return
    for line in open("/proc/self/mountinfo").read().splitlines():
        where = line.split()[4]
        if where != "/quarantine":
            keep = {"nosuid": 2, "nodev": 4, "noexec": 8, "noatime": 1024, "relatime": 1 << 21}
            flags = sum(keep.get(o, 0) for o in line.split()[5].split(","))
            libc.mount(None, where.encode().decode("unicode_escape").encode(), None, ctypes.c_ulong(32 | 4096 | 1 | flags), None)


def give_up_rights():
    libc.prctl(15, b"cdr-worker")
    if "rootworker" not in BROKEN:
        os.setgroups([])
        os.setresgid(65534, 65534, 65534)
        os.setresuid(65534, 65534, 65534)
    libc.prctl(38, 1, 0, 0, 0)
    os.environ.update(PATH="/usr/bin:/bin", HOME="/quarantine", LANG="C.UTF-8")
    os.chdir("/quarantine")


# --------------------------------------------------------------------------


def clean(text, most=200):
    text = "".join(c if unicodedata.category(c)[0] != "C" and unicodedata.category(c) not in ("Zl", "Zp") else "" for c in text)
    return text[:most]


class Worker:
    def __init__(self, side, pages, limit):
        self.side, self.pages, self.limit = side, pages, limit
        self.found = {}
        self.plan = []          # functions that draw one page each

    def note(self, what, n=1):
        self.found[what] = self.found.get(what, 0) + n

    def work(self):
        with open(IN, "rb") as f:
            start = f.read(16)
        entries = None
        if start[:4] == b"PK\3\4":
            kind, entries = "zip", self.archive()
            total = len(self.plan)
        elif start[:5] == b"%PDF-":
            kind, total = "pdf", self.pdf(IN)
        else:
            kind = self.picture(IN)
            total = 1
        plan = self.plan[:self.pages]
        report = {"kind": kind, "pages": total, "found": [{"what": clean(k), "count": n} for k, n in self.found.items()] if "nofound" not in BROKEN else [], "entries": entries}
        report = json.dumps(report, ensure_ascii=False).encode()
        write_all(3, struct.pack("<III", 0, len(plan), len(report)) + report)
        for i, draw in enumerate(plan):
            try:
                draw(i)
            except Bad as e:
                write_all(3, struct.pack("<4sIIIQQ", b"ONDL", i, e.args[0], 0, 0, 0))

    def show(self, i, w, h, rows):
        if "blank" in BROKEN:
            rows = (b"\xff" * len(r) for r in rows)
        write_all(3, struct.pack("<4sIIIQII", b"ONDP", i, w, h, w * h * 4, 0, 0))
        for r in rows:
            write_all(3, r)

    # -- PDF

    def pdf(self, path):
        def tool(*args):
            r = subprocess.run(["mutool", *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
            if r.returncode < 0:
                raise Bad(3)
            return r
        r = tool("pages", path)
        sizes = [(float(m[3]) - float(m[1]), float(m[4]) - float(m[2])) for m in re.finditer(rb'<MediaBox l="([-\d.]+)" b="([-\d.]+)" r="([-\d.]+)" t="([-\d.]+)"', r.stdout)]
        if not sizes or r.returncode:
            raise Bad(2)
        text = tool("show", path, "grep").stdout
        for word, what in ((rb"/S/JavaScript|/JS[ (<]", "스크립트"), (rb"/OpenAction|/AA[ <]", "여는 순간 하는 일"), (rb"/EmbeddedFile\b|/Filespec", "붙은 파일"), (rb"/S/Launch", "프로그램 실행"),
                           (rb"/S/URI|/S/SubmitForm", "바깥 주소"), (rb"/XFA", "XFA"), (rb"/Subtype/XML|/Author|/Producer", "메타데이터")):
            n = len(re.findall(word, text))
            if n:
                self.note(what, n)
        for n, (w, h) in enumerate(sizes, 1):
            # Six at a time: the program needs longer to start than to draw.
            last = n
            while last < min(len(sizes), n + 5) and sizes[last] == (w, h):
                last += 1
            self.plan.append(lambda i, n=n, w=w, h=h, last=last: self.draw_pdf(tool, path, i, n, last, w, h))
        return len(sizes)

    def draw_pdf(self, tool, path, i, n, last, w, h):
        scale = min(1300, self.side) / max(w, h)
        name = path + "-%d.ppm"
        if not os.path.exists(name % n):
            tool("draw", "-q", "-F", "ppm", "-c", "rgb", "-r", "%.4f" % (72 * scale), "-o", name, path, "%d-%d" % (n, last))
        if not os.path.exists(name % n):
            raise Bad(2)
        with open(name % n, "rb") as f:
            os.unlink(name % n)
            assert f.readline() == b"P6\n"
            pw, ph = map(int, f.readline().split())
            f.readline()

            from PIL import Image

            def rows(step=64):
                for y in range(0, ph, step):
                    n = min(step, ph - y)
                    yield Image.frombytes("RGB", (pw, n), f.read(pw * 3 * n)).convert("RGBA").tobytes()
            self.show(i, pw, ph, rows())

    # -- pictures

    def picture(self, path):
        from PIL import Image
        Image.MAX_IMAGE_PIXELS = None
        try:
            im = Image.open(path, formats=("PNG", "JPEG", "WEBP"))
        except Exception:
            raise Bad(1)
        kind = im.format.lower()
        if im.width * im.height > 24 << 20:
            raise Bad(3)
        exif = im.getexif()
        if exif.get_ifd(0x8825):
            self.note("찍은 자리")
        if len(exif):
            self.note("사진의 메타데이터", len(exif))
        if im.info.get("xmp") or im.info.get("comment") or getattr(im, "text", None):
            self.note("글로 된 메타데이터")
        end, size = self.end(path, kind), os.path.getsize(path)
        if end and end < size:
            self.note("그림 뒤에 붙은 자료")
        try:
            im.load()
        except Exception:
            raise Bad(2)
        turn = {3: Image.Transpose.ROTATE_180, 6: Image.Transpose.ROTATE_270, 8: Image.Transpose.ROTATE_90, 2: Image.Transpose.FLIP_LEFT_RIGHT, 4: Image.Transpose.FLIP_TOP_BOTTOM,
                5: Image.Transpose.TRANSPOSE, 7: Image.Transpose.TRANSVERSE}.get(exif.get(0x0112)) if "noturn" not in BROKEN else None

        def draw(i, im=im):
            if turn is not None:
                im = im.transpose(turn)
            if max(im.size) > self.side:
                im.thumbnail((self.side, self.side))
            step = 64
            self.show(i, im.width, im.height, (im.crop((0, y, im.width, min(y + step, im.height))).convert("RGBA").tobytes() for y in range(0, im.height, step)))
        self.plan.append(draw)
        return kind

    @staticmethod
    def end(path, kind):
        with open(path, "rb") as f:
            b = f.read()
        if kind == "png":
            at = 8
            while at + 8 <= len(b):
                n, k = struct.unpack(">I4s", b[at:at + 8])
                at += 12 + n
                if k == b"IEND":
                    return at
        elif kind == "webp":
            return 8 + struct.unpack("<I", b[4:8])[0]
        elif kind == "jpeg":
            at = 2
            while at + 4 <= len(b) and b[at] == 0xff:
                marker, n = b[at + 1], struct.unpack(">H", b[at + 2:at + 4])[0]
                at += 2 + n
                if marker == 0xda:
                    m = re.compile(rb"\xff[^\0\xd0-\xd7\xff]").search(b, at)
                    at = m.start() if m else len(b)
                    if b[at:at + 2] == b"\xff\xd9":
                        return at + 2
        return None

    # -- archives

    def archive(self):
        with open(IN, "rb") as f:
            b = f.read()
        at = b.rfind(b"PK\5\6")
        if at < 0:
            raise Bad(2)
        count, _, at = struct.unpack("<HII", b[at + 10:at + 20])
        entries, total = [], 0
        for n in range(count):
            if b[at:at + 4] != b"PK\1\2":
                raise Bad(2)
            flags, method, _, crc, packed, size, a, x, c = struct.unpack("<HHIIIIHHH", b[at + 8:at + 34])
            place, = struct.unpack("<I", b[at + 42:at + 46])
            raw = b[at + 46:at + 46 + a]
            at += 46 + a + x + c
            name = clean(raw.decode("utf-8", "replace"), 300)
            if "rawnames" not in BROKEN:
                parts = [p for p in re.split(r"[/\\]", name.replace(":", "_")) if p not in ("", ".", "..")]
                name = "/".join(parts) or "이름 없음"
            e = {"name": name, "size": size, "folder": raw.endswith(b"/"), "danger": None, "page": None}
            entries.append(e)
            start = place + 30 + sum(struct.unpack("<HH", b[place + 26:place + 30]))
            data = b[start:start + packed]

            def unpack(limit):
                if method == 0:
                    return data[:limit + 1]
                z = zlib.decompressobj(-15) if method == 8 else bz2.BZ2Decompressor()
                return z.decompress(data, limit + 1)
            try:
                first = unpack(16)
            except Exception:
                continue
            if first[:2] == b"MZ" or first[:4] == b"\x7fELF" or name.lower().endswith((".exe", ".dll", ".js", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".lnk")):
                e["danger"] = "실행 파일"
            if not first.startswith((b"%PDF-", b"\x89PNG", b"\xff\xd8\xff", b"RIFF")):
                continue
            if "nobomb" not in BROKEN:
                if size > EACH:
                    raise Bad(3)
                total += size
                if total > self.limit:
                    raise Bad(3)
            e["page"] = len(self.plan)
            path = "/quarantine/e%d" % n
            try:
                whole = unpack(size)
                if len(whole) != size or zlib.crc32(whole) != crc:
                    raise Bad(2)
                with open(path, "wb") as f:
                    f.write(whole)
                del whole
                self.pdf(path) if first[:4] == b"%PDF" else self.picture(path)
            except Bad as x:
                if x.args[0] == 3:
                    raise

                def lost(i, why=x.args[0]):
                    raise Bad(why)
                self.plan.append(lost)
        return entries


if __name__ == "__main__":
    if sys.argv[1:] != ["--stdio"]:
        sys.exit(2)
    sys.exit(supervise())

"""Files for the quarantine, and what must become of them.

Everything is made here from a seed, byte by byte, and so is what a page has to look like: no other
program's idea of a PDF or a JPEG is needed.  The second half reads what the host has written, and
accepts nothing but the few things that docs/CONTRACT_V5.md allows in it.
"""
import binascii
import bz2
import collections
import io
import re
import struct
import zipfile
import zlib

Box = collections.namedtuple("Box", "x y w h color")            # from the top left corner, 0..1
Page = collections.namedtuple("Page", "width height boxes ink")  # points; ink: where there are letters
Picture = collections.namedtuple("Picture", "width height pixels")  # RGBA


class Wrong(Exception):
    """A file that the contract does not allow."""


# --------------------------------------------------------------------------
# PDF


def page(rng, width=595, height=842, letters=True):
    """Boxes on a grid of ten columns, so that they never touch, and a line of letters below them."""
    boxes = []
    for row in range(4):
        for column in rng.sample(range(5), 3):
            boxes.append(Box(0.06 + column * 0.18, 0.05 + row * 0.18, 0.08 + rng.random() * 0.06, 0.06 + rng.random() * 0.07,
                             tuple(rng.choice((0, 32, 96, 160, 208, 255)) for _ in range(3))))
    boxes = [b if min(b.color) < 200 else b._replace(color=(b.color[0], 0, b.color[2])) for b in boxes]
    return Page(width, height, boxes, Box(0.06, 0.83, 0.6, 0.05, (0, 0, 0)) if letters else None)


def _content(p, words):
    out = ["q"]
    for b in p.boxes:
        out.append("%.4f %.4f %.4f rg %.3f %.3f %.3f %.3f re f" % (
            *(c / 255 for c in b.color), b.x * p.width, (1 - b.y - b.h) * p.height, b.w * p.width, b.h * p.height))
    if p.ink:
        out.append("0 0 0 rg BT /F1 %.2f Tf %.3f %.3f Td (%s) Tj ET" % (
            p.ink.h * p.height, p.ink.x * p.width, (1 - p.ink.y - p.ink.h) * p.height, words))
    return "\n".join(out + ["Q"]).encode()


def write_pdf(objects, root, info=None, tail=b""):
    """objects: bytes of object 1, 2, ..."""
    out, places = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"), []
    for i, o in enumerate(objects, 1):
        places.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (i, o)
    at = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % p for p in places)
    out += b"trailer\n<< /Size %d /Root %d 0 R%s >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1, root, b" /Info %d 0 R" % info if info else b"", at)
    return bytes(out) + tail


def stream(data, extra=b"", pack=True):
    if pack:
        data, extra = zlib.compress(data), extra + b" /Filter /FlateDecode"
    return b"<< /Length %d%s >>\nstream\n%s\nendstream" % (len(data), extra, data)


def pdf(rng, count=1, mark=None, letters=True, size=(595, 842)):
    """A document of `count` pages.  With a mark it also has everything that a document can do by itself,
    and the mark is in all of it."""
    pages = [page(rng, *size, letters) for _ in range(count)]
    objects = [None] * 3
    objects[2] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"

    def add(o):
        objects.append(o)
        return len(objects)

    kids, info = [], None
    for p in pages:
        content = add(stream(_content(p, "Hamburgefonts 0123456789")))
        more = b""
        if mark:
            m = mark.encode()
            script = add(b"<< /S /JavaScript /JS (app.alert('%s')) >>" % m)
            more = b" /AA << /O %d 0 R /C %d 0 R >> /Annots [%d 0 R %d 0 R %d 0 R]" % (
                script, script,
                add(b"<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] /Border [0 0 0] /A << /S /URI /URI (http://%s.example/) >> >>" % m),
                add(b"<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] /Border [0 0 0] /A << /S /Launch /F (cmd-%s.exe) >> >>" % m),
                add(b"<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] /Border [0 0 0] /A << /S /SubmitForm /F (http://%s.example/f) >> >>" % m))
        kids.append(add(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R%s >>" % (
            p.width, p.height, content, more)))
    objects[1] = b"<< /Type /Pages /Count %d /Kids [%s] >>" % (count, b" ".join(b"%d 0 R" % k for k in kids))
    catalog = b"<< /Type /Catalog /Pages 2 0 R"
    if mark:
        open_ = add(b"<< /S /JavaScript /JS %d 0 R >>" % add(stream(b"this.exportDataObject({cName:'%s'}); while(1){}" % m)))
        attached = add(b"<< /Type /Filespec /F (%s.exe) /EF << /F %d 0 R >> >>" % (m, add(stream(b"MZ" + m * 9, b" /Type /EmbeddedFile"))))
        xmp = add(stream(b"<x:xmpmeta xmlns:x='adobe:ns:meta/'><author>%s</author></x:xmpmeta>" % m, b" /Type /Metadata /Subtype /XML", False))
        catalog += (b" /OpenAction %d 0 R /Metadata %d 0 R /Names << /JavaScript << /Names [(a) %d 0 R] >> /EmbeddedFiles << /Names [(b) %d 0 R] >> >>"
                    b" /AcroForm << /Fields [] /XFA (%s) >>" % (open_, xmp, open_, attached, m))
        info = add(b"<< /Author (%s) /Title (%s) /Producer (%s) /CreationDate (D:20260101000000Z) >>" % (m, m, m))
    objects[0] = catalog + b" >>"
    return write_pdf(objects, 1, info, b"\n%" + mark.encode() + b"\n" if mark else b""), pages


def endless_pdf(depth=12, shown=False):
    """One page that would take years: every form draws the next one ten times.  At the end of it nothing is drawn, so
    that only the time runs out, or with `shown` always the same, of which a renderer may want to remember every one."""
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
               b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Resources << /XObject << /X 5 0 R >> >> /Contents 4 0 R >>",
               stream(b"/X Do")]
    paint = b"f" if shown else b"n"
    for i in range(depth):
        last = i == depth - 1
        body = b"0 0 1 rg 0 0 300 300 re %s 1 0 0 rg 10 10 m 500 700 40 300 200 90 c %s" % (paint, paint) if last else b"q 1 0 0 1 0.01 0 cm /X Do Q " * 10
        what = b"" if last else b" /Resources << /XObject << /X %d 0 R >> >>" % (len(objects) + 2)
        objects.append(stream(body, b" /Type /XObject /Subtype /Form /BBox [0 0 600 800]" + what))
    return write_pdf(objects, 1)


def swelling_pdf(rng):
    """A picture in a page: 600 MiB when it is unpacked twice."""
    inner = zlib.compressobj(9)
    data = b"".join(inner.compress(bytes(1 << 20)) for _ in range(600)) + inner.flush()
    data = zlib.compress(data, 9)
    side = 14000
    return write_pdf([
        b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Resources << /XObject << /I 5 0 R >> >> /Contents 4 0 R >>",
        stream(b"q 600 0 0 800 0 0 cm /I Do Q"),
        b"<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8"
        b" /Filter [/FlateDecode /FlateDecode] /Length %d >>\nstream\n%s\nendstream" % (side, side, len(data), data)], 1)


def locked_pdf(rng):
    """Encrypted with a password that nobody knows."""
    r = rng.randbytes
    return write_pdf([
        b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Contents 4 0 R >>", stream(r(64), pack=False)],
        1).replace(b"/Root 1 0 R", b"/Root 1 0 R /ID [<%s> <%s>] /Encrypt << /Filter /Standard /V 1 /R 2 /Length 40 /P -4 /O <%s> /U <%s> >>" % (
            r(16).hex().encode(), r(16).hex().encode(), r(32).hex().encode(), r(32).hex().encode()))


# --------------------------------------------------------------------------
# Pictures


def blocks(rng, width, height, side=8, alpha=False):
    """Squares of one colour each, which even JPEG cannot blur."""
    across, down = -(-width // side), -(-height // side)
    # A few hundred colours, so that a large picture takes no time.
    colors = [bytes((rng.randrange(256), rng.randrange(256), rng.randrange(256), rng.choice((255, 255, 128)) if alpha else 255)) for _ in range(251)]
    rows, plan = [], []
    for _ in range(down):
        at, step = rng.randrange(251), rng.randrange(1, 251)
        plan.append([colors[(at + i * step) % 251] for i in range(across)])
        rows.append(b"".join(c * side for c in plan[-1])[:width * 4])
    return Picture(width, height, b"".join(rows[y // side] for y in range(height))), plan


def png_chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", binascii.crc32(kind + data))


def png(p, extra=(), tail=b"", level=6):
    line = p.width * 4
    raw = b"".join(b"\0" + p.pixels[y * line:(y + 1) * line] for y in range(p.height))
    return (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", struct.pack(">IIBBBBB", p.width, p.height, 8, 6, 0, 0, 0))
            + b"".join(png_chunk(k, d) for k, d in extra) + png_chunk(b"IDAT", zlib.compress(raw, level)) + png_chunk(b"IEND", b"") + tail)


def swelling_png(side=30000):
    """900 million pixels in a few hundred kilobytes."""
    c = zlib.compressobj(9)
    row = bytes(1 + side * 3)
    data = b"".join(c.compress(row) for _ in range(side // 10)) + c.flush()     # it does not get that far
    return (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0)) + png_chunk(b"IDAT", data)
            + png_chunk(b"IEND", b""))


def exif(mark, latitude, longitude, orientation=1):
    """TIFF with the camera, its owner and the place."""
    def ifd(entries, at):
        entries = sorted(entries)
        head, body, free = struct.pack("<H", len(entries)), b"", at + 2 + 12 * len(entries) + 4
        for tag, kind, count, value in entries:
            if len(value) > 4:
                body += value + bytes(len(value) % 2)
                value, free = struct.pack("<I", free), free + len(value) + len(value) % 2
            head += struct.pack("<HHI", tag, kind, count) + value.ljust(4, b"\0")
        return head + struct.pack("<I", 0) + body

    def degrees(x):
        x = abs(x)
        d, m, s = int(x), int(x * 60 % 60), round(x * 3600 % 60 * 1000)
        return struct.pack("<6I", d, 1, m, 1, s, 1000)

    m = mark.encode() + b"\0"
    def first(gps):
        return ifd([(0x010f, 2, len(m), m), (0x0110, 2, len(m), m), (0x0112, 3, 1, struct.pack("<H", orientation)),
                    (0x013b, 2, len(m), m), (0x8298, 2, len(m), m), (0x8825, 4, 1, struct.pack("<I", gps))], 8)
    at = 8 + len(first(0))
    gps = ifd([(0, 1, 4, b"\2\3\0\0"), (1, 2, 2, b"N\0" if latitude >= 0 else b"S\0"), (2, 5, 3, degrees(latitude)),
               (3, 2, 2, b"E\0" if longitude >= 0 else b"W\0"), (4, 5, 3, degrees(longitude)), (29, 2, 11, b"2026:01:01\0")], at)
    return b"II*\0" + struct.pack("<I", 8) + first(at) + gps


def _huffman(lengths):
    """The table for these lengths: symbol -> string of bits."""
    code, out, last = 0, {}, 0
    for symbol, n in sorted(((s, n) for s, n in lengths.items() if n), key=lambda x: (x[1], x[0])):
        code <<= n - last
        out[symbol], last = format(code, "0%db" % n), n
        code += 1
    return out


def jpeg(plan, width, height, segments=(), tail=b""):
    """A baseline JPEG of squares of 8 x 8 pixels.  Nothing but the average of a square is ever stored, exactly."""
    lengths = {i: n for i, n in enumerate((2, 3, 3, 3, 3, 3, 4, 5, 6, 7, 8, 9))}
    dc, end = _huffman(lengths), "0"            # the other table has one symbol: nothing follows
    out = bytearray(b"\xff\xd8\xff\xe0" + struct.pack(">H", 16) + b"JFIF\0\1\1\0\0\1\0\1\0\0")
    for marker, data in segments:
        out += b"\xff" + bytes([marker]) + struct.pack(">H", len(data) + 2) + data
    out += b"\xff\xdb" + struct.pack(">HB", 67, 0) + bytes([1] * 64)
    out += b"\xff\xc0" + struct.pack(">HBHHB", 17, 8, height, width, 3) + b"\1\x11\0\2\x11\0\3\x11\0"
    by_length = [sum(n == i for n in lengths.values()) for i in range(1, 17)]
    out += b"\xff\xc4" + struct.pack(">HB", 19 + 12, 0) + bytes(by_length) + bytes(sorted(lengths, key=lambda s: (lengths[s], s)))
    out += b"\xff\xc4" + struct.pack(">HB", 19 + 1, 0x10) + bytes([1] + [0] * 15) + b"\0"
    out += b"\xff\xda" + struct.pack(">HB", 12, 3) + b"\1\0\2\0\3\0" + b"\0\x3f\0"
    turned, bits, before = {}, [], (0, 0, 0)
    known = {}
    for row in plan:
        for c in row:
            now = turned.get(c)
            if now is None:
                r, g, b = c[:3]
                now = turned[c] = (round(8 * (.299 * r + .587 * g + .114 * b - 128)), round(8 * (-.168736 * r - .331264 * g + .5 * b)),
                                   round(8 * (.5 * r - .418688 * g - .081312 * b)))
            step = (before, now)
            word = known.get(step)
            if word is None:
                word = ""
                for a, b in zip(before, now):
                    d = b - a
                    n = abs(d).bit_length()
                    word += dc[n] + (format(d if d > 0 else d + (1 << n) - 1, "0%db" % n) if n else "") + end
                known[step] = word
            bits.append(word)
            before = now
    text = "".join(bits)
    text += "1" * (-len(text) % 8)
    out += int(text, 2).to_bytes(len(text) // 8, "big").replace(b"\xff", b"\xff\0")
    return bytes(out) + b"\xff\xd9" + tail


def webp(p, chunks=()):
    """A lossless WebP without any cleverness: every byte is itself, eight bits long."""
    bits = []

    def put(value, n):          # the lowest bit first
        bits.append(format(value, "0%db" % n)[::-1])
    put(p.width - 1, 14), put(p.height - 1, 14), put(1, 1), put(0, 3)
    put(0, 1), put(0, 1), put(0, 1)     # no transform, no colour cache, one set of tables
    for size in (256 + 24, 256, 256, 256, 40):
        if size == 40:                  # distances are never used
            put(1, 1), put(0, 1), put(0, 1), put(0, 1)
            continue
        # Lengths are 8 for 256 symbols and 0 for the rest: a code with the lengths 0 and 8 as its only symbols.
        put(0, 1), put(9 - 4 + 3, 4)
        order = (17, 18, 0, 1, 2, 3, 4, 5, 16, 6, 7, 8)
        for symbol in order:
            put(1 if symbol in (0, 8) else 0, 3)
        put(0, 1)
        for i in range(size):
            put(1 if i < 256 else 0, 1)
    turned = [format(i, "08b") for i in range(256)]     # codes go in from their first bit
    px = p.pixels
    for i in range(0, len(px), 4):
        bits.append(turned[px[i + 1]] + turned[px[i]] + turned[px[i + 2]] + turned[px[i + 3]])
    text = "".join(bits)
    text += "0" * (-len(text) % 8)
    data = b"\x2f" + int(text[::-1], 2).to_bytes(len(text) // 8, "little")

    def chunk(kind, d):
        return kind + struct.pack("<I", len(d)) + d + bytes(len(d) % 2)
    body = chunk(b"VP8L", data)
    if chunks:
        flags = 0x10 | (0x08 if any(k == b"EXIF" for k, _ in chunks) else 0) | (0x04 if any(k == b"XMP " for k, _ in chunks) else 0)
        body = chunk(b"VP8X", bytes([flags, 0, 0, 0]) + (p.width - 1).to_bytes(3, "little") + (p.height - 1).to_bytes(3, "little")) + body
        body += b"".join(chunk(k, d) for k, d in chunks)
    return b"RIFF" + struct.pack("<I", 4 + len(body)) + b"WEBP" + body


def turned(p, orientation):
    """What a picture looks like that says that the camera was held like this (6: a quarter turn to the right)."""
    assert orientation == 6
    w, h, px = p.width, p.height, p.pixels
    out = bytearray(len(px))
    for x in range(w):          # column x, from the bottom up, is row x
        for channel in range(4):
            out[x * h * 4 + channel:(x + 1) * h * 4:4] = px[x * 4 + channel::w * 4][::-1]
    return Picture(h, w, bytes(out))


# --------------------------------------------------------------------------
# Archives


def archive(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return out.getvalue()


def _raw_zip(files, names):
    """files: (name in front of the data, method, packed, CRC, size).  names: (name in the directory, which file)."""
    out, places = b"", []
    for name, method, packed, crc, size in files:
        places.append(len(out))
        out += struct.pack("<IHHHHHIIIHH", 0x04034b50, 20, 0x800, method, 0, 0x5c21, crc, len(packed), size, len(name), 0) + name + packed
    at = len(out)
    for name, i in names:
        _, method, packed, crc, size = files[i]
        out += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014b50, 20, 20, 0x800, method, 0, 0x5c21, crc, len(packed), size, len(name), 0, 0, 0, 0, 0,
                           places[i]) + name
    return out + struct.pack("<IHHHHIIH", 0x06054b50, 0, 0, len(names), len(names), len(out) - at, at, 0)


def _swelling(start, size, method=8):
    c = zlib.compressobj(9, zlib.DEFLATED, -15) if method == 8 else bz2.BZ2Compressor(9)
    crc = zlib.crc32(start)
    packed, zeros, left = c.compress(start), bytes(1 << 20), size - len(start)
    while left:
        part = zeros[:min(left, len(zeros))]
        packed, crc, left = packed + c.compress(part), zlib.crc32(part, crc), left - len(part)
    return packed + c.flush(), crc


def bombs():
    """(name, archive, bytes that it would unpack to).  None is larger than 100 KiB, none unpacks to less than 1 GiB."""
    pdf_, gib = b"%PDF-1.7\n", 1 << 30
    out = []
    packed, crc = _swelling(pdf_, 70 << 20)
    out.append(("one file that is there sixteen times", _raw_zip([(b"a.pdf", 8, packed, crc, 70 << 20)], [(b"a.pdf", 0)] * 16)))
    packed, crc = _swelling(pdf_, 11 << 20)
    out.append(("a hundred files of 11 MiB", _raw_zip([(b"a.pdf", 8, packed, crc, 11 << 20)], [(b"a.pdf", 0)] * 100)))
    out.append(("files that claim to be small", _raw_zip([(b"a.pdf", 8, packed, crc, 5000)], [(b"a.pdf", 0)] * 100)))
    packed, crc = _swelling(b"\x89PNG\r\n\x1a\n", 90 << 20)
    out.append(("pictures", _raw_zip([(b"a.png", 8, packed, crc, 90 << 20)], [(b"a.png", 0)] * 12)))
    packed, crc = _swelling(b"MZ", 70 << 20)
    out.append(("nothing that could be shown", _raw_zip([(b"a.bin", 8, packed, crc, 70 << 20)], [(b"a.bin", 0)] * 16)))
    inner = _raw_zip([(b"a.pdf", 8, *_swelling(pdf_, 70 << 20), 70 << 20)], [(b"a.pdf", 0)] * 16)
    out.append(("an archive in an archive", archive([("%d.zip" % i, inner) for i in range(20)])))
    for name, blob in out:
        assert len(blob) <= 100 << 10, (name, len(blob))
    return out


TRICKS = (b"../../../../etc/cron.d/%s", b"..\\..\\Windows\\System32\\%s.dll", b"/etc/%s", b"C:\\Windows\\%s.exe",
          "%s\u202egpj.exe".encode(), b"%s\x1b[31m\x07\r\nX.pdf", "%s\u200b\ufeff\u2066.png".encode(), b"%s:stream", b"a//b/./%s", b"\xff\xfe%s\x80.txt")


def tricky_archive(rng, mark, good):
    """Names that would lead out of the folder or deceive a reader, an ordinary Korean one, a program, and
    two files that can be shown."""
    m = mark.encode()
    plain = [(t.replace(b"%s", m), b"text %d" % i) for i, t in enumerate(TRICKS)]
    plain += [("문서/보고서 최종.txt".encode(), b"x" * 10), (b"setup.exe", b"MZ" + rng.randbytes(500) + m), *good]
    files = []
    for name, data in plain:
        c = zlib.compressobj(6, zlib.DEFLATED, -15)
        files.append((name, 8, c.compress(data) + c.flush(), zlib.crc32(data), len(data)))
    return _raw_zip(files, [(n, i) for i, (n, *_) in enumerate(files)])


# --------------------------------------------------------------------------
# What the host has written

NAMES = {b"Type", b"Catalog", b"Pages", b"Page", b"Kids", b"Count", b"Parent", b"MediaBox", b"Resources", b"XObject", b"Contents",
         b"Subtype", b"Image", b"Width", b"Height", b"ColorSpace", b"DeviceRGB", b"BitsPerComponent", b"Filter", b"FlateDecode",
         b"Length", b"DecodeParms", b"Predictor", b"Colors", b"Columns", b"Size", b"Root", b"I"}
TOKEN = re.compile(rb"\s*(?:(<<|>>|\[|\])|/([A-Za-z]+)|(\d+) (\d+) R(?![A-Za-z0-9])|(-?\d+(?:\.\d+)?)(?![A-Za-z0-9.]))")


def _value(data, at):
    """One value of a PDF: a dictionary, a list, a name, a reference or a number.  Nothing else may be there:
    no strings, no comments, no escapes in names."""
    m = TOKEN.match(data, at)
    if not m:
        raise Wrong("PDF: something that has no business there: %r" % data[at:at + 60])
    at = m.end()
    if m[1] == b"<<":
        d = {}
        while True:
            end = re.compile(rb"\s*>>").match(data, at)
            if end:
                return d, end.end()
            key, at = _value(data, at)
            if not isinstance(key, bytes) or key in d:
                raise Wrong("PDF: a bad key %r" % (key,))
            d[key], at = _value(data, at)
    if m[1] == b"[":
        v = []
        while True:
            end = re.compile(rb"\s*\]").match(data, at)
            if end:
                return v, end.end()
            x, at = _value(data, at)
            v.append(x)
    if m[1]:
        raise Wrong("PDF: %r out of place" % m[1])
    if m[2]:
        if m[2] not in NAMES:
            raise Wrong("PDF: the name /%s" % m[2].decode())
        return m[2], at
    if m[3]:
        if m[4] != b"0":
            raise Wrong("PDF: a generation")
        return ("ref", int(m[3])), at
    return float(m[5]) if b"." in m[5] else int(m[5]), at


def _unpack(data, limit):
    z = zlib.decompressobj()
    out = z.decompress(data, limit + 1)
    if not z.eof or z.unused_data or len(out) > limit:
        raise Wrong("a stream that is too long, too short or has something behind it")
    return out


def _unfilter(raw, line, height, bpp):
    """PNG filters, as they are in PNG and, with /Predictor 15, in PDF."""
    if len(raw) != (line + 1) * height:
        raise Wrong("%d bytes of pixels instead of %d" % (len(raw), (line + 1) * height))
    if not any(raw[::line + 1]):
        return b"".join(raw[y * (line + 1) + 1:(y + 1) * (line + 1)] for y in range(height))
    import numpy        # only to be quick about large pictures
    rows = numpy.frombuffer(raw, numpy.uint8).reshape(height, line + 1)
    out, before = numpy.zeros((height, line), numpy.uint8), numpy.zeros(line, numpy.uint8)
    for y in range(height):
        kind, row = rows[y, 0], rows[y, 1:]
        if kind == 0:
            now = row
        elif kind == 1:
            now = numpy.add.accumulate(row.reshape(-1, bpp), axis=0, dtype=numpy.uint8).reshape(-1)
        elif kind == 2:
            now = row + before
        elif kind in (3, 4):
            now, r, b = bytearray(line), row.tobytes(), before.tobytes()
            for i in range(line):
                left, up = now[i - bpp] if i >= bpp else 0, b[i]
                if kind == 3:
                    now[i] = (r[i] + (left + up >> 1)) & 255
                else:
                    corner = b[i - bpp] if i >= bpp else 0
                    p = left + up - corner
                    pa, pb, pc = abs(p - left), abs(p - up), abs(p - corner)
                    now[i] = (r[i] + (left if pa <= pb and pa <= pc else up if pb <= pc else corner)) & 255
            now = numpy.frombuffer(bytes(now), numpy.uint8)
        else:
            raise Wrong("filter %d" % kind)
        out[y] = before = now
    return out.tobytes()


def _opaque(rgb):
    out = bytearray(len(rgb) // 3 * 4)
    out[0::4], out[1::4], out[2::4], out[3::4] = rgb[0::3], rgb[1::3], rgb[2::3], b"\xff" * (len(rgb) // 3)
    return bytes(out)


def read_pdf(data):
    """The pages of a PDF, which must be of the kind that docs/CONTRACT_V5.md describes, down to the last byte."""
    head = re.match(rb"%PDF-1\.[4-7]\n(%[\x80-\xff]{4}\n)?", data)
    if not head:
        raise Wrong("PDF: how it begins: %r" % data[:20])
    at, objects = head.end(), {}
    while m := re.compile(rb"(\d+) 0 obj\s").match(data, at):
        value, end = _value(data, m.end())
        body = None
        if s := re.compile(rb"\s*stream\r?\n").match(data, end):
            n = value.get(b"Length")
            if not isinstance(n, int):
                raise Wrong("PDF: a stream without a length")
            body = data[s.end():s.end() + n]
            end = s.end() + n
            s = re.compile(rb"\s*endstream").match(data, end)
            if not s:
                raise Wrong("PDF: a stream that is longer than it says")
            end = s.end()
        e = re.compile(rb"\s*endobj\s+").match(data, end)
        if not e or int(m[1]) in objects:
            raise Wrong("PDF: object %d does not end" % int(m[1]))
        objects[int(m[1])], at = (value, body, m.start()), e.end()
    table = re.compile(rb"xref\n0 (\d+)\n0000000000 65535 f ?\r?\n((?:\d{10} 00000 n ?\r?\n)*)trailer\s").match(data, at)
    if not table or int(table[1]) != len(objects) + 1 or sorted(objects) != list(range(1, len(objects) + 1)):
        raise Wrong("PDF: the table of its objects")
    if [int(l[:10]) for l in table[2].splitlines()] != [objects[i][2] for i in sorted(objects)]:
        raise Wrong("PDF: the table points somewhere else")
    trailer, end = _value(data, table.end())
    tail = re.compile(rb"\s*startxref\n(\d+)\n%%EOF\n?").fullmatch(data, end)
    if not tail or int(tail[1]) != table.start() or set(trailer) != {b"Size", b"Root"}:
        raise Wrong("PDF: how it ends: %r" % data[end:][:80])
    used = set()

    def get(ref, kind, keys, optional=()):
        if not isinstance(ref, tuple) or ref[1] not in objects:
            raise Wrong("PDF: no reference: %r" % (ref,))
        used.add(ref[1])
        value, body, _ = objects[ref[1]]
        if not set(keys) <= set(value) <= set(keys) | set(optional) or kind and value.get(b"Type") != kind:
            raise Wrong("PDF: object %d is %r" % (ref[1], value))
        return value, body

    root, _ = get(trailer[b"Root"], b"Catalog", (b"Type", b"Pages"))
    tree, _ = get(root[b"Pages"], b"Pages", (b"Type", b"Kids", b"Count"))
    if tree[b"Count"] != len(tree[b"Kids"]):
        raise Wrong("PDF: the number of pages")
    pages = []
    for kid in tree[b"Kids"]:
        p, _ = get(kid, b"Page", (b"Type", b"Parent", b"MediaBox", b"Resources", b"Contents"))
        if p[b"Parent"] != root[b"Pages"] or set(p[b"Resources"]) != {b"XObject"} or set(p[b"Resources"][b"XObject"]) != {b"I"}:
            raise Wrong("PDF: a page with %r" % p)
        c, content = get(p[b"Contents"], None, (b"Length",), (b"Filter",))
        if c.get(b"Filter"):
            content = _unpack(content, 1000)
        box = p[b"MediaBox"]
        m = re.fullmatch(rb"q\s+([\d.]+) 0 0 ([\d.]+) 0 0 cm\s+/I Do\s+Q\s*", content)
        if not m or len(box) != 4 or box[:2] != [0, 0] or abs(float(m[1]) - box[2]) > .01 or abs(float(m[2]) - box[3]) > .01 or min(box[2:]) < 1:
            raise Wrong("PDF: a page that does more than show one picture: %r" % content[:200])
        i, body = get(p[b"Resources"][b"XObject"][b"I"], b"XObject",
                      (b"Type", b"Subtype", b"Width", b"Height", b"ColorSpace", b"BitsPerComponent", b"Filter", b"Length"), (b"DecodeParms",))
        w, h, parms = i[b"Width"], i[b"Height"], i.get(b"DecodeParms", {})
        if (i[b"Subtype"], i[b"ColorSpace"], i[b"BitsPerComponent"], i[b"Filter"]) != (b"Image", b"DeviceRGB", 8, b"FlateDecode"):
            raise Wrong("PDF: a picture of another kind: %r" % i)
        if not (1 <= w <= 4096 and 1 <= h <= 4096) or abs(box[2] / box[3] - w / h) > .02 * w / h:
            raise Wrong("PDF: a picture of %r x %r on a page of %r" % (w, h, box))
        if parms:
            if not isinstance(parms, dict) or parms.get(b"Predictor", 1) not in range(10, 16) or (
                    parms.get(b"Colors"), parms.get(b"Columns"), parms.get(b"BitsPerComponent", 8)) != (3, w, 8):
                raise Wrong("PDF: %r" % parms)
            rgb = _unfilter(_unpack(body, (w * 3 + 1) * h), w * 3, h, 3)
        else:
            rgb = _unpack(body, w * h * 3)
            if len(rgb) != w * h * 3:
                raise Wrong("PDF: too few pixels")
        pages.append(Picture(w, h, _opaque(rgb)))
    if used != set(objects):
        raise Wrong("PDF: objects that nothing uses: %s" % sorted(set(objects) - used))
    return pages


def read_png(data):
    """The picture in a PNG, which must have nothing but IHDR, IDAT and IEND, and nothing behind that."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise Wrong("PNG: how it begins")
    at, kinds, packed = 8, [], []
    while at < len(data):
        if len(data) - at < 12:
            raise Wrong("PNG: %d bytes behind its end" % (len(data) - at))
        n, kind = struct.unpack(">I4s", data[at:at + 8])
        body, crc = data[at + 8:at + 8 + n], data[at + 8 + n:at + 12 + n]
        if len(crc) != 4 or struct.unpack(">I", crc)[0] != binascii.crc32(kind + body):
            raise Wrong("PNG: a chunk is damaged")
        at += 12 + n
        kinds.append(kind)
        if kind == b"IDAT":
            packed.append(body)
        elif kind == b"IHDR":
            head = struct.unpack(">IIBBBBB", body)
        if kind == b"IEND" and (at != len(data) or n):
            raise Wrong("PNG: %d bytes behind its end" % (len(data) - at + n))
    if kinds != [b"IHDR"] + [b"IDAT"] * len(packed) + [b"IEND"] or not packed:
        raise Wrong("PNG: the chunks %r" % sorted(set(kinds)))
    w, h, depth, color, *rest = head
    if depth != 8 or color not in (2, 6) or rest != [0, 0, 0] or not (1 <= w <= 4096 and 1 <= h <= 4096):
        raise Wrong("PNG: %r" % (head,))
    bpp = 3 if color == 2 else 4
    raw = _unfilter(_unpack(b"".join(packed), (w * bpp + 1) * h), w * bpp, h, bpp)
    return Picture(w, h, raw if bpp == 4 else _opaque(raw))


# --------------------------------------------------------------------------
# Does it look right?


def like_page(got, p, slack=6):
    """What is wrong with a picture of this page; None if nothing is."""
    if abs(got.width / got.height - p.width / p.height) > .01:
        return "%d x %d is not the shape of the page" % (got.width, got.height)

    def at(x, y):
        i = (min(int(y * got.height), got.height - 1) * got.width + min(int(x * got.width), got.width - 1)) * 4
        return got.pixels[i:i + 4]

    def differs(c, want):
        return c[3] != 255 or any(abs(a - b) > slack for a, b in zip(c, want))
    ex, ey = 3 / got.width, 3 / got.height
    for b in p.boxes:
        for i in range(5):
            for j in range(5):
                x, y = b.x + ex + (b.w - 2 * ex) * i / 4, b.y + ey + (b.h - 2 * ey) * j / 4
                if differs(at(x, y), b.color):
                    return "%r instead of %r at %.3f, %.3f" % (tuple(at(x, y)), b.color, x, y)
        # Just outside it is white: the box is as large as it should be.
        for x, y in ((b.x - ex, b.y + b.h / 2), (b.x + b.w + ex, b.y + b.h / 2), (b.x + b.w / 2, b.y - ey), (b.x + b.w / 2, b.y + b.h + ey)):
            if differs(at(x, y), (255, 255, 255)):
                return "%r beside the box at %.3f, %.3f" % (tuple(at(x, y)), x, y)
    if p.ink:
        dark = sum(at(p.ink.x + p.ink.w * i / 400, p.ink.y + p.ink.h * j / 12)[0] < 100 for i in range(400) for j in range(12))
        if not 400 < dark < 3400:
            return "%d of 4800 points are dark where the letters should be" % dark
    if any(differs(at(x / 40, 0.97), (255, 255, 255)) for x in range(40)):
        return "the foot of the page is not empty"
    return None


def like_picture(got, want, slack=0):
    """The largest difference must not be more than `slack`; where nothing can be seen, the colour does not matter."""
    if (got.width, got.height) != (want.width, want.height):
        return "%d x %d instead of %d x %d" % (got.width, got.height, want.width, want.height)
    if got.pixels == want.pixels:
        return None
    import numpy
    a, b = (numpy.frombuffer(p.pixels, numpy.uint8).reshape(-1, 4).astype(numpy.int16) for p in (got, want))
    d = numpy.abs(a - b)
    d[(a[:, 3] == 0) & (b[:, 3] == 0)] = 0
    if d.max() > slack:
        i = int(d.max(axis=1).argmax())
        return "%s instead of %s at %d, %d" % (a[i].tolist(), b[i].tolist(), i % got.width, i // got.width)
    return None

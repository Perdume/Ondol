"""What a Windows program is made of, read from its bytes alone."""
import struct


class Pe:
    def __init__(self, data):
        self.data = data
        if data[:2] != b"MZ":
            raise ValueError("not a Windows program")
        at = struct.unpack_from("<I", data, 60)[0]
        if data[at:at + 4] != b"PE\0\0":
            raise ValueError("no PE header")
        self.machine, count, self.time, _, _, optional, self.characteristics = struct.unpack_from("<HHIIIHH", data, at + 4)
        o = at + 24
        self.magic, = struct.unpack_from("<H", data, o)
        if self.magic != 0x20b:
            raise ValueError("not PE32+")
        self.subsystem, self.dll_characteristics = struct.unpack_from("<HH", data, o + 68)
        n = struct.unpack_from("<I", data, o + 108)[0]
        self.directories = [struct.unpack_from("<II", data, o + 112 + 8 * i) for i in range(min(n, 16))]
        self.sections = []
        for i in range(count):
            s = o + optional + 40 * i
            name, vsize, va, size, raw = struct.unpack_from("<8sIIII", data, s)
            self.sections.append((name.rstrip(b"\0").decode("latin-1"), va, max(vsize, size), raw, size, struct.unpack_from("<I", data, s + 36)[0]))

    def at(self, rva):
        for _, va, vsize, raw, size, _ in self.sections:
            if va <= rva < va + vsize:
                if rva - va >= size:
                    raise ValueError("RVA %#x is not in the file" % rva)
                return raw + rva - va
        raise ValueError("RVA %#x is in no section" % rva)

    def text(self, rva):
        at = self.at(rva)
        return self.data[at:self.data.index(b"\0", at)].decode("latin-1")

    def _names(self, rva):
        out = []
        while True:
            v, = struct.unpack_from("<Q", self.data, self.at(rva))
            if not v:
                return out
            out.append("#%d" % (v & 0xffff) if v >> 63 else self.text((v & 0x7fffffff) + 2))
            rva += 8

    def imports(self):
        """{dll in small letters: [functions]}, those that are only loaded when they are called included."""
        out = {}
        for directory, size, name, table in ((1, 20, 12, 0), (13, 32, 4, 16)):
            rva = self.directories[directory][0] if directory < len(self.directories) else 0
            while rva:
                entry = self.data[self.at(rva):][:size]
                dll, = struct.unpack_from("<I", entry, name)
                if not dll:
                    break
                names, = struct.unpack_from("<I", entry, table)
                out.setdefault(self.text(dll).lower(), []).extend(self._names(names or struct.unpack_from("<I", entry, 16)[0]))
                rva += size
        return out

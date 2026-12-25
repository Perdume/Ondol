"""auxv.py: what the kernel told the dynamic linker (the ELF auxiliary vector), held against /proc/self/maps."""
import ctypes
import os
import struct

PHDR, PHENT, PHNUM, PAGESZ, BASE, ENTRY, RANDOM, EXECFN = 3, 4, 5, 6, 7, 9, 25, 31
raw = open("/proc/self/auxv", "rb").read()
aux = dict(struct.iter_unpack("<QQ", raw[:len(raw) // 16 * 16]))
libc = ctypes.CDLL(None)
libc.getauxval.restype, libc.getauxval.argtypes = ctypes.c_ulong, [ctypes.c_ulong]
maps = [(*(int(x, 16) for x in l.split()[0].split("-")), l.split()[1], (l.split() + [""])[5]) for l in
        open("/proc/self/maps").read().splitlines()]


def at(address):
    return next(((perms, name) for start, end, perms, name in maps if start <= address < end), ("", ""))


exe = os.path.realpath("/proc/self/exe")
head = ctypes.string_at(aux[BASE], 4), ctypes.string_at(aux[PHDR], aux[PHENT] * aux[PHNUM])
kinds = [struct.unpack_from("<I", head[1], i * aux[PHENT])[0] for i in range(aux[PHNUM])]
first = min(start for start, _, _, name in maps if name == exe)
with open(exe, "rb") as f:
    elf = f.read(64)
print("same", all(libc.getauxval(k) == v for k, v in aux.items() if k))
print("page", aux[PAGESZ])
print("phdr", aux[PHENT], aux[PHNUM] == struct.unpack_from("<H", elf, 56)[0], at(aux[PHDR])[1] == exe, 3 in kinds and 2 in kinds,
      aux[PHDR] - first == struct.unpack_from("<Q", elf, 32)[0])
print("base", head[0] == b"\x7fELF", os.path.basename(at(aux[BASE])[1]))
print("entry", at(aux[ENTRY])[1] == exe, "x" in at(aux[ENTRY])[0], aux[ENTRY] - first == struct.unpack_from("<Q", elf, 24)[0])
print("execfn", ctypes.string_at(aux[EXECFN]).decode())
print("random", ctypes.string_at(aux[RANDOM], 16).hex())

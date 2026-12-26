"""aslr.py: where this process has its parts.  Every start of the same program must differ."""
import mmap
import ctypes

m = mmap.mmap(-1, 1 << 20)
where = {"mmap": ctypes.addressof(ctypes.c_char.from_buffer(m))}
for line in open("/proc/self/maps"):
    f = line.split()
    start, name = int(f[0].split("-")[0], 16), f[5] if len(f) > 5 else ""
    for key, tail in (("program", "/python3"), ("linker", "/ld-musl-x86_64.so.1"), ("library", "/libpython3.14.so.1.0"),
                      ("heap", "[heap]"), ("stack", "[stack]")):
        if name.endswith(tail):
            where.setdefault(key, start)
print(" ".join("%s=%x" % kv for kv in sorted(where.items())))

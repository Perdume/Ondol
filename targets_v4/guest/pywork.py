"""pywork.py DIR MIB SEED ROUNDS: Python with more objects than fit into memory.

Half of the memory is one bytearray, half are small objects that point at each other.  As soon as
all of it is there, DIR/python appears; DIR/go starts the rounds.  Prints what does not depend on the
machine or on the version of Python: the same program on the host says what is right.
"""
import gc
import hashlib
import os
import sys
import time

where, mib, seed, rounds = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
MASK = (1 << 64) - 1


def numbers(x):
    while True:
        x = (x * 6364136223846793005 + 1442695040888963407) & MASK
        yield x >> 33


rng = numbers(seed)
size = mib << 19
flat = bytearray(size)
for i in range(0, size, 32):
    flat[i:i + 32] = hashlib.sha256(b"%d-%d" % (seed, i)).digest()
# About 300 bytes each: a list, a string, an integer, the slot in the dictionary.
count = size // 300
objects = {i: [next(rng), "%d:%d" % (seed, next(rng)), None] for i in range(count)}
for i in objects:
    objects[i][2] = objects[next(rng) % count]
open(os.path.join(where, "python"), "w").close()
while not os.path.exists(os.path.join(where, "go")):
    time.sleep(0.05)

for r in range(rounds):
    h = hashlib.sha256()
    for i in range(0, count, 7):
        o = objects[next(rng) % count]
        o[0] = (o[0] + o[2][0]) & MASK
        o[1] = o[1][::-1]
        h.update(b"%d %s" % (o[0], o[1].encode()))
    for i in range(0, size, 4096):
        flat[i + r] ^= next(rng) & 255
    h.update(flat)
    print("python: round", r, h.hexdigest(), flush=True)
    if r % 2 == 0:
        gc.collect()
h = hashlib.sha256()
for i in range(count):
    o = objects[i]
    h.update(b"%d %s %d" % (o[0], o[1].encode(), o[2][0]))
print("python: all", h.hexdigest())

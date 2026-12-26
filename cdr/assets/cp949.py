#!/usr/bin/env python3
"""Makes cp949.bin: what two bytes mean in names that Korean Windows has written. For every first byte from 0x81 to
0xfe there are the second bytes from 0x41 to 0xfe, two bytes of UTF-16 each and 0 where there is nothing.

    python3 cdr/assets/cp949.py > cdr/assets/cp949.bin
"""
import sys

out = bytearray()
for a in range(0x81, 0xff):
    for b in range(0x41, 0xff):
        try:
            c = bytes((a, b)).decode("cp949")
        except UnicodeDecodeError:
            c = "\0"
        assert len(c) == 1 and ord(c) < 0x10000
        out += ord(c).to_bytes(2, "little")
sys.stdout.buffer.write(out)

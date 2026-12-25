#!/usr/bin/env python3
"""A hostile wire between a QEMU guest and the network stack of this host.

    python3 net_adversary.py --socket SOCK --control CTL [--log LOG.jsonl] [--seed N] [rates]
    python3 net_adversary.py --selftest        no QEMU, no root: does it do to packets what it says?

One end is the unix socket of `-netdev stream` (each Ethernet frame behind its length, 32 bits, big
endian).  The other end is a TAP device, so the peer of the guest is the TCP/IP stack of the host
kernel.  Run it in a network namespace of its own (`unshare -n`, or `unshare -Urn` without root); it
creates and configures the device there.  Whoever wants to talk to the guest joins that namespace.

What happens to every frame, in both directions and independently:
    loss       5 %   it never arrives
    duplicate  3 %   it arrives twice, at two different times
    jitter           it arrives 5 to 40 ms later; frames keep their order, except
    reorder   10 %   these run with a delay of their own and overtake, or are overtaken
    fragment  12 %   of the IPv4 packets that are large enough: cut into 2 to 4 fragments, each
                     of which is then lost, delayed and duplicated on its own

It also watches.  It checks every checksum the guest sends and follows every TCP connection, so
that the verifier can ask what really happened: `stats` on the control socket, one JSON object per
line.  `rates` changes the rates, `quit` ends the process.  Every decision is written to the log.
"""
import argparse
import collections
import fcntl
import heapq
import json
import os
import random
import select
import socket
import struct
import sys
import time

HOST_IP, GUEST_IP, PREFIX = "10.77.0.1", "10.77.0.2", 24
GUEST_MAC = "52:54:00:0d:01:77"
TAP = "ondol0"
RATES = {"loss": 0.05, "duplicate": 0.03, "reorder": 0.10, "fragment": 0.12, "min_ms": 5.0, "max_ms": 40.0}
TO_GUEST, TO_HOST = "to_guest", "to_host"
MIN_FRAGMENT = 500      # smaller payloads stay in one piece


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def fragments(frame, rng):
    """Cut one Ethernet frame with an IPv4 packet into 2 to 4 fragments; None if that cannot be done."""
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return None
    header = (frame[14] & 15) * 4
    total, ident, flags = struct.unpack_from("!HHH", frame, 16)
    payload = frame[14 + header:14 + total]
    if header != 20 or len(payload) < MIN_FRAGMENT:
        return None
    offset, more = flags & 0x1fff, flags & 0x2000
    # A sender that forbids fragments may leave the identification empty.
    if flags & 0x4000:
        ident = rng.randrange(1, 65536)
    units = len(payload) // 8
    cuts = sorted(rng.sample(range(1, units), rng.randrange(1, 4)))
    out, starts = [], [0] + cuts
    for i, start in enumerate(starts):
        end = starts[i + 1] * 8 if i + 1 < len(starts) else len(payload)
        piece = payload[start * 8:end]
        last = i + 1 == len(starts)
        head = bytearray(frame[14:34])
        struct.pack_into("!HHH", head, 2, 20 + len(piece), ident, offset + start | (more if last else 0x2000))
        head[10:12] = b"\0\0"
        struct.pack_into("!H", head, 10, checksum(bytes(head)))
        out.append(frame[:14] + bytes(head) + piece)
    return out


def after(a, b):
    """Is TCP sequence number a behind b?"""
    return 0 < (a - b) & 0xffffffff < 1 << 31


class Flow:
    """One direction of a TCP connection, as seen before anything was lost on the wire."""

    def __init__(self):
        self.isn = None
        self.next = None            # behind the highest sequence number sent so far
        self.first_sent = {}        # segment start: time it was first sent
        self.acked = None           # highest acknowledgement from the other side
        self.dupacks = 0            # since `acked` last moved
        self.sacked = False         # the other side has reported data beyond a hole
        self.first_flight = 0       # payload bytes sent before the first of them was acknowledged
        self.options = {}


class Watch:
    """Counts what the guest and the host do with TCP, and checks the guest's checksums."""

    def __init__(self):
        self.flows = {}
        self.count = collections.Counter()
        self.bad = []
        self.guest_isn = []
        self.syn_options = []
        self.first_flights = []
        self.waits = []             # seconds between first transmission and retransmission, guest

    def problem(self, what, frame):
        self.count["guest_bad_packets"] += 1
        if len(self.bad) < 20:
            self.bad.append("%s: %s" % (what, frame[:74].hex()))

    def see(self, frame, way, now):
        guest = way == TO_HOST
        kind = frame[12:14]
        if guest and kind == b"\x08\x06":
            self.count["guest_arp"] += 1
        if kind != b"\x08\x00":
            return kind.hex()
        ip = frame[14:]
        header = (ip[0] & 15) * 4
        total, ident, flags = struct.unpack_from("!HHH", ip, 2)
        if guest:
            if header < 20 or total > len(ip) or total < header or ip[0] >> 4 != 4:
                self.problem("IPv4 length", frame)
                return "ip"
            if checksum(ip[:header]):
                self.problem("IPv4 checksum", frame)
            if ip[8] == 0:
                self.problem("time to live is 0", frame)
        body, proto = ip[header:total], ip[9]
        name = {1: "icmp", 6: "tcp", 17: "udp"}.get(proto, "ip%d" % proto)
        self.count[way + "_" + name] += 1
        if flags & 0x3fff:
            self.count[way + "_sent_fragments"] += 1
            return name
        if guest and proto in (6, 17) and not (proto == 17 and body[6:8] == b"\0\0"):
            if checksum(ip[12:20] + struct.pack("!BBH", 0, proto, len(body)) + body):
                self.problem(name + " checksum", frame)
        if guest and proto == 1 and checksum(body):
            self.problem("icmp checksum", frame)
        if proto == 6 and len(body) >= 20:
            self.tcp(ip[12:20], body, way, now)
        return name

    def tcp(self, addresses, seg, way, now):
        sport, dport, seq, ack, off, bits = struct.unpack_from("!HHIIBB", seg)
        size = len(seg) - (off >> 4) * 4
        syn, fin, rst, has_ack = bits & 2, bits & 1, bits & 4, bits & 16
        key = (addresses[:4], sport, addresses[4:], dport)
        back = (addresses[4:], dport, addresses[:4], sport)
        guest = way == TO_HOST
        side = "guest" if guest else "host"
        options, sacks = self.parse(seg[20:(off >> 4) * 4])
        if rst:
            self.count[side + "_resets"] += 1
            return
        flow = self.flows.get(key)
        if syn and (flow is None or flow.isn != seq):
            flow = self.flows[key] = Flow()
            flow.isn, flow.next, flow.options = seq, seq, options
            self.count[side + ("_accepts" if has_ack else "_connects")] += 1
            if guest:
                self.guest_isn.append(seq)
                self.syn_options.append(options)
        if flow is None:
            return
        length = size + bool(syn) + bool(fin)
        if length:
            if flow.next is None or after(seq + length & 0xffffffff, flow.next):
                flow.next = seq + length & 0xffffffff
                flow.first_sent[seq] = now
                if flow.acked is None or not after(flow.acked, flow.isn + 1 & 0xffffffff):
                    flow.first_flight += size
            elif not (size <= 1 and flow.acked is not None and seq == flow.acked - 1 & 0xffffffff):
                self.count[side + "_retransmits"] += 1
                fast = flow.dupacks >= 3 or flow.sacked
                self.count[side + ("_fast_retransmits" if fast else "_timeout_retransmits")] += 1
                if guest and seq in flow.first_sent and len(self.waits) < 100000:
                    self.waits.append(round(now - flow.first_sent[seq], 4))
        self.count[side + "_tcp_bytes"] += size
        other = self.flows.get(back)
        if has_ack and other is not None:
            if sacks:
                self.count[side + "_sacks"] += 1
            if other.acked is None or after(ack, other.acked):
                if other.first_flight and other.acked is not None and not after(other.acked, other.isn + 1 & 0xffffffff):
                    if not guest:
                        self.first_flights.append(other.first_flight)
                other.acked, other.dupacks, other.sacked = ack, 0, bool(sacks)
                for s in [s for s in other.first_sent if not after(s, ack)]:
                    if s != ack:
                        del other.first_sent[s]
            elif ack == other.acked and not length:
                other.dupacks += 1
                other.sacked = other.sacked or bool(sacks)

    @staticmethod
    def parse(raw):
        found, sacks, i = {}, 0, 0
        while i < len(raw) and raw[i]:
            if raw[i] == 1:
                i += 1
                continue
            if i + 1 >= len(raw) or raw[i + 1] < 2:
                break
            kind, size = raw[i], raw[i + 1]
            value = raw[i + 2:i + size]
            if kind == 2:
                found["mss"] = int.from_bytes(value, "big")
            elif kind == 3:
                found["wscale"] = value[0] if value else 0
            elif kind == 4:
                found["sack"] = True
            elif kind == 5:
                sacks += len(value) // 8
            elif kind == 8:
                found["timestamps"] = True
            i += size
        return found, sacks

    def report(self):
        waits = sorted(self.waits)
        return {**self.count, "bad": self.bad, "guest_isn": self.guest_isn[-4000:],
                "guest_syn_options": self.syn_options[-4000:], "guest_first_flights": self.first_flights[-4000:],
                "guest_retransmit_wait_median": waits[len(waits) // 2] if waits else None}


class Wire:
    """What is on its way, and the dice."""

    def __init__(self, seed, rates=None, log=None):
        self.rng = random.Random(seed)
        self.rates = dict(RATES, **(rates or {}))
        self.log = log
        self.queue = []             # (time of arrival, number, way, frame)
        self.number = 0
        self.last = {TO_GUEST: 0.0, TO_HOST: 0.0}
        self.count = {way: collections.Counter() for way in (TO_GUEST, TO_HOST)}
        self.newest = {TO_GUEST: -1, TO_HOST: -1}
        self.delay_ms = {TO_GUEST: 0.0, TO_HOST: 0.0}

    def delay(self):
        return self.rng.uniform(self.rates["min_ms"], self.rates["max_ms"]) / 1000

    def send(self, frame, way, now, kind=""):
        """A frame enters the wire."""
        count, rates, rng = self.count[way], self.rates, self.rng
        count["frames"] += 1
        pieces = fragments(frame, rng) if rng.random() < rates["fragment"] else None
        if pieces:
            count["fragmented"] += 1
            count["fragments"] += len(pieces)
        for piece in pieces or [frame]:
            fate = []
            count["pieces"] += 1
            if rng.random() < rates["loss"]:
                count["lost"] += 1
                fate.append("lost")
            else:
                self.put(piece, way, now, rng.random() < rates["reorder"], fate)
                if rng.random() < rates["duplicate"]:
                    count["duplicated"] += 1
                    fate.append("duplicate")
                    self.put(piece, way, now, True, fate)
            if self.log:
                self.log.write(json.dumps({"t": round(now, 5), "way": way, "kind": kind, "bytes": len(piece),
                                           "fragment": bool(pieces), "fate": fate}) + "\n")

    def put(self, piece, way, now, alone, fate):
        delay = self.delay()
        at = now + delay
        if alone:
            self.count[way]["out_of_turn"] += 1
            fate.append("own delay")
        else:
            at = self.last[way] = max(at, self.last[way])
        self.delay_ms[way] += (at - now) * 1000
        fate.append(round((at - now) * 1000, 2))
        self.number += 1
        heapq.heappush(self.queue, (at, self.number, way, piece))

    def due(self, now):
        """Frames that arrive now."""
        while self.queue and self.queue[0][0] <= now:
            _, number, way, frame = heapq.heappop(self.queue)
            self.count[way]["delivered"] += 1
            if number < self.newest[way]:
                self.count[way]["overtaken"] += 1       # something sent later has already arrived
            self.newest[way] = max(self.newest[way], number)
            yield way, frame

    def report(self):
        return {way: dict(c, mean_delay_ms=round(self.delay_ms[way] / max(1, c["delivered"]), 2))
                for way, c in self.count.items()}


# --------------------------------------------------------------------------
# Between a TAP device and QEMU


def open_tap():
    """Create the TAP device in this network namespace and give it the host's address."""
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
    fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH22x", TAP.encode(), 0x0002 | 0x1000))      # TUNSETIFF: TAP, NO_PI
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        def address(ip):
            return struct.pack("16sHH4s8x", TAP.encode(), socket.AF_INET, 0, socket.inet_aton(ip))
        fcntl.ioctl(s, 0x8916, address(HOST_IP))                                            # SIOCSIFADDR
        fcntl.ioctl(s, 0x891c, address("255.255.255.0"))                                    # SIOCSIFNETMASK
        for name in (TAP, "lo"):
            fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", name.encode(), 0x1 | 0x40))       # UP, RUNNING
    # The host asks three times who has an address, and gives up.  On this wire that is not enough.
    for name, value in (("ipv6/conf/%s/disable_ipv6", "1"), ("ipv4/neigh/%s/mcast_solicit", "20"), ("ipv4/neigh/%s/ucast_solicit", "20")):
        try:
            with open("/proc/sys/net/" + name % TAP, "w") as f:
                f.write(value)
        except OSError:
            pass
    return fd


def listen(path):
    s = socket.socket(socket.AF_UNIX)
    s.bind(path)
    s.listen(4)
    return s


def serve(args):
    log = open(args.log, "w") if args.log else None
    wire = Wire(args.seed, {k: getattr(args, k) for k in RATES}, log)
    watch = Watch()
    tap = open_tap()
    door, control = listen(args.socket), listen(args.control)
    print("ready", flush=True)
    qemu, inbox, outbox = None, bytearray(), bytearray()
    talkers = {}
    while True:
        now = time.monotonic()
        for way, frame in wire.due(now):
            if way == TO_HOST:
                try:
                    os.write(tap, frame)
                except OSError:
                    wire.count[way]["refused"] += 1
            elif qemu:
                outbox += struct.pack("!I", len(frame)) + frame
        wait = max(0.0, wire.queue[0][0] - time.monotonic()) if wire.queue else 1.0
        readers = [tap, door, control] + ([qemu] if qemu else []) + list(talkers)
        ready, writable, _ = select.select(readers, [qemu] if qemu and outbox else [], [], wait)
        now = time.monotonic()
        if writable:
            try:
                del outbox[:qemu.send(outbox[:262144])]
            except OSError:
                pass
        if tap in ready:
            for _ in range(64):
                try:
                    frame = os.read(tap, 65536)
                except BlockingIOError:
                    break
                wire.send(frame, TO_GUEST, now, watch.see(frame, TO_GUEST, now))
        if door in ready:
            fresh, _ = door.accept()
            if qemu:
                qemu.close()
            fresh.setblocking(False)
            qemu, inbox, outbox = fresh, bytearray(), bytearray()
        elif qemu in ready:
            try:
                data = qemu.recv(262144)
            except BlockingIOError:
                data = None
            except OSError:
                data = b""
            if data == b"":
                qemu.close()
                qemu = None
            elif data:
                inbox += data
                at = 0
                while len(inbox) - at >= 4:
                    size, = struct.unpack_from("!I", inbox, at)
                    if len(inbox) - at - 4 < size:
                        break
                    frame = bytes(inbox[at + 4:at + 4 + size])
                    at += 4 + size
                    wire.send(frame, TO_HOST, now, watch.see(frame, TO_HOST, now))
                del inbox[:at]
        if control in ready:
            fresh, _ = control.accept()
            talkers[fresh] = b""
        for s in [s for s in talkers if s in ready]:
            data = s.recv(65536)
            if not data:
                del talkers[s]
                s.close()
                continue
            *lines, talkers[s] = (talkers[s] + data).split(b"\n")
            for line in lines:
                msg = json.loads(line)
                if msg["cmd"] == "quit":
                    if log:
                        log.close()
                    s.sendall(b'{"ok": true}\n')
                    return
                if msg["cmd"] == "rates":
                    wire.rates.update({k: float(v) for k, v in msg["rates"].items() if k in RATES})
                answer = {"ok": True, "rates": wire.rates, "wire": wire.report(), "tcp": watch.report()}
                s.setblocking(True)
                s.sendall(json.dumps(answer).encode() + b"\n")


# --------------------------------------------------------------------------


def selftest():
    """Push made-up frames through the wire and compare what comes out with what was promised."""
    problems = []

    def expect(ok, what):
        print(("ok    " if ok else "WRONG ") + what)
        if not ok:
            problems.append(what)

    rng = random.Random(1)

    def packet(i, size):
        body = struct.pack("!I", i) + rng.randbytes(size - 4)
        head = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + size, i & 0xffff, 0x4000, 64, 253, 0,
                                     bytes([10, 77, 0, 1]), bytes([10, 77, 0, 2])))
        struct.pack_into("!H", head, 10, checksum(bytes(head)))
        return b"\2" * 12 + b"\x08\x00" + bytes(head) + body

    # Fragments must put themselves together again.
    good = True
    for i in range(300):
        frame = packet(i, rng.randrange(MIN_FRAGMENT, 1480))
        parts = fragments(frame, rng)
        whole, end = bytearray(len(frame) - 34), None
        for p in parts:
            total, ident, flags = struct.unpack_from("!HHH", p, 16)
            good &= checksum(p[14:34]) == 0 and total == len(p) - 14 and ident != 0
            at = (flags & 0x1fff) * 8
            whole[at:at + total - 20] = p[34:]
            if not flags & 0x2000:
                end = at + total - 20
        good &= 2 <= len(parts) <= 4 and bytes(whole) == frame[34:] and end == len(whole)
    expect(good, "300 packets cut into fragments are whole again when put together")
    expect(fragments(packet(1, 100), rng) is None, "small packets stay in one piece")

    def run(rates, count=20000):
        wire = Wire(7, rates)
        got, now = collections.Counter(), 0.0
        order, delays = [], []
        for i in range(count):
            now = i * 0.001
            wire.send(struct.pack("!I", i) + b"x" * 60, TO_GUEST, now)
            for _, frame in wire.due(now):
                n, = struct.unpack_from("!I", frame)
                got[n] += 1
                order.append(n)
                delays.append(now - n * 0.001)
        for _, frame in wire.due(now + 10):
            n, = struct.unpack_from("!I", frame)
            got[n] += 1
            order.append(n)
        return wire, got, order, delays

    wire, got, order, delays = run({})
    c = wire.count[TO_GUEST]
    lost = 1 - len(got) / 20000
    expect(0.04 < lost < 0.06 and c["lost"] == 20000 - len(got), "%.1f %% lost, and counted" % (lost * 100))
    twice = sum(1 for n in got.values() if n == 2) / 20000
    expect(0.02 < twice < 0.04 and max(got.values()) == 2, "%.1f %% arrive twice" % (twice * 100))
    late = sum(1 for a, b in zip(order, order[1:]) if b < a)
    expect(late > 500 and c["overtaken"] > 500, "%d times a frame arrived behind a later one" % late)
    expect(min(delays) >= 0.004 and max(delays) <= 0.042, "delays from %.1f to %.1f ms" % (min(delays) * 1000, max(delays) * 1000))
    wire, got, order, _ = run({k: 0.0 for k in RATES})
    expect(order == list(range(20000)) and not wire.count[TO_GUEST]["lost"], "with all rates at 0 nothing happens")
    expect(run({})[2] == run({})[2], "the same seed does the same again")

    # The watcher: a retransmission, a SACK and a wrong checksum.
    def segment(seq, ack, bits, payload=b"", options=b"", from_guest=True, spoil=False):
        a, b = bytes([10, 77, 0, 2]), bytes([10, 77, 0, 1])
        ports = (6379, 40000)
        if not from_guest:
            a, b, ports = b, a, ports[::-1]
        options += b"\1" * (-len(options) % 4)
        seg = struct.pack("!HHIIBBHHH", *ports, seq & 0xffffffff, ack & 0xffffffff, (20 + len(options)) // 4 << 4,
                          bits, 1000, 0, 0) + options + payload
        total = checksum(a + b + struct.pack("!BBH", 0, 6, len(seg)) + seg) ^ (1 if spoil else 0)
        seg = seg[:16] + struct.pack("!H", total) + seg[18:]
        head = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), 1, 0x4000, 64, 6, 0, a, b))
        struct.pack_into("!H", head, 10, checksum(bytes(head)))
        return b"\2" * 12 + b"\x08\x00" + bytes(head) + seg

    watch = Watch()
    base = 0xfffffff0           # wraps around on the way
    mss = b"\2\4\5\xb4\4\2"
    watch.see(segment(500, 0, 2, options=mss, from_guest=False), TO_GUEST, 0.0)
    watch.see(segment(base, 501, 18, options=mss), TO_HOST, 0.01)
    watch.see(segment(501, base + 1, 16, from_guest=False), TO_GUEST, 0.02)
    for i in range(5):
        watch.see(segment(base + 1 + 100 * i, 501, 16, b"d" * 100), TO_HOST, 0.03)
    hole = struct.pack("!BBII", 5, 10, base + 101 & 0xffffffff, base + 501 & 0xffffffff)
    watch.see(segment(501, base + 1, 16, options=hole, from_guest=False), TO_GUEST, 0.05)
    watch.see(segment(base + 1, 501, 16, b"d" * 100), TO_HOST, 0.06)
    watch.see(segment(501, base + 501, 16, from_guest=False), TO_GUEST, 0.08)
    watch.see(segment(base + 501, 501, 16, b"e" * 10, spoil=True), TO_HOST, 0.09)
    r = watch.report()
    expect(r["guest_accepts"] == 1 and r["host_connects"] == 1 and r["guest_isn"] == [base], "a connection is noticed")
    expect(r["guest_syn_options"] == [{"mss": 1460, "sack": True}], "TCP options are read")
    expect(r.get("guest_retransmits") == 1 and r.get("guest_fast_retransmits") == 1, "one fast retransmission is counted")
    expect(r["host_sacks"] == 1 and "guest_sacks" not in r, "selective acknowledgements are counted")
    expect(r["guest_first_flights"] == [500], "the first flight is measured")
    expect(r["guest_bad_packets"] == 1 and "tcp checksum" in r["bad"][0], "a wrong checksum is noticed")
    print("selftest", "FAIL" if problems else "PASS")
    return 1 if problems else 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--selftest", action="store_true")
    p.add_argument("--socket")
    p.add_argument("--control")
    p.add_argument("--log")
    p.add_argument("--seed", type=int, default=0)
    for name, value in RATES.items():
        p.add_argument("--" + name.replace("_", "-"), type=float, default=value)
    args = p.parse_args()
    if args.selftest:
        return selftest()
    if not args.socket or not args.control:
        p.error("--socket and --control are required")
    serve(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())

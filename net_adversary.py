#!/usr/bin/env python3
"""A hostile wire between a QEMU guest and the network stack of this host.

    python3 net_adversary.py --socket SOCK --control CTL [--log LOG.jsonl] [--seed N] [rates]
    python3 net_adversary.py --selftest        no QEMU, no root: does it do to packets what it says?

One end is the unix socket of `-netdev stream` (each Ethernet frame behind its length, 32 bits, big
endian).  The other end is a TAP device, so the peer of the guest is the TCP/IP stack of the host
kernel.  Run it in a network namespace of its own (`unshare -n`, or `unshare -Urn` without root); it
creates and configures the device there.  Whoever wants to talk to the guest joins that namespace.

Between the two lies a router with a narrow link behind it, 1280 bytes.  What is larger and may not
be cut is thrown away, and its sender gets ICMP `fragmentation needed`; what may be cut is cut.  IPv6
gets `packet too big`.  The host kernel need not know IPv6: the router speaks NDP itself and
translates (RFC 7915), so that the guest's fd77::2 is 10.77.0.6 for the host.

What then happens to every frame, in both directions and independently:
    loss       5 %   it never arrives
    duplicate  3 %   it arrives twice, at two different times
    jitter           it arrives 5 to 40 ms later; frames keep their order, except
    reorder   10 %   these run with a delay of their own and overtake, or are overtaken
    fragment  12 %   of the IPv4 packets that are large enough: cut into 2 to 4 fragments, each
                     of which is then lost, delayed and duplicated on its own

`attack` on the control socket starts, with rates of its own, what comes from strangers: half-open
connections under false names (SYN flood), and pieces of IPv4 packets that never become whole,
overlap (teardrop) or reach beyond 65535 bytes.  Answers to the strangers are counted and vanish.

It also watches.  It checks every checksum the guest sends and follows every TCP connection, so
that the verifier can ask what really happened: `stats` on the control socket, one JSON object per
line.  `rates` changes the rates, `attack` those of the attack, `quit` ends the process.  Every decision is written to the log.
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
MTU = 1280              # of the narrow link
ROUTER_IP = "10.77.0.254"
# IPv6: the guest, the router (its default gateway), and the host far behind the router
GUEST_IP6, ROUTER_IP6, HOST_IP6 = "fd77::2", "fd77::1", "fd99::1"
SHADOW_IP = "10.77.0.6"         # how the host sees GUEST_IP6
ATTACK = {"syn": 0.0, "fragment": 0.0}      # frames in a second
STRANGERS = b"\xc6\x12"         # 198.18.0.0/16, a network that exists nowhere: whoever attacks says he lives there
DAMAGED = b"\xc6\x13"           # 198.19.0.0/16: his packets have a wrong checksum and deserve no answer at all


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def ip4(src, dst, proto, body, ident=0, flags=0x4000, ttl=64):
    """An IPv4 packet; `flags` holds the fragment offset as well."""
    head = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, flags, ttl, proto, 0, src, dst))
    struct.pack_into("!H", head, 10, checksum(bytes(head)))
    return bytes(head) + body


def with_checksum(body, at, src, dst, proto):
    """TCP, UDP or ICMPv6 with its checksum over the pseudo header filled in; addresses of either family."""
    body = bytearray(body)
    body[at:at + 2] = b"\0\0"
    total = checksum(src + dst + struct.pack("!II", len(body), proto) + bytes(body))
    struct.pack_into("!H", body, at, total or (0xffff if proto == 17 else 0))
    return bytes(body)


CHECKSUM_AT = {6: 16, 17: 6, 58: 2}
MAPPED = ((socket.inet_aton(SHADOW_IP), socket.inet_pton(socket.AF_INET6, GUEST_IP6)),
          (socket.inet_aton(HOST_IP), socket.inet_pton(socket.AF_INET6, HOST_IP6)))
TO_V4, TO_V6 = {six: four for four, six in MAPPED}, dict(MAPPED)


def to_v4(frame):
    """An IPv6 frame of the guest as the host shall see it; None if there is nothing to translate."""
    size, proto, ttl = struct.unpack_from("!HBB", frame, 18)
    src, dst, body = frame[22:38], frame[38:54], frame[54:54 + size]
    if src not in TO_V4 or dst not in TO_V4 or proto not in CHECKSUM_AT:
        return None
    a, b = TO_V4[src], TO_V4[dst]
    if proto == 58:
        if body[0] not in (128, 129):
            return None
        body = bytearray(body)
        body[0], body[2:4] = 8 if body[0] == 128 else 0, b"\0\0"
        struct.pack_into("!H", body, 2, checksum(bytes(body)))
        return frame[:12] + b"\x08\0" + ip4(a, b, 1, bytes(body), ttl=max(1, ttl - 1))
    return frame[:12] + b"\x08\0" + ip4(a, b, proto, with_checksum(body, CHECKSUM_AT[proto], a, b, proto), ttl=max(1, ttl - 1))


def to_v6(frame):
    """An IPv4 frame of the host for SHADOW_IP as the guest shall see it."""
    ip = frame[14:]
    total, _, flags = struct.unpack_from("!HHH", ip, 2)
    src, dst, proto, body = ip[12:16], ip[16:20], ip[9], ip[(ip[0] & 15) * 4:total]
    if src not in TO_V6 or dst not in TO_V6 or flags & 0x3fff:
        return None
    a, b = TO_V6[src], TO_V6[dst]
    if proto == 1:
        if body[0] not in (0, 8):
            return None
        body, proto = bytes([128 if body[0] == 8 else 129]) + body[1:], 58
    elif proto not in CHECKSUM_AT:
        return None
    body = with_checksum(body, CHECKSUM_AT[proto], a, b, proto)
    return frame[:12] + b"\x86\xdd" + struct.pack("!IHBB", 0x60000000, len(body), proto, 63) + a + b + body


def cut(frame, mtu):
    """An IPv4 frame in pieces that fit through a link of `mtu` bytes."""
    header = (frame[14] & 15) * 4
    total, ident, flags = struct.unpack_from("!HHH", frame, 16)
    payload, room, out = frame[14 + header:14 + total], (mtu - header) // 8 * 8, []
    for at in range(0, len(payload), room):
        piece = payload[at:at + room]
        head = bytearray(frame[14:14 + header])
        more = 0x2000 if at + room < len(payload) else flags & 0x2000
        struct.pack_into("!HHH", head, 2, header + len(piece), ident, (flags & 0x1fff) + at // 8 | more)
        head[10:12] = b"\0\0"
        struct.pack_into("!H", head, 10, checksum(bytes(head)))
        out.append(frame[:14] + bytes(head) + piece)
    return out


class Router:
    """The way between guest and host: a narrow link, and IPv6 on the guest's side of it."""

    def __init__(self, host_mac):
        self.host_mac, self.guest_mac = host_mac, bytes.fromhex(GUEST_MAC.replace(":", ""))
        self.count = {way: collections.Counter() for way in (TO_GUEST, TO_HOST)}
        self.largest = {TO_GUEST: 0, TO_HOST: 0}
        self.asked = None           # when the guest was last asked for its address
        self.bad = 0                # IPv6 packets of the guest with a wrong checksum
        self.v6 = collections.Counter()

    def icmp6(self, body, dst, dst_mac):
        src = socket.inet_pton(socket.AF_INET6, ROUTER_IP6)
        body = with_checksum(body, 2, src, dst, 58)
        return dst_mac + self.host_mac + b"\x86\xdd" + struct.pack("!IHBB", 0x60000000, len(body), 58, 255) + src + dst + body

    def narrow(self, frame, way):
        """(frames that go on, frames that go back) for one frame."""
        kind = frame[12:14]
        if kind == b"\x08\0":
            total, _, flags = struct.unpack_from("!HHH", frame, 16)
            mtu = MTU - 20 if frame[30:34] == MAPPED[0][0] else MTU
            self.largest[way] = max(self.largest[way], total)
            if total <= mtu:
                return [frame], []
            if not flags & 0x4000:
                self.count[way]["cut"] += 1
                return cut(frame, mtu), []
            self.count[way]["too_big"] += 1
            body = struct.pack("!BBHHH", 3, 4, 0, 0, mtu) + frame[14:14 + (frame[14] & 15) * 4 + 8]
            body = body[:2] + struct.pack("!H", checksum(body)) + body[4:]
            return [], [frame[6:12] + frame[:6] + kind + ip4(socket.inet_aton(ROUTER_IP), frame[26:30], 1, body)]
        if kind == b"\x86\xdd":
            size = 40 + struct.unpack_from("!H", frame, 18)[0]
            self.largest[way] = max(self.largest[way], size)
            if size <= MTU:
                return [frame], []
            self.count[way]["too_big"] += 1
            return [], [self.icmp6(struct.pack("!BBHI", 2, 0, 0, MTU) + frame[14:14 + 1180], frame[22:38], frame[6:12])]
        return [frame], []

    def neighbour(self, frame):
        """NDP of the guest: (answers to it, was that all?)."""
        src, dst, body = frame[22:38], frame[38:54], frame[54:]
        if frame[20] != 58 or body[0] < 130:
            return [], False
        gate = socket.inet_pton(socket.AF_INET6, ROUTER_IP6)
        self.v6["ndp"] += 1
        if body[0] == 135 and body[8:24] == gate and any(src):
            self.v6["solicited"] += 1
            return [self.icmp6(struct.pack("!BBHI", 136, 0, 0, 0xe0000000) + gate + b"\2\1" + self.host_mac, src, frame[6:12])], True
        if body[0] == 136 and body[8:24] == MAPPED[0][1] and self.guest_mac in body[24:]:
            self.v6["advertised"] += 1
        return [], True

    def solicit(self, now):
        """Ask for the guest's address, as every neighbour does now and then."""
        if self.asked is not None and now - self.asked < 5:
            return []
        self.asked = now
        target = MAPPED[0][1]
        group = bytes.fromhex("ff0200000000000000000001ff") + target[13:]
        return [self.icmp6(struct.pack("!BBHI", 135, 0, 0, 0) + target + b"\1\1" + self.host_mac, group, b"\x33\x33" + group[12:])]

    def from_guest(self, frame):
        """(frames for the host, frames back to the guest), IPv6 translated."""
        if frame[12:14] == b"\x86\xdd":
            size, proto = struct.unpack_from("!HB", frame, 18)
            body = frame[54:54 + size]
            if len(body) < size or proto in CHECKSUM_AT and checksum(frame[22:54] + struct.pack("!II", size, proto) + body):
                self.bad += 1
                return [], []
            back, done = self.neighbour(frame)
            if done:
                return [], back
            on, back = self.narrow(frame, TO_HOST)
            self.v6["packets"] += len(on)
            return [f for f in map(to_v4, on) if f], back
        return self.narrow(frame, TO_HOST)

    def from_host(self, frame, now):
        """(frames for the guest, frames back to the host)."""
        if frame[12:14] == b"\x08\x06" and frame[20:22] == b"\0\1" and frame[38:42] == MAPPED[0][0]:
            answer = frame[14:20] + b"\0\2" + self.guest_mac + frame[38:42] + frame[22:32]
            return [], [frame[6:12] + self.guest_mac + frame[12:14] + answer]
        on, back = self.narrow(frame, TO_GUEST)
        if frame[12:14] == b"\x08\0" and frame[30:34] == MAPPED[0][0]:
            on = self.solicit(now) + [f for f in map(to_v6, on) if f]
        return on, back

    def report(self):
        return {"mtu": MTU, "largest": self.largest, "v6": dict(self.v6), "v6_bad": self.bad, **{w: dict(c) for w, c in self.count.items()}}


class Attack:
    """Strangers.  Everything here is sent on purpose and is never finished."""

    def __init__(self, seed, host_mac):
        self.rng = random.Random("attack-%s" % seed)
        self.head = bytes.fromhex(GUEST_MAC.replace(":", "")) + host_mac + b"\x08\0"
        self.guest = socket.inet_aton(GUEST_IP)
        self.rates, self.port = dict(ATTACK), 0
        self.owed = {k: 0.0 for k in ATTACK}
        self.last = None
        self.count = collections.Counter()

    def running(self):
        return any(self.rates.values())

    def set(self, rates, port):
        self.rates = {k: float(rates.get(k, 0)) for k in ATTACK}
        self.port = port or self.port
        self.last = None

    def frames(self, now):
        """What is due since the last time."""
        if not self.running():
            return
        if self.last is not None:
            self.count["seconds"] += now - self.last
            for what, rate in self.rates.items():
                self.owed[what] = min(self.owed[what] + (now - self.last) * rate, max(50.0, rate))
        self.last = now
        while self.owed["syn"] >= 1:
            self.owed["syn"] -= 1
            yield self.syn()
        while self.owed["fragment"] >= 1:
            for ip in self.piece():
                self.owed["fragment"] -= 1
                self.count["fragments"] += 1
                yield self.head + ip

    def stranger(self, net=STRANGERS):
        return net + self.rng.randbytes(2)

    def syn(self):
        rng, dice = self.rng, self.rng.random()
        src, port, bits, options, data = self.stranger(), self.port, 2, b"\2\4\5\xb4\4\2\x08\x0a" + rng.randbytes(4) + bytes(4) + b"\1\3\3\7", b""
        kind = "syn"
        if dice < 0.08:             # somebody who would have to be found with ARP first, and is not there
            src = bytes([10, 77, 0, rng.randrange(100, 250)])
        elif dice < 0.12:
            kind, port = "syn_closed_port", rng.randrange(1, 1024)
        elif dice < 0.15:           # options that end in the middle, or have no length
            options = rng.choice((b"\2\0\0\0", b"\2\x28\5\xb4", b"\3\3\xff\0", b"\x08\x0a\0\0", b"\5\x22\0\0", b"\2\4\0\0", b"\2\4\0\1"))
        elif dice < 0.17:
            kind, bits = "syn_nonsense", rng.choice((3, 6, 7, 0x3f, 0x2b))
        elif dice < 0.19:
            data = rng.randbytes(rng.randrange(1, 1200))
        elif dice < 0.21:           # names nobody may have
            kind = "syn_martian"
            src = rng.choice((b"\x7f\0\0\1", b"\xff\xff\xff\xff", b"\xe0\0\0\1", b"\x0a\x4d\0\xff", bytes(4), self.guest))
        elif dice < 0.23:
            kind, src = "syn_damaged", self.stranger(DAMAGED)
        sport = rng.randrange(1024, 65536)
        seg = struct.pack("!HHIIBBHHH", sport, port, rng.getrandbits(32), 0, (20 + len(options)) // 4 << 4, bits,
                          rng.randrange(65536), 0, 0) + options + data
        seg = with_checksum(seg, 16, src, self.guest, 6)
        if kind == "syn_damaged":
            seg = seg[:16] + bytes([seg[16] ^ 0x55]) + seg[17:]
        self.count[kind] += 1
        return self.head + ip4(src, self.guest, 6, seg, ident=rng.randrange(65536), flags=0)

    def piece(self):
        """Some pieces of one packet, never all of them, or some that contradict each other."""
        rng, dice = self.rng, self.rng.random()
        src, proto, ident = self.stranger(), rng.choice((1, 6, 17)), rng.randrange(65536)

        def part(at, size, more):
            return ip4(src, self.guest, proto, rng.randbytes(size), ident, at // 8 | (0x2000 if more else 0))
        if dice < 0.50:
            self.count["bomb_head"] += 1
            return [part(0, rng.randrange(1, 156) * 8, True)]
        if dice < 0.65:
            self.count["bomb_tail"] += 1
            return [part(rng.randrange(1, 8000) * 8, rng.randrange(1, 1200), False)]
        if dice < 0.75:
            self.count["bomb_teardrop"] += 1
            return [part(0, 40, True), part(24, 4, False)]
        if dice < 0.85:
            self.count["bomb_overlap"] += 1
            return [part(0, 1200, True), part(800, 800, True), part(400, 1200, True), part(1200, 100, False)]
        if dice < 0.90:
            self.count["bomb_crumbs"] += 1
            return [part(at * 16, 8, True) for at in range(30)]
        if dice < 0.95:
            self.count["bomb_beyond"] += 1
            return [part(65528, 1000, rng.random() < 0.5), part(0, 1200, True)]
        self.count["bomb_huge"] += 1
        return [part(at * 1240, 1240, True) for at in range(52) if at != 20]

    def answer(self, frame):
        """Does this frame of the guest go to a stranger?"""
        if frame[12:14] == b"\x08\x06":
            if frame[20:22] == b"\0\1" and frame[38:41] == b"\x0a\x4d\0" and 100 <= frame[41] < 250:
                self.count["arp_for_strangers"] += 1
                return True
            return False
        if frame[12:14] != b"\x08\0":
            return False
        dst = frame[30:34]
        near = dst[:3] == b"\x0a\x4d\0" and 100 <= dst[3] < 250
        if dst[:2] not in (STRANGERS, DAMAGED) and not near:
            if dst in (b"\x7f\0\0\1", b"\xff\xff\xff\xff", b"\xe0\0\0\1", b"\x0a\x4d\0\xff", bytes(4), self.guest) and frame[23] == 6:
                self.count["answers_to_martians"] += 1
                return True
            return False
        if dst[:2] == DAMAGED:
            self.count["answers_to_damaged"] += 1
        elif frame[23] == 6:
            bits = frame[14 + (frame[14] & 15) * 4 + 13]
            self.count["answers_synack" if bits & 0x12 == 0x12 else "answers_rst" if bits & 4 else "answers_tcp"] += 1
        else:
            self.count["answers_other"] += 1
        return True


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

    def see(self, frame, way, now, follow=True):
        """Kind of a frame for the log.  Without `follow` only its form is checked."""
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
        if proto == 6 and len(body) >= 20 and follow:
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
        self.strangers = 0          # frames of the attack that have reached the guest

    def stranger(self, frame, now):
        """The attack does not suffer on this wire, and does not count in its accounts."""
        self.number += 1
        heapq.heappush(self.queue, (now + self.delay(), self.number, "stranger", frame))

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
            if way == "stranger":
                self.strangers += 1
                yield TO_GUEST, frame
                continue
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
        mac = fcntl.ioctl(s, 0x8927, struct.pack("16s16x", TAP.encode()))[18:24]            # SIOCGIFHWADDR
    # The host asks three times who has an address, and gives up.  On this wire that is not enough.
    for name, value in (("ipv6/conf/%s/disable_ipv6", "1"), ("ipv4/neigh/%s/mcast_solicit", "20"), ("ipv4/neigh/%s/ucast_solicit", "20")):
        try:
            with open("/proc/sys/net/" + name % TAP, "w") as f:
                f.write(value)
        except OSError:
            pass
    return fd, mac


def listen(path):
    s = socket.socket(socket.AF_UNIX)
    s.bind(path)
    s.listen(4)
    return s


def serve(args):
    log = open(args.log, "w") if args.log else None
    wire = Wire(args.seed, {k: getattr(args, k) for k in RATES}, log)
    watch = Watch()
    tap, mac = open_tap()
    router, attack = Router(mac), Attack(args.seed, mac)
    door, control = listen(args.socket), listen(args.control)
    print("ready", flush=True)
    qemu, inbox, outbox = None, bytearray(), bytearray()
    talkers = {}
    while True:
        now = time.monotonic()
        if qemu:
            for frame in attack.frames(now):
                wire.stranger(frame, now)
        for way, frame in wire.due(now):
            if way == TO_HOST:
                try:
                    os.write(tap, frame)
                except OSError:
                    wire.count[way]["refused"] += 1
            elif qemu:
                outbox += struct.pack("!I", len(frame)) + frame
        wait = max(0.0, wire.queue[0][0] - time.monotonic()) if wire.queue else 1.0
        if attack.running():
            wait = min(wait, 0.005)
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
                kind = watch.see(frame, TO_GUEST, now)
                on, back = router.from_host(frame, now)
                for f in on:
                    wire.send(f, TO_GUEST, now, kind)
                for f in back:
                    if f[12:14] == b"\x08\x06":      # for SHADOW_IP the router answers itself
                        os.write(tap, f)
                    else:
                        wire.send(f, TO_HOST, now, "too big")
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
                    if attack.answer(frame):
                        watch.see(frame, TO_HOST, now, False)
                        continue
                    on, back = router.from_guest(frame)
                    kind = watch.see(on[0] if on and frame[12:14] == b"\x86\xdd" else frame, TO_HOST, now)
                    for f in on:
                        wire.send(f, TO_HOST, now, kind)
                    for f in back:
                        wire.send(f, TO_GUEST, now, "router")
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
                if msg["cmd"] == "attack":
                    attack.set(msg["rates"], msg.get("port", 0))
                answer = {"ok": True, "rates": wire.rates, "wire": wire.report(), "tcp": watch.report(),
                          "router": router.report(), "attack": {**attack.count, "delivered": wire.strangers}}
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

    # The router: a narrow link and two families of addresses.
    router = Router(b"\2\0\0\0\0\1")
    guest, host = socket.inet_aton(GUEST_IP), socket.inet_aton(HOST_IP)
    ether = bytes.fromhex(GUEST_MAC.replace(":", "")) + router.host_mac + b"\x08\0"
    big = ether + ip4(host, guest, 17, rng.randbytes(1400), 77, 0)
    on, back = router.narrow(big, TO_GUEST)
    whole = b"".join(f[34:] for f in on)
    expect(len(on) == 2 and not back and whole == big[34:] and all(checksum(f[14:34]) == 0 and len(f) <= 14 + MTU for f in on),
           "a packet that is too large is cut")
    on, back = router.narrow(ether + ip4(host, guest, 6, rng.randbytes(1400)), TO_GUEST)
    expect(not on and len(back) == 1 and back[0][34:36] == b"\3\4" and back[0][40:42] == struct.pack("!H", MTU)
           and checksum(back[0][34:]) == 0 and checksum(back[0][14:34]) == 0 and back[0][30:34] == host,
           "and if it may not be cut, its sender hears about it")
    shadow, far = MAPPED[0], MAPPED[1]
    seg = with_checksum(struct.pack("!HHIIBBHHH", 40000, 443, 1, 0, 0x50, 2, 1000, 0, 0) + b"payload", 16, shadow[1], far[1], 6)
    six = router.host_mac + ether[:6] + b"\x86\xdd" + struct.pack("!IHBB", 0x60000000, len(seg), 6, 64) + shadow[1] + far[1] + seg
    on, back = router.from_guest(six)
    watch = Watch()
    watch.see(on[0], TO_HOST, 0.0)
    expect(len(on) == 1 and not back and not watch.bad and on[0][26:34] == shadow[0] + far[0], "IPv6 of the guest is IPv4 for the host")
    there = to_v6(on[0][:26] + on[0][30:34] + on[0][26:30] + on[0][34:])
    expect(there[54:70] == seg[:16] and there[22:54] == far[1] + shadow[1] and checksum(there[22:54] + struct.pack("!II", len(seg), 6) + there[54:]) == 0,
           "and the other way round")
    expect(router.from_guest(six[:-1] + b"?") == ([], []) and router.bad == 1, "a wrong checksum over IPv6 is noticed")
    on, back = router.from_guest(six[:54 - 36] + struct.pack("!HBB", 1400, 6, 64) + shadow[1] + far[1] +
                                 with_checksum(seg[:16] + bytes(1384), 16, shadow[1], far[1], 6))
    expect(not on and back and back[0][54] == 2 and struct.unpack_from("!I", back[0], 58)[0] == MTU, "IPv6: packet too big")

    # The attack: well-formed where it claims to be, never a whole packet, and as fast as promised.
    attack = Attack(3, router.host_mac)
    attack.set({"syn": 900, "fragment": 300}, 6379)
    pieces, sound, count = collections.defaultdict(list), True, 0
    for tick in range(2001):
        for frame in attack.frames(tick * 0.005):
            count += 1
            ip = frame[14:]
            total, ident, flags = struct.unpack_from("!HHH", ip, 2)
            sound &= checksum(ip[:20]) == 0 and total == len(ip)
            if flags & 0x3fff:
                pieces[ip[12:16], ident, ip[9]].append(((flags & 0x1fff) * 8, total - 20, flags & 0x2000))
            else:
                right = checksum(ip[12:20] + struct.pack("!BBH", 0, 6, len(ip) - 20) + ip[20:]) == 0
                sound &= right == (ip[12:14] != DAMAGED)
    expect(sound and 11500 < count < 12500 and attack.count["syn"] > 7500, "%d frames of attack in 10 seconds, %d of them good SYNs" % (
        count, attack.count["syn"]))
    ends = 0
    for got in pieces.values():
        end = [at + size for at, size, more in got if not more]
        covered = {i for at, size, _ in got for i in range(at // 8, (at + size + 7) // 8)}
        overlap = sum(size + 7 >> 3 for _, size, _ in got) > len(covered)
        ends += bool(end) and not overlap and covered >= set(range((end[0] + 7) // 8))
    expect(len(pieces) > 200 and ends == 0, "%d packets in pieces, none of them ever whole" % len(pieces))
    reply = router.host_mac + ether[:6] + b"\x08\0" + ip4(guest, b"\xc6\x12\1\2", 6, bytes(13) + b"\x12" + bytes(6))
    expect(attack.answer(reply) and attack.count["answers_synack"] == 1 and not attack.answer(big), "answers to strangers are recognized")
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

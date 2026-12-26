#!/usr/bin/env python3
"""Black-box verifier for Ondol v3: dynamic linking, /store, TCP/IP under attack, DNS and TLS.

    python3 verify_os_v3.py                   the real thing; last line is PASS or FAIL
    python3 verify_os_v3.py --gates G11       while developing; never prints PASS
    python3 verify_os_v3.py --seed HEX        repeat a run exactly; never prints PASS

Gates:
    G10    python3 and git from Alpine Linux, dynamically linked and unchanged: CPython's own tests
           for six modules, known work, a repository with branches and merges, address randomization;
           both once more as apps of `ondol-store`: nothing twice, nothing left behind
    G11    redis-server behind net_adversary.py and a link of 1280 bytes: sixteen clients and a binary
           stream while strangers flood it with half-open connections and incomplete packets, the
           limits the kernel keeps meanwhile, and what is left in the kernel afterwards
    G12    curl and python3 find a server by DNS and speak TLS 1.3 with it, over the same wire; they
           refuse certificates that are out of date or belong to somebody else; IPv6

It builds on the locked verify_os.py and verify_os_v2.py: the machine with four CPUs, the serial
console, the bookkeeping of checks.  Everything expected is computed on the host from a random seed,
and part of it is chosen only after the machine has booted.  The network of the host is not touched:
the wire lives in a network namespace of its own, which needs root or unprivileged user namespaces.

Exit status: 0 PASS, 1 FAIL, 2 usage, 3 partial run (--gates / --seed) went well.
"""
import argparse
import atexit
import collections
import datetime
import hashlib
import json
import os
import random
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(1, os.path.join(HERE, "targets_v3"))
sys.dont_write_bytecode = True
import assets  # noqa: E402  (this and the next four are locked)
import net_adversary as wire  # noqa: E402
import verify_os as v1  # noqa: E402
import verify_os_v2 as v2  # noqa: E402
from verify_os import Failure, log, read_file, sha256  # noqa: E402

IMAGE_MIB = 1024
MIB = 1 << 20
MEMORY = "1024M"
T_CMD, T_HEAVY = 300, 2700

STATIC = ("targets/busybox", "targets/faulttest")
GUEST = ("work.py", "abi.py", "aslr.py", "auxv.py", "udp_echo.py", "fetch.py", "sampler.py", "view.sh")
PYTHON_TESTS = json.loads(read_file(os.path.join(HERE, "targets_v3/python_tests.json")))
MAX_SILENCE = 25        # seconds a Redis client may wait for the next byte.  A lost packet costs about 0.3
MIN_LOSS, MAX_LOSS = 0.035, 0.065
MIN_REORDER = 0.07               # of the 10 % that get a delay of their own
MAX_FIRST_FLIGHT = 20 * 1460
PAYLOAD = 4 * MIB
MEMORY_SLACK = 24 * MIB
SYN_RATE, FRAGMENT_RATE = 900, 300      # strangers' frames per second
MIN_SYN_RATE = 500              # good, never finished SYNs per second that must have reached the guest
MAX_HALF_OPEN = 4096            # the largest table for them that still counts as a limit
HALF_OPEN_SECONDS = 15          # and for how long they may stay
FRAGMENT_PACKETS, FRAGMENT_BYTES, FRAGMENT_SECONDS = 64, 256 << 10, 15
MAX_CONNECT = 15                # seconds for a client's handshake during the flood
MAX_TURNED_AWAY = 3             # connections of 33, and of 160, that are reset at the door during the flood
MEMORY_UNDER_ATTACK = 128 * MIB         # redis-server's 20 MiB of data and the buffers of its clients are in there
CLOCK = 1.5                     # seconds the guest's clock may be wrong; the RTC only knows whole ones
TCP_PAGES = 4 * 256             # Linux keeps up to 1 MiB of socket memory at hand on each processor, and counts it as used

SERVICES = "http 80/tcp\nhttps 443/tcp\nssh 22/tcp\nftp 21/tcp\ntelnet 23/tcp\nsmtp 25/tcp\ndomain 53/udp\n"
HOSTS = "127.0.0.1 localhost\n"
# musl spreads its attempts over the timeout: one each second.
RESOLV = "nameserver %s\noptions timeout:5 attempts:5\n" % wire.HOST_IP
APPS = {"py": "python3", "scm": "git"}          # what ondol-store installs, and from which package

NETSTAT_SH = """\
# netstat.sh: every TCP socket of this kernel (local remote state txq:rxq), and the sums
while read n l r s q x; do [ "$n" = sl ] || echo "tcp $l $r $s $q"; done < /proc/net/tcp
cat /proc/net/sockstat
"""

METER_SH = """\
# meter.sh: what is in use right now
grep -E '^(MemFree|MemAvailable|MemTotal|Cached|Buffers):' /proc/meminfo
echo "procs $(ls -d /proc/[0-9]* | wc -l)"
"""

# How many packets lack a piece, by the kernel's account.
INCOMPLETE = "sed -n 's/^FRAG: inuse \\([0-9]*\\) .*/\\1/p' /proc/net/sockstat"
INTERRUPT_SH = """\
# interrupt.sh SECONDS: the power goes off in the middle of an installation, so to speak
ondol-store install scm git --from /verify/apk > /dev/null 2>&1 &
sleep $1
kill -9 $! 2> /dev/null
wait $! 2> /dev/null
ondol-store list | wc -l
ondol-store remove scm > /dev/null 2>&1
ondol-store gc
ls -1A /store | cat
"""

PYTESTS_SH = """\
# pytests.sh LANE NAME...: CPython's own tests, one module after the other
cd /tmp
export HOME=/root LANG=C.UTF-8
lane=$1; shift
for t in "$@"; do
  j=; [ $t = test_asyncio ] && j=-j3
  python3 -m test --timeout 1200 $j $t > /data/pytest.$t 2>&1 < /dev/null
  echo "$t $?" >> /data/pytests.$lane
done
"""


class Machine(v2.Machine):
    """The machine of v2 with more memory and, for some gates, a network card."""

    memory = MEMORY
    # A network program may well say `deadlock`; only the debug console is the kernel's own.

    def __init__(self, image, workdir, name, scale, net=None):
        self.net = net
        v2.FourCpus, saved = self.adapter(v2.FourCpus), v2.FourCpus
        try:
            super().__init__(image, workdir, name, scale)
        finally:
            v2.FourCpus = saved

    def adapter(machine, base):
        class WithNetwork(base):
            def Popen(self, argv, **kw):
                argv = list(argv)
                if machine.net:
                    i = argv.index("-nic")
                    argv[i:i + 2] = ["-netdev", "stream,id=net0,server=off,addr.type=unix,addr.path=%s" % machine.net,
                                     "-device", "virtio-net-pci,netdev=net0,mac=%s" % wire.GUEST_MAC]
                return super().Popen(argv, **kw)
        return WithNetwork


class Net:
    """net_adversary.py in a network namespace, and a way to start programs there."""

    def __init__(self, seed, log_path, rates=None):
        self.dir = tempfile.mkdtemp(prefix="ondol-")
        self.socket, self.control = self.dir + "/wire", self.dir + "/control"
        root = os.geteuid() == 0
        argv = ["unshare", "-n" if root else "-Urn", sys.executable, os.path.join(HERE, "net_adversary.py"),
                "--socket", self.socket, "--control", self.control, "--log", log_path, "--seed", str(seed)]
        for k, v in (rates or {}).items():
            argv += ["--" + k.replace("_", "-"), str(v)]
        self.proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, start_new_session=True)
        atexit.register(self.destroy)
        if self.proc.stdout.readline() != b"ready\n":
            self.destroy()
            raise Failure("net_adversary.py does not start (it needs /dev/net/tun and a network namespace)")
        self.enter = ["nsenter", "-t", str(self.proc.pid), "-n"] + ([] if root else ["-U", "--preserve-credentials"])
        self.talk = socket.socket(socket.AF_UNIX)
        self.talk.connect(self.control)
        self.reader = self.talk.makefile("rb")

    def ask(self, **msg):
        self.talk.sendall(json.dumps(msg).encode() + b"\n")
        line = self.reader.readline()
        if not line:
            raise Failure("net_adversary.py is gone")
        return json.loads(line)

    def popen(self, *args, **kw):
        return subprocess.Popen(self.enter + [sys.executable, os.path.join(HERE, "net_peer.py"), *map(str, args)],
                                stdout=subprocess.PIPE, start_new_session=True, **kw)

    def destroy(self):
        atexit.unregister(self.destroy)
        if self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGKILL)
        self.proc.wait()
        shutil.rmtree(self.dir, ignore_errors=True)


# --------------------------------------------------------------------------
# G10: a git repository, worked out here object by object


class Repository:
    """The commands for the guest, and with SHA-1 the names git must give to every object."""

    PERSON = "Ondol <ondol@example.org>"

    def __init__(self, rng):
        self.rng = rng
        self.clock = 1_700_000_000 + rng.randrange(10**7)
        self.files = {}
        self.script = []
        self.commits = {}
        self.order = []
        self.count = 0

    @staticmethod
    def name(kind, data):
        return hashlib.sha1(b"%s %d\0" % (kind, len(data)) + data).hexdigest()

    def tree(self, files):
        """Name of the tree object that holds {path: bytes}."""
        entries, below = [], collections.defaultdict(dict)
        for path, data in files.items():
            top, _, rest = path.partition("/")
            if rest:
                below[top][rest] = data
            else:
                entries.append((top.encode(), b"100644", self.name(b"blob", data)))
        entries += [(top.encode(), b"40000", self.tree(sub)) for top, sub in below.items()]
        entries.sort(key=lambda e: e[0] + (b"/" if e[1] == b"40000" else b""))
        return self.name(b"tree", b"".join(m + b" " + n + b"\0" + bytes.fromhex(h) for n, m, h in entries))

    def commit(self, message, parents, files):
        self.clock += self.rng.randrange(1, 100000)
        text = "tree %s\n" % self.tree(files) + "".join("parent %s\n" % p for p in parents)
        text += "author %s %d +0900\ncommitter %s %d +0900\n\n%s\n" % (self.PERSON, self.clock, self.PERSON, self.clock, message)
        self.order.append(self.name(b"commit", text.encode()))
        return self.order[-1], self.clock

    def text(self, lines):
        return "".join("%s %d\n" % (self.rng.randbytes(self.rng.randrange(3, 20)).hex(), i) for i in range(lines)).encode()


GIT_PY = r'''
"""gitwork.py PLAN: carry out a plan made on the host.  Only files are made here; git does the rest."""
import base64, json, os, subprocess, sys
plan = json.load(open(sys.argv[1]))
os.makedirs(plan["where"])
os.chdir(plan["where"])
env = dict(os.environ, HOME="/root", GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="Ondol", GIT_COMMITTER_NAME="Ondol",
           GIT_AUTHOR_EMAIL="ondol@example.org", GIT_COMMITTER_EMAIL="ondol@example.org")
for step in plan["steps"]:
    for path, data in step.get("write", {}).items():
        if os.path.dirname(path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(base64.b64decode(data))
    for argv in step["git"]:
        if "when" in step:
            env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = "%d +0900" % step["when"]
        r = subprocess.run(["git", *argv], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if r.returncode:
            print("git", *argv, "->", r.returncode, r.stdout)
            sys.exit(1)
print("done")
'''


def repository_plan(rng, where):
    """A main line and two branches: different files, the same file at two ends, deletions, renames."""
    import base64
    repo = Repository(rng)
    steps = [{"git": [["init", "-q", "-b", "main"]]}]
    word = lambda: rng.randbytes(4).hex()

    def change(files, new, gone, message, parents):
        after = {**files, **new}
        for g in gone:
            del after[g]
        name, when = repo.commit(message, parents, after)
        git = ([["rm", "-q", *gone]] if gone else []) + [["add", "-A"], ["commit", "-q", "-m", message]]
        steps.append({"write": {p: base64.b64encode(d).decode() for p, d in new.items()}, "when": when, "git": git})
        return after, name

    base = {"file%02d.txt" % i: repo.text(rng.randrange(1, 60)) for i in range(20)}
    base.update({"src/part%d/m%02d.c" % (i % 4, i): repo.text(rng.randrange(20, 200)) for i in range(50)})
    base["src.txt"] = b"sorts between src/ and its neighbours\n"
    base["both.txt"] = repo.text(200)
    base["blob.bin"] = rng.randbytes(300_000)
    base["empty"] = b""
    files, main = change({}, base, [], "first " + word(), [])
    for i in range(4):
        new = {p: d + repo.text(3) for p, d in files.items() if p.startswith("src/part%d/" % i)}
        files, main = change(files, new, [], "grow %d %s" % (i, word()), [main])

    def lines(data, at, text):
        l = data.splitlines(True)
        l[at] = text
        return b"".join(l)

    fork, start = files, main
    steps.append({"git": [["checkout", "-q", "-b", "topic"]]})
    top = b"changed on topic %s\n" % word().encode()
    t, topic = change(fork, {"both.txt": lines(fork["both.txt"], 3, top), "docs/a/b/c.txt": repo.text(5)}, [], "topic 1 " + word(), [start])
    t, topic = change(t, {"src/part1/new.c": repo.text(50)}, ["file03.txt"], "topic 2 " + word(), [topic])
    steps.append({"git": [["checkout", "-q", "-b", "other", "main"]]})
    o, other = change(fork, {"other/%d" % i: repo.text(i) for i in range(1, 9)}, ["file07.txt", "src/part0/m00.c"], "other " + word(), [start])
    steps.append({"git": [["checkout", "-q", "main"]]})
    bottom = b"changed on main %s\n" % word().encode()
    m, main = change(fork, {"both.txt": lines(fork["both.txt"], 190, bottom)}, [], "main " + word(), [start])
    for branch, tip, theirs in (("topic", topic, t), ("other", other, o)):
        merged = dict(m)
        for p in set(fork) | set(theirs):
            if theirs.get(p) != fork.get(p) and p != "both.txt":
                merged.pop(p, None)
                if p in theirs:
                    merged[p] = theirs[p]
        if branch == "topic":
            merged["both.txt"] = lines(m["both.txt"], 3, top)
        message = "merge %s %s" % (branch, word())
        name, when = repo.commit(message, [main, tip], merged)
        steps.append({"when": when, "git": [["merge", "-q", "--no-ff", "-m", message, branch]]})
        m, main = merged, name
    return {"where": where, "steps": steps}, repo, m, {"main": main, "topic": topic, "other": other}


# --------------------------------------------------------------------------


def check_locks():
    """The three lock files must match, and together cover this file and everything it relies on."""
    old = dict(v1.check_lock())
    old.update(v2.check_locks()[1])
    path = os.path.join(HERE, "LOCKFILE_V3.sha256")
    if not os.path.exists(path):
        raise Failure("LOCKFILE_V3.sha256 is missing")
    new = {}
    for line in read_file(path).decode().splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if not m:
            raise Failure("LOCKFILE_V3.sha256: cannot read line %r" % line)
        name = os.path.normpath(m.group(2))
        new[name] = m.group(1)
        full = os.path.join(HERE, name)
        if not os.path.isfile(full) or sha256(read_file(full)) != m.group(1):
            raise Failure("%s does not match LOCKFILE_V3.sha256" % name)
    needed = [os.path.basename(os.path.abspath(__file__)), "net_adversary.py", "net_peer.py", "targets_v3/assets.py",
              "targets_v3/python_tests.json", os.path.relpath(assets.KEY, HERE)]
    needed += ["targets_v3/guest/" + n for n in GUEST] + [os.path.relpath(p, HERE) for p in assets.packages()]
    for name in needed:
        if name not in new:
            raise Failure("LOCKFILE_V3.sha256 does not cover %s" % name)
    return old, new


def needed_libraries(blob):
    """(interpreter, [DT_NEEDED]) of a dynamically linked ELF."""
    import struct
    phoff, = struct.unpack_from("<Q", blob, 32)
    count, = struct.unpack_from("<H", blob, 56)
    heads = [struct.unpack_from("<IIQQQQQQ", blob, phoff + i * 56) for i in range(count)]
    interp = next((blob[h[2]:h[2] + h[5] - 1].decode() for h in heads if h[0] == 3), None)
    dynamic = next((h for h in heads if h[0] == 2), None)
    if not dynamic:
        return interp, []
    pairs = [struct.unpack_from("<QQ", blob, dynamic[2] + i) for i in range(0, dynamic[5], 16)]
    strtab = next(v for t, v in pairs if t == 5)
    load = next(h for h in heads if h[0] == 1 and h[3] <= strtab < h[3] + h[5])
    at = strtab - load[3] + load[2]
    return interp, [blob[at + v:blob.index(b"\0", at + v)].decode() for t, v in pairs if t == 1]


class Verifier(v2.Verifier):
    """check(), same(), switch_off(), build() and the order of gates are those of v1 and v2."""

    GATES = ("G10", "G11", "G12")

    def __init__(self, seed, mkimage, workdir, scale):
        self.seed = seed
        self.rng = random.Random("ondol3-files-" + seed)
        self.late = random.Random("ondol3-late-" + seed)
        self.mkimage, self.workdir, self.scale = mkimage, workdir, scale
        self.pristine = os.path.join(workdir, "pristine.img")
        self.image = os.path.join(workdir, "disk.img")
        self.vm = self.disk = self.gate = self.net = None
        self.boots = 0
        self.installed = False
        self.failed = collections.defaultdict(list)
        self.passed = collections.Counter()
        self.blobs = {"/bin/" + os.path.basename(t): read_file(os.path.join(HERE, t)) for t in STATIC}
        self.foreign = assets.guest_files()
        self.blobs.update(self.foreign)
        self.make_certificates()
        self.packages, self.closures = {}, {}
        for app, package in APPS.items():
            closure = assets.closure(package)
            self.packages.update((o.object, o) for o in closure)
            self.closures[app] = sorted(o.object for o in closure)
        texts = {"netstat.sh": NETSTAT_SH, "interrupt.sh": INTERRUPT_SH, "meter.sh": METER_SH, "pytests.sh": PYTESTS_SH, "gitwork.py": GIT_PY,
                 "ca.pem": read_file(self.tls + "/ca.pem"), "stranger.pem": read_file(self.tls + "/stranger.pem"),
                 "upload": self.rng.randbytes(MIB)}
        texts.update((n, read_file(os.path.join(HERE, "targets_v3/guest", n))) for n in GUEST)
        self.blobs.update(("/verify/" + n, t if isinstance(t, bytes) else t.encode()) for n, t in texts.items())
        self.blobs.update(("/verify/apk/" + o.file, o.raw) for o in self.packages.values())
        git = self.packages[self.main_package("git")]
        self.blobs["/verify/forged.apk"] = git.forged(self.rng.randrange(1 << 30))
        self.blobs["/etc/hosts"], self.blobs["/etc/services"] = HOSTS.encode(), SERVICES.encode()
        self.blobs["/verify/sums"] = "".join(
            "%s  %s\n" % (sha256(b), p) for p, b in sorted(self.blobs.items())).encode()

    def main_package(self, name):
        return next(o for o, p in self.packages.items() if p.name == name)

    def make_certificates(self):
        """A certificate authority for this run, one that nobody trusts, and certificates of the server
        for names that the guest has never heard of: what is right, out of date, too early, somebody else's."""
        self.tls = os.path.join(self.workdir, "tls")
        os.makedirs(self.tls + "/public")
        base = "%s.ondol.test" % self.rng.randbytes(4).hex()
        self.names = {k: "%s.%s" % (k, base) for k in ("www", "expired", "early", "other", "six", "long", "nobody")}

        def openssl(*args):
            r = subprocess.run(["openssl", *args], cwd=self.tls, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if r.returncode:
                raise Failure("openssl %s: %s" % (args[0], r.stdout[-500:].decode()))
        curve = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
        for name in ("ca", "stranger"):
            openssl("req", "-x509", *curve, "-keyout", name + ".key", "-out", name + ".pem", "-days", "3650",
                    "-subj", "/CN=Ondol %s authority %s" % (name, secrets.token_hex(4)),
                    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
        with open(self.tls + "/ca.cnf", "w") as f:
            f.write("[ca]\ndefault_ca=x\n[x]\ndatabase=index\nnew_certs_dir=.\nserial=serial\ndefault_md=sha256\npolicy=p\n"
                    "copy_extensions=copy\nunique_subject=no\n[p]\ncommonName=supplied\n")
        open(self.tls + "/index", "w").close()
        with open(self.tls + "/serial", "w") as f:
            f.write("%016X\n" % self.rng.randrange(1 << 60, 1 << 62))
        # The good one is only good today: a clock that is wrong by hours refuses it, or takes one of the others.
        hour, now = 3600, time.time()
        for name, names, start, end in (("good", ("www", "six", "long"), -hour, 24 * hour), ("late", ("expired",), -30 * 24 * hour, -120),
                                        ("early", ("early",), 6 * hour, 24 * hour), ("other", ("nobody",), -hour, 24 * hour)):
            when = [time.strftime("%Y%m%d%H%M%SZ", time.gmtime(now + d)) for d in (start, end)]
            openssl("req", *curve, "-keyout", name + ".key", "-out", name + ".csr", "-subj", "/CN=" + self.names[names[0]],
                    "-addext", "subjectAltName=" + ",".join("DNS:" + self.names[n] for n in names),
                    "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth")
            openssl("ca", "-batch", "-notext", "-config", "ca.cnf", "-cert", "ca.pem", "-keyfile", "ca.key", "-in", name + ".csr",
                    "-out", name + ".pem", "-startdate", when[0], "-enddate", when[1])
        chosen = {"www": "good", "six": "good", "long": "good", "expired": "late", "early": "early", "other": "other"}
        with open(self.tls + "/names.json", "w") as f:
            json.dump({"": "other", **{self.names[k]: v for k, v in chosen.items()}}, f)
        zone = {self.names[k]: {"A": [wire.HOST_IP]} for k in ("www", "expired", "early", "other", "long")}
        zone[self.names["six"]] = {"AAAA": [wire.HOST_IP6]}
        zone[self.names["long"]]["tcp"] = True          # over UDP this answer is always cut off
        with open(self.tls + "/zone.json", "w") as f:
            json.dump(zone, f)

    # -- machines and disks ----------------------------------------------

    def build(self):
        # `--system` adds Ondol's own programs, here /sbin/ondol-store.
        builder = os.path.join(self.workdir, "mkimage")
        with open(builder, "w") as f:
            f.write("#!/bin/sh\nexec %s --system \"$@\"\n" % shlex.quote(self.mkimage))
        os.chmod(builder, 0o755)
        self.mkimage = builder
        saved = v2.IMAGE_MIB, v2.OLD_TARGETS, v2.NEW_TARGETS
        v2.IMAGE_MIB, v2.OLD_TARGETS, v2.NEW_TARGETS = IMAGE_MIB, list(STATIC), []
        try:
            super().build()
        finally:
            v2.IMAGE_MIB, v2.OLD_TARGETS, v2.NEW_TARGETS = saved
        for path in ("/usr/bin/python3", "/usr/bin/git", "/usr/bin/redis-server", "/usr/bin/curl"):
            interp, needed = needed_libraries(self.blobs[path])
            self.check(interp == "/lib/ld-musl-x86_64.so.1" and "libc.musl-x86_64.so.1" in needed,
                       "%s is dynamically linked" % path, "%s, needs %s" % (interp, " ".join(needed)))

    def need_machine(self):
        """Every gate starts from the fresh image."""
        self.fresh_disk()
        if self.gate != "G10":
            self.net = Net(self.late.randrange(1 << 30), os.path.join(self.workdir, self.gate + ".wire.jsonl"))
        self.boot()

    def boot(self):
        self.boots += 1
        self.vm = vm = Machine(self.image, self.workdir, "boot%d" % self.boots, self.scale, self.net and self.net.socket)
        vm.wait_prompt()
        n = self.late.randrange(10**6)
        out, status = vm.run("echo $((%d * 3))" % n)
        if (out, status) != ("%d\n" % (n * 3), 0):
            raise Failure("the shell does not answer correctly: %r" % out)
        threads = vm.threads()
        self.check(sorted(threads) == list(range(v2.CPUS)) and len(set(threads.values())) == v2.CPUS, "boot %d" % self.boots,
                   "QEMU pid %d, %s, %d CPUs on host threads of their own, shell after %.1f s" % (
                       vm.proc.pid, v2.accelerator(), len(threads), time.monotonic() - vm.started))
        if not self.installed:
            self.installed = True
            vm.run("/bin/busybox --install -s /bin")
            vm.run("[ -e /etc/passwd ] || echo root:x:0:0:root:/root:/bin/sh > /etc/passwd; "
                   "[ -e /etc/group ] || echo root:x:0: > /etc/group; mkdir -p /root /tmp /var")
        out, status = vm.run("export PATH=/usr/bin:/bin:/sbin LANG=C.UTF-8 HOME=/root; cd /data; ifconfig lo 127.0.0.1 up")
        self.check((out, status) == ("", 0), "the loopback interface goes up", repr(out) if out else "")
        self.clock("the guest knows the time")
        if self.net:
            self.network_up()

    def clock(self, what):
        """CLOCK_REALTIME comes from the RTC and may be off by less than two of its ticks."""
        before = time.time()
        out, _ = self.vm.run("python3 -c 'import time; print(time.time())'")
        after = time.time()
        now = float(out) if re.fullmatch(r"\d+\.\d+\n", out) else 0.0
        self.check(before - CLOCK <= now <= after + CLOCK, what, "between %+.2f and %+.2f s" % (now - after, now - before))

    def drop_machine(self):
        super().drop_machine()
        if self.net:
            self.net.destroy()
            self.net = None

    def network_up(self):
        vm = self.vm
        out, status = vm.run("ifconfig eth0 %s netmask 255.255.255.0 up && ifconfig eth0" % wire.GUEST_IP)
        self.check(status == 0 and wire.GUEST_MAC.upper() in out and "inet addr:" + wire.GUEST_IP in out,
                   "eth0 has the address %s" % wire.GUEST_IP, "" if status == 0 else out[-300:])
        out, _ = vm.run("route add default gw %s; route -n" % wire.HOST_IP)
        self.check(re.search(r"^0\.0\.0\.0 +%s " % re.escape(wire.HOST_IP), out, re.M), "default route")
        if self.gate == "G12":
            out, status = vm.run("ifconfig eth0 add %s/64 && route -A inet6 add default gw %s dev eth0 && ifconfig eth0" % (wire.GUEST_IP6, wire.ROUTER_IP6))
            self.check(status == 0 and wire.GUEST_IP6 + "/64" in out, "eth0 has the address %s" % wire.GUEST_IP6, "" if status == 0 else out[-300:])
            vm.run("printf '%s' > /etc/resolv.conf" % RESOLV.replace("\n", "\\n"))

    def files_intact(self, when):
        out, _ = self.vm.run("sha256sum /verify/sums; sha256sum -c /verify/sums > /tmp/sums 2>&1; "
                             "grep -v ': OK$' /tmp/sums; grep -c ': OK$' /tmp/sums; rm /tmp/sums", T_HEAVY)
        self.same(out, "%s  /verify/sums\n%d\n" % (sha256(self.blobs["/verify/sums"]), len(self.blobs) - 1),
                  "the guest's own SHA-256 of all %d files, %s" % (len(self.blobs), when))

    # -- G10 -------------------------------------------------------------

    def g10(self):
        vm, late = self.vm, self.late
        self.files_intact("before anything runs")
        for command, pattern in (("python3 -VV", r"Python 3\.14\.\d+ .*GCC"), ("git --version", r"git version 2\.\d+"),
                                 ("redis-server --version", r"Redis server v=8\."), ("curl --version", r"curl 8\..*OpenSSL/3")):
            out, status = vm.run(command)
            self.check(status == 0 and re.search(pattern, out), command, out.split("\n")[0][:100])
        self.randomized()
        self.auxiliary_vector()
        self.known_work()
        self.git()
        self.store()
        self.python_tests()
        out, _ = vm.run("echo $((6 * 7)); ls -d /proc/[0-9]* | wc -l")
        self.check(out.startswith("42\n"), "the machine is still well")
        self.switch_off()
        self.boot()
        self.git_again("after a cold boot")
        self.store_again()
        self.files_intact("at the end")
        self.switch_off()

    def auxiliary_vector(self):
        runs = [self.vm.run("python3 /verify/auxv.py")[0].splitlines() for _ in range(2)]
        want = ["same True", "page 4096", "phdr 56 True True True True", "base True ld-musl-x86_64.so.1", "entry True True True",
                "execfn /usr/bin/python3"]
        self.check(runs[0][:6] == want, "the auxiliary vector: program headers, base, entry, page size",
                   "" if runs[0][:6] == want else "got %s" % runs[0])
        words = {r[-1] for r in runs}
        self.check(len(words) == 2 and all(re.fullmatch("random [0-9a-f]{32}", w) for w in words), "AT_RANDOM is new every time",
                   " ".join(sorted(w[7:] for w in words)))

    def randomized(self):
        out, _ = self.vm.run("for i in 1 2 3 4 5; do python3 /verify/aslr.py; done; "
                             "for i in 1 2 3 4 5; do cat /proc/self/maps | grep -E 'busybox|stack|heap' | head -n 1; done")
        lines = out.splitlines()
        runs = [dict(w.split("=") for w in l.split()) for l in lines[:5] if "=" in l]
        for part in ("program", "linker", "library", "heap", "mmap", "stack"):
            seen = [r.get(part, "?") for r in runs]
            self.check(len(runs) == 5 and "?" not in seen and len(set(seen)) == 5,
                       "five starts of the same program: %s is somewhere else each time" % part, " ".join(seen))
        # Randomness worth the name: the highest bits that differ are far above the page number.
        spread = {p: max(int(r[p], 16) for r in runs) - min(int(r[p], 16) for r in runs)
                  for p in ("program", "mmap", "stack") if all(p in r for r in runs)}
        self.check(len(spread) == 3 and all(v > 16 * MIB for v in spread.values()), "over a wide range",
                   " ".join("%s %d MiB" % (k, v // MIB) for k, v in spread.items()))
        self.check(len(set(lines[5:])) == 5, "a static-pie program moves as well")

    def known_work(self):
        number = self.late.randrange(10**9)
        scratch = os.path.join(self.workdir, "host")
        for name, guest, host in (("work.py", "%d /data/work" % number, [str(number), scratch + "/w"]),
                                  ("abi.py", "/data/abi", [scratch + "/a"])):
            r = subprocess.run([sys.executable, os.path.join(HERE, "targets_v3/guest", name), *host], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, timeout=600)
            if r.returncode:
                raise Failure("%s fails on the host: %s" % (name, r.stderr[-800:]))
            out, status = self.vm.run("python3 /verify/%s %s 2> /data/err; s=$?; tail -n 5 /data/err; (exit $s)" % (name, guest), T_HEAVY)
            for got, want in zip(out.splitlines() + [""] * 20, r.stdout.splitlines()):
                self.check(got == want, "%s: %s as on the host" % (name, want.split()[0]),
                           "" if got == want else "got %.400s, expected %.400s" % (got, want))
            self.check(status == 0 and out.count("\n") == r.stdout.count("\n"), "%s ends well" % name, "exit status %d" % status)

    def git(self):
        plan, self.repo, tree, self.tips = repository_plan(random.Random(self.late.randrange(1 << 60)), "/data/repo")
        text = json.dumps(plan)
        self.upload("/data/plan.json", text.encode())
        self.sums = "".join("%s  %s\n" % (sha256(d), p) for p, d in sorted(tree.items(), key=lambda kv: kv[0].encode()))
        out, status = self.vm.run("python3 /verify/gitwork.py /data/plan.json", T_HEAVY)
        if not self.check((out, status) == ("done\n", 0), "init, %d commits, 3 branches, 2 merges" % len(self.repo.order),
                          "" if status == 0 else out[-600:]):
            return
        self.git_again("right away")
        out, status = self.vm.run("cd /data/repo; git gc -q --prune=now 2>&1; git count-objects -v | grep -E '^(count|packs):'", T_HEAVY)
        self.same(out, "count: 0\npacks: 1\n", "git gc packs everything")
        self.git_again("after git gc")
        self.vm.run("cd /data; git clone -q --no-hardlinks file:///data/repo copy 2> /data/err", T_HEAVY)
        out, _ = self.vm.run("cd /data/copy; git fsck --full 2>&1 | grep -v '^notice'; git rev-parse HEAD; git status --porcelain")
        self.same(out, self.tips["main"] + "\n", "git clone through a pipe")
        self.vm.run("rm -r /data/copy; cd /data")

    def git_again(self, when):
        out, status = self.vm.run("cd /data/repo; git fsck --full --strict > /data/err 2>&1; s=$?; cat /data/err; (exit $s)", T_HEAVY)
        self.check(status == 0 and not re.search("error|missing|corrupt|dangling|broken", out), "git fsck --full, %s" % when,
                   "exit status %d %s" % (status, out[-300:].strip()))
        out, _ = self.vm.run("git rev-parse main topic other; git log --format=%H main topic other -- | sort")
        self.same(out, "".join(self.tips[b] + "\n" for b in ("main", "topic", "other")) +
                  "".join(c + "\n" for c in sorted(self.repo.order)), "every commit has the name worked out on the host")
        out, _ = self.vm.run("git ls-files | sort | xargs sha256sum; git status --porcelain; cd /data", T_HEAVY)
        self.same(out, self.sums, "the merged files")

    def upload(self, path, data):
        """Type a file into the guest, compressed."""
        import base64
        import zlib
        text = base64.b64encode(zlib.compress(data, 9)).decode()
        self.vm.run(": > /tmp/up")
        step = 760
        # Many lines for each prompt; the guest's terminal holds at most 4095 bytes of a line.
        for i in range(0, len(text), step):
            self.vm.type("echo %s >> /tmp/up" % text[i:i + step])
            if i // step % 4 == 3:
                self.vm.run("true")
        out, _ = self.vm.run("python3 -c \"import base64,zlib; open('%s','wb').write(zlib.decompress(base64.b64decode("
                             "open('/tmp/up').read())))\"; sha256sum %s; rm /tmp/up" % (path, path))
        if not out.startswith(sha256(data)):
            raise Failure("a file typed into the guest arrived damaged: %r" % out[-300:])

    def python_tests(self):
        lanes = PYTHON_TESTS["lanes"]
        self.vm.run("rm -f /data/pytest*")
        out, _ = self.vm.run(" ".join("sh /verify/pytests.sh %d %s &" % (i, " ".join(names)) for i, names in enumerate(lanes))
                             + " wait 2> /dev/null", T_HEAVY * 2)
        for name in [n for lane in lanes for n in lane]:
            want = PYTHON_TESTS["expected"][name]
            out, _ = self.vm.run("tail -n 5 /data/pytest.%s; grep -hx '%s [0-9]*' /data/pytests.*" % (name, name))
            m = re.search(r"Total tests: run=([\d,]+)(?: .*?skipped=([\d,]+))?", out)
            ran, skipped = (int((g or "0").replace(",", "")) for g in m.groups()) if m else (0, 0)
            good = "Result: SUCCESS" in out and out.endswith("%s 0\n" % name)
            self.check(good and ran >= want["run"] and skipped <= want["skipped"],
                       "CPython's own %s" % name, "%d tests run, %d skipped (at least %d, at most %d)" % (
                           ran, skipped, want["run"], want["skipped"]))
            if not good:
                out, _ = self.vm.run("grep -aE '^(FAIL|ERROR|test .* failed|[A-Za-z.]*Error)|skipped|Timeout' /data/pytest.%s | sort | uniq | head -n 40" % name)
                log("    " + out.replace("\n", "\n    "))

    # -- G10: /store -----------------------------------------------------

    def space(self):
        """Free blocks and free inodes of the disk.  A folder does not always shrink with what is in it:
        the blocks of the three folders themselves, where packages and apps come and go, count as free.
        So do those of the shell's own history, which grows with every line the verifier types."""
        out, _ = self.vm.run("sync; sync; stat -f -c '%f %d %S' /store; stat -c '%b' /store /data/apps /var/lib/ondol-store; "
                             "stat -c '%b' /.ash_history /root/.ash_history 2> /dev/null")
        free, inodes, size, *own = (int(n) for n in out.split())
        if len(own) < 3:
            raise Failure("cannot measure the disk: %r" % out)
        return free + sum(own) * 512 // size, inodes

    def objects(self, *apps):
        return sorted({o for a in apps for o in self.closures[a]})

    def store_holds(self, apps, when):
        """/store against the packages, file by file and link by link."""
        want = self.objects(*apps)
        out, _ = self.vm.run("ls -1A /store | cat")
        self.same(out, "".join(o + "\n" for o in want), "%s: /store holds the %d packages of %s and nothing else" % (
            when, len(want), " and ".join(apps) or "nobody"))
        files, links = [], []
        for o in want:
            files += ["%s  /store/%s/%s" % (sha256(b), o, n) for n, b in self.packages[o].files.items()]
            links += ["/store/%s/%s %s" % (o, n, t) for n, t in self.packages[o].links.items()]
        out, _ = self.vm.run("find /store -type f -print0 | xargs -0 sha256sum > /tmp/s; LC_ALL=C sort -k 2 /tmp/s | sha256sum; wc -l < /tmp/s; "
                             "find /store -type l | while read -r l; do echo \"$l $(readlink \"$l\")\"; done | LC_ALL=C sort | sha256sum; rm /tmp/s", T_HEAVY)
        lines = lambda l, key: "".join(x + "\n" for x in sorted(l, key=key)).encode()
        self.same(out, "%s  -\n%d\n%s  -\n" % (sha256(lines(files, lambda x: x[66:].encode())), len(files), sha256(lines(links, str.encode))),
                  "%s: every file and link in it as in the package" % when)

    def install(self, app, package=None, folder="/verify/apk"):
        return self.vm.run("ondol-store install %s %s --from %s 2>&1" % (app, package or APPS[app], folder), T_HEAVY)

    def store(self):
        """Two apps, what they share, what each of them sees, and what is left when one goes."""
        vm, late = self.vm, self.late
        out, status = vm.run("cd /data; ondol-store gc && ls -1A /store | cat && ondol-store list", T_HEAVY)
        self.check((out, status) == ("", 0), "ondol-store: /store is there and empty", out[-300:])
        empty = self.space()
        # What goes wrong must leave nothing: a damaged package, a missing one, a power switch in the middle.
        package = self.packages[self.main_package("git")]
        damage = late.randrange(len(package.raw) // 10, len(package.raw) * 9 // 10)
        for what, how in (("a damaged package", "printf %s | dd of=/tmp/apk/%s bs=1 seek=%d conv=notrunc 2> /dev/null" % (
                              "X" if package.raw[damage] != 88 else "Y", package.file, damage)),
                          ("a forged package, whole but for its hash,", "cp /verify/forged.apk /tmp/apk/" + package.file)):
            out, status = vm.run("cp -r /verify/apk /tmp/apk; %s; ondol-store install scm git --from /tmp/apk 2>&1; s=$?; rm -r /tmp/apk; echo --; "
                                 "ls -1A /store | cat; ondol-store list; (exit $s)" % how, T_HEAVY)
            self.check(status != 0 and "git" in out and out.endswith("--\n"), "%s is refused, nothing of it stays" % what, out.strip()[-160:])
        out, status = vm.run("mkdir /tmp/apk; cp /verify/apk/git-*.apk /verify/apk/musl-*.apk /tmp/apk; "
                             "ondol-store install scm git --from /tmp/apk 2>&1; s=$?; rm -r /tmp/apk; echo --; ls -1A /store | cat; ondol-store list; (exit $s)", T_HEAVY)
        self.check(status != 0 and re.search("libcurl|libexpat|pcre2|libz", out) and out.endswith("--\n"), "and one whose libraries are missing",
                   out.strip()[-160:])
        for wait in ("0.4", "1.5", "4"):
            out, _ = vm.run("sh /verify/interrupt.sh %s" % wait, T_HEAVY)
            self.check(out in ("0\n", "1\n"), "killed after %s s, then gc: nothing stays" % wait, out[-200:].strip())
        now = self.space()
        self.check(now == empty, "after all that not one block and not one inode is missing", "%d blocks, %d inodes free" % now
                   + ("" if now == empty else ", before %d, %d" % empty))

        # One app alone, to know what it takes.
        out, status = self.install("scm")
        self.check(status == 0, "install scm", out[-300:])
        alone = self.space()
        vm.run("ondol-store remove scm; ondol-store gc")
        self.check(self.space() == empty and vm.run("ls -1A /store | cat; ls -1A /data/apps | cat")[0] == "", "install, remove, gc: the disk is as before")
        for app in APPS:
            out, status = self.install(app)
            self.check(status == 0, "install %s" % app, out[-300:])
        self.store_holds(list(APPS), "both apps")
        shared = set(self.closures["py"]) & set(self.closures["scm"])
        out, _ = vm.run("ondol-store refs | LC_ALL=C sort -k 2; ondol-store list | sort")
        self.same(out, "".join("%d %s\n" % (1 + (o in shared), o) for o in self.objects(*APPS)) + "".join(a + "\n" for a in sorted(APPS)),
                  "%d packages have two users" % len(shared))
        out, _ = vm.run("find /store -type f -name '*.so*' -print0 | xargs -0 sha256sum | sort | uniq -d -w 64; "
                        "find /store -type f -name '*.so*' | wc -l")
        libraries = sum(".so" in os.path.basename(n) for o in self.objects(*APPS) for n in self.packages[o].files)
        self.same(out, "%d\n" % libraries, "no shared library is there twice")

        number, secret = late.randrange(10**6), late.randbytes(6).hex()
        for app in APPS:
            self.view(app, shared)
        text = ("import ctypes, hashlib, json, sqlite3, ssl, sys; db = sqlite3.connect('own.db'); db.execute('create table if not exists t(x)'); "
                "db.execute('insert into t values(?)', (%d,)); db.commit(); print(hashlib.sha256(b'%s').hexdigest(), "
                "db.execute('select sum(x) from t').fetchone()[0], json.dumps(sys.argv[1:]))" % (number, secret))
        out, status = vm.run("ondol-store run py -- python3 -c \"%s\" 'a b' ''" % text, T_HEAVY)
        self.same(out, "%s %d %s\n" % (sha256(secret.encode()), number, json.dumps(["a b", ""])), "python3 works from /store")
        script = ("export GIT_AUTHOR_NAME=a GIT_AUTHOR_EMAIL=a@b GIT_COMMITTER_NAME=a GIT_COMMITTER_EMAIL=a@b GIT_AUTHOR_DATE='1700000000 +0000' "
                  "GIT_COMMITTER_DATE='1700000000 +0000'; git init -q -b main r && cd r && echo %s > f && git add f && git commit -q -m m && git fsck --full "
                  "&& git rev-parse HEAD" % secret)
        out, status = vm.run("ondol-store run scm -- sh -c \"%s\" 2>&1 | grep -v '^notice'" % script, T_HEAVY)
        name = Repository.name
        tree = name(b"tree", b"100644 f\0" + bytes.fromhex(name(b"blob", secret.encode() + b"\n")))
        self.commit = name(b"commit", b"tree %s\nauthor a <a@b> 1700000000 +0000\ncommitter a <a@b> 1700000000 +0000\n\nm\n" % tree.encode())
        self.same(out, self.commit + "\n", "git works from /store, with a repository of its own")
        out, status = vm.run("ondol-store run scm -- sh -c 'exit 37'; echo $?; ondol-store run scm -- python3 -V > /dev/null 2>&1; echo $?; "
                             "ondol-store run nobody -- true > /dev/null 2>&1; echo $?; grep -c /store/ /proc/mounts")
        self.check(re.fullmatch(r"37\n12[67]\n[1-9]\d*\n0\n", out), "exit status, a program of the other app, an unknown app, no mount is left", repr(out))

        # One goes.  The other is running meanwhile.
        vm.run("rm -r /data/apps/scm/r /data/apps/py/own.db*")
        vm.run("(ondol-store run scm -- sh -c 'sleep 8; git --version; ls /store | wc -l' > /data/meanwhile 2>&1 &); sleep 1")
        out, status = vm.run("ondol-store gc && ondol-store remove py && ondol-store list && (ls -1A /data/apps | cat) && ondol-store gc", T_HEAVY)
        self.check((out, status) == ("scm\nscm\n", 0), "remove py, gc", out[-300:])
        self.store_holds(["scm"], "after gc")
        out, _ = vm.run("i=0; until [ \"$(wc -l < /data/meanwhile)\" = 2 ] || [ $i = 60 ]; do sleep 1; i=$((i+1)); done; cat /data/meanwhile; rm /data/meanwhile")
        self.check(re.fullmatch(r"git version 2\.\S+\n%d\n" % len(self.closures["scm"]), out), "scm ran on while py was removed", repr(out[-200:]))
        now = self.space()
        self.check(now == alone, "not one byte is left of py", "%d blocks, %d inodes free" % now + (
            "" if now == alone else ", with scm alone %d, %d" % alone))
        self.view("scm", shared)
        out, status = vm.run("ondol-store run scm -- sh -c \"%s\" 2>&1 | grep -v '^notice'" % script, T_HEAVY)
        self.same(out, self.commit + "\n", "scm still works")
        out, status = vm.run("ondol-store run py -- python3 -V 2>&1")
        self.check(status != 0 and "Python 3" not in out, "py is gone", out.strip()[-160:])

    def store_again(self):
        out, status = self.vm.run("ondol-store run scm -- git -C r rev-parse HEAD")
        self.same(out, self.commit + "\n", "after a cold boot scm has its repository")
        self.store_holds(["scm"], "after a cold boot")

    def view(self, app, shared):
        """From inside: only its own packages, only for reading, and the same files as everybody's."""
        watched = ["/lib/ld-musl-x86_64.so.1", "/usr/lib/libz.so.1", "/usr/lib/libcrypto.so.3", "/usr/lib/libexpat.so.1",
                   {"py": "/usr/bin/python3.14", "scm": "/usr/bin/git"}[app]]
        out, _ = self.vm.run("ondol-store run %s -- sh -c \"$(cat /verify/view.sh)\" view %s 2>&1" % (app, " ".join(watched)))
        lines = out.splitlines()
        first = lambda word: next((l[len(word) + 1:] for l in lines if l.startswith(word + " ")), "?")
        self.check(first("home") == "/data/apps/%s /data/apps/%s" % (app, app) and first("apps") == app, "%s has a folder of its own" % app,
                   "%s; /data/apps: %s" % (first("home"), first("apps")))
        self.check(first("store").split() == self.closures[app], "%s sees its own %d packages in /store" % (app, len(self.closures[app])),
                   "" if first("store").split() == self.closures[app] else first("store")[:300])
        inode = {l.split()[2]: l.split()[1] for l in lines if l.startswith("file ")}
        again = collections.defaultdict(set)
        for l in lines:
            if l.startswith("same "):
                again[l.split()[2]].add(l.split()[1])
        self.check(set(inode) == set(watched) and all(again[f] == {inode[f]} for f in watched), "%s: what it runs are the files in /store" % app,
                   "" if set(inode) == set(watched) else out[-300:])
        seen = self.__dict__.setdefault("inodes", {})
        for f in watched[:4]:
            self.check(seen.setdefault(f, inode.get(f)) == inode.get(f), "%s: %s is everybody's, inode %s" % (app, f, inode.get(f)))
        tries = [l for l in lines if l.startswith(("ALLOWED", "refused"))]
        packages = len(self.closures[app])
        self.check(len(tries) == 5 + packages + 4 * (1 + packages) and set(tries) == {"refused 1"}, "%s cannot change any of it" % app,
                   "%d attempts" % len(tries) + "".join("; " + t for t in tries if t != "refused 1")[:300])
        self.check("writable" in lines and first("mounts").isdigit() and int(first("mounts")) >= packages, "%s: mounted for reading only" % app,
                   "%s mounts below /store; %s" % (first("mounts"), first("writable") if "writable" not in lines else "none writable"))

    # -- G11 -------------------------------------------------------------

    def meter(self):
        out, _ = self.vm.run("sync; sh /verify/meter.sh")
        kb = {k: int(v) * 1024 for k, v in re.findall(r"^(\w+):\s+(\d+) kB$", out, re.M)}
        if "MemAvailable" not in kb:
            raise Failure("cannot measure memory: %r" % out[:300])
        return kb

    def netstat(self):
        out, _ = self.vm.run("sh /verify/netstat.sh")
        sockets = re.findall(r"^tcp ([0-9A-F]{8}:[0-9A-F]{4}) ([0-9A-F]{8}:[0-9A-F]{4}) ([0-9A-F]{2}) ([0-9A-F]{8}):([0-9A-F]{8})$", out, re.M)
        if "TCP: inuse" not in out:
            raise Failure("no /proc/net/sockstat: %r" % out[-300:])
        stat = {}
        for line in out.splitlines():
            m = re.match(r"(sockets|TCP|UDP|FRAG): (.*)", line)
            if m:
                w = m[2].split()
                stat.update((m[1] + "." + k, int(v)) for k, v in zip(w[::2], w[1::2]))
        return sockets, stat

    def peer(self, *args, timeout=T_HEAVY):
        p = self.net.popen(*args)
        deadline = time.monotonic() + timeout * self.scale
        while p.poll() is None and time.monotonic() < deadline and self.vm.proc.poll() is None and not self.vm.cry:
            try:
                p.wait(1)
            except subprocess.TimeoutExpired:
                pass
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            self.vm.healthy()
            raise Failure("net_peer.py %s does not end" % args[0])
        out = p.stdout.read()
        if p.returncode:
            raise Failure("net_peer.py %s fails: %r" % (args[0], out[-500:]))
        return json.loads(out)

    def g11(self):
        vm, late = self.vm, self.late
        out, _ = vm.run("sha256sum /usr/bin/redis-server /lib/ld-musl-x86_64.so.1")
        self.same(out, "".join("%s  %s\n" % (sha256(self.blobs[n]), n) for n in ("/usr/bin/redis-server", "/lib/ld-musl-x86_64.so.1")),
                  "redis-server and the dynamic linker are the originals")
        before = self.meter()
        _, quiet = self.netstat()
        vm.run("(redis-server --port 6379 --bind 0.0.0.0 --protected-mode no --tcp-keepalive 9 --save '' --appendonly no --daemonize no "
               "> /data/redis.log 2>&1 &); i=0; until redis-cli ping 2> /dev/null | grep PONG || [ $i = 100 ]; do sleep 1; i=$((i+1)); done")
        out, _ = vm.run("redis-cli ping")
        if not self.same(out, "PONG\n", "redis-server answers inside the guest"):
            raise Failure("redis-server does not run: %s" % vm.run("tail -n 5 /data/redis.log")[0])

        # From here on strangers flood the guest, and a program in it watches what the kernel holds.
        vm.run("rm -f /data/watch*; (python3 /verify/sampler.py /data/watch > /data/watch.err 2>&1 &)")
        self.net.ask(cmd="attack", rates={"syn": SYN_RATE, "fragment": FRAGMENT_RATE}, port=6379)
        started = time.monotonic()
        r = self.peer("redis", "--seed", late.randrange(1 << 60))
        took = time.monotonic() - started
        for e in (r["errors"] + r["wrong"])[:10]:
            log("    " + e)
        self.check(not r["errors"] and not r["wrong"] and r["clients"] == 16 and r["ops"] >= 10000,
                   "16 clients at once, every answer right", "%d commands in %.1f s, %d errors, %d wrong answers" % (
                       r["ops"], r["seconds"], len(r["errors"]), len(r["wrong"])))
        self.check(r.get("stream_sha256") == r["want_stream_sha256"] and r["stream_bytes"] >= 16 * MIB,
                   "%d MiB of random bytes there and back" % (r["stream_bytes"] // MIB), "sha256 %s" % r.get("stream_sha256"))
        self.check(r.get("counters") == r["want_counters"], "counters shared by all clients", "%s" % r.get("counters"))
        self.check(0 < r["silence"] < MAX_SILENCE * self.scale, "nobody waited long", "the longest silence was %.1f s, "
                   "the slowest connection took %.1f s" % (r["silence"], r["connect"]))
        self.check(r["connect"] < MAX_CONNECT * self.scale and r["turned_away"] <= MAX_TURNED_AWAY, "nobody waited long to be let in",
                   "%.1f s from SYN to the first answer, %d turned away once" % (r["connect"], r["turned_away"]))
        self.rough_ride(self.net.ask(cmd="stats"), "redis", True)

        r = self.peer("churn", "--seed", late.randrange(1 << 60), timeout=900)
        self.under_attack(self.net.ask(cmd="attack", rates={}), before)
        self.check(r["connect"] < MAX_CONNECT * self.scale and r["turned_away"] <= MAX_TURNED_AWAY, "the listener takes new connections all the time",
                   "%d in all, the slowest after %.1f s, %d turned away once" % (r["quit"] + r["closed"] + r["reset"], r["connect"], r["turned_away"]))
        self.check(not r["errors"] and not r["wrong"] and min(r["quit"], r["reset"], r["closed"]) > 5,
                   "connections come and go", "%(quit)d closed by the server, %(closed)d by the client, %(reset)d broken off" % r
                   + "".join(" " + e for e in r["errors"][:3]))
        self.check(r["closed_port"] == "ConnectionRefusedError", "nobody listens on port 4", r["closed_port"])
        sockets, stat = self.netstat()
        waiting = [s for s in sockets if s[2] == "06" and s[0].endswith(":18EB")]
        self.check(len(waiting) >= 5, "the side that closed first keeps TIME_WAIT", "%d connections" % len(waiting))
        r = self.peer("idle", timeout=300)
        self.check(r["connected_clients"] == "1", "redis-server sees no client any more but the one that asks", json.dumps(r))

        # Datagrams, most of them in fragments, some of which will never be whole.
        port = late.randrange(9000, 20000)
        vm.run("(python3 /verify/udp_echo.py %d &) ; i=0; until grep -qi ':%04X ' /proc/net/udp || [ $i = 60 ]; do sleep 1; i=$((i+1)); done"
               % (port, port))
        r = self.peer("udp", "--seed", late.randrange(1 << 60), "--port", port, timeout=300)
        self.check(r["back"] >= 40 and r["big"] >= 8 and not r["wrong"], "UDP datagrams up to 20000 bytes come back whole or not at all",
                   "%(back)d of %(sent)d, %(big)d of them larger than a frame, %(wrong)d wrong" % r)
        self.check(r["refused"], "a datagram to a closed port is answered with ICMP port unreachable")
        vm.run("python3 -c \"import socket; socket.socket(type=socket.SOCK_DGRAM).sendto(b'stop', ('127.0.0.1', %d))\"" % port)
        # What is left of the datagrams takes up room until then, and a kernel may turn away others for that.
        self.given_up("datagrams that lack a piece", INCOMPLETE, time.monotonic(), FRAGMENT_SECONDS + 3)
        r = self.peer("ping", "--seed", late.randrange(1 << 60), timeout=300)
        self.check(r["back"] >= 15 and r["big"] >= 3 and not r["wrong"], "ICMP echo up to 9000 bytes",
                   "%(back)d of %(sent)d, %(big)d of them larger than a frame, %(wrong)d wrong" % r)
        out, _ = vm.run("ping -c 40 -i 0.2 -s 1400 %s | tail -n 2" % wire.HOST_IP)
        m = re.search(r"(\d+) packets received", out)
        self.check(m and int(m[1]) >= 20, "ping from the guest", out.split("\n")[0])

        # What the kernel does with pieces of packets, on a wire that adds nothing of its own.
        rates = self.net.ask(cmd="rates", rates={**{k: 0 for k in wire.RATES}, "min_ms": 1, "max_ms": 2})["rates"]
        r = self.peer("pieces", "--seed", late.randrange(1 << 60), timeout=300)
        log("    pieces: %s" % json.dumps(r))
        self.check(rates["loss"] == 0 and r["plain"] == 10 and not r["wrong"], "packets in two pieces become whole", "%d of 10" % r["plain"])
        self.check(r["overlapping"] == 0, "pieces that overlap never do", "%d of 10" % r["overlapping"])
        self.check(r["after_12s"] == 10 and r["after_17s"] == 0, "a missing piece is waited for, but not longer than %d s" % FRAGMENT_SECONDS,
                   "after 12 s %d of 10, after 17 s %d of 10" % (r["after_12s"], r["after_17s"]))
        # Whoever holds more can complete more.  (Linux, once its table is full, completes none at all.)
        self.check(r["of_200_at_once"] <= FRAGMENT_PACKETS, "at most %d incomplete packets are kept" % FRAGMENT_PACKETS,
                   "%d of 200 could be completed" % r["of_200_at_once"])
        self.check(r["of_16_with_60000_bytes"] <= FRAGMENT_BYTES // 60000, "and at most %d KiB of them" % (FRAGMENT_BYTES >> 10),
                   "%d of 16 with 60000 bytes" % r["of_16_with_60000_bytes"])

        # Afterwards nothing may be left.
        deadline = time.monotonic() + 150 * self.scale
        while True:
            sockets, stat = self.netstat()
            left = [s for s in sockets if s[2] != "0A"]
            if (not left and not stat.get("TCP.tw") and not stat.get("FRAG.memory")) or time.monotonic() > deadline:
                break
            time.sleep(3)
        self.check(not left, "TIME_WAIT ends and no connection is left", " ".join("/".join(s) for s in left[:5]))
        self.check(all(int(s[3], 16) == 0 and int(s[4], 16) == 0 for s in sockets), "no socket holds data")
        self.check(stat["TCP.orphan"] == 0 and stat["TCP.tw"] == 0 and stat["TCP.mem"] <= quiet["TCP.mem"] + TCP_PAGES
                   and stat["TCP.inuse"] <= quiet["TCP.inuse"] + 1 and stat["TCP.alloc"] <= quiet["TCP.alloc"] + 1 and stat.get("FRAG.memory", 0) == 0,
                   "no socket buffer is left", " ".join("%s=%d" % kv for kv in stat.items() if kv[0][:4] in ("TCP.", "FRAG")))
        out, _ = vm.run("redis-cli dbsize; redis-cli shutdown nosave; sleep 1; pidof redis-server; echo gone")
        self.check(out.endswith("gone\n") and re.match(r"\(integer\) \d+\n", out), "redis-server ends", out.replace("\n", " "))
        for _ in range(20):
            sockets, stat = self.netstat()
            lost = before["MemAvailable"] - self.meter()["MemAvailable"]
            if stat["sockets.used"] <= quiet["sockets.used"] and lost <= MEMORY_SLACK:
                break
            time.sleep(3)
        self.check(stat["sockets.used"] <= quiet["sockets.used"], "every socket is gone", "%d before, %d now" % (
            quiet["sockets.used"], stat["sockets.used"]))
        self.check(lost <= MEMORY_SLACK, "no memory is lost", "%.1f MiB less available than before" % (lost / MIB))
        self.check(took < 900 * self.scale, "in reasonable time", "%.1f s, %.0f KiB/s in all" % (
            took, 3 * 16 * 1024 / took))
        self.clock("the clock has kept time")
        self.switch_off()

    def given_up(self, what, command, since, limit):
        """Soon after `since`, `command` in the guest has to count none of them any more."""
        while True:
            left = self.vm.run(command)[0].strip()
            waited = time.monotonic() - since
            if left == "0" or waited > 2 * limit * self.scale:
                break
            time.sleep(0.5)
        self.check(left == "0" and waited <= limit * self.scale, "%s are given up" % what, "%s left after %.1f s" % (left, waited))

    def under_attack(self, stats, before):
        """What strangers have done, what they got for it, and what the kernel held meanwhile."""
        vm, a = self.vm, stats["attack"]
        ended = time.monotonic()
        rate = a.get("syn", 0) / max(1, a.get("seconds", 0))
        self.check(rate >= MIN_SYN_RATE and a["delivered"] > 0.95 * (a["fragments"] + sum(v for k, v in a.items() if k.startswith("syn"))),
                   "SYN flood", "%d good SYNs in %.0f s, %.0f/s; closed ports %d, nonsense %d, martians %d, damaged %d" % (
                       a.get("syn", 0), a.get("seconds", 0), rate, a.get("syn_closed_port", 0), a.get("syn_nonsense", 0), a.get("syn_martian", 0),
                       a.get("syn_damaged", 0)))
        bombs = {k[5:]: v for k, v in a.items() if k.startswith("bomb_")}
        self.check(len(bombs) == 7 and a["fragments"] > 100 * a["seconds"], "packets that never become whole",
                   "%d pieces: %s" % (a["fragments"], " ".join("%s %d" % kv for kv in sorted(bombs.items()))))
        self.check(not a.get("answers_to_damaged") and not a.get("answers_to_martians"), "nobody answers damaged SYNs or impossible senders",
                   "%d and %d answers" % (a.get("answers_to_damaged", 0), a.get("answers_to_martians", 0)))
        self.check(a.get("answers_synack", 0) <= 3 * a["syn"], "the guest does not amplify", "%.2f SYN-ACKs for each SYN, %d resets, %d ICMP" % (
            a.get("answers_synack", 0) / a["syn"], a.get("answers_rst", 0), a.get("answers_other", 0)))
        # Soon nothing of all this may be left.
        self.given_up("half-open connections", "grep -c '^ *[0-9]*: [0-9A-F:]* [0-9A-F:]* 03' /proc/net/tcp", ended, HALF_OPEN_SECONDS)
        self.given_up("incomplete packets", INCOMPLETE, ended, FRAGMENT_SECONDS + 3)
        out, _ = vm.run("echo > /data/watch.stop; i=0; until [ -e /data/watch ] || [ $i = 30 ]; do sleep 1; i=$((i+1)); done; cat /data/watch /data/watch.err")
        try:
            w = json.loads(out)
        except ValueError:
            raise Failure("sampler.py: %r" % out[-400:])
        most, limits = w["most"], w["limits"]
        self.check(w["samples"] >= w["seconds"] / 4 >= 5, "the kernel's own account", "%d samples in %.0f s" % (w["samples"], w["seconds"]))
        self.check(0 < most["half_open"] <= limits["half_open"] <= MAX_HALF_OPEN, "half-open connections stay below their limit",
                   "at most %d of %d" % (most["half_open"], limits["half_open"]))
        self.check(most["frag_inuse"] <= FRAGMENT_PACKETS and 0 < most["frag_memory"] <= FRAGMENT_BYTES and 0 < limits["frag_memory"] <= FRAGMENT_BYTES
                   and 0 < limits["frag_seconds"] <= FRAGMENT_SECONDS, "incomplete packets stay below theirs",
                   "at most %d packets, %d of %d bytes, %d s" % (most["frag_inuse"], most["frag_memory"], limits["frag_memory"], limits["frag_seconds"]))
        self.check(most["tcp_mem"] <= limits["tcp_mem"], "and so does the memory of all TCP sockets", "at most %d of %d pages" % (most["tcp_mem"], limits["tcp_mem"]))
        used = before["MemAvailable"] - w["available"]
        self.check(used < MEMORY_UNDER_ATTACK, "the machine never runs short", "at most %.0f MiB more in use than before" % (used / MIB))

    def rough_ride(self, answer, name, server):
        """The wire's own account: was it really that bad, and did the guest cope by the rules?"""
        rates, w, t = answer["rates"], answer["wire"], answer["tcp"]
        self.check(rates == {**wire.RATES}, "the wire was set to its worst", json.dumps(rates))
        for way in (wire.TO_GUEST, wire.TO_HOST):
            c = w[way]
            loss = c.get("lost", 0) / max(1, c["pieces"])
            # A duplicate also travels on its own, so that alone does not show that anything was reordered on purpose.
            own = (c.get("out_of_turn", 0) - c.get("duplicated", 0)) / max(1, c["pieces"])
            self.check(MIN_LOSS < loss < MAX_LOSS and c.get("overtaken", 0) > c["pieces"] / 100 and own > MIN_REORDER
                       and c.get("duplicated", 0) > 0
                       and c.get("fragments", 0) > c.get("fragmented", 0) > 0 and 5 <= c["mean_delay_ms"] <= 40,
                       "%s: %s" % (name, way.replace("_", " ")),
                       "%d frames, %.1f %% lost, %.1f %% sent out of turn, %d overtaken, %d twice, %d cut into %d fragments, %.1f ms late on average" % (
                           c["frames"], loss * 100, own * 100, c.get("overtaken", 0), c.get("duplicated", 0), c.get("fragmented", 0),
                           c.get("fragments", 0), c["mean_delay_ms"]))
        way, frames = answer["router"][wire.TO_HOST], w[wire.TO_HOST]["frames"]
        large = way.get("too_big", 0) + way.get("cut", 0)
        self.check(answer["router"]["mtu"] == 1280 and large <= max(60, frames // 50), "the guest learns that only 1280 bytes fit through",
                   "largest packet %d, %d were too large of %d" % (answer["router"]["largest"][wire.TO_HOST], large, frames))
        self.check(not t.get("guest_bad_packets") and not answer["router"]["v6_bad"], "every packet of the guest is well-formed, checksums included",
                   "%d packets" % sum(v for k, v in t.items() if k.startswith("to_host_") and isinstance(v, int))
                   + "".join("; " + b for b in t["bad"][:3]))
        options = t["guest_syn_options"]
        self.check(options and all(o.get("sack") and 536 <= o.get("mss", 0) <= 1460 and "wscale" in o for o in options),
                   "TCP options in every SYN of the guest", json.dumps(options[0]) if options else "none")
        isn = t["guest_isn"]
        steps = {b - a & 0xffffffff for a, b in zip(isn, isn[1:])}
        self.check(len(isn) < 2 or len(set(isn)) == len(isn) and len(steps) > (len(isn) - 1) // 2,
                   "initial sequence numbers cannot be guessed", " ".join("%08x" % i for i in isn[:4]))
        again, fast = t.get("guest_retransmits", 0), t.get("guest_fast_retransmits", 0)
        self.check(t.get("host_retransmits", 0) > 0 and again > 0, "segments were lost and sent again",
                   "%d by the guest, %d by the host" % (again, t.get("host_retransmits", 0)))
        self.check(t.get("guest_sacks", 0) > 0, "the guest acknowledges selectively", "%d SACKs" % t.get("guest_sacks", 0))
        if server:
            self.check(fast >= max(20, again // 4), "fast retransmission, not only timeouts",
                       "%d of %d, median wait %s s" % (fast, again, t["guest_retransmit_wait_median"]))
            flights = t["guest_first_flights"]
            self.check(flights and max(flights) <= MAX_FIRST_FLIGHT, "slow start",
                       "at most %d bytes before the first acknowledgement" % max(flights or [0]))
            self.check(again < t.get("guest_tcp_bytes", 0) / 1460 * 0.5, "it does not simply send everything twice",
                       "%d retransmissions, %d MiB" % (again, t.get("guest_tcp_bytes", 0) // MIB))

    # -- G12 -------------------------------------------------------------

    def g12(self):
        vm, late, names = self.vm, self.late, self.names
        port = late.randrange(20000, 40000)
        payload = late.randbytes(PAYLOAD)
        name = "payload-%s" % late.randbytes(6).hex()
        with open(os.path.join(self.tls, "public", name), "wb") as f:
            f.write(payload)
        servers = {k: self.net.popen(k, "--dir", self.tls, "--port", port, stdin=subprocess.PIPE) for k in ("dns", "https")}
        reports = {}
        try:
            for kind, server in servers.items():
                if server.stdout.readline() != b"ready\n":
                    raise Failure("the %s server does not start" % kind)
            url = lambda who: "https://%s:%d/%s" % (names[who], port, name)
            curl = "curl -sS --tlsv1.3 --max-time 600 --connect-timeout 60 --cacert /verify/ca.pem"
            digest = sha256(payload)

            def download(what, who="www", options="", retries=1):
                started = time.monotonic()
                out, _ = vm.run("%s %s -o /data/got -w '%%{http_code} %%{ssl_verify_result} %%{size_download} %%{remote_ip}\\n' %s; "
                                "sha256sum /data/got; rm -f /data/got" % (curl, options, url(who)), T_HEAVY)
                self.same(out, "200 0 %d %s\n%s  /data/got\n" % (PAYLOAD, wire.HOST_IP6 if who == "six" else wire.HOST_IP, digest),
                          "%s, 4 MiB, sha256 %s, %.0f KiB/s" % (what, digest[:16], PAYLOAD / 1024 / (time.monotonic() - started)))

            out, _ = vm.run("cat /etc/hosts; grep -c . /etc/resolv.conf")
            self.check(".ondol.test" not in out, "the guest has never heard of %s" % names["www"])
            for _ in range(3):
                download("curl finds %s and downloads" % names["www"])
            download("over IPv6 as well", "six")
            download("a name whose addresses only come over TCP", "long")
            out, status = vm.run("python3 /verify/fetch.py %s /verify/ca.pem" % url("www"), T_HEAVY)
            self.same(out, "200 %d %s\n" % (PAYLOAD, digest), "python3's ssl module gets the same")
            out, _ = vm.run("%s --data-binary @/verify/upload https://%s:%d/up" % (curl, names["www"], port), T_HEAVY)
            self.same(out, sha256(self.blobs["/verify/upload"]) + "\n", "curl uploads 1 MiB")
            out, status = vm.run("for i in 1 2 3 4; do %s -o /data/got$i %s & done; wait; sha256sum /data/got?; rm /data/got?" % (curl, url("www")), T_HEAVY)
            self.same(out, "".join("%s  /data/got%d\n" % (digest, i) for i in range(1, 5)), "four downloads at once")

            # What must be refused, and why.  (what it is, name, curl's words, code and words of python3)
            refused = (("a certificate that ran out two minutes ago", "expired", "expired", 10),
                       ("one that is not valid yet", "early", "not yet valid", 9),
                       ("one that was made out to another name", "other", "subject name|subjectAltName|match", 62))
            for what, who, words, code in refused:
                out, status = vm.run("%s -o /data/got %s 2>&1; s=$?; [ -e /data/got ] && echo SOMETHING; (exit $s)" % (curl, url(who)), T_HEAVY)
                self.check(status == 60 and re.search(words, out) and "SOMETHING" not in out, "curl refuses %s" % what,
                           "exit status %d, %s" % (status, out.split("\n")[0][:150]))
                out, status = vm.run("python3 /verify/fetch.py %s /verify/ca.pem" % url(who), T_HEAVY)
                self.check(status == 0 and out.startswith("refused %d " % code), "python3 too", out.strip()[-150:])
                # The same server, asked by somebody who does not care: nothing else was wrong.
                out, _ = vm.run("%s -k %s | sha256sum" % (curl, url(who)), T_HEAVY)
                self.same(out, digest + "  -\n", "only the certificate is wrong with %s" % names[who])
            out, status = vm.run("%s -o /data/got %s 2>&1" % (curl.replace("ca.pem", "stranger.pem"), url("www")), T_HEAVY)
            self.check(status == 60 and "certificate" in out, "a server signed by somebody else is refused",
                       "curl exit status %d, %s" % (status, out.split("\n")[0][:120]))
            out, status = vm.run("%s -o /data/got %s 2>&1" % (curl, url("nobody")), T_HEAVY)
            self.check(status == 6, "a name that does not exist", "curl exit status %d, %s" % (status, out.strip()[-120:]))
            out, status = vm.run("nslookup -type=a %s | tail -n +3; nslookup -type=aaaa %s | tail -n +3" % (names["www"], names["six"]), T_HEAVY)
            self.check("Address: %s\n" % wire.HOST_IP in out and "Address: %s\n" % wire.HOST_IP6 in out, "nslookup knows both kinds of addresses",
                       out.replace("\n", " ")[-200:])
            out, _ = vm.run("ping6 -c 20 -i 0.2 -s 1100 %s | tail -n 2" % wire.HOST_IP6)
            m = re.search(r"(\d+) packets received", out)
            self.check(m and int(m[1]) >= 10, "ping over IPv6, through the default gateway", out.split("\n")[0])
            stats = self.net.ask(cmd="stats")
        finally:
            for kind, server in servers.items():
                try:
                    reports[kind] = json.loads(server.communicate(timeout=60)[0] or b"{}")
                except (subprocess.TimeoutExpired, ValueError):
                    if server.poll() is None:
                        os.killpg(server.pid, signal.SIGKILL)
                    server.wait()
                    reports[kind] = {}
        seen = [s for s in reports["https"].get("seen", []) if "error" not in s]
        errors = [s for s in reports["https"].get("seen", []) if "error" in s]
        gets = [s for s in seen if s["method"] == "GET"]
        self.check(len(gets) == 13 and len(seen) == 14 and all(s["version"] == "TLSv1.3" for s in seen), "the server saw TLS 1.3 only",
                   "%d requests, %s" % (len(seen), " ".join(sorted({s["version"] + "/" + s["cipher"] for s in seen}))))
        six = [s for s in seen if s["sni"] == names["six"]]
        self.check(sum(s["agent"].startswith("curl/8") for s in seen) == 13 and sum("Python-urllib" in s["agent"] for s in seen) == 1
                   and len(six) == 1 and all(s["peer"][0] == (wire.SHADOW_IP if s in six else wire.GUEST_IP) for s in seen),
                   "from curl and Python in the guest, once over IPv6")
        counts = collections.Counter(s["sni"] for s in seen)
        self.check(counts == {names["www"]: 9, names["six"]: 1, names["long"]: 1, names["expired"]: 1, names["early"]: 1, names["other"]: 1},
                   "every client said which name it wanted (SNI)", " ".join("%s %d" % (str(k).split(".")[0], v) for k, v in counts.items()))
        self.check(all(sum(e["sni"] == names[w] for e in errors) >= 2 for w in ("expired", "early", "other")), "and the server heard the refusals",
                   "; ".join(sorted({"%s: %s" % (str(e["sni"]).split(".")[0], e["error"][:90]) for e in errors})))
        asked = {tuple(q) for q in reports["dns"].get("seen", [])}
        self.check({(names["www"], "A", "udp"), (names["six"], "AAAA", "udp"), (names["long"], "A", "udp"), (names["long"], "A", "tcp"),
                    (names["nobody"], "A", "udp")} <= asked, "the DNS server was asked over UDP, and over TCP where that is too small",
                   "%d questions" % len(reports["dns"].get("seen", [])))
        v6 = stats["router"]["v6"]
        self.check(v6.get("solicited", 0) > 0 and v6.get("advertised", 0) > 0 and v6.get("packets", 0) > 100, "neighbours find each other by NDP",
                   json.dumps(v6))
        randoms = reports["https"].get("client_randoms", [])
        self.check(len(randoms) >= 14 and all(len(r) == 64 and len(set(r)) > 4 for r in randoms), "no two handshakes used the same random numbers",
                   "%d different, %s…" % (len(randoms), randoms[0][:16] if randoms else ""))
        self.rough_ride(stats, "https", False)
        self.clock("the clock has kept time")
        self.switch_off()


# --------------------------------------------------------------------------


def main():
    ap = argparse.ArgumentParser(description="Black-box verifier for Ondol v3 (G10..G12).")
    ap.add_argument("--mkimage", default=os.path.join(HERE, "mkimage"), help="image builder (default: ./mkimage)")
    ap.add_argument("--seed", help="repeat the run with this seed (never prints PASS)")
    ap.add_argument("--gates", help="comma-separated subset of %s (never prints PASS)" % ",".join(Verifier.GATES))
    ap.add_argument("--workdir", help="where logs and images go (default: a new directory in ./verify-out)")
    ap.add_argument("--keep", action="store_true", help="keep disk images even after a good run")
    ap.add_argument("--timeout-scale", type=float, default=1.0, metavar="X", help="multiply all time limits (above 1: never prints PASS)")
    args = ap.parse_args()

    gates = list(Verifier.GATES)
    if args.gates:
        gates = args.gates.upper().split(",")
        if set(gates) - set(Verifier.GATES):
            ap.error("unknown gate in %s" % args.gates)
    seed = args.seed or secrets.token_hex(8)
    partial = bool(args.seed or args.gates or args.timeout_scale > 1)
    workdir = os.path.abspath(args.workdir or os.path.join(
        HERE, "verify-out", time.strftime("v3-%Y%m%d-%H%M%S-") + secrets.token_hex(2)))
    os.makedirs(workdir, exist_ok=False)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))

    started = time.monotonic()
    log("verify_os_v3.py  %s" % datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z"))
    log("seed %s%s" % (seed, " (given)" if args.seed else ""))
    log("logs %s" % workdir)
    try:
        qemu = subprocess.run(["qemu-system-x86_64", "--version"], stdout=subprocess.PIPE).stdout
        log("%s; -smp %d -accel %s" % (qemu.decode().split("\n")[0], v2.CPUS, v2.accelerator()))
        old, new = check_locks()
        log("locked %d files of v1 and v2" % len(old))
        for name, digest in sorted(new.items()):
            log("locked %s  %s" % (digest, name))
        results = Verifier(seed, os.path.abspath(args.mkimage), workdir, args.timeout_scale).run(gates)
    except (Failure, OSError) as e:
        log("FAIL  %s" % e)
        results = {}
    except Exception:
        log("FAIL  verifier error\n" + traceback.format_exc())
        results = {}
    good = bool(results) and all(results.values()) and set(results) >= set(gates)
    if good and not args.keep:
        for n in os.listdir(workdir):
            if n.endswith(".img"):
                os.unlink(os.path.join(workdir, n))
    log("\n%s  in %.0f s" % ("  ".join("%s %s" % (g, "PASS" if results.get(g) else "FAIL")
                                         for g in Verifier.GATES if g in gates), time.monotonic() - started))
    if partial and good:
        log("PARTIAL RUN OK (not a verdict)")
        return 3
    log("PASS" if good else "FAIL")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Black-box verifier for Ondol v3: dynamic linking, TCP/IP from scratch, real Linux programs.

    python3 verify_os_v3.py                   the real thing; last line is PASS or FAIL
    python3 verify_os_v3.py --gates G11       while developing; never prints PASS
    python3 verify_os_v3.py --seed HEX        repeat a run exactly; never prints PASS

Gates:
    G10    python3 and git from Alpine Linux, dynamically linked and unchanged: CPython's own tests
           for six modules, known work, a repository with branches and merges, address randomization
    G11    redis-server behind net_adversary.py: sixteen clients, a binary stream, and what is left
           in the kernel afterwards; UDP and ICMP in fragments
    G12    curl and python3 speak TLS 1.3 with a server on the host, over the same wire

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
GUEST = ("work.py", "abi.py", "aslr.py", "udp_echo.py", "fetch.py")
PYTHON_TESTS = json.loads(read_file(os.path.join(HERE, "targets_v3/python_tests.json")))
MAX_SILENCE = 25        # seconds a Redis client may wait for the next byte.  A lost packet costs about 0.3
MIN_LOSS, MAX_LOSS = 0.035, 0.065
MIN_REORDER = 0.07               # of the 10 % that get a delay of their own
MAX_FIRST_FLIGHT = 20 * 1460
PAYLOAD = 4 * MIB
MEMORY_SLACK = 24 * MIB
TCP_PAGES = 4 * 256             # Linux keeps up to 1 MiB of socket memory at hand on each processor, and counts it as used

SERVICES = "http 80/tcp\nhttps 443/tcp\nssh 22/tcp\nftp 21/tcp\ntelnet 23/tcp\nsmtp 25/tcp\ndomain 53/udp\n"
HOSTS = "127.0.0.1 localhost\n%s ondol.test\n" % wire.HOST_IP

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
        texts = {"netstat.sh": NETSTAT_SH, "meter.sh": METER_SH, "pytests.sh": PYTESTS_SH, "gitwork.py": GIT_PY,
                 "ca.pem": read_file(self.tls + "/ca.pem"), "wrong.pem": read_file(self.tls + "/wrong.pem"),
                 "upload": self.rng.randbytes(MIB)}
        texts.update((n, read_file(os.path.join(HERE, "targets_v3/guest", n))) for n in GUEST)
        self.blobs.update(("/verify/" + n, t if isinstance(t, bytes) else t.encode()) for n, t in texts.items())
        self.blobs["/etc/hosts"], self.blobs["/etc/services"] = HOSTS.encode(), SERVICES.encode()
        self.blobs["/verify/sums"] = "".join(
            "%s  %s\n" % (sha256(b), p) for p, b in sorted(self.blobs.items())).encode()

    def make_certificates(self):
        """A certificate authority for this run, one that nobody trusts, and the server's certificate."""
        self.tls = os.path.join(self.workdir, "tls")
        os.makedirs(self.tls + "/public")

        def openssl(*args):
            r = subprocess.run(["openssl", *args], cwd=self.tls, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if r.returncode:
                raise Failure("openssl %s: %s" % (args[0], r.stdout[-500:].decode()))
        curve = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
        for name in ("ca", "wrong"):
            openssl("req", "-x509", *curve, "-keyout", name + ".key", "-out", name + ".pem", "-days", "3650",
                    "-subj", "/CN=Ondol %s authority %s" % (name, secrets.token_hex(4)),
                    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
        openssl("req", *curve, "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=ondol.test")
        with open(self.tls + "/ext", "w") as f:
            f.write("subjectAltName=DNS:ondol.test\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial",
                str(self.rng.randrange(1 << 60)), "-days", "3650", "-extfile", "ext", "-out", "server.pem")

    # -- machines and disks ----------------------------------------------

    def build(self):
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
        out, status = vm.run("export PATH=/usr/bin:/bin LANG=C.UTF-8 HOME=/root; cd /data; ifconfig lo 127.0.0.1 up")
        self.check((out, status) == ("", 0), "the loopback interface goes up", repr(out) if out else "")
        now = int(vm.run("date +%s")[0] or 0)
        self.check(abs(now - time.time()) < 300, "the guest knows the time", "off by %.0f s" % (now - time.time()))
        if self.net:
            self.network_up()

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
        self.known_work()
        self.git()
        self.python_tests()
        out, _ = vm.run("echo $((6 * 7)); ls -d /proc/[0-9]* | wc -l")
        self.check(out.startswith("42\n"), "the machine is still well")
        self.switch_off()
        self.boot()
        self.git_again("after a cold boot")
        self.files_intact("at the end")
        self.switch_off()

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

        samples = []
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
        self.rough_ride(self.net.ask(cmd="stats"), "redis", True)

        r = self.peer("churn", "--seed", late.randrange(1 << 60), timeout=900)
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
        self.check(r["back"] >= 20 and r["big"] >= 5 and not r["wrong"], "UDP datagrams up to 20000 bytes come back whole or not at all",
                   "%(back)d of %(sent)d, %(big)d of them larger than a frame, %(wrong)d wrong" % r)
        self.check(r["refused"], "a datagram to a closed port is answered with ICMP port unreachable")
        vm.run("python3 -c \"import socket; socket.socket(type=socket.SOCK_DGRAM).sendto(b'stop', ('127.0.0.1', %d))\"" % port)
        r = self.peer("ping", "--seed", late.randrange(1 << 60), timeout=300)
        self.check(r["back"] >= 15 and r["big"] >= 3 and not r["wrong"], "ICMP echo up to 9000 bytes",
                   "%(back)d of %(sent)d, %(big)d of them larger than a frame, %(wrong)d wrong" % r)
        out, _ = vm.run("ping -c 40 -i 0.2 -s 1400 %s | tail -n 2" % wire.HOST_IP)
        m = re.search(r"(\d+) packets received", out)
        self.check(m and int(m[1]) >= 20, "ping from the guest", out.split("\n")[0])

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
        del samples
        self.switch_off()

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
        self.check(not t.get("guest_bad_packets"), "every packet of the guest is well-formed, checksums included",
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
        vm, late = self.vm, self.late
        port = late.randrange(20000, 40000)
        payload = late.randbytes(PAYLOAD)
        name = "payload-%s" % late.randbytes(6).hex()
        with open(os.path.join(self.tls, "public", name), "wb") as f:
            f.write(payload)
        server = self.net.popen("https", "--dir", self.tls, "--port", port, stdin=subprocess.PIPE)
        try:
            if server.stdout.readline() != b"ready\n":
                raise Failure("the HTTPS server does not start")
            url = "https://ondol.test:%d/%s" % (port, name)
            curl = "curl -sS --tlsv1.3 --max-time 600 --connect-timeout 60 --cacert /verify/ca.pem"
            digest = sha256(payload)
            for i in range(3):
                started = time.monotonic()
                out, status = vm.run("%s -o /data/got -w '%%{http_code} %%{ssl_verify_result} %%{size_download}\\n' %s; "
                                     "sha256sum /data/got; rm -f /data/got" % (curl, url), T_HEAVY)
                self.same(out, "200 0 %d\n%s  /data/got\n" % (PAYLOAD, digest), "curl downloads 4 MiB, sha256 %s, %.0f KiB/s" % (
                    digest[:16], PAYLOAD / 1024 / (time.monotonic() - started)))
            out, status = vm.run("python3 /verify/fetch.py %s /verify/ca.pem" % url, T_HEAVY)
            self.same(out, "200 %d %s\n" % (PAYLOAD, digest), "python3's ssl module gets the same")
            out, _ = vm.run("%s --data-binary @/verify/upload https://ondol.test:%d/up" % (curl, port), T_HEAVY)
            self.same(out, sha256(self.blobs["/verify/upload"]) + "\n", "curl uploads 1 MiB")
            out, status = vm.run("for i in 1 2 3 4; do %s -o /data/got$i %s & done; wait; sha256sum /data/got?; rm /data/got?" % (curl, url), T_HEAVY)
            self.same(out, "".join("%s  /data/got%d\n" % (digest, i) for i in range(1, 5)), "four downloads at once")
            out, status = vm.run("%s -o /data/got %s 2>&1" % (curl.replace("ca.pem", "wrong.pem"), url), T_HEAVY)
            self.check(status == 60 and "certificate" in out, "a server signed by somebody else is refused",
                       "curl exit status %d, %s" % (status, out.strip()[-120:]))
            stats = self.net.ask(cmd="stats")
        finally:
            try:
                report, _ = server.communicate(timeout=60)
            except (subprocess.TimeoutExpired, ValueError):
                os.killpg(server.pid, signal.SIGKILL)
                server.wait()
                report = b"{}"
        report = json.loads(report or b"{}")
        seen = [s for s in report.get("seen", []) if "error" not in s]
        gets = [s for s in seen if s["method"] == "GET"]
        self.check(len(gets) == 8 and len(seen) == 9 and all(s["version"] == "TLSv1.3" for s in seen), "the server saw TLS 1.3 only",
                   "%d requests, %s" % (len(seen), " ".join(sorted({s["version"] + "/" + s["cipher"] for s in seen}))))
        self.check(sum(s["agent"].startswith("curl/8") for s in seen) == 8 and sum("Python-urllib" in s["agent"] for s in seen) == 1
                   and all(s["peer"][0] == wire.GUEST_IP for s in seen), "from curl and Python in the guest")
        randoms = report.get("client_randoms", [])
        self.check(len(randoms) >= 9 and all(len(r) == 64 and len(set(r)) > 4 for r in randoms), "no two handshakes used the same random numbers",
                   "%d different, %s…" % (len(randoms), randoms[0][:16] if randoms else ""))
        self.rough_ride(stats, "https", False)
        self.switch_off()


# --------------------------------------------------------------------------


def main():
    ap = argparse.ArgumentParser(description="Black-box verifier for Ondol v3 (G10..G12).")
    ap.add_argument("--mkimage", default=os.path.join(HERE, "mkimage"), help="image builder (default: ./mkimage)")
    ap.add_argument("--seed", help="repeat the run with this seed (never prints PASS)")
    ap.add_argument("--gates", help="comma-separated subset of %s (never prints PASS)" % ",".join(Verifier.GATES))
    ap.add_argument("--workdir", help="where logs and images go (default: a new directory in ./verify-out)")
    ap.add_argument("--keep", action="store_true", help="keep disk images even after a good run")
    ap.add_argument("--timeout-scale", type=float, default=1.0, metavar="X", help="multiply all time limits")
    args = ap.parse_args()

    gates = list(Verifier.GATES)
    if args.gates:
        gates = args.gates.upper().split(",")
        if set(gates) - set(Verifier.GATES):
            ap.error("unknown gate in %s" % args.gates)
    seed = args.seed or secrets.token_hex(8)
    partial = bool(args.seed or args.gates)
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

#!/usr/bin/env python3
"""Broken systems, and tricks, must fail: verify_os_v3.py against what is not right.

    python3 tests/v3/sabotage.py [-j JOBS] [--logs DIR] [NAME...]

Three kinds of cases.  In the first, refs/linux/mkimage builds a Linux with one thing broken.  In the
second, one thing around the verifier is changed in a copy of this directory: the wire, the clients,
a locked file.  The check that is there for it must fail; the run is stopped then, because one failed
check makes the verdict FAIL.  The third are dummies, which cannot do what v3 is about at all: Ondol
v2, and an image without a system.  They run to the end, and every gate must say FAIL.
"""
import argparse
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LINUX = {
    # sabotage: (gate, what the failing check says)
    "noaslr": ("G10", "five starts of the same program: stack"),
    "fliplibrary": ("G10", "SHA-256 of all|original bytes of every file"),
    "flipobject": ("G10", "git fsck --full|init, "),
    "noepoll": ("G10", "epoll as on the host|asyncio as on the host"),
    "notimerfd": ("G10", "timerfd as on the host"),
    "wrongclock": ("G10", "the guest knows the time"),
    "clock3": ("G12", "the guest knows the time"),
    "store:twice": ("G10", "both apps: /store holds|the disk is as before|no shared library"),
    "store:writable": ("G10", "cannot change any of it"),
    "store:everything": ("G10", "sees its own"),
    "store:lazy": ("G10", "nothing stays|the disk is as before"),
    "store:greedy": ("G10", "after gc: /store holds"),
    "store:crumbs": ("G10", "remove py, gc|not one byte is left"),
    "store:trusting": ("G10", "a forged package"),
    "nosack": ("G11", "TCP options in every SYN"),
    "nowscale": ("G11", "TCP options in every SYN"),
    "noreassembly": ("G11", "packets in two pieces|ICMP echo"),
    "leaksock": ("G11", "every socket is gone"),
    "nodefence": ("G11", "incomplete packets (stay below|are given up)"),
    "synlinger": ("G11", "half-open connections are given up"),
    "starving": ("G11", "waited long|takes new connections|every answer right"),
    "nopmtu": ("G11", "only 1280 bytes fit"),
    "hoarder": ("G11", "the machine never runs short"),
    "noip6": ("G12", "eth0 has the address fd77::2"),
}
FORGE = '''
def forge(frame):
    """Change one byte of a large TCP payload and make every checksum right again."""
    ip = bytearray(frame[14:])
    if frame[12:14] != b"\\x08\\x00" or ip[9] != 6 or len(ip) < 1100 or ip[6] & 0x3f or ip[7]:
        return frame
    ip[1000] ^= 1
    ip[36:38] = b"\\0\\0"
    seg = bytes(ip[20:])
    ip[36:38] = struct.pack("!H", checksum(bytes(ip[12:20]) + struct.pack("!BBH", 0, 6, len(seg)) + seg))
    return frame[:14] + bytes(ip)
'''
MUTANTS = {
    # name: (file, old, new, gate, phrase)
    "calmwire": ("net_adversary.py", '"loss": 0.05', '"loss": 0.0', "G11", r"to guest: \d{4,}"),
    "inorder": ("net_adversary.py", '"reorder": 0.10', '"reorder": 0.0', "G11", r"to (guest|host): \d{4,}"),
    "wholepackets": ("net_adversary.py", '"fragment": 0.12', '"fragment": 0.0', "G11", r"to guest: \d{4,}"),
    "forgedbytes": ("net_adversary.py", "class Watch:", FORGE + "\n\nclass Watch:", "G11", "every answer right"),
    "forgedtls": ("net_adversary.py", "class Watch:", FORGE + "\n\nclass Watch:", "G12", "curl finds"),
    "lyingredis": ("net_peer.py", "stream[i][half:]", "stream[i][half:-1] + b'?'", "G11", "every answer right"),
    "keptclient": ("net_peer.py", "        c.s.close()\n\n    def safe", "        if i == 3 and os.fork() == 0:\n            os.closerange(0, 3)\n            time.sleep(600)\n            os._exit(0)\n        c.s.close()\n\n    def safe",
                   "G11", "redis-server sees no client"),
    "otherbytes": ("verify_os_v3.py", "f.write(payload)", "f.write(payload[:-1] + b'?')", "G12", "curl finds"),
    "oldtls": ("net_peer.py", "context.minimum_version = ssl.TLSVersion.TLSv1_3", "context.maximum_version = ssl.TLSVersion.TLSv1_2", "G12", "curl finds"),
    "wideroad": ("net_adversary.py", "MTU = 1280 ", "MTU = 1500 ", "G11", "only 1280 bytes fit"),
    "gentleflood": ("verify_os_v3.py", "SYN_RATE, FRAGMENT_RATE = 900, 300", "SYN_RATE, FRAGMENT_RATE = 400, 300", "G11", "SYN flood"),
    "nobombs": ("verify_os_v3.py", "SYN_RATE, FRAGMENT_RATE = 900, 300", "SYN_RATE, FRAGMENT_RATE = 900, 20", "G11", "packets that never become whole"),
    "harmless": ("net_adversary.py", "bytes([seg[16] ^ 0x55])", "bytes([seg[16]])", "G11", "nobody answers damaged"),
    "agreeing": ("net_peer.py", "        numbers.append(n)\n    listen(3)", "        numbers.append(n)\n        send(n + 9000, data, 0, False)\n    listen(3)", "G11",
                 "pieces that overlap"),
    "earlypiece": ("net_peer.py", "    listen(5)\n    report[\"after_12s\"]", "    listen(1)\n    report[\"after_12s\"]", "G11", "waited for, but not longer"),
    "validcert": ("verify_os_v3.py", "-30 * 24 * hour, -120", "-30 * 24 * hour, 24 * hour", "G12", "ran out two minutes ago"),
    "rightname": ("verify_os_v3.py", '("other", ("nobody",)', '("other", ("other",)', "G12", "made out to another name"),
    "earlybird": ("verify_os_v3.py", '("early", ("early",), 6 * hour', '("early", ("early",), -hour', "G12", "not valid yet"),
    "onecert": ("net_peer.py", 'contexts.get(name, contexts[""])', 'contexts[""]', "G12", "curl finds"),
    "wrongdns": ("verify_os_v3.py", '{"A": [wire.HOST_IP]} for k', '{"A": ["10.77.0.99"]} for k', "G12", "curl finds"),
    "udponly": ("verify_os_v3.py", '["tcp"] = True', '["tcp"] = False', "G12", "the DNS server was asked"),
    "unlocked": ("targets_v3/guest/work.py", '"""work.py', '"""Work.py', "G10", "does not match LOCKFILE_V3"),
}


DUMMIES = {
    "ondol-v2": "#!/bin/sh\nshift\nexec {old}/mkimage \"$@\"\n",             # a kernel without all that v3 adds
    "no-system": "#!/bin/sh\nexec truncate -s \"$3\"M \"$2\"\n",            # a disk with nothing on it
}
OLD = "963da91"             # the last commit whose kernel is that of v2


def dummy(name, logs):
    with tempfile.TemporaryDirectory(prefix="ondol-dummy-") as work:
        old = work + "/old"
        subprocess.run("git -C %s archive --prefix=old/ %s | tar -x -C %s" % (HERE, OLD, work), shell=True, check=True)
        with open(work + "/mkimage", "w") as f:
            f.write(DUMMIES[name].format(old=old))
        os.chmod(work + "/mkimage", 0o755)
        verdicts, text = {}, ""
        for gate in ("G10", "G11", "G12"):
            p = subprocess.run([sys.executable, "-u", HERE + "/verify_os_v3.py", "--workdir", work + "/out" + gate, "--gates", gate,
                                "--mkimage", work + "/mkimage", "--timeout-scale", "0.1"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            text += p.stdout
            verdicts[gate] = p.returncode == 1 and p.stdout.endswith("\nFAIL\n")
        if logs:
            with open(os.path.join(logs, name + ".log"), "w") as f:
                f.write(text)
        return name, all(verdicts.values()), ["%s %s" % (g, "FAIL" if v else "NOT FAIL") for g, v in verdicts.items()]


def run(name, logs):
    if name in DUMMIES:
        return dummy(name, logs)
    env = dict(os.environ)
    with tempfile.TemporaryDirectory(prefix="ondol-sab-") as work:
        home = HERE
        if name in LINUX:
            gate, phrase = LINUX[name]
            env["ONDOL_REF_SABOTAGE"] = name
        else:
            path, old, new, gate, phrase = MUTANTS[name]
            home = work + "/copy"
            shutil.copytree(HERE, home, ignore=shutil.ignore_patterns("verify-out", "target", ".git", "__pycache__"))
            with open(os.path.join(home, path)) as f:
                text = f.read()
            assert text.count(old) >= 1, (name, old)
            if name.startswith("forged"):
                for way in ("TO_HOST", "TO_GUEST"):
                    line = "wire.send(f, %s, now, kind)" % way
                    assert line in text
                    text = text.replace(line, line.replace("(f,", "(forge(f) if wire.rng.random() < 0.05 else f,"))
            os.chmod(os.path.join(home, path), 0o644)
            with open(os.path.join(home, path), "w") as f:
                f.write(text.replace(old, new, 1))
            if name != "unlocked":
                lock = home + "/LOCKFILE_V3.sha256"
                if os.path.exists(lock):
                    os.chmod(lock, 0o644)
                subprocess.run([home + "/tests/v3/devlock.sh"], check=True)
        p = subprocess.Popen([sys.executable, "-u", home + "/verify_os_v3.py", "--workdir", work + "/out", "--gates", gate,
                              "--mkimage", home + "/refs/linux/mkimage", "--timeout-scale", "0.3" if name in ("noreassembly", "wholepackets") else "1"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, text=True)
        text, good = [], False
        for line in p.stdout:
            text.append(line)
            m = re.match(r" *FAIL  (.*)", line)
            if m and re.search(phrase, m[1]):
                good = True         # one failed check is enough for the verdict: no need to see the rest
                p.terminate()
                break
        text += p.stdout.readlines()
        p.wait()
    text = "".join(text)
    if logs:
        with open(os.path.join(logs, name + ".log"), "w") as f:
            f.write(text)
    failures = re.findall(r"^ *FAIL  (.*)", text, re.M)     # the one it is about first, then what else failed
    return name, good, sorted(failures, key=lambda f: not re.search(phrase, f))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-j", type=int, default=3)
    p.add_argument("--logs")
    p.add_argument("names", nargs="*")
    args = p.parse_args()
    if args.logs:
        os.makedirs(args.logs, exist_ok=True)
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(args.j) as pool:
        for job in concurrent.futures.as_completed([pool.submit(run, n, args.logs) for n in args.names or [*LINUX, *MUTANTS, *DUMMIES]]):
            try:
                name, good, failures = job.result()
            except Exception as e:
                name, good, failures = "?", False, [repr(e)]
            bad += not good
            print("%-17s %s  %s" % (name, "caught" if good else "MISSED", "; ".join(f[:110] for f in failures[:3])), flush=True)
    print("all caught" if not bad else "%d missed" % bad)
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())

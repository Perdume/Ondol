#!/usr/bin/env python3
"""Broken systems, and tricks, must fail: verify_os_v3.py against what is not right.

    python3 tests/v3/sabotage.py [-j JOBS] [--logs DIR] [NAME...]

Two kinds of cases.  In the first, refs/linux/mkimage builds a Linux with one thing broken.  In the
second, one thing around the verifier is changed in a copy of this directory: the wire, the clients,
a locked file.  The check that is there for it must fail; the run is stopped then, because one failed
check makes the verdict FAIL.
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
    "nosack": ("G11", "TCP options in every SYN"),
    "nowscale": ("G11", "TCP options in every SYN"),
    "noreassembly": ("G11", "UDP datagrams|G11"),
    "leaksock": ("G11", "every socket is gone"),
}
FORGE = '''
def forge(frame):
    """Change one byte of a large TCP payload and make every checksum right again."""
    ip = bytearray(frame[14:])
    if frame[12:14] != b"\\x08\\x00" or ip[9] != 6 or len(ip) < 1200 or ip[6] & 0x3f or ip[7]:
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
    "forgedtls": ("net_adversary.py", "class Watch:", FORGE + "\n\nclass Watch:", "G12", "curl downloads"),
    "lyingredis": ("net_peer.py", "stream[i][half:]", "stream[i][half:-1] + b'?'", "G11", "every answer right"),
    "keptclient": ("net_peer.py", "        c.s.close()\n\n    def safe", "        if i == 3 and os.fork() == 0:\n            os.closerange(0, 3)\n            time.sleep(600)\n            os._exit(0)\n        c.s.close()\n\n    def safe",
                   "G11", "redis-server sees no client"),
    "otherbytes": ("verify_os_v3.py", "f.write(payload)", "f.write(payload[:-1] + b'?')", "G12", "curl downloads"),
    "oldtls": ("net_peer.py", "context.minimum_version = ssl.TLSVersion.TLSv1_3", "context.maximum_version = ssl.TLSVersion.TLSv1_2", "G12", "curl downloads"),
    "unlocked": ("targets_v3/guest/work.py", '"""work.py', '"""Work.py', "G10", "does not match LOCKFILE_V3"),
}


def run(name, logs):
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
                text = text.replace("wire.send(frame, TO_HOST, now,", "wire.send(forge(frame) if wire.rng.random() < 0.05 else frame, TO_HOST, now,")
                text = text.replace("wire.send(frame, TO_GUEST, now, watch", "wire.send(forge(frame) if wire.rng.random() < 0.05 else frame, TO_GUEST, now, watch")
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
    return name, good, re.findall(r"^ *FAIL  (.*)", text, re.M)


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
        for job in concurrent.futures.as_completed([pool.submit(run, n, args.logs) for n in args.names or [*LINUX, *MUTANTS]]):
            try:
                name, good, failures = job.result()
            except Exception as e:
                name, good, failures = "?", False, [repr(e)]
            bad += not good
            print("%-14s %s  %s" % (name, "caught" if good else "MISSED", "; ".join(f[:110] for f in failures[:3])), flush=True)
    print("all caught" if not bad else "%d missed" % bad)
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Broken systems, and tricks, must fail: verify_os_v4.py against what is not right.

    python3 tests/v4/sabotage.py [-j JOBS] [--logs DIR] [NAME...]

Three kinds of cases.  In the first, refs/linux/mkimage or refs/linux/ondol-boot has one thing broken.
In the second, one thing in a copy of this directory is changed: an attack that is none, a package that
is good after all, a locked file.  The check that is there for it must fail; the run is stopped then,
because one failed check makes the verdict FAIL.  The third are dummies, which cannot do what v4 is
about at all: Ondol v3, an image without a system, a launcher that only says so.  They run to the end,
and every gate must say FAIL.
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
    "noswap": ("G13", "swapon of a disk|the machine is small"),
    "corruptswap": ("G13", "find their own copy|swapped out|a shared mapping|Python finds|SQLite in WAL|same time|tcc compiled"),
    "countedallocs": ("G13", "not one GlobalAlloc call"),
    "deadprobe": ("G13", "the counter counts"),
    "nopool": ("G13", "set aside for swapping"),
    "noreaper": ("G13", "memory of the victim is back"),
    "nosmep": ("G14", "SMEP and SMAP are on"),
    "nosmap": ("G14", "SMEP and SMAP are on"),
    "noclac": ("G14", "AC is never set in the kernel"),
    "nosfmask": ("G14", "AC is never set in the kernel"),
    "wideuaccess": ("G14", "the code that may touch"),
    "nokaslr": ("G14", "somewhere else after every boot"),
    "nopermission": ("G14", "what an ordinary user may not do"),
    "faultpanic": ("G14", "died|complained|triple|QEMU ended"),
    "foreignfd": ("G14", "does not get out"),
    "nokmem": ("G14", "memory.max holds|it is stopped there|jail run flood|the kernel died"),   # or nobody is left to say so
    "leakybase": ("G14", "the lower layer is"),
    "ab:nosignature": ("G15", "refused: (one bit of the version|one bit of the signature|no signature|signed by)"),
    "ab:nohash": ("G15", "refused: one bit of the (kernel|system)"),
    "ab:writefirst": ("G15", "not one byte of BOOT_META"),
    "ab:norollbackcheck": ("G15", "a lower security epoch with a good signature"),
    "ab:metafirst": ("G15", "BOOT_META knows nothing"),
    "ab:inplace": ("G15", "the slot holds the package"),
    "ab:noflush": ("G15", "BOOT_META knows nothing"),
    "ab:keepsecurity": ("G15", "one record confirms it"),
    "ab:twosteps": ("G15", "one record confirms it"),
    "ab:noconfirm": ("G15", "one record confirms it"),
    # The migration of a bad system ruins the only copy there is, and the old one does not get up again.
    "ab:sharedepoch": ("G15", r"all \d+ rows|did not report `up`.*'slot': 1, 'trial': False, 'data_epoch': 2"),
    "ab:nogc": ("G15", "the old epoch is cleaned"),
    "ab:earlyconfirm": ("G15", "three tries|BOOT_META is what it was|did not report"),
    "ab:nowatchdog": ("G15", "did not report `end`"),
    "ab:slowwatchdog": ("G15", "the launcher says what it does"),
    "ab:forgettries": ("G15", "is up|the try is on the disk"),
    "ab:trustingboot": ("G15", "did not report `refused`"),
    "ab:sameepoch": ("G15", "with the data of epoch 2 is up"),
    "ab:norollback": ("G15", "BOOT_META is what it was"),
}
MUTANTS = {
    # name: (file, old, new, gate, phrase)
    "smallset": ("targets_v4/guest/pressure.sh", "mem cow $D 60", "mem cow $D 8", "G13", "three times the memory"),
    "fastdisk": ("verify_os_v4.py", "vm.throttle(2, SLOW_DISK)", "vm.throttle(2, 0)", "G13", "still sits in the disk|half of it back|then it is gone"),
    "wrongseed": ("verify_os_v4.py", "digest(seed, 60 << 8, cow", "digest(seed + 1, 60 << 8, cow", "G13", "find their own copy"),
    "lazyrace": ("verify_os_v4.py", "% (FLIPS, CALLS, kernel)", "% (FLIPS // 1000, 0, kernel)", "G14", "changed while the kernel reads it|seven races"),
    "roomyjail": ("verify_os_v4.py", "/data/base /data/flood 24M", "/data/base /data/flood 100M", "G14", "memory.max holds"),
    "goodpackage": ("verify_os_v4.py", "f.write(bytes([b[0] ^ 1 << late.randrange(8)]))", "f.write(b)", "G15", "refused: one bit of the kernel"),
    "rightkey": ("verify_os_v4.py", 'base + 1, key="stranger"', 'base + 1, key="right"', "G15", "refused: signed by a stranger"),
    "sameage": ("verify_os_v4.py", 'self.package("old", "3.9", base - 1)', 'self.package("old", "3.9", base)', "G15", "a lower security epoch with a good signature"),
    "finekernel": ("verify_os_v4.py", "base + 2, kernel=hang)", "base + 2)", "G15", "did not report `end`|three tries"),
    "latecut": ("verify_os_v4.py", "min_blocks=late.randrange(size // 20, size // 3)", "min_blocks=size * 3", "G15", "the power goes in the middle"),
    "unlocked": ("targets_v4/guest/pywork.py", '"""', '""" ', "G13", "does not match LOCKFILE_V4"),
}
DUMMIES = {
    "ondol-v3": ("#!/bin/sh\nexec {old}/mkimage \"$@\"\n", None),           # a kernel without all that v4 adds
    "no-system": ("#!/bin/sh\nfor last; do :; done\ncase $1 in --system) exec truncate -s \"$3\"M \"$2\";; *) exec truncate -s 64M \"$2\";; esac\n", None),
    "talker": ("#!/bin/sh\nexec {here}/refs/linux/mkimage \"$@\"\n", "#!/bin/sh\necho '{{\"event\": \"start\", \"pid\": '$$', \"slot\": 0, \"trial\": false, "
               "\"data_epoch\": 1, \"seq\": 1, \"tries_remaining\": 0, \"accel\": \"tcg,thread=multi\", \"watchdog\": 60}}' >&2\n"
               "echo '{{\"event\": \"up\", \"ms\": 100}}' >&2\nprintf '# '\nexec /bin/sh -i 2> /dev/null\n"),      # a launcher that only says so
}
OLD = "aecb142"             # the last commit whose kernel is that of v3


def environment(sabotage):
    return {**os.environ, "ONDOL_REF_SABOTAGE": ",".join(["lazydir", *sabotage]), "PATH": HERE + "/tests/v4/large:" + os.environ["PATH"]}


def dummy(name, logs):
    mkimage, launcher = DUMMIES[name]
    with tempfile.TemporaryDirectory(prefix="ondol-dummy-") as work:
        old = work + "/old"
        if name == "ondol-v3":
            subprocess.run("git -C %s archive --prefix=old/ %s | tar -x -C %s" % (HERE, OLD, work), shell=True, check=True)
        for path, text in (("/mkimage", mkimage), ("/ondol-boot", launcher or "#!/bin/sh\nexit 1\n")):
            with open(work + path, "w") as f:
                f.write(text.format(old=old, here=HERE))
            os.chmod(work + path, 0o755)
        verdicts, text = {}, ""
        for gate in ("G15",) if name == "talker" else ("G13", "G14", "G15"):
            p = subprocess.run([sys.executable, "-u", HERE + "/verify_os_v4.py", "--workdir", work + "/out" + gate, "--gates", gate, "--mkimage", work + "/mkimage",
                                "--ondol-boot", work + "/ondol-boot", "--timeout-scale", "0.1"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                               env=environment([]))
            text += p.stdout
            verdicts[gate] = p.returncode == 1 and p.stdout.endswith("\nFAIL\n") and "verifier error" not in p.stdout
        if logs:
            with open(os.path.join(logs, name + ".log"), "w") as f:
                f.write(text)
        return name, all(verdicts.values()), ["%s %s" % (g, "FAIL" if v else "NOT FAIL") for g, v in verdicts.items()] + re.findall(r"^ *FAIL  (.*)", text, re.M)


def run(name, logs):
    if name in DUMMIES:
        return dummy(name, logs)
    with tempfile.TemporaryDirectory(prefix="ondol-sab-") as work:
        home, sabotage = HERE, []
        if name in LINUX:
            gate, phrase = LINUX[name]
            sabotage = [name]
        else:
            path, old, new, gate, phrase = MUTANTS[name]
            home = work + "/copy"
            shutil.copytree(HERE, home, ignore=shutil.ignore_patterns("verify-out", "target", ".git", "__pycache__"))
            with open(os.path.join(home, path)) as f:
                text = f.read()
            assert text.count(old) >= 1, (name, old)
            os.chmod(os.path.join(home, path), 0o644)
            with open(os.path.join(home, path), "w") as f:
                f.write(text.replace(old, new, 1))
            if name != "unlocked":
                lock = home + "/LOCKFILE_V4.sha256"
                if os.path.exists(lock):
                    os.chmod(lock, 0o644)
                subprocess.run([home + "/tests/v4/devlock.sh"], check=True)
        p = subprocess.Popen([sys.executable, "-u", home + "/verify_os_v4.py", "--workdir", work + "/out", "--gates", gate,
                              "--mkimage", home + "/refs/linux/mkimage", "--ondol-boot", home + "/refs/linux/ondol-boot"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=environment(sabotage), text=True)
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
        with open(os.path.join(logs, name.replace(":", "-") + ".log"), "w") as f:
            f.write(text)
    failures = re.findall(r"^ *FAIL  (.*)", text, re.M)     # the one it is about first, then what else failed
    return name, good, sorted(failures, key=lambda f: not re.search(phrase, f))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-j", type=int, default=2)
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
            print("%-19s %s  %s" % (name, "caught" if good else "MISSED", "; ".join(f[:110] for f in failures[:4])), flush=True)
    print("all caught" if not bad else "%d missed" % bad)
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())

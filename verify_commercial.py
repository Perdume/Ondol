#!/usr/bin/env python3
"""verify_commercial.py: gate G18, the last word about Ondol (Revision 3.1).

    python3 verify_commercial.py [--log FILE] [--runs N] [--only v1,v2,...]

Checks the five lock files, and then runs every verifier, G1 to G17-L, twice in a row.  Each run begins with
`git clone` of the commit that is checked out here: nothing that is not committed can help, and nothing that a run
leaves behind reaches the next one.  Both runs must pass, whole, without a repeat.  G17-W needs a real Windows 11 and
is always PENDING_WINDOWS_RUNNER here; so the verdict is LINUX_STAGE_PASS, and never COMMERCIAL_PASS.

Everything goes to the log as well (verification_report_commercial_rev3_1.log).  Exit status: 0 for LINUX_STAGE_PASS,
1 for FAIL, 3 for a run that was only a part and has nothing to say about the whole.
"""
import argparse
import datetime
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LOCKS = ("LOCKFILE.sha256", "LOCKFILE_V2.sha256", "LOCKFILE_V3.sha256", "LOCKFILE_V4.sha256", "LOCKFILE_V5.sha256")
VERIFIERS = {   # name: (file, its gates)
    "v1": ("verify_os.py", ("G1", "G2", "G3", "G4", "G5")),
    "v2": ("verify_os_v2.py", ("G6", "G7", "G8", "G9")),
    "v3": ("verify_os_v3.py", ("G10", "G11", "G12")),
    "v4": ("verify_os_v4.py", ("G13", "G14", "G15")),
    "v5": ("verify_os_v5.py", ("G16", "G17-L")),
}
SCALING = 1.5               # G6: system calls of four processors against one
RUNS = 2


class Log:
    def __init__(self, path):
        self.file = open(path, "w", encoding="utf-8")

    def __call__(self, text=""):
        for f in (sys.stdout, self.file):
            f.write(text + "\n")
            f.flush()


def locked(home):
    """({lock file: how many files it covers}, what is wrong)"""
    count, wrong = {}, []
    for lock in LOCKS:
        try:
            with open(os.path.join(home, lock), encoding="utf-8") as f:
                lines = [l.split(None, 1) for l in f if l.strip()]
        except OSError as e:
            wrong.append("%s: %s" % (lock, e.strerror))
            continue
        count[lock] = len(lines)
        for digest, name in lines:
            name = name.strip().lstrip("*")
            try:
                with open(os.path.join(home, name), "rb") as f:
                    if hashlib.sha256(f.read()).hexdigest() != digest:
                        wrong.append("%s is not what %s says" % (name, lock))
            except OSError as e:
                wrong.append("%s: %s" % (name, e.strerror))
        if not lines:
            wrong.append("%s is empty" % lock)
    return count, wrong


def git(*args, cwd=HERE):
    return subprocess.run(["git", *args], cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True).stdout.strip()


def verdict(name, code, lines):
    """What a verifier has said about its gates: ({gate: passed}, what is wrong with it)"""
    text = "\n".join(lines)
    gates = {g: bool(re.search(r"(?m)^(.*\s)?%s PASS\b" % re.escape(g), text)) and not re.search(r"(?m)^(.*\s)?%s FAIL\b" % re.escape(g), text) for g in VERIFIERS[name][1]}
    last = next((l.strip() for l in reversed(lines) if l.strip()), "")
    wrong = []
    if code:
        wrong.append("exit status %d" % code)
    if last != "PASS":
        wrong.append("the last line is %r" % last[:100])
    if re.search(r"(?m)^\s*FAIL\b", text):
        wrong.append("a line says FAIL")
    wrong += ["%s did not pass" % g for g, ok in gates.items() if not ok]
    if name == "v2":
        times = [float(x) for x in re.findall(r"in parallel, \d+ bytes at a time: (\d+\.\d+) times one CPU", text)]
        if not times or min(times) < SCALING:
            wrong.append("G6 scaling %s" % (times or "is not in the log"))
    if name == "v5" and "G17-W PENDING_WINDOWS_RUNNER" not in text:
        wrong.append("it does not say that G17-W is pending")
    return gates, wrong


def one_run(number, commit, names, log):
    """Returns ({gate: passed}, numbers for the report)."""
    top = tempfile.mkdtemp(prefix="ondol-commercial-")
    home = os.path.join(top, "ondol")
    results, table, good = {}, [], True
    os.chmod(top, 0o755)        # a part of v5 runs as a user of its own
    try:
        subprocess.run(["git", "clone", "-q", "--no-hardlinks", HERE, home], check=True)
        subprocess.run(["git", "-C", home, "checkout", "-q", "--detach", commit], check=True)
        log("\n===== run %d of %d: a new clone of %s" % (number, RUNS, commit))
        count, wrong = locked(home)
        if wrong:
            log("FAIL  the clone: " + "; ".join(wrong[:10]))
            return {}, [], False
        for name in names:
            script = VERIFIERS[name][0]
            log("\n--- run %d, %s: %s" % (number, name, script))
            at, lines = time.monotonic(), []
            p = subprocess.Popen([sys.executable, "-u", script], cwd=home, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
            for line in p.stdout:
                lines.append(line.rstrip("\n"))
                log(lines[-1])
            gates, wrong = verdict(name, p.wait(), lines)
            results.update(gates)
            table += [l.strip()[6:] for l in lines if l.strip().startswith("table ")]
            log("--- run %d, %s: %s after %.0f s%s" % (number, name, "FAIL" if wrong else "PASS", time.monotonic() - at, ": " + "; ".join(wrong) if wrong else ""))
            good = good and not wrong
        count, wrong = locked(home)
        if wrong:
            log("FAIL  a verifier or a build has changed a locked file: " + "; ".join(wrong[:10]))
            good = False
        return results, table, good
    finally:
        shutil.rmtree(top, ignore_errors=True)


def main():
    p = argparse.ArgumentParser(description="Gate G18: everything, twice.")
    p.add_argument("--log", default=os.path.join(HERE, "verification_report_commercial_rev3_1.log"))
    p.add_argument("--runs", type=int, default=RUNS, help="other than %d: never a verdict" % RUNS)
    p.add_argument("--only", help="some of %s: never a verdict" % ",".join(VERIFIERS))
    args = p.parse_args()
    names = args.only.split(",") if args.only else list(VERIFIERS)
    if set(names) - set(VERIFIERS) or args.runs < 1:
        p.error("--only takes some of %s" % ",".join(VERIFIERS))
    partial = bool(args.only) or args.runs != RUNS
    log = Log(args.log)
    begun = time.monotonic()
    commit = git("rev-parse", "HEAD")
    log("verify_commercial.py  %s" % datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z"))
    log("commit %s" % commit)
    log("host: Linux %s, %d processors, /dev/kvm %s, Python %s" % (platform.release(), os.cpu_count(), "yes" if os.path.exists("/dev/kvm") else "no", platform.python_version()))
    count, wrong = locked(HERE)
    for lock, n in count.items():
        with open(os.path.join(HERE, lock), "rb") as f:
            log("%-22s %3d files  sha256 %s" % (lock, n, hashlib.sha256(f.read()).hexdigest()))
    log("locked files: %s" % ("; ".join(wrong) if wrong else "all as they were locked"))
    changed = [l for l in git("status", "--porcelain").splitlines() if not l.endswith(os.path.basename(args.log))]
    if changed:
        log("not committed, and not a part of what is tested: " + ", ".join(l[3:] for l in changed[:10]))
    runs = []
    if not wrong:
        for i in range(args.runs):
            runs.append(one_run(i + 1, commit, names, log))
            if not runs[-1][2]:
                break           # two in a row are asked for: there is nothing left to win
    log("\n===== %.0f s" % (time.monotonic() - begun))
    gates = [g for n in names for g in VERIFIERS[n][1]]
    for g in gates:
        log("%-6s %s" % (g, "  ".join("PASS" if r[0].get(g) else "FAIL" for r in runs) or "not run"))
    log("G17-W  PENDING_WINDOWS_RUNNER")
    for line in dict.fromkeys(l for r in runs for l in r[1]):
        log("  " + line)
    passed = sum(r[2] for r in runs)
    good = not wrong and passed == args.runs
    if partial:
        log("PARTIAL: %d of %d runs passed (not a verdict)" % (passed, args.runs))
        return 3 if good else 1
    log("LINUX_STAGE_PASS (G1~G17-L, %d/%d)" % (passed, RUNS) if good else "FAIL (%d/%d)" % (passed, RUNS))
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())

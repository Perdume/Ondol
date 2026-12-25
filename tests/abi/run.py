#!/usr/bin/env python3
"""Runs the same programs on a reference Linux and on Ondol and compares every byte.

  run.py --target native                      quick check of the cases on this machine
  run.py --target linux --update              record what Linux does into expected/
  run.py                                      compare Ondol with the record

A case is named SUITE/NAME; patterns on the command line pick a subset.
"""
import argparse
import difflib
import fnmatch
import json
import os
import re
import subprocess
import sys
import threading
import time

import cases
import target as T

HERE = os.path.dirname(os.path.abspath(__file__))
EXPECTED = os.path.join(HERE, "expected")


def clean(raw):
    text = raw.replace(b"\r\n", b"\n")
    return T.ANSI.sub(b"", text) if b"\x1b" in text else text


def finish(raw, code):
    text = clean(raw)
    return text + (b"" if text.endswith(b"\n") or not text else b"\n") + b"[exit %s]\n" % str(code).encode()


REFERENCE = os.path.join(HERE, "../../refs/linux/mkimage")
# Ondol has 4-level page tables; keep Linux from switching to five.
REFERENCE_CPU = "-cpu max,la57=off"


def answers(files, live, work, truth, jobs, options):
    """Runs the random programs on Linux to learn the right output."""
    out, queue, lock = {}, list(live), threading.Lock()
    base = os.path.join(work, "linux.img")
    if truth == "linux":
        T.Qemu.build(REFERENCE, base, 256, files)

    def one(i):
        d = os.path.join(work, "truth%d" % i)
        machine = T.Native(files, d, 1.0) if truth == "native" else T.Qemu(files, d, 1.0, REFERENCE, base=base, extra=options + " " + REFERENCE_CPU)
        machine.start()
        while True:
            with lock:
                if not queue:
                    break
                case = queue.pop(0)
            out[case.name] = finish(*machine.run(case.command, case.timeout, case.driver))
        machine.stop()

    threads = [threading.Thread(target=one, args=(i,)) for i in range(1 if truth == "native" else jobs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return out


def load_allowed():
    """expected/ALLOWED: `SUITE/NAME  reason` for differences that were judged fine."""
    out = {}
    path = os.path.join(HERE, "ALLOWED")
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            line = line.split("#")[0].strip()
            if line:
                name, _, why = line.partition(" ")
                out[name] = why.strip()
    return out


def worker(make, queue, lock, results, report):
    machine = make()
    try:
        machine.start()
        while True:
            with lock:
                if not queue:
                    break
                case = queue.pop(0)
            began = time.monotonic()
            raw, code = machine.run(case.command, case.timeout, case.driver)
            body = finish(raw, code)
            with lock:
                results[case.name] = body
                report(case, body, code, time.monotonic() - began)
    except (T.Dead, T.Timeout) as e:
        with lock:
            print("machine lost: %r, see %s" % (e, machine.work), flush=True)
            results.setdefault("!lost", []).append(machine.work)
    finally:
        machine.stop()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("patterns", nargs="*", help="cases to run, for example 'abi/*' or 'sh/pipes'")
    ap.add_argument("--target", choices=["native", "qemu", "linux"], default="qemu",
                    help="linux is the reference: qemu with ../../refs/linux/mkimage")
    ap.add_argument("--mkimage", help="default ../../mkimage")
    ap.add_argument("--targets", default=os.path.join(HERE, "../../targets"), help="folder with busybox, sqlite3, faulttest")
    ap.add_argument("--update", action="store_true", help="write what was seen into expected/")
    ap.add_argument("--expected", default=EXPECTED)
    ap.add_argument("-j", type=int, default=2, help="machines at once")
    ap.add_argument("--scale", type=float, default=1.0, help="stretch every timeout")
    ap.add_argument("--seeds", type=int, default=4, help="random programs per fuzzer")
    ap.add_argument("--seed", type=int, default=1, help="first seed")
    ap.add_argument("--truth", choices=["native", "linux"], default="native",
                    help="who answers for the random programs: this machine's kernel, or the reference in QEMU")
    T.add_machine_options(ap)
    ap.add_argument("--work", help="keep logs here")
    ap.add_argument("--json", help="write a summary to this file")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("-v", action="store_true", help="print full differences")
    a = ap.parse_args()
    options = " ".join(T.machine_options(a))
    if a.target == "linux":
        a.mkimage = a.mkimage or REFERENCE
        os.environ.setdefault("ABI_QEMU_EXTRA", REFERENCE_CPU)
    a.mkimage = a.mkimage or os.path.join(HERE, "../../mkimage")

    if subprocess.run(["make", "-s", "-C", HERE]).returncode:
        return 2
    work = os.path.abspath(a.work) if a.work else T.scratch()
    scripts = os.path.join(work, "scripts")
    os.makedirs(scripts, exist_ok=True)
    todo, files = cases.collect(HERE, a.targets, a.seed, a.seeds, scripts)
    if a.patterns:
        todo = [c for c in todo if any(fnmatch.fnmatch(c.name, p) for p in a.patterns)]
    elif a.truth == "native":
        # They send SIGHUP to orphaned groups, where newer kernels than the reference differ.
        todo = [c for c in todo if not c.name.startswith("fuzz/proc-")]
    if a.list:
        print("\n".join(c.name for c in todo))
        return 0
    allowed = load_allowed()
    live = [c for c in todo if c.live]
    jobs = max(1, min(a.j, len(todo)))
    truth = answers(files, live, work, a.truth, min(jobs, len(live)), options) if live else {}
    base = None
    if a.target != "native":
        base = os.path.join(work, "base.img")
        T.Qemu.build(os.path.abspath(a.mkimage), base, 256, files)

    def make(i):
        d = os.path.join(work, "vm%d" % i)
        if a.target == "native":
            return T.Native(files, d, a.scale)
        return T.Qemu(files, d, a.scale, a.mkimage, base=base, extra=options + " " + os.environ.get("ABI_QEMU_EXTRA", ""))

    results, lock, tally = {}, threading.Lock(), {"same": 0, "allowed": 0, "differs": 0, "new": 0}
    bad = []

    def report(case, body, code, took):
        path = os.path.join(a.expected, case.name + ".txt")
        want = truth[case.name] if case.live else open(path, "rb").read() if os.path.exists(path) else None
        if a.update and not case.live:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(body)
        if want is None:
            word = "new"
        elif want == body:
            word = "same"
        else:
            word = "allowed" if case.name in allowed else "differs"
        tally[word] += 1
        out = os.path.join(work, "got", case.name + ".txt")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "wb") as f:
            f.write(body)
        if word != "same" or a.v:
            print("%-8s %-34s %5.1fs exit %s" % (word, case.name, took, code), flush=True)
        if case.live and word != "same":
            with open(out[:-4] + ".want", "wb") as f:
                f.write(want)
        if word == "differs" or (word == "allowed" and a.v):
            diff = list(difflib.unified_diff(
                want.decode("utf-8", "replace").splitlines(), body.decode("utf-8", "replace").splitlines(),
                "linux", "here", lineterm="", n=1))
            if word == "differs":
                bad.append({"case": case.name, "exit": code, "diff": diff[:400]})
            for line in diff if a.v else diff[:14]:
                print("    " + line[:300])

    queue = list(todo)
    began = time.monotonic()
    threads = [threading.Thread(target=worker, args=(lambda i=i: make(i), queue, lock, results, report)) for i in range(jobs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    lost = [c.name for c in queue]
    print("%d cases in %.0fs: %s%s, logs in %s" % (
        len(todo), time.monotonic() - began, ", ".join("%d %s" % (v, k) for k, v in tally.items()),
        ", %d not run" % len(lost) if lost else "", work))
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"tally": tally, "not_run": lost, "differs": bad}, f, ensure_ascii=False, indent=1)
    return 1 if bad or lost else 0


if __name__ == "__main__":
    sys.exit(main())

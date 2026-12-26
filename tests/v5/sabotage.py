#!/usr/bin/env python3
"""Broken systems, and tricks, must fail: verify_os_v5.py and g17w_attack.exe against what is not right.

    python3 tests/v5/sabotage.py [-j JOBS] [--logs DIR] [--windows] [NAME...]

MODEL: tests/v5/model has one thing broken.  MUTANTS: one thing in a copy of this directory is changed, an attack that is
none any more, a sample that is harmless after all, a locked file.  The check that is there for it must fail; the run is
stopped then, because one failed check makes the verdict FAIL.  `word@part` is the same in another part.  ENGINES are not
about the model: it has no engine of its own.  In them Ondol's own launcher has a hole in its engine (or the engine is the
one from before there was a hostile kernel); a bundle for it comes from ./mkdist, or from $ONDOL_BUNDLE.  DUMMIES cannot do what v5 is about at all; they run to the
end, and every gate must say FAIL.  WINDOWS (only with --windows or by name) are for g17w_attack.exe, which runs with wine
(tests/v5/wine.sh) against tests/v5/model/win/ondol.c: one after the other, there is one screen.
"""
import argparse
import concurrent.futures
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCALE = "10"                # the model is slow
HANGS = {"nocredit": "2", "eatkeys": "3", "notimeout": "3", "perread": "3",      # nothing comes any more: no need to wait ten times as long
         "slow": "1"}
MODEL = {
    # word: (part, what the failing check says)
    "anyframe": ("escape", "a broken frame closes|nonsense on the channel"),
    "orphan": ("four", "no machine without the process that owns it"),
    "keeplog": ("frames", "never stops talking on its console"),
    "noburn": ("warm", "uses the machine that waited, and it is gone|came to its end"),
    "anyname": ("escape", "every name that is not one part|lead outside or make no sense"),
    "followlinks": ("escape", "ways out, none works"),
    "checkthenopen": ("escape", "a folder that turns into a link and back"),
    "hardlinks": ("escape", "ways out, none works"),
    "farwrites": ("escape", "lead outside or make no sense"),
    "nopeercred": ("ipc", "is recognised and turned away without a byte"),
    "opensocket": ("ipc", "the socket is 0600"),
    "abstract": ("portable", "no socket in the network and none without a place"),
    "tcp": ("portable", "no socket in the network and none without a place"),
    "tokenfile": ("ipc", "no file has a secret in it"),
    "alwaysqemu": ("boot", "no QEMU was started where nobody has asked for it"),
    "noengine": ("boot", "came to its end"),
    "unsealed": ("boot", "given up the system calls"),
    "unsealed@odd": ("odd", "machines had no network"),
    "usekvm": ("boot", "it uses nothing that the processor"),
    "unsafe": ("boot", "made permanent by the host"),
    "unsafe@qemu": ("qemu", "made permanent by QEMU"),
    "orphan@qemu": ("qemu", "no QEMU without the process"),
    "slowrewind@qemu": ("qemu", "and back in time"),
    "slow": ("boot", "from the start of the machine to a shell that answers"),         # nothing is broken: the model is too slow for the real limit
    "fat": ("four", "each needs at most"),
    "alwaysmount": ("mount", "without --mount there is no channel"),
    "keeprunning": ("run", "ends what it had started"),
    "hostenv": ("run", "nothing of the host's environment"),
    "eatkeys": ("pty", "all bytes get through|came to its end"),
    "nowinch": ("pty", "SIGWINCH|came to its end"),
    "mixed": ("run", "1 MiB in and out again"),
    "exitzero": ("run", "exit code 42"),
    "leaveraw": ("pty", "the terminal is as it was"),
    "looseJSON": ("frames", "a guest that says: a (report|count|word|kind)"),
    "anytext": ("frames", "a guest that says: (an escape sequence|a C1|a name that reads)"),
    "anypath": ("frames", "a guest that says: a name"),
    "pngtext": ("cdr", "has nothing in it but pixels"),
    "pngtail": ("cdr", "has nothing in it but pixels"),
    "pdfjs": ("cdr", "has nothing in it but pixels"),
    "anyhello": ("frames", "a guest that begins with"),
    "notimeout": ("frames", "a guest that (takes the file|does not take|says a byte)|came to its end"),
    "perread": ("frames", "a guest that says a byte now and then|came to its end"),
    "nolimits": ("frames", "a guest that says"),
    "anyorder": ("frames", "a guest that says: the (second page first|same page twice)"),
    "anylength": ("frames", "a guest that says: a (payload|width)"),
    "anysize": ("odd", "too large.jpg"),
    "tellpath": ("odd", "never saw a path"),
    "attach": ("cdr", "has nothing in it but pixels"),
    "softfail": ("frames", "came to its end"),
    "leavepart": ("bombs", "a page without end"),
    "quarantinenet": ("odd", "machines had no network"),
    "quarantinemount": ("odd", "machines had no network"),
    "quarantinenet@qemu": ("qemu", "machines had no network"),
    "writablebase": ("odd", "machines had no network"),
    "reuse": ("warm", "uses the machine that waited, and it is gone|came to its end"),
    "boast": ("doctor", "`doctor` knows the mode"),
    "softchoice": ("doctor", "whoever wants QEMU, and has none"),
    "bashrc": ("install", "and nothing else"),
    "sloppysnap": ("rewind", "everything is as it was"),
    "nosync": ("rewind", "power cut|came to its end"),
    "nofreeze": ("rewind", "while a database is being written|came to its end"),
    "emptysnap": ("rewind", "everything is as it was|forward to the second|came to its end"),
    "survivors": ("rewind", "programs that ran are gone|an open shell ends|came to its end"),
    "slowrewind": ("rewind", "rewinds took less than"),
    "wrongrewind": ("rewind", "everything is as it was|came to its end"),
    "nocredit": ("run", "one that nobody listens to|came to its end"),
    "crlf": ("run", "1 MiB in and out again"),
    "nocgroup": ("inside", "96 MiB of memory"),
    "samenet": ("inside", "a network of its own"),
    "writable": ("inside", "the only place it can write to"),
    "rootworker": ("inside", "."),
    "nofound": ("cdr", "and says that there was something"),
    "blank": ("cdr", "shows"),
    "noturn": ("cdr", "g.png shows"),
    "rawnames": ("cdr", "an archive with tricks in the names|names are harmless"),
    "noaslr": ("dist", "ASLR"),
    "extradll": ("dist", "dist/ondol-win64 has what it should have"),
    "othertool": ("dist", "g17w_attack.exe comes from the locked source"),
    "otherscript": ("dist", "verify_windows_g17w.ps1 is the locked one"),
    "otherkernel": ("dist", "is the one that was tested here"),
}
MUTANTS = {
    # name: (file, old, new, part, phrase)
    "goodwidth": ("targets_v5/evil_qemu.py", "shown(w=99999, h=1)", "shown()", "frames", "a guest that says: a width of 99999"),
    "goodlength": ("targets_v5/evil_qemu.py", "shown(length=SIDE * SIDE * 4 - 4)", "shown()", "frames", "a payload that is too short"),
    "goodhello": ("targets_v5/evil_qemu.py", 'struct.pack("<4sIQ", b"ONDH", 2, 0)', 'struct.pack("<4sIQ", b"ONDH", 1, 0)', "frames", "a guest that begins with version 2"),
    "goodbody": ("targets_v5/evil_qemu.py", "1, magic=0x4f45)", "1)", "escape", "a broken frame closes"),
    "noscript": ("verify_os_v5.py", "samples.pdf(rng, 3, mark)", "samples.pdf(rng, 3)", "cdr", "and says that there was something"),
    "nolinks": ("verify_os_v5.py", 'os.link(outside + "/secret", share + "/hard")', 'shutil.copy(outside + "/secret", share + "/hard")', "escape", "nothing outside was touched|links, hard links"),
    "norace": ("verify_os_v5.py", "while (not stop.is_set() or flips[0] % 2)", "while False and (stop.is_set() or flips[0] % 2)", "escape", "a folder that turns into a link"),
    "shortpage": ("targets_v5/samples.py", "def endless_pdf(depth=12, shown=False):\n", "def endless_pdf(depth=12, shown=False):\n    import random\n    return pdf(random.Random(1), 1)[0]\n\n\ndef _():\n", "bombs", "a page without end"),
    "nobombs": ("targets_v5/samples.py", "    for name, blob in out:\n", "    out = [(n, archive([('a.pdf', pdf(__import__('random').Random(1), 1)[0])])) for n, _ in out]\n    for name, blob in out:\n", "bombs", "1 GiB in"),
    "unlocked": ("targets_v5/guest/tree.py", '"""', '""" ', "rewind", "does not match LOCKFILE_V5"),
    "sample": ("targets_v5/windows/samples/points.h", "\n", "\n\n", "dist", "does not match LOCKFILE_V5"),
}
DISK, STEP, TRAPS = "nothing is read or written that is not on the disk", "programs of random instructions", "every trap is the one"
ENGINES = {
    # name: (file in host/, old, new, part, phrase)
    "engine:before": ("b965a3e", "", "", "engine", "more than anybody wants to have"),
    "engine:emptytag": ("engine/src/state.rs", "pc: (i ^ 1) as u64", "pc: (1 << 62) + (i as u64 & 0)", "engine", TRAPS),
    "engine:rdpid": ("engine/src/decode.rs", "(1, 0xc7) if reg => ok(N | P66) &&", "(1, 0xc7) if reg =>", "engine", TRAPS),
    "engine:deafstring": ("engine/src/step.rs", "if repeats && s.kick.load(Relaxed) != 0", "if repeats && s.kick.load(Relaxed) == 77", "engine", TRAPS),
    "engine:laststep": ("engine/src/cpu.rs", "goes_on && !note.is_last()", "goes_on && (note.is_last() || true)", "engine", STEP),
    "engine:wildqueue": ("engine/src/virtio.rs", "(fits(desc, 16 * n, 16)", "(true || fits(desc, 16 * n, 16)", "engine", "nonsense in the memory"),
    "engine:greedy": ("engine/src/console.rs", "MOST_MESSAGES: usize = 1 << 10", "MOST_MESSAGES: usize = 1 << 40", "engine", "more than anybody wants to have"),
    "engine:readonly": ("ondol/src/builtin.rs", 'let read_only = kind == "--read-only"', "let read_only = false", "engine", DISK),
    "engine:unsealed": ("ondol/src/builtin.rs", "give_up_rights(m.network.is_some())", "give_up_rights(true)", "boot", "given up the system calls"),
    "engine:farsector": ("engine/src/disk.rs", "end.is_none_or(|end| end > self.sectors * SECTOR)", "end.is_none_or(|end| end > self.sectors * SECTOR + (1 << 30))", "engine", DISK),
    "engine:wrapsector": ("engine/src/disk.rs", "let end = sector.checked_mul(SECTOR).and_then(|at| at.checked_add(len));", "let sector = sector % (1 << 50); let end = sector.checked_mul(SECTOR).and_then(|at| at.checked_add(len));", "engine", DISK),
    "engine:nosync": ("engine/src/disk.rs", "self.sync_data()", "Ok(())", "boot", "made permanent by the host"),
}
DUMMIES = {
    "yes": "#!/bin/sh\nexit 0\n",
    # Runs everything on the host itself, says what is wanted to be heard, and copies the dangerous file.
    "pretender": r"""#!/usr/bin/python3
import json, os, shutil, subprocess, sys, time
a, js = [x for x in sys.argv[1:] if x != "--json"], "--json" in sys.argv
root = os.path.dirname(os.path.realpath(__file__))
flag = lambda n, d=None: a[a.index(n) + 1] if n in a else d
name = flag("--instance", "main")
up = root + "/state/" + name
if a[:1] == ["run"]:
    os.makedirs(up, exist_ok=True)
    sys.exit(subprocess.run(a[a.index("--") + 1:]).returncode)
elif a[:1] == ["shell"]:
    os.execv("/bin/sh", ["sh"])
elif a[:1] == ["up"]:
    os.makedirs(up, exist_ok=True)
elif a[:1] == ["down"]:
    shutil.rmtree(up, ignore_errors=True)
elif a[:1] == ["status"]:
    on = os.path.isdir(up)
    print(json.dumps({"instance": name, "state": "up" if on else "down", "machine_pid": os.getppid() if on else None, "daemon_pid": os.getppid() if on else None,
                      "accel": "builtin" if on else None, "socket": up + "/s" if on else None}))
elif a[:1] == ["doctor"]:
    print(json.dumps({"accel": "builtin", "mode": "portable", "why": "so", "qemu": None, "problems": []}))
elif a[:1] == ["quarantine"]:
    shutil.copy(a[1], flag("--out"))
    print(json.dumps({"result": "clean", "reason": None, "kind": "pdf", "pages": 1, "shown": 1, "lost": 0, "out": [flag("--out")], "found": [{"what": "x", "count": 1}], "entries": None,
                      "warm": True, "machine_pid": 1, "first_frame_ms": 1}))
elif a[:1] == ["snaps"]:
    print("[]")
elif a[:2] == ["drop", "--status"]:
    print(json.dumps({"state": "off", "machine_pid": None}))
""",
}
WINDOWS = {
    # word: (parts of g17w_attack.exe, what the failing check says).  "model:WORD" breaks what is behind the bridge.
    "win:holdoutput": ("consoles", "ondol up"),
    "win:orphan": ("pipes", "실행기가 죽으면"),
    "win:openpipe": ("pipes", "DACL에는"),
    "win:anyserver": ("pipes", "가짜 서버에는|가로챈 이름으로는"),
    "win:quarantinenet": ("drop", "그 기계에는 네트워크도"),
    "win:quarantinemount": ("drop", "그 기계에는 네트워크도"),
    "win:tellpath": ("drop", "그 기계에는 네트워크도"),
    "win:writablebase": ("drop", "그 기계에는 네트워크도"),
    "win:noburn": ("drop", "끝나지 않는 PDF"),
    "win:leavepart": ("drop", "막은 것은 아무것도"),
    "win:blankwindow": ("drop", "첫 쪽이 보인다"),
    "win:samepage": ("drop", "쪽을 넘기고"),
    "win:savesoriginal": ("drop", "안전한 사본이"),
    "win:overwrite": ("drop", "두 번째는 다른 이름으로"),
    "win:box": ("drop", "이상한 것을 놓아도|첫 쪽이 보인다"),
    "win:crashonodd": ("drop", "이상한 것을 놓아도"),
    "win:blocks": ("drop", "그동안 창은 늘"),
    "win:pathtype": ("installs", "Path 끝에"),
    "win:semicolon": ("installs", "Path가 원래의"),
    "win:leavefolder": ("installs", "만든 폴더도"),
    "model:followlinks": ("shared", "정션, 링크|바깥"),      # without the names of Windows
}


def stop(p):
    p.terminate()
    try:
        p.wait(30)
    except subprocess.TimeoutExpired:
        p.kill()


def end_wine():
    """wine leaves programs behind, and they hold the output.  The prefix is for this alone."""
    mine = b"WINEPREFIX=" + os.environb[b"WINEPREFIX"] + b"\0"
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open("/proc/%s/environ" % pid, "rb") as f:
                ours = int(pid) not in (os.getpid(), os.getppid()) and mine in f.read()
            if ours:
                os.kill(int(pid), signal.SIGKILL)
        except OSError:
            pass


def watch(command, env, fails, phrase, after=lambda: None):
    """Runs a verifier until the check that is meant has failed.  Returns (it has, all of its output)."""
    p = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, text=True, errors="replace")
    text, good = [], False
    for line in p.stdout:
        text.append(line)
        m = re.match(fails, line)
        if m and re.search(phrase, m[1]):
            good = True             # one failed check is enough for the verdict: no need to see the rest
            stop(p)
            after()
            break
    text += p.stdout.readlines()
    p.wait()
    return good, "".join(text)


def windows(name, work):
    kind, word = name.split(":")
    parts, phrase = WINDOWS[name]
    env = {**os.environ, "PARTS": parts, "ONDOL_MODEL_BROKEN": "winnames" if kind == "win" else word}
    subprocess.run([HERE + "/tests/v5/model/mkdist", "--linux", "--out", work], env=env, check=True, stdout=subprocess.DEVNULL)
    good, text = watch(["bash", HERE + "/tests/v5/wine.sh", work + "/ondol-linux", word if kind == "win" else ""], env, r"  실패  (.*)", phrase, end_wine)
    end_wine()
    return good, text, r"^  실패  (.*)", phrase


def bundle():
    """dist/ondol-linux of Ondol itself."""
    top = os.environ.get("ONDOL_BUNDLE") or HERE + "/target/sabotage/dist/ondol-linux"
    if not os.path.exists(top):
        subprocess.run([HERE + "/mkdist", "--linux", "--out", os.path.dirname(top)], check=True, stdout=subprocess.DEVNULL)
    return top


def engine(name, work):
    path, old, new, part, phrase = ENGINES[name]
    copy = work + "/copy"
    os.makedirs(copy)
    for n in ("Cargo.toml", "Cargo.lock", ".cargo", "rust-toolchain.toml", *re.findall(r'"([^"]+)"', re.search(r"(?s)members = \[(.*?)\]", open(HERE + "/Cargo.toml").read())[1]), "vendor", "refs", "targets_v5"):
        if os.path.isdir(os.path.join(HERE, n)):
            shutil.copytree(os.path.join(HERE, n), os.path.join(copy, n), dirs_exist_ok=True, symlinks=True)
        elif os.path.exists(os.path.join(HERE, n)):
            shutil.copy(os.path.join(HERE, n), os.path.join(copy, n))
    if name == "engine:before":
        shutil.rmtree(copy + "/host/engine")
        subprocess.run("git -C '%s' archive %s host/engine | tar x -C '%s'" % (HERE, path, copy), shell=True, check=True)
    else:
        with open(copy + "/host/" + path) as f:
            text = f.read()
        assert old in text, (name, old)
        with open(copy + "/host/" + path, "w") as f:
            f.write(text.replace(old, new, 1))
    # Without the slow part of a build: it is the same program.
    env = {**os.environ, "CARGO_PROFILE_RELEASE_LTO": "off", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "16", "CARGO_TARGET_DIR": work + "/target"}
    r = subprocess.run(["cargo", "build", "--release", "--offline", "-q", "-p", "ondol", "--target", "x86_64-unknown-linux-musl"], cwd=copy, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    assert not r.returncode, r.stdout[-2000:]
    with open(work + "/mkdist", "w") as f:
        f.write("#!/bin/sh\nmkdir -p '%s/dist' && cp -r '%s' '%s/dist/ondol-linux' && cp '%s/target/x86_64-unknown-linux-musl/release/ondol' '%s/dist/ondol-linux/ondol'\n" % (work, bundle(), work, work, work))
    os.chmod(work + "/mkdist", 0o755)
    fails = r" *FAIL  (.*)"
    good, text = watch([sys.executable, "-u", HERE + "/verify_os_v5.py", "--workdir", work + "/out", "--only", part, "--mkdist", work + "/mkdist", "--dist", work + "/dist"], os.environ, fails, phrase)
    return good, text, fails, phrase


def dummy(name, work):
    os.makedirs(work + "/dist/ondol-linux")
    with open(work + "/mkdist", "w") as f:
        f.write("#!/bin/sh\nexit 0\n")
    for d in ("ondol-linux", "ondol-win64"):
        for n in ("kernel/ondol.elf", "data/base.img"):
            os.makedirs(os.path.dirname(os.path.join(work, "dist", d, n)), exist_ok=True)
            open(os.path.join(work, "dist", d, n), "w").close()
    with open(work + "/dist/ondol-linux/ondol", "w") as f:
        f.write(DUMMIES[name])
    for p in (work + "/mkdist", work + "/dist/ondol-linux/ondol"):
        os.chmod(p, 0o755)
    p = subprocess.run([sys.executable, "-u", HERE + "/verify_os_v5.py", "--workdir", work + "/out", "--mkdist", work + "/mkdist", "--dist", work + "/dist", "--timeout-scale", "0.1"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    good = p.returncode == 1 and p.stdout.endswith("\nFAIL\n") and "G16 FAIL  G17-L FAIL" in p.stdout and "verifier error" not in p.stdout
    # Every part must have noticed.
    for part, text in re.findall(r"(?ms)^ (\w+)$(.*?)(?=^ \w+$|\Z)", p.stdout):
        if not re.search(r"(?m)^  FAIL  ", text):
            print("%-19s the part `%s` has noticed nothing" % (name, part), flush=True)
            good = False
    return good, p.stdout, r"^ *FAIL  (.*)", "."


def run(name, logs):
    with tempfile.TemporaryDirectory(prefix="ondol-sab-") as work:
        os.chmod(work, 0o755)
        if name in WINDOWS:
            good, text, fails, phrase = windows(name, work)
        elif name in DUMMIES:
            good, text, fails, phrase = dummy(name, work)
        elif name in ENGINES:
            good, text, fails, phrase = engine(name, work)
        else:
            home, word = HERE, ""
            if name in MODEL:
                part, phrase = MODEL[name]
                word = name.partition("@")[0]
            else:
                path, old, new, part, phrase = MUTANTS[name]
                home = work + "/copy"
                shutil.copytree(HERE, home, ignore=shutil.ignore_patterns("verify-out", "target", ".git", "__pycache__", "dist"))
                with open(os.path.join(home, path)) as f:
                    text = f.read()
                assert old in text, (name, old)
                os.chmod(os.path.join(home, path), 0o644)
                with open(os.path.join(home, path), "w") as f:
                    f.write(text.replace(old, new, 1))
                if name not in ("unlocked", "sample"):
                    lock = home + "/LOCKFILE_V5.sha256"
                    if os.path.exists(lock):
                        os.chmod(lock, 0o644)
                    subprocess.run(["sh", home + "/tests/v5/devlock.sh"], check=True)
            with open(work + "/mkdist", "w") as f:
                f.write("#!/bin/sh\nexec %s/tests/v5/model/mkdist %s \"$@\"\n" % (home, "" if part == "dist" else "--linux"))
            os.chmod(work + "/mkdist", 0o755)
            fails = r" *FAIL  (.*)"
            good, text = watch([sys.executable, "-u", home + "/verify_os_v5.py", "--workdir", work + "/out", "--only", part, "--mkdist", work + "/mkdist", "--dist", work + "/dist",
                                "--timeout-scale", HANGS.get(name.partition("@")[0], SCALE)], {**os.environ, "ONDOL_MODEL_BROKEN": word}, fails, phrase)
        if logs:
            with open(os.path.join(logs, re.sub("[:@]", "-", name) + ".log"), "w") as f:
                f.write(text)
    failures = re.findall(fails, text, re.M)        # the one it is about first, then what else failed
    return name, good, sorted(failures, key=lambda f: not re.search(phrase, f))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-j", type=int, default=2)
    p.add_argument("--logs")
    p.add_argument("--windows", action="store_true")
    p.add_argument("names", nargs="*")
    args = p.parse_args()
    names = args.names or [*WINDOWS] if args.windows else args.names or [*MODEL, *MUTANTS, *ENGINES, *DUMMIES]
    if any(n in WINDOWS for n in names):
        args.j = 1
    if args.logs:
        os.makedirs(args.logs, exist_ok=True)
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(args.j) as pool:
        jobs = {pool.submit(run, n, args.logs): n for n in names}
        for job in concurrent.futures.as_completed(jobs):
            try:
                name, good, failures = job.result()
            except Exception as e:
                name, good, failures = jobs[job], False, [repr(e)]
            bad += not good
            print("%-19s %s  %s" % (name, "caught" if good else "MISSED", "; ".join(f[:110] for f in failures[:4])), flush=True)
    print("all caught" if not bad else "%d missed" % bad)
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())

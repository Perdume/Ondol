#!/usr/bin/env python3
"""verify_commercial.py must not take the word of a verifier, or of a log, that is not a pass.

    python3 tests/v5/judge.py

It is given verifiers that are only a line of shell: good ones, and ones that end well but say something else, end badly but
say PASS, change a locked file, pass once and not twice, or pass here and not in a clone.
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GATES = {"verify_os.py": "G1 G2 G3 G4 G5", "verify_os_v2.py": "G6 G7 G8 G9", "verify_os_v3.py": "G10 G11 G12", "verify_os_v4.py": "G13 G14 G15", "verify_os_v5.py": "G16 G17-L"}
SPEED = "  ok    1 thread(s) on 4 processors in parallel, 512 bytes at a time: %s times one CPU (at least 1.5)"
FINE = "LINUX_STAGE_PASS (G1~G17-L, 2/2)"
# name: (the verifier that is another one, what it does instead, what the log must say)
CASES = {
    "fine": (None, "", None),
    "status": ("verify_os_v3.py", "{good}\nsys.exit(1)", "exit status 1"),
    "silent": ("verify_os_v3.py", "sys.exit(0)", "the last line is ''"),
    "partial": ("verify_os_v5.py", "print('G16 PASS  G17-L PASS  G17-W PENDING_WINDOWS_RUNNER'); print('PARTIAL RUN OK (not a verdict)'); sys.exit(3)", "exit status 3"),
    "softpartial": ("verify_os_v5.py", "print('G16 PASS  G17-L PASS  G17-W PENDING_WINDOWS_RUNNER'); print('PARTIAL RUN OK (not a verdict)')", "the last line is"),
    "missinggate": ("verify_os_v4.py", "print('G13 PASS  G15 PASS'); print('PASS')", "G14 did not pass"),
    "failedgate": ("verify_os_v4.py", "print('G13 PASS  G14 FAIL  G15 PASS'); print('PASS')", "G14 did not pass"),
    "failedline": ("verify_os_v3.py", "print('  FAIL  something'); {good}", "a line says FAIL"),
    "slow": ("verify_os_v2.py", "print('G6 PASS  G7 PASS  G8 PASS  G9 PASS'); print(%r); print('PASS')" % (SPEED % "1.49"), "G6 scaling [1.49]"),
    "nospeed": ("verify_os_v2.py", "print('G6 PASS  G7 PASS  G8 PASS  G9 PASS'); print('PASS')", "G6 scaling is not in the log"),
    "windows": ("verify_os_v5.py", "print('G16 PASS  G17-L PASS  G17-W PASS'); print('PASS')", "it does not say that G17-W is pending"),
    "touches": ("verify_os.py", "{good}\nopen('locked_v3', 'a').write('x')", "has changed a locked file"),
    "once": ("verify_os.py", "import os\n{good}\np = {top!r} + '/second'\nif os.path.exists(p): print('FAIL'); sys.exit(1)\nopen(p, 'w')", "FAIL (1/2)"),
    "leftover": ("verify_os.py", "import os\nif not os.path.exists('built'): print('FAIL'); sys.exit(1)\n{good}", "FAIL (0/2)"),
    "badlock": (None, "", "is not what LOCKFILE_V3.sha256 says"),
    "nolock": (None, "", "LOCKFILE_V5.sha256: No such file"),
}


def good(name):
    out = "print(%r)\n" % "  ".join(g + " PASS" for g in GATES[name].split())
    if name == "verify_os_v2.py":
        out += "print(%r)\n" % (SPEED % "2.71")
    if name == "verify_os_v5.py":
        out = "print('table G16 boot: 100 ms')\nprint('G16 PASS  G17-L PASS  G17-W PENDING_WINDOWS_RUNNER  in 1 s')\n"
    return out + "print('PASS')"


def run(case, args=()):
    other, text, said = CASES[case]
    with tempfile.TemporaryDirectory(prefix="ondol-judge-") as top:
        repo = top + "/repo"
        os.mkdir(repo)
        shutil.copy(HERE + "/verify_commercial.py", repo)
        for name in GATES:
            with open(os.path.join(repo, name), "w") as f:
                body = text.replace("{good}", good(name)).replace("{top!r}", repr(top)) if name == other else good(name)
                f.write("import sys\n" + body + "\n")
        for i, lock in enumerate(("LOCKFILE.sha256", "LOCKFILE_V2.sha256", "LOCKFILE_V3.sha256", "LOCKFILE_V4.sha256", "LOCKFILE_V5.sha256")):
            with open("%s/locked_v%d" % (repo, i + 1), "w") as f:
                f.write("v%d\n" % (i + 1))
            subprocess.run("sha256sum locked_v%d > %s" % (i + 1, lock), shell=True, cwd=repo, check=True)
        if case == "badlock":
            with open(repo + "/locked_v3", "a") as f:
                f.write(" ")
        if case == "nolock":
            os.unlink(repo + "/LOCKFILE_V5.sha256")
        git = ["git", "-C", repo, "-c", "user.name=a", "-c", "user.email=a@b"]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-qm", "x"], check=True)
        open(repo + "/built", "w").close()          # nothing that is not committed can help
        r = subprocess.run([sys.executable, repo + "/verify_commercial.py", *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        with open(repo + "/verification_report_commercial_rev3_1.log") as f:
            same = f.read() == r.stdout
    last = r.stdout.rstrip().split("\n")[-1]
    if args:
        return r.returncode == 3 and "LINUX_STAGE_PASS" not in r.stdout, last
    if said is None:
        return r.returncode == 0 and last == FINE and same and "table" not in last and "G16 boot: 100 ms" in r.stdout and "COMMERCIAL_PASS" not in r.stdout, last
    return r.returncode == 1 and last.startswith("FAIL") and "LINUX_STAGE_PASS" not in r.stdout and said in r.stdout, last


wrong = 0
for case, args in [(c, ()) for c in CASES] + [("fine", ("--runs", "1")), ("fine", ("--only", "v1,v2"))]:
    ok, last = run(case, args)
    wrong += not ok
    print("%-5s %-12s %s" % ("ok" if ok else "WRONG", case, " ".join(args) or last))
sys.exit(bool(wrong))

#!/usr/bin/env python3
"""make-tcc.sh의 마지막 단계: libtcc1.a와 build.json, MANIFEST.sha256을 만들고 stage2 == stage3를 확인한다."""
import hashlib, json, os, sys, tempfile

from hostroot import HERE, TCC, HostRoot

SOURCES = ["tcc.c", "libtcc.c", "tccpp.c", "tccgen.c", "tccdbg.c", "tccelf.c", "tccasm.c", "tccrun.c",
           "x86_64-gen.c", "x86_64-link.c", "i386-asm.c"]                                # Makefile의 x86_64_FILES
LIBTCC1 = ["libtcc1.c", "stdatomic.c", "atomic.S", "builtin.c", "alloca.S", "alloca-bt.S", "tcov.c", "va_list.c",
           "dsohandle.c"]                                                               # lib/Makefile의 OBJ-x86_64
GUEST = {"stage1_tcc": "/bin/tcc", "src": "/usr/src/tcc", "sysroot": "/usr"}


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def files():
    found = []
    for d, _, names in os.walk(TCC):
        found += [os.path.relpath(os.path.join(d, n), TCC) for n in names]
    return sorted(f for f in found if f not in ("MANIFEST.sha256", "build.json"))


def write_build(commit, stage2_sha):
    guest = {}
    for f in files():
        top, _, rest = f.partition("/")
        guest[GUEST[top] + ("/" + rest if rest else "")] = f
    stage = ["{CC}", "-static", "-o", "{OUT}", "-I.", "-DONE_SOURCE=0", *SOURCES]
    compile_lib = [["{CC}", "-c", "lib/" + s, "-o", "/tmp/" + s.rsplit(".", 1)[0] + ".o", "-I."] for s in LIBTCC1]
    archive = ["{CC}", "-ar", "rcs", "{OUT}", *(c[4] for c in compile_lib)]
    build = {
        "version": "0.9.28rc", "commit": commit, "cwd": "/usr/src/tcc", "env": {"PATH": "/bin"},
        "stage2": stage, "stage3": stage, "libtcc1": [*compile_lib, archive],
        "host_stage2_sha256": stage2_sha, "guest_files": guest,
    }
    with open(TCC + "/build.json", "w") as f:
        json.dump(build, f, indent=1, ensure_ascii=False)
        f.write("\n")
    return build


def main():
    commit = sys.argv[1]
    os.chmod(TCC + "/stage1_tcc", 0o755)
    lib = TCC + "/sysroot/lib/tcc/libtcc1.a"
    with tempfile.TemporaryDirectory() as t:
        build = write_build(commit, None)
        root = HostRoot(t)
        for argv in build["libtcc1"]:
            root.run([a.replace("{CC}", "/bin/tcc").replace("{OUT}", "/usr/lib/tcc/libtcc1.a") for a in argv],
                     cwd=build["cwd"], check=True)
        open(lib, "wb").write(open(t + "/usr/lib/tcc/libtcc1.a", "rb").read())
    with tempfile.TemporaryDirectory() as t:
        write_build(commit, None)
        root = HostRoot(t)
        root.stage("stage2", "/bin/tcc", "/tmp/tcc_stage2", check=True)
        root.stage("stage3", "/tmp/tcc_stage2", "/tmp/tcc_stage3", check=True)
        two, three = sha(t + "/tmp/tcc_stage2"), sha(t + "/tmp/tcc_stage3")
    if two != three:
        sys.exit(f"stage2 {two}\nstage3 {three}\n다름")
    write_build(commit, two)
    with open(TCC + "/MANIFEST.sha256", "w") as f:
        for name in sorted(files() + ["build.json"]):
            f.write(f"{sha(os.path.join(TCC, name))}  {name}\n")
    print("stage1", sha(TCC + "/stage1_tcc"))
    print("stage2 = stage3", two)


main()

#!/usr/bin/env python3
"""G9 검증기의 무작위 C 프로젝트를 많이, 여럿을 한꺼번에 게스트 안에서 빌드하고 돌린다.

    python3 tests/tcc/projects.py [--count 40] [--seed 1] [--at-once 3] [--programs 6] [--rounds 1]

프로젝트마다 stage3 컴파일러 넷이 네 파일을 함께 컴파일하고 하나가 링크한 다음, 만든 프로그램 여러 개가
함께 돈다. 답은 verify_os_v2.py의 파이썬 모형과 같아야 한다. 게이트는 프로젝트 하나를 한 번만 보므로,
가끔만 나타나는 레이스(페이지 캐시, 파이프, 문맥 전환 때의 부동소수 레지스터)는 이쪽이 잘 잡는다.
기계는 검증기의 것과 같다: -smp 4, 512 MiB. 끝나면 이미지의 모든 파일이 그대로인지도 본다."""
import argparse
import os
import random
import re
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
sys.dont_write_bytecode = True
import verify_os_v2 as v2  # noqa: E402

ONE_SH = """\
# one.sh DIR X N [X N...]: build the project in a new copy of DIR, run the program with every pair at once
d=/tmp/${1##*/}; mkdir $d && cp $1/* $d/ && cd $d || exit; shift
p=
for f in a b c d; do /tmp/tcc_stage3 -c $f.c -o $f.o & p="$p $!"; done
for x in $p; do wait $x || echo "compiler: exit status $?"; done
/tmp/tcc_stage3 -static -o program a.o b.o c.o d.o || echo "linker: exit status $?"
i=0
while [ $# -gt 0 ]; do
  { mkdir run.$i; cd run.$i; ../program $1 $2 > ../out.$i; echo "status $?" >> ../out.$i; cd ..; rmdir run.$i; } &
  i=$((i+1)); shift 2
done
wait
j=0
while [ $j -lt $i ]; do cat out.$j; j=$((j+1)); done
cd /; rm -r $d
"""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--count", type=int, default=40, help="프로젝트 수")
    ap.add_argument("--seed", type=int, default=random.randrange(10**6), help="첫 프로젝트의 시드")
    ap.add_argument("--at-once", type=int, default=3, help="함께 빌드하는 프로젝트 수")
    ap.add_argument("--programs", type=int, default=6, help="프로젝트마다 함께 도는 프로그램 수")
    ap.add_argument("--rounds", type=int, default=1, help="같은 프로젝트들을 되풀이하는 횟수")
    ap.add_argument("--timeout", type=float, default=600, help="한 묶음의 시간 제한(초)")
    ap.add_argument("--mkimage", default=os.path.join(HERE, "..", "..", "mkimage"))
    ap.add_argument("--work", help="이미지와 기록을 둘 폴더(기본: 새 임시 폴더)")
    a = ap.parse_args()
    work = os.path.abspath(a.work or tempfile.mkdtemp(prefix="ondol-projects-"))
    os.makedirs(work, exist_ok=True)
    print("seed %d, %s" % (a.seed, work), flush=True)

    os_ = v2.Verifier("projects-%d" % a.seed, os.path.abspath(a.mkimage), work, 1.0)
    del os_.blobs["/verify/sums"]
    os_.blobs["/verify/one.sh"] = ONE_SH.encode()
    projects = []
    for seed in range(a.seed, a.seed + a.count):
        rng = random.Random("projects-%d" % seed)
        project, salt = v2.Project(random.Random(seed)), rng.randrange(1 << 31)
        cases = [(rng.randrange(1 << 32), rng.randrange(300, 900)) for _ in range(a.programs)]
        for name, text in project.files.items():
            os_.blobs["/projects/%d/%s" % (seed, name)] = text.encode()
        os_.blobs["/projects/%d/salt.h" % seed] = b"#define SALT %du\n" % salt
        projects.append((seed, cases, "".join("%sstatus %d\n" % project.expected(salt, x, n) for x, n in cases)))
    groups = [projects[i:i + a.at_once] for i in range(0, len(projects), a.at_once)]
    for i, group in enumerate(groups):
        os_.blobs["/verify/group.%d" % i] = "".join(
            ["sh /verify/one.sh /projects/%d %s > /tmp/o.%d 2>&1 &\n" % (
                seed, " ".join("%d %d" % c for c in cases), seed) for seed, cases, _ in group] + ["wait\n"] +
            ["echo '= %d'; cat /tmp/o.%d; rm /tmp/o.%d\n" % (seed, seed, seed) for seed, _, _ in group]).encode()
    os_.blobs["/verify/sums"] = "".join(
        "%s  %s\n" % (v2.sha256(b), p) for p, b in sorted(os_.blobs.items())).encode()

    os_.build()
    os_.gate = "G9"
    os_.fresh_disk()
    os_.boot()
    vm, bad, started = os_.vm, 0, time.monotonic()
    out, status = vm.run("sh /verify/build.sh /bin/tcc /tmp/tcc_stage2 && sh /verify/build.sh /tmp/tcc_stage2 "
                         "/tmp/tcc_stage3; sha256sum /tmp/tcc_stage3", a.timeout)
    os_.same(out, "%s  /tmp/tcc_stage3\n" % os_.build_info["host_stage2_sha256"], "stage 3")
    for _ in range(a.rounds):
        for i, group in enumerate(groups):
            out, _ = vm.run("sh /verify/group.%d" % i, a.timeout)
            got = dict(re.findall(r"^= (\d+)\n(.*?)(?=^= |\Z)", out, re.M | re.S))
            for seed, _, want in group:
                if got.get(str(seed)) != want:
                    bad += 1
                    os_.same(got.get(str(seed), "(nothing)"), want, "project %d" % seed)
    print("  %s  %d projects x %d, %d wrong, %.1f s" % (
        "FAIL" if bad else "ok  ", a.count, a.rounds, bad, time.monotonic() - started), flush=True)
    os_.files_intact("at the end")
    os_.switch_off()
    failed = [f for fs in os_.failed.values() for f in fs]
    print("FAIL" if failed or bad else "PASS")
    return bool(failed or bad)


if __name__ == "__main__":
    sys.exit(main())

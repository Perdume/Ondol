#!/usr/bin/env python3
"""targets_v2/tcc/가 공식 소스와 서명된 musl 패키지 그대로이고, 적힌 명령으로 stage2 == stage3가 되는지 확인한다.
인자 없음. 인터넷도 필요 없다. 하나라도 어긋나면 AssertionError로 끝난다."""
import glob, hashlib, json, os, struct, tempfile

from apk import open_apk
from hostroot import HERE, TCC, HostRoot

COMMIT = "b7f9029d4683bb6081de7052bc5dbac2eb14c0bd"     # https://repo.or.cz/tinycc.git
KEY = HERE + "/../../targets/build/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub"


def read(path):
    with open(path, "rb") as f:
        return f.read()


def tree(top):
    return {os.path.relpath(os.path.join(d, n), top) for d, _, names in os.walk(top) for n in names}


def git_id(kind, data):
    return hashlib.sha1(b"%s %d\0" % (kind.encode(), len(data)) + data).hexdigest()


def git_object(kind, oid):
    data = read(f"{HERE}/tinycc-objects/{oid}")
    assert git_id(kind, data) == oid, "git 오브젝트가 상함: " + oid
    return data


def git_tree(oid):
    """{이름: (폴더인가, sha1)}"""
    data, out = git_object("tree", oid), {}
    while data:
        head, _, data = data.partition(b"\0")
        mode, name = head.split(b" ", 1)
        out[name.decode()] = (mode == b"40000", data[:20].hex())
        data = data[20:]
    return out


def check_static_elf(data, name):
    assert data[:5] == b"\x7fELF\x02" and struct.unpack_from("<H", data, 18)[0] == 62, name + ": x86-64 ELF가 아님"
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    kinds = {struct.unpack_from("<I", data, phoff + i * phentsize)[0] for i in range(phnum)}
    assert not kinds & {2, 3}, name + ": 정적이 아님(PT_DYNAMIC이나 PT_INTERP가 있음)"


# 소스: 커밋 번호 → 폴더 → 파일의 해시 사슬
root = git_tree(git_object("commit", COMMIT).split()[1].decode())
skipped = {n for n in root if n.startswith(".")} | {"tests", "win32", "examples"}
upstream = {n: oid for n, (is_dir, oid) in root.items() if not is_dir and n not in skipped}
for d in ("include", "lib"):
    upstream |= {f"{d}/{n}": oid for n, (is_dir, oid) in git_tree(root[d][1]).items()}
assert {n for n, (is_dir, _) in root.items() if is_dir} - skipped == {"include", "lib"}
assert tree(TCC + "/src") == set(upstream) | {"config.h"}, "소스 파일 목록이 다름"
for name, oid in upstream.items():
    assert git_id("blob", read(f"{TCC}/src/{name}")) == oid, "공식 소스와 다름: " + name
print(f"ok: tcc 소스 {len(upstream)}개가 커밋 {COMMIT[:8]} 그대로, 더한 것은 config.h 하나")

# musl: 서명된 패키지
info, files = open_apk(glob.glob(HERE + "/musl-dev-*.apk")[0], KEY)
want = {n[4:]: d for n, d in files.items()
        if n.startswith("usr/include/") or n in {"usr/lib/" + f for f in ("crt1.o", "crti.o", "crtn.o", "libc.a")}}
own = {"lib/tcc/include/" + n[8:]: read(f"{TCC}/src/{n}") for n in upstream if n.startswith("include/")}
assert tree(TCC + "/sysroot") == set(want) | set(own) | {"lib/tcc/libtcc1.a"}, "sysroot 파일 목록이 다름"
for name, data in (want | own).items():
    assert read(f"{TCC}/sysroot/{name}") == data, "패키지와 다름: " + name
print(f"ok: musl 파일 {len(want)}개가 {info['pkgname']} {info['pkgver']} 그대로(서명 확인), tcc 자체 include {len(own)}개")

# 목록과 정적 ELF
manifest = dict(reversed(l.split("  ", 1)) for l in read(TCC + "/MANIFEST.sha256").decode().splitlines())
assert set(manifest) == tree(TCC) - {"MANIFEST.sha256"}, "MANIFEST의 파일 목록이 다름"
for name, digest in manifest.items():
    assert hashlib.sha256(read(f"{TCC}/{name}")).hexdigest() == digest, "MANIFEST와 다름: " + name
check_static_elf(read(TCC + "/stage1_tcc"), "stage1_tcc")
print(f"ok: MANIFEST {len(manifest)}개, stage1_tcc는 정적 ELF")

# 부트스트랩: 게스트와 같은 경로, 같은 명령
build = json.loads(read(TCC + "/build.json"))
assert build["commit"] == COMMIT and build["stage2"] == build["stage3"]
assert set(build["guest_files"].values()) == set(manifest) - {"build.json"}
with tempfile.TemporaryDirectory() as t:
    host, cc, prev = HostRoot(t), "/bin/tcc", None
    for n in (2, 3, 4):
        out = f"/tmp/tcc_stage{n}"
        host.stage("stage3" if n > 2 else "stage2", cc, out, check=True)
        data = read(t + out)
        check_static_elf(data, out)
        assert hashlib.sha256(data).hexdigest() == build["host_stage2_sha256"], f"stage{n}의 해시가 다름"
        # 컴파일러마다 libtcc1.a도 다시 만들어 잠근 것과 견준다.
        for argv in build["libtcc1"]:
            host.run([a.replace("{CC}", out).replace("{OUT}", "/tmp/libtcc1.a") for a in argv], cwd=build["cwd"], check=True)
        assert read(t + "/tmp/libtcc1.a") == read(TCC + "/sysroot/lib/tcc/libtcc1.a"), f"stage{n}가 만든 libtcc1.a가 다름"
        cc = out
print("ok: stage2 = stage3 = stage4", build["host_stage2_sha256"])

#!/bin/bash
# targets_v2/tcc/ 전체를 처음부터 만든다.
#   make-tcc.sh TINYCC.git
# TINYCC.git은 공식 저장소를 받은 것: git clone https://repo.or.cz/tinycc.git
# 준비물: gcc, make, git, openssl, python3. musl은 옆의 musl-dev 패키지에서 꺼내므로 따로 깔지 않는다.
set -euo pipefail
commit=b7f9029d4683bb6081de7052bc5dbac2eb14c0bd
here=$(cd "$(dirname "$0")" && pwd)
repo=$(realpath "$1")
out=$here/../tcc
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rm -rf "$out"
mkdir -p "$out/src" "$out/sysroot/lib/tcc" "$work/tcc"

# 1. musl: 서명을 확인한 Alpine 패키지에서 그대로 꺼낸다.
python3 - "$here" "$work/musl" <<'PY'
import os, sys
here, dst = sys.argv[1:]
sys.path.insert(0, here)
from apk import open_apk
from glob import glob
info, files = open_apk(glob(here + "/musl-dev-*.apk")[0], here + "/../../targets/build/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub")
for name, data in files.items():
    if name.startswith("usr/"):
        p = os.path.join(dst, name[4:])
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(data)
print(info["pkgname"], info["pkgver"], "서명 확인")
PY
cp -r "$work/musl/include" "$out/sysroot/include"
cp "$work"/musl/lib/{crt1.o,crti.o,crtn.o,libc.a} "$out/sysroot/lib/"

# 2. tcc 소스: 커밋에 든 그대로. 컴파일러와 상관없는 시험, 윈도우용, 예제, 점으로 시작하는 것(.gitignore가 config.h를 숨김)만 뺀다.
git -C "$repo" archive "$commit" | tar x -C "$work/tcc"
(cd "$work/tcc" && tar c --exclude=./tests --exclude=./win32 --exclude=./examples --exclude="./.*" .) | tar x -C "$out/src"
cp -r "$work/tcc/include" "$out/sysroot/lib/tcc/include"
mkdir -p "$here/tinycc-objects"
for o in "commit $commit" "tree $commit^{tree}" "tree $commit:include" "tree $commit:lib"; do
    read -r type name <<<"$o"
    git -C "$repo" cat-file "$type" "$name" > "$here/tinycc-objects/$(git -C "$repo" rev-parse "$name")"
done

# 3. 공식 configure와 make로 stage1_tcc를 만든다. 생기는 것 가운데 소스 트리에 더하는 파일은 config.h 하나뿐이다.
export MUSL_SYSROOT=$work/musl
cd "$work/tcc"
./configure --cc="$here/musl-cc" --prefix=/usr --config-musl --enable-static --config-predefs=no \
    --triplet=x86_64-linux-musl --os-release=0 --extra-cflags=-O2 --extra-ldflags=-s \
    --sysincludepaths={B}/include:/usr/include --libpaths={B}:/usr/lib --crtprefix=/usr/lib
make tcc
cp tcc "$out/stage1_tcc"
cp config.h "$out/src/config.h"

# 4. libtcc1.a, build.json, MANIFEST.sha256은 게스트와 같은 경로에서 stage1_tcc를 돌려 마무리한다.
python3 "$here/finish-tcc.py" "$commit"

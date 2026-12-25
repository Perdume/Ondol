#!/bin/bash
# tlbtest와 shmtest를 정적 musl ELF로 빌드한다. 같은 도구(README.md)면 같은 바이트가 나온다.
# 쓰는 법: build-tests.sh [결과 폴더]   (기본은 targets_v2/)
set -euo pipefail
here=$(dirname "$(realpath "$0")")
out=$(realpath "${1:-$here/..}")
cd "$here/.."
for t in tlbtest shmtest; do
    [ -e "$t.c" ] || continue
    musl-gcc -std=gnu11 -O2 -Wall -Wextra -Werror -static -no-pie -fno-pie -fno-stack-protector \
        -fcf-protection=none -Wl,--build-id=none -Wl,-z,noexecstack -s -o "$out/$t" "$t.c" -pthread
    sha256sum "$out/$t"
done

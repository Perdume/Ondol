#!/bin/bash
# 쓰는 법: build-faulttest.sh <faulttest.c> <결과 파일>
set -euo pipefail
gcc -O2 -Wall -Wextra -Werror -std=gnu11 -ffreestanding -fno-stack-protector -fno-pie -fcf-protection=none \
    -fno-asynchronous-unwind-tables -nostdlib -static -no-pie -Wl,--build-id=none -Wl,-z,noexecstack -Wl,-z,separate-code \
    -s -o "$2" "$1"
sha256sum "$2"

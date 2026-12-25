#!/bin/bash
# Builds the attack programs as static musl executables.  The same tools (README.md) give the same bytes.
#     build.sh [output directory]      (targets_v4/bin by default)
set -euo pipefail
here=$(dirname "$(realpath "$0")")
mkdir -p "${1:-$here/../bin}"
out=$(realpath "${1:-$here/../bin}")
cd "$here/../guest"
for t in *.c; do
    musl-gcc -std=gnu11 -O2 -Wall -Wextra -Werror -static -no-pie -fno-pie -fno-stack-protector \
        -fcf-protection=none -Wl,--build-id=none -Wl,-z,noexecstack -s -o "$out/${t%.c}" "$t" -pthread
done

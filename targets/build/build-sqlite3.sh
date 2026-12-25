#!/bin/bash
# 공식 sqlite.org autoconf 묶음을 고치지 않고 musl로 정적 링크한다.
# 준비물: Ubuntu 24.04의 gcc, make, musl-tools, musl-dev (apt)
# 쓰는 법: build-sqlite3.sh <sqlite-autoconf-3550000.tar.gz> <결과 파일>
set -euo pipefail
tarball=$(realpath "$1"); out=$(realpath -m "$2")
want=21ba795069fe2197759d1622c281c299e1953c6640c327bc5604e2b0a8367a27   # sqlite.org/download.html의 SHA3-256
got=$(openssl dgst -sha3-256 -r "$tarball" | cut -d' ' -f1)
[ "$got" = "$want" ] || { echo "SHA3-256이 다름: $got" >&2; exit 1; }
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
tar xzf "$tarball" -C "$work"; cd "$work"/sqlite-autoconf-3550000
CC=musl-gcc CFLAGS="-O2 -fno-pie -ffile-prefix-map=$work=/build" LDFLAGS="-no-pie" \
  ./configure --disable-shared --disable-readline --disable-load-extension --static-cli-shell > configure.log 2>&1 \
  || { cat configure.log >&2; exit 1; }
make sqlite3 > make.log 2>&1 || { tail -40 make.log >&2; exit 1; }
[ -n "${KEEP_LOG:-}" ] && cat configure.log make.log > "$KEEP_LOG"
strip -s -o "$out" sqlite3
chmod 755 "$out"
sha256sum "$out"

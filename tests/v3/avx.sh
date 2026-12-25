#!/bin/bash
# avx.sh: runs avx.c on this machine and on Ondol and shows the lines that differ
cd "$(dirname "$0")/../.." || exit 1
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
musl-gcc -mavx -static -O1 -Wall -Werror -o "$tmp/avx" tests/v3/avx.c || exit 1
"$tmp/avx" > "$tmp/host" || exit 1
timeout 170 python3 tests/v3/play.py --timeout 100 "+$tmp/avx" "chmod 755 /tmp/avx; /tmp/avx; echo end \$?" > "$tmp/guest" 2>&1
while read -r line; do grep -qxF -- "$line" <(tr -d '\r' < "$tmp/guest") || { echo "missing: $line"; bad=1; }; done < "$tmp/host"
[ -z "$bad" ] && echo "avx: $(wc -l < "$tmp/host") lines, all the same" || { tail -12 "$tmp/guest"; exit 1; }

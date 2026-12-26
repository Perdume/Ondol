#!/bin/bash
# mounts.sh: runs mounts.c on this Linux and on Ondol and shows the lines that differ. Needs root here.
cd "$(dirname "$0")/../.." || exit 1
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
musl-gcc -static -O1 -Wall -Werror -o "$tmp/mounts" tests/v3/mounts.c || exit 1
"$tmp/mounts" "$tmp" > "$tmp/host" || exit 1
timeout 170 python3 tests/v3/play.py --timeout 100 "+$tmp/mounts" \
	"mkdir /data/m; chmod 755 /tmp/mounts; /tmp/mounts /data/m 2>&1; rm -rf /data/m; echo end \$?" > "$tmp/guest" 2>&1
grep -a '^[0-9][0-9][0-9] ' "$tmp/guest" | tr -d '\r' > "$tmp/lines"
# Only the place of the directory may differ.
sed -i "s|$tmp|/data/m|" "$tmp/host"
if diff "$tmp/host" "$tmp/lines"; then
	echo "mounts: $(wc -l < "$tmp/host") lines, all the same"
else
	tail -5 "$tmp/guest"
	exit 1
fi

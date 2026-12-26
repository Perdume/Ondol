#!/bin/bash
# overlay.sh [SEED...]: runs overlay.c on this Linux and on Ondol, on a tmpfs and on the disk, and shows the lines
# that differ. Needs root here.
cd "$(dirname "$0")/../.." || exit 1
[ $# = 0 ] && set -- $(seq 1 40)
tmp=$(mktemp -d); trap 'umount "$tmp/t"; rm -rf "$tmp"' EXIT
musl-gcc -static -O1 -Wall -Werror -o "$tmp/overlay" tests/v4/overlay.c || exit 1
mkdir "$tmp/t"; mount -t tmpfs none "$tmp/t" || exit 1
for seed; do
	mkdir "$tmp/t/$seed"
	echo "seed $seed"
	"$tmp/overlay" "$tmp/t/$seed" "$seed" 400
done > "$tmp/host"
for at in /tmp/t /data/t; do
	[ $at = /tmp/t ] && ready="mkdir -p $at; mount -t tmpfs none $at" || ready="mkdir -p $at"
	timeout 280 python3 tests/v4/play.py --timeout 250 "+$tmp/overlay" \
		"chmod 755 /tmp/overlay; $ready; for s in $*; do mkdir $at/\$s; echo seed \$s; /tmp/overlay $at/\$s \$s 400; done > /data/out 2>&1; gzip -c /data/out | base64; echo end" \
		> "$tmp/guest" 2>&1
	tr -d '\r' < "$tmp/guest" | grep -aE '^[A-Za-z0-9+/=]+$' | sed '/^end$/,$d' | base64 -d 2> /dev/null | gzip -d > "$tmp/lines" 2> /dev/null
	if diff "$tmp/host" "$tmp/lines" > "$tmp/diff"; then
		echo "overlay in $at: $(wc -l < "$tmp/host") lines, all the same"
	else
		head -${LINES_SHOWN:-20} "$tmp/diff"; tail -5 "$tmp/guest"
		bad=1
	fi
done
exit ${bad:-0}

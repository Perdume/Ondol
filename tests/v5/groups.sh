#!/bin/bash
# groups.sh: runs groups.c on the reference Linux and on Ondol, and shows the lines that differ.
cd "$(dirname "$0")/../.." || exit 1
tmp=$(mktemp -d); trap 'rm -r "$tmp"' EXIT
musl-gcc -static -O1 -Wall -Wno-unused-result -Werror -o "$tmp/groups" tests/v5/groups.c || exit 1
for os in --linux ""; do
	# There, only with this option does a namespace keep those in it from raising their own limits.
	[ $os ] && options="-o nsdelegate" || options=
	timeout 280 python3 tests/v4/play.py $os --timeout 250 "+$tmp/groups" "chmod 755 /tmp/groups; mkdir -p /sys/fs/cgroup; mount -t cgroup2 $options cgroup2 /sys/fs/cgroup; echo begin; /tmp/groups 2>&1; echo end" 2>&1 \
		| tr -d '\r' | tee "$tmp/all$os" | sed '1,/^begin$/d; /^end$/,$d' > "$tmp/lines$os" &
done
wait
if [ -s "$tmp/lines" ] && diff "$tmp/lines--linux" "$tmp/lines"; then
	echo "groups: $(wc -l < "$tmp/lines") lines, all the same"
else
	tail -n 5 "$tmp/all--linux" "$tmp/all"
	[ -n "$KEEP" ] && cp "$tmp"/lines* "$KEEP"
	exit 1
fi

#!/bin/bash
# linux.sh SCRIPT...: runs scripts from tests/v4/guest on the reference Linux and on Ondol, and shows the lines
# that differ. The output of a script must not depend on the machine. Whether the shell says that a job was killed
# depends on when it looks, so that does not count.
cd "$(dirname "$0")/../.." || exit 1
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
for s; do
	for os in --linux ""; do
		timeout 280 python3 tests/v4/play.py $os --timeout 250 "+tests/v4/guest/$s.sh" "sh /tmp/$s.sh > /tmp/lines 2>&1; cat /tmp/lines" \
			| tr -d '\r' | sed '0,/^\$ sh /d; /^\[[0-9]*, [0-9.]* s\]$/,$d; /^\(Terminated\|Killed\)$/d' > "$tmp/$s$os" &
	done
	wait
	if [ -s "$tmp/$s" ] && diff "$tmp/$s--linux" "$tmp/$s" > "$tmp/diff"; then
		echo "$s: $(wc -l < "$tmp/$s") lines, all the same"
	else
		echo "$s:"; head -${LINES_SHOWN:-60} "$tmp/diff"; bad=1
	fi
	[ -n "$KEEP" ] && cp "$tmp/$s" "$tmp/$s--linux" "$KEEP"
done
exit ${bad:-0}

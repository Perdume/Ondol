# timeout 300
# Filling the disk: everything says so, nothing breaks, and the space comes back.
mkdir keep; seq 5000 > keep/a; md5sum keep/a; sqlite3 k.db 'CREATE TABLE t(a INTEGER PRIMARY KEY, b); INSERT INTO t SELECT value, hex(value) FROM generate_series(1, 2000)'
free() { df -k . | awk 'NR == 2 { print $4 }'; }; before=$(free)
i=0; while dd if=/dev/zero of=big$i bs=1M count=32 2>/dev/null; do i=$((i+1)); [ $i -gt 40 ] && break; done; echo "full $((i > 2))"
while dd if=/dev/zero of=mid$i bs=4k count=64 2>/dev/null; do i=$((i+1)); [ $i -gt 400 ] && break; done
(cat keep/a keep/a keep/a keep/a > more) 2>&1 | grep -o 'No space left on device' | head -1; dd if=/dev/zero of=last bs=4k count=64 2>&1 | grep -o 'No space left on device'
[ $(free) -lt 1024 ] && echo "nothing free"; md5sum keep/a; cat keep/a | wc -l
sqlite3 k.db 'INSERT INTO t SELECT value, randomblob(3000) FROM generate_series(3000, 5000)' 2>&1 | grep -c 'full'; sqlite3 k.db 'PRAGMA integrity_check; SELECT count(*), max(a) FROM t'
rm -f big* mid* more last; sync; after=$(free); [ $((before - after)) -lt 2048 ] && echo "space is back"
sqlite3 k.db 'INSERT INTO t SELECT value, randomblob(3000) FROM generate_series(3000, 5000); PRAGMA integrity_check; SELECT count(*), max(a) FROM t'
dd if=/dev/zero of=again bs=1M count=32 2>/dev/null && ls -l again | awk '{ print $5 }'; md5sum keep/a

# timeout 240
fill='WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM s WHERE i < 3000) INSERT INTO t SELECT i, hex(zeroblob(i % 90)) FROM s;'
for m in delete truncate persist memory off wal; do
  sqlite3 $m.db "PRAGMA journal_mode=$m; CREATE TABLE t(a INTEGER PRIMARY KEY, b TEXT); $fill" "UPDATE t SET b = b || 'x' WHERE a % 7 = 0" 'DELETE FROM t WHERE a % 5 = 0' 'SELECT count(*), sum(length(b)) FROM t; PRAGMA integrity_check;'
  ls $m.db*
  sqlite3 $m.db 'PRAGMA journal_mode; SELECT count(*), sum(length(b)) FROM t; PRAGMA integrity_check'
done
sqlite3 wal.db "BEGIN; $fill" 2>&1; sqlite3 wal.db 'PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=delete;'; ls wal.db*
for p in 512 1024 8192 65536; do sqlite3 p$p.db "PRAGMA page_size=$p; CREATE TABLE t(a INTEGER PRIMARY KEY, b TEXT); $fill" 'PRAGMA page_size; PRAGMA integrity_check; SELECT count(*) FROM t'; done
sqlite3 mm.db 'PRAGMA mmap_size=1000000000;' "CREATE TABLE t(a INTEGER PRIMARY KEY, b TEXT); $fill" 'PRAGMA mmap_size=1000000000;' 'SELECT count(*), sum(length(b)) FROM t' 'DELETE FROM t WHERE a > 100' 'VACUUM' 'SELECT count(*) FROM t; PRAGMA integrity_check'
sqlite3 av.db 'PRAGMA auto_vacuum=FULL; CREATE TABLE t(a, b)' "$fill" 'DELETE FROM t WHERE a > 50' 'PRAGMA page_count < 20; PRAGMA integrity_check'; [ $(stat -c %s av.db) -lt 80000 ] && echo shrunk

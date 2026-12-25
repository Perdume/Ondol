# Two processes on one database, and a writer killed in the middle.
sqlite3 t.db 'CREATE TABLE t(a INTEGER PRIMARY KEY, b); INSERT INTO t VALUES (1, 0)'
mkfifo hold; sqlite3 t.db < hold & exec 7> hold; echo 'BEGIN IMMEDIATE; UPDATE t SET b = 1;' >&7; sleep 0.7
sqlite3 t.db 'SELECT b FROM t'; sqlite3 t.db 'UPDATE t SET b = 2'; echo "rc $?"; echo 'COMMIT;' >&7; exec 7>&-; wait; sqlite3 t.db 'SELECT b FROM t'
for m in delete wal; do rm -f c.db*; sqlite3 c.db "PRAGMA journal_mode=$m; CREATE TABLE n(v); INSERT INTO n VALUES (0); CREATE TABLE log(p, i)"
for p in 1 2 3; do (i=0; while [ $i -lt 15 ]; do sqlite3 -cmd '.timeout 60000' c.db "BEGIN IMMEDIATE; UPDATE n SET v = v + 1; INSERT INTO log VALUES ($p, $i); COMMIT" || echo failed; i=$((i+1)); done) & done; wait
sqlite3 c.db 'SELECT v FROM n; SELECT p, count(*), sum(i) FROM log GROUP BY p; PRAGMA integrity_check'; done
sqlite3 k.db 'PRAGMA cache_size=5; CREATE TABLE t(a INTEGER PRIMARY KEY, b TEXT); WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM s WHERE i < 2000) INSERT INTO t SELECT i, hex(zeroblob(50)) FROM s'
(echo 'PRAGMA cache_size=5; BEGIN; UPDATE t SET b = b || a; DELETE FROM t WHERE a % 2;'; echo "SELECT 'ready' ;"; sleep 30) | sqlite3 k.db > out & sleep 0.2; while ! grep -q ready out; do sleep 0.1; done; killall -9 sqlite3; killall sleep; wait
ls k.db*; sqlite3 k.db 'SELECT count(*), sum(length(b)) FROM t; PRAGMA integrity_check'; ls k.db*
sqlite3 m1.db "CREATE TABLE a(x)"; sqlite3 m2.db "CREATE TABLE b(x)"; sqlite3 m1.db "ATTACH 'm2.db' AS m; BEGIN; INSERT INTO a VALUES (1); INSERT INTO m.b VALUES (2); COMMIT; SELECT * FROM a, m.b; BEGIN; DELETE FROM a; DELETE FROM m.b; ROLLBACK; SELECT * FROM a, m.b"; ls

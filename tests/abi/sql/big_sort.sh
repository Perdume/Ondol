# timeout 400
# Enough data to spill to temporary files.
sqlite3 s.db <<'X'
PRAGMA cache_size=200;
CREATE TABLE t(a INTEGER PRIMARY KEY, k INTEGER, s TEXT);
WITH RECURSIVE s(i, r) AS (SELECT 1, 12345 UNION ALL SELECT i+1, (r * 1103515245 + 12345) % 2147483648 FROM s WHERE i < 30000) INSERT INTO t SELECT i, r, hex(r) || hex(i) || hex(r % 1000) FROM s;
SELECT count(*), sum(k), sum(length(s)) FROM t;
SELECT a, k FROM t ORDER BY s, k LIMIT 3 OFFSET 15000;
CREATE INDEX ks ON t(k, s); CREATE INDEX sk ON t(s DESC, a);
SELECT count(DISTINCT s), count(DISTINCT k % 777) FROM t;
SELECT k % 10 AS g, count(*), min(s), max(s) FROM t GROUP BY g ORDER BY g;
SELECT count(*) FROM t x JOIN t y ON x.k = y.k + 1 OR x.a = y.a WHERE x.a < 200;
UPDATE t SET s = s || 'z' WHERE a % 3 = 0; DELETE FROM t WHERE k % 4 = 0; REINDEX; ANALYZE; VACUUM;
SELECT count(*), sum(length(s)) FROM t; PRAGMA integrity_check;
X
ls -a; sqlite3 s.db 'SELECT sum(a * (k % 1000)) FROM t' .sha3sum

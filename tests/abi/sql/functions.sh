sqlite3 :memory: <<'X'
SELECT 1/3.0, 1e100, 0.1+0.2, 9007199254740993, -9223372036854775808, 1e-300*1e-300, 123456789.123456789;
SELECT printf('%.15g %8.3f %e %x %05d %s', 3.14159265358979, 2.71828, 12345.678, 255, 42, 'txt'), round(2.5), round(-2.567, 2), abs(-5), 7 % 3, 1 << 40;
SELECT upper('abc'), length('한글'), substr('abcdef', 2, 3), replace('aXbX', 'X', '-'), trim('  x '), instr('hello', 'l'), hex('AZ'), quote(x'00ff'), unicode('한'), char(65, 54620);
SELECT date('2024-02-29', '+1 year'), datetime(0, 'unixepoch'), julianday('2000-01-01'), strftime('%Y-%j %W %s', '2023-12-31 23:59:59'), time('12:00', '-90 minutes');
SELECT sqrt(2), pow(2, 0.5), sin(1), exp(1), ln(10), log10(1000), log2(8), pi(), ceil(1.2), floor(-1.2), atan2(1, 2), mod(7.5, 2);
SELECT json_extract('{"a":[1,2,{"b":3}]}', '$.a[2].b'), json_array(1, 'x', NULL), json_object('k', 1.5), json_group_array(value) FROM json_each('[3,1,2]');
SELECT value, sum(value) OVER (ORDER BY value), row_number() OVER (ORDER BY value DESC), lag(value) OVER (ORDER BY value), ntile(2) OVER (ORDER BY value) FROM json_each('[5,3,9,1]') ORDER BY value;
WITH RECURSIVE f(a, b, n) AS (SELECT 0, 1, 0 UNION ALL SELECT b, a + b, n + 1 FROM f WHERE n < 50) SELECT a FROM f ORDER BY n DESC LIMIT 1;
WITH RECURSIVE q(n, s) AS (SELECT 0, '' UNION ALL SELECT n + 1, s || char(97 + n % 26) FROM q WHERE n < 40) SELECT s FROM q ORDER BY n DESC LIMIT 1;
SELECT typeof(1), typeof(1.0), typeof('1'), typeof(NULL), typeof(x'01'), CAST('12abc' AS INTEGER), CAST('1.5e3x' AS REAL), '10' + 5, '3' = 3, NULL IS NULL, 'a' < 'B', 'a' LIKE 'A', 'a' GLOB 'A';
SELECT percentile(value, 50), median(value) FROM json_each('[1,2,3,4,10]'); SELECT iif(1 > 2, 'y', 'n'), coalesce(NULL, NULL, 3), nullif(1, 1), max(1, 5, 3), min('b', 'a'), random() <> random(), length(randomblob(16));
CREATE VIRTUAL TABLE t USING fts4(body); INSERT INTO t VALUES ('the quick brown fox'), ('jumps over the lazy dog'), ('quick quick'); SELECT rowid, snippet(t) FROM t WHERE t MATCH 'quick'; SELECT count(*) FROM t WHERE t MATCH 'the NOT fox';
CREATE VIRTUAL TABLE r USING rtree(id, x0, x1, y0, y1); INSERT INTO r SELECT value, value, value + 1, value * 2, value * 2 + 1 FROM json_each('[1,2,3,4,5,6,7,8,9]'); SELECT id FROM r WHERE x0 >= 3 AND x1 <= 7 ORDER BY id;
.mode box
SELECT 1 AS one, 'two' AS b;
.mode json
SELECT 1 AS one, 'two' AS b, NULL AS c;
.mode csv
SELECT 1, 'a "quoted", value', 2.5;
.mode markdown
SELECT 1 AS x, 2 AS y;
.mode quote
SELECT 'it''s', 1.0, x'0a';
X

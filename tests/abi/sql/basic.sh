sqlite3 -version | cut -c1-6
sqlite3 t.db <<'X'
CREATE TABLE a(id INTEGER PRIMARY KEY, name TEXT NOT NULL, n REAL, b BLOB);
CREATE TABLE c(aid INTEGER REFERENCES a(id), tag TEXT, UNIQUE(aid, tag));
WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM s WHERE i < 700) INSERT INTO a SELECT i, 'row' || (i * 7919 % 1009), i / 7.0, zeroblob(i % 5) FROM s;
INSERT INTO c SELECT id, 't' || (id % 13) FROM a WHERE id % 3 <> 0;
SELECT count(*), sum(n), min(name), max(name), total(length(b)) FROM a;
UPDATE a SET n = -n WHERE id % 10 = 0; DELETE FROM a WHERE id % 11 = 0;
SELECT changes(), total_changes();
SELECT tag, count(*), round(sum(n), 6) FROM a JOIN c ON aid = id GROUP BY tag ORDER BY 2 DESC, 1;
SELECT a.id, c.tag FROM a LEFT JOIN c ON aid = id WHERE a.id < 8;
BEGIN; DELETE FROM a; SELECT count(*) FROM a; ROLLBACK; SELECT count(*) FROM a;
SAVEPOINT x; INSERT INTO a VALUES (9999, 'x', 1, NULL); SAVEPOINT y; DELETE FROM c; ROLLBACK TO y; RELEASE x; SELECT count(*) FROM a, (SELECT count(*) k FROM c) LIMIT 1;
CREATE INDEX i1 ON a(name); CREATE VIEW v AS SELECT name, n FROM a WHERE n < 0; SELECT * FROM v ORDER BY n LIMIT 3;
CREATE TRIGGER tr AFTER DELETE ON a BEGIN DELETE FROM c WHERE aid = old.id; END; DELETE FROM a WHERE id < 100; SELECT count(*) FROM c;
INSERT INTO a(id, name) VALUES (101, 'dup');
INSERT INTO a(name) VALUES (NULL);
INSERT OR REPLACE INTO a(id, name) VALUES (101, 'replaced'); SELECT name FROM a WHERE id = 101;
INSERT INTO a(id, name) VALUES (101, 'up') ON CONFLICT(id) DO UPDATE SET name = excluded.name || '!' RETURNING id, name;
EXPLAIN QUERY PLAN SELECT * FROM a WHERE name = 'row5';
PRAGMA integrity_check; PRAGMA foreign_key_check; PRAGMA page_size; PRAGMA journal_mode;
SELECT group_concat(name) FROM (SELECT name FROM sqlite_schema ORDER BY name);
SELECT nosuch FROM a; SELECT 1 +; 
X
echo "rc $?"; ls; sqlite3 t.db 'SELECT count(*), sum(id) FROM a' 'PRAGMA quick_check'; sqlite3 -readonly t.db 'DELETE FROM a'; echo "rc $?"
sqlite3 t.db 'VACUUM; PRAGMA integrity_check; SELECT count(*) FROM a'; sqlite3 none/x.db 'CREATE TABLE a(b)'; echo "rc $?"; echo garbage garbage garbage garbage > bad.db; sqlite3 bad.db 'SELECT 1 FROM x'; echo "rc $?"

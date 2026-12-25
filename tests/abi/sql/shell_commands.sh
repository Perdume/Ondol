# timeout 240
sqlite3 t.db "CREATE TABLE t(a INTEGER PRIMARY KEY, b TEXT, c REAL); INSERT INTO t VALUES (1, 'it''s', 1.5), (2, NULL, -2), (3, 'line
break', 1e10); CREATE INDEX i ON t(b)"
sqlite3 t.db .dump; sqlite3 t.db .schema .tables .indexes; sqlite3 t.db .dump | sqlite3 u.db; sqlite3 u.db 'SELECT * FROM t'
sqlite3 t.db '.backup b.db'; sqlite3 b.db 'SELECT count(*) FROM t; PRAGMA integrity_check'; sqlite3 r.db '.restore b.db' 'SELECT count(*) FROM t'; sqlite3 t.db '.clone cl.db' >/dev/null; sqlite3 cl.db 'SELECT count(*) FROM t'
sqlite3 -csv -header t.db 'SELECT a, c FROM t'; sqlite3 t.db '.once out.txt' 'SELECT a FROM t'; cat out.txt; sqlite3 t.db '.output o2.txt' 'SELECT 5;' '.output' 'SELECT 6'; cat o2.txt
seq 500 | awk '{ print $1 ",name" $1 "," $1/4 }' > in.csv; sqlite3 i.db 'CREATE TABLE x(a INT, b, c REAL)' '.import --csv in.csv x' 'SELECT count(*), sum(a), sum(c) FROM x'
sqlite3 t.db '.shell echo from the shell; exit 0' 'SELECT 1'; sqlite3 t.db '.system cat out.txt | wc -l'; echo '.quit' | sqlite3 t.db; echo "rc $?"; sqlite3 -bail t.db 'SELECT x' 'SELECT 1'; echo "rc $?"
sqlite3 t.db "SELECT writefile('w.bin', x'00010203'), length(readfile('w.bin')), length(readfile('/bin/busybox')) > 1000000"; od -An -tx1 w.bin; sqlite3 :memory: "SELECT name FROM fsdir('.') WHERE name LIKE '%.csv'"
sqlite3 a.sqlar -Ac in.csv out.txt; sqlite3 a.sqlar -At; mkdir x; sqlite3 a.sqlar -Ax -C x; cmp x/in.csv in.csv && echo archive; sqlite3 t.db '.timer on' 'SELECT 1' | cut -d' ' -f1,2; sqlite3 t.db '.dbinfo' | grep -c .
sqlite3 t.db ".parameter set @v 42" "SELECT @v + 1"; sqlite3 t.db '.sha3sum'; sqlite3 -cmd 'PRAGMA user_version=7' t.db 'PRAGMA user_version'; HOME=$PWD sh -c 'echo ".mode line" > .sqliterc; sqlite3 -batch t.db "SELECT 1 AS n"' 2>/dev/null

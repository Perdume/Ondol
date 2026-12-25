# neighbour.sh: a ledger that must not lose a line, whatever happens to the others.
# Every transaction is acknowledged after its COMMIT; it ends when /data/stop appears.
rm -f /data/stop /data/ledger.db*
{
  echo "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=50;"
  echo "CREATE TABLE ledger(k INTEGER PRIMARY KEY, v INT, note TEXT);"
  k=0
  while [ ! -e /data/stop ]; do
    echo "INSERT INTO ledger VALUES($k,$(( (k * 7919 + $1) % 1000003 )),'line $k of $1');"
    echo "SELECT '@$k';"
    k=$((k+1))
    [ $((k % 20)) = 0 ] && usleep 20000
  done
} | sqlite3 -batch -bail -list /data/ledger.db > /data/ledger.acks 2>&1
echo "ledger ended $?" > /data/ledger.end

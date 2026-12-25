# pressure.sh DIR SEED: six programs that together need three times the memory of the machine
D=$1
rm -rf $D; mkdir $D
sh /verify/compile.sh $D > /data/out.tcc 2>&1 &
mem cow $D 60 $2 3 > /data/out.cow 2>&1 &
mem swapwrite $D 48 $2 /data/big > /data/out.swapwrite 2>&1 &
mem shared $D 12 $2 3 /data/shared > /data/out.shared 2>&1 &
python3 /verify/pywork.py $D 40 $2 3 > /data/out.python 2>&1 &
sqlite3 -batch -bail -list /data/wal.db < /verify/wal.sql > /data/out.sqlite 2>&1 &
for f in tcc cow swapwrite shared python sqlite; do
  while [ ! -e $D/$f ]; do
    jobs > /data/jobs; [ $(grep -c Running /data/jobs) = 6 ] || { cat /data/jobs; echo "somebody has given up"; touch $D/go; wait; exit 1; }
    sleep 1
  done
done
mem meter
echo "@@together"
touch $D/go
wait
echo "all done"

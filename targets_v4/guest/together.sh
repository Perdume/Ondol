# together.sh: two containers on one base layer at the same moment
exec 7<> /data/c1.fifo 8<> /data/c2.fifo
for n in c1 c2; do
  jail run $n /data/base /data/$n 24M sh /etc/inside.sh $n /data/note < /data/$n.fifo > /data/$n.out 2>&1 &
done
i=0
until grep -q ^waiting /data/c1.out && grep -q ^waiting /data/c2.out; do
  i=$((i+1)); [ $i -gt 300 ] && { echo "they do not get there"; break; }
  sleep 1
done
p1=$(sort -n /sys/fs/cgroup/c1/cgroup.procs | head -n 1) p2=$(sort -n /sys/fs/cgroup/c2/cgroup.procs | head -n 1)
for kind in pid mnt uts net; do
  a=$(readlink /proc/self/ns/$kind) b=$(readlink /proc/$p1/ns/$kind) c=$(readlink /proc/$p2/ns/$kind)
  case $a$b$c in $kind:\[*\]$kind:\[*\]$kind:\[*\]) ;; *) echo "$kind: $a $b $c";; esac
  [ "$a" != "$b" ] && [ "$b" != "$c" ] && [ "$a" != "$c" ] && echo "three different namespaces: $kind"
done
echo "from outside: $(ps | grep -c '[s]leep 4711') sleepers"
echo $p2 >&7; echo $p1 >&8
sleep 3
echo "after c1 has killed everybody: $(ps | grep -c '[s]leep 4711') sleeper"
hostname
echo go >&7; echo go >&8
wait

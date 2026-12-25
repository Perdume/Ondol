# What a cgroup2 file system does, in lines that do not depend on the machine.
G=/sys/fs/cgroup
t() { echo "\$ $*"; ( eval "$*" ) 2>&1 | sed 's/^sh: //'; }
try() { ( eval "$1" ) 2>/tmp/err && echo "ok: $1" || echo "no: $1: $(sed 's/.*: //' /tmp/err | tail -n 1)"; }
mine() { ls $1 | grep -E '^(cgroup\.(controllers|events|kill|procs|stat|subtree_control|type)|memory\.(current|peak|max|high|stat|events|swap\.(current|max|events))|pids\.(current|max|events))$'; }
mkdir -p $G; mount -t cgroup2 cgroup2 $G
t "grep cgroup /proc/mounts | cut -d' ' -f1-3"
t "stat -f -c %t $G; stat -c '%A %u:%g' $G"
t "tr ' ' '\n' < $G/cgroup.controllers | grep -E 'memory|pids'"
try "echo +memory +pids > $G/cgroup.subtree_control"
try "echo +nonsense > $G/cgroup.subtree_control"
try "echo memory > $G/cgroup.subtree_control"
try "mkdir $G/a $G/a/b"
try "mkdir $G/a"
try "mkdir $G/x/y"
t "mine $G/a"
t "mine $G/a/b"
try "touch $G/a/file"
try "ln -s a $G/link"
try "ln $G/a/cgroup.procs $G/hard"
try "rm $G/a/cgroup.procs"
try "mv $G/a $G/c"
try "rmdir $G/a/cgroup.procs"
try "rmdir $G/a"
try "rmdir $G/nothing"
for f in cgroup.controllers cgroup.subtree_control cgroup.events cgroup.type memory.current memory.max memory.high memory.swap.max memory.swap.current pids.max pids.current pids.events; do t "cat $G/a/$f"; done
t "stat -c '%A %h %n' $G/a $G/a/cgroup.procs $G/a/cgroup.kill $G/a/memory.max $G/a/memory.current $G/a/cgroup.controllers"
t "cat $G/a/cgroup.kill"
try "echo 1 > $G/a/memory.current"
for v in 100M 1G 4097 max 0x10 -1 12Q '' 64k; do try "echo $v > $G/a/memory.max"; t "cat $G/a/memory.max"; done
for v in 5 max -1 4194305 1k; do try "echo $v > $G/a/pids.max"; t "cat $G/a/pids.max"; done
echo max > $G/a/memory.max; echo max > $G/a/pids.max
t "cat /proc/self/cgroup"
sleep 1000 & S=$!
try "echo $S > $G/a/cgroup.procs" | sed 's/[0-9]\{2,\}/N/'
t "cat /proc/$S/cgroup" | sed 's/[0-9]\{2,\}/N/'
[ "$(cat $G/a/cgroup.procs)" = $S ] && echo "it is there"
t "cat $G/a/cgroup.events | grep populated; cat $G/a/b/cgroup.events | grep populated; cat $G/a/pids.current"
try "echo +memory > $G/a/cgroup.subtree_control"
try "echo 999999 > $G/a/cgroup.procs"
try "echo x > $G/a/cgroup.procs"
try "rmdir $G/a/b"
try "rmdir $G/a"
try "echo $S > $G/cgroup.procs" | sed 's/[0-9]\{2,\}/N/'
try "mkdir $G/a/b"
try "echo +memory > $G/a/cgroup.subtree_control"
t "cat $G/a/b/cgroup.controllers; mine $G/a/b"
try "echo +pids > $G/a/b/cgroup.subtree_control"
try "echo $S > $G/a/cgroup.procs" | sed 's/[0-9]\{2,\}/N/'
try "echo $S > $G/a/b/cgroup.procs" | sed 's/[0-9]\{2,\}/N/'
t "cat /proc/$S/cgroup" | sed 's/[0-9]\{2,\}/N/'
t "cat $G/a/cgroup.events | grep populated; cat $G/a/cgroup.procs; cat $G/a/pids.current"
t "head -n 2 $G/a/cgroup.stat; head -n 2 $G/a/b/cgroup.stat"
try "echo -memory > $G/cgroup.subtree_control"
try "echo 5M > $G/a/b/memory.max"
try "echo -memory > $G/a/cgroup.subtree_control"
try "echo +memory > $G/a/cgroup.subtree_control"
t "cat $G/a/b/memory.max"
echo 1 > $G/a/cgroup.kill; wait $S; echo "killed: $?"
t "cat $G/a/cgroup.events | grep populated; cat $G/a/b/cgroup.procs"
try "echo 0 > $G/a/cgroup.kill"
try "echo x > $G/a/cgroup.kill"
# Children begin where their parent is, and a group may not have more than it is told.
echo 3 > $G/a/pids.max
t "echo 0 > $G/a/b/cgroup.procs; cat /proc/self/cgroup; for i in 1 2 3 4; do sleep 1 & done; wait" | sed 's/^.*fork.*$/no fork/' | sort -u
sleep 1
t "cat $G/a/pids.events; cat $G/a/pids.current"
# A group whose memory is full.
echo 16M > $G/a/memory.max; echo 0 > $G/a/memory.swap.max; echo max > $G/a/pids.max
t "echo 0 > $G/a/b/cgroup.procs; exec python3 -c 'b=bytearray(64<<20); print(len(b))'"; echo "status $?"
t "awk '\$2 > 0 && (\$1 == \"max\" || \$1 == \"oom_kill\") { print \$1 }' $G/a/memory.events"
[ $(cat $G/a/memory.peak) -le $((16<<20)) ] && [ $(cat $G/a/memory.peak) -gt $((15<<20)) ] && echo "it got all of it"
# From a directory that is gone.
mkdir $G/z; cd $G/z; exec 5< $G/z/cgroup.events 6> $G/z/cgroup.procs
try "rmdir $G/z"
t "ls; cat cgroup.procs; cat <&5"
try "echo 1 >&6"
try "mkdir y"
cd /; exec 5<&- 6>&-
try "rmdir $G/a/b $G/a"
# Everybody else may only look.
mkdir $G/u; chmod 777 /tmp
cat > /tmp/other.py <<'P'
import os
G = "/sys/fs/cgroup"
os.setgid(1000), os.setuid(1000)
def attempt(what, f):
    try:
        f()
        print("ok", what)
    except OSError as e:
        print("no", what, e.strerror)
attempt("read", lambda: open(G + "/u/cgroup.procs").read())
attempt("write", lambda: open(G + "/u/cgroup.procs", "w"))
attempt("mkdir", lambda: os.mkdir(G + "/u/v"))
attempt("rmdir", lambda: os.rmdir(G + "/u"))
P
python3 /tmp/other.py
rmdir $G/u
t "umount $G; ls $G"
# Groups are there without anybody who shows them.
mount -t cgroup2 cgroup2 $G; mkdir $G/stay; umount $G; mount -t cgroup2 cgroup2 $G; try "rmdir $G/stay"

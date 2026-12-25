# Namespaces as programs see them, in lines that do not depend on the machine.
# Numbers of processes outside are not the same on every machine.
t() { echo "\$ $*" | sed 's/[0-9]\{2,\}/N/g'; ( eval "$*" ) 2>&1 | sed "s/^sh: //; s/pid '\([0-9]*\)'/pid \1/; s/pid [0-9]\{2,\}/pid N/; s/not [0-9]\{2,\}/not N/"; }
# The reference Linux runs from its initramfs, which no program may go back to. So this is only for the others.
unshare -m sleep 1 & sleep 0.3; nsenter -t $! -m true 2> /dev/null && BACK=1; wait
back() { [ $BACK ] || return; out=$(eval "$1" 2>&1); [ "$out" = "$2" ] || echo "$1 prints: $out"; }
try() { ( eval "$1" ) 2>/tmp/err && echo "ok: $1" || echo "no: $1: $(sed 's/.*: //' /tmp/err | tail -n 1)"; }
same() { [ "$(readlink $1)" = "$(readlink $2)" ] && echo "$3: the same" || echo "$3: different"; }
id_of() { readlink /proc/$1/ns/$2; }
# Waits until a file has something in it.
when() { n=0; until [ -s $1 ] || [ $n -gt 200 ]; do sleep 0.05; n=$((n+1)); done; }
mkdir -p /tmp/n; cd /tmp/n; mount -t tmpfs none /tmp/n; cd /tmp/n

echo "-- names"
for n in mnt uts pid net pid_for_children; do t "readlink /proc/self/ns/$n | sed 's/[0-9]\{4,\}/N/'"; done
for n in mnt uts pid net; do same /proc/self/ns/$n /proc/1/ns/$n $n; done
try "ln -s x /proc/self/ns/new"
t "stat -c '%F %A' /proc/self/ns/uts"
t "stat -L -c '%F %A %h' /proc/self/ns/uts"
t "cat /proc/self/ns/uts"

echo "-- uts"
hostname outside
t "unshare -u sh -c 'hostname; hostname inside; hostname; cat /proc/sys/kernel/hostname; readlink /proc/self/ns/uts | grep -c \$(readlink /proc/1/ns/uts | tr -dc 0-9)'"
t "hostname"
t "unshare -u sh -c 'echo other > /proc/sys/kernel/hostname; hostname'"
t "hostname"

echo "-- pid"
t "unshare -pf sh -c 'echo \$\$; sh -c \"echo \\\$\\\$ \\\$PPID\"; true'"
t "unshare -pf --mount-proc sh -c 'ls /proc | grep -E ^[0-9] | head -n 1; cat /proc/1/comm; readlink /proc/self | grep -c ...; grep -E ^NSpid /proc/self/status | wc -w; true'"
unshare -pf --mount-proc sh -c 'sleep 1000 & sleep 1000 & ps -o pid,comm > /tmp/n/list; wait' & U=$!
when list; sleep 0.3
t "sed 's/ *$//' list | grep -v ps"
I=$(pgrep -P $U)
t "grep NSpid /proc/$I/status | cut -f3; cut -d' ' -f2,3 /proc/$I/stat"
S=$(pgrep -P $I | head -n 1)
t "cut -d' ' -f2 /proc/$S/stat; grep NSpid /proc/$S/status | cut -f3"
same /proc/$S/ns/pid /proc/$I/ns/pid "a child of init"
same /proc/$S/ns/pid /proc/self/ns/pid "a child of init and we"
same /proc/$U/ns/pid /proc/self/ns/pid "unshare itself"
same /proc/$U/ns/pid_for_children /proc/$I/ns/pid "what it has for children"
t "nsenter -t $I -p sh -c 'echo \$PPID; kill -0 1 && echo sees 1; kill -0 $I || echo not $I' 2>&1 | sed 's/[0-9]\{3,\}/N/g'"
back "nsenter -t $I -p -m ps -o comm | grep -c sleep" 2
t "nsenter -t $I -p kill -9 1; kill -0 $I && echo '1 is still there'"
t "nsenter -t $I -p kill -TERM 1; kill -0 $I && echo '1 is still there'"
# The shell says "Killed" only if it is waiting already when that happens, so it is late on purpose.
kill -9 $I; sleep 0.5; wait $U; echo "unshare ends with $?"
t "kill -0 $S"
t "unshare -pf sh -c 'sleep 1000 & exec true'; echo \$?"
t "unshare -p sh -c 'true; true; echo first; true; echo second' 2>&1 | sed 's/.*: //'"
t "unshare -pf sh -c 'exit 7'; echo \$?"
t "unshare -pf sh -c 'kill -9 \$\$; echo alive'"
t "unshare -pf sh -c 'trap \"echo caught; exit 3\" TERM; kill -TERM \$\$; echo no'; echo \$?"

echo "-- an init collects the orphans"
unshare -pf --mount-proc sh -c 'sh -c "sleep 0.2 & echo started" ; sleep 1; ls /proc | grep -E "^[0-9]" | wc -l; true'

echo "-- net"
nc -l -p 5555 -s 127.0.0.1 > /dev/null 2>&1 & N=$!; sleep 0.3
t "unshare -n sh -c 'tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d \" \"; ifconfig lo | grep -c 127.0.0.1; nc -w 2 127.0.0.1 5555 </dev/null; echo \$?' 2>&1 | grep -v eth"
t "unshare -n sh -c 'ifconfig lo 127.0.0.1 up; (nc -l -p 5555 -s 127.0.0.1 > /tmp/n/got &) ; sleep 0.3; echo hello | nc -w 1 127.0.0.1 5555; sleep 0.2; cat /tmp/n/got'"
t "kill -0 $N && echo 'the one outside has seen nobody'"
kill $N; wait $N 2>/dev/null

echo "-- mnt"
mkdir -p m
t "unshare -m sh -c 'mount -t tmpfs mine m; echo x > m/f; ls m; grep -c \" /tmp/n/m \" /proc/mounts'"
t "ls m; grep -c ' /tmp/n/m ' /proc/mounts"
unshare -m sh -c 'mount -t tmpfs mine m; echo x > m/f; echo $$ > pid; exec sleep 1000' & M=$!
when pid
back "nsenter -t $M -m ls /tmp/n/m; ls m" f
t "ls /proc/$M/root/tmp/n/m; ls /proc/$M/cwd/m"
same /proc/$M/ns/mnt /proc/self/ns/mnt "mount namespaces"
t "grep -c 'mine /tmp/n/m' /proc/$M/mounts /proc/self/mounts | sed 's/[0-9]\{3,\}/N/'"
kill $M; wait $M 2>/dev/null

echo "-- kept by a descriptor"
exec 7< /proc/self/ns/uts
t "unshare -u sh -c 'hostname gone; nsenter --uts=/proc/self/fd/7 hostname; hostname'"
exec 7<&-

echo "-- not for everybody"
chmod 777 .
cat > /tmp/n/as.sh <<'X'
for o in -u -p -m -n; do unshare $o true 2>&1 | sed 's/.*: //'; done
nsenter -t 1 -u true 2>&1 | sed 's/.*: //'
readlink /proc/1/ns/uts 2>&1 | sed 's/.*: //'
hostname nobody 2>&1 | sed 's/.*: //'
X
cat /etc/passwd > passwd 2> /dev/null; echo "nobody:x:65534:65534::/:/bin/sh" > /etc/passwd
t "su nobody -s /bin/sh -c 'sh /tmp/n/as.sh'"
cat passwd > /etc/passwd
try "nsenter --uts=/bin/busybox true"
try "nsenter --uts=/proc/self/ns/net true"
cd /; umount /tmp/n

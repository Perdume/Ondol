# cgroup.freeze, in lines that do not depend on the machine. Needs python3.
G=/sys/fs/cgroup
t() { echo "\$ $*"; ( eval "$*" ) 2>&1 | sed 's/^sh: //'; }
try() { ( eval "$1" ) 2>/tmp/err && echo "ok: $1" || echo "no: $1: $(sed 's/.*: //' /tmp/err | tail -n 1)"; }
is() { for i in $(seq 100); do grep -q "^frozen $2" $G/$1/cgroup.events && { echo "$1: frozen $2"; return; }; sleep 0.05; done; echo "$1: never frozen $2"; }
mkdir -p $G; mount -t cgroup2 cgroup2 $G
mkdir $G/f $G/f/g
t "cat $G/f/cgroup.freeze $G/f/cgroup.events; ls $G/cgroup.freeze"
for v in 2 -1 x '' 1; do try "echo $v > $G/f/cgroup.freeze"; done
t "cat $G/f/cgroup.freeze $G/f/g/cgroup.freeze"
is f 1; is f/g 1
try "echo 0 > $G/f/cgroup.freeze"
is f 0; is f/g 0

# A busy one, a sleeping one, one with threads, one that waits for its vfork child, one in a pipe.
cat > /tmp/many.py <<'END'
import os, subprocess, sys, threading, time
r, w = os.pipe()
def count(name):
    n = 0
    while True:
        n += 1
        if n % 1000 == 0:
            with open("/tmp/count." + name, "w") as f: f.write("%d" % n)
if os.fork() == 0:
    count("busy")
if os.fork() == 0:
    for i in range(3): threading.Thread(target=count, args=("t%d" % i,), daemon=True).start()
    count("main")
if os.fork() == 0:
    n = 0
    while True:
        subprocess.run(["true"]); n += 1
        with open("/tmp/count.spawn", "w") as f: f.write("%d" % n)
if os.fork() == 0:
    n = 0
    while True:
        os.read(r, 1); n += 1
        with open("/tmp/count.pipe", "w") as f: f.write("%d" % n)
n = 0
while True:
    os.write(w, b"x" * 100); n += 1
    with open("/tmp/count.writer", "w") as f: f.write("%d" % n)
    time.sleep(0.01)
END
sh -c "echo 0 > $G/f/g/cgroup.procs; exec python3 /tmp/many.py" 2>/dev/null &
for i in $(seq 200); do [ $(ls /tmp/count.* 2>/dev/null | wc -l) = 9 ] && break; sleep 0.1; done
ls /tmp | grep count
all() { cat /tmp/count.* | md5sum; }
for round in 1 2 3 4 5; do
	echo 1 > $G/f/cgroup.freeze; is f 1; is f/g 1
	a=$(all); sleep 0.3; [ "$a" = "$(all)" ] && echo "nothing moves"
	echo 0 > $G/f/cgroup.freeze; is f 0
	sleep 0.5; [ "$a" = "$(all)" ] || echo "it goes on"
done

# Into and out of a frozen group.
mkdir $G/h; echo 1 > $G/h/cgroup.freeze
sh -c 'while :; do echo >> /tmp/n; done' & S=$!
size() { stat -c %s /tmp/n; }
sleep 0.3; echo $S > $G/h/cgroup.procs; is h 1
a=$(size); sleep 0.2; [ $a = $(size) ] && echo "it rests"
echo $S > $G/f/cgroup.procs; sleep 0.3; [ $a = $(size) ] || echo "it runs"

# Signals wait, except those that end the process. A stop and a freeze do not get into each other's way.
echo $S > $G/h/cgroup.procs; is h 1
kill -TERM $S; wait $S; echo "ended: $?"
echo 0 > $G/h/cgroup.freeze
sh -c 'trap "echo caught; exit 3" TERM; echo > /tmp/set; while :; do :; done' & S=$!
while [ ! -e /tmp/set ]; do sleep 0.05; done
echo $S > $G/h/cgroup.procs; echo 1 > $G/h/cgroup.freeze; is h 1
kill -TERM $S; sleep 0.2; is h 1; kill -0 $S && echo "still there"
echo 0 > $G/h/cgroup.freeze; wait $S; echo "ended: $?"
sleep 1000 & S=$!
echo $S > $G/h/cgroup.procs; kill -STOP $S; sleep 0.2; is h 0
echo 1 > $G/h/cgroup.freeze; is h 1; echo 0 > $G/h/cgroup.freeze; sleep 0.2
grep State /proc/$S/status; kill -CONT $S; sleep 0.2; grep State /proc/$S/status
echo 1 > $G/h/cgroup.freeze; is h 1; kill -KILL $S; wait $S; echo "ended: $?"
t "cat $G/h/cgroup.events"

# The time of a sleep goes on, and a sleep is not cut short.
sh -c "echo 0 > $G/h/cgroup.procs; exec sleep 2" & S=$!
echo 0 > $G/h/cgroup.freeze
b=$(date +%s%N); sleep 0.3; echo 1 > $G/h/cgroup.freeze; is h 1; sleep 0.5; echo 0 > $G/h/cgroup.freeze
wait $S; e=$(( ($(date +%s%N) - b) / 1000000 )); echo "sleep: $?"; [ $e -ge 1900 ] && [ $e -lt 3500 ] && echo "two seconds"

# All of them at once.
echo 1 > $G/f/cgroup.freeze; is f 1; echo 1 > $G/f/cgroup.kill
for i in $(seq 100); do grep -q "populated 0" $G/f/cgroup.events && break; sleep 0.05; done
t "cat $G/f/cgroup.events; cat $G/f/g/cgroup.procs"
try "rmdir $G/f/g $G/f $G/h"

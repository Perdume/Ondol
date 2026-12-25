# inside.sh NAME MARK: what a container sees, what it changes, and what it cannot reach.
# Standard input is a pipe from outside: first the PID of the other container out there, then "go on".
name=$1
set -- "$2" /proc/[0-9]*
mark=$1; shift
echo "$(hostname) runs as PID $$ and sees $# processes: $*"
sleep 4711 &
sed -n 's/:.*//p' /proc/net/dev | tr -d ' ' | sort | tr '\n' ' '; echo "are the network interfaces"
cut -d ' ' -f 2,3 /proc/mounts
sha256sum /etc/data/*
echo "changed in $name" > /etc/data/1; echo "more in $name" >> /etc/data/2
rm /etc/data/3; mv /etc/data/4 /etc/data/$name; chmod 600 /etc/data/5
rm -r /lib/old; mkdir /lib/old; echo "new in $name" > /lib/old/new
ln -s /etc/data/1 /lib/link; mkdir -p /srv/a/b; echo $name > /srv/a/b/c
sh /etc/look.sh
echo "$name has the port" | nc -l -p 8080 &
until nc 127.0.0.1 8080 < /dev/null; do sleep 1; done
jail escape $mark
echo "waiting"
read other
kill -0 $other 2> /dev/null && echo "PID $other of the host is in reach"
[ -e /proc/$other ] && echo "PID $other of the host can be seen"
hostname other-$name; hostname; hostname $name
if [ $name = c1 ]; then
  kill -9 -1                    # everybody but me: only here
  sleep 1
  set -- /proc/[0-9]*
  echo "alone: $*"
fi
read x
echo "$name says good-bye"

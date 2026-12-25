# look.sh: the files of a container, as it sees them now
ls -1 /etc/data /lib/old /srv/a/b | cat
cat /etc/data/1 /etc/data/2 /lib/old/* /lib/link /srv/a/b/c
[ -e /etc/data/3 ] && echo "3 is back"
stat -c '%a %n' /etc/data/5 /etc/data/6

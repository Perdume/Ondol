# Permissions, times, sizes, special files.
umask; umask 077; touch private; stat -c %a private; umask 022
mkdir -m 700 locked; stat -c %a locked
touch -d '2001-02-03 04:05:06' old; stat -c '%y' old | cut -c1-19; date -u -r old +%s
touch -r old same; stat -c %Y same
touch new; [ new -nt old ] && echo newer; [ old -ot new ] && echo older; [ old -ef old ] && echo same
truncate -s 10000 big; stat -c %s big; truncate -s -1 big; stat -c %s big
dd if=/dev/zero of=z bs=1000 count=7 2>/dev/null; wc -c < z
printf 'abcdefghij' | dd bs=1 skip=2 count=5 2>/dev/null; echo
printf 'XY' | dd of=z bs=1 seek=3 conv=notrunc 2>/dev/null; od -c z | head -2
dd if=z of=y bs=512 2>&1 | head -2
dd if=/dev/zero bs=1M count=3 2>/dev/null | wc -c
mkfifo p; (echo through >p) & cat p; wait; stat -c %F p
mknod n c 1 3; echo gone > n; cat n; stat -c '%F %t %T' n
echo x > /dev/full; echo "rc $?"
head -c 100 /dev/zero | od -An -tx1 | sort -u
head -c 32 /dev/urandom | wc -c
du -s -k . >/dev/null; echo "du $?"
install -m 751 z inst; stat -c '%a %s' inst
split -b 3000 z part; ls part*; cat parta* | cmp - z && echo joined
cmp z y && echo equal; echo different > y; cmp z y; echo "rc $?"
chown 5:6 z; stat -c '%u %g' z; chgrp 7 z; stat -c %g z
unlink y; ls y; echo "rc $?"
test -e z; echo $?; test -d z; echo $?; test -s z; echo $?; test -L z; echo $?; test -p p; echo $?; test -c n; echo $?
test -x inst && test -r inst && test -w inst; echo $?
mktemp tmp.XXXXXX | cut -c1-4; mktemp -d d.XXXXXX | cut -c1-2
sync; fsync z; echo "rc $?"
df . | wc -l; df / | awk 'NR==2 { print ($2 > 0), ($2 >= $3 + $4 - 1) }'

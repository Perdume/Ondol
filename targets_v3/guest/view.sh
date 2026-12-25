# view.sh FILE...: what a program that `ondol-store run` started sees of the system
echo "home $HOME $(pwd)"
echo "store" $(ls /store)
echo "apps" $(ls /data/apps)
for f in "$@"; do
	echo "file $(stat -L -c '%d:%i' $f) $f"
	for s in /store/*$f; do [ -e $s ] && echo "same $(stat -L -c '%d:%i' $s) $f"; done
done
try() {
	if "$@" > /tmp/try 2>&1; then echo "ALLOWED $*"; else echo "refused $(grep -c 'Read-only file system' /tmp/try)"; fi
}
own=$(readlink -f /lib/ld-musl-x86_64.so.1)
for d in /store /store/* /lib /usr /usr/lib /usr/bin; do try touch $d/spoiled; done
for f in $own /store/*/.PKGINFO; do
	try dd if=/dev/zero of=$f bs=1 count=1 conv=notrunc
	try rm -f $f
	try chmod 777 $f
	try mv $f $f.gone
done
echo "writable" $(grep -E '^[^ ]+ (/store|/lib|/usr)' /proc/mounts | grep -vE '^[^ ]+ [^ ]+ [^ ]+ ro[, ]' | cut -d ' ' -f 2)
echo "mounts $(grep -cE '^[^ ]+ /store/[^ ]+ [^ ]+ ro[, ]' /proc/mounts)"

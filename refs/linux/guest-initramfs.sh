#!/bin/busybox sh
# /init of the reference system for an A/B disk: finds the system in the slot that the launcher has chosen.
B=/bin/busybox
$B mount -t proc proc /proc; $B mount -t devtmpfs dev /dev
for w in $($B cat /proc/cmdline); do case $w in ondol.*=*) eval "${w#ondol.}";; esac; done
until [ -e /dev/vda4 ]; do $B usleep 20000; done
$B losetup -r -o $offset /dev/loop0 /dev/vda$((slot + 2))
$B mount -t ext4 -o ro,noload /dev/loop0 /root
$B mount -t ext4 /dev/vda4 /root/data
$B umount /proc; $B mount --move /dev /root/dev
exec $B switch_root /root /bin/busybox init

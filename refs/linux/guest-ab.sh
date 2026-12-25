#!/bin/busybox sh
# /etc/rcS of the reference system for an A/B disk: what Ondol's own programs do at the start.
# The launcher hears "U" on the debug console when all is well, and then "H" from time to time.
B=/bin/busybox
export PATH=/sbin:/bin:/usr/bin
$B mount -t proc proc /proc; $B mount -t sysfs sysfs /sys
$B mount -t tmpfs tmpfs /tmp; $B mount -t tmpfs tmpfs /run
$B ln -s /proc/self/fd /dev/fd
echo 1 > /proc/sys/kernel/printk
slot= epoch= from= trial= offset=
for w in $($B cat /proc/cmdline); do case $w in ondol.*=*) eval "${w#ondol.}";; esac; done
[ -n "$epoch" ] && [ -n "$from" ] || exit 1
broken() { $B grep -q -w $1 /etc/ref/sabotage; }
say() { echo -n $1 | $B dd of=/dev/port bs=1 seek=233 2> /dev/null; }
$B mkdir -p /data/epochs /data/current
# An epoch is copied to a name of its own first; one that was not finished is thrown away.
for d in /data/epochs/new-*; do [ -d "$d" ] && $B rm -r "/data/epochs/${d##*/}"; done
if [ $trial = 1 ] && [ $epoch != $from ]; then
  [ -e /data/epochs/$epoch ] && $B rm -r "/data/epochs/${epoch}"
  if broken sharedepoch; then
    $B mv /data/epochs/$from /data/epochs/$epoch
  else
    $B cp -a /data/epochs/$from /data/epochs/new-$epoch; $B sync
    $B mv /data/epochs/new-$epoch /data/epochs/$epoch; $B sync
  fi
fi
$B mkdir -p /data/epochs/$epoch
$B mount --bind /data/epochs/$epoch /data/current
broken earlyconfirm && ondol-boot-confirm
if [ $trial = 1 ] && [ -e /etc/ondol/migrate ]; then
  (cd /data/current && $B sh /etc/ondol/migrate) || $B reboot -f
fi
(
  $B usleep 200000
  if [ -e /etc/ondol/health ]; then $B sh /etc/ondol/health || $B reboot -f; fi
  broken noconfirm || ondol-boot-confirm || $B reboot -f
  say U
  $B sleep 3
  broken nogc || for d in /data/epochs/*; do
    [ "${d##*/}" = "$epoch" ] || $B rm -r "/data/epochs/${d##*/}"
  done
  while :; do say H; $B sleep 2; done
) < /dev/null > /dev/null 2>&1 &

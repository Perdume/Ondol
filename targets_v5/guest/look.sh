# What the process that unpacks a file may do, seen from another session while it works.
i=0
while ! p=$(pidof cdr-worker) && [ $i -lt 100 ]; do i=$((i + 1)); sleep 0.05; done
p=${p%% *}
grep -E '^(Name|Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs):' /proc/$p/status
group=$(sed -n 's/^0:://p' /proc/$p/cgroup)
echo "memory.max $(cat /sys/fs/cgroup$group/memory.max)"
echo "swap.max $(cat /sys/fs/cgroup$group/memory.swap.max)"
sed -n 's/^ *\([^ ]*\):.*/interface \1/p' /proc/$p/net/dev
sed 's/^/mount /' /proc/$p/mountinfo
echo "ns $(readlink /proc/$p/ns/net) $(readlink /proc/1/ns/net)"
ls -l /proc/$p/fd | sed -n 's/.* -> /fd /p'

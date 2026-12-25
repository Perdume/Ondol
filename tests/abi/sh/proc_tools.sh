# Programs that read /proc and system state; only stable facts are printed.
ps | head -1; ps | grep -c '[ ]1 '; ps -o pid,ppid,comm | awk '$1 == 1 { print $1, $2 }'; ps -o comm | grep -c '^sh$' | awk '{ print ($1 > 0) }'; ps -o pid,args | grep -v grep | grep -c 'ps -o pid,args'
free | awk '{ print $1, NF }'; free | awk '/Mem/ { print ($2 > 200000), ($2 >= $3), ($4 > 1000) }'; uptime | grep -c 'load average'; cat /proc/uptime | wc -w; cat /proc/loadavg | wc -w
uname -s; uname -m; uname -a | wc -w | awk '{ print ($1 > 5) }'; hostname x-y; hostname; hostname ondol; id; id -u; whoami; groups; nproc | awk '{ print ($1 >= 1) }'; arch; tty; echo $?
top -b -n 1 | head -4 | cut -c1-4; mount | grep -c ' on / '; mount | grep -c proc; cat /proc/self/cmdline | tr '\0' ' '; echo; readlink /proc/self/exe; cat /proc/self/comm
ls /proc/self/fd | wc -l; ls /proc/$$ | grep -E '^(cmdline|comm|cwd|exe|fd|maps|stat|statm|status)$'; readlink /proc/$$/cwd; grep -c . /proc/self/maps | awk '{ print ($1 > 5) }'
awk '/^(MemTotal|MemFree|MemAvailable|SwapTotal)/ { print $1, $3 }' /proc/meminfo; head -1 /proc/stat | awk '{ print $1, (NF >= 8) }'; vmstat 2>&1 | wc -l; dmesg | wc -l | awk '{ print ($1 >= 0) }'
date +%Y | awk '{ print ($1 >= 2025) }'; date -u -d @0; date -u -d '2024-02-29 12:34:56' '+%a %b %e %j %U %H:%M:%S %s'; TZ=KST-9 date -d @86400 '+%F %T %Z'; cal 1 1970 | head -3
pmap $$ | tail -1 | wc -w | awk '{ print ($1 > 0) }'; pwdx $$ | cut -d: -f2; pstree >/dev/null; echo $?; lsof >/dev/null; echo $?; fuser / >/dev/null; true; iostat >/dev/null 2>&1; true
which sh ls; test -t 0; echo $?; stty -a </dev/tty | wc -l | awk '{ print ($1 > 3) }'; ttysize w </dev/tty | grep -c .; getopt -o ab: -- -a -b x y; logger hi; echo $?; hostid | wc -c; watch -n 1 -t true >/dev/null & sleep 0.2; kill $!; sysctl kernel.ostype 2>/dev/null | wc -l | awk '{ print ($1 >= 0) }'

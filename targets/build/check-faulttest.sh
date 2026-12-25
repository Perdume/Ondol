#!/bin/bash
# 호스트 리눅스에서 faulttest의 모든 모드가 규약대로 끝나는지 본다.
# 쓰는 법: check-faulttest.sh <faulttest>
set -u
t=$(realpath "$1"); bad=0
want() { # 기대 종료 코드, 기대하는 마지막 줄(정규식), 인자...
    local rc=$1 last=$2 out got; shift 2
    out=$("$t" "$@" 2>&1); got=$?
    if [ $got = "$rc" ] && tail -n1 <<<"$out" | grep -Eqx -- "$last"; then echo "ok   $* -> $got"
    else echo "FAIL $* -> $got (기대 $rc): $out"; bad=1; fi
}
{
for m in null-read null-write kernel-read kernel-write noncanon text-write exec-data priv-cli priv-hlt priv-cr3 priv-out stack-overflow; do
    want 139 "about to fault: $m" $m
done
want 132 "about to fault: ud2" ud2
want 136 "about to fault: div0" div0
for a in 0 0xffffffff80000000 0xffff800000000000 ffff888000000000 0xffffffffff000000 0x900000000000 dead000000000000; do
    want 139 "about to fault: read" read $a
    want 139 "about to fault: write" write $a
    want 139 "about to fault: kernel-write" kernel-write $a
done
want 0 "ok" ok
want 0 "efault ok" efault
want 0 "probe fd=[0-9]+ pid=[0-9]+ freeram=[0-9]+ totalram=[0-9]+ procs=[0-9]+" probe "$t"
want 1 "probe FAIL open returned -2" probe /no/such/file
want 0 "spin done" spin 1
# spin은 거의 모든 시간을 유저 모드에서 보내야 한다: 1초에 시스콜 300번 아래
n=$(strace -f -o /dev/stdout "$t" spin 1 | grep -c '^[0-9]* *clock_gettime')
if [ "$n" -gt 2 ] && [ "$n" -lt 300 ]; then echo "ok   spin 1의 clock_gettime $n번"; else echo "FAIL spin 1의 clock_gettime $n번"; bad=1; fi
want 7 "SURVIVED" write 0x404000     # 자기 bss: 막히지 않는 주소면 살아남았다고 말해야 한다
want 7 "SURVIVED" read 0x400000
want 2 "usage: .*" ; want 2 "usage: .*" nope; want 2 "usage: .*" read; want 2 "usage: .*" read xyz; want 2 "usage: .*" ok extra
} 2>/dev/null
[ $bad = 0 ] && echo "모두 규약대로" || { echo "어긋난 것이 있음"; exit 1; }

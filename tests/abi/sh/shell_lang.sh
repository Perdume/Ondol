# The language itself: little kernel work, much memory and many small writes.
x=abcdef; echo ${#x} ${x%ef} ${x#ab} ${x/cd/__} ${x:2:3} ${y:-dflt} ${y:=set} $y ${x:+alt}; p=/a/b/c.tar.gz; echo ${p##*/} ${p%/*} ${p%%.*} ${p#*.}
echo $((2+3*4)) $((7/2)) $((-7/2)) $((7%3)) $((1<<10)) $((0xff)) $((010)) $((5>3&&2<1)) $((x1=5,x1+1)) $((3>2?10:20)); i=5; echo $((i++)) $i $((++i)) $((i+=3))
f() { local v=in; echo "$v $# $*"; return 5; }; v=out; f a 'b c'; echo $? $v; g() { echo "$@" | wc -w; }; g 1 2 3
case hello in h*o) echo match;; *) echo no;; esac; case 5 in [0-4]) echo low;; [5-9]) echo high;; esac; case x in a|x) echo either;; esac
for i in a b c; do [ $i = b ] && continue; echo $i; done; i=0; while :; do i=$((i+1)); [ $i -gt 3 ] && break; done; echo $i; until [ $i -eq 0 ]; do i=$((i-1)); done; echo $i
set -- one 'two three' four; echo $# "$2"; shift; echo "$1"; for a; do echo "<$a>"; done; echo "$*"; IFS=:; echo "$*"; unset IFS
a='x y  z'; echo $a "$a"; echo 'single $a' "double $a" \$a; echo "tab	quote\" back\\"; echo a\
b
touch q1 q2 q3 .hid; echo q*; echo q[12]; echo *.none; echo .h*; echo ?3; set -f; echo q*; set +f; echo {a,b}{1,2}; echo ~ | grep -c /
eval 'z=1; echo $z'; readonly r=1; (r=2); echo $?; unset z; echo "[$z]"; (set -u; echo $nope; echo unreachable); echo $?; (set -e; false; echo unreachable); echo $?
trap 'echo bye' EXIT; (trap 'echo sub bye' EXIT; echo in sub); trap - EXIT; trap 'echo got usr1' USR1; kill -USR1 $$; echo after
sh -c 'trap "echo term; exit 9" TERM; kill -TERM $$; echo no'; echo $?; trap '' TERM; sh -c 'kill -TERM $$; echo ignored survives'; trap - TERM
type echo cd ls sh nosuch f; command -v ls; alias ll='ls -l'; alias ll; unalias ll; hash -r; getopts ab: o -a -b val; echo $o; ( while getopts ab: o -a -b val; do echo "$o $OPTARG"; done )
[ a = a ] && [ a != b ] && [ 3 -lt 5 ] && [ -z "" ] && [ -n x ] && [ ! -e none ] && echo tests; [[ abc == a* ]] && echo pattern; [ 1 -eq x ]; echo $?
printf '%s\n' "$(echo 'nested "quotes"')"; echo "${x}" | { read v; echo "read $v"; }; read a b c <<X
1 2 3 4
X
echo "$c"; echo 'a:b:c' | { IFS=: read a b c; echo $b; }; echo 'back\slash' | { read v; echo $v; }; echo 'back\slash' | { read -r v; echo $v; }
s=; for i in $(seq 300); do s="$s$i,"; done; echo ${#s}; k=0; for i in $(seq 2000); do k=$((k+i)); done; echo $k; fib() { [ $1 -lt 2 ] && echo $1 || echo $(( $(fib $(($1-1))) + $(fib $(($1-2))) )); }; fib 9
export E=exported; sh -c 'echo $E'; E2=only sh -c 'echo $E2'; echo "[$E2]"; env -i A=1 /bin/busybox env; env | grep -c '^E='; ulimit -n; ulimit -s; pwd -P; cd /; cd - ; cd nowhere; echo $?
let q=3+4; echo $q; (echo $((1/0))); echo "still here $?"

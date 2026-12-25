# A tree of shells: each level starts two more and adds up what they say.
cat > t.sh <<'X'
n=$1; [ $n = 0 ] && { echo 1; exit; }
a=$(sh ./t.sh $((n-1))) ; b=$(sh ./t.sh $((n-1))); echo $((a+b))
X
sh ./t.sh 6
cat > p.sh <<'X'
n=$1; [ $n = 0 ] && { echo leaf; exit; }
sh ./p.sh $((n-1)) & sh ./p.sh $((n-1)) & wait
X
sh ./p.sh 5 | wc -l
s=x; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do s=$s$s; done; echo ${#s}; echo "$s" | wc -c; sh -c 'echo ${#1}' _ "$(echo $s | head -c 100000)"
seq 1 5000 | while read a; do echo $a; done | md5sum; seq 400 | xargs -n 1 echo | md5sum; seq 60 | xargs -n 1 -P 4 sh -c 'echo $0' | sort -n | md5sum

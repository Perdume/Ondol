# Pipelines, subshells, statuses.
seq 1000 | grep 7 | sort -rn | head -5
seq 100000 | wc -l; seq 100000 | sort -rn | tail -1; yes | head -3; yes abc | head -c 100000 | wc -c
cat /bin/busybox | cat | cat | cat | cmp - /bin/busybox && echo "same through four pipes"
true | false; echo $?; false | true; echo $?; set -o pipefail; false | true; echo $?; set +o pipefail
(exit 7); echo $?; (cd /; pwd); pwd; { echo a; echo b; } | wc -l
(echo out; echo err >&2) 2>/dev/null; (echo out; echo err >&2) 2>&1 >/dev/null; { echo x; exit 3; } | cat; echo $?
echo $(echo $(echo deep)); echo "$(seq 3)"; a=$(false); echo "status $?"; a=$(printf 'x\n\n\n'); echo "[$a]"
seq 5 | while read n; do echo -n "$n "; done; echo; seq 3 | (read a; read b; echo $b $a)
n=0; seq 5 | while read x; do n=$((n+x)); done; echo $n; n=0; while read x; do n=$((n+x)); done <<X
1
2
3
X
echo $n
yes | true; echo $?; yes 2>/dev/null | head -1 >/dev/null; echo $?; (yes; echo "yes ended $?" >&2) | head -1
sh -c 'kill -9 $$'; echo $?; sh -c 'kill -TERM $$'; echo $?; sh -c 'kill -SEGV $$'; echo $?; sh -c 'exit 300'; echo $?
nosuchcommand; echo $?; /tmp; echo $?; touch noexec; ./noexec; echo $?; ./none; echo $?
echo 'echo ran $0 $1' > script; chmod +x script; ./script arg; . ./script; sh script b
echo a > o; echo b >> o; cat < o; cat < none; echo $?; : > o; wc -c < o; echo hi > /no/dir; echo $?
set -C; echo c > o; echo $?; echo d >| o; cat o; set +C; exec 5> five; echo to five >&5; exec 5>&-; cat five; echo x >&5; echo $?
exec 6< five; read l <&6; echo "$l"; exec 6<&-; cat <<X | tr a-z A-Z
here $((6*7)) `echo old` "quoted"
X
cat <<'X'
no $expansion `here`
X
cat <<-X
	tabs gone
	X
for i in 1 2 3; do echo $i; done | (while read x; do echo "got $x"; done) > loop; cat loop
time -p true 2>&1 | cut -d' ' -f1; echo done | sh -c 'cat; cat'; sh -c 'echo $PPID' | grep -c '^[0-9]*$'

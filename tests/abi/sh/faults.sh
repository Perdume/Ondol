# Every way the fault program can die, and that the shell lives on.
faulttest ok; echo "$?"
for m in null-read null-write text-write exec-data ud2 div0 stack-overflow noncanon priv-cli priv-hlt priv-cr3 priv-out; do faulttest $m; echo "$m $?"; done
for a in ffffffff80000000 ffff800000000000 ffff888000000000 ffffffffffffffff; do faulttest read $a; echo $?; faulttest write $a; echo $?; done
faulttest efault; echo $?; faulttest nonsense >/dev/null 2>&1; echo $?; faulttest null-read | cat > o; echo $?; cat o; (faulttest null-read); echo $?; faulttest spin 1; echo "spin $?"

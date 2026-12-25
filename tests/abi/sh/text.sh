# Text applets on fixed input.
seq 1 20 > n; printf 'pear 3\napple 10\nfig 2\napple 9\nkiwi 2\n' > f
sort f; sort -r f; sort -k2n f; sort -k2,2n -k1,1r f; sort -u -k1,1 f; sort -t' ' -k2 f
sort -n n -r | head -3; sort -c n; echo "rc $?"
uniq -c f; cut -d' ' -f1 f | sort | uniq -c; cut -d' ' -f1 f | sort | uniq -d
head -3 n; tail -3 n; tail -n +18 n; head -c 5 n; echo; tail -c 6 n
cut -c2-4 f; cut -d' ' -f2 --output-delimiter=, f; printf 'a:b:c\n' | cut -d: -f1,3
tr a-z A-Z < f; tr -d aeiou < f; echo aabbcc | tr -s a-c; echo hello | tr '[:lower:]' '[:upper:]'
wc f; wc -l < f; wc -L f; nl f; nl -ba n | tail -1
paste n f | head -4; paste -s -d, n; paste -d'|' f f | head -2
grep apple f; grep -v apple f; grep -c a f; grep -n i f; grep -i APPLE f; grep -o '[0-9]*' f
grep -E '^(fig|kiwi)' f; grep -w 1 n; grep -q zzz f; echo "rc $?"; grep x none; echo "rc $?"
grep -A1 -B1 fig f; grep -l apple f n; grep -L apple f n; grep -F '.' f; grep -m1 apple f; grep -x 'fig 2' f
fold -w 5 f | head -5; rev f; tac f; expand f | head -1; printf 'a\tb\n' | expand -t4; printf 'a       b\n' | unexpand -a | od -c
comm -12 n n | wc -l; printf '1\n3\n' > a; printf '2\n3\n' > b; comm a b
echo 'one  two' | awk '{ print $2, $1 }'; column 2>/dev/null; seq 5 -1 1 | tr '\n' ' '; echo; seq 0 0.5 2
printf '%5d|%-5s|%05.1f|%x|%o|%c|%%\n' 42 ab 3.14159 255 8 xyz; printf '%s\n' a b c; printf '%b\n' 'a\tb'
basename /a/b/c.txt .txt; dirname /a/b/c.txt; expr 3 + 4 \* 2; expr length hello; expr abc : 'a\(.\)c'
factor 360 97 1001; cal 2 2024; shuf -i 1-10 | sort -n | xargs; strings -n 4 /bin/busybox | grep -c BusyBox | grep -q '^0' ; echo $?
echo hi | tee t1 t2; cat t1 t2; echo more | tee -a t1; cat t1; cat -n t1; cat -A t1; cat - t1 < t2
split -l 7 n s.; wc -l s.*; tsort 2>/dev/null; printf 'a\r\nb\r\n' | dos2unix | od -c; echo abc | hexdump -C; echo abc | xxd; echo abc | xxd -p | xxd -r -p
echo 'some text' | od -An -tx1; echo 'some text' | od -c; printf '\1\2\3\4\5\6\7\10' | od -tx2; printf '\1\2\3\4\5\6\7\10' | od -td4 -An

printf 'alpha one\nbeta two\ngamma three\ndelta four\n' > f
sed 's/a/A/' f; sed 's/a/A/g' f; sed -n '2,3p' f; sed '2d' f; sed '/beta/,/delta/d' f; sed '$!d' f
sed -E 's/(\w+) (\w+)/\2 \1/' f; sed 's/one/&&/;s/two/[&]/' f; sed -n '/gam/{s/a/X/2;p}' f
sed '1i top' f; sed '1a after' f; sed '2c changed' f; sed 'y/abc/xyz/' f; sed '1!G;h;$!d' f; sed -n '$=' f
sed 'N;s/\n/ + /' f; sed -e ':a' -e 'N;$!ba' -e 's/\n/,/g' f; sed -i 's/alpha/ALPHA/' f; cat f; sed 's/x*/-/g' f | head -1
sed '/two/w out' f > /dev/null; cat out; sed '2q' f; sed 's|/|\\|g' <<X
/usr/bin
X
awk '{ print NR, NF, $1 }' f; awk 'END { print NR }' f; awk -F'e' '{ print $2 }' f
awk '/t/ { n++ } END { print n }' f; awk '{ s = s substr($1, 1, 1) } END { print s, length(s), toupper(s) }' f
awk 'BEGIN { for (i = 0; i < 5; i++) a[i] = i * i; for (i = 4; i >= 0; i--) printf "%d ", a[i]; print "" }'
awk 'BEGIN { print 1/3, 2^10, 7 % 3, int(-3.7), sqrt(2), exp(1), sin(1), atan2(0, -1) }'
awk 'BEGIN { printf "%.10g %e %5.2f|%-8s|%08d\n", 3.14159265358979, 12345.678, 2.5, "ab", 42 }'
awk 'BEGIN { print index("hello", "ll"), match("foobar", /o+/), RSTART, RLENGTH; s = "a-b-c"; n = split(s, p, "-"); print n, p[3]; gsub(/-/, "+", s); print s }'
awk 'BEGIN { print length("한글"), substr("abcdef", 2, 3), tolower("ABC"); print 0.1 + 0.2, 1e6, 1e20, 100000000000 }'
awk 'BEGIN { "echo from a command" | getline x; print x; while (("seq 3") | getline y) t += y; print t; print "c\nb\na" | "sort"; close("sort"); print system("exit 3") }'
awk 'function f(n) { return n < 2 ? n : f(n-1) + f(n-2) } BEGIN { print f(18) }'
awk -v x=5 'BEGIN { print x + 1; print ENVIRON["HOME"]; exit 4 }'; echo "rc $?"
seq 100 | awk '{ s += $1; if ($1 % 10 == 0) c[$1 % 3]++ } END { print s; for (k = 0; k < 3; k++) print k, c[k] }'
awk '{ print > ("part" NR) } END { close("part1"); getline l < "part1"; print "back", l }' f; cat part3
echo 'a,b;c' | awk -F'[,;]' '{ OFS = "-"; $1 = $1; print }'; awk 'BEGIN { RS = "" } { print NR ": " $1 }' <<X
p1 x
y

p2 z
X

seq 30 > a; sed 's/^5$/five/; 12d; 20a inserted' a > b; diff a b; echo "rc $?"; diff -u a b | tail -n +3; diff -q a b; diff a a; echo "rc $?"; diff a none; echo "rc $?"
diff -u a b > p; wc -l < p
mkdir x y; echo 1 > x/f; echo 2 > y/f; echo only > x/g; diff -r x y | grep -v '^diff'; diff -rq x y; printf 'no newline' > n1; printf 'no newline\n' > n2; diff n1 n2
diff -b n1 n2 | wc -l; bc <<X
scale=20; 1/3; 2^100; s=0; for (i=1;i<=100;i++) s+=i; s; sqrt(2)
X
echo '3 4 + 2 * p' | dc; echo '100 k 2 v p' | dc

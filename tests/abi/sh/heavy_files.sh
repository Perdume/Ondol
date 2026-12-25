# timeout 300
# Many files, deep trees, large files; sums at the end.
mkdir m; i=0; while [ $i -lt 400 ]; do echo "file $i" > m/f$i; i=$((i+1)); done; ls m | wc -l; cat m/* | md5sum; ls m | sort | md5sum
i=0; while [ $i -lt 400 ]; do rm m/f$i; i=$((i+3)); done; ls m | wc -l; cat $(ls m/* | sort) | md5sum; mv m n; rm -r n; ls -a | wc -l
d=.; for i in 1 2 3 4 5 6 7 8 9 10 11 12; do d=$d/dir$i; done; mkdir -p $d; echo bottom > $d/x; cat dir1/dir2/dir3/dir4/dir5/dir6/dir7/dir8/dir9/dir10/dir11/dir12/x; du -a dir1 | wc -l; rm -r dir1
for i in 1 2 3 4 5 6 7 8; do cat /bin/busybox; done > big; wc -c < big; md5sum < big; cp big big2; cmp big big2 && echo same; mv big2 big3; md5sum < big3; tail -c 1000000 big3 | md5sum
dd if=big of=big bs=64k count=20 skip=40 conv=notrunc 2>/dev/null; md5sum < big; rm big big3; sync; ls | wc -l
seq 200000 | tee nums | md5sum; shuf nums | sort -n | cmp - nums && echo sorted; split -l 20000 nums p.; cat p.* | cmp - nums && echo parts; rm p.* nums
for k in 1 2 3 4; do (j=0; while [ $j -lt 60 ]; do echo "$k $j" > c$k.$j; mv c$k.$j e$k.$j; j=$((j+1)); done) & done; wait; ls | wc -l; cat e* | sort | md5sum; rm e*; ls | wc -l
i=0; while [ $i -lt 200 ]; do echo $i >> log; i=$((i+1)); done; md5sum < log; i=0; while [ $i -lt 100 ]; do echo $i > same; i=$((i+1)); done; cat same

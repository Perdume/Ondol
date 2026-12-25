# timeout 180
mkdir -p src/sub; seq 2000 > src/n; head -c 100000 /bin/busybox > src/bin; echo x > src/sub/x; ln -s n src/l; ln src/n src/h; chmod 751 src/n; touch src/empty; touch -d '2020-01-02 03:04:05' src/n src/sub/x
sum() { (cd $1 && find . -type f | sort | xargs md5sum; find . -type l | sort | xargs -n1 readlink; stat -c '%a %h' n; stat -c %Y sub/x) | md5sum; }
sum src; tar cf a.tar src; tar tf a.tar | sort; mkdir o1; tar xf a.tar -C o1; sum o1/src
for z in z j J; do case $z in J) tar cf - src | gzip > t.$z; tar xzf t.$z -O src/bin | md5sum;; *) tar c${z}f t.$z src; mkdir o$z; tar x${z}f t.$z -C o$z; sum o$z/src;; esac; done
tar cf - src | tar xf - -C / -O src/sub/x; tar tvf a.tar src/bin | awk '{ print $1, $3 }'
gzip -c src/bin | gunzip | cmp - src/bin && echo gzip; bzip2 -c src/bin | bunzip2 | cmp - src/bin && echo bzip2; cp src/bin b; gzip b; ls b*; gzip -t b.gz && gunzip b.gz; cmp b src/bin && echo back
echo not gzip | gunzip; echo "rc $?"; gzip -c src/bin > g; head -c 5000 g | gunzip >/dev/null; echo "rc $?"
(cd src; find . | sort | cpio -o -H newc 2>/dev/null) > c.cpio; mkdir oc; (cd oc; cpio -idm 2>/dev/null < ../c.cpio); sum oc; cpio -t < c.cpio 2>/dev/null | sort
md5sum src/bin; sha1sum src/bin; sha256sum src/bin; sha512sum src/bin | cut -c1-40; sha3sum src/bin | cut -c1-40; cksum src/bin; sum src/bin 2>/dev/null | wc -l
md5sum src/n src/bin > sums; md5sum -c sums; echo y >> src/n; md5sum -c sums; echo "rc $?"
base64 src/bin | md5sum; base64 src/bin | base64 -d | cmp - src/bin && echo base64; uuencode x < src/bin | uudecode -o u; cmp u src/bin && echo uu
tar xf none.tar; echo "rc $?"; tar tf src/bin >/dev/null 2>&1; echo "rc $?"

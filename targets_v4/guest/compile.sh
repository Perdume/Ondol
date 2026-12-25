# compile.sh DIR: tcc compiles itself, again and again: once before the others are there, all the time
# while they fill the memory, and three times after DIR/go.  Prints how many different results there were.
n=0 after=0
while [ $after -lt 3 ]; do
  [ -e $1/go ] && after=$((after+1))
  sh /verify/build.sh /bin/tcc /tmp/tcc_out || exit 1
  sha256sum < /tmp/tcc_out >> /data/tcc.sums
  n=$((n+1))
  [ $n = 1 ] && : > $1/tcc
done
sort -u /data/tcc.sums
rm /data/tcc.sums /tmp/tcc_out

# base.sh: the fingerprint of the lower layer: contents, names, rights, sizes and times
cd /data/base
find . | sort | xargs stat -c '%n %f %u %g %s %Y %h' | sha256sum
find . -type f | sort | xargs sha256sum | sha256sum

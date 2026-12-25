# Copying, moving, removing, listing.
mkdir -p a/b/c/d; echo one > a/1; echo two > a/b/2; echo three > a/b/c/3
ls -R a
cp a/1 copy; cat copy
cp -r a z; find z | sort
cp -r a z; find z | sort
cp a/1 a/b/2 a/b/c/3 z; ls z
cp a/1 a/b/2 nowhere; echo "rc $?"
cp nofile x; echo "rc $?"
cp a x; echo "rc $?"
cp a/1 a/1; echo "rc $?"
mv copy moved; ls copy moved; echo "rc $?"
mv moved a/b; cat a/b/moved
mv a/b a/bb; find a | sort
mv a/bb a/bb/c; echo "rc $?"
rm a; echo "rc $?"
rm a/none; echo "rc $?"
rm -f a/none; echo "rc $?"
rm -r z a; ls
mkdir x; rmdir x; rmdir x; echo "rc $?"
mkdir x; mkdir x; echo "rc $?"
mkdir -p x/y/z x/y/z; rmdir -p x/y/z; ls
touch t; ls -l t | cut -d' ' -f1
chmod 640 t; ls -l t | cut -c1-10
chmod u+x,g-r,o=rwx t; stat -c '%a %A %s %h %F %U %G' t
chmod a=r t; stat -c %a t
ln t hard; ln -s t soft; stat -c '%h %F' t soft
readlink soft; readlink -f soft; realpath soft
ln -s t soft; echo "rc $?"
ln -sf hard soft; readlink soft
cp -a soft kept; readlink kept
cp -P soft kept2; readlink kept2
cp soft followed; stat -c %F followed
ls -F; ls -1 | wc -l; ls -a | head -2

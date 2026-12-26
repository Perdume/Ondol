#!/bin/sh
# build.sh OUT.exe: always the same bytes from the same source and compiler.
out=$(realpath -m "$1") && cd "$(dirname "$0")" &&
exec x86_64-w64-mingw32-gcc -std=gnu11 -O2 -s -static -Wall -Wextra -Werror -municode -Wl,--no-insert-timestamp -o "$out" g17w_attack.c -ladvapi32 -luser32 -lgdi32 -lshell32

mkdir -p d/e/f; for i in 1 2 3; do echo $i > d/f$i.txt; echo $i$i > d/e/g$i.c; done; ln -s f1.txt d/link; touch d/e/f/empty
find d | sort
find d -type f -name '*.txt' | sort
find d -type d | sort; find d -type l
find d -size -1 -type f | sort; find d -empty | sort
find d -maxdepth 1 | sort; find d -mindepth 2 -name 'g*' | sort
find d -name '*.c' -exec cat {} \; | sort
find d -name '*.c' -exec echo {} + | tr ' ' '\n' | sort
find d -type f ! -name '*.txt' -a ! -name '*.c'
find d \( -name f1.txt -o -name g2.c \) -print | sort
find d -type f | sort | xargs cat
find d -name '*.txt' -print0 | sort -z | xargs -0 -n 1 echo item
echo a b c d e | xargs -n 2; echo a b c | xargs -I% echo "<%>"
seq 3000 | xargs | wc -c; seq 20000 | xargs echo | wc -w
printf 'x\n' | xargs false; echo "rc $?"
find d -name 'f*.txt' -delete; find d | sort
find d -perm 644 -type f | sort; find none; echo "rc $?"
find d -depth | tail -1; find d -name e -prune -o -print | sort
find / -maxdepth 1 -name tmp

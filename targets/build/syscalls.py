#!/usr/bin/env python3
"""strace -f 기록 여러 개에서 (시스콜, 부른 횟수, 나온 오류)를 모아 표로 찍는다.
쓰는 법: syscalls.py 이름=기록파일[,기록파일...] ..."""
import collections, re, sys


def lines(paths):
    for path in paths.split(","):
        started = False  # strace, chroot, unshare 자신이 부른 것은 세지 않는다
        for line in open(path, errors="replace"):
            started = started or re.search(r'execve\("/bin/(busybox|sqlite3|faulttest)"', line)
            if started:
                yield line


seen = collections.defaultdict(lambda: collections.defaultdict(collections.Counter))
names = []
for arg in sys.argv[1:]:
    name, path = arg.split("=", 1)
    names.append(name)
    for line in lines(path):
        m = re.match(r"(?:\d+\s+)?(?:<\.\.\. (\w+) resumed>|(\w+)\()", line)
        if not m:
            continue
        call = m.group(1) or m.group(2)
        if m.group(2):
            seen[call][name]["calls"] += 1
        e = re.search(r"= -1 (E\w+)", line)
        if e:
            seen[call][name][e.group(1)] += 1
print("| 시스콜 | " + " | ".join(names) + " | 나온 오류 |")
print("|---|" + "---|" * (len(names) + 1))
for call in sorted(seen):
    errs = sorted({e for n in names for e in seen[call][n]} - {"calls"})
    print(f"| {call} | " + " | ".join(str(seen[call][n]["calls"] or "") for n in names) + f" | {', '.join(errs)} |")

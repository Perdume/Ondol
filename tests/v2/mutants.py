#!/usr/bin/env python3
"""tlbtest.c와 shmtest.c에 "고장 난 커널이 하는 짓"을 한 군데씩 흉내 내어 빌드하고, 이 기계의 리눅스에서 모두 FAIL이 나는지 본다.

    mutants.py [이름 ...]

커널 자체를 고장 내는 쪽은 broken_linux.py. 필요한 것: musl-gcc, 코어 4개.
"""
import os
import re
import subprocess
import sys
import tempfile

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../targets_v2")
A_CALL = "        int e = p.kind == UNMAP"
SHADOW = '''static int shadow(void)
{
    char other[300];
    snprintf(other, sizeof other, "%s.shadow", path);
    int fd = open(other, O_RDWR | O_CREAT, 0600);
    if (fd < 0 || ftruncate(fd, FILE_LEN)) die("shadow");
    return fd;
}
static struct shared *map_file('''
# 이름: (파일, 서브테스트, [(찾을 것, 바꿀 것)], 나와야 하는 말, 앞에 붙일 명령)
MUTANTS = {
    "mprotect가 비우기 전에 돌아옴": ("tlbtest", "a", [(A_CALL, "        put(&a_revoked, r);\n" + A_CALL)], "late=", []),
    "mprotect가 아무것도 안 함": ("tlbtest", "a", [(": mprotect(at, p.n * PAGE, p.kind == NONE ? PROT_NONE : PROT_READ)", ": 0")], "late=", []),
    "mprotect가 첫 쪽만 바꿈": ("tlbtest", "a", [(": mprotect(at, p.n * PAGE, p.kind", ": mprotect(at, PAGE, p.kind")], "late=", []),
    "라운드 하나를 새로 끼우지 않음": ("tlbtest", "b", [("        map(area, n * PAGE,", "        if (r != 150) map(area, n * PAGE,")], "not zero", []),
    "새 페이지가 보이기 전에 배리어": ("tlbtest", "b", [("        map(area, n * PAGE,", "        for (u32 i = 0; i < n; i++) put(&b_pub[i], r);\n        map(area, n * PAGE,")], "stale=", []),
    "코어 하나": ("tlbtest", "c", [], "cpus=1 ", ["taskset", "-c", "0"]),
    "코어 둘": ("tlbtest", "c", [], "cpus=2 ", ["taskset", "-c", "0,1"]),
    "카운터가 원자가 아님": ("tlbtest", "c", [("__atomic_fetch_add(&c_add, 1, __ATOMIC_RELAXED)", "(*(volatile u64 *)&c_add)++")], "atomic=", []),
    "뮤텍스가 서로 막지 않음": ("tlbtest", "c", [("        pthread_mutex_lock(&c_lock);\n        c_plain++", "        (*(volatile u64 *)&c_plain)++"), ("        pthread_mutex_unlock(&c_lock);\n", "")], "mutex=", []),
    "핑퐁이 사적 매핑": ("shmtest", "pingpong", [("PROT_WRITE, flags, fd", "PROT_WRITE, MAP_PRIVATE | (flags & 0), fd")], "timeout", []),
    "자식만 사적 매핑": ("shmtest", "pingpong", [("play(map_file(open_file(O_RDWR), MAP_SHARED), 1)", "play(map_file(open_file(O_RDWR), MAP_PRIVATE), 1)")], "timeout", []),
    "매핑끼리는 같지만 read()와 다름": ("shmtest", "read", [("static struct shared *map_file(", SHADOW), ("PROT_WRITE, flags, fd", "PROT_WRITE, flags, flags == MAP_SHARED ? shadow() : fd")], r"read\(\) after ping-pong", []),
    "write()가 매핑에 안 보임": ("shmtest", "read", [("static struct shared *map_file(", SHADOW), ("pwrite(fd, want + at", "pwrite(shadow(), want + at")], "after write", []),
    "락이 범위를 안 봄": ("shmtest", "lock", [(".l_start = at, .l_len = len };\n    int r;", ".l_start = 0 * at, .l_len = 0 * len };\n    int r;")], "step 7", []),
    "읽기 락을 함께 못 잡음": ("shmtest", "lock", [("{ .l_type = (short)type, ", "{ .l_type = type == F_RDLCK ? F_WRLCK : (short)type, ")], "step", []),
    "락이 서로 막지 않음(경합)": ("shmtest", "lock", [("if (i % 2) lock_op(fd, F_SETLKW, F_WRLCK, 8, 8);\n        else while (lock_op(fd, F_SETLK, F_WRLCK, 8, 8)) sched_yield();", "sched_yield();")], "contended=", []),
    "죽은 프로세스의 락이 남음": ("shmtest", "lock", [("        } else if (kill(kids[0], SIGKILL)) {", "        } else if (spawn(2) == 0) {\n            lock_op(fd, F_SETLKW, F_WRLCK, 0, 128);\n            for (;;) pause();\n        } else if (usleep(20000), kill(kids[0], SIGKILL)) {"), ("        /* 거둔 직후", "        usleep(20000);\n        /* 거둔 직후")], "still held after its owner was killed", []),
}


def main():
    names, bad = sys.argv[1:] or list(MUTANTS), 0
    with tempfile.TemporaryDirectory() as tmp:
        for name in names:
            prog, sub, edits, want, pre = MUTANTS[name]
            with open("%s/%s.c" % (SRC, prog)) as f:
                text = f.read()
            for old, new in edits:
                if text.count(old) != 1:
                    sys.exit("%s: %r가 소스에 %d번 있음" % (name, old, text.count(old)))
                text = text.replace(old, new)
            with open(tmp + "/m.c", "w") as f:
                f.write(text)
            subprocess.run(["musl-gcc", "-std=gnu11", "-O2", "-w", "-static", "-no-pie", "-fno-pie", "-fno-stack-protector",
                            "-o", tmp + "/m", tmp + "/m.c", "-pthread"], check=True)
            args = ["-t", "60" if sub == "c" else "4"] + (["-d", tmp] if prog == "shmtest" else []) + [sub]
            r = subprocess.run(pre + [tmp + "/m"] + args, stdout=subprocess.PIPE, timeout=90)
            out = r.stdout.decode()
            caught = r.returncode == 1 and re.search("^%s %s: FAIL .*%s" % (prog, sub, want), out, re.M) and out.endswith(prog + ": FAIL\n")
            bad += not caught
            print("%s %s: %s" % ("잡음  " if caught else "놓침  ", name, out.split("\n")[0]), flush=True)
    print("%d/%d 잡음" % (len(names) - bad, len(names)))
    return bad != 0


if __name__ == "__main__":
    sys.exit(main())

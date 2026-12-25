/* Ondol G7용 시험: 공유 mmap, 페이지 캐시와의 일관성, POSIX 바이트 범위 락.
 * 규약: docs/CONTRACT_V2.md 4절.
 *
 *     shmtest [-t 초] [-d 폴더] [pingpong|read|lock ...]
 *
 * pingpong  두 프로세스가 같은 파일을 따로 MAP_SHARED로 매핑하고, 시스콜 없이 메모리만으로 10,000번 왕복.
 * read      그 내용이 read()로도 같고, write()한 것이 매핑에서 바로 보이고, 그 반대도 된다.
 * lock      fcntl 락의 충돌, 범위, 나누기, 주인. 잡은 쪽이 SIGKILL로 죽으면 커널이 거둔다.
 *
 * lock은 공유 메모리를 쓰지 않고 파이프로만 순서를 맞춘다. 락 탓인지 mmap 탓인지 바로 갈리도록. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NAME "shmtest"
#define PAGE 4096

typedef uint64_t u64;
typedef uint32_t u32;
typedef unsigned char u8;

#define get(p) __atomic_load_n(p, __ATOMIC_ACQUIRE)
#define put(p, v) __atomic_store_n(p, v, __ATOMIC_RELEASE)

/* ---------- 알림, 시간 제한, 자식 ---------- */

static const char *sub = "?";
static const char *volatile phase = "start";
static volatile u32 round_now;
static const char *dir = "/tmp";
static char path[256];

static pid_t kids[4];   /* 이 서브테스트가 만든 프로세스 */
static int why[2] = { -1, -1 }; /* 자식이 실패한 까닭을 적는 파이프 */
static int is_kid;

static void put_line(const char *head, const char *msg, size_t n)
{
    char b[600];
    int k = snprintf(b, sizeof b, NAME " %s: %s%.*s\n", sub, head, (int)n, msg);
    if (write(1, b, (size_t)k) < 0) _exit(1);
}
static _Noreturn void end_failed(const char *msg, size_t n)
{
    put_line("FAIL ", msg, n);
    for (u32 i = 0; i < sizeof kids / sizeof *kids; i++) if (kids[i] > 0) kill(kids[i], SIGKILL);
    if (*path) unlink(path);
    _exit(1);
}
/* 실패로 끝낸다. 자식이면 까닭을 부모에게 넘기고, 한 줄은 부모가 찍는다. */
static _Noreturn void die(const char *fmt, ...)
{
    char b[400];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof b - 1) n = sizeof b - 1;
    if (!is_kid) end_failed(b, (size_t)n);
    if (write(why[1], b, (size_t)n) < 0) {}
    _exit(1);
}
static void ok(const char *fmt, ...)
{
    char b[400];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    put_line("ok ", b, (size_t)n);
}
static void on_alarm(int s) { (void)s; die("timeout in %s, round %u", phase, round_now); }
static void on_fault(int s, siginfo_t *si, void *c)
{
    (void)c;
    die("signal %d (si_code %d) at %p in %s, round %u", s, si->si_code, si->si_addr, phase, round_now);
}
/* 부모가 시스콜 없는 고리를 도는 동안에도 자식의 실패를 바로 안다. */
static void on_child(int s)
{
    char b[400];
    int e = errno;
    (void)s;
    ssize_t n = read(why[0], b, sizeof b);
    if (n > 0) end_failed(b, (size_t)n);
    errno = e;
}

static pid_t spawn(int slot)
{
    pid_t p = fork();
    if (p < 0) die("fork errno %d", errno);
    if (p == 0) {
        is_kid = 1;
        signal(SIGCHLD, SIG_DFL);
        alarm(3600); /* 부모가 먼저 끝내 준다. 부모까지 사라졌을 때만 울린다. */
        return 0;
    }
    return kids[slot] = p;
}
static int reap(int slot)
{
    int st = -1;
    pid_t p;
    while ((p = waitpid(kids[slot], &st, 0)) < 0 && errno == EINTR) {}
    if (p != kids[slot]) die("waitpid errno %d", errno);
    kids[slot] = 0;
    return st;
}
static void reap_ok(int slot)
{
    int st = reap(slot);
    on_child(0);
    if (st) die("child ended with status %#x in %s", st, phase);
}

static int open_file(int flags)
{
    int fd = open(path, flags | O_CLOEXEC, 0600);
    if (fd < 0) die("open errno %d", errno);
    return fd;
}
static void create(size_t size)
{
    snprintf(path, sizeof path, "%s/shmtest.%d", dir, (int)getpid());
    int fd = open_file(O_RDWR | O_CREAT | O_TRUNC);
    if (ftruncate(fd, (off_t)size)) die("ftruncate errno %d", errno);
    close(fd);
}

static u64 mix(u64 x)
{
    x += 0x9e3779b97f4a7c15UL;
    x = (x ^ x >> 30) * 0xbf58476d1ce4e5b9UL;
    x = (x ^ x >> 27) * 0x94d049bb133111ebUL;
    return x ^ x >> 31;
}

/* ---------- 공유 파일의 모양 ---------- */

#define ROUNDS 10000
/* 0쪽: 차례. 1~40쪽: 왕복마다 양쪽이 하나씩 적는 기록. 41쪽부터: read, write와 섞어 쓰는 자리.
 * 끝은 페이지 가운데에서 잘린다. */
#define LOG_PAGES 40
#define MIX_AT ((1 + LOG_PAGES) * PAGE)
#define MIX_LEN (8 * PAGE + 777)
#define FILE_LEN (MIX_AT + MIX_LEN)
_Static_assert(ROUNDS * 2 * 8 <= LOG_PAGES * PAGE, "log fits");

struct shared {
    _Alignas(64) u32 turn; /* 짝수면 부모, 홀수면 자식 차례 */
    _Alignas(64) u32 step;
    _Alignas(64) u64 bye;
    _Alignas(PAGE) u64 log[LOG_PAGES * PAGE / 8];
    u8 mix[MIX_LEN];
};
_Static_assert(__builtin_offsetof(struct shared, mix) == MIX_AT, "layout");

static struct shared *map_file(int fd, int flags)
{
    void *p = mmap(0, FILE_LEN, PROT_READ | PROT_WRITE, flags, fd, 0);
    if (p == MAP_FAILED) die("mmap(MAP_SHARED) errno %d", errno);
    return p;
}

/* 한쪽의 10,000번. 고리 안에는 시스콜이 하나도 없다. */
static void play(struct shared *s, u32 me)
{
    for (u32 i = 0; i < ROUNDS; i++) {
        u32 t = 2 * i + me;
        round_now = i;
        while (get(&s->turn) != t) __builtin_ia32_pause();
        /* 상대가 차례를 넘기기 전에 적은 것이 보여야 한다. */
        if (t && s->log[t - 1] != mix(t - 1)) die("round %u: the other side's write is not visible", i);
        s->log[t] = mix(t);
        put(&s->turn, t + 1);
    }
}
static void pingpong(void)
{
    create(FILE_LEN);
    phase = "ping-pong";
    if (spawn(0) == 0) {
        /* 물려받은 매핑이 아니라 스스로 열고 매핑한 것으로 */
        play(map_file(open_file(O_RDWR), MAP_SHARED), 1);
        _exit(0);
    }
    struct shared *s = map_file(open_file(O_RDWR), MAP_SHARED);
    play(s, 0);
    while (get(&s->turn) != 2 * ROUNDS) __builtin_ia32_pause();
    phase = "ping-pong exit";
    reap_ok(0);
    if (munmap(s, FILE_LEN)) die("munmap errno %d", errno);
}
static void test_pingpong(void)
{
    pingpong();
    unlink(path);
    ok("rounds=%d", ROUNDS);
}

/* ---------- read: 매핑과 read, write가 같은 내용을 본다 ---------- */

static u8 want[FILE_LEN], buf[FILE_LEN]; /* want: 파일에 있어야 하는 내용(모형) */
static u64 compared;

static void same(const void *got, size_t at, size_t n, const char *what)
{
    const u8 *g = got;
    for (size_t i = 0; i < n; i++)
        if (g[i] != want[at + i])
            die("%s: byte %zu is %#x instead of %#x (step %u)", what, at + i, g[i], want[at + i], round_now);
    compared += n;
}
static void same_read(int fd, size_t at, size_t n, const char *what)
{
    ssize_t r = pread(fd, buf, n, (off_t)at);
    if (r != (ssize_t)n) die("%s: pread(%zu, %zu) returned %zd errno %d", what, at, n, r, errno);
    same(buf, at, n, what);
}
/* 파일 전체를 read()로, 페이지와 안 맞는 크기로 나눠 읽는다. */
static void same_file(int fd, const char *what)
{
    size_t at = 0;
    ssize_t n;
    if (lseek(fd, 0, SEEK_SET)) die("lseek errno %d", errno);
    while ((n = read(fd, buf, 5000)) > 0) {
        if (at + (size_t)n > FILE_LEN) die("%s: the file grew", what);
        same(buf, at, (size_t)n, what);
        at += (size_t)n;
    }
    if (n < 0 || at != FILE_LEN) die("%s: read stopped at %zu of %d, errno %d", what, at, FILE_LEN, n < 0 ? errno : 0);
}

#define STEPS 400
/* k번째 걸음에 바뀌는 자리와 내용. 두 프로세스가 똑같이 계산해 모형에 적는다. */
static size_t change(u32 k, size_t *at)
{
    static const u32 lens[] = { 1, 8, 100, PAGE, 6000, 3, 2 * PAGE + 5, 700 };
    size_t n = lens[mix(k) % 8];
    *at = MIX_AT + mix(k + 1000000) % (MIX_LEN - n + 1);
    if (n == PAGE) *at = MIX_AT + mix(k + 2000000) % (MIX_LEN / PAGE) * PAGE; /* 딱 한 페이지 */
    for (size_t i = 0; i < n; i++) want[*at + i] = (u8)mix((u64)k << 32 | i);
    return n;
}
/* 걸음마다 한쪽이 매핑이나 pwrite로 고치고, 양쪽이 매핑과 pread로 확인한다.
 * step은 자식이 준비되면 1, 그 뒤 걸음마다 고침, 상대가 확인함, 넘어감으로 셋씩 는다. */
static void coherence(struct shared *s, int fd, u32 me)
{
    u8 *m = (u8 *)s;
    for (u32 k = 0; k < STEPS; k++) {
        size_t at, n = change(k, &at);
        u32 base = 3 * k + 1, mine = k % 2 == me, by_store = k / 2 % 2, read_first = k / 4 % 2;
        round_now = k;
        if (mine) {
            while (get(&s->step) != base) __builtin_ia32_pause();
            if (by_store) memcpy(m + at, want + at, n);
            else if (pwrite(fd, want + at, n, (off_t)at) != (ssize_t)n) die("pwrite errno %d", errno);
            put(&s->step, base + 1);
        } else {
            while (get(&s->step) != base + 1) __builtin_ia32_pause();
        }
        const char *by_map = by_store ? "mapping after a store in a mapping" : "mapping after write()";
        const char *by_read = by_store ? "read() after a store in a mapping" : "read() after write()";
        /* 읽는 순서도 바꾼다. read가 캐시를 고쳐 놓아 매핑의 잘못을 가리지 않도록. */
        if (read_first) same_read(fd, at, n, by_read);
        same(m + at, at, n, by_map);
        if (!read_first) same_read(fd, at, n, by_read);
        /* 둘 다 확인한 다음에 넘어간다. 다음에 고칠 쪽은 늘 상대다. */
        if (mine) {
            while (get(&s->step) != base + 2) __builtin_ia32_pause();
            put(&s->step, base + 3);
        } else {
            put(&s->step, base + 2);
        }
    }
}
static void model(u32 off, u64 v, size_t n) { memcpy(want + off, &v, n); }

static void test_read(void)
{
    pingpong();
    model(__builtin_offsetof(struct shared, turn), 2 * ROUNDS, 4);
    for (u32 i = 0; i < 2 * ROUNDS; i++) model(PAGE + i * 8, mix(i), 8);

    phase = "read() after ping-pong";
    int fd = open_file(O_RDWR);
    struct shared *s = map_file(fd, MAP_SHARED);
    same_file(fd, "read() after ping-pong");
    same(s, 0, FILE_LEN, "new mapping after ping-pong");

    phase = "mapping against read() and write()";
    if (spawn(0) == 0) {
        int f = open_file(O_RDWR);
        struct shared *t = map_file(f, MAP_SHARED);
        same(t, 0, FILE_LEN, "child's mapping");
        put(&t->step, 1);
        coherence(t, f, 1);
        /* fork로 물려받은 매핑도 같은 페이지다. */
        same(s->mix, MIX_AT, MIX_LEN, "inherited mapping");
        put(&s->bye, mix(77));
        _exit(0);
    }
    coherence(s, fd, 0);
    reap_ok(0);
    model(__builtin_offsetof(struct shared, step), 3 * STEPS + 1, 4);
    model(__builtin_offsetof(struct shared, bye), mix(77), 8);

    phase = "whole file";
    same(s, 0, FILE_LEN, "mapping at the end");
    same_file(fd, "read() before msync");
    /* 매핑의 끝 뒤, 마지막 페이지의 남는 자리에 쓴 것은 파일에 들어가지 않는다. */
    ((u8 *)s)[FILE_LEN] = 0x5a;
    if (msync(s, FILE_LEN, MS_SYNC)) die("msync errno %d", errno);
    if (munmap(s, FILE_LEN)) die("munmap errno %d", errno);
    close(fd);
    fd = open_file(O_RDONLY);
    same_file(fd, "read() after msync and munmap");

    if (spawn(0) == 0) {
        int f = open_file(O_RDONLY);
        same_file(f, "read() in another process");
        _exit(0);
    }
    reap_ok(0);

    /* 사적 매핑에 쓴 것은 새지 않는다. */
    struct shared *p = map_file(fd, MAP_PRIVATE);
    memset(p, 0xee, FILE_LEN);
    same_file(fd, "read() after a store in a private mapping");
    unlink(path);
    ok("bytes=%lu", compared);
}

/* ---------- lock: fcntl 바이트 범위 락 ---------- */

#define HIGH 0x40000000L /* sqlite가 쓰는 자리. 파일 끝보다 한참 뒤 */

/* 성공 0, 다른 프로세스와 부딪힘 1. 그 밖의 오류는 실패 */
static int lock_op(int fd, int cmd, int type, long at, long len)
{
    struct flock l = { .l_type = (short)type, .l_whence = SEEK_SET, .l_start = at, .l_len = len };
    int r;
    while ((r = fcntl(fd, cmd, &l)) < 0 && errno == EINTR) {}
    if (r == 0) return 0;
    if (errno == EAGAIN || errno == EACCES) return 1;
    die("fcntl(%s, type %d, %ld+%ld) errno %d", cmd == F_SETLKW ? "F_SETLKW" : "F_SETLK", type, at, len, errno);
}

/* A: 시키는 락을 잡는 자식. B: 부모 자신. */
struct order { int what, type; long at, len; };
enum { LOCK, CLOSE_OTHER, QUIT, SPIN };
static int to_a[2], from_a[2];

static void a_start(void)
{
    if (pipe2(to_a, O_CLOEXEC) || pipe2(from_a, O_CLOEXEC)) die("pipe2 errno %d", errno);
    if (spawn(0)) {
        close(to_a[0]);
        close(from_a[1]);
        return;
    }
    close(to_a[1]);
    close(from_a[0]);
    int fd = open_file(O_RDWR);
    struct order o;
    while (read(to_a[0], &o, sizeof o) == sizeof o) {
        int r = 0;
        if (o.what == LOCK) r = lock_op(fd, F_SETLK, o.type, o.at, o.len);
        if (o.what == CLOSE_OTHER) close(open_file(O_RDONLY));
        if (write(from_a[1], &r, sizeof r) != sizeof r) _exit(1);
        if (o.what == QUIT) _exit(0);
        if (o.what == SPIN) for (;;) __builtin_ia32_pause();
    }
    _exit(1); /* 부모가 사라졌다 */
}
static int a_do(int what, int type, long at, long len)
{
    struct order o = { what, type, at, len };
    int r;
    ssize_t n;
    if (write(to_a[1], &o, sizeof o) != sizeof o) die("write to the child errno %d", errno);
    while ((n = read(from_a[0], &r, sizeof r)) < 0 && errno == EINTR) {}
    if (n != sizeof r) die("the lock holder died in %s", phase);
    return r;
}
static void a_end(void) { close(to_a[1]); close(from_a[0]); }

static const char *type_name(int t) { return t == F_RDLCK ? "F_RDLCK" : t == F_WRLCK ? "F_WRLCK" : "F_UNLCK"; }

static const struct step { char who; short type; long at, len; int busy; } steps[] = {
    /* 과제의 기본 장면 */
    { 'A', F_WRLCK, 0, 128, 0 },
    { 'B', F_RDLCK, 0, 128, 1 }, { 'B', F_WRLCK, 0, 128, 1 },
    { 'B', F_RDLCK, 127, 1, 1 }, { 'B', F_WRLCK, 64, 128, 1 }, { 'B', F_WRLCK, 0, 0, 1 }, { 'B', F_RDLCK, 0, 1, 1 },
    { 'B', F_WRLCK, 128, 128, 0 },
    /* 거꾸로도 막힌다. 맞닿은 범위는 괜찮다. */
    { 'A', F_WRLCK, 128, 128, 1 }, { 'A', F_RDLCK, 255, 1, 1 }, { 'A', F_WRLCK, 256, 128, 0 },
    { 'B', F_UNLCK, 128, 128, 0 }, { 'A', F_WRLCK, 128, 128, 0 },
    { 'B', F_WRLCK, 383, 1, 1 }, { 'B', F_WRLCK, 384, 1, 0 }, { 'B', F_UNLCK, 384, 1, 0 },
    /* 가운데만 풀면 둘로 나뉜다. */
    { 'A', F_UNLCK, 64, 64, 0 }, { 'B', F_WRLCK, 64, 64, 0 },
    { 'B', F_WRLCK, 63, 1, 1 }, { 'B', F_WRLCK, 128, 1, 1 }, { 'B', F_UNLCK, 64, 64, 0 },
    /* 읽기 락은 함께 잡고, 함께 잡은 동안은 누구도 쓰기로 못 올린다. */
    { 'A', F_RDLCK, 0, 64, 0 }, { 'B', F_RDLCK, 0, 64, 0 },
    { 'B', F_WRLCK, 0, 1, 1 }, { 'A', F_WRLCK, 0, 1, 1 },
    { 'B', F_UNLCK, 0, 64, 0 }, { 'A', F_WRLCK, 0, 1, 0 }, { 'B', F_RDLCK, 0, 1, 1 }, { 'B', F_RDLCK, 1, 63, 0 },
    { 'B', F_UNLCK, 0, 0, 0 },
    /* 파일 끝 뒤의 한 바이트짜리 락들 */
    { 'A', F_WRLCK, HIGH, 1, 0 }, { 'B', F_RDLCK, HIGH + 2, 510, 0 }, { 'A', F_RDLCK, HIGH + 2, 510, 0 },
    { 'B', F_WRLCK, HIGH, 1, 1 }, { 'A', F_WRLCK, HIGH + 2, 510, 1 },
    /* 모두 풀면 남는 것이 없다. */
    { 'A', F_UNLCK, 0, 0, 0 }, { 'B', F_WRLCK, 0, 0, 0 }, { 'A', F_RDLCK, HIGH + 600, 1, 1 }, { 'B', F_UNLCK, 0, 0, 0 },
};
#define STEP_COUNT (u32)(sizeof steps / sizeof *steps)

/* B가 F_GETLK로 물으면 부딪히는 락의 종류, 범위, 주인이 나와야 한다. type이 F_UNLCK면 아무도 없어야 한다. */
static void expect_owner(int fd, long at, long len, int type, long l_at, long l_len, pid_t pid)
{
    struct flock l = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = at, .l_len = len, .l_pid = -7 };
    if (fcntl(fd, F_GETLK, &l)) die("fcntl(F_GETLK) errno %d", errno);
    if (l.l_type != type) die("F_GETLK %ld+%ld says %s instead of %s", at, len, type_name(l.l_type), type_name(type));
    if (type == F_UNLCK) return;
    if (l.l_pid != pid) die("F_GETLK names pid %d instead of %d", l.l_pid, pid);
    if (l.l_whence != SEEK_SET || l.l_start != l_at || l.l_len != l_len)
        die("F_GETLK says %ld+%ld instead of %ld+%ld", (long)l.l_start, (long)l.l_len, l_at, l_len);
}

#define KILLS 12
#define CONTEND 300 /* 두 프로세스가 각각 */

static void contend(int fd)
{
    for (u32 i = 0; i < CONTEND; i++) {
        u64 v;
        round_now = i;
        /* 반은 될 때까지 다시 묻고, 반은 자면서 기다린다. 깨우기를 잃으면 시간 제한에 걸린다. */
        if (i % 2) lock_op(fd, F_SETLKW, F_WRLCK, 8, 8);
        else while (lock_op(fd, F_SETLK, F_WRLCK, 8, 8)) sched_yield();
        if (pread(fd, &v, 8, 8) != 8) die("pread errno %d", errno);
        v++;
        if (pwrite(fd, &v, 8, 8) != 8) die("pwrite errno %d", errno);
        lock_op(fd, F_SETLK, F_UNLCK, 8, 8);
    }
}

static void test_lock(void)
{
    create(PAGE);
    int fd = open_file(O_RDWR);

    phase = "conflicts";
    a_start();
    for (u32 i = 0; i < STEP_COUNT; i++) {
        const struct step *s = &steps[i];
        round_now = i;
        int busy = s->who == 'A' ? a_do(LOCK, s->type, s->at, s->len) : lock_op(fd, F_SETLK, s->type, s->at, s->len);
        if (busy != s->busy)
            die("step %u: %c's %s on %ld+%ld was %s", i, s->who, type_name(s->type), s->at, s->len,
                busy ? "refused" : "granted");
    }

    phase = "F_GETLK";
    a_do(LOCK, F_WRLCK, 0, 128);
    a_do(LOCK, F_RDLCK, 200, 0);
    expect_owner(fd, 0, 128, F_WRLCK, 0, 128, kids[0]);
    expect_owner(fd, 127, 10, F_WRLCK, 0, 128, kids[0]);
    expect_owner(fd, 5000, 1, F_RDLCK, 200, 0, kids[0]);
    expect_owner(fd, 128, 72, F_UNLCK, 0, 0, 0);

    /* 같은 파일의 다른 fd를 닫기만 해도 그 프로세스의 락이 모두 풀린다(POSIX). */
    phase = "close";
    a_do(CLOSE_OTHER, 0, 0, 0);
    expect_owner(fd, 0, 0, F_UNLCK, 0, 0, 0);
    if (lock_op(fd, F_SETLK, F_WRLCK, 0, 128)) die("lock still held after its owner closed the file");
    lock_op(fd, F_SETLK, F_UNLCK, 0, 0);

    phase = "normal exit";
    if (a_do(LOCK, F_WRLCK, 0, 128)) die("free lock refused");
    a_do(QUIT, 0, 0, 0);
    reap_ok(0);
    a_end();
    if (lock_op(fd, F_SETLK, F_WRLCK, 0, 128)) die("lock still held after its owner exited");

    /* 락은 fork로 물려받지 않고, 자식이 끝나도 부모의 락은 남는다. */
    phase = "fork";
    for (int i = 0; i < 2; i++) {
        if (spawn(1) == 0) {
            if (!lock_op(fd, F_SETLK, F_WRLCK, 0, 128)) die("child %d got its parent's lock", i);
            _exit(0);
        }
        reap_ok(1);
    }
    lock_op(fd, F_SETLK, F_UNLCK, 0, 0);

    phase = "SIGKILL";
    for (u32 i = 0; i < KILLS; i++) {
        round_now = i;
        a_start();
        if (a_do(LOCK, F_WRLCK, 0, 128)) die("kill %u: free lock refused", i);
        for (long k = 0; i % 4 == 3 && k < 50; k++) a_do(LOCK, k % 2 ? F_RDLCK : F_WRLCK, 1000 + 10 * k, 5);
        if (i % 2) a_do(SPIN, 0, 0, 0); /* 파이프에서 자다가 죽거나, 다른 코어에서 돌다가 죽는다 */
        if (!lock_op(fd, F_SETLK, F_RDLCK, 0, 128) || !lock_op(fd, F_SETLK, F_WRLCK, 100, 1))
            die("kill %u: lock granted while its owner was alive", i);
        if (i % 3 == 2) {
            /* 기다리는 쪽이 있으면 주인이 죽을 때 커널이 깨워 준다. */
            if (spawn(1) == 0) {
                struct timespec t = { 0, 30000000 };
                nanosleep(&t, 0);
                kill(kids[0], SIGKILL);
                _exit(0);
            }
            lock_op(fd, F_SETLKW, F_WRLCK, 0, 128);
            reap_ok(1);
        } else if (kill(kids[0], SIGKILL)) {
            die("kill errno %d", errno);
        }
        int st = reap(0);
        if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) die("kill %u: status %#x", i, st);
        a_end();
        /* 거둔 직후, 첫 시도에 바로 */
        if (lock_op(fd, F_SETLK, F_WRLCK, 0, 128)) die("kill %u: lock still held after its owner was killed", i);
        if (lock_op(fd, F_SETLK, F_WRLCK, 0, 0)) die("kill %u: another lock of the killed process is left", i);
        lock_op(fd, F_SETLK, F_UNLCK, 0, 0);
    }

    phase = "contention";
    if (spawn(0) == 0) {
        contend(open_file(O_RDWR));
        _exit(0);
    }
    contend(fd);
    reap_ok(0);
    u64 v = 0;
    if (pread(fd, &v, 8, 8) != 8 || v != 2 * CONTEND) die("contended=%lu/%d: two owners at once", v, 2 * CONTEND);
    unlink(path);
    ok("steps=%u kills=%d contended=%lu/%d", STEP_COUNT, KILLS, v, 2 * CONTEND);
}

/* ---------- 서브테스트마다 프로세스 하나 ---------- */

static const struct { const char *name; void (*run)(void); } tests[] = {
    { "pingpong", test_pingpong }, { "read", test_read }, { "lock", test_lock },
};
#define TESTS (int)(sizeof tests / sizeof *tests)

static volatile pid_t running;
static void on_parent_alarm(int s) { (void)s; if (running > 0) kill(running, SIGKILL); }

static u64 now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (u64)t.tv_sec * 1000000000UL + (u64)t.tv_nsec;
}

int main(int argc, char **argv)
{
    int limit = 120, bad = 0, pick = 0, i = 1;
    for (; i + 1 < argc && argv[i][0] == '-'; i += 2) {
        if (!strcmp(argv[i], "-t")) limit = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "-d")) dir = argv[i + 1];
        else goto usage;
    }
    if (limit <= 0 || strlen(dir) > 200) goto usage;
    for (; i < argc; i++) {
        int k = 0;
        while (k < TESTS && strcmp(argv[i], tests[k].name)) k++;
        if (k == TESTS) goto usage;
        pick |= 1 << k;
    }
    signal(SIGALRM, on_parent_alarm);
    u64 end = now() + (u64)limit * 1000000000UL;
    for (int k = 0; k < TESTS; k++) {
        int st = 0;
        if (pick && !(pick >> k & 1)) continue;
        sub = tests[k].name;
        u64 t = now();
        u32 left = t < end ? (u32)((end - t) / 1000000000UL) + 1 : 1;
        pid_t pid = fork();
        if (pid == 0) {
            struct sigaction sa = { .sa_sigaction = on_fault, .sa_flags = SA_SIGINFO };
            sigaction(SIGSEGV, &sa, 0);
            sigaction(SIGBUS, &sa, 0);
            signal(SIGALRM, on_alarm);
            if (pipe2(why, O_CLOEXEC | O_NONBLOCK)) die("pipe2 errno %d", errno);
            signal(SIGCHLD, on_child);
            alarm(left);
            tests[k].run();
            _exit(0);
        }
        if (pid < 0) { bad = 1; printf(NAME " %s: FAIL fork errno %d\n", sub, errno); fflush(stdout); continue; }
        running = pid;
        alarm(left + 5); /* 안쪽 알람이 못 울렸을 때 */
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        running = 0;
        alarm(0);
        if (st) bad = 1;
        /* 스스로 끝났으면 까닭을 이미 찍었다. */
        if (WIFSIGNALED(st)) { printf(NAME " %s: FAIL killed by signal %d\n", sub, WTERMSIG(st)); fflush(stdout); }
    }
    puts(bad ? NAME ": FAIL" : NAME ": PASS");
    return bad;
usage:
    fputs("usage: " NAME " [-t SECONDS] [-d DIR] [pingpong|read|lock ...]\n", stderr);
    return 2;
}

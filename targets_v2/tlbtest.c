/* Ondol G6용 시험: 한 주소 공간을 나눠 쓰는 네 스레드로 TLB 슛다운과 진짜 병렬성을 본다.
 * 규약: docs/CONTRACT_V2.md 4절.
 *
 *     tlbtest [-t 초] [a|b|c ...]
 *
 * a  워커 셋이 페이지를 쉬지 않고 짚는 동안 권한을 거둔다(PROT_NONE, PROT_READ, munmap).
 * b  같은 주소를 200번 새 페이지로 갈아 끼운다. 배리어 뒤에 옛 페이지가 한 번이라도 보이면 실패.
 * c  네 스레드의 계산이 혼자 할 때보다 1.8배 넘게 빠르고, 경합하는 카운터가 정확한지.
 *
 * a와 b의 판정은 시간에 기대지 않는다. 워커는 "시스콜이 돌아왔다"는 표시를 먼저 읽고 그다음 페이지를
 * 짚는다. 표시를 본 뒤의 접근은 반드시 시스콜이 돌아온 뒤의 것이므로, 그때 옛 매핑이 통하면 그 코어의
 * TLB를 비우기 전에 시스콜이 돌아온 것이다. 기계가 아무리 느리거나 바빠도 맞는 커널은 떨어지지 않는다. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define NAME "tlbtest"
#define PAGE 4096UL
#define WORKERS 3L
#define PAGES 64 /* 갈아 끼우는 영역의 크기 */

typedef uint64_t u64;
typedef uint32_t u32;

#define get(p) __atomic_load_n(p, __ATOMIC_ACQUIRE)
#define put(p, v) __atomic_store_n(p, v, __ATOMIC_RELEASE)

/* ---------- 알림과 시간 제한 ---------- */

static const char *sub = "?";             /* 지금 도는 서브테스트 */
static const char *volatile phase = "start"; /* 시간이 다 됐을 때 어디였는지 */
static volatile u32 round_now;

/* 한 줄을 write 한 번으로 내보낸다. */
static void vline(const char *head, const char *fmt, va_list ap)
{
    char b[512];
    int n = snprintf(b, sizeof b, NAME " %s: %s", sub, head);
    n += vsnprintf(b + n, sizeof b - (size_t)n - 1, fmt, ap);
    if (n > (int)sizeof b - 2) n = sizeof b - 2;
    b[n++] = '\n';
    if (write(1, b, (size_t)n) < 0) _exit(1);
}
static void ok(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vline("ok ", fmt, ap);
    va_end(ap);
}
/* 서브테스트를 실패로 끝낸다. 여러 스레드가 한꺼번에 불러도 한 줄만 나온다. */
static _Noreturn void die(const char *fmt, ...)
{
    static u32 once;
    va_list ap;
    if (__atomic_exchange_n(&once, 1, __ATOMIC_ACQ_REL)) for (;;) pause();
    va_start(ap, fmt);
    vline("FAIL ", fmt, ap);
    va_end(ap);
    _exit(1);
}
static void on_alarm(int s) { (void)s; die("timeout in %s, round %u", phase, round_now); }

static u64 now(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) die("clock_gettime errno %d", errno);
    return (u64)t.tv_sec * 1000000000UL + (u64)t.tv_nsec;
}
/* 다른 스레드를 기다리는 고리. 코어가 모자란 기계에서도 끝나도록 가끔 양보한다. */
static void relax(u32 *n)
{
    __builtin_ia32_pause();
    if (++*n % 4096 == 0) sched_yield();
}

/* ---------- 폴트가 나도 되는 접근 ---------- */

/* 성공하면 0, SIGSEGV가 나면 si_code를 돌려준다. 핸들러가 저장된 rip와 rax를 고쳐 probe_fault로 보낸다. */
int probe_load(const void *p, u64 *out);
int probe_store(void *p, u64 v);
/* 오래 걸리는 계산 뒤에 *flag를 *seen에 옮기고 바로 p를 짚는다. 그사이에 갈림이 하나도 없다.
 * QEMU의 TCG는 이런 덩어리를 통째로 돌린 다음에야 인터럽트를 받는다. 그래서 IPI를 보내기만 하고 그 코어가
 * TLB를 비웠다는 답(ACK)을 기다리지 않는 커널이면, 표시를 본 뒤에도 옛 매핑이 통하는 것이 드러난다.
 * 진짜 CPU에서는 그저 느린 접근이다. */
int probe_load_slow(const void *p, u64 *out, const u32 *flag, u32 *seen);
int probe_store_slow(void *p, u64 v, const u32 *flag, u32 *seen);
extern const char probe_load_insn[], probe_store_insn[], probe_load_slow_insn[], probe_store_slow_insn[], probe_fault[];
__asm__(".text\n"
        ".globl probe_load, probe_store, probe_load_slow, probe_store_slow, probe_fault\n"
        ".globl probe_load_insn, probe_store_insn, probe_load_slow_insn, probe_store_slow_insn\n"
        ".macro slow_flag\n"
        "    fld1\n"
        "    .rept 200\n"
        "    fldpi\n"
        "    fyl2x\n"
        "    .endr\n"
        "    fstp %st(0)\n"
        "    movl (%rdx), %eax\n"
        "    movl %eax, (%rcx)\n"
        ".endm\n"
        ".balign 1024\n"
        "probe_load_slow: slow_flag\n"
        "probe_load_slow_insn: movq (%rdi), %rax\n"
        "    movq %rax, (%rsi)\n"
        "    xorl %eax, %eax\n"
        "    ret\n"
        ".balign 1024\n"
        "probe_store_slow: slow_flag\n"
        "probe_store_slow_insn: movq %rsi, (%rdi)\n"
        "    xorl %eax, %eax\n"
        "    ret\n"
        "probe_load:\n"
        "probe_load_insn: movq (%rdi), %rax\n"
        "    movq %rax, (%rsi)\n"
        "    xorl %eax, %eax\n"
        "    ret\n"
        "probe_store:\n"
        "probe_store_insn: movq %rsi, (%rdi)\n"
        "    xorl %eax, %eax\n"
        "probe_fault: ret\n");

static void on_segv(int s, siginfo_t *si, void *ctx)
{
    greg_t *r = ((ucontext_t *)ctx)->uc_mcontext.gregs;
    const char *ip = (const char *)r[REG_RIP];
    if (s != SIGSEGV || (ip != probe_load_insn && ip != probe_store_insn && ip != probe_load_slow_insn &&
                         ip != probe_store_slow_insn))
        die("unexpected signal %d at rip %p addr %p", s, (void *)ip, si->si_addr);
    if ((greg_t)si->si_addr != r[REG_RDI])
        die("si_addr %p, but the access was to %p", si->si_addr, (void *)r[REG_RDI]);
    if (si->si_code <= 0) die("si_code %d", si->si_code);
    r[REG_RAX] = si->si_code;
    r[REG_RIP] = (greg_t)probe_fault;
}

static void on(int sig, void (*f)(int, siginfo_t *, void *))
{
    struct sigaction sa = { .sa_sigaction = f, .sa_flags = SA_SIGINFO };
    if (sigaction(sig, &sa, 0)) die("sigaction errno %d", errno);
}

static char *map(void *at, size_t n, int prot)
{
    void *p = mmap(at, n, prot, MAP_PRIVATE | MAP_ANONYMOUS | (at ? MAP_FIXED : 0), -1, 0);
    if (p == MAP_FAILED) die("mmap errno %d", errno);
    if (at && p != at) die("mmap(MAP_FIXED) returned %p instead of %p", p, at);
    return p;
}

static pthread_t tid[WORKERS];
static void spawn(void *(*f)(void *))
{
    for (long w = 0; w < WORKERS; w++) {
        int e = pthread_create(&tid[w], 0, f, (void *)w);
        if (e) die("pthread_create error %d", e);
    }
}
static void join(void)
{
    for (int w = 0; w < WORKERS; w++) {
        int e = pthread_join(tid[w], 0);
        if (e) die("pthread_join error %d", e);
    }
}

static char *area; /* 모두가 짚는 PAGES장 */
static u64 *word(u32 page, u32 i) { return (u64 *)(area + page * PAGE) + i; }

/* 워커마다 다른 캐시 줄에 두는 숫자 */
static struct slot { u64 v; char pad[120]; } hot[WORKERS], done[WORKERS], count[WORKERS];
static void wait_all(struct slot *s, u64 v)
{
    u32 n = 0;
    for (int w = 0; w < WORKERS; w++) while (get(&s[w].v) < v) relax(&n);
}

/* ---------- a: 권한을 거두면 그 순간부터 아무도 못 짚는다 ---------- */

#define A_ROUNDS 96
enum { NONE, RDONLY, UNMAP };
static const char *const kind_name[] = { "PROT_NONE", "PROT_READ", "munmap" };
struct plan { int kind; u32 first, n, warm; int slow; };

static struct plan plan(u32 r)
{
    static const int kinds[] = { NONE, RDONLY, NONE, UNMAP };
    /* 한 장씩 비우는 길과 통째로 비우는 길을 모두 지나도록 크기를 바꾼다. */
    static const u32 sizes[] = { 1, 64, 2, 33, 7, 1 };
    struct plan p = { .kind = kinds[r % 4], .n = sizes[r / 4 % 6] };
    p.first = r * 7 % (PAGES - p.n + 1);
    p.warm = 256 + 8 * p.n;   /* 이만큼 짚고 나면 거둬도 된다 */
    p.slow = r / 24 % 2;      /* 거두는 순간에 빠른 고리를 돌고 있을지, 느린 접근을 하고 있을지 */
    return p;
}
static u64 a_value(u32 r, u32 page) { return 0xa1UL << 56 | (u64)r << 16 | page; }

static u32 a_armed, a_revoking, a_revoked;
static struct slot late[WORKERS];

static void *a_worker(void *arg)
{
    int w = (int)(long)arg;
    u32 spins = 0;
    for (u32 r = 1; r <= A_ROUNDS; r++) {
        while (get(&a_armed) != r) relax(&spins);
        struct plan p = plan(r);
        int want = p.kind == UNMAP ? SEGV_MAPERR : SEGV_ACCERR;
        u32 sweep = p.n < 8 ? 8 : p.n, swept = 0;
        u64 n = 0, v = 0, bad = 0;
        while (swept < sweep) {
            u32 page = p.first + (u32)((n + (u64)w * p.n / WORKERS) % p.n);
            u32 seen; /* 표시를 반드시 접근보다 먼저 읽는다 */
            int code;
            if (p.slow && n >= p.warm && !swept) {
                put(&hot[w].v, (u64)r << 32 | n);
                code = p.kind == RDONLY ? probe_store_slow(word(page, 8 + (u32)w), n, &a_revoked, &seen)
                                        : probe_load_slow(word(page, 0), &v, &a_revoked, &seen);
            } else {
                seen = get(&a_revoked);
                code = p.kind == RDONLY ? probe_store(word(page, 8 + (u32)w), n) : probe_load(word(page, 0), &v);
            }
            int after = seen == r;
            if (code) {
                if (get(&a_revoking) != r)
                    die("round %u: SIGSEGV (si_code %d) on page %u while it was accessible", r, code, page);
                if (code != want)
                    die("round %u (%s): si_code %d instead of %d", r, kind_name[p.kind], code, want);
                if (after) count[w].v++;
            } else {
                if (after) bad++;
                if (p.kind != RDONLY && v != a_value(r, page))
                    die("round %u: page %u holds %#lx instead of %#lx", r, page, v, a_value(r, page));
            }
            swept += (u32)after;
            if (++n % 64 == 0 && !(p.slow && n >= p.warm)) put(&hot[w].v, (u64)r << 32 | n);
        }
        late[w].v = bad;
        /* 거두지 않은 이웃은 그대로 쓸 수 있고, PROT_READ로 바꾼 것은 여전히 읽힌다. */
        for (u32 i = 0; i < PAGES && !bad; i++) {
            int in = i >= p.first && i < p.first + p.n;
            if (in && p.kind != RDONLY) continue;
            int code = probe_load(word(i, 0), &v);
            if (code || v != a_value(r, i))
                die("round %u: page %u should be readable, si_code %d value %#lx", r, i, code, v);
            if (!in && probe_store(word(i, 8 + (u32)w), n)) die("round %u: page %u should be writable", r, i);
        }
        put(&done[w].v, r);
    }
    return 0;
}

static void test_a(void)
{
    u64 segv = 0;
    area = map(0, PAGES * PAGE, PROT_READ | PROT_WRITE);
    spawn(a_worker);
    for (u32 r = 1; r <= A_ROUNDS; r++) {
        struct plan p = plan(r);
        char *at = area + p.first * PAGE;
        round_now = r;
        for (u32 i = 0; i < PAGES; i++) *word(i, 0) = a_value(r, i);
        put(&a_armed, r);
        phase = "warming up";
        wait_all(hot, (u64)r << 32 | p.warm); /* 셋 모두 이 라운드의 매핑을 한참 짚고 있다 */
        phase = kind_name[p.kind];
        put(&a_revoking, r);
        int e = p.kind == UNMAP ? munmap(at, p.n * PAGE)
                                : mprotect(at, p.n * PAGE, p.kind == NONE ? PROT_NONE : PROT_READ);
        put(&a_revoked, r); /* 여기부터 새로 시작하는 접근은 모두 막혀야 한다 */
        if (e) die("round %u: %s errno %d", r, kind_name[p.kind], errno);
        phase = "waiting for SIGSEGV";
        wait_all(done, r);
        u64 bad = 0;
        for (int w = 0; w < WORKERS; w++) bad += late[w].v;
        if (bad)
            die("late=%lu: accesses still went through after %s of %u page(s) returned (round %u, workers %lu %lu %lu)",
                bad, kind_name[p.kind], p.n, r, late[0].v, late[1].v, late[2].v);
        phase = "restoring";
        if (p.kind == UNMAP) map(at, p.n * PAGE, PROT_READ | PROT_WRITE);
        else if (mprotect(at, p.n * PAGE, PROT_READ | PROT_WRITE)) die("round %u: mprotect back errno %d", r, errno);
    }
    phase = "joining";
    join();
    for (int w = 0; w < WORKERS; w++) {
        if (count[w].v != count[0].v) die("workers caught %lu %lu %lu faults", count[0].v, count[1].v, count[2].v);
        segv += count[w].v;
    }
    ok("rounds=%d segv=%lu late=0", A_ROUNDS, segv);
}

/* ---------- b: 갈아 끼운 뒤에는 새 페이지만 보인다 ---------- */

#define B_ROUNDS 200
#define DECOYS (PAGES + 16)
/* 페이지에는 표식, 자기 번호, 세대가 들어 있다. 미끼 페이지는 표식이 다르다. */
#define B_LIVE 0xb1ed
#define B_DECOY 0xdead
static u64 b_value(u64 mark, u32 page, u32 gen) { return mark << 48 | (u64)page << 32 | gen; }

static u32 b_begin[PAGES], b_pub[PAGES]; /* 페이지마다: 갈아 끼우기 시작한 세대, 배리어를 올린 세대 */
static u32 b_round, b_stop;
static struct { u64 n, v; u32 page, want; } b_bad[WORKERS];
static struct slot stale[WORKERS];

static void *b_worker(void *arg)
{
    int w = (int)(long)arg;
    u64 reads = 0;
    for (u32 lap = 0; !get(&b_stop); lap++) {
        u32 r = get(&b_round);
        for (u32 k = 0; k < PAGES; k++) {
            u32 page = (k + (u32)w * 21) % PAGES;
            u64 v = 0;
            /* 배리어를 먼저 읽는다. 이 뒤에 읽는 것은 g세대이거나 그보다 새것이어야 한다. */
            u32 g;
            int code;
            const u64 *at = word(page, (lap * 8 + (u32)w) % 512);
            if (page == 0 && r % 2) { /* 0쪽은 라운드마다 바뀐다 */
                code = probe_load_slow(at, &v, &b_pub[page], &g);
            } else {
                g = get(&b_pub[page]);
                code = probe_load(at, &v);
            }
            u32 h = get(&b_begin[page]);
            if (code) die("round %u: SIGSEGV (si_code %d) while mmap(MAP_FIXED) replaced page %u", r, code, page);
            reads++;
            if (v == 0 && h > g) continue; /* 새 페이지가 끼워졌지만 아직 세대를 쓰기 전 */
            u32 gen = (u32)v;
            if (v == b_value(B_LIVE, page, gen) && gen >= g && gen <= h) continue;
            if (!stale[w].v++) b_bad[w].v = v, b_bad[w].page = page, b_bad[w].want = g;
        }
        count[w].v = reads;
        put(&done[w].v, r);
    }
    return 0;
}

static void test_b(void)
{
    /* 한 장만 가는 라운드가 가장 많고, 가끔 여러 장을 한꺼번에 간다. */
    static const u32 sizes[] = { 1, 1, 2, 1, 16, 1, 40, 1, 1, 64 };
    u64 reads = 0;
    area = map(0, PAGES * PAGE, PROT_READ | PROT_WRITE);
    char *decoy = map(0, DECOYS * PAGE, PROT_READ | PROT_WRITE);
    for (u32 r = 1; r <= B_ROUNDS + 1; r++) {
        /* 첫 라운드는 워커가 돌기 전에 모든 페이지를 채운다. */
        u32 n = r == 1 ? PAGES : sizes[r % 10];
        round_now = r - 1;
        phase = "mmap(MAP_FIXED)";
        map(decoy, DECOYS * PAGE, PROT_READ | PROT_WRITE);
        for (u32 i = 0; i < n; i++) put(&b_begin[i], r);
        map(area, n * PAGE, PROT_READ | PROT_WRITE);
        /* 방금 놓인 옛 프레임을 미끼가 먼저 가져가게 한다. 그러지 않으면 커널이 바로 그 프레임을 새
         * 페이지로 다시 줄 수 있고, 그때는 옛 TLB로 읽어도 새 값이 보여 결함이 가려진다. */
        for (u32 i = 0; i < DECOYS; i++)
            for (u32 j = 0; j < 512; j += 8) ((u64 *)(decoy + i * PAGE))[j] = b_value(B_DECOY, i, r);
        for (u32 i = 0; i < n; i++) {
            for (u32 j = 0; j < 512; j++)
                if (*(volatile u64 *)word(i, j))
                    die("round %u: new page %u starts with %#lx, not zero", r - 1, i, *word(i, j));
            for (u32 j = 0; j < 512; j++) *word(i, j) = b_value(B_LIVE, i, r);
        }
        for (u32 i = 0; i < DECOYS; i++)
            for (u32 j = 0; j < 512; j += 8)
                if (((volatile u64 *)(decoy + i * PAGE))[j] != b_value(B_DECOY, i, r))
                    die("round %u: writing the new page changed another page", r - 1);
        for (u32 i = 0; i < n; i++) put(&b_pub[i], r); /* 릴리스 배리어 */
        put(&b_round, r);
        if (r == 1) spawn(b_worker);
        phase = "waiting for readers";
        wait_all(done, r); /* 셋 모두 배리어 뒤에 모든 페이지를 한 바퀴 넘게 읽었다 */
        for (int w = 0; w < WORKERS; w++)
            if (get(&stale[w].v))
                die("stale=%lu: round %u, worker %d read %#lx from page %u after generation %u was published",
                    stale[w].v, r - 1, w, b_bad[w].v, b_bad[w].page, b_bad[w].want);
    }
    phase = "joining";
    put(&b_stop, 1);
    join();
    for (int w = 0; w < WORKERS; w++) {
        if (stale[w].v) die("stale=%lu", stale[w].v);
        reads += count[w].v;
    }
    ok("rounds=%d reads=%lu stale=0", B_ROUNDS, reads);
}

/* ---------- c: 네 코어가 정말 함께 돈다 ---------- */

#define JOBS (WORKERS + 1)
#define CHUNK 5000
#define C_TRIES 8               /* 적어도 이만큼 재고 */
#define C_PATIENCE 30000000000UL /* 모자라면 이 시간(ns)까지 더 잰다 */
#define ATOMIC_EACH 100000UL
#define MUTEX_EACH 10000UL

/* 앞의 답이 있어야 다음을 셀 수 있는 곱셈 사슬. 한 코어의 연산기를 다 채우지 않아서, 호스트의 두 vCPU가
 * 하이퍼스레드 짝이어도 서로 덜 느려진다. 실수는 문맥 전환이 SSE 레지스터를 지키는지 보려고 조금 섞는다. */
static u64 crunch(u64 x)
{
    double d = (double)(x & 0xffff);
    for (u32 i = 0; i < CHUNK; i++) {
        for (u32 k = 0; k < 32; k++) x = x * 0x5851f42d4c957f2dUL + k;
        x ^= x >> 29;
        d = d * 0.75 + (double)(x & 0xfffff);
    }
    u64 bits;
    memcpy(&bits, &d, sizeof bits);
    return x ^ bits;
}
static u32 c_chunks;
static u64 job(int j, u32 *cpus)
{
    u64 x = 0x9e3779b97f4a7c15UL * (u64)(j + 1);
    for (u32 i = 0; i < c_chunks; i++) {
        unsigned cpu = 0;
        x = crunch(x) | 1;
        if (!cpus) continue;
        if (syscall(SYS_getcpu, &cpu, 0, 0)) die("getcpu errno %d", errno);
        __atomic_fetch_or(cpus, 1u << (cpu & 31), __ATOMIC_RELAXED);
    }
    return x;
}

static u32 c_cpus, c_gate[4];
static u64 c_out[JOBS], c_start[JOBS], c_end[JOBS], c_add, c_cas, c_plain;
static pthread_mutex_t c_lock = PTHREAD_MUTEX_INITIALIZER;

static void rendezvous(int g)
{
    u32 n = 0;
    __atomic_add_fetch(&c_gate[g], 1, __ATOMIC_ACQ_REL);
    while (get(&c_gate[g]) < JOBS) relax(&n);
}
static void *c_job(void *arg)
{
    int j = (int)(long)arg;
    rendezvous(0);
    c_start[j] = now();
    c_out[j] = job(j, &c_cpus);
    c_end[j] = now();
    return 0;
}
static void *c_contend(void *arg)
{
    (void)arg;
    rendezvous(1);
    for (u64 i = 0; i < ATOMIC_EACH; i++) {
        u64 v = __atomic_load_n(&c_cas, __ATOMIC_RELAXED);
        __atomic_fetch_add(&c_add, 1, __ATOMIC_RELAXED);
        while (!__atomic_compare_exchange_n(&c_cas, &v, v + 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
    }
    rendezvous(2);
    /* 경합하는 뮤텍스는 futex로 자고 깬다. 깨우기를 하나라도 잃으면 여기서 멈춰 시간 제한에 걸린다. */
    for (u64 i = 0; i < MUTEX_EACH; i++) {
        pthread_mutex_lock(&c_lock);
        c_plain++;
        pthread_mutex_unlock(&c_lock);
    }
    return 0;
}

static void test_c(void)
{
    u64 want[JOBS], solo = ~0UL, par = ~0UL, solo_all = 0, par_all = 0; /* 가장 빠른 것, 모두 더한 것 */
    double speedup = 0;
    int cpus = 0;

    phase = "calibrating";
    c_chunks = 1;
    for (u64 t = 0; t < 5000000;) { /* 한 사람 몫이 5ms를 넘을 때까지 두 배씩, 그 뒤 네 배 */
        c_chunks *= 2;
        t = now();
        job(0, 0);
        t = now() - t;
    }
    c_chunks *= 4;

    /* 가장 빠른 것끼리의 비와 더한 것끼리의 비 가운데 나은 쪽을 쓴다. 바쁜 호스트의 훼방은 되풀이할수록
     * 두 값에서 다 씻겨 나가고, 나란히 돌지 않는 기계에서는 몇 번을 재도 둘 다 1배 언저리에 머문다. */
    u64 begin = now();
    for (u32 k = 1; k <= C_TRIES || ((speedup < 1.8 || cpus < JOBS) && now() - begin < C_PATIENCE); k++) {
        round_now = k;
        phase = "one thread";
        u64 t = now();
        for (int j = 0; j < JOBS; j++) want[j] = job(j, 0);
        t = now() - t;
        solo_all += t;
        if (t < solo) solo = t;

        phase = "four threads";
        c_gate[0] = 0;
        spawn(c_job);
        c_job((void *)WORKERS);
        join();
        /* 가장 먼저 출발한 때부터 가장 늦게 끝난 때까지 */
        u64 start = ~0UL, end = 0;
        for (int j = 0; j < JOBS; j++) {
            if (c_out[j] != want[j]) die("thread %d computed %#lx instead of %#lx", j, c_out[j], want[j]);
            if (c_end[j] <= c_start[j]) die("the clock went backwards");
            if (c_start[j] < start) start = c_start[j];
            if (c_end[j] > end) end = c_end[j];
        }
        t = end - start;
        par_all += t;
        if (t < par) par = t;
        double fastest = (double)solo / (double)par, total = (double)solo_all / (double)par_all;
        speedup = fastest > total ? fastest : total;
        cpus = __builtin_popcount(c_cpus);
    }

    phase = "contended counters";
    spawn(c_contend);
    c_contend(0);
    join();
    u64 all = 2 * JOBS * ATOMIC_EACH, got = c_add + c_cas, held = JOBS * MUTEX_EACH;
    if (got != all) die("atomic=%lu/%lu", got, all);
    if (c_plain != held) die("mutex=%lu/%lu", c_plain, held);
    if (cpus != JOBS) die("cpus=%d speedup=%.2f: the threads never ran on four CPUs", cpus, speedup);
    if (speedup < 1.8) die("speedup=%.2f with cpus=%d, wanted 1.80", speedup, cpus);
    ok("cpus=%d speedup=%.2f atomic=%lu/%lu mutex=%lu/%lu", cpus, speedup, got, all, c_plain, held);
}

/* ---------- 서브테스트마다 프로세스 하나 ---------- */

static const struct { const char *name; void (*run)(void); } tests[] = {
    { "a", test_a }, { "b", test_b }, { "c", test_c },
};
#define TESTS (int)(sizeof tests / sizeof *tests)

static volatile pid_t running;
static void on_parent_alarm(int s) { (void)s; if (running > 0) kill(running, SIGKILL); }

int main(int argc, char **argv)
{
    int limit = 120, bad = 0, pick = 0, i = 1;
    if (argc > 2 && !strcmp(argv[1], "-t")) limit = atoi(argv[2]), i = 3;
    if (limit <= 0) goto usage;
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
            signal(SIGALRM, on_alarm);
            on(SIGSEGV, on_segv);
            on(SIGBUS, on_segv);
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
    fputs("usage: " NAME " [-t SECONDS] [a|b|c ...]\n", stderr);
    return 2;
}

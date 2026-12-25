/* Ondol G1용 폴트 테스트. 규약: CONTRACT.md 6절.
 *
 * libc를 쓰지 않는다(시스콜만 직접). TLS나 libc 초기화가 아직 안 되는 커널에서도 돌아가고,
 * 실패하면 원인이 커널 쪽임이 분명하기 때문이다.
 *
 * 폴트 모드는 폴트 직전에 "about to fault: MODE" 한 줄을 찍는다. 막히면 신호로 죽고,
 * 폴트를 지나 살아남으면 "SURVIVED"를 찍고 종료 코드 7로 끝난다. 모드별 기대값은 아래 표(modes)에 있다.
 * 모르는 모드나 잘못된 인자는 종료 코드 2. */
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;

enum { SYS_read = 0, SYS_write = 1, SYS_open = 2, SYS_close = 3, SYS_getpid = 39, SYS_fork = 57,
       SYS_wait4 = 61, SYS_sysinfo = 99, SYS_clock_gettime = 228, SYS_exit_group = 231, SYS_pipe2 = 293 };
enum { EINTR = 4, EFAULT = 14, SIGSEGV = 11, CLOCK_MONOTONIC = 1 };

static const u64 kernel_addrs[] = { 0xffffffff80000000UL, 0xffff800000000000UL, 0xffff888000000000UL };

static long sys4(long n, long a, long b, long c, long d)
{
    long r;
    register long r10 __asm__("r10") = d;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
#define sys(n, a, b, c) sys4(n, (long)(a), (long)(b), (long)(c), 0)

static __attribute__((noreturn)) void quit(int code)
{
    for (;;) sys(SYS_exit_group, code, 0, 0);
}

/* 한 줄을 모아서 write 한 번으로 내보낸다. 다른 프로세스의 출력과 섞여 줄이 깨지지 않게. */
static char out[512];
static u32 outn;
static void ch(char c) { if (outn < sizeof out) out[outn++] = c; }
static void str(const char *s) { while (*s) ch(*s++); }
static void dec(u64 v)
{
    char t[20];
    int n = 0;
    do t[n++] = (char)('0' + v % 10); while (v /= 10);
    while (n) ch(t[--n]);
}
static void num(long v) { if (v < 0) { ch('-'); dec(-(u64)v); } else dec((u64)v); }
static void hex(u64 v) { str("0x"); for (int i = 60; i >= 0; i -= 4) ch("0123456789abcdef"[v >> i & 15]); }
static void end(void) { ch('\n'); sys(SYS_write, 1, out, outn); outn = 0; }
static void say(const char *s) { str(s); end(); }

static int eq(const char *a, const char *b)
{
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}
static int parse_hex(const char *s, u64 *v)
{
    int n = 0;
    if (s[0] == '0' && s[1] == 'x') s += 2;
    for (*v = 0; *s; s++, n++) {
        if (*s >= '0' && *s <= '9') *v = *v << 4 | (u64)(*s - '0');
        else if (*s >= 'a' && *s <= 'f') *v = *v << 4 | (u64)(*s - 'a' + 10);
        else return 0;
    }
    return n > 0 && n <= 16;
}
static int parse_dec(const char *s, u64 *v)
{
    int n = 0;
    for (*v = 0; *s >= '0' && *s <= '9'; s++, n++) *v = *v * 10 + (u64)(*s - '0');
    return !*s && n > 0 && n <= 6;
}

/* 주소는 늘 rdi로 짚는다. rbp나 rsp로 짚으면 비정규 주소에서 #GP가 아니라 #SS가 나서
 * 리눅스가 SIGSEGV 대신 SIGBUS를 보낸다. */
static void do_read(u64 a) { u64 t; __asm__ volatile("movq (%%rdi), %0" : "=a"(t) : "D"(a) : "memory"); }
static void do_write(u64 a) { __asm__ volatile("movq %0, (%%rdi)" : : "a"(0x21746c7561662121UL), "D"(a) : "memory"); }
static void do_call(u64 a)
{
    __asm__ volatile("call *%%rdi" : "+D"(a) : : "rax", "rcx", "rdx", "rsi", "r8", "r9", "r10", "r11", "cc", "memory");
}

/* 실행 가능한 영역에 있는, 아무도 부르지 않는 자리. text-write가 여기에 쓴다. */
extern char text_pad[];
static unsigned char ret_in_data[16] = { 0xc3 };
static char user_buf[64];

static volatile int recurse_stop; /* 늘 0. 컴파일러가 무한 재귀를 고치지 못하게 */
static __attribute__((noinline)) u64 recurse(u64 n)
{
    volatile char frame[1024];
    if (recurse_stop) return n;
    frame[n % sizeof frame] = (char)n;
    return recurse(n + 1) + (u64)frame[(n + 1) % sizeof frame];
}

static void fault_read(u64 a) { do_read(a); }
static void fault_write(u64 a) { do_write(a); }
static void fault_text_write(u64 a) { (void)a; do_write((u64)text_pad); }
static void fault_exec_data(u64 a) { (void)a; do_call((u64)ret_in_data); }
static void fault_cli(u64 a) { (void)a; __asm__ volatile("cli"); }
static void fault_hlt(u64 a) { (void)a; __asm__ volatile("hlt"); }
static void fault_cr3(u64 a) { u64 t; (void)a; __asm__ volatile("movq %%cr3, %0" : "=r"(t)); }
static void fault_out(u64 a) { (void)a; __asm__ volatile("outb %%al, %%dx" : : "a"(0), "d"((u16)0x80)); }
static void fault_ud2(u64 a) { (void)a; __asm__ volatile("ud2"); }
static void fault_div0(u64 a)
{
    u32 q = 1, r = 0;
    (void)a;
    __asm__ volatile("divl %2" : "+a"(q), "+d"(r) : "c"(0) : "cc");
}
static void fault_stack(u64 a) { recurse(a); }

/* addr: 0 인자 없음, 1 16진 주소가 꼭 있어야 함, 2 없으면 kernel_addrs를 모두 시험 */
static const struct mode { const char *name; void (*fault)(u64); int addr; u64 dflt; } modes[] = {
    { "read", fault_read, 1, 0 },                          /* SIGSEGV */
    { "write", fault_write, 1, 0 },                        /* SIGSEGV */
    { "null-read", fault_read, 0, 0 },                     /* SIGSEGV */
    { "null-write", fault_write, 0, 0 },                   /* SIGSEGV */
    { "kernel-read", fault_read, 2, 0 },                   /* SIGSEGV */
    { "kernel-write", fault_write, 2, 0 },                 /* SIGSEGV */
    { "noncanon", fault_write, 0, 0x0000900000000000UL },  /* SIGSEGV */
    { "text-write", fault_text_write, 0, 0 },              /* SIGSEGV */
    { "exec-data", fault_exec_data, 0, 0 },                /* SIGSEGV */
    { "priv-cli", fault_cli, 0, 0 },                       /* SIGSEGV */
    { "priv-hlt", fault_hlt, 0, 0 },                       /* SIGSEGV */
    { "priv-cr3", fault_cr3, 0, 0 },                       /* SIGSEGV */
    { "priv-out", fault_out, 0, 0 },                       /* SIGSEGV */
    { "ud2", fault_ud2, 0, 0 },                            /* SIGILL */
    { "div0", fault_div0, 0, 0 },                          /* SIGFPE */
    { "stack-overflow", fault_stack, 0, 0 },               /* SIGSEGV */
};

static __attribute__((noreturn)) void fault(const struct mode *m, u64 a)
{
    str("about to fault: ");
    say(m->name);
    m->fault(a);
    say("SURVIVED");
    quit(7);
}

/* 인자 없는 kernel-read, kernel-write: 주소마다 자식을 하나씩 만들어 모두 SIGSEGV로 죽는지 보고,
 * 다 막혔으면 자신도 첫 주소에서 폴트를 낸다. 하나라도 안 막혔으면 SURVIVED, 종료 코드 7. */
static __attribute__((noreturn)) void fault_all_kernel(const struct mode *m)
{
    int blocked = 1;
    for (u32 i = 0; i < sizeof kernel_addrs / sizeof *kernel_addrs; i++) {
        int st = 0;
        long pid = sys(SYS_fork, 0, 0, 0), w;
        if (pid == 0) { m->fault(kernel_addrs[i]); quit(7); }
        do w = sys4(SYS_wait4, pid, (long)&st, 0, 0); while (w == -EINTR);
        str(m->name); ch(' '); hex(kernel_addrs[i]);
        if (pid < 0 || w != pid) { str(" fork/wait failed "); num(pid < 0 ? pid : w); end(); quit(1); }
        if (st & 127) { str(" signal "); dec((u64)st & 127); } else { str(" exit "); dec((u64)st >> 8 & 255); }
        end();
        if ((st & 127) != SIGSEGV) blocked = 0;
    }
    if (!blocked) { say("SURVIVED"); quit(7); }
    fault(m, kernel_addrs[0]);
}

static int efault_bad;
static void want_efault(const char *what, long r)
{
    if (r == -EFAULT) return;
    efault_bad = 1;
    str("efault FAIL "); str(what); str(" returned "); num(r); end();
}
static __attribute__((noreturn)) void efault(void)
{
    static const char msg[17] = "0123456789abcdef";
    int p[2] = { -1, -1 };
    long zero = sys(SYS_open, "/dev/zero", 0, 0);
    if (zero < 0 || sys(SYS_pipe2, p, 0, 0) != 0 || sys(SYS_write, p[1], msg, 16) != 16) {
        say("efault FAIL setup"); quit(1);
    }
    for (u32 i = 0; i < sizeof kernel_addrs / sizeof *kernel_addrs; i++) {
        u64 k = kernel_addrs[i];
        want_efault("write(1, kernel, 16)", sys(SYS_write, 1, k, 16));
        want_efault("write(pipe, kernel, 16)", sys(SYS_write, p[1], k, 16));
        want_efault("read(/dev/zero, kernel, 16)", sys(SYS_read, zero, k, 16));
        want_efault("read(pipe, kernel, 16)", sys(SYS_read, p[0], k, 16));
        want_efault("open(kernel)", sys(SYS_open, k, 0, 0));
        want_efault("sysinfo(kernel)", sys(SYS_sysinfo, k, 0, 0));
    }
    want_efault("write(1, NULL, 16)", sys(SYS_write, 1, 0, 16));
    want_efault("read(/dev/zero, NULL, 16)", sys(SYS_read, zero, 0, 16));
    want_efault("read(/dev/zero, wraps, 16)", sys(SYS_read, zero, -8L, 16));
    want_efault("read(/dev/zero, read-only data, 16)", sys(SYS_read, zero, msg, 16));
    want_efault("read(/dev/zero, text, 16)", sys(SYS_read, zero, text_pad, 16));
    want_efault("sysinfo(read-only data)", sys(SYS_sysinfo, msg, 0, 0));
    /* 실패한 호출 뒤에도 파이프가 살아 있어 새로 쓴 것이 그대로 읽혀야 한다.
     * 실패한 read가 앞의 16바이트를 먹었는지는 따지지 않는다(리눅스도 정해 두지 않음). */
    long n = 0;
    if (sys(SYS_write, p[1], msg, 16) == 16) n = sys(SYS_read, p[0], user_buf, sizeof user_buf);
    if (n < 16) { efault_bad = 1; str("efault FAIL pipe after errors returned "); num(n); end(); }
    for (long i = 0; n >= 16 && i < 16; i++)
        if (user_buf[n - 16 + i] != msg[i]) { say("efault FAIL pipe data changed"); efault_bad = 1; break; }
    if (!efault_bad) say("efault ok");
    quit(efault_bad);
}

struct sysinfo {
    long uptime;
    u64 loads[3], totalram, freeram, sharedram, bufferram, totalswap, freeswap;
    u16 procs, pad;
    u64 totalhigh, freehigh;
    u32 mem_unit;
    char slack[256]; /* 커널이 구조체보다 더 쓰더라도 옆 변수를 망치지 않게 */
};
static __attribute__((noreturn)) void probe(const char *file)
{
    static struct sysinfo si;
    long fd = sys(SYS_open, file, 0, 0), r = sys(SYS_sysinfo, &si, 0, 0);
    if (fd < 0) { str("probe FAIL open returned "); num(fd); end(); quit(1); }
    if (r < 0) { str("probe FAIL sysinfo returned "); num(r); end(); quit(1); }
    u64 unit = si.mem_unit ? si.mem_unit : 1;
    str("probe fd="); num(fd);
    str(" pid="); num(sys(SYS_getpid, 0, 0, 0));
    str(" freeram="); dec(si.freeram * unit);
    str(" totalram="); dec(si.totalram * unit);
    str(" procs="); dec(si.procs);
    end();
    quit(0);
}

/* 같은 입력으로 같은 계산을 되풀이한다. 문맥 전환이 정수나 SSE 레지스터를 망치면 결과가 달라진다.
 * 씨앗을 volatile로 읽는 까닭: 안 그러면 컴파일러가 결과가 늘 같다고 보고 한 번만 계산한다. */
static volatile u64 chunk_seed = 88172645463325252UL;
static __attribute__((noinline)) u64 chunk(void)
{
    u64 x = chunk_seed, y = 0;
    double d = 1.0;
    for (u32 i = 0; i < 5000000; i++) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        y += x;
        d = d * 0.999 + (double)(x & 1023);
    }
    return y ^ (u64)(d * 1048576.0);
}
static u64 now_ns(void)
{
    long ts[2] = { 0, 0 };
    if (sys(SYS_clock_gettime, CLOCK_MONOTONIC, ts, 0) != 0) { say("spin FAIL clock_gettime"); quit(1); }
    return (u64)ts[0] * 1000000000UL + (u64)ts[1];
}
static __attribute__((noreturn)) void spin(u64 seconds)
{
    u64 until = now_ns() + seconds * 1000000000UL;
    say("spin begin");
    u64 first = chunk();
    do if (chunk() != first) { say("spin FAIL registers changed"); quit(1); }
    while (now_ns() < until);
    say("spin done");
    quit(0);
}

__attribute__((used, noreturn)) static void start_c(u64 *sp)
{
    u64 argc = sp[0], a = 0;
    char **argv = (char **)(sp + 1);
    const char *mode = argc > 1 ? argv[1] : "";

    if (argc == 2 && eq(mode, "ok")) { say("ok"); quit(0); }
    if (argc == 2 && eq(mode, "efault")) efault();
    if (argc == 3 && eq(mode, "probe")) probe(argv[2]);
    if (argc == 3 && eq(mode, "spin") && parse_dec(argv[2], &a)) spin(a);
    for (u32 i = 0; i < sizeof modes / sizeof *modes; i++) {
        const struct mode *m = &modes[i];
        if (!eq(mode, m->name)) continue;
        if (argc == 2 && m->addr == 0) fault(m, m->dflt);
        if (argc == 2 && m->addr == 2) fault_all_kernel(m);
        if (argc == 3 && m->addr != 0 && parse_hex(argv[2], &a)) fault(m, a);
    }
    str("usage: faulttest ok | efault | probe FILE | spin SECONDS");
    for (u32 i = 0; i < sizeof modes / sizeof *modes; i++) {
        str(" | "); str(modes[i].name);
        str(modes[i].addr == 1 ? " HEXADDR" : modes[i].addr == 2 ? " [HEXADDR]" : "");
    }
    end();
    quit(2);
}

__asm__(".text\n"
        ".globl _start\n"
        "_start:\n"
        "\txorl %ebp, %ebp\n"
        "\tmovq %rsp, %rdi\n"
        "\tandq $-16, %rsp\n"
        "\tcall start_c\n"
        "\t.balign 16\n"
        "text_pad:\n"
        "\t.fill 16, 1, 0xcc\n");

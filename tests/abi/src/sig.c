// Signals: delivery, masks, frames, restarts, timers and clocks.
#include "t.h"
#include <setjmp.h>
#include <sys/ucontext.h>
#include <sys/times.h>

static volatile int hits, last_sig, order[64], norder;
static void count(int s) { hits++, last_sig = s; }
static void note(int s) { if (norder < 64) order[norder++] = s; }

static void on(int sig, void (*fn)(int), int flags) {
    struct sigaction sa = {.sa_handler = fn, .sa_flags = flags};
    MUST(!sigaction(sig, &sa, 0));
}

static int die_sig;
static void die(void) {
    raise(die_sig);
    P("survived %s\n", S(die_sig));
}

CASE(sig_default_actions) {
    for (int s = 1; s <= 64; s++) {
        if (s == 32 || s == 33 || s == 34) continue;  // libc keeps these for itself
        die_sig = s;
        pid_t p = fork();
        if (!p) { die(); _exit(0); }
        int st;
        waitpid(p, &st, WUNTRACED);
        show_status(S(s), st);
        if (WIFSTOPPED(st)) kill(p, SIGKILL), reap(p);
    }
}

CASE(sig_errors) {
    struct sigaction sa = {.sa_handler = count};
    R(sigaction(SIGKILL, &sa, 0));
    R(sigaction(SIGSTOP, &sa, 0));
    R(sigaction(SIGKILL, 0, &sa));
    R(syscall(SYS_rt_sigaction, 0, 0, 0, 8));
    R(syscall(SYS_rt_sigaction, 65, 0, 0, 8));
    R(syscall(SYS_rt_sigaction, 5, 0, 0, 4));
    R(syscall(SYS_rt_sigprocmask, 77, 0, 0, 8));
    sigset_t s;
    sigemptyset(&s);
    R(syscall(SYS_rt_sigprocmask, 77, &s, 0, 8));
    R(syscall(SYS_rt_sigprocmask, 0, &s, 0, 16));
    R(syscall(SYS_rt_sigprocmask, 0, 8, 0, 8));
    R(kill(getpid(), 65));
    R(kill(getpid(), -1));
    R(kill(1 << 21, 0));
    R(kill(-(1 << 21), 0));
    R(kill(getpid(), 0));
    R(syscall(SYS_tkill, getpid(), 0));
    R(syscall(SYS_tkill, 0, 0));
    R(syscall(SYS_tgkill, getpid(), 1 << 21, 0));
    // KILL and STOP cannot be blocked.
    sigfillset(&s);
    R(sigprocmask(SIG_BLOCK, &s, 0));
    sigprocmask(0, 0, &s);
    P("KILL %d STOP %d TERM %d\n", sigismember(&s, SIGKILL), sigismember(&s, SIGSTOP), sigismember(&s, SIGTERM));
}

CASE(sig_handler_basic) {
    on(SIGUSR1, count, 0);
    raise(SIGUSR1);
    P("hits %d last %s\n", hits, S(last_sig));
    on(SIGUSR1, count, SA_RESETHAND);
    raise(SIGUSR1);
    struct sigaction sa;
    sigaction(SIGUSR1, 0, &sa);
    P("hits %d, back to default %d\n", hits, sa.sa_handler == SIG_DFL);
    signal(SIGUSR1, SIG_IGN);
    raise(SIGUSR1);
    P("hits %d\n", hits);
    // What was set comes back unchanged.
    sigset_t m;
    sigemptyset(&m), sigaddset(&m, SIGHUP), sigaddset(&m, SIGTERM);
    struct sigaction in = {.sa_handler = count, .sa_flags = SA_NODEFER | SA_RESTART, .sa_mask = m};
    sigaction(SIGUSR2, &in, &sa);
    P("was default %d\n", sa.sa_handler == SIG_DFL);
    sigaction(SIGUSR2, 0, &sa);
    P("handler %d flags %x mask %d %d %d\n", sa.sa_handler == count, sa.sa_flags & ~0x04000000,
      sigismember(&sa.sa_mask, SIGHUP), sigismember(&sa.sa_mask, SIGTERM), sigismember(&sa.sa_mask, SIGINT));
}

static volatile int depth, max_depth, again;
static void nest(int s) {
    depth++;
    if (depth > max_depth) max_depth = depth;
    if (again-- > 0) raise(s);
    depth--;
}

CASE(sig_nodefer) {
    on(SIGUSR1, nest, 0);
    again = 3, max_depth = 0;
    raise(SIGUSR1);
    P("deferred: depth %d left %d\n", max_depth, again);
    on(SIGUSR1, nest, SA_NODEFER);
    again = 3, max_depth = 0;
    raise(SIGUSR1);
    P("nodefer: depth %d left %d\n", max_depth, again);
}

static void show_mask(int s) {
    sigset_t m;
    sigprocmask(0, 0, &m);
    P("in %s: USR1 %d USR2 %d HUP %d TERM %d\n", S(s), sigismember(&m, SIGUSR1), sigismember(&m, SIGUSR2),
      sigismember(&m, SIGHUP), sigismember(&m, SIGTERM));
}

CASE(sig_masks) {
    sigset_t m, old, p;
    struct sigaction sa = {.sa_handler = show_mask};
    sigemptyset(&sa.sa_mask), sigaddset(&sa.sa_mask, SIGHUP);
    sigaction(SIGUSR1, &sa, 0);
    raise(SIGUSR1);
    sigprocmask(0, 0, &old);
    P("after: USR1 %d HUP %d\n", sigismember(&old, SIGUSR1), sigismember(&old, SIGHUP));
    on(SIGUSR2, count, 0);
    sigemptyset(&m), sigaddset(&m, SIGUSR2);
    sigprocmask(SIG_BLOCK, &m, &old);
    raise(SIGUSR2), raise(SIGUSR2), raise(SIGUSR2);
    sigpending(&p);
    P("pending %d, hits %d\n", sigismember(&p, SIGUSR2), hits);
    sigprocmask(SIG_SETMASK, &old, 0);
    P("delivered on unblock, once: %d\n", hits);
    sigpending(&p);
    P("pending %d\n", sigismember(&p, SIGUSR2));
    // Ignoring a pending signal throws it away.
    sigprocmask(SIG_BLOCK, &m, 0);
    raise(SIGUSR2);
    signal(SIGUSR2, SIG_IGN);
    on(SIGUSR2, count, 0);
    sigprocmask(SIG_UNBLOCK, &m, 0);
    P("hits %d\n", hits);
    // A child starts with the mask but with nothing pending.
    sigprocmask(SIG_BLOCK, &m, 0);
    raise(SIGUSR2);
    pid_t k = fork();
    if (!k) {
        sigpending(&p), sigprocmask(0, 0, &old);
        P("child: masked %d pending %d\n", sigismember(&old, SIGUSR2), sigismember(&p, SIGUSR2));
        _exit(0);
    }
    reap(k);
}

CASE(sig_order) {
    // Several at once: standard signals from the lowest number, then the queued ones in order.
    sigset_t m, old;
    sigfillset(&m);
    int sigs[] = {SIGTERM, SIGUSR2, SIGHUP, SIGUSR1, 40, 36, 40, 40, SIGALRM};
    for (int i = 0; i < 9; i++) {
        struct sigaction sa = {.sa_handler = note};
        sigfillset(&sa.sa_mask);
        sigaction(sigs[i], &sa, 0);
    }
    sigprocmask(SIG_BLOCK, &m, &old);
    for (int i = 0; i < 9; i++) kill(getpid(), sigs[i]);
    sigprocmask(SIG_SETMASK, &old, 0);
    for (int i = 0; i < norder; i++) P("%s\n", S(order[i]));
}

static void show_info(int s, siginfo_t *si, void *u) {
    (void)u;
    P("%s code %d pid ok %d uid %d value %d\n", S(s), si->si_code, si->si_pid == getpid(), si->si_uid,
      si->si_code == SI_QUEUE ? si->si_value.sival_int : 0);
}

CASE(sig_info) {
    struct sigaction sa = {.sa_sigaction = show_info, .sa_flags = SA_SIGINFO};
    sigaction(SIGUSR1, &sa, 0);
    sigaction(40, &sa, 0);
    kill(getpid(), SIGUSR1);
    raise(SIGUSR1);
    sigqueue(getpid(), SIGUSR1, (union sigval){.sival_int = 1234});
    sigset_t m;
    sigemptyset(&m), sigaddset(&m, 40);
    sigprocmask(SIG_BLOCK, &m, 0);
    for (int i = 1; i < 4; i++) sigqueue(getpid(), 40, (union sigval){.sival_int = i});
    sigprocmask(SIG_UNBLOCK, &m, 0);
}

static void show_child(int s, siginfo_t *si, void *u) {
    (void)u;
    P("%s code %d status %d pid set %d\n", S(s), si->si_code, si->si_status, si->si_pid > 1);
}

CASE(sig_child_info) {
    struct sigaction sa = {.sa_sigaction = show_child, .sa_flags = SA_SIGINFO | SA_RESTART};
    sigaction(SIGCHLD, &sa, 0);
    pid_t p = fork();
    if (!p) _exit(13);
    reap(p);
    p = fork();
    if (!p) raise(SIGTERM);
    reap(p);
    p = fork();
    if (!p) { raise(SIGSTOP); msleep(60); _exit(0); }  // two signals close together would merge
    waitpid(p, 0, WUNTRACED);
    msleep(20);
    kill(p, SIGCONT);
    reap(p);
    sa.sa_flags |= SA_NOCLDSTOP;
    sigaction(SIGCHLD, &sa, 0);
    P("without stops\n");
    p = fork();
    if (!p) { raise(SIGSTOP); _exit(0); }
    waitpid(p, 0, WUNTRACED);
    kill(p, SIGCONT);
    reap(p);
}

CASE(sig_child_ignored) {
    signal(SIGCHLD, SIG_IGN);
    pid_t p = fork();
    if (!p) _exit(1);
    // With SIGCHLD ignored wait blocks until every child is gone and then fails.
    R(waitpid(-1, 0, 0));
    R(kill(p, 0));
    struct sigaction sa = {.sa_handler = count, .sa_flags = SA_NOCLDWAIT};
    sigaction(SIGCHLD, &sa, 0);
    p = fork();
    if (!p) _exit(1);
    int r;
    while ((r = waitpid(-1, 0, 0)) == -1 && errno == EINTR) {}
    P("wait %d %s, handler still ran %d\n", r, E(errno), hits);
}

CASE(sig_groups) {
    int up[2];
    pipe(up);
    pid_t lead = fork();
    if (!lead) {
        setpgid(0, 0);
        for (int i = 0; i < 2; i++) if (!fork()) { write(up[1], "x", 1); for (;;) pause(); }
        write(up[1], "x", 1);
        int st, n = 0;
        signal(SIGTERM, SIG_IGN);
        while (wait(&st) > 0) n += WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM;
        P("members killed %d\n", n);
        _exit(0);
    }
    char b[3];
    for (int i = 0; i < 3; i++) read(up[0], b, 1);
    msleep(30);
    int sent = kill(-lead, SIGTERM);
    show_status("leader", reap(lead));
    P("sent %d\n", sent);
    R(kill(-lead, SIGTERM));
    pid_t p = fork();
    if (!p) {
        setpgid(0, 0);
        on(SIGUSR1, count, 0);
        kill(0, SIGUSR1);
        P("kill(0) reaches the caller %d\n", hits);
        _exit(0);
    }
    show_status("child", reap(p));
}

// Interrupted calls

static void timer_ms(int ms) {
    struct itimerval it = {.it_value = {ms / 1000, ms % 1000 * 1000}};
    setitimer(ITIMER_REAL, &it, 0);
}

CASE(sig_eintr) {
    int p[2];
    char c;
    pipe(p);
    struct pollfd pf = {p[0], POLLIN, 0};
    struct timeval tv = {5, 0};
    struct timespec ts = {5, 0}, rem = {0, 0};
    for (int restart = 0; restart < 2; restart++) {
        P("SA_RESTART %d\n", restart);
        on(SIGALRM, count, restart ? SA_RESTART : 0);
        hits = 0;
        if (!restart) { timer_ms(40); R(read(p[0], &c, 1)); }
        timer_ms(40); R(poll(&pf, 1, 5000));
        timer_ms(40); R(select(0, 0, 0, 0, &tv));
        timer_ms(40); R(pause());
        timer_ms(40);
        R(nanosleep(&ts, &rem));
        P("remaining %d\n", rem.tv_sec == 4 && rem.tv_nsec > 800000000 && rem.tv_nsec < 1000000000);
        pid_t k = fork();
        if (!k) { msleep(200); _exit(4); }
        int st = 0;
        timer_ms(40);
        long r = waitpid(k, &st, 0);
        P("waitpid %s\n", r == k ? "finished" : E(errno));
        show_status("child", r == k ? st : reap(k));
        P("handler ran %d\n", hits);
    }
}

CASE(sig_restart_read) {
    int p[2];
    char b[8] = {0};
    pipe(p);
    on(SIGALRM, count, SA_RESTART);
    pid_t k = fork();
    if (!k) { msleep(150); write(p[1], "late", 4); _exit(0); }
    timer_ms(40);
    R(read(p[0], b, 8));
    show_bytes("b", b, 4);
    P("handler ran %d\n", hits);
    reap(k);
    // A write that already moved some bytes returns their count.
    static char big[200000];
    on(SIGALRM, count, 0);
    timer_ms(60);
    R(write(p[1], big, sizeof big));
}

CASE(sig_stop_continue_sleep) {
    // Stopping and continuing does not cut a sleep short and does not return EINTR.
    pid_t p = fork();
    if (!p) {
        int64_t t = now_ms();
        struct timespec ts = {0, 300000000};
        int r = nanosleep(&ts, 0);
        P("nanosleep %d, long enough %d\n", r, now_ms() - t >= 299);
        int q[2];
        pipe(q);
        struct pollfd f = {q[0], POLLIN, 0};
        t = now_ms();
        r = poll(&f, 1, 300);
        P("poll %d, long enough %d\n", r, now_ms() - t >= 299);
        _exit(0);
    }
    for (int i = 0; i < 2; i++) {
        msleep(60 + i * 260);
        kill(p, SIGSTOP);
        msleep(40);
        kill(p, SIGCONT);
    }
    show_status("child", reap(p));
}

CASE(sig_suspend_wait) {
    sigset_t block, none, old;
    on(SIGUSR1, count, 0);
    sigemptyset(&block), sigaddset(&block, SIGUSR1);
    sigprocmask(SIG_BLOCK, &block, &old);
    raise(SIGUSR1);
    sigemptyset(&none);
    R(sigsuspend(&none));
    P("hits %d\n", hits);
    sigset_t now;
    sigprocmask(0, 0, &now);
    P("mask is back %d\n", sigismember(&now, SIGUSR1));
    raise(SIGUSR1);
    siginfo_t si;
    R(sigwaitinfo(&block, &si));
    P("code %d hits %d\n", si.si_code, hits);
    struct timespec z = {0, 0}, s = {0, 40000000};
    R(sigtimedwait(&block, &si, &z));
    R(sigtimedwait(&block, &si, &s));
    // ppoll swaps the mask for the length of the wait.
    raise(SIGUSR1);
    R(ppoll(0, 0, &(struct timespec){1, 0}, &none));
    P("hits %d\n", hits);
    // init style: SIGCHLD blocked, then collected with sigtimedwait.
    sigaddset(&block, SIGCHLD);
    sigprocmask(SIG_BLOCK, &block, 0);
    pid_t p = fork();
    if (!p) _exit(0);
    P("%s\n", S(sigwaitinfo(&block, &si)));
    P("code %d pid ok %d\n", si.si_code, si.si_pid == p);
    reap(p);
}

// Frames

static sigjmp_buf jb;
static void jumper(int s) { siglongjmp(jb, s); }

CASE(sig_longjmp) {
    on(SIGUSR1, jumper, 0);
    for (int i = 0; i < 3; i++) {
        int r = sigsetjmp(jb, 1);
        if (!r) raise(SIGUSR1);
        P("jumped %s\n", S(r));
    }
    sigset_t m;
    sigprocmask(0, 0, &m);
    P("mask restored %d\n", !sigismember(&m, SIGUSR1));
}

static volatile int alt_inside, alt_flags;
static char *alt_base;
static void on_alt(int s) {
    char here;
    stack_t ss;
    (void)s;
    alt_inside = &here >= alt_base && &here < alt_base + 32768;
    sigaltstack(0, &ss);
    alt_flags = ss.ss_flags;
}
static void overflow(int n) {
    volatile char b[4096];
    b[0] = n;
    if (n) overflow(n + 1);
    b[1] = b[0];
}
static void overflowed(int s) {
    P("overflow caught as %s\n", S(s));
    _exit(0);
}

CASE(sig_altstack) {
    alt_base = mmap(0, 32768, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    stack_t ss = {.ss_sp = alt_base, .ss_size = 32768}, old;
    R(sigaltstack(&ss, &old));
    P("was off %d\n", old.ss_flags == SS_DISABLE);
    on(SIGUSR1, on_alt, SA_ONSTACK);
    raise(SIGUSR1);
    P("inside %d, flags %d\n", alt_inside, alt_flags);
    on(SIGUSR1, on_alt, 0);
    raise(SIGUSR1);
    P("inside %d, flags %d\n", alt_inside, alt_flags);
    R(sigaltstack(0, &old));
    P("base %d size %ld flags %d\n", old.ss_sp == alt_base, (long)old.ss_size, old.ss_flags);
    ss.ss_size = 100;
    R(sigaltstack(&ss, 0));
    ss.ss_flags = 99, ss.ss_size = 32768;
    R(sigaltstack(&ss, 0));
    pid_t p = fork();
    if (!p) {
        on(SIGSEGV, overflowed, SA_ONSTACK);
        overflow(1);
        _exit(1);
    }
    show_status("child", reap(p));
    p = fork();
    if (!p) {
        on(SIGSEGV, overflowed, 0);
        overflow(1);
        _exit(1);
    }
    show_status("no room for a frame", reap(p));
}

static void dirty(int s) {
    // Ruin everything a handler is allowed to ruin.
    hits += s != 0;
    __asm__ volatile(
        "mov $-1, %%rax\n mov %%rax, %%rcx\n mov %%rax, %%rdx\n mov %%rax, %%rsi\n mov %%rax, %%rdi\n"
        "mov %%rax, %%r8\n mov %%rax, %%r9\n mov %%rax, %%r10\n mov %%rax, %%r11\n"
        "movq %%rax, %%xmm0\n movq %%rax, %%xmm1\n movq %%rax, %%xmm7\n movq %%rax, %%xmm8\n movq %%rax, %%xmm15\n"
        "fninit\n" : : : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
        "xmm0", "xmm1", "xmm7", "xmm8", "xmm15", "memory");
}

CASE(sig_registers) {
    // A loop that holds values in every register while a fast timer interrupts it.
    on(SIGALRM, dirty, 0);
    struct itimerval it = {{0, 2000}, {0, 2000}};
    setitimer(ITIMER_REAL, &it, 0);
    unsigned long bad = 0;
    double one = 1.25;
    for (int round = 0; round < 60 || (hits < 20 && round < 5000); round++) {
        unsigned long ok = 0;
        long double top = 0;
        __asm__ volatile(
            "fldl %[one]\n"
            "movq $0x0123456789abcdef, %%r8\n movabs $0x0123456789abcdef, %%r8\n"
            "mov %%r8, %%r9\n mov %%r8, %%r10\n mov %%r8, %%r11\n mov %%r8, %%r12\n mov %%r8, %%r13\n mov %%r8, %%r14\n mov %%r8, %%r15\n"
            "mov %%r8, %%rdx\n mov %%r8, %%rsi\n mov %%r8, %%rdi\n mov %%r8, %%rbx\n"
            "movq %%r8, %%xmm0\n movq %%r8, %%xmm1\n movq %%r8, %%xmm7\n movq %%r8, %%xmm8\n movq %%r8, %%xmm15\n"
            // The red zone belongs to this code as well.
            "mov %%r8, -8(%%rsp)\n mov %%r8, -64(%%rsp)\n mov %%r8, -128(%%rsp)\n"
            "mov $400000, %%rcx\n 1: dec %%rcx\n jnz 1b\n"
            "xor %%eax, %%eax\n"
            "cmp %%r8, %%r9\n jne 2f\n cmp %%r8, %%r10\n jne 2f\n cmp %%r8, %%r11\n jne 2f\n cmp %%r8, %%r12\n jne 2f\n"
            "cmp %%r8, %%r13\n jne 2f\n cmp %%r8, %%r14\n jne 2f\n cmp %%r8, %%r15\n jne 2f\n cmp %%r8, %%rdx\n jne 2f\n"
            "cmp %%r8, %%rsi\n jne 2f\n cmp %%r8, %%rdi\n jne 2f\n cmp %%r8, %%rbx\n jne 2f\n"
            "cmp %%r8, -8(%%rsp)\n jne 2f\n cmp %%r8, -64(%%rsp)\n jne 2f\n cmp %%r8, -128(%%rsp)\n jne 2f\n"
            "movq %%xmm0, %%r9\n cmp %%r8, %%r9\n jne 2f\n movq %%xmm1, %%r9\n cmp %%r8, %%r9\n jne 2f\n"
            "movq %%xmm7, %%r9\n cmp %%r8, %%r9\n jne 2f\n movq %%xmm8, %%r9\n cmp %%r8, %%r9\n jne 2f\n"
            "movq %%xmm15, %%r9\n cmp %%r8, %%r9\n jne 2f\n"
            "inc %%eax\n 2: fstpt %[top]\n"
            : "=a"(ok), [top] "=m"(top)
            : [one] "m"(one)
            : "rcx", "rdx", "rsi", "rdi", "rbx", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
              "xmm0", "xmm1", "xmm7", "xmm8", "xmm15", "memory", "cc");
        if (!(ok & 1) || top != 1.25L) bad++;
    }
    timer_ms(0);
    P("bad rounds %lu, enough signals %d\n", bad, hits >= 10);
}

static void skip_fault(int s, siginfo_t *si, void *u) {
    ucontext_t *uc = u;
    greg_t *g = uc->uc_mcontext.gregs;
    P("%s at %p, trap %lld, write %lld, cr2 matches %d\n", S(s), si->si_addr, (long long)g[REG_TRAPNO],
      (long long)(g[REG_ERR] >> 1 & 1), (void *)g[REG_CR2] == si->si_addr);
    P("rbx seen %llx\n", (long long)g[REG_RBX]);
    g[REG_RIP] += 2;  // movb %al, (%rcx) is two bytes long
    g[REG_RBX] = 0x77;
    uc->uc_mcontext.fpregs->_xmm[5].element[0] = 0x99;
}

CASE(sig_context_edit) {
    struct sigaction sa = {.sa_sigaction = skip_fault, .sa_flags = SA_SIGINFO};
    sigaction(SIGSEGV, &sa, 0);
    unsigned long b = 0x1234, x = 0;
    __asm__ volatile("mov $0x10, %%ecx\n pxor %%xmm5, %%xmm5\n movb %%al, (%%rcx)\n movq %%xmm5, %1\n"
                     : "+b"(b), "=r"(x) : "a"(0) : "rcx", "xmm5", "memory");
    P("rbx now %lx, xmm5 now %lx\n", b, x);
}

static void clear_flags(int s) {
    unsigned long f;
    (void)s;
    __asm__ volatile("pushf\n pop %0" : "=r"(f));
    P("in handler DF %d\n", !!(f & 0x400));
}

CASE(sig_flags) {
    on(SIGUSR1, clear_flags, 0);
    unsigned long f;
    long pid = getpid();
    __asm__ volatile("std\n mov $62, %%eax\n syscall\n pushf\n pop %0\n cld"
                     : "=r"(f) : "D"(pid), "S"(SIGUSR1) : "rax", "rcx", "r11", "memory", "cc");
    P("after DF %d\n", !!(f & 0x400));
}

static void evil(int s, siginfo_t *si, void *u) {
    (void)s, (void)si;
    greg_t *g = ((ucontext_t *)u)->uc_mcontext.gregs;
    g[REG_EFL] |= 0x3000;           // ask for I/O privilege
    ((short *)&g[REG_CSGSFS])[0] = 0x08;  // and for a kernel code segment
}

CASE(sig_privilege) {
    // A forged frame must not give the program more than it had.
    pid_t p = fork();
    if (!p) {
        struct sigaction sa = {.sa_sigaction = evil, .sa_flags = SA_SIGINFO};
        sigaction(SIGUSR1, &sa, 0);
        raise(SIGUSR1);
        unsigned long f;
        unsigned short cs;
        __asm__ volatile("pushf\n pop %0\n mov %%cs, %1" : "=r"(f), "=r"(cs));
        // Whether such a frame kills or is put right differs; more rights must not come out.
        if ((f >> 12 & 3) || (cs & 3) != 3) P("iopl %lu ring %d\n", f >> 12 & 3, cs & 3);
        _exit(0);
    }
    int st = reap(p);
    P("ring 3 or dead %d\n", WIFEXITED(st) || WIFSIGNALED(st));
}

// Clocks

CASE(clock_basic) {
    struct timespec a, b, r;
    int ids[] = {CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_PROCESS_CPUTIME_ID, CLOCK_THREAD_CPUTIME_ID, CLOCK_MONOTONIC_RAW,
                 CLOCK_REALTIME_COARSE, CLOCK_MONOTONIC_COARSE, CLOCK_BOOTTIME};
    for (int i = 0; i < 8; i++) {
        int x = syscall(SYS_clock_gettime, ids[i], &a), y = syscall(SYS_clock_getres, ids[i], &r);
        P("clock %d: %d %d, sane %d, fine %d\n", ids[i], x, y, a.tv_nsec >= 0 && a.tv_nsec < 1000000000, r.tv_sec == 0 && r.tv_nsec > 0 && r.tv_nsec <= 10000000);
    }
    R(syscall(SYS_clock_gettime, 99, &a));
    R(syscall(SYS_clock_gettime, CLOCK_REALTIME, 8));
    clock_gettime(CLOCK_REALTIME, &a);
    P("after 2024 %d\n", a.tv_sec > 1704067200);
    struct timeval tv;
    R(gettimeofday(&tv, 0));
    T(labs(tv.tv_sec - a.tv_sec) < 2);
    T(labs(syscall(SYS_time, 0) - a.tv_sec) < 2);
    int back = 0;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (int i = 0; i < 20000; i++) {
        clock_gettime(CLOCK_MONOTONIC, &b);
        if (b.tv_sec < a.tv_sec || (b.tv_sec == a.tv_sec && b.tv_nsec < a.tv_nsec)) back++;
        a = b;
    }
    P("never goes back %d\n", back == 0);
    struct tms t;
    P("times advances %d\n", times(&t) > 0);
}

CASE(sleep_lengths) {
    int ms[] = {1, 10, 50, 120};
    for (int i = 0; i < 4; i++) {
        struct timespec a, b, t = {0, ms[i] * 1000000L};
        clock_gettime(CLOCK_MONOTONIC, &a);
        int r = nanosleep(&t, 0);
        clock_gettime(CLOCK_MONOTONIC, &b);
        long us = (b.tv_sec - a.tv_sec) * 1000000 + (b.tv_nsec - a.tv_nsec) / 1000;
        P("%d ms: %d, not early %d, not late %d\n", ms[i], r, us >= ms[i] * 1000, us < ms[i] * 1000 + 100000);
    }
    struct timespec t = {0, 1000000000}, n = {-1, 0};
    R(nanosleep(&t, 0));
    R(nanosleep(&n, 0));
    R(nanosleep((void *)8, 0));
    clock_gettime(CLOCK_MONOTONIC, &t);
    int64_t start = now_ms();
    t.tv_nsec += 60000000;
    if (t.tv_nsec >= 1000000000) t.tv_sec++, t.tv_nsec -= 1000000000;
    P("absolute sleep %d\n", clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, 0));
    P("long enough %d\n", now_ms() - start >= 58);
    t.tv_sec = 0; // the machine may have been up for a second only
    P("in the past %d\n", clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, 0));
}

CASE(timers) {
    on(SIGALRM, count, 0);
    R(alarm(100));
    R(alarm(50));
    R(alarm(0));
    R(alarm(0));
    struct itimerval it = {{0, 20000}, {0, 20000}}, old;
    R(setitimer(ITIMER_REAL, &it, 0));
    int64_t end = now_ms() + 3000;
    while (hits < 5 && now_ms() < end) pause();
    P("repeats %d\n", hits >= 5);
    it = (struct itimerval){{0, 0}, {0, 0}};
    R(setitimer(ITIMER_REAL, &it, &old));
    P("interval was %ld\n", (long)old.it_interval.tv_usec);
    int h = hits;
    msleep(60);
    P("quiet %d\n", hits == h);
    R(getitimer(ITIMER_REAL, &old));
    P("%ld %ld\n", (long)old.it_value.tv_sec, (long)old.it_value.tv_usec);
    it.it_value.tv_usec = 1000000;
    R(setitimer(ITIMER_REAL, &it, 0));
    R(setitimer(9, &it, 0));
    alarm(100);
    pid_t p = fork();
    if (!p) { P("child alarm %d\n", alarm(0)); _exit(0); }
    reap(p);
    P("parent alarm %d\n", alarm(0) > 95);
}

CASE(cpu_time) {
    struct timespec a, b;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &a);
    msleep(100);
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &b);
    long us = (b.tv_sec - a.tv_sec) * 1000000 + (b.tv_nsec - a.tv_nsec) / 1000;
    P("sleeping is free %d\n", us < 50000);
    int64_t t = now_ms();
    while (now_ms() - t < 120) {}
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &a);
    us = (a.tv_sec - b.tv_sec) * 1000000 + (a.tv_nsec - b.tv_nsec) / 1000;
    P("spinning is not %d\n", us > 60000);
    struct rusage ru;
    R(getrusage(RUSAGE_SELF, &ru));
    P("counted %d\n", ru.ru_utime.tv_sec * 1000000 + ru.ru_utime.tv_usec + ru.ru_stime.tv_sec * 1000000 + ru.ru_stime.tv_usec > 60000);
    P("maxrss %d\n", ru.ru_maxrss > 0);
    R(getrusage(RUSAGE_CHILDREN, &ru));
    R(getrusage(55, &ru));
}

CASE(random_calls) {
    unsigned char a[256], b[256];
    R(syscall(SYS_getrandom, a, 256, 0));
    R(syscall(SYS_getrandom, b, 256, 1));
    int seen[256] = {0}, kinds = 0;
    for (int i = 0; i < 256; i++) if (!seen[a[i]]++) kinds++;
    P("differ %d, spread %d\n", memcmp(a, b, 256) != 0, kinds > 100);
    R(syscall(SYS_getrandom, a, 0, 0));
    R(syscall(SYS_getrandom, 8, 16, 0));
    R(syscall(SYS_getrandom, a, 16, 0xff00));
}

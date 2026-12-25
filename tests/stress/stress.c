// Drives the kernel into corners on purpose: no memory, no process numbers, signals that hit in
// the middle of fork, vfork and execve, and system calls with nonsense for arguments.
// usage: stress NAME [SECONDS] [SEED]     prints "ok NAME ..." or "BAD NAME ...", exit code 0 or 1
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { PAGE = 4096 };
static const char *name;
static double seconds = 5;
static uint64_t rng = 88172645463325252u;

static uint64_t rnd(uint64_t n) {
    rng ^= rng << 13, rng ^= rng >> 7, rng ^= rng << 17;
    return (rng >> 11) % n;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void bad(const char *why, long v) {
    printf("BAD %s: %s (%ld, errno %d)\n", name, why, v, errno);
    fflush(stdout);
    _exit(1);
}
#define NEED(cond, v) ((cond) ? (void)0 : bad(#cond, (long)(v)))

/// Free memory in KiB, caches included.
static long available(void) {
    static char b[4096];
    int fd = open("/proc/meminfo", O_RDONLY);
    long n = read(fd, b, sizeof b - 1), sum = 0;
    close(fd);
    b[n > 0 ? n : 0] = 0;
    const char *keys[] = {"MemFree:", "Buffers:", "\nCached:"};
    for (int i = 0; i < 3; i++) {
        char *p = strstr(b, keys[i]);
        if (p) sum += atol(p + strlen(keys[i]));
    }
    return sum;
}

/// Gives the kernel a moment to bury the dead, then compares.
static void nothing_lost(long before, long slack) {
    long after = 0;
    for (int i = 0; i < 50 && (after = available()) < before - slack; i++) usleep(20000);
    NEED(after >= before - slack, before - after);
}

static int reap(pid_t p) {
    int st = 0;
    pid_t r;
    while ((r = waitpid(p, &st, 0)) < 0 && errno == EINTR) {}
    NEED(r == p, r);
    return st;
}

static void no_children_left(void) {
    errno = 0;
    pid_t r = waitpid(-1, 0, WNOHANG);
    NEED(r == -1 && errno == ECHILD, r);
}

static char *touch(size_t len, int v) {
    char *p = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 0;
    for (size_t i = 0; i < len; i += PAGE) p[i] = v;
    return p;
}

// --- running out of things --------------------------------------------------------------------

/// As many processes as the machine will bear, all alive at once.
static void fork_many(void) {
    int go[2], n = 0;
    static pid_t kids[40000];
    pipe(go);
    for (; n < 40000; n++) {
        pid_t p = fork();
        if (p < 0) break;
        if (!p) {
            char c;
            close(go[1]);
            read(go[0], &c, 1);
            _exit(n % 100);
        }
        kids[n] = p;
    }
    int e = errno, killed = 0;
    close(go[0]), close(go[1]);
    for (int i = 0; i < n; i++) {
        int st = reap(kids[i]);
        if (WIFSIGNALED(st)) killed++;
        else NEED(WEXITSTATUS(st) == i % 100, st);
    }
    NEED(n > 200, n);
    NEED(n == 40000 || e == EAGAIN || e == ENOMEM, e);
    fprintf(stderr, "%d processes, %d killed\n", n, killed);
}

/// The classic: everybody forks. Ends when the group is killed.
static void fork_bomb(void) {
    pid_t p = fork();
    if (!p) {
        setpgid(0, 0);
        for (;;) fork();
    }
    setpgid(p, p);
    usleep(seconds * 1e6);
    // One signal may miss a child that is just being born only if the kernel lets it.
    NEED(kill(-p, SIGKILL) == 0, p);
    reap(p);
    double end = now() + 60;
    while (kill(-p, 0) == 0 && now() < end) usleep(20000);
    NEED(kill(-p, 0) == -1 && errno == ESRCH, 0);
}

static void *idle(void *a) {
    pause();
    return a;
}

static void threads_many(void) {
    for (int round = 0; round < 3; round++) {
        pid_t p = fork();
        if (!p) {
            pthread_attr_t a;
            pthread_attr_init(&a);
            pthread_attr_setstacksize(&a, 16384);
            pthread_t t;
            int n = 0, r = 0;
            while (n < 20000 && !(r = pthread_create(&t, &a, idle, 0))) n++;
            NEED(n > 200 && (n == 20000 || r == EAGAIN), r);
            if (!round) fprintf(stderr, "%d threads\n", n);
            if (round == 1) execl("/bin/busybox", "sh", "-c", "exit 42", (char *)0);
            if (round == 2) raise(SIGKILL);
            exit(42);
        }
        int st = reap(p);
        NEED(st == (round == 2 ? SIGKILL : 42 << 8) || st == SIGKILL, st);
    }
}

/// One process takes all memory. It dies, the others do not notice.
static void hog(void) {
    pid_t witness = fork();
    if (!witness) {
        char *p = touch(4 << 20, 7);
        for (double end = now() + 600; now() < end; usleep(1000))
            for (size_t i = 0; i < 4 << 20; i += PAGE)
                if (p[i] != 7) _exit(1);
        _exit(0);
    }
    for (int i = 0; i < 4; i++) {
        pid_t p = fork();
        if (!p) {
            for (;;) if (!touch(1 << 20, 1)) _exit(9);
        }
        int st = reap(p);
        NEED(st == SIGKILL || st == 9 << 8, st);
    }
    NEED(kill(witness, SIGKILL) == 0, witness);
    NEED(reap(witness) == SIGKILL, 0);
}

/// Several at once, and each has children that share its pages until somebody writes.
static void hogs(void) {
    pid_t kids[8];
    for (int i = 0; i < 8; i++) {
        if (!(kids[i] = fork())) {
            size_t len = (10 + 5 * i) << 20;
            char *p = touch(len, i);
            for (double end = now() + seconds; p && now() < end;) {
                pid_t c = fork();
                if (!c) {
                    for (size_t o = 0; o < len; o += PAGE) {
                        if (p[o] != i) _exit(3);
                        p[o] = 99;
                    }
                    _exit(0);
                }
                if (c > 0) {
                    int st = reap(c);
                    if (st == 3 << 8) _exit(3);
                }
                for (size_t o = 0; o < len; o += PAGE) if (p[o] != i) _exit(3);
            }
            _exit(0);
        }
        NEED(kids[i] > 0, kids[i]);
    }
    int died = 0;
    for (int i = 0; i < 8; i++) {
        int st = reap(kids[i]);
        NEED(st == 0 || st == SIGKILL, st);
        died += st == SIGKILL;
    }
    fprintf(stderr, "%d of 8 killed\n", died);
}

/// Kernel memory that no process can be billed for: full pipes, by as many as it takes.
static void pipes_full(void) {
    static char junk[65536];
    pid_t kids[64];
    int n = 0;
    for (; n < 64; n++) {
        if (!(kids[n] = fork())) {
            int k = 0, fd[2];
            while (pipe2(fd, O_NONBLOCK) == 0) {
                if (write(fd[1], junk, sizeof junk) < 0 && errno == ENOMEM) break;
                k++;
            }
            sleep(1);
            _exit(k > 0 || errno == ENOMEM || errno == ENFILE ? 0 : 1);
        }
        if (kids[n] < 0) break;
    }
    int killed = 0;
    for (int i = 0; i < n; i++) {
        int st = reap(kids[i]);
        NEED(st == 0 || st == SIGKILL, st);
        killed += st != 0;
    }
    fprintf(stderr, "%d processes with full pipes, %d killed\n", n, killed);
}

/// Starting programs while hardly anything is free.
static void exec_starving(void) {
    pid_t hogpid = fork();
    if (!hogpid) {
        // Take all but a little, then breathe in and out around that point.
        while (available() > 14000 && touch(1 << 20, 1)) {}
        for (;;) {
            char *p = touch(4 << 20, 1);
            usleep(rnd(20000));
            if (p) munmap(p, 4 << 20);
        }
    }
    usleep(500000);
    int good = 0, failed = 0, killed = 0;
    for (double end = now() + seconds; now() < end;) {
        pid_t p = rnd(2) ? fork() : vfork();
        if (!p) {
            execl("/bin/busybox", "sh", "-c", "/bin/busybox seq 200 | /bin/busybox sort -n | /bin/busybox tail -n 1 >/dev/null; exit 42", (char *)0);
            _exit(43);
        }
        if (p < 0) {
            NEED(errno == ENOMEM || errno == EAGAIN, errno);
            failed++;
            usleep(1000);
            continue;
        }
        int st = reap(p);
        if (st == 42 << 8) good++;
        else if (WIFSIGNALED(st)) killed++;
        else failed++;
    }
    kill(hogpid, SIGKILL);
    reap(hogpid);
    fprintf(stderr, "%d good, %d failed, %d killed\n", good, failed, killed);
    NEED(good > 0, good);
}

/// A file larger than memory, written and read while memory is short.
static void cache_squeeze(void) {
    pid_t p = fork();
    if (!p) {
        while (available() > 40000 && touch(1 << 20, 1)) {}
        for (;;) pause();
    }
    static uint64_t b[8192];
    int fd = open("/tmp/squeeze", O_RDWR | O_CREAT | O_TRUNC, 0600);
    NEED(fd >= 0, fd);
    unlink("/tmp/squeeze");
    int n = 0;
    for (; n < 1400; n++) {
        for (int i = 0; i < 8192; i++) b[i] = (uint64_t)n << 32 | i;
        long r = write(fd, b, sizeof b);
        if (r != sizeof b) {
            NEED(errno == ENOSPC || r > 0, r);
            break;
        }
    }
    lseek(fd, 0, SEEK_SET);
    for (int k = 0; k < n; k++) {
        NEED(read(fd, b, sizeof b) == sizeof b, k);
        for (int i = 0; i < 8192; i++) NEED(b[i] == ((uint64_t)k << 32 | i), k);
    }
    close(fd);
    kill(p, SIGKILL);
    reap(p);
    fprintf(stderr, "%d x 64 KiB\n", n);
}

// --- signals at the worst moment --------------------------------------------------------------

static volatile sig_atomic_t alarms, chlds;
static void on_alarm(int s) { (void)s, alarms++; }
static void on_chld(int s) { (void)s, chlds++; }

/// A timer that fires all the time while the process does nothing but fork, vfork, exec and wait.
static void alarm_storm(void) {
    struct sigaction a = {.sa_handler = on_alarm, .sa_flags = SA_RESTART}, c = {.sa_handler = on_chld};
    sigaction(SIGALRM, &a, 0), sigaction(SIGCHLD, &c, 0);
    struct itimerval t = {{0, 1000}, {0, 1000}}, off = {{0, 0}, {0, 0}};
    setitimer(ITIMER_REAL, &t, 0);
    int n = 0;
    for (double end = now() + seconds; now() < end; n++) {
        int how = rnd(3), code = rnd(256);
        pid_t p = how ? fork() : vfork();
        if (!p) {
            char arg[32], *args[] = {"sh", "-c", arg, 0};
            snprintf(arg, sizeof arg, "exit %d", code);
            if (how != 1) execv("/bin/busybox", args);
            _exit(code);
        }
        NEED(p > 0, p);
        int st = reap(p);
        NEED(st == code << 8, st);
    }
    setitimer(ITIMER_REAL, &off, 0);
    NEED(alarms > 20, alarms);
    NEED(chlds > 0, chlds);
    fprintf(stderr, "%d children, %d alarms, %d SIGCHLD\n", n, (int)alarms, (int)chlds);
}

/// Children that keep creating processes in every way, hit by random signals at random times.
static void kill_storm(void) {
    static const int sigs[] = {SIGKILL, SIGTERM, SIGSTOP, SIGCONT, SIGUSR1, SIGINT, SIGTSTP, SIGCONT, SIGCONT, SIGSEGV};
    static pid_t groups[10000];
    int rounds = 0;
    for (double end = now() + seconds; now() < end; rounds++) {
        pid_t p = fork();
        if (!p) {
            setpgid(0, 0);
            rng += getpid() * 7919;
            for (;;) {
                int st;
                pid_t c = rnd(2) ? vfork() : fork();
                if (!c) {
                    switch (rnd(4)) {
                    case 0: execl("/bin/busybox", "sh", "-c", "/bin/busybox true | /bin/busybox cat; /bin/busybox true", (char *)0);
                    case 1: execl("/nowhere", "x", (char *)0);
                    case 2: execl("/bin/busybox", "sleep", "0.01", (char *)0);
                    }
                    _exit(0);
                }
                if (c > 0 && rnd(4)) waitpid(c, &st, rnd(2) ? WUNTRACED : 0);
            }
        }
        NEED(p > 0, p);
        setpgid(p, p);
        for (int i = rnd(12); i > 0; i--) {
            usleep(rnd(4000));
            int s = sigs[rnd(sizeof sigs / sizeof *sigs)];
            kill(rnd(3) ? -p : p, s);
        }
        kill(-p, SIGKILL);
        int st = reap(p);
        NEED(WIFSIGNALED(st), st);
        if (rounds < 10000) groups[rounds] = p;
    }
    // Orphans go to init, which has to bury them all.
    for (int g = 0, i = 0; g < rounds && g < 10000; g++)
        for (; kill(-groups[g], 0) == 0; i++) {
            NEED(i < 1000, groups[g]);
            usleep(10000);
        }
    fprintf(stderr, "%d rounds\n", rounds);
}

/// Threads that fork, exec and exit against each other.
static void *busy_thread(void *a) {
    uint64_t r = (uintptr_t)a * 2654435761u + getpid();
    for (;;) {
        r = r * 6364136223846793005u + 1442695040888963407u;
        switch (r >> 60) {
        case 0: { pid_t p = fork(); if (!p) _exit(0); if (p > 0) waitpid(p, 0, 0); break; }
        case 1: { void *m = mmap(0, 65536, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); if (m != MAP_FAILED) memset(m, 1, 65536), munmap(m, 65536); break; }
        case 2: sched_yield(); break;
        case 3: usleep(100); break;
        case 4: return 0;
        case 5: { int f[2]; if (!pipe(f)) write(f[1], &r, 8), close(f[0]), close(f[1]); break; }
        default: for (volatile int i = 0; i < 2000; i++) {}
        }
    }
}

static void thread_storm(void) {
    int rounds = 0;
    for (double end = now() + seconds; now() < end; rounds++) {
        int how = rnd(4), code = rnd(256), wait_us = rnd(5000);
        pid_t p = fork();
        if (!p) {
            pthread_attr_t a;
            pthread_attr_init(&a);
            pthread_attr_setstacksize(&a, 32768);
            pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
            for (uintptr_t i = 1; i < 12; i++) {
                pthread_t t;
                pthread_create(&t, &a, busy_thread, (void *)(i * rounds));
            }
            usleep(wait_us);
            char arg[32];
            snprintf(arg, sizeof arg, "exit %d", code);
            if (how == 0) execl("/bin/busybox", "sh", "-c", arg, (char *)0);
            if (how == 1) kill(getpid(), SIGKILL);
            if (how == 2) *(volatile int *)8 = 1;
            syscall(SYS_exit_group, code);
        }
        NEED(p > 0, p);
        int st = reap(p);
        NEED(st == (how == 1 ? SIGKILL : how == 2 ? SIGSEGV : code << 8), st);
    }
    fprintf(stderr, "%d rounds\n", rounds);
}

// --- nonsense ---------------------------------------------------------------------------------

static char *good, *readonly;

static uint64_t nonsense(void) {
    static const uint64_t odd[] = {0, 1, 2, -1, -2, 4095, 4096, 4097, 0x7fffffff, 0x80000000, 0xffffffff, 1ull << 32, 1ull << 40,
        0x7fffffffffffffff, 0x8000000000000000, 0x7ffffffff000, 0x7fffffffe000, 0x800000000000, 0xffff800000000000,
        0xffffffff80000000, 0xffffffff80200000, 0xffffffffffffff00, 8, 16, 0x1000, 0x10000};
    switch (rnd(10)) {
    case 0: case 1: return odd[rnd(sizeof odd / sizeof *odd)];
    case 2: return rnd(24);
    case 3: return rnd(1024);
    case 4: return 1ull << rnd(64);
    case 5: return (uintptr_t)good + rnd(4 * PAGE);          // near the end it runs into nothing
    case 6: return (uintptr_t)good + rnd(64) * 8;
    case 7: return (uintptr_t)readonly + rnd(PAGE);
    case 8: return (uintptr_t)good + 4 * PAGE - rnd(64);
    default: return rng;
    }
}

static void fill(void) {
    static const char *paths[] = {"a", "b", "d", "d/x", ".", "/proc/self/maps", "/proc/self/fd/3", "/dev/null", "/dev/zero", "l", "f", "/dev/tty", "", "d/"};
    uint64_t *w = (uint64_t *)good;
    for (int i = 0; i < 64; i++) w[i] = nonsense();
    for (int i = 0; i < 16; i++) strcpy(good + PAGE + i * 32, paths[rnd(sizeof paths / sizeof *paths)]);
}

/// Calls that would take the test or the machine with them, or that only wait.
static int harmful(long nr, uint64_t *a) {
    switch (nr) {
    case SYS_reboot: case SYS_vfork: case SYS_rt_sigreturn: return 1;
    case SYS_fork: return 1;
    case SYS_clone: return 1;
    case SYS_kill: if (rnd(2)) a[0] = getpid(); else a[0] = rnd(2) ? 0 : 0x7ffffff0; return 0;
    case SYS_tkill: case SYS_tgkill: case SYS_rt_sigqueueinfo: a[0] = getpid(); return 0;
    case SYS_setpriority: a[1] = 0, a[0] = 0; return 0;
    case SYS_prlimit64: a[0] = 0; return 0;
    case SYS_chroot: return 1;
    case SYS_mknod: case SYS_mknodat: return 0;
    }
    return 0;
}

static void fuzz_child(uint64_t seed, long only) {
    rng = seed;
    setsid();
    mkdir("/tmp/fuzz", 0777), chdir("/tmp/fuzz");
    good = mmap(0, 6 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect(good, 4 * PAGE, PROT_READ | PROT_WRITE);
    readonly = mmap(0, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int p[2];
    mkdir("d", 0777), symlink("a", "l"), mkfifo("f", 0666), close(open("a", O_CREAT | O_RDWR, 0666)), pipe(p);
    open("a", O_RDWR), open("d", O_RDONLY), open("/dev/null", O_RDWR), open("/proc/self/maps", O_RDONLY), open("/dev/zero", O_RDWR);
    struct rlimit fsize = {4 << 20, 4 << 20};
    setrlimit(RLIMIT_FSIZE, &fsize);
    for (int s = 1; s < 32; s++) if (s != SIGSEGV && s != SIGBUS) signal(s, on_alarm);
    struct itimerval t = {{0, 3000}, {0, 3000}};
    for (long i = 0; i < 4000; i++) {
        uint64_t a[6];
        long nr = only >= 0 ? only : (long)rnd(rnd(4) ? 336 : 450);
        if (i % 8 == 0) fill(), setitimer(ITIMER_REAL, &t, 0);
        for (int k = 0; k < 6; k++) a[k] = nonsense();
        if (rnd(3) == 0) a[rnd(2)] = (uintptr_t)good + PAGE + rnd(16) * 32;
        if (rnd(3) == 0) a[0] = rnd(12);
        if (harmful(nr, a)) continue;
        syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
    }
    _exit(0);
}

static void fuzz(void) {
    long calls = 0, only = getenv("ONLY") ? atol(getenv("ONLY")) : -1;
    for (double end = now() + seconds; now() < end; calls++) {
        uint64_t seed = rnd(1ull << 40) + 1;
        if (getenv("SHOW")) dprintf(2, "seed %lu\n", (unsigned long)seed);
        pid_t p = fork();
        if (!p) fuzz_child(seed, only);
        NEED(p > 0, p);
        // Whatever it has done to its signals and limits, SIGKILL ends it.
        int st;
        pid_t r = 0;
        for (int i = 0; i < 200 && !(r = waitpid(p, &st, WNOHANG)); i++) usleep(10000);
        if (!r) {
            NEED(kill(p, SIGKILL) == 0, p);
            reap(p);
        }
    }
    sethostname("ondol", 5);
    fprintf(stderr, "%ld processes\n", calls);
}

static const struct { const char *name; void (*f)(void); long slack; } cases[] = {
    {"alarm_storm", alarm_storm, 1500}, {"kill_storm", kill_storm, 1500}, {"thread_storm", thread_storm, 1500},
    {"fork_many", fork_many, 4000}, {"fork_bomb", fork_bomb, 4000}, {"threads_many", threads_many, 4000},
    {"hog", hog, 4000}, {"hogs", hogs, 4000}, {"pipes_full", pipes_full, 4000}, {"exec_starving", exec_starving, 4000},
    {"cache_squeeze", cache_squeeze, 4000}, {"fuzz", fuzz, 4000},
};

int main(int argc, char **argv) {
    if (argc > 2) seconds = atof(argv[2]);
    if (argc > 3) rng ^= strtoull(argv[3], 0, 0) * 0x9e3779b97f4a7c15u;
    setvbuf(stdout, 0, _IOLBF, 0);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        if (argc < 2) puts(cases[i].name);
        else if (!strcmp(argv[1], cases[i].name)) {
            name = argv[1];
            long before = available();
            double start = now();
            cases[i].f();
            no_children_left();
            nothing_lost(before, cases[i].slack);
            printf("ok %s in %.1f s\n", name, now() - start);
            return 0;
        }
    }
    return argc < 2 ? 0 : 2;
}

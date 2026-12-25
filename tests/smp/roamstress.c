// More races for several processors: tasks that are moved from one to another while they work,
// readers of /proc that look at processes while those begin, change and end, descriptor tables that
// processes share, both sides of a FIFO that open it at the same moment, and jobs that fight for
// the terminal.
// usage: roamstress NAME [SECONDS] [SEED]     prints "ok NAME ..." or "BAD NAME ...", exit code 0 or 1
//        roamstress                           lists the names
// Every case passes on Linux.
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

typedef _Atomic uint64_t a64;
typedef _Atomic uint32_t a32;

static const char *name;
static double seconds = 3;
static uint64_t seed = 1;
static _Thread_local uint64_t rng = 1;
static struct { atomic_int stop; a64 n[8]; a32 ball; atomic_int tid[16]; a64 last; } *S; // seen by all processes

static uint64_t rnd(uint64_t n) {
    rng ^= rng << 13, rng ^= rng >> 7, rng ^= rng << 17;
    return (rng >> 11) % n;
}
static void reseed(uint64_t salt) {
    rng = (seed * 1000003 + salt) * 0x9e3779b97f4a7c15u | 1;
    for (int i = 0; i < 8; i++) rnd(2);
}
static uint64_t ns(int clock) {
    struct timespec t;
    clock_gettime(clock, &t);
    return t.tv_sec * 1000000000ull + t.tv_nsec;
}
static void bad(int line, const char *what, const char *f, ...) {
    int e = errno;
    char text[600];
    va_list v;
    va_start(v, f);
    vsnprintf(text, sizeof text, f, v);
    va_end(v);
    fflush(stdout);
    dprintf(2, "BAD %s: line %d: %s: %s (errno %d)\n", name, line, what, text, e);
    if (S) S->stop = 2;
    _exit(1);
}
#define NEED(cond, ...) ((cond) ? (void)0 : bad(__LINE__, #cond, __VA_ARGS__))

static int gettid_(void) { return syscall(SYS_gettid); }
static pid_t fork_(void) {
    pid_t p = fork();
    NEED(p >= 0, "fork");
    return p;
}
static void reap(pid_t p) {
    int st;
    pid_t r;
    while ((r = waitpid(p, &st, 0)) < 0 && errno == EINTR) {}
    NEED(r == p && st == 0, "%d of %d, status %x", r, p, st);
}
static pthread_t start(void *(*f)(void *), long a) {
    pthread_t t;
    int e = pthread_create(&t, 0, f, (void *)a);
    NEED(e == 0, "%d", e);
    return t;
}
static long futex(a32 *w, int op, uint32_t v) { return syscall(SYS_futex, w, op, v, 0, 0, 0); }

// --- a task is where it is allowed to be -----------------------------------------------------

static int cpus;
static cpu_set_t some(void) { // never empty
    cpu_set_t s;
    CPU_ZERO(&s);
    uint64_t m = 1 + rnd((1ull << cpus) - 1);
    for (int i = 0; i < cpus; i++)
        if (m >> i & 1) CPU_SET(i, &s);
    return s;
}

static void *hopper(void *a) {
    reseed((long)a);
    while (!S->stop) {
        cpu_set_t s = some(), got;
        NEED(sched_setaffinity(0, sizeof s, &s) == 0, "own");
        for (int i = rnd(4); i >= 0; i--) {
            int c = sched_getcpu();
            NEED(c >= 0 && CPU_ISSET(c, &s), "on %d", c);
            if (rnd(3) == 0) sched_yield();
            if (rnd(20) == 0) usleep(rnd(300));
        }
        CPU_ZERO(&got);
        NEED(syscall(SYS_sched_getaffinity, 0, sizeof got, &got) > 0 && CPU_EQUAL(&s, &got), "another set");
        S->n[0]++;
    }
    return 0;
}
static void hop(void) {
    pthread_t t[8];
    for (long i = 0; i < 8; i++) t[i] = start(hopper, i);
    usleep(seconds * 1e6);
    S->stop = 1;
    for (int i = 0; i < 8; i++) pthread_join(t[i], 0);
    printf("%lu moves\n", (long)S->n[0]);
}

// Two players on a word, two on a pair of pipes, two that sleep, two that only count. Somebody else
// sends them all over the place. None may get stuck, and what is in their registers must stay.
static int up[2], down[2];
static void *player(void *a) {
    long me = (long)a;
    S->tid[me] = gettid_();
    double x = me + 1, y = 1;
    uint64_t steps = 0;
    while (!S->stop) {
        if (me < 2) {
            uint32_t v;
            while ((v = S->ball) % 2 != me && !S->stop) futex(&S->ball, 128, v);
            S->ball++;
            futex(&S->ball, 129, INT_MAX);
        } else if (me < 4) {
            char c = 'x';
            int *in = me == 2 ? down : up, *out = me == 2 ? up : down;
            if (me == 2) NEED(write(out[1], &c, 1) == 1, "pipe");
            NEED(read(in[0], &c, 1) == 1 && c == 'x', "pipe");
            if (me == 3) NEED(write(out[1], &c, 1) == 1, "pipe");
        } else if (me < 6) {
            uint64_t at = ns(CLOCK_MONOTONIC), want = rnd(400000);
            struct timespec t = {0, want};
            nanosleep(&t, 0);
            NEED(ns(CLOCK_MONOTONIC) - at >= want, "slept too short");
        } else {
            for (int i = 0; i < 1000; i++) x = x * 1.0000001 + 0.5, y = y * 1.0000001 + 0.5 / (me + 1);
        }
        steps++;
        __asm__ volatile("" : "+x"(x), "+x"(y));
        if (me >= 6) { // x and y began with a known ratio and have had the same steps ever since
            double q = (x + 5e6) / (y + 5e6 / (me + 1)), want = (me + 1 + 5e6) / (1 + 5e6 / (me + 1));
            NEED(q / want < 1.000001 && q / want > 0.999999, "registers: %g, not %g", q, want);
            if (steps % 1000 == 0) x = me + 1, y = 1;
        }
        S->n[me]++;
    }
    futex(&S->ball, 129, INT_MAX);
    return 0;
}
static void herd(void) {
    NEED(pipe(up) == 0 && pipe(down) == 0, "pipe");
    pthread_t t[8];
    for (long i = 0; i < 8; i++) t[i] = start(player, i);
    for (int i = 0; i < 8; i++)
        while (!S->tid[i]) sched_yield();
    uint64_t end = ns(CLOCK_MONOTONIC) + seconds * 1e9, moves = 0, look = ns(CLOCK_MONOTONIC), was[8] = {0};
    reseed(99);
    while (ns(CLOCK_MONOTONIC) < end) {
        cpu_set_t s = some();
        NEED(sched_setaffinity(S->tid[rnd(8)], sizeof s, &s) == 0, "move %lu", moves);
        moves++;
        if (rnd(8) == 0) usleep(rnd(200));
        if (ns(CLOCK_MONOTONIC) - look > 1000000000) {
            look = ns(CLOCK_MONOTONIC);
            for (int i = 0; i < 8; i++) NEED(S->n[i] != was[i], "player %d stands still at %lu after %lu moves", i, (long)was[i], moves), was[i] = S->n[i];
        }
    }
    S->stop = 1;
    S->ball++;
    futex(&S->ball, 129, INT_MAX);
    for (int i = 0; i < 8; i++) {
        if (i == 0) while (S->n[0] + S->n[1] && futex(&S->ball, 129, INT_MAX) > 0) {}
        if (i == 2) NEED(write(down[1], "x", 1) == 1 && write(up[1], "x", 1) == 1, "last");
        pthread_join(t[i], 0);
    }
    printf("%lu moves, %lu %lu %lu %lu\n", (long)moves, (long)S->n[0], (long)S->n[2], (long)S->n[4], (long)S->n[6]);
}

// --- one time for all ---------------------------------------------------------------------------

static void *watcher(void *a) {
    reseed((long)a);
    uint64_t own = 0;
    while (!S->stop) {
        uint64_t before = S->last, t = ns(CLOCK_MONOTONIC);
        NEED(t >= before, "goes back by %lu ns", (long)(before - t));
        uint64_t old = before;
        while (old < t && !atomic_compare_exchange_weak(&S->last, &old, t)) {}
        uint64_t c = ns(CLOCK_THREAD_CPUTIME_ID);
        NEED(c >= own, "CPU time of a thread goes back from %lu to %lu", (long)own, (long)c);
        own = c;
        S->n[0]++;
        if (rnd(50) == 0) sched_yield();
        if (rnd(400) == 0) usleep(50);
    }
    return 0;
}
static void clocks(void) {
    uint64_t t0 = ns(CLOCK_MONOTONIC), c0 = ns(CLOCK_PROCESS_CPUTIME_ID), was = c0;
    pthread_t t[6];
    for (long i = 0; i < 6; i++) t[i] = start(watcher, i);
    while (ns(CLOCK_MONOTONIC) - t0 < seconds * 1e9) {
        usleep(1000);
        uint64_t c = ns(CLOCK_PROCESS_CPUTIME_ID);
        NEED(c >= was, "CPU time of the process goes back from %lu to %lu", (long)was, (long)c);
        was = c;
    }
    S->stop = 1;
    for (int i = 0; i < 6; i++) pthread_join(t[i], 0);
    uint64_t wall = ns(CLOCK_MONOTONIC) - t0, cpu = ns(CLOCK_PROCESS_CPUTIME_ID) - c0;
    NEED(cpu <= wall * cpus + wall / 10, "%lu ns of CPU time in %lu ns on %d processors", (long)cpu, (long)wall, cpus);
    struct rusage u;
    getrusage(RUSAGE_SELF, &u);
    uint64_t r = (u.ru_utime.tv_sec + u.ru_stime.tv_sec) * 1000000000ull + (u.ru_utime.tv_usec + u.ru_stime.tv_usec) * 1000ull;
    NEED(r + 50000000 > cpu, "getrusage says %lu, the clock %lu", (long)r, (long)cpu);
    printf("%lu looks\n", (long)S->n[0]);
}

// --- /proc while everything changes -------------------------------------------------------------

static void *nothing(void *a) { return a; }
static void *mapper(void *a) {
    (void)a;
    while (!S->stop) {
        size_t len = 4096 * (1 + rnd(20));
        char *p = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) continue;
        p[0] = 1;
        mprotect(p, 4096, PROT_READ);
        munmap(p, len);
    }
    return 0;
}
/// A process that does what others may want to read about, and then starts again as another one.
static void actor(long me) {
    reseed(me);
    while (!S->stop) {
        pid_t p = fork_();
        if (p) {
            if (rnd(4) == 0) kill(p, SIGKILL), waitpid(p, 0, 0);
            else { int st; waitpid(p, &st, 0); NEED(st == 0, "status %x", st); }
            S->n[0]++;
            continue;
        }
        switch (rnd(4)) {
        case 0: execl("/proc/self/exe", "roamstress", "quiet", "with", "some", "words", (char *)0); _exit(1);
        case 1: { pthread_t t[3]; for (int i = 0; i < 3; i++) t[i] = start(nothing, i); for (int i = 0; i < 3; i++) pthread_join(t[i], 0); _exit(0); }
        case 2: { for (int i = 0; i < 30; i++) { int fd = open("/proc/self/exe", O_RDONLY); dup2(fd, 40 + rnd(20)); close(fd); } _exit(0); }
        default: { char *p = 0; for (int i = 0; i < 30; i++) { p = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); p[rnd(8192)] = 1; if (rnd(2)) munmap(p, 4096); } _exit(0); }
        }
    }
    exit(0);
}
static ssize_t slurp(int dir, const char *path, char *to, size_t room) {
    int fd = openat(dir, path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n, all = 0;
    while (all < (ssize_t)room - 1 && (n = read(fd, to + all, 1 + rnd(room - 1 - all))) > 0) all += n;
    to[all] = 0;
    close(fd);
    return all;
}
static void look_at(int pid) {
    static _Thread_local char b[65536], to[300];
    char d[40];
    snprintf(d, sizeof d, "/proc/%d", pid);
    int dir = open(d, O_RDONLY | O_DIRECTORY);
    if (dir < 0) return;
    int x, line = 0;
    char *s, state;
    if (slurp(dir, "stat", b, sizeof b) > 0) {
        NEED(sscanf(b, "%d (", &x) == 1 && x == pid, "stat of %d: %.80s", pid, b);
        NEED((s = strrchr(b, ')')) && sscanf(s, ") %c", &state) == 1 && strchr("RSDZTtXIW", state), "stat of %d: %.80s", pid, b);
    }
    if (slurp(dir, "status", b, sizeof b) > 0) {
        NEED((s = strstr(b, "\nPid:")) && atoi(s + 5) == pid, "status of %d: %.200s", pid, b);
    }
    if (slurp(dir, "maps", b, sizeof b) > 0) {
        unsigned long lo, hi;
        for (s = b; *s; s = strchr(s, '\n') + 1, line++) {
            if (!strchr(s, '\n')) break; // cut off by the buffer
            NEED(sscanf(s, "%lx-%lx ", &lo, &hi) == 2 && lo < hi, "maps of %d, line %d: %.100s", pid, line, s);
        }
    }
    slurp(dir, "cmdline", b, sizeof b);
    slurp(dir, "statm", b, sizeof b);
    readlinkat(dir, "exe", to, sizeof to);
    readlinkat(dir, "cwd", to, sizeof to);
    const char *lists[] = {"fd", "task"};
    for (int i = 0; i < 2; i++) {
        int fd = openat(dir, lists[i], O_RDONLY | O_DIRECTORY);
        if (fd < 0) continue;
        DIR *l = fdopendir(fd);
        if (!l) { // it is gone by now
            close(fd);
            continue;
        }
        for (struct dirent *e; (e = readdir(l));) {
            if (!isdigit(e->d_name[0])) continue;
            if (i == 0) readlinkat(dirfd(l), e->d_name, to, sizeof to);
        }
        closedir(l);
    }
    close(dir);
}
static void reader(long me) {
    reseed(50 + me);
    while (!S->stop) {
        DIR *d = opendir("/proc");
        NEED(d, "/proc");
        int self = 0;
        for (struct dirent *e; (e = readdir(d));) {
            if (!isdigit(e->d_name[0])) continue;
            int p = atoi(e->d_name);
            self |= p == getpid();
            look_at(p);
            S->n[1]++;
        }
        closedir(d);
        NEED(self, "/proc does not list its reader");
    }
    exit(0);
}
static void nosy(void) {
    pid_t p[8];
    pthread_t m = start(mapper, 0);
    for (long i = 0; i < 6; i++)
        if (!(p[i] = fork_())) i < 3 ? actor(i) : reader(i);
    usleep(seconds * 1e6);
    if (!S->stop) S->stop = 1;
    for (int i = 0; i < 6; i++) reap(p[i]);
    pthread_join(m, 0);
    printf("%lu lives, %lu looks\n", (long)S->n[0], (long)S->n[1]);
}

// --- descriptors that processes share ---------------------------------------------------------

/// Children share the table, close and open in it, leave it or not, end or are killed. What nobody
/// closes stays open.
static void tables(void) {
    reseed(7);
    int keep = 200;
    NEED(dup2(2, keep) == keep, "dup2");
    uint64_t end = ns(CLOCK_MONOTONIC) + seconds * 1e9, n = 0;
    while (ns(CLOCK_MONOTONIC) < end) {
        long p[3];
        for (int i = 0; i < 3; i++) {
            fflush(stdout);
            p[i] = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
            NEED(p[i] >= 0, "clone");
            if (p[i]) continue;
            reseed(n * 3 + i);
            int how = rnd(4);
            if (how == 0) syscall(436, 3u, ~0u, 2u); // close_range(UNSHARE): only in its own copy
            if (how == 1) execl("/proc/self/exe", "roamstress", "quiet", (char *)0);
            for (int k = rnd(10); k; k--) {
                int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
                if (fd >= 0) close(fd);
            }
            if (how == 2) kill(getpid(), SIGKILL);
            syscall(SYS_exit_group, 0);
        }
        for (int i = 0; i < 3; i++) NEED(waitpid(p[i], 0, 0) == p[i], "wait");
        NEED(fcntl(keep, F_GETFD) == 0, "round %lu: descriptor %d is gone", (long)n, keep);
        n++;
    }
    printf("%lu rounds\n", (long)n);
}

// --- meeting at a FIFO --------------------------------------------------------------------------

/// One comes, writes and goes, the other one comes and reads. Whoever is late has still met the
/// other one, and may not wait for somebody else.
static void fifo(void) {
    char path[64], last = 0;
    snprintf(path, sizeof path, "/tmp/fifo-%d", getpid());
    NEED(mkfifo(path, 0600) == 0, "mkfifo");
    uint64_t end = ns(CLOCK_MONOTONIC) + seconds * 1e9;
    long n = 0;
    while (ns(CLOCK_MONOTONIC) < end) {
        pid_t p = fork_();
        reseed(2 * n + !p);
        for (int k = rnd(200); k; k--) __asm__ volatile("pause");
        int fd = open(path, p ? O_RDONLY : O_WRONLY);
        NEED(fd >= 0, "open");
        char c = 'a' + n % 26;
        if (!p) {
            NEED(write(fd, &c, 1) == 1, "write");
            _exit(0);
        }
        NEED(read(fd, &last, 1) == 1 && last == c, "round %lu", n);
        close(fd);
        reap(p);
        n++;
    }
    unlink(path);
    printf("%lu meetings\n", n);
}

// --- who has the terminal -----------------------------------------------------------------------

/// Jobs get the terminal, are stopped for touching it without having it, and go on when they get
/// it: what a shell does, but with several jobs at the same moment.
static void job(int kind) {
    signal(SIGTTOU, SIG_DFL), signal(SIGTTIN, SIG_DFL);
    setpgid(0, 0);
    struct termios t;
    char c;
    NEED(tcgetattr(0, &t) == 0, "tcgetattr");
    if (kind == 0) { // may change the settings as soon as it is in front, and is stopped before
        NEED(tcsetattr(0, TCSANOW, &t) == 0, "tcsetattr");
        NEED(tcgetpgrp(0) == getpgrp(), "%d is in front, not %d", tcgetpgrp(0), getpgrp());
    } else if (kind == 1) { // never gets the terminal, so this cannot return
        read(0, &c, 1);
        NEED(0, "read from the background");
    } else { // no signal: an error
        sigset_t s;
        sigemptyset(&s), sigaddset(&s, SIGTTIN), sigprocmask(SIG_BLOCK, &s, 0);
        NEED(read(0, &c, 1) == -1 && errno == EIO, "read with SIGTTIN blocked");
    }
    _exit(kind + 10);
}
static void terminal(void) {
    reseed(3);
    int st, shell = getpgrp();
    long n = 0;
    if (!isatty(0) || tcgetpgrp(0) != shell) {
        puts("no terminal of its own, nothing tried");
        return;
    }
    signal(SIGTTOU, SIG_IGN);
    uint64_t end = ns(CLOCK_MONOTONIC) + seconds * 1e9;
    while (ns(CLOCK_MONOTONIC) < end) {
        pid_t p[3];
        for (int i = 0; i < 3; i++) {
            if (!(p[i] = fork_())) job(i);
            setpgid(p[i], p[i]);
        }
        if (rnd(2)) usleep(rnd(2000));
        NEED(tcsetpgrp(0, p[0]) == 0, "tcsetpgrp");
        // Before or after it was stopped. After this it can only end.
        kill(-p[0], SIGCONT);
        while (waitpid(p[0], &st, WUNTRACED) == p[0] && WIFSTOPPED(st)) {
            NEED(WSTOPSIG(st) == SIGTTOU, "stopped by %d", WSTOPSIG(st));
            kill(-p[0], SIGCONT);
        }
        NEED(WIFEXITED(st) && WEXITSTATUS(st) == 10, "first job: %x", st);
        NEED(tcsetpgrp(0, shell) == 0, "tcsetpgrp back");
        NEED(waitpid(p[1], &st, WUNTRACED) == p[1] && WIFSTOPPED(st) && WSTOPSIG(st) == SIGTTIN, "second job: %x", st);
        kill(p[1], rnd(2) ? SIGKILL : SIGTERM);
        kill(p[1], SIGCONT);
        NEED(waitpid(p[1], &st, 0) == p[1] && WIFSIGNALED(st), "second job in the end: %x", st);
        NEED(waitpid(p[2], &st, 0) == p[2] && WIFEXITED(st) && WEXITSTATUS(st) == 12, "third job: %x", st);
        n++;
    }
    printf("%lu rounds\n", n);
}

static const struct { const char *name; void (*f)(void); } CASES[] = {
    {"roam-hop", hop},     {"roam-herd", herd},     {"roam-clocks", clocks}, {"roam-proc", nosy},
    {"roam-tables", tables}, {"roam-fifo", fifo},     {"roam-tty", terminal},
};
enum { COUNT = sizeof CASES / sizeof *CASES };

int main(int argc, char **argv) {
    if (argc < 2) {
        for (int i = 0; i < COUNT; i++) puts(CASES[i].name);
        return 0;
    }
    name = argv[1];
    if (!strcmp(name, "quiet")) return 0;
    if (argc > 2) seconds = atof(argv[2]);
    if (argc > 3) seed = strtoull(argv[3], 0, 0);
    S = mmap(0, sizeof *S, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    NEED(S != MAP_FAILED, "mmap");
    cpu_set_t all;
    CPU_ZERO(&all);
    // Of the first process, because `smpstress shake` changes what this one may use at any time.
    cpus = syscall(SYS_sched_getaffinity, 1, sizeof all, &all) > 0 ? CPU_COUNT(&all) : 1;
    reseed(0);
    for (int i = 0; i < COUNT; i++)
        if (!strcmp(name, CASES[i].name)) {
            CASES[i].f();
            NEED(S->stop != 2, "somebody else failed");
            printf("ok %s\n", name);
            return 0;
        }
    return 2;
}

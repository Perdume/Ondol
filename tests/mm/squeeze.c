// Runs the machine out of memory in different ways. Programs may be killed or refused, but the
// ones that survive must have correct memory, the kernel must stay up, and afterwards everything
// must be free again. Meant for Ondol with 256 MB; what is printed before "=>" depends on luck.
// usage: squeeze [MODE...]
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define P 4096l
#define MB (1l << 20)
typedef unsigned long u64;

static long total;
static long memory(void) { // KiB that are free or could be
    char line[200];
    long kb, free = 0;
    FILE *f = fopen("/proc/meminfo", "r");
    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "MemFree: %ld", &kb) == 1 || sscanf(line, "Cached: %ld", &kb) == 1) free += kb;
        else sscanf(line, "MemTotal: %ld", &total);
    if (f) fclose(f);
    return free;
}
static void nap(int ms) { nanosleep(&(struct timespec){ms / 1000, ms % 1000 * 1000000l}, 0); }
static char *anon(long len, int how) {
    char *p = mmap(0, len, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | how, -1, 0);
    return p == MAP_FAILED ? 0 : p;
}

// --- a crowd of children that do the same thing at the same time ----------------------------
struct tally { int ok, killed, refused, wrong; };
static struct tally crowd(int n, int (*f)(int)) {
    struct tally t = {0};
    int go[2], started = 0;
    pid_t who[n];
    if (pipe(go)) exit(9);
    fflush(stdout);
    for (int i = 0; i < n; i++) {
        pid_t p = who[i] = fork();
        if (p < 0) { t.refused++; continue; }
        if (!p) {
            char c;
            close(go[1]);
            (void)!read(go[0], &c, 1); // returns when the parent has started everybody
            close(go[0]);
            _exit(f(i));
        }
        started++;
    }
    close(go[0]), close(go[1]);
    while (started--) {
        int st, i = 0;
        pid_t p = wait(&st);
        if (p < 0) exit(9);
        if (WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL) t.killed++;
        else if (WIFSIGNALED(st) || WEXITSTATUS(st) > 1) {
            while (who[i] != p) i++;
            printf("(child %d ends with %#x) ", i, st);
            t.wrong++;
        }
        else if (WEXITSTATUS(st)) t.refused++;
        else t.ok++;
    }
    printf("%d fine, %d killed, %d refused, %d WRONG ", t.ok, t.killed, t.refused, t.wrong);
    return t;
}
static int fill_and_check(char *p, long len, u64 key) {
    for (int round = 0; round < 3; round++) {
        for (long i = 0; i < len; i += P) *(u64 *)(p + i) = key + round + i, *(u64 *)(p + i + P - 8) = ~i;
        for (long i = 0; i < len; i += P)
            if (*(u64 *)(p + i) != key + round + i || *(u64 *)(p + i + P - 8) != (u64)~i) return 3;
    }
    return 0;
}

static int nothing(int i) { return i < 0; }
static int hog(int i) {
    char *p = anon(80 * MB, MAP_PRIVATE);
    return p ? fill_and_check(p, 80 * MB, i * 0x10001ul << 32) : 1;
}
static int hogs(void) {
    struct tally t = crowd(5, hog);
    long mb = total / 1024; // two of them need 160, all of them 400
    return !t.wrong && (mb < 200 || t.ok >= 2) && (mb > 450 || t.ok < 5);
}

static int spread(int i) { // one page in each last-level table
    (void)i;
    char *p = anon(128l << 30, MAP_PRIVATE | MAP_NORESERVE);
    if (!p) return 1;
    for (long k = 0; k < 65536; k++) p[k << 21] = k;
    for (long k = 0; k < 65536; k++)
        if (p[k << 21] != (char)k) return 3;
    return 0;
}
static int tables(void) { return !crowd(2, spread).wrong; }

static int shatter(int i) { // the kernel's list of mappings as long as possible
    (void)i;
    char *p = anon(140000 * P, MAP_PRIVATE | MAP_NORESERVE);
    if (!p) return 1;
    for (long k = 0; k < 140000; k += 2)
        if (mprotect(p + k * P, P, PROT_READ)) {
            if (errno != ENOMEM) return 3;
            static char b[65536]; // no malloc: it could not get a mapping
            int f = open("/proc/self/maps", O_RDONLY);
            long lines = 0, n;
            while ((n = read(f, b, sizeof b)) > 0) // megabytes of text
                while (n--) lines += b[n] == '\n';
            nap(1500); // with the text still there
            return lines && lines < k ? 3 : !lines;
        }
    return 3;
}
static int maps(void) { return !crowd(24, shatter).wrong; }

static int forks(void) { // one parent, as many children as there can be
    int n = 0, st;
    sigset_t term, none;
    sigemptyset(&none), sigemptyset(&term), sigaddset(&term, SIGTERM);
    sigprocmask(SIG_BLOCK, &term, 0);
    for (; n < 20000; n++) {
        pid_t p = fork();
        if (p < 0) break;
        if (!p) {
            sigsuspend(&none);
            _exit(0);
        }
    }
    printf("%d children, then %s ", n, strerror(errno));
    kill(0, SIGTERM); // the group is only this program and its children
    int reaped = 0;
    while (wait(&st) > 0) reaped++;
    printf("%d reaped ", reaped);
    return n > 300 && reaped == n;
}

static void branch(int depth) {
    static char own[64 * P];
    memset(own, depth, sizeof own);
    pid_t kids[2] = {-1, -1};
    if (depth) for (int i = 0; i < 2; i++) {
        if (!(kids[i] = fork())) branch(depth - 1), _exit(0);
    }
    for (unsigned i = 0; i < sizeof own; i += 512)
        if (own[i] != depth) _exit(3);
    int st, bad = 0;
    for (int i = 0; i < 2; i++)
        if (kids[i] > 0 && waitpid(kids[i], &st, 0) == kids[i]) bad |= WIFEXITED(st) && WEXITSTATUS(st) == 3;
    if (bad) _exit(3);
}
static int tree(int i) { return branch(10), (void)i, 0; }
static int bomb(void) { return !crowd(4, tree).wrong; }

static void *idle(void *p) { return pause(), p; }
static int thread_crowd(int i) {
    (void)i;
    pthread_attr_t a;
    pthread_t t;
    int n = 0;
    pthread_attr_init(&a), pthread_attr_setstacksize(&a, 16384);
    while (n < 20000 && !pthread_create(&t, &a, idle, 0)) n++;
    nap(300);
    return n < 100;
}
static int threads(void) {
    struct tally t = crowd(2, thread_crowd);
    return !t.wrong && !t.refused;
}

static int plumber(int i) { // memory that belongs to pipes only
    static char b[65536];
    memset(b, i, sizeof b);
    int f[500][2], n = 0;
    for (; n < 500 && !pipe2(f[n], O_NONBLOCK); n++)
        if (write(f[n][1], b, sizeof b) <= 0) break;
    nap(1000);
    static char c[65536];
    for (int k = 0; k < n; k++) {
        long r = read(f[k][0], c, sizeof c);
        if (r < 0 || memcmp(b, c, r)) return 3;
    }
    return 0;
}
static int pipes(void) { return !crowd(10, plumber).wrong; }

static int clerk(int i) { // memory that belongs to open files and descriptor tables only
    struct rlimit all = {1 << 20, 1 << 20};
    setrlimit(RLIMIT_NOFILE, &all);
    long n = 0, far = 0;
    int f = open("/proc/self/stat", O_RDONLY);
    if (f < 0) return 1;
    if (i % 2) for (far = 1 << 19; far > 100 && dup2(f, far) < 0; far /= 2);
    while (n < 4000 && open(i % 3 ? "/proc/self/stat" : "/dev/null", O_RDONLY) >= 0) n++;
    pid_t p = fork(); // copies the table
    if (!p) _exit(0);
    if (p > 0) waitpid(p, 0, 0);
    nap(500);
    char c;
    return read(f, &c, 1) == 1 ? 0 : 3;
}
static int handles(void) { return !crowd(100, clerk).wrong; }

static int writer(int i) { // dirty files against memory of programs
    if (i < 3) return hog(i);
    char name[40];
    static char b[MB];
    sprintf(name, "/tmp/squeeze.%d", i);
    int f = open(name, O_RDWR | O_CREAT | O_TRUNC, 0600), r = 0;
    if (f < 0) return 1;
    unlink(name);
    for (int k = 0; k < 15 && !r; k++) memset(b, i * 16 + k, MB), r = write(f, b, MB) != MB;
    for (int k = 0; k < 15 && !r; k++) {
        if (pread(f, b, MB, k * MB) != MB) return 1;
        for (int j = 0; j < MB; j += 1000)
            if (b[j] != (char)(i * 16 + k)) return 3;
    }
    return r;
}
static int files(void) { return !crowd(6, writer).wrong; }

static char *common;
static int sharer(int i) {
    for (long k = 0; k < 100 * MB; k += P) __atomic_fetch_add((int *)(common + k), 1, __ATOMIC_RELAXED);
    return i < 0;
}
static int shared(void) {
    if (!(common = anon(100 * MB, MAP_SHARED))) return 0;
    struct tally t = crowd(6, sharer);
    for (long k = 0; k < 100 * MB && t.ok == 6; k += P)
        if (*(int *)(common + k) != 6) return 0;
    return !t.wrong;
}

static int caller(int i) { // the longest argument list there may be
    static char arg[120000], *argv[18] = {"squeeze", "-"};
    if (i < 3) return hog(i);
    memset(arg, 'a' + i % 26, sizeof arg - 1);
    for (int k = 2; k < 17; k++) argv[k] = arg;
    execv("/proc/self/exe", argv);
    return 1;
}
static int args(void) { return !crowd(30, caller).wrong; }
static int called(char **v) {
    for (int k = 2; k < 17; k++)
        if (strlen(v[k]) != 119999 || v[k][0] != v[2][0]) return 3;
    return 0;
}

static int anything(int i) {
    static int (*const all[])(int) = {hog, spread, shatter, tree, thread_crowd, plumber, clerk, writer, caller, sharer};
    return all[i % 10](i);
}
static int mixed(void) {
    if (!(common = anon(100 * MB, MAP_SHARED))) return 0;
    return !crowd(40, anything).wrong;
}

static const struct { const char *name; int (*f)(void); } modes[] = {
    {"hogs", hogs}, {"tables", tables}, {"maps", maps}, {"forks", forks}, {"bomb", bomb}, {"threads", threads},
    {"pipes", pipes}, {"files", files}, {"shared", shared}, {"args", args},
    {"handles", handles}, {"mixed", mixed},
};

int main(int c, char **v) {
    int bad = 0;
    if (c > 1 && !strcmp(v[1], "-")) return called(v);
    setvbuf(stdout, 0, _IONBF, 0);
    crowd(20, nothing), puts(""); // so that what the kernel keeps for the next tasks is there
    for (unsigned i = 0; i < sizeof modes / sizeof *modes; i++) {
        int wanted = c == 1;
        for (int k = 1; k < c; k++) wanted |= !strcmp(v[k], modes[i].name);
        if (!wanted) continue;
        // What the kernel keeps for the next time (stacks, page tables of kernel addresses, half-used
        // pages of its heap) is missing once. What leaks is missing again after a second time.
        for (int again = 0; again < 2; again++) {
            printf("%s: ", modes[i].name);
            long before = memory(), lost = 0;
            long limit = total / 400;
            struct timespec a, b;
            clock_gettime(CLOCK_MONOTONIC, &a);
            int st = -1;
            pid_t p = fork();
            if (!p) {
                setpgid(0, 0);
                _exit(!modes[i].f());
            }
            waitpid(p, &st, 0);
            clock_gettime(CLOCK_MONOTONIC, &b);
            for (int t = 0; t < 20 && (lost = before - memory()) > limit; t++) nap(100);
            int kept = lost > limit;
            printf("in %ld ms, %ld KiB less => %s\n", (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000,
                   lost, st ? "BAD" : !kept ? "ok" : again ? "LEAK" : "once more");
            bad |= st || (kept && again);
            if (!kept) break;
        }
    }
    return bad;
}

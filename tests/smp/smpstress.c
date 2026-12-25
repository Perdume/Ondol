// Races that need several processors: stale translations, lost wake-ups, signals that fall between
// two threads, processes that begin and end at the same moment.
// usage: smpstress NAME [SECONDS] [SEED]     prints "ok NAME ..." or "BAD NAME ...", exit code 0 or 1
//        smpstress shake                     moves whatever starts later from CPU to CPU, until killed
//        smpstress                           lists the names
// Every case passes on Linux. It checks what Linux promises, not how fast.
#define _GNU_SOURCE
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

enum { PAGE = 4096, T = 4, MANY = 8 };
// <linux/futex.h> does not come with musl.
enum { FUTEX_WAIT, FUTEX_WAKE, FUTEX_CMP_REQUEUE = 4, FUTEX_PRIVATE_FLAG = 128 };
enum { FUTEX_WAIT_PRIVATE = 128, FUTEX_WAKE_PRIVATE, FUTEX_CMP_REQUEUE_PRIVATE = 132 };
typedef _Atomic uint64_t a64;
typedef _Atomic uint32_t a32;

static const char *name, *self_path;
static double seconds = 3;
static uint64_t seed = 1;
static _Thread_local uint64_t rng = 88172645463325252u;

static uint64_t rnd(uint64_t n) {
    rng ^= rng << 13, rng ^= rng >> 7, rng ^= rng << 17;
    return (rng >> 11) % n;
}
static void reseed(uint64_t salt) {
    rng = (seed * 1000003 + salt) * 0x9e3779b97f4a7c15u | 1;
    for (int i = 0; i < 8; i++) rnd(2);
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static void bad(const char *why, long v, int line) {
    int e = errno;
    fflush(stdout);
    dprintf(2, "BAD %s: line %d: %s (%ld, errno %d)\n", name, line, why, v, e);
    _exit(1);
}
#define NEED(cond, v) ((cond) ? (void)0 : bad(#cond, (long)(v), __LINE__))
#define SOON(cond, v) do { double end_ = now() + 20; while (!(cond)) { NEED(now() < end_ && "in time: " #cond, v); sched_yield(); } } while (0)

static pid_t gettid_(void) { return syscall(SYS_gettid); }
static long futex(a32 *w, int op, uint32_t val, const struct timespec *t, void *w2, uint32_t val3) {
    return syscall(SYS_futex, w, op, val, t, w2, val3);
}
static void *shared(size_t len) {
    void *p = mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    NEED(p != MAP_FAILED, len);
    return p;
}
static int reap(pid_t p) {
    int st = 0;
    pid_t r;
    while ((r = waitpid(p, &st, 0)) < 0 && errno == EINTR) {}
    NEED(r == p, r);
    return st;
}
static pid_t fork_(void) {
    pid_t p = fork();
    NEED(p >= 0, p);
    return p;
}
static pthread_t start(void *(*f)(void *), long a) {
    pthread_t t;
    int e = pthread_create(&t, 0, f, (void *)a);
    NEED(e == 0, e);
    return t;
}
static void handle(int sig, void (*f)(int, siginfo_t *, void *), int flags) {
    struct sigaction s = {.sa_sigaction = f, .sa_flags = SA_SIGINFO | flags};
    sigfillset(&s.sa_mask);
    NEED(sigaction(sig, &s, 0) == 0, sig);
}

static atomic_int stop;
static int entries(const char *path);

// --- stale translations -----------------------------------------------------------------------

// One load and one store at known addresses, so that the handler can tell them that they failed.
uint64_t probe_load(volatile void *p);
int probe_store(volatile void *p, uint64_t v);
extern char probe_load_at[], probe_store_at[], probe_failed[];
__asm__(".text\n"
        ".globl probe_load, probe_store, probe_load_at, probe_store_at, probe_failed\n"
        "probe_load: probe_load_at: mov (%rdi),%rax\n ret\n"
        "probe_store: probe_store_at: mov %rsi,(%rdi)\n xor %eax,%eax\n ret\n"
        "probe_failed: mov $-1,%rax\n ret\n");
#define FAULTED UINT64_MAX

static void on_fault(int sig, siginfo_t *i, void *ctx) {
    greg_t *rip = &((ucontext_t *)ctx)->uc_mcontext.gregs[REG_RIP];
    if (*rip != (greg_t)probe_load_at && *rip != (greg_t)probe_store_at) {
        signal(sig, SIG_DFL);
        return;
    }
    (void)i;
    *rip = (greg_t)probe_failed;
}

enum { SPAN = 80 };
static char *window;
/// Odd while the window changes. The rest describes the window as it is in between.
static a64 phase;
static a64 want, may_store, pages, looks;

/// Looks at the window all the time. Whatever holds before and after a look must hold for it.
static void *looker(void *a) {
    reseed(100 + (long)a);
    while (!stop) {
        uint64_t p = phase;
        if (p & 1) {
            __asm__("pause");
            continue;
        }
        uint64_t w = want, s = may_store, n = pages;
        uint64_t *at = (uint64_t *)(window + rnd(n) * PAGE);
        if (s == 0 && rnd(2)) {
            // The last word of a page is for stores only: a late one may hit the next window.
            int r = probe_store(at + PAGE / 8 - 1, 0xbadbadbad);
            NEED(phase != p || r == -1, p); // a store went through a translation that was withdrawn
        } else {
            uint64_t v = probe_load(at + rnd(PAGE / 8 - 1));
            if (phase == p && v != w) bad("a look at the window shows its past", v, __LINE__);
        }
        looks++;
    }
    return 0;
}

static void fill(char *p, size_t len, uint64_t v) {
    for (size_t i = 0; i < len; i += 8) *(volatile uint64_t *)(p + i) = v;
}

/// The window changes its mapping in every way there is, while three other threads look at it.
/// Once the call is over nobody may see what was there before.
static void tlb_window(void) {
    handle(SIGSEGV, on_fault, 0);
    handle(SIGBUS, on_fault, 0);
    window = mmap(0, SPAN * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    NEED(window != MAP_FAILED, 0);
    // Everything has its fixed place: a new mapping must not land in the hole of the window.
    char *aside = mmap(0, 2 * SPAN * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), *spare = aside + SPAN * PAGE;
    char path[] = "/tmp/smpXXXXXX";
    int fd = mkstemp(path);
    NEED(fd >= 0, fd);
    unlink(path);
    want = FAULTED;
    pages = 1;
    pthread_t t[T - 1];
    for (long i = 0; i < T - 1; i++) t[i] = start(looker, i);
    double end = now() + seconds;
    long rounds = 0;
    for (; now() < end; rounds++) {
        int how = rnd(8), rw = PROT_READ | PROT_WRITE, one = MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS;
        size_t len = (rnd(3) ? 1 + rnd(8) : 1 + rnd(SPAN)) * PAGE;
        uint64_t stamp = 0x1000 + rounds;
        phase++;
        pages = len / PAGE;
        if (how == 6) {
            NEED(ftruncate(fd, len) == 0, len);
            NEED(mmap(window, len, rw, MAP_FIXED | MAP_SHARED, fd, 0) == window, len);
        } else {
            NEED(mmap(window, len, rw, one, -1, 0) == window, len);
        }
        fill(window, len, stamp);
        want = stamp;
        may_store = 1;
        phase++;
        // Let the others load it into their TLBs.
        for (uint64_t l = looks, k = 0; looks < l + 20 && k < 100000; k++) __asm__("pause");
        if (looks == 0) sched_yield();
        phase++;
        may_store = 0;
        switch (how) {
        case 0: NEED(munmap(window, len) == 0, len); want = FAULTED; break;
        case 1: NEED(mprotect(window, len, PROT_NONE) == 0, len); want = FAULTED; break;
        case 2: NEED(mprotect(window, len, PROT_READ) == 0, len); break;
        case 3:
            NEED(mmap(window, len, PROT_READ, one, -1, 0) == window, len);
            want = 0;
            break;
        case 4: NEED(madvise(window, len, MADV_DONTNEED) == 0, len); want = 0; may_store = 1; break;
        case 5:
            NEED(mremap(window, len, len, MREMAP_MAYMOVE | MREMAP_FIXED, aside) == aside, len);
            NEED(*(uint64_t *)aside == stamp, *(uint64_t *)aside);
            want = FAULTED;
            break;
        case 6: NEED(ftruncate(fd, 0) == 0, 0); want = FAULTED; break;
        case 7: { // new contents under the same address, straight away
            char *fresh = mmap(spare, len, rw, one, -1, 0);
            NEED(fresh == spare, len);
            fill(fresh, len, stamp + 0x100000);
            NEED(mprotect(fresh, len, PROT_READ) == 0, len);
            NEED(mremap(fresh, len, len, MREMAP_MAYMOVE | MREMAP_FIXED, window) == window, len);
            want = stamp + 0x100000;
        }
        }
        phase++;
        // The frames that came free go to somebody else, who fills them.
        char *other = mmap(spare, len, rw, one | MAP_POPULATE, -1, 0);
        NEED(other == spare, len);
        fill(other, len, 0x5ec3e7);
        for (uint64_t l = looks, k = 0; looks < l + 20 && k < 100000; k++) __asm__("pause");
        for (size_t i = 0; i < len; i += 8) NEED(*(uint64_t *)(other + i) == 0x5ec3e7, i);
        munmap(other, len);
    }
    stop = 1;
    for (int i = 0; i < T - 1; i++) pthread_join(t[i], 0);
    munmap(window, SPAN * PAGE), munmap(aside, 2 * SPAN * PAGE), close(fd);
    printf("%ld changes, %lu looks\n", rounds, (unsigned long)looks);
}

/// What two processes look at together: a file, mapped shared and private by both.
struct cut {
    a64 phase, want, pages, looks;
    a32 over;
};
static struct cut *cut;

static char *cut_view[2]; // the first is shared, the second private
static void *cut_looker(void *a) {
    char *view = cut_view[(long)a];
    reseed(150 + getpid() + (long)a);
    while (!cut->over) {
        uint64_t p = cut->phase;
        if (p & 1) {
            __asm__("pause");
            continue;
        }
        uint64_t w = cut->want, n = cut->pages, page = rnd(SPAN);
        uint64_t v = probe_load(view + page * PAGE + 8 * rnd(PAGE / 8));
        // POSIX leaves open whether a private mapping sees what is written to the file later.
        if (a && v == 0 && page < n) v = w;
        if (cut->phase == p && v != (page < n ? w : FAULTED)) bad("a look at the file shows its past", v, __LINE__);
        cut->looks++;
    }
    return 0;
}
/// A file gets shorter and longer while threads of two processes look at it through mappings.
/// When ftruncate returns, what was cut off is gone for everybody.
static void tlb_file(void) {
    handle(SIGSEGV, on_fault, 0);
    handle(SIGBUS, on_fault, 0);
    char path[] = "/tmp/smpXXXXXX";
    int fd = mkstemp(path);
    NEED(fd >= 0, fd);
    unlink(path);
    cut = shared(PAGE);
    pthread_t t[2];
    pid_t p = fork_(); // both have both views; two threads there, and one next to the one that cuts
    for (int i = 0; i < 2; i++) {
        cut_view[i] = mmap(0, SPAN * PAGE, PROT_READ, i ? MAP_PRIVATE : MAP_SHARED, fd, 0);
        NEED(cut_view[i] != MAP_FAILED, i);
        if (!p || i == 0) t[i] = start(cut_looker, i);
    }
    if (!p) {
        for (int i = 0; i < 2; i++) pthread_join(t[i], 0);
        _exit(0);
    }
    static char page[PAGE];
    double end = now() + seconds;
    long n = 0;
    for (; now() < end; n++) {
        uint64_t len = rnd(4) ? rnd(6) : rnd(SPAN + 1), stamp = 0x1000 + n;
        cut->phase++;
        NEED(ftruncate(fd, 0) == 0, 0);
        cut->pages = 0;
        cut->phase++;
        for (uint64_t l = cut->looks, k = 0; cut->looks < l + 12 && k < 50000; k++) __asm__("pause");
        cut->phase++;
        NEED(ftruncate(fd, len * PAGE) == 0, len);
        cut->want = 0;
        if (rnd(3)) {
            fill(page, PAGE, stamp);
            for (uint64_t i = 0; i < len; i++) NEED(pwrite(fd, page, PAGE, i * PAGE) == PAGE, i);
            cut->want = stamp;
        }
        cut->pages = len;
        cut->phase++;
        for (uint64_t l = cut->looks, k = 0; cut->looks < l + 40 && k < 100000; k++) __asm__("pause");
    }
    cut->over = 1;
    pthread_join(t[0], 0);
    int st = reap(p);
    NEED(st == 0, st);
    printf("%ld cuts, %lu looks\n", n, (unsigned long)cut->looks);
    for (int i = 0; i < 2; i++) munmap(cut_view[i], SPAN * PAGE);
    munmap(cut, PAGE), close(fd);
}

enum { WIDE = 1024, HOT = 64 };
/// Reads and writes the window without looking whether it is there. Other than the zeros and the
/// marks of this process there is nothing to be seen in it, ever.
static void *trespasser(void *a) {
    reseed(170 + (long)a);
    while (!stop) {
        uint64_t *at = (uint64_t *)(window + rnd(HOT) * PAGE) + rnd(PAGE / 8);
        uint64_t v = probe_load(at);
        NEED(v == 0 || v == FAULTED || v == 0xbadbadbad, v);
        probe_store(at, 0xbadbadbad);
        looks++;
    }
    return 0;
}
/// Two threads go on using pages that a third takes away, and two other processes get them next.
/// A page must not change hands before the last processor has forgotten the way to it.
static void tlb_reuse(void) {
    handle(SIGSEGV, on_fault, 0);
    a32 *over = shared(PAGE);
    pid_t next[2];
    for (int i = 0; i < 2; i++) {
        if ((next[i] = fork_())) continue;
        reseed(180 + i);
        while (!*over) {
            size_t len = (1 + rnd(WIDE)) * PAGE; // often more than a processor keeps for itself
            uint64_t mark = 0x4e0000 + getpid();
            char *p = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
            NEED(p != MAP_FAILED, len);
            for (size_t k = 0; k < len; k += 8) {
                NEED(*(uint64_t *)(p + k) == 0, *(uint64_t *)(p + k));
                *(uint64_t *)(p + k) = mark;
            }
            for (int turn = 0; turn < 3; turn++)
                for (size_t k = 0; k < len; k += 8) NEED(*(volatile uint64_t *)(p + k) == mark, *(uint64_t *)(p + k));
            munmap(p, len);
        }
        _exit(0);
    }
    // The pages that are looked at go first, and then it takes a while until the last one has gone.
    size_t len = WIDE * PAGE;
    window = mmap(0, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    NEED(window != MAP_FAILED, 0);
    pthread_t t[2];
    for (long i = 0; i < 2; i++) t[i] = start(trespasser, i);
    double end = now() + seconds;
    long n = 0;
    for (; now() < end; n++) {
        int rw = PROT_READ | PROT_WRITE, one = MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS;
        NEED(mmap(window, len, rw, one | MAP_POPULATE, -1, 0) == window, len);
        for (uint64_t l = looks, k = 0; looks < l + 4 * HOT && k < 20000; k++) __asm__("pause");
        switch (rnd(4)) {
        case 0: NEED(munmap(window, len) == 0, len); break;
        case 1: NEED(madvise(window, len, MADV_DONTNEED) == 0, len); break;
        case 2: NEED(mmap(window, len, PROT_NONE, one, -1, 0) == window, len); break;
        case 3: break; // the next mmap does it
        }
    }
    stop = 1;
    *over = 1;
    for (int i = 0; i < 2; i++) {
        pthread_join(t[i], 0);
        int st = reap(next[i]);
        NEED(st == 0, st);
    }
    munmap(window, len), munmap(over, PAGE);
    printf("%ld changes, %lu looks\n", n, (unsigned long)looks);
}

enum { COWPAGES = 6 };
static a64 *cow;         // private: every fork makes it copy-on-write again
static a64 *published;   // shared: what each thread has written so far

static void *cow_writer(void *a) {
    long me = (long)a;
    reseed(200 + me);
    for (uint64_t v = 1; !stop; v++) {
        int page = rnd(COWPAGES);
        a64 *mine = cow + page * (PAGE / 8);
        mine[me] = v;
        published[page * T + me] = v;
        // What another thread wrote before it said so must be there for us as well.
        int p = rnd(COWPAGES), o = rnd(T);
        uint64_t said = published[p * T + o], got = cow[p * (PAGE / 8) + o];
        NEED(got >= said, got - said);
        NEED(mine[me] == v, mine[me]);
    }
    return 0;
}

/// Threads write while their process forks. The child's memory must stand still, and in the
/// parent no thread may be left with the old copy of a page.
static void tlb_cow(void) {
    cow = mmap(0, COWPAGES * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    published = shared(PAGE);
    pthread_t t[T - 1];
    for (long i = 0; i < T - 1; i++) t[i] = start(cow_writer, i);
    double end = now() + seconds;
    long n = 0;
    for (; now() < end; n++) {
        pid_t p = fork_();
        if (!p) {
            uint64_t first[COWPAGES * T];
            for (int i = 0; i < COWPAGES * T; i++) first[i] = cow[i / T * (PAGE / 8) + i % T];
            for (int k = 0; k < 3; k++) {
                for (volatile int s = 0; s < 3000; s++) {}
                for (int i = 0; i < COWPAGES * T; i++)
                    if (cow[i / T * (PAGE / 8) + i % T] != first[i]) _exit(1);
            }
            cow[T] = 7; // our own copy: the parent must not see it
            _exit(0);
        }
        int st = reap(p);
        NEED(st == 0, st); // the child saw the parent's later writes
        NEED(cow[T] == 0, cow[T]);
    }
    stop = 1;
    for (int i = 0; i < T - 1; i++) pthread_join(t[i], 0);
    munmap(cow, COWPAGES * PAGE), munmap(published, PAGE);
    printf("%ld forks\n", n);
}

static void *kernel_copier(void *a) {
    int zero = open("/dev/zero", O_RDONLY), null = open("/dev/null", O_WRONLY), pipes[2];
    NEED(pipe(pipes) == 0, 0);
    reseed(300 + (long)a);
    while (!stop) {
        char *at = window + rnd(8) * PAGE + rnd(PAGE);
        size_t n = 1 + rnd(3 * PAGE);
        ssize_t r = rnd(2) ? read(zero, at, n) : write(null, at, n);
        NEED(r >= 0 || errno == EFAULT, r);
        r = write(pipes[1], at, 1 + rnd(PAGE));
        NEED(r > 0 || errno == EFAULT, r);
        if (r > 0) {
            ssize_t g = 0;
            while (g < r) {
                ssize_t k = read(pipes[0], at, r - g);
                if (k < 0) { // the page went away: drain into safe memory
                    char b[PAGE];
                    NEED(errno == EFAULT, k);
                    k = read(pipes[0], b, sizeof b);
                }
                NEED(k > 0, k);
                g += k;
            }
        }
        looks++;
    }
    close(zero), close(null), close(pipes[0]), close(pipes[1]);
    return 0;
}

/// The kernel itself copies from and to memory that another thread takes away.
static void tlb_syscall(void) {
    window = mmap(0, 12 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    pthread_t t[T - 1];
    for (long i = 0; i < T - 1; i++) t[i] = start(kernel_copier, i);
    double end = now() + seconds;
    long n = 0;
    for (; now() < end; n++) {
        char *at = window + rnd(11) * PAGE;
        size_t len = (1 + rnd(2)) * PAGE;
        switch (rnd(4)) {
        case 0: munmap(at, len); break;
        case 1: mprotect(at, len, rnd(2) ? PROT_READ : PROT_NONE); break;
        case 2: madvise(at, len, MADV_DONTNEED); break;
        case 3: if (rnd(8) == 0) { pid_t p = fork_(); if (!p) _exit(0); reap(p); } break;
        }
        NEED(mmap(at, len, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == at, len);
        // Nobody may write to a page that is new and that only we know about.
        char *q = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        fill(q, len, 0x77);
        for (size_t i = 0; i < len; i += 8) NEED(*(uint64_t *)(q + i) == 0x77, i);
        munmap(q, len);
    }
    stop = 1;
    for (int i = 0; i < T - 1; i++) pthread_join(t[i], 0);
    munmap(window, 12 * PAGE);
    printf("%ld changes, %lu copies\n", n, (unsigned long)looks);
}

static void *mapper(void *a) {
    uint64_t me = (long)a + 1;
    reseed(400 + me);
    for (uint64_t k = 0; !stop; k++) {
        size_t len = (1 + rnd(40)) * PAGE;
        uint64_t *p = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        NEED(p != MAP_FAILED, len);
        for (size_t i = 0; i < len / 8; i += 64) NEED(p[i] == 0, p[i]);
        for (size_t i = 0; i < len / 8; i += 64) p[i] = me << 32 | k;
        if (rnd(4) == 0) {
            size_t more = len + (1 + rnd(20)) * PAGE;
            p = mremap(p, len, more, MREMAP_MAYMOVE);
            NEED(p != MAP_FAILED, more);
            NEED(p[len / 8] == 0, p[len / 8]);
            for (size_t i = 0; i < len / 8; i += 64) NEED(p[i] == (me << 32 | k), p[i]);
            len = more;
        }
        NEED(munmap(p, len) == 0, len);
        looks++;
    }
    return 0;
}

/// All threads map, fill and unmap at the same time, in one address space.
static void tlb_mappers(void) {
    pthread_t t[T];
    for (long i = 0; i < T; i++) t[i] = start(mapper, i);
    usleep(seconds * 1e6);
    stop = 1;
    for (int i = 0; i < T; i++) pthread_join(t[i], 0);
    printf("%lu mappings\n", (unsigned long)looks);
}

// --- futexes ----------------------------------------------------------------------------------

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER, room = PTHREAD_COND_INITIALIZER;
static pthread_barrier_t barrier;
static long plain, queue[16], head, tail, sum;

static void *locker(void *a) {
    long me = (long)a;
    for (int i = 0; i < 20000; i++) {
        pthread_mutex_lock(&mutex);
        plain++;
        pthread_mutex_unlock(&mutex);
    }
    for (int i = 0; i < 300; i++) {
        int r = pthread_barrier_wait(&barrier);
        NEED(r == 0 || r == PTHREAD_BARRIER_SERIAL_THREAD, r);
    }
    // Half of them fill a small queue, half of them empty it.
    for (long i = 1; i <= 3000; i++) {
        pthread_mutex_lock(&mutex);
        if (me & 1) {
            while (head - tail == 16) pthread_cond_wait(&room, &mutex);
            queue[head++ % 16] = i;
            if (rnd(2)) pthread_cond_signal(&cond); else pthread_cond_broadcast(&cond);
        } else {
            while (head == tail) pthread_cond_wait(&cond, &mutex);
            sum += queue[tail++ % 16];
            if (rnd(2)) pthread_cond_signal(&room); else pthread_cond_broadcast(&room);
        }
        pthread_mutex_unlock(&mutex);
    }
    return 0;
}

static void futex_pthread(void) {
    pthread_t t[MANY];
    double end = now() + seconds;
    long n = 0;
    do {
        plain = sum = head = tail = 0;
        pthread_barrier_init(&barrier, 0, MANY);
        for (long i = 0; i < MANY; i++) t[i] = start(locker, i);
        for (int i = 0; i < MANY; i++) pthread_join(t[i], 0);
        NEED(plain == 20000L * MANY, plain);
        NEED(sum == 3000L * 3001 / 2 * (MANY / 2), sum);
        n++;
    } while (now() < end);
    printf("%ld rounds\n", n);
}

static a32 *ball; // one word per pair of players
static const struct timespec LONG = {20, 0};

/// Two players wait for each other's word. A lost wake-up shows as a time-out.
static void rally(a32 *w, uint32_t mine, long rounds, int flag) {
    for (long i = 0; rounds ? i < rounds : !stop; i++) {
        uint32_t v;
        while ((v = *w) % 2 != mine) {
            long r = futex(w, FUTEX_WAIT | flag, v, &LONG, 0, 0);
            NEED(r == 0 || errno == EAGAIN || errno == EINTR, r);
        }
        (*w)++;
        futex(w, FUTEX_WAKE | flag, 1, 0, 0, 0);
    }
}
static void *player(void *a) {
    long me = (long)a;
    rally(&ball[me / 2 * 16], me % 2, 20000, FUTEX_PRIVATE_FLAG);
    return 0;
}

static void futex_rally(void) {
    static a32 words[64];
    ball = words;
    double end = now() + seconds;
    long n = 0;
    do {
        pthread_t t[6];
        for (long i = 0; i < 6; i++) t[i] = start(player, i);
        for (int i = 0; i < 6; i++) pthread_join(t[i], 0);
        n++;
    } while (now() < end);
    printf("%ld rallies\n", n * 60000);
}

/// The same between processes, which have the word at different addresses.
static void futex_shared(void) {
    char path[] = "/tmp/smpXXXXXX";
    int fd = mkstemp(path);
    unlink(path);
    NEED(ftruncate(fd, PAGE) == 0, 0);
    a32 *anon = shared(PAGE);
    double end = now() + seconds;
    long n = 0;
    do {
        a32 *file = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        *file = *anon = 0;
        pid_t p[3];
        for (int i = 0; i < 3; i++) {
            if ((p[i] = fork_())) continue;
            mmap(0, (1 + i) * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            a32 *again = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (i == 0) rally(again, 1, 4000, 0);
            else rally(anon, i - 1, 4000, 0);
            _exit(0);
        }
        rally(file, 0, 4000, 0);
        for (int i = 0; i < 3; i++) NEED(reap(p[i]) == 0, i);
        munmap(file, PAGE);
        n++;
    } while (now() < end);
    close(fd), munmap(anon, PAGE);
    printf("%ld rallies\n", n * 8000);
}

static a32 word, second;
static a64 slept, woken, late;

static void *dozer(void *a) {
    reseed(500 + (long)a);
    while (!stop) {
        struct timespec t = {0, rnd(4) ? rnd(300000) : 5000000};
        long r = futex(&word, FUTEX_WAIT_PRIVATE, 0, &t, 0, 0);
        if (r == 0) slept++;
        else if (errno == ETIMEDOUT) late++;
        else NEED(errno == EINTR || errno == EAGAIN, r);
    }
    return 0;
}

/// Wake-ups race with time-outs. Each one that FUTEX_WAKE counted has reached exactly one sleeper.
static void futex_timeout(void) {
    pthread_t t[MANY];
    for (long i = 0; i < MANY; i++) t[i] = start(dozer, i);
    double end = now() + seconds;
    while (now() < end) {
        for (int i = 0; i < 100; i++) {
            long r = futex(&word, FUTEX_WAKE_PRIVATE, 1 + rnd(3), 0, 0, 0);
            NEED(r >= 0 && r <= 3, r);
            woken += r;
            for (volatile int k = rnd(3000); k > 0; k--) {}
            if (rnd(8) == 0) usleep(rnd(400));
        }
    }
    stop = 1;
    for (int i = 0; i < MANY; i++) pthread_join(t[i], 0);
    NEED(slept == woken, slept - woken);
    printf("%lu wake-ups, %lu time-outs\n", (unsigned long)woken, (unsigned long)late);
}

static void *moved(void *a) {
    (void)a;
    slept++;
    while (word == 0) {
        long r = futex(&word, FUTEX_WAIT_PRIVATE, 0, &LONG, 0, 0);
        if (r == 0) break;
        NEED(errno == EAGAIN || errno == EINTR, r);
    }
    late++;
    return 0;
}

/// FUTEX_CMP_REQUEUE wakes some sleepers and moves the others. Nobody is lost on the way.
static void futex_requeue(void) {
    double end = now() + seconds;
    long n = 0;
    do {
        word = second = 0;
        slept = late = 0;
        pthread_t t[MANY];
        for (long i = 0; i < MANY; i++) t[i] = start(moved, i);
        long seen = 0;
        if (rnd(4)) SOON(slept == MANY, slept);
        NEED(futex(&word, FUTEX_CMP_REQUEUE_PRIVATE, 0, (void *)8, &second, 1) == -1 && errno == EAGAIN, 0);
        long first = rnd(3);
        while (seen < MANY) {
            // Those who are not asleep yet will find the word changed.
            long r = futex(&word, FUTEX_CMP_REQUEUE_PRIVATE, first, (void *)(long)MANY, &second, word);
            NEED(r >= 0, r);
            seen += r;
            word = 1;
            if (r == 0) break;
        }
        double limit = now() + 20;
        while (late < MANY) {
            futex(&second, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
            futex(&word, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
            NEED(now() < limit, late);
        }
        for (int i = 0; i < MANY; i++) pthread_join(t[i], 0);
        n++;
    } while (now() < end);
    printf("%ld rounds\n", n);
}

static void on_poke(int sig, siginfo_t *i, void *c) { (void)sig, (void)i, (void)c; }
static void *wanderer(void *a) {
    reseed(550 + (long)a);
    while (!stop) {
        struct timespec t = {0, rnd(3) ? rnd(200000) : 4000000};
        long r = futex(&word, FUTEX_WAIT_PRIVATE, 0, &t, 0, 0);
        if (r == 0) slept++;
        else if (errno == ETIMEDOUT) late++;
        else NEED(errno == EINTR || errno == EAGAIN, r);
    }
    return 0;
}
static void *shover(void *a) {
    reseed(560 + (long)a);
    while (!stop) {
        // Wakes nobody, so its answer is the number of those who moved.
        long r = futex(&word, FUTEX_CMP_REQUEUE_PRIVATE, 0, (void *)(1 + rnd(4)), &second, 0);
        NEED(r >= 0, r);
        if (r) looks += r;
        for (volatile int k = rnd(3000); k > 0; k--) {}
    }
    return 0;
}
/// Sleepers are moved to another word just when their time runs out, a signal comes, or somebody
/// wakes them. Each wake-up that was counted has reached exactly one of them.
static void futex_moving(void) {
    handle(SIGUSR1, on_poke, 0);
    pthread_t t[MANY], s = start(shover, 0);
    for (long i = 0; i < MANY; i++) t[i] = start(wanderer, i);
    double end = now() + seconds;
    while (now() < end) {
        for (int i = 0; i < 100; i++) {
            long r = futex(rnd(4) ? &second : &word, FUTEX_WAKE_PRIVATE, 1 + rnd(2), 0, 0, 0);
            NEED(r >= 0 && r <= 2, r);
            woken += r;
            if (rnd(4) == 0) pthread_kill(t[rnd(MANY)], SIGUSR1);
            for (volatile int k = rnd(4000); k > 0; k--) {}
        }
    }
    stop = 1;
    pthread_join(s, 0);
    for (int i = 0; i < MANY; i++) pthread_join(t[i], 0);
    NEED(slept == woken, slept - woken);
    printf("%lu moved, %lu wake-ups, %lu time-outs\n", (unsigned long)looks, (unsigned long)woken, (unsigned long)late);
}

static void *raiser(void *a) {
    (void)a;
    rally(ball, 1, 0, FUTEX_PRIVATE_FLAG);
    return 0;
}

/// The page with the word is copied again and again (fork makes it copy-on-write) while two
/// threads play on it.
static void futex_cow(void) {
    ball = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    pthread_t a = start(raiser, 0), b;
    pthread_create(&b, 0, (void *(*)(void *))(void *)player, 0); // twenty thousand rounds
    long n = 0;
    while (*ball < 40000) {
        pid_t p = fork_();
        if (!p) _exit(0);
        reap(p);
        n++;
    }
    pthread_join(b, 0);
    stop = 1;
    *ball |= 1; // let the last one go
    futex(ball, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
    pthread_join(a, 0);
    munmap(ball, PAGE);
    printf("%ld forks\n", n);
}

// --- threads come and go ----------------------------------------------------------------------

static void *nothing(void *a) {
    return a;
}
static void *breeder(void *a) {
    reseed(600 + (long)a);
    while (!stop) {
        pthread_t t[3];
        int n = 1 + rnd(3);
        for (long i = 0; i < n; i++) t[i] = start(nothing, i + 1);
        for (long i = 0; i < n; i++) {
            void *r;
            NEED(pthread_join(t[i], &r) == 0, i);
            NEED(r == (void *)(i + 1), (long)r);
        }
        looks += n;
    }
    return 0;
}
static void thread_storm(void) {
    pthread_t t[T];
    for (long i = 0; i < T; i++) t[i] = start(breeder, i);
    usleep(seconds * 1e6);
    stop = 1;
    for (int i = 0; i < T; i++) pthread_join(t[i], 0);
    printf("%lu threads\n", (unsigned long)looks);
}

struct birth {
    a32 ptid, ctid, saw;
};
static int newborn(void *a) {
    // No system call before this look: the numbers must have been there from the first moment.
    struct birth *b = a;
    uint32_t p = b->ptid, c = b->ctid;
    b->saw = p != 0 && p == c && p == (uint32_t)gettid_() ? 1 : 2;
    syscall(SYS_exit, 0);
    return 0;
}
static void *midwife(void *a) {
    (void)a;
    struct birth *b = aligned_alloc(64, 64);
    char *stack = mmap(0, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    while (!stop) {
        b->ptid = b->saw = 0;
        b->ctid = 1;
        int r = clone(newborn, stack + 4 * PAGE,
                      CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | CLONE_PARENT_SETTID |
                          CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID,
                      b, &b->ptid, 0, &b->ctid);
        NEED(r > 0, r);
        // The kernel writes 0 to ctid and wakes us when the thread is gone.
        uint32_t c;
        while ((c = b->ctid)) {
            long e = futex(&b->ctid, FUTEX_WAIT, c, &LONG, 0, 0);
            NEED(e == 0 || errno == EAGAIN || errno == EINTR, e);
        }
        NEED(b->saw == 1, b->saw);
        NEED(b->ptid == (uint32_t)r, r);
        looks++;
    }
    munmap(stack, 4 * PAGE), free(b);
    return 0;
}
static void thread_tid(void) {
    pthread_t t[T];
    for (long i = 0; i < T; i++) t[i] = start(midwife, i);
    usleep(seconds * 1e6);
    stop = 1;
    for (int i = 0; i < T; i++) pthread_join(t[i], 0);
    printf("%lu threads\n", (unsigned long)looks);
}

// --- signals ----------------------------------------------------------------------------------

static a64 got[MANY], sent[MANY];
static _Atomic pid_t tids[MANY];
static _Thread_local long my_index = -1;

static void on_count(int sig, siginfo_t *i, void *c) {
    (void)sig, (void)c;
    if (my_index < 0 || tids[my_index] != gettid_()) bad("the signal came to the wrong thread", my_index, __LINE__);
    if (i->si_pid != getpid()) bad("si_pid", i->si_pid, __LINE__);
    got[my_index]++;
}
static void *target(void *a) {
    my_index = (long)a;
    tids[my_index] = gettid_();
    a32 w = 0;
    while (!stop || got[my_index] < sent[my_index]) {
        switch (got[my_index] & 3) {
        case 0: { struct timespec t = {0, 2000000}; nanosleep(&t, 0); break; }
        case 1: { struct timespec t = {0, 2000000}; futex(&w, FUTEX_WAIT_PRIVATE, 0, &t, 0, 0); break; }
        case 2: sched_yield(); break;
        default: for (volatile int k = 0; k < 2000; k++) {}
        }
    }
    return 0;
}
static void *sender(void *a) {
    reseed(700 + (long)a);
    while (!stop) {
        int to = rnd(3);
        sent[to]++;
        while (syscall(SYS_tgkill, getpid(), tids[to], SIGRTMIN + 2)) {
            NEED(errno == EAGAIN, errno);
            sched_yield();
        }
    }
    return 0;
}

/// Real-time signals queue: as many arrive as were sent, each at the thread it was meant for.
static void signal_count(void) {
    handle(SIGRTMIN + 2, on_count, SA_RESTART);
    pthread_t t[3], s[2];
    for (long i = 0; i < 3; i++) t[i] = start(target, i);
    for (int i = 0; i < 3; i++) SOON(tids[i], i);
    for (long i = 0; i < 2; i++) s[i] = start(sender, i);
    usleep(seconds * 1e6);
    stop = 1;
    for (int i = 0; i < 2; i++) pthread_join(s[i], 0);
    for (int i = 0; i < 3; i++) pthread_join(t[i], 0);
    unsigned long n = 0;
    for (int i = 0; i < 3; i++) {
        NEED(got[i] == sent[i], got[i] - sent[i]);
        n += got[i];
    }
    printf("%lu signals\n", n);
}

static a64 hits, posted;
static void on_hit(int sig, siginfo_t *i, void *c) {
    (void)sig, (void)i, (void)c;
    hits++;
}
static void *fickle(void *a) {
    reseed(800 + (long)a);
    sigset_t s, none;
    sigemptyset(&s), sigaddset(&s, SIGUSR1), sigemptyset(&none);
    while (!stop) {
        pthread_sigmask(SIG_BLOCK, &s, 0);
        for (volatile int k = rnd(3000); k > 0; k--) {}
        // A signal is on its way, perhaps to us: do not open again until somebody else has taken it.
        while (hits < posted && !stop) usleep(200);
        struct timespec t = {0, rnd(200000)};
        if (rnd(4) == 0) nanosleep(&t, 0);
        if (rnd(4) == 0) ppoll(0, 0, &t, &none); // opens the mask for as long as it sleeps
        pthread_sigmask(SIG_UNBLOCK, &s, 0);
        if (rnd(2)) nanosleep(&t, 0);
    }
    pthread_sigmask(SIG_BLOCK, &s, 0);
    return 0;
}
static void *patient(void *a) {
    // Never blocks the signal, but sleeps for long: it has to be woken for it.
    sigset_t s;
    sigemptyset(&s), sigaddset(&s, SIGUSR1);
    pthread_sigmask(SIG_UNBLOCK, &s, 0);
    while (!stop) {
        struct timespec t = {1, 0};
        nanosleep(&t, 0);
    }
    return a;
}

/// A signal for the whole process finds a thread that takes it, though most of them keep closing
/// their doors just when it was chosen for them.
static void signal_process(void) {
    handle(SIGUSR1, on_hit, 0);
    pthread_t t[T];
    sigset_t s;
    sigemptyset(&s), sigaddset(&s, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &s, 0);
    for (long i = 0; i < T - 1; i++) t[i] = start(fickle, i);
    pthread_t p = start(patient, 0); // the last one, so that the others are preferred
    double end = now() + seconds, worst = 0;
    unsigned long n = 0;
    while (now() < end) {
        double at = now();
        posted = ++n;
        NEED(kill(getpid(), SIGUSR1) == 0, n);
        SOON(hits == n, n - hits);
        if (now() - at > worst) worst = now() - at;
    }
    NEED(worst < 0.8, worst * 1000); // `patient` would have looked up by itself after a second
    stop = 1;
    for (int i = 0; i < T - 1; i++) pthread_join(t[i], 0);
    pthread_join(p, 0);
    printf("%lu signals, the slowest took %.1f ms\n", n, worst * 1e3);
}

static void *fetcher(void *a) {
    reseed(900 + (long)a);
    sigset_t s;
    sigemptyset(&s), sigaddset(&s, SIGUSR2);
    while (!stop) {
        struct timespec t = {0, rnd(3) ? rnd(100000) : 200000000};
        siginfo_t i;
        int r = sigtimedwait(&s, &i, &t);
        if (r == SIGUSR2) hits++;
        else NEED(errno == EAGAIN || errno == EINTR, r);
    }
    return 0;
}
/// sigtimedwait in several threads, with time-outs that run off just as the signal comes.
static void signal_wait(void) {
    sigset_t s;
    sigemptyset(&s), sigaddset(&s, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &s, 0);
    pthread_t t[T];
    for (long i = 0; i < T; i++) t[i] = start(fetcher, i);
    double end = now() + seconds;
    unsigned long n = 0;
    while (now() < end) {
        NEED(kill(getpid(), SIGUSR2) == 0, n);
        n++;
        SOON(hits == n, n - hits);
    }
    stop = 1;
    for (int i = 0; i < T; i++) pthread_join(t[i], 0);
    printf("%lu signals\n", n);
}

static a64 *ticks;
_Noreturn static void *ticker(void *a) {
    for (;;) ticks[(long)a * 8]++;
}
static uint64_t total(void) {
    uint64_t n = 0;
    for (int i = 0; i < T; i++) n += ticks[i * 8];
    return n;
}
/// Once wait has told of a stop, no thread of the process runs. Once SIGCONT was sent, all do.
static void signal_stop(void) {
    ticks = shared(PAGE);
    pid_t p = fork_();
    if (!p) {
        for (long i = 1; i < T; i++) start(ticker, i);
        ticker(0);
    }
    for (int i = 0; i < T; i++) SOON(ticks[i * 8], i);
    double end = now() + seconds;
    long n = 0;
    int st;
    for (; now() < end; n++) {
        NEED(kill(p, rnd(2) ? SIGSTOP : SIGTSTP) == 0, n);
        if (rnd(3) == 0) { // at once, perhaps before anybody has stopped
            NEED(kill(p, SIGCONT) == 0, n);
        } else {
            NEED(waitpid(p, &st, WUNTRACED) == p && WIFSTOPPED(st), st);
            uint64_t a = total();
            for (volatile int k = 0; k < 20000; k++) {}
            sched_yield();
            NEED(total() == a, total() - a);
            NEED(kill(p, SIGCONT) == 0, n);
        }
        uint64_t before[T];
        for (int i = 0; i < T; i++) before[i] = ticks[i * 8];
        for (int i = 0; i < T; i++) SOON(ticks[i * 8] != before[i], i);
        while (waitpid(p, &st, WUNTRACED | WCONTINUED | WNOHANG) == p) NEED(WIFSTOPPED(st) || WIFCONTINUED(st), st);
    }
    kill(p, SIGSTOP), kill(p, SIGKILL);
    while (waitpid(p, &st, WUNTRACED) == p && WIFSTOPPED(st)) {}
    NEED(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, st);
    munmap(ticks, PAGE);
    printf("%ld stops\n", n);
}

static _Thread_local uint64_t expect_fault;
static _Thread_local int faults;
static void on_own_fault(int sig, siginfo_t *i, void *ctx) {
    if ((uint64_t)i->si_addr != expect_fault || sig != SIGSEGV) bad("somebody else's fault", (long)i->si_addr, __LINE__);
    faults++;
    ((ucontext_t *)ctx)->uc_mcontext.gregs[REG_RIP] = (greg_t)probe_failed;
}
static void *faulter(void *a) {
    reseed(1000 + (long)a);
    // Something for the signal frame to keep: every thread its own.
    for (long k = 0; !stop; k++) {
        double x = (long)a * 1000 + k;
        expect_fault = 0x10000 + (uint64_t)(long)a * 0x1000 + rnd(512) * 8;
        NEED(probe_load((void *)expect_fault) == FAULTED, k);
        NEED(faults == k + 1, faults);
        __asm__ volatile("" : "+x"(x));
        NEED(x == (long)a * 1000 + k, x);
        looks++;
    }
    return 0;
}
static void signal_faults(void) {
    handle(SIGSEGV, on_own_fault, 0);
    pthread_t t[T];
    for (long i = 0; i < T; i++) t[i] = start(faulter, i);
    usleep(seconds * 1e6);
    stop = 1;
    for (int i = 0; i < T; i++) pthread_join(t[i], 0);
    printf("%lu faults\n", (unsigned long)looks);
}

// --- processes come and go --------------------------------------------------------------------

static void *parent(void *a) {
    reseed(1100 + (long)a);
    while (!stop) {
        pid_t p[4];
        int n = 1 + rnd(4);
        for (int i = 0; i < n; i++)
            if (!(p[i] = fork_())) _exit(17 + i);
        for (int i = n - 1; i >= 0; i--) {
            int st = reap(p[i]);
            NEED(WIFEXITED(st) && WEXITSTATUS(st) == 17 + i, st);
        }
        looks += n;
    }
    return 0;
}
/// Threads of one process fork and wait, each for its own children.
static void process_fork(void) {
    pthread_t t[T];
    for (long i = 0; i < T; i++) t[i] = start(parent, i);
    usleep(seconds * 1e6);
    stop = 1;
    for (int i = 0; i < T; i++) pthread_join(t[i], 0);
    printf("%lu processes\n", (unsigned long)looks);
}

static a64 reaped[256];
static void *undertaker(void *a) {
    int st;
    pid_t p;
    while ((p = waitpid(-1, &st, 0)) > 0 || errno == EINTR)
        if (p > 0) {
            NEED(WIFEXITED(st), st);
            reaped[WEXITSTATUS(st)]++;
        }
    NEED(errno == ECHILD, errno);
    return a;
}
/// Threads that wait for any child: each child is handed out once, and none is forgotten.
static void process_reap(void) {
    double end = now() + seconds;
    long n = 0;
    do {
        memset(reaped, 0, sizeof reaped);
        for (int i = 0; i < 60; i++)
            if (!fork_()) _exit(i);
        pthread_t t[T];
        for (long i = 0; i < T; i++) t[i] = start(undertaker, i);
        for (int i = 0; i < T; i++) pthread_join(t[i], 0);
        for (int i = 0; i < 60; i++) NEED(reaped[i] == 1, i);
        n += 60;
    } while (now() < end);
    printf("%ld processes\n", n);
}

_Noreturn static void *runner(void *a) {
    pthread_barrier_wait(&barrier);
    char *argv[] = {(char *)self_path, "child", 0}, *env[] = {0};
    if (a) execve(self_path, argv, env);
    for (;;) pause();
}
/// Several threads replace the program at once. One of them wins, and is alone.
static void process_exec(void) {
    double end = now() + seconds;
    long n = 0;
    for (; now() < end; n++) {
        pid_t p = fork_();
        if (!p) {
            pthread_barrier_init(&barrier, 0, T);
            for (long i = 1; i < T; i++) start(runner, i != 1);
            runner((void *)(rnd(2) ? 1L : 0L));
        }
        int st = reap(p);
        NEED(WIFEXITED(st) && WEXITSTATUS(st) == 42, st);
    }
    printf("%ld programs\n", n);
}

static void *restless(void *a) {
    reseed(1200 + (long)a);
    for (;;) {
        pthread_t t;
        if (rnd(3) == 0) {
            pid_t p = fork();
            if (p == 0) _exit(0);
        } else if (pthread_create(&t, 0, nothing, 0) == 0) {
            pthread_join(t, 0);
        }
    }
}
/// The process ends while its threads are busy making threads and processes.
static void process_exit(void) {
    double end = now() + seconds;
    long n = 0;
    for (; now() < end; n++) {
        int way = rnd(3), after = rnd(20000);
        pid_t p = fork_();
        if (!p) {
            for (long i = 0; i < T - 1; i++) start(restless, i);
            for (volatile int k = 0; k < after; k++) {}
            if (way == 0) _exit(33);
            if (way == 1) raise(SIGKILL);
            for (;;) pause();
        }
        if (way == 2) kill(p, SIGKILL);
        int st = reap(p);
        if (way == 0) NEED(WIFEXITED(st) && WEXITSTATUS(st) == 33, st);
        else NEED(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, st);
    }
    printf("%ld processes\n", n);
}

/// Uses its address space in every way that takes its lock.
static void *settler(void *a) {
    reseed(1250 + (long)a);
    int zero = open("/dev/zero", O_RDONLY), rw = PROT_READ | PROT_WRITE;
    for (;;) {
        size_t len = (1 + rnd(30)) * PAGE;
        char *p = mmap(0, len, rw, rnd(4) ? MAP_PRIVATE | MAP_ANONYMOUS : MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) continue;
        fill(p, len, (long)a);
        if (rnd(4) == 0) read(zero, p, len);
        if (rnd(4) == 0) mprotect(p, len / 2, PROT_READ);
        if (rnd(40) == 0 && fork() == 0) _exit(0);
        munmap(p, len);
    }
    return 0;
}
/// Reads everything that /proc says about a process which may be ending right now.
static void *snoop(void *a) {
    static const char *files[] = {"maps", "stat", "statm", "status", "cmdline", "comm", "mounts"};
    a32 *whom = a;
    reseed(1260);
    while (!stop) {
        char path[64], b[4096];
        snprintf(path, sizeof path, "/proc/%u/%s", *whom, files[rnd(7)]);
        int fd = open(path, O_RDONLY);
        if (fd >= 0) {
            while (read(fd, b, sizeof b) > 0) {}
            close(fd);
        }
        snprintf(path, sizeof path, "/proc/%u/%s", *whom, rnd(2) ? "exe" : "cwd");
        if (readlink(path, b, sizeof b) >= 0) looks++;
        snprintf(path, sizeof path, "/proc/%u/fd", *whom);
        entries(path);
        kill(*whom, 0);
    }
    return 0;
}
/// The process ends or becomes another program while its threads fault, map and fork, and while
/// others look at it from outside.
static void process_faults(void) {
    static a32 whom;
    whom = getpid();
    pthread_t s = start(snoop, (long)&whom);
    double end = now() + seconds;
    long n = 0;
    for (; now() < end; n++) {
        int way = rnd(5), after = rnd(200000);
        pid_t p = fork_();
        if (!p) {
            for (long i = 0; i < T - 1; i++) start(settler, i);
            for (volatile int k = 0; k < after; k++) {}
            char *argv[] = {(char *)self_path, "child", 0}, *env[] = {0};
            if (way == 0) _exit(33);
            if (way == 1) execve(self_path, argv, env);
            if (way == 2) *(volatile char *)8 = 1;
            for (;;) pause();
        }
        whom = p;
        if (way > 2) {
            usleep(rnd(3000));
            kill(p, way == 3 ? SIGKILL : SIGTERM);
        }
        int st = reap(p), sig = WIFSIGNALED(st) ? WTERMSIG(st) : 0;
        if (way < 2) NEED(WIFEXITED(st) && WEXITSTATUS(st) == (way ? 42 : 33), st);
        else NEED(sig == (way == 2 ? SIGSEGV : way == 3 ? SIGKILL : SIGTERM), st);
    }
    stop = 1;
    pthread_join(s, 0);
    printf("%ld processes, %lu looks\n", n, (unsigned long)looks);
}

/// A process group that keeps forking gets SIGKILL: not even a child that is just being born
/// may survive. The pipe tells, for it stays open as long as one of them lives.
static void process_group(void) {
    double end = now() + seconds;
    long n = 0;
    for (; now() < end; n++) {
        int fd[2];
        NEED(pipe(fd) == 0, 0);
        pid_t p = fork_();
        if (!p) {
            setpgid(0, 0);
            close(fd[0]);
            for (int i = 0; i < 3; i++) if (!fork()) break;
            for (;;) { // each has one child at a time, so that the machine is not swamped
                pid_t c = fork();
                if (c == 0) { if (fork() == 0) _exit(0); _exit(0); }
                if (c > 0) waitpid(c, 0, 0);
            }
        }
        setpgid(p, p);
        close(fd[1]);
        usleep(1000 + rnd(20000));
        NEED(kill(-p, SIGKILL) == 0, p);
        reap(p);
        fcntl(fd[0], F_SETFL, O_NONBLOCK);
        char c;
        SOON(read(fd[0], &c, 1) == 0, n);
        close(fd[0]);
    }
    printf("%ld groups\n", n);
}

/// Parent and child end at the same moment. Somebody has to bury the child all the same.
static void process_orphan(void) {
    a32 *go = shared(PAGE);
    double end = now() + seconds;
    long n = 0;
    for (; now() < end; n++) {
        go[0] = go[1] = 0;
        pid_t p = fork_();
        if (!p) {
            pid_t c = fork_();
            if (!c) {
                go[0]++;
                while (go[0] < 2) __asm__("pause");
                _exit(0);
            }
            go[1] = c;
            go[0]++;
            while (go[0] < 2) __asm__("pause");
            _exit(0);
        }
        reap(p);
        SOON(kill(go[1], 0) == -1 && errno == ESRCH, go[1]);
    }
    munmap(go, PAGE);
    printf("%ld pairs\n", n);
}

static void *vforker(void *a) {
    while (!stop) {
        a32 done = 0;
        pid_t p = vfork();
        if (!p) {
            char *argv[] = {(char *)self_path, "child", 0}, *env[] = {0};
            for (int k = 0; k < 2000; k++) __asm__("pause");
            done = 1;
            execve(self_path, argv, env);
            _exit(1);
        }
        NEED(p > 0, p);
        NEED(done && "the parent waits until the child has left its memory", p);
        int st = reap(p);
        NEED(WIFEXITED(st) && WEXITSTATUS(st) == 42, st);
        looks++;
    }
    return a;
}
/// Four threads start programs, and a signal every millisecond does not make them go on early.
static void process_vfork(void) {
    handle(SIGALRM, on_hit, SA_RESTART);
    pthread_t t[T];
    for (long i = 0; i < T; i++) t[i] = start(vforker, i);
    struct itimerval often = {{0, 1000}, {0, 1000}}, never = {0};
    setitimer(ITIMER_REAL, &often, 0);
    for (double end = now() + seconds; now() < end;) usleep(10000);
    stop = 1;
    for (int i = 0; i < T; i++) pthread_join(t[i], 0);
    setitimer(ITIMER_REAL, &never, 0);
    printf("%lu programs, %lu signals\n", (unsigned long)looks, (unsigned long)hits);
}

/// Alarms of many processes that are set and changed all the time: none may be lost.
static void process_alarm(void) {
    pid_t p[MANY];
    for (int k = 0; k < MANY; k++) {
        if ((p[k] = fork_())) continue;
        reseed(1300 + k);
        handle(SIGALRM, on_hit, 0);
        double end = now() + seconds;
        while (now() < end) {
            uint64_t h = hits;
            struct itimerval far = {{0, 0}, {5, 0}}, near = {{0, 0}, {0, 1000 + rnd(15000)}};
            setitimer(ITIMER_REAL, &far, 0);
            setitimer(ITIMER_REAL, &near, 0);
            double limit = now() + 3;
            while (hits == h) {
                if (now() > limit) _exit(1);
                if (rnd(2)) usleep(500);
            }
        }
        _exit(0);
    }
    for (int k = 0; k < MANY; k++) NEED(reap(p[k]) == 0, k);
    printf("%d processes\n", MANY);
}

static void *plumber(void *a) {
    long me = (long)a;
    reseed(1400 + me);
    static char src[T][65536], dst[T][65536];
    while (!stop) {
        int in[2], out[2];
        size_t n = 1 + rnd(sizeof src[0]);
        for (size_t i = 0; i < n; i++) src[me][i] = i * 7 + me;
        NEED(pipe2(in, O_CLOEXEC) == 0, 0);
        NEED(pipe2(out, O_CLOEXEC) == 0, 0);
        pid_t p = fork_();
        if (!p) {
            char *argv[] = {(char *)self_path, "copy", 0}, *env[] = {0};
            dup2(in[0], 0), dup2(out[1], 1);
            execve(self_path, argv, env);
            _exit(1);
        }
        close(in[0]), close(out[1]);
        fcntl(in[1], F_SETFL, O_NONBLOCK);
        size_t w = 0, r = 0;
        while (r < n) {
            if (w < n) {
                ssize_t k = write(in[1], src[me] + w, n - w);
                NEED(k > 0 || errno == EAGAIN, k);
                if (k > 0) w += k;
                if (w == n) close(in[1]);
            }
            if (w == n || r < w) {
                ssize_t k = read(out[0], dst[me] + r, n - r);
                NEED(k > 0, k);
                r += k;
            }
        }
        char c;
        NEED(read(out[0], &c, 1) == 0, 0);
        close(out[0]);
        NEED(memcmp(src[me], dst[me], n) == 0, n);
        int st = reap(p);
        NEED(WIFEXITED(st) && WEXITSTATUS(st) == 0, st);
        looks++;
    }
    return 0;
}
/// fork, exec, pipes and exit from all processors at once.
static void process_pipes(void) {
    pthread_t t[T];
    for (long i = 0; i < T; i++) t[i] = start(plumber, i);
    usleep(seconds * 1e6);
    stop = 1;
    for (int i = 0; i < T; i++) pthread_join(t[i], 0);
    printf("%lu pipelines\n", (unsigned long)looks);
}

// --- from one CPU to the other ----------------------------------------------------------------

/// The CPUs that there are, as this process found them.
static uint64_t all_cpus(void) {
    uint64_t m = 0;
    NEED(syscall(SYS_sched_getaffinity, 0, 8, &m) == 8 && m, m);
    return m;
}
static uint64_t some_cpus(uint64_t all) {
    uint64_t m;
    while (!(m = rnd(1ull << 62) & all)) {}
    return m;
}
static unsigned here(void) {
    unsigned cpu = -1;
    NEED(syscall(SYS_getcpu, &cpu, 0, 0) == 0, 0);
    return cpu;
}
/// We may run on `m` only, and we do.
static void check_place(uint64_t m) {
    unsigned cpu = here();
    uint64_t now_ = 0;
    NEED(m >> cpu & 1, cpu);
    NEED(syscall(SYS_sched_getaffinity, 0, 8, &now_) == 8 && now_ == m, now_);
}
static void *heir(void *a) {
    check_place((uintptr_t)a);
    return 0;
}
static void *nomad(void *a) {
    reseed((uintptr_t)a);
    uint64_t all = all_cpus();
    for (double end = now() + seconds; now() < end;) {
        uint64_t m = some_cpus(all);
        NEED(syscall(SYS_sched_setaffinity, 0, 8, &m) == 0, m);
        check_place(m);
        if (rnd(4) == 0) sched_yield(), check_place(m);
        if (rnd(16) == 0) usleep(rnd(300)), check_place(m);
        if (rnd(16) == 0) {
            pthread_t t;
            NEED(pthread_create(&t, 0, heir, (void *)(uintptr_t)m) == 0, 0);
            pthread_join(t, 0);
        }
        if (rnd(64) == 0) {
            pid_t p = fork_();
            if (!p) check_place(m), _exit(0);
            NEED(reap(p) == 0, 0);
        }
    }
    return 0;
}
/// Whoever moves itself is there when the call returns, and so are its children.
static void move_self(void) {
    uint64_t none = 0, beyond = 1ull << 63;
    NEED(syscall(SYS_sched_setaffinity, 0, 8, &none) == -1 && errno == EINVAL, 0);
    NEED(syscall(SYS_sched_setaffinity, 0, 8, &beyond) == -1 && errno == EINVAL, 0);
    NEED(syscall(SYS_sched_setaffinity, 1 << 21, 8, &beyond) == -1 && errno == ESRCH, 0);
    pthread_t t[MANY];
    for (long i = 0; i < MANY; i++) NEED(pthread_create(&t[i], 0, nomad, (void *)i) == 0, i);
    for (int i = 0; i < MANY; i++) pthread_join(t[i], 0);
}

static a32 driven[MANY];
static _Atomic int arrived;
/// Every register that the kernel has to carry along, for longer than a time slice at a time, in
/// user mode and across system calls.
static void *carrier(void *a) {
    uint64_t me = (uintptr_t)a;
    reseed(me);
    static _Thread_local volatile uint64_t mine; // behind FS
    uint64_t behind_gs[2] = {~me, me};
    NEED(syscall(SYS_arch_prctl, 0x1001, behind_gs) == 0, 0); // ARCH_SET_GS
    mine = me;
    driven[me] = gettid_();
    arrived++;
    for (double end = now() + seconds; now() < end;) {
        uint64_t in[4] = {rnd(~0ull), rnd(~0ull), rnd(~0ull), rnd(~0ull)}, out[4], gs, spins = rnd(300000), call = rnd(2);
        double x = rnd(1 << 30) / 7.0, y = 0;
        uint32_t csr = 0x1f80 | (uint32_t)rnd(4) << 13, csr2 = 0;
        __asm__ volatile(
            "ldmxcsr %[csr]\n movq %[i0], %%xmm0\n movq %[i1], %%xmm5\n movq %[i2], %%xmm10\n movq %[i3], %%xmm15\n fldl %[x]\n"
            "1: test %[call], %[call]\n jz 2f\n test $0xffff, %[spins]\n jnz 2f\n mov $24, %%eax\n syscall\n"
            "2: pause\n sub $1, %[spins]\n jnc 1b\n"
            "fstpl %[y]\n movq %%xmm0, %[o0]\n movq %%xmm5, %[o1]\n movq %%xmm10, %[o2]\n movq %%xmm15, %[o3]\n"
            "stmxcsr %[csr2]\n mov %%gs:8, %[gs]\n"
            : [spins] "+r"(spins), [y] "=m"(y), [o0] "=m"(out[0]), [o1] "=m"(out[1]), [o2] "=m"(out[2]), [o3] "=m"(out[3]),
              [csr2] "=m"(csr2), [gs] "=&r"(gs)
            : [call] "r"(call), [csr] "m"(csr), [x] "m"(x), [i0] "m"(in[0]), [i1] "m"(in[1]), [i2] "m"(in[2]), [i3] "m"(in[3])
            : "rax", "rcx", "r11", "xmm0", "xmm5", "xmm10", "xmm15", "st", "memory", "cc");
        NEED(!memcmp(in, out, sizeof in), me);
        NEED(x == y, me);
        NEED((csr2 & ~0x3fu) == csr, csr2);
        NEED(gs == me && mine == me, gs);
    }
    driven[me] = 0;
    return 0;
}
/// The same with somebody else at the wheel.
static void move_registers(void) {
    pthread_t t[MANY];
    arrived = 0;
    for (long i = 0; i < MANY; i++) NEED(pthread_create(&t[i], 0, carrier, (void *)i) == 0, i);
    SOON(arrived == MANY, arrived);
    uint64_t all = all_cpus();
    long moves = 0;
    for (double end = now() + seconds; now() < end; moves++) {
        uint32_t tid = driven[rnd(MANY)];
        uint64_t m = some_cpus(all);
        if (tid) NEED(syscall(SYS_sched_setaffinity, tid, 8, &m) == 0 || errno == ESRCH, tid);
        if (rnd(8) == 0) usleep(rnd(200));
    }
    for (int i = 0; i < MANY; i++) pthread_join(t[i], 0);
    NEED(moves > 50 * seconds, moves); // the round that warms up is short
}

/// For company while other cases run: everybody younger than this process is sent from CPU to CPU
/// all the time, whatever it is doing.
static void shake(void) {
    uint64_t all = all_cpus();
    int self = getpid();
    for (long n = 0;; n++) {
        char b[128] = {0};
        int fd = open("/proc/loadavg", O_RDONLY);
        NEED(read(fd, b, sizeof b - 1) > 0, 0);
        close(fd);
        int last = atoi(strrchr(b, ' '));
        for (int i = 0; i < 64; i++) {
            int range = last - self < 1 ? 1 : last - self;
            int tid = self + 1 + (rnd(2) ? rnd(range) : range - 1 - rnd(range < 40 ? range : 40));
            uint64_t m = some_cpus(all);
            syscall(SYS_sched_setaffinity, tid, 8, &m);
        }
        if (n % 4 == 0) usleep(rnd(300));
    }
}

#include "life.h"

// --- no memory left ---------------------------------------------------------------------------

static void *glutton(void *a) {
    long me = (long)a;
    reseed(1500 + me + getpid());
    size_t len = 256 * PAGE;
    for (;;) {
        uint64_t *p = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) continue;
        for (size_t i = 0; i < len / 8; i += 512) p[i] = i + me;
        for (size_t i = 0; i < len / 8; i += 512) NEED(p[i] == i + me, p[i]);
        if (rnd(16) == 0) {
            pid_t c = fork();
            if (c == 0) {
                for (size_t i = 0; i < len / 8; i += 512) NEED(p[i]++ == i + me, p[i]);
                _exit(0);
            }
        }
        if (rnd(8) == 0) munmap(p, len);
    }
    return 0;
}
/// Threads of several processes use up all memory together. Who gets into the way may be killed,
/// but nobody finds wrong data, and somebody who needs little can go on.
static void memory_full(void) {
    long total = 0;
    FILE *f = fopen("/proc/meminfo", "r");
    NEED(f && fscanf(f, "MemTotal: %ld", &total) == 1, total);
    fclose(f);
    if (total > 2 << 20) {
        puts("skipped, too much memory to fill");
        return;
    }
    signal(SIGCHLD, SIG_DFL);
    double end = now() + seconds;
    long n = 0;
    uint64_t *mine = mmap(0, 64 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    fill((char *)mine, 64 * PAGE, 0x3141);
    pid_t p[3];
    for (int i = 0; i < 3; i++) p[i] = 0;
    while (now() < end) {
        for (int i = 0; i < 3; i++) {
            int st = 0;
            if (p[i] && waitpid(p[i], &st, WNOHANG) == p[i]) {
                NEED(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, st);
                p[i] = 0;
                n++;
            }
            if (p[i] == 0 && (p[i] = fork()) == 0) {
                for (long k = 1; k < T; k++) {
                    pthread_t t;
                    pthread_create(&t, 0, glutton, (void *)k);
                }
                glutton(0);
            }
            if (p[i] < 0) p[i] = 0; // no memory for it right now
        }
        for (int i = 0; i < 64 * 512; i += 512) NEED(mine[i] == 0x3141, i);
        usleep(1000);
    }
    for (int i = 0; i < 3; i++) if (p[i]) kill(p[i], SIGKILL), waitpid(p[i], 0, 0);
    munmap(mine, 64 * PAGE);
    printf("%ld victims\n", n);
}

// --- frame ------------------------------------------------------------------------------------

/// Free memory in KiB, caches included.
static long available(void) {
    static char b[4096];
    int fd = open("/proc/meminfo", O_RDONLY);
    if (fd < 0) return 0;
    long n = read(fd, b, sizeof b - 1), have = 0;
    close(fd);
    b[n > 0 ? n : 0] = 0;
    const char *keys[] = {"MemFree:", "Buffers:", "\nCached:"};
    for (int i = 0; i < 3; i++) {
        char *p = strstr(b, keys[i]);
        if (p) have += atol(p + strlen(keys[i]));
    }
    return have;
}
static int entries(const char *path) {
    DIR *d = opendir(path);
    if (!d) return 0;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d))) n += e->d_name[0] >= '0' && e->d_name[0] <= '9';
    closedir(d);
    return n;
}

static const struct {
    const char *name;
    void (*run)(void);
} CASES[] = {
    {"tlb-window", tlb_window},         {"tlb-cow", tlb_cow},
    {"tlb-syscall", tlb_syscall},       {"tlb-mappers", tlb_mappers},     {"tlb-reuse", tlb_reuse},
    {"tlb-file", tlb_file},             {"futex-moving", futex_moving},
    {"futex-pthread", futex_pthread},   {"futex-rally", futex_rally},
    {"futex-shared", futex_shared},     {"futex-timeout", futex_timeout},
    {"futex-requeue", futex_requeue},   {"futex-cow", futex_cow},
    {"thread-storm", thread_storm},     {"thread-tid", thread_tid},
    {"signal-count", signal_count},     {"signal-process", signal_process},
    {"signal-wait", signal_wait},       {"signal-stop", signal_stop},
    {"signal-faults", signal_faults},   {"process-fork", process_fork},
    {"process-reap", process_reap},     {"process-exec", process_exec},
    {"process-exit", process_exit},     {"process-group", process_group},
    {"process-orphan", process_orphan}, {"process-vfork", process_vfork},
    {"process-alarm", process_alarm},   {"process-pipes", process_pipes},
    {"move-self", move_self},           {"move-registers", move_registers},
    {"life-news", life_news},           {"life-claim", life_claim},
    {"life-unwanted", life_unwanted},   {"life-jobs", life_jobs},
    {"life-forsaken", life_forsaken},   {"life-vfork-killed", life_vfork_killed},
    {"life-watched", life_watched},     {"life-clock", life_clock},
    {"life-numbers", life_numbers},     {"life-leader", life_leader},
    {"life-files", life_files},         {"life-wild", life_wild},
    {"life-limit", life_limit},         {"life-relay", life_relay},
    {"process-faults", process_faults}, {"memory-full", memory_full},
};
enum { CASE_COUNT = sizeof CASES / sizeof *CASES };

int main(int argc, char **argv) {
    self_path = "/proc/self/exe";
    if (argc < 2) {
        for (int i = 0; i < CASE_COUNT; i++) puts(CASES[i].name);
        return 0;
    }
    if (!strcmp(argv[1], "child")) return getpid() == gettid_() ? 42 : 43;
    if (!strcmp(argv[1], "pause")) for (;;) pause();
    if (!strcmp(argv[1], "swap")) return swap_program(argv);
    if (!strcmp(argv[1], "copy")) {
        char b[4096];
        ssize_t n;
        while ((n = read(0, b, sizeof b)) > 0)
            for (ssize_t k = 0, w; k < n; k += w)
                if ((w = write(1, b + k, n - k)) <= 0) return 2;
        return n != 0;
    }
    name = argv[1];
    if (!strcmp(name, "shake")) reseed(getpid()), shake();
    if (argc > 2) seconds = atof(argv[2]);
    if (argc > 3) seed = strtoull(argv[3], 0, 10);
    reseed(0);
    setvbuf(stdout, 0, _IOLBF, 0);
    for (int i = 0; i < CASE_COUNT; i++) {
        if (strcmp(CASES[i].name, name)) continue;
        // The case runs in a child of its own: whatever is left when it is gone is a leak. What the
        // kernel keeps for the next time (stacks, heap) grows up to the most that was ever in use,
        // and it takes luck to get there in the first round. A leak takes as much every time.
        enum { ROUNDS = 4 };
        int checked = getenv("NOLEAK") == 0, processes = 0;
        long before = 0, lost = 0;
        for (int round = 0; round < ROUNDS; round++) {
            pid_t p = fork_();
            if (!p) {
                if (round == 0) seconds /= 10; // warms the caches up
                if (round == 0 && !freopen("/dev/null", "w", stdout)) _exit(1);
                int fds = entries("/proc/self/fd");
                CASES[i].run();
                NEED(entries("/proc/self/fd") == fds, entries("/proc/self/fd") - fds);
                fflush(stdout);
                _exit(0);
            }
            int st = reap(p);
            if (st != 0) {
                printf("BAD %s: ended with status %#x\n", name, st);
                return 1;
            }
            if (round == 0) {
                usleep(300000);
                before = available(), processes = entries("/proc");
                continue;
            }
            if (!checked) break;
            int more = 0;
            for (int k = 0; k < 100; k++) {
                lost = before - available(), more = entries("/proc") - processes;
                if (lost < 1024 && more <= 0) break;
                usleep(50000);
            }
            NEED(more <= 0, more);
            if (lost < 1024) break;
            before -= lost;
        }
        NEED(lost < 1024, lost);
        printf("ok %s\n", name);
        return 0;
    }
    puts("no such case");
    return 2;
}

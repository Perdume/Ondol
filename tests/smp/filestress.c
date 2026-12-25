// Files under several CPUs at once: mappings against read and write, record locks, names, descriptors.
//
//     filestress [-t seconds] [-s seed] [-d directory] [map|cut|count|append|lock|kill|name|fd|press ...]
//
// Every subtest carries its own oracle in anonymous shared memory, so it needs no expected output.
// One line each: "filestress NAME: ok key=value ..." or "filestress NAME: FAIL why".
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGE 4096
#define MAXPROC 8

typedef struct {
    atomic_int stop, failed;
    char why[400];
    atomic_long ops[MAXPROC];
    _Alignas(64) atomic_int lock[256];
    uint32_t gen[256];
    long size;
    _Alignas(64) atomic_int cells[256];
    atomic_long a, b, c, d;
    volatile long plain;
} Shared;

static Shared *S;
static int seconds = 5;
static uint64_t seed = 1;
static __thread uint64_t rs;

static uint32_t rnd(uint32_t n) {
    rs ^= rs << 13, rs ^= rs >> 7, rs ^= rs << 17;
    return (rs >> 11) % n;
}

static void fail(const char *f, ...) {
    int zero = 0;
    if (!atomic_compare_exchange_strong(&S->failed, &zero, 1)) {
        atomic_store(&S->stop, 1);
        return;
    }
    va_list ap;
    va_start(ap, f);
    vsnprintf(S->why, sizeof S->why, f, ap);
    va_end(ap);
    atomic_store(&S->stop, 1);
}
// What a test did, for its line of output. The first failure keeps its words.
static void summary(const char *f, ...) {
    if (S->failed) return;
    va_list ap;
    va_start(ap, f);
    vsnprintf(S->why, sizeof S->why, f, ap);
    va_end(ap);
}
#define MUST(e) must((long)(e), #e, __LINE__)
static long must(long r, const char *what, int line) {
    if (r == -1) {
        fail("line %d: %s: %s", line, what, strerror(errno));
        _exit(1);
    }
    return r;
}

static int over(void) { return atomic_load_explicit(&S->stop, memory_order_relaxed); }

static void lock(int i) {
    for (int n = 0; atomic_exchange_explicit(&S->lock[i], 1, memory_order_acquire); n++) {
        if (n > 200) sched_yield();
        if (over()) _exit(0);
    }
}
static void unlock(int i) { atomic_store_explicit(&S->lock[i], 0, memory_order_release); }

// Runs `body` in `n` processes for the given time and waits for them.
static void crowd(int n, void (*body)(int)) {
    pid_t p[MAXPROC];
    fflush(stdout);
    for (int i = 0; i < n; i++) {
        p[i] = fork();
        if (p[i] < 0) {
            fail("fork: %s", strerror(errno));
            n = i;
            break;
        }
        if (!p[i]) {
            rs = seed * 0x9e3779b97f4a7c15u + i * 7919 + 1;
            for (int k = 0; k < 10; k++) rnd(2);
            body(i);
            _exit(0);
        }
    }
    struct timespec t = {0, 50000000};
    for (int i = 0; i < seconds * 20 && !over(); i++) nanosleep(&t, 0);
    atomic_store(&S->stop, 1);
    for (int i = 0; i < n; i++) {
        int st;
        for (int k = 0;; k++) {
            pid_t r = waitpid(p[i], &st, WNOHANG);
            if (r == p[i]) break;
            if (k > 1200) {
                fail("process %d does not end", i);
                kill(p[i], SIGKILL);
                waitpid(p[i], &st, 0);
                break;
            }
            nanosleep(&t, 0);
        }
        if (WIFSIGNALED(st) && WTERMSIG(st) != SIGKILL) fail("process %d died of signal %d", i, WTERMSIG(st));
    }
}

static long total(void) {
    long n = 0;
    for (int i = 0; i < MAXPROC; i++) n += atomic_load(&S->ops[i]);
    return n;
}

// --- map: everybody sees what the last writer of a page left there, whichever way they look -----

#define PAGES 12
static const char *path = "fs.map";
static __thread sigjmp_buf out;
static void on_bus(int s) { siglongjmp(out, s); }

static void check_page(const uint32_t *p, int idx, const char *how) {
    uint32_t want = S->gen[idx];
    for (int i = 0; i < PAGE / 4; i += 1 + (i % 7 == 3) * 60)
        if (p[i] != want) {
            fail("%s of page %d: word %d is %u, not %u", how, idx, i, p[i], want);
            return;
        }
}

static void map_body(int me) {
    static uint32_t buf[PAGE / 4];
    signal(SIGBUS, on_bus);
    int fd = MUST(open(path, O_RDWR)), ro = MUST(open(path, O_RDONLY));
    uint32_t *m = mmap(0, PAGES * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    uint32_t *r = mmap(0, PAGES * PAGE, PROT_READ, MAP_SHARED, ro, 0);
    if (m == MAP_FAILED || r == MAP_FAILED) fail("mmap: %s", strerror(errno));
    int pipes[2];
    MUST(pipe(pipes));
    static uint32_t next;
    while (!over()) {
        atomic_fetch_add(&S->ops[me], 1);
        int i = rnd(PAGES);
        uint32_t what = rnd(100);
        if (what < 25) { // look without a lock, to be in the middle of things: any answer is fine
            volatile uint32_t sink;
            if (!sigsetjmp(out, 1)) sink = (what & 1 ? m : r)[i * (PAGE / 4) + rnd(PAGE / 4)];
            (void)sink;
            if (what < 4) madvise(m + i * (PAGE / 4), PAGE, MADV_DONTNEED);
            else if (what < 7) pread(fd, buf, PAGE, (off_t)i * PAGE);
            continue;
        }
        if (what < 29) { // a new length for the file
            for (int k = 0; k < PAGES; k++) lock(k);
            long keep = rnd(PAGES + 1);
            MUST(ftruncate(fd, keep * PAGE));
            for (int k = keep; k < PAGES; k++) S->gen[k] = 0;
            if (rnd(4)) {
                keep = PAGES;
                MUST(ftruncate(fd, keep * PAGE));
            }
            S->size = keep;
            for (int k = 0; k < PAGES; k++) unlock(k);
            continue;
        }
        if (what < 31) {
            if (what & 1) MUST(fsync(fd));
            else msync(m, PAGES * PAGE, MS_SYNC);
            continue;
        }
        if (what < 33) { // new mappings
            munmap(m, PAGES * PAGE);
            m = mmap(0, PAGES * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (m == MAP_FAILED) fail("mmap: %s", strerror(errno));
            continue;
        }
        lock(i);
        uint32_t *mp = m + i * (PAGE / 4), *rp = r + i * (PAGE / 4);
        int inside = i < S->size;
        if (what < 60) {
            uint32_t g = (++next << 3) | me;
            if (!g) g = 1;
            for (int k = 0; k < PAGE / 4; k++) buf[k] = g;
            if (inside && what < 45) {
                if (sigsetjmp(out, 1)) fail("SIGBUS while storing to page %d of %ld", i, S->size);
                else memcpy(mp, buf, PAGE);
            } else if (what < 52) {
                if (MUST(pwrite(fd, buf, PAGE, (off_t)i * PAGE)) != PAGE) fail("short write");
            } else { // in two pieces, and from the mapping of another page if there is one
                if (MUST(pwrite(fd, buf, 1000, (off_t)i * PAGE)) != 1000) fail("short write");
                if (MUST(pwrite(fd, buf, PAGE - 1000, (off_t)i * PAGE + 1000)) != PAGE - 1000) fail("short write");
            }
            S->gen[i] = g;
            // Only the holder of all locks may change the size, so writes beyond the end fix it up.
            if (!inside) {
                MUST(0);
                unlock(i);
                for (int k = 0; k < PAGES; k++) lock(k);
                struct stat st;
                MUST(fstat(fd, &st));
                S->size = st.st_size / PAGE;
                for (int k = 0; k < PAGES; k++) unlock(k);
                continue;
            }
        } else if (!inside) {
            ssize_t n = pread(ro, buf, PAGE, (off_t)i * PAGE);
            // Somebody may have written behind this page and not yet told.
            if (n != 0 && n != PAGE) fail("read %zd bytes behind the end", n);
        } else if (what < 70) {
            if (sigsetjmp(out, 1)) fail("SIGBUS while loading from page %d of %ld", i, S->size);
            else check_page(what & 1 ? mp : rp, i, "load");
        } else if (what < 84) {
            if (MUST(pread(ro, buf, PAGE, (off_t)i * PAGE)) != PAGE) fail("short read of page %d of %ld", i, S->size);
            else check_page(buf, i, "read");
        } else if (what < 93) {
            uint32_t *p = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, ro, (off_t)i * PAGE);
            if (p == MAP_FAILED) fail("mmap: %s", strerror(errno));
            else {
                if (sigsetjmp(out, 1)) fail("SIGBUS in a private mapping");
                else {
                    if (what & 1) p[5] = p[5]; // makes it a copy
                    check_page(p, i, "private load");
                }
                munmap(p, PAGE);
            }
        } else {
            off_t o = (off_t)i * PAGE;
            if (MUST(sendfile(pipes[1], ro, &o, PAGE)) != PAGE) fail("short sendfile");
            else {
                for (int got = 0; got < PAGE;) got += MUST(read(pipes[0], (char *)buf + got, PAGE - got));
                check_page(buf, i, "sendfile");
            }
        }
        unlock(i);
    }
}

static void test_map(void) {
    int fd = MUST(open(path, O_RDWR | O_CREAT | O_TRUNC, 0644));
    MUST(ftruncate(fd, PAGES * PAGE));
    S->size = PAGES;
    crowd(5, map_body);
    static uint32_t buf[PAGE / 4];
    for (int i = 0; i < S->size && !S->failed; i++) {
        MUST(pread(fd, buf, PAGE, (off_t)i * PAGE));
        check_page(buf, i, "last read");
    }
    close(fd);
    unlink(path);
    summary("ops=%ld", total());
}

// --- cut: whoever faults in a page while the file is cut must not keep the page that went ---------

static void cut_body(int me) {
    signal(SIGBUS, on_bus);
    int fd = MUST(open(path, O_RDWR));
    volatile uint32_t *m = mmap(0, PAGES * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) fail("mmap: %s", strerror(errno));
    uint32_t wait = 0;
    while (!over()) {
        atomic_fetch_add(&S->ops[me], 1);
        if (!me) { // a: rounds begun, b: rounds whose number is in every page
            uint32_t now = atomic_fetch_add(&S->a, 1) + 1;
            MUST(ftruncate(fd, 0));
            MUST(ftruncate(fd, PAGES * PAGE));
            for (int i = 0; i < PAGES; i++) {
                if (i & 1) m[i * (PAGE / 4)] = now;
                else if (MUST(pwrite(fd, &now, 4, (off_t)i * PAGE)) != 4) fail("short write");
            }
            atomic_store(&S->b, now);
            for (uint32_t k = rnd(3000); k; k--) __asm__ volatile("pause");
            continue;
        }
        int i = rnd(PAGES);
        volatile uint32_t *at = m + i * (PAGE / 4);
        long done = atomic_load(&S->b);
        volatile uint32_t v = 0;
        // Those with an even number fault for writing.
        if (sigsetjmp(out, 1)) continue;
        if (me & 1) v = *at;
        else at[me] = 1, v = *at;
        if (atomic_load(&S->a) == done) {
            atomic_fetch_add(&S->c, 1);
            if (v != done) fail("page %d shows round %u after round %ld", i, v, done);
        }
        for (wait = rnd(200); wait; wait--) __asm__ volatile("pause");
    }
}

static void test_cut(void) {
    int fd = MUST(open(path, O_RDWR | O_CREAT | O_TRUNC, 0644));
    crowd(4, cut_body);
    close(fd);
    unlink(path);
    summary("rounds=%ld checks=%ld", atomic_load(&S->b), atomic_load(&S->c));
}

// --- count: atomic adds through mappings survive commits that look at the same pages -----------

static void count_body(int me) {
    int fd = MUST(open(path, O_RDWR));
    _Atomic uint64_t *m = mmap(0, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == (void *)MAP_FAILED) fail("mmap: %s", strerror(errno));
    if (me == 4) {
        while (!over()) {
            MUST(fsync(fd));
            atomic_fetch_add(&S->c, 1);
        }
        return;
    }
    if (me == 5) { // reading may never go back
        uint64_t last = 0, now;
        while (!over()) {
            MUST(pread(fd, &now, 8, 0));
            if (now < last) fail("read went back from %lu to %lu", last, now);
            last = now;
        }
        return;
    }
    while (!over()) {
        for (int i = 0; i < 1000; i++) {
            atomic_fetch_add(&m[0], 1);
            atomic_fetch_add(&m[512 + me], 1);
        }
        atomic_fetch_add(&S->ops[me], 1000);
    }
}

static void test_count(void) {
    int fd = MUST(open(path, O_RDWR | O_CREAT | O_TRUNC, 0644));
    MUST(ftruncate(fd, 2 * PAGE));
    crowd(6, count_body);
    uint64_t all, each[4], sum = 0;
    MUST(pread(fd, &all, 8, 0));
    MUST(pread(fd, each, 32, PAGE));
    for (int i = 0; i < 4; i++) sum += each[i];
    if (all != (uint64_t)total() || sum != all) fail("%lu and %lu instead of %ld", all, sum, total());
    close(fd);
    unlink(path);
    summary("adds=%ld fsyncs=%ld", total(), atomic_load(&S->c));
}

// --- append: records written with O_APPEND neither mix nor vanish -------------------------------

typedef struct {
    int who, n;
    char fill[120];
} Record;

static void append_body(int me) {
    int fd = MUST(open(path, O_WRONLY | O_APPEND));
    Record r = {.who = me};
    memset(r.fill, 'a' + me, sizeof r.fill);
    while (!over() && r.n < 20000) {
        if (MUST(write(fd, &r, sizeof r)) != sizeof r) fail("short write");
        r.n++;
        atomic_fetch_add(&S->ops[me], 1);
    }
}

static void test_append(void) {
    int fd = MUST(open(path, O_RDWR | O_CREAT | O_TRUNC, 0644));
    crowd(4, append_body);
    struct stat st;
    MUST(fstat(fd, &st));
    if (st.st_size != total() * (long)sizeof(Record)) fail("size %ld for %ld records", (long)st.st_size, total());
    int next[4] = {0};
    Record r;
    for (long i = 0; i < total() && !S->failed; i++) {
        MUST(pread(fd, &r, sizeof r, i * sizeof r));
        if (r.who < 0 || r.who > 3 || r.n != next[r.who]++) fail("record %ld is %d of %d", i, r.n, r.who);
        for (unsigned k = 0; k < sizeof r.fill && !S->failed; k++)
            if (r.fill[k] != 'a' + r.who) fail("record %ld is mixed", i);
    }
    close(fd);
    unlink(path);
    summary("records=%ld", total());
}

// --- lock: record locks exclude each other; no deadlock is seen where there cannot be one -------

#define CELLS 64
static int setlk(int fd, int cmd, int type, int from, int len) {
    struct flock l = {.l_type = type, .l_whence = SEEK_SET, .l_start = from, .l_len = len};
    int r;
    do r = fcntl(fd, cmd, &l);
    while (r < 0 && errno == EINTR);
    return r;
}

// Cells count readers, or hold -1 - writer.
static void enter(int me, int write, int from, int len) {
    for (int i = from; i < from + len; i++) {
        int old = atomic_load(&S->cells[i]);
        if (write) {
            old = 0;
            if (!atomic_compare_exchange_strong(&S->cells[i], &old, -1 - me)) fail("%d writes byte %d held by %d", me, i, old);
        } else if (atomic_fetch_add(&S->cells[i], 1) < 0) {
            fail("%d reads byte %d held by writer %d", me, i, -1 - old);
        }
    }
}
static void leave(int write, int from, int len) {
    for (int i = from; i < from + len; i++) {
        if (write) atomic_store(&S->cells[i], 0);
        else atomic_fetch_sub(&S->cells[i], 1);
    }
}

static void lock_body(int me) {
    int fd = MUST(open(path, O_RDWR));
    while (!over()) {
        int ordered = rnd(2), n = 1 + rnd(3), held = 0;
        struct { int w, from, len; } h[3];
        // In ascending order without overlap there is never a circle.
        for (int k = 0, at = 0; k < n; k++) {
            int from, len;
            if (ordered) {
                from = at + rnd(CELLS / 3 - 4), len = 1 + rnd(4), at = (k + 1) * (CELLS / 3);
            } else {
                from = k * (CELLS / 3) + rnd(CELLS / 3 - 8), len = 1 + rnd(8);
                if (rnd(2)) from = (n - 1 - k) * (CELLS / 3) + rnd(CELLS / 3 - 8);
            }
            int clash = 0;
            for (int j = 0; j < held; j++) clash |= from < h[j].from + h[j].len && h[j].from < from + len;
            if (clash) continue;
            int w = rnd(2), wait = rnd(4) != 0;
            int r = setlk(fd, wait ? F_SETLKW : F_SETLK, w ? F_WRLCK : F_RDLCK, from, len);
            if (r < 0) {
                if (!wait && (errno == EAGAIN || errno == EACCES)) atomic_fetch_add(&S->a, 1);
                else if (wait && errno == EDEADLK && S->d == 0) atomic_fetch_add(&S->b, 1);
                else fail("F_SETLK%s: %s", wait ? "W" : "", strerror(errno));
                break;
            }
            enter(me, w, from, len);
            h[held].w = w, h[held].from = from, h[held++].len = len;
        }
        if (rnd(3) == 0) sched_yield();
        while (held-- > 0) {
            leave(h[held].w, h[held].from, h[held].len);
            if (setlk(fd, F_SETLK, F_UNLCK, h[held].from, h[held].len) < 0) fail("unlock: %s", strerror(errno));
        }
        atomic_fetch_add(&S->ops[me], 1);
    }
}

// Only ordered waiting: any EDEADLK is a false alarm.
static void ordered_body(int me) {
    int fd = MUST(open(path, O_RDWR));
    while (!over()) {
        int from[3], w[3];
        for (int k = 0; k < 3; k++) {
            from[k] = k * 8 + rnd(4), w[k] = rnd(3) != 0;
            if (setlk(fd, F_SETLKW, w[k] ? F_WRLCK : F_RDLCK, from[k], 4) < 0) {
                fail("ordered F_SETLKW: %s", strerror(errno));
                return;
            }
            enter(me, w[k], from[k], 4);
        }
        for (int k = 0; k < 3; k++) {
            leave(w[k], from[k], 4);
            setlk(fd, F_SETLK, F_UNLCK, from[k], 4);
        }
        atomic_fetch_add(&S->ops[me], 1);
    }
}

static void test_lock(void) {
    int fd = MUST(open(path, O_RDWR | O_CREAT | O_TRUNC, 0644));
    int whole = seconds;
    seconds = (whole + 1) / 2;
    crowd(6, lock_body);
    long mixed = total();
    if (!S->failed) {
        atomic_store(&S->stop, 0);
        crowd(6, ordered_body);
    }
    seconds = whole;
    if (!S->failed && setlk(fd, F_SETLK, F_WRLCK, 0, 0) < 0) fail("locks are left when everybody has gone");
    close(fd);
    unlink(path);
    summary("mixed=%ld refused=%ld deadlocks=%ld ordered=%ld", mixed, atomic_load(&S->a), atomic_load(&S->b), total() - mixed);
}

// --- kill: the locks of a killed process are gone as soon as wait() knows of its death ----------

// Reads /proc/PID/fd all the time, which takes references to the table of a dying process.
static void nosy_body(void) {
    char name[64];
    while (!over()) {
        snprintf(name, sizeof name, "/proc/%ld/fd", atomic_load(&S->a));
        DIR *d = opendir(name);
        if (!d) continue;
        for (struct dirent *e; (e = readdir(d));) {
            char to[256];
            readlinkat(dirfd(d), e->d_name, to, sizeof to);
        }
        closedir(d);
    }
}

static void test_kill(void) {
    int fd = MUST(open(path, O_RDWR | O_CREAT | O_TRUNC, 0644));
    pid_t nosy[2];
    for (int i = 0; i < 2; i++)
        if (!(nosy[i] = MUST(fork()))) {
            nosy_body();
            _exit(0);
        }
    time_t end = time(0) + seconds;
    long n = 0;
    while (time(0) < end && !S->failed) {
        atomic_store(&S->b, 0);
        pid_t p = MUST(fork());
        if (!p) {
            int own = open(path, O_RDWR);
            if (setlk(own, F_SETLK, F_WRLCK, 0, 128) < 0) fail("first lock: %s", strerror(errno));
            atomic_store(&S->b, 1);
            for (;;) pause();
        }
        atomic_store(&S->a, p);
        while (!atomic_load(&S->b) && !S->failed) sched_yield();
        if (setlk(fd, F_SETLK, F_RDLCK, 100, 10) == 0) fail("two processes hold the same bytes");
        if (setlk(fd, F_SETLK, F_WRLCK, 128, 128) < 0) fail("bytes 128 to 255 are refused: %s", strerror(errno));
        struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 1};
        MUST(fcntl(fd, F_GETLK, &l));
        if (l.l_type != F_WRLCK || l.l_pid != p) fail("F_GETLK names %d, not %d", l.l_pid, p);
        kill(p, SIGKILL);
        MUST(waitpid(p, 0, 0));
        if (setlk(fd, F_SETLK, F_WRLCK, 0, 256) < 0) fail("round %ld: still locked after wait()", n);
        setlk(fd, F_SETLK, F_UNLCK, 0, 0);
        n++;
    }
    atomic_store(&S->stop, 1);
    for (int i = 0; i < 2; i++) waitpid(nosy[i], 0, 0);
    close(fd);
    unlink(path);
    summary("rounds=%ld", n);
}

// --- name: a name that always exists is always found, and O_EXCL lets one in --------------------

static void write_target(int me, int n) {
    char tmp[32], text[64];
    snprintf(tmp, sizeof tmp, "ns/t%d", me);
    int len = snprintf(text, sizeof text, "%d %d %d\n", me, n, me * 1000003 + n);
    int fd = MUST(open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644));
    MUST(write(fd, text, len));
    MUST(close(fd));
    MUST(rename(tmp, "ns/target"));
}

static void name_body(int me) {
    char name[64], other[64], text[64];
    struct stat st;
    for (int n = 0; !over(); n++) {
        atomic_fetch_add(&S->ops[me], 1);
        switch (rnd(8)) {
        case 0:
            write_target(me, n);
            break;
        case 1:
        case 2: {
            int fd = open("ns/deep/../deep/a/../../target", O_RDONLY), a, b, c;
            if (fd < 0) {
                fail("target: %s", strerror(errno));
                break;
            }
            int len = MUST(read(fd, text, sizeof text - 1));
            text[len] = 0;
            if (sscanf(text, "%d %d %d", &a, &b, &c) != 3 || c != a * 1000003 + b) fail("target holds '%s'", text);
            close(fd);
            break;
        }
        case 3: { // only one may be inside
            int fd = open("ns/lock", O_CREAT | O_EXCL | O_WRONLY, 0600);
            if (fd < 0) {
                if (errno != EEXIST) fail("O_EXCL: %s", strerror(errno));
                break;
            }
            long v = S->plain;
            sched_yield();
            S->plain = v + 1;
            atomic_fetch_add(&S->c, 1);
            close(fd);
            MUST(unlink("ns/lock"));
            break;
        }
        case 4: // names of its own come and go
            snprintf(name, sizeof name, "ns/d%d", me);
            snprintf(other, sizeof other, "ns/d%d/x", me);
            MUST(mkdir(name, 0755));
            MUST(close(MUST(open(other, O_CREAT | O_WRONLY, 0644))));
            if (rmdir(name) == 0 || errno != ENOTEMPTY) fail("rmdir of a full directory");
            MUST(unlink(other));
            MUST(rmdir(name));
            break;
        case 5: { // what is there all the time is listed exactly once
            DIR *d = opendir("ns");
            if (!d) {
                fail("opendir: %s", strerror(errno));
                break;
            }
            int seen[10] = {0};
            for (struct dirent *e; (e = readdir(d));)
                if (!strncmp(e->d_name, "keep", 4)) seen[atoi(e->d_name + 4)]++;
            closedir(d);
            for (int i = 0; i < 10; i++)
                if (seen[i] != 1) fail("keep%d is listed %d times", i, seen[i]);
            break;
        }
        case 6: // a directory on the way changes its name
            if (me == 0) {
                MUST(rename("ns/way", "ns/gone"));
                MUST(rename("ns/gone", "ns/way"));
            } else if (stat("ns/way/f", &st) == 0) {
                if (st.st_size != 77) fail("ns/way/f has %ld bytes", (long)st.st_size);
            } else if (errno != ENOENT) {
                fail("ns/way/f: %s", strerror(errno));
            }
            break;
        case 7: // hard links are counted
            snprintf(name, sizeof name, "ns/l%d", me);
            MUST(link("ns/keep0", name));
            MUST(stat(name, &st));
            if (st.st_nlink < 2 || st.st_nlink > 1 + MAXPROC) fail("%lu links", (long)st.st_nlink);
            MUST(unlink(name));
            break;
        }
    }
}

static void test_name(void) {
    char name[32];
    MUST(mkdir("ns", 0755));
    MUST(mkdir("ns/deep", 0755));
    MUST(mkdir("ns/deep/a", 0755));
    MUST(mkdir("ns/way", 0755));
    int fd = MUST(open("ns/way/f", O_CREAT | O_WRONLY, 0644));
    MUST(ftruncate(fd, 77));
    close(fd);
    for (int i = 0; i < 10; i++) {
        snprintf(name, sizeof name, "ns/keep%d", i);
        close(MUST(open(name, O_CREAT | O_WRONLY, 0644)));
    }
    write_target(9, 0);
    crowd(5, name_body);
    struct stat st;
    MUST(stat("ns/keep0", &st));
    if (!S->failed && S->plain != S->c) fail("%ld entries but %ld counted", atomic_load(&S->c), S->plain);
    if (!S->failed && st.st_nlink != 1) fail("%lu links left", (long)st.st_nlink);
    for (int i = 0; i < 10; i++) {
        snprintf(name, sizeof name, "ns/keep%d", i);
        MUST(unlink(name));
    }
    MUST(unlink("ns/target"));
    MUST(unlink("ns/way/f"));
    MUST(rmdir("ns/way"));
    MUST(rmdir("ns/deep/a"));
    MUST(rmdir("ns/deep"));
    MUST(rmdir("ns"));
    summary("ops=%ld exclusive=%ld", total(), atomic_load(&S->c));
}

// --- fd: threads share one table and never get each other's descriptors -------------------------

static atomic_int owner[1024];

static int claim(int fd, int me) {
    int zero = 0;
    if (!atomic_compare_exchange_strong(&owner[fd], &zero, me + 1)) fail("descriptor %d given to %d while %d has it", fd, me, zero - 1);
    return fd;
}
static void give(int fd) {
    atomic_store(&owner[fd], 0);
    if (close(fd)) fail("close(%d): %s", fd, strerror(errno));
}
static void mine(int fd, int me) {
    char c = 0;
    if (pread(fd, &c, 1, 0) != 1 || c != 'A' + me) fail("descriptor %d of %d leads to '%c'", fd, me, c);
}

static void *fd_thread(void *arg) {
    int me = (long)arg;
    char name[16];
    rs = seed * 31 + me * 7919 + 1;
    snprintf(name, sizeof name, "fd%d", me);
    while (!over()) {
        atomic_fetch_add(&S->ops[me], 1);
        int a = open(name, O_RDONLY);
        if (a < 0) {
            fail("open: %s", strerror(errno));
            break;
        }
        claim(a, me);
        mine(a, me);
        switch (rnd(4)) {
        case 0: {
            int b = claim(dup(a), me);
            mine(b, me);
            give(b);
            break;
        }
        case 1: {
            int to = 600 + me * 50 + rnd(50);
            if (dup2(a, to) != to) fail("dup2: %s", strerror(errno));
            mine(to, me);
            close(to);
            break;
        }
        case 2: {
            int p[2];
            char c = 0;
            if (pipe(p)) {
                fail("pipe: %s", strerror(errno));
                break;
            }
            claim(p[0], me), claim(p[1], me);
            if (write(p[1], "x", 1) != 1 || read(p[0], &c, 1) != 1 || c != 'x') fail("pipe of %d is not its own", me);
            give(p[0]), give(p[1]);
            break;
        }
        case 3:
            if (rnd(8) == 0) {
                pid_t p = fork();
                if (!p) {
                    char c = 0;
                    _exit(pread(a, &c, 1, 0) == 1 && c == 'A' + me ? 0 : 1);
                }
                int st;
                if (p < 0 || waitpid(p, &st, 0) != p || st) fail("child of %d saw another file", me);
            }
        }
        mine(a, me);
        give(a);
    }
    return 0;
}

static int open_fds(void) {
    int n = 0;
    DIR *d = opendir("/proc/self/fd");
    while (d && readdir(d)) n++;
    if (d) closedir(d);
    return n;
}

static void test_fd(void) {
    pthread_t t[4];
    char name[16];
    memset((void *)owner, 0, sizeof owner);
    for (long i = 0; i < 4; i++) {
        snprintf(name, sizeof name, "fd%ld", i);
        int fd = MUST(open(name, O_CREAT | O_WRONLY | O_TRUNC, 0644));
        char c = 'A' + i;
        MUST(write(fd, &c, 1));
        close(fd);
    }
    int before = open_fds();
    for (long i = 0; i < 4; i++)
        if (pthread_create(&t[i], 0, fd_thread, (void *)i)) fail("pthread_create");
    struct timespec tick = {0, 50000000};
    for (int i = 0; i < seconds * 20 && !over(); i++) nanosleep(&tick, 0);
    atomic_store(&S->stop, 1);
    for (int i = 0; i < 4; i++) pthread_join(t[i], 0);
    if (!S->failed && open_fds() != before) fail("%d descriptors, before %d", open_fds(), before);
    for (int i = 0; i < 4; i++) {
        snprintf(name, sizeof name, "fd%d", i);
        unlink(name);
    }
    summary("rounds=%ld", total());
}

// --- press: a file larger than the memory, so pages are thrown out and come back all the time -----

#define WINDOW 256
static long npages, memory;
static uint32_t *press_gen; // of every page, shared, under lock(page % 256)

// Every word of a page says which page it is, so that a frame in the wrong place shows without a lock.
static void press_fill(uint32_t *p, long i, uint32_t g) {
    for (int k = 0; k < PAGE / 4; k += 2) p[k] = i + 1, p[k + 1] = g;
}
static void press_look(const uint32_t *p, long i, uint32_t g, int locked, const char *how) {
    uint32_t c[PAGE / 4];
    memcpy(c, p, PAGE);
    for (int k = 0; k < PAGE / 4; k += 2) {
        if (c[k] != i + 1) fail("%s of page %ld shows %u", how, i, c[k] - 1);
        if (locked && c[k + 1] != g) fail("%s of page %ld: word %d is %u, not %u", how, i, k + 1, c[k + 1], g);
        if (over()) return;
    }
}

static void press_body(int me) {
    static uint32_t buf[16 * PAGE / 4];
    int fd = MUST(open(path, O_RDWR));
    if (me == 5) { // takes memory away and gives it back
        while (!over()) {
            size_t len = (1 + rnd(8)) * (memory / 32) & -(size_t)PAGE;
            char *m = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m == MAP_FAILED) continue;
            for (size_t i = 0; i < len && !over(); i += PAGE) m[i] = 1;
            munmap(m, len);
            atomic_fetch_add(&S->ops[me], 1);
        }
        return;
    }
    while (!over()) {
        long first = rnd(npages - WINDOW);
        uint32_t *w = mmap(0, WINDOW * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, first * PAGE);
        if (w == MAP_FAILED) fail("mmap: %s", strerror(errno));
        for (int n = 0; n < 200 && !over(); n++) {
            atomic_fetch_add(&S->ops[me], 1);
            long i = first + rnd(WINDOW);
            uint32_t *here = w + (i - first) * (PAGE / 4), what = rnd(100);
            if (what < 10) {
                press_look(here, i, 0, 0, "a mapping");
            } else if (what < 20) { // many at once
                long from = rnd(npages - 16);
                if (MUST(pread(fd, buf, 16 * PAGE, from * PAGE)) != 16 * PAGE) fail("short read");
                for (int k = 0; k < 16; k++) press_look(buf + k * (PAGE / 4), from + k, 0, 0, "read");
            } else {
                lock(i % 256);
                if (what < 45) press_look(here, i, press_gen[i], 1, "a mapping");
                else if (what < 70) {
                    if (MUST(pread(fd, buf, PAGE, i * PAGE)) != PAGE) fail("short read");
                    press_look(buf, i, press_gen[i], 1, "read");
                } else if (what < 85) press_fill(here, i, ++press_gen[i]);
                else {
                    press_fill(buf, i, ++press_gen[i]);
                    if (MUST(pwrite(fd, buf, PAGE, i * PAGE)) != PAGE) fail("short write");
                }
                unlock(i % 256);
            }
            if (rnd(400) == 0) MUST(fsync(fd));
        }
        munmap(w, WINDOW * PAGE);
    }
}

static void test_press(void) {
    static uint32_t buf[PAGE / 4];
    struct sysinfo si;
    sysinfo(&si);
    memory = si.totalram * si.mem_unit;
    if (memory > 64 << 20) memory = 64 << 20;
    npages = memory * 3 / 2 / PAGE;
    press_gen = mmap(0, npages * 4, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int fd = MUST(open(path, O_RDWR | O_CREAT | O_TRUNC, 0644));
    for (long i = 0; i < npages; i++) {
        press_fill(buf, i, 0);
        if (MUST(write(fd, buf, PAGE)) != PAGE) fail("short write");
    }
    crowd(6, press_body);
    for (long i = 0; i < npages && !S->failed; i++) {
        if (MUST(pread(fd, buf, PAGE, i * PAGE)) != PAGE) fail("short read");
        press_look(buf, i, press_gen[i], 1, "read at the end");
        atomic_store(&S->stop, S->failed);
    }
    close(fd);
    unlink(path);
    summary("ops=%ld file=%ldMB", total(), npages >> 8);
}

// ------------------------------------------------------------------------------------------------

static const struct {
    const char *name;
    void (*run)(void);
} tests[] = {{"map", test_map}, {"cut", test_cut}, {"count", test_count}, {"append", test_append}, {"lock", test_lock},
             {"kill", test_kill}, {"name", test_name}, {"fd", test_fd}, {"press", test_press}};
#define TESTS (sizeof tests / sizeof *tests)

int main(int argc, char **argv) {
    int o, bad = 0;
    while ((o = getopt(argc, argv, "t:s:d:")) != -1) {
        if (o == 't') seconds = atoi(optarg);
        else if (o == 's') seed = strtoull(optarg, 0, 0) | 1;
        else if (o != 'd' || chdir(optarg)) return 2;
    }
    for (unsigned i = 0; i < TESTS; i++) {
        int wanted = optind == argc;
        for (int k = optind; k < argc; k++) wanted |= !strcmp(argv[k], tests[i].name);
        if (!wanted) continue;
        // Each test in a process of its own, so that one that gives up does not take the rest along.
        S = mmap(0, sizeof *S, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        pid_t p = fork();
        if (!p) {
            rs = seed;
            tests[i].run();
            _exit(S->failed);
        }
        int st;
        waitpid(p, &st, 0);
        char line[512];
        int n = snprintf(line, sizeof line, "filestress %s: %s%s\n", tests[i].name, st || S->failed ? "FAIL " : "ok ", S->why);
        write(1, line, n);
        bad |= st || S->failed;
        munmap(S, sizeof *S);
    }
    char *end = bad ? "filestress: FAIL\n" : "filestress: PASS\n";
    write(1, end, strlen(end));
    return bad;
}

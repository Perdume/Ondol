// Deterministic random memory-management workload. Same seed, same output on every correct
// kernel, so running it on Linux and on Ondol and comparing the output finds semantic bugs in
// VMAs, demand paging, copy-on-write, shared mappings, truncation and user copies.
// usage: mmfuzz DIR SEED OPS [-v]     -v prints every operation (to locate the first difference)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define P 4096l
#define N 64  // arena pages
#define FP 16 // file pages at most
typedef unsigned char u8;
typedef uint64_t u64;

static u8 *const A = (u8 *)0x200000000000; // arena, with a PROT_NONE mapping on both sides
static u64 rs, hash = 0xcbf29ce484222325;
static int verbose, depth, fd[2], fpages[2], pp[2], step;
static u64 tag[N], next_tag = 1; // pages with equal tags are certainly inside one VMA everywhere
static u8 filed[N];              // pages that may show a file

static u64 rnd(u64 n) {
    rs ^= rs << 13, rs ^= rs >> 7, rs ^= rs << 17;
    return (rs >> 11) % n;
}
static void fold(u64 v) {
    for (int i = 0; i < 8; i++) hash = (hash ^ (u8)(v >> 8 * i)) * 0x100000001b3;
}
static void rec(const char *op, long a, long b, long c, long r) {
    fold(op[0] * 256 + op[1]), fold(r);
    if (verbose) printf("%*s%d %s %ld %ld %ld = %ld\n", depth * 2, "", step, op, a, b, c, r), fflush(stdout);
}
static long er(long r) { return r < 0 ? -errno : r; }

static sigjmp_buf jb;
static void onfault(int s, siginfo_t *si, void *u) {
    (void)u;
    siglongjmp(jb, s * 1000 + si->si_code);
}
static long load(long off) {
    int s = sigsetjmp(jb, 1);
    return s ? -s : *(volatile u8 *)(A + off);
}
static long store(long off, u8 v) {
    int s = sigsetjmp(jb, 1);
    if (s) return -s;
    *(volatile u8 *)(A + off) = v;
    return 0;
}
static void retag(int p, int n) {
    u64 t = next_tag++;
    for (int i = p; i < p + n && i < N; i++) tag[i] = t;
}
static void show(int p, int n, int f) {
    for (int i = p; i < p + n && i < N; i++) filed[i] = f;
}
static int shows(int p, int n) {
    for (int i = p; i < p + n && i < N; i++)
        if (filed[i]) return 1;
    return 0;
}
// Copying between a file and a mapping of it may copy a page to itself. Where the result would
// depend on the direction of the copy, make both offsets in the page equal.
static long disentangle(long at, long len, long o) {
    return shows(at / P, (at + len - 1) / P - at / P + 1) ? o - o % P + at % P : o;
}
static int uniform(int p, int n) {
    for (int i = p; i < p + n; i++)
        if (!tag[p] || tag[i] != tag[p]) return 0;
    return 1;
}
static void snapshot(void) {
    static u8 b[P];
    u64 h = 0;
    char map[N + 1];
    for (int i = 0; i < N; i++) {
        long r = er(write(pp[1], A + i * P, P));
        map[i] = r == P ? '#' : '.';
        if (r != P) { h = h * 31 + (u64)-r; continue; }
        if (read(pp[0], b, P) != P) printf("pipe short\n"), exit(1);
        for (int k = 0; k < P; k += 8) h = (h ^ *(u64 *)(b + k)) * 0x9e3779b97f4a7c15, h ^= h >> 29;
    }
    map[N] = 0;
    fold(h);
    if (verbose) printf("%*s%d snap %s %016lx\n", depth * 2, "", step, map, (long)h);
}
static void setsize(int f, int pages) {
    // File 0 never has holes: what a private mapping of a hole sees after a write is unspecified.
    static const u8 zero[P];
    int old = fpages[f];
    ftruncate(fd[f], pages * P);
    fpages[f] = pages;
    if (f == 0)
        for (int i = old; i < pages; i++) pwrite(fd[0], zero, P, i * P);
}

static void run(int ops);
static void one(void) {
    static const int prots[] = {PROT_READ | PROT_WRITE, PROT_READ | PROT_WRITE, PROT_READ | PROT_WRITE, PROT_READ, PROT_NONE};
    int p = rnd(N), n = 1 + rnd(8), prot = prots[rnd(5)], f = rnd(2);
    if (p + n > N) n = N - p;
    u8 *a = A + p * P;
    long r, off;
    switch (rnd(24)) {
    case 0: case 1:
        r = er((long)mmap(a, n * P, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
        retag(p, n), show(p, n, 0), rec("anon", p, n, prot, r == (long)a ? 0 : r);
        break;
    case 2:
        r = er((long)mmap(a, n * P, prot, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
        retag(p, n), show(p, n, 0), rec("shanon", p, n, prot, r == (long)a ? 0 : r);
        break;
    case 3: case 4:
        off = rnd(FP);
        r = er((long)mmap(a, n * P, prot, MAP_SHARED | MAP_FIXED, fd[f], off * P));
        retag(p, n), show(p, n, 1), rec("shfile", p, n, off, r == (long)a ? 0 : r);
        break;
    case 5: case 6:
        off = rnd(FP);
        r = er((long)mmap(a, n * P, prot, MAP_PRIVATE | MAP_FIXED, fd[0], off * P));
        retag(p, n), show(p, n, 1), rec("prfile", p, n, off, r == (long)a ? 0 : r);
        break;
    case 7:
        r = er(munmap(a, n * P));
        for (int i = p; i < p + n; i++) tag[i] = 0;
        rec("unmap", p, n, 0, r);
        break;
    case 8: case 9:
        r = er(mprotect(a, n * P, prot));
        for (int i = p, k; i < p + n; i = k) { // the range may now be split off: new tag per old run
            u64 t = tag[i];
            for (k = i; k < p + n && tag[k] == t; k++) tag[k] = t ? next_tag : 0;
            next_tag++;
        }
        rec("prot", p, n, prot, r);
        break;
    case 10: { // move onto a fixed place inside the arena
        int m = 1 + rnd(8), q = rnd(N);
        if (q + m > N) m = N - q;
        if (!uniform(p, n) || (q < p + n && p < q + m)) break;
        int keep = m == n && rnd(4) == 0;
        r = er((long)mremap(a, n * P, m * P, MREMAP_MAYMOVE | MREMAP_FIXED | (keep ? 4 : 0), A + q * P));
        if (r == (long)(A + q * P)) {
            r = 0;
            if (!keep)
                for (int i = p; i < p + n; i++) tag[i] = 0;
            else retag(p, n);
            retag(q, m), show(q, m, shows(p, n));
        }
        rec(keep ? "mvkeep" : "move", p * 100 + n, q, m, r);
        break;
    }
    case 11: { // resize in place, or let the kernel choose and then bring it back
        int m = 1 + rnd(12);
        if (p + m > N) m = N - p;
        if (!uniform(p, n)) break;
        r = er((long)mremap(a, n * P, m * P, 0));
        if (r == (long)a) {
            r = 0;
            for (int i = p + m; i < p + n; i++) tag[i] = 0;
            if (m > n) retag(p, m), show(p, m, shows(p, n));
        }
        rec("resize", p, n, m, r);
        if (r == -ENOMEM) {
            r = er((long)mremap(a, n * P, m * P, MREMAP_MAYMOVE));
            if (r > 0) {
                for (int i = p; i < p + n; i++) tag[i] = 0;
                long s = er((long)mremap((void *)r, m * P, m * P, MREMAP_MAYMOVE | MREMAP_FIXED, a));
                r = r == (long)a ? 1 : s == (long)a ? 0 : s;
                retag(p, m), show(p, m, shows(p, n));
            }
            rec("roam", p, n, m, r);
        }
        break;
    }
    case 12:
        rec("dontneed", p, n, 0, er(madvise(a, n * P, MADV_DONTNEED)));
        break;
    case 13: {
        static const int adv[] = {10, 11, 18, 19}; // DONTFORK DOFORK WIPEONFORK KEEPONFORK
        int k = rnd(4);
        r = er(madvise(a, n * P, adv[k]));
        for (int i = p; i < p + n; i++)
            if (tag[i]) tag[i] = next_tag++;
        rec("forkadv", p, n, adv[k], r);
        break;
    }
    case 14: { // file -> memory through the kernel
        long o = rnd(FP * P), at = p * P + rnd(P), len = 1 + rnd(3 * P);
        if (at + len > N * P) len = N * P - at;
        o = disentangle(at, len, o);
        rec("pread", f, at, o, er(pread(fd[f], A + at, len, o)));
        break;
    }
    case 15: { // memory -> file, never extending it
        long lim = fpages[f] * P;
        if (!lim) break;
        long o = rnd(lim), at = p * P + rnd(P), len = 1 + rnd(3 * P);
        if (o + len > lim) len = lim - o;
        if (at + len > N * P) len = N * P - at;
        o = disentangle(at, len, o);
        // One page on either side, so that a refusal half way cannot leave a part behind.
        if (len > P - o % P) len = P - o % P;
        if (len > P - at % P) len = P - at % P;
        if (len > lim - o) len = lim - o;
        if (len <= 0) break;
        rec("pwrite", f, at, o, er(pwrite(fd[f], A + at, len, o)));
        break;
    }
    case 16:
        setsize(f, rnd(FP + 1));
        rec("trunc", f, fpages[f], 0, 0);
        break;
    case 17:
        if (depth < 3 && rnd(3) == 0) {
            int k = 5 + rnd(60);
            u64 s = rnd(1ul << 40) + 1;
            fflush(stdout);
            pid_t c = fork();
            if (c < 0) printf("fork failed\n"), exit(1);
            if (!c) {
                depth++, rs = s;
                run(k);
                snapshot();
                printf("%*schild %d %016lx\n", depth * 2, "", step, (long)hash);
                fflush(stdout);
                _exit(hash & 63);
            }
            // Half of the time the parent races ahead logically: it only touches private state.
            int st;
            if (waitpid(c, &st, 0) != c) printf("wait failed\n"), exit(1);
            fpages[0] = lseek(fd[0], 0, SEEK_END) / P, fpages[1] = lseek(fd[1], 0, SEEK_END) / P;
            rec("fork", k, 0, 0, st);
        }
        break;
    case 18: {
        long at = p * P + rnd(P), len = 1 + rnd(P - at % P);
        r = er(write(pp[1], A + at, len));
        rec("pipew", at, len, 0, r);
        if (r > 0) {
            long to = rnd(N) * P;
            long q = er(read(pp[0], A + to, len));
            rec("piper", to, len, 0, q);
            static u8 junk[P];
            if (q < 0) q = read(pp[0], junk, P), rec("pipej", 0, 0, 0, q);
        }
        break;
    }
    case 19:
        rec("msync", p, n, 0, er(msync(a, n * P, rnd(2) ? MS_ASYNC : MS_SYNC)));
        break;
    default:
        for (int i = 0; i < 6; i++) {
            long at = rnd(N) * P;
            at += rnd(P);
            u8 v = rnd(255) + 1;
            if (rnd(2)) rec("store", at / P, at % P, v, store(at, v));
            else rec("load", at / P, at % P, 0, load(at));
        }
    }
}
static void run(int ops) {
    for (int i = 0; i < ops; i++, step++) {
        one();
        if (i % 32 == 31) snapshot();
        if (!depth && i % 256 == 255) printf("step %d %016lx\n", step, (long)hash), fflush(stdout);
    }
}

int main(int c, char **v) {
    if (c < 4) return printf("usage: mmfuzz DIR SEED OPS [-v]\n"), 2;
    u64 seed = strtoull(v[2], 0, 0);
    rs = seed * 0x9e3779b97f4a7c15 + 1;
    verbose = c > 4;
    for (int i = 0; i < 2; i++) {
        char path[300];
        snprintf(path, sizeof path, "%s/mmfuzz.%d.%d", v[1], getpid(), i);
        if ((fd[i] = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600)) < 0) return perror(path), 2;
        unlink(path);
        u8 b[P];
        for (int k = 0; k < 8; k++) memset(b, 'a' + k + 8 * i, P), pwrite(fd[i], b, P, k * P);
        fpages[i] = 8;
    }
    if (pipe(pp)) return 2;
    struct sigaction sa = {.sa_sigaction = onfault, .sa_flags = SA_SIGINFO};
    sigaction(SIGSEGV, &sa, 0), sigaction(SIGBUS, &sa, 0);
    if (mmap(A - P, (N + 2) * P, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != A - P) return perror("arena"), 2;
    munmap(A, N * P);
    run(atoi(v[3]));
    snapshot();
    printf("mmfuzz seed %lu ops %s hash %016lx\n", (long)seed, v[3], (long)hash);
    return 0;
}

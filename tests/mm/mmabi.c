// Memory-management ABI probe. A plain static musl program: run it on Linux and on Ondol
// and compare the output byte for byte. Nothing address-dependent is ever printed.
// usage: mmabi [DIR]      DIR = writable directory on the filesystem under test (default /tmp)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define P 4096ul
#define RW (PROT_READ | PROT_WRITE)
#define AP (MAP_ANONYMOUS | MAP_PRIVATE)
#define AS (MAP_ANONYMOUS | MAP_SHARED)
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#define KADDR 0xffff800000000000ul

typedef unsigned char u8;

static long sc(long n, long a, long b, long c, long d, long e, long f) {
    long r;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return r;
}
#define MMAP(a, l, p, f, d, o) sc(SYS_mmap, (long)(a), l, p, f, d, o)
#define UNMAP(a, l) sc(SYS_munmap, (long)(a), l, 0, 0, 0, 0)
#define PROT(a, l, p) sc(SYS_mprotect, (long)(a), l, p, 0, 0, 0)
#define REMAP(a, o, n, f, t) sc(SYS_mremap, (long)(a), o, n, f, (long)(t), 0)
#define ADV(a, l, v) sc(SYS_madvise, (long)(a), l, v, 0, 0, 0)
#define MSYNC(a, l, f) sc(SYS_msync, (long)(a), l, f, 0, 0, 0)

static const char *en(long r) {
    static char buf[4][32];
    static int k;
    char *b = buf[k++ & 3];
    if (r < 0 && r > -4096) {
        static const struct { int e; const char *n; } t[] = {
            {EINVAL, "EINVAL"}, {ENOMEM, "ENOMEM"}, {EACCES, "EACCES"}, {EBADF, "EBADF"}, {ENODEV, "ENODEV"},
            {EEXIST, "EEXIST"}, {EFAULT, "EFAULT"}, {EPERM, "EPERM"}, {EOVERFLOW, "EOVERFLOW"}, {EAGAIN, "EAGAIN"},
            {EOPNOTSUPP, "EOPNOTSUPP"}, {EBUSY, "EBUSY"}, {EIO, "EIO"}, {ENOSYS, "ENOSYS"}, {ENXIO, "ENXIO"}};
        for (unsigned i = 0; i < sizeof t / sizeof *t; i++)
            if (t[i].e == -r) return t[i].n;
        snprintf(b, 32, "errno%ld", -r);
        return b;
    }
    return "ok";
}
static void say(const char *name, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("%s: ", name);
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    fflush(stdout);
}
#define R(name, call) say(name, "%s", en(call))

// --- fault probing -----------------------------------------------------------------------------
static sigjmp_buf jb;
static volatile int f_sig, f_code;
static void *volatile f_addr;
static u8 altstack[65536];
static void onfault(int s, siginfo_t *si, void *u) {
    (void)u;
    f_sig = s, f_code = si->si_code, f_addr = si->si_addr;
    siglongjmp(jb, 1);
}
static const char *acc(volatile u8 *p, char how) {
    static char out[8][48];
    static int k;
    char *b = out[k++ & 7];
    if (sigsetjmp(jb, 1)) {
        snprintf(b, 48, "%s code=%d addr=%s", f_sig == SIGSEGV ? "SEGV" : f_sig == SIGBUS ? "BUS" : "sig?", f_code,
                 f_addr == (void *)p ? "same" : "other");
        return b;
    }
    if (how == 'r') snprintf(b, 48, "read %02x", *p);
    if (how == 'w') *p = 0x77, snprintf(b, 48, "wrote");
    if (how == 'x') ((void (*)(void))p)(), snprintf(b, 48, "ran");
    return b;
}
static void acc2(const char *name, u8 *p, char a, u8 *q, char b) {
    const char *x = acc(p, a), *y = acc(q, b);
    say(name, "%s, %s", x, y);
}
static u8 *anon(long pages, int prot) {
    long r = MMAP(0, pages * P, prot, AP, -1, 0);
    if (r < 0) say("anon", "FAILED %s", en(r)), exit(1);
    return (u8 *)r;
}
// Which pages of [a, a+n*P) are mapped, as a string of '#' and '.', found with mincore.
static const char *shape(u8 *a, int n) {
    static char s[4][80];
    static int k;
    char *b = s[k++ & 3];
    unsigned char v;
    for (int i = 0; i < n; i++) b[i] = sc(SYS_mincore, (long)(a + i * P), P, (long)&v, 0, 0, 0) == 0 ? '#' : '.';
    b[n] = 0;
    return b;
}
static u8 *arena(int n) { // n pages known to be free
    u8 *a = anon(n, PROT_NONE);
    UNMAP(a, n * P);
    return a;
}
static int kid(void (*f)(void *), void *arg) {
    fflush(stdout);
    pid_t p = fork();
    if (!p) {
        signal(SIGSEGV, SIG_DFL), signal(SIGBUS, SIG_DFL);
        f(arg);
        _exit(0);
    }
    int st;
    waitpid(p, &st, 0);
    return st;
}
static const char *how(int st) {
    static char b[32];
    if (WIFEXITED(st)) snprintf(b, 32, "exit %d", WEXITSTATUS(st));
    else snprintf(b, 32, "signal %d", WTERMSIG(st));
    return b;
}

static char dir[256] = "/tmp", path[300];
static int file(long size) { // fresh file, byte i of page p is 'A'+p
    snprintf(path, sizeof path, "%s/mmabi.%d", dir, getpid());
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) say("file", "cannot create %s", path), exit(1);
    u8 b[P];
    for (long o = 0; o < size; o += P) {
        memset(b, 'A' + o / P, P);
        long n = size - o < (long)P ? size - o : (long)P;
        if (write(fd, b, n) != n) say("file", "short write"), exit(1);
    }
    return fd;
}

// --- tests -------------------------------------------------------------------------------------
static void t_mmap_args(void) {
    int fd = file(P), ro = open(path, O_RDONLY), wo = open(path, O_WRONLY), d = open("/", O_RDONLY);
    int pp[2];
    pipe(pp);
    R("mmap.len0", MMAP(0, 0, RW, AP, -1, 0));
    R("mmap.len0.badfd", MMAP(0, 0, RW, MAP_PRIVATE, 99, 0));
    R("mmap.no-type", MMAP(0, P, RW, MAP_ANONYMOUS, -1, 0));
    R("mmap.both-types-is-validate", MMAP(0, P, RW, MAP_ANONYMOUS | 3, -1, 0));
    R("mmap.validate.file", MMAP(0, P, RW, 3, fd, 0));
    R("mmap.validate.unknown-flag", MMAP(0, P, RW, 3 | 0x800000, fd, 0));
    R("mmap.off-unaligned", MMAP(0, P, RW, MAP_PRIVATE, fd, 100));
    R("mmap.anon.off-unaligned", MMAP(0, P, RW, AP, -1, 100));
    R("mmap.fixed-unaligned", MMAP(0x10000123, P, RW, AP | MAP_FIXED, -1, 0));
    R("mmap.fixed.kernel", MMAP(KADDR, P, RW, AP | MAP_FIXED, -1, 0));
    R("mmap.fixed.noncanon", MMAP(0x900000000000, P, RW, AP | MAP_FIXED, -1, 0));
    R("mmap.fixed.last-page", MMAP(0x7ffffffff000, P, RW, AP | MAP_FIXED, -1, 0));
    R("mmap.hint.kernel", MMAP(KADDR, P, RW, AP, -1, 0));
    R("mmap.badfd", MMAP(0, P, RW, MAP_PRIVATE, 99, 0));
    R("mmap.dir", MMAP(0, P, PROT_READ, MAP_PRIVATE, d, 0));
    R("mmap.pipe", MMAP(0, P, PROT_READ, MAP_PRIVATE, pp[0], 0));
    R("mmap.wronly", MMAP(0, P, PROT_READ, MAP_PRIVATE, wo, 0));
    R("mmap.rdonly.private-rw", MMAP(0, P, RW, MAP_PRIVATE, ro, 0));
    R("mmap.rdonly.shared-rw", MMAP(0, P, RW, MAP_SHARED, ro, 0));
    R("mmap.rdonly.shared-r", MMAP(0, P, PROT_READ, MAP_SHARED, ro, 0));
    R("mmap.off-overflow", MMAP(0, 2 * P, PROT_READ, MAP_PRIVATE, fd, 0x7ffffffffffff000));
    R("mmap.off-negative", MMAP(0, P, PROT_READ, MAP_PRIVATE, fd, -4096l));
    R("mmap.len-huge", MMAP(0, -1l, RW, AP, -1, 0));
    R("mmap.len-128T", MMAP(0, 1l << 47, PROT_NONE, AP, -1, 0));
    long t = MMAP(0, 1l << 40, PROT_NONE, AP | MAP_NORESERVE, -1, 0);
    R("mmap.len-1T-noreserve-none", t);
    UNMAP(t, 1l << 40);
    R("mmap.len-16T-rw", MMAP(0, 1l << 44, RW, AP, -1, 0));
    long r = MMAP(0, P, 0xf0 | PROT_READ, AP, -1, 0);
    R("mmap.prot-junk", r);
    int z = open("/dev/zero", O_RDWR);
    r = MMAP(0, P, RW, MAP_PRIVATE, z, 0);
    say("mmap.devzero.private", "%s %s", en(r), r > 0 ? acc((u8 *)r, 'r') : "-");
    r = MMAP(0, P, RW, MAP_SHARED, z, 0);
    say("mmap.devzero.shared", "%s", en(r));
    int n = open("/dev/null", O_RDWR);
    R("mmap.devnull", MMAP(0, P, RW, MAP_PRIVATE, n, 0));
    int nw = open("/dev/null", O_WRONLY), op = open("/", O_PATH), zr = open("/dev/zero", O_RDONLY);
    R("mmap.devnull.wronly", MMAP(0, P, PROT_READ, MAP_PRIVATE, nw, 0)); // access mode before file type
    R("mmap.dir.shared-rw", MMAP(0, P, RW, MAP_SHARED, d, 0));
    R("mmap.pipe.off-overflow", MMAP(0, P, PROT_READ, MAP_PRIVATE, pp[0], 0x7ffffffffffff000));
    R("mmap.rdonly.shared-rw.off-overflow", MMAP(0, 2 * P, RW, MAP_SHARED, ro, 0x7ffffffffffff000));
    R("mmap.o_path", MMAP(0, P, PROT_READ, MAP_PRIVATE, op, 0));
    R("mmap.devzero.rdonly.shared-rw", MMAP(0, P, RW, MAP_SHARED, zr, 0));
    close(nw), close(op), close(zr);
    close(fd), close(ro), close(wo), close(d), close(z), close(n), close(pp[0]), close(pp[1]);
    unlink(path);
}
static void t_place(void) {
    u8 *a = arena(16);
    long r = MMAP(a + 5, P, RW, AP, -1, 0);
    say("place.hint-unaligned", "%s", r == (long)a || r == (long)(a + P) ? (r == (long)a ? "down" : "up") : "elsewhere");
    r = MMAP(a + (r == (long)a ? 0 : P), P, RW, AP, -1, 0);
    say("place.hint-taken", "%s", r >= (long)a && r < (long)(a + 2 * P) ? "same" : "elsewhere");
    r = MMAP(a, 4 * P, PROT_READ, AP | MAP_FIXED, -1, 0);
    say("place.fixed", "%s", r == (long)a ? "exact" : en(r));
    R("place.noreplace.taken", MMAP(a + 3 * P, 2 * P, RW, AP | MAP_FIXED_NOREPLACE, -1, 0));
    r = MMAP(a + 8 * P, P, RW, AP | MAP_FIXED_NOREPLACE, -1, 0);
    say("place.noreplace.free", "%s", r == (long)(a + 8 * P) ? "exact" : en(r));
    R("place.32bit", MMAP(0, P, RW, AP | MAP_32BIT, -1, 0) >> 31 ? -1 : 0);
    u8 *x = anon(3, RW), *y = anon(3, RW);
    say("place.topdown", "%s", y < x ? "below" : "above");
    UNMAP(x, 3 * P);
    u8 *z = anon(3, RW);
    say("place.refill", "%s", z == x ? "same hole" : "other");
}
static void t_fault(void) {
    u8 *a = anon(4, RW);
    say("fault.zero", "%s", acc(a + 17, 'r'));
    acc2("fault.write", a + 17, 'w', a + 17, 'r');
    PROT(a + P, P, PROT_NONE);
    say("fault.none.r", "%s", acc(a + P, 'r'));
    say("fault.none.w", "%s", acc(a + P, 'w'));
    PROT(a + 2 * P, P, PROT_READ);
    say("fault.ro.r", "%s", acc(a + 2 * P + 5, 'r'));
    say("fault.ro.w", "%s", acc(a + 2 * P + 5, 'w'));
    a[3 * P] = 0xc3;
    say("fault.nx", "%s", acc(a + 3 * P, 'x'));
    PROT(a + 3 * P, P, PROT_READ | PROT_EXEC);
    say("fault.x", "%s", acc(a + 3 * P, 'x'));
    PROT(a, P, PROT_WRITE);
    say("fault.wo.r", "%s", acc(a + 17, 'r'));
    UNMAP(a, 4 * P);
    say("fault.unmapped", "%s", acc(a, 'r'));
    say("fault.null", "%s", acc((u8 *)0, 'r'));
    say("fault.low", "%s", acc((u8 *)0x1234, 'w'));
    say("fault.kernel.r", "%s", acc((u8 *)KADDR, 'r'));
    say("fault.kernel.w", "%s", acc((u8 *)0xffffffff80200000, 'w'));
    say("fault.kernel.x", "%s", acc((u8 *)0xffffffff80200000, 'x'));
    say("fault.noncanon", "%s", acc((u8 *)0x900000000000, 'r'));
    say("fault.top-gap", "%s", acc((u8 *)0x7ffffffff000, 'r'));
    // Data must survive losing and regaining permissions.
    a = anon(1, RW), a[9] = 0x5a;
    PROT(a, P, PROT_NONE), PROT(a, P, PROT_READ);
    acc2("fault.data-kept", a + 9, 'r', a + 9, 'w');
    PROT(a, P, RW);
    acc2("fault.data-kept.rw", a + 9, 'w', a + 9, 'r');
}
static void t_munmap(void) {
    u8 *a = anon(8, RW);
    memset(a, 1, 8 * P);
    R("munmap.unaligned", UNMAP(a + 1, P));
    R("munmap.len0", UNMAP(a, 0));
    R("munmap.kernel", UNMAP(KADDR, P));
    R("munmap.wrap", UNMAP(a, -4096l));
    R("munmap.hole", UNMAP(arena(4), 4 * P));
    R("munmap.middle", UNMAP(a + 2 * P, P + 1));
    say("munmap.shape", "%s", shape(a, 8));
    R("munmap.across-holes", UNMAP(a + P, 5 * P));
    say("munmap.shape2", "%s", shape(a, 8));
    long r = MMAP(a + P, 2 * P, RW, AP | MAP_FIXED, -1, 0);
    say("munmap.fresh-zero", "%s %s", en(r), acc(a + P, 'r'));
}
static void t_mprotect(void) {
    u8 *a = anon(8, RW);
    R("mprotect.unaligned", PROT(a + 1, P, PROT_READ));
    R("mprotect.len0", PROT(a, 0, PROT_READ));
    R("mprotect.len0.unmapped", PROT(arena(2), 0, PROT_READ));
    R("mprotect.junk", PROT(a, P, 0x40));
    R("mprotect.wrap", PROT(a, -4096l, PROT_READ));
    R("mprotect.kernel", PROT(KADDR, P, PROT_READ));
    R("mprotect.growsdown-on-plain", PROT(a, P, PROT_READ | PROT_GROWSDOWN));
    R("mprotect.growsup", PROT(a, P, PROT_READ | PROT_GROWSUP));
    UNMAP(a + 4 * P, P);
    R("mprotect.hole", PROT(a + 2 * P, 5 * P, PROT_READ));
    say("mprotect.hole.before", "%s", acc(a + 3 * P, 'w'));
    say("mprotect.hole.after", "%s", acc(a + 5 * P, 'w'));
    R("mprotect.starts-in-hole", PROT(a + 4 * P, 2 * P, PROT_READ));
    say("mprotect.starts-in-hole.after", "%s", acc(a + 5 * P, 'w'));
    int fd = file(P), ro = open(path, O_RDONLY);
    long r = MMAP(0, P, PROT_READ, MAP_SHARED, ro, 0);
    R("mprotect.shared-rdonly-fd", PROT(r, P, RW));
    r = MMAP(0, P, PROT_READ, MAP_PRIVATE, ro, 0);
    R("mprotect.private-rdonly-fd", PROT(r, P, RW));
    acc2("mprotect.private-write", (u8 *)r, 'w', (u8 *)r, 'r');
    u8 c;
    pread(fd, &c, 1, 0);
    say("mprotect.private-write.file", "%c", c);
    close(fd), close(ro), unlink(path);
}
static void t_mremap(void) {
    u8 *a = anon(8, RW);
    for (int i = 0; i < 8; i++) a[i * P] = 'a' + i;
    R("mremap.unaligned", REMAP(a + 1, P, P, 1, 0));
    R("mremap.new0", REMAP(a, P, 0, 1, 0));
    R("mremap.bad-flag", REMAP(a, P, P, 8, 0));
    R("mremap.fixed-without-maymove", REMAP(a, P, P, 2, a + 4 * P));
    R("mremap.old0.private", REMAP(a, 0, P, 1, 0));
    R("mremap.old0.private.nomove", REMAP(a, 0, P, 0, 0));
    R("mremap.unmapped", REMAP(arena(2), P, 2 * P, 1, 0));
    R("mremap.unmapped.shrink", REMAP(arena(2), 2 * P, P, 1, 0));
    R("mremap.huge", REMAP(a, P, 1l << 47, 1, 0));
    long r = REMAP(a, 8 * P, 8 * P, 0, 0);
    say("mremap.same", "%s", r == (long)a ? "same" : en(r));
    r = REMAP(a, 8 * P, 5 * P, 0, 0);
    say("mremap.shrink", "%s %s", r == (long)a ? "same" : en(r), shape(a, 8));
    r = REMAP(a, 5 * P, 7 * P, 0, 0);
    say("mremap.grow-in-place", "%s %s %s", r == (long)a ? "same" : en(r), shape(a, 8), acc(a + 5 * P, 'r'));
    R("mremap.grow-middle-nomove", REMAP(a, 2 * P, 3 * P, 0, 0));
    r = REMAP(a, 2 * P, 4 * P, 1, 0);
    u8 *m = (u8 *)r;
    say("mremap.grow-middle-move", "%s %s %c%c %s", r == (long)a ? "same" : en(r), shape(a, 8), m[0], m[P], acc(m + 2 * P, 'r'));
    // Moving onto a chosen place replaces what is there.
    u8 *t = anon(4, RW);
    memset(t, 'T', 4 * P);
    r = REMAP(m, 2 * P, 2 * P, 3, t + P);
    say("mremap.fixed", "%s %c%c%c%c", r == (long)(t + P) ? "exact" : en(r), t[0], t[P], t[2 * P], t[3 * P]);
    R("mremap.fixed.overlap", REMAP(t, 2 * P, 2 * P, 3, t + P));
    R("mremap.fixed.unaligned", REMAP(t, P, P, 3, t + 2 * P + 7));
    // Range covering two mappings with different permissions.
    u8 *b = anon(4, RW);
    PROT(b + 2 * P, 2 * P, PROT_READ);
    R("mremap.two-vmas.grow", REMAP(b, 4 * P, 6 * P, 1, 0));
    r = REMAP(b, 4 * P, 1 * P, 1, 0);
    say("mremap.two-vmas.shrink", "%s %s", r == (long)b ? "same" : en(r), shape(b, 4));
    // Shared anonymous memory can be duplicated with old size 0.
    u8 *s = (u8 *)MMAP(0, 2 * P, RW, AS, -1, 0);
    s[0] = 'S';
    r = REMAP(s, 0, 2 * P, 1, 0);
    if (r > 0) s[1] = 's', say("mremap.old0.shared", "%c%c", ((u8 *)r)[0], ((u8 *)r)[1]);
    else R("mremap.old0.shared", r);
    r = REMAP(s, 2 * P, 4 * P, 1, 0);
    say("mremap.shared-anon.grow", "%s %s", en(r), r > 0 ? acc((u8 *)r + 3 * P, 'r') : "-");
    // DONTUNMAP: pages move, the old range stays mapped and reads as zero.
    u8 *d = anon(1, RW);
    d[0] = 'D';
    r = REMAP(d, P, P, 1 | 4, 0);
    R("mremap.dontunmap", r);
    if (r > 0) acc2("mremap.dontunmap.data", (u8 *)r, 'r', d, 'r');
    // File mapping: the offset must follow the pages.
    int fd = file(6 * P);
    u8 *f = (u8 *)MMAP(0, 3 * P, PROT_READ, MAP_PRIVATE, fd, P);
    r = REMAP(f + P, 2 * P, 4 * P, 1, 0);
    if (r > 0) say("mremap.file", "%c%c%c %s", ((u8 *)r)[0], ((u8 *)r)[P], ((u8 *)r)[2 * P], acc((u8 *)r + 3 * P, 'r'));
    else R("mremap.file", r);
    close(fd), unlink(path);
}
static void t_madvise(void) {
    u8 *a = anon(6, RW);
    memset(a, 'x', 6 * P);
    R("madvise.unaligned", ADV(a + 1, P, 4));
    R("madvise.len0", ADV(a, 0, 4));
    R("madvise.unknown", ADV(a, P, 999));
    R("madvise.dontneed", ADV(a + P, P, 4));
    say("madvise.dontneed.data", "%s %s %s", acc(a, 'r'), acc(a + P, 'r'), acc(a + 2 * P, 'r'));
    static const struct { const char *n; int v; } t[] = {
        {"normal", 0}, {"random", 1}, {"sequential", 2}, {"willneed", 3}, {"dontfork", 10}, {"dofork", 11},
        {"dontdump", 16}, {"dodump", 17}, {"wipeonfork", 18}, {"keeponfork", 19}, {"cold", 20}, {"pageout", 21},
        {"populate_read", 22}, {"populate_write", 23}};
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        char nm[48];
        snprintf(nm, 48, "madvise.%s", t[i].n);
        R(nm, ADV(a, P, t[i].v));
    }
    R("madvise.free", ADV(a + 2 * P, P, 8));
    a[2 * P] = 'n';
    say("madvise.free.write", "%c", a[2 * P]);
    UNMAP(a + 4 * P, P);
    R("madvise.hole", ADV(a + 3 * P, 3 * P, 4));
    say("madvise.hole.after", "%s", acc(a + 5 * P, 'r'));
    int fd = file(2 * P);
    u8 *f = (u8 *)MMAP(0, 2 * P, RW, MAP_PRIVATE, fd, 0);
    f[0] = 'z';
    R("madvise.file.free", ADV(f, P, 8));
    R("madvise.file.dontneed", ADV(f, P, 4));
    say("madvise.file.reload", "%c", f[0]);
    u8 *s = (u8 *)MMAP(0, P, RW, AS, -1, 0);
    s[0] = 'q';
    ADV(s, P, 4);
    say("madvise.shared.kept", "%c", s[0]);
    close(fd), unlink(path);
}
static void t_msync(void) {
    int fd = file(3 * P);
    u8 *f = (u8 *)MMAP(0, 3 * P, RW, MAP_SHARED, fd, 0);
    f[P + 3] = '!';
    R("msync.sync", MSYNC(f, 3 * P, MS_SYNC));
    R("msync.async", MSYNC(f, 3 * P, MS_ASYNC));
    R("msync.none", MSYNC(f, 3 * P, 0));
    R("msync.both", MSYNC(f, P, MS_SYNC | MS_ASYNC));
    R("msync.junk", MSYNC(f, P, 0x100));
    R("msync.unaligned", MSYNC(f + 1, P, MS_SYNC));
    R("msync.len0", MSYNC(f, 0, MS_SYNC));
    R("msync.invalidate", MSYNC(f, P, MS_INVALIDATE));
    UNMAP(f + P, P);
    R("msync.hole", MSYNC(f, 3 * P, MS_SYNC));
    R("msync.unmapped", MSYNC(f + P, P, MS_SYNC));
    u8 c[2];
    pread(fd, c, 2, P + 2);
    say("msync.read-back", "%c%c", c[0], c[1]);
    close(fd), unlink(path);
}
static void t_file(void) {
    int fd = file(2 * P + 100);
    u8 *s = (u8 *)MMAP(0, 5 * P, RW, MAP_SHARED, fd, 0), *p = (u8 *)MMAP(0, 5 * P, RW, MAP_PRIVATE, fd, 0);
    say("file.shared", "%c%c%c", s[0], s[P], s[2 * P]);
    acc2("file.tail-zero", s + 2 * P + 99, 'r', s + 2 * P + 100, 'r');
    say("file.beyond-eof.shared", "%s", acc(s + 3 * P, 'r'));
    acc2("file.beyond-eof.private", p + 3 * P + 7, 'r', p + 4 * P, 'w');
    pwrite(fd, "W", 1, 5);
    say("file.write-seen-by-shared", "%c", s[5]);
    s[6] = 'M';
    u8 c;
    pread(fd, &c, 1, 6);
    say("file.shared-seen-by-read", "%c", c);
    p[7] = 'P';
    pread(fd, &c, 1, 7);
    say("file.private-not-seen", "%c", c);
    s[7] = 'Q';
    say("file.cow-detached", "%c", p[7]);
    // Growing the file makes the tail readable; bytes stored past the old end must not appear.
    s[2 * P + 200] = 'J';
    ftruncate(fd, 4 * P);
    say("file.grown", "%s", acc(s + 3 * P, 'r'));
    s[3 * P] = 'G';
    pread(fd, &c, 1, 3 * P);
    say("file.grown.write", "%c", c);
    p[P] = 'k';
    ftruncate(fd, P);
    say("file.shrunk.shared", "%s", acc(s + P, 'r'));
    say("file.shrunk.private-cow", "%s", acc(p + P, 'r'));
    say("file.shrunk.kept", "%c%c", s[0], p[7]);
    ftruncate(fd, 2 * P);
    acc2("file.regrown", s + P, 'r', p + P, 'r');
    // Mapping outlives the descriptor and the name.
    close(fd), unlink(path);
    say("file.unlinked", "%c%c", s[0], s[6]);
    // Hole: shared mapping of a sparse file.
    fd = file(0);
    ftruncate(fd, 2 * P);
    s = (u8 *)MMAP(0, 2 * P, RW, MAP_SHARED, fd, 0);
    say("file.hole", "%s", acc(s + P, 'r'));
    pwrite(fd, "H", 1, P);
    say("file.hole.write-seen", "%c", s[P]);
    s[0] = 'h';
    pread(fd, &c, 1, 0);
    say("file.hole.store-seen", "%c", c);
    // Mapping at an offset.
    close(fd), unlink(path);
    fd = file(4 * P);
    s = (u8 *)MMAP(0, 2 * P, PROT_READ, MAP_PRIVATE, fd, 2 * P);
    say("file.offset", "%c%c", s[0], s[P]);
    // read(2) from a file into a mapping of the same page.
    s = (u8 *)MMAP(0, P, RW, MAP_SHARED, fd, 0);
    long n = pread(fd, s, P, P);
    say("file.read-into-own-map", "%ld %c", n, s[9]);
    n = pwrite(fd, s, P, 0);
    say("file.write-from-own-map", "%ld %c", n, s[9]);
    close(fd), unlink(path);
}
struct sh { u8 *priv, *sa, *sf, *ro; };
static void c_write(void *v) {
    struct sh *h = v;
    if (h->priv[0] != 'p' || h->sa[0] != 'a' || h->sf[0] != 'A' || h->ro[0] != 'A') _exit(9);
    h->priv[0] = 'c', h->sa[0] = 'c', h->sf[0] = 'c';
    h->sa[P] = 'l'; // never touched before the fork
    if (h->priv[0] != 'c') _exit(8);
}
static void c_dontfork(void *v) { say("fork.dontfork", "%s", shape(v, 3)), *((volatile u8 *)v + P); }
static void c_wipe(void *v) { say("fork.wipe", "%02x", *(u8 *)v); }
static void c_deep(void *v) {
    int n = (int)(long)v;
    static u8 buf[8 * P];
    memset(buf, n, sizeof buf);
    int st = n ? kid(c_deep, (void *)(long)(n - 1)) : 0;
    for (unsigned i = 0; i < sizeof buf; i++)
        if (buf[i] != n) _exit(7);
    _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 6);
}
static void t_fork(void) {
    int fd = file(P);
    struct sh h = {anon(1, RW), (u8 *)MMAP(0, 2 * P, RW, AS, -1, 0), (u8 *)MMAP(0, P, RW, MAP_SHARED, fd, 0),
                   (u8 *)MMAP(0, P, PROT_READ, MAP_PRIVATE, fd, 0)};
    h.priv[0] = 'p', h.sa[0] = 'a';
    say("fork.child", "%s", how(kid(c_write, &h)));
    say("fork.parent-sees", "%c%c%c%c", h.priv[0], h.sa[0], h.sf[0], h.sa[P]);
    u8 *d = anon(3, RW);
    memset(d, 1, 3 * P);
    ADV(d + P, P, 10);
    say("fork.dontfork.child", "%s", how(kid(c_dontfork, d)));
    ADV(d, P, 18);
    say("fork.wipe.child", "%s", how(kid(c_wipe, d)));
    say("fork.wipe.parent", "%02x", d[0]);
    say("fork.deep", "%s", how(kid(c_deep, (void *)6l)));
    close(fd), unlink(path);
}
static void t_brk(void) {
    long b0 = sc(SYS_brk, 0, 0, 0, 0, 0, 0);
    say("brk.zero-is-query", "%s", sc(SYS_brk, 1, 0, 0, 0, 0, 0) == b0 ? "unchanged" : "changed");
    long b = (b0 + P - 1) & -P;
    say("brk.grow", "%ld", sc(SYS_brk, b + 3 * P + 100, 0, 0, 0, 0, 0) - b);
    acc2("brk.tail", (u8 *)b + 3 * P + 101, 'w', (u8 *)b + 4 * P, 'w');
    ((u8 *)b)[2 * P] = 'b';
    long nb = sc(SYS_brk, b + P + 1, 0, 0, 0, 0, 0) - b;
    say("brk.shrink", "%ld %s", nb, shape((u8 *)b, 5));
    sc(SYS_brk, b + 4 * P, 0, 0, 0, 0, 0);
    say("brk.regrow-zero", "%s", acc((u8 *)b + 2 * P, 'r'));
    say("brk.nx", "%s", acc((u8 *)b + 2 * P, 'x'));
    // What musl's allocator does: cover the first page with a guard, then keep using the rest.
    MMAP(b, P, PROT_NONE, AP | MAP_FIXED, -1, 0);
    acc2("brk.guard", (u8 *)b, 'r', (u8 *)b + P, 'w');
    MMAP(b + 6 * P, P, RW, AP | MAP_FIXED, -1, 0);
    say("brk.blocked", "%ld", sc(SYS_brk, b + 8 * P, 0, 0, 0, 0, 0) - b);
    say("brk.adjacent", "%ld", sc(SYS_brk, b + 6 * P, 0, 0, 0, 0, 0) - b);
    say("brk.one-page-gap", "%ld", sc(SYS_brk, b + 5 * P, 0, 0, 0, 0, 0) - b);
    UNMAP(b + 6 * P, P);
    sc(SYS_brk, b0, 0, 0, 0, 0, 0);
    say("brk.back", "%s", sc(SYS_brk, 0, 0, 0, 0, 0, 0) == b0 ? "start" : "other");
}
static void t_efault(void) {
    int fd = file(2 * P);
    lseek(fd, 0, SEEK_SET);
    u8 *a = anon(3, RW);
    UNMAP(a + P, P);
    PROT(a + 2 * P, P, PROT_READ);
    R("efault.read.kernel", sc(SYS_read, fd, KADDR, 16, 0, 0, 0));
    R("efault.read.null", sc(SYS_read, fd, 0, 16, 0, 0, 0));
    R("efault.read.ro", sc(SYS_read, fd, (long)(a + 2 * P), 16, 0, 0, 0));
    lseek(fd, 0, SEEK_SET);
    say("efault.read.partial", "%ld", sc(SYS_read, fd, (long)(a + P - 100), 300, 0, 0, 0));
    say("efault.write.partial", "%ld", sc(SYS_pwrite64, fd, (long)(a + P - 100), 300, 0, 0, 0));
    R("efault.write.kernel", sc(SYS_write, fd, KADDR, 16, 0, 0, 0));
    R("efault.write.wrap", sc(SYS_write, fd, -8l, 16, 0, 0, 0));
    R("efault.path", sc(SYS_open, (long)(a + P), 0, 0, 0, 0, 0));
    R("efault.stat", sc(SYS_fstat, fd, (long)(a + 2 * P), 0, 0, 0, 0));
    R("efault.stat.cross", sc(SYS_fstat, fd, (long)(a + P - 8), 0, 0, 0, 0));
    struct iovec v[2] = {{a, 10}, {(void *)KADDR, 10}};
    R("efault.readv.second-kernel", sc(SYS_preadv, fd, (long)v, 2, 0, 0, 0));
    v[1].iov_base = a + P;
    say("efault.readv.second-unmapped", "%ld", sc(SYS_preadv, fd, (long)v, 2, 0, 0, 0));
    v[1].iov_len = -1ul;
    R("efault.readv.neg-len", sc(SYS_preadv, fd, (long)v, 2, 0, 0, 0));
    R("efault.readv.count", sc(SYS_preadv, fd, (long)v, 1025, 0, 0, 0));
    R("efault.readv.bad-iov", sc(SYS_preadv, fd, KADDR, 1, 0, 0, 0));
    say("efault.read.zero-len.kernel", "%ld", sc(SYS_read, fd, KADDR, 0, 0, 0, 0));
    say("efault.read.zero-len.unmapped", "%ld", sc(SYS_read, fd, (long)(a + P), 0, 0, 0, 0));
    lseek(fd, 0, SEEK_END);
    say("efault.read.eof.kernel", "%ld", sc(SYS_read, fd, KADDR, 16, 0, 0, 0));
    say("efault.read.eof.unmapped", "%ld", sc(SYS_read, fd, (long)(a + P), 16, 0, 0, 0));
    int pp[2];
    pipe(pp);
    R("efault.pipe.write", sc(SYS_write, pp[1], (long)(a + P), 16, 0, 0, 0));
    write(pp[1], "hello", 5);
    R("efault.pipe.read", sc(SYS_read, pp[0], (long)(a + P), 16, 0, 0, 0));
    u8 b[8] = {0};
    say("efault.pipe.kept", "%ld %s", (long)read(pp[0], b, 8), b);
    // Beyond end of file is SIGBUS for user code but EFAULT for the kernel.
    u8 *f = (u8 *)MMAP(0, 4 * P, RW, MAP_SHARED, fd, 0);
    R("efault.beyond-eof", sc(SYS_write, pp[1], (long)(f + 3 * P), 16, 0, 0, 0));
    // The kernel must break copy-on-write and grow the stack exactly as a user store would.
    u8 *z = anon(1, RW);
    (void)*(volatile u8 *)z;
    pread(fd, z, 4, 0);
    say("efault.cow-zero", "%c %s", z[0], acc(anon(1, RW), 'r'));
    close(fd), close(pp[0]), close(pp[1]), unlink(path);
}
static int depth(int n) {
    volatile u8 b[2 * P];
    b[0] = n;
    return n ? depth(n - 1) + b[0] : 0;
}
static void c_stack_ok(void *v) { depth((long)v); }
static void c_stack_syscall(void *v) { // let the kernel, not us, touch the stack far below
    int fd = open("/dev/zero", O_RDONLY);
    u8 *sp = __builtin_frame_address(0);
    _exit(read(fd, sp - (long)v, 16) == 16 ? 0 : 1);
}
static void c_stack_limit(void *v) {
    struct rlimit r = {(rlim_t)(long)v, RLIM_INFINITY};
    setrlimit(RLIMIT_STACK, &r);
    depth(200);
}
static void c_growsdown(void *v) {
    u8 *a = arena(600);
    long r = MMAP(a + 500 * P, 2 * P, RW, AP | MAP_FIXED | MAP_GROWSDOWN, -1, 0);
    if (r < 0) _exit(1);
    a[499 * P + 8] = 1, a[400 * P] = 1;
    MMAP(a, P, RW, AP | MAP_FIXED, -1, 0);
    say("stack.growsdown.shape", "%s", shape(a + 495 * P, 7));
    fflush(stdout);
    a[(1 + (long)v) * P] = 1; // v pages of gap left above the plain mapping
}
static void t_stack(void) {
    say("stack.4M", "%s", how(kid(c_stack_ok, (void *)512l)));
    say("stack.overflow", "%s", how(kid(c_stack_ok, (void *)1100l)));
    say("stack.by-kernel.2M", "%s", how(kid(c_stack_syscall, (void *)(2l << 20))));
    say("stack.by-kernel.9M", "%s", how(kid(c_stack_syscall, (void *)(9l << 20))));
    say("stack.rlimit-1M", "%s", how(kid(c_stack_limit, (void *)(1l << 20))));
    say("stack.rlimit-16M", "%s", how(kid(c_stack_limit, (void *)(16l << 20))));
    say("stack.growsdown.gap-300", "%s", how(kid(c_growsdown, (void *)300l)));
    say("stack.growsdown.gap-256", "%s", how(kid(c_growsdown, (void *)256l)));
    say("stack.growsdown.gap-255", "%s", how(kid(c_growsdown, (void *)255l)));
}
static void t_misc(void) {
    u8 *a = anon(4, RW);
    unsigned char v[4] = {9, 9, 9, 9};
    a[0] = a[2 * P] = 1;
    R("mincore.ok", sc(SYS_mincore, (long)a, 4 * P, (long)v, 0, 0, 0));
    say("mincore.vec", "%d%d%d%d", v[0] & 1, v[1] & 1, v[2] & 1, v[3] & 1);
    R("mincore.unaligned", sc(SYS_mincore, (long)a + 1, P, (long)v, 0, 0, 0));
    R("mincore.hole", sc(SYS_mincore, (long)arena(2), P, (long)v, 0, 0, 0));
    R("mincore.badvec", sc(SYS_mincore, (long)a, P, KADDR, 0, 0, 0));
    R("mincore.len0", sc(SYS_mincore, (long)a, 0, (long)v, 0, 0, 0));
    R("mlock.ok", sc(SYS_mlock, (long)a, 4 * P, 0, 0, 0, 0));
    sc(SYS_mincore, (long)a, 4 * P, (long)v, 0, 0, 0);
    say("mlock.populates", "%d%d%d%d", v[0] & 1, v[1] & 1, v[2] & 1, v[3] & 1);
    R("mlock.hole", sc(SYS_mlock, (long)arena(2), P, 0, 0, 0, 0));
    R("mlock.unaligned", sc(SYS_mlock, (long)a + 1, P, 0, 0, 0, 0));
    R("munlock.ok", sc(SYS_munlock, (long)a, 4 * P, 0, 0, 0, 0));
    R("munlock.hole", sc(SYS_munlock, (long)arena(2), P, 0, 0, 0, 0));
    R("mlock2.bad-flag", sc(SYS_mlock2, (long)a, P, 8, 0, 0, 0));
    R("mlockall.0", sc(SYS_mlockall, 0, 0, 0, 0, 0, 0));
    R("mlockall.bad", sc(SYS_mlockall, 8, 0, 0, 0, 0, 0));
    R("mlockall.onfault-only", sc(SYS_mlockall, 4, 0, 0, 0, 0, 0));
    R("munlockall", sc(SYS_munlockall, 0, 0, 0, 0, 0, 0));
    u8 *p = (u8 *)MMAP(0, 3 * P, RW, AP | MAP_POPULATE, -1, 0);
    sc(SYS_mincore, (long)p, 3 * P, (long)v, 0, 0, 0);
    say("populate.vec", "%d%d%d", v[0] & 1, v[1] & 1, v[2] & 1);
    // RLIMIT_AS and RLIMIT_DATA
    fflush(stdout);
    if (!fork()) {
        struct rlimit r = {64l << 20, 64l << 20};
        setrlimit(RLIMIT_AS, &r);
        R("rlimit.as", MMAP(0, 128l << 20, RW, AP, -1, 0));
        R("rlimit.as.small", MMAP(0, 1l << 20, RW, AP, -1, 0));
        _exit(0);
    }
    wait(0);
    if (!fork()) {
        struct rlimit r = {1l << 20, 1l << 20};
        setrlimit(RLIMIT_DATA, &r);
        R("rlimit.data.mmap", MMAP(0, 8l << 20, RW, AP, -1, 0));
        R("rlimit.data.readonly", MMAP(0, 8l << 20, PROT_READ, AP, -1, 0));
        long b = sc(SYS_brk, 0, 0, 0, 0, 0, 0);
        say("rlimit.data.brk", "%s", sc(SYS_brk, b + (8l << 20), 0, 0, 0, 0, 0) == b ? "refused" : "grew");
        _exit(0);
    }
    wait(0);
}
// Many small mappings: splitting, merging and running out of nothing.
static void t_many(void) {
    u8 *a = anon(2048, RW);
    for (int i = 0; i < 2048; i++) a[i * P] = i;
    for (int i = 0; i < 2048; i += 2) PROT(a + i * P, P, PROT_READ);
    int bad = 0;
    for (int i = 0; i < 2048; i++) bad += a[i * P] != (u8)i;
    for (int i = 0; i < 2048; i += 4) UNMAP(a + i * P, P);
    for (int i = 0; i < 2048; i += 4) bad += MMAP(a + i * P, P, RW, AP | MAP_FIXED_NOREPLACE, -1, 0) < 0;
    for (int i = 0; i < 2048; i++) bad += a[i * P] != (i % 4 ? (u8)i : 0);
    PROT(a, 2048 * P, RW);
    for (int i = 0; i < 2048; i++) a[i * P + 1] = 1;
    say("many.bad", "%d", bad);
    R("many.unmap", UNMAP(a, 2048 * P));
}

int main(int c, char **v) {
    if (c > 1) snprintf(dir, sizeof dir, "%s", v[1]);
    stack_t ss = {.ss_sp = altstack, .ss_size = sizeof altstack};
    sigaltstack(&ss, 0);
    struct sigaction sa = {.sa_sigaction = onfault, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    sigaction(SIGSEGV, &sa, 0), sigaction(SIGBUS, &sa, 0);
    static const struct { const char *n; void (*f)(void); } t[] = {
        {"mmap_args", t_mmap_args}, {"place", t_place}, {"fault", t_fault}, {"munmap", t_munmap},
        {"mprotect", t_mprotect}, {"mremap", t_mremap}, {"madvise", t_madvise}, {"msync", t_msync},
        {"file", t_file}, {"fork", t_fork}, {"brk", t_brk}, {"efault", t_efault}, {"stack", t_stack},
        {"misc", t_misc}, {"many", t_many}};
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        if (c > 2 && strcmp(v[2], t[i].n)) continue;
        printf("== %s\n", t[i].n);
        t[i].f();
    }
    printf("mmabi done\n");
    return 0;
}

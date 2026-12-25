// Address space: mapping, protection, faults, copy-on-write, shared files.
#include "t.h"
#include <setjmp.h>

static char *anon(size_t len, int prot) {
    char *p = mmap(0, len, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    MUST(p != MAP_FAILED);
    return p;
}

// One letter per page: what a read and a write of it would do.
static void show_pages(const char *label, char *p, int n) {
    char out[200];
    for (int i = 0; i < n; i++) {
        const char *r = touch(p + i * PG, 'r');
        char c = !strcmp(r, "ok") ? 'r' : strstr(r, "MAPERR") ? '.' : strstr(r, "ACCERR") ? 'x' : strstr(r, "SIGBUS") ? 'B' : '?';
        if (c == 'r' && !strcmp(touch(p + i * PG, 'w'), "ok")) c = 'w', p[i * PG]--;
        out[i] = c;
    }
    out[n] = 0;
    P("%s: %s\n", label, out);
}

CASE(mmap_errors) {
    int fd = open("f", O_RDWR | O_CREAT, 0644), ro = open("f", O_RDONLY), wo = open("f", O_WRONLY), dir = open(".", O_RDONLY);
    R(mmap(0, 0, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    R(syscall(SYS_mmap, 0, PG, PROT_READ, MAP_ANONYMOUS, -1, 0));
    R(syscall(SYS_mmap, 0, PG, PROT_READ, MAP_PRIVATE | MAP_SHARED | MAP_ANONYMOUS, -1, 100));
    R(syscall(SYS_mmap, 0, PG, PROT_READ, MAP_PRIVATE, fd, 100));
    R(syscall(SYS_mmap, 0, PG, PROT_READ, MAP_PRIVATE, 99, 0));
    R(syscall(SYS_mmap, 0, PG, PROT_READ, MAP_PRIVATE, dir, 0));
    R(syscall(SYS_mmap, 0, PG, PROT_READ | PROT_WRITE, MAP_SHARED, ro, 0));
    RP(syscall(SYS_mmap, 0, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, ro, 0));
    R(syscall(SYS_mmap, 0, PG, PROT_READ, MAP_PRIVATE, wo, 0));
    R(syscall(SYS_mmap, 0, PG, PROT_READ, MAP_SHARED, wo, 0));
    R(syscall(SYS_mmap, 0, 1L << 47, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    R(syscall(SYS_mmap, 0, -1L, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    R(syscall(SYS_mmap, 100, PG, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    R(syscall(SYS_mmap, 0x7ffffffff000, PG, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    R(syscall(SYS_mmap, 0xffff800000000000, PG, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    char *p = anon(PG, PROT_READ);
    R(munmap(p + 1, PG));
    R(munmap(p, 0));
    R(munmap(p, 1));
    R(munmap(p, PG));
    R(munmap((void *)0xffff800000000000, PG));
    R(mprotect(p, PG, PROT_READ));
    R(mprotect((void *)1, PG, PROT_READ));
    R(mprotect(p, 0, PROT_READ));
}

CASE(mmap_zero_and_hint) {
    char *p = anon(8 * PG, PROT_READ | PROT_WRITE);
    int zero = 1;
    for (int i = 0; i < 8 * PG; i++) if (p[i]) zero = 0;
    P("zero %d, aligned %d\n", zero, !((uintptr_t)p % PG));
    munmap(p, 8 * PG);
    char *q = mmap(p, PG, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    P("a free hint is taken %d\n", q == p);
    char *r = mmap(p, PG, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    P("a taken hint is not %d\n", r != p && r != MAP_FAILED);
    char *s = mmap(p + 2 * PG + 5, PG, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    P("an unaligned hint is rounded %d\n", s == p + 2 * PG);
    R(mmap(p, PG, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | 0x100000, -1, 0));
    P("fixed-noreplace on free space %d\n",
      mmap(p + 4 * PG, PG, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | 0x100000, -1, 0) == p + 4 * PG);
}

CASE(mmap_holes) {
    char *p = anon(10 * PG, PROT_READ | PROT_WRITE);
    for (int i = 0; i < 10; i++) p[i * PG] = i + 1;
    show_pages("all", p, 10);
    R(munmap(p + 3 * PG, 2 * PG));
    show_pages("hole", p, 10);
    R(mprotect(p + 6 * PG, 2 * PG, PROT_READ));
    R(mprotect(p + 9 * PG, PG, PROT_NONE));
    show_pages("mixed", p, 10);
    R(mprotect(p, 10 * PG, PROT_READ));
    show_pages("a hole stops mprotect", p, 10);
    P("%s\n", mmap(p + 2 * PG, 4 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == p + 2 * PG ? "fixed ok" : "fixed failed");
    show_pages("filled", p, 10);
    P("%d %d %d %d\n", p[0], p[1 * PG], p[2 * PG], p[5 * PG]);
    R(munmap(p, 10 * PG));
    show_pages("gone", p, 10);
    R(munmap(p, 10 * PG));
}

CASE(mprotect_kinds) {
    char *p = anon(PG, PROT_READ | PROT_WRITE);
    p[0] = (char)0xc3;  // ret
    TOUCH(p, x);
    R(mprotect(p, PG, PROT_READ | PROT_EXEC));
    TOUCH(p, x);
    TOUCH(p, w);
    TOUCH(p, r);
    R(mprotect(p, PG, PROT_NONE));
    TOUCH(p, r);
    TOUCH(p, W);
    TOUCH(p, x);
    R(mprotect(p, PG, PROT_READ | PROT_WRITE));
    TOUCH(p, w);
    P("first byte %d\n", (unsigned char)p[0]);
    R(mprotect(p, PG, PROT_WRITE));
    TOUCH(p, r);
    R(mprotect(p, PG, 64));
}

CASE(fault_kinds) {
    TOUCH(0, r);
    TOUCH(0, W);
    TOUCH(0, x);
    TOUCH(4095, r);
    TOUCH(0x7ffffffff000, r);
    TOUCH(0x800000000000 - 4096, r);
    static const char text[] = "constant";
    TOUCH(text, W);
    TOUCH(fault_kinds, W);
    TOUCH(fault_kinds, r);
    char local[32] = {(char)0xc3};
    TOUCH(local, x);
    static char data[32] = {(char)0xc3};
    TOUCH(data, x);
    TOUCH(data, w);
}

static volatile int kind_sig, kind_code, kind_zero;
static sigjmp_buf kind_jmp;
static void on_kind(int s, siginfo_t *si, void *u) {
    (void)u;
    kind_sig = s, kind_code = si->si_code, kind_zero = si->si_addr == 0;
    siglongjmp(kind_jmp, 1);
}

CASE(fault_codes) {
    struct sigaction sa = {.sa_sigaction = on_kind, .sa_flags = SA_SIGINFO};
    int sigs[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP};
    for (int i = 0; i < 5; i++) sigaction(sigs[i], &sa, 0);
#define KIND(what, ...)                                                                            \
    do {                                                                                           \
        if (!sigsetjmp(kind_jmp, 1)) { __VA_ARGS__; P("%s: no fault\n", what); }                           \
        else P("%s: %s code %d addr0 %d\n", what, S(kind_sig), kind_code, kind_sig == SIGSEGV ? kind_zero : -1); \
    } while (0)
    KIND("non-canonical read", (void)*(volatile char *)0x0000900000000000);
    KIND("non-canonical write", *(volatile char *)0x8000000000000000 = 1);
    KIND("kernel read", (void)*(volatile char *)0xffffffff80000000);
    KIND("kernel write", *(volatile char *)0xffff888000000000 = 1);
    KIND("cli", __asm__ volatile("cli"));
    KIND("hlt", __asm__ volatile("hlt"));
    KIND("in", { unsigned char v; __asm__ volatile("inb $0x80, %0" : "=a"(v)); });
    KIND("mov cr0", { long v; __asm__ volatile("mov %%cr0, %0" : "=r"(v)); });
    KIND("wrmsr", __asm__ volatile("wrmsr" : : "c"(0xc0000080), "a"(0), "d"(0)));
    KIND("invlpg", __asm__ volatile("invlpg (%0)" : : "r"(0)));
    KIND("ud2", __asm__ volatile("ud2"));
    KIND("divide", { int a = 1, z = 0; __asm__ volatile("cltd; idivl %1" : "+a"(a) : "r"(z) : "rdx"); });
    KIND("int3", __asm__ volatile("int3"));
    KIND("int 0x21", __asm__ volatile("int $0x21"));
    KIND("int 0xe", __asm__ volatile("int $0xe"));
    KIND("bad segment", __asm__ volatile("mov %0, %%ds" : : "r"((short)0x1234)));
}

static void fault_ignored(void) {
    signal(SIGSEGV, SIG_IGN);
    *(volatile char *)0 = 1;
    P("survived\n");
}
static void fault_blocked(void) {
    sigset_t s;
    sigfillset(&s);
    sigprocmask(SIG_BLOCK, &s, 0);
    *(volatile char *)0 = 1;
    P("survived\n");
}
static void smash_stack(void) {
    volatile char big[1 << 16];
    big[0] = 1;
    smash_stack();
    big[1] = big[0];
}
static void twice(int s) {
    (void)s;
    *(volatile char *)0 = 1;
}
static void fault_in_handler(void) {
    signal(SIGSEGV, twice);
    *(volatile char *)0 = 1;
}

CASE(fault_deaths) {
    in_child("ignored", fault_ignored);
    in_child("blocked", fault_blocked);
    in_child("endless recursion", smash_stack);
    in_child("fault inside the handler", fault_in_handler);
}

CASE(stack_grows) {
    // The stack must reach megabytes below the first page without an explicit map.
    pid_t p = fork();
    if (!p) {
        volatile char *base = __builtin_alloca(7 << 20);
        for (long i = (7 << 20) - 1; i >= 0; i -= PG) base[i] = 1;
        P("seven MiB down\n");
        base[0] = 2;
        _exit(0);
    }
    show_status("child", reap(p));
    p = fork();
    if (!p) {
        // Skipping straight to the far end is allowed too.
        volatile char *base = __builtin_alloca(4 << 20);
        base[0] = 1;
        P("one jump\n");
        _exit(0);
    }
    show_status("child", reap(p));
}

CASE(brk_moves) {
    char *b = (char *)syscall(SYS_brk, 0);
    P("page aligned or not, nonzero %d\n", b != 0);
    char *top = (char *)(((uintptr_t)b + PG - 1) & -PG);
    P("grow %d\n", (char *)syscall(SYS_brk, top + 5 * PG) == top + 5 * PG);
    show_pages("pages", top, 6);
    top[0] = 7, top[4 * PG] = 9;
    P("shrink %d\n", (char *)syscall(SYS_brk, top + 2 * PG) == top + 2 * PG);
    show_pages("pages", top, 6);
    P("grow %d\n", (char *)syscall(SYS_brk, top + 5 * PG) == top + 5 * PG);
    P("kept %d, fresh %d\n", top[0], top[4 * PG]);
    P("too low is refused %d\n", (char *)syscall(SYS_brk, 1000) == top + 5 * PG);
    P("too high is refused %d\n", (char *)syscall(SYS_brk, 1L << 47) == top + 5 * PG);
    P("odd end %d\n", (char *)syscall(SYS_brk, top + 5 * PG + 123) == top + 5 * PG + 123);
    TOUCH(top + 5 * PG + 200, w);
    // musl covers the first heap page with PROT_NONE; growth must go on working.
    char *g = mmap(top, PG, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    P("guard %d\n", g == top);
    P("grow %d\n", (char *)syscall(SYS_brk, top + 8 * PG) == top + 8 * PG);
    show_pages("pages", top, 9);
}

CASE(cow_fork) {
    char *p = anon(4 * PG, PROT_READ | PROT_WRITE);
    static int data = 1;
    int local = 1;
    strcpy(p, "before");
    p[3 * PG] = 5;
    int a[2], b[2];
    pipe(a), pipe(b);
    pid_t kid = fork();
    if (!kid) {
        char c;
        strcpy(p, "child wrote"), data = 2, local = 2;
        write(b[1], "x", 1);
        read(a[0], &c, 1);
        P("child: %s %d %d, untouched page %d\n", p, data, local, p[3 * PG]);
        _exit(0);
    }
    char c;
    read(b[0], &c, 1);
    P("parent: %s %d %d\n", p, data, local);
    strcpy(p, "parent wrote"), data = 3, local = 3, p[3 * PG] = 6;
    write(a[1], "x", 1);
    show_status("child", reap(kid));
    P("parent: %s %d %d %d\n", p, data, local, p[3 * PG]);
    // A read-only page stays read-only after the fork.
    mprotect(p, PG, PROT_READ);
    kid = fork();
    if (!kid) {
        TOUCH(p, W);
        mprotect(p, PG, PROT_READ | PROT_WRITE);
        p[0] = '#';
        P("child: %s\n", p);
        _exit(0);
    }
    reap(kid);
    P("parent: %s\n", p);
    TOUCH(p, W);
}

CASE(cow_kernel_writes) {
    // read(2) into a page shared after fork must copy it first.
    put_str("f", "FROM FILE");
    char *p = anon(PG, PROT_READ | PROT_WRITE);
    strcpy(p, "original..");
    pid_t kid = fork();
    if (!kid) {
        int fd = open("f", O_RDONLY);
        read(fd, p, 9);
        P("child: %s\n", p);
        _exit(0);
    }
    reap(kid);
    P("parent: %s\n", p);
    // And a never-touched page can be the target of a read.
    char *q = anon(2 * PG, PROT_READ | PROT_WRITE);
    int fd = open("f", O_RDONLY);
    R(read(fd, q + PG - 4, 9));
    show_bytes("across", q + PG - 4, 9);
    lseek(fd, 0, SEEK_SET);
    mprotect(q, PG, PROT_READ);
    R(read(fd, q, 9));
    R(read(fd, q + PG - 4, 9));
}

CASE(shared_anon) {
    char *p = mmap(0, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    strcpy(p, "parent");
    pid_t kid = fork();
    if (!kid) {
        P("child sees %s\n", p);
        strcpy(p, "child"), strcpy(p + PG, "second page");
        _exit(0);
    }
    reap(kid);
    P("parent sees %s, %s\n", p, p + PG);
}

CASE(file_private) {
    static char b[3 * PG];
    fill(b, sizeof b, 1);
    put_file("f", b, 2 * PG + 100);
    int fd = open("f", O_RDWR);
    char *p = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    R(close(fd));
    P("same %d, tail is zero %d\n", !memcmp(p, b, 2 * PG + 100), p[2 * PG + 100] == 0 && p[3 * PG - 1] == 0);
    p[0]++, p[PG]++;
    static char g[3 * PG];
    P("file untouched %d\n", get_file("f", g, sizeof g) == 2 * PG + 100 && !memcmp(g, b, 2 * PG + 100));
    TOUCH(p + 3 * PG, r);
    TOUCH(p + 3 * PG, W);
    TOUCH(p + 2 * PG, w);
    char *q = mmap(0, PG, PROT_READ, MAP_PRIVATE, fd = open("f", O_RDONLY), PG);
    P("offset map %d\n", !memcmp(q, b + PG, PG));
    // The mapping outlives the name.
    unlink("f");
    close(fd);
    P("after unlink %d\n", !memcmp(q, b + PG, PG));
}

CASE(file_shared) {
    static char b[2 * PG], g[4 * PG];
    fill(b, sizeof b, 2);
    put_file("f", b, sizeof b);
    int fd = open("f", O_RDWR);
    char *p = mmap(0, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    memcpy(p + 10, "through the map", 15);
    pread(fd, g, 15, 10);
    show_bytes("read sees the store", g, 15);
    pwrite(fd, "through write", 13, PG + 5);
    show_bytes("the map sees write", p + PG + 5, 13);
    char *q = mmap(0, PG, PROT_READ, MAP_SHARED, fd, PG);
    show_bytes("second map", q + 5, 13);
    char *v = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    show_bytes("private map", v + 10, 15);
    v[10] = 'X';
    P("shared page keeps %c\n", p[10]);
    pid_t kid = fork();
    if (!kid) {
        memcpy(p + 100, "child store", 11);
        _exit(0);
    }
    reap(kid);
    show_bytes("parent sees", p + 100, 11);
    R(msync(p, 2 * PG, MS_SYNC));
    R(msync(p, 2 * PG, MS_ASYNC));
    R(msync(p + 1, PG, MS_SYNC));
    R(msync(p, PG, MS_SYNC | MS_ASYNC));
    R(munmap(p, 2 * PG));
    R(msync(p, PG, MS_SYNC));
    close(fd);
    long n = get_file("f", g, sizeof g);
    show_bytes("file after unmap", g + 10, 15);
    P("size %ld\n", n);
}

CASE(file_shared_resize) {
    int fd = open("f", O_RDWR | O_CREAT, 0644);
    ftruncate(fd, PG);
    char *p = mmap(0, 3 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    show_pages("one page", p, 3);
    ftruncate(fd, 2 * PG + 10);
    show_pages("grown", p, 3);
    p[2 * PG] = 'e', p[2 * PG + 50] = 'z';
    ftruncate(fd, PG);
    show_pages("shrunk", p, 3);
    ftruncate(fd, 3 * PG);
    show_pages("grown again", p, 3);
    P("cut bytes are zero %d %d\n", p[2 * PG], p[2 * PG + 50]);
    struct stat st;
    fstat(fd, &st);
    P("size %ld\n", (long)st.st_size);
}

CASE(file_shared_tail) {
    // Stores past the end of the file in its last page never reach the file.
    put_str("f", "ten bytes.");
    int fd = open("f", O_RDWR);
    char *p = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    p[20] = 'Q', p[0] = 'T';
    msync(p, PG, MS_SYNC);
    munmap(p, PG);
    show_file("f");
}

CASE(write_from_own_map) {
    // The source of write(2) is a page of the same file.
    static char b[2 * PG];
    fill(b, sizeof b, 4);
    put_file("f", b, sizeof b);
    int fd = open("f", O_RDWR);
    char *p = mmap(0, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    R(pwrite(fd, p, PG, PG));
    P("copied %d\n", !memcmp(p + PG, b, PG));
    R(pread(fd, p, PG, PG));
    P("read back %d\n", !memcmp(p, b, PG));
}

CASE(mremap_all) {
    char *p = anon(4 * PG, PROT_READ | PROT_WRITE);
    for (int i = 0; i < 4; i++) p[i * PG] = 'a' + i;
    char *q = mremap(p, 4 * PG, 2 * PG, 0);
    P("shrink in place %d\n", q == p);
    show_pages("pages", p, 4);
    mmap(p + 2 * PG, PG, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    R(mremap(p, 2 * PG, 8 * PG, 0));
    q = mremap(p, 2 * PG, 1000 * PG, MREMAP_MAYMOVE);
    P("moved %d, kept %c%c, new is zero %d\n", q != p && q != MAP_FAILED, q[0], q[PG], q[2 * PG] == 0 && q[999 * PG] == 0);
    show_pages("old place", p, 2);
    char *room = anon(4 * PG, PROT_NONE);
    char *r = mremap(q, 2 * PG, 2 * PG, MREMAP_MAYMOVE | MREMAP_FIXED, room);
    P("fixed %d %c%c\n", r == room, r[0], r[PG]);
    show_pages("room", room, 4);
    show_pages("source", q, 3);
    R(mremap(room + 1, PG, PG, 0));
    R(mremap(room, PG, 0, 0));
    R(mremap(q, PG, 2 * PG, MREMAP_MAYMOVE));
    R(mremap(room, 2 * PG, 2 * PG, MREMAP_FIXED, q));
    // A mapping that contains a different neighbour cannot be resized as one.
    R(mremap(room, 4 * PG, 8 * PG, MREMAP_MAYMOVE));
    put_str("f", "file bytes");
    int fd = open("f", O_RDWR);
    ftruncate(fd, 3 * PG);
    pwrite(fd, "third", 5, 2 * PG);
    char *m = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    m = mremap(m, PG, 3 * PG, MREMAP_MAYMOVE);
    show_bytes("file map grew", m + 2 * PG, 5);
    m[0] = 'F';
    munmap(m, 3 * PG);
    char g[10];
    pread(fd, g, 10, 0);
    show_bytes("file", g, 10);
}

CASE(mremap_large) {
    // The growth pattern of a realloc'ed buffer.
    size_t len = 33 * PG;
    char *p = anon(len, PROT_READ | PROT_WRITE);
    fill(p, len, 3);
    uint32_t s = sum32(p, 33 * PG);
    int ok = 1;
    for (int i = 0; i < 6; i++) {
        p = mremap(p, len, len * 2, MREMAP_MAYMOVE);
        MUST(p != MAP_FAILED);
        if (sum32(p, 33 * PG) != s || p[len] || p[len * 2 - 1]) ok = 0;
        len *= 2;
    }
    P("contents survive %d\n", ok);
    p = mremap(p, len, 33 * PG, MREMAP_MAYMOVE);
    P("and shrinking %d\n", sum32(p, 33 * PG) == s);
}

CASE(madvise_dontneed) {
    char *p = anon(3 * PG, PROT_READ | PROT_WRITE);
    p[0] = 1, p[PG] = 2, p[2 * PG] = 3;
    R(madvise(p + PG, PG, MADV_DONTNEED));
    P("%d %d %d\n", p[0], p[PG], p[2 * PG]);
    R(madvise(p + 1, PG, MADV_DONTNEED));
    R(madvise(p, 0, MADV_DONTNEED));
    R(madvise(p, PG, MADV_NORMAL));
    R(madvise(p, PG, MADV_WILLNEED));
    R(madvise(p, PG, 12345));
    munmap(p + PG, PG);
    R(madvise(p, 3 * PG, MADV_DONTNEED));
    P("%d %d\n", p[0], p[2 * PG]);
    put_str("f", "disk");
    int fd = open("f", O_RDWR);
    char *q = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    q[0] = 'X';
    R(madvise(q, PG, MADV_DONTNEED));
    show_bytes("private file map is fresh", q, 4);
}

CASE(efault_edges) {
    char *p = anon(2 * PG, PROT_READ | PROT_WRITE);
    munmap(p + PG, PG);
    int fd = open("f", O_RDWR | O_CREAT, 0644);
    static char big[PG];
    fill(big, PG, 8);
    write(fd, big, PG);
    lseek(fd, 0, SEEK_SET);
    // Ten good bytes, then nothing.
    R(read(fd, p + PG - 10, 10));
    R(syscall(SYS_stat, "f", p + PG - 10));
    R(pipe((int *)(p + PG - 4)));
    strcpy(p + PG - 2, "f");
    R(access(p + PG - 2, F_OK));
    p[PG - 1] = 'f';
    R(access(p + PG - 1, F_OK));
    R(syscall(SYS_clock_gettime, CLOCK_REALTIME, p + PG - 8));
    R(syscall(SYS_getcwd, p + PG - 3, 100));
    R(syscall(SYS_wait4, -1, p + PG, 0, 0));
    char *ro = anon(PG, PROT_READ);
    R(read(fd, ro, 10));
    R(syscall(SYS_stat, "f", ro));
    char *none = anon(PG, PROT_NONE);
    R(write(fd, none, 10));
    R(read(fd, none, 10));
}

CASE(maps_file) {
    char *p = anon(3 * PG, PROT_READ | PROT_WRITE);
    mprotect(p + PG, PG, PROT_READ);
    static char b[65536];
    long n = get_file("/proc/self/maps", b, sizeof b - 1);
    b[n > 0 ? n : 0] = 0;
    int stack = 0, exe = 0, first = 0, mid = 0, sorted = 1;
    unsigned long last = 0;
    for (char *l = strtok(b, "\n"); l; l = strtok(0, "\n")) {
        unsigned long lo, hi, off, ino;
        char perm[8], dev[16], path[256] = "";
        if (sscanf(l, "%lx-%lx %7s %lx %15s %lu %255s", &lo, &hi, perm, &off, dev, &ino, path) < 6) { P("odd line %s\n", l); continue; }
        if (lo < last || hi <= lo) sorted = 0;
        last = hi;
        if (!strcmp(path, "[stack]")) stack = !strcmp(perm, "rw-p");
        if (!strcmp(path, SELF) && !strcmp(perm, "r-xp")) exe = 1;
        if (lo <= (unsigned long)p && hi == (unsigned long)p + PG && !strcmp(perm, "rw-p")) first = 1;
        if (lo == (unsigned long)p + PG && hi == lo + PG && !strcmp(perm, "r--p")) mid = 1;
    }
    P("sorted %d stack %d code %d split %d %d\n", sorted, stack, exe, first, mid);
}

CASE(low_memory) {
    // Asking for far more than the machine has fails cleanly or is only a promise.
    void *p = mmap(0, 64L << 30, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    P("huge reservation %s\n", p == MAP_FAILED && errno != ENOMEM ? E(errno) : "ok or ENOMEM");
    if (p != MAP_FAILED) {
        ((char *)p)[0] = 1, ((char *)p)[(64L << 30) - 1] = 2;
        P("ends are usable %d\n", ((char *)p)[0] + ((char *)p)[(64L << 30) - 1]);
        R(munmap(p, 64L << 30));
    } else P("ends are usable 3\nmunmap(p, 64L << 30) = 0\n");
}

CASE(many_maps) {
    // Hundreds of separate areas, then removal in another order.
    enum { N = 600 };
    static char *m[N];
    for (int i = 0; i < N; i++) {
        m[i] = anon(PG * (1 + i % 3), i % 2 ? PROT_READ | PROT_WRITE : PROT_READ);
        if (i % 2) *(int *)m[i] = i;
    }
    int ok = 1;
    for (int i = 0; i < N; i++) if (*(int *)m[i] != (i % 2 ? i : 0)) ok = 0;
    for (int k = 0; k < 7; k++)
        for (int i = k; i < N; i += 7) if (munmap(m[i], PG * (1 + i % 3))) ok = 0;
    P("ok %d\n", ok);
}

CASE(memory_is_returned) {
    // Freed memory must be usable again: far more than the 256 MiB machine in total.
    int ok = 1;
    for (int i = 0; i < 24; i++) {
        size_t len = 32 << 20;
        char *p = anon(len, PROT_READ | PROT_WRITE);
        for (size_t o = 0; o < len; o += PG) p[o] = i;
        for (size_t o = 0; o < len; o += 64 * PG) if (p[o] != (char)i) ok = 0;
        munmap(p, len);
    }
    for (int i = 0; i < 12; i++) {
        pid_t k = fork();
        if (!k) {
            size_t len = 32 << 20;
            char *p = anon(len, PROT_READ | PROT_WRITE);
            for (size_t o = 0; o < len; o += PG) p[o] = i;
            _exit(p[PG] == i ? 0 : 1);
        }
        if (reap(k)) ok = 0;
    }
    P("ok %d\n", ok);
}

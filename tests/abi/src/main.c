#include "t.h"
#include <dirent.h>
#include <setjmp.h>

static struct tcase *cases;
static struct helper *helpers;

void t_register(struct tcase *c) {
    struct tcase **p = &cases;
    while (*p && strcmp((*p)->name, c->name) < 0) p = &(*p)->next;
    c->next = *p;
    *p = c;
}

void t_register_helper(struct helper *h) {
    h->next = helpers;
    helpers = h;
}

void P(const char *fmt, ...) {
    char buf[8192];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof buf - 1) n = sizeof buf - 1;
    int saved = errno;
    for (int off = 0; off < n;) {
        ssize_t w = write(1, buf + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        off += w;
    }
    errno = saved;
}

const char *E(int err) {
    static char unknown[32];
    switch (err) {
#define X(e) case e: return #e;
        X(EPERM) X(ENOENT) X(ESRCH) X(EINTR) X(EIO) X(ENXIO) X(E2BIG) X(ENOEXEC) X(EBADF)
        X(ECHILD) X(EAGAIN) X(ENOMEM) X(EACCES) X(EFAULT) X(ENOTBLK) X(EBUSY) X(EEXIST)
        X(EXDEV) X(ENODEV) X(ENOTDIR) X(EISDIR) X(EINVAL) X(ENFILE) X(EMFILE) X(ENOTTY)
        X(ETXTBSY) X(EFBIG) X(ENOSPC) X(ESPIPE) X(EROFS) X(EMLINK) X(EPIPE) X(EDOM) X(ERANGE)
        X(EDEADLK) X(ENAMETOOLONG) X(ENOLCK) X(ENOSYS) X(ENOTEMPTY) X(ELOOP) X(EOVERFLOW)
        X(EOPNOTSUPP) X(ETIMEDOUT) X(ENODATA) X(EPROTONOSUPPORT) X(EAFNOSUPPORT) X(ENOTSOCK)
        X(ECANCELED) X(EILSEQ) X(ESTALE)
#undef X
        case 0: return "0";
    }
    snprintf(unknown, sizeof unknown, "errno%d", err);
    return unknown;
}

const char *S(int sig) {
    static char other[32];
    switch (sig) {
#define X(s) case s: return #s;
        X(SIGHUP) X(SIGINT) X(SIGQUIT) X(SIGILL) X(SIGTRAP) X(SIGABRT) X(SIGBUS) X(SIGFPE)
        X(SIGKILL) X(SIGUSR1) X(SIGSEGV) X(SIGUSR2) X(SIGPIPE) X(SIGALRM) X(SIGTERM)
        X(SIGSTKFLT) X(SIGCHLD) X(SIGCONT) X(SIGSTOP) X(SIGTSTP) X(SIGTTIN) X(SIGTTOU)
        X(SIGURG) X(SIGXCPU) X(SIGXFSZ) X(SIGVTALRM) X(SIGPROF) X(SIGWINCH) X(SIGIO)
        X(SIGPWR) X(SIGSYS)
#undef X
    }
    snprintf(other, sizeof other, "signal%d", sig);
    return other;
}

long raw(long n, long a, long b, long c, long d, long e, long f) {
    long ret;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

void show_status(const char *what, int st) {
    if (WIFEXITED(st)) P("%s: exit %d\n", what, WEXITSTATUS(st));
    else if (WIFSTOPPED(st)) P("%s: stopped by %s\n", what, S(WSTOPSIG(st)));
    else if (WIFCONTINUED(st)) P("%s: continued\n", what);
    // The core flag depends on RLIMIT_CORE and on where cores go, so it is left out.
    else if (WIFSIGNALED(st)) P("%s: killed by %s\n", what, S(WTERMSIG(st)));
    else P("%s: odd status 0x%x\n", what, st);
}

int reap(pid_t pid) {
    int st = 0;
    for (;;) {
        pid_t r = waitpid(pid, &st, 0);
        if (r == pid) return st;
        if (r < 0 && errno == EINTR) continue;
        P("waitpid failed: %s\n", E(errno));
        return -1;
    }
}

void in_child(const char *what, void (*fn)(void)) {
    pid_t p = fork();
    MUST(p >= 0);
    if (!p) {
        fn();
        _exit(0);
    }
    show_status(what, reap(p));
}

void put_file(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    MUST(fd >= 0);
    for (size_t off = 0; off < len;) {
        ssize_t w = write(fd, (const char *)data + off, len - off);
        MUST(w > 0);
        off += w;
    }
    MUST(close(fd) == 0);
}

void put_str(const char *path, const char *text) { put_file(path, text, strlen(text)); }

long get_file(const char *path, void *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t n = 0;
    while (n < cap) {
        ssize_t r = read(fd, (char *)buf + n, cap - n);
        if (r <= 0) break;
        n += r;
    }
    close(fd);
    return n;
}

void show_bytes(const char *label, const void *buf, long len) {
    const unsigned char *b = buf;
    char out[4096];
    size_t o = 0;
    for (long i = 0; i < len && o < sizeof out - 32;) {
        long run = 1;
        while (i + run < len && b[i + run] == b[i]) run++;
        char one[8];
        if (b[i] == '\n') strcpy(one, "\\n");
        else if (b[i] < 32 || b[i] > 126) snprintf(one, sizeof one, "\\x%02x", b[i]);
        else snprintf(one, sizeof one, "%c", b[i]);
        if (run > 8) o += snprintf(out + o, sizeof out - o, "{%s*%ld}", one, run);
        else for (long k = 0; k < run; k++) o += snprintf(out + o, sizeof out - o, "%s", one);
        i += run;
    }
    out[o] = 0;
    P("%s [%ld] \"%s\"\n", label, len, out);
}

void show_file(const char *path) {
    static char buf[1 << 16];
    long n = get_file(path, buf, sizeof buf);
    if (n < 0) P("%s: %s\n", path, E(errno));
    else show_bytes(path, buf, n);
}

uint32_t sum32(const void *buf, size_t len) {
    const unsigned char *b = buf;
    uint32_t h = 2166136261u;
    while (len--) h = (h ^ *b++) * 16777619u;
    return h;
}

void fill(void *buf, size_t len, uint32_t s) {
    unsigned char *b = buf;
    if (!s) s = 1;
    while (len--) {
        s ^= s << 13, s ^= s >> 17, s ^= s << 5;
        *b++ = s;
    }
}

void msleep(int ms) {
    struct timespec ts = {ms / 1000, ms % 1000 * 1000000L};
    while (nanosleep(&ts, &ts) && errno == EINTR) {}
}

int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static sigjmp_buf touch_jmp;
static volatile int touch_sig, touch_code;
static void *volatile touch_addr;
static void touch_handler(int sig, siginfo_t *si, void *uc) {
    (void)uc;
    touch_sig = sig, touch_code = si->si_code, touch_addr = si->si_addr;
    siglongjmp(touch_jmp, 1);
}

const char *touch(volatile void *p, char how) {
    static char out[80];
    struct sigaction sa = {.sa_sigaction = touch_handler, .sa_flags = SA_SIGINFO}, old[3];
    sigaction(SIGSEGV, &sa, &old[0]);
    sigaction(SIGBUS, &sa, &old[1]);
    sigaction(SIGILL, &sa, &old[2]);
    if (!sigsetjmp(touch_jmp, 1)) {
        if (how == 'r') (void)*(volatile char *)p;
        else if (how == 'w') *(volatile char *)p = *(volatile char *)p + 1;
        else if (how == 'W') *(volatile char *)p = 'W';  // write without reading first
        else ((void (*)(void))(uintptr_t)p)();
        strcpy(out, "ok");
    } else {
        const char *code = "?";
        if (touch_sig == SIGSEGV) code = touch_code == SEGV_MAPERR ? "MAPERR" : touch_code == SEGV_ACCERR ? "ACCERR" : "?";
        if (touch_sig == SIGBUS) code = touch_code == BUS_ADRERR ? "ADRERR" : "?";
        snprintf(out, sizeof out, "%s/%s%s", S(touch_sig), code, touch_addr == (void *)p ? "" : " (wrong si_addr)");
    }
    sigaction(SIGSEGV, &old[0], 0);
    sigaction(SIGBUS, &old[1], 0);
    sigaction(SIGILL, &old[2], 0);
    return out;
}

static void wipe(const char *path) {
    struct stat st;
    if (lstat(path, &st)) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        struct dirent *e;
        while (d && (e = readdir(d))) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            char sub[PATH_MAX];
            snprintf(sub, sizeof sub, "%s/%s", path, e->d_name);
            wipe(sub);
        }
        if (d) closedir(d);
        rmdir(path);
    } else {
        unlink(path);
    }
}

static int run_case(struct tcase *c) {
    char dir[256];
    mkdir("/tmp/abi", 0755);
    snprintf(dir, sizeof dir, "/tmp/abi/%s", c->name);
    wipe(dir);
    if (mkdir(dir, 0755) || chdir(dir)) {
        P("cannot make %s: %s\n", dir, E(errno));
        return 1;
    }
    umask(022);
    pid_t p = fork();
    if (p < 0) {
        P("fork: %s\n", E(errno));
        return 1;
    }
    if (!p) {
        c->fn();
        _exit(0);
    }
    int st = reap(p);
    if (st) show_status("!! case ended", st);
    if (chdir("/")) {}
    wipe(dir);
    return st != 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && argv[1][0] == '@') {
        for (struct helper *h = helpers; h; h = h->next)
            if (!strcmp(h->name, argv[1])) return h->fn(argc - 2, argv + 2);
        // A script line such as "#!/bin/abitest @args a b" arrives as one argument.
        for (struct helper *h = helpers; h; h = h->next) {
            size_t n = strlen(h->name);
            if (!strncmp(h->name, argv[1], n) && argv[1][n] == ' ') return h->fn(argc - 1, argv + 1);
        }
        P("no helper %s\n", argv[1]);
        return 98;
    }
    if (argc < 2 || !strcmp(argv[1], "--list")) {
        for (struct tcase *c = cases; c; c = c->next) P("%s\n", c->name);
        return 0;
    }
    int bad = 0;
    for (int i = 1; i < argc; i++) {
        int found = 0;
        for (struct tcase *c = cases; c; c = c->next)
            if (!strcmp(c->name, argv[i]) || !strcmp(argv[i], "--all")) {
                if (argc > 2 || !strcmp(argv[i], "--all")) P("=== %s\n", c->name);
                found = 1;
                bad |= run_case(c);
            }
        if (!found) P("no case %s\n", argv[i]), bad = 1;
    }
    return bad;
}

// Shared helpers for the vfs_* comparison programs.
// Each program prints "name: value" lines that must be identical on Linux and Ondol.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *ename(int e) {
    static char b[16];
    switch (e) {
#define E(x) case x: return #x
    E(EPERM); E(ENOENT); E(EINTR); E(EIO); E(ENXIO); E(EBADF); E(ECHILD); E(EAGAIN); E(ENOMEM); E(EACCES);
    E(EFAULT); E(EBUSY); E(EEXIST); E(EXDEV); E(ENODEV); E(ENOTDIR); E(EISDIR); E(EINVAL); E(ENFILE);
    E(EMFILE); E(ENOTTY); E(ETXTBSY); E(EFBIG); E(ENOSPC); E(ESPIPE); E(EROFS); E(EMLINK); E(EPIPE);
    E(ERANGE); E(EDEADLK); E(ENAMETOOLONG); E(ENOSYS); E(ENOTEMPTY); E(ELOOP); E(EOVERFLOW);
    E(EOPNOTSUPP); E(ESRCH); E(ENODATA); E(ENOTBLK);
#undef E
    }
    snprintf(b, sizeof b, "E%d", e);
    return b;
}
static void show(const char *n, long r) {
    if (r == -1) printf("%s: %s\n", n, ename(errno));
    else printf("%s: %ld\n", n, r);
    fflush(stdout);
}
#define R(name, expr) do { errno = 0; show(name, (long)(expr)); } while (0)
// Like R, but only tells success from failure (for calls that return a varying number).
#define OK(name, expr) do { errno = 0; long r_ = (long)(expr); show(name, r_ == -1 ? -1 : 0); } while (0)
#define S(name, ...) do { printf("%s: ", name); printf(__VA_ARGS__); putchar('\n'); fflush(stdout); } while (0)
#define C(expr) ck((long)(expr), #expr, __LINE__)
static long ck(long r, const char *s, int l) {
    if (r == -1) { printf("SETUP FAILED line %d: %s: %s\n", l, s, ename(errno)); fflush(stdout); exit(1); }
    return r;
}
// Open, report, close: the return value of open is a varying fd.
static void O(const char *n, const char *p, int fl, int mode) {
    errno = 0;
    int fd = open(p, fl, mode);
    show(n, fd < 0 ? -1 : 0);
    if (fd >= 0) close(fd);
}
static void put(const char *p, const char *s) {
    int fd = C(open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644));
    C(write(fd, s, strlen(s)));
    close(fd);
}
static const char *get(const char *p) {
    static char b[4096];
    int fd = open(p, O_RDONLY);
    if (fd < 0) return ename(errno);
    ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    if (n < 0) return ename(errno);
    b[n] = 0;
    return b;
}
static char type_of(mode_t m) {
    return S_ISREG(m) ? 'f' : S_ISDIR(m) ? 'd' : S_ISLNK(m) ? 'l' : S_ISCHR(m) ? 'c' : S_ISBLK(m) ? 'b' : S_ISFIFO(m) ? 'p' : S_ISSOCK(m) ? 's' : '?';
}
static void st(const char *n, const char *p) {
    struct stat s;
    if (lstat(p, &s)) { printf("%s: %s\n", n, ename(errno)); return; }
    printf("%s: %c %04o nlink=%ld uid=%d gid=%d", n, type_of(s.st_mode), s.st_mode & 07777, (long)s.st_nlink, s.st_uid, s.st_gid);
    if (!S_ISDIR(s.st_mode)) printf(" size=%lld", (long long)s.st_size);
    if (S_ISCHR(s.st_mode) || S_ISBLK(s.st_mode)) printf(" rdev=%d:%d", major(s.st_rdev), minor(s.st_rdev));
    putchar('\n');
}
static char workdir[64];
static void begin(const char *name) {
    const char *base = getenv("TMPDIR");
    snprintf(workdir, sizeof workdir, "%s/%s.XXXXXX", base ? base : "/tmp", name);
    if (!mkdtemp(workdir)) { printf("SETUP FAILED: mkdtemp: %s\n", ename(errno)); exit(1); }
    C(chmod(workdir, 0755));
    C(chdir(workdir));
    umask(022);
}
static int rmtree(const char *p) {
    char c[128];
    snprintf(c, sizeof c, "rm -rf '%s'", p);
    pid_t k = fork();
    if (!k) { execl("/bin/busybox", "rm", "-rf", p, (char *)0); execl("/bin/rm", "rm", "-rf", p, (char *)0); _exit(127); }
    int s; waitpid(k, &s, 0);
    return s;
}
static int finish(void) {
    C(chdir("/"));
    rmtree(workdir);
    puts("END");
    return 0;
}

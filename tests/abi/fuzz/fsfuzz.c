// fsfuzz SEED STEPS: random file calls in the current folder.
//
// Every call prints its result, and now and then the whole tree is listed with sizes,
// link counts and content sums. A correct file system prints the same as Linux on ext4.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static uint64_t state;
static uint32_t rnd(uint32_t n) {
    state ^= state << 13, state ^= state >> 7, state ^= state << 17;
    return (state >> 20) % n;
}

static const char *paths[] = {
    "a", "b", "c", "d", "d/a", "d/b", "d/e", "d/e/a", "d/e/c", "f", "f/a", "f/d", "f/d/b",
    "l", "d/l", "l/a", "a/x", "d/../b", "./c", "f/", "d/e/", "no/way", "d/e/../a", "f/./a",
};
#define PICK(a) (a)[rnd(sizeof(a) / sizeof *(a))]
static const char *path(void) { return paths[rnd(sizeof paths / sizeof *paths)]; }

static int fds[6] = {-1, -1, -1, -1, -1, -1};
static unsigned char buf[70000];

static uint32_t sum(const void *p, size_t n) {
    const unsigned char *b = p;
    uint32_t h = 2166136261u;
    while (n--) h = (h ^ *b++) * 16777619u;
    return h;
}

static const char *err(void) {
    static char other[16];
    switch (errno) {
#define X(e) case e: return #e;
        X(ENOENT) X(EEXIST) X(ENOTDIR) X(EISDIR) X(ENOTEMPTY) X(EINVAL) X(ELOOP) X(EBADF) X(EPERM) X(EACCES)
        X(ESPIPE) X(ENXIO) X(EBUSY) X(EXDEV) X(ENOSPC) X(EFBIG) X(EIO) X(ENAMETOOLONG)
#undef X
    }
    snprintf(other, sizeof other, "errno%d", errno);
    return other;
}

static void say(const char *what, long r) {
    if (r < 0) printf("%s = %s\n", what, err());
    else printf("%s = %ld\n", what, r);
}

// Lengths and offsets lean towards block edges, where mistakes live.
static long size(void) {
    static const int edge[] = {0, 1, 511, 512, 4095, 4096, 4097, 8192, 12288, 16383, 16384, 20480, 49152};
    if (rnd(3)) return PICK(edge);
    return rnd(rnd(4) ? 6000 : 60000);
}

static int cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static void tree(const char *dir, int depth) {
    char *names[64], p[PATH_MAX];
    int n = 0;
    DIR *d = opendir(dir);
    struct dirent *e;
    if (!d) { printf("  opendir %s %s\n", dir, err()); return; }
    while ((e = readdir(d)) && n < 64)
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) names[n++] = strdup(e->d_name);
    closedir(d);
    qsort(names, n, sizeof *names, cmp);
    for (int i = 0; i < n; i++) {
        struct stat st;
        snprintf(p, sizeof p, "%s/%s", dir, names[i]);
        if (lstat(p, &st)) { printf("  lstat %s %s\n", p, err()); continue; }
        printf("  %-14s %06o %lu", p, st.st_mode, (unsigned long)st.st_nlink);
        if (S_ISREG(st.st_mode)) {
            int fd = open(p, O_RDONLY);
            uint32_t h = 0;
            long total = 0, r;
            static unsigned char b[65536];
            while (fd >= 0 && (r = read(fd, b, sizeof b)) > 0) h = h * 31 + sum(b, r), total += r;
            if (fd >= 0) close(fd);
            printf(" %ld %08x%s", (long)st.st_size, h, total == st.st_size ? "" : " SHORT");
        } else if (S_ISLNK(st.st_mode)) {
            char t[64];
            long r = readlink(p, t, sizeof t);
            printf(" -> %.*s", (int)(r > 0 ? r : 0), t);
        }
        printf("\n");
        if (S_ISDIR(st.st_mode) && depth < 8) tree(p, depth + 1);
        free(names[i]);
    }
}

static void step(void);

int main(int argc, char **argv) {
    static char out[1 << 16];
    setvbuf(stdout, out, _IOFBF, sizeof out);
    state = argc > 1 ? strtoul(argv[1], 0, 10) * 0x9e3779b97f4a7c15UL + 1 : 1;
    int steps = argc > 2 ? atoi(argv[2]) : 1000;
    umask(022);
    for (int i = 1; i <= steps; i++) {
        printf("%d ", i);
        step();
        if (i % 100 == 0) printf("tree\n"), tree(".", 0);
    }
    fflush(stdout);
    return 0;
}

static void step(void) {
    char what[256];
    int s = rnd(6), fd = fds[s];
    const char *p = path(), *q = path();
    struct stat st;
    long r, n, off;
    switch (rnd(30)) {
    case 0: case 1: case 2: case 3: {
        static const int flags[] = {O_RDONLY, O_RDWR, O_RDWR | O_CREAT, O_RDWR | O_CREAT, O_RDWR | O_CREAT | O_TRUNC, O_WRONLY | O_CREAT | O_APPEND,
                                    O_RDWR | O_CREAT | O_EXCL, O_RDONLY | O_NOFOLLOW, O_RDONLY | O_DIRECTORY, O_WRONLY | O_TRUNC, O_RDWR | O_APPEND | O_CREAT};
        int f = PICK(flags);
        if (fd >= 0) close(fd);
        r = fds[s] = open(p, f, 0666);
        snprintf(what, sizeof what, "open(%s, %o) slot %d", p, f, s);
        say(what, r < 0 ? r : 0);
        break;
    }
    case 4:
        snprintf(what, sizeof what, "close slot %d", s);
        say(what, close(fd));
        fds[s] = -1;
        break;
    case 5: case 6: case 7: case 8:
        n = size();
        for (long i = 0; i < n; i++) buf[i] = i * 7 + n + s;
        snprintf(what, sizeof what, "write slot %d, %ld", s, n);
        say(what, write(fd, buf, n));
        break;
    case 9: case 10:
        n = size(), off = size();
        for (long i = 0; i < n; i++) buf[i] = i * 5 + off;
        snprintf(what, sizeof what, "pwrite slot %d, %ld at %ld", s, n, off);
        say(what, pwrite(fd, buf, n, off));
        break;
    case 11: case 12:
        n = size();
        r = read(fd, buf, n);
        snprintf(what, sizeof what, "read slot %d, %ld: %08x", s, n, r > 0 ? sum(buf, r) : 0);
        say(what, r);
        break;
    case 13:
        n = size(), off = size();
        r = pread(fd, buf, n, off);
        snprintf(what, sizeof what, "pread slot %d, %ld at %ld: %08x", s, n, off, r > 0 ? sum(buf, r) : 0);
        say(what, r);
        break;
    case 14: {
        int w = rnd(3);
        off = w ? size() - 5000 : size();
        // A directory's end is a private matter of the file system.
        if (fd >= 0 && !fstat(fd, &st) && S_ISDIR(st.st_mode)) { printf("skip\n"); break; }
        snprintf(what, sizeof what, "lseek slot %d, %ld, %d", s, off, w);
        say(what, lseek(fd, off, w));
        break;
    }
    case 15:
        n = size();
        snprintf(what, sizeof what, "ftruncate slot %d, %ld", s, n);
        say(what, ftruncate(fd, n));
        break;
    case 16:
        n = size();
        snprintf(what, sizeof what, "truncate %s, %ld", p, n);
        say(what, truncate(p, n));
        break;
    case 17: case 18: snprintf(what, sizeof what, "unlink %s", p); say(what, unlink(p)); break;
    case 19: snprintf(what, sizeof what, "rmdir %s", p); say(what, rmdir(p)); break;
    case 20: case 21: snprintf(what, sizeof what, "mkdir %s", p); say(what, mkdir(p, 0777)); break;
    case 22: case 23: case 24: snprintf(what, sizeof what, "rename %s, %s", p, q); say(what, rename(p, q)); break;
    case 25: snprintf(what, sizeof what, "link %s, %s", p, q); say(what, link(p, q)); break;
    case 26: snprintf(what, sizeof what, "symlink %s, %s", p, q); say(what, symlink(p, q)); break;
    case 27:
        r = rnd(2) ? stat(p, &st) : lstat(p, &st);
        snprintf(what, sizeof what, "stat %s: %o %lu %ld", p, r ? 0 : st.st_mode, r ? 0 : (unsigned long)st.st_nlink,
                 r || S_ISDIR(st.st_mode) ? -1 : (long)st.st_size);
        say(what, r);
        break;
    case 28: {
        // A shared mapping of what the slot holds, changed in place.
        if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) || !st.st_size) { printf("skip\n"); break; }
        n = st.st_size;
        unsigned char *m = mmap(0, n, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) { say("mmap", -1); break; }
        uint32_t h = sum(m, n);
        for (int i = 0; i < 5; i++) m[rnd(n)] ^= 0x55;
        printf("mmap slot %d, %ld: %08x\n", s, n, h);
        munmap(m, n);
        break;
    }
    case 29:
        if (rnd(2)) {
            say("fsync", fsync(fd));
        } else {
            // The child moves the shared offset and leaves.
            fflush(stdout);
            pid_t k = fork();
            if (!k) {
                r = write(fd, "from the child", 14);
                _exit(r < 0 ? 1 : 0);
            }
            int w;
            waitpid(k, &w, 0);
            snprintf(what, sizeof what, "child write slot %d", s);
            printf("%s = %d\n", what, WEXITSTATUS(w));
        }
        break;
    }
}

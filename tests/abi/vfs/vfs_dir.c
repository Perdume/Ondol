// Directory reading, link counts, FIFOs, open handles across namespace changes.
#include "vfs_t.h"
struct de { uint64_t ino; int64_t off; uint16_t len; uint8_t type; char name[]; };
static char buf[65536];
static int cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }
// Reads a whole directory with a given buffer size and reports it sorted.
static void list(const char *n, const char *p, size_t bs) {
    int fd = open(p, O_RDONLY | O_DIRECTORY); if (fd < 0) { printf("%s: %s\n", n, ename(errno)); return; }
    static char *v[2000]; int c = 0, bad = 0; long r;
    while ((r = syscall(SYS_getdents64, fd, buf, bs)) > 0)
        for (long i = 0; i < r;) { struct de *d = (void *)(buf + i); if (d->len % 8 || d->len < 20 + strlen(d->name) || !d->ino) bad++; char t[300]; snprintf(t, 300, "%s/%d", d->name, d->type); v[c++] = strdup(t); i += d->len; }
    long again = syscall(SYS_getdents64, fd, buf, bs); close(fd);
    qsort(v, c, sizeof *v, cmp); int dup = 0; uint32_t h = 2166136261u;
    for (int i = 0; i < c; i++) { if (i && !strcmp(v[i], v[i - 1])) dup++; for (char *q = v[i]; *q; q++) h = (h ^ (unsigned char)*q) * 16777619u; }
    printf("%s: n=%d bad=%d dup=%d last=%ld again=%ld hash=%08x", n, c, bad, dup, r, again, h); if (c <= 12) for (int i = 0; i < c; i++) printf(" %s", v[i]); putchar('\n'); for (int i = 0; i < c; i++) free(v[i]);
}
int main(void) {
    begin("vfs_dir"); int fd; struct stat s, t; char b[64], nm[300];
    C(mkdir("e", 0755)); list("empty", "e", 2048); C(mkdir("t", 0755)); put("t/f", ""); C(symlink("x", "t/l")); C(mkfifo("t/p", 0644)); C(mkdir("t/d", 0755)); C(mknod("t/c", S_IFCHR | 0644, makedev(1, 3))); list("types", "t", 2048);
    fd = C(open("e", O_RDONLY)); R("getdents tiny", syscall(SYS_getdents64, fd, buf, 8)); R("getdents bad ptr", syscall(SYS_getdents64, fd, 8, 2048)); R("getdents 24", syscall(SYS_getdents64, fd, buf, 24)); close(fd); fd = C(open("t/f", O_RDONLY)); R("getdents file", syscall(SYS_getdents64, fd, buf, 2048)); close(fd);
    C(mkdir("many", 0755)); for (int i = 0; i < 700; i++) { sprintf(nm, "many/%0*d", 1 + i % 200, i); close(C(open(nm, O_CREAT | O_WRONLY, 0644))); }
    list("many 2048", "many", 2048); list("many 300", "many", 300); list("many 64k", "many", 65536);
    // rewind, seek back to a recorded d_off, and delete while reading
    fd = C(open("many", O_RDONLY)); long r = C(syscall(SYS_getdents64, fd, buf, 2048)); struct de *d = (void *)buf; int64_t o1 = d->off; char n2[256]; d = (void *)(buf + d->len); strcpy(n2, d->name); C(lseek(fd, o1, SEEK_SET)); C(syscall(SYS_getdents64, fd, buf, 2048)); S("telldir", "%d", !strcmp(n2, ((struct de *)buf)->name)); C(lseek(fd, 0, SEEK_SET)); S("rewind", "%ld", (long)(syscall(SYS_getdents64, fd, buf, 2048) - r)); C(lseek(fd, 0, SEEK_SET));
    int seen = 0; while ((r = C(syscall(SYS_getdents64, fd, buf, 2048))) > 0) for (long i = 0; i < r;) { d = (void *)(buf + i); if (d->name[0] != '.') { sprintf(nm, "many/%s", d->name); if (!unlink(nm)) seen++; } i += d->len; } S("deleted while reading", "%d", seen); R("rmdir many", rmdir("many")); R("getdents removed", syscall(SYS_getdents64, fd, buf, 2048)); C(lseek(fd, 0, SEEK_SET)); R("getdents removed rewound", syscall(SYS_getdents64, fd, buf, 2048)); C(fstat(fd, &s)); S("removed nlink", "%d", (int)s.st_nlink); close(fd);
    // link counts and inode identity
    C(mkdir("n", 0755)); st("n", "n"); C(mkdir("n/a", 0755)); C(mkdir("n/b", 0755)); st("n+2", "n"); C(rename("n/a", "e/a")); st("n-1", "n"); st("e+1", "e"); C(stat("e/a/..", &s)); C(stat("e", &t)); S("dotdot follows", "%d", s.st_ino == t.st_ino); C(rmdir("n/b")); st("n 0", "n"); put("x", "1"); C(link("x", "y")); C(stat("x", &s)); C(stat("y", &t)); S("same inode", "%d %d", s.st_ino == t.st_ino, (int)t.st_nlink); C(unlink("x")); st("y", "y"); S("dev same", "%d", (stat(".", &t), t.st_dev == s.st_dev)); S("rdev null", "%d", (stat("/dev/null", &t), t.st_rdev == makedev(1, 3)));
    // times that must move
    C(stat("e", &s)); usleep(20000); put("e/new", "q"); C(stat("e", &t)); S("dir mtime moves", "%d", t.st_mtim.tv_sec > s.st_mtim.tv_sec || t.st_mtim.tv_nsec != s.st_mtim.tv_nsec); C(stat("e/new", &s)); usleep(20000); C(chmod("e/new", 0600)); C(stat("e/new", &t)); S("chmod ctime only", "%d %d", t.st_ctim.tv_nsec != s.st_ctim.tv_nsec, t.st_mtim.tv_nsec == s.st_mtim.tv_nsec); put("e/new", "longer"); C(stat("e/new", &s)); S("write mtime", "%d", s.st_mtim.tv_nsec != t.st_mtim.tv_nsec);
    // FIFO
    C(mkfifo("ff", 0600)); O("fifo wr nonblock", "ff", O_WRONLY | O_NONBLOCK, 0); O("fifo rd nonblock", "ff", O_RDONLY | O_NONBLOCK, 0); O("fifo rdwr", "ff", O_RDWR, 0); fflush(stdout); pid_t k = fork(); if (!k) { int w = open("ff", O_WRONLY); write(w, "via fifo", 8); _exit(0); } fd = C(open("ff", O_RDONLY)); R("fifo read", read(fd, b, 64)); S("fifo data", "%.8s", b); waitpid(k, 0, 0); R("fifo eof", read(fd, b, 64)); C(fstat(fd, &s)); S("fifo fstat", "%c", type_of(s.st_mode)); close(fd); R("fifo unlink", unlink("ff"));
    // ETXTBSY and exec of a file open for writing are Linux details busybox never relies on; a running binary may be unlinked
    C(rmtree("t") ? -1 : 0); O("rm -rf", "t", O_RDONLY, 0);
    return finish();
}

// Paths, open flags, reads, writes, sizes and file metadata.
#include "t.h"
#include <sys/file.h>
#include <sys/sendfile.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>

CASE(open_basic) {
    R(open("none", O_RDONLY));
    R(open("a", O_WRONLY | O_CREAT | O_EXCL, 0666));
    R(open("a", O_WRONLY | O_CREAT | O_EXCL, 0666));
    R(write(3, "hello", 5));
    R(close(3));
    R(open("a", O_RDONLY | O_DIRECTORY));
    R(open("a/", O_RDONLY));
    R(open("a/b", O_RDONLY));
    R(open("", O_RDONLY));
    R(open((char *)8, O_RDONLY));
    R(open(".", O_WRONLY));
    R(open(".", O_RDWR));
    R(open(".", O_RDONLY | O_CREAT, 0666));
    R(open("new/", O_WRONLY | O_CREAT, 0666));
    R(open("no/dir/x", O_WRONLY | O_CREAT, 0666));
    R(open("a", O_RDONLY | O_TRUNC));
    show_file("a");
    R(open("//tmp///abi/./open_basic/../open_basic/a", O_RDONLY));
    R(open("../../../../../../../tmp/abi/open_basic/a", O_RDONLY));
}

CASE(open_modes) {
    struct stat st;
    mode_t masks[] = {0, 022, 077, 0777};
    for (int i = 0; i < 4; i++) {
        umask(masks[i]);
        int fd = open("f", O_WRONLY | O_CREAT, 07777);
        fstat(fd, &st);
        P("umask %03o: file %04o", masks[i], st.st_mode & 07777);
        close(fd);
        unlink("f");
        mkdir("d", 0777);
        stat("d", &st);
        P(" dir %04o", st.st_mode & 07777);
        rmdir("d");
        mkfifo("p", 0666);
        stat("p", &st);
        P(" fifo %04o\n", st.st_mode & 07777);
        unlink("p");
    }
    P("umask returns %03o\n", umask(012345));
    P("umask returns %03o\n", umask(022));
    umask(0);
    // The mode only matters when the file is created, and the new fd ignores it.
    int fd = open("ro", O_RDWR | O_CREAT, 0);
    MUST(fd >= 0);
    R(write(fd, "x", 1));
    fstat(fd, &st);
    P("mode %04o\n", st.st_mode & 07777);
}

CASE(open_names) {
    char name[300], path[5000];
    memset(name, 'n', sizeof name);
    name[255] = 0;
    R(open(name, O_CREAT | O_WRONLY, 0644));
    struct stat st;
    R(stat(name, &st));
    R(unlink(name));
    name[255] = 'n', name[256] = 0;
    R(open(name, O_CREAT | O_WRONLY, 0644));
    R(mkdir(name, 0755));
    R(stat(name, &st));
    // 4095 characters plus the NUL is the longest path.
    memset(path, '/', sizeof path);
    strcpy(path + 4094, ".");
    R(open(path, O_RDONLY));
    memset(path, '/', sizeof path);
    strcpy(path + 4095, ".");
    R(open(path, O_RDONLY));
    const char *odd[] = {" ", "a b", "-x", "\n", "\x01\xff", "한글", "a\\b", "...", "*"};
    for (size_t i = 0; i < sizeof odd / sizeof *odd; i++) {
        int fd = open(odd[i], O_CREAT | O_EXCL | O_WRONLY, 0644);
        show_bytes("name", odd[i], strlen(odd[i]));
        P(" open %s, unlink %d\n", fd >= 0 ? "ok" : E(errno), unlink(odd[i]));
        close(fd);
    }
}

CASE(open_symlink) {
    put_str("t", "target");
    R(symlink("t", "l1"));
    R(symlink("l1", "l2"));
    show_file("l2");
    R(open("l1", O_RDONLY | O_NOFOLLOW));
    R(open("l1", O_PATH | O_NOFOLLOW));
    R(symlink("loop", "loop"));
    R(open("loop", O_RDONLY));
    struct stat st;
    R(stat("loop", &st));
    R(lstat("loop", &st));
    R(symlink("later", "dangling"));
    R(open("dangling", O_RDONLY));
    R(open("dangling", O_RDONLY | O_CREAT | O_EXCL, 0644));
    int fd = R(open("dangling", O_WRONLY | O_CREAT, 0644));
    R(write(fd, "made", 4));
    show_file("later");
    R(mkdir("d", 0755));
    put_str("d/in", "inside");
    R(symlink("d", "ld"));
    show_file("ld/in");
    R(symlink("../t", "d/up"));
    show_file("ld/up");
    R(symlink("/tmp/abi/open_symlink/d/in", "abs"));
    show_file("abs");
    R(lstat("ld", &st));
    P("ld is a link: %d\n", S_ISLNK(st.st_mode));
    R(lstat("ld/", &st));
    P("ld/ is a directory: %d\n", S_ISDIR(st.st_mode));
    R(open("ld", O_RDONLY | O_DIRECTORY | O_NOFOLLOW));
    R(open("ld/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW));
    R(rmdir("ld"));
    R(unlink("ld/"));
    R(unlink("ld"));
    R(symlink("", "empty"));
    R(symlink("x", "t"));
    R(symlink("x", ""));
    // Forty links in one walk are fine, forty-one are not.
    char a[32], b[32];
    put_str("c0", "end of the chain");
    for (int i = 1; i <= 41; i++) {
        snprintf(a, sizeof a, "c%d", i - 1);
        snprintf(b, sizeof b, "c%d", i);
        MUST(symlink(a, b) == 0);
    }
    show_file("c40");
    R(open("c41", O_RDONLY));
}

CASE(readlink_all) {
    char b[64];
    memset(b, '.', sizeof b);
    R(symlink("0123456789", "l"));
    R(readlink("l", b, sizeof b));
    show_bytes("buf", b, 14);
    memset(b, '.', sizeof b);
    R(readlink("l", b, 4));
    show_bytes("buf", b, 6);
    R(syscall(SYS_readlink, "l", b, 0));
    R(syscall(SYS_readlink, "l", b, -1));
    put_str("f", "");
    R(readlink("f", b, sizeof b));
    R(readlink(".", b, sizeof b));
    R(readlink("none", b, sizeof b));
    struct stat st;
    R(lstat("l", &st));
    P("size %ld mode %o\n", (long)st.st_size, st.st_mode);
    char longt[4100];
    memset(longt, 'z', sizeof longt);
    longt[1000] = 0;
    R(symlink(longt, "l1000"));
    char big[4200];
    R(readlink("l1000", big, sizeof big));
    P("same: %d\n", !memcmp(big, longt, 1000));
    longt[1000] = 'z', longt[4096] = 0;
    R(symlink(longt, "l4096"));
}

CASE(rw_basic) {
    char b[64] = {0};
    int fd = R(open("f", O_RDWR | O_CREAT, 0644));
    R(write(fd, "0123456789", 10));
    R(read(fd, b, 5));
    R(lseek(fd, 2, SEEK_SET));
    R(read(fd, b, 5));
    show_bytes("read", b, 5);
    R(read(fd, b, 50));
    show_bytes("read", b, 3);
    R(read(fd, b, 50));
    R(read(fd, b, 0));
    R(write(fd, b, 0));
    R(lseek(fd, 0, SEEK_CUR));
    R(lseek(fd, -4, SEEK_END));
    R(write(fd, "ABCDEFGH", 8));
    show_file("f");
    R(lseek(fd, 0, SEEK_SET));
    R(write(fd, "xy", 2));
    show_file("f");
    int ro = R(open("f", O_RDONLY));
    R(write(ro, "z", 1));
    int wo = R(open("f", O_WRONLY));
    R(read(wo, b, 1));
    int dir = R(open(".", O_RDONLY));
    R(read(dir, b, 1));
    R(write(dir, b, 1));
    R(read(-1, b, 1));
    R(read(99, b, 1));
    R(write(99, b, 1));
    R(read(ro, (void *)8, 1));
    R(write(fd, (void *)8, 1));
    R(read(ro, (void *)0xffff800000000000, 1));
    R(write(fd, (void *)0xffff800000000000, 1));
    R(read(ro, (void *)0x00007ffffffff000, 1));
    R(write(fd, (void *)8, 0));
}

CASE(rw_pos) {
    char b[64] = {0};
    int fd = R(open("f", O_RDWR | O_CREAT, 0644));
    R(pwrite(fd, "hello", 5, 10));
    show_file("f");
    R(lseek(fd, 0, SEEK_CUR));
    R(pread(fd, b, 5, 8));
    show_bytes("pread", b, 5);
    R(pread(fd, b, 5, 15));
    R(pread(fd, b, 5, 1000));
    R(pread(fd, b, 5, -1));
    R(pwrite(fd, b, 5, -1));
    int p[2];
    R(pipe(p));
    R(pread(p[0], b, 1, 0));
    R(pwrite(p[1], b, 1, 0));
    // O_APPEND wins over the offset given to pwrite on Linux.
    int ap = R(open("f", O_WRONLY | O_APPEND));
    R(pwrite(ap, "END", 3, 0));
    show_file("f");
}

CASE(rw_vec) {
    char a[8] = {0}, b[8] = {0}, c[8] = {0};
    int fd = R(open("f", O_RDWR | O_CREAT, 0644));
    struct iovec w[4] = {{"one", 3}, {0, 0}, {"-two-", 5}, {"three", 5}};
    R(writev(fd, w, 4));
    show_file("f");
    R(lseek(fd, 1, SEEK_SET));
    struct iovec r[3] = {{a, 4}, {b, 4}, {c, 8}};
    R(readv(fd, r, 3));
    show_bytes("a", a, 4);
    show_bytes("b", b, 4);
    show_bytes("c", c, 8);
    R(readv(fd, r, 0));
    R(writev(fd, w, 0));
    R(readv(fd, r, -1));
    struct iovec many[1025];
    for (int i = 0; i < 1025; i++) many[i] = (struct iovec){"m", 1};
    R(writev(fd, many, 1024));
    R(writev(fd, many, 1025));
    struct iovec neg[2] = {{a, 4}, {b, (size_t)-1}};
    R(writev(fd, neg, 2));
    R(readv(fd, (struct iovec *)8, 1));
    struct iovec bad[2] = {{a, 4}, {(void *)8, 4}};
    R(preadv(fd, bad, 2, 0));
    R(preadv(fd, r, 2, 2));
    show_bytes("a", a, 4);
    R(pwritev(fd, w, 3, 100));
    struct stat st;
    fstat(fd, &st);
    P("size %ld\n", (long)st.st_size);
}

CASE(seek_all) {
    int fd = R(open("f", O_RDWR | O_CREAT, 0644));
    R(write(fd, "abc", 3));
    R(lseek(fd, -1, SEEK_SET));
    R(lseek(fd, -4, SEEK_CUR));
    R(lseek(fd, -4, SEEK_END));
    R(lseek(fd, 0, 99));
    R(lseek(fd, 0, SEEK_CUR));
    R(lseek(fd, 5000, SEEK_SET));
    R(write(fd, "tail", 4));
    show_file("f");
    R(lseek(fd, 0, SEEK_END));
    R(lseek(fd, 10, SEEK_END));
    struct stat st;
    fstat(fd, &st);
    P("size %ld\n", (long)st.st_size);
    int p[2];
    R(pipe(p));
    R(lseek(p[0], 0, SEEK_CUR));
    R(lseek(99, 0, SEEK_CUR));
    int n = R(open("/dev/null", O_RDWR));
    R(lseek(n, 100, SEEK_SET));
}

CASE(append) {
    int fd = R(open("f", O_RDWR | O_CREAT | O_APPEND, 0644));
    R(write(fd, "one", 3));
    R(lseek(fd, 0, SEEK_SET));
    R(write(fd, "two", 3));
    R(lseek(fd, 0, SEEK_CUR));
    show_file("f");
    R(lseek(fd, 1, SEEK_SET));
    R(fcntl(fd, F_SETFL, 0));
    R(write(fd, "X", 1));
    R(fcntl(fd, F_SETFL, O_APPEND));
    R(write(fd, "Y", 1));
    show_file("f");
    int other = R(open("f", O_WRONLY | O_APPEND));
    R(write(other, "Z", 1));
    R(write(fd, "W", 1));
    show_file("f");
}

// Sizes that sit on and around the page and block edges.
CASE(trunc_edges) {
    static char b[20000], g[20000];
    int sizes[] = {0, 1, 511, 512, 4095, 4096, 4097, 8191, 8192, 8193, 12288, 16385};
    int n = sizeof sizes / sizeof *sizes;
    fill(b, sizeof b, 7);
    for (int i = 0; i < n; i++)
        for (int j = 0; j < n; j++) {
            put_file("f", b, sizes[i]);
            int fd = open("f", O_RDWR);
            int r = ftruncate(fd, sizes[j]);
            // Growing it again must show zeros, never the bytes that were cut off.
            int r2 = ftruncate(fd, 17000);
            memset(g, 1, sizeof g);
            long len = pread(fd, g, sizeof g, 0);
            int keep = sizes[i] < sizes[j] ? sizes[i] : sizes[j], ok = !memcmp(g, b, keep);
            for (long k = keep; k < len; k++)
                if (g[k]) { ok = 0; break; }
            if (r || r2 || len != 17000 || !ok) P("%d -> %d: r=%d r2=%d len=%ld ok=%d\n", sizes[i], sizes[j], r, r2, len, ok);
            close(fd);
        }
    P("done\n");
}

CASE(trunc_errors) {
    put_str("f", "0123456789");
    int ro = R(open("f", O_RDONLY));
    R(ftruncate(ro, 3));
    R(ftruncate(99, 3));
    R(truncate("f", -1));
    R(truncate("none", 0));
    R(truncate(".", 0));
    R(truncate("f/x", 0));
    R(truncate("f", 4));
    show_file("f");
    R(truncate("f", 7));
    show_file("f");
    int p[2];
    R(pipe(p));
    R(ftruncate(p[1], 0));
    // The offset does not move, so the next write leaves a hole.
    int fd = R(open("f", O_RDWR));
    R(lseek(fd, 7, SEEK_SET));
    R(ftruncate(fd, 0));
    R(write(fd, "!", 1));
    show_file("f");
}

CASE(big_file) {
    static char b[1 << 16], g[1 << 16];
    int fd = R(open("f", O_RDWR | O_CREAT, 0644));
    long bad = 0;
    for (int i = 0; i < 96; i++) {
        fill(b, sizeof b, i + 1);
        if (write(fd, b, sizeof b) != sizeof b) bad++;
    }
    P("bad writes %ld\n", bad);
    struct stat st;
    fstat(fd, &st);
    P("size %ld\n", (long)st.st_size);
    for (int i = 95; i >= 0; i--) {
        fill(b, sizeof b, i + 1);
        if (pread(fd, g, sizeof g, (off_t)i << 16) != sizeof g || memcmp(b, g, sizeof g)) bad++;
    }
    P("bad reads %ld\n", bad);
    R(fsync(fd));
    R(ftruncate(fd, 0));
    fstat(fd, &st);
    P("size %ld blocks %ld\n", (long)st.st_size, (long)st.st_blocks);
}

CASE(sparse_far) {
    char b[8] = {0};
    int fd = R(open("f", O_RDWR | O_CREAT, 0644));
    R(pwrite(fd, "low", 3, 0));
    R(pwrite(fd, "2G", 2, 0x7fffffffL));
    R(pwrite(fd, "4G", 2, (4L << 30) + 5000));
    struct stat st;
    fstat(fd, &st);
    P("size %ld, sparse %d\n", (long)st.st_size, st.st_blocks * 512 < 1 << 20);
    R(pread(fd, b, 2, 0x7fffffffL));
    show_bytes("b", b, 2);
    R(pread(fd, b, 4, (4L << 30) + 4998));
    show_bytes("b", b, 4);
    R(pread(fd, b, 4, 1L << 30));
    show_bytes("b", b, 4);
    R(ftruncate(fd, 0x7fffffffL + 1));
    fstat(fd, &st);
    P("size %ld\n", (long)st.st_size);
    R(pread(fd, b, 8, 0x7fffffffL));
    R(lseek(fd, 0, SEEK_END));
}

CASE(write_overlap) {
    // Many small writes over one another against a plain array.
    static unsigned char model[70000], g[70000];
    int fd = R(open("f", O_RDWR | O_CREAT, 0644));
    uint32_t s = 12345;
    long size = 0;
    for (int i = 0; i < 1500; i++) {
        s = s * 1103515245 + 12345;
        long off = (s >> 8) % 60000;
        s = s * 1103515245 + 12345;
        long len = (s >> 8) % (i % 10 ? 300 : 9000);
        unsigned char b[9000];
        fill(b, len, s);
        MUST(pwrite(fd, b, len, off) == len);
        memcpy(model + off, b, len);
        if (len && off + len > size) size = off + len;
        if (i % 100 == 99) {
            long n = pread(fd, g, sizeof g, 0);
            if (n != size || memcmp(g, model, size)) P("differs after %d writes, %ld of %ld bytes\n", i + 1, n, size);
        }
    }
    P("size %ld sum %08x\n", size, sum32(g, size));
}

static void show_stat(const char *name, struct stat *st) {
    P("%s: mode %06o nlink %lu uid %u gid %u size %ld rdev %u:%u\n", name, st->st_mode, (long)st->st_nlink,
      st->st_uid, st->st_gid, S_ISDIR(st->st_mode) ? -1L : (long)st->st_size, major(st->st_rdev), minor(st->st_rdev));
}

CASE(stat_kinds) {
    struct stat st, s2;
    put_str("f", "12345");
    mkdir("d", 0750);
    mkdir("d/s1", 0755);
    mkdir("d/s2", 0755);
    put_str("d/f", "");
    symlink("nowhere", "l");
    mkfifo("p", 0600);
    const char *n[] = {"f", "d", "d/s1", "l", "p", "/dev/null", "/dev/zero", "/dev/tty", "/dev/console", "/dev/urandom"};
    for (size_t i = 0; i < sizeof n / sizeof *n; i++) {
        if (lstat(n[i], &st)) { P("%s: %s\n", n[i], E(errno)); continue; }
        if (S_ISCHR(st.st_mode)) st.st_mode &= S_IFMT, st.st_nlink = 1, st.st_gid = 0;
        show_stat(n[i], &st);
    }
    R(stat("l", &st));
    R(stat("f/", &st));
    R(stat("", &st));
    R(stat("none", &st));
    R(syscall(SYS_stat, "f", 8));
    R(fstat(99, &st));
    int fd = R(open("f", O_RDONLY));
    R(fstat(fd, &st));
    R(stat("f", &s2));
    T(st.st_ino == s2.st_ino && st.st_dev == s2.st_dev);
    T(st.st_ino != 0 && st.st_blksize >= 512);
    stat("d", &s2);
    T(st.st_ino != s2.st_ino && st.st_dev == s2.st_dev);
    stat("d/..", &st);
    stat(".", &s2);
    T(st.st_ino == s2.st_ino);
    stat("/", &st);
    stat("/..", &s2);
    T(st.st_ino == s2.st_ino);
    rmdir("d/s1");
    stat("d", &st);
    P("d after rmdir: nlink %lu\n", (long)st.st_nlink);
}

CASE(stat_blocks) {
    struct stat st;
    static char b[40960];
    fill(b, sizeof b, 3);
    int fd = R(open("f", O_RDWR | O_CREAT, 0644));
    R(write(fd, b, sizeof b));
    R(fsync(fd));
    fstat(fd, &st);
    T(st.st_blocks * 512 >= 40960 && st.st_blocks * 512 < 65536);
    R(ftruncate(fd, 4096));
    R(fsync(fd));
    fstat(fd, &st);
    T(st.st_blocks * 512 >= 4096 && st.st_blocks * 512 < 40960);
}

static int64_t ns(struct timespec t) { return t.tv_sec * 1000000000LL + t.tv_nsec; }

CASE(times_move) {
    struct stat a, b;
    char c;
    put_str("f", "x");
    mkdir("d", 0755);
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    stat("f", &a);
    int64_t diff = ns(now) - ns(a.st_mtim);
    P("mtime is near the clock: %d\n", diff > -2000000000LL && diff < 5000000000LL);
#define MOVED(path, act)                                                                                   \
    do {                                                                                                   \
        stat(path, &a);                                                                                    \
        msleep(30);                                                                                        \
        act;                                                                                               \
        stat(path, &b);                                                                                    \
        P("%s after %s: mtime %s ctime %s\n", path, #act, ns(b.st_mtim) > ns(a.st_mtim) ? "moved" : "same", \
          ns(b.st_ctim) > ns(a.st_ctim) ? "moved" : "same");                                               \
    } while (0)
    int fd = open("f", O_RDWR);
    MOVED("f", write(fd, "y", 1));
    MOVED("f", write(fd, "y", 0));
    MOVED("f", read(fd, &c, 1));
    MOVED("f", chmod("f", 0600));
    MOVED("f", chown("f", 0, 0));
    MOVED("f", link("f", "g"));
    MOVED("f", unlink("g"));
    MOVED("f", rename("f", "h"); rename("h", "f"));
    MOVED("f", ftruncate(fd, 100));
    MOVED("f", close(open("f", O_WRONLY | O_TRUNC)));
    MOVED("d", put_str("d/x", ""));
    MOVED("d", put_str("d/x", "again"));
    MOVED("d", rename("d/x", "d/y"));
    MOVED("d", unlink("d/y"));
    MOVED("d", mkdir("d/s", 0755));
    MOVED("d", rmdir("d/s"));
    MOVED("d", chmod("d", 0700));
}

CASE(utimens) {
    struct stat st;
    put_str("f", "x");
    symlink("f", "l");
    struct timespec t[2] = {{1000000001, 123456789}, {987654321, 999999999}};
    R(utimensat(AT_FDCWD, "f", t, 0));
    stat("f", &st);
    P("atime %ld.%09ld mtime %ld.%09ld\n", st.st_atim.tv_sec, st.st_atim.tv_nsec, st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
    struct timespec omit[2] = {{5, UTIME_OMIT}, {77, 0}};
    R(utimensat(AT_FDCWD, "f", omit, 0));
    stat("f", &st);
    P("atime %ld mtime %ld.%09ld\n", st.st_atim.tv_sec, st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
    struct timespec both[2] = {{5, UTIME_OMIT}, {77, UTIME_OMIT}};
    R(utimensat(AT_FDCWD, "f", both, 0));
    R(utimensat(AT_FDCWD, "none", both, 0));
    struct timespec now[2] = {{5, UTIME_NOW}, {77, UTIME_OMIT}};
    R(utimensat(AT_FDCWD, "f", now, 0));
    stat("f", &st);
    P("atime is recent %d, mtime %ld\n", labs(st.st_atim.tv_sec - time(0)) < 5, st.st_mtim.tv_sec);
    struct timespec bad[2] = {{0, 1000000000}, {0, 0}};
    R(utimensat(AT_FDCWD, "f", bad, 0));
    R(utimensat(AT_FDCWD, "none", 0, 0));
    R(utimensat(AT_FDCWD, "l", t, AT_SYMLINK_NOFOLLOW));
    lstat("l", &st);
    P("link mtime %ld\n", st.st_mtim.tv_sec);
    stat("f", &st);
    P("file mtime %ld\n", st.st_mtim.tv_sec);
    int fd = open("f", O_RDONLY);
    R(futimens(fd, t));
    fstat(fd, &st);
    P("mtime %ld.%09ld\n", st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
    struct timespec old[2] = {{-5, 0}, {-100000, 500}};
    R(utimensat(AT_FDCWD, "f", old, 0));
    stat("f", &st);
    P("mtime %ld.%09ld\n", st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
    R(syscall(SYS_utime, "f", (long[]){11, 22}));
    stat("f", &st);
    P("atime %ld mtime %ld\n", st.st_atim.tv_sec, st.st_mtim.tv_sec);
    struct timeval tv[2] = {{33, 5}, {44, 6}};
    R(syscall(SYS_utimes, "f", tv));
    stat("f", &st);
    P("atime %ld.%09ld mtime %ld.%09ld\n", st.st_atim.tv_sec, st.st_atim.tv_nsec, st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
}

CASE(chmod_chown) {
    struct stat st;
    put_str("f", "x");
    symlink("f", "l");
    R(chmod("f", 04755));
    stat("f", &st), show_stat("f", &st);
    R(chmod("l", 0640));
    stat("f", &st), show_stat("f", &st);
    R(chmod("f", 0177777));
    stat("f", &st), show_stat("f", &st);
    int fd = open("f", O_RDONLY);
    R(fchmod(fd, 0600));
    R(fchown(fd, 12, 34));
    fstat(fd, &st), show_stat("f", &st);
    R(chown("f", -1, 56));
    R(chown("f", 78, -1));
    stat("f", &st), show_stat("f", &st);
    R(lchown("l", 5, 6));
    lstat("l", &st);
    P("link %u:%u\n", st.st_uid, st.st_gid);
    stat("f", &st), show_stat("f", &st);
    // Changing the owner drops set-uid and, when the group may execute, set-gid.
    R(chmod("f", 06755));
    R(chown("f", 1, 1));
    stat("f", &st), show_stat("f", &st);
    R(chmod("f", 06755));
    int w = open("f", O_WRONLY);
    R(write(w, "y", 1));
    stat("f", &st), show_stat("f", &st);
    R(chmod("none", 0));
    R(chown("none", 0, 0));
    R(fchmod(99, 0));
    R(fchmodat(AT_FDCWD, "f", 0644, 0));
    R(fchownat(AT_FDCWD, "l", 9, 9, AT_SYMLINK_NOFOLLOW));
    lstat("l", &st);
    P("link %u:%u\n", st.st_uid, st.st_gid);
}

CASE(access_root) {
    put_str("plain", "");
    put_str("exec", "");
    chmod("plain", 0644);
    chmod("exec", 0100);
    mkdir("d", 0);
    R(access("plain", F_OK));
    R(access("plain", R_OK | W_OK));
    R(access("plain", X_OK));
    R(access("exec", R_OK | W_OK | X_OK));
    R(access("d", R_OK | W_OK | X_OK));
    R(access("none", F_OK));
    R(access("plain/x", F_OK));
    R(access("plain", 8));
    R(syscall(SYS_faccessat, AT_FDCWD, "exec", X_OK));
    symlink("gone", "dangling");
    R(access("dangling", F_OK));
}

static void as_user(void) {
    MUST(setgid(1000) == 0 && setuid(1000) == 0);
    int fd;
    R(open("secret", O_RDONLY));
    R(open("secret", O_WRONLY));
    fd = R(open("public", O_RDONLY));
    close(fd);
    R(open("public", O_WRONLY));
    R(open("fresh", O_WRONLY | O_CREAT, 0644));
    R(mkdir("sub", 0755));
    R(unlink("public"));
    R(rename("public", "p2"));
    R(open("closed/x", O_RDONLY));
    R(open("closed", O_RDONLY));
    R(chdir("closed"));
    R(chmod("public", 0777));
    R(chown("public", 1000, 1000));
    R(access("public", R_OK));
    R(access("public", W_OK));
    R(setuid(0));
    fd = R(open("open/mine", O_WRONLY | O_CREAT, 0644));
    struct stat st;
    fstat(fd, &st);
    P("owner %u:%u\n", st.st_uid, st.st_gid);
    // In a sticky directory only the owner may remove a name.
    R(unlink("open/roots"));
    R(unlink("open/mine"));
    R(execl("secret", "secret", (char *)0));
}

CASE(perms_user) {
    put_str("secret", "s");
    chmod("secret", 0600);
    put_str("public", "p");
    mkdir("closed", 0700);
    put_str("closed/x", "x");
    mkdir("open", 01777);
    chmod("open", 01777);
    put_str("open/roots", "r");
    in_child("user", as_user);
}

CASE(link_unlink) {
    struct stat st;
    char b[8] = {0};
    put_str("a", "data");
    mkdir("d", 0755);
    R(link("a", "b"));
    R(link("a", "b"));
    R(link("none", "c"));
    R(link("d", "dd"));
    R(link("a", "d"));
    R(link("a", "none/c"));
    stat("b", &st), show_stat("b", &st);
    int fd = R(open("a", O_RDWR));
    R(unlink("a"));
    fstat(fd, &st), show_stat("fd", &st);
    R(unlink("b"));
    fstat(fd, &st), show_stat("fd", &st);
    R(read(fd, b, 8));
    show_bytes("still there", b, 4);
    R(write(fd, "more", 4));
    R(open("a", O_RDONLY));
    put_str("a", "another");
    R(lseek(fd, 0, SEEK_SET));
    R(read(fd, b, 8));
    show_bytes("old file", b, 8);
    show_file("a");
    R(close(fd));
    R(unlink("a"));
    R(unlink("a"));
    R(unlink("d"));
    R(unlink("d/"));
    put_str("f", "");
    R(unlink("f/"));
    R(unlink("f/x"));
    R(unlink("."));
    R(unlink(""));
    symlink("f", "l");
    R(linkat(AT_FDCWD, "l", AT_FDCWD, "hl", 0));
    lstat("hl", &st);
    P("hard link to the link itself: %d\n", S_ISLNK(st.st_mode));
    R(linkat(AT_FDCWD, "l", AT_FDCWD, "hf", AT_SYMLINK_FOLLOW));
    lstat("hf", &st);
    P("hard link to the file: %d\n", S_ISREG(st.st_mode));
}

CASE(mkdir_rmdir) {
    R(mkdir("d", 0755));
    R(mkdir("d", 0755));
    R(mkdir("d/", 0755));
    R(mkdir("e/", 0755));
    R(mkdir("no/such", 0755));
    R(mkdir(".", 0755));
    R(mkdir("..", 0755));
    R(mkdir("/", 0755));
    R(mkdir("", 0755));
    put_str("f", "");
    R(mkdir("f", 0755));
    R(mkdir("f/x", 0755));
    symlink("gone", "l");
    R(mkdir("l", 0755));
    put_str("d/x", "");
    R(rmdir("d"));
    R(unlink("d/x"));
    R(rmdir("d/."));
    R(rmdir("d/.."));
    R(rmdir("."));
    R(rmdir("/"));
    R(rmdir("f"));
    R(rmdir("none"));
    R(rmdir("d/"));
    R(rmdir("d"));
    R(rmdir("l"));
    char p[900] = "";
    for (int i = 0; i < 100; i++) {
        strcat(p, i ? "/deep" : "deep");
        MUST(mkdir(p, 0755) == 0);
    }
    struct stat st;
    R(stat(p, &st));
    int n = 0;
    while (strrchr(p, '/')) {
        if (rmdir(p)) break;
        n++;
        *strrchr(p, '/') = 0;
    }
    P("removed %d\n", n);
    R(rmdir("deep"));
}

CASE(rename_all) {
    struct stat st, s2;
    put_str("a", "A");
    put_str("b", "B");
    R(rename("a", "c"));
    R(stat("a", &st));
    show_file("c");
    R(rename("b", "c"));
    show_file("c");
    R(rename("none", "x"));
    R(rename("c", "no/x"));
    R(rename("c", "c"));
    link("c", "c2");
    R(rename("c", "c2"));
    P("both names remain: %d %d\n", access("c", F_OK), access("c2", F_OK));
    mkdir("d", 0755);
    mkdir("e", 0755);
    R(rename("c", "d"));
    R(rename("d", "c"));
    R(rename("d", "e"));
    R(stat("d", &st));
    mkdir("d", 0755);
    put_str("d/x", "x");
    put_str("e/y", "y");
    R(rename("d", "e"));
    R(rename("e", "e/sub"));
    R(rename("e", "e"));
    mkdir("e/sub", 0755);
    R(rename("e", "e/sub/deeper"));
    R(rename("e/sub", "e"));
    R(rename("e/y", "moved"));
    show_file("moved");
    R(rename("e/sub", "sub"));
    stat("sub/..", &st), stat(".", &s2);
    P(".. follows the move: %d\n", st.st_ino == s2.st_ino);
    R(rename("sub/", "sub2/"));
    R(rename("moved/", "m2"));
    R(rename("moved", "m2/"));
    R(rename(".", "z"));
    R(rename("sub2", "."));
    R(rename("sub2/..", "z"));
    R(rename("/", "z"));
    symlink("moved", "l");
    R(rename("l", "l2"));
    lstat("l2", &st);
    P("the link moved, not the file: %d\n", S_ISLNK(st.st_mode));
    R(rename("sub2", "l2"));
    R(rename("l2", "sub2"));
    // An open file survives being replaced.
    int fd = open("moved", O_RDONLY);
    put_str("fresh", "fresh");
    R(rename("fresh", "moved"));
    char b[8] = {0};
    R(read(fd, b, 8));
    show_bytes("old", b, 1);
    fstat(fd, &st);
    P("nlink %lu\n", (long)st.st_nlink);
    show_file("moved");
}

CASE(rename_flags) {
    put_str("a", "A");
    put_str("b", "B");
    mkdir("d", 0755);
    put_str("d/in", "in");
    R(syscall(SYS_renameat2, AT_FDCWD, "a", AT_FDCWD, "b", 1));
    R(syscall(SYS_renameat2, AT_FDCWD, "a", AT_FDCWD, "c", 1));
    show_file("c");
    R(syscall(SYS_renameat2, AT_FDCWD, "c", AT_FDCWD, "b", 2));
    show_file("c");
    show_file("b");
    R(syscall(SYS_renameat2, AT_FDCWD, "c", AT_FDCWD, "d", 2));
    show_file("c/in");
    show_file("d");
    R(syscall(SYS_renameat2, AT_FDCWD, "c", AT_FDCWD, "none", 2));
    R(syscall(SYS_renameat2, AT_FDCWD, "c", AT_FDCWD, "x", 3));
    R(syscall(SYS_renameat2, AT_FDCWD, "c", AT_FDCWD, "x", 64));
}

CASE(at_calls) {
    struct stat st, s2;
    char b[32] = {0};
    mkdir("d", 0755);
    int d = R(open("d", O_RDONLY | O_DIRECTORY));
    int f = R(openat(d, "f", O_WRONLY | O_CREAT, 0644));
    R(write(f, "text", 4));
    show_file("d/f");
    R(openat(d, "/tmp/abi/at_calls/d/f", O_RDONLY));
    R(openat(99, "/tmp/abi/at_calls/d/f", O_RDONLY));
    R(openat(99, "f", O_RDONLY));
    R(openat(f, "f", O_RDONLY));
    R(openat(d, "../d/f", O_RDONLY));
    R(openat(d, "", O_RDONLY));
    R(fstatat(d, "f", &st, 0));
    R(fstatat(f, "", &s2, AT_EMPTY_PATH));
    T(st.st_ino == s2.st_ino);
    R(fstatat(d, "", &st, 0));
    R(fstatat(d, "f", &st, 0x40000000));
    R(mkdirat(d, "sub", 0700));
    R(mkdirat(f, "sub", 0700));
    R(symlinkat("f", d, "l"));
    R(readlinkat(d, "l", b, sizeof b));
    show_bytes("link", b, 2);
    R(fstatat(d, "l", &st, AT_SYMLINK_NOFOLLOW));
    P("is link %d\n", S_ISLNK(st.st_mode));
    R(linkat(d, "f", d, "h", 0));
    R(renameat(d, "h", AT_FDCWD, "out"));
    show_file("out");
    R(unlinkat(d, "sub", 0));
    R(unlinkat(d, "f", AT_REMOVEDIR));
    R(unlinkat(d, "sub", AT_REMOVEDIR));
    R(unlinkat(d, "l", 0));
    R(unlinkat(d, "f", 1));
    R(faccessat(d, "f", R_OK, 0));
    R(faccessat(d, "nope", R_OK, 0));
    R(fchmodat(d, "f", 0600, 0));
    R(mknodat(d, "fifo", S_IFIFO | 0644, 0));
    R(mknodat(d, "reg", S_IFREG | 0644, 0));
    R(mknodat(d, "reg", S_IFREG | 0644, 0));
    R(mknodat(d, "null", S_IFCHR | 0666, makedev(1, 3)));
    int n = R(openat(d, "null", O_RDWR));
    R(write(n, "gone", 4));
    R(read(n, b, 4));
    // AT_FDCWD may arrive with only the low 32 bits set.
    R(syscall(SYS_openat, 0xffffff9cL, "d/f", O_RDONLY));
}

CASE(path_fd) {
    put_str("f", "abc");
    char b[4];
    struct stat st;
    int fd = R(open("f", O_PATH));
    R(read(fd, b, 1));
    R(write(fd, b, 1));
    R(fstat(fd, &st));
    P("size %ld\n", (long)st.st_size);
    R(ftruncate(fd, 0));
    R(fchmod(fd, 0600));
    int d = R(open(".", O_PATH));
    R(openat(d, "f", O_RDONLY));
    R(fchdir(d));
    R(dup(fd));
    R(close(fd));
}

CASE(cwd) {
    char b[4200];
    R(chdir("none"));
    put_str("f", "");
    R(chdir("f"));
    mkdir("d", 0755);
    R(chdir("d"));
    P("%s\n", getcwd(b, sizeof b));
    R(syscall(SYS_getcwd, b, sizeof b));
    R(syscall(SYS_getcwd, b, 5));
    R(syscall(SYS_getcwd, b, strlen("/tmp/abi/cwd/d")));
    R(syscall(SYS_getcwd, b, strlen("/tmp/abi/cwd/d") + 1));
    R(syscall(SYS_getcwd, 8, 100));
    R(chdir(".."));
    P("%s\n", getcwd(b, sizeof b));
    symlink("d", "l");
    R(chdir("l"));
    P("%s\n", getcwd(b, sizeof b));
    int fd = open("/", O_RDONLY);
    R(fchdir(fd));
    P("%s\n", getcwd(b, sizeof b));
    R(chdir(".."));
    P("%s\n", getcwd(b, sizeof b));
    R(chdir("/tmp/abi/cwd/d"));
    R(rename("/tmp/abi/cwd/d", "/tmp/abi/cwd/e"));
    P("%s\n", getcwd(b, sizeof b));
    R(rmdir("/tmp/abi/cwd/e"));
    P("%s\n", getcwd(b, sizeof b) ? b : E(errno));
    R(open("x", O_CREAT | O_WRONLY, 0644));
    R(mkdir("x", 0755));
    struct stat st;
    R(stat(".", &st));
    P("nlink %lu\n", (long)st.st_nlink);
    int here = R(open(".", O_RDONLY));
    char ents[512];
    R(syscall(SYS_getdents64, here, ents, sizeof ents));
    R(fchdir(99));
}

struct ent { uint64_t ino, off; uint16_t reclen; uint8_t type; char name[]; };

static int by_name(const void *a, const void *b) { return strcmp(a, b); }

CASE(dents) {
    char b[1024];
    for (int i = 0; i < 300; i++) {
        snprintf(b, sizeof b, "file-%03d", i);
        put_str(b, "");
    }
    mkdir("dir", 0755);
    symlink("x", "link");
    mkfifo("fifo", 0600);
    int fd = open(".", O_RDONLY);
    static char names[400][32];
    int n = 0, calls = 0, aligned = 1, inode = 1;
    long r;
    while ((r = syscall(SYS_getdents64, fd, b, 256)) > 0) {
        calls++;
        for (long o = 0; o < r;) {
            struct ent *e = (struct ent *)(b + o);
            if (e->reclen % 8) aligned = 0;
            struct stat st;
            lstat(e->name, &st);
            if (strcmp(e->name, "..") && st.st_ino != e->ino) inode = 0;
            snprintf(names[n++], 32, "%.20s %d", e->name, e->type);
            o += e->reclen;
        }
    }
    P("end %ld, %d names, many calls %d, aligned %d, inode numbers match %d\n", r, n, calls > 10, aligned, inode);
    qsort(names, n, sizeof *names, by_name);
    for (int i = 0; i < 6; i++) P("%s\n", names[i]);
    P("%s\n%s\n", names[n - 2], names[n - 1]);
    R(syscall(SYS_getdents64, fd, b, 256));
    R(lseek(fd, 0, SEEK_SET));
    R(syscall(SYS_getdents64, fd, b, 10));
    R(syscall(SYS_getdents64, fd, b, 24));
    R(syscall(SYS_getdents64, 1, b, 256) > 0);
    int f = open("file-000", O_RDONLY);
    R(syscall(SYS_getdents64, f, b, 256));
    R(syscall(SYS_getdents64, fd, 8, 256));
}

CASE(dents_while_removing) {
    // `rm -r` reads a little and removes what it read; nothing may be skipped.
    char b[256], name[32];
    mkdir("d", 0755);
    for (int i = 0; i < 500; i++) {
        snprintf(name, sizeof name, "d/n%d", i * 7919);
        put_str(name, "");
    }
    int fd = open("d", O_RDONLY), removed = 0, twice = 0;
    long r;
    while ((r = syscall(SYS_getdents64, fd, b, sizeof b)) > 0)
        for (long o = 0; o < r;) {
            struct ent *e = (struct ent *)(b + o);
            if (e->name[0] != '.') unlinkat(fd, e->name, 0) ? twice++ : removed++;
            o += e->reclen;
        }
    P("removed %d, already gone %d\n", removed, twice);
    R(rmdir("d"));
}

CASE(dents_seek) {
    // A cookie from d_off must bring the reader back to the same place.
    char b[4096], name[32];
    for (int i = 0; i < 40; i++) {
        snprintf(name, sizeof name, "e%d", i);
        put_str(name, "");
    }
    int fd = open(".", O_RDONLY);
    long r = syscall(SYS_getdents64, fd, b, sizeof b);
    char seen[64][32];
    uint64_t off[64];
    int n = 0;
    for (long o = 0; o < r;) {
        struct ent *e = (struct ent *)(b + o);
        snprintf(seen[n], 32, "%s", e->name);
        off[n++] = e->off;
        o += e->reclen;
    }
    int ok = 0;
    for (int i = 0; i + 1 < n; i++) {
        MUST(lseek(fd, off[i], SEEK_SET) == (off_t)off[i]);
        if (syscall(SYS_getdents64, fd, b, sizeof b) > 0 && !strcmp(((struct ent *)b)->name, seen[i + 1])) ok++;
    }
    P("%d entries, %d of %d seeks land right\n", n, ok, n - 1);
    // Two descriptors keep separate places.
    int g = open(".", O_RDONLY);
    P("other fd starts over: %d\n", syscall(SYS_getdents64, g, b, 64) > 0 && !strcmp(((struct ent *)b)->name, seen[0]));
}

CASE(sendfile_all) {
    static char b[50000], g[50000];
    fill(b, sizeof b, 9);
    put_file("in", b, sizeof b);
    int in = R(open("in", O_RDONLY));
    int out = R(open("out", O_RDWR | O_CREAT, 0644));
    off_t off = 100;
    R(sendfile(out, in, &off, 20000));
    P("off %ld\n", (long)off);
    R(lseek(in, 0, SEEK_CUR));
    R(sendfile(out, in, 0, 1 << 24));
    R(sendfile(out, in, 0, 1 << 24));
    R(lseek(in, 0, SEEK_CUR));
    struct stat st;
    fstat(out, &st);
    P("size %ld\n", (long)st.st_size);
    pread(out, g, 20000, 0);
    P("first part same %d\n", !memcmp(g, b + 100, 20000));
    pread(out, g, 50000, 20000);
    P("second part same %d\n", !memcmp(g, b, 50000));
    R(sendfile(99, in, 0, 1));
    R(sendfile(in, in, 0, 1));
}

CASE(dev_nodes) {
    char b[16];
    memset(b, 1, sizeof b);
    int n = R(open("/dev/null", O_RDWR));
    R(write(n, b, 16));
    R(read(n, b, 16));
    int z = R(open("/dev/zero", O_RDWR));
    R(read(z, b, 16));
    show_bytes("zero", b, 16);
    R(write(z, b, 16));
    int f = R(open("/dev/full", O_RDWR));
    R(write(f, b, 16));
    b[0] = 5;
    R(read(f, b, 16));
    show_bytes("full", b, 16);
    int r = R(open("/dev/urandom", O_RDONLY));
    char x[64], y[64];
    R(read(r, x, 64));
    R(read(r, y, 64));
    P("differ %d\n", memcmp(x, y, 64) != 0);
    int rr = R(open("/dev/random", O_RDONLY));
    R(read(rr, x, 64));
    P("differ %d\n", memcmp(x, y, 64) != 0);
    struct winsize ws;
    R(ioctl(n, TIOCGWINSZ, &ws));
    int g = R(open("reg", O_RDWR | O_CREAT, 0644));
    R(ioctl(g, TIOCGWINSZ, &ws));
    R(ioctl(g, TCGETS, b));
    P("isatty %d\n", isatty(g));
    R(fsync(g));
    R(fdatasync(g));
    int d = open(".", O_RDONLY);
    R(fsync(d));
    R(fsync(99));
    int p[2];
    R(pipe(p));
    R(fsync(p[0]));
    R(syncfs(g));
    sync();
    put_str("/dev/null", "O_TRUNC and O_CREAT on a device");
}

CASE(statfs_fields) {
    struct statfs s, t;
    R(statfs(".", &s));
    T(s.f_namelen == 255);
    T(s.f_bsize >= 512 && s.f_bsize <= 65536);
    T(s.f_blocks > s.f_bfree && s.f_bfree >= s.f_bavail && s.f_bavail > 0);
    T(s.f_files > 0 && s.f_ffree > 0);
    static char b[1 << 20];
    fill(b, sizeof b, 5);
    put_file("f", b, sizeof b);
    int fd = open("f", O_RDWR);
    fsync(fd);
    R(fstatfs(fd, &t));
    long used = (long)(s.f_bfree - t.f_bfree) * s.f_bsize;
    P("one MiB takes about one MiB: %d\n", used >= 1 << 20 && used < 3 << 19);
    ftruncate(fd, 0);
    close(fd);
    unlink("f");
    sync();
    statfs(".", &t);
    used = (long)(s.f_bfree - t.f_bfree) * s.f_bsize;
    P("and it comes back: %d\n", used < 1 << 18);
    R(statfs("none", &s));
    R(fstatfs(99, &s));
}

CASE(fsize_limit) {
    struct rlimit rl = {1000, 1000};
    signal(SIGXFSZ, SIG_IGN);
    R(setrlimit(RLIMIT_FSIZE, &rl));
    int fd = open("f", O_RDWR | O_CREAT, 0644);
    static char b[2000];
    R(write(fd, b, 600));
    R(write(fd, b, 600));
    R(write(fd, b, 600));
    R(ftruncate(fd, 5000));
}

CASE(tmpfile_flag) {
    // sqlite3 tries O_TMPFILE nowhere, but a wrong answer here breaks callers that do.
    int fd = open(".", O_TMPFILE | O_RDWR, 0600);
    if (fd < 0) P("O_TMPFILE %s\n", errno == EOPNOTSUPP || errno == EISDIR ? "declined" : E(errno));
    else P("O_TMPFILE declined\n");
}

CASE(fallocate_basic) {
    struct stat st;
    int fd = open("f", O_RDWR | O_CREAT, 0644);
    write(fd, "abc", 3);
    int r = fallocate(fd, 0, 0, 10000);
    if (r && errno == EOPNOTSUPP) ftruncate(fd, 10000), r = 0;
    fstat(fd, &st);
    P("r %d size %ld\n", r, (long)st.st_size);
    R(fallocate(fd, 0, 0, 0));
    R(fallocate(fd, 0, -1, 10));
    R(posix_fallocate(fd, 0, 100));
}

// open flags, read/write/seek, sparse files, bad pointers, sendfile and friends.
#include "vfs_t.h"
static char big[1 << 20], back[1 << 20];
static uint32_t sum(const char *p, size_t n) { uint32_t h = 2166136261u; while (n--) h = (h ^ (unsigned char)*p++) * 16777619u; return h; }
int main(void) {
    begin("vfs_io");
    struct stat s; int fd, fd2; char b[64];
    put("f", "0123456789"); C(mkdir("d", 0755)); C(symlink("f", "lf")); C(symlink("nope", "lx")); C(symlink("d", "ld"));
    // open flags
    O("open none", "no", O_RDONLY, 0); O("excl exists", "f", O_CREAT | O_EXCL | O_RDWR, 0644); O("excl dangling", "lx", O_CREAT | O_EXCL | O_RDWR, 0644); O("excl link", "lf", O_CREAT | O_EXCL | O_RDWR, 0644);
    O("creat dangling", "lx", O_CREAT | O_RDWR, 0644); st("nope", "nope"); O("nofollow", "lf", O_NOFOLLOW | O_RDONLY, 0); O("nofollow file", "f", O_NOFOLLOW, 0); O("nofollow dirlink dir", "ld", O_NOFOLLOW | O_DIRECTORY, 0); O("nofollow dirlink slash", "ld/", O_NOFOLLOW | O_DIRECTORY, 0);
    O("dir wronly", "d", O_WRONLY, 0); O("dir rdwr", "d", O_RDWR, 0); O("dir creat", "d", O_CREAT, 0644); O("dir creat excl", "d", O_CREAT | O_EXCL, 0644); O("dir trunc", "d", O_TRUNC, 0); O("dir creat|directory", "d", O_CREAT | O_DIRECTORY, 0644);
    O("directory on file", "f", O_DIRECTORY, 0); O("file slash", "f/", O_RDONLY, 0); O("creat slash", "new/", O_CREAT | O_WRONLY, 0644); O("creat exists slash", "f/", O_CREAT | O_WRONLY, 0644); O("creat no parent", "no/x", O_CREAT | O_WRONLY, 0644); O("creat dot", ".", O_CREAT, 0644);
    O("tmpfile no write", ".", O_TMPFILE | O_RDONLY, 0600); O("mode both", "f", 3, 0); st("f", "f");
    fd = C(open("m", O_CREAT | O_RDWR | O_EXCL, 0)); R("write to mode 0", write(fd, "abc", 3)); st("m", "m"); close(fd);
    fd = C(open("m2", O_CREAT | O_WRONLY, 07777)); C(fstat(fd, &s)); S("creat mode", "%04o", s.st_mode & 07777); close(fd);
    // access mode checks
    fd = C(open("f", O_WRONLY)); R("read wronly", read(fd, b, 1)); R("pread wronly", pread(fd, b, 1, 0)); close(fd);
    fd = C(open("f", O_RDONLY)); R("write rdonly", write(fd, "x", 1)); R("ftruncate rdonly", ftruncate(fd, 0)); R("read bad ptr", syscall(SYS_read, fd, (void *)8, 4)); R("read kernel ptr", syscall(SYS_read, fd, (void *)0xffff800000000000ul, 4));
    R("pos after fault", lseek(fd, 0, SEEK_CUR)); R("read rodata", syscall(SYS_read, fd, (void *)"rodata", 4)); R("read zero bad ptr", syscall(SYS_read, fd, (void *)8, 0)); R("read past", (lseek(fd, 100, SEEK_SET), read(fd, b, 4)));
    char *two = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); C(munmap(two + 4096, 4096)); C(lseek(fd, 0, SEEK_SET));
    R("read partial fault", read(fd, two + 4093, 10)); R("pos partial", lseek(fd, 0, SEEK_CUR)); close(fd);
    fd = C(open("w", O_CREAT | O_RDWR | O_TRUNC, 0644)); memset(two, 'z', 4096); R("write bad ptr", syscall(SYS_write, fd, (void *)8, 4)); C(fstat(fd, &s)); S("size after bad write", "%ld", (long)s.st_size); close(fd);
    // seek
    fd = C(open("f", O_RDWR)); R("seek end", lseek(fd, 0, SEEK_END)); R("seek neg", lseek(fd, -1, SEEK_SET)); R("seek cur neg", lseek(fd, -11, SEEK_CUR)); R("seek cur", lseek(fd, -4, SEEK_CUR)); R("read tail", read(fd, b, 64)); R("read eof", read(fd, b, 64)); R("seek whence", lseek(fd, 0, 9));
    R("seek data", lseek(fd, 0, SEEK_DATA)); R("seek hole", lseek(fd, 0, SEEK_HOLE)); R("seek data past", lseek(fd, 10, SEEK_DATA)); R("seek big", lseek(fd, 1L << 40, SEEK_SET)); R("read far", read(fd, b, 1)); R("pread neg", pread(fd, b, 1, -1)); R("pwrite neg", pwrite(fd, b, 1, -1));
    R("pwrite", pwrite(fd, "AB", 2, 2)); R("pos kept", lseek(fd, 0, SEEK_CUR)); S("content", "%s", get("f")); R("read dir", (fd2 = C(open("d", O_RDONLY)), read(fd2, b, 1))); R("lseek dir", lseek(fd2, 0, SEEK_CUR)); R("pread dir", pread(fd2, b, 1, 0)); R("ftruncate dir", ftruncate(fd2, 0)); R("fsync dir", fsync(fd2)); R("fdatasync dir", fdatasync(fd2)); close(fd2); close(fd);
    // append
    fd = C(open("a", O_CREAT | O_RDWR | O_APPEND, 0644)); C(write(fd, "one", 3)); C(lseek(fd, 0, SEEK_SET)); C(write(fd, "two", 3)); R("append pos", lseek(fd, 0, SEEK_CUR)); R("append pwrite", pwrite(fd, "X", 1, 0)); S("append", "%s", get("a")); close(fd);
    // sparse and truncate
    fd = C(open("sp", O_CREAT | O_RDWR, 0644)); R("sparse write", pwrite(fd, "end", 3, 3000000)); C(fstat(fd, &s)); S("sparse", "size=%ld small=%d", (long)s.st_size, s.st_blocks < 100); R("hole read", pread(fd, b, 8, 1500000)); S("hole zero", "%d", !memcmp(b, "\0\0\0\0\0\0\0\0", 8));
    R("ftruncate down", ftruncate(fd, 5)); R("ftruncate up", ftruncate(fd, 9000)); C(pread(fd, b, 9, 4090) - 9 ? -1 : 0); S("zero tail", "%d", !memcmp(b, "\0\0\0\0\0\0\0\0", 8)); C(pwrite(fd, "abcdefgh", 8, 4092)); C(ftruncate(fd, 4094)); C(ftruncate(fd, 4100)); C(pread(fd, b, 8, 4092)); S("cut then grow", "%c%c %d%d%d", b[0], b[1], b[2], b[3], b[7]); R("ftruncate neg", ftruncate(fd, -1)); close(fd);
    // big data through unaligned buffers
    for (size_t i = 0; i < sizeof big; i++) big[i] = (char)(i * 2654435761u >> 24);
    fd = C(open("big", O_CREAT | O_RDWR | O_TRUNC, 0644)); R("write big", write(fd, big + 1, sizeof big - 1)); C(lseek(fd, 0, SEEK_SET)); R("read big", read(fd, back + 3, sizeof back - 3)); S("big same", "%d", !memcmp(back + 3, big + 1, sizeof back - 3));
    C(pwrite(fd, big + 7, 10001, 12345)); C(pread(fd, back, 20000, 10000)); S("overlay", "%08x", sum(back, 20000));
    // vectors
    struct iovec v[4] = {{"ab", 2}, {NULL, 0}, {"cde", 3}, {"", 0}}; fd2 = C(open("v", O_CREAT | O_RDWR | O_TRUNC, 0644)); R("writev", writev(fd2, v, 4)); R("writev 0", writev(fd2, v, 0)); R("writev -1", writev(fd2, v, -1)); R("writev 1025", writev(fd2, v, 1025)); R("writev bad iov", syscall(SYS_writev, fd2, 8, 1));
    struct iovec n[2] = {{b, 2}, {b + 10, (size_t)-1}}; R("readv neg len", readv(fd2, n, 2)); C(lseek(fd2, 0, SEEK_SET)); struct iovec w[2] = {{b, 2}, {b + 10, 9}}; R("readv", readv(fd2, w, 2)); S("readv data", "%.2s %.3s", b, b + 10); R("preadv", preadv(fd2, w, 2, 1)); R("pwritev", pwritev(fd2, v, 1, 4)); S("v", "%s", get("v"));
    struct iovec pf[2] = {{"good", 4}, {(void *)8, 4}}; C(ftruncate(fd2, 0)); C(lseek(fd2, 0, SEEK_SET)); OK("writev half bad", writev(fd2, pf, 2)); close(fd2);
    // sendfile
    int out = C(open("sf", O_CREAT | O_RDWR | O_TRUNC, 0644)); C(lseek(fd, 5, SEEK_SET)); R("sendfile", sendfile(out, fd, NULL, 100000)); R("sendfile in pos", lseek(fd, 0, SEEK_CUR)); off_t off = 1000; R("sendfile off", sendfile(out, fd, &off, 5000)); S("off", "%ld", (long)off); R("in pos kept", lseek(fd, 0, SEEK_CUR));
    C(lseek(fd, 0, SEEK_END)); R("sendfile eof", sendfile(out, fd, NULL, 10)); C(fstat(out, &s)); S("sf size", "%ld", (long)s.st_size); C(pread(out, back, 105000, 0)); S("sf sum", "%08x", sum(back, 105000)); int ap = C(open("a", O_WRONLY | O_APPEND)); R("sendfile append", sendfile(ap, fd, NULL, 1)); close(ap); int ro = C(open("f", O_RDONLY)); R("sendfile to rdonly", sendfile(ro, fd, NULL, 1));
    int p[2]; C(pipe(p)); R("sendfile from pipe", sendfile(out, p[0], NULL, 1)); C(lseek(ro, 0, SEEK_SET)); R("sendfile to pipe", sendfile(p[1], ro, NULL, 10)); R("pipe got", read(p[0], b, 64)); S("pipe data", "%.10s", b);
    off = 0; loff_t o2 = 0; R("copy_file_range", syscall(SYS_copy_file_range, fd, &off, out, &o2, 3000, 0)); R("cfr flags", syscall(SYS_copy_file_range, fd, &off, out, &o2, 1, 1)); R("cfr pipe", syscall(SYS_copy_file_range, p[0], 0, out, 0, 1, 0));
    // pipes and bad fds
    R("lseek pipe", lseek(p[0], 0, SEEK_CUR)); R("pread pipe", pread(p[0], b, 1, 0)); R("fsync pipe", fsync(p[0])); R("write read end", write(p[0], b, 1)); R("read write end", read(p[1], b, 1)); R("ftruncate pipe", ftruncate(p[1], 0));
    R("read bad fd", read(77, b, 1)); R("close bad fd", close(77)); R("read -1", read(-1, b, 1)); R("fstat bad", fstat(77, &s)); R("fsync bad", fsync(77)); R("lseek bad", lseek(77, 0, 0)); R("ioctl file", ioctl(fd, TIOCGWINSZ, b)); R("ioctl bad fd", ioctl(77, TIOCGWINSZ, b)); int av; C(lseek(ro, 4, SEEK_SET)); R("FIONREAD file", ioctl(ro, FIONREAD, &av)); S("avail", "%d", av);
    // O_PATH
    int pa = C(open("f", O_PATH)); R("path read", read(pa, b, 1)); R("path fstat", fstat(pa, &s)); R("path fchmod", syscall(SYS_fchmod, pa, 0600)); R("path ioctl", ioctl(pa, FIONREAD, &av)); R("path fsync", fsync(pa)); R("path dup", (av = dup(pa)) < 0 ? -1 : 0); close(av); R("path getfl", fcntl(pa, F_GETFL)); close(pa); pa = C(open("lf", O_PATH | O_NOFOLLOW)); C(fstat(pa, &s)); S("path link", "%c", type_of(s.st_mode)); R("readlinkat empty", readlinkat(pa, "", b, 9)); close(pa); pa = C(open("d", O_PATH)); R("path openat", (av = openat(pa, "../f", O_RDONLY)) < 0 ? -1 : 0); R("path fchdir", fchdir(pa)); C(chdir("..")); R("path getdents", syscall(SYS_getdents64, pa, back, 1000));
    // fallocate, fadvise, sync family
    R("fallocate", syscall(SYS_fallocate, out, 0, 0, 200000)); C(fstat(out, &s)); S("fallocate size", "%ld", (long)s.st_size); R("fallocate keep", syscall(SYS_fallocate, out, 1, 0, 300000)); C(fstat(out, &s)); S("keep size", "%ld", (long)s.st_size); R("fallocate bad", syscall(SYS_fallocate, out, 0, -1L, 1L)); R("fallocate zero", syscall(SYS_fallocate, out, 0, 0, 0)); R("fallocate pipe", syscall(SYS_fallocate, p[1], 0, 0, 1)); R("fallocate rdonly", syscall(SYS_fallocate, ro, 0, 0, 1));
    R("fadvise", posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL)); R("fadvise bad", syscall(SYS_fadvise64, fd, 0, 0, 99)); R("fadvise pipe", syscall(SYS_fadvise64, p[0], 0, 0, 0)); R("sync_file_range", syscall(SYS_sync_file_range, fd, 0, 0, 2)); R("syncfs", syscall(SYS_syncfs, fd)); R("fsync", fsync(fd)); R("fdatasync", fdatasync(fd));
    fd2 = C(open("ds", O_CREAT | O_WRONLY | O_SYNC, 0644)); R("O_SYNC write", write(fd2, "sync", 4)); close(fd2); st("ds", "ds");
    // unlinked but open
    fd2 = C(open("gone", O_CREAT | O_RDWR, 0644)); C(write(fd2, "still", 5)); C(unlink("gone")); C(fstat(fd2, &s)); S("unlinked nlink", "%d", (int)s.st_nlink); R("unlinked write", write(fd2, " here", 5)); R("unlinked pread", pread(fd2, b, 64, 0)); S("unlinked data", "%.10s", b); R("unlinked trunc", ftruncate(fd2, 3)); O("unlinked name", "gone", O_RDONLY, 0); close(fd2);
    // shared file position across fork and dup
    fd2 = C(open("f", O_RDONLY)); if (!fork()) { read(fd2, b, 3); _exit(0); } wait(0); R("pos after child", lseek(fd2, 0, SEEK_CUR)); int d2 = dup(fd2); C(read(d2, b, 2)); R("pos after dup read", lseek(fd2, 0, SEEK_CUR)); close(d2); close(fd2);
    // mapped write is seen by read
    fd2 = C(open("mm", O_CREAT | O_RDWR | O_TRUNC, 0644)); C(ftruncate(fd2, 8192)); char *m = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd2, 0); C((long)m); memcpy(m + 4094, "span", 4); R("read mapped", pread(fd2, b, 4, 4094)); S("mapped data", "%.4s", b); C(pwrite(fd2, "WXYZ", 4, 4094)); S("write seen in map", "%.4s", m + 4094); R("msync", msync(m, 8192, MS_SYNC)); R("read into own map", pread(fd2, m, 4096, 4096)); S("own map", "%.2s", m); C(munmap(m, 8192)); close(fd2);
    R("statfs", (statfs(".", (void *)big), statfs("no", (void *)big))); struct statfs sf; C(statfs(".", &sf)); S("statfs sane", "%d %ld %d", sf.f_bsize == 4096, (long)sf.f_namelen, sf.f_blocks >= sf.f_bfree && sf.f_bfree >= sf.f_bavail); R("fstatfs bad", fstatfs(77, &sf));
    struct { uint32_t mask, blk; uint64_t attr; uint32_t nlink, uid, gid; uint16_t mode; char rest[256 - 30]; } sx; R("statx", syscall(SYS_statx, AT_FDCWD, "f", 0, 0x7ff, &sx)); S("statx fields", "%x %u %o", sx.mask & 0x7ff, sx.nlink, sx.mode);
    return finish();
}

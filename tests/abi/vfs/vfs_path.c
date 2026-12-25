// Path resolution and the errno of every path-taking syscall.
#include "vfs_t.h"
int main(void) {
    begin("vfs_path");
    static char big[5000], comp[300], buf[5000];
    C(mkdir("d", 0755)); C(mkdir("d/sub", 0755)); put("f", "file\n"); put("d/in", "inner\n");
    C(symlink("f", "lf")); C(symlink("d", "ld")); C(symlink("nowhere", "lx")); C(symlink("loop", "loop"));
    C(symlink("lb", "la")); C(symlink("la", "lb")); C(symlink("d/", "lds")); C(symlink("../f", "d/up"));
    // empty, long and missing names
    R("stat empty", syscall(SYS_stat, "", buf));
    memset(comp, 'n', 255); comp[255] = 0;
    R("mkdir name255", mkdir(comp, 0755)); R("rmdir name255", rmdir(comp));
    memset(comp, 'n', 256); comp[256] = 0;
    R("mkdir name256", mkdir(comp, 0755)); R("stat name256", syscall(SYS_stat, comp, buf));
    for (int i = 0; i < 4094; i += 2) memcpy(big + i, "./", 2);
    big[4094] = 'f'; big[4095] = 0;
    R("stat path4095", syscall(SYS_stat, big, buf));
    big[4094] = '/'; big[4095] = 'f'; big[4096] = 0;
    R("stat path4096", syscall(SYS_stat, big, buf));
    R("stat bad ptr", syscall(SYS_stat, (char *)8, buf)); R("stat bad out", syscall(SYS_stat, "f", (void *)8));
    R("stat kernel ptr", syscall(SYS_stat, (char *)0xffff800000000000ul, buf));
    // walking through things
    R("stat f/x", syscall(SYS_stat, "f/x", buf)); R("stat f/", syscall(SYS_stat, "f/", buf)); R("stat f/.", syscall(SYS_stat, "f/.", buf));
    R("stat d/", syscall(SYS_stat, "d/", buf)); R("stat d//sub/../in", syscall(SYS_stat, "d//sub/../in", buf));
    R("stat no/x", syscall(SYS_stat, "no/x", buf)); R("stat no/..", syscall(SYS_stat, "no/..", buf));
    R("stat lf", syscall(SYS_stat, "lf", buf)); R("stat lf/", syscall(SYS_stat, "lf/", buf)); R("stat lx", syscall(SYS_stat, "lx", buf));
    R("stat loop", syscall(SYS_stat, "loop", buf)); R("stat la", syscall(SYS_stat, "la", buf)); R("stat la/x", syscall(SYS_stat, "la/x", buf));
    R("lstat loop", syscall(SYS_lstat, "loop", buf)); R("lstat loop/", syscall(SYS_lstat, "loop/", buf)); R("lstat ld/", syscall(SYS_lstat, "ld/", buf));
    R("stat ld/in", syscall(SYS_stat, "ld/in", buf)); R("stat lds", syscall(SYS_stat, "lds", buf)); R("stat d/up", syscall(SYS_stat, "d/up", buf));
    R("lstat lf/", syscall(SYS_lstat, "lf/", buf));
    st("lstat lf", "lf"); st("lstat ld slash", "ld/"); { struct stat r1, r2; C(stat("/", &r1)); C(lstat("/../..", &r2)); S("root dotdot", "%d", r1.st_ino == r2.st_ino && r1.st_dev == r2.st_dev); }
    for (int i = 0; i < 41; i++) { char a[16], b[16]; sprintf(a, "c%d", i); sprintf(b, i ? "c%d" : "f", i - 1); C(symlink(b, a)); }
    R("40 links", syscall(SYS_stat, "c39", buf)); R("41 links", syscall(SYS_stat, "c40", buf));
    // creating names
    R("mkdir exists", mkdir("d", 0755)); R("mkdir over file", mkdir("f", 0755)); R("mkdir over dangling", mkdir("lx", 0755));
    R("mkdir slash", mkdir("m1/", 0755)); R("mkdir dangling slash", mkdir("lx/", 0755)); st("nowhere", "nowhere"); rmdir("nowhere");
    R("mkdir no parent", mkdir("no/x", 0755)); R("mkdir under file", mkdir("f/x", 0755)); R("mkdir dot", mkdir(".", 0755));
    R("mkdir dotdot", mkdir("..", 0755)); R("mkdir d/.", mkdir("d/.", 0755)); R("mkdir new/.", mkdir("new/.", 0755)); R("mkdir /", mkdir("/", 0755)); R("mkdir empty", mkdir("", 0755));
    R("symlink exists", symlink("x", "f")); R("symlink empty target", symlink("", "se")); R("symlink slash", symlink("x", "sn/")); R("symlink dir slash", symlink("x", "d/"));
    R("symlink dot", symlink("x", "."));
    memset(big, 't', 4095); big[4095] = 0;
    R("symlink 4095", symlink(big, "long")); st("long", "long"); R("readlink long", readlink("long", buf, sizeof buf)); R("stat long", syscall(SYS_stat, "long", buf));
    memset(big, 't', 4096); big[4096] = 0; R("symlink 4096", symlink(big, "long2"));
    memset(big, 't', 200); big[200] = 0; R("symlink 200", symlink(big, "mid")); R("readlink mid", readlink("mid", buf, sizeof buf)); S("mid same", "%d", !memcmp(big, buf, 200));
    R("readlink short", readlink("lf", buf, 1)); R("readlink file", readlink("f", buf, 10)); R("readlink dir", readlink("d", buf, 10)); R("readlink zero", readlink("lf", buf, 0));
    R("readlink slash", readlink("ld/", buf, 10)); R("readlink none", readlink("no", buf, 10));
    R("link", link("f", "h")); st("f after link", "f"); R("link exists", link("f", "h")); R("link dir", link("d", "dh")); R("link symlink", link("lf", "hl")); st("hl", "hl");
    R("linkat follow", linkat(AT_FDCWD, "lf", AT_FDCWD, "hf", AT_SYMLINK_FOLLOW)); st("hf", "hf"); R("linkat bad flag", linkat(AT_FDCWD, "f", AT_FDCWD, "q", 1));
    R("link to slash", link("f", "q/")); R("link from slash", link("f/", "q")); R("link none", link("no", "q"));
    R("mknod fifo", mknod("ff", S_IFIFO | 0666, 0)); st("ff", "ff"); R("mknod chr", mknod("cn", S_IFCHR | 0600, makedev(1, 3))); st("cn", "cn");
    R("mknod reg", mknod("rn", 0600, 0)); st("rn", "rn"); R("mknod dir", mknod("dn", S_IFDIR | 0755, 0)); R("mknod exists", mknod("f", 0600, 0)); R("mknod slash", mknod("zz/", 0600, 0));
    // removing names
    R("unlink dir", unlink("d")); R("unlink dir slash", unlink("d/")); R("unlink file slash", unlink("f/")); R("unlink none", unlink("no")); R("unlink none slash", unlink("no/"));
    R("unlink dot", unlink(".")); R("unlink dotdot", unlink("..")); R("unlink link slash", unlink("lf/")); R("unlink link", unlink("lf")); R("unlink dirlink slash", unlink("ld/")); st("f kept", "f");
    R("rmdir nonempty", rmdir("d")); R("rmdir file", rmdir("f")); R("rmdir dot", rmdir(".")); R("rmdir d/sub/.", rmdir("d/sub/.")); R("rmdir d/sub/..", rmdir("d/sub/.."));
    R("rmdir link", rmdir("ld")); R("rmdir link slash", rmdir("ld/")); R("rmdir slash", rmdir("m1/")); R("rmdir root", rmdir("/")); R("rmdir none", rmdir("no"));
    R("unlinkat dir", unlinkat(AT_FDCWD, "d/sub", AT_REMOVEDIR)); R("unlinkat flag", unlinkat(AT_FDCWD, "f", 1));
    // *at with a real dirfd
    int dfd = C(open("d", O_RDONLY | O_DIRECTORY)), ffd = C(open("f", O_RDONLY));
    R("mkdirat", mkdirat(dfd, "a", 0755)); R("fstatat", fstatat(dfd, "a", (void *)buf, 0)); R("at bad fd", mkdirat(99, "a", 0755)); R("at file fd", mkdirat(ffd, "a", 0755));
    snprintf(big, sizeof big, "%s/d/b", workdir); R("at abs ignores fd", mkdirat(99, big, 0755)); st("d/b", "d/b");
    R("fstatat empty", fstatat(ffd, "", (void *)buf, 0)); R("fstatat AT_EMPTY_PATH", fstatat(ffd, "", (void *)buf, AT_EMPTY_PATH)); R("fstatat bad flag", fstatat(ffd, "", (void *)buf, 0x40000000));
    R("fstatat cwd empty", fstatat(AT_FDCWD, "", (void *)buf, AT_EMPTY_PATH)); R("symlinkat", symlinkat("a", dfd, "s")); R("readlinkat", readlinkat(dfd, "s", buf, 9));
    R("openat none", openat(dfd, "no", O_RDONLY)); R("faccessat", faccessat(dfd, "a", F_OK, 0));
    // access, chmod, chown, times
    R("access f R", access("f", R_OK)); R("access f X", access("f", X_OK)); R("access d X", access("d", X_OK)); R("access bad mode", access("f", 8)); R("access none", access("no", F_OK)); R("access dangling", access("lx", F_OK));
    R("chmod", chmod("f", 04751)); st("chmod f", "f"); R("access f X now", access("f", X_OK)); R("chmod type bits", chmod("f", 0100640)); st("chmod f2", "f"); R("fchmod", fchmod(ffd, 0600)); st("fchmod f", "f");
    R("chown", chown("f", 5, 6)); st("chown f", "f"); R("chown -1", chown("f", -1, 7)); st("chown f2", "f"); R("lchown", lchown("lx", 8, 9)); st("lchown lx", "lx"); R("fchown", fchown(ffd, 0, 0)); R("chown none", chown("no", 0, 0));
    struct timespec ts[2] = {{1000, 5}, {2000, 7}}; struct stat s;
    R("utimensat", utimensat(AT_FDCWD, "f", ts, 0)); C(stat("f", &s)); S("times", "%ld.%ld %ld.%ld", (long)s.st_atim.tv_sec, s.st_atim.tv_nsec, (long)s.st_mtim.tv_sec, s.st_mtim.tv_nsec);
    ts[0].tv_nsec = UTIME_OMIT; ts[1].tv_nsec = UTIME_NOW; R("utime omit/now", utimensat(AT_FDCWD, "f", ts, 0)); C(stat("f", &s)); S("times2", "%ld %d", (long)s.st_atim.tv_sec, s.st_mtim.tv_sec > 1000000000);
    ts[0].tv_nsec = 1000000000; R("utime bad nsec", utimensat(AT_FDCWD, "f", ts, 0)); R("futimens", futimens(ffd, NULL)); R("utime nofollow", utimensat(AT_FDCWD, "lx", NULL, AT_SYMLINK_NOFOLLOW)); R("utime dangling", utimensat(AT_FDCWD, "lx", NULL, 0));
    R("truncate dir", truncate("d", 0)); R("truncate none", truncate("no", 0)); R("truncate neg", truncate("f", -1)); R("truncate", truncate("f", 10000)); st("truncate f", "f");
    // cwd
    R("chdir file", chdir("f")); R("chdir none", chdir("no")); R("chdir d", chdir("d")); C(getcwd(buf, sizeof buf) ? 0 : -1); S("cwd", "%s", buf + strlen(workdir));
    R("getcwd small", syscall(SYS_getcwd, buf, 3)); R("getcwd len", syscall(SYS_getcwd, buf, 4096) - (long)strlen(workdir)); R("fchdir file", fchdir(ffd)); R("chdir ..", chdir("..")); R("fchdir", fchdir(dfd)); C(getcwd(buf, sizeof buf) ? 0 : -1); S("cwd2", "%s", buf + strlen(workdir));
    C(rename("../d", "../moved")); C(getcwd(buf, sizeof buf) ? 0 : -1); S("cwd after rename", "%s", buf + strlen(workdir));
    C(chdir("a")); R("rmdir cwd", rmdir("../a")); R("getcwd gone", syscall(SYS_getcwd, buf, 4096)); O("open . gone", ".", O_RDONLY, 0); O("creat in gone", "x", O_CREAT | O_WRONLY, 0644); R("chdir .. gone", chdir("..")); C(getcwd(buf, sizeof buf) ? 0 : -1); S("cwd3", "%s", buf + strlen(workdir));
    C(chdir(".."));
    // rename
    put("r1", "one"); put("r2", "two"); C(mkdir("D1", 0755)); C(mkdir("D2", 0755)); C(mkdir("D3", 0755)); C(mkdir("D3/k", 0755)); C(symlink("D1", "lD"));
    R("rename file", rename("r1", "r3")); R("rename over", rename("r3", "r2")); S("r2", "%s", get("r2")); R("rename none", rename("no", "x"));
    R("rename self", rename("r2", "r2")); C(link("r2", "r4")); R("rename same inode", rename("r2", "r4")); st("r2 kept", "r2"); unlink("r4");
    R("rename file->dir", rename("r2", "D1")); R("rename dir->file", rename("D1", "r2")); R("rename dir->nonempty", rename("D1", "D3")); R("rename dir->empty", rename("D1", "D2")); st("D2", "D2"); st("D1", "D1");
    R("rename into self", rename("D3", "D3/k/x")); R("rename onto ancestor", rename("D3/k", "D3")); R("rename file slash", rename("r2", "r5/")); R("rename file/ ->", rename("r2/", "r5")); R("rename dir slash", rename("D2/", "D4/")); st("D4", "D4");
    R("rename dot", rename(".", "x")); R("rename to dot", rename("D4", ".")); R("rename dotdot", rename("D4/..", "x")); R("rename to /", rename("D4", "/")); R("rename link", rename("lD", "lE")); st("lE", "lE");
    R("rename dir up", rename("D3/k", "k")); st("D3 nlink", "D3"); R("rename dir over symlink", rename("k", "lE"));
    R("renameat2 noreplace", syscall(SYS_renameat2, AT_FDCWD, "r2", AT_FDCWD, "f", 1)); put("e1", "E1"); C(mkdir("e2", 0755)); R("renameat2 exchange", syscall(SYS_renameat2, AT_FDCWD, "e1", AT_FDCWD, "e2", 2)); st("e1", "e1"); st("e2", "e2");
    R("renameat2 exchange none", syscall(SYS_renameat2, AT_FDCWD, "e1", AT_FDCWD, "no", 2)); R("renameat2 both", syscall(SYS_renameat2, AT_FDCWD, "e1", AT_FDCWD, "e2", 3)); R("renameat2 bad", syscall(SYS_renameat2, AT_FDCWD, "e1", AT_FDCWD, "e2", 8));
    R("rename to proc", rename("r2", "/proc/x")); R("link to proc", link("r2", "/proc/x")); R("rmdir proc", rmdir("/proc")); R("rename proc", rename("/proc", "/procx"));
    st("workdir", ".");
    // umask
    umask(077); C(mkdir("u1", 0777)); st("umask dir", "u1"); put("u2", ""); st("umask file", "u2"); R("umask ret", umask(022)); C(mkdir("u3", 01777)); st("sticky dir", "u3"); R("umask mask", (umask(07777), umask(022)));
    return finish();
}

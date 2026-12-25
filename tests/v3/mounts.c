/* What mounts, tmpfs and pivot_root do, one line for each step. mounts.sh runs this on Linux and on Ondol and
 * compares the lines. Everything happens in a mount namespace of its own, below the directory argv[1]. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static char base[256];
static int step;

#define SAY(...) (printf("%03d ", ++step), printf(__VA_ARGS__), putchar('\n'), fflush(stdout))
/* The result of a call: a small number, or the name of the error. */
#define TRY(call) do { errno = 0; long r_ = (long)(call); \
	SAY("%s = %s", #call, r_ == -1 ? strerrorname(errno) : "ok"); } while (0)

static const char *strerrorname(int e)
{
	static char other[16];
	static const struct { int e; const char *n; } names[] = {
#define N(x) { x, #x }
		N(EPERM), N(ENOENT), N(EBADF), N(EACCES), N(EBUSY), N(EEXIST), N(EXDEV), N(ENODEV), N(ENOTDIR), N(EISDIR),
		N(EINVAL), N(ETXTBSY), N(EFBIG), N(ENOSPC), N(EROFS), N(ELOOP), N(ENOTEMPTY), N(ENOTBLK), N(ECONNREFUSED),
		N(EADDRINUSE), N(ENXIO), N(ENAMETOOLONG), N(EFAULT), N(EOPNOTSUPP), N(EMLINK) };
	for (size_t i = 0; i < sizeof names / sizeof *names; i++)
		if (names[i].e == e)
			return names[i].n;
	snprintf(other, sizeof other, "%d", e);
	return other;
}

static int put(const char *name, const char *text)
{
	int fd = open(name, O_CREAT | O_TRUNC | O_WRONLY, 0644);
	if (fd < 0)
		return -1;
	ssize_t n = write(fd, text, strlen(text));
	return close(fd) || n != (ssize_t)strlen(text) ? -1 : 0;
}

static const char *get(const char *name)
{
	static char buf[4][256];
	static int turn;
	char *b = buf[turn++ % 4];
	int fd = open(name, O_RDONLY);
	if (fd < 0)
		return strerrorname(errno);
	ssize_t n = read(fd, b, 255);
	close(fd);
	b[n < 0 ? 0 : n] = 0;
	return b;
}

static void ls(const char *dir)
{
	char line[1024] = "";
	struct dirent **list;
	int n = scandir(dir, &list, NULL, alphasort);
	for (int i = 0; i < n; i++)
		if (list[i]->d_name[0] != '.' && strcmp(list[i]->d_name, "lost+found"))
			snprintf(line + strlen(line), sizeof line - strlen(line), " %s:%d", list[i]->d_name, list[i]->d_type);
	SAY("ls %s:%s", dir, n < 0 ? strerrorname(errno) : line);
}

static void show(const char *name)
{
	struct stat s;
	if (lstat(name, &s))
		SAY("%s: %s", name, strerrorname(errno));
	else
		SAY("%s: mode %o links %d size %ld blocks %ld of %d:%d", name, s.st_mode, (int)s.st_nlink,
		    S_ISDIR(s.st_mode) ? -1L : (long)s.st_size, S_ISDIR(s.st_mode) ? -1L : (long)s.st_blocks, s.st_uid, s.st_gid);
}

static int same(const char *a, const char *b)
{
	struct stat s, t;
	return !stat(a, &s) && !stat(b, &t) && s.st_dev == t.st_dev && s.st_ino == t.st_ino;
}

/* The mounts below the base directory, without numbers. */
static void table(void)
{
	char line[1024], at[512], opt[256], type[64], what[256], root[512];
	FILE *f = fopen("/proc/self/mountinfo", "r");
	while (f && fgets(line, sizeof line, f)) {
		if (sscanf(line, "%*d %*d %*s %511s %511s %255s - %63s %255s", root, at, opt, type, what) != 5)
			continue;
		if (!strncmp(at, base, strlen(base))) {
			char *p = strstr(opt, ",relatime");
			if (p)
				memmove(p, p + 9, strlen(p + 9) + 1);
			int disk = strcmp(type, "tmpfs") && strcmp(type, "proc");
			char *r = strstr(root, "/mt/");
			SAY("mounted %s on %s %s %s %s", disk && r ? r : disk ? "?" : root, at + strlen(base), opt, disk ? "disk" : type, disk ? "" : what);
		}
	}
	if (f)
		fclose(f);
}

static void in_child(void (*f)(void))
{
	int st;
	fflush(stdout);
	pid_t p = fork();
	if (!p) {
		f();
		fflush(stdout);
		_exit(0);
	}
	waitpid(p, &st, 0);
	step += 100;
	step -= step % 100;
	if (st)
		SAY("child ended with %x", st);
}

static void files(void)
{
	char buf[8192];
	struct stat s;
	SAY("tmpfs files");
	TRY(mount("some", "t", "tmpfs", MS_NOSUID, "size=1m,mode=750,nr_inodes=40"));
	show("t");
	TRY(put("t/a", "hello"));
	show("t/a");
	SAY("a: %s", get("t/a"));
	TRY(mkdir("t/d", 0755));
	TRY(mkdir("t/d/e", 0700));
	show("t");
	show("t/d");
	TRY(symlink("d/e", "t/l"));
	show("t/l");
	TRY(put("t/l/x", "deep"));
	SAY("x: %s", get("t/d/e/x"));
	TRY(link("t/a", "t/d/b"));
	show("t/a");
	TRY(link("t/d", "t/dd"));
	TRY(link("t/a", "disk/b"));
	TRY(rename("t/a", "disk/b"));
	TRY(rename("t/d", "t/d/e/f"));
	TRY(rename("t/d/e", "t/d"));
	TRY(rename("t/a", "t/d"));
	TRY(rename("t/d", "t/a"));
	TRY(rename("t/a", "t/d/b"));
	TRY(access("t/a", F_OK));
	TRY(rename("t/a", "t/c"));
	TRY(rename("t/d/b", "t/d/b2"));
	TRY(rename("t/d/b2", "t/a"));
	show("t/a");
	TRY(mkdir("t/z", 0755));
	TRY(rename("t/z", "t/d"));
	TRY(rename("t/d/e", "t/z"));
	show("t/d");
	show("t");
	TRY(syscall(SYS_renameat2, AT_FDCWD, "t/z", AT_FDCWD, "t/a", 2));
	ls("t");
	show("t/a");
	TRY(syscall(SYS_renameat2, AT_FDCWD, "t/z", AT_FDCWD, "t/a", 2));
	TRY(syscall(SYS_renameat2, AT_FDCWD, "t/z", AT_FDCWD, "t/a", 1));
	TRY(rmdir("t/z"));
	TRY(unlink("t/z"));
	TRY(unlink("t/z/x"));
	TRY(rmdir("t/z"));
	TRY(rmdir("t/a"));
	TRY(rmdir("t/none"));
	TRY(unlink("t/none"));
	TRY(rmdir("t/d/."));
	TRY(mkdir("t/d", 0755));
	TRY(mkdir("t/none/d", 0755));
	TRY(mknod("t/fifo", S_IFIFO | 0600, 0));
	TRY(mknod("t/null", S_IFCHR | 0666, makedev(1, 3)));
	TRY(put("t/null", "gone"));
	show("t/null");
	/* holes, writing behind the end, cutting */
	int fd = open("t/h", O_CREAT | O_RDWR, 0600);
	TRY(pwrite(fd, "end", 3, 100000));
	show("t/h");
	TRY(pread(fd, buf, 4096, 96000));
	SAY("hole %d", buf[0] | buf[4000]);
	TRY(ftruncate(fd, 100001));
	TRY(ftruncate(fd, 100003));
	TRY(pread(fd, buf, 3, 100000));
	SAY("cut %d %d %d", buf[0], buf[1], buf[2]);
	TRY(fallocate(fd, 0, 0, 8192));
	/* memory of the file */
	char *m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	char *c = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	strcpy(m + 4090, "across the pages");
	SAY("private sees: %s", c + 4090);
	c[4090] = 'A';
	TRY(pread(fd, buf, 16, 4090));
	SAY("file has: %.16s", buf);
	TRY(pwrite(fd, "B", 1, 4090));
	SAY("shared %.4s private %.4s", m + 4090, c + 4090);
	TRY(msync(m, 8192, MS_SYNC));
	TRY(fsync(fd));
	/* without a name */
	TRY(unlink("t/h"));
	TRY(fstat(fd, &s));
	SAY("links %d", (int)s.st_nlink);
	TRY(pread(fd, buf, 4, 4090));
	SAY("still %.4s", buf);
	munmap(m, 8192);
	munmap(c, 8192);
	close(fd);
	/* limits */
	fd = open("t/big", O_CREAT | O_RDWR, 0600);
	long sum = 0, n;
	while ((n = write(fd, buf, sizeof buf)) > 0)
		sum += n;
	SAY("full at %ld with %s", sum / 4096 * 4096 > 900000 ? 1L : sum, n < 0 ? strerrorname(errno) : "0");
	TRY(ftruncate(fd, 0));
	TRY(write(fd, buf, sizeof buf));
	close(fd);
	unlink("t/big");
	int i;
	for (i = 0; i < 100; i++) {
		sprintf(buf, "t/d/%d", i);
		if (put(buf, "")) {
			SAY("files end with %s, %s", strerrorname(errno), i > 25 && i < 40 ? "in time" : "at the wrong time");
			break;
		}
	}
	while (i--) {
		sprintf(buf, "t/d/%d", i);
		unlink(buf);
	}
	struct statfs f;
	TRY(statfs("t", &f));
	SAY("type %lx blocks %ld files %ld flags %lx", (long)f.f_type, (long)f.f_blocks, (long)f.f_files, (long)f.f_flags & 0xf);
	/* attributes */
	TRY(chmod("t/a", 04711));
	TRY(chown("t/a", 5, 6));
	show("t/a");
	struct timespec ts[2] = { { 100, 5 }, { 200, 7 } };
	TRY(utimensat(AT_FDCWD, "t/a", ts, 0));
	stat("t/a", &s);
	SAY("times %ld.%ld %ld.%ld", (long)s.st_atim.tv_sec, s.st_atim.tv_nsec, (long)s.st_mtim.tv_sec, s.st_mtim.tv_nsec);
	TRY(truncate("t/a", 2));
	SAY("a: %s", get("t/a"));
	TRY(truncate("t/d", 2));
	TRY(open("t/a/b", O_RDONLY));
	TRY(open("t/new/", O_CREAT | O_RDWR, 0600));
	TRY(open("t/d", O_RDWR));
	TRY(open("t/a", O_DIRECTORY));
	/* a socket */
	int sk = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un sa = { AF_UNIX, "t/sock" };
	TRY(bind(sk, (void *)&sa, sizeof sa));
	TRY(listen(sk, 1));
	int c2 = socket(AF_UNIX, SOCK_STREAM, 0);
	TRY(connect(c2, (void *)&sa, sizeof sa));
	close(sk), close(c2);
	/* directories that change while they are read */
	mkdir("t/many", 0755);
	for (i = 0; i < 20; i++) {
		sprintf(buf, "t/many/f%d", i);
		put(buf, "");
	}
	DIR *d = opendir("t/many");
	struct dirent *e;
	int seen = 0;
	while ((e = readdir(d)))
		if (e->d_name[0] == 'f') {
			sprintf(buf, "t/many/%s", e->d_name);
			seen += !unlink(buf);
		}
	closedir(d);
	SAY("saw and removed %d", seen);
	TRY(rmdir("t/many"));
	ls("t");
	/* the working directory goes away */
	TRY(mkdir("t/gone", 0755));
	TRY(chdir("t/gone"));
	TRY(rmdir("../gone"));
	TRY(getcwd(buf, sizeof buf) ? 0 : -1);
	TRY(put("x", ""));
	TRY(access("..", F_OK));
	n = readlink("/proc/self/cwd", buf, sizeof buf - 1);
	buf[n] = 0;
	SAY("cwd %s", buf + strlen(base));
	TRY(chdir(base));
	table();
	TRY(umount("t"));
	ls("t");
}

static void flags(void)
{
	struct statfs f;
	SAY("read-only and other flags");
	TRY(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL));
	TRY(mkdir("disk/ro", 0755));
	TRY(mkdir("disk/ro/d", 0755));
	TRY(put("disk/ro/f", "text"));
	TRY(symlink("f", "disk/ro/l"));
	TRY(mknod("disk/ro/null", S_IFCHR | 0666, makedev(1, 3)));
	TRY(mknod("disk/ro/fifo", S_IFIFO | 0666, 0));
	TRY(mkdir("ro", 0755));
	TRY(mount("disk/ro", "ro", NULL, MS_BIND, NULL));
	SAY("same %d", same("ro/f", "disk/ro/f"));
	int w = open("ro/f", O_RDWR);
	TRY(mount("none", "ro", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
	close(w);
	TRY(mount("none", "ro", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
	TRY(put("disk/ro/f", "newer"));
	SAY("f: %s", get("ro/f"));
	TRY(open("ro/f", O_RDWR));
	TRY(open("ro/f", O_RDONLY | O_TRUNC));
	TRY(open("ro/new", O_CREAT | O_RDWR, 0600));
	TRY(open("ro/f", O_CREAT | O_RDONLY, 0600));
	TRY(open("ro/f", O_CREAT | O_EXCL | O_RDWR, 0600));
	TRY(open("ro/null", O_RDWR));
	TRY(open("ro/fifo", O_RDWR));
	TRY(mkdir("ro/new", 0755));
	TRY(mkdir("ro/d", 0755));
	TRY(mkdir("ro/new/", 0755));
	TRY(mknod("ro/new", S_IFIFO | 0600, 0));
	TRY(mknod("ro/new/", S_IFIFO | 0600, 0));
	TRY(symlink("x", "ro/new"));
	TRY(symlink("x", "ro/f"));
	TRY(link("ro/f", "ro/g"));
	TRY(link("ro/f", "ro/d"));
	TRY(link("ro/f", "disk/g"));
	TRY(link("disk/ro/f", "ro/g"));
	TRY(rename("ro/f", "ro/g"));
	TRY(rename("ro/none", "ro/g"));
	TRY(rename("ro/f", "disk/g"));
	TRY(rename("disk/ro/f", "ro/g"));
	TRY(rename("ro/.", "ro/g"));
	TRY(rename("ro/f", "ro/.."));
	TRY(unlink("ro/f"));
	TRY(unlink("ro/none"));
	TRY(unlink("ro/d"));
	TRY(unlink("ro/f/"));
	TRY(rmdir("ro/d"));
	TRY(rmdir("ro/none"));
	TRY(rmdir("ro/f"));
	TRY(rmdir("ro/."));
	TRY(rmdir("ro/d/.."));
	TRY(chmod("ro/f", 0600));
	TRY(chown("ro/f", 1, 1));
	TRY(lchown("ro/l", 1, 1));
	TRY(utimensat(AT_FDCWD, "ro/f", NULL, 0));
	TRY(truncate("ro/f", 0));
	TRY(truncate("ro/d", 0));
	TRY(truncate("ro/fifo", 0));
	TRY(access("ro/f", W_OK));
	TRY(access("ro/f", R_OK));
	TRY(access("ro/d", W_OK));
	TRY(access("ro/null", W_OK));
	TRY(faccessat(AT_FDCWD, "ro/l", W_OK, AT_SYMLINK_NOFOLLOW));
	int fd = open("ro/f", O_RDONLY);
	TRY(fchmod(fd, 0600));
	TRY(futimens(fd, NULL));
	char name[64];
	sprintf(name, "/proc/self/fd/%d", fd);
	TRY(open(name, O_RDWR));
	TRY(open(name, O_RDONLY));
	TRY(mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
	close(fd);
	struct sockaddr_un sa = { AF_UNIX, "ro/sock" };
	TRY(bind(socket(AF_UNIX, SOCK_STREAM, 0), (void *)&sa, sizeof sa));
	TRY(statfs("ro", &f));
	SAY("flags %lx", (long)f.f_flags & 0xf);
	/* a mount inside a read-only one */
	TRY(mount("in", "ro/d", "tmpfs", 0, NULL));
	TRY(put("ro/d/x", "writable"));
	TRY(rmdir("disk/ro/d"));
	TRY(rmdir("ro/d"));
	TRY(rename("ro/d", "ro/e"));
	TRY(rename("ro/d/x", "ro/x"));
	TRY(umount("ro"));
	TRY(umount("ro/d"));
	TRY(umount("ro/d"));
	TRY(mount("none", "ro", NULL, MS_REMOUNT | MS_BIND | MS_NODEV | MS_NOEXEC, NULL));
	table();
	TRY(open("ro/null", O_RDWR));
	TRY(open("ro/null", O_PATH));
	TRY(access("ro/null", R_OK));
	TRY(open("ro/fifo", O_RDWR));
	TRY(chmod("ro/f", 0755));
	TRY(access("ro/f", X_OK));
	TRY(access("ro/d", X_OK));
	TRY(execl("ro/f", "f", NULL));
	fd = open("ro/f", O_RDWR);
	TRY(mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0));
	void *m = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
	TRY(mprotect(m, 4096, PROT_READ | PROT_EXEC));
	close(fd);
	munmap(m, 4096);
	TRY(umount("ro"));
	/* all of a file system */
	TRY(mount("none", "t", "tmpfs", MS_RDONLY, NULL));
	TRY(put("t/x", ""));
	TRY(mount("none", "t", NULL, MS_REMOUNT, "size=8k"));
	TRY(put("t/x", "x"));
	TRY(mount("none", "t", NULL, MS_REMOUNT, "size=oops"));
	TRY(mount("none", "t", "tmpfs", 0, "what=1"));
	TRY(umount("t"));
}

static void binds(void)
{
	SAY("binds and covers");
	TRY(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL));
	mkdir("a", 0755), mkdir("a/in", 0755), mkdir("a/in/er", 0755), mkdir("b", 0755), mkdir("c", 0755);
	put("a/in/f", "of a"), put("b/f", "of b"), put("file", "plain"), put("other", "different");
	TRY(mount("one", "a/in/er", "tmpfs", 0, NULL));
	TRY(put("a/in/er/x", "in one"));
	TRY(mount("a/in", "b", NULL, MS_BIND, NULL));
	SAY("f: %s, x: %s", get("b/f"), get("b/er/x"));
	TRY(chdir("b/.."));
	SAY("here %d", same(".", base));
	TRY(umount("b"));
	SAY("f: %s", get("b/f"));
	TRY(mount("a", "b", NULL, MS_BIND | MS_REC, NULL));
	SAY("x: %s", get("b/in/er/x"));
	table();
	TRY(umount("b"));
	TRY(umount2("b", MNT_DETACH));
	table();
	TRY(mount("file", "other", NULL, MS_BIND, NULL));
	SAY("other: %s", get("other"));
	TRY(put("other", "through"));
	SAY("file: %s", get("file"));
	TRY(unlink("other"));
	TRY(rename("other", "another"));
	TRY(rename("another", "other"));
	TRY(rename("file", "moved"));
	SAY("other: %s", get("other"));
	table();
	TRY(umount("other"));
	SAY("other: %s", get("other"));
	TRY(rename("moved", "file"));
	TRY(mount("file", "b", NULL, MS_BIND, NULL));
	TRY(mount("b", "file", NULL, MS_BIND, NULL));
	TRY(mount("none", "b", NULL, MS_BIND, NULL));
	TRY(mount("", "b", NULL, MS_BIND, NULL));
	TRY(mount("none", "missing", "tmpfs", 0, NULL));
	TRY(mount("none", "b", "nosuchfs", 0, NULL));
	TRY(mount("none", "b", NULL, 0, NULL));
	TRY(mount("none", "b", NULL, MS_REMOUNT | MS_BIND, NULL));
	TRY(umount("b"));
	TRY(umount("missing"));
	TRY(umount2("b", 64));
	/* one upon the other */
	TRY(mount("first", "b", "tmpfs", 0, NULL));
	TRY(put("b/x", "first"));
	int under = open("b", O_RDONLY | O_DIRECTORY);
	TRY(mount("second", "b", "tmpfs", 0, NULL));
	TRY(put("b/x", "second"));
	SAY("x: %s", get("b/x"));
	int fd = openat(under, "x", O_RDONLY);
	char buf[16] = "";
	TRY(read(fd, buf, 15));
	SAY("x below: %s", buf);
	TRY(umount("b"));
	SAY("x: %s", get("b/x"));
	TRY(umount("b"));
	close(fd);
	TRY(umount("b"));
	TRY(fchdir(under));
	close(under);
	TRY(umount2(".", MNT_DETACH));
	TRY(put("late", "alive"));
	SAY("late: %s", get("late"));
	char cwd[256] = "";
	SAY("cwd %ld %.13s", syscall(SYS_getcwd, cwd, sizeof cwd) > 0 ? 1L : 0L, cwd);
	TRY(chdir(".."));
	SAY("still here %d", access("late", F_OK) == 0);
	TRY(chdir(base));
	/* moving */
	TRY(mount("mover", "b", "tmpfs", 0, NULL));
	TRY(put("b/x", "moves"));
	TRY(mkdir("b/sub", 0755));
	TRY(mount("rider", "b/sub", "tmpfs", 0, NULL));
	TRY(mount("b", "c", NULL, MS_MOVE, NULL));
	SAY("x: %s", get("c/x"));
	table();
	TRY(mount("c", "c/sub", NULL, MS_MOVE, NULL));
	TRY(mount("a/in", "b", NULL, MS_MOVE, NULL));
	/* a directory that leaves what its mount shows */
	TRY(mount("a", "b", NULL, MS_BIND, NULL));
	TRY(mkdir("a/out", 0755));
	TRY(mkdir("a/out/deep", 0755));
	TRY(chdir("b/out/deep"));
	char path[300];
	snprintf(path, sizeof path, "%s/a/out", base);
	char there[300];
	snprintf(there, sizeof there, "%s/out", base);
	TRY(rename(path, there));
	TRY(access("..", F_OK));
	TRY(access("../..", F_OK));
	TRY(access("../../..", F_OK));
	TRY(chdir(base));
	TRY(umount("b"));
	rmdir("out/deep"), rmdir("out");
	TRY(umount2("c", MNT_DETACH));
	TRY(umount("a/in/er"));
	table();
}

static void own(void)
{
	SAY("namespaces");
	TRY(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL));
	TRY(mount("mine", "t", "tmpfs", 0, NULL));
	TRY(put("t/x", "parent"));
	TRY(mkdir("b/lost", 0755));
	TRY(chdir("t"));
	int go[2], back[2];
	char ch;
	if (pipe(go) || pipe(back))
		return;
	fflush(stdout);
	pid_t p = fork();
	if (!p) {
		TRY(unshare(CLONE_NEWNS));
		SAY("x: %s", get("x"));
		char cwd[256];
		SAY("cwd %s", getcwd(cwd, sizeof cwd) ? cwd + strlen(base) : strerrorname(errno));
		TRY(chdir(base));
		TRY(umount("t"));
		TRY(access("t/x", F_OK));
		TRY(mount("child", "t", "tmpfs", 0, NULL));
		TRY(put("t/y", "child"));
		TRY(mount("lost", "b/lost", "tmpfs", 0, NULL));
		TRY(put("b/lost/z", "child"));
		(void)!write(back[1], "", 1);
		(void)!read(go[0], &ch, 1);
		SAY("y: %s", get("t/y"));
		ls("b");
		TRY(put("b/lost/z", "child"));
		table();
		_exit(0);
	}
	(void)!read(back[0], &ch, 1);
	step += 50;
	/* what only others have covered can go */
	TRY(rmdir("../b/lost"));
	SAY("x: %s, y: %s", get("x"), get("y"));
	table();
	(void)!write(go[1], "", 1);
	waitpid(p, NULL, 0);
	step += 50;
	TRY(chdir(base));
	TRY(umount("t"));
	TRY(unshare(CLONE_FS | CLONE_FILES));
	TRY(unshare(0x1));
	TRY(setuid(1000));
	TRY(unshare(CLONE_NEWNS));
	TRY(mount("none", "t", "tmpfs", 0, NULL));
	TRY(umount("t"));
	TRY(syscall(SYS_pivot_root, ".", "."));
}

static void pivot(void)
{
	char buf[4096];
	SAY("pivot_root");
	TRY(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL));
	mkdir("new", 0755);
	TRY(syscall(SYS_pivot_root, "new", "new"));
	TRY(mount("root", "new", "tmpfs", 0, "mode=755"));
	TRY(mkdir("new/old", 0755));
	TRY(mkdir("new/proc", 0755));
	TRY(mount("/proc", "new/proc", NULL, MS_BIND | MS_REC, NULL));
	TRY(put("new/x", "in the new root"));
	int outside = open("/", O_RDONLY | O_DIRECTORY);
	TRY(syscall(SYS_pivot_root, "new", "disk"));
	TRY(syscall(SYS_pivot_root, "new", "new/none"));
	TRY(syscall(SYS_pivot_root, "new", "new/x"));
	TRY(syscall(SYS_pivot_root, "new", "new/old"));
	SAY("x: %s", get("/x"));
	ls("/");
	snprintf(buf, sizeof buf, "/old%s/new", base);
	ls(buf);
	SAY("cwd %s", getcwd(buf, sizeof buf) ? strncmp(buf, "/old", 4) ? "elsewhere" : "old" : strerrorname(errno));
	TRY(chdir("/"));
	TRY(umount("/old"));
	TRY(umount2("/old", MNT_DETACH));
	ls("/old");
	TRY(access(base, F_OK));
	SAY("outside %d", faccessat(outside, "bin", F_OK, 0) == 0);
	/* once more, the short way */
	TRY(mkdir("/again", 0755));
	TRY(mount("two", "/again", "tmpfs", 0, NULL));
	TRY(put("/again/y", "second root"));
	TRY(chdir("/again"));
	TRY(syscall(SYS_pivot_root, ".", "."));
	TRY(umount2(".", MNT_DETACH));
	ls("/");
	ls("..");
	TRY(chdir("/"));
	SAY("y: %s", get("y"));
	/* the last mount cannot go, but it can be switched off */
	TRY(umount("/"));
	TRY(mkdir("/jail", 0755));
	TRY(mount("none", "/", NULL, MS_REMOUNT, NULL));
	TRY(mkdir("/jail", 0755));
	TRY(chroot("/jail"));
	TRY(mkdir("in", 0755));
	TRY(syscall(SYS_pivot_root, "in", "in"));
}

int main(int argc, char **argv)
{
	umask(022);
	signal(SIGPIPE, SIG_IGN);
	if (argc < 2 || !realpath(argv[1], base) || strlen(base) > 200 || chdir(base) ||
	    (mkdir("mt", 0755) && errno != EEXIST))
		return 2;
	strcat(base, "/mt");
	if (chdir(base) || unshare(CLONE_NEWNS) || mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
		perror("a namespace");
		return 2;
	}
	mkdir("t", 0755), mkdir("disk", 0755);
	setenv("PWD", base, 1);
	in_child(files);
	in_child(flags);
	in_child(binds);
	in_child(own);
	in_child(pivot);
	return 0;
}

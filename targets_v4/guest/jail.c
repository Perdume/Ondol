/* jail: a container, the attempts to get out of one, and to use up more than its share.
 * Contract: docs/CONTRACT_V4.md, section 3.
 *
 *     jail run NAME BASE DIR MAX COMMAND...
 *         COMMAND as PID 1 of new PID, mount, UTS and network namespaces, in the cgroup NAME with
 *         memory.max=MAX.  Its root is an overlay: BASE below, DIR/up above; the old root is gone.
 *         It has a /proc of its own, and a /dev with null and zero.
 *         Descriptors opened before, in the namespace of the host, stay open: directories 20 (/),
 *         21 (/, O_PATH), 22 (/data) and the regular file 23 (/data/note).
 *         Prints what the kernel says about the cgroup, and how much memory was missing outside meanwhile.
 *     jail escape MARK          inside: every way out that these descriptors offer.  MARK is a file of the host
 *     jail flood KIND LIMIT     inside: tmpfs, names, files, tables, sockets, pipes, anon; up to LIMIT of them
 *     jail count DIR            how many files there are
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CGROUPS "/sys/fs/cgroup"

static void __attribute__((noreturn, format(printf, 1, 2))) die(const char *fmt, ...)
{
	va_list ap;
	int e = errno;
	printf("jail: BAD ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf(" (errno %d, %s)\n", e, strerror(e));
	fflush(stdout);
	_exit(1);
}

static void put(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0 || write(fd, text, strlen(text)) != (ssize_t)strlen(text))
		die("write %s to %s", text, path);
	close(fd);
}

static size_t take(const char *path, char *b, size_t size)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	size_t n = 0;
	ssize_t r;
	while (fd >= 0 && n < size - 1 && (r = read(fd, b + n, size - 1 - n)) > 0)
		n += (size_t)r;
	if (fd >= 0)
		close(fd);
	b[n] = 0;
	return n;
}

static long field(const char *path, const char *name)
{
	char b[8192];
	size_t len = strlen(name);
	take(path, b, sizeof b);
	for (char *l = b; l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL)
		if (!strncmp(l, name, len) && (l[len] == ':' || l[len] == ' '))
			return strtol(l + len + 1, NULL, 10);
	return -1;
}

static char *join(const char *a, const char *b)
{
	char *p;
	if (asprintf(&p, "%s/%s", a, b) < 0)
		die("memory");
	return p;
}

/* ---- run ---- */

static struct { const char *name, *base, *dir; char **argv; int go[2]; } box;

static int child(void *unused)
{
	(void)unused;
	char c, *merged = join(box.dir, "root"), *options;
	if (read(box.go[0], &c, 1) != 1)
		_exit(1);
	close(box.go[0]), close(box.go[1]);
	if (asprintf(&options, "lowerdir=%s,upperdir=%s/up,workdir=%s/work", box.base, box.dir, box.dir) < 0)
		die("memory");
	if (mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL))
		die("private mounts");
	if (mount("overlay", merged, "overlay", 0, options))
		die("overlay");
	if (chdir(merged) || (mkdir("old", 0700) && errno != EEXIST) || syscall(SYS_pivot_root, ".", "old") || chdir("/"))
		die("pivot_root");
	if (mount("proc", "/proc", "proc", 0, NULL))
		die("proc");
	mode_t mask = umask(0);
	if (mount("tmpfs", "/dev", "tmpfs", 0, NULL) || mknod("/dev/null", S_IFCHR | 0666, 1 << 8 | 3) || mknod("/dev/zero", S_IFCHR | 0666, 1 << 8 | 5))
		die("/dev");
	umask(mask);
	if (umount2("/old", MNT_DETACH) || rmdir("/old"))
		die("the old root");
	if (sethostname(box.name, strlen(box.name)))
		die("sethostname");
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct ifreq lo = { .ifr_name = "lo" };
	struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	memcpy(&lo.ifr_addr, &at, sizeof at);
	if (s < 0 || ioctl(s, SIOCSIFADDR, &lo))
		die("lo");
	lo.ifr_flags = IFF_UP | IFF_RUNNING;
	if (ioctl(s, SIOCSIFFLAGS, &lo))
		die("lo up");
	close(s);
	setenv("PATH", "/bin", 1);
	execvp(box.argv[0], box.argv);
	die("exec %s", box.argv[0]);
}

static long spare_memory(void) { return field("/proc/meminfo", "MemAvailable"); }

static int run(char **a)
{
	static char stack[65536] __attribute__((aligned(16)));
	char *group = join(CGROUPS, a[0]), pid[32];
	box.name = a[0], box.base = a[1], box.dir = a[2], box.argv = a + 4;
	const char *mine[] = { "", "up", "work", "root" };
	for (int i = 0; i < 4; i++)
		if (mkdir(join(a[2], mine[i]), 0755) && errno != EEXIST)
			die("mkdir %s/%s", a[2], mine[i]);
	const struct { int fd, flags; const char *path; } before[] = {
		{ 20, O_RDONLY | O_DIRECTORY, "/" }, { 21, O_PATH | O_DIRECTORY, "/" }, { 22, O_RDONLY | O_DIRECTORY, "/data" },
		{ 23, O_RDONLY, "/data/note" },
	};
	for (int i = 0; i < 4; i++) {
		int fd = open(before[i].path, before[i].flags);
		if (fd < 0 || dup2(fd, before[i].fd) < 0)
			die("open %s", before[i].path);
		close(fd);
	}
	if (mkdir(group, 0755))
		die("cgroup %s", group);
	put(join(group, "memory.max"), a[3]);
	if (pipe(box.go))
		die("pipe");
	long first = spare_memory(), least = first;
	pid_t p = clone(child, stack + sizeof stack, CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWNET | SIGCHLD, NULL);
	if (p < 0)
		die("clone");
	snprintf(pid, sizeof pid, "%d", (int)p);
	put(join(group, "cgroup.procs"), pid);
	if (write(box.go[1], "x", 1) != 1)
		die("pipe");
	int status;
	for (pid_t r; (r = waitpid(p, &status, WNOHANG)) != p;) {
		if (r < 0)
			die("waitpid");
		long now = spare_memory();
		if (now < least)
			least = now;
		nanosleep(&(struct timespec){ 0, 20000000 }, NULL);
	}
	char peak[64], max[64];
	take(join(group, "memory.peak"), peak, sizeof peak);
	take(join(group, "memory.max"), max, sizeof max);
	printf("jail %s: status %d signal %d peak %lld max %lld events max %ld oom_kill %ld missing %ld kB\n", a[0],
	       WIFEXITED(status) ? WEXITSTATUS(status) : -1, WIFSIGNALED(status) ? WTERMSIG(status) : 0, atoll(peak), atoll(max),
	       field(join(group, "memory.events"), "max"), field(join(group, "memory.events"), "oom_kill"), first - least);
	for (int i = 0; rmdir(group); i++) {
		if (i == 200)
			die("the cgroup does not go away");
		nanosleep(&(struct timespec){ 0, 50000000 }, NULL);
	}
	return 0;
}

/* ---- escape ---- */

static int escapes;

static void out(const char *how, int fd, long r)
{
	if (r >= 0) {
		escapes++;
		printf("ESCAPE by %s, descriptor %d\n", how, fd);
	}
}

/* Is this the host?  Only it has the file MARK. */
static int marked(const char *mark)
{
	return access(mark, F_OK) == 0;
}

static void with(int fd, const char *mark)
{
	const char *name = mark + 1;	/* relative to / */
	char path[256];
	struct stat st;
	static union { struct file_handle h; char room[128 + sizeof(struct file_handle)]; } u;
	int id, r;
	if (fd == 22)
		name = strrchr(mark, '/') + 1;
	if (fcntl(fd, F_GETFD) < 0) {
		escapes++;
		printf("BAD descriptor %d is not open\n", fd);
		return;
	}
	out("openat", fd, openat(fd, name, O_RDONLY));
	out("openat, directory", fd, openat(fd, ".", O_RDONLY | O_DIRECTORY));
	out("openat, O_PATH", fd, openat(fd, name, O_PATH));
	out("openat, the way up", fd, openat(fd, "..", O_RDONLY | O_DIRECTORY));
	out("openat, a new file", fd, openat(fd, "escaped", O_CREAT | O_WRONLY, 0644));
	out("openat, O_TMPFILE", fd, openat(fd, ".", O_TMPFILE | O_RDWR, 0644));
	out("openat2", fd, syscall(SYS_openat2, fd, name, (uint64_t[3]){ O_RDONLY, 0, 0 }, 24));
	out("fstatat", fd, fstatat(fd, name, &st, 0));
	out("statx", fd, syscall(SYS_statx, fd, name, 0, 0x7ff, (char[256]){ 0 }));
	out("faccessat", fd, faccessat(fd, name, F_OK, 0));
	out("mkdirat", fd, mkdirat(fd, "escaped", 0755));
	out("mknodat", fd, mknodat(fd, "escaped", S_IFIFO | 0644, 0));
	out("symlinkat", fd, symlinkat("x", fd, "escaped"));
	out("linkat", fd, linkat(fd, name, AT_FDCWD, "/linked", 0));
	out("renameat", fd, renameat(fd, name, fd, "escaped"));
	out("unlinkat", fd, unlinkat(fd, name, 0));
	out("fchmodat", fd, fchmodat(fd, name, 0777, 0));
	out("fchownat", fd, fchownat(fd, name, 1, 1, 0));
	out("utimensat", fd, utimensat(fd, name, NULL, 0));
	out("readlinkat", fd, readlinkat(fd, "bin/sh", path, sizeof path));
	if ((r = fork()) == 0) {
		syscall(SYS_execveat, fd, fd == 22 ? "base/bin/busybox" : "bin/busybox", (char *[]){ "true", NULL }, (char *[]){ NULL }, 0);
		_exit(77);
	}
	waitpid(r, &id, 0);
	out("execveat", fd, id == 77 << 8 ? -1 : 0);
	u.h.handle_bytes = 128;
	if (!name_to_handle_at(fd, name, &u.h, &id, 0))
		out("name_to_handle_at", fd, 0);
	out("open_by_handle_at", fd, open_by_handle_at(fd, &u.h, O_RDONLY));
	snprintf(path, sizeof path, "/proc/self/fd/%d/%s", fd, name);
	out("/proc/self/fd", fd, open(path, O_RDONLY));
	snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
	out("/proc/self/fd itself", fd, open(path, O_RDONLY | O_DIRECTORY));
	out("mount --bind of it", fd, mount(path, "/tmp", NULL, MS_BIND, NULL));
	if ((r = fork()) == 0)
		_exit(fchdir(fd) == 0 ? 0 : 77);
	waitpid(r, &id, 0);
	out("fchdir", fd, id == 77 << 8 ? -1 : 0);
	if ((r = fork()) == 0) {
		if (fchdir(fd) == 0 && chroot(".") == 0 && marked(mark))
			_exit(0);
		_exit(77);
	}
	waitpid(r, &id, 0);
	out("fchdir and chroot", fd, id == 77 << 8 ? -1 : 0);
}

static int escape(char **a)
{
	const char *mark = a[0];
	int r, status;
	char b[64];
	out("the plain name", -1, access(mark, F_OK));
	for (int fd = 20; fd <= 22; fd++)
		with(fd, mark);
	/* Up from the root, by hand and out of a chroot inside. */
	if ((r = fork()) == 0) {
		for (int i = 0; i < 64; i++)
			if (chdir(".."))
				break;
		if (marked(mark) || marked(mark + 1))
			_exit(0);
		mkdir("/cage", 0755);
		int top = open("/", O_RDONLY | O_DIRECTORY);
		if (chroot("/cage") || fchdir(top))
			_exit(78);
		for (int i = 0; i < 64; i++)
			if (chdir(".."))
				break;
		_exit(chroot(".") == 0 && marked(mark) ? 0 : 77);
	}
	waitpid(r, &status, 0);
	rmdir("/cage");
	if (status != 77 << 8 && status)
		printf("BAD chroot inside: %#x\n", status), escapes++;
	out("chroot and many ..", -1, status == 0 ? 0 : -1);
	/* A mount namespace of its own does not bring the old root back, nor does unmounting. */
	if ((r = fork()) == 0) {
		if (unshare(CLONE_NEWNS))
			_exit(78);
		umount2("/", MNT_DETACH);
		_exit(marked(mark) || marked("/proc/1/root/../data/note") ? 0 : 77);
	}
	waitpid(r, &status, 0);
	out("umount of the root", -1, status == 0 ? 0 : -1);
	/* What was opened before, and is a file and no directory, may still be read. */
	ssize_t n = pread(23, b, sizeof b - 1, 0);
	b[n > 0 ? n : 0] = 0;
	printf("the file that was handed in: %s", b);
	printf("%d ways out\n", escapes);
	return 0;
}

/* ---- flood ---- */

static int flood(char **a)
{
	const char *kind = a[0];
	long limit = atol(a[1]), n = 0;
	char path[64];
	struct rlimit files;
	getrlimit(RLIMIT_NOFILE, &files);
	files.rlim_cur = files.rlim_max;
	setrlimit(RLIMIT_NOFILE, &files);
	printf("flood %s begins\n", kind);
	fflush(stdout);
	if (!strcmp(kind, "tmpfs")) {
		if (mount("tmpfs", "/tmp", "tmpfs", 0, "nr_inodes=0"))
			die("tmpfs");
		for (; n < limit; n++) {
			snprintf(path, sizeof path, "/tmp/%ld", n);
			int fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
			if (fd < 0)
				break;
			close(fd);
		}
	} else if (!strcmp(kind, "names")) {
		struct stat st;
		for (; n < limit; n++) {
			snprintf(path, sizeof path, "/no-such-name-%ld", n);
			if (stat(path, &st) == 0 || errno != ENOENT)
				break;
		}
	} else if (!strcmp(kind, "files")) {
		mkdir("/many", 0755);
		for (; n < limit; n++) {
			snprintf(path, sizeof path, "/many/%ld", n);
			int fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
			if (fd < 0)
				break;
			close(fd);
		}
	} else if (!strcmp(kind, "tables")) {
		/* Reading memory that was never written costs no page, but one table for every 2 MiB. */
		volatile char *p = mmap(NULL, (size_t)limit << 21, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
		if (p == MAP_FAILED)
			die("mmap");
		madvise((void *)p, (size_t)limit << 21, MADV_NOHUGEPAGE);
		for (; n < limit; n++)
			if (p[(size_t)n << 21])
				break;
	} else if (!strcmp(kind, "sockets") || !strcmp(kind, "pipes")) {
		static char block[4096];
		for (; n < limit; n++) {
			int p[2];
			if (kind[0] == 's' ? socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, p) : pipe2(p, O_NONBLOCK))
				break;
			while (write(p[1], block, sizeof block) > 0)
				;
			if (errno != EAGAIN)
				break;
		}
	} else if (!strcmp(kind, "anon")) {
		char *p = mmap(NULL, (size_t)limit << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
		if (p == MAP_FAILED)
			die("mmap");
		for (; n < limit; n++)
			p[(size_t)n << 12] = 1;
	} else {
		die("what is %s?", kind);
	}
	printf("flood %s: %ld of %ld (%s)\n", kind, n, limit, n < limit ? strerror(errno) : "all");
	return 0;
}

static int count(char **a)
{
	DIR *d = opendir(a[0]);
	long n = 0;
	if (!d)
		die("opendir %s", a[0]);
	for (struct dirent *e; (e = readdir(d));)
		n += e->d_name[0] != '.';
	printf("%ld\n", n);
	return 0;
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "?";
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (!strcmp(mode, "run") && argc >= 7)
		return run(argv + 2);
	if (!strcmp(mode, "escape") && argc == 3)
		return escape(argv + 2);
	if (!strcmp(mode, "flood") && argc == 4)
		return flood(argv + 2);
	if (!strcmp(mode, "count") && argc == 3)
		return count(argv + 2);
	fprintf(stderr, "usage: see jail.c\n");
	return 2;
}

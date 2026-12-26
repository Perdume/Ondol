/* groups.c: cgroup namespaces, who may share out what a group has, and what processes ask for with prctl. groups.sh
 * compares the lines with those of a Linux. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define OLD "/sys/fs/cgroup"
#define NEW "/tmp/seen"

static void say(const char *f, ...)
{
	va_list a;
	va_start(a, f);
	vprintf(f, a);
	va_end(a);
	fflush(stdout);
}

static void done(const char *what, int r)
{
	say("%s: %s\n", what, r < 0 ? strerror(errno) : "ok");
}

static int put(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY), r;
	if (fd < 0)
		return -1;
	r = write(fd, text, strlen(text));
	int e = errno;
	close(fd);
	errno = e;
	return r;
}

static void try(const char *path, const char *text)
{
	int r = put(path, text);
	say("%s > %s: %s\n", text, path, r < 0 ? strerror(errno) : "ok");
}

static const char *get(const char *path)
{
	static char b[4][4096];
	static int n;
	char *s = b[n++ % 4];
	int fd = open(path, O_RDONLY), r = fd < 0 ? -1 : read(fd, s, 4095);
	if (r < 0)
		return strerror(errno);
	close(fd);
	s[r] = 0;
	if (r && s[r - 1] == '\n')
		s[r - 1] = 0;
	return s;
}

static void show(const char *path)
{
	say("%s: %s\n", path, get(path));
}

/* Those lines of a file that have this word in them. */
static void lines(const char *path, const char *word)
{
	char b[1024];
	FILE *f = fopen(path, "r");
	while (f && fgets(b, sizeof b, f))
		if (strstr(b, word))
			say("%s", b);
	if (f)
		fclose(f);
}

/* The directory of the file system that is mounted there. */
static void root_of(const char *at)
{
	char b[1024], root[256], where[256];
	FILE *f = fopen("/proc/self/mountinfo", "r");
	while (f && fgets(b, sizeof b, f))
		if (sscanf(b, "%*s %*s %*s %255s %255s", root, where) == 2 && !strcmp(where, at))
			say("%s shows %s\n", at, root);
	if (f)
		fclose(f);
}

static int same(const char *a, const char *b)
{
	char x[64] = "", y[64] = "";
	int n = readlink(a, x, 63), m = readlink(b, y, 63);
	return n > 8 && n == m && !strncmp(x, "cgroup:[", 8) && !strcmp(x, y);
}

static int ended(int pid)
{
	int s = -1;
	waitpid(pid, &s, 0);
	return WIFSIGNALED(s) ? 128 + WTERMSIG(s) : WEXITSTATUS(s);
}

static void rights(void)
{
	lines("/proc/self/status", "Cap");
	lines("/proc/self/status", "NoNewPrivs");
	lines("/proc/self/status", "Seccomp:");
}

static void nested(void)
{
	done("unshare again", unshare(CLONE_NEWCGROUP));
	say("another one: %d\n", !same("/proc/self/ns/cgroup", "/proc/1/ns/cgroup"));
	show("/proc/self/cgroup");
	show("/proc/1/cgroup");
	try(NEW "/a/memory.max", "max");
	/* NEW "/memory.max" is outside now. Linux leaves it to whoever has kept such a mount; Ondol does not. */
	try(NEW "/b/cgroup.procs", "0");
	try(NEW "/a/cgroup.procs", "0");
	done("mkdir", mkdir(NEW "/a/deep", 0755));
	try(NEW "/a/deep/cgroup.procs", "0");
	show("/proc/self/cgroup");
	root_of(NEW);
	try(NEW "/a/cgroup.procs", "0");
	done("rmdir", rmdir(NEW "/a/deep"));
	exit(0);
}

static void nobody(void)
{
	done("mkdir as nobody", mkdir(NEW "/c", 0755));
	try(NEW "/a/cgroup.procs", "0");
	done("unshare as nobody", unshare(CLONE_NEWCGROUP));
	rights();
	exit(0);
}

static void inside(int gate, int ready)
{
	char c;
	read(gate, &c, 1);
	show("/proc/self/cgroup");
	done("unshare", unshare(CLONE_NEWCGROUP | CLONE_NEWNS));
	mount("none", "/", "", MS_REC | MS_PRIVATE, "");
	umount2("/proc", MNT_DETACH);
	mount("proc", "/proc", "proc", 0, "");
	show("/proc/self/cgroup");
	sigset_t set;
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	sigprocmask(SIG_BLOCK, &set, 0);
	write(ready, "x", 1);
	sigwaitinfo(&set, 0);
	sigprocmask(SIG_UNBLOCK, &set, 0);
	mkdir(NEW, 0755);
	done("mount", mount("groups", NEW, "cgroup2", 0, ""));
	root_of(OLD);
	root_of(NEW);
	show(NEW "/memory.max");
	show(NEW "/cgroup.procs");
	try(NEW "/memory.max", "max");
	try(OLD "/t/memory.max", "max");
	try(NEW "/pids.max", "max");
	try(NEW "/cgroup.subtree_control", "+memory");
	done("mkdir a", mkdir(NEW "/a", 0755));
	done("mkdir b", mkdir(NEW "/b", 0755));
	try(NEW "/a/cgroup.procs", "0");
	show("/proc/self/cgroup");
	show(NEW "/cgroup.procs");
	show(NEW "/a/cgroup.procs");
	try(NEW "/cgroup.subtree_control", "+memory +pids");
	show(NEW "/cgroup.subtree_control");
	try(NEW "/a/memory.max", "67108864");
	show(NEW "/a/memory.max");
	try(NEW "/a/pids.max", "50");
	try(OLD "/cgroup.procs", "0");
	try(OLD "/t/b/cgroup.procs", "0");
	show("/proc/self/cgroup");
	try(NEW "/a/cgroup.procs", "0");
	int pid = fork();
	if (!pid)
		nested();
	ended(pid);
	pid = fork();
	if (!pid) {
		setgid(65534);
		setuid(65534);
		nobody();
	}
	ended(pid);
	try(NEW "/cgroup.procs", "0");
	try(NEW "/b/cgroup.procs", "0");
	done("rmdir a", rmdir(NEW "/a"));
	done("rmdir b", rmdir(NEW "/b"));
	exit(0);
}

/* Forks a middle one that says what is to happen to its child, and ends. Says how the child has ended. */
static int orphan(int sig, int other)
{
	int p[2], c[2];
	char x = 0;
	pipe(p);
	pipe(c);
	prctl(PR_SET_CHILD_SUBREAPER, 1);
	int middle = fork();
	if (!middle) {
		if (!fork()) {
			close(p[0]);
			prctl(PR_SET_PDEATHSIG, sig);
			if (other)
				setresuid(-1, 1000, -1);
			write(c[1], "x", 1);
			sleep(1);
			write(p[1], "alive", 5);
			_exit(7);
		}
		read(c[0], &x, 1);
		_exit(0);
	}
	close(p[1]);
	ended(middle);
	char b[8] = "";
	int n = read(p[0], b, 7);
	close(p[0]);
	close(c[0]);
	close(c[1]);
	return n;
}

static void asked(void)
{
	int n = -1, pid;
	done("a signal too many", prctl(PR_SET_PDEATHSIG, 65));
	done("a signal", prctl(PR_SET_PDEATHSIG, SIGUSR1));
	prctl(PR_GET_PDEATHSIG, &n);
	say("it is %d\n", n);
	pid = fork();
	if (!pid) {
		prctl(PR_GET_PDEATHSIG, &n);
		say("of a child it is %d\n", n);
		prctl(PR_SET_PDEATHSIG, SIGUSR1);
		setresgid(-1, 5, -1);
		prctl(PR_GET_PDEATHSIG, &n);
		say("after another group it is %d\n", n);
		prctl(PR_SET_PDEATHSIG, SIGUSR1);
		setresgid(-1, 5, -1);
		prctl(PR_GET_PDEATHSIG, &n);
		say("after the same one it is %d\n", n);
		exit(0);
	}
	ended(pid);
	prctl(PR_SET_PDEATHSIG, 0);
	say("without a signal: %d\n", orphan(0, 0));
	say("with one: %d\n", orphan(SIGKILL, 0));
	say("with one, but it is another one now: %d\n", orphan(SIGKILL, 1));
	rights();
	done("no new rights, badly", prctl(PR_SET_NO_NEW_PRIVS, 1, 1, 0, 0));
	done("no new rights, backwards", prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0));
	say("so far: %d\n", prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
	done("asked badly", prctl(PR_GET_NO_NEW_PRIVS, 1, 0, 0, 0));
	done("no new rights", prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
	pid = fork();
	if (!pid) {
		say("a child: %d\n", prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
		setresuid(-1, 1000, -1);
		rights();
		setresuid(1000, 1000, 1000);
		rights();
		exit(0);
	}
	ended(pid);
}

/* From outside, once the child has namespaces of its own. */
static void visit(int child, int ready)
{
	char path[64], c;
	read(ready, &c, 1);
	snprintf(path, sizeof path, "/proc/%d/ns/cgroup", child);
	int fd = open(path, O_RDONLY), own = open("/proc/self/ns/cgroup", O_RDONLY);
	done("setns, wrong kind", setns(fd, CLONE_NEWNET));
	done("setns", setns(fd, CLONE_NEWCGROUP));
	say("there: %d\n", same("/proc/self/ns/cgroup", path));
	show("/proc/self/cgroup");
	root_of(OLD);
	done("setns back", setns(own, CLONE_NEWCGROUP));
	say("back: %d\n", same("/proc/self/ns/cgroup", "/proc/1/ns/cgroup"));
	show("/proc/self/cgroup");
	close(fd);
	close(own);
	kill(child, SIGUSR1);
}

int main(void)
{
	int p[2], q[2];
	char pid[16], path[64];
	put(OLD "/cgroup.subtree_control", "+memory");
	put(OLD "/cgroup.subtree_control", "+pids");
	done("mkdir t", mkdir(OLD "/t", 0755));
	try(OLD "/t/memory.max", "104857600");
	say("the same: %d\n", same("/proc/self/ns/cgroup", "/proc/1/ns/cgroup"));
	pipe(p);
	pipe(q);
	fflush(stdout);
	int home = open("/proc/self/ns/pid", O_RDONLY);
	unshare(CLONE_NEWPID);
	int child = fork();
	if (!child)
		inside(p[0], q[1]);
	setns(home, CLONE_NEWPID);
	sprintf(pid, "%d", child);
	try(OLD "/t/cgroup.procs", pid + strlen(pid));
	put(OLD "/t/cgroup.procs", pid);
	snprintf(path, sizeof path, "/proc/%d/cgroup", child);
	say("%s\n", get(path));
	write(p[1], "x", 1);
	visit(child, q[0]);
	say("it ends with %d\n", ended(child));
	done("rmdir t", rmdir(OLD "/t"));
	asked();
	return 0;
}

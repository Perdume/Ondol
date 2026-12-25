/* Ways to break a correct Linux so that verify_os.py must notice. See mkimage. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/io.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

/* <linux/{filter,seccomp}.h> are not in musl-tools; these are the stable ABI. */
struct insn { unsigned short code; unsigned char jt, jf; unsigned int k; };
struct prog { unsigned short len; struct insn *insn; };
#define LD_ABS_W 0x20
#define JEQ_K 0x15
#define RET_K 0x06
#define RET_ALLOW 0x7fff0000u
#define RET_ERRNO0 0x00050000u /* skip the call, return -0 */
#define RET_TRACE 0x7ff00000u
#define ARG(n) (16 + 8 * (n))	/* low half of a system call argument */

static int filter(struct insn *code, unsigned short len, char **argv)
{
	struct prog p = { len, code };
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, 2, &p, 0, 0))
		return perror("seccomp"), 1;
	execv(argv[0], argv);
	return 1;
}

/* fcntl byte-range locks always succeed and never exclude anybody */
static int nolock(char **argv)
{
	struct insn code[] = {
		{ LD_ABS_W, 0, 0, 0 },
		{ JEQ_K, 0, 4, SYS_fcntl },
		{ LD_ABS_W, 0, 0, ARG(1) },
		{ JEQ_K, 1, 0, F_SETLK },
		{ JEQ_K, 0, 1, F_SETLKW },
		{ RET_K, 0, 0, RET_ERRNO0 },
		{ RET_K, 0, 0, RET_ALLOW },
	};
	return filter(code, sizeof code / sizeof *code, argv);
}

/* mprotect(PROT_NONE) says it worked, as if other CPUs were never told */
static int nomprotect(char **argv)
{
	struct insn code[] = {
		{ LD_ABS_W, 0, 0, 0 },
		{ JEQ_K, 0, 3, SYS_mprotect },
		{ LD_ABS_W, 0, 0, ARG(2) },
		{ JEQ_K, 0, 1, PROT_NONE },
		{ RET_K, 0, 0, RET_ERRNO0 },
		{ RET_K, 0, 0, RET_ALLOW },
	};
	return filter(code, sizeof code / sizeof *code, argv);
}

/* MAP_SHARED of a file becomes MAP_PRIVATE: a tracer changes the flags of every such mmap. */
static int privmap(char **argv)
{
	struct insn map[] = {
		{ LD_ABS_W, 0, 0, 0 },
		{ JEQ_K, 0, 3, SYS_mmap },
		{ LD_ABS_W, 0, 0, ARG(3) },
		{ JEQ_K, 0, 1, MAP_SHARED },
		{ RET_K, 0, 0, RET_TRACE },
		{ RET_K, 0, 0, RET_ALLOW },
	};
	int ready[2], me = getpid(), status, pid;
	char c;
	if (pipe(ready))
		return 1;
	if (fork()) {
		close(ready[1]);
		if (read(ready[0], &c, 1) != 1)
			return 1;
		close(ready[0]);
		return filter(map, 6, argv);
	}
	setsid();
	if (ptrace(PTRACE_SEIZE, me, 0, PTRACE_O_TRACESECCOMP | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |
		   PTRACE_O_TRACECLONE))
		return perror("ptrace"), 1;
	write(ready[1], "", 1);
	close(ready[0]);
	close(ready[1]);
	while ((pid = waitpid(-1, &status, __WALL)) > 0) {
		if (!WIFSTOPPED(status))
			continue;
		int sig = WSTOPSIG(status), event = status >> 16;
		if (event == PTRACE_EVENT_SECCOMP) {
			struct user_regs_struct r;
			ptrace(PTRACE_GETREGS, pid, 0, &r);
			r.r10 = MAP_PRIVATE;
			ptrace(PTRACE_SETREGS, pid, 0, &r);
		}
		if (event == PTRACE_EVENT_STOP && (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU))
			ptrace(PTRACE_LISTEN, pid, 0, 0);
		else
			ptrace(PTRACE_CONT, pid, 0, event ? 0 : sig);
	}
	return 0;
}

/* Flip one bit in the middle of a file, once, when it has been written. */
static int flipfile(char *path)
{
	char buf[65536], *name = strrchr(path, '/');
	int n, in = inotify_init();
	*name++ = 0;
	while (inotify_add_watch(in, path, IN_CLOSE_WRITE) < 0)
		usleep(20000);
	while ((n = read(in, buf, sizeof buf)) > 0)
		for (char *p = buf; p < buf + n;) {
			struct inotify_event *e = (void *)p;
			p += sizeof *e + e->len;
			if (!e->len || strcmp(e->name, name))
				continue;
			char full[300], c;
			snprintf(full, sizeof full, "%s/%s", path, name);
			int fd = open(full, O_RDWR);
			off_t at = lseek(fd, 0, SEEK_END) / 2;
			pread(fd, &c, 1, at);
			c ^= 1;
			return pwrite(fd, &c, 1, at) != 1;
		}
	return 1;
}

/* Tell the debug console where kernel symbols are.  tests/v2/broken-qemu changes the code there. */
static void say(const char *p)
{
	for (; *p; p++)
		outb(*p, 0xe9);
}
static int tellsymbols(const char *defect, char **want)
{
	char line[300], name[200];
	unsigned long addr;
	ioperm(0xe9, 1, 1);
	say("patch ");
	say(defect);
	for (; *want; want++) {
		FILE *f = fopen("/proc/kallsyms", "r");
		while (fgets(line, sizeof line, f))
			if (sscanf(line, "%lx %*c %199s", &addr, name) == 2 && !strcmp(name, *want)) {
				sprintf(line, " %s=%lx", name, addr);
				say(line);
				break;
			}
		fclose(f);
	}
	say("\n");
	return 0;
}

static int nofsync(char **argv)
{
	struct insn code[] = {
		{ LD_ABS_W, 0, 0, 0 },
		{ JEQ_K, 1, 0, SYS_fsync },
		{ JEQ_K, 0, 1, SYS_fdatasync },
		{ RET_K, 0, 0, RET_ERRNO0 },
		{ RET_K, 0, 0, RET_ALLOW },
	};
	return filter(code, sizeof code / sizeof *code, argv);
}

/* a system call that v3 needs is missing */
static int nocall(int nr, char **argv)
{
	struct insn code[] = {
		{ LD_ABS_W, 0, 0, 0 },
		{ JEQ_K, 0, 1, nr },
		{ RET_K, 0, 0, RET_ERRNO0 | ENOSYS },
		{ RET_K, 0, 0, RET_ALLOW },
	};
	return filter(code, sizeof code / sizeof *code, argv);
}

/* sockets that nobody closes, once redis-server has started */
static int leaksock(void)
{
	while (access("/data/redis.log", F_OK))
		sleep(1);
	sleep(5);
	for (int i = 0; i < 8; i++)
		socket(AF_INET, SOCK_STREAM, 0);
	pause();
	return 0;
}

static int leak(const char *what)
{
	char buf[65536];
	int n, in = inotify_init();
	inotify_add_watch(in, "/bin/busybox", IN_OPEN);
	while ((n = read(in, buf, sizeof buf)) > 0) {
		for (char *p = buf; p < buf + n;) {
			struct inotify_event *e = (void *)p;
			p += sizeof *e + e->len;
			if (!strcmp(what, "leakmem")) {
				char *m = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
				m[0] = m[4096] = 1;
			} else if (!strcmp(what, "leakproc")) {
				if (!fork())
					_exit(0);
			} else {
				struct rlimit r = { 1 << 20, 1 << 20 };
				setrlimit(RLIMIT_NOFILE, &r);
				open("/dev/null", O_RDONLY);
			}
		}
	}
	return 1;
}

static int nopreempt(void)
{
	struct sched_param rt = { .sched_priority = 50 }, me = { .sched_priority = 60 };
	syscall(SYS_sched_setscheduler, 0, SCHED_FIFO, &me);
	for (;; usleep(20000)) {
		DIR *d = opendir("/proc");
		for (struct dirent *e; (e = readdir(d));) {
			char path[300], cmd[64] = "";
			int fd, pid = atoi(e->d_name);
			if (!pid)
				continue;
			snprintf(path, sizeof path, "/proc/%d/cmdline", pid);
			if ((fd = open(path, O_RDONLY)) < 0)
				continue;
			int n = read(fd, cmd, sizeof cmd - 1);
			close(fd);
			for (int i = 0; i < n; i++)
				if (!cmd[i])
					cmd[i] = ' ';
			if (strstr(cmd, "faulttest spin") && !strstr(cmd, "sh "))
				syscall(SYS_sched_setscheduler, pid, SCHED_FIFO, &rt);
		}
		closedir(d);
	}
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "";
	if (!strcmp(mode, "nofsync"))
		return nofsync(argv + 2);
	if (!strcmp(mode, "nolock"))
		return nolock(argv + 2);
	if (!strcmp(mode, "nomprotect"))
		return nomprotect(argv + 2);
	if (!strcmp(mode, "privmap"))
		return privmap(argv + 2);
	if (!strcmp(mode, "noepoll"))
		return nocall(SYS_epoll_create1, argv + 2);
	if (!strcmp(mode, "notimerfd"))
		return nocall(SYS_timerfd_create, argv + 2);
	if (!strcmp(mode, "leaksock"))
		return leaksock();
	if (!strcmp(mode, "flipfile"))
		return flipfile(argv[2]);
	if (!strcmp(mode, "tellsymbols"))
		return tellsymbols(argv[2], argv + 3);
	if (!strcmp(mode, "core")) {
		struct rlimit r = { RLIM_INFINITY, RLIM_INFINITY };
		setrlimit(RLIMIT_CORE, &r);
		execv(argv[2], argv + 2);
		return 1;
	}
	if (!strcmp(mode, "panic")) {
		int fd = open("/proc/sysrq-trigger", O_WRONLY);
		return write(fd, "c", 1) != 1;
	}
	if (!strncmp(mode, "leak", 4))
		return leak(mode);
	if (!strcmp(mode, "nopreempt"))
		return nopreempt();
	return 2;
}

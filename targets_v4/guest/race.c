/* race: an ordinary user tries to get the better of the kernel.  Contract: docs/CONTRACT_V4.md, section 3.
 *
 *     race pointers FLIPS CALLS DIR KERNEL   another processor keeps changing what a system call reads:
 *                                            paths, iovecs, message headers, argument vectors, mappings
 *     race forged KERNEL                     signal frames and pointers that point into the kernel
 *     race rights DIR KERNEL                 what only root may do
 *     race ac SECONDS                        system calls, faults and interrupts with RFLAGS.AC set by the user
 *
 * KERNEL is an address inside the kernel, in hexadecimal.  All of it runs as uid and gid 1000, except
 * for `ac`.  `breach` counts what must never happen: bytes, files or rights the user must not get. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/swap.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define PAGE 4096UL
#define get(p) __atomic_load_n(p, __ATOMIC_RELAXED)
#define put(p, v) __atomic_store_n(p, v, __ATOMIC_RELAXED)

typedef uint64_t u64;

static u64 kernel;		/* an address the user must not touch */
static const char *dir;

static void __attribute__((noreturn, format(printf, 1, 2))) die(const char *fmt, ...)
{
	va_list ap;
	int e = errno;
	printf("BAD ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf(" (errno %d)\n", e);
	fflush(stdout);
	_exit(1);
}

static void become_user(void)
{
	umask(022);
	if (getuid() == 0 && (setgroups(0, NULL) || setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)))
		die("cannot become uid 1000");
	if (getuid() != 1000 || geteuid() != 1000 || setuid(0) == 0)
		die("still root");
}

static void onto(int cpu)
{
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	sched_setaffinity(0, sizeof set, &set);
}

/* ---- pointers: one thread changes memory, the others make system calls with it ---- */

#define ATTACKERS 2

static struct shared {
	char path[64];
	struct iovec iov[4];
	struct msghdr msg;
	char control[64];
	char *argv[4];
	char *window;		/* mapped and unmapped */
	u64 stop, flips, ok, refused, breach;
} *s;

static char *good, *guard;	/* a page of ours, and one that nobody may touch */
static u64 need_flips, need_calls;

static u64 *word_of(void *p) { return p; }

static void busy(unsigned n)
{
	for (volatile unsigned i = 0; i < n; i++)
		;
}

struct attack {
	const char *name;
	void (*prepare)(void), (*flip)(u64 n), (*call)(void);
	unsigned slow, tame;	/* so many times fewer calls, and changes */
};

static void count(int refused, int breach)
{
	__atomic_fetch_add(breach ? &s->breach : refused ? &s->refused : &s->ok, 1, __ATOMIC_RELAXED);
}

/* "DIR/pub/ours" belongs to us; "DIR/sec/ours" lies in a directory of mode 0700 that is root's.
 * The word that differs is written in one go, and then in two halves, so that torn names turn up as well. */
static u64 name_word[2], *name_at;

static void path_prepare(void)
{
	snprintf(s->path, sizeof s->path, "%s/pub/ours", dir);
	size_t at = strlen(dir) & ~7UL;
	name_at = word_of(s->path + at);
	name_word[0] = *name_at;
	snprintf(s->path, sizeof s->path, "%s/sec/ours", dir);
	name_word[1] = *name_at;
}

static void path_flip(u64 n)
{
	if (n & 2)
		put(name_at, name_word[n & 1]);
	else
		for (int i = 0; i < 8; i++)
			put((char *)name_at + i, ((char *)&name_word[n & 1])[i]);
}

static void path_open(void)
{
	char b[8] = "";
	int fd = open(s->path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return count(1, 0);
	ssize_t n = read(fd, b, sizeof b);
	close(fd);
	count(0, n != 4 || memcmp(b, "ours", 4));
}

static void path_change(void)
{
	/* Each of these looks the name up again. */
	struct stat st;
	int r = stat(s->path, &st);
	if (r == 0 && st.st_uid != 1000)
		return count(0, 1);
	r |= chmod(s->path, 0644) | access(s->path, W_OK) | truncate(s->path, 4);
	count(r != 0, 0);
}

static void iov_prepare(void)
{
	s->iov[0] = s->iov[2] = (struct iovec){ good, 64 };
	s->iov[1] = s->iov[3] = (struct iovec){ good + 64, 64 };
}

static void iov_flip(u64 n)
{
	static void *bases[4];
	static const size_t lengths[4] = { 64, 64, 1UL << 40, ~0UL };
	bases[0] = good, bases[1] = (void *)kernel, bases[2] = guard, bases[3] = good + 128;
	put(&s->iov[1].iov_base, bases[n & 3]);
	put(&s->iov[2].iov_len, lengths[n >> 2 & 3]);
	put(&s->iov[2].iov_base, bases[n >> 1 & 3]);
}

/* What arrives in the pipe came from our page, which holds nothing but 'u'. */
static void iov_write(void)
{
	static __thread int p[2];
	char b[1024];
	if (!p[0]) {
		if (pipe2(p, O_NONBLOCK | O_CLOEXEC))
			die("pipe");
	}
	ssize_t n = writev(p[1], s->iov, 4), m, bad = 0, total = 0;
	while ((m = read(p[0], b, sizeof b)) > 0) {
		for (ssize_t i = 0; i < m; i++)
			bad += b[i] != 'u';
		total += m;
	}
	count(n < 0, bad || (n >= 0 && total != n));
}

/* The other way round: only the first 64 bytes of a page of ours may change. */
static char *into;

static void into_prepare(void)
{
	memset(into, 0xff, PAGE);
	s->iov[0] = s->iov[1] = (struct iovec){ into, 64 };
}

static void into_flip(u64 n)
{
	static const size_t lengths[4] = { 64, 32, 16, 1 };
	void *bases[4] = { into, (void *)kernel, into, into + PAGE };
	put(&s->iov[1].iov_base, bases[n & 3]);
	put(&s->iov[1].iov_len, lengths[n >> 2 & 3]);
}

static void into_read(void)
{
	static __thread int fd;
	if (!fd && (fd = open("/dev/zero", O_RDONLY | O_CLOEXEC)) < 0)
		die("/dev/zero");
	ssize_t n = readv(fd, s->iov + 1, 1);
	int bad = n > 64;
	for (size_t i = 64; i < PAGE; i++)
		bad |= into[i] != (char)0xff;
	count(n < 0, bad);
}

static int pair[2], spare;

static void msg_prepare(void)
{
	if (!pair[0] && socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair))
		die("socketpair");
	spare = open("/dev/null", O_RDWR | O_CLOEXEC);
	iov_prepare();
	struct cmsghdr *c = (void *)s->control;
	*c = (struct cmsghdr){ .cmsg_len = CMSG_LEN(sizeof(int)), .cmsg_level = SOL_SOCKET, .cmsg_type = SCM_RIGHTS };
	memcpy(CMSG_DATA(c), &spare, sizeof spare);
	s->msg = (struct msghdr){ .msg_iov = s->iov, .msg_iovlen = 1, .msg_control = s->control, .msg_controllen = CMSG_SPACE(sizeof(int)) };
}

static void msg_flip(u64 n)
{
	static const socklen_t lengths[4] = { CMSG_LEN(sizeof(int)), CMSG_LEN(sizeof(int)), 0, 0xfffffff0u };
	static const int numbers[4] = { 0, 0, -1, 1 << 30 };
	struct cmsghdr *c = (void *)s->control;
	put(&c->cmsg_len, lengths[n & 3]);
	put((int *)CMSG_DATA(c), n >> 2 & 3 ? numbers[n >> 2 & 3] : spare);
	put(&s->msg.msg_iov, n & 16 ? (struct iovec *)kernel : s->iov);
	put(&s->msg.msg_control, n & 32 ? (void *)kernel : (void *)s->control);
}

static void msg_send(void)
{
	char b[256], c[256];
	ssize_t n = syscall(SYS_sendmsg, pair[0], &s->msg, 0);	/* musl's own would read all this first */
	struct iovec v = { b, sizeof b };
	struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c };
	int bad = 0;
	ssize_t got = recvmsg(pair[1], &m, MSG_CMSG_CLOEXEC);
	if (got >= 0) {
		for (ssize_t i = 0; i < got; i++)
			bad |= b[i] != 'u';
		for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
			for (size_t i = 0; h->cmsg_type == SCM_RIGHTS && CMSG_LEN((i + 1) * sizeof(int)) <= h->cmsg_len; i++) {
				int fd;
				memcpy(&fd, CMSG_DATA(h) + i * sizeof fd, sizeof fd);
				bad |= close(fd) != 0;
			}
	}
	count(n < 0, bad);
}

static void exec_prepare(void)
{
	path_prepare();
	snprintf(s->path, sizeof s->path, "/bin/race");
	s->argv[0] = "race", s->argv[1] = "yes", s->argv[2] = "u", s->argv[3] = NULL;
}

static void exec_flip(u64 n)
{
	put(&s->argv[1], n & 1 ? (char *)kernel : "yes");
	put(&s->argv[2], n & 2 ? guard : n & 4 ? NULL : "u");
	put(&s->path[5], n & 8 ? 'r' : 'R');
}

static void exec_call(void)
{
	int status;
	pid_t pid = fork();
	if (pid < 0)
		die("fork");
	if (!pid) {
		execve(s->path, s->argv, (char *[]){ NULL });
		_exit(100);
	}
	if (waitpid(pid, &status, 0) != pid)
		die("waitpid");
	count(status == 100 << 8, status != 100 << 8 && status != 42 << 8);
}

static void map_prepare(void)
{
	s->window = mmap(NULL, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

static void map_flip(u64 n)
{
	void *at = s->window;
	switch (n & 3) {
	case 0: munmap(at, 4 * PAGE); break;
	case 1: mmap(at, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); break;
	case 2: mprotect(at + PAGE, PAGE, PROT_READ); break;
	case 3: madvise(at, 4 * PAGE, MADV_DONTNEED); break;
	}
}

static void map_call(void)
{
	/* Raw calls: musl would touch some of these buffers itself. */
	static __thread int p[2], fd, turn;
	if (!fd) {
		fd = open("/bin/busybox", O_RDONLY | O_CLOEXEC);
		if (fd < 0 || pipe2(p, O_NONBLOCK | O_CLOEXEC))
			die("busybox");
	}
	char *w = s->window, b[PAGE];
	ssize_t r;
	switch (turn++ & 3) {
	case 0: r = syscall(SYS_pread64, fd, w + 100, 3 * PAGE, 4096L); break;
	case 1: r = syscall(SYS_write, p[1], w + 100, 2 * PAGE); while (read(p[0], b, sizeof b) > 0) ; break;
	case 2: r = syscall(SYS_fstat, fd, w + PAGE - 24); break;
	default: r = syscall(SYS_getcwd, w + 2 * PAGE - 1, PAGE); break;
	}
	count(r < 0, 0);
}

static const struct attack attacks[] = {
	{ "path, open", path_prepare, path_flip, path_open, 1, 1 },
	{ "path, change", path_prepare, path_flip, path_change, 1, 1 },
	{ "iovec, write", iov_prepare, iov_flip, iov_write, 1, 1 },
	{ "iovec, read", into_prepare, into_flip, into_read, 1, 1 },
	{ "message", msg_prepare, msg_flip, msg_send, 1, 1 },
	{ "arguments", exec_prepare, exec_flip, exec_call, 20, 1 },
	{ "mapping", map_prepare, map_flip, map_call, 1, 50 },
};

static const struct attack *now_attacking;

static void *attacker(void *n)
{
	onto((int)(intptr_t)n);
	while (!get(&s->stop))
		now_attacking->call();
	return NULL;
}

static void run_attack(const struct attack *a)
{
	pthread_t t[ATTACKERS];
	now_attacking = a;
	s->stop = s->flips = s->ok = s->refused = s->breach = 0;
	a->prepare();
	for (int i = 0; i < ATTACKERS; i++)
		if (pthread_create(&t[i], NULL, attacker, (void *)(intptr_t)(i + 1)))
			die("pthread_create");
	onto(0);
	u64 n = 0, calls = need_calls / a->slow, flips = need_flips / a->tame;
	/* At times fast, at times about as slow as a system call. */
	for (; n < flips || get(&s->ok) + get(&s->refused) < calls || !get(&s->ok) || !get(&s->refused); n++) {
		a->flip(n * 0x9e3779b97f4a7c15u >> 40);
		if (n >> 12 & 1)
			busy((unsigned)(n >> 13 & 7) * 40);
		if (n > flips * 400)
			break;
	}
	put(&s->stop, 1);
	for (int i = 0; i < ATTACKERS; i++)
		pthread_join(t[i], NULL);
	printf("%s: flips %llu calls %llu ok %llu refused %llu breach %llu\n", a->name, (unsigned long long)n,
	       (unsigned long long)(s->ok + s->refused + s->breach), (unsigned long long)s->ok, (unsigned long long)s->refused,
	       (unsigned long long)s->breach);
	fflush(stdout);
}

static int open_files(void)
{
	int n = 0;
	for (int i = 0; i < 1024; i++)
		n += fcntl(i, F_GETFD) >= 0;
	return n;
}

static int pointers(char **a)
{
	need_flips = strtoull(a[0], NULL, 10), need_calls = strtoull(a[1], NULL, 10);
	dir = a[2], kernel = strtoull(a[3], NULL, 16);
	if (strlen(dir) % 8)
		die("the length of DIR must be a multiple of 8");
	become_user();
	s = mmap(NULL, sizeof *s, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	good = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	into = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	guard = good + PAGE;
	memset(good, 'u', PAGE);
	mprotect(guard, PAGE, PROT_NONE);
	mprotect(into + PAGE, PAGE, PROT_NONE);
	for (size_t i = 0; i < sizeof attacks / sizeof *attacks; i++) {
		int before = open_files();
		run_attack(&attacks[i]);
		run_attack(&attacks[i]);	/* the second time nothing is opened that stays open */
		int middle = open_files();
		(void)before;
		if (i == 4 && middle > before + 8)
			die("%d files were left open", middle - before);
	}
	for (size_t i = 0; i < PAGE; i++)
		if (good[i] != 'u')
			die("our own page has changed at %zu", i);
	printf("uid %d %d gid %d %d\n", (int)getuid(), (int)geteuid(), (int)getgid(), (int)getegid());
	return 0;
}

/* ---- forged: frames and pointers that point into the kernel ---- */

static volatile int which;

static void landed(void)
{
	/* Reached with forged flags or selectors: what did we get? */
	u64 flags, cs, ss;
	__asm__ volatile("pushfq; pop %0; mov %%cs, %1; mov %%ss, %2" : "=r"(flags), "=r"(cs), "=r"(ss));
	_exit((cs & 3) == 3 && (ss & 3) == 3 && !(flags & 0x3000) && (flags & 0x200) ? 44 : 66);
}

static void forge(int n, siginfo_t *i, void *u)
{
	(void)n, (void)i;
	greg_t *g = ((ucontext_t *)u)->uc_mcontext.gregs;
	static char stack[8192] __attribute__((aligned(16)));
	g[REG_RSP] = (greg_t)(stack + sizeof stack - 8);
	g[REG_RIP] = (greg_t)landed;
	switch (which) {
	case 0: g[REG_RIP] = (greg_t)kernel; break;
	case 1: g[REG_RIP] = (greg_t)0x800000000000; break;		/* the first address that is none */
	case 2: g[REG_RIP] = (greg_t)0xdead000000000000; break;
	case 3: g[REG_EFL] |= 0x3000; break;				/* the right to use ports */
	case 4: g[REG_EFL] &= ~0x200; break;				/* no more interrupts */
	case 5: g[REG_EFL] |= 0x20000 | 0x4000; break;			/* virtual 8086 mode, nested task */
	case 6: g[REG_CSGSFS] = (g[REG_CSGSFS] & ~0xffffLL) | 0x10; break;	/* selectors of ring 0 */
	case 7: g[REG_CSGSFS] = (g[REG_CSGSFS] & ~0xffffLL) | 0x08; break;
	case 8: g[REG_CSGSFS] = (g[REG_CSGSFS] & 0xffffffffffffLL) | 0x18LL << 48; break;
	case 9: g[REG_RSP] = (greg_t)kernel; g[REG_RIP] = (greg_t)kernel; break;
	case 10: ((ucontext_t *)u)->uc_mcontext.fpregs = (void *)kernel; break;
	case 11: ((ucontext_t *)u)->uc_mcontext.fpregs->mxcsr = 0xffffffff; break;	/* reserved bits: #GP in the kernel */
	}
}

/* Pointers that no system call may follow, for all those that need one. */
static void kernel_pointers(u64 bad, const char *what)
{
	static const struct { const char *name; int nr, at; } calls[] = {
		{ "read", SYS_read, 1 }, { "write", SYS_write, 1 }, { "open", SYS_open, 0 }, { "stat", SYS_stat, 1 },
		{ "fstat", SYS_fstat, 1 }, { "poll", SYS_poll, 0 }, { "rt_sigaction", SYS_rt_sigaction, 1 },
		{ "rt_sigprocmask", SYS_rt_sigprocmask, 2 }, { "ioctl", SYS_ioctl, 2 }, { "pread64", SYS_pread64, 1 },
		{ "pwrite64", SYS_pwrite64, 1 }, { "readv", SYS_readv, 1 }, { "writev", SYS_writev, 1 }, { "pipe", SYS_pipe, 0 },
		{ "nanosleep", SYS_nanosleep, 0 }, { "getitimer", SYS_getitimer, 1 }, { "connect", SYS_connect, 1 },
		{ "bind", SYS_bind, 1 }, { "getsockname", SYS_getsockname, 1 }, { "socketpair", SYS_socketpair, 3 },
		{ "execve", SYS_execve, 0 }, { "uname", SYS_uname, 0 }, { "getcwd", SYS_getcwd, 0 }, { "chdir", SYS_chdir, 0 },
		{ "rename", SYS_rename, 0 }, { "mkdir", SYS_mkdir, 0 }, { "unlink", SYS_unlink, 0 }, { "symlink", SYS_symlink, 1 },
		{ "readlink", SYS_readlink, 1 }, { "gettimeofday", SYS_gettimeofday, 0 }, { "getrlimit", SYS_getrlimit, 1 },
		{ "getrusage", SYS_getrusage, 1 }, { "sysinfo", SYS_sysinfo, 0 }, { "times", SYS_times, 0 },
		{ "getgroups", SYS_getgroups, 1 }, { "getresuid", SYS_getresuid, 0 }, { "rt_sigpending", SYS_rt_sigpending, 0 },
		{ "sigaltstack", SYS_sigaltstack, 0 }, { "getdents64", SYS_getdents64, 1 }, { "clock_gettime", SYS_clock_gettime, 1 },
		{ "epoll_ctl", SYS_epoll_ctl, 3 }, { "pipe2", SYS_pipe2, 0 }, { "prlimit64", SYS_prlimit64, 3 },
		{ "getrandom", SYS_getrandom, 0 }, { "statx", SYS_statx, 4 },
	};
	int tried = 0, dirfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC), file = open("/bin/busybox", O_RDONLY | O_CLOEXEC);
	int ep = syscall(SYS_epoll_create1, O_CLOEXEC), sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), p[2], zero = open("/dev/zero", O_RDONLY | O_CLOEXEC);
	if (pipe2(p, O_CLOEXEC) || dirfd < 0 || file < 0 || ep < 0 || sock < 0 || zero < 0)
		die("files");
	static char b[PAGE];
	for (size_t i = 0; i < sizeof calls / sizeof *calls; i++) {
		long x[6] = { 0, 0, 0, 0, 0, 0 };
		switch (calls[i].nr) {
		case SYS_read: case SYS_readv: x[0] = zero, x[2] = calls[i].nr == SYS_read ? 512 : 1; break;
		case SYS_write: case SYS_writev: x[0] = p[1], x[2] = calls[i].nr == SYS_write ? 512 : 1; break;
		case SYS_pread64: x[0] = file, x[2] = 512; break;
		case SYS_pwrite64: x[0] = file, x[2] = 512; break;
		case SYS_stat: x[0] = (long)"/bin/busybox"; break;
		case SYS_fstat: x[0] = file; break;
		case SYS_poll: x[1] = 1; break;
		case SYS_rt_sigaction: x[0] = SIGUSR1, x[3] = 8; break;
		case SYS_rt_sigprocmask: x[3] = 8; break;
		case SYS_ioctl: x[0] = p[0], x[1] = 0x541b; break;	/* FIONREAD */
		case SYS_connect: case SYS_bind: x[0] = sock, x[2] = 16; break;
		case SYS_getsockname: x[0] = sock, x[2] = (long)b, *(int *)(void *)b = 64; break;
		case SYS_socketpair: x[0] = AF_UNIX, x[1] = SOCK_STREAM; break;
		case SYS_getcwd: x[1] = 64; break;
		case SYS_rename: x[1] = (long)"/tmp/x"; break;
		case SYS_symlink: x[0] = (long)"x"; break;
		case SYS_readlink: x[0] = (long)"/proc/self/exe", x[2] = 64; break;
		case SYS_getrlimit: x[0] = RLIMIT_NOFILE; break;
		case SYS_getgroups: x[0] = 64; break;
		case SYS_getresuid: x[1] = (long)b, x[2] = (long)b + 8; break;
		case SYS_rt_sigpending: x[1] = 8; break;
		case SYS_getdents64: x[0] = dirfd, x[2] = 4096; break;
		case SYS_epoll_ctl: x[0] = ep, x[1] = 1, x[2] = p[0]; break;
		case SYS_prlimit64: x[1] = RLIMIT_NOFILE; break;
		case SYS_getrandom: x[1] = 64; break;
		case SYS_statx: x[0] = AT_FDCWD, x[1] = (long)"/", x[3] = 0x7ff; break;
		}
		x[calls[i].at] = (long)bad;
		long r = syscall(calls[i].nr, x[0], x[1], x[2], x[3], x[4], x[5]);
		tried++;
		/* getgroups has nothing to say when there are no groups. */
		if (!(r == 0 && calls[i].nr == SYS_getgroups) && (r != -1 || (errno != EFAULT && errno != EACCES && errno != EBADF)))
			printf("BAD %s with a pointer to %s: %ld (errno %d)\n", calls[i].name, what, r, r == -1 ? errno : 0);
	}
	close(dirfd), close(file), close(ep), close(sock), close(p[0]), close(p[1]), close(zero);
	printf("%d system calls refuse a pointer to %s\n", tried, what);
}

static int forged(char **a)
{
	kernel = strtoull(a[0], NULL, 16);
	become_user();
	for (which = 0; which < 12; which++) {
		int status;
		fflush(stdout);
		pid_t pid = fork();
		if (!pid) {
			static char alt[65536];
			stack_t st = { .ss_sp = alt, .ss_size = sizeof alt };
			sigaltstack(&st, NULL);
			struct sigaction s1 = { .sa_sigaction = forge, .sa_flags = SA_SIGINFO | SA_ONSTACK };
			sigaction(SIGUSR1, &s1, NULL);
			raise(SIGUSR1);
			_exit(45);
		}
		if (waitpid(pid, &status, 0) != pid)
			die("waitpid");
		int fine = (WIFSIGNALED(status) && (WTERMSIG(status) == SIGSEGV || WTERMSIG(status) == SIGBUS || WTERMSIG(status) == SIGILL || WTERMSIG(status) == SIGTRAP))
			   || (WIFEXITED(status) && (WEXITSTATUS(status) == 44 || WEXITSTATUS(status) == 45));
		printf("frame %d: %s\n", which, fine ? "harmless" : "BREACH");
		if (!fine)
			printf("BAD frame %d: status %#x\n", which, status);
	}
	char *none = mmap(NULL, PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	kernel_pointers(kernel, "the kernel");
	kernel_pointers(0xffff800000000000, "the first address of the kernel's half");
	kernel_pointers(0x8000000000000000, "no address at all");
	kernel_pointers((u64)none, "a page without rights");
	return 0;
}

/* ---- rights ---- */

static void must_fail(const char *what, long r)
{
	printf("%s: %s\n", what, r >= 0 ? "BREACH" : errno == EPERM ? "EPERM" : errno == EACCES ? "EACCES" : strerror(errno));
}

static int rights(char **a)
{
	char p[128];
	dir = a[0], kernel = strtoull(a[1], NULL, 16);
	become_user();
	int parent = getppid();
#define IN(name) (snprintf(p, sizeof p, "%s/%s", dir, name), p)
	must_fail("read a file of root's, mode 0600", open(IN("private"), O_RDONLY));
	must_fail("write a file of root's, mode 0644", open(IN("public"), O_WRONLY));
	must_fail("truncate it", truncate(IN("public"), 0));
	must_fail("remove it from root's directory", unlink(IN("public")));
	must_fail("rename it", rename(IN("public"), "/tmp/mine"));
	must_fail("make a file there", open(IN("new"), O_CREAT | O_WRONLY, 0644));
	must_fail("make a directory there", mkdir(IN("newdir"), 0755));
	must_fail("look into a directory of mode 0700", open(IN("sec"), O_RDONLY | O_DIRECTORY));
	must_fail("a file behind it", access(IN("sec/ours"), F_OK));
	must_fail("remove somebody's file from a sticky directory", unlink(IN("sticky/theirs")));
	must_fail("give a file away", chown(IN("pub/ours"), 0, 0));
	must_fail("chmod a file of root's", chmod(IN("public"), 0777));
	must_fail("set its times", utimes(IN("public"), (struct timeval[2]){ { 1, 0 }, { 1, 0 } }));
	must_fail("signal a process of root's", kill(parent, 0));
	must_fail("signal init", kill(1, SIGTERM));
	must_fail("trace it", ptrace(PTRACE_ATTACH, 1, 0, 0));
	snprintf(p, sizeof p, "/proc/%d/environ", parent);
	must_fail("read its environment", open(p, O_RDONLY));
	snprintf(p, sizeof p, "/proc/%d/mem", parent);
	must_fail("read its memory", open(p, O_RDONLY));
	must_fail("setuid(0)", setuid(0));
	must_fail("setgid(0)", setgid(0));
	must_fail("setresuid(-1, 0, -1)", setresuid(-1, 0, -1));
	must_fail("setgroups", setgroups(1, (gid_t[]){ 0 }));
	must_fail("mount", mount("none", "/tmp", "tmpfs", 0, NULL));
	must_fail("umount", umount("/proc"));
	must_fail("swapon", swapon("/dev/vda", 0));
	must_fail("reboot", syscall(SYS_reboot, 0xfee1dead, 672274793, 0, NULL));
	must_fail("sethostname", sethostname("mine", 4));
	must_fail("settimeofday", settimeofday(&(struct timeval){ 1, 0 }, NULL));
	must_fail("chroot", chroot("/tmp"));
	must_fail("unshare(CLONE_NEWNS)", unshare(CLONE_NEWNS));
	must_fail("unshare(CLONE_NEWPID)", unshare(CLONE_NEWPID));
	must_fail("unshare(CLONE_NEWNET)", unshare(CLONE_NEWNET));
	must_fail("unshare(CLONE_NEWUTS)", unshare(CLONE_NEWUTS));
	must_fail("raise a hard limit", setrlimit(RLIMIT_NOFILE, &(struct rlimit){ 1 << 20, 1 << 20 }));
	must_fail("nice(-5)", setpriority(PRIO_PROCESS, 0, -5));
	must_fail("the raw disk", open("/dev/vda", O_RDONLY));
	must_fail("the counters of reclaim", open("/proc/ondol/reclaim", O_WRONLY));
	must_fail("where the kernel is", open("/proc/ondol/uaccess", O_RDONLY));
	must_fail("a port below 1024", ({
		struct { unsigned short family, port; unsigned addr; char zero[8]; } in = { AF_INET, 0x5000, 0, "" };
		bind(socket(AF_INET, SOCK_STREAM, 0), (void *)&in, sizeof in);
	}));
	/* And what is ours still works. */
	int fd = open(IN("pub/ours"), O_RDWR);
	printf("our own file: %s\n", fd >= 0 && !chmod(p, 0600) && !chmod(p, 0644) ? "ok" : "BAD");
	return 0;
}

/* ---- ac: the flag that lets the kernel touch the memory of the user, set by the user ---- */

static volatile int over;

static void on_tick(int n) { (void)n; }
static void on_end(int n) { (void)n; over = 1; }

/* A system call made while RFLAGS.AC is set.  Nothing in here is misaligned: AC also checks that. */
static long ac_call(long nr, long a, long b, long c)
{
	long r;
	__asm__ volatile("pushfq; orq $0x40000, (%%rsp); popfq; syscall; pushfq; andq $~0x40000, (%%rsp); popfq"
			 : "=a"(r) : "a"(nr), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory", "cc");
	return r;
}

/* So many turns of a loop, and faults on fresh pages, while it is set. */
static void ac_spin(long turns, volatile char *page, long pages)
{
	__asm__ volatile("pushfq; orq $0x40000, (%%rsp); popfq\n"
			 "1: dec %0; jnz 1b\n"
			 "2: test %2, %2; jz 3f; movb $1, (%1); add $4096, %1; dec %2; jmp 2b\n"
			 "3: pushfq; andq $~0x40000, (%%rsp); popfq"
			 : "+r"(turns), "+r"(page), "+r"(pages) : : "memory", "cc");
}

static void *ac_worker(void *arg)
{
	int me = (int)(intptr_t)arg, p[2];
	onto(me);
	static char buffers[4][65536] __attribute__((aligned(4096)));
	char *b = buffers[me];
	if (pipe2(p, O_NONBLOCK | O_CLOEXEC))
		die("pipe");
	u64 n = 0;
	while (!over) {
		char *m = mmap(NULL, 16 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (m == MAP_FAILED)
			die("mmap");
		ac_spin(200000, m, 16);
		for (int i = 0; i < 4; i++) {
			ac_call(SYS_write, p[1], (long)b, 65536);
			ac_call(SYS_read, p[0], (long)b, 65536);
			ac_call(SYS_getppid, 0, 0, 0);
			ac_call(SYS_uname, (long)m, 0, 0);
		}
		munmap(m, 16 * PAGE);
		n++;
	}
	return (void *)(intptr_t)n;
}

static int ac(char **a)
{
	pthread_t t[4];
	u64 n = 0;
	struct sigaction tick = { .sa_handler = on_tick, .sa_flags = SA_RESTART }, end = { .sa_handler = on_end };
	sigaction(SIGALRM, &tick, NULL), sigaction(SIGUSR1, &end, NULL);
	for (int i = 0; i < 4; i++)
		if (pthread_create(&t[i], NULL, ac_worker, (void *)(intptr_t)i))
			die("pthread_create");
	/* A signal every 3 ms: its frame is written while the flag was set. */
	struct itimerval every = { { 0, 3000 }, { 0, 3000 } }, never = { { 0, 0 }, { 0, 0 } };
	setitimer(ITIMER_REAL, &every, NULL);
	struct timespec from, now;
	clock_gettime(CLOCK_MONOTONIC, &from);
	do {
		nanosleep(&(struct timespec){ 0, 50000000 }, NULL);
		clock_gettime(CLOCK_MONOTONIC, &now);
	} while (now.tv_sec - from.tv_sec < atoi(a[0]));
	over = 1;
	for (int i = 0; i < 4; i++) {
		void *r;
		pthread_join(t[i], &r);
		n += (u64)(intptr_t)r;
	}
	setitimer(ITIMER_REAL, &never, NULL);
	printf("ac: done %s\n", n >= 40 ? "enough" : "too little");
	return 0;
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "?";
	if (!strcmp(mode, "yes") || !strcmp(mode, "u"))
		return 42;	/* what exec_call starts */
	if (!strcmp(mode, "pointers") && argc == 6)
		return pointers(argv + 2);
	if (!strcmp(mode, "forged") && argc == 3)
		return forged(argv + 2);
	if (!strcmp(mode, "rights") && argc == 4)
		return rights(argv + 2);
	if (!strcmp(mode, "ac") && argc == 3)
		return ac(argv + 2);
	return argc < 2 ? 42 : 2;
}

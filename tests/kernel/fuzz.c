/*
 * System calls with random arguments, against the kernel this runs on.
 *
 *     fuzz calls SEED CHILDREN CALLS [-v]     children that make random calls, three at a time
 *     fuzz elf SEED COUNT FILE                damaged copies of an executable, started
 *     fuzz frames SEED COUNT                  rt_sigreturn to random register sets
 *     fuzz attacks FIRST STEP                 things known to be hard on a kernel, one at a time
 *
 * Programs may die here, the kernel may not. At the end the parent checks that the machine still
 * works and that the memory came back, and prints "fuzz: ok".
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef uint64_t u64;
#define LEN(a) (sizeof(a) / sizeof *(a))
#define PAGE 4096ul

/* What the arguments of a call mean, one letter each:
 *   f descriptor   b buffer   l length   p path   o file offset   i small number   F flags
 *   s signal   P process   m mode   a mapped address   L mapping length   n any number   */
static const struct call {
	short nr;
	const char *args;
} calls[] = {
	{0, "fbl"}, {1, "fbl"}, {2, "pFm"}, {3, "f"}, {4, "pb"}, {5, "fb"}, {6, "pb"}, {7, "bii"},
	{8, "foi"}, {9, "aLiFfo"}, {10, "aLi"}, {11, "aL"}, {12, "a"}, {13, "sbbi"}, {14, "ibbi"},
	{16, "fnb"}, {17, "fblo"}, {18, "fblo"}, {19, "fbi"}, {20, "fbi"}, {21, "pi"}, {22, "b"},
	{23, "ibbbb"}, {24, ""}, {25, "aLLia"}, {26, "aLi"}, {27, "aLb"}, {28, "aLi"}, {32, "f"},
	{33, "ff"}, {35, "bb"}, {36, "ib"}, {37, "n"}, {38, "ibb"}, {39, ""}, {40, "ffbl"},
	{41, "iii"}, {44, "fbliii"}, {53, "iiib"}, {56, "Fabbn"}, {57, ""}, {58, ""}, {59, "pbb"}, {61, "PbFb"},
	{62, "Ps"}, {63, "b"}, {72, "fib"}, {72, "fin"}, {72, "ffi"}, {73, "fi"}, {74, "f"}, {75, "f"}, {76, "po"},
	{77, "fo"}, {78, "fbl"}, {79, "bl"}, {80, "p"}, {81, "f"}, {82, "pp"}, {83, "pm"}, {84, "p"},
	{85, "pm"}, {86, "pp"}, {87, "p"}, {88, "pp"}, {89, "pbl"}, {90, "pm"}, {91, "fm"}, {92, "pnn"},
	{93, "fnn"}, {94, "pnn"}, {95, "m"}, {96, "bb"}, {97, "ib"}, {98, "ib"}, {99, "b"}, {100, "b"},
	{102, ""}, {104, ""}, {105, "n"}, {106, "n"}, {107, ""}, {108, ""}, {109, "PP"}, {110, ""}, {111, ""},
	{112, ""}, {113, "nn"}, {114, "nn"}, {115, "ib"}, {116, "ib"}, {117, "nnn"}, {118, "bbb"},
	{119, "nnn"}, {120, "bbb"}, {121, "P"}, {122, "n"}, {123, "n"}, {124, "P"}, {127, "bi"},
	{128, "bbbi"}, {129, "Psb"}, {130, "bi"}, {131, "bb"}, {132, "pb"}, {133, "pmn"}, {135, "n"},
	{137, "pb"}, {138, "fb"}, {140, "iP"}, {141, "iPi"}, {143, "Pb"}, {144, "Pib"}, {145, "P"},
	{146, "i"}, {147, "i"}, {149, "aL"}, {150, "aL"}, {151, "i"}, {152, ""}, {157, "ibbbb"}, {157, "nnnnn"},
	{158, "na"}, {160, "ib"}, {161, "p"}, {162, ""}, {164, "bb"}, {165, "pppFb"}, {166, "pi"}, {169, "nnnb"},
	{170, "bl"}, {171, "bl"}, {186, ""}, {187, "fol"}, {200, "Ps"}, {201, "b"}, {202, "aiibbn"},
	{202, "bFnbbn"}, {203, "Plb"}, {204, "Plb"}, {217, "fbl"}, {218, "b"}, {221, "fooi"}, {227, "ib"},
	{228, "nb"}, {229, "ib"}, {230, "iibb"}, {234, "PPs"}, {235, "pb"}, {247, "iPbFb"}, {257, "fpFm"},
	{258, "fpm"}, {259, "fpmn"}, {260, "fpnnF"}, {261, "fpb"}, {262, "fpbF"}, {263, "fpF"}, {264, "fpfp"},
	{265, "fpfpF"}, {266, "pfp"}, {267, "fpbl"}, {268, "fpm"}, {269, "fpi"}, {270, "ibbbbb"},
	{271, "bibbi"}, {277, "fooi"}, {280, "fpbF"}, {285, "fioo"}, {288, "fbbF"}, {292, "ffF"}, {293, "bF"},
	{295, "fbio"}, {296, "fbio"}, {302, "Pibb"}, {306, "f"}, {309, "bb"}, {316, "fpfpi"}, {318, "blF"},
	{322, "fpbbF"}, {325, "aLi"}, {326, "fbfbli"}, {327, "fbioni"}, {328, "fbioni"}, {332, "fpFFb"},
	{334, "bnin"}, {435, "bl"}, {436, "ffi"}, {437, "fpbi"}, {439, "fpiF"}, {452, "fpmF"},
};

static u64 state;
static int verbose, console = 2;
static pid_t parent;
static unsigned char *arena;	/* 16 pages of data, then nothing */
#define ARENA (16 * PAGE)

static u64 rnd(void)
{
	u64 z = (state += 0x9e3779b97f4a7c15);
	z = (z ^ z >> 30) * 0xbf58476d1ce4e5b9;
	z = (z ^ z >> 27) * 0x94d049bb133111eb;
	return z ^ z >> 31;
}

static u64 below(u64 n) { return rnd() % n; }

static void say(const char *f, ...)
{
	char b[512];
	va_list ap;
	va_start(ap, f);
	int n = vsnprintf(b, sizeof b, f, ap);
	va_end(ap);
	if (syscall(SYS_write, console, b, n) < 0) {
		console = syscall(SYS_open, "/dev/console", O_WRONLY);
		syscall(SYS_write, console, b, n);
	}
}

static u64 number(void)
{
	static const u64 edge[] = {
		0, 1, 2, 3, 4, 7, 8, 9, 16, 24, 63, 64, 65, 100, 127, 128, 255, 256, 511, 512, 1023, 1024, 4095, 4096, 4097,
		8192, 65535, 65536, 999999, 1000000, 999999999, 1000000000, 0x7ffffffe, 0x7fffffff, 0x80000000, 0x80000001,
		0xfffffffe, 0xffffffff, 0x100000000, 0x7ffffffff000, 0x7fffffffffff, 0x800000000000, 0xffff800000000000,
		0xffff800000200000, 0xffffffff80200000, 0xffffd00000002000, 0x1fffffffffffff, 0x2000000000000000,
		0x7ffffffffffff000, 0x7ffffffffffffffe, 0x7fffffffffffffff, 0x8000000000000000, 0x8000000000000001,
		0xfffffffffffff000, 0xfffffffffffffffe, 0xffffffffffffffff,
	};
	switch (below(6)) {
	case 0: return rnd();
	case 1: return below(64);
	case 2: return -(u64)below(5000);
	case 3: return 1ul << below(64);
	default: return edge[below(LEN(edge))];
	}
}

static u64 pointer(void)
{
	switch (below(24)) {
	case 0: return 0;
	case 1: return number();
	case 2: return (u64)arena + ARENA - below(200);		/* runs into the hole */
	case 3: return (u64)arena + ARENA;
	case 4: return (u64)&pointer;				/* read-only */
	case 5: return (u64)arena + PAGE * (1 + below(14)) - below(64);
	default: return (u64)arena + below(ARENA / 8) * 8;
	}
}

static const char *const paths[] = {
	"a", "b", "c", "d", "d/a", "d/b", "d/d", "link", "loop", "d/../a", "./a", "..", ".", "/", "", "//", "nothing/x", "a/x",
	"d/", "a/", "fifo", "/dev/null", "/dev/zero", "/dev/full", "/dev/urandom", "/dev/tty", "/dev/console",
	"/proc", "/proc/self", "/proc/self/maps", "/proc/self/smaps", "/proc/self/stat", "/proc/self/status",
	"/proc/self/fd", "/proc/self/fd/0", "/proc/self/fd/3", "/proc/self/fd/5", "/proc/self/exe", "/proc/self/cwd",
	"/proc/self/cmdline", "/proc/self/environ", "/proc/self/statm", "/proc/1/maps", "/proc/1/stat", "/proc/1/fd",
	"/proc/meminfo", "/proc/stat", "/proc/mounts", "/proc/uptime", "/proc/loadavg", "/proc/version",
	"/proc/cpuinfo", "/proc/999999/stat", "/proc/self/task", "/etc/passwd",
};

static u64 path(void)
{
	static char buffers[4][5000];
	static int turn;
	char *b = buffers[turn++ & 3];
	switch (below(20)) {
	case 0: return pointer();
	case 1:	/* a long name or path */
		memset(b, 'x', 4999);
		for (int i = 254 + below(3); i < 4998 && below(2); i += 256)
			b[i] = '/';
		b[below(2) ? 254 + below(3) : 4093 + below(5)] = 0;
		return (u64)b;
	case 2:
		for (int i = 0; i < 8; i++)
			b[i] = rnd();
		b[8] = 0;
		return (u64)b;
	case 3:	/* ends where the memory ends */
		strcpy((char *)arena + ARENA - 2, "a");
		return (u64)arena + ARENA - 2;
	default:;
		const char *p = paths[below(LEN(paths))];
		/* Linux does not let anybody write to a running program; root would cut this one short. */
		return (u64)(getuid() == 0 && strstr(p, "exe") ? "a" : p);
	}
}

static u64 argument(char kind)
{
	if (below(30) == 0)
		kind = "fblpoiFsPmaLn"[below(13)];
	switch (kind) {
	case 'f':
		switch (below(12)) {
		case 0: return number();
		case 1: return AT_FDCWD;
		default: return below(20);
		}
	case 'b': return pointer();
	case 'l':
		switch (below(4)) {
		case 0: return number();
		case 1: return below(ARENA);
		default: return below(300);
		}
	case 'p': return path();
	case 'o':
		switch (below(4)) {
		case 0: return number();
		case 1: return below(1 << 30);
		default: return below(20000);
		}
	case 'i': return below(8) ? below(20) : number();
	case 'F': return below(3) == 0 ? number() : below(2) ? 1ul << below(32) | 1ul << below(32) : below(4096);
	case 's': return below(8) ? below(66) : number();
	case 'P': return below(4) ? (u64)getpid() : below(2) ? below(40) : number();
	case 'm': return below(8) ? below(010000) | (below(3) ? 0 : 1u << (12 + below(4))) : number();
	case 'a':
		switch (below(4)) {
		case 0: return pointer();
		case 1: return number() & -PAGE;
		default: return 0x10000000 + below(64) * PAGE;
		}
	case 'L': return below(6) ? below(40) * PAGE : number();
	default: return number();
	}
}

/* Structures: numbers, pointers into the arena, and pairs that look like an iovec or a timespec. */
static void refill(void)
{
	u64 *w = (u64 *)arena;
	for (int n = below(400); n > 0; n--) {
		size_t at = below(ARENA / 8 - 4);
		switch (below(6)) {
		case 0: w[at] = pointer(), w[at + 1] = below(5000); break;
		case 1: w[at] = below(3), w[at + 1] = below(1000000); break;
		case 2: w[at] = 0; break;
		case 3: ((unsigned *)w)[2 * at] = below(20), ((unsigned *)w)[2 * at + 1] = rnd(); break;
		case 4: w[at] = path(); break;
		default: w[at] = number();
		}
	}
}

static int wanted(long nr, u64 *a)
{
	/* What could end or cripple the parent. */
	pid_t p = a[nr == SYS_tgkill || nr == SYS_rt_tgsigqueueinfo || nr == SYS_setpriority];
	switch (nr) {
	case SYS_kill:
	case SYS_tkill:
	case SYS_rt_sigqueueinfo:
	case SYS_tgkill:
	case SYS_rt_tgsigqueueinfo:
	case SYS_setpriority:
	case SYS_prlimit64:
		return p != 0 && p != -1 && p != 1 && p != parent && p != -parent;
	case SYS_reboot:
		return (unsigned)a[0] != 0xfee1dead;
	case SYS_clone:		/* the end of a sibling can send any signal, SIGKILL too */
		return !(a[0] & CLONE_PARENT);
	case SYS_mount:		/* without /proc the parent sees nothing; attack_mounts has these */
	case SYS_umount2:
		return 0;
	}
	return 1;
}

static void one_call(int depth);

static void after_fork(long r, int depth)
{
	if (r != 0)
		return;
	if (depth < 2)
		for (int i = below(6); i > 0; i--)
			one_call(depth + 1);
	syscall(SYS_exit_group, 0);
}

static void one_call(int depth)
{
	const struct call *c = &calls[below(LEN(calls))];
	long nr = below(50) ? c->nr : (long)below(500);
	u64 a[6] = {0};
	for (int i = 0; i < 6; i++)
		a[i] = argument(i < (int)strlen(c->args) ? c->args[i] : 'n');
	if (nr == SYS_exit || nr == SYS_exit_group || nr == SYS_rt_sigreturn || nr == SYS_pause || !wanted(nr, a))
		return;
	if (nr == SYS_fork || nr == SYS_vfork)
		nr = SYS_clone, a[0] = SIGCHLD, a[1] = 0;
	if (nr == SYS_clone) {
		if (depth > 1)
			return;
		/* Without memory of its own the new one needs a stack of its own. */
		if (a[0] & CLONE_VM && !(a[0] & CLONE_VFORK))
			a[0] &= ~(u64)CLONE_VM;
		if (a[0] & CLONE_VM)
			a[0] |= CLONE_VFORK;
		if (!(a[0] & CLONE_VM) || below(4))
			a[1] = 0;
	}
	if (verbose)
		say("[%d] %ld(%#lx, %#lx, %#lx, %#lx, %#lx, %#lx)\n", getpid(), nr, a[0], a[1], a[2], a[3], a[4], a[5]);
	long r = syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
	if (nr == SYS_clone)
		after_fork(r, depth);
}

static void playground(void)
{
	char dir[64];
	snprintf(dir, sizeof dir, "/tmp/fz%d", getpid());
	mkdir(dir, 0777);
	chdir(dir);
	int fd = open("a", O_RDWR | O_CREAT, 0666);
	for (int i = 0; i < 9; i++)
		write(fd, arena, 1000);
	mkdir("d", 0777);
	fd = open("d/b", O_RDWR | O_CREAT, 0666);
	ftruncate(fd, 100000);
	symlink("d/b", "link");
	symlink("loop", "loop");
	mkfifo("fifo", 0666);
	open("fifo", O_RDWR | O_NONBLOCK);
	open("d", O_RDONLY | O_DIRECTORY);
	open("/dev/zero", O_RDWR);
	open("/dev/null", O_RDWR);
	open("/dev/tty", O_RDWR | O_NONBLOCK);
	open("/proc/self/status", O_RDONLY);
	open("/dev/ttyS0", O_RDWR | O_NONBLOCK | O_NOCTTY);
	int p[2];
	pipe2(p, O_NONBLOCK);
	pipe(p);
	mmap((void *)0x10000000, 32 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
	mmap((void *)0x10020000, 8 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
	mmap((void *)0x10028000, 8 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 0);
}

static void child(int count)
{
	setsid();
	setpriority(PRIO_PROCESS, 0, 1);	/* the parent watches the time */
	arena = mmap(0, ARENA + PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	munmap(arena + ARENA, PAGE);
	playground();
	refill();
	if (below(2)) {
		setgid(1000);
		setuid(1000);
	}
	for (int i = 0; i < count; i++) {
		if (below(20) == 0)
			refill();
		one_call(0);
	}
	syscall(SYS_exit_group, 0);
}

static u64 now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000ul + t.tv_nsec / 1000000;
}

/* Waits for a program, but not for ever. */
static int finish(pid_t p, u64 ms)
{
	int status = 0;
	for (u64 end = now_ms() + ms; waitpid(p, &status, WNOHANG) == 0; usleep(1000))
		if (now_ms() > end)
			kill(p, SIGKILL);
	return status;
}

static void clean(pid_t pid)
{
	pid_t p = fork();
	if (p == 0) {
		char dir[64];
		snprintf(dir, sizeof dir, "/tmp/fz%d", pid);
		execl("/bin/busybox", "rm", "-rf", dir, (char *)0);
		_exit(1);
	}
	finish(p, 5000);
}

static void run_calls(u64 seed, int children, int count)
{
	struct { pid_t pid; u64 end; int n; } job[3] = {{0}};
	int next = 0, left = children, died = 0, slow = 0;
	while (left > 0) {
		for (int i = 0; i < 3; i++) {
			if (!job[i].pid && next < children) {
				state = seed * 1000003 + next;
				if (next % 25 == 0 || verbose)
					say("fuzz: child %d\n", next);
				pid_t p = fork();
				if (p == 0)
					child(count);
				if (p < 0) {
					say("fuzz: fork: %s\n", strerror(errno));
					usleep(100000);
					continue;
				}
				job[i].pid = p, job[i].end = now_ms() + 3000, job[i].n = next++;
			}
			int status = 0;
			pid_t p = job[i].pid;
			if (!p)
				continue;
			pid_t r = waitpid(p, &status, WNOHANG);
			if (r == p) {
				died += WIFSIGNALED(status);
				clean(p);
				job[i].pid = 0, left--;
			} else if (now_ms() > job[i].end) {
				kill(p, SIGKILL);
				slow += job[i].end != 0;
				job[i].end = -1;
			}
		}
		usleep(5000);
	}
	say("fuzz: %d children, %d died of a signal, %d stopped after 3 s\n", children, died, slow);
}

static void run_elf(u64 seed, int count, const char *file)
{
	static unsigned char image[1 << 20], copy[1 << 20];
	int fd = open(file, O_RDONLY);
	ssize_t size = read(fd, image, sizeof image);
	close(fd);
	int started = 0;
	for (int i = 0; i < count; i++) {
		state = seed * 1000003 + i;
		memcpy(copy, image, size);
		for (int n = 1 + below(3); n > 0; n--) {
			/* The header or a program header: a field, or a byte of it. */
			u64 at = below(2) ? below(64) : 64 + below(56 * 6);
			u64 v = number();
			memcpy(copy + (below(2) ? at & ~7ul : at), &v, below(3) ? 8 : 1 + below(4));
		}
		ssize_t cut = below(8) ? size : (ssize_t)below(size);
		if (i % 100 == 0)
			say("fuzz: file %d\n", i);
		fd = open("/tmp/x", O_WRONLY | O_CREAT | O_TRUNC, 0755);
		write(fd, copy, cut);
		close(fd);
		pid_t p = fork();
		if (p == 0) {
			int null = open("/dev/null", O_RDWR);
			dup2(null, 1), dup2(null, 2);
			execl("/tmp/x", "x", "null-read", (char *)0);
			_exit(99);
		}
		int status = finish(p, 500);
		started += !(WIFEXITED(status) && WEXITSTATUS(status) == 99);
	}
	unlink("/tmp/x");
	say("fuzz: %d files, %d of them started\n", count, started);
}

static void handler(int s) { (void)s; }

static void run_frames(u64 seed, int count)
{
	int signals = 0;
	for (int i = 0; i < count; i++) {
		state = seed * 1000003 + i;
		if (i % 200 == 0)
			say("fuzz: frame %d\n", i);
		pid_t p = fork();
		if (p == 0) {
			static u64 frame[1024] __attribute__((aligned(64)));
			arena = mmap(0, ARENA + PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			signal(SIGUSR1, handler);
			if (below(2))
				for (int s = 1; s < 32; s++)
					signal(s, below(3) ? handler : (void (*)(int))number());
			for (size_t w = 0; w < LEN(frame); w++)
				frame[w] = below(3) == 0 ? number() : below(2) ? (u64)frame + 8 * below(1000) : 0;
			frame[(40 + 23 * 8 - 184) / 8 + 16] = below(3) ? (u64)&_exit : number();
			__asm__ volatile("mov %0, %%rsp; mov $15, %%eax; syscall; ud2" : : "r"(frame + below(64)) : "memory");
			__builtin_unreachable();
		}
		int status = finish(p, 200);
		signals += WIFSIGNALED(status);
	}
	say("fuzz: %d frames, %d programs died of a signal\n", count, signals);
}

static long free_kib(void)
{
	char b[2048] = "";
	sync();
	int fd = open("/proc/meminfo", O_RDONLY);
	read(fd, b, sizeof b - 1);
	close(fd);
	char *at = strstr(b, "MemAvailable:");
	return at ? atol(at + 13) : -1;
}

/* Is the machine still good for something? */
static int healthy(void)
{
	char b[100] = "";
	FILE *f = popen("/bin/busybox echo one two | /bin/busybox sed s/two/three/", "r");
	if (!f || !fgets(b, sizeof b, f) || strcmp(b, "one three\n") || pclose(f)) {
		say("fuzz: a pipeline gives '%s'\n", b);
		return 0;
	}
	int fd = open("/tmp/health", O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (write(fd, "health", 6) != 6 || fsync(fd) || pread(fd, b, 6, 0) != 6 || memcmp(b, "health", 6)) {
		say("fuzz: files do not work: %s\n", strerror(errno));
		return 0;
	}
	close(fd);
	unlink("/tmp/health");
	struct timespec t = {0, 30000000};
	return nanosleep(&t, 0) == 0;
}

/* --- one attack at a time ------------------------------------------------------------------- */

/* Each of these once was, or easily could be, the end of the kernel. */

static void attack_clock(void)
{
	struct timespec far = {INT64_MAX, 0}, almost = {9223372036, 999999999}, t;
	struct timeval tv = {INT64_MAX / 2, 999999};
	clock_settime(CLOCK_REALTIME, &far);
	clock_gettime(CLOCK_REALTIME, &t);
	clock_settime(CLOCK_REALTIME, &almost);
	clock_gettime(CLOCK_REALTIME, &t);
	syscall(SYS_settimeofday, &tv, 0);
	clock_gettime(CLOCK_REALTIME, &t);
	close(open("stamp", O_CREAT | O_WRONLY, 0600));
	for (long early = 0; early < 1L << 40; early = early * 4 + 1) {
		clock_settime(CLOCK_REALTIME, &(struct timespec){early / 1000000000, early % 1000000000});
		static const char *const files[] = {"/proc/stat", "/proc/uptime", "/proc/self/stat", "/proc/meminfo"};
		char text[2048];
		for (size_t i = 0; i < LEN(files); i++) {
			int f = open(files[i], O_RDONLY);
			while (read(f, text, sizeof text) > 0)
				;
			close(f);
		}
		close(open("stamp", O_CREAT | O_WRONLY, 0600)), utimensat(AT_FDCWD, "stamp", 0, 0);
	}
	for (int c = -64; c < 32; c++)
		syscall(SYS_clock_nanosleep, c, 0, &(struct timespec){0, 1}, 0), syscall(SYS_clock_gettime, c, &t);
}

static void attack_timers(void)
{
	signal(SIGALRM, handler), signal(SIGVTALRM, handler), signal(SIGPROF, handler);
	for (int which = 0; which < 3; which++) {
		struct itimerval v = {.it_interval = {INT64_MAX, 999999}, .it_value = {0, 1}};
		setitimer(which, &v, 0);
		for (u64 end = now_ms() + 50; now_ms() < end;)
			;
		v.it_value = v.it_interval;
		setitimer(which, &v, 0);
		getitimer(which, &v);
	}
	poll(0, 0, 20);
}

static void attack_altstack(void)
{
	struct sigaction act = {.sa_handler = handler, .sa_flags = SA_ONSTACK};
	stack_t s = {.ss_sp = (void *)-8192L, .ss_size = 1 << 20};
	sigaction(SIGUSR1, &act, 0);
	syscall(SYS_sigaltstack, &s, 0);
	raise(SIGUSR1);
}

static void attack_empty_writes(void)
{
	int p[2];
	struct iovec none[4] = {{0, 0}, {arena, 0}, {(void *)-1, 0}, {0, 0}};
	pipe2(p, O_NONBLOCK);
	write(p[1], 0, 0), writev(p[1], none, 4), writev(p[1], none, 0), readv(p[0], none, 4), read(p[0], 0, 0);
	write(p[1], arena, 5000), write(p[1], 0, 0), writev(p[1], none, 4), write(p[1], (void *)-1, 0);
	int f = open("empty", O_CREAT | O_RDWR | O_APPEND, 0600);
	write(f, 0, 0), pwritev(f, none, 4, INT64_MAX), readv(f, none, 4), pread(f, arena, 1, INT64_MAX);
}

static void attack_far_offsets(void)
{
	static const long far[] = {INT64_MAX, INT64_MAX - 1, INT64_MAX - 4095, INT64_MAX - 4096, INT64_MIN, 1L << 47,
		1L << 44, (1L << 44) - 1, (1L << 32) * 4096, 4L << 30, -1};
	struct rlimit all = {RLIM_INFINITY, RLIM_INFINITY};
	char page[8192];
	signal(SIGXFSZ, SIG_IGN), setrlimit(RLIMIT_FSIZE, &all);
	int f = open("far", O_CREAT | O_RDWR, 0600), d = open(".", O_RDONLY | O_DIRECTORY), out = open("out", O_CREAT | O_RDWR, 0600);
	int proc = open("/proc/self/maps", O_RDONLY), procs = open("/proc", O_RDONLY | O_DIRECTORY);
	int fds[] = {f, d, proc, procs, open("/dev/zero", O_RDWR), open("/proc/self/mem", O_RDWR)};
	for (size_t i = 0; i < LEN(far); i++) {
		for (size_t k = 0; k < LEN(fds); k++) {
			int fd = fds[k];
			lseek(fd, far[i], SEEK_SET), read(fd, page, 4097), write(fd, page, 4097), lseek(fd, far[i], SEEK_CUR);
			syscall(SYS_getdents64, fd, page, sizeof page), lseek(fd, far[i], SEEK_END), lseek(fd, far[i], SEEK_DATA);
			pread(fd, page, 4097, far[i]), pwrite(fd, page, 4097, far[i]);
			off_t at = far[i], to = far[LEN(far) - 1 - i];
			sendfile(out, fd, &at, 1 << 20), copy_file_range(fd, &at, out, &to, 1 << 20, 0);
			struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_END, .l_start = far[i], .l_len = to};
			fcntl(fd, F_SETLK, &l), fcntl(fd, F_GETLK, &l), fcntl(fd, F_OFD_SETLK, &l);
			void *m = mmap(0, 8192, PROT_READ, MAP_SHARED, fd, far[i] & -4096L);
			if (m != MAP_FAILED)
				mincore(m, 8192, (void *)page), munmap(m, 8192);
			syscall(SYS_readahead, fd, far[i], to), posix_fadvise(fd, far[i], to, POSIX_FADV_DONTNEED);
			syscall(SYS_sync_file_range, fd, far[i], to, 7);
		}
		ftruncate(f, far[i]), fallocate(f, 0, far[i], 1), fallocate(f, 1, 1, far[i]), fallocate(f, 0, far[i], far[i]);
		ftruncate(f, 0);
	}
}

/* A buffer that lives in the file being read or written: the page has to come from the file system
 * while the file system is at work. */
static void attack_own_mapping(void)
{
	int f = open("self", O_CREAT | O_RDWR, 0600), d = open("/", O_RDONLY | O_DIRECTORY);
	ftruncate(f, 1 << 20);
	char *m = mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
	pwrite(f, m + 4096, 200000, 0);
	pwrite(f, m, 200000, 300000);
	lseek(f, 0, SEEK_SET), read(f, m + 100000, 300000);
	syscall(SYS_getdents64, d, m + 500000, 4096);
	getcwd(m + 520000, 4096), fstat(f, (void *)(m + 530000));
	strcpy(m + 540000, "self"), open(m + 540000, O_RDONLY), stat(m + 540000, (void *)(m + 550000));
	rename(m + 540000, strcpy(m + 560000, "self2")), readlink("/proc/self/exe", m + 570000, 4096);
	int p[2];
	pipe2(p, O_NONBLOCK), write(p[1], m + 600000, 65536), read(p[0], m + 700000, 65536);
	/* the file gets shorter under the buffer */
	struct iovec v[2] = {{m, 4096}, {m + 900000, 100000}};
	ftruncate(f, 5000), writev(f, v, 2), readv(f, v, 2), write(p[1], m + 8192, 100);
	char *argv[] = {m + 540000, m + 4096, 0}, **bad = (char **)(m + 65536);
	execve(m + 540000, argv, bad), execve("/bin/faulttest", bad, bad);
}

/* 64 TiB of nothing: whatever takes a step per page of it takes forever. */
static void attack_vast_mapping(void)
{
	static char text[1 << 16];
	size_t size = 1UL << 46;
	int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
	char *m = mmap(0, size, PROT_READ | PROT_WRITE, flags, -1, 0);
	static const char *const files[] = {"/proc/self/smaps", "/proc/self/maps", "/proc/self/statm", "/proc/self/status"};
	for (size_t i = 0; i < size / 16; i += size / 64)
		m[i] = 1;
	for (size_t i = 0; i < LEN(files); i++) {
		int f = open(files[i], O_RDONLY);
		while (read(f, text, sizeof text) > 0)
			;
		close(f);
	}
	for (int advice = 0; advice < 25; advice++)
		madvise(m, size, advice);
	msync(m, size, MS_SYNC), mprotect(m, size, PROT_READ), mincore(m, size, arena);
	if (fork() == 0)
		_exit(0);
	wait(0);
	m = mremap(m, size, size / 2, 0), m = mremap(m, size / 2, size / 2 + 4096, MREMAP_MAYMOVE);
	write(1, m, 0), munmap(m, size);
	mmap(0, size, PROT_READ, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
	/* This takes all memory, and then has to end when it is told to. */
	if (fork() == 0)
		mmap(0, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE | MAP_POPULATE, -1, 0);
}

/* Calls that take seconds. The kernel is not preemptible, but nobody may have to wait that long. */
static void attack_long_calls(void)
{
	size_t vast = 1UL << 40, big = 2 << 20;
	struct iovec same[1024];
	for (int kind = 0; kind < 7; kind++) {
		pid_t p = fork();
		if (p == 0) {
			char *m = mmap(0, vast, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
			for (size_t i = 0; i < LEN(same); i++)
				same[i] = (struct iovec){m, big};
			int zero = open("/dev/zero", O_RDWR), f = open("long", O_CREAT | O_RDWR | O_TRUNC, 0600);
			switch (kind) {
			case 0: madvise(m, vast, 22 /* MADV_POPULATE_READ */); break;
			case 1: readv(zero, same, LEN(same)); break;
			case 2: getrandom(m, big, 0), syscall(SYS_getrandom, m, 1UL << 27, 0); break;
			case 3: mincore(m, vast, (void *)(m + big)); break;
			case 4: ftruncate(f, 1L << 31), readv(f, same, LEN(same)); break;
			case 6: write(open("/dev/console", O_WRONLY), memset(m, 0, 32 << 20), 32 << 20); break;
			case 5: ftruncate(f, 1L << 31), sendfile(open("/dev/null", O_WRONLY), f, 0, 1L << 31); break;
			}
			_exit(0);
		}
		u64 worst = 0;
		for (int i = 0; i < 20; i++) {
			u64 t = now_ms();
			usleep(10000);
			t = now_ms() - t;
			worst = t > worst ? t : worst;
		}
		int status;
		say("fuzz: long call %d %s, 10 ms of sleep took up to %d ms\n", kind,
			waitpid(p, &status, WNOHANG) == 0 ? "goes on" : "is over", (int)worst);
		u64 t = now_ms();
		kill(p, SIGKILL), waitpid(p, 0, 0);
		if (worst > 300 || now_ms() - t > 300)
			say("fuzz: the machine is not well: call %d keeps everybody waiting\n", kind);
	}
}

static void attack_limits(void)
{
	struct rlimit all = {RLIM_INFINITY, RLIM_INFINITY};
	for (int r = 0; r < 16; r++)
		setrlimit(r, &all);
	syscall(SYS_poll, arena, 0xffffffff, 0), syscall(SYS_poll, arena, 1 << 20, 0);
	syscall(SYS_select, INT32_MAX, arena, arena, arena, &(struct timeval){0, 0});
	dup2(0, 1 << 20), dup2(0, (1 << 20) - 1), dup2(0, INT32_MAX), fcntl(0, F_DUPFD, (1 << 20) - 1);
	syscall(SYS_close_range, 3, 0xffffffff, 0);
	syscall(SYS_setgroups, 65537, arena), syscall(SYS_setgroups, 0x7fffffff, arena), syscall(SYS_setgroups, 65536, arena);
	syscall(SYS_getrandom, arena, SIZE_MAX, 0), syscall(SYS_sched_getaffinity, 0, SIZE_MAX, arena);
	struct rlimit none = {0, 0};
	for (int r = 0; r < 16; r++)
		setrlimit(r, &none);
	brk((char *)sbrk(0) + 65536), fork(), open("/", O_RDONLY), mmap(0, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	char deep[100000];
	memset(deep, 1, sizeof deep);
	__asm__ volatile("" : : "r"(deep) : "memory");
}

/* The hogs take one kind of kernel memory until there is no more, together with their children. */

static void four(void)
{
	fork(), fork();
}

static void lift(void)
{
	struct rlimit many = {1 << 20, 1 << 20}, all = {RLIM_INFINITY, RLIM_INFINITY};
	setrlimit(RLIMIT_NOFILE, &many), setrlimit(RLIMIT_SIGPENDING, &all), setrlimit(RLIMIT_NPROC, &all);
}

static void hog_pipes(void)
{
	lift(), four();
	for (int p[2]; pipe2(p, O_NONBLOCK) == 0;)
		while (write(p[1], arena, 65536) > 0)
			;
	pause();
}

static void hog_files(void)
{
	lift(), four();
	while (open("/bin/busybox", O_RDONLY) >= 0)
		;
	pause();
}

static void hog_locks(void)
{
	four();
	char name[32];
	snprintf(name, sizeof name, "locks%d", getpid());
	int f = open(name, O_CREAT | O_RDWR, 0600);
	for (long i = 0;; i++) {
		struct flock l = {.l_type = F_WRLCK, .l_start = i * 2, .l_len = 1};
		if (fcntl(f, F_SETLK, &l) != 0)
			break;
	}
	pause();
}

static void hog_maps(void)
{
	four();
	for (int i = 0; mmap(0, 4096, i % 2 ? PROT_READ : PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) != MAP_FAILED; i++)
		;
	pause();
}

/* One touched page per 2 MiB: as much for page tables as for pages. */
static void hog_tables(void)
{
	four();
	for (;;) {
		char *m = mmap(0, 1 << 30, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
		if (m == MAP_FAILED)
			break;
		for (long i = 0; i < 1 << 30; i += 2 << 20)
			*(volatile char *)(m + i);
	}
	pause();
}

/* Pages of the file cache that cannot be given back because they are mapped. */
static void hog_shared_file(void)
{
	four();
	for (int n = 0;; n++) {
		char name[32];
		snprintf(name, sizeof name, "shared%d-%d", getpid(), n);
		int f = open(name, O_CREAT | O_RDWR, 0600);
		if (f < 0 || ftruncate(f, 64 << 20) != 0)
			break;
		char *m = mmap(0, 64 << 20, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
		if (m == MAP_FAILED)
			break;
		for (long i = 0; i < 64 << 20; i += 4096)
			m[i] = 1;
	}
	pause();
}

static int idle(void *arg)
{
	while (arg == 0)
		pause();
	return 0;
}

static void hog_threads(void)
{
	lift();
	for (;;)
		if (clone(idle, arena + ARENA, CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM, 0) < 0)
			break;
	fork(), open("/bin/busybox", O_RDONLY), mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	pause();
}

static void hog_signals(void)
{
	lift();
	sigset_t all;
	sigfillset(&all), sigprocmask(SIG_BLOCK, &all, 0);
	for (int i = 0; i < 200 && fork() != 0; i++)
		;
	for (int s = 34; s < 64; s++)
		while (syscall(SYS_rt_sigqueueinfo, getpid(), s, &(siginfo_t){.si_code = -1}) == 0)
			;
	pause();
}

static void hog_processes(void)
{
	lift();
	for (;;)
		if (fork() < 0)
			usleep(1000);
}

static void hog_memory(void)
{
	four();
	for (;;) {
		char *m = mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (m != MAP_FAILED)
			memset(m, 1, 1 << 20);
	}
}

static void hog_arguments(void)
{
	four(), four();
	for (;;) {
		static char big[100000], *argv[400];
		memset(big, 'a', sizeof big - 1);
		for (int i = 0; i < 399; i++)
			argv[i] = big;
		execve("/bin/busybox", argv, argv);
		execve("/bin/busybox", argv, (char *[]){0});
	}
}

/* /proc goes away and comes back elsewhere while its files are open and it is somebody's home. */
static void attack_mounts(void)
{
	static const char *const at[] = {"m", "m/n", "/", "/tmp", "."};
	char text[4096];
	int f = open("/proc/self/maps", O_RDONLY), d = open("/proc/self", O_RDONLY | O_DIRECTORY);
	int root = open("/proc", O_RDONLY | O_DIRECTORY), home = open(".", O_RDONLY | O_DIRECTORY);
	mkdir("m", 0755), mkdir("m/n", 0755);
	for (int i = 0; i < 200; i++) {
		fchdir(i % 3 ? home : i % 2 ? d : root);
		umount2("/proc", i % 16);
		read(f, text, sizeof text), lseek(f, 0, SEEK_SET);
		for (int k = 0; k < 2; k++) {
			while (syscall(SYS_getdents64, k ? d : root, text, sizeof text) > 0)
				;
			lseek(k ? d : root, 0, SEEK_SET);
		}
		close(openat(d, "status", O_RDONLY)), close(openat(d, "../meminfo", O_RDONLY)), close(openat(root, "..", O_RDONLY));
		getcwd(text, sizeof text), readlinkat(d, "exe", text, sizeof text), readlinkat(d, "cwd", text, sizeof text);
		fchdir(home);
		const char *place = at[i % LEN(at)];
		mount("proc", place, "proc", i % 7, 0), mount("proc", place, "proc", 0, 0);
		rmdir("m/n"), rename("m", "l"), rename("l", "m"), mkdir("m/n", 0755), chdir("m"), chdir(".."), rmdir("m");
		stat("m/self", (struct stat *)text), getcwd(text, sizeof text), mkdir("m", 0755);
		fchdir(home), umount2(strcmp(place, ".") ? place : getcwd(text, sizeof text), 0);
		mount("proc", "/proc", "proc", 0, 0);
	}
	/* On a directory that is gone already: its number may soon be that of another file. */
	umount2("/proc", 0);
	mkdir("gone", 0755), chdir("gone"), rmdir("../gone");
	int gone = mount("proc", ".", "proc", 0, 0);
	fchdir(home);
	for (int i = 0; i < 20; i++) {
		struct stat s = {0};
		snprintf(text, sizeof text, "next%d", i);
		if (mkdir(text, 0755) == 0 && (strcat(text, "/self"), lstat(text, &s)) == 0)
			say("fuzz: the machine is not well: /proc has moved to a new directory (mount gave %d)\n", gone);
	}
	umount2("/proc", 0);
	if (mount("proc", "/proc", "proc", 0, 0) != 0 || access("/proc/self/stat", R_OK) != 0)
		say("fuzz: the machine is not well: /proc is lost: %s\n", strerror(errno));
}

static const struct attack {
	const char *name;
	void (*run)(void);
	int ms;
} attacks[] = {
	{"clock", attack_clock, 2000}, {"mounts", attack_mounts, 5000}, {"timers", attack_timers, 2000}, {"altstack", attack_altstack, 2000},
	{"empty writes", attack_empty_writes, 2000}, {"far offsets", attack_far_offsets, 10000},
	{"own mapping", attack_own_mapping, 5000}, {"limits", attack_limits, 5000},
	{"vast mapping", attack_vast_mapping, 5000}, {"long calls", attack_long_calls, 10000}, {"hog: threads", hog_threads, 5000},
	{"hog: shared file", hog_shared_file, 5000},
	{"hog: pipes", hog_pipes, 5000}, {"hog: files", hog_files, 5000}, {"hog: locks", hog_locks, 5000},
	{"hog: maps", hog_maps, 5000}, {"hog: page tables", hog_tables, 5000}, {"hog: signals", hog_signals, 5000},
	{"hog: processes", hog_processes, 5000}, {"hog: memory", hog_memory, 5000}, {"hog: arguments", hog_arguments, 5000},
};

/* `which` picks attacks: number FIRST, then every STEP-th. */
static void run_attacks(unsigned first, unsigned step)
{
	for (unsigned i = first; i < LEN(attacks); i += step) {
		const struct attack *a = &attacks[i];
		say("fuzz: attack %s\n", a->name);
		pid_t p = fork();
		if (p == 0) {
			setpgid(0, 0);
			arena = mmap(0, ARENA + PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			memset(arena, 0x5a, ARENA);
			mprotect(arena + ARENA, PAGE, PROT_NONE);
			playground();
			a->run();
			_exit(0);
		}
		int status = finish(p, a->ms);
		for (int i = 0; kill(-p, SIGKILL) == 0 && i < 2000; i++)
			usleep(1000);
		clean(p);
		if (!healthy())
			say("fuzz: the machine is not well after %s\n", a->name);
		say("fuzz: %s: status %#x, %ld KiB free\n", a->name, status, free_kib());
	}
}

int main(int argc, char **argv)
{
	if (argc < 4)
		return 2;
	u64 seed = strtoull(argv[2], 0, 0);
	setsid();
	parent = getpid();
	verbose = !strcmp(argv[argc - 1], "-v");
	signal(SIGCHLD, SIG_DFL);
	mkdir("/bin/sh.d", 0755), rmdir("/bin/sh.d");
	symlink("/bin/busybox", "/bin/sh");
	healthy();
	long before = free_kib();
	if (!strcmp(argv[1], "calls"))
		run_calls(seed, atoi(argv[3]), atoi(argv[4]));
	else if (!strcmp(argv[1], "elf"))
		run_elf(seed, atoi(argv[3]), argv[4]);
	else if (!strcmp(argv[1], "attacks"))
		run_attacks(seed, atoi(argv[3]));
	else
		run_frames(seed, atoi(argv[3]));
	kill(-1, SIGKILL);	/* whatever strays are left */
	usleep(300000);
	while (waitpid(-1, 0, WNOHANG) > 0)
		;
	int good = healthy();
	long after = free_kib();
	say("fuzz: %ld KiB available before, %ld after\n", before, after);
	say(good ? "fuzz: ok\n" : "fuzz: the machine is not well\n");
	sync();
	reboot(RB_POWER_OFF);
	return 1;
}

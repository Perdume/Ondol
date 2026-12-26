/* mem: work that does not fit into 64 MiB.  Contract: docs/CONTRACT_V4.md, section 2.
 *
 *     mem cow DIR MIB SEED ROUNDS          a big process forks; both change and check their copies
 *     mem swapwrite DIR MIB SEED FILE      write() and read() with buffers that are swapped out
 *     mem shared DIR MIB SEED ROUNDS FILE  a file mapped shared, changed and checked
 *     mem check FILE MIB SEED GEN          the file that `shared` or `swapwrite` left
 *     mem hog FILE MIB                     takes memory without end while a thread of it is stuck in the disk
 *     mem watch SECONDS                    how long the memory of an OOM victim takes to come back
 *     mem meter                            what is in use now
 *
 * The first three put a file with their name into DIR as soon as they hold all their memory, and go on
 * when DIR/go exists: so all of it is held at the same moment.  Every word of a page depends on the
 * seed, the page and the generation; the digests can be worked out without running this. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGE 4096UL
#define WORDS (PAGE / 8)
#define get(p) __atomic_load_n(p, __ATOMIC_ACQUIRE)
#define put(p, v) __atomic_store_n(p, v, __ATOMIC_RELEASE)

typedef uint64_t u64;

static const char *mode;

static void __attribute__((noreturn, format(printf, 1, 2))) die(const char *fmt, ...)
{
	va_list ap;
	int e = errno;
	printf("%s: BAD ", mode);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf(" (errno %d)\n", e);
	fflush(stdout);
	_exit(1);
}

static double now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void nap(int ms)
{
	struct timespec t = { ms / 1000, ms % 1000 * 1000000L };
	nanosleep(&t, NULL);
}

static u64 mix(u64 x)
{
	x = (x ^ x >> 30) * 0xbf58476d1ce4e5b9u;
	x = (x ^ x >> 27) * 0x94d049bb133111ebu;
	return x ^ x >> 31;
}

/* What the first word of a page says; the others count on from there. */
static u64 word(u64 seed, u64 page, u64 gen)
{
	return mix(seed + page * 0x9e3779b97f4a7c15u + gen * 0xd1b54a32d192ed03u);
}

static void fill(u64 *p, u64 seed, u64 page, u64 gen)
{
	u64 w = word(seed, page, gen);
	for (size_t i = 0; i < WORDS; i++)
		p[i] = w + i * 0x100000001b3u;
}

static void expect(const u64 *p, u64 seed, u64 page, u64 gen, const char *when)
{
	u64 w = word(seed, page, gen);
	for (size_t i = 0; i < WORDS; i++)
		if (p[i] != w + i * 0x100000001b3u)
			die("%s: page %llu, word %zu is %016llx, not %016llx (generation %llu)", when, (unsigned long long)page, i,
			    (unsigned long long)p[i], (unsigned long long)(w + i * 0x100000001b3u), (unsigned long long)gen);
}

/* From the memory itself: the last word of every page. */
static u64 digest(const u64 *p, u64 pages)
{
	u64 d = 0;
	for (u64 i = 0; i < pages; i++)
		d = d * 31 + p[i * WORDS + WORDS - 1];
	return d;
}

static u64 *map(u64 bytes, int prot, int flags, int fd)
{
	void *p = mmap(NULL, bytes, prot, flags, fd, 0);
	if (p == MAP_FAILED)
		die("mmap of %llu bytes", (unsigned long long)bytes);
	return p;
}

static void meet(const char *dir, const char *name)
{
	char path[256];
	snprintf(path, sizeof path, "%s/%s", dir, name);
	int fd = open(path, O_CREAT | O_WRONLY, 0644);
	if (fd < 0)
		die("cannot make %s", path);
	close(fd);
	snprintf(path, sizeof path, "%s/go", dir);
	while (access(path, F_OK))
		nap(20);
}

static long field(const char *path, const char *name)
{
	char b[8192];
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	ssize_t n = 0, r;
	while ((r = read(fd, b + n, sizeof b - 1 - (size_t)n)) > 0)
		n += r;
	close(fd);
	b[n] = 0;
	size_t len = strlen(name);
	for (char *l = b; l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL)
		if (!strncmp(l, name, len) && strchr(": \t", l[len]) && l[len])
			return strtol(l + len + 1, NULL, 10);
	return -1;
}

/* ---- cow ---- */

/* In round r a side rewrites every third page, beginning with (r + side) % 3; the rest must stay. */
static u64 cow_side(u64 *p, u64 pages, u64 seed, int side, int from, int rounds)
{
	for (int r = from; r < rounds; r++) {
		for (u64 i = 0; i < pages; i++) {
			u64 *q = p + i * WORDS;
			u64 gen = 0;		/* the last round that wrote this page */
			for (int k = r - 1; k >= 0 && !gen; k--)
				if ((i + (u64)k + (u64)side) % 3 == 0)
					gen = (u64)(k + 1) * 2 + (u64)side;
			expect(q, seed, i, gen, side ? "child" : "parent");
			if ((i + (u64)r + (u64)side) % 3 == 0)
				fill(q, seed, i, (u64)(r + 1) * 2 + (u64)side);
		}
	}
	return digest(p, pages);
}

static int cow(char **a)
{
	u64 pages = strtoull(a[1], NULL, 10) << 8, seed = strtoull(a[2], NULL, 10);
	int rounds = atoi(a[3]), up[2], down[2], status;
	u64 *p = map(pages * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1);
	char c;
	for (u64 i = 0; i < pages; i++)
		fill(p + i * WORDS, seed, i, 0);
	if (pipe(up) || pipe(down))
		die("pipe");
	pid_t child = fork();
	if (child < 0)
		die("fork");
	cow_side(p, pages, seed, child == 0, 0, 1);	/* a third of the pages is no longer shared */
	if (!child) {
		if (write(up[1], "x", 1) != 1 || read(down[0], &c, 1) != 1)
			die("pipe to the parent");
		u64 d = cow_side(p, pages, seed, 1, 1, rounds);
		printf("cow: child %016llx\n", (unsigned long long)d);
		fflush(stdout);
		_exit(0);
	}
	if (read(up[0], &c, 1) != 1)
		die("the child is gone");
	meet(a[0], "cow");
	if (write(down[1], "x", 1) != 1)
		die("pipe to the child");
	u64 d = cow_side(p, pages, seed, 0, 1, rounds);
	if (waitpid(child, &status, 0) != child || status)
		die("the child ended with %#x", status);
	printf("cow: parent %016llx\n", (unsigned long long)d);
	return 0;
}

/* ---- swapwrite ---- */

/* Wait until half of the buffer has gone to the disk; say how much has. */
static long swapped_out(long want_kb)
{
	long kb = 0;
	for (double end = now() + 60; now() < end; nap(20))
		if ((kb = field("/proc/self/status", "VmSwap")) >= want_kb)
			break;
	return kb;
}

static int swapwrite(char **a)
{
	u64 mib = strtoull(a[1], NULL, 10), pages = mib << 8, seed = strtoull(a[2], NULL, 10);
	long half = (long)mib * 512;
	u64 *p = map(pages * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1);
	for (u64 i = 0; i < pages; i++)
		fill(p + i * WORDS, seed, i, 0);
	meet(a[0], "swapwrite");
	long out = swapped_out(half);
	int fd = open(a[3], O_CREAT | O_TRUNC | O_RDWR, 0644);
	if (fd < 0)
		die("open %s", a[3]);
	/* One call: the kernel has to bring the buffer back while the file is being written. */
	for (u64 at = 0; at < pages * PAGE;) {
		ssize_t n = write(fd, (char *)p + at, pages * PAGE - at);
		if (n <= 0)
			die("write at %llu gives %zd", (unsigned long long)at, n);
		at += (u64)n;
	}
	if (fsync(fd))
		die("fsync");
	for (u64 i = 0; i < pages; i++)
		fill(p + i * WORDS, seed, i, 1);
	long out2 = swapped_out(half);
	for (u64 at = 0; at < pages * PAGE;) {
		ssize_t n = pread(fd, (char *)p + at, pages * PAGE - at, (off_t)at);
		if (n <= 0)
			die("read at %llu gives %zd", (unsigned long long)at, n);
		at += (u64)n;
	}
	for (u64 i = 0; i < pages; i++)
		expect(p + i * WORDS, seed, i, 0, "read back");
	printf("swapwrite: %016llx write %s read %s\n", (unsigned long long)digest(p, pages), out >= half ? "swapped" : "resident",
	       out2 >= half ? "swapped" : "resident");
	return 0;
}

/* ---- shared ---- */

static int shared(char **a)
{
	u64 pages = strtoull(a[1], NULL, 10) << 8, seed = strtoull(a[2], NULL, 10);
	int rounds = atoi(a[3]), fd = open(a[4], O_CREAT | O_TRUNC | O_RDWR, 0644);
	if (fd < 0 || ftruncate(fd, (off_t)(pages * PAGE)))
		die("make %s", a[4]);
	u64 *p = map(pages * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd);
	for (u64 i = 0; i < pages; i++)
		fill(p + i * WORDS, seed, i, 0);
	meet(a[0], "shared");
	for (int r = 1; r <= rounds; r++) {
		for (u64 i = 0; i < pages; i++) {
			expect(p + i * WORDS, seed, i, (u64)r - 1, "mapped");
			fill(p + i * WORDS, seed, i, (u64)r);
		}
		if (msync(p, pages * PAGE, r & 1 ? MS_SYNC : MS_ASYNC))
			die("msync");
	}
	/* And once through the file. */
	static u64 b[WORDS];
	for (u64 i = 0; i < pages; i++) {
		if (pread(fd, b, PAGE, (off_t)(i * PAGE)) != (ssize_t)PAGE)
			die("pread");
		expect(b, seed, i, (u64)rounds, "read");
	}
	u64 d = digest(p, pages);
	if (munmap(p, pages * PAGE) || fsync(fd))
		die("fsync");
	printf("shared: %016llx\n", (unsigned long long)d);
	return 0;
}

static int check(char **a)
{
	u64 pages = strtoull(a[1], NULL, 10) << 8, seed = strtoull(a[2], NULL, 10), gen = strtoull(a[3], NULL, 10), d = 0;
	static u64 b[WORDS];
	int fd = open(a[0], O_RDONLY);
	if (fd < 0)
		die("open %s", a[0]);
	for (u64 i = 0; i < pages; i++) {
		if (read(fd, b, PAGE) != (ssize_t)PAGE)
			die("short file");
		expect(b, seed, i, gen, "file");
		d = d * 31 + b[WORDS - 1];
	}
	if (read(fd, b, 1) != 0)
		die("the file is too long");
	printf("check: %016llx\n", (unsigned long long)d);
	return 0;
}

/* ---- hog ---- */

static char *hog_file;
static int writing;

static void *stuck(void *unused)
{
	(void)unused;
	static char block[1 << 20];
	int fd = open(hog_file, O_CREAT | O_TRUNC | O_WRONLY, 0644);
	if (fd < 0)
		die("open %s", hog_file);
	memset(block, 'h', sizeof block);
	for (;;) {
		put(&writing, 1);
		if (write(fd, block, sizeof block) < 0 || fsync(fd))
			die("write to %s", hog_file);
	}
}

static int hog(char **a)
{
	u64 pages = strtoull(a[1], NULL, 10) << 8;
	pthread_t t;
	hog_file = a[0];
	prctl(PR_SET_NAME, "memhog");
	if (pthread_create(&t, NULL, stuck, NULL))
		die("pthread_create");
	while (!get(&writing))
		nap(1);
	nap(200);
	u64 *p = map(pages * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1);
	for (u64 i = 0; i < pages; i++)
		p[i * WORDS] = i;
	printf("hog: got all of it\n");
	return 1;
}

/* ---- watch ---- */

struct sample { double at; long free_kb, kills; };

static struct sample sample(void)
{
	struct sample s;
	s.free_kb = field("/proc/meminfo", "MemFree") + field("/proc/meminfo", "SwapFree");
	s.kills = field("/proc/vmstat", "oom_kill");
	s.at = now();
	return s;
}

/* The threads of the process called `mem hog`, and the states they are in. */
static void hog_threads(char *out, size_t size)
{
	DIR *d = opendir("/proc");
	struct dirent *e;
	snprintf(out, size, "0 threads");
	while (d && (e = readdir(d))) {
		char path[64], b[512], states[64] = "";
		int fd, pid = atoi(e->d_name), n = 0;
		if (pid <= 0 || pid == getpid())
			continue;
		snprintf(path, sizeof path, "/proc/%d/stat", pid);
		if ((fd = open(path, O_RDONLY)) < 0)
			continue;
		ssize_t r = read(fd, b, sizeof b - 1);
		close(fd);
		b[r > 0 ? r : 0] = 0;
		if (!strstr(b, "(memhog)"))
			continue;
		snprintf(path, sizeof path, "/proc/%d/task", pid);
		DIR *t = opendir(path);
		struct dirent *f;
		while (t && (f = readdir(t))) {
			if (f->d_name[0] == '.')
				continue;
			char stat[96];
			snprintf(stat, sizeof stat, "/proc/%d/task/%.16s/stat", pid, f->d_name);
			if ((fd = open(stat, O_RDONLY)) < 0)
				continue;
			r = read(fd, b, sizeof b - 1);
			close(fd);
			b[r > 0 ? r : 0] = 0;
			char *s = strrchr(b, ')');
			if (s && n < 60)
				states[n++] = s[2];
		}
		if (t)
			closedir(t);
		snprintf(out, size, "%d threads %s", n, states);
	}
	if (d)
		closedir(d);
}

/* Prints when the kernel killed somebody, and when most of what was gone had come back. */
static int watch(char **a)
{
	if (mlockall(MCL_CURRENT | MCL_FUTURE))
		die("mlockall");
	double end = now() + atof(a[0]);
	struct sample first = sample(), low = first, s;
	printf("watch: starts with %ld kB\n", first.free_kb);
	fflush(stdout);
	while ((s = sample()).kills == first.kills) {
		if (s.free_kb < low.free_kb)
			low = s;
		if (now() > end)
			die("nobody was killed, at least %ld kB were free", low.free_kb);
		nap(20);
	}
	double killed = s.at;
	long lowest = low.free_kb < s.free_kb ? low.free_kb : s.free_kb, half = lowest + (first.free_kb - lowest) / 2;
	while (s.free_kb < half) {
		if (now() > killed + 60)
			die("60 s after the kill only %ld of %ld kB are back", s.free_kb - lowest, first.free_kb - lowest);
		nap(20);
		s = sample();
	}
	char threads[128];
	hog_threads(threads, sizeof threads);
	printf("watch: lowest %ld kB, half of it back after %.2f s, then the victim had %s\n", lowest, s.at - killed, threads);
	return 0;
}

static int meter(void)
{
	static const char *const names[] = { "MemTotal", "MemFree", "MemAvailable", "SwapTotal", "SwapFree" };
	for (size_t i = 0; i < sizeof names / sizeof *names; i++)
		printf("%s %ld\n", names[i], field("/proc/meminfo", names[i]));
	static const char *const counts[] = { "pswpin", "pswpout", "oom_kill", "pgsteal_kswapd" };
	for (size_t i = 0; i < sizeof counts / sizeof *counts; i++)
		printf("%s %ld\n", counts[i], field("/proc/vmstat", counts[i]));
	return 0;
}

int main(int argc, char **argv)
{
	mode = argc > 1 ? argv[1] : "?";
	char **a = argv + 2;
	int n = argc - 2;
	if (!strcmp(mode, "cow") && n == 4)
		return cow(a);
	if (!strcmp(mode, "swapwrite") && n == 4)
		return swapwrite(a);
	if (!strcmp(mode, "shared") && n == 5)
		return shared(a);
	if (!strcmp(mode, "check") && n == 4)
		return check(a);
	if (!strcmp(mode, "hog") && n == 2)
		return hog(a);
	if (!strcmp(mode, "watch") && n == 1)
		return watch(a);
	if (!strcmp(mode, "meter") && n == 0)
		return meter();
	fprintf(stderr, "usage: see mem.c\n");
	return 2;
}

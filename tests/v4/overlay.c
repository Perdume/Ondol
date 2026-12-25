/* overlay.c DIR SEED STEPS: lays random trees over each other, changes the result at random, and tells what
 * happened. overlay.sh compares the lines with those of a Linux. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

static unsigned long state;
static int line;

static unsigned rnd(unsigned n)
{
	state = state * 6364136223846793005ul + 1442695040888963407ul;
	return (state >> 33) % n;
}

static void say(const char *f, ...)
{
	va_list a;
	va_start(a, f);
	printf("%04d ", ++line);
	vprintf(f, a);
	putchar('\n');
	va_end(a);
}

static const char *res(long r)
{
	static char b[4][32];
	static int n;
	n = (n + 1) % 4;
	if (r >= 0)
		snprintf(b[n], 32, "%ld", r);
	else
		snprintf(b[n], 32, "%s", strerror(errno));
	return b[n];
}

#define NAMES 6
/* A path of one to three components under TOP. Few names, so that things meet. */
static char *path(const char *top)
{
	static char b[8][256];
	static int n;
	char *p = b[n = (n + 1) % 8];
	int len = sprintf(p, "%s", top);
	for (int depth = 1 + rnd(3); depth; depth--)
		len += sprintf(p + len, "%s%c", len ? "/" : "", 'a' + rnd(NAMES));
	return p;
}

static void put(const char *p, int size, int flags, int mode)
{
	int fd = open(p, O_WRONLY | O_CREAT | flags, mode);
	char b[5000];
	memset(b, 'A' + rnd(26), sizeof b);
	if (fd >= 0) {
		if (write(fd, b, size) != size)
			say("short write to %s", p);
		close(fd);
	}
}

/* A tree of regular files, directories, links and FIFOs. */
static void grow(const char *top, int count)
{
	mkdir(top, 0755);
	while (count--) {
		char *p = path(top);
		switch (rnd(9)) {
		case 0 ... 3: mkdir(p, 0700 + rnd(0100)); break;
		case 4 ... 5: put(p, rnd(5000), O_EXCL, 0600 + rnd(0200)); break;
		case 6: if (symlink("a/b", p)) {} break;
		case 7: if (mkfifo(p, 0640)) {} break;
		case 8: if (link(path(top), p)) {} break;
		}
	}
}

static int by_name(const void *a, const void *b)
{
	return strcmp(*(char **)a, *(char **)b);
}

/* What is there: with RAW also what an overlay hides. */
static void show(const char *p, const char *label, int raw)
{
	struct stat s;
	if (lstat(p, &s)) {
		say("%s: %s", label, res(-1));
		return;
	}
	char more[128] = "";
	if (S_ISREG(s.st_mode)) {
		unsigned sum = 0;
		int fd = open(p, O_RDONLY), n = 0;
		for (unsigned char b[4096]; fd >= 0 && (n = read(fd, b, sizeof b)) > 0;)
			while (n--)
				sum = sum * 31 + b[n];
		close(fd);
		sprintf(more, " %ld bytes %08x", (long)s.st_size, sum);
	} else if (S_ISLNK(s.st_mode)) {
		more[0] = '>';
		more[1 + (readlink(p, more + 1, 100))] = 0;
	} else if (S_ISCHR(s.st_mode)) {
		sprintf(more, " %d:%d", major(s.st_rdev), minor(s.st_rdev));
	}
	/* The last whiteout of Linux is a link to all others. */
	say("%s: %o %d:%d %d%s", label, s.st_mode, s.st_uid, s.st_gid, S_ISCHR(s.st_mode) || raw ? 0 : (int)s.st_nlink, more);
	if (!S_ISDIR(s.st_mode))
		return;
	char *names[200];
	int n = 0;
	DIR *d = opendir(p);
	if (!d) {
		say("%s: opendir %s", label, res(-1));
		return;
	}
	for (struct dirent *e; (e = readdir(d));) {
		struct stat i;
		int dots = !strcmp(e->d_name, ".") || !strcmp(e->d_name, "..");
		if (!raw && !dots && !fstatat(dirfd(d), e->d_name, &i, AT_SYMLINK_NOFOLLOW) && (i.st_mode & S_IFMT) >> 12 != e->d_type)
			say("%s/%s: type %d in the list", label, e->d_name, e->d_type);
		/* Linux keeps a whiteout at hand in the directory for work. */
		if (e->d_name[0] != '#' || e->d_type != DT_CHR)
			names[n++] = strdup(e->d_name);
	}
	closedir(d);
	qsort(names, n, sizeof *names, by_name);
	for (int i = 0; i < n; i++) {
		char q[512], l[512];
		snprintf(q, sizeof q, "%s/%s", p, names[i]), snprintf(l, sizeof l, "%s/%s", label, names[i]);
		if (i && !strcmp(names[i], names[i - 1]))
			say("%s: twice", l);
		if (strcmp(names[i], ".") && strcmp(names[i], ".."))
			show(q, l, raw);
		else
			say("%s", l);
	}
	while (n--)
		free(names[n]);
}

static struct { int fd; char *map; char name[64]; } held[6];

static void look_at(int i)
{
	char b[16] = "";
	struct stat s;
	if (held[i].fd < 0)
		return;
	int n = pread(held[i].fd, b, 8, 0);
	fstat(held[i].fd, &s);
	/* Linux says 1 even after a file of a lower layer has been removed. */
	int links = s.st_nlink ? s.st_nlink : 1;
	say("  open %s: read %s '%s' size %ld mode %o nlink %d", held[i].name, res(n), b, S_ISREG(s.st_mode) ? (long)s.st_size : 0, s.st_mode, links);
}

static void step(void)
{
	char *p = path("m"), *q = path("m");
	int fd, size = rnd(5000), i = rnd(6);
	struct stat s, t;
	switch (rnd(24)) {
	case 0: case 1:
		fd = open(p, O_WRONLY | O_CREAT | O_NONBLOCK, 0644);
		say("create %s: %s", p, fd < 0 ? res(-1) : "ok");
		if (fd >= 0)
			say("  write: %s", res(write(fd, "contents", 8))), close(fd);
		break;
	case 2:
		fd = open(p, O_WRONLY | O_APPEND | O_NONBLOCK);
		say("append %s: %s", p, fd < 0 ? res(-1) : "ok");
		if (fd >= 0)
			say("  write: %s", res(write(fd, "more", 4))), close(fd);
		break;
	case 3:
		fd = open(p, O_RDWR | O_TRUNC | O_NONBLOCK);
		say("cut %s: %s", p, fd < 0 ? res(-1) : "ok");
		close(fd);
		break;
	case 4: say("truncate %s %d: %s", p, size, res(truncate(p, size))); break;
	case 5: case 6: case 7: say("unlink %s: %s", p, res(unlink(p))); break;
	case 8: case 9: say("mkdir %s: %s", p, res(mkdir(p, 0755))); break;
	case 10: case 11: say("rmdir %s: %s", p, res(rmdir(p))); break;
	case 12: case 13: case 14: say("rename %s %s: %s", p, q, res(rename(p, q))); break;
	case 15: say("exchange %s %s: %s", p, q, res(syscall(SYS_renameat2, AT_FDCWD, p, AT_FDCWD, q, 2))); break;
	case 16: say("no replace %s %s: %s", p, q, res(syscall(SYS_renameat2, AT_FDCWD, p, AT_FDCWD, q, 1))); break;
	case 17: say("link %s %s: %s", p, q, res(link(p, q))); break;
	case 18: say("symlink %s: %s", p, res(symlink("b/c", p))); break;
	case 19: say("chmod %s: %s", p, res(chmod(p, 0700 + rnd(0100)))); break;
	case 20: say("chown %s: %s", p, res(lchown(p, rnd(3), rnd(3)))); break;
	case 21:
		/* Something that stays open while the file is copied. */
		if (held[i].fd >= 0)
			close(held[i].fd);
		held[i].fd = open(p, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
		snprintf(held[i].name, sizeof held[i].name, "%s", p);
		say("hold %s: %s", p, held[i].fd < 0 ? res(-1) : "ok");
		break;
	case 22: say("mknod %s: %s, whiteout: %s", p, res(mknod(p, S_IFCHR | 0600, makedev(1, 3))), res(mknod(q, S_IFCHR | 0600, 0))); break;
	case 23:
		/* The times of a directory do not change when what is in it is only copied. */
		if (!lstat(p, &s)) {
			char dir[256];
			strcpy(dir, p), *strrchr(dir, '/') = 0;
			stat(dir, &t);
			struct timespec at[2] = { { 1000, 5 }, { 2000, 6 } };
			say("times of %s: %s", p, res(utimensat(AT_FDCWD, p, at, AT_SYMLINK_NOFOLLOW)));
			long before = t.st_mtim.tv_nsec;
			stat(dir, &t), lstat(p, &s);
			say("  %ld.%ld, directory %s", (long)s.st_mtim.tv_sec, (long)s.st_mtim.tv_nsec, before == t.st_mtim.tv_nsec ? "the same" : "touched");
		}
		break;
	}
	look_at(i);
}

int main(int c, char **v)
{
	setvbuf(stdout, NULL, _IOFBF, 1 << 16);
	if (c != 4 || chdir(v[1]))
		return perror("chdir"), 1;
	int steps = atoi(v[3]);
	state = atol(v[2]);
	umask(0);
	for (int i = 0; i < 6; i++)
		held[i].fd = -1;
	grow("l1", 40), grow("l2", 40);
	mkdir("up", 0755), mkdir("work", 0755), mkdir("m", 0755);
	const char *options = "lowerdir=l1:l2,upperdir=up,workdir=work,redirect_dir=off,index=off,metacopy=off,xino=off";
	int r = mount("overlay", "m", "overlay", 0, options);
	say("mount: %s", res(r));
	if (r)
		return 1;
	show("m", "m", 0);
	for (int i = 0; i < steps; i++)
		step();
	show("m", "m", 0);
	for (int i = 0; i < 6; i++)
		look_at(i), close(held[i].fd);
	show("up", "up", 1), show("work", "work", 1);
	say("umount: %s", res(umount("m")));
	say("mount again: %s", res(mount("overlay", "m", "overlay", 0, options)));
	show("m", "m", 0);
	say("umount: %s", res(umount("m")));
	say("two layers: %s", res(mount("overlay", "m", "overlay", 0, "lowerdir=up:l1")));
	show("m", "m", 0);
	say("mkdir: %s", res(mkdir("m/new", 0755)));
	say("umount: %s", res(umount("m")));
	show("l1", "l1", 0), show("l2", "l2", 0);
	return 0;
}

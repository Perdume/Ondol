// iofuzz SEED STEPS: random pipes, FIFOs, record locks, poll and signals among four processes.
//
// The processes take orders over pipes. Most calls are made with O_NONBLOCK; now and then one
// may block, and then the others go on around it until it wakes up or a signal ends its call.
// The director finds out who sleeps from /proc, so the transcript depends on the seed alone.
// Odd seeds move whole pages, even ones a few bytes: how much of a mixture fits into a pipe is
// a matter of taste.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { CREW = 4, SLOTS = 8, FD = 10, BASE = 40, PAGE = 4096, MOST = 17 * PAGE };
enum op { PIPE, OPEN, CLOSE, DUP, WRITE, READ, WRITEV, READV, COUNT, POLL, SELECT, LOCK, FLOCK, SEEK, SENDFILE, COPY, FLAGS, STAT, TRUNC, FORK, EXIT };
static const char *names[] = {"pipe", "open", "close", "dup", "write", "read", "writev", "readv", "count", "poll", "select", "lock", "flock",
                              "seek", "sendfile", "copy", "flags", "stat", "trunc", "fork", "exit"};

struct order { int op, wait; long a, b, c, d, e; };
struct reply { long r; int err, piped, usr1, usr2; uint32_t sum; long x[4]; short events[SLOTS]; };

static int to(int s) { return BASE + 4 * s + 1; }
static int orders(int s) { return BASE + 4 * s; }
static int back(int s) { return BASE + 4 * s + 3; }
static int answers(int s) { return BASE + 4 * s + 2; }

static unsigned char buf[MOST];
static uint32_t sum(size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) h = (h ^ buf[i]) * 16777619u;
    return h;
}

// ---- a process that takes orders ----

static volatile int piped, usr1, usr2;
static void handler(int s) { s == SIGPIPE ? piped++ : s == SIGUSR1 ? usr1++ : usr2++; }

static void may_wait(int fd, int yes) {
    int f = fcntl(fd, F_GETFL);
    if (f >= 0) fcntl(fd, F_SETFL, yes ? f & ~O_NONBLOCK : f | O_NONBLOCK);
}

static void obey(int me) {
    for (;;) {
        struct order o;
        struct reply a;
        struct iovec v[3];
        while (read(orders(me), &o, sizeof o) != sizeof o) {}
        memset(&a, 0, sizeof a);
        errno = 0;
        int fd = FD + o.a;
        switch (o.op) {
        case PIPE: {
            int p[2];
            a.r = pipe2(p, o.c);
            if (!a.r) {
                dup3(p[0], fd, o.c & O_CLOEXEC), dup3(p[1], FD + o.b, o.c & O_CLOEXEC);
                close(p[0]), close(p[1]);
            }
            break;
        }
        case OPEN: {
            char name[2] = {"pqxy"[o.b], 0};
            int f = open(name, o.c | (o.wait ? 0 : O_NONBLOCK), 0644);
            a.r = f;
            if (f >= 0) a.r = 0, dup2(f, fd), close(f);
            break;
        }
        case CLOSE: a.r = close(fd); break;
        case DUP: a.r = dup2(fd, FD + o.b); if (a.r > 0) a.r = 0; break;
        case WRITE: case WRITEV:
            for (long i = 0; i < o.b; i++) buf[i] = o.c + i * 7 + i / 251;
            may_wait(fd, o.wait);
            v[0] = (struct iovec){buf, o.b / 3}, v[1] = (struct iovec){buf + o.b / 3, 0}, v[2] = (struct iovec){buf + o.b / 3, o.b - o.b / 3};
            a.r = o.op == WRITE ? write(fd, buf, o.b) : writev(fd, v, 3);
            break;
        case READ: case READV:
            may_wait(fd, o.wait);
            v[0] = (struct iovec){buf, o.b / 3}, v[1] = (struct iovec){buf + o.b / 3, 0}, v[2] = (struct iovec){buf + o.b / 3, o.b - o.b / 3};
            a.r = o.op == READ ? read(fd, buf, o.b) : readv(fd, v, 3);
            if (a.r > 0) a.sum = sum(a.r);
            break;
        case COUNT: { int n = -1; a.r = ioctl(fd, FIONREAD, &n); a.x[0] = n; break; }
        case POLL: {
            struct pollfd p[SLOTS];
            int n = 0;
            for (int i = 0; i < SLOTS; i++) p[n++] = (struct pollfd){o.a >> i & 1 ? FD + i : -1, o.b >> (2 * i) & 1 ? POLLIN : 0, 0};
            for (int i = 0; i < SLOTS; i++) if (o.b >> (2 * i + 1) & 1) p[i].events |= POLLOUT;
            a.r = poll(p, n, o.wait ? -1 : 0);
            for (int i = 0; i < SLOTS; i++) a.events[i] = p[i].revents;
            break;
        }
        case SELECT: {
            fd_set r, w;
            FD_ZERO(&r);
            FD_ZERO(&w);
            for (int i = 0; i < SLOTS; i++) {
                if (o.a >> i & 1) FD_SET(FD + i, &r);
                if (o.b >> i & 1) FD_SET(FD + i, &w);
            }
            struct timeval now = {0, 0};
            a.r = select(FD + SLOTS, &r, &w, 0, o.wait ? 0 : &now);
            for (int i = 0; a.r > 0 && i < SLOTS; i++) a.events[i] = !!FD_ISSET(FD + i, &r) + 2 * !!FD_ISSET(FD + i, &w);
            break;
        }
        case LOCK: {
            struct flock l = {.l_type = o.b, .l_whence = o.e >> 4, .l_start = o.c, .l_len = o.d};
            int ofd = o.e & 1, get = o.e & 2;
            int cmd = get ? (ofd ? F_OFD_GETLK : F_GETLK) : o.wait ? (ofd ? F_OFD_SETLKW : F_SETLKW) : ofd ? F_OFD_SETLK : F_SETLK;
            a.r = fcntl(fd, cmd, &l);
            if (get && !a.r) a.x[0] = l.l_type, a.x[1] = l.l_start, a.x[2] = l.l_len, a.x[3] = l.l_pid;
            break;
        }
        case FLOCK: a.r = flock(fd, o.b | (o.wait ? 0 : LOCK_NB)); break;
        case SEEK: a.r = lseek(fd, o.b, o.c); break;
        case SENDFILE: {
            off_t at = o.c;
            struct stat in, out;
            // Linux puts the very pages of the file into a pipe, where later writes to the file
            // still show, and in a file that is sent to itself. Nobody should copy that, so no
            // data goes these ways here.
            if (!fstat(FD + o.b, &in) && !fstat(fd, &out) && S_ISREG(in.st_mode) &&
                (S_ISFIFO(out.st_mode) || (in.st_ino == out.st_ino && in.st_dev == out.st_dev))) o.d = 0;
            may_wait(fd, 0);
            a.r = sendfile(fd, FD + o.b, o.c < 0 ? 0 : &at, o.d);
            a.x[0] = at;
            break;
        }
        case COPY: {
            off_t at = o.c;
            a.r = copy_file_range(FD + o.b, o.c < 0 ? 0 : &at, fd, 0, o.d, 0);
            a.x[0] = at;
            break;
        }
        case FLAGS:
            if (o.b) fcntl(fd, F_SETFL, o.b == 1 ? O_APPEND : 0);
            a.r = fcntl(fd, F_GETFL);
            // The library adds this one where it is not zero, and O_NONBLOCK is ours.
            if (a.r >= 0) a.r &= ~(O_NONBLOCK | 0100000);
            break;
        case STAT: {
            struct stat s;
            a.r = fstat(fd, &s);
            if (!a.r) a.x[0] = s.st_mode, a.x[1] = s.st_size, a.x[2] = s.st_nlink;
            break;
        }
        case TRUNC: a.r = ftruncate(fd, o.b); break;
        case FORK:
            a.r = fork();
            if (!a.r) { me = o.a, piped = usr1 = usr2 = 0; continue; }
            break;
        case EXIT: _exit(0);
        }
        a.err = a.r < 0 ? errno : 0;
        a.piped = piped, a.usr1 = usr1, a.usr2 = usr2;
        piped = usr1 = usr2 = 0;
        while (write(back(me), &a, sizeof a) != sizeof a) {}
    }
}

// ---- the director ----

static uint64_t state;
static uint32_t rnd(uint32_t n) {
    state ^= state << 13, state ^= state >> 7, state ^= state << 17;
    return (state >> 20) % n;
}
static struct { int pid, asleep, fds; struct order o; } m[CREW]; // fds: bits of the slots in use
static int pages;

static char proc_state(int pid) {
    char p[40], b[300];
    snprintf(p, sizeof p, "/proc/%d/stat", pid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    long n = read(fd, b, sizeof b - 1);
    close(fd);
    if (n <= 0) return 0;
    b[n] = 0;
    char *e = strrchr(b, ')');
    return e ? e[2] : 0;
}
static void nap(void) { nanosleep(&(struct timespec){0, 300000}, 0); }

static const char *who(long pid) {
    static char b[4];
    for (int i = 0; i < CREW; i++) if (m[i].pid == pid) return snprintf(b, 4, "p%d", i), b;
    return pid == -1 ? "-1" : pid ? "?" : "0";
}

static void show(int s, struct reply *a) {
    int op = m[s].o.op;
    printf("  p%d %s%s = ", s, m[s].asleep ? "wakes up: " : "", names[op]);
    // The call that slept may find that somebody has set O_NONBLOCK on its file since.
    if (m[s].asleep && a->r < 0 && (a->err == EINTR || a->err == EAGAIN)) printf("interrupted");
    else if (a->r < 0) printf("%s", strerror(a->err));
    else if (op == FORK) printf("ok");
    else if (op == FLAGS) printf("%lo", a->r);
    else printf("%ld", a->r);
    if (a->r >= 0) {
        if (op == READ || op == READV) printf(" sum %x", a->sum);
        if (op == COUNT) printf(" %ld", a->x[0]);
        if (op == STAT) printf(" mode %lo size %ld links %ld", a->x[0], a->x[1], a->x[2]);
        if (op == POLL || op == SELECT) for (int i = 0; i < SLOTS; i++) printf(" %x", a->events[i]);
        if (op == LOCK && m[s].o.e & 2) printf(" type %ld from %ld length %ld by %s", a->x[0], a->x[1], a->x[2], a->x[0] == F_UNLCK ? "-" : who(a->x[3]));
        if (op == SENDFILE || op == COPY) printf(" at %ld", a->x[0]);
    }
    if (a->r >= 0) {
        if (op == OPEN || op == PIPE) m[s].fds |= 1 << m[s].o.a;
        if (op == DUP || op == PIPE) m[s].fds |= 1 << m[s].o.b;
        if (op == CLOSE) m[s].fds &= ~(1 << m[s].o.a);
    }
    if (a->piped) printf(" SIGPIPE %d", a->piped);
    if (a->usr1) printf(" USR1 %d", a->usr1);
    if (a->usr2) printf(" USR2 %d", a->usr2);
    printf("\n");
}

// Waits until the process has answered or sleeps in the call. True if it answered.
static int settle(int s) {
    for (;;) {
        struct reply a;
        struct pollfd p = {answers(s), POLLIN, 0};
        int left = 1;
        char c = proc_state(m[s].pid);
        ioctl(orders(s), FIONREAD, &left);
        if (poll(&p, 1, 0) == 1) {
            read(answers(s), &a, sizeof a);
            show(s, &a);
            m[s].asleep = 0;
            return 1;
        }
        if (c == 'S' && !left) {
            if (!m[s].asleep) printf("  p%d %s sleeps\n", s, names[m[s].o.op]);
            m[s].asleep = 1;
            return 0;
        }
        poll(&p, 1, 1);
    }
}

static void settle_sleepers(void) {
    // One that wakes up may wake others.
    for (int again = 1; again;) {
        again = 0;
        for (int s = 0; s < CREW; s++) if (m[s].asleep) again |= settle(s);
    }
}

static void ask(int s, struct order o) {
    m[s].o = o;
    write(to(s), &o, sizeof o);
}

static long amount(void) {
    static const int few[] = {0, 1, 2, 7, 10, 60, 100, 300}, many[] = {0, 1, 1, 1, 2, 3, 8, 15, 16, 17};
    return pages ? many[rnd(10)] * PAGE : few[rnd(8)];
}

static void replace(int s, int by) {
    printf(" p%d %s, p%d forks\n", s, m[s].asleep ? "is killed" : "exits", by);
    if (m[s].asleep) kill(m[s].pid, SIGKILL);
    else ask(s, (struct order){.op = EXIT});
    // A zombie has closed its files already.
    for (char c; (c = proc_state(m[s].pid)) && c != 'Z' && c != 'X';) nap();
    m[s].asleep = 0, m[s].pid = 0;
    settle_sleepers();
    struct reply a;
    ask(by, (struct order){.op = FORK, .a = s});
    read(answers(by), &a, sizeof a);
    show(by, &a);
    m[s].pid = a.r, m[s].fds = m[by].fds;
}

static void step(void) {
    int up[CREW], n = 0, asleep = 0, locks = 0;
    for (int i = 0; i < CREW; i++) {
        if (!m[i].asleep) up[n++] = i;
        else asleep++, locks += m[i].o.op == LOCK;
    }
    if (asleep && rnd(8) == 0) {
        int s = rnd(CREW), sig = rnd(3) ? SIGUSR1 : SIGUSR2;
        while (!m[s].asleep) s = (s + 1) % CREW;
        printf(" p%d gets %s\n", s, sig == SIGUSR1 ? "USR1" : "USR2");
        kill(m[s].pid, sig);
        return;
    }
    int s = up[rnd(n)], wait = !asleep && rnd(4) == 0;
    struct order o = {.a = rnd(SLOTS), .b = rnd(SLOTS)};
    int kind = rnd(100);
    if (m[s].fds == 0) kind = rnd(20);
    if (kind < 8) {
        o.op = PIPE, o.c = O_NONBLOCK | (rnd(2) ? O_CLOEXEC : 0);
        if (o.a == o.b) return;
    } else if (kind < 20) {
        static const int how[] = {O_RDONLY, O_WRONLY, O_RDWR, O_RDWR, O_RDWR | O_APPEND, O_WRONLY | O_TRUNC};
        o.op = OPEN, o.b = "\0\1\2\2\2\3"[rnd(6)], o.c = how[rnd(rnd(4) ? 5 : 6)] | O_CREAT;
    } else if (kind < 24) o.op = CLOSE;
    else if (kind < 28) o.op = DUP;
    else if (kind < 41) o.op = rnd(3) ? WRITE : WRITEV, o.b = amount(), o.c = rnd(256);
    else if (kind < 55) o.op = rnd(3) ? READ : READV, o.b = amount();
    else if (kind < 58) o.op = COUNT;
    else if (kind < 65) o.op = POLL, o.a = rnd(256), o.b = rnd(65536);
    else if (kind < 67) o.op = SELECT, o.a = rnd(256), o.b = rnd(256);
    else if (kind < 82) {
        o.op = LOCK, o.b = rnd(3), o.c = rnd(10), o.d = (long)rnd(8) - 1, o.e = (rnd(4) == 0) | (rnd(4) == 0 ? 2 : 0) | (rnd(6) == 0 ? rnd(3) << 4 : 0);
        // Two may wait for locks, and one of them for the other.
        if (!wait && asleep == 1 && locks && rnd(2)) wait = 1;
        if (o.e & 2) wait = 0;
    } else if (kind < 86) o.op = FLOCK, o.b = rnd(3) == 0 ? LOCK_UN : rnd(2) ? LOCK_SH : LOCK_EX;
    else if (kind < 88) o.op = SEEK, o.b = rnd(3) ? 0 : amount(), o.c = rnd(3);
    else if (kind < 90) o.op = SENDFILE, o.c = rnd(2) ? -1L : (long)(pages ? rnd(3) * PAGE : rnd(50)), o.d = amount();
    else if (kind < 91) o.op = COPY, o.c = rnd(2) ? -1L : (long)(pages ? rnd(3) * PAGE : rnd(50)), o.d = amount();
    else if (kind < 93) o.op = FLAGS, o.b = rnd(3);
    else if (kind < 95) o.op = STAT;
    else if (kind < 96) o.op = TRUNC, o.b = amount();
    else {
        int t = rnd(CREW);
        if (t != s) replace(t, s);
        return;
    }
    // Mostly slots where there is something.
    if (kind >= 20 && kind < 96 && o.op != POLL && o.op != SELECT && m[s].fds && rnd(12)) {
        while (!(m[s].fds >> o.a & 1)) o.a = rnd(SLOTS);
        if (o.op == SENDFILE || o.op == COPY) while (!(m[s].fds >> o.b & 1)) o.b = rnd(SLOTS);
    }
    o.wait = wait && o.op != SENDFILE;
    printf(" p%d %s%s %ld %ld %ld %ld %ld\n", s, names[o.op], o.wait ? " (may wait)" : "", o.a, o.b, o.c, o.d, o.e);
    ask(s, o);
    settle(s);
}

int main(int argc, char **argv) {
    unsigned long seed = argc > 1 ? strtoul(argv[1], 0, 10) : 1;
    int steps = argc > 2 ? atoi(argv[2]) : 500;
    state = seed * 0x9e3779b97f4a7c15UL + 1;
    pages = seed & 1;
    signal(SIGCHLD, SIG_IGN);
    sigaction(SIGPIPE, &(struct sigaction){.sa_handler = handler, .sa_flags = SA_RESTART}, 0);
    sigaction(SIGUSR1, &(struct sigaction){.sa_handler = handler}, 0);
    sigaction(SIGUSR2, &(struct sigaction){.sa_handler = handler, .sa_flags = SA_RESTART}, 0);
    umask(022);
    if (mkfifo("p", 0644) || mkfifo("q", 0644)) return perror("mkfifo"), 2;
    for (int s = 0; s < CREW; s++)
        for (int k = 0; k < 2; k++) {
            int p[2];
            if (pipe(p)) return perror("pipe"), 2;
            dup2(p[0], BASE + 4 * s + 2 * k), dup2(p[1], BASE + 4 * s + 2 * k + 1);
            close(p[0]), close(p[1]);
        }
    fflush(stdout);
    for (int s = 0; s < CREW; s++) {
        m[s].pid = fork();
        if (!m[s].pid) obey(s);
    }
    for (int i = 1; i <= steps; i++) {
        printf("%d\n", i);
        step();
        settle_sleepers();
    }
    for (int s = 0; s < CREW; s++) kill(m[s].pid, SIGKILL);
    unlink("p"), unlink("q"), unlink("x"), unlink("y");
    printf("end\n");
    return 0;
}

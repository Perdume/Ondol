// Descriptor tables, record locks, pipes, FIFOs and waiting for readiness.
#include "t.h"
#include <sys/file.h>
#include <sys/select.h>

CASE(dup_family) {
    put_str("f", "0123456789");
    int fd = R(open("f", O_RDWR));
    R(dup(fd));
    R(dup(99));
    R(dup2(fd, 20));
    R(dup(fd));
    R(dup2(fd, fd));
    R(dup2(99, 5));
    R(dup2(99, 99));
    R(dup2(fd, -1));
    R(dup2(fd, 100000));
    R(dup3(fd, fd, 0));
    R(dup3(fd, 21, O_CLOEXEC));
    R(fcntl(21, F_GETFD));
    R(fcntl(20, F_GETFD));
    R(dup3(fd, 22, O_APPEND));
    R(dup2(21, 22));
    R(fcntl(22, F_GETFD));
    char b[4];
    R(lseek(20, 4, SEEK_SET));
    R(read(fd, b, 2));
    show_bytes("shared offset", b, 2);
    int other = R(open("f", O_RDONLY));
    R(read(other, b, 2));
    show_bytes("own offset", b, 2);
    R(fcntl(fd, F_SETFL, O_APPEND));
    P("append seen through the dup %d\n", !!(fcntl(20, F_GETFL) & O_APPEND));
    R(close(fd));
    R(close(fd));
    R(close(-1));
    R(open("f", O_RDONLY));
}

CASE(fcntl_flags) {
    int fd = R(open("f", O_RDWR | O_CREAT | O_APPEND | O_NONBLOCK, 0644));
    P("GETFL %o\n", fcntl(fd, F_GETFL));
    R(fcntl(fd, F_SETFL, O_RDONLY | O_CREAT | O_TRUNC));
    P("GETFL %o\n", fcntl(fd, F_GETFL));
    R(fcntl(fd, F_DUPFD, 10));
    R(fcntl(fd, F_DUPFD, 10));
    R(fcntl(fd, F_DUPFD_CLOEXEC, 10));
    R(fcntl(12, F_GETFD));
    R(fcntl(fd, F_DUPFD, -1));
    R(fcntl(fd, F_DUPFD, 1 << 20));
    R(fcntl(fd, F_SETFD, FD_CLOEXEC));
    R(fcntl(fd, F_GETFD));
    R(fcntl(fd, F_SETFD, 0));
    R(fcntl(fd, F_GETFD));
    R(fcntl(fd, 9999, 0));
    R(fcntl(99, F_GETFL));
    int p[2];
    R(pipe2(p, O_NONBLOCK | O_CLOEXEC));
    P("pipe %o %o %d\n", fcntl(p[0], F_GETFL), fcntl(p[1], F_GETFL), fcntl(p[0], F_GETFD));
    R(pipe2(p, O_TRUNC));
    R(syscall(SYS_pipe, 8));
    int d = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    P("dir %o\n", fcntl(d, F_GETFL));
}

CASE(fd_limit) {
    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    rl.rlim_cur = 8;
    R(setrlimit(RLIMIT_NOFILE, &rl));
    int fd;
    while ((fd = open("/dev/null", O_RDONLY)) >= 0) P("fd %d\n", fd);
    P("%s\n", E(errno));
    int p[2] = {-7, -7};
    R(pipe(p));
    P("untouched %d %d\n", p[0], p[1]);
    R(dup(0));
    R(dup2(0, 8));
    R(dup2(0, 7));
    R(fcntl(0, F_DUPFD, 0));
    R(fcntl(0, F_DUPFD, 8));
    close(7);
    R(pipe(p));
    R(open("/dev/null", O_RDONLY));
}

CASE(many_fds) {
    int n = 0, fd, last = -1;
    while ((fd = open("/dev/null", O_RDONLY)) >= 0) n++, last = fd;
    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    P("last is the limit minus one %d, %s\n", last == (int)rl.rlim_cur - 1, E(errno));
    int before = n;
    for (int i = 3; i <= last; i += 2) close(i);
    n = 0;
    while ((fd = open("/dev/null", O_RDONLY)) >= 0) n++;
    P("holes are filled again %d\n", n == (before + 1) / 2);
}

CASE(fork_shares_offset) {
    put_str("f", "abcdefghij");
    int fd = open("f", O_RDWR);
    char b[4];
    read(fd, b, 2);
    pid_t p = fork();
    if (!p) {
        read(fd, b, 3);
        show_bytes("child", b, 3);
        close(fd);
        _exit(0);
    }
    reap(p);
    R(read(fd, b, 3));
    show_bytes("parent", b, 3);
}

static int lock(int fd, int cmd, int type, long start, long len) {
    struct flock l = {.l_type = type, .l_whence = SEEK_SET, .l_start = start, .l_len = len};
    return fcntl(fd, cmd, &l);
}

// Asks from another process which lock stands in the way.
static void probe(const char *file, int type, long start, long len, pid_t owner) {
    pid_t p = fork();
    if (!p) {
        int fd = open(file, O_RDWR);
        struct flock l = {.l_type = type, .l_whence = SEEK_SET, .l_start = start, .l_len = len, .l_pid = 0};
        int r = fcntl(fd, F_GETLK, &l);
        const char *t = l.l_type == F_RDLCK ? "read" : l.l_type == F_WRLCK ? "write" : "none";
        P("  %s probe [%ld,+%ld): r %d %s", type == F_RDLCK ? "read" : "write", start, len, r, t);
        if (l.l_type != F_UNLCK) P(" at [%ld,+%ld) owner %s", (long)l.l_start, (long)l.l_len, l.l_pid == owner ? "right" : "WRONG");
        P("\n");
        _exit(0);
    }
    reap(p);
}

CASE(lock_records) {
    put_str("f", "0123456789012345678901234567890123456789");
    pid_t me = getpid();
    int fd = open("f", O_RDWR);
    R(lock(fd, F_SETLK, F_WRLCK, 10, 10));
    probe("f", F_RDLCK, 0, 10, me);
    probe("f", F_RDLCK, 5, 10, me);
    probe("f", F_WRLCK, 19, 1, me);
    probe("f", F_WRLCK, 20, 0, me);
    probe("f", F_WRLCK, 0, 0, me);
    R(lock(fd, F_SETLK, F_RDLCK, 13, 4));
    probe("f", F_RDLCK, 0, 0, me);
    probe("f", F_RDLCK, 13, 4, me);
    probe("f", F_WRLCK, 13, 4, me);
    probe("f", F_WRLCK, 17, 3, me);
    R(lock(fd, F_SETLK, F_UNLCK, 12, 2));
    probe("f", F_WRLCK, 12, 2, me);
    probe("f", F_WRLCK, 14, 10, me);
    R(lock(fd, F_SETLK, F_WRLCK, 0, 0));
    probe("f", F_RDLCK, 1L << 40, 1, me);
    R(lock(fd, F_GETLK, F_WRLCK, 0, 0));
    R(lock(fd, F_SETLK, F_UNLCK, 0, 0));
    probe("f", F_WRLCK, 0, 0, me);
    R(lock(fd, F_SETLK, F_WRLCK, -1, 5));
    R(lock(fd, F_SETLK, F_WRLCK, 10, -5));
    probe("f", F_WRLCK, 0, 0, me);
    R(lock(fd, F_SETLK, 77, 0, 0));
    int ro = open("f", O_RDONLY), wo = open("f", O_WRONLY);
    R(lock(ro, F_SETLK, F_WRLCK, 0, 1));
    R(lock(wo, F_SETLK, F_RDLCK, 0, 1));
    R(lock(99, F_SETLK, F_RDLCK, 0, 1));
    // The positions sqlite3 uses.
    R(lock(fd, F_SETLK, F_UNLCK, 0, 0));
    R(lock(fd, F_SETLK, F_RDLCK, 0x40000000, 1));
    R(lock(fd, F_SETLK, F_RDLCK, 0x40000002, 510));
    R(lock(fd, F_SETLK, F_UNLCK, 0x40000000, 1));
    probe("f", F_WRLCK, 0x40000000, 1, me);
    probe("f", F_WRLCK, 0x40000002, 510, me);
}

CASE(lock_conflicts) {
    put_str("f", "x");
    int fd = open("f", O_RDWR);
    R(lock(fd, F_SETLK, F_WRLCK, 0, 10));
    pid_t p = fork();
    if (!p) {
        R(lock(fd, F_SETLK, F_WRLCK, 5, 1));
        R(lock(fd, F_SETLK, F_RDLCK, 5, 1));
        R(lock(fd, F_SETLK, F_WRLCK, 10, 5));
        _exit(0);
    }
    reap(p);
    P("a lock taken by a dead child is gone:\n");
    probe("f", F_WRLCK, 10, 5, getpid());
    // Closing any descriptor of the file drops all of this process's locks.
    int other = open("f", O_RDONLY);
    close(other);
    probe("f", F_WRLCK, 0, 10, getpid());
}

CASE(lock_wait) {
    put_str("f", "x");
    int fd = open("f", O_RDWR), ready[2];
    pipe(ready);
    lock(fd, F_SETLK, F_WRLCK, 0, 1);
    pid_t p = fork();
    if (!p) {
        write(ready[1], "r", 1);
        int64_t t = now_ms();
        R(lock(fd, F_SETLKW, F_WRLCK, 0, 1));
        P("waited %d\n", now_ms() - t >= 80);
        _exit(0);
    }
    char c;
    read(ready[0], &c, 1);
    msleep(150);
    P("releasing\n");
    lock(fd, F_SETLK, F_UNLCK, 0, 1);
    show_status("child", reap(p));
}

static void nothing(int s) { (void)s; }

CASE(lock_wait_signal) {
    put_str("f", "x");
    int fd = open("f", O_RDWR);
    lock(fd, F_SETLK, F_WRLCK, 0, 1);
    pid_t p = fork();
    if (!p) {
        struct sigaction sa = {.sa_handler = nothing};
        sigaction(SIGALRM, &sa, 0);
        struct itimerval it = {.it_value = {0, 100000}};
        setitimer(ITIMER_REAL, &it, 0);
        R(lock(fd, F_SETLKW, F_WRLCK, 0, 1));
        _exit(0);
    }
    show_status("child", reap(p));
}

CASE(lock_deadlock) {
    put_str("f", "x");
    int fd = open("f", O_RDWR), a[2], b[2];
    pipe(a), pipe(b);
    lock(fd, F_SETLK, F_WRLCK, 0, 1);
    pid_t p = fork();
    if (!p) {
        lock(fd, F_SETLK, F_WRLCK, 1, 1);
        write(a[1], "x", 1);
        int r = lock(fd, F_SETLKW, F_WRLCK, 0, 1);
        _exit(r ? 1 : 0);
    }
    char c;
    read(a[0], &c, 1);
    msleep(150);
    R(lock(fd, F_SETLKW, F_WRLCK, 1, 1));
    lock(fd, F_SETLK, F_UNLCK, 0, 1);
    show_status("child", reap(p));
}

CASE(lock_after_exec) {
    put_str("f", "x");
    pid_t p = fork();
    int ready[2], go[2];
    (void)ready, (void)go;
    if (!p) {
        int fd = open("f", O_RDWR);
        lock(fd, F_SETLK, F_WRLCK, 0, 1);
        execl(SELF, SELF, "@sleep", "400", (char *)0);
        _exit(1);
    }
    msleep(200);
    probe("f", F_WRLCK, 0, 1, p);
    show_status("holder", reap(p));
    probe("f", F_WRLCK, 0, 1, p);
}

HELPER(sleep) {
    msleep(argc ? atoi(argv[0]) : 0);
    return 0;
}

CASE(flock_basic) {
    put_str("f", "x");
    int a = open("f", O_RDWR), b = open("f", O_RDWR);
    R(flock(a, LOCK_EX));
    R(flock(b, LOCK_EX | LOCK_NB));
    R(flock(b, LOCK_SH | LOCK_NB));
    R(flock(a, LOCK_SH));
    R(flock(b, LOCK_SH | LOCK_NB));
    R(flock(a, LOCK_EX | LOCK_NB));
    R(flock(b, LOCK_UN));
    int c = dup(a);
    R(flock(a, LOCK_EX | LOCK_NB));
    R(close(a));
    R(flock(b, LOCK_EX | LOCK_NB));
    R(close(c));
    R(flock(b, LOCK_EX | LOCK_NB));
    R(flock(99, LOCK_EX));
    R(flock(b, 0));
}

CASE(pipe_basic) {
    int p[2];
    char b[16] = {0};
    R(pipe(p));
    P("ends %d %d\n", p[0], p[1]);
    R(write(p[1], "abcdef", 6));
    R(read(p[0], b, 4));
    show_bytes("b", b, 4);
    int n;
    R(ioctl(p[0], FIONREAD, &n));
    P("left %d\n", n);
    R(read(p[1], b, 1));
    R(write(p[0], b, 1));
    R(write(p[1], "gh", 2));
    R(read(p[0], b, 16));
    show_bytes("b", b, 4);
    R(write(p[1], "z", 1));
    R(close(p[1]));
    R(read(p[0], b, 16));
    R(read(p[0], b, 16));
    struct stat st;
    fstat(p[0], &st);
    P("fifo %d size %ld\n", S_ISFIFO(st.st_mode), (long)st.st_size);
    R(pipe(p));
    R(write(p[1], b, 0));
    fcntl(p[0], F_SETFL, O_NONBLOCK);
    R(read(p[0], b, 1));
    R(read(p[0], b, 0));
}

static int pipe_hits;
static void on_pipe(int s) { pipe_hits += s == SIGPIPE; }

static void broken_default(void) {
    int p[2];
    pipe(p);
    close(p[0]);
    write(p[1], "x", 1);
    P("still alive\n");
}

CASE(pipe_broken) {
    int p[2];
    in_child("default", broken_default);
    signal(SIGPIPE, on_pipe);
    pipe(p);
    close(p[0]);
    R(write(p[1], "x", 1));
    P("signals %d\n", pipe_hits);
    signal(SIGPIPE, SIG_IGN);
    R(write(p[1], "x", 1));
    R(write(p[1], "x", 0));
    P("signals %d\n", pipe_hits);
}

CASE(pipe_full) {
    int p[2];
    static char b[70000];
    pipe2(p, O_NONBLOCK);
    long total = 0, r;
    while ((r = write(p[1], b, 4096)) > 0) total += r;
    P("filled %ld then %s\n", total, E(errno));
    R(write(p[1], b, 1));
    R(read(p[0], b, 4096));
    R(write(p[1], b, 4096));
    R(write(p[1], b, 4096));
    R(read(p[0], b, 8192));
    // More than fits: a partial write is allowed above PIPE_BUF.
    R(write(p[1], b, 70000));
    R(read(p[0], b, 70000));
    R(write(p[1], b, 70000));
    R(read(p[0], b, 70000));
    R(read(p[0], b, 70000));
}

CASE(pipe_blocks) {
    // A large transfer through a small pipe, in chunk sizes that do not divide evenly.
    int p[2], q[2];
    pipe(p), pipe(q);
    enum { N = 1000003 };
    char *b = malloc(N), *g = malloc(N);
    fill(b, N, 77);
    pid_t kid = fork();
    if (!kid) {
        close(p[1]), close(q[0]);
        long n = 0, r;
        unsigned long want = 1;
        while ((r = read(p[0], g + n, want % 9001 + 1)) > 0) n += r, want = want * 31 + 7;
        long got[2] = {n, sum32(g, n)};
        write(q[1], got, sizeof got);
        _exit(0);
    }
    close(p[0]);
    long off = 0, shorts = 0;
    unsigned long chunk = 1;
    while (off < N) {
        long want = chunk % 100003 + 1;
        if (want > N - off) want = N - off;
        long w = write(p[1], b + off, want);
        MUST(w > 0);
        shorts += w != want;
        off += w, chunk = chunk * 17 + 3;
    }
    close(p[1]);
    long got[2];
    read(q[0], got, sizeof got);
    P("%ld bytes, same %d, short writes %ld\n", got[0], (uint32_t)got[1] == sum32(b, N), shorts);
    show_status("reader", reap(kid));
}

CASE(pipe_atomic) {
    // Writes up to PIPE_BUF from several processes never mix.
    int p[2];
    pipe(p);
    for (int k = 0; k < 4; k++)
        if (!fork()) {
            char rec[600];
            memset(rec, 'a' + k, sizeof rec);
            for (int i = 0; i < 200; i++) write(p[1], rec, sizeof rec);
            _exit(0);
        }
    close(p[1]);
    char rec[600];
    long n[4] = {0}, mixed = 0;
    for (;;) {
        long have = 0, r = 0;
        while (have < 600 && (r = read(p[0], rec + have, 600 - have)) > 0) have += r;
        if (have == 0) break;
        for (int i = 1; i < 600; i++) if (rec[i] != rec[0]) { mixed++; break; }
        n[(rec[0] - 'a') & 3]++;
    }
    for (int k = 0; k < 4; k++) wait(0);
    P("%ld %ld %ld %ld mixed %ld\n", n[0], n[1], n[2], n[3], mixed);
}

static void show_poll(const char *what, int fd, int ev, int ms) {
    struct pollfd f = {fd, ev, -1};
    int r = poll(&f, 1, ms);
    P("%s: %d%s%s%s%s%s\n", what, r, f.revents & POLLIN ? " IN" : "", f.revents & POLLOUT ? " OUT" : "",
      f.revents & POLLHUP ? " HUP" : "", f.revents & POLLERR ? " ERR" : "", f.revents & POLLNVAL ? " NVAL" : "");
}

CASE(poll_states) {
    int p[2];
    static char b[65536];
    pipe(p);
    show_poll("empty read end", p[0], POLLIN, 0);
    show_poll("empty write end", p[1], POLLOUT, 0);
    write(p[1], "x", 1);
    show_poll("read end with data", p[0], POLLIN | POLLOUT, 0);
    fcntl(p[1], F_SETFL, O_NONBLOCK);
    while (write(p[1], b, 4096) > 0) {}
    show_poll("full write end", p[1], POLLOUT, 0);
    close(p[1]);
    show_poll("writer gone, data left", p[0], POLLIN, 0);
    while (read(p[0], b, sizeof b) > 0) {}
    show_poll("writer gone, empty", p[0], POLLIN, 0);
    show_poll("writer gone, asking nothing", p[0], 0, 0);
    pipe(p);
    int r2 = p[0], w2 = p[1];
    close(r2);
    show_poll("reader gone", w2, POLLOUT, 0);
    show_poll("bad fd", 99, POLLIN, 0);
    show_poll("negative fd", -1, POLLIN, 0);
    int f = open("f", O_RDWR | O_CREAT, 0644);
    show_poll("regular file", f, POLLIN | POLLOUT, 0);
    int d = open(".", O_RDONLY);
    show_poll("directory", d, POLLIN | POLLOUT, 0);
    int n = open("/dev/null", O_RDWR);
    show_poll("/dev/null", n, POLLIN | POLLOUT, 0);
    int64_t t = now_ms();
    R(poll(0, 0, 60));
    P("slept %d\n", now_ms() - t >= 59);
    R(poll((struct pollfd *)8, 1, 0));
    R(poll((struct pollfd *)8, 0, 0));
}

CASE(poll_wakes) {
    int p[2], q[2];
    pipe(p), pipe(q);
    pid_t kid = fork();
    if (!kid) {
        msleep(100);
        write(q[1], "x", 1);
        msleep(100);
        close(p[1]);
        _exit(0);
    }
    close(p[1]), close(q[1]);
    struct pollfd f[3] = {{p[0], POLLIN, 0}, {q[0], POLLIN, 0}, {-1, POLLIN, 77}};
    R(poll(f, 3, 5000));
    P("%x %x %x\n", f[0].revents, f[1].revents, f[2].revents);
    char c;
    read(q[0], &c, 1);
    f[1].fd = -1;
    R(poll(f, 3, 5000));
    P("%x %x %x\n", f[0].revents, f[1].revents, f[2].revents);
    show_status("child", reap(kid));
}

CASE(select_basic) {
    int p[2];
    pipe(p);
    fd_set r, w, x;
    FD_ZERO(&r); FD_ZERO(&w); FD_ZERO(&x);
    FD_SET(p[0], &r); FD_SET(p[1], &w); FD_SET(p[0], &x);
    struct timeval tv = {0, 50000};
    R(select(p[1] + 1, &r, &w, &x, &tv));
    P("r %d w %d x %d\n", !!FD_ISSET(p[0], &r), !!FD_ISSET(p[1], &w), !!FD_ISSET(p[0], &x));
    FD_ZERO(&r); FD_SET(p[0], &r);
    tv = (struct timeval){0, 50000};
    int64_t t = now_ms();
    R(select(p[0] + 1, &r, 0, 0, &tv));
    P("r %d waited %d\n", !!FD_ISSET(p[0], &r), now_ms() - t >= 49);
    write(p[1], "x", 1);
    FD_SET(p[0], &r);
    struct timespec ts = {5, 0};
    R(pselect(p[0] + 1, &r, 0, 0, &ts, 0));
    P("r %d\n", !!FD_ISSET(p[0], &r));
    FD_ZERO(&r); FD_SET(77, &r);
    tv = (struct timeval){0, 0};
    R(select(78, &r, 0, 0, &tv));
    R(select(-1, 0, 0, 0, &tv));
    tv = (struct timeval){0, 30000};
    R(select(0, 0, 0, 0, &tv));
}

CASE(fifo_named) {
    char b[8] = {0};
    R(mkfifo("p", 0644));
    R(mkfifo("p", 0644));
    R(open("p", O_WRONLY | O_NONBLOCK));
    int r = R(open("p", O_RDONLY | O_NONBLOCK));
    R(read(r, b, 1));
    int w = R(open("p", O_WRONLY | O_NONBLOCK));
    R(read(r, b, 1));
    R(write(w, "hey", 3));
    R(read(r, b, 8));
    show_bytes("b", b, 3);
    R(close(w));
    R(read(r, b, 8));
    R(close(r));
    // A plain open waits for the other side.
    pid_t kid = fork();
    if (!kid) {
        msleep(100);
        int f = open("p", O_WRONLY);
        write(f, "from child", 10);
        _exit(0);
    }
    int64_t t = now_ms();
    r = open("p", O_RDONLY);
    P("open waited %d\n", now_ms() - t >= 80);
    char big[32] = {0};
    R(read(r, big, 32));
    show_bytes("big", big, 10);
    R(read(r, big, 32));
    reap(kid);
    int rw = R(open("p", O_RDWR | O_NONBLOCK));
    R(write(rw, "self", 4));
    R(read(rw, big, 32));
    R(read(rw, big, 32));
}

CASE(proc_self_fd) {
    char b[256] = {0};
    int fd = open("f", O_RDWR | O_CREAT, 0644);
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    R(readlink(path, b, sizeof b));
    P("%s\n", b);
    write(fd, "via proc", 8);
    show_file(path);
    int p[2];
    pipe(p);
    snprintf(path, sizeof path, "/proc/self/fd/%d", p[0]);
    memset(b, 0, sizeof b);
    readlink(path, b, sizeof b);
    P("%.6s\n", b);
    unlink("f");
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    memset(b, 0, sizeof b);
    readlink(path, b, sizeof b);
    P("%s\n", b);
    // Reopening an unlinked file through /proc still reaches it.
    show_file(path);
    memset(b, 0, sizeof b);
    readlink("/proc/self/exe", b, sizeof b);
    P("exe %s\n", b);
    memset(b, 0, sizeof b);
    readlink("/proc/self/cwd", b, sizeof b);
    P("cwd %s\n", b);
}

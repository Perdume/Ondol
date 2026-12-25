// More of smpstress: how processes come into the world, stop, change and leave it, seen by several
// others at once. Included by smpstress.c.
#include <sys/prctl.h>
#include <sys/resource.h>

/// What one `read` gets of a file.
static long glance(const char *path, char *b, size_t size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t k = read(fd, b, size - 1);
    close(fd);
    return k;
}
/// The whole of a small file.
static long slurp(const char *path, char *b, size_t size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t n = 0;
    ssize_t k;
    while (n < size - 1 && (k = read(fd, b + n, size - 1 - n)) > 0) n += k;
    close(fd);
    b[n] = 0;
    return n;
}
/// For the log: who is there.
static void everybody(void) { system("cat /proc/[0-9]*/stat | cut -c1-120 >&2; echo >&2"); }
/// State letter, parent, group and session as /proc/PID/stat has them. False if there is none.
static int look_up(pid_t p, char *state, int *ppid, int *pgid, int *sid) {
    char path[40], b[1024];
    snprintf(path, sizeof path, "/proc/%d/stat", p);
    if (slurp(path, b, sizeof b) <= 0) return 0;
    char *at = strrchr(b, ')');
    NEED(at, p);
    NEED(sscanf(at + 1, " %c %d %d %d", state, ppid, pgid, sid) == 4, p);
    return 1;
}

static struct news { a32 stops, continues, ends; } *news;
enum { CROWD = 6 };
static pid_t crowd[CROWD];
static void *listener(void *a) {
    int st;
    for (;;) {
        pid_t p = waitpid(-1, &st, WUNTRACED | WCONTINUED);
        if (p < 0 && errno == EINTR) continue;
        if (p < 0) break;
        int i = 0;
        while (i < CROWD && crowd[i] != p) i++;
        NEED(i < CROWD, p);
        if (WIFSTOPPED(st)) news[i].stops++;
        else if (WIFCONTINUED(st)) news[i].continues++;
        else NEED(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, st), news[i].ends++;
    }
    NEED(errno == ECHILD, errno);
    return a;
}
/// Several threads hear of the stops of several children. Every stop and every continuation that is
/// waited for before the next one is told once.
static void life_news(void) {
    news = shared(PAGE);
    double end = now() + seconds;
    long n = 0;
    for (int i = 0; i < CROWD; i++)
        if (!(crowd[i] = fork_())) for (;;) pause();
    pthread_t t[T];
    for (long i = 0; i < T; i++) t[i] = start(listener, i);
    for (; now() < end; n++) {
        for (int i = 0; i < CROWD; i++) kill(crowd[i], SIGSTOP);
        for (int i = 0; i < CROWD; i++) SOON(news[i].stops == n + 1, i);
        for (int i = 0; i < CROWD; i++) {
            char s; int x;
            NEED(look_up(crowd[i], &s, &x, &x, &x) && s == 'T', s);
        }
        for (int i = 0; i < CROWD; i++) kill(crowd[i], SIGCONT);
        for (int i = 0; i < CROWD; i++) SOON(news[i].continues == n + 1, i);
    }
    for (int i = 0; i < CROWD; i++) kill(crowd[i], rnd(2) ? SIGSTOP : SIGCONT), kill(crowd[i], SIGKILL);
    for (int i = 0; i < T; i++) pthread_join(t[i], 0);
    for (int i = 0; i < CROWD; i++) NEED(news[i].ends == 1, news[i].ends);
    munmap(news, PAGE);
    printf("%ld rounds\n", n);
}

static a32 gotten, too_late;
static pid_t wanted;
static void *claimant(void *a) {
    int st;
    siginfo_t i = {0};
    pthread_barrier_wait(&barrier);
    if (a) { // looks without taking
        if (waitid(P_PID, wanted, &i, WEXITED | WNOWAIT) == 0) NEED(i.si_pid == wanted && i.si_status == 7 && i.si_code == CLD_EXITED, i.si_pid);
        else NEED(errno == ECHILD, errno);
    }
    pid_t p = waitpid(wanted, &st, 0);
    if (p < 0) NEED(errno == ECHILD, errno), too_late++;
    else NEED(p == wanted && WIFEXITED(st) && WEXITSTATUS(st) == 7, st), gotten++;
    return 0;
}
/// Everybody waits for the same child: one gets it, the others learn that it is gone.
static void life_claim(void) {
    double end = now() + seconds;
    long n = 0;
    pthread_barrier_init(&barrier, 0, T);
    for (; now() < end; n++) {
        gotten = too_late = 0;
        int after = rnd(30000);
        if (!(wanted = fork_())) {
            for (volatile int k = 0; k < after; k++) {}
            _exit(7);
        }
        pthread_t t[T];
        for (long i = 0; i < T; i++) t[i] = start(claimant, rnd(2));
        for (int i = 0; i < T; i++) pthread_join(t[i], 0);
        NEED(gotten == 1 && too_late == T - 1, gotten);
        NEED(kill(wanted, 0) < 0 && errno == ESRCH, wanted);
    }
    printf("%ld children\n", n);
}

/// Children that nobody wants to hear of vanish by themselves, and `wait` returns after the last.
static void life_unwanted(void) {
    double end = now() + seconds;
    long n = 0;
    a32 *alive = shared(PAGE);
    for (; now() < end; n++) {
        struct sigaction s = {.sa_handler = rnd(2) ? SIG_IGN : SIG_DFL, .sa_flags = SA_NOCLDWAIT};
        NEED(sigaction(SIGCHLD, &s, 0) == 0, 0);
        pid_t p[20];
        *alive = 20;
        for (int i = 0; i < 20; i++)
            if (!(p[i] = fork_())) {
                for (volatile int k = rnd(2) ? 0 : 5000 * i; k > 0; k--) {}
                --*alive;
                _exit(i);
            }
        NEED(waitpid(rnd(2) ? -1 : 0, 0, 0) == -1 && errno == ECHILD, errno);
        NEED(*alive == 0, *alive);
        for (int i = 0; i < 20; i++) SOON(kill(p[i], 0) < 0 && errno == ESRCH, p[i]);
    }
    signal(SIGCHLD, SIG_DFL);
    munmap(alive, PAGE);
    printf("%ld litters\n", n);
}

/// What a shell does: parent and child both put the child into its group, whoever comes first. The
/// group gets its signals whole.
static void life_jobs(void) {
    double end = now() + seconds;
    long n = 0;
    for (; now() < end; n++) {
        pid_t p[5], g = 0;
        int st;
        for (int i = 0; i < 5; i++) {
            if (!(p[i] = fork_())) {
                NEED(setpgid(0, g) == 0, g);
                NEED(getpgrp() == (g ? g : getpid()), getpgrp());
                if (i == 3) { // a member that starts another program meanwhile
                    char *argv[] = {(char *)self_path, "pause", 0}, *env[] = {0};
                    execve(self_path, argv, env);
                }
                for (;;) pause();
            }
            if (!g) g = p[0];
            // EACCES: it has started its program, and so been in the group before.
            NEED(setpgid(p[i], g) == 0 || errno == EACCES, errno);
            NEED(getpgid(p[i]) == g, getpgid(p[i]));
        }
        if (rnd(2)) {
            NEED(kill(-g, SIGSTOP) == 0, g);
            for (int i = 0; i < 5; i++) NEED(waitpid(-g, &st, WUNTRACED) > 0 && WIFSTOPPED(st), st);
            NEED(waitpid(-g, &st, WUNTRACED | WNOHANG) == 0, st);
            NEED(killpg(g, SIGCONT) == 0, g);
            for (int i = 0; i < 5; i++) NEED(waitpid(-g, &st, WCONTINUED) > 0 && WIFCONTINUED(st), st);
        }
        NEED(kill(-g, SIGTERM) == 0, g);
        for (int i = 0; i < 5; i++) NEED(waitpid(-g, &st, 0) > 0 && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM, st);
        NEED(waitpid(-g, &st, 0) < 0 && errno == ECHILD, errno);
        NEED(kill(-g, 0) < 0 && errno == ESRCH, g);
    }
    printf("%ld jobs\n", n);
}

/// Relay races: each runner bears the next one and leaves. One signal to the group ends them all, and
/// a newborn that it missed would run on for ever.
///
/// The dead go to PID 1, and busybox's init looks after them once a second. On a fast machine that is as many
/// as there may be processes, and then nobody can have another one until it does.
static void life_relay(void) {
    double end = now() + seconds;
    long n = 0;
    for (; now() < end; n++) {
        int fd[2];
        NEED(pipe(fd) == 0, 0);
        pid_t g;
        for (double limit = now() + 20; (g = fork()) < 0; usleep(10000)) NEED(errno == EAGAIN && now() < limit, errno);
        if (!g) {
            setpgid(0, 0);
            close(fd[0]);
            // Not the library's fork(), which blocks SIGTERM for so long: then the parent may have
            // it pending, and the child is rightly without it.
            for (int i = 0; i < 3; i++)
                if (!syscall(SYS_fork))
                    for (;;) if (syscall(SYS_fork) > 0) _exit(0);
            for (;;) pause();
        }
        setpgid(g, g);
        close(fd[1]);
        usleep(500 + rnd(8000));
        NEED(kill(-g, rnd(2) ? SIGKILL : SIGTERM) == 0, g);
        reap(g);
        fcntl(fd[0], F_SETFL, O_NONBLOCK);
        char c;
        for (double limit = now() + 20; read(fd[0], &c, 1) != 0; usleep(200))
            if (now() > limit) {
                everybody(), usleep(100000), everybody(); // running on, or stuck?
                NEED(0, n);
            }
        close(fd[0]);
    }
    printf("%ld races\n", n);
}

/// The shell of a session dies while its jobs are stopped. They get SIGHUP and go on, so that
/// nobody stays stopped for ever.
static void life_forsaken(void) {
    double end = now() + seconds;
    long n = 0;
    a32 *kid = shared(PAGE);
    for (; now() < end; n++) {
        int fd[2], how = rnd(3);
        *kid = 0;
        NEED(pipe(fd) == 0, 0);
        pid_t shell = fork_();
        if (!shell) {
            NEED(setsid() > 0, 0);
            pid_t job = fork_();
            if (!job) {
                setpgid(0, 0);
                if (how == 2) signal(SIGHUP, SIG_IGN);
                if (!fork_()) *kid = getpid(); // two in the group
                raise(SIGSTOP);
                write(fd[1], "c", 1); // only who survives SIGHUP gets here
                _exit(0);
            }
            setpgid(job, job);
            char s = 0, k = 0;
            int x;
            // Those who have not stopped yet are not helped, and SIGSTOP takes them all the same.
            if (how) while (s != 'T' || k != 'T') look_up(job, &s, &x, &x, &x), *kid && look_up(*kid, &k, &x, &x, &x);
            if (rnd(2)) _exit(0);
            raise(SIGKILL);
        }
        close(fd[1]);
        reap(shell);
        char b[8];
        // End of file: both are gone, whatever became of them.
        struct pollfd p = {.fd = fd[0], .events = POLLIN};
        size_t got = 0;
        for (;;) {
            // With `how` 0 the shell may be gone before they stop. Then nobody helps them but us.
            int r = poll(&p, 1, how ? 20000 : 50);
            if (r == 0) {
                NEED(how == 0, n);
                break;
            }
            ssize_t k = read(fd[0], b, sizeof b);
            NEED(k >= 0, k);
            if (k == 0) break;
            got += k;
        }
        if (how) NEED(got == (how == 2 ? 2 : 0), got);
        close(fd[0]);
        if (how == 0) { // find them by their session
            DIR *d = opendir("/proc");
            struct dirent *e;
            while ((e = readdir(d))) {
                pid_t q = atoi(e->d_name);
                char s; int pp, g, sid;
                if (q > 0 && look_up(q, &s, &pp, &g, &sid) && sid == shell) kill(q, SIGKILL);
            }
            closedir(d);
        }
    }
    munmap(kid, PAGE);
    printf("%ld shells\n", n);
}

/// The parent of a vfork is killed while it waits: it goes at once, and the child lives on.
static void life_vfork_killed(void) {
    double end = now() + seconds;
    long n = 0;
    for (; now() < end; n++) {
        int fd[2];
        NEED(pipe(fd) == 0, 0);
        int others = rnd(3);
        pid_t p = fork_();
        if (!p) {
            close(fd[0]);
            for (long i = 0; i < others; i++) start(vforker, i);
            int how = rnd(4);
            pid_t me = getpid();
            if (vfork() == 0) {
                if (how & 1) kill(me, SIGKILL);
                write(fd[1], "x", 1);
                if (how & 2) while (getppid() == me) usleep(100); // it does not wait for us to leave
                char *argv[] = {(char *)self_path, "child", 0}, *env[] = {0};
                execve(self_path, argv, env);
                _exit(1);
            }
            for (;;) pause();
        }
        close(fd[1]);
        char c;
        NEED(read(fd[0], &c, 1) == 1 || rnd(1) == 0, 0);
        kill(p, SIGKILL);
        int st = reap(p);
        NEED(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, st);
        while (read(fd[0], &c, 1) > 0) {}
        close(fd[0]);
    }
    printf("%ld parents\n", n);
}

static void *spy(void *a) {
    reseed(1500 + (long)a);
    pid_t p = (pid_t)want;
    char path[40], b[9000];
    while (!stop) {
        int what = rnd(5);
        const char *files[] = {"cmdline", "environ", "stat", "status", "maps"};
        snprintf(path, sizeof path, "/proc/%d/%s", p, files[what]);
        // A second `read` may be about the next program.
        long n = what < 2 ? glance(path, b, sizeof b) : slurp(path, b, sizeof b);
        NEED(n >= 0, errno);
        if (what < 2 && n > 0) {
            // One program or the other, but never a mixture.
            char first = b[what ? 2 : n - 2];
            NEED(first == 'a' || first == 'b', first);
            size_t len = first == 'a' ? 30 : 3000;
            char *at = b + (what ? 2 : (long)strlen(b) + 1 + (long)strlen("swap") + 1);
            for (size_t i = 0; i < len; i++) NEED(at[i] == first, i);
            NEED(at[len] == 0 && at + len + 1 == b + n, n);
        } else if (what == 2) {
            char *at = strrchr(b, ')');
            NEED(at && atoi(b) == p, n);
        }
        looks++;
    }
    return 0;
}
/// Run as "swap TEXT": becomes itself with the other text, again and again.
static int swap_program(char **argv) {
    static char text[3001], var[3003];
    int other = argv[2][0] == 'a';
    size_t len = other ? 3000 : 30;
    memset(text, other ? 'b' : 'a', len);
    snprintf(var, sizeof var, "V=%s", text);
    char *next[] = {argv[0], "swap", text, 0}, *env[] = {var, 0};
    execve("/proc/self/exe", next, env);
    return 1;
}
/// Others read a process's arguments while it changes from one program into another.
static void life_watched(void) {
    pid_t p = fork_();
    if (!p) {
        char *argv[] = {(char *)self_path, "swap", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 0}, *env[] = {"V=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 0};
        execve(self_path, argv, env);
        _exit(1);
    }
    char b[100];
    char path[40];
    snprintf(path, sizeof path, "/proc/%d/environ", p);
    SOON(slurp(path, b, sizeof b) > 3 && b[0] == 'V' && b[1] == '=' && (b[2] == 'a' || b[2] == 'b'), 0);
    want = p;
    pthread_t t[T - 1];
    for (long i = 0; i < T - 1; i++) t[i] = start(spy, i);
    usleep(seconds * 1e6);
    stop = 1;
    for (int i = 0; i < T - 1; i++) pthread_join(t[i], 0);
    kill(p, SIGKILL);
    int st = reap(p);
    NEED(WIFSIGNALED(st), st);
    printf("%lu looks\n", (unsigned long)looks);
}

static void *burner(void *a) {
    double end = now() + (double)rnd(3000) / 1e6;
    while (now() < end) {}
    return a;
}
static void *clock_watcher(void *a) {
    int64_t last = 0, last_u = 0;
    while (!stop) {
        struct timespec t;
        struct rusage u;
        NEED(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t) == 0, 0);
        int64_t v = t.tv_sec * 1000000000LL + t.tv_nsec;
        NEED(v >= last, last - v);
        last = v;
        NEED(getrusage(RUSAGE_SELF, &u) == 0, 0);
        v = (u.ru_utime.tv_sec + u.ru_stime.tv_sec) * 1000000LL + u.ru_utime.tv_usec + u.ru_stime.tv_usec;
        NEED(v >= last_u - 1, last_u - v); // two roundings
        last_u = v;
        looks++;
    }
    return a;
}
/// The CPU time of a process never goes back, though threads end and leave theirs behind.
static void life_clock(void) {
    pthread_t w[2], t[T];
    for (long i = 0; i < 2; i++) w[i] = start(clock_watcher, i);
    double end = now() + seconds;
    while (now() < end) {
        for (long i = 0; i < T; i++) t[i] = start(burner, i);
        for (int i = 0; i < T; i++) pthread_join(t[i], 0);
    }
    stop = 1;
    for (int i = 0; i < 2; i++) pthread_join(w[i], 0);
    printf("%lu looks\n", (unsigned long)looks);
}

enum { PIDS = 4 << 20 }; // more than Linux ever gives
static a32 *owner;
static void *born(void *a) {
    reseed(1600 + (long)a);
    while (!stop) {
        pid_t p = fork_();
        if (!p) {
            // Nobody else has this number as long as we live.
            pid_t me = getpid();
            NEED(me > 0 && me < PIDS && getpid() == gettid_(), me);
            NEED(atomic_exchange(&owner[me], 1) == 0, me);
            for (volatile int k = rnd(3000); k > 0; k--) {}
            NEED(atomic_exchange(&owner[me], 0) == 1, me);
            _exit(0);
        }
        NEED(reap(p) == 0, p);
        looks++;
    }
    return 0;
}
/// Numbers are used again, but never while somebody has them.
static void life_numbers(void) {
    owner = shared((size_t)PIDS * 4);
    pthread_t t[MANY];
    for (long i = 0; i < MANY; i++) t[i] = start(born, i);
    usleep(seconds * 1e6);
    stop = 1;
    for (int i = 0; i < MANY; i++) pthread_join(t[i], 0);
    munmap(owner, (size_t)PIDS * 4);
    printf("%lu processes\n", (unsigned long)looks);
}

static void *last_words(void *a) {
    for (volatile int k = rnd(20000); k > 0; k--) {}
    syscall(SYS_exit, (int)(long)a);
    return 0;
}
/// Threads leave one by one, the first of them at any place in the order. The process ends with the
/// last one, and with its status.
static void life_leader(void) {
    double end = now() + seconds;
    long n = 0;
    for (; now() < end; n++) {
        int salt = rnd(1 << 30);
        pid_t p = fork_();
        if (!p) {
            for (long i = 1; i < T; i++) {
                reseed(salt + i);
                start(last_words, 60 + i);
            }
            last_words((void *)55L);
        }
        int st = reap(p);
        int c = WEXITSTATUS(st);
        NEED(WIFEXITED(st) && (c == 55 || (c > 60 && c < 60 + T)), st);
    }
    printf("%ld processes\n", n);
}

static a32 *stage;
static void *changer(void *a) {
    reseed(1700 + (long)a);
    while (!stop) {
        // A child that shares the table of files, but not the memory.
        long p = syscall(SYS_clone, 0x400 | SIGCHLD, 0, 0, 0, 0);
        NEED(p >= 0, p);
        if (p == 0) {
            int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
            NEED(fd >= 0, fd);
            // Starting a program gives it a table of its own: closing there must not close here.
            int how = rnd(3);
            if (how == 1) {
                stage[(long)a] = fd;
                NEED(syscall(436, 3u, ~0u, 2u) == 0, errno); // close_range(CLOSE_RANGE_UNSHARE)
                _exit(42);
            }
            if (how == 2) {
                char *argv[] = {(char *)self_path, "child", 0}, *env[] = {0};
                stage[(long)a] = fd;
                execve(self_path, argv, env);
            }
            close(fd);
            stage[(long)a] = -1;
            _exit(42);
        }
        int st = reap(p), fd = stage[(long)a];
        NEED(WIFEXITED(st) && WEXITSTATUS(st) == 42, st);
        if (fd != -1) NEED(close(fd) == 0, fd);
        looks++;
    }
    return 0;
}
/// Processes that share their files start programs.
static void life_files(void) {
    stage = shared(PAGE);
    pthread_t t[T];
    for (long i = 0; i < T; i++) t[i] = start(changer, i);
    usleep(seconds * 1e6);
    stop = 1;
    for (int i = 0; i < T; i++) pthread_join(t[i], 0);
    munmap(stage, PAGE);
    printf("%lu programs\n", (unsigned long)looks);
}

static a32 *warned;
static void over(int sig) { (void)sig; ++*warned; }
static void *spender(void *a) {
    for (;;) if (rnd(100) == 0) getppid();
    return a;
}
/// All threads together spend the CPU time of a process. It is warned once and then killed, and its
/// parent gets the whole bill.
static void life_limit(void) {
    double end = now() + seconds;
    long n = 0;
    warned = shared(PAGE);
    for (; now() < end; n++) {
        struct rusage before, after;
        NEED(getrusage(RUSAGE_CHILDREN, &before) == 0, 0);
        *warned = 0;
        pid_t p = fork_();
        if (!p) {
            struct rlimit r = {1, 2};
            signal(SIGXCPU, over);
            NEED(setrlimit(RLIMIT_CPU, &r) == 0, 0);
            for (long i = 1; i < T; i++) start(spender, i);
            spender(0);
        }
        int st = reap(p);
        NEED(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, st);
        NEED(*warned == 1, *warned);
        NEED(getrusage(RUSAGE_CHILDREN, &after) == 0, 0);
        long ms = (after.ru_utime.tv_sec + after.ru_stime.tv_sec - before.ru_utime.tv_sec - before.ru_stime.tv_sec) * 1000 +
                  (after.ru_utime.tv_usec + after.ru_stime.tv_usec - before.ru_utime.tv_usec - before.ru_stime.tv_usec) / 1000;
        NEED(ms >= 1990 && ms < 2500, ms);
    }
    munmap(warned, PAGE);
    printf("%ld spenders\n", n);
}

static int wild_depth;
static void wild(int fd);
static void *wild_thread(void *a) {
    reseed(getpid() * 31 + (long)a);
    wild(-1);
    return 0;
}
/// Does anything that processes do to each other, in any order.
static void wild(int fd) {
    for (int step = 0; step < 12; step++) {
        pid_t p;
        int st;
        switch (rnd(14)) {
        case 0: case 1: case 2:
            if (wild_depth < 4 && (p = fork()) == 0) {
                wild_depth++;
                reseed(getpid() * 7 + step);
            }
            break;
        case 3:
            if ((p = vfork()) == 0) {
                char *argv[] = {(char *)self_path, "child", 0}, *env[] = {0};
                execve(rnd(3) ? self_path : "/nowhere", argv, env);
                _exit(1);
            }
            break;
        case 4: waitpid(-1, &st, WNOHANG | WUNTRACED | WCONTINUED); break;
        case 5: { pthread_t t; if (pthread_create(&t, 0, wild_thread, (void *)(long)step) == 0) pthread_detach(t); break; }
        case 6: setpgid(0, rnd(2) ? 0 : getppid()); break;
        case 7: kill(0, rnd(2) ? SIGCONT : SIGURG); break;
        case 8: if (rnd(4) == 0) kill(-getpgrp(), SIGTERM); break;
        case 9: usleep(rnd(800)); break;
        case 10: if ((p = fork()) == 0) { raise(SIGSTOP); _exit(3); } else if (p > 0) kill(p, rnd(2) ? SIGCONT : SIGKILL); break;
        case 11: if (rnd(3) == 0) _exit(rnd(100)); break;
        case 12: if (rnd(6) == 0) raise(SIGSEGV); break;
        case 13: {
            struct itimerval v = {{0, 0}, {0, 1 + rnd(2000)}};
            if (rnd(3) == 0) setitimer(ITIMER_REAL, &v, 0);
        }
        }
    }
    (void)fd;
}
/// Families that do anything at all. When the session is killed, everybody is gone.
static void life_wild(void) {
    double end = now() + seconds;
    long n = 0;
    prctl(PR_SET_DUMPABLE, 0);
    for (; now() < end; n++) {
        int fd[2];
        NEED(pipe(fd) == 0, 0);
        uint64_t salt = rnd(1u << 30);
        pid_t p = fork_();
        if (!p) {
            close(fd[0]);
            setsid();
            reseed(salt);
            wild(fd[1]);
            _exit(0);
        }
        close(fd[1]);
        fcntl(fd[0], F_SETFL, O_NONBLOCK);
        usleep(rnd(8000));
        int st;
        for (double limit = now() + 20;;) {
            char c;
            if (read(fd[0], &c, 1) == 0) break; // the last one that had the pipe is gone
            if (now() > limit) {
                everybody();
                NEED(0, n);
            }
            // Whoever is stopped or left over.
            DIR *d = opendir("/proc");
            struct dirent *e;
            while ((e = readdir(d))) {
                pid_t q = atoi(e->d_name);
                char s; int pp, g, sid;
                if (q > 0 && look_up(q, &s, &pp, &g, &sid) && sid == p) kill(q, SIGKILL); // 'Z' too: only its first thread may be gone
            }
            closedir(d);
        }
        while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
        close(fd[0]);
    }
    printf("%ld families\n", n);
}

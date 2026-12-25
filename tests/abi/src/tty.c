// Terminal cases. The ones that need a typist are helpers driven by the runner's tty scenarios.
#include "t.h"
#include <dirent.h>

static void show_termios(const char *label, struct termios *t) {
    P("%s: i %o o %o c %o l %o\n", label, t->c_iflag, t->c_oflag, t->c_cflag & ~(CBAUD | HUPCL | CLOCAL), t->c_lflag);
    P(" cc intr %d quit %d erase %d kill %d eof %d time %d min %d start %d stop %d susp %d eol %d reprint %d werase %d lnext %d\n",
      t->c_cc[VINTR], t->c_cc[VQUIT], t->c_cc[VERASE], t->c_cc[VKILL], t->c_cc[VEOF], t->c_cc[VTIME], t->c_cc[VMIN],
      t->c_cc[VSTART], t->c_cc[VSTOP], t->c_cc[VSUSP], t->c_cc[VEOL], t->c_cc[VREPRINT], t->c_cc[VWERASE], t->c_cc[VLNEXT]);
}

CASE(tty_state) {
    struct termios t, u;
    int fd = R(open("/dev/tty", O_RDWR));
    R(tcgetattr(fd, &t));
    show_termios("now", &t);
    P("isatty %d %d\n", isatty(fd), isatty(1));
    T(tcgetsid(fd) == getsid(0));
    T(tcgetpgrp(fd) == getpgrp());
    // A program sees back exactly what it set.
    u = t;
    u.c_lflag &= ~(ECHO | ICANON), u.c_cc[VMIN] = 3, u.c_cc[VTIME] = 7;
    R(tcsetattr(fd, TCSADRAIN, &u));
    R(tcgetattr(fd, &u));
    show_termios("changed", &u);
    R(tcsetattr(fd, TCSANOW, &t));
    // The kernel structure is 36 bytes; nothing past it may be written.
    unsigned char raw[64];
    memset(raw, 0xaa, sizeof raw);
    R(ioctl(fd, TCGETS, raw));
    int over = 0;
    for (int i = 36; i < 64; i++) if (raw[i] != 0xaa) over++;
    P("bytes past the structure %d\n", over);
    struct winsize ws = {31, 97, 0, 0}, old;
    R(ioctl(fd, TIOCGWINSZ, &old));
    R(ioctl(fd, TIOCSWINSZ, &ws));
    memset(&ws, 0, sizeof ws);
    R(ioctl(fd, TIOCGWINSZ, &ws));
    P("%d x %d\n", ws.ws_row, ws.ws_col);
    R(ioctl(fd, TIOCSWINSZ, &old));
    int n = -1;
    R(ioctl(fd, FIONREAD, &n));
    P("waiting %d\n", n);
    R(ioctl(fd, TCGETS, 8));
    R(ioctl(fd, 0x5600, &n));
    R(tcdrain(fd));
    R(tcflush(fd, TCIFLUSH));
    R(lseek(fd, 0, SEEK_CUR));
    struct pollfd p = {fd, POLLIN | POLLOUT, 0};
    R(poll(&p, 1, 0));
    P("revents %x\n", p.revents);
    fcntl(fd, F_SETFL, O_NONBLOCK);
    R(read(fd, &n, 1));
    struct stat st;
    fstat(1, &st);
    P("character device %d\n", S_ISCHR(st.st_mode));
}

CASE(tty_session) {
    pid_t me = getpid(), p = fork();
    if (!p) {
        int in = dup(0);
        R(setsid() > 0);
        R(open("/dev/tty", O_RDWR));
        // The old terminal still belongs to the other session.
        R(tcgetpgrp(in));
        R(tcsetpgrp(in, getpgrp()));
        R(ioctl(in, TIOCSCTTY, 0));
        _exit(0);
    }
    show_status("child", reap(p));
    int fd = open("/dev/tty", O_RDWR);
    R(tcsetpgrp(fd, 1 << 20));
    R(tcsetpgrp(fd, -1));
    R(ioctl(fd, TIOCSPGRP, 8));
    int f = open("/dev/null", O_RDWR);
    R(tcgetpgrp(f));
    P("%d\n", me == getpid());
}

static void got(int s) {
    P("handler %s\n", S(s));
}

CASE(tty_background) {
    // A background group: reading stops it, writing does not unless TOSTOP is set.
    int st;
    char c;
    struct termios t;
    int fd = open("/dev/tty", O_RDWR);
    tcgetattr(fd, &t);
    pid_t p = fork();
    if (!p) {
        setpgid(0, 0);
        P("background write\n");
        read(fd, &c, 1);
        P("not stopped\n");
        _exit(0);
    }
    waitpid(p, &st, WUNTRACED);
    show_status("read", st);
    kill(p, SIGKILL), reap(p);
    p = fork();
    if (!p) {
        setpgid(0, 0);
        signal(SIGTTIN, SIG_IGN);
        R(read(fd, &c, 1));
        signal(SIGTTIN, got);
        // Setting attributes from the background stops the caller.
        tcsetattr(fd, TCSANOW, &t);
        P("continued\n");
        _exit(0);
    }
    waitpid(p, &st, WUNTRACED);
    show_status("tcsetattr", st);
    kill(p, SIGKILL), reap(p);
    p = fork();
    if (!p) {
        setpgid(0, 0);
        signal(SIGTTOU, SIG_IGN);
        R(tcsetattr(fd, TCSANOW, &t));
        R(tcsetpgrp(fd, getpgrp()));
        T(tcgetpgrp(fd) == getpgrp());
        _exit(0);
    }
    show_status("ignoring", reap(p));
    signal(SIGTTOU, SIG_IGN);
    R(tcsetpgrp(fd, getpgrp()));
    struct termios u = t;
    u.c_lflag |= TOSTOP;
    tcsetattr(fd, TCSANOW, &u);
    signal(SIGTTOU, SIG_DFL);
    p = fork();
    if (!p) {
        setpgid(0, 0);
        write(fd, "never seen\n", 11);
        _exit(0);
    }
    waitpid(p, &st, WUNTRACED);
    show_status("write with TOSTOP", st);
    kill(p, SIGKILL), reap(p);
    tcsetattr(fd, TCSANOW, &t);
}

// `abitest @ttyread MODE VMIN VTIME COUNT`: COUNT reads, each printed.
HELPER(ttyread) {
    MUST(argc == 4);
    struct termios old, t;
    tcgetattr(0, &old);
    t = old;
    if (!strcmp(argv[0], "raw")) cfmakeraw(&t);
    if (!strcmp(argv[0], "cbreak")) t.c_lflag &= ~(ICANON | ECHO);
    if (!strcmp(argv[0], "noecho")) t.c_lflag &= ~ECHO;
    if (!strcmp(argv[0], "nosig")) t.c_lflag &= ~ISIG;
    if (!t.c_cc[VMIN] || !(t.c_lflag & ICANON)) t.c_cc[VMIN] = atoi(argv[1]), t.c_cc[VTIME] = atoi(argv[2]);
    tcsetattr(0, TCSAFLUSH, &t);
    P("ready\n");
    char b[5000];
    for (int i = 0; i < atoi(argv[3]); i++) {
        long r = read(0, b, sizeof b);
        if (r < 0) P("read %s\n", E(errno));
        else show_bytes("read", b, r);
    }
    tcsetattr(0, TCSAFLUSH, &old);
    return 0;
}

// `abitest @ttysmall`: canonical reads with a buffer smaller than the line.
HELPER(ttysmall) {
    (void)argc, (void)argv;
    char b[4];
    P("ready\n");
    for (;;) {
        long r = read(0, b, 4);
        if (r <= 0) { P("end %ld\n", r); return 0; }
        show_bytes("read", b, r);
    }
}

// `abitest @ttyswitch`: typed-ahead input must survive the switch out of canonical mode.
HELPER(ttyswitch) {
    (void)argc, (void)argv;
    struct termios old, t;
    char b[64];
    int n = 0;
    tcgetattr(0, &old);
    t = old;
    t.c_lflag &= ~ECHO;
    tcsetattr(0, TCSAFLUSH, &t);
    P("ready\n");
    // The runner types "line\npart"; the wait lets both arrive.
    msleep(700);
    ioctl(0, FIONREAD, &n);
    P("canonical count %d\n", n);
    t.c_lflag &= ~ICANON;
    t.c_cc[VMIN] = 1, t.c_cc[VTIME] = 0;
    tcsetattr(0, TCSANOW, &t);
    ioctl(0, FIONREAD, &n);
    P("raw count %d\n", n);
    long r = read(0, b, sizeof b);
    show_bytes("read", b, r);
    tcsetattr(0, TCSANOW, &old);
    return 0;
}

HELPER(ttysig) {
    (void)argc, (void)argv;
    int sigs[] = {SIGINT, SIGQUIT, SIGTSTP};
    for (int i = 0; i < 3; i++) {
        struct sigaction sa = {.sa_handler = got};
        sigaction(sigs[i], &sa, 0);
    }
    P("ready\n");
    for (int i = 0; i < 3; i++) {
        char b[64];
        long r = read(0, b, sizeof b);
        P("read %s\n", r < 0 ? E(errno) : "data");
    }
    return 0;
}

// procfs, as far as programs parse it

static char pf[65536];
static int has(const char *key) { return strstr(pf, key) != 0; }
static long slurp(const char *path) {
    long n = get_file(path, pf, sizeof pf - 1);
    pf[n > 0 ? n : 0] = 0;
    return n;
}

CASE(proc_stat) {
    MUST(slurp("/proc/self/stat") > 0);
    char comm[64], state;
    int pid, ppid, pgrp, sid, tty, tpgid;
    unsigned long f[60] = {0};
    int off = 0;
    int n = sscanf(pf, "%d (%63[^)]) %c %d %d %d %d %d%n", &pid, comm, &state, &ppid, &pgrp, &sid, &tty, &tpgid, &off);
    P("parsed %d, comm %s, state %c\n", n, comm, state);
    T(pid == getpid() && ppid == getppid() && pgrp == getpgrp() && sid == getsid(0));
    int k = 8;
    char *s = pf + off, *e;
    for (; k < 60; k++) {
        f[k] = strtoul(s, &e, 10);
        if (e == s) break;
        s = e;
    }
    P("at least 52 fields %d, ends with newline %d\n", k >= 52, *s == '\n');
    P("threads %lu, started after boot %d, vsize %d, rss %d\n", f[19], f[21] > 0, f[22] > 100000, f[23] > 0);
    MUST(slurp("/proc/self/status") > 0);
    char me[32], parent[32];
    snprintf(me, 32, "\nPid:\t%d\n", getpid()), snprintf(parent, 32, "\nPPid:\t%d\n", getppid());
    P("status: name %d pid %d ppid %d state %d uid %d gid %d vmsize %d vmrss %d threads %d\n", has("Name:\tabitest\n"), has(me), has(parent),
      has("\nState:\tR (running)\n"), has("\nUid:\t0\t0\t0\t0\n"), has("\nGid:\t0\t0\t0\t0\n"), has("\nVmSize:"), has("\nVmRSS:"), has("\nThreads:\t1\n"));
    show_file("/proc/self/cmdline");
    MUST(slurp("/proc/self/statm") > 0);
    unsigned long size, rss;
    P("statm %d\n", sscanf(pf, "%lu %lu", &size, &rss) == 2 && size > rss && rss > 0);
    pid_t p = fork();
    if (!p) _exit(0);
    msleep(50);
    char path[64];
    snprintf(path, 64, "/proc/%d/stat", p);
    slurp(path);
    P("zombie %d\n", strstr(pf, ") Z ") != 0);
    snprintf(path, 64, "/proc/%d/cmdline", p);
    P("zombie cmdline length %ld\n", slurp(path));
    reap(p);
    R(open(path, O_RDONLY));
}

CASE(proc_files) {
    slurp("/proc/meminfo");
    P("meminfo %d %d %d %d %d %d %d\n", has("MemTotal: "), has("\nMemFree: "), has("\nMemAvailable: "), has("\nBuffers: "),
      has("\nCached: "), has("\nSwapTotal: "), has("\nSwapFree: "));
    double a, b, c;
    int run, all, last;
    slurp("/proc/uptime");
    P("uptime %d\n", sscanf(pf, "%lf %lf", &a, &b) == 2 && a > 0);
    slurp("/proc/loadavg");
    P("loadavg %d\n", sscanf(pf, "%lf %lf %lf %d/%d %d", &a, &b, &c, &run, &all, &last) == 6 && all >= run && last > 0);
    slurp("/proc/stat");
    P("stat %d %d %d %d %d\n", !strncmp(pf, "cpu  ", 5), has("\ncpu0 "), has("\nctxt "), has("\nbtime "), has("\nprocesses "));
    slurp("/proc/mounts");
    P("mounts root %d proc %d\n", has(" / "), has(" /proc proc "));
    slurp("/proc/version");
    P("version %d\n", !strncmp(pf, "Linux version ", 14));
    slurp("/proc/cpuinfo");
    P("cpuinfo %d\n", has("processor\t: 0\n"));
    slurp("/proc/filesystems");
    P("filesystems %d\n", has("nodev\tproc\n"));
    DIR *d = opendir("/proc");
    struct dirent *e;
    int me = 0, self = 0, one = 0, nums = 0;
    while ((e = readdir(d))) {
        if (atoi(e->d_name) == getpid()) me = 1;
        if (atoi(e->d_name) == 1) one = 1;
        if (!strcmp(e->d_name, "self")) self = 1;
        if (atoi(e->d_name) > 0) nums++;
    }
    closedir(d);
    P("listing: me %d, one %d, self %d, some %d\n", me, one, self, nums >= 2);
    char l[32] = {0};
    readlink("/proc/self", l, sizeof l);
    P("self is me %d\n", atoi(l) == getpid());
    R(open("/proc/999999", O_RDONLY));
    R(open("/proc/none", O_RDONLY));
    R(open("/proc/none", O_RDWR | O_CREAT, 0644) < 0);
    R(mkdir("/proc/x", 0755) < 0);
    R(unlink("/proc/meminfo") < 0);
    // Reading in tiny steps gives the same text as one large read.
    char t[4096];
    int fd = open("/proc/filesystems", O_RDONLY), n = 0, r;
    while ((r = read(fd, t + n, 3)) > 0) n += r;
    P("small steps %d\n", n == slurp("/proc/filesystems") && !memcmp(t, pf, n));
    d = opendir("/proc/self/fd");
    int fds = 0;
    while ((e = readdir(d))) fds += e->d_name[0] != '.';
    P("descriptors %d\n", fds);
}

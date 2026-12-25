// procfuzz SEED STEPS: random process, signal and wait calls in a small family of processes.
//
// Up to eight processes take orders over pipes: fork, exec, exit, kill one another, change
// handlers and masks, move between groups and sessions, stop, continue, wait. The director
// lets everybody settle after each order, so the transcript depends on the seed alone, and a
// correct kernel prints the same as Linux. Processes are named by slot, never by pid.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { SLOTS = 8, BASE = 40 };
enum op { PING, FORK, EXEC, EXIT, KILL, ACTION, MASK, PENDING, TIMEDWAIT, WAIT, SETPGID, SETSID, IDS, SUSPEND };

struct order { int op, slot; long a, b, c, d; };
struct reply { long r; int err, status, n; long ids[4]; unsigned char log[64]; };

static int to(int s) { return BASE + 4 * s + 1; }        // director writes orders here
static int orders(int s) { return BASE + 4 * s; }        // the process reads them
static int back(int s) { return BASE + 4 * s + 3; }      // the process answers here
static int answers(int s) { return BASE + 4 * s + 2; }

// ---- a process that takes orders ----

static volatile unsigned char seen[64];
static volatile int nseen;
static void handler(int sig) {
    if (nseen < 64) seen[nseen++] = sig;
}

static sigset_t set_of(unsigned long bits) {
    sigset_t s;
    memset(&s, 0, sizeof s);
    memcpy(&s, &bits, 8);
    return s;
}

static void obey(int slot, char *self) {
    for (;;) {
        struct order o;
        struct reply a;
        while (read(orders(slot), &o, sizeof o) != sizeof o) {}
        memset(&a, 0, sizeof a);
        errno = 0;
        switch (o.op) {
        case FORK:
            a.r = fork();
            if (!a.r) { slot = o.slot; nseen = 0; continue; }
            break;
        case EXEC: {
            char s[4] = {'0' + slot, 0};
            execl(self, "procfuzz", "@", s, (char *)0);
            a.r = -1;
            break;
        }
        case EXIT: _exit(o.a);
        case KILL: a.r = kill(o.a, o.b); break;
        case ACTION: {
            struct sigaction sa = {.sa_flags = o.c, .sa_mask = set_of(o.d)}, old;
            sa.sa_handler = o.b == 0 ? SIG_DFL : o.b == 1 ? SIG_IGN : handler;
            a.r = sigaction(o.a, &sa, &old);
            if (!a.r) a.status = old.sa_handler == SIG_DFL ? 0 : old.sa_handler == SIG_IGN ? 1 : 2;
            break;
        }
        case MASK: {
            sigset_t s = set_of(o.b), old;
            unsigned long was = 0;
            a.r = sigprocmask(o.a, &s, &old);
            memcpy(&was, &old, 8);
            a.ids[0] = was;
            break;
        }
        case PENDING: {
            sigset_t s;
            a.r = sigpending(&s);
            memcpy(&a.ids[0], &s, 8);
            break;
        }
        case TIMEDWAIT: {
            sigset_t s = set_of(o.a);
            struct timespec t = {0, 0};
            siginfo_t si = {0};
            a.r = sigtimedwait(&s, &si, &t);
            break;
        }
        case SUSPEND: {
            // Only sent when something is pending that the new mask lets through.
            sigset_t s = set_of(o.a);
            a.r = sigsuspend(&s);
            break;
        }
        case WAIT: a.r = wait4(o.a, &a.status, o.b | WNOHANG, 0); break;
        case SETPGID: a.r = setpgid(o.a, o.b); break;
        case SETSID: a.r = setsid(); break;
        case IDS: a.ids[0] = getppid(), a.ids[1] = getpgrp(), a.ids[2] = getsid(0), a.ids[3] = getpid(); break;
        }
        a.err = a.r < 0 ? errno : 0;
        a.n = nseen;
        for (int i = 0; i < a.n; i++) a.log[i] = seen[i];
        nseen = 0;
        while (write(back(slot), &a, sizeof a) != sizeof a) {}
    }
}

// ---- the director ----

static uint64_t state;
static uint32_t rnd(uint32_t n) {
    state ^= state << 13, state ^= state >> 7, state ^= state << 17;
    return (state >> 20) % n;
}
#define PICK(a) (a)[rnd(sizeof(a) / sizeof *(a))]

enum life { FREE, UP, STOPPED, ZOMBIE };
static struct { enum life life; int pid, parent, asked, news; char what[160]; } m[SLOTS];

// What a step brings about, by slot: who gets to run first is nobody's promise.
static char said[SLOTS][2000];
static unsigned char took[SLOTS][256];
static int ntook[SLOTS];
static int deaths; // in this step
__attribute__((format(printf, 2, 3))) static void tell(int s, const char *f, ...) {
    va_list v;
    size_t n = strlen(said[s]);
    va_start(v, f);
    vsnprintf(said[s] + n, sizeof said[s] - n, f, v);
    va_end(v);
}

static const char *signame(int s) {
    static const char *n[] = {"0", "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2", "PIPE", "ALRM", "TERM",
                              "STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH"};
    static char b[4][8];
    static int k;
    if (s >= 0 && s <= 28) return n[s];
    k = (k + 1) % 4;
    snprintf(b[k], 8, "%d", s);
    return b[k];
}

static const char *who(long pid) {
    static char b[8][12];
    static int k;
    k = (k + 1) % 8;
    if (pid == 0) return "0";
    for (int i = 0; i < SLOTS; i++)
        if (m[i].pid && m[i].pid == labs(pid)) { snprintf(b[k], 12, "%sp%d", pid < 0 ? "-" : "", i); return b[k]; }
    return pid == -1 ? "-1" : "other";
}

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

static void show_reply(int s, struct reply *a) {
    const char *w = m[s].what;
#define IS(name) !strncmp(w, name, sizeof name - 1)
    if (w[0]) {
        tell(s, "  p%d %s = ", s, w);
        if (a->r < 0) tell(s, "%s", strerror(a->err));
        else if (IS("sigtimedwait")) tell(s, "%s", signame(a->r));
        else if (IS("action")) tell(s, "was %d", a->status);
        else if (IS("mask") || IS("pending")) tell(s, "%lx", a->ids[0]);
        else if (IS("ids")) tell(s, "parent %s group %s session %s", who(a->ids[0]), who(a->ids[1]), who(a->ids[2]));
        else tell(s, "%s", who(a->r));
        if (a->r > 0 && IS("wait")) tell(s, " status %x", a->status);
        tell(s, "\n");
    }
    for (int i = 0; i < a->n && ntook[s] < 256; i++) took[s][ntook[s]++] = a->log[i];
}

static int by_number(const void *a, const void *b) { return *(const unsigned char *)a - *(const unsigned char *)b; }

static void show_step(void) {
    for (int s = 0; s < SLOTS; s++) {
        fputs(said[s], stdout);
        // How many deaths fold into one SIGCHLD is a matter of timing; that there was one is not.
        int chld = 0;
        // A death elsewhere sends signals (orphaned groups) that may or may not meet others here.
        if (deaths) qsort(took[s], ntook[s], 1, by_number);
        for (int i = 0; i < ntook[s]; i++) chld += took[s][i] == SIGCHLD;
        if (ntook[s] > chld) {
            printf("  p%d handled", s);
            for (int i = 0; i < ntook[s]; i++) if (took[s][i] != SIGCHLD) printf(" %s", signame(took[s][i]));
            printf("\n");
        }
        if (chld) printf("  p%d handled CHLD\n", s);
        said[s][0] = 0, ntook[s] = 0;
    }
    deaths = 0;
}

// Waits until the process has answered, stopped or died.
static void settle(int s) {
    for (;;) {
        struct pollfd p = {answers(s), POLLIN, 0};
        if (poll(&p, 1, 0) == 1) {
            struct reply a;
            read(answers(s), &a, sizeof a);
            if (m[s].life == STOPPED) tell(s, "  p%d goes on\n", s);
            m[s].life = UP, m[s].asked = 0;
            show_reply(s, &a);
            return;
        }
        char c = proc_state(m[s].pid);
        if (c == 'T') {
            // The answer may have come between the two looks.
            if (poll(&p, 1, 0) == 1) continue;
            if (m[s].life != STOPPED) tell(s, "  p%d stops\n", s);
            m[s].life = STOPPED;
            return;
        }
        if (c == 0 || c == 'Z' || c == 'X') {
            m[s].life = ZOMBIE, m[s].asked = 0, m[s].news = 1;
            // Whether it still got to answer before somebody else's death took it along, or not,
            // is up to the scheduler.
            said[s][0] = 0, ntook[s] = 0, deaths++;
            // What it was told and never read.
            fcntl(orders(s), F_SETFL, O_NONBLOCK);
            struct order o;
            while (read(orders(s), &o, sizeof o) > 0) {}
            fcntl(orders(s), F_SETFL, 0);
            return;
        }
        poll(&p, 1, 1);
    }
}

static void ask(int s, struct order o, const char *what) {
    snprintf(m[s].what, sizeof m[s].what, "%s", what);
    m[s].asked = 1;
    write(to(s), &o, sizeof o);
}

static void settle_all(void) {
    // A death can wake or kill others (orphaned groups), so go round until nothing changes.
    // Whoever was given an order goes first, or the others would report before its effect.
    for (int s = 0; s < SLOTS; s++) if (m[s].life == UP && m[s].asked) settle(s);
    for (int round = 0; round < 3; round++)
        for (int s = 0; s < SLOTS; s++) {
            if (m[s].life != UP && m[s].life != STOPPED) continue;
            if (m[s].life == UP && !m[s].asked) ask(s, (struct order){.op = PING}, "");
            settle(s);
        }
    // Only now is it clear whose parents are left to collect them.
    for (int s = 0; s < SLOTS; s++) {
        if (m[s].life != ZOMBIE) continue;
        int up = m[s].parent, st;
        if (up >= 0 && (m[up].life == ZOMBIE || m[up].life == FREE)) up = m[s].parent = -1;
        if (m[s].news) nap();
        int stays = up >= 0 && proc_state(m[s].pid) == 'Z';
        if (m[s].news) tell(s, "  p%d is %s\n", s, stays ? "a zombie" : "gone");
        // The first of a family is the director's own child.
        if (waitpid(m[s].pid, &st, WNOHANG) == m[s].pid) tell(s, "  its status is %x\n", st);
        m[s].news = 0;
    }
    for (int s = 0; s < SLOTS; s++) {
        int up = m[s].parent;
        if (up >= 0 && (m[up].life == ZOMBIE || m[up].life == FREE)) m[s].parent = up = -1;
        // Until init has collected an orphan, its group and number are still taken.
        for (int k = 0; up < 0 && m[s].life == ZOMBIE && k < 10000 && proc_state(m[s].pid); k++) nap();
        if (m[s].life == ZOMBIE && (up < 0 || proc_state(m[s].pid) != 'Z')) m[s].life = FREE, m[s].pid = 0;
    }
    show_step();
}

static const int sigs[] = {SIGHUP, SIGINT, SIGQUIT, SIGUSR1, SIGUSR2, SIGPIPE, SIGTERM, SIGCHLD, SIGCONT, SIGCONT, SIGCONT, SIGSTOP,
                           SIGTSTP, SIGTTIN, SIGTTOU, SIGURG, SIGWINCH, 35, 36, SIGUSR1, SIGUSR2, SIGKILL, 0};
static unsigned long some(void) {
    unsigned long b = 0;
    for (int i = rnd(5); i > 0; i--) { int s = PICK(sigs); if (s) b |= 1ul << (s - 1); }
    return b;
}

static int pick(int lives) { // a slot in one of the given states, or -1
    int c[SLOTS], n = 0;
    for (int i = 0; i < SLOTS; i++) if (lives >> m[i].life & 1) c[n++] = i;
    return n ? c[rnd(n)] : -1;
}

static void step(void) {
    enum { LIVE = 1 << UP | 1 << STOPPED, ANY = LIVE | 1 << ZOMBIE };
    int s = pick(1 << UP), t = pick(ANY), f = pick(1 << FREE);
    char w[160];
    if (s < 0) { // everybody sleeps: the director helps out
        t = pick(1 << STOPPED);
        if (t < 0) return;
        int sig = rnd(4) ? SIGCONT : SIGKILL;
        printf(" kill p%d %s\n", t, signame(sig));
        kill(m[t].pid, sig);
        return;
    }
    switch (rnd(25)) {
    case 0: case 1: case 2: case 3:
        if (f < 0) return;
        snprintf(w, sizeof w, "fork into p%d", f);
        ask(s, (struct order){.op = FORK, .slot = f}, w);
        {   // The new pid is needed before anybody can be asked anything.
            struct reply a;
            struct pollfd p = {answers(s), POLLIN, 0};
            while (poll(&p, 1, 1000) == 1 && read(answers(s), &a, sizeof a) == sizeof a) {
                m[s].asked = 0;
                if (a.r > 0) m[f].life = UP, m[f].pid = a.r, m[f].parent = s, m[f].asked = 0;
                show_reply(s, &a);
                break;
            }
        }
        return;
    case 4: if (rnd(2)) return; ask(s, (struct order){.op = EXEC}, ""); printf(" p%d exec\n", s); m[s].asked = 0; return;
    case 5: {
        int c = rnd(256);
        printf(" p%d exit %d\n", s, c);
        ask(s, (struct order){.op = EXIT, .a = c}, "exit");
        return;
    }
    case 6: case 7: case 8: case 9: case 10: case 11: {
        int sig = PICK(sigs), group = rnd(5) == 0;
        if (sig == SIGKILL && rnd(2)) sig = SIGCONT;
        if (group && rnd(2)) {
            snprintf(w, sizeof w, "kill 0 %s", signame(sig));
            ask(s, (struct order){.op = KILL, .a = 0, .b = sig}, w);
        } else {
            snprintf(w, sizeof w, "kill %sp%d %s", group ? "-" : "", t, signame(sig));
            ask(s, (struct order){.op = KILL, .a = group ? -m[t].pid : m[t].pid, .b = sig}, w);
        }
        printf(" p%d %s\n", s, w);
        return;
    }
    case 12: case 13: case 14: {
        static const int flags[] = {0, SA_RESTART, SA_RESTART, SA_NODEFER, SA_RESETHAND, SA_RESTART | SA_NOCLDSTOP, SA_NODEFER | SA_RESETHAND, SA_NOCLDWAIT};
        int sig = PICK(sigs), how = rnd(4), fl = PICK(flags);
        unsigned long mask = rnd(2) ? 0 : some();
        snprintf(w, sizeof w, "action %s %d flags %x mask %lx", signame(sig), how > 2 ? 2 : how, fl, mask);
        ask(s, (struct order){.op = ACTION, .a = sig, .b = how, .c = fl, .d = mask}, w);
        return;
    }
    case 15: case 16: {
        int how = rnd(3);
        unsigned long b = some();
        snprintf(w, sizeof w, "mask %s %lx", how == 0 ? "block" : how == 1 ? "unblock" : "set", b);
        ask(s, (struct order){.op = MASK, .a = how, .b = b}, w);
        return;
    }
    case 17: ask(s, (struct order){.op = PENDING}, "pending"); return;
    case 18: {
        unsigned long b = some() | 1ul << (SIGUSR1 - 1);
        snprintf(w, sizeof w, "sigtimedwait %lx", b);
        ask(s, (struct order){.op = TIMEDWAIT, .a = b}, w);
        return;
    }
    case 19: case 20: {
        int how = rnd(4), opt = (rnd(2) ? WUNTRACED : 0) | (rnd(2) ? WCONTINUED : 0);
        long pid = how == 0 ? m[t].pid : how == 1 ? -m[t].pid : how == 2 ? 0 : -1;
        snprintf(w, sizeof w, "wait %s opt %x", how == 3 ? "any" : who(pid), opt);
        ask(s, (struct order){.op = WAIT, .a = pid, .b = opt}, w);
        settle(s);
        // Whoever has been waited for leaves its slot.
        for (int k = 0; k < SLOTS; k++)
            if (m[k].life == ZOMBIE && proc_state(m[k].pid) == 0) m[k].life = FREE, m[k].pid = 0;
        return;
    }
    case 21: case 22: {
        int u = pick(ANY), self = rnd(2);
        long pid = self ? 0 : m[t].pid, g = rnd(3) ? m[u].pid : 0;
        snprintf(w, sizeof w, "setpgid %s %s", who(pid), who(g));
        ask(s, (struct order){.op = SETPGID, .a = pid, .b = g}, w);
        return;
    }
    default:
        if (rnd(4) == 0) ask(s, (struct order){.op = SETSID}, "setsid");
        else ask(s, (struct order){.op = IDS}, "ids");
    }
}

// A new family: a process in slot 0 with handlers for most signals, in a group of its own.
static void found(char *self) {
    int pid = fork();
    if (!pid) {
        for (int i = 1; i < 65; i++) signal(i, SIG_DFL);
        for (unsigned i = 0; i < sizeof sigs / sizeof *sigs; i++)
            if (sigs[i] && sigs[i] != SIGKILL && sigs[i] != SIGSTOP && sigs[i] != SIGCHLD)
                sigaction(sigs[i], &(struct sigaction){.sa_handler = handler, .sa_flags = SA_RESTART}, 0);
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, 0);
        setpgid(0, 0);
        obey(0, self);
    }
    m[0].life = UP, m[0].pid = pid, m[0].asked = 0, m[0].parent = -1;
    settle_all();
}

int main(int argc, char **argv) {
    char self[200] = {0};
    if (readlink("/proc/self/exe", self, sizeof self - 1) < 0) return perror("/proc/self/exe"), 2;
    if (argc == 3 && !strcmp(argv[1], "@")) obey(atoi(argv[2]), self);
    state = argc > 1 ? strtoul(argv[1], 0, 10) * 0x9e3779b97f4a7c15UL + 1 : 1;
    int steps = argc > 2 ? atoi(argv[2]) : 300;
    for (int s = 0; s < SLOTS; s++)
        for (int k = 0; k < 2; k++) {
            int p[2];
            if (pipe(p)) return perror("pipe"), 2;
            // Reading end first in both pairs.
            if (p[0] >= BASE || p[1] >= BASE) return printf("too many open files\n"), 2;
            dup2(p[0], BASE + 4 * s + 2 * k), dup2(p[1], BASE + 4 * s + 2 * k + 1);
            close(p[0]), close(p[1]);
        }
    fflush(stdout);
    for (int s = 0; s < SLOTS; s++) m[s].parent = -1;
    found(self);
    for (int i = 1; i <= steps; i++) {
        if (pick(1 << UP | 1 << STOPPED) < 0) {
            printf("a new family\n");
            found(self);
        }
        printf("%d\n", i);
        step();
        settle_all();
    }
    for (int s = 0; s < SLOTS; s++) if (m[s].life == UP || m[s].life == STOPPED) kill(m[s].pid, SIGKILL);
    printf("end\n");
    return 0;
}

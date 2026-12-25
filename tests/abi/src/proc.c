// Processes: fork, vfork, clone, exec, wait, sessions, limits, threads.
#include "t.h"
#include <elf.h>
#include <pthread.h>
#include <sched.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/sysinfo.h>
#include <sys/times.h>
#include <sys/utsname.h>

CASE(fork_basic) {
    pid_t me = getpid(), p = fork();
    if (!p) {
        T(getppid() == me);
        T(getpid() != me);
        T(getpgrp() == getpgid(me));
        T(getsid(0) == getsid(me));
        _exit(42);
    }
    int st;
    T(waitpid(p, &st, 0) == p);
    T(p > 0);
    show_status("child", st);
    R(waitpid(p, &st, 0));
    R(waitpid(-1, &st, WNOHANG));
    R(waitpid(1 << 21, &st, 0));
    R(kill(p, 0));
}

CASE(exit_codes) {
    int codes[] = {0, 1, 127, 128, 255, 256, 257, -1};
    for (int i = 0; i < 8; i++) {
        pid_t p = fork();
        if (!p) syscall(SYS_exit_group, codes[i]);
        show_status("exit", reap(p));
    }
    pid_t p = fork();
    if (!p) syscall(SYS_exit, 3);
    show_status("plain exit", reap(p));
    p = fork();
    if (!p) exit(9);
    show_status("libc exit", reap(p));
}

CASE(wait_forms) {
    int st;
    pid_t a = fork();
    if (!a) _exit(1);
    pid_t b = fork();
    if (!b) { setpgid(0, 0); msleep(60); _exit(2); }
    setpgid(b, b);
    R(waitpid(b, &st, WNOHANG));
    T(waitpid(-b, &st, 0) == b);
    show_status("by group", st);
    T(waitpid(0, &st, 0) == a);
    show_status("own group", st);
    R(waitpid(-1, &st, 0));
    R(waitpid(-5, &st, 0));
    R(syscall(SYS_wait4, -1, &st, 0xff00, 0));
    // The status pointer and the usage pointer may both be null.
    a = fork();
    if (!a) _exit(1);
    T(wait4(a, 0, 0, 0) == a);
    struct rusage ru;
    a = fork();
    if (!a) {
        volatile long x = 0;
        int64_t t = now_ms();
        while (now_ms() - t < 60) x++;
        _exit(0);
    }
    memset(&ru, 0xff, sizeof ru);
    T(wait4(a, &st, 0, &ru) == a);
    long us = ru.ru_utime.tv_sec * 1000000 + ru.ru_utime.tv_usec + ru.ru_stime.tv_sec * 1000000 + ru.ru_stime.tv_usec;
    P("cpu time counted %d\n", us >= 20000 && us < 2000000);
    siginfo_t si;
    memset(&si, 0, sizeof si);
    a = fork();
    if (!a) _exit(5);
    R(waitid(P_PID, a, &si, WEXITED | WNOWAIT));
    P("signo %s code %d status %d pid ok %d\n", S(si.si_signo), si.si_code, si.si_status, si.si_pid == a);
    show_status("still there", reap(a));
    R(waitid(P_ALL, 0, &si, WEXITED));
}

CASE(wait_stopped) {
    int st, go[2];
    pipe(go);
    pid_t p = fork();
    if (!p) {
        raise(SIGSTOP);
        // A second stop would wipe out the "continued" report nobody has collected yet.
        read(go[0], &st, 1);
        raise(SIGTSTP);
        _exit(3);
    }
    T(waitpid(p, &st, WUNTRACED) == p);
    show_status("1", st);
    R(waitpid(p, &st, WUNTRACED | WNOHANG));
    kill(p, SIGCONT);
    T(waitpid(p, &st, WCONTINUED) == p);
    show_status("2", st);
    write(go[1], "g", 1);
    T(waitpid(p, &st, WUNTRACED) == p);
    show_status("3", st);
    kill(p, SIGCONT);
    T(waitpid(p, &st, 0) == p);
    show_status("4", st);
    // A stopped process dies at once from SIGKILL, and holds SIGTERM until it continues.
    p = fork();
    if (!p) { raise(SIGSTOP); _exit(3); }
    waitpid(p, &st, WUNTRACED);
    kill(p, SIGTERM);
    msleep(30);
    R(waitpid(p, &st, WNOHANG));
    kill(p, SIGCONT);
    show_status("term after cont", reap(p));
    p = fork();
    if (!p) { raise(SIGSTOP); _exit(3); }
    waitpid(p, &st, WUNTRACED);
    kill(p, SIGKILL);
    show_status("kill while stopped", reap(p));
}

CASE(orphans) {
    int p[2];
    pipe(p);
    pid_t kid = fork();
    if (!kid) {
        pid_t middle = getpid(), g = fork();
        if (!g) {
            while (getppid() == middle) msleep(5);
            // Inside a container another process may adopt; pid 1 does on a plain system.
            int new = getppid();
            write(p[1], &new, sizeof new);
            _exit(0);
        }
        _exit(0);
    }
    close(p[1]);
    show_status("child", reap(kid));
    int adopter = 0;
    read(p[0], &adopter, sizeof adopter);
    P("adopted by pid 1: %d\n", adopter == 1);
    R(waitpid(-1, 0, 0));
}

CASE(many_children) {
    // Fifty at once, reaped in any order, each status counted once.
    int sum = 0, st, n = 0;
    for (int i = 0; i < 50; i++) if (!fork()) _exit(i);
    while (wait(&st) > 0) sum += WEXITSTATUS(st), n++;
    P("%d children, sum %d\n", n, sum);
    n = 0;
    for (int i = 0; i < 300; i++) {
        pid_t p = fork();
        if (!p) _exit(7);
        n += WEXITSTATUS(reap(p));
    }
    P("three hundred in a row %d\n", n);
}

static int on_exit_value;

CASE(vfork_shares) {
    // The child runs in the parent's memory, while the descriptor table and handlers are copies.
    static int seen;
    static char *map;
    put_str("f", "x");
    signal(SIGUSR1, SIG_DFL);
    seen = 0;
    int fd = open("f", O_RDONLY);
    pid_t p = vfork();
    if (!p) {
        seen = 1;
        map = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        strcpy(map, "mapped by the child");
        close(fd);
        signal(SIGUSR1, SIG_IGN);
        chdir("/");
        _exit(6);
    }
    show_status("child", reap(p));
    char cwd[100];
    P("store seen %d, map seen \"%s\"\n", seen, map);
    R(munmap(map, PG));
    R(lseek(fd, 0, SEEK_CUR));
    struct sigaction sa;
    sigaction(SIGUSR1, 0, &sa);
    P("handler untouched %d\n", sa.sa_handler == SIG_DFL);
    P("cwd %s\n", getcwd(cwd, sizeof cwd));
}

CASE(vfork_waits) {
    static int64_t done;
    pid_t p = vfork();
    if (!p) {
        msleep(80);
        done = now_ms();
        execl("/bin/busybox", "busybox", "sleep", "0.2", (char *)0);
        _exit(1);
    }
    int64_t t = now_ms();
    P("parent resumed after exec %d, before exit %d\n", done != 0 && t >= done, waitpid(p, 0, WNOHANG) == 0);
    show_status("child", reap(p));
    p = vfork();
    if (!p) {
        execl("/none", "none", (char *)0);
        on_exit_value = errno;
        _exit(1);
    }
    P("failed exec %s\n", E(on_exit_value));
    show_status("child", reap(p));
}

static int clone_flag;
static int clone_fn(void *arg) {
    clone_flag = *(int *)arg;
    return 21;
}

CASE(clone_forms) {
    static char stack[4][16384] __attribute__((aligned(16)));
    int arg = 5;
    pid_t p = clone(clone_fn, stack[0] + 16384, CLONE_VM | CLONE_VFORK | SIGCHLD, &arg);
    P("shared store %d\n", clone_flag);
    show_status("child", reap(p));
    arg = 6;
    p = clone(clone_fn, stack[1] + 16384, SIGCHLD, &arg);
    show_status("child", reap(p));
    P("copied store %d\n", clone_flag);
    pid_t ptid = 0, ctid = 0;
    arg = 7;
    p = clone(clone_fn, stack[2] + 16384, CLONE_VM | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | SIGCHLD, &arg, &ptid, 0, &ctid);
    T(ptid == p);
    show_status("child", reap(p));
    P("clear tid %d, store %d\n", ctid, clone_flag);
    // Without SIGCHLD only __WALL or __WCLONE can see the child.
    arg = 8;
    p = clone(clone_fn, stack[3] + 16384, CLONE_VM | CLONE_VFORK, &arg);
    int st;
    R(waitpid(p, &st, WNOHANG));
    T(waitpid(p, &st, 0x40000000) == p);
    show_status("wall", st);
    R(syscall(SYS_clone, CLONE_THREAD | SIGCHLD, 0, 0, 0, 0));
    R(syscall(SYS_clone, CLONE_SIGHAND | SIGCHLD, 0, 0, 0, 0));
}

CASE(files_shared) {
    // CLONE_FILES and CLONE_FS share the tables themselves.
    static char stack[16384] __attribute__((aligned(16)));
    extern int files_child(void *);
    pid_t p = clone(files_child, stack + 16384, CLONE_VM | CLONE_VFORK | CLONE_FILES | CLONE_FS | SIGCHLD, 0);
    show_status("child", reap(p));
    char b[100];
    P("cwd moved to %s\n", getcwd(b, sizeof b));
    P("umask %03o\n", umask(022));
    R(read(3, b, 1));
}
int files_child(void *a) {
    (void)a;
    chdir("/");
    umask(077);
    open("/dev/null", O_RDONLY);
    return 0;
}

HELPER(args) {
    P("argc %d\n", argc);
    for (int i = 0; i < argc; i++) show_bytes(" arg", argv[i], strlen(argv[i]));
    P("argv ends with null %d\n", argv[argc] == 0);
    int n = 0;
    for (char **e = environ; *e; e++) n++, show_bytes(" env", *e, strlen(*e));
    P("env %d\n", n);
    return 0;
}

CASE(exec_args) {
    char *env[] = {"A=1", "B=", "=odd", "noequals", 0};
    char *empty[] = {0};
    char *a1[] = {SELF, "@args", "x", "", "two words", "\xed\x95\x9c", 0};
    char *a2[] = {"name-is-free", "@args", 0};
    pid_t p = fork();
    if (!p) execve(SELF, a1, env), _exit(1);
    show_status("child", reap(p));
    p = fork();
    if (!p) execve(SELF, a2, empty), _exit(1);
    show_status("child", reap(p));
    p = fork();
    if (!p) execve(SELF, a2, 0), _exit(1);
    show_status("null envp", reap(p));
}

static int exec_errno(const char *path) {
    int e[2];
    pipe2(e, O_CLOEXEC);
    pid_t p = vfork();
    if (!p) {
        execl(path, path, "@sleep", "0", (char *)0);
        int x = errno;
        write(e[1], &x, sizeof x);
        _exit(0);
    }
    close(e[1]);
    int x = 0;
    read(e[0], &x, sizeof x);
    close(e[0]);
    reap(p);
    return x;
}

CASE(exec_errors) {
    static char b[1 << 21];
    P("none: %s\n", E(exec_errno("none")));
    put_str("plain", "just text\n");
    P("not executable: %s\n", E(exec_errno("plain")));
    chmod("plain", 0755);
    P("text: %s\n", E(exec_errno("plain")));
    put_str("empty", "");
    chmod("empty", 0755);
    P("empty: %s\n", E(exec_errno("empty")));
    mkdir("dir", 0755);
    P("directory: %s\n", E(exec_errno("dir")));
    P("through a file: %s\n", E(exec_errno("plain/x")));
    P("empty path: %s\n", E(exec_errno("")));
    symlink("loop", "loop");
    P("loop: %s\n", E(exec_errno("loop")));
    long n = get_file(SELF, b, sizeof b);
    put_file("copy", b, n);
    chmod("copy", 0755);
    P("copy: %s\n", E(exec_errno("copy")));
    put_file("cut", b, 40);
    chmod("cut", 0755);
    P("cut header: %s\n", E(exec_errno("cut")));
    Elf64_Ehdr *h = (void *)b;
    int was = h->e_machine;
    h->e_machine = EM_AARCH64;
    put_file("arm", b, n);
    chmod("arm", 0755);
    P("other machine: %s\n", E(exec_errno("arm")));
    h->e_machine = was, h->e_type = ET_REL;
    put_file("rel", b, n);
    chmod("rel", 0755);
    P("object file: %s\n", E(exec_errno("rel")));
    put_str("sh1", "#!/none/interp\n");
    chmod("sh1", 0755);
    P("missing interpreter: %s\n", E(exec_errno("sh1")));
    put_str("sh2", "#!\n");
    chmod("sh2", 0755);
    P("no interpreter: %s\n", E(exec_errno("sh2")));
    put_str("sh3", "#!   \t \n");
    chmod("sh3", 0755);
    P("blank interpreter: %s\n", E(exec_errno("sh3")));
    put_str("self", "#!/tmp/abi/exec_errors/self\n");
    chmod("self", 0755);
    P("interprets itself: %s\n", E(exec_errno("self")));
    R(execve(SELF, (char **)8, 0));
    R(execve((char *)8, 0, 0));
}

CASE(exec_script) {
    put_str("s1", "#!" SELF " @args\nignored\n");
    put_str("s2", "#! \t" SELF "   @args one two  \nignored\n");
    put_str("s3", "#!./s1\n");
    put_str("s4", "#!/bin/busybox sh\necho \"$0 $# $1\"; exit 4\n");
    put_str("s5", "#!" SELF " @args");
    char *names[] = {"./s1", "./s2", "./s3", "./s4", "./s5"};
    for (int i = 0; i < 5; i++) {
        chmod(names[i], 0755);
        char *av[] = {"zero", "extra", "last", 0}, *ev[] = {"E=1", 0};
        pid_t p = fork();
        if (!p) { execve(names[i], av, ev); P("%s\n", E(errno)); _exit(1); }
        show_status(names[i], reap(p));
    }
}

CASE(exec_big_args) {
    // A single string may be 128 KiB with its NUL; the total a quarter of the stack.
    static char one[131073];
    memset(one, 'a', sizeof one - 1);
    char *av[64] = {SELF, "@count", 0};
    pid_t p = fork();
    av[2] = one, av[3] = 0;
    if (!p) { execv(SELF, av); P("%s\n", E(errno)); _exit(1); }
    show_status("131072 characters", reap(p));
    one[131071] = 0;
    p = fork();
    if (!p) { execv(SELF, av); P("%s\n", E(errno)); _exit(1); }
    show_status("131071 characters", reap(p));
    one[100000] = 0;
    int want[] = {10, 19, 22, 40};
    for (int k = 0; k < 4; k++) {
        for (int i = 0; i < want[k]; i++) av[2 + i] = one;
        av[2 + want[k]] = 0;
        p = fork();
        if (!p) { execv(SELF, av); P("%s\n", E(errno)); _exit(1); }
        show_status("many", reap(p));
    }
}
HELPER(count) {
    long n = 0;
    for (int i = 0; i < argc; i++) n += strlen(argv[i]);
    P("%d arguments, %ld characters\n", argc, n);
    return 0;
}

HELPER(auxv) {
    (void)argc;
    // The address below argv holds argc; that is the stack pointer at entry.
    char **real = argv - 2;
    P("entry stack aligned %d\n", ((uintptr_t)real - 8) % 16 == 0);
    T(getauxval(AT_PAGESZ) == 4096);
    T(getauxval(AT_PHENT) == 56);
    Elf64_Phdr *ph = (void *)getauxval(AT_PHDR);
    long n = getauxval(AT_PHNUM), load = 0, interp = 0;
    for (long i = 0; i < n; i++) load += ph[i].p_type == PT_LOAD, interp += ph[i].p_type == PT_INTERP;
    P("loads %d interp %ld\n", load > 0, interp);
    T(getauxval(AT_ENTRY) != 0);
    T(getauxval(AT_BASE) == 0);
    T(getauxval(AT_UID) == getuid() && getauxval(AT_EUID) == geteuid());
    T(getauxval(AT_GID) == getgid() && getauxval(AT_EGID) == getegid());
    T(getauxval(AT_SECURE) == 0);
    T(getauxval(AT_CLKTCK) == 100);
    P("execfn %s\n", (char *)getauxval(AT_EXECFN));
    P("platform %s\n", (char *)getauxval(AT_PLATFORM));
    unsigned char *r = (void *)getauxval(AT_RANDOM);
    int zero = 1;
    for (int i = 0; i < 16; i++) if (r[i]) zero = 0;
    P("random bytes there %d\n", !zero);
    P("strings above the vector %d\n", argv[0] > (char *)environ);
    return 0;
}

CASE(exec_auxv) {
    for (int i = 0; i < 4; i++) {
        char *av[] = {SELF, "@auxv", i > 0 ? "pad" : 0, i > 1 ? "more padding" : 0, 0};
        char *ev[] = {i % 2 ? "ODD=1" : 0, 0};
        pid_t p = fork();
        if (!p) execve(SELF, av, ev), _exit(1);
        show_status("child", reap(p));
    }
    // Two runs get different random bytes and different stack addresses.
    int d[2];
    pipe(d);
    long v[2][3];
    for (int i = 0; i < 2; i++) {
        pid_t p = fork();
        if (!p) { dup2(d[1], 1); execl(SELF, SELF, "@layout", (char *)0); _exit(1); }
        reap(p);
        read(d[0], v[i], sizeof v[i]);
    }
    P("random differs %d, stack moves %d\n", v[0][0] != v[1][0], v[0][1] != v[1][1]);
}
HELPER(layout) {
    (void)argc;
    long v[3] = {*(long *)getauxval(AT_RANDOM), (long)argv, (long)sbrk(0)};
    write(1, v, sizeof v);
    return 0;
}

HELPER(inherit) {
    (void)argc, (void)argv;
    P("ppid kept %d\n", getppid() == atoi(getenv("PARENT")));
    P("pid kept %d\n", getpid() == atoi(getenv("ME")));
    char b[100];
    P("cwd %s umask %03o\n", getcwd(b, sizeof b), umask(0));
    P("fd 10 %s, fd 11 %s\n", fcntl(10, F_GETFD) < 0 ? E(errno) : "open", fcntl(11, F_GETFD) < 0 ? E(errno) : "open");
    struct sigaction sa;
    sigaction(SIGUSR1, 0, &sa);
    P("caught became default %d\n", sa.sa_handler == SIG_DFL);
    sigaction(SIGUSR2, 0, &sa);
    P("ignored stays ignored %d\n", sa.sa_handler == SIG_IGN);
    sigset_t m, pend;
    sigprocmask(0, 0, &m);
    P("mask kept %d %d\n", sigismember(&m, SIGTERM), sigismember(&m, SIGINT));
    sigpending(&pend);
    P("pending kept %d %d\n", sigismember(&pend, SIGTERM), sigismember(&pend, SIGINT));
    stack_t ss;
    sigaltstack(0, &ss);
    P("alternate stack off %d\n", !!(ss.ss_flags & SS_DISABLE));
    struct itimerval it;
    getitimer(ITIMER_REAL, &it);
    P("timer kept %d\n", it.it_value.tv_sec > 50);
    char name[17] = {0};
    prctl(PR_GET_NAME, name);
    P("name %s\n", name);
    struct rlimit rl;
    getrlimit(RLIMIT_CORE, &rl);
    P("limit kept %ld\n", (long)rl.rlim_cur);
    P("pgrp %d\n", getpgrp() == getpid());
    return 0;
}

static void ignore_me(int s) { (void)s; }

CASE(exec_keeps) {
    pid_t me = getpid(), p = fork();
    if (!p) {
        char a[32], b[32];
        snprintf(a, 32, "PARENT=%d", me), snprintf(b, 32, "ME=%d", getpid());
        char *ev[] = {a, b, 0}, *av[] = {SELF, "@inherit", 0};
        umask(027);
        setpgid(0, 0);
        dup3(open("/dev/null", O_RDONLY), 10, 0);
        dup3(10, 11, O_CLOEXEC);
        signal(SIGUSR1, ignore_me);
        signal(SIGUSR2, SIG_IGN);
        sigset_t s;
        sigemptyset(&s), sigaddset(&s, SIGTERM);
        sigprocmask(SIG_BLOCK, &s, 0);
        raise(SIGTERM);
        static char alt[16384];
        stack_t ss = {.ss_sp = alt, .ss_size = sizeof alt};
        sigaltstack(&ss, 0);
        struct itimerval it = {.it_value = {100, 0}};
        setitimer(ITIMER_REAL, &it, 0);
        prctl(PR_SET_NAME, "renamed");
        struct rlimit rl = {0, 1000};
        setrlimit(RLIMIT_CORE, &rl);
        execve(SELF, av, ev);
        _exit(1);
    }
    show_status("child", reap(p));
}

CASE(exec_busy) {
    static char b[1 << 21];
    long n = get_file(SELF, b, sizeof b);
    put_file("copy", b, n);
    chmod("copy", 0755);
    pid_t p = fork();
    if (!p) execl("./copy", "copy", "@sleep", "300", (char *)0), _exit(1);
    msleep(100);
    R(open("copy", O_WRONLY));
    R(open("copy", O_RDWR | O_TRUNC));
    R(truncate("copy", 0));
    R(open("copy", O_RDONLY) >= 0);
    R(rename("copy", "moved"));
    R(open("moved", O_RDWR));
    show_status("runs on under another name", reap(p));
    int fd = open("moved", O_WRONLY);
    T(fd >= 0);
    // The other way round: a file somebody is writing does not start.
    p = fork();
    if (!p) { close(fd); R(execl("./moved", "moved", "@sleep", "1", (char *)0)); _exit(1); }
    show_status("while written", reap(p));
    close(fd);
    p = fork();
    if (!p) execl("./moved", "moved", "@sleep", "300", (char *)0), _exit(1);
    msleep(100);
    R(unlink("moved"));
    show_status("runs on after unlink", reap(p));
}

CASE(sessions) {
    int go[2], back[2];
    pipe(go), pipe(back);
    pid_t me = getpid(), p = fork();
    char c;
    if (!p) {
        P("setsid gives own pid %d\n", setsid() == getpid());
        T(getsid(0) == getpid() && getpgrp() == getpid());
        R(setsid());
        R(setpgid(0, 0));
        write(back[1], "x", 1);
        read(go[0], &c, 1);
        _exit(0);
    }
    read(back[0], &c, 1);
    R(setpgid(p, 0));
    R(setpgid(p, getpgrp()));
    R(setpgid(1, 0));
    R(setpgid(1 << 21, 0));
    R(setpgid(-1, 0));
    R(setpgid(0, -1));
    R(getpgid(1 << 21));
    R(getsid(1 << 21));
    T(getsid(p) == p);
    write(go[1], "x", 1);
    reap(p);
    // After the child has run a program its parent may no longer move it.
    p = fork();
    if (!p) execl(SELF, SELF, "@sleep", "300", (char *)0), _exit(1);
    msleep(100);
    R(setpgid(p, p));
    kill(p, SIGKILL);
    reap(p);
    p = fork();
    if (!p) { msleep(200); _exit(0); }
    R(setpgid(p, p));
    T(getpgid(p) == p);
    pid_t q = fork();
    if (!q) { R(setpgid(0, p)); T(getpgrp() == p); _exit(0); }
    reap(q);
    R(setpgid(p, getpgid(me)));
    R(setpgid(p, 1 << 20));
    reap(p);
    P("%d\n", me == getpid());
}

CASE(ids) {
    uid_t r, e, s;
    P("%d %d %d %d\n", getuid(), geteuid(), getgid(), getegid());
    pid_t p = fork();
    if (!p) {
        gid_t g[3] = {5, 6, 7}, got[8];
        R(setgroups(3, g));
        R(getgroups(0, 0));
        R(getgroups(8, got));
        P("%d %d %d\n", got[0], got[1], got[2]);
        R(getgroups(1, got));
        R(setresgid(10, 11, 12));
        getresgid(&r, &e, &s);
        P("gid %d %d %d\n", r, e, s);
        R(setresuid(-1, 1000, -1));
        getresuid(&r, &e, &s);
        P("uid %d %d %d\n", r, e, s);
        R(setuid(0));
        R(seteuid(0));
        R(setreuid(500, 600));
        getresuid(&r, &e, &s);
        P("uid %d %d %d\n", r, e, s);
        R(setuid(0));
        R(setuid(500));
        R(setgroups(0, 0));
        R(kill(1, 0));
        _exit(0);
    }
    show_status("child", reap(p));
}

CASE(limits) {
    struct rlimit rl;
    int which[] = {RLIMIT_STACK, RLIMIT_CORE, RLIMIT_DATA, RLIMIT_AS, RLIMIT_FSIZE, RLIMIT_CPU};
    const char *names[] = {"STACK", "CORE", "DATA", "AS", "FSIZE", "CPU"};
    for (int i = 0; i < 6; i++) {
        R(getrlimit(which[i], &rl));
        P(" %s %ld\n", names[i], which[i] == RLIMIT_CORE ? 0 : (long)rl.rlim_cur);
    }
    getrlimit(RLIMIT_NOFILE, &rl);
    P("NOFILE %ld\n", (long)rl.rlim_cur);
    R(getrlimit(99, &rl));
    rl = (struct rlimit){20, 10};
    R(setrlimit(RLIMIT_NOFILE, &rl));
    rl = (struct rlimit){10, 20};
    R(setrlimit(RLIMIT_NOFILE, &rl));
    getrlimit(RLIMIT_NOFILE, &rl);
    P("%ld %ld\n", (long)rl.rlim_cur, (long)rl.rlim_max);
    pid_t p = fork();
    if (!p) {
        getrlimit(RLIMIT_NOFILE, &rl);
        P("inherited %ld %ld\n", (long)rl.rlim_cur, (long)rl.rlim_max);
        setuid(1000);
        rl = (struct rlimit){10, 4000};
        R(setrlimit(RLIMIT_NOFILE, &rl));
        _exit(0);
    }
    reap(p);
    R(prlimit(0, RLIMIT_NOFILE, 0, &rl));
}

CASE(names) {
    struct utsname u;
    R(uname(&u));
    P("%s %s\n", u.sysname, u.machine);
    P("release starts with a digit %d\n", u.release[0] >= '0' && u.release[0] <= '9');
    R(uname((struct utsname *)8));
    char n[20] = {0};
    R(prctl(PR_SET_NAME, "a-very-long-process-name"));
    R(prctl(PR_GET_NAME, n));
    P("%s\n", n);
    char b[64] = {0};
    get_file("/proc/self/comm", b, 63);
    P("comm %s", b);
    R(prctl(99999, 0, 0, 0, 0));
    R(syscall(9999));
    R(syscall(-1));
    int cpus = -1;
    cpu_set_t set;
    CPU_ZERO(&set);
    if (syscall(SYS_sched_getaffinity, 0, sizeof set, &set) > 0) cpus = CPU_COUNT(&set);
    P("at least one cpu %d\n", cpus >= 1);
    R(sched_yield());
    R(getpriority(PRIO_PROCESS, 0));
    R(setpriority(PRIO_PROCESS, 0, 5));
    R(getpriority(PRIO_PROCESS, 0));
    R(syscall(SYS_getpriority, PRIO_PROCESS, 0));
}

CASE(sysinfo_counts) {
    struct sysinfo a, b;
    R(sysinfo(&a));
    T(a.totalram * a.mem_unit > 200UL << 20);
    T(a.freeram < a.totalram && a.procs > 1);
    enum { N = 24 << 20 };
    char *p = mmap(0, N, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(p, 1, N);
    sysinfo(&b);
    P("memory in use shows %d\n", (long)(a.freeram - b.freeram) * (long)a.mem_unit > 12 << 20);
}

// Every general register except rax, rcx and r11 must survive a system call.
unsigned long reg_in[13], reg_out[13];
extern void reg_probe(void);
__asm__(
    ".text\n reg_probe:\n push %rbx\n push %rbp\n push %r12\n push %r13\n push %r14\n push %r15\n"
    "mov reg_in+0(%rip), %rbx\n mov reg_in+8(%rip), %rdx\n mov reg_in+16(%rip), %rsi\n mov reg_in+24(%rip), %rdi\n"
    "mov reg_in+32(%rip), %rbp\n mov reg_in+40(%rip), %r8\n mov reg_in+48(%rip), %r9\n mov reg_in+56(%rip), %r10\n"
    "mov reg_in+64(%rip), %r12\n mov reg_in+72(%rip), %r13\n mov reg_in+80(%rip), %r14\n mov reg_in+88(%rip), %r15\n"
    "mov $110, %eax\n syscall\n"
    "mov %rbx, reg_out+0(%rip)\n mov %rdx, reg_out+8(%rip)\n mov %rsi, reg_out+16(%rip)\n mov %rdi, reg_out+24(%rip)\n"
    "mov %rbp, reg_out+32(%rip)\n mov %r8, reg_out+40(%rip)\n mov %r9, reg_out+48(%rip)\n mov %r10, reg_out+56(%rip)\n"
    "mov %r12, reg_out+64(%rip)\n mov %r13, reg_out+72(%rip)\n mov %r14, reg_out+80(%rip)\n mov %r15, reg_out+88(%rip)\n"
    "mov %rax, reg_out+96(%rip)\n"
    "pop %r15\n pop %r14\n pop %r13\n pop %r12\n pop %rbp\n pop %rbx\n ret\n");

CASE(syscall_registers) {
    for (int i = 0; i < 12; i++) reg_in[i] = 0x1111111111111111UL * (i + 1);
    reg_probe();
    P("result %d, registers kept %d\n", (int)reg_out[12] == getppid(), !memcmp(reg_in, reg_out, 96));
    // Flags survive as well.
    unsigned long f;
    __asm__ volatile("std\n mov $39, %%eax\n syscall\n pushf\n pop %0\n cld" : "=r"(f) : : "rax", "rcx", "r11", "cc");
    P("direction flag kept %d, interrupts on %d, iopl %lu\n", !!(f & 0x400), !!(f & 0x200), f >> 12 & 3);
}

// Two processes and a timer share the CPU; neither may see the other's registers.
static void spin_registers(int seed, int ms) {
    int64_t end = now_ms() + ms;
    double x = 1.0 / (seed + 3);
    unsigned long bad = 0, rounds = 0;
    unsigned mxcsr = 0x1f80 | (seed & 3) << 13, got;
    __asm__ volatile("ldmxcsr %0" : : "m"(mxcsr));
    while (now_ms() < end) {
        unsigned long v = 0x0101010101010101UL * (seed + 1), g = 0, h = 0;
        long double st = 0;
        __asm__ volatile(
            "movq %[v], %%xmm3\n movq %[v], %%xmm15\n mov %[v], %%r12\n mov %[v], %%r8\n fldl %[x]\n"
            "mov $200000, %%rcx\n 1: dec %%rcx\n jnz 1b\n"
            "movq %%xmm3, %[g]\n movq %%xmm15, %[h]\n and %%r12, %[g]\n and %%r8, %[h]\n fstpt %[st]\n"
            : [g] "=&r"(g), [h] "=&r"(h), [st] "=m"(st)
            : [v] "r"(v), [x] "m"(x)
            : "rcx", "r12", "r8", "xmm3", "xmm15", "cc");
        __asm__ volatile("stmxcsr %0" : "=m"(got));
        if (g != v || h != v || st != (long double)x || (got & 0x6000) != (mxcsr & 0x6000)) bad++;
        rounds++;
    }
    P("%d: bad rounds %lu, ran %d\n", seed, bad, rounds > 2);
}

CASE(context_switch) {
    int p[2];
    pid_t k[3];
    pipe(p);
    for (int i = 0; i < 3; i++) {
        k[i] = fork();
        if (!k[i]) {
            char c;
            close(p[1]);
            int o = dup(1);
            int f = open((char[]){'o', '0' + i, 0}, O_WRONLY | O_CREAT, 0644);
            dup2(f, 1);
            (void)o;
            read(p[0], &c, 1);
            spin_registers(i, 700);
            _exit(0);
        }
    }
    close(p[0]), close(p[1]);
    for (int i = 0; i < 3; i++) reap(k[i]);
    show_file("o0"), show_file("o1"), show_file("o2");
}

CASE(preemption) {
    // A child that never enters the kernel must not stop its parent.
    pid_t p = fork();
    if (!p) for (;;) __asm__ volatile("");
    int64_t t = now_ms();
    for (int i = 0; i < 10; i++) msleep(10);
    t = now_ms() - t;
    P("parent runs %d\n", t < 3000);
    kill(p, SIGKILL);
    show_status("child", reap(p));
}

// Threads

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static long counter;
static __thread int tls = 7;

static void *adder(void *a) {
    tls += (long)a;
    for (int i = 0; i < 20000; i++) {
        pthread_mutex_lock(&mu);
        counter++;
        pthread_mutex_unlock(&mu);
    }
    return (void *)(long)tls;
}

CASE(threads_mutex) {
    pthread_t t[8];
    for (long i = 0; i < 8; i++) MUST(!pthread_create(&t[i], 0, adder, (void *)i));
    long sum = 0;
    for (int i = 0; i < 8; i++) {
        void *r;
        pthread_join(t[i], &r);
        sum += (long)r;
    }
    P("counter %ld, tls sum %ld, own tls %d\n", counter, sum, tls);
}

static int turn;
static void *ping(void *a) {
    int me = (int)(long)a;
    for (int i = 0; i < 500; i++) {
        pthread_mutex_lock(&mu);
        while (turn != me) pthread_cond_wait(&cv, &mu);
        turn = !me;
        pthread_cond_broadcast(&cv);
        pthread_mutex_unlock(&mu);
    }
    return 0;
}

static void *thread_ids(void *a) {
    int *v = a;
    v[0] = getpid(), v[1] = syscall(SYS_gettid);
    return 0;
}

static void *thread_blocks(void *a) {
    char c;
    read(*(int *)a, &c, 1);
    return 0;
}

CASE(threads_cond) {
    pthread_t a, b;
    pthread_create(&a, 0, ping, (void *)0);
    pthread_create(&b, 0, ping, (void *)1);
    pthread_join(a, 0), pthread_join(b, 0);
    P("ping-pong done, turn %d\n", turn);
    int v[2];
    pthread_create(&a, 0, thread_ids, v);
    pthread_join(a, 0);
    P("same pid %d, other tid %d\n", v[0] == getpid(), v[1] != getpid());
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_nsec += 50000000;
    if (ts.tv_nsec >= 1000000000) ts.tv_sec++, ts.tv_nsec -= 1000000000;
    pthread_mutex_lock(&mu);
    P("timed wait %s\n", E(pthread_cond_timedwait(&cv, &mu, &ts)));
    pthread_mutex_unlock(&mu);
}

static void *exits_all(void *a) {
    (void)a;
    exit(17);
}
static void *execs(void *a) {
    (void)a;
    execl(SELF, SELF, "@count", "after", "thread", "exec", (char *)0);
    return 0;
}

static void *lingers(void *a) {
    msleep(100);
    P("last thread\n");
    return a;
}

static int word_a, word_b;

static void *waits(void *a) {
    syscall(SYS_futex, &word_a, 128 /* WAIT, private */, 0, 0, 0, 0);
    return a;
}

// How many a futex call wakes, moves and reports for odd counts.
CASE(futex_counts) {
    enum { WAKE = 129, REQUEUE = 131, CMP_REQUEUE = 132 };
    pthread_t t[8];
    for (int i = 0; i < 8; i++) MUST(!pthread_create(&t[i], 0, waits, 0));
    msleep(200);
    R(syscall(SYS_futex, &word_a, REQUEUE, -1, 1L, &word_b, 0));
    R(syscall(SYS_futex, &word_a, REQUEUE, 1, -1L, &word_b, 0));
    R(syscall(SYS_futex, &word_a, CMP_REQUEUE, 1, 1L, &word_b, 5));
    R(syscall(SYS_futex, &word_a, REQUEUE, 1, 2L, &word_b, 0));
    R(syscall(SYS_futex, &word_a, CMP_REQUEUE, 0, 1L, &word_b, 0));
    R(syscall(SYS_futex, &word_a, WAKE, 0, 0, 0, 0));
    R(syscall(SYS_futex, &word_a, WAKE, -1, 0, 0, 0));
    R(syscall(SYS_futex, &word_a, WAKE, 9, 0, 0, 0));
    R(syscall(SYS_futex, &word_b, WAKE, 9, 0, 0, 0));
    R(syscall(SYS_futex, &word_b, WAKE, 9, 0, 0, 0));
    for (int i = 0; i < 8; i++) pthread_join(t[i], 0);
}

// Whichever thread calls execve, the new program's only thread has the number of the process.
HELPER(ids) {
    (void)argc, (void)argv;
    P("the first thread %d\n", getpid() == syscall(SYS_gettid));
    fflush(stdout);
    return syscall(SYS_exit, 7);
}

static void *execs_ids(void *a) {
    execl(SELF, SELF, "@ids", (char *)0);
    _exit(a != 0);
}

CASE(threads_exec_id) {
    pid_t k = fork();
    if (!k) {
        pthread_t t;
        pthread_create(&t, 0, execs_ids, 0);
        pause();
        _exit(1);
    }
    show_status("its exit", reap(k));
}

static void *leaves_with(void *a) {
    msleep((long)a >> 8);
    syscall(SYS_exit, (int)(long)a & 0xff);
    return 0;
}

// The status of a process whose threads leave one by one is that of the last one.
CASE(threads_status) {
    static const struct { int first, other; } wait[] = {{0, 60}, {60, 0}};
    for (int i = 0; i < 2; i++) {
        pid_t k = fork();
        if (!k) {
            pthread_t t;
            pthread_create(&t, 0, leaves_with, (void *)(wait[i].other << 8 | 9L));
            leaves_with((void *)(wait[i].first << 8 | 5L));
        }
        show_status(i ? "the first one last" : "the other one last", reap(k));
    }
}

// The main thread leaves first; the process lives on until the last one. This needs a
// fresh program, since musl does not support it in a forked child.
HELPER(mainfirst) {
    (void)argc, (void)argv;
    pthread_t t;
    pthread_create(&t, 0, lingers, 0);
    pthread_exit(0);
}

CASE(threads_end) {
    int p[2];
    pthread_t t;
    pipe(p);
    pid_t k = fork();
    if (!k) {
        // exit_group from one thread ends the one that sleeps in read.
        pthread_create(&t, 0, thread_blocks, &p[0]);
        pthread_create(&t, 0, exits_all, 0);
        read(p[0], &t, 1);
        _exit(1);
    }
    show_status("exit from a thread", reap(k));
    k = fork();
    if (!k) {
        pthread_create(&t, 0, thread_blocks, &p[0]);
        pthread_create(&t, 0, execs, 0);
        read(p[0], &t, 1);
        _exit(1);
    }
    show_status("exec from a thread", reap(k));
    k = fork();
    if (!k) {
        pthread_create(&t, 0, thread_blocks, &p[0]);
        msleep(20);
        kill(getpid(), SIGTERM);
        pthread_join(t, 0);
        _exit(1);
    }
    show_status("signal to the process", reap(k));
    k = fork();
    if (!k) {
        execl(SELF, SELF, "@mainfirst", (char *)0);
        _exit(1);
    }
    show_status("main thread first", reap(k));
    k = fork();
    if (!k) {
        pthread_create(&t, 0, thread_blocks, &p[0]);
        msleep(20);
        pthread_cancel(t);
        void *r;
        pthread_join(t, &r);
        _exit(r == PTHREAD_CANCELED ? 33 : 1);
    }
    show_status("cancelled out of read", reap(k));
}

CASE(futex_calls) {
    int v = 5;
    struct timespec ts = {0, 30000000};
    R(syscall(SYS_futex, &v, 0, 4, 0));
    R(syscall(SYS_futex, &v, 0, 5, &ts));
    R(syscall(SYS_futex, &v, 128, 5, &ts));
    R(syscall(SYS_futex, &v, 1, 1));
    R(syscall(SYS_futex, 8, 0, 5, &ts));
    R(syscall(SYS_futex, (char *)&v + 1, 0, 5, &ts));
    ts.tv_nsec = 1000000000;
    R(syscall(SYS_futex, &v, 0, 5, &ts));
    // A shared mapping lets two processes meet on the same word.
    int *s = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pid_t p = fork();
    if (!p) {
        long r = syscall(SYS_futex, s, 0, 0, 0);
        P("woken %ld, value %d\n", r, s[0]);
        _exit(0);
    }
    msleep(80);
    s[0] = 9;
    int woken = syscall(SYS_futex, s, 1, 10);
    show_status("child", reap(p));
    P("woke %d\n", woken);
}

CASE(tid_calls) {
    int x;
    T(syscall(SYS_gettid) == getpid());
    T(syscall(SYS_set_tid_address, &x) == getpid());
    unsigned long fs = 0;
    R(syscall(SYS_arch_prctl, 0x1003, &fs));
    P("fs base set %d\n", fs != 0);
    R(syscall(SYS_arch_prctl, 0x1002, 0x8000000000000000));
    R(syscall(SYS_arch_prctl, 0x9999, 0));
    R(syscall(SYS_arch_prctl, 0x1001, 0x12345000));
    unsigned long gs = 0;
    R(syscall(SYS_arch_prctl, 0x1004, &gs));
    P("gs %lx\n", gs);
    pid_t p = fork();
    if (!p) {
        gs = 0;
        syscall(SYS_arch_prctl, 0x1004, &gs);
        P("child gs %lx, tls %d\n", gs, tls);
        _exit(0);
    }
    reap(p);
    msleep(20);
    syscall(SYS_arch_prctl, 0x1004, &gs);
    P("gs after a switch %lx\n", gs);
}

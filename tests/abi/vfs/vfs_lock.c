// fcntl record locks (what sqlite needs), OFD locks and flock.
#include "vfs_t.h"
static int lk(int fd, int cmd, int type, off_t start, off_t len) { struct flock l = {.l_type = type, .l_whence = SEEK_SET, .l_start = start, .l_len = len}; return fcntl(fd, cmd, &l); }
// Ask from another process what it would see for a write lock on [start, start+len).
static void probe(const char *n, off_t start, off_t len) {
    fflush(stdout); pid_t me = getpid(), k = fork();
    if (!k) {
        int fd = open("f", O_RDWR); struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = start, .l_len = len};
        if (fcntl(fd, F_GETLK, &l)) printf("%s: %s\n", n, ename(errno));
        else if (l.l_type == F_UNLCK) printf("%s: free\n", n);
        else printf("%s: %s %ld+%ld mine=%d\n", n, l.l_type == F_RDLCK ? "R" : "W", (long)l.l_start, (long)l.l_len, l.l_pid == me);
        fflush(stdout); _exit(0);
    }
    waitpid(k, 0, 0);
}
#define CHILD(...) do { fflush(stdout); pid_t k_ = fork(); if (!k_) { __VA_ARGS__; fflush(stdout); _exit(0); } waitpid(k_, 0, 0); } while (0)
int main(void) {
    begin("vfs_lock"); signal(SIGALRM, SIG_DFL); alarm(60);
    put("f", "0123456789"); int fd = C(open("f", O_RDWR)), ro = C(open("f", O_RDONLY)), wo = C(open("f", O_WRONLY));
    R("rd on wronly", lk(wo, F_SETLK, F_RDLCK, 0, 1)); R("wr on rdonly", lk(ro, F_SETLK, F_WRLCK, 0, 1)); R("bad type", lk(fd, F_SETLK, 7, 0, 1)); R("neg start", lk(fd, F_SETLK, F_WRLCK, -1, 1)); R("bad fd", lk(99, F_SETLK, F_WRLCK, 0, 1)); R("bad ptr", syscall(SYS_fcntl, fd, F_SETLK, 8));
    struct flock wh = {.l_type = F_WRLCK, .l_whence = 5}; R("bad whence", fcntl(fd, F_SETLK, &wh));
    R("wr 10+10", lk(fd, F_SETLK, F_WRLCK, 10, 10)); probe("p 0+5", 0, 5); probe("p 0+11", 0, 11); probe("p 19+1", 19, 1); probe("p 20+1", 20, 1); probe("p all", 0, 0);
    R("own getlk", (wh = (struct flock){.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0}, fcntl(fd, F_GETLK, &wh))); S("own type", "%d", wh.l_type);
    R("split", lk(fd, F_SETLK, F_UNLCK, 13, 3)); probe("s 13+3", 13, 3); probe("s 10+3", 10, 3); probe("s 16+9", 16, 9); R("downgrade", lk(fd, F_SETLK, F_RDLCK, 11, 8)); probe("dg 10+1", 10, 1); probe("dg 11+1", 11, 1); probe("dg 13+1", 13, 1); probe("dg 19+1", 19, 1); R("merge", lk(fd, F_SETLK, F_RDLCK, 10, 10)); probe("m", 0, 0);
    CHILD(int c = open("f", O_RDWR); R("child rd ok", lk(c, F_SETLK, F_RDLCK, 12, 2)); R("child wr conflict", lk(c, F_SETLK, F_WRLCK, 12, 2)); R("child wr other", lk(c, F_SETLK, F_WRLCK, 100, 0))); probe("after child exit", 100, 1);
    CHILD(R("inherited fd not owner", lk(fd, F_SETLK, F_WRLCK, 12, 1)); close(fd)); probe("child close keeps", 0, 0);
    R("close other fd", close(ro)); probe("all dropped", 0, 0);
    R("to eof", lk(fd, F_SETLK, F_WRLCK, 5, 0)); probe("eof far", 1000000, 1); wh = (struct flock){.l_type = F_WRLCK, .l_whence = SEEK_END, .l_start = -8, .l_len = 2}; R("unlock all", lk(fd, F_SETLK, F_UNLCK, 0, 0)); R("seek_end", fcntl(fd, F_SETLK, &wh)); probe("end rel", 0, 0); C(lseek(fd, 4, SEEK_SET)); wh = (struct flock){.l_type = F_WRLCK, .l_whence = SEEK_CUR, .l_start = 2, .l_len = -3}; C(lk(fd, F_SETLK, F_UNLCK, 0, 0)); R("neg len", fcntl(fd, F_SETLK, &wh)); probe("neg", 0, 0); wh.l_start = 0; wh.l_len = -9; R("neg len before 0", fcntl(fd, F_SETLK, &wh)); C(lk(fd, F_SETLK, F_UNLCK, 0, 0));
    // sqlite's three-byte dance
    enum { P = 0x40000000 }; int g[2], h[2]; C(pipe(g)); C(pipe(h)); char c;
    R("sq pending", lk(fd, F_SETLK, F_RDLCK, P, 1)); R("sq shared", lk(fd, F_SETLK, F_RDLCK, P + 2, 510)); R("sq drop pending", lk(fd, F_SETLK, F_UNLCK, P, 1));
    CHILD(int q = open("f", O_RDWR); R("2 pending", lk(q, F_SETLK, F_RDLCK, P, 1)); R("2 shared", lk(q, F_SETLK, F_RDLCK, P + 2, 510)); R("2 drop", lk(q, F_SETLK, F_UNLCK, P, 1)); R("2 reserved", lk(q, F_SETLK, F_WRLCK, P + 1, 1)); R("2 pend wr", lk(q, F_SETLK, F_WRLCK, P, 1)); R("2 exclusive", lk(q, F_SETLK, F_WRLCK, P + 2, 510))); R("sq reserved", lk(fd, F_SETLK, F_WRLCK, P + 1, 1)); R("sq exclusive", lk(fd, F_SETLK, F_WRLCK, P, 512)); probe("sq", 0, 0); C(lk(fd, F_SETLK, F_UNLCK, 0, 0));
    // blocking lock is granted when the holder lets go
    C(lk(fd, F_SETLK, F_WRLCK, 0, 1)); fflush(stdout); pid_t k = fork(); if (!k) { int q = open("f", O_RDWR); write(g[1], "r", 1); int r = lk(q, F_SETLKW, F_WRLCK, 0, 1); write(h[1], r ? "n" : "y", 1); _exit(0); } C(read(g[0], &c, 1)); usleep(50000); struct pollfd pf = {h[0], POLLIN, 0}; R("still waiting", poll(&pf, 1, 0)); C(lk(fd, F_SETLK, F_UNLCK, 0, 1)); C(read(h[0], &c, 1)); S("granted", "%c", c); waitpid(k, 0, 0);
    // deadlock is detected
    C(lk(fd, F_SETLK, F_WRLCK, 0, 1)); fflush(stdout); k = fork(); if (!k) { int q = open("f", O_RDWR); C(lk(q, F_SETLK, F_WRLCK, 1, 1)); write(g[1], "r", 1); lk(q, F_SETLKW, F_WRLCK, 0, 1); _exit(0); } C(read(g[0], &c, 1)); usleep(50000); R("deadlock", lk(fd, F_SETLKW, F_WRLCK, 1, 1)); C(lk(fd, F_SETLK, F_UNLCK, 0, 0)); waitpid(k, 0, 0);
    // a signal interrupts a waiter
    C(lk(fd, F_SETLK, F_WRLCK, 0, 1)); fflush(stdout); k = fork(); if (!k) { int q = open("f", O_RDWR); struct sigaction sa = {.sa_handler = (void (*)(int))abs}; sigaction(SIGUSR1, &sa, 0); write(g[1], "r", 1); int r = lk(q, F_SETLKW, F_WRLCK, 0, 1); _exit(r && errno == EINTR ? 0 : 1); } C(read(g[0], &c, 1)); usleep(50000); kill(k, SIGUSR1); int w; waitpid(k, &w, 0); S("eintr", "%d", w); C(lk(fd, F_SETLK, F_UNLCK, 0, 0));
    // OFD locks belong to the description
    int f2 = C(open("f", O_RDWR)); R("ofd", lk(fd, 37, F_WRLCK, 0, 5)); R("ofd conflict", lk(f2, 37, F_WRLCK, 0, 5)); R("ofd vs posix", lk(f2, F_SETLK, F_WRLCK, 0, 5)); wh = (struct flock){.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_pid = 3}; R("ofd pid", fcntl(fd, 37, &wh)); wh = (struct flock){.l_type = F_WRLCK, .l_whence = SEEK_SET}; R("ofd get", fcntl(f2, 36, &wh)); S("ofd pid", "%d", wh.l_pid); close(open("f", O_RDONLY)); R("ofd survives close", lk(f2, 37, F_WRLCK, 0, 5)); close(fd); R("ofd gone", lk(f2, 37, F_WRLCK, 0, 5)); C(lk(f2, 37, F_UNLCK, 0, 0));
    // flock
    int a = C(open("f", O_RDWR)), b = C(open("f", O_RDONLY)), a2 = C(dup(a)); R("flock ex", flock(a, LOCK_EX)); R("flock other", flock(b, LOCK_EX | LOCK_NB)); R("flock dup", flock(a2, LOCK_EX | LOCK_NB)); R("flock sh", flock(a, LOCK_SH)); R("flock b sh", flock(b, LOCK_SH | LOCK_NB)); R("flock up", flock(a, LOCK_EX | LOCK_NB)); R("flock vs fcntl", lk(f2, F_SETLK, F_WRLCK, 0, 0)); R("flock bad", flock(a, 0)); close(a); R("dup holds", flock(b, LOCK_EX | LOCK_NB)); close(a2); R("released", flock(b, LOCK_EX | LOCK_NB)); R("flock un", flock(b, LOCK_UN)); R("lock pipe", flock(g[0], LOCK_SH)); O("lock dir", ".", O_RDONLY, 0);
    return finish();
}

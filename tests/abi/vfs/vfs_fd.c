// Descriptor table: dup family, fcntl flags, limits, close-on-exec, close_range.
#include "vfs_t.h"
int main(int argc, char **argv) {
    if (argc > 1) { printf("in child: %d %d\n", fcntl(atoi(argv[1]), F_GETFD), fcntl(atoi(argv[2]), F_GETFD)); return 0; }
    char self[256]; ssize_t sl = readlink("/proc/self/exe", self, 255); C(sl); self[sl] = 0;
    for (int i = 3; i < 64; i++) close(i);
    begin("vfs_fd");
    put("f", "x"); int a = open("f", O_RDWR), b = open("f", O_RDONLY | O_CLOEXEC);
    S("lowest", "%d %d", a, b); R("getfd", fcntl(a, F_GETFD)); R("getfd cloexec", fcntl(b, F_GETFD)); R("dup", dup(b)); R("dup clears cloexec", fcntl(5, F_GETFD));
    R("dup2", dup2(a, 9)); R("dup2 same", dup2(a, a)); R("dup2 same bad", dup2(50, 50)); R("dup2 bad", dup2(50, 9)); R("dup2 huge", dup2(a, 100000)); R("dup2 neg", dup2(a, -1)); R("dup3 same", syscall(SYS_dup3, a, a, 0)); R("dup3", syscall(SYS_dup3, a, 9, O_CLOEXEC)); R("dup3 fd", fcntl(9, F_GETFD)); R("dup3 flag", syscall(SYS_dup3, a, 9, 1));
    R("dupfd", fcntl(a, F_DUPFD, 20)); R("dupfd next", fcntl(a, F_DUPFD, 20)); R("dupfd cloexec", fcntl(a, F_DUPFD_CLOEXEC, 30)); R("cloexec set", fcntl(30, F_GETFD)); R("dupfd neg", fcntl(a, F_DUPFD, -1)); R("dupfd big", fcntl(a, F_DUPFD, 100000));
    R("setfd", fcntl(20, F_SETFD, 1)); R("getfd 20", fcntl(20, F_GETFD)); R("getfd 21", fcntl(21, F_GETFD)); R("setfd 0", fcntl(20, F_SETFD, 0)); R("getfd bad", fcntl(60, F_GETFD));
    R("getfl", fcntl(a, F_GETFL)); R("setfl", fcntl(a, F_SETFL, O_APPEND | O_NONBLOCK | O_CREAT | O_WRONLY)); R("getfl 2", fcntl(a, F_GETFL)); R("getfl shared", fcntl(9, F_GETFL)); R("getfl separate", fcntl(b, F_GETFL)); R("setfl 0", fcntl(a, F_SETFL, 0)); R("getfl 3", fcntl(a, F_GETFL)); R("fcntl bad cmd", fcntl(a, 999, 0));
    int fl = C(open("fl", O_CREAT | O_EXCL | O_TRUNC | O_WRONLY | O_SYNC | O_NOCTTY, 0644)); R("getfl creat", fcntl(fl, F_GETFL)); close(fl); fl = C(open(".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW)); R("getfl dir", fcntl(fl, F_GETFL)); close(fl); int p[2]; C(syscall(SYS_pipe2, p, O_NONBLOCK)); R("getfl pipe r", fcntl(p[0], F_GETFL)); R("getfl pipe w", fcntl(p[1], F_GETFL)); R("empty pipe", read(p[0], self + 250, 1)); int off = 0; R("FIONBIO", ioctl(p[0], FIONBIO, &off)); R("getfl after", fcntl(p[0], F_GETFL)); R("FIOCLEX", ioctl(p[0], FIOCLEX)); R("fd after", fcntl(p[0], F_GETFD)); close(p[0]); close(p[1]);
    // limits
    struct rlimit r = {24, 24}; C(setrlimit(RLIMIT_NOFILE, &r)); while (dup(a) >= 0); S("emfile", "%s", ename(errno)); O("open emfile", "newfile", O_CREAT | O_WRONLY, 0644); st("not created", "newfile"); R("dup2 at limit", dup2(a, 24)); R("dup2 below", dup2(a, 23)); R("dupfd at limit", fcntl(a, F_DUPFD, 24)); R("high fd lives", fcntl(30, F_GETFD)); R("pipe emfile", pipe(p));
    R("close", close(6)); R("reuse lowest", dup(a)); R("close_range", syscall(SYS_close_range, 6, 22, 0)); R("closed", fcntl(9, F_GETFD)); R("kept", fcntl(23, F_GETFD)); R("close_range bad", syscall(SYS_close_range, 9, 6, 0)); R("close_range cloexec", syscall(SYS_close_range, 23, ~0u, 4)); R("now cloexec", fcntl(23, F_GETFD));
    // close-on-exec through exec
    C(fcntl(a, F_SETFD, 0)); fflush(stdout); pid_t k = fork(); if (!k) { execl(self, self, "3", "4", (char *)0); _exit(9); } int w; waitpid(k, &w, 0); S("child", "%d", w);
    // table is copied by fork
    k = fork(); if (!k) { close(a); _exit(fcntl(a, F_GETFD) == -1 ? 0 : 1); } waitpid(k, &w, 0); S("child close", "%d", w); R("parent keeps", fcntl(a, F_GETFD));
    return finish();
}

// Shared helpers for the ABI comparison tests.
//
// Every case prints what the kernel answered, normalised so that two correct
// kernels print the same bytes: no pids, no addresses, no times.
#ifndef T_H
#define T_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define SELF "/bin/abitest"
#define PG 4096

struct tcase {
    const char *name;
    void (*fn)(void);
    struct tcase *next;
};
void t_register(struct tcase *c);

// Defines and registers a test case.
#define CASE(n)                                                               \
    static void n(void);                                                      \
    static struct tcase tc_##n = {#n, n, 0};                                  \
    __attribute__((constructor)) static void rc_##n(void) { t_register(&tc_##n); } \
    static void n(void)

struct helper {
    const char *name;
    int (*fn)(int argc, char **argv);
    struct helper *next;
};
void t_register_helper(struct helper *h);

// Defines a program that a case runs through execve as `abitest @name ...`.
#define HELPER(n)                                                             \
    static int h_##n(int argc, char **argv);                                  \
    static struct helper hs_##n = {"@" #n, h_##n, 0};                         \
    __attribute__((constructor)) static void rh_##n(void) { t_register_helper(&hs_##n); } \
    static int h_##n(int argc, char **argv)

// One formatted chunk, one write(2), so lines from two processes never mix.
void P(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
const char *E(int err);  // "ENOENT"
const char *S(int sig);  // "SIGSEGV"

// Runs a call that returns -1 and errno, prints it, and yields its value.
#define R(call)                                                               \
    ({                                                                        \
        errno = 0;                                                            \
        long r_ = (long)(call);                                               \
        int e_ = errno;                                                       \
        if (r_ == -1)                                                         \
            P("%s = -1 %s\n", #call, E(e_));                                  \
        else                                                                  \
            P("%s = %ld\n", #call, r_);                                       \
        errno = e_;                                                           \
        r_;                                                                   \
    })
// Same, but the successful value differs from run to run and is hidden.
#define RP(call)                                                              \
    ({                                                                        \
        errno = 0;                                                            \
        long r_ = (long)(call);                                               \
        int e_ = errno;                                                       \
        P("%s = %s\n", #call, r_ == -1 ? E(e_) : "ok");                       \
        r_;                                                                   \
    })
// Prints a condition that must hold on any correct kernel.
#define T(cond) P("%s: %s\n", #cond, (cond) ? "yes" : "NO")
// A step the case cannot go on without.
#define MUST(cond)                                                            \
    do {                                                                      \
        if (!(cond)) {                                                        \
            P("setup failed: %s (%s:%d) %s\n", #cond, __FILE__, __LINE__, E(errno)); \
            _exit(99);                                                        \
        }                                                                     \
    } while (0)

void show_status(const char *what, int status);  // decoded wait status
int reap(pid_t pid);                             // waitpid that retries EINTR
// Runs `fn` in a child and prints how the child ended.
void in_child(const char *what, void (*fn)(void));

void put_file(const char *path, const void *data, size_t len);
void put_str(const char *path, const char *text);
long get_file(const char *path, void *buf, size_t cap);
void show_file(const char *path);    // prints the size and the bytes, escaped
void show_bytes(const char *label, const void *buf, long len);
uint32_t sum32(const void *buf, size_t len);
void fill(void *buf, size_t len, uint32_t seed);
void msleep(int ms);
int64_t now_ms(void);

// Touches one byte and says what happened: "ok" or the signal and its code.
const char *touch(volatile void *p, char how /* r w x */);
#define TOUCH(p, how) P("touch(%s, %s) = %s\n", #p, #how, touch((void *)(p), #how[0]))

long raw(long n, long a, long b, long c, long d, long e, long f);
#endif

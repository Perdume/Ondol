// ttyfuzz SEED ROUNDS: random terminal settings while somebody types.
//
// Each round sets random flags, prints "#N" and naps while the typist (cases.py) sends its
// burst for that round. Then everything there is to read is read and shown. Input left over
// from one mode meets the next one, which is where line disciplines go wrong.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static uint64_t state;
static uint32_t rnd(uint32_t n) {
    state ^= state << 13, state ^= state >> 7, state ^= state << 17;
    return (state >> 20) % n;
}
static volatile int counts[64];
static void got(int s) { counts[s]++; }

static tcflag_t flags(const tcflag_t *all, int n, int often) {
    tcflag_t f = 0;
    for (int i = 0; i < n; i++) if ((int)rnd(10) < often) f |= all[i];
    return f;
}
#define FLAGS(often, ...) flags((const tcflag_t[]){__VA_ARGS__}, sizeof((const tcflag_t[]){__VA_ARGS__}) / sizeof(tcflag_t), often)

int main(int argc, char **argv) {
    struct termios was, t;
    if (tcgetattr(0, &was)) return perror("tcgetattr"), 2;
    state = argc > 1 ? strtoul(argv[1], 0, 10) * 0x9e3779b97f4a7c15UL + 1 : 1;
    int rounds = argc > 2 ? atoi(argv[2]) : 20;
    setvbuf(stdout, 0, _IOFBF, 1 << 16);
    for (int s = SIGINT; s <= SIGQUIT; s++) signal(s, got);
    signal(SIGTSTP, got);
    fcntl(0, F_SETFL, fcntl(0, F_GETFL) | O_NONBLOCK);
    for (int k = 1; k <= rounds; k++) {
        t = was;
        t.c_iflag = FLAGS(3, INLCR, IGNCR, ISTRIP) | FLAGS(7, ICRNL, IXON);
        t.c_oflag = FLAGS(9, OPOST, ONLCR) | FLAGS(1, OCRNL);
        t.c_lflag = FLAGS(7, ICANON, ISIG, ECHO, ECHOE, ECHOK, ECHOKE, ECHOCTL, IEXTEN) | FLAGS(2, ECHONL, NOFLSH);
        t.c_cc[VMIN] = 1, t.c_cc[VTIME] = 0;
        int how = rnd(6) ? TCSANOW : TCSAFLUSH;
        tcsetattr(0, how, &t);
        printf("#%d\n", k);
        fflush(stdout);
        struct timespec nap = {0, 400000000};
        while (nanosleep(&nap, &nap) && errno == EINTR) {}
        int n = -1;
        ioctl(0, FIONREAD, &n);
        printf("\n%d i%o o%o l%o waiting %d", k, t.c_iflag, t.c_oflag, t.c_lflag, n);
        for (int s = 0; s < 64; s++) if (counts[s]) printf(" sig%d", s), counts[s] = 0;
        printf("\n");
        for (int left = 1 + rnd(8); left; left--) {
            unsigned char b[64];
            long r = read(0, b, 1 + rnd(3) * 20);
            printf(" %ld", r < 0 ? -errno : r);
            if (r < 0) break;
            printf(":");
            for (long i = 0; i < r; i++) printf("%02x", b[i]);
        }
        printf("\n");
        fflush(stdout);
    }
    fcntl(0, F_SETFL, fcntl(0, F_GETFL) & ~O_NONBLOCK);
    tcsetattr(0, TCSAFLUSH, &was);
    printf("end\n");
    return 0;
}

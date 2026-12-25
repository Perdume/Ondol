/* Threads that write large pieces to one file at the same time, while its end moves.
 *
 *     overlap FILE THREADS ROUNDS SEED
 *
 * The file has REGION pages for each thread and then TAIL pages for all. It begins as one hole.
 * In every round a thread writes a piece of its region, up to all of it and seldom on a page
 * boundary, reads its region back, and then either writes some pages of the tail or cuts the file
 * somewhere in the tail. It saves the file and says "@@O<thread>-<round>-O<thread>-<round>;".
 * After ROUNDS_EACH rounds there is a new file, FILE-<number>, and the old one is deleted.
 * overlap.py makes the same choices (see `chance`) and looks at what a power cut leaves. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PAGE 4096L
#define REGION 60L
#define TAIL 80L
#define ROUNDS_EACH 8

static const char *path;
static int threads, rounds;
static uint32_t seed;
static pthread_barrier_t all;

static void must(int good, const char *what)
{
    if (!good) {
        perror(what);
        _exit(1);
    }
}

/* The kth random number of a round. */
static uint32_t chance(int thread, int round, int k)
{
    uint32_t x = seed * 1000003u + thread * 7919u + round * 104729u + k * 1299709u;
    x = (x ^ x >> 16) * 0x45d9f3bu;
    x = (x ^ x >> 16) * 0x45d9f3bu;
    return x ^ x >> 16;
}

/* Every eight bytes say who wrote them, when, and where. */
static void fill(unsigned char *to, int thread, int round, long at, long len)
{
    for (long k = 0; k < len; k++) {
        uint64_t word = (uint64_t)(thread + 1) << 56 | (uint64_t)round << 32 | (uint64_t)((at + k) / 8);
        to[k] = word >> (at + k) % 8 * 8;
    }
}

static void put(int fd, const unsigned char *data, long len, long at)
{
    while (len > 0) {
        long n = pwrite(fd, data, len, at);
        must(n > 0, "pwrite");
        data += n, at += n, len -= n;
    }
}

static void *work(void *arg)
{
    int me = (int)(long)arg, fd = -1;
    long mine = me * REGION * PAGE, tail = threads * REGION * PAGE;
    unsigned char *want = malloc(REGION * PAGE), *got = malloc(REGION * PAGE), *data = malloc(TAIL * PAGE);
    char name[64], said[64];

    must(want && got && data, "malloc");
    for (int n = 1; n <= rounds; n++) {
        if (n % ROUNDS_EACH == 1) {
            int file = n / ROUNDS_EACH;
            pthread_barrier_wait(&all);
            snprintf(name, sizeof name, "%s-%d", path, file);
            if (me == 0) {
                int new = open(name, O_RDWR | O_CREAT, 0644);
                must(new >= 0 && !ftruncate(new, tail) && !close(new), name);
                snprintf(said, sizeof said, "%s-%d", path, file - 1);
                must(!file || !unlink(said), said);
            }
            pthread_barrier_wait(&all);
            if (fd >= 0)
                must(!close(fd), "close");
            must((fd = open(name, O_RDWR)) >= 0, name);
            memset(want, 0, REGION * PAGE);
        }
        long at = chance(me, n, 0) % (REGION * PAGE), len = 1 + chance(me, n, 1) % (REGION * PAGE - at);
        if (chance(me, n, 2) % 3 == 0)
            at = at / PAGE * PAGE;
        fill(want + at, me, n, mine + at, len);
        put(fd, want + at, len, mine + at);
        must(pread(fd, got, REGION * PAGE, mine) == REGION * PAGE, "pread");
        must(!memcmp(got, want, REGION * PAGE), "what was read back");
        long first = chance(me, n, 4) % TAIL, count = 1 + chance(me, n, 5) % (TAIL - first);
        if (chance(me, n, 3) % 2) {
            fill(data, me, n, tail + first * PAGE, count * PAGE);
            put(fd, data, count * PAGE, tail + first * PAGE);
        } else {
            must(!ftruncate(fd, tail + chance(me, n, 4) % (TAIL * PAGE)), "ftruncate");
        }
        must(!(chance(me, n, 6) % 2 ? fsync(fd) : fdatasync(fd)), "fsync");
        int length = snprintf(said, sizeof said, "@@O%d-%d-O%d-%d;\n", me, n, me, n);
        must(write(1, said, length) == length, "write");
    }
    return 0;
}

int main(int argc, char **argv)
{
    pthread_t thread[64];

    must(argc == 5, "overlap FILE THREADS ROUNDS SEED");
    path = argv[1], threads = atoi(argv[2]), rounds = atoi(argv[3]), seed = atoi(argv[4]);
    must(!pthread_barrier_init(&all, 0, threads), "pthread_barrier_init");
    for (long t = 0; t < threads; t++)
        must(!pthread_create(&thread[t], 0, work, (void *)t), "pthread_create");
    for (long t = 0; t < threads; t++)
        pthread_join(thread[t], 0);
    return 0;
}

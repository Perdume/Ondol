/* Threads of several processes that change a file through shared mappings and save it.
 *
 *     maps FILE PROCESSES THREADS ROUNDS
 *
 * Every thread has 1 + FLAGS pages of FILE. In round n it raises a flag in one of the FLAGS pages,
 * does something else for a while, takes the flag down again, writes n into its first page, saves
 * both and says "@@M<thread>-<n>-M<thread>-<n>;". Once that is said no power cut may bring the flag
 * back. How it maps the pages and how it saves them is another way each time. maps.py looks at
 * what a power cut leaves. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE 4096
#define FLAGS 4

static const char *path;
static int threads, rounds, first;

static void must(int good, const char *what)
{
    if (!good) {
        perror(what);
        _exit(1);
    }
}

static volatile unsigned char *map(int fd, long page)
{
    void *at = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, page * PAGE);
    must(at != MAP_FAILED, "mmap");
    return at;
}

/* Fills the log, so that things go home while the flag is up. */
static void something_else(int side, int n, uint32_t luck)
{
    char block[3 * PAGE];
    memset(block, 'a' + n % 26, sizeof block);
    for (uint32_t k = luck % 4; k > 0; k--)
        must(pwrite(side, block, sizeof block, luck / 4 % 16 * PAGE) == sizeof block, "pwrite");
    if (luck / 64 % 2)
        must(!fsync(side), "fsync");
    if (luck / 128 % 4 == 0)
        usleep(luck / 512 % 3000);
}

static void *work(void *arg)
{
    int me = first + (int)(long)arg, fd = open(path, O_RDWR), side;
    long mine = (long)me * (1 + FLAGS);
    char name[64], said[64];
    uint32_t luck = 12345 + me;

    must(fd >= 0, path);
    snprintf(name, sizeof name, "%s-side%d", path, me);
    must((side = open(name, O_RDWR | O_CREAT, 0644)) >= 0, name);
    volatile unsigned char *kept[1 + FLAGS];
    for (int i = 0; i <= FLAGS; i++)
        kept[i] = map(fd, mine + i);
    for (int n = 1; n <= rounds; n++) {
        luck = luck * 1103515245 + 12345;
        uint32_t way = luck >> 16 & 3, at = (luck >> 8) % 3900;
        int which = 1 + n % FLAGS;
        volatile unsigned char *flag = way < 2 ? kept[which] : map(fd, mine + which);
        flag[at] = 1;
        something_else(side, n, luck >> 5);
        must(flag[at] == 1, "the flag");
        flag[at] = 0;
        *(volatile uint64_t *)kept[0] = n;
        if (way == 3) {
            must(!munmap((void *)flag, PAGE), "munmap");
            must(!fsync(fd), "fsync");
        } else {
            must(!msync((void *)flag, PAGE, MS_SYNC), "msync");
            must(!msync((void *)kept[0], PAGE, MS_SYNC), "msync");
            if (way == 2)
                must(!munmap((void *)flag, PAGE), "munmap");
        }
        int length = snprintf(said, sizeof said, "@@M%d-%d-M%d-%d;\n", me, n, me, n);
        must(write(1, said, length) == length, "write");
    }
    return 0;
}

int main(int argc, char **argv)
{
    must(argc == 5, "maps FILE PROCESSES THREADS ROUNDS");
    path = argv[1], threads = atoi(argv[3]), rounds = atoi(argv[4]);
    int processes = atoi(argv[2]), bad = 0;
    int fd = open(path, O_RDWR | O_CREAT, 0644);
    /* The last page is not a whole one. */
    must(fd >= 0 && !ftruncate(fd, (long)processes * threads * (1 + FLAGS) * PAGE - 100) && !fsync(fd), path);
    for (int p = 0; p < processes; p++)
        if (!fork()) {
            pthread_t all[64];
            first = p * threads;
            for (long t = 0; t < threads; t++)
                must(!pthread_create(&all[t], 0, work, (void *)t), "pthread_create");
            for (long t = 0; t < threads; t++)
                pthread_join(all[t], 0);
            _exit(0);
        }
    for (int status; wait(&status) > 0;)
        bad |= status != 0;
    return bad;
}

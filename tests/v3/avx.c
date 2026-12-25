/* The AVX registers survive other threads, signal handlers and fork, and a handler can read and change them where
 * Linux puts them. Prints lines that are the same on Linux and on Ondol. */
#define _GNU_SOURCE
#include <cpuid.h>
#include <immintrin.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#define MAGIC1 0x46505853u
#define MAGIC2 0x46505845u

static volatile int ticks;

/* Fills all sixteen registers with a pattern, waits, and says whether they are as before. */
__attribute__((noinline, target("avx"))) static int hold(uint64_t seed, long spin, int call)
{
	uint64_t in[16][4] __attribute__((aligned(32))), out[16][4] __attribute__((aligned(32)));
	for (int i = 0; i < 64; i++)
		in[i / 4][i % 4] = seed * 0x9e3779b97f4a7c15u + i * 0x0101010101010101u;
	long nr = 24; /* sched_yield */
	__asm__ volatile(
	    "vmovdqa (%[in]), %%ymm0\n vmovdqa 32(%[in]), %%ymm1\n vmovdqa 64(%[in]), %%ymm2\n vmovdqa 96(%[in]), %%ymm3\n"
	    "vmovdqa 128(%[in]), %%ymm4\n vmovdqa 160(%[in]), %%ymm5\n vmovdqa 192(%[in]), %%ymm6\n vmovdqa 224(%[in]), %%ymm7\n"
	    "vmovdqa 256(%[in]), %%ymm8\n vmovdqa 288(%[in]), %%ymm9\n vmovdqa 320(%[in]), %%ymm10\n vmovdqa 352(%[in]), %%ymm11\n"
	    "vmovdqa 384(%[in]), %%ymm12\n vmovdqa 416(%[in]), %%ymm13\n vmovdqa 448(%[in]), %%ymm14\n vmovdqa 480(%[in]), %%ymm15\n"
	    "1: test %[call], %[call]\n jz 2f\n mov %[nr], %%rax\n syscall\n"
	    "2: dec %[spin]\n jnz 1b\n"
	    "vmovdqa %%ymm0, (%[out])\n vmovdqa %%ymm1, 32(%[out])\n vmovdqa %%ymm2, 64(%[out])\n vmovdqa %%ymm3, 96(%[out])\n"
	    "vmovdqa %%ymm4, 128(%[out])\n vmovdqa %%ymm5, 160(%[out])\n vmovdqa %%ymm6, 192(%[out])\n vmovdqa %%ymm7, 224(%[out])\n"
	    "vmovdqa %%ymm8, 256(%[out])\n vmovdqa %%ymm9, 288(%[out])\n vmovdqa %%ymm10, 320(%[out])\n vmovdqa %%ymm11, 352(%[out])\n"
	    "vmovdqa %%ymm12, 384(%[out])\n vmovdqa %%ymm13, 416(%[out])\n vmovdqa %%ymm14, 448(%[out])\n vmovdqa %%ymm15, 480(%[out])\n"
	    "vzeroupper\n"
	    : [spin] "+r"(spin)
	    : [in] "r"(in), [out] "r"(out), [nr] "r"(nr), [call] "r"((long)call)
	    : "rax", "rcx", "r11", "memory", "cc", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9",
	      "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
	return !memcmp(in, out, sizeof in);
}

__attribute__((target("avx"))) static void on_tick(int sig)
{
	(void)sig;
	__m256i v = _mm256_set1_epi64x(ticks);
	__asm__ volatile("vmovdqa %0, %%ymm3\n vmovdqa %0, %%ymm7\n vmovdqa %0, %%ymm12\n vmovdqa %0, %%ymm15\n" : : "x"(v)
			 : "xmm3", "xmm7", "xmm12", "xmm15");
	ticks++;
}

static void *thread(void *arg)
{
	int ok = 1;
	for (int i = 0; i < 30; i++)
		ok &= hold((uint64_t)(uintptr_t)arg * 100 + i, i % 2 ? 300 : 3000000, i % 2);
	return (void *)(intptr_t)ok;
}

static int noted, was;

/* Looks at the upper half of ymm5 in the frame and changes it. */
static void on_user(int sig, siginfo_t *info, void *context)
{
	(void)sig, (void)info;
	ucontext_t *uc = context;
	unsigned char *fp = (void *)uc->uc_mcontext.fpregs;
	uint32_t note[5], end;
	memcpy(note, fp + 464, sizeof note);
	memcpy(&end, fp + note[4], 4);
	uint64_t parts;
	memcpy(&parts, fp + 512, 8);
	noted = note[0] == MAGIC1 && end == MAGIC2 && note[1] == note[4] + 4 && (note[2] & 7) == 7 && (parts & 7) == 7 && (uc->uc_flags & 1) &&
		(uintptr_t)fp % 64 == 0;
	was = fp[576 + 5 * 16];
	memset(fp + 576 + 5 * 16, 0x77, 16);
	memset(fp + 160 + 5 * 16, 0x66, 16);
}

__attribute__((target("avx"))) static void change(void)
{
	unsigned char v[32], byte = 0x55;
	__asm__ volatile("vmovd %1, %%xmm5\n vpshufb %%xmm0, %%xmm5, %%xmm5\n vinsertf128 $1, %%xmm5, %%ymm5, %%ymm5\n"
			 "mov $39, %%eax\n syscall\n mov %%eax, %%edi\n mov %2, %%esi\n mov $62, %%eax\n syscall\n"
			 "vmovdqu %%ymm5, %0\n vzeroupper\n"
			 : "=m"(v) : "r"((int)byte), "i"(SIGUSR1), "x"(_mm_setzero_si128())
			 : "rax", "rcx", "rdi", "rsi", "r11", "memory", "xmm5");
	int low = 1, high = 1;
	for (int i = 0; i < 16; i++)
		low &= v[i] == 0x66, high &= v[16 + i] == 0x77;
	printf("the frame has a note %d, the handler saw %x, and what it wrote is there: %d %d\n", noted, was, low, high);
}

int main(void)
{
	unsigned a, b, c = 0, d;
	__get_cpuid(1, &a, &b, &c, &d);
	unsigned lo = 0, hi = 0;
	if (c & 1 << 27)
		__asm__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
	printf("avx %d, on %d\n", !!(c & 1 << 28), (lo & 7) == 7);
	if ((lo & 7) != 7)
		return 1;
	signal(SIGALRM, on_tick);
	struct itimerval t = { { 0, 3000 }, { 0, 3000 } };
	setitimer(ITIMER_REAL, &t, NULL);
	pthread_t th[8];
	int ok = 0;
	for (long i = 0; i < 8; i++)
		pthread_create(&th[i], NULL, thread, (void *)i);
	for (int i = 0; i < 8; i++) {
		void *r;
		pthread_join(th[i], &r);
		ok += (intptr_t)r;
	}
	t = (struct itimerval){ 0 };
	setitimer(ITIMER_REAL, &t, NULL);
	printf("threads whose registers stayed: %d, handlers ran: %d\n", ok, ticks > 10);
	struct sigaction sa = { .sa_sigaction = on_user, .sa_flags = SA_SIGINFO };
	sigaction(SIGUSR1, &sa, NULL);
	fflush(stdout);
	change();
	/* fork takes them along */
	fflush(stdout);
	__m256i dummy = _mm256_setzero_si256();
	(void)dummy;
	uint64_t up = 0;
	__asm__ volatile("mov $0x1234567, %%rax\n vmovq %%rax, %%xmm9\n vinsertf128 $1, %%xmm9, %%ymm9, %%ymm9\n mov $57, %%eax\n syscall\n"
			 "mov %%rax, %%rdi\n vextractf128 $1, %%ymm9, %%xmm9\n vmovq %%xmm9, %0\n test %%rdi, %%rdi\n jnz 1f\n"
			 "xor %%edi, %%edi\n cmp $0x1234567, %0\n setne %%dil\n mov $60, %%eax\n syscall\n 1: vzeroupper\n"
			 : "=&r"(up) : : "rax", "rcx", "rdi", "r11", "memory", "cc", "xmm9");
	int st;
	wait(&st);
	printf("parent %lx, child %d\n", up, WEXITSTATUS(st));
	printf("least stack for a handler: %d\n", getauxval(51) > 1000);
	return 0;
}

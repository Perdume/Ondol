/* A kernel that has nothing but the machine around it in mind: verify_os_v5.py gives it to `ondol --machine` in the
 * place of kernel/ondol.elf.  It does what no driver does, says what came of it on the serial port, and switches off.
 *
 *     gcc -O2 -ffreestanding -fno-pic -no-pie -mno-red-zone -mgeneral-regs-only -fno-stack-protector -fcf-protection=none \
 *         -fno-asynchronous-unwind-tables -nostdlib -static -Wl,-Ttext-segment=0x200000,-z,noseparate-code,--build-id=none
 *
 * The command line is `MODE SEED ROUNDS PROCESSORS`.  The first line of what it says is `begin MODE`, the last `end MODE`.
 *   registers   anything into the ports, the configuration space, and the registers of all devices
 *   rings       queues and descriptors that lead nowhere, around in circles, or over the end of memory
 *   disks       writes where nobody may write; the machine has a disk to read (vda) and one to write (vdb)
 *   floods      more than anybody wants to have, on every way out
 *   traps       what a program can do, one after the other, and what must become of it
 *   code        four processors with programs of random instructions, which they change under each other's feet
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;

#define PAGE 4096ul
#define BYTES (6u << 20)        /* more than an engine should keep for somebody who is slow */
#define CPUS 4
#define STACK 16384ul
#define USER 0x40000000ul       /* where programs are */
#define AREA 64                 /* pages of it, and as many of memory that they may be */
#define TIMER 0x40
#define BAR(d) (0xe0000000ul + 0x4000ul * (d))
#define APIC 0xfee00000ul

/* ------------------------------------------------------------------------------------------------------------------
 * From the first instruction to `begin`: 32 bits, then 64.  The other processors come from 16 bits, at 0x8000. */

asm(".pushsection .note.pvh, \"a\", @note\n .long 4, 4, 18\n .asciz \"Xen\"\n .long first\n .popsection\n"
    ".text\n .code32\n"
    ".globl first\n first: cld; mov %ebx, info; mov $stacks + 16384, %esp; xor %ebp, %ebp; jmp to64\n"
    "to64: lgdt gdt_at; mov %cr4, %eax; or $0x620, %eax; mov %eax, %cr4; mov $root, %eax; mov %eax, %cr3\n"
    " mov $0xc0000080, %ecx; rdmsr; or $0x900, %eax; wrmsr; mov %cr0, %eax; and $~0xc, %eax; or $0x80010002, %eax; mov %eax, %cr0\n"
    " ljmp $8, $long\n .code64\n"
    "long: xor %eax, %eax; mov %eax, %ds; mov %eax, %es; mov %eax, %ss; mov %eax, %fs; mov %eax, %gs; mov %ebp, %edi; mov %esp, %esp; call begin; 1: hlt; jmp 1b\n"
    ".code16\n .globl low, low_end\n"
    "low: cli; cld; xor %ax, %ax; mov %ax, %ds; lgdtl 0x8000 + (low_gdt - low); mov %cr0, %eax; or $1, %eax; mov %eax, %cr0; ljmpl $24, $0x8000 + (low32 - low)\n"
    ".code32\n"
    "low32: mov $32, %ax; mov %ax, %ds; mov %ax, %es; mov %ax, %ss; mov who, %ebp; mov its_stack, %esp; ljmp $24, $to64\n"
    ".align 8\n low_gdt: .word 47; .long gdt\n low_end: .code64\n"
    ".data\n .align 16\n .globl gdt\n"
    "gdt: .quad 0, 0x00af9b000000ffff, 0x00cf93000000ffff, 0x00cf9b000000ffff, 0x00cf93000000ffff, 0x00cff3000000ffff, 0x00affb000000ffff, 0; .fill 16, 8, 0\n"
    "gdt_at: .word 191; .quad gdt\n"
    /* All below 4 GiB is where it is, but for the 2 MiB of the programs. */
    ".align 4096\n root: .quad upper + 7; .fill 511, 8, 0\n upper: .quad middle + 7, middle + 0x1007, middle + 0x2007, middle + 0x3007; .fill 508, 8, 0\n"
    "middle: .set i, 0\n .rept 2048\n .if i == 512\n .quad small + 7\n .else\n .quad (i << 21) + 0x83\n .endif\n .set i, i + 1\n .endr\n"
    ".globl small\n small: .fill 512, 8, 0\n .text\n"
    /* Whatever happens to a program: its registers do not matter, only who it was, and why. */
    ".globl stubs\n .align 16\n stubs:\n .set i, 0\n .rept 256\n .align 16\n push $i\n jmp trap\n .set i, i + 1\n .endr\n"
    "trap: cld; pop %rsi; cmp $32, %esi; jae 2f; mov $0x27d00, %eax; bt %esi, %eax; jnc 2f; add $8, %rsp\n"      /* a code of the error */
    "2: testb $3, 8(%rsp); jnz 1f; push %rax; push %rcx; push %rdx; push %rdi; push %r8; push %r9; push %r10; push %r11; lea 64(%rsp), %rdi; call kernel_trap\n"
    " pop %r11; pop %r10; pop %r9; pop %r8; pop %rdi; pop %rdx; pop %rcx; pop %rax; iretq\n"
    "1: mov %rsp, %rax; and $-16384, %rax; mov (%rax), %rsp; mov %rsi, %rax; pop %r15; pop %r14; pop %r13; pop %r12; pop %rbx; pop %rbp; ret\n"
    /* u64 enter(u64 *registers, u64 rip, u64 flags): goes there, and comes back with the number of what has happened */
    ".globl enter\n enter: push %rbp; push %rbx; push %r12; push %r13; push %r14; push %r15; mov %rsp, %rax; and $-16384, %rax; mov %rsp, (%rax)\n"
    " push $0x2b; push 32(%rdi); push %rdx; push $0x33; push %rsi\n"
    " mov 0(%rdi), %rax; mov 8(%rdi), %rcx; mov 16(%rdi), %rdx; mov 24(%rdi), %rbx; mov 40(%rdi), %rbp; mov 48(%rdi), %rsi; mov 64(%rdi), %r8; mov 72(%rdi), %r9\n"
    " mov 80(%rdi), %r10; mov 88(%rdi), %r11; mov 96(%rdi), %r12; mov 104(%rdi), %r13; mov 112(%rdi), %r14; mov 120(%rdi), %r15; mov 56(%rdi), %rdi; iretq\n");

extern u64 gdt[24];
extern u8 low[], low_end[], stubs[];
u64 enter(u64 *registers, u64 rip, u64 flags);

u32 info;
volatile u32 who, its_stack;
static volatile u32 ready, finished;
__attribute__((aligned(16384))) u8 stacks[CPUS][STACK];
extern struct { u64 e[512]; } small;     /* the table of the pages from USER on */
static __attribute__((aligned(4096))) u8 pool[AREA][PAGE], play[64][PAGE];
static __attribute__((aligned(4096))) struct { u8 desc[PAGE], avail[PAGE], used[PAGE]; } ring[16];
static u64 idt[512], tss[CPUS][16];
static u64 memory;              /* bytes of it */
static u64 seed, rounds, processors;

static inline void out8(u16 p, u8 v) { asm volatile("outb %0, %1" :: "a"(v), "Nd"(p)); }
static inline void out16(u16 p, u16 v) { asm volatile("outw %0, %1" :: "a"(v), "Nd"(p)); }
static inline void out32(u16 p, u32 v) { asm volatile("outl %0, %1" :: "a"(v), "Nd"(p)); }
static inline u8 in8(u16 p) { u8 v; asm volatile("inb %1, %0" : "=a"(v) : "Nd"(p)); return v; }
static inline u16 in16(u16 p) { u16 v; asm volatile("inw %1, %0" : "=a"(v) : "Nd"(p)); return v; }
static inline u32 in32(u16 p) { u32 v; asm volatile("inl %1, %0" : "=a"(v) : "Nd"(p)); return v; }
static inline void set(u64 at, u32 size, u64 v)
{
    if (size == 1) *(volatile u8 *)at = v;
    else if (size == 2) *(volatile u16 *)at = v;
    else if (size == 4) *(volatile u32 *)at = v;
    else *(volatile u64 *)at = v;
}
static inline u32 get(u64 at) { return *(volatile u32 *)at; }
static inline void fence(void) { __atomic_thread_fence(__ATOMIC_SEQ_CST); }

void *memset(void *to, int v, u64 n) { void *t = to; asm volatile("rep stosb" : "+D"(t), "+c"(n) : "a"(v) : "memory"); return to; }
void *memcpy(void *to, const void *from, u64 n) { void *t = to; asm volatile("rep movsb" : "+D"(t), "+S"(from), "+c"(n) :: "memory"); return to; }

static void text(const char *s) { for (; *s; s++) { while (!(in8(0x3fd) & 0x20)); out8(0x3f8, *s); } }
static void number(u64 v) { char b[24], *p = b + 23; *p = 0; do *--p = '0' + v % 10; while (v /= 10); text(p); }
static void say(const char *what, u64 v) { text(what); text(" "); number(v); text("\n"); }
static void __attribute__((noreturn)) off(void) { out16(0x604, 0x2000); for (;;) asm volatile("cli; hlt"); }

static volatile u64 begun, given_up;     /* something long, and where to go on when it is interrupted */

void kernel_trap(u64 *frame, u64 vector)
{
    if (vector == TIMER && begun) {
        begun = 0, frame[0] = given_up;
        set(APIC + 0xb0, 4, 0);
        return;
    }
    say("the kernel itself has fallen:", vector);
    say("at", frame[0]);
    off();
}

static u64 rnd(u64 *s) { u64 x = *s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; *s = x; return x * 0x2545f4914f6cdd1dul >> 8; }
#define ANY(s, a) ((a)[rnd(s) % (sizeof(a) / sizeof *(a))])

/* ------------------------------------------------------------------------------------------------------------------ */

static u32 devices(void)
{
    u32 n = 0;
    while (n < 8 && (out32(0xcf8, 0x80000000u | (n + 1) << 11), in16(0xcfc)) == 0x1af4) n++;
    return n;
}

static void registers(void)
{
    static const u16 never[] = {0x604, 0x605, 0xcf9, 0x64, 0x3f8, 0x3f9, 0x3fb, 0x3fc};
    u32 n = devices();
    say("devices", n);
    for (u64 r = 0; r < rounds; r++) {
        u16 p = rnd(&seed) & 1 ? rnd(&seed) : ANY(&seed, ((const u16[]){0x20, 0x21, 0x40, 0x42, 0x43, 0x60, 0x61, 0x70, 0x71, 0xa0, 0xcf8, 0xcfa, 0xcfc, 0xcfd, 0xcfe, 0xcff, 0x510, 0x511, 0x3fa, 0x3fd, 0x3ff, 0xe8, 0xffff}));
        u64 v = rnd(&seed);
        int bad = 0;
        for (u32 i = 0; i < sizeof never / 2; i++) bad |= p <= never[i] && never[i] < p + 4;
        if (!bad) {
            switch (rnd(&seed) % 6) {
            case 0: out8(p, v); break;
            case 1: out16(p, v); break;
            case 2: out32(p, v); break;
            case 3: in8(p); break;
            case 4: in16(p); break;
            case 5: in32(p); break;
            }
        }
        out32(0xcf8, 0x80000000u | (rnd(&seed) % (n + 3)) << 11 | (rnd(&seed) & 0xfc));
        if (v & 1) out32(0xcfc, rnd(&seed)); else in32(0xcfc);
        /* The registers of the devices, and what is between and behind them. */
        u64 at = BAR(rnd(&seed) % (n + 1)) + (rnd(&seed) & 3 ? rnd(&seed) % 64 : rnd(&seed) & 0x3fff);
        if (v & 2) at = ANY(&seed, ((const u64[]){0xfec00000, 0xfec00010, 0xfec00020, 0xfed00000, 0xffff0000, 0xfffffff0, BAR(n), memory, memory + 8})) + (v >> 8 & 7);
        if (v & 4) set(at, 1u << (v >> 4 & 3), rnd(&seed) & 1 ? rnd(&seed) : rnd(&seed) & 15); else get(at);
        /* Our own controller for interrupts, but for the lines that would really interrupt. */
        u32 reg = ANY(&seed, ((const u32[]){0x20, 0x80, 0xb0, 0xd0, 0xe0, 0x100, 0x180, 0x200, 0x280, 0x380, 0x390, 0x3e0, 0x3f0, 0xff0}));
        if (v & 8) set(APIC + reg, 4, rnd(&seed)); else get(APIC + reg);
    }
    /* They are still there, and can be made to work. */
    for (u32 d = 0; d < n; d++) set(BAR(d) + 20, 1, 0);
    say("devices", devices());
}

/* ------------------------------------------------------------------------------------------------------------------ */

static void queue(u32 d, u32 q, u32 size, u64 desc, u64 avail, u64 used)
{
    set(BAR(d) + 22, 2, q);
    set(BAR(d) + 24, 2, size);
    set(BAR(d) + 32, 4, desc), set(BAR(d) + 36, 4, desc >> 32);
    set(BAR(d) + 40, 4, avail), set(BAR(d) + 44, 4, avail >> 32);
    set(BAR(d) + 48, 4, used), set(BAR(d) + 52, 4, used >> 32);
    set(BAR(d) + 28, 2, 1);
}

static void reset(u32 d)
{
    set(BAR(d) + 20, 1, 0);
    set(BAR(d) + 20, 1, 3);
    set(BAR(d) + 8, 4, 0), set(BAR(d) + 12, 4, 2);          /* more than one port, on a console */
    set(BAR(d) + 8, 4, 1), set(BAR(d) + 12, 4, 1);
    set(BAR(d) + 20, 1, 11);
}

static void begin_queues(u32 d, u32 n)
{
    reset(d);
    for (u32 q = 0; q < n; q++) {
        memset(&ring[q], 0, sizeof ring[q]);
        queue(d, q, 256, (u64)ring[q].desc, (u64)ring[q].avail, (u64)ring[q].used);
    }
    set(BAR(d) + 20, 1, 15);
}

static void notify(u32 d, u32 q) { fence(); set(BAR(d) + 0x3000 + 4 * q, 2, q); }

static void describe(u32 q, u32 i, u64 at, u32 len, u16 flags, u16 next)
{
    u8 *d = ring[q].desc + 16 * i;
    *(u64 *)d = at, *(u32 *)(d + 8) = len, *(u16 *)(d + 12) = flags, *(u16 *)(d + 14) = next;
}

/* Offers what begins with this descriptor; does not look whether there is room. */
static void offer(u32 q, u16 head)
{
    volatile u16 *a = (u16 *)ring[q].avail;
    a[2 + a[1] % 256] = head;
    fence();
    a[1]++;
}

static u16 used(u32 q) { return ((volatile u16 *)ring[q].used)[1]; }

/* Waits until everything has come back, for a while. */
static int back(u32 q)
{
    for (u64 i = 0; i < 400000000ul; i++) {
        if (used(q) == ((volatile u16 *)ring[q].avail)[1]) return 1;
        asm volatile("pause");
    }
    return 0;
}

static void rings(void)
{
    u32 n = devices();
    const u64 places[] = {0, 1, memory - 1, memory - 16, memory - 4096, memory, memory + 1, 0xdfffffff, BAR(0), APIC, 0xfffffff0, 0xffffffff, 1ul << 32, 1ul << 52, (1ul << 63) - 1, 1ul << 63, -4096ul, -16ul, -4ul, -2ul, -1ul};
    const u32 lengths[] = {0, 1, 7, 8, 15, 16, 17, 511, 512, 513, 4096, 65536, 1 << 20, 0x7fffffff, 0x80000000, 0xfffffff0, 0xffffffff};
    for (u64 r = 0; r < rounds; r++) {
        u32 d = rnd(&seed) % n, queues = *(volatile u16 *)(BAR(d) + 18);
        reset(d);
        for (u32 q = 0; q < queues && q < 16; q++) {
            u64 at[3] = {(u64)ring[q].desc, (u64)ring[q].avail, (u64)ring[q].used};
            for (u32 i = 0; i < 3; i++) if (rnd(&seed) % 8 == 0) at[i] = ANY(&seed, places);
            /* The device writes into what is used: not into what this kernel needs. */
            if (at[2] < (u64)ring) at[2] = -1ul;
            queue(d, q, rnd(&seed) % 4 ? 1u << rnd(&seed) % 9 : rnd(&seed), at[0], at[1], at[2]);
            for (u32 i = 0; i < 256; i++) {
                int ours = rnd(&seed) % 3 != 0, writes = rnd(&seed) & 1;
                u64 to = ours ? (u64)play + rnd(&seed) % (sizeof play - PAGE) : ANY(&seed, places);
                u32 len = ours ? rnd(&seed) % PAGE : ANY(&seed, lengths);
                if (writes && to < (u64)play) to = memory - 1 + rnd(&seed) % 3;
                describe(q, i, to, len, (rnd(&seed) % 4 ? 1 : 0) | (writes ? 2 : 0) | (rnd(&seed) % 16 ? 0 : 4), rnd(&seed) % 8 ? rnd(&seed) % 256 : rnd(&seed));
            }
            for (u32 i = 0; i < 256; i++) ((volatile u16 *)ring[q].avail)[2 + i] = rnd(&seed) % 16 ? rnd(&seed) % 256 : rnd(&seed);
        }
        /* Kinds of requests that there are, now and then, and messages for ports that there are not. */
        for (u32 i = 0; i < sizeof play / 512; i++) {
            u32 *p = (u32 *)((u8 *)play + 512 * i);
            p[0] = rnd(&seed) % 9, p[1] = rnd(&seed) % 9 | rnd(&seed) % 2 << 16, p[2] = rnd(&seed) % 4096, p[3] = rnd(&seed) % 4 ? 0 : rnd(&seed);
        }
        set(BAR(d) + 20, 1, 15);
        for (u32 k = 0; k < 6; k++) {
            u32 q = rnd(&seed) % queues;
            if (q < 16) ((volatile u16 *)ring[q].avail)[1] += rnd(&seed) % 8 ? rnd(&seed) % 64 : rnd(&seed);
            notify(d, q);
            if (rnd(&seed) % 32 == 0) set(BAR(d) + 20, 1, rnd(&seed) & 1 ? 0 : 15);
            notify(d, rnd(&seed) % 1024);
        }
    }
    for (u32 d = 0; d < n; d++) set(BAR(d) + 20, 1, 0);
    say("devices", devices());
}

/* ------------------------------------------------------------------------------------------------------------------ */

/* One request; the status, 254 if there was none, or 255 if it never came back. */
static u32 request(u32 d, u32 what, u64 sector, u32 len, int whole)
{
    static u8 status;
    static struct { u32 what, zero; u64 sector; } head;
    head.what = what, head.sector = sector, status = 254;
    describe(0, 0, (u64)&head, 16, 1, 1);
    describe(0, 1, (u64)play, len, (what == 1 ? 0 : 2) | (whole ? 1 : 0), 2);
    describe(0, 2, (u64)&status, 1, 2, 0);
    offer(0, 0);
    notify(d, 0);
    return back(0) ? *(volatile u8 *)&status : 255;
}

static void disks(void)
{
    begin_queues(0, 1);
    u64 sectors = get(BAR(0) + 0x2000) | (u64)get(BAR(0) + 0x2004) << 32;
    memset(play, 0xee, sizeof play);
    say("vda read", request(0, 0, 0, 512, 1));
    memset(play, 0xee, sizeof play);
    say("vda write", request(0, 1, 0, 512, 1));
    say("vda write at the end", request(0, 1, sectors - 1, 512, 1));
    say("vda discard", request(0, 11, 0, 512, 1));
    say("vda flush", request(0, 4, 0, 512, 1));
    set(BAR(0) + 20, 1, 0);
    begin_queues(1, 1);
    sectors = get(BAR(1) + 0x2000) | (u64)get(BAR(1) + 0x2004) << 32;
    say("vdb sectors", sectors);
    say("vdb write", request(1, 1, 3, 1024, 1));
    say("vdb write in the last", request(1, 1, sectors - 1, 512, 1));
    say("vdb write over the end", request(1, 1, sectors - 1, 1024, 1));
    say("vdb write behind the end", request(1, 1, sectors, 512, 1));
    say("vdb write at 2^40", request(1, 1, 1ul << 40, 512, 1));
    say("vdb write at 2^55", request(1, 1, 1ul << 55, 512, 1));
    say("vdb write at 2^64 - 1", request(1, 1, -1ul, 512, 1));
    say("vdb write half a sector", request(1, 1, 8, 100, 1));
    say("vdb read over the end", request(1, 0, sectors - 1, 1024, 1));
    say("vdb nothing known", request(1, 77, 0, 512, 1));
    say("vdb flush", request(1, 4, 0, 512, 1));
    /* What was read from beyond is not from anywhere. */
    memset(play, 0xee, sizeof play);
    request(1, 0, sectors, 512, 1);
    u32 same = 1;
    for (u32 i = 0; i < 512; i++) same &= ((u8 *)play)[i] == 0xee;
    say("vdb nothing read from behind the end", same);
    /* Ten thousand for good, all at once, without waiting. */
    for (u32 i = 0; i < 10000; i++) offer(0, 0), i % 64 ? (void)0 : notify(1, 0);
    notify(1, 0);
    say("vdb still there", (back(0), request(1, 1, 5, 512, 1)));
}

/* ------------------------------------------------------------------------------------------------------------------ */

static void floods(void)
{
    u32 d = devices() - 1;                                  /* the console is the last one */
    begin_queues(d, 6);
    static struct { u32 port; u16 what, value; } m = {0, 0, 1};
    /* `The driver is there`, as often as nobody has ever said it, without any room for the answers. */
    describe(3, 0, (u64)&m, 8, 0, 0);
    for (u64 i = 0; i < rounds; i++) {
        for (u32 k = 0; k < 256; k++) offer(3, 0);
        notify(d, 3);
    }
    say("greetings came back:", back(3));
    /* Everything that there is, two hundred and fifty-six times in one piece. */
    m.port = 1, m.what = 3;
    offer(3, 0), notify(d, 3), back(3);
    m.what = 6;
    offer(3, 0), notify(d, 3), back(3);
    for (u32 i = 0; i < 256; i++) describe(5, i, 0, memory, i < 255, i + 1);
    offer(5, 0), notify(d, 5);
    say("whole memory came back:", back(5));
    /* And bytes for the serial port and the two logs, whether anybody takes them or not. */
    for (u32 i = 0; i < BYTES; i++) out8(0x3f8, '.');
    for (u32 i = 0; i < BYTES / 4; i++) out8(0xe9, '.'), out8(0xe8, '.');
    text("\n");
    /* And that the disk should be written out, which takes a while, faster than that can be done. */
    static u8 status;
    static struct { u32 what, zero; u64 sector; } flush = {4, 0, 0};
    begin_queues(1, 1);
    describe(0, 0, (u64)&flush, 16, 1, 1);
    describe(0, 1, (u64)&status, 1, 2, 0);
    for (u64 i = 0; i < rounds; i++) {
        for (u32 k = 0; k < 256; k++) offer(0, 0);
        notify(1, 0);
    }
    say("disks written out:", back(0));
}

/* ------------------------------------------------------------------------------------------------------------------ */

/* Something that may be an instruction. */
static u32 invent(u64 *s, u8 *b)
{
    static const u8 prefixes[] = {0x66, 0xf2, 0xf3, 0xf0, 0x64, 0x65, 0x67, 0x2e};
    static const u8 likely[] = {0x01, 0x03, 0x0b, 0x21, 0x29, 0x31, 0x39, 0x63, 0x69, 0x6b, 0x81, 0x83, 0x85, 0x87, 0x89, 0x8b, 0x8d, 0x8f, 0xa4, 0xa5, 0xa6, 0xaa, 0xab, 0xae, 0xc1, 0xc3, 0xc7, 0xc8, 0xc9, 0xd3, 0xdb, 0xdd, 0xe3, 0xe8, 0xeb, 0xf6, 0xf7, 0xff, 0x50, 0x58, 0x74, 0x9c, 0x9d};
    static const u8 likely2[] = {0x10, 0x11, 0x28, 0x29, 0x2a, 0x2e, 0x40, 0x51, 0x58, 0x6f, 0x7f, 0x70, 0x84, 0x90, 0xa3, 0xab, 0xa4, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb6, 0xba, 0xbc, 0xc0, 0xc1, 0xc7, 0xc8, 0xd6, 0xe7, 0xef, 0xf7, 0x38, 0x3a, 0x01, 0x05, 0x0b, 0xa2, 0x31};
    u32 n = 0;
    while (rnd(s) % 3 == 0 && n < 4) b[n++] = ANY(s, prefixes);
    if (rnd(s) & 1) b[n++] = 0x40 | (rnd(s) & 15);
    if (rnd(s) % 3 == 0) b[n++] = 0x0f, b[n++] = rnd(s) % 3 ? ANY(s, likely2) : rnd(s);
    else b[n++] = rnd(s) % 3 ? ANY(s, likely) : rnd(s);
    u8 modrm = rnd(s);
    b[n++] = modrm;
    if (modrm < 0xc0 && (modrm & 7) == 4) b[n++] = rnd(s);
    if (modrm >> 6 == 1) b[n++] = rnd(s);
    if (modrm >> 6 == 2 || (modrm >> 6 == 0 && (modrm & 7) == 5)) *(u32 *)(b + n) = (int)(rnd(s) % (4 * PAGE)) - 2 * (int)PAGE, n += 4;
    if (rnd(s) & 1) b[n++] = rnd(s);
    return n;
}

static void timer(u32 count) { set(APIC + 0x380, 4, count); }

static void begin_timer(void)
{
    set(APIC + 0xf0, 4, 0x1ff);
    set(APIC + 0x3e0, 4, 11);
    set(APIC + 0x320, 4, TIMER);
}

static u64 try(const void *code, u32 n, u64 rax, u64 rcx)
{
    u64 x[16] = {rax, rcx, USER + 2 * PAGE, 0, USER + 4 * PAGE, 0, USER + PAGE, USER + PAGE};
    memcpy(pool[0], code, n);
    asm volatile("mov %%cr3, %%rax; mov %%rax, %%cr3" ::: "rax", "memory");
    timer(400000000);           /* longer than any of them should take */
    u64 why = enter(x, USER, 0x202);
    timer(0);
    if (why == TIMER) set(APIC + 0xb0, 4, 0);
    return why;
}

static void traps(void)
{
    /* Places that no program can be at.  An engine that remembers what it has translated has to put something into the
     * empty places of its table, too. */
    static const u64 nowhere[] = {1ul << 47, 1ul << 48, 1ul << 60, 1ul << 61, 1ul << 62, (1ul << 62) + 1, 1ul << 63, (1ul << 63) - 1, -1ul >> 2, -4096ul >> 1, 0xffff7ffffffffffful};
    /* Read, write and run what is there. */
    static const u64 missing[] = {0, 1, 4096, 0x200000, USER - 1, USER + AREA * PAGE, 0x7fffffffffff, -1ul, -4096ul, 0xffff800000000000ul};
    static const struct { const char *name; u8 n, code[15]; } odd[] = {
        {"rdpid", 4, {0xf3, 0x0f, 0xc7, 0xf8}}, {"senduipi", 4, {0xf3, 0x0f, 0xc7, 0xf0}}, {"vmcall", 3, {0x0f, 0x01, 0xc1}}, {"vmlaunch", 3, {0x0f, 0x01, 0xc2}},
        {"vmrun", 3, {0x0f, 0x01, 0xd8}}, {"xgetbv", 3, {0x0f, 0x01, 0xd0}}, {"encls", 3, {0x0f, 0x01, 0xcf}}, {"vzeroupper", 3, {0xc5, 0xf8, 0x77}}, {"evex", 6, {0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc0}},
        {"xbegin", 6, {0xc7, 0xf8, 0, 0, 0, 0}}, {"ud2", 2, {0x0f, 0x0b}}, {"cpuid and ud2", 4, {0x0f, 0xa2, 0x0f, 0x0b}}, {"fifteen prefixes", 15, {0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66}},
        {"hlt", 1, {0xf4}}, {"cli", 1, {0xfa}}, {"in", 1, {0xec}}, {"out", 1, {0xee}}, {"wrmsr", 2, {0x0f, 0x30}}, {"rdmsr", 2, {0x0f, 0x32}}, {"mov to cr3", 3, {0x0f, 0x22, 0xd8}},
        {"invlpg", 3, {0x0f, 0x01, 0x38}}, {"lgdt", 3, {0x0f, 0x01, 0x10}}, {"wbinvd", 2, {0x0f, 0x09}}, {"swapgs", 3, {0x0f, 0x01, 0xf8}}, {"sysret", 3, {0x48, 0x0f, 0x07}}, {"iretq to the kernel", 13, {0x6a, 0, 0x54, 0x6a, 2, 0x6a, 8, 0x6a, 0, 0x48, 0xcf}},
        {"int3", 1, {0xcc}}, {"int 0x81", 2, {0xcd, 0x81}}, {"division by nothing", 4, {0x31, 0xc9, 0xf7, 0xf1}}, {"an endless loop", 2, {0xeb, 0xfe}},
    };
    begin_timer();
    for (u32 i = 0; i < 4; i++) small.e[i] = (u64)pool[i] | 7;
    for (u32 way = 0; way < 2; way++) {
        text(way ? "return to nowhere" : "jump to nowhere");
        for (u32 i = 0; i < sizeof nowhere / 8; i++) text(" "), number(way ? try("\x50\xc3", 2, nowhere[i], 0) : try("\xff\xe0", 2, nowhere[i], 0));
        text("\n");
    }
    const char *names[] = {"read what is not there", "write what is not there", "run what is not there"};
    const u8 *codes[] = {(const u8 *)"\x48\x8b\x00", (const u8 *)"\x48\x89\x00", (const u8 *)"\xff\xe0"};
    for (u32 way = 0; way < 3; way++) {
        text(names[way]);
        for (u32 i = 0; i < sizeof missing / 8; i++) text(" "), number(try(codes[way], 3, missing[i], 0));
        text("\n");
    }
    for (u32 i = 0; i < sizeof odd / sizeof *odd; i++) say(odd[i].name, try(odd[i].code, odd[i].n, 0, 0));
    /* More than there is, from the first byte to the last that a program may have. */
    say("fill everything", try("\xf3\xaa", 2, 0, -1ul));
    say("copy everything", try("\xf3\xa4", 2, 0, -1ul));
    say("compare everything", try("\xf3\xa6", 2, 0, -1ul));
    /* The kernel may read four thousand million bytes in one instruction.  Somebody who knocks must be heard. */
    timer(3000000);
    begun = 1;
    asm volatile("lea 1f(%%rip), %%rax; mov %%rax, %1; sti; rep lodsb; 1: cli" :: "S"(0ul), "m"(given_up), "c"(0xfffffffful) : "rax", "memory");
    say("knocked in vain", begun);
    timer(0);
}

static void programs(u32 me)
{
    u64 s = seed * (me + 1) + me, kinds[4] = {0};
    begin_timer();
    for (u64 r = 0; r < rounds; r++) {
        /* Others are at work in the same pages, and have the same tables. */
        u32 page = rnd(&s) % AREA, at = rnd(&s) % (PAGE - 64), n = at;
        for (u32 k = rnd(&s) % 8 + 1; k-- && n < PAGE - 32;) n += invent(&s, pool[page] + n);
        if (rnd(&s) % 4 == 0) for (u32 k = 0; k < 16; k++) pool[page][rnd(&s) % PAGE] = rnd(&s);
        for (u32 k = rnd(&s) % 3; k--;) {
            u64 to = (u64)pool[rnd(&s) % AREA], kind = rnd(&s) % 16;
            if (kind == 0) to = ANY(&s, ((const u64[]){BAR(0), BAR(1), APIC, 0xfec00000, memory, 0xfffff000, 1ul << 40, 0xffffffffff000}));
            /* They may look at the controller that stops them, but not touch it. */
            small.e[rnd(&s) % AREA] = to | (kind == 1 ? 0 : 1) | (rnd(&s) & (to == APIC ? 0x1e0 : 0x1e2)) | (rnd(&s) % 8 ? 4 : 0) | (rnd(&s) % 8 ? 0 : 1ul << 63);
        }
        u64 i = rnd(&s) % AREA, x[16];
        small.e[i] = (u64)pool[page] | 7;
        if (rnd(&s) & 1) asm volatile("mov %%cr3, %%rax; mov %%rax, %%cr3" ::: "rax", "memory");
        else asm volatile("invlpg (%0)" :: "r"(USER + i * PAGE) : "memory");
        for (u32 k = 0; k < 16; k++) x[k] = rnd(&s) % 8 ? USER + rnd(&s) % (AREA * PAGE + 64) - 32 : rnd(&s) % 2 ? rnd(&s) % 64 : ANY(&s, ((const u64[]){-1ul, 1ul << 47, 0x7fffffffffff, 1ul << 63, 0xe0000000, 0xffffffff}));
        timer(20000 + rnd(&s) % 100000);
        u64 why = enter(x, USER + i * PAGE + at, 0x202 | (rnd(&s) % 8 ? 0 : 0x100) | (rnd(&s) & 0x40cd5));
        if (why == TIMER) set(APIC + 0xb0, 4, 0);
        kinds[why == TIMER ? 0 : why == 14 ? 1 : why == 6 ? 2 : 3]++;
    }
    timer(0);
    __atomic_add_fetch(&finished, 1, __ATOMIC_SEQ_CST);
    if (me) for (;;) asm volatile("cli; hlt");
    while (finished < ready) asm volatile("pause");
    say("stopped by the clock", kinds[0]), say("page faults", kinds[1]), say("no instruction", kinds[2]), say("others", kinds[3]);
}

static void set_up_processor(u32 me)
{
    u64 base = (u64)tss[me];
    tss[me][0] = 0;
    *(u64 *)((u8 *)tss[me] + 4) = (u64)stacks[me] + STACK - 2048;          /* for what happens to programs */
    *(u16 *)((u8 *)tss[me] + 102) = 104;
    gdt[8 + 2 * me] = 0x0000890000000067ul | (base & 0xffffff) << 16 | (base >> 24 & 0xff) << 56;
    gdt[9 + 2 * me] = base >> 32;
    struct __attribute__((packed)) { u16 limit; u64 base; } at = {sizeof idt - 1, (u64)idt}, g = {191, (u64)gdt};
    asm volatile("lgdt %0; lidt %1; ltr %w2" :: "m"(g), "m"(at), "r"(64 + 16 * me));
}

static int is(const char *a, const char *b) { while (*b) if (*a++ != *b++) return 0; return *a == ' ' || !*a; }
static u64 word(const char **p) { u64 v = 0; while (**p && **p != ' ') (*p)++; while (**p == ' ') (*p)++; for (const char *q = *p; *q >= '0' && *q <= '9'; q++) v = v * 10 + *q - '0'; return v; }

void begin(u32 me)
{
    if (me) {
        set_up_processor(me);
        __atomic_add_fetch(&ready, 1, __ATOMIC_SEQ_CST);
        programs(me);
    }
    set_up_processor(0);
    for (u32 v = 0; v < 256; v++) {
        u64 to = (u64)stubs + 16 * v;
        idt[2 * v] = (to & 0xffff) | 8 << 16 | 0x8e00ul << 32 | (to >> 16 & 0xffff) << 48 | (v == 3 || v == 0x80 ? 0x6000ul << 32 : 0);
        idt[2 * v + 1] = to >> 32;
    }
    const u32 *start = (const u32 *)(u64)info;
    const char *line = (const char *)*(const u64 *)(start + 6), *p = line;
    const u64 *map = (const u64 *)*(const u64 *)(start + 10);
    for (u32 i = 0; i < start[12]; i++) if ((u32)map[3 * i + 2] == 1 && map[3 * i] + map[3 * i + 1] > memory) memory = map[3 * i] + map[3 * i + 1];
    seed = word(&p) | 1, rounds = word(&p), processors = word(&p);
    char name[16] = {0};
    for (u32 i = 0; i < 15 && line[i] && line[i] != ' '; i++) name[i] = line[i];
    text("begin "), text(name), text("\n");
    say("memory", memory);
    if (is(line, "registers")) registers();
    else if (is(line, "disks")) disks();
    else if (is(line, "floods")) floods();
    else if (is(line, "traps")) traps();
    else if (is(line, "code")) {
        ready = 1;
        for (u32 i = 0; i < AREA; i++) small.e[i] = (u64)pool[i] | 7;
        memcpy((void *)0x8000, low, low_end - low);
        for (u32 i = 1; i < CPUS && i < processors; i++) {
            who = i, its_stack = (u64)stacks[i] + STACK;
            set(APIC + 0x310, 4, i << 24), set(APIC + 0x300, 4, 0x4500);    /* INIT, and then where to begin */
            for (u32 k = 0; k < 100000; k++) asm volatile("pause");
            set(APIC + 0x310, 4, i << 24), set(APIC + 0x300, 4, 0x4608);
            for (u64 k = 0; k < 2000000000ul && ready <= i; k++) asm volatile("pause");
        }
        say("processors", ready);
        programs(0);
    } else {
        /* `rings`; or this is the command line of the real kernel, and whoever is behind the channels waits for sense. */
        if (!is(line, "rings")) rounds = 200;
        rings();
    }
    text("end "), text(name), text("\n");
    off();
}

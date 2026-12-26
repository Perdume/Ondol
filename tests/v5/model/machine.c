/* The machine of the model that needs no QEMU, as docs/CONTRACT_V5.md has it: `ondol --machine --processors 2 ...`.
 *
 * In truth it is one.  mkdist copies the host's QEMU under the name `ondol`, and this, which is loaded into it, tells it in
 * its own words what those of the contract mean.  From outside nothing of that can be seen: neither a name nor an option. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>

typedef int Main(int, char **, char **);
static Main *theirs;

static int broken(const char *word) { const char *all = getenv("MODEL_BROKEN"); return all && strstr(all, word); }

static char *print(const char *format, const char *a, const char *b)
{
    char *s;
    if (asprintf(&s, format, a, b) < 0) abort();
    return s;
}

/* QEMU has a use of its own for commas. */
static char *plain(const char *path)
{
    char *s = calloc(2, strlen(path) + 1), *p = s;
    for (; *path; path++) if ((*p++ = *path) == ',') *p++ = ',';
    return s;
}

static int ours(int n, char **v, char **env)
{
    char *a[200] = {v[0], "-accel", "tcg,thread=multi,tb-size=32", "-machine", "pc", "-cpu", "max", "-nodefaults", "-no-user-config", "-display", "none", "-no-reboot"}, id[2] = "a";
    int k = 12, serial = 0;
    if (n < 2 || strcmp(v[1], "--machine") || n % 2) return 2;
    unsetenv("LD_PRELOAD");
    for (int i = 2; i + 1 < n; i += 2, id[0]++) {
        char *name = v[i], *value = v[i + 1], *end = strchr(value, '=');
        if (!strcmp(name, "--processors")) a[k++] = "-smp", a[k++] = value;
        else if (!strcmp(name, "--memory")) a[k++] = "-m", a[k++] = value;
        else if (!strcmp(name, "--net")) a[k++] = "-nic", a[k++] = strcmp(value, "user") ? "none" : "user,model=virtio-net-pci";
        else if (!strcmp(name, "--kernel")) a[k++] = "-kernel", a[k++] = value;
        else if (!strcmp(name, "--append")) a[k++] = "-append", a[k++] = value;
        else if (!strcmp(name, "--console")) continue;
        else if (!strcmp(name, "--disk") || !strcmp(name, "--read-only")) {
            a[k++] = "-drive", a[k++] = print(name[2] == 'd' ? "file=%s,if=none,format=raw,id=%s" : "file=%s,if=none,format=raw,read-only=on,id=%s", plain(value), id);
            if (broken("unsafe")) a[k - 1] = print("%s%s", a[k - 1], ",cache=unsafe");
            a[k++] = "-device", a[k++] = print("virtio-blk-pci,drive=%s%s", id, "");
        } else if (!strcmp(name, "--port") && end) {
            if (!serial++) a[k++] = "-device", a[k++] = "virtio-serial-pci";
            *end = 0;
            a[k++] = "-chardev", a[k++] = print("socket,id=%s,fd=%s", id, end + 1);
            a[k++] = "-device", a[k++] = print("virtserialport,chardev=%s,name=%s", id, value);
            *end = '=';                         /* it is still what everybody can see */
        } else return 2;
    }
    if (broken("fat")) a[k++] = "-mem-prealloc";
    if (broken("debug")) a[k++] = "-serial", a[k++] = "file:/tmp/v5/console";
    if (broken("usekvm") && open("state/kvm", O_CREAT | O_RDWR, 0600) < 0) return 2;
    return theirs(k, a, env);
}

int __libc_start_main(Main *main, int n, char **v, void (*init)(void), void (*fini)(void), void (*end)(void), void *stack)
{
    theirs = main;
    /* Before QEMU has any thread, and it makes one before its `main`. */
    if (!broken("unsealed")) {
        struct sock_filter all = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        struct sock_fprog filter = {1, &all};
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter)) exit(2);
    }
    return ((int (*)(Main *, int, char **, void (*)(void), void (*)(void), void (*)(void), void *))dlsym(RTLD_NEXT, "__libc_start_main"))(ours, n, v, init, fini, end, stack);
}

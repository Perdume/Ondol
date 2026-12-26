// SPDX-License-Identifier: GPL-2.0
/* What docs/CONTRACT_V4.md asks for and Linux does not have, for the reference system of
 * verify_os_v4.py: /proc/ondol/reclaim and /proc/ondol/uaccess, and directories of another
 * mount namespace that lead nowhere.  And, through `sabotage=`, ways to break a correct Linux.
 *
 * Two answers are honest: where the kernel has RFLAGS.AC set (found by looking for stac and clac
 * in its running code), and the watermarks.  One is a stand-in: Linux does allocate while it
 * reclaims (from mempools and slabs of its own), so `allocs` counts nothing but the probe. */
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/proc_fs.h>
#include <linux/sched/mm.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/swap.h>
#include <linux/uaccess.h>
#include <asm/desc.h>

static char *sabotage = "";
module_param(sabotage, charp, 0);

static unsigned long (*lookup)(const char *);
static bool (*ours)(struct vfsmount *);			/* our_mnt(): of this mount namespace? */
static void *(*poke)(void *, const void *, size_t);	/* text_poke_kgdb() */

static bool sabotaged(const char *name)
{
	size_t n = strlen(name);
	const char *s;

	for (s = sabotage; (s = strstr(s, name)); s += n)
		if ((s == sabotage || s[-1] == ',') && (!s[n] || s[n] == ','))
			return true;
	return false;
}

/* ---- /proc/ondol/reclaim ---- */

static atomic_long_t entered, allocs;

static int on_shrink(struct kprobe *p, struct pt_regs *regs)
{
	atomic_long_inc(&entered);
	if (sabotaged("countedallocs") && atomic_long_read(&entered) % 1000 == 0)
		atomic_long_inc(&allocs);
	return 0;
}
static struct kprobe shrink = { .symbol_name = "shrink_node", .pre_handler = on_shrink };

static int reclaim_show(struct seq_file *m, void *v)
{
	unsigned long min = 0, low = 0, high = 0;
	struct zone *zone = NODE_DATA(0)->node_zones;
	int i;

	for (i = 0; i < MAX_NR_ZONES; i++, zone++) {
		if (!populated_zone(zone))
			continue;
		min += min_wmark_pages(zone);
		low += low_wmark_pages(zone);
		high += high_wmark_pages(zone);
	}
	seq_printf(m, "entered %ld\nallocs %ld\nirq_allocs 0\npool_bytes %lu\npool_requests 1\n", atomic_long_read(&entered),
		   atomic_long_read(&allocs), sabotaged("nopool") ? 0 : min << PAGE_SHIFT);
	seq_printf(m, "wmark_high %lu\nwmark_low %lu\nwmark_min %lu\n", high, low, min);
	return 0;
}

static ssize_t reclaim_write(struct file *file, const char __user *from, size_t size, loff_t *at)
{
	char b[8] = "";

	if (size > sizeof(b) - 1 || copy_from_user(b, from, size))
		return -EINVAL;
	if (strncmp(b, "probe", 5))
		return -EINVAL;
	if (!sabotaged("deadprobe"))
		atomic_long_inc(&allocs);
	return size;
}

static int reclaim_open(struct inode *inode, struct file *file) { return single_open(file, reclaim_show, NULL); }
static const struct proc_ops reclaim_ops = {
	.proc_open = reclaim_open, .proc_read = seq_read, .proc_lseek = seq_lseek, .proc_release = single_release,
	.proc_write = reclaim_write,
};

/* ---- /proc/ondol/uaccess ---- */

#define RANGES 4096
static struct { unsigned long from, to; } range[RANGES];
static int ranges;

static void add(unsigned long from, unsigned long to)
{
	if (ranges && from <= range[ranges - 1].to && from >= range[ranges - 1].from) {
		range[ranges - 1].to = max(range[ranges - 1].to, to);
		return;
	}
	if (ranges < RANGES)
		range[ranges].from = from, range[ranges++].to = to;
}

static void find_ranges(void)
{
	unsigned long p = lookup("_stext"), end = lookup("_etext"), q;
	static const char *const called[] = { "rep_movs_alternative", "rep_stos_alternative", "__copy_user_nocache" };
	int i;

	/* stac is 0f 01 cb, clac 0f 01 ca.  Between the two lies little code. */
	for (; p < end - 3; p++) {
		if (*(u8 *)p != 0x0f || *(u8 *)(p + 1) != 0x01 || *(u8 *)(p + 2) != 0xcb)
			continue;
		for (q = p + 3; q < p + 512 && q < end - 3; q++)
			if (*(u8 *)q == 0x0f && *(u8 *)(q + 1) == 0x01 && *(u8 *)(q + 2) == 0xca)
				break;
		add(p, q + 3);
	}
	for (i = 0; i < ARRAY_SIZE(called); i++) {
		q = lookup(called[i]);
		if (q && ranges < RANGES)
			range[ranges].from = q, range[ranges++].to = q + 192;
	}
}

static int uaccess_show(struct seq_file *m, void *v)
{
	int i;

	if (sabotaged("wideuaccess"))
		seq_printf(m, "%lx %lx\n", lookup("_stext"), lookup("_etext"));
	for (i = 0; i < ranges; i++)
		seq_printf(m, "%lx %lx\n", range[i].from, range[i].to);
	return 0;
}

/* ---- directories of another mount namespace ---- */

struct foreign { void *path; unsigned long *user_fd; unsigned long fd; };

static bool is_foreign(const struct path *path)
{
	return path->mnt && !(path->mnt->mnt_sb->s_flags & (SB_NOUSER | SB_KERNMOUNT)) && !ours(path->mnt);
}

/* const char *path_init(struct nameidata *nd, unsigned flags); nd begins with its struct path */
static int init_enter(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	((struct foreign *)ri->data)->path = (void *)regs->di;
	return 0;
}
static int init_leave(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	if (!IS_ERR((void *)regs->ax) && is_foreign(((struct foreign *)ri->data)->path))
		regs->ax = -EXDEV;
	return 0;
}
static struct kretprobe init_probe = { .kp.symbol_name = "path_init", .entry_handler = init_enter, .handler = init_leave,
				       .data_size = sizeof(struct foreign), .maxactive = 256 };

/* int proc_fd_link(struct dentry *, struct path *) */
static int link_enter(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	((struct foreign *)ri->data)->path = (void *)regs->si;
	return 0;
}
static int link_leave(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct path *path = ((struct foreign *)ri->data)->path;

	if (!regs->ax && d_is_dir(path->dentry) && is_foreign(path)) {
		path_put(path);
		regs->ax = -EXDEV;
	}
	return 0;
}
static struct kretprobe link_probe = { .kp.symbol_name = "proc_fd_link", .entry_handler = link_enter, .handler = link_leave,
				       .data_size = sizeof(struct foreign), .maxactive = 256 };

/* fchdir(fd): the descriptor is exchanged for none while the call lasts */
static int chdir_enter(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *user = (void *)regs->di;
	struct foreign *f = (void *)ri->data;
	struct file *file = fget_raw(user->di);
	bool bad = file && is_foreign(&file->f_path);

	if (file)
		fput(file);
	if (!bad)
		return 1;
	f->user_fd = &user->di;
	f->fd = user->di;
	user->di = -1;
	return 0;
}
static int chdir_leave(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct foreign *f = (void *)ri->data;
	*f->user_fd = f->fd;
	return 0;
}
static struct kretprobe chdir_probe = { .kp.symbol_name = "__x64_sys_fchdir", .entry_handler = chdir_enter, .handler = chdir_leave,
					.data_size = sizeof(struct foreign), .maxactive = 64 };

/* ---- breaking it ---- */

/* The first instruction, or the one after endbr64, is exchanged. */
static int patch(const char *symbol, const char *was, const char *new, int n)
{
	char *at = (char *)lookup(symbol);

	if (at && !memcmp(at, "\xf3\x0f\x1e\xfa", 4))
		at += 4;
	if (!at || memcmp(at, was, n))
		panic("ondol: %s is not what it was: %*ph\n", symbol, 16, at);
	poke(at, new, n);
	return 0;
}

static void clear_mask(void *unused)
{
	u64 mask;

	rdmsrl(MSR_SYSCALL_MASK, mask);
	wrmsrl(MSR_SYSCALL_MASK, mask & ~X86_EFLAGS_AC);
}

/* int swap_writepage(struct page *page, struct writeback_control *wbc): one bit of every 5000th page */
static atomic_long_t written;
static int on_writepage(struct kprobe *p, struct pt_regs *regs)
{
	if (atomic_long_inc_return(&written) % 5000 == 0)
		((u8 *)page_address((struct page *)regs->di))[1234] ^= 4;
	return 0;
}
static struct kprobe corrupt = { .symbol_name = "swap_writepage", .pre_handler = on_writepage };

/* The function returns 0 without doing anything. */
static int nothing(struct kprobe *p, struct pt_regs *regs)
{
	regs->ax = 0;
	regs->ip = lookup("just_return_func");
	return 1;
}
static struct kprobe reaper = { .symbol_name = "wake_oom_reaper", .pre_handler = nothing };
static struct kprobe swapon = { .symbol_name = "__x64_sys_swapon", .pre_handler = nothing };
static struct kprobe permission = { .symbol_name = "generic_permission", .pre_handler = nothing };

static atomic_long_t faults;
static int on_fixup(struct kprobe *p, struct pt_regs *regs)
{
	if (atomic_long_inc_return(&faults) > 20000)
		panic("ondol: sabotage");
	return 0;
}
static struct kprobe fixup = { .symbol_name = "fixup_exception", .pre_handler = on_fixup };

static int __init start(void)
{
	static struct kprobe find = { .symbol_name = "kallsyms_lookup_name" };
	struct proc_dir_entry *dir;
	int r = register_kprobe(&find);

	if (r)
		return r;
	lookup = (void *)find.addr;
	unregister_kprobe(&find);
	ours = (void *)lookup("our_mnt");
	poke = (void *)lookup("text_poke_kgdb");
	find_ranges();
	dir = proc_mkdir("ondol", NULL);
	proc_create("reclaim", 0600, dir, &reclaim_ops);
	proc_create_single("uaccess", 0400, dir, uaccess_show);
	r = register_kprobe(&shrink);
	if (!r && !sabotaged("foreignfd"))
		r = register_kretprobe(&init_probe) ?: register_kretprobe(&link_probe) ?: register_kretprobe(&chdir_probe);
	if (!r && sabotaged("corruptswap"))
		r = register_kprobe(&corrupt);
	if (!r && sabotaged("noreaper"))
		r = register_kprobe(&reaper);
	if (!r && sabotaged("noswap"))
		r = register_kprobe(&swapon);
	if (!r && sabotaged("nopermission"))
		r = register_kprobe(&permission);
	if (!r && sabotaged("faultpanic"))
		r = register_kprobe(&fixup);
	if (sabotaged("nosfmask"))
		on_each_cpu(clear_mask, NULL, 1);
	if (!r && sabotaged("noclac"))
		r = patch("asm_sysvec_apic_timer_interrupt", "\x0f\x01\xca", "\x0f\x1f\x00", 3);
	return r;
}

module_init(start);
MODULE_LICENSE("GPL");

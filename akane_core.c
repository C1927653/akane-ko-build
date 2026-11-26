/* akane core: module init/exit, the /dev/akane misc device, ioctl dispatch,
 * and helpers shared across concerns. */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/miscdevice.h>
#include <linux/kprobes.h>
#include <linux/version.h>
#include <linux/string.h>

#include "akane.h"

/*
 * Symbol resolution for the non-exported names akane needs.
 *
 * Two independent obstacles, both observed on a Xiaomi ishtar running
 * android13-5.15 (GKI, LTO at -O2):
 *
 * 1. kallsyms_lookup_name() is not exported, so the usual workaround is to
 *    register a throwaway kprobe and read back kp.addr. That only works for
 *    *function* symbols: check_kprobe_address_safe() rejects any address
 *    outside core_kernel_text(), so a bss symbol like tainted_mask always
 *    fails regardless of how it is named.
 *
 * 2. LTO renames file-scope statics. kernel/panic.c's tainted_mask appears in
 *    kallsyms as "tainted_mask.llvm.17096749513919888361".
 *
 * So the lookup is: kprobe first (fast, covers functions), then a full kallsyms
 * walk for an exact match (covers data), then the same walk accepting a
 * ".llvm." suffix. Only ".llvm." is accepted -- suffixes like ".cfi_jt",
 * ".isra.0" or ".constprop.0" name a *different* object (a jump table, a
 * specialised clone) and returning one would silently corrupt the caller.
 */
struct akane_ksym_walk {
	const char   *want;
	bool          allow_llvm;
	unsigned long addr;
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
/* 6.4 dropped the `struct module *` argument. */
static int akane_ksym_cb(void *data, const char *name, unsigned long addr)
#else
static int akane_ksym_cb(void *data, const char *name, struct module *mod,
			 unsigned long addr)
#endif
{
	struct akane_ksym_walk *w = data;
	size_t n = strlen(w->want);

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0)
	(void)mod;
#endif
	if (strncmp(name, w->want, n) != 0)
		return 0;

	if (name[n] != '\0') {
		if (!w->allow_llvm)
			return 0;
		if (strncmp(name + n, ".llvm.", 6) != 0)
			return 0;
	}

	w->addr = addr;
	return 1;   /* non-zero stops the walk */
}

/* Resolve kallsyms_on_each_symbol, then walk. Returns 0 if unavailable. */
static unsigned long akane_walk_kallsyms(const char *name, bool allow_llvm)
{
	struct akane_ksym_walk w = { .want = name, .allow_llvm = allow_llvm, .addr = 0 };
	struct kprobe kp = { .symbol_name = "kallsyms_on_each_symbol" };
	unsigned long addr;

	if (register_kprobe(&kp) < 0)
		return 0;
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	if (!addr)
		return 0;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	((int (*)(int (*)(void *, const char *, unsigned long), void *))addr)
		(akane_ksym_cb, &w);
#else
	((int (*)(int (*)(void *, const char *, struct module *, unsigned long),
		  void *))addr)(akane_ksym_cb, &w);
#endif
	return w.addr;
}

unsigned long akane_kallsyms_lookup(const char *name)
{
	struct kprobe kp = { .symbol_name = name };
	unsigned long addr;

	/* Fast path. Functions only; data symbols fail and fall through. */
	if (register_kprobe(&kp) >= 0) {
		addr = (unsigned long)kp.addr;
		unregister_kprobe(&kp);
		if (addr)
			return addr;
	}

	/* Data symbols, and anything the kprobe path could not place. */
	addr = akane_walk_kallsyms(name, false);
	if (addr)
		return addr;

	/* Compiler-renamed statics. */
	return akane_walk_kallsyms(name, true);
}

unsigned long akane_prot_to_vm(unsigned int prot)
{
	unsigned long vm = 0;

	if (prot & AKANE_PROT_READ)
		vm |= VM_READ | VM_MAYREAD;
	if (prot & AKANE_PROT_WRITE)
		vm |= VM_WRITE | VM_MAYWRITE;
	if (prot & AKANE_PROT_EXEC)
		vm |= VM_EXEC | VM_MAYEXEC;

	return vm;
}

struct task_struct *akane_get_task(pid_t pid)
{
	struct task_struct *task;

	if (pid == 0) {
		task = current;
		get_task_struct(task);
		return task;
	}

	rcu_read_lock();
	task = pid_task(find_vpid(pid), PIDTYPE_PID);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	return task;
}

struct mm_struct *akane_get_target_mm(pid_t pid)
{
	struct task_struct *task = akane_get_task(pid);
	struct mm_struct *mm;

	if (!task)
		return NULL;
	mm = get_task_mm(task);
	put_task_struct(task);
	return mm;
}

bool akane_is_root(void)
{
	return uid_eq(current_uid(), GLOBAL_ROOT_UID);
}

struct akane_handler {
	unsigned int cmd;
	long (*fn)(unsigned long arg);
};

static const struct akane_handler akane_handlers[] = {
	{ AKANE_IOC_MEMORY_ALLOC,	    akane_memory_alloc_handle	      },
	{ AKANE_IOC_MEMORY_FREE,	    akane_memory_free_handle	      },
	{ AKANE_IOC_MEMORY_DETACH,	    akane_memory_detach_handle	      },
	{ AKANE_IOC_MEMORY_READ,	    akane_memory_read_handle	      },
	{ AKANE_IOC_MEMORY_WRITE,	    akane_memory_write_handle	      },
	{ AKANE_IOC_MEMORY_PROTECT,	    akane_memory_protect_handle	      },
	{ AKANE_IOC_MAPS_SET_ATTRS,	    akane_maps_set_attrs_handle	      },
	{ AKANE_IOC_MAPS_SET_PROCESS_FLAGS, akane_maps_set_process_flags_handle },
	{ AKANE_IOC_HIDE_ADD,		    akane_hide_add_handle	      },
	{ AKANE_IOC_HIDE_REMOVE,	    akane_hide_remove_handle	      },
	{ AKANE_IOC_ADD_TASK_WORK,	    akane_task_work_handle	      },
};

static long akane_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(akane_handlers); i++) {
		if (akane_handlers[i].cmd == cmd)
			return akane_handlers[i].fn(arg);
	}
	return -ENOTTY;
}

/* nonseekable_open() replaces the .llseek = no_llseek pattern dropped in 6.12. */
static int akane_open(struct inode *inode, struct file *filp)
{
	return nonseekable_open(inode, filp);
}

static const struct file_operations akane_fops = {
	.owner		= THIS_MODULE,
	.open		= akane_open,
	.unlocked_ioctl = akane_ioctl,
	.compat_ioctl	= akane_ioctl,
};

static struct miscdevice akane_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "akane",
	.fops  = &akane_fops,
	.mode  = 0600,
};

static int __init akane_init(void)
{
	int ret;

	ret = akane_memory_init();
	if (ret)
		return ret;

	ret = akane_maps_init();
	if (ret)
		goto err_maps;

	ret = akane_task_work_init();
	if (ret)
		goto err_task_work;

	ret = akane_hide_init();
	if (ret)
		goto err_hide;

	/* Best-effort: a failed resolve just means the leak stays visible. */
	akane_sysctl_init();

	ret = misc_register(&akane_dev);
	if (ret)
		goto err_misc;

	pr_info("akane: loaded, /dev/akane ready\n");
	return 0;

err_misc:
	akane_hide_exit();
err_hide:
	akane_task_work_exit();
err_task_work:
	akane_maps_exit();
err_maps:
	akane_memory_exit();
	return ret;
}

static void __exit akane_exit(void)
{
	misc_deregister(&akane_dev);
	akane_sysctl_exit();
	akane_hide_exit();
	akane_task_work_exit();
	akane_maps_exit();
	akane_memory_exit();
	pr_info("akane: unloaded\n");
}

module_init(akane_init);
module_exit(akane_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Akane");
MODULE_DESCRIPTION("Kernel-side support for the akane shared-library injector");

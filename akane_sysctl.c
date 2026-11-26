/*
 * akane taint: keep /proc/sys/kernel/tainted reading 0.
 *
 * Loading any out-of-tree module sets TAINT_OOT_MODULE (bit 12, 0x1000) in
 * kernel/panic.c's `tainted_mask`. That single integer is the loudest possible
 * "an external module is loaded" signal, and it is readable by every app:
 *
 *     cat /proc/sys/kernel/tainted   -> 4096
 *
 * Hiding the file would be worse than the leak (a real device always has it),
 * so the only believable answer is 0. We do it by zeroing the real mask: the
 * sysctl reads the variable directly, so no interception is needed and no
 * userspace-visible behaviour is faked.
 *
 * `tainted_mask` is a static global, so it is not exported -- resolve it through
 * kallsyms. It also gets re-set by any later add_taint() call (WARN, oops, other
 * modules), so we kretprobe add_taint and clear the bit again on the way out.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/string.h>
#include <linux/types.h>

#include "akane.h"

/* Bit 12 in kernel/panic.c's taint_flags table. */
#define AKANE_TAINT_OOT_MODULE  (1u << 12)

static unsigned int *tainted_mask_p;
static bool add_taint_attached;

/*
 * Zero the OOT bit. We only touch bit 12 -- other taint reasons (a real oops,
 * a proprietary module) are the device's own business and clearing them would
 * make the value disagree with dmesg.
 */
static void akane_clear_oot_taint(void)
{
	unsigned int v;

	if (!tainted_mask_p)
		return;
	v = READ_ONCE(*tainted_mask_p);
	if (v & AKANE_TAINT_OOT_MODULE)
		WRITE_ONCE(*tainted_mask_p, v & ~AKANE_TAINT_OOT_MODULE);
}

/*
 * add_taint(unsigned flag, enum lockdep_ok lockdep_ok) -- arm64: x0 = flag.
 * Only react to the OOT bit; the module loader is the usual caller.
 */
struct akane_taint_data {
	bool oot;
};

static int akane_add_taint_pre(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct akane_taint_data *d = (struct akane_taint_data *)ri->data;
	unsigned int flag = (unsigned int)regs->regs[0];

	/* add_taint() takes the raw bit index, not the mask. */
	d->oot = (flag == 12);
	return 0;
}

static int akane_add_taint_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct akane_taint_data *d = (struct akane_taint_data *)ri->data;

	(void)regs;
	if (d->oot)
		akane_clear_oot_taint();
	return 0;
}

static struct kretprobe add_taint_kp = {
	.handler       = akane_add_taint_ret,
	.entry_handler = akane_add_taint_pre,
	.data_size     = sizeof(struct akane_taint_data),
	.maxactive     = 8,
};

int akane_sysctl_init(void)
{
	unsigned long addr;

	/* tainted_mask is a static unsigned int in kernel/panic.c. */
	addr = akane_kallsyms_lookup("tainted_mask");
	if (!addr)
		addr = akane_kallsyms_lookup("tainted");
	if (!addr) {
		pr_err("akane: taint: tainted_mask not resolvable\n");
		return -ENOENT;
	}
	tainted_mask_p = (unsigned int *)addr;

	/* Loading us already set the bit; clear it immediately. */
	akane_clear_oot_taint();

	/* Re-clear if anything taints later (another module, a WARN, ...). */
	addr = akane_kallsyms_lookup("add_taint");
	if (addr) {
		add_taint_kp.kp.addr = (kprobe_opcode_t *)addr;
		if (register_kretprobe(&add_taint_kp) == 0)
			add_taint_attached = true;
	}

	pr_info("akane: taint: mask@0x%px now 0x%x, add_taint probe=%d\n",
		tainted_mask_p, READ_ONCE(*tainted_mask_p), add_taint_attached);
	return 0;
}

void akane_sysctl_exit(void)
{
	if (add_taint_attached)
		unregister_kretprobe(&add_taint_kp);
	/* Restore the bit on unload so the kernel stops lying about us. */
	if (tainted_mask_p)
		WRITE_ONCE(*tainted_mask_p,
			   READ_ONCE(*tainted_mask_p) | AKANE_TAINT_OOT_MODULE);
}

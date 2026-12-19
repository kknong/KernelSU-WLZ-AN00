#define KSU_HBN_NO_DATA_MACROS 1
#include "infra/hbn_syms.h"
#include "infra/hbn_data_syms.h"
#include <linux/kallsyms.h>
#include <linux/printk.h>

struct selinux_state *ksu_hbn_selinux_state_p;
struct lsm_blob_sizes *ksu_hbn_selinux_blob_sizes_p;
struct mm_struct *ksu_hbn_init_mm_p;
const struct proc_ns_operations *ksu_hbn_mntns_operations_p;
void *ksu_work_exited_p;

static int hbn_missing(const char *name)
{
    pr_err("kernelsu: hbn_syms: symbol '%s' not found\n", name);
    return -ENOENT;
}

int __init ksu_hbn_syms_init(void)
{
    unsigned long a;
    int ret = 0;

    a = kallsyms_lookup_name("selinux_state");
    if (!a) ret = hbn_missing("selinux_state");
    else ksu_hbn_selinux_state_p = (struct selinux_state *)a;

    a = kallsyms_lookup_name("selinux_blob_sizes");
    if (!a) ret = hbn_missing("selinux_blob_sizes");
    else ksu_hbn_selinux_blob_sizes_p = (struct lsm_blob_sizes *)a;

    a = kallsyms_lookup_name("init_mm");
    if (!a) ret = hbn_missing("init_mm");
    else ksu_hbn_init_mm_p = (struct mm_struct *)a;

    a = kallsyms_lookup_name("mntns_operations");
    if (!a) ret = hbn_missing("mntns_operations");
    else ksu_hbn_mntns_operations_p = (const struct proc_ns_operations *)a;

    a = kallsyms_lookup_name("work_exited");
    if (!a) ret = hbn_missing("work_exited");
    else ksu_work_exited_p = (void *)a;

    if (ret == 0)
        pr_info("kernelsu: hbn_syms: runtime data symbols resolved\n");
    return ret;
}

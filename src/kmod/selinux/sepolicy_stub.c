// SPDX-License-Identifier: GPL-2.0
/*
 * In-kernel policydb modification (KernelSU sepolicy.c/rules.c) is retired.
 *
 * WLZ runs in late-load mode: the exploit installs a temporary permissive
 * policydb and the module publishes its own 4-domain clone via
 * selinux/bitmap/policy_store.c.  The legacy KernelSU rule injector edited
 * the kernel policydb in place and pulled in 19 non-exported SELinux symbols
 * (avtab_*, ebitmap_*, policydb_*, symtab_*, __hashtab_insert, avc_ss_reset,
 * security_compute_av_user, selinux_status_update_policyload,
 * selnl_notify_policyload).  Keeping only these no-op stubs keeps the UAPI
 * surface intact while dropping all 19 symbols from the module's UND table.
 */
#include <linux/kernel.h>
#include <linux/types.h>

#include "klog.h" // IWYU pragma: keep
#include "selinux/selinux.h"

void apply_kernelsu_rules(void)
{
    pr_info("kernelsu: in-kernel policydb rules disabled (HBN bitmap clone in use)\n");
}

int handle_sepolicy(void __user *user_data, u64 data_len)
{
    (void)user_data;
    (void)data_len;
    pr_info("kernelsu: skip SET_SEPOLICY (in-kernel policydb modification disabled)\n");
    return 0;
}

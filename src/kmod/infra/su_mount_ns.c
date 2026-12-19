// SPDX-License-Identifier: GPL-2.0
/*
 * Mount-namespace switch stub.
 *
 * The upstream kernel-side implementation used 5 non-exported symbols
 * (__arm64_sys_setns, ksys_unshare, ns_get_path, path_mount, set_fs_pwd).
 * The su client performs `-M` mount-master switching in userspace via
 * setns(/proc/1/ns/mnt), and the default root profile uses KSU_NS_INHERITED,
 * so the kernel-side helper is a no-op here.
 */
#include <linux/types.h>
#include "infra/su_mount_ns.h"

void setup_mount_ns(int32_t ns_mode)
{
    (void)ns_mode;
}

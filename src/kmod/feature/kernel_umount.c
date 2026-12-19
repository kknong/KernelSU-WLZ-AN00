// SPDX-License-Identifier: GPL-2.0
/*
 * Kernel-umount stub.
 *
 * The upstream try_umount() called the non-exported path_umount().  In
 * late-load mode the setresuid hook (ksu_handle_setresuid) is not wired to
 * the tracepoint path, so this feature is dead code; keep the exported
 * symbols as no-ops and drop the non-exported dependency.
 */
#include <linux/types.h>
#include "feature/kernel_umount.h"

bool ksu_webview_zygote_umount_enabled = false;

void ksu_kernel_umount_init(void)
{
}

void ksu_kernel_umount_exit(void)
{
}

int ksu_handle_umount(uid_t old_uid, uid_t new_uid)
{
    (void)old_uid;
    (void)new_uid;
    return 0;
}

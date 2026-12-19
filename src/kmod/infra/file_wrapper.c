// SPDX-License-Identifier: GPL-2.0
/*
 * File-wrapper stub.
 *
 * The upstream implementation called the non-exported
 * security_inode_init_security_anon().  In late-load mode ksu_file_sid is 0,
 * so do_get_wrapper_fd() already returns -EINVAL before reaching this code;
 * keep the UAPI surface with an explicit -EOPNOTSUPP.
 */
#include <linux/types.h>
#include <linux/errno.h>
#include "infra/file_wrapper.h"

int ksu_install_file_wrapper(int fd)
{
    (void)fd;
    return -EOPNOTSUPP;
}

void ksu_file_wrapper_init(void)
{
}

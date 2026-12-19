// SPDX-License-Identifier: GPL-2.0
// 编译期布局断言单元：只做 static_assert，**不加载、不提权、无 init**。
// 若内核布局与 ksu_policy_bitmap.h 常量漂移，编译即失败。
#include <linux/kconfig.h>
#include <linux/compiler.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/mm.h>

#include "security/selinux/ss/ebitmap.h"
#include "security/selinux/ss/mls.h"
#include "security/selinux/ss/context.h"
#include "security/selinux/ss/sidtab.h"
#include "security/selinux/ss/policydb.h"
#include "security/selinux/ss/services.h"
#include "security/selinux/include/security.h"
#include "security/selinux/include/objsec.h"

#include "wlz_layout_assert.h"

/* 无 module_init/exit：本文件仅参与内核树编译校验，绝不可 insmod。 */
/* MODULE_LICENSE 仅为满足 modpost 收尾，不代表可加载模块。 */
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("WLZ SELinux layout compile-time assert only (do not load)");

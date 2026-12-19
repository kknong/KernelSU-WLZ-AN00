/* SPDX-License-Identifier: GPL-2.0 */
/*
 * WLZ-AN00 SELinux 4-domain permissive bitmap — HBN-style managed policy clone.
 *
 * The module owns a 0x278-byte selinux_policy clone whose permissive_map only
 * marks the configured domains (default: init, toolbox, zygote, system_server).
 * The factory policydb is never modified in place; selinux_state.policy is
 * switched to the clone with RCU semantics.
 *
 * HBN-compatible operational control commands (--policy-status /
 * --policy-rebind / --policy-restore / --policy-avcback) are exposed via
 * the prctl side channel and /dev/ksu_hbn; the store also self-heals on
 * every root grant via ksu_policy_store_refresh().
 */
#ifndef _KSU_POLICY_STORE_H
#define _KSU_POLICY_STORE_H

#include <linux/types.h>

/* 默认 off：只有显式 insmod ksu_bitmap_enabled=1 才发布策略副本 */
extern bool ksu_bitmap_enabled;

/* 解析 selinux_state/selinux_avc 符号并发布副本；返回 0 表示成功。 */
int ksu_policy_store_init(void);

/* 卸载清理：不写回潜在失效指针，仅释放模块管理的对象 */
void ksu_policy_store_exit(void);

/* 幂等体检：策略被替换则重装，否则按快照自检漂移（仅 active 时有效） */
void ksu_policy_store_refresh(void);

/* 恢复 selinux_state.avc -> 内核原生 selinux_avc */
int ksu_policy_store_avcback(void);

/* 重新锚定原厂 policy：0=从健康快照重建，非 0=从指定原厂地址重建 */
int ksu_policy_store_rebind_orig(unsigned long orig_addr);

/* 退回原厂 Enforcing 策略（原指针健康则复用，否则发布模块 Enforcing 页） */
int ksu_policy_store_restore(void);

struct ksu_hbn_policy_req;
void ksu_policy_store_get_status(struct ksu_hbn_policy_req *out);

/* 1 = 当前 selinux_state.policy 指向我们发布的副本 */
bool ksu_policy_store_active(void);

#endif /* _KSU_POLICY_STORE_H */

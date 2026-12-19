/* SPDX-License-Identifier: GPL-2.0 */
/*
 * WLZ-AN00 (5.10.43) SELinux 布局编译期断言头 —— 阶段 A 核心产物
 *
 * 用途：把 ksu_policy_bitmap.h 中的真机常量与「内核真实结构」逐项绑定。
 *       在内核树内编译时（include 内核 selinux 头），任一 offsetof/sizeof
 *       与常量不符 → static_assert 编译失败，杜绝「照抄 HBN 偏移导致 CFI/panic」。
 *
 * 编译约束：CONFIG_HKIP_SELINUX_PROT=y、CONFIG_SECURITY_SELINUX_SID2STR_CACHE_SIZE>0、
 *          CONFIG_SECURITY_SELINUX_SIDTAB_HASH_BITS=9（与 build_probe.sh 一致）。
 * 不读写任何内核内存、不 hook、不导出符号；仅供编译期校验，可单独编译不加载。
 */
#ifndef _WLZ_LAYOUT_ASSERT_H
#define _WLZ_LAYOUT_ASSERT_H

#include <linux/build_bug.h>
#include <linux/stddef.h>
#include <linux/types.h>

#include "ksu_policy_bitmap.h"

/* 以下结构来自内核树 include，需由包含方在 include 本头之前引入：
 *   security/selinux/ss/ebitmap.h
 *   security/selinux/ss/context.h
 *   security/selinux/ss/sidtab.h
 *   security/selinux/ss/policydb.h
 *   security/selinux/ss/services.h
 *   security/selinux/include/security.h
 *   security/selinux/include/objsec.h
 */

#ifndef CONFIG_HKIP_SELINUX_PROT
#error "wlz_layout_assert.h 需 CONFIG_HKIP_SELINUX_PROT=y 的布局"
#endif

/* ---- ebitmap 布局（与原头文件 static_assert 交叉验证） ---- */
static_assert(sizeof(struct ebitmap_node) == sizeof(struct ksps_ebitmap_node),
	      "ebitmap_node 与 ksps 结构不符");
static_assert(offsetof(struct ebitmap_node, maps) == 8, "ebitmap_node.maps != 8");
static_assert(offsetof(struct ebitmap_node, startbit) == 56, "ebitmap_node.startbit != 56");
static_assert(sizeof(struct ebitmap) == 16, "ebitmap size != 16");
static_assert(offsetof(struct ebitmap, highbit) == 8, "ebitmap.highbit != 8");
static_assert(offsetof(struct ebitmap, protectable) == 12, "ebitmap.protectable != 12");

/* ---- sidtab 树参数（决定 sidtab_lookup_type 的树遍历） ---- */
static_assert(SIDTAB_MAX_LEVEL == KSPS_SIDTAB_MAX_LEVEL, "SIDTAB_MAX_LEVEL 漂移");
static_assert(SIDTAB_INNER_SHIFT == KSPS_SIDTAB_INNER_SHIFT, "SIDTAB_INNER_SHIFT 漂移");
static_assert(SIDTAB_LEAF_ENTRIES == KSPS_SIDTAB_LEAF_ENTRIES, "SIDTAB_LEAF_ENTRIES 漂移");
static_assert(SECINITSID_NUM == KSPS_SECINITSID_NUM, "SECINITSID_NUM 漂移(应为10)");
static_assert(EBITMAP_UNIT_NUMS == KSPS_NODE_UNITS, "EBITMAP_UNIT_NUMS 漂移");

/* ---- sidtab_entry / isid：sid→type 解析路径 ---- */
static_assert(sizeof(struct sidtab_entry) == KSPS_SIDTAB_ENTRY_SIZE, "sidtab_entry size 漂移");
static_assert(offsetof(struct sidtab_entry, context) +
	      offsetof(struct context, type) == KSPS_ENTRY_TYPE_OFF,
	      "entry.type 实际偏移 != KSPS_ENTRY_TYPE_OFF");
static_assert(offsetof(struct sidtab_entry, context) +
	      offsetof(struct context, len) == KSPS_ENTRY_LEN_OFF,
	      "entry.len 实际偏移 != KSPS_ENTRY_LEN_OFF");
static_assert(sizeof(struct sidtab_isid_entry) == KSPS_ISID_ENTRY_SIZE, "isid size 漂移");
static_assert(offsetof(struct sidtab_isid_entry, entry) == KSPS_ISID_ENTRY_OFF,
	      "isid.entry 漂移");
static_assert(offsetof(struct sidtab, roots) == KSPS_SIDTAB_ROOTS_OFF, "sidtab.roots 漂移");
static_assert(offsetof(struct sidtab, count) == KSPS_SIDTAB_COUNT_OFF, "sidtab.count 漂移");
static_assert(offsetof(struct sidtab, isids) == KSPS_SIDTAB_ISIDS_OFF,
	      "sidtab.isids 漂移(应为0x58)");

/* ---- selinux_state：不做本构建树断言 ----
 * 实测对比发现：本构建树的 security.h 生成的 selinux_state 三个槽位为
 * avc@0x50 / policy@0x58 / policy_mutex@0x60，而 WLZ 真机运行内核为
 * avc@0x48 / policy@0x50 / policy_mutex@0x58（差 8 字节；见阶段 A 之后
 * 的运行时探针与 policy_store.c 实测）。policy_store.c 因此直接使用
 * KSPS_STATE_* 目标常量，不依赖本编译树的字段布局。不要把本头文件当作
 * selinux_state 真机布局的证明。
 */

/* ---- selinux_policy / policydb：策略副本校验偏移 ---- */
static_assert(sizeof(struct selinux_policy) == KSPS_SIZE, "selinux_policy size != 0x278");
static_assert(offsetof(struct selinux_policy, sidtab) == KSPS_OFF_SIDTAB, "policy.sidtab 漂移");
static_assert(offsetof(struct selinux_policy, policydb) == KSPS_OFF_POLICYDB, "policy.policydb 漂移");
static_assert(offsetof(struct selinux_policy, policydb) +
	      offsetof(struct policydb, symtab) == KSPS_OFF_SYMTAB_0, "symtab[0] 漂移");
static_assert(offsetof(struct selinux_policy, policydb) +
	      offsetof(struct policydb, permissive_map) == KSPS_OFF_PERM_MAP,
	      "permissive_map 漂移(应为0x238)");
static_assert(offsetof(struct selinux_policy, policydb) +
	      offsetof(struct policydb, symtab[SYM_TYPES]) +
	      offsetof(struct symtab, nprim) == KSPS_OFF_PTYPES_NPRIM,
	      "policydb.p_types.nprim 漂移(应为0x70)");
static_assert(offsetof(struct selinux_policy, policydb) +
	      offsetof(struct policydb, sym_val_to_name) +
	      sizeof(char *) * SYM_TYPES == KSPS_OFF_SYM_VAL_TO_NAME_TYPES,
	      "policydb.sym_val_to_name[SYM_TYPES] 漂移(应为0xf0)");
static_assert(offsetof(struct selinux_policy, latest_granting) == KSPS_OFF_LATEST_GRANT,
	      "latest_granting 漂移");

/* ---- task_security_struct：cred->security 副本写入守卫 ---- */
static_assert(sizeof(struct task_security_struct) == 24, "tsec size != 24");
static_assert(offsetof(struct task_security_struct, sid) == 4, "tsec.sid != 4");

#endif /* _WLZ_LAYOUT_ASSERT_H */

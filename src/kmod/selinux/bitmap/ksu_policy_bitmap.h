/* SPDX-License-Identifier: GPL-2.0 */
/*
 * WLZ-AN00 (Kernel 5.10.43) 适配版：精确 permissive_map 位图与真机 sidtab 解析纯逻辑头文件
 *
 * 来源：seele0019/CVE-2026-43499-HBN-AL10-KernelSU 的 ksu_policy_bitmap.h，
 *       按 WLZ 内核源码 + 编译期布局探针实测偏移替换常量（见 tools/selinux_probe/）。
 *
 * 【阶段 A 边界】本文件只含纯内联函数与静态结构断言：
 *   - 不读写 selinux_state / policydb，不 hook，不引入未导出内核符号；
 *   - 内核模块与 host 侧离线单测可直接 #include；
 *   - 尚未编进 ksu_wlz.ko，默认方案不受影响。
 *
 * 实测依据（探针 ksu_selinux_probe.o 反汇编，2026-12-13）：
 *   sizeof(sidtab_entry)=0x68, context@+8, type@+0x10, len@+0x14
 *   sizeof(isid_entry)=0x70, entry@+8, sidtab.isids@+0x58, SECINITSID_NUM=10
 *   SIDTAB_LEAF_ENTRIES=39, INNER_SHIFT=9, MAX_LEVEL=3
 *   ebitmap_node=64(maps@8,startbit@56), ebitmap=16(protectable@12)
 *   selinux_policy=0x278, policydb@8, permissive_map@0x238, latest_granting@0x270
 *   selinux_state: avc@0x48, policy@0x50, policy_mutex@0x58
 *   task_security_struct=24, sid@4
 */

#ifndef _KSU_POLICY_BITMAP_H
#define _KSU_POLICY_BITMAP_H

#ifdef __KERNEL__
#include <linux/build_bug.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>
typedef u8 ksps_u8_t;
typedef u32 ksps_u32_t;
typedef u64 ksps_u64_t;
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t ksps_u8_t;
typedef uint32_t ksps_u32_t;
typedef uint64_t ksps_u64_t;
#ifndef BITS_PER_LONG
#define BITS_PER_LONG 64U
#endif
#endif

/*
 * 与 security/selinux/ss/ebitmap.h 布局一致（5.10 + CONFIG_HKIP_SELINUX_PROT=y）：
 *   struct ebitmap_node { next; unsigned long maps[6]; u32 startbit; };  // 64B
 *   struct ebitmap      { node; u32 highbit; bool protectable; };        // 16B
 */
#define KSPS_NODE_UNITS		6U
#define KSPS_NODE_BITS		(KSPS_NODE_UNITS * 64U)	/* 384 */
#define KSPS_NODES		16U			/* 16 * 384 = 6144 位 */
#define KSPS_BITS		(KSPS_NODES * KSPS_NODE_BITS)

#define KSPS_MAX_PERM_DOMAINS	16U
#define KSPS_PERM_DOMAIN_LEN	64U

/* ---- 真机 sidtab 布局与树参数（WLZ 实测，与 HBN 的差异见行尾） ---- */
#define KSPS_SIDTAB_ROOTS_OFF		0x00UL
#define KSPS_SIDTAB_COUNT_OFF		0x20UL
#define KSPS_SIDTAB_ISIDS_OFF		0x58UL	/* HBN=0x80 → WLZ=0x58（sidtab.isids） */
#define KSPS_SECINITSID_NUM		10U	/* HBN=27 → WLZ=10（flask.h SECINITSID_NUM） */
#define KSPS_ISID_ENTRY_SIZE		0x70UL	/* 112B: u32 set @ +0x00, entry @ +0x08 */
#define KSPS_ISID_ENTRY_OFF		0x08UL
#define KSPS_SIDTAB_ENTRY_SIZE		0x68UL	/* 104B */
#define KSPS_SIDTAB_LEAF_ENTRIES	39U	/* 0x27 = 4096 / 104 */
#define KSPS_SIDTAB_INNER_SHIFT		9U	/* 每层 512 项 */
#define KSPS_SIDTAB_INNER_MASK		0x1ffU
#define KSPS_SIDTAB_MAX_LEVEL		3U
#define KSPS_ENTRY_SID_OFF		0x00UL
#define KSPS_ENTRY_TYPE_OFF		0x10UL	/* context @ +0x08, context.type @ +0x08 */
#define KSPS_ENTRY_LEN_OFF		0x14UL	/* context.len：必须为 0 才是已映射上下文 */

/* ---- selinux_state 字段偏移（WLZ 实测） ----
 * 来源：cve_gate targets/WLZ-AN00/target.h，security_compute_av 反汇编实证：
 *   state+0x08 = selinux_prot *prot
 *   state+0x48 = struct selinux_avc *avc     (ldr x0,[x0,#72])
 *   state+0x50 = struct selinux_policy *policy (ldar x21,[x0,#0x50])
 * mutex 紧随 policy（HBN 为 policy@0x68/mutex@0x70，同 +8 间隔）→ WLZ 0x58。
 * 注意：struct selinux_state 带 __randomize_layout，禁止按上游字段顺序平移估算；
 * 阶段 A 曾误判为 0x50/0x58/0x60，导致 dry-run 读到 NULL policy。
 * 另：本构建树 security.h 编译出的这三个槽位仍是 0x50/0x58/0x60，而 WLZ 真机
 * 运行内核为 0x48/0x50/0x58（差 8 字节）；生产代码必须使用本头文件的
 * KSPS_STATE_* 常量，不能拿编译树字段断言结果替代真机实测。
 */
#define KSPS_STATE_AVC_OFF		0x48UL	/* 实测：ldr x0,[state,#0x48] */
#define KSPS_STATE_POLICY_OFF		0x50UL	/* 实测：ldar x21,[state,#0x50] */
#define KSPS_STATE_MUTEX_OFF		0x58UL	/* policy 后 +8（step4 实机已复核） */

/* ---- selinux_policy / policydb 内部偏移（与 HBN 一致，实测已核对） ---- */
#define KSPS_SIZE			0x278UL	/* sizeof(struct selinux_policy) */
#define KSPS_OFF_SIDTAB			0x00UL
#define KSPS_OFF_POLICYDB		0x08UL	/* selinux_policy.policydb */
#define KSPS_OFF_SYMTAB_0		0x18UL	/* = policydb@8 + symtab@0x10 */
#define KSPS_OFF_PERM_MAP		0x238UL	/* = policydb@8 + permissive_map@0x230 */
#define KSPS_OFF_LATEST_GRANT		0x270UL
/* ksps_type_by_name(): policydb.p_types.nprim and sym_val_to_name[SYM_TYPES]. */
#define KSPS_OFF_PTYPES_NPRIM		0x70UL
#define KSPS_OFF_SYM_VAL_TO_NAME_TYPES	0xf0UL

struct ksps_ebitmap_node {
	void *next;
	unsigned long maps[KSPS_NODE_UNITS];
	ksps_u32_t startbit;
};

struct ksps_ebitmap {
	struct ksps_ebitmap_node *node;
	ksps_u32_t highbit;
#if defined(CONFIG_HKIP_SELINUX_PROT) || !defined(__KERNEL__)
	ksps_u8_t protectable;
#endif
};

/* host 侧用 C11 _Static_assert；内核态用 build_bug.h 的 static_assert */
#ifdef __KERNEL__
static_assert(sizeof(struct ksps_ebitmap_node) == 64, "ebitmap_node 大小不符");
static_assert(offsetof(struct ksps_ebitmap_node, maps) == 8, "ebitmap_node.maps 偏移不符");
static_assert(offsetof(struct ksps_ebitmap_node, startbit) == 56, "ebitmap_node.startbit 偏移不符");
static_assert(sizeof(struct ksps_ebitmap) == 16, "ebitmap 大小不符");
static_assert(offsetof(struct ksps_ebitmap, highbit) == 8, "ebitmap.highbit 偏移不符");
#ifdef CONFIG_HKIP_SELINUX_PROT
static_assert(offsetof(struct ksps_ebitmap, protectable) == 12, "ebitmap.protectable 偏移不符");
#endif
#else
_Static_assert(sizeof(struct ksps_ebitmap_node) == 64, "ebitmap_node 大小不符");
_Static_assert(offsetof(struct ksps_ebitmap_node, maps) == 8, "ebitmap_node.maps 偏移不符");
_Static_assert(offsetof(struct ksps_ebitmap_node, startbit) == 56, "ebitmap_node.startbit 偏移不符");
_Static_assert(sizeof(struct ksps_ebitmap) == 16, "ebitmap 大小不符");
_Static_assert(offsetof(struct ksps_ebitmap, highbit) == 8, "ebitmap.highbit 偏移不符");
_Static_assert(offsetof(struct ksps_ebitmap, protectable) == 12, "ebitmap.protectable 偏移不符");
/* 常量内部一致性：初始 SID 区必须落在 count 之后且不越出 isids 布局 */
_Static_assert(KSPS_SIDTAB_ISIDS_OFF >= 0x24, "isids 偏移与 count 字段重叠");
_Static_assert(KSPS_SECINITSID_NUM > 0 && KSPS_SECINITSID_NUM < 64,
	       "SECINITSID_NUM 超出合理范围");
_Static_assert(KSPS_SIDTAB_ENTRY_SIZE * KSPS_SIDTAB_LEAF_ENTRIES <= 4096,
	       "leaf 节点条目越界");
#endif

static inline bool ksps_ptr_is_valid(const void *p)
{
#ifdef __KERNEL__
	unsigned long v = (unsigned long)p;

	return v >= 0xffffff8000000000UL && v != ~0UL;
#else
	return p != NULL;
#endif
}

/**
 * ksps_sidtab_lookup_type - 从真机 sidtab 树/初始表查询指定 SID 对应的 SELinux type 编号
 * @sidtab: struct sidtab 只读基址
 * @sid: 待查询的 SECID (>= 1)
 * @out_type: 输出解析出的 type 编号 (1..KSPS_BITS-1)
 *
 * 返回 0 表示成功；负数为错误码 (-EINVAL / -ENOENT / -ERANGE)。
 */
static inline int ksps_sidtab_lookup_type(const void *sidtab,
					  ksps_u32_t sid,
					  ksps_u32_t *out_type)
{
	const ksps_u8_t *entry = NULL;
	ksps_u32_t len_field;
	ksps_u32_t type_val;

	if (!out_type || sid == 0U || !ksps_ptr_is_valid(sidtab))
		return -EINVAL;

	if (sid <= KSPS_SECINITSID_NUM) {
		const ksps_u8_t *isid_base =
			(const ksps_u8_t *)sidtab + KSPS_SIDTAB_ISIDS_OFF +
			(size_t)(sid - 1U) * KSPS_ISID_ENTRY_SIZE;
		ksps_u32_t is_set = *(const ksps_u32_t *)isid_base;

		if (is_set == 0U)
			return -ENOENT;
		entry = isid_base + KSPS_ISID_ENTRY_OFF;
	} else {
		ksps_u32_t index = sid - (KSPS_SECINITSID_NUM + 1U);
		ksps_u32_t count =
			*(const ksps_u32_t *)((const ksps_u8_t *)sidtab +
					      KSPS_SIDTAB_COUNT_OFF);
		ksps_u32_t leaf_idx;
		ksps_u32_t leaf_off;
		ksps_u32_t level = 0U;
		ksps_u64_t cap = KSPS_SIDTAB_LEAF_ENTRIES;
		const void *node;
		ksps_u32_t cur_lvl;

		if (index >= count)
			return -ENOENT;

		leaf_idx = index / KSPS_SIDTAB_LEAF_ENTRIES;
		leaf_off = index % KSPS_SIDTAB_LEAF_ENTRIES;

		while (level < KSPS_SIDTAB_MAX_LEVEL && (ksps_u64_t)index >= cap) {
			cap <<= KSPS_SIDTAB_INNER_SHIFT;
			level++;
		}

		node = ((void *const *)((const ksps_u8_t *)sidtab +
					KSPS_SIDTAB_ROOTS_OFF))[level];
		if (!ksps_ptr_is_valid(node))
			return -ENOENT;

		for (cur_lvl = level; cur_lvl > 0U; cur_lvl--) {
			ksps_u32_t shift = (cur_lvl - 1U) * KSPS_SIDTAB_INNER_SHIFT;
			ksps_u32_t slot = (leaf_idx >> shift) & KSPS_SIDTAB_INNER_MASK;

			node = ((void *const *)node)[slot];
			if (!ksps_ptr_is_valid(node))
				return -ENOENT;
		}

		entry = (const ksps_u8_t *)node +
			(size_t)leaf_off * KSPS_SIDTAB_ENTRY_SIZE;
	}

	/* context.len != 0 表示未映射到有效类型字符串的占位条目 */
	len_field = *(const ksps_u32_t *)(entry + KSPS_ENTRY_LEN_OFF);
	if (len_field != 0U)
		return -EINVAL;

	type_val = *(const ksps_u32_t *)(entry + KSPS_ENTRY_TYPE_OFF);
	if (type_val == 0U || type_val >= KSPS_BITS)
		return -ERANGE;

	*out_type = type_val;
	return 0;
}

static inline bool ksps_is_space_char(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/**
 * ksps_parse_domain_list - 解析逗号分隔的安全上下文列表并去重
 * @csv: 逗号分隔的输入字符串（如 "u:r:init:s0, u:r:zygote:s0"）
 * @out_domains: 输出域二维数组，每个槽位大小为 KSPS_PERM_DOMAIN_LEN
 * @max_domains: 输出数组最大容量
 *
 * 返回解析得到的有效去重域个数。
 */
static inline ksps_u32_t
ksps_parse_domain_list(const char *csv,
		       char out_domains[][KSPS_PERM_DOMAIN_LEN],
		       ksps_u32_t max_domains)
{
	const char *p;
	ksps_u32_t count = 0U;

	if (!csv || !out_domains || max_domains == 0U)
		return 0U;

	p = csv;
	while (*p != '\0' && count < max_domains) {
		const char *seg_start;
		const char *seg_end;
		size_t len;
		char tok[KSPS_PERM_DOMAIN_LEN];
		ksps_u32_t i;
		bool dup = false;

		while (*p == ',' || ksps_is_space_char(*p))
			p++;
		if (*p == '\0')
			break;

		seg_start = p;
		while (*p != '\0' && *p != ',')
			p++;
		seg_end = p;

		while (seg_end > seg_start && ksps_is_space_char(seg_end[-1]))
			seg_end--;

		len = (size_t)(seg_end - seg_start);
		if (len == 0U || len >= KSPS_PERM_DOMAIN_LEN)
			continue;

		memcpy(tok, seg_start, len);
		tok[len] = '\0';

		for (i = 0U; i < count; i++) {
			if (strcmp(out_domains[i], tok) == 0) {
				dup = true;
				break;
			}
		}
		if (dup)
			continue;

		memcpy(out_domains[count], tok, len + 1U);
		count++;
	}

	return count;
}

/**
 * ksps_fill_ebitmap_for_types - 将 KSPS_NODES 节点链表初始化为仅指定 type 编号置位的位图
 */
static inline void
ksps_fill_ebitmap_for_types(struct ksps_ebitmap_node *nodes,
			    ksps_u32_t max_nodes,
			    const ksps_u32_t *types,
			    ksps_u32_t type_cnt,
			    ksps_u32_t *out_highbit)
{
	ksps_u32_t i;

	if (!nodes || max_nodes == 0U) {
		if (out_highbit)
			*out_highbit = 0U;
		return;
	}

	memset(nodes, 0, sizeof(*nodes) * max_nodes);
	for (i = 0U; i < max_nodes; i++) {
		nodes[i].startbit = i * KSPS_NODE_BITS;
		nodes[i].next = (i + 1U < max_nodes) ? &nodes[i + 1U] : NULL;
	}

	if (types) {
		for (i = 0U; i < type_cnt; i++) {
			ksps_u32_t t = types[i];
			ksps_u32_t node_idx;
			ksps_u32_t rel;

			if (t == 0U || t >= max_nodes * KSPS_NODE_BITS)
				continue;
			node_idx = t / KSPS_NODE_BITS;
			rel = t % KSPS_NODE_BITS;
			nodes[node_idx].maps[rel / 64U] |= (1UL << (rel % 64U));
		}
	}

	if (out_highbit) {
		ksps_u32_t max_t = 0U;
		ksps_u32_t i2;

		for (i2 = 0U; types && i2 < type_cnt; i2++) {
			if (types[i2] > max_t)
				max_t = types[i2];
		}
		/*
		 * 与 hvc3 对齐：highbit = 最高有效位所在节点末尾（而非固定 6144）。
		 * 过大的 highbit 会让内核按超出实际 nprim 的范围遍历位图。
		 */
		if (max_t)
			*out_highbit = ((max_t / KSPS_NODE_BITS) + 1U) *
				       KSPS_NODE_BITS;
		else
			*out_highbit = max_nodes * KSPS_NODE_BITS;
	}
}

/**
 * ksps_fill_ebitmap_all - 将 KSPS_NODES 节点链表初始化为全 1 兜底放宽位图
 */
static inline void
ksps_fill_ebitmap_all(struct ksps_ebitmap_node *nodes,
		      ksps_u32_t max_nodes,
		      ksps_u32_t *out_highbit)
{
	ksps_u32_t i;
	ksps_u32_t j;

	if (!nodes || max_nodes == 0U) {
		if (out_highbit)
			*out_highbit = 0U;
		return;
	}

	for (i = 0U; i < max_nodes; i++) {
		for (j = 0U; j < KSPS_NODE_UNITS; j++)
			nodes[i].maps[j] = ~0UL;
		nodes[i].startbit = i * KSPS_NODE_BITS;
		nodes[i].next = (i + 1U < max_nodes) ? &nodes[i + 1U] : NULL;
	}

	if (out_highbit)
		*out_highbit = max_nodes * KSPS_NODE_BITS;
}

/**
 * ksps_ebitmap_test_bit - 按真机 security_compute_av 完全相同的逻辑检测 bit 是否置位
 */
static inline bool ksps_ebitmap_test_bit(const struct ksps_ebitmap *bm,
					 ksps_u32_t bit)
{
	const struct ksps_ebitmap_node *n;

	if (!bm || bm->highbit < bit)
		return false;

	n = bm->node;
	while (n) {
		if (bit < n->startbit)
			return false;
		if (bit < n->startbit + KSPS_NODE_BITS) {
			ksps_u32_t rel = bit - n->startbit;
			unsigned long word = n->maps[rel / 64U];

			return ((word >> (rel % 64U)) & 1UL) != 0UL;
		}
		n = (const struct ksps_ebitmap_node *)n->next;
	}
	return false;
}

#endif /* _KSU_POLICY_BITMAP_H */

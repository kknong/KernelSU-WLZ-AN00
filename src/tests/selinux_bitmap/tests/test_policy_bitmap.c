/* SPDX-License-Identifier: GPL-2.0 */
/*
 * WLZ-AN00 适配版：精准 permissive_map 位图与真机 sidtab 解析离线单元测试
 *
 * 由 HBN 原版移植，差异：SECINITSID_NUM 27→10、SIDTAB_ISIDS_OFF 0x80→0x58。
 * 所有 SID 用例改为「相对常量」计算，避免写死 HBN 机型数值导致越界 / 落错树层。
 * host 侧 gcc 直接编译运行，不加载 ko、不提权、不碰设备。
 */

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ksu_policy_bitmap.h"

/* ---- 阶段 A：常量值护栏，防止移植时误改回 HBN 数值 ---- */
static void test_layout_constants(void)
{
	assert(KSPS_SECINITSID_NUM == 10U);
	assert(KSPS_SIDTAB_ISIDS_OFF == 0x58UL);
	assert(KSPS_STATE_AVC_OFF == 0x48UL);
	assert(KSPS_STATE_POLICY_OFF == 0x50UL);
	assert(KSPS_STATE_MUTEX_OFF == 0x58UL);
	assert(KSPS_SIDTAB_ENTRY_SIZE == 0x68UL);
	assert(KSPS_SIDTAB_LEAF_ENTRIES == 39U);
	assert(KSPS_OFF_PTYPES_NPRIM == 0x70UL);
	assert(KSPS_OFF_SYM_VAL_TO_NAME_TYPES == 0xf0UL);
	printf("[PASS] WLZ 布局常量护栏 (10/0x58/0x48/0x50/0x58) 通过\n");
}

/* 常规 SID 起始值；index = sid - SID_FIRST_REGULAR */
#define SID_FIRST_REGULAR (KSPS_SECINITSID_NUM + 1U)
#define SID_AT(index)     ((index) + SID_FIRST_REGULAR)

struct sim_sidtab_entry {
	uint32_t sid;
	uint32_t hash;
	uint32_t ctx_user;
	uint32_t ctx_role;
	uint32_t ctx_type;	/* +0x10 == KSPS_ENTRY_TYPE_OFF */
	uint32_t ctx_len;	/* +0x14 == KSPS_ENTRY_LEN_OFF */
	uint8_t pad[KSPS_SIDTAB_ENTRY_SIZE - 24U];
};

struct sim_isid_entry {
	uint32_t set;
	uint32_t pad0;
	struct sim_sidtab_entry entry;	/* +0x08 == KSPS_ISID_ENTRY_OFF */
	uint8_t pad1[KSPS_ISID_ENTRY_SIZE - KSPS_ISID_ENTRY_OFF -
		     KSPS_SIDTAB_ENTRY_SIZE];
};

struct sim_leaf_node {
	struct sim_sidtab_entry entries[KSPS_SIDTAB_LEAF_ENTRIES];
	uint8_t pad[4096U - KSPS_SIDTAB_LEAF_ENTRIES * KSPS_SIDTAB_ENTRY_SIZE];
};

struct sim_inner_node {
	void *entries[512];
};

struct sim_sidtab {
	void *roots[KSPS_SIDTAB_MAX_LEVEL + 1U];	/* +0x00 .. +0x1f */
	uint32_t count;					/* +0x20 */
	uint8_t pad_mid[KSPS_SIDTAB_ISIDS_OFF - 0x24U];
	struct sim_isid_entry isids[KSPS_SECINITSID_NUM]; /* +0x58 */
};

static void fill_entry(struct sim_sidtab_entry *e, uint32_t sid,
		       uint32_t type_val, uint32_t ctx_len)
{
	memset(e, 0, sizeof(*e));
	e->sid = sid;
	e->ctx_user = 1U;
	e->ctx_role = 1U;
	e->ctx_type = type_val;
	e->ctx_len = ctx_len;
}

static void test_sidtab_lookup(void)
{
	struct sim_sidtab st;
	struct sim_leaf_node *leaf0;
	struct sim_leaf_node *leaf1;
	struct sim_leaf_node *leaf_big;
	struct sim_inner_node *lvl1_root;
	struct sim_inner_node *lvl2_root;
	struct sim_inner_node *lvl2_child;
	uint32_t out_type = 0U;

	memset(&st, 0, sizeof(st));
	leaf0 = calloc(1U, sizeof(*leaf0));
	leaf1 = calloc(1U, sizeof(*leaf1));
	leaf_big = calloc(1U, sizeof(*leaf_big));
	lvl1_root = calloc(1U, sizeof(*lvl1_root));
	lvl2_root = calloc(1U, sizeof(*lvl2_root));
	lvl2_child = calloc(1U, sizeof(*lvl2_child));
	assert(leaf0 && leaf1 && leaf_big && lvl1_root && lvl2_root && lvl2_child);

	/* 校验模拟结构偏移严格对齐 WLZ 真机 */
	assert(offsetof(struct sim_sidtab, roots) == KSPS_SIDTAB_ROOTS_OFF);
	assert(offsetof(struct sim_sidtab, count) == KSPS_SIDTAB_COUNT_OFF);
	assert(offsetof(struct sim_sidtab, isids) == KSPS_SIDTAB_ISIDS_OFF);
	assert(sizeof(struct sim_sidtab_entry) == KSPS_SIDTAB_ENTRY_SIZE);
	assert(offsetof(struct sim_sidtab_entry, ctx_type) == KSPS_ENTRY_TYPE_OFF);
	assert(offsetof(struct sim_sidtab_entry, ctx_len) == KSPS_ENTRY_LEN_OFF);
	assert(sizeof(struct sim_isid_entry) == KSPS_ISID_ENTRY_SIZE);
	assert(offsetof(struct sim_isid_entry, entry) == KSPS_ISID_ENTRY_OFF);

	/* 1. 空指针与无效 SID 防御 */
	assert(ksps_sidtab_lookup_type(NULL, 1U, &out_type) == -EINVAL);
	assert(ksps_sidtab_lookup_type(&st, 0U, &out_type) == -EINVAL);
	assert(ksps_sidtab_lookup_type(&st, 1U, NULL) == -EINVAL);

	/* 2. isids (1..KSPS_SECINITSID_NUM=10): set=0 → -ENOENT, set=1 → type */
	assert(ksps_sidtab_lookup_type(&st, 1U, &out_type) == -ENOENT);
	st.isids[0].set = 1U;
	fill_entry(&st.isids[0].entry, 1U, 15U, 0U);
	assert(ksps_sidtab_lookup_type(&st, 1U, &out_type) == 0 && out_type == 15U);

	{
		uint32_t last = KSPS_SECINITSID_NUM;
		st.isids[last - 1U].set = 1U;
		fill_entry(&st.isids[last - 1U].entry, last, 88U, 0U);
		assert(ksps_sidtab_lookup_type(&st, last, &out_type) == 0 &&
		       out_type == 88U);
		assert(ksps_sidtab_lookup_type(&st, last + 1U, &out_type) == -ENOENT);
	}

	/* 3. level 0 (index 0..38 => sid 11..49), count=39 */
	st.count = KSPS_SIDTAB_LEAF_ENTRIES;
	st.roots[0] = leaf0;
	fill_entry(&leaf0->entries[0], SID_AT(0), 101U, 0U);
	fill_entry(&leaf0->entries[KSPS_SIDTAB_LEAF_ENTRIES - 1U],
		   SID_AT(KSPS_SIDTAB_LEAF_ENTRIES - 1U), 102U, 0U);
	assert(ksps_sidtab_lookup_type(&st, SID_AT(0), &out_type) == 0 &&
	       out_type == 101U);
	assert(ksps_sidtab_lookup_type(&st,
		   SID_AT(KSPS_SIDTAB_LEAF_ENTRIES - 1U), &out_type) == 0 &&
	       out_type == 102U);
	assert(ksps_sidtab_lookup_type(&st,
		   SID_AT(KSPS_SIDTAB_LEAF_ENTRIES), &out_type) == -ENOENT);

	/* 4. level 1: 包含真实提权 SID=73 (u:r:init:s0) */
	st.count = 100U;
	st.roots[1] = lvl1_root;
	lvl1_root->entries[0] = leaf0;
	lvl1_root->entries[1] = leaf1;
	{
		uint32_t sid = 73U;
		uint32_t index = sid - SID_FIRST_REGULAR;
		uint32_t leaf_idx = index / KSPS_SIDTAB_LEAF_ENTRIES;
		uint32_t leaf_off = index % KSPS_SIDTAB_LEAF_ENTRIES;

		assert(leaf_idx == 1U); /* 73 → index 62 → leaf 1 / off 23 */
		fill_entry(&leaf1->entries[leaf_off], sid, 215U, 0U);
		assert(ksps_sidtab_lookup_type(&st, sid, &out_type) == 0 &&
		       out_type == 215U);

		/* 5. invalid context (len != 0) 与越界 type，相邻 leaf_off */
		fill_entry(&leaf1->entries[leaf_off + 1U], sid + 1U, 300U, 12U);
		assert(ksps_sidtab_lookup_type(&st, sid + 1U, &out_type) == -EINVAL);
		fill_entry(&leaf1->entries[leaf_off + 2U], sid + 2U, KSPS_BITS, 0U);
		assert(ksps_sidtab_lookup_type(&st, sid + 2U, &out_type) == -ERANGE);
		fill_entry(&leaf1->entries[leaf_off + 3U], sid + 3U, 0U, 0U);
		assert(ksps_sidtab_lookup_type(&st, sid + 3U, &out_type) == -ERANGE);
	}

	/* 6. level 2: index = 512*39 + 4 = 19972, count=20000 */
	{
		uint32_t index = 512U * KSPS_SIDTAB_LEAF_ENTRIES + 4U;
		uint32_t sid = SID_AT(index);

		st.count = index + 28U;
		st.roots[2] = lvl2_root;
		lvl2_root->entries[1] = lvl2_child;	/* (512 >> 9) & 0x1ff == 1 */
		lvl2_child->entries[0] = leaf_big;	/* (512 >> 0) & 0x1ff == 0 */
		fill_entry(&leaf_big->entries[4], sid, 1899U, 0U);
		assert(ksps_sidtab_lookup_type(&st, sid, &out_type) == 0 &&
		       out_type == 1899U);
	}

	free(leaf0);
	free(leaf1);
	free(leaf_big);
	free(lvl1_root);
	free(lvl2_root);
	free(lvl2_child);
	printf("[PASS] 真机 sidtab (isids / level0 / level1 / level2 / 边界与异常) 解析全通\n");
}

static void test_domain_list_parser(void)
{
	char out[KSPS_MAX_PERM_DOMAINS][KSPS_PERM_DOMAIN_LEN];
	ksps_u32_t n;

	n = ksps_parse_domain_list("u:r:init:s0", out, KSPS_MAX_PERM_DOMAINS);
	assert(n == 1U && strcmp(out[0], "u:r:init:s0") == 0);

	n = ksps_parse_domain_list("  u:r:init:s0 , , u:r:zygote:s0\t, u:r:init:s0 , u:r:system_server:s0  ",
				   out, KSPS_MAX_PERM_DOMAINS);
	assert(n == 3U);
	assert(strcmp(out[0], "u:r:init:s0") == 0);
	assert(strcmp(out[1], "u:r:zygote:s0") == 0);
	assert(strcmp(out[2], "u:r:system_server:s0") == 0);

	/* 空串与超长 token 过滤 */
	n = ksps_parse_domain_list(" , \t , ", out, KSPS_MAX_PERM_DOMAINS);
	assert(n == 0U);

	{
		char long_csv[160];
		memset(long_csv, 'a', 80);
		memcpy(long_csv + 80, ",u:r:init:s0", 13);
		n = ksps_parse_domain_list(long_csv, out, KSPS_MAX_PERM_DOMAINS);
		assert(n == 1U && strcmp(out[0], "u:r:init:s0") == 0);
	}

	printf("[PASS] 逗号分隔域列表解析、去重与超长防御单测通过\n");
}

static void test_ebitmap_generation(void)
{
	struct ksps_ebitmap_node nodes[KSPS_NODES];
	struct ksps_ebitmap bm;
	const uint32_t target_types[] = { 1U, 215U, 383U, 384U, 447U, 6143U };
	uint32_t highbit = 0U;

	memset(&bm, 0, sizeof(bm));
	ksps_fill_ebitmap_for_types(nodes, KSPS_NODES, target_types,
				    (uint32_t)(sizeof(target_types) / sizeof(target_types[0])),
				    &highbit);
	bm.node = nodes;
	bm.highbit = highbit;

	assert(highbit == KSPS_BITS);
	/* 精确命中目标 type（含 383/384 跨 node 与 64-bit 字边界） */
	assert(ksps_ebitmap_test_bit(&bm, 1U));
	assert(ksps_ebitmap_test_bit(&bm, 215U));
	assert(ksps_ebitmap_test_bit(&bm, 383U));
	assert(ksps_ebitmap_test_bit(&bm, 384U));
	assert(ksps_ebitmap_test_bit(&bm, 447U));
	assert(ksps_ebitmap_test_bit(&bm, 6143U));

	/* 其余未授权域必须严格保持 Enforcing (0) */
	assert(!ksps_ebitmap_test_bit(&bm, 0U));
	assert(!ksps_ebitmap_test_bit(&bm, 2U));
	assert(!ksps_ebitmap_test_bit(&bm, 214U));
	assert(!ksps_ebitmap_test_bit(&bm, 216U));
	assert(!ksps_ebitmap_test_bit(&bm, 382U));
	assert(!ksps_ebitmap_test_bit(&bm, 385U));
	assert(!ksps_ebitmap_test_bit(&bm, 500U));
	assert(!ksps_ebitmap_test_bit(&bm, 6142U));
	assert(!ksps_ebitmap_test_bit(&bm, 6144U));

	/* 全放宽兜底模式 */
	ksps_fill_ebitmap_all(nodes, KSPS_NODES, &highbit);
	bm.highbit = highbit;
	assert(ksps_ebitmap_test_bit(&bm, 1U));
	assert(ksps_ebitmap_test_bit(&bm, 500U));
	assert(ksps_ebitmap_test_bit(&bm, 6143U));
	assert(!ksps_ebitmap_test_bit(&bm, 6144U));

	printf("[PASS] 精准 permissive_map 构造与全放宽兜底查表单测通过\n");
}

int main(void)
{
	test_layout_constants();
	test_sidtab_lookup();
	test_domain_list_parser();
	test_ebitmap_generation();
	puts("ALL WLZ POLICY BITMAP & SIDTAB UNIT TESTS PASSED");
	return 0;
}

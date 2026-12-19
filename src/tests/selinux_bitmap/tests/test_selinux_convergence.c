/* SPDX-License-Identifier: GPL-2.0 */
/*
 * WLZ-AN00 适配版：SELinux 收敛域优先级探测与 tsec 边界守卫离线单元测试
 *
 * 由 HBN R6 版移植；阶段 A 只保留与内核布局无关、可安全 host 运行的纯逻辑测试：
 *   - 域优先级探测/回退（ksu_selinux_select_domain）
 *   - task_security_struct 偏移守卫与零越界写（ksu_tsec_validate_and_apply）
 * 已裁掉 HBN 的 UAPI 结构体对齐测试（依赖 ksu_hbn_uapi.h，属阶段 B UAPI6 范畴）。
 */

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ksu_selinux_policy.h"

struct mock_ctx_entry {
	const char *ctx;
	uint32_t sid;
};

struct mock_ctx_table {
	const struct mock_ctx_entry *entries;
	size_t count;
};

static int mock_resolve_ctx(const char *ctx, uint32_t *out_sid, void *priv)
{
	const struct mock_ctx_table *tbl = (const struct mock_ctx_table *)priv;

	if (!tbl || !ctx || !out_sid)
		return -EINVAL;
	for (size_t i = 0; i < tbl->count; i++) {
		if (strcmp(tbl->entries[i].ctx, ctx) == 0) {
			*out_sid = tbl->entries[i].sid;
			return 0;
		}
	}
	return -EINVAL;
}

static void test_domain_selection(void)
{
	uint32_t sid = 0;
	char picked[64];

	/* 1. auto 模式命中最高优先级 u:r:system_server:s0 */
	{
		const struct mock_ctx_entry ents[] = {
			{ "u:r:system_server:s0", 7U },
			{ "u:r:init:s0", 11U },
			{ "u:r:kernel:s0", 12U },
			{ "u:r:su:s0", 99U },
		};
		struct mock_ctx_table tbl = { ents, sizeof(ents) / sizeof(ents[0]) };

		assert(ksu_selinux_select_domain("auto", mock_resolve_ctx, &tbl,
						 &sid, picked, sizeof(picked)) == 0);
		assert(sid == 7U);
		assert(strcmp(picked, "u:r:system_server:s0") == 0);
	}

	/* 2. auto 模式当 system_server 不可用时自动回退到 u:r:init:s0 */
	{
		const struct mock_ctx_entry ents[] = {
			{ "u:r:init:s0", 11U },
			{ "u:r:kernel:s0", 12U },
			{ "u:r:su:s0", 99U },
		};
		struct mock_ctx_table tbl = { ents, sizeof(ents) / sizeof(ents[0]) };

		assert(ksu_selinux_select_domain("auto", mock_resolve_ctx, &tbl,
						 &sid, picked, sizeof(picked)) == 0);
		assert(sid == 11U);
		assert(strcmp(picked, "u:r:init:s0") == 0);
	}

	/* 3. auto 模式当 system_server/init/kernel 均不可用时回退到 su */
	{
		const struct mock_ctx_entry ents[] = {
			{ "u:r:su:s0", 42U },
		};
		struct mock_ctx_table tbl = { ents, sizeof(ents) / sizeof(ents[0]) };

		assert(ksu_selinux_select_domain("auto", mock_resolve_ctx, &tbl,
						 &sid, picked, sizeof(picked)) == 0);
		assert(sid == 42U);
		assert(strcmp(picked, "u:r:su:s0") == 0);
	}

	/* 4. none / off / 0 / 空串显式禁用 */
	{
		const struct mock_ctx_entry ents[] = {
			{ "u:r:init:s0", 11U },
		};
		struct mock_ctx_table tbl = { ents, sizeof(ents) / sizeof(ents[0]) };
		const char *disabled_cfgs[] = { "none", "off", "0", "" };

		for (size_t i = 0; i < sizeof(disabled_cfgs) / sizeof(disabled_cfgs[0]); i++) {
			sid = 1234U;
			assert(ksu_selinux_select_domain(disabled_cfgs[i], mock_resolve_ctx,
							 &tbl, &sid, picked, sizeof(picked)) == 0);
			assert(sid == 0U);
			assert(strcmp(picked, "disabled") == 0);
		}
	}

	/* 5. 显式指定自定义域与未知域拒止 */
	{
		const struct mock_ctx_entry ents[] = {
			{ "u:r:shell:s0", 77U },
		};
		struct mock_ctx_table tbl = { ents, sizeof(ents) / sizeof(ents[0]) };

		assert(ksu_selinux_select_domain("u:r:shell:s0", mock_resolve_ctx,
						 &tbl, &sid, picked, sizeof(picked)) == 0);
		assert(sid == 77U && strcmp(picked, "u:r:shell:s0") == 0);

		assert(ksu_selinux_select_domain("u:r:nonexistent:s0", mock_resolve_ctx,
						 &tbl, &sid, picked, sizeof(picked)) < 0);
		assert(sid == 0U);
	}

	printf("[PASS] SELinux Enforcing 域优先级探测与回退单测通过\n");
}

static void test_tsec_validate_and_apply(void)
{
	uint8_t blob[128];
	struct ksu_tsec_layout *tsec;

	/* 模拟 selinux_blob_sizes.lbs_cred == 24 的多 LSM cred->security 布局 */
	memset(blob, 0xAA, sizeof(blob));
	tsec = (struct ksu_tsec_layout *)(blob + 24);
	tsec->osid = 500U;
	tsec->sid = 500U;
	tsec->exec_sid = 501U;
	tsec->create_sid = 502U;
	tsec->keycreate_sid = 503U;
	tsec->sockcreate_sid = 504U;

	/* 正常校验并切换：osid/sid 切换，其余清零，相邻字节不被破坏 */
	assert(ksu_tsec_validate_and_apply(blob, 24, 500U, 11U) == 0);
	assert(tsec->osid == 11U);
	assert(tsec->sid == 11U);
	assert(tsec->exec_sid == 0U);
	assert(tsec->create_sid == 0U);
	assert(tsec->keycreate_sid == 0U);
	assert(tsec->sockcreate_sid == 0U);
	assert(blob[23] == 0xAA && blob[48] == 0xAA);

	/* 预期 cur_sid 不匹配时强制拒写 */
	assert(ksu_tsec_validate_and_apply(blob, 24, 999U, 88U) == -EINVAL);
	assert(tsec->sid == 11U && tsec->osid == 11U);

	/* 越界/非对齐/空指针/零 SID 参数拒止 */
	assert(ksu_tsec_validate_and_apply(NULL, 24, 11U, 88U) == -EINVAL);
	assert(ksu_tsec_validate_and_apply(blob, -4, 11U, 88U) == -EINVAL);
	assert(ksu_tsec_validate_and_apply(blob, 22, 11U, 88U) == -EINVAL);
	assert(ksu_tsec_validate_and_apply(blob, 300, 11U, 88U) == -EINVAL);
	assert(ksu_tsec_validate_and_apply(blob, 24, 0U, 88U) == -EINVAL);
	assert(ksu_tsec_validate_and_apply(blob, 24, 11U, 0U) == -EINVAL);

	printf("[PASS] task_security_struct 偏移复核守卫与零越界写保护单测通过\n");
}

int main(void)
{
	test_domain_selection();
	test_tsec_validate_and_apply();
	puts("ALL WLZ SELINUX CONVERGENCE UNIT TESTS PASSED");
	return 0;
}

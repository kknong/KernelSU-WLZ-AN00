/* SPDX-License-Identifier: GPL-2.0 */
/*
 * WLZ-AN00 适配核对（阶段 A）：本头文件结构与 WLZ 实测一致，无需改常量。
 *   - task_security_struct = 24B、sid@+4（下方 static_assert 已断言，探针实测吻合）；
 *   - 域选择 / tsec 写入守卫均为纯逻辑，不触碰 selinux_state.policy / 未导出符号；
 *   - 尚未编进 ksu_wlz.ko。
 *
 * HUAWEI HBN-AL10 SELinux 零策略修改收敛辅助逻辑（内核态与主机单元测试共用）
 *
 * 依据真机 hbn_172.Image 反汇编实证：
 * 1. CONFIG_HKIP_SELINUX_PROT=y 将原厂 policydb/avtab/permissive_map 锁定在
 *    prmem_pool(selinux_pool, ro_recl) 中并在 sel_write_load 后保护为只读；
 * 2. task_security_struct 在真实镜像中布局为 24 字节顺序字段：
 *    osid(+0), sid(+4), exec_sid(+8), create_sid(+12),
 *    keycreate_sid(+16), sockcreate_sid(+20)。
 * 3. 本头文件只校验/切换单个已准备好的新凭证副本 (new_cred->security + lbs_cred)，
 *    绝不触碰 selinux_state.policy 或任何全局策略指针。
 */

#ifndef _KSU_SELINUX_POLICY_H
#define _KSU_SELINUX_POLICY_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#endif

#define KSU_SELINUX_CTX_MAX	64U
#define KSU_SELINUX_LBS_MAX	256

struct ksu_tsec_layout {
	uint32_t osid;
	uint32_t sid;
	uint32_t exec_sid;
	uint32_t create_sid;
	uint32_t keycreate_sid;
	uint32_t sockcreate_sid;
};

#ifdef __KERNEL__
#include <linux/build_bug.h>
static_assert(sizeof(struct ksu_tsec_layout) == 24,
	      "ksu_tsec_layout size must be 24 bytes");
static_assert(offsetof(struct ksu_tsec_layout, sid) == 4,
	      "ksu_tsec_layout.sid offset must be 4");
#else
_Static_assert(sizeof(struct ksu_tsec_layout) == 24,
	       "ksu_tsec_layout size must be 24 bytes");
_Static_assert(offsetof(struct ksu_tsec_layout, sid) == 4,
	       "ksu_tsec_layout.sid offset must be 4");
#endif

typedef int (*ksu_ctx_resolve_fn)(const char *ctx, uint32_t *out_sid, void *priv);

static inline void ksu_copy_ctx_str(char *dst, size_t dst_sz, const char *src)
{
	size_t i = 0;

	if (!dst || dst_sz == 0)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	while (i + 1 < dst_sz && src[i] != '\0') {
		dst[i] = src[i];
		i++;
	}
	dst[i] = '\0';
}

static inline int ksu_selinux_is_disabled_cfg(const char *cfg)
{
	if (!cfg || !cfg[0])
		return 1;
	if (strcmp(cfg, "none") == 0 || strcmp(cfg, "off") == 0 ||
	    strcmp(cfg, "0") == 0)
		return 1;
	return 0;
}

/*
 * 根据配置字符串解析 Enforcing 目标域 SID：
 * - "none" / "off" / "0" / 空串：显式禁用域切换，返回 0 且 *out_sid = 0；
 * - "auto"：按优先级依次探测原厂策略内建域（system_server -> init -> kernel -> su）；
 *   首选 u:r:system_server:s0 是因为其在原厂策略中对 zygote_exec/toolbox_exec 无
 *   type_transition 域漂移，且原生允许全 App 域与其进行 binder/fd 及 servicemanager 通信；
 * - 其它非空串：按调用方显式指定上下文解析。
 */
static inline int ksu_selinux_select_domain(const char *cfg,
					    ksu_ctx_resolve_fn resolve_fn,
					    void *priv,
					    uint32_t *out_sid,
					    char *out_name,
					    size_t out_sz)
{
	static const char *const candidates[] = {
		"u:r:system_server:s0",
		"u:r:init:s0",
		"u:r:kernel:s0",
		"u:r:su:s0",
	};
	size_t i;

	if (!out_sid || !resolve_fn)
		return -EINVAL;

	*out_sid = 0U;
	if (out_name && out_sz > 0)
		out_name[0] = '\0';

	if (ksu_selinux_is_disabled_cfg(cfg)) {
		ksu_copy_ctx_str(out_name, out_sz, "disabled");
		return 0;
	}

	if (strcmp(cfg, "auto") == 0) {
		for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
			uint32_t sid = 0U;

			if (resolve_fn(candidates[i], &sid, priv) == 0 &&
			    sid != 0U) {
				*out_sid = sid;
				ksu_copy_ctx_str(out_name, out_sz,
						 candidates[i]);
				return 0;
			}
		}
		return -ENOENT;
	}

	{
		uint32_t sid = 0U;
		int rc = resolve_fn(cfg, &sid, priv);

		if (rc == 0 && sid != 0U) {
			*out_sid = sid;
			ksu_copy_ctx_str(out_name, out_sz, cfg);
			return 0;
		}
		return rc < 0 ? rc : -ENOENT;
	}
}

/*
 * 在写入 new_cred->security 之前强制通过官方 API 查得的 expected_cur_sid 核验偏移，
 * 若 tsec->sid 与 expected_cur_sid 不符，拒绝写入任何字节，防止内存偏移漂移破坏。
 */
static inline int ksu_tsec_validate_and_apply(void *cred_sec,
					      int lbs_cred,
					      uint32_t expected_cur_sid,
					      uint32_t target_sid)
{
	struct ksu_tsec_layout *tsec;

	if (!cred_sec || expected_cur_sid == 0U || target_sid == 0U)
		return -EINVAL;
	if (lbs_cred < 0 || lbs_cred > KSU_SELINUX_LBS_MAX || (lbs_cred & 3) != 0)
		return -EINVAL;

	tsec = (struct ksu_tsec_layout *)((uint8_t *)cred_sec + lbs_cred);
	if (tsec->sid != expected_cur_sid)
		return -EINVAL;

	tsec->osid = target_sid;
	tsec->sid = target_sid;
	tsec->exec_sid = 0U;
	tsec->create_sid = 0U;
	tsec->keycreate_sid = 0U;
	tsec->sockcreate_sid = 0U;
	return 0;
}

#endif /* _KSU_SELINUX_POLICY_H */

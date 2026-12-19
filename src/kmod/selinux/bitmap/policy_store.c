// SPDX-License-Identifier: GPL-2.0
/*
 * WLZ-AN00 (5.10.43) HBN-style SELinux 4-domain permissive policy store.
 *
 * HBN parity (see _ksu_hbn_eval/kmod/ksu_policy_store.c):
 *   - The module owns a 0x278-byte selinux_policy clone and a 16-node
 *     permissive_map built entirely with inline logic (no ebitmap_* / avtab_*
 *     / policydb_* / avc_ss_reset / security_compute_av_user calls).
 *   - Type ids for the configured domains are resolved from the policydb
 *     name table (pure memory reads; sidtab walk gave wrong ids on WLZ).
 *   - The only LSM calls are exported: security_secctx_to_secid,
 *     security_secid_to_secctx, security_release_secctx.
 *   - Publication is a mutex-protected smp_store_release() of
 *     selinux_state.policy + synchronize_rcu(); no in-kernel policydb edit.
 *   - The original factory policy pointer is never written; it is kept as
 *     ksps_real for diagnostics only.
 *
 * Ops surface restored HBN-style (status/rebind/restore/avcback) without
 * touching any non-exported SELinux symbol; the store also self-heals on
 * every root grant through ksu_policy_store_refresh().
 */

#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>

#include "selinux/bitmap/ksu_policy_bitmap.h"
#include "selinux/bitmap/policy_store.h"
#include "infra/symbol_resolver.h"
#include "uapi/ksu_hbn_fd.h"

struct selinux_avc;

#define KSPS_OFF_SYMTAB_1		0x60UL

static_assert(KSPS_OFF_SYMTAB_1 + sizeof(unsigned long) <= KSPS_SIZE,
	      "symtab 偏移越界");
static_assert(KSPS_OFF_LATEST_GRANT + sizeof(u32) <= KSPS_SIZE,
	      "latest_granting 偏移越界");
static_assert(KSPS_OFF_PERM_MAP + sizeof(struct ksps_ebitmap) <= KSPS_SIZE,
	      "permissive_map 超出 selinux_policy 结构");

static DEFINE_MUTEX(ksps_store_lock);

static void **ksps_avc_slot;		/* &selinux_state.avc */
static void *ksps_real_avc;		/* &selinux_avc */
static void **ksps_policy_slot;		/* &selinux_state.policy */
static struct mutex *ksps_policy_mtx;	/* &selinux_state.policy_mutex */
static void *ksps_clone;		/* 当前发布出去的放宽副本（模块内存） */
static void *ksps_real;			/* 经验证未放宽的原厂策略指针 */
static void *ksps_snapshot;		/* 纯原厂基准快照（模块内存，空 permissive_map） */
static void *ksps_restored;		/* restore 后发布的 Enforcing 还原页（模块内存） */
static struct ksps_ebitmap_node *ksps_nodes;

static char ksps_state[24] = "off";
static unsigned long ksps_addr;
static unsigned long ksps_clone_addr;
static u32 ksps_refresh_cnt;
static u32 ksps_reinstall_cnt;
static u32 ksps_anomaly_cnt;
static u32 ksps_sidtab_ok;
static u32 ksps_avc_ok;
static u32 ksps_avc_restore_cnt;
static unsigned int ksps_perm_mode;	/* 0 = 最小域精准位图, 1 = 全 1 兜底 */
static char ksps_perm_domains[256] =
	"u:r:init:s0,u:r:toolbox:s0,u:r:zygote:s0,u:r:system_server:s0";
static char ksps_perm_types[128] = "none";
static u32 ksps_perm_all_active;
static u32 ksps_perm_cnt_active;
static char ksps_alert[32] = "ok";

/* 默认 off：只有显式 ksu_bitmap_enabled=1 才发布策略副本 */
bool ksu_bitmap_enabled;
module_param(ksu_bitmap_enabled, bool, 0400);
MODULE_PARM_DESC(ksu_bitmap_enabled, "WLZ bitmap: 1=允许托管策略副本");

module_param_string(policy_store, ksps_state, sizeof(ksps_state), 0400);
MODULE_PARM_DESC(policy_store, "off/active/restored/nostate/noanon/nomem: 策略副本托管状态");
module_param(ksps_addr, ulong, 0400);
module_param(ksps_clone_addr, ulong, 0400);
module_param(ksps_refresh_cnt, uint, 0400);
module_param(ksps_reinstall_cnt, uint, 0400);
module_param(ksps_anomaly_cnt, uint, 0400);
module_param(ksps_sidtab_ok, uint, 0400);
module_param(ksps_avc_ok, uint, 0400);
module_param(ksps_avc_restore_cnt, uint, 0400);

/*
 * 原厂 policy 地址：cve_gate 在安装 fake 前会把 state->policy 原值写入
 * /data/local/tmp/wlz_orig_policy；init 时传入该地址即可从"真原厂"
 * 重建 4 域副本，覆盖基于 fake 的首版。
 */
static unsigned long ksps_rebind_addr;
module_param(ksps_rebind_addr, ulong, 0400);
MODULE_PARM_DESC(ksps_rebind_addr,
		 "原厂 policy 地址；非 0 时 init 后从原厂重建 4 域副本");
module_param_named(permissive_mode, ksps_perm_mode, uint, 0600);
MODULE_PARM_DESC(permissive_mode, "0=仅放宽 permissive_domains 指定域, 1=全 6144 位兜底");
module_param_string(permissive_domains, ksps_perm_domains,
		    sizeof(ksps_perm_domains), 0600);
MODULE_PARM_DESC(permissive_domains,
		 "逗号分隔的放宽域列表（默认最小 4 域: init,toolbox,zygote,system_server）");
module_param_string(ksps_perm_types, ksps_perm_types,
		    sizeof(ksps_perm_types), 0400);
MODULE_PARM_DESC(ksps_perm_types, "当前放宽位图生效的 SELinux type 编号集合");
module_param_string(ksps_alert, ksps_alert, sizeof(ksps_alert), 0444);
MODULE_PARM_DESC(ksps_alert, "ok/all_permissive/avc_drift/sidtab_drift: 策略托管告警位");

static __always_inline struct ksps_ebitmap *ksps_perm_map(void *policy)
{
	return (struct ksps_ebitmap *)((u8 *)policy + KSPS_OFF_PERM_MAP);
}

static void ksps_clear_perm_map(void *policy)
{
	struct ksps_ebitmap *pm = ksps_perm_map(policy);

	pm->node = NULL;
	pm->highbit = 0U;
	/* CONFIG_HKIP_SELINUX_PROT=y: ebitmap carries protectable at +12 and it
	 * must be false, otherwise HKIP treats permissive_map as protected. */
	pm->protectable = false;
}

static void ksps_apply_perm_map_nodes(void *policy,
				      struct ksps_ebitmap_node *nodes,
				      u32 highbit)
{
	struct ksps_ebitmap *pm = ksps_perm_map(policy);

	pm->node = nodes;
	pm->highbit = highbit;
	pm->protectable = false;
}

/* 告警位：guard/运维直接读 /sys/module/kernelsu/parameters/ksps_alert；
 * 状态变化时同时打一条 dmesg 告警（audit R13 / 建议1.4）。 */
static void ksps_refresh_alert(void)
{
	const char *a = "ok";
	bool active = (ksps_policy_slot && ksps_clone &&
		       smp_load_acquire(ksps_policy_slot) == ksps_clone);

	if (!active)
		a = "ok";
	else if (!ksps_avc_ok)
		a = "avc_drift";
	else if (ksps_perm_all_active)
		a = "all_permissive";
	else if (!ksps_sidtab_ok)
		a = "sidtab_drift";

	if (strcmp(ksps_alert, a) != 0) {
		strscpy(ksps_alert, a, sizeof(ksps_alert));
		if (strcmp(a, "ok") != 0)
			pr_warn("kernelsu: policy_store: ALERT %s (avc_ok=%u sidtab_ok=%u types=%s)\n",
				a, ksps_avc_ok, ksps_sidtab_ok, ksps_perm_types);
	}
}

/* 更新并按需恢复 selinux_state.avc -> &selinux_avc，调用方须持有 ksps_store_lock */
static void ksps_ensure_real_avc_locked(bool restore_if_mismatch)
{
	void *cur_avc;

	if (!ksps_avc_slot || !ksps_real_avc) {
		ksps_avc_ok = 0U;
		return;
	}

	cur_avc = smp_load_acquire(ksps_avc_slot);
	if (cur_avc != ksps_real_avc) {
		if (restore_if_mismatch) {
			smp_store_release(ksps_avc_slot, ksps_real_avc);
			ksps_avc_restore_cnt++;
			ksps_avc_ok = 1U;
			pr_info("kernelsu: policy_store: 恢复真实 AVC (%px -> %px, cnt=%u)\n",
				cur_avc, ksps_real_avc, ksps_avc_restore_cnt);
		} else {
			ksps_avc_ok = 0U;
		}
	} else {
		ksps_avc_ok = 1U;
	}
}

/* 校验策略头与关键表结构是否合理 */
static bool ksps_offset_looks_sane(const void *policy, bool require_empty_perm)
{
	const struct ksps_ebitmap *m;
	const u32 *hdr_u32;
	unsigned long sid;
	unsigned long sym0;
	unsigned long sym1;
	u32 latest_grant;

	if (!ksps_ptr_is_valid(policy))
		return false;

	sid = *(const unsigned long *)((const u8 *)policy + KSPS_OFF_SIDTAB);
	if (!ksps_ptr_is_valid((const void *)sid))
		return false;

	hdr_u32 = (const u32 *)((const u8 *)policy + KSPS_OFF_POLICYDB);
	if (hdr_u32[0] < 1U || hdr_u32[0] > 0x10000U ||
	    hdr_u32[1] < 1U || hdr_u32[1] > 0x10000U)
		return false;

	sym0 = *(const unsigned long *)((const u8 *)policy + KSPS_OFF_SYMTAB_0);
	sym1 = *(const unsigned long *)((const u8 *)policy + KSPS_OFF_SYMTAB_1);
	if (!ksps_ptr_is_valid((const void *)sym0) ||
	    !ksps_ptr_is_valid((const void *)sym1))
		return false;

	latest_grant = *(const u32 *)((const u8 *)policy + KSPS_OFF_LATEST_GRANT);
	if (latest_grant < 1U || latest_grant > 1024U)
		return false;

	m = (const struct ksps_ebitmap *)((const u8 *)policy + KSPS_OFF_PERM_MAP);
	if (m->node == NULL)
		return m->highbit == 0U;
	if (require_empty_perm)
		return false;
	if (ksps_ptr_is_valid(m->node) && m->highbit < (1U << 20))
		return true;
	return false;
}

/* 校验目标副本除 permissive_map(+0x238..) 外与参考快照逐字节一致 */
static bool ksps_clone_matches_snapshot(const void *clone, const void *snap)
{
	unsigned long sid;
	size_t tail_off = KSPS_OFF_PERM_MAP + sizeof(struct ksps_ebitmap);

	if (!clone || !snap)
		return false;

	sid = *(const unsigned long *)((const u8 *)clone + KSPS_OFF_SIDTAB);
	if (!ksps_ptr_is_valid((const void *)sid))
		return false;

	if (memcmp(clone, snap, KSPS_OFF_PERM_MAP) != 0)
		return false;

	if (tail_off < KSPS_SIZE &&
	    memcmp((const u8 *)clone + tail_off,
		   (const u8 *)snap + tail_off,
		   KSPS_SIZE - tail_off) != 0)
		return false;

	return true;
}

/*
 * 从 policydb 的 sym_val_to_name[SYM_TYPES] 反查名字对应的 type 编号。
 * 布局（编译期核对）：policydb @ policy+8；sym_val_to_name 数组基址 @ policydb+0xd0；
 * [SYM_TYPES=3] 指针 @ policy+8+0xd0+3*8 = policy+0xf0；nprim @ policy+0x70。
 */
static u32 ksps_type_by_name(void *policy, const char *name)
{
	char **type_names = NULL;
	u32 nprim = 0U;
	u32 i;

	if (!policy || !name)
		return 0U;
	memcpy(&nprim, (const u8 *)policy + KSPS_OFF_PTYPES_NPRIM,
	       sizeof(nprim));
	memcpy(&type_names, (const u8 *)policy + KSPS_OFF_SYM_VAL_TO_NAME_TYPES,
	       sizeof(type_names));
	if (!type_names || !ksps_ptr_is_valid(type_names) || nprim == 0U ||
	    nprim > 65535U)
		return 0U;

	for (i = 0U; i < nprim; i++) {
		char *s = NULL;

		memcpy(&s, (const u8 *)type_names + (size_t)i * 8, sizeof(s));
		if (s && strcmp(s, name) == 0)
			return i + 1U;
	}
	return 0U;
}

/*
 * 从 "u:r:toolbox:s0" 提取 type 名并按 policydb 名字表反查编号。
 * 备注：WLZ 上 sidtab 遍历得到的 type 与 policydb 名字表不一致
 * （实测 toolbox: sidtab=1577 vs 真实=1415），故以名字表为准。
 */
static int ksps_type_from_domain(void *policy, const char *domain, u32 *out)
{
	char type_name[KSPS_PERM_DOMAIN_LEN];
	const char *p = domain;
	int colon = 0;
	size_t n = 0U;
	u32 t;

	if (!policy || !domain || !out)
		return -EINVAL;

	while (*p && colon < 2) {
		if (*p == ':')
			colon++;
		p++;
	}
	if (colon < 2)
		return -EINVAL;

	while (*p && *p != ':' && n + 1U < sizeof(type_name))
		type_name[n++] = *p++;
	type_name[n] = '\0';
	if (n == 0U)
		return -EINVAL;

	t = ksps_type_by_name(policy, type_name);
	if (t == 0U)
		return -ENOENT;
	*out = t;
	return 0;
}

/* 解析放宽域列表，直接得到 type 编号（按 policydb 名字表，跳过 sidtab） */
static u32 ksps_resolve_types_by_name(void *policy, const char *csv,
				      u32 *out_types, u32 max)
{
	char domains[KSPS_MAX_PERM_DOMAINS][KSPS_PERM_DOMAIN_LEN];
	u32 dom_cnt;
	u32 cnt = 0U;
	u32 i;

	dom_cnt = ksps_parse_domain_list(csv, domains, KSPS_MAX_PERM_DOMAINS);
	for (i = 0U; i < dom_cnt && cnt < max; i++) {
		u32 t = 0U;
		u32 j;
		bool dup = false;

		if (ksps_type_from_domain(policy, domains[i], &t) != 0)
			continue;
		for (j = 0U; j < cnt; j++) {
			if (out_types[j] == t) {
				dup = true;
				break;
			}
		}
		if (!dup)
			out_types[cnt++] = t;
	}
	return cnt;
}

static void ksps_format_types_str(char *buf, size_t buf_sz,
				  const u32 *types, u32 cnt)
{
	size_t pos = 0U;
	u32 i;

	if (!buf || buf_sz == 0U)
		return;
	if (!types || cnt == 0U) {
		strscpy(buf, "none", buf_sz);
		return;
	}

	buf[0] = '\0';
	for (i = 0U; i < cnt && pos + 1U < buf_sz; i++) {
		int n = scnprintf(buf + pos, buf_sz - pos,
				  (i == 0U) ? "%u" : ",%u", types[i]);
		if (n <= 0)
			break;
		pos += (size_t)n;
	}
}

/*
 * 基于 source 新分配一份完全独立的 0x278 策略副本与 16 节点 permissive_map，
 * 更新快照并以 RCU 安全方式发布。调用方必须持有 ksps_store_lock。
 */
static int ksps_publish_from_source_locked(void *source, bool update_real)
{
	unsigned int req_mode = 0U;
	char csv_snap[sizeof(ksps_perm_domains)];
	u32 types[KSPS_MAX_PERM_DOMAINS];
	u32 type_cnt = 0U;
	u32 highbit = KSPS_BITS;
	bool fallback_to_all = false;
	u32 effective_all = 0U;
	char types_buf[sizeof(ksps_perm_types)];
	void *new_clone;
	void *new_snap;
	struct ksps_ebitmap_node *new_nodes;
	struct ksps_ebitmap_node *old_nodes;
	void *old_clone;
	void *cur;
	u32 i;

	if (!ksps_policy_slot || !ksps_policy_mtx)
		return -ENODEV;

	req_mode = READ_ONCE(ksps_perm_mode);
	for (i = 0U; i < sizeof(csv_snap) - 1U; i++) {
		char ch = READ_ONCE(ksps_perm_domains[i]);

		csv_snap[i] = ch;
		if (ch == '\0')
			break;
	}
	csv_snap[sizeof(csv_snap) - 1U] = '\0';

	new_clone = kzalloc(KSPS_SIZE, GFP_KERNEL);
	new_snap = kzalloc(KSPS_SIZE, GFP_KERNEL);
	new_nodes = kzalloc(sizeof(*new_nodes) * KSPS_NODES, GFP_KERNEL);
	if (!new_clone || !new_snap || !new_nodes) {
		kfree(new_clone);
		kfree(new_snap);
		kfree(new_nodes);
		return -ENOMEM;
	}

	mutex_lock(ksps_policy_mtx);
	if (!source)
		source = smp_load_acquire(ksps_policy_slot);

	if (!ksps_offset_looks_sane(source, false)) {
		mutex_unlock(ksps_policy_mtx);
		kfree(new_clone);
		kfree(new_snap);
		kfree(new_nodes);
		pr_warn("kernelsu: policy_store: source=%px 校验失败，拒绝发布\n",
			source);
		return -EINVAL;
	}

	if (req_mode == 0U)
		type_cnt = ksps_resolve_types_by_name(source, csv_snap, types,
						      KSPS_MAX_PERM_DOMAINS);

	if (req_mode == 0U && type_cnt > 0U) {
		ksps_fill_ebitmap_for_types(new_nodes, KSPS_NODES, types,
					    type_cnt, &highbit);
		effective_all = 0U;
		ksps_format_types_str(types_buf, sizeof(types_buf),
				      types, type_cnt);
	} else {
		ksps_fill_ebitmap_all(new_nodes, KSPS_NODES, &highbit);
		effective_all = 1U;
		strscpy(types_buf, "all(6144)", sizeof(types_buf));
		if (req_mode == 0U)
			fallback_to_all = true;
	}

	/* 快照固定保留纯原厂 Enforcing 状态（permissive_map 清零），副本挂载新位图 */
	memcpy(new_snap, source, KSPS_SIZE);
	ksps_clear_perm_map(new_snap);
	memcpy(new_clone, new_snap, KSPS_SIZE);
	ksps_apply_perm_map_nodes(new_clone, new_nodes, highbit);

	if (!ksps_clone_matches_snapshot(new_clone, new_snap)) {
		mutex_unlock(ksps_policy_mtx);
		kfree(new_clone);
		kfree(new_snap);
		kfree(new_nodes);
		return -EFAULT;
	}

	cur = smp_load_acquire(ksps_policy_slot);
	if (update_real && source != ksps_snapshot && source != ksps_clone &&
	    source != ksps_restored && ksps_offset_looks_sane(source, true)) {
		ksps_real = source;
	} else if (!ksps_real && cur != ksps_clone && cur != ksps_snapshot &&
		   cur != ksps_restored && ksps_offset_looks_sane(cur, true)) {
		ksps_real = cur;
	}

	old_clone = ksps_clone;
	old_nodes = ksps_nodes;

	if (!ksps_snapshot) {
		ksps_snapshot = new_snap;
	} else {
		memcpy(ksps_snapshot, new_snap, KSPS_SIZE);
		kfree(new_snap);
	}

	ksps_nodes = new_nodes;
	ksps_clone = new_clone;
	ksps_clone_addr = (unsigned long)new_clone;
	ksps_perm_all_active = effective_all;
	ksps_perm_cnt_active = (effective_all == 0U) ? type_cnt : 0U;
	strscpy(ksps_perm_types, types_buf, sizeof(ksps_perm_types));

	smp_store_release(ksps_policy_slot, new_clone);
	ksps_ensure_real_avc_locked(true);
	ksps_reinstall_cnt++;
	ksps_sidtab_ok = 1U;
	strscpy(ksps_state, "active", sizeof(ksps_state));
	ksps_refresh_alert();
	mutex_unlock(ksps_policy_mtx);

	if (fallback_to_all)
		pr_warn("kernelsu: policy_store: domains='%s' 未解析出有效 type，安全降级为全 6144 位兜底\n",
			csv_snap);

	synchronize_rcu();
	if (old_clone && old_clone != new_clone)
		kfree(old_clone);
	if (old_nodes && old_nodes != new_nodes)
		kfree(old_nodes);

	pr_info("kernelsu: policy_store: 发布副本 clone=%px real=%px mode=%s types=[%s] avc_ok=%u (reinstall=%u)\n",
		ksps_clone, ksps_real, effective_all ? "all" : "minimal",
		ksps_perm_types, ksps_avc_ok, ksps_reinstall_cnt);
	return 0;
}

int ksu_policy_store_init(void)
{
	unsigned long state;
	unsigned long avc;
	int rc;

	if (!READ_ONCE(ksu_bitmap_enabled)) {
		pr_info("kernelsu: policy_store: disabled (ksu_bitmap_enabled=0)\n");
		return 0;
	}

	mutex_lock(&ksps_store_lock);
	state = find_kernel_symbol_exact("selinux_state");
	if (!state) {
		pr_warn("kernelsu: policy_store: 找不到 selinux_state，跳过策略托管\n");
		strscpy(ksps_state, "nostate", sizeof(ksps_state));
		mutex_unlock(&ksps_store_lock);
		return -ENODEV;
	}

	avc = find_kernel_symbol_exact("selinux_avc");
	ksps_real_avc = (void *)avc;
	ksps_avc_slot = (void **)(state + KSPS_STATE_AVC_OFF);
	if (!avc)
		pr_warn("kernelsu: policy_store: 未找到 selinux_avc，跳过 AVC 自管\n");

	ksps_policy_slot = (void **)(state + KSPS_STATE_POLICY_OFF);
	ksps_policy_mtx = (struct mutex *)(state + KSPS_STATE_MUTEX_OFF);
	ksps_addr = state + KSPS_STATE_POLICY_OFF;

	rc = ksps_publish_from_source_locked(NULL, true);
	if (rc) {
		kfree(ksps_snapshot);
		kfree(ksps_nodes);
		ksps_snapshot = NULL;
		ksps_nodes = NULL;
		ksps_clone = NULL;
		ksps_clone_addr = 0;
		ksps_sidtab_ok = 0U;
		ksps_perm_all_active = 0U;
		ksps_perm_cnt_active = 0U;
		strscpy(ksps_perm_types, "none", sizeof(ksps_perm_types));
		strscpy(ksps_state, (rc == -ENOMEM) ? "nomem" : "noanon",
			sizeof(ksps_state));
		ksps_refresh_alert();
		mutex_unlock(&ksps_store_lock);
		return rc;
	}

	/* 若 cve_gate 落盘了原厂 policy 地址，则从真原厂再建一版副本 */
	if (READ_ONCE(ksps_rebind_addr)) {
		int r2 = ksps_publish_from_source_locked(
			(void *)READ_ONCE(ksps_rebind_addr), true);

		if (r2)
			pr_warn("kernelsu: policy_store: rebind orig=0x%lx 失败 %d\n",
				READ_ONCE(ksps_rebind_addr), r2);
		else
			pr_info("kernelsu: policy_store: rebind 原厂 0x%lx 完成 policy=%px\n",
				READ_ONCE(ksps_rebind_addr),
				smp_load_acquire(ksps_policy_slot));
	}

	mutex_unlock(&ksps_store_lock);
	pr_info("kernelsu: policy_store: 内核托管副本就绪 (clone=%px, mode=%s, types=[%s])\n",
		ksps_clone, ksps_perm_all_active ? "all" : "minimal",
		ksps_perm_types);
	return 0;
}

void ksu_policy_store_refresh(void)
{
	void *cur;
	bool healthy;

	if (!READ_ONCE(ksu_bitmap_enabled))
		return;

	mutex_lock(&ksps_store_lock);
	ksps_ensure_real_avc_locked(true);
	if (!ksps_policy_slot || !ksps_clone) {
		mutex_unlock(&ksps_store_lock);
		return;
	}

	cur = smp_load_acquire(ksps_policy_slot);
	if (cur != ksps_clone) {
		(void)ksps_publish_from_source_locked(cur, true);
		mutex_unlock(&ksps_store_lock);
		return;
	}

	ksps_refresh_cnt++;
	healthy = ksps_clone_matches_snapshot(ksps_clone, ksps_snapshot);
	ksps_sidtab_ok = healthy ? 1U : 0U;
	if (!healthy && ksps_snapshot) {
		ksps_anomaly_cnt++;
		if (ksps_publish_from_source_locked(ksps_snapshot, false) == 0)
			ksps_sidtab_ok = 1U;
	}
	ksps_refresh_alert();
	mutex_unlock(&ksps_store_lock);
}


int ksu_policy_store_avcback(void)
{
	mutex_lock(&ksps_store_lock);
	if (!ksps_avc_slot || !ksps_real_avc) {
		ksps_avc_ok = 0U;
		mutex_unlock(&ksps_store_lock);
		return -ENODEV;
	}
	ksps_ensure_real_avc_locked(true);
	ksps_refresh_alert();
	mutex_unlock(&ksps_store_lock);
	return 0;
}

int ksu_policy_store_rebind_orig(unsigned long orig_addr)
{
	int rc;

	if (orig_addr != 0UL && !ksps_ptr_is_valid((const void *)orig_addr))
		return -EINVAL;

	mutex_lock(&ksps_store_lock);
	if (!ksps_policy_slot || !ksps_policy_mtx) {
		mutex_unlock(&ksps_store_lock);
		return -ENODEV;
	}

	if (orig_addr == 0UL) {
		/* orig_addr=0: rebuild the permissive clone from the healthy
		 * in-module baseline snapshot. */
		if (!ksps_snapshot ||
		    !ksps_offset_looks_sane(ksps_snapshot, true)) {
			mutex_unlock(&ksps_store_lock);
			return -ENOENT;
		}
		rc = ksps_publish_from_source_locked(ksps_snapshot, false);
		mutex_unlock(&ksps_store_lock);
		return rc;
	}

	if ((void *)orig_addr == ksps_clone ||
	    (void *)orig_addr == ksps_snapshot ||
	    (void *)orig_addr == ksps_restored) {
		mutex_unlock(&ksps_store_lock);
		return -EINVAL;
	}

	rc = ksps_publish_from_source_locked((void *)orig_addr, true);
	mutex_unlock(&ksps_store_lock);
	return rc;
}

int ksu_policy_store_restore(void)
{
	void *cur;
	void *real_ptr;
	void *old_clone = NULL;
	struct ksps_ebitmap_node *old_nodes = NULL;
	void *old_restored = NULL;
	void *new_restored = NULL;
	bool reuse_real;

	mutex_lock(&ksps_store_lock);
	if (!ksps_policy_slot || !ksps_policy_mtx) {
		mutex_unlock(&ksps_store_lock);
		return -ENODEV;
	}

	cur = smp_load_acquire(ksps_policy_slot);
	if (!ksps_clone || cur != ksps_clone) {
		ksps_ensure_real_avc_locked(true);
		strscpy(ksps_state, "restored", sizeof(ksps_state));
		ksps_refresh_alert();
		mutex_unlock(&ksps_store_lock);
		pr_info("kernelsu: policy_store: 当前 policy(%px) 非活跃放宽副本，维持非托管态\n",
			cur);
		return 0;
	}

	real_ptr = ksps_real;
	reuse_real = (real_ptr &&
		      ksps_offset_looks_sane(real_ptr, true) &&
		      ksps_snapshot &&
		      ksps_clone_matches_snapshot(real_ptr, ksps_snapshot));

	if (reuse_real) {
		mutex_lock(ksps_policy_mtx);
		if (smp_load_acquire(ksps_policy_slot) == ksps_clone)
			smp_store_release(ksps_policy_slot, real_ptr);
		ksps_ensure_real_avc_locked(true);
		mutex_unlock(ksps_policy_mtx);

		old_clone = ksps_clone;
		old_nodes = ksps_nodes;
		old_restored = ksps_restored;
		ksps_clone = NULL;
		ksps_nodes = NULL;
		ksps_clone_addr = 0;
		ksps_restored = NULL;
		ksps_sidtab_ok = 0U;
		ksps_perm_all_active = 0U;
		ksps_perm_cnt_active = 0U;
		strscpy(ksps_perm_types, "none", sizeof(ksps_perm_types));
		strscpy(ksps_state, "restored", sizeof(ksps_state));
		ksps_refresh_alert();
		mutex_unlock(&ksps_store_lock);

		synchronize_rcu();
		kfree(old_clone);
		kfree(old_nodes);
		kfree(old_restored);
		pr_info("kernelsu: policy_store: 已安全退回原厂策略指针 %px\n",
			real_ptr);
		return 0;
	}

	/* ksps_real was reclaimed or failed validation: never write back a
	 * potentially dangling pointer; publish a module-owned Enforcing page
	 * built from the healthy snapshot instead. */
	if (!ksps_snapshot || !ksps_offset_looks_sane(ksps_snapshot, true)) {
		mutex_unlock(&ksps_store_lock);
		pr_warn("kernelsu: policy_store: real=%px 不可用且无健康快照，保留当前副本\n",
			real_ptr);
		return -EINVAL;
	}

	new_restored = kzalloc(KSPS_SIZE, GFP_KERNEL);
	if (!new_restored) {
		mutex_unlock(&ksps_store_lock);
		return -ENOMEM;
	}
	memcpy(new_restored, ksps_snapshot, KSPS_SIZE);
	ksps_clear_perm_map(new_restored);

	mutex_lock(ksps_policy_mtx);
	if (smp_load_acquire(ksps_policy_slot) == ksps_clone)
		smp_store_release(ksps_policy_slot, new_restored);
	ksps_ensure_real_avc_locked(true);
	mutex_unlock(ksps_policy_mtx);

	old_clone = ksps_clone;
	old_nodes = ksps_nodes;
	old_restored = ksps_restored;
	ksps_restored = new_restored;
	ksps_clone = NULL;
	ksps_nodes = NULL;
	ksps_clone_addr = 0;
	ksps_real = NULL;
	ksps_sidtab_ok = 0U;
	ksps_perm_all_active = 0U;
	ksps_perm_cnt_active = 0U;
	strscpy(ksps_perm_types, "none", sizeof(ksps_perm_types));
	strscpy(ksps_state, "restored", sizeof(ksps_state));
	ksps_refresh_alert();
	mutex_unlock(&ksps_store_lock);

	synchronize_rcu();
	kfree(old_clone);
	kfree(old_nodes);
	if (old_restored && old_restored != new_restored)
		kfree(old_restored);
	pr_info("kernelsu: policy_store: 原指针(%px)不可复用，已发布模块 Enforcing 还原页 %px\n",
		real_ptr, new_restored);
	return 0;
}

void ksu_policy_store_get_status(struct ksu_hbn_policy_req *out)
{
	void *cur = NULL;
	u32 flags = 0U;
	bool is_active;

	if (!out)
		return;

	mutex_lock(&ksps_store_lock);
	ksps_ensure_real_avc_locked(false);
	if (ksps_policy_slot)
		cur = smp_load_acquire(ksps_policy_slot);

	is_active = (ksps_clone && cur == ksps_clone);
	if (ksps_avc_ok)
		flags |= KSU_POLICY_FLAG_AVC_OK;
	if (is_active) {
		if (ksps_perm_all_active)
			flags |= KSU_POLICY_FLAG_PERM_ALL;
		flags |= ((ksps_perm_cnt_active & 0xFFU) <<
			  KSU_POLICY_FLAG_PERM_CNT_SHIFT);
	}

	out->flags = flags;
	out->clone_addr = (__u64)(unsigned long)ksps_clone;
	out->real_addr = (__u64)(unsigned long)ksps_real;
	out->orig_addr = (__u64)(unsigned long)cur;
	out->sidtab_ok = ksps_sidtab_ok;
	out->reinstall_cnt = ksps_reinstall_cnt;
	out->anomaly_cnt = ksps_anomaly_cnt;
	out->active = is_active ? 1U : 0U;
	mutex_unlock(&ksps_store_lock);
}

bool ksu_policy_store_active(void)
{
	bool active;

	mutex_lock(&ksps_store_lock);
	active = (ksps_policy_slot && ksps_clone &&
		  smp_load_acquire(ksps_policy_slot) == ksps_clone);
	mutex_unlock(&ksps_store_lock);
	return active;
}

void ksu_policy_store_exit(void)
{
	void *cur = NULL;

	mutex_lock(&ksps_store_lock);
	if (!ksps_policy_slot) {
		mutex_unlock(&ksps_store_lock);
		return;
	}
	cur = smp_load_acquire(ksps_policy_slot);

	/* 活跃副本不写回旧指针，防止悬空解引用 */
	if (ksps_clone && cur == ksps_clone) {
		pr_warn("kernelsu: policy_store: 卸载时保留活跃副本（不写回旧指针）\n");
	} else {
		kfree(ksps_clone);
		kfree(ksps_nodes);
	}
	if (ksps_restored && cur == ksps_restored) {
		pr_warn("kernelsu: policy_store: 卸载时保留活跃 Enforcing 还原页\n");
	} else {
		kfree(ksps_restored);
	}
	kfree(ksps_snapshot);

	ksps_avc_slot = NULL;
	ksps_real_avc = NULL;
	ksps_policy_slot = NULL;
	ksps_policy_mtx = NULL;
	ksps_clone = NULL;
	ksps_real = NULL;
	ksps_snapshot = NULL;
	ksps_restored = NULL;
	ksps_nodes = NULL;
	strscpy(ksps_state, "off", sizeof(ksps_state));
	ksps_addr = 0;
	ksps_clone_addr = 0;
	ksps_sidtab_ok = 0U;
	ksps_avc_ok = 0U;
	ksps_perm_all_active = 0U;
	ksps_perm_cnt_active = 0U;
	strscpy(ksps_perm_types, "none", sizeof(ksps_perm_types));
	strscpy(ksps_alert, "off", sizeof(ksps_alert));
	mutex_unlock(&ksps_store_lock);
}

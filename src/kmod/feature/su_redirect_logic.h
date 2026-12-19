/* SPDX-License-Identifier: GPL-2.0
 * sucompat 纯逻辑：从 HBN ksu_prctl_dispatch.h 移植，去掉 CFI/user_ns/compat 无关部分。
 * 只做 syscall 分类 / 路径匹配 / 用户栈槽选择，无任何副作用、不依赖内核导出符号。
 */
#ifndef __KSU_H_SU_REDIRECT_LOGIC
#define __KSU_H_SU_REDIRECT_LOGIC

#ifdef SR_STUB_HOST
#include <stdint.h>
#include <stddef.h>
typedef uint64_t u64;
typedef uint32_t u32;
struct pt_regs;
#else
#include <linux/types.h>
#include <linux/stddef.h>
#include <linux/ptrace.h>
#endif

/* ARM64 native syscall numbers (kernel 5.10.43) */
#define SR_NR_FACCESSAT        48L
#define SR_NR_NEWFSTATAT       79L
#define SR_NR_FACCESSAT2      439L
#define SR_NR_EXECVE          221L
#define SR_NR_EXECVEAT        281L
#define SR_AT_EMPTY_PATH   0x1000U

enum sr_kind {
	SR_NONE = 0,
	SR_EXEC = 1,
	SR_STAT = 2,
};

/* 分类 sys_enter：命中 exec/stat 时返回路径指针所在寄存器下标(x0 或 x1)。 */
static inline enum sr_kind sr_classify(long nr, const u64 regs[6],
				       int stat_redirect, int *path_reg_idx)
{
	if (path_reg_idx)
		*path_reg_idx = -1;
	if (!regs)
		return SR_NONE;

	if (nr == SR_NR_EXECVE) {
		if (path_reg_idx)
			*path_reg_idx = 0;
		return SR_EXEC;
	}
	if (nr == SR_NR_EXECVEAT) {
		if (((u32)regs[4] & SR_AT_EMPTY_PATH) != 0U)
			return SR_NONE;
		if (path_reg_idx)
			*path_reg_idx = 1;
		return SR_EXEC;
	}
	if (stat_redirect) {
		if (nr == SR_NR_FACCESSAT || nr == SR_NR_FACCESSAT2) {
			if (path_reg_idx)
				*path_reg_idx = 1;
			return SR_STAT;
		}
		if (nr == SR_NR_NEWFSTATAT) {
			if (((u32)regs[3] & SR_AT_EMPTY_PATH) != 0U)
				return SR_NONE;
			if (path_reg_idx)
				*path_reg_idx = 1;
			return SR_STAT;
		}
	}
	return SR_NONE;
}

static inline int sr_has_prefix(const char *path, size_t len,
				const char *prefix, size_t plen)
{
	size_t i;

	if (!path || !prefix || len <= plen)
		return 0;
	for (i = 0; i < plen; i++)
		if (path[i] != prefix[i])
			return 0;
	return 1;
}

/* sr_path_should_redirect: 是否把该路径重定向到目标 su.
 * 命中: 裸 su, ./su, 以及标准系统目录下以 su 结尾的路径.
 * 已是目标路径则放行, 避开 /data/local/tmp 等路径. */
static inline int sr_path_should_redirect(const char *path, size_t max_len,
					  const char *target)
{
	size_t len = 0, i;

	if (!path || max_len == 0U)
		return 0;
	while (len < max_len && path[len] != '\0')
		len++;
	if (len == 0U || len >= max_len)
		return 0;

	if (target && target[0] != '\0') {
		int same = 1;
		for (i = 0U; i <= len; i++) {
			if (path[i] != target[i]) { same = 0; break; }
			if (target[i] == '\0') break;
		}
		if (same && target[len] == '\0')
			return 0;
	}

	if (len == 2U && path[0] == 's' && path[1] == 'u')
		return 1;
	if (len == 4U && path[0] == '.' && path[1] == '/' &&
	    path[2] == 's' && path[3] == 'u')
		return 1;
	if (len < 3U || path[len-3U] != '/' || path[len-2U] != 's' ||
	    path[len-1U] != 'u')
		return 0;

	if (sr_has_prefix(path, len, "/system/", 8U) ||
	    sr_has_prefix(path, len, "/vendor/", 8U) ||
	    sr_has_prefix(path, len, "/product/", 9U) ||
	    sr_has_prefix(path, len, "/system_ext/", 12U) ||
	    sr_has_prefix(path, len, "/odm/", 5U) ||
	    sr_has_prefix(path, len, "/apex/", 6U) ||
	    sr_has_prefix(path, len, "/sbin/", 6U) ||
	    sr_has_prefix(path, len, "/debug_ramdisk/", 15U) ||
	    sr_has_prefix(path, len, "/bin/", 5U) ||
	    sr_has_prefix(path, len, "/xbin/", 6U))
		return 1;
	return 0;
}

/* 在用户栈 sp 下方挑选 16 字节对齐的暂存槽。 */
static inline int sr_pick_stack_slot(u64 user_sp, size_t need_bytes, u64 *dst)
{
	u64 page_off, aligned_need, dst_v;

	if (!dst || user_sp <= 0x10000ULL || need_bytes == 0U || need_bytes > 64U)
		return 0;
	page_off = user_sp & 0xFFFULL;
	aligned_need = ((u64)need_bytes + 15ULL) & ~0xFULL;
	if (page_off >= 256ULL)
		dst_v = (user_sp - 256ULL) & ~0xFULL;
	else if (page_off >= 64ULL)
		dst_v = (user_sp - 64ULL) & ~0xFULL;
	else if (page_off >= aligned_need)
		dst_v = (user_sp - aligned_need) & ~0xFULL;
	else
		dst_v = (user_sp - 256ULL) & ~0xFULL;
	if (dst_v >= user_sp || (user_sp - dst_v) < (u64)need_bytes)
		return 0;
	*dst = dst_v;
	return 1;
}

/* sys_enter 原子上下文入口；由 hook/syscall_hook_manager.c 在每个 syscall 上调用 */
void sr_try_redirect_su_path(struct pt_regs *regs, long id);
void sr_init(void);

#endif

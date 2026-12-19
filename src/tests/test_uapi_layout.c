/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Host-side compile-time guard for the step-5/step-13 su management UAPI.
 * The kernel side asserts the same sizes and ioctl command numbers in
 * feature/ksu_hbn_fd.c, so a one-sided layout edit fails the build/tests.
 */
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "ksu_hbn_fd_uapi.h"

_Static_assert(sizeof(struct ksu_hbn_fd_info) == 32, "info layout");
_Static_assert(sizeof(struct ksu_hbn_fd_allow_req) == 800, "allow layout");
_Static_assert(sizeof(struct ksu_hbn_fd_audit_info) == 828, "audit layout");
_Static_assert(sizeof(struct ksu_hbn_fd_audit_event) == 40, "event layout");
_Static_assert(sizeof(struct ksu_hbn_policy_req) == 56, "policy layout");
_Static_assert(sizeof(struct ksu_hbn_fd_grant_ctx_req) == 112,
               "grant ctx layout");
_Static_assert(offsetof(struct ksu_hbn_fd_allow_req, key) == 28,
               "allow.key offset");
_Static_assert(offsetof(struct ksu_hbn_fd_allow_req, uids) == 284,
               "allow.uids offset");
_Static_assert(offsetof(struct ksu_hbn_fd_audit_info, su_domain_cfg) == 60,
               "audit.su_domain_cfg offset");
_Static_assert(offsetof(struct ksu_hbn_fd_audit_info, active_domain) == 124,
               "audit.active_domain offset");
_Static_assert(offsetof(struct ksu_hbn_fd_audit_info, recent_events) == 188,
               "audit.recent_events offset");
_Static_assert(offsetof(struct ksu_hbn_policy_req, orig_addr) == 16,
               "policy.orig_addr offset");
_Static_assert(offsetof(struct ksu_hbn_policy_req, sidtab_ok) == 40,
               "policy.sidtab_ok offset");
_Static_assert(offsetof(struct ksu_hbn_policy_req, active) == 52,
               "policy.active offset");
_Static_assert(offsetof(struct ksu_hbn_fd_grant_ctx_req, context) == 40,
               "grant_ctx.context offset");
_Static_assert(offsetof(struct ksu_hbn_fd_grant_ctx_req, flags) == 104,
               "grant_ctx.flags offset");
_Static_assert(KSU_HBN_FD_IOC_INFO == 0x80204b23UL, "IOC_INFO number");
_Static_assert(KSU_HBN_FD_IOC_ALLOWLIST == 0xc3204b24UL, "IOC_ALLOWLIST number");
_Static_assert(KSU_HBN_FD_IOC_AUDIT == 0x833c4b25UL, "IOC_AUDIT number");
_Static_assert(KSU_HBN_FD_IOC_POLICY_CTL == 0xc0384b22UL,
               "IOC_POLICY_CTL number");
_Static_assert(KSU_HBN_FD_IOC_GRANT_ROOT_CTX == 0x40704b26UL,
               "IOC_GRANT_ROOT_CTX number");

int main(void)
{
	assert(sizeof(struct ksu_hbn_fd_info) == 32);
	assert(sizeof(struct ksu_hbn_fd_allow_req) == 800);
	assert(sizeof(struct ksu_hbn_fd_audit_info) == 828);
	assert(sizeof(struct ksu_hbn_fd_audit_event) == 40);
	assert(sizeof(struct ksu_hbn_policy_req) == 56);
	assert(sizeof(struct ksu_hbn_fd_grant_ctx_req) == 112);
	assert((unsigned long)KSU_HBN_FD_IOC_INFO == 0x80204b23UL);
	assert((unsigned long)KSU_HBN_FD_IOC_ALLOWLIST == 0xc3204b24UL);
	assert((unsigned long)KSU_HBN_FD_IOC_AUDIT == 0x833c4b25UL);
	assert((unsigned long)KSU_HBN_FD_IOC_POLICY_CTL == 0xc0384b22UL);
	assert((unsigned long)KSU_HBN_FD_IOC_GRANT_ROOT_CTX == 0x40704b26UL);
	puts("[PASS] step13 su management UAPI layout and ioctl numbers");
	return 0;
}

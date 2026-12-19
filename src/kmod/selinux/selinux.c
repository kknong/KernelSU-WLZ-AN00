#include "infra/hbn_data_syms.h"
#include "selinux.h"
#include "linux/cred.h"
#include "linux/sched.h"
#include "objsec.h"
#include "linux/version.h"
#include "klog.h" // IWYU pragma: keep
#include "feature/lio_manager_fd.h"
#include "ksu.h"
#include <linux/moduleparam.h>
#include <linux/atomic.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/security.h>
#include <linux/lsm_hooks.h>
#include "policy/allowlist.h"
#include "manager/manager_identity.h"
#include "selinux/bitmap/policy_store.h"
#include "su_domain_select.h"
#include "uapi/ksu_hbn_fd.h"

/*
 * Cached SID values for frequently checked contexts.
 * These are resolved once at init and used for fast u32 comparison
 * instead of expensive string operations on every check.
 *
 * A value of 0 means "no cached SID is available" for that context.
 * This covers both the initial "not yet cached" state and any case
 * where resolving the SID (e.g. via security_secctx_to_secid) failed.
 * In all such cases we intentionally fall back to the slower
 * string-based comparison path; this degrades performance only and
 * does not cause a functional failure.
 */
static u32 cached_su_sid __read_mostly = 0;
static u32 cached_zygote_sid __read_mostly = 0;
static u32 cached_init_sid __read_mostly = 0;
u32 ksu_file_sid __read_mostly = 0;

static int transive_to_domain(const char *domain, struct cred *cred, bool clear_exec_sid)
{
    u32 sid;
    int error;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    struct task_security_struct *tsec;
#else
    struct cred_security_struct *tsec;
#endif
    tsec = selinux_cred(cred);
    if (!tsec) {
        pr_err("tsec == NULL!\n");
        return -1;
    }
    error = security_secctx_to_secid(domain, strlen(domain), &sid);
    if (error) {
        pr_info("security_secctx_to_secid %s -> sid: %d, error: %d\n", domain, sid, error);
    }
    if (!error) {
        tsec->sid = sid;
        tsec->create_sid = 0;
        tsec->keycreate_sid = 0;
        tsec->sockcreate_sid = 0;
        if (clear_exec_sid) {
            tsec->exec_sid = 0;
        }
    }
    return error;
}

/* ---------------------------------------------------------------------------
 * HBN 式域切换（移植自 _ksu_hbn_eval/kmod/ksu_selinux.c）
 *
 * HBN 的做法：init 阶段把 su_domain（auto 依次探 system_server/init/kernel/su）
 * 解析成 SID 缓存；每次提权前 ksu_selinux_apply_cred() 直接把缓存 sid 写进
 * new_cred->security（经 lbs_cred 偏移校验），再 security_cred_getsecid() 回读校验。
 * 全程不在钩子上下文调用 security_secctx_to_secid()。
 *
 * 我们的对照实测：直接在 execve 钩子里解析 secctx 会把 libsu 的 root shell 挂住
 * （"Unable to create a shell!"），所以必须照 HBN 拆成「init 缓存 + 热路径直写」。
 * -------------------------------------------------------------------------*/
static u32 ksu_su_sid __read_mostly;
static char ksu_su_sid_domain[64] __read_mostly = "unresolved";
static char ksu_su_sid_cfg[64] __read_mostly = "";
static int ksu_lbs_cred_offset = -1;

/* HBN parity: resolve cred->security + lbs_cred and cross-check it
 * against exported security_cred_getsecid() before direct sid writes. */
static struct task_security_struct *ksu_cred_tsec(const struct cred *cred)
{
    if (!cred || !cred->security)
        return NULL;
    if (ksu_lbs_cred_offset >= 0)
        return (struct task_security_struct *)((u8 *)cred->security +
                                               ksu_lbs_cred_offset);
    return selinux_cred(cred);
}

static int ksu_probe_lbs_cred(void)
{
    u32 cur_sid = 0U;
    const struct cred *cur;
    const struct task_security_struct *tsec;
    int lbs;

    if (ksu_lbs_cred_offset >= 0)
        return ksu_lbs_cred_offset;
    if (!ksu_hbn_selinux_blob_sizes_p)
        return -1;
    lbs = ksu_hbn_selinux_blob_sizes_p->lbs_cred;
    if (lbs < 0 || lbs > 256 || (lbs & 3))
        return -1;
    cur = current_cred();
    if (!cur || !cur->security)
        return -1;
    security_cred_getsecid(cur, &cur_sid);
    if (!cur_sid)
        return -1;
    tsec = (const struct task_security_struct *)((const u8 *)cur->security + lbs);
    if (tsec->sid != cur_sid)
        return -1;
    ksu_lbs_cred_offset = lbs;
    return lbs;
}

static void ksu_canonicalize_sid_name(u32 sid, const char *fallback,
                                      char *out, size_t out_sz)
{
    char *secctx = NULL;
    u32 seclen = 0U;

    if (sid != 0U &&
        security_secid_to_secctx(sid, &secctx, &seclen) == 0 &&
        secctx != NULL) {
        size_t n = seclen < out_sz - 1U ? seclen : out_sz - 1U;

        memcpy(out, secctx, n);
        out[n] = '\0';
        security_release_secctx(secctx, seclen);
        return;
    }
    ksu_su_domain_copy(out, out_sz, fallback ? fallback : "unknown");
}

/* Audit/observability state, aligned with HBN kmod/ksu_selinux.c:
 * domain_verified / grant_count / domain_switch_{,fail_}_count and the
 * resolved active domain exposed through read-only sysfs parameters. */
static atomic_t ksu_su_grant_cnt = ATOMIC_INIT(0);
static atomic_t ksu_su_switch_cnt = ATOMIC_INIT(0);
static atomic_t ksu_su_switch_fail_cnt = ATOMIC_INIT(0);

static unsigned int ksu_su_grant_count;
module_param_named(su_grant_count, ksu_su_grant_count, uint, 0400);
MODULE_PARM_DESC(su_grant_count, "kernelsu: su root grants observed");

static unsigned int ksu_su_domain_switch_count;
module_param_named(su_domain_switch_count, ksu_su_domain_switch_count, uint, 0400);
MODULE_PARM_DESC(su_domain_switch_count, "kernelsu: su cred domain switches verified");

static unsigned int ksu_su_domain_switch_fail_count;
module_param_named(su_domain_switch_fail_count, ksu_su_domain_switch_fail_count, uint, 0400);
MODULE_PARM_DESC(su_domain_switch_fail_count, "kernelsu: su cred domain switches failed");

static unsigned int ksu_su_domain_verified;
module_param_named(su_domain_verified, ksu_su_domain_verified, uint, 0400);
MODULE_PARM_DESC(su_domain_verified, "kernelsu: 1 if resolved su domain and cred blob verified");

static char ksu_su_domain_active[64] = "unresolved";
module_param_string(su_domain_active, ksu_su_domain_active,
                    sizeof(ksu_su_domain_active), 0400);
MODULE_PARM_DESC(su_domain_active, "kernelsu: resolved su SELinux domain context");

/* HBN-style recent-event ring.  The grant hot path may run in task-work or
 * ioctl context, so use a spinlock and never allocate/sleep while recording. */
static DEFINE_SPINLOCK(ksu_su_audit_lock);
static struct ksu_hbn_fd_audit_event ksu_su_audit_ring[KSU_HBN_FD_AUDIT_MAX_EVENTS];
static u32 ksu_su_audit_head;
static u32 ksu_su_audit_total;

static void ksu_su_audit_inc(atomic_t *cnt, unsigned int *publish)
{
    atomic_inc(cnt);
    WRITE_ONCE(*publish, (unsigned int)atomic_read(cnt));
}

static void ksu_su_audit_record(u32 uid, u32 pid, u32 from_sid, u32 to_sid,
                                u32 flags, const char *comm)
{
    unsigned long lock_flags;
    struct ksu_hbn_fd_audit_event *ev;
    u32 slot;

    spin_lock_irqsave(&ksu_su_audit_lock, lock_flags);
    slot = ksu_su_audit_head % KSU_HBN_FD_AUDIT_MAX_EVENTS;
    ev = &ksu_su_audit_ring[slot];
    memset(ev, 0, sizeof(*ev));
    ev->uid = uid;
    ev->pid = pid;
    ev->from_sid = from_sid;
    ev->to_sid = to_sid;
    ev->flags = flags;
    strscpy(ev->comm, comm ? comm : "", sizeof(ev->comm));
    ksu_su_audit_head = (ksu_su_audit_head + 1U) % KSU_HBN_FD_AUDIT_MAX_EVENTS;
    if (ksu_su_audit_total < KSU_HBN_FD_AUDIT_MAX_EVENTS)
        ksu_su_audit_total++;
    spin_unlock_irqrestore(&ksu_su_audit_lock, lock_flags);
}

static int ksu_su_secctx_resolve(const char *ctx, u32 *out_sid, void *priv)
{
    u32 sid = 0;
    int rc;

    (void)priv;
    rc = security_secctx_to_secid(ctx, strlen(ctx), &sid);
    if (rc == 0 && sid != 0) {
        *out_sid = sid;
        return 0;
    }
    pr_info("kernelsu: su domain candidate %s unresolved (rc=%d sid=%u)\n",
            ctx, rc, sid);
    return rc < 0 ? rc : -ENOENT;
}

/* Snapshot the live su_domain module param (may be rewritten via sysfs). */
static void ksu_su_domain_cfg_snapshot(char *out, size_t out_sz)
{
    const char *src = ksu_get_default_su_domain();
    char raw[KSU_SU_DOMAIN_CTX_MAX];
    size_t i = 0;

    if (!out || out_sz == 0)
        return;
    out[0] = '\0';
    if (!src)
        return;
    while (i + 1 < sizeof(raw)) {
        char ch = READ_ONCE(src[i]);

        raw[i] = ch;
        if (!ch)
            break;
        i++;
    }
    raw[sizeof(raw) - 1] = '\0';
    ksu_su_domain_normalize(raw, out, out_sz);
}

int ksu_cache_su_domain_sid(const char *domain)
{
    char cfg[KSU_SU_DOMAIN_CTX_MAX];
    char picked[KSU_SU_DOMAIN_CTX_MAX];
    u32 sid = 0;
    const struct cred *cur;
    int rc;

    ksu_su_domain_normalize(domain, cfg, sizeof(cfg));
    rc = ksu_su_domain_select(cfg, ksu_su_secctx_resolve, NULL, &sid,
                              picked, sizeof(picked));
    ksu_su_domain_copy(ksu_su_sid_cfg, sizeof(ksu_su_sid_cfg), cfg);
    if (rc != 0 || sid == 0) {
        /* disabled ("none"/"off"/"0") or nothing resolved: leave the cred
         * domain untouched, which is always safe under the bitmap. */
        WRITE_ONCE(ksu_su_sid, 0);
        ksu_su_domain_copy(ksu_su_sid_domain, sizeof(ksu_su_sid_domain),
                           picked[0] ? picked : "unresolved");
        ksu_su_domain_copy(ksu_su_domain_active, sizeof(ksu_su_domain_active),
                           ksu_su_sid_domain);
        WRITE_ONCE(ksu_su_domain_verified, 0);
        pr_warn("kernelsu: su domain cfg='%s' not applied (%s, rc=%d)\n",
                cfg, ksu_su_sid_domain, rc);
        return -EINVAL;
    }

    WRITE_ONCE(ksu_su_sid, sid);
    ksu_su_domain_copy(ksu_su_sid_domain, sizeof(ksu_su_sid_domain), picked);
    ksu_canonicalize_sid_name(sid, picked, ksu_su_domain_active,
                              sizeof(ksu_su_domain_active));

    /* HBN parity: probe selinux_blob_sizes.lbs_cred and verify the live
     * task_security_struct.sid through exported security_cred_getsecid(). */
    WRITE_ONCE(ksu_su_domain_verified, 0);
    if (ksu_probe_lbs_cred() >= 0) {
        u32 cur_sid = 0U;

        cur = current_cred();
        if (cur) {
            security_cred_getsecid(cur, &cur_sid);
            if (cur_sid)
                WRITE_ONCE(ksu_su_domain_verified, 1);
        }
    }
    pr_info("kernelsu: cached su domain cfg=%s -> %s sid=%u verified=%u\n",
            cfg, picked, sid, READ_ONCE(ksu_su_domain_verified));
    return 0;
}

u32 ksu_cached_su_domain_sid(void)
{
    return READ_ONCE(ksu_su_sid);
}

static bool ksu_apply_cached_domain(const char *domain, struct cred *cred)
{
    char live[KSU_SU_DOMAIN_CTX_MAX];
    u32 sid;
    u32 after;
    u32 from_sid;
    struct task_security_struct *tsec;

    if (!domain || !domain[0])
        return false;

    /* Runtime su_domain changes (0600 sysfs param) take effect on the next
     * grant: re-resolve when the live cfg differs from the cached one. */
    ksu_su_domain_cfg_snapshot(live, sizeof(live));
    if (live[0] && strcmp(live, ksu_su_sid_cfg)) {
        pr_info("kernelsu: su_domain cfg changed '%s' -> '%s', re-resolving\n",
                ksu_su_sid_cfg, live);
        (void)ksu_cache_su_domain_sid(live);
    }

    sid = READ_ONCE(ksu_su_sid);
    /* "auto" resolves to the cached su domain; explicit per-app profiles must
     * name the same context. Anything else falls through to the caller. */
    if (strcmp(domain, "auto") && strcmp(domain, ksu_su_sid_domain))
        return false;

    ksu_su_audit_inc(&ksu_su_grant_cnt, &ksu_su_grant_count);

    (void)ksu_probe_lbs_cred();
    tsec = ksu_cred_tsec(cred);
    from_sid = 0U;
    if (cred)
        security_cred_getsecid(cred, &from_sid);
    if (!from_sid && tsec)
        from_sid = tsec->sid;
    if (!sid || !tsec || !from_sid) {
        ksu_su_audit_inc(&ksu_su_switch_fail_cnt, &ksu_su_domain_switch_fail_count);
        ksu_su_audit_record(current_uid().val, (u32)current->pid, from_sid,
                            from_sid, KSU_HBN_FD_AUDIT_FLAG_SW_FAILED,
                            current->comm);
        if (!tsec)
            pr_warn("kernelsu: su domain switch failed: tsec NULL pid=%d\n",
                    current->pid);
        return true;
    }

    /* HBN ksu_tsec_validate_and_apply(): refuse to write unless the live
     * tsec->sid matches security_cred_getsecid(), then converge the cred. */
    if (tsec->sid != from_sid) {
        ksu_su_audit_inc(&ksu_su_switch_fail_cnt, &ksu_su_domain_switch_fail_count);
        ksu_su_audit_record(current_uid().val, (u32)current->pid, from_sid,
                            from_sid, KSU_HBN_FD_AUDIT_FLAG_SW_FAILED,
                            current->comm);
        pr_warn("kernelsu: su domain switch refused: tsec=%u getsecid=%u pid=%d\n",
                tsec->sid, from_sid, current->pid);
        return true;
    }

    tsec->osid = sid;
    tsec->sid = sid;
    tsec->exec_sid = 0;
    tsec->create_sid = 0;
    tsec->keycreate_sid = 0;
    tsec->sockcreate_sid = 0;

    /* Per-cred verification via exported security_cred_getsecid() before
     * commit_creds(). */
    after = 0U;
    security_cred_getsecid(cred, &after);
    if (!after)
        after = READ_ONCE(tsec->sid);
    if (after == sid) {
        ksu_su_audit_inc(&ksu_su_switch_cnt, &ksu_su_domain_switch_count);
        ksu_su_audit_record(current_uid().val, (u32)current->pid, from_sid,
                            sid, KSU_HBN_FD_AUDIT_FLAG_DOMAIN_SW,
                            current->comm);
    } else {
        ksu_su_audit_inc(&ksu_su_switch_fail_cnt, &ksu_su_domain_switch_fail_count);
        ksu_su_audit_record(current_uid().val, (u32)current->pid, from_sid,
                            after, KSU_HBN_FD_AUDIT_FLAG_SW_FAILED,
                            current->comm);
        pr_warn("kernelsu: su domain verify mismatch want=%u got=%u pid=%d\n",
                sid, after, current->pid);
    }
    return true;
}


/* HBN ksu_selinux_apply_cred_ctx(ctx_override != NULL) semantics:
 * resolve the explicit context once for this new credential only.  Never
 * touches the global cached su domain / active domain; returns a negative
 * errno when the context cannot be resolved or the per-cred read-back fails
 * so the caller can abort_creds() without committing anything. */
int ksu_apply_explicit_domain(const char *ctx_override, struct cred *cred)
{
    char cfg[KSU_SU_DOMAIN_CTX_MAX];
    char picked[KSU_SU_DOMAIN_CTX_MAX];
    u32 sid = 0;
    u32 from_sid = 0;
    u32 after = 0;
    struct task_security_struct *tsec;
    int rc;

    if (!ctx_override || !ctx_override[0] || !cred)
        return -EINVAL;

    ksu_su_domain_normalize(ctx_override, cfg, sizeof(cfg));
    if (!cfg[0])
        return -EINVAL;

    ksu_su_audit_inc(&ksu_su_grant_cnt, &ksu_su_grant_count);

    if (ksu_su_domain_disabled(cfg)) {
        /* explicit "none"/"off"/"0": keep the original domain */
        return 0;
    }

    rc = ksu_su_domain_select(cfg, ksu_su_secctx_resolve, NULL, &sid,
                              picked, sizeof(picked));
    if (rc != 0 || sid == 0) {
        ksu_su_audit_inc(&ksu_su_switch_fail_cnt,
                         &ksu_su_domain_switch_fail_count);
        ksu_su_audit_record(current_uid().val, (u32)current->pid, 0, 0,
                            KSU_HBN_FD_AUDIT_FLAG_SW_FAILED, current->comm);
        pr_warn("kernelsu: explicit domain '%s' unresolved rc=%d\n", cfg, rc);
        return rc < 0 ? rc : -ENOENT;
    }

    (void)ksu_probe_lbs_cred();
    tsec = ksu_cred_tsec(cred);
    from_sid = 0U;
    security_cred_getsecid(cred, &from_sid);
    if (!from_sid && tsec)
        from_sid = tsec->sid;
    if (!tsec || !from_sid || tsec->sid != from_sid) {
        ksu_su_audit_inc(&ksu_su_switch_fail_cnt,
                         &ksu_su_domain_switch_fail_count);
        ksu_su_audit_record(current_uid().val, (u32)current->pid, from_sid,
                            from_sid, KSU_HBN_FD_AUDIT_FLAG_SW_FAILED,
                            current->comm);
        pr_warn("kernelsu: explicit domain refused tsec=%u getsecid=%u pid=%d\n",
                tsec ? tsec->sid : 0U, from_sid, current->pid);
        return tsec ? -EINVAL : -ENODEV;
    }

    tsec->osid = sid;
    tsec->sid = sid;
    tsec->exec_sid = 0;
    tsec->create_sid = 0;
    tsec->keycreate_sid = 0;
    tsec->sockcreate_sid = 0;

    security_cred_getsecid(cred, &after);
    if (!after)
        after = READ_ONCE(tsec->sid);
    if (after != sid) {
        ksu_su_audit_inc(&ksu_su_switch_fail_cnt,
                         &ksu_su_domain_switch_fail_count);
        ksu_su_audit_record(current_uid().val, (u32)current->pid, from_sid,
                            after, KSU_HBN_FD_AUDIT_FLAG_SW_FAILED,
                            current->comm);
        pr_warn("kernelsu: explicit domain verify mismatch want=%u got=%u pid=%d\n",
                sid, after, current->pid);
        return -EINVAL;
    }

    ksu_su_audit_inc(&ksu_su_switch_cnt, &ksu_su_domain_switch_count);
    ksu_su_audit_record(current_uid().val, (u32)current->pid, from_sid, sid,
                        KSU_HBN_FD_AUDIT_FLAG_DOMAIN_SW, current->comm);
    pr_info("kernelsu: explicit domain switch -> %s (sid=%u) pid=%d\n",
            picked, sid, current->pid);
    return 0;
}

void ksu_selinux_fill_audit_info(struct ksu_hbn_fd_audit_info *out)
{
    char cfg[KSU_SU_DOMAIN_CTX_MAX];
    u16 allow_total = 0;
    u32 total;
    u32 start;
    u32 i;
    unsigned long lock_flags;

    if (!out)
        return;

    memset(out, 0, sizeof(*out));
    ksu_su_domain_cfg_snapshot(cfg, sizeof(cfg));
    (void)ksu_get_allow_list(NULL, 0, NULL, &allow_total, true);

    out->version = KSU_VERSION;
    /* The factory read-only policydb is never written; the live pointer is
     * switched to the module-managed clone instead. */
    out->policy_modified = 0U;
#ifdef CONFIG_HKIP_SELINUX_PROT
    out->hkip_selinux_prot = 1U;
#else
    out->hkip_selinux_prot = 0U;
#endif
    out->domain_switch_enabled = (cfg[0] && !ksu_su_domain_disabled(cfg)) ? 1U : 0U;
    out->domain_verified = READ_ONCE(ksu_su_domain_verified);
    out->lbs_cred_offset = ksu_lbs_cred_offset >= 0 ? (u32)ksu_lbs_cred_offset : 0U;
    out->target_secid = READ_ONCE(ksu_su_sid);
    out->grant_count = READ_ONCE(ksu_su_grant_count);
    out->domain_switch_count = READ_ONCE(ksu_su_domain_switch_count);
    out->domain_switch_fail_count = READ_ONCE(ksu_su_domain_switch_fail_count);
    out->allow_count = allow_total;
    out->manager_uid = ksu_is_manager_appid_valid()
                           ? (u32)ksu_get_manager_appid()
                           : 0U;
    out->policy_store_active = ksu_policy_store_active() ? 1U : 0U;
    ksu_su_domain_copy(out->su_domain_cfg, sizeof(out->su_domain_cfg), cfg);
    ksu_su_domain_copy(out->active_domain, sizeof(out->active_domain),
                       ksu_su_domain_active);

    spin_lock_irqsave(&ksu_su_audit_lock, lock_flags);
    total = ksu_su_audit_total;
    out->recent_count = total;
    if (total > 0U) {
        start = (total < KSU_HBN_FD_AUDIT_MAX_EVENTS) ? 0U : ksu_su_audit_head;
        for (i = 0U; i < total && i < KSU_HBN_FD_AUDIT_MAX_EVENTS; i++) {
            u32 idx = (start + i) % KSU_HBN_FD_AUDIT_MAX_EVENTS;

            out->recent_events[i] = ksu_su_audit_ring[idx];
        }
    }
    spin_unlock_irqrestore(&ksu_su_audit_lock, lock_flags);
}

void setup_selinux(const char *domain, struct cred *cred)
{
    if (lio_fake_policy_active()) {
        /* The fake/bitmap policydb cannot resolve contexts, but a cached SID
         * can be applied directly (HBN semantics). */
        if (ksu_apply_cached_domain(domain, cred)) {
            u32 sid = READ_ONCE(ksu_su_sid);

            if (sid)
                pr_info("kernelsu: domain switch -> %s (sid=%u) pid=%d\n",
                        ksu_su_sid_domain, sid, current->pid);
            else
                pr_info("kernelsu: su domain switch disabled (no cached sid) pid=%d\n",
                        current->pid);
            return;
        }
        pr_info("kernelsu: skip selinux domain switch to %s (no cached sid)\n", domain);
        return;
    }

    /* Real policydb path: honour su_domain=auto by probing candidates. */
    if (domain && !strcmp(domain, "auto")) {
        char picked[KSU_SU_DOMAIN_CTX_MAX];
        u32 sid = 0;

        if (ksu_su_domain_select("auto", ksu_su_secctx_resolve, NULL, &sid,
                                 picked, sizeof(picked)) == 0 && sid) {
            if (transive_to_domain(picked, cred, false))
                pr_err("transive domain failed: %s\n", picked);
        } else {
            pr_warn("kernelsu: su_domain=auto unresolved\n");
        }
        return;
    }

    if (transive_to_domain(domain, cred, false)) {
        pr_err("transive domain failed.\n");
        return;
    }
}

void setup_ksu_cred(void)
{
    if (transive_to_domain(KERNEL_SU_CONTEXT, ksu_cred, false)) {
        pr_err("setup ksu cred failed.\n");
    }
}

void setenforce(bool enforce)
{
#ifdef CONFIG_SECURITY_SELINUX_DEVELOP
    KSU_SELINUX_STATE.enforcing = enforce;
#endif
}

bool getenforce(void)
{
#ifdef CONFIG_SECURITY_SELINUX_DISABLE
    if (KSU_SELINUX_STATE.disabled) {
        return false;
    }
#endif

#ifdef CONFIG_SECURITY_SELINUX_DEVELOP
    return KSU_SELINUX_STATE.enforcing;
#else
    return true;
#endif
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 14, 0)
struct lsm_context {
    char *context;
    u32 len;
};

static int __security_secid_to_secctx(u32 secid, struct lsm_context *cp)
{
    return security_secid_to_secctx(secid, &cp->context, &cp->len);
}
static void __security_release_secctx(struct lsm_context *cp)
{
    security_release_secctx(cp->context, cp->len);
}
#else
#define __security_secid_to_secctx security_secid_to_secctx
#define __security_release_secctx security_release_secctx
#endif

/*
 * Initialize cached SID values for frequently checked SELinux contexts.
 * Called once after SELinux policy is loaded (post-fs-data).
 * This eliminates expensive string comparisons in hot paths.
 */
void cache_sid(void)
{
    int err;

    err = security_secctx_to_secid(KERNEL_SU_CONTEXT, strlen(KERNEL_SU_CONTEXT), &cached_su_sid);
    if (err) {
        pr_warn("Failed to cache kernel su domain SID: %d\n", err);
        cached_su_sid = 0;
    } else {
        pr_info("Cached su SID: %u\n", cached_su_sid);
    }

    err = security_secctx_to_secid(ZYGOTE_CONTEXT, strlen(ZYGOTE_CONTEXT), &cached_zygote_sid);
    if (err) {
        pr_warn("Failed to cache zygote SID: %d\n", err);
        cached_zygote_sid = 0;
    } else {
        pr_info("Cached zygote SID: %u\n", cached_zygote_sid);
    }

    err = security_secctx_to_secid(INIT_CONTEXT, strlen(INIT_CONTEXT), &cached_init_sid);
    if (err) {
        pr_warn("Failed to cache init SID: %d\n", err);
        cached_init_sid = 0;
    } else {
        pr_info("Cached init SID: %u\n", cached_init_sid);
    }

    err = security_secctx_to_secid(KSU_FILE_CONTEXT, strlen(KSU_FILE_CONTEXT), &ksu_file_sid);
    if (err) {
        pr_warn("Failed to cache ksu_file SID: %d\n", err);
        ksu_file_sid = 0;
    } else {
        pr_info("Cached ksu_file SID: %u\n", ksu_file_sid);
    }
}

/*
 * Fast path: compare task's SID directly against cached value.
 * Falls back to string comparison if cache is not initialized.
 */
static bool is_sid_match(const struct cred *cred, u32 cached_sid, const char *fallback_context)
{
    if (!cred) {
        return false;
    }
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    const struct task_security_struct *tsec = selinux_cred(cred);
#else
    const struct cred_security_struct *tsec = selinux_cred(cred);
#endif
    if (!tsec) {
        return false;
    }

    // Fast path: use cached SID if available
    if (likely(cached_sid != 0)) {
        return tsec->sid == cached_sid;
    }

    // Slow path fallback: string comparison (only before cache is initialized)
    struct lsm_context ctx;
    bool result;
    if (__security_secid_to_secctx(tsec->sid, &ctx)) {
        return false;
    }
    result = strncmp(fallback_context, ctx.context, ctx.len) == 0;
    __security_release_secctx(&ctx);
    return result;
}

bool is_task_ksu_domain(const struct cred *cred)
{
    /* late-load: fake permissive policydb cannot resolve contexts; the slow path
     * (security_secid_to_secctx) would deref NULL.
     *
     * HBN 式修正：一旦 init 缓存了 su 域 SID（policy_store 发布后），
     * 就可以直接按 SID 比对 cred->security.sid —— 等价于 HBN 的
     * "进程是否处在我们的 su 域"。这一步很关键：加冕钩子（lio_manager_fd）
     * 会先把管理器子进程提到 uid 0，sucompat 随后判断
     * __ksu_is_allow_uid_for_current(0) → is_ksu_domain()，
     * 如果这里恒 false，sucompat 就会放弃重定向（表现为 Cannot run program "su"）。 */
    if (lio_fake_policy_active()) {
        u32 sid = READ_ONCE(ksu_su_sid);
        struct task_security_struct *tsec = selinux_cred(cred);

        return sid && tsec && tsec->sid == sid;
    }
    return is_sid_match(cred, cached_su_sid, KERNEL_SU_CONTEXT);
}

bool is_ksu_domain(void)
{
    return is_task_ksu_domain(current_cred());
}

bool is_zygote(const struct cred *cred)
{
    /* late-load: fake permissive policydb; see is_task_ksu_domain above. */
    if (lio_fake_policy_active()) {
        return false;
    }
    return is_sid_match(cred, cached_zygote_sid, ZYGOTE_CONTEXT);
}

bool is_init(const struct cred *cred)
{
    return is_sid_match(cred, cached_init_sid, INIT_CONTEXT);
}

void escape_to_root_for_adb_root(void)
{
    struct cred *cred = prepare_creds();
    if (!cred) {
        pr_err("Failed to prepare adbd's creds!\n");
        return;
    }

    if (transive_to_domain(KERNEL_SU_CONTEXT, cred, true)) {
        pr_err("transive domain failed.\n");
        abort_creds(cred);
        return;
    }
    commit_creds(cred);
}

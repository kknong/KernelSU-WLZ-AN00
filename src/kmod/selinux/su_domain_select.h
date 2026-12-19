/*
 * su_domain_select.h - pure-logic selection of the SELinux domain applied to
 * root credentials (HBN parity: kmod/ksu_selinux_policy.h).
 *
 * Default su_domain is "auto", which probes the following stock Enforcing
 * domains in order and picks the first one the current policydb can resolve:
 *   system_server -> init -> kernel -> su
 * "none"/"off"/"0"/disabled disables the per-cred domain switch entirely.
 * Any other non-empty string is treated as an explicit context.
 *
 * Kept free of kernel-only dependencies so it can be host unit tested.
 */
#ifndef __KSU_SU_DOMAIN_SELECT_H
#define __KSU_SU_DOMAIN_SELECT_H

#ifdef KSU_HOST_TEST
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint32_t ksu_u32;
#else
#include <linux/types.h>
#include <linux/string.h>
typedef u32 ksu_u32;
#endif

#define KSU_SU_DOMAIN_CTX_MAX 64

typedef int (*ksu_ctx_resolve_fn)(const char *ctx, ksu_u32 *out_sid, void *priv);

static inline void ksu_su_domain_copy(char *dst, size_t sz, const char *src)
{
    size_t i = 0;

    if (!dst || sz == 0)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    while (i + 1 < sz && src[i]) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static inline int ksu_su_domain_blank(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/* Copy src to dst with leading/trailing whitespace trimmed. */
static inline void ksu_su_domain_normalize(const char *src, char *dst, size_t sz)
{
    size_t start = 0;
    size_t end;
    size_t n;

    if (!dst || sz == 0)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    end = strlen(src);
    while (start < end && ksu_su_domain_blank(src[start]))
        start++;
    while (end > start && ksu_su_domain_blank(src[end - 1]))
        end--;
    n = end - start;
    if (n >= sz)
        n = sz - 1;
    memcpy(dst, src + start, n);
    dst[n] = '\0';
}

static inline int ksu_su_domain_disabled(const char *cfg)
{
    if (!cfg || !cfg[0])
        return 1;
    if (!strcmp(cfg, "none") || !strcmp(cfg, "off") || !strcmp(cfg, "0") ||
        !strcmp(cfg, "disabled"))
        return 1;
    return 0;
}

/*
 * Select the target su domain.
 * Returns 0 on success (out_sid may be 0 when the switch is disabled, in which
 * case out_name is "disabled"), negative errno otherwise (-2 == -ENOENT when no
 * candidate resolves, -1 == -EINVAL for bad arguments).
 */
static inline int ksu_su_domain_select(const char *cfg,
                                       ksu_ctx_resolve_fn resolve_fn,
                                       void *priv,
                                       ksu_u32 *out_sid,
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
        return -1;
    *out_sid = 0;
    if (out_name && out_sz > 0)
        out_name[0] = '\0';

    if (ksu_su_domain_disabled(cfg)) {
        ksu_su_domain_copy(out_name, out_sz, "disabled");
        return 0;
    }

    if (cfg && !strcmp(cfg, "auto")) {
        for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
            ksu_u32 sid = 0;

            if (resolve_fn(candidates[i], &sid, priv) == 0 && sid != 0) {
                *out_sid = sid;
                ksu_su_domain_copy(out_name, out_sz, candidates[i]);
                return 0;
            }
        }
        return -2;
    }

    {
        ksu_u32 sid = 0;
        int rc = resolve_fn(cfg, &sid, priv);

        if (rc == 0 && sid != 0) {
            *out_sid = sid;
            ksu_su_domain_copy(out_name, out_sz, cfg);
            return 0;
        }
        return rc < 0 ? rc : -2;
    }
}

#endif /* __KSU_SU_DOMAIN_SELECT_H */

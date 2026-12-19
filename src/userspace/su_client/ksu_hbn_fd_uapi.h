#ifndef __KSU_HBN_FD_UAPI_SU_H
#define __KSU_HBN_FD_UAPI_SU_H

#include <stdint.h>
#include <sys/ioctl.h>

#define KSU_HBN_FD_DEV_PATH "/dev/ksu_hbn"
#define KSU_HBN_FD_MAGIC 0x4b53554846443130ULL /* "KSUHFD10" */
#define KSU_HBN_FD_TOKEN "KSU-FDCHAN-2026"
#define KSU_HBN_FD_TOKEN_LEN 32

/* HBN/KernelSU-compatible prctl magic used for the grant-root side channel. */
#define KSU_PRCTL_OPTION 0xDEADBEEFU
#define KSU_PRCTL_CMD_GRANT_ROOT 0U
#define KSU_PRCTL_CMD_POLICY_CTL 101U
#define KSU_PRCTL_GRANT_CTX_MAGIC 0x43545831ULL /* "CTX1" single-shot domain override */
#define KSU_SELINUX_CTX_LEN 64

struct ksu_hbn_fd_req {
    uint64_t magic;
    char token[KSU_HBN_FD_TOKEN_LEN];
    int32_t fd;
    uint32_t flags;
};

/* HBN-compatible managed-policy control (status/rebind/restore/avcback). */
#define KSU_POLICY_OP_STATUS 1U
#define KSU_POLICY_OP_REBIND_ORIG 2U
#define KSU_POLICY_OP_RESTORE 3U
#define KSU_POLICY_OP_AVCBACK 4U

#define KSU_POLICY_FLAG_AVC_OK (1U << 0)
#define KSU_POLICY_FLAG_PERM_ALL (1U << 1)
#define KSU_POLICY_FLAG_PERM_CNT_SHIFT 8U
#define KSU_POLICY_FLAG_PERM_CNT_MASK 0x0000FF00U

struct ksu_hbn_policy_req {
    uint64_t magic;
    uint32_t op;
    uint32_t flags;
    uint64_t orig_addr;
    uint64_t clone_addr;
    uint64_t real_addr;
    uint32_t sidtab_ok;
    uint32_t reinstall_cnt;
    uint32_t anomaly_cnt;
    uint32_t active;
};

/* HBN-compatible single-shot SELinux context override request. */
struct ksu_hbn_fd_grant_ctx_req {
    uint64_t magic;
    char token[KSU_HBN_FD_TOKEN_LEN];
    char context[KSU_SELINUX_CTX_LEN];
    uint32_t flags;
    uint32_t reserved;
};

/* HBN-style su management interface (--info/--list/--allow/--deny/--audit). */
#define KSU_HBN_FD_MAX_ALLOW_UIDS 128
#define KSU_HBN_FD_KEY_LEN 256

#define KSU_HBN_FD_ALLOW_OP_ADD 1U
#define KSU_HBN_FD_ALLOW_OP_DEL 2U
#define KSU_HBN_FD_ALLOW_OP_CHECK 3U
#define KSU_HBN_FD_ALLOW_OP_LIST 4U

struct ksu_hbn_fd_info {
    uint32_t version;
    uint32_t caller_uid;
    uint32_t caller_euid;
    uint32_t allow_count;
    uint32_t selinux_touched;
    uint32_t abi_verified;
    uint32_t policy_store_active;
    uint32_t reserved;
};

struct ksu_hbn_fd_allow_req {
    uint64_t magic;
    uint32_t op;
    uint32_t uid;
    uint32_t count;
    uint32_t total;
    uint32_t reserved;
    char key[KSU_HBN_FD_KEY_LEN];
    uint32_t uids[KSU_HBN_FD_MAX_ALLOW_UIDS];
};

#define KSU_HBN_FD_AUDIT_MAX_EVENTS 16
#define KSU_HBN_FD_AUDIT_FLAG_DOMAIN_SW (1U << 0)
#define KSU_HBN_FD_AUDIT_FLAG_SW_FAILED (1U << 1)

struct ksu_hbn_fd_audit_event {
    uint32_t uid;
    uint32_t pid;
    uint32_t from_sid;
    uint32_t to_sid;
    uint32_t flags;
    uint32_t reserved;
    char comm[16];
};

struct ksu_hbn_fd_audit_info {
    uint32_t version;
    uint32_t policy_modified;
    uint32_t hkip_selinux_prot;
    uint32_t domain_switch_enabled;
    uint32_t domain_verified;
    uint32_t lbs_cred_offset;
    uint32_t target_secid;
    uint32_t grant_count;
    uint32_t domain_switch_count;
    uint32_t domain_switch_fail_count;
    uint32_t allow_count;
    uint32_t manager_uid;
    uint32_t recent_count;
    uint32_t policy_store_active;
    uint32_t reserved;
    char su_domain_cfg[64];
    char active_domain[64];
    struct ksu_hbn_fd_audit_event recent_events[KSU_HBN_FD_AUDIT_MAX_EVENTS];
};

#define KSU_HBN_FD_IOC_MAGIC 'K'
#define KSU_HBN_FD_IOC_GET_DRIVER_FD _IOWR(KSU_HBN_FD_IOC_MAGIC, 0x20, struct ksu_hbn_fd_req)
#define KSU_HBN_FD_IOC_GRANT_ROOT _IOWR(KSU_HBN_FD_IOC_MAGIC, 0x21, struct ksu_hbn_fd_req)
#define KSU_HBN_FD_IOC_POLICY_CTL _IOWR(KSU_HBN_FD_IOC_MAGIC, 0x22, struct ksu_hbn_policy_req)
#define KSU_HBN_FD_IOC_INFO _IOR(KSU_HBN_FD_IOC_MAGIC, 0x23, struct ksu_hbn_fd_info)
#define KSU_HBN_FD_IOC_ALLOWLIST _IOWR(KSU_HBN_FD_IOC_MAGIC, 0x24, struct ksu_hbn_fd_allow_req)
#define KSU_HBN_FD_IOC_AUDIT _IOR(KSU_HBN_FD_IOC_MAGIC, 0x25, struct ksu_hbn_fd_audit_info)
#define KSU_HBN_FD_IOC_GRANT_ROOT_CTX _IOW(KSU_HBN_FD_IOC_MAGIC, 0x26, struct ksu_hbn_fd_grant_ctx_req)

#endif

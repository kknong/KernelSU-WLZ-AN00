#ifndef __KSU_H_KSU_HBN_FD
#define __KSU_H_KSU_HBN_FD

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef int32_t __s32;
typedef uint64_t __u64;
#endif

#define KSU_HBN_FD_DEV_NAME "ksu_hbn"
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
    __u64 magic;
    char token[KSU_HBN_FD_TOKEN_LEN];
    __s32 fd;
    __u32 flags;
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
    __u64 magic;
    __u32 op;
    __u32 flags;
    __u64 orig_addr;
    __u64 clone_addr;
    __u64 real_addr;
    __u32 sidtab_ok;
    __u32 reinstall_cnt;
    __u32 anomaly_cnt;
    __u32 active;
};

/* HBN-compatible single-shot SELinux context override request. */
struct ksu_hbn_fd_grant_ctx_req {
    __u64 magic;
    char token[KSU_HBN_FD_TOKEN_LEN];
    char context[KSU_SELINUX_CTX_LEN];
    __u32 flags;
    __u32 reserved;
};

/* HBN-style su management interface (--info/--list/--allow/--deny/--audit).
 * The su client grants root first and then talks to /dev/ksu_hbn; the node is
 * 0600 root:root and every management ioctl below also checks uid/euid 0. */
#define KSU_HBN_FD_MAX_ALLOW_UIDS 128
#define KSU_HBN_FD_KEY_LEN 256

#define KSU_HBN_FD_ALLOW_OP_ADD 1U
#define KSU_HBN_FD_ALLOW_OP_DEL 2U
#define KSU_HBN_FD_ALLOW_OP_CHECK 3U
#define KSU_HBN_FD_ALLOW_OP_LIST 4U

struct ksu_hbn_fd_info {
    __u32 version;
    __u32 caller_uid;
    __u32 caller_euid;
    __u32 allow_count;
    __u32 selinux_touched;
    __u32 abi_verified;
    __u32 policy_store_active;
    __u32 reserved;
};

struct ksu_hbn_fd_allow_req {
    __u64 magic;
    __u32 op;
    __u32 uid;
    __u32 count;
    __u32 total;
    __u32 reserved;
    char key[KSU_HBN_FD_KEY_LEN];
    __u32 uids[KSU_HBN_FD_MAX_ALLOW_UIDS];
};

#define KSU_HBN_FD_AUDIT_MAX_EVENTS 16
#define KSU_HBN_FD_AUDIT_FLAG_DOMAIN_SW (1U << 0)
#define KSU_HBN_FD_AUDIT_FLAG_SW_FAILED (1U << 1)

struct ksu_hbn_fd_audit_event {
    __u32 uid;
    __u32 pid;
    __u32 from_sid;
    __u32 to_sid;
    __u32 flags;
    __u32 reserved;
    char comm[16];
};

struct ksu_hbn_fd_audit_info {
    __u32 version;
    __u32 policy_modified;
    __u32 hkip_selinux_prot;
    __u32 domain_switch_enabled;
    __u32 domain_verified;
    __u32 lbs_cred_offset;
    __u32 target_secid;
    __u32 grant_count;
    __u32 domain_switch_count;
    __u32 domain_switch_fail_count;
    __u32 allow_count;
    __u32 manager_uid;
    __u32 recent_count;
    __u32 policy_store_active;
    __u32 reserved;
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

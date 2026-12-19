/*
 * /dev/ksu_hbn control node for HBN-style driver fd injection.
 *
 * GET_DRIVER_FD installs an anon_inode:[ksu_driver] fd into the caller,
 * which ksud_wrapper carries across execv(). GRANT_ROOT is provided so the
 * wrapper can bootstrap from an allowlisted non-root caller; it uses the
 * existing KernelSU root profile escalation and never touches SELinux policy.
 */
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/build_bug.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "feature/ksu_hbn_fd.h"
#include "hook/tp_marker.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_identity.h"
#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "selinux/bitmap/policy_store.h"
#include "selinux/selinux.h"
#include "supercall/supercall.h"
#include "uapi/ksu_hbn_fd.h"

/* UAPI layout guard shared with userspace/su_client/ksu_hbn_fd_uapi.h.
 * The userspace test tests/test_uapi_layout.c asserts the same sizes and the
 * resulting ioctl command numbers after every su rebuild. */
static_assert(sizeof(struct ksu_hbn_fd_info) == 32,
              "ksu_hbn_fd_info layout drift");
static_assert(sizeof(struct ksu_hbn_fd_allow_req) == 800,
              "ksu_hbn_fd_allow_req layout drift");
static_assert(sizeof(struct ksu_hbn_fd_audit_info) == 828,
              "ksu_hbn_fd_audit_info layout drift");
static_assert(sizeof(struct ksu_hbn_fd_audit_event) == 40,
              "ksu_hbn_fd_audit_event layout drift");
static_assert(sizeof(struct ksu_hbn_policy_req) == 56,
              "ksu_hbn_policy_req layout drift");
static_assert(sizeof(struct ksu_hbn_fd_grant_ctx_req) == 112,
              "ksu_hbn_fd_grant_ctx_req layout drift");

static bool ksu_hbn_fd_token_ok(const struct ksu_hbn_fd_req *req)
{
    return memchr(req->token, '\0', sizeof(req->token)) != NULL &&
           strcmp(req->token, KSU_HBN_FD_TOKEN) == 0;
}

static bool ksu_hbn_fd_caller_ok(void)
{
    uid_t uid = current_uid().val;

    return uid == 0 || uid == 2000 || is_manager() ||
           ksu_is_allow_uid_for_current(uid);
}

static bool ksu_hbn_fd_manage_ok(void)
{
    return current_uid().val == 0 && current_euid().val == 0;
}

static u16 ksu_hbn_fd_allow_count(void)
{
    u16 total = 0;

    (void)ksu_get_allow_list(NULL, 0, NULL, &total, true);
    return total;
}

static int ksu_hbn_fd_open(struct inode *inode, struct file *file)
{
    return 0;
}


static long ksu_hbn_fd_policy_ioctl(void __user *uarg)
{
    struct ksu_hbn_policy_req req;
    int rc = 0;

    if (!ksu_hbn_fd_manage_ok())
        return -EPERM;
    if (copy_from_user(&req, uarg, sizeof(req)))
        return -EFAULT;
    if (req.magic != KSU_HBN_FD_MAGIC)
        return -EINVAL;

    switch (req.op) {
    case KSU_POLICY_OP_STATUS:
        break;
    case KSU_POLICY_OP_REBIND_ORIG:
        rc = ksu_policy_store_rebind_orig((unsigned long)req.orig_addr);
        break;
    case KSU_POLICY_OP_RESTORE:
        rc = ksu_policy_store_restore();
        break;
    case KSU_POLICY_OP_AVCBACK:
        rc = ksu_policy_store_avcback();
        break;
    default:
        return -EINVAL;
    }
    if (rc)
        return rc;

    ksu_policy_store_get_status(&req);
    if (copy_to_user(uarg, &req, sizeof(req)))
        return -EFAULT;
    pr_info("ksu_hbn: policy ctl op=%u uid=%d\n", req.op,
            (int)current_uid().val);
    return 0;
}

static long ksu_hbn_fd_grant_ctx_ioctl(void __user *uarg)
{
    struct ksu_hbn_fd_grant_ctx_req req;
    int rc;

    if (copy_from_user(&req, uarg, sizeof(req)))
        return -EFAULT;
    if (req.magic != KSU_HBN_FD_MAGIC)
        return -EINVAL;
    if (!memchr(req.token, '\0', sizeof(req.token)) ||
        strcmp(req.token, KSU_HBN_FD_TOKEN) != 0 ||
        !ksu_hbn_fd_caller_ok())
        return -EPERM;
    if (req.flags != 0U)
        return -EINVAL;
    if (!memchr(req.context, '\0', sizeof(req.context)) ||
        req.context[0] == '\0')
        return -EINVAL;

    rc = escape_with_root_profile_ctx(req.context);
    if (rc)
        return rc;
    pr_info("ksu_hbn: granted root ctx=%s pid=%d uid=%d\n", req.context,
            current->pid, (int)current_uid().val);
    return 0;
}

static long ksu_hbn_fd_info_ioctl(void __user *uarg)
{
    struct ksu_hbn_fd_info info;

    if (!ksu_hbn_fd_manage_ok())
        return -EPERM;

    memset(&info, 0, sizeof(info));
    info.version = KSU_VERSION;
    info.caller_uid = current_uid().val;
    info.caller_euid = current_euid().val;
    info.allow_count = ksu_hbn_fd_allow_count();
    info.selinux_touched = ksu_policy_store_active() ? 1U : 0U;
    info.abi_verified = 1U;
    info.policy_store_active = ksu_policy_store_active() ? 1U : 0U;

    if (copy_to_user(uarg, &info, sizeof(info)))
        return -EFAULT;
    return 0;
}

static long ksu_hbn_fd_allowlist_ioctl(void __user *uarg)
{
    struct ksu_hbn_fd_allow_req req;
    struct app_profile p;
    struct app_profile *old;
    bool had_profile;
    bool old_allowed;
    u16 out_len = 0;
    u16 total = 0;
    int rc = 0;

    if (!ksu_hbn_fd_manage_ok())
        return -EPERM;
    if (copy_from_user(&req, uarg, sizeof(req)))
        return -EFAULT;
    if (req.magic != KSU_HBN_FD_MAGIC)
        return -EINVAL;
    if (!memchr(req.key, '\0', sizeof(req.key)))
        return -EINVAL;

    switch (req.op) {
    case KSU_HBN_FD_ALLOW_OP_LIST:
        memset(req.uids, 0, sizeof(req.uids));
        (void)ksu_get_allow_list((int *)req.uids,
                                 KSU_HBN_FD_MAX_ALLOW_UIDS, &out_len,
                                 &total, true);
        req.count = out_len;
        req.total = total;
        if (copy_to_user(uarg, &req, sizeof(req)))
            return -EFAULT;
        return 0;
    case KSU_HBN_FD_ALLOW_OP_CHECK:
        req.count = ksu_is_allow_uid_for_current(req.uid) ? 1U : 0U;
        req.total = req.count;
        if (copy_to_user(uarg, &req, sizeof(req)))
            return -EFAULT;
        return 0;
    case KSU_HBN_FD_ALLOW_OP_ADD:
    case KSU_HBN_FD_ALLOW_OP_DEL:
        break;
    default:
        return -EINVAL;
    }

    if (req.op == KSU_HBN_FD_ALLOW_OP_DEL) {
        if (req.uid == 0)
            return -EINVAL;
        rc = ksu_remove_app_profile((uid_t)req.uid);
        if (rc)
            return rc;
        ksu_persistent_allow_list();
        ksu_mark_running_process();
        req.count = ksu_hbn_fd_allow_count();
        req.total = req.count;
        memset(req.uids, 0, sizeof(req.uids));
        if (copy_to_user(uarg, &req, sizeof(req)))
            return -EFAULT;
        return 0;
    }

    if (req.uid == 0) {
        req.count = ksu_hbn_fd_allow_count();
        req.total = req.count;
        memset(req.uids, 0, sizeof(req.uids));
        if (copy_to_user(uarg, &req, sizeof(req)))
            return -EFAULT;
        return 0;
    }

    memset(&p, 0, sizeof(p));
    rcu_read_lock();
    old = ksu_get_app_profile((uid_t)req.uid);
    if (old)
        memcpy(&p, old, sizeof(p));
    rcu_read_unlock();
    had_profile = old != NULL;
    if (old)
        ksu_put_app_profile(old);
    old_allowed = had_profile ? p.allow_su : false;

    if (!old_allowed) {
        if (!had_profile) {
            p.version = KSU_APP_PROFILE_VER;
            p.curr_uid = (uid_t)req.uid;
            if (req.key[0])
                strscpy(p.key, req.key, sizeof(p.key));
            else
                strscpy(p.key, "su_cli", sizeof(p.key));
        }
        p.version = KSU_APP_PROFILE_VER;
        p.allow_su = true;
        memset(&p.rp_config, 0, sizeof(p.rp_config));
        p.rp_config.use_default = true;
        p.rp_config.profile.groups_count = 0;
        p.rp_config.profile.gid = 0;
        p.rp_config.profile.uid = 0;
        strscpy(p.rp_config.profile.selinux_domain, "auto",
                sizeof(p.rp_config.profile.selinux_domain));
        rc = ksu_set_app_profile(&p);
        if (rc)
            return rc;
        ksu_persistent_allow_list();
        ksu_mark_running_process();
    }

    req.count = ksu_hbn_fd_allow_count();
    req.total = req.count;
    memset(req.uids, 0, sizeof(req.uids));
    if (copy_to_user(uarg, &req, sizeof(req)))
        return -EFAULT;
    return 0;
}

static long ksu_hbn_fd_audit_ioctl(void __user *uarg)
{
    struct ksu_hbn_fd_audit_info audit;

    if (!ksu_hbn_fd_manage_ok())
        return -EPERM;
    ksu_selinux_fill_audit_info(&audit);
    if (copy_to_user(uarg, &audit, sizeof(audit)))
        return -EFAULT;
    return 0;
}

static long ksu_hbn_fd_ioctl(struct file *file, unsigned int cmd,
                             unsigned long arg)
{
    void __user *uarg = (void __user *)arg;
    struct ksu_hbn_fd_req req;
    int fd;
    int rc;

    if (cmd == KSU_HBN_FD_IOC_INFO)
        return ksu_hbn_fd_info_ioctl(uarg);
    if (cmd == KSU_HBN_FD_IOC_ALLOWLIST)
        return ksu_hbn_fd_allowlist_ioctl(uarg);
    if (cmd == KSU_HBN_FD_IOC_AUDIT)
        return ksu_hbn_fd_audit_ioctl(uarg);
    if (cmd == KSU_HBN_FD_IOC_POLICY_CTL)
        return ksu_hbn_fd_policy_ioctl(uarg);
    if (cmd == KSU_HBN_FD_IOC_GRANT_ROOT_CTX)
        return ksu_hbn_fd_grant_ctx_ioctl(uarg);

    if (copy_from_user(&req, uarg, sizeof(req)))
        return -EFAULT;
    if (req.magic != KSU_HBN_FD_MAGIC)
        return -EINVAL;
    if (!ksu_hbn_fd_token_ok(&req) || !ksu_hbn_fd_caller_ok())
        return -EPERM;

    switch (cmd) {
    case KSU_HBN_FD_IOC_GET_DRIVER_FD:
        fd = ksu_ensure_driver_fd((req.flags & 1U) != 0);
        if (fd < 0)
            return fd;
        req.fd = fd;
        if (copy_to_user(uarg, &req, sizeof(req)))
            return -EFAULT;
        pr_info("ksu_hbn: installed driver fd %d for pid %d\n", fd,
                current->pid);
        return 0;
    case KSU_HBN_FD_IOC_GRANT_ROOT:
        rc = escape_with_root_profile();
        if (rc)
            return rc;
        disable_seccomp();
        req.fd = 0;
        if (copy_to_user(uarg, &req, sizeof(req)))
            return -EFAULT;
        pr_info("ksu_hbn: granted root to pid %d uid %d\n", current->pid,
                (int)current_uid().val);
        return 0;
    default:
        return -ENOTTY;
    }
}

static const struct file_operations ksu_hbn_fd_fops = {
    .owner = THIS_MODULE,
    .open = ksu_hbn_fd_open,
    .unlocked_ioctl = ksu_hbn_fd_ioctl,
    .compat_ioctl = ksu_hbn_fd_ioctl,
};

static struct miscdevice ksu_hbn_fd_miscdev = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = KSU_HBN_FD_DEV_NAME,
    .fops = &ksu_hbn_fd_fops,
    .mode = 0600,
};

int ksu_hbn_fd_init(void)
{
    int ret = misc_register(&ksu_hbn_fd_miscdev);

    if (ret) {
        pr_err("ksu_hbn: misc_register failed: %d\n", ret);
        return ret;
    }
    pr_info("ksu_hbn: ready (/dev/%s, minor=%d)\n", KSU_HBN_FD_DEV_NAME,
            ksu_hbn_fd_miscdev.minor);
    return 0;
}

void ksu_hbn_fd_exit(void)
{
    misc_deregister(&ksu_hbn_fd_miscdev);
}

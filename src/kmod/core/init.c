#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/workqueue.h>
#include <linux/moduleparam.h>

#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "policy/feature.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_observer.h"
#include "manager/throne_tracker.h"
#include "hook/syscall_hook_manager.h"
#include "runtime/ksud.h"
#include "runtime/ksud_boot.h"
#include "feature/sulog.h"
#include "supercall/supercall.h"
#include "ksu.h"
#include "infra/file_wrapper.h"
#include "selinux/selinux.h"
#include "feature/adb_root.h"
#include "feature/selinux_hide.h"
#include "feature/lio_manager_fd.h"
#include "feature/ksu_hbn_fd.h"
#include "infra/symbol_resolver.h"
#ifdef CONFIG_KSU_SELINUX_BITMAP
#include "selinux/bitmap/policy_store.h"
#endif

#if defined(__x86_64__) && !defined(CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER)
#include <asm/cpufeature.h>
#include <linux/version.h>
#ifndef X86_FEATURE_INDIRECT_SAFE
#error "FATAL: Your kernel is missing the indirect syscall bypass patches!"
#endif
#endif

// workaround for A12-5.10 kernel
// Some third-party kernel (e.g. linegaeOS) uses wrong toolchain, which supports
// CC_HAVE_STACKPROTECTOR_SYSREG while gki's toolchain doesn't.
// Therefore, ksu lkm, which uses gki toolchain, requires this __stack_chk_guard,
// while those third-party kernel can't provide.
// Thus, we manually provide it instead of using kernel's
#if defined(CONFIG_STACKPROTECTOR) &&                                                                                  \
    (defined(CONFIG_ARM64) && defined(MODULE) && !defined(CONFIG_STACKPROTECTOR_PER_TASK))
#include <linux/stackprotector.h>
#include <linux/random.h>
unsigned long __stack_chk_guard __ro_after_init __attribute__((visibility("hidden")));

__attribute__((no_stack_protector)) void __init ksu_setup_stack_chk_guard()
{
    unsigned long canary;

    /* Try to get a semi random initial value. */
    get_random_bytes(&canary, sizeof(canary));
    canary ^= LINUX_VERSION_CODE;
    canary &= CANARY_MASK;
    __stack_chk_guard = canary;
}

__attribute__((naked)) int __init kernelsu_init_early(void)
{
    asm("mov x19, x30;\n"
        "bl ksu_setup_stack_chk_guard;\n"
        "mov x30, x19;\n"
        "b kernelsu_init;\n");
}
#define NEED_OWN_STACKPROTECTOR 1
#else
#define NEED_OWN_STACKPROTECTOR 0
#endif

struct cred *ksu_cred;
bool ksu_late_loaded;

/* late-load: permissive __cfi_check for HKIP CFI (module built without -fsanitize=cfi) */
__attribute__((used, aligned(4096)))
void __cfi_check(uint64_t id, void *ptr, void *diag)
{
}


#ifdef CONFIG_KSU_DEBUG
bool allow_shell = true;
#else
bool allow_shell = false;
#endif
module_param(allow_shell, bool, 0);

bool ksu_no_custom_rc = false;
module_param_named(norc, ksu_no_custom_rc, bool, 0);

extern int ksu_hbn_syms_init(void);

int __init kernelsu_init(void)
{
#if defined(__x86_64__) && !defined(CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER)
    // If the kernel has the hardening patch, X86_FEATURE_INDIRECT_SAFE must be set
    if (!boot_cpu_has(X86_FEATURE_INDIRECT_SAFE)) {
        pr_alert("*************************************************************");
        pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
        pr_alert("**                                                         **");
        pr_alert("**        X86_FEATURE_INDIRECT_SAFE is not enabled!        **");
        pr_alert("**      KernelSU will abort initialization to prevent      **");
        pr_alert("**                     kernel panic.                       **");
        pr_alert("**                                                         **");
        pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
        pr_alert("*************************************************************");
        return -ENOSYS;
    }
#endif

#ifdef MODULE
    ksu_late_loaded = (current->pid != 1);
#else
    ksu_late_loaded = false;
#endif

#ifdef CONFIG_KSU_DEBUG
    pr_alert("*************************************************************");
    pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
    pr_alert("**                                                         **");
    pr_alert("**         You are running KernelSU in DEBUG mode          **");
    pr_alert("**                                                         **");
    pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
    pr_alert("*************************************************************");
#endif
    if (allow_shell) {
        pr_alert("shell is allowed at init!");
    }

    ksu_cred = prepare_creds();
    if (!ksu_cred) {
        pr_err("prepare cred failed!\n");
        return -ENOSYS;
    }

    if (ksu_hbn_syms_init() != 0) {
        pr_err("kernelsu: hbn runtime symbols init failed!\n");
        return -ENOENT;
    }

    ksu_init_symbol_resolver();

    ksu_feature_init();
    ksu_sulog_init();
    ksu_adb_root_init();
    /* late-load: selinux_hide patches sel_open_handle_status which partially corrupts
     * kernel text under HKIP (patch returns -38 but may have written bytes),
     * causing fscrypt_has_permitted_context to crash on file open. Skip it. */
    // ksu_selinux_hide_init();

    ksu_supercalls_init();
    ksu_app_profile_init();
    (void)ksu_hbn_fd_init();

    if (ksu_late_loaded) {
        pr_info("late load mode, skipping kprobe hooks\n");

        /* late-load: exploit provides a fake permissive policydb; duplicating
         * it / building a KSU SELinux domain crashes or is pointless. */
        pr_err("late-load: skip apply_rules/cache_sid/setup_cred/escape_root\n");

        ksu_allowlist_init();
        ksu_load_allow_list();
        lio_manager_fd_crown();

#ifdef CONFIG_KSU_SELINUX_BITMAP
        /* 阶段 B: 默认 ksu_bitmap=0，零副作用；需阶段 C 去 fake policy 链后才应开启 */
        ksu_policy_store_init();
        /* HBN 式：策略副本已发布（policy → 原厂+4域位图）后，secctx 解析安全，
         * 此时缓存 su 域 SID；后续提权热路径直接写 sid。 */
        if (ksu_policy_store_active()) {
            (void)ksu_cache_su_domain_sid(ksu_get_default_su_domain());
        }
#endif
        pr_err("late-load: allowlist + manager crown done\n");

        ksu_syscall_hook_manager_init();
        lio_manager_fd_init();

        ksu_throne_tracker_init();
        /* late-load: ksu_observer_init() registers an fsnotify mark on the manager
         * apk; fsnotify_add_mark_locked() takes inode->i_lock, whose offset in
         * the Huawei-closed struct inode does not match the opensource header,
         * so it deadlocks in queued_spin_lock_slowpath. The pkg observer is a
         * convenience feature only; skip it. */
        /* ksu_observer_init(); */
        ksu_file_wrapper_init();

        ksu_boot_completed = true;
        track_throne(false);

        /* late-load: keep permissive; setenforce on the fake policydb crashes */
        pr_err("late-load: skipping setenforce (fake policydb in use)\n");

    } else {
        ksu_syscall_hook_manager_init();

        ksu_allowlist_init();

        ksu_throne_tracker_init();

        ksu_ksud_init();

        ksu_file_wrapper_init();
    }

#if 0 /* LKM build: struct module incomplete in this tree */
#endif
    return 0;
}

void __exit kernelsu_exit(void)
{
    // Phase 1: Stop all hooks first to prevent new callbacks
    ksu_syscall_hook_manager_exit();

    ksu_supercalls_exit();
    ksu_hbn_fd_exit();

    if (!ksu_late_loaded)
        ksu_ksud_exit();

    // Wait for any in-flight RCU readers (e.g. handler traversing allow_list)
    synchronize_rcu();

    // Phase 2: Now safe to release data structures
    /* late-load: observer disabled */

    ksu_throne_tracker_exit();

    ksu_allowlist_exit();

    ksu_selinux_hide_exit();
    ksu_adb_root_exit();
    ksu_sulog_exit();
    ksu_feature_exit();

#ifdef CONFIG_KSU_SELINUX_BITMAP
    ksu_policy_store_exit();
#endif
    put_cred(ksu_cred);
}

#if NEED_OWN_STACKPROTECTOR
module_init(kernelsu_init_early);
#else
module_init(kernelsu_init);
#endif
module_exit(kernelsu_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("weishu");
MODULE_DESCRIPTION("Android KernelSU");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif

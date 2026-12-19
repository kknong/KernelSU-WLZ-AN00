#include "linux/printk.h"
#include <linux/limits.h>
#include <linux/tracepoint.h>
#include <asm/syscall.h>
#include <linux/ptrace.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 7, 0)
#include <linux/compat.h>
#include <linux/sched/task_stack.h>
#endif

#include "arch.h"
#include "klog.h" // IWYU pragma: keep
#include "hook/syscall_hook_manager.h"
#include "hook/tp_marker.h"
#include "feature/sucompat.h"
#include "feature/lio_manager_fd.h"
#include "feature/su_redirect_logic.h"
#include "hook/setuid_hook.h"

/*
 * HBN parity: pure sys_enter tracepoint.
 * No sys_call_table slot is overwritten and no kprobe/kretprobe is registered
 * here; every hook-like effect is a tracepoint side effect:
 *   - lio_manager_fd_tracepoint(): prctl/reboot supercall + manager fd + su grant
 *   - sr_try_redirect_su_path():   HBN sucompat path rewrite/deferred exec
 */
#ifdef CONFIG_HAVE_SYSCALL_TRACEPOINTS
static void ksu_sys_enter_handler(void *data, struct pt_regs *regs, long id)
{
#if defined(__x86_64__)
    if (unlikely(in_compat_syscall()))
#elif defined(__aarch64__)
    if (unlikely(is_compat_task()))
#endif
        return;

    lio_manager_fd_tracepoint(id, regs);
    sr_try_redirect_su_path(regs, id);
}
#endif

/*
 * Tracepoint registration note: the kernel-side re-register watchdog was
 * retired (register_trace_prio_sys_enter on an existing probe triggers
 * kernel/tracepoint.c:312 WARN and cannot recover). tracefs "enable" is kept
 * at 1 by the user-space watchdog /data/adb/ksu/bin/enable_wd.sh.
 */
static struct tracepoint *ksu_sys_enter_tp;

static void ksu_find_sys_enter_tp_cb(struct tracepoint *tp, void *priv)
{
    if (tp && tp->name && strcmp(tp->name, "sys_enter") == 0)
        *(struct tracepoint **)priv = tp;
}

void __init ksu_syscall_hook_manager_init(void)
{
    int ret;

    pr_info("hook_manager: ksu_hook_manager_init (pure sys_enter tracepoint)\n");

#ifdef CONFIG_HAVE_SYSCALL_TRACEPOINTS
    ksu_sys_enter_tp = NULL;
    for_each_kernel_tracepoint(ksu_find_sys_enter_tp_cb, &ksu_sys_enter_tp);
    if (!ksu_sys_enter_tp) {
        pr_err("hook_manager: sys_enter tracepoint not found\n");
    } else {
        ret = tracepoint_probe_register_prio(ksu_sys_enter_tp,
                                             (void *)ksu_sys_enter_handler, NULL, INT_MIN);
        if (ret)
            pr_err("hook_manager: failed to register sys_enter tracepoint: %d\n", ret);
        else
            pr_info("hook_manager: sys_enter tracepoint registered (no syscall-table patch)\n");
    }
#endif

    ksu_mark_running_process_locked();

    ksu_setuid_hook_init();
    ksu_sucompat_init();
    sr_init();
}

void __exit ksu_syscall_hook_manager_exit(void)
{
    pr_info("hook_manager: ksu_hook_manager_exit\n");
#ifdef CONFIG_HAVE_SYSCALL_TRACEPOINTS
    if (ksu_sys_enter_tp)
        tracepoint_probe_unregister(ksu_sys_enter_tp, (void *)ksu_sys_enter_handler, NULL);
    tracepoint_synchronize_unregister();
#endif
    ksu_sucompat_exit();
    ksu_setuid_hook_exit();
}

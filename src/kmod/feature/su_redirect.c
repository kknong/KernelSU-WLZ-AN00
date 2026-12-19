/* SPDX-License-Identifier: GPL-2.0
 * HBN sucompat 路径改写（sys_enter tracepoint 内）：
 * 对 allowlist uid 的 execve/stat 把 "su" 路径改写到目标路径 /data/adb/su。
 * 快速路径：nofault 读写，零副作用；页面未 fault-in / COW 只读导致失败时，
 * 把 execve 交给 task_work（可 fault 上下文）经 do_execveat_common 执行。
 */
#include <linux/module.h>
#include <linux/kallsyms.h>
#include <linux/moduleparam.h>
#include <linux/types.h>
#include <linux/cred.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/ptrace.h>
#include <linux/uidgid.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/fs.h>
#include <linux/fcntl.h>
#include <linux/compat.h>
#include <linux/task_work.h>
#include <linux/slab.h>
#include <linux/err.h>
#include <asm/unistd.h>

#include "klog.h"
#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "feature/sucompat.h"
#include "su_redirect_logic.h"
#include "infra/hbn_syms.h"
#include "infra/task_work_compat.h"

#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif

/* target path, read/write via sysfs */
static char sr_target_path[64] = "/data/adb/su";
module_param_string(su_redirect_path, sr_target_path, sizeof(sr_target_path), 0600);
MODULE_PARM_DESC(su_redirect_path, "kernelsu: sucompat redirect target (default /data/adb/su)");

static bool sr_stat_redirect = true;
module_param(sr_stat_redirect, bool, 0600);
MODULE_PARM_DESC(sr_stat_redirect, "kernelsu: also redirect faccessat/newfstatat");

/* optional tracing (off by default) */
static bool sr_debug;
module_param(sr_debug, bool, 0644);
MODULE_PARM_DESC(sr_debug, "kernelsu: verbose sr_try_redirect_su_path tracing");
static char sr_debug_comm[16] = "";
module_param_string(sr_debug_comm, sr_debug_comm, sizeof(sr_debug_comm), 0644);
MODULE_PARM_DESC(sr_debug_comm, "kernelsu: only trace this comm when sr_debug=1");

/*
 * argv/envp wrapper matching fs/exec.c: struct user_arg_ptr (payload only).
 * Passed by value to do_execveat_common(); layout must match the target
 * kernel (CONFIG_COMPAT=y -> bool is_compat then 8-byte aligned pointer).
 */
struct user_arg_ptr {
#ifdef CONFIG_COMPAT
    bool is_compat;
#endif
    union {
        const char __user *const __user *native;
#ifdef CONFIG_COMPAT
        const compat_uptr_t __user *compat;
#endif
    } ptr;
};

/* kernel exec helper: non-exported symbol resolved at runtime via the
 * exported kallsyms_lookup_name(); the prototype (including the
 * `struct user_arg_ptr` tag) matches fs/exec.c so KCFI accepts the
 * indirect call.  No UND/CRC entry is required for it. */
typedef int (*sr_do_execveat_fn)(int fd, struct filename *filename,
                                 struct user_arg_ptr argv,
                                 struct user_arg_ptr envp, int flags);
static sr_do_execveat_fn sr_do_execveat;

/* do_execveat_common is a static kernel helper without a CFI type-id prefix
 * of its own, so an ordinary indirect call site is rejected by the kernel
 * __cfi_check (CFI failure on target).  Invoke it through a __nocfi wrapper
 * to skip the call-site CFI check; the prototype above matches fs/exec.c so
 * the ABI is unchanged. */
static __nocfi int sr_call_do_execveat(int fd, struct filename *filename,
                                       struct user_arg_ptr argv,
                                       struct user_arg_ptr envp, int flags)
{
    return sr_do_execveat(fd, filename, argv, envp, flags);
}

/* nofault user string read: works only if the page is already present */
static bool sr_read_user_path(u64 user_addr, char *buf, size_t buf_sz)
{
    size_t n1, n2;

    if (!user_addr || user_addr < 0x10000ULL || buf_sz < 4U)
        return false;

    n1 = (size_t)(PAGE_SIZE - (user_addr & ~PAGE_MASK));
    if (n1 > buf_sz - 1U)
        n1 = buf_sz - 1U;
    if (copy_from_user_nofault(buf, (const void __user *)(uintptr_t)user_addr, n1) != 0)
        return false;
    if (memchr(buf, '\0', n1)) {
        buf[buf_sz - 1U] = '\0';
        return true;
    }

    n2 = (buf_sz - 1U) - n1;
    if (n2 > 0U &&
        copy_from_user_nofault(buf + n1,
                   (const void __user *)(uintptr_t)(user_addr + n1),
                   n2) == 0) {
        buf[buf_sz - 1U] = '\0';
        return memchr(buf, '\0', buf_sz) != NULL;
    }
    return false;
}

/* -------- deferred exec (task_work, faulting context) -------- */

struct sr_defer_exec {
    struct callback_head twork;
    int fd;
    unsigned long filename;
    const char __user *const __user *argv;
    const char __user *const __user *envp;
    int flags;
    bool matched_su;
};

static void sr_exec_defer_tw(struct callback_head *work);

/*
 * Called in atomic sys_enter context when the fast path cannot finish
 * (path page not present -> read fail; or stack page COW read-only ->
 * write fail). Queue a task_work that runs before returning to user and
 * performs the real exec with a faultable context, then neutralize the
 * original syscall by turning it into getpid().
 */
static void sr_defer_exec(struct pt_regs *regs, long id, bool matched_su)
{
    struct sr_defer_exec *d = kzalloc(sizeof(*d), GFP_ATOMIC);

    if (!d)
        return;
    d->matched_su = matched_su;
    if (id == SR_NR_EXECVEAT) {
        d->fd = (int)regs->regs[0];
        d->filename = regs->regs[1];
        d->argv = (const char __user *const __user *)regs->regs[2];
        d->envp = (const char __user *const __user *)regs->regs[3];
        d->flags = (int)regs->regs[4];
    } else {
        d->fd = AT_FDCWD;
        d->filename = regs->regs[0];
        d->argv = (const char __user *const __user *)regs->regs[1];
        d->envp = (const char __user *const __user *)regs->regs[2];
        d->flags = 0;
    }
    init_task_work(&d->twork, sr_exec_defer_tw);
    if (ksu_task_work_add(current, &d->twork, TWA_RESUME)) {
        kfree(d);
        return;
    }
    regs->syscallno = __NR_getpid;
}

static void sr_exec_defer_tw(struct callback_head *work)
{
    struct sr_defer_exec *d = container_of(work, struct sr_defer_exec, twork);
    struct pt_regs *regs = task_pt_regs(current);
    struct filename *fname;
    struct user_arg_ptr argv_p, envp_p;
    char kbuf[128];
    char target_snap[sizeof(sr_target_path)];
    bool su = d->matched_su;
    int ret = -ENOENT;
    size_t i;
    long n;

    if (!su) {
        n = strncpy_from_user(kbuf, (const char __user *)(uintptr_t)d->filename,
                              sizeof(kbuf) - 1);
        if (n < 0) {
            ret = (int)n;
            goto out_err;
        }
        kbuf[n] = '\0';
        for (i = 0U; i < sizeof(target_snap) - 1U; i++) {
            char ch = READ_ONCE(sr_target_path[i]);
            target_snap[i] = ch;
            if (ch == '\0')
                break;
        }
        target_snap[sizeof(target_snap) - 1U] = '\0';
        if (sr_path_should_redirect(kbuf, sizeof(kbuf), target_snap))
            su = true;
    }

    if (su)
        fname = getname_kernel("/data/adb/su");
    else
        fname = getname_kernel(kbuf);
    if (IS_ERR(fname)) {
        ret = (int)PTR_ERR(fname);
        goto out_err;
    }

    if (su && current_euid().val != 0)
        (void)escape_with_root_profile();

    argv_p.is_compat = false;
    argv_p.ptr.native = d->argv;
    envp_p.is_compat = false;
    envp_p.ptr.native = d->envp;

    if (!sr_do_execveat) {
        ret = -ENOSYS;
        goto out_err;
    }
    ret = sr_call_do_execveat(su ? AT_FDCWD : d->fd, fname, argv_p, envp_p,
                              su ? 0 : d->flags);
    if (ret == 0) {
        kfree(d);
        return;
    }
out_err:
    regs->regs[0] = (unsigned long)(long)ret;
    kfree(d);
}

/* ------------- sys_enter fast path ------------- */
void sr_try_redirect_su_path(struct pt_regs *regs, long id)
{
    int path_reg = -1;
    uid_t uid;
    char kbuf[128];
    char target_snap[sizeof(sr_target_path)];
    size_t tlen, i;
    u64 dst = 0ULL;
    bool dbg = READ_ONCE(sr_debug) &&
               (sr_debug_comm[0] == '\0' || strcmp(current->comm, sr_debug_comm) == 0);

    if (dbg)
        pr_info("sr_dbg pid=%d id=%ld enter\n", current->pid, id);

    if (unlikely(!READ_ONCE(ksu_su_compat_enabled))) {
        if (dbg) pr_info("sr_dbg pid=%d id=%ld !compat_enabled\n", current->pid, id);
        return;
    }

    if (likely(sr_classify(id, regs->regs,
                   READ_ONCE(sr_stat_redirect) ? 1 : 0,
                   &path_reg) == SR_NONE)) {
        if (dbg) pr_info("sr_dbg pid=%d id=%ld classify-none\n", current->pid, id);
        return;
    }
    if (unlikely(path_reg < 0 || path_reg >= 6))
        return;

    uid = current_uid().val;
    if (!ksu_is_allow_uid_for_current(uid)) {
        if (dbg) pr_info("sr_dbg pid=%d id=%ld uid=%d not-allowed\n", current->pid, id, (int)uid);
        return;
    }

    if (!sr_read_user_path((u64)regs->regs[path_reg], kbuf, sizeof(kbuf))) {
        if (dbg) pr_info("sr_dbg pid=%d id=%ld read-fail ptr=%llx sp=%llx\n",
                         current->pid, id,
                         (unsigned long long)regs->regs[path_reg],
                         (unsigned long long)regs->sp);
        if (id == SR_NR_EXECVE || id == SR_NR_EXECVEAT)
            sr_defer_exec(regs, id, false);
        return;
    }
    if (dbg) pr_info("sr_dbg pid=%d id=%ld path=%s sp=%llx\n",
                     current->pid, id, kbuf, (unsigned long long)regs->sp);

    for (i = 0U; i < sizeof(target_snap) - 1U; i++) {
        char ch = READ_ONCE(sr_target_path[i]);
        target_snap[i] = ch;
        if (ch == '\0')
            break;
    }
    target_snap[sizeof(target_snap) - 1U] = '\0';

    if (!sr_path_should_redirect(kbuf, sizeof(kbuf), target_snap)) {
        if (dbg) pr_info("sr_dbg pid=%d id=%ld nomatch\n", current->pid, id);
        return;
    }

    tlen = strnlen(target_snap, sizeof(target_snap) - 1U) + 1U;
    if (unlikely(tlen <= 1U || tlen > sizeof(target_snap)))
        return;

    if (!sr_pick_stack_slot((u64)regs->sp, tlen, &dst)) {
        if (dbg) pr_info("sr_dbg pid=%d id=%ld noslot\n", current->pid, id);
        return;
    }

    if (copy_to_user_nofault((void __user *)(uintptr_t)dst,
                 target_snap, tlen) == 0) {
        if (dbg) pr_info("sr_dbg pid=%d id=%ld copy-ok dst=%llx tlen=%zu\n",
                         current->pid, id, (unsigned long long)dst, tlen);
        regs->regs[path_reg] = (u64)dst;
        pr_info("kernelsu: su redirect id=%ld uid=%d -> %s\n",
            id, (int)uid, target_snap);
    } else {
        if (dbg) pr_info("sr_dbg pid=%d id=%ld copy-FAIL dst=%llx sp=%llx tlen=%zu\n",
                current->pid, id, (unsigned long long)dst,
                (unsigned long long)regs->sp, tlen);
        if (id == SR_NR_EXECVE || id == SR_NR_EXECVEAT)
            sr_defer_exec(regs, id, true);
    }
}

void sr_init(void)
{
    sr_do_execveat = (sr_do_execveat_fn)kallsyms_lookup_name("do_execveat_common");
    if (!sr_do_execveat)
        pr_warn("kernelsu: su_redirect: do_execveat_common unresolved\n");
    pr_info("kernelsu: su_redirect ready target=%s stat=%d deferred=%d\n",
        sr_target_path, sr_stat_redirect ? 1 : 0, sr_do_execveat != NULL);
}

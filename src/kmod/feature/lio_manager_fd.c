/*
 * kernelsu: Huawei HKIP kernels cannot host BakaSU sys_call_table dispatcher, so
 * every hook-like effect is done as a pure sys_enter tracepoint side effect:
 *   - setresuid of the crowned manager app -> task_work installs [ksu_driver]
 *   - reboot(KSU_INSTALL_MAGIC1, KSU_INSTALL_MAGIC2, ...) from the manager
 *     bundled ksud helper -> task_work installs the driver fd and writes the
 *     fd number back, syscall redirected to sched_yield (returns 0)
 * The allocating parts run in task_work (sleepable, on the way back to user).
 */
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/task_work.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/cred.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/ptrace.h>
#include <linux/atomic.h>
#include <linux/uaccess.h>
#include <linux/tracepoint.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/dcache.h>
#include <linux/rcupdate.h>
#include <linux/seccomp.h>
#include <trace/events/syscalls.h>
#include <asm/unistd.h>

#include "arch.h"
#include "klog.h" // IWYU pragma: keep
#include "infra/seccomp_cache.h"
#include "infra/task_work_compat.h"
#include "manager/manager_identity.h"
#include "supercall/supercall.h"
#include "uapi/supercall.h"
#include "uapi/ksu_hbn_fd.h"
#include "selinux/bitmap/policy_store.h"
#include "hook/tp_marker.h"
#include "policy/app_profile.h"
#include "policy/allowlist.h"
#include "feature/lio_manager_fd.h"
#include "infra/hbn_syms.h"

#define KSU_MGR_TW_POOL 32

#define KSU_MGR_KIND_SETRESUID 1
#define KSU_MGR_KIND_REBOOT_MAGIC 2
#define KSU_MGR_KIND_SU_GRANT 3
#define KSU_MGR_KIND_POLICY_CTL 4

struct lio_mgr_tw {
    struct callback_head twork;
    uid_t uid;
    int kind;
    int __user *fd_out;
    u32 __user *reply_out;
    void __user *policy_req;
    void __user *ctx_user;
    pid_t pid;
};

static struct lio_mgr_tw *lio_tw_pool[KSU_MGR_TW_POOL];
static DEFINE_SPINLOCK(lio_tw_lock);

static unsigned int lio_manager_uid;
module_param(lio_manager_uid, uint, 0);
MODULE_PARM_DESC(lio_manager_uid, "kernelsu: uid of the KSU manager app to crown and inject the driver fd for");

static bool lio_fake_policy;
module_param(lio_fake_policy, bool, 0);
MODULE_PARM_DESC(lio_fake_policy, "kernelsu: exploit replaced selinux_state.policy with a fake permissive policydb");

bool lio_fake_policy_active(void)
{
    return READ_ONCE(lio_fake_policy);
}

static struct lio_mgr_tw *lio_tw_pop(void)
{
    unsigned long flags;
    struct lio_mgr_tw *n = NULL;
    int i;

    spin_lock_irqsave(&lio_tw_lock, flags);
    for (i = 0; i < KSU_MGR_TW_POOL; i++) {
        if (lio_tw_pool[i]) {
            n = lio_tw_pool[i];
            lio_tw_pool[i] = NULL;
            break;
        }
    }
    spin_unlock_irqrestore(&lio_tw_lock, flags);
    return n;
}

static void lio_tw_push(struct lio_mgr_tw *n)
{
    unsigned long flags;
    int i;

    spin_lock_irqsave(&lio_tw_lock, flags);
    for (i = 0; i < KSU_MGR_TW_POOL; i++) {
        if (!lio_tw_pool[i]) {
            lio_tw_pool[i] = n;
            n = NULL;
            break;
        }
    }
    spin_unlock_irqrestore(&lio_tw_lock, flags);
    if (n)
        kfree(n);
}

/*
 * HBN parity: keep the manager app under its zygote seccomp filter (so
 * PR_GET_SECCOMP reports 2 / 过滤模式 and detectors see a normal app), while
 * still letting its prctl/reboot supercalls through.  The target 5.10.43
 * seccomp core has struct action_cache (seccomp_run_filters() consults
 * cache.allow_native before running BPF), which is exactly the upstream
 * KernelSU ksu_seccomp_allow_cache() mechanism.  Only __NR_reboot is blocked
 * by the Huawei app filter and needed for KSU_INSTALL_MAGIC; prctl is passed
 * by the stock filter already.
 */
static void lio_allow_reboot_seccomp(void)
{
    struct seccomp_filter *filter;
    struct sighand_struct *sighand;
    unsigned long flags;

    if (current->seccomp.mode != SECCOMP_MODE_FILTER)
        return;
    filter = current->seccomp.filter;
    if (!filter)
        return;

    sighand = current->sighand;
    if (likely(sighand)) {
        spin_lock_irqsave(&sighand->siglock, flags);
        ksu_seccomp_allow_cache(filter, __NR_reboot);
        spin_unlock_irqrestore(&sighand->siglock, flags);
    } else {
        ksu_seccomp_allow_cache(filter, __NR_reboot);
    }
}

static void lio_install_fd_tw(struct callback_head *twork)
{
    struct lio_mgr_tw *n = container_of(twork, struct lio_mgr_tw, twork);
    int fd;

    if (n->kind == KSU_MGR_KIND_REBOOT_MAGIC) {
        fd = ksu_install_fd();
        if (fd >= 0 && n->fd_out) {
            int ret = copy_to_user(n->fd_out, &fd, sizeof(fd));
            if (ret)
                pr_err("kernelsu: reboot-magic copy_to_user failed pid=%d fd=%d\n", n->pid, fd);
            else
                pr_err("kernelsu: reboot-magic fd=%d pid=%d\n", fd, n->pid);
        } else {
            pr_err("kernelsu: reboot-magic install failed pid=%d fd=%d\n", n->pid, fd);
        }
    } else if (n->kind == KSU_MGR_KIND_POLICY_CTL) {
        struct ksu_hbn_policy_req req;
        u32 ok = KSU_PRCTL_OPTION;
        int rc = -EINVAL;

        if (!n->policy_req) {
            pr_err("kernelsu: policy ctl missing request pid=%d\n", n->pid);
        } else if (copy_from_user(&req, n->policy_req, sizeof(req))) {
            pr_err("kernelsu: policy ctl copy_from_user failed pid=%d\n",
                   n->pid);
        } else if (req.magic != KSU_HBN_FD_MAGIC) {
            pr_err("kernelsu: policy ctl bad magic pid=%d\n", n->pid);
        } else {
            switch (req.op) {
            case KSU_POLICY_OP_STATUS:
                rc = 0;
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
                break;
            }
            if (rc == 0) {
                ksu_policy_store_get_status(&req);
                if (copy_to_user(n->policy_req, &req, sizeof(req))) {
                    pr_err("kernelsu: policy ctl copy_to_user failed pid=%d\n",
                           n->pid);
                } else if (n->reply_out &&
                           copy_to_user(n->reply_out, &ok, sizeof(ok))) {
                    pr_err("kernelsu: policy ctl reply failed pid=%d\n", n->pid);
                }
            }
            pr_err("kernelsu: policy ctl pid=%d uid=%d op=%u rc=%d\n",
                   n->pid, (int)n->uid, req.op, rc);
        }
    } else if (n->kind == KSU_MGR_KIND_SU_GRANT) {
        char ctx_buf[KSU_SELINUX_CTX_LEN];
        const char *ctx = NULL;
        bool ctx_ok = true;
        int rc;

        if (n->ctx_user) {
            if (copy_from_user(ctx_buf, n->ctx_user, sizeof(ctx_buf)) ||
                !memchr(ctx_buf, '\0', sizeof(ctx_buf)) ||
                ctx_buf[0] == '\0') {
                ctx_ok = false;
                pr_err("kernelsu: su grant invalid ctx pid=%d\n", n->pid);
            } else {
                ctx = ctx_buf;
            }
        }
        if (ctx_ok) {
            rc = escape_with_root_profile_ctx(ctx);
            if (rc) {
                pr_err("kernelsu: su grant failed pid=%d uid=%d ctx=%s rc=%d\n",
                       current->pid, (int)n->uid, ctx ? ctx : "(auto)", rc);
            } else {
                disable_seccomp();
                if (n->reply_out && current_euid().val == 0) {
                    u32 ok = KSU_PRCTL_OPTION;
                    if (copy_to_user(n->reply_out, &ok, sizeof(ok)))
                        pr_err("kernelsu: prctl grant reply failed pid=%d\n", n->pid);
                }
                pr_err("kernelsu: su grant pid=%d uid=%d ctx=%s rc=%d euid=%d\n",
                       current->pid, (int)n->uid, ctx ? ctx : "(auto)", rc,
                       (int)current_euid().val);
            }
        }
    } else {
        /* The manager app (and the ksud helper it spawns) must be able to call
         * reboot(KSU_INSTALL_MAGIC...) even though the app seccomp filter blocks
         * reboot.  Keep seccomp enabled (HBN parity: manager UI must report
         * Seccomp 过滤模式) and allow just __NR_reboot through the filter's
         * action_cache instead of dropping seccomp. */
        ksu_set_task_tracepoint_flag(current);
        lio_allow_reboot_seccomp();
        ksu_set_manager_appid(n->uid % KSU_PER_USER_RANGE);
        fd = ksu_install_fd();
        pr_err("kernelsu: inject driver fd uid=%d pid=%d comm=%s fd=%d seccomp=%d\n",
               (int)n->uid, current->pid, current->comm, fd,
               current->seccomp.mode);
    }
    lio_tw_push(n);
}

static void lio_queue_tw(int kind, uid_t uid, int __user *fd_out,
                         u32 __user *reply_out, void __user *policy_req,
                         void __user *ctx_user)
{
    struct lio_mgr_tw *n = lio_tw_pop();

    if (!n) {
        pr_err("kernelsu: task_work pool empty (pid=%d)\n", current->pid);
        return;
    }
    n->uid = uid;
    n->kind = kind;
    n->fd_out = fd_out;
    n->reply_out = reply_out;
    n->policy_req = policy_req;
    n->ctx_user = ctx_user;
    n->pid = current->pid;
    init_task_work(&n->twork, lio_install_fd_tw);
    if (ksu_task_work_add(current, &n->twork, true)) {
        pr_err("kernelsu: task_work_add failed pid=%d\n", current->pid);
        lio_tw_push(n);
    }
}

static void lio_reboot_magic_enter(const struct pt_regs *regs)
{
    struct pt_regs *r = (struct pt_regs *)regs;
    u32 magic1 = (u32)r->regs[0];
    u32 magic2 = (u32)r->regs[1];
    int __user *arg = (int __user *)r->regs[3];

    if (magic1 != KSU_INSTALL_MAGIC1 || magic2 != KSU_INSTALL_MAGIC2)
        return;

    pr_err("kernelsu: reboot-magic syscall pid=%d comm=%s\n", current->pid, current->comm);
    lio_queue_tw(KSU_MGR_KIND_REBOOT_MAGIC, 0, arg, NULL, NULL, NULL);
    /* syscall_trace_enter() returns regs->syscallno, so rewriting it here
     * redirects the real syscall. sched_yield() returns 0 and has no side
     * effects, which is exactly what the libksud reboot-magic caller expects. */
    r->syscallno = __NR_sched_yield;
}

/* basename(filename) == "su" ?  Read the user string without faulting. */
static bool lio_path_is_su(const void __user *filename)
{
    char buf[128];
    long n;
    const char *base;

    if (!filename)
        return false;
    pagefault_disable();
    n = strncpy_from_user(buf, filename, sizeof(buf) - 1);
    pagefault_enable();
    if (n <= 0)
        return false;
    buf[n] = 0;
    base = strrchr(buf, '/');
    base = base ? base + 1 : buf;
    return strcmp(base, "su") == 0;
}

static void lio_su_enter(const struct pt_regs *regs, bool execveat)
{
    const void __user *filename = execveat ? (const void __user *)regs->regs[1] :
                                              (const void __user *)regs->regs[0];
    uid_t uid = current_uid().val;

    if (!READ_ONCE(lio_manager_uid))
        return;
    if (uid == 0)
        return;
    if (!ksu_is_allow_uid_for_current(uid))
        return;
    if (!lio_path_is_su(filename))
        return;
    pr_err("kernelsu: su exec detected pid=%d uid=%d comm=%s\n",
           current->pid, (int)uid, current->comm);
    lio_queue_tw(KSU_MGR_KIND_SU_GRANT, uid, NULL, NULL, NULL, NULL);
}

static void lio_prctl_enter(const struct pt_regs *regs)
{
    u32 option = (u32)regs->regs[0];
    u32 cmd = (u32)regs->regs[1];
    u32 __user *reply = (u32 __user *)(unsigned long)regs->regs[4];
    uid_t uid = current_uid().val;
    uid_t euid = current_euid().val;

    if (option != KSU_PRCTL_OPTION)
        return;

    if (cmd == KSU_PRCTL_CMD_POLICY_CTL) {
        void __user *preq = (void __user *)(unsigned long)regs->regs[2];

        if (!preq)
            return;
        if (uid != 0 && euid != 0 && uid != 2000)
            return;
        pr_err("kernelsu: policy ctl request pid=%d uid=%d euid=%d comm=%s\n",
               current->pid, (int)uid, (int)euid, current->comm);
        lio_queue_tw(KSU_MGR_KIND_POLICY_CTL, uid, NULL, reply, preq, NULL);
        return;
    }

    if (cmd != KSU_PRCTL_CMD_GRANT_ROOT)
        return;
    {
        bool want_ctx = (regs->regs[3] == KSU_PRCTL_GRANT_CTX_MAGIC &&
                         regs->regs[2] != 0);
        void __user *ctx_user = want_ctx
            ? (void __user *)(unsigned long)regs->regs[2] : NULL;

        if (!want_ctx) {
            if (uid == 0 || euid == 0)
                return;
            if (!is_uid_manager(uid) && !is_uid_manager(euid) &&
                !ksu_is_allow_uid_for_current(uid) &&
                !ksu_is_allow_uid_for_current(euid))
                return;
        } else if (uid != 0 && euid != 0 &&
                   !is_uid_manager(uid) && !is_uid_manager(euid) &&
                   !ksu_is_allow_uid_for_current(uid) &&
                   !ksu_is_allow_uid_for_current(euid)) {
            return;
        }
        pr_err("kernelsu: su prctl grant request pid=%d uid=%d euid=%d ctx=%d comm=%s\n",
               current->pid, (int)uid, (int)euid, want_ctx ? 1 : 0, current->comm);
        lio_queue_tw(KSU_MGR_KIND_SU_GRANT, uid, NULL, reply, NULL, ctx_user);
    }
}

/* WLZ: init may open /dev/.dd_done (and later unlink it); if that fd is
 * inherited across exec into zygote64, FileDescriptorTable::Create rejects it
 * ("Not allowlisted ... /dev/.dd_done (deleted)") and ZygoteFailure crashes,
 * causing a bootfail reboot.  On init's exec of a child, mark only fds whose
 * dentry is ".dd_done" close-on-exec so the new program never sees them
 * (zygote's inherited service sockets at fds 29..31 must stay open). */
static void lio_mark_dd_done_cloexec(void)
{
    struct files_struct *files = current->files;
    struct fdtable *fdt;
    unsigned int fd, max_fds;

    if (!files)
        return;
    spin_lock(&files->file_lock);
    fdt = files_fdtable(files);
    max_fds = fdt->max_fds;
    for (fd = 3; fd < max_fds; fd++) {
        struct file *file;

        if (!fd_is_open(fd, fdt))
            continue;
        file = rcu_dereference_raw(fdt->fd[fd]);
        if (!file || !file->f_path.dentry)
            continue;
        if (strcmp(file->f_path.dentry->d_name.name, ".dd_done") == 0) {
            set_bit(fd, fdt->close_on_exec);
            pr_err("kernelsu: cloexec .dd_done fd=%u pid=%d comm=%s\n",
                   fd, current->pid, current->comm);
        }
    }
    spin_unlock(&files->file_lock);
}

void lio_manager_fd_tracepoint(long id, const struct pt_regs *regs)
{
    uid_t ruid, euid, suid;

    if (id == __NR_prctl) {
        lio_prctl_enter(regs);
        return;
    }
    if (id == __NR_reboot) {
        lio_reboot_magic_enter(regs);
        return;
    }
    if (id == __NR_execve || id == __NR_execveat) {
        if (current_uid().val == 0 && strcmp(current->comm, "init") == 0)
            lio_mark_dd_done_cloexec();
        /* late-load UIDFIX: the official KSU manager app and the native ksud helper
         * it forks are under Huawei seccomp, which SIGSYS-blocks reboot() before
         * this sys_enter tracepoint can install the driver fd.  Keep seccomp
         * enabled (HBN parity) and allow __NR_reboot via the filter's
         * action_cache so the later reboot(KSU_INSTALL_MAGIC) reaches
         * lio_reboot_magic_enter() and obtains the fd. */
        if (is_uid_manager(current_uid().val)) {
            pr_err("kernelsu: manager exec allow reboot seccomp pid=%d comm=%s uid=%d mode=%d\n",
                   current->pid, current->comm, (int)current_uid().val,
                   current->seccomp.mode);
            lio_allow_reboot_seccomp();
            ksu_set_task_tracepoint_flag(current);
        }
        lio_su_enter(regs, id == __NR_execveat);
        return;
    }

    /* late-load UIDFIX2: do not gate on lio_manager_uid (ko loaded without that param);
     use is_uid_manager() below so the crowned manager main process forked
     by zygote via setresuid also gets seccomp disabled + fd. */
    if (id != __NR_setresuid)
        return;

    ruid = (uid_t)PT_REGS_PARM1(regs);
    euid = (uid_t)PT_REGS_PARM2(regs);
    suid = (uid_t)PT_REGS_PARM3(regs);
    if (ruid != euid || euid != suid)
        return;
    if (!is_uid_manager((u32)ruid))
        return;
    if (current_uid().val == ruid)
        return;

    pr_err("kernelsu: manager setresuid pid=%d comm=%s -> uid=%d\n",
           current->pid, current->comm, (int)ruid);
    lio_queue_tw(KSU_MGR_KIND_SETRESUID, ruid, NULL, NULL, NULL, NULL);
}

void lio_manager_fd_crown(void)
{
    unsigned int uid = READ_ONCE(lio_manager_uid);

    if (!uid)
        return;
    ksu_set_manager_appid(uid % KSU_PER_USER_RANGE);
    pr_err("kernelsu: crowned manager uid=%u\n", uid);
}

static void lio_mark_relevant_procs(void)
{
    struct task_struct *p, *t;
    unsigned int mgr = READ_ONCE(lio_manager_uid);
    int marked = 0;

    /* late-load: the Huawei-closed task_struct layout breaks for_each_process_thread
     * (NULL task deref). Skip the walk entirely under fake policy; process
     * marking is best-effort here. */
    pr_err("kernelsu: skip lio_mark_relevant_procs walk (fake policy)\n");
    return;

    read_lock(&tasklist_lock);
    for_each_process_thread(p, t) {
        if (t->pid == 1 || strncmp(t->comm, "zygote", 6) == 0 ||
            task_uid(t).val == 0 || task_uid(t).val == 2000 ||
            (mgr && task_uid(t).val == mgr)) {
            ksu_set_task_tracepoint_flag(t);
            marked++;
        }
    }
    read_unlock(&tasklist_lock);
    pr_err("kernelsu: marked %d relevant processes (manager_uid=%u)\n", marked, mgr);
}

void lio_manager_fd_init(void)
{
    int i;

    for (i = 0; i < KSU_MGR_TW_POOL; i++) {
        struct lio_mgr_tw *n = kzalloc(sizeof(*n), GFP_KERNEL);
        if (!n)
            break;
        lio_tw_pool[i] = n;
    }
    pr_err("kernelsu: manager fd pool ready (%d nodes), fake_policy=%d\n", i, lio_fake_policy);
    lio_mark_relevant_procs();
}

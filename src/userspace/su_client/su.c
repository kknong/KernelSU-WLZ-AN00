/*
 * Minimal static su client for the fd-channel kernel module.
 *
 * It prefers the HBN-style prctl grant-root side channel, then falls back to
 * /dev/ksu_hbn (KSU_HBN_FD_IOC_GRANT_ROOT), and then executes the requested
 * command. The prctl path lets a real /data/adb/su process escalate even when
 * the execve path-redirection hook missed it.
 *
 * Step 5 adds the HBN-style CLI surface: --info/--list/--allow/--deny/--audit.
 * Those management actions need the 0600 /dev/ksu_hbn node, so they grant root
 * first and then talk to the custom kernel UAPI.
 * Step 13 restores the HBN policy-control surface (--policy-status,
 * --policy-rebind HEXADDR, --policy-restore, --policy-avcback) and adds
 * single-shot SELinux context override (-Z/-cn/--context CTX) through the
 * prctl KSU_PRCTL_GRANT_CTX_MAGIC side channel / KSU_HBN_FD_IOC_GRANT_ROOT_CTX.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <unistd.h>

#include "ksu_hbn_fd_uapi.h"
#include "su_cli_parse.h"

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_RAISE 2
#endif

#ifndef CLONE_NEWNS
#define CLONE_NEWNS 0x00020000
#endif

#define SU_VERSION_NAME "3.3.2-fdchan:KernelSU"
#define SU_VERSION_CODE 32767

static void ensure_ambient_caps(void)
{
    int cap;

    for (cap = 0; cap <= 40; cap++)
        (void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0);
}

static int open_ksu_dev(void)
{
    int fd = open(KSU_HBN_FD_DEV_PATH, O_RDWR | O_CLOEXEC);

    if (fd < 0) {
        fprintf(stderr, "su: open %s failed: %s\n", KSU_HBN_FD_DEV_PATH,
                strerror(errno));
    }
    return fd;
}

static void print_policy_status(const struct ksu_hbn_policy_req *req)
{
    uint32_t avc_ok = (req->flags & KSU_POLICY_FLAG_AVC_OK) ? 1U : 0U;
    uint32_t perm_cnt = (req->flags & KSU_POLICY_FLAG_PERM_CNT_MASK) >>
                        KSU_POLICY_FLAG_PERM_CNT_SHIFT;
    const char *perm_mode = (req->flags & KSU_POLICY_FLAG_PERM_ALL)
                                ? "all"
                                : "minimal";

    printf("active=%u clone=0x%llx real=0x%llx cur=0x%llx sidtab_ok=%u "
           "reinstall=%u anomaly=%u avc_ok=%u perm_mode=%s perm_cnt=%u\n",
           req->active,
           (unsigned long long)req->clone_addr,
           (unsigned long long)req->real_addr,
           (unsigned long long)req->orig_addr,
           req->sidtab_ok, req->reinstall_cnt, req->anomaly_cnt,
           avc_ok, perm_mode, perm_cnt);
}

static int cmd_policy_ctl(int fd, uint32_t op, uint64_t orig_addr)
{
    struct ksu_hbn_policy_req req;

    memset(&req, 0, sizeof(req));
    req.magic = KSU_HBN_FD_MAGIC;
    req.op = op;
    req.orig_addr = orig_addr;

    if (ioctl(fd, KSU_HBN_FD_IOC_POLICY_CTL, &req) < 0) {
        perror("su: KSU_HBN_FD_IOC_POLICY_CTL");
        return 1;
    }
    print_policy_status(&req);
    return 0;
}

/*
 * Prefer the prctl policy-control side channel: it works even when the
 * caller is not root yet (uid 2000 / manager / allowlisted) and does not
 * depend on opening the 0600 device node. Fall back to the ioctl.
 */
static int cmd_policy_ctl_auto(uint32_t op, uint64_t orig_addr)
{
    struct ksu_hbn_policy_req req;
    uint32_t reply = 0U;
    int fd;
    int rc;

    memset(&req, 0, sizeof(req));
    req.magic = KSU_HBN_FD_MAGIC;
    req.op = op;
    req.orig_addr = orig_addr;

    (void)prctl((int)KSU_PRCTL_OPTION,
                (unsigned long)KSU_PRCTL_CMD_POLICY_CTL,
                (unsigned long)&req, 0UL, (unsigned long)&reply);
    if (reply == KSU_PRCTL_OPTION) {
        print_policy_status(&req);
        return 0;
    }

    fd = open_ksu_dev();
    if (fd < 0)
        return 1;
    rc = cmd_policy_ctl(fd, op, orig_addr);
    close(fd);
    return rc;
}

static int grant_root_via_prctl(const char *ctx_override)
{
    uint32_t reply = 0;

    if (ctx_override && ctx_override[0]) {
        char ctx_buf[KSU_SELINUX_CTX_LEN];
        size_t len = strlen(ctx_override);

        if (len >= sizeof(ctx_buf))
            return -EINVAL;
        memset(ctx_buf, 0, sizeof(ctx_buf));
        memcpy(ctx_buf, ctx_override, len);

        (void)prctl((int)KSU_PRCTL_OPTION,
                    (unsigned long)KSU_PRCTL_CMD_GRANT_ROOT,
                    (unsigned long)ctx_buf,
                    (unsigned long)KSU_PRCTL_GRANT_CTX_MAGIC,
                    (unsigned long)&reply);
        /* Explicit domain switch must never fall back to geteuid()==0:
         * otherwise an already-root caller masks an invalid context failure. */
        if (reply == KSU_PRCTL_OPTION)
            return 0;
        return -EINVAL;
    }

    /*
     * HBN-style side channel: ask the sys_enter hook to apply the root profile
     * to this task without opening /dev/ksu_hbn. The prctl syscall itself
     * normally returns -EINVAL because the option is private; its injected
     * task_work has already committed the new credentials before userspace
     * resumes. Keep the reply check for compatibility with the HBN protocol.
     */
    (void)prctl((int)KSU_PRCTL_OPTION,
                (unsigned long)KSU_PRCTL_CMD_GRANT_ROOT,
                0UL, 0UL, (unsigned long)&reply);
    if (reply == KSU_PRCTL_OPTION || geteuid() == 0)
        return 0;
    return -1;
}

static int grant_root_via_ioctl(const char *ctx_override)
{
    int fd;
    int rc = 0;

    fd = open(KSU_HBN_FD_DEV_PATH, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "su: open %s failed: %s\n", KSU_HBN_FD_DEV_PATH,
                strerror(errno));
        return -errno;
    }

    if (ctx_override && ctx_override[0]) {
        size_t len = strlen(ctx_override);
        struct ksu_hbn_fd_grant_ctx_req req;

        if (len >= KSU_SELINUX_CTX_LEN) {
            close(fd);
            return -EINVAL;
        }
        memset(&req, 0, sizeof(req));
        req.magic = KSU_HBN_FD_MAGIC;
        snprintf(req.token, sizeof(req.token), "%s", KSU_HBN_FD_TOKEN);
        memcpy(req.context, ctx_override, len);
        req.flags = 0U;
        if (ioctl(fd, KSU_HBN_FD_IOC_GRANT_ROOT_CTX, &req) < 0)
            rc = -errno;
    } else {
        struct ksu_hbn_fd_req req;

        memset(&req, 0, sizeof(req));
        req.magic = KSU_HBN_FD_MAGIC;
        snprintf(req.token, sizeof(req.token), "%s", KSU_HBN_FD_TOKEN);
        if (ioctl(fd, KSU_HBN_FD_IOC_GRANT_ROOT, &req) < 0)
            rc = -errno;
    }
    close(fd);
    if (rc)
        fprintf(stderr, "su: GRANT_ROOT%s failed: %s\n",
                (ctx_override && ctx_override[0]) ? "_CTX" : "",
                strerror(-rc));
    return rc;
}

static int grant_root_via_kernel(const char *ctx_override)
{
    int has_ctx = (ctx_override && ctx_override[0]) ? 1 : 0;
    int rc;

    if (!has_ctx && geteuid() == 0 && getuid() == 0)
        return 0;

    /* Prefer prctl: it does not depend on execve path redirection or opening
     * the 0600 device node. Fall back to the historical fd-channel ioctl. */
    if (grant_root_via_prctl(ctx_override) == 0)
        return 0;

    rc = grant_root_via_ioctl(ctx_override);
    if (rc == 0)
        return 0;

    if (has_ctx) {
        fprintf(stderr, "su: grant/context switch failed (%s): %s\n",
                ctx_override, strerror(rc < 0 ? -rc : EPERM));
    } else {
        fprintf(stderr, "su: grant root failed: %s\n",
                strerror(rc < 0 ? -rc : EPERM));
    }
    return -1;
}

static int grant_root(void)
{
    return grant_root_via_kernel(NULL);
}

static int cmd_info(int fd)
{
    struct ksu_hbn_fd_info info;

    memset(&info, 0, sizeof(info));
    if (ioctl(fd, KSU_HBN_FD_IOC_INFO, &info) < 0) {
        perror("su: KSU_HBN_FD_IOC_INFO");
        return 1;
    }
    printf("version=0x%08x caller_uid=%u caller_euid=%u allow_count=%u "
           "selinux_touched=%u abi_verified=%u policy_store_active=%u\n",
           info.version, info.caller_uid, info.caller_euid,
           info.allow_count, info.selinux_touched, info.abi_verified,
           info.policy_store_active);
    return 0;
}

static void cmd_allow_op(int fd, uint32_t op, uint32_t uid, int *rc)
{
    struct ksu_hbn_fd_allow_req req;
    uint32_t i;

    memset(&req, 0, sizeof(req));
    req.magic = KSU_HBN_FD_MAGIC;
    req.op = op;
    req.uid = uid;
    snprintf(req.key, sizeof(req.key), "su_cli:%u", uid);

    if (ioctl(fd, KSU_HBN_FD_IOC_ALLOWLIST, &req) < 0) {
        perror("su: KSU_HBN_FD_IOC_ALLOWLIST");
        *rc = 1;
        return;
    }

    if (op == KSU_HBN_FD_ALLOW_OP_LIST) {
        printf("allowlist (%u/%u):", req.count, req.total);
        for (i = 0; i < req.count && i < KSU_HBN_FD_MAX_ALLOW_UIDS; i++)
            printf(" %u", req.uids[i]);
        printf("\n");
    } else if (op == KSU_HBN_FD_ALLOW_OP_CHECK) {
        printf("uid %u allowed=%u\n", uid, req.count);
    } else {
        printf("allowlist updated, count=%u\n", req.count);
    }
    *rc = 0;
}

static int cmd_audit(int fd)
{
    struct ksu_hbn_fd_audit_info audit;
    uint32_t i;

    memset(&audit, 0, sizeof(audit));
    if (ioctl(fd, KSU_HBN_FD_IOC_AUDIT, &audit) < 0) {
        perror("su: KSU_HBN_FD_IOC_AUDIT");
        return 1;
    }
    printf("version=0x%08x policy_modified=%u hkip_selinux_prot=%u "
           "policy_store_active=%u domain_switch_enabled=%u "
           "domain_verified=%u lbs_cred_offset=%u target_secid=%u\n",
           audit.version, audit.policy_modified, audit.hkip_selinux_prot,
           audit.policy_store_active, audit.domain_switch_enabled,
           audit.domain_verified, audit.lbs_cred_offset, audit.target_secid);
    printf("su_domain_cfg=%s active_domain=%s grant_count=%u "
           "domain_switch_count=%u domain_switch_fail_count=%u allow_count=%u "
           "manager_uid=%u recent_count=%u\n",
           audit.su_domain_cfg, audit.active_domain, audit.grant_count,
           audit.domain_switch_count, audit.domain_switch_fail_count,
           audit.allow_count, audit.manager_uid, audit.recent_count);
    for (i = 0; i < audit.recent_count && i < KSU_HBN_FD_AUDIT_MAX_EVENTS; i++) {
        const struct ksu_hbn_fd_audit_event *ev = &audit.recent_events[i];

        printf("  event[%u]: uid=%u pid=%u comm=%s from_sid=%u to_sid=%u "
               "flags=0x%x\n",
               i, ev->uid, ev->pid, ev->comm,
               ev->from_sid, ev->to_sid, ev->flags);
    }
    return 0;
}

static void log_invocation(int argc, char **argv, const char *stage)
{
    int fd = open("/data/adb/su_cmd.log", O_WRONLY | O_CREAT | O_APPEND, 0600);
    char ctx[256] = "?";
    int cfd;

    if (fd < 0)
        return;
    cfd = open("/proc/self/attr/current", O_RDONLY);
    if (cfd >= 0) {
        ssize_t n = read(cfd, ctx, sizeof(ctx) - 1);
        if (n > 0) ctx[n] = '\0';
        close(cfd);
    }
    dprintf(fd, "[%s] uid=%d euid=%d ctx=%s", stage, getuid(), geteuid(), ctx);
    for (int i = 0; i < argc; i++)
        dprintf(fd, " argv[%d]=<%s>", i, argv[i]);
    dprintf(fd, "\n");
    close(fd);
}

/*
 * HarmonyOS ART only loads dex/jar from a small set of "known locations"
 * (/system/framework, /data/app, ...).  libsu extracts its root-server jar
 * into a path that this ART may refuse to load. Redirect the CLASSPATH token
 * to a known location. This legacy workaround is retained in step 5; the
 * active manager uses a copy at /data/app/main.jar.
 */
static void rewrite_rootserver_classpath(char *cmd)
{
    static const char new_path[] = "/data/app/main.jar";
    char *p, *start, *end;
    size_t old_len, tail_len;

    if (!cmd)
        return;
    p = strstr(cmd, "CLASSPATH=");
    if (!p)
        return;
    start = p + strlen("CLASSPATH=");
    end = strchr(start, ' ');
    if (!end)
        end = start + strlen(start);
    old_len = (size_t)(end - start);
    if (old_len < strlen(new_path))
        return; /* not enough room to rewrite in place */
    if (old_len == strlen(new_path) && !strncmp(start, new_path, old_len))
        return;
    tail_len = strlen(end);
    memmove(start + strlen(new_path), end, tail_len + 1);
    memcpy(start, new_path, strlen(new_path));
}

static void ensure_ksu_path(void)
{
    const char *path = getenv("PATH");
    const char *prefix = "/data/adb/ksu/bin:/data/adb";
    char *buf;

    if (!path || !path[0]) {
        setenv("PATH", "/data/adb/ksu/bin:/data/adb:/system/bin:/vendor/bin", 1);
        return;
    }
    if (strstr(path, "/data/adb/ksu/bin") != NULL)
        return;

    buf = malloc(strlen(prefix) + 1U + strlen(path) + 1U);
    if (!buf)
        return;
    snprintf(buf, strlen(prefix) + 1U + strlen(path) + 1U, "%s:%s", prefix,
             path);
    setenv("PATH", buf, 1);
    free(buf);
}

static void prepare_env(int preserve_env)
{
    if (!preserve_env) {
        setenv("HOME", "/data/adb", 1);
        setenv("USER", "root", 1);
        setenv("LOGNAME", "root", 1);
    }
    ensure_ksu_path();
}

static const char *pick_shell(const char *preferred)
{
    if (preferred && preferred[0] && access(preferred, X_OK) == 0)
        return preferred;
    if (access("/system/bin/sh", X_OK) == 0)
        return "/system/bin/sh";
    return "/bin/sh";
}

static char *join_command_args(int argc, char **argv)
{
    size_t total = 1U;
    char *buf;
    char *p;
    int i;

    for (i = 0; i < argc; i++)
        total += strlen(argv[i]) + 1U;

    buf = malloc(total);
    if (!buf)
        return NULL;
    p = buf;
    for (i = 0; i < argc; i++) {
        size_t l = strlen(argv[i]);
        if (i > 0)
            *p++ = ' ';
        memcpy(p, argv[i], l);
        p += l;
    }
    *p = '\0';
    return buf;
}

static void enter_mount_master(void)
{
    int nsfd = open("/proc/1/ns/mnt", O_RDONLY | O_CLOEXEC);

    if (nsfd < 0)
        return;
    (void)setns(nsfd, CLONE_NEWNS);
    close(nsfd);
}

static void print_help(void)
{
    puts("Usage: su [options] [-] [user [argument...]]");
    puts("Options:");
    puts("  -c, --command COMMAND    pass COMMAND to the invoked shell");
    puts("  -h, --help               display this help message and exit");
    puts("  -l, --login              pretend the shell to be a login shell");
    puts("  -m, -p, --preserve-environment");
    puts("                           preserve entire environment");
    puts("  -M, -mm, --mount-master  run in the global mount namespace");
    puts("  -s, --shell SHELL        use SHELL instead of default /system/bin/sh");
    puts("  -Z, -cn, --context CTX   run in the specified SELinux security context");
    puts("  -v, --version            display version number and exit");
    puts("  -V                       display version code and exit");
    puts("Management (grants root to query/update the kernel allowlist):");
    puts("  --info / --list / --audit / --allow UID / --deny UID");
    puts("Policy store control (HBN parity):");
    puts("  --policy-status / --policy-rebind HEXADDR / --policy-restore / --policy-avcback");
}

int main(int argc, char **argv)
{
    struct su_cli_opts opts;
    int rc;
    int fd;

    rc = su_parse_args(argc, argv, &opts);
    if (rc != 0) {
        fprintf(stderr, "su: invalid arguments\n");
        return 1;
    }

    switch (opts.action) {
    case SU_ACT_HELP:
        print_help();
        return 0;
    case SU_ACT_VERSION:
        puts(SU_VERSION_NAME);
        return 0;
    case SU_ACT_VERSION_CODE:
        printf("%d\n", SU_VERSION_CODE);
        return 0;
    case SU_ACT_INFO:
    case SU_ACT_LIST:
    case SU_ACT_ALLOW:
    case SU_ACT_DENY:
    case SU_ACT_AUDIT:
        if (grant_root() != 0)
            return 1;
        fd = open_ksu_dev();
        if (fd < 0)
            return 1;
        rc = 0;
        switch (opts.action) {
        case SU_ACT_INFO:
            rc = cmd_info(fd);
            break;
        case SU_ACT_LIST:
            cmd_allow_op(fd, KSU_HBN_FD_ALLOW_OP_LIST, 0U, &rc);
            break;
        case SU_ACT_ALLOW:
            cmd_allow_op(fd, KSU_HBN_FD_ALLOW_OP_ADD, opts.uid_arg, &rc);
            break;
        case SU_ACT_DENY:
            cmd_allow_op(fd, KSU_HBN_FD_ALLOW_OP_DEL, opts.uid_arg, &rc);
            break;
        case SU_ACT_AUDIT:
            rc = cmd_audit(fd);
            break;
        default:
            break;
        }
        close(fd);
        return rc;
    case SU_ACT_POLICY_STATUS:
        return cmd_policy_ctl_auto(KSU_POLICY_OP_STATUS, 0ULL);
    case SU_ACT_POLICY_REBIND:
        return cmd_policy_ctl_auto(KSU_POLICY_OP_REBIND_ORIG, opts.addr_arg);
    case SU_ACT_POLICY_RESTORE:
        return cmd_policy_ctl_auto(KSU_POLICY_OP_RESTORE, 0ULL);
    case SU_ACT_POLICY_AVCBACK:
        return cmd_policy_ctl_auto(KSU_POLICY_OP_AVCBACK, 0ULL);
    case SU_ACT_EXEC:
        break;
    }

    {
        char *cmd_str = NULL;

        if (opts.cmd_mode == 1) {
            cmd_str = (opts.cmd_argc == 1)
                          ? opts.cmd_argv[0]
                          : join_command_args(opts.cmd_argc, opts.cmd_argv);
            if (!cmd_str) {
                fprintf(stderr, "su: out of memory\n");
                return 1;
            }
            rewrite_rootserver_classpath(cmd_str);
        }

        log_invocation(argc, argv, "before-grant");
        if (grant_root_via_kernel(opts.context_arg) != 0)
            return 1;
        ensure_ambient_caps();
        if (opts.mount_master)
            enter_mount_master();
        prepare_env(opts.preserve_env);
        log_invocation(argc, argv, "after-grant");

        {
            const char *sh = pick_shell(opts.shell_path);

            if (opts.cmd_mode == 1) {
                char *sh_argv[] = {
                    (char *)(opts.login_shell ? "-sh" : sh),
                    (char *)"-c",
                    cmd_str,
                    NULL
                };
                execv(sh, sh_argv);
                fprintf(stderr, "su: exec %s failed: %s\n", sh,
                        strerror(errno));
                return 127;
            }
            if (opts.cmd_mode == 2 && opts.cmd_argc > 0) {
                execvp(opts.cmd_argv[0], opts.cmd_argv);
                fprintf(stderr, "su: execvp %s failed: %s\n",
                        opts.cmd_argv[0], strerror(errno));
                return 127;
            }
            {
                char *sh_argv[] = {
                    (char *)(opts.login_shell ? "-sh" : sh),
                    NULL
                };
                execv(sh, sh_argv);
                fprintf(stderr, "su: exec %s failed: %s\n", sh,
                        strerror(errno));
                return 127;
            }
        }
    }
}

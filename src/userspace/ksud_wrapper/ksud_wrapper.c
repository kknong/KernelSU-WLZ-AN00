/*
 * HBN-style ksud fd injection wrapper.
 *
 * Open /dev/ksu_hbn, request an anon_inode:[ksu_driver] fd, clear FD_CLOEXEC
 * and exec the real ksud. The official manager/libksud locate the driver by
 * scanning /proc/self/fd/N for "[ksu_driver]", so no UAPI version change is
 * required.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "ksu_hbn_fd_uapi.h"

#define DEFAULT_KSUD_REAL_PATH "/data/adb/ksu/bin/ksud.real"

#define EXIT_ERR_OPEN_DEV 10
#define EXIT_ERR_GET_DRV_FD 11
#define EXIT_ERR_CLOEXEC 12
#define EXIT_ERR_EXEC 127

static int acquire_driver_fd(const char *dev_path, int *out_fd)
{
    int ctl_fd;
    struct ksu_hbn_fd_req req;
    int fd_flags;

    ctl_fd = open(dev_path, O_RDWR | O_CLOEXEC);
    if (ctl_fd < 0) {
        fprintf(stderr, "ksud_wrapper: open %s failed: %s\n", dev_path,
                strerror(errno));
        return EXIT_ERR_OPEN_DEV;
    }

    if (geteuid() != 0) {
        struct ksu_hbn_fd_req greq;

        memset(&greq, 0, sizeof(greq));
        greq.magic = KSU_HBN_FD_MAGIC;
        snprintf(greq.token, sizeof(greq.token), "%s", KSU_HBN_FD_TOKEN);
        if (ioctl(ctl_fd, KSU_HBN_FD_IOC_GRANT_ROOT, &greq) < 0) {
            fprintf(stderr,
                    "ksud_wrapper: GRANT_ROOT failed: %s (continuing)\n",
                    strerror(errno));
        }
    }

    memset(&req, 0, sizeof(req));
    req.magic = KSU_HBN_FD_MAGIC;
    snprintf(req.token, sizeof(req.token), "%s", KSU_HBN_FD_TOKEN);
    req.fd = -1;
    req.flags = 0U; /* no CLOEXEC in kernel; cleared again below for safety */

    if (ioctl(ctl_fd, KSU_HBN_FD_IOC_GET_DRIVER_FD, &req) < 0 || req.fd < 0) {
        fprintf(stderr, "ksud_wrapper: GET_DRIVER_FD failed: %s\n",
                strerror(errno));
        close(ctl_fd);
        return EXIT_ERR_GET_DRV_FD;
    }

    if (fcntl(req.fd, F_SETFD, 0) < 0) {
        fprintf(stderr, "ksud_wrapper: fcntl(F_SETFD, 0) failed: %s\n",
                strerror(errno));
        close(req.fd);
        close(ctl_fd);
        return EXIT_ERR_CLOEXEC;
    }

    fd_flags = fcntl(req.fd, F_GETFD);
    if (fd_flags < 0 || (fd_flags & FD_CLOEXEC) != 0) {
        fprintf(stderr, "ksud_wrapper: FD_CLOEXEC still set (flags=%d)\n",
                fd_flags);
        close(req.fd);
        close(ctl_fd);
        return EXIT_ERR_CLOEXEC;
    }

    close(ctl_fd);
    *out_fd = req.fd;
    return 0;
}

static int run_self_check(int drv_fd)
{
    char proc_path[64];
    char link_buf[PATH_MAX];
    struct ksu_hbn_fd_get_info info;
    ssize_t n;

    snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", drv_fd);
    n = readlink(proc_path, link_buf, sizeof(link_buf) - 1);
    if (n >= 0)
        link_buf[n] = '\0';
    else
        snprintf(link_buf, sizeof(link_buf), "(readlink error: %s)",
                 strerror(errno));

    memset(&info, 0, sizeof(info));
    if (ioctl(drv_fd, KSU_HBN_FD_IOC_GET_INFO, &info) < 0) {
        fprintf(stderr, "ksud_wrapper: GET_INFO failed: %s\n",
                strerror(errno));
        return 1;
    }

    printf("drv_fd=%d link=%s version=%u flags=0x%x uapi_version=%u\n",
           drv_fd, link_buf, info.version, info.flags, info.uapi_version);
    return 0;
}

int main(int argc, char **argv)
{
    const char *dev_path = getenv("KSU_HBN_DEV");
    const char *real_bin = getenv("KSUD_REAL_BIN");
    const char *fallback = getenv("KSUD_WRAPPER_FALLBACK");
    int drv_fd = -1;
    int rc;

    if (!dev_path || !dev_path[0])
        dev_path = KSU_HBN_FD_DEV_PATH;
    if (!real_bin || !real_bin[0])
        real_bin = DEFAULT_KSUD_REAL_PATH;

    rc = acquire_driver_fd(dev_path, &drv_fd);
    if (rc != 0) {
        if (fallback && strcmp(fallback, "1") == 0) {
            fprintf(stderr,
                    "ksud_wrapper: warning: no driver fd (rc=%d), exec %s directly\n",
                    rc, real_bin);
        } else {
            return rc;
        }
    }

    if (argc >= 2 && strcmp(argv[1], "--self-check") == 0) {
        if (drv_fd < 0)
            return rc;
        rc = run_self_check(drv_fd);
        close(drv_fd);
        return rc;
    }

    execv(real_bin, argv);
    fprintf(stderr, "ksud_wrapper: execv(%s) failed: %s\n", real_bin,
            strerror(errno));
    if (drv_fd >= 0)
        close(drv_fd);
    return EXIT_ERR_EXEC;
}

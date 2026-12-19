#ifndef __KSU_HBN_FD_UAPI_H
#define __KSU_HBN_FD_UAPI_H

#include <stdint.h>
#include <sys/ioctl.h>

#define KSU_HBN_FD_DEV_NAME "ksu_hbn"
#define KSU_HBN_FD_DEV_PATH "/dev/ksu_hbn"
#define KSU_HBN_FD_MAGIC 0x4b53554846443130ULL /* "KSUHFD10" */
#define KSU_HBN_FD_TOKEN "KSU-FDCHAN-2026"
#define KSU_HBN_FD_TOKEN_LEN 32

struct ksu_hbn_fd_req {
    uint64_t magic;
    char token[KSU_HBN_FD_TOKEN_LEN];
    int32_t fd;
    uint32_t flags;
};

#define KSU_HBN_FD_IOC_MAGIC 'K'
#define KSU_HBN_FD_IOC_GET_DRIVER_FD _IOWR(KSU_HBN_FD_IOC_MAGIC, 0x20, struct ksu_hbn_fd_req)
#define KSU_HBN_FD_IOC_GRANT_ROOT _IOWR(KSU_HBN_FD_IOC_MAGIC, 0x21, struct ksu_hbn_fd_req)

/* Local mirror of the official GET_INFO reply, used only by --self-check. */
struct ksu_hbn_fd_get_info {
    uint32_t version;
    uint32_t flags;
    uint32_t features;
    uint32_t uapi_version;
};
#define KSU_HBN_FD_IOC_GET_INFO _IOR('K', 0x02, struct ksu_hbn_fd_get_info)

#endif

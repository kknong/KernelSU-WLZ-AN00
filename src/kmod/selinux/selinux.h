#ifndef __KSU_H_SELINUX
#define __KSU_H_SELINUX

#include <linux/types.h>
#include <linux/version.h>
#include <linux/cred.h>

#define KERNEL_SU_DOMAIN "ksu"
#define KERNEL_SU_FILE "ksu_file"

#define KERNEL_SU_CONTEXT "u:r:" KERNEL_SU_DOMAIN ":s0"
#define KSU_FILE_CONTEXT "u:object_r:" KERNEL_SU_FILE ":s0"
#define ZYGOTE_CONTEXT "u:r:zygote:s0"
#define INIT_CONTEXT "u:r:init:s0"

void setup_selinux(const char *, struct cred *);

/* HBN 式域切换（参考 kmod/ksu_selinux.c）：init 时解析并缓存目标域 SID，
 * 提权热路径只写缓存的 sid，不做 secctx 解析（钩子里解析会阻塞）。 */
int ksu_cache_su_domain_sid(const char *domain);
u32 ksu_cached_su_domain_sid(void);

/* HBN 单次切域：只改当前新 cred 的域，不改全局缓存/活跃域；失败返回负错误码 */
int ksu_apply_explicit_domain(const char *ctx_override, struct cred *cred);

struct ksu_hbn_fd_audit_info;
void ksu_selinux_fill_audit_info(struct ksu_hbn_fd_audit_info *out);

void setenforce(bool);

bool getenforce();

void cache_sid(void);

bool is_task_ksu_domain(const struct cred *cred);

bool is_ksu_domain();

bool is_zygote(const struct cred *cred);

bool is_init(const struct cred *cred);

void apply_kernelsu_rules();

int handle_sepolicy(void __user *user_data, u64 data_len);

void setup_ksu_cred();

void escape_to_root_for_adb_root();

extern u32 ksu_file_sid;

#endif

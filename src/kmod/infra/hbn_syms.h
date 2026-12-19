#ifndef __KSU_HBN_SYMS_H
#define __KSU_HBN_SYMS_H

#include <linux/kallsyms.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/sched/user.h>
#include <linux/cred.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/pid.h>
#include <linux/proc_ns.h>
#include <linux/nsproxy.h>
#include <linux/security.h>
#include <linux/seccomp.h>
#include <linux/task_work.h>
#include <linux/syscalls.h>
#include <linux/uaccess.h>
#include <linux/namei.h>
#include <linux/mount.h>
#include <linux/uidgid.h>
#include "security.h"
#include "avc.h"
#include "avc_ss.h"
#include "ss/avtab.h"
#include "ss/ebitmap.h"
#include "ss/hashtab.h"
#include "ss/policydb.h"
#include "ss/sidtab.h"
#include "ss/symtab.h"
#include "ss/services.h"


/* 4.2 non-exported functions: direct calls, resolved by the loader to
 * SHN_ABS before init_module (kernel handles CALL26/PLT). No __nocfi. */
extern long __arm64_sys_setns(const struct pt_regs *regs);
extern int __hashtab_insert(struct hashtab *h, struct hashtab_node **dst, void *key, void *datum);
extern struct user_struct *alloc_uid(kuid_t uid);
extern int avc_has_perm(struct selinux_state *state, u32 ssid, u32 tsid, u16 tclass, u32 requested, struct common_audit_data *auditdata);
extern int avc_ss_reset(struct selinux_avc *avc, u32 seqno);
extern int avtab_alloc(struct avtab *h, u32 nrules);
extern void avtab_destroy(struct avtab *h);
extern struct avtab_node *avtab_insert_nonunique(struct avtab *h, struct avtab_key *key, struct avtab_datum *datum);
extern struct avtab_node *avtab_search_node(struct avtab *h, struct avtab_key *key);
extern struct avtab_node *avtab_search_node_next(struct avtab_node *node, int specified);
extern void change_pid(struct task_struct *task, enum pid_type type, struct pid *pid);
extern int ebitmap_get_bit(struct ebitmap *e, unsigned long bit);
extern int ebitmap_set_bit(struct ebitmap *e, unsigned long bit, int value);
extern void ext4_unregister_sysfs(struct super_block *sb);
extern struct filename *getname_flags(const char __user *filename, int flags, int *empty);
extern int kallsyms_lookup_size_offset(unsigned long addr, unsigned long *symbolsize, unsigned long *offset);
extern int ksys_unshare(unsigned long unshare_flags);
extern int ns_get_path(struct path *path, struct task_struct *task, const struct proc_ns_operations *ns_ops);
extern int path_mount(const char *dev_name, struct path *path, const char *type_page, unsigned long flags, void *data_page);
extern int path_umount(struct path *path, int flags);
extern void policydb_destroy(struct policydb *p);
extern struct filename_trans_datum *policydb_filenametr_search(struct policydb *p, struct filename_trans_key *key);
extern int policydb_load_isids(struct policydb *p, struct sidtab *s);
extern int policydb_read(struct policydb *p, void *fp);
extern int policydb_write(struct policydb *p, void *fp);
extern void security_compute_av_user(struct selinux_state *state, u32 ssid, u32 tsid, u16 tclass, struct av_decision *avd);
extern int security_context_to_sid(struct selinux_state *state, const char *scontext, u32 scontext_len, u32 *out_sid, gfp_t gfp);
extern int security_inode_init_security_anon(struct inode *inode, const struct qstr *name, const struct inode *context_inode);
extern void selinux_status_update_policyload(struct selinux_state *state, int seqno);
extern void selnl_notify_policyload(u32 seqno);
extern void set_fs_pwd(struct fs_struct *fs, const struct path *path);
extern void sidtab_destroy(struct sidtab *s);
extern long strncpy_from_user_nofault(char *dst, const void __user *unsafe_addr, long count);
extern int symtab_insert(struct symtab *s, char *name, void *datum);
extern void *symtab_search(struct symtab *s, const char *name);
extern int task_work_add(struct task_struct *task, struct callback_head *twork, enum task_work_notify_mode mode);

#include "hbn_data_syms.h"

#endif

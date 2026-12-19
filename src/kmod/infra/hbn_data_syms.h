#ifndef __KSU_HBN_DATA_SYMS_H
#define __KSU_HBN_DATA_SYMS_H

struct selinux_state;
struct lsm_blob_sizes;
struct mm_struct;
struct proc_ns_operations;

extern struct selinux_state *ksu_hbn_selinux_state_p;
extern struct lsm_blob_sizes *ksu_hbn_selinux_blob_sizes_p;
extern struct mm_struct *ksu_hbn_init_mm_p;
extern const struct proc_ns_operations *ksu_hbn_mntns_operations_p;
extern void *ksu_work_exited_p;

#ifndef KSU_HBN_NO_DATA_MACROS
#define KSU_SELINUX_STATE (*ksu_hbn_selinux_state_p)
#define selinux_blob_sizes (*ksu_hbn_selinux_blob_sizes_p)
#define init_mm (*ksu_hbn_init_mm_p)
#define mntns_operations (*ksu_hbn_mntns_operations_p)
#endif

int ksu_hbn_syms_init(void);

#endif

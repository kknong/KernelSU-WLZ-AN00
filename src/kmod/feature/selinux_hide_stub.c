#include "feature/selinux_hide.h"

/* selinux_hide is disabled on WLZ (text-patch under HKIP corrupts kernel text
 * and crashes fscrypt). Stubs keep boot_event/ksud_integration linkable. */
void ksu_selinux_hide_init() {}
void ksu_selinux_hide_exit() {}
void ksu_selinux_hide_drop_backup_if_unused() {}
void ksu_selinux_hide_handle_second_stage() {}
void ksu_selinux_hide_handle_post_fs_data() {}

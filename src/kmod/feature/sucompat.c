#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/printk.h>
#include <linux/types.h>

#include "klog.h" // IWYU pragma: keep
#include "feature/sucompat.h"
#include "policy/feature.h"

/*
 * Compatibility parameters only. Path redirection is implemented by
 * feature/su_redirect.c entirely inside the sys_enter tracepoint (HBN style);
 * the old sys_call_table-based execve/faccessat/stat hooks were removed.
 */
static char ksu_su_redirect_path[64] = "/data/adb/su";
module_param_string(su_path, ksu_su_redirect_path,
                    sizeof(ksu_su_redirect_path), 0600);
MODULE_PARM_DESC(su_path, "kernelsu: su compat target path (compat param)");

bool ksu_su_compat_enabled __read_mostly = true;

static int su_compat_feature_get(u64 *value)
{
    *value = ksu_su_compat_enabled ? 1 : 0;
    return 0;
}

static int su_compat_feature_set(u64 value)
{
    bool enable = value != 0;
    ksu_su_compat_enabled = enable;
    pr_info("su_compat: set to %d\n", enable);
    return 0;
}

static const struct ksu_feature_handler su_compat_handler = {
    .feature_id = KSU_FEATURE_SU_COMPAT,
    .name = "su_compat",
    .get_handler = su_compat_feature_get,
    .set_handler = su_compat_feature_set,
};

void __init ksu_sucompat_init(void)
{
    if (ksu_register_feature_handler(&su_compat_handler))
        pr_err("Failed to register su_compat feature handler\n");
}

void __exit ksu_sucompat_exit(void)
{
    ksu_unregister_feature_handler(KSU_FEATURE_SU_COMPAT);
}

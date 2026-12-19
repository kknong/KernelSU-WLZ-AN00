#ifndef __KSU_H_APP_PROFILE
#define __KSU_H_APP_PROFILE

#include "uapi/app_profile.h"
#include "linux/init.h"

#define TIF_KSU_DISABLE_ESCAPE_WITH_ROOT 63

// Escalate current process to root with the appropriate profile
int escape_with_root_profile(void);

// Escalate (or, when already root, only switch) with a single-shot
// SELinux context override; failure aborts the new creds.
int escape_with_root_profile_ctx(const char *ctx_override);

// Disable seccomp filter for the current task (exposed for lio_manager_fd)
void disable_seccomp(void);

void escape_to_root_for_init(void);

void __init ksu_app_profile_init(void);

#endif

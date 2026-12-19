#ifndef __late-load_MANAGER_FD_H
#define __late-load_MANAGER_FD_H

#include <linux/types.h>
#include <linux/ptrace.h>

void lio_manager_fd_init(void);
void lio_manager_fd_crown(void);
void lio_manager_fd_tracepoint(long id, const struct pt_regs *regs);
bool lio_fake_policy_active(void);

#endif

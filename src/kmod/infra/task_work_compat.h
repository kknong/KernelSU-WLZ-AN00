#ifndef __KSU_TASK_WORK_COMPAT_H
#define __KSU_TASK_WORK_COMPAT_H

#include <linux/sched.h>
#include <linux/task_work.h>
#include <linux/thread_info.h>
#include <linux/tracehook.h>
#include <linux/errno.h>

/*
 * Local replacement for the non-exported task_work_add() (kernel/task_work.c).
 * Mirrors the upstream cmpxchg loop and work_exited sentinel check, then uses
 * set_notify_resume() (kick_process is exported GPL) so the target task runs
 * the callback before returning to user mode.  This keeps every module import
 * in the exported CRC table.
 */
extern void *ksu_work_exited_p;

static inline int ksu_task_work_add(struct task_struct *task,
                                    struct callback_head *work,
                                    enum task_work_notify_mode notify)
{
    struct callback_head *head;

    if (!task || !work)
        return -EINVAL;
    (void)notify;

    do {
        head = READ_ONCE(task->task_works);
        if (unlikely(ksu_work_exited_p && head == ksu_work_exited_p))
            return -ESRCH;
        work->next = head;
    } while (cmpxchg(&task->task_works, head, work) != head);

    /* TWA_RESUME / TWA_SIGNAL are both handled by the notify-resume flag for
     * our callers; set_notify_resume() also kicks the target if it is running
     * in user mode on another CPU. */
    set_notify_resume(task);
    return 0;
}

#endif /* __KSU_TASK_WORK_COMPAT_H */

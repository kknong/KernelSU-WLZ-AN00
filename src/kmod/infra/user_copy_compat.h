#ifndef __KSU_USER_COPY_COMPAT_H
#define __KSU_USER_COPY_COMPAT_H

#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>

/*
 * Replacement for the non-exported strncpy_from_user_nofault() using the
 * exported copy_from_user_nofault().  Copies in page-sized chunks until a NUL
 * is found, returning the string length (excluding NUL), count when truncated
 * without a NUL, or a negative errno on fault -- matching the upstream helper.
 */
static inline long ksu_strncpy_from_user_nofault(char *dst,
                                                 const void __user *unsafe_addr,
                                                 long count)
{
    const char __user *src = unsafe_addr;
    long done = 0;

    if (!dst || !src || count <= 0)
        return -EINVAL;

    while (done < count) {
        size_t chunk = min_t(size_t, (size_t)(count - done),
                             PAGE_SIZE - ((unsigned long)src & ~PAGE_MASK));
        char *nul;

        if (copy_from_user_nofault(dst + done, src, chunk))
            return -EFAULT;

        nul = memchr(dst + done, '\0', chunk);
        if (nul)
            return (long)(nul - dst);

        done += (long)chunk;
        src += chunk;
    }
    return done;
}

#endif /* __KSU_USER_COPY_COMPAT_H */

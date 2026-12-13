/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_KSU_SELINUX_HIDE_H
#define _LINUX_KSU_SELINUX_HIDE_H

#include <linux/types.h>

/*
 * Reject a hidden KSU label on app-UID imports into the live SID table.
 * Returns -EAGAIN outside that filter or when SELinux hide is disabled.
 */
int ksu_selinux_hide_reject_hidden_context(const char *context);

/* Trusted KernelSU setup/cache path; still validates against the live policy. */
int ksu_selinux_hide_trusted_context_to_secid(const char *context, u32 len,
					      u32 *sid);

/* Validate a context against KSU's pre-rules policy for SELinuxFS parity. */
int ksu_selinux_hide_validate_context(const char *context, size_t len);

#endif /* _LINUX_KSU_SELINUX_HIDE_H */

/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_KSU_SELINUX_HIDE_H
#define _LINUX_KSU_SELINUX_HIDE_H

#include <linux/types.h>

/* Validate an app-supplied SELinux sockcreate context against KSU's stock view. */
int ksu_selinux_hide_validate_context(const char *context, size_t len);

#endif /* _LINUX_KSU_SELINUX_HIDE_H */

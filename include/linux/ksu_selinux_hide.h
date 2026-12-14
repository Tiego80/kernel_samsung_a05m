/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_KSU_SELINUX_HIDE_H
#define _LINUX_KSU_SELINUX_HIDE_H

#include <linux/types.h>

struct hashtab;

/*
 * Live string-to-SID conversions call these for eligible app callers. The
 * pre-KernelSU type table makes hidden KSU names miss through normal lookup.
 */
bool ksu_selinux_hide_should_filter_current(void);
struct hashtab *ksu_selinux_hide_pre_ksu_type_table(void);
bool ksu_selinux_hide_is_hidden_type(const char *type, size_t type_len);

/* Reject a hidden KSU label when checking an already materialized SID. */
int ksu_selinux_hide_reject_hidden_context(const char *context);

/* Trusted KernelSU setup/cache path; still validates against the live policy. */
int ksu_selinux_hide_trusted_context_to_secid(const char *context, u32 len,
					      u32 *sid);

#endif /* _LINUX_KSU_SELINUX_HIDE_H */

/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Implementation of the security services.
 *
 * Author : Stephen Smalley, <sds@tycho.nsa.gov>
 */
#ifndef _SS_SERVICES_H_
#define _SS_SERVICES_H_

#include <linux/gfp.h>

#include "policydb.h"
#include "context.h"

struct av_decision;

/* Mapping for a single class */
struct selinux_mapping {
	u16 value; /* policy value for class */
	unsigned int num_perms; /* number of permissions in class */
	u32 perms[sizeof(u32) * 8]; /* policy values for permissions */
};

/* Map for all of the classes, with array size */
struct selinux_map {
	struct selinux_mapping *mapping; /* indexed by class */
	u16 size; /* array size of mapping */
};

struct selinux_ss {
	struct sidtab *sidtab;
	struct policydb policydb;
	rwlock_t policy_rwlock;
	u32 latest_granting;
	struct selinux_map map;
	struct page *status_page;
	struct mutex status_lock;
};

void services_compute_xperms_drivers(struct extended_perms *xperms,
				struct avtab_node *node);

void services_compute_xperms_decision(struct extended_perms_decision *xpermd,
					struct avtab_node *node);

int context_add_hash(struct policydb *policydb, struct context *context);

/* SELinux-hide policy snapshot helpers used by the built-in KSU legacy path. */
int security_context_valid_with_policydb(struct policydb *policydb,
					 const char *scontext,
					 u32 scontext_len,
					 gfp_t gfp_flags);
int security_compute_av_user_with_policydb(struct policydb *policydb,
					   const char *scontext,
					   u32 scontext_len,
					   const char *tcontext,
					   u32 tcontext_len,
					   u16 tclass, u32 seqno,
					   struct av_decision *avd,
					   gfp_t gfp_flags);

#endif	/* _SS_SERVICES_H_ */

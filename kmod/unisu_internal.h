/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef UNISU_PUB_INTERNAL_H
#define UNISU_PUB_INTERNAL_H

#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/types.h>
#include "unisu_core_logic.h"
#include "unisu_hap_cms.h"

#define UNISU_PROFILE_HASH_BITS 6
#define UNISU_PROFILE_BUCKETS   (1U << UNISU_PROFILE_HASH_BITS)

void unisu_store_init(void);
void unisu_store_cleanup(void);

u32 unisu_store_get_manager_uid(void);
u32 unisu_store_get_active_manager_uid(void);
int unisu_store_set_manager(const struct unisu_app_profile *prof);
int unisu_store_verify_manager_cert(struct unisu_cert_verify_req *req,
				    const u8 *payload, size_t payload_len,
				    u64 now_ns, u32 caller_pid, u32 caller_uid,
				    const char *caller_comm);

u32 unisu_store_get_safe_mode(void);
void unisu_store_set_safe_mode(u32 val);

int unisu_store_upsert_profile(const struct unisu_app_profile *prof);
int unisu_store_delete_profile(u32 app_uid);
int unisu_store_lookup_profile(u32 app_uid, struct unisu_app_profile *out);
bool unisu_store_is_uid_allowed_rcu(u32 app_uid);

int unisu_store_set_hdc_mode(const struct unisu_hdc_mode_req *req, u64 now_ns);
bool unisu_store_try_consume_hdc(u64 now_ns);
void unisu_store_fill_info(struct unisu_info_resp *resp, u64 now_ns);

int unisu_store_set_bin_path(const char *path);
void unisu_store_get_bin_path(char *out, size_t cap);

void unisu_store_record_audit(u64 now_ns, u32 pid, u32 caller_uid,
                              u32 target_uid, s32 err, const char *comm,
                              const char *detail);
int unisu_store_pop_audit_user(struct unisu_audit_record __user *uarg);

int unisu_store_add_mount(const struct unisu_mount_entry_req *req);
int unisu_store_del_mount(const struct unisu_mount_entry_req *req);
void unisu_store_clear_mounts(void);
int unisu_store_get_mount_at(struct unisu_mount_entry_req *req);

void unisu_kpm_notify_eval(void);
int unisu_store_get_kpm_info(struct unisu_kpm_info_req *req);

void unisu_sepol_init(void);
void unisu_sepol_cleanup(void);
bool unisu_sepol_resolver_ready(void);
int unisu_sepol_resolve_live_secid(const char *ctx, u32 *out_secid);
int unisu_sepol_handle_ioctl(struct unisu_sepol_req *req, u32 granted_role,
			     u64 now_ns, u32 caller_pid, u32 caller_uid,
			     const char *caller_comm);

#endif /* UNISU_PUB_INTERNAL_H */

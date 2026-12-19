/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef OMNISU_INTERNAL_H
#define OMNISU_INTERNAL_H

#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/types.h>
#include "omnisu_core_logic.h"
#include "omnisu_hap_cms.h"

#define OMNISU_PROFILE_HASH_BITS 6
#define OMNISU_PROFILE_BUCKETS   (1U << OMNISU_PROFILE_HASH_BITS)

void omnisu_store_init(void);
void omnisu_store_cleanup(void);

u32 omnisu_store_get_manager_uid(void);
u32 omnisu_store_get_active_manager_uid(void);
int omnisu_store_set_manager(const struct omnisu_app_profile *prof);
int omnisu_store_verify_manager_cert(struct omnisu_cert_verify_req *req,
				    const u8 *payload, size_t payload_len,
				    u64 now_ns, u32 caller_pid, u32 caller_uid,
				    const char *caller_comm);

u32 omnisu_store_get_safe_mode(void);
void omnisu_store_set_safe_mode(u32 val);

int omnisu_store_upsert_profile(const struct omnisu_app_profile *prof);
int omnisu_store_delete_profile(u32 app_uid);
int omnisu_store_lookup_profile(u32 app_uid, struct omnisu_app_profile *out);
bool omnisu_store_is_uid_allowed_rcu(u32 app_uid);

int omnisu_store_set_hdc_mode(const struct omnisu_hdc_mode_req *req, u64 now_ns);
bool omnisu_store_try_consume_hdc(u64 now_ns);
void omnisu_store_fill_info(struct omnisu_info_resp *resp, u64 now_ns);

int omnisu_store_set_bin_path(const char *path);
void omnisu_store_get_bin_path(char *out, size_t cap);

void omnisu_store_record_audit(u64 now_ns, u32 pid, u32 caller_uid,
                              u32 target_uid, s32 err, const char *comm,
                              const char *detail);
int omnisu_store_pop_audit_user(struct omnisu_audit_record __user *uarg);

int omnisu_store_add_mount(const struct omnisu_mount_entry_req *req);
int omnisu_store_del_mount(const struct omnisu_mount_entry_req *req);
void omnisu_store_clear_mounts(void);
int omnisu_store_get_mount_at(struct omnisu_mount_entry_req *req);

void omnisu_kpm_notify_eval(void);
int omnisu_store_get_kpm_info(struct omnisu_kpm_info_req *req);

void omnisu_store_inc_ns_rejected(void);
int omnisu_store_handle_ns_policy(struct omnisu_ns_policy_req *req, u32 granted_role,
				  u64 now_ns, u32 caller_pid, u32 caller_uid,
				  const char *caller_comm);

void omnisu_sepol_init(void);
void omnisu_sepol_cleanup(void);
bool omnisu_sepol_resolver_ready(void);
int omnisu_sepol_resolve_live_secid(const char *ctx, u32 *out_secid);
int omnisu_sepol_handle_ioctl(struct omnisu_sepol_req *req, u32 granted_role,
			     u64 now_ns, u32 caller_pid, u32 caller_uid,
			     const char *caller_comm);

#endif /* OMNISU_INTERNAL_H */

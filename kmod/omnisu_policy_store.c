// SPDX-License-Identifier: GPL-2.0-only
/*
 * omnisu_policy_store.c - RCU + spinlock profile table, 4-mode HDC session
 * controller, anti-stuffing Manager .hap/CMS cert binding, and bounded audit
 * ring buffer for omnisu.ko.
 */
#include <linux/atomic.h>
#include <linux/hash.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/pid_namespace.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>

#include "omnisu_internal.h"

struct omnisu_profile_entry {
	struct hlist_node node;
	struct rcu_head rcu;
	struct omnisu_app_profile prof;
};

struct omnisu_mount_node {
	struct list_head list;
	struct rcu_head rcu;
	u32 mount_kind;
	u32 flags;
	char target_path[OMNISU_MAX_MOUNT_TARGET];
};

static struct hlist_head g_prof_buckets[OMNISU_PROFILE_BUCKETS];
static LIST_HEAD(g_mount_list);
static DEFINE_SPINLOCK(g_store_lock);
/* Lock order: g_audit_consumer_lock (mutex) -> g_store_lock (spinlock); never reversed */
static DEFINE_MUTEX(g_audit_consumer_lock);
static atomic_t g_prof_count = ATOMIC_INIT(0);
static atomic_t g_mount_count = ATOMIC_INIT(0);
static atomic_t g_manager_uid = ATOMIC_INIT(~0U);
static atomic_t g_active_manager_uid = ATOMIC_INIT(~0U);
static atomic_t g_manager_cert_pinned = ATOMIC_INIT(0);
static atomic_t g_manager_cert_verified = ATOMIC_INIT(0);
static u8 g_manager_cert_sha256[OMNISU_SHA256_BYTES];
static atomic_t g_safe_mode = ATOMIC_INIT(0);
static atomic64_t g_kpm_eval_events = ATOMIC64_INIT(0);
static atomic64_t g_ns_rejected_non_host = ATOMIC64_INIT(0);

static struct omnisu_hdc_state g_hdc_state;
static struct omnisu_audit_ring g_audit_ring;
static char g_bin_path[OMNISU_MAX_PATH_LEN] = OMNISU_DEFAULT_BIN_PATH;

static inline u32 prof_bucket_idx(u32 uid)
{
	return hash_32(uid, OMNISU_PROFILE_HASH_BITS);
}

void omnisu_store_init(void)
{
	u32 i;

	for (i = 0U; i < OMNISU_PROFILE_BUCKETS; i++)
		INIT_HLIST_HEAD(&g_prof_buckets[i]);
	INIT_LIST_HEAD(&g_mount_list);

	memset(&g_hdc_state, 0, sizeof(g_hdc_state));
	memset(&g_audit_ring, 0, sizeof(g_audit_ring));
	strscpy(g_bin_path, OMNISU_DEFAULT_BIN_PATH, sizeof(g_bin_path));
	atomic_set(&g_prof_count, 0);
	atomic_set(&g_mount_count, 0);
	atomic_set(&g_manager_uid, ~0U);
	atomic_set(&g_active_manager_uid, ~0U);
	atomic_set(&g_manager_cert_pinned, 0);
	atomic_set(&g_manager_cert_verified, 0);
	memzero_explicit(g_manager_cert_sha256, sizeof(g_manager_cert_sha256));
	atomic_set(&g_safe_mode, 0);
	atomic64_set(&g_kpm_eval_events, 0);
	atomic64_set(&g_ns_rejected_non_host, 0);
}

static void free_prof_rcu(struct rcu_head *head)
{
	struct omnisu_profile_entry *ent =
		container_of(head, struct omnisu_profile_entry, rcu);
	kfree(ent);
}

static void free_mount_rcu(struct rcu_head *head)
{
	struct omnisu_mount_node *mn =
		container_of(head, struct omnisu_mount_node, rcu);
	kfree(mn);
}

static void omnisu_store_reset_manager_locked(void)
{
	atomic_set(&g_manager_uid, (int)~0U);
	atomic_set(&g_active_manager_uid, (int)~0U);
	atomic_set(&g_manager_cert_pinned, 0);
	atomic_set(&g_manager_cert_verified, 0);
	memzero_explicit(g_manager_cert_sha256, sizeof(g_manager_cert_sha256));
}

static int omnisu_store_upsert_profile_locked(struct omnisu_profile_entry *fresh,
					     struct omnisu_profile_entry **out_old)
{
	struct omnisu_profile_entry *cur, *old = NULL;
	u32 bkt = prof_bucket_idx(fresh->prof.app_uid);

	hlist_for_each_entry(cur, &g_prof_buckets[bkt], node) {
		if (cur->prof.app_uid == fresh->prof.app_uid) {
			old = cur;
			break;
		}
	}
	if (old) {
		hlist_replace_rcu(&old->node, &fresh->node);
	} else {
		if ((u32)atomic_read(&g_prof_count) >= OMNISU_MAX_PROFILES)
			return -ENOSPC;
		hlist_add_head_rcu(&fresh->node, &g_prof_buckets[bkt]);
		atomic_inc(&g_prof_count);
	}
	*out_old = old;
	return 0;
}

void omnisu_store_cleanup(void)
{
	struct omnisu_mount_node *mpos, *mtmp;
	unsigned long flags;
	u32 i;

	spin_lock_irqsave(&g_store_lock, flags);
	for (i = 0U; i < OMNISU_PROFILE_BUCKETS; i++) {
		struct omnisu_profile_entry *pos;
		struct hlist_node *tmp;

		hlist_for_each_entry_safe(pos, tmp, &g_prof_buckets[i], node) {
			hlist_del_rcu(&pos->node);
			call_rcu(&pos->rcu, free_prof_rcu);
		}
	}
	list_for_each_entry_safe(mpos, mtmp, &g_mount_list, list) {
		list_del_rcu(&mpos->list);
		call_rcu(&mpos->rcu, free_mount_rcu);
	}
	atomic_set(&g_prof_count, 0);
	atomic_set(&g_mount_count, 0);
	omnisu_store_reset_manager_locked();
	memset(&g_audit_ring, 0, sizeof(g_audit_ring));
	spin_unlock_irqrestore(&g_store_lock, flags);

	rcu_barrier();
}

u32 omnisu_store_get_manager_uid(void)
{
	return (u32)atomic_read(&g_manager_uid);
}

u32 omnisu_store_get_active_manager_uid(void)
{
	/* Single wait-free atomic updated exclusively under g_store_lock (SMP/kprobe safe) */
	return (u32)atomic_read(&g_active_manager_uid);
}

int omnisu_store_set_manager(const struct omnisu_app_profile *prof)
{
	struct omnisu_profile_entry *fresh, *old = NULL;
	unsigned long flags;
	bool pin_cert;
	int rc = omnisu_validate_profile(prof);

	if (rc != 0)
		return rc;
	if (prof->app_uid == 0U || prof->app_uid == ~0U ||
	    prof->app_uid == OMNISU_SHELL_UID || prof->app_uid == OMNISU_NWEBSPAWN_UID)
		return -EINVAL;

	pin_cert = (prof->flags & OMNISU_PROF_FLAG_VERIFY_CERT_SHA256) != 0U;
	if (pin_cert && omnisu_hap_ct_is_zero(prof->cert_sha256, OMNISU_SHA256_BYTES))
		return -EINVAL;

	/* Preallocate before taking g_store_lock so profile + manager metadata commit atomically */
	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	if (!fresh)
		return -ENOMEM;
	fresh->prof = *prof;

	spin_lock_irqsave(&g_store_lock, flags);
	rc = omnisu_store_upsert_profile_locked(fresh, &old);
	if (rc != 0) {
		spin_unlock_irqrestore(&g_store_lock, flags);
		kfree(fresh);
		return rc;
	}
	if (pin_cert) {
		memcpy(g_manager_cert_sha256, prof->cert_sha256, OMNISU_SHA256_BYTES);
		atomic_set(&g_manager_cert_pinned, 1);
		atomic_set(&g_manager_cert_verified, 0);
		atomic_set(&g_manager_uid, (int)prof->app_uid);
		atomic_set(&g_active_manager_uid, (int)~0U);
	} else {
		memzero_explicit(g_manager_cert_sha256, sizeof(g_manager_cert_sha256));
		atomic_set(&g_manager_cert_pinned, 0);
		atomic_set(&g_manager_cert_verified, 1);
		atomic_set(&g_manager_uid, (int)prof->app_uid);
		atomic_set(&g_active_manager_uid, (int)prof->app_uid);
	}
	spin_unlock_irqrestore(&g_store_lock, flags);

	if (old)
		call_rcu(&old->rcu, free_prof_rcu);
	return 0;
}

static noinline int omnisu_kmod_verify_cms_only(const u8 *payload, size_t payload_len,
					       struct omnisu_cms_verify_result *res)
{
	return omnisu_cms_parse_signed_data(payload, payload_len, res);
}

static noinline int omnisu_kmod_verify_hap_container(const u8 *payload, size_t payload_len,
						    struct omnisu_cms_verify_result *res)
{
	return omnisu_hap_parse_and_verify(payload, payload_len, res);
}

int omnisu_store_verify_manager_cert(struct omnisu_cert_verify_req *req,
				    const u8 *payload, size_t payload_len,
				    u64 now_ns, u32 caller_pid, u32 caller_uid,
				    const char *caller_comm)
{
	struct omnisu_cms_verify_result *res;
	unsigned long flags;
	u8 expected[OMNISU_SHA256_BYTES];
	bool has_expected = false;
	bool bind_mgr;
	int rc;

	if (!req || !payload || payload_len == 0U || payload_len > OMNISU_MAX_CMS_VERIFY_BYTES)
		return -EINVAL;

	req->verify_errno = -EBADMSG;
	req->cert_count = 0U;
	req->signer_count = 0U;
	req->hap_version = 0U;
	memset(req->extracted_sha256, 0, sizeof(req->extracted_sha256));

	res = kzalloc(sizeof(*res), GFP_KERNEL);
	if (!res) {
		req->verify_errno = -ENOMEM;
		return -ENOMEM;
	}

	if ((req->flags & OMNISU_CERT_VERIFY_FLAG_INPUT_IS_HAP) != 0U)
		rc = omnisu_kmod_verify_hap_container(payload, payload_len, res);
	else
		rc = omnisu_kmod_verify_cms_only(payload, payload_len, res);

	bind_mgr = (req->flags & OMNISU_CERT_VERIFY_FLAG_BIND_MANAGER) != 0U;
	if (rc == 0 && (!res->sig_verified || !res->chain_verified ||
			(res->econtent_present && !res->econtent_digest_ok) ||
			(((req->flags & OMNISU_CERT_VERIFY_FLAG_INPUT_IS_HAP) != 0U) &&
			 !res->merkle_verified)))
		rc = -EBADMSG;
	if (rc != 0) {
		if (bind_mgr) {
			spin_lock_irqsave(&g_store_lock, flags);
			if ((u32)atomic_read(&g_manager_uid) == req->target_uid) {
				atomic_set(&g_manager_cert_verified, 0);
				if (atomic_read(&g_manager_cert_pinned) != 0)
					atomic_set(&g_active_manager_uid, (int)~0U);
			}
			spin_unlock_irqrestore(&g_store_lock, flags);
		}
		req->verify_errno = rc;
		omnisu_store_record_audit(now_ns, caller_pid, caller_uid,
					 req->target_uid, rc, caller_comm,
					 "mgr-cert-parse-deny");
		kfree(res);
		return 0;
	}

	req->cert_count = res->cert_count;
	req->signer_count = res->signer_count;
	req->hap_version = res->hap_version;
	memcpy(req->extracted_sha256, res->leaf_cert_sha256, OMNISU_SHA256_BYTES);

	if (!omnisu_hap_ct_is_zero(req->expected_sha256, OMNISU_SHA256_BYTES)) {
		memcpy(expected, req->expected_sha256, OMNISU_SHA256_BYTES);
		has_expected = true;
	}

	if (bind_mgr) {
		const char *audit_tag = "mgr-cert-ok";
		int v_err = 0;

		/* Atomic TOCTOU-free pin check and active-manager promotion under g_store_lock */
		spin_lock_irqsave(&g_store_lock, flags);
		if ((u32)atomic_read(&g_manager_uid) == ~0U ||
		    req->target_uid != (u32)atomic_read(&g_manager_uid)) {
			v_err = -EPERM;
			audit_tag = "mgr-cert-uid-deny";
		} else {
			bool pinned = (atomic_read(&g_manager_cert_pinned) != 0);

			if (pinned) {
				if (has_expected &&
				    !omnisu_hap_ct_memeq(expected, g_manager_cert_sha256,
							OMNISU_SHA256_BYTES)) {
					atomic_set(&g_manager_cert_verified, 0);
					atomic_set(&g_active_manager_uid, (int)~0U);
					v_err = -EACCES;
					audit_tag = "mgr-cert-pin-mismatch";
				} else if (!omnisu_hap_ct_memeq(res->leaf_cert_sha256,
							       g_manager_cert_sha256,
							       OMNISU_SHA256_BYTES)) {
					atomic_set(&g_manager_cert_verified, 0);
					atomic_set(&g_active_manager_uid, (int)~0U);
					v_err = -EACCES;
					audit_tag = "mgr-cert-hash-deny";
				} else {
					atomic_set(&g_manager_cert_verified, 1);
					atomic_set(&g_active_manager_uid, (int)req->target_uid);
				}
			} else if (!has_expected) {
				atomic_set(&g_manager_cert_verified, 0);
				atomic_set(&g_active_manager_uid, (int)~0U);
				v_err = -EINVAL;
				audit_tag = "mgr-cert-no-pin";
			} else if (!omnisu_hap_ct_memeq(res->leaf_cert_sha256, expected,
						       OMNISU_SHA256_BYTES)) {
				atomic_set(&g_manager_cert_verified, 0);
				atomic_set(&g_active_manager_uid, (int)~0U);
				v_err = -EACCES;
				audit_tag = "mgr-cert-hash-deny";
			} else {
				/* Upgrade unpinned manager into cert-pinned verified state */
				memcpy(g_manager_cert_sha256, expected, OMNISU_SHA256_BYTES);
				atomic_set(&g_manager_cert_pinned, 1);
				atomic_set(&g_manager_cert_verified, 1);
				atomic_set(&g_active_manager_uid, (int)req->target_uid);
			}
		}
		spin_unlock_irqrestore(&g_store_lock, flags);

		req->verify_errno = v_err;
		omnisu_store_record_audit(now_ns, caller_pid, caller_uid,
					 req->target_uid, v_err, caller_comm, audit_tag);
		kfree(res);
		return 0;
	}

	if (has_expected && !omnisu_hap_ct_memeq(res->leaf_cert_sha256, expected, OMNISU_SHA256_BYTES)) {
		req->verify_errno = -EACCES;
		omnisu_store_record_audit(now_ns, caller_pid, caller_uid,
					 req->target_uid, -EACCES, caller_comm,
					 "cert-hash-mismatch");
		kfree(res);
		return 0;
	}

	req->verify_errno = 0;
	omnisu_store_record_audit(now_ns, caller_pid, caller_uid,
				 req->target_uid, 0, caller_comm, "cert-verify-ok");
	kfree(res);
	return 0;
}

u32 omnisu_store_get_safe_mode(void)
{
	return (u32)atomic_read(&g_safe_mode);
}

void omnisu_store_set_safe_mode(u32 val)
{
	atomic_set(&g_safe_mode, val ? 1 : 0);
}

int omnisu_store_upsert_profile(const struct omnisu_app_profile *prof)
{
	struct omnisu_profile_entry *fresh, *old = NULL;
	unsigned long flags;
	int rc;

	rc = omnisu_validate_profile(prof);
	if (rc != 0)
		return rc;

	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	if (!fresh)
		return -ENOMEM;
	fresh->prof = *prof;

	spin_lock_irqsave(&g_store_lock, flags);
	/* Keep active manager profile table entry consistent with manager cert-pin metadata */
	if ((u32)atomic_read(&g_manager_uid) == prof->app_uid) {
		bool pinned = (atomic_read(&g_manager_cert_pinned) != 0);
		bool req_pin = (prof->flags & OMNISU_PROF_FLAG_VERIFY_CERT_SHA256) != 0U;

		if (pinned != req_pin ||
		    (pinned && !omnisu_hap_ct_memeq(prof->cert_sha256, g_manager_cert_sha256,
						   OMNISU_SHA256_BYTES))) {
			spin_unlock_irqrestore(&g_store_lock, flags);
			kfree(fresh);
			return -EPERM;
		}
	}
	rc = omnisu_store_upsert_profile_locked(fresh, &old);
	spin_unlock_irqrestore(&g_store_lock, flags);

	if (rc != 0) {
		kfree(fresh);
		return rc;
	}
	if (old)
		call_rcu(&old->rcu, free_prof_rcu);
	return 0;
}

int omnisu_store_delete_profile(u32 app_uid)
{
	struct omnisu_profile_entry *cur, *victim = NULL;
	unsigned long flags;
	u32 bkt = prof_bucket_idx(app_uid);

	spin_lock_irqsave(&g_store_lock, flags);
	hlist_for_each_entry(cur, &g_prof_buckets[bkt], node) {
		if (cur->prof.app_uid == app_uid) {
			victim = cur;
			hlist_del_rcu(&victim->node);
			atomic_dec(&g_prof_count);
			break;
		}
	}
	if (victim && (u32)atomic_read(&g_manager_uid) == app_uid)
		omnisu_store_reset_manager_locked();
	spin_unlock_irqrestore(&g_store_lock, flags);

	if (!victim)
		return -ENOENT;
	call_rcu(&victim->rcu, free_prof_rcu);
	return 0;
}

int omnisu_store_lookup_profile(u32 app_uid, struct omnisu_app_profile *out)
{
	struct omnisu_profile_entry *cur;
	u32 bkt = prof_bucket_idx(app_uid);
	int rc = -ENOENT;

	rcu_read_lock();
	hlist_for_each_entry_rcu(cur, &g_prof_buckets[bkt], node) {
		if (cur->prof.app_uid == app_uid) {
			if (out)
				*out = cur->prof;
			rc = 0;
			break;
		}
	}
	rcu_read_unlock();
	return rc;
}

bool omnisu_store_is_uid_allowed_rcu(u32 app_uid)
{
	struct omnisu_profile_entry *cur;
	u32 bkt = prof_bucket_idx(app_uid);
	bool ok = false;

	rcu_read_lock();
	hlist_for_each_entry_rcu(cur, &g_prof_buckets[bkt], node) {
		if (cur->prof.app_uid == app_uid &&
		    (cur->prof.flags & OMNISU_PROF_FLAG_ALLOW_SU) != 0U) {
			ok = true;
			break;
		}
	}
	rcu_read_unlock();
	return ok;
}

int omnisu_store_set_hdc_mode(const struct omnisu_hdc_mode_req *req, u64 now_ns)
{
	unsigned long flags;
	int rc;

	spin_lock_irqsave(&g_store_lock, flags);
	rc = omnisu_hdc_apply_req_locked(&g_hdc_state, req, now_ns);
	spin_unlock_irqrestore(&g_store_lock, flags);
	return rc;
}

bool omnisu_store_try_consume_hdc(u64 now_ns)
{
	unsigned long flags;
	bool ok;

	spin_lock_irqsave(&g_store_lock, flags);
	ok = omnisu_hdc_try_consume_locked(&g_hdc_state, now_ns);
	spin_unlock_irqrestore(&g_store_lock, flags);
	return ok;
}

void omnisu_store_fill_info(struct omnisu_info_resp *resp, u64 now_ns)
{
	unsigned long flags;

	memset(resp, 0, sizeof(*resp));
	resp->abi_version = OMNISU_ABI_VERSION;
	resp->kmod_flags = OMNISU_KMOD_CAP_POLICY_RCU | OMNISU_KMOD_CAP_HDC_4MODE |
			   OMNISU_KMOD_CAP_LSM_AUDIT | OMNISU_KMOD_CAP_MOUNT_LIST |
			   OMNISU_KMOD_CAP_OMNIKPM | OMNISU_KMOD_CAP_PRCTL_ANON_FD |
			   OMNISU_KMOD_CAP_HAP_CMS_VERIFY | OMNISU_KMOD_CAP_SEPOLICY_BRIDGE |
			   OMNISU_KMOD_CAP_HAP_CRYPTO_VERIFY | OMNISU_KMOD_CAP_NS_ISOLATION;
	spin_lock_irqsave(&g_store_lock, flags);
	resp->active_profile_count = (u32)atomic_read(&g_prof_count);
	resp->manager_uid = (u32)atomic_read(&g_manager_uid);
	resp->safe_mode_active = (u32)atomic_read(&g_safe_mode);
	(void)omnisu_hdc_query_locked(&g_hdc_state, now_ns,
				     &resp->hdc_mode,
				     &resp->hdc_remaining_sessions,
				     &resp->hdc_remaining_ms);
	resp->audit_entry_count = g_audit_ring.count;
	strscpy(resp->su_bin_path, g_bin_path, sizeof(resp->su_bin_path));
	spin_unlock_irqrestore(&g_store_lock, flags);
}

int omnisu_store_set_bin_path(const char *path)
{
	unsigned long flags;
	int rc = omnisu_validate_bin_path(path, OMNISU_MAX_PATH_LEN);

	if (rc != 0)
		return rc;
	spin_lock_irqsave(&g_store_lock, flags);
	strscpy(g_bin_path, path, sizeof(g_bin_path));
	spin_unlock_irqrestore(&g_store_lock, flags);
	return 0;
}

void omnisu_store_get_bin_path(char *out, size_t cap)
{
	unsigned long flags;

	spin_lock_irqsave(&g_store_lock, flags);
	strscpy(out, g_bin_path, cap);
	spin_unlock_irqrestore(&g_store_lock, flags);
}

void omnisu_store_record_audit(u64 now_ns, u32 pid, u32 caller_uid,
			      u32 target_uid, s32 err, const char *comm,
			      const char *detail)
{
	struct omnisu_audit_record rec;
	unsigned long flags;

	memset(&rec, 0, sizeof(rec));
	rec.boottime_ns = now_ns;
	rec.caller_pid = pid;
	rec.caller_uid = caller_uid;
	rec.target_uid = target_uid;
	rec.result_errno = err;
	if (comm)
		strscpy(rec.comm, comm, sizeof(rec.comm));
	if (detail)
		strscpy(rec.detail, detail, sizeof(rec.detail));

	spin_lock_irqsave(&g_store_lock, flags);
	omnisu_audit_push_locked(&g_audit_ring, &rec);
	spin_unlock_irqrestore(&g_store_lock, flags);
}

int omnisu_store_pop_audit_user(struct omnisu_audit_record __user *uarg)
{
	struct omnisu_audit_record rec;
	unsigned long flags;
	u64 seq = 0ULL;
	int rc;

	if (!uarg)
		return -EFAULT;

	/* Serialize consumers across peek -> copy_to_user (outside spinlock) -> commit */
	if (mutex_lock_interruptible(&g_audit_consumer_lock) != 0)
		return -ERESTARTSYS;

	spin_lock_irqsave(&g_store_lock, flags);
	rc = omnisu_audit_peek_locked(&g_audit_ring, &rec, &seq);
	spin_unlock_irqrestore(&g_store_lock, flags);
	if (rc != 0) {
		mutex_unlock(&g_audit_consumer_lock);
		return rc;
	}

	if (copy_to_user(uarg, &rec, sizeof(rec)) != 0UL) {
		mutex_unlock(&g_audit_consumer_lock);
		return -EFAULT;
	}

	/* Commit dequeue only after user copy succeeded; -ESTALE means wraparound already evicted it */
	spin_lock_irqsave(&g_store_lock, flags);
	(void)omnisu_audit_commit_pop_locked(&g_audit_ring, seq);
	spin_unlock_irqrestore(&g_store_lock, flags);

	mutex_unlock(&g_audit_consumer_lock);
	return 0;
}

int omnisu_store_add_mount(const struct omnisu_mount_entry_req *req)
{
	struct omnisu_mount_node *fresh, *cur;
	unsigned long flags;
	int rc;

	if (!req)
		return -EINVAL;
	rc = omnisu_validate_mount_target(req->target_path, sizeof(req->target_path),
					 req->mount_kind);
	if (rc != 0)
		return rc;

	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	if (!fresh)
		return -ENOMEM;
	fresh->mount_kind = req->mount_kind;
	fresh->flags = req->flags;
	strscpy(fresh->target_path, req->target_path, sizeof(fresh->target_path));

	spin_lock_irqsave(&g_store_lock, flags);
	list_for_each_entry(cur, &g_mount_list, list) {
		if (strcmp(cur->target_path, fresh->target_path) == 0) {
			WRITE_ONCE(cur->mount_kind, fresh->mount_kind);
			WRITE_ONCE(cur->flags, fresh->flags);
			spin_unlock_irqrestore(&g_store_lock, flags);
			kfree(fresh);
			return 0;
		}
	}
	if ((u32)atomic_read(&g_mount_count) >= OMNISU_MAX_MOUNT_ENTRIES) {
		spin_unlock_irqrestore(&g_store_lock, flags);
		kfree(fresh);
		return -ENOSPC;
	}
	list_add_tail_rcu(&fresh->list, &g_mount_list);
	atomic_inc(&g_mount_count);
	spin_unlock_irqrestore(&g_store_lock, flags);
	return 0;
}

int omnisu_store_del_mount(const struct omnisu_mount_entry_req *req)
{
	struct omnisu_mount_node *cur, *victim = NULL;
	unsigned long flags;

	if (!req)
		return -EINVAL;
	if (!omnisu_str_is_terminated(req->target_path, sizeof(req->target_path)) ||
	    req->target_path[0] != '/' || strstr(req->target_path, "..") != NULL)
		return -EINVAL;

	spin_lock_irqsave(&g_store_lock, flags);
	list_for_each_entry(cur, &g_mount_list, list) {
		if (strcmp(cur->target_path, req->target_path) == 0) {
			victim = cur;
			list_del_rcu(&victim->list);
			atomic_dec(&g_mount_count);
			break;
		}
	}
	spin_unlock_irqrestore(&g_store_lock, flags);

	if (!victim)
		return -ENOENT;
	call_rcu(&victim->rcu, free_mount_rcu);
	return 0;
}

void omnisu_store_clear_mounts(void)
{
	struct omnisu_mount_node *pos, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&g_store_lock, flags);
	list_for_each_entry_safe(pos, tmp, &g_mount_list, list) {
		list_del_rcu(&pos->list);
		call_rcu(&pos->rcu, free_mount_rcu);
	}
	atomic_set(&g_mount_count, 0);
	spin_unlock_irqrestore(&g_store_lock, flags);
}

int omnisu_store_get_mount_at(struct omnisu_mount_entry_req *req)
{
	struct omnisu_mount_node *cur;
	u32 want_idx;
	u32 idx = 0U;
	int rc = -ENOENT;

	if (!req)
		return -EINVAL;
	want_idx = req->index;
	memset(req, 0, sizeof(*req));
	req->index = want_idx;
	req->total_count = (u32)atomic_read(&g_mount_count);
	if (want_idx >= req->total_count)
		return (req->total_count == 0U && want_idx == 0U) ? 0 : -ENOENT;

	rcu_read_lock();
	list_for_each_entry_rcu(cur, &g_mount_list, list) {
		if (idx == want_idx) {
			req->mount_kind = READ_ONCE(cur->mount_kind);
			req->flags = READ_ONCE(cur->flags);
			strscpy(req->target_path, cur->target_path,
				sizeof(req->target_path));
			rc = 0;
			break;
		}
		idx++;
	}
	rcu_read_unlock();
	return rc;
}

void omnisu_kpm_notify_eval(void)
{
	atomic64_inc(&g_kpm_eval_events);
}

int omnisu_store_get_kpm_info(struct omnisu_kpm_info_req *req)
{
	u32 slot;

	if (!req)
		return -EINVAL;
	slot = req->index;
	memset(req, 0, sizeof(*req));
	req->index = slot;
	req->active_count = 1U;
	if (slot != 0U)
		return -ENOENT;

	req->abi_version = OMNISU_ABI_VERSION;
	req->flags = OMNISU_KMOD_CAP_LSM_AUDIT | OMNISU_KMOD_CAP_OMNIKPM;
	req->invoke_count = (u64)atomic64_read(&g_kpm_eval_events);
	strscpy(req->name, "core_lsm_observer", sizeof(req->name));
	strscpy(req->version, "2.0.0", sizeof(req->version));
	return 0;
}

void omnisu_store_inc_ns_rejected(void)
{
	atomic64_inc(&g_ns_rejected_non_host);
}

int omnisu_store_handle_ns_policy(struct omnisu_ns_policy_req *req, u32 granted_role,
				  u64 now_ns, u32 caller_pid, u32 caller_uid,
				  const char *caller_comm)
{
	struct pid_namespace *host_pns;
	int rc;

	if (!req)
		return -EINVAL;

	rc = omnisu_validate_ns_policy_req(req, granted_role);
	req->feature_enabled = OMNISU_NS_FEATURE_DISABLED;
	req->active_rule_count = 0U;
	req->host_user_ns_inum = init_user_ns.ns.inum;
	host_pns = task_active_pid_ns(&init_task);
	req->host_pid_ns_inum = host_pns ? host_pns->ns.inum : 0U;
	req->rejected_non_host_count = (u64)atomic64_read(&g_ns_rejected_non_host);

	if (rc != 0) {
		omnisu_store_record_audit(now_ns, caller_pid, caller_uid, 0U, rc,
					  caller_comm,
					  rc == -EOPNOTSUPP ? "ns-policy-disabled" : "ns-policy-deny");
		return rc;
	}
	if (req->cmd == OMNISU_NS_CMD_GET_STATUS)
		memset(&req->entry, 0, sizeof(req->entry));
	return 0;
}

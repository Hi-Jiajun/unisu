// SPDX-License-Identifier: GPL-2.0
/*
 * unisu_policy_store.c - RCU + spinlock profile table, 4-mode HDC session
 * controller, and bounded audit ring buffer for unisu_kmod.ko.
 */
#include <linux/atomic.h>
#include <linux/hash.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>

#include "unisu_internal.h"

struct unisu_profile_entry {
	struct hlist_node node;
	struct rcu_head rcu;
	struct unisu_app_profile prof;
};

struct unisu_mount_node {
	struct list_head list;
	struct rcu_head rcu;
	u32 mount_kind;
	u32 flags;
	char target_path[UNISU_MAX_MOUNT_TARGET];
};

static struct hlist_head g_prof_buckets[UNISU_PROFILE_BUCKETS];
static LIST_HEAD(g_mount_list);
static DEFINE_SPINLOCK(g_store_lock);
static atomic_t g_prof_count = ATOMIC_INIT(0);
static atomic_t g_mount_count = ATOMIC_INIT(0);
static atomic_t g_manager_uid = ATOMIC_INIT(~0U);
static atomic_t g_safe_mode = ATOMIC_INIT(0);
static atomic64_t g_kpm_eval_events = ATOMIC64_INIT(0);

static struct unisu_hdc_state g_hdc_state;
static struct unisu_audit_ring g_audit_ring;
static char g_bin_path[UNISU_MAX_PATH_LEN] = UNISU_DEFAULT_BIN_PATH;

static inline u32 prof_bucket_idx(u32 uid)
{
	return hash_32(uid, UNISU_PROFILE_HASH_BITS);
}

void unisu_store_init(void)
{
	u32 i;

	for (i = 0U; i < UNISU_PROFILE_BUCKETS; i++)
		INIT_HLIST_HEAD(&g_prof_buckets[i]);
	INIT_LIST_HEAD(&g_mount_list);

	memset(&g_hdc_state, 0, sizeof(g_hdc_state));
	memset(&g_audit_ring, 0, sizeof(g_audit_ring));
	strscpy(g_bin_path, UNISU_DEFAULT_BIN_PATH, sizeof(g_bin_path));
	atomic_set(&g_prof_count, 0);
	atomic_set(&g_mount_count, 0);
	atomic_set(&g_manager_uid, ~0U);
	atomic_set(&g_safe_mode, 0);
	atomic64_set(&g_kpm_eval_events, 0);
}

static void free_prof_rcu(struct rcu_head *head)
{
	struct unisu_profile_entry *ent =
		container_of(head, struct unisu_profile_entry, rcu);
	kfree(ent);
}

static void free_mount_rcu(struct rcu_head *head)
{
	struct unisu_mount_node *mn =
		container_of(head, struct unisu_mount_node, rcu);
	kfree(mn);
}

void unisu_store_cleanup(void)
{
	struct unisu_mount_node *mpos, *mtmp;
	unsigned long flags;
	u32 i;

	spin_lock_irqsave(&g_store_lock, flags);
	for (i = 0U; i < UNISU_PROFILE_BUCKETS; i++) {
		struct unisu_profile_entry *pos;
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
	spin_unlock_irqrestore(&g_store_lock, flags);

	rcu_barrier();
}

u32 unisu_store_get_manager_uid(void)
{
	return (u32)atomic_read(&g_manager_uid);
}

int unisu_store_set_manager(const struct unisu_app_profile *prof)
{
	int rc = unisu_validate_profile(prof);

	if (rc != 0)
		return rc;
	atomic_set(&g_manager_uid, (int)prof->app_uid);
	return unisu_store_upsert_profile(prof);
}

u32 unisu_store_get_safe_mode(void)
{
	return (u32)atomic_read(&g_safe_mode);
}

void unisu_store_set_safe_mode(u32 val)
{
	atomic_set(&g_safe_mode, val ? 1 : 0);
}

int unisu_store_upsert_profile(const struct unisu_app_profile *prof)
{
	struct unisu_profile_entry *fresh, *cur, *old = NULL;
	unsigned long flags;
	u32 bkt;
	int rc;

	rc = unisu_validate_profile(prof);
	if (rc != 0)
		return rc;

	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	if (!fresh)
		return -ENOMEM;
	fresh->prof = *prof;

	bkt = prof_bucket_idx(prof->app_uid);
	spin_lock_irqsave(&g_store_lock, flags);
	hlist_for_each_entry(cur, &g_prof_buckets[bkt], node) {
		if (cur->prof.app_uid == prof->app_uid) {
			old = cur;
			break;
		}
	}
	if (old) {
		hlist_replace_rcu(&old->node, &fresh->node);
	} else {
		if (atomic_read(&g_prof_count) >= 1024) {
			spin_unlock_irqrestore(&g_store_lock, flags);
			kfree(fresh);
			return -ENOSPC;
		}
		hlist_add_head_rcu(&fresh->node, &g_prof_buckets[bkt]);
		atomic_inc(&g_prof_count);
	}
	spin_unlock_irqrestore(&g_store_lock, flags);

	if (old)
		call_rcu(&old->rcu, free_prof_rcu);
	return 0;
}

int unisu_store_delete_profile(u32 app_uid)
{
	struct unisu_profile_entry *cur, *victim = NULL;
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
	spin_unlock_irqrestore(&g_store_lock, flags);

	if (!victim)
		return -ENOENT;
	call_rcu(&victim->rcu, free_prof_rcu);
	return 0;
}

int unisu_store_lookup_profile(u32 app_uid, struct unisu_app_profile *out)
{
	struct unisu_profile_entry *cur;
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

bool unisu_store_is_uid_allowed_rcu(u32 app_uid)
{
	struct unisu_profile_entry *cur;
	u32 bkt = prof_bucket_idx(app_uid);
	bool ok = false;

	rcu_read_lock();
	hlist_for_each_entry_rcu(cur, &g_prof_buckets[bkt], node) {
		if (cur->prof.app_uid == app_uid &&
		    (cur->prof.flags & UNISU_PROF_FLAG_ALLOW_SU) != 0U) {
			ok = true;
			break;
		}
	}
	rcu_read_unlock();
	return ok;
}

int unisu_store_set_hdc_mode(const struct unisu_hdc_mode_req *req, u64 now_ns)
{
	unsigned long flags;
	int rc;

	spin_lock_irqsave(&g_store_lock, flags);
	rc = unisu_hdc_apply_req_locked(&g_hdc_state, req, now_ns);
	spin_unlock_irqrestore(&g_store_lock, flags);
	return rc;
}

bool unisu_store_try_consume_hdc(u64 now_ns)
{
	unsigned long flags;
	bool ok;

	spin_lock_irqsave(&g_store_lock, flags);
	ok = unisu_hdc_try_consume_locked(&g_hdc_state, now_ns);
	spin_unlock_irqrestore(&g_store_lock, flags);
	return ok;
}

void unisu_store_fill_info(struct unisu_info_resp *resp, u64 now_ns)
{
	unsigned long flags;

	memset(resp, 0, sizeof(*resp));
	resp->abi_version = UNISU_ABI_VERSION;
	resp->kmod_flags = UNISU_KMOD_CAP_POLICY_RCU | UNISU_KMOD_CAP_HDC_4MODE |
			   UNISU_KMOD_CAP_LSM_AUDIT | UNISU_KMOD_CAP_MOUNT_LIST |
			   UNISU_KMOD_CAP_UNIKPM;
	resp->active_profile_count = (u32)atomic_read(&g_prof_count);
	resp->manager_uid = (u32)atomic_read(&g_manager_uid);
	resp->safe_mode_active = (u32)atomic_read(&g_safe_mode);

	spin_lock_irqsave(&g_store_lock, flags);
	(void)unisu_hdc_query_locked(&g_hdc_state, now_ns,
				     &resp->hdc_mode,
				     &resp->hdc_remaining_sessions,
				     &resp->hdc_remaining_ms);
	resp->audit_entry_count = g_audit_ring.count;
	strscpy(resp->su_bin_path, g_bin_path, sizeof(resp->su_bin_path));
	spin_unlock_irqrestore(&g_store_lock, flags);
}

int unisu_store_set_bin_path(const char *path)
{
	unsigned long flags;
	int rc = unisu_validate_bin_path(path, UNISU_MAX_PATH_LEN);

	if (rc != 0)
		return rc;
	spin_lock_irqsave(&g_store_lock, flags);
	strscpy(g_bin_path, path, sizeof(g_bin_path));
	spin_unlock_irqrestore(&g_store_lock, flags);
	return 0;
}

void unisu_store_get_bin_path(char *out, size_t cap)
{
	unsigned long flags;

	spin_lock_irqsave(&g_store_lock, flags);
	strscpy(out, g_bin_path, cap);
	spin_unlock_irqrestore(&g_store_lock, flags);
}

void unisu_store_record_audit(u64 now_ns, u32 pid, u32 caller_uid,
			      u32 target_uid, s32 err, const char *comm,
			      const char *detail)
{
	struct unisu_audit_record rec;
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
	unisu_audit_push_locked(&g_audit_ring, &rec);
	spin_unlock_irqrestore(&g_store_lock, flags);
}

int unisu_store_pop_audit(struct unisu_audit_record *out)
{
	unsigned long flags;
	int rc;

	spin_lock_irqsave(&g_store_lock, flags);
	rc = unisu_audit_pop_locked(&g_audit_ring, out);
	spin_unlock_irqrestore(&g_store_lock, flags);
	return rc;
}

int unisu_store_add_mount(const struct unisu_mount_entry_req *req)
{
	struct unisu_mount_node *fresh, *cur;
	unsigned long flags;
	int rc;

	if (!req)
		return -EINVAL;
	rc = unisu_validate_mount_target(req->target_path, sizeof(req->target_path),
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
			cur->mount_kind = fresh->mount_kind;
			cur->flags = fresh->flags;
			spin_unlock_irqrestore(&g_store_lock, flags);
			kfree(fresh);
			return 0;
		}
	}
	if ((u32)atomic_read(&g_mount_count) >= UNISU_MAX_MOUNT_ENTRIES) {
		spin_unlock_irqrestore(&g_store_lock, flags);
		kfree(fresh);
		return -ENOSPC;
	}
	list_add_tail_rcu(&fresh->list, &g_mount_list);
	atomic_inc(&g_mount_count);
	spin_unlock_irqrestore(&g_store_lock, flags);
	return 0;
}

void unisu_store_clear_mounts(void)
{
	struct unisu_mount_node *pos, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&g_store_lock, flags);
	list_for_each_entry_safe(pos, tmp, &g_mount_list, list) {
		list_del_rcu(&pos->list);
		call_rcu(&pos->rcu, free_mount_rcu);
	}
	atomic_set(&g_mount_count, 0);
	spin_unlock_irqrestore(&g_store_lock, flags);
}

int unisu_store_get_mount_at(struct unisu_mount_entry_req *req)
{
	struct unisu_mount_node *cur;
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
			req->mount_kind = cur->mount_kind;
			req->flags = cur->flags;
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

void unisu_kpm_notify_eval(void)
{
	atomic64_inc(&g_kpm_eval_events);
}

int unisu_store_get_kpm_info(struct unisu_kpm_info_req *req)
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

	req->abi_version = UNISU_ABI_VERSION;
	req->flags = UNISU_KMOD_CAP_LSM_AUDIT | UNISU_KMOD_CAP_UNIKPM;
	req->invoke_count = (u64)atomic64_read(&g_kpm_eval_events);
	strscpy(req->name, "core_lsm_observer", sizeof(req->name));
	strscpy(req->version, "2.0.0", sizeof(req->version));
	return 0;
}

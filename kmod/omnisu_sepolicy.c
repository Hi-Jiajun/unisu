// SPDX-License-Identifier: GPL-2.0-only
/*
 * omnisu_sepolicy.c - KMI-Safe SELinux Domain Resolver (security_secctx_to_secid
 * via one-shot kprobe + __nocfi wrapper) and Fail-Closed RCU Policy Rule Bridge
 * for u:r:omnisu_root:s0 on Linux 6.18 (0-GOT, KCFI & BTI compliant).
 *
 * Strictly zero hardcoded kernel structure offsets: never mutates opaque
 * selinux_state internals directly; validates live domains round-trip through
 * security_secctx_to_secid + exported security_secid_to_secctx.
 */
#include <linux/atomic.h>
#include <linux/compiler_types.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>

#include "omnisu_internal.h"

typedef unsigned long (*omnisu_kallsyms_lookup_fn)(const char *name);
typedef int (*omnisu_secctx_to_secid_fn)(const char *secdata, u32 seclen, u32 *secid);

struct omnisu_sepol_rule_node {
	struct list_head list;
	struct rcu_head rcu;
	u32 rule_op;
	char src_domain[OMNISU_MAX_SELINUX_CTX];
	char tgt_type[OMNISU_MAX_SELINUX_CTX];
	char tclass[OMNISU_SEPOL_MAX_NAME];
	char perm[OMNISU_SEPOL_MAX_NAME];
};

static LIST_HEAD(g_sepol_rules);
static DEFINE_SPINLOCK(g_sepol_lock);
static atomic_t g_sepol_rule_count = ATOMIC_INIT(0);
static unsigned long g_secctx_to_secid_addr;

static __nocfi unsigned long omnisu_call_kallsyms_lookup(unsigned long fn_addr,
							const char *name)
{
	omnisu_kallsyms_lookup_fn fn = (omnisu_kallsyms_lookup_fn)fn_addr;

	return fn(name);
}

static __nocfi int omnisu_call_secctx_to_secid(unsigned long fn_addr,
					      const char *secdata,
					      u32 seclen, u32 *secid)
{
	omnisu_secctx_to_secid_fn fn = (omnisu_secctx_to_secid_fn)fn_addr;

	return fn(secdata, seclen, secid);
}

static unsigned long omnisu_probe_kallsyms_addr(void)
{
	struct kprobe kp;
	unsigned long addr = 0UL;

	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = "kallsyms_lookup_name";
	if (register_kprobe(&kp) == 0) {
		addr = (unsigned long)kp.addr;
		unregister_kprobe(&kp);
	}
	return addr;
}

static void free_sepol_rule_rcu(struct rcu_head *head)
{
	struct omnisu_sepol_rule_node *node =
		container_of(head, struct omnisu_sepol_rule_node, rcu);

	memzero_explicit(node, sizeof(*node));
	kfree(node);
}

void omnisu_sepol_init(void)
{
	unsigned long ks_addr;

	INIT_LIST_HEAD(&g_sepol_rules);
	atomic_set(&g_sepol_rule_count, 0);
	g_secctx_to_secid_addr = 0UL;

	ks_addr = omnisu_probe_kallsyms_addr();
	if (ks_addr != 0UL) {
		g_secctx_to_secid_addr =
			omnisu_call_kallsyms_lookup(ks_addr, "security_secctx_to_secid");
	}
	pr_info("omnisu: sepolicy bridge init (secctx_resolver=%d)\n",
		g_secctx_to_secid_addr != 0UL ? 1 : 0);
}

void omnisu_sepol_cleanup(void)
{
	struct omnisu_sepol_rule_node *pos, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&g_sepol_lock, flags);
	list_for_each_entry_safe(pos, tmp, &g_sepol_rules, list) {
		list_del_rcu(&pos->list);
		call_rcu(&pos->rcu, free_sepol_rule_rcu);
	}
	atomic_set(&g_sepol_rule_count, 0);
	spin_unlock_irqrestore(&g_sepol_lock, flags);

	rcu_barrier();
	g_secctx_to_secid_addr = 0UL;
}

bool omnisu_sepol_resolver_ready(void)
{
	return g_secctx_to_secid_addr != 0UL;
}

static int sepol_resolve_live_secid_internal(const char *ctx, bool allow_object_r, u32 *out_secid)
{
	struct lsm_context lctx = { };
	size_t ctx_len;
	u32 sid = 0U;
	int rc;

	if (out_secid)
		*out_secid = 0U;
	if (!ctx)
		return -EINVAL;
	if (allow_object_r ? !omnisu_secontext_is_valid_any_role(ctx)
			   : !omnisu_secontext_is_valid(ctx))
		return -EINVAL;
	if (strstr(ctx, "unlabeled") != NULL)
		return -EPERM;
	if (g_secctx_to_secid_addr == 0UL)
		return -EOPNOTSUPP;

	ctx_len = strlen(ctx);
	rc = omnisu_call_secctx_to_secid(g_secctx_to_secid_addr, ctx,
					(u32)ctx_len, &sid);
	if (rc != 0 || sid == 0U)
		return -ENOENT;

	/* Round-trip verify via official exported KMI security_secid_to_secctx.
	 * SELinux security_sid_to_context() includes the trailing NUL in lctx.len.
	 */
	if (security_secid_to_secctx(sid, &lctx) < 0 || !lctx.context)
		return -ENOENT;

	{
		size_t cmp_len = lctx.len;

		while (cmp_len > 0U && lctx.context[cmp_len - 1U] == '\0')
			cmp_len--;
		rc = (cmp_len == ctx_len &&
		      memcmp(lctx.context, ctx, ctx_len) == 0) ? 0 : -ENOENT;
	}
	security_release_secctx(&lctx);
	if (rc != 0)
		return rc;

	if (out_secid)
		*out_secid = sid;
	return 0;
}

int omnisu_sepol_resolve_live_secid(const char *ctx, u32 *out_secid)
{
	return sepol_resolve_live_secid_internal(ctx, false, out_secid);
}

static bool sepol_rule_matches(const struct omnisu_sepol_rule_node *n,
			       const struct omnisu_sepol_req *req)
{
	return strcmp(n->src_domain, req->src_domain) == 0 &&
	       strcmp(n->tgt_type, req->tgt_type) == 0 &&
	       strcmp(n->tclass, req->tclass) == 0 &&
	       strcmp(n->perm, req->perm) == 0;
}

static int sepol_add_rule(struct omnisu_sepol_req *req)
{
	struct omnisu_sepol_rule_node *fresh, *cur;
	unsigned long flags;

	if ((req->flags & OMNISU_SEPOL_FLAG_REQUIRE_LIVE_CTX) != 0U) {
		char full_ctx[OMNISU_MAX_SELINUX_CTX];
		char tgt_ctx[OMNISU_MAX_SELINUX_CTX];
		u32 sid = 0U;
		u32 tgt_sid = 0U;
		int lrc;

		if (snprintf(full_ctx, sizeof(full_ctx), "u:r:%s:s0",
			     req->src_domain) >= (int)sizeof(full_ctx))
			return -ENAMETOOLONG;
		lrc = omnisu_sepol_resolve_live_secid(full_ctx, &sid);
		if (lrc != 0)
			return lrc;

		/* Also verify tgt_type exists in live policy (as object_r or process domain r) */
		if (snprintf(tgt_ctx, sizeof(tgt_ctx), "u:object_r:%s:s0",
			     req->tgt_type) >= (int)sizeof(tgt_ctx))
			return -ENAMETOOLONG;
		lrc = sepol_resolve_live_secid_internal(tgt_ctx, true, &tgt_sid);
		if (lrc != 0) {
			if (snprintf(tgt_ctx, sizeof(tgt_ctx), "u:r:%s:s0",
				     req->tgt_type) >= (int)sizeof(tgt_ctx))
				return -ENAMETOOLONG;
			lrc = sepol_resolve_live_secid_internal(tgt_ctx, true, &tgt_sid);
			if (lrc != 0)
				return lrc;
		}
		req->resolved_secid = sid;
	}

	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	if (!fresh)
		return -ENOMEM;

	fresh->rule_op = req->rule_op;
	strscpy(fresh->src_domain, req->src_domain, sizeof(fresh->src_domain));
	strscpy(fresh->tgt_type, req->tgt_type, sizeof(fresh->tgt_type));
	strscpy(fresh->tclass, req->tclass, sizeof(fresh->tclass));
	strscpy(fresh->perm, req->perm, sizeof(fresh->perm));

	spin_lock_irqsave(&g_sepol_lock, flags);
	list_for_each_entry(cur, &g_sepol_rules, list) {
		if (sepol_rule_matches(cur, req)) {
			WRITE_ONCE(cur->rule_op, fresh->rule_op);
			req->total_rules = (u32)atomic_read(&g_sepol_rule_count);
			spin_unlock_irqrestore(&g_sepol_lock, flags);
			kfree(fresh);
			return 0;
		}
	}
	if ((u32)atomic_read(&g_sepol_rule_count) >= OMNISU_SEPOL_MAX_RULES) {
		spin_unlock_irqrestore(&g_sepol_lock, flags);
		kfree(fresh);
		return -ENOSPC;
	}
	list_add_tail_rcu(&fresh->list, &g_sepol_rules);
	atomic_inc(&g_sepol_rule_count);
	req->total_rules = (u32)atomic_read(&g_sepol_rule_count);
	spin_unlock_irqrestore(&g_sepol_lock, flags);
	return 0;
}

static int sepol_del_rule(struct omnisu_sepol_req *req)
{
	struct omnisu_sepol_rule_node *cur, *victim = NULL;
	unsigned long flags;

	spin_lock_irqsave(&g_sepol_lock, flags);
	list_for_each_entry(cur, &g_sepol_rules, list) {
		if (sepol_rule_matches(cur, req)) {
			victim = cur;
			list_del_rcu(&victim->list);
			atomic_dec(&g_sepol_rule_count);
			break;
		}
	}
	req->total_rules = (u32)atomic_read(&g_sepol_rule_count);
	spin_unlock_irqrestore(&g_sepol_lock, flags);

	if (!victim)
		return -ENOENT;
	call_rcu(&victim->rcu, free_sepol_rule_rcu);
	return 0;
}

static int sepol_get_rule_at(struct omnisu_sepol_req *req)
{
	struct omnisu_sepol_rule_node *cur;
	u32 want_idx = req->index;
	u32 idx = 0U;
	int rc = -ENOENT;

	req->total_rules = (u32)atomic_read(&g_sepol_rule_count);
	req->rule_op = OMNISU_SEPOL_RULE_NONE;
	req->src_domain[0] = '\0';
	req->tgt_type[0] = '\0';
	req->tclass[0] = '\0';
	req->perm[0] = '\0';

	if (want_idx >= req->total_rules)
		return (req->total_rules == 0U && want_idx == 0U) ? 0 : -ENOENT;

	rcu_read_lock();
	list_for_each_entry_rcu(cur, &g_sepol_rules, list) {
		if (idx == want_idx) {
			req->rule_op = READ_ONCE(cur->rule_op);
			strscpy(req->src_domain, cur->src_domain, sizeof(req->src_domain));
			strscpy(req->tgt_type, cur->tgt_type, sizeof(req->tgt_type));
			strscpy(req->tclass, cur->tclass, sizeof(req->tclass));
			strscpy(req->perm, cur->perm, sizeof(req->perm));
			rc = 0;
			break;
		}
		idx++;
	}
	rcu_read_unlock();
	return rc;
}

static int sepol_query_rule(struct omnisu_sepol_req *req)
{
	struct omnisu_sepol_rule_node *cur;
	bool matched = false;
	u32 matched_op = OMNISU_SEPOL_RULE_NONE;

	rcu_read_lock();
	list_for_each_entry_rcu(cur, &g_sepol_rules, list) {
		if (sepol_rule_matches(cur, req)) {
			matched = true;
			matched_op = READ_ONCE(cur->rule_op);
			break;
		}
	}
	rcu_read_unlock();

	req->total_rules = (u32)atomic_read(&g_sepol_rule_count);
	req->rule_op = matched_op;
	if (matched)
		req->status_flags |= OMNISU_SEPOL_STATUS_QUERY_MATCHED;
	return 0;
}

int omnisu_sepol_handle_ioctl(struct omnisu_sepol_req *req, u32 granted_role,
			     u64 now_ns, u32 caller_pid, u32 caller_uid,
			     const char *caller_comm)
{
	u32 root_sid = 0U;
	int rc;

	rc = omnisu_validate_sepol_req(req, granted_role);
	if (rc != 0) {
		omnisu_store_record_audit(now_ns, caller_pid, caller_uid, 0U, rc,
					 caller_comm, "sepol-req-deny");
		return rc;
	}

	req->status_flags = 0U;
	req->resolved_secid = 0U;
	req->total_rules = (u32)atomic_read(&g_sepol_rule_count);
	if (omnisu_sepol_resolver_ready()) {
		req->status_flags |= OMNISU_SEPOL_STATUS_RESOLVER_READY;
		if (omnisu_sepol_resolve_live_secid(OMNISU_DEFAULT_ROOT_DOMAIN, &root_sid) == 0)
			req->status_flags |= OMNISU_SEPOL_STATUS_OMNISU_ROOT_LIVE;
	}

	switch (req->cmd) {
	case OMNISU_SEPOL_CMD_GET_STATUS:
		req->resolved_secid = root_sid;
		return 0;

	case OMNISU_SEPOL_CMD_CHECK_DOMAIN: {
		u32 sid = 0U;

		rc = omnisu_sepol_resolve_live_secid(req->src_domain, &sid);
		if (rc == 0)
			req->resolved_secid = sid;
		omnisu_store_record_audit(now_ns, caller_pid, caller_uid, 0U, rc,
					 caller_comm,
					 rc == 0 ? "sepol-ctx-live" : "sepol-ctx-missing");
		return rc;
	}

	case OMNISU_SEPOL_CMD_ADD_RULE:
		rc = sepol_add_rule(req);
		omnisu_store_record_audit(now_ns, caller_pid, caller_uid, 0U, rc,
					 caller_comm,
					 rc == 0 ? "sepol-rule-add" : "sepol-rule-add-fail");
		return rc;

	case OMNISU_SEPOL_CMD_DEL_RULE:
		rc = sepol_del_rule(req);
		omnisu_store_record_audit(now_ns, caller_pid, caller_uid, 0U, rc,
					 caller_comm,
					 rc == 0 ? "sepol-rule-del" : "sepol-rule-del-fail");
		return rc;

	case OMNISU_SEPOL_CMD_GET_RULE_AT:
		return sepol_get_rule_at(req);

	case OMNISU_SEPOL_CMD_QUERY_RULE:
		return sepol_query_rule(req);

	default:
		return -EINVAL;
	}
}

// SPDX-License-Identifier: GPL-2.0-only
/*
 * omnisu_main.c - Independent 0-GOT HarmonyOS NEXT Policy, Stealth prctl(167) ->
 * anon_inode_getfd Control Channel, 4-Mode HDC Session Gate, SELinux Context
 * Inspector, and Audit Ring Companion Module.
 *
 * Uses exported Linux 6.18 GKI KMI symbols plus a zero-offset one-shot
 * kprobe(__nocfi) resolver for security_secctx_to_secid in omnisu_sepolicy.c
 * (zero GOT relocations, zero hardcoded struct offsets, full KCFI/BTI/PAC).
 *
 * Stealth control channel (S1):
 *   - Zero /dev/omnisu_ctl device node exposed in /dev by default.
 *   - Intercepts prctl(OMNISU_PRCTL_OPTION, &req, sizeof(req), 0, 0) via
 *     register_kprobe("security_task_prctl") + task_work_add(TWA_RESUME)
 *     (or direct in-tree thin hook when CONFIG_OMNISU_PRCTL_HOOK is enabled).
 *   - Issues O_CLOEXEC anon_inode:[omnisu-ctl] FDs (S_PRIVATE, zero chr_file
 *     xperm AVC under SELinux Enforcing=1) strictly bound to
 *     (owner_uid, owner_euid, owner_tgid/PID, owner_secid+secontext, role_mask).
 *   - Every ioctl re-verifies full binding + per-ioctl RBAC fail-closed.
 */
#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#ifndef CONFIG_OMNISU_PRCTL_HOOK
#include <linux/kprobes.h>
#endif
#include <linux/module.h>
#include <linux/nsproxy.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#ifndef CONFIG_OMNISU_PRCTL_HOOK
#include <linux/sched/signal.h>
#endif
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/string.h>
#ifndef CONFIG_OMNISU_PRCTL_HOOK
#include <linux/task_work.h>
#endif
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#ifndef CONFIG_OMNISU_PRCTL_HOOK
#include <linux/wait.h>
#endif

#include "omnisu_internal.h"

static atomic_t g_prctl_shutting_down = ATOMIC_INIT(0);
static atomic_t g_active_anon_fds = ATOMIC_INIT(0);

#ifndef CONFIG_OMNISU_PRCTL_HOOK
struct omnisu_prctl_work {
	struct callback_head twork;
	void __user *ureq;
	u32 caller_tgid;
	u32 caller_uid;
};

static atomic_t g_prctl_inflight = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(g_prctl_drain_wq);
static bool g_prctl_kp_registered;
#endif

static bool omnisu_task_is_host_ns(struct task_struct *tsk, const struct cred *cred,
				   bool check_current_nsproxy)
{
	struct pid_namespace *pns;

	if (!tsk || !cred || !cred->user_ns)
		return false;
	if (cred->user_ns != &init_user_ns || cred->user_ns->level != 0)
		return false;
	pns = task_active_pid_ns(tsk);
	if (!pns || pns->level != 0U)
		return false;
	if (check_current_nsproxy) {
		struct nsproxy *nsp = tsk->nsproxy;

		if (!nsp || nsp->pid_ns_for_children != pns)
			return false;
	}
	return true;
}

static void omnisu_fill_caller_identity(struct omnisu_caller_identity *cid)
{
	struct lsm_context lctx = { };
	const struct cred *cred = current_cred();
	struct task_struct *leader = current->group_leader ? current->group_leader : current;
	struct pid_namespace *pns = task_active_pid_ns(current);
	struct nsproxy *nsp = current->nsproxy;
	struct nsproxy *init_nsp = READ_ONCE(init_task.nsproxy);

	memset(cid, 0, sizeof(*cid));
	cid->uid = __kuid_val(cred->uid);
	cid->euid = __kuid_val(cred->euid);
	/* Fail closed if saved/fs UID diverges from real/effective UID */
	if (!uid_eq(cred->uid, cred->suid) || !uid_eq(cred->uid, cred->fsuid))
		cid->euid = ~0U;
	/* Always bind to global init_pid_ns TGID/PID (never namespace-virtual vnr) */
	cid->tgid = (u32)task_tgid_nr(current);
	cid->pid = (u32)task_pid_nr(current);
	if (cred->user_ns) {
		cid->user_ns_level = (u32)cred->user_ns->level;
		cid->user_ns_inum = cred->user_ns->ns.inum;
	} else {
		cid->user_ns_level = ~0U;
	}
	if (pns) {
		cid->pid_ns_level = pns->level;
		cid->pid_ns_inum = pns->ns.inum;
	} else {
		cid->pid_ns_level = ~0U;
	}
	if (nsp) {
		cid->mnt_ns_cookie = (u64)(uintptr_t)nsp->mnt_ns;
		if (pns && nsp->pid_ns_for_children != pns)
			cid->ns_flags |= OMNISU_CALLER_NS_CHILD_PID_DIFF;
		if (init_nsp && nsp->mnt_ns != init_nsp->mnt_ns)
			cid->ns_flags |= OMNISU_CALLER_NS_NON_INIT_MNT;
	} else {
		cid->ns_flags |= OMNISU_CALLER_NS_CHILD_PID_DIFF;
	}
	cid->self_exec_id = READ_ONCE(leader->self_exec_id);
	cid->start_time = READ_ONCE(leader->start_time);
	security_cred_getsecid(cred, &cid->secid);

	if (cid->secid != 0U &&
	    security_secid_to_secctx(cid->secid, &lctx) >= 0 &&
	    lctx.context) {
		size_t n = min_t(size_t, lctx.len, sizeof(cid->secontext) - 1U);

		memcpy(cid->secontext, lctx.context, n);
		cid->secontext[n] = '\0';
		security_release_secctx(&lctx);
	}
}

static void omnisu_fill_default_admin_profile(struct omnisu_app_profile *prof, u32 app_uid)
{
	memset(prof, 0, sizeof(*prof));
	prof->version = OMNISU_ABI_VERSION;
	prof->app_uid = app_uid;
	prof->flags = OMNISU_PROF_FLAG_ALLOW_SU | OMNISU_PROF_FLAG_GLOBAL_MNT_NS;
	prof->target_uid = 0U;
	prof->target_gid = 0U;
	prof->capabilities = OMNISU_CAP_FULL_SET;
	prof->token_mode = OMNISU_TOKEN_BIND_SYSTEM_CORE;
	strscpy(prof->bundle_name, "com.ohos.hdc.direct", sizeof(prof->bundle_name));
	strscpy(prof->selinux_domain, OMNISU_DEFAULT_ROOT_DOMAIN, sizeof(prof->selinux_domain));
}

static int omnisu_handle_eval_session(struct omnisu_eval_req *req, u64 now_ns)
{
	struct lsm_context lctx = { };
	char caller_comm[TASK_COMM_LEN];
	char detail[48];
	u32 secid = 0U;
	const char *reject_reason = NULL;
	bool inc_ns_reject = false;
	struct task_struct *tsk;

	omnisu_kpm_notify_eval();
	strscpy(caller_comm, current->comm, sizeof(caller_comm));
	memset(&req->resolved_profile, 0, sizeof(req->resolved_profile));

	if (req->caller_pid == 0U || req->caller_pid > (u32)INT_MAX) {
		req->decision_errno = -EACCES;
		omnisu_store_inc_ns_rejected();
		omnisu_store_record_audit(now_ns, req->caller_pid, req->caller_uid,
					  0U, -EACCES, caller_comm, "ns-peer-invalid");
		return 0;
	}

	rcu_read_lock();
	tsk = pid_task(find_vpid((int)req->caller_pid), PIDTYPE_PID);
	if (!tsk) {
		reject_reason = "ns-peer-missing";
	} else {
		const struct cred *tcred = __task_cred(tsk);
		struct pid_namespace *pns;
		bool nsproxy_missing = false;
		bool child_pid_ns_diff = false;

		strscpy(caller_comm, tsk->comm, sizeof(caller_comm));
		pns = task_active_pid_ns(tsk);
		task_lock(tsk);
		if (!tsk->nsproxy)
			nsproxy_missing = true;
		else if (!pns || tsk->nsproxy->pid_ns_for_children != pns)
			child_pid_ns_diff = true;
		task_unlock(tsk);

		if (!tcred || !tcred->user_ns ||
		    tcred->user_ns != &init_user_ns || tcred->user_ns->level != 0 ||
		    !pns || pns->level != 0U || child_pid_ns_diff) {
			reject_reason = "ns-container-deny";
			inc_ns_reject = true;
		} else if (nsproxy_missing) {
			reject_reason = "ns-peer-exiting";
		} else if (__kuid_val(tcred->euid) != req->caller_uid ||
			   !uid_eq(tcred->uid, tcred->euid) ||
			   !uid_eq(tcred->uid, tcred->suid) ||
			   !uid_eq(tcred->uid, tcred->fsuid)) {
			reject_reason = "peer-uid-mismatch";
		} else {
			security_cred_getsecid(tcred, &secid);
		}
	}
	rcu_read_unlock();

	if (reject_reason) {
		req->decision_errno = -EACCES;
		if (inc_ns_reject)
			omnisu_store_inc_ns_rejected();
		omnisu_store_record_audit(now_ns, req->caller_pid, req->caller_uid,
					  0U, -EACCES, caller_comm, reject_reason);
		return 0;
	}
	if (secid == 0U)
		security_cred_getsecid(current_cred(), &secid);

	if (secid != 0U && security_secid_to_secctx(secid, &lctx) >= 0 && lctx.context) {
		snprintf(detail, sizeof(detail), "ctx=%.*s",
			 (int)min_t(u32, lctx.len, 38U), lctx.context);
		security_release_secctx(&lctx);
	} else {
		strscpy(detail, "ctx=unlabeled", sizeof(detail));
	}

	if (req->caller_uid == 0U) {
		omnisu_fill_default_admin_profile(&req->resolved_profile, 0U);
		req->decision_errno = 0;
		omnisu_store_record_audit(now_ns, req->caller_pid, req->caller_uid,
					 0U, 0, caller_comm, detail);
		return 0;
	}

	/* Path A: HDC Direct Mode (equivalent to Android adb root / HarmonyOS hdc smode) */
	if (req->is_hdc_daemon != 0U && req->caller_uid == OMNISU_SHELL_UID) {
		if (omnisu_store_try_consume_hdc(now_ns)) {
			omnisu_fill_default_admin_profile(&req->resolved_profile,
							 OMNISU_SHELL_UID);
			req->decision_errno = 0;
			omnisu_store_record_audit(now_ns, req->caller_pid,
						 req->caller_uid, 0U, 0,
						 caller_comm, "hdc-direct-allow");
			return 0;
		}
		req->decision_errno = -EACCES;
		omnisu_store_record_audit(now_ns, req->caller_pid, req->caller_uid,
					 0U, -EACCES, caller_comm, "hdc-direct-off");
		return 0;
	}

	/* Path B: Explicit App Profile lookup (including Shell UID 2000 su rule) */
	if (omnisu_store_lookup_profile(req->caller_uid, &req->resolved_profile) == 0 &&
	    (req->resolved_profile.flags & OMNISU_PROF_FLAG_ALLOW_SU) != 0U) {
		req->decision_errno = 0;
		omnisu_store_record_audit(now_ns, req->caller_pid, req->caller_uid,
					 req->resolved_profile.target_uid, 0,
					 caller_comm, detail);
		return 0;
	}

	/* Fallback: if Shell (UID 2000) runs su while HDC Direct Mode is ON, also allow */
	if (req->caller_uid == OMNISU_SHELL_UID && omnisu_store_try_consume_hdc(now_ns)) {
		omnisu_fill_default_admin_profile(&req->resolved_profile, OMNISU_SHELL_UID);
		req->decision_errno = 0;
		omnisu_store_record_audit(now_ns, req->caller_pid, req->caller_uid,
					 0U, 0, caller_comm, "hdc-su-allow");
		return 0;
	}

	req->decision_errno = -EACCES;
	omnisu_store_record_audit(now_ns, req->caller_pid, req->caller_uid,
				 0U, -EACCES, caller_comm, "profile-deny");
	return 0;
}

static long omnisu_anon_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct omnisu_fd_binding *binding = filp ? filp->private_data : NULL;
	struct omnisu_caller_identity cur_cid;
	const char *deny_reason = NULL;
	void __user *uarg = (void __user *)arg;
	u64 now_ns = ktime_get_boottime_ns();
	int verify_rc;

	omnisu_fill_caller_identity(&cur_cid);
	verify_rc = omnisu_fd_binding_verify(binding, &cur_cid, cmd, &deny_reason);
	if (verify_rc != 0) {
		if (!omnisu_caller_is_host_ns(&cur_cid))
			omnisu_store_inc_ns_rejected();
		omnisu_store_record_audit(now_ns, cur_cid.tgid, cur_cid.uid,
					 binding ? binding->owner_uid : 0U,
					 verify_rc, current->comm,
					 deny_reason ? deny_reason : "fd-deny");
		return verify_rc;
	}

	/* Live revocation guard: if non-root Manager UID was revoked or cert unverified, invalidate FD */
	if (binding->owner_uid != 0U && (binding->granted_role & OMNISU_ROLE_MANAGER_APP) != 0U &&
	    omnisu_store_get_active_manager_uid() != binding->owner_uid) {
		omnisu_store_record_audit(now_ns, cur_cid.tgid, cur_cid.uid,
					 binding->owner_uid, -EPERM,
					 current->comm, "fd-mgr-revoked");
		return -EPERM;
	}

	switch (cmd) {
	case OMNISU_IOC_GET_INFO: {
		struct omnisu_info_resp resp;

		omnisu_store_fill_info(&resp, now_ns);
		if (copy_to_user(uarg, &resp, sizeof(resp)) != 0UL)
			return -EFAULT;
		return 0;
	}
	case OMNISU_IOC_SET_MANAGER: {
		struct omnisu_app_profile *prof;
		int rc;

		prof = memdup_user(uarg, sizeof(*prof));
		if (IS_ERR(prof))
			return PTR_ERR(prof);
		rc = omnisu_store_set_manager(prof);
		kfree(prof);
		return rc;
	}
	case OMNISU_IOC_UPSERT_PROFILE: {
		struct omnisu_app_profile *prof;
		int rc;

		prof = memdup_user(uarg, sizeof(*prof));
		if (IS_ERR(prof))
			return PTR_ERR(prof);
		rc = omnisu_store_upsert_profile(prof);
		kfree(prof);
		return rc;
	}
	case OMNISU_IOC_DELETE_PROFILE: {
		u32 target_uid = 0U;

		if (copy_from_user(&target_uid, uarg, sizeof(target_uid)) != 0UL)
			return -EFAULT;
		return omnisu_store_delete_profile(target_uid);
	}
	case OMNISU_IOC_GET_PROFILE: {
		struct omnisu_app_profile *prof;
		int rc;

		prof = memdup_user(uarg, sizeof(*prof));
		if (IS_ERR(prof))
			return PTR_ERR(prof);
		rc = omnisu_store_lookup_profile(prof->app_uid, prof);
		if (rc == 0 && copy_to_user(uarg, prof, sizeof(*prof)) != 0UL)
			rc = -EFAULT;
		kfree(prof);
		return rc;
	}
	case OMNISU_IOC_SET_HDC_MODE: {
		struct omnisu_hdc_mode_req req;

		if (copy_from_user(&req, uarg, sizeof(req)) != 0UL)
			return -EFAULT;
		return omnisu_store_set_hdc_mode(&req, now_ns);
	}
	case OMNISU_IOC_POP_AUDIT:
		return omnisu_store_pop_audit_user((struct omnisu_audit_record __user *)uarg);
	case OMNISU_IOC_SET_SAFE_MODE: {
		u32 sm = 0U;

		if (copy_from_user(&sm, uarg, sizeof(sm)) != 0UL)
			return -EFAULT;
		omnisu_store_set_safe_mode(sm);
		return 0;
	}
	case OMNISU_IOC_SET_BIN_PATH: {
		struct omnisu_bin_path_req *req;
		int rc;

		req = memdup_user(uarg, sizeof(*req));
		if (IS_ERR(req))
			return PTR_ERR(req);
		rc = omnisu_store_set_bin_path(req->path);
		kfree(req);
		return rc;
	}
	case OMNISU_IOC_EVAL_SESSION: {
		struct omnisu_eval_req *req;
		int rc;

		req = memdup_user(uarg, sizeof(*req));
		if (IS_ERR(req))
			return PTR_ERR(req);
		rc = omnisu_handle_eval_session(req, now_ns);
		if (rc == 0 && copy_to_user(uarg, req, sizeof(*req)) != 0UL)
			rc = -EFAULT;
		kfree(req);
		return rc;
	}
	case OMNISU_IOC_ADD_MOUNT_PATH: {
		struct omnisu_mount_entry_req *mreq;
		int rc;

		mreq = memdup_user(uarg, sizeof(*mreq));
		if (IS_ERR(mreq))
			return PTR_ERR(mreq);
		rc = omnisu_store_add_mount(mreq);
		kfree(mreq);
		return rc;
	}
	case OMNISU_IOC_CLEAR_MOUNTS:
		omnisu_store_clear_mounts();
		return 0;

	case OMNISU_IOC_DEL_MOUNT_PATH: {
		struct omnisu_mount_entry_req *mreq;
		int rc;

		mreq = memdup_user(uarg, sizeof(*mreq));
		if (IS_ERR(mreq))
			return PTR_ERR(mreq);
		rc = omnisu_store_del_mount(mreq);
		kfree(mreq);
		return rc;
	}

	case OMNISU_IOC_GET_MOUNT_AT: {
		struct omnisu_mount_entry_req *mreq;
		int rc;

		mreq = memdup_user(uarg, sizeof(*mreq));
		if (IS_ERR(mreq))
			return PTR_ERR(mreq);
		rc = omnisu_store_get_mount_at(mreq);
		if (rc == 0 && copy_to_user(uarg, mreq, sizeof(*mreq)) != 0UL)
			rc = -EFAULT;
		kfree(mreq);
		return rc;
	}
	case OMNISU_IOC_GET_KPM_INFO: {
		struct omnisu_kpm_info_req kreq;
		int rc;

		if (copy_from_user(&kreq, uarg, sizeof(kreq)) != 0UL)
			return -EFAULT;
		rc = omnisu_store_get_kpm_info(&kreq);
		if (rc == 0 && copy_to_user(uarg, &kreq, sizeof(kreq)) != 0UL)
			return -EFAULT;
		return rc;
	}
	case OMNISU_IOC_DETACH_SELF_MOUNTS:
		return -EOPNOTSUPP;

	case OMNISU_IOC_VERIFY_MANAGER_CERT: {
		struct omnisu_cert_verify_req *creq;
		u8 *payload;
		int rc;

		creq = memdup_user(uarg, sizeof(*creq));
		if (IS_ERR(creq))
			return PTR_ERR(creq);
		rc = omnisu_validate_cert_verify_req(creq);
		if (rc != 0) {
			kfree(creq);
			return rc;
		}
		payload = kvzalloc(creq->payload_len, GFP_KERNEL);
		if (!payload) {
			kfree(creq);
			return -ENOMEM;
		}
		if (copy_from_user(payload, (const void __user *)(uintptr_t)creq->payload_ptr,
				   creq->payload_len) != 0UL) {
			kvfree(payload);
			kfree(creq);
			return -EFAULT;
		}
		rc = omnisu_store_verify_manager_cert(creq, payload, creq->payload_len,
						     now_ns, cur_cid.tgid, cur_cid.uid,
						     current->comm);
		kvfree(payload);
		if (rc == 0 && copy_to_user(uarg, creq, sizeof(*creq)) != 0UL)
			rc = -EFAULT;
		kfree(creq);
		return rc;
	}

	case OMNISU_IOC_SEPOLICY_OP: {
		struct omnisu_sepol_req *sreq;
		int rc;

		sreq = memdup_user(uarg, sizeof(*sreq));
		if (IS_ERR(sreq))
			return PTR_ERR(sreq);
		rc = omnisu_sepol_handle_ioctl(sreq, binding->granted_role, now_ns,
					       cur_cid.tgid, cur_cid.uid, current->comm);
		if (rc == 0 && copy_to_user(uarg, sreq, sizeof(*sreq)) != 0UL)
			rc = -EFAULT;
		kfree(sreq);
		return rc;
	}

	case OMNISU_IOC_NS_POLICY_OP: {
		struct omnisu_ns_policy_req *nreq;
		int rc;

		nreq = memdup_user(uarg, sizeof(*nreq));
		if (IS_ERR(nreq))
			return PTR_ERR(nreq);
		rc = omnisu_store_handle_ns_policy(nreq, binding->granted_role, now_ns,
						   cur_cid.tgid, cur_cid.uid, current->comm);
		if (rc == 0 && copy_to_user(uarg, nreq, sizeof(*nreq)) != 0UL)
			rc = -EFAULT;
		kfree(nreq);
		return rc;
	}

	default:
		return -ENOTTY;
	}
}

static long omnisu_anon_compat_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	return omnisu_anon_ioctl(filp, cmd, (unsigned long)compat_ptr(arg));
}

static int omnisu_anon_release(struct inode *inode, struct file *filp)
{
	struct omnisu_fd_binding *binding = filp->private_data;

	(void)inode;
	if (binding) {
		filp->private_data = NULL;
		memzero_explicit(binding, sizeof(*binding));
		kfree(binding);
		atomic_dec(&g_active_anon_fds);
	}
	return 0;
}

static const struct file_operations g_omnisu_anon_fops = {
	.owner          = THIS_MODULE,
	.release        = omnisu_anon_release,
	.unlocked_ioctl = omnisu_anon_ioctl,
	.compat_ioctl   = omnisu_anon_compat_ioctl,
};

static int omnisu_prctl_process_user_req(void __user *ureq, bool in_tree_hook)
{
	struct omnisu_prctl_req req;
	struct omnisu_caller_identity cid;
	u64 now_ns = ktime_get_boottime_ns();
	u32 granted_role = OMNISU_ROLE_NONE;
	u32 mgr_uid = omnisu_store_get_active_manager_uid();
	u64 base_out_flags = OMNISU_PRCTL_OUT_CTX_BOUND | OMNISU_PRCTL_OUT_ANON_INODE |
			     (in_tree_hook ? OMNISU_PRCTL_OUT_IN_TREE_HOOK : 0ULL);
	int rc;

	if (copy_from_user(&req, ureq, sizeof(req)) != 0UL)
		return -EFAULT;

	omnisu_fill_caller_identity(&cid);

	/* Stealth fail-closed: completely unauthorized callers get untouched buffer */
	if (omnisu_caller_allowed_roles(&cid, mgr_uid) == OMNISU_ROLE_NONE)
		return -EPERM;

	rc = omnisu_prctl_validate_and_authorize(&req, &cid, mgr_uid, &granted_role);
	if (rc != 0) {
		req.abi_version = OMNISU_ABI_VERSION;
		req.granted_role = OMNISU_ROLE_NONE;
		req.status = rc;
		req.result_fd = -1;
		req.flags = 0ULL;
		omnisu_store_record_audit(now_ns, cid.tgid, cid.uid, 0U, rc,
					 current->comm, "prctl-invalid-or-deny");
		(void)copy_to_user(ureq, &req, sizeof(req));
		return rc;
	}

	if (req.cmd == OMNISU_CMD_PING_VERSION) {
		req.abi_version = OMNISU_ABI_VERSION;
		req.granted_role = granted_role;
		req.status = 0;
		req.result_fd = -1;
		req.flags = base_out_flags;
		if (copy_to_user(ureq, &req, sizeof(req)) != 0UL)
			return -EFAULT;
		return 0;
	}

	/* OMNISU_CMD_GET_CTL_FD: atomic zero-leak O_CLOEXEC anon_inode allocation */
	{
		struct omnisu_fd_binding *binding;
		struct file *file;
		int fd;

		binding = kzalloc(sizeof(*binding), GFP_KERNEL);
		if (!binding) {
			req.abi_version = OMNISU_ABI_VERSION;
			req.granted_role = OMNISU_ROLE_NONE;
			req.status = -ENOMEM;
			req.result_fd = -1;
			req.flags = 0ULL;
			(void)copy_to_user(ureq, &req, sizeof(req));
			return -ENOMEM;
		}
		omnisu_fd_binding_init(binding, &cid, granted_role,
				      (u32)(O_RDWR | O_CLOEXEC), now_ns);

		fd = get_unused_fd_flags(O_CLOEXEC);
		if (fd < 0) {
			memzero_explicit(binding, sizeof(*binding));
			kfree(binding);
			req.abi_version = OMNISU_ABI_VERSION;
			req.granted_role = OMNISU_ROLE_NONE;
			req.status = fd;
			req.result_fd = -1;
			req.flags = 0ULL;
			(void)copy_to_user(ureq, &req, sizeof(req));
			return fd;
		}

		file = anon_inode_getfile("[omnisu-ctl]", &g_omnisu_anon_fops,
					  binding, O_RDWR | O_CLOEXEC);
		if (IS_ERR(file)) {
			rc = (int)PTR_ERR(file);
			put_unused_fd(fd);
			memzero_explicit(binding, sizeof(*binding));
			kfree(binding);
			req.abi_version = OMNISU_ABI_VERSION;
			req.granted_role = OMNISU_ROLE_NONE;
			req.status = rc;
			req.result_fd = -1;
			req.flags = 0ULL;
			(void)copy_to_user(ureq, &req, sizeof(req));
			return rc;
		}
		atomic_inc(&g_active_anon_fds);

		req.abi_version = OMNISU_ABI_VERSION;
		req.granted_role = granted_role;
		req.status = 0;
		req.result_fd = fd;
		req.flags = base_out_flags | OMNISU_PRCTL_OUT_CLOEXEC;

		/* Copy back to userspace BEFORE fd_install so EFAULT leaks zero FDs */
		if (copy_to_user(ureq, &req, sizeof(req)) != 0UL) {
			fput(file);
			put_unused_fd(fd);
			return -EFAULT;
		}

		fd_install(fd, file);
		return 0;
	}
}

#ifndef CONFIG_OMNISU_PRCTL_HOOK
static void omnisu_prctl_task_work(struct callback_head *cb)
{
	struct omnisu_prctl_work *work =
		container_of(cb, struct omnisu_prctl_work, twork);
	const struct cred *cred = current_cred();

	if (atomic_read(&g_prctl_shutting_down) == 0 &&
	    !(current->flags & (PF_KTHREAD | PF_EXITING)) &&
	    !fatal_signal_pending(current) &&
	    current->mm && current->files &&
	    (u32)task_tgid_nr(current) == work->caller_tgid &&
	    __kuid_val(cred->uid) == work->caller_uid &&
	    uid_eq(cred->uid, cred->euid) &&
	    uid_eq(cred->uid, cred->suid) &&
	    uid_eq(cred->uid, cred->fsuid)) {
		(void)omnisu_prctl_process_user_req(work->ureq, false);
	}

	kfree(work);
	if (atomic_dec_and_test(&g_prctl_inflight))
		wake_up(&g_prctl_drain_wq);
	module_put(THIS_MODULE);
}

static int __kprobes omnisu_prctl_kprobe_pre(struct kprobe *p, struct pt_regs *regs)
{
	u32 opt;
	unsigned long arg2, arg3, arg4, arg5;
	const struct cred *cred;
	u32 uid, mgr;
	struct omnisu_prctl_work *work;

	(void)p;
#ifdef CONFIG_ARM64
	opt  = (u32)regs->regs[0];
	arg2 = regs->regs[1];
	arg3 = regs->regs[2];
	arg4 = regs->regs[3];
	arg5 = regs->regs[4];
#elif defined(CONFIG_X86_64)
	/* security_task_prctl() uses System V C ABI: rdi, rsi, rdx, rcx, r8 */
	opt  = (u32)regs->di;
	arg2 = regs->si;
	arg3 = regs->dx;
	arg4 = regs->cx;
	arg5 = regs->r8;
#else
	return 0;
#endif

	if (likely(opt != OMNISU_PRCTL_OPTION))
		return 0;
	if (unlikely(atomic_read(&g_prctl_shutting_down) != 0))
		return 0;
	if (unlikely((current->flags & (PF_KTHREAD | PF_EXITING)) ||
		     !current->mm || !current->files))
		return 0;
	if (arg2 == 0UL || arg3 != sizeof(struct omnisu_prctl_req) ||
	    arg4 != 0UL || arg5 != 0UL)
		return 0;
	if (!access_ok((void __user *)arg2, sizeof(struct omnisu_prctl_req)))
		return 0;

	/* Fast lockless host-ns + UID gate: 100% stealth drop for Android container / non-host namespaces */
	cred = current_cred();
	if (!omnisu_task_is_host_ns(current, cred, true)) {
		omnisu_store_inc_ns_rejected();
		return 0;
	}
	uid = __kuid_val(cred->uid);
	mgr = omnisu_store_get_active_manager_uid();
	if (!uid_eq(cred->uid, cred->euid) || !uid_eq(cred->uid, cred->suid) ||
	    !uid_eq(cred->uid, cred->fsuid))
		return 0;
	if (uid != 0U && uid != OMNISU_NWEBSPAWN_UID && (mgr == ~0U || uid != mgr))
		return 0;

	if (!try_module_get(THIS_MODULE))
		return 0;

	atomic_inc(&g_prctl_inflight);
	smp_mb__after_atomic();
	if (unlikely(atomic_read(&g_prctl_shutting_down) != 0)) {
		if (atomic_dec_and_test(&g_prctl_inflight))
			wake_up(&g_prctl_drain_wq);
		module_put(THIS_MODULE);
		return 0;
	}

	work = kzalloc(sizeof(*work), GFP_ATOMIC);
	if (!work) {
		if (atomic_dec_and_test(&g_prctl_inflight))
			wake_up(&g_prctl_drain_wq);
		module_put(THIS_MODULE);
		return 0;
	}
	work->ureq = (void __user *)arg2;
	work->caller_tgid = (u32)task_tgid_nr(current);
	work->caller_uid = uid;
	init_task_work(&work->twork, omnisu_prctl_task_work);

	if (task_work_add(current, &work->twork, TWA_RESUME) != 0) {
		kfree(work);
		if (atomic_dec_and_test(&g_prctl_inflight))
			wake_up(&g_prctl_drain_wq);
		module_put(THIS_MODULE);
	}
	return 0;
}

static struct kprobe g_prctl_kp = {
	.symbol_name = "security_task_prctl",
	.pre_handler = omnisu_prctl_kprobe_pre,
};
#else
static int omnisu_direct_prctl_hook(int option, unsigned long arg2, unsigned long arg3,
				   unsigned long arg4, unsigned long arg5)
{
	struct omnisu_caller_identity cid;
	u32 mgr_uid;

	if ((u32)option != OMNISU_PRCTL_OPTION)
		return -ENOSYS;
	if (unlikely(atomic_read(&g_prctl_shutting_down) != 0))
		return -ENOSYS;
	if (unlikely((current->flags & (PF_KTHREAD | PF_EXITING)) ||
		     !current->mm || !current->files))
		return -ENOSYS;
	if (arg2 == 0UL || arg3 != sizeof(struct omnisu_prctl_req) ||
	    arg4 != 0UL || arg5 != 0UL ||
	    !access_ok((void __user *)arg2, sizeof(struct omnisu_prctl_req)))
		return -ENOSYS;

	/* Stealth parity: non-host namespaces & unauthorized callers fall through to -EINVAL */
	if (!omnisu_task_is_host_ns(current, current_cred(), true)) {
		omnisu_store_inc_ns_rejected();
		return -ENOSYS;
	}
	omnisu_fill_caller_identity(&cid);
	mgr_uid = omnisu_store_get_active_manager_uid();
	if (omnisu_caller_allowed_roles(&cid, mgr_uid) == OMNISU_ROLE_NONE)
		return -ENOSYS;

	return omnisu_prctl_process_user_req((void __user *)arg2, true);
}
#endif

static int __init omnisu_init(void)
{
	int rc;

	atomic_set(&g_prctl_shutting_down, 0);
	atomic_set(&g_active_anon_fds, 0);
#ifndef CONFIG_OMNISU_PRCTL_HOOK
	atomic_set(&g_prctl_inflight, 0);
	g_prctl_kp_registered = false;
#endif
	omnisu_store_init();
	omnisu_sepol_init();

#ifdef CONFIG_OMNISU_PRCTL_HOOK
	rc = omnisu_register_prctl_hook(omnisu_direct_prctl_hook);
	if (rc != 0) {
		omnisu_sepol_cleanup();
		omnisu_store_cleanup();
		pr_err("omnisu: omnisu_register_prctl_hook failed rc=%d\n", rc);
		return rc;
	}
	pr_info("omnisu: initialized (abi=%u mode=in-tree-prctl-anon-fd)\n",
		OMNISU_ABI_VERSION);
	return 0;
#else
	rc = register_kprobe(&g_prctl_kp);
	if (rc != 0) {
		omnisu_sepol_cleanup();
		omnisu_store_cleanup();
		pr_err("omnisu: register_kprobe(security_task_prctl) failed rc=%d\n", rc);
		return rc;
	}
	g_prctl_kp_registered = true;
	pr_info("omnisu: initialized (abi=%u mode=kprobe-twa-prctl-anon-fd)\n",
		OMNISU_ABI_VERSION);
	return 0;
#endif
}

static void __exit omnisu_exit(void)
{
	atomic_set(&g_prctl_shutting_down, 1);
	smp_mb();

#ifdef CONFIG_OMNISU_PRCTL_HOOK
	omnisu_unregister_prctl_hook();
#else
	if (g_prctl_kp_registered) {
		unregister_kprobe(&g_prctl_kp);
		g_prctl_kp_registered = false;
	}
	wait_event(g_prctl_drain_wq, atomic_read(&g_prctl_inflight) == 0);
#endif

	synchronize_rcu();
	omnisu_sepol_cleanup();
	omnisu_store_cleanup();
	pr_info("omnisu: unloaded cleanly (active_anon_fds=%d)\n",
		atomic_read(&g_active_anon_fds));
}

module_init(omnisu_init);
module_exit(omnisu_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Hi-Jiajun");
MODULE_DESCRIPTION("HarmonyOS NEXT Native Stealth prctl->anon_inode Policy, 4-Mode HDC Gate, and Audit Module");

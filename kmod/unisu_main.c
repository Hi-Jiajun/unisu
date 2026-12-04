// SPDX-License-Identifier: GPL-2.0
/*
 * unisu_main.c - Clean-room 0-GOT HarmonyOS NEXT Policy, 4-Mode HDC Session
 * Gate, SELinux Context Inspector, and Audit Ring Companion Module.
 *
 * Uses 100% official exported Linux 6.18.32-4k GKI KMI symbols (zero GOT
 * relocations, zero weak undefined symbols, full KCFI compatibility).
 */
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "unisu_internal.h"

static bool unisu_caller_is_admin(void)
{
	u32 uid = __kuid_val(current_uid());
	u32 mgr = unisu_store_get_manager_uid();

	if (uid == 0U)
		return true;
	if (mgr != ~0U && uid == mgr)
		return true;
	return false;
}

static void unisu_fill_default_admin_profile(struct unisu_app_profile *prof, u32 app_uid)
{
	memset(prof, 0, sizeof(*prof));
	prof->version = UNISU_ABI_VERSION;
	prof->app_uid = app_uid;
	prof->flags = UNISU_PROF_FLAG_ALLOW_SU | UNISU_PROF_FLAG_GLOBAL_MNT_NS;
	prof->target_uid = 0U;
	prof->target_gid = 0U;
	prof->capabilities = UNISU_CAP_FULL_SET;
	prof->token_mode = UNISU_TOKEN_BIND_SYSTEM_CORE;
	strscpy(prof->bundle_name, "com.ohos.hdc.direct", sizeof(prof->bundle_name));
	strscpy(prof->selinux_domain, UNISU_DEFAULT_ROOT_DOMAIN, sizeof(prof->selinux_domain));
}

static int unisu_open(struct inode *inode, struct file *filp)
{
	(void)inode;
	filp->private_data = NULL;

	/* Strictly admin-only (root or authorized manager UID); never expose to UID 2000 shell */
	if (unisu_caller_is_admin())
		return 0;

	return -EACCES;
}

static int unisu_handle_eval_session(struct unisu_eval_req *req, u64 now_ns)
{
	struct lsm_context lctx = { };
	char caller_comm[TASK_COMM_LEN];
	char detail[48];
	u32 secid = 0U;

	unisu_kpm_notify_eval();
	strscpy(caller_comm, current->comm, sizeof(caller_comm));
	if (req->caller_pid != 0U) {
		struct task_struct *tsk;

		rcu_read_lock();
		tsk = pid_task(find_vpid((int)req->caller_pid), PIDTYPE_PID);
		if (tsk && __kuid_val(__task_cred(tsk)->uid) == req->caller_uid) {
			strscpy(caller_comm, tsk->comm, sizeof(caller_comm));
			security_cred_getsecid(__task_cred(tsk), &secid);
		}
		rcu_read_unlock();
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

	memset(&req->resolved_profile, 0, sizeof(req->resolved_profile));

	if (req->caller_uid == 0U) {
		unisu_fill_default_admin_profile(&req->resolved_profile, 0U);
		req->decision_errno = 0;
		unisu_store_record_audit(now_ns, req->caller_pid, req->caller_uid,
					 0U, 0, caller_comm, detail);
		return 0;
	}

	/* Path A: HDC Direct Mode (equivalent to Android adb root / HarmonyOS hdc smode) */
	if (req->is_hdc_daemon != 0U && req->caller_uid == UNISU_SHELL_UID) {
		if (unisu_store_try_consume_hdc(now_ns)) {
			unisu_fill_default_admin_profile(&req->resolved_profile,
							 UNISU_SHELL_UID);
			req->decision_errno = 0;
			unisu_store_record_audit(now_ns, req->caller_pid,
						 req->caller_uid, 0U, 0,
						 caller_comm, "hdc-direct-allow");
			return 0;
		}
		req->decision_errno = -EACCES;
		unisu_store_record_audit(now_ns, req->caller_pid, req->caller_uid,
					 0U, -EACCES, caller_comm, "hdc-direct-off");
		return 0;
	}

	/* Path B: Explicit App Profile lookup (including Shell UID 2000 su rule) */
	if (unisu_store_lookup_profile(req->caller_uid, &req->resolved_profile) == 0 &&
	    (req->resolved_profile.flags & UNISU_PROF_FLAG_ALLOW_SU) != 0U) {
		req->decision_errno = 0;
		unisu_store_record_audit(now_ns, req->caller_pid, req->caller_uid,
					 req->resolved_profile.target_uid, 0,
					 caller_comm, detail);
		return 0;
	}

	/* Fallback: if Shell (UID 2000) runs su while HDC Direct Mode is ON, also allow */
	if (req->caller_uid == UNISU_SHELL_UID && unisu_store_try_consume_hdc(now_ns)) {
		unisu_fill_default_admin_profile(&req->resolved_profile, UNISU_SHELL_UID);
		req->decision_errno = 0;
		unisu_store_record_audit(now_ns, req->caller_pid, req->caller_uid,
					 0U, 0, caller_comm, "hdc-su-allow");
		return 0;
	}

	req->decision_errno = -EACCES;
	unisu_store_record_audit(now_ns, req->caller_pid, req->caller_uid,
				 0U, -EACCES, caller_comm, "profile-deny");
	return 0;
}

static long unisu_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;
	u64 now_ns = ktime_get_boottime_ns();

	(void)filp;

	switch (cmd) {
	case UNISU_IOC_GET_INFO: {
		struct unisu_info_resp resp;

		if (!unisu_caller_is_admin())
			return -EPERM;
		unisu_store_fill_info(&resp, now_ns);
		if (copy_to_user(uarg, &resp, sizeof(resp)) != 0UL)
			return -EFAULT;
		return 0;
	}
	case UNISU_IOC_SET_MANAGER: {
		struct unisu_app_profile *prof;
		int rc;

		if (!unisu_caller_is_admin())
			return -EPERM;
		prof = memdup_user(uarg, sizeof(*prof));
		if (IS_ERR(prof))
			return PTR_ERR(prof);
		rc = unisu_store_set_manager(prof);
		kfree(prof);
		return rc;
	}
	case UNISU_IOC_UPSERT_PROFILE: {
		struct unisu_app_profile *prof;
		int rc;

		if (!unisu_caller_is_admin())
			return -EPERM;
		prof = memdup_user(uarg, sizeof(*prof));
		if (IS_ERR(prof))
			return PTR_ERR(prof);
		rc = unisu_store_upsert_profile(prof);
		kfree(prof);
		return rc;
	}
	case UNISU_IOC_DELETE_PROFILE: {
		u32 target_uid = 0U;

		if (!unisu_caller_is_admin())
			return -EPERM;
		if (copy_from_user(&target_uid, uarg, sizeof(target_uid)) != 0UL)
			return -EFAULT;
		return unisu_store_delete_profile(target_uid);
	}
	case UNISU_IOC_GET_PROFILE: {
		struct unisu_app_profile *prof;
		int rc;

		if (!unisu_caller_is_admin())
			return -EPERM;
		prof = memdup_user(uarg, sizeof(*prof));
		if (IS_ERR(prof))
			return PTR_ERR(prof);
		rc = unisu_store_lookup_profile(prof->app_uid, prof);
		if (rc == 0 && copy_to_user(uarg, prof, sizeof(*prof)) != 0UL)
			rc = -EFAULT;
		kfree(prof);
		return rc;
	}
	case UNISU_IOC_SET_HDC_MODE: {
		struct unisu_hdc_mode_req req;

		if (!unisu_caller_is_admin())
			return -EPERM;
		if (copy_from_user(&req, uarg, sizeof(req)) != 0UL)
			return -EFAULT;
		return unisu_store_set_hdc_mode(&req, now_ns);
	}
	case UNISU_IOC_POP_AUDIT: {
		struct unisu_audit_record rec;
		int rc;

		if (!unisu_caller_is_admin())
			return -EPERM;
		rc = unisu_store_pop_audit(&rec);
		if (rc != 0)
			return rc;
		if (copy_to_user(uarg, &rec, sizeof(rec)) != 0UL)
			return -EFAULT;
		return 0;
	}
	case UNISU_IOC_SET_SAFE_MODE: {
		u32 sm = 0U;

		if (!unisu_caller_is_admin())
			return -EPERM;
		if (copy_from_user(&sm, uarg, sizeof(sm)) != 0UL)
			return -EFAULT;
		unisu_store_set_safe_mode(sm);
		return 0;
	}
	case UNISU_IOC_SET_BIN_PATH: {
		struct unisu_bin_path_req *req;
		int rc;

		if (!unisu_caller_is_admin())
			return -EPERM;
		req = memdup_user(uarg, sizeof(*req));
		if (IS_ERR(req))
			return PTR_ERR(req);
		rc = unisu_store_set_bin_path(req->path);
		kfree(req);
		return rc;
	}
	case UNISU_IOC_EVAL_SESSION: {
		struct unisu_eval_req *req;
		int rc;

		if (!unisu_caller_is_admin())
			return -EPERM;
		req = memdup_user(uarg, sizeof(*req));
		if (IS_ERR(req))
			return PTR_ERR(req);
		rc = unisu_handle_eval_session(req, now_ns);
		if (rc == 0 && copy_to_user(uarg, req, sizeof(*req)) != 0UL)
			rc = -EFAULT;
		kfree(req);
		return rc;
	}
	case UNISU_IOC_ADD_MOUNT_PATH: {
		struct unisu_mount_entry_req *mreq;
		int rc;

		if (!unisu_caller_is_admin())
			return -EPERM;
		mreq = memdup_user(uarg, sizeof(*mreq));
		if (IS_ERR(mreq))
			return PTR_ERR(mreq);
		rc = unisu_store_add_mount(mreq);
		kfree(mreq);
		return rc;
	}
	case UNISU_IOC_CLEAR_MOUNTS: {
		if (!unisu_caller_is_admin())
			return -EPERM;
		unisu_store_clear_mounts();
		return 0;
	}
	case UNISU_IOC_GET_MOUNT_AT: {
		struct unisu_mount_entry_req *mreq;
		int rc;

		if (!unisu_caller_is_admin())
			return -EPERM;
		mreq = memdup_user(uarg, sizeof(*mreq));
		if (IS_ERR(mreq))
			return PTR_ERR(mreq);
		rc = unisu_store_get_mount_at(mreq);
		if (rc == 0 && copy_to_user(uarg, mreq, sizeof(*mreq)) != 0UL)
			rc = -EFAULT;
		kfree(mreq);
		return rc;
	}
	case UNISU_IOC_GET_KPM_INFO: {
		struct unisu_kpm_info_req kreq;
		int rc;

		if (!unisu_caller_is_admin())
			return -EPERM;
		if (copy_from_user(&kreq, uarg, sizeof(kreq)) != 0UL)
			return -EFAULT;
		rc = unisu_store_get_kpm_info(&kreq);
		if (rc == 0 && copy_to_user(uarg, &kreq, sizeof(kreq)) != 0UL)
			return -EFAULT;
		return rc;
	}
	case UNISU_IOC_DETACH_SELF_MOUNTS: {
		if (!unisu_caller_is_admin())
			return -EPERM;
		return 0;
	}
	default:
		return -ENOTTY;
	}
}

static long unisu_compat_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	return unisu_ioctl(filp, cmd, (unsigned long)compat_ptr(arg));
}

static const struct file_operations g_unisu_fops = {
	.owner          = THIS_MODULE,
	.open           = unisu_open,
	.unlocked_ioctl = unisu_ioctl,
	.compat_ioctl   = unisu_compat_ioctl,
};

static struct miscdevice g_unisu_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "unisu_ctl",
	.fops  = &g_unisu_fops,
	.mode  = 0666,
};

static int __init unisu_kmod_init(void)
{
	int rc;

	unisu_store_init();
	rc = misc_register(&g_unisu_miscdev);
	if (rc != 0) {
		unisu_store_cleanup();
		pr_err("unisu_kmod: misc_register failed rc=%d\n", rc);
		return rc;
	}
	pr_info("unisu_kmod: initialized (abi=%u minor=%d)\n",
		UNISU_ABI_VERSION, g_unisu_miscdev.minor);
	return 0;
}

static void __exit unisu_kmod_exit(void)
{
	misc_deregister(&g_unisu_miscdev);
	unisu_store_cleanup();
	pr_info("unisu_kmod: unloaded cleanly\n");
}

module_init(unisu_kmod_init);
module_exit(unisu_kmod_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Hi-Jiajun");
MODULE_DESCRIPTION("HarmonyOS NEXT Native Policy, 4-Mode HDC Session Gate, and Audit Module");

/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef UNISU_PUB_UAPI_H
#define UNISU_PUB_UAPI_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
#ifdef __linux__
#include <linux/types.h>
#else
typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef int32_t  __s32;
typedef uint64_t __u64;
typedef int64_t  __s64;
#endif
#endif

#define UNISU_ABI_VERSION          2U
#define UNISU_MIN_COMPAT_ABI       1U
#define UNISU_PRCTL_OPTION         0x554E5355U  /* "UNSU" - allowed by HarmonyOS seccomp */
#define UNISU_REBOOT_MAGIC1        0x554E4953U  /* "UNIS" - legacy / OOT compat */
#define UNISU_REBOOT_MAGIC2        0x484D4F53U  /* "HMOS" */

/* Authorized control-handle role bitmasks bound to anon_inode private_data */
#define UNISU_ROLE_NONE            0U
#define UNISU_ROLE_ROOT_CLI        (1U << 0)
#define UNISU_ROLE_SPAWN_DAEMON    (1U << 1)
#define UNISU_ROLE_MANAGER_APP     (1U << 2)
#define UNISU_ROLE_VALID_MASK      0x00000007U

/* HarmonyOS NWebSpawn UID verified on donor system image */
#define UNISU_NWEBSPAWN_UID        3081U

/* Output diagnostic/security flags returned in unisu_prctl_req.flags */
#define UNISU_PRCTL_OUT_CLOEXEC      (1ULL << 0)
#define UNISU_PRCTL_OUT_CTX_BOUND    (1ULL << 1)
#define UNISU_PRCTL_OUT_ANON_INODE   (1ULL << 2)
#define UNISU_PRCTL_OUT_IN_TREE_HOOK (1ULL << 3)

/* Default isolated SELinux privileged domain (never reuse u:r:init:s0) */
#define UNISU_DEFAULT_ROOT_DOMAIN  "u:r:unisu_root:s0"

/* Kernel module capability feature bits reported in unisu_info_resp.kmod_flags */
#define UNISU_KMOD_CAP_POLICY_RCU    (1U << 0)
#define UNISU_KMOD_CAP_HDC_4MODE     (1U << 1)
#define UNISU_KMOD_CAP_LSM_AUDIT     (1U << 2)
#define UNISU_KMOD_CAP_MOUNT_LIST      (1U << 3)
#define UNISU_KMOD_CAP_UNIKPM          (1U << 4)
#define UNISU_KMOD_CAP_PRCTL_ANON_FD   (1U << 5)
#define UNISU_KMOD_CAP_HAP_CMS_VERIFY    (1U << 6)
#define UNISU_KMOD_CAP_SEPOLICY_BRIDGE   (1U << 7)
#define UNISU_KMOD_CAP_HAP_CRYPTO_VERIFY (1U << 8)

/* Supercall commands passed as cmd in syscall(__NR_reboot, MAGIC1, MAGIC2, cmd, &frame) */
#define UNISU_CMD_PING_VERSION     0x00010000U
#define UNISU_CMD_GET_CTL_FD       0x00010001U
#define UNISU_CMD_ELEVATE_SELF     0x00010002U

#define UNISU_IOCTL_MAGIC          'U'
#define UNISU_MAX_BUNDLE_NAME      128U
#define UNISU_MAX_SELINUX_CTX      64U
#define UNISU_MAX_GROUPS           32U
#define UNISU_SHA256_BYTES         32U
#define UNISU_MAX_PATH_LEN         128U

/* Default runtime paths on HarmonyOS NEXT (/data/uniohos/) */
#define UNISU_DEFAULT_ROOT_DIR     "/data/uniohos/unisu"
#define UNISU_DEFAULT_MODULES_DIR  "/data/uniohos/modules"
#define UNISU_DEFAULT_BIN_PATH     "/data/uniohos/unisu/bin/unisu"
#define UNISU_DEFAULT_HDC_CONF     "/data/uniohos/unisu/config/hdc_mode.conf"
#define UNISU_DEFAULT_PROF_CONF    "/data/uniohos/unisu/config/profiles.conf"
#define UNISU_DEFAULT_HMAC_KEY     "/data/uniohos/unisu/config/.hmac.key"
#define UNISU_DEFAULT_BOOT_CNT     "/data/uniohos/unisu/boot_attempt"
#define UNISU_DEFAULT_SAFE_FLAG    "/data/uniohos/unisu/.safe_mode"
#define UNISU_STAGE_LIBS_MNT       "/system/lib64/unisu_stage"
#define UNISU_STAGE_LIBS_IMG       "/data/service/el1/public/unisu/stage_libs.erofs"
#define UNISU_STAGE_LIBS_MANIFEST  "/data/service/el1/public/unisu/stage_libs.manifest"
#define UNISU_MAX_MOUNT_TARGET     256U
#define UNISU_MAX_MOUNT_ENTRIES    256U
#define UNISU_MAX_KPM_EXTS         16U
#define UNISU_MAX_CMS_VERIFY_BYTES (256U * 1024U)
#define UNISU_SEPOL_MAX_NAME       48U
#define UNISU_SEPOL_MAX_RULES      256U

/* S2-A: Anti-stuffing .hap / CMS certificate binding verification flags */
#define UNISU_CERT_VERIFY_FLAG_BIND_MANAGER (1U << 0)
#define UNISU_CERT_VERIFY_FLAG_INPUT_IS_HAP (1U << 1)
#define UNISU_CERT_VERIFY_VALID_FLAGS_MASK  0x00000003U

/* S2-B: Safe in-kernel SELinux domain policy bridge commands & flags */
enum unisu_sepol_cmd {
    UNISU_SEPOL_CMD_GET_STATUS   = 0,
    UNISU_SEPOL_CMD_CHECK_DOMAIN = 1,
    UNISU_SEPOL_CMD_ADD_RULE     = 2,
    UNISU_SEPOL_CMD_DEL_RULE     = 3,
    UNISU_SEPOL_CMD_GET_RULE_AT  = 4,
    UNISU_SEPOL_CMD_QUERY_RULE   = 5,
    UNISU_SEPOL_CMD_MAX          = 5,
};

#define UNISU_SEPOL_RULE_NONE              0U
#define UNISU_SEPOL_RULE_ALLOW             1U
#define UNISU_SEPOL_RULE_DENY_GUARD        2U
#define UNISU_SEPOL_FLAG_REQUIRE_LIVE_CTX  (1U << 0)
#define UNISU_SEPOL_VALID_FLAGS_MASK       0x00000001U

#define UNISU_SEPOL_STATUS_RESOLVER_READY  (1U << 0)
#define UNISU_SEPOL_STATUS_UNISU_ROOT_LIVE (1U << 1)
#define UNISU_SEPOL_STATUS_QUERY_MATCHED   (1U << 2)

/* Four-dimensional App Profile flags */
#define UNISU_PROF_FLAG_ALLOW_SU           (1U << 0)
#define UNISU_PROF_FLAG_UNMOUNT_MODULES    (1U << 1)
#define UNISU_PROF_FLAG_CLEAR_SECCOMP      (1U << 2)
#define UNISU_PROF_FLAG_GLOBAL_MNT_NS      (1U << 3)
#define UNISU_PROF_FLAG_VERIFY_CERT_SHA256 (1U << 4)
#define UNISU_PROF_VALID_FLAGS_MASK        0x0000001FU

/* Full 64-bit Linux capability mask ((1ULL << 41) - 1, or ~0ULL for full set) */
#define UNISU_CAP_FULL_SET         0x000001FFFFFFFFFFULL

/* HarmonyOS AccessToken coordination modes */
enum unisu_token_mode {
    UNISU_TOKEN_KEEP_CALLER      = 0,
    UNISU_TOKEN_BIND_SYSTEM_CORE = 1,
    UNISU_TOKEN_BIND_CUSTOM      = 2,
    UNISU_TOKEN_MODE_MAX         = 2,
};

/* HDC Direct Root (equivalent to Android adb root / HarmonyOS hdc smode) modes */
enum unisu_hdc_mode {
    UNISU_HDC_MODE_OFF       = 0, /* Disabled: hdcd stays uid=2000 */
    UNISU_HDC_MODE_TTL       = 1, /* Time-limited: auto-expires via monotonic boottime */
    UNISU_HDC_MODE_BOOT      = 2, /* Active for current boot session only */
    UNISU_HDC_MODE_PERMANENT = 3, /* Permanently enabled (persisted across reboots) */
    UNISU_HDC_MODE_MAX       = 3,
};

/* Bidirectional frame exchanged via prctl(UNISU_PRCTL_OPTION, &req, ...) */
struct unisu_prctl_req {
    __u32 abi_version;     /* in: UNISU_ABI_VERSION; out: kernel ABI version */
    __u32 cmd;             /* in: UNISU_CMD_PING_VERSION / UNISU_CMD_GET_CTL_FD / UNISU_CMD_ELEVATE_SELF */
    __u32 requested_role;  /* in: UNISU_ROLE_* */
    __u32 granted_role;    /* out: effective role bound to anon_inode fd */
    __s32 status;          /* out: 0 on success, negative errno on failure */
    __s32 result_fd;       /* out: O_CLOEXEC anon_inode fd */
    __u64 flags;           /* in/out: reserved capability / diagnostic flags */
};

/* Bidirectional frame exchanged via TWA_RESUME on legacy sys_reboot supercall */
struct unisu_supercall_frame {
    __u32 abi_version;   /* in: UNISU_ABI_VERSION; out: kernel ABI version */
    __u32 handled;       /* out: set to 1 by unisu_kmod.ko when authorized */
    __s32 status;        /* out: 0 on success, negative errno on failure */
    __s32 result_fd;     /* out: anon_inode fd for UNISU_CMD_GET_CTL_FD */
    __u32 target_uid;    /* in: requested target uid for ELEVATE_SELF (0 = profile default) */
    __u32 flags;         /* in: reserved / mount-ns override hint */
    __u64 token_out;     /* out: effective 64-bit token or capability summary */
};

struct unisu_app_profile {
    __u32 version;
    __u32 app_uid;
    __u32 flags;
    __u32 target_uid;
    __u32 target_gid;
    __u32 ngroups;
    __u32 groups[UNISU_MAX_GROUPS];
    __u64 capabilities;
    __u32 token_mode;
    __u32 reserved0;
    __u64 custom_access_token_id;
    __u8  cert_sha256[UNISU_SHA256_BYTES];
    char  bundle_name[UNISU_MAX_BUNDLE_NAME];
    char  selinux_domain[UNISU_MAX_SELINUX_CTX];
};

struct unisu_info_resp {
    __u32 abi_version;
    __u32 kmod_flags;
    __u32 active_profile_count;
    __u32 audit_entry_count;
    __u32 hdc_mode;
    __u32 hdc_remaining_sessions;
    __u64 hdc_remaining_ms;
    __u32 manager_uid;
    __u32 safe_mode_active;
    char  su_bin_path[UNISU_MAX_PATH_LEN];
};

struct unisu_hdc_mode_req {
    __u32 mode;
    __u32 ttl_seconds;
    __u32 max_sessions;
    __u32 persist_flag;
};

struct unisu_bin_path_req {
    char path[UNISU_MAX_PATH_LEN];
};

struct unisu_audit_record {
    __u64 boottime_ns;
    __u32 caller_pid;
    __u32 caller_uid;
    __u32 target_uid;
    __s32 result_errno;
    char  comm[16];
    char  detail[48];
};

struct unisu_eval_req {
    __u32 caller_pid;
    __u32 caller_uid;
    __u32 is_hdc_daemon;                        /* 1=hdcd direct session, 0=explicit su client */
    __s32 decision_errno;                       /* out: 0 if authorized, -EACCES if denied */
    struct unisu_app_profile resolved_profile;  /* out: resolved 4D profile to apply */
};

enum unisu_mount_kind {
    UNISU_MNT_NONE        = 0,
    UNISU_MNT_BIND_FILE   = 1, /* Read-only single-file MS_BIND preserving sibling 64KB EROFS */
    UNISU_MNT_OVERLAY_DIR = 2, /* Read-only leaf-directory OverlayFS */
    UNISU_MNT_STAGE_EROFS = 3, /* Read-only loop-mounted EROFS library stage */
    UNISU_MNT_KIND_MAX    = 3,
};

struct unisu_mount_entry_req {
    __u32 index;                                /* in: 0-based index for GET_MOUNT_AT */
    __u32 total_count;                          /* out: total registered mounts */
    __u32 mount_kind;                           /* enum unisu_mount_kind */
    __u32 flags;                                /* reserved (0) */
    char  target_path[UNISU_MAX_MOUNT_TARGET];  /* leaf target path for MNT_DETACH auto-umount */
};

struct unisu_kpm_info_req {
    __u32 index;                                /* in: 0-based slot index */
    __u32 active_count;                         /* out: total registered UniKPM extensions */
    __u32 abi_version;                          /* out: extension ABI version */
    __u32 flags;                                /* out: extension capability flags */
    __u64 invoke_count;                         /* out: observed event counter */
    char  name[32];                             /* out: extension identifier */
    char  version[16];                          /* out: semantic version */
};

/* S2-A: Anti-stuffing Manager .hap / CMS DER verification & binding request */
struct unisu_cert_verify_req {
    __u32 abi_version;                          /* in: UNISU_ABI_VERSION */
    __u32 flags;                                /* in: UNISU_CERT_VERIFY_FLAG_* */
    __u32 target_uid;                           /* in: target app/manager UID */
    __u32 payload_len;                          /* in: 1..UNISU_MAX_CMS_VERIFY_BYTES */
    __u64 payload_ptr;                          /* in: user pointer to CMS DER or compact HAP */
    __s32 verify_errno;                         /* out: 0 on pass, negative errno on reject */
    __u32 cert_count;                           /* out: validated certificates in chain */
    __u32 signer_count;                         /* out: must be 1 on strict pass */
    __u32 hap_version;                          /* out: 0=raw CMS, 2=HAP v2, 3=HAP v3 */
    __u8  expected_sha256[UNISU_SHA256_BYTES];  /* in: optional expected leaf cert SHA-256 */
    __u8  extracted_sha256[UNISU_SHA256_BYTES]; /* out: extracted leaf cert SHA-256 */
};

/* S2-B: Safe KMI-clean SELinux domain & declarative policy registry bridge */
struct unisu_sepol_req {
    __u32 abi_version;                          /* in: UNISU_ABI_VERSION */
    __u32 cmd;                                  /* in: enum unisu_sepol_cmd */
    __u32 flags;                                /* in: UNISU_SEPOL_FLAG_* */
    __u32 rule_op;                              /* in/out: UNISU_SEPOL_RULE_* */
    __u32 index;                                /* in: 0-based rule index for GET_RULE_AT */
    __u32 total_rules;                          /* out: active kernel policy rules */
    __u32 resolved_secid;                       /* out: live kernel secid for checked domain */
    __u32 status_flags;                         /* out: UNISU_SEPOL_STATUS_* */
    char  src_domain[UNISU_MAX_SELINUX_CTX];    /* in/out: source domain or full u:r:* context */
    char  tgt_type[UNISU_MAX_SELINUX_CTX];      /* in/out: target SELinux type */
    char  tclass[UNISU_SEPOL_MAX_NAME];         /* in/out: object class (incl. HMOS classes) */
    char  perm[UNISU_SEPOL_MAX_NAME];           /* in/out: single permission token */
};

_Static_assert(sizeof(struct unisu_prctl_req) == 32, "unisu_prctl_req size drift");
_Static_assert(sizeof(struct unisu_supercall_frame) == 32, "unisu_supercall_frame size drift");
_Static_assert(sizeof(struct unisu_app_profile) == 400, "unisu_app_profile size drift");
_Static_assert(sizeof(struct unisu_info_resp) == 168, "unisu_info_resp size drift");
_Static_assert(sizeof(struct unisu_hdc_mode_req) == 16, "unisu_hdc_mode_req size drift");
_Static_assert(sizeof(struct unisu_audit_record) == 88, "unisu_audit_record size drift");
_Static_assert(sizeof(struct unisu_eval_req) == 416, "unisu_eval_req size drift");
_Static_assert(sizeof(struct unisu_mount_entry_req) == 272, "unisu_mount_entry_req size drift");
_Static_assert(sizeof(struct unisu_kpm_info_req) == 72, "unisu_kpm_info_req size drift");
_Static_assert(sizeof(struct unisu_cert_verify_req) == 104, "unisu_cert_verify_req size drift");
_Static_assert(sizeof(struct unisu_sepol_req) == 256, "unisu_sepol_req size drift");

#define UNISU_IOC_GET_INFO        _IOR(UNISU_IOCTL_MAGIC, 0x01, struct unisu_info_resp)
#define UNISU_IOC_SET_MANAGER     _IOW(UNISU_IOCTL_MAGIC, 0x02, struct unisu_app_profile)
#define UNISU_IOC_UPSERT_PROFILE  _IOW(UNISU_IOCTL_MAGIC, 0x03, struct unisu_app_profile)
#define UNISU_IOC_DELETE_PROFILE  _IOW(UNISU_IOCTL_MAGIC, 0x04, __u32)
#define UNISU_IOC_GET_PROFILE     _IOWR(UNISU_IOCTL_MAGIC, 0x05, struct unisu_app_profile)
#define UNISU_IOC_SET_HDC_MODE    _IOW(UNISU_IOCTL_MAGIC, 0x06, struct unisu_hdc_mode_req)
#define UNISU_IOC_POP_AUDIT       _IOR(UNISU_IOCTL_MAGIC, 0x07, struct unisu_audit_record)
#define UNISU_IOC_SET_SAFE_MODE   _IOW(UNISU_IOCTL_MAGIC, 0x08, __u32)
#define UNISU_IOC_SET_BIN_PATH    _IOW(UNISU_IOCTL_MAGIC, 0x09, struct unisu_bin_path_req)
#define UNISU_IOC_EVAL_SESSION    _IOWR(UNISU_IOCTL_MAGIC, 0x0A, struct unisu_eval_req)
#define UNISU_IOC_ADD_MOUNT_PATH  _IOW(UNISU_IOCTL_MAGIC, 0x0B, struct unisu_mount_entry_req)
#define UNISU_IOC_CLEAR_MOUNTS    _IO(UNISU_IOCTL_MAGIC, 0x0C)
#define UNISU_IOC_GET_MOUNT_AT    _IOWR(UNISU_IOCTL_MAGIC, 0x0D, struct unisu_mount_entry_req)
#define UNISU_IOC_GET_KPM_INFO       _IOWR(UNISU_IOCTL_MAGIC, 0x0E, struct unisu_kpm_info_req)
/* Reserved UAPI ioctl: unimplemented in-kernel (returns -EOPNOTSUPP); userspace detaches via GET_MOUNT_AT + umount2 */
#define UNISU_IOC_DETACH_SELF_MOUNTS  _IO(UNISU_IOCTL_MAGIC, 0x0F)
#define UNISU_IOC_DEL_MOUNT_PATH      _IOW(UNISU_IOCTL_MAGIC, 0x10, struct unisu_mount_entry_req)
#define UNISU_IOC_VERIFY_MANAGER_CERT _IOWR(UNISU_IOCTL_MAGIC, 0x11, struct unisu_cert_verify_req)
#define UNISU_IOC_SEPOLICY_OP         _IOWR(UNISU_IOCTL_MAGIC, 0x12, struct unisu_sepol_req)

#endif /* UNISU_PUB_UAPI_H */

/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef OMNISU_UAPI_H
#define OMNISU_UAPI_H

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

#define OMNISU_ABI_VERSION          2U
#define OMNISU_MIN_COMPAT_ABI       1U
#define OMNISU_PRCTL_OPTION         0x4F4D5355U  /* "OMSU" - allowed by HarmonyOS seccomp */
#define OMNISU_REBOOT_MAGIC1        0x4F4D4E49U  /* "OMNI" - legacy / OOT compat */
#define OMNISU_REBOOT_MAGIC2        0x484D4F53U  /* "HMOS" */

/* Authorized control-handle role bitmasks bound to anon_inode private_data */
#define OMNISU_ROLE_NONE            0U
#define OMNISU_ROLE_ROOT_CLI        (1U << 0)
#define OMNISU_ROLE_SPAWN_DAEMON    (1U << 1)
#define OMNISU_ROLE_MANAGER_APP     (1U << 2)
#define OMNISU_ROLE_VALID_MASK      0x00000007U

/* HarmonyOS NWebSpawn UID verified on donor system image */
#define OMNISU_NWEBSPAWN_UID        3081U

/* Output diagnostic/security flags returned in omnisu_prctl_req.flags */
#define OMNISU_PRCTL_OUT_CLOEXEC      (1ULL << 0)
#define OMNISU_PRCTL_OUT_CTX_BOUND    (1ULL << 1)
#define OMNISU_PRCTL_OUT_ANON_INODE   (1ULL << 2)
#define OMNISU_PRCTL_OUT_IN_TREE_HOOK (1ULL << 3)

/* Default isolated SELinux privileged domain (never reuse u:r:init:s0) */
#define OMNISU_DEFAULT_ROOT_DOMAIN  "u:r:omnisu_root:s0"

/* Kernel module capability feature bits reported in omnisu_info_resp.kmod_flags */
#define OMNISU_KMOD_CAP_POLICY_RCU    (1U << 0)
#define OMNISU_KMOD_CAP_HDC_4MODE     (1U << 1)
#define OMNISU_KMOD_CAP_LSM_AUDIT     (1U << 2)
#define OMNISU_KMOD_CAP_MOUNT_LIST      (1U << 3)
#define OMNISU_KMOD_CAP_OMNIKPM          (1U << 4)
#define OMNISU_KMOD_CAP_PRCTL_ANON_FD   (1U << 5)
#define OMNISU_KMOD_CAP_HAP_CMS_VERIFY     (1U << 6)
#define OMNISU_KMOD_CAP_SEPOLICY_BRIDGE    (1U << 7)
#define OMNISU_KMOD_CAP_HAP_CRYPTO_VERIFY  (1U << 8)
#define OMNISU_KMOD_CAP_NS_ISOLATION       (1U << 9)
/* Reserved capability bit (0 by default): Android container / container namespace whitelist */
#define OMNISU_KMOD_CAP_CONTAINER_NS_ALLOW (1U << 10)

/* Supercall commands passed as cmd in syscall(__NR_reboot, MAGIC1, MAGIC2, cmd, &frame) */
#define OMNISU_CMD_PING_VERSION     0x00010000U
#define OMNISU_CMD_GET_CTL_FD       0x00010001U
#define OMNISU_CMD_ELEVATE_SELF     0x00010002U

#define OMNISU_IOCTL_MAGIC         'O'
#define OMNISU_MAX_BUNDLE_NAME      128U
#define OMNISU_MAX_SELINUX_CTX      64U
#define OMNISU_MAX_GROUPS           32U
#define OMNISU_SHA256_BYTES         32U
#define OMNISU_MAX_PATH_LEN         128U

/* Default runtime paths on HarmonyOS NEXT (/data/omnisu/) */
#define OMNISU_DEFAULT_ROOT_DIR     "/data/omnisu"
#define OMNISU_DEFAULT_MODULES_DIR  "/data/omnisu/modules"
#define OMNISU_DEFAULT_BIN_PATH     "/data/omnisu/bin/omnisu"
#define OMNISU_DEFAULT_HDC_CONF     "/data/omnisu/config/hdc_mode.conf"
#define OMNISU_DEFAULT_PROF_CONF    "/data/omnisu/config/profiles.conf"
#define OMNISU_DEFAULT_HMAC_KEY     "/data/omnisu/config/.hmac.key"
#define OMNISU_DEFAULT_BOOT_CNT     "/data/omnisu/boot_attempt"
#define OMNISU_DEFAULT_SAFE_FLAG    "/data/omnisu/.safe_mode"
#define OMNISU_STAGE_LIBS_MNT       "/system/lib64/omnisu_stage"
#define OMNISU_STAGE_LIBS_IMG       "/data/service/el1/public/omnisu/stage_libs.erofs"
#define OMNISU_STAGE_LIBS_MANIFEST  "/data/service/el1/public/omnisu/stage_libs.manifest"
#define OMNISU_MAX_MOUNT_TARGET     256U
#define OMNISU_MAX_MOUNT_ENTRIES    256U
#define OMNISU_MAX_KPM_EXTS         16U
#define OMNISU_MAX_CMS_VERIFY_BYTES (256U * 1024U)
#define OMNISU_SEPOL_MAX_NAME       48U
#define OMNISU_SEPOL_MAX_RULES      256U

/* S2-A: Anti-stuffing .hap / CMS certificate binding verification flags */
#define OMNISU_CERT_VERIFY_FLAG_BIND_MANAGER (1U << 0)
#define OMNISU_CERT_VERIFY_FLAG_INPUT_IS_HAP (1U << 1)
#define OMNISU_CERT_VERIFY_VALID_FLAGS_MASK  0x00000003U

/* S2-B: Safe in-kernel SELinux domain policy bridge commands & flags */
enum omnisu_sepol_cmd {
    OMNISU_SEPOL_CMD_GET_STATUS   = 0,
    OMNISU_SEPOL_CMD_CHECK_DOMAIN = 1,
    OMNISU_SEPOL_CMD_ADD_RULE     = 2,
    OMNISU_SEPOL_CMD_DEL_RULE     = 3,
    OMNISU_SEPOL_CMD_GET_RULE_AT  = 4,
    OMNISU_SEPOL_CMD_QUERY_RULE   = 5,
    OMNISU_SEPOL_CMD_MAX          = 5,
};

#define OMNISU_SEPOL_RULE_NONE              0U
#define OMNISU_SEPOL_RULE_ALLOW             1U
#define OMNISU_SEPOL_RULE_DENY_GUARD        2U
#define OMNISU_SEPOL_FLAG_REQUIRE_LIVE_CTX  (1U << 0)
#define OMNISU_SEPOL_VALID_FLAGS_MASK       0x00000001U

#define OMNISU_SEPOL_STATUS_RESOLVER_READY  (1U << 0)
#define OMNISU_SEPOL_STATUS_OMNISU_ROOT_LIVE (1U << 1)
#define OMNISU_SEPOL_STATUS_QUERY_MATCHED   (1U << 2)

/* Four-dimensional App Profile flags */
#define OMNISU_PROF_FLAG_ALLOW_SU           (1U << 0)
#define OMNISU_PROF_FLAG_UNMOUNT_MODULES    (1U << 1)
#define OMNISU_PROF_FLAG_CLEAR_SECCOMP      (1U << 2)
#define OMNISU_PROF_FLAG_GLOBAL_MNT_NS      (1U << 3)
#define OMNISU_PROF_FLAG_VERIFY_CERT_SHA256 (1U << 4)
#define OMNISU_PROF_VALID_FLAGS_MASK        0x0000001FU
/* Reserved (disabled by default): container namespace opt-in fails closed (-EOPNOTSUPP) */
#define OMNISU_PROF_FLAG_CONTAINER_NS_ALLOW (1U << 5)

/*
 * Reserved extension: Android container / Linux container namespace whitelist (default OFF).
 * By default, OmniSU enforces 100% Fail-Closed stealth against all non-host
 * user/pid namespaces so Android container stays strictly non-root (service.adb.root=0).
 */
#define OMNISU_NS_WHITELIST_ABI_V1          1U
#define OMNISU_NS_FEATURE_DISABLED          0U
#define OMNISU_NS_FLAG_MATCH_USER_NS        (1U << 0)
#define OMNISU_NS_FLAG_MATCH_PID_NS         (1U << 1)
#define OMNISU_NS_FLAG_MATCH_MNT_NS         (1U << 2)
#define OMNISU_NS_FLAG_MATCH_CONTAINER_UID  (1U << 3)
#define OMNISU_NS_FLAG_VALID_MASK           0x0000000FU
#define OMNISU_NS_MAX_CONTAINER_TAG         32U
#define OMNISU_NS_MAX_RULES                 32U

enum omnisu_ns_policy_cmd {
    OMNISU_NS_CMD_GET_STATUS  = 0,
    OMNISU_NS_CMD_ADD_RULE    = 1,
    OMNISU_NS_CMD_DEL_RULE    = 2,
    OMNISU_NS_CMD_QUERY_RULE  = 3,
    OMNISU_NS_CMD_CLEAR_RULES = 4,
    OMNISU_NS_CMD_MAX         = 4,
};

/* Full 64-bit Linux capability mask ((1ULL << 41) - 1, or ~0ULL for full set) */
#define OMNISU_CAP_FULL_SET         0x000001FFFFFFFFFFULL

/* HarmonyOS AccessToken coordination modes */
enum omnisu_token_mode {
    OMNISU_TOKEN_KEEP_CALLER      = 0,
    OMNISU_TOKEN_BIND_SYSTEM_CORE = 1,
    OMNISU_TOKEN_BIND_CUSTOM      = 2,
    OMNISU_TOKEN_MODE_MAX         = 2,
};

/* HDC Direct Root (equivalent to Android adb root / HarmonyOS hdc smode) modes */
enum omnisu_hdc_mode {
    OMNISU_HDC_MODE_OFF       = 0, /* Disabled: hdcd stays uid=2000 */
    OMNISU_HDC_MODE_TTL       = 1, /* Time-limited: auto-expires via monotonic boottime */
    OMNISU_HDC_MODE_BOOT      = 2, /* Active for current boot session only */
    OMNISU_HDC_MODE_PERMANENT = 3, /* Permanently enabled (persisted across reboots) */
    OMNISU_HDC_MODE_MAX       = 3,
};

/* Bidirectional frame exchanged via prctl(OMNISU_PRCTL_OPTION, &req, ...) */
struct omnisu_prctl_req {
    __u32 abi_version;     /* in: OMNISU_ABI_VERSION; out: kernel ABI version */
    __u32 cmd;             /* in: OMNISU_CMD_PING_VERSION / OMNISU_CMD_GET_CTL_FD / OMNISU_CMD_ELEVATE_SELF */
    __u32 requested_role;  /* in: OMNISU_ROLE_* */
    __u32 granted_role;    /* out: effective role bound to anon_inode fd */
    __s32 status;          /* out: 0 on success, negative errno on failure */
    __s32 result_fd;       /* out: O_CLOEXEC anon_inode fd */
    __u64 flags;           /* in/out: reserved capability / diagnostic flags */
};

/* Bidirectional frame exchanged via TWA_RESUME on legacy sys_reboot supercall */
struct omnisu_supercall_frame {
    __u32 abi_version;   /* in: OMNISU_ABI_VERSION; out: kernel ABI version */
    __u32 handled;       /* out: set to 1 by omnisu.ko when authorized */
    __s32 status;        /* out: 0 on success, negative errno on failure */
    __s32 result_fd;     /* out: anon_inode fd for OMNISU_CMD_GET_CTL_FD */
    __u32 target_uid;    /* in: requested target uid for ELEVATE_SELF (0 = profile default) */
    __u32 flags;         /* in: reserved / mount-ns override hint */
    __u64 token_out;     /* out: effective 64-bit token or capability summary */
};

struct omnisu_app_profile {
    __u32 version;
    __u32 app_uid;
    __u32 flags;
    __u32 target_uid;
    __u32 target_gid;
    __u32 ngroups;
    __u32 groups[OMNISU_MAX_GROUPS];
    __u64 capabilities;
    __u32 token_mode;
    __u32 ns_scope_id; /* 0 = host ns only; non-zero reserved for Android container ns whitelist (-EOPNOTSUPP) */
    __u64 custom_access_token_id;
    __u8  cert_sha256[OMNISU_SHA256_BYTES];
    char  bundle_name[OMNISU_MAX_BUNDLE_NAME];
    char  selinux_domain[OMNISU_MAX_SELINUX_CTX];
};

struct omnisu_info_resp {
    __u32 abi_version;
    __u32 kmod_flags;
    __u32 active_profile_count;
    __u32 audit_entry_count;
    __u32 hdc_mode;
    __u32 hdc_remaining_sessions;
    __u64 hdc_remaining_ms;
    __u32 manager_uid;
    __u32 safe_mode_active;
    char  su_bin_path[OMNISU_MAX_PATH_LEN];
};

struct omnisu_hdc_mode_req {
    __u32 mode;
    __u32 ttl_seconds;
    __u32 max_sessions;
    __u32 persist_flag;
};

struct omnisu_bin_path_req {
    char path[OMNISU_MAX_PATH_LEN];
};

struct omnisu_audit_record {
    __u64 boottime_ns;
    __u32 caller_pid;
    __u32 caller_uid;
    __u32 target_uid;
    __s32 result_errno;
    char  comm[16];
    char  detail[48];
};

struct omnisu_eval_req {
    __u32 caller_pid;
    __u32 caller_uid;
    __u32 is_hdc_daemon;                        /* 1=hdcd direct session, 0=explicit su client */
    __s32 decision_errno;                       /* out: 0 if authorized, -EACCES if denied */
    struct omnisu_app_profile resolved_profile;  /* out: resolved 4D profile to apply */
};

enum omnisu_mount_kind {
    OMNISU_MNT_NONE        = 0,
    OMNISU_MNT_BIND_FILE   = 1, /* Read-only single-file MS_BIND preserving sibling 64KB EROFS */
    OMNISU_MNT_OVERLAY_DIR = 2, /* Read-only leaf-directory OverlayFS */
    OMNISU_MNT_STAGE_EROFS = 3, /* Read-only loop-mounted EROFS library stage */
    OMNISU_MNT_KIND_MAX    = 3,
};

struct omnisu_mount_entry_req {
    __u32 index;                                /* in: 0-based index for GET_MOUNT_AT */
    __u32 total_count;                          /* out: total registered mounts */
    __u32 mount_kind;                           /* enum omnisu_mount_kind */
    __u32 flags;                                /* reserved (0) */
    char  target_path[OMNISU_MAX_MOUNT_TARGET];  /* leaf target path for MNT_DETACH auto-umount */
};

struct omnisu_kpm_info_req {
    __u32 index;                                /* in: 0-based slot index */
    __u32 active_count;                         /* out: total registered OmniKPM extensions */
    __u32 abi_version;                          /* out: extension ABI version */
    __u32 flags;                                /* out: extension capability flags */
    __u64 invoke_count;                         /* out: observed event counter */
    char  name[32];                             /* out: extension identifier */
    char  version[16];                          /* out: semantic version */
};

/* S2-A: Anti-stuffing Manager .hap / CMS DER verification & binding request */
struct omnisu_cert_verify_req {
    __u32 abi_version;                          /* in: OMNISU_ABI_VERSION */
    __u32 flags;                                /* in: OMNISU_CERT_VERIFY_FLAG_* */
    __u32 target_uid;                           /* in: target app/manager UID */
    __u32 payload_len;                          /* in: 1..OMNISU_MAX_CMS_VERIFY_BYTES */
    __u64 payload_ptr;                          /* in: user pointer to CMS DER or compact HAP */
    __s32 verify_errno;                         /* out: 0 on pass, negative errno on reject */
    __u32 cert_count;                           /* out: validated certificates in chain */
    __u32 signer_count;                         /* out: must be 1 on strict pass */
    __u32 hap_version;                          /* out: 0=raw CMS, 2=HAP v2, 3=HAP v3 */
    __u8  expected_sha256[OMNISU_SHA256_BYTES];  /* in: optional expected leaf cert SHA-256 */
    __u8  extracted_sha256[OMNISU_SHA256_BYTES]; /* out: extracted leaf cert SHA-256 */
};

/* S2-B: Safe KMI-clean SELinux domain & declarative policy registry bridge */
struct omnisu_sepol_req {
    __u32 abi_version;                          /* in: OMNISU_ABI_VERSION */
    __u32 cmd;                                  /* in: enum omnisu_sepol_cmd */
    __u32 flags;                                /* in: OMNISU_SEPOL_FLAG_* */
    __u32 rule_op;                              /* in/out: OMNISU_SEPOL_RULE_* */
    __u32 index;                                /* in: 0-based rule index for GET_RULE_AT */
    __u32 total_rules;                          /* out: active kernel policy rules */
    __u32 resolved_secid;                       /* out: live kernel secid for checked domain */
    __u32 status_flags;                         /* out: OMNISU_SEPOL_STATUS_* */
    char  src_domain[OMNISU_MAX_SELINUX_CTX];    /* in/out: source domain or full u:r:* context */
    char  tgt_type[OMNISU_MAX_SELINUX_CTX];      /* in/out: target SELinux type */
    char  tclass[OMNISU_SEPOL_MAX_NAME];         /* in/out: object class (incl. HMOS classes) */
    char  perm[OMNISU_SEPOL_MAX_NAME];           /* in/out: single permission token */
};

/* Reserved future Android container / container namespace whitelist tuple (default OFF, fail-closed) */
struct omnisu_ns_whitelist_entry {
    __u32 version;                                    /* OMNISU_NS_WHITELIST_ABI_V1 */
    __u32 flags;                                      /* OMNISU_NS_FLAG_MATCH_* bitmask */
    __u32 user_ns_inum;                               /* Target container user_ns inode */
    __u32 pid_ns_inum;                                /* Target container pid_ns inode */
    __u32 mnt_ns_inum;                                /* Target container mnt_ns inode */
    __u32 container_uid;                              /* Target UID inside container */
    __u32 host_mapped_uid;                            /* Host-side mapped kuid */
    __u32 reserved0;                                  /* Must be 0 */
    char  container_tag[OMNISU_NS_MAX_CONTAINER_TAG]; /* e.g. "android-container", NUL-terminated */
};

struct omnisu_ns_policy_req {
    __u32 abi_version;                                /* in: OMNISU_ABI_VERSION */
    __u32 cmd;                                        /* in: enum omnisu_ns_policy_cmd */
    __u32 flags;                                      /* in: reserved (must be 0) */
    __u32 feature_enabled;                            /* out: 0 = disabled (Android container pure non-root) */
    __u32 active_rule_count;                          /* out: 0 when disabled */
    __u32 host_user_ns_inum;                          /* out: host init_user_ns inum */
    __u32 host_pid_ns_inum;                           /* out: host init_pid_ns inum */
    __u32 reserved0;                                  /* in/out: must be 0 */
    __u64 rejected_non_host_count;                    /* out: stealth-denied non-host ns attempts */
    struct omnisu_ns_whitelist_entry entry;           /* in/out: reserved whitelist tuple */
};

_Static_assert(sizeof(struct omnisu_prctl_req) == 32, "omnisu_prctl_req size drift");
_Static_assert(sizeof(struct omnisu_supercall_frame) == 32, "omnisu_supercall_frame size drift");
_Static_assert(sizeof(struct omnisu_app_profile) == 400, "omnisu_app_profile size drift");
_Static_assert(sizeof(struct omnisu_info_resp) == 168, "omnisu_info_resp size drift");
_Static_assert(sizeof(struct omnisu_hdc_mode_req) == 16, "omnisu_hdc_mode_req size drift");
_Static_assert(sizeof(struct omnisu_audit_record) == 88, "omnisu_audit_record size drift");
_Static_assert(sizeof(struct omnisu_eval_req) == 416, "omnisu_eval_req size drift");
_Static_assert(sizeof(struct omnisu_mount_entry_req) == 272, "omnisu_mount_entry_req size drift");
_Static_assert(sizeof(struct omnisu_kpm_info_req) == 72, "omnisu_kpm_info_req size drift");
_Static_assert(sizeof(struct omnisu_cert_verify_req) == 104, "omnisu_cert_verify_req size drift");
_Static_assert(sizeof(struct omnisu_sepol_req) == 256, "omnisu_sepol_req size drift");
_Static_assert(sizeof(struct omnisu_ns_whitelist_entry) == 64, "omnisu_ns_whitelist_entry size drift");
_Static_assert(sizeof(struct omnisu_ns_policy_req) == 104, "omnisu_ns_policy_req size drift");

#define OMNISU_IOC_GET_INFO        _IOR(OMNISU_IOCTL_MAGIC, 0x01, struct omnisu_info_resp)
#define OMNISU_IOC_SET_MANAGER     _IOW(OMNISU_IOCTL_MAGIC, 0x02, struct omnisu_app_profile)
#define OMNISU_IOC_UPSERT_PROFILE  _IOW(OMNISU_IOCTL_MAGIC, 0x03, struct omnisu_app_profile)
#define OMNISU_IOC_DELETE_PROFILE  _IOW(OMNISU_IOCTL_MAGIC, 0x04, __u32)
#define OMNISU_IOC_GET_PROFILE     _IOWR(OMNISU_IOCTL_MAGIC, 0x05, struct omnisu_app_profile)
#define OMNISU_IOC_SET_HDC_MODE    _IOW(OMNISU_IOCTL_MAGIC, 0x06, struct omnisu_hdc_mode_req)
#define OMNISU_IOC_POP_AUDIT       _IOR(OMNISU_IOCTL_MAGIC, 0x07, struct omnisu_audit_record)
#define OMNISU_IOC_SET_SAFE_MODE   _IOW(OMNISU_IOCTL_MAGIC, 0x08, __u32)
#define OMNISU_IOC_SET_BIN_PATH    _IOW(OMNISU_IOCTL_MAGIC, 0x09, struct omnisu_bin_path_req)
#define OMNISU_IOC_EVAL_SESSION    _IOWR(OMNISU_IOCTL_MAGIC, 0x0A, struct omnisu_eval_req)
#define OMNISU_IOC_ADD_MOUNT_PATH  _IOW(OMNISU_IOCTL_MAGIC, 0x0B, struct omnisu_mount_entry_req)
#define OMNISU_IOC_CLEAR_MOUNTS    _IO(OMNISU_IOCTL_MAGIC, 0x0C)
#define OMNISU_IOC_GET_MOUNT_AT    _IOWR(OMNISU_IOCTL_MAGIC, 0x0D, struct omnisu_mount_entry_req)
#define OMNISU_IOC_GET_KPM_INFO       _IOWR(OMNISU_IOCTL_MAGIC, 0x0E, struct omnisu_kpm_info_req)
/* Reserved UAPI ioctl: unimplemented in-kernel (returns -EOPNOTSUPP); userspace detaches via GET_MOUNT_AT + umount2 */
#define OMNISU_IOC_DETACH_SELF_MOUNTS  _IO(OMNISU_IOCTL_MAGIC, 0x0F)
#define OMNISU_IOC_DEL_MOUNT_PATH      _IOW(OMNISU_IOCTL_MAGIC, 0x10, struct omnisu_mount_entry_req)
#define OMNISU_IOC_VERIFY_MANAGER_CERT _IOWR(OMNISU_IOCTL_MAGIC, 0x11, struct omnisu_cert_verify_req)
#define OMNISU_IOC_SEPOLICY_OP         _IOWR(OMNISU_IOCTL_MAGIC, 0x12, struct omnisu_sepol_req)
#define OMNISU_IOC_NS_POLICY_OP        _IOWR(OMNISU_IOCTL_MAGIC, 0x13, struct omnisu_ns_policy_req)

#endif /* OMNISU_UAPI_H */

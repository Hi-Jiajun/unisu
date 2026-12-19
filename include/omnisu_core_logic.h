/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * omnisu_core_logic.h - Portable, deterministic validation and state-machine
 * primitives shared between omnisu.ko and host 3-mode sanitizer tests.
 */
#ifndef OMNISU_CORE_LOGIC_H
#define OMNISU_CORE_LOGIC_H

#include "omnisu_uapi.h"

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/string.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#endif

#define OMNISU_AUDIT_RING_CAP      64U
#define OMNISU_MAX_PROFILES        1024U
#define OMNISU_NSEC_PER_SEC        1000000000ULL
#define OMNISU_NSEC_PER_MSEC       1000000ULL
#define OMNISU_HDC_INFINITE_MS     (~0ULL)
#define OMNISU_SHELL_UID           2000U

struct omnisu_hdc_state {
    __u32 mode;               /* enum omnisu_hdc_mode */
    __u32 quota_enabled;      /* 1 if max_sessions > 0 was configured */
    __u32 remaining_sessions; /* Remaining session quota when quota_enabled == 1 */
    __u64 deadline_ns;        /* Monotonic boottime deadline for OMNISU_HDC_MODE_TTL */
};

struct omnisu_audit_ring {
    struct omnisu_audit_record slots[OMNISU_AUDIT_RING_CAP];
    __u32 head;
    __u32 count;
    __u64 head_seq; /* Monotonic sequence number of slots[head] */
};

static inline bool omnisu_str_is_terminated(const char *buf, size_t cap)
{
    size_t i;

    if (!buf || cap == 0U)
        return false;
    for (i = 0U; i < cap; i++) {
        if (buf[i] == '\0')
            return true;
    }
    return false;
}

static inline int omnisu_validate_profile(const struct omnisu_app_profile *prof)
{
    if (!prof)
        return -EINVAL;
    if (prof->version < OMNISU_MIN_COMPAT_ABI || prof->version > OMNISU_ABI_VERSION)
        return -EINVAL;
    if ((prof->flags & OMNISU_PROF_FLAG_CONTAINER_NS_ALLOW) != 0U || prof->ns_scope_id != 0U)
        return -EOPNOTSUPP;
    if ((prof->flags & ~OMNISU_PROF_VALID_FLAGS_MASK) != 0U)
        return -EINVAL;
    if (prof->ngroups > OMNISU_MAX_GROUPS)
        return -EINVAL;
    if (prof->token_mode > OMNISU_TOKEN_MODE_MAX)
        return -EINVAL;
    if (!omnisu_str_is_terminated(prof->bundle_name, OMNISU_MAX_BUNDLE_NAME))
        return -EINVAL;
    if (!omnisu_str_is_terminated(prof->selinux_domain, OMNISU_MAX_SELINUX_CTX))
        return -EINVAL;
    if (prof->selinux_domain[0] != '\0') {
        /* Require canonical SELinux context prefix "u:r:" when non-empty */
        if (strncmp(prof->selinux_domain, "u:r:", 4U) != 0)
            return -EINVAL;
    }
    return 0;
}

static inline int omnisu_validate_bin_path(const char *path, size_t cap)
{
    if (!omnisu_str_is_terminated(path, cap))
        return -EINVAL;
    if (path[0] != '/' || path[1] == '\0')
        return -EINVAL;
    if (strstr(path, "..") != NULL)
        return -EINVAL;
    return 0;
}

/*
 * Enforce EROFS 64KB PTE_CONT preservation redline:
 * 1) Reject root ("/") and top-level partition roots ("/system", "/vendor",
 *    "/sys_prod", "/chip_prod", "/data", "/proc", "/sys", "/dev").
 * 2) For OMNISU_MNT_OVERLAY_DIR, also reject Tier-0 64KB-aligned hot library
 *    and binary directories (e.g. "/system/lib64", "/system/bin", "/vendor/lib64")
 *    while allowing deeper leaf subdirectories ("/system/lib64/appspawn/common",
 *    "/system/lib64/omnisu_stage", "/system/fonts") and single-file MS_BIND.
 */
static inline int omnisu_validate_mount_target(const char *path, size_t cap, __u32 kind)
{
    static const char *const allowed_prefixes[] = {
        "/system/",
        "/vendor/",
        "/sys_prod/",
        "/chip_prod/",
        "/eng_system/",
    };
    static const char *const tier0_no_overlay_dirs[] = {
        "/system/lib64",
        "/system/lib64/platformsdk",
        "/system/lib64/chipset-sdk",
        "/system/lib64/chipset-pub-sdk",
        "/system/lib64/ndk",
        "/system/lib64/module",
        "/system/bin",
        "/vendor/lib64",
        "/vendor/lib64/chipsetsdk",
        "/vendor/bin",
        "/sys_prod/lib64",
        "/chip_prod/lib64",
    };
    size_t len;
    size_t i;
    bool prefix_ok = false;

    if (kind == OMNISU_MNT_NONE || kind > OMNISU_MNT_KIND_MAX)
        return -EINVAL;
    if (!omnisu_str_is_terminated(path, cap))
        return -EINVAL;
    len = strlen(path);
    if (len < 9U || path[0] != '/')
        return -EINVAL;
    if (len > 1U && path[len - 1U] == '/')
        return -EINVAL;
    if (strstr(path, "..") != NULL || strstr(path, "//") != NULL)
        return -EINVAL;

    for (i = 0U; i < sizeof(allowed_prefixes) / sizeof(allowed_prefixes[0]); i++) {
        size_t plen = strlen(allowed_prefixes[i]);
        if (strncmp(path, allowed_prefixes[i], plen) == 0 && path[plen] != '\0') {
            prefix_ok = true;
            break;
        }
    }
    if (!prefix_ok)
        return -EINVAL;

    if (kind == OMNISU_MNT_OVERLAY_DIR) {
        for (i = 0U; i < sizeof(tier0_no_overlay_dirs) / sizeof(tier0_no_overlay_dirs[0]); i++) {
            if (strcmp(path, tier0_no_overlay_dirs[i]) == 0)
                return -EPERM;
        }
    } else if (kind == OMNISU_MNT_STAGE_EROFS) {
        size_t slen = strlen(OMNISU_STAGE_LIBS_MNT);
        if (strcmp(path, OMNISU_STAGE_LIBS_MNT) != 0 &&
            !(strncmp(path, OMNISU_STAGE_LIBS_MNT, slen) == 0 && path[slen] == '/'))
            return -EPERM;
    }
    return 0;
}

/* Safe bounded OverlayFS lowerdir= option builder with .replace masking & zero underflow */
static inline int omnisu_build_overlay_lowerdir(char *out, size_t cap,
                                               const char *const *mod_dirs, size_t mod_count,
                                               const char *real_target, bool has_replace)
{
    size_t off = 0U;
    size_t i;
    size_t need;

    if (!out || cap < 16U || !mod_dirs || mod_count == 0U)
        return -EINVAL;
    if (!has_replace && (!real_target || real_target[0] != '/'))
        return -EINVAL;

    memcpy(out, "lowerdir=", 9U);
    off = 9U;
    out[off] = '\0';

    for (i = 0U; i < mod_count; i++) {
        size_t mlen;
        if (!mod_dirs[i] || mod_dirs[i][0] == '\0')
            continue;
        mlen = strlen(mod_dirs[i]);
        need = mlen + ((off > 9U) ? 1U : 0U);
        if (need >= cap - off)
            return -ENAMETOOLONG;
        if (off > 9U)
            out[off++] = ':';
        memcpy(out + off, mod_dirs[i], mlen);
        off += mlen;
        out[off] = '\0';
    }
    if (off == 9U)
        return -ENOENT;

    if (!has_replace) {
        size_t rlen = strlen(real_target);
        if (rlen + 1U >= cap - off)
            return -ENAMETOOLONG;
        out[off++] = ':';
        memcpy(out + off, real_target, rlen);
        off += rlen;
        out[off] = '\0';
    }
    return 0;
}

/* Shared persisted configuration records (single source of truth for omnisu CLI & Manager N-API) */
#define OMNISU_PERSIST_HDC_MAGIC   0x4F4D535548444332ULL /* "OMSUHDC2" */
#define OMNISU_PERSIST_PROF_MAGIC  0x4F4D535550524632ULL /* "OMSUPRF2" */
#define OMNISU_MAX_PERSIST_PROFS   OMNISU_MAX_PROFILES

struct omnisu_persisted_hdc_v2 {
    __u64 magic;
    __u32 version;            /* Always OMNISU_ABI_VERSION (2U) */
    __u32 permanent_enabled;  /* 1 only when OMNISU_HDC_MODE_PERMANENT is active */
    __u8  hmac_sha256[32];    /* RFC 2104 HMAC-SHA256 over bytes [0..16) */
};

struct omnisu_persisted_profiles_hdr {
    __u64 magic;
    __u32 version;            /* Always OMNISU_ABI_VERSION (2U) */
    __u32 count;              /* 0..OMNISU_MAX_PERSIST_PROFS */
    __u8  hmac_sha256[32];    /* HMAC-SHA256 over [0..16) + count * sizeof(omnisu_app_profile) */
};

_Static_assert(sizeof(struct omnisu_persisted_hdc_v2) == 48, "omnisu_persisted_hdc_v2 size drift");
_Static_assert(sizeof(struct omnisu_persisted_profiles_hdr) == 48, "omnisu_persisted_profiles_hdr size drift");

/* Anti-bootloop threshold: >= 2 consecutive unfinished boot attempts triggers Safe Mode */
#define OMNISU_BOOTLOOP_FUSE_THRESHOLD 2U

static inline bool omnisu_should_trigger_boot_fuse(__u32 prev_attempts, bool manual_safe_flag)
{
    if (manual_safe_flag)
        return true;
    return (prev_attempts + 1U) >= OMNISU_BOOTLOOP_FUSE_THRESHOLD;
}

/* Must be called under external spinlock/mutex */
static inline int omnisu_hdc_apply_req_locked(struct omnisu_hdc_state *st,
                                             const struct omnisu_hdc_mode_req *req,
                                             __u64 now_ns)
{
    if (!st || !req)
        return -EINVAL;
    if (req->mode > OMNISU_HDC_MODE_MAX)
        return -EINVAL;

    if (req->mode == OMNISU_HDC_MODE_OFF) {
        st->mode = OMNISU_HDC_MODE_OFF;
        st->quota_enabled = 0U;
        st->remaining_sessions = 0U;
        st->deadline_ns = 0ULL;
        return 0;
    }

    if (req->mode == OMNISU_HDC_MODE_TTL) {
        if (req->ttl_seconds == 0U || req->ttl_seconds > 31536000U)
            return -EINVAL;
        st->deadline_ns = now_ns + (__u64)req->ttl_seconds * OMNISU_NSEC_PER_SEC;
    } else {
        st->deadline_ns = ~0ULL;
    }

    st->mode = req->mode;
    if (req->max_sessions > 0U) {
        st->quota_enabled = 1U;
        st->remaining_sessions = req->max_sessions;
    } else {
        st->quota_enabled = 0U;
        st->remaining_sessions = 0U;
    }
    return 0;
}

/* Query active status and optionally auto-transition expired TTL to OFF */
static inline bool omnisu_hdc_query_locked(struct omnisu_hdc_state *st,
                                          __u64 now_ns,
                                          __u32 *out_mode,
                                          __u32 *out_rem_sessions,
                                          __u64 *out_rem_ms)
{
    bool active = false;

    if (!st)
        return false;

    if (st->mode == OMNISU_HDC_MODE_TTL && now_ns >= st->deadline_ns) {
        st->mode = OMNISU_HDC_MODE_OFF;
        st->quota_enabled = 0U;
        st->remaining_sessions = 0U;
        st->deadline_ns = 0ULL;
    }
    if (st->mode != OMNISU_HDC_MODE_OFF && st->quota_enabled && st->remaining_sessions == 0U) {
        st->mode = OMNISU_HDC_MODE_OFF;
        st->quota_enabled = 0U;
        st->deadline_ns = 0ULL;
    }

    active = (st->mode != OMNISU_HDC_MODE_OFF);
    if (out_mode)
        *out_mode = st->mode;
    if (out_rem_sessions)
        *out_rem_sessions = st->quota_enabled ? st->remaining_sessions : 0U;
    if (out_rem_ms) {
        if (!active)
            *out_rem_ms = 0ULL;
        else if (st->mode == OMNISU_HDC_MODE_TTL)
            *out_rem_ms = (st->deadline_ns - now_ns) / OMNISU_NSEC_PER_MSEC;
        else
            *out_rem_ms = OMNISU_HDC_INFINITE_MS;
    }
    return active;
}

/* Try to consume one HDC Direct Root session under lock */
static inline bool omnisu_hdc_try_consume_locked(struct omnisu_hdc_state *st,
                                                __u64 now_ns)
{
    if (!omnisu_hdc_query_locked(st, now_ns, NULL, NULL, NULL))
        return false;

    if (st->quota_enabled) {
        if (st->remaining_sessions == 0U) {
            st->mode = OMNISU_HDC_MODE_OFF;
            st->quota_enabled = 0U;
            st->deadline_ns = 0ULL;
            return false;
        }
        st->remaining_sessions--;
        if (st->remaining_sessions == 0U) {
            st->mode = OMNISU_HDC_MODE_OFF;
            st->quota_enabled = 0U;
            st->deadline_ns = 0ULL;
        }
    }
    return true;
}

static inline void omnisu_audit_push_locked(struct omnisu_audit_ring *ring,
                                           const struct omnisu_audit_record *rec)
{
    __u32 idx;

    if (!ring || !rec)
        return;
    if (ring->count < OMNISU_AUDIT_RING_CAP) {
        idx = (ring->head + ring->count) % OMNISU_AUDIT_RING_CAP;
        ring->slots[idx] = *rec;
        ring->count++;
    } else {
        ring->slots[ring->head] = *rec;
        ring->head = (ring->head + 1U) % OMNISU_AUDIT_RING_CAP;
        ring->head_seq++;
    }
}

static inline int omnisu_audit_peek_locked(const struct omnisu_audit_ring *ring,
                                          struct omnisu_audit_record *out,
                                          __u64 *out_seq)
{
    if (!ring || !out || !out_seq)
        return -EINVAL;
    if (ring->count == 0U)
        return -ENOENT;
    *out = ring->slots[ring->head];
    *out_seq = ring->head_seq;
    return 0;
}

static inline int omnisu_audit_commit_pop_locked(struct omnisu_audit_ring *ring,
                                                __u64 expected_seq)
{
    if (!ring)
        return -EINVAL;
    if (ring->count == 0U)
        return -ENOENT;
    if (ring->head_seq != expected_seq)
        return -ESTALE;
    ring->head = (ring->head + 1U) % OMNISU_AUDIT_RING_CAP;
    ring->count--;
    ring->head_seq++;
    return 0;
}

static inline int omnisu_audit_pop_locked(struct omnisu_audit_ring *ring,
                                         struct omnisu_audit_record *out)
{
    __u64 seq = 0ULL;
    int rc = omnisu_audit_peek_locked(ring, out, &seq);

    if (rc != 0)
        return rc;
    return omnisu_audit_commit_pop_locked(ring, seq);
}

/* Deterministic 64-bit FNV-1a integrity tag for persisted userspace configs */
static inline __u64 omnisu_fnv1a64(const void *data, size_t len)
{
    const __u8 *p = (const __u8 *)data;
    __u64 h = 0xcbf29ce484222325ULL;
    size_t i;

    for (i = 0U; i < len; i++) {
        h ^= (__u64)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/*
 * S1: Portable prctl(167) -> anon_inode_getfd authorization & strict
 * O_CLOEXEC + (UID, EUID, TGID/PID, SELinux secid+context, role_mask)
 * handle-binding verification shared between omnisu.ko and host tests.
 */
#define OMNISU_FD_BINDING_MAGIC 0x4F4D4644U /* "OMFD" */

/* Internal caller namespace diagnostic flags (never leaked across UAPI) */
#define OMNISU_CALLER_NS_CHILD_PID_DIFF (1U << 0)
#define OMNISU_CALLER_NS_NON_INIT_MNT   (1U << 1)

struct omnisu_caller_identity {
    __u32 uid;
    __u32 euid;
    __u32 tgid;
    __u32 pid;
    __u32 secid;
    __u32 user_ns_level;
    __u32 user_ns_inum;
    __u32 pid_ns_level;
    __u32 pid_ns_inum;
    __u32 ns_flags;
    __u64 mnt_ns_cookie;
    __u64 self_exec_id;
    __u64 start_time;
    char  secontext[OMNISU_MAX_SELINUX_CTX];
};

struct omnisu_fd_binding {
    __u32 magic;
    __u32 owner_uid;
    __u32 owner_euid;
    __u32 owner_tgid;
    __u32 owner_secid;
    __u32 granted_role;
    __u32 open_flags;
    __u32 owner_user_ns_inum;
    __u32 owner_pid_ns_inum;
    __u32 reserved0;
    __u64 owner_mnt_ns_cookie;
    __u64 owner_exec_id;
    __u64 owner_start_time;
    __u64 issued_boottime_ns;
    char  owner_secontext[OMNISU_MAX_SELINUX_CTX];
};

static inline bool omnisu_caller_is_host_ns(const struct omnisu_caller_identity *cid)
{
    if (!cid)
        return false;
    if (cid->user_ns_level != 0U || cid->pid_ns_level != 0U)
        return false;
    if ((cid->ns_flags & OMNISU_CALLER_NS_CHILD_PID_DIFF) != 0U)
        return false;
    return true;
}

static inline void omnisu_copy_cstr(char *dst, size_t cap, const char *src)
{
    size_t n;

    if (!dst || cap == 0U)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    n = 0U;
    while (n + 1U < cap && src[n] != '\0') {
        dst[n] = src[n];
        n++;
    }
    dst[n] = '\0';
}

static inline bool omnisu_secontext_is_valid_any_role(const char *ctx)
{
    size_t i;

    if (!omnisu_str_is_terminated(ctx, OMNISU_MAX_SELINUX_CTX))
        return false;
    if (strncmp(ctx, "u:r:", 4U) == 0) {
        if (ctx[4] == '\0')
            return false;
    } else if (strncmp(ctx, "u:object_r:", 11U) == 0) {
        if (ctx[11] == '\0')
            return false;
    } else {
        return false;
    }
    for (i = 0U; ctx[i] != '\0'; i++) {
        unsigned char ch = (unsigned char)ctx[i];
        if (ch < 0x21U || ch > 0x7EU)
            return false;
    }
    return true;
}

static inline bool omnisu_secontext_is_valid(const char *ctx)
{
    if (!omnisu_secontext_is_valid_any_role(ctx))
        return false;
    return strncmp(ctx, "u:r:", 4U) == 0;
}

static inline bool omnisu_secontext_is_untrusted_app(const char *ctx)
{
    if (!ctx)
        return true;
    if (strncmp(ctx, "u:r:normal_hap", 14U) == 0)
        return true;
    if (strncmp(ctx, "u:r:untrusted", 13U) == 0)
        return true;
    if (strncmp(ctx, "u:r:isolated", 12U) == 0)
        return true;
    return false;
}

static inline __u32 omnisu_caller_allowed_roles(const struct omnisu_caller_identity *cid,
                                               __u32 manager_uid)
{
    if (!cid)
        return OMNISU_ROLE_NONE;
    if (!omnisu_caller_is_host_ns(cid))
        return OMNISU_ROLE_NONE;
    if (cid->uid != cid->euid)
        return OMNISU_ROLE_NONE;
    if (cid->tgid == 0U)
        return OMNISU_ROLE_NONE;
    if (cid->secid == 0U || !omnisu_secontext_is_valid(cid->secontext))
        return OMNISU_ROLE_NONE;

    if (cid->uid == 0U) {
        if (omnisu_secontext_is_untrusted_app(cid->secontext))
            return OMNISU_ROLE_NONE;
        return OMNISU_ROLE_ROOT_CLI | OMNISU_ROLE_SPAWN_DAEMON | OMNISU_ROLE_MANAGER_APP;
    }
    if (cid->uid == OMNISU_NWEBSPAWN_UID) {
        if (omnisu_secontext_is_untrusted_app(cid->secontext))
            return OMNISU_ROLE_NONE;
        return OMNISU_ROLE_SPAWN_DAEMON;
    }
    if (manager_uid != ~0U && cid->uid == manager_uid)
        return OMNISU_ROLE_MANAGER_APP;

    return OMNISU_ROLE_NONE;
}

static inline int omnisu_prctl_validate_and_authorize(const struct omnisu_prctl_req *req,
                                                     const struct omnisu_caller_identity *cid,
                                                     __u32 manager_uid,
                                                     __u32 *out_granted_role)
{
    __u32 allowed;

    if (!req || !cid || !out_granted_role)
        return -EINVAL;
    *out_granted_role = OMNISU_ROLE_NONE;

    if (req->abi_version < OMNISU_MIN_COMPAT_ABI || req->abi_version > OMNISU_ABI_VERSION)
        return -EINVAL;
    if (req->flags != 0ULL)
        return -EINVAL;

    allowed = omnisu_caller_allowed_roles(cid, manager_uid);
    if (allowed == OMNISU_ROLE_NONE)
        return -EPERM;

    switch (req->cmd) {
    case OMNISU_CMD_PING_VERSION:
        if (req->requested_role != OMNISU_ROLE_NONE) {
            if ((req->requested_role & ~OMNISU_ROLE_VALID_MASK) != 0U)
                return -EINVAL;
            if ((req->requested_role & allowed) != req->requested_role)
                return -EPERM;
            *out_granted_role = req->requested_role;
        } else {
            *out_granted_role = allowed;
        }
        return 0;

    case OMNISU_CMD_GET_CTL_FD:
        if (req->requested_role == OMNISU_ROLE_NONE ||
            (req->requested_role & ~OMNISU_ROLE_VALID_MASK) != 0U)
            return -EINVAL;
        if ((req->requested_role & allowed) != req->requested_role)
            return -EPERM;
        *out_granted_role = req->requested_role;
        return 0;

    case OMNISU_CMD_ELEVATE_SELF:
        return -EOPNOTSUPP;

    default:
        return -EINVAL;
    }
}

static inline void omnisu_fd_binding_init(struct omnisu_fd_binding *b,
                                         const struct omnisu_caller_identity *cid,
                                         __u32 granted_role,
                                         __u32 open_flags,
                                         __u64 now_ns)
{
    if (!b || !cid)
        return;
    memset(b, 0, sizeof(*b));
    b->magic = OMNISU_FD_BINDING_MAGIC;
    b->owner_uid = cid->uid;
    b->owner_euid = cid->euid;
    b->owner_tgid = cid->tgid;
    b->owner_secid = cid->secid;
    b->granted_role = granted_role;
    b->open_flags = open_flags;
    b->owner_user_ns_inum = cid->user_ns_inum;
    b->owner_pid_ns_inum = cid->pid_ns_inum;
    b->owner_mnt_ns_cookie = cid->mnt_ns_cookie;
    b->owner_exec_id = cid->self_exec_id;
    b->owner_start_time = cid->start_time;
    b->issued_boottime_ns = now_ns;
    omnisu_copy_cstr(b->owner_secontext, sizeof(b->owner_secontext), cid->secontext);
}

static inline __u32 omnisu_ioctl_required_roles(unsigned int cmd)
{
    switch (cmd) {
    case OMNISU_IOC_GET_INFO:
    case OMNISU_IOC_GET_MOUNT_AT:
        return OMNISU_ROLE_ROOT_CLI | OMNISU_ROLE_SPAWN_DAEMON | OMNISU_ROLE_MANAGER_APP;

    case OMNISU_IOC_UPSERT_PROFILE:
    case OMNISU_IOC_DELETE_PROFILE:
    case OMNISU_IOC_GET_PROFILE:
    case OMNISU_IOC_SET_HDC_MODE:
    case OMNISU_IOC_POP_AUDIT:
    case OMNISU_IOC_SET_SAFE_MODE:
    case OMNISU_IOC_GET_KPM_INFO:
    case OMNISU_IOC_SEPOLICY_OP:
    case OMNISU_IOC_NS_POLICY_OP:
        return OMNISU_ROLE_ROOT_CLI | OMNISU_ROLE_MANAGER_APP;

    /* Reserved unimplemented ioctl: unauthorized roles still get -EPERM, authorized roles get -EOPNOTSUPP */
    case OMNISU_IOC_DETACH_SELF_MOUNTS:
        return OMNISU_ROLE_ROOT_CLI | OMNISU_ROLE_SPAWN_DAEMON;

    case OMNISU_IOC_SET_MANAGER:
    case OMNISU_IOC_SET_BIN_PATH:
    case OMNISU_IOC_EVAL_SESSION:
    case OMNISU_IOC_ADD_MOUNT_PATH:
    case OMNISU_IOC_CLEAR_MOUNTS:
    case OMNISU_IOC_DEL_MOUNT_PATH:
    case OMNISU_IOC_VERIFY_MANAGER_CERT:
        return OMNISU_ROLE_ROOT_CLI;

    default:
        return OMNISU_ROLE_NONE;
    }
}

static inline int omnisu_fd_binding_verify(const struct omnisu_fd_binding *b,
                                          const struct omnisu_caller_identity *cur,
                                          unsigned int ioctl_cmd,
                                          const char **out_reason)
{
    __u32 req_roles;

    if (out_reason)
        *out_reason = "ok";
    if (!b || b->magic != OMNISU_FD_BINDING_MAGIC) {
        if (out_reason)
            *out_reason = "fd-bad-magic";
        return -EBADF;
    }
    if (!cur) {
        if (out_reason)
            *out_reason = "fd-null-caller";
        return -EINVAL;
    }
    if ((b->open_flags & (__u32)O_CLOEXEC) == 0U) {
        if (out_reason)
            *out_reason = "fd-no-cloexec";
        return -EPERM;
    }
    if (!omnisu_caller_is_host_ns(cur)) {
        if (out_reason)
            *out_reason = "fd-ns-nonhost";
        return -EPERM;
    }
    if (cur->user_ns_inum != b->owner_user_ns_inum ||
        cur->pid_ns_inum != b->owner_pid_ns_inum ||
        cur->mnt_ns_cookie != b->owner_mnt_ns_cookie) {
        if (out_reason)
            *out_reason = "fd-ns-mismatch";
        return -EACCES;
    }
    if (cur->uid != b->owner_uid || cur->euid != b->owner_euid || cur->uid != cur->euid) {
        if (out_reason)
            *out_reason = "fd-uid-mismatch";
        return -EACCES;
    }
    if (cur->tgid == 0U || cur->tgid != b->owner_tgid) {
        if (out_reason)
            *out_reason = "fd-pid-mismatch";
        return -EACCES;
    }
    if (cur->self_exec_id != b->owner_exec_id) {
        if (out_reason)
            *out_reason = "fd-exec-mismatch";
        return -EACCES;
    }
    if (cur->start_time != b->owner_start_time) {
        if (out_reason)
            *out_reason = "fd-start-mismatch";
        return -EACCES;
    }
    if (cur->secid == 0U || cur->secid != b->owner_secid ||
        !omnisu_secontext_is_valid(cur->secontext) ||
        strcmp(cur->secontext, b->owner_secontext) != 0) {
        if (out_reason)
            *out_reason = "fd-ctx-mismatch";
        return -EACCES;
    }
    req_roles = omnisu_ioctl_required_roles(ioctl_cmd);
    if (req_roles == OMNISU_ROLE_NONE) {
        if (out_reason)
            *out_reason = "ioctl-unknown";
        return -ENOTTY;
    }
    if ((b->granted_role & req_roles) == 0U) {
        if (out_reason)
            *out_reason = "fd-role-deny";
        return -EPERM;
    }
    return 0;
}

/* S2-A: Portable validation for OMNISU_IOC_VERIFY_MANAGER_CERT */
static inline int omnisu_validate_cert_verify_req(const struct omnisu_cert_verify_req *req)
{
    if (!req)
        return -EINVAL;
    if (req->abi_version < OMNISU_MIN_COMPAT_ABI || req->abi_version > OMNISU_ABI_VERSION)
        return -EINVAL;
    if ((req->flags & ~OMNISU_CERT_VERIFY_VALID_FLAGS_MASK) != 0U)
        return -EINVAL;
    if (req->payload_ptr == 0ULL || req->payload_len == 0U ||
        req->payload_len > OMNISU_MAX_CMS_VERIFY_BYTES)
        return -EINVAL;
    return 0;
}

/* S2-B: Fail-Closed SELinux policy token & rule validation (shared by kmod + host tests) */
static inline bool omnisu_sepol_ident_valid(const char *s, size_t cap)
{
    size_t i;

    if (!omnisu_str_is_terminated(s, cap) || s[0] == '\0')
        return false;
    if (!((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')))
        return false;
    for (i = 0U; s[i] != '\0'; i++) {
        char ch = s[i];
        bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '_';
        if (!ok)
            return false;
    }
    return true;
}

static inline bool omnisu_sepol_src_domain_allowed(const char *src)
{
    if (!src)
        return false;
    /* Only explicitly allowlisted OmniSU & core system domains may hold bridge rules */
    if (strcmp(src, "omnisu_root") == 0 ||
        strcmp(src, "omnisu_daemon") == 0 ||
        strcmp(src, "init") == 0 ||
        strcmp(src, "hdcd") == 0 ||
        strcmp(src, "appspawn") == 0 ||
        strcmp(src, "nwebspawn") == 0)
        return true;
    return false;
}

static inline bool omnisu_sepol_class_allowed(const char *tclass)
{
    static const char *const allowed_classes[] = {
        /* Standard Linux SELinux classes */
        "process", "file", "dir", "lnk_file", "chr_file", "blk_file",
        "sock_file", "fifo_file", "fd", "filesystem", "capability", "capability2",
        "unix_stream_socket", "unix_dgram_socket", "netlink_route_socket",
        "netlink_kobject_uevent_socket", "binder",
        /* HarmonyOS NEXT custom SELinux object classes */
        "samgr_class", "parameter_service", "hdf_devmgr_class", "xpm",
        "hmcap", "dev_access_token_id", "encaps", "dec",
    };
    size_t i;

    if (!tclass)
        return false;
    for (i = 0U; i < sizeof(allowed_classes) / sizeof(allowed_classes[0]); i++) {
        if (strcmp(tclass, allowed_classes[i]) == 0)
            return true;
    }
    return false;
}

static inline bool omnisu_sepol_is_forbidden_token(const char *tok)
{
    if (!tok)
        return true;
    if (strcmp(tok, "unlabeled") == 0 ||
        strcmp(tok, "dontaudit") == 0 ||
        strcmp(tok, "permissive") == 0 ||
        strcmp(tok, "dac_override") == 0 ||
        strcmp(tok, "dac_read_search") == 0 ||
        strcmp(tok, "mac_admin") == 0 ||
        strcmp(tok, "mac_override") == 0 ||
        strncmp(tok, "normal_hap", 10U) == 0 ||
        strncmp(tok, "untrusted", 9U) == 0 ||
        strncmp(tok, "isolated", 8U) == 0)
        return true;
    return false;
}

static inline int omnisu_validate_sepol_req(const struct omnisu_sepol_req *req, __u32 granted_role)
{
    if (!req)
        return -EINVAL;
    if (req->abi_version < OMNISU_MIN_COMPAT_ABI || req->abi_version > OMNISU_ABI_VERSION)
        return -EINVAL;
    if (req->cmd > OMNISU_SEPOL_CMD_MAX)
        return -EINVAL;
    if ((req->flags & ~OMNISU_SEPOL_VALID_FLAGS_MASK) != 0U)
        return -EINVAL;

    if (req->cmd == OMNISU_SEPOL_CMD_ADD_RULE || req->cmd == OMNISU_SEPOL_CMD_DEL_RULE) {
        if ((granted_role & OMNISU_ROLE_ROOT_CLI) == 0U)
            return -EPERM;
    }

    switch (req->cmd) {
    case OMNISU_SEPOL_CMD_GET_STATUS:
    case OMNISU_SEPOL_CMD_GET_RULE_AT:
        return 0;

    case OMNISU_SEPOL_CMD_CHECK_DOMAIN:
        if (!omnisu_secontext_is_valid(req->src_domain))
            return -EINVAL;
        if (strstr(req->src_domain, "unlabeled") != NULL)
            return -EPERM;
        return 0;

    case OMNISU_SEPOL_CMD_ADD_RULE:
    case OMNISU_SEPOL_CMD_DEL_RULE:
    case OMNISU_SEPOL_CMD_QUERY_RULE:
        if (req->cmd == OMNISU_SEPOL_CMD_ADD_RULE &&
            req->rule_op != OMNISU_SEPOL_RULE_ALLOW &&
            req->rule_op != OMNISU_SEPOL_RULE_DENY_GUARD)
            return -EINVAL;
        if (!omnisu_sepol_ident_valid(req->src_domain, sizeof(req->src_domain)) ||
            !omnisu_sepol_ident_valid(req->tgt_type, sizeof(req->tgt_type)) ||
            !omnisu_sepol_ident_valid(req->tclass, sizeof(req->tclass)) ||
            !omnisu_sepol_ident_valid(req->perm, sizeof(req->perm)))
            return -EINVAL;
        if (omnisu_sepol_is_forbidden_token(req->src_domain) ||
            omnisu_sepol_is_forbidden_token(req->tgt_type) ||
            omnisu_sepol_is_forbidden_token(req->perm))
            return -EPERM;
        if (!omnisu_sepol_src_domain_allowed(req->src_domain))
            return -EPERM;
        if (!omnisu_sepol_class_allowed(req->tclass))
            return -EINVAL;
        return 0;

    default:
        return -EINVAL;
    }
}

/* Reserved Android container / container namespace whitelist validation (fail-closed, OFF by default) */
static inline bool omnisu_ns_tag_valid(const char *tag, size_t cap)
{
    size_t i;

    if (!omnisu_str_is_terminated(tag, cap) || tag[0] == '\0')
        return false;
    if (tag[0] == '.')
        return false;
    for (i = 0U; tag[i] != '\0'; i++) {
        char ch = tag[i];
        bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.';
        if (!ok)
            return false;
        if (ch == '.' && tag[i + 1U] == '.')
            return false;
    }
    return true;
}

static inline int omnisu_validate_ns_whitelist_entry(const struct omnisu_ns_whitelist_entry *ent)
{
    __u32 ns_match_mask = OMNISU_NS_FLAG_MATCH_USER_NS |
                          OMNISU_NS_FLAG_MATCH_PID_NS |
                          OMNISU_NS_FLAG_MATCH_MNT_NS;

    if (!ent)
        return -EINVAL;
    if (ent->version != OMNISU_NS_WHITELIST_ABI_V1)
        return -EINVAL;
    if (ent->reserved0 != 0U)
        return -EINVAL;
    if (ent->flags == 0U || (ent->flags & ~OMNISU_NS_FLAG_VALID_MASK) != 0U)
        return -EINVAL;
    /* Pure UID matching without namespace binding is strictly forbidden */
    if ((ent->flags & ns_match_mask) == 0U)
        return -EINVAL;
    if ((ent->flags & OMNISU_NS_FLAG_MATCH_USER_NS) != 0U) {
        if (ent->user_ns_inum == 0U)
            return -EINVAL;
    } else if (ent->user_ns_inum != 0U) {
        return -EINVAL;
    }
    if ((ent->flags & OMNISU_NS_FLAG_MATCH_PID_NS) != 0U) {
        if (ent->pid_ns_inum == 0U)
            return -EINVAL;
    } else if (ent->pid_ns_inum != 0U) {
        return -EINVAL;
    }
    if ((ent->flags & OMNISU_NS_FLAG_MATCH_MNT_NS) != 0U) {
        if (ent->mnt_ns_inum == 0U)
            return -EINVAL;
    } else if (ent->mnt_ns_inum != 0U) {
        return -EINVAL;
    }
    if ((ent->flags & OMNISU_NS_FLAG_MATCH_CONTAINER_UID) == 0U) {
        if (ent->container_uid != 0U || ent->host_mapped_uid != 0U)
            return -EINVAL;
    }
    if (!omnisu_ns_tag_valid(ent->container_tag, sizeof(ent->container_tag)))
        return -EINVAL;
    return 0;
}

static inline int omnisu_validate_ns_policy_req(const struct omnisu_ns_policy_req *req,
                                                __u32 granted_role)
{
    int rc;

    if (!req)
        return -EINVAL;
    if (req->abi_version < OMNISU_MIN_COMPAT_ABI || req->abi_version > OMNISU_ABI_VERSION)
        return -EINVAL;
    if (req->flags != 0U || req->reserved0 != 0U)
        return -EINVAL;
    if (req->cmd > OMNISU_NS_CMD_MAX)
        return -EINVAL;

    if (req->cmd == OMNISU_NS_CMD_GET_STATUS) {
        if ((granted_role & (OMNISU_ROLE_ROOT_CLI | OMNISU_ROLE_MANAGER_APP)) == 0U)
            return -EPERM;
        return 0;
    }

    if ((granted_role & OMNISU_ROLE_ROOT_CLI) == 0U)
        return -EPERM;

    if (req->cmd == OMNISU_NS_CMD_ADD_RULE ||
        req->cmd == OMNISU_NS_CMD_DEL_RULE ||
        req->cmd == OMNISU_NS_CMD_QUERY_RULE) {
        rc = omnisu_validate_ns_whitelist_entry(&req->entry);
        if (rc != 0)
            return rc;
    }

    /* Container namespace whitelist is disabled by default (Android container stays 100% pure non-root) */
    return -EOPNOTSUPP;
}

#endif /* OMNISU_CORE_LOGIC_H */

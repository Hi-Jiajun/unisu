/* SPDX-License-Identifier: GPL-2.0 */
/*
 * unisu_core_logic.h - Portable, deterministic validation and state-machine
 * primitives shared between unisu_kmod.ko and host 3-mode sanitizer tests.
 */
#ifndef UNISU_PUB_CORE_LOGIC_H
#define UNISU_PUB_CORE_LOGIC_H

#include "unisu_uapi.h"

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/string.h>
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#endif

#define UNISU_AUDIT_RING_CAP      64U
#define UNISU_NSEC_PER_SEC        1000000000ULL
#define UNISU_NSEC_PER_MSEC       1000000ULL
#define UNISU_HDC_INFINITE_MS     (~0ULL)
#define UNISU_SHELL_UID           2000U

struct unisu_hdc_state {
    __u32 mode;               /* enum unisu_hdc_mode */
    __u32 quota_enabled;      /* 1 if max_sessions > 0 was configured */
    __u32 remaining_sessions; /* Remaining session quota when quota_enabled == 1 */
    __u64 deadline_ns;        /* Monotonic boottime deadline for UNISU_HDC_MODE_TTL */
};

struct unisu_audit_ring {
    struct unisu_audit_record slots[UNISU_AUDIT_RING_CAP];
    __u32 head;
    __u32 count;
};

static inline bool unisu_str_is_terminated(const char *buf, size_t cap)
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

static inline int unisu_validate_profile(const struct unisu_app_profile *prof)
{
    if (!prof)
        return -EINVAL;
    if (prof->version < UNISU_MIN_COMPAT_ABI || prof->version > UNISU_ABI_VERSION)
        return -EINVAL;
    if ((prof->flags & ~UNISU_PROF_VALID_FLAGS_MASK) != 0U)
        return -EINVAL;
    if (prof->ngroups > UNISU_MAX_GROUPS)
        return -EINVAL;
    if (prof->token_mode > UNISU_TOKEN_MODE_MAX)
        return -EINVAL;
    if (!unisu_str_is_terminated(prof->bundle_name, UNISU_MAX_BUNDLE_NAME))
        return -EINVAL;
    if (!unisu_str_is_terminated(prof->selinux_domain, UNISU_MAX_SELINUX_CTX))
        return -EINVAL;
    if (prof->selinux_domain[0] != '\0') {
        /* Require canonical SELinux context prefix "u:r:" when non-empty */
        if (strncmp(prof->selinux_domain, "u:r:", 4U) != 0)
            return -EINVAL;
    }
    return 0;
}

static inline int unisu_validate_bin_path(const char *path, size_t cap)
{
    if (!unisu_str_is_terminated(path, cap))
        return -EINVAL;
    if (path[0] != '/' || path[1] == '\0')
        return -EINVAL;
    if (strstr(path, "..") != NULL)
        return -EINVAL;
    return 0;
}

/*
 * Enforce #00-C EROFS 64KB PTE_CONT preservation redline:
 * Reject root ("/") and top-level partition roots ("/system", "/vendor",
 * "/sys_prod", "/chip_prod", "/data", "/proc", "/sys", "/dev").
 * Only canonical leaf subpaths (depth >= 2, e.g. "/system/fonts" or
 * "/system/etc/hosts") under allowed system partitions are permitted.
 */
static inline int unisu_validate_mount_target(const char *path, size_t cap, __u32 kind)
{
    static const char *const allowed_prefixes[] = {
        "/system/",
        "/vendor/",
        "/sys_prod/",
        "/chip_prod/",
        "/eng_system/",
    };
    size_t len;
    size_t i;
    bool prefix_ok = false;

    if (kind == UNISU_MNT_NONE || kind > UNISU_MNT_KIND_MAX)
        return -EINVAL;
    if (!unisu_str_is_terminated(path, cap))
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
    return prefix_ok ? 0 : -EINVAL;
}

/* Anti-bootloop threshold: >= 2 consecutive unfinished boot attempts triggers Safe Mode */
#define UNISU_BOOTLOOP_FUSE_THRESHOLD 2U

static inline bool unisu_should_trigger_boot_fuse(__u32 prev_attempts, bool manual_safe_flag)
{
    if (manual_safe_flag)
        return true;
    return (prev_attempts + 1U) >= UNISU_BOOTLOOP_FUSE_THRESHOLD;
}

/* Must be called under external spinlock/mutex */
static inline int unisu_hdc_apply_req_locked(struct unisu_hdc_state *st,
                                             const struct unisu_hdc_mode_req *req,
                                             __u64 now_ns)
{
    if (!st || !req)
        return -EINVAL;
    if (req->mode > UNISU_HDC_MODE_MAX)
        return -EINVAL;

    if (req->mode == UNISU_HDC_MODE_OFF) {
        st->mode = UNISU_HDC_MODE_OFF;
        st->quota_enabled = 0U;
        st->remaining_sessions = 0U;
        st->deadline_ns = 0ULL;
        return 0;
    }

    if (req->mode == UNISU_HDC_MODE_TTL) {
        if (req->ttl_seconds == 0U || req->ttl_seconds > 31536000U)
            return -EINVAL;
        st->deadline_ns = now_ns + (__u64)req->ttl_seconds * UNISU_NSEC_PER_SEC;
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
static inline bool unisu_hdc_query_locked(struct unisu_hdc_state *st,
                                          __u64 now_ns,
                                          __u32 *out_mode,
                                          __u32 *out_rem_sessions,
                                          __u64 *out_rem_ms)
{
    bool active = false;

    if (!st)
        return false;

    if (st->mode == UNISU_HDC_MODE_TTL && now_ns >= st->deadline_ns) {
        st->mode = UNISU_HDC_MODE_OFF;
        st->quota_enabled = 0U;
        st->remaining_sessions = 0U;
        st->deadline_ns = 0ULL;
    }
    if (st->mode != UNISU_HDC_MODE_OFF && st->quota_enabled && st->remaining_sessions == 0U) {
        st->mode = UNISU_HDC_MODE_OFF;
        st->quota_enabled = 0U;
        st->deadline_ns = 0ULL;
    }

    active = (st->mode != UNISU_HDC_MODE_OFF);
    if (out_mode)
        *out_mode = st->mode;
    if (out_rem_sessions)
        *out_rem_sessions = st->quota_enabled ? st->remaining_sessions : 0U;
    if (out_rem_ms) {
        if (!active)
            *out_rem_ms = 0ULL;
        else if (st->mode == UNISU_HDC_MODE_TTL)
            *out_rem_ms = (st->deadline_ns - now_ns) / UNISU_NSEC_PER_MSEC;
        else
            *out_rem_ms = UNISU_HDC_INFINITE_MS;
    }
    return active;
}

/* Try to consume one HDC Direct Root session under lock */
static inline bool unisu_hdc_try_consume_locked(struct unisu_hdc_state *st,
                                                __u64 now_ns)
{
    if (!unisu_hdc_query_locked(st, now_ns, NULL, NULL, NULL))
        return false;

    if (st->quota_enabled) {
        if (st->remaining_sessions == 0U) {
            st->mode = UNISU_HDC_MODE_OFF;
            st->quota_enabled = 0U;
            st->deadline_ns = 0ULL;
            return false;
        }
        st->remaining_sessions--;
        if (st->remaining_sessions == 0U) {
            st->mode = UNISU_HDC_MODE_OFF;
            st->quota_enabled = 0U;
            st->deadline_ns = 0ULL;
        }
    }
    return true;
}

static inline void unisu_audit_push_locked(struct unisu_audit_ring *ring,
                                           const struct unisu_audit_record *rec)
{
    __u32 idx;

    if (!ring || !rec)
        return;
    if (ring->count < UNISU_AUDIT_RING_CAP) {
        idx = (ring->head + ring->count) % UNISU_AUDIT_RING_CAP;
        ring->slots[idx] = *rec;
        ring->count++;
    } else {
        ring->slots[ring->head] = *rec;
        ring->head = (ring->head + 1U) % UNISU_AUDIT_RING_CAP;
    }
}

static inline int unisu_audit_pop_locked(struct unisu_audit_ring *ring,
                                         struct unisu_audit_record *out)
{
    if (!ring || !out)
        return -EINVAL;
    if (ring->count == 0U)
        return -ENOENT;
    *out = ring->slots[ring->head];
    ring->head = (ring->head + 1U) % UNISU_AUDIT_RING_CAP;
    ring->count--;
    return 0;
}

/* Deterministic 64-bit FNV-1a integrity tag for persisted userspace configs */
static inline __u64 unisu_fnv1a64(const void *data, size_t len)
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

#endif /* UNISU_PUB_CORE_LOGIC_H */

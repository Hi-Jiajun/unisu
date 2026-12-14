/* SPDX-License-Identifier: Apache-2.0 */
/*
 * unisu_ohos_param.h - Independent OpenHarmony / HarmonyOS NEXT /dev/__parameters__
 * shared-memory ParamTrieHeader / ParamTrieNode / ParamNode reader & hot-override
 * engine (verified against startup_init param_common.h & param_trie.c).
 */
#ifndef UNISU_PUB_OHOS_PARAM_H
#define UNISU_PUB_OHOS_PARAM_H

#include <errno.h>
#include <sched.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define UNISU_PARAM_ALIGN(len)       (((uint32_t)(len) + 3U) & ~3U)
#define UNISU_PARAM_FLAGS_MODIFY     0x80000000U
#define UNISU_PARAM_FLAGS_PERSIST    0x10000000U
#define UNISU_PARAM_FLAGS_CAP_MASK   0x0FFF0000U
#define UNISU_PARAM_FLAGS_CAP_SHIFT  16U
#define UNISU_PARAM_FLAGS_COMMITID   0x0000FFFFU
#define UNISU_PARAM_HDR_WRITER_LOCK  0x8000000000000000ULL
#define UNISU_PARAM_CAP_MAGIC        0x554E4350U /* "UNCP" */

#define UNISU_PARAM_TYPE_STRING      0x00U
#define UNISU_PARAM_TYPE_INT         0x01U
#define UNISU_PARAM_TYPE_BOOL        0x02U

#define UNISU_PARAM_VALUE_MAX        96U
#define UNISU_PARAM_CONST_VALUE_MAX  4096U
#define UNISU_PARAM_NAME_MAX         96U
#define UNISU_PARAM_TRIE_MAX_STEPS   1024U

struct unisu_ohos_trie_hdr {
    int64_t  commit_id;
    int64_t  commit_persist_id;
    uint32_t trie_node_count;
    uint32_t param_node_count;
    uint32_t security_node_count;
    uint32_t curr_offset;
    uint32_t space_size_offset;
    uint32_t first_node;
    uint32_t data_size;
    char     data[];
};

struct unisu_ohos_trie_node {
    uint32_t left;
    uint32_t right;
    uint32_t child;
    uint32_t label_index;
    uint32_t data_index;
    uint16_t selinux_label;
    uint16_t length;
    char     key[];
};

struct unisu_ohos_param_node {
    uint32_t commit_id;
    uint8_t  type;
    uint8_t  key_length;
    uint16_t value_length;
    char     data[];
};

/*
 * Immutable 4-byte-aligned trailer appended after UniSU-allocated ParamNodes so
 * in-place updates can cryptographically/structurally verify exact allocated
 * value capacity without ever relying on inferred slot sizes.
 */
struct unisu_ohos_param_cap_trailer {
    uint32_t magic;
    uint32_t cap_and_klen; /* (alloc_max_val << 16) | (key_len & 0xFFFFU) */
};

_Static_assert(offsetof(struct unisu_ohos_trie_hdr, data) == 44, "ParamTrieHeader.data offset must be 44");
_Static_assert(sizeof(struct unisu_ohos_trie_hdr) == 48, "ParamTrieHeader sizeof must be 48 on LP64");
_Static_assert(offsetof(struct unisu_ohos_trie_node, key) == 24, "ParamTrieNode.key offset must be 24");
_Static_assert(offsetof(struct unisu_ohos_param_node, data) == 8, "ParamNode.data offset must be 8");
_Static_assert(sizeof(struct unisu_ohos_param_cap_trailer) == 8, "ParamNode cap trailer must be 8 bytes");

static inline bool unisu_param_trie_node_in_bounds(uint32_t data_size, uint32_t off,
                                                   const struct unisu_ohos_trie_node *node)
{
    uint16_t nlen;

    if (!node || off > data_size || sizeof(struct unisu_ohos_trie_node) > (size_t)(data_size - off))
        return false;
    nlen = __atomic_load_n(&node->length, __ATOMIC_RELAXED);
    if (nlen >= UNISU_PARAM_NAME_MAX)
        return false;
    return sizeof(struct unisu_ohos_trie_node) + (size_t)nlen + 1U <= (size_t)(data_size - off);
}

static inline int unisu_param_cmp_key(const struct unisu_ohos_trie_node *node,
                                      const char *seg, uint32_t seg_len)
{
    uint16_t nlen = __atomic_load_n(&node->length, __ATOMIC_RELAXED);

    if (nlen > seg_len)
        return -1;
    if (nlen < seg_len)
        return 1;
    return memcmp(node->key, seg, seg_len);
}

static inline struct unisu_ohos_trie_node *unisu_param_root(struct unisu_ohos_trie_hdr *hdr)
{
    uint32_t data_size;
    uint32_t first;
    struct unisu_ohos_trie_node *n;

    if (!hdr)
        return NULL;
    data_size = __atomic_load_n(&hdr->data_size, __ATOMIC_ACQUIRE);
    first = __atomic_load_n(&hdr->first_node, __ATOMIC_ACQUIRE);
    if (first > data_size || sizeof(struct unisu_ohos_trie_node) > (size_t)(data_size - first))
        return NULL;
    n = (struct unisu_ohos_trie_node *)(void *)(hdr->data + first);
    return unisu_param_trie_node_in_bounds(data_size, first, n) ? n : NULL;
}

static inline const struct unisu_ohos_trie_node *unisu_param_root_ro(
    const struct unisu_ohos_trie_hdr *hdr)
{
    uint32_t data_size;
    uint32_t first;
    const struct unisu_ohos_trie_node *n;

    if (!hdr)
        return NULL;
    data_size = __atomic_load_n(&hdr->data_size, __ATOMIC_ACQUIRE);
    first = __atomic_load_n(&hdr->first_node, __ATOMIC_ACQUIRE);
    if (first > data_size || sizeof(struct unisu_ohos_trie_node) > (size_t)(data_size - first))
        return NULL;
    n = (const struct unisu_ohos_trie_node *)(const void *)(hdr->data + first);
    return unisu_param_trie_node_in_bounds(data_size, first, n) ? n : NULL;
}

static inline struct unisu_ohos_trie_node *unisu_param_node_at(struct unisu_ohos_trie_hdr *hdr,
                                                               uint32_t off)
{
    uint32_t data_size;
    struct unisu_ohos_trie_node *n;

    if (!hdr || off == 0U)
        return NULL;
    data_size = __atomic_load_n(&hdr->data_size, __ATOMIC_ACQUIRE);
    if (off > data_size || sizeof(struct unisu_ohos_trie_node) > (size_t)(data_size - off))
        return NULL;
    n = (struct unisu_ohos_trie_node *)(void *)(hdr->data + off);
    return unisu_param_trie_node_in_bounds(data_size, off, n) ? n : NULL;
}

static inline const struct unisu_ohos_trie_node *unisu_param_node_at_ro(
    const struct unisu_ohos_trie_hdr *hdr, uint32_t off)
{
    uint32_t data_size;
    const struct unisu_ohos_trie_node *n;

    if (!hdr || off == 0U)
        return NULL;
    data_size = __atomic_load_n(&hdr->data_size, __ATOMIC_ACQUIRE);
    if (off > data_size || sizeof(struct unisu_ohos_trie_node) > (size_t)(data_size - off))
        return NULL;
    n = (const struct unisu_ohos_trie_node *)(const void *)(hdr->data + off);
    return unisu_param_trie_node_in_bounds(data_size, off, n) ? n : NULL;
}

static inline uint32_t unisu_param_node_payload_bytes(size_t klen, uint32_t alloc_max_val)
{
    return UNISU_PARAM_ALIGN(
        (uint32_t)sizeof(struct unisu_ohos_param_node) + (uint32_t)klen + 1U + alloc_max_val + 1U);
}

static inline bool unisu_param_arena_alloc(struct unisu_ohos_trie_hdr *hdr,
                                           uint32_t need,
                                           bool allow_zero_off,
                                           uint32_t *out_off)
{
    uint32_t data_size;
    uint32_t off;

    if (!hdr || !out_off || need == 0U)
        return false;
    data_size = __atomic_load_n(&hdr->data_size, __ATOMIC_ACQUIRE);
    if (need > data_size)
        return false;

    off = __atomic_load_n(&hdr->curr_offset, __ATOMIC_ACQUIRE);
    for (;;) {
        if (!allow_zero_off && off == 0U)
            return false;
        if (off > data_size || need > data_size - off)
            return false;
        if (__atomic_compare_exchange_n(&hdr->curr_offset, &off, off + need,
                                        false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            *out_off = off;
            return true;
        }
    }
}

static inline bool unisu_param_alloc_trie_node(struct unisu_ohos_trie_hdr *hdr,
                                               const char *seg, uint32_t seg_len,
                                               bool allow_zero_off, uint32_t *out_off)
{
    uint32_t need;
    uint32_t off = 0U;
    struct unisu_ohos_trie_node *n;

    if (!hdr || !seg || !out_off || seg_len == 0U || seg_len >= UNISU_PARAM_NAME_MAX)
        return false;
    need = UNISU_PARAM_ALIGN((uint32_t)sizeof(struct unisu_ohos_trie_node) + seg_len + 1U);
    if (!unisu_param_arena_alloc(hdr, need, allow_zero_off, &off))
        return false;

    n = (struct unisu_ohos_trie_node *)(void *)(hdr->data + off);
    memset(n, 0, need);
    __atomic_store_n(&n->length, (uint16_t)seg_len, __ATOMIC_RELAXED);
    memcpy(n->key, seg, seg_len);
    n->key[seg_len] = '\0';
    __atomic_fetch_add(&hdr->trie_node_count, 1U, __ATOMIC_RELAXED);
    *out_off = off;
    return true;
}

static inline int unisu_param_ws_init(void *mem, uint32_t space_size)
{
    struct unisu_ohos_trie_hdr *hdr = (struct unisu_ohos_trie_hdr *)mem;
    uint32_t root_off = 0U;

    if (!mem || space_size <= sizeof(struct unisu_ohos_trie_hdr) + 64U)
        return -EINVAL;
    memset(mem, 0, space_size);
    __atomic_store_n(&hdr->data_size, space_size - (uint32_t)sizeof(struct unisu_ohos_trie_hdr),
                     __ATOMIC_RELEASE);
    __atomic_store_n(&hdr->curr_offset, 0U, __ATOMIC_RELEASE);
    if (!unisu_param_alloc_trie_node(hdr, "#", 1U, true, &root_off))
        return -ENOSPC;
    __atomic_store_n(&hdr->first_node, root_off, __ATOMIC_RELEASE);
    return 0;
}

static inline bool unisu_param_ws_writer_lock(struct unisu_ohos_trie_hdr *hdr)
{
    for (unsigned spin = 0U; spin < 1048576U; spin++) {
        int64_t cur = __atomic_load_n(&hdr->commit_id, __ATOMIC_ACQUIRE);
        uint64_t ucur = (uint64_t)cur;
        int64_t locked;

        if ((ucur & UNISU_PARAM_HDR_WRITER_LOCK) != 0ULL) {
            if ((spin & 15U) == 15U)
                (void)sched_yield();
            continue;
        }
        locked = (int64_t)(ucur | UNISU_PARAM_HDR_WRITER_LOCK);
        if (__atomic_compare_exchange_n(&hdr->commit_id, &cur, locked,
                                        false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return true;
        }
    }
    return false;
}

static inline void unisu_param_ws_writer_unlock(struct unisu_ohos_trie_hdr *hdr, bool bump_commit)
{
    for (;;) {
        int64_t cur = __atomic_load_n(&hdr->commit_id, __ATOMIC_ACQUIRE);
        uint64_t low = ((uint64_t)cur) & ~UNISU_PARAM_HDR_WRITER_LOCK;
        int64_t next;

        if (bump_commit)
            low = (low + 1ULL) & ~UNISU_PARAM_HDR_WRITER_LOCK;
        next = (int64_t)low;
        if (__atomic_compare_exchange_n(&hdr->commit_id, &cur, next,
                                        false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return;
        }
    }
}

static inline uint64_t unisu_param_ws_commit_id(const void *mem)
{
    const struct unisu_ohos_trie_hdr *hdr = (const struct unisu_ohos_trie_hdr *)mem;

    if (!hdr)
        return 0ULL;
    return ((uint64_t)__atomic_load_n(&hdr->commit_id, __ATOMIC_ACQUIRE)) &
           ~UNISU_PARAM_HDR_WRITER_LOCK;
}

static inline int unisu_param_validate_hdr(const void *mem, size_t file_size)
{
    const struct unisu_ohos_trie_hdr *hdr = (const struct unisu_ohos_trie_hdr *)mem;
    uint32_t data_size;
    uint32_t curr_offset;
    uint32_t first_node;

    if (!mem || file_size <= sizeof(struct unisu_ohos_trie_hdr))
        return -EINVAL;
    data_size = __atomic_load_n(&hdr->data_size, __ATOMIC_ACQUIRE);
    curr_offset = __atomic_load_n(&hdr->curr_offset, __ATOMIC_ACQUIRE);
    first_node = __atomic_load_n(&hdr->first_node, __ATOMIC_ACQUIRE);
    if ((size_t)data_size > file_size - offsetof(struct unisu_ohos_trie_hdr, data))
        return -EINVAL;
    if (curr_offset > data_size || first_node >= data_size)
        return -EINVAL;
    return 0;
}

static inline const struct unisu_ohos_trie_node *unisu_param_find_trie_ro(
    const struct unisu_ohos_trie_hdr *hdr, const char *key, size_t key_len)
{
    const struct unisu_ohos_trie_node *cur;
    const char *rem = key;
    const char *end = key + key_len;

    if (key_len == 0U || key_len >= UNISU_PARAM_NAME_MAX)
        return NULL;
    cur = unisu_param_root_ro(hdr);
    if (!cur)
        return NULL;

    for (;;) {
        const char *dot = (const char *)memchr(rem, '.', (size_t)(end - rem));
        uint32_t seg_len = (uint32_t)((dot ? dot : end) - rem);
        uint32_t child_off;
        const struct unisu_ohos_trie_node *sub;
        unsigned steps = 0U;

        if (seg_len == 0U)
            return NULL;
        child_off = __atomic_load_n(&cur->child, __ATOMIC_ACQUIRE);
        sub = (child_off != 0U) ? unisu_param_node_at_ro(hdr, child_off) : NULL;
        while (sub != NULL) {
            int cmp = unisu_param_cmp_key(sub, rem, seg_len);
            uint32_t next_off;
            if (cmp == 0)
                break;
            if (++steps > UNISU_PARAM_TRIE_MAX_STEPS)
                return NULL;
            next_off = (cmp < 0)
                       ? __atomic_load_n(&sub->left, __ATOMIC_ACQUIRE)
                       : __atomic_load_n(&sub->right, __ATOMIC_ACQUIRE);
            sub = unisu_param_node_at_ro(hdr, next_off);
        }
        if (!sub)
            return NULL;
        cur = sub;
        if (!dot)
            break;
        rem = dot + 1;
        if (rem >= end)
            return NULL;
    }
    return cur;
}

static inline struct unisu_ohos_trie_node *unisu_param_find_or_add_trie(
    struct unisu_ohos_trie_hdr *hdr, const char *key, size_t key_len)
{
    struct unisu_ohos_trie_node *cur;
    const char *rem = key;
    const char *end = key + key_len;

    if (key_len == 0U || key_len >= UNISU_PARAM_NAME_MAX)
        return NULL;
    cur = unisu_param_root(hdr);
    if (!cur)
        return NULL;

    for (;;) {
        const char *dot = (const char *)memchr(rem, '.', (size_t)(end - rem));
        uint32_t seg_len = (uint32_t)((dot ? dot : end) - rem);
        uint32_t child_off;
        struct unisu_ohos_trie_node *matched = NULL;

        if (seg_len == 0U)
            return NULL;
        child_off = __atomic_load_n(&cur->child, __ATOMIC_ACQUIRE);
        if (child_off == 0U) {
            uint32_t noff = 0U;
            uint32_t expected = 0U;
            if (!unisu_param_alloc_trie_node(hdr, rem, seg_len, false, &noff))
                return NULL;
            if (__atomic_compare_exchange_n(&cur->child, &expected, noff,
                                            false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                matched = unisu_param_node_at(hdr, noff);
            } else {
                child_off = expected;
            }
        }
        if (!matched) {
            struct unisu_ohos_trie_node *sub = unisu_param_node_at(hdr, child_off);
            unsigned steps = 0U;
            while (sub != NULL) {
                int cmp = unisu_param_cmp_key(sub, rem, seg_len);
                if (cmp == 0) {
                    matched = sub;
                    break;
                }
                if (++steps > UNISU_PARAM_TRIE_MAX_STEPS)
                    return NULL;
                if (cmp < 0) {
                    uint32_t loff = __atomic_load_n(&sub->left, __ATOMIC_ACQUIRE);
                    if (loff == 0U) {
                        uint32_t noff = 0U;
                        uint32_t expected = 0U;
                        if (!unisu_param_alloc_trie_node(hdr, rem, seg_len, false, &noff))
                            return NULL;
                        if (__atomic_compare_exchange_n(&sub->left, &expected, noff,
                                                        false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                            matched = unisu_param_node_at(hdr, noff);
                            break;
                        }
                        loff = expected;
                    }
                    sub = unisu_param_node_at(hdr, loff);
                } else {
                    uint32_t roff = __atomic_load_n(&sub->right, __ATOMIC_ACQUIRE);
                    if (roff == 0U) {
                        uint32_t noff = 0U;
                        uint32_t expected = 0U;
                        if (!unisu_param_alloc_trie_node(hdr, rem, seg_len, false, &noff))
                            return NULL;
                        if (__atomic_compare_exchange_n(&sub->right, &expected, noff,
                                                        false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                            matched = unisu_param_node_at(hdr, noff);
                            break;
                        }
                        roff = expected;
                    }
                    sub = unisu_param_node_at(hdr, roff);
                }
            }
        }
        if (!matched)
            return NULL;
        cur = matched;
        if (!dot)
            break;
        rem = dot + 1;
        if (rem >= end)
            return NULL;
    }
    return cur;
}

/* C11/TSan data-race-free seqlock payload copy helpers (Boehm 2012) */
static inline void unisu_seqlock_load_bytes(char *dst, const char *src, size_t len)
{
    for (size_t i = 0U; i < len; i++)
        dst[i] = __atomic_load_n(&src[i], __ATOMIC_RELAXED);
}

static inline void unisu_seqlock_store_bytes(char *dst, const char *src, size_t len)
{
    for (size_t i = 0U; i < len; i++)
        __atomic_store_n(&dst[i], src[i], __ATOMIC_RELAXED);
}

/* Seqlock-safe lockless reader matching OpenHarmony ReadParamWithCheck */
static inline int unisu_param_ws_get(const void *mem, size_t file_size,
                                     const char *key, char *out_val, size_t out_cap)
{
    const struct unisu_ohos_trie_hdr *hdr = (const struct unisu_ohos_trie_hdr *)mem;
    uint32_t data_size;
    size_t klen;
    unsigned retries;

    if (!key || !out_val || out_cap == 0U)
        return -EINVAL;
    out_val[0] = '\0';
    if (unisu_param_validate_hdr(mem, file_size) != 0)
        return -EINVAL;

    data_size = __atomic_load_n(&hdr->data_size, __ATOMIC_ACQUIRE);
    klen = strlen(key);
    for (retries = 0U; retries < 65536U; retries++) {
        const struct unisu_ohos_trie_node *tn = unisu_param_find_trie_ro(hdr, key, klen);
        uint32_t d_idx;
        const struct unisu_ohos_param_node *pn;
        uint32_t cid1, cid2;
        uint16_t vlen;
        uint8_t klen_stored;
        size_t req_bytes;

        if (!tn)
            return -ENOENT;
        d_idx = __atomic_load_n(&tn->data_index, __ATOMIC_ACQUIRE);
        if (d_idx == 0U || d_idx > data_size ||
            sizeof(struct unisu_ohos_param_node) > (size_t)(data_size - d_idx))
            return -ENOENT;

        pn = (const struct unisu_ohos_param_node *)(const void *)(hdr->data + d_idx);
        cid1 = __atomic_load_n(&pn->commit_id, __ATOMIC_ACQUIRE);
        if ((cid1 & UNISU_PARAM_FLAGS_MODIFY) != 0U) {
            if ((retries & 15U) == 15U)
                (void)sched_yield();
            continue;
        }

        vlen = __atomic_load_n(&pn->value_length, __ATOMIC_RELAXED);
        klen_stored = __atomic_load_n(&pn->key_length, __ATOMIC_RELAXED);
        req_bytes = sizeof(struct unisu_ohos_param_node) + klen + 1U + (size_t)vlen + 1U;
        if (klen_stored != klen || req_bytes > (size_t)(data_size - d_idx))
            continue;
        if ((size_t)vlen + 1U > out_cap) {
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            cid2 = __atomic_load_n(&pn->commit_id, __ATOMIC_ACQUIRE);
            if (cid1 == cid2 && __atomic_load_n(&tn->data_index, __ATOMIC_ACQUIRE) == d_idx)
                return -ENOSPC;
            continue;
        }

        unisu_seqlock_load_bytes(out_val, pn->data + klen + 1U, vlen);
        out_val[vlen] = '\0';

        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        cid2 = __atomic_load_n(&pn->commit_id, __ATOMIC_ACQUIRE);
        if (cid1 == cid2 && __atomic_load_n(&tn->data_index, __ATOMIC_ACQUIRE) == d_idx)
            return 0;
    }
    return -EAGAIN;
}

static inline bool unisu_param_try_lock_modify(struct unisu_ohos_param_node *pn,
                                               uint32_t *out_old_cid)
{
    for (unsigned spin = 0U; spin < 65536U; spin++) {
        uint32_t cid = __atomic_load_n(&pn->commit_id, __ATOMIC_ACQUIRE);
        if ((cid & UNISU_PARAM_FLAGS_MODIFY) != 0U) {
            if ((spin & 15U) == 15U)
                (void)sched_yield();
            continue;
        }
        if (__atomic_compare_exchange_n(&pn->commit_id, &cid,
                                        cid | UNISU_PARAM_FLAGS_MODIFY,
                                        false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            *out_old_cid = cid;
            return true;
        }
    }
    return false;
}

/*
 * Determine whether an existing ParamNode has a provably sufficient allocated
 * capacity for an in-place update of length `want_vlen`.
 *   1. Nodes allocated by UniSU record their exact allocated max value length
 *      in commit_id[27:16] AND a verified 8-byte trailer immediately following
 *      the aligned payload. In-place updates strictly obey this recorded cap.
 *   2. External nodes without a verified capacity record NEVER use inferred
 *      slot sizes (e.g. type-based or long-value heuristics): long values always
 *      reallocate, and short values may only overwrite in-place when
 *      want_vlen <= cur_vlen within verified arena bounds.
 */
static inline bool unisu_param_can_update_inplace(const struct unisu_ohos_trie_hdr *hdr,
                                                  uint32_t data_size, uint32_t d_idx,
                                                  const struct unisu_ohos_param_node *pn,
                                                  const char *key, size_t klen,
                                                  uint32_t old_cid, size_t want_vlen)
{
    uint8_t stored_klen = __atomic_load_n(&pn->key_length, __ATOMIC_RELAXED);
    uint16_t cur_vlen = __atomic_load_n(&pn->value_length, __ATOMIC_RELAXED);
    uint32_t recorded_cap = (old_cid & UNISU_PARAM_FLAGS_CAP_MASK) >> UNISU_PARAM_FLAGS_CAP_SHIFT;
    size_t hdr_and_key;
    size_t need_bytes;

    if (d_idx == 0U || d_idx > data_size || stored_klen != klen)
        return false;
    hdr_and_key = sizeof(struct unisu_ohos_param_node) + klen + 1U;
    if (hdr_and_key > (size_t)(data_size - d_idx))
        return false;
    if (memcmp(pn->data, key, klen) != 0 || pn->data[klen] != '=')
        return false;
    if (hdr_and_key + (size_t)cur_vlen + 1U > (size_t)(data_size - d_idx))
        return false;
    need_bytes = hdr_and_key + want_vlen + 1U;
    if (need_bytes > (size_t)(data_size - d_idx))
        return false;

    if (recorded_cap > 0U && recorded_cap < UNISU_PARAM_CONST_VALUE_MAX) {
        uint32_t payload_len = unisu_param_node_payload_bytes(klen, recorded_cap);
        size_t total_len = (size_t)payload_len + sizeof(struct unisu_ohos_param_cap_trailer);
        uint32_t cur_off = __atomic_load_n(&hdr->curr_offset, __ATOMIC_ACQUIRE);

        if (total_len <= (size_t)(data_size - d_idx) &&
            d_idx <= cur_off && total_len <= (size_t)(cur_off - d_idx)) {
            struct unisu_ohos_param_cap_trailer tr;
            memcpy(&tr, hdr->data + d_idx + payload_len, sizeof(tr));
            if (tr.magic == UNISU_PARAM_CAP_MAGIC &&
                tr.cap_and_klen == ((recorded_cap << 16) | (uint32_t)klen) &&
                recorded_cap >= cur_vlen) {
                return want_vlen <= (size_t)recorded_cap;
            }
        }
        /* Recorded capacity could not be proven against trailer: force reallocation */
        return false;
    }

    /* External node with no recorded capacity: never infer capacity for long values or growth */
    if (want_vlen >= UNISU_PARAM_VALUE_MAX || cur_vlen >= UNISU_PARAM_VALUE_MAX)
        return false;
    return want_vlen <= (size_t)cur_vlen;
}

/*
 * Hot-override or insert parameter (including const.* / ro.* read-only properties)
 * in a mapped /dev/__parameters__/<type> workspace using a region-level atomic
 * writer lock (serialized across threads & MAP_SHARED processes) plus OpenHarmony's
 * exact seqlock protocol (PARAM_FLAGS_MODIFY + commitId increment + arena tail
 * reallocation when proven slot capacity cannot accommodate the new value).
 */
static inline int unisu_param_ws_set_locked(struct unisu_ohos_trie_hdr *hdr,
                                            uint32_t data_size,
                                            const char *key, size_t klen,
                                            const char *val, size_t vlen,
                                            bool create_if_missing)
{
    struct unisu_ohos_trie_node *tn;

    if (create_if_missing) {
        tn = unisu_param_find_or_add_trie(hdr, key, klen);
    } else {
        tn = (struct unisu_ohos_trie_node *)(uintptr_t)unisu_param_find_trie_ro(hdr, key, klen);
    }
    if (!tn)
        return create_if_missing ? -ENOSPC : -ENOENT;

    for (unsigned attempt = 0U; attempt < 64U; attempt++) {
        uint32_t d_idx = __atomic_load_n(&tn->data_index, __ATOMIC_ACQUIRE);

        if (d_idx != 0U && d_idx <= data_size &&
            sizeof(struct unisu_ohos_param_node) <= (size_t)(data_size - d_idx)) {
            struct unisu_ohos_param_node *pn =
                (struct unisu_ohos_param_node *)(void *)(hdr->data + d_idx);
            uint32_t old_cid = 0U;

            if (!unisu_param_try_lock_modify(pn, &old_cid))
                return -EAGAIN;

            /* Re-verify data_index after acquiring MODIFY so we never update a retired slot */
            if (__atomic_load_n(&tn->data_index, __ATOMIC_ACQUIRE) != d_idx) {
                __atomic_store_n(&pn->commit_id, old_cid, __ATOMIC_RELEASE);
                continue;
            }

            if (unisu_param_can_update_inplace(hdr, data_size, d_idx, pn, key, klen, old_cid, vlen)) {
                uint32_t flags_keep = old_cid & ~(UNISU_PARAM_FLAGS_MODIFY | UNISU_PARAM_FLAGS_COMMITID);
                uint32_t next_seq = ((old_cid & UNISU_PARAM_FLAGS_COMMITID) + 1U) & UNISU_PARAM_FLAGS_COMMITID;

                __atomic_thread_fence(__ATOMIC_RELEASE);
                unisu_seqlock_store_bytes(pn->data + klen + 1U, val, vlen);
                __atomic_store_n(&pn->data[klen + 1U + vlen], '\0', __ATOMIC_RELAXED);
                __atomic_store_n(&pn->value_length, (uint16_t)vlen, __ATOMIC_RELEASE);
                __atomic_store_n(&pn->commit_id, flags_keep | next_seq, __ATOMIC_RELEASE);
                return 0;
            }

            /* Release MODIFY untouched so readers keep seeing the old intact value during/after realloc */
            __atomic_store_n(&pn->commit_id, old_cid, __ATOMIC_RELEASE);
        }

        /* Allocate new ParamNode with verified exact capacity metadata at curr_offset */
        {
            uint32_t alloc_max_val = (vlen >= UNISU_PARAM_VALUE_MAX)
                                     ? (uint32_t)vlen
                                     : (UNISU_PARAM_VALUE_MAX - 1U);
            uint32_t payload_len = unisu_param_node_payload_bytes(klen, alloc_max_val);
            uint32_t real_len = payload_len + (uint32_t)sizeof(struct unisu_ohos_param_cap_trailer);
            uint32_t new_off = 0U;
            struct unisu_ohos_param_node *npn;
            struct unisu_ohos_param_cap_trailer tr;
            uint32_t base_flags;
            uint32_t expected_idx = d_idx;

            if (!unisu_param_arena_alloc(hdr, real_len, false, &new_off))
                return -ENOSPC;

            npn = (struct unisu_ohos_param_node *)(void *)(hdr->data + new_off);
            memset(npn, 0, real_len);
            npn->type = UNISU_PARAM_TYPE_STRING;
            npn->key_length = (uint8_t)klen;
            npn->value_length = (uint16_t)vlen;
            memcpy(npn->data, key, klen);
            npn->data[klen] = '=';
            memcpy(npn->data + klen + 1U, val, vlen);
            npn->data[klen + 1U + vlen] = '\0';

            tr.magic = UNISU_PARAM_CAP_MAGIC;
            tr.cap_and_klen = (alloc_max_val << 16) | (uint32_t)klen;
            memcpy(hdr->data + new_off + payload_len, &tr, sizeof(tr));

            base_flags = (alloc_max_val << UNISU_PARAM_FLAGS_CAP_SHIFT);
            if (strncmp(key, "persist.", 8U) == 0)
                base_flags |= UNISU_PARAM_FLAGS_PERSIST;
            __atomic_store_n(&npn->commit_id, base_flags | 1U, __ATOMIC_RELEASE);

            if (__atomic_compare_exchange_n(&tn->data_index, &expected_idx, new_off,
                                            false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                if (expected_idx == 0U)
                    __atomic_fetch_add(&hdr->param_node_count, 1U, __ATOMIC_RELAXED);
                return 0;
            }
        }
    }
    return -EAGAIN;
}

static inline int unisu_param_ws_set(void *mem, size_t file_size,
                                     const char *key, const char *val,
                                     bool create_if_missing)
{
    struct unisu_ohos_trie_hdr *hdr = (struct unisu_ohos_trie_hdr *)mem;
    uint32_t data_size;
    size_t klen, vlen;
    int rc;

    if (!key || !val)
        return -EINVAL;
    if (unisu_param_validate_hdr(mem, file_size) != 0)
        return -EINVAL;

    data_size = __atomic_load_n(&hdr->data_size, __ATOMIC_ACQUIRE);
    klen = strlen(key);
    vlen = strlen(val);
    if (klen == 0U || klen >= UNISU_PARAM_NAME_MAX || vlen >= UNISU_PARAM_CONST_VALUE_MAX)
        return -EINVAL;

    if (!unisu_param_ws_writer_lock(hdr))
        return -EAGAIN;

    rc = unisu_param_ws_set_locked(hdr, data_size, key, klen, val, vlen, create_if_missing);
    unisu_param_ws_writer_unlock(hdr, rc == 0);
    return rc;
}

#endif /* UNISU_PUB_OHOS_PARAM_H */

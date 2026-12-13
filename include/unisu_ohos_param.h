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
#define UNISU_PARAM_FLAGS_COMMITID   0x0000FFFFU

#define UNISU_PARAM_TYPE_STRING      0x00U
#define UNISU_PARAM_TYPE_INT         0x01U
#define UNISU_PARAM_TYPE_BOOL        0x02U

#define UNISU_PARAM_VALUE_MAX        96U
#define UNISU_PARAM_CONST_VALUE_MAX  4096U
#define UNISU_PARAM_NAME_MAX         96U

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

_Static_assert(offsetof(struct unisu_ohos_trie_hdr, data) == 44, "ParamTrieHeader.data offset must be 44");
_Static_assert(sizeof(struct unisu_ohos_trie_hdr) == 48, "ParamTrieHeader sizeof must be 48 on LP64");
_Static_assert(offsetof(struct unisu_ohos_trie_node, key) == 24, "ParamTrieNode.key offset must be 24");
_Static_assert(offsetof(struct unisu_ohos_param_node, data) == 8, "ParamNode.data offset must be 8");

static inline int unisu_param_cmp_key(const struct unisu_ohos_trie_node *node,
                                      const char *seg, uint32_t seg_len)
{
    if (node->length > seg_len)
        return -1;
    if (node->length < seg_len)
        return 1;
    return memcmp(node->key, seg, seg_len);
}

static inline struct unisu_ohos_trie_node *unisu_param_root(struct unisu_ohos_trie_hdr *hdr)
{
    if (!hdr || hdr->first_node >= hdr->data_size)
        return NULL;
    return (struct unisu_ohos_trie_node *)(void *)(hdr->data + hdr->first_node);
}

static inline const struct unisu_ohos_trie_node *unisu_param_root_ro(
    const struct unisu_ohos_trie_hdr *hdr)
{
    if (!hdr || hdr->first_node >= hdr->data_size)
        return NULL;
    return (const struct unisu_ohos_trie_node *)(const void *)(hdr->data + hdr->first_node);
}

static inline struct unisu_ohos_trie_node *unisu_param_node_at(struct unisu_ohos_trie_hdr *hdr,
                                                               uint32_t off)
{
    if (!hdr || off == 0U || off >= hdr->data_size)
        return NULL;
    return (struct unisu_ohos_trie_node *)(void *)(hdr->data + off);
}

static inline const struct unisu_ohos_trie_node *unisu_param_node_at_ro(
    const struct unisu_ohos_trie_hdr *hdr, uint32_t off)
{
    if (!hdr || off == 0U || off >= hdr->data_size)
        return NULL;
    return (const struct unisu_ohos_trie_node *)(const void *)(hdr->data + off);
}

static inline uint32_t unisu_param_slot_max_val(uint8_t type, uint16_t cur_val_len)
{
    if (cur_val_len > UNISU_PARAM_VALUE_MAX)
        return UNISU_PARAM_CONST_VALUE_MAX - 1U;
    if ((type & 0x0FU) == UNISU_PARAM_TYPE_BOOL)
        return 7U;
    if ((type & 0x0FU) == UNISU_PARAM_TYPE_INT)
        return 31U;
    return UNISU_PARAM_VALUE_MAX - 1U;
}

static inline uint32_t unisu_param_alloc_trie_node(struct unisu_ohos_trie_hdr *hdr,
                                                   const char *seg, uint32_t seg_len,
                                                   bool allow_zero_off)
{
    uint32_t need = UNISU_PARAM_ALIGN((uint32_t)sizeof(struct unisu_ohos_trie_node) + seg_len + 1U);
    uint32_t off = hdr->curr_offset;
    struct unisu_ohos_trie_node *n;

    if (!allow_zero_off && off == 0U)
        return 0U;
    if (off + need >= hdr->data_size)
        return 0U;

    n = (struct unisu_ohos_trie_node *)(void *)(hdr->data + off);
    memset(n, 0, sizeof(*n));
    n->length = (uint16_t)seg_len;
    memcpy(n->key, seg, seg_len);
    n->key[seg_len] = '\0';
    hdr->curr_offset = off + need;
    hdr->trie_node_count++;
    return off;
}

static inline int unisu_param_ws_init(void *mem, uint32_t space_size)
{
    struct unisu_ohos_trie_hdr *hdr = (struct unisu_ohos_trie_hdr *)mem;

    if (!mem || space_size <= sizeof(struct unisu_ohos_trie_hdr) + 64U)
        return -EINVAL;
    memset(mem, 0, space_size);
    hdr->data_size = space_size - (uint32_t)sizeof(struct unisu_ohos_trie_hdr);
    hdr->curr_offset = 0U;
    (void)unisu_param_alloc_trie_node(hdr, "#", 1U, true);
    hdr->first_node = 0U;
    return 0;
}

static inline int unisu_param_validate_hdr(const void *mem, size_t file_size)
{
    const struct unisu_ohos_trie_hdr *hdr = (const struct unisu_ohos_trie_hdr *)mem;

    if (!mem || file_size <= sizeof(struct unisu_ohos_trie_hdr))
        return -EINVAL;
    if ((size_t)offsetof(struct unisu_ohos_trie_hdr, data) + (size_t)hdr->data_size > file_size)
        return -EINVAL;
    if (hdr->curr_offset > hdr->data_size || hdr->first_node >= hdr->data_size)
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
        const struct unisu_ohos_trie_node *sub;

        if (seg_len == 0U)
            return NULL;
        sub = (cur->child != 0U) ? unisu_param_node_at_ro(hdr, cur->child) : NULL;
        while (sub != NULL) {
            int cmp = unisu_param_cmp_key(sub, rem, seg_len);
            if (cmp == 0)
                break;
            sub = unisu_param_node_at_ro(hdr, (cmp < 0) ? sub->left : sub->right);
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

        if (seg_len == 0U)
            return NULL;
        if (cur->child == 0U) {
            uint32_t noff = unisu_param_alloc_trie_node(hdr, rem, seg_len, false);
            if (noff == 0U)
                return NULL;
            __atomic_store_n(&cur->child, noff, __ATOMIC_RELEASE);
            cur = unisu_param_node_at(hdr, noff);
        } else {
            struct unisu_ohos_trie_node *sub = unisu_param_node_at(hdr, cur->child);
            while (sub != NULL) {
                int cmp = unisu_param_cmp_key(sub, rem, seg_len);
                if (cmp == 0) {
                    cur = sub;
                    break;
                }
                if (cmp < 0) {
                    if (sub->left == 0U) {
                        uint32_t noff = unisu_param_alloc_trie_node(hdr, rem, seg_len, false);
                        if (noff == 0U)
                            return NULL;
                        __atomic_store_n(&sub->left, noff, __ATOMIC_RELEASE);
                        cur = unisu_param_node_at(hdr, noff);
                        break;
                    }
                    sub = unisu_param_node_at(hdr, sub->left);
                } else {
                    if (sub->right == 0U) {
                        uint32_t noff = unisu_param_alloc_trie_node(hdr, rem, seg_len, false);
                        if (noff == 0U)
                            return NULL;
                        __atomic_store_n(&sub->right, noff, __ATOMIC_RELEASE);
                        cur = unisu_param_node_at(hdr, noff);
                        break;
                    }
                    sub = unisu_param_node_at(hdr, sub->right);
                }
            }
        }
        if (!cur)
            return NULL;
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
    size_t klen;
    unsigned retries;

    if (!key || !out_val || out_cap == 0U)
        return -EINVAL;
    out_val[0] = '\0';
    if (unisu_param_validate_hdr(mem, file_size) != 0)
        return -EINVAL;

    klen = strlen(key);
    for (retries = 0U; retries < 65536U; retries++) {
        const struct unisu_ohos_trie_node *tn = unisu_param_find_trie_ro(hdr, key, klen);
        uint32_t d_idx;
        const struct unisu_ohos_param_node *pn;
        uint32_t cid1, cid2;
        uint16_t vlen;
        uint8_t klen_stored;

        if (!tn)
            return -ENOENT;
        d_idx = __atomic_load_n(&tn->data_index, __ATOMIC_ACQUIRE);
        if (d_idx == 0U || d_idx + sizeof(struct unisu_ohos_param_node) >= hdr->data_size)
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
        if (klen_stored != klen ||
            d_idx + sizeof(struct unisu_ohos_param_node) + klen + 1U + vlen >= hdr->data_size)
            continue;
        if (vlen + 1U > out_cap)
            return -ENOSPC;

        unisu_seqlock_load_bytes(out_val, pn->data + klen + 1U, vlen);
        out_val[vlen] = '\0';

        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        cid2 = __atomic_load_n(&pn->commit_id, __ATOMIC_ACQUIRE);
        if (cid1 == cid2 && __atomic_load_n(&tn->data_index, __ATOMIC_ACQUIRE) == d_idx)
            return 0;
    }
    return -EAGAIN;
}

/*
 * Hot-override or insert parameter (including const.* / ro.* read-only properties)
 * in a mapped /dev/__parameters__/<type> workspace using OpenHarmony's exact seqlock
 * protocol (PARAM_FLAGS_MODIFY + commitId increment + arena tail reallocation when
 * new value exceeds original slot capacity).
 */
static inline int unisu_param_ws_set(void *mem, size_t file_size,
                                     const char *key, const char *val,
                                     bool create_if_missing)
{
    struct unisu_ohos_trie_hdr *hdr = (struct unisu_ohos_trie_hdr *)mem;
    struct unisu_ohos_trie_node *tn;
    size_t klen, vlen;
    uint32_t d_idx;

    if (!key || !val)
        return -EINVAL;
    if (unisu_param_validate_hdr(mem, file_size) != 0)
        return -EINVAL;

    klen = strlen(key);
    vlen = strlen(val);
    if (klen == 0U || klen >= UNISU_PARAM_NAME_MAX || vlen >= UNISU_PARAM_CONST_VALUE_MAX)
        return -EINVAL;

    if (create_if_missing) {
        tn = unisu_param_find_or_add_trie(hdr, key, klen);
    } else {
        tn = (struct unisu_ohos_trie_node *)(uintptr_t)unisu_param_find_trie_ro(hdr, key, klen);
    }
    if (!tn)
        return -ENOENT;

    d_idx = __atomic_load_n(&tn->data_index, __ATOMIC_ACQUIRE);
    if (d_idx != 0U && d_idx + sizeof(struct unisu_ohos_param_node) < hdr->data_size) {
        struct unisu_ohos_param_node *pn =
            (struct unisu_ohos_param_node *)(void *)(hdr->data + d_idx);
        uint8_t cur_type = __atomic_load_n(&pn->type, __ATOMIC_RELAXED);
        uint16_t cur_vlen = __atomic_load_n(&pn->value_length, __ATOMIC_RELAXED);
        uint32_t max_slot = unisu_param_slot_max_val(cur_type, cur_vlen);

        if (vlen <= max_slot &&
            d_idx + sizeof(struct unisu_ohos_param_node) + klen + 1U + vlen < hdr->data_size) {
            uint32_t old_cid = __atomic_fetch_or(&pn->commit_id, UNISU_PARAM_FLAGS_MODIFY, __ATOMIC_ACQ_REL);
            uint32_t flags_keep = old_cid & ~(UNISU_PARAM_FLAGS_MODIFY | UNISU_PARAM_FLAGS_COMMITID);
            uint32_t next_seq = ((old_cid & UNISU_PARAM_FLAGS_COMMITID) + 1U) & UNISU_PARAM_FLAGS_COMMITID;

            unisu_seqlock_store_bytes(pn->data + klen + 1U, val, vlen);
            __atomic_store_n(&pn->data[klen + 1U + vlen], '\0', __ATOMIC_RELAXED);
            __atomic_store_n(&pn->value_length, (uint16_t)vlen, __ATOMIC_RELEASE);
            __atomic_store_n(&pn->commit_id, flags_keep | next_seq, __ATOMIC_RELEASE);
            __atomic_fetch_add(&hdr->commit_id, 1LL, __ATOMIC_ACQ_REL);
            return 0;
        }
    }

    /* Allocate new ParamNode at curr_offset (new key or value outgrew original slot) */
    {
        uint32_t alloc_val_cap = (vlen >= UNISU_PARAM_VALUE_MAX)
                                 ? (uint32_t)(vlen + 1U)
                                 : UNISU_PARAM_VALUE_MAX;
        uint32_t real_len = UNISU_PARAM_ALIGN(
            (uint32_t)sizeof(struct unisu_ohos_param_node) + (uint32_t)klen + 2U + alloc_val_cap);
        uint32_t new_off = hdr->curr_offset;
        struct unisu_ohos_param_node *npn;

        if (new_off == 0U || new_off + real_len >= hdr->data_size)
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
        if (strncmp(key, "persist.", 8U) == 0)
            npn->commit_id = UNISU_PARAM_FLAGS_PERSIST | 1U;
        else
            npn->commit_id = 1U;

        hdr->curr_offset = new_off + real_len;
        if (d_idx == 0U)
            hdr->param_node_count++;

        __atomic_store_n(&tn->data_index, new_off, __ATOMIC_RELEASE);
        __atomic_fetch_add(&hdr->commit_id, 1LL, __ATOMIC_ACQ_REL);
    }
    return 0;
}

#endif /* UNISU_PUB_OHOS_PARAM_H */

/* SPDX-License-Identifier: Apache-2.0 */
/*
 * omnisu_elf_aps2.h - Strict, Overflow-Safe Android/OpenHarmony APS2
 * DT_ANDROID_RELA (0x60000011) SLEB128 Packed Relocation Decoder.
 *
 * HarmonyOS NEXT 7.0 platform DSOs (libace_napi.z.so, libruntime.z.so) pack
 * R_AARCH64_GLOB_DAT relocations inside DT_ANDROID_RELA rather than DT_RELA.
 */
#ifndef OMNISU_ELF_APS2_H
#define OMNISU_ELF_APS2_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef DT_ANDROID_RELA
#define DT_ANDROID_RELA   0x60000011
#endif
#ifndef DT_ANDROID_RELASZ
#define DT_ANDROID_RELASZ 0x60000012
#endif

#define OMNISU_APS2_FLAG_GROUPED_BY_INFO         (1ULL << 0)
#define OMNISU_APS2_FLAG_GROUPED_BY_OFFSET_DELTA (1ULL << 1)
#define OMNISU_APS2_FLAG_GROUPED_BY_ADDEND       (1ULL << 2)
#define OMNISU_APS2_FLAG_GROUP_HAS_ADDEND        (1ULL << 3)
#define OMNISU_APS2_FLAG_MASK                    0x0FULL
#define OMNISU_APS2_MAX_RELOCS                   10000000LL

typedef void (*omnisu_aps2_reloc_cb_t)(uint64_t r_offset, uint64_t r_info,
                                      int64_t r_addend, void *ctx);

static inline bool omnisu_aps2_read_sleb128(const uint8_t *buf, size_t len,
                                           size_t *pos, int64_t *out)
{
    uint64_t uval = 0ULL;
    unsigned int shift = 0U;

    if (!buf || !pos || !out)
        return false;

    while (*pos < len) {
        uint8_t b = buf[(*pos)++];
        if (shift < 63U) {
            uval |= (uint64_t)(b & 0x7FU) << shift;
            shift += 7U;
            if ((b & 0x80U) == 0U) {
                if ((b & 0x40U) != 0U)
                    uval |= (~0ULL << shift);
                *out = (int64_t)uval;
                return true;
            }
        } else {
            /* 10th byte (bit 63): must terminate and carry canonical sign bits */
            if ((b & 0x80U) != 0U)
                return false;
            if (b != 0x00U && b != 0x7FU)
                return false;
            uval |= (uint64_t)(b & 0x01U) << 63U;
            *out = (int64_t)uval;
            return true;
        }
    }
    return false;
}

/*
 * Decode an APS2 DT_ANDROID_RELA buffer and invoke cb() for each relocation.
 * Returns number of decoded relocations (>= 0) on success, or -EBADMSG/-EINVAL.
 */
static inline int64_t omnisu_aps2_decode_rela(const uint8_t *buf, size_t len,
                                             omnisu_aps2_reloc_cb_t cb, void *ctx)
{
    size_t pos = 4U;
    int64_t num_relocs = 0;
    int64_t init_off = 0;
    int64_t rem;
    uint64_t r_offset;
    uint64_t r_addend = 0ULL;

    if (!buf || !cb)
        return -EINVAL;
    if (len < 6U || memcmp(buf, "APS2", 4U) != 0)
        return -EBADMSG;

    if (!omnisu_aps2_read_sleb128(buf, len, &pos, &num_relocs) ||
        !omnisu_aps2_read_sleb128(buf, len, &pos, &init_off))
        return -EBADMSG;
    if (num_relocs < 0 || num_relocs > OMNISU_APS2_MAX_RELOCS)
        return -EBADMSG;

    r_offset = (uint64_t)init_off;
    rem = num_relocs;

    while (rem > 0) {
        int64_t grp_sz = 0;
        int64_t grp_flags_s = 0;
        uint64_t grp_flags;
        int64_t grp_off_delta = 0;
        int64_t grp_info = 0;
        bool by_info, by_off, by_addend, has_addend;

        if (!omnisu_aps2_read_sleb128(buf, len, &pos, &grp_sz) ||
            !omnisu_aps2_read_sleb128(buf, len, &pos, &grp_flags_s))
            return -EBADMSG;
        if (grp_sz <= 0 || grp_sz > rem || grp_flags_s < 0)
            return -EBADMSG;
        grp_flags = (uint64_t)grp_flags_s;
        if ((grp_flags & ~OMNISU_APS2_FLAG_MASK) != 0ULL)
            return -EBADMSG;

        by_info    = (grp_flags & OMNISU_APS2_FLAG_GROUPED_BY_INFO) != 0ULL;
        by_off     = (grp_flags & OMNISU_APS2_FLAG_GROUPED_BY_OFFSET_DELTA) != 0ULL;
        by_addend  = (grp_flags & OMNISU_APS2_FLAG_GROUPED_BY_ADDEND) != 0ULL;
        has_addend = (grp_flags & OMNISU_APS2_FLAG_GROUP_HAS_ADDEND) != 0ULL;

        if (by_off && !omnisu_aps2_read_sleb128(buf, len, &pos, &grp_off_delta))
            return -EBADMSG;
        if (by_info && !omnisu_aps2_read_sleb128(buf, len, &pos, &grp_info))
            return -EBADMSG;
        if (has_addend && by_addend) {
            int64_t add_d = 0;
            if (!omnisu_aps2_read_sleb128(buf, len, &pos, &add_d))
                return -EBADMSG;
            r_addend += (uint64_t)add_d;
        }
        if (!has_addend)
            r_addend = 0ULL;

        for (int64_t k = 0; k < grp_sz; k++) {
            int64_t off_d = grp_off_delta;
            int64_t info_v = grp_info;

            if (!by_off && !omnisu_aps2_read_sleb128(buf, len, &pos, &off_d))
                return -EBADMSG;
            r_offset += (uint64_t)off_d;

            if (!by_info && !omnisu_aps2_read_sleb128(buf, len, &pos, &info_v))
                return -EBADMSG;

            if (has_addend && !by_addend) {
                int64_t add_d = 0;
                if (!omnisu_aps2_read_sleb128(buf, len, &pos, &add_d))
                    return -EBADMSG;
                r_addend += (uint64_t)add_d;
            }

            cb(r_offset, (uint64_t)info_v, (int64_t)r_addend, ctx);
        }
        rem -= grp_sz;
    }

    if (pos != len)
        return -EBADMSG;
    return num_relocs;
}

#endif /* OMNISU_ELF_APS2_H */

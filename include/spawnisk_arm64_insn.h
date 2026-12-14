/* SPDX-License-Identifier: Apache-2.0 */
/*
 * spawnisk_arm64_insn.h - Complete ARM64 (A64) BTI / PAC-RET Prologue Analyzer,
 * PC-Relative Instruction Relocator (ADRP / ADR / B / BL / B.cond / CBZ / CBNZ /
 * TBZ / TBNZ / LDR literal), BTI c Trampoline Synthesizer, and IC/DC Cache
 * Maintenance Primitives shared between Spawnisk runtime and 3-mode host tests.
 */
#ifndef UNISU_PUB_SPAWNISK_ARM64_INSN_H
#define UNISU_PUB_SPAWNISK_ARM64_INSN_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define A64_INSN_NOP       0xD503201FU
#define A64_INSN_BTI       0xD503241FU
#define A64_INSN_BTI_C     0xD503245FU
#define A64_INSN_BTI_J     0xD503249FU
#define A64_INSN_BTI_JC    0xD50324DFU
#define A64_INSN_PACIAZ    0xD503231FU
#define A64_INSN_PACIASP   0xD503233FU
#define A64_INSN_PACIBZ    0xD503235FU
#define A64_INSN_PACIBSP   0xD503237FU
#define A64_INSN_AUTIAZ    0xD503239FU
#define A64_INSN_AUTIASP   0xD50323BFU
#define A64_INSN_AUTIBZ    0xD50323DFU
#define A64_INSN_AUTIBSP   0xD50323FFU
#define A64_INSN_LDR_X16_8 0x58000050U /* LDR X16, #8 */
#define A64_INSN_BR_X16    0xD61F0200U /* BR  X16 (BTYPE=1, BTI c & PACIBSP compatible) */
#define A64_INSN_BLR_X16   0xD63F0200U /* BLR X16 (BTYPE=2, BTI c & PACIBSP compatible) */
#define A64_INSN_RET_X16     0xD65F0200U /* RET X16 (BTYPE=0, BTI-safe mid-function resume) */
#define A64_INSN_RET         0xD65F03C0U /* RET X30 */
#define A64_INSN_MOV_X1_X30  0xAA1E03E1U /* MOV X1, X30  (ORR X1, XZR, X30) */
#define A64_INSN_MOV_W17_W0  0x2A0003F1U /* MOV W17, W0  (ORR W17, WZR, W0) */

#define SPAWNISK_A64_ATOMIC_NEAR_INSNS        1U   /* Single 32-bit atomic B imm26 (4 bytes) */
#define SPAWNISK_A64_NEAR_DETOUR_INSNS        2U   /* BTI c + B imm26 (8 bytes) */
#define SPAWNISK_A64_FAR_DETOUR_INSNS         5U   /* BTI c + LDR X16,#8 + BR X16 + .quad (20 bytes) */
#define SPAWNISK_A64_MAX_TRAMP_INSNS          64U  /* 256 bytes per orig_tramp front region */
#define SPAWNISK_A64_GUARDED_THUNK_OFFSET     256U /* 64B-aligned back region offset in slot page */
#define SPAWNISK_A64_GUARDED_THUNK_INSNS      46U  /* 35 code words + 1 pad NOP + 5 x 64-bit literals (184 B) */
#define SPAWNISK_A64_MAX_GUARDED_THUNK_INSNS  96U  /* Capacity headroom (384 B) */
#define SPAWNISK_A64_GUARDED_FRAME_BYTES      224U /* 0xE0: temporary frame for enter() only (popped before BR) */
#define SPAWNISK_A64_GUARDED_FALLBACK_INDEX   33U  /* .L_fallback branch target instruction index */
#define SPAWNISK_A64_GUARDED_POOL_WORD_INDEX  36U  /* 8B-aligned literal pool start (36 * 4 = 0x90) */

typedef enum {
    A64_CLASS_PLAIN_FIXED   = 0, /* Position-independent ALU / stack / load-store */
    A64_CLASS_BTI_PAD       = 1, /* BTI / BTI c / BTI j / BTI jc landing pad */
    A64_CLASS_PAC_SIGN      = 2, /* PACIASP / PACIBSP / PACIAZ / PACIBZ */
    A64_CLASS_PC_REL_ADRP   = 3, /* ADRP / ADR PC-relative address computation */
    A64_CLASS_PC_REL_BRANCH = 4, /* B / BL / B.cond / CBZ / CBNZ / TBZ / TBNZ */
    A64_CLASS_PC_REL_LDR    = 5, /* LDR (literal) Wt / Xt / LDRSW / St / Dt / Qt / PRFM */
    A64_CLASS_UNSAFE_TERM   = 6, /* RET / RETAA / RETAB / BR / BRK / HLT / UDF */
} spawnisk_a64_class_t;

struct spawnisk_a64_prologue_info {
    bool     has_bti;
    bool     has_pac;
    bool     pac_b_key;
    bool     safe_to_patch;
    uint32_t insn_count;
    uint32_t pc_rel_count;
    int      reject_errno;
};

static inline int64_t spawnisk_a64_sext(uint64_t val, unsigned bits)
{
    uint64_t sign_bit = 1ULL << (bits - 1U);
    if ((val & sign_bit) != 0ULL)
        val |= ~(sign_bit - 1ULL);
    return (int64_t)val;
}

static inline bool spawnisk_a64_is_bti(uint32_t insn)
{
    return insn == A64_INSN_BTI || insn == A64_INSN_BTI_C ||
           insn == A64_INSN_BTI_J || insn == A64_INSN_BTI_JC;
}

static inline bool spawnisk_a64_is_pac_sign(uint32_t insn)
{
    return insn == A64_INSN_PACIASP || insn == A64_INSN_PACIBSP ||
           insn == A64_INSN_PACIAZ  || insn == A64_INSN_PACIBZ;
}

static inline bool spawnisk_a64_is_call_landing_pad(uint32_t insn)
{
    return insn == A64_INSN_BTI_C || insn == A64_INSN_BTI_JC ||
           insn == A64_INSN_PACIASP || insn == A64_INSN_PACIBSP;
}

static inline bool spawnisk_a64_is_unsafe_term(uint32_t insn)
{
    if ((insn & 0xFFFFFC1FU) == 0xD65F0000U) /* RET Xn */
        return true;
    if (insn == 0xD65F0BFFU || insn == 0xD65F0FFFU) /* RETAA / RETAB */
        return true;
    if (insn == 0xD69F03E0U || insn == 0xD69F0BFFU || insn == 0xD69F0FFFU) /* ERET / ERETAA / ERETAB */
        return true;
    if ((insn & 0xFFFFFC1FU) == 0xD61F0000U) /* BR Xn */
        return true;
    if ((insn & 0xFFFFF81FU) == 0xD61F081FU) /* BRAAZ Xn / BRABZ Xn */
        return true;
    if ((insn & 0xFFFFF800U) == 0xD71F0800U) /* BRAA Xn,Xm / BRAB Xn,Xm */
        return true;
    if ((insn & 0xFFE0001FU) == 0xD4200000U) /* BRK */
        return true;
    if ((insn & 0xFFE0001FU) == 0xD4400000U) /* HLT */
        return true;
    if ((insn & 0xFFFF0000U) == 0x00000000U) /* UDF */
        return true;
    return false;
}

static inline bool spawnisk_a64_is_adr(uint32_t insn)
{
    return (insn & 0x9F000000U) == 0x10000000U;
}

static inline bool spawnisk_a64_is_adrp(uint32_t insn)
{
    return (insn & 0x9F000000U) == 0x90000000U;
}

static inline bool spawnisk_a64_is_b_or_bl(uint32_t insn)
{
    return (insn & 0x7C000000U) == 0x14000000U;
}

static inline bool spawnisk_a64_is_b_cond(uint32_t insn)
{
    /* Matches both B.cond (bit4=0) and ARMv8.8 FEAT_HBC BC.cond (bit4=1) */
    return (insn & 0xFF000000U) == 0x54000000U;
}

static inline bool spawnisk_a64_is_cbz_cbnz(uint32_t insn)
{
    return (insn & 0x7E000000U) == 0x34000000U;
}

static inline bool spawnisk_a64_is_tbz_tbnz(uint32_t insn)
{
    return (insn & 0x7E000000U) == 0x36000000U;
}

static inline bool spawnisk_a64_is_ldr_literal(uint32_t insn)
{
    return (insn & 0x3B000000U) == 0x18000000U;
}

static inline spawnisk_a64_class_t spawnisk_a64_classify(uint32_t insn)
{
    if (spawnisk_a64_is_bti(insn))
        return A64_CLASS_BTI_PAD;
    if (spawnisk_a64_is_pac_sign(insn))
        return A64_CLASS_PAC_SIGN;
    if (spawnisk_a64_is_adrp(insn) || spawnisk_a64_is_adr(insn))
        return A64_CLASS_PC_REL_ADRP;
    if (spawnisk_a64_is_b_or_bl(insn) || spawnisk_a64_is_b_cond(insn) ||
        spawnisk_a64_is_cbz_cbnz(insn) || spawnisk_a64_is_tbz_tbnz(insn))
        return A64_CLASS_PC_REL_BRANCH;
    if (spawnisk_a64_is_ldr_literal(insn))
        return A64_CLASS_PC_REL_LDR;
    if (spawnisk_a64_is_unsafe_term(insn))
        return A64_CLASS_UNSAFE_TERM;
    return A64_CLASS_PLAIN_FIXED;
}

static inline bool spawnisk_a64_fits_signed(int64_t val, unsigned bits)
{
    int64_t lo = -(1LL << (bits - 1U));
    int64_t hi = (1LL << (bits - 1U)) - 1LL;
    return val >= lo && val <= hi;
}

static inline bool spawnisk_a64_can_b_imm26(uint64_t from_pc, uint64_t to_pc)
{
    int64_t diff;
    if (((from_pc | to_pc) & 3ULL) != 0ULL)
        return false;
    diff = (int64_t)(to_pc - from_pc);
    return spawnisk_a64_fits_signed(diff >> 2, 26U);
}

static inline uint32_t spawnisk_a64_encode_b_imm26(bool is_bl, int64_t delta_words)
{
    uint32_t op = is_bl ? 0x94000000U : 0x14000000U;
    return op | ((uint32_t)delta_words & 0x03FFFFFFU);
}

/* Emit 4-instruction MOVZ/MOVK sequence loading full 64-bit constant into X<rd> */
static inline int spawnisk_a64_emit_mov64(uint32_t *out, size_t cap, size_t *out_len,
                                          uint32_t rd, uint64_t val)
{
    if (!out || !out_len || rd > 30U)
        return -EINVAL;
    if (*out_len + 4U > cap)
        return -ENOSPC;
    out[(*out_len)++] = 0xD2800000U | (((uint32_t)((val >>  0) & 0xFFFFULL)) << 5) | rd; /* MOVZ Xd, #imm, LSL #0  */
    out[(*out_len)++] = 0xF2A00000U | (((uint32_t)((val >> 16) & 0xFFFFULL)) << 5) | rd; /* MOVK Xd, #imm, LSL #16 */
    out[(*out_len)++] = 0xF2C00000U | (((uint32_t)((val >> 32) & 0xFFFFULL)) << 5) | rd; /* MOVK Xd, #imm, LSL #32 */
    out[(*out_len)++] = 0xF2E00000U | (((uint32_t)((val >> 48) & 0xFFFFULL)) << 5) | rd; /* MOVK Xd, #imm, LSL #48 */
    return 0;
}

/* Compute relocated 26-bit immediate for B/BL instruction moved from old_pc to new_pc */
static inline int spawnisk_a64_relocate_b_imm26(uint32_t insn, uint64_t old_pc,
                                                uint64_t new_pc, uint32_t *out_insn)
{
    int64_t imm26;
    uint64_t target;
    int64_t delta_words;

    if (!spawnisk_a64_is_b_or_bl(insn) || !out_insn)
        return -EINVAL;

    imm26 = spawnisk_a64_sext(insn & 0x03FFFFFFU, 26U);
    target = old_pc + ((uint64_t)imm26 << 2);
    delta_words = ((int64_t)(target - new_pc)) >> 2;
    if (!spawnisk_a64_fits_signed(delta_words, 26U))
        return -ERANGE;

    *out_insn = (insn & 0xFC000000U) | ((uint32_t)delta_words & 0x03FFFFFFU);
    return 0;
}

/* Compute target PC of any PC-relative instruction; returns false if non-PC-relative */
static inline bool spawnisk_a64_decode_pc_rel_target(uint32_t insn, uint64_t pc, uint64_t *out_target)
{
    if (!out_target)
        return false;
    if (spawnisk_a64_is_adr(insn)) {
        uint64_t imm21 = ((((uint64_t)(insn >> 5)) & 0x7FFFFULL) << 2) | (((uint64_t)(insn >> 29)) & 0x3ULL);
        *out_target = pc + (uint64_t)spawnisk_a64_sext(imm21, 21U);
        return true;
    }
    if (spawnisk_a64_is_adrp(insn)) {
        uint64_t imm21 = ((((uint64_t)(insn >> 5)) & 0x7FFFFULL) << 2) | (((uint64_t)(insn >> 29)) & 0x3ULL);
        *out_target = (pc & ~0xFFFULL) + ((uint64_t)spawnisk_a64_sext(imm21, 21U) << 12);
        return true;
    }
    if (spawnisk_a64_is_b_or_bl(insn)) {
        int64_t imm26 = spawnisk_a64_sext(insn & 0x03FFFFFFU, 26U);
        *out_target = pc + ((uint64_t)imm26 << 2);
        return true;
    }
    if (spawnisk_a64_is_b_cond(insn) || spawnisk_a64_is_cbz_cbnz(insn) || spawnisk_a64_is_ldr_literal(insn)) {
        int64_t imm19 = spawnisk_a64_sext((insn >> 5) & 0x7FFFFU, 19U);
        *out_target = pc + ((uint64_t)imm19 << 2);
        return true;
    }
    if (spawnisk_a64_is_tbz_tbnz(insn)) {
        int64_t imm14 = spawnisk_a64_sext((insn >> 5) & 0x3FFFU, 14U);
        *out_target = pc + ((uint64_t)imm14 << 2);
        return true;
    }
    return false;
}

/* Analyze a target function prologue of patch_insns instructions for safe inline hooking */
static inline int spawnisk_a64_analyze_prologue(const uint32_t *insns, uint32_t patch_insns,
                                                uint64_t target_pc,
                                                struct spawnisk_a64_prologue_info *info)
{
    uint64_t patch_end;
    uint32_t i;

    if (!insns || !info || patch_insns == 0U || patch_insns > SPAWNISK_A64_FAR_DETOUR_INSNS ||
        (target_pc & 3ULL) != 0ULL)
        return -EINVAL;

    info->has_bti = false;
    info->has_pac = false;
    info->pac_b_key = false;
    info->safe_to_patch = false;
    info->insn_count = patch_insns;
    info->pc_rel_count = 0U;
    info->reject_errno = 0;

    patch_end = target_pc + (uint64_t)patch_insns * 4ULL;

    for (i = 0U; i < patch_insns; i++) {
        uint32_t w = insns[i];
        uint64_t cur_pc = target_pc + (uint64_t)i * 4ULL;
        spawnisk_a64_class_t cls = spawnisk_a64_classify(w);

        if (cls == A64_CLASS_BTI_PAD) {
            info->has_bti = true;
            continue;
        }
        if (cls == A64_CLASS_PAC_SIGN) {
            info->has_pac = true;
            if (w == A64_INSN_PACIBSP || w == A64_INSN_PACIBZ)
                info->pac_b_key = true;
            continue;
        }
        if (cls == A64_CLASS_UNSAFE_TERM) {
            info->reject_errno = -ENOTSUP;
            return -ENOTSUP;
        }
        if (cls == A64_CLASS_PC_REL_ADRP || cls == A64_CLASS_PC_REL_BRANCH || cls == A64_CLASS_PC_REL_LDR) {
            uint64_t ptarget = 0ULL;
            info->pc_rel_count++;
            if (cls == A64_CLASS_PC_REL_LDR && (((w >> 26) & 1U) == 1U) && (((w >> 30) & 3U) == 3U)) {
                info->reject_errno = -EINVAL;
                return -EINVAL;
            }
            if (spawnisk_a64_decode_pc_rel_target(w, cur_pc, &ptarget)) {
                if ((cls == A64_CLASS_PC_REL_BRANCH || cls == A64_CLASS_PC_REL_LDR) &&
                    ptarget >= target_pc && ptarget < patch_end) {
                    /* Intra-prologue branch target or embedded literal inside overwritten region */
                    info->reject_errno = -ENOTSUP;
                    return -ENOTSUP;
                }
            }
        }
    }

    info->safe_to_patch = true;
    return 0;
}

/*
 * Relocate a single A64 instruction from old_pc to new_pc into out[*out_len..].
 * Handles near (1-insn) and arbitrary 64-bit far multi-insn expansion for all
 * PC-relative classes while preserving BTI safety (RET X16 / BLR X16).
 */
static inline int spawnisk_a64_relocate_insn(uint32_t insn, uint64_t old_pc, uint64_t new_pc,
                                             uint64_t patch_start, uint64_t patch_end,
                                             uint32_t *out, size_t cap, size_t *out_len)
{
    spawnisk_a64_class_t cls;
    uint64_t target = 0ULL;

    if (!out || !out_len || ((old_pc | new_pc) & 3ULL) != 0ULL)
        return -EINVAL;
    cls = spawnisk_a64_classify(insn);

    if (cls == A64_CLASS_UNSAFE_TERM)
        return -ENOTSUP;

    if (cls == A64_CLASS_PLAIN_FIXED || cls == A64_CLASS_BTI_PAD || cls == A64_CLASS_PAC_SIGN) {
        if (*out_len + 1U > cap)
            return -ENOSPC;
        out[(*out_len)++] = insn;
        return 0;
    }

    if (!spawnisk_a64_decode_pc_rel_target(insn, old_pc, &target))
        return -EINVAL;

    if (spawnisk_a64_is_adr(insn)) {
        uint32_t rd = insn & 0x1FU;
        int64_t diff = (int64_t)(target - new_pc);
        if (rd == 31U) {
            if (*out_len + 1U > cap)
                return -ENOSPC;
            out[(*out_len)++] = A64_INSN_NOP;
            return 0;
        }
        if (spawnisk_a64_fits_signed(diff, 21U)) {
            uint32_t u = (uint32_t)diff;
            if (*out_len + 1U > cap)
                return -ENOSPC;
            out[(*out_len)++] = 0x10000000U | ((u & 0x3U) << 29) | (((u >> 2) & 0x7FFFFU) << 5) | rd;
            return 0;
        }
        return spawnisk_a64_emit_mov64(out, cap, out_len, rd, target);
    }

    if (spawnisk_a64_is_adrp(insn)) {
        uint32_t rd = insn & 0x1FU;
        int64_t delta_pages = ((int64_t)(target - (new_pc & ~0xFFFULL))) >> 12;
        if (rd == 31U) {
            if (*out_len + 1U > cap)
                return -ENOSPC;
            out[(*out_len)++] = A64_INSN_NOP;
            return 0;
        }
        if (spawnisk_a64_fits_signed(delta_pages, 21U)) {
            uint32_t u = (uint32_t)delta_pages;
            if (*out_len + 1U > cap)
                return -ENOSPC;
            out[(*out_len)++] = 0x90000000U | ((u & 0x3U) << 29) | (((u >> 2) & 0x7FFFFU) << 5) | rd;
            return 0;
        }
        return spawnisk_a64_emit_mov64(out, cap, out_len, rd, target);
    }

    /* All branch & literal loads reject targets inside overwritten prologue window */
    if (target >= patch_start && target < patch_end)
        return -ENOTSUP;

    if (spawnisk_a64_is_b_or_bl(insn)) {
        bool is_bl = ((insn >> 31) & 1U) != 0U;
        uint32_t rel = 0U;
        if (spawnisk_a64_relocate_b_imm26(insn, old_pc, new_pc, &rel) == 0) {
            if (*out_len + 1U > cap)
                return -ENOSPC;
            out[(*out_len)++] = rel;
            return 0;
        }
        if (*out_len + 5U > cap)
            return -ENOSPC;
        (void)spawnisk_a64_emit_mov64(out, cap, out_len, 16U, target);
        out[(*out_len)++] = is_bl ? A64_INSN_BLR_X16 : A64_INSN_RET_X16;
        return 0;
    }

    if (spawnisk_a64_is_b_cond(insn)) {
        uint32_t cond = insn & 0xFU;
        uint32_t hbc_bit = insn & 0x10U;
        int64_t dw = ((int64_t)(target - new_pc)) >> 2;
        if (spawnisk_a64_fits_signed(dw, 19U)) {
            if (*out_len + 1U > cap)
                return -ENOSPC;
            out[(*out_len)++] = 0x54000000U | (((uint32_t)dw & 0x7FFFFU) << 5) | hbc_bit | cond;
            return 0;
        }
        if (cond >= 0xEU) {
            if (*out_len + 5U > cap)
                return -ENOSPC;
            (void)spawnisk_a64_emit_mov64(out, cap, out_len, 16U, target);
            out[(*out_len)++] = A64_INSN_RET_X16;
            return 0;
        }
        if (*out_len + 6U > cap)
            return -ENOSPC;
        out[(*out_len)++] = 0x54000000U | (6U << 5) | (cond ^ 1U);
        (void)spawnisk_a64_emit_mov64(out, cap, out_len, 16U, target);
        out[(*out_len)++] = A64_INSN_RET_X16;
        return 0;
    }

    if (spawnisk_a64_is_cbz_cbnz(insn)) {
        int64_t dw = ((int64_t)(target - new_pc)) >> 2;
        if (spawnisk_a64_fits_signed(dw, 19U)) {
            if (*out_len + 1U > cap)
                return -ENOSPC;
            out[(*out_len)++] = (insn & 0xFF00001FU) | (((uint32_t)dw & 0x7FFFFU) << 5);
            return 0;
        }
        if (*out_len + 6U > cap)
            return -ENOSPC;
        out[(*out_len)++] = ((insn ^ 0x01000000U) & 0xFF00001FU) | (6U << 5);
        (void)spawnisk_a64_emit_mov64(out, cap, out_len, 16U, target);
        out[(*out_len)++] = A64_INSN_RET_X16;
        return 0;
    }

    if (spawnisk_a64_is_tbz_tbnz(insn)) {
        int64_t dw = ((int64_t)(target - new_pc)) >> 2;
        if (spawnisk_a64_fits_signed(dw, 14U)) {
            if (*out_len + 1U > cap)
                return -ENOSPC;
            out[(*out_len)++] = (insn & 0xFFF8001FU) | (((uint32_t)dw & 0x3FFFU) << 5);
            return 0;
        }
        if (*out_len + 6U > cap)
            return -ENOSPC;
        out[(*out_len)++] = ((insn ^ 0x01000000U) & 0xFFF8001FU) | (6U << 5);
        (void)spawnisk_a64_emit_mov64(out, cap, out_len, 16U, target);
        out[(*out_len)++] = A64_INSN_RET_X16;
        return 0;
    }

    if (spawnisk_a64_is_ldr_literal(insn)) {
        uint32_t opc = (insn >> 30) & 0x3U;
        uint32_t is_vec = (insn >> 26) & 0x1U;
        uint32_t rt = insn & 0x1FU;
        int64_t dw = ((int64_t)(target - new_pc)) >> 2;

        if (is_vec == 1U && opc == 3U)
            return -EINVAL;
        if (spawnisk_a64_fits_signed(dw, 19U)) {
            if (*out_len + 1U > cap)
                return -ENOSPC;
            out[(*out_len)++] = (insn & 0xFF00001FU) | (((uint32_t)dw & 0x7FFFFU) << 5);
            return 0;
        }
        if (is_vec == 0U && (opc == 3U || rt == 31U)) {
            /* PRFM literal or load into WZR/XZR -> safe NOP */
            if (*out_len + 1U > cap)
                return -ENOSPC;
            out[(*out_len)++] = A64_INSN_NOP;
            return 0;
        }
        if (*out_len + 5U > cap)
            return -ENOSPC;
        if (is_vec == 0U) {
            uint32_t ldr_op = (opc == 0U) ? 0xB9400000U :
                              (opc == 1U) ? 0xF9400000U : 0xB9800000U;
            (void)spawnisk_a64_emit_mov64(out, cap, out_len, rt, target);
            out[(*out_len)++] = ldr_op | (rt << 5) | rt;
        } else {
            uint32_t ldr_op = (opc == 0U) ? 0xBD400000U :
                              (opc == 1U) ? 0xFD400000U : 0x3DC00000U;
            (void)spawnisk_a64_emit_mov64(out, cap, out_len, 16U, target);
            out[(*out_len)++] = ldr_op | (16U << 5) | rt;
        }
        return 0;
    }

    return -EINVAL;
}

/*
 * ARMv8 ARM DDI 0487 Section B2.2.5 (Concurrent Modification and Execution of
 * Instructions, CMODX): Lock-free concurrent instruction patching without
 * stopping sibling PEs is architecturally valid ONLY when BOTH the original
 * instruction and the replacement instruction belong to the CMODX-safe set:
 *   B, B.cond/BC.cond, BL, BRK, CBNZ, CBZ, HVC, ISB, NOP, SMC, SVC, TBNZ, TBZ.
 */
static inline bool spawnisk_a64_is_cmodx_safe(uint32_t insn)
{
    if (insn == A64_INSN_NOP)
        return true;
    if ((insn & 0xFFFFF0FFU) == 0xD50330DFU) /* ISB */
        return true;
    if (spawnisk_a64_is_b_or_bl(insn) || spawnisk_a64_is_b_cond(insn) ||
        spawnisk_a64_is_cbz_cbnz(insn) || spawnisk_a64_is_tbz_tbnz(insn))
        return true;
    if ((insn & 0xFFE0001FU) == 0xD4200000U) /* BRK */
        return true;
    if ((insn & 0xFFE0001FU) == 0xD4000001U || /* SVC */
        (insn & 0xFFE0001FU) == 0xD4000002U || /* HVC */
        (insn & 0xFFE0001FU) == 0xD4000003U)   /* SMC */
        return true;
    return false;
}

/*
 * Build a single-instruction 32-bit atomic near detour (B imm26, 4 bytes) that
 * strictly obeys ARMv8 B2.2.5 CMODX concurrent-execution guarantees without
 * freezing sibling threads:
 *   - If target[0] is already BTI c / BTI jc AND target[1] (+4) is CMODX-safe
 *     (e.g. NOP from -fpatchable-function-entry), keep target[0] untouched and
 *     atomically patch target[1] (+4) with B imm26 (cover_insns = 2).
 *   - If target page does not require BTI and target[0] is CMODX-safe (and not
 *     BTI/PAC), atomically patch target[0] (+0) with B imm26 (cover_insns = 1).
 *   - Non-CMODX prologues (e.g. ADD/STP/PACIBSP) return -ENOTSUP so caller
 *     safely uses Stop-The-World patching on multi-threaded targets.
 */
static inline int spawnisk_a64_build_atomic_near_detour(uint64_t target_pc,
                                                        uint64_t new_func_pc,
                                                        uint32_t orig_first,
                                                        uint32_t orig_second,
                                                        bool target_has_bti,
                                                        uint32_t *out_patch_off_insns,
                                                        uint32_t *out_cover_insns,
                                                        uint32_t *out_b_insn)
{
    uint64_t patch_pc;
    int64_t dw;

    if (!out_patch_off_insns || !out_cover_insns || !out_b_insn ||
        ((target_pc | new_func_pc) & 3ULL) != 0ULL)
        return -EINVAL;

    if (orig_first == A64_INSN_BTI_C || orig_first == A64_INSN_BTI_JC) {
        if (!spawnisk_a64_is_cmodx_safe(orig_second))
            return -ENOTSUP;
        patch_pc = target_pc + 4ULL;
        if (!spawnisk_a64_can_b_imm26(patch_pc, new_func_pc))
            return -ERANGE;
        dw = ((int64_t)(new_func_pc - patch_pc)) >> 2;
        *out_patch_off_insns = 1U;
        *out_cover_insns = 2U;
        *out_b_insn = spawnisk_a64_encode_b_imm26(false, dw);
        return 0;
    }

    if (!target_has_bti && !spawnisk_a64_is_bti(orig_first) &&
        !spawnisk_a64_is_pac_sign(orig_first) &&
        spawnisk_a64_is_cmodx_safe(orig_first)) {
        patch_pc = target_pc;
        if (!spawnisk_a64_can_b_imm26(patch_pc, new_func_pc))
            return -ERANGE;
        dw = ((int64_t)(new_func_pc - patch_pc)) >> 2;
        *out_patch_off_insns = 0U;
        *out_cover_insns = 1U;
        *out_b_insn = spawnisk_a64_encode_b_imm26(false, dw);
        return 0;
    }

    return -ENOTSUP;
}

/* Build BTI c compliant target entry detour (2 insns near, 5 words far) */
static inline int spawnisk_a64_build_detour(uint64_t target_pc, uint64_t new_func_pc,
                                            uint32_t out_detour[SPAWNISK_A64_FAR_DETOUR_INSNS],
                                            uint32_t *out_insns)
{
    if (!out_detour || !out_insns || ((target_pc | new_func_pc) & 3ULL) != 0ULL)
        return -EINVAL;

    if (spawnisk_a64_can_b_imm26(target_pc + 4ULL, new_func_pc)) {
        int64_t dw = ((int64_t)(new_func_pc - (target_pc + 4ULL))) >> 2;
        out_detour[0] = A64_INSN_BTI_C;
        out_detour[1] = spawnisk_a64_encode_b_imm26(false, dw);
        *out_insns = SPAWNISK_A64_NEAR_DETOUR_INSNS;
        return 0;
    }

    out_detour[0] = A64_INSN_BTI_C;
    out_detour[1] = A64_INSN_LDR_X16_8;
    out_detour[2] = A64_INSN_BR_X16;
    out_detour[3] = (uint32_t)(new_func_pc & 0xFFFFFFFFULL);
    out_detour[4] = (uint32_t)(new_func_pc >> 32);
    *out_insns = SPAWNISK_A64_FAR_DETOUR_INSNS;
    return 0;
}

/* Build BTI c landing trampoline relocating original prologue + safe resume to target+patch_len */
static inline int spawnisk_a64_build_trampoline(const uint32_t *orig_insns, uint32_t patch_insns,
                                                uint64_t target_pc, uint64_t tramp_pc,
                                                uint32_t *out_tramp, size_t tramp_cap_insns,
                                                size_t *out_tramp_insns,
                                                struct spawnisk_a64_prologue_info *out_info)
{
    struct spawnisk_a64_prologue_info local_info;
    uint64_t patch_end;
    size_t len = 0U;
    uint32_t i;
    int rc;

    if (!orig_insns || !out_tramp || !out_tramp_insns ||
        tramp_cap_insns < 8U || ((target_pc | tramp_pc) & 3ULL) != 0ULL)
        return -EINVAL;

    rc = spawnisk_a64_analyze_prologue(orig_insns, patch_insns, target_pc, &local_info);
    if (out_info)
        *out_info = local_info;
    if (rc != 0)
        return rc;

    patch_end = target_pc + (uint64_t)patch_insns * 4ULL;

    /* Trampoline ALWAYS opens with BTI c (or BTI jc if target originally opened with BTI jc) */
    out_tramp[len++] = (orig_insns[0] == A64_INSN_BTI_JC) ? A64_INSN_BTI_JC : A64_INSN_BTI_C;

    for (i = 0U; i < patch_insns; i++) {
        uint64_t old_pc = target_pc + (uint64_t)i * 4ULL;
        uint64_t cur_new_pc = tramp_pc + (uint64_t)len * 4ULL;
        if (i == 0U && spawnisk_a64_is_bti(orig_insns[0]))
            continue; /* Already emitted BTI c landing pad at trampoline[0] */
        rc = spawnisk_a64_relocate_insn(orig_insns[i], old_pc, cur_new_pc,
                                        target_pc, patch_end,
                                        out_tramp, tramp_cap_insns, &len);
        if (rc != 0)
            return rc;
    }

    /* Resume cleanly at target_pc + patch_insns * 4 without triggering BTI fault */
    {
        uint64_t cur_pc = tramp_pc + (uint64_t)len * 4ULL;
        if (spawnisk_a64_can_b_imm26(cur_pc, patch_end)) {
            int64_t dw = ((int64_t)(patch_end - cur_pc)) >> 2;
            if (len + 1U > tramp_cap_insns)
                return -ENOSPC;
            out_tramp[len++] = spawnisk_a64_encode_b_imm26(false, dw);
        } else {
            if (len + 5U > tramp_cap_insns)
                return -ENOSPC;
            (void)spawnisk_a64_emit_mov64(out_tramp, tramp_cap_insns, &len, 16U, patch_end);
            out_tramp[len++] = A64_INSN_RET_X16;
        }
    }

    *out_tramp_insns = len;
    return 0;
}

static inline uint32_t spawnisk_a64_encode_sub_sp(uint32_t imm12)
{
    return 0xD10003FFU | ((imm12 & 0xFFFU) << 10);
}

static inline uint32_t spawnisk_a64_encode_add_sp(uint32_t imm12)
{
    return 0x910003FFU | ((imm12 & 0xFFFU) << 10);
}

static inline uint32_t spawnisk_a64_encode_add_x29_sp(uint32_t imm12)
{
    return 0x910003FDU | ((imm12 & 0xFFFU) << 10);
}

static inline uint32_t spawnisk_a64_encode_stp_x_sp(uint32_t rt1, uint32_t rt2, uint32_t off_bytes)
{
    uint32_t imm7 = (off_bytes >> 3) & 0x7FU;
    return 0xA90003E0U | (imm7 << 15) | ((rt2 & 0x1FU) << 10) | (rt1 & 0x1FU);
}

static inline uint32_t spawnisk_a64_encode_ldp_x_sp(uint32_t rt1, uint32_t rt2, uint32_t off_bytes)
{
    uint32_t imm7 = (off_bytes >> 3) & 0x7FU;
    return 0xA94003E0U | (imm7 << 15) | ((rt2 & 0x1FU) << 10) | (rt1 & 0x1FU);
}

static inline uint32_t spawnisk_a64_encode_str_x_sp(uint32_t rt, uint32_t off_bytes)
{
    uint32_t imm12 = (off_bytes >> 3) & 0xFFFU;
    return 0xF90003E0U | (imm12 << 10) | (rt & 0x1FU);
}

static inline uint32_t spawnisk_a64_encode_ldr_x_sp(uint32_t rt, uint32_t off_bytes)
{
    uint32_t imm12 = (off_bytes >> 3) & 0xFFFU;
    return 0xF94003E0U | (imm12 << 10) | (rt & 0x1FU);
}

static inline uint32_t spawnisk_a64_encode_stp_q_sp(uint32_t qt1, uint32_t qt2, uint32_t off_bytes)
{
    uint32_t imm7 = (off_bytes >> 4) & 0x7FU;
    return 0xAD0003E0U | (imm7 << 15) | ((qt2 & 0x1FU) << 10) | (qt1 & 0x1FU);
}

static inline uint32_t spawnisk_a64_encode_ldp_q_sp(uint32_t qt1, uint32_t qt2, uint32_t off_bytes)
{
    uint32_t imm7 = (off_bytes >> 4) & 0x7FU;
    return 0xAD4003E0U | (imm7 << 15) | ((qt2 & 0x1FU) << 10) | (qt1 & 0x1FU);
}

static inline uint32_t spawnisk_a64_encode_ldr_x_lit(uint32_t rt, int32_t delta_words)
{
    return 0x58000000U | (((uint32_t)delta_words & 0x7FFFFU) << 5) | (rt & 0x1FU);
}

static inline uint32_t spawnisk_a64_encode_cbnz_w(uint32_t rt, int32_t delta_words)
{
    return 0x35000000U | (((uint32_t)delta_words & 0x7FFFFU) << 5) | (rt & 0x1FU);
}

/*
 * Synthesize a W^X / BTI jc / zero-SP-offset Shadow-LR AAPCS64 guarded entry thunk
 * at thunk_pc (must be 8-byte aligned). Production inline hook detours branch here
 * instead of directly to new_func so every invocation is gated by the zero-TLS
 * in-flight barrier with UNLIMITED stack argument support and zero exit munmap race:
 *   - Allocates a temporary 224-byte (0xE0) 16B-aligned frame ONLY across enter().
 *   - Saves x29/x30, x0..x8, q0..q7; passes (slot_token, orig_x30) to enter_fn_pc.
 *   - Saves return code into w17 and UNCONDITIONALLY restores ALL caller registers
 *     (x0..x8, q0..q7, x29, orig_x30) AND pops the entire temporary frame so SP is
 *     100% bit-identical to the caller's original SP (zero SP offset -> arbitrary
 *     stack argument counts, large stack structs, and variadic arguments work
 *     without any fixed-size copy limit).
 *   - If enter == 0: sets x30 = exit_tramp_pc (resident in permanent .text, never
 *     in unmappable slot_mem) and tail-jumps via BR X16 (BTI c/jc & PACIASP/PACIBSP
 *     safe) to new_func_pc.
 *   - If enter != 0 (closing / unhooked / nest overflow): leaves x30 == orig_x30 and
 *     SP == orig_SP and tail-jumps via BR X16 to orig_tramp_pc without calling new_func.
 */
static inline int spawnisk_a64_build_guarded_entry_thunk(uint64_t thunk_pc,
                                                         uint64_t slot_token,
                                                         uint64_t enter_fn_pc,
                                                         uint64_t new_func_pc,
                                                         uint64_t exit_tramp_pc,
                                                         uint64_t orig_tramp_pc,
                                                         uint32_t *out_words,
                                                         size_t cap_words,
                                                         size_t *out_word_count)
{
    size_t n = 0U;
    size_t idx_ldr_token;
    size_t idx_ldr_enter;
    size_t idx_cbnz_fallback;
    size_t idx_ldr_exit;
    size_t idx_ldr_new;
    size_t idx_fallback;
    size_t idx_ldr_orig;
    size_t idx_pool;

    if (!out_words || !out_word_count)
        return -EINVAL;
    if ((thunk_pc & 7ULL) != 0ULL)
        return -EINVAL;
    if (enter_fn_pc == 0ULL || new_func_pc == 0ULL || exit_tramp_pc == 0ULL || orig_tramp_pc == 0ULL)
        return -EINVAL;
    if (((enter_fn_pc | new_func_pc | exit_tramp_pc | orig_tramp_pc) & 3ULL) != 0ULL)
        return -EINVAL;
    if (cap_words < SPAWNISK_A64_GUARDED_THUNK_INSNS)
        return -ENOSPC;

    /* [0..1] Universal BTI jc landing pad + allocate temporary 224-byte (0xE0) 16B-aligned frame */
    out_words[n++] = A64_INSN_BTI_JC;
    out_words[n++] = spawnisk_a64_encode_sub_sp(SPAWNISK_A64_GUARDED_FRAME_BYTES);

    /* [2..12] Save FP/LR and all AAPCS64 argument registers (x0..x8, q0..q7) */
    out_words[n++] = spawnisk_a64_encode_stp_x_sp(29U, 30U, 0x00U);
    out_words[n++] = spawnisk_a64_encode_add_x29_sp(0x00U);
    out_words[n++] = spawnisk_a64_encode_stp_x_sp(0U, 1U, 0x10U);
    out_words[n++] = spawnisk_a64_encode_stp_x_sp(2U, 3U, 0x20U);
    out_words[n++] = spawnisk_a64_encode_stp_x_sp(4U, 5U, 0x30U);
    out_words[n++] = spawnisk_a64_encode_stp_x_sp(6U, 7U, 0x40U);
    out_words[n++] = spawnisk_a64_encode_str_x_sp(8U, 0x50U);
    out_words[n++] = spawnisk_a64_encode_stp_q_sp(0U, 1U, 0x60U);
    out_words[n++] = spawnisk_a64_encode_stp_q_sp(2U, 3U, 0x80U);
    out_words[n++] = spawnisk_a64_encode_stp_q_sp(4U, 5U, 0xA0U);
    out_words[n++] = spawnisk_a64_encode_stp_q_sp(6U, 7U, 0xC0U);

    /* [13..17] Call enter_fn(slot_token, orig_x30) and stash rc in scratch w17 */
    out_words[n++] = A64_INSN_MOV_X1_X30;
    idx_ldr_token = n;
    out_words[n++] = A64_INSN_NOP;
    idx_ldr_enter = n;
    out_words[n++] = A64_INSN_NOP;
    out_words[n++] = A64_INSN_BLR_X16;
    out_words[n++] = A64_INSN_MOV_W17_W0;

    /* [18..28] Unconditionally restore ALL caller registers (q0..q7, x0..x8, x29, orig_x30)
     * and pop the entire temporary frame so SP == caller's exact original SP (zero SP offset). */
    out_words[n++] = spawnisk_a64_encode_ldp_q_sp(6U, 7U, 0xC0U);
    out_words[n++] = spawnisk_a64_encode_ldp_q_sp(4U, 5U, 0xA0U);
    out_words[n++] = spawnisk_a64_encode_ldp_q_sp(2U, 3U, 0x80U);
    out_words[n++] = spawnisk_a64_encode_ldp_q_sp(0U, 1U, 0x60U);
    out_words[n++] = spawnisk_a64_encode_ldr_x_sp(8U, 0x50U);
    out_words[n++] = spawnisk_a64_encode_ldp_x_sp(6U, 7U, 0x40U);
    out_words[n++] = spawnisk_a64_encode_ldp_x_sp(4U, 5U, 0x30U);
    out_words[n++] = spawnisk_a64_encode_ldp_x_sp(2U, 3U, 0x20U);
    out_words[n++] = spawnisk_a64_encode_ldp_x_sp(0U, 1U, 0x10U);
    out_words[n++] = spawnisk_a64_encode_ldp_x_sp(29U, 30U, 0x00U);
    out_words[n++] = spawnisk_a64_encode_add_sp(SPAWNISK_A64_GUARDED_FRAME_BYTES);

    /* [29] If enter returned non-zero (closing / unhooked / overflow), branch to .L_fallback */
    idx_cbnz_fallback = n;
    out_words[n++] = A64_INSN_NOP;

    /* [30..32] Active path: redirect LR -> permanent .text exit_trampoline, tail-jump new_func */
    idx_ldr_exit = n;
    out_words[n++] = A64_INSN_NOP;
    idx_ldr_new = n;
    out_words[n++] = A64_INSN_NOP;
    out_words[n++] = A64_INSN_BR_X16;

    /* [33..34] .L_fallback: x30 == orig_x30 and SP == orig_SP -> tail-jump BR X16 -> orig_tramp */
    idx_fallback = n;
    idx_ldr_orig = n;
    out_words[n++] = A64_INSN_NOP;
    out_words[n++] = A64_INSN_BR_X16;

    if ((n & 1U) != 0U)
        out_words[n++] = A64_INSN_NOP;

    idx_pool = n;
    if (idx_pool + 10U > cap_words)
        return -ENOSPC;

    /* Patch PC-relative literal loads & fallback branch */
    out_words[idx_ldr_token]     = spawnisk_a64_encode_ldr_x_lit(0U,  (int32_t)(idx_pool + 0U - idx_ldr_token));
    out_words[idx_ldr_enter]     = spawnisk_a64_encode_ldr_x_lit(16U, (int32_t)(idx_pool + 2U - idx_ldr_enter));
    out_words[idx_cbnz_fallback] = spawnisk_a64_encode_cbnz_w(17U,    (int32_t)(idx_fallback - idx_cbnz_fallback));
    out_words[idx_ldr_exit]      = spawnisk_a64_encode_ldr_x_lit(30U, (int32_t)(idx_pool + 6U - idx_ldr_exit));
    out_words[idx_ldr_new]       = spawnisk_a64_encode_ldr_x_lit(16U, (int32_t)(idx_pool + 4U - idx_ldr_new));
    out_words[idx_ldr_orig]      = spawnisk_a64_encode_ldr_x_lit(16U, (int32_t)(idx_pool + 8U - idx_ldr_orig));

    /* [36..45] 8-byte aligned 64-bit literal pool */
    out_words[n++] = (uint32_t)(slot_token & 0xFFFFFFFFULL);
    out_words[n++] = (uint32_t)(slot_token >> 32);
    out_words[n++] = (uint32_t)(enter_fn_pc & 0xFFFFFFFFULL);
    out_words[n++] = (uint32_t)(enter_fn_pc >> 32);
    out_words[n++] = (uint32_t)(new_func_pc & 0xFFFFFFFFULL);
    out_words[n++] = (uint32_t)(new_func_pc >> 32);
    out_words[n++] = (uint32_t)(exit_tramp_pc & 0xFFFFFFFFULL);
    out_words[n++] = (uint32_t)(exit_tramp_pc >> 32);
    out_words[n++] = (uint32_t)(orig_tramp_pc & 0xFFFFFFFFULL);
    out_words[n++] = (uint32_t)(orig_tramp_pc >> 32);

    *out_word_count = n;
    return 0;
}

struct spawnisk_a64_guarded_hook_plan {
    bool                              use_atomic_near;
    uint32_t                          patch_off_insns;
    uint32_t                          patch_insns;
    uint32_t                          atomic_b_insn;
    uint32_t                          detour[SPAWNISK_A64_FAR_DETOUR_INSNS];
    uint32_t                          orig_copy[SPAWNISK_A64_FAR_DETOUR_INSNS];
    uint64_t                          guarded_entry_pc;
    uint32_t                          orig_tramp[SPAWNISK_A64_MAX_TRAMP_INSNS];
    size_t                            orig_tramp_insns;
    uint32_t                          guarded_thunk[SPAWNISK_A64_MAX_GUARDED_THUNK_INSNS];
    size_t                            guarded_thunk_insns;
    struct spawnisk_a64_prologue_info pinfo;
};

/*
 * Shared pure-logic slot planner used directly by spawnisk_bridge_register() and
 * cross-verified on host tests: routes target_pc's near or far detour exclusively
 * to slot_base_pc + SPAWNISK_A64_GUARDED_THUNK_OFFSET (NEVER directly to new_func_pc).
 */
static inline int spawnisk_a64_plan_guarded_hook(uint64_t target_pc,
                                                 const uint32_t *target_insns,
                                                 bool target_has_bti,
                                                 uint64_t slot_base_pc,
                                                 size_t slot_page_bytes,
                                                 uint64_t slot_token,
                                                 uint64_t enter_fn_pc,
                                                 uint64_t new_func_pc,
                                                 uint64_t exit_fn_pc,
                                                 struct spawnisk_a64_guarded_hook_plan *plan)
{
    uint32_t first_insn;
    uint32_t second_insn;
    uint64_t guarded_entry_pc;
    uint32_t i;
    int rc;

    if (!target_insns || !plan)
        return -EINVAL;
    if (((target_pc | slot_base_pc | new_func_pc | enter_fn_pc | exit_fn_pc) & 3ULL) != 0ULL)
        return -EINVAL;
    if ((slot_base_pc & 7ULL) != 0ULL)
        return -EINVAL;
    if (slot_page_bytes < (size_t)SPAWNISK_A64_GUARDED_THUNK_OFFSET +
                          (size_t)SPAWNISK_A64_GUARDED_THUNK_INSNS * 4U)
        return -ENOSPC;

    plan->use_atomic_near = false;
    plan->patch_off_insns = 0U;
    plan->patch_insns = 0U;
    plan->atomic_b_insn = 0U;
    plan->orig_tramp_insns = 0U;
    plan->guarded_thunk_insns = 0U;
    for (i = 0U; i < SPAWNISK_A64_FAR_DETOUR_INSNS; i++) {
        plan->detour[i] = 0U;
        plan->orig_copy[i] = 0U;
    }

    guarded_entry_pc = slot_base_pc + (uint64_t)SPAWNISK_A64_GUARDED_THUNK_OFFSET;
    plan->guarded_entry_pc = guarded_entry_pc;

    first_insn = target_insns[0];
    second_insn = target_insns[1];

    /* Target ALWAYS detours to guarded_entry_pc (NEVER directly to new_func_pc) */
    if (spawnisk_a64_build_atomic_near_detour(target_pc, guarded_entry_pc,
                                              first_insn, second_insn, target_has_bti,
                                              &plan->patch_off_insns, &plan->patch_insns,
                                              &plan->atomic_b_insn) == 0) {
        plan->use_atomic_near = true;
    } else {
        rc = spawnisk_a64_build_detour(target_pc, guarded_entry_pc,
                                       plan->detour, &plan->patch_insns);
        if (rc != 0)
            return rc;
    }

    for (i = 0U; i < plan->patch_insns; i++)
        plan->orig_copy[i] = target_insns[i];
    if (!plan->use_atomic_near && plan->orig_copy[0] == A64_INSN_BTI_JC)
        plan->detour[0] = A64_INSN_BTI_JC;

    rc = spawnisk_a64_build_trampoline(plan->orig_copy, plan->patch_insns,
                                       target_pc, slot_base_pc,
                                       plan->orig_tramp, SPAWNISK_A64_MAX_TRAMP_INSNS,
                                       &plan->orig_tramp_insns, &plan->pinfo);
    if (rc != 0)
        return rc;
    if (plan->orig_tramp_insns * 4U > SPAWNISK_A64_GUARDED_THUNK_OFFSET)
        return -ENOSPC;

    rc = spawnisk_a64_build_guarded_entry_thunk(guarded_entry_pc, slot_token,
                                                enter_fn_pc, new_func_pc, exit_fn_pc,
                                                slot_base_pc,
                                                plan->guarded_thunk,
                                                SPAWNISK_A64_MAX_GUARDED_THUNK_INSNS,
                                                &plan->guarded_thunk_insns);
    if (rc != 0)
        return rc;
    if ((size_t)SPAWNISK_A64_GUARDED_THUNK_OFFSET + plan->guarded_thunk_insns * 4U > slot_page_bytes)
        return -ENOSPC;

    return 0;
}

/* Explicit ARM64 D-Cache (DC CVAU) + I-Cache (IC IVAU) + DSB ISH + ISB coherency primitive */
static inline void spawnisk_a64_flush_icache(void *start, size_t len)
{
#if defined(__aarch64__)
    uintptr_t addr = (uintptr_t)start;
    uintptr_t end = addr + len;
    uint64_t ctr_el0 = 0ULL;
    size_t dline, iline;
    uintptr_t p;

    if (!start || len == 0U)
        return;
    __asm__ __volatile__("mrs %0, ctr_el0" : "=r"(ctr_el0));
    dline = (size_t)4U << ((ctr_el0 >> 16) & 0xFU);
    iline = (size_t)4U << (ctr_el0 & 0xFU);
    if (dline == 0U) dline = 64U;
    if (iline == 0U) iline = 64U;

    for (p = addr & ~(dline - 1U); p < end; p += dline)
        __asm__ __volatile__("dc cvau, %0" : : "r"(p) : "memory");
    __asm__ __volatile__("dsb ish" : : : "memory");

    for (p = addr & ~(iline - 1U); p < end; p += iline)
        __asm__ __volatile__("ic ivau, %0" : : "r"(p) : "memory");
    __asm__ __volatile__("dsb ish\n\tisb" : : : "memory");
#else
    (void)start;
    (void)len;
#endif
}

#ifdef __cplusplus
}
#endif

#endif /* UNISU_PUB_SPAWNISK_ARM64_INSN_H */

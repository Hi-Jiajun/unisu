/* SPDX-License-Identifier: Apache-2.0 */
/*
 * spawnisk_arm64_insn.h - Pure read-only ARM64 (A64) BTI / PAC-RET prologue
 * instruction classifier shared between Spawnisk runtime and host unit tests.
 */
#ifndef UNISU_PUB_SPAWNISK_ARM64_INSN_H
#define UNISU_PUB_SPAWNISK_ARM64_INSN_H

#include <stdbool.h>
#include <stdint.h>

#define A64_INSN_NOP       0xD503201FU
#define A64_INSN_BTI_C     0xD503245FU
#define A64_INSN_BTI_J     0xD503249FU
#define A64_INSN_BTI_JC    0xD50324DFU
#define A64_INSN_PACIASP   0xD503233FU
#define A64_INSN_PACIBSP   0xD503237FU

typedef enum {
    A64_CLASS_PLAIN_FIXED   = 0, /* Position-independent ALU / stack setup */
    A64_CLASS_BTI_PAD       = 1, /* BTI landing pad */
    A64_CLASS_PAC_SIGN      = 2, /* Pointer-authentication LR signing */
    A64_CLASS_PC_REL_ADRP   = 3, /* ADRP page-relative address computation */
    A64_CLASS_PC_REL_BRANCH = 4, /* B / BL / B.cond / CBZ / TBZ PC-relative */
} spawnisk_a64_class_t;

static inline bool spawnisk_a64_is_bti(uint32_t insn)
{
    return insn == A64_INSN_BTI_C || insn == A64_INSN_BTI_J || insn == A64_INSN_BTI_JC;
}

static inline bool spawnisk_a64_is_pac_sign(uint32_t insn)
{
    return insn == A64_INSN_PACIASP || insn == A64_INSN_PACIBSP;
}

static inline spawnisk_a64_class_t spawnisk_a64_classify(uint32_t insn)
{
    if (spawnisk_a64_is_bti(insn))
        return A64_CLASS_BTI_PAD;
    if (spawnisk_a64_is_pac_sign(insn))
        return A64_CLASS_PAC_SIGN;
    if ((insn & 0x9F000000U) == 0x90000000U || (insn & 0x9F000000U) == 0x10000000U)
        return A64_CLASS_PC_REL_ADRP;
    if ((insn & 0x7C000000U) == 0x14000000U || /* B / BL */
        (insn & 0xFF000010U) == 0x54000000U || /* B.cond */
        (insn & 0x7E000000U) == 0x34000000U || /* CBZ / CBNZ */
        (insn & 0x7E000000U) == 0x36000000U)   /* TBZ / TBNZ */
        return A64_CLASS_PC_REL_BRANCH;
    return A64_CLASS_PLAIN_FIXED;
}

/* Compute relocated 26-bit immediate for B/BL instruction moved from old_pc to new_pc */
static inline int spawnisk_a64_relocate_b_imm26(uint32_t insn, uint64_t old_pc,
                                                uint64_t new_pc, uint32_t *out_insn)
{
    int64_t imm26;
    uint64_t target;
    int64_t delta_words;

    if ((insn & 0x7C000000U) != 0x14000000U || !out_insn)
        return -22; /* -EINVAL */

    imm26 = (int64_t)(insn & 0x03FFFFFFU);
    if ((imm26 & (1LL << 25)) != 0)
        imm26 |= ~((1LL << 26) - 1LL);

    target = (uint64_t)((int64_t)old_pc + (imm26 << 2));
    delta_words = ((int64_t)target - (int64_t)new_pc) >> 2;
    if (delta_words < -(1LL << 25) || delta_words >= (1LL << 25))
        return -34; /* -ERANGE */

    *out_insn = (insn & 0xFC000000U) | ((uint32_t)delta_words & 0x03FFFFFFU);
    return 0;
}

#endif /* UNISU_PUB_SPAWNISK_ARM64_INSN_H */

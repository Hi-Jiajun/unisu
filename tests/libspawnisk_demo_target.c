// SPDX-License-Identifier: Apache-2.0
/*
 * libspawnisk_demo_target.c - Demo shared library providing:
 *   1. demo_app_compute_score() for Spawnisk (dev, ino) ELF PLT rebinding.
 *   2. demo_app_bti_pac_compute() with non-trivial BTI c + PACIBSP + ADRP/LDR
 *      prologue for live ARM64 Inline Hook + Unhook verification on QEMU.
 */
#include <stdint.h>

static const int g_demo_weights[4] = { 11, 23, 37, 41 };

__attribute__((noinline))
static int demo_inner_mix(int a, int b)
{
    volatile int acc = a * 3 + b;
    return acc;
}

__attribute__((visibility("default"), noinline))
int demo_app_compute_score(int base_val)
{
    return base_val + 10;
}

/* Forces Clang -mbranch-protection=pac-ret+b-key+bti to emit PACIBSP + STP + ADRP + BL + AUTIBSP */
__attribute__((visibility("default"), noinline))
int demo_app_bti_pac_compute(int x)
{
    int w = g_demo_weights[(unsigned)x & 3U];
    int m = demo_inner_mix(x, w);
    return m + g_demo_weights[((unsigned)x + 1U) & 3U];
}

#if defined(__aarch64__)
/*
 * Real ARM64 PC-relative prologue target for >128 MiB far 5-instruction Inline Hook:
 *   insn[0]: pacibsp
 *   insn[1]: adrp x9, .Lfar_bias_sym
 *   insn[2]: ldr  w10, .Lfar_lit_const      (PC-relative LDR literal)
 *   insn[3]: cbz  w0,  .Lfar_zero_branch    (PC-relative CBZ)
 *   insn[4]: add  w0,  w0, w10
 * Returns: x != 0 ? (x + 13 + 100) : (100 + 7) = 107.
 */
__asm__(
    ".section .rodata\n"
    ".p2align 2\n"
    ".Lfar_bias_sym:\n"
    "  .word 100\n"
    ".text\n"
    ".global demo_app_far_pcrel_target\n"
    ".type demo_app_far_pcrel_target, %function\n"
    ".p2align 3\n"
    "demo_app_far_pcrel_target:\n"
    "  pacibsp\n"
    "  adrp x9, .Lfar_bias_sym\n"
    "  ldr  w10, .Lfar_lit_const\n"
    "  cbz  w0, .Lfar_zero_branch\n"
    "  add  w0, w0, w10\n"
    "  add  x9, x9, :lo12:.Lfar_bias_sym\n"
    "  ldr  w11, [x9]\n"
    "  add  w0, w0, w11\n"
    "  autibsp\n"
    "  ret\n"
    ".Lfar_zero_branch:\n"
    "  add  x9, x9, :lo12:.Lfar_bias_sym\n"
    "  ldr  w0, [x9]\n"
    "  add  w0, w0, #7\n"
    "  autibsp\n"
    "  ret\n"
    ".p2align 2\n"
    ".Lfar_lit_const:\n"
    "  .word 13\n"
    ".size demo_app_far_pcrel_target, . - demo_app_far_pcrel_target\n"
    ".global demo_app_bti_atomic_target\n"
    ".type demo_app_bti_atomic_target, %function\n"
    ".p2align 3\n"
    "demo_app_bti_atomic_target:\n"
    "  bti c\n"
    "  nop\n"
    "  add w0, w0, #19\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  ret\n"
    ".size demo_app_bti_atomic_target, . - demo_app_bti_atomic_target\n"
    ".global demo_app_bti_non_cmodx_near_target\n"
    ".type demo_app_bti_non_cmodx_near_target, %function\n"
    ".p2align 3\n"
    "demo_app_bti_non_cmodx_near_target:\n"
    "  bti c\n"
    "  add w0, w0, #29\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  ret\n"
    ".size demo_app_bti_non_cmodx_near_target, . - demo_app_bti_non_cmodx_near_target\n"
);
#else
__attribute__((visibility("default"), noinline))
int demo_app_far_pcrel_target(int x)
{
    return (x == 0) ? 107 : (x + 113);
}

__attribute__((visibility("default"), noinline))
int demo_app_bti_atomic_target(int x)
{
    return x + 19;
}

__attribute__((visibility("default"), noinline))
int demo_app_bti_non_cmodx_near_target(int x)
{
    return x + 29;
}
#endif

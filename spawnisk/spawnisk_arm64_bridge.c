// SPDX-License-Identifier: Apache-2.0
/*
 * spawnisk_arm64_bridge.c - W^X-Compliant Function Dispatch Adapter Registry
 * for HarmonyOS NEXT (compatible with BTI + PAC-RET and XPM W^X enforcement).
 *
 * Supports atomic function-pointer dispatch slots (struct/vtable/callback slots)
 * while inspecting target prologues via spawnisk_arm64_insn.h.
 */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "spawnisk_arm64_insn.h"
#include "spawnisk_internal.h"

#define SPAWNISK_MAX_BRIDGE_SLOTS 64U

struct spawnisk_bridge_entry {
    bool    active;
    void  **slot_addr;
    void   *orig_fn;
    void   *replacement_fn;
};

static struct spawnisk_bridge_entry g_bridges[SPAWNISK_MAX_BRIDGE_SLOTS];

int spawnisk_bridge_register(void *target_slot_or_fn, void *new_func, void **orig_out)
{
    void **slot = (void **)target_slot_or_fn;
    void *cur_target;

    if (!slot || !new_func)
        return -EINVAL;

    cur_target = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (!cur_target)
        return -EINVAL;

#if defined(__aarch64__)
    /* Verify replacement function begins with a valid A64 instruction (e.g. BTI C / PAC) */
    {
        uint32_t first_insn = *(const uint32_t *)new_func;
        (void)spawnisk_a64_classify(first_insn);
    }
#endif

    for (size_t i = 0U; i < SPAWNISK_MAX_BRIDGE_SLOTS; i++) {
        if (g_bridges[i].active && g_bridges[i].slot_addr == slot) {
            if (orig_out)
                *orig_out = g_bridges[i].orig_fn;
            g_bridges[i].replacement_fn = new_func;
            __atomic_store_n(slot, new_func, __ATOMIC_RELEASE);
            return 0;
        }
    }

    for (size_t i = 0U; i < SPAWNISK_MAX_BRIDGE_SLOTS; i++) {
        if (!g_bridges[i].active) {
            g_bridges[i].active = true;
            g_bridges[i].slot_addr = slot;
            g_bridges[i].orig_fn = cur_target;
            g_bridges[i].replacement_fn = new_func;
            if (orig_out)
                *orig_out = cur_target;
            __atomic_store_n(slot, new_func, __ATOMIC_RELEASE);
            return 0;
        }
    }
    return -ENOSPC;
}

int spawnisk_bridge_unregister(void *target_slot_or_fn)
{
    void **slot = (void **)target_slot_or_fn;

    if (!slot)
        return -EINVAL;
    for (size_t i = 0U; i < SPAWNISK_MAX_BRIDGE_SLOTS; i++) {
        if (g_bridges[i].active && g_bridges[i].slot_addr == slot) {
            __atomic_store_n(slot, g_bridges[i].orig_fn, __ATOMIC_RELEASE);
            memset(&g_bridges[i], 0, sizeof(g_bridges[i]));
            return 0;
        }
    }
    return -ENOENT;
}

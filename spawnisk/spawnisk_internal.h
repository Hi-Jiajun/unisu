/* SPDX-License-Identifier: Apache-2.0 */
#ifndef UNISU_PUB_SPAWNISK_INTERNAL_H
#define UNISU_PUB_SPAWNISK_INTERNAL_H

#include <stddef.h>
#include "spawnisk_api.h"

int  spawnisk_plt_register(dev_t dev, ino_t ino, const char *symbol,
                           void *new_func, void **old_func);
int  spawnisk_plt_commit(void);
int  spawnisk_plt_restore_all(void);
void spawnisk_plt_reset(void);

struct spawnisk_bridge_stats {
    uint64_t atomic_near_patches;
    uint64_t stw_far_patches;
    uint64_t stw_calls;
    uint64_t stw_threads_paused;
    uint64_t stw_pc_conflicts;
    uint64_t stw_esrch_skipped;
    uint64_t stw_ebusy_returns;
};

int  spawnisk_bridge_register(void *target_addr, void *new_func, void **orig_out);
int  spawnisk_bridge_unregister(void *target_addr);
void spawnisk_bridge_unhook_all(void);
size_t spawnisk_bridge_active_count(void);
void spawnisk_bridge_get_stats(struct spawnisk_bridge_stats *out);
void spawnisk_bridge_reset_stats(void);
int  spawnisk_bridge_stw_run(uintptr_t forbid_start, uintptr_t forbid_end,
                             uintptr_t forbid2_start, uintptr_t forbid2_end,
                             int (*cb)(void *ctx), void *ctx);

/* Entrypoints exposed for OHOS appspawn hooks & 4-point zero-FD lifecycle tests */
int  spawnisk_on_stage31_pre(void *mgr, void *spawning_ctx);
int  spawnisk_on_stage33_post(void *mgr, void *spawning_ctx);
int  spawnisk_reload_modules(void *mgr, void *spawning_ctx);
void spawnisk_rollback_all(void);
void spawnisk_unload_all(void);
size_t spawnisk_get_active_mod_count(void);

#endif /* UNISU_PUB_SPAWNISK_INTERNAL_H */

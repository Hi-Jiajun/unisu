/* SPDX-License-Identifier: Apache-2.0 */
#ifndef UNISU_PUB_SPAWNISK_INTERNAL_H
#define UNISU_PUB_SPAWNISK_INTERNAL_H

#include "spawnisk_api.h"

int spawnisk_plt_register(dev_t dev, ino_t ino, const char *symbol,
                          void *new_func, void **old_func);
int spawnisk_plt_commit(void);

int spawnisk_bridge_register(void *target_slot_or_fn, void *new_func, void **orig_out);
int spawnisk_bridge_unregister(void *target_slot_or_fn);

/* Entrypoints exposed for both real OHOS appspawn hooks and standalone test harnesses */
int spawnisk_on_stage31_pre(void *mgr, void *spawning_ctx);
int spawnisk_on_stage33_post(void *mgr, void *spawning_ctx);

#endif /* UNISU_PUB_SPAWNISK_INTERNAL_H */

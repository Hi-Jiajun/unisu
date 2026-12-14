/* SPDX-License-Identifier: Apache-2.0 */
#ifndef UNISU_PUB_SPAWNISK_INTERNAL_H
#define UNISU_PUB_SPAWNISK_INTERNAL_H

#include <stddef.h>
#include "spawnisk_api.h"

int    spawnisk_plt_register(dev_t dev, ino_t ino, const char *symbol,
                             void *new_func, void **old_func);
int    spawnisk_plt_commit(void);
int    spawnisk_plt_restore_all(void);
void   spawnisk_plt_reset(void);
size_t spawnisk_plt_retained_count(void);
bool   spawnisk_plt_has_live_refs_in_dso(uintptr_t dso_member_addr);
void   spawnisk_plt_test_set_mprotect_fn(int (*fn)(void *addr, size_t len, int prot));

struct spawnisk_bridge_stats {
    uint64_t atomic_near_patches;
    uint64_t stw_far_patches;
    uint64_t stw_calls;
    uint64_t stw_threads_paused;
    uint64_t stw_pc_conflicts;
    uint64_t stw_esrch_skipped;
    uint64_t stw_ebusy_returns;
};

typedef int (*spawnisk_bridge_test_restore_fn_t)(void *target_addr, void *tramp_addr,
                                                 size_t tramp_bytes);
typedef int (*spawnisk_bridge_test_munmap_fn_t)(void *addr, size_t bytes);
typedef intptr_t (*spawnisk_bridge_callback_t)(void *tramp_addr, size_t tramp_bytes,
                                               void *call_ctx);

#define SPAWNISK_BRIDGE_MAX_NEST_DEPTH 64U

int       spawnisk_bridge_register(void *target_addr, void *new_func, void **orig_out);
int       spawnisk_bridge_unregister(void *target_addr);
int       spawnisk_bridge_dispatch(void *target_addr, void *call_ctx, intptr_t *out_ret);
int       spawnisk_bridge_trampoline_enter(uint64_t slot_token, uintptr_t orig_lr);
uintptr_t spawnisk_bridge_trampoline_exit_pop_lr(void);
#if defined(__aarch64__)
void      spawnisk_bridge_a64_exit_trampoline(void);
#endif
int       spawnisk_bridge_unhook_prepare_all_checked(void);
int    spawnisk_bridge_reclaim_retired_and_reopen(void);
int    spawnisk_bridge_unhook_all_checked(void);
void   spawnisk_bridge_unhook_all(void);
size_t spawnisk_bridge_active_count(void);
size_t spawnisk_bridge_retired_count(void);
size_t spawnisk_bridge_retained_count(void);
uint64_t spawnisk_bridge_reclaimed_count(void);
bool   spawnisk_bridge_has_live_refs_in_dso(uintptr_t dso_member_addr);
int    spawnisk_bridge_inflight_enter(void);
void   spawnisk_bridge_inflight_exit(void);
uint32_t spawnisk_bridge_inflight_count(void);
bool   spawnisk_bridge_is_closing(void);
int    spawnisk_bridge_wait_inflight_drain(uint32_t timeout_ms);
void   spawnisk_bridge_test_set_restore_hook(spawnisk_bridge_test_restore_fn_t fn);
void   spawnisk_bridge_test_set_munmap_hook(spawnisk_bridge_test_munmap_fn_t fn);
void   spawnisk_bridge_test_set_drain_timeout_ms(uint32_t timeout_ms);
int    spawnisk_bridge_test_install_synthetic_slot(void *target_addr, void *new_func,
                                                   size_t tramp_bytes, void **out_tramp);
int    spawnisk_bridge_test_get_slot_token(void *target_addr, uint64_t *out_token);
void   spawnisk_bridge_get_stats(struct spawnisk_bridge_stats *out);
void   spawnisk_bridge_reset_stats(void);
int    spawnisk_bridge_stw_run(uintptr_t forbid_start, uintptr_t forbid_end,
                               uintptr_t forbid2_start, uintptr_t forbid2_end,
                               int (*cb)(void *ctx), void *ctx);

/* Entrypoints exposed for OHOS appspawn hooks & 4-point zero-FD lifecycle tests */
int      spawnisk_on_stage31_pre(void *mgr, void *spawning_ctx);
int      spawnisk_on_stage33_post(void *mgr, void *spawning_ctx);
int      spawnisk_reload_modules(void *mgr, void *spawning_ctx);
int      spawnisk_rollback_all_checked(void);
void     spawnisk_rollback_all(void);
int      spawnisk_unload_all_checked(void);
void     spawnisk_unload_all(void);
size_t   spawnisk_get_active_mod_count(void);
size_t   spawnisk_get_retained_mod_count(void);
int      spawnisk_get_last_cleanup_error(void);
int      spawnisk_inflight_enter(void);
void     spawnisk_inflight_exit(void);
uint32_t spawnisk_get_inflight_count(void);
bool     spawnisk_loader_is_closing(void);
void     spawnisk_loader_test_set_drain_timeout_ms(uint32_t timeout_ms);
int      spawnisk_loader_test_attach_slot(void *dl_handle, uintptr_t member_addr, bool opt_dlclose);
int      spawnisk_loader_test_attach_slot_with_abi(void *dl_handle, uintptr_t member_addr,
                                                   bool opt_dlclose,
                                                   const spawnisk_module_abi_t *abi);
uint64_t spawnisk_loader_test_get_dlclose_count(void);

#endif /* UNISU_PUB_SPAWNISK_INTERNAL_H */

// SPDX-License-Identifier: Apache-2.0
/*
 * arkposed_dual_track.c - ArkPosed S4-A Dual-Track Runtime Engine:
 *   Track 1: Real ELF PLT/GOT injection for OpenHarmony N-API
 *            (napi_define_properties / napi_create_function) and ArkCompiler
 *            panda::FunctionRef (CallForNapi / Call) with static BTI+PAC-safe
 *            trampolines (zero RWX, zero TEXTREL), before/after hooks, return
 *            replacement, exception short-circuiting, and fail-closed safety.
 *   Track 2: Standard Panda .abc 60-byte header & Adler-32 validator (aligned
 *            to real HarmonyOS NEXT 7.0 modules.abc), overflow-safe bytecode
 *            splicer, and mergeAbc PLT interception bridge (ExecuteSecureWithOhmUrl,
 *            ExecuteModuleBuffer, ExecuteModuleBufferSecure, LoadPatch).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <link.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "arkposed_api.h"
#include "unisu_elf_aps2.h"

#ifndef R_AARCH64_GLOB_DAT
#define R_AARCH64_GLOB_DAT  1025U
#endif
#ifndef R_AARCH64_JUMP_SLOT
#define R_AARCH64_JUMP_SLOT 1026U
#endif
#ifndef R_X86_64_GLOB_DAT
#define R_X86_64_GLOB_DAT   6U
#endif
#ifndef R_X86_64_JUMP_SLOT
#define R_X86_64_JUMP_SLOT  7U
#endif

#if defined(__x86_64__)
#define ARK_R_GLOB_DAT  R_X86_64_GLOB_DAT
#define ARK_R_JUMP_SLOT R_X86_64_JUMP_SLOT
#else
#define ARK_R_GLOB_DAT  R_AARCH64_GLOB_DAT
#define ARK_R_JUMP_SLOT R_AARCH64_JUMP_SLOT
#endif

#define ARK_MAX_NATIVE_HOOKS     64U
#define ARK_MAX_NAPI_TRAMPS      64U
#define ARK_MAX_MERGE_HOOKS      32U
#define ARK_MAX_PLT_PATCHED      128U
#define ARK_MAX_FNREF_ARGV_COPY  32
#define ARK_MAX_NAPI_PROPS_BATCH 4096U

/* Exact OpenHarmony / ArkCompiler C-level ABI function signatures (HarmonyOS NEXT 7.0) */
typedef int (*orig_napi_define_properties_fn)(arkposed_napi_env_t env,
                                              arkposed_napi_value_t object,
                                              size_t property_count,
                                              const arkposed_napi_property_desc_t *properties);

typedef int (*orig_napi_create_function_fn)(arkposed_napi_env_t env,
                                            const char *utf8name,
                                            size_t length,
                                            arkposed_napi_callback_t cb,
                                            void *data,
                                            arkposed_napi_value_t *result);

typedef void *(*orig_fnref_call_for_napi_fn)(void *self_fnref,
                                             const void *vm,
                                             void *this_obj,
                                             void *const *argv,
                                             int32_t argc);

typedef void *(*orig_fnref_call_fn)(void *self_fnref,
                                    const void *vm,
                                    void *this_obj,
                                    void *const *argv,
                                    int32_t argc,
                                    bool is_force_use_call);

typedef bool (*orig_jsnapi_exec_ohmurl_fn)(void *vm,
                                           uint8_t *data,
                                           int32_t size,
                                           const void *file_name_cxx,
                                           const void *entry_point_cxx);

typedef bool (*orig_jsnapi_exec_modbuf_fn)(void *vm,
                                           const uint8_t *data,
                                           int32_t size,
                                           const void *file_name_cxx,
                                           bool need_update);

typedef bool (*orig_jsnapi_exec_modbuf_sec_fn)(void *vm,
                                               uint8_t *data,
                                               int32_t size,
                                               const void *file_name_cxx,
                                               bool need_update,
                                               void *abc_buffer);

typedef int32_t (*orig_jsnapi_load_patch_fn)(void *vm,
                                             const void *patch_file_cxx,
                                             uint8_t *patch_buf,
                                             size_t patch_size,
                                             const void *base_file_cxx,
                                             uint8_t *base_buf,
                                             size_t base_size);

enum ark_native_hook_kind {
    ARK_HOOK_KIND_NONE  = 0,
    ARK_HOOK_KIND_NAPI  = 1,
    ARK_HOOK_KIND_FNREF = 2,
};

struct ark_native_hook_slot {
    bool                      active;
    enum ark_native_hook_kind kind;
    int32_t                   priority;
    uint64_t                  handle_id;
    uint64_t                  seq_order;
    char                      func_name[96];
    void                     *fnref_identity; /* NULL = wildcard */
    arkposed_native_hook_fn_t before_fn;
    arkposed_native_hook_fn_t after_fn;
    void                     *user_data;
};

struct ark_napi_tramp_slot {
    bool                     active;
    char                     func_name[96];
    arkposed_napi_callback_t orig_cb;
    void                    *orig_data;
};

struct ark_merge_hook_slot {
    bool                    active;
    int32_t                 priority;
    uint64_t                handle_id;
    uint64_t                seq_order;
    char                    module_filter[128]; /* "" or "*" = wildcard */
    arkposed_merge_abc_cb_t cb;
    void                   *user_data;
};

struct ark_plt_patched_rec {
    uintptr_t slot_addr;
    uintptr_t dlpi_base;
    void     *orig_val;
    bool      is_relro;
};

static pthread_mutex_t g_dt_lock = PTHREAD_MUTEX_INITIALIZER;
static struct ark_native_hook_slot g_native_hooks[ARK_MAX_NATIVE_HOOKS];
static struct ark_napi_tramp_slot g_napi_tramps[ARK_MAX_NAPI_TRAMPS];
static struct ark_merge_hook_slot g_merge_hooks[ARK_MAX_MERGE_HOOKS];
static struct ark_plt_patched_rec g_plt_recs[ARK_MAX_PLT_PATCHED];
static size_t g_plt_rec_count = 0U;
static uint64_t g_dt_next_handle = 100001ULL;
static uint64_t g_dt_next_seq = 1ULL;
static arkposed_exception_mode_t g_native_exc_mode = ARKPOSED_EXC_PROTECTIVE;

/* Atomic original target addresses (stored as uintptr_t to avoid function-pointer aliasing UB) */
static uintptr_t g_orig_napi_define_addr = 0U;
static uintptr_t g_orig_napi_create_addr = 0U;
static uintptr_t g_orig_fnref_call_napi_addr = 0U;
static uintptr_t g_orig_fnref_call_addr = 0U;
static uintptr_t g_orig_exec_ohmurl_addr = 0U;
static uintptr_t g_orig_exec_modbuf_addr = 0U;
static uintptr_t g_orig_exec_modbuf_sec_addr = 0U;
static uintptr_t g_orig_load_patch_addr = 0U;

static inline uint32_t abc_le32(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void abc_store_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void sort_native_hooks_desc(struct ark_native_hook_slot *arr, size_t n)
{
    for (size_t i = 1U; i < n; i++) {
        struct ark_native_hook_slot key = arr[i];
        size_t j = i;
        while (j > 0U) {
            bool swap = false;
            if (!arr[j - 1U].active && key.active) {
                swap = true;
            } else if (arr[j - 1U].active && key.active) {
                if (key.priority > arr[j - 1U].priority)
                    swap = true;
                else if (key.priority == arr[j - 1U].priority &&
                         key.seq_order < arr[j - 1U].seq_order)
                    swap = true;
            }
            if (!swap)
                break;
            arr[j] = arr[j - 1U];
            j--;
        }
        arr[j] = key;
    }
}

static void sort_merge_hooks_desc(struct ark_merge_hook_slot *arr, size_t n)
{
    for (size_t i = 1U; i < n; i++) {
        struct ark_merge_hook_slot key = arr[i];
        size_t j = i;
        while (j > 0U) {
            bool swap = false;
            if (!arr[j - 1U].active && key.active) {
                swap = true;
            } else if (arr[j - 1U].active && key.active) {
                if (key.priority > arr[j - 1U].priority)
                    swap = true;
                else if (key.priority == arr[j - 1U].priority &&
                         key.seq_order < arr[j - 1U].seq_order)
                    swap = true;
            }
            if (!swap)
                break;
            arr[j] = arr[j - 1U];
            j--;
        }
        arr[j] = key;
    }
}

/* ============================================================================
 * Track 1: Static BTI+PAC-safe N-API Trampoline Table (Zero RWX, Zero TEXTREL)
 * ============================================================================ */

struct ark_native_snap_item {
    arkposed_native_hook_fn_t before_fn;
    arkposed_native_hook_fn_t after_fn;
    void                     *user_data;
};

static arkposed_napi_value_t arkposed_napi_tramp_dispatch(uint32_t slot_idx,
                                                          arkposed_napi_env_t env,
                                                          arkposed_napi_cb_info_t info)
{
    arkposed_napi_callback_t orig_cb = NULL;
    void *orig_data = NULL;
    char fname[96] = { 0 };
    struct ark_native_snap_item snap[ARK_MAX_NATIVE_HOOKS];
    size_t snap_cnt = 0U;
    arkposed_exception_mode_t exc_mode;
    arkposed_native_call_ctx_t ctx;

    if (slot_idx >= ARK_MAX_NAPI_TRAMPS)
        return NULL;

    pthread_mutex_lock(&g_dt_lock);
    if (!g_napi_tramps[slot_idx].active || !g_napi_tramps[slot_idx].orig_cb) {
        pthread_mutex_unlock(&g_dt_lock);
        return NULL;
    }
    orig_cb = g_napi_tramps[slot_idx].orig_cb;
    orig_data = g_napi_tramps[slot_idx].orig_data;
    snprintf(fname, sizeof(fname), "%s", g_napi_tramps[slot_idx].func_name);
    exc_mode = g_native_exc_mode;

    for (size_t i = 0U; i < ARK_MAX_NATIVE_HOOKS && snap_cnt < ARK_MAX_NATIVE_HOOKS; i++) {
        if (g_native_hooks[i].active &&
            g_native_hooks[i].kind == ARK_HOOK_KIND_NAPI &&
            (strcmp(g_native_hooks[i].func_name, "*") == 0 ||
             strcmp(g_native_hooks[i].func_name, fname) == 0)) {
            snap[snap_cnt].before_fn = g_native_hooks[i].before_fn;
            snap[snap_cnt].after_fn = g_native_hooks[i].after_fn;
            snap[snap_cnt].user_data = g_native_hooks[i].user_data;
            snap_cnt++;
        }
    }
    pthread_mutex_unlock(&g_dt_lock);

    /* Fast path when no N-API hooks match */
    if (snap_cnt == 0U)
        return orig_cb(env, info);

    memset(&ctx, 0, sizeof(ctx));
    ctx.func_name = fname;
    ctx.runtime_env = env;
    ctx.fn_identity = (void *)(uintptr_t)orig_cb;
    ctx.this_obj = info;
    ctx.orig_data = orig_data;

    size_t entered_cnt = 0U;
    for (size_t i = 0U; i < snap_cnt; i++) {
        entered_cnt = i + 1U;
        if (!snap[i].before_fn)
            continue;
        snap[i].before_fn(&ctx, snap[i].user_data);
        if (ctx.short_circuit)
            break;
        if (ctx.exception_code != 0) {
            if (exc_mode == ARKPOSED_EXC_PROTECTIVE) {
                /* Isolate unexpected interceptor exception and continue safely */
                ctx.exception_code = 0;
            } else {
                ctx.short_circuit = true;
                break;
            }
        }
    }

    void *effective_result;
    if (!ctx.short_circuit) {
        effective_result = orig_cb(env, info);
        ctx.result = effective_result;
    } else {
        effective_result = ctx.result;
    }

    /* Unwind after_hooks in reverse onion order strictly for entered hooks */
    for (size_t k = entered_cnt; k > 0U; k--) {
        size_t i = k - 1U;
        int32_t prev_exc;
        if (!snap[i].after_fn)
            continue;
        ctx.result = effective_result;
        ctx.replace_result = false;
        prev_exc = ctx.exception_code;
        snap[i].after_fn(&ctx, snap[i].user_data);
        if (ctx.exception_code != prev_exc && ctx.exception_code != 0) {
            if (exc_mode == ARKPOSED_EXC_PROTECTIVE) {
                ctx.exception_code = prev_exc;
                ctx.result = effective_result;
                continue;
            }
            if (ctx.replace_result)
                effective_result = ctx.result;
            break;
        }
        if (ctx.replace_result)
            effective_result = ctx.result;
    }

    return (arkposed_napi_value_t)effective_result;
}

#define ARK_DEF_NAPI_TRAMP(N) \
    static arkposed_napi_value_t ark_napi_tramp_##N( \
        arkposed_napi_env_t env, arkposed_napi_cb_info_t info) \
    { return arkposed_napi_tramp_dispatch((N), env, info); }

ARK_DEF_NAPI_TRAMP(0)  ARK_DEF_NAPI_TRAMP(1)  ARK_DEF_NAPI_TRAMP(2)  ARK_DEF_NAPI_TRAMP(3)
ARK_DEF_NAPI_TRAMP(4)  ARK_DEF_NAPI_TRAMP(5)  ARK_DEF_NAPI_TRAMP(6)  ARK_DEF_NAPI_TRAMP(7)
ARK_DEF_NAPI_TRAMP(8)  ARK_DEF_NAPI_TRAMP(9)  ARK_DEF_NAPI_TRAMP(10) ARK_DEF_NAPI_TRAMP(11)
ARK_DEF_NAPI_TRAMP(12) ARK_DEF_NAPI_TRAMP(13) ARK_DEF_NAPI_TRAMP(14) ARK_DEF_NAPI_TRAMP(15)
ARK_DEF_NAPI_TRAMP(16) ARK_DEF_NAPI_TRAMP(17) ARK_DEF_NAPI_TRAMP(18) ARK_DEF_NAPI_TRAMP(19)
ARK_DEF_NAPI_TRAMP(20) ARK_DEF_NAPI_TRAMP(21) ARK_DEF_NAPI_TRAMP(22) ARK_DEF_NAPI_TRAMP(23)
ARK_DEF_NAPI_TRAMP(24) ARK_DEF_NAPI_TRAMP(25) ARK_DEF_NAPI_TRAMP(26) ARK_DEF_NAPI_TRAMP(27)
ARK_DEF_NAPI_TRAMP(28) ARK_DEF_NAPI_TRAMP(29) ARK_DEF_NAPI_TRAMP(30) ARK_DEF_NAPI_TRAMP(31)
ARK_DEF_NAPI_TRAMP(32) ARK_DEF_NAPI_TRAMP(33) ARK_DEF_NAPI_TRAMP(34) ARK_DEF_NAPI_TRAMP(35)
ARK_DEF_NAPI_TRAMP(36) ARK_DEF_NAPI_TRAMP(37) ARK_DEF_NAPI_TRAMP(38) ARK_DEF_NAPI_TRAMP(39)
ARK_DEF_NAPI_TRAMP(40) ARK_DEF_NAPI_TRAMP(41) ARK_DEF_NAPI_TRAMP(42) ARK_DEF_NAPI_TRAMP(43)
ARK_DEF_NAPI_TRAMP(44) ARK_DEF_NAPI_TRAMP(45) ARK_DEF_NAPI_TRAMP(46) ARK_DEF_NAPI_TRAMP(47)
ARK_DEF_NAPI_TRAMP(48) ARK_DEF_NAPI_TRAMP(49) ARK_DEF_NAPI_TRAMP(50) ARK_DEF_NAPI_TRAMP(51)
ARK_DEF_NAPI_TRAMP(52) ARK_DEF_NAPI_TRAMP(53) ARK_DEF_NAPI_TRAMP(54) ARK_DEF_NAPI_TRAMP(55)
ARK_DEF_NAPI_TRAMP(56) ARK_DEF_NAPI_TRAMP(57) ARK_DEF_NAPI_TRAMP(58) ARK_DEF_NAPI_TRAMP(59)
ARK_DEF_NAPI_TRAMP(60) ARK_DEF_NAPI_TRAMP(61) ARK_DEF_NAPI_TRAMP(62) ARK_DEF_NAPI_TRAMP(63)

static const arkposed_napi_callback_t g_napi_tramp_fns[ARK_MAX_NAPI_TRAMPS] = {
    ark_napi_tramp_0,  ark_napi_tramp_1,  ark_napi_tramp_2,  ark_napi_tramp_3,
    ark_napi_tramp_4,  ark_napi_tramp_5,  ark_napi_tramp_6,  ark_napi_tramp_7,
    ark_napi_tramp_8,  ark_napi_tramp_9,  ark_napi_tramp_10, ark_napi_tramp_11,
    ark_napi_tramp_12, ark_napi_tramp_13, ark_napi_tramp_14, ark_napi_tramp_15,
    ark_napi_tramp_16, ark_napi_tramp_17, ark_napi_tramp_18, ark_napi_tramp_19,
    ark_napi_tramp_20, ark_napi_tramp_21, ark_napi_tramp_22, ark_napi_tramp_23,
    ark_napi_tramp_24, ark_napi_tramp_25, ark_napi_tramp_26, ark_napi_tramp_27,
    ark_napi_tramp_28, ark_napi_tramp_29, ark_napi_tramp_30, ark_napi_tramp_31,
    ark_napi_tramp_32, ark_napi_tramp_33, ark_napi_tramp_34, ark_napi_tramp_35,
    ark_napi_tramp_36, ark_napi_tramp_37, ark_napi_tramp_38, ark_napi_tramp_39,
    ark_napi_tramp_40, ark_napi_tramp_41, ark_napi_tramp_42, ark_napi_tramp_43,
    ark_napi_tramp_44, ark_napi_tramp_45, ark_napi_tramp_46, ark_napi_tramp_47,
    ark_napi_tramp_48, ark_napi_tramp_49, ark_napi_tramp_50, ark_napi_tramp_51,
    ark_napi_tramp_52, ark_napi_tramp_53, ark_napi_tramp_54, ark_napi_tramp_55,
    ark_napi_tramp_56, ark_napi_tramp_57, ark_napi_tramp_58, ark_napi_tramp_59,
    ark_napi_tramp_60, ark_napi_tramp_61, ark_napi_tramp_62, ark_napi_tramp_63,
};

static arkposed_napi_callback_t allocate_napi_trampoline(const char *func_name,
                                                         arkposed_napi_callback_t orig_cb,
                                                         void *orig_data)
{
    if (!func_name || func_name[0] == '\0' || !orig_cb)
        return orig_cb;

    /* Avoid double-wrapping one of our own trampolines */
    for (size_t i = 0U; i < ARK_MAX_NAPI_TRAMPS; i++) {
        if (orig_cb == g_napi_tramp_fns[i])
            return orig_cb;
    }

    pthread_mutex_lock(&g_dt_lock);
    for (size_t i = 0U; i < ARK_MAX_NAPI_TRAMPS; i++) {
        if (g_napi_tramps[i].active &&
            g_napi_tramps[i].orig_cb == orig_cb &&
            g_napi_tramps[i].orig_data == orig_data &&
            strcmp(g_napi_tramps[i].func_name, func_name) == 0) {
            pthread_mutex_unlock(&g_dt_lock);
            return g_napi_tramp_fns[i];
        }
    }
    for (size_t i = 0U; i < ARK_MAX_NAPI_TRAMPS; i++) {
        if (!g_napi_tramps[i].active) {
            g_napi_tramps[i].active = true;
            snprintf(g_napi_tramps[i].func_name, sizeof(g_napi_tramps[i].func_name), "%s", func_name);
            g_napi_tramps[i].orig_cb = orig_cb;
            g_napi_tramps[i].orig_data = orig_data;
            pthread_mutex_unlock(&g_dt_lock);
            return g_napi_tramp_fns[i];
        }
    }
    pthread_mutex_unlock(&g_dt_lock);
    return orig_cb; /* Graceful fail-safe fallback when trampoline table is full */
}

static int plt_hook_napi_create_function(arkposed_napi_env_t env,
                                         const char *utf8name,
                                         size_t length,
                                         arkposed_napi_callback_t cb,
                                         void *data,
                                         arkposed_napi_value_t *result)
{
    orig_napi_create_function_fn orig_fn =
        (orig_napi_create_function_fn)__atomic_load_n(&g_orig_napi_create_addr, __ATOMIC_ACQUIRE);
    arkposed_napi_callback_t wrapped = cb;

    if (!orig_fn)
        return -ENOSYS;

    if (utf8name && cb) {
        char name_buf[96];
        size_t max_len = (length == (size_t)-1 || length >= sizeof(name_buf))
                             ? (sizeof(name_buf) - 1U)
                             : length;
        size_t copy_len = strnlen(utf8name, max_len);
        memcpy(name_buf, utf8name, copy_len);
        name_buf[copy_len] = '\0';
        if (name_buf[0] != '\0')
            wrapped = allocate_napi_trampoline(name_buf, cb, data);
    }

    return orig_fn(env, utf8name, length, wrapped, data, result);
}

static int plt_hook_napi_define_properties(arkposed_napi_env_t env,
                                           arkposed_napi_value_t object,
                                           size_t property_count,
                                           const arkposed_napi_property_desc_t *properties)
{
    orig_napi_define_properties_fn orig_fn =
        (orig_napi_define_properties_fn)__atomic_load_n(&g_orig_napi_define_addr, __ATOMIC_ACQUIRE);
    arkposed_napi_property_desc_t *copy;
    int rc;

    if (!orig_fn)
        return -ENOSYS;
    if (!properties || property_count == 0U || property_count > ARK_MAX_NAPI_PROPS_BATCH)
        return orig_fn(env, object, property_count, properties);

    copy = (arkposed_napi_property_desc_t *)calloc(property_count, sizeof(*copy));
    if (!copy)
        return orig_fn(env, object, property_count, properties);

    memcpy(copy, properties, property_count * sizeof(*copy));
    for (size_t i = 0U; i < property_count; i++) {
        if (copy[i].utf8name && copy[i].utf8name[0] != '\0' && copy[i].method)
            copy[i].method = allocate_napi_trampoline(copy[i].utf8name, copy[i].method, copy[i].data);
    }
    rc = orig_fn(env, object, property_count, copy);
    free(copy);
    return rc;
}

static void *dispatch_fnref_hooks_common(void *self_fnref, const void *vm, void *this_obj,
                                         void *const *argv_in, int32_t argc_in,
                                         bool is_call_for_napi, bool is_force_use_call)
{
    struct ark_native_snap_item snap[ARK_MAX_NATIVE_HOOKS];
    size_t snap_cnt = 0U;
    arkposed_exception_mode_t exc_mode;
    arkposed_native_call_ctx_t ctx;
    void *argv_mut[ARK_MAX_FNREF_ARGV_COPY];
    int32_t safe_argc = (argc_in > 0) ? argc_in : 0;

    pthread_mutex_lock(&g_dt_lock);
    exc_mode = g_native_exc_mode;
    for (size_t i = 0U; i < ARK_MAX_NATIVE_HOOKS && snap_cnt < ARK_MAX_NATIVE_HOOKS; i++) {
        if (g_native_hooks[i].active &&
            g_native_hooks[i].kind == ARK_HOOK_KIND_FNREF &&
            (g_native_hooks[i].fnref_identity == NULL ||
             g_native_hooks[i].fnref_identity == self_fnref)) {
            snap[snap_cnt].before_fn = g_native_hooks[i].before_fn;
            snap[snap_cnt].after_fn = g_native_hooks[i].after_fn;
            snap[snap_cnt].user_data = g_native_hooks[i].user_data;
            snap_cnt++;
        }
    }
    pthread_mutex_unlock(&g_dt_lock);

    if (snap_cnt == 0U) {
        if (is_call_for_napi) {
            orig_fnref_call_for_napi_fn orig =
                (orig_fnref_call_for_napi_fn)__atomic_load_n(&g_orig_fnref_call_napi_addr, __ATOMIC_ACQUIRE);
            return orig ? orig(self_fnref, vm, this_obj, argv_in, argc_in) : NULL;
        } else {
            orig_fnref_call_fn orig =
                (orig_fnref_call_fn)__atomic_load_n(&g_orig_fnref_call_addr, __ATOMIC_ACQUIRE);
            return orig ? orig(self_fnref, vm, this_obj, argv_in, argc_in, is_force_use_call) : NULL;
        }
    }

    memset(&ctx, 0, sizeof(ctx));
    memset(argv_mut, 0, sizeof(argv_mut));
    ctx.func_name = "<FunctionRef>";
    ctx.runtime_env = (void *)(uintptr_t)vm;
    ctx.fn_identity = self_fnref;
    ctx.this_obj = this_obj;
    ctx.argc = argc_in;
    if (safe_argc <= ARK_MAX_FNREF_ARGV_COPY) {
        if (safe_argc > 0 && argv_in) {
            for (int32_t a = 0; a < safe_argc; a++)
                argv_mut[a] = argv_in[a];
        }
        ctx.argv = (safe_argc == 0 || argv_in) ? argv_mut : NULL;
    } else {
        ctx.argv = NULL;
    }

    size_t entered_cnt = 0U;
    for (size_t i = 0U; i < snap_cnt; i++) {
        entered_cnt = i + 1U;
        if (!snap[i].before_fn)
            continue;
        snap[i].before_fn(&ctx, snap[i].user_data);
        if (ctx.short_circuit)
            break;
        if (ctx.exception_code != 0) {
            if (exc_mode == ARKPOSED_EXC_PROTECTIVE) {
                ctx.exception_code = 0;
            } else {
                ctx.short_circuit = true;
                break;
            }
        }
    }

    void *effective_result;
    if (!ctx.short_circuit) {
        void *const *call_argv = ctx.argv ? (void *const *)ctx.argv : argv_in;
        int32_t call_argc = ctx.argv ? ctx.argc : argc_in;
        if (call_argc < 0 || (ctx.argv && call_argc > ARK_MAX_FNREF_ARGV_COPY))
            call_argc = safe_argc;
        if (is_call_for_napi) {
            orig_fnref_call_for_napi_fn orig =
                (orig_fnref_call_for_napi_fn)__atomic_load_n(&g_orig_fnref_call_napi_addr, __ATOMIC_ACQUIRE);
            effective_result = orig ? orig(self_fnref, vm, ctx.this_obj, call_argv, call_argc) : NULL;
        } else {
            orig_fnref_call_fn orig =
                (orig_fnref_call_fn)__atomic_load_n(&g_orig_fnref_call_addr, __ATOMIC_ACQUIRE);
            effective_result = orig ? orig(self_fnref, vm, ctx.this_obj, call_argv, call_argc, is_force_use_call) : NULL;
        }
        ctx.result = effective_result;
    } else {
        effective_result = ctx.result;
    }

    for (size_t k = entered_cnt; k > 0U; k--) {
        size_t i = k - 1U;
        int32_t prev_exc;
        if (!snap[i].after_fn)
            continue;
        ctx.result = effective_result;
        ctx.replace_result = false;
        prev_exc = ctx.exception_code;
        snap[i].after_fn(&ctx, snap[i].user_data);
        if (ctx.exception_code != prev_exc && ctx.exception_code != 0) {
            if (exc_mode == ARKPOSED_EXC_PROTECTIVE) {
                ctx.exception_code = prev_exc;
                ctx.result = effective_result;
                continue;
            }
            if (ctx.replace_result)
                effective_result = ctx.result;
            break;
        }
        if (ctx.replace_result)
            effective_result = ctx.result;
    }

    return effective_result;
}

static void *plt_hook_fnref_call_for_napi(void *self_fnref, const void *vm, void *this_obj,
                                          void *const *argv, int32_t argc)
{
    return dispatch_fnref_hooks_common(self_fnref, vm, this_obj, argv, argc, true, false);
}

static void *plt_hook_fnref_call(void *self_fnref, const void *vm, void *this_obj,
                                 void *const *argv, int32_t argc, bool is_force_use_call)
{
    return dispatch_fnref_hooks_common(self_fnref, vm, this_obj, argv, argc,
                                       false, is_force_use_call);
}

/* ============================================================================
 * Track 2: Standard Panda .abc Validator, Safe Bytecode Splicer & mergeAbc Bridge
 * ============================================================================ */

static bool abc_table_range_ok(uint32_t off, uint32_t count, uint32_t elem_bytes, uint32_t file_size)
{
    uint64_t bytes;

    if (count == 0U)
        return off == 0U || off <= file_size;
    if (off < ARKPOSED_ABC_HEADER_BYTES || off > file_size)
        return false;
    bytes = (uint64_t)count * (uint64_t)elem_bytes;
    if (bytes > (uint64_t)(file_size - off))
        return false;
    return true;
}

static bool abc_optional_sentinel_table_ok(uint32_t count, uint32_t off, uint32_t elem_bytes,
                                           uint32_t file_size)
{
    if (count == ARKPOSED_ABC_INVALID_OFFSET && off == ARKPOSED_ABC_INVALID_OFFSET)
        return true;
    /* Reject half-sentinel smuggling (only one side set to 0xFFFFFFFF) */
    if (count == ARKPOSED_ABC_INVALID_OFFSET || off == ARKPOSED_ABC_INVALID_OFFSET)
        return false;
    return abc_table_range_ok(off, count, elem_bytes, file_size);
}

__attribute__((visibility("default")))
int arkposed_abc_validate(const uint8_t *buf, size_t len, arkposed_abc_header_t *out_hdr)
{
    arkposed_abc_header_t h;
    uint32_t calc_adler;

    if (!buf || len < ARKPOSED_ABC_HEADER_BYTES || len > ARKPOSED_ABC_MAX_FILE_BYTES)
        return -EBADMSG;
    if (memcmp(buf, "PANDA\0\0\0", 8U) != 0)
        return -EBADMSG;

    memset(&h, 0, sizeof(h));
    h.checksum             = abc_le32(buf + 8U);
    memcpy(h.version, buf + 12U, 4U);
    h.file_size            = abc_le32(buf + 16U);
    h.foreign_off          = abc_le32(buf + 20U);
    h.foreign_size         = abc_le32(buf + 24U);
    h.num_classes          = abc_le32(buf + 28U);
    h.class_idx_off        = abc_le32(buf + 32U);
    h.num_lnps             = abc_le32(buf + 36U);
    h.lnp_idx_off          = abc_le32(buf + 40U);
    h.num_literalarrays    = abc_le32(buf + 44U);
    h.literalarray_idx_off = abc_le32(buf + 48U);
    h.num_indexes          = abc_le32(buf + 52U);
    h.index_section_off    = abc_le32(buf + 56U);

    /* Reject truncated, oversized, or trailing-stuffed buffers */
    if ((size_t)h.file_size != len)
        return -EBADMSG;

    /* Reject all-zero or wildly invalid Panda bytecode version */
    if ((h.version[0] == 0U && h.version[1] == 0U && h.version[2] == 0U && h.version[3] == 0U) ||
        h.version[0] > 64U)
        return -EBADMSG;

    /* Validate foreign region, class_idx, lnp_idx, literalarray_idx, and index_section bounds */
    if (!abc_table_range_ok(h.foreign_off, h.foreign_size, 1U, h.file_size))
        return -EBADMSG;
    if (!abc_table_range_ok(h.class_idx_off, h.num_classes, 4U, h.file_size))
        return -EBADMSG;
    if (!abc_table_range_ok(h.lnp_idx_off, h.num_lnps, 4U, h.file_size))
        return -EBADMSG;
    if (!abc_optional_sentinel_table_ok(h.num_literalarrays, h.literalarray_idx_off, 4U, h.file_size))
        return -EBADMSG;
    if (!abc_table_range_ok(h.index_section_off, h.num_indexes, ARKPOSED_ABC_INDEX_HDR_BYTES, h.file_size))
        return -EBADMSG;

    /* Validate every class_idx entry points within [60, file_size) */
    for (uint32_t i = 0U; i < h.num_classes; i++) {
        uint32_t c_off = abc_le32(buf + (size_t)h.class_idx_off + (size_t)i * 4U);
        if (c_off < ARKPOSED_ABC_HEADER_BYTES || c_off >= h.file_size)
            return -EBADMSG;
    }

    /* Validate every 40-byte Panda IndexHeader region and its sub-index tables */
    for (uint32_t i = 0U; i < h.num_indexes; i++) {
        const uint8_t *ih = buf + (size_t)h.index_section_off + (size_t)i * ARKPOSED_ABC_INDEX_HDR_BYTES;
        uint32_t r_start  = abc_le32(ih + 0U);
        uint32_t r_end    = abc_le32(ih + 4U);
        uint32_t cls_sz   = abc_le32(ih + 8U);
        uint32_t cls_off  = abc_le32(ih + 12U);
        uint32_t mth_sz   = abc_le32(ih + 16U);
        uint32_t mth_off  = abc_le32(ih + 20U);
        uint32_t fld_sz   = abc_le32(ih + 24U);
        uint32_t fld_off  = abc_le32(ih + 28U);
        uint32_t prt_sz   = abc_le32(ih + 32U);
        uint32_t prt_off  = abc_le32(ih + 36U);

        if (r_start > r_end || r_end > h.file_size ||
            (r_start < r_end && r_start < ARKPOSED_ABC_HEADER_BYTES))
            return -EBADMSG;
        if (!abc_optional_sentinel_table_ok(cls_sz, cls_off, 4U, h.file_size) ||
            !abc_optional_sentinel_table_ok(mth_sz, mth_off, 4U, h.file_size) ||
            !abc_optional_sentinel_table_ok(fld_sz, fld_off, 4U, h.file_size) ||
            !abc_optional_sentinel_table_ok(prt_sz, prt_off, 4U, h.file_size))
            return -EBADMSG;
    }

    /* RFC 1950 Adler-32 integrity check over bytes [12 .. file_size) */
    calc_adler = arkposed_panda_adler32(buf + 12U, len - 12U);
    if (calc_adler != h.checksum)
        return -EBADMSG;

    if (out_hdr)
        *out_hdr = h;
    return 0;
}

__attribute__((visibility("default")))
int arkposed_abc_build_synthetic(const uint8_t version[4],
                                 const uint8_t *class_payload, size_t class_payload_len,
                                 uint32_t num_classes,
                                 uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    uint64_t cls_tbl_off = ARKPOSED_ABC_HEADER_BYTES;
    uint64_t cls_tbl_sz;
    uint64_t idx_off;
    uint64_t pay_off;
    uint64_t total_sz;
    uint32_t adler;
    uint8_t ver[4] = { 12U, 0U, 2U, 0U };

    if (!out_buf || !out_len || num_classes == 0U || num_classes > 65536U)
        return -EINVAL;
    if (!class_payload || class_payload_len == 0U || class_payload_len > (16U * 1024U * 1024U))
        return -EINVAL;
    if (version && (version[0] || version[1] || version[2] || version[3])) {
        if (version[0] > 64U)
            return -EINVAL;
        memcpy(ver, version, 4U);
    }

    cls_tbl_sz = (uint64_t)num_classes * 4ULL;
    idx_off = cls_tbl_off + cls_tbl_sz;
    pay_off = idx_off + ARKPOSED_ABC_INDEX_HDR_BYTES;
    total_sz = pay_off + (uint64_t)class_payload_len;
    if (total_sz > ARKPOSED_ABC_MAX_FILE_BYTES || total_sz > (uint64_t)out_cap)
        return -ENOSPC;

    memset(out_buf, 0, (size_t)total_sz);
    memcpy(out_buf, "PANDA\0\0\0", 8U);
    memcpy(out_buf + 12U, ver, 4U);
    abc_store_le32(out_buf + 16U, (uint32_t)total_sz);
    abc_store_le32(out_buf + 20U, 0U); /* foreign_off */
    abc_store_le32(out_buf + 24U, 0U); /* foreign_size */
    abc_store_le32(out_buf + 28U, num_classes);
    abc_store_le32(out_buf + 32U, (uint32_t)cls_tbl_off);
    abc_store_le32(out_buf + 36U, 0U); /* num_lnps */
    abc_store_le32(out_buf + 40U, 0U); /* lnp_idx_off */
    abc_store_le32(out_buf + 44U, ARKPOSED_ABC_INVALID_OFFSET);
    abc_store_le32(out_buf + 48U, ARKPOSED_ABC_INVALID_OFFSET);
    abc_store_le32(out_buf + 52U, 1U);
    abc_store_le32(out_buf + 56U, (uint32_t)idx_off);

    for (uint32_t i = 0U; i < num_classes; i++) {
        uint32_t rel = (uint32_t)((size_t)i % class_payload_len);
        abc_store_le32(out_buf + (size_t)cls_tbl_off + (size_t)i * 4U, (uint32_t)pay_off + rel);
    }

    /* 40-byte IndexHeader covering [pay_off, total_sz) */
    {
        uint8_t *ih = out_buf + (size_t)idx_off;
        abc_store_le32(ih + 0U, (uint32_t)pay_off);
        abc_store_le32(ih + 4U, (uint32_t)total_sz);
        abc_store_le32(ih + 8U, num_classes);
        abc_store_le32(ih + 12U, (uint32_t)cls_tbl_off);
        abc_store_le32(ih + 16U, ARKPOSED_ABC_INVALID_OFFSET);
        abc_store_le32(ih + 20U, ARKPOSED_ABC_INVALID_OFFSET);
        abc_store_le32(ih + 24U, ARKPOSED_ABC_INVALID_OFFSET);
        abc_store_le32(ih + 28U, ARKPOSED_ABC_INVALID_OFFSET);
        abc_store_le32(ih + 32U, ARKPOSED_ABC_INVALID_OFFSET);
        abc_store_le32(ih + 36U, ARKPOSED_ABC_INVALID_OFFSET);
    }

    memcpy(out_buf + (size_t)pay_off, class_payload, class_payload_len);

    int rc;

    adler = arkposed_panda_adler32(out_buf + 12U, (size_t)total_sz - 12U);
    abc_store_le32(out_buf + 8U, adler);

    rc = arkposed_abc_validate(out_buf, (size_t)total_sz, NULL);
    if (rc != 0)
        return rc;
    *out_len = (size_t)total_sz;
    return 0;
}

static bool ark_ranges_overlap(const void *a_ptr, size_t a_len,
                               const void *b_ptr, size_t b_len)
{
    uintptr_t a = (uintptr_t)a_ptr;
    uintptr_t b = (uintptr_t)b_ptr;

    if (a_len == 0U || b_len == 0U)
        return false;
    if (a >= b)
        return (a - b) < b_len;
    return (b - a) < a_len;
}

static int abc_relocate_patch_subtable(const uint8_t *patch_abc, uint32_t patch_file_sz,
                                       uint32_t tbl_sz, uint32_t tbl_off,
                                       uint64_t patch_delta, uint64_t total_sz,
                                       uint8_t *out_buf, uint32_t *out_sz, uint32_t *out_off)
{
    if (tbl_sz == ARKPOSED_ABC_INVALID_OFFSET && tbl_off == ARKPOSED_ABC_INVALID_OFFSET) {
        *out_sz = ARKPOSED_ABC_INVALID_OFFSET;
        *out_off = ARKPOSED_ABC_INVALID_OFFSET;
        return 0;
    }
    if (tbl_sz == 0U) {
        uint64_t new_off = (tbl_off >= ARKPOSED_ABC_HEADER_BYTES) ? ((uint64_t)tbl_off + patch_delta) : 0ULL;
        if (new_off > total_sz)
            return -EBADMSG;
        *out_sz = 0U;
        *out_off = (uint32_t)new_off;
        return 0;
    }
    {
        uint64_t new_off = (uint64_t)tbl_off + patch_delta;
        uint64_t bytes = (uint64_t)tbl_sz * 4ULL;
        if (new_off < ARKPOSED_ABC_HEADER_BYTES || new_off > total_sz || bytes > total_sz - new_off)
            return -EBADMSG;
        /* Relocate non-primitive EntityId file offsets [60, patch_file_sz) idempotently from patch_abc */
        for (uint32_t k = 0U; k < tbl_sz; k++) {
            uint32_t orig_id = abc_le32(patch_abc + (size_t)tbl_off + (size_t)k * 4U);
            uint32_t dst_id = orig_id;
            if (orig_id >= ARKPOSED_ABC_HEADER_BYTES && orig_id < patch_file_sz) {
                uint64_t shifted = (uint64_t)orig_id + patch_delta;
                if (shifted >= total_sz)
                    return -EBADMSG;
                dst_id = (uint32_t)shifted;
            }
            abc_store_le32(out_buf + (size_t)new_off + (size_t)k * 4U, dst_id);
        }
        *out_sz = tbl_sz;
        *out_off = (uint32_t)new_off;
        return 0;
    }
}

__attribute__((visibility("default")))
int arkposed_merge_abc_splice(const uint8_t *base_abc, size_t base_len,
                              const uint8_t *patch_abc, size_t patch_len,
                              uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    arkposed_abc_header_t bh, ph;
    uint64_t base_body_len, patch_body_len, patch_off, pad_bytes;
    uint64_t total_classes, total_indexes, cls_tbl_off, cls_tbl_sz, idx_off, idx_sz, total_sz;
    uint8_t merged_ver[4];
    uint32_t adler;
    int rc;

    if (!base_abc || !patch_abc || !out_buf || !out_len)
        return -EINVAL;

    rc = arkposed_abc_validate(base_abc, base_len, &bh);
    if (rc != 0)
        return rc;
    rc = arkposed_abc_validate(patch_abc, patch_len, &ph);
    if (rc != 0)
        return rc;

    /* Overflow-safe pointer overlap check (zero UB even for arbitrary out_cap) */
    if (ark_ranges_overlap(out_buf, out_cap, base_abc, base_len) ||
        ark_ranges_overlap(out_buf, out_cap, patch_abc, patch_len))
        return -EINVAL;

    total_classes = (uint64_t)bh.num_classes + (uint64_t)ph.num_classes;
    total_indexes = (uint64_t)bh.num_indexes + (uint64_t)ph.num_indexes;
    if (total_classes > 0x0FFFFFFFULL || total_indexes > 65536ULL)
        return -EOVERFLOW;

    base_body_len = (uint64_t)base_len - ARKPOSED_ABC_HEADER_BYTES;
    patch_body_len = (uint64_t)patch_len - ARKPOSED_ABC_HEADER_BYTES;

    patch_off = ARKPOSED_ABC_HEADER_BYTES + base_body_len;
    pad_bytes = (4ULL - (patch_off & 3ULL)) & 3ULL;
    patch_off += pad_bytes;

    cls_tbl_off = patch_off + patch_body_len;
    cls_tbl_off += (4ULL - (cls_tbl_off & 3ULL)) & 3ULL;
    cls_tbl_sz = total_classes * 4ULL;

    idx_off = cls_tbl_off + cls_tbl_sz;
    idx_sz = total_indexes * (uint64_t)ARKPOSED_ABC_INDEX_HDR_BYTES;
    total_sz = idx_off + idx_sz;

    if (total_sz > ARKPOSED_ABC_MAX_FILE_BYTES)
        return -EOVERFLOW;
    if (total_sz > (uint64_t)out_cap)
        return -ENOSPC;

    /* Select higher Panda bytecode version between base and patch */
    if (memcmp(ph.version, bh.version, 4U) > 0)
        memcpy(merged_ver, ph.version, 4U);
    else
        memcpy(merged_ver, bh.version, 4U);

    memset(out_buf, 0, (size_t)total_sz);
    memcpy(out_buf, "PANDA\0\0\0", 8U);
    memcpy(out_buf + 12U, merged_ver, 4U);
    abc_store_le32(out_buf + 16U, (uint32_t)total_sz);
    abc_store_le32(out_buf + 20U, bh.foreign_off);
    abc_store_le32(out_buf + 24U, bh.foreign_size);
    abc_store_le32(out_buf + 28U, (uint32_t)total_classes);
    abc_store_le32(out_buf + 32U, total_classes > 0U ? (uint32_t)cls_tbl_off : 0U);
    abc_store_le32(out_buf + 36U, bh.num_lnps);
    abc_store_le32(out_buf + 40U, bh.lnp_idx_off);
    abc_store_le32(out_buf + 44U, bh.num_literalarrays);
    abc_store_le32(out_buf + 48U, bh.literalarray_idx_off);
    abc_store_le32(out_buf + 52U, (uint32_t)total_indexes);
    abc_store_le32(out_buf + 56U, total_indexes > 0U ? (uint32_t)idx_off : 0U);

    /* Preserve base body verbatim (all internal base offsets & IndexHeaders remain exact) */
    if (base_body_len > 0U)
        memcpy(out_buf + ARKPOSED_ABC_HEADER_BYTES, base_abc + ARKPOSED_ABC_HEADER_BYTES,
               (size_t)base_body_len);

    /* Append patch body at 4-byte aligned patch_off */
    if (patch_body_len > 0U)
        memcpy(out_buf + (size_t)patch_off, patch_abc + ARKPOSED_ABC_HEADER_BYTES,
               (size_t)patch_body_len);

    /* Merge class_idx table: base entries unchanged, patch entries shifted by (patch_off - 60) */
    {
        uint64_t patch_delta = patch_off - ARKPOSED_ABC_HEADER_BYTES;
        uint8_t *dst_cls = out_buf + (size_t)cls_tbl_off;

        for (uint32_t i = 0U; i < bh.num_classes; i++) {
            uint32_t off = abc_le32(base_abc + (size_t)bh.class_idx_off + (size_t)i * 4U);
            abc_store_le32(dst_cls + (size_t)i * 4U, off);
        }
        for (uint32_t i = 0U; i < ph.num_classes; i++) {
            uint64_t orig_off = (uint64_t)abc_le32(patch_abc + (size_t)ph.class_idx_off + (size_t)i * 4U);
            uint64_t shifted = orig_off + patch_delta;
            if (shifted < ARKPOSED_ABC_HEADER_BYTES || shifted >= total_sz)
                return -EBADMSG;
            abc_store_le32(dst_cls + ((size_t)bh.num_classes + (size_t)i) * 4U, (uint32_t)shifted);
        }

        /* Preserve all base IndexHeaders verbatim + append relocated patch IndexHeaders */
        if (bh.num_indexes > 0U) {
            memcpy(out_buf + (size_t)idx_off,
                   base_abc + (size_t)bh.index_section_off,
                   (size_t)bh.num_indexes * ARKPOSED_ABC_INDEX_HDR_BYTES);
        }
        for (uint32_t i = 0U; i < ph.num_indexes; i++) {
            const uint8_t *src_ih = patch_abc + (size_t)ph.index_section_off +
                                    (size_t)i * ARKPOSED_ABC_INDEX_HDR_BYTES;
            uint8_t *dst_ih = out_buf + (size_t)idx_off +
                              ((size_t)bh.num_indexes + (size_t)i) * ARKPOSED_ABC_INDEX_HDR_BYTES;
            uint32_t r_start = abc_le32(src_ih + 0U);
            uint32_t r_end   = abc_le32(src_ih + 4U);
            uint64_t nr_start = (r_start == r_end && r_start == 0U) ? 0ULL : ((uint64_t)r_start + patch_delta);
            uint64_t nr_end   = (r_start == r_end && r_start == 0U) ? 0ULL : ((uint64_t)r_end + patch_delta);
            uint32_t sub_sz[4], sub_off[4];

            if (nr_start > nr_end || nr_end > total_sz)
                return -EBADMSG;
            for (size_t s = 0U; s < 4U; s++) {
                uint32_t o_sz  = abc_le32(src_ih + 8U + s * 8U);
                uint32_t o_off = abc_le32(src_ih + 12U + s * 8U);
                if (abc_relocate_patch_subtable(patch_abc, ph.file_size, o_sz, o_off,
                                                patch_delta, total_sz, out_buf,
                                                &sub_sz[s], &sub_off[s]) != 0)
                    return -EBADMSG;
            }
            abc_store_le32(dst_ih + 0U, (uint32_t)nr_start);
            abc_store_le32(dst_ih + 4U, (uint32_t)nr_end);
            for (size_t s = 0U; s < 4U; s++) {
                abc_store_le32(dst_ih + 8U + s * 8U, sub_sz[s]);
                abc_store_le32(dst_ih + 12U + s * 8U, sub_off[s]);
            }
        }
    }

    adler = arkposed_panda_adler32(out_buf + 12U, (size_t)total_sz - 12U);
    abc_store_le32(out_buf + 8U, adler);

    rc = arkposed_abc_validate(out_buf, (size_t)total_sz, NULL);
    if (rc != 0)
        return rc;
    *out_len = (size_t)total_sz;
    return 0;
}

static bool merge_filter_matches(const char *filter, const char *ohm_url, const char *file_name)
{
    if (!filter || filter[0] == '\0' || strcmp(filter, "*") == 0)
        return true;
    if (ohm_url && strstr(ohm_url, filter) != NULL)
        return true;
    if (file_name && strstr(file_name, filter) != NULL)
        return true;
    return false;
}

__attribute__((visibility("default")))
int arkposed_dual_track_invoke_merge_abc(const char *ohm_url, const char *file_name,
                                         const uint8_t *orig_abc, size_t orig_len,
                                         uint8_t **out_abc, size_t *out_len)
{
    struct {
        arkposed_merge_abc_cb_t cb;
        void                   *udata;
    } snap[ARK_MAX_MERGE_HOOKS];
    size_t snap_cnt = 0U;
    arkposed_exception_mode_t exc_mode;
    arkposed_merge_abc_ctx_t ctx;
    int rc;

    if (!out_abc || !out_len)
        return -EINVAL;
    *out_abc = NULL;
    *out_len = 0U;

    /* Fail-closed: always validate incoming .abc before invoking any hook or VM */
    rc = arkposed_abc_validate(orig_abc, orig_len, NULL);
    if (rc != 0)
        return rc;

    pthread_mutex_lock(&g_dt_lock);
    exc_mode = g_native_exc_mode;
    for (size_t i = 0U; i < ARK_MAX_MERGE_HOOKS && snap_cnt < ARK_MAX_MERGE_HOOKS; i++) {
        if (g_merge_hooks[i].active &&
            merge_filter_matches(g_merge_hooks[i].module_filter, ohm_url, file_name)) {
            snap[snap_cnt].cb = g_merge_hooks[i].cb;
            snap[snap_cnt].udata = g_merge_hooks[i].user_data;
            snap_cnt++;
        }
    }
    pthread_mutex_unlock(&g_dt_lock);

    if (snap_cnt == 0U)
        return 0;

    memset(&ctx, 0, sizeof(ctx));
    ctx.ohm_url = ohm_url;
    ctx.file_name = file_name;
    ctx.orig_abc = orig_abc;
    ctx.orig_len = orig_len;

    for (size_t i = 0U; i < snap_cnt; i++) {
        snap[i].cb(&ctx, snap[i].udata);
        if (ctx.reject_load) {
            if (ctx.out_abc) {
                free(ctx.out_abc);
                ctx.out_abc = NULL;
                ctx.out_len = 0U;
            }
            return (ctx.reject_errno < 0) ? ctx.reject_errno : -EACCES;
        }
    }

    if (ctx.replaced) {
        if (!ctx.out_abc || ctx.out_len < ARKPOSED_ABC_HEADER_BYTES ||
            arkposed_abc_validate(ctx.out_abc, ctx.out_len, NULL) != 0) {
            free(ctx.out_abc);
            if (exc_mode == ARKPOSED_EXC_PROTECTIVE) {
                /* Protective isolation: drop corrupted hook output & fall back to original .abc */
                return 0;
            }
            return -EBADMSG;
        }
        *out_abc = ctx.out_abc;
        *out_len = ctx.out_len;
    } else if (ctx.out_abc) {
        free(ctx.out_abc);
    }
    return 0;
}

static bool plt_hook_exec_secure_ohmurl(void *vm, uint8_t *data, int32_t size,
                                        const void *file_name_cxx, const void *entry_point_cxx)
{
    orig_jsnapi_exec_ohmurl_fn orig =
        (orig_jsnapi_exec_ohmurl_fn)__atomic_load_n(&g_orig_exec_ohmurl_addr, __ATOMIC_ACQUIRE);
    uint8_t *rep_buf = NULL;
    size_t rep_len = 0U;
    int rc;
    bool ok;

    if (!orig || !data || size <= 0)
        return false;

    rc = arkposed_dual_track_invoke_merge_abc(NULL, NULL, data, (size_t)size, &rep_buf, &rep_len);
    if (rc != 0)
        return false;

    if (rep_buf && rep_len > 0U && rep_len <= (size_t)INT32_MAX) {
        ok = orig(vm, rep_buf, (int32_t)rep_len, file_name_cxx, entry_point_cxx);
        free(rep_buf);
        return ok;
    }
    free(rep_buf);
    return orig(vm, data, size, file_name_cxx, entry_point_cxx);
}

static bool plt_hook_exec_module_buffer(void *vm, const uint8_t *data, int32_t size,
                                        const void *file_name_cxx, bool need_update)
{
    orig_jsnapi_exec_modbuf_fn orig =
        (orig_jsnapi_exec_modbuf_fn)__atomic_load_n(&g_orig_exec_modbuf_addr, __ATOMIC_ACQUIRE);
    uint8_t *rep_buf = NULL;
    size_t rep_len = 0U;
    int rc;
    bool ok;

    if (!orig || !data || size <= 0)
        return false;

    rc = arkposed_dual_track_invoke_merge_abc(NULL, NULL, data, (size_t)size, &rep_buf, &rep_len);
    if (rc != 0)
        return false;

    if (rep_buf && rep_len > 0U && rep_len <= (size_t)INT32_MAX) {
        ok = orig(vm, rep_buf, (int32_t)rep_len, file_name_cxx, need_update);
        free(rep_buf);
        return ok;
    }
    free(rep_buf);
    return orig(vm, data, size, file_name_cxx, need_update);
}

static bool plt_hook_exec_module_buffer_sec(void *vm, uint8_t *data, int32_t size,
                                            const void *file_name_cxx, bool need_update,
                                            void *abc_buffer)
{
    orig_jsnapi_exec_modbuf_sec_fn orig =
        (orig_jsnapi_exec_modbuf_sec_fn)__atomic_load_n(&g_orig_exec_modbuf_sec_addr, __ATOMIC_ACQUIRE);
    uint8_t *rep_buf = NULL;
    size_t rep_len = 0U;
    int rc;
    bool ok;

    if (!orig || !data || size <= 0)
        return false;

    rc = arkposed_dual_track_invoke_merge_abc(NULL, NULL, data, (size_t)size, &rep_buf, &rep_len);
    if (rc != 0)
        return false;

    if (rep_buf && rep_len > 0U && rep_len <= (size_t)INT32_MAX) {
        ok = orig(vm, rep_buf, (int32_t)rep_len, file_name_cxx, need_update, abc_buffer);
        free(rep_buf);
        return ok;
    }
    free(rep_buf);
    return orig(vm, data, size, file_name_cxx, need_update, abc_buffer);
}

static int32_t plt_hook_load_patch_buf(void *vm, const void *patch_file_cxx,
                                       uint8_t *patch_buf, size_t patch_size,
                                       const void *base_file_cxx,
                                       uint8_t *base_buf, size_t base_size)
{
    orig_jsnapi_load_patch_fn orig =
        (orig_jsnapi_load_patch_fn)__atomic_load_n(&g_orig_load_patch_addr, __ATOMIC_ACQUIRE);
    uint8_t *rep_buf = NULL;
    size_t rep_len = 0U;
    int rc;
    int32_t res;

    if (!orig || !patch_buf || patch_size == 0U)
        return -EINVAL;
    if (base_buf && base_size > 0U && arkposed_abc_validate(base_buf, base_size, NULL) != 0)
        return -EBADMSG;

    rc = arkposed_dual_track_invoke_merge_abc(NULL, NULL, patch_buf, patch_size, &rep_buf, &rep_len);
    if (rc != 0)
        return ((rc & 0xFF) == 0) ? -EINVAL : rc;

    if (rep_buf && rep_len > 0U) {
        res = orig(vm, patch_file_cxx, rep_buf, rep_len, base_file_cxx, base_buf, base_size);
        free(rep_buf);
        return res;
    }
    free(rep_buf);
    return orig(vm, patch_file_cxx, patch_buf, patch_size, base_file_cxx, base_buf, base_size);
}

/* ============================================================================
 * Real ELF64 PT_DYNAMIC PLT/GOT Injector & Clean Detacher (Fail-Closed)
 * ============================================================================ */

struct ark_plt_scan_ctx {
    const char                   *target_substr;
    uint32_t                      flags;
    uintptr_t                     self_addr;
    const struct dl_phdr_info    *cur_info;
    uintptr_t                     cur_base;
    uintptr_t                     relro_lo;
    uintptr_t                     relro_hi;
    const Elf64_Sym              *cur_symtab;
    const char                   *cur_strtab;
    arkposed_plt_attach_report_t *rep;
};

static bool phdr_contains_addr(const struct dl_phdr_info *info, uintptr_t addr)
{
    uintptr_t base = (uintptr_t)info->dlpi_addr;

    for (Elf64_Half i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type != PT_LOAD)
            continue;
        uintptr_t lo = base + info->dlpi_phdr[i].p_vaddr;
        uintptr_t hi = lo + info->dlpi_phdr[i].p_memsz;
        if (addr >= lo && addr < hi)
            return true;
    }
    return false;
}

struct ark_live_check_ctx {
    uintptr_t addr;
    uintptr_t expected_base;
    bool      alive;
};

static int ark_live_check_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    struct ark_live_check_ctx *c = (struct ark_live_check_ctx *)data;
    (void)size;
    if (!info || !info->dlpi_phdr)
        return 0;
    if ((uintptr_t)info->dlpi_addr == c->expected_base &&
        phdr_contains_addr(info, c->addr)) {
        c->alive = true;
        return 1;
    }
    return 0;
}

static bool ark_slot_mapping_is_live(uintptr_t slot_addr, uintptr_t expected_base)
{
    struct ark_live_check_ctx c = { slot_addr, expected_base, false };
    (void)dl_iterate_phdr(ark_live_check_cb, &c);
    return c.alive;
}

static bool soname_matches_target(const char *dlpi_name, const char *target_substr)
{
    if (!dlpi_name || dlpi_name[0] == '\0')
        return false;
    if (strstr(dlpi_name, "linux-vdso") != NULL)
        return false;
    if (!target_substr || target_substr[0] == '\0') {
        return strstr(dlpi_name, ARKPOSED_SONAME_RUNTIME) != NULL ||
               strstr(dlpi_name, ARKPOSED_SONAME_ACE_NAPI) != NULL;
    }
    return strstr(dlpi_name, target_substr) != NULL;
}

static int patch_got_slot_locked(const struct dl_phdr_info *info,
                                 uintptr_t slot_addr, bool is_relro,
                                 const char *symbol, uintptr_t new_fn_addr,
                                 uintptr_t *orig_global_addr)
{
    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
    uintptr_t page_base;
    void **slot = (void **)slot_addr;
    void *cur;
    uintptr_t resolved_orig;

    if (page_sz == 0U)
        page_sz = 4096U;
    page_base = slot_addr & ~(page_sz - 1U);

    if (mprotect((void *)page_base, page_sz, PROT_READ | PROT_WRITE) != 0)
        return -errno;

    cur = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if ((uintptr_t)cur == new_fn_addr) {
        if (is_relro)
            (void)mprotect((void *)page_base, page_sz, PROT_READ);
        return 0; /* Already patched idempotently */
    }

    /* Guard against lazy-binding PLT stubs pointing inside caller DSO */
    resolved_orig = (uintptr_t)cur;
    if (phdr_contains_addr(info, (uintptr_t)cur)) {
        void *sym_addr = dlsym(RTLD_DEFAULT, symbol);
        if (!sym_addr || (uintptr_t)sym_addr == new_fn_addr) {
            if (is_relro)
                (void)mprotect((void *)page_base, page_sz, PROT_READ);
            return -ENOENT;
        }
        resolved_orig = (uintptr_t)sym_addr;
    }

    bool already_recorded = false;
    for (size_t i = 0U; i < g_plt_rec_count; i++) {
        if (g_plt_recs[i].slot_addr == slot_addr) {
            already_recorded = true;
            break;
        }
    }
    if (!already_recorded) {
        if (g_plt_rec_count >= ARK_MAX_PLT_PATCHED) {
            if (is_relro)
                (void)mprotect((void *)page_base, page_sz, PROT_READ);
            return -ENOSPC;
        }
        g_plt_recs[g_plt_rec_count].slot_addr = slot_addr;
        g_plt_recs[g_plt_rec_count].dlpi_base = (uintptr_t)info->dlpi_addr;
        g_plt_recs[g_plt_rec_count].orig_val = cur;
        g_plt_recs[g_plt_rec_count].is_relro = is_relro;
        g_plt_rec_count++;
    }

    if (orig_global_addr && __atomic_load_n(orig_global_addr, __ATOMIC_ACQUIRE) == 0U)
        __atomic_store_n(orig_global_addr, resolved_orig, __ATOMIC_RELEASE);
    __atomic_store_n(slot, (void *)new_fn_addr, __ATOMIC_RELEASE);
    /* Preserve Full RELRO hardening on PT_GNU_RELRO-covered GOT pages */
    if (is_relro)
        (void)mprotect((void *)page_base, page_sz, PROT_READ);
    return 1;
}

static bool addr_page_is_full_relro(uintptr_t slot_addr, uintptr_t relro_lo, uintptr_t relro_hi)
{
    size_t page_sz;
    uintptr_t pbase;

    if (relro_lo == 0U || relro_hi <= relro_lo)
        return false;
    page_sz = (size_t)sysconf(_SC_PAGESIZE);
    if (page_sz == 0U)
        page_sz = 4096U;
    pbase = slot_addr & ~(page_sz - 1U);
    return pbase >= (relro_lo & ~(page_sz - 1U)) && (pbase + page_sz) <= relro_hi;
}

static void ark_process_one_reloc_locked(uint64_t r_offset, uint64_t r_info,
                                         int64_t r_addend, void *vctx)
{
    struct ark_plt_scan_ctx *sctx = (struct ark_plt_scan_ctx *)vctx;
    uint32_t r_type = (uint32_t)ELF64_R_TYPE(r_info);
    uint32_t sym_idx = (uint32_t)ELF64_R_SYM(r_info);
    const char *sname;
    uintptr_t slot_addr;
    bool is_relro;
    int prc = 0;

    (void)r_addend;
    if (r_type != ARK_R_JUMP_SLOT && r_type != ARK_R_GLOB_DAT)
        return;
    if (sym_idx == 0U)
        return;
    sname = sctx->cur_strtab + sctx->cur_symtab[sym_idx].st_name;
    if (!sname || sname[0] == '\0')
        return;
    slot_addr = sctx->cur_base + (uintptr_t)r_offset;
    is_relro = addr_page_is_full_relro(slot_addr, sctx->relro_lo, sctx->relro_hi);

    if ((sctx->flags & ARKPOSED_PLT_FLAG_NAPI_HOOKS) != 0U) {
        if (strcmp(sname, ARKPOSED_SYM_NAPI_DEFINE_PROPERTIES) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_napi_define_properties,
                                        &g_orig_napi_define_addr);
            if (prc > 0) sctx->rep->napi_define_patched++;
        } else if (strcmp(sname, ARKPOSED_SYM_NAPI_CREATE_FUNCTION) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_napi_create_function,
                                        &g_orig_napi_create_addr);
            if (prc > 0) sctx->rep->napi_create_patched++;
        }
    }
    if (prc == 0 && (sctx->flags & ARKPOSED_PLT_FLAG_FNREF_HOOKS) != 0U) {
        if (strcmp(sname, ARKPOSED_SYM_PANDA_FNREF_CALL_FOR_NAPI) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_fnref_call_for_napi,
                                        &g_orig_fnref_call_napi_addr);
            if (prc > 0) sctx->rep->fnref_call_napi_patched++;
        } else if (strcmp(sname, ARKPOSED_SYM_PANDA_FNREF_CALL) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_fnref_call,
                                        &g_orig_fnref_call_addr);
            if (prc > 0) sctx->rep->fnref_call_patched++;
        }
    }
    if (prc == 0 && (sctx->flags & ARKPOSED_PLT_FLAG_MERGE_ABC) != 0U) {
        if (strcmp(sname, ARKPOSED_SYM_PANDA_JSNAPI_EXEC_SECURE_OHMURL) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_exec_secure_ohmurl,
                                        &g_orig_exec_ohmurl_addr);
            if (prc > 0) sctx->rep->exec_ohmurl_patched++;
        } else if (strcmp(sname, ARKPOSED_SYM_PANDA_JSNAPI_EXEC_MODULE_BUF) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_exec_module_buffer,
                                        &g_orig_exec_modbuf_addr);
            if (prc > 0) sctx->rep->exec_modbuf_patched++;
        } else if (strcmp(sname, ARKPOSED_SYM_PANDA_JSNAPI_EXEC_MODULE_BUF_SEC) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_exec_module_buffer_sec,
                                        &g_orig_exec_modbuf_sec_addr);
            if (prc > 0) sctx->rep->exec_modbuf_sec_patched++;
        } else if (strcmp(sname, ARKPOSED_SYM_PANDA_JSNAPI_LOAD_PATCH_BUF) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_load_patch_buf,
                                        &g_orig_load_patch_addr);
            if (prc > 0) sctx->rep->load_patch_patched++;
        }
    }

    if (prc > 0)
        sctx->rep->slots_patched++;
}

static void scan_ark_rela_locked(const Elf64_Rela *rela, size_t rela_bytes,
                                 struct ark_plt_scan_ctx *sctx)
{
    size_t count = rela_bytes / sizeof(Elf64_Rela);

    for (size_t i = 0U; i < count; i++)
        ark_process_one_reloc_locked(rela[i].r_offset, rela[i].r_info, rela[i].r_addend, sctx);
}

static int ark_phdr_iter_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    struct ark_plt_scan_ctx *sctx = (struct ark_plt_scan_ctx *)data;
    const Elf64_Dyn *dyn = NULL;
    const Elf64_Sym *symtab = NULL;
    const char *strtab = NULL;
    const Elf64_Rela *jmprel = NULL;
    const Elf64_Rela *rela = NULL;
    const uint8_t *android_rela = NULL;
    size_t pltrelsz = 0U;
    size_t relasz = 0U;
    size_t android_relasz = 0U;
    uint64_t pltrel_type = 0ULL;
    uintptr_t base;

    (void)size;
    if (!info || !info->dlpi_phdr)
        return 0;
    /* Never self-patch libarkposed_core.z.so */
    if (phdr_contains_addr(info, sctx->self_addr))
        return 0;
    if (!soname_matches_target(info->dlpi_name, sctx->target_substr))
        return 0;

    sctx->rep->targets_scanned++;
    sctx->cur_info = info;
    sctx->relro_lo = 0U;
    sctx->relro_hi = 0U;
    base = (uintptr_t)info->dlpi_addr;
    sctx->cur_base = base;
    for (Elf64_Half i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = (const Elf64_Dyn *)(base + info->dlpi_phdr[i].p_vaddr);
        } else if (info->dlpi_phdr[i].p_type == PT_GNU_RELRO) {
            sctx->relro_lo = base + info->dlpi_phdr[i].p_vaddr;
            sctx->relro_hi = sctx->relro_lo + info->dlpi_phdr[i].p_memsz;
        }
    }
    if (!dyn)
        return 0;

    for (; dyn->d_tag != DT_NULL; dyn++) {
        uintptr_t ptr_val = (uintptr_t)dyn->d_un.d_ptr;
        if (ptr_val != 0U && ptr_val < base)
            ptr_val += base;
        switch (dyn->d_tag) {
        case DT_SYMTAB:         symtab = (const Elf64_Sym *)ptr_val; break;
        case DT_STRTAB:         strtab = (const char *)ptr_val; break;
        case DT_JMPREL:         jmprel = (const Elf64_Rela *)ptr_val; break;
        case DT_PLTRELSZ:       pltrelsz = (size_t)dyn->d_un.d_val; break;
        case DT_PLTREL:         pltrel_type = (uint64_t)dyn->d_un.d_val; break;
        case DT_RELA:           rela = (const Elf64_Rela *)ptr_val; break;
        case DT_RELASZ:         relasz = (size_t)dyn->d_un.d_val; break;
        case DT_ANDROID_RELA:   android_rela = (const uint8_t *)ptr_val; break;
        case DT_ANDROID_RELASZ: android_relasz = (size_t)dyn->d_un.d_val; break;
        default: break;
        }
    }

    if (!symtab || !strtab)
        return 0;
    sctx->cur_symtab = symtab;
    sctx->cur_strtab = strtab;
    if (jmprel && pltrelsz > 0U && (pltrel_type == 0ULL || pltrel_type == DT_RELA))
        scan_ark_rela_locked(jmprel, pltrelsz, sctx);
    if (rela && relasz > 0U)
        scan_ark_rela_locked(rela, relasz, sctx);
    if (android_rela && android_relasz >= 6U)
        (void)unisu_aps2_decode_rela(android_rela, android_relasz,
                                     ark_process_one_reloc_locked, sctx);
    return 0;
}

__attribute__((visibility("default")))
int arkposed_attach_runtime_plt(const char *target_soname_substr, uint32_t flags,
                                arkposed_plt_attach_report_t *out_report)
{
    arkposed_plt_attach_report_t rep;
    struct ark_plt_scan_ctx sctx;

    memset(&rep, 0, sizeof(rep));
    memset(&sctx, 0, sizeof(sctx));
    if (flags == 0U || (flags & ~ARKPOSED_PLT_FLAG_ALL) != 0U)
        return -EINVAL;

    sctx.target_substr = target_soname_substr;
    sctx.flags = flags;
    sctx.self_addr = (uintptr_t)(void *)&arkposed_attach_runtime_plt;
    sctx.rep = &rep;

    pthread_mutex_lock(&g_dt_lock);
    (void)dl_iterate_phdr(ark_phdr_iter_cb, &sctx);
    pthread_mutex_unlock(&g_dt_lock);

    if (out_report)
        *out_report = rep;
    /* Fail-closed: report -ENOENT cleanly when no matching runtime symbol exists */
    return (rep.slots_patched > 0U) ? 0 : -ENOENT;
}

static int detach_runtime_plt_locked(void)
{
    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
    int restored = 0;

    if (page_sz == 0U)
        page_sz = 4096U;

    for (size_t i = 0U; i < g_plt_rec_count; i++) {
        uintptr_t addr = g_plt_recs[i].slot_addr;
        uintptr_t page_base = addr & ~(page_sz - 1U);
        if (addr == 0U)
            continue;
        /* Never touch GOT slots of a DSO that has already been dlclose()'d */
        if (!ark_slot_mapping_is_live(addr, g_plt_recs[i].dlpi_base))
            continue;
        if (mprotect((void *)page_base, page_sz, PROT_READ | PROT_WRITE) == 0) {
            __atomic_store_n((void **)addr, g_plt_recs[i].orig_val, __ATOMIC_RELEASE);
            if (g_plt_recs[i].is_relro)
                (void)mprotect((void *)page_base, page_sz, PROT_READ);
            restored++;
        }
    }
    memset(g_plt_recs, 0, sizeof(g_plt_recs));
    g_plt_rec_count = 0U;
    __atomic_store_n(&g_orig_napi_define_addr, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&g_orig_napi_create_addr, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&g_orig_fnref_call_napi_addr, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&g_orig_fnref_call_addr, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&g_orig_exec_ohmurl_addr, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&g_orig_exec_modbuf_addr, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&g_orig_exec_modbuf_sec_addr, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&g_orig_load_patch_addr, 0U, __ATOMIC_RELEASE);
    return restored;
}

__attribute__((visibility("default")))
int arkposed_detach_runtime_plt(void)
{
    int restored;

    pthread_mutex_lock(&g_dt_lock);
    restored = detach_runtime_plt_locked();
    pthread_mutex_unlock(&g_dt_lock);
    return restored;
}

/* ============================================================================
 * Public Hook Registration / Unregistration & Reset APIs
 * ============================================================================ */

__attribute__((visibility("default")))
int arkposed_hook_napi_function(const char *func_name, int32_t priority,
                                arkposed_native_hook_fn_t before_fn,
                                arkposed_native_hook_fn_t after_fn,
                                void *user_data, uint64_t *out_handle_id)
{
    if (!func_name || func_name[0] == '\0' || strlen(func_name) >= 96U ||
        (!before_fn && !after_fn) || !out_handle_id)
        return -EINVAL;

    pthread_mutex_lock(&g_dt_lock);
    for (size_t i = 0U; i < ARK_MAX_NATIVE_HOOKS; i++) {
        if (!g_native_hooks[i].active) {
            uint64_t hid = g_dt_next_handle++;
            memset(&g_native_hooks[i], 0, sizeof(g_native_hooks[i]));
            g_native_hooks[i].active = true;
            g_native_hooks[i].kind = ARK_HOOK_KIND_NAPI;
            g_native_hooks[i].priority = priority;
            g_native_hooks[i].handle_id = hid;
            g_native_hooks[i].seq_order = g_dt_next_seq++;
            snprintf(g_native_hooks[i].func_name, sizeof(g_native_hooks[i].func_name), "%s", func_name);
            g_native_hooks[i].before_fn = before_fn;
            g_native_hooks[i].after_fn = after_fn;
            g_native_hooks[i].user_data = user_data;
            sort_native_hooks_desc(g_native_hooks, ARK_MAX_NATIVE_HOOKS);
            *out_handle_id = hid;
            pthread_mutex_unlock(&g_dt_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_dt_lock);
    return -ENOSPC;
}

__attribute__((visibility("default")))
int arkposed_hook_function_ref(void *fnref_identity, int32_t priority,
                               arkposed_native_hook_fn_t before_fn,
                               arkposed_native_hook_fn_t after_fn,
                               void *user_data, uint64_t *out_handle_id)
{
    if ((!before_fn && !after_fn) || !out_handle_id)
        return -EINVAL;

    pthread_mutex_lock(&g_dt_lock);
    for (size_t i = 0U; i < ARK_MAX_NATIVE_HOOKS; i++) {
        if (!g_native_hooks[i].active) {
            uint64_t hid = g_dt_next_handle++;
            memset(&g_native_hooks[i], 0, sizeof(g_native_hooks[i]));
            g_native_hooks[i].active = true;
            g_native_hooks[i].kind = ARK_HOOK_KIND_FNREF;
            g_native_hooks[i].priority = priority;
            g_native_hooks[i].handle_id = hid;
            g_native_hooks[i].seq_order = g_dt_next_seq++;
            g_native_hooks[i].fnref_identity = fnref_identity;
            g_native_hooks[i].before_fn = before_fn;
            g_native_hooks[i].after_fn = after_fn;
            g_native_hooks[i].user_data = user_data;
            sort_native_hooks_desc(g_native_hooks, ARK_MAX_NATIVE_HOOKS);
            *out_handle_id = hid;
            pthread_mutex_unlock(&g_dt_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_dt_lock);
    return -ENOSPC;
}

__attribute__((visibility("default")))
int arkposed_unhook_native(uint64_t handle_id)
{
    if (handle_id == 0ULL)
        return -EINVAL;

    pthread_mutex_lock(&g_dt_lock);
    for (size_t i = 0U; i < ARK_MAX_NATIVE_HOOKS; i++) {
        if (g_native_hooks[i].active && g_native_hooks[i].handle_id == handle_id) {
            memset(&g_native_hooks[i], 0, sizeof(g_native_hooks[i]));
            sort_native_hooks_desc(g_native_hooks, ARK_MAX_NATIVE_HOOKS);
            pthread_mutex_unlock(&g_dt_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_dt_lock);
    return -ENOENT;
}

__attribute__((visibility("default")))
int arkposed_set_native_exception_mode(arkposed_exception_mode_t mode)
{
    if (mode != ARKPOSED_EXC_PROTECTIVE && mode != ARKPOSED_EXC_PASSTHROUGH)
        return -EINVAL;
    pthread_mutex_lock(&g_dt_lock);
    g_native_exc_mode = mode;
    pthread_mutex_unlock(&g_dt_lock);
    return 0;
}

__attribute__((visibility("default")))
int arkposed_hook_merge_abc(const char *module_filter, int32_t priority,
                            arkposed_merge_abc_cb_t cb, void *user_data,
                            uint64_t *out_handle_id)
{
    if (!cb || !out_handle_id)
        return -EINVAL;
    if (module_filter && strlen(module_filter) >= 128U)
        return -EINVAL;

    pthread_mutex_lock(&g_dt_lock);
    for (size_t i = 0U; i < ARK_MAX_MERGE_HOOKS; i++) {
        if (!g_merge_hooks[i].active) {
            uint64_t hid = g_dt_next_handle++;
            memset(&g_merge_hooks[i], 0, sizeof(g_merge_hooks[i]));
            g_merge_hooks[i].active = true;
            g_merge_hooks[i].priority = priority;
            g_merge_hooks[i].handle_id = hid;
            g_merge_hooks[i].seq_order = g_dt_next_seq++;
            if (module_filter && module_filter[0] != '\0')
                snprintf(g_merge_hooks[i].module_filter, sizeof(g_merge_hooks[i].module_filter), "%s", module_filter);
            g_merge_hooks[i].cb = cb;
            g_merge_hooks[i].user_data = user_data;
            sort_merge_hooks_desc(g_merge_hooks, ARK_MAX_MERGE_HOOKS);
            *out_handle_id = hid;
            pthread_mutex_unlock(&g_dt_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_dt_lock);
    return -ENOSPC;
}

__attribute__((visibility("default")))
int arkposed_unhook_merge_abc(uint64_t handle_id)
{
    if (handle_id == 0ULL)
        return -EINVAL;

    pthread_mutex_lock(&g_dt_lock);
    for (size_t i = 0U; i < ARK_MAX_MERGE_HOOKS; i++) {
        if (g_merge_hooks[i].active && g_merge_hooks[i].handle_id == handle_id) {
            memset(&g_merge_hooks[i], 0, sizeof(g_merge_hooks[i]));
            sort_merge_hooks_desc(g_merge_hooks, ARK_MAX_MERGE_HOOKS);
            pthread_mutex_unlock(&g_dt_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_dt_lock);
    return -ENOENT;
}

__attribute__((visibility("default")))
void arkposed_dual_track_reset(void)
{
    pthread_mutex_lock(&g_dt_lock);
    (void)detach_runtime_plt_locked();
    memset(g_native_hooks, 0, sizeof(g_native_hooks));
    memset(g_napi_tramps, 0, sizeof(g_napi_tramps));
    memset(g_merge_hooks, 0, sizeof(g_merge_hooks));
    g_native_exc_mode = ARKPOSED_EXC_PROTECTIVE;
    pthread_mutex_unlock(&g_dt_lock);
}

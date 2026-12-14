// SPDX-License-Identifier: Apache-2.0
/*
 * arkposed_runtime.c - Thread-Safe Priority-Ordered Onion Interceptor Engine
 * & ArkCompiler Hot-Patch Lifecycle Adapter (libarkposed_core.z.so).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "arkposed_api.h"
#include "spawnisk_api.h"

struct arkposed_hook_slot {
    bool                      active;
    int32_t                   priority;
    uint64_t                  handle_id;
    uint64_t                  seq_order;
    arkposed_interceptor_fn_t fn;
    void                     *user_data;
};

struct arkposed_target_entry {
    bool                      used;
    bool                      patch_active;
    arkposed_exception_mode_t exc_mode;
    char                      abc_module[ARKPOSED_MAX_ABC_MODULE_LEN];
    char                      bundle_name[ARKPOSED_MAX_BUNDLE_NAME_LEN];
    char                      record_name[ARKPOSED_MAX_RECORD_NAME_LEN];
    char                      class_name[ARKPOSED_MAX_CLASS_NAME_LEN];
    char                      method_name[ARKPOSED_MAX_METHOD_NAME_LEN];
    char                      signature[ARKPOSED_MAX_SIGNATURE_LEN];
    arkposed_base_fn_t        base_fn;
    uint32_t                  active_count;
    struct arkposed_hook_slot hooks[ARKPOSED_MAX_INTERCEPTORS];
};

/* Snapshot copied onto call stack so proceed() is lock-free and safe if unhook() occurs mid-call */
struct arkposed_call_snapshot {
    arkposed_base_fn_t        base_fn;
    arkposed_exception_mode_t exc_mode;
    uint32_t                  base_called;
    uint32_t                  count;
    arkposed_interceptor_fn_t fns[ARKPOSED_MAX_INTERCEPTORS];
    void                     *udata[ARKPOSED_MAX_INTERCEPTORS];
};

static pthread_mutex_t g_ark_lock = PTHREAD_MUTEX_INITIALIZER;
static struct arkposed_target_entry g_targets[ARKPOSED_MAX_TARGETS];
static uint64_t g_next_handle_id = 1ULL;
static uint64_t g_next_seq = 1ULL;

static void sort_hooks_desc(struct arkposed_hook_slot *arr, size_t n)
{
    for (size_t i = 1U; i < n; i++) {
        struct arkposed_hook_slot key = arr[i];
        size_t j = i;
        while (j > 0U) {
            bool swap = false;
            if (!arr[j - 1U].active && key.active) {
                swap = true;
            } else if (arr[j - 1U].active && key.active) {
                if (key.priority > arr[j - 1U].priority)
                    swap = true;
                else if (key.priority == arr[j - 1U].priority && key.seq_order < arr[j - 1U].seq_order)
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

__attribute__((visibility("default")))
int arkposed_runtime_init(void)
{
    pthread_mutex_lock(&g_ark_lock);
    memset(g_targets, 0, sizeof(g_targets));
    /* Keep handle IDs monotonically increasing across resets to prevent stale-handle reuse */
    if (g_next_handle_id == 0ULL)
        g_next_handle_id = 1ULL;
    else
        g_next_handle_id++;
    g_next_seq = 1ULL;
    pthread_mutex_unlock(&g_ark_lock);
    arkposed_dual_track_reset();
    return 0;
}

__attribute__((visibility("default")))
void arkposed_runtime_reset(void)
{
    (void)arkposed_runtime_init();
}

static int ark_validate_ident_field(const char *val, size_t cap, bool required, size_t *out_len)
{
    size_t len;

    if (!val) {
        if (required)
            return -EINVAL;
        *out_len = 0U;
        return 0;
    }
    len = strnlen(val, cap);
    if (len >= cap)
        return -ENAMETOOLONG;
    if (required && len == 0U)
        return -EINVAL;
    *out_len = len;
    return 0;
}

__attribute__((visibility("default")))
int arkposed_register_target(const arkposed_method_desc_t *desc, uint32_t *out_target_id)
{
    size_t mod_len = 0U, bnd_len = 0U, rec_len = 0U, cls_len = 0U, mth_len = 0U, sig_len = 0U;
    const char *abc_mod;
    const char *bundle;
    const char *record;
    const char *cls;
    const char *method;
    const char *sig;
    int rc;

    if (!desc || !desc->base_fn || !out_target_id)
        return -EINVAL;

    rc = ark_validate_ident_field(desc->abc_module, ARKPOSED_MAX_ABC_MODULE_LEN, true, &mod_len);
    if (rc != 0)
        return rc;
    rc = ark_validate_ident_field(desc->record_name, ARKPOSED_MAX_RECORD_NAME_LEN, true, &rec_len);
    if (rc != 0)
        return rc;
    rc = ark_validate_ident_field(desc->method_name, ARKPOSED_MAX_METHOD_NAME_LEN, true, &mth_len);
    if (rc != 0)
        return rc;
    rc = ark_validate_ident_field(desc->bundle_name, ARKPOSED_MAX_BUNDLE_NAME_LEN, false, &bnd_len);
    if (rc != 0)
        return rc;
    rc = ark_validate_ident_field(desc->class_name, ARKPOSED_MAX_CLASS_NAME_LEN, false, &cls_len);
    if (rc != 0)
        return rc;
    rc = ark_validate_ident_field(desc->signature, ARKPOSED_MAX_SIGNATURE_LEN, false, &sig_len);
    if (rc != 0)
        return rc;

    abc_mod = desc->abc_module;
    bundle  = desc->bundle_name ? desc->bundle_name : "";
    record  = desc->record_name;
    cls     = desc->class_name ? desc->class_name : "";
    method  = desc->method_name;
    sig     = desc->signature ? desc->signature : "";

    pthread_mutex_lock(&g_ark_lock);
    for (uint32_t i = 0U; i < ARKPOSED_MAX_TARGETS; i++) {
        if (g_targets[i].used &&
            strcmp(g_targets[i].abc_module, abc_mod) == 0 &&
            strcmp(g_targets[i].bundle_name, bundle) == 0 &&
            strcmp(g_targets[i].record_name, record) == 0 &&
            strcmp(g_targets[i].class_name, cls) == 0 &&
            strcmp(g_targets[i].method_name, method) == 0 &&
            strcmp(g_targets[i].signature, sig) == 0) {
            g_targets[i].base_fn = desc->base_fn;
            *out_target_id = i;
            pthread_mutex_unlock(&g_ark_lock);
            return 0;
        }
    }

    for (uint32_t i = 0U; i < ARKPOSED_MAX_TARGETS; i++) {
        if (!g_targets[i].used) {
            memset(&g_targets[i], 0, sizeof(g_targets[i]));
            g_targets[i].used = true;
            memcpy(g_targets[i].abc_module, abc_mod, mod_len + 1U);
            if (bnd_len > 0U)
                memcpy(g_targets[i].bundle_name, bundle, bnd_len + 1U);
            memcpy(g_targets[i].record_name, record, rec_len + 1U);
            if (cls_len > 0U)
                memcpy(g_targets[i].class_name, cls, cls_len + 1U);
            memcpy(g_targets[i].method_name, method, mth_len + 1U);
            if (sig_len > 0U)
                memcpy(g_targets[i].signature, sig, sig_len + 1U);
            g_targets[i].base_fn = desc->base_fn;
            *out_target_id = i;
            pthread_mutex_unlock(&g_ark_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_ark_lock);
    return -ENOSPC;
}

__attribute__((visibility("default")))
int arkposed_set_exception_mode(uint32_t target_id, arkposed_exception_mode_t mode)
{
    if (target_id >= ARKPOSED_MAX_TARGETS ||
        (mode != ARKPOSED_EXC_PROTECTIVE && mode != ARKPOSED_EXC_PASSTHROUGH))
        return -EINVAL;

    pthread_mutex_lock(&g_ark_lock);
    if (!g_targets[target_id].used) {
        pthread_mutex_unlock(&g_ark_lock);
        return -ENOENT;
    }
    g_targets[target_id].exc_mode = mode;
    pthread_mutex_unlock(&g_ark_lock);
    return 0;
}

__attribute__((visibility("default")))
int arkposed_hook_method(uint32_t target_id, int32_t priority,
                         arkposed_interceptor_fn_t fn, void *user_data,
                         uint64_t *out_handle_id)
{
    struct arkposed_target_entry *t;

    if (target_id >= ARKPOSED_MAX_TARGETS || !fn || !out_handle_id)
        return -EINVAL;

    pthread_mutex_lock(&g_ark_lock);
    t = &g_targets[target_id];
    if (!t->used) {
        pthread_mutex_unlock(&g_ark_lock);
        return -ENOENT;
    }

    for (size_t s = 0U; s < ARKPOSED_MAX_INTERCEPTORS; s++) {
        if (!t->hooks[s].active) {
            uint64_t hid = g_next_handle_id++;
            t->hooks[s].active = true;
            t->hooks[s].priority = priority;
            t->hooks[s].handle_id = hid;
            t->hooks[s].seq_order = g_next_seq++;
            t->hooks[s].fn = fn;
            t->hooks[s].user_data = user_data;
            t->active_count++;
            t->patch_active = true;
            sort_hooks_desc(t->hooks, ARKPOSED_MAX_INTERCEPTORS);
            *out_handle_id = hid;
            pthread_mutex_unlock(&g_ark_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_ark_lock);
    return -ENOSPC;
}

__attribute__((visibility("default")))
int arkposed_unhook_method(uint64_t handle_id)
{
    if (handle_id == 0ULL)
        return -EINVAL;

    pthread_mutex_lock(&g_ark_lock);
    for (uint32_t i = 0U; i < ARKPOSED_MAX_TARGETS; i++) {
        struct arkposed_target_entry *t = &g_targets[i];
        if (!t->used)
            continue;
        for (size_t s = 0U; s < ARKPOSED_MAX_INTERCEPTORS; s++) {
            if (t->hooks[s].active && t->hooks[s].handle_id == handle_id) {
                memset(&t->hooks[s], 0, sizeof(t->hooks[s]));
                if (t->active_count > 0U)
                    t->active_count--;
                if (t->active_count == 0U)
                    t->patch_active = false; /* Triggers JSNApi::UnloadPatch eligibility */
                sort_hooks_desc(t->hooks, ARKPOSED_MAX_INTERCEPTORS);
                pthread_mutex_unlock(&g_ark_lock);
                return 0;
            }
        }
    }
    pthread_mutex_unlock(&g_ark_lock);
    return -ENOENT;
}

__attribute__((visibility("default")))
uint32_t arkposed_active_interceptor_count(uint32_t target_id)
{
    uint32_t cnt = 0U;

    if (target_id >= ARKPOSED_MAX_TARGETS)
        return 0U;
    pthread_mutex_lock(&g_ark_lock);
    if (g_targets[target_id].used)
        cnt = g_targets[target_id].active_count;
    pthread_mutex_unlock(&g_ark_lock);
    return cnt;
}

__attribute__((visibility("default")))
int64_t arkposed_chain_proceed(arkposed_invocation_t *chain)
{
    struct arkposed_call_snapshot *snap;

    if (!chain || !chain->internal_registry) {
        if (chain)
            chain->exception_code = -EINVAL;
        return 0;
    }

    snap = (struct arkposed_call_snapshot *)chain->internal_registry;
    if (chain->depth_cursor < snap->count) {
        uint32_t idx = chain->depth_cursor++;
        int64_t res = snap->fns[idx](chain, snap->udata[idx]);
        /* Restore cursor upon unwind so an interceptor can safely retry proceed() */
        chain->depth_cursor = idx;
        return res;
    }
    snap->base_called++;
    return snap->base_fn(chain->this_obj, chain->argc, chain->argv, &chain->exception_code);
}

__attribute__((visibility("default")))
int64_t arkposed_dispatch_call(uint32_t target_id, void *this_obj,
                               uint32_t argc, const int64_t *argv,
                               int32_t *out_exception)
{
    struct arkposed_call_snapshot snap;
    arkposed_invocation_t inv;
    int64_t ret;

    if (out_exception)
        *out_exception = 0;
    if (target_id >= ARKPOSED_MAX_TARGETS || argc > ARKPOSED_MAX_ARGS) {
        if (out_exception)
            *out_exception = -EINVAL;
        return 0;
    }

    pthread_mutex_lock(&g_ark_lock);
    if (!g_targets[target_id].used || !g_targets[target_id].base_fn) {
        pthread_mutex_unlock(&g_ark_lock);
        if (out_exception)
            *out_exception = -ENOENT;
        return 0;
    }
    snap.base_fn = g_targets[target_id].base_fn;
    snap.exc_mode = g_targets[target_id].exc_mode;
    snap.base_called = 0U;
    snap.count = 0U;
    for (size_t s = 0U; s < ARKPOSED_MAX_INTERCEPTORS && snap.count < ARKPOSED_MAX_INTERCEPTORS; s++) {
        if (g_targets[target_id].hooks[s].active) {
            snap.fns[snap.count] = g_targets[target_id].hooks[s].fn;
            snap.udata[snap.count] = g_targets[target_id].hooks[s].user_data;
            snap.count++;
        }
    }
    pthread_mutex_unlock(&g_ark_lock);

    /* Fast path when zero interceptors are registered: call base method directly */
    if (snap.count == 0U)
        return snap.base_fn(this_obj, argc, argv, out_exception);

    memset(&inv, 0, sizeof(inv));
    inv.target_id = target_id;
    inv.depth_cursor = 0U;
    inv.this_obj = this_obj;
    inv.argc = argc;
    for (uint32_t a = 0U; a < argc; a++)
        inv.argv[a] = argv ? argv[a] : 0;
    inv.exception_code = 0;
    inv.internal_registry = &snap;

    ret = arkposed_chain_proceed(&inv);
    /* Protective mode: isolate interceptor-side exceptions before base runs and fall back safely */
    if (inv.exception_code != 0 && snap.base_called == 0U &&
        snap.exc_mode == ARKPOSED_EXC_PROTECTIVE) {
        int32_t base_exc = 0;
        ret = snap.base_fn(this_obj, argc, argv, &base_exc);
        inv.exception_code = base_exc;
    }
    if (out_exception)
        *out_exception = inv.exception_code;
    return ret;
}

/* Spawnisk v1 bridge entrypoint so libarkposed_core.z.so loads seamlessly via Spawnisk */
static const spawnisk_api_table_t *g_spawnisk_api = NULL;

static void arkposed_spawnisk_on_load(void *mod_handle, const spawnisk_api_table_t *api)
{
    (void)mod_handle;
    g_spawnisk_api = api;
}

static void arkposed_spawnisk_post(void *mod_handle, const spawnisk_specialize_args_t *args)
{
    (void)mod_handle;
    (void)g_spawnisk_api;
    if (!args || arkposed_is_protected_process(args->bundle_name, false))
        return;
    /* Best-effort fail-closed attach to real HarmonyOS libruntime.z.so / libace_napi.z.so if loaded */
    (void)arkposed_attach_runtime_plt(NULL, ARKPOSED_PLT_FLAG_ALL, NULL);
}

static const spawnisk_module_abi_t g_arkposed_spawnisk_abi = {
    .abi_version         = SPAWNISK_API_VERSION,
    .on_load             = arkposed_spawnisk_on_load,
    .pre_app_specialize  = NULL,
    .post_app_specialize = arkposed_spawnisk_post,
};

__attribute__((visibility("default")))
const spawnisk_module_abi_t *spawnisk_module_entry(void)
{
    return &g_arkposed_spawnisk_abi;
}

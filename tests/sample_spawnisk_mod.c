// SPDX-License-Identifier: Apache-2.0
/*
 * sample_spawnisk_mod.c - Reference Spawnisk v1 Extension Module verifying
 * on_load -> pre_app_specialize -> post_app_specialize and (dev, ino) binding
 * on demo_app_compute_score().
 */
#include <stdio.h>
#include <sys/stat.h>

#include "spawnisk_api.h"

typedef int (*demo_compute_fn_t)(int);

static const spawnisk_api_table_t *g_api = NULL;
static demo_compute_fn_t g_orig_compute = NULL;
static uint32_t g_seen_pre_uid = 999999U;

static int demo_compute_extension(int base_val)
{
    int orig = g_orig_compute ? g_orig_compute(base_val) : (base_val + 10);
    return orig + 1000 + (g_seen_pre_uid == 0U ? 100 : 0);
}

static void mod_on_load(void *mod_handle, const spawnisk_api_table_t *api)
{
    (void)mod_handle;
    g_api = api;
}

static void mod_pre_specialize(void *mod_handle, spawnisk_specialize_args_t *args)
{
    (void)mod_handle;
    if (args)
        g_seen_pre_uid = args->uid;
}

static void mod_post_specialize(void *mod_handle, const spawnisk_specialize_args_t *args)
{
    struct stat st;

    (void)mod_handle;
    (void)args;
    if (!g_api)
        return;

    /* Scope binding strictly to the main test runner executable (dev, ino) */
    if (stat("/proc/self/exe", &st) == 0) {
        (void)g_api->plt_hook_register(st.st_dev, st.st_ino,
                                       "demo_app_compute_score",
                                       (void *)demo_compute_extension,
                                       (void **)&g_orig_compute);
        (void)g_api->plt_hook_commit();
    }
}

static const spawnisk_module_abi_t g_sample_abi = {
    .abi_version         = SPAWNISK_API_VERSION,
    .on_load             = mod_on_load,
    .pre_app_specialize  = mod_pre_specialize,
    .post_app_specialize = mod_post_specialize,
};

__attribute__((visibility("default")))
const spawnisk_module_abi_t *spawnisk_module_entry(void)
{
    return &g_sample_abi;
}

// SPDX-License-Identifier: Apache-2.0
/*
 * libarkposed_demo_vm.c - Deterministic Mock ArkCompiler / N-API Symbol Provider
 * exporting the exact HarmonyOS NEXT 7.0 libark_jsruntime.so & libace_napi.z.so
 * symbols for real ELF JUMP_SLOT PLT verification on ARM64 QEMU and host tests.
 */
#define _GNU_SOURCE
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "arkposed_api.h"

struct demo_vm_napi_slot {
    char                     name[64];
    arkposed_napi_callback_t cb;
    void                    *data;
};

static struct demo_vm_napi_slot g_vm_napi_slots[16];
static size_t g_vm_napi_count = 0U;

static uint32_t g_vm_last_abc_len = 0U;
static uint32_t g_vm_last_abc_classes = 0U;
static uint32_t g_vm_last_abc_checksum = 0U;
static uint32_t g_vm_exec_calls = 0U;
static uint32_t g_vm_patch_calls = 0U;

__attribute__((visibility("default")))
void ark_demo_vm_reset(void)
{
    memset(g_vm_napi_slots, 0, sizeof(g_vm_napi_slots));
    g_vm_napi_count = 0U;
    g_vm_last_abc_len = 0U;
    g_vm_last_abc_classes = 0U;
    g_vm_last_abc_checksum = 0U;
    g_vm_exec_calls = 0U;
    g_vm_patch_calls = 0U;
}

__attribute__((visibility("default")))
arkposed_napi_value_t ark_demo_vm_invoke_napi(const char *name,
                                              arkposed_napi_env_t env,
                                              arkposed_napi_cb_info_t info,
                                              void **out_orig_data)
{
    for (size_t i = 0U; i < g_vm_napi_count; i++) {
        if (strcmp(g_vm_napi_slots[i].name, name) == 0 && g_vm_napi_slots[i].cb) {
            if (out_orig_data)
                *out_orig_data = g_vm_napi_slots[i].data;
            return g_vm_napi_slots[i].cb(env, info);
        }
    }
    return NULL;
}

__attribute__((visibility("default")))
void ark_demo_vm_get_abc_stats(uint32_t *out_exec_calls, uint32_t *out_patch_calls,
                               uint32_t *out_last_len, uint32_t *out_last_classes,
                               uint32_t *out_last_checksum)
{
    if (out_exec_calls)    *out_exec_calls = g_vm_exec_calls;
    if (out_patch_calls)   *out_patch_calls = g_vm_patch_calls;
    if (out_last_len)      *out_last_len = g_vm_last_abc_len;
    if (out_last_classes)  *out_last_classes = g_vm_last_abc_classes;
    if (out_last_checksum) *out_last_checksum = g_vm_last_abc_checksum;
}

__attribute__((visibility("default")))
int napi_define_properties(arkposed_napi_env_t env,
                           arkposed_napi_value_t object,
                           size_t property_count,
                           const arkposed_napi_property_desc_t *properties)
{
    (void)env;
    (void)object;
    if (!properties)
        return -1;
    for (size_t i = 0U; i < property_count && g_vm_napi_count < 16U; i++) {
        if (properties[i].utf8name && properties[i].method) {
            snprintf(g_vm_napi_slots[g_vm_napi_count].name,
                     sizeof(g_vm_napi_slots[g_vm_napi_count].name), "%s", properties[i].utf8name);
            g_vm_napi_slots[g_vm_napi_count].cb = properties[i].method;
            g_vm_napi_slots[g_vm_napi_count].data = properties[i].data;
            g_vm_napi_count++;
        }
    }
    return 0;
}

__attribute__((visibility("default")))
int napi_create_function(arkposed_napi_env_t env,
                         const char *utf8name,
                         size_t length,
                         arkposed_napi_callback_t cb,
                         void *data,
                         arkposed_napi_value_t *result)
{
    (void)env;
    if (!utf8name || !cb || g_vm_napi_count >= 16U)
        return -1;
    {
        size_t cl = (length == (size_t)-1) ? strnlen(utf8name, 63U) : (length < 63U ? length : 63U);
        memcpy(g_vm_napi_slots[g_vm_napi_count].name, utf8name, cl);
        g_vm_napi_slots[g_vm_napi_count].name[cl] = '\0';
        g_vm_napi_slots[g_vm_napi_count].cb = cb;
        g_vm_napi_slots[g_vm_napi_count].data = data;
        if (result)
            *result = (arkposed_napi_value_t)(uintptr_t)(0x4000U + g_vm_napi_count);
        g_vm_napi_count++;
    }
    return 0;
}

__attribute__((visibility("default")))
void *_ZN5panda11FunctionRef11CallForNapiEPKNS_10ecmascript6EcmaVMEPNS_10JSValueRefEPKS6_i(
    void *self_fnref, const void *vm, void *this_obj, void *const *argv, int32_t argc)
{
    intptr_t acc = (intptr_t)this_obj;
    (void)self_fnref;
    (void)vm;
    if (argv && argc > 0) {
        for (int32_t i = 0; i < argc; i++)
            acc += (intptr_t)argv[i];
    }
    return (void *)(acc + 100);
}

__attribute__((visibility("default")))
void *_ZN5panda11FunctionRef4CallEPKNS_10ecmascript6EcmaVMENS_5LocalINS_10JSValueRefEEEPKS7_ib(
    void *self_fnref, const void *vm, void *this_local, void *const *argv, int32_t argc,
    bool is_constructor)
{
    intptr_t acc = (intptr_t)this_local;
    (void)self_fnref;
    (void)vm;
    if (argv && argc > 0) {
        for (int32_t i = 0; i < argc; i++)
            acc += (intptr_t)argv[i];
    }
    return (void *)(acc + (is_constructor ? 250 : 200));
}

static bool record_abc_if_valid(const uint8_t *data, size_t sz, bool is_patch)
{
    uint32_t fsz, ncls, csum;
    if (!data || sz < 60U || memcmp(data, "PANDA\0\0\0", 8U) != 0)
        return false;
    csum = (uint32_t)data[8] | ((uint32_t)data[9] << 8) |
           ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);
    fsz  = (uint32_t)data[16] | ((uint32_t)data[17] << 8) |
           ((uint32_t)data[18] << 16) | ((uint32_t)data[19] << 24);
    ncls = (uint32_t)data[28] | ((uint32_t)data[29] << 8) |
           ((uint32_t)data[30] << 16) | ((uint32_t)data[31] << 24);
    if ((size_t)fsz != sz || arkposed_panda_adler32(data + 12U, sz - 12U) != csum)
        return false;
    g_vm_last_abc_len = fsz;
    g_vm_last_abc_classes = ncls;
    g_vm_last_abc_checksum = csum;
    if (is_patch)
        g_vm_patch_calls++;
    else
        g_vm_exec_calls++;
    return true;
}

__attribute__((visibility("default")))
bool _ZN5panda6JSNApi23ExecuteSecureWithOhmUrlEPNS_10ecmascript6EcmaVMEPhiRKNSt3__h12basic_stringIcNS5_11char_traitsIcEENS5_9allocatorIcEEEESD_(
    void *vm, uint8_t *data, int32_t size, const void *file_name_cxx, const void *entry_point_cxx)
{
    (void)vm;
    (void)file_name_cxx;
    (void)entry_point_cxx;
    if (!data || size <= 0)
        return false;
    return record_abc_if_valid(data, (size_t)size, false);
}

__attribute__((visibility("default")))
bool _ZN5panda6JSNApi19ExecuteModuleBufferEPNS_10ecmascript6EcmaVMEPKhiRKNSt3__h12basic_stringIcNS6_11char_traitsIcEENS6_9allocatorIcEEEEb(
    void *vm, const uint8_t *data, int32_t size, const void *file_name_cxx, bool need_update)
{
    (void)vm;
    (void)file_name_cxx;
    (void)need_update;
    if (!data || size <= 0)
        return false;
    return record_abc_if_valid(data, (size_t)size, false);
}

__attribute__((visibility("default")))
int32_t _ZN5panda6JSNApi9LoadPatchEPNS_10ecmascript6EcmaVMERKNSt3__h12basic_stringIcNS4_11char_traitsIcEENS4_9allocatorIcEEEEPhmSC_SD_m(
    void *vm, const void *patch_file_cxx, uint8_t *patch_buf, size_t patch_size,
    const void *base_file_cxx, uint8_t *base_buf, size_t base_size)
{
    (void)vm;
    (void)patch_file_cxx;
    (void)base_file_cxx;
    (void)base_buf;
    (void)base_size;
    return record_abc_if_valid(patch_buf, patch_size, true) ? 0 : -1;
}

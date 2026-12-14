// SPDX-License-Identifier: Apache-2.0
/*
 * libarkposed_demo_vm.c - Deterministic Mock ArkCompiler / N-API Symbol Provider
 * exporting the exact HarmonyOS NEXT 7.0 libark_jsruntime.so & libace_napi.z.so
 * symbols for real ELF JUMP_SLOT PLT verification on ARM64 QEMU and host tests.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "arkposed_api.h"

struct demo_vm_napi_slot {
    bool                     used;
    uint64_t                 seq;
    char                     name[64];
    arkposed_napi_callback_t cb;
    void                    *data;
    arkposed_napi_value_t    js_obj;
};

struct demo_vm_finalizer_rec {
    bool                        used;
    arkposed_napi_env_t         env;
    arkposed_napi_value_t       js_obj;
    void                       *native_obj;
    arkposed_napi_finalize_cb_t finalize_cb;
    void                       *finalize_hint;
};

struct demo_vm_call_frame {
    bool                    used;
    pthread_t               tid;
    arkposed_napi_env_t     env;
    arkposed_napi_cb_info_t info;
    void                   *data;
};

static struct demo_vm_napi_slot g_vm_napi_slots[64];
static uint64_t g_vm_napi_seq = 0ULL;
static struct demo_vm_finalizer_rec g_vm_finalizers[128];
static pthread_mutex_t g_vm_frame_lock = PTHREAD_MUTEX_INITIALIZER;
static struct demo_vm_call_frame g_vm_call_frames[32];
static uint32_t g_vm_next_obj_tag = 1U;
static bool g_vm_fail_create = false;
static bool g_vm_fail_define = false;
static bool g_vm_fail_finalizer = false;
static bool g_vm_exc_pending = false;
static uint32_t g_vm_exc_count = 0U;
static char g_vm_exc_code[64];
static char g_vm_exc_msg[160];

static uint32_t g_vm_last_abc_len = 0U;
static uint32_t g_vm_last_abc_classes = 0U;
static uint32_t g_vm_last_abc_checksum = 0U;
static uint32_t g_vm_exec_calls = 0U;
static uint32_t g_vm_patch_calls = 0U;

static int vm_push_call_frame(arkposed_napi_env_t env, arkposed_napi_cb_info_t info, void *data)
{
    int idx = -1;

    pthread_mutex_lock(&g_vm_frame_lock);
    for (int i = 0; i < (int)(sizeof(g_vm_call_frames) / sizeof(g_vm_call_frames[0])); i++) {
        if (!g_vm_call_frames[i].used) {
            g_vm_call_frames[i].used = true;
            g_vm_call_frames[i].tid = pthread_self();
            g_vm_call_frames[i].env = env;
            g_vm_call_frames[i].info = info;
            g_vm_call_frames[i].data = data;
            idx = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_vm_frame_lock);
    return idx;
}

static void vm_pop_call_frame(int idx)
{
    if (idx < 0 || idx >= (int)(sizeof(g_vm_call_frames) / sizeof(g_vm_call_frames[0])))
        return;
    pthread_mutex_lock(&g_vm_frame_lock);
    g_vm_call_frames[idx].used = false;
    g_vm_call_frames[idx].env = NULL;
    g_vm_call_frames[idx].info = NULL;
    g_vm_call_frames[idx].data = NULL;
    pthread_mutex_unlock(&g_vm_frame_lock);
}

static struct demo_vm_napi_slot *vm_find_latest_slot(const char *name)
{
    struct demo_vm_napi_slot *best = NULL;

    if (!name)
        return NULL;
    for (size_t i = 0U; i < sizeof(g_vm_napi_slots) / sizeof(g_vm_napi_slots[0]); i++) {
        if (g_vm_napi_slots[i].used && strcmp(g_vm_napi_slots[i].name, name) == 0) {
            if (!best || g_vm_napi_slots[i].seq >= best->seq)
                best = &g_vm_napi_slots[i];
        }
    }
    return best;
}

static struct demo_vm_napi_slot *vm_alloc_slot(void)
{
    for (size_t i = 0U; i < sizeof(g_vm_napi_slots) / sizeof(g_vm_napi_slots[0]); i++) {
        if (!g_vm_napi_slots[i].used) {
            memset(&g_vm_napi_slots[i], 0, sizeof(g_vm_napi_slots[i]));
            g_vm_napi_slots[i].used = true;
            g_vm_napi_slots[i].seq = ++g_vm_napi_seq;
            return &g_vm_napi_slots[i];
        }
    }
    return NULL;
}

__attribute__((visibility("default")))
size_t ark_demo_vm_gc_object(arkposed_napi_value_t js_obj)
{
    size_t freed = 0U;

    for (size_t s = 0U; s < sizeof(g_vm_napi_slots) / sizeof(g_vm_napi_slots[0]); s++) {
        if (g_vm_napi_slots[s].used &&
            (js_obj == NULL || g_vm_napi_slots[s].js_obj == js_obj)) {
            g_vm_napi_slots[s].used = false;
        }
    }
    for (size_t i = 0U; i < sizeof(g_vm_finalizers) / sizeof(g_vm_finalizers[0]); i++) {
        if (g_vm_finalizers[i].used &&
            (js_obj == NULL || g_vm_finalizers[i].js_obj == js_obj)) {
            arkposed_napi_env_t env = g_vm_finalizers[i].env;
            void *native_obj = g_vm_finalizers[i].native_obj;
            arkposed_napi_finalize_cb_t cb = g_vm_finalizers[i].finalize_cb;
            void *hint = g_vm_finalizers[i].finalize_hint;
            g_vm_finalizers[i].used = false;
            if (cb)
                cb(env, native_obj, hint);
            freed++;
        }
    }
    return freed;
}

__attribute__((visibility("default")))
void ark_demo_vm_set_fail_modes(bool fail_create, bool fail_define, bool fail_finalizer)
{
    g_vm_fail_create = fail_create;
    g_vm_fail_define = fail_define;
    g_vm_fail_finalizer = fail_finalizer;
}

__attribute__((visibility("default")))
void ark_demo_vm_clear_exception(void)
{
    g_vm_exc_pending = false;
    g_vm_exc_code[0] = '\0';
    g_vm_exc_msg[0] = '\0';
}

__attribute__((visibility("default")))
bool ark_demo_vm_get_last_exception(char *out_code, size_t code_cap,
                                    char *out_msg, size_t msg_cap,
                                    uint32_t *out_count)
{
    if (out_code && code_cap > 0U)
        snprintf(out_code, code_cap, "%s", g_vm_exc_code);
    if (out_msg && msg_cap > 0U)
        snprintf(out_msg, msg_cap, "%s", g_vm_exc_msg);
    if (out_count)
        *out_count = g_vm_exc_count;
    return g_vm_exc_pending;
}

__attribute__((visibility("default")))
arkposed_napi_callback_t ark_demo_vm_get_napi_cb(const char *name)
{
    struct demo_vm_napi_slot *s = vm_find_latest_slot(name);
    return s ? s->cb : NULL;
}

__attribute__((visibility("default")))
void *ark_demo_vm_get_napi_data(const char *name)
{
    struct demo_vm_napi_slot *s = vm_find_latest_slot(name);
    return s ? s->data : NULL;
}

__attribute__((visibility("default")))
arkposed_napi_value_t ark_demo_vm_invoke_closure(arkposed_napi_callback_t cb,
                                                 void *closure_data,
                                                 arkposed_napi_env_t env,
                                                 arkposed_napi_cb_info_t info)
{
    arkposed_napi_value_t res;
    int fidx;

    if (!cb)
        return NULL;
    fidx = vm_push_call_frame(env, info, closure_data);
    res = cb(env, info);
    vm_pop_call_frame(fidx);
    return res;
}

__attribute__((visibility("default")))
int napi_get_cb_info(arkposed_napi_env_t env,
                     arkposed_napi_cb_info_t cbinfo,
                     size_t *argc,
                     arkposed_napi_value_t *argv,
                     arkposed_napi_value_t *this_arg,
                     void **data)
{
    pthread_t self = pthread_self();
    bool found = false;
    void *found_data = NULL;

    (void)argv;
    if (argc)
        *argc = 0U;
    if (this_arg)
        *this_arg = NULL;
    if (data)
        *data = NULL;

    pthread_mutex_lock(&g_vm_frame_lock);
    for (int i = (int)(sizeof(g_vm_call_frames) / sizeof(g_vm_call_frames[0])) - 1; i >= 0; i--) {
        if (g_vm_call_frames[i].used &&
            pthread_equal(g_vm_call_frames[i].tid, self) &&
            g_vm_call_frames[i].env == env &&
            g_vm_call_frames[i].info == cbinfo) {
            found = true;
            found_data = g_vm_call_frames[i].data;
            break;
        }
    }
    pthread_mutex_unlock(&g_vm_frame_lock);

    if (!found)
        return -1;
    if (data)
        *data = found_data;
    return 0;
}

__attribute__((visibility("default")))
void ark_demo_vm_reset(void)
{
    (void)ark_demo_vm_gc_object(NULL);
    memset(g_vm_napi_slots, 0, sizeof(g_vm_napi_slots));
    memset(g_vm_finalizers, 0, sizeof(g_vm_finalizers));
    pthread_mutex_lock(&g_vm_frame_lock);
    memset(g_vm_call_frames, 0, sizeof(g_vm_call_frames));
    pthread_mutex_unlock(&g_vm_frame_lock);
    g_vm_napi_seq = 0ULL;
    g_vm_fail_create = false;
    g_vm_fail_define = false;
    g_vm_fail_finalizer = false;
    g_vm_exc_pending = false;
    g_vm_exc_count = 0U;
    g_vm_exc_code[0] = '\0';
    g_vm_exc_msg[0] = '\0';
    g_vm_last_abc_len = 0U;
    g_vm_last_abc_classes = 0U;
    g_vm_last_abc_checksum = 0U;
    g_vm_exec_calls = 0U;
    g_vm_patch_calls = 0U;
}

__attribute__((visibility("default")))
int napi_add_finalizer(arkposed_napi_env_t env,
                       arkposed_napi_value_t js_object,
                       void *native_object,
                       arkposed_napi_finalize_cb_t finalize_cb,
                       void *finalize_hint,
                       void **result)
{
    if (result)
        *result = NULL;
    if (g_vm_fail_finalizer || !js_object || !finalize_cb)
        return -1;
    for (size_t i = 0U; i < sizeof(g_vm_finalizers) / sizeof(g_vm_finalizers[0]); i++) {
        if (!g_vm_finalizers[i].used) {
            g_vm_finalizers[i].used = true;
            g_vm_finalizers[i].env = env;
            g_vm_finalizers[i].js_obj = js_object;
            g_vm_finalizers[i].native_obj = native_object;
            g_vm_finalizers[i].finalize_cb = finalize_cb;
            g_vm_finalizers[i].finalize_hint = finalize_hint;
            return 0;
        }
    }
    return -1;
}

__attribute__((visibility("default")))
int napi_throw_error(arkposed_napi_env_t env, const char *code, const char *msg)
{
    if (!env)
        return -1;
    g_vm_exc_pending = true;
    g_vm_exc_count++;
    snprintf(g_vm_exc_code, sizeof(g_vm_exc_code), "%s", code ? code : "ERR_UNKNOWN");
    snprintf(g_vm_exc_msg, sizeof(g_vm_exc_msg), "%s", msg ? msg : "error");
    return 0;
}

__attribute__((visibility("default")))
arkposed_napi_value_t ark_demo_vm_invoke_napi(const char *name,
                                              arkposed_napi_env_t env,
                                              arkposed_napi_cb_info_t info,
                                              void **out_orig_data)
{
    struct demo_vm_napi_slot *s = vm_find_latest_slot(name);

    if (s && s->cb) {
        if (out_orig_data)
            *out_orig_data = s->data;
        return ark_demo_vm_invoke_closure(s->cb, s->data, env, info);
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
    if (g_vm_fail_define || !properties)
        return -1;
    for (size_t i = 0U; i < property_count; i++) {
        if (properties[i].utf8name && properties[i].method) {
            struct demo_vm_napi_slot *s = vm_alloc_slot();
            if (!s)
                return -1;
            snprintf(s->name, sizeof(s->name), "%s", properties[i].utf8name);
            s->cb = properties[i].method;
            s->data = properties[i].data;
            s->js_obj = object;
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
    struct demo_vm_napi_slot *s;

    (void)env;
    if (g_vm_fail_create || !utf8name || !cb)
        return -1;
    s = vm_alloc_slot();
    if (!s)
        return -1;
    {
        size_t cl = (length == (size_t)-1) ? strnlen(utf8name, 63U) : (length < 63U ? length : 63U);
        arkposed_napi_value_t tag = (arkposed_napi_value_t)(uintptr_t)(0x4000U + g_vm_next_obj_tag++);
        memcpy(s->name, utf8name, cl);
        s->name[cl] = '\0';
        s->cb = cb;
        s->data = data;
        s->js_obj = tag;
        if (result)
            *result = tag;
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

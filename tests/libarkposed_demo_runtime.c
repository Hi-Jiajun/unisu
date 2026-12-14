// SPDX-License-Identifier: Apache-2.0
/*
 * libarkposed_demo_runtime.c - Real ELF PLT/GOT Test Fixture Mirroring
 * HarmonyOS NEXT 7.0 libruntime.z.so & libace_napi.z.so PLT Call Sites.
 *
 * Calls exact ArkCompiler / N-API mangled symbols via genuine external ELF
 * JUMP_SLOT relocations so ArkPosed PLT injection & clean restoration are
 * verified against real dynamic linker GOT/PLT entries on x86_64 and ARM64.
 */
#define _GNU_SOURCE
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "arkposed_api.h"

extern int napi_define_properties(arkposed_napi_env_t env,
                                  arkposed_napi_value_t object,
                                  size_t property_count,
                                  const arkposed_napi_property_desc_t *properties);

extern int napi_create_function(arkposed_napi_env_t env,
                                const char *utf8name,
                                size_t length,
                                arkposed_napi_callback_t cb,
                                void *data,
                                arkposed_napi_value_t *result);

extern int napi_get_cb_info(arkposed_napi_env_t env,
                            arkposed_napi_cb_info_t cbinfo,
                            size_t *argc,
                            arkposed_napi_value_t *argv,
                            arkposed_napi_value_t *this_arg,
                            void **data);

extern void *_ZN5panda11FunctionRef11CallForNapiEPKNS_10ecmascript6EcmaVMEPNS_10JSValueRefEPKS6_i(
    void *self_fnref, const void *vm, void *this_obj, void *const *argv, int32_t argc);

extern void *_ZN5panda11FunctionRef4CallEPKNS_10ecmascript6EcmaVMENS_5LocalINS_10JSValueRefEEEPKS7_ib(
    void *self_fnref, const void *vm, void *this_local, void *const *argv, int32_t argc,
    bool is_constructor);

extern bool _ZN5panda6JSNApi23ExecuteSecureWithOhmUrlEPNS_10ecmascript6EcmaVMEPhiRKNSt3__h12basic_stringIcNS5_11char_traitsIcEENS5_9allocatorIcEEEESD_(
    void *vm, uint8_t *data, int32_t size, const void *file_name_cxx, const void *entry_point_cxx);

extern bool _ZN5panda6JSNApi19ExecuteModuleBufferEPNS_10ecmascript6EcmaVMEPKhiRKNSt3__h12basic_stringIcNS6_11char_traitsIcEENS6_9allocatorIcEEEEb(
    void *vm, const uint8_t *data, int32_t size, const void *file_name_cxx, bool need_update);

extern int32_t _ZN5panda6JSNApi9LoadPatchEPNS_10ecmascript6EcmaVMERKNSt3__h12basic_stringIcNS4_11char_traitsIcEENS4_9allocatorIcEEEEPhmSC_SD_m(
    void *vm, const void *patch_file_cxx, uint8_t *patch_buf, size_t patch_size,
    const void *base_file_cxx, uint8_t *base_buf, size_t base_size);

__attribute__((visibility("default"), noinline))
int ark_demo_rt_define_props(arkposed_napi_env_t env,
                             arkposed_napi_value_t obj,
                             size_t count,
                             const arkposed_napi_property_desc_t *props)
{
    return napi_define_properties(env, obj, count, props);
}

__attribute__((visibility("default"), noinline))
int ark_demo_rt_create_func(arkposed_napi_env_t env,
                            const char *name,
                            size_t len,
                            arkposed_napi_callback_t cb,
                            void *data,
                            arkposed_napi_value_t *out)
{
    return napi_create_function(env, name, len, cb, data, out);
}

__attribute__((visibility("default"), noinline))
int ark_demo_rt_get_cb_info(arkposed_napi_env_t env,
                            arkposed_napi_cb_info_t cbinfo,
                            size_t *argc,
                            arkposed_napi_value_t *argv,
                            arkposed_napi_value_t *this_arg,
                            void **data)
{
    return napi_get_cb_info(env, cbinfo, argc, argv, this_arg, data);
}

__attribute__((visibility("default"), noinline))
void *ark_demo_rt_call_fnref(void *self_fnref, const void *vm, void *this_obj,
                             void *const *argv, int32_t argc)
{
    return _ZN5panda11FunctionRef11CallForNapiEPKNS_10ecmascript6EcmaVMEPNS_10JSValueRefEPKS6_i(
        self_fnref, vm, this_obj, argv, argc);
}

/* Indirect GOT call mirroring real libace_napi.z.so napi_call_function (R_AARCH64_GLOB_DAT / DT_ANDROID_RELA) */
__attribute__((visibility("default"), noinline))
void *ark_demo_rt_call_fnref_via_got(void *self_fnref, const void *vm, void *this_obj,
                                     void *const *argv, int32_t argc)
{
    typedef void *(*fn_call_for_napi_t)(void *, const void *, void *, void *const *, int32_t);
    fn_call_for_napi_t volatile fn =
        _ZN5panda11FunctionRef11CallForNapiEPKNS_10ecmascript6EcmaVMEPNS_10JSValueRefEPKS6_i;
    return fn(self_fnref, vm, this_obj, argv, argc);
}

__attribute__((visibility("default"), noinline))
void *ark_demo_rt_call_fnref_call(void *self_fnref, const void *vm, void *this_local,
                                  void *const *argv, int32_t argc, bool is_constructor)
{
    return _ZN5panda11FunctionRef4CallEPKNS_10ecmascript6EcmaVMENS_5LocalINS_10JSValueRefEEEPKS7_ib(
        self_fnref, vm, this_local, argv, argc, is_constructor);
}

__attribute__((visibility("default"), noinline))
bool ark_demo_rt_exec_ohmurl(void *vm, uint8_t *abc_buf, int32_t abc_sz,
                             const void *fname_cxx, const void *entry_cxx)
{
    return _ZN5panda6JSNApi23ExecuteSecureWithOhmUrlEPNS_10ecmascript6EcmaVMEPhiRKNSt3__h12basic_stringIcNS5_11char_traitsIcEENS5_9allocatorIcEEEESD_(
        vm, abc_buf, abc_sz, fname_cxx, entry_cxx);
}

__attribute__((visibility("default"), noinline))
bool ark_demo_rt_exec_modbuf(void *vm, const uint8_t *abc_buf, int32_t abc_sz,
                             const void *fname_cxx, bool need_update)
{
    return _ZN5panda6JSNApi19ExecuteModuleBufferEPNS_10ecmascript6EcmaVMEPKhiRKNSt3__h12basic_stringIcNS6_11char_traitsIcEENS6_9allocatorIcEEEEb(
        vm, abc_buf, abc_sz, fname_cxx, need_update);
}

__attribute__((visibility("default"), noinline))
int32_t ark_demo_rt_load_patch(void *vm, const void *patch_name_cxx,
                               uint8_t *patch_buf, size_t patch_sz,
                               const void *base_name_cxx,
                               uint8_t *base_buf, size_t base_sz)
{
    return _ZN5panda6JSNApi9LoadPatchEPNS_10ecmascript6EcmaVMERKNSt3__h12basic_stringIcNS4_11char_traitsIcEENS4_9allocatorIcEEEEPhmSC_SD_m(
        vm, patch_name_cxx, patch_buf, patch_sz, base_name_cxx, base_buf, base_sz);
}

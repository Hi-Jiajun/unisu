/* SPDX-License-Identifier: Apache-2.0 */
/*
 * arkposed_api.h - Modern Type-Safe Onion Interceptor Chain ABI (API v1,
 * modeled on libxposed 101/102 & Vector) for HarmonyOS NEXT ArkTS (.abc)
 * and N-API Dual-Runtime Extensibility.
 */
#ifndef UNISU_PUB_ARKPOSED_API_H
#define UNISU_PUB_ARKPOSED_API_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARKPOSED_API_VERSION             101U
#define ARKPOSED_MAX_ARGS                8U
#define ARKPOSED_MAX_TARGETS             64U
#define ARKPOSED_MAX_INTERCEPTORS        16U
#define ARKPOSED_MAX_ABC_MODULE_LEN      128U
#define ARKPOSED_MAX_RECORD_NAME_LEN     160U
#define ARKPOSED_MAX_METHOD_NAME_LEN     96U
#define ARKPOSED_MAX_BUNDLE_NAME_LEN     128U
#define ARKPOSED_MAX_CLASS_NAME_LEN      128U
#define ARKPOSED_MAX_SIGNATURE_LEN       128U
#define ARKPOSED_MAX_NAPI_FUNC_NAME_LEN  96U

typedef struct arkposed_invocation arkposed_invocation_t;

typedef int64_t (*arkposed_base_fn_t)(void *this_obj, uint32_t argc, const int64_t *argv,
                                      int32_t *out_exception);

typedef int64_t (*arkposed_interceptor_fn_t)(arkposed_invocation_t *chain, void *user_data);

struct arkposed_invocation {
    uint32_t target_id;
    uint32_t depth_cursor;
    void    *this_obj;
    uint32_t argc;
    int64_t  argv[ARKPOSED_MAX_ARGS];
    int32_t  exception_code; /* 0 = normal return, non-zero = thrown error code */
    void    *internal_registry;
};

/*
 * ABI compatibility contract for arkposed_method_desc_t (P1-12):
 *   - Source compatibility: C99/C11 callers using designated initializers or
 *     zero-initialized structs default the trailing optional qualifiers
 *     (bundle_name, class_name, signature) to NULL, which is treated identically
 *     to "" by arkposed_register_target().
 *   - Binary ABI boundary: arkposed_register_target() reads all 7 pointer fields
 *     of sizeof(arkposed_method_desc_t). Prebuilt binary callers compiled against
 *     the legacy 4-field layout (ARKPOSED_METHOD_DESC_LEGACY_SIZE) MUST recompile
 *     against this header rather than passing a shorter struct by pointer.
 */
#define ARKPOSED_METHOD_DESC_LEGACY_SIZE  (4U * sizeof(void *))
#define ARKPOSED_METHOD_DESC_CURRENT_SIZE (sizeof(arkposed_method_desc_t))

typedef struct {
    const char *abc_module;
    const char *record_name;
    const char *method_name;
    arkposed_base_fn_t base_fn;
    const char *bundle_name; /* Optional package/bundle qualifier (NULL or "" = default) */
    const char *class_name;  /* Optional class/namespace qualifier (NULL or "" = record-level) */
    const char *signature;   /* Optional overload/method signature (NULL or "" = default) */
} arkposed_method_desc_t;

/* Hard protection guardrail: core system services excluded unless explicit system flag */
static inline bool arkposed_is_protected_process(const char *proc_or_bundle, bool allow_system_core)
{
    static const char *const protected_list[] = {
        "init",
        "samgr",
        "accesstoken_service",
        "storage_daemon",
        "foundation",
        "ueventd",
        "param_watcher",
    };

    if (!proc_or_bundle || proc_or_bundle[0] == '\0')
        return true;
    if (allow_system_core)
        return false;

    for (size_t i = 0U; i < sizeof(protected_list) / sizeof(protected_list[0]); i++) {
        if (strcmp(proc_or_bundle, protected_list[i]) == 0)
            return true;
    }
    return false;
}

/* RFC 1950 Adler-32 checksum used by Panda / ArkCompiler .abc header [8..11] over [12..size) */
static inline uint32_t arkposed_panda_adler32(const uint8_t *data, size_t len)
{
    const uint32_t mod_adler = 65521U;
    uint32_t a = 1U;
    uint32_t b = 0U;
    size_t pos = 0U;

    if (!data)
        return 1U;
    /* Deferred modulo in NMAX=5552 chunks (strictly zero 32-bit overflow, RFC 1950 exact) */
    while (pos < len) {
        size_t blk = len - pos;
        if (blk > 5552U)
            blk = 5552U;
        for (size_t i = 0U; i < blk; i++) {
            a += (uint32_t)data[pos + i];
            b += a;
        }
        a %= mod_adler;
        b %= mod_adler;
        pos += blk;
    }
    return (b << 16) | a;
}

typedef enum {
    ARKPOSED_EXC_PROTECTIVE  = 0, /* Default: isolate interceptor-side faults & fall back to base */
    ARKPOSED_EXC_PASSTHROUGH = 1, /* Debug: propagate interceptor-side exceptions verbatim */
} arkposed_exception_mode_t;

/*
 * S4-A Verified OpenHarmony / HarmonyOS NEXT 7.0 Ark Runtime ELF Symbols
 * Audited directly from /system/lib64/platformsdk/{libruntime.z.so,libace_napi.z.so,libark_jsruntime.so}.
 */
#define ARKPOSED_SONAME_RUNTIME       "libruntime.z.so"
#define ARKPOSED_SONAME_ACE_NAPI      "libace_napi.z.so"
#define ARKPOSED_SONAME_ARK_JSRUNTIME "libark_jsruntime.so"

#define ARKPOSED_SYM_NAPI_DEFINE_PROPERTIES  "napi_define_properties"
#define ARKPOSED_SYM_NAPI_CREATE_FUNCTION    "napi_create_function"
#define ARKPOSED_SYM_NAPI_CALL_FUNCTION      "napi_call_function"
#define ARKPOSED_SYM_NAPI_GET_CB_INFO        "napi_get_cb_info"
#define ARKPOSED_SYM_NAPI_GET_NAMED_PROPERTY "napi_get_named_property"

/* libark_jsruntime.so panda::FunctionRef exports imported via PLT by libace_napi.z.so */
#define ARKPOSED_SYM_PANDA_FNREF_CALL_FOR_NAPI \
    "_ZN5panda11FunctionRef11CallForNapiEPKNS_10ecmascript6EcmaVMEPNS_10JSValueRefEPKS6_i"
#define ARKPOSED_SYM_PANDA_FNREF_CALL \
    "_ZN5panda11FunctionRef4CallEPKNS_10ecmascript6EcmaVMENS_5LocalINS_10JSValueRefEEEPKS7_ib"
#define ARKPOSED_SYM_PANDA_FNREF_NEW_LOCAL \
    "_ZN5panda11FunctionRef3NewEPNS_10ecmascript6EcmaVMEPFNS_5LocalINS_10JSValueRefEEEPNS_18JsiRuntimeCallInfoEEPFvPvSB_SB_ESB_bm"

/* libark_jsruntime.so panda::JSNApi mergeAbc/.abc execution & patch PLT imports in libruntime/libace_napi */
#define ARKPOSED_SYM_PANDA_JSNAPI_EXEC_SECURE_OHMURL \
    "_ZN5panda6JSNApi23ExecuteSecureWithOhmUrlEPNS_10ecmascript6EcmaVMEPhiRKNSt3__h12basic_stringIcNS5_11char_traitsIcEENS5_9allocatorIcEEEESD_"
#define ARKPOSED_SYM_PANDA_JSNAPI_EXEC_MODULE_BUF \
    "_ZN5panda6JSNApi19ExecuteModuleBufferEPNS_10ecmascript6EcmaVMEPKhiRKNSt3__h12basic_stringIcNS6_11char_traitsIcEENS6_9allocatorIcEEEEb"
#define ARKPOSED_SYM_PANDA_JSNAPI_EXEC_MODULE_BUF_SEC \
    "_ZN5panda6JSNApi25ExecuteModuleBufferSecureEPNS_10ecmascript6EcmaVMEPhiRKNSt3__h12basic_stringIcNS5_11char_traitsIcEENS5_9allocatorIcEEEEbPv"
#define ARKPOSED_SYM_PANDA_JSNAPI_LOAD_PATCH_BUF \
    "_ZN5panda6JSNApi9LoadPatchEPNS_10ecmascript6EcmaVMERKNSt3__h12basic_stringIcNS4_11char_traitsIcEENS4_9allocatorIcEEEEPhmSC_SD_m"
#define ARKPOSED_SYM_PANDA_JSNAPI_UNLOAD_PATCH \
    "_ZN5panda6JSNApi11UnloadPatchEPNS_10ecmascript6EcmaVMERKNSt3__h12basic_stringIcNS4_11char_traitsIcEENS4_9allocatorIcEEEE"

/* S4-A Track 1: OpenHarmony N-API ABI-compatible descriptor & Native/FunctionRef hook types */
struct napi_env__;
struct napi_value__;
struct napi_callback_info__;
typedef struct napi_env__ *arkposed_napi_env_t;
typedef struct napi_value__ *arkposed_napi_value_t;
typedef struct napi_callback_info__ *arkposed_napi_cb_info_t;
typedef arkposed_napi_value_t (*arkposed_napi_callback_t)(arkposed_napi_env_t env,
                                                          arkposed_napi_cb_info_t info);

typedef struct {
    const char              *utf8name;
    arkposed_napi_value_t    name;
    arkposed_napi_callback_t method;
    arkposed_napi_callback_t getter;
    arkposed_napi_callback_t setter;
    arkposed_napi_value_t    value;
    uint32_t                 attributes;
    void                    *data;
} arkposed_napi_property_desc_t;

typedef struct {
    const char *func_name;       /* N-API function name or "<FunctionRef>" */
    void       *runtime_env;     /* napi_env or const EcmaVM* */
    void       *fn_identity;     /* Original napi_callback or panda::FunctionRef* */
    void       *this_obj;        /* JS this_obj (FunctionRef) or napi_callback_info (N-API) */
    void      **argv;            /* Mutable argv pointer for FunctionRef hooks */
    int32_t     argc;            /* Arg count for FunctionRef hooks */
    void       *result;          /* Return napi_value / panda::Local<JSValueRef> */
    int32_t     exception_code;  /* 0 = normal, non-zero = exception/short-circuit error */
    bool        short_circuit;   /* Set true in before_hook to skip base call */
    bool        replace_result;  /* Set true in after_hook to override return value */
    void       *orig_data;       /* Original N-API callback data */
} arkposed_native_call_ctx_t;

typedef void (*arkposed_native_hook_fn_t)(arkposed_native_call_ctx_t *ctx, void *user_data);

/* S4-A Track 2: Standard Panda .abc (60-byte header) validation, safe splice & mergeAbc bridge */
#define ARKPOSED_ABC_HEADER_BYTES    60U
#define ARKPOSED_ABC_INDEX_HDR_BYTES 40U
#define ARKPOSED_ABC_INVALID_OFFSET  0xFFFFFFFFU
#define ARKPOSED_ABC_MAX_FILE_BYTES  (128U * 1024U * 1024U)

typedef struct {
    uint32_t checksum;
    uint8_t  version[4];
    uint32_t file_size;
    uint32_t foreign_off;
    uint32_t foreign_size;
    uint32_t num_classes;
    uint32_t class_idx_off;
    uint32_t num_lnps;
    uint32_t lnp_idx_off;
    uint32_t num_literalarrays;
    uint32_t literalarray_idx_off;
    uint32_t num_indexes;
    uint32_t index_section_off;
} arkposed_abc_header_t;

typedef struct {
    const char    *ohm_url;
    const char    *file_name;
    const uint8_t *orig_abc;
    size_t         orig_len;
    uint8_t       *out_abc;      /* Heap-allocated (malloc) replacement .abc if replaced==true */
    size_t         out_len;
    bool           replaced;
    bool           reject_load;  /* Fail-closed: refuse loading this module */
    int32_t        reject_errno;
} arkposed_merge_abc_ctx_t;

typedef void (*arkposed_merge_abc_cb_t)(arkposed_merge_abc_ctx_t *ctx, void *user_data);

#define ARKPOSED_PLT_FLAG_NAPI_HOOKS  (1U << 0)
#define ARKPOSED_PLT_FLAG_FNREF_HOOKS (1U << 1)
#define ARKPOSED_PLT_FLAG_MERGE_ABC   (1U << 2)
#define ARKPOSED_PLT_FLAG_ALL         (ARKPOSED_PLT_FLAG_NAPI_HOOKS | \
                                       ARKPOSED_PLT_FLAG_FNREF_HOOKS | \
                                       ARKPOSED_PLT_FLAG_MERGE_ABC)

typedef struct {
    uint32_t targets_scanned;
    uint32_t slots_patched;
    uint32_t napi_define_patched;
    uint32_t napi_create_patched;
    uint32_t fnref_call_napi_patched;
    uint32_t fnref_call_patched;
    uint32_t exec_ohmurl_patched;
    uint32_t exec_modbuf_patched;
    uint32_t exec_modbuf_sec_patched;
    uint32_t load_patch_patched;
    uint32_t napi_get_cb_info_patched;
} arkposed_plt_attach_report_t;

/* Exported runtime API implemented by libarkposed_core.z.so */
int arkposed_runtime_init(void);
void arkposed_runtime_reset(void);

int arkposed_register_target(const arkposed_method_desc_t *desc, uint32_t *out_target_id);
int arkposed_set_exception_mode(uint32_t target_id, arkposed_exception_mode_t mode);
int arkposed_hook_method(uint32_t target_id, int32_t priority,
                         arkposed_interceptor_fn_t fn, void *user_data,
                         uint64_t *out_handle_id);
int arkposed_unhook_method(uint64_t handle_id);

int64_t arkposed_chain_proceed(arkposed_invocation_t *chain);
int64_t arkposed_dispatch_call(uint32_t target_id, void *this_obj,
                               uint32_t argc, const int64_t *argv,
                               int32_t *out_exception);

uint32_t arkposed_active_interceptor_count(uint32_t target_id);

/* S4-A Dual-Track API: Track 1 (N-API / FunctionRef PLT hooks) */
int arkposed_hook_napi_function(const char *func_name, int32_t priority,
                                arkposed_native_hook_fn_t before_fn,
                                arkposed_native_hook_fn_t after_fn,
                                void *user_data, uint64_t *out_handle_id);
int arkposed_hook_function_ref(void *fnref_identity, int32_t priority,
                               arkposed_native_hook_fn_t before_fn,
                               arkposed_native_hook_fn_t after_fn,
                               void *user_data, uint64_t *out_handle_id);
int arkposed_unhook_native(uint64_t handle_id);
int arkposed_set_native_exception_mode(arkposed_exception_mode_t mode);

/* S4-A Dual-Track API: Track 2 (Panda .abc validator, safe splicer & mergeAbc bridge) */
int arkposed_abc_validate(const uint8_t *buf, size_t len, arkposed_abc_header_t *out_hdr);
int arkposed_abc_build_synthetic(const uint8_t version[4],
                                 const uint8_t *class_payload, size_t class_payload_len,
                                 uint32_t num_classes,
                                 uint8_t *out_buf, size_t out_cap, size_t *out_len);
int arkposed_merge_abc_splice(const uint8_t *base_abc, size_t base_len,
                              const uint8_t *patch_abc, size_t patch_len,
                              uint8_t *out_buf, size_t out_cap, size_t *out_len);
int arkposed_hook_merge_abc(const char *module_filter, int32_t priority,
                            arkposed_merge_abc_cb_t cb, void *user_data,
                            uint64_t *out_handle_id);
int arkposed_unhook_merge_abc(uint64_t handle_id);

/* S4-A Real ELF PLT injector/detacher for libruntime.z.so / libace_napi.z.so (fail-closed) */
int      arkposed_attach_runtime_plt(const char *target_soname_substr, uint32_t flags,
                                     arkposed_plt_attach_report_t *out_report);
int      arkposed_detach_runtime_plt(void);
size_t   arkposed_plt_retained_count(void);
uint32_t arkposed_dual_track_inflight_count(void);

/* S4-A Diagnostic/stats query & fail-closed checked reset */
int  arkposed_dual_track_reset_checked(void);
void arkposed_dual_track_reset(void);
int  arkposed_dual_track_invoke_merge_abc(const char *ohm_url, const char *file_name,
                                          const uint8_t *orig_abc, size_t orig_len,
                                          uint8_t **out_abc, size_t *out_len);

/* P1-13: Generation-checked JS N-API trampoline handle lifecycle & deferred slot reclamation */
typedef void (*arkposed_napi_finalize_cb_t)(arkposed_napi_env_t env,
                                            void *finalize_data,
                                            void *finalize_hint);
typedef int (*arkposed_napi_add_finalizer_fn_t)(arkposed_napi_env_t env,
                                                arkposed_napi_value_t js_object,
                                                void *native_object,
                                                arkposed_napi_finalize_cb_t finalize_cb,
                                                void *finalize_hint,
                                                void **result);
typedef int (*arkposed_napi_throw_error_fn_t)(arkposed_napi_env_t env,
                                              const char *code,
                                              const char *msg);
typedef int (*arkposed_napi_get_cb_data_fn_t)(arkposed_napi_env_t env,
                                              arkposed_napi_cb_info_t cbinfo,
                                              void **out_data);
typedef int (*arkposed_napi_get_named_property_fn_t)(arkposed_napi_env_t env,
                                                     arkposed_napi_value_t object,
                                                     const char *utf8name,
                                                     arkposed_napi_value_t *result);

typedef struct {
    arkposed_napi_add_finalizer_fn_t       add_finalizer_fn;
    arkposed_napi_throw_error_fn_t         throw_error_fn;
    arkposed_napi_get_cb_data_fn_t         get_cb_data_fn;
    arkposed_napi_get_named_property_fn_t  get_named_property_fn;
} arkposed_napi_runtime_ops_t;

void     arkposed_set_napi_runtime_ops(const arkposed_napi_runtime_ops_t *ops);
int      arkposed_napi_tramp_acquire(const char *func_name,
                                     arkposed_napi_callback_t orig_cb,
                                     void *orig_data,
                                     arkposed_napi_callback_t *out_tramp,
                                     uint64_t *out_handle);
int      arkposed_napi_tramp_retain(uint64_t handle);
int      arkposed_napi_tramp_release(uint64_t handle);
int      arkposed_napi_tramp_release_fn(arkposed_napi_callback_t tramp_fn);
int      arkposed_napi_tramp_token_handle(const void *cb_token, uint64_t *out_handle);
int      arkposed_napi_tramp_invoke_checked(uint64_t handle,
                                            arkposed_napi_env_t env,
                                            arkposed_napi_cb_info_t info,
                                            arkposed_napi_value_t *out_result);
uint32_t arkposed_napi_tramp_active_count(void);
uint32_t arkposed_napi_tramp_retired_count(void);
uint64_t arkposed_napi_tramp_stale_reject_count(void);
uint64_t arkposed_napi_tramp_js_error_count(void);

/* Host fault-injection test controls */
void arkposed_test_set_mprotect_fn(int (*fn)(void *addr, size_t len, int prot));
void arkposed_test_set_drain_timeout_ms(uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif

#endif /* UNISU_PUB_ARKPOSED_API_H */

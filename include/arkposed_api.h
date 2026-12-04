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

#define ARKPOSED_API_VERSION      101U
#define ARKPOSED_MAX_ARGS         8U
#define ARKPOSED_MAX_TARGETS      64U
#define ARKPOSED_MAX_INTERCEPTORS 16U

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

typedef struct {
    const char *abc_module;
    const char *record_name;
    const char *method_name;
    arkposed_base_fn_t base_fn;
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

    if (!data)
        return 1U;
    for (size_t i = 0U; i < len; i++) {
        a = (a + data[i]) % mod_adler;
        b = (b + a) % mod_adler;
    }
    return (b << 16) | a;
}

typedef enum {
    ARKPOSED_EXC_PROTECTIVE  = 0, /* Default: isolate interceptor-side faults & fall back to base */
    ARKPOSED_EXC_PASSTHROUGH = 1, /* Debug: propagate interceptor-side exceptions verbatim */
} arkposed_exception_mode_t;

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

#ifdef __cplusplus
}
#endif

#endif /* UNISU_PUB_ARKPOSED_API_H */

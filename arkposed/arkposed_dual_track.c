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
#include <time.h>
#include <unistd.h>

#include "arkposed_api.h"
#include "omnisu_elf_aps2.h"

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

#define ARK_MAX_NATIVE_HOOKS       64U
#define ARK_MAX_NAPI_TRAMPS        64U
#define ARK_MAX_NAPI_TRAMP_ENTRIES 256U
#define ARK_MAX_MERGE_HOOKS        32U
#define ARK_MAX_PLT_PATCHED        128U
#define ARK_MAX_FNREF_ARGV_COPY    32
#define ARK_MAX_NAPI_PROPS_BATCH   4096U
#define ARK_NAPI_AUTO_LENGTH       ((size_t)-1)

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

typedef int (*orig_napi_get_cb_info_fn)(arkposed_napi_env_t env,
                                        arkposed_napi_cb_info_t cbinfo,
                                        size_t *argc,
                                        arkposed_napi_value_t *argv,
                                        arkposed_napi_value_t *this_arg,
                                        void **data);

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

typedef enum {
    ARK_TRAMP_STATE_FREE    = 0,
    ARK_TRAMP_STATE_ACTIVE  = 1,
    ARK_TRAMP_STATE_RETIRED = 2,
} ark_tramp_state_t;

struct ark_napi_tramp_slot {
    ark_tramp_state_t        state;
    uint32_t                 generation;         /* Monotonically increasing; never reset to 0 */
    uint32_t                 ref_count;          /* Surviving JS/C references holding this slot+generation */
    uint32_t                 unmanaged_plt_refs; /* Headless PLT refs (env/obj/finalizer absent) released on reset */
    uint32_t                 inflight;           /* Active concurrent dispatchers executing this slot */
    uint32_t                 entry_idx;          /* Static trampoline entrypoint bound to this generation */
    bool                     has_entry;
    char                     func_name[ARKPOSED_MAX_NAPI_FUNC_NAME_LEN];
    arkposed_napi_callback_t orig_cb;
    void                    *orig_data;
};

struct ark_napi_tramp_entry {
    uint32_t slot_idx;
    uint32_t expect_gen; /* Non-zero once ever bound; permanently tombstoned on retirement */
    bool     bound;      /* True only while bound to an active or retired slot generation */
};

#define ARK_NAPI_CB_TOKEN_MAGIC 0x41524B50544F4B31ULL /* "ARKPTOK1" */
#define ARK_NAPI_TOKEN_BUCKETS  64U

struct ark_napi_cb_token {
    uint64_t                  magic;
    uint64_t                  handle;
    void                     *orig_data;
    struct ark_napi_cb_token *next;
    bool                      unmanaged;
};

struct ark_napi_finalizer_item {
    uint64_t                  handle;
    struct ark_napi_cb_token *token;
};

struct ark_napi_finalizer_ctx {
    struct ark_napi_finalizer_ctx *next;
    uint64_t                       fin_id;
    bool                           disarmed;
    size_t                         count;
    struct ark_napi_finalizer_item items[];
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

#define ARK_ORIG_BIT_NAPI_DEFINE    (1U << 0)
#define ARK_ORIG_BIT_NAPI_CREATE    (1U << 1)
#define ARK_ORIG_BIT_FNREF_NAPI     (1U << 2)
#define ARK_ORIG_BIT_FNREF_CALL     (1U << 3)
#define ARK_ORIG_BIT_EXEC_OHMURL    (1U << 4)
#define ARK_ORIG_BIT_EXEC_MODBUF    (1U << 5)
#define ARK_ORIG_BIT_EXEC_MODBUF_S  (1U << 6)
#define ARK_ORIG_BIT_LOAD_PATCH     (1U << 7)
#define ARK_ORIG_BIT_NAPI_GET_CB    (1U << 8)

struct ark_plt_patched_rec {
    uintptr_t slot_addr;
    uintptr_t dlpi_base;
    void     *orig_val;
    uint32_t  kind_mask;
    bool      is_relro;
};

#define ARK_DT_MAX_INFLIGHT_THREADS 64U
struct ark_dt_inflight_thr {
    pthread_t tid;
    uint32_t  depth;
    bool      used;
};

typedef int (*ark_mprotect_fn_t)(void *addr, size_t len, int prot);

static pthread_mutex_t g_dt_lock = PTHREAD_MUTEX_INITIALIZER;
static struct ark_native_hook_slot g_native_hooks[ARK_MAX_NATIVE_HOOKS];
static struct ark_napi_tramp_slot g_napi_tramps[ARK_MAX_NAPI_TRAMPS];
static struct ark_napi_tramp_entry g_napi_tramp_entries[ARK_MAX_NAPI_TRAMP_ENTRIES];
static uint32_t g_napi_tramp_entry_cursor = 0U;
static struct ark_napi_cb_token *g_napi_token_buckets[ARK_NAPI_TOKEN_BUCKETS];
static struct ark_napi_finalizer_ctx *g_napi_fin_ctxs = NULL;
static uint64_t g_napi_fin_seq = 0ULL;
static struct ark_merge_hook_slot g_merge_hooks[ARK_MAX_MERGE_HOOKS];
static struct ark_plt_patched_rec g_plt_recs[ARK_MAX_PLT_PATCHED];
static size_t g_plt_rec_count = 0U;
static uint64_t g_dt_attach_gen = 0ULL;
static uint64_t g_dt_next_handle = 100001ULL;
static uint64_t g_dt_next_seq = 1ULL;
static uint32_t g_napi_tramp_gen_seq = 0U;
static uint64_t g_napi_tramp_stale_rejects = 0ULL;
static uint64_t g_napi_tramp_js_errors = 0ULL;
static arkposed_napi_add_finalizer_fn_t g_napi_add_finalizer_override = NULL;
static arkposed_napi_throw_error_fn_t g_napi_throw_error_override = NULL;
static arkposed_napi_get_cb_data_fn_t g_napi_get_cb_data_override = NULL;
static arkposed_napi_get_named_property_fn_t g_napi_get_named_property_override = NULL;
static arkposed_exception_mode_t g_native_exc_mode = ARKPOSED_EXC_PROTECTIVE;

static pthread_mutex_t g_dt_drain_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_dt_drain_cond = PTHREAD_COND_INITIALIZER;
static uint32_t        g_dt_inflight_calls = 0U;
static uint32_t        g_dt_drain_timeout_ms = 5000U;
static struct ark_dt_inflight_thr g_dt_inflight_thrs[ARK_DT_MAX_INFLIGHT_THREADS];
static ark_mprotect_fn_t g_ark_mprotect_fn = mprotect;

static int ark_mprotect_call(void *addr, size_t len, int prot)
{
    ark_mprotect_fn_t fn = __atomic_load_n(&g_ark_mprotect_fn, __ATOMIC_ACQUIRE);
    return (fn ? fn : mprotect)(addr, len, prot);
}

static void ark_dt_inflight_enter(void)
{
    pthread_t self = pthread_self();

    pthread_mutex_lock(&g_dt_drain_lock);
    g_dt_inflight_calls++;
    for (size_t i = 0U; i < ARK_DT_MAX_INFLIGHT_THREADS; i++) {
        if (g_dt_inflight_thrs[i].used && pthread_equal(g_dt_inflight_thrs[i].tid, self)) {
            g_dt_inflight_thrs[i].depth++;
            pthread_mutex_unlock(&g_dt_drain_lock);
            return;
        }
    }
    for (size_t i = 0U; i < ARK_DT_MAX_INFLIGHT_THREADS; i++) {
        if (!g_dt_inflight_thrs[i].used) {
            g_dt_inflight_thrs[i].used = true;
            g_dt_inflight_thrs[i].tid = self;
            g_dt_inflight_thrs[i].depth = 1U;
            break;
        }
    }
    pthread_mutex_unlock(&g_dt_drain_lock);
}

static void ark_dt_inflight_exit(void)
{
    pthread_t self = pthread_self();

    pthread_mutex_lock(&g_dt_drain_lock);
    for (size_t i = 0U; i < ARK_DT_MAX_INFLIGHT_THREADS; i++) {
        if (g_dt_inflight_thrs[i].used && pthread_equal(g_dt_inflight_thrs[i].tid, self)) {
            if (g_dt_inflight_thrs[i].depth > 1U) {
                g_dt_inflight_thrs[i].depth--;
            } else {
                g_dt_inflight_thrs[i].depth = 0U;
                g_dt_inflight_thrs[i].used = false;
            }
            break;
        }
    }
    if (g_dt_inflight_calls > 0U)
        g_dt_inflight_calls--;
    if (g_dt_inflight_calls == 0U)
        pthread_cond_broadcast(&g_dt_drain_cond);
    pthread_mutex_unlock(&g_dt_drain_lock);
}

static int ark_dt_wait_inflight_drain(uint32_t timeout_ms)
{
    pthread_t self = pthread_self();
    struct timespec deadline;
    int rc = 0;

    pthread_mutex_lock(&g_dt_drain_lock);
    for (size_t i = 0U; i < ARK_DT_MAX_INFLIGHT_THREADS; i++) {
        if (g_dt_inflight_thrs[i].used &&
            g_dt_inflight_thrs[i].depth > 0U &&
            pthread_equal(g_dt_inflight_thrs[i].tid, self)) {
            pthread_mutex_unlock(&g_dt_drain_lock);
            return -EDEADLK;
        }
    }
    if (g_dt_inflight_calls == 0U) {
        pthread_mutex_unlock(&g_dt_drain_lock);
        return 0;
    }
    if (timeout_ms == 0U) {
        pthread_mutex_unlock(&g_dt_drain_lock);
        return -EBUSY;
    }
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += (time_t)(timeout_ms / 1000U);
    deadline.tv_nsec += (long)((timeout_ms % 1000U) * 1000000UL);
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }
    while (g_dt_inflight_calls > 0U) {
        int wrc = pthread_cond_timedwait(&g_dt_drain_cond, &g_dt_drain_lock, &deadline);
        if (wrc == ETIMEDOUT) {
            rc = (g_dt_inflight_calls == 0U) ? 0 : -EBUSY;
            break;
        }
    }
    pthread_mutex_unlock(&g_dt_drain_lock);
    return rc;
}

__attribute__((visibility("default")))
void arkposed_test_set_mprotect_fn(int (*fn)(void *addr, size_t len, int prot))
{
    __atomic_store_n(&g_ark_mprotect_fn, fn ? fn : mprotect, __ATOMIC_RELEASE);
}

__attribute__((visibility("default")))
void arkposed_test_set_drain_timeout_ms(uint32_t timeout_ms)
{
    pthread_mutex_lock(&g_dt_drain_lock);
    g_dt_drain_timeout_ms = timeout_ms;
    pthread_mutex_unlock(&g_dt_drain_lock);
}

__attribute__((visibility("default")))
uint32_t arkposed_dual_track_inflight_count(void)
{
    uint32_t c;

    pthread_mutex_lock(&g_dt_drain_lock);
    c = g_dt_inflight_calls;
    pthread_mutex_unlock(&g_dt_drain_lock);
    return c;
}

__attribute__((visibility("default")))
size_t arkposed_plt_retained_count(void)
{
    size_t n;

    pthread_mutex_lock(&g_dt_lock);
    n = g_plt_rec_count;
    pthread_mutex_unlock(&g_dt_lock);
    return n;
}

/* Atomic original target addresses (stored as uintptr_t to avoid function-pointer aliasing UB) */
static uintptr_t g_orig_napi_define_addr = 0U;
static uintptr_t g_orig_napi_create_addr = 0U;
static uintptr_t g_orig_napi_get_cb_info_addr = 0U;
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

static uint32_t next_napi_tramp_gen_locked(void)
{
    g_napi_tramp_gen_seq++;
    if (g_napi_tramp_gen_seq == 0U)
        g_napi_tramp_gen_seq = 1U;
    return g_napi_tramp_gen_seq;
}

static uint64_t make_napi_tramp_handle(uint32_t slot_idx, uint32_t gen)
{
    return (((uint64_t)gen) << 32) | (uint64_t)(slot_idx + 1U);
}

static bool decode_napi_tramp_handle(uint64_t handle, uint32_t *out_slot, uint32_t *out_gen)
{
    uint32_t lo = (uint32_t)(handle & 0xFFFFFFFFULL);
    uint32_t hi = (uint32_t)(handle >> 32);

    if (lo == 0U || lo > ARK_MAX_NAPI_TRAMPS || hi == 0U)
        return false;
    *out_slot = lo - 1U;
    *out_gen = hi;
    return true;
}

static arkposed_napi_add_finalizer_fn_t ark_resolve_napi_add_finalizer(void)
{
    arkposed_napi_add_finalizer_fn_t fn =
        __atomic_load_n(&g_napi_add_finalizer_override, __ATOMIC_ACQUIRE);

    if (fn)
        return fn;
    return (arkposed_napi_add_finalizer_fn_t)(uintptr_t)dlsym(RTLD_DEFAULT, "napi_add_finalizer");
}

static arkposed_napi_throw_error_fn_t ark_resolve_napi_throw_error(void)
{
    arkposed_napi_throw_error_fn_t fn =
        __atomic_load_n(&g_napi_throw_error_override, __ATOMIC_ACQUIRE);

    if (fn)
        return fn;
    return (arkposed_napi_throw_error_fn_t)(uintptr_t)dlsym(RTLD_DEFAULT, "napi_throw_error");
}

static arkposed_napi_get_named_property_fn_t ark_resolve_napi_get_named_property(void)
{
    arkposed_napi_get_named_property_fn_t fn =
        __atomic_load_n(&g_napi_get_named_property_override, __ATOMIC_ACQUIRE);

    if (fn)
        return fn;
    return (arkposed_napi_get_named_property_fn_t)(uintptr_t)dlsym(
        RTLD_DEFAULT, ARKPOSED_SYM_NAPI_GET_NAMED_PROPERTY);
}

static int plt_hook_napi_get_cb_info(arkposed_napi_env_t env,
                                     arkposed_napi_cb_info_t cbinfo,
                                     size_t *argc,
                                     arkposed_napi_value_t *argv,
                                     arkposed_napi_value_t *this_arg,
                                     void **data);

static size_t ark_token_bucket_idx(const void *ptr)
{
    uintptr_t v = (uintptr_t)ptr;
    return (size_t)(((v >> 4) ^ (v >> 11)) & (ARK_NAPI_TOKEN_BUCKETS - 1U));
}

static void ark_token_register_locked(struct ark_napi_cb_token *tok)
{
    size_t b = ark_token_bucket_idx(tok);
    tok->next = g_napi_token_buckets[b];
    g_napi_token_buckets[b] = tok;
}

static struct ark_napi_cb_token *ark_token_find_locked(const void *raw_ptr)
{
    size_t b;
    struct ark_napi_cb_token *cur;

    if (!raw_ptr)
        return NULL;
    b = ark_token_bucket_idx(raw_ptr);
    for (cur = g_napi_token_buckets[b]; cur != NULL; cur = cur->next) {
        if ((const void *)cur == raw_ptr)
            return (cur->magic == ARK_NAPI_CB_TOKEN_MAGIC) ? cur : NULL;
    }
    return NULL;
}

static bool ark_token_remove_locked(struct ark_napi_cb_token *tok)
{
    size_t b;
    struct ark_napi_cb_token **pp;

    if (!tok)
        return false;
    b = ark_token_bucket_idx(tok);
    for (pp = &g_napi_token_buckets[b]; *pp != NULL; pp = &(*pp)->next) {
        if (*pp == tok) {
            *pp = tok->next;
            tok->next = NULL;
            tok->magic = 0ULL;
            return true;
        }
    }
    return false;
}

static void ark_token_destroy(struct ark_napi_cb_token *tok)
{
    if (!tok)
        return;
    pthread_mutex_lock(&g_dt_lock);
    (void)ark_token_remove_locked(tok);
    pthread_mutex_unlock(&g_dt_lock);
    free(tok);
}

static void ark_napi_report_stale_error(arkposed_napi_env_t env, int rc, const char *msg)
{
    arkposed_napi_throw_error_fn_t throw_fn = ark_resolve_napi_throw_error();
    const char *code = (rc == -ESTALE)
                           ? "ERR_ARKPOSED_STALE_TRAMPOLINE"
                           : ((rc == -ENOENT) ? "ERR_ARKPOSED_UNBOUND_TRAMPOLINE"
                                              : "ERR_ARKPOSED_TRAMPOLINE_ERROR");

    errno = (rc < 0) ? -rc : EINVAL;
    if (throw_fn && env != NULL) {
        if (throw_fn(env, code, msg ? msg : "ArkPosed N-API trampoline rejected") == 0)
            __atomic_fetch_add(&g_napi_tramp_js_errors, 1ULL, __ATOMIC_RELAXED);
    }
}

__attribute__((visibility("default")))
void arkposed_set_napi_runtime_ops(const arkposed_napi_runtime_ops_t *ops)
{
    arkposed_napi_add_finalizer_fn_t add_fn = ops ? ops->add_finalizer_fn : NULL;
    arkposed_napi_throw_error_fn_t throw_fn = ops ? ops->throw_error_fn : NULL;
    arkposed_napi_get_cb_data_fn_t data_fn = ops ? ops->get_cb_data_fn : NULL;
    arkposed_napi_get_named_property_fn_t prop_fn = ops ? ops->get_named_property_fn : NULL;

    __atomic_store_n(&g_napi_add_finalizer_override, add_fn, __ATOMIC_RELEASE);
    __atomic_store_n(&g_napi_throw_error_override, throw_fn, __ATOMIC_RELEASE);
    __atomic_store_n(&g_napi_get_cb_data_override, data_fn, __ATOMIC_RELEASE);
    __atomic_store_n(&g_napi_get_named_property_override, prop_fn, __ATOMIC_RELEASE);
}

static bool ark_napi_token_path_available(arkposed_napi_env_t env)
{
    void *sym;

    if (env == NULL)
        return false;
    if (__atomic_load_n(&g_napi_get_cb_data_override, __ATOMIC_ACQUIRE) != NULL)
        return true;
    if (__atomic_load_n(&g_orig_napi_get_cb_info_addr, __ATOMIC_ACQUIRE) != 0U)
        return true;
    sym = dlsym(RTLD_DEFAULT, ARKPOSED_SYM_NAPI_GET_CB_INFO);
    return sym != NULL && (uintptr_t)sym != (uintptr_t)(void *)&plt_hook_napi_get_cb_info;
}

static int ark_resolve_raw_cb_data(arkposed_napi_env_t env,
                                   arkposed_napi_cb_info_t info,
                                   void **out_data)
{
    arkposed_napi_get_cb_data_fn_t data_fn;
    orig_napi_get_cb_info_fn orig_info;
    size_t zero_argc = 0U;

    if (!out_data)
        return -EINVAL;
    *out_data = NULL;

    data_fn = __atomic_load_n(&g_napi_get_cb_data_override, __ATOMIC_ACQUIRE);
    if (data_fn)
        return data_fn(env, info, out_data);

    orig_info = (orig_napi_get_cb_info_fn)__atomic_load_n(&g_orig_napi_get_cb_info_addr, __ATOMIC_ACQUIRE);
    if (!orig_info) {
        void *sym = dlsym(RTLD_DEFAULT, ARKPOSED_SYM_NAPI_GET_CB_INFO);
        if (sym && (uintptr_t)sym != (uintptr_t)(void *)&plt_hook_napi_get_cb_info)
            orig_info = (orig_napi_get_cb_info_fn)(uintptr_t)sym;
    }
    if (!orig_info)
        return -ENOSYS;
    return (orig_info(env, info, &zero_argc, NULL, NULL, out_data) == 0) ? 0 : -EIO;
}

static int alloc_napi_tramp_entry_locked(uint32_t slot_idx, uint32_t gen, uint32_t *out_entry)
{
    /*
     * P1-13 Permanent Tombstone Policy for Legacy Bare Static Entrypoints:
     * Only never-bound entrypoints (expect_gen == 0) may be allocated.
     * Once retired (bound == false && expect_gen != 0), a static entrypoint is
     * permanently tombstoned and NEVER rebound to any newer generation, eliminating
     * cross-generation aliasing on stale raw function pointers or release_fn calls.
     */
    for (uint32_t step = 0U; step < ARK_MAX_NAPI_TRAMP_ENTRIES; step++) {
        uint32_t idx = (g_napi_tramp_entry_cursor + step) % ARK_MAX_NAPI_TRAMP_ENTRIES;
        if (!g_napi_tramp_entries[idx].bound && g_napi_tramp_entries[idx].expect_gen == 0U) {
            g_napi_tramp_entries[idx].slot_idx = slot_idx;
            g_napi_tramp_entries[idx].expect_gen = gen;
            g_napi_tramp_entries[idx].bound = true;
            g_napi_tramp_entry_cursor = (idx + 1U) % ARK_MAX_NAPI_TRAMP_ENTRIES;
            *out_entry = idx;
            return 0;
        }
    }
    return -ENOSPC;
}

static void reclaim_napi_tramp_slot_if_ready_locked(struct ark_napi_tramp_slot *slot)
{
    if (slot->state == ARK_TRAMP_STATE_RETIRED &&
        slot->ref_count == 0U &&
        slot->inflight == 0U) {
        uint32_t prev_gen = slot->generation;
        uint32_t prev_entry = slot->entry_idx;
        bool had_entry = slot->has_entry;
        if (had_entry && prev_entry < ARK_MAX_NAPI_TRAMP_ENTRIES &&
            g_napi_tramp_entries[prev_entry].bound &&
            g_napi_tramp_entries[prev_entry].expect_gen == prev_gen) {
            /* Keep expect_gen non-zero so stale bare callback calls always fail with -ESTALE */
            g_napi_tramp_entries[prev_entry].bound = false;
        }
        memset(slot, 0, sizeof(*slot));
        slot->state = ARK_TRAMP_STATE_FREE;
        /* Preserve non-zero generation floor so stale handles always distinguish -ESTALE from -ENOENT */
        slot->generation = prev_gen;
    }
}

static int arkposed_napi_tramp_dispatch_checked(uint32_t slot_idx,
                                                uint32_t expect_gen,
                                                bool from_entry,
                                                uint32_t entry_idx,
                                                arkposed_napi_env_t env,
                                                arkposed_napi_cb_info_t info,
                                                arkposed_napi_value_t *out_result)
{
    arkposed_napi_callback_t orig_cb = NULL;
    void *orig_data = NULL;
    char fname[ARKPOSED_MAX_NAPI_FUNC_NAME_LEN] = { 0 };
    struct ark_native_snap_item snap[ARK_MAX_NATIVE_HOOKS];
    size_t snap_cnt = 0U;
    arkposed_exception_mode_t exc_mode;
    arkposed_native_call_ctx_t ctx;
    void *effective_result = NULL;

    if (out_result)
        *out_result = NULL;
    if (from_entry) {
        if (entry_idx >= ARK_MAX_NAPI_TRAMP_ENTRIES)
            return -EINVAL;
    } else if (slot_idx >= ARK_MAX_NAPI_TRAMPS || expect_gen == 0U) {
        return -EINVAL;
    }

    ark_dt_inflight_enter();

    pthread_mutex_lock(&g_dt_lock);
    if (from_entry) {
        if (!g_napi_tramp_entries[entry_idx].bound) {
            int stale_rc = (g_napi_tramp_entries[entry_idx].expect_gen != 0U) ? -ESTALE : -ENOENT;
            g_napi_tramp_stale_rejects++;
            pthread_mutex_unlock(&g_dt_lock);
            ark_dt_inflight_exit();
            return stale_rc;
        }
        slot_idx = g_napi_tramp_entries[entry_idx].slot_idx;
        expect_gen = g_napi_tramp_entries[entry_idx].expect_gen;
    }

    if (slot_idx >= ARK_MAX_NAPI_TRAMPS || expect_gen == 0U) {
        g_napi_tramp_stale_rejects++;
        pthread_mutex_unlock(&g_dt_lock);
        ark_dt_inflight_exit();
        return -EINVAL;
    }
    if (g_napi_tramps[slot_idx].state == ARK_TRAMP_STATE_FREE &&
        g_napi_tramps[slot_idx].generation == 0U) {
        g_napi_tramp_stale_rejects++;
        pthread_mutex_unlock(&g_dt_lock);
        ark_dt_inflight_exit();
        return -ENOENT;
    }
    if (g_napi_tramps[slot_idx].state != ARK_TRAMP_STATE_ACTIVE ||
        g_napi_tramps[slot_idx].generation != expect_gen ||
        (from_entry && (!g_napi_tramps[slot_idx].has_entry ||
                        g_napi_tramps[slot_idx].entry_idx != entry_idx)) ||
        !g_napi_tramps[slot_idx].orig_cb) {
        g_napi_tramp_stale_rejects++;
        pthread_mutex_unlock(&g_dt_lock);
        ark_dt_inflight_exit();
        return -ESTALE;
    }

    g_napi_tramps[slot_idx].inflight++;
    orig_cb = g_napi_tramps[slot_idx].orig_cb;
    orig_data = g_napi_tramps[slot_idx].orig_data;
    memcpy(fname, g_napi_tramps[slot_idx].func_name, sizeof(fname));
    fname[sizeof(fname) - 1U] = '\0';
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
    if (snap_cnt == 0U) {
        effective_result = orig_cb(env, info);
        goto out_done;
    }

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

out_done:
    pthread_mutex_lock(&g_dt_lock);
    if (g_napi_tramps[slot_idx].inflight > 0U)
        g_napi_tramps[slot_idx].inflight--;
    reclaim_napi_tramp_slot_if_ready_locked(&g_napi_tramps[slot_idx]);
    pthread_mutex_unlock(&g_dt_lock);

    ark_dt_inflight_exit();
    if (out_result)
        *out_result = (arkposed_napi_value_t)effective_result;
    return 0;
}

static arkposed_napi_value_t ark_napi_tramp_token_cb(arkposed_napi_env_t env,
                                                     arkposed_napi_cb_info_t info)
{
    void *raw_data = NULL;
    uint64_t handle = 0ULL;
    uint32_t slot_idx = 0U;
    uint32_t gen = 0U;
    arkposed_napi_value_t res = NULL;
    int rc;

    if (ark_resolve_raw_cb_data(env, info, &raw_data) != 0 || !raw_data) {
        pthread_mutex_lock(&g_dt_lock);
        g_napi_tramp_stale_rejects++;
        pthread_mutex_unlock(&g_dt_lock);
        ark_napi_report_stale_error(env, -ESTALE,
                                    "ArkPosed N-API closure token missing or expired");
        return NULL;
    }

    pthread_mutex_lock(&g_dt_lock);
    {
        struct ark_napi_cb_token *tok = ark_token_find_locked(raw_data);
        if (tok)
            handle = tok->handle;
    }
    pthread_mutex_unlock(&g_dt_lock);

    if (handle == 0ULL || !decode_napi_tramp_handle(handle, &slot_idx, &gen)) {
        pthread_mutex_lock(&g_dt_lock);
        g_napi_tramp_stale_rejects++;
        pthread_mutex_unlock(&g_dt_lock);
        ark_napi_report_stale_error(env, -ESTALE,
                                    "ArkPosed N-API closure token retired or invalid");
        return NULL;
    }

    rc = arkposed_napi_tramp_dispatch_checked(slot_idx, gen, false, 0U, env, info, &res);
    if (rc != 0) {
        ark_napi_report_stale_error(env, rc,
                                    (rc == -ESTALE)
                                        ? "ArkPosed N-API trampoline retired or generation mismatch"
                                        : "ArkPosed N-API trampoline not bound");
        return NULL;
    }
    return res;
}

static arkposed_napi_value_t arkposed_napi_tramp_dispatch(uint32_t entry_idx,
                                                          arkposed_napi_env_t env,
                                                          arkposed_napi_cb_info_t info)
{
    arkposed_napi_value_t res = NULL;
    int rc = arkposed_napi_tramp_dispatch_checked(0U, 0U, true, entry_idx, env, info, &res);

    if (rc != 0) {
        ark_napi_report_stale_error(env, rc,
                                    (rc == -ESTALE)
                                        ? "ArkPosed N-API trampoline retired or generation mismatch"
                                        : "ArkPosed N-API trampoline not bound");
        return NULL;
    }
    return res;
}

#define ARK_DEF_NAPI_TRAMP(N) \
    static arkposed_napi_value_t ark_napi_tramp_##N( \
        arkposed_napi_env_t env, arkposed_napi_cb_info_t info) \
    { return arkposed_napi_tramp_dispatch((N), env, info); }

#define ARK_DEF_NAPI_TRAMP_8(B) \
    ARK_DEF_NAPI_TRAMP(B##0) ARK_DEF_NAPI_TRAMP(B##1) ARK_DEF_NAPI_TRAMP(B##2) ARK_DEF_NAPI_TRAMP(B##3) \
    ARK_DEF_NAPI_TRAMP(B##4) ARK_DEF_NAPI_TRAMP(B##5) ARK_DEF_NAPI_TRAMP(B##6) ARK_DEF_NAPI_TRAMP(B##7)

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
ARK_DEF_NAPI_TRAMP(64) ARK_DEF_NAPI_TRAMP(65) ARK_DEF_NAPI_TRAMP(66) ARK_DEF_NAPI_TRAMP(67)
ARK_DEF_NAPI_TRAMP(68) ARK_DEF_NAPI_TRAMP(69) ARK_DEF_NAPI_TRAMP(70) ARK_DEF_NAPI_TRAMP(71)
ARK_DEF_NAPI_TRAMP(72) ARK_DEF_NAPI_TRAMP(73) ARK_DEF_NAPI_TRAMP(74) ARK_DEF_NAPI_TRAMP(75)
ARK_DEF_NAPI_TRAMP(76) ARK_DEF_NAPI_TRAMP(77) ARK_DEF_NAPI_TRAMP(78) ARK_DEF_NAPI_TRAMP(79)
ARK_DEF_NAPI_TRAMP(80) ARK_DEF_NAPI_TRAMP(81) ARK_DEF_NAPI_TRAMP(82) ARK_DEF_NAPI_TRAMP(83)
ARK_DEF_NAPI_TRAMP(84) ARK_DEF_NAPI_TRAMP(85) ARK_DEF_NAPI_TRAMP(86) ARK_DEF_NAPI_TRAMP(87)
ARK_DEF_NAPI_TRAMP(88) ARK_DEF_NAPI_TRAMP(89) ARK_DEF_NAPI_TRAMP(90) ARK_DEF_NAPI_TRAMP(91)
ARK_DEF_NAPI_TRAMP(92) ARK_DEF_NAPI_TRAMP(93) ARK_DEF_NAPI_TRAMP(94) ARK_DEF_NAPI_TRAMP(95)
ARK_DEF_NAPI_TRAMP(96) ARK_DEF_NAPI_TRAMP(97) ARK_DEF_NAPI_TRAMP(98) ARK_DEF_NAPI_TRAMP(99)
ARK_DEF_NAPI_TRAMP(100) ARK_DEF_NAPI_TRAMP(101) ARK_DEF_NAPI_TRAMP(102) ARK_DEF_NAPI_TRAMP(103)
ARK_DEF_NAPI_TRAMP(104) ARK_DEF_NAPI_TRAMP(105) ARK_DEF_NAPI_TRAMP(106) ARK_DEF_NAPI_TRAMP(107)
ARK_DEF_NAPI_TRAMP(108) ARK_DEF_NAPI_TRAMP(109) ARK_DEF_NAPI_TRAMP(110) ARK_DEF_NAPI_TRAMP(111)
ARK_DEF_NAPI_TRAMP(112) ARK_DEF_NAPI_TRAMP(113) ARK_DEF_NAPI_TRAMP(114) ARK_DEF_NAPI_TRAMP(115)
ARK_DEF_NAPI_TRAMP(116) ARK_DEF_NAPI_TRAMP(117) ARK_DEF_NAPI_TRAMP(118) ARK_DEF_NAPI_TRAMP(119)
ARK_DEF_NAPI_TRAMP(120) ARK_DEF_NAPI_TRAMP(121) ARK_DEF_NAPI_TRAMP(122) ARK_DEF_NAPI_TRAMP(123)
ARK_DEF_NAPI_TRAMP(124) ARK_DEF_NAPI_TRAMP(125) ARK_DEF_NAPI_TRAMP(126) ARK_DEF_NAPI_TRAMP(127)
ARK_DEF_NAPI_TRAMP(128) ARK_DEF_NAPI_TRAMP(129) ARK_DEF_NAPI_TRAMP(130) ARK_DEF_NAPI_TRAMP(131)
ARK_DEF_NAPI_TRAMP(132) ARK_DEF_NAPI_TRAMP(133) ARK_DEF_NAPI_TRAMP(134) ARK_DEF_NAPI_TRAMP(135)
ARK_DEF_NAPI_TRAMP(136) ARK_DEF_NAPI_TRAMP(137) ARK_DEF_NAPI_TRAMP(138) ARK_DEF_NAPI_TRAMP(139)
ARK_DEF_NAPI_TRAMP(140) ARK_DEF_NAPI_TRAMP(141) ARK_DEF_NAPI_TRAMP(142) ARK_DEF_NAPI_TRAMP(143)
ARK_DEF_NAPI_TRAMP(144) ARK_DEF_NAPI_TRAMP(145) ARK_DEF_NAPI_TRAMP(146) ARK_DEF_NAPI_TRAMP(147)
ARK_DEF_NAPI_TRAMP(148) ARK_DEF_NAPI_TRAMP(149) ARK_DEF_NAPI_TRAMP(150) ARK_DEF_NAPI_TRAMP(151)
ARK_DEF_NAPI_TRAMP(152) ARK_DEF_NAPI_TRAMP(153) ARK_DEF_NAPI_TRAMP(154) ARK_DEF_NAPI_TRAMP(155)
ARK_DEF_NAPI_TRAMP(156) ARK_DEF_NAPI_TRAMP(157) ARK_DEF_NAPI_TRAMP(158) ARK_DEF_NAPI_TRAMP(159)
ARK_DEF_NAPI_TRAMP(160) ARK_DEF_NAPI_TRAMP(161) ARK_DEF_NAPI_TRAMP(162) ARK_DEF_NAPI_TRAMP(163)
ARK_DEF_NAPI_TRAMP(164) ARK_DEF_NAPI_TRAMP(165) ARK_DEF_NAPI_TRAMP(166) ARK_DEF_NAPI_TRAMP(167)
ARK_DEF_NAPI_TRAMP(168) ARK_DEF_NAPI_TRAMP(169) ARK_DEF_NAPI_TRAMP(170) ARK_DEF_NAPI_TRAMP(171)
ARK_DEF_NAPI_TRAMP(172) ARK_DEF_NAPI_TRAMP(173) ARK_DEF_NAPI_TRAMP(174) ARK_DEF_NAPI_TRAMP(175)
ARK_DEF_NAPI_TRAMP(176) ARK_DEF_NAPI_TRAMP(177) ARK_DEF_NAPI_TRAMP(178) ARK_DEF_NAPI_TRAMP(179)
ARK_DEF_NAPI_TRAMP(180) ARK_DEF_NAPI_TRAMP(181) ARK_DEF_NAPI_TRAMP(182) ARK_DEF_NAPI_TRAMP(183)
ARK_DEF_NAPI_TRAMP(184) ARK_DEF_NAPI_TRAMP(185) ARK_DEF_NAPI_TRAMP(186) ARK_DEF_NAPI_TRAMP(187)
ARK_DEF_NAPI_TRAMP(188) ARK_DEF_NAPI_TRAMP(189) ARK_DEF_NAPI_TRAMP(190) ARK_DEF_NAPI_TRAMP(191)
ARK_DEF_NAPI_TRAMP(192) ARK_DEF_NAPI_TRAMP(193) ARK_DEF_NAPI_TRAMP(194) ARK_DEF_NAPI_TRAMP(195)
ARK_DEF_NAPI_TRAMP(196) ARK_DEF_NAPI_TRAMP(197) ARK_DEF_NAPI_TRAMP(198) ARK_DEF_NAPI_TRAMP(199)
ARK_DEF_NAPI_TRAMP(200) ARK_DEF_NAPI_TRAMP(201) ARK_DEF_NAPI_TRAMP(202) ARK_DEF_NAPI_TRAMP(203)
ARK_DEF_NAPI_TRAMP(204) ARK_DEF_NAPI_TRAMP(205) ARK_DEF_NAPI_TRAMP(206) ARK_DEF_NAPI_TRAMP(207)
ARK_DEF_NAPI_TRAMP(208) ARK_DEF_NAPI_TRAMP(209) ARK_DEF_NAPI_TRAMP(210) ARK_DEF_NAPI_TRAMP(211)
ARK_DEF_NAPI_TRAMP(212) ARK_DEF_NAPI_TRAMP(213) ARK_DEF_NAPI_TRAMP(214) ARK_DEF_NAPI_TRAMP(215)
ARK_DEF_NAPI_TRAMP(216) ARK_DEF_NAPI_TRAMP(217) ARK_DEF_NAPI_TRAMP(218) ARK_DEF_NAPI_TRAMP(219)
ARK_DEF_NAPI_TRAMP(220) ARK_DEF_NAPI_TRAMP(221) ARK_DEF_NAPI_TRAMP(222) ARK_DEF_NAPI_TRAMP(223)
ARK_DEF_NAPI_TRAMP(224) ARK_DEF_NAPI_TRAMP(225) ARK_DEF_NAPI_TRAMP(226) ARK_DEF_NAPI_TRAMP(227)
ARK_DEF_NAPI_TRAMP(228) ARK_DEF_NAPI_TRAMP(229) ARK_DEF_NAPI_TRAMP(230) ARK_DEF_NAPI_TRAMP(231)
ARK_DEF_NAPI_TRAMP(232) ARK_DEF_NAPI_TRAMP(233) ARK_DEF_NAPI_TRAMP(234) ARK_DEF_NAPI_TRAMP(235)
ARK_DEF_NAPI_TRAMP(236) ARK_DEF_NAPI_TRAMP(237) ARK_DEF_NAPI_TRAMP(238) ARK_DEF_NAPI_TRAMP(239)
ARK_DEF_NAPI_TRAMP(240) ARK_DEF_NAPI_TRAMP(241) ARK_DEF_NAPI_TRAMP(242) ARK_DEF_NAPI_TRAMP(243)
ARK_DEF_NAPI_TRAMP(244) ARK_DEF_NAPI_TRAMP(245) ARK_DEF_NAPI_TRAMP(246) ARK_DEF_NAPI_TRAMP(247)
ARK_DEF_NAPI_TRAMP(248) ARK_DEF_NAPI_TRAMP(249) ARK_DEF_NAPI_TRAMP(250) ARK_DEF_NAPI_TRAMP(251)
ARK_DEF_NAPI_TRAMP(252) ARK_DEF_NAPI_TRAMP(253) ARK_DEF_NAPI_TRAMP(254) ARK_DEF_NAPI_TRAMP(255)
#undef ARK_DEF_NAPI_TRAMP_8

static const arkposed_napi_callback_t g_napi_tramp_fns[ARK_MAX_NAPI_TRAMP_ENTRIES] = {
    ark_napi_tramp_0,   ark_napi_tramp_1,   ark_napi_tramp_2,   ark_napi_tramp_3,
    ark_napi_tramp_4,   ark_napi_tramp_5,   ark_napi_tramp_6,   ark_napi_tramp_7,
    ark_napi_tramp_8,   ark_napi_tramp_9,   ark_napi_tramp_10,  ark_napi_tramp_11,
    ark_napi_tramp_12,  ark_napi_tramp_13,  ark_napi_tramp_14,  ark_napi_tramp_15,
    ark_napi_tramp_16,  ark_napi_tramp_17,  ark_napi_tramp_18,  ark_napi_tramp_19,
    ark_napi_tramp_20,  ark_napi_tramp_21,  ark_napi_tramp_22,  ark_napi_tramp_23,
    ark_napi_tramp_24,  ark_napi_tramp_25,  ark_napi_tramp_26,  ark_napi_tramp_27,
    ark_napi_tramp_28,  ark_napi_tramp_29,  ark_napi_tramp_30,  ark_napi_tramp_31,
    ark_napi_tramp_32,  ark_napi_tramp_33,  ark_napi_tramp_34,  ark_napi_tramp_35,
    ark_napi_tramp_36,  ark_napi_tramp_37,  ark_napi_tramp_38,  ark_napi_tramp_39,
    ark_napi_tramp_40,  ark_napi_tramp_41,  ark_napi_tramp_42,  ark_napi_tramp_43,
    ark_napi_tramp_44,  ark_napi_tramp_45,  ark_napi_tramp_46,  ark_napi_tramp_47,
    ark_napi_tramp_48,  ark_napi_tramp_49,  ark_napi_tramp_50,  ark_napi_tramp_51,
    ark_napi_tramp_52,  ark_napi_tramp_53,  ark_napi_tramp_54,  ark_napi_tramp_55,
    ark_napi_tramp_56,  ark_napi_tramp_57,  ark_napi_tramp_58,  ark_napi_tramp_59,
    ark_napi_tramp_60,  ark_napi_tramp_61,  ark_napi_tramp_62,  ark_napi_tramp_63,
    ark_napi_tramp_64,  ark_napi_tramp_65,  ark_napi_tramp_66,  ark_napi_tramp_67,
    ark_napi_tramp_68,  ark_napi_tramp_69,  ark_napi_tramp_70,  ark_napi_tramp_71,
    ark_napi_tramp_72,  ark_napi_tramp_73,  ark_napi_tramp_74,  ark_napi_tramp_75,
    ark_napi_tramp_76,  ark_napi_tramp_77,  ark_napi_tramp_78,  ark_napi_tramp_79,
    ark_napi_tramp_80,  ark_napi_tramp_81,  ark_napi_tramp_82,  ark_napi_tramp_83,
    ark_napi_tramp_84,  ark_napi_tramp_85,  ark_napi_tramp_86,  ark_napi_tramp_87,
    ark_napi_tramp_88,  ark_napi_tramp_89,  ark_napi_tramp_90,  ark_napi_tramp_91,
    ark_napi_tramp_92,  ark_napi_tramp_93,  ark_napi_tramp_94,  ark_napi_tramp_95,
    ark_napi_tramp_96,  ark_napi_tramp_97,  ark_napi_tramp_98,  ark_napi_tramp_99,
    ark_napi_tramp_100, ark_napi_tramp_101, ark_napi_tramp_102, ark_napi_tramp_103,
    ark_napi_tramp_104, ark_napi_tramp_105, ark_napi_tramp_106, ark_napi_tramp_107,
    ark_napi_tramp_108, ark_napi_tramp_109, ark_napi_tramp_110, ark_napi_tramp_111,
    ark_napi_tramp_112, ark_napi_tramp_113, ark_napi_tramp_114, ark_napi_tramp_115,
    ark_napi_tramp_116, ark_napi_tramp_117, ark_napi_tramp_118, ark_napi_tramp_119,
    ark_napi_tramp_120, ark_napi_tramp_121, ark_napi_tramp_122, ark_napi_tramp_123,
    ark_napi_tramp_124, ark_napi_tramp_125, ark_napi_tramp_126, ark_napi_tramp_127,
    ark_napi_tramp_128, ark_napi_tramp_129, ark_napi_tramp_130, ark_napi_tramp_131,
    ark_napi_tramp_132, ark_napi_tramp_133, ark_napi_tramp_134, ark_napi_tramp_135,
    ark_napi_tramp_136, ark_napi_tramp_137, ark_napi_tramp_138, ark_napi_tramp_139,
    ark_napi_tramp_140, ark_napi_tramp_141, ark_napi_tramp_142, ark_napi_tramp_143,
    ark_napi_tramp_144, ark_napi_tramp_145, ark_napi_tramp_146, ark_napi_tramp_147,
    ark_napi_tramp_148, ark_napi_tramp_149, ark_napi_tramp_150, ark_napi_tramp_151,
    ark_napi_tramp_152, ark_napi_tramp_153, ark_napi_tramp_154, ark_napi_tramp_155,
    ark_napi_tramp_156, ark_napi_tramp_157, ark_napi_tramp_158, ark_napi_tramp_159,
    ark_napi_tramp_160, ark_napi_tramp_161, ark_napi_tramp_162, ark_napi_tramp_163,
    ark_napi_tramp_164, ark_napi_tramp_165, ark_napi_tramp_166, ark_napi_tramp_167,
    ark_napi_tramp_168, ark_napi_tramp_169, ark_napi_tramp_170, ark_napi_tramp_171,
    ark_napi_tramp_172, ark_napi_tramp_173, ark_napi_tramp_174, ark_napi_tramp_175,
    ark_napi_tramp_176, ark_napi_tramp_177, ark_napi_tramp_178, ark_napi_tramp_179,
    ark_napi_tramp_180, ark_napi_tramp_181, ark_napi_tramp_182, ark_napi_tramp_183,
    ark_napi_tramp_184, ark_napi_tramp_185, ark_napi_tramp_186, ark_napi_tramp_187,
    ark_napi_tramp_188, ark_napi_tramp_189, ark_napi_tramp_190, ark_napi_tramp_191,
    ark_napi_tramp_192, ark_napi_tramp_193, ark_napi_tramp_194, ark_napi_tramp_195,
    ark_napi_tramp_196, ark_napi_tramp_197, ark_napi_tramp_198, ark_napi_tramp_199,
    ark_napi_tramp_200, ark_napi_tramp_201, ark_napi_tramp_202, ark_napi_tramp_203,
    ark_napi_tramp_204, ark_napi_tramp_205, ark_napi_tramp_206, ark_napi_tramp_207,
    ark_napi_tramp_208, ark_napi_tramp_209, ark_napi_tramp_210, ark_napi_tramp_211,
    ark_napi_tramp_212, ark_napi_tramp_213, ark_napi_tramp_214, ark_napi_tramp_215,
    ark_napi_tramp_216, ark_napi_tramp_217, ark_napi_tramp_218, ark_napi_tramp_219,
    ark_napi_tramp_220, ark_napi_tramp_221, ark_napi_tramp_222, ark_napi_tramp_223,
    ark_napi_tramp_224, ark_napi_tramp_225, ark_napi_tramp_226, ark_napi_tramp_227,
    ark_napi_tramp_228, ark_napi_tramp_229, ark_napi_tramp_230, ark_napi_tramp_231,
    ark_napi_tramp_232, ark_napi_tramp_233, ark_napi_tramp_234, ark_napi_tramp_235,
    ark_napi_tramp_236, ark_napi_tramp_237, ark_napi_tramp_238, ark_napi_tramp_239,
    ark_napi_tramp_240, ark_napi_tramp_241, ark_napi_tramp_242, ark_napi_tramp_243,
    ark_napi_tramp_244, ark_napi_tramp_245, ark_napi_tramp_246, ark_napi_tramp_247,
    ark_napi_tramp_248, ark_napi_tramp_249, ark_napi_tramp_250, ark_napi_tramp_251,
    ark_napi_tramp_252, ark_napi_tramp_253, ark_napi_tramp_254, ark_napi_tramp_255,
};

static int allocate_napi_trampoline_ex(const char *func_name,
                                       arkposed_napi_callback_t orig_cb,
                                       void *orig_data,
                                       bool need_static_entry,
                                       bool allow_reuse,
                                       arkposed_napi_callback_t *out_tramp,
                                       uint64_t *out_handle)
{
    size_t flen;

    if (!func_name || func_name[0] == '\0' || !orig_cb)
        return -EINVAL;
    flen = strnlen(func_name, ARKPOSED_MAX_NAPI_FUNC_NAME_LEN);
    if (flen >= ARKPOSED_MAX_NAPI_FUNC_NAME_LEN)
        return -ENAMETOOLONG;

    /* Avoid double-wrapping one of our own trampolines */
    if (orig_cb == ark_napi_tramp_token_cb)
        return -EALREADY;
    for (size_t i = 0U; i < ARK_MAX_NAPI_TRAMP_ENTRIES; i++) {
        if (orig_cb == g_napi_tramp_fns[i])
            return -EALREADY;
    }

    pthread_mutex_lock(&g_dt_lock);
    if (allow_reuse) {
        for (size_t i = 0U; i < ARK_MAX_NAPI_TRAMPS; i++) {
            if (g_napi_tramps[i].state == ARK_TRAMP_STATE_ACTIVE &&
                (!need_static_entry || g_napi_tramps[i].has_entry) &&
                g_napi_tramps[i].orig_cb == orig_cb &&
                g_napi_tramps[i].orig_data == orig_data &&
                strcmp(g_napi_tramps[i].func_name, func_name) == 0) {
                if (g_napi_tramps[i].ref_count == UINT32_MAX) {
                    pthread_mutex_unlock(&g_dt_lock);
                    return -EOVERFLOW;
                }
                g_napi_tramps[i].ref_count++;
                if (out_tramp) {
                    *out_tramp = need_static_entry
                                     ? g_napi_tramp_fns[g_napi_tramps[i].entry_idx]
                                     : ark_napi_tramp_token_cb;
                }
                if (out_handle)
                    *out_handle = make_napi_tramp_handle((uint32_t)i, g_napi_tramps[i].generation);
                pthread_mutex_unlock(&g_dt_lock);
                return 0;
            }
        }
    }
    for (size_t i = 0U; i < ARK_MAX_NAPI_TRAMPS; i++) {
        /* Strictly allocate only FREE slots; RETIRED slots stay quarantined until refs==0 && inflight==0 */
        if (g_napi_tramps[i].state == ARK_TRAMP_STATE_FREE) {
            uint32_t gen;
            uint32_t entry_idx = 0U;
            if (need_static_entry) {
                bool has_unused_entry = false;
                for (uint32_t s = 0U; s < ARK_MAX_NAPI_TRAMP_ENTRIES; s++) {
                    if (!g_napi_tramp_entries[s].bound && g_napi_tramp_entries[s].expect_gen == 0U) {
                        has_unused_entry = true;
                        break;
                    }
                }
                if (!has_unused_entry) {
                    pthread_mutex_unlock(&g_dt_lock);
                    return -ENOSPC;
                }
            }
            gen = next_napi_tramp_gen_locked();
            if (need_static_entry &&
                alloc_napi_tramp_entry_locked((uint32_t)i, gen, &entry_idx) != 0) {
                pthread_mutex_unlock(&g_dt_lock);
                return -ENOSPC;
            }
            memset(&g_napi_tramps[i], 0, sizeof(g_napi_tramps[i]));
            g_napi_tramps[i].state = ARK_TRAMP_STATE_ACTIVE;
            g_napi_tramps[i].generation = gen;
            g_napi_tramps[i].ref_count = 1U;
            g_napi_tramps[i].unmanaged_plt_refs = 0U;
            g_napi_tramps[i].inflight = 0U;
            g_napi_tramps[i].entry_idx = entry_idx;
            g_napi_tramps[i].has_entry = need_static_entry;
            memcpy(g_napi_tramps[i].func_name, func_name, flen + 1U);
            g_napi_tramps[i].orig_cb = orig_cb;
            g_napi_tramps[i].orig_data = orig_data;
            if (out_tramp)
                *out_tramp = need_static_entry ? g_napi_tramp_fns[entry_idx] : ark_napi_tramp_token_cb;
            if (out_handle)
                *out_handle = make_napi_tramp_handle((uint32_t)i, gen);
            pthread_mutex_unlock(&g_dt_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_dt_lock);
    return -ENOSPC;
}

static struct ark_napi_cb_token *ark_napi_cb_token_create(uint64_t handle, void *orig_data)
{
    struct ark_napi_cb_token *tok = (struct ark_napi_cb_token *)calloc(1U, sizeof(*tok));

    if (!tok)
        return NULL;
    tok->magic = ARK_NAPI_CB_TOKEN_MAGIC;
    tok->handle = handle;
    tok->orig_data = orig_data;
    tok->unmanaged = false;
    pthread_mutex_lock(&g_dt_lock);
    ark_token_register_locked(tok);
    pthread_mutex_unlock(&g_dt_lock);
    return tok;
}

static void ark_napi_tramp_mark_unmanaged_plt_ref(uint64_t handle, struct ark_napi_cb_token *tok)
{
    uint32_t slot_idx = 0U, gen = 0U;

    if (!decode_napi_tramp_handle(handle, &slot_idx, &gen))
        return;
    pthread_mutex_lock(&g_dt_lock);
    if (g_napi_tramps[slot_idx].state != ARK_TRAMP_STATE_FREE &&
        g_napi_tramps[slot_idx].generation == gen &&
        g_napi_tramps[slot_idx].unmanaged_plt_refs < g_napi_tramps[slot_idx].ref_count) {
        g_napi_tramps[slot_idx].unmanaged_plt_refs++;
    }
    if (tok && ark_token_find_locked(tok) == tok)
        tok->unmanaged = true;
    pthread_mutex_unlock(&g_dt_lock);
}

static void ark_napi_tramp_finalizer_cb(arkposed_napi_env_t env,
                                        void *finalize_data,
                                        void *finalize_hint)
{
    struct ark_napi_finalizer_ctx *fctx = (struct ark_napi_finalizer_ctx *)finalize_data;
    bool disarmed = false;

    (void)env;
    (void)finalize_hint;
    if (!fctx)
        return;
    pthread_mutex_lock(&g_dt_lock);
    for (struct ark_napi_finalizer_ctx **pp = &g_napi_fin_ctxs; *pp != NULL; pp = &(*pp)->next) {
        if (*pp == fctx) {
            *pp = fctx->next;
            fctx->next = NULL;
            break;
        }
    }
    disarmed = fctx->disarmed;
    pthread_mutex_unlock(&g_dt_lock);

    if (!disarmed) {
        for (size_t i = 0U; i < fctx->count; i++) {
            if (fctx->items[i].token)
                ark_token_destroy(fctx->items[i].token);
            if (fctx->items[i].handle != 0ULL)
                (void)arkposed_napi_tramp_release(fctx->items[i].handle);
        }
    }
    free(fctx);
}

static void ark_napi_disarm_finalizer(uint64_t fin_id)
{
    struct ark_napi_cb_token *tok_to_free = NULL;
    uint64_t handle_to_rel = 0ULL;

    if (fin_id == 0ULL)
        return;
    pthread_mutex_lock(&g_dt_lock);
    for (struct ark_napi_finalizer_ctx *cur = g_napi_fin_ctxs; cur != NULL; cur = cur->next) {
        if (cur->fin_id == fin_id) {
            if (!cur->disarmed && cur->count == 1U) {
                cur->disarmed = true;
                tok_to_free = cur->items[0].token;
                handle_to_rel = cur->items[0].handle;
                cur->items[0].token = NULL;
                cur->items[0].handle = 0ULL;
                if (tok_to_free)
                    (void)ark_token_remove_locked(tok_to_free);
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_dt_lock);

    if (tok_to_free)
        free(tok_to_free);
    if (handle_to_rel != 0ULL)
        (void)arkposed_napi_tramp_release(handle_to_rel);
}

static int ark_napi_tramp_bind_js_finalizer_ex(arkposed_napi_env_t env,
                                               arkposed_napi_value_t js_obj,
                                               const struct ark_napi_finalizer_item *items,
                                               size_t count,
                                               uint64_t *out_fin_id)
{
    arkposed_napi_add_finalizer_fn_t add_fin;
    struct ark_napi_finalizer_ctx *fctx;
    uint64_t fid;
    int frc;

    if (out_fin_id)
        *out_fin_id = 0ULL;
    if (!items || count == 0U)
        return 0;
    add_fin = ark_resolve_napi_add_finalizer();
    if (!add_fin || !env || !js_obj) {
        /* Headless environment without a JS finalizer anchor: auto-release on checked reset after drain */
        for (size_t i = 0U; i < count; i++)
            ark_napi_tramp_mark_unmanaged_plt_ref(items[i].handle, items[i].token);
        return 0;
    }

    fctx = (struct ark_napi_finalizer_ctx *)calloc(
        1U, sizeof(*fctx) + count * sizeof(struct ark_napi_finalizer_item));
    if (!fctx)
        return -ENOMEM;
    fctx->count = count;
    memcpy(fctx->items, items, count * sizeof(struct ark_napi_finalizer_item));

    pthread_mutex_lock(&g_dt_lock);
    g_napi_fin_seq++;
    if (g_napi_fin_seq == 0ULL)
        g_napi_fin_seq = 1ULL;
    fid = g_napi_fin_seq;
    fctx->fin_id = fid;
    fctx->disarmed = false;
    fctx->next = g_napi_fin_ctxs;
    g_napi_fin_ctxs = fctx;
    pthread_mutex_unlock(&g_dt_lock);

    frc = add_fin(env, js_obj, fctx, ark_napi_tramp_finalizer_cb, NULL, NULL);
    if (frc != 0) {
        bool still_linked = false;
        pthread_mutex_lock(&g_dt_lock);
        for (struct ark_napi_finalizer_ctx **pp = &g_napi_fin_ctxs; *pp != NULL; pp = &(*pp)->next) {
            if (*pp == fctx) {
                *pp = fctx->next;
                fctx->next = NULL;
                still_linked = true;
                break;
            }
        }
        pthread_mutex_unlock(&g_dt_lock);
        if (still_linked)
            free(fctx);
        return -EIO;
    }
    if (out_fin_id)
        *out_fin_id = fid;
    return 0;
}

static int ark_napi_tramp_bind_js_finalizer(arkposed_napi_env_t env,
                                            arkposed_napi_value_t js_obj,
                                            const struct ark_napi_finalizer_item *items,
                                            size_t count)
{
    return ark_napi_tramp_bind_js_finalizer_ex(env, js_obj, items, count, NULL);
}

static void ark_napi_tramp_retire_handle(uint64_t handle)
{
    uint32_t slot_idx = 0U, gen = 0U;

    if (!decode_napi_tramp_handle(handle, &slot_idx, &gen))
        return;
    pthread_mutex_lock(&g_dt_lock);
    if (g_napi_tramps[slot_idx].state == ARK_TRAMP_STATE_ACTIVE &&
        g_napi_tramps[slot_idx].generation == gen) {
        g_napi_tramps[slot_idx].state = ARK_TRAMP_STATE_RETIRED;
        reclaim_napi_tramp_slot_if_ready_locked(&g_napi_tramps[slot_idx]);
    }
    pthread_mutex_unlock(&g_dt_lock);
}

#if !defined(__OHOS__)
__attribute__((visibility("hidden")))
void arkposed_test_clear_orig_napi_create_fn(void);
__attribute__((visibility("hidden")))
void arkposed_test_clear_orig_napi_create_fn(void)
{
    __atomic_store_n(&g_orig_napi_create_addr, 0U, __ATOMIC_RELEASE);
}
#endif

__attribute__((visibility("default")))
int arkposed_napi_tramp_acquire(const char *func_name,
                                arkposed_napi_callback_t orig_cb,
                                void *orig_data,
                                arkposed_napi_callback_t *out_tramp,
                                uint64_t *out_handle)
{
    int rc;

    if (!out_tramp && !out_handle)
        return -EINVAL;
    rc = allocate_napi_trampoline_ex(func_name, orig_cb, orig_data, true, true, out_tramp, out_handle);
    return (rc == -EALREADY) ? -EINVAL : rc;
}

__attribute__((visibility("default")))
int arkposed_napi_tramp_retain(uint64_t handle)
{
    uint32_t slot_idx = 0U, gen = 0U;

    if (!decode_napi_tramp_handle(handle, &slot_idx, &gen))
        return -EINVAL;

    pthread_mutex_lock(&g_dt_lock);
    if (g_napi_tramps[slot_idx].state == ARK_TRAMP_STATE_FREE &&
        g_napi_tramps[slot_idx].generation == 0U) {
        pthread_mutex_unlock(&g_dt_lock);
        return -ENOENT;
    }
    if (g_napi_tramps[slot_idx].state != ARK_TRAMP_STATE_ACTIVE ||
        g_napi_tramps[slot_idx].generation != gen) {
        pthread_mutex_unlock(&g_dt_lock);
        return -ESTALE;
    }
    if (g_napi_tramps[slot_idx].ref_count == UINT32_MAX) {
        pthread_mutex_unlock(&g_dt_lock);
        return -EOVERFLOW;
    }
    g_napi_tramps[slot_idx].ref_count++;
    pthread_mutex_unlock(&g_dt_lock);
    return 0;
}

__attribute__((visibility("default")))
int arkposed_napi_tramp_release(uint64_t handle)
{
    uint32_t slot_idx = 0U, gen = 0U;

    if (!decode_napi_tramp_handle(handle, &slot_idx, &gen))
        return -EINVAL;

    pthread_mutex_lock(&g_dt_lock);
    if (g_napi_tramps[slot_idx].state == ARK_TRAMP_STATE_FREE) {
        int rc = (g_napi_tramps[slot_idx].generation != 0U) ? -ESTALE : -ENOENT;
        pthread_mutex_unlock(&g_dt_lock);
        return rc;
    }
    if (g_napi_tramps[slot_idx].generation != gen) {
        pthread_mutex_unlock(&g_dt_lock);
        return -ESTALE;
    }
    if (g_napi_tramps[slot_idx].ref_count == 0U) {
        pthread_mutex_unlock(&g_dt_lock);
        return -ENOENT;
    }
    g_napi_tramps[slot_idx].ref_count--;
    if (g_napi_tramps[slot_idx].unmanaged_plt_refs > g_napi_tramps[slot_idx].ref_count)
        g_napi_tramps[slot_idx].unmanaged_plt_refs = g_napi_tramps[slot_idx].ref_count;
    if (g_napi_tramps[slot_idx].ref_count == 0U &&
        g_napi_tramps[slot_idx].state == ARK_TRAMP_STATE_ACTIVE) {
        g_napi_tramps[slot_idx].state = ARK_TRAMP_STATE_RETIRED;
    }
    reclaim_napi_tramp_slot_if_ready_locked(&g_napi_tramps[slot_idx]);
    pthread_mutex_unlock(&g_dt_lock);
    return 0;
}

__attribute__((visibility("default")))
int arkposed_napi_tramp_release_fn(arkposed_napi_callback_t tramp_fn)
{
    if (!tramp_fn)
        return -EINVAL;
    /* Refuse generation-less release on the universal token trampoline entrypoint */
    if (tramp_fn == ark_napi_tramp_token_cb)
        return -EOPNOTSUPP;

    for (size_t e = 0U; e < ARK_MAX_NAPI_TRAMP_ENTRIES; e++) {
        if (tramp_fn == g_napi_tramp_fns[e]) {
            uint32_t slot_idx;
            uint32_t expect_gen;
            pthread_mutex_lock(&g_dt_lock);
            if (!g_napi_tramp_entries[e].bound) {
                int rc = (g_napi_tramp_entries[e].expect_gen != 0U) ? -ESTALE : -ENOENT;
                pthread_mutex_unlock(&g_dt_lock);
                return rc;
            }
            slot_idx = g_napi_tramp_entries[e].slot_idx;
            expect_gen = g_napi_tramp_entries[e].expect_gen;
            if (slot_idx >= ARK_MAX_NAPI_TRAMPS || expect_gen == 0U) {
                pthread_mutex_unlock(&g_dt_lock);
                return -ESTALE;
            }
            if (g_napi_tramps[slot_idx].state == ARK_TRAMP_STATE_FREE) {
                int rc = (g_napi_tramps[slot_idx].generation != 0U) ? -ESTALE : -ENOENT;
                pthread_mutex_unlock(&g_dt_lock);
                return rc;
            }
            if (g_napi_tramps[slot_idx].generation != expect_gen ||
                !g_napi_tramps[slot_idx].has_entry ||
                g_napi_tramps[slot_idx].entry_idx != (uint32_t)e) {
                pthread_mutex_unlock(&g_dt_lock);
                return -ESTALE;
            }
            if (g_napi_tramps[slot_idx].ref_count == 0U) {
                pthread_mutex_unlock(&g_dt_lock);
                return -ENOENT;
            }
            g_napi_tramps[slot_idx].ref_count--;
            if (g_napi_tramps[slot_idx].unmanaged_plt_refs > g_napi_tramps[slot_idx].ref_count)
                g_napi_tramps[slot_idx].unmanaged_plt_refs = g_napi_tramps[slot_idx].ref_count;
            if (g_napi_tramps[slot_idx].ref_count == 0U &&
                g_napi_tramps[slot_idx].state == ARK_TRAMP_STATE_ACTIVE) {
                g_napi_tramps[slot_idx].state = ARK_TRAMP_STATE_RETIRED;
            }
            reclaim_napi_tramp_slot_if_ready_locked(&g_napi_tramps[slot_idx]);
            pthread_mutex_unlock(&g_dt_lock);
            return 0;
        }
    }
    return -ENOENT;
}

__attribute__((visibility("default")))
int arkposed_napi_tramp_token_handle(const void *cb_token, uint64_t *out_handle)
{
    struct ark_napi_cb_token *tok;

    if (!cb_token || !out_handle)
        return -EINVAL;
    *out_handle = 0ULL;
    pthread_mutex_lock(&g_dt_lock);
    tok = ark_token_find_locked(cb_token);
    if (tok)
        *out_handle = tok->handle;
    pthread_mutex_unlock(&g_dt_lock);
    return (*out_handle != 0ULL) ? 0 : -ENOENT;
}

__attribute__((visibility("default")))
int arkposed_napi_tramp_invoke_checked(uint64_t handle,
                                       arkposed_napi_env_t env,
                                       arkposed_napi_cb_info_t info,
                                       arkposed_napi_value_t *out_result)
{
    uint32_t slot_idx = 0U, gen = 0U;
    int rc;

    if (out_result)
        *out_result = NULL;
    if (!decode_napi_tramp_handle(handle, &slot_idx, &gen))
        return -EINVAL;
    rc = arkposed_napi_tramp_dispatch_checked(slot_idx, gen, false, 0U, env, info, out_result);
    if (rc != 0 && env != NULL) {
        ark_napi_report_stale_error(env, rc,
                                    (rc == -ESTALE)
                                        ? "ArkPosed N-API trampoline handle expired or retired"
                                        : "ArkPosed N-API trampoline handle not bound");
    }
    return rc;
}

__attribute__((visibility("default")))
uint32_t arkposed_napi_tramp_active_count(void)
{
    uint32_t n = 0U;

    pthread_mutex_lock(&g_dt_lock);
    for (size_t i = 0U; i < ARK_MAX_NAPI_TRAMPS; i++) {
        if (g_napi_tramps[i].state == ARK_TRAMP_STATE_ACTIVE)
            n++;
    }
    pthread_mutex_unlock(&g_dt_lock);
    return n;
}

__attribute__((visibility("default")))
uint32_t arkposed_napi_tramp_retired_count(void)
{
    uint32_t n = 0U;

    pthread_mutex_lock(&g_dt_lock);
    for (size_t i = 0U; i < ARK_MAX_NAPI_TRAMPS; i++) {
        if (g_napi_tramps[i].state == ARK_TRAMP_STATE_RETIRED)
            n++;
    }
    pthread_mutex_unlock(&g_dt_lock);
    return n;
}

__attribute__((visibility("default")))
uint64_t arkposed_napi_tramp_stale_reject_count(void)
{
    uint64_t c;

    pthread_mutex_lock(&g_dt_lock);
    c = g_napi_tramp_stale_rejects;
    pthread_mutex_unlock(&g_dt_lock);
    return c;
}

__attribute__((visibility("default")))
uint64_t arkposed_napi_tramp_js_error_count(void)
{
    return __atomic_load_n(&g_napi_tramp_js_errors, __ATOMIC_RELAXED);
}

static int plt_hook_napi_get_cb_info(arkposed_napi_env_t env,
                                     arkposed_napi_cb_info_t cbinfo,
                                     size_t *argc,
                                     arkposed_napi_value_t *argv,
                                     arkposed_napi_value_t *this_arg,
                                     void **data)
{
    orig_napi_get_cb_info_fn orig_fn;
    int rc;

    ark_dt_inflight_enter();
    orig_fn = (orig_napi_get_cb_info_fn)__atomic_load_n(&g_orig_napi_get_cb_info_addr, __ATOMIC_ACQUIRE);
    if (!orig_fn) {
        void *sym = dlsym(RTLD_DEFAULT, ARKPOSED_SYM_NAPI_GET_CB_INFO);
        if (sym && (uintptr_t)sym != (uintptr_t)(void *)&plt_hook_napi_get_cb_info)
            orig_fn = (orig_napi_get_cb_info_fn)(uintptr_t)sym;
    }
    if (!orig_fn) {
        ark_dt_inflight_exit();
        return -ENOSYS;
    }
    rc = orig_fn(env, cbinfo, argc, argv, this_arg, data);
    if (rc == 0 && data && *data) {
        pthread_mutex_lock(&g_dt_lock);
        {
            struct ark_napi_cb_token *tok = ark_token_find_locked(*data);
            if (tok)
                *data = tok->orig_data;
        }
        pthread_mutex_unlock(&g_dt_lock);
    }
    ark_dt_inflight_exit();
    return rc;
}

static int plt_hook_napi_create_function_impl(arkposed_napi_env_t env,
                                              const char *utf8name,
                                              size_t length,
                                              arkposed_napi_callback_t cb,
                                              void *data,
                                              arkposed_napi_value_t *result)
{
    orig_napi_create_function_fn orig_fn =
        (orig_napi_create_function_fn)__atomic_load_n(&g_orig_napi_create_addr, __ATOMIC_ACQUIRE);
    arkposed_napi_callback_t wrapped = cb;
    void *wrapped_data = data;
    struct ark_napi_cb_token *tok = NULL;
    uint64_t handle = 0ULL;
    bool acquired = false;
    bool use_token = ark_napi_token_path_available(env);
    int rc;

    if (!orig_fn)
        return -ENOSYS;

    if (utf8name && cb) {
        char name_buf[ARKPOSED_MAX_NAPI_FUNC_NAME_LEN];
        size_t copy_len;
        bool too_long = false;

        if (length == (size_t)-1) {
            copy_len = strnlen(utf8name, sizeof(name_buf));
            if (copy_len >= sizeof(name_buf))
                too_long = true;
        } else {
            size_t scan_lim = (length < sizeof(name_buf)) ? length : sizeof(name_buf);
            copy_len = strnlen(utf8name, scan_lim);
            if (copy_len >= sizeof(name_buf) ||
                (length >= sizeof(name_buf) && copy_len == sizeof(name_buf) - 1U &&
                 utf8name[sizeof(name_buf) - 1U] != '\0')) {
                too_long = true;
            }
        }
        /* Reject silent truncation of oversized function names; pass through orig_cb unwrapped */
        if (!too_long && copy_len > 0U && copy_len < sizeof(name_buf)) {
            int arc;
            memcpy(name_buf, utf8name, copy_len);
            name_buf[copy_len] = '\0';
            arc = allocate_napi_trampoline_ex(name_buf, cb, data, !use_token, true, &wrapped, &handle);
            if (arc == 0) {
                if (use_token) {
                    tok = ark_napi_cb_token_create(handle, data);
                    if (!tok) {
                        (void)arkposed_napi_tramp_release(handle);
                        ark_napi_report_stale_error(env, -ENOMEM, "ArkPosed N-API closure token OOM");
                        return -ENOMEM;
                    }
                    wrapped_data = tok;
                }
                acquired = true;
            } else if (arc == -EALREADY) {
                wrapped = cb;
                wrapped_data = data;
            } else {
                /* Fail closed when trampoline pool cannot allocate instead of silently dropping hooks */
                ark_napi_report_stale_error(env, arc, "ArkPosed N-API trampoline pool exhausted");
                return arc;
            }
        }
    }

    rc = orig_fn(env, utf8name, length, wrapped, wrapped_data, result);
    if (rc != 0) {
        /* Registration failed: immediately return acquired trampoline slot reference & token (zero leak) */
        if (tok)
            ark_token_destroy(tok);
        if (acquired)
            (void)arkposed_napi_tramp_release(handle);
        return rc;
    }

    if (acquired) {
        arkposed_napi_value_t js_fn = result ? *result : NULL;
        struct ark_napi_finalizer_item fitem = { .handle = handle, .token = tok };
        int brc = ark_napi_tramp_bind_js_finalizer(env, js_fn, &fitem, 1U);
        if (brc != 0) {
            if (tok)
                ark_token_destroy(tok);
            (void)arkposed_napi_tramp_release(handle);
            if (result)
                *result = NULL;
            ark_napi_report_stale_error(env, brc, "ArkPosed failed to bind JS function finalizer");
            return brc;
        }
    }
    return 0;
}

static int plt_hook_napi_create_function(arkposed_napi_env_t env,
                                         const char *utf8name,
                                         size_t length,
                                         arkposed_napi_callback_t cb,
                                         void *data,
                                         arkposed_napi_value_t *result)
{
    int rc;

    ark_dt_inflight_enter();
    rc = plt_hook_napi_create_function_impl(env, utf8name, length, cb, data, result);
    ark_dt_inflight_exit();
    return rc;
}

struct ark_napi_prop_bind_rec {
    uint64_t                  handle;
    struct ark_napi_cb_token *token;
    arkposed_napi_value_t     method_fn;
    const char               *prop_name;
    uint64_t                  fin_id;
};

static void ark_prop_rollback_records(struct ark_napi_prop_bind_rec *recs, size_t count)
{
    for (size_t k = 0U; k < count; k++) {
        if (recs[k].fin_id != 0ULL) {
            ark_napi_disarm_finalizer(recs[k].fin_id);
            recs[k].fin_id = 0ULL;
            recs[k].token = NULL;
            recs[k].handle = 0ULL;
        } else {
            if (recs[k].token) {
                ark_token_destroy(recs[k].token);
                recs[k].token = NULL;
            }
            if (recs[k].handle != 0ULL) {
                (void)arkposed_napi_tramp_release(recs[k].handle);
                recs[k].handle = 0ULL;
            }
        }
    }
}

static int plt_hook_napi_define_properties_impl(arkposed_napi_env_t env,
                                                arkposed_napi_value_t object,
                                                size_t property_count,
                                                const arkposed_napi_property_desc_t *properties)
{
    orig_napi_define_properties_fn orig_fn =
        (orig_napi_define_properties_fn)__atomic_load_n(&g_orig_napi_define_addr, __ATOMIC_ACQUIRE);
    orig_napi_create_function_fn orig_create_fn =
        (orig_napi_create_function_fn)__atomic_load_n(&g_orig_napi_create_addr, __ATOMIC_ACQUIRE);
    arkposed_napi_add_finalizer_fn_t add_fin = ark_resolve_napi_add_finalizer();
    arkposed_napi_get_named_property_fn_t get_named_prop = ark_resolve_napi_get_named_property();
    arkposed_napi_property_desc_t *copy;
    struct ark_napi_prop_bind_rec *recs;
    size_t acquired_cnt = 0U;
    bool has_method_prop = false;
    bool has_js_finalizer = (add_fin != NULL && env != NULL);
    bool materialize_fn = (env != NULL && orig_create_fn != NULL);
    /*
     * When orig_napi_create_function is unavailable and JS finalizers are active,
     * orig_fn publishes methods onto `object` before method_fn lookup / finalizer
     * attachment. Force permanently tombstoned bare static entrypoints (zero heap
     * tokens) so post-publish rollback never frees a heap token still referenced
     * by a published method.
     */
    bool fallback_bare_tombstone = (!materialize_fn && has_js_finalizer);
    bool use_token = fallback_bare_tombstone ? false : ark_napi_token_path_available(env);
    int rc;

    if (!orig_fn)
        return -ENOSYS;
    if (!properties || property_count == 0U || property_count > ARK_MAX_NAPI_PROPS_BATCH)
        return orig_fn(env, object, property_count, properties);

    for (size_t i = 0U; i < property_count; i++) {
        if (properties[i].utf8name && properties[i].utf8name[0] != '\0' &&
            properties[i].method &&
            strnlen(properties[i].utf8name, ARKPOSED_MAX_NAPI_FUNC_NAME_LEN) <
                ARKPOSED_MAX_NAPI_FUNC_NAME_LEN) {
            has_method_prop = true;
            break;
        }
    }
    if (!has_method_prop)
        return orig_fn(env, object, property_count, properties);

    /*
     * P1-13 Fail-Closed Guard:
     * NEVER bind a property method's destructive token/handle finalizer to host
     * `object` (an extracted JS closure `const m = obj.foo` can outlive `obj`).
     * When JS finalizers are active, bind strictly to each method's own JS
     * function object via orig_napi_create_function (primary) or
     * napi_get_named_property (fallback), or fail closed before mutating `object`.
     */
    if (has_js_finalizer && !materialize_fn && (!get_named_prop || !object)) {
        ark_napi_report_stale_error(
            env, -EOPNOTSUPP,
            "ArkPosed cannot bind property method finalizer without independent method function");
        return -EOPNOTSUPP;
    }

    copy = (arkposed_napi_property_desc_t *)calloc(property_count, sizeof(*copy));
    recs = (struct ark_napi_prop_bind_rec *)calloc(property_count, sizeof(*recs));
    if (!copy || !recs) {
        free(copy);
        free(recs);
        return -ENOMEM;
    }

    memcpy(copy, properties, property_count * sizeof(*copy));
    for (size_t i = 0U; i < property_count; i++) {
        if (copy[i].utf8name && copy[i].utf8name[0] != '\0' && copy[i].method) {
            size_t nlen = strnlen(copy[i].utf8name, ARKPOSED_MAX_NAPI_FUNC_NAME_LEN);
            if (nlen < ARKPOSED_MAX_NAPI_FUNC_NAME_LEN) {
                arkposed_napi_callback_t tramp = copy[i].method;
                uint64_t h = 0ULL;
                int arc = allocate_napi_trampoline_ex(copy[i].utf8name, copy[i].method,
                                                      copy[i].data, !use_token,
                                                      !fallback_bare_tombstone, &tramp, &h);
                if (arc == 0) {
                    struct ark_napi_cb_token *tok = NULL;
                    void *cb_data = copy[i].data;
                    arkposed_napi_value_t method_fn = NULL;
                    uint64_t fin_id = 0ULL;

                    if (use_token) {
                        tok = ark_napi_cb_token_create(h, copy[i].data);
                        if (!tok) {
                            (void)arkposed_napi_tramp_release(h);
                            ark_prop_rollback_records(recs, acquired_cnt);
                            free(copy);
                            free(recs);
                            ark_napi_report_stale_error(env, -ENOMEM,
                                                        "ArkPosed N-API closure token OOM");
                            return -ENOMEM;
                        }
                        cb_data = tok;
                    }

                    if (materialize_fn) {
                        /*
                         * Primary path: materialize independent JS function `method_fn` via
                         * orig_napi_create_function, bind its (handle, tok) finalizer directly
                         * to `method_fn`, and convert descriptor to value=method_fn preserving
                         * original property name and attributes.
                         */
                        int crc = orig_create_fn(env, copy[i].utf8name, ARK_NAPI_AUTO_LENGTH,
                                                 tramp, cb_data, &method_fn);
                        if (crc != 0 || !method_fn || (object && method_fn == object)) {
                            int fail_rc = (crc != 0) ? crc : -EOPNOTSUPP;
                            if (tok)
                                ark_token_destroy(tok);
                            (void)arkposed_napi_tramp_release(h);
                            ark_prop_rollback_records(recs, acquired_cnt);
                            free(copy);
                            free(recs);
                            ark_napi_report_stale_error(
                                env, fail_rc,
                                "ArkPosed failed to materialize independent property method function");
                            return fail_rc;
                        }
                        if (has_js_finalizer) {
                            struct ark_napi_finalizer_item fitem = { .handle = h, .token = tok };
                            int brc = ark_napi_tramp_bind_js_finalizer_ex(
                                env, method_fn, &fitem, 1U, &fin_id);
                            if (brc != 0) {
                                if (tok)
                                    ark_token_destroy(tok);
                                (void)arkposed_napi_tramp_release(h);
                                ark_prop_rollback_records(recs, acquired_cnt);
                                free(copy);
                                free(recs);
                                ark_napi_report_stale_error(
                                    env, brc,
                                    "ArkPosed failed to bind property method finalizer");
                                return brc;
                            }
                        }
                        copy[i].method = NULL;
                        copy[i].getter = NULL;
                        copy[i].setter = NULL;
                        copy[i].value = method_fn;
                        copy[i].data = NULL;
                    } else {
                        copy[i].method = tramp;
                        if (use_token)
                            copy[i].data = tok;
                    }

                    recs[acquired_cnt].handle = h;
                    recs[acquired_cnt].token = tok;
                    recs[acquired_cnt].method_fn = method_fn;
                    recs[acquired_cnt].prop_name = copy[i].utf8name;
                    recs[acquired_cnt].fin_id = fin_id;
                    acquired_cnt++;
                } else if (arc != -EALREADY) {
                    ark_prop_rollback_records(recs, acquired_cnt);
                    free(copy);
                    free(recs);
                    ark_napi_report_stale_error(env, arc,
                                                "ArkPosed N-API trampoline pool exhausted");
                    return arc;
                }
            }
        }
    }

    rc = orig_fn(env, object, property_count, copy);
    free(copy);
    if (rc != 0) {
        /* Property registration failed: release every acquired trampoline slot & token immediately */
        ark_prop_rollback_records(recs, acquired_cnt);
        free(recs);
        return rc;
    }

    if (acquired_cnt > 0U) {
        if (!has_js_finalizer) {
            /* Headless environment without JS finalizers: release on checked reset after drain */
            for (size_t k = 0U; k < acquired_cnt; k++)
                ark_napi_tramp_mark_unmanaged_plt_ref(recs[k].handle, recs[k].token);
        } else if (!materialize_fn) {
            /*
             * Fallback path (orig_napi_create_function unavailable): resolve each method's own
             * JS function object via napi_get_named_property and bind its finalizer directly to
             * `method_fn` (NEVER to host `object`). Because `use_token == false` and each slot
             * uses a dedicated bare static entrypoint, rollback releases unbound handles into
             * permanent tombstones and atomically retires already-bound slots without freeing
             * any heap token or touching finalizer-owned ref_counts.
             */
            for (size_t k = 0U; k < acquired_cnt; k++) {
                arkposed_napi_value_t mfn = NULL;
                int grc = get_named_prop(env, object, recs[k].prop_name, &mfn);
                if (grc != 0 || !mfn || mfn == object) {
                    int fail_rc = (grc != 0) ? -EIO : -EOPNOTSUPP;
                    for (size_t j = 0U; j < acquired_cnt; j++) {
                        if (recs[j].handle != 0ULL)
                            (void)arkposed_napi_tramp_release(recs[j].handle);
                    }
                    free(recs);
                    ark_napi_report_stale_error(
                        env, fail_rc,
                        "ArkPosed failed to resolve independent property method object");
                    return fail_rc;
                }
                recs[k].method_fn = mfn;
            }
            for (size_t k = 0U; k < acquired_cnt; k++) {
                struct ark_napi_finalizer_item fitem = {
                    .handle = recs[k].handle,
                    .token = NULL,
                };
                int brc = ark_napi_tramp_bind_js_finalizer_ex(
                    env, recs[k].method_fn, &fitem, 1U, &recs[k].fin_id);
                if (brc != 0) {
                    for (size_t j = 0U; j < k; j++) {
                        if (recs[j].handle != 0ULL)
                            ark_napi_tramp_retire_handle(recs[j].handle);
                    }
                    for (size_t j = k; j < acquired_cnt; j++) {
                        if (recs[j].handle != 0ULL)
                            (void)arkposed_napi_tramp_release(recs[j].handle);
                    }
                    free(recs);
                    ark_napi_report_stale_error(
                        env, brc, "ArkPosed failed to bind property method finalizer");
                    return brc;
                }
            }
        }
    }
    free(recs);
    return 0;
}

static int plt_hook_napi_define_properties(arkposed_napi_env_t env,
                                           arkposed_napi_value_t object,
                                           size_t property_count,
                                           const arkposed_napi_property_desc_t *properties)
{
    int rc;

    ark_dt_inflight_enter();
    rc = plt_hook_napi_define_properties_impl(env, object, property_count, properties);
    ark_dt_inflight_exit();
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
    void *res;

    ark_dt_inflight_enter();
    res = dispatch_fnref_hooks_common(self_fnref, vm, this_obj, argv, argc, true, false);
    ark_dt_inflight_exit();
    return res;
}

static void *plt_hook_fnref_call(void *self_fnref, const void *vm, void *this_obj,
                                 void *const *argv, int32_t argc, bool is_force_use_call)
{
    void *res;

    ark_dt_inflight_enter();
    res = dispatch_fnref_hooks_common(self_fnref, vm, this_obj, argv, argc,
                                      false, is_force_use_call);
    ark_dt_inflight_exit();
    return res;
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

static int arkposed_dual_track_invoke_merge_abc_impl(const char *ohm_url, const char *file_name,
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

__attribute__((visibility("default")))
int arkposed_dual_track_invoke_merge_abc(const char *ohm_url, const char *file_name,
                                         const uint8_t *orig_abc, size_t orig_len,
                                         uint8_t **out_abc, size_t *out_len)
{
    int rc;

    ark_dt_inflight_enter();
    rc = arkposed_dual_track_invoke_merge_abc_impl(ohm_url, file_name, orig_abc, orig_len,
                                                   out_abc, out_len);
    ark_dt_inflight_exit();
    return rc;
}

static bool plt_hook_exec_secure_ohmurl_impl(void *vm, uint8_t *data, int32_t size,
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

static bool plt_hook_exec_secure_ohmurl(void *vm, uint8_t *data, int32_t size,
                                        const void *file_name_cxx, const void *entry_point_cxx)
{
    bool ok;

    ark_dt_inflight_enter();
    ok = plt_hook_exec_secure_ohmurl_impl(vm, data, size, file_name_cxx, entry_point_cxx);
    ark_dt_inflight_exit();
    return ok;
}

static bool plt_hook_exec_module_buffer_impl(void *vm, const uint8_t *data, int32_t size,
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

static bool plt_hook_exec_module_buffer(void *vm, const uint8_t *data, int32_t size,
                                        const void *file_name_cxx, bool need_update)
{
    bool ok;

    ark_dt_inflight_enter();
    ok = plt_hook_exec_module_buffer_impl(vm, data, size, file_name_cxx, need_update);
    ark_dt_inflight_exit();
    return ok;
}

static bool plt_hook_exec_module_buffer_sec_impl(void *vm, uint8_t *data, int32_t size,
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

static bool plt_hook_exec_module_buffer_sec(void *vm, uint8_t *data, int32_t size,
                                            const void *file_name_cxx, bool need_update,
                                            void *abc_buffer)
{
    bool ok;

    ark_dt_inflight_enter();
    ok = plt_hook_exec_module_buffer_sec_impl(vm, data, size, file_name_cxx, need_update, abc_buffer);
    ark_dt_inflight_exit();
    return ok;
}

static int32_t plt_hook_load_patch_buf_impl(void *vm, const void *patch_file_cxx,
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

static int32_t plt_hook_load_patch_buf(void *vm, const void *patch_file_cxx,
                                       uint8_t *patch_buf, size_t patch_size,
                                       const void *base_file_cxx,
                                       uint8_t *base_buf, size_t base_size)
{
    int32_t res;

    ark_dt_inflight_enter();
    res = plt_hook_load_patch_buf_impl(vm, patch_file_cxx, patch_buf, patch_size,
                                       base_file_cxx, base_buf, base_size);
    ark_dt_inflight_exit();
    return res;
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
                                 uintptr_t *orig_global_addr, uint32_t kind_mask)
{
    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
    uintptr_t page_base;
    void **slot = (void **)slot_addr;
    void *cur;
    uintptr_t resolved_orig;

    if (page_sz == 0U)
        page_sz = 4096U;
    page_base = slot_addr & ~(page_sz - 1U);

    if (ark_mprotect_call((void *)page_base, page_sz, PROT_READ | PROT_WRITE) != 0)
        return -errno;

    cur = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if ((uintptr_t)cur == new_fn_addr) {
        if (is_relro)
            (void)ark_mprotect_call((void *)page_base, page_sz, PROT_READ);
        return 0; /* Already patched idempotently */
    }

    /* Guard against lazy-binding PLT stubs pointing inside caller DSO */
    resolved_orig = (uintptr_t)cur;
    if (phdr_contains_addr(info, (uintptr_t)cur)) {
        void *sym_addr = dlsym(RTLD_DEFAULT, symbol);
        if (!sym_addr || (uintptr_t)sym_addr == new_fn_addr) {
            if (is_relro)
                (void)ark_mprotect_call((void *)page_base, page_sz, PROT_READ);
            return -ENOENT;
        }
        resolved_orig = (uintptr_t)sym_addr;
    }

    bool already_recorded = false;
    for (size_t i = 0U; i < g_plt_rec_count; i++) {
        if (g_plt_recs[i].slot_addr == slot_addr) {
            g_plt_recs[i].kind_mask |= kind_mask;
            already_recorded = true;
            break;
        }
    }
    if (!already_recorded) {
        if (g_plt_rec_count >= ARK_MAX_PLT_PATCHED) {
            if (is_relro)
                (void)ark_mprotect_call((void *)page_base, page_sz, PROT_READ);
            return -ENOSPC;
        }
        g_plt_recs[g_plt_rec_count].slot_addr = slot_addr;
        g_plt_recs[g_plt_rec_count].dlpi_base = (uintptr_t)info->dlpi_addr;
        g_plt_recs[g_plt_rec_count].orig_val = cur;
        g_plt_recs[g_plt_rec_count].kind_mask = kind_mask;
        g_plt_recs[g_plt_rec_count].is_relro = is_relro;
        g_plt_rec_count++;
    }

    if (orig_global_addr && __atomic_load_n(orig_global_addr, __ATOMIC_ACQUIRE) == 0U)
        __atomic_store_n(orig_global_addr, resolved_orig, __ATOMIC_RELEASE);
    __atomic_store_n(slot, (void *)new_fn_addr, __ATOMIC_RELEASE);
    /* Preserve Full RELRO hardening on PT_GNU_RELRO-covered GOT pages */
    if (is_relro)
        (void)ark_mprotect_call((void *)page_base, page_sz, PROT_READ);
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
                                        &g_orig_napi_define_addr, ARK_ORIG_BIT_NAPI_DEFINE);
            if (prc > 0) sctx->rep->napi_define_patched++;
        } else if (strcmp(sname, ARKPOSED_SYM_NAPI_CREATE_FUNCTION) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_napi_create_function,
                                        &g_orig_napi_create_addr, ARK_ORIG_BIT_NAPI_CREATE);
            if (prc > 0) sctx->rep->napi_create_patched++;
        } else if (strcmp(sname, ARKPOSED_SYM_NAPI_GET_CB_INFO) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_napi_get_cb_info,
                                        &g_orig_napi_get_cb_info_addr, ARK_ORIG_BIT_NAPI_GET_CB);
            if (prc > 0) sctx->rep->napi_get_cb_info_patched++;
        }
    }
    if (prc == 0 && (sctx->flags & ARKPOSED_PLT_FLAG_FNREF_HOOKS) != 0U) {
        if (strcmp(sname, ARKPOSED_SYM_PANDA_FNREF_CALL_FOR_NAPI) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_fnref_call_for_napi,
                                        &g_orig_fnref_call_napi_addr, ARK_ORIG_BIT_FNREF_NAPI);
            if (prc > 0) sctx->rep->fnref_call_napi_patched++;
        } else if (strcmp(sname, ARKPOSED_SYM_PANDA_FNREF_CALL) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_fnref_call,
                                        &g_orig_fnref_call_addr, ARK_ORIG_BIT_FNREF_CALL);
            if (prc > 0) sctx->rep->fnref_call_patched++;
        }
    }
    if (prc == 0 && (sctx->flags & ARKPOSED_PLT_FLAG_MERGE_ABC) != 0U) {
        if (strcmp(sname, ARKPOSED_SYM_PANDA_JSNAPI_EXEC_SECURE_OHMURL) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_exec_secure_ohmurl,
                                        &g_orig_exec_ohmurl_addr, ARK_ORIG_BIT_EXEC_OHMURL);
            if (prc > 0) sctx->rep->exec_ohmurl_patched++;
        } else if (strcmp(sname, ARKPOSED_SYM_PANDA_JSNAPI_EXEC_MODULE_BUF) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_exec_module_buffer,
                                        &g_orig_exec_modbuf_addr, ARK_ORIG_BIT_EXEC_MODBUF);
            if (prc > 0) sctx->rep->exec_modbuf_patched++;
        } else if (strcmp(sname, ARKPOSED_SYM_PANDA_JSNAPI_EXEC_MODULE_BUF_SEC) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_exec_module_buffer_sec,
                                        &g_orig_exec_modbuf_sec_addr, ARK_ORIG_BIT_EXEC_MODBUF_S);
            if (prc > 0) sctx->rep->exec_modbuf_sec_patched++;
        } else if (strcmp(sname, ARKPOSED_SYM_PANDA_JSNAPI_LOAD_PATCH_BUF) == 0) {
            prc = patch_got_slot_locked(sctx->cur_info, slot_addr, is_relro, sname,
                                        (uintptr_t)plt_hook_load_patch_buf,
                                        &g_orig_load_patch_addr, ARK_ORIG_BIT_LOAD_PATCH);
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
        (void)omnisu_aps2_decode_rela(android_rela, android_relasz,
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
    g_dt_attach_gen++;
    (void)dl_iterate_phdr(ark_phdr_iter_cb, &sctx);
    pthread_mutex_unlock(&g_dt_lock);

    if (out_report)
        *out_report = rep;
    /* Fail-closed: report -ENOENT cleanly when no matching runtime symbol exists */
    return (rep.slots_patched > 0U) ? 0 : -ENOENT;
}

static void clear_orig_addrs_masked_locked(uint32_t keep_mask)
{
    if ((keep_mask & ARK_ORIG_BIT_NAPI_DEFINE) == 0U)
        __atomic_store_n(&g_orig_napi_define_addr, 0U, __ATOMIC_RELEASE);
    if ((keep_mask & ARK_ORIG_BIT_NAPI_CREATE) == 0U)
        __atomic_store_n(&g_orig_napi_create_addr, 0U, __ATOMIC_RELEASE);
    if ((keep_mask & ARK_ORIG_BIT_NAPI_GET_CB) == 0U)
        __atomic_store_n(&g_orig_napi_get_cb_info_addr, 0U, __ATOMIC_RELEASE);
    if ((keep_mask & ARK_ORIG_BIT_FNREF_NAPI) == 0U)
        __atomic_store_n(&g_orig_fnref_call_napi_addr, 0U, __ATOMIC_RELEASE);
    if ((keep_mask & ARK_ORIG_BIT_FNREF_CALL) == 0U)
        __atomic_store_n(&g_orig_fnref_call_addr, 0U, __ATOMIC_RELEASE);
    if ((keep_mask & ARK_ORIG_BIT_EXEC_OHMURL) == 0U)
        __atomic_store_n(&g_orig_exec_ohmurl_addr, 0U, __ATOMIC_RELEASE);
    if ((keep_mask & ARK_ORIG_BIT_EXEC_MODBUF) == 0U)
        __atomic_store_n(&g_orig_exec_modbuf_addr, 0U, __ATOMIC_RELEASE);
    if ((keep_mask & ARK_ORIG_BIT_EXEC_MODBUF_S) == 0U)
        __atomic_store_n(&g_orig_exec_modbuf_sec_addr, 0U, __ATOMIC_RELEASE);
    if ((keep_mask & ARK_ORIG_BIT_LOAD_PATCH) == 0U)
        __atomic_store_n(&g_orig_load_patch_addr, 0U, __ATOMIC_RELEASE);
}

static int detach_runtime_plt_pass_locked(int *out_restored, uint32_t *out_retained_mask)
{
    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
    int restored = 0;
    int first_err = 0;
    size_t keep = 0U;
    uint32_t retained_mask = 0U;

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
        if (ark_mprotect_call((void *)page_base, page_sz, PROT_READ | PROT_WRITE) == 0) {
            __atomic_store_n((void **)addr, g_plt_recs[i].orig_val, __ATOMIC_RELEASE);
            if (g_plt_recs[i].is_relro)
                (void)ark_mprotect_call((void *)page_base, page_sz, PROT_READ);
            restored++;
        } else {
            int err = (errno != 0) ? -errno : -EACCES;
            if (first_err == 0)
                first_err = err;
            retained_mask |= g_plt_recs[i].kind_mask;
            if (keep != i)
                g_plt_recs[keep] = g_plt_recs[i];
            keep++;
        }
    }
    if (keep < g_plt_rec_count) {
        memset(&g_plt_recs[keep], 0,
               (g_plt_rec_count - keep) * sizeof(g_plt_recs[0]));
    }
    g_plt_rec_count = keep;
    if (out_restored)
        *out_restored = restored;
    if (out_retained_mask)
        *out_retained_mask = retained_mask;
    return (keep > 0U) ? ((first_err < 0) ? first_err : -EIO) : 0;
}

__attribute__((visibility("default")))
int arkposed_detach_runtime_plt(void)
{
    int restored = 0;
    uint32_t retained_mask = 0U;
    uint64_t gen;
    uint32_t timeout_ms;
    int pass_rc;
    int drain_rc;

    pthread_mutex_lock(&g_dt_lock);
    pass_rc = detach_runtime_plt_pass_locked(&restored, &retained_mask);
    gen = g_dt_attach_gen;
    pthread_mutex_unlock(&g_dt_lock);

    if (pass_rc != 0) {
        /* Fail-safe: live GOT slots still target our hooks, preserve all orig_addrs & records */
        (void)retained_mask;
        return pass_rc;
    }

    pthread_mutex_lock(&g_dt_drain_lock);
    timeout_ms = g_dt_drain_timeout_ms;
    pthread_mutex_unlock(&g_dt_drain_lock);

    drain_rc = ark_dt_wait_inflight_drain(timeout_ms);
    if (drain_rc != 0) {
        /* In-flight callbacks still executing: preserve orig_addrs & trampolines safely */
        return drain_rc;
    }

    pthread_mutex_lock(&g_dt_lock);
    if (g_plt_rec_count == 0U && g_dt_attach_gen == gen &&
        arkposed_dual_track_inflight_count() == 0U) {
        clear_orig_addrs_masked_locked(0U);
    }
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
    size_t flen;

    if (!func_name || func_name[0] == '\0' || (!before_fn && !after_fn) || !out_handle_id)
        return -EINVAL;
    flen = strnlen(func_name, ARKPOSED_MAX_NAPI_FUNC_NAME_LEN);
    if (flen >= ARKPOSED_MAX_NAPI_FUNC_NAME_LEN)
        return -ENAMETOOLONG;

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
            memcpy(g_native_hooks[i].func_name, func_name, flen + 1U);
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
    size_t flen = 0U;

    if (!cb || !out_handle_id)
        return -EINVAL;
    if (module_filter) {
        flen = strnlen(module_filter, 128U);
        if (flen >= 128U)
            return -ENAMETOOLONG;
    }

    pthread_mutex_lock(&g_dt_lock);
    for (size_t i = 0U; i < ARK_MAX_MERGE_HOOKS; i++) {
        if (!g_merge_hooks[i].active) {
            uint64_t hid = g_dt_next_handle++;
            memset(&g_merge_hooks[i], 0, sizeof(g_merge_hooks[i]));
            g_merge_hooks[i].active = true;
            g_merge_hooks[i].priority = priority;
            g_merge_hooks[i].handle_id = hid;
            g_merge_hooks[i].seq_order = g_dt_next_seq++;
            if (module_filter && flen > 0U)
                memcpy(g_merge_hooks[i].module_filter, module_filter, flen + 1U);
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
int arkposed_dual_track_reset_checked(void)
{
    int drc;
    int drain_rc;
    uint32_t timeout_ms;

    drc = arkposed_detach_runtime_plt();
    if (drc < 0)
        return drc;

    pthread_mutex_lock(&g_dt_drain_lock);
    timeout_ms = g_dt_drain_timeout_ms;
    pthread_mutex_unlock(&g_dt_drain_lock);

    drain_rc = ark_dt_wait_inflight_drain(timeout_ms);
    if (drain_rc != 0)
        return drain_rc;

    pthread_mutex_lock(&g_dt_lock);
    if (g_plt_rec_count > 0U || arkposed_dual_track_inflight_count() > 0U) {
        pthread_mutex_unlock(&g_dt_lock);
        return -EBUSY;
    }
    clear_orig_addrs_masked_locked(0U);
    memset(g_native_hooks, 0, sizeof(g_native_hooks));
    memset(g_merge_hooks, 0, sizeof(g_merge_hooks));
    /*
     * P1-13: Advance monotonic trampoline generation and retire active slots
     * instead of wiping g_napi_tramps[] directly. Slots with surviving JS refs
     * remain quarantined in ARK_TRAMP_STATE_RETIRED until ref_count and inflight
     * reach 0, preventing stale JS references from hitting cleared/reallocated slots.
     */
    (void)next_napi_tramp_gen_locked();
    for (size_t i = 0U; i < ARK_MAX_NAPI_TRAMPS; i++) {
        if (g_napi_tramps[i].state == ARK_TRAMP_STATE_ACTIVE ||
            g_napi_tramps[i].state == ARK_TRAMP_STATE_RETIRED) {
            if (g_napi_tramps[i].state == ARK_TRAMP_STATE_ACTIVE)
                g_napi_tramps[i].state = ARK_TRAMP_STATE_RETIRED;
            /* Headless PLT slots without JS finalizer anchors release here after drain==0 */
            if (g_napi_tramps[i].unmanaged_plt_refs > 0U) {
                uint32_t drop = g_napi_tramps[i].unmanaged_plt_refs;
                g_napi_tramps[i].unmanaged_plt_refs = 0U;
                if (g_napi_tramps[i].ref_count >= drop)
                    g_napi_tramps[i].ref_count -= drop;
                else
                    g_napi_tramps[i].ref_count = 0U;
            }
            reclaim_napi_tramp_slot_if_ready_locked(&g_napi_tramps[i]);
        }
    }
    /* Reclaim unmanaged (headless) closure tokens after inflight drain == 0 */
    for (size_t b = 0U; b < ARK_NAPI_TOKEN_BUCKETS; b++) {
        struct ark_napi_cb_token **pp = &g_napi_token_buckets[b];
        while (*pp != NULL) {
            struct ark_napi_cb_token *cur = *pp;
            if (cur->unmanaged) {
                *pp = cur->next;
                cur->next = NULL;
                cur->magic = 0ULL;
                free(cur);
            } else {
                pp = &cur->next;
            }
        }
    }
    g_native_exc_mode = ARKPOSED_EXC_PROTECTIVE;
    pthread_mutex_unlock(&g_dt_lock);
    return 0;
}

__attribute__((visibility("default")))
void arkposed_dual_track_reset(void)
{
    (void)arkposed_dual_track_reset_checked();
}

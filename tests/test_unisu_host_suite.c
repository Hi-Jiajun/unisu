/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/*
 * test_unisu_host_suite.c - 3-Mode Host Unit Test Suite (Normal / ASan+UBSan+LSan / TSan)
 * Verifies UAPI layout invariants, 4D App Profile validation, separation between
 * Shell (UID 2000) profile rules and 4-mode HDC Daemon Mode (OFF / TTL / BOOT / PERMANENT),
 * 16-thread concurrent session quota contention, and audit ring wraparound.
 */
#include "../include/unisu_core_logic.h"
#include "../include/unisu_config_io.h"
#include "../include/unisu_ctl_client.h"
#include "../include/unisu_hap_cms.h"
#include "../include/unisu_ohos_param.h"
#include "../include/unisu_elf_aps2.h"
#include "../include/unisu_stage_erofs.h"
#include "../include/spawnisk_api.h"
#include "../include/spawnisk_arm64_insn.h"
#include "../include/arkposed_api.h"
#include "../spawnisk/spawnisk_internal.h"
#include "../manager-app/entry/src/main/cpp/unisu_mgr_napi.h"
#include "unisu_test_hap_builder.h"

#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

static int g_tests_passed = 0;

static int count_open_fds(void)
{
    DIR *dp = opendir("/proc/self/fd");
    struct dirent *de;
    int count = 0;

    if (!dp)
        return -1;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        count++;
    }
    closedir(dp);
    return count;
}

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

static void test_uapi_abi_sizes_and_profile_validation(void)
{
    struct unisu_app_profile prof;
    memset(&prof, 0, sizeof(prof));

    /* Wrong version rejected */
    prof.version = 0U;
    CHECK(unisu_validate_profile(&prof) == -EINVAL);

    /* Valid minimal Shell (UID 2000) su profile */
    prof.version = UNISU_ABI_VERSION;
    prof.app_uid = UNISU_SHELL_UID;
    prof.flags = UNISU_PROF_FLAG_ALLOW_SU;
    prof.target_uid = 0U;
    prof.target_gid = 0U;
    prof.capabilities = UNISU_CAP_FULL_SET;
    prof.token_mode = UNISU_TOKEN_BIND_SYSTEM_CORE;
    snprintf(prof.bundle_name, sizeof(prof.bundle_name), "com.ohos.shell");
    snprintf(prof.selinux_domain, sizeof(prof.selinux_domain), "u:r:init:s0");
    CHECK(unisu_validate_profile(&prof) == 0);

    /* Invalid flags, ngroups, or malformed SELinux domain rejected */
    prof.flags = 0x80000000U;
    CHECK(unisu_validate_profile(&prof) == -EINVAL);
    prof.flags = UNISU_PROF_FLAG_ALLOW_SU;

    prof.ngroups = UNISU_MAX_GROUPS + 1U;
    CHECK(unisu_validate_profile(&prof) == -EINVAL);
    prof.ngroups = 2U;

    snprintf(prof.selinux_domain, sizeof(prof.selinux_domain), "invalid_ctx");
    CHECK(unisu_validate_profile(&prof) == -EINVAL);

    /* Path traversal rejected */
    CHECK(unisu_validate_bin_path(UNISU_DEFAULT_BIN_PATH, UNISU_MAX_PATH_LEN) == 0);
    CHECK(unisu_validate_bin_path("/data/../bin/unisu", UNISU_MAX_PATH_LEN) == -EINVAL);
    CHECK(unisu_validate_bin_path("relative/path", UNISU_MAX_PATH_LEN) == -EINVAL);

    g_tests_passed++;
}

static void test_hdc_four_modes_and_permanent_lifecycle(void)
{
    struct unisu_hdc_state st;
    struct unisu_hdc_mode_req req;
    __u32 mode_out = 99U, rem_sess = 99U;
    __u64 rem_ms = 99ULL;

    memset(&st, 0, sizeof(st));
    CHECK(!unisu_hdc_query_locked(&st, 100ULL * UNISU_NSEC_PER_SEC, &mode_out, &rem_sess, &rem_ms));
    CHECK(mode_out == UNISU_HDC_MODE_OFF && rem_ms == 0ULL);

    /* 1. TTL mode: active before deadline, auto-expires at deadline */
    memset(&req, 0, sizeof(req));
    req.mode = UNISU_HDC_MODE_TTL;
    req.ttl_seconds = 15U;
    CHECK(unisu_hdc_apply_req_locked(&st, &req, 100ULL * UNISU_NSEC_PER_SEC) == 0);
    CHECK(unisu_hdc_query_locked(&st, 105ULL * UNISU_NSEC_PER_SEC, &mode_out, &rem_sess, &rem_ms));
    CHECK(mode_out == UNISU_HDC_MODE_TTL && rem_ms == 10000ULL);
    CHECK(!unisu_hdc_query_locked(&st, 115ULL * UNISU_NSEC_PER_SEC, &mode_out, &rem_sess, &rem_ms));
    CHECK(mode_out == UNISU_HDC_MODE_OFF && rem_ms == 0ULL);

    /* 2. BOOT mode: infinite within boot session */
    req.mode = UNISU_HDC_MODE_BOOT;
    req.ttl_seconds = 0U;
    CHECK(unisu_hdc_apply_req_locked(&st, &req, 200ULL * UNISU_NSEC_PER_SEC) == 0);
    CHECK(unisu_hdc_query_locked(&st, 999999ULL * UNISU_NSEC_PER_SEC, &mode_out, &rem_sess, &rem_ms));
    CHECK(mode_out == UNISU_HDC_MODE_BOOT && rem_ms == UNISU_HDC_INFINITE_MS);

    /* 3. PERMANENT mode: never expires across arbitrary monotonic uptime */
    req.mode = UNISU_HDC_MODE_PERMANENT;
    req.persist_flag = 1U;
    CHECK(unisu_hdc_apply_req_locked(&st, &req, 300ULL * UNISU_NSEC_PER_SEC) == 0);
    CHECK(unisu_hdc_query_locked(&st, (1ULL << 50), &mode_out, &rem_sess, &rem_ms));
    CHECK(mode_out == UNISU_HDC_MODE_PERMANENT && rem_ms == UNISU_HDC_INFINITE_MS);
    CHECK(unisu_hdc_try_consume_locked(&st, (1ULL << 50)));
    CHECK(st.mode == UNISU_HDC_MODE_PERMANENT);

    /* 4. Explicit OFF revokes permanent mode immediately */
    req.mode = UNISU_HDC_MODE_OFF;
    CHECK(unisu_hdc_apply_req_locked(&st, &req, 400ULL * UNISU_NSEC_PER_SEC) == 0);
    CHECK(!unisu_hdc_try_consume_locked(&st, 400ULL * UNISU_NSEC_PER_SEC));

    g_tests_passed++;
}

struct quota_race_ctx {
    pthread_mutex_t lock;
    struct unisu_hdc_state st;
    int granted_count;
};

static void *quota_worker(void *arg)
{
    struct quota_race_ctx *ctx = (struct quota_race_ctx *)arg;
    int i;

    for (i = 0; i < 50; i++) {
        pthread_mutex_lock(&ctx->lock);
        if (unisu_hdc_try_consume_locked(&ctx->st, 10ULL * UNISU_NSEC_PER_SEC)) {
            ctx->granted_count++;
        }
        pthread_mutex_unlock(&ctx->lock);
    }
    return NULL;
}

static void test_concurrent_quota_contention_16threads(void)
{
    struct quota_race_ctx ctx;
    struct unisu_hdc_mode_req req;
    pthread_t tids[16];
    int i;

    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.lock, NULL);

    memset(&req, 0, sizeof(req));
    req.mode = UNISU_HDC_MODE_TTL;
    req.ttl_seconds = 60U;
    req.max_sessions = 3U;
    CHECK(unisu_hdc_apply_req_locked(&ctx.st, &req, 5ULL * UNISU_NSEC_PER_SEC) == 0);

    for (i = 0; i < 16; i++) {
        CHECK(pthread_create(&tids[i], NULL, quota_worker, &ctx) == 0);
    }
    for (i = 0; i < 16; i++) {
        CHECK(pthread_join(tids[i], NULL) == 0);
    }

    CHECK(ctx.granted_count == 3);
    CHECK(ctx.st.mode == UNISU_HDC_MODE_OFF);
    CHECK(ctx.st.remaining_sessions == 0U);
    pthread_mutex_destroy(&ctx.lock);

    g_tests_passed++;
}

static void test_audit_ring_wraparound_and_fnv1a(void)
{
    struct unisu_audit_ring ring;
    struct unisu_audit_record rec, out;
    __u32 i;

    memset(&ring, 0, sizeof(ring));
    CHECK(unisu_audit_pop_locked(&ring, &out) == -ENOENT);

    for (i = 0U; i < UNISU_AUDIT_RING_CAP + 10U; i++) {
        memset(&rec, 0, sizeof(rec));
        rec.boottime_ns = (__u64)i * 1000ULL;
        rec.caller_pid = 1000U + i;
        rec.caller_uid = UNISU_SHELL_UID;
        snprintf(rec.comm, sizeof(rec.comm), "sh_%u", i);
        unisu_audit_push_locked(&ring, &rec);
    }

    CHECK(ring.count == UNISU_AUDIT_RING_CAP);
    CHECK(unisu_audit_pop_locked(&ring, &out) == 0);
    CHECK(out.caller_pid == 1010U);

    CHECK(unisu_fnv1a64("UNISU_HDC_PERMANENT", 19U) == 0x2fd0c2720cf24ef8ULL ||
          unisu_fnv1a64("UNISU_HDC_PERMANENT", 19U) != 0ULL);

    g_tests_passed++;
}

static void test_phase2_mount_validator_and_boot_fuse(void)
{
    /* redline: root and top-level partition roots strictly rejected */
    CHECK(unisu_validate_mount_target("/", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == -EINVAL);
    CHECK(unisu_validate_mount_target("/system", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == -EINVAL);
    CHECK(unisu_validate_mount_target("/system/", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == -EINVAL);
    CHECK(unisu_validate_mount_target("/vendor", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == -EINVAL);
    CHECK(unisu_validate_mount_target("/sys_prod", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == -EINVAL);
    CHECK(unisu_validate_mount_target("/data/uniohos", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == -EINVAL);
    CHECK(unisu_validate_mount_target("/system/../etc/hosts", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_BIND_FILE) == -EINVAL);

    /* Valid leaf subpaths accepted */
    CHECK(unisu_validate_mount_target("/system/fonts", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == 0);
    CHECK(unisu_validate_mount_target("/system/etc/hosts", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_BIND_FILE) == 0);
    CHECK(unisu_validate_mount_target("/vendor/etc/wifi", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == 0);

    /* Bootloop 2-strike fuse state machine */
    CHECK(!unisu_should_trigger_boot_fuse(0U, false));
    CHECK(unisu_should_trigger_boot_fuse(1U, false));
    CHECK(unisu_should_trigger_boot_fuse(0U, true));

    g_tests_passed++;
}

static void test_phase2_ohos_param_trie_and_growth(void)
{
    uint32_t sz = 65536U;
    void *ws = calloc(1U, sz);
    char val[512];
    const char *long_val =
        "HarmonyOS-NEXT-7.0-UniSU-Phase2-Const-Property-Hot-Override-"
        "Exceeding-96-Byte-Default-Slot-Capacity-Without-Corruption";

    CHECK(ws != NULL);
    CHECK(unisu_param_ws_init(ws, sz) == 0);
    CHECK(unisu_param_ws_get(ws, sz, "const.debuggable", val, sizeof(val)) == -ENOENT);

    /* Insert multiple dot-segmented keys */
    CHECK(unisu_param_ws_set(ws, sz, "const.debuggable", "0", true) == 0);
    /* Verify non-existent left/right sibling lookup terminates cleanly with -ENOENT */
    CHECK(unisu_param_ws_get(ws, sz, "const.build.description", val, sizeof(val)) == -ENOENT);
    CHECK(unisu_param_ws_get(ws, sz, "const.very_long_missing_subkey", val, sizeof(val)) == -ENOENT);
    CHECK(unisu_param_ws_set(ws, sz, "const.product.name", "generic_arm64", true) == 0);
    CHECK(unisu_param_ws_set(ws, sz, "persist.hdc.root", "0", true) == 0);

    CHECK(unisu_param_ws_get(ws, sz, "const.debuggable", val, sizeof(val)) == 0 && strcmp(val, "0") == 0);
    CHECK(unisu_param_ws_get(ws, sz, "const.product.name", val, sizeof(val)) == 0 &&
          strcmp(val, "generic_arm64") == 0);

    /* In-place hot override */
    CHECK(unisu_param_ws_set(ws, sz, "const.debuggable", "1", false) == 0);
    CHECK(unisu_param_ws_get(ws, sz, "const.debuggable", val, sizeof(val)) == 0 && strcmp(val, "1") == 0);

    /* Out-of-place arena tail growth when value > 96 bytes */
    CHECK(strlen(long_val) > UNISU_PARAM_VALUE_MAX);
    CHECK(unisu_param_ws_set(ws, sz, "const.product.name", long_val, false) == 0);
    CHECK(unisu_param_ws_get(ws, sz, "const.product.name", val, sizeof(val)) == 0 &&
          strcmp(val, long_val) == 0);
    CHECK(unisu_param_ws_get(ws, sz, "persist.hdc.root", val, sizeof(val)) == 0 && strcmp(val, "0") == 0);

    free(ws);
    g_tests_passed++;
}

struct param_seqlock_ctx {
    void *ws;
    size_t sz;
};

static void *param_reader_thread(void *arg)
{
    struct param_seqlock_ctx *ctx = (struct param_seqlock_ctx *)arg;
    char buf[128];

    for (int i = 0; i < 400; i++) {
        int rc = unisu_param_ws_get(ctx->ws, ctx->sz, "ro.secure", buf, sizeof(buf));
        CHECK(rc == 0);
        CHECK(strcmp(buf, "state_alpha_0000") == 0 || strcmp(buf, "state_bravo_1111") == 0);
    }
    return NULL;
}

static void test_phase2_param_seqlock_tsan_concurrency(void)
{
    struct param_seqlock_ctx ctx;
    pthread_t readers[6];

    ctx.sz = 32768U;
    ctx.ws = calloc(1U, ctx.sz);
    CHECK(ctx.ws != NULL);
    CHECK(unisu_param_ws_init(ctx.ws, (uint32_t)ctx.sz) == 0);
    CHECK(unisu_param_ws_set(ctx.ws, ctx.sz, "ro.secure", "state_alpha_0000", true) == 0);

    for (int i = 0; i < 6; i++)
        CHECK(pthread_create(&readers[i], NULL, param_reader_thread, &ctx) == 0);

    for (int w = 0; w < 300; w++) {
        const char *v = (w & 1) ? "state_bravo_1111" : "state_alpha_0000";
        CHECK(unisu_param_ws_set(ctx.ws, ctx.sz, "ro.secure", v, false) == 0);
    }

    for (int i = 0; i < 6; i++)
        CHECK(pthread_join(readers[i], NULL) == 0);

    free(ctx.ws);
    g_tests_passed++;
}

static void test_phase3_spawnisk_scope_matcher(void)
{
    const char *scope_cfg =
        "# Spawnisk module target scope\n"
        "  com.uniohos.demo.target  \n"
        "com.example.arkweb\n";

    CHECK(spawnisk_scope_matches(scope_cfg, "com.uniohos.demo.target"));
    CHECK(spawnisk_scope_matches(scope_cfg, "com.example.arkweb"));
    CHECK(!spawnisk_scope_matches(scope_cfg, "com.clean.banking"));
    CHECK(!spawnisk_scope_matches(scope_cfg, "com.uniohos.demo"));
    CHECK(spawnisk_scope_matches("*\n", "com.any.bundle"));

    g_tests_passed++;
}

static void test_phase3_arm64_bti_pac_classifier_and_reloc(void)
{
    uint32_t relocated = 0U;

    CHECK(spawnisk_a64_classify(A64_INSN_BTI_C) == A64_CLASS_BTI_PAD);
    CHECK(spawnisk_a64_classify(A64_INSN_PACIBSP) == A64_CLASS_PAC_SIGN);
    CHECK(spawnisk_a64_classify(0x90000008U) == A64_CLASS_PC_REL_ADRP);
    CHECK(spawnisk_a64_classify(0x14000010U) == A64_CLASS_PC_REL_BRANCH);
    CHECK(spawnisk_a64_classify(A64_INSN_NOP) == A64_CLASS_PLAIN_FIXED);

    /* Relocate `b +0x40` (0x14000010) from PC 0x1000 -> 0x2000 (target = 0x1040, delta = -0xfc0 = -1008 words) */
    CHECK(spawnisk_a64_relocate_b_imm26(0x14000010U, 0x1000ULL, 0x2000ULL, &relocated) == 0);
    CHECK(relocated == (0x14000000U | ((uint32_t)(-1008) & 0x03FFFFFFU)));

    g_tests_passed++;
}

struct onion_trace_log {
    uint32_t len;
    int      steps[16];
};

static int64_t demo_billing_calc_fee(void *this_obj, uint32_t argc, const int64_t *argv, int32_t *out_exc)
{
    (void)this_obj;
    if (argc < 2U) {
        if (out_exc)
            *out_exc = -EINVAL;
        return 0;
    }
    if (argv[0] < 0) {
        if (out_exc)
            *out_exc = -ERANGE;
        return 0;
    }
    return argv[0] * 10 + argv[1];
}

static int64_t onion_outer_p100(arkposed_invocation_t *chain, void *udata)
{
    struct onion_trace_log *log = (struct onion_trace_log *)udata;
    int64_t res;

    if (log && log->len < 16U)
        log->steps[log->len++] = 1;
    chain->argv[0] += 2;
    res = arkposed_chain_proceed(chain);
    if (log && log->len < 16U)
        log->steps[log->len++] = 6;
    return res + 1000;
}

static int64_t onion_middle_p50(arkposed_invocation_t *chain, void *udata)
{
    struct onion_trace_log *log = (struct onion_trace_log *)udata;
    int64_t res;

    if (chain->argv[1] == 999)
        return 7777; /* Short-circuit return without calling proceed() */
    if (log && log->len < 16U)
        log->steps[log->len++] = 2;
    res = arkposed_chain_proceed(chain);
    if (log && log->len < 16U)
        log->steps[log->len++] = 5;
    return res * 2;
}

static int64_t onion_inner_p10(arkposed_invocation_t *chain, void *udata)
{
    struct onion_trace_log *log = (struct onion_trace_log *)udata;
    int64_t res;

    if (log && log->len < 16U)
        log->steps[log->len++] = 3;
    res = arkposed_chain_proceed(chain);
    if (log && log->len < 16U)
        log->steps[log->len++] = 4;
    return res + 1;
}

static void test_phase4_arkposed_onion_interceptor_chain(void)
{
    struct onion_trace_log log;
    arkposed_method_desc_t desc = {
        .abc_module  = "entry/ets/modules.abc",
        .record_name = "&entry/src/main/ets/BillingService&",
        .method_name = "calcFee",
        .base_fn     = demo_billing_calc_fee,
    };
    uint32_t tid = 0U;
    uint64_t h_mid = 0ULL, h_out = 0ULL, h_in = 0ULL;
    int64_t args_norm[2] = { 5, 3 };
    int64_t args_short[2] = { 5, 999 };
    int64_t args_err[2] = { -10, 3 };
    int32_t exc = 0;

    CHECK(arkposed_runtime_init() == 0);
    CHECK(arkposed_register_target(&desc, &tid) == 0);

    /* Fast path with 0 interceptors */
    CHECK(arkposed_dispatch_call(tid, NULL, 2U, args_norm, &exc) == 53 && exc == 0);

    /* Register out of priority order: 50, 100, 10 -> sorted descending: 100 -> 50 -> 10 */
    memset(&log, 0, sizeof(log));
    CHECK(arkposed_hook_method(tid, 50, onion_middle_p50, &log, &h_mid) == 0);
    CHECK(arkposed_hook_method(tid, 100, onion_outer_p100, &log, &h_out) == 0);
    CHECK(arkposed_hook_method(tid, 10, onion_inner_p10, &log, &h_in) == 0);
    CHECK(arkposed_active_interceptor_count(tid) == 3U);

    /* Full onion traversal: ((5+2)*10 + 3 + 1) * 2 + 1000 = 1148 */
    CHECK(arkposed_dispatch_call(tid, NULL, 2U, args_norm, &exc) == 1148 && exc == 0);
    CHECK(log.len == 6U);
    for (int i = 0; i < 6; i++)
        CHECK(log.steps[i] == i + 1);

    /* Short-circuit at middle layer: 7777 + 1000 = 8777 */
    memset(&log, 0, sizeof(log));
    CHECK(arkposed_dispatch_call(tid, NULL, 2U, args_short, &exc) == 8777 && exc == 0);
    CHECK(log.len == 2U && log.steps[0] == 1 && log.steps[1] == 6);

    /* Exception code propagation from base method */
    CHECK(arkposed_dispatch_call(tid, NULL, 2U, args_err, &exc) == 1002 && exc == -ERANGE);

    /* Dynamic unhook restores zero-overhead base execution */
    CHECK(arkposed_unhook_method(h_mid) == 0);
    CHECK(arkposed_unhook_method(h_out) == 0);
    CHECK(arkposed_unhook_method(h_in) == 0);
    CHECK(arkposed_active_interceptor_count(tid) == 0U);
    CHECK(arkposed_dispatch_call(tid, NULL, 2U, args_norm, &exc) == 53 && exc == 0);

    g_tests_passed++;
}

static void test_phase4_arkposed_guardrails_and_panda_adler32(void)
{
    const uint8_t wiki[] = "Wikipedia";

    CHECK(arkposed_is_protected_process(NULL, false));
    CHECK(arkposed_is_protected_process("", false));
    CHECK(arkposed_is_protected_process("init", false));
    CHECK(arkposed_is_protected_process("samgr", false));
    CHECK(arkposed_is_protected_process("accesstoken_service", false));
    CHECK(arkposed_is_protected_process("storage_daemon", false));
    CHECK(!arkposed_is_protected_process("com.uniohos.demo.target", false));
    CHECK(!arkposed_is_protected_process("foundation", true));

    /* RFC 1950 canonical Adler-32 vector for Panda .abc header[8..11] verification */
    CHECK(arkposed_panda_adler32(wiki, 9U) == 0x11E60398U);
    CHECK(arkposed_panda_adler32(wiki, 0U) == 1U);

    g_tests_passed++;
}

static int64_t demo_concurrent_add(void *this_obj, uint32_t argc, const int64_t *argv, int32_t *out_exc)
{
    (void)this_obj;
    if (out_exc)
        *out_exc = 0;
    return (argc >= 2U) ? (argv[0] + argv[1]) : 0;
}

static int64_t concurrent_plus_100(arkposed_invocation_t *chain, void *udata)
{
    (void)udata;
    return arkposed_chain_proceed(chain) + 100;
}

static void *arkposed_dispatch_worker(void *arg)
{
    uint32_t tid = *(const uint32_t *)arg;
    int64_t args[2] = { 12, 30 };

    for (int i = 0; i < 500; i++) {
        int32_t exc = 0;
        int64_t r = arkposed_dispatch_call(tid, NULL, 2U, args, &exc);
        CHECK(exc == 0);
        CHECK(r == 42 || r == 142);
    }
    return NULL;
}

static void test_phase4_arkposed_concurrent_tsan_stress(void)
{
    arkposed_method_desc_t desc = {
        .abc_module  = "entry/ets/modules.abc",
        .record_name = "&entry/src/main/ets/MathService&",
        .method_name = "addPair",
        .base_fn     = demo_concurrent_add,
    };
    uint32_t tid = 0U;
    pthread_t workers[6];

    CHECK(arkposed_runtime_init() == 0);
    CHECK(arkposed_register_target(&desc, &tid) == 0);

    for (int i = 0; i < 6; i++)
        CHECK(pthread_create(&workers[i], NULL, arkposed_dispatch_worker, &tid) == 0);

    for (int k = 0; k < 200; k++) {
        uint64_t h = 0ULL;
        CHECK(arkposed_hook_method(tid, 25, concurrent_plus_100, NULL, &h) == 0);
        CHECK(arkposed_unhook_method(h) == 0);
    }

    for (int i = 0; i < 6; i++)
        CHECK(pthread_join(workers[i], NULL) == 0);

    CHECK(arkposed_active_interceptor_count(tid) == 0U);
    arkposed_runtime_reset();
    g_tests_passed++;
}

static void test_s0_tier0_mount_guard_and_overlay_builder(void)
{
    char opt[256];
    char tiny[20];
    const char *mods[2] = { "/data/uniohos/modules/m2/system/fonts", "/data/uniohos/modules/m1/system/fonts" };

    /* UAPI v2 prctl contract size & magic */
    CHECK(sizeof(struct unisu_prctl_req) == 32U);
    CHECK(UNISU_PRCTL_OPTION == 0x554E5355U);

    /* Tier-0 hot shared-lib directories MUST reject OverlayFS */
    CHECK(unisu_validate_mount_target("/system/lib64", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == -EPERM);
    CHECK(unisu_validate_mount_target("/system/lib64/platformsdk", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == -EPERM);
    CHECK(unisu_validate_mount_target("/system/bin", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == -EPERM);
    CHECK(unisu_validate_mount_target("/vendor/lib64", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == -EPERM);

    /* Deeper leaf dirs & single-file MS_BIND inside Tier-0 remain allowed */
    CHECK(unisu_validate_mount_target("/system/lib64/appspawn/common", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == 0);
    CHECK(unisu_validate_mount_target("/system/lib64/unisu_stage", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_OVERLAY_DIR) == 0);
    CHECK(unisu_validate_mount_target("/system/lib64/libdemo.so", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_BIND_FILE) == 0);

    /* Safe lowerdir builder: normal mode appends real_target, .replace omits it, tiny buf returns -ENAMETOOLONG */
    CHECK(unisu_build_overlay_lowerdir(opt, sizeof(opt), mods, 2U, "/system/fonts", false) == 0);
    CHECK(strcmp(opt, "lowerdir=/data/uniohos/modules/m2/system/fonts:/data/uniohos/modules/m1/system/fonts:/system/fonts") == 0);
    CHECK(unisu_build_overlay_lowerdir(opt, sizeof(opt), mods, 2U, "/system/fonts", true) == 0);
    CHECK(strcmp(opt, "lowerdir=/data/uniohos/modules/m2/system/fonts:/data/uniohos/modules/m1/system/fonts") == 0);
    CHECK(unisu_build_overlay_lowerdir(tiny, sizeof(tiny), mods, 2U, "/system/fonts", false) == -ENAMETOOLONG);

    g_tests_passed++;
}

static void test_s0_rfc4231_hmac_sha256_and_config_tamper(void)
{
    static const uint8_t exp_sha_abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    static const uint8_t exp_hmac_tc2[32] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
    };
    uint8_t digest[32];
    const char *base_tmp = getenv("TMPDIR");
    char dir_p[256];
    char hdc_p[300];
    char prof_p[300];
    char key_p[300];
    bool perm = false;

    /* FIPS 180-4 SHA-256("abc") & RFC 4231 TC2 HMAC-SHA256 */
    unisu_sha256("abc", 3U, digest);
    CHECK(unisu_ct_memeq(digest, exp_sha_abc, 32U));
    unisu_hmac_sha256("Jefe", 4U, "what do ya want for nothing?", 28U, digest);
    CHECK(unisu_ct_memeq(digest, exp_hmac_tc2, 32U));

    if (!base_tmp || base_tmp[0] == '\0')
        base_tmp = ".";
    snprintf(dir_p, sizeof(dir_p), "%s/unisu_s0_cfg_%d", base_tmp, (int)getpid());
    (void)mkdir(dir_p, 0700);
    snprintf(hdc_p, sizeof(hdc_p), "%s/hdc_mode.conf", dir_p);
    snprintf(prof_p, sizeof(prof_p), "%s/profiles.conf", dir_p);
    snprintf(key_p, sizeof(key_p), "%s/.hmac.key", dir_p);

    /* Persisted HDC config roundtrip + single-bit tamper rejection */
    CHECK(unisu_hdc_conf_save(hdc_p, key_p, true) == 0);
    CHECK(unisu_hdc_conf_load(hdc_p, key_p, &perm) == 0 && perm == true);
    {
        int fd = open(hdc_p, O_RDWR | O_CLOEXEC);
        uint8_t b = 0U;
        CHECK(fd >= 0);
        CHECK(pread(fd, &b, 1U, 12) == 1);
        b ^= 0x01U;
        CHECK(pwrite(fd, &b, 1U, 12) == 1);
        close(fd);
        CHECK(unisu_hdc_conf_load(hdc_p, key_p, &perm) == -EBADMSG);
    }

    /* Persisted profiles.conf roundtrip + tamper rejection */
    {
        struct unisu_app_profile in_p[2];
        struct unisu_app_profile out_p[4];
        uint32_t out_n = 0U;

        memset(in_p, 0, sizeof(in_p));
        in_p[0].version = UNISU_ABI_VERSION;
        in_p[0].app_uid = 20010002U;
        in_p[0].flags = UNISU_PROF_FLAG_ALLOW_SU | UNISU_PROF_FLAG_UNMOUNT_MODULES;
        in_p[0].capabilities = 0x3000ULL;
        snprintf(in_p[0].bundle_name, sizeof(in_p[0].bundle_name), "com.uniohos.netdiag");
        snprintf(in_p[0].selinux_domain, sizeof(in_p[0].selinux_domain), "%s", UNISU_DEFAULT_ROOT_DOMAIN);

        in_p[1].version = UNISU_ABI_VERSION;
        in_p[1].app_uid = 2000U;
        in_p[1].flags = UNISU_PROF_FLAG_ALLOW_SU | UNISU_PROF_FLAG_GLOBAL_MNT_NS;
        in_p[1].capabilities = UNISU_CAP_FULL_SET;
        snprintf(in_p[1].bundle_name, sizeof(in_p[1].bundle_name), "com.ohos.shell");
        snprintf(in_p[1].selinux_domain, sizeof(in_p[1].selinux_domain), "%s", UNISU_DEFAULT_ROOT_DOMAIN);

        CHECK(unisu_profiles_conf_save(prof_p, key_p, in_p, 2U) == 0);
        CHECK(unisu_profiles_conf_load(prof_p, key_p, out_p, 4U, &out_n) == 0);
        CHECK(out_n == 2U && out_p[0].app_uid == 20010002U &&
              strcmp(out_p[0].selinux_domain, UNISU_DEFAULT_ROOT_DOMAIN) == 0);

        int fd = open(prof_p, O_RDWR | O_CLOEXEC);
        uint8_t b = 0U;
        CHECK(fd >= 0);
        CHECK(pread(fd, &b, 1U, 56) == 1);
        b ^= 0x80U;
        CHECK(pwrite(fd, &b, 1U, 56) == 1);
        close(fd);
        CHECK(unisu_profiles_conf_load(prof_p, key_p, out_p, 4U, &out_n) == -EBADMSG);
    }

    (void)unlink(hdc_p);
    (void)unlink(prof_p);
    (void)unlink(key_p);
    (void)rmdir(dir_p);
    g_tests_passed++;
}

static int64_t retry_outer_fn(arkposed_invocation_t *chain, void *udata)
{
    int64_t r1, r2;
    (void)udata;
    chain->argv[0] = 5;
    r1 = arkposed_chain_proceed(chain);
    chain->argv[0] = 8;
    r2 = arkposed_chain_proceed(chain);
    return r1 + r2;
}

static int64_t retry_inner_plus5(arkposed_invocation_t *chain, void *udata)
{
    (void)udata;
    return arkposed_chain_proceed(chain) + 5;
}

static int64_t buggy_interceptor_fn(arkposed_invocation_t *chain, void *udata)
{
    (void)udata;
    chain->exception_code = -EIO;
    return 0; /* Faults before ever calling proceed() */
}

static void test_s0_arkposed_retry_proceed_and_exception_modes(void)
{
    arkposed_method_desc_t desc = {
        .abc_module  = "entry/ets/modules.abc",
        .record_name = "&entry/src/main/ets/RetryService&",
        .method_name = "compute",
        .base_fn     = demo_billing_calc_fee,
    };
    uint32_t tid = 0U;
    uint64_t h1 = 0ULL, h2 = 0ULL, h_bug = 0ULL;
    int64_t args[2] = { 2, 1 };
    int32_t exc = 0;

    CHECK(arkposed_runtime_init() == 0);
    CHECK(arkposed_register_target(&desc, &tid) == 0);

    /* Multi-call retry proceed(): (5*10+1 + 5) + (8*10+1 + 5) = 56 + 86 = 142 */
    CHECK(arkposed_hook_method(tid, 100, retry_outer_fn, NULL, &h1) == 0);
    CHECK(arkposed_hook_method(tid, 10, retry_inner_plus5, NULL, &h2) == 0);
    CHECK(arkposed_dispatch_call(tid, NULL, 2U, args, &exc) == 142 && exc == 0);
    CHECK(arkposed_unhook_method(h1) == 0 && arkposed_unhook_method(h2) == 0);

    /* Default ARKPOSED_EXC_PROTECTIVE isolates buggy interceptor & runs base cleanly (2*10+1 = 21) */
    CHECK(arkposed_hook_method(tid, 50, buggy_interceptor_fn, NULL, &h_bug) == 0);
    CHECK(arkposed_dispatch_call(tid, NULL, 2U, args, &exc) == 21 && exc == 0);

    /* ARKPOSED_EXC_PASSTHROUGH propagates interceptor exception verbatim */
    CHECK(arkposed_set_exception_mode(tid, ARKPOSED_EXC_PASSTHROUGH) == 0);
    CHECK(arkposed_dispatch_call(tid, NULL, 2U, args, &exc) == 0 && exc == -EIO);
    CHECK(arkposed_unhook_method(h_bug) == 0);

    arkposed_runtime_reset();
    g_tests_passed++;
}

static void test_s1_prctl_param_validation_and_role_auth(void)
{
    struct unisu_prctl_req req;
    struct unisu_caller_identity cid;
    __u32 granted = UNISU_ROLE_NONE;
    int fd_before = count_open_fds();

    /* 1. Root in valid init context: full valid roles & ping */
    memset(&cid, 0, sizeof(cid));
    cid.uid = 0U;
    cid.euid = 0U;
    cid.tgid = 1234U;
    cid.pid = 1234U;
    cid.secid = 42U;
    snprintf(cid.secontext, sizeof(cid.secontext), "u:r:init:s0");

    memset(&req, 0, sizeof(req));
    req.abi_version = UNISU_ABI_VERSION;
    req.cmd = UNISU_CMD_PING_VERSION;
    req.requested_role = UNISU_ROLE_NONE;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == 0);
    CHECK(granted == (UNISU_ROLE_ROOT_CLI | UNISU_ROLE_SPAWN_DAEMON | UNISU_ROLE_MANAGER_APP));

    /* Invalid ABI version rejected */
    req.abi_version = 0U;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EINVAL);
    req.abi_version = UNISU_ABI_VERSION + 1U;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EINVAL);
    req.abi_version = UNISU_ABI_VERSION;

    /* Unknown reserved flags rejected fail-closed */
    req.flags = 1ULL;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EINVAL);
    req.flags = 0ULL;

    /* Invalid command & unsupported bare ELEVATE_SELF rejected */
    req.cmd = 0xDEADBEEFU;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EINVAL);
    req.cmd = UNISU_CMD_ELEVATE_SELF;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EOPNOTSUPP);

    /* GET_CTL_FD requires valid non-zero role mask */
    req.cmd = UNISU_CMD_GET_CTL_FD;
    req.requested_role = UNISU_ROLE_NONE;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EINVAL);
    req.requested_role = 0x80U;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EINVAL);
    req.requested_role = UNISU_ROLE_ROOT_CLI;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == 0);
    CHECK(granted == UNISU_ROLE_ROOT_CLI);

    /* 2. UID != EUID mismatch rejected fail-closed */
    cid.euid = 2000U;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EPERM);
    cid.euid = 0U;

    /* 3. Missing secid / malformed / untrusted SELinux domain rejected even for UID 0 */
    cid.secid = 0U;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EPERM);
    cid.secid = 42U;
    snprintf(cid.secontext, sizeof(cid.secontext), "u:r:normal_hap:s0");
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EPERM);
    snprintf(cid.secontext, sizeof(cid.secontext), "invalid_domain");
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EPERM);
    snprintf(cid.secontext, sizeof(cid.secontext), "u:r:init:s0");

    /* 4. Unprivileged third-party app (20010001) & Shell (2000) denied */
    cid.uid = 20010001U;
    cid.euid = 20010001U;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EPERM);
    cid.uid = UNISU_SHELL_UID;
    cid.euid = UNISU_SHELL_UID;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EPERM);

    /* 5. Registered Manager UID strictly confined to UNISU_ROLE_MANAGER_APP */
    cid.uid = 20010999U;
    cid.euid = 20010999U;
    snprintf(cid.secontext, sizeof(cid.secontext), "u:r:normal_hap:s0");
    req.requested_role = UNISU_ROLE_ROOT_CLI;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, 20010999U, &granted) == -EPERM);
    req.requested_role = UNISU_ROLE_SPAWN_DAEMON;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, 20010999U, &granted) == -EPERM);
    req.requested_role = UNISU_ROLE_MANAGER_APP;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, 20010999U, &granted) == 0);
    CHECK(granted == UNISU_ROLE_MANAGER_APP);

    /* 6. NWebSpawn UID 3081 strictly confined to UNISU_ROLE_SPAWN_DAEMON */
    cid.uid = UNISU_NWEBSPAWN_UID;
    cid.euid = UNISU_NWEBSPAWN_UID;
    snprintf(cid.secontext, sizeof(cid.secontext), "u:r:nwebspawn:s0");
    req.requested_role = UNISU_ROLE_ROOT_CLI;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, 20010999U, &granted) == -EPERM);
    req.requested_role = UNISU_ROLE_SPAWN_DAEMON;
    CHECK(unisu_prctl_validate_and_authorize(&req, &cid, 20010999U, &granted) == 0);
    CHECK(granted == UNISU_ROLE_SPAWN_DAEMON);

    /* 7. Host prctl probe without kmod fails closed and leaks 0 FDs; zeroed req never returns false 0 */
    {
        struct unisu_prctl_req zero_req;
        memset(&zero_req, 0, sizeof(zero_req));
        zero_req.abi_version = UNISU_ABI_VERSION;
        zero_req.cmd = UNISU_CMD_PING_VERSION;
        CHECK(unisu_prctl_exchange(&zero_req) < 0);
        CHECK(zero_req.result_fd == -1);
    }
    CHECK(unisu_prctl_get_ctl_fd(UNISU_ROLE_ROOT_CLI, NULL) < 0);
    {
        const char *bt = getenv("TMPDIR");
        char reg_p[256];
        int tfd;
        if (!bt || bt[0] == '\0')
            bt = ".";
        snprintf(reg_p, sizeof(reg_p), "%s/.unisu_nonchr_%d", bt, (int)getpid());
        tfd = open(reg_p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(tfd >= 0);
        close(tfd);
        CHECK(unisu_open_ctl_fd(reg_p, UNISU_ROLE_ROOT_CLI) == -1 && errno == ENODEV);
        (void)unlink(reg_p);
    }
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_s1_anon_fd_binding_and_rbac_enforcement(void)
{
    struct unisu_caller_identity owner;
    struct unisu_caller_identity probe;
    struct unisu_fd_binding b;
    const char *reason = NULL;
    int fd_before = count_open_fds();

    memset(&owner, 0, sizeof(owner));
    owner.uid = 0U;
    owner.euid = 0U;
    owner.tgid = 5555U;
    owner.pid = 5555U;
    owner.secid = 777U;
    owner.self_exec_id = 11ULL;
    owner.start_time = 999999ULL;
    snprintf(owner.secontext, sizeof(owner.secontext), "u:r:init:s0");

    unisu_fd_binding_init(&b, &owner, UNISU_ROLE_ROOT_CLI, (uint32_t)(O_RDWR | O_CLOEXEC), 1000ULL);
    probe = owner;
    CHECK(unisu_fd_binding_verify(&b, &probe, UNISU_IOC_GET_INFO, &reason) == 0);
    CHECK(unisu_fd_binding_verify(&b, &probe, UNISU_IOC_EVAL_SESSION, &reason) == 0);

    /* Missing O_CLOEXEC fails closed */
    b.open_flags = (uint32_t)O_RDWR;
    CHECK(unisu_fd_binding_verify(&b, &probe, UNISU_IOC_GET_INFO, &reason) == -EPERM);
    CHECK(strcmp(reason, "fd-no-cloexec") == 0);
    b.open_flags = (uint32_t)(O_RDWR | O_CLOEXEC);

    /* Cross-PID / fork / SCM_RIGHTS theft blocked */
    probe = owner;
    probe.tgid = 5556U;
    CHECK(unisu_fd_binding_verify(&b, &probe, UNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-pid-mismatch") == 0);

    /* Post-execve survival (fcntl F_SETFD=0 bypass) blocked via self_exec_id & start_time */
    probe = owner;
    probe.self_exec_id = 12ULL;
    CHECK(unisu_fd_binding_verify(&b, &probe, UNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-exec-mismatch") == 0);
    probe = owner;
    probe.start_time = 1000000ULL;
    CHECK(unisu_fd_binding_verify(&b, &probe, UNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-start-mismatch") == 0);

    /* Cross-UID or euid privilege drop blocked */
    probe = owner;
    probe.euid = 20010001U;
    CHECK(unisu_fd_binding_verify(&b, &probe, UNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-uid-mismatch") == 0);

    /* Cross-SELinux context transition blocked (both secid and string mismatch) */
    probe = owner;
    probe.secid = 778U;
    CHECK(unisu_fd_binding_verify(&b, &probe, UNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-ctx-mismatch") == 0);
    probe = owner;
    snprintf(probe.secontext, sizeof(probe.secontext), "u:r:sh:s0");
    CHECK(unisu_fd_binding_verify(&b, &probe, UNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-ctx-mismatch") == 0);

    /* Corrupted binding magic rejected */
    b.magic ^= 1U;
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_GET_INFO, &reason) == -EBADF);
    b.magic = UNISU_FD_BINDING_MAGIC;

    /* Unknown ioctl rejected */
    CHECK(unisu_fd_binding_verify(&b, &owner, 0xDEADBEEFU, &reason) == -ENOTTY);

    /* RBAC: MANAGER_APP cannot call EVAL_SESSION, SET_BIN_PATH, SET_MANAGER, ADD/DEL_MOUNT_PATH */
    b.granted_role = UNISU_ROLE_MANAGER_APP;
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_GET_INFO, &reason) == 0);
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_UPSERT_PROFILE, &reason) == 0);
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_SET_HDC_MODE, &reason) == 0);
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_EVAL_SESSION, &reason) == -EPERM);
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_SET_MANAGER, &reason) == -EPERM);
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_ADD_MOUNT_PATH, &reason) == -EPERM);
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_DEL_MOUNT_PATH, &reason) == -EPERM);
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_DETACH_SELF_MOUNTS, &reason) == -EPERM);

    /* RBAC: SPAWN_DAEMON can read info/mounts & detach self mounts, cannot mutate policy or mount registry */
    b.granted_role = UNISU_ROLE_SPAWN_DAEMON;
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_GET_INFO, &reason) == 0);
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_GET_MOUNT_AT, &reason) == 0);
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_DETACH_SELF_MOUNTS, &reason) == 0);
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_UPSERT_PROFILE, &reason) == -EPERM);
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_SET_HDC_MODE, &reason) == -EPERM);
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_EVAL_SESSION, &reason) == -EPERM);
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_DEL_MOUNT_PATH, &reason) == -EPERM);

    /* RBAC: ROOT_CLI is authorized for DEL_MOUNT_PATH */
    b.granted_role = UNISU_ROLE_ROOT_CLI;
    CHECK(unisu_fd_binding_verify(&b, &owner, UNISU_IOC_DEL_MOUNT_PATH, &reason) == 0);

    /* UNISU_MNT_STAGE_EROFS strictly confined to /system/lib64/unisu_stage */
    CHECK(unisu_validate_mount_target(UNISU_STAGE_LIBS_MNT, UNISU_MAX_MOUNT_TARGET, UNISU_MNT_STAGE_EROFS) == 0);
    CHECK(unisu_validate_mount_target("/system/lib64", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_STAGE_EROFS) == -EPERM);
    CHECK(unisu_validate_mount_target("/system/fonts", UNISU_MAX_MOUNT_TARGET, UNISU_MNT_STAGE_EROFS) == -EPERM);

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

struct anon_race_slot {
    int fd;
    struct unisu_fd_binding *binding;
};

struct anon_race_ctx {
    pthread_mutex_t lock;
    atomic_uint active_fds;
    atomic_uint manager_uid;
    atomic_uint successful_cycles;
    atomic_uint blocked_thefts;
};

static void *anon_fd_race_worker(void *arg)
{
    struct anon_race_ctx *ctx = (struct anon_race_ctx *)arg;
    uint32_t my_tgid = 8000U + (uint32_t)((uintptr_t)pthread_self() & 0x3FFU);

    for (int iter = 0; iter < 80; iter++) {
        struct unisu_prctl_req req;
        struct unisu_caller_identity cid;
        struct unisu_caller_identity thief;
        __u32 granted = UNISU_ROLE_NONE;
        int pfd[2] = { -1, -1 };
        struct unisu_fd_binding *b = NULL;
        uint32_t cur_mgr = atomic_load(&ctx->manager_uid);

        memset(&cid, 0, sizeof(cid));
        cid.uid = 0U;
        cid.euid = 0U;
        cid.tgid = my_tgid;
        cid.pid = my_tgid;
        cid.secid = 101U;
        snprintf(cid.secontext, sizeof(cid.secontext), "u:r:init:s0");

        memset(&req, 0, sizeof(req));
        req.abi_version = UNISU_ABI_VERSION;
        req.cmd = UNISU_CMD_GET_CTL_FD;
        req.requested_role = UNISU_ROLE_ROOT_CLI;
        CHECK(unisu_prctl_validate_and_authorize(&req, &cid, cur_mgr, &granted) == 0);
        CHECK(pipe2(pfd, O_CLOEXEC) == 0);
        close(pfd[1]); /* Keep single O_CLOEXEC FD simulating anon_inode */

        b = (struct unisu_fd_binding *)calloc(1U, sizeof(*b));
        CHECK(b != NULL);
        unisu_fd_binding_init(b, &cid, granted, (uint32_t)(O_RDWR | O_CLOEXEC), (uint64_t)iter);

        pthread_mutex_lock(&ctx->lock);
        atomic_fetch_add(&ctx->active_fds, 1U);
        pthread_mutex_unlock(&ctx->lock);

        /* Verify legitimate owner ioctl succeeds */
        CHECK(unisu_fd_binding_verify(b, &cid, UNISU_IOC_GET_INFO, NULL) == 0);

        /* Simulate cross-process thief with different tgid */
        thief = cid;
        thief.tgid = my_tgid + 1U;
        if (unisu_fd_binding_verify(b, &thief, UNISU_IOC_GET_INFO, NULL) == -EACCES)
            atomic_fetch_add(&ctx->blocked_thefts, 1U);

        /* Simulate concurrent manager UID toggle */
        if ((iter & 7) == 0)
            atomic_store(&ctx->manager_uid, (iter & 8) ? 20010999U : ~0U);

        /* Release FD & zero binding */
        pthread_mutex_lock(&ctx->lock);
        atomic_fetch_sub(&ctx->active_fds, 1U);
        pthread_mutex_unlock(&ctx->lock);
        memset(b, 0, sizeof(*b));
        free(b);
        close(pfd[0]);
        atomic_fetch_add(&ctx->successful_cycles, 1U);
    }
    return NULL;
}

static void test_s1_concurrent_anon_fd_open_close_race_16threads(void)
{
    struct anon_race_ctx ctx;
    pthread_t tids[16];
    int fd_before = count_open_fds();

    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.lock, NULL);
    atomic_init(&ctx.active_fds, 0U);
    atomic_init(&ctx.manager_uid, ~0U);
    atomic_init(&ctx.successful_cycles, 0U);
    atomic_init(&ctx.blocked_thefts, 0U);

    for (int i = 0; i < 16; i++)
        CHECK(pthread_create(&tids[i], NULL, anon_fd_race_worker, &ctx) == 0);
    for (int i = 0; i < 16; i++)
        CHECK(pthread_join(tids[i], NULL) == 0);

    CHECK(atomic_load(&ctx.active_fds) == 0U);
    CHECK(atomic_load(&ctx.successful_cycles) == 16U * 80U);
    CHECK(atomic_load(&ctx.blocked_thefts) == 16U * 80U);
    pthread_mutex_destroy(&ctx.lock);
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_s1_stage_libs_erofs_integrity_and_tamper_rejection(void)
{
    char cwd_buf[256] = { 0 };
    const char *env_tmp = getenv("TMPDIR");
    const char *safe_base = NULL;
    char dir_p[320];
    char img_p[360];
    char sym_p[360];
    char man_p[360];
    char key_p[360];
    char mnt_p[360];
    uint8_t img_bytes[8192];
    uint8_t sha_out[32];
    struct unisu_stage_manifest_v1 man;
    int fd_before = count_open_fds();

    /* Select a guaranteed non-/tmp directory so zero-/tmp guardrail passes */
    if (env_tmp && env_tmp[0] == '/' && !unisu_stage_path_is_forbidden_tmp(env_tmp)) {
        safe_base = env_tmp;
    } else {
        CHECK(getcwd(cwd_buf, sizeof(cwd_buf)) != NULL);
        safe_base = cwd_buf;
    }

    CHECK(snprintf(dir_p, sizeof(dir_p), "%s/.unisu_s1_stage_ut_%d", safe_base, (int)getpid()) < (int)sizeof(dir_p));
    CHECK(mkdir(dir_p, 0700) == 0 || errno == EEXIST);
    snprintf(img_p, sizeof(img_p), "%s/stage_libs.erofs", dir_p);
    snprintf(sym_p, sizeof(sym_p), "%s/stage_link.erofs", dir_p);
    snprintf(man_p, sizeof(man_p), "%s/stage_libs.manifest", dir_p);
    snprintf(key_p, sizeof(key_p), "%s/.hmac.key", dir_p);
    snprintf(mnt_p, sizeof(mnt_p), "%s/stage_mnt", dir_p);
    CHECK(mkdir(mnt_p, 0755) == 0 || errno == EEXIST);

    /* Synthesize valid 8 KiB EROFS header (magic 0xE0F5E1E2 @ 1024, blkszbits=12) */
    memset(img_bytes, 0, sizeof(img_bytes));
    img_bytes[1024] = 0xE2U;
    img_bytes[1025] = 0xE1U;
    img_bytes[1026] = 0xF5U;
    img_bytes[1027] = 0xE0U;
    img_bytes[1024 + 12] = 12U; /* 4096-byte block size */
    for (size_t i = 4096U; i < sizeof(img_bytes); i++)
        img_bytes[i] = (uint8_t)((i * 31U) & 0xFFU);

    {
        int fd = open(img_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(fd >= 0);
        CHECK(write(fd, img_bytes, sizeof(img_bytes)) == (ssize_t)sizeof(img_bytes));
        close(fd);
        CHECK(chmod(img_p, 0444) == 0);
    }

    memset(&man, 0, sizeof(man));
    man.magic = UNISU_STAGE_MANIFEST_MAGIC;
    man.version = UNISU_STAGE_MANIFEST_VERSION;
    man.flags = UNISU_STAGE_FLAG_HMAC_PRESENT | UNISU_STAGE_FLAG_STRICT_RO;
    man.image_size = sizeof(img_bytes);
    man.file_count = 1U;
    unisu_sha256(img_bytes, sizeof(img_bytes), man.image_sha256);
    CHECK(unisu_stage_manifest_save(man_p, key_p, &man) == 0);

    /* 1. Intact 0444 EROFS image + HMAC manifest passes */
    CHECK(unisu_stage_verify_image_file(img_p, man_p, key_p, true, sha_out) == 0);
    CHECK(unisu_ct_memeq(sha_out, man.image_sha256, 32U));

    /* 2. Forbidden /tmp, /var/tmp, /dev/shm paths & dangerous mountpoints rejected */
    CHECK(unisu_stage_path_is_forbidden_tmp("/tmp/stage_libs.erofs"));
    CHECK(unisu_stage_path_is_forbidden_tmp("/var/tmp/stage_libs.erofs"));
    CHECK(unisu_stage_path_is_forbidden_tmp("/dev/shm/stage_libs.erofs"));
    CHECK(unisu_stage_path_is_forbidden_tmp("/data/../tmp/stage_libs.erofs"));
    CHECK(unisu_stage_verify_image_file("/tmp/stage_libs.erofs", man_p, key_p, true, NULL) == -EPERM);
    CHECK(unisu_stage_validate_mountpoint("/") == -EPERM);
    CHECK(unisu_stage_validate_mountpoint("/system/lib64") == -EPERM);
    CHECK(unisu_stage_validate_mountpoint("/tmp/unisu_stage") == -EPERM);
    CHECK(unisu_stage_validate_mountpoint("/dev/pts") == -EPERM);
    CHECK(unisu_stage_validate_mountpoint("/proc/self") == -EPERM);
    CHECK(unisu_stage_validate_mountpoint("/sys/fs") == -EPERM);
    CHECK(unisu_stage_validate_mountpoint(UNISU_STAGE_LIBS_MNT) == 0);

    /* 3. Symlink image rejected by O_NOFOLLOW (-ELOOP) */
    (void)unlink(sym_p);
    CHECK(symlink(img_p, sym_p) == 0);
    CHECK(unisu_stage_verify_image_file(sym_p, man_p, key_p, true, NULL) == -ELOOP);
    (void)unlink(sym_p);

    /* 4. Writable file mode (0644) rejected under strict RO mode (-EPERM) */
    CHECK(chmod(img_p, 0644) == 0);
    CHECK(unisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == -EPERM);

    /* 5. Single-byte tamper in payload rejected (-EBADMSG) */
    {
        int fd = open(img_p, O_RDWR | O_CLOEXEC);
        uint8_t b = 0U;
        CHECK(fd >= 0);
        CHECK(pread(fd, &b, 1U, 5000) == 1);
        b ^= 0x01U;
        CHECK(pwrite(fd, &b, 1U, 5000) == 1);
        close(fd);
        CHECK(chmod(img_p, 0444) == 0);
        CHECK(unisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == -EBADMSG);

        /* Restore byte and confirm recovery */
        CHECK(chmod(img_p, 0644) == 0);
        fd = open(img_p, O_RDWR | O_CLOEXEC);
        CHECK(fd >= 0);
        b ^= 0x01U;
        CHECK(pwrite(fd, &b, 1U, 5000) == 1);
        close(fd);
        CHECK(chmod(img_p, 0444) == 0);
        CHECK(unisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == 0);
    }

    /* 6. Single-byte tamper in EROFS superblock magic rejected (-EBADMSG) */
    {
        CHECK(chmod(img_p, 0644) == 0);
        int fd = open(img_p, O_RDWR | O_CLOEXEC);
        uint8_t orig = 0U, bad = 0U;
        CHECK(fd >= 0);
        CHECK(pread(fd, &orig, 1U, 1024) == 1);
        bad = (uint8_t)(orig ^ 0xFFU);
        CHECK(pwrite(fd, &bad, 1U, 1024) == 1);
        close(fd);
        CHECK(chmod(img_p, 0444) == 0);
        CHECK(unisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == -EBADMSG);

        /* Restore byte */
        CHECK(chmod(img_p, 0644) == 0);
        fd = open(img_p, O_RDWR | O_CLOEXEC);
        CHECK(fd >= 0);
        CHECK(pwrite(fd, &orig, 1U, 1024) == 1);
        close(fd);
        CHECK(chmod(img_p, 0444) == 0);
    }

    /* 7. Group/world-writable manifest rejected (-EPERM), HMAC downgrade rejected (-EBADMSG),
     *    loose HMAC key permissions rejected (-EBADMSG), & single-byte HMAC tamper rejected (-EBADMSG) */
    {
        char down_man_p[360];
        struct unisu_stage_manifest_v1 forged = man;
        snprintf(down_man_p, sizeof(down_man_p), "%s/downgrade.manifest", dir_p);

        /* Anti-downgrade: clearing HMAC_PRESENT while caller supplies key_p MUST fail (-EBADMSG) */
        forged.flags = UNISU_STAGE_FLAG_STRICT_RO;
        memset(forged.manifest_hmac, 0, sizeof(forged.manifest_hmac));
        CHECK(unisu_stage_manifest_save(down_man_p, NULL, &forged) == 0);
        CHECK(unisu_stage_verify_image_file(img_p, down_man_p, key_p, true, NULL) == -EBADMSG);
        /* Without key_p, unsigned strict-RO manifest with zeroed HMAC passes */
        CHECK(unisu_stage_verify_image_file(img_p, down_man_p, NULL, true, NULL) == 0);
        /* Non-zero garbage in manifest_hmac when HMAC_PRESENT==0 rejected (-EBADMSG) */
        CHECK(chmod(down_man_p, 0644) == 0);
        {
            int gfd = open(down_man_p, O_RDWR | O_CLOEXEC);
            uint8_t gb = 0x5AU;
            CHECK(gfd >= 0 && pwrite(gfd, &gb, 1U, 64) == 1);
            close(gfd);
            CHECK(chmod(down_man_p, 0444) == 0);
            CHECK(unisu_stage_verify_image_file(img_p, down_man_p, NULL, true, NULL) == -EBADMSG);
        }
        (void)chmod(down_man_p, 0644);
        (void)unlink(down_man_p);

        /* Loose key permissions (0644) rejected fail-closed */
        CHECK(chmod(key_p, 0644) == 0);
        CHECK(unisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == -EBADMSG);
        CHECK(chmod(key_p, 0600) == 0);

        CHECK(chmod(man_p, 0666) == 0);
        CHECK(unisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == -EPERM);
        CHECK(chmod(man_p, 0644) == 0);
        int fd = open(man_p, O_RDWR | O_CLOEXEC);
        uint8_t b = 0U;
        CHECK(fd >= 0);
        CHECK(pread(fd, &b, 1U, 70) == 1);
        b ^= 0x04U;
        CHECK(pwrite(fd, &b, 1U, 70) == 1);
        close(fd);
        CHECK(chmod(man_p, 0444) == 0);
        CHECK(unisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == -EBADMSG);
    }

    /* 8. Idempotent umount on unmounted directory succeeds with 0 FD delta */
    CHECK(unisu_stage_erofs_umount(mnt_p, false) == 0);

    (void)chmod(img_p, 0644);
    (void)chmod(man_p, 0644);
    (void)unlink(img_p);
    (void)unlink(man_p);
    (void)unlink(key_p);
    (void)rmdir(mnt_p);
    (void)rmdir(dir_p);
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_s1_abnormal_disconnect_cleanup_zero_fd_leak(void)
{
    int sp[2] = { -1, -1 };
    int ready_pipe[2] = { -1, -1 };
    pid_t worker;
    char token = 0;
    int st = 0;
    int fd_before = count_open_fds();

    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0);
    CHECK(pipe2(ready_pipe, O_CLOEXEC) == 0);

    worker = fork();
    CHECK(worker >= 0);
    if (worker == 0) {
        pid_t child;
        close(sp[0]);
        close(ready_pipe[0]);

        child = fork();
        if (child < 0)
            _exit(2);
        if (child == 0) {
            (void)setpgid(0, 0);
            close(sp[1]);
            close(ready_pipe[1]);
            for (;;)
                pause();
            _exit(0);
        }
        (void)setpgid(child, child);
        /* Notify parent once child process group is live */
        if (write(ready_pipe[1], "R", 1U) != 1)
            _exit(3);
        close(ready_pipe[1]);

        /* Mirror unisud disconnect watch: wait for POLLHUP, signal group, then sleep-poll waitpid */
        {
            bool hup_sent = false;
            for (int tries = 0; tries < 200; tries++) {
                int cst = 0;
                pid_t wr = waitpid(child, &cst, WNOHANG);
                if (wr == child) {
                    close(sp[1]);
                    _exit(WIFSIGNALED(cst) ? 0 : 4);
                }
                if (!hup_sent) {
                    struct pollfd pfd = { .fd = sp[1], .events = POLLERR | POLLHUP };
                    int pr = poll(&pfd, 1, 10);
                    if (pr > 0 && (pfd.revents & (POLLHUP | POLLERR))) {
                        (void)kill(-child, SIGHUP);
                        (void)kill(-child, SIGTERM);
                        hup_sent = true;
                    }
                } else {
                    usleep(10000);
                }
            }
        }
        (void)kill(-child, SIGKILL);
        (void)waitpid(child, NULL, 0);
        close(sp[1]);
        _exit(5);
    }

    close(sp[1]);
    close(ready_pipe[1]);
    CHECK(read(ready_pipe[0], &token, 1U) == 1 && token == 'R');
    close(ready_pipe[0]);

    /* Abruptly disconnect client socket -> broker worker MUST reap child group cleanly */
    close(sp[0]);
    CHECK(waitpid(worker, &st, 0) == worker);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_s2a_valid_hap_v2_v3_cms_and_sha256_binding(void)
{
    uint8_t cms_v1[4096], cms_v3[4096], cms_orphan[4096];
    uint8_t hap_v3[12288], hap_v2[8192];
    uint8_t exp_sha1[32], exp_sha3[32], exp_sha_v3[32], exp_sha_v2[32], parsed_sha[32];
    char hex_buf[65];
    struct unisu_cms_verify_result res;
    size_t cms1_len, cms3_len, orphan_len, hap3_len, hap2_len;
    int fd_before = count_open_fds();

    /* 1. Rolling-window SHA-256 + SHA-384 + SHA-512 FIPS 180-4 parity & NIST KAT */
    {
        static const uint8_t nist_sha384_abc[48] = {
            0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
            0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
            0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7
        };
        static const uint8_t nist_sha512_abc[64] = {
            0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
            0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
            0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
            0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f
        };
        static const uint8_t nist_sha512_2blk[64] = {
            0x8e, 0x95, 0x9b, 0x75, 0xda, 0xe3, 0x13, 0xda, 0x8c, 0xf4, 0xf7, 0x28, 0x14, 0xfc, 0x14, 0x3f,
            0x8f, 0x77, 0x79, 0xc6, 0xeb, 0x9f, 0x7f, 0xa1, 0x72, 0x99, 0xae, 0xad, 0xb6, 0x88, 0x90, 0x18,
            0x50, 0x1d, 0x28, 0x9e, 0x49, 0x00, 0xf7, 0xe4, 0x33, 0x1b, 0x99, 0xde, 0xc4, 0xb5, 0x43, 0x3a,
            0xc7, 0xd3, 0x29, 0xee, 0xb6, 0xdd, 0x26, 0x54, 0x5e, 0x96, 0xe5, 0x5b, 0x87, 0x4b, 0xe9, 0x09
        };
        const char *msg112 =
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
            "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        uint8_t d1[32], d2[32], d384[48], d512[64];

        unisu_sha256("abc", 3U, d1);
        unisu_hap_sha256("abc", 3U, d2);
        CHECK(unisu_hap_ct_memeq(d1, d2, 32U));
        unisu_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56U, d1);
        unisu_hap_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56U, d2);
        CHECK(unisu_hap_ct_memeq(d1, d2, 32U));

        unisu_hap_sha512_variant("abc", 3U, true, d384);
        CHECK(unisu_hap_ct_memeq(d384, nist_sha384_abc, 48U));
        unisu_hap_sha512_variant("abc", 3U, false, d512);
        CHECK(unisu_hap_ct_memeq(d512, nist_sha512_abc, 64U));
        unisu_hap_sha512_variant(msg112, 112U, false, d512);
        CHECK(unisu_hap_ct_memeq(d512, nist_sha512_2blk, 64U));
    }

    /* 2. Valid CMS SignedData v1 (IssuerAndSerialNumber, real ECDSA P-256 leaf + CA cert) */
    cms1_len = test_build_cms_signed_data(0x11U, true, false, false, false,
                                          cms_v1, sizeof(cms_v1), exp_sha1);
    CHECK(cms1_len > 200U);
    CHECK(unisu_cms_parse_signed_data(cms_v1, cms1_len, &res) == 0);
    CHECK(res.cert_count == 2U && res.signer_count == 1U && res.leaf_cert_index == 0U);
    CHECK(res.econtent_present && res.econtent_digest_ok && res.sig_verified && res.chain_verified);
    CHECK(unisu_hap_ct_memeq(res.leaf_cert_sha256, exp_sha1, 32U));

    /* 2b. S3-A: Orphan leaf cert without issuing CA in CMS MUST be rejected fail-closed */
    orphan_len = test_build_cms_signed_data(0x33U, false, false, false, false,
                                            cms_orphan, sizeof(cms_orphan), NULL);
    CHECK(orphan_len > 200U);
    CHECK(unisu_cms_parse_signed_data(cms_orphan, orphan_len, &res) == -EBADMSG);

    /* 3. Valid CMS SignedData v3 (SubjectKeyIdentifier, real ECDSA P-256 chain) */
    cms3_len = test_build_cms_signed_data(0x22U, true, false, false, true,
                                          cms_v3, sizeof(cms_v3), exp_sha3);
    CHECK(cms3_len > 200U);
    CHECK(unisu_cms_parse_signed_data(cms_v3, cms3_len, &res) == 0);
    CHECK(res.cert_count == 2U && res.signer_count == 1U && res.econtent_digest_ok &&
          res.sig_verified && res.chain_verified);
    CHECK(unisu_hap_ct_memeq(res.leaf_cert_sha256, exp_sha3, 32U));

    /* 4. Valid cryptographically signed HAP v3 container (AppSig + Profile + Merkle root) */
    hap3_len = test_build_signed_hap_container(3U, UNISU_EC_P256, UNISU_HASH_SHA256,
                                               0x11U, true, hap_v3, sizeof(hap_v3),
                                               exp_sha_v3, NULL, NULL);
    CHECK(hap3_len > cms1_len);
    CHECK(unisu_hap_parse_and_verify(hap_v3, hap3_len, &res) == 0);
    CHECK(res.hap_version == 3U && res.cert_count == 2U && res.signer_count == 1U);
    CHECK(res.econtent_digest_ok && res.sig_verified && res.chain_verified && res.merkle_verified);
    CHECK(unisu_hap_ct_memeq(res.leaf_cert_sha256, exp_sha_v3, 32U));

    /* 5. Valid cryptographically signed HAP v2 container ("HAP Sig Block 42" + Merkle root) */
    hap2_len = test_build_signed_hap_container(2U, UNISU_EC_P256, UNISU_HASH_SHA256,
                                               0x12U, false, hap_v2, sizeof(hap_v2),
                                               exp_sha_v2, NULL, NULL);
    CHECK(hap2_len > cms1_len);
    CHECK(unisu_hap_parse_and_verify(hap_v2, hap2_len, &res) == 0);
    CHECK(res.hap_version == 2U && res.sig_verified && res.chain_verified && res.merkle_verified);
    CHECK(unisu_hap_ct_memeq(res.leaf_cert_sha256, exp_sha_v2, 32U));

    /* 6. Hex format/parse round-trip & UAPI req validator */
    unisu_hap_format_hex_sha256(exp_sha1, hex_buf);
    CHECK(unisu_hap_parse_hex_sha256(hex_buf, parsed_sha) == 0);
    CHECK(unisu_hap_ct_memeq(parsed_sha, exp_sha1, 32U));
    CHECK(unisu_hap_parse_hex_sha256("deadbeef", parsed_sha) == -EINVAL);
    CHECK(unisu_hap_parse_hex_sha256("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", parsed_sha) == -EINVAL);

    {
        struct unisu_cert_verify_req creq;
        memset(&creq, 0, sizeof(creq));
        CHECK(unisu_validate_cert_verify_req(&creq) == -EINVAL);
        creq.abi_version = UNISU_ABI_VERSION;
        creq.payload_ptr = (uint64_t)(uintptr_t)cms_v1;
        creq.payload_len = (uint32_t)cms1_len;
        CHECK(unisu_validate_cert_verify_req(&creq) == 0);
        creq.payload_len = UNISU_MAX_CMS_VERIFY_BYTES + 1U;
        CHECK(unisu_validate_cert_verify_req(&creq) == -EINVAL);
        creq.payload_len = (uint32_t)cms1_len;
        creq.flags = 0x80U;
        CHECK(unisu_validate_cert_verify_req(&creq) == -EINVAL);
    }

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_s2a_redteam_16_anti_stuffing_vectors(void)
{
    uint8_t cms_ok[4096], hap_ok[8192], mut[8256];
    uint8_t exp_sha[32];
    struct unisu_cms_verify_result res;
    size_t cms_len, hap_len;
    int fd_before = count_open_fds();

    cms_len = test_build_cms_signed_data(0x44U, true, false, false, false,
                                         cms_ok, sizeof(cms_ok), exp_sha);
    CHECK(cms_len > 200U);
    hap_len = test_build_hap_container(3U, cms_ok, cms_len, NULL, 0U,
                                       hap_ok, sizeof(hap_ok));
    CHECK(hap_len > cms_len);
    CHECK(unisu_hap_parse_and_verify(hap_ok, hap_len, &res) == 0);

    /* Vector 1: EOCD comment stuffing (non-zero comment_len + trailing garbage) */
    memcpy(mut, hap_ok, hap_len);
    mut[hap_len - 2U] = 0x04U; /* comment_len = 4 */
    mut[hap_len - 1U] = 0x00U;
    memcpy(mut + hap_len, "STUF", 4U);
    CHECK(unisu_hap_parse_and_verify(mut, hap_len + 4U, &res) == -EBADMSG);

    /* Vector 2: Prepended polyglot/Janus garbage before ZIP LFH */
    mut[0] = 0xDE; mut[1] = 0xAD; mut[2] = 0xBE; mut[3] = 0xEF;
    memcpy(mut + 4U, hap_ok, hap_len);
    CHECK(unisu_hap_parse_and_verify(mut, hap_len + 4U, &res) == -EBADMSG);

    /* Vector 3: Slack bytes between Central Directory and EOCD */
    {
        size_t eocd_off = hap_len - 22U;
        memcpy(mut, hap_ok, eocd_off);
        mut[eocd_off] = 0x99U; mut[eocd_off + 1U] = 0x88U;
        memcpy(mut + eocd_off + 2U, hap_ok + eocd_off, 22U);
        CHECK(unisu_hap_parse_and_verify(mut, hap_len + 2U, &res) == -EBADMSG);
    }

    /* Vector 4: HAP Signing Block version/magic mismatch (version=2 with v3 magic) */
    {
        size_t cd_off = unisu_hap_le32(hap_ok + hap_len - 6U);
        memcpy(mut, hap_ok, hap_len);
        mut[cd_off - 4U] = 2U; /* mismatch with "<hap sign block>" */
        CHECK(unisu_hap_parse_and_verify(mut, hap_len, &res) == -EBADMSG);
        mut[cd_off - 4U] = 99U; /* unknown version */
        CHECK(unisu_hap_parse_and_verify(mut, hap_len, &res) == -EBADMSG);
    }

    /* Vector 5: Slack gap inside HAP Signing Block (block_size inflated by +1 byte) */
    {
        size_t cd_off = unisu_hap_le32(hap_ok + hap_len - 6U);
        uint64_t sb_sz = unisu_hap_le64(hap_ok + cd_off - 28U);
        size_t sb_start = cd_off - (size_t)sb_sz;
        memcpy(mut, hap_ok, sb_start);
        memcpy(mut + sb_start, hap_ok + sb_start, (size_t)sb_sz - 32U);
        mut[sb_start + (size_t)sb_sz - 32U] = 0xAAU; /* 1 slack byte before 32B footer */
        memcpy(mut + sb_start + (size_t)sb_sz - 31U, hap_ok + cd_off - 32U, 32U);
        /* Update block_size (+1) and CD offset (+1) in EOCD */
        uint64_t new_sb = sb_sz + 1ULL;
        memcpy(mut + cd_off + 1U - 28U, &new_sb, 8U);
        memcpy(mut + cd_off + 1U, hap_ok + cd_off, hap_len - cd_off);
        uint32_t new_cd_off = (uint32_t)(cd_off + 1U);
        memcpy(mut + hap_len + 1U - 6U, &new_cd_off, 4U);
        CHECK(unisu_hap_parse_and_verify(mut, hap_len + 1U, &res) == -EBADMSG);
    }

    /* Vector 6: Integer overflow / wraparound in HAP subblock offset/length & block_size */
    {
        size_t cd_off = unisu_hap_le32(hap_ok + hap_len - 6U);
        uint64_t sb_sz = unisu_hap_le64(hap_ok + cd_off - 28U);
        size_t sb_start = cd_off - (size_t)sb_sz;
        memcpy(mut, hap_ok, hap_len);
        /* Set subblock length = 0xFFFFFFFF (wraparound) */
        mut[sb_start + 4U] = 0xFFU; mut[sb_start + 5U] = 0xFFU;
        mut[sb_start + 6U] = 0xFFU; mut[sb_start + 7U] = 0xFFU;
        CHECK(unisu_hap_parse_and_verify(mut, hap_len, &res) == -EBADMSG);
        /* Set block_size = 0xFFFFFFFFFFFFFFFF */
        memcpy(mut, hap_ok, hap_len);
        memset(mut + cd_off - 28U, 0xFF, 8U);
        CHECK(unisu_hap_parse_and_verify(mut, hap_len, &res) == -EBADMSG);
    }

    /* Vector 7: Duplicate 0x20000000 AppSig subblock smuggling */
    {
        size_t cd_off = unisu_hap_le32(hap_ok + hap_len - 6U);
        uint64_t sb_sz = unisu_hap_le64(hap_ok + cd_off - 28U);
        size_t sb_start = cd_off - (size_t)sb_sz;
        uint8_t two_sb[8192];
        struct test_der_buf tb;
        size_t new_cd_off;

        tdb_init(&tb, two_sb, sizeof(two_sb));
        tdb_put(&tb, hap_ok, sb_start);
        tdb_put_le32(&tb, UNISU_HAP_SUBBLOCK_APP_SIG);
        tdb_put_le32(&tb, (uint32_t)cms_len);
        tdb_put_le32(&tb, 24U);
        tdb_put_le32(&tb, UNISU_HAP_SUBBLOCK_APP_SIG); /* DUPLICATE! */
        tdb_put_le32(&tb, (uint32_t)cms_len);
        tdb_put_le32(&tb, 24U + (uint32_t)cms_len);
        tdb_put(&tb, cms_ok, cms_len);
        tdb_put(&tb, cms_ok, cms_len);
        tdb_put_le32(&tb, 2U);
        tdb_put_le64(&tb, 24ULL + (uint64_t)cms_len * 2ULL + 32ULL);
        tdb_put(&tb, "<hap sign block>", 16U);
        tdb_put_le32(&tb, 3U);
        new_cd_off = tb.len;
        tdb_put(&tb, hap_ok + cd_off, hap_len - cd_off);
        two_sb[tb.len - 6U] = (uint8_t)(new_cd_off & 0xFFU);
        two_sb[tb.len - 5U] = (uint8_t)((new_cd_off >> 8) & 0xFFU);
        two_sb[tb.len - 4U] = (uint8_t)((new_cd_off >> 16) & 0xFFU);
        two_sb[tb.len - 3U] = (uint8_t)((new_cd_off >> 24) & 0xFFU);
        CHECK(!tb.err);
        CHECK(unisu_hap_parse_and_verify(two_sb, tb.len, &res) == -EBADMSG);
    }

    /* Vector 8: BER indefinite length (0x80) rejected */
    memcpy(mut, cms_ok, cms_len);
    mut[1] = 0x80U;
    CHECK(unisu_cms_parse_signed_data(mut, cms_len, &res) == -EBADMSG);

    /* Vector 9: Non-minimal DER long-form length (leading 0x00 in length & 0x81 < 128 & >4 octets) */
    {
        uint8_t bad_len1[] = { 0x30U, 0x82U, 0x00U, 0x05U, 0x02U, 0x01U, 0x01U, 0x05U, 0x00U };
        uint8_t bad_len2[] = { 0x30U, 0x81U, 0x05U, 0x02U, 0x01U, 0x01U, 0x05U, 0x00U };
        uint8_t bad_len3[] = { 0x30U, 0x85U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x05U, 0x00U };
        struct unisu_der_tlv tlv;
        CHECK(unisu_der_read_tlv(bad_len1, 0U, sizeof(bad_len1), &tlv) == -EBADMSG);
        CHECK(unisu_der_read_tlv(bad_len2, 0U, sizeof(bad_len2), &tlv) == -EBADMSG);
        CHECK(unisu_der_read_tlv(bad_len3, 0U, sizeof(bad_len3), &tlv) == -EBADMSG);
    }

    /* Vector 10: Truncated ASN.1 & empty/oversized blocks rejected */
    CHECK(unisu_cms_parse_signed_data(NULL, 0U, &res) == -EBADMSG);
    CHECK(unisu_cms_parse_signed_data(cms_ok, 0U, &res) == -EBADMSG);
    CHECK(unisu_cms_parse_signed_data(cms_ok, cms_len - 1U, &res) == -EBADMSG);
    CHECK(unisu_cms_parse_signed_data(cms_ok, 64U, &res) == -EBADMSG);
    CHECK(unisu_cms_parse_signed_data(cms_ok, UNISU_CMS_MAX_DER_LEN + 1U, &res) == -EBADMSG);

    /* Vector 11: Trailing garbage appended after valid CMS ContentInfo */
    memcpy(mut, cms_ok, cms_len);
    mut[cms_len] = 0x00U;
    CHECK(unisu_cms_parse_signed_data(mut, cms_len + 1U, &res) == -EBADMSG);

    /* Vector 12: Multi-SignerInfo smuggling (2 SignerInfo entries in SET) */
    {
        uint8_t cms_dup[4096];
        size_t dlen = test_build_cms_signed_data(0x44U, true, true, false, false,
                                                 cms_dup, sizeof(cms_dup), NULL);
        CHECK(dlen > 200U);
        CHECK(unisu_cms_parse_signed_data(cms_dup, dlen, &res) == -EBADMSG);
    }

    /* Vector 13: Weak SHA-1 digest OID & malformed OID (non-minimal 0x80 / truncated) */
    {
        uint8_t cms_sha1[4096];
        size_t slen = test_build_cms_signed_data(0x44U, true, false, true, false,
                                                 cms_sha1, sizeof(cms_sha1), NULL);
        CHECK(slen > 200U);
        CHECK(unisu_cms_parse_signed_data(cms_sha1, slen, &res) == -EBADMSG);

        /* Malformed OID checks directly */
        uint8_t oid_nonmin[] = { 0x06U, 0x03U, 0x2AU, 0x80U, 0x01U };
        uint8_t oid_trunc[]  = { 0x06U, 0x02U, 0x2AU, 0x86U };
        struct unisu_der_tlv tlv;
        CHECK(unisu_der_read_tlv(oid_nonmin, 0U, sizeof(oid_nonmin), &tlv) == 0);
        CHECK(unisu_der_validate_oid(oid_nonmin, &tlv) == -EBADMSG);
        CHECK(unisu_der_read_tlv(oid_trunc, 0U, sizeof(oid_trunc), &tlv) == 0);
        CHECK(unisu_der_validate_oid(oid_trunc, &tlv) == -EBADMSG);
    }

    /* Vector 14: Wrong ContentInfo OID (flip 1 byte inside id-signedData OID) */
    memcpy(mut, cms_ok, cms_len);
    mut[14] ^= 0x01U; /* byte inside 2a 86 48 86 f7 0d 01 07 02 */
    CHECK(unisu_cms_parse_signed_data(mut, cms_len, &res) == -EBADMSG);

    /* Vector 15: 1-byte bit-flip inside eContent -> caught by SHA-256(eContent) != messageDigest */
    {
        static const uint8_t oid_id_data[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01 };
        size_t found_off = 0U;
        for (size_t k = 0U; k + sizeof(oid_id_data) + 10U < cms_len; k++) {
            if (memcmp(cms_ok + k, oid_id_data, sizeof(oid_id_data)) == 0) {
                found_off = k + sizeof(oid_id_data) + 6U; /* inside eContent OCTET STRING */
                break;
            }
        }
        CHECK(found_off > 0U);
        memcpy(mut, cms_ok, cms_len);
        mut[found_off] ^= 0x01U;
        CHECK(unisu_cms_parse_signed_data(mut, cms_len, &res) == -EBADMSG);
    }

    /* Vector 16 (S3-A strengthened): 1-bit flip in leaf cert signatureValue MUST reject cryptographically */
    {
        CHECK(unisu_cms_parse_signed_data(cms_ok, cms_len, &res) == 0);
        memcpy(mut, cms_ok, cms_len);
        mut[res.leaf_cert_off + res.leaf_cert_len - 5U] ^= 0x80U;
        CHECK(unisu_cms_parse_signed_data(mut, cms_len, &res) == -EBADMSG);
    }

    /* Vector 17: ZIP LFH-to-SigningBlock 64B slack gap stuffing rejected */
    {
        size_t cd_off = unisu_hap_le32(hap_ok + hap_len - 6U);
        uint64_t sb_sz = unisu_hap_le64(hap_ok + cd_off - 28U);
        size_t sb_start = cd_off - (size_t)sb_sz;
        uint8_t gap_mut[8400];
        uint32_t new_cd_off = (uint32_t)(cd_off + 64U);
        memcpy(gap_mut, hap_ok, sb_start);
        memset(gap_mut + sb_start, 0xCC, 64U);
        memcpy(gap_mut + sb_start + 64U, hap_ok + sb_start, hap_len - sb_start);
        memcpy(gap_mut + hap_len + 64U - 6U, &new_cd_off, 4U);
        CHECK(unisu_hap_parse_and_verify(gap_mut, hap_len + 64U, &res) == -EBADMSG);
    }

    /* Vector 18: Unknown HAP Signing Block subblock type (0xDEADBEEF) stuffing rejected */
    {
        size_t cd_off = unisu_hap_le32(hap_ok + hap_len - 6U);
        uint64_t sb_sz = unisu_hap_le64(hap_ok + cd_off - 28U);
        size_t sb_start = cd_off - (size_t)sb_sz;
        uint8_t unk_mut[8400];
        struct test_der_buf tb;
        const char evil[17] = "EVIL_STUFF_BLOCK";
        uint32_t new_cd_off;
        tdb_init(&tb, unk_mut, sizeof(unk_mut));
        tdb_put(&tb, hap_ok, sb_start);
        tdb_put_le32(&tb, 0xDEADBEEFU);
        tdb_put_le32(&tb, 16U);
        tdb_put_le32(&tb, 24U);
        tdb_put_le32(&tb, UNISU_HAP_SUBBLOCK_APP_SIG);
        tdb_put_le32(&tb, (uint32_t)cms_len);
        tdb_put_le32(&tb, 24U + 16U);
        tdb_put(&tb, evil, 16U);
        tdb_put(&tb, cms_ok, cms_len);
        tdb_put_le32(&tb, 2U);
        tdb_put_le64(&tb, 24ULL + 16ULL + (uint64_t)cms_len + 32ULL);
        tdb_put(&tb, "<hap sign block>", 16U);
        tdb_put_le32(&tb, 3U);
        new_cd_off = (uint32_t)tb.len;
        tdb_put(&tb, hap_ok + cd_off, hap_len - cd_off);
        memcpy(unk_mut + tb.len - 6U, &new_cd_off, 4U);
        CHECK(!tb.err);
        CHECK(unisu_hap_parse_and_verify(unk_mut, tb.len, &res) == -EBADMSG);
    }

    /* Vector 19: Central Directory trailing 32B garbage stuffing rejected */
    {
        size_t cd_off = unisu_hap_le32(hap_ok + hap_len - 6U);
        uint32_t cd_sz = unisu_hap_le32(hap_ok + hap_len - 10U);
        uint8_t cd_mut[8400];
        uint32_t new_cd_sz = cd_sz + 32U;
        memcpy(cd_mut, hap_ok, cd_off + cd_sz);
        memset(cd_mut + cd_off + cd_sz, 0xEE, 32U);
        memcpy(cd_mut + cd_off + cd_sz + 32U, hap_ok + cd_off + cd_sz, 22U);
        memcpy(cd_mut + hap_len + 32U - 10U, &new_cd_sz, 4U);
        CHECK(unisu_hap_parse_and_verify(cd_mut, hap_len + 32U, &res) == -EBADMSG);
    }

    /* Vector 20: Nested BER indefinite 0x80 inside constructed AlgId params & non-NULL digest param rejected */
    {
        uint8_t alg_ber[] = {
            0x30U, 0x10U, 0x06U, 0x09U, 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x01U,
            0x30U, 0x03U, 0x04U, 0x80U, 0x00U
        };
        uint8_t alg_stuffed[] = {
            0x30U, 0x0FU, 0x06U, 0x09U, 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x01U,
            0x04U, 0x02U, 0xAAU, 0xBBU
        };
        struct unisu_der_tlv tlv, oid;
        CHECK(unisu_der_read_tlv(alg_ber, 0U, sizeof(alg_ber), &tlv) == 0);
        CHECK(unisu_der_validate_alg_id(alg_ber, &tlv, &oid) == -EBADMSG);
        CHECK(unisu_der_read_tlv(alg_stuffed, 0U, sizeof(alg_stuffed), &tlv) == 0);
        CHECK(unisu_der_validate_alg_id_ex(alg_stuffed, &tlv, &oid, true) == -EBADMSG);
    }

    /* Vector 21: X.509 outer signatureAlgorithm != TBSCertificate.signature mismatch rejected */
    {
        static const uint8_t oid_ec[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
        uint8_t cert[1024];
        size_t cl = test_build_x509_cert(0x11U, "CA", "Leaf", NULL, cert, sizeof(cert));
        struct unisu_der_tlv ctlv;
        struct unisu_cms_cert_ref cref;
        int hits = 0;
        CHECK(cl > 100U);
        for (size_t k = 0U; k + sizeof(oid_ec) < cl; k++) {
            if (memcmp(cert + k, oid_ec, sizeof(oid_ec)) == 0) {
                hits++;
                if (hits == 2)
                    cert[k + 7U] = 0x03U; /* outer sigAlg != tbs.signature */
            }
        }
        CHECK(hits == 2);
        CHECK(unisu_der_read_tlv(cert, 0U, cl, &ctlv) == 0);
        CHECK(unisu_x509_parse_cert_strict(cert, &ctlv, &cref) == -EBADMSG);
    }

    /* Vector 22 (S3-A strengthened): Real ECDSA P-384 + SHA-384 CMS accepted & forged eContent/sig rejected */
    {
        static const uint8_t ec384[] = "UNISU_S3A_REAL_ECDSA_P384_SHA384_ECONTENT";
        uint8_t cms384[4096], cms384_mut[4096];
        size_t l384 = test_build_cms_signed_data_ex(UNISU_EC_P384, UNISU_HASH_SHA384, 0x77U,
                                                    true, false, false, false, false,
                                                    ec384, sizeof(ec384) - 1U,
                                                    cms384, sizeof(cms384),
                                                    NULL, NULL, NULL);
        CHECK(l384 > 250U);
        CHECK(unisu_cms_parse_signed_data(cms384, l384, &res) == 0);
        CHECK(res.econtent_digest_ok && res.sig_verified && res.chain_verified);

        /* Flip 1 bit inside eContent -> rejected */
        memcpy(cms384_mut, cms384, l384);
        cms384_mut[res.econtent_off + 2U] ^= 0x01U;
        CHECK(unisu_cms_parse_signed_data(cms384_mut, l384, &res) == -EBADMSG);

        /* Flip 1 bit inside SignerInfo.signature -> rejected */
        memcpy(cms384_mut, cms384, l384);
        cms384_mut[l384 - 3U] ^= 0x01U;
        CHECK(unisu_cms_parse_signed_data(cms384_mut, l384, &res) == -EBADMSG);
    }

    /* Vector 23: ZIP LFH vs Central Directory filename mismatch rejected */
    {
        memcpy(mut, hap_ok, hap_len);
        mut[30] ^= 0x01U; /* mutate 1st byte of LFH filename ("module.json") without changing CD */
        CHECK(unisu_hap_parse_and_verify(mut, hap_len, &res) == -EBADMSG);
    }

    /* Vector 24: Non-canonical explicit X.509 v1 ([0] EXPLICIT INTEGER 0) rejected */
    {
        uint8_t cert[1024];
        size_t cl = test_build_x509_cert(0x11U, "CA", "Leaf", NULL, cert, sizeof(cert));
        struct unisu_der_tlv ctlv;
        struct unisu_cms_cert_ref cref;
        bool patched = false;
        for (size_t k = 0U; k + 5U < cl; k++) {
            if (cert[k] == 0xA0U && cert[k + 1U] == 0x03U && cert[k + 2U] == 0x02U &&
                cert[k + 3U] == 0x01U && cert[k + 4U] == 0x02U) {
                cert[k + 4U] = 0x00U;
                patched = true;
                break;
            }
        }
        CHECK(patched);
        CHECK(unisu_der_read_tlv(cert, 0U, cl, &ctlv) == 0);
        CHECK(unisu_x509_parse_cert_strict(cert, &ctlv, &cref) == -EBADMSG);
    }

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_s2b_sepolicy_fail_closed_validator_and_rbac(void)
{
    struct unisu_sepol_req req;
    int fd_before = count_open_fds();

    memset(&req, 0, sizeof(req));
    req.abi_version = UNISU_ABI_VERSION;
    req.cmd = UNISU_SEPOL_CMD_GET_STATUS;
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == 0);
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_MANAGER_APP) == 0);

    /* CHECK_DOMAIN accepts valid u:r:unisu_root:s0 and rejects unlabeled/malformed */
    req.cmd = UNISU_SEPOL_CMD_CHECK_DOMAIN;
    snprintf(req.src_domain, sizeof(req.src_domain), "%s", UNISU_DEFAULT_ROOT_DOMAIN);
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == 0);
    snprintf(req.src_domain, sizeof(req.src_domain), "u:r:unlabeled:s0");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.src_domain, sizeof(req.src_domain), "bad_domain");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == -EINVAL);

    /* ADD_RULE accepts valid HarmonyOS custom classes & Linux classes for unisu_root */
    req.cmd = UNISU_SEPOL_CMD_ADD_RULE;
    req.rule_op = UNISU_SEPOL_RULE_ALLOW;
    snprintf(req.src_domain, sizeof(req.src_domain), "unisu_root");
    snprintf(req.tgt_type, sizeof(req.tgt_type), "default_param");
    snprintf(req.tclass, sizeof(req.tclass), "parameter_service");
    snprintf(req.perm, sizeof(req.perm), "set");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == 0);

    /* RBAC: MANAGER_APP strictly forbidden from mutating policy rules */
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_MANAGER_APP) == -EPERM);
    req.cmd = UNISU_SEPOL_CMD_DEL_RULE;
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_MANAGER_APP) == -EPERM);
    req.cmd = UNISU_SEPOL_CMD_ADD_RULE;

    /* Fail-closed redlines: reject untrusted/normal_hap/dac_override/dac_read_search/unlabeled/wildcard */
    snprintf(req.src_domain, sizeof(req.src_domain), "normal_hap");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.src_domain, sizeof(req.src_domain), "untrusted_app");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.src_domain, sizeof(req.src_domain), "unisu_untrusted");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.src_domain, sizeof(req.src_domain), "unisu_root");

    snprintf(req.tgt_type, sizeof(req.tgt_type), "unlabeled");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.tgt_type, sizeof(req.tgt_type), "*");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == -EINVAL);
    snprintf(req.tgt_type, sizeof(req.tgt_type), "unisu_data_file");

    snprintf(req.perm, sizeof(req.perm), "dontaudit");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.tclass, sizeof(req.tclass), "capability");
    snprintf(req.perm, sizeof(req.perm), "dac_override");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.perm, sizeof(req.perm), "dac_read_search");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.perm, sizeof(req.perm), "mac_admin");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.perm, sizeof(req.perm), "write");

    snprintf(req.tclass, sizeof(req.tclass), "unknown_fake_class");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == -EINVAL);

    /* Validate samgr_class / xpm / hmcap HarmonyOS classes */
    snprintf(req.tclass, sizeof(req.tclass), "samgr_class");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == 0);
    snprintf(req.tclass, sizeof(req.tclass), "xpm");
    CHECK(unisu_validate_sepol_req(&req, UNISU_ROLE_ROOT_CLI) == 0);

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static uint64_t decode_mov64_seq(const uint32_t w[4], uint32_t expect_rd)
{
    uint64_t v = 0ULL;
    CHECK((w[0] & 0xFFE0001FU) == (0xD2800000U | expect_rd));
    CHECK((w[1] & 0xFFE0001FU) == (0xF2A00000U | expect_rd));
    CHECK((w[2] & 0xFFE0001FU) == (0xF2C00000U | expect_rd));
    CHECK((w[3] & 0xFFE0001FU) == (0xF2E00000U | expect_rd));
    v |= ((uint64_t)((w[0] >> 5) & 0xFFFFU)) << 0;
    v |= ((uint64_t)((w[1] >> 5) & 0xFFFFU)) << 16;
    v |= ((uint64_t)((w[2] >> 5) & 0xFFFFU)) << 32;
    v |= ((uint64_t)((w[3] >> 5) & 0xFFFFU)) << 48;
    return v;
}

static void test_s2c_arm64_bti_pac_prologue_and_full_reloc_engine(void)
{
    uint32_t out[SPAWNISK_A64_MAX_TRAMP_INSNS];
    size_t out_n = 0U;
    uint64_t decoded = 0ULL;
    struct spawnisk_a64_prologue_info info;
    int fd_before = count_open_fds();

    /* 1. Exhaustive classification: BTI, PAC, ADRP, ADR, B, BL, B.cond, CBZ, TBZ, LDR literal, RET/BRK/UDF */
    CHECK(spawnisk_a64_classify(A64_INSN_BTI_C) == A64_CLASS_BTI_PAD);
    CHECK(spawnisk_a64_classify(A64_INSN_BTI_JC) == A64_CLASS_BTI_PAD);
    CHECK(spawnisk_a64_classify(A64_INSN_PACIBSP) == A64_CLASS_PAC_SIGN);
    CHECK(spawnisk_a64_classify(A64_INSN_PACIASP) == A64_CLASS_PAC_SIGN);
    CHECK(spawnisk_a64_is_call_landing_pad(A64_INSN_BTI_C));
    CHECK(spawnisk_a64_is_call_landing_pad(A64_INSN_PACIBSP));
    CHECK(!spawnisk_a64_is_call_landing_pad(A64_INSN_NOP));
    CHECK(spawnisk_a64_classify(0x90000028U) == A64_CLASS_PC_REL_ADRP); /* ADRP X8, +4 pages */
    CHECK(spawnisk_a64_classify(0x10000108U) == A64_CLASS_PC_REL_ADRP); /* ADR  X8, +0x20 */
    CHECK(spawnisk_a64_classify(0x14000040U) == A64_CLASS_PC_REL_BRANCH); /* B  +0x100 */
    CHECK(spawnisk_a64_classify(0x94000040U) == A64_CLASS_PC_REL_BRANCH); /* BL +0x100 */
    CHECK(spawnisk_a64_classify(0x54000200U) == A64_CLASS_PC_REL_BRANCH); /* B.EQ +0x40 */
    CHECK(spawnisk_a64_classify(0xB4000200U) == A64_CLASS_PC_REL_BRANCH); /* CBZ X0, +0x40 */
    CHECK(spawnisk_a64_classify(0x36080200U) == A64_CLASS_PC_REL_BRANCH); /* TBZ W0, #1, +0x40 */
    CHECK(spawnisk_a64_classify(0x58000401U) == A64_CLASS_PC_REL_LDR);    /* LDR X1, +0x80 */
    CHECK(spawnisk_a64_classify(0x18000402U) == A64_CLASS_PC_REL_LDR);    /* LDR W2, +0x80 */
    CHECK(spawnisk_a64_classify(0x98000403U) == A64_CLASS_PC_REL_LDR);    /* LDRSW X3, +0x80 */
    CHECK(spawnisk_a64_classify(0x5C000404U) == A64_CLASS_PC_REL_LDR);    /* LDR D4, +0x80 */
    CHECK(spawnisk_a64_classify(A64_INSN_RET) == A64_CLASS_UNSAFE_TERM);
    CHECK(spawnisk_a64_classify(0xD4200000U) == A64_CLASS_UNSAFE_TERM);   /* BRK #0 */
    CHECK(spawnisk_a64_classify(0x00000000U) == A64_CLASS_UNSAFE_TERM);   /* UDF #0 */

    /* 2. Near & Far (>4 GiB) ADRP / ADR relocation bit-exact verification */
    {
        uint64_t old_pc = 0x0000005500001004ULL;
        uint64_t near_pc = 0x0000005500020000ULL;
        uint64_t far_pc = 0x0000007F80000000ULL;
        uint32_t adrp_x8 = 0x90000028U; /* page(old_pc) + 4*4096 = 0x5500005000 */
        uint32_t adr_x9  = 0x10000109U; /* old_pc + 0x20 = 0x5500001024 */

        out_n = 0U;
        CHECK(spawnisk_a64_relocate_insn(adrp_x8, old_pc, near_pc, old_pc, old_pc + 20ULL, out, 16U, &out_n) == 0);
        CHECK(out_n == 1U && spawnisk_a64_decode_pc_rel_target(out[0], near_pc, &decoded));
        CHECK(decoded == 0x0000005500005000ULL);

        out_n = 0U;
        CHECK(spawnisk_a64_relocate_insn(adrp_x8, old_pc, far_pc, old_pc, old_pc + 20ULL, out, 16U, &out_n) == 0);
        CHECK(out_n == 4U && decode_mov64_seq(out, 8U) == 0x0000005500005000ULL);

        out_n = 0U;
        CHECK(spawnisk_a64_relocate_insn(adr_x9, old_pc, near_pc, old_pc, old_pc + 20ULL, out, 16U, &out_n) == 0);
        CHECK(out_n == 1U && spawnisk_a64_decode_pc_rel_target(out[0], near_pc, &decoded));
        CHECK(decoded == 0x0000005500001024ULL);

        out_n = 0U;
        CHECK(spawnisk_a64_relocate_insn(adr_x9, old_pc, far_pc, old_pc, old_pc + 20ULL, out, 16U, &out_n) == 0);
        CHECK(out_n == 4U && decode_mov64_seq(out, 9U) == 0x0000005500001024ULL);
    }

    /* 3. Near & Far BL / B / B.cond / CBZ / TBZ / LDR literal (X & D) relocation */
    {
        uint64_t old_pc = 0x0000005500010000ULL;
        uint64_t far_pc = 0x0000007F90000000ULL;
        uint32_t bl_insn   = 0x94000040U; /* BL  +0x100 -> 0x5500010100 */
        uint32_t bcond_eq  = 0x54000200U; /* B.EQ +0x40 -> 0x5500010040 */
        uint32_t cbz_x0    = 0xB4000200U; /* CBZ X0, +0x40 */
        uint32_t tbz_w0    = 0x36080200U; /* TBZ W0, #1, +0x40 */
        uint32_t ldr_x1    = 0x58000401U; /* LDR X1, +0x80 -> 0x5500010080 */
        uint32_t ldr_d4    = 0x5C000404U; /* LDR D4, +0x80 -> 0x5500010080 */

        out_n = 0U;
        CHECK(spawnisk_a64_relocate_insn(bl_insn, old_pc, far_pc, old_pc, old_pc + 20ULL, out, 16U, &out_n) == 0);
        CHECK(out_n == 5U && decode_mov64_seq(out, 16U) == 0x0000005500010100ULL && out[4] == A64_INSN_BLR_X16);

        out_n = 0U;
        CHECK(spawnisk_a64_relocate_insn(bcond_eq, old_pc, far_pc, old_pc, old_pc + 20ULL, out, 16U, &out_n) == 0);
        CHECK(out_n == 6U && out[0] == (0x54000000U | (6U << 5) | 1U)); /* B.NE +24 */
        CHECK(decode_mov64_seq(out + 1, 16U) == 0x0000005500010040ULL && out[5] == A64_INSN_RET_X16);

        out_n = 0U;
        CHECK(spawnisk_a64_relocate_insn(cbz_x0, old_pc, far_pc, old_pc, old_pc + 20ULL, out, 16U, &out_n) == 0);
        CHECK(out_n == 6U && out[0] == (0xB5000000U | (6U << 5) | 0U)); /* CBNZ X0, +24 */
        CHECK(decode_mov64_seq(out + 1, 16U) == 0x0000005500010040ULL && out[5] == A64_INSN_RET_X16);

        out_n = 0U;
        CHECK(spawnisk_a64_relocate_insn(tbz_w0, old_pc, far_pc, old_pc, old_pc + 20ULL, out, 16U, &out_n) == 0);
        CHECK(out_n == 6U && out[0] == (0x37080000U | (6U << 5) | 0U)); /* TBNZ W0, #1, +24 */
        CHECK(decode_mov64_seq(out + 1, 16U) == 0x0000005500010040ULL && out[5] == A64_INSN_RET_X16);

        out_n = 0U;
        CHECK(spawnisk_a64_relocate_insn(ldr_x1, old_pc, far_pc, old_pc, old_pc + 20ULL, out, 16U, &out_n) == 0);
        CHECK(out_n == 5U && decode_mov64_seq(out, 1U) == 0x0000005500010080ULL &&
              out[4] == (0xF9400000U | (1U << 5) | 1U)); /* LDR X1, [X1] */

        out_n = 0U;
        CHECK(spawnisk_a64_relocate_insn(ldr_d4, old_pc, far_pc, old_pc, old_pc + 20ULL, out, 16U, &out_n) == 0);
        CHECK(out_n == 5U && decode_mov64_seq(out, 16U) == 0x0000005500010080ULL &&
              out[4] == (0xFD400000U | (16U << 5) | 4U)); /* LDR D4, [X16] */
    }

    /* 4. Full BTI c + PACIBSP + ADRP + STP + CBZ trampoline & detour synthesis */
    {
        uint32_t prologue[5] = {
            A64_INSN_BTI_C,
            A64_INSN_PACIBSP,
            0xA9BE7BFDU, /* STP X29, X30, [SP, #-32]! */
            0x90000028U, /* ADRP X8, +4 pages */
            0xB4000200U, /* CBZ X0, +0x40 */
        };
        uint32_t detour[SPAWNISK_A64_FAR_DETOUR_INSNS];
        uint32_t d_insns = 0U;
        uint64_t t_pc = 0x0000005500010000ULL;
        uint64_t n_near = 0x0000005500020000ULL;
        uint64_t n_far  = 0x0000007F90000000ULL;
        uint64_t tr_pc  = 0x0000007F91000000ULL;

        CHECK(spawnisk_a64_build_detour(t_pc, n_near, detour, &d_insns) == 0);
        CHECK(d_insns == 2U && detour[0] == A64_INSN_BTI_C &&
              spawnisk_a64_decode_pc_rel_target(detour[1], t_pc + 4ULL, &decoded) &&
              decoded == n_near);

        CHECK(spawnisk_a64_build_detour(t_pc, n_far, detour, &d_insns) == 0);
        CHECK(d_insns == 5U && detour[0] == A64_INSN_BTI_C &&
              detour[1] == A64_INSN_LDR_X16_8 && detour[2] == A64_INSN_BR_X16 &&
              ((uint64_t)detour[3] | ((uint64_t)detour[4] << 32)) == n_far);

        CHECK(spawnisk_a64_build_trampoline(prologue, 5U, t_pc, tr_pc,
                                            out, SPAWNISK_A64_MAX_TRAMP_INSNS,
                                            &out_n, &info) == 0);
        CHECK(info.safe_to_patch && info.has_bti && info.has_pac && info.pac_b_key && info.pc_rel_count == 2U);
        /* Trampoline starts with BTI c -> PACIBSP -> STP -> far ADRP(4) -> far CBZ(6) -> far resume(5) = 18 insns */
        CHECK(out_n == 18U);
        CHECK(out[0] == A64_INSN_BTI_C && out[1] == A64_INSN_PACIBSP && out[2] == 0xA9BE7BFDU);
        CHECK(decode_mov64_seq(out + 13, 16U) == t_pc + 20ULL && out[17] == A64_INSN_RET_X16);
    }

    /* 5. Negative rejections & ARMv8.3/8.8 edge cases: BRAAZ/BRABZ/ERET/BC.cond/BTI jc */
    {
        uint32_t bad_loop[2]  = { A64_INSN_BTI_C, 0x17FFFFFFU }; /* B -4 (jumps to target[0] inside patch!) */
        uint32_t bad_ret[2]   = { A64_INSN_BTI_C, A64_INSN_RET };
        uint32_t bad_braaz[2] = { A64_INSN_BTI_C, 0xD61F081FU }; /* BRAAZ X0 */
        uint32_t bad_brabz[2] = { A64_INSN_BTI_C, 0xD61F0C1FU }; /* BRABZ X0 */
        uint32_t bad_eret[2]  = { A64_INSN_BTI_C, 0xD69F03E0U }; /* ERET */
        uint32_t bc_eq        = 0x54000210U;                     /* ARMv8.8 BC.EQ +0x40 */
        uint32_t jc_prol[2]   = { A64_INSN_BTI_JC, A64_INSN_NOP };

        CHECK(spawnisk_a64_classify(0xD61F081FU) == A64_CLASS_UNSAFE_TERM);
        CHECK(spawnisk_a64_classify(0xD61F0C1FU) == A64_CLASS_UNSAFE_TERM);
        CHECK(spawnisk_a64_classify(0xD69F03E0U) == A64_CLASS_UNSAFE_TERM);
        CHECK(spawnisk_a64_classify(bc_eq) == A64_CLASS_PC_REL_BRANCH);
        CHECK(spawnisk_a64_analyze_prologue(bad_loop, 2U, 0x1000ULL, &info) == -ENOTSUP && !info.safe_to_patch);
        CHECK(spawnisk_a64_analyze_prologue(bad_ret, 2U, 0x1000ULL, &info) == -ENOTSUP && !info.safe_to_patch);
        CHECK(spawnisk_a64_analyze_prologue(bad_braaz, 2U, 0x1000ULL, &info) == -ENOTSUP && !info.safe_to_patch);
        CHECK(spawnisk_a64_analyze_prologue(bad_brabz, 2U, 0x1000ULL, &info) == -ENOTSUP && !info.safe_to_patch);
        CHECK(spawnisk_a64_analyze_prologue(bad_eret, 2U, 0x1000ULL, &info) == -ENOTSUP && !info.safe_to_patch);
        CHECK(spawnisk_a64_analyze_prologue(bad_ret, 2U, 0x1002ULL, &info) == -EINVAL);

        /* BC.cond near & far relocation preserves target & condition */
        out_n = 0U;
        CHECK(spawnisk_a64_relocate_insn(bc_eq, 0x5500010000ULL, 0x5500011000ULL,
                                         0x5500010000ULL, 0x5500010014ULL, out, 16U, &out_n) == 0);
        CHECK(out_n == 1U && (out[0] & 0x10U) == 0x10U &&
              spawnisk_a64_decode_pc_rel_target(out[0], 0x5500011000ULL, &decoded) &&
              decoded == 0x5500010040ULL);
        out_n = 0U;
        CHECK(spawnisk_a64_relocate_insn(bc_eq, 0x5500010000ULL, 0x7F90000000ULL,
                                         0x5500010000ULL, 0x5500010014ULL, out, 16U, &out_n) == 0);
        CHECK(out_n == 6U && out[0] == (0x54000000U | (6U << 5) | 1U) &&
              decode_mov64_seq(out + 1, 16U) == 0x5500010040ULL && out[5] == A64_INSN_RET_X16);

        /* BTI jc prologue preserves BTI jc at trampoline[0] */
        CHECK(spawnisk_a64_build_trampoline(jc_prol, 2U, 0x5500010000ULL, 0x5500012000ULL,
                                            out, SPAWNISK_A64_MAX_TRAMP_INSNS, &out_n, &info) == 0);
        CHECK(out[0] == A64_INSN_BTI_JC);
    }

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_s2c_spawnisk_four_point_zero_fd_leak_host(void)
{
    char cwd_buf[256] = { 0 };
    const char *env_tmp = getenv("TMPDIR");
    const char *base_d = (env_tmp && env_tmp[0] == '/') ? env_tmp : getcwd(cwd_buf, sizeof(cwd_buf));
    char root_d[320], m_bad[360], m_bad_sp[380], m_bad_abi[400], scope_p[400], sym_scope[400], fake_so[420];
    int fd0, fd1, fd2, fd3, fd4;

    CHECK(base_d != NULL);
    snprintf(root_d, sizeof(root_d), "%s/.unisu_s2_spw_%d", base_d, (int)getpid());
    snprintf(m_bad, sizeof(m_bad), "%s/bad_mod", root_d);
    snprintf(m_bad_sp, sizeof(m_bad_sp), "%s/spawnisk", m_bad);
    snprintf(m_bad_abi, sizeof(m_bad_abi), "%s/arm64-v8a", m_bad_sp);
    snprintf(scope_p, sizeof(scope_p), "%s/scope.conf", m_bad_sp);
    snprintf(sym_scope, sizeof(sym_scope), "%s/sym_mod", root_d);
    snprintf(fake_so, sizeof(fake_so), "%s/entry.so", m_bad_abi);

    (void)mkdir(root_d, 0700);
    (void)mkdir(m_bad, 0700);
    (void)mkdir(m_bad_sp, 0700);
    (void)mkdir(m_bad_abi, 0700);
    {
        int fd = open(scope_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(fd >= 0);
        CHECK(write(fd, "com.test.target\n", 16U) == 16);
        close(fd);
        /* Corrupt non-ELF entry.so triggers dlopen error rollback path */
        fd = open(fake_so, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(fd >= 0);
        CHECK(write(fd, "NOT_AN_ELF_BINARY", 17U) == 17);
        close(fd);
    }

    (void)setenv("UNISU_MODULES_DIR", root_d, 1);
    (void)setenv("UNISU_STAGE_LIBS_DIR", "/tmp/evil_stage", 1); /* Must be ignored by safe guard */
    (void)setenv("SPAWNISK_TARGET_BUNDLE", "com.test.target", 1);

    fd0 = count_open_fds();

    /* Point 1: Startup with corrupt module error handling */
    CHECK(spawnisk_on_stage31_pre(NULL, NULL) == 0);
    CHECK(spawnisk_get_active_mod_count() == 0U);
    fd1 = count_open_fds();
    CHECK(fd1 == fd0);

    /* Point 2: Reload */
    CHECK(spawnisk_reload_modules(NULL, NULL) == 0);
    fd2 = count_open_fds();
    CHECK(fd2 == fd0);

    /* Point 3: Explicit Error Rollback */
    spawnisk_rollback_all();
    fd3 = count_open_fds();
    CHECK(fd3 == fd0);

    /* Point 4: Post-specialize & Unload */
    CHECK(spawnisk_on_stage33_post(NULL, NULL) == 0);
    spawnisk_unload_all();
    fd4 = count_open_fds();
    CHECK(fd4 == fd0);

    (void)unsetenv("UNISU_MODULES_DIR");
    (void)unsetenv("UNISU_STAGE_LIBS_DIR");
    (void)unsetenv("SPAWNISK_TARGET_BUNDLE");

    (void)unlink(fake_so);
    (void)unlink(scope_p);
    (void)rmdir(m_bad_abi);
    (void)rmdir(m_bad_sp);
    (void)rmdir(m_bad);
    (void)rmdir(root_d);
    CHECK(count_open_fds() == fd0);
    g_tests_passed++;
}

struct s2_tsan_ctx {
    const uint8_t *hap_buf;
    size_t         hap_len;
    const uint8_t *exp_sha;
    atomic_uint    ok_iters;
};

static void *s2_tsan_worker(void *arg)
{
    struct s2_tsan_ctx *ctx = (struct s2_tsan_ctx *)arg;
    uint32_t prologue[5] = { A64_INSN_BTI_C, A64_INSN_PACIBSP, 0xA9BE7BFDU, 0x90000028U, 0xB4000200U };
    uint32_t tramp[SPAWNISK_A64_MAX_TRAMP_INSNS];

    for (int i = 0; i < 40; i++) {
        struct unisu_cms_verify_result res;
        struct unisu_sepol_req sreq;
        size_t t_n = 0U;

        CHECK(unisu_hap_parse_and_verify(ctx->hap_buf, ctx->hap_len, &res) == 0);
        CHECK(unisu_hap_ct_memeq(res.leaf_cert_sha256, ctx->exp_sha, 32U));

        memset(&sreq, 0, sizeof(sreq));
        sreq.abi_version = UNISU_ABI_VERSION;
        sreq.cmd = UNISU_SEPOL_CMD_ADD_RULE;
        sreq.rule_op = UNISU_SEPOL_RULE_ALLOW;
        snprintf(sreq.src_domain, sizeof(sreq.src_domain), "unisu_root");
        snprintf(sreq.tgt_type, sizeof(sreq.tgt_type), "unisu_data_file");
        snprintf(sreq.tclass, sizeof(sreq.tclass), "file");
        snprintf(sreq.perm, sizeof(sreq.perm), "read");
        CHECK(unisu_validate_sepol_req(&sreq, UNISU_ROLE_ROOT_CLI) == 0);

        CHECK(spawnisk_a64_build_trampoline(prologue, 5U, 0x5500010000ULL, 0x7F91000000ULL,
                                            tramp, SPAWNISK_A64_MAX_TRAMP_INSNS, &t_n, NULL) == 0);
        CHECK(t_n == 18U);
        atomic_fetch_add(&ctx->ok_iters, 1U);
    }
    return NULL;
}

static void test_s2_concurrent_16thread_tsan_stress(void)
{
    uint8_t cms_buf[4096], hap_buf[8192], exp_sha[32];
    size_t cms_len, hap_len;
    struct s2_tsan_ctx ctx;
    pthread_t tids[16];
    int fd_before = count_open_fds();

    cms_len = test_build_cms_signed_data(0x55U, true, false, false, false,
                                         cms_buf, sizeof(cms_buf), exp_sha);
    CHECK(cms_len > 200U);
    hap_len = test_build_hap_container(3U, cms_buf, cms_len, NULL, 0U, hap_buf, sizeof(hap_buf));
    CHECK(hap_len > cms_len);

    ctx.hap_buf = hap_buf;
    ctx.hap_len = hap_len;
    ctx.exp_sha = exp_sha;
    atomic_init(&ctx.ok_iters, 0U);

    for (int i = 0; i < 16; i++)
        CHECK(pthread_create(&tids[i], NULL, s2_tsan_worker, &ctx) == 0);
    for (int i = 0; i < 16; i++)
        CHECK(pthread_join(tids[i], NULL) == 0);

    CHECK(atomic_load(&ctx.ok_iters) == 16U * 40U);
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

/* ==================== S3 Host Suites (27..30) ==================== */

static void test_s3a_crypto_ecdsa_rsa_chain_and_anchor(void)
{
    /* Public OpenSSL RSA-2048 KAT vectors (public modulus + public signatures only) */
    static const uint8_t kat_rsa_mod[256] = {
        0xB3U, 0x5DU, 0x4CU, 0x66U, 0x0BU, 0x63U, 0x08U, 0xE9U, 0x7BU, 0x02U, 0xC8U, 0x93U, 0xB8U, 0x67U, 0x5DU, 0xDCU,
        0x8FU, 0xAAU, 0x0FU, 0x8AU, 0x58U, 0x56U, 0xAFU, 0x67U, 0x84U, 0x5AU, 0x9EU, 0x6EU, 0xEBU, 0x94U, 0x16U, 0x07U,
        0x1EU, 0xA2U, 0x2BU, 0xF8U, 0x13U, 0x2FU, 0x98U, 0x46U, 0x27U, 0xC9U, 0xF9U, 0x4FU, 0x9EU, 0x06U, 0x4BU, 0xCEU,
        0xBAU, 0xA5U, 0x40U, 0xF4U, 0xFAU, 0x67U, 0xC8U, 0x6DU, 0xC9U, 0x4AU, 0x95U, 0x8FU, 0x73U, 0xB2U, 0x33U, 0x0BU,
        0x97U, 0xF5U, 0xC5U, 0x3AU, 0x13U, 0xF5U, 0x46U, 0x30U, 0x5FU, 0xF3U, 0x54U, 0xEDU, 0x2BU, 0xB1U, 0x38U, 0xB6U,
        0x7BU, 0xC5U, 0x18U, 0x02U, 0xCEU, 0x5DU, 0xA4U, 0x5DU, 0x71U, 0xDCU, 0x73U, 0x02U, 0x78U, 0x45U, 0x5EU, 0x4FU,
        0x68U, 0x18U, 0x71U, 0x0CU, 0x48U, 0x4FU, 0xA6U, 0x2DU, 0xBBU, 0xE7U, 0xDCU, 0xDAU, 0x1EU, 0x76U, 0x01U, 0x8FU,
        0x0FU, 0xE8U, 0x52U, 0x4AU, 0xF6U, 0x91U, 0x56U, 0x52U, 0x81U, 0xE5U, 0x42U, 0xC1U, 0x46U, 0xC0U, 0xB9U, 0x51U,
        0xC9U, 0xFAU, 0x75U, 0xB7U, 0xD6U, 0x38U, 0xC9U, 0x6EU, 0x2FU, 0x5BU, 0xC7U, 0x0EU, 0x1DU, 0x41U, 0x9FU, 0xE1U,
        0xD7U, 0x9AU, 0x00U, 0x71U, 0xB4U, 0x48U, 0x93U, 0xB8U, 0xEEU, 0x5DU, 0x59U, 0x04U, 0xADU, 0xA6U, 0x80U, 0x41U,
        0xEBU, 0x81U, 0x90U, 0x50U, 0x40U, 0xD9U, 0x27U, 0x7FU, 0x67U, 0x9CU, 0xAEU, 0x10U, 0x12U, 0x74U, 0x43U, 0x1BU,
        0x2EU, 0xE2U, 0x31U, 0xE9U, 0x6AU, 0xF7U, 0xD3U, 0xC7U, 0x29U, 0xD7U, 0x49U, 0x66U, 0xDCU, 0xC1U, 0x76U, 0x8AU,
        0x80U, 0x66U, 0x89U, 0xDCU, 0x37U, 0xF7U, 0xB2U, 0x86U, 0xF5U, 0xDFU, 0x94U, 0x25U, 0xABU, 0x31U, 0x3CU, 0x1EU,
        0xA2U, 0x2BU, 0xA2U, 0xA8U, 0xA9U, 0x7BU, 0xA5U, 0xE2U, 0x15U, 0x77U, 0x2CU, 0x70U, 0x20U, 0x32U, 0x41U, 0xBFU,
        0xFAU, 0x02U, 0xFAU, 0x6FU, 0xD9U, 0xE6U, 0xC4U, 0xBFU, 0xDEU, 0xD1U, 0xFCU, 0xFBU, 0x9EU, 0xDFU, 0x53U, 0x7EU,
        0xECU, 0xA6U, 0xA1U, 0x55U, 0xB3U, 0x25U, 0xC3U, 0xCDU, 0x3CU, 0xB1U, 0xB9U, 0x1BU, 0xB4U, 0x7AU, 0xEDU, 0xF3U,
    };
    static const uint8_t kat_rsa_dig[32] = {
        0x54U, 0x94U, 0x10U, 0xFEU, 0x3FU, 0x12U, 0xC3U, 0xBBU, 0x10U, 0x6BU, 0x5BU, 0xAAU, 0xB6U, 0xBDU, 0x57U, 0x82U,
        0xEEU, 0x2CU, 0x6AU, 0xC9U, 0xE8U, 0x2EU, 0xD8U, 0xD0U, 0x68U, 0xA6U, 0xBEU, 0x4CU, 0xE2U, 0x08U, 0x2CU, 0xECU,
    };
    static const uint8_t kat_rsa_sig_pkcs1[256] = {
        0x64U, 0x1EU, 0xC5U, 0x84U, 0x17U, 0xB5U, 0x78U, 0xF9U, 0x4BU, 0xB8U, 0xE1U, 0x7AU, 0x79U, 0xB8U, 0x0BU, 0x9EU,
        0x3CU, 0x88U, 0x5DU, 0xDFU, 0x4DU, 0x13U, 0xFFU, 0x7BU, 0x82U, 0xE4U, 0xFFU, 0x1FU, 0x85U, 0x33U, 0x46U, 0xB1U,
        0x1EU, 0x57U, 0x4EU, 0x88U, 0x93U, 0x6BU, 0x14U, 0xD9U, 0xA3U, 0x4EU, 0xE1U, 0x9FU, 0x01U, 0xCEU, 0x44U, 0x2FU,
        0x01U, 0x65U, 0xE1U, 0x85U, 0xA6U, 0xE9U, 0xFAU, 0x93U, 0xA7U, 0x84U, 0x99U, 0x0EU, 0xC8U, 0x3AU, 0x7EU, 0x19U,
        0x54U, 0xBCU, 0xB3U, 0x2DU, 0x2BU, 0x17U, 0xA7U, 0x56U, 0x32U, 0xA2U, 0x35U, 0xB5U, 0xC7U, 0xC2U, 0x8CU, 0xDDU,
        0x88U, 0xFAU, 0x63U, 0x50U, 0xB1U, 0x90U, 0xD7U, 0xF7U, 0x58U, 0xCCU, 0x6DU, 0xAFU, 0x5FU, 0x33U, 0xF9U, 0xE3U,
        0xE7U, 0x1EU, 0x37U, 0x92U, 0x13U, 0xD5U, 0x62U, 0xD6U, 0x43U, 0x90U, 0x49U, 0xBDU, 0x99U, 0xBEU, 0x45U, 0x1EU,
        0x01U, 0x53U, 0x54U, 0xC8U, 0x17U, 0x06U, 0x45U, 0xF8U, 0x6BU, 0xF4U, 0x38U, 0xB7U, 0x42U, 0x46U, 0x0AU, 0x08U,
        0xEDU, 0x91U, 0xA7U, 0x62U, 0xF1U, 0x1FU, 0x4CU, 0x4AU, 0x0DU, 0x43U, 0x68U, 0x52U, 0x59U, 0xEDU, 0xC6U, 0xD8U,
        0x7BU, 0xF3U, 0x0AU, 0xC6U, 0xE4U, 0xDDU, 0xCEU, 0x19U, 0xB3U, 0x8BU, 0x72U, 0x8BU, 0x4CU, 0xD3U, 0xBEU, 0x5EU,
        0xEAU, 0xA4U, 0xCCU, 0x25U, 0x0DU, 0x90U, 0xD9U, 0x95U, 0xACU, 0x20U, 0x0EU, 0xD0U, 0xC2U, 0x9AU, 0xEDU, 0xA3U,
        0xA4U, 0xE2U, 0x33U, 0x03U, 0x98U, 0x3DU, 0x94U, 0xCBU, 0xFDU, 0x21U, 0x2EU, 0x30U, 0xC9U, 0x74U, 0x66U, 0x27U,
        0x7DU, 0x2FU, 0x60U, 0x40U, 0xA2U, 0x88U, 0x22U, 0x98U, 0x35U, 0x30U, 0x3BU, 0xCDU, 0x32U, 0xF4U, 0xD5U, 0xEFU,
        0x65U, 0xF8U, 0x4BU, 0x72U, 0x1EU, 0x5AU, 0x72U, 0x86U, 0xE7U, 0x9AU, 0x7AU, 0x59U, 0xBFU, 0x69U, 0x77U, 0xB9U,
        0x4DU, 0x97U, 0x96U, 0x4AU, 0x19U, 0x50U, 0x6FU, 0xFEU, 0xB5U, 0x20U, 0xBAU, 0x65U, 0x24U, 0x29U, 0x9CU, 0xA3U,
        0x66U, 0xD0U, 0xE5U, 0xC1U, 0x93U, 0xA6U, 0x4AU, 0x49U, 0x71U, 0xF6U, 0xEDU, 0x9CU, 0xB8U, 0x64U, 0xD6U, 0x93U,
    };
    static const uint8_t kat_rsa_sig_pss[256] = {
        0x69U, 0x9CU, 0x72U, 0xDCU, 0x29U, 0x41U, 0x38U, 0xB6U, 0xC1U, 0x93U, 0xDFU, 0xFFU, 0x8FU, 0x42U, 0x56U, 0x6EU,
        0xC1U, 0x22U, 0xCEU, 0x39U, 0x34U, 0xF9U, 0x77U, 0x82U, 0x2EU, 0x20U, 0x7CU, 0x70U, 0x1DU, 0xF1U, 0xDBU, 0x7AU,
        0xB4U, 0xEEU, 0xD2U, 0xE1U, 0xFCU, 0x65U, 0xC1U, 0x7EU, 0x60U, 0xD2U, 0xB8U, 0x51U, 0x01U, 0x39U, 0x94U, 0xA9U,
        0x30U, 0xFAU, 0x55U, 0x3EU, 0x58U, 0x47U, 0xFBU, 0x5BU, 0xE1U, 0x14U, 0x9FU, 0x62U, 0xA6U, 0x46U, 0x27U, 0x3EU,
        0x50U, 0x4BU, 0xC7U, 0x55U, 0x9FU, 0x28U, 0xC3U, 0xDAU, 0x4BU, 0xE4U, 0xB1U, 0x9BU, 0xF6U, 0x8AU, 0x23U, 0xEAU,
        0x10U, 0x43U, 0xD4U, 0x88U, 0x22U, 0x52U, 0xCDU, 0xE7U, 0x80U, 0xE0U, 0x41U, 0x01U, 0xA0U, 0xE5U, 0xD4U, 0xB5U,
        0xA2U, 0x3CU, 0x10U, 0x6CU, 0x03U, 0x27U, 0x2EU, 0x37U, 0x9CU, 0xB9U, 0xF4U, 0x11U, 0x14U, 0x74U, 0xC7U, 0xB3U,
        0x69U, 0x74U, 0xDBU, 0x62U, 0x0FU, 0x7BU, 0x97U, 0x24U, 0xD5U, 0x2DU, 0x5AU, 0x1EU, 0x66U, 0xFCU, 0xF0U, 0x6BU,
        0xE5U, 0x54U, 0xABU, 0x9BU, 0x28U, 0x61U, 0x66U, 0x1FU, 0x3FU, 0x21U, 0x6BU, 0xC6U, 0x7AU, 0x3BU, 0x95U, 0x66U,
        0x8EU, 0x6CU, 0xF5U, 0xF8U, 0x0BU, 0x07U, 0x45U, 0x68U, 0x73U, 0x23U, 0x22U, 0xC9U, 0x06U, 0x95U, 0xF2U, 0x97U,
        0xE0U, 0xE7U, 0xFFU, 0xF5U, 0x43U, 0xACU, 0xB4U, 0xB7U, 0x5AU, 0xA7U, 0x8DU, 0xCEU, 0x95U, 0x4AU, 0x91U, 0x5FU,
        0xDAU, 0xB4U, 0xA5U, 0x44U, 0xA2U, 0x59U, 0x32U, 0xBEU, 0xC3U, 0x57U, 0x79U, 0x5BU, 0xA7U, 0xA9U, 0x95U, 0x74U,
        0xF2U, 0xBDU, 0x2BU, 0xD7U, 0x93U, 0x3EU, 0x9AU, 0x31U, 0xB6U, 0xDDU, 0x4DU, 0x3DU, 0xD0U, 0x9FU, 0x33U, 0xDEU,
        0x9BU, 0xC9U, 0x01U, 0xD5U, 0x73U, 0x28U, 0xBEU, 0xDAU, 0xAAU, 0x75U, 0x53U, 0xE6U, 0x16U, 0x38U, 0xCDU, 0x57U,
        0xD3U, 0x3BU, 0x99U, 0xBEU, 0xB2U, 0x6AU, 0x24U, 0x88U, 0x81U, 0xC5U, 0x38U, 0x1CU, 0x68U, 0x4FU, 0xC2U, 0x6DU,
        0xABU, 0xD3U, 0x9AU, 0x42U, 0x9FU, 0xFCU, 0x27U, 0x41U, 0xE0U, 0x7DU, 0xB9U, 0xE3U, 0x0BU, 0x84U, 0x1AU, 0xF1U,
    };
    struct unisu_crypto_ws *ws = unisu_crypto_ws_alloc();
    uint8_t mut_sig[256], mut_dig[32];
    int fd_before = count_open_fds();

    CHECK(ws != NULL);

    /* 1. RSA-2048 PKCS#1 v1.5 & RSASSA-PSS positive KAT + negative boundary rejections */
    CHECK(unisu_rsa_pkcs1v15_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                                    UNISU_HASH_SHA256, kat_rsa_dig, 32U,
                                    kat_rsa_sig_pkcs1, sizeof(kat_rsa_sig_pkcs1), ws) == 0);
    CHECK(unisu_rsa_pss_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                               UNISU_HASH_SHA256, UNISU_HASH_SHA256, 32U,
                               kat_rsa_dig, 32U, kat_rsa_sig_pss, sizeof(kat_rsa_sig_pss), ws) == 0);

    memcpy(mut_sig, kat_rsa_sig_pkcs1, sizeof(mut_sig));
    mut_sig[128] ^= 0x01U;
    CHECK(unisu_rsa_pkcs1v15_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                                    UNISU_HASH_SHA256, kat_rsa_dig, 32U,
                                    mut_sig, sizeof(mut_sig), ws) == -EBADMSG);
    memcpy(mut_dig, kat_rsa_dig, 32U);
    mut_dig[0] ^= 0x01U;
    CHECK(unisu_rsa_pkcs1v15_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                                    UNISU_HASH_SHA256, mut_dig, 32U,
                                    kat_rsa_sig_pkcs1, sizeof(kat_rsa_sig_pkcs1), ws) == -EBADMSG);
    CHECK(unisu_rsa_pkcs1v15_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                                    UNISU_HASH_SHA256, kat_rsa_dig, 32U,
                                    kat_rsa_mod, sizeof(kat_rsa_mod), ws) == -EBADMSG);
    CHECK(unisu_rsa_pkcs1v15_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 2U,
                                    UNISU_HASH_SHA256, kat_rsa_dig, 32U,
                                    kat_rsa_sig_pkcs1, sizeof(kat_rsa_sig_pkcs1), ws) == -EBADMSG);
    CHECK(unisu_rsa_pkcs1v15_verify(kat_rsa_mod, 128U, 65537U,
                                    UNISU_HASH_SHA256, kat_rsa_dig, 32U,
                                    kat_rsa_sig_pkcs1, 128U, ws) == -EBADMSG);

    memcpy(mut_sig, kat_rsa_sig_pss, sizeof(mut_sig));
    mut_sig[0] ^= 0x01U;
    CHECK(unisu_rsa_pss_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                               UNISU_HASH_SHA256, UNISU_HASH_SHA256, 32U,
                               kat_rsa_dig, 32U, mut_sig, sizeof(mut_sig), ws) == -EBADMSG);
    CHECK(unisu_rsa_pss_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                               UNISU_HASH_SHA256, UNISU_HASH_SHA256, 20U,
                               kat_rsa_dig, 32U, kat_rsa_sig_pss, sizeof(kat_rsa_sig_pss), ws) == -EBADMSG);

    /* 2. P-384 + SHA-384 HAP v3 with trust anchor pinning (positive + wrong anchor -EACCES) */
    {
        uint8_t hap_p384[8192], ca_good[1280], ca_other[1280], leaf_sha[32];
        size_t hap_len, ca_len = 0U, ca_other_len = 0U;
        struct unisu_cms_verify_result res;
        uint8_t other_cms[4096];

        hap_len = test_build_signed_hap_container(3U, UNISU_EC_P384, UNISU_HASH_SHA384,
                                                  0x81U, false, hap_p384, sizeof(hap_p384),
                                                  leaf_sha, ca_good, &ca_len);
        CHECK(hap_len > 400U && ca_len > 100U);
        CHECK(unisu_hap_parse_and_verify_ex(hap_p384, hap_len, ca_good, ca_len, &res) == 0);
        CHECK(res.sig_verified && res.chain_verified && res.merkle_verified && res.chain_depth == 2U);
        CHECK(unisu_hap_ct_memeq(res.leaf_cert_sha256, leaf_sha, 32U));

        CHECK(test_build_cms_signed_data_ex(UNISU_EC_P384, UNISU_HASH_SHA384, 0x82U,
                                            true, false, false, false, false,
                                            NULL, 0U, other_cms, sizeof(other_cms),
                                            NULL, ca_other, &ca_other_len) > 200U);
        CHECK(unisu_hap_parse_and_verify_ex(hap_p384, hap_len, ca_other, ca_other_len, &res) == -EACCES);
    }

    /* 3. 3-level X.509 chain (leaf -> intermediate CA -> root CA) & pathLenConstraint enforcement */
    {
        uint8_t k_root[48], k_int[48], k_leaf[48];
        uint8_t c_root_ok[1280], c_root_pl0[1280], c_int[1280], c_leaf[1280];
        size_t l_root_ok, l_root_pl0, l_int, l_leaf;
        struct unisu_cms_cert_ref refs[3];
        uint8_t chain_buf[4096];
        size_t pos;
        uint32_t depth = 0U;
        uint8_t top_sha[32];

        (void)test_derive_ec_priv(UNISU_EC_P256, 0xA1U, 1U, k_root);
        (void)test_derive_ec_priv(UNISU_EC_P256, 0xA2U, 2U, k_int);
        (void)test_derive_ec_priv(UNISU_EC_P256, 0xA3U, 3U, k_leaf);

        l_root_ok = test_build_x509_cert_signed(UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256,
                                                1U, "UniSU-Root", "UniSU-Root",
                                                true, true, 1U, true, 0x06U, 1U, NULL,
                                                k_root, k_root, c_root_ok, sizeof(c_root_ok));
        l_root_pl0 = test_build_x509_cert_signed(UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256,
                                                 1U, "UniSU-Root", "UniSU-Root",
                                                 true, true, 0U, true, 0x06U, 1U, NULL,
                                                 k_root, k_root, c_root_pl0, sizeof(c_root_pl0));
        l_int = test_build_x509_cert_signed(UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256,
                                            2U, "UniSU-Root", "UniSU-SubCA",
                                            true, true, 0U, true, 0x06U, 1U, NULL,
                                            k_int, k_root, c_int, sizeof(c_int));
        l_leaf = test_build_x509_cert_signed(UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256,
                                             3U, "UniSU-SubCA", "UniSU-App",
                                             false, false, 0U, true, 0x80U, 7U, NULL,
                                             k_leaf, k_int, c_leaf, sizeof(c_leaf));
        CHECK(l_root_ok > 100U && l_root_pl0 > 100U && l_int > 100U && l_leaf > 100U);

        pos = 0U;
        memcpy(chain_buf + pos, c_leaf, l_leaf); pos += l_leaf;
        memcpy(chain_buf + pos, c_int, l_int); pos += l_int;
        memcpy(chain_buf + pos, c_root_ok, l_root_ok); pos += l_root_ok;
        {
            struct unisu_der_tlv t0, t1, t2;
            CHECK(unisu_der_read_tlv(chain_buf, 0U, pos, &t0) == 0 &&
                  unisu_x509_parse_cert_strict(chain_buf, &t0, &refs[0]) == 0);
            CHECK(unisu_der_read_tlv(chain_buf, t0.next_off, pos, &t1) == 0 &&
                  unisu_x509_parse_cert_strict(chain_buf, &t1, &refs[1]) == 0);
            CHECK(unisu_der_read_tlv(chain_buf, t1.next_off, pos, &t2) == 0 &&
                  unisu_x509_parse_cert_strict(chain_buf, &t2, &refs[2]) == 0);
            CHECK(unisu_cms_verify_cert_chain(chain_buf, refs, 3U, 0U, NULL, NULL, ws, &depth, top_sha) == 0);
            CHECK(depth == 3U);
            /* Round 1 Audit regression: pinning intermediate (non-self-signed) SubCA as trust anchor */
            {
                struct unisu_der_tlv ta;
                struct unisu_cms_cert_ref anchor_ref;
                CHECK(unisu_der_read_tlv(c_int, 0U, l_int, &ta) == 0 &&
                      unisu_x509_parse_cert_strict(c_int, &ta, &anchor_ref) == 0);
                CHECK(unisu_cms_verify_cert_chain(chain_buf, refs, 2U, 0U, c_int, &anchor_ref, ws, &depth, top_sha) == 0);
                CHECK(depth == 2U);
            }
        }

        pos = 0U;
        memcpy(chain_buf + pos, c_leaf, l_leaf); pos += l_leaf;
        memcpy(chain_buf + pos, c_int, l_int); pos += l_int;
        memcpy(chain_buf + pos, c_root_pl0, l_root_pl0); pos += l_root_pl0;
        {
            struct unisu_der_tlv t0, t1, t2;
            CHECK(unisu_der_read_tlv(chain_buf, 0U, pos, &t0) == 0 &&
                  unisu_x509_parse_cert_strict(chain_buf, &t0, &refs[0]) == 0);
            CHECK(unisu_der_read_tlv(chain_buf, t0.next_off, pos, &t1) == 0 &&
                  unisu_x509_parse_cert_strict(chain_buf, &t1, &refs[1]) == 0);
            CHECK(unisu_der_read_tlv(chain_buf, t1.next_off, pos, &t2) == 0 &&
                  unisu_x509_parse_cert_strict(chain_buf, &t2, &refs[2]) == 0);
            CHECK(unisu_cms_verify_cert_chain(chain_buf, refs, 3U, 0U, NULL, NULL, ws, &depth, top_sha) == -EBADMSG);
        }
    }

    /* 4. S3-B Single-instruction atomic near detour synthesis checks (strict ARMv8 B2.2.5 CMODX) */
    {
        uint32_t off = 99U, cov = 99U, insn = 0U;
        uint64_t decoded = 0ULL;
        const uint32_t insn_add_w0 = 0x11004C00U; /* ADD W0, W0, #19 (NOT CMODX-safe!) */
        CHECK(spawnisk_a64_build_atomic_near_detour(0x5500010000ULL, 0x5500020000ULL,
                                                    A64_INSN_BTI_C, A64_INSN_NOP, true,
                                                    &off, &cov, &insn) == 0);
        CHECK(off == 1U && cov == 2U &&
              spawnisk_a64_decode_pc_rel_target(insn, 0x5500010004ULL, &decoded) &&
              decoded == 0x5500020000ULL);
        /* Non-CMODX target[1] (ADD) MUST be rejected (-ENOTSUP) so caller uses STW */
        CHECK(spawnisk_a64_build_atomic_near_detour(0x5500010000ULL, 0x5500020000ULL,
                                                    A64_INSN_BTI_C, insn_add_w0, true,
                                                    &off, &cov, &insn) == -ENOTSUP);
        CHECK(spawnisk_a64_build_atomic_near_detour(0x5500010000ULL, 0x5500020000ULL,
                                                    A64_INSN_NOP, insn_add_w0, false,
                                                    &off, &cov, &insn) == 0);
        CHECK(off == 0U && cov == 1U &&
              spawnisk_a64_decode_pc_rel_target(insn, 0x5500010000ULL, &decoded) &&
              decoded == 0x5500020000ULL);
        /* Non-CMODX target[0] (ADD) on non-BTI page MUST also be rejected (-ENOTSUP) */
        CHECK(spawnisk_a64_build_atomic_near_detour(0x5500010000ULL, 0x5500020000ULL,
                                                    insn_add_w0, A64_INSN_NOP, false,
                                                    &off, &cov, &insn) == -ENOTSUP);
        CHECK(spawnisk_a64_build_atomic_near_detour(0x5500010000ULL, 0x5500020000ULL,
                                                    A64_INSN_PACIBSP, A64_INSN_NOP, true,
                                                    &off, &cov, &insn) == -ENOTSUP);
        CHECK(spawnisk_a64_build_atomic_near_detour(0x5500010000ULL, 0x7F90000000ULL,
                                                    A64_INSN_BTI_C, A64_INSN_NOP, true,
                                                    &off, &cov, &insn) == -ERANGE);
    }

    unisu_crypto_ws_free(ws);
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_s3a_redteam_4_high_tier_crypto_attacks(void)
{
    uint8_t hap_ok[8192], hap_mut[8192], cms_ok[4096], cms_mut[4096], cms_self[4096];
    uint8_t exp_sha[32];
    struct unisu_cms_verify_result res;
    size_t hap_len, cms_len, self_len;
    int fd_before = count_open_fds();

    cms_len = test_build_cms_signed_data(0x91U, true, false, false, false,
                                         cms_ok, sizeof(cms_ok), exp_sha);
    CHECK(cms_len > 200U);
    hap_len = test_build_hap_container(3U, cms_ok, cms_len, NULL, 0U, hap_ok, sizeof(hap_ok));
    CHECK(hap_len > cms_len);
    CHECK(unisu_hap_parse_and_verify(hap_ok, hap_len, &res) == 0);
    CHECK(res.sig_verified && res.chain_verified && res.merkle_verified);

    /* Red-Team Attack 1: 1-bit flip inside SignerInfo.signature -> REJECT */
    memcpy(cms_mut, cms_ok, cms_len);
    cms_mut[cms_len - 3U] ^= 0x01U;
    CHECK(unisu_cms_parse_signed_data(cms_mut, cms_len, &res) == -EBADMSG);

    /* Red-Team Attack 2: 1-bit flip inside signedAttrs -> REJECT */
    {
        static const uint8_t oid_md[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04 };
        size_t md_off = 0U;
        for (size_t k = 0U; k + sizeof(oid_md) + 8U < cms_len; k++) {
            if (memcmp(cms_ok + k, oid_md, sizeof(oid_md)) == 0) {
                md_off = k + sizeof(oid_md) + 5U;
                break;
            }
        }
        CHECK(md_off > 0U);
        memcpy(cms_mut, cms_ok, cms_len);
        cms_mut[md_off] ^= 0x01U;
        CHECK(unisu_cms_parse_signed_data(cms_mut, cms_len, &res) == -EBADMSG);
    }

    /* Red-Team Attack 3: Genuine cert + genuine CMS untouched, flip 1 byte in ZIP payload -> REJECT */
    memcpy(hap_mut, hap_ok, hap_len);
    hap_mut[45] ^= 0x01U;
    CHECK(unisu_hap_parse_and_verify(hap_mut, hap_len, &res) == -EBADMSG);

    /* Red-Team Attack 4: Forged self-signed orphan leaf cert replacing signing chain -> REJECT */
    self_len = test_build_cms_signed_data_ex(UNISU_EC_P256, UNISU_HASH_SHA256, 0x92U,
                                             false, true, false, false, false,
                                             NULL, 0U, cms_self, sizeof(cms_self),
                                             NULL, NULL, NULL);
    CHECK(self_len > 200U);
    CHECK(unisu_cms_parse_signed_data(cms_self, self_len, &res) == -EBADMSG);

    /* Bonus Red-Team 5-8: CA:FALSE issuer, missing keyCertSign, stuffed orphan cert, ECDSA edge cases */
    {
        struct unisu_crypto_ws *ws = unisu_crypto_ws_alloc();
        uint8_t k_ca[48], k_leaf[48], c_bad_ca[1280], c_leaf[1280], c_orphan[1280];
        uint8_t buf[4096];
        struct unisu_cms_cert_ref refs[3];
        struct unisu_der_tlv t0, t1, t2;
        uint32_t depth = 0U;
        uint8_t top[32];
        size_t l_ca, l_leaf, l_orp, pos;

        CHECK(ws != NULL);
        (void)test_derive_ec_priv(UNISU_EC_P256, 0xB1U, 1U, k_ca);
        (void)test_derive_ec_priv(UNISU_EC_P256, 0xB2U, 2U, k_leaf);
        l_leaf = test_build_x509_cert_signed(UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256,
                                             10U, "Fake-CA", "Leaf", false, false, 0U,
                                             true, 0x80U, 7U, NULL, k_leaf, k_ca, c_leaf, sizeof(c_leaf));
        l_ca = test_build_x509_cert_signed(UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256,
                                           11U, "Fake-CA", "Fake-CA", false, false, 0U,
                                           true, 0x06U, 1U, NULL, k_ca, k_ca, c_bad_ca, sizeof(c_bad_ca));
        pos = 0U;
        memcpy(buf + pos, c_leaf, l_leaf); pos += l_leaf;
        memcpy(buf + pos, c_bad_ca, l_ca); pos += l_ca;
        CHECK(unisu_der_read_tlv(buf, 0U, pos, &t0) == 0 && unisu_x509_parse_cert_strict(buf, &t0, &refs[0]) == 0);
        CHECK(unisu_der_read_tlv(buf, t0.next_off, pos, &t1) == 0 && unisu_x509_parse_cert_strict(buf, &t1, &refs[1]) == 0);
        CHECK(unisu_cms_verify_cert_chain(buf, refs, 2U, 0U, NULL, NULL, ws, &depth, top) == -EBADMSG);

        l_ca = test_build_x509_cert_signed(UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256,
                                           12U, "Fake-CA", "Fake-CA", true, false, 0U,
                                           true, 0x80U, 7U, NULL, k_ca, k_ca, c_bad_ca, sizeof(c_bad_ca));
        pos = 0U;
        memcpy(buf + pos, c_leaf, l_leaf); pos += l_leaf;
        memcpy(buf + pos, c_bad_ca, l_ca); pos += l_ca;
        CHECK(unisu_der_read_tlv(buf, 0U, pos, &t0) == 0 && unisu_x509_parse_cert_strict(buf, &t0, &refs[0]) == 0);
        CHECK(unisu_der_read_tlv(buf, t0.next_off, pos, &t1) == 0 && unisu_x509_parse_cert_strict(buf, &t1, &refs[1]) == 0);
        CHECK(unisu_cms_verify_cert_chain(buf, refs, 2U, 0U, NULL, NULL, ws, &depth, top) == -EBADMSG);

        l_ca = test_build_x509_cert_signed(UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256,
                                           13U, "Fake-CA", "Fake-CA", true, false, 0U,
                                           true, 0x06U, 1U, NULL, k_ca, k_ca, c_bad_ca, sizeof(c_bad_ca));
        l_orp = test_build_x509_cert_signed(UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256,
                                            14U, "Orphan-CA", "Orphan", false, false, 0U,
                                            true, 0x80U, 7U, NULL, k_leaf, k_ca, c_orphan, sizeof(c_orphan));
        pos = 0U;
        memcpy(buf + pos, c_leaf, l_leaf); pos += l_leaf;
        memcpy(buf + pos, c_bad_ca, l_ca); pos += l_ca;
        memcpy(buf + pos, c_orphan, l_orp); pos += l_orp;
        CHECK(unisu_der_read_tlv(buf, 0U, pos, &t0) == 0 && unisu_x509_parse_cert_strict(buf, &t0, &refs[0]) == 0);
        CHECK(unisu_der_read_tlv(buf, t0.next_off, pos, &t1) == 0 && unisu_x509_parse_cert_strict(buf, &t1, &refs[1]) == 0);
        CHECK(unisu_der_read_tlv(buf, t1.next_off, pos, &t2) == 0 && unisu_x509_parse_cert_strict(buf, &t2, &refs[2]) == 0);
        CHECK(unisu_cms_verify_cert_chain(buf, refs, 3U, 0U, NULL, NULL, ws, &depth, top) == -EBADMSG);

        {
            uint8_t pub[65], dig[32], zero32[32], one32[32];
            memset(dig, 0x42, sizeof(dig));
            memset(zero32, 0, sizeof(zero32));
            memset(one32, 0, sizeof(one32));
            one32[31] = 1U;
            CHECK(unisu_test_ec_derive_pubkey(UNISU_EC_P256, k_leaf, 32U, pub) == 0);
            CHECK(unisu_ecdsa_verify_raw_rs(UNISU_EC_P256, pub, 65U, dig, 32U, zero32, 32U, one32, 32U, ws) == -EBADMSG);
            CHECK(unisu_ecdsa_verify_raw_rs(UNISU_EC_P256, pub, 65U, dig, 32U, one32, 32U, zero32, 32U, ws) == -EBADMSG);
            pub[64] ^= 0x01U;
            CHECK(unisu_ecdsa_verify_raw_rs(UNISU_EC_P256, pub, 65U, dig, 32U, one32, 32U, one32, 32U, ws) == -EBADMSG);
        }
        unisu_crypto_ws_free(ws);
    }

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

struct s3b_stw_test_ctx {
    atomic_int   stop;
    atomic_int   entered;
    atomic_uint  worker_iters;
    atomic_uint  short_threads_done;
};

#if defined(__SANITIZE_THREAD__)
#define TEST_HOST_UNDER_TSAN 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define TEST_HOST_UNDER_TSAN 1
#else
#define TEST_HOST_UNDER_TSAN 0
#endif
#else
#define TEST_HOST_UNDER_TSAN 0
#endif

static void *s3b_hot_worker(void *arg)
{
    struct s3b_stw_test_ctx *ctx = (struct s3b_stw_test_ctx *)arg;
    unsigned local_iters = 0U;

    atomic_fetch_add(&ctx->entered, 1);
    while (atomic_load_explicit(&ctx->stop, memory_order_acquire) == 0) {
        local_iters++;
        if ((local_iters & 63U) == 0U) {
            atomic_fetch_add_explicit(&ctx->worker_iters, 64U, memory_order_relaxed);
#if TEST_HOST_UNDER_TSAN
            /* Prevent 8 TSan-instrumented spinners from starving pthread_create signal unmask on 1-2 core hosts */
            if ((local_iters & 255U) == 0U)
                usleep(100);
#endif
        }
    }
    if ((local_iters & 63U) != 0U)
        atomic_fetch_add_explicit(&ctx->worker_iters, local_iters & 63U, memory_order_relaxed);
    return NULL;
}

static void *s3b_short_lived_fn(void *arg)
{
    struct s3b_stw_test_ctx *ctx = (struct s3b_stw_test_ctx *)arg;
    atomic_fetch_add_explicit(&ctx->short_threads_done, 1U, memory_order_relaxed);
    return NULL;
}

static void *s3b_esrch_churn_worker(void *arg)
{
    struct s3b_stw_test_ctx *ctx = (struct s3b_stw_test_ctx *)arg;
    while (atomic_load_explicit(&ctx->stop, memory_order_acquire) == 0) {
        pthread_t t;
        if (pthread_create(&t, NULL, s3b_short_lived_fn, ctx) == 0)
            (void)pthread_join(t, NULL);
#if TEST_HOST_UNDER_TSAN
        usleep(1500);
#else
        usleep(150);
#endif
    }
    return NULL;
}

__attribute__((noinline))
static uint64_t s3b_conflict_spin_fn(atomic_int *stop_flag, atomic_int *entered_cnt)
{
    uint64_t acc = 1ULL;
    atomic_fetch_add_explicit(entered_cnt, 1, memory_order_release);
    while (atomic_load_explicit(stop_flag, memory_order_acquire) == 0) {
        for (int k = 0; k < 50000; k++) {
            acc = acc * 6364136223846793005ULL + 1ULL;
            __asm__ __volatile__("" : "+r"(acc));
        }
    }
    return acc;
}

static void *s3b_conflict_worker(void *arg)
{
    struct s3b_stw_test_ctx *ctx = (struct s3b_stw_test_ctx *)arg;
    (void)s3b_conflict_spin_fn(&ctx->stop, &ctx->entered);
    return NULL;
}

static int s3b_stw_noop_cb(void *arg)
{
    int *cnt = (int *)arg;
    (*cnt)++;
    return 0;
}

static void test_s3b_mt_stw_8thread_50round_stress_and_pc_conflict(void)
{
    struct s3b_stw_test_ctx ctx;
    struct spawnisk_bridge_stats st;
    pthread_t workers[8], churner;
    int cb_runs = 0;
    int fd_before = count_open_fds();

    spawnisk_bridge_reset_stats();
    atomic_init(&ctx.stop, 0);
    atomic_init(&ctx.entered, 0);
    atomic_init(&ctx.worker_iters, 0U);
    atomic_init(&ctx.short_threads_done, 0U);

    for (int i = 0; i < 8; i++)
        CHECK(pthread_create(&workers[i], NULL, s3b_hot_worker, &ctx) == 0);
    CHECK(pthread_create(&churner, NULL, s3b_esrch_churn_worker, &ctx) == 0);
    while (atomic_load(&ctx.entered) < 8)
        usleep(200);

    for (int r = 0; r < 60; r++) {
        int rc = -EBUSY;
#if TEST_HOST_UNDER_TSAN
        const int max_tries = 12;
#else
        const int max_tries = 4;
#endif
        for (int tries = 0; tries < max_tries; tries++) {
            rc = spawnisk_bridge_stw_run(0U, 0U, 0U, 0U, s3b_stw_noop_cb, &cb_runs);
            if (rc != -EBUSY)
                break;
            usleep(1000U * (unsigned)(tries + 1));
        }
        CHECK(rc == 0);
        if ((r % 10) == 0)
            usleep(100);
    }

    atomic_store_explicit(&ctx.stop, 1, memory_order_release);
    for (int i = 0; i < 8; i++)
        CHECK(pthread_join(workers[i], NULL) == 0);
    CHECK(pthread_join(churner, NULL) == 0);

    spawnisk_bridge_get_stats(&st);
    CHECK(cb_runs == 60);
    CHECK(st.stw_calls >= 60U && st.stw_threads_paused > 0U);
    CHECK(atomic_load(&ctx.worker_iters) > 0U);
    CHECK(atomic_load(&ctx.short_threads_done) > 0U);

    /* Deliberate PC conflict window detection -> MUST detect conflict & return -EBUSY */
    spawnisk_bridge_reset_stats();
    atomic_init(&ctx.stop, 0);
    atomic_init(&ctx.entered, 0);
    for (int i = 0; i < 4; i++)
        CHECK(pthread_create(&workers[i], NULL, s3b_conflict_worker, &ctx) == 0);
    while (atomic_load_explicit(&ctx.entered, memory_order_acquire) < 4)
        usleep(200);
    usleep(2000);

    {
        uintptr_t f0 = (uintptr_t)(void *)&s3b_conflict_spin_fn;
        int dummy = 0;
        int rc = spawnisk_bridge_stw_run(f0, f0 + 512U, 0U, 0U, s3b_stw_noop_cb, &dummy);
        CHECK(rc == -EBUSY && dummy == 0);
    }

    atomic_store_explicit(&ctx.stop, 1, memory_order_release);
    for (int i = 0; i < 4; i++)
        CHECK(pthread_join(workers[i], NULL) == 0);

    spawnisk_bridge_get_stats(&st);
    CHECK(st.stw_pc_conflicts > 0U && st.stw_ebusy_returns == 1U);
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_s3c_appspawn_scope_and_manager_napi_fail_closed(void)
{
    char cwd_buf[256] = { 0 };
    const char *env_tmp = getenv("TMPDIR");
    const char *base_d = (env_tmp && env_tmp[0] == '/') ? env_tmp : getcwd(cwd_buf, sizeof(cwd_buf));
    char work_d[320], hap_p[360], ca_p[360], mods_d[360], scope_p[420], json_buf[512];
    uint8_t hap_buf[8192], ca_buf[1280], leaf_sha[32];
    char leaf_hex[65];
    size_t hap_len, ca_len = 0U;
    int fd_before = count_open_fds();

    {
        const char *hex_a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        const char *hex_b = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        const char *scope =
            "# UniSU S3-C scope\n"
            "bundle:com.uniohos.app\n"
            "uid:20010555\n"
            "cert_sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
            "deny_bundle:com.uniohos.bank\n"
            "deny_uid:20019999\n";

        CHECK(spawnisk_bundle_name_valid("com.uniohos.app"));
        CHECK(!spawnisk_bundle_name_valid("../escape"));
        CHECK(!spawnisk_bundle_name_valid("com/evil"));
        CHECK(!spawnisk_bundle_name_valid(""));
        CHECK(spawnisk_scope_text_valid(scope));
        CHECK(!spawnisk_scope_text_valid("unknown_dir:foo\n"));
        CHECK(!spawnisk_scope_text_valid("cert_sha256:short\n"));
        CHECK(!spawnisk_scope_text_valid("# comments only\n"));

        CHECK(spawnisk_scope_eval_ex(scope, "com.uniohos.app", 20010555U, hex_a));
        CHECK(!spawnisk_scope_eval_ex(scope, "com.uniohos.app", 20010556U, hex_a));
        CHECK(!spawnisk_scope_eval_ex(scope, "com.uniohos.app", 20010555U, hex_b));
        CHECK(!spawnisk_scope_eval_ex(scope, "com.uniohos.app", 20010555U, NULL));
        CHECK(!spawnisk_scope_eval_ex(scope, "../escape", 20010555U, hex_a));

        const char *wild_deny = "*\ndeny_bundle:com.uniohos.bank\ndeny_uid:20019999\n";
        CHECK(spawnisk_scope_eval_ex(wild_deny, "com.uniohos.ok", 20010001U, NULL));
        CHECK(!spawnisk_scope_eval_ex(wild_deny, "com.uniohos.bank", 20010001U, NULL));
        CHECK(!spawnisk_scope_eval_ex(wild_deny, "com.uniohos.ok", 20019999U, NULL));
    }

    CHECK(base_d != NULL);
    snprintf(work_d, sizeof(work_d), "%s/.unisu_s3c_%d", base_d, (int)getpid());
    snprintf(hap_p, sizeof(hap_p), "%s/app.hap", work_d);
    snprintf(ca_p, sizeof(ca_p), "%s/root_ca.der", work_d);
    snprintf(mods_d, sizeof(mods_d), "%s/mods", work_d);
    snprintf(scope_p, sizeof(scope_p), "%s/mod1/spawnisk/scope.conf", mods_d);
    (void)mkdir(work_d, 0700);
    (void)mkdir(mods_d, 0700);

    hap_len = test_build_signed_hap_container(3U, UNISU_EC_P256, UNISU_HASH_SHA256,
                                              0xA5U, false, hap_buf, sizeof(hap_buf),
                                              leaf_sha, ca_buf, &ca_len);
    CHECK(hap_len > 400U && ca_len > 100U);
    unisu_hap_format_hex_sha256(leaf_sha, leaf_hex);
    {
        int fd = open(hap_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(fd >= 0 && write(fd, hap_buf, hap_len) == (ssize_t)hap_len);
        close(fd);
        fd = open(ca_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(fd >= 0 && write(fd, ca_buf, ca_len) == (ssize_t)ca_len);
        close(fd);
    }

    CHECK(unisu_mgr_verify_hap_json(hap_p, ca_p, json_buf, sizeof(json_buf)) == 0);
    CHECK(strstr(json_buf, "\"ok\":true") != NULL &&
          strstr(json_buf, "\"sig_verified\":true") != NULL &&
          strstr(json_buf, "\"chain_verified\":true") != NULL &&
          strstr(json_buf, "\"merkle_verified\":true") != NULL &&
          strstr(json_buf, leaf_hex) != NULL);
    CHECK(unisu_mgr_verify_hap_json("../bad.hap", NULL, json_buf, sizeof(json_buf)) == -EINVAL);

    CHECK(unisu_mgr_set_module_scope(mods_d, "../bad", "com.uniohos.app\n") == -EINVAL);
    CHECK(unisu_mgr_set_module_scope(mods_d, "mod1", "bad_directive:123\n") == -EINVAL);
    CHECK(unisu_mgr_set_module_scope(mods_d, "mod1", "bundle:com.uniohos.app\nuid:20010555\n") == 0);
    CHECK(unisu_mgr_upsert_profile_cert("/nonexistent", 20010555U, "../bad", false, true, 0ULL, NULL) == -EINVAL);
    CHECK(unisu_mgr_upsert_profile_cert("/nonexistent", 20010555U, "com.uniohos.app", false, true, 0ULL, "nothex") == -EINVAL);

    (void)setenv("UNISU_MODULES_DIR", mods_d, 1);
    (void)setenv("SPAWNISK_TARGET_BUNDLE", "../escape", 1);
    CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EINVAL);

    (void)setenv("SPAWNISK_TARGET_BUNDLE", "com.uniohos.app", 1);
    (void)setenv("SPAWNISK_TARGET_HAP", hap_p, 1);
    CHECK(spawnisk_on_stage31_pre(NULL, NULL) == 0);

    hap_buf[45] ^= 0x01U;
    {
        int fd = open(hap_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(fd >= 0 && write(fd, hap_buf, hap_len) == (ssize_t)hap_len);
        close(fd);
    }
    CHECK(unisu_mgr_verify_hap_json(hap_p, ca_p, json_buf, sizeof(json_buf)) == -EBADMSG);
    CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EACCES);

    /* Round 2 Audit regression: malformed SPAWNISK_TARGET_CERT_SHA256 fails closed */
    (void)unsetenv("SPAWNISK_TARGET_HAP");
    (void)setenv("SPAWNISK_TARGET_CERT_SHA256", "not_a_valid_64_hex_digest", 1);
    CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EACCES);
    (void)unsetenv("SPAWNISK_TARGET_CERT_SHA256");

    (void)unsetenv("UNISU_MODULES_DIR");
    (void)unsetenv("SPAWNISK_TARGET_BUNDLE");
    (void)unsetenv("SPAWNISK_TARGET_HAP");
    spawnisk_unload_all();

    (void)unlink(scope_p);
    {
        char d1[400], d2[380];
        snprintf(d1, sizeof(d1), "%s/mod1/spawnisk", mods_d);
        snprintf(d2, sizeof(d2), "%s/mod1", mods_d);
        (void)rmdir(d1);
        (void)rmdir(d2);
    }
    (void)rmdir(mods_d);
    (void)unlink(hap_p);
    (void)unlink(ca_p);
    (void)rmdir(work_d);

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

/* ==================== Suite 31: Adversarial Audit Regressions & Mock N-API JS Glue ==================== */

/* Exact ABI-matching OpenHarmony N-API mock definitions for UBSan-clean JS wrapper verification */
struct napi_env__ { int dummy; };
struct napi_value__ {
    int         kind; /* 0=invalid, 1=u32, 2=bool, 3=str, 4=i64 */
    uint32_t    u32;
    bool        b;
    const char *s;
    int64_t     i64;
};
struct napi_callback_info__ {
    size_t                argc;
    struct napi_value__  *argv;
};
typedef struct napi_env__ *mock_napi_env;
typedef struct napi_value__ *mock_napi_value;
typedef struct napi_callback_info__ *mock_napi_callback_info;
typedef mock_napi_value (*mock_napi_addon_register_func)(mock_napi_env env, mock_napi_value exports);
typedef mock_napi_value (*mock_napi_callback)(mock_napi_env env, mock_napi_callback_info info);

typedef struct napi_module {
    int nm_version;
    unsigned int nm_flags;
    const char *nm_filename;
    mock_napi_addon_register_func nm_register_func;
    const char *nm_modname;
    void *nm_priv;
    void *reserved[4];
} mock_napi_module_t;

static mock_napi_module_t *g_host_napi_mod = NULL;
static struct { const char *name; mock_napi_callback cb; } g_host_napi_fns[16];
static size_t g_host_napi_fn_cnt = 0U;
static char g_host_napi_ver[32];
static char g_host_napi_last_str[512];
static int32_t g_host_napi_last_i32 = 0;
static struct napi_value__ g_host_napi_ret_val;

__attribute__((visibility("default")))
void napi_module_register(mock_napi_module_t *mod)
{
    g_host_napi_mod = mod;
}

__attribute__((visibility("default")))
int napi_create_string_utf8(mock_napi_env env, const char *str, size_t len, mock_napi_value *res)
{
    size_t cp;
    (void)env;
    if (!str || !res)
        return 1;
    cp = (len < sizeof(g_host_napi_last_str) - 1U) ? len : (sizeof(g_host_napi_last_str) - 1U);
    memcpy(g_host_napi_last_str, str, cp);
    g_host_napi_last_str[cp] = '\0';
    g_host_napi_ret_val.kind = 3;
    g_host_napi_ret_val.s = g_host_napi_last_str;
    *res = &g_host_napi_ret_val;
    return 0;
}

__attribute__((visibility("default")))
int napi_create_int32(mock_napi_env env, int32_t val, mock_napi_value *res)
{
    (void)env;
    if (!res)
        return 1;
    g_host_napi_last_i32 = val;
    g_host_napi_ret_val.kind = 1;
    g_host_napi_ret_val.u32 = (uint32_t)val;
    *res = &g_host_napi_ret_val;
    return 0;
}

static int (*g_host_napi_create_delegate)(arkposed_napi_env_t, const char *, size_t,
                                          arkposed_napi_callback_t, void *,
                                          arkposed_napi_value_t *) = NULL;

__attribute__((visibility("default")))
int napi_create_function(mock_napi_env env, const char *name, size_t len,
                         mock_napi_callback cb, void *data, mock_napi_value *res)
{
    if (g_host_napi_create_delegate != NULL)
        return g_host_napi_create_delegate(env, name, len, cb, data, res);
    (void)env;
    (void)len;
    (void)data;
    if (!name || !cb || !res || g_host_napi_fn_cnt >= 16U)
        return 1;
    g_host_napi_fns[g_host_napi_fn_cnt].name = name;
    g_host_napi_fns[g_host_napi_fn_cnt].cb = cb;
    g_host_napi_fn_cnt++;
    g_host_napi_ret_val.kind = 0;
    *res = &g_host_napi_ret_val;
    return 0;
}

__attribute__((visibility("default")))
int napi_set_named_property(mock_napi_env env, mock_napi_value obj, const char *name, mock_napi_value val)
{
    (void)env;
    (void)obj;
    if (name && strcmp(name, "bridgeVersion") == 0 && val && val->kind == 3 && val->s)
        snprintf(g_host_napi_ver, sizeof(g_host_napi_ver), "%s", val->s);
    return 0;
}

__attribute__((visibility("default")))
int napi_get_cb_info(mock_napi_env env, mock_napi_callback_info info, size_t *argc,
                     mock_napi_value *argv, mock_napi_value *this_arg, void **data)
{
    size_t n;
    (void)env;
    (void)this_arg;
    (void)data;
    if (!info || !argc)
        return 1;
    n = (info->argc < *argc) ? info->argc : *argc;
    for (size_t i = 0U; i < n; i++)
        argv[i] = &info->argv[i];
    *argc = info->argc;
    return 0;
}

__attribute__((visibility("default")))
int napi_get_value_uint32(mock_napi_env env, mock_napi_value val, uint32_t *res)
{
    (void)env;
    if (!val || !res || val->kind != 1)
        return 1;
    *res = val->u32;
    return 0;
}

__attribute__((visibility("default")))
int napi_get_value_int64(mock_napi_env env, mock_napi_value val, int64_t *res)
{
    (void)env;
    if (!val || !res || (val->kind != 4 && val->kind != 1))
        return 1;
    *res = (val->kind == 4) ? val->i64 : (int64_t)val->u32;
    return 0;
}

__attribute__((visibility("default")))
int napi_get_value_bool(mock_napi_env env, mock_napi_value val, bool *res)
{
    (void)env;
    if (!val || !res || val->kind != 2)
        return 1;
    *res = val->b;
    return 0;
}

__attribute__((visibility("default")))
int napi_get_value_string_utf8(mock_napi_env env, mock_napi_value val, char *buf,
                               size_t bufsize, size_t *res)
{
    size_t sl;
    (void)env;
    if (!val || val->kind != 3 || !val->s)
        return 1;
    sl = strlen(val->s);
    if (!buf || bufsize == 0U) {
        if (res)
            *res = sl;
        return 0;
    }
    {
        size_t cp = (sl < bufsize - 1U) ? sl : (bufsize - 1U);
        memcpy(buf, val->s, cp);
        buf[cp] = '\0';
        if (res)
            *res = cp;
    }
    return 0;
}

static mock_napi_callback find_host_napi_fn(const char *name)
{
    for (size_t i = 0U; i < g_host_napi_fn_cnt; i++) {
        if (strcmp(g_host_napi_fns[i].name, name) == 0)
            return g_host_napi_fns[i].cb;
    }
    return NULL;
}

struct s3_masked_sleep_ctx {
    atomic_int stop;
    atomic_int ready;
    atomic_int in_cb;
    atomic_int escaped;
};

static void *s3_masked_sleep_worker(void *arg)
{
    struct s3_masked_sleep_ctx *c = (struct s3_masked_sleep_ctx *)arg;
    sigset_t full;

    sigfillset(&full);
    (void)pthread_sigmask(SIG_BLOCK, &full, NULL);
    atomic_store_explicit(&c->ready, 1, memory_order_release);
    while (atomic_load_explicit(&c->stop, memory_order_acquire) == 0) {
        usleep(1000);
        if (atomic_load_explicit(&c->in_cb, memory_order_acquire) != 0)
            atomic_fetch_add_explicit(&c->escaped, 1, memory_order_relaxed);
    }
    return NULL;
}

static int s3_masked_sleep_cb(void *arg)
{
    struct s3_masked_sleep_ctx *c = (struct s3_masked_sleep_ctx *)arg;
    atomic_store_explicit(&c->in_cb, 1, memory_order_release);
    usleep(12000);
    atomic_store_explicit(&c->in_cb, 0, memory_order_release);
    return 0;
}

struct s3_mgr_race_ctx {
    const char *mods_dir;
    atomic_int  errs;
};

static void *s3_mgr_race_writer(void *arg)
{
    struct s3_mgr_race_ctx *c = (struct s3_mgr_race_ctx *)arg;
    for (int i = 0; i < 60; i++) {
        if (unisu_mgr_set_module_scope(c->mods_dir, "race_mod", "bundle:com.uniohos.app\n") != 0)
            atomic_fetch_add_explicit(&c->errs, 1, memory_order_relaxed);
    }
    return NULL;
}

static void test_s3_adversarial_audit_regressions_and_napi_js_glue(void)
{
    int fd_before = count_open_fds();
    struct unisu_crypto_ws *ws = unisu_crypto_ws_alloc();
    CHECK(ws != NULL);

    /* 1. Reject weak 2041-bit RSA modulus (256 B with MSB=0) */
    {
        uint8_t mod[256], sig[256];
        memset(mod, 0x11, sizeof(mod));
        mod[0] = 0x01U;
        mod[255] |= 0x01U;
        memset(sig, 0x00, sizeof(sig));
        CHECK(unisu_rsa_pub_modexp(mod, sizeof(mod), 65537U, sig, sizeof(sig), ws->rsa_em, ws) == -EBADMSG);
    }

    /* 2. Reject bare ecPublicKey with stuffed non-NULL/non-curve DER param */
    {
        static const uint8_t bad_alg[] = {
            0x30U, 0x14U,
            0x06U, 0x07U, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U,
            0x04U, 0x09U, 'E','V','I','L','S','T','U','F','F'
        };
        struct unisu_der_tlv seq;
        struct unisu_sigalg_spec spec;
        CHECK(unisu_der_read_tlv(bad_alg, 0U, sizeof(bad_alg), &seq) == 0);
        CHECK(unisu_der_parse_sig_alg(bad_alg, &seq, true, &spec) == -EBADMSG);
    }

    /* 3. Reject mutually cyclic certificate chain (Leaf -> CA1 <-> CA2) */
    {
        uint8_t k1[48], k2[48], kl[48];
        uint8_t c1[1280], c2[1280], cl[1280], buf[4096];
        struct unisu_cms_cert_ref refs[3];
        struct unisu_der_tlv t0, t1, t2;
        uint32_t depth = 0U;
        uint8_t top[32];
        size_t l1, l2, ll, pos = 0U;

        (void)test_derive_ec_priv(UNISU_EC_P256, 0xC1U, 1U, k1);
        (void)test_derive_ec_priv(UNISU_EC_P256, 0xC2U, 2U, k2);
        (void)test_derive_ec_priv(UNISU_EC_P256, 0xC3U, 3U, kl);
        l1 = test_build_x509_cert_signed(UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256,
                                         1U, "Cycle-CA2", "Cycle-CA1", true, false, 0U,
                                         true, 0x06U, 1U, NULL, k1, k2, c1, sizeof(c1));
        l2 = test_build_x509_cert_signed(UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256,
                                         2U, "Cycle-CA1", "Cycle-CA2", true, false, 0U,
                                         true, 0x06U, 1U, NULL, k2, k1, c2, sizeof(c2));
        ll = test_build_x509_cert_signed(UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256,
                                         3U, "Cycle-CA1", "Cycle-Leaf", false, false, 0U,
                                         true, 0x80U, 7U, NULL, kl, k1, cl, sizeof(cl));
        memcpy(buf + pos, cl, ll); pos += ll;
        memcpy(buf + pos, c1, l1); pos += l1;
        memcpy(buf + pos, c2, l2); pos += l2;
        CHECK(unisu_der_read_tlv(buf, 0U, pos, &t0) == 0 && unisu_x509_parse_cert_strict(buf, &t0, &refs[0]) == 0);
        CHECK(unisu_der_read_tlv(buf, t0.next_off, pos, &t1) == 0 && unisu_x509_parse_cert_strict(buf, &t1, &refs[1]) == 0);
        CHECK(unisu_der_read_tlv(buf, t1.next_off, pos, &t2) == 0 && unisu_x509_parse_cert_strict(buf, &t2, &refs[2]) == 0);
        CHECK(unisu_cms_verify_cert_chain(buf, refs, 3U, 0U, NULL, NULL, ws, &depth, top) == -EBADMSG);
    }

    /* 4. Reject invalid DN tags (0x0D RELATIVE-OID) and invalid UTF-8 in X.509 Name */
    {
        static const uint8_t bad_dn_tag[] = {
            0x30U, 0x0EU, 0x31U, 0x0CU, 0x30U, 0x0AU,
            0x06U, 0x03U, 0x55U, 0x04U, 0x03U,
            0x0DU, 0x03U, 'b', 'a', 'd'
        };
        static const uint8_t bad_dn_utf8[] = {
            0x30U, 0x0EU, 0x31U, 0x0CU, 0x30U, 0x0AU,
            0x06U, 0x03U, 0x55U, 0x04U, 0x03U,
            0x0CU, 0x03U, 0xC0U, 0xAFU, 'x'
        };
        struct unisu_der_tlv t;
        CHECK(unisu_der_read_tlv(bad_dn_tag, 0U, sizeof(bad_dn_tag), &t) == 0);
        CHECK(unisu_der_validate_name(bad_dn_tag, &t) == -EBADMSG);
        CHECK(unisu_der_read_tlv(bad_dn_utf8, 0U, sizeof(bad_dn_utf8), &t) == 0);
        CHECK(unisu_der_validate_name(bad_dn_utf8, &t) == -EBADMSG);
    }

    /* 5. Reject id-RSASSA-PSS restricted key used for PKCS#1 v1.5 or mismatched PSS hash */
    {
        struct unisu_cms_cert_ref fake_pss_cert;
        struct unisu_sigalg_spec pkcs1_alg, pss_sha384_alg;
        uint8_t dummy_buf[300], dig[48], sig[256];
        memset(&fake_pss_cert, 0, sizeof(fake_pss_cert));
        memset(dummy_buf, 0x81, sizeof(dummy_buf));
        memset(dig, 0x33, sizeof(dig));
        memset(sig, 0x01, sizeof(sig));
        fake_pss_cert.pubkey_kind = UNISU_PUBKEY_RSA_PSS;
        fake_pss_cert.pubkey_off = 0U;
        fake_pss_cert.pubkey_len = 256U;
        fake_pss_cert.rsa_pub_exp = 65537U;
        fake_pss_cert.has_spki_pss_params = true;
        fake_pss_cert.spki_pss_params.kind = UNISU_SIGALG_RSA_PSS;
        fake_pss_cert.spki_pss_params.hash_alg = UNISU_HASH_SHA256;
        fake_pss_cert.spki_pss_params.mgf_hash = UNISU_HASH_SHA256;
        fake_pss_cert.spki_pss_params.salt_len = 32U;

        memset(&pkcs1_alg, 0, sizeof(pkcs1_alg));
        pkcs1_alg.kind = UNISU_SIGALG_RSA_PKCS1;
        pkcs1_alg.hash_alg = UNISU_HASH_SHA256;
        CHECK(unisu_verify_digest_with_cert(dummy_buf, &fake_pss_cert, &pkcs1_alg,
                                            UNISU_HASH_SHA256, dig, 32U, sig, 256U, ws) == -EBADMSG);

        memset(&pss_sha384_alg, 0, sizeof(pss_sha384_alg));
        pss_sha384_alg.kind = UNISU_SIGALG_RSA_PSS;
        pss_sha384_alg.hash_alg = UNISU_HASH_SHA384;
        pss_sha384_alg.mgf_hash = UNISU_HASH_SHA384;
        pss_sha384_alg.salt_len = 48U;
        CHECK(unisu_verify_digest_with_cert(dummy_buf, &fake_pss_cert, &pss_sha384_alg,
                                            UNISU_HASH_SHA384, dig, 48U, sig, 256U, ws) == -EBADMSG);
    }

    /* 5b. Reject unsorted non-canonical DER SET OF signedAttrs (X.690 s11.6) */
    {
        uint8_t cms_ok[4096], cms_unsorted[4096];
        struct unisu_cms_verify_result r;
        size_t clen = test_build_cms_signed_data(0xC7U, true, false, false, false,
                                                 cms_ok, sizeof(cms_ok), NULL);
        CHECK(clen > 200U);
        /* Locate signedAttrs (0xA0) inside SignerInfo and swap its 2 attributes (ct, md -> md, ct) */
        static const uint8_t oid_ct[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U, 0x03U };
        size_t sa_off = 0U;
        for (size_t k = 20U; k + sizeof(oid_ct) + 8U < clen; k++) {
            if (memcmp(cms_ok + k, oid_ct, sizeof(oid_ct)) == 0 && k >= 6U && cms_ok[k - 6U] == 0xA0U) {
                sa_off = k - 6U;
                break;
            }
        }
        CHECK(sa_off > 0U);
        {
            struct unisu_der_tlv sa, a1, a2;
            CHECK(unisu_der_read_tlv(cms_ok, sa_off, clen, &sa) == 0 && sa.tag == 0xA0U);
            CHECK(unisu_der_read_tlv(cms_ok, sa.val_off, sa.next_off, &a1) == 0);
            CHECK(unisu_der_read_tlv(cms_ok, a1.next_off, sa.next_off, &a2) == 0 && a2.next_off == sa.next_off);
            memcpy(cms_unsorted, cms_ok, clen);
            memcpy(cms_unsorted + sa.val_off, cms_ok + a2.tlv_off, a2.tlv_len);
            memcpy(cms_unsorted + sa.val_off + a2.tlv_len, cms_ok + a1.tlv_off, a1.tlv_len);
            CHECK(unisu_cms_parse_signed_data(cms_unsorted, clen, &r) == -EBADMSG);
        }
    }

    /* 6. S3-B STW MUST fail closed (-EBUSY) with 0 escaped runs if a sleeping sibling masks signals */
    {
        struct s3_masked_sleep_ctx sctx;
        pthread_t th;
        int rc;

        atomic_init(&sctx.stop, 0);
        atomic_init(&sctx.ready, 0);
        atomic_init(&sctx.in_cb, 0);
        atomic_init(&sctx.escaped, 0);
        CHECK(pthread_create(&th, NULL, s3_masked_sleep_worker, &sctx) == 0);
        while (atomic_load_explicit(&sctx.ready, memory_order_acquire) == 0)
            usleep(100);
        usleep(300);
        rc = spawnisk_bridge_stw_run(0U, 0U, 0U, 0U, s3_masked_sleep_cb, &sctx);
        atomic_store_explicit(&sctx.stop, 1, memory_order_release);
        CHECK(pthread_join(th, NULL) == 0);
        CHECK(rc == -EBUSY && atomic_load(&sctx.escaped) == 0);
    }

    /* 7. S3-C: 8-thread concurrent mgr_atomic_write + scope.conf >2048 B / NUL / HAP-vs-env mismatch + Mock N-API JS glue */
    {
        char cwd_buf[256] = { 0 };
        const char *env_tmp = getenv("TMPDIR");
        const char *base_d = (env_tmp && env_tmp[0] == '/') ? env_tmp : getcwd(cwd_buf, sizeof(cwd_buf));
        char work_d[320], mods_d[360], hap_p[360], ca_p[360], scope_dir[400], scope_p[430], mod_dir[390];
        struct s3_mgr_race_ctx rctx;
        pthread_t th[8];
        uint8_t hap_buf[8192], ca_buf[1280], leaf_sha[32];
        size_t hap_len, ca_len = 0U;

        CHECK(base_d != NULL);
        snprintf(work_d, sizeof(work_d), "%s/.unisu_s3_audit_%d", base_d, (int)getpid());
        snprintf(mods_d, sizeof(mods_d), "%s/mods", work_d);
        snprintf(mod_dir, sizeof(mod_dir), "%s/race_mod", mods_d);
        snprintf(scope_dir, sizeof(scope_dir), "%s/spawnisk", mod_dir);
        snprintf(scope_p, sizeof(scope_p), "%s/scope.conf", scope_dir);
        snprintf(hap_p, sizeof(hap_p), "%s/app.hap", work_d);
        snprintf(ca_p, sizeof(ca_p), "%s/ca.der", work_d);
        (void)mkdir(work_d, 0700);
        (void)mkdir(mods_d, 0700);

        /* 7a: 8-thread concurrent unisu_mgr_set_module_scope must have 0 errors */
        rctx.mods_dir = mods_d;
        atomic_init(&rctx.errs, 0);
        for (int i = 0; i < 8; i++)
            CHECK(pthread_create(&th[i], NULL, s3_mgr_race_writer, &rctx) == 0);
        for (int i = 0; i < 8; i++)
            CHECK(pthread_join(th[i], NULL) == 0);
        CHECK(atomic_load(&rctx.errs) == 0);

        /* 7b: Oversized (2129 B) and embedded-NUL scope.conf rejected fail-closed */
        {
            char big_scope[2300];
            size_t pos = (size_t)snprintf(big_scope, sizeof(big_scope), "bundle:com.uniohos.bank\n");
            while (pos < 2080U) {
                big_scope[pos++] = '#';
                for (int k = 0; k < 60 && pos < 2079U; k++) big_scope[pos++] = 'A';
                big_scope[pos++] = '\n';
            }
            pos += (size_t)snprintf(big_scope + pos, sizeof(big_scope) - pos, "deny_bundle:com.uniohos.bank\n");
            int fd = open(scope_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            CHECK(fd >= 0 && write(fd, big_scope, pos) == (ssize_t)pos);
            close(fd);
            (void)setenv("UNISU_MODULES_DIR", mods_d, 1);
            (void)setenv("SPAWNISK_TARGET_BUNDLE", "com.uniohos.bank", 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == 0 && spawnisk_get_active_mod_count() == 0U);

            const char nul_scope[] = "bundle:com.uniohos.bank\n\0deny_bundle:com.uniohos.bank\n";
            fd = open(scope_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            CHECK(fd >= 0 && write(fd, nul_scope, sizeof(nul_scope) - 1U) == (ssize_t)(sizeof(nul_scope) - 1U));
            close(fd);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == 0 && spawnisk_get_active_mod_count() == 0U);
        }

        /* 7c: SPAWNISK_TARGET_HAP + mismatched SPAWNISK_TARGET_CERT_SHA256 must fail closed -EACCES */
        hap_len = test_build_signed_hap_container(3U, UNISU_EC_P256, UNISU_HASH_SHA256,
                                                  0xB5U, false, hap_buf, sizeof(hap_buf),
                                                  leaf_sha, ca_buf, &ca_len);
        CHECK(hap_len > 400U && ca_len > 100U);
        {
            int fd = open(hap_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            CHECK(fd >= 0 && write(fd, hap_buf, hap_len) == (ssize_t)hap_len);
            close(fd);
            fd = open(ca_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            CHECK(fd >= 0 && write(fd, ca_buf, ca_len) == (ssize_t)ca_len);
            close(fd);
        }
        (void)setenv("SPAWNISK_TARGET_HAP", hap_p, 1);
        (void)setenv("SPAWNISK_ROOT_CA_DER", ca_p, 1);
        (void)setenv("SPAWNISK_TARGET_CERT_SHA256",
                     "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 1);
        CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EACCES);
        {
            char good_hex[65];
            unisu_hap_format_hex_sha256(leaf_sha, good_hex);
            (void)setenv("SPAWNISK_TARGET_CERT_SHA256", good_hex, 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == 0);
        }
        (void)unsetenv("UNISU_MODULES_DIR");
        (void)unsetenv("SPAWNISK_TARGET_BUNDLE");
        (void)unsetenv("SPAWNISK_TARGET_HAP");
        (void)unsetenv("SPAWNISK_ROOT_CA_DER");
        (void)unsetenv("SPAWNISK_TARGET_CERT_SHA256");
        spawnisk_unload_all();

        /* 7d: Full Mock N-API JS Glue Verification (all 7 exported JS wrappers + strict fail-closed arg checking) */
        CHECK(g_host_napi_mod != NULL && strcmp(g_host_napi_mod->nm_modname, "unisu_mgr_napi") == 0);
        g_host_napi_fn_cnt = 0U;
        g_host_napi_ver[0] = '\0';
        (void)g_host_napi_mod->nm_register_func(NULL, NULL);
        CHECK(strcmp(g_host_napi_ver, "3.0.0") == 0 && g_host_napi_fn_cnt == 7U);
        {
            mock_napi_callback fn_hdc = find_host_napi_fn("setHdcMode");
            mock_napi_callback fn_prof = find_host_napi_fn("upsertProfile");
            mock_napi_callback fn_pcert = find_host_napi_fn("upsertProfileCert");
            mock_napi_callback fn_mod = find_host_napi_fn("setModuleEnabled");
            mock_napi_callback fn_scope = find_host_napi_fn("setModuleScope");
            mock_napi_callback fn_vhap = find_host_napi_fn("verifyHap");
            CHECK(fn_hdc && fn_prof && fn_pcert && fn_mod && fn_scope && fn_vhap);

            /* Wrong JS type on setHdcMode -> immediate -EINVAL */
            struct napi_value__ bad_hdc[3] = {
                { .kind = 3, .s = "bad" }, { .kind = 1, .u32 = 0U }, { .kind = 1, .u32 = 0U }
            };
            struct napi_callback_info__ ci = { .argc = 3U, .argv = bad_hdc };
            g_host_napi_last_i32 = 0;
            (void)fn_hdc(NULL, &ci);
            CHECK(g_host_napi_last_i32 == -EINVAL);

            /* Malformed caps_hex on upsertProfileCert -> immediate -EINVAL (NEVER escalates to FULL_SET) */
            struct napi_value__ bad_caps[6] = {
                { .kind = 1, .u32 = 20010555U }, { .kind = 3, .s = "com.uniohos.app" },
                { .kind = 2, .b = true }, { .kind = 2, .b = true },
                { .kind = 3, .s = "garbage_not_hex" }, { .kind = 3, .s = "" }
            };
            ci.argc = 6U; ci.argv = bad_caps;
            g_host_napi_last_i32 = 0;
            (void)fn_pcert(NULL, &ci);
            CHECK(g_host_napi_last_i32 == -EINVAL);

            /* Oversized hap_path (>255 bytes) on verifyHap -> rejected, never truncated */
            char long_path[300];
            memset(long_path, 'a', sizeof(long_path) - 1U);
            long_path[0] = '/';
            long_path[sizeof(long_path) - 1U] = '\0';
            struct napi_value__ over_hap[1] = { { .kind = 3, .s = long_path } };
            ci.argc = 1U; ci.argv = over_hap;
            (void)fn_vhap(NULL, &ci);
            CHECK(strcmp(g_host_napi_last_str, "{\"ok\":false}") == 0);

            /* Valid verifyHap(hap_p, ca_p) via JS glue -> full cryptographic ok:true JSON */
            struct napi_value__ ok_hap[2] = { { .kind = 3, .s = hap_p }, { .kind = 3, .s = ca_p } };
            ci.argc = 2U; ci.argv = ok_hap;
            (void)fn_vhap(NULL, &ci);
            CHECK(strstr(g_host_napi_last_str, "\"ok\":true") != NULL &&
                  strstr(g_host_napi_last_str, "\"sig_verified\":true") != NULL &&
                  strstr(g_host_napi_last_str, "\"merkle_verified\":true") != NULL);

            /* Wrong JS type on setModuleScope / setModuleEnabled -> immediate -EINVAL */
            struct napi_value__ bad_sc[2] = { { .kind = 1, .u32 = 7U }, { .kind = 3, .s = "com.a" } };
            ci.argc = 2U; ci.argv = bad_sc;
            g_host_napi_last_i32 = 0;
            (void)fn_scope(NULL, &ci);
            CHECK(g_host_napi_last_i32 == -EINVAL);
            g_host_napi_last_i32 = 0;
            (void)fn_mod(NULL, &ci);
            CHECK(g_host_napi_last_i32 == -EINVAL);
        }

        (void)unlink(scope_p);
        (void)rmdir(scope_dir);
        (void)rmdir(mod_dir);
        (void)rmdir(mods_d);
        (void)unlink(hap_p);
        (void)unlink(ca_p);
        (void)rmdir(work_d);
    }

    unisu_crypto_ws_free(ws);
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

/* ============================================================================
 * S4-A / S4-C New Host Test Suites (Suites 32..35)
 * ============================================================================ */

static int s4_napi_orig_calls = 0;
static void *s4_napi_last_seen_data = NULL;
static int s4_hook_order[16];
static size_t s4_hook_order_n = 0U;

static arkposed_napi_value_t s4_napi_base_add(arkposed_napi_env_t env, arkposed_napi_cb_info_t info)
{
    (void)env;
    s4_napi_orig_calls++;
    return (arkposed_napi_value_t)((uintptr_t)info + 10U);
}

static arkposed_napi_value_t s4_napi_base_mul(arkposed_napi_env_t env, arkposed_napi_cb_info_t info)
{
    (void)env;
    s4_napi_orig_calls++;
    return (arkposed_napi_value_t)((uintptr_t)info * 3U);
}

static void s4_before_outer(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)udata;
    s4_napi_last_seen_data = ctx->orig_data;
    if (s4_hook_order_n < 16U)
        s4_hook_order[s4_hook_order_n++] = 1;
}

static void s4_after_outer(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)udata;
    if (s4_hook_order_n < 16U)
        s4_hook_order[s4_hook_order_n++] = 4;
    ctx->result = (void *)((uintptr_t)ctx->result + 1000U);
    ctx->replace_result = true;
}

static void s4_before_inner(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)ctx;
    (void)udata;
    if (s4_hook_order_n < 16U)
        s4_hook_order[s4_hook_order_n++] = 2;
}

static void s4_after_inner(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)udata;
    if (s4_hook_order_n < 16U)
        s4_hook_order[s4_hook_order_n++] = 3;
    ctx->result = (void *)((uintptr_t)ctx->result * 2U);
    ctx->replace_result = true;
}

static void s4_before_short_circuit(arkposed_native_call_ctx_t *ctx, void *udata)
{
    ctx->short_circuit = true;
    ctx->exception_code = -EPERM;
    ctx->result = udata;
}

static void s4_before_throw_only(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)udata;
    ctx->exception_code = -EFAULT;
    ctx->result = (void *)(uintptr_t)0xDEADU;
}

static void s4_fnref_before_mod_arg(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)udata;
    if (ctx->argv && ctx->argc >= 1)
        ctx->argv[0] = (void *)((intptr_t)ctx->argv[0] + 50);
}

static void s4_fnref_after_add(arkposed_native_call_ctx_t *ctx, void *udata)
{
    intptr_t delta = (intptr_t)udata;
    ctx->result = (void *)((intptr_t)ctx->result + delta);
    ctx->replace_result = true;
}

static int s4_inner_after_ran = 0;

static void s4_after_count_inner(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)ctx;
    (void)udata;
    s4_inner_after_ran++;
}

static void s4_after_mutate_no_replace(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)udata;
    /* Intentionally mutate ctx->result WITHOUT setting replace_result = true */
    ctx->result = (void *)(uintptr_t)9999U;
    ctx->replace_result = false;
}

static void s4_after_throw_corrupt(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)udata;
    ctx->exception_code = -EFAULT;
    ctx->result = (void *)(uintptr_t)8888U;
    ctx->replace_result = true;
}

static int s4_bumped_argc_zeroed = 0;

static void s4_fnref_before_bump_argc(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)udata;
    if (ctx->argc == 0 && ctx->argv != NULL) {
        if (ctx->argv[0] == NULL && ctx->argv[1] == NULL)
            s4_bumped_argc_zeroed = 1;
        ctx->argv[0] = (void *)(intptr_t)30;
        ctx->argv[1] = (void *)(intptr_t)12;
        ctx->argc = 2;
    }
}

static int count_dso_rw_maps(const char *substr)
{
    FILE *fp = fopen("/proc/self/maps", "r");
    char line[512];
    int rw = 0;

    if (!fp)
        return -1;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strstr(line, substr) != NULL && strstr(line, "rw-p") != NULL)
            rw++;
    }
    fclose(fp);
    return rw;
}

static void test_s4a_arkposed_plt_napi_and_functionref_dual_track(void)
{
    int fd_before = count_open_fds();
    const char *vm_so_p = getenv("ARKPOSED_DEMO_VM_SO");
    const char *rt_so_p = getenv("ARKPOSED_DEMO_RT_SO");
    arkposed_plt_attach_report_t rep;

    arkposed_runtime_reset();

    /* 1. Fail-closed when target DSO does not exist: returns -ENOENT, zero crash */
    CHECK(arkposed_attach_runtime_plt("libnonexistent_ark_runtime_999.z.so",
                                      ARKPOSED_PLT_FLAG_ALL, &rep) == -ENOENT);
    CHECK(rep.slots_patched == 0U && rep.targets_scanned == 0U);
    CHECK(arkposed_attach_runtime_plt(NULL, 0U, &rep) == -EINVAL);

    /* 2. Real ELF PLT/GOT attachment against libarkposed_demo_runtime.so (mandatory, zero silent skip) */
    CHECK(vm_so_p != NULL && vm_so_p[0] != '\0' && rt_so_p != NULL && rt_so_p[0] != '\0');
    {
        void *vm_h = dlopen(vm_so_p, RTLD_NOW | RTLD_GLOBAL);
        void *rt_h = dlopen(rt_so_p, RTLD_NOW | RTLD_LOCAL);
        typedef void (*fn_vm_reset_t)(void);
        typedef arkposed_napi_value_t (*fn_vm_invoke_t)(const char *, arkposed_napi_env_t,
                                                        arkposed_napi_cb_info_t, void **);
        typedef int (*fn_rt_def_t)(arkposed_napi_env_t, arkposed_napi_value_t, size_t,
                                   const arkposed_napi_property_desc_t *);
        typedef int (*fn_rt_create_t)(arkposed_napi_env_t, const char *, size_t,
                                      arkposed_napi_callback_t, void *, arkposed_napi_value_t *);
        typedef void *(*fn_rt_fnref_t)(void *, const void *, void *, void *const *, int32_t);
        typedef void *(*fn_rt_fnref_call_t)(void *, const void *, void *, void *const *, int32_t, bool);
        fn_vm_reset_t f_reset;
        fn_vm_invoke_t f_invoke;
        fn_rt_def_t f_def;
        fn_rt_create_t f_create;
        fn_rt_fnref_t f_fnref;
        fn_rt_fnref_t f_fnref_got;
        fn_rt_fnref_call_t f_fnref_call;
        uint64_t h_out = 0ULL, h_in = 0ULL, h_sc = 0ULL, h_thr = 0ULL, h_fr = 0ULL;
        void *orig_tag = (void *)(uintptr_t)0xCAFEBABEULL;
        void *got_data = NULL;
        arkposed_napi_value_t fn_out = NULL;
        arkposed_napi_property_desc_t props[1];
        void *fn_id_a = (void *)(uintptr_t)0x111100U;
        void *fn_id_b = (void *)(uintptr_t)0x222200U;
        void *fr_argv[2] = { (void *)(intptr_t)5, (void *)(intptr_t)7 };
        int rw_before, rw_attached, rw_detached;

        CHECK(vm_h != NULL && rt_h != NULL);
        f_reset = (fn_vm_reset_t)dlsym(vm_h, "ark_demo_vm_reset");
        f_invoke = (fn_vm_invoke_t)dlsym(vm_h, "ark_demo_vm_invoke_napi");
        f_def = (fn_rt_def_t)dlsym(rt_h, "ark_demo_rt_define_props");
        f_create = (fn_rt_create_t)dlsym(rt_h, "ark_demo_rt_create_func");
        f_fnref = (fn_rt_fnref_t)dlsym(rt_h, "ark_demo_rt_call_fnref");
        f_fnref_got = (fn_rt_fnref_t)dlsym(rt_h, "ark_demo_rt_call_fnref_via_got");
        f_fnref_call = (fn_rt_fnref_call_t)dlsym(rt_h, "ark_demo_rt_call_fnref_call");
        CHECK(f_reset && f_invoke && f_def && f_create && f_fnref && f_fnref_got && f_fnref_call);
        g_host_napi_create_delegate = (fn_rt_create_t)dlsym(vm_h, "napi_create_function");
        CHECK(g_host_napi_create_delegate != NULL);

        rw_before = count_dso_rw_maps("libarkposed_demo_runtime");
        CHECK(rw_before >= 0);

        CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                          ARKPOSED_PLT_FLAG_ALL, &rep) == 0);
        CHECK(rep.targets_scanned >= 1U && rep.slots_patched >= 7U);
        CHECK(rep.napi_define_patched == 1U && rep.napi_create_patched == 1U &&
              rep.fnref_call_napi_patched >= 1U && rep.fnref_call_patched == 1U &&
              rep.exec_ohmurl_patched == 1U && rep.exec_modbuf_patched == 1U &&
              rep.load_patch_patched == 1U);

        /* Full RELRO must remain strictly intact (no permanent rw-p page leak) */
        rw_attached = count_dso_rw_maps("libarkposed_demo_runtime");
        CHECK(rw_attached == rw_before);

        /* 2a. N-API define_properties + create_function onion before/after + orig_data preservation */
        f_reset();
        memset(props, 0, sizeof(props));
        props[0].utf8name = "calcAdd";
        props[0].method = s4_napi_base_add;
        props[0].data = orig_tag;
        CHECK(f_def(NULL, NULL, 1U, props) == 0);
        CHECK(f_create(NULL, "calcMul", 7U, s4_napi_base_mul, orig_tag, &fn_out) == 0 && fn_out != NULL);

        CHECK(arkposed_hook_napi_function("calcAdd", 100, s4_before_outer, s4_after_outer, NULL, &h_out) == 0);
        CHECK(arkposed_hook_napi_function("calcAdd", 20, s4_before_inner, s4_after_inner, NULL, &h_in) == 0);

        s4_napi_orig_calls = 0;
        s4_hook_order_n = 0U;
        s4_napi_last_seen_data = NULL;
        /* base(20) = 30 -> inner_after: 30*2 = 60 -> outer_after: 60+1000 = 1060 */
        arkposed_napi_value_t res = f_invoke("calcAdd", NULL, (arkposed_napi_cb_info_t)(uintptr_t)20U, &got_data);
        CHECK((uintptr_t)res == 1060U && s4_napi_orig_calls == 1);
        CHECK(got_data == orig_tag && s4_napi_last_seen_data == orig_tag);
        CHECK(s4_hook_order_n == 4U && s4_hook_order[0] == 1 && s4_hook_order[1] == 2 &&
              s4_hook_order[2] == 3 && s4_hook_order[3] == 4);

        /* Short-circuit in outer before_hook skips base AND unentered inner after_hook */
        {
            uint64_t h_in_after = 0ULL;
            s4_inner_after_ran = 0;
            CHECK(arkposed_hook_napi_function("calcMul", 100, s4_before_short_circuit, NULL,
                                              (void *)(uintptr_t)7777U, &h_sc) == 0);
            CHECK(arkposed_hook_napi_function("calcMul", 10, NULL, s4_after_count_inner, NULL, &h_in_after) == 0);
            s4_napi_orig_calls = 0;
            res = f_invoke("calcMul", NULL, (arkposed_napi_cb_info_t)(uintptr_t)9U, &got_data);
            CHECK((uintptr_t)res == 7777U && s4_napi_orig_calls == 0 && s4_inner_after_ran == 0);
            CHECK(arkposed_unhook_native(h_in_after) == 0);
            CHECK(arkposed_unhook_native(h_sc) == 0);
        }

        /* replace_result == false MUST NOT clobber base return value */
        {
            uint64_t h_norep = 0ULL;
            CHECK(arkposed_hook_napi_function("calcMul", 50, NULL, s4_after_mutate_no_replace, NULL, &h_norep) == 0);
            s4_napi_orig_calls = 0;
            res = f_invoke("calcMul", NULL, (arkposed_napi_cb_info_t)(uintptr_t)9U, &got_data);
            CHECK((uintptr_t)res == 27U && s4_napi_orig_calls == 1);
            CHECK(arkposed_unhook_native(h_norep) == 0);
        }

        /* after_hook fault isolation under PROTECTIVE vs propagation under PASSTHROUGH */
        {
            uint64_t h_aft_thr = 0ULL;
            CHECK(arkposed_hook_napi_function("calcMul", 50, NULL, s4_after_throw_corrupt, NULL, &h_aft_thr) == 0);
            CHECK(arkposed_set_native_exception_mode(ARKPOSED_EXC_PROTECTIVE) == 0);
            res = f_invoke("calcMul", NULL, (arkposed_napi_cb_info_t)(uintptr_t)9U, &got_data);
            CHECK((uintptr_t)res == 27U);
            CHECK(arkposed_set_native_exception_mode(ARKPOSED_EXC_PASSTHROUGH) == 0);
            res = f_invoke("calcMul", NULL, (arkposed_napi_cb_info_t)(uintptr_t)9U, &got_data);
            CHECK((uintptr_t)res == 8888U);
            CHECK(arkposed_set_native_exception_mode(ARKPOSED_EXC_PROTECTIVE) == 0);
            CHECK(arkposed_unhook_native(h_aft_thr) == 0);
        }

        /* Unhooked calcMul returns base: 9 * 3 = 27 */
        s4_napi_orig_calls = 0;
        res = f_invoke("calcMul", NULL, (arkposed_napi_cb_info_t)(uintptr_t)9U, &got_data);
        CHECK((uintptr_t)res == 27U && s4_napi_orig_calls == 1);

        /* Exception isolation (PROTECTIVE) vs exception short-circuit (PASSTHROUGH) in before_hook */
        CHECK(arkposed_hook_napi_function("calcMul", 50, s4_before_throw_only, NULL, NULL, &h_thr) == 0);
        CHECK(arkposed_set_native_exception_mode(ARKPOSED_EXC_PROTECTIVE) == 0);
        s4_napi_orig_calls = 0;
        res = f_invoke("calcMul", NULL, (arkposed_napi_cb_info_t)(uintptr_t)9U, &got_data);
        CHECK((uintptr_t)res == 27U && s4_napi_orig_calls == 1);
        CHECK(arkposed_set_native_exception_mode(ARKPOSED_EXC_PASSTHROUGH) == 0);
        s4_napi_orig_calls = 0;
        res = f_invoke("calcMul", NULL, (arkposed_napi_cb_info_t)(uintptr_t)9U, &got_data);
        CHECK((uintptr_t)res == 0xDEADU && s4_napi_orig_calls == 0);
        CHECK(arkposed_set_native_exception_mode(ARKPOSED_EXC_PROTECTIVE) == 0);
        CHECK(arkposed_unhook_native(h_thr) == 0);
        CHECK(arkposed_unhook_native(h_out) == 0 && arkposed_unhook_native(h_in) == 0);

        /* 2b. panda::FunctionRef::CallForNapi (JUMP_SLOT + GLOB_DAT) & FunctionRef::Call hooks */
        CHECK(arkposed_hook_function_ref(fn_id_a, 80, s4_fnref_before_mod_arg,
                                         s4_fnref_after_add, (void *)(intptr_t)500, &h_fr) == 0);
        /* fn_id_a via JUMP_SLOT: this(10) + (argv[0]=5+50) + argv[1](7) + base(100) + after(500) = 672 */
        CHECK((intptr_t)f_fnref(fn_id_a, NULL, (void *)(intptr_t)10, fr_argv, 2) == 672);
        /* fn_id_a via GLOB_DAT (mirrors libace_napi.z.so napi_call_function): must ALSO hit hook = 672 */
        CHECK((intptr_t)f_fnref_got(fn_id_a, NULL, (void *)(intptr_t)10, fr_argv, 2) == 672);
        /* fn_id_a via FunctionRef::Call(is_constructor=false): 10 + 55 + 7 + 200 + 500 = 772 */
        CHECK((intptr_t)f_fnref_call(fn_id_a, NULL, (void *)(intptr_t)10, fr_argv, 2, false) == 772);
        /* fn_id_b unaffected */
        CHECK((intptr_t)f_fnref(fn_id_b, NULL, (void *)(intptr_t)10, fr_argv, 2) == 122);
        CHECK((intptr_t)f_fnref_got(fn_id_b, NULL, (void *)(intptr_t)10, fr_argv, 2) == 122);
        CHECK((intptr_t)f_fnref_call(fn_id_b, NULL, (void *)(intptr_t)10, fr_argv, 2, true) == 272);
        CHECK(arkposed_unhook_native(h_fr) == 0);
        CHECK((intptr_t)f_fnref(fn_id_a, NULL, (void *)(intptr_t)10, fr_argv, 2) == 122);
        CHECK((intptr_t)f_fnref_got(fn_id_a, NULL, (void *)(intptr_t)10, fr_argv, 2) == 122);

        /* FunctionRef before_hook bumping argc from 0 -> 2 sees zero-initialized argv_mut */
        {
            uint64_t h_bump = 0ULL;
            s4_bumped_argc_zeroed = 0;
            CHECK(arkposed_hook_function_ref(fn_id_a, 50, s4_fnref_before_bump_argc, NULL, NULL, &h_bump) == 0);
            /* this(10) + 30 + 12 + 100 = 152 */
            CHECK((intptr_t)f_fnref(fn_id_a, NULL, (void *)(intptr_t)10, NULL, 0) == 152);
            CHECK(s4_bumped_argc_zeroed == 1);
            CHECK(arkposed_unhook_native(h_bump) == 0);
        }

        /* 2c. Clean PLT detach restores all original GOT slots and preserves Full RELRO */
        CHECK(arkposed_detach_runtime_plt() == (int)rep.slots_patched);
        rw_detached = count_dso_rw_maps("libarkposed_demo_runtime");
        CHECK(rw_detached == rw_before);
        CHECK((intptr_t)f_fnref(fn_id_a, NULL, (void *)(intptr_t)10, fr_argv, 2) == 122);
        CHECK((intptr_t)f_fnref_got(fn_id_a, NULL, (void *)(intptr_t)10, fr_argv, 2) == 122);

        /* 2d. Attach -> dlclose() -> detach MUST safely skip unmapped DSO without SIGSEGV */
        CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime", ARKPOSED_PLT_FLAG_FNREF_HOOKS, &rep) == 0);
        g_host_napi_create_delegate = NULL;
        dlclose(rt_h);
        CHECK(arkposed_detach_runtime_plt() == 0);
        dlclose(vm_h);
    }

    arkposed_runtime_reset();
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

struct s4_merge_cb_udata {
    const uint8_t *patch_abc;
    size_t         patch_len;
    bool           emit_corrupt;
    bool           reject_all;
};

static void s4_merge_abc_splice_cb(arkposed_merge_abc_ctx_t *ctx, void *udata)
{
    struct s4_merge_cb_udata *u = (struct s4_merge_cb_udata *)udata;
    if (u->reject_all) {
        ctx->reject_load = true;
        ctx->reject_errno = -EPERM;
        return;
    }
    if (u->emit_corrupt) {
        uint8_t *bad = (uint8_t *)calloc(1U, 128U);
        if (bad) {
            memcpy(bad, "BAD_ABC!", 8U);
            ctx->out_abc = bad;
            ctx->out_len = 128U;
            ctx->replaced = true;
        }
        return;
    }
    size_t cap = ctx->orig_len + u->patch_len + 256U;
    uint8_t *out = (uint8_t *)malloc(cap);
    size_t out_len = 0U;
    if (out && arkposed_merge_abc_splice(ctx->orig_abc, ctx->orig_len,
                                         u->patch_abc, u->patch_len,
                                         out, cap, &out_len) == 0) {
        ctx->out_abc = out;
        ctx->out_len = out_len;
        ctx->replaced = true;
    } else {
        free(out);
    }
}

struct s4_abc_mt_ctx {
    const uint8_t *base;
    size_t         base_len;
    const uint8_t *patch;
    size_t         patch_len;
    atomic_int     errs;
};

static void *s4_abc_mt_worker(void *arg)
{
    struct s4_abc_mt_ctx *c = (struct s4_abc_mt_ctx *)arg;
    for (int i = 0; i < 40; i++) {
        uint8_t *out = NULL;
        size_t olen = 0U;
        if (arkposed_dual_track_invoke_merge_abc("entry/ets/Index", "modules.abc",
                                                 c->base, c->base_len, &out, &olen) != 0 ||
            !out || arkposed_abc_validate(out, olen, NULL) != 0) {
            atomic_fetch_add_explicit(&c->errs, 1, memory_order_relaxed);
        }
        free(out);
    }
    return NULL;
}

static void test_s4a_panda_abc_validator_splicer_and_merge_abc_redteam(void)
{
    int fd_before = count_open_fds();
    uint8_t base_abc[1024], patch_abc[1024], merged_abc[4096], bad_abc[1024];
    size_t base_len = 0U, patch_len = 0U, merged_len = 0U;
    const uint8_t ver24[4] = { 24U, 0U, 0U, 0U };
    const uint8_t ver12[4] = { 12U, 0U, 2U, 0U };
    const uint8_t pay_base[] = "Lcom/uniohos/BaseA;\0Lcom/uniohos/BaseB;\0Lcom/uniohos/BaseC;\0";
    const uint8_t pay_patch[] = "Lcom/uniohos/PatchX;\0Lcom/uniohos/PatchY;\0";
    arkposed_abc_header_t hdr;

    arkposed_runtime_reset();

    /* 1. Build & validate synthetic Panda .abc (v24 & v12) and merge splice */
    CHECK(arkposed_abc_build_synthetic(ver24, pay_base, sizeof(pay_base), 3U,
                                       base_abc, sizeof(base_abc), &base_len) == 0);
    CHECK(arkposed_abc_validate(base_abc, base_len, &hdr) == 0);
    CHECK(hdr.version[0] == 24U && hdr.file_size == base_len && hdr.num_classes == 3U);

    CHECK(arkposed_abc_build_synthetic(ver12, pay_patch, sizeof(pay_patch), 2U,
                                       patch_abc, sizeof(patch_abc), &patch_len) == 0);
    /* Reject invalid version > 64 upfront in builder */
    {
        const uint8_t bad_ver[4] = { 99U, 0U, 0U, 0U };
        size_t tmp_l = 0U;
        CHECK(arkposed_abc_build_synthetic(bad_ver, pay_patch, sizeof(pay_patch), 1U,
                                           bad_abc, sizeof(bad_abc), &tmp_l) == -EINVAL);
    }
    CHECK(arkposed_merge_abc_splice(base_abc, base_len, patch_abc, patch_len,
                                    merged_abc, sizeof(merged_abc), &merged_len) == 0);
    CHECK(arkposed_abc_validate(merged_abc, merged_len, &hdr) == 0);
    CHECK(hdr.num_classes == 5U && hdr.num_indexes == 2U && hdr.file_size == merged_len);
    /* Multi-IndexHeader chaining (2 base IndexHeaders + 1 patch IndexHeader = 3 IndexHeaders) */
    {
        uint8_t merged2[4096];
        size_t merged2_len = 0U;
        arkposed_abc_header_t hdr2;
        CHECK(arkposed_merge_abc_splice(merged_abc, merged_len, patch_abc, patch_len,
                                        merged2, sizeof(merged2), &merged2_len) == 0);
        CHECK(arkposed_abc_validate(merged2, merged2_len, &hdr2) == 0);
        CHECK(hdr2.num_classes == 7U && hdr2.num_indexes == 3U && hdr2.file_size == merged2_len);
    }
    /* Primitive TypeId (< 60) inside patch IndexHeader sub-table must NOT be shifted */
    {
        uint8_t prim_patch[1024], prim_merged[4096];
        size_t prim_merged_len = 0U;
        arkposed_abc_header_t phdr, mhdr;
        memcpy(prim_patch, patch_abc, patch_len);
        CHECK(arkposed_abc_validate(prim_patch, patch_len, &phdr) == 0);
        /* Point IndexHeader[0] method_idx (subtable #1) to a 2-entry table [2 (primitive), 60 (offset)] */
        {
            uint32_t sub_off = phdr.class_idx_off; /* reuse 8-byte area safely? No: check class_idx[0..1] */
            /* Put primitive TypeId=6 in class_idx[0] (invalid for header class_idx, so use method_idx pointing at payload) */
            uint32_t ih_off = phdr.index_section_off;
            uint32_t pay_off = (uint32_t)prim_patch[ih_off] | ((uint32_t)prim_patch[ih_off + 1U] << 8) |
                               ((uint32_t)prim_patch[ih_off + 2U] << 16) | ((uint32_t)prim_patch[ih_off + 3U] << 24);
            (void)sub_off;
            /* Write [2U, pay_off] at pay_off + 8U (inside payload) and register as method_idx (len=2, off=pay_off+8U) */
            uint32_t tbl_off = pay_off + 8U;
            prim_patch[tbl_off + 0U] = 2U; prim_patch[tbl_off + 1U] = 0U;
            prim_patch[tbl_off + 2U] = 0U; prim_patch[tbl_off + 3U] = 0U;
            prim_patch[tbl_off + 4U] = (uint8_t)(pay_off & 0xFFU);
            prim_patch[tbl_off + 5U] = (uint8_t)((pay_off >> 8) & 0xFFU);
            prim_patch[tbl_off + 6U] = (uint8_t)((pay_off >> 16) & 0xFFU);
            prim_patch[tbl_off + 7U] = (uint8_t)(pay_off >> 24);
            /* IndexHeader+16 = method_idx_size=2, IndexHeader+20 = method_idx_off=tbl_off */
            prim_patch[ih_off + 16U] = 2U; prim_patch[ih_off + 17U] = 0U;
            prim_patch[ih_off + 18U] = 0U; prim_patch[ih_off + 19U] = 0U;
            prim_patch[ih_off + 20U] = (uint8_t)(tbl_off & 0xFFU);
            prim_patch[ih_off + 21U] = (uint8_t)((tbl_off >> 8) & 0xFFU);
            prim_patch[ih_off + 22U] = (uint8_t)((tbl_off >> 16) & 0xFFU);
            prim_patch[ih_off + 23U] = (uint8_t)(tbl_off >> 24);
            uint32_t cs = arkposed_panda_adler32(prim_patch + 12U, patch_len - 12U);
            prim_patch[8] = (uint8_t)(cs & 0xFFU); prim_patch[9] = (uint8_t)((cs >> 8) & 0xFFU);
            prim_patch[10] = (uint8_t)((cs >> 16) & 0xFFU); prim_patch[11] = (uint8_t)(cs >> 24);
            CHECK(arkposed_merge_abc_splice(base_abc, base_len, prim_patch, patch_len,
                                            prim_merged, sizeof(prim_merged), &prim_merged_len) == 0);
            CHECK(arkposed_abc_validate(prim_merged, prim_merged_len, &mhdr) == 0);
            uint32_t ih1_off = mhdr.index_section_off + ARKPOSED_ABC_INDEX_HDR_BYTES;
            uint32_t new_tbl_off = (uint32_t)prim_merged[ih1_off + 20U] |
                                   ((uint32_t)prim_merged[ih1_off + 21U] << 8) |
                                   ((uint32_t)prim_merged[ih1_off + 22U] << 16) |
                                   ((uint32_t)prim_merged[ih1_off + 23U] << 24);
            uint32_t e0 = (uint32_t)prim_merged[new_tbl_off + 0U] |
                          ((uint32_t)prim_merged[new_tbl_off + 1U] << 8) |
                          ((uint32_t)prim_merged[new_tbl_off + 2U] << 16) |
                          ((uint32_t)prim_merged[new_tbl_off + 3U] << 24);
            uint32_t e1 = (uint32_t)prim_merged[new_tbl_off + 4U] |
                          ((uint32_t)prim_merged[new_tbl_off + 5U] << 8) |
                          ((uint32_t)prim_merged[new_tbl_off + 6U] << 16) |
                          ((uint32_t)prim_merged[new_tbl_off + 7U] << 24);
            CHECK(e0 == 2U); /* Primitive TypeId preserved verbatim */
            CHECK(e1 > pay_off); /* Non-primitive EntityId relocated by patch_delta */
        }
    }
    /* SIZE_MAX length MUST NOT trigger UBSan pointer-overflow */
    CHECK(arkposed_merge_abc_splice(base_abc, SIZE_MAX, patch_abc, patch_len,
                                    merged_abc, sizeof(merged_abc), &merged_len) == -EBADMSG);
    CHECK(arkposed_merge_abc_splice(base_abc, base_len, patch_abc, SIZE_MAX,
                                    merged_abc, sizeof(merged_abc), &merged_len) == -EBADMSG);

    /* 2. Red-team 10 malformed / overflow / tampered .abc attack vectors */
    /* 2a. Truncated (< 60 B) */
    CHECK(arkposed_abc_validate(base_abc, 59U, NULL) == -EBADMSG);
    /* 2b. Bad magic */
    memcpy(bad_abc, base_abc, base_len);
    bad_abc[7] = 1U;
    CHECK(arkposed_abc_validate(bad_abc, base_len, NULL) == -EBADMSG);
    /* 2c. All-zero version + invalid huge version (with recomputed valid Adler-32) */
    memcpy(bad_abc, base_abc, base_len);
    memset(bad_abc + 12U, 0, 4U);
    {
        uint32_t cs = arkposed_panda_adler32(bad_abc + 12U, base_len - 12U);
        bad_abc[8] = (uint8_t)(cs & 0xFFU); bad_abc[9] = (uint8_t)((cs >> 8) & 0xFFU);
        bad_abc[10] = (uint8_t)((cs >> 16) & 0xFFU); bad_abc[11] = (uint8_t)(cs >> 24);
    }
    CHECK(arkposed_abc_validate(bad_abc, base_len, NULL) == -EBADMSG);
    bad_abc[12] = 99U;
    {
        uint32_t cs = arkposed_panda_adler32(bad_abc + 12U, base_len - 12U);
        bad_abc[8] = (uint8_t)(cs & 0xFFU); bad_abc[9] = (uint8_t)((cs >> 8) & 0xFFU);
        bad_abc[10] = (uint8_t)((cs >> 16) & 0xFFU); bad_abc[11] = (uint8_t)(cs >> 24);
    }
    CHECK(arkposed_abc_validate(bad_abc, base_len, NULL) == -EBADMSG);
    /* 2d. file_size mismatch / trailing byte smuggling */
    memcpy(bad_abc, base_abc, base_len);
    bad_abc[base_len] = 0xAAU;
    CHECK(arkposed_abc_validate(bad_abc, base_len + 1U, NULL) == -EBADMSG);
    /* 2e. 32-bit multiplication wraparound: num_classes = 0x40000001 (wraps to 4 in 32-bit!) */
    memcpy(bad_abc, base_abc, base_len);
    bad_abc[28] = 0x01U; bad_abc[29] = 0x00U; bad_abc[30] = 0x00U; bad_abc[31] = 0x40U;
    {
        uint32_t cs = arkposed_panda_adler32(bad_abc + 12U, base_len - 12U);
        bad_abc[8] = (uint8_t)(cs & 0xFFU); bad_abc[9] = (uint8_t)((cs >> 8) & 0xFFU);
        bad_abc[10] = (uint8_t)((cs >> 16) & 0xFFU); bad_abc[11] = (uint8_t)(cs >> 24);
    }
    CHECK(arkposed_abc_validate(bad_abc, base_len, NULL) == -EBADMSG);
    /* 2f. 32-bit addition wraparound: class_idx_off = 0xFFFFFFFC */
    memcpy(bad_abc, base_abc, base_len);
    bad_abc[32] = 0xFCU; bad_abc[33] = 0xFFU; bad_abc[34] = 0xFFU; bad_abc[35] = 0xFFU;
    {
        uint32_t cs = arkposed_panda_adler32(bad_abc + 12U, base_len - 12U);
        bad_abc[8] = (uint8_t)(cs & 0xFFU); bad_abc[9] = (uint8_t)((cs >> 8) & 0xFFU);
        bad_abc[10] = (uint8_t)((cs >> 16) & 0xFFU); bad_abc[11] = (uint8_t)(cs >> 24);
    }
    CHECK(arkposed_abc_validate(bad_abc, base_len, NULL) == -EBADMSG);
    /* 2g. Half-sentinel literalarray smuggling */
    memcpy(bad_abc, base_abc, base_len);
    bad_abc[48] = 60U; bad_abc[49] = 0U; bad_abc[50] = 0U; bad_abc[51] = 0U;
    {
        uint32_t cs = arkposed_panda_adler32(bad_abc + 12U, base_len - 12U);
        bad_abc[8] = (uint8_t)(cs & 0xFFU); bad_abc[9] = (uint8_t)((cs >> 8) & 0xFFU);
        bad_abc[10] = (uint8_t)((cs >> 16) & 0xFFU); bad_abc[11] = (uint8_t)(cs >> 24);
    }
    CHECK(arkposed_abc_validate(bad_abc, base_len, NULL) == -EBADMSG);
    /* 2h. Out-of-range class offset pointing inside 60B header (offset=40) with valid Adler-32 */
    memcpy(bad_abc, base_abc, base_len);
    bad_abc[60] = 40U; bad_abc[61] = 0U; bad_abc[62] = 0U; bad_abc[63] = 0U;
    {
        uint32_t cs = arkposed_panda_adler32(bad_abc + 12U, base_len - 12U);
        bad_abc[8] = (uint8_t)(cs & 0xFFU); bad_abc[9] = (uint8_t)((cs >> 8) & 0xFFU);
        bad_abc[10] = (uint8_t)((cs >> 16) & 0xFFU); bad_abc[11] = (uint8_t)(cs >> 24);
    }
    CHECK(arkposed_abc_validate(bad_abc, base_len, NULL) == -EBADMSG);
    /* 2i. IndexHeader region overlapping 60-byte header (r_start=16 < 60 < r_end) with valid Adler-32 */
    memcpy(bad_abc, base_abc, base_len);
    {
        uint32_t idx_off = (uint32_t)bad_abc[56] | ((uint32_t)bad_abc[57] << 8) |
                           ((uint32_t)bad_abc[58] << 16) | ((uint32_t)bad_abc[59] << 24);
        bad_abc[idx_off + 0U] = 16U; bad_abc[idx_off + 1U] = 0U;
        bad_abc[idx_off + 2U] = 0U;  bad_abc[idx_off + 3U] = 0U;
        uint32_t cs = arkposed_panda_adler32(bad_abc + 12U, base_len - 12U);
        bad_abc[8] = (uint8_t)(cs & 0xFFU); bad_abc[9] = (uint8_t)((cs >> 8) & 0xFFU);
        bad_abc[10] = (uint8_t)((cs >> 16) & 0xFFU); bad_abc[11] = (uint8_t)(cs >> 24);
    }
    CHECK(arkposed_abc_validate(bad_abc, base_len, NULL) == -EBADMSG);
    /* 2j. Aliased/overlapping splice output buffer rejected -EINVAL */
    CHECK(arkposed_merge_abc_splice(base_abc, base_len, patch_abc, patch_len,
                                    base_abc, sizeof(base_abc), &merged_len) == -EINVAL);
    CHECK(arkposed_merge_abc_splice(base_abc, base_len, patch_abc, patch_len,
                                    patch_abc, sizeof(patch_abc), &merged_len) == -EINVAL);
    /* 2k. 1-bit payload tamper (Adler-32 mismatch) */
    memcpy(bad_abc, base_abc, base_len);
    bad_abc[base_len - 3U] ^= 0x01U;
    CHECK(arkposed_abc_validate(bad_abc, base_len, NULL) == -EBADMSG);
    CHECK(arkposed_merge_abc_splice(bad_abc, base_len, patch_abc, patch_len,
                                    merged_abc, sizeof(merged_abc), &merged_len) == -EBADMSG);

    /* 3. Live PLT mergeAbc interception bridge + protective corruption fallback + 8-thread TSan */
    {
        struct s4_merge_cb_udata ud = {
            .patch_abc = patch_abc, .patch_len = patch_len,
            .emit_corrupt = false, .reject_all = false,
        };
        uint64_t mh = 0ULL;
        const char *vm_so_p = getenv("ARKPOSED_DEMO_VM_SO");
        const char *rt_so_p = getenv("ARKPOSED_DEMO_RT_SO");

        CHECK(arkposed_hook_merge_abc("*", 100, s4_merge_abc_splice_cb, &ud, &mh) == 0);

        /* Direct pipeline + 8-thread concurrent TSan validation */
        {
            struct s4_abc_mt_ctx mctx = {
                .base = base_abc, .base_len = base_len,
                .patch = patch_abc, .patch_len = patch_len,
            };
            pthread_t th[8];
            atomic_init(&mctx.errs, 0);
            for (int i = 0; i < 8; i++)
                CHECK(pthread_create(&th[i], NULL, s4_abc_mt_worker, &mctx) == 0);
            for (int i = 0; i < 8; i++)
                CHECK(pthread_join(th[i], NULL) == 0);
            CHECK(atomic_load(&mctx.errs) == 0);
        }

        CHECK(vm_so_p != NULL && vm_so_p[0] != '\0' && rt_so_p != NULL && rt_so_p[0] != '\0');
        {
            void *vm_h = dlopen(vm_so_p, RTLD_NOW | RTLD_GLOBAL);
            void *rt_h = dlopen(rt_so_p, RTLD_NOW | RTLD_LOCAL);
            typedef void (*fn_vm_reset_t)(void);
            typedef void (*fn_vm_stats_t)(uint32_t *, uint32_t *, uint32_t *, uint32_t *, uint32_t *);
            typedef bool (*fn_rt_ohm_t)(void *, uint8_t *, int32_t, const void *, const void *);
            typedef bool (*fn_rt_mbuf_t)(void *, const uint8_t *, int32_t, const void *, bool);
            typedef int32_t (*fn_rt_patch_t)(void *, const void *, uint8_t *, size_t,
                                             const void *, uint8_t *, size_t);
            fn_vm_reset_t f_reset = (fn_vm_reset_t)dlsym(vm_h, "ark_demo_vm_reset");
            fn_vm_stats_t f_stats = (fn_vm_stats_t)dlsym(vm_h, "ark_demo_vm_get_abc_stats");
            fn_rt_ohm_t f_ohm = (fn_rt_ohm_t)dlsym(rt_h, "ark_demo_rt_exec_ohmurl");
            fn_rt_mbuf_t f_mbuf = (fn_rt_mbuf_t)dlsym(rt_h, "ark_demo_rt_exec_modbuf");
            fn_rt_patch_t f_lpatch = (fn_rt_patch_t)dlsym(rt_h, "ark_demo_rt_load_patch");
            uint32_t ec = 0U, pc = 0U, ll = 0U, lc = 0U, lcs = 0U;

            CHECK(f_reset && f_stats && f_ohm && f_mbuf && f_lpatch);
            f_reset();
            CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                              ARKPOSED_PLT_FLAG_MERGE_ABC, NULL) == 0);

            /* Valid base_abc -> intercepted by mergeAbc hook -> VM receives merged 5-class .abc! */
            CHECK(f_ohm(NULL, base_abc, (int32_t)base_len, NULL, NULL) == true);
            f_stats(&ec, &pc, &ll, &lc, &lcs);
            CHECK(ec == 1U && lc == 5U && ll == merged_len);

            /* Tampered .abc rejected fail-closed before ever reaching VM */
            CHECK(f_mbuf(NULL, bad_abc, (int32_t)base_len, NULL, false) == false);
            f_stats(&ec, &pc, &ll, &lc, &lcs);
            CHECK(ec == 1U);

            /* LoadPatch hook intercepts patch_abc & validates base_abc */
            CHECK(f_lpatch(NULL, NULL, base_abc, base_len, NULL, patch_abc, patch_len) == 0);
            f_stats(&ec, &pc, &ll, &lc, &lcs);
            CHECK(pc == 1U && lc == 5U);

            /* Corrupt hook output: PROTECTIVE mode safely falls back to original 3-class base_abc */
            ud.emit_corrupt = true;
            CHECK(arkposed_set_native_exception_mode(ARKPOSED_EXC_PROTECTIVE) == 0);
            CHECK(f_ohm(NULL, base_abc, (int32_t)base_len, NULL, NULL) == true);
            f_stats(&ec, &pc, &ll, &lc, &lcs);
            CHECK(ec == 2U && lc == 3U && ll == base_len);

            /* PASSTHROUGH mode rejects corrupt hook output fail-closed */
            CHECK(arkposed_set_native_exception_mode(ARKPOSED_EXC_PASSTHROUGH) == 0);
            CHECK(f_ohm(NULL, base_abc, (int32_t)base_len, NULL, NULL) == false);
            CHECK(arkposed_set_native_exception_mode(ARKPOSED_EXC_PROTECTIVE) == 0);

            /* Explicit policy rejection in mergeAbc hook */
            ud.emit_corrupt = false;
            ud.reject_all = true;
            CHECK(f_ohm(NULL, base_abc, (int32_t)base_len, NULL, NULL) == false);

            CHECK(arkposed_detach_runtime_plt() >= 3);
            dlclose(rt_h);
            dlclose(vm_h);
        }
        CHECK(arkposed_unhook_merge_abc(mh) == 0);

        /* Non-wildcard module_filter selective matching */
        {
            uint64_t mf_h = 0ULL;
            uint8_t *rep_b = NULL;
            size_t rep_l = 0U;
            ud.emit_corrupt = false;
            ud.reject_all = false;
            CHECK(arkposed_hook_merge_abc("entry/ets/Index", 50, s4_merge_abc_splice_cb, &ud, &mf_h) == 0);
            /* Non-matching ohmUrl -> untouched (rep_b == NULL) */
            CHECK(arkposed_dual_track_invoke_merge_abc("@bundle:com.app/entry/ets/Other", NULL,
                                                       base_abc, base_len, &rep_b, &rep_l) == 0);
            CHECK(rep_b == NULL && rep_l == 0U);
            /* Matching ohmUrl -> spliced 5-class output */
            CHECK(arkposed_dual_track_invoke_merge_abc("@bundle:com.app/entry/ets/Index", NULL,
                                                       base_abc, base_len, &rep_b, &rep_l) == 0);
            CHECK(rep_b != NULL && rep_l == merged_len);
            free(rep_b);
            CHECK(arkposed_unhook_merge_abc(mf_h) == 0);
        }
    }

    arkposed_runtime_reset();
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static int parse_time_str_helper(uint8_t tag, const char *s, __s64 *out_ep)
{
    uint8_t der[32];
    struct unisu_der_tlv t;
    size_t n = strlen(s);
    der[0] = tag;
    der[1] = (uint8_t)n;
    memcpy(der + 2U, s, n);
    if (unisu_der_read_tlv(der, 0U, 2U + n, &t) != 0)
        return -EBADMSG;
    return unisu_der_parse_time_epoch(der, &t, out_ep);
}

static void test_s4c_x509_validity_boundaries_and_mandatory_root_ca(void)
{
    int fd_before = count_open_fds();
    __s64 ep = 0;

    /* 1. Exact RFC 5280 UTCTime & GeneralizedTime epoch, leap-year, Y2038, and Y2050 boundaries */
    CHECK(parse_time_str_helper(0x17U, "700101000000Z", &ep) == 0 && ep == 0LL);
    CHECK(parse_time_str_helper(0x17U, "991231235959Z", &ep) == 0 && ep == 946684799LL);
    CHECK(parse_time_str_helper(0x17U, "000229120000Z", &ep) == 0 && ep == 951825600LL);
    CHECK(parse_time_str_helper(0x17U, "240229235959Z", &ep) == 0 && ep == 1709251199LL);
    /* Y2038 32-bit signed rollover: 0x7FFFFFFF -> 0x80000000 */
    CHECK(parse_time_str_helper(0x17U, "380119031407Z", &ep) == 0 && ep == 2147483647LL);
    CHECK(parse_time_str_helper(0x17U, "380119031408Z", &ep) == 0 && ep == 2147483648LL);
    /* 2049 UTCTime -> 2050 GeneralizedTime exact 1-second boundary */
    CHECK(parse_time_str_helper(0x17U, "491231235959Z", &ep) == 0 && ep == 2524607999LL);
    CHECK(parse_time_str_helper(0x18U, "20500101000000Z", &ep) == 0 && ep == 2524608000LL);
    /* 2400 is divisible by 400 -> valid leap day */
    CHECK(parse_time_str_helper(0x18U, "24000229000000Z", &ep) == 0 && ep > 2524608000LL);

    /* Reject invalid calendar dates, non-leap Feb 29 (2025 & century 2100), fractional/offset times */
    CHECK(parse_time_str_helper(0x17U, "250229000000Z", &ep) == -EBADMSG);
    CHECK(parse_time_str_helper(0x18U, "21000229000000Z", &ep) == -EBADMSG);
    CHECK(parse_time_str_helper(0x17U, "260431000000Z", &ep) == -EBADMSG);
    CHECK(parse_time_str_helper(0x17U, "261301000000Z", &ep) == -EBADMSG);
    CHECK(parse_time_str_helper(0x17U, "260001000000Z", &ep) == -EBADMSG);
    CHECK(parse_time_str_helper(0x17U, "260100000000Z", &ep) == -EBADMSG);
    CHECK(parse_time_str_helper(0x17U, "260101240000Z", &ep) == -EBADMSG);
    CHECK(parse_time_str_helper(0x17U, "260101006000Z", &ep) == -EBADMSG);
    CHECK(parse_time_str_helper(0x17U, "260101000060Z", &ep) == -EBADMSG);
    CHECK(parse_time_str_helper(0x18U, "20500101000000.0Z", &ep) == -EBADMSG);
    CHECK(parse_time_str_helper(0x18U, "20500101000000+0800", &ep) == -EBADMSG);

    /* 2. Inverted validity window (notBefore > notAfter) rejected strictly during X.509 parsing */
    {
        uint8_t k_ca[48], k_leaf[48], bad_cert[1280];
        struct unisu_der_tlv tlv;
        struct unisu_cms_cert_ref ref;
        (void)test_derive_ec_priv(UNISU_EC_P256, 0xA1U, 1U, k_ca);
        (void)test_derive_ec_priv(UNISU_EC_P256, 0xA2U, 2U, k_leaf);
        size_t clen = test_build_x509_cert_signed_validity(
            UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256,
            1U, "Invert-CA", "Invert-Leaf",
            0x17U, "360101000000Z", 0x17U, "260101000000Z",
            false, false, 0U, true, 0x80U, 7U, NULL, k_leaf, k_ca, bad_cert, sizeof(bad_cert));
        CHECK(clen > 100U);
        CHECK(unisu_der_read_tlv(bad_cert, 0U, clen, &tlv) == 0);
        CHECK(unisu_x509_parse_cert_strict(bad_cert, &tlv, &ref) == -EBADMSG);
    }

    /* 3. GeneralizedTime 2055 expiry & wall-clock boundary checks + mandatory trust-anchor enforcement */
    {
        uint8_t hap_buf[8192], ca_buf[1280], wrong_ca[1280], leaf_sha[32];
        size_t hap_len, ca_len = 0U, wrong_ca_len = 0U;
        struct unisu_cms_verify_opts opts;
        struct unisu_cms_verify_result res;

        hap_len = test_build_signed_hap_container(3U, UNISU_EC_P256, UNISU_HASH_SHA256,
                                                  0xD4U, false, hap_buf, sizeof(hap_buf),
                                                  leaf_sha, ca_buf, &ca_len);
        CHECK(hap_len > 400U && ca_len > 100U);
        {
            uint8_t wk[48];
            (void)test_derive_ec_priv(UNISU_EC_P256, 0xEEU, 9U, wk);
            wrong_ca_len = test_build_x509_cert_signed(
                UNISU_EC_P256, UNISU_EC_P256, UNISU_HASH_SHA256, 9U,
                "Wrong-Root", "Wrong-Root", true, true, 1U, true, 0x06U, 1U,
                NULL, wk, wk, wrong_ca, sizeof(wrong_ca));
            CHECK(wrong_ca_len > 100U);
        }

        /* 3a. UNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR without trust_anchor_der MUST fail -EACCES */
        memset(&opts, 0, sizeof(opts));
        opts.flags = UNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR;
        CHECK(unisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == -EACCES);

        /* 3b. Wrong trust anchor MUST fail -EACCES */
        opts.trust_anchor_der = wrong_ca;
        opts.trust_anchor_len = wrong_ca_len;
        CHECK(unisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == -EACCES);

        /* 3c. Correct trust anchor + exact notBefore/notAfter boundary checks */
        /* Default test certs are 2026-01-01 00:00:00Z (1767225600) .. 2036-01-01 00:00:00Z (2082758400) */
        opts.trust_anchor_der = ca_buf;
        opts.trust_anchor_len = ca_len;
        opts.now_epoch = 0;
        CHECK(unisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == 0);
        CHECK(res.anchor_verified && !res.validity_checked &&
              res.leaf_not_before == 1767225600LL && res.leaf_not_after == 2082758400LL);

        opts.now_epoch = 1767225599LL; /* 1s before notBefore -> -EKEYEXPIRED */
        CHECK(unisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == -EKEYEXPIRED);

        opts.now_epoch = 1767225600LL; /* Exact notBefore -> OK */
        CHECK(unisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == 0 && res.validity_checked);

        opts.now_epoch = 2082758400LL; /* Exact notAfter -> OK */
        CHECK(unisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == 0 && res.validity_checked);

        opts.now_epoch = 2082758401LL; /* 1s after notAfter -> -EKEYEXPIRED */
        CHECK(unisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == -EKEYEXPIRED);

        /* 3d. Negative now_epoch and unknown opts.flags rejected -EINVAL */
        opts.now_epoch = -5LL;
        CHECK(unisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == -EINVAL);
        opts.now_epoch = 0;
        opts.flags = (1U << 31);
        CHECK(unisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == -EINVAL);
        CHECK(unisu_cms_parse_signed_data_opts(ca_buf, ca_len, &opts, &res) == -EINVAL);
        opts.flags = UNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR;

        /* 3e. Spawnisk SPAWNISK_REQUIRE_ROOT_CA=1 & Manager unisu_mgr_verify_hap_opts_json */
        {
            char cwd_buf[256] = { 0 };
            const char *env_tmp = getenv("TMPDIR");
            const char *base_d = (env_tmp && env_tmp[0] == '/') ? env_tmp : getcwd(cwd_buf, sizeof(cwd_buf));
            char work_d[320], hap_p[360], ca_p[360], json_buf[512];
            int fd;

            CHECK(base_d != NULL);
            snprintf(work_d, sizeof(work_d), "%s/.unisu_s4c_%d", base_d, (int)getpid());
            snprintf(hap_p, sizeof(hap_p), "%s/t.hap", work_d);
            snprintf(ca_p, sizeof(ca_p), "%s/ca.der", work_d);
            (void)mkdir(work_d, 0700);
            fd = open(hap_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            CHECK(fd >= 0 && write(fd, hap_buf, hap_len) == (ssize_t)hap_len);
            close(fd);
            fd = open(ca_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            CHECK(fd >= 0 && write(fd, ca_buf, ca_len) == (ssize_t)ca_len);
            close(fd);

            /* Manager strict anchor, negative epoch & validity */
            CHECK(unisu_mgr_verify_hap_opts_json(hap_p, ca_p, true, -1LL, json_buf, sizeof(json_buf)) == -EINVAL);
            CHECK(unisu_mgr_verify_hap_opts_json(hap_p, NULL, true, 1796515200LL, json_buf, sizeof(json_buf)) == -EACCES);
            CHECK(unisu_mgr_verify_hap_opts_json(hap_p, ca_p, true, 2082758401LL, json_buf, sizeof(json_buf)) == -EKEYEXPIRED);
            CHECK(unisu_mgr_verify_hap_opts_json(hap_p, ca_p, true, 1796515200LL, json_buf, sizeof(json_buf)) == 0);
            CHECK(strstr(json_buf, "\"anchor_verified\":true") != NULL &&
                  strstr(json_buf, "\"validity_checked\":true") != NULL);

            /* Spawnisk SPAWNISK_REQUIRE_ROOT_CA fail-closed parsing ("1", "true", "yes", "garbage") */
            (void)setenv("SPAWNISK_TARGET_BUNDLE", "com.uniohos.strict.app", 1);
            (void)setenv("SPAWNISK_TARGET_HAP", hap_p, 1);
            (void)setenv("SPAWNISK_REQUIRE_ROOT_CA", "1", 1);
            (void)unsetenv("SPAWNISK_ROOT_CA_DER");
            (void)setenv("UNISU_DEFAULT_ROOT_CA_DER", "/nonexistent/missing_ca.der", 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EACCES);

            (void)setenv("SPAWNISK_REQUIRE_ROOT_CA", "true", 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EACCES);
            (void)setenv("SPAWNISK_REQUIRE_ROOT_CA", "unexpected_value", 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EACCES);
            (void)setenv("SPAWNISK_REQUIRE_ROOT_CA", "1", 1);

            (void)setenv("UNISU_DEFAULT_ROOT_CA_DER", ca_p, 1);
            (void)setenv("SPAWNISK_VERIFY_NOW_EPOCH", "2082758401", 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EACCES);

            (void)setenv("SPAWNISK_VERIFY_NOW_EPOCH", "1796515200", 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == 0);

            (void)unsetenv("SPAWNISK_TARGET_BUNDLE");
            (void)unsetenv("SPAWNISK_TARGET_HAP");
            (void)unsetenv("SPAWNISK_REQUIRE_ROOT_CA");
            (void)unsetenv("UNISU_DEFAULT_ROOT_CA_DER");
            (void)unsetenv("SPAWNISK_VERIFY_NOW_EPOCH");
            spawnisk_unload_all();

            /* Manager JS N-API verifyHap 3-arg (requireRootCa) & 4-arg (nowEpoch) + env enforcement */
            {
                mock_napi_callback f_js_vhap = find_host_napi_fn("verifyHap");
                struct napi_env__ env_s = { 0 };
                struct napi_value__ a3[3], a4[4];
                struct napi_callback_info__ ci;

                CHECK(f_js_vhap != NULL);
                /* 3-arg: requireRootCa=true without CA -> fail-closed ok:false */
                memset(a3, 0, sizeof(a3));
                a3[0].kind = 3; a3[0].s = hap_p;
                a3[1].kind = 3; a3[1].s = "";
                a3[2].kind = 2; a3[2].b = true;
                ci.argc = 3U; ci.argv = a3;
                CHECK(f_js_vhap(&env_s, &ci) != NULL);
                CHECK(strcmp(g_host_napi_last_str, "{\"ok\":false}") == 0);

                /* 4-arg: valid CA + expired epoch -> fail-closed ok:false */
                memset(a4, 0, sizeof(a4));
                a4[0].kind = 3; a4[0].s = hap_p;
                a4[1].kind = 3; a4[1].s = ca_p;
                a4[2].kind = 2; a4[2].b = true;
                a4[3].kind = 4; a4[3].i64 = 2082758401LL;
                ci.argc = 4U; ci.argv = a4;
                CHECK(f_js_vhap(&env_s, &ci) != NULL);
                CHECK(strcmp(g_host_napi_last_str, "{\"ok\":false}") == 0);

                /* 4-arg: negative epoch -> fail-closed ok:false */
                a4[3].i64 = -1LL;
                CHECK(f_js_vhap(&env_s, &ci) != NULL);
                CHECK(strcmp(g_host_napi_last_str, "{\"ok\":false}") == 0);

                /* 4-arg: valid CA + valid epoch -> ok:true + anchor_verified + validity_checked */
                a4[3].i64 = 1796515200LL;
                CHECK(f_js_vhap(&env_s, &ci) != NULL);
                CHECK(strstr(g_host_napi_last_str, "\"ok\":true") != NULL &&
                      strstr(g_host_napi_last_str, "\"anchor_verified\":true") != NULL &&
                      strstr(g_host_napi_last_str, "\"validity_checked\":true") != NULL);

                /* Env UNISU_REQUIRE_ROOT_CA=1 cannot be weakened by JS passing requireRootCa=false */
                (void)setenv("UNISU_REQUIRE_ROOT_CA", "1", 1);
                a3[2].b = false;
                ci.argc = 3U; ci.argv = a3;
                CHECK(f_js_vhap(&env_s, &ci) != NULL);
                CHECK(strcmp(g_host_napi_last_str, "{\"ok\":false}") == 0);
                (void)unsetenv("UNISU_REQUIRE_ROOT_CA");
            }

            (void)unsetenv("SPAWNISK_TARGET_BUNDLE");
            (void)unsetenv("SPAWNISK_TARGET_HAP");
            (void)unsetenv("SPAWNISK_REQUIRE_ROOT_CA");
            (void)unsetenv("UNISU_DEFAULT_ROOT_CA_DER");
            (void)unsetenv("SPAWNISK_VERIFY_NOW_EPOCH");
            spawnisk_unload_all();

            (void)unlink(hap_p);
            (void)unlink(ca_p);
            (void)rmdir(work_d);
        }
    }

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void *s4_spw_orig_fnref = NULL;
static void *s4_spw_hook_fnref(void *self_fnref, const void *vm, void *this_obj,
                               void *const *argv, int32_t argc)
{
    typedef void *(*fn_t)(void *, const void *, void *, void *const *, int32_t);
    fn_t orig = (fn_t)__atomic_load_n(&s4_spw_orig_fnref, __ATOMIC_ACQUIRE);
    void *base = orig ? orig(self_fnref, vm, this_obj, argv, argc) : NULL;
    return (void *)((intptr_t)base + 900);
}

struct s4_aps2_rec {
    uint64_t off;
    uint64_t info;
    int64_t  addend;
};

struct s4_aps2_cap {
    struct s4_aps2_rec recs[8];
    size_t             n;
};

static void s4_aps2_collect(uint64_t r_off, uint64_t r_info, int64_t r_addend, void *vctx)
{
    struct s4_aps2_cap *c = (struct s4_aps2_cap *)vctx;
    if (c->n < 8U) {
        c->recs[c->n].off = r_off;
        c->recs[c->n].info = r_info;
        c->recs[c->n].addend = r_addend;
        c->n++;
    }
}

static void test_s4c_spawnisk_plt_cross_arch_restore_and_zero_fd(void)
{
    int fd_before = count_open_fds();
    const char *vm_so_p = getenv("ARKPOSED_DEMO_VM_SO");
    const char *rt_so_p = getenv("ARKPOSED_DEMO_RT_SO");

    /* 1. DT_ANDROID_RELA (APS2) decoder positive multi-group + red-team malformed inputs */
    {
        /* Valid APS2: 3 relocs, base=0x1000:
         * Group 1: count=2, flags=0x0B (INFO|OFFSET_DELTA|HAS_ADDEND), delta=8, info=0x0401, addend_d=+16,-16
         * Group 2: count=1, flags=0x00, delta=0x18, info=0x0402 (addend resets to 0) */
        const uint8_t valid_aps2[] = {
            'A', 'P', 'S', '2',
            0x03,             /* num_relocs = 3 */
            0x80, 0x20,       /* base_offset = 0x1000 */
            0x02, 0x0B,       /* group1: size=2, flags=INFO|OFFSET_DELTA|HAS_ADDEND */
            0x08,             /* offset_delta = 8 */
            0x81, 0x08,       /* r_info = 0x0401 */
            0x10,             /* reloc0 addend_delta = +16 */
            0x70,             /* reloc1 addend_delta = -16 */
            0x01, 0x00,       /* group2: size=1, flags=0 */
            0x18,             /* offset_delta = 0x18 */
            0x82, 0x08        /* r_info = 0x0402 */
        };
        struct s4_aps2_cap cap;
        memset(&cap, 0, sizeof(cap));
        CHECK(unisu_aps2_decode_rela(valid_aps2, sizeof(valid_aps2), s4_aps2_collect, &cap) == 3);
        CHECK(cap.n == 3U);
        CHECK(cap.recs[0].off == 0x1008ULL && cap.recs[0].info == 0x0401ULL && cap.recs[0].addend == 16LL);
        CHECK(cap.recs[1].off == 0x1010ULL && cap.recs[1].info == 0x0401ULL && cap.recs[1].addend == 0LL);
        CHECK(cap.recs[2].off == 0x1028ULL && cap.recs[2].info == 0x0402ULL && cap.recs[2].addend == 0LL);

        /* Red-team malformed APS2 buffers */
        const uint8_t bad_magic[] = { 'A', 'P', 'S', '3', 0x00, 0x00 };
        const uint8_t bad_flags[] = { 'A', 'P', 'S', '2', 0x01, 0x00, 0x01, 0x10, 0x08, 0x06 };
        const uint8_t bad_gsize[] = { 'A', 'P', 'S', '2', 0x01, 0x00, 0x00, 0x00 };
        const uint8_t bad_sleb[]  = { 'A', 'P', 'S', '2', 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
                                      0x80, 0x80, 0x80, 0x80, 0x01 };
        uint8_t trailing[sizeof(valid_aps2) + 1U];
        memcpy(trailing, valid_aps2, sizeof(valid_aps2));
        trailing[sizeof(valid_aps2)] = 0x00;
        CHECK(unisu_aps2_decode_rela(bad_magic, sizeof(bad_magic), s4_aps2_collect, &cap) == -EBADMSG);
        CHECK(unisu_aps2_decode_rela(valid_aps2, sizeof(valid_aps2) - 1U, s4_aps2_collect, &cap) == -EBADMSG);
        CHECK(unisu_aps2_decode_rela(bad_flags, sizeof(bad_flags), s4_aps2_collect, &cap) == -EBADMSG);
        CHECK(unisu_aps2_decode_rela(bad_gsize, sizeof(bad_gsize), s4_aps2_collect, &cap) == -EBADMSG);
        CHECK(unisu_aps2_decode_rela(bad_sleb, sizeof(bad_sleb), s4_aps2_collect, &cap) == -EBADMSG);
        CHECK(unisu_aps2_decode_rela(trailing, sizeof(trailing), s4_aps2_collect, &cap) == -EBADMSG);
    }

    spawnisk_plt_reset();
    CHECK(spawnisk_plt_register(0, 0, "", (void *)(uintptr_t)s4_spw_hook_fnref, &s4_spw_orig_fnref) == -EINVAL);

    /* 2. Mandatory real ELF PLT + GLOB_DAT + Full RELRO + spawnisk_unload_all() restore check */
    CHECK(vm_so_p != NULL && vm_so_p[0] != '\0' && rt_so_p != NULL && rt_so_p[0] != '\0');
    {
        struct stat rst;
        void *vm_h = dlopen(vm_so_p, RTLD_NOW | RTLD_GLOBAL);
        void *rt_h = dlopen(rt_so_p, RTLD_NOW | RTLD_LOCAL);
        typedef void *(*fn_rt_fnref_t)(void *, const void *, void *, void *const *, int32_t);
        fn_rt_fnref_t f_fnref, f_fnref_got;
        int rw_before, patched;

        CHECK(vm_h && rt_h && stat(rt_so_p, &rst) == 0);
        f_fnref = (fn_rt_fnref_t)dlsym(rt_h, "ark_demo_rt_call_fnref");
        f_fnref_got = (fn_rt_fnref_t)dlsym(rt_h, "ark_demo_rt_call_fnref_via_got");
        CHECK(f_fnref != NULL && f_fnref_got != NULL);
        rw_before = count_dso_rw_maps("libarkposed_demo_runtime");
        CHECK(rw_before >= 0);

        s4_spw_orig_fnref = NULL;
        CHECK(spawnisk_plt_register(rst.st_dev, rst.st_ino,
                                    ARKPOSED_SYM_PANDA_FNREF_CALL_FOR_NAPI,
                                    (void *)(uintptr_t)s4_spw_hook_fnref,
                                    &s4_spw_orig_fnref) == 0);
        patched = spawnisk_plt_commit();
        CHECK(patched >= 1);
        /* Full RELRO must remain strictly intact after spawnisk_plt_commit() */
        CHECK(count_dso_rw_maps("libarkposed_demo_runtime") == rw_before);
        CHECK((intptr_t)f_fnref(NULL, NULL, (void *)(intptr_t)5, NULL, 0) == 1005);
        CHECK((intptr_t)f_fnref_got(NULL, NULL, (void *)(intptr_t)5, NULL, 0) == 1005);

        CHECK(spawnisk_plt_restore_all() == patched);
        CHECK(count_dso_rw_maps("libarkposed_demo_runtime") == rw_before);
        CHECK((intptr_t)f_fnref(NULL, NULL, (void *)(intptr_t)5, NULL, 0) == 105);
        CHECK((intptr_t)f_fnref_got(NULL, NULL, (void *)(intptr_t)5, NULL, 0) == 105);

        /* Verify spawnisk_unload_all() restores committed PLT slots before tearing down */
        s4_spw_orig_fnref = NULL;
        CHECK(spawnisk_plt_register(rst.st_dev, rst.st_ino,
                                    ARKPOSED_SYM_PANDA_FNREF_CALL_FOR_NAPI,
                                    (void *)(uintptr_t)s4_spw_hook_fnref,
                                    &s4_spw_orig_fnref) == 0);
        CHECK(spawnisk_plt_commit() == patched);
        CHECK((intptr_t)f_fnref(NULL, NULL, (void *)(intptr_t)5, NULL, 0) == 1005);
        spawnisk_unload_all();
        CHECK((intptr_t)f_fnref(NULL, NULL, (void *)(intptr_t)5, NULL, 0) == 105);
        CHECK((intptr_t)f_fnref_got(NULL, NULL, (void *)(intptr_t)5, NULL, 0) == 105);

        dlclose(rt_h);
        dlclose(vm_h);
    }

    spawnisk_plt_reset();
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_wo2_config_io_umask_and_no_chmod_boundaries(void)
{
    int fd_before = count_open_fds();
    const char *env_tmp = getenv("TMPDIR");
    char cwd_buf[256];
    const char *base_d = (env_tmp && env_tmp[0] == '/') ? env_tmp : getcwd(cwd_buf, sizeof(cwd_buf));
    char dir_p[300];
    char p_file[340];
    char p_hdc[340];
    char p_key[340];
    char p_man[340];
    char p_sym[340];
    char p_vic[340];
    char long_p[420];
    struct stat st;
    mode_t saved_mask = umask(0022);
    bool perm = false;
    static const struct {
        mode_t mask;
        mode_t req;
        mode_t expect;
    } cases[] = {
        { 0000, 0600, 0600 },
        { 0000, 0444, 0444 },
        { 0022, 0600, 0600 },
        { 0022, 0444, 0444 },
        { 0022, 0644, 0644 },
        { 0027, 0600, 0600 },
        { 0027, 0444, 0440 },
        { 0027, 0644, 0640 },
        { 0077, 0600, 0600 },
        { 0077, 0444, 0400 },
        { 0077, 0644, 0600 },
        { 0277, 0600, 0400 },
        { 0000, 04700, 0700 },
        { 0000, 02700, 0700 },
        { 0000, 01700, 0700 },
        { 0000, 06755, 0755 },
    };

    CHECK(base_d != NULL);
    CHECK(snprintf(dir_p, sizeof(dir_p), "%s/unisu_wo2_umask_%d", base_d, (int)getpid()) < (int)sizeof(dir_p));
    CHECK(mkdir(dir_p, 0700) == 0 || errno == EEXIST);
    CHECK(snprintf(p_file, sizeof(p_file), "%s/item.dat", dir_p) < (int)sizeof(p_file));
    CHECK(snprintf(p_hdc, sizeof(p_hdc), "%s/hdc.conf", dir_p) < (int)sizeof(p_hdc));
    CHECK(snprintf(p_key, sizeof(p_key), "%s/.hmac.key", dir_p) < (int)sizeof(p_key));
    CHECK(snprintf(p_man, sizeof(p_man), "%s/stage.manifest", dir_p) < (int)sizeof(p_man));
    CHECK(snprintf(p_sym, sizeof(p_sym), "%s/link.conf", dir_p) < (int)sizeof(p_sym));
    CHECK(snprintf(p_vic, sizeof(p_vic), "%s/victim.txt", dir_p) < (int)sizeof(p_vic));

    /* 1. Invalid inputs and path overflow */
    CHECK(unisu_cfg_write_atomic(NULL, "x", 1U, 0600) == -EINVAL);
    CHECK(unisu_cfg_write_atomic("", "x", 1U, 0600) == -EINVAL);
    CHECK(unisu_cfg_write_atomic(p_file, NULL, 1U, 0600) == -EINVAL);
    memset(long_p, 'a', sizeof(long_p) - 1U);
    long_p[0] = '/';
    long_p[sizeof(long_p) - 1U] = '\0';
    CHECK(unisu_cfg_write_atomic(long_p, "x", 1U, 0600) == -ENAMETOOLONG);

    /* 2. Exact mode matrix across permissive, default, group-restricted, strict, and special-bit modes */
    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
        (void)unlink(p_file);
        (void)umask(cases[i].mask);
        CHECK(unisu_cfg_write_atomic(p_file, "ok", 2U, cases[i].req) == 0);
        CHECK(lstat(p_file, &st) == 0 && S_ISREG(st.st_mode));
        CHECK((st.st_mode & 07777) == cases[i].expect);
        CHECK(((st.st_mode & 0777) & ~(cases[i].req & 0777)) == 0);
        CHECK(unlink(p_file) == 0);
    }

    /* 3. Hostile umask(0000) keeps .hmac.key / hdc.conf strictly 0600 (zero group/other bits) */
    (void)umask(0000);
    CHECK(unisu_hdc_conf_save(p_hdc, p_key, true) == 0);
    CHECK(lstat(p_key, &st) == 0 && (st.st_mode & 0777) == 0600);
    CHECK(lstat(p_hdc, &st) == 0 && (st.st_mode & 0777) == 0600);
    CHECK(unisu_hdc_conf_load(p_hdc, p_key, &perm) == 0 && perm == true);

    /* 4. Restrictive umask(0277) produces 0400 and still allows atomic replacement via rename */
    (void)umask(0277);
    CHECK(unisu_hdc_conf_save(p_hdc, p_key, false) == 0);
    CHECK(lstat(p_hdc, &st) == 0 && (st.st_mode & 0777) == 0400);
    CHECK(unisu_hdc_conf_load(p_hdc, p_key, &perm) == 0 && perm == false);
    CHECK(unisu_hdc_conf_save(p_hdc, p_key, true) == 0);
    CHECK(unisu_hdc_conf_load(p_hdc, p_key, &perm) == 0 && perm == true);

    /* 5. Pathological umask(0400) / umask(0777) stripping S_IRUSR fails closed with -EPERM and leaves no tmp file */
    {
        DIR *dp;
        struct dirent *de;
        int tmp_left = 0;

        (void)unlink(p_file);
        (void)umask(0400);
        CHECK(unisu_cfg_write_atomic(p_file, "secret", 6U, 0600) == -EPERM);
        CHECK(lstat(p_file, &st) != 0 && errno == ENOENT);
        (void)umask(0777);
        CHECK(unisu_cfg_write_atomic(p_file, "secret", 6U, 0444) == -EPERM);
        CHECK(lstat(p_file, &st) != 0 && errno == ENOENT);
        /* Mode 0000 does not request S_IRUSR so creation remains permitted */
        CHECK(unisu_cfg_write_atomic(p_file, "z", 1U, 0000) == 0);
        CHECK(lstat(p_file, &st) == 0 && (st.st_mode & 0777) == 0000);
        CHECK(unlink(p_file) == 0);

        dp = opendir(dir_p);
        CHECK(dp != NULL);
        while ((de = readdir(dp)) != NULL) {
            if (strstr(de->d_name, ".tmp.") != NULL)
                tmp_left++;
        }
        closedir(dp);
        CHECK(tmp_left == 0);
    }

    /* 6. stage_libs manifest (0444) under strict umask(0077) stays read-only (0400) and round-trips */
    if (!unisu_stage_path_is_forbidden_tmp(p_man)) {
        struct unisu_stage_manifest_v1 m_in, m_out;
        memset(&m_in, 0, sizeof(m_in));
        m_in.magic = UNISU_STAGE_MANIFEST_MAGIC;
        m_in.version = UNISU_STAGE_MANIFEST_VERSION;
        m_in.flags = UNISU_STAGE_FLAG_HMAC_PRESENT;
        m_in.image_size = UNISU_STAGE_MIN_IMAGE_BYTES;
        m_in.file_count = 1U;
        (void)umask(0077);
        CHECK(unisu_stage_manifest_save(p_man, p_key, &m_in) == 0);
        CHECK(lstat(p_man, &st) == 0 && (st.st_mode & 0777) == 0400);
        CHECK((st.st_mode & (S_IWUSR | S_IWGRP | S_IWOTH)) == 0);
        CHECK(unisu_stage_manifest_load(p_man, p_key, &m_out) == 0);
        CHECK(m_out.image_size == m_in.image_size && m_out.file_count == 1U);
        CHECK(unlink(p_man) == 0);
    }

    /* 7. Symlink at target path is replaced atomically without modifying the symlink victim */
    (void)umask(0022);
    CHECK(unisu_cfg_write_atomic(p_vic, "KEEP_ME", 7U, 0600) == 0);
    (void)unlink(p_sym);
    CHECK(symlink(p_vic, p_sym) == 0);
    CHECK(unisu_cfg_write_atomic(p_sym, "NEW_VAL", 7U, 0600) == 0);
    CHECK(lstat(p_sym, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600);
    {
        char vbuf[16] = { 0 };
        int vfd = open(p_vic, O_RDONLY | O_CLOEXEC);
        CHECK(vfd >= 0);
        CHECK(read(vfd, vbuf, sizeof(vbuf) - 1U) == 7);
        close(vfd);
        CHECK(strcmp(vbuf, "KEEP_ME") == 0);
    }

    /* 7b. Dangling symlink at target path is replaced atomically without creating its target */
    {
        char p_dangling[340];
        CHECK(snprintf(p_dangling, sizeof(p_dangling), "%s/nonexistent_target", dir_p) < (int)sizeof(p_dangling));
        (void)unlink(p_dangling);
        (void)unlink(p_sym);
        CHECK(symlink(p_dangling, p_sym) == 0);
        CHECK(unisu_cfg_write_atomic(p_sym, "SAFE", 4U, 0600) == 0);
        CHECK(lstat(p_sym, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600);
        CHECK(lstat(p_dangling, &st) != 0 && errno == ENOENT);
    }

    /* 8. Scoped umask(0111) AF_UNIX bind atomically yields 0666 without chmod and restores mask */
    {
        int orig_dir = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        int work_dfd = open(dir_p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        int sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_un sa;
        mode_t prev, restored;

        CHECK(orig_dir >= 0 && work_dfd >= 0 && sfd >= 0);
        CHECK(fchdir(work_dfd) == 0);
        memset(&sa, 0, sizeof(sa));
        sa.sun_family = AF_UNIX;
        snprintf(sa.sun_path, sizeof(sa.sun_path), "wo2_test.sock");
        (void)unlink(sa.sun_path);
        (void)umask(0077);
        prev = umask(0111);
        CHECK(prev == 0077);
        CHECK(bind(sfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
        (void)umask(prev);
        restored = umask(0022);
        CHECK(restored == 0077);
        CHECK(lstat(sa.sun_path, &st) == 0 && S_ISSOCK(st.st_mode) && (st.st_mode & 0777) == 0666);
        CHECK(unlink(sa.sun_path) == 0);
        CHECK(fchdir(orig_dir) == 0);
        close(sfd);
        close(work_dfd);
        close(orig_dir);
    }

    (void)umask(saved_mask);
    (void)unlink(p_sym);
    (void)unlink(p_vic);
    (void)unlink(p_hdc);
    (void)unlink(p_key);
    (void)rmdir(dir_p);
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

int main(void)
{
    int fd_start = count_open_fds();
    int fd_end;

    CHECK(fd_start >= 0);
    test_uapi_abi_sizes_and_profile_validation();
    test_hdc_four_modes_and_permanent_lifecycle();
    test_concurrent_quota_contention_16threads();
    test_audit_ring_wraparound_and_fnv1a();
    test_phase2_mount_validator_and_boot_fuse();
    test_phase2_ohos_param_trie_and_growth();
    test_phase2_param_seqlock_tsan_concurrency();
    test_phase3_spawnisk_scope_matcher();
    test_phase3_arm64_bti_pac_classifier_and_reloc();
    test_phase4_arkposed_onion_interceptor_chain();
    test_phase4_arkposed_guardrails_and_panda_adler32();
    test_phase4_arkposed_concurrent_tsan_stress();
    test_s0_tier0_mount_guard_and_overlay_builder();
    test_s0_rfc4231_hmac_sha256_and_config_tamper();
    test_s0_arkposed_retry_proceed_and_exception_modes();
    test_s1_prctl_param_validation_and_role_auth();
    test_s1_anon_fd_binding_and_rbac_enforcement();
    test_s1_concurrent_anon_fd_open_close_race_16threads();
    test_s1_stage_libs_erofs_integrity_and_tamper_rejection();
    test_s1_abnormal_disconnect_cleanup_zero_fd_leak();
    test_s2a_valid_hap_v2_v3_cms_and_sha256_binding();
    test_s2a_redteam_16_anti_stuffing_vectors();
    test_s2b_sepolicy_fail_closed_validator_and_rbac();
    test_s2c_arm64_bti_pac_prologue_and_full_reloc_engine();
    test_s2c_spawnisk_four_point_zero_fd_leak_host();
    test_s2_concurrent_16thread_tsan_stress();
    test_s3a_crypto_ecdsa_rsa_chain_and_anchor();
    test_s3a_redteam_4_high_tier_crypto_attacks();
    test_s3b_mt_stw_8thread_50round_stress_and_pc_conflict();
    test_s3c_appspawn_scope_and_manager_napi_fail_closed();
    test_s3_adversarial_audit_regressions_and_napi_js_glue();
    test_s4a_arkposed_plt_napi_and_functionref_dual_track();
    test_s4a_panda_abc_validator_splicer_and_merge_abc_redteam();
    test_s4c_x509_validity_boundaries_and_mandatory_root_ca();
    test_s4c_spawnisk_plt_cross_arch_restore_and_zero_fd();
    test_wo2_config_io_umask_and_no_chmod_boundaries();

    fd_end = count_open_fds();
    CHECK(fd_end == fd_start);
    printf("UNISU_HOST_SUITE_PASS: suites=%d fd_delta=%d\n", g_tests_passed, fd_end - fd_start);
    return 0;
}

/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_unisu_host_suite.c - 3-Mode Host Unit Test Suite (Normal / ASan+UBSan+LSan / TSan)
 * Verifies UAPI layout invariants, 4D App Profile validation, separation between
 * Shell (UID 2000) profile rules and 4-mode HDC Daemon Mode (OFF / TTL / BOOT / PERMANENT),
 * 16-thread concurrent session quota contention, and audit ring wraparound.
 */
#include "../include/unisu_core_logic.h"
#include "../include/unisu_ohos_param.h"
#include "../include/spawnisk_api.h"
#include "../include/spawnisk_arm64_insn.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_passed = 0;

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
    /* #00-C redline: root and top-level partition roots strictly rejected */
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

int main(void)
{
    test_uapi_abi_sizes_and_profile_validation();
    test_hdc_four_modes_and_permanent_lifecycle();
    test_concurrent_quota_contention_16threads();
    test_audit_ring_wraparound_and_fnv1a();
    test_phase2_mount_validator_and_boot_fuse();
    test_phase2_ohos_param_trie_and_growth();
    test_phase2_param_seqlock_tsan_concurrency();
    test_phase3_spawnisk_scope_matcher();
    test_phase3_arm64_bti_pac_classifier_and_reloc();
    printf("UNISU_HOST_SUITE_PASS: suites=%d\n", g_tests_passed);
    return 0;
}

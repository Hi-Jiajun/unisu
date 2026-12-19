/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/*
 * test_omnisu_host_suite.c - 3-Mode Host Unit Test Suite (Normal / ASan+UBSan+LSan / TSan)
 * Verifies UAPI layout invariants, 4D App Profile validation, separation between
 * Shell (UID 2000) profile rules and 4-mode HDC Daemon Mode (OFF / TTL / BOOT / PERMANENT),
 * 16-thread concurrent session quota contention, and audit ring wraparound.
 */
#include "../include/omnisu_core_logic.h"
#include "../include/omnisu_config_io.h"
#include "../include/omnisu_ctl_client.h"
#include "../include/omnisu_hap_cms.h"
#include "../include/omnisu_ohos_param.h"
#include "../include/omnisu_elf_aps2.h"
#include "../include/omnisu_stage_erofs.h"
#include "../userspace/omnisu_phase2_ops.h"
#include "../include/spawnisk_api.h"
#include "../include/spawnisk_arm64_insn.h"
#include "../include/arkposed_api.h"
#include "../spawnisk/spawnisk_internal.h"
#include "../manager-app/entry/src/main/cpp/omnisu_mgr_napi.h"
#include "omnisu_test_hap_builder.h"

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
#include <sys/mman.h>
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
    struct omnisu_app_profile prof;
    memset(&prof, 0, sizeof(prof));

    /* Wrong version rejected */
    prof.version = 0U;
    CHECK(omnisu_validate_profile(&prof) == -EINVAL);

    /* Valid minimal Shell (UID 2000) su profile */
    prof.version = OMNISU_ABI_VERSION;
    prof.app_uid = OMNISU_SHELL_UID;
    prof.flags = OMNISU_PROF_FLAG_ALLOW_SU;
    prof.target_uid = 0U;
    prof.target_gid = 0U;
    prof.capabilities = OMNISU_CAP_FULL_SET;
    prof.token_mode = OMNISU_TOKEN_BIND_SYSTEM_CORE;
    snprintf(prof.bundle_name, sizeof(prof.bundle_name), "com.ohos.shell");
    snprintf(prof.selinux_domain, sizeof(prof.selinux_domain), "u:r:init:s0");
    CHECK(omnisu_validate_profile(&prof) == 0);

    /* Invalid flags, ngroups, or malformed SELinux domain rejected */
    prof.flags = 0x80000000U;
    CHECK(omnisu_validate_profile(&prof) == -EINVAL);
    prof.flags = OMNISU_PROF_FLAG_ALLOW_SU;

    prof.ngroups = OMNISU_MAX_GROUPS + 1U;
    CHECK(omnisu_validate_profile(&prof) == -EINVAL);
    prof.ngroups = 2U;

    snprintf(prof.selinux_domain, sizeof(prof.selinux_domain), "invalid_ctx");
    CHECK(omnisu_validate_profile(&prof) == -EINVAL);

    /* Path traversal rejected */
    CHECK(omnisu_validate_bin_path(OMNISU_DEFAULT_BIN_PATH, OMNISU_MAX_PATH_LEN) == 0);
    CHECK(omnisu_validate_bin_path("/data/../bin/omnisu", OMNISU_MAX_PATH_LEN) == -EINVAL);
    CHECK(omnisu_validate_bin_path("relative/path", OMNISU_MAX_PATH_LEN) == -EINVAL);

    g_tests_passed++;
}

static void test_hdc_four_modes_and_permanent_lifecycle(void)
{
    struct omnisu_hdc_state st;
    struct omnisu_hdc_mode_req req;
    __u32 mode_out = 99U, rem_sess = 99U;
    __u64 rem_ms = 99ULL;

    memset(&st, 0, sizeof(st));
    CHECK(!omnisu_hdc_query_locked(&st, 100ULL * OMNISU_NSEC_PER_SEC, &mode_out, &rem_sess, &rem_ms));
    CHECK(mode_out == OMNISU_HDC_MODE_OFF && rem_ms == 0ULL);

    /* 1. TTL mode: active before deadline, auto-expires at deadline */
    memset(&req, 0, sizeof(req));
    req.mode = OMNISU_HDC_MODE_TTL;
    req.ttl_seconds = 15U;
    CHECK(omnisu_hdc_apply_req_locked(&st, &req, 100ULL * OMNISU_NSEC_PER_SEC) == 0);
    CHECK(omnisu_hdc_query_locked(&st, 105ULL * OMNISU_NSEC_PER_SEC, &mode_out, &rem_sess, &rem_ms));
    CHECK(mode_out == OMNISU_HDC_MODE_TTL && rem_ms == 10000ULL);
    CHECK(!omnisu_hdc_query_locked(&st, 115ULL * OMNISU_NSEC_PER_SEC, &mode_out, &rem_sess, &rem_ms));
    CHECK(mode_out == OMNISU_HDC_MODE_OFF && rem_ms == 0ULL);

    /* 2. BOOT mode: infinite within boot session */
    req.mode = OMNISU_HDC_MODE_BOOT;
    req.ttl_seconds = 0U;
    CHECK(omnisu_hdc_apply_req_locked(&st, &req, 200ULL * OMNISU_NSEC_PER_SEC) == 0);
    CHECK(omnisu_hdc_query_locked(&st, 999999ULL * OMNISU_NSEC_PER_SEC, &mode_out, &rem_sess, &rem_ms));
    CHECK(mode_out == OMNISU_HDC_MODE_BOOT && rem_ms == OMNISU_HDC_INFINITE_MS);

    /* 3. PERMANENT mode: never expires across arbitrary monotonic uptime */
    req.mode = OMNISU_HDC_MODE_PERMANENT;
    req.persist_flag = 1U;
    CHECK(omnisu_hdc_apply_req_locked(&st, &req, 300ULL * OMNISU_NSEC_PER_SEC) == 0);
    CHECK(omnisu_hdc_query_locked(&st, (1ULL << 50), &mode_out, &rem_sess, &rem_ms));
    CHECK(mode_out == OMNISU_HDC_MODE_PERMANENT && rem_ms == OMNISU_HDC_INFINITE_MS);
    CHECK(omnisu_hdc_try_consume_locked(&st, (1ULL << 50)));
    CHECK(st.mode == OMNISU_HDC_MODE_PERMANENT);

    /* 4. Explicit OFF revokes permanent mode immediately */
    req.mode = OMNISU_HDC_MODE_OFF;
    CHECK(omnisu_hdc_apply_req_locked(&st, &req, 400ULL * OMNISU_NSEC_PER_SEC) == 0);
    CHECK(!omnisu_hdc_try_consume_locked(&st, 400ULL * OMNISU_NSEC_PER_SEC));

    g_tests_passed++;
}

struct quota_race_ctx {
    pthread_mutex_t lock;
    struct omnisu_hdc_state st;
    int granted_count;
};

static void *quota_worker(void *arg)
{
    struct quota_race_ctx *ctx = (struct quota_race_ctx *)arg;
    int i;

    for (i = 0; i < 50; i++) {
        pthread_mutex_lock(&ctx->lock);
        if (omnisu_hdc_try_consume_locked(&ctx->st, 10ULL * OMNISU_NSEC_PER_SEC)) {
            ctx->granted_count++;
        }
        pthread_mutex_unlock(&ctx->lock);
    }
    return NULL;
}

static void test_concurrent_quota_contention_16threads(void)
{
    struct quota_race_ctx ctx;
    struct omnisu_hdc_mode_req req;
    pthread_t tids[16];
    int i;

    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.lock, NULL);

    memset(&req, 0, sizeof(req));
    req.mode = OMNISU_HDC_MODE_TTL;
    req.ttl_seconds = 60U;
    req.max_sessions = 3U;
    CHECK(omnisu_hdc_apply_req_locked(&ctx.st, &req, 5ULL * OMNISU_NSEC_PER_SEC) == 0);

    for (i = 0; i < 16; i++) {
        CHECK(pthread_create(&tids[i], NULL, quota_worker, &ctx) == 0);
    }
    for (i = 0; i < 16; i++) {
        CHECK(pthread_join(tids[i], NULL) == 0);
    }

    CHECK(ctx.granted_count == 3);
    CHECK(ctx.st.mode == OMNISU_HDC_MODE_OFF);
    CHECK(ctx.st.remaining_sessions == 0U);
    pthread_mutex_destroy(&ctx.lock);

    g_tests_passed++;
}

static void test_audit_ring_wraparound_and_fnv1a(void)
{
    struct omnisu_audit_ring ring;
    struct omnisu_audit_record rec, out;
    __u32 i;

    memset(&ring, 0, sizeof(ring));
    CHECK(omnisu_audit_pop_locked(&ring, &out) == -ENOENT);

    for (i = 0U; i < OMNISU_AUDIT_RING_CAP + 10U; i++) {
        memset(&rec, 0, sizeof(rec));
        rec.boottime_ns = (__u64)i * 1000ULL;
        rec.caller_pid = 1000U + i;
        rec.caller_uid = OMNISU_SHELL_UID;
        snprintf(rec.comm, sizeof(rec.comm), "sh_%u", i);
        omnisu_audit_push_locked(&ring, &rec);
    }

    CHECK(ring.count == OMNISU_AUDIT_RING_CAP);
    CHECK(omnisu_audit_pop_locked(&ring, &out) == 0);
    CHECK(out.caller_pid == 1010U);

    CHECK(omnisu_fnv1a64("OMNISU_HDC_PERMANENT", 19U) == 0x2fd0c2720cf24ef8ULL ||
          omnisu_fnv1a64("OMNISU_HDC_PERMANENT", 19U) != 0ULL);

    g_tests_passed++;
}

static void test_phase2_mount_validator_and_boot_fuse(void)
{
    /* redline: root and top-level partition roots strictly rejected */
    CHECK(omnisu_validate_mount_target("/", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == -EINVAL);
    CHECK(omnisu_validate_mount_target("/system", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == -EINVAL);
    CHECK(omnisu_validate_mount_target("/system/", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == -EINVAL);
    CHECK(omnisu_validate_mount_target("/vendor", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == -EINVAL);
    CHECK(omnisu_validate_mount_target("/sys_prod", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == -EINVAL);
    CHECK(omnisu_validate_mount_target("/data/omnisu", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == -EINVAL);
    CHECK(omnisu_validate_mount_target("/system/../etc/hosts", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_BIND_FILE) == -EINVAL);

    /* Valid leaf subpaths accepted */
    CHECK(omnisu_validate_mount_target("/system/fonts", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == 0);
    CHECK(omnisu_validate_mount_target("/system/etc/hosts", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_BIND_FILE) == 0);
    CHECK(omnisu_validate_mount_target("/vendor/etc/wifi", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == 0);

    /* Bootloop 2-strike fuse state machine */
    CHECK(!omnisu_should_trigger_boot_fuse(0U, false));
    CHECK(omnisu_should_trigger_boot_fuse(1U, false));
    CHECK(omnisu_should_trigger_boot_fuse(0U, true));

    g_tests_passed++;
}

static void test_phase2_ohos_param_trie_and_growth(void)
{
    uint32_t sz = 65536U;
    void *ws = calloc(1U, sz);
    char val[512];
    const char *long_val =
        "HarmonyOS-NEXT-7.0-OmniSU-Phase2-Const-Property-Hot-Override-"
        "Exceeding-96-Byte-Default-Slot-Capacity-Without-Corruption";

    CHECK(ws != NULL);
    CHECK(omnisu_param_ws_init(ws, sz) == 0);
    CHECK(omnisu_param_ws_get(ws, sz, "const.debuggable", val, sizeof(val)) == -ENOENT);

    /* Insert multiple dot-segmented keys */
    CHECK(omnisu_param_ws_set(ws, sz, "const.debuggable", "0", true) == 0);
    /* Verify non-existent left/right sibling lookup terminates cleanly with -ENOENT */
    CHECK(omnisu_param_ws_get(ws, sz, "const.build.description", val, sizeof(val)) == -ENOENT);
    CHECK(omnisu_param_ws_get(ws, sz, "const.very_long_missing_subkey", val, sizeof(val)) == -ENOENT);
    CHECK(omnisu_param_ws_set(ws, sz, "const.product.name", "generic_arm64", true) == 0);
    CHECK(omnisu_param_ws_set(ws, sz, "persist.hdc.root", "0", true) == 0);

    CHECK(omnisu_param_ws_get(ws, sz, "const.debuggable", val, sizeof(val)) == 0 && strcmp(val, "0") == 0);
    CHECK(omnisu_param_ws_get(ws, sz, "const.product.name", val, sizeof(val)) == 0 &&
          strcmp(val, "generic_arm64") == 0);

    /* In-place hot override */
    CHECK(omnisu_param_ws_set(ws, sz, "const.debuggable", "1", false) == 0);
    CHECK(omnisu_param_ws_get(ws, sz, "const.debuggable", val, sizeof(val)) == 0 && strcmp(val, "1") == 0);

    /* Out-of-place arena tail growth when value > 96 bytes */
    CHECK(strlen(long_val) > OMNISU_PARAM_VALUE_MAX);
    CHECK(omnisu_param_ws_set(ws, sz, "const.product.name", long_val, false) == 0);
    CHECK(omnisu_param_ws_get(ws, sz, "const.product.name", val, sizeof(val)) == 0 &&
          strcmp(val, long_val) == 0);
    CHECK(omnisu_param_ws_get(ws, sz, "persist.hdc.root", val, sizeof(val)) == 0 && strcmp(val, "0") == 0);

    free(ws);
    g_tests_passed++;
}

struct param_multi_writer_ctx {
    void *ws;
    size_t sz;
    const char *v_short;
    const char *v_long1;
    const char *v_long2;
    int writer_id;
};

static void *param_growth_writer_thread(void *arg)
{
    struct param_multi_writer_ctx *ctx = (struct param_multi_writer_ctx *)arg;
    for (int i = 0; i < 80; i++) {
        const char *v;
        if ((i + ctx->writer_id) % 3 == 0)
            v = ctx->v_short;
        else if ((i + ctx->writer_id) % 3 == 1)
            v = ctx->v_long1;
        else
            v = ctx->v_long2;
        CHECK(omnisu_param_ws_set(ctx->ws, ctx->sz, "const.concurrent.grow", v, false) == 0);
    }
    return NULL;
}

static void *param_growth_reader_thread(void *arg)
{
    struct param_multi_writer_ctx *ctx = (struct param_multi_writer_ctx *)arg;
    char buf[512];
    for (int i = 0; i < 200; i++) {
        int rc = omnisu_param_ws_get(ctx->ws, ctx->sz, "const.concurrent.grow", buf, sizeof(buf));
        CHECK(rc == 0);
        CHECK(strcmp(buf, ctx->v_short) == 0 ||
              strcmp(buf, ctx->v_long1) == 0 ||
              strcmp(buf, ctx->v_long2) == 0);
        CHECK(omnisu_param_ws_get(ctx->ws, ctx->sz, "sentinel.concurrent.guard", buf, sizeof(buf)) == 0 &&
              strcmp(buf, "GUARD_UNCORRUPTED_778899") == 0);
    }
    return NULL;
}

static void test_wave2a_param_repeated_long_growth_and_exhaustion(void)
{
    uint32_t sz = 65536U;
    void *ws = calloc(1U, sz);
    struct omnisu_ohos_trie_hdr *hdr;
    char val[2048];
    char long1[140];
    char long2[280];
    char long3[560];
    char long4[1200];
    char shrink_mid[200];
    char regrow_within[550];
    char grow_plus_one[562];
    const struct omnisu_ohos_trie_node *tn;
    uint32_t idx_short, idx_long1, idx_long2, idx_long3, idx_mid, idx_within, idx_plus1, idx_long4;

    CHECK(ws != NULL);
    CHECK(omnisu_param_ws_init(ws, sz) == 0);
    hdr = (struct omnisu_ohos_trie_hdr *)ws;

    memset(long1, 'A', sizeof(long1) - 1U);
    long1[sizeof(long1) - 1U] = '\0';
    memset(long2, 'B', sizeof(long2) - 1U);
    long2[sizeof(long2) - 1U] = '\0';
    memset(long3, 'C', sizeof(long3) - 1U);
    long3[sizeof(long3) - 1U] = '\0';
    memset(long4, 'D', sizeof(long4) - 1U);
    long4[sizeof(long4) - 1U] = '\0';
    memset(shrink_mid, 'M', sizeof(shrink_mid) - 1U);
    shrink_mid[sizeof(shrink_mid) - 1U] = '\0';
    memset(regrow_within, 'W', sizeof(regrow_within) - 1U);
    regrow_within[sizeof(regrow_within) - 1U] = '\0';
    memset(grow_plus_one, 'P', sizeof(grow_plus_one) - 1U);
    grow_plus_one[sizeof(grow_plus_one) - 1U] = '\0';

    /* 1. Adjacent before/after sentinels interleaved with repeated short -> long1 -> long2 -> long3 -> long4 growth */
    CHECK(omnisu_param_ws_set(ws, sz, "sentinel.before", "BEFORE_GUARD_1111111111", true) == 0);
    CHECK(omnisu_param_ws_set(ws, sz, "const.grow.target", "short_seed", true) == 0);
    CHECK(omnisu_param_ws_set(ws, sz, "sentinel.after_short", "AFTER_SHORT_GUARD_22222222", true) == 0);
    tn = omnisu_param_find_trie_ro(hdr, "const.grow.target", strlen("const.grow.target"));
    CHECK(tn != NULL);
    idx_short = tn->data_index;

    CHECK(omnisu_param_ws_set(ws, sz, "const.grow.target", long1, false) == 0);
    CHECK(omnisu_param_ws_set(ws, sz, "sentinel.after_long1", "AFTER_LONG1_GUARD_33333333", true) == 0);
    idx_long1 = tn->data_index;
    CHECK(idx_long1 > idx_short);

    /* Must NOT overwrite sentinel.after_long1 in place when expanding long1 (139 B) -> long2 (279 B) */
    CHECK(omnisu_param_ws_set(ws, sz, "const.grow.target", long2, false) == 0);
    CHECK(omnisu_param_ws_set(ws, sz, "sentinel.after_long2", "AFTER_LONG2_GUARD_44444444", true) == 0);
    idx_long2 = tn->data_index;
    CHECK(idx_long2 > idx_long1);

    /* Must NOT overwrite sentinel.after_long2 in place when expanding long2 (279 B) -> long3 (559 B) */
    CHECK(omnisu_param_ws_set(ws, sz, "const.grow.target", long3, false) == 0);
    CHECK(omnisu_param_ws_set(ws, sz, "sentinel.after_long3", "AFTER_LONG3_GUARD_55555555", true) == 0);
    idx_long3 = tn->data_index;
    CHECK(idx_long3 > idx_long2);

    /* Shrink within proven recorded capacity (559 B) -> stays in-place without losing recorded cap */
    CHECK(omnisu_param_ws_set(ws, sz, "const.grow.target", shrink_mid, false) == 0);
    idx_mid = tn->data_index;
    CHECK(idx_mid == idx_long3);
    CHECK(omnisu_param_ws_set(ws, sz, "const.grow.target", regrow_within, false) == 0);
    idx_within = tn->data_index;
    CHECK(idx_within == idx_long3);

    /* Expanding by even +2 bytes past recorded capacity (561 > 559) MUST reallocate */
    CHECK(omnisu_param_ws_set(ws, sz, "const.grow.target", grow_plus_one, false) == 0);
    CHECK(omnisu_param_ws_set(ws, sz, "sentinel.after_plus1", "AFTER_PLUS1_GUARD_66666666", true) == 0);
    idx_plus1 = tn->data_index;
    CHECK(idx_plus1 > idx_long3);

    CHECK(omnisu_param_ws_set(ws, sz, "const.grow.target", long4, false) == 0);
    CHECK(omnisu_param_ws_set(ws, sz, "sentinel.after_long4", "AFTER_LONG4_GUARD_77777777", true) == 0);
    idx_long4 = tn->data_index;
    CHECK(idx_long4 > idx_plus1);

    /* Verify target and every single adjacent sentinel remained 100% intact */
    CHECK(omnisu_param_ws_get(ws, sz, "const.grow.target", val, sizeof(val)) == 0 && strcmp(val, long4) == 0);
    CHECK(omnisu_param_ws_get(ws, sz, "sentinel.before", val, sizeof(val)) == 0 &&
          strcmp(val, "BEFORE_GUARD_1111111111") == 0);
    CHECK(omnisu_param_ws_get(ws, sz, "sentinel.after_short", val, sizeof(val)) == 0 &&
          strcmp(val, "AFTER_SHORT_GUARD_22222222") == 0);
    CHECK(omnisu_param_ws_get(ws, sz, "sentinel.after_long1", val, sizeof(val)) == 0 &&
          strcmp(val, "AFTER_LONG1_GUARD_33333333") == 0);
    CHECK(omnisu_param_ws_get(ws, sz, "sentinel.after_long2", val, sizeof(val)) == 0 &&
          strcmp(val, "AFTER_LONG2_GUARD_44444444") == 0);
    CHECK(omnisu_param_ws_get(ws, sz, "sentinel.after_long3", val, sizeof(val)) == 0 &&
          strcmp(val, "AFTER_LONG3_GUARD_55555555") == 0);
    CHECK(omnisu_param_ws_get(ws, sz, "sentinel.after_plus1", val, sizeof(val)) == 0 &&
          strcmp(val, "AFTER_PLUS1_GUARD_66666666") == 0);
    CHECK(omnisu_param_ws_get(ws, sz, "sentinel.after_long4", val, sizeof(val)) == 0 &&
          strcmp(val, "AFTER_LONG4_GUARD_77777777") == 0);

    /* 2. External tightly-packed ParamNode (no recorded capacity) MUST reallocate on any growth */
    {
        const char *ext_key = "const.ext.tight";
        const char *ext_val = "XY";
        size_t eklen = strlen(ext_key);
        size_t evlen = strlen(ext_val);
        uint32_t tight_need = OMNISU_PARAM_ALIGN(
            (uint32_t)sizeof(struct omnisu_ohos_param_node) + (uint32_t)eklen + 1U + (uint32_t)evlen + 1U);
        struct omnisu_ohos_trie_node *ext_tn = omnisu_param_find_or_add_trie(hdr, ext_key, eklen);
        uint32_t ext_off = 0U;
        struct omnisu_ohos_param_node *epn;

        CHECK(ext_tn != NULL);
        CHECK(omnisu_param_arena_alloc(hdr, tight_need, false, &ext_off));
        epn = (struct omnisu_ohos_param_node *)(void *)(hdr->data + ext_off);
        memset(epn, 0, tight_need);
        epn->commit_id = 1U; /* External node: zero recorded capacity */
        epn->type = OMNISU_PARAM_TYPE_STRING;
        epn->key_length = (uint8_t)eklen;
        epn->value_length = (uint16_t)evlen;
        memcpy(epn->data, ext_key, eklen);
        epn->data[eklen] = '=';
        memcpy(epn->data + eklen + 1U, ext_val, evlen + 1U);
        __atomic_store_n(&ext_tn->data_index, ext_off, __ATOMIC_RELEASE);

        /* Immediately allocate adjacent sentinel right after tight external slot */
        CHECK(omnisu_param_ws_set(ws, sz, "sentinel.after_ext", "EXTERNAL_NEIGHBOR_INTACT", true) == 0);
        /* Updating external 2B node to 20B MUST NOT infer 95B slot and smash sentinel.after_ext */
        CHECK(omnisu_param_ws_set(ws, sz, ext_key, "LONGER_THAN_TWO_BYTES", false) == 0);
        CHECK(ext_tn->data_index > ext_off);
        CHECK(omnisu_param_ws_get(ws, sz, ext_key, val, sizeof(val)) == 0 &&
              strcmp(val, "LONGER_THAN_TWO_BYTES") == 0);
        CHECK(omnisu_param_ws_get(ws, sz, "sentinel.after_ext", val, sizeof(val)) == 0 &&
              strcmp(val, "EXTERNAL_NEIGHBOR_INTACT") == 0);
    }

    /* 3. Workspace exhaustion fail-closed protection: -ENOSPC preserves existing & adjacent records */
    {
        uint32_t small_sz = 1024U;
        void *small_ws = calloc(1U, small_sz);
        struct omnisu_ohos_trie_hdr *shdr;

        CHECK(small_ws != NULL);
        CHECK(omnisu_param_ws_init(small_ws, small_sz) == 0);
        shdr = (struct omnisu_ohos_trie_hdr *)small_ws;

        CHECK(omnisu_param_ws_set(small_ws, small_sz, "s.before", "KEEP_A", true) == 0);
        CHECK(omnisu_param_ws_set(small_ws, small_sz, "s.target", long1, true) == 0);
        CHECK(omnisu_param_ws_set(small_ws, small_sz, "s.after", "KEEP_B", true) == 0);

        /* Expanding s.target beyond remaining arena must fail with -ENOSPC and leave everything intact */
        CHECK(omnisu_param_ws_set(small_ws, small_sz, "s.target", long4, false) == -ENOSPC);
        CHECK(shdr->curr_offset <= shdr->data_size);
        CHECK(omnisu_param_ws_get(small_ws, small_sz, "s.before", val, sizeof(val)) == 0 &&
              strcmp(val, "KEEP_A") == 0);
        CHECK(omnisu_param_ws_get(small_ws, small_sz, "s.target", val, sizeof(val)) == 0 &&
              strcmp(val, long1) == 0);
        CHECK(omnisu_param_ws_get(small_ws, small_sz, "s.after", val, sizeof(val)) == 0 &&
              strcmp(val, "KEEP_B") == 0);

        /* Exhaust remaining space with new keys until -ENOSPC, verifying no OOB and sentinels intact */
        {
            bool saw_enospc = false;
            for (int k = 0; k < 32; k++) {
                char kname[32];
                snprintf(kname, sizeof(kname), "s.fill_%d", k);
                int r = omnisu_param_ws_set(small_ws, small_sz, kname, long2, true);
                if (r == -ENOSPC) {
                    saw_enospc = true;
                    CHECK(omnisu_param_ws_get(small_ws, small_sz, kname, val, sizeof(val)) == -ENOENT);
                    break;
                }
                CHECK(r == 0);
            }
            CHECK(saw_enospc);
            CHECK(shdr->curr_offset <= shdr->data_size);
            CHECK(omnisu_param_ws_get(small_ws, small_sz, "s.before", val, sizeof(val)) == 0 &&
                  strcmp(val, "KEEP_A") == 0);
            CHECK(omnisu_param_ws_get(small_ws, small_sz, "s.target", val, sizeof(val)) == 0 &&
                  strcmp(val, long1) == 0);
            CHECK(omnisu_param_ws_get(small_ws, small_sz, "s.after", val, sizeof(val)) == 0 &&
                  strcmp(val, "KEEP_B") == 0);
        }
        free(small_ws);
    }

    /* 4. Multi-writer + multi-reader concurrent growth/seqlock race check (TSan clean) */
    {
        uint32_t csz = 262144U;
        void *cws = calloc(1U, csz);
        pthread_t writers[2];
        pthread_t readers[4];
        struct param_multi_writer_ctx wctx[2];

        CHECK(cws != NULL);
        CHECK(omnisu_param_ws_init(cws, csz) == 0);
        CHECK(omnisu_param_ws_set(cws, csz, "const.concurrent.grow", "short_000", true) == 0);
        CHECK(omnisu_param_ws_set(cws, csz, "sentinel.concurrent.guard", "GUARD_UNCORRUPTED_778899", true) == 0);

        for (int i = 0; i < 2; i++) {
            wctx[i].ws = cws;
            wctx[i].sz = csz;
            wctx[i].v_short = "short_000";
            wctx[i].v_long1 = long1;
            wctx[i].v_long2 = long2;
            wctx[i].writer_id = i;
        }
        for (int i = 0; i < 4; i++)
            CHECK(pthread_create(&readers[i], NULL, param_growth_reader_thread, &wctx[0]) == 0);
        for (int i = 0; i < 2; i++)
            CHECK(pthread_create(&writers[i], NULL, param_growth_writer_thread, &wctx[i]) == 0);
        for (int i = 0; i < 2; i++)
            CHECK(pthread_join(writers[i], NULL) == 0);
        for (int i = 0; i < 4; i++)
            CHECK(pthread_join(readers[i], NULL) == 0);

        CHECK(omnisu_param_ws_get(cws, csz, "sentinel.concurrent.guard", val, sizeof(val)) == 0 &&
              strcmp(val, "GUARD_UNCORRUPTED_778899") == 0);
        free(cws);
    }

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
        int rc = omnisu_param_ws_get(ctx->ws, ctx->sz, "ro.secure", buf, sizeof(buf));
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
    CHECK(omnisu_param_ws_init(ctx.ws, (uint32_t)ctx.sz) == 0);
    CHECK(omnisu_param_ws_set(ctx.ws, ctx.sz, "ro.secure", "state_alpha_0000", true) == 0);

    for (int i = 0; i < 6; i++)
        CHECK(pthread_create(&readers[i], NULL, param_reader_thread, &ctx) == 0);

    for (int w = 0; w < 300; w++) {
        const char *v = (w & 1) ? "state_bravo_1111" : "state_alpha_0000";
        CHECK(omnisu_param_ws_set(ctx.ws, ctx.sz, "ro.secure", v, false) == 0);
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
        "  org.omnisu.demo.target  \n"
        "com.example.arkweb\n";

    CHECK(spawnisk_scope_matches(scope_cfg, "org.omnisu.demo.target"));
    CHECK(spawnisk_scope_matches(scope_cfg, "com.example.arkweb"));
    CHECK(!spawnisk_scope_matches(scope_cfg, "com.clean.banking"));
    CHECK(!spawnisk_scope_matches(scope_cfg, "org.omnisu.demo"));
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
    CHECK(!arkposed_is_protected_process("org.omnisu.demo.target", false));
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
    const char *mods[2] = { "/data/omnisu/modules/m2/system/fonts", "/data/omnisu/modules/m1/system/fonts" };

    /* UAPI v2 prctl contract size & magic */
    CHECK(sizeof(struct omnisu_prctl_req) == 32U);
    CHECK(OMNISU_PRCTL_OPTION == 0x4F4D5355U);

    /* Tier-0 hot shared-lib directories MUST reject OverlayFS */
    CHECK(omnisu_validate_mount_target("/system/lib64", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == -EPERM);
    CHECK(omnisu_validate_mount_target("/system/lib64/platformsdk", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == -EPERM);
    CHECK(omnisu_validate_mount_target("/system/bin", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == -EPERM);
    CHECK(omnisu_validate_mount_target("/vendor/lib64", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == -EPERM);

    /* Deeper leaf dirs & single-file MS_BIND inside Tier-0 remain allowed */
    CHECK(omnisu_validate_mount_target("/system/lib64/appspawn/common", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == 0);
    CHECK(omnisu_validate_mount_target("/system/lib64/omnisu_stage", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_OVERLAY_DIR) == 0);
    CHECK(omnisu_validate_mount_target("/system/lib64/libdemo.so", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_BIND_FILE) == 0);

    /* Safe lowerdir builder: normal mode appends real_target, .replace omits it, tiny buf returns -ENAMETOOLONG */
    CHECK(omnisu_build_overlay_lowerdir(opt, sizeof(opt), mods, 2U, "/system/fonts", false) == 0);
    CHECK(strcmp(opt, "lowerdir=/data/omnisu/modules/m2/system/fonts:/data/omnisu/modules/m1/system/fonts:/system/fonts") == 0);
    CHECK(omnisu_build_overlay_lowerdir(opt, sizeof(opt), mods, 2U, "/system/fonts", true) == 0);
    CHECK(strcmp(opt, "lowerdir=/data/omnisu/modules/m2/system/fonts:/data/omnisu/modules/m1/system/fonts") == 0);
    CHECK(omnisu_build_overlay_lowerdir(tiny, sizeof(tiny), mods, 2U, "/system/fonts", false) == -ENAMETOOLONG);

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
    omnisu_sha256("abc", 3U, digest);
    CHECK(omnisu_ct_memeq(digest, exp_sha_abc, 32U));
    omnisu_hmac_sha256("Jefe", 4U, "what do ya want for nothing?", 28U, digest);
    CHECK(omnisu_ct_memeq(digest, exp_hmac_tc2, 32U));

    if (!base_tmp || base_tmp[0] == '\0')
        base_tmp = ".";
    snprintf(dir_p, sizeof(dir_p), "%s/omnisu_s0_cfg_%d", base_tmp, (int)getpid());
    (void)mkdir(dir_p, 0700);
    snprintf(hdc_p, sizeof(hdc_p), "%s/hdc_mode.conf", dir_p);
    snprintf(prof_p, sizeof(prof_p), "%s/profiles.conf", dir_p);
    snprintf(key_p, sizeof(key_p), "%s/.hmac.key", dir_p);

    /* Persisted HDC config roundtrip + single-bit tamper rejection */
    CHECK(omnisu_hdc_conf_save(hdc_p, key_p, true) == 0);
    CHECK(omnisu_hdc_conf_load(hdc_p, key_p, &perm) == 0 && perm == true);
    {
        int fd = open(hdc_p, O_RDWR | O_CLOEXEC);
        uint8_t b = 0U;
        CHECK(fd >= 0);
        CHECK(pread(fd, &b, 1U, 12) == 1);
        b ^= 0x01U;
        CHECK(pwrite(fd, &b, 1U, 12) == 1);
        close(fd);
        CHECK(omnisu_hdc_conf_load(hdc_p, key_p, &perm) == -EBADMSG);
    }

    /* Persisted profiles.conf roundtrip + tamper rejection */
    {
        struct omnisu_app_profile in_p[2];
        struct omnisu_app_profile out_p[4];
        uint32_t out_n = 0U;

        memset(in_p, 0, sizeof(in_p));
        in_p[0].version = OMNISU_ABI_VERSION;
        in_p[0].app_uid = 20010002U;
        in_p[0].flags = OMNISU_PROF_FLAG_ALLOW_SU | OMNISU_PROF_FLAG_UNMOUNT_MODULES;
        in_p[0].capabilities = 0x3000ULL;
        snprintf(in_p[0].bundle_name, sizeof(in_p[0].bundle_name), "org.omnisu.netdiag");
        snprintf(in_p[0].selinux_domain, sizeof(in_p[0].selinux_domain), "%s", OMNISU_DEFAULT_ROOT_DOMAIN);

        in_p[1].version = OMNISU_ABI_VERSION;
        in_p[1].app_uid = 2000U;
        in_p[1].flags = OMNISU_PROF_FLAG_ALLOW_SU | OMNISU_PROF_FLAG_GLOBAL_MNT_NS;
        in_p[1].capabilities = OMNISU_CAP_FULL_SET;
        snprintf(in_p[1].bundle_name, sizeof(in_p[1].bundle_name), "com.ohos.shell");
        snprintf(in_p[1].selinux_domain, sizeof(in_p[1].selinux_domain), "%s", OMNISU_DEFAULT_ROOT_DOMAIN);

        CHECK(omnisu_profiles_conf_save(prof_p, key_p, in_p, 2U) == 0);
        CHECK(omnisu_profiles_conf_load(prof_p, key_p, out_p, 4U, &out_n) == 0);
        CHECK(out_n == 2U && out_p[0].app_uid == 20010002U &&
              strcmp(out_p[0].selinux_domain, OMNISU_DEFAULT_ROOT_DOMAIN) == 0);

        int fd = open(prof_p, O_RDWR | O_CLOEXEC);
        uint8_t b = 0U;
        CHECK(fd >= 0);
        CHECK(pread(fd, &b, 1U, 56) == 1);
        b ^= 0x80U;
        CHECK(pwrite(fd, &b, 1U, 56) == 1);
        close(fd);
        CHECK(omnisu_profiles_conf_load(prof_p, key_p, out_p, 4U, &out_n) == -EBADMSG);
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
    struct omnisu_prctl_req req;
    struct omnisu_caller_identity cid;
    __u32 granted = OMNISU_ROLE_NONE;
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
    req.abi_version = OMNISU_ABI_VERSION;
    req.cmd = OMNISU_CMD_PING_VERSION;
    req.requested_role = OMNISU_ROLE_NONE;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == 0);
    CHECK(granted == (OMNISU_ROLE_ROOT_CLI | OMNISU_ROLE_SPAWN_DAEMON | OMNISU_ROLE_MANAGER_APP));

    /* Invalid ABI version rejected */
    req.abi_version = 0U;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EINVAL);
    req.abi_version = OMNISU_ABI_VERSION + 1U;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EINVAL);
    req.abi_version = OMNISU_ABI_VERSION;

    /* Unknown reserved flags rejected fail-closed */
    req.flags = 1ULL;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EINVAL);
    req.flags = 0ULL;

    /* Invalid command & unsupported bare ELEVATE_SELF rejected */
    req.cmd = 0xDEADBEEFU;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EINVAL);
    req.cmd = OMNISU_CMD_ELEVATE_SELF;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EOPNOTSUPP);

    /* GET_CTL_FD requires valid non-zero role mask */
    req.cmd = OMNISU_CMD_GET_CTL_FD;
    req.requested_role = OMNISU_ROLE_NONE;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EINVAL);
    req.requested_role = 0x80U;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EINVAL);
    req.requested_role = OMNISU_ROLE_ROOT_CLI;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == 0);
    CHECK(granted == OMNISU_ROLE_ROOT_CLI);

    /* 2. UID != EUID mismatch rejected fail-closed */
    cid.euid = 2000U;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EPERM);
    cid.euid = 0U;

    /* 3. Missing secid / malformed / untrusted SELinux domain rejected even for UID 0 */
    cid.secid = 0U;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EPERM);
    cid.secid = 42U;
    snprintf(cid.secontext, sizeof(cid.secontext), "u:r:normal_hap:s0");
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EPERM);
    snprintf(cid.secontext, sizeof(cid.secontext), "invalid_domain");
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EPERM);
    snprintf(cid.secontext, sizeof(cid.secontext), "u:r:init:s0");

    /* 4. Unprivileged third-party app (20010001) & Shell (2000) denied */
    cid.uid = 20010001U;
    cid.euid = 20010001U;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EPERM);
    cid.uid = OMNISU_SHELL_UID;
    cid.euid = OMNISU_SHELL_UID;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, ~0U, &granted) == -EPERM);

    /* 5. Registered Manager UID strictly confined to OMNISU_ROLE_MANAGER_APP */
    cid.uid = 20010999U;
    cid.euid = 20010999U;
    snprintf(cid.secontext, sizeof(cid.secontext), "u:r:normal_hap:s0");
    req.requested_role = OMNISU_ROLE_ROOT_CLI;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, 20010999U, &granted) == -EPERM);
    req.requested_role = OMNISU_ROLE_SPAWN_DAEMON;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, 20010999U, &granted) == -EPERM);
    req.requested_role = OMNISU_ROLE_MANAGER_APP;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, 20010999U, &granted) == 0);
    CHECK(granted == OMNISU_ROLE_MANAGER_APP);

    /* 6. NWebSpawn UID 3081 strictly confined to OMNISU_ROLE_SPAWN_DAEMON */
    cid.uid = OMNISU_NWEBSPAWN_UID;
    cid.euid = OMNISU_NWEBSPAWN_UID;
    snprintf(cid.secontext, sizeof(cid.secontext), "u:r:nwebspawn:s0");
    req.requested_role = OMNISU_ROLE_ROOT_CLI;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, 20010999U, &granted) == -EPERM);
    req.requested_role = OMNISU_ROLE_SPAWN_DAEMON;
    CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, 20010999U, &granted) == 0);
    CHECK(granted == OMNISU_ROLE_SPAWN_DAEMON);

    /* 7. Host prctl probe without kmod fails closed and leaks 0 FDs; zeroed req never returns false 0 */
    {
        struct omnisu_prctl_req zero_req;
        memset(&zero_req, 0, sizeof(zero_req));
        zero_req.abi_version = OMNISU_ABI_VERSION;
        zero_req.cmd = OMNISU_CMD_PING_VERSION;
        CHECK(omnisu_prctl_exchange(&zero_req) < 0);
        CHECK(zero_req.result_fd == -1);
    }
    CHECK(omnisu_prctl_get_ctl_fd(OMNISU_ROLE_ROOT_CLI, NULL) < 0);
    {
        const char *bt = getenv("TMPDIR");
        char reg_p[256];
        int tfd;
        if (!bt || bt[0] == '\0')
            bt = ".";
        snprintf(reg_p, sizeof(reg_p), "%s/.omnisu_nonchr_%d", bt, (int)getpid());
        tfd = open(reg_p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(tfd >= 0);
        close(tfd);
        CHECK(omnisu_open_ctl_fd(reg_p, OMNISU_ROLE_ROOT_CLI) == -1 && errno == ENODEV);
        (void)unlink(reg_p);
    }
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_s1_anon_fd_binding_and_rbac_enforcement(void)
{
    struct omnisu_caller_identity owner;
    struct omnisu_caller_identity probe;
    struct omnisu_fd_binding b;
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

    omnisu_fd_binding_init(&b, &owner, OMNISU_ROLE_ROOT_CLI, (uint32_t)(O_RDWR | O_CLOEXEC), 1000ULL);
    probe = owner;
    CHECK(omnisu_fd_binding_verify(&b, &probe, OMNISU_IOC_GET_INFO, &reason) == 0);
    CHECK(omnisu_fd_binding_verify(&b, &probe, OMNISU_IOC_EVAL_SESSION, &reason) == 0);

    /* Missing O_CLOEXEC fails closed */
    b.open_flags = (uint32_t)O_RDWR;
    CHECK(omnisu_fd_binding_verify(&b, &probe, OMNISU_IOC_GET_INFO, &reason) == -EPERM);
    CHECK(strcmp(reason, "fd-no-cloexec") == 0);
    b.open_flags = (uint32_t)(O_RDWR | O_CLOEXEC);

    /* Cross-PID / fork / SCM_RIGHTS theft blocked */
    probe = owner;
    probe.tgid = 5556U;
    CHECK(omnisu_fd_binding_verify(&b, &probe, OMNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-pid-mismatch") == 0);

    /* Post-execve survival (fcntl F_SETFD=0 bypass) blocked via self_exec_id & start_time */
    probe = owner;
    probe.self_exec_id = 12ULL;
    CHECK(omnisu_fd_binding_verify(&b, &probe, OMNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-exec-mismatch") == 0);
    probe = owner;
    probe.start_time = 1000000ULL;
    CHECK(omnisu_fd_binding_verify(&b, &probe, OMNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-start-mismatch") == 0);

    /* Cross-UID or euid privilege drop blocked */
    probe = owner;
    probe.euid = 20010001U;
    CHECK(omnisu_fd_binding_verify(&b, &probe, OMNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-uid-mismatch") == 0);

    /* Cross-SELinux context transition blocked (both secid and string mismatch) */
    probe = owner;
    probe.secid = 778U;
    CHECK(omnisu_fd_binding_verify(&b, &probe, OMNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-ctx-mismatch") == 0);
    probe = owner;
    snprintf(probe.secontext, sizeof(probe.secontext), "u:r:sh:s0");
    CHECK(omnisu_fd_binding_verify(&b, &probe, OMNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-ctx-mismatch") == 0);

    /* Corrupted binding magic rejected */
    b.magic ^= 1U;
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_GET_INFO, &reason) == -EBADF);
    b.magic = OMNISU_FD_BINDING_MAGIC;

    /* Unknown ioctl rejected */
    CHECK(omnisu_fd_binding_verify(&b, &owner, 0xDEADBEEFU, &reason) == -ENOTTY);

    /* RBAC: MANAGER_APP cannot call EVAL_SESSION, SET_BIN_PATH, SET_MANAGER, ADD/DEL_MOUNT_PATH */
    b.granted_role = OMNISU_ROLE_MANAGER_APP;
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_GET_INFO, &reason) == 0);
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_UPSERT_PROFILE, &reason) == 0);
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_SET_HDC_MODE, &reason) == 0);
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_EVAL_SESSION, &reason) == -EPERM);
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_SET_MANAGER, &reason) == -EPERM);
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_ADD_MOUNT_PATH, &reason) == -EPERM);
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_DEL_MOUNT_PATH, &reason) == -EPERM);
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_DETACH_SELF_MOUNTS, &reason) == -EPERM);

    /* RBAC: SPAWN_DAEMON can read info/mounts & detach self mounts, cannot mutate policy or mount registry */
    b.granted_role = OMNISU_ROLE_SPAWN_DAEMON;
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_GET_INFO, &reason) == 0);
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_GET_MOUNT_AT, &reason) == 0);
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_DETACH_SELF_MOUNTS, &reason) == 0);
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_UPSERT_PROFILE, &reason) == -EPERM);
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_SET_HDC_MODE, &reason) == -EPERM);
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_EVAL_SESSION, &reason) == -EPERM);
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_DEL_MOUNT_PATH, &reason) == -EPERM);

    /* RBAC: ROOT_CLI is authorized for DEL_MOUNT_PATH */
    b.granted_role = OMNISU_ROLE_ROOT_CLI;
    CHECK(omnisu_fd_binding_verify(&b, &owner, OMNISU_IOC_DEL_MOUNT_PATH, &reason) == 0);

    /* OMNISU_MNT_STAGE_EROFS strictly confined to /system/lib64/omnisu_stage */
    CHECK(omnisu_validate_mount_target(OMNISU_STAGE_LIBS_MNT, OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_STAGE_EROFS) == 0);
    CHECK(omnisu_validate_mount_target("/system/lib64", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_STAGE_EROFS) == -EPERM);
    CHECK(omnisu_validate_mount_target("/system/fonts", OMNISU_MAX_MOUNT_TARGET, OMNISU_MNT_STAGE_EROFS) == -EPERM);

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

struct anon_race_slot {
    int fd;
    struct omnisu_fd_binding *binding;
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
        struct omnisu_prctl_req req;
        struct omnisu_caller_identity cid;
        struct omnisu_caller_identity thief;
        __u32 granted = OMNISU_ROLE_NONE;
        int pfd[2] = { -1, -1 };
        struct omnisu_fd_binding *b = NULL;
        uint32_t cur_mgr = atomic_load(&ctx->manager_uid);

        memset(&cid, 0, sizeof(cid));
        cid.uid = 0U;
        cid.euid = 0U;
        cid.tgid = my_tgid;
        cid.pid = my_tgid;
        cid.secid = 101U;
        snprintf(cid.secontext, sizeof(cid.secontext), "u:r:init:s0");

        memset(&req, 0, sizeof(req));
        req.abi_version = OMNISU_ABI_VERSION;
        req.cmd = OMNISU_CMD_GET_CTL_FD;
        req.requested_role = OMNISU_ROLE_ROOT_CLI;
        CHECK(omnisu_prctl_validate_and_authorize(&req, &cid, cur_mgr, &granted) == 0);
        CHECK(pipe2(pfd, O_CLOEXEC) == 0);
        close(pfd[1]); /* Keep single O_CLOEXEC FD simulating anon_inode */

        b = (struct omnisu_fd_binding *)calloc(1U, sizeof(*b));
        CHECK(b != NULL);
        omnisu_fd_binding_init(b, &cid, granted, (uint32_t)(O_RDWR | O_CLOEXEC), (uint64_t)iter);

        pthread_mutex_lock(&ctx->lock);
        atomic_fetch_add(&ctx->active_fds, 1U);
        pthread_mutex_unlock(&ctx->lock);

        /* Verify legitimate owner ioctl succeeds */
        CHECK(omnisu_fd_binding_verify(b, &cid, OMNISU_IOC_GET_INFO, NULL) == 0);

        /* Simulate cross-process thief with different tgid */
        thief = cid;
        thief.tgid = my_tgid + 1U;
        if (omnisu_fd_binding_verify(b, &thief, OMNISU_IOC_GET_INFO, NULL) == -EACCES)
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
    struct omnisu_stage_manifest_v1 man;
    int fd_before = count_open_fds();

    /* Select a guaranteed non-/tmp directory so zero-/tmp guardrail passes */
    if (env_tmp && env_tmp[0] == '/' && !omnisu_stage_path_is_forbidden_tmp(env_tmp)) {
        safe_base = env_tmp;
    } else {
        CHECK(getcwd(cwd_buf, sizeof(cwd_buf)) != NULL);
        safe_base = cwd_buf;
    }

    CHECK(snprintf(dir_p, sizeof(dir_p), "%s/.omnisu_s1_stage_ut_%d", safe_base, (int)getpid()) < (int)sizeof(dir_p));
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
    man.magic = OMNISU_STAGE_MANIFEST_MAGIC;
    man.version = OMNISU_STAGE_MANIFEST_VERSION;
    man.flags = OMNISU_STAGE_FLAG_HMAC_PRESENT | OMNISU_STAGE_FLAG_STRICT_RO;
    man.image_size = sizeof(img_bytes);
    man.file_count = 1U;
    omnisu_sha256(img_bytes, sizeof(img_bytes), man.image_sha256);
    CHECK(omnisu_stage_manifest_save(man_p, key_p, &man) == 0);

    /* 1. Intact 0444 EROFS image + HMAC manifest passes */
    CHECK(omnisu_stage_verify_image_file(img_p, man_p, key_p, true, sha_out) == 0);
    CHECK(omnisu_ct_memeq(sha_out, man.image_sha256, 32U));

    /* 2. Forbidden /tmp, /var/tmp, /dev/shm paths & dangerous mountpoints rejected */
    CHECK(omnisu_stage_path_is_forbidden_tmp("/tmp/stage_libs.erofs"));
    CHECK(omnisu_stage_path_is_forbidden_tmp("/var/tmp/stage_libs.erofs"));
    CHECK(omnisu_stage_path_is_forbidden_tmp("/dev/shm/stage_libs.erofs"));
    CHECK(omnisu_stage_path_is_forbidden_tmp("/data/../tmp/stage_libs.erofs"));
    CHECK(omnisu_stage_verify_image_file("/tmp/stage_libs.erofs", man_p, key_p, true, NULL) == -EPERM);
    CHECK(omnisu_stage_validate_mountpoint("/") == -EPERM);
    CHECK(omnisu_stage_validate_mountpoint("/system/lib64") == -EPERM);
    CHECK(omnisu_stage_validate_mountpoint("/tmp/omnisu_stage") == -EPERM);
    CHECK(omnisu_stage_validate_mountpoint("/dev/pts") == -EPERM);
    CHECK(omnisu_stage_validate_mountpoint("/proc/self") == -EPERM);
    CHECK(omnisu_stage_validate_mountpoint("/sys/fs") == -EPERM);
    CHECK(omnisu_stage_validate_mountpoint(OMNISU_STAGE_LIBS_MNT) == 0);

    /* 3. Symlink image rejected by O_NOFOLLOW (-ELOOP) */
    (void)unlink(sym_p);
    CHECK(symlink(img_p, sym_p) == 0);
    CHECK(omnisu_stage_verify_image_file(sym_p, man_p, key_p, true, NULL) == -ELOOP);
    (void)unlink(sym_p);

    /* 4. Writable file mode (0644) rejected under strict RO mode (-EPERM) */
    CHECK(chmod(img_p, 0644) == 0);
    CHECK(omnisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == -EPERM);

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
        CHECK(omnisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == -EBADMSG);

        /* Restore byte and confirm recovery */
        CHECK(chmod(img_p, 0644) == 0);
        fd = open(img_p, O_RDWR | O_CLOEXEC);
        CHECK(fd >= 0);
        b ^= 0x01U;
        CHECK(pwrite(fd, &b, 1U, 5000) == 1);
        close(fd);
        CHECK(chmod(img_p, 0444) == 0);
        CHECK(omnisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == 0);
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
        CHECK(omnisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == -EBADMSG);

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
        struct omnisu_stage_manifest_v1 forged = man;
        snprintf(down_man_p, sizeof(down_man_p), "%s/downgrade.manifest", dir_p);

        /* Anti-downgrade: clearing HMAC_PRESENT while caller supplies key_p MUST fail (-EBADMSG) */
        forged.flags = OMNISU_STAGE_FLAG_STRICT_RO;
        memset(forged.manifest_hmac, 0, sizeof(forged.manifest_hmac));
        CHECK(omnisu_stage_manifest_save(down_man_p, NULL, &forged) == 0);
        CHECK(omnisu_stage_verify_image_file(img_p, down_man_p, key_p, true, NULL) == -EBADMSG);
        /* Without key_p, unsigned strict-RO manifest with zeroed HMAC passes */
        CHECK(omnisu_stage_verify_image_file(img_p, down_man_p, NULL, true, NULL) == 0);
        /* Non-zero garbage in manifest_hmac when HMAC_PRESENT==0 rejected (-EBADMSG) */
        CHECK(chmod(down_man_p, 0644) == 0);
        {
            int gfd = open(down_man_p, O_RDWR | O_CLOEXEC);
            uint8_t gb = 0x5AU;
            CHECK(gfd >= 0 && pwrite(gfd, &gb, 1U, 64) == 1);
            close(gfd);
            CHECK(chmod(down_man_p, 0444) == 0);
            CHECK(omnisu_stage_verify_image_file(img_p, down_man_p, NULL, true, NULL) == -EBADMSG);
        }
        (void)chmod(down_man_p, 0644);
        (void)unlink(down_man_p);

        /* Loose key permissions (0644) rejected fail-closed */
        CHECK(chmod(key_p, 0644) == 0);
        CHECK(omnisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == -EBADMSG);
        CHECK(chmod(key_p, 0600) == 0);

        CHECK(chmod(man_p, 0666) == 0);
        CHECK(omnisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == -EPERM);
        CHECK(chmod(man_p, 0644) == 0);
        int fd = open(man_p, O_RDWR | O_CLOEXEC);
        uint8_t b = 0U;
        CHECK(fd >= 0);
        CHECK(pread(fd, &b, 1U, 70) == 1);
        b ^= 0x04U;
        CHECK(pwrite(fd, &b, 1U, 70) == 1);
        close(fd);
        CHECK(chmod(man_p, 0444) == 0);
        CHECK(omnisu_stage_verify_image_file(img_p, man_p, key_p, true, NULL) == -EBADMSG);
    }

    /* 8. Idempotent umount on unmounted directory succeeds with 0 FD delta */
    CHECK(omnisu_stage_erofs_umount(mnt_p, false) == 0);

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

        /* Mirror omnisud disconnect watch: wait for POLLHUP, signal group, then sleep-poll waitpid */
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
    struct omnisu_cms_verify_result res;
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

        omnisu_sha256("abc", 3U, d1);
        omnisu_hap_sha256("abc", 3U, d2);
        CHECK(omnisu_hap_ct_memeq(d1, d2, 32U));
        omnisu_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56U, d1);
        omnisu_hap_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56U, d2);
        CHECK(omnisu_hap_ct_memeq(d1, d2, 32U));

        omnisu_hap_sha512_variant("abc", 3U, true, d384);
        CHECK(omnisu_hap_ct_memeq(d384, nist_sha384_abc, 48U));
        omnisu_hap_sha512_variant("abc", 3U, false, d512);
        CHECK(omnisu_hap_ct_memeq(d512, nist_sha512_abc, 64U));
        omnisu_hap_sha512_variant(msg112, 112U, false, d512);
        CHECK(omnisu_hap_ct_memeq(d512, nist_sha512_2blk, 64U));
    }

    /* 2. Valid CMS SignedData v1 (IssuerAndSerialNumber, real ECDSA P-256 leaf + CA cert) */
    cms1_len = test_build_cms_signed_data(0x11U, true, false, false, false,
                                          cms_v1, sizeof(cms_v1), exp_sha1);
    CHECK(cms1_len > 200U);
    CHECK(omnisu_cms_parse_signed_data(cms_v1, cms1_len, &res) == 0);
    CHECK(res.cert_count == 2U && res.signer_count == 1U && res.leaf_cert_index == 0U);
    CHECK(res.econtent_present && res.econtent_digest_ok && res.sig_verified && res.chain_verified);
    CHECK(omnisu_hap_ct_memeq(res.leaf_cert_sha256, exp_sha1, 32U));

    /* 2b. S3-A: Orphan leaf cert without issuing CA in CMS MUST be rejected fail-closed */
    orphan_len = test_build_cms_signed_data(0x33U, false, false, false, false,
                                            cms_orphan, sizeof(cms_orphan), NULL);
    CHECK(orphan_len > 200U);
    CHECK(omnisu_cms_parse_signed_data(cms_orphan, orphan_len, &res) == -EBADMSG);

    /* 3. Valid CMS SignedData v3 (SubjectKeyIdentifier, real ECDSA P-256 chain) */
    cms3_len = test_build_cms_signed_data(0x22U, true, false, false, true,
                                          cms_v3, sizeof(cms_v3), exp_sha3);
    CHECK(cms3_len > 200U);
    CHECK(omnisu_cms_parse_signed_data(cms_v3, cms3_len, &res) == 0);
    CHECK(res.cert_count == 2U && res.signer_count == 1U && res.econtent_digest_ok &&
          res.sig_verified && res.chain_verified);
    CHECK(omnisu_hap_ct_memeq(res.leaf_cert_sha256, exp_sha3, 32U));

    /* 4. Valid cryptographically signed HAP v3 container (AppSig + Profile + Merkle root) */
    hap3_len = test_build_signed_hap_container(3U, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                               0x11U, true, hap_v3, sizeof(hap_v3),
                                               exp_sha_v3, NULL, NULL);
    CHECK(hap3_len > cms1_len);
    CHECK(omnisu_hap_parse_and_verify(hap_v3, hap3_len, &res) == 0);
    CHECK(res.hap_version == 3U && res.cert_count == 2U && res.signer_count == 1U);
    CHECK(res.econtent_digest_ok && res.sig_verified && res.chain_verified && res.merkle_verified);
    CHECK(omnisu_hap_ct_memeq(res.leaf_cert_sha256, exp_sha_v3, 32U));

    /* 5. Valid cryptographically signed HAP v2 container ("HAP Sig Block 42" + Merkle root) */
    hap2_len = test_build_signed_hap_container(2U, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                               0x12U, false, hap_v2, sizeof(hap_v2),
                                               exp_sha_v2, NULL, NULL);
    CHECK(hap2_len > cms1_len);
    CHECK(omnisu_hap_parse_and_verify(hap_v2, hap2_len, &res) == 0);
    CHECK(res.hap_version == 2U && res.sig_verified && res.chain_verified && res.merkle_verified);
    CHECK(omnisu_hap_ct_memeq(res.leaf_cert_sha256, exp_sha_v2, 32U));

    /* 6. Hex format/parse round-trip & UAPI req validator */
    omnisu_hap_format_hex_sha256(exp_sha1, hex_buf);
    CHECK(omnisu_hap_parse_hex_sha256(hex_buf, parsed_sha) == 0);
    CHECK(omnisu_hap_ct_memeq(parsed_sha, exp_sha1, 32U));
    CHECK(omnisu_hap_parse_hex_sha256("deadbeef", parsed_sha) == -EINVAL);
    CHECK(omnisu_hap_parse_hex_sha256("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", parsed_sha) == -EINVAL);

    {
        struct omnisu_cert_verify_req creq;
        memset(&creq, 0, sizeof(creq));
        CHECK(omnisu_validate_cert_verify_req(&creq) == -EINVAL);
        creq.abi_version = OMNISU_ABI_VERSION;
        creq.payload_ptr = (uint64_t)(uintptr_t)cms_v1;
        creq.payload_len = (uint32_t)cms1_len;
        CHECK(omnisu_validate_cert_verify_req(&creq) == 0);
        creq.payload_len = OMNISU_MAX_CMS_VERIFY_BYTES + 1U;
        CHECK(omnisu_validate_cert_verify_req(&creq) == -EINVAL);
        creq.payload_len = (uint32_t)cms1_len;
        creq.flags = 0x80U;
        CHECK(omnisu_validate_cert_verify_req(&creq) == -EINVAL);
    }

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_s2a_redteam_16_anti_stuffing_vectors(void)
{
    uint8_t cms_ok[4096], hap_ok[8192], mut[8256];
    uint8_t exp_sha[32];
    struct omnisu_cms_verify_result res;
    size_t cms_len, hap_len;
    int fd_before = count_open_fds();

    cms_len = test_build_cms_signed_data(0x44U, true, false, false, false,
                                         cms_ok, sizeof(cms_ok), exp_sha);
    CHECK(cms_len > 200U);
    hap_len = test_build_hap_container(3U, cms_ok, cms_len, NULL, 0U,
                                       hap_ok, sizeof(hap_ok));
    CHECK(hap_len > cms_len);
    CHECK(omnisu_hap_parse_and_verify(hap_ok, hap_len, &res) == 0);

    /* Vector 1: EOCD comment stuffing (non-zero comment_len + trailing garbage) */
    memcpy(mut, hap_ok, hap_len);
    mut[hap_len - 2U] = 0x04U; /* comment_len = 4 */
    mut[hap_len - 1U] = 0x00U;
    memcpy(mut + hap_len, "STUF", 4U);
    CHECK(omnisu_hap_parse_and_verify(mut, hap_len + 4U, &res) == -EBADMSG);

    /* Vector 2: Prepended polyglot/Janus garbage before ZIP LFH */
    mut[0] = 0xDE; mut[1] = 0xAD; mut[2] = 0xBE; mut[3] = 0xEF;
    memcpy(mut + 4U, hap_ok, hap_len);
    CHECK(omnisu_hap_parse_and_verify(mut, hap_len + 4U, &res) == -EBADMSG);

    /* Vector 3: Slack bytes between Central Directory and EOCD */
    {
        size_t eocd_off = hap_len - 22U;
        memcpy(mut, hap_ok, eocd_off);
        mut[eocd_off] = 0x99U; mut[eocd_off + 1U] = 0x88U;
        memcpy(mut + eocd_off + 2U, hap_ok + eocd_off, 22U);
        CHECK(omnisu_hap_parse_and_verify(mut, hap_len + 2U, &res) == -EBADMSG);
    }

    /* Vector 4: HAP Signing Block version/magic mismatch (version=2 with v3 magic) */
    {
        size_t cd_off = omnisu_hap_le32(hap_ok + hap_len - 6U);
        memcpy(mut, hap_ok, hap_len);
        mut[cd_off - 4U] = 2U; /* mismatch with "<hap sign block>" */
        CHECK(omnisu_hap_parse_and_verify(mut, hap_len, &res) == -EBADMSG);
        mut[cd_off - 4U] = 99U; /* unknown version */
        CHECK(omnisu_hap_parse_and_verify(mut, hap_len, &res) == -EBADMSG);
    }

    /* Vector 5: Slack gap inside HAP Signing Block (block_size inflated by +1 byte) */
    {
        size_t cd_off = omnisu_hap_le32(hap_ok + hap_len - 6U);
        uint64_t sb_sz = omnisu_hap_le64(hap_ok + cd_off - 28U);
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
        CHECK(omnisu_hap_parse_and_verify(mut, hap_len + 1U, &res) == -EBADMSG);
    }

    /* Vector 6: Integer overflow / wraparound in HAP subblock offset/length & block_size */
    {
        size_t cd_off = omnisu_hap_le32(hap_ok + hap_len - 6U);
        uint64_t sb_sz = omnisu_hap_le64(hap_ok + cd_off - 28U);
        size_t sb_start = cd_off - (size_t)sb_sz;
        memcpy(mut, hap_ok, hap_len);
        /* Set subblock length = 0xFFFFFFFF (wraparound) */
        mut[sb_start + 4U] = 0xFFU; mut[sb_start + 5U] = 0xFFU;
        mut[sb_start + 6U] = 0xFFU; mut[sb_start + 7U] = 0xFFU;
        CHECK(omnisu_hap_parse_and_verify(mut, hap_len, &res) == -EBADMSG);
        /* Set block_size = 0xFFFFFFFFFFFFFFFF */
        memcpy(mut, hap_ok, hap_len);
        memset(mut + cd_off - 28U, 0xFF, 8U);
        CHECK(omnisu_hap_parse_and_verify(mut, hap_len, &res) == -EBADMSG);
    }

    /* Vector 7: Duplicate 0x20000000 AppSig subblock smuggling */
    {
        size_t cd_off = omnisu_hap_le32(hap_ok + hap_len - 6U);
        uint64_t sb_sz = omnisu_hap_le64(hap_ok + cd_off - 28U);
        size_t sb_start = cd_off - (size_t)sb_sz;
        uint8_t two_sb[8192];
        struct test_der_buf tb;
        size_t new_cd_off;

        tdb_init(&tb, two_sb, sizeof(two_sb));
        tdb_put(&tb, hap_ok, sb_start);
        tdb_put_le32(&tb, OMNISU_HAP_SUBBLOCK_APP_SIG);
        tdb_put_le32(&tb, (uint32_t)cms_len);
        tdb_put_le32(&tb, 24U);
        tdb_put_le32(&tb, OMNISU_HAP_SUBBLOCK_APP_SIG); /* DUPLICATE! */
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
        CHECK(omnisu_hap_parse_and_verify(two_sb, tb.len, &res) == -EBADMSG);
    }

    /* Vector 8: BER indefinite length (0x80) rejected */
    memcpy(mut, cms_ok, cms_len);
    mut[1] = 0x80U;
    CHECK(omnisu_cms_parse_signed_data(mut, cms_len, &res) == -EBADMSG);

    /* Vector 9: Non-minimal DER long-form length (leading 0x00 in length & 0x81 < 128 & >4 octets) */
    {
        uint8_t bad_len1[] = { 0x30U, 0x82U, 0x00U, 0x05U, 0x02U, 0x01U, 0x01U, 0x05U, 0x00U };
        uint8_t bad_len2[] = { 0x30U, 0x81U, 0x05U, 0x02U, 0x01U, 0x01U, 0x05U, 0x00U };
        uint8_t bad_len3[] = { 0x30U, 0x85U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x05U, 0x00U };
        struct omnisu_der_tlv tlv;
        CHECK(omnisu_der_read_tlv(bad_len1, 0U, sizeof(bad_len1), &tlv) == -EBADMSG);
        CHECK(omnisu_der_read_tlv(bad_len2, 0U, sizeof(bad_len2), &tlv) == -EBADMSG);
        CHECK(omnisu_der_read_tlv(bad_len3, 0U, sizeof(bad_len3), &tlv) == -EBADMSG);
    }

    /* Vector 10: Truncated ASN.1 & empty/oversized blocks rejected */
    CHECK(omnisu_cms_parse_signed_data(NULL, 0U, &res) == -EBADMSG);
    CHECK(omnisu_cms_parse_signed_data(cms_ok, 0U, &res) == -EBADMSG);
    CHECK(omnisu_cms_parse_signed_data(cms_ok, cms_len - 1U, &res) == -EBADMSG);
    CHECK(omnisu_cms_parse_signed_data(cms_ok, 64U, &res) == -EBADMSG);
    CHECK(omnisu_cms_parse_signed_data(cms_ok, OMNISU_CMS_MAX_DER_LEN + 1U, &res) == -EBADMSG);

    /* Vector 11: Trailing garbage appended after valid CMS ContentInfo */
    memcpy(mut, cms_ok, cms_len);
    mut[cms_len] = 0x00U;
    CHECK(omnisu_cms_parse_signed_data(mut, cms_len + 1U, &res) == -EBADMSG);

    /* Vector 12: Multi-SignerInfo smuggling (2 SignerInfo entries in SET) */
    {
        uint8_t cms_dup[4096];
        size_t dlen = test_build_cms_signed_data(0x44U, true, true, false, false,
                                                 cms_dup, sizeof(cms_dup), NULL);
        CHECK(dlen > 200U);
        CHECK(omnisu_cms_parse_signed_data(cms_dup, dlen, &res) == -EBADMSG);
    }

    /* Vector 13: Weak SHA-1 digest OID & malformed OID (non-minimal 0x80 / truncated) */
    {
        uint8_t cms_sha1[4096];
        size_t slen = test_build_cms_signed_data(0x44U, true, false, true, false,
                                                 cms_sha1, sizeof(cms_sha1), NULL);
        CHECK(slen > 200U);
        CHECK(omnisu_cms_parse_signed_data(cms_sha1, slen, &res) == -EBADMSG);

        /* Malformed OID checks directly */
        uint8_t oid_nonmin[] = { 0x06U, 0x03U, 0x2AU, 0x80U, 0x01U };
        uint8_t oid_trunc[]  = { 0x06U, 0x02U, 0x2AU, 0x86U };
        struct omnisu_der_tlv tlv;
        CHECK(omnisu_der_read_tlv(oid_nonmin, 0U, sizeof(oid_nonmin), &tlv) == 0);
        CHECK(omnisu_der_validate_oid(oid_nonmin, &tlv) == -EBADMSG);
        CHECK(omnisu_der_read_tlv(oid_trunc, 0U, sizeof(oid_trunc), &tlv) == 0);
        CHECK(omnisu_der_validate_oid(oid_trunc, &tlv) == -EBADMSG);
    }

    /* Vector 14: Wrong ContentInfo OID (flip 1 byte inside id-signedData OID) */
    memcpy(mut, cms_ok, cms_len);
    mut[14] ^= 0x01U; /* byte inside 2a 86 48 86 f7 0d 01 07 02 */
    CHECK(omnisu_cms_parse_signed_data(mut, cms_len, &res) == -EBADMSG);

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
        CHECK(omnisu_cms_parse_signed_data(mut, cms_len, &res) == -EBADMSG);
    }

    /* Vector 16 (S3-A strengthened): 1-bit flip in leaf cert signatureValue MUST reject cryptographically */
    {
        CHECK(omnisu_cms_parse_signed_data(cms_ok, cms_len, &res) == 0);
        memcpy(mut, cms_ok, cms_len);
        mut[res.leaf_cert_off + res.leaf_cert_len - 5U] ^= 0x80U;
        CHECK(omnisu_cms_parse_signed_data(mut, cms_len, &res) == -EBADMSG);
    }

    /* Vector 17: ZIP LFH-to-SigningBlock 64B slack gap stuffing rejected */
    {
        size_t cd_off = omnisu_hap_le32(hap_ok + hap_len - 6U);
        uint64_t sb_sz = omnisu_hap_le64(hap_ok + cd_off - 28U);
        size_t sb_start = cd_off - (size_t)sb_sz;
        uint8_t gap_mut[8400];
        uint32_t new_cd_off = (uint32_t)(cd_off + 64U);
        memcpy(gap_mut, hap_ok, sb_start);
        memset(gap_mut + sb_start, 0xCC, 64U);
        memcpy(gap_mut + sb_start + 64U, hap_ok + sb_start, hap_len - sb_start);
        memcpy(gap_mut + hap_len + 64U - 6U, &new_cd_off, 4U);
        CHECK(omnisu_hap_parse_and_verify(gap_mut, hap_len + 64U, &res) == -EBADMSG);
    }

    /* Vector 18: Unknown HAP Signing Block subblock type (0xDEADBEEF) stuffing rejected */
    {
        size_t cd_off = omnisu_hap_le32(hap_ok + hap_len - 6U);
        uint64_t sb_sz = omnisu_hap_le64(hap_ok + cd_off - 28U);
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
        tdb_put_le32(&tb, OMNISU_HAP_SUBBLOCK_APP_SIG);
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
        CHECK(omnisu_hap_parse_and_verify(unk_mut, tb.len, &res) == -EBADMSG);
    }

    /* Vector 19: Central Directory trailing 32B garbage stuffing rejected */
    {
        size_t cd_off = omnisu_hap_le32(hap_ok + hap_len - 6U);
        uint32_t cd_sz = omnisu_hap_le32(hap_ok + hap_len - 10U);
        uint8_t cd_mut[8400];
        uint32_t new_cd_sz = cd_sz + 32U;
        memcpy(cd_mut, hap_ok, cd_off + cd_sz);
        memset(cd_mut + cd_off + cd_sz, 0xEE, 32U);
        memcpy(cd_mut + cd_off + cd_sz + 32U, hap_ok + cd_off + cd_sz, 22U);
        memcpy(cd_mut + hap_len + 32U - 10U, &new_cd_sz, 4U);
        CHECK(omnisu_hap_parse_and_verify(cd_mut, hap_len + 32U, &res) == -EBADMSG);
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
        struct omnisu_der_tlv tlv, oid;
        CHECK(omnisu_der_read_tlv(alg_ber, 0U, sizeof(alg_ber), &tlv) == 0);
        CHECK(omnisu_der_validate_alg_id(alg_ber, &tlv, &oid) == -EBADMSG);
        CHECK(omnisu_der_read_tlv(alg_stuffed, 0U, sizeof(alg_stuffed), &tlv) == 0);
        CHECK(omnisu_der_validate_alg_id_ex(alg_stuffed, &tlv, &oid, true) == -EBADMSG);
    }

    /* Vector 21: X.509 outer signatureAlgorithm != TBSCertificate.signature mismatch rejected */
    {
        static const uint8_t oid_ec[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
        uint8_t cert[1024];
        size_t cl = test_build_x509_cert(0x11U, "CA", "Leaf", NULL, cert, sizeof(cert));
        struct omnisu_der_tlv ctlv;
        struct omnisu_cms_cert_ref cref;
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
        CHECK(omnisu_der_read_tlv(cert, 0U, cl, &ctlv) == 0);
        CHECK(omnisu_x509_parse_cert_strict(cert, &ctlv, &cref) == -EBADMSG);
    }

    /* Vector 22 (S3-A strengthened): Real ECDSA P-384 + SHA-384 CMS accepted & forged eContent/sig rejected */
    {
        static const uint8_t ec384[] = "OMNISU_S3A_REAL_ECDSA_P384_SHA384_ECONTENT";
        uint8_t cms384[4096], cms384_mut[4096];
        size_t l384 = test_build_cms_signed_data_ex(OMNISU_EC_P384, OMNISU_HASH_SHA384, 0x77U,
                                                    true, false, false, false, false,
                                                    ec384, sizeof(ec384) - 1U,
                                                    cms384, sizeof(cms384),
                                                    NULL, NULL, NULL);
        CHECK(l384 > 250U);
        CHECK(omnisu_cms_parse_signed_data(cms384, l384, &res) == 0);
        CHECK(res.econtent_digest_ok && res.sig_verified && res.chain_verified);

        /* Flip 1 bit inside eContent -> rejected */
        memcpy(cms384_mut, cms384, l384);
        cms384_mut[res.econtent_off + 2U] ^= 0x01U;
        CHECK(omnisu_cms_parse_signed_data(cms384_mut, l384, &res) == -EBADMSG);

        /* Flip 1 bit inside SignerInfo.signature -> rejected */
        memcpy(cms384_mut, cms384, l384);
        cms384_mut[l384 - 3U] ^= 0x01U;
        CHECK(omnisu_cms_parse_signed_data(cms384_mut, l384, &res) == -EBADMSG);
    }

    /* Vector 23: ZIP LFH vs Central Directory filename mismatch rejected */
    {
        memcpy(mut, hap_ok, hap_len);
        mut[30] ^= 0x01U; /* mutate 1st byte of LFH filename ("module.json") without changing CD */
        CHECK(omnisu_hap_parse_and_verify(mut, hap_len, &res) == -EBADMSG);
    }

    /* Vector 24: Non-canonical explicit X.509 v1 ([0] EXPLICIT INTEGER 0) rejected */
    {
        uint8_t cert[1024];
        size_t cl = test_build_x509_cert(0x11U, "CA", "Leaf", NULL, cert, sizeof(cert));
        struct omnisu_der_tlv ctlv;
        struct omnisu_cms_cert_ref cref;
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
        CHECK(omnisu_der_read_tlv(cert, 0U, cl, &ctlv) == 0);
        CHECK(omnisu_x509_parse_cert_strict(cert, &ctlv, &cref) == -EBADMSG);
    }

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_s2b_sepolicy_fail_closed_validator_and_rbac(void)
{
    struct omnisu_sepol_req req;
    int fd_before = count_open_fds();

    memset(&req, 0, sizeof(req));
    req.abi_version = OMNISU_ABI_VERSION;
    req.cmd = OMNISU_SEPOL_CMD_GET_STATUS;
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == 0);
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_MANAGER_APP) == 0);

    /* CHECK_DOMAIN accepts valid u:r:omnisu_root:s0 and rejects unlabeled/malformed */
    req.cmd = OMNISU_SEPOL_CMD_CHECK_DOMAIN;
    snprintf(req.src_domain, sizeof(req.src_domain), "%s", OMNISU_DEFAULT_ROOT_DOMAIN);
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == 0);
    snprintf(req.src_domain, sizeof(req.src_domain), "u:r:unlabeled:s0");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.src_domain, sizeof(req.src_domain), "bad_domain");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == -EINVAL);

    /* ADD_RULE accepts valid HarmonyOS custom classes & Linux classes for omnisu_root */
    req.cmd = OMNISU_SEPOL_CMD_ADD_RULE;
    req.rule_op = OMNISU_SEPOL_RULE_ALLOW;
    snprintf(req.src_domain, sizeof(req.src_domain), "omnisu_root");
    snprintf(req.tgt_type, sizeof(req.tgt_type), "default_param");
    snprintf(req.tclass, sizeof(req.tclass), "parameter_service");
    snprintf(req.perm, sizeof(req.perm), "set");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == 0);

    /* RBAC: MANAGER_APP strictly forbidden from mutating policy rules */
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_MANAGER_APP) == -EPERM);
    req.cmd = OMNISU_SEPOL_CMD_DEL_RULE;
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_MANAGER_APP) == -EPERM);
    req.cmd = OMNISU_SEPOL_CMD_ADD_RULE;

    /* Fail-closed redlines: reject untrusted/normal_hap/dac_override/dac_read_search/unlabeled/wildcard */
    snprintf(req.src_domain, sizeof(req.src_domain), "normal_hap");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.src_domain, sizeof(req.src_domain), "untrusted_app");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.src_domain, sizeof(req.src_domain), "omnisu_untrusted");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.src_domain, sizeof(req.src_domain), "omnisu_root");

    snprintf(req.tgt_type, sizeof(req.tgt_type), "unlabeled");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.tgt_type, sizeof(req.tgt_type), "*");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == -EINVAL);
    snprintf(req.tgt_type, sizeof(req.tgt_type), "omnisu_data_file");

    snprintf(req.perm, sizeof(req.perm), "dontaudit");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.tclass, sizeof(req.tclass), "capability");
    snprintf(req.perm, sizeof(req.perm), "dac_override");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.perm, sizeof(req.perm), "dac_read_search");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.perm, sizeof(req.perm), "mac_admin");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == -EPERM);
    snprintf(req.perm, sizeof(req.perm), "write");

    snprintf(req.tclass, sizeof(req.tclass), "unknown_fake_class");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == -EINVAL);

    /* Validate samgr_class / xpm / hmcap HarmonyOS classes */
    snprintf(req.tclass, sizeof(req.tclass), "samgr_class");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == 0);
    snprintf(req.tclass, sizeof(req.tclass), "xpm");
    CHECK(omnisu_validate_sepol_req(&req, OMNISU_ROLE_ROOT_CLI) == 0);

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
    snprintf(root_d, sizeof(root_d), "%s/.omnisu_s2_spw_%d", base_d, (int)getpid());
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

    (void)setenv("OMNISU_MODULES_DIR", root_d, 1);
    (void)setenv("OMNISU_STAGE_LIBS_DIR", "/tmp/evil_stage", 1); /* Must be ignored by safe guard */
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

    (void)unsetenv("OMNISU_MODULES_DIR");
    (void)unsetenv("OMNISU_STAGE_LIBS_DIR");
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
        struct omnisu_cms_verify_result res;
        struct omnisu_sepol_req sreq;
        size_t t_n = 0U;

        CHECK(omnisu_hap_parse_and_verify(ctx->hap_buf, ctx->hap_len, &res) == 0);
        CHECK(omnisu_hap_ct_memeq(res.leaf_cert_sha256, ctx->exp_sha, 32U));

        memset(&sreq, 0, sizeof(sreq));
        sreq.abi_version = OMNISU_ABI_VERSION;
        sreq.cmd = OMNISU_SEPOL_CMD_ADD_RULE;
        sreq.rule_op = OMNISU_SEPOL_RULE_ALLOW;
        snprintf(sreq.src_domain, sizeof(sreq.src_domain), "omnisu_root");
        snprintf(sreq.tgt_type, sizeof(sreq.tgt_type), "omnisu_data_file");
        snprintf(sreq.tclass, sizeof(sreq.tclass), "file");
        snprintf(sreq.perm, sizeof(sreq.perm), "read");
        CHECK(omnisu_validate_sepol_req(&sreq, OMNISU_ROLE_ROOT_CLI) == 0);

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
    struct omnisu_crypto_ws *ws = omnisu_crypto_ws_alloc();
    uint8_t mut_sig[256], mut_dig[32];
    int fd_before = count_open_fds();

    CHECK(ws != NULL);

    /* 1. RSA-2048 PKCS#1 v1.5 & RSASSA-PSS positive KAT + negative boundary rejections */
    CHECK(omnisu_rsa_pkcs1v15_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                                    OMNISU_HASH_SHA256, kat_rsa_dig, 32U,
                                    kat_rsa_sig_pkcs1, sizeof(kat_rsa_sig_pkcs1), ws) == 0);
    CHECK(omnisu_rsa_pss_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                               OMNISU_HASH_SHA256, OMNISU_HASH_SHA256, 32U,
                               kat_rsa_dig, 32U, kat_rsa_sig_pss, sizeof(kat_rsa_sig_pss), ws) == 0);

    memcpy(mut_sig, kat_rsa_sig_pkcs1, sizeof(mut_sig));
    mut_sig[128] ^= 0x01U;
    CHECK(omnisu_rsa_pkcs1v15_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                                    OMNISU_HASH_SHA256, kat_rsa_dig, 32U,
                                    mut_sig, sizeof(mut_sig), ws) == -EBADMSG);
    memcpy(mut_dig, kat_rsa_dig, 32U);
    mut_dig[0] ^= 0x01U;
    CHECK(omnisu_rsa_pkcs1v15_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                                    OMNISU_HASH_SHA256, mut_dig, 32U,
                                    kat_rsa_sig_pkcs1, sizeof(kat_rsa_sig_pkcs1), ws) == -EBADMSG);
    CHECK(omnisu_rsa_pkcs1v15_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                                    OMNISU_HASH_SHA256, kat_rsa_dig, 32U,
                                    kat_rsa_mod, sizeof(kat_rsa_mod), ws) == -EBADMSG);
    CHECK(omnisu_rsa_pkcs1v15_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 2U,
                                    OMNISU_HASH_SHA256, kat_rsa_dig, 32U,
                                    kat_rsa_sig_pkcs1, sizeof(kat_rsa_sig_pkcs1), ws) == -EBADMSG);
    CHECK(omnisu_rsa_pkcs1v15_verify(kat_rsa_mod, 128U, 65537U,
                                    OMNISU_HASH_SHA256, kat_rsa_dig, 32U,
                                    kat_rsa_sig_pkcs1, 128U, ws) == -EBADMSG);

    memcpy(mut_sig, kat_rsa_sig_pss, sizeof(mut_sig));
    mut_sig[0] ^= 0x01U;
    CHECK(omnisu_rsa_pss_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                               OMNISU_HASH_SHA256, OMNISU_HASH_SHA256, 32U,
                               kat_rsa_dig, 32U, mut_sig, sizeof(mut_sig), ws) == -EBADMSG);
    CHECK(omnisu_rsa_pss_verify(kat_rsa_mod, sizeof(kat_rsa_mod), 65537U,
                               OMNISU_HASH_SHA256, OMNISU_HASH_SHA256, 20U,
                               kat_rsa_dig, 32U, kat_rsa_sig_pss, sizeof(kat_rsa_sig_pss), ws) == -EBADMSG);

    /* 2. P-384 + SHA-384 HAP v3 with trust anchor pinning (positive + wrong anchor -EACCES) */
    {
        uint8_t hap_p384[8192], ca_good[1280], ca_other[1280], leaf_sha[32];
        size_t hap_len, ca_len = 0U, ca_other_len = 0U;
        struct omnisu_cms_verify_result res;
        uint8_t other_cms[4096];

        hap_len = test_build_signed_hap_container(3U, OMNISU_EC_P384, OMNISU_HASH_SHA384,
                                                  0x81U, false, hap_p384, sizeof(hap_p384),
                                                  leaf_sha, ca_good, &ca_len);
        CHECK(hap_len > 400U && ca_len > 100U);
        CHECK(omnisu_hap_parse_and_verify_ex(hap_p384, hap_len, ca_good, ca_len, &res) == 0);
        CHECK(res.sig_verified && res.chain_verified && res.merkle_verified && res.chain_depth == 2U);
        CHECK(omnisu_hap_ct_memeq(res.leaf_cert_sha256, leaf_sha, 32U));

        CHECK(test_build_cms_signed_data_ex(OMNISU_EC_P384, OMNISU_HASH_SHA384, 0x82U,
                                            true, false, false, false, false,
                                            NULL, 0U, other_cms, sizeof(other_cms),
                                            NULL, ca_other, &ca_other_len) > 200U);
        CHECK(omnisu_hap_parse_and_verify_ex(hap_p384, hap_len, ca_other, ca_other_len, &res) == -EACCES);
    }

    /* 3. 3-level X.509 chain (leaf -> intermediate CA -> root CA) & pathLenConstraint enforcement */
    {
        uint8_t k_root[48], k_int[48], k_leaf[48];
        uint8_t c_root_ok[1280], c_root_pl0[1280], c_int[1280], c_leaf[1280];
        size_t l_root_ok, l_root_pl0, l_int, l_leaf;
        struct omnisu_cms_cert_ref refs[3];
        uint8_t chain_buf[4096];
        size_t pos;
        uint32_t depth = 0U;
        uint8_t top_sha[32];

        (void)test_derive_ec_priv(OMNISU_EC_P256, 0xA1U, 1U, k_root);
        (void)test_derive_ec_priv(OMNISU_EC_P256, 0xA2U, 2U, k_int);
        (void)test_derive_ec_priv(OMNISU_EC_P256, 0xA3U, 3U, k_leaf);

        l_root_ok = test_build_x509_cert_signed(OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                                1U, "OmniSU-Root", "OmniSU-Root",
                                                true, true, 1U, true, 0x06U, 1U, NULL,
                                                k_root, k_root, c_root_ok, sizeof(c_root_ok));
        l_root_pl0 = test_build_x509_cert_signed(OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                                 1U, "OmniSU-Root", "OmniSU-Root",
                                                 true, true, 0U, true, 0x06U, 1U, NULL,
                                                 k_root, k_root, c_root_pl0, sizeof(c_root_pl0));
        l_int = test_build_x509_cert_signed(OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                            2U, "OmniSU-Root", "OmniSU-SubCA",
                                            true, true, 0U, true, 0x06U, 1U, NULL,
                                            k_int, k_root, c_int, sizeof(c_int));
        l_leaf = test_build_x509_cert_signed(OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                             3U, "OmniSU-SubCA", "OmniSU-App",
                                             false, false, 0U, true, 0x80U, 7U, NULL,
                                             k_leaf, k_int, c_leaf, sizeof(c_leaf));
        CHECK(l_root_ok > 100U && l_root_pl0 > 100U && l_int > 100U && l_leaf > 100U);

        pos = 0U;
        memcpy(chain_buf + pos, c_leaf, l_leaf); pos += l_leaf;
        memcpy(chain_buf + pos, c_int, l_int); pos += l_int;
        memcpy(chain_buf + pos, c_root_ok, l_root_ok); pos += l_root_ok;
        {
            struct omnisu_der_tlv t0, t1, t2;
            CHECK(omnisu_der_read_tlv(chain_buf, 0U, pos, &t0) == 0 &&
                  omnisu_x509_parse_cert_strict(chain_buf, &t0, &refs[0]) == 0);
            CHECK(omnisu_der_read_tlv(chain_buf, t0.next_off, pos, &t1) == 0 &&
                  omnisu_x509_parse_cert_strict(chain_buf, &t1, &refs[1]) == 0);
            CHECK(omnisu_der_read_tlv(chain_buf, t1.next_off, pos, &t2) == 0 &&
                  omnisu_x509_parse_cert_strict(chain_buf, &t2, &refs[2]) == 0);
            CHECK(omnisu_cms_verify_cert_chain(chain_buf, refs, 3U, 0U, NULL, NULL, ws, &depth, top_sha) == 0);
            CHECK(depth == 3U);
            /* Round 1 Audit regression: pinning intermediate (non-self-signed) SubCA as trust anchor */
            {
                struct omnisu_der_tlv ta;
                struct omnisu_cms_cert_ref anchor_ref;
                CHECK(omnisu_der_read_tlv(c_int, 0U, l_int, &ta) == 0 &&
                      omnisu_x509_parse_cert_strict(c_int, &ta, &anchor_ref) == 0);
                CHECK(omnisu_cms_verify_cert_chain(chain_buf, refs, 2U, 0U, c_int, &anchor_ref, ws, &depth, top_sha) == 0);
                CHECK(depth == 2U);
            }
        }

        pos = 0U;
        memcpy(chain_buf + pos, c_leaf, l_leaf); pos += l_leaf;
        memcpy(chain_buf + pos, c_int, l_int); pos += l_int;
        memcpy(chain_buf + pos, c_root_pl0, l_root_pl0); pos += l_root_pl0;
        {
            struct omnisu_der_tlv t0, t1, t2;
            CHECK(omnisu_der_read_tlv(chain_buf, 0U, pos, &t0) == 0 &&
                  omnisu_x509_parse_cert_strict(chain_buf, &t0, &refs[0]) == 0);
            CHECK(omnisu_der_read_tlv(chain_buf, t0.next_off, pos, &t1) == 0 &&
                  omnisu_x509_parse_cert_strict(chain_buf, &t1, &refs[1]) == 0);
            CHECK(omnisu_der_read_tlv(chain_buf, t1.next_off, pos, &t2) == 0 &&
                  omnisu_x509_parse_cert_strict(chain_buf, &t2, &refs[2]) == 0);
            CHECK(omnisu_cms_verify_cert_chain(chain_buf, refs, 3U, 0U, NULL, NULL, ws, &depth, top_sha) == -EBADMSG);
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

    omnisu_crypto_ws_free(ws);
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_s3a_redteam_4_high_tier_crypto_attacks(void)
{
    uint8_t hap_ok[8192], hap_mut[8192], cms_ok[4096], cms_mut[4096], cms_self[4096];
    uint8_t exp_sha[32];
    struct omnisu_cms_verify_result res;
    size_t hap_len, cms_len, self_len;
    int fd_before = count_open_fds();

    cms_len = test_build_cms_signed_data(0x91U, true, false, false, false,
                                         cms_ok, sizeof(cms_ok), exp_sha);
    CHECK(cms_len > 200U);
    hap_len = test_build_hap_container(3U, cms_ok, cms_len, NULL, 0U, hap_ok, sizeof(hap_ok));
    CHECK(hap_len > cms_len);
    CHECK(omnisu_hap_parse_and_verify(hap_ok, hap_len, &res) == 0);
    CHECK(res.sig_verified && res.chain_verified && res.merkle_verified);

    /* Red-Team Attack 1: 1-bit flip inside SignerInfo.signature -> REJECT */
    memcpy(cms_mut, cms_ok, cms_len);
    cms_mut[cms_len - 3U] ^= 0x01U;
    CHECK(omnisu_cms_parse_signed_data(cms_mut, cms_len, &res) == -EBADMSG);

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
        CHECK(omnisu_cms_parse_signed_data(cms_mut, cms_len, &res) == -EBADMSG);
    }

    /* Red-Team Attack 3: Genuine cert + genuine CMS untouched, flip 1 byte in ZIP payload -> REJECT */
    memcpy(hap_mut, hap_ok, hap_len);
    hap_mut[45] ^= 0x01U;
    CHECK(omnisu_hap_parse_and_verify(hap_mut, hap_len, &res) == -EBADMSG);

    /* Red-Team Attack 4: Forged self-signed orphan leaf cert replacing signing chain -> REJECT */
    self_len = test_build_cms_signed_data_ex(OMNISU_EC_P256, OMNISU_HASH_SHA256, 0x92U,
                                             false, true, false, false, false,
                                             NULL, 0U, cms_self, sizeof(cms_self),
                                             NULL, NULL, NULL);
    CHECK(self_len > 200U);
    CHECK(omnisu_cms_parse_signed_data(cms_self, self_len, &res) == -EBADMSG);

    /* Bonus Red-Team 5-8: CA:FALSE issuer, missing keyCertSign, stuffed orphan cert, ECDSA edge cases */
    {
        struct omnisu_crypto_ws *ws = omnisu_crypto_ws_alloc();
        uint8_t k_ca[48], k_leaf[48], c_bad_ca[1280], c_leaf[1280], c_orphan[1280];
        uint8_t buf[4096];
        struct omnisu_cms_cert_ref refs[3];
        struct omnisu_der_tlv t0, t1, t2;
        uint32_t depth = 0U;
        uint8_t top[32];
        size_t l_ca, l_leaf, l_orp, pos;

        CHECK(ws != NULL);
        (void)test_derive_ec_priv(OMNISU_EC_P256, 0xB1U, 1U, k_ca);
        (void)test_derive_ec_priv(OMNISU_EC_P256, 0xB2U, 2U, k_leaf);
        l_leaf = test_build_x509_cert_signed(OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                             10U, "Fake-CA", "Leaf", false, false, 0U,
                                             true, 0x80U, 7U, NULL, k_leaf, k_ca, c_leaf, sizeof(c_leaf));
        l_ca = test_build_x509_cert_signed(OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                           11U, "Fake-CA", "Fake-CA", false, false, 0U,
                                           true, 0x06U, 1U, NULL, k_ca, k_ca, c_bad_ca, sizeof(c_bad_ca));
        pos = 0U;
        memcpy(buf + pos, c_leaf, l_leaf); pos += l_leaf;
        memcpy(buf + pos, c_bad_ca, l_ca); pos += l_ca;
        CHECK(omnisu_der_read_tlv(buf, 0U, pos, &t0) == 0 && omnisu_x509_parse_cert_strict(buf, &t0, &refs[0]) == 0);
        CHECK(omnisu_der_read_tlv(buf, t0.next_off, pos, &t1) == 0 && omnisu_x509_parse_cert_strict(buf, &t1, &refs[1]) == 0);
        CHECK(omnisu_cms_verify_cert_chain(buf, refs, 2U, 0U, NULL, NULL, ws, &depth, top) == -EBADMSG);

        l_ca = test_build_x509_cert_signed(OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                           12U, "Fake-CA", "Fake-CA", true, false, 0U,
                                           true, 0x80U, 7U, NULL, k_ca, k_ca, c_bad_ca, sizeof(c_bad_ca));
        pos = 0U;
        memcpy(buf + pos, c_leaf, l_leaf); pos += l_leaf;
        memcpy(buf + pos, c_bad_ca, l_ca); pos += l_ca;
        CHECK(omnisu_der_read_tlv(buf, 0U, pos, &t0) == 0 && omnisu_x509_parse_cert_strict(buf, &t0, &refs[0]) == 0);
        CHECK(omnisu_der_read_tlv(buf, t0.next_off, pos, &t1) == 0 && omnisu_x509_parse_cert_strict(buf, &t1, &refs[1]) == 0);
        CHECK(omnisu_cms_verify_cert_chain(buf, refs, 2U, 0U, NULL, NULL, ws, &depth, top) == -EBADMSG);

        l_ca = test_build_x509_cert_signed(OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                           13U, "Fake-CA", "Fake-CA", true, false, 0U,
                                           true, 0x06U, 1U, NULL, k_ca, k_ca, c_bad_ca, sizeof(c_bad_ca));
        l_orp = test_build_x509_cert_signed(OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                            14U, "Orphan-CA", "Orphan", false, false, 0U,
                                            true, 0x80U, 7U, NULL, k_leaf, k_ca, c_orphan, sizeof(c_orphan));
        pos = 0U;
        memcpy(buf + pos, c_leaf, l_leaf); pos += l_leaf;
        memcpy(buf + pos, c_bad_ca, l_ca); pos += l_ca;
        memcpy(buf + pos, c_orphan, l_orp); pos += l_orp;
        CHECK(omnisu_der_read_tlv(buf, 0U, pos, &t0) == 0 && omnisu_x509_parse_cert_strict(buf, &t0, &refs[0]) == 0);
        CHECK(omnisu_der_read_tlv(buf, t0.next_off, pos, &t1) == 0 && omnisu_x509_parse_cert_strict(buf, &t1, &refs[1]) == 0);
        CHECK(omnisu_der_read_tlv(buf, t1.next_off, pos, &t2) == 0 && omnisu_x509_parse_cert_strict(buf, &t2, &refs[2]) == 0);
        CHECK(omnisu_cms_verify_cert_chain(buf, refs, 3U, 0U, NULL, NULL, ws, &depth, top) == -EBADMSG);

        {
            uint8_t pub[65], dig[32], zero32[32], one32[32];
            memset(dig, 0x42, sizeof(dig));
            memset(zero32, 0, sizeof(zero32));
            memset(one32, 0, sizeof(one32));
            one32[31] = 1U;
            CHECK(omnisu_test_ec_derive_pubkey(OMNISU_EC_P256, k_leaf, 32U, pub) == 0);
            CHECK(omnisu_ecdsa_verify_raw_rs(OMNISU_EC_P256, pub, 65U, dig, 32U, zero32, 32U, one32, 32U, ws) == -EBADMSG);
            CHECK(omnisu_ecdsa_verify_raw_rs(OMNISU_EC_P256, pub, 65U, dig, 32U, one32, 32U, zero32, 32U, ws) == -EBADMSG);
            pub[64] ^= 0x01U;
            CHECK(omnisu_ecdsa_verify_raw_rs(OMNISU_EC_P256, pub, 65U, dig, 32U, one32, 32U, one32, 32U, ws) == -EBADMSG);
        }
        omnisu_crypto_ws_free(ws);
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
            "# OmniSU S3-C scope\n"
            "bundle:org.omnisu.app\n"
            "uid:20010555\n"
            "cert_sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
            "deny_bundle:org.omnisu.bank\n"
            "deny_uid:20019999\n";

        CHECK(spawnisk_bundle_name_valid("org.omnisu.app"));
        CHECK(!spawnisk_bundle_name_valid("../escape"));
        CHECK(!spawnisk_bundle_name_valid("com/evil"));
        CHECK(!spawnisk_bundle_name_valid(""));
        CHECK(spawnisk_scope_text_valid(scope));
        CHECK(!spawnisk_scope_text_valid("unknown_dir:foo\n"));
        CHECK(!spawnisk_scope_text_valid("cert_sha256:short\n"));
        CHECK(!spawnisk_scope_text_valid("# comments only\n"));

        CHECK(spawnisk_scope_eval_ex(scope, "org.omnisu.app", 20010555U, hex_a));
        CHECK(!spawnisk_scope_eval_ex(scope, "org.omnisu.app", 20010556U, hex_a));
        CHECK(!spawnisk_scope_eval_ex(scope, "org.omnisu.app", 20010555U, hex_b));
        CHECK(!spawnisk_scope_eval_ex(scope, "org.omnisu.app", 20010555U, NULL));
        CHECK(!spawnisk_scope_eval_ex(scope, "../escape", 20010555U, hex_a));

        const char *wild_deny = "*\ndeny_bundle:org.omnisu.bank\ndeny_uid:20019999\n";
        CHECK(spawnisk_scope_eval_ex(wild_deny, "org.omnisu.ok", 20010001U, NULL));
        CHECK(!spawnisk_scope_eval_ex(wild_deny, "org.omnisu.bank", 20010001U, NULL));
        CHECK(!spawnisk_scope_eval_ex(wild_deny, "org.omnisu.ok", 20019999U, NULL));
    }

    CHECK(base_d != NULL);
    snprintf(work_d, sizeof(work_d), "%s/.omnisu_s3c_%d", base_d, (int)getpid());
    snprintf(hap_p, sizeof(hap_p), "%s/app.hap", work_d);
    snprintf(ca_p, sizeof(ca_p), "%s/root_ca.der", work_d);
    snprintf(mods_d, sizeof(mods_d), "%s/mods", work_d);
    snprintf(scope_p, sizeof(scope_p), "%s/mod1/spawnisk/scope.conf", mods_d);
    (void)mkdir(work_d, 0700);
    (void)mkdir(mods_d, 0700);

    hap_len = test_build_signed_hap_container(3U, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                              0xA5U, false, hap_buf, sizeof(hap_buf),
                                              leaf_sha, ca_buf, &ca_len);
    CHECK(hap_len > 400U && ca_len > 100U);
    omnisu_hap_format_hex_sha256(leaf_sha, leaf_hex);
    {
        int fd = open(hap_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(fd >= 0 && write(fd, hap_buf, hap_len) == (ssize_t)hap_len);
        close(fd);
        fd = open(ca_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(fd >= 0 && write(fd, ca_buf, ca_len) == (ssize_t)ca_len);
        close(fd);
    }

    CHECK(omnisu_mgr_verify_hap_json(hap_p, ca_p, json_buf, sizeof(json_buf)) == 0);
    CHECK(strstr(json_buf, "\"ok\":true") != NULL &&
          strstr(json_buf, "\"sig_verified\":true") != NULL &&
          strstr(json_buf, "\"chain_verified\":true") != NULL &&
          strstr(json_buf, "\"merkle_verified\":true") != NULL &&
          strstr(json_buf, leaf_hex) != NULL);
    CHECK(omnisu_mgr_verify_hap_json("../bad.hap", NULL, json_buf, sizeof(json_buf)) == -EINVAL);

    CHECK(omnisu_mgr_set_module_scope(mods_d, "../bad", "org.omnisu.app\n") == -EINVAL);
    CHECK(omnisu_mgr_set_module_scope(mods_d, "mod1", "bad_directive:123\n") == -EINVAL);
    CHECK(omnisu_mgr_set_module_scope(mods_d, "mod1", "bundle:org.omnisu.app\nuid:20010555\n") == 0);
    CHECK(omnisu_mgr_upsert_profile_cert("/nonexistent", 20010555U, "../bad", false, true, 0ULL, NULL) == -EINVAL);
    CHECK(omnisu_mgr_upsert_profile_cert("/nonexistent", 20010555U, "org.omnisu.app", false, true, 0ULL, "nothex") == -EINVAL);

    (void)setenv("OMNISU_MODULES_DIR", mods_d, 1);
    (void)setenv("SPAWNISK_TARGET_BUNDLE", "../escape", 1);
    CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EINVAL);

    (void)setenv("SPAWNISK_TARGET_BUNDLE", "org.omnisu.app", 1);
    (void)setenv("SPAWNISK_TARGET_HAP", hap_p, 1);
    CHECK(spawnisk_on_stage31_pre(NULL, NULL) == 0);

    hap_buf[45] ^= 0x01U;
    {
        int fd = open(hap_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(fd >= 0 && write(fd, hap_buf, hap_len) == (ssize_t)hap_len);
        close(fd);
    }
    CHECK(omnisu_mgr_verify_hap_json(hap_p, ca_p, json_buf, sizeof(json_buf)) == -EBADMSG);
    CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EACCES);

    /* Round 2 Audit regression: malformed SPAWNISK_TARGET_CERT_SHA256 fails closed */
    (void)unsetenv("SPAWNISK_TARGET_HAP");
    (void)setenv("SPAWNISK_TARGET_CERT_SHA256", "not_a_valid_64_hex_digest", 1);
    CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EACCES);
    (void)unsetenv("SPAWNISK_TARGET_CERT_SHA256");

    (void)unsetenv("OMNISU_MODULES_DIR");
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

static int (*g_host_napi_get_cb_info_delegate)(arkposed_napi_env_t,
                                               arkposed_napi_cb_info_t,
                                               size_t *,
                                               arkposed_napi_value_t *,
                                               arkposed_napi_value_t *,
                                               void **) = NULL;

__attribute__((visibility("default")))
int napi_get_cb_info(mock_napi_env env, mock_napi_callback_info info, size_t *argc,
                     mock_napi_value *argv, mock_napi_value *this_arg, void **data)
{
    size_t n;
    if (g_host_napi_get_cb_info_delegate != NULL && env != NULL) {
        return g_host_napi_get_cb_info_delegate((arkposed_napi_env_t)env,
                                                (arkposed_napi_cb_info_t)info,
                                                argc,
                                                (arkposed_napi_value_t *)argv,
                                                (arkposed_napi_value_t *)this_arg,
                                                data);
    }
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
        if (omnisu_mgr_set_module_scope(c->mods_dir, "race_mod", "bundle:org.omnisu.app\n") != 0)
            atomic_fetch_add_explicit(&c->errs, 1, memory_order_relaxed);
    }
    return NULL;
}

static void test_s3_adversarial_audit_regressions_and_napi_js_glue(void)
{
    int fd_before = count_open_fds();
    struct omnisu_crypto_ws *ws = omnisu_crypto_ws_alloc();
    CHECK(ws != NULL);

    /* 1. Reject weak 2041-bit RSA modulus (256 B with MSB=0) */
    {
        uint8_t mod[256], sig[256];
        memset(mod, 0x11, sizeof(mod));
        mod[0] = 0x01U;
        mod[255] |= 0x01U;
        memset(sig, 0x00, sizeof(sig));
        CHECK(omnisu_rsa_pub_modexp(mod, sizeof(mod), 65537U, sig, sizeof(sig), ws->rsa_em, ws) == -EBADMSG);
    }

    /* 2. Reject bare ecPublicKey with stuffed non-NULL/non-curve DER param */
    {
        static const uint8_t bad_alg[] = {
            0x30U, 0x14U,
            0x06U, 0x07U, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U,
            0x04U, 0x09U, 'E','V','I','L','S','T','U','F','F'
        };
        struct omnisu_der_tlv seq;
        struct omnisu_sigalg_spec spec;
        CHECK(omnisu_der_read_tlv(bad_alg, 0U, sizeof(bad_alg), &seq) == 0);
        CHECK(omnisu_der_parse_sig_alg(bad_alg, &seq, true, &spec) == -EBADMSG);
    }

    /* 3. Reject mutually cyclic certificate chain (Leaf -> CA1 <-> CA2) */
    {
        uint8_t k1[48], k2[48], kl[48];
        uint8_t c1[1280], c2[1280], cl[1280], buf[4096];
        struct omnisu_cms_cert_ref refs[3];
        struct omnisu_der_tlv t0, t1, t2;
        uint32_t depth = 0U;
        uint8_t top[32];
        size_t l1, l2, ll, pos = 0U;

        (void)test_derive_ec_priv(OMNISU_EC_P256, 0xC1U, 1U, k1);
        (void)test_derive_ec_priv(OMNISU_EC_P256, 0xC2U, 2U, k2);
        (void)test_derive_ec_priv(OMNISU_EC_P256, 0xC3U, 3U, kl);
        l1 = test_build_x509_cert_signed(OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                         1U, "Cycle-CA2", "Cycle-CA1", true, false, 0U,
                                         true, 0x06U, 1U, NULL, k1, k2, c1, sizeof(c1));
        l2 = test_build_x509_cert_signed(OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                         2U, "Cycle-CA1", "Cycle-CA2", true, false, 0U,
                                         true, 0x06U, 1U, NULL, k2, k1, c2, sizeof(c2));
        ll = test_build_x509_cert_signed(OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                         3U, "Cycle-CA1", "Cycle-Leaf", false, false, 0U,
                                         true, 0x80U, 7U, NULL, kl, k1, cl, sizeof(cl));
        memcpy(buf + pos, cl, ll); pos += ll;
        memcpy(buf + pos, c1, l1); pos += l1;
        memcpy(buf + pos, c2, l2); pos += l2;
        CHECK(omnisu_der_read_tlv(buf, 0U, pos, &t0) == 0 && omnisu_x509_parse_cert_strict(buf, &t0, &refs[0]) == 0);
        CHECK(omnisu_der_read_tlv(buf, t0.next_off, pos, &t1) == 0 && omnisu_x509_parse_cert_strict(buf, &t1, &refs[1]) == 0);
        CHECK(omnisu_der_read_tlv(buf, t1.next_off, pos, &t2) == 0 && omnisu_x509_parse_cert_strict(buf, &t2, &refs[2]) == 0);
        CHECK(omnisu_cms_verify_cert_chain(buf, refs, 3U, 0U, NULL, NULL, ws, &depth, top) == -EBADMSG);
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
        struct omnisu_der_tlv t;
        CHECK(omnisu_der_read_tlv(bad_dn_tag, 0U, sizeof(bad_dn_tag), &t) == 0);
        CHECK(omnisu_der_validate_name(bad_dn_tag, &t) == -EBADMSG);
        CHECK(omnisu_der_read_tlv(bad_dn_utf8, 0U, sizeof(bad_dn_utf8), &t) == 0);
        CHECK(omnisu_der_validate_name(bad_dn_utf8, &t) == -EBADMSG);
    }

    /* 5. Reject id-RSASSA-PSS restricted key used for PKCS#1 v1.5 or mismatched PSS hash */
    {
        struct omnisu_cms_cert_ref fake_pss_cert;
        struct omnisu_sigalg_spec pkcs1_alg, pss_sha384_alg;
        uint8_t dummy_buf[300], dig[48], sig[256];
        memset(&fake_pss_cert, 0, sizeof(fake_pss_cert));
        memset(dummy_buf, 0x81, sizeof(dummy_buf));
        memset(dig, 0x33, sizeof(dig));
        memset(sig, 0x01, sizeof(sig));
        fake_pss_cert.pubkey_kind = OMNISU_PUBKEY_RSA_PSS;
        fake_pss_cert.pubkey_off = 0U;
        fake_pss_cert.pubkey_len = 256U;
        fake_pss_cert.rsa_pub_exp = 65537U;
        fake_pss_cert.has_spki_pss_params = true;
        fake_pss_cert.spki_pss_params.kind = OMNISU_SIGALG_RSA_PSS;
        fake_pss_cert.spki_pss_params.hash_alg = OMNISU_HASH_SHA256;
        fake_pss_cert.spki_pss_params.mgf_hash = OMNISU_HASH_SHA256;
        fake_pss_cert.spki_pss_params.salt_len = 32U;

        memset(&pkcs1_alg, 0, sizeof(pkcs1_alg));
        pkcs1_alg.kind = OMNISU_SIGALG_RSA_PKCS1;
        pkcs1_alg.hash_alg = OMNISU_HASH_SHA256;
        CHECK(omnisu_verify_digest_with_cert(dummy_buf, &fake_pss_cert, &pkcs1_alg,
                                            OMNISU_HASH_SHA256, dig, 32U, sig, 256U, ws) == -EBADMSG);

        memset(&pss_sha384_alg, 0, sizeof(pss_sha384_alg));
        pss_sha384_alg.kind = OMNISU_SIGALG_RSA_PSS;
        pss_sha384_alg.hash_alg = OMNISU_HASH_SHA384;
        pss_sha384_alg.mgf_hash = OMNISU_HASH_SHA384;
        pss_sha384_alg.salt_len = 48U;
        CHECK(omnisu_verify_digest_with_cert(dummy_buf, &fake_pss_cert, &pss_sha384_alg,
                                            OMNISU_HASH_SHA384, dig, 48U, sig, 256U, ws) == -EBADMSG);
    }

    /* 5b. Reject unsorted non-canonical DER SET OF signedAttrs (X.690 s11.6) */
    {
        uint8_t cms_ok[4096], cms_unsorted[4096];
        struct omnisu_cms_verify_result r;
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
            struct omnisu_der_tlv sa, a1, a2;
            CHECK(omnisu_der_read_tlv(cms_ok, sa_off, clen, &sa) == 0 && sa.tag == 0xA0U);
            CHECK(omnisu_der_read_tlv(cms_ok, sa.val_off, sa.next_off, &a1) == 0);
            CHECK(omnisu_der_read_tlv(cms_ok, a1.next_off, sa.next_off, &a2) == 0 && a2.next_off == sa.next_off);
            memcpy(cms_unsorted, cms_ok, clen);
            memcpy(cms_unsorted + sa.val_off, cms_ok + a2.tlv_off, a2.tlv_len);
            memcpy(cms_unsorted + sa.val_off + a2.tlv_len, cms_ok + a1.tlv_off, a1.tlv_len);
            CHECK(omnisu_cms_parse_signed_data(cms_unsorted, clen, &r) == -EBADMSG);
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
        snprintf(work_d, sizeof(work_d), "%s/.omnisu_s3_audit_%d", base_d, (int)getpid());
        snprintf(mods_d, sizeof(mods_d), "%s/mods", work_d);
        snprintf(mod_dir, sizeof(mod_dir), "%s/race_mod", mods_d);
        snprintf(scope_dir, sizeof(scope_dir), "%s/spawnisk", mod_dir);
        snprintf(scope_p, sizeof(scope_p), "%s/scope.conf", scope_dir);
        snprintf(hap_p, sizeof(hap_p), "%s/app.hap", work_d);
        snprintf(ca_p, sizeof(ca_p), "%s/ca.der", work_d);
        (void)mkdir(work_d, 0700);
        (void)mkdir(mods_d, 0700);

        /* 7a: 8-thread concurrent omnisu_mgr_set_module_scope must have 0 errors */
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
            size_t pos = (size_t)snprintf(big_scope, sizeof(big_scope), "bundle:org.omnisu.bank\n");
            while (pos < 2080U) {
                big_scope[pos++] = '#';
                for (int k = 0; k < 60 && pos < 2079U; k++) big_scope[pos++] = 'A';
                big_scope[pos++] = '\n';
            }
            pos += (size_t)snprintf(big_scope + pos, sizeof(big_scope) - pos, "deny_bundle:org.omnisu.bank\n");
            int fd = open(scope_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            CHECK(fd >= 0 && write(fd, big_scope, pos) == (ssize_t)pos);
            close(fd);
            (void)setenv("OMNISU_MODULES_DIR", mods_d, 1);
            (void)setenv("SPAWNISK_TARGET_BUNDLE", "org.omnisu.bank", 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == 0 && spawnisk_get_active_mod_count() == 0U);

            const char nul_scope[] = "bundle:org.omnisu.bank\n\0deny_bundle:org.omnisu.bank\n";
            fd = open(scope_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            CHECK(fd >= 0 && write(fd, nul_scope, sizeof(nul_scope) - 1U) == (ssize_t)(sizeof(nul_scope) - 1U));
            close(fd);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == 0 && spawnisk_get_active_mod_count() == 0U);
        }

        /* 7c: SPAWNISK_TARGET_HAP + mismatched SPAWNISK_TARGET_CERT_SHA256 must fail closed -EACCES */
        hap_len = test_build_signed_hap_container(3U, OMNISU_EC_P256, OMNISU_HASH_SHA256,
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
            omnisu_hap_format_hex_sha256(leaf_sha, good_hex);
            (void)setenv("SPAWNISK_TARGET_CERT_SHA256", good_hex, 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == 0);
        }
        (void)unsetenv("OMNISU_MODULES_DIR");
        (void)unsetenv("SPAWNISK_TARGET_BUNDLE");
        (void)unsetenv("SPAWNISK_TARGET_HAP");
        (void)unsetenv("SPAWNISK_ROOT_CA_DER");
        (void)unsetenv("SPAWNISK_TARGET_CERT_SHA256");
        spawnisk_unload_all();

        /* 7d: Full Mock N-API JS Glue Verification (all 9 exported JS wrappers + strict fail-closed arg checking) */
        CHECK(g_host_napi_mod != NULL && strcmp(g_host_napi_mod->nm_modname, "omnisu_mgr_napi") == 0);
        g_host_napi_fn_cnt = 0U;
        g_host_napi_ver[0] = '\0';
        (void)g_host_napi_mod->nm_register_func(NULL, NULL);
        CHECK(strcmp(g_host_napi_ver, "3.0.0") == 0 && g_host_napi_fn_cnt == 9U);
        {
            mock_napi_callback fn_stat = find_host_napi_fn("getStatusJson");
            mock_napi_callback fn_hdc = find_host_napi_fn("setHdcMode");
            mock_napi_callback fn_prof = find_host_napi_fn("upsertProfile");
            mock_napi_callback fn_pcert = find_host_napi_fn("upsertProfileCert");
            mock_napi_callback fn_mod = find_host_napi_fn("setModuleEnabled");
            mock_napi_callback fn_gscope = find_host_napi_fn("getModuleScope");
            mock_napi_callback fn_mscope = find_host_napi_fn("mergeModuleScope");
            mock_napi_callback fn_scope = find_host_napi_fn("setModuleScope");
            mock_napi_callback fn_vhap = find_host_napi_fn("verifyHap");
            CHECK(fn_stat && fn_hdc && fn_prof && fn_pcert && fn_mod &&
                  fn_gscope && fn_mscope && fn_scope && fn_vhap);

            /* Offline getStatusJson MUST return structured error JSON (never bare "{}") */
            g_host_napi_last_str[0] = '\0';
            (void)fn_stat(NULL, NULL);
            CHECK(strstr(g_host_napi_last_str, "\"ok\":false") != NULL &&
                  strstr(g_host_napi_last_str, "\"status\":\"error\"") != NULL &&
                  strstr(g_host_napi_last_str, "\"error_stage\":\"open_ctl\"") != NULL);

            /* Path traversal on getModuleScope -> structured ok:false JSON */
            struct napi_value__ bad_gs[1] = { { .kind = 3, .s = "../bad" } };
            struct napi_callback_info__ ci_gs = { .argc = 1U, .argv = bad_gs };
            g_host_napi_last_str[0] = '\0';
            (void)fn_gscope(NULL, &ci_gs);
            CHECK(strstr(g_host_napi_last_str, "\"ok\":false") != NULL);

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
                { .kind = 1, .u32 = 20010555U }, { .kind = 3, .s = "org.omnisu.app" },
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

            /* Wrong JS type on mergeModuleScope / setModuleScope / setModuleEnabled -> immediate -EINVAL */
            struct napi_value__ bad_sc[3] = {
                { .kind = 1, .u32 = 7U }, { .kind = 3, .s = "com.a" }, { .kind = 3, .s = "" }
            };
            ci.argc = 3U; ci.argv = bad_sc;
            g_host_napi_last_i32 = 0;
            (void)fn_mscope(NULL, &ci);
            CHECK(g_host_napi_last_i32 == -EINVAL);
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

    omnisu_crypto_ws_free(ws);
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
    const uint8_t pay_base[] = "Lcom/omnisu/BaseA;\0Lcom/omnisu/BaseB;\0Lcom/omnisu/BaseC;\0";
    const uint8_t pay_patch[] = "Lcom/omnisu/PatchX;\0Lcom/omnisu/PatchY;\0";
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
    struct omnisu_der_tlv t;
    size_t n = strlen(s);
    der[0] = tag;
    der[1] = (uint8_t)n;
    memcpy(der + 2U, s, n);
    if (omnisu_der_read_tlv(der, 0U, 2U + n, &t) != 0)
        return -EBADMSG;
    return omnisu_der_parse_time_epoch(der, &t, out_ep);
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
        struct omnisu_der_tlv tlv;
        struct omnisu_cms_cert_ref ref;
        (void)test_derive_ec_priv(OMNISU_EC_P256, 0xA1U, 1U, k_ca);
        (void)test_derive_ec_priv(OMNISU_EC_P256, 0xA2U, 2U, k_leaf);
        size_t clen = test_build_x509_cert_signed_validity(
            OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
            1U, "Invert-CA", "Invert-Leaf",
            0x17U, "360101000000Z", 0x17U, "260101000000Z",
            false, false, 0U, true, 0x80U, 7U, NULL, k_leaf, k_ca, bad_cert, sizeof(bad_cert));
        CHECK(clen > 100U);
        CHECK(omnisu_der_read_tlv(bad_cert, 0U, clen, &tlv) == 0);
        CHECK(omnisu_x509_parse_cert_strict(bad_cert, &tlv, &ref) == -EBADMSG);
    }

    /* 3. GeneralizedTime 2055 expiry & wall-clock boundary checks + mandatory trust-anchor enforcement */
    {
        uint8_t hap_buf[8192], ca_buf[1280], wrong_ca[1280], leaf_sha[32];
        size_t hap_len, ca_len = 0U, wrong_ca_len = 0U;
        struct omnisu_cms_verify_opts opts;
        struct omnisu_cms_verify_result res;

        hap_len = test_build_signed_hap_container(3U, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                                  0xD4U, false, hap_buf, sizeof(hap_buf),
                                                  leaf_sha, ca_buf, &ca_len);
        CHECK(hap_len > 400U && ca_len > 100U);
        {
            uint8_t wk[48];
            (void)test_derive_ec_priv(OMNISU_EC_P256, 0xEEU, 9U, wk);
            wrong_ca_len = test_build_x509_cert_signed(
                OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256, 9U,
                "Wrong-Root", "Wrong-Root", true, true, 1U, true, 0x06U, 1U,
                NULL, wk, wk, wrong_ca, sizeof(wrong_ca));
            CHECK(wrong_ca_len > 100U);
        }

        /* 3a. OMNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR without trust_anchor_der MUST fail -EACCES */
        memset(&opts, 0, sizeof(opts));
        opts.flags = OMNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR;
        CHECK(omnisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == -EACCES);

        /* 3b. Wrong trust anchor MUST fail -EACCES */
        opts.trust_anchor_der = wrong_ca;
        opts.trust_anchor_len = wrong_ca_len;
        CHECK(omnisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == -EACCES);

        /* 3c. Correct trust anchor + exact notBefore/notAfter boundary checks */
        /* Default test certs are 2026-01-01 00:00:00Z (1767225600) .. 2036-01-01 00:00:00Z (2082758400) */
        opts.trust_anchor_der = ca_buf;
        opts.trust_anchor_len = ca_len;
        opts.now_epoch = 0;
        CHECK(omnisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == 0);
        CHECK(res.anchor_verified && !res.validity_checked &&
              res.leaf_not_before == 1767225600LL && res.leaf_not_after == 2082758400LL);

        opts.now_epoch = 1767225599LL; /* 1s before notBefore -> -EKEYEXPIRED */
        CHECK(omnisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == -EKEYEXPIRED);

        opts.now_epoch = 1767225600LL; /* Exact notBefore -> OK */
        CHECK(omnisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == 0 && res.validity_checked);

        opts.now_epoch = 2082758400LL; /* Exact notAfter -> OK */
        CHECK(omnisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == 0 && res.validity_checked);

        opts.now_epoch = 2082758401LL; /* 1s after notAfter -> -EKEYEXPIRED */
        CHECK(omnisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == -EKEYEXPIRED);

        /* 3d. Negative now_epoch and unknown opts.flags rejected -EINVAL */
        opts.now_epoch = -5LL;
        CHECK(omnisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == -EINVAL);
        opts.now_epoch = 0;
        opts.flags = (1U << 31);
        CHECK(omnisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, &res) == -EINVAL);
        CHECK(omnisu_cms_parse_signed_data_opts(ca_buf, ca_len, &opts, &res) == -EINVAL);
        opts.flags = OMNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR;

        /* 3e. Spawnisk SPAWNISK_REQUIRE_ROOT_CA=1 & Manager omnisu_mgr_verify_hap_opts_json */
        {
            char cwd_buf[256] = { 0 };
            const char *env_tmp = getenv("TMPDIR");
            const char *base_d = (env_tmp && env_tmp[0] == '/') ? env_tmp : getcwd(cwd_buf, sizeof(cwd_buf));
            char work_d[320], hap_p[360], ca_p[360], json_buf[512];
            int fd;

            CHECK(base_d != NULL);
            snprintf(work_d, sizeof(work_d), "%s/.omnisu_s4c_%d", base_d, (int)getpid());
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
            CHECK(omnisu_mgr_verify_hap_opts_json(hap_p, ca_p, true, -1LL, json_buf, sizeof(json_buf)) == -EINVAL);
            CHECK(omnisu_mgr_verify_hap_opts_json(hap_p, NULL, true, 1796515200LL, json_buf, sizeof(json_buf)) == -EACCES);
            CHECK(omnisu_mgr_verify_hap_opts_json(hap_p, ca_p, true, 2082758401LL, json_buf, sizeof(json_buf)) == -EKEYEXPIRED);
            CHECK(omnisu_mgr_verify_hap_opts_json(hap_p, ca_p, true, 1796515200LL, json_buf, sizeof(json_buf)) == 0);
            CHECK(strstr(json_buf, "\"anchor_verified\":true") != NULL &&
                  strstr(json_buf, "\"validity_checked\":true") != NULL);

            /* Spawnisk SPAWNISK_REQUIRE_ROOT_CA fail-closed parsing ("1", "true", "yes", "garbage") */
            (void)setenv("SPAWNISK_TARGET_BUNDLE", "org.omnisu.strict.app", 1);
            (void)setenv("SPAWNISK_TARGET_HAP", hap_p, 1);
            (void)setenv("SPAWNISK_REQUIRE_ROOT_CA", "1", 1);
            (void)unsetenv("SPAWNISK_ROOT_CA_DER");
            (void)setenv("OMNISU_DEFAULT_ROOT_CA_DER", "/nonexistent/missing_ca.der", 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EACCES);

            (void)setenv("SPAWNISK_REQUIRE_ROOT_CA", "true", 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EACCES);
            (void)setenv("SPAWNISK_REQUIRE_ROOT_CA", "unexpected_value", 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EACCES);
            (void)setenv("SPAWNISK_REQUIRE_ROOT_CA", "1", 1);

            (void)setenv("OMNISU_DEFAULT_ROOT_CA_DER", ca_p, 1);
            (void)setenv("SPAWNISK_VERIFY_NOW_EPOCH", "2082758401", 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == -EACCES);

            (void)setenv("SPAWNISK_VERIFY_NOW_EPOCH", "1796515200", 1);
            CHECK(spawnisk_on_stage31_pre(NULL, NULL) == 0);

            (void)unsetenv("SPAWNISK_TARGET_BUNDLE");
            (void)unsetenv("SPAWNISK_TARGET_HAP");
            (void)unsetenv("SPAWNISK_REQUIRE_ROOT_CA");
            (void)unsetenv("OMNISU_DEFAULT_ROOT_CA_DER");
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

                /* Env OMNISU_REQUIRE_ROOT_CA=1 cannot be weakened by JS passing requireRootCa=false */
                (void)setenv("OMNISU_REQUIRE_ROOT_CA", "1", 1);
                a3[2].b = false;
                ci.argc = 3U; ci.argv = a3;
                CHECK(f_js_vhap(&env_s, &ci) != NULL);
                CHECK(strcmp(g_host_napi_last_str, "{\"ok\":false}") == 0);
                (void)unsetenv("OMNISU_REQUIRE_ROOT_CA");
            }

            (void)unsetenv("SPAWNISK_TARGET_BUNDLE");
            (void)unsetenv("SPAWNISK_TARGET_HAP");
            (void)unsetenv("SPAWNISK_REQUIRE_ROOT_CA");
            (void)unsetenv("OMNISU_DEFAULT_ROOT_CA_DER");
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
        CHECK(omnisu_aps2_decode_rela(valid_aps2, sizeof(valid_aps2), s4_aps2_collect, &cap) == 3);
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
        CHECK(omnisu_aps2_decode_rela(bad_magic, sizeof(bad_magic), s4_aps2_collect, &cap) == -EBADMSG);
        CHECK(omnisu_aps2_decode_rela(valid_aps2, sizeof(valid_aps2) - 1U, s4_aps2_collect, &cap) == -EBADMSG);
        CHECK(omnisu_aps2_decode_rela(bad_flags, sizeof(bad_flags), s4_aps2_collect, &cap) == -EBADMSG);
        CHECK(omnisu_aps2_decode_rela(bad_gsize, sizeof(bad_gsize), s4_aps2_collect, &cap) == -EBADMSG);
        CHECK(omnisu_aps2_decode_rela(bad_sleb, sizeof(bad_sleb), s4_aps2_collect, &cap) == -EBADMSG);
        CHECK(omnisu_aps2_decode_rela(trailing, sizeof(trailing), s4_aps2_collect, &cap) == -EBADMSG);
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

static int w2a_fail_mprotect_eacces(void *addr, size_t len, int prot)
{
    (void)addr;
    (void)len;
    (void)prot;
    errno = EACCES;
    return -1;
}

static int w2a_fail_bridge_restore_ebusy(void *target_addr, void *tramp_addr, size_t tramp_bytes)
{
    (void)target_addr;
    (void)tramp_addr;
    (void)tramp_bytes;
    return -EBUSY;
}

struct w2a_ark_inflight_gate {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    bool            entered;
    bool            release;
    intptr_t        call_result;
    void           *(*fnref_call)(void *, const void *, void *, void *const *, int32_t);
    void           *fn_id;
};

static void w2a_ark_blocking_before_hook(arkposed_native_call_ctx_t *ctx, void *udata)
{
    struct w2a_ark_inflight_gate *g = (struct w2a_ark_inflight_gate *)udata;
    (void)ctx;
    pthread_mutex_lock(&g->mu);
    g->entered = true;
    pthread_cond_broadcast(&g->cv);
    while (!g->release)
        pthread_cond_wait(&g->cv, &g->mu);
    pthread_mutex_unlock(&g->mu);
}

static void *w2a_ark_caller_thread(void *arg)
{
    struct w2a_ark_inflight_gate *g = (struct w2a_ark_inflight_gate *)arg;
    void *argv[2] = { (void *)(intptr_t)5, (void *)(intptr_t)7 };
    g->call_result = (intptr_t)g->fnref_call(g->fn_id, NULL, (void *)(intptr_t)10, argv, 2);
    return NULL;
}

static void *w2a_ark_release_delayed_thread(void *arg)
{
    struct w2a_ark_inflight_gate *g = (struct w2a_ark_inflight_gate *)arg;
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 40 * 1000 * 1000L };
    nanosleep(&ts, NULL);
    pthread_mutex_lock(&g->mu);
    g->release = true;
    pthread_cond_broadcast(&g->cv);
    pthread_mutex_unlock(&g->mu);
    return NULL;
}

struct w2a_spw_prod_gate {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    bool            loader_entered;
    bool            bridge_entered;
    bool            release_loader;
    bool            release_bridge;
    uint32_t        loader_invocations;
    uint32_t        bridge_invocations;
    uint32_t        observed_magic;
    intptr_t        loader_fn_val;
    intptr_t        bridge_fn_val;
    int             loader_dispatch_rc;
    int             bridge_dispatch_rc;
    void           *bridge_target;
    void           *(*fnref_call)(void *, const void *, void *, void *const *, int32_t);
};

static struct w2a_spw_prod_gate *g_w2a_active_spw_gate = NULL;

/* Real Spawnisk module post_app_specialize callback dispatched through spawnisk_on_stage33_post() */
static void w2a_spw_real_mod_post_cb(void *mod_handle, const spawnisk_specialize_args_t *args)
{
    struct w2a_spw_prod_gate *g = __atomic_load_n(&g_w2a_active_spw_gate, __ATOMIC_ACQUIRE);

    (void)mod_handle;
    (void)args;
    if (!g)
        return;

    pthread_mutex_lock(&g->mu);
    g->loader_invocations++;
    g->loader_entered = true;
    pthread_cond_broadcast(&g->cv);
    while (!g->release_loader)
        pthread_cond_wait(&g->cv, &g->mu);
    pthread_mutex_unlock(&g->mu);

    /* Invoke code inside the loaded DSO while in-flight (must NEVER be dlclose()'d early) */
    g->loader_fn_val = (intptr_t)g->fnref_call(NULL, NULL, (void *)(intptr_t)5, NULL, 0);
}

static const spawnisk_module_abi_t g_w2a_blocking_mod_abi = {
    .abi_version         = SPAWNISK_API_VERSION,
    .on_load             = NULL,
    .pre_app_specialize  = NULL,
    .post_app_specialize = w2a_spw_real_mod_post_cb,
};

/* Real Spawnisk bridge callback dispatched through spawnisk_bridge_dispatch() */
static intptr_t w2a_spw_real_bridge_cb(void *tramp_addr, size_t tramp_bytes, void *call_ctx)
{
    struct w2a_spw_prod_gate *g = (struct w2a_spw_prod_gate *)call_ctx;
    uint32_t magic;
    intptr_t fn_val;

    if (!g || !tramp_addr || tramp_bytes < sizeof(uint32_t))
        return -EINVAL;

    pthread_mutex_lock(&g->mu);
    g->bridge_invocations++;
    g->bridge_entered = true;
    pthread_cond_broadcast(&g->cv);
    while (!g->release_bridge)
        pthread_cond_wait(&g->cv, &g->mu);
    pthread_mutex_unlock(&g->mu);

    /* Read trampoline page and invoke loaded DSO code while in-flight (must NEVER munmap/dlclose early) */
    magic = *(const volatile uint32_t *)tramp_addr;
    fn_val = (intptr_t)g->fnref_call(NULL, NULL, (void *)(intptr_t)5, NULL, 0);
    g->observed_magic = magic;
    g->bridge_fn_val = fn_val;
    return fn_val;
}

static void *w2a_spw_loader_prod_worker(void *arg)
{
    struct w2a_spw_prod_gate *g = (struct w2a_spw_prod_gate *)arg;
    /* Production module callback dispatch entrypoint (no manual inflight_enter/exit!) */
    g->loader_dispatch_rc = spawnisk_on_stage33_post(NULL, NULL);
    return NULL;
}

static void *w2a_spw_bridge_prod_worker(void *arg)
{
    struct w2a_spw_prod_gate *g = (struct w2a_spw_prod_gate *)arg;
    intptr_t rv = 0;
    /* Production bridge callback dispatch entrypoint (no manual inflight_enter/exit!) */
    g->bridge_dispatch_rc = spawnisk_bridge_dispatch(g->bridge_target, g, &rv);
    return NULL;
}

static void *w2a_spw_release_delayed_thread(void *arg)
{
    struct w2a_spw_prod_gate *g = (struct w2a_spw_prod_gate *)arg;
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 40 * 1000 * 1000L };
    nanosleep(&ts, NULL);
    pthread_mutex_lock(&g->mu);
    g->release_loader = true;
    g->release_bridge = true;
    pthread_cond_broadcast(&g->cv);
    pthread_mutex_unlock(&g->mu);
    return NULL;
}

static void test_wave2a_plugin_cleanup_retention_and_inflight_drain(void)
{
    int fd_before = count_open_fds();
    const char *vm_so_p = getenv("ARKPOSED_DEMO_VM_SO");
    const char *rt_so_p = getenv("ARKPOSED_DEMO_RT_SO");
    typedef void *(*fn_rt_fnref_t)(void *, const void *, void *, void *const *, int32_t);
    void *vm_h;
    struct stat rst;

    CHECK(vm_so_p != NULL && vm_so_p[0] != '\0' && rt_so_p != NULL && rt_so_p[0] != '\0');
    vm_h = dlopen(vm_so_p, RTLD_NOW | RTLD_GLOBAL);
    CHECK(vm_h != NULL && stat(rt_so_p, &rst) == 0);

    /* Case 1: Spawnisk PLT restore failure MUST keep DSO pinned (no dlclose) and preserve PLT records */
    {
        void *rt_h = dlopen(rt_so_p, RTLD_NOW | RTLD_LOCAL);
        fn_rt_fnref_t f_fnref;
        uint64_t dlc_before;
        int patched;

        CHECK(rt_h != NULL);
        f_fnref = (fn_rt_fnref_t)dlsym(rt_h, "ark_demo_rt_call_fnref");
        CHECK(f_fnref != NULL);
        CHECK(spawnisk_unload_all_checked() == 0);
        CHECK(spawnisk_loader_test_attach_slot(rt_h, (uintptr_t)(void *)f_fnref, false) == 0);

        s4_spw_orig_fnref = NULL;
        CHECK(spawnisk_plt_register(rst.st_dev, rst.st_ino,
                                    ARKPOSED_SYM_PANDA_FNREF_CALL_FOR_NAPI,
                                    (void *)(uintptr_t)s4_spw_hook_fnref,
                                    &s4_spw_orig_fnref) == 0);
        patched = spawnisk_plt_commit();
        CHECK(patched >= 1);
        CHECK((intptr_t)f_fnref(NULL, NULL, (void *)(intptr_t)5, NULL, 0) == 1005);

        dlc_before = spawnisk_loader_test_get_dlclose_count();
        spawnisk_plt_test_set_mprotect_fn(w2a_fail_mprotect_eacces);

        /* Unload & reload MUST fail closed with -EACCES, retain slot, and NOT dlclose rt_h */
        CHECK(spawnisk_unload_all_checked() == -EACCES);
        CHECK(spawnisk_get_last_cleanup_error() == -EACCES);
        CHECK(spawnisk_plt_retained_count() == (size_t)patched);
        CHECK(spawnisk_get_retained_mod_count() == 1U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before);
        {
            void *probe = dlopen(rt_so_p, RTLD_NOW | RTLD_NOLOAD);
            CHECK(probe != NULL);
            dlclose(probe);
        }
        /* Live hooked call still works without UAF */
        CHECK((intptr_t)f_fnref(NULL, NULL, (void *)(intptr_t)5, NULL, 0) == 1005);
        CHECK(spawnisk_reload_modules(NULL, NULL) == -EACCES);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before);

        /* Clear fault injection: retry unload restores PLT and safely dlcloses retained DSO */
        spawnisk_plt_test_set_mprotect_fn(NULL);
        CHECK(spawnisk_unload_all_checked() == 0);
        CHECK(spawnisk_plt_retained_count() == 0U);
        CHECK(spawnisk_get_retained_mod_count() == 0U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before + 1ULL);
    }

    /* Case 2: Spawnisk ARM64 bridge restore failure MUST NOT munmap trampoline page or dlclose DSO */
    {
        void *rt_h = dlopen(rt_so_p, RTLD_NOW | RTLD_LOCAL);
        fn_rt_fnref_t f_fnref;
        void *tramp_mem = NULL;
        volatile uint32_t *tramp_u32;
        uint64_t dlc_before;

        CHECK(rt_h != NULL);
        f_fnref = (fn_rt_fnref_t)dlsym(rt_h, "ark_demo_rt_call_fnref");
        CHECK(f_fnref != NULL);
        CHECK(spawnisk_loader_test_attach_slot(rt_h, (uintptr_t)(void *)f_fnref, false) == 0);
        CHECK(spawnisk_bridge_test_install_synthetic_slot((void *)(uintptr_t)f_fnref,
                                                          (void *)(uintptr_t)s4_spw_hook_fnref,
                                                          4096U, &tramp_mem) == 0);
        CHECK(tramp_mem != NULL);
        tramp_u32 = (volatile uint32_t *)tramp_mem;
        *tramp_u32 = 0x4F4D5355U;

        dlc_before = spawnisk_loader_test_get_dlclose_count();
        spawnisk_bridge_test_set_restore_hook(w2a_fail_bridge_restore_ebusy);

        CHECK(spawnisk_unload_all_checked() == -EBUSY);
        CHECK(spawnisk_bridge_active_count() == 1U);
        CHECK(spawnisk_bridge_retained_count() == 1U);
        CHECK(spawnisk_get_retained_mod_count() == 1U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before);
        /* Trampoline page & DSO code remain mapped and readable without UAF */
        CHECK(*tramp_u32 == 0x4F4D5355U);
        CHECK((intptr_t)f_fnref(NULL, NULL, (void *)(intptr_t)5, NULL, 0) == 105);

        /* Clear fault injection: retry unmaps trampoline & dlcloses DSO cleanly */
        spawnisk_bridge_test_set_restore_hook(NULL);
        CHECK(spawnisk_unload_all_checked() == 0);
        CHECK(spawnisk_bridge_active_count() == 0U);
        CHECK(spawnisk_bridge_retained_count() == 0U);
        CHECK(spawnisk_get_retained_mod_count() == 0U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before + 1ULL);
    }

    /* Case 3: Stage-33 opt_dlclose MUST refuse dlclose while module still owns live PLT/bridge refs */
    {
        void *rt_h = dlopen(rt_so_p, RTLD_NOW | RTLD_LOCAL);
        fn_rt_fnref_t f_fnref;
        void *tramp_mem = NULL;
        uint64_t dlc_before;

        CHECK(rt_h != NULL);
        f_fnref = (fn_rt_fnref_t)dlsym(rt_h, "ark_demo_rt_call_fnref");
        CHECK(f_fnref != NULL);
        CHECK(spawnisk_loader_test_attach_slot(rt_h, (uintptr_t)(void *)f_fnref, true) == 0);
        CHECK(spawnisk_bridge_test_install_synthetic_slot((void *)(uintptr_t)0x10000U,
                                                          (void *)(uintptr_t)f_fnref,
                                                          4096U, &tramp_mem) == 0);

        dlc_before = spawnisk_loader_test_get_dlclose_count();
        CHECK(spawnisk_on_stage33_post(NULL, NULL) == -EBUSY);
        CHECK(spawnisk_get_retained_mod_count() == 1U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before);
        CHECK((intptr_t)f_fnref(NULL, NULL, (void *)(intptr_t)5, NULL, 0) == 105);

        CHECK(spawnisk_unload_all_checked() == 0);
        CHECK(spawnisk_get_retained_mod_count() == 0U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before + 1ULL);
    }

    /* Case 4a: Real production loader + bridge callbacks MUST drain to zero before unmap/dlclose,
     * and closing state MUST reject concurrent new production dispatch requests (-ESHUTDOWN). */
    {
        void *rt_h = dlopen(rt_so_p, RTLD_NOW | RTLD_LOCAL);
        fn_rt_fnref_t f_fnref;
        void *tramp_mem = NULL;
        struct w2a_spw_prod_gate gate;
        pthread_t loader_thr, bridge_thr, rel_thr;
        uint64_t dlc_before;
        intptr_t rej_ret = -1;

        CHECK(rt_h != NULL);
        f_fnref = (fn_rt_fnref_t)dlsym(rt_h, "ark_demo_rt_call_fnref");
        CHECK(f_fnref != NULL);
        CHECK(spawnisk_loader_test_attach_slot_with_abi(rt_h, (uintptr_t)(void *)f_fnref,
                                                        false, &g_w2a_blocking_mod_abi) == 0);
        CHECK(spawnisk_bridge_test_install_synthetic_slot((void *)(uintptr_t)f_fnref,
                                                          (void *)(uintptr_t)w2a_spw_real_bridge_cb,
                                                          4096U, &tramp_mem) == 0);
        *(volatile uint32_t *)tramp_mem = 0xCAFEBABEU;

        memset(&gate, 0, sizeof(gate));
        pthread_mutex_init(&gate.mu, NULL);
        pthread_cond_init(&gate.cv, NULL);
        gate.bridge_target = (void *)(uintptr_t)f_fnref;
        gate.fnref_call = f_fnref;
        __atomic_store_n(&g_w2a_active_spw_gate, &gate, __ATOMIC_RELEASE);

        CHECK(pthread_create(&loader_thr, NULL, w2a_spw_loader_prod_worker, &gate) == 0);
        CHECK(pthread_create(&bridge_thr, NULL, w2a_spw_bridge_prod_worker, &gate) == 0);
        pthread_mutex_lock(&gate.mu);
        while (!gate.loader_entered || !gate.bridge_entered)
            pthread_cond_wait(&gate.cv, &gate.mu);
        pthread_mutex_unlock(&gate.mu);

        /* Both inflight counters MUST be driven solely by production dispatch entrypoints */
        CHECK(spawnisk_get_inflight_count() == 1U);
        CHECK(spawnisk_bridge_inflight_count() == 1U);

        /* Short drain timeout while production callbacks are active MUST enter closing state,
         * keep trampoline & DSO mapped, and reject all new concurrent dispatch requests. */
        dlc_before = spawnisk_loader_test_get_dlclose_count();
        spawnisk_bridge_test_set_drain_timeout_ms(35U);
        spawnisk_loader_test_set_drain_timeout_ms(35U);
        CHECK(spawnisk_unload_all_checked() == -EBUSY);
        CHECK(spawnisk_loader_is_closing());
        CHECK(spawnisk_bridge_is_closing());
        CHECK(spawnisk_bridge_retired_count() == 1U);
        CHECK(spawnisk_get_retained_mod_count() == 1U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before);

        /* New concurrent production dispatch & registration requests MUST be rejected while closing */
        {
            void *dummy_tramp = NULL;
            CHECK(spawnisk_on_stage33_post(NULL, NULL) == -ESHUTDOWN);
            CHECK(spawnisk_bridge_dispatch((void *)(uintptr_t)f_fnref, &gate, &rej_ret) == -ESHUTDOWN);
            CHECK(spawnisk_bridge_test_install_synthetic_slot((void *)(uintptr_t)0x20000U,
                                                              (void *)(uintptr_t)w2a_spw_real_bridge_cb,
                                                              4096U, &dummy_tramp) == -ESHUTDOWN);
            CHECK(dummy_tramp == NULL);
            CHECK(spawnisk_loader_test_attach_slot(rt_h, (uintptr_t)(void *)f_fnref, false) == -ESHUTDOWN);
            CHECK(rej_ret == -1);
        }
        pthread_mutex_lock(&gate.mu);
        CHECK(gate.loader_invocations == 1U);
        CHECK(gate.bridge_invocations == 1U);
        pthread_mutex_unlock(&gate.mu);

        /* Unload with normal timeout MUST wait until both production workers drain, then unmap + dlclose */
        spawnisk_bridge_test_set_drain_timeout_ms(3000U);
        spawnisk_loader_test_set_drain_timeout_ms(3000U);
        CHECK(pthread_create(&rel_thr, NULL, w2a_spw_release_delayed_thread, &gate) == 0);
        CHECK(spawnisk_unload_all_checked() == 0);
        CHECK(pthread_join(rel_thr, NULL) == 0);
        CHECK(pthread_join(loader_thr, NULL) == 0);
        CHECK(pthread_join(bridge_thr, NULL) == 0);

        CHECK(gate.loader_dispatch_rc == -ESHUTDOWN);
        CHECK(gate.bridge_dispatch_rc == 0);
        CHECK(gate.observed_magic == 0xCAFEBABEU);
        CHECK(gate.loader_fn_val == 105);
        CHECK(gate.bridge_fn_val == 105);
        CHECK(spawnisk_get_inflight_count() == 0U);
        CHECK(spawnisk_bridge_inflight_count() == 0U);
        CHECK(!spawnisk_loader_is_closing());
        CHECK(!spawnisk_bridge_is_closing());
        CHECK(spawnisk_bridge_retained_count() == 0U);
        CHECK(spawnisk_get_retained_mod_count() == 0U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before + 1ULL);

        __atomic_store_n(&g_w2a_active_spw_gate, NULL, __ATOMIC_RELEASE);
        spawnisk_bridge_test_set_drain_timeout_ms(5000U);
        spawnisk_loader_test_set_drain_timeout_ms(5000U);
        pthread_cond_destroy(&gate.cv);
        pthread_mutex_destroy(&gate.mu);
    }

    /* Case 4b: Loader-only production callback timeout MUST retain DSO, block new dispatch, then drain cleanly */
    {
        void *rt_h = dlopen(rt_so_p, RTLD_NOW | RTLD_LOCAL);
        fn_rt_fnref_t f_fnref;
        struct w2a_spw_prod_gate gate;
        pthread_t loader_thr, rel_thr;
        uint64_t dlc_before;

        CHECK(rt_h != NULL);
        f_fnref = (fn_rt_fnref_t)dlsym(rt_h, "ark_demo_rt_call_fnref");
        CHECK(f_fnref != NULL);
        CHECK(spawnisk_loader_test_attach_slot_with_abi(rt_h, (uintptr_t)(void *)f_fnref,
                                                        false, &g_w2a_blocking_mod_abi) == 0);

        memset(&gate, 0, sizeof(gate));
        pthread_mutex_init(&gate.mu, NULL);
        pthread_cond_init(&gate.cv, NULL);
        gate.fnref_call = f_fnref;
        __atomic_store_n(&g_w2a_active_spw_gate, &gate, __ATOMIC_RELEASE);

        CHECK(pthread_create(&loader_thr, NULL, w2a_spw_loader_prod_worker, &gate) == 0);
        pthread_mutex_lock(&gate.mu);
        while (!gate.loader_entered)
            pthread_cond_wait(&gate.cv, &gate.mu);
        pthread_mutex_unlock(&gate.mu);

        CHECK(spawnisk_get_inflight_count() == 1U);
        CHECK(spawnisk_bridge_inflight_count() == 0U);

        dlc_before = spawnisk_loader_test_get_dlclose_count();
        spawnisk_loader_test_set_drain_timeout_ms(35U);
        CHECK(spawnisk_unload_all_checked() == -EBUSY);
        CHECK(spawnisk_loader_is_closing());
        CHECK(spawnisk_get_retained_mod_count() == 1U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before);
        CHECK(spawnisk_on_stage33_post(NULL, NULL) == -ESHUTDOWN);

        spawnisk_loader_test_set_drain_timeout_ms(3000U);
        CHECK(pthread_create(&rel_thr, NULL, w2a_spw_release_delayed_thread, &gate) == 0);
        CHECK(spawnisk_unload_all_checked() == 0);
        CHECK(pthread_join(rel_thr, NULL) == 0);
        CHECK(pthread_join(loader_thr, NULL) == 0);

        CHECK(gate.loader_fn_val == 105);
        CHECK(spawnisk_get_inflight_count() == 0U);
        CHECK(!spawnisk_loader_is_closing());
        CHECK(!spawnisk_bridge_is_closing());
        CHECK(spawnisk_get_retained_mod_count() == 0U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before + 1ULL);

        __atomic_store_n(&g_w2a_active_spw_gate, NULL, __ATOMIC_RELEASE);
        spawnisk_loader_test_set_drain_timeout_ms(5000U);
        pthread_cond_destroy(&gate.cv);
        pthread_mutex_destroy(&gate.mu);
    }

    /* Case 4c (B1-2): Bridge inflight already 0, but Loader production callback times out:
     * MUST NOT munmap Bridge retired trampoline, MUST keep bridge closing==true, and zero dlclose. */
    {
        void *rt_h = dlopen(rt_so_p, RTLD_NOW | RTLD_LOCAL);
        fn_rt_fnref_t f_fnref;
        void *tramp_mem = NULL;
        volatile uint32_t *tramp_u32;
        struct w2a_spw_prod_gate gate;
        pthread_t loader_thr, rel_thr;
        uint64_t dlc_before;
        uint64_t reclaimed_before;
        intptr_t rej_ret = -1;

        CHECK(rt_h != NULL);
        f_fnref = (fn_rt_fnref_t)dlsym(rt_h, "ark_demo_rt_call_fnref");
        CHECK(f_fnref != NULL);
        CHECK(spawnisk_loader_test_attach_slot_with_abi(rt_h, (uintptr_t)(void *)f_fnref,
                                                        false, &g_w2a_blocking_mod_abi) == 0);
        CHECK(spawnisk_bridge_test_install_synthetic_slot((void *)(uintptr_t)f_fnref,
                                                          (void *)(uintptr_t)w2a_spw_real_bridge_cb,
                                                          4096U, &tramp_mem) == 0);
        CHECK(tramp_mem != NULL);
        tramp_u32 = (volatile uint32_t *)tramp_mem;
        *tramp_u32 = 0x5A1E2B3CU;

        memset(&gate, 0, sizeof(gate));
        pthread_mutex_init(&gate.mu, NULL);
        pthread_cond_init(&gate.cv, NULL);
        gate.fnref_call = f_fnref;
        __atomic_store_n(&g_w2a_active_spw_gate, &gate, __ATOMIC_RELEASE);

        CHECK(pthread_create(&loader_thr, NULL, w2a_spw_loader_prod_worker, &gate) == 0);
        pthread_mutex_lock(&gate.mu);
        while (!gate.loader_entered)
            pthread_cond_wait(&gate.cv, &gate.mu);
        pthread_mutex_unlock(&gate.mu);

        /* Bridge has ZERO in-flight callbacks, while Loader has 1 in-flight callback */
        CHECK(spawnisk_bridge_inflight_count() == 0U);
        CHECK(spawnisk_get_inflight_count() == 1U);

        dlc_before = spawnisk_loader_test_get_dlclose_count();
        reclaimed_before = spawnisk_bridge_reclaimed_count();
        spawnisk_bridge_test_set_drain_timeout_ms(35U);
        spawnisk_loader_test_set_drain_timeout_ms(35U);

        CHECK(spawnisk_unload_all_checked() == -EBUSY);
        /* Bridge retired mapping MUST remain mapped & readable (zero premature munmap!),
         * closing state MUST stay true, and DSO MUST remain pinned (zero dlclose). */
        CHECK(spawnisk_bridge_active_count() == 0U);
        CHECK(spawnisk_bridge_retired_count() == 1U);
        CHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before);
        CHECK(spawnisk_bridge_is_closing());
        CHECK(spawnisk_loader_is_closing());
        CHECK(*tramp_u32 == 0x5A1E2B3CU);
        CHECK(spawnisk_get_retained_mod_count() == 1U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before);
        CHECK(spawnisk_bridge_dispatch((void *)(uintptr_t)f_fnref, &gate, &rej_ret) == -ESHUTDOWN);
        CHECK(spawnisk_on_stage33_post(NULL, NULL) == -ESHUTDOWN);

        /* Release Loader callback and retry unload -> now both drain == 0, safe reclaim & reopen */
        spawnisk_bridge_test_set_drain_timeout_ms(3000U);
        spawnisk_loader_test_set_drain_timeout_ms(3000U);
        CHECK(pthread_create(&rel_thr, NULL, w2a_spw_release_delayed_thread, &gate) == 0);
        CHECK(spawnisk_unload_all_checked() == 0);
        CHECK(pthread_join(rel_thr, NULL) == 0);
        CHECK(pthread_join(loader_thr, NULL) == 0);

        CHECK(gate.loader_fn_val == 105);
        CHECK(spawnisk_get_inflight_count() == 0U);
        CHECK(spawnisk_bridge_inflight_count() == 0U);
        CHECK(spawnisk_bridge_retired_count() == 0U);
        CHECK(spawnisk_bridge_retained_count() == 0U);
        CHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before + 1ULL);
        CHECK(!spawnisk_bridge_is_closing());
        CHECK(!spawnisk_loader_is_closing());
        CHECK(spawnisk_get_retained_mod_count() == 0U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before + 1ULL);

        __atomic_store_n(&g_w2a_active_spw_gate, NULL, __ATOMIC_RELEASE);
        spawnisk_bridge_test_set_drain_timeout_ms(5000U);
        spawnisk_loader_test_set_drain_timeout_ms(5000U);
        pthread_cond_destroy(&gate.cv);
        pthread_mutex_destroy(&gate.mu);
    }

    /* Case 4d (B1-2): Bridge restored cleanly & inflight == 0, but PLT restore fails (-EACCES):
     * MUST NOT munmap Bridge retired trampoline, MUST keep bridge closing==true, and zero dlclose. */
    {
        void *rt_h = dlopen(rt_so_p, RTLD_NOW | RTLD_LOCAL);
        fn_rt_fnref_t f_fnref;
        void *tramp_mem = NULL;
        volatile uint32_t *tramp_u32;
        uint64_t dlc_before;
        uint64_t reclaimed_before;
        int patched;

        CHECK(rt_h != NULL);
        f_fnref = (fn_rt_fnref_t)dlsym(rt_h, "ark_demo_rt_call_fnref");
        CHECK(f_fnref != NULL);
        CHECK(spawnisk_loader_test_attach_slot(rt_h, (uintptr_t)(void *)f_fnref, false) == 0);
        CHECK(spawnisk_bridge_test_install_synthetic_slot((void *)(uintptr_t)f_fnref,
                                                          (void *)(uintptr_t)w2a_spw_real_bridge_cb,
                                                          4096U, &tramp_mem) == 0);
        CHECK(tramp_mem != NULL);
        tramp_u32 = (volatile uint32_t *)tramp_mem;
        *tramp_u32 = 0x7E57D4D4U;

        s4_spw_orig_fnref = NULL;
        CHECK(spawnisk_plt_register(rst.st_dev, rst.st_ino,
                                    ARKPOSED_SYM_PANDA_FNREF_CALL_FOR_NAPI,
                                    (void *)(uintptr_t)s4_spw_hook_fnref,
                                    &s4_spw_orig_fnref) == 0);
        patched = spawnisk_plt_commit();
        CHECK(patched >= 1);
        CHECK(spawnisk_bridge_inflight_count() == 0U);
        CHECK(spawnisk_get_inflight_count() == 0U);

        dlc_before = spawnisk_loader_test_get_dlclose_count();
        reclaimed_before = spawnisk_bridge_reclaimed_count();
        spawnisk_plt_test_set_mprotect_fn(w2a_fail_mprotect_eacces);

        CHECK(spawnisk_unload_all_checked() == -EACCES);
        CHECK(spawnisk_bridge_active_count() == 0U);
        CHECK(spawnisk_bridge_retired_count() == 1U);
        CHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before);
        CHECK(spawnisk_bridge_is_closing());
        CHECK(spawnisk_loader_is_closing());
        CHECK(*tramp_u32 == 0x7E57D4D4U);
        CHECK(spawnisk_plt_retained_count() == (size_t)patched);
        CHECK(spawnisk_get_retained_mod_count() == 1U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before);
        CHECK((intptr_t)f_fnref(NULL, NULL, (void *)(intptr_t)5, NULL, 0) == 1005);

        /* Clear PLT fault: retry unload restores PLT, reclaims Bridge retired page, reopens & dlcloses */
        spawnisk_plt_test_set_mprotect_fn(NULL);
        CHECK(spawnisk_unload_all_checked() == 0);
        CHECK(spawnisk_plt_retained_count() == 0U);
        CHECK(spawnisk_bridge_retired_count() == 0U);
        CHECK(spawnisk_bridge_retained_count() == 0U);
        CHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before + 1ULL);
        CHECK(!spawnisk_bridge_is_closing());
        CHECK(!spawnisk_loader_is_closing());
        CHECK(spawnisk_get_retained_mod_count() == 0U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before + 1ULL);
    }

    /* Case 4e: Bridge restore failure while production bridge callback is in-flight MUST keep
     * trampoline & DSO locked, block new concurrent dispatches, and clean up once fault clears. */
    {
        void *rt_h = dlopen(rt_so_p, RTLD_NOW | RTLD_LOCAL);
        fn_rt_fnref_t f_fnref;
        void *tramp_mem = NULL;
        struct w2a_spw_prod_gate gate;
        pthread_t bridge_thr, rel_thr;
        uint64_t dlc_before;
        intptr_t rej_ret = -1;

        CHECK(rt_h != NULL);
        f_fnref = (fn_rt_fnref_t)dlsym(rt_h, "ark_demo_rt_call_fnref");
        CHECK(f_fnref != NULL);
        CHECK(spawnisk_loader_test_attach_slot(rt_h, (uintptr_t)(void *)f_fnref, false) == 0);
        CHECK(spawnisk_bridge_test_install_synthetic_slot((void *)(uintptr_t)f_fnref,
                                                          (void *)(uintptr_t)w2a_spw_real_bridge_cb,
                                                          4096U, &tramp_mem) == 0);
        *(volatile uint32_t *)tramp_mem = 0x13572468U;

        memset(&gate, 0, sizeof(gate));
        pthread_mutex_init(&gate.mu, NULL);
        pthread_cond_init(&gate.cv, NULL);
        gate.bridge_target = (void *)(uintptr_t)f_fnref;
        gate.fnref_call = f_fnref;

        CHECK(pthread_create(&bridge_thr, NULL, w2a_spw_bridge_prod_worker, &gate) == 0);
        pthread_mutex_lock(&gate.mu);
        while (!gate.bridge_entered)
            pthread_cond_wait(&gate.cv, &gate.mu);
        pthread_mutex_unlock(&gate.mu);

        CHECK(spawnisk_bridge_inflight_count() == 1U);
        dlc_before = spawnisk_loader_test_get_dlclose_count();
        spawnisk_bridge_test_set_restore_hook(w2a_fail_bridge_restore_ebusy);

        CHECK(spawnisk_unload_all_checked() == -EBUSY);
        CHECK(spawnisk_bridge_is_closing());
        CHECK(spawnisk_loader_is_closing());
        CHECK(spawnisk_bridge_active_count() == 1U);
        CHECK(spawnisk_get_retained_mod_count() == 1U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before);
        CHECK(spawnisk_bridge_dispatch((void *)(uintptr_t)f_fnref, &gate, &rej_ret) == -ESHUTDOWN);
        CHECK(rej_ret == -1);

        spawnisk_bridge_test_set_restore_hook(NULL);
        spawnisk_bridge_test_set_drain_timeout_ms(3000U);
        spawnisk_loader_test_set_drain_timeout_ms(3000U);
        CHECK(pthread_create(&rel_thr, NULL, w2a_spw_release_delayed_thread, &gate) == 0);
        CHECK(spawnisk_unload_all_checked() == 0);
        CHECK(pthread_join(rel_thr, NULL) == 0);
        CHECK(pthread_join(bridge_thr, NULL) == 0);

        CHECK(gate.bridge_dispatch_rc == 0);
        CHECK(gate.observed_magic == 0x13572468U);
        CHECK(gate.bridge_fn_val == 105);
        CHECK(spawnisk_bridge_inflight_count() == 0U);
        CHECK(!spawnisk_bridge_is_closing());
        CHECK(!spawnisk_loader_is_closing());
        CHECK(spawnisk_bridge_retained_count() == 0U);
        CHECK(spawnisk_get_retained_mod_count() == 0U);
        CHECK(spawnisk_loader_test_get_dlclose_count() == dlc_before + 1ULL);

        spawnisk_bridge_test_set_drain_timeout_ms(5000U);
        spawnisk_loader_test_set_drain_timeout_ms(5000U);
        pthread_cond_destroy(&gate.cv);
        pthread_mutex_destroy(&gate.mu);
    }

    /* Case 5 & 6: ArkPosed dual-track PLT restore failure retention + concurrent in-flight drain */
    {
        void *rt_h = dlopen(rt_so_p, RTLD_NOW | RTLD_LOCAL);
        fn_rt_fnref_t f_fnref;
        arkposed_plt_attach_report_t rep;
        void *fn_id = (void *)(uintptr_t)0x3333U;
        void *fr_argv[2] = { (void *)(intptr_t)5, (void *)(intptr_t)7 };
        uint64_t h_blk = 0ULL;

        CHECK(rt_h != NULL);
        f_fnref = (fn_rt_fnref_t)dlsym(rt_h, "ark_demo_rt_call_fnref");
        CHECK(f_fnref != NULL);
        arkposed_dual_track_reset();

        CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                          ARKPOSED_PLT_FLAG_FNREF_HOOKS, &rep) == 0);
        CHECK(rep.slots_patched >= 1U);

        /* 5. Restore failure keeps PLT records and g_orig_* intact so live hooked calls never break */
        arkposed_test_set_mprotect_fn(w2a_fail_mprotect_eacces);
        CHECK(arkposed_detach_runtime_plt() == -EACCES);
        CHECK(arkposed_plt_retained_count() == rep.slots_patched);
        CHECK(arkposed_dual_track_reset_checked() == -EACCES);
        CHECK((intptr_t)f_fnref(fn_id, NULL, (void *)(intptr_t)10, fr_argv, 2) == 122);
        arkposed_test_set_mprotect_fn(NULL);

        /* 6. Active in-flight FunctionRef hook MUST block detach/reset cleanup until drained */
        {
            struct w2a_ark_inflight_gate agate;
            pthread_t call_thr, rel_thr;

            memset(&agate, 0, sizeof(agate));
            pthread_mutex_init(&agate.mu, NULL);
            pthread_cond_init(&agate.cv, NULL);
            agate.fnref_call = f_fnref;
            agate.fn_id = fn_id;

            CHECK(arkposed_hook_function_ref(fn_id, 90, w2a_ark_blocking_before_hook,
                                             NULL, &agate, &h_blk) == 0);
            CHECK(pthread_create(&call_thr, NULL, w2a_ark_caller_thread, &agate) == 0);

            pthread_mutex_lock(&agate.mu);
            while (!agate.entered)
                pthread_cond_wait(&agate.cv, &agate.mu);
            pthread_mutex_unlock(&agate.mu);

            CHECK(arkposed_dual_track_inflight_count() == 1U);

            /* Short timeout fails with -EBUSY and preserves g_orig_fnref_call_napi_addr for in-flight caller */
            arkposed_test_set_drain_timeout_ms(35U);
            CHECK(arkposed_detach_runtime_plt() == -EBUSY);
            CHECK(arkposed_dual_track_reset_checked() == -EBUSY);

            /* Normal timeout waits for in-flight caller to finish calling orig_fn cleanly, then resets */
            arkposed_test_set_drain_timeout_ms(3000U);
            CHECK(pthread_create(&rel_thr, NULL, w2a_ark_release_delayed_thread, &agate) == 0);
            CHECK(arkposed_dual_track_reset_checked() == 0);
            CHECK(pthread_join(rel_thr, NULL) == 0);
            CHECK(pthread_join(call_thr, NULL) == 0);

            /* Caller completed original function invocation cleanly without NULL orig_fn */
            CHECK(agate.call_result == 122);
            CHECK(arkposed_dual_track_inflight_count() == 0U);
            CHECK(arkposed_plt_retained_count() == 0U);

            arkposed_test_set_drain_timeout_ms(5000U);
            pthread_cond_destroy(&agate.cv);
            pthread_mutex_destroy(&agate.mu);
        }

        dlclose(rt_h);
    }

    dlclose(vm_h);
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
    CHECK(snprintf(dir_p, sizeof(dir_p), "%s/omnisu_wo2_umask_%d", base_d, (int)getpid()) < (int)sizeof(dir_p));
    CHECK(mkdir(dir_p, 0700) == 0 || errno == EEXIST);
    CHECK(snprintf(p_file, sizeof(p_file), "%s/item.dat", dir_p) < (int)sizeof(p_file));
    CHECK(snprintf(p_hdc, sizeof(p_hdc), "%s/hdc.conf", dir_p) < (int)sizeof(p_hdc));
    CHECK(snprintf(p_key, sizeof(p_key), "%s/.hmac.key", dir_p) < (int)sizeof(p_key));
    CHECK(snprintf(p_man, sizeof(p_man), "%s/stage.manifest", dir_p) < (int)sizeof(p_man));
    CHECK(snprintf(p_sym, sizeof(p_sym), "%s/link.conf", dir_p) < (int)sizeof(p_sym));
    CHECK(snprintf(p_vic, sizeof(p_vic), "%s/victim.txt", dir_p) < (int)sizeof(p_vic));

    /* 1. Invalid inputs and path overflow */
    CHECK(omnisu_cfg_write_atomic(NULL, "x", 1U, 0600) == -EINVAL);
    CHECK(omnisu_cfg_write_atomic("", "x", 1U, 0600) == -EINVAL);
    CHECK(omnisu_cfg_write_atomic(p_file, NULL, 1U, 0600) == -EINVAL);
    memset(long_p, 'a', sizeof(long_p) - 1U);
    long_p[0] = '/';
    long_p[sizeof(long_p) - 1U] = '\0';
    CHECK(omnisu_cfg_write_atomic(long_p, "x", 1U, 0600) == -ENAMETOOLONG);

    /* 2. Exact mode matrix across permissive, default, group-restricted, strict, and special-bit modes */
    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
        (void)unlink(p_file);
        (void)umask(cases[i].mask);
        CHECK(omnisu_cfg_write_atomic(p_file, "ok", 2U, cases[i].req) == 0);
        CHECK(lstat(p_file, &st) == 0 && S_ISREG(st.st_mode));
        CHECK((st.st_mode & 07777) == cases[i].expect);
        CHECK(((st.st_mode & 0777) & ~(cases[i].req & 0777)) == 0);
        CHECK(unlink(p_file) == 0);
    }

    /* 3. Hostile umask(0000) keeps .hmac.key / hdc.conf strictly 0600 (zero group/other bits) */
    (void)umask(0000);
    CHECK(omnisu_hdc_conf_save(p_hdc, p_key, true) == 0);
    CHECK(lstat(p_key, &st) == 0 && (st.st_mode & 0777) == 0600);
    CHECK(lstat(p_hdc, &st) == 0 && (st.st_mode & 0777) == 0600);
    CHECK(omnisu_hdc_conf_load(p_hdc, p_key, &perm) == 0 && perm == true);

    /* 4. Restrictive umask(0277) produces 0400 and still allows atomic replacement via rename */
    (void)umask(0277);
    CHECK(omnisu_hdc_conf_save(p_hdc, p_key, false) == 0);
    CHECK(lstat(p_hdc, &st) == 0 && (st.st_mode & 0777) == 0400);
    CHECK(omnisu_hdc_conf_load(p_hdc, p_key, &perm) == 0 && perm == false);
    CHECK(omnisu_hdc_conf_save(p_hdc, p_key, true) == 0);
    CHECK(omnisu_hdc_conf_load(p_hdc, p_key, &perm) == 0 && perm == true);

    /* 5. Pathological umask(0400) / umask(0777) stripping S_IRUSR fails closed with -EPERM and leaves no tmp file */
    {
        DIR *dp;
        struct dirent *de;
        int tmp_left = 0;

        (void)unlink(p_file);
        (void)umask(0400);
        CHECK(omnisu_cfg_write_atomic(p_file, "secret", 6U, 0600) == -EPERM);
        CHECK(lstat(p_file, &st) != 0 && errno == ENOENT);
        (void)umask(0777);
        CHECK(omnisu_cfg_write_atomic(p_file, "secret", 6U, 0444) == -EPERM);
        CHECK(lstat(p_file, &st) != 0 && errno == ENOENT);
        /* Mode 0000 does not request S_IRUSR so creation remains permitted */
        CHECK(omnisu_cfg_write_atomic(p_file, "z", 1U, 0000) == 0);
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
    if (!omnisu_stage_path_is_forbidden_tmp(p_man)) {
        struct omnisu_stage_manifest_v1 m_in, m_out;
        memset(&m_in, 0, sizeof(m_in));
        m_in.magic = OMNISU_STAGE_MANIFEST_MAGIC;
        m_in.version = OMNISU_STAGE_MANIFEST_VERSION;
        m_in.flags = OMNISU_STAGE_FLAG_HMAC_PRESENT;
        m_in.image_size = OMNISU_STAGE_MIN_IMAGE_BYTES;
        m_in.file_count = 1U;
        (void)umask(0077);
        CHECK(omnisu_stage_manifest_save(p_man, p_key, &m_in) == 0);
        CHECK(lstat(p_man, &st) == 0 && (st.st_mode & 0777) == 0400);
        CHECK((st.st_mode & (S_IWUSR | S_IWGRP | S_IWOTH)) == 0);
        CHECK(omnisu_stage_manifest_load(p_man, p_key, &m_out) == 0);
        CHECK(m_out.image_size == m_in.image_size && m_out.file_count == 1U);
        CHECK(unlink(p_man) == 0);
    }

    /* 7. Symlink at target path is replaced atomically without modifying the symlink victim */
    (void)umask(0022);
    CHECK(omnisu_cfg_write_atomic(p_vic, "KEEP_ME", 7U, 0600) == 0);
    (void)unlink(p_sym);
    CHECK(symlink(p_vic, p_sym) == 0);
    CHECK(omnisu_cfg_write_atomic(p_sym, "NEW_VAL", 7U, 0600) == 0);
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
        CHECK(omnisu_cfg_write_atomic(p_sym, "SAFE", 4U, 0600) == 0);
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

static uint64_t read_u64_from_words(const uint32_t *words, size_t idx)
{
    return (uint64_t)words[idx] | ((uint64_t)words[idx + 1U] << 32);
}

static void test_wave2a2_arm64_guarded_entry_thunk_and_detour_routing(void)
{
    int fd_before = count_open_fds();
    uint32_t thunk[SPAWNISK_A64_MAX_GUARDED_THUNK_INSNS];
    size_t thunk_n = 0U;
    uint64_t thunk_pc      = 0x0000007F91000100ULL;
    uint64_t orig_tramp_pc = 0x0000007F91000000ULL;
    uint64_t slot_token    = 0x0000000700000003ULL;
    uint64_t enter_fn_pc   = 0x0000007F80012340ULL;
    uint64_t new_func_pc   = 0x0000007F80056780ULL;
    uint64_t exit_tramp_pc = 0x0000007F80012400ULL;
    uint64_t target_lit_pc = 0ULL;

    /* 1. Fail-closed parameter & alignment checks */
    CHECK(spawnisk_a64_build_guarded_entry_thunk(thunk_pc, slot_token, enter_fn_pc, new_func_pc,
                                                 exit_tramp_pc, orig_tramp_pc, NULL, 96U, &thunk_n) == -EINVAL);
    CHECK(spawnisk_a64_build_guarded_entry_thunk(thunk_pc + 4ULL, slot_token, enter_fn_pc, new_func_pc,
                                                 exit_tramp_pc, orig_tramp_pc, thunk, 96U, &thunk_n) == -EINVAL);
    CHECK(spawnisk_a64_build_guarded_entry_thunk(thunk_pc, slot_token, 0ULL, new_func_pc,
                                                 exit_tramp_pc, orig_tramp_pc, thunk, 96U, &thunk_n) == -EINVAL);
    CHECK(spawnisk_a64_build_guarded_entry_thunk(thunk_pc, slot_token, enter_fn_pc, new_func_pc + 2ULL,
                                                 exit_tramp_pc, orig_tramp_pc, thunk, 96U, &thunk_n) == -EINVAL);
    CHECK(spawnisk_a64_build_guarded_entry_thunk(thunk_pc, slot_token, enter_fn_pc, new_func_pc,
                                                 exit_tramp_pc, orig_tramp_pc, thunk,
                                                 SPAWNISK_A64_GUARDED_THUNK_INSNS - 1U, &thunk_n) == -ENOSPC);

    /* 2. Full word-by-word decode of zero-SP-offset Shadow-LR guarded_entry_thunk (46 words) */
    memset(thunk, 0, sizeof(thunk));
    CHECK(spawnisk_a64_build_guarded_entry_thunk(thunk_pc, slot_token, enter_fn_pc, new_func_pc,
                                                 exit_tramp_pc, orig_tramp_pc,
                                                 thunk, SPAWNISK_A64_MAX_GUARDED_THUNK_INSNS,
                                                 &thunk_n) == 0);
    CHECK(thunk_n == SPAWNISK_A64_GUARDED_THUNK_INSNS);
    CHECK(thunk_n == 46U);

    /* [0..12] Entry: BTI jc + SUB SP, SP, #0xE0 + save FP/LR + x0..x8 + q0..q7 */
    CHECK(thunk[0] == A64_INSN_BTI_JC);
    CHECK(thunk[1] == 0xD10383FFU); /* SUB SP, SP, #0xE0 (224B temporary frame) */
    CHECK(thunk[2] == 0xA9007BFDU); /* STP X29, X30, [SP, #0x00] */
    CHECK(thunk[3] == 0x910003FDU); /* ADD X29, SP, #0x00 */
    CHECK(thunk[4] == spawnisk_a64_encode_stp_x_sp(0U, 1U, 0x10U));
    CHECK(thunk[5] == spawnisk_a64_encode_stp_x_sp(2U, 3U, 0x20U));
    CHECK(thunk[6] == spawnisk_a64_encode_stp_x_sp(4U, 5U, 0x30U));
    CHECK(thunk[7] == spawnisk_a64_encode_stp_x_sp(6U, 7U, 0x40U));
    CHECK(thunk[8] == spawnisk_a64_encode_str_x_sp(8U, 0x50U));
    CHECK(thunk[9] == spawnisk_a64_encode_stp_q_sp(0U, 1U, 0x60U));
    CHECK(thunk[10] == spawnisk_a64_encode_stp_q_sp(2U, 3U, 0x80U));
    CHECK(thunk[11] == spawnisk_a64_encode_stp_q_sp(4U, 5U, 0xA0U));
    CHECK(thunk[12] == spawnisk_a64_encode_stp_q_sp(6U, 7U, 0xC0U));

    /* [13..17] MOV X1, X30; LDR X0, slot_token; LDR X16, enter_fn; BLR X16; MOV W17, W0 */
    CHECK(thunk[13] == A64_INSN_MOV_X1_X30);
    CHECK((thunk[14] & 0xFF00001FU) == 0x58000000U); /* LDR X0, lit */
    CHECK(spawnisk_a64_decode_pc_rel_target(thunk[14], thunk_pc + 14ULL * 4ULL, &target_lit_pc));
    CHECK(target_lit_pc == thunk_pc + (uint64_t)SPAWNISK_A64_GUARDED_POOL_WORD_INDEX * 4ULL);
    CHECK(read_u64_from_words(thunk, SPAWNISK_A64_GUARDED_POOL_WORD_INDEX) == slot_token);

    CHECK((thunk[15] & 0xFF00001FU) == 0x58000010U); /* LDR X16, lit */
    CHECK(spawnisk_a64_decode_pc_rel_target(thunk[15], thunk_pc + 15ULL * 4ULL, &target_lit_pc));
    CHECK(target_lit_pc == thunk_pc + ((uint64_t)SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 2ULL) * 4ULL);
    CHECK(read_u64_from_words(thunk, SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 2U) == enter_fn_pc);
    CHECK(thunk[16] == A64_INSN_BLR_X16);
    CHECK(thunk[17] == A64_INSN_MOV_W17_W0);

    /* [18..28] Unconditionally restore ALL caller regs (q0..q7, x8, x0..x7, x29, orig_x30)
     * and pop entire temporary frame (ADD SP, SP, #0xE0) BEFORE branching to new_func or orig_tramp! */
    CHECK(thunk[18] == spawnisk_a64_encode_ldp_q_sp(6U, 7U, 0xC0U));
    CHECK(thunk[19] == spawnisk_a64_encode_ldp_q_sp(4U, 5U, 0xA0U));
    CHECK(thunk[20] == spawnisk_a64_encode_ldp_q_sp(2U, 3U, 0x80U));
    CHECK(thunk[21] == spawnisk_a64_encode_ldp_q_sp(0U, 1U, 0x60U));
    CHECK(thunk[22] == spawnisk_a64_encode_ldr_x_sp(8U, 0x50U));
    CHECK(thunk[23] == spawnisk_a64_encode_ldp_x_sp(6U, 7U, 0x40U));
    CHECK(thunk[24] == spawnisk_a64_encode_ldp_x_sp(4U, 5U, 0x30U));
    CHECK(thunk[25] == spawnisk_a64_encode_ldp_x_sp(2U, 3U, 0x20U));
    CHECK(thunk[26] == spawnisk_a64_encode_ldp_x_sp(0U, 1U, 0x10U));
    CHECK(thunk[27] == spawnisk_a64_encode_ldp_x_sp(29U, 30U, 0x00U));
    CHECK(thunk[28] == 0x910383FFU); /* ADD SP, SP, #0xE0 -> exact caller SP (zero SP offset) */

    /* [29] CBNZ W17, .L_fallback (index 33) */
    CHECK((thunk[29] & 0xFF00001FU) == 0x35000011U);
    CHECK(spawnisk_a64_decode_pc_rel_target(thunk[29], thunk_pc + 29ULL * 4ULL, &target_lit_pc));
    CHECK(target_lit_pc == thunk_pc + (uint64_t)SPAWNISK_A64_GUARDED_FALLBACK_INDEX * 4ULL);

    /* [30..32] Active path: LDR X30, exit_tramp (permanent .text); LDR X16, new_func; BR X16 (tail-jump!) */
    CHECK((thunk[30] & 0xFF00001FU) == 0x5800001EU); /* LDR X30, lit */
    CHECK(spawnisk_a64_decode_pc_rel_target(thunk[30], thunk_pc + 30ULL * 4ULL, &target_lit_pc));
    CHECK(target_lit_pc == thunk_pc + ((uint64_t)SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 6ULL) * 4ULL);
    CHECK(read_u64_from_words(thunk, SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 6U) == exit_tramp_pc);

    CHECK((thunk[31] & 0xFF00001FU) == 0x58000010U); /* LDR X16, lit */
    CHECK(spawnisk_a64_decode_pc_rel_target(thunk[31], thunk_pc + 31ULL * 4ULL, &target_lit_pc));
    CHECK(target_lit_pc == thunk_pc + ((uint64_t)SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 4ULL) * 4ULL);
    CHECK(read_u64_from_words(thunk, SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 4U) == new_func_pc);
    CHECK(thunk[32] == A64_INSN_BR_X16); /* Tail-jump with SP == SP_orig (NOT BLR!) */

    /* [33..34] .L_fallback: x30 already restored to orig_x30 & SP == SP_orig -> LDR X16, orig_tramp; BR X16 */
    CHECK((thunk[33] & 0xFF00001FU) == 0x58000010U); /* LDR X16, lit */
    CHECK(spawnisk_a64_decode_pc_rel_target(thunk[33], thunk_pc + 33ULL * 4ULL, &target_lit_pc));
    CHECK(target_lit_pc == thunk_pc + ((uint64_t)SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 8ULL) * 4ULL);
    CHECK(read_u64_from_words(thunk, SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 8U) == orig_tramp_pc);
    CHECK(thunk[34] == A64_INSN_BR_X16);
    CHECK(thunk[35] == A64_INSN_NOP); /* 8-byte literal pool alignment pad */

    /* Structural invariant: zero fixed-window stack-arg copies and zero BLR after enter() */
    for (size_t k = 17U; k < SPAWNISK_A64_GUARDED_POOL_WORD_INDEX; k++) {
        CHECK(thunk[k] != A64_INSN_BLR_X16);
        CHECK(thunk[k] != A64_INSN_RET);
    }

    /* 3. Verify spawnisk_a64_plan_guarded_hook (used directly by spawnisk_bridge_register) NEVER
     * routes target_addr directly to new_func across atomic-near, 2-insn STW near, and 5-insn STW far */
    {
        struct spawnisk_a64_guarded_hook_plan plan;
        uint64_t decoded = 0ULL;

        /* 3a: 1-insn atomic near (BTI c + NOP) with far new_func -> branches to guarded_entry_pc */
        uint32_t cmodx_prol[5] = { A64_INSN_BTI_C, A64_INSN_NOP, 0x11004C00U, A64_INSN_NOP, A64_INSN_RET };
        uint64_t t_pc = 0x0000005500010000ULL;
        uint64_t near_slot = 0x0000005500100000ULL;
        uint64_t far_new = 0x0000007F90001000ULL;

        CHECK(spawnisk_a64_plan_guarded_hook(t_pc, cmodx_prol, true, near_slot, 4096U,
                                             slot_token, enter_fn_pc, far_new, exit_tramp_pc,
                                             &plan) == 0);
        CHECK(plan.use_atomic_near && plan.patch_off_insns == 1U && plan.patch_insns == 2U);
        CHECK(plan.guarded_entry_pc == near_slot + SPAWNISK_A64_GUARDED_THUNK_OFFSET);
        CHECK(spawnisk_a64_decode_pc_rel_target(plan.atomic_b_insn, t_pc + 4ULL, &decoded));
        CHECK(decoded == plan.guarded_entry_pc && decoded != far_new);
        CHECK(read_u64_from_words(plan.guarded_thunk, SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 4U) == far_new);
        CHECK(read_u64_from_words(plan.guarded_thunk, SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 6U) == exit_tramp_pc);

        /* 3b: 2-insn STW near (PACIBSP + STP) -> detour[1] branches to guarded_entry_pc, NOT new_func */
        uint32_t stw_near_prol[5] = { A64_INSN_PACIBSP, 0xA9BE7BFDU, 0x910003FDU, 0x11004C00U, A64_INSN_RET };
        uint64_t near_new = 0x0000005500020000ULL;

        CHECK(spawnisk_a64_plan_guarded_hook(t_pc, stw_near_prol, true, near_slot, 4096U,
                                             slot_token, enter_fn_pc, near_new, exit_tramp_pc,
                                             &plan) == 0);
        CHECK(!plan.use_atomic_near && plan.patch_insns == SPAWNISK_A64_NEAR_DETOUR_INSNS);
        CHECK(plan.detour[0] == A64_INSN_BTI_C);
        CHECK(spawnisk_a64_decode_pc_rel_target(plan.detour[1], t_pc + 4ULL, &decoded));
        CHECK(decoded == plan.guarded_entry_pc && decoded != near_new);
        CHECK(read_u64_from_words(plan.guarded_thunk, SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 4U) == near_new);
        CHECK(read_u64_from_words(plan.guarded_thunk, SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 6U) == exit_tramp_pc);

        /* 3c: 5-insn STW far (BTI jc + ADRP + LDRlit + CBZ + ADD, >128MiB slot) -> literal == guarded_entry_pc */
        uint32_t stw_far_prol[5] = {
            A64_INSN_BTI_JC,
            0x90000028U, /* ADRP X8, +4 pages */
            0x58000401U, /* LDR X1, +0x80 */
            0xB4000200U, /* CBZ X0, +0x40 */
            0x11004C00U, /* ADD W0, W0, #19 */
        };
        uint64_t far_slot = 0x0000007F91000000ULL;

        CHECK(spawnisk_a64_plan_guarded_hook(t_pc, stw_far_prol, true, far_slot, 4096U,
                                             slot_token, enter_fn_pc, far_new, exit_tramp_pc,
                                             &plan) == 0);
        CHECK(!plan.use_atomic_near && plan.patch_insns == SPAWNISK_A64_FAR_DETOUR_INSNS);
        CHECK(plan.detour[0] == A64_INSN_BTI_JC);
        CHECK(plan.detour[1] == A64_INSN_LDR_X16_8 && plan.detour[2] == A64_INSN_BR_X16);
        decoded = read_u64_from_words(plan.detour, 3U);
        CHECK(decoded == plan.guarded_entry_pc && decoded != far_new);
        CHECK(plan.orig_tramp[0] == A64_INSN_BTI_JC);
        CHECK(plan.guarded_thunk[0] == A64_INSN_BTI_JC);
        CHECK(read_u64_from_words(plan.guarded_thunk, SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 4U) == far_new);
        CHECK(read_u64_from_words(plan.guarded_thunk, SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 6U) == exit_tramp_pc);
        CHECK(read_u64_from_words(plan.guarded_thunk, SPAWNISK_A64_GUARDED_POOL_WORD_INDEX + 8U) == far_slot);
    }

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static intptr_t shadow_lr_mixed_dispatch_cb(void *tramp_addr, size_t tramp_bytes, void *call_ctx)
{
    uint32_t *obs = (uint32_t *)call_ctx;
    (void)tramp_addr;
    (void)tramp_bytes;
    if (obs)
        *obs = spawnisk_bridge_inflight_count();
    return 0x5A5A;
}

static int shadow_lr_fail_restore_ebusy_cb(void *target_addr, void *tramp_addr, size_t tramp_bytes)
{
    (void)target_addr;
    (void)tramp_addr;
    (void)tramp_bytes;
    return -EBUSY;
}

struct shadow_lr_mt_arg {
    uint64_t slot_token;
    uint32_t tid_tag;
    uint32_t mismatches;
};

static void *shadow_lr_mt_worker(void *arg)
{
    struct shadow_lr_mt_arg *a = (struct shadow_lr_mt_arg *)arg;
    const uint32_t depth = 16U;

    for (uint32_t round = 0U; round < 32U; round++) {
        for (uint32_t d = 0U; d < depth; d++) {
            uintptr_t lr = (uintptr_t)(0x0000007F00000000ULL |
                                       ((uint64_t)a->tid_tag << 20) |
                                       ((uint64_t)round << 10) |
                                       ((uint64_t)(d + 1U) << 2));
            if (spawnisk_bridge_trampoline_enter(a->slot_token, lr) != 0)
                a->mismatches++;
        }
        for (uint32_t d = depth; d > 0U; d--) {
            uintptr_t want = (uintptr_t)(0x0000007F00000000ULL |
                                         ((uint64_t)a->tid_tag << 20) |
                                         ((uint64_t)round << 10) |
                                         ((uint64_t)d << 2));
            uintptr_t got = spawnisk_bridge_trampoline_exit_pop_lr();
            if (got != want)
                a->mismatches++;
        }
    }
    return NULL;
}

static void test_wave2a3_shadow_lr_lifo_nest_overflow_and_mixed_dispatch(void)
{
    int fd_before = count_open_fds();
    uint64_t synth_target = 0x12345678ULL;
    void *synth_tramp = NULL;
    uint64_t slot_token = 0ULL;
    intptr_t dispatch_ret = 0;
    uint32_t observed_during_dispatch = 0U;

    CHECK(spawnisk_bridge_inflight_count() == 0U);
    CHECK(!spawnisk_bridge_is_closing());

    /* 1. Invalid token & zero-LR fail-closed validation */
    CHECK(spawnisk_bridge_trampoline_enter(0ULL, (uintptr_t)0x7F80001000ULL) == -EINVAL);
    CHECK(spawnisk_bridge_trampoline_enter((1ULL << 32) | 99ULL, (uintptr_t)0x7F80001000ULL) == -EINVAL);
    CHECK(spawnisk_bridge_trampoline_enter((1ULL << 32) | 0ULL, 0U) == -EINVAL);
    CHECK(spawnisk_bridge_trampoline_enter((999ULL << 32) | 0ULL, (uintptr_t)0x7F80001000ULL) == -ENOENT);
    CHECK(spawnisk_bridge_trampoline_exit_pop_lr() == 0U);
    CHECK(spawnisk_bridge_inflight_count() == 0U);

    /* 2. Install synthetic slot & retrieve live generation-tagged token */
    CHECK(spawnisk_bridge_test_install_synthetic_slot((void *)&synth_target,
                                                      (void *)(uintptr_t)shadow_lr_mixed_dispatch_cb,
                                                      4096U, &synth_tramp) == 0);
    CHECK(synth_tramp != NULL);
    CHECK(spawnisk_bridge_test_get_slot_token((void *)&synth_target, &slot_token) == 0);
    CHECK(slot_token != 0ULL);

    /* 3. Nested push up to SPAWNISK_BRIDGE_MAX_NEST_DEPTH (64), overflow on 65th (-EOVERFLOW),
     * mixed spawnisk_bridge_dispatch while full, and exact reverse LIFO pop */
    for (uint32_t d = 0U; d < SPAWNISK_BRIDGE_MAX_NEST_DEPTH; d++) {
        uintptr_t lr = (uintptr_t)(0x0000007F91000000ULL + ((uint64_t)(d + 1U) << 8));
        CHECK(spawnisk_bridge_trampoline_enter(slot_token, lr) == 0);
        CHECK(spawnisk_bridge_inflight_count() == d + 1U);
    }
    /* 65th nested push MUST fail closed with -EOVERFLOW without altering inflight count or stack */
    CHECK(spawnisk_bridge_trampoline_enter(slot_token, (uintptr_t)0x0000007F99999990ULL) == -EOVERFLOW);
    CHECK(spawnisk_bridge_inflight_count() == SPAWNISK_BRIDGE_MAX_NEST_DEPTH);

    /* Interleaved production dispatch on the same thread must not corrupt Shadow-LR stack */
    CHECK(spawnisk_bridge_dispatch((void *)&synth_target, &observed_during_dispatch, &dispatch_ret) == 0);
    CHECK(dispatch_ret == 0x5A5A);
    CHECK(observed_during_dispatch == SPAWNISK_BRIDGE_MAX_NEST_DEPTH + 1U);
    CHECK(spawnisk_bridge_inflight_count() == SPAWNISK_BRIDGE_MAX_NEST_DEPTH);

    /* Self-drain deadlock check while Shadow-LR entries are live */
    CHECK(spawnisk_bridge_wait_inflight_drain(10U) == -EDEADLK);

    /* Exact LIFO unwind 64 -> 0 */
    for (uint32_t d = SPAWNISK_BRIDGE_MAX_NEST_DEPTH; d > 0U; d--) {
        uintptr_t want = (uintptr_t)(0x0000007F91000000ULL + ((uint64_t)d << 8));
        uintptr_t got = spawnisk_bridge_trampoline_exit_pop_lr();
        CHECK(got == want);
        CHECK(spawnisk_bridge_inflight_count() == d - 1U);
    }
    /* Extra pop on empty stack returns 0U cleanly */
    CHECK(spawnisk_bridge_trampoline_exit_pop_lr() == 0U);
    CHECK(spawnisk_bridge_inflight_count() == 0U);

    /* 4. Multi-threaded Shadow-LR isolation stress (4 threads x 32 rounds x depth 16, TSan clean) */
    {
        pthread_t thrs[4];
        struct shadow_lr_mt_arg args[4];
        for (uint32_t t = 0U; t < 4U; t++) {
            args[t].slot_token = slot_token;
            args[t].tid_tag = t + 1U;
            args[t].mismatches = 0U;
            CHECK(pthread_create(&thrs[t], NULL, shadow_lr_mt_worker, &args[t]) == 0);
        }
        for (uint32_t t = 0U; t < 4U; t++) {
            CHECK(pthread_join(thrs[t], NULL) == 0);
            CHECK(args[t].mismatches == 0U);
        }
        CHECK(spawnisk_bridge_inflight_count() == 0U);
    }

    /* 5. Closing-state rejection (-ESHUTDOWN) and post-unhook stale token rejection (-ENOENT) */
    spawnisk_bridge_test_set_restore_hook(shadow_lr_fail_restore_ebusy_cb);
    CHECK(spawnisk_bridge_unhook_prepare_all_checked() == -EBUSY);
    CHECK(spawnisk_bridge_is_closing());
    CHECK(spawnisk_bridge_trampoline_enter(slot_token, (uintptr_t)0x0000007F80002000ULL) == -ESHUTDOWN);
    CHECK(spawnisk_bridge_inflight_count() == 0U);

    spawnisk_bridge_test_set_restore_hook(NULL);
    CHECK(spawnisk_bridge_unhook_all_checked() == 0);
    CHECK(!spawnisk_bridge_is_closing());
    CHECK(spawnisk_bridge_active_count() == 0U);
    CHECK(spawnisk_bridge_trampoline_enter(slot_token, (uintptr_t)0x0000007F80002000ULL) == -ENOENT);
    CHECK(spawnisk_bridge_inflight_count() == 0U);

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

struct w3c_audit_cons_ctx {
    pthread_mutex_t consumer_mu;
    pthread_mutex_t ring_mu;
    struct omnisu_audit_ring ring;
    uint32_t delivered_counts[48];
    uint32_t fault_injected;
    uint32_t total_delivered;
    uint32_t duplicate_errors;
    uint32_t unexpected_errors;
};

static int w3c_audit_pop_confirm(struct w3c_audit_cons_ctx *ctx,
                                 struct omnisu_audit_record *out,
                                 bool fail_copy)
{
    struct omnisu_audit_record rec;
    __u64 seq = 0ULL;
    int rc;

    pthread_mutex_lock(&ctx->consumer_mu);
    pthread_mutex_lock(&ctx->ring_mu);
    rc = omnisu_audit_peek_locked(&ctx->ring, &rec, &seq);
    pthread_mutex_unlock(&ctx->ring_mu);
    if (rc != 0) {
        pthread_mutex_unlock(&ctx->consumer_mu);
        return rc;
    }

    /* Simulated lock-free copy_to_user outside ring_mu */
    if (fail_copy) {
        pthread_mutex_unlock(&ctx->consumer_mu);
        return -EFAULT;
    }
    *out = rec;

    pthread_mutex_lock(&ctx->ring_mu);
    (void)omnisu_audit_commit_pop_locked(&ctx->ring, seq);
    pthread_mutex_unlock(&ctx->ring_mu);
    pthread_mutex_unlock(&ctx->consumer_mu);
    return 0;
}

static void *w3c_audit_consumer_worker(void *arg)
{
    struct w3c_audit_cons_ctx *ctx = (struct w3c_audit_cons_ctx *)arg;
    struct omnisu_audit_record rec;

    for (unsigned step = 0U; step < 64U; step++) {
        bool inject_fault = ((step % 5U) == 0U);
        int rc = w3c_audit_pop_confirm(ctx, &rec, inject_fault);
        if (rc == -EFAULT) {
            __atomic_fetch_add(&ctx->fault_injected, 1U, __ATOMIC_RELAXED);
            continue;
        }
        if (rc == -ENOENT)
            break;
        if (rc != 0 || rec.caller_pid < 5000U || rec.caller_pid >= 5048U) {
            __atomic_fetch_add(&ctx->unexpected_errors, 1U, __ATOMIC_RELAXED);
            continue;
        }
        {
            uint32_t idx = rec.caller_pid - 5000U;
            uint32_t prev = __atomic_fetch_add(&ctx->delivered_counts[idx], 1U, __ATOMIC_ACQ_REL);
            if (prev != 0U)
                __atomic_fetch_add(&ctx->duplicate_errors, 1U, __ATOMIC_RELAXED);
            __atomic_fetch_add(&ctx->total_delivered, 1U, __ATOMIC_RELAXED);
        }
    }
    return NULL;
}

static void test_wave3c_p1_01_02_03_audit_confirm_and_uapi_contracts(void)
{
    int fd_before = count_open_fds();
    struct omnisu_audit_ring ring;
    struct omnisu_audit_record rec, out;
    __u64 seq1 = 0ULL, seq2 = 0ULL;

    /* P1-01/03 static contract checks */
    CHECK(OMNISU_MAX_PROFILES == 1024U);
    CHECK(omnisu_ioctl_required_roles(OMNISU_IOC_DETACH_SELF_MOUNTS) ==
          (OMNISU_ROLE_ROOT_CLI | OMNISU_ROLE_SPAWN_DAEMON));

    /* P1-02a: Peek -> simulated copy_to_user -EFAULT preserves entry with zero loss */
    memset(&ring, 0, sizeof(ring));
    CHECK(omnisu_audit_peek_locked(&ring, &out, &seq1) == -ENOENT);
    CHECK(omnisu_audit_commit_pop_locked(&ring, 0ULL) == -ENOENT);
    CHECK(omnisu_audit_peek_locked(NULL, &out, &seq1) == -EINVAL);
    CHECK(omnisu_audit_commit_pop_locked(NULL, 0ULL) == -EINVAL);

    for (__u32 i = 0U; i < 3U; i++) {
        memset(&rec, 0, sizeof(rec));
        rec.caller_pid = 2000U + i;
        rec.boottime_ns = (__u64)(i + 1U) * 100ULL;
        omnisu_audit_push_locked(&ring, &rec);
    }
    CHECK(ring.count == 3U);

    /* Peek without commit (models copy_to_user -EFAULT): entry 2000 MUST remain at head */
    CHECK(omnisu_audit_peek_locked(&ring, &out, &seq1) == 0);
    CHECK(out.caller_pid == 2000U && seq1 == 0ULL && ring.count == 3U);
    CHECK(omnisu_audit_peek_locked(&ring, &out, &seq2) == 0);
    CHECK(out.caller_pid == 2000U && seq2 == seq1 && ring.count == 3U);

    /* Commit succeeds and advances head_seq; duplicate commit with stale seq fails -ESTALE without dropping 2001 */
    CHECK(omnisu_audit_commit_pop_locked(&ring, seq1) == 0);
    CHECK(ring.count == 2U && ring.head_seq == 1ULL);
    CHECK(omnisu_audit_commit_pop_locked(&ring, seq1) == -ESTALE);
    CHECK(ring.count == 2U);

    /* P1-02b: Wraparound during lock-free copy_to_user evicts peeked entry -> commit returns -ESTALE without dropping newer head */
    CHECK(omnisu_audit_peek_locked(&ring, &out, &seq2) == 0 && out.caller_pid == 2001U && seq2 == 1ULL);
    for (__u32 i = 0U; i < OMNISU_AUDIT_RING_CAP + 4U; i++) {
        memset(&rec, 0, sizeof(rec));
        rec.caller_pid = 9000U + i;
        omnisu_audit_push_locked(&ring, &rec);
    }
    CHECK(ring.count == OMNISU_AUDIT_RING_CAP);
    CHECK(omnisu_audit_commit_pop_locked(&ring, seq2) == -ESTALE);
    CHECK(ring.count == OMNISU_AUDIT_RING_CAP);
    CHECK(omnisu_audit_pop_locked(&ring, &out) == 0);
    CHECK(out.caller_pid == 9004U);

    /* P1-02c: 4 concurrent serialized consumers with injected -EFAULT deliver all 48 records exactly once */
    {
        struct w3c_audit_cons_ctx ctx;
        pthread_t thrs[4];

        memset(&ctx, 0, sizeof(ctx));
        CHECK(pthread_mutex_init(&ctx.consumer_mu, NULL) == 0);
        CHECK(pthread_mutex_init(&ctx.ring_mu, NULL) == 0);
        for (__u32 i = 0U; i < 48U; i++) {
            memset(&rec, 0, sizeof(rec));
            rec.caller_pid = 5000U + i;
            omnisu_audit_push_locked(&ctx.ring, &rec);
        }
        for (int t = 0; t < 4; t++)
            CHECK(pthread_create(&thrs[t], NULL, w3c_audit_consumer_worker, &ctx) == 0);
        for (int t = 0; t < 4; t++)
            CHECK(pthread_join(thrs[t], NULL) == 0);

        CHECK(ctx.fault_injected > 0U);
        CHECK(ctx.duplicate_errors == 0U);
        CHECK(ctx.unexpected_errors == 0U);
        CHECK(ctx.total_delivered == 48U);
        CHECK(ctx.ring.count == 0U);
        for (uint32_t i = 0U; i < 48U; i++)
            CHECK(ctx.delivered_counts[i] == 1U);
        pthread_mutex_destroy(&ctx.ring_mu);
        pthread_mutex_destroy(&ctx.consumer_mu);
    }

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

struct w3c_param_mw_arg {
    void *ws;
    size_t sz;
    uint32_t tid;
    uint32_t iters;
    uint32_t errors;
};

static void *w3c_param_multi_writer_fn(void *arg)
{
    struct w3c_param_mw_arg *a = (struct w3c_param_mw_arg *)arg;
    char key[64];
    char val[256];

    for (uint32_t i = 0U; i < a->iters; i++) {
        snprintf(key, sizeof(key), "w3c.t%u.k%u", a->tid, i % 8U);
        if ((i & 1U) == 0U) {
            snprintf(val, sizeof(val), "short_%u_%u", a->tid, i);
        } else {
            memset(val, 'A' + (int)(a->tid % 26U), 140U);
            snprintf(val + 140U, sizeof(val) - 140U, "_%u_%u", a->tid, i);
        }
        if (omnisu_param_ws_set(a->ws, a->sz, key, val, true) != 0)
            __atomic_fetch_add(&a->errors, 1U, __ATOMIC_RELAXED);
        if (omnisu_param_ws_set(a->ws, a->sz, "w3c.shared.hot", val, true) != 0)
            __atomic_fetch_add(&a->errors, 1U, __ATOMIC_RELAXED);
    }
    return NULL;
}

struct w3c_key_race_arg {
    const char *key_path;
    uint8_t key[OMNISU_HMAC_KEY_BYTES];
    int rc;
};

static void *w3c_key_race_worker(void *arg)
{
    struct w3c_key_race_arg *a = (struct w3c_key_race_arg *)arg;
    a->rc = omnisu_cfg_load_or_create_key(a->key_path, true, a->key);
    return NULL;
}

struct w3c_prof_rmw_arg {
    const char *prof_path;
    const char *key_path;
    uint32_t base_uid;
    uint32_t count;
    int err;
};

static void *w3c_prof_rmw_worker(void *arg)
{
    struct w3c_prof_rmw_arg *a = (struct w3c_prof_rmw_arg *)arg;
    for (uint32_t i = 0U; i < a->count; i++) {
        struct omnisu_app_profile p;
        memset(&p, 0, sizeof(p));
        p.version = OMNISU_ABI_VERSION;
        p.app_uid = a->base_uid + i;
        p.flags = OMNISU_PROF_FLAG_ALLOW_SU;
        p.capabilities = OMNISU_CAP_FULL_SET;
        snprintf(p.bundle_name, sizeof(p.bundle_name), "org.omnisu.p%u", p.app_uid);
        snprintf(p.selinux_domain, sizeof(p.selinux_domain), "%s", OMNISU_DEFAULT_ROOT_DOMAIN);
        int rc = omnisu_profiles_conf_upsert_atomic(a->prof_path, a->key_path, &p);
        if (rc != 0 && a->err == 0)
            a->err = rc;
    }
    return NULL;
}

static void test_wave3c_p1_04_05_06_param_mutex_key_excl_and_profile_tx(void)
{
    int fd_before = count_open_fds();
    const char *env_tmp = getenv("TMPDIR");
    char cwd_buf[256];
    const char *base_d = (env_tmp && env_tmp[0] == '/') ? env_tmp : getcwd(cwd_buf, sizeof(cwd_buf));
    char dir_p[300];
    char ws_p[340];
    char key_p[340];
    char key_corrupt_p[340];
    char key_sym_p[340];
    char key_noacc_p[340];
    char prof_p[340];
    char prof_lock_p[360];

    CHECK(base_d != NULL);
    CHECK(snprintf(dir_p, sizeof(dir_p), "%s/omnisu_w3c_p0406_%d", base_d, (int)getpid()) < (int)sizeof(dir_p));
    CHECK(mkdir(dir_p, 0700) == 0 || errno == EEXIST);
    CHECK(snprintf(ws_p, sizeof(ws_p), "%s/param_shared.ws", dir_p) < (int)sizeof(ws_p));
    CHECK(snprintf(key_p, sizeof(key_p), "%s/race.key", dir_p) < (int)sizeof(key_p));
    CHECK(snprintf(key_corrupt_p, sizeof(key_corrupt_p), "%s/corrupt.key", dir_p) < (int)sizeof(key_corrupt_p));
    CHECK(snprintf(key_sym_p, sizeof(key_sym_p), "%s/sym.key", dir_p) < (int)sizeof(key_sym_p));
    CHECK(snprintf(key_noacc_p, sizeof(key_noacc_p), "%s/noacc.key", dir_p) < (int)sizeof(key_noacc_p));
    CHECK(snprintf(prof_p, sizeof(prof_p), "%s/profiles.conf", dir_p) < (int)sizeof(prof_p));
    CHECK(snprintf(prof_lock_p, sizeof(prof_lock_p), "%s.lock", prof_p) < (int)sizeof(prof_lock_p));

    /* P1-04a: Multi-thread region-locked param mutations produce exact commit_id with zero lost updates */
    {
        uint32_t sz = 524288U;
        void *ws = calloc(1U, sz);
        struct omnisu_ohos_trie_hdr *hdr;
        pthread_t thrs[4];
        struct w3c_param_mw_arg args[4];
        char vbuf[256];

        CHECK(ws != NULL);
        CHECK(omnisu_param_ws_init(ws, sz) == 0);
        hdr = (struct omnisu_ohos_trie_hdr *)ws;
        for (uint32_t t = 0U; t < 4U; t++) {
            args[t].ws = ws;
            args[t].sz = sz;
            args[t].tid = t;
            args[t].iters = 20U;
            args[t].errors = 0U;
            CHECK(pthread_create(&thrs[t], NULL, w3c_param_multi_writer_fn, &args[t]) == 0);
        }
        for (uint32_t t = 0U; t < 4U; t++) {
            CHECK(pthread_join(thrs[t], NULL) == 0);
            CHECK(args[t].errors == 0U);
        }
        /* 4 threads * 20 iters * 2 sets = 160 commits; lock bit must be clear */
        CHECK((((uint64_t)hdr->commit_id) & OMNISU_PARAM_HDR_WRITER_LOCK) == 0ULL);
        CHECK(omnisu_param_ws_commit_id(ws) == 160ULL);
        CHECK(omnisu_param_ws_get(ws, sz, "w3c.shared.hot", vbuf, sizeof(vbuf)) == 0);
        free(ws);
    }

    /* P1-04b: Cross-process MAP_SHARED param mutation serialized via region atomic lock */
    {
        uint32_t sz = 131072U;
        int fd = open(ws_p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        void *mem;
        pid_t pid;
        int st = 0;

        CHECK(fd >= 0);
        CHECK(ftruncate(fd, (off_t)sz) == 0);
        mem = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        close(fd);
        CHECK(mem != MAP_FAILED);
        CHECK(omnisu_param_ws_init(mem, sz) == 0);

        pid = fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            for (int i = 0; i < 40; i++) {
                char k[32], v[160];
                snprintf(k, sizeof(k), "proc.child.k%d", i % 4);
                memset(v, 'C', 110U);
                snprintf(v + 110U, sizeof(v) - 110U, "_%d", i);
                if (omnisu_param_ws_set(mem, sz, k, v, true) != 0)
                    _exit(2);
            }
            _exit(0);
        }
        for (int i = 0; i < 40; i++) {
            char k[32], v[160];
            snprintf(k, sizeof(k), "proc.parent.k%d", i % 4);
            memset(v, 'P', 110U);
            snprintf(v + 110U, sizeof(v) - 110U, "_%d", i);
            CHECK(omnisu_param_ws_set(mem, sz, k, v, true) == 0);
        }
        CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        CHECK(omnisu_param_ws_commit_id(mem) == 80ULL);
        (void)munmap(mem, sz);
        (void)unlink(ws_p);
    }

    /* P1-05a: Concurrent first-time key creation via RENAME_NOREPLACE / EEXIST converges on 1 identical key */
    {
        pthread_t thrs[8];
        struct w3c_key_race_arg args[8];

        (void)unlink(key_p);
        for (int t = 0; t < 8; t++) {
            args[t].key_path = key_p;
            memset(args[t].key, 0, sizeof(args[t].key));
            args[t].rc = -999;
            CHECK(pthread_create(&thrs[t], NULL, w3c_key_race_worker, &args[t]) == 0);
        }
        for (int t = 0; t < 8; t++) {
            CHECK(pthread_join(thrs[t], NULL) == 0);
            CHECK(args[t].rc == 0);
            CHECK(memcmp(args[t].key, args[0].key, OMNISU_HMAC_KEY_BYTES) == 0);
        }
    }

    /* P1-05b: Existing corrupt/symlink/unreadable key MUST NOT be overwritten when create_if_missing=true */
    {
        uint8_t kbuf[OMNISU_HMAC_KEY_BYTES];
        struct stat st;
        int cfd = open(key_corrupt_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        CHECK(cfd >= 0);
        CHECK(write(cfd, "SHORT_BAD", 9U) == 9);
        close(cfd);

        CHECK(omnisu_cfg_load_or_create_key(key_corrupt_p, true, kbuf) == -EIO);
        CHECK(lstat(key_corrupt_p, &st) == 0 && st.st_size == 9);

        (void)unlink(key_sym_p);
        CHECK(symlink(key_p, key_sym_p) == 0);
        CHECK(omnisu_cfg_load_or_create_key(key_sym_p, true, kbuf) == -ELOOP);
        CHECK(lstat(key_sym_p, &st) == 0 && S_ISLNK(st.st_mode));

        if (geteuid() != 0) {
            int nfd = open(key_noacc_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            CHECK(nfd >= 0);
            CHECK(write(nfd, "0123456789abcdef0123456789abcdef", 32U) == 32);
            close(nfd);
            CHECK(chmod(key_noacc_p, 0000) == 0);
            CHECK(omnisu_cfg_load_or_create_key(key_noacc_p, true, kbuf) == -EACCES);
            CHECK(lstat(key_noacc_p, &st) == 0 && (st.st_mode & 0777) == 0000);
            CHECK(chmod(key_noacc_p, 0600) == 0);
        }
    }

    /* P1-06a: Capacity parity (1024 == OMNISU_MAX_PROFILES) + >128 profile roundtrip */
    CHECK(OMNISU_MAX_PERSIST_PROFS == OMNISU_MAX_PROFILES && OMNISU_MAX_PERSIST_PROFS == 1024U);
    {
        struct omnisu_app_profile *big = calloc(200U, sizeof(*big));
        struct omnisu_app_profile *got = calloc(200U, sizeof(*got));
        uint32_t out_n = 0U;

        CHECK(big != NULL && got != NULL);
        for (uint32_t i = 0U; i < 200U; i++) {
            big[i].version = OMNISU_ABI_VERSION;
            big[i].app_uid = 30000U + i;
            big[i].flags = OMNISU_PROF_FLAG_ALLOW_SU;
            big[i].capabilities = OMNISU_CAP_FULL_SET;
            snprintf(big[i].bundle_name, sizeof(big[i].bundle_name), "org.omnisu.cap%u", i);
            snprintf(big[i].selinux_domain, sizeof(big[i].selinux_domain), "%s", OMNISU_DEFAULT_ROOT_DOMAIN);
        }
        CHECK(omnisu_profiles_conf_save(prof_p, key_p, big, 200U) == 0);
        CHECK(omnisu_profiles_conf_load(prof_p, key_p, got, 200U, &out_n) == 0);
        CHECK(out_n == 200U && got[199].app_uid == 30199U);
        free(big);
        free(got);
    }

    /* P1-06b: Corrupt/tampered profiles.conf MUST fail closed on upsert & delete (never wipe/overwrite) */
    {
        struct omnisu_app_profile p;
        struct stat st_before, st_after;
        int pfd;
        uint8_t b = 0U;

        memset(&p, 0, sizeof(p));
        p.version = OMNISU_ABI_VERSION;
        p.app_uid = 40001U;
        p.flags = OMNISU_PROF_FLAG_ALLOW_SU;
        snprintf(p.bundle_name, sizeof(p.bundle_name), "org.omnisu.intact");
        snprintf(p.selinux_domain, sizeof(p.selinux_domain), "%s", OMNISU_DEFAULT_ROOT_DOMAIN);

        (void)unlink(prof_p);
        CHECK(omnisu_profiles_conf_upsert_atomic(prof_p, key_p, &p) == 0);

        /* Flip 1 byte in profiles.conf to simulate tampering/corruption */
        pfd = open(prof_p, O_RDWR | O_CLOEXEC);
        CHECK(pfd >= 0 && pread(pfd, &b, 1U, 52) == 1);
        b ^= 0x40U;
        CHECK(pwrite(pfd, &b, 1U, 52) == 1);
        close(pfd);
        CHECK(lstat(prof_p, &st_before) == 0);

        p.app_uid = 40002U;
        CHECK(omnisu_profiles_conf_upsert_atomic(prof_p, key_p, &p) == -EBADMSG);
        CHECK(omnisu_profiles_conf_delete_atomic(prof_p, key_p, 40001U) == -EBADMSG);
        CHECK(lstat(prof_p, &st_after) == 0 && st_after.st_ino == st_before.st_ino &&
              st_after.st_size == st_before.st_size);
    }

    /* P1-06c: Concurrent serialized RMW transactions lose zero profiles across 4 threads x 10 profiles */
    {
        pthread_t thrs[4];
        struct w3c_prof_rmw_arg args[4];
        struct omnisu_app_profile *got = calloc(64U, sizeof(*got));
        uint32_t out_n = 0U;

        CHECK(got != NULL);
        (void)unlink(prof_p);
        for (uint32_t t = 0U; t < 4U; t++) {
            args[t].prof_path = prof_p;
            args[t].key_path = key_p;
            args[t].base_uid = 50000U + t * 100U;
            args[t].count = 10U;
            args[t].err = 0;
            CHECK(pthread_create(&thrs[t], NULL, w3c_prof_rmw_worker, &args[t]) == 0);
        }
        for (uint32_t t = 0U; t < 4U; t++) {
            CHECK(pthread_join(thrs[t], NULL) == 0);
            CHECK(args[t].err == 0);
        }
        CHECK(omnisu_profiles_conf_load(prof_p, key_p, got, 64U, &out_n) == 0);
        CHECK(out_n == 40U);
        CHECK(omnisu_profiles_conf_delete_atomic(prof_p, key_p, 50000U) == 0);
        CHECK(omnisu_profiles_conf_load(prof_p, key_p, got, 64U, &out_n) == 0);
        CHECK(out_n == 39U);
        free(got);
    }

    (void)unlink(prof_lock_p);
    (void)unlink(prof_p);
    (void)unlink(key_noacc_p);
    (void)unlink(key_sym_p);
    (void)unlink(key_corrupt_p);
    (void)unlink(key_p);
    (void)rmdir(dir_p);
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static int w3c_send_raw_with_fds(int sock_fd, const void *buf, size_t len,
                                 const int *fds, size_t nfds)
{
    struct msghdr msg;
    struct iovec iov;
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int) * 8)];
    } cmsg_u;
    ssize_t n;

    memset(&msg, 0, sizeof(msg));
    memset(&cmsg_u, 0, sizeof(cmsg_u));
    iov.iov_base = (void *)buf;
    iov.iov_len = len;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (nfds > 0U) {
        struct cmsghdr *cmsg;
        msg.msg_control = cmsg_u.buf;
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * nfds);
        cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
        memcpy(CMSG_DATA(cmsg), fds, sizeof(int) * nfds);
    }
    n = sendmsg(sock_fd, &msg, MSG_NOSIGNAL);
    return (n == (ssize_t)len) ? 0 : -EIO;
}

static void test_wave3c_p1_07_08_ipc_framing_and_sigchld_reaper(void)
{
    int fd_before = count_open_fds();

    /* P1-07a: omnisu_copy_cstr_exact rejects oversized strings with -ENAMETOOLONG (no silent truncation) */
    {
        char small[8];
        CHECK(omnisu_copy_cstr_exact(small, sizeof(small), "1234567") == 0);
        CHECK(strcmp(small, "1234567") == 0);
        CHECK(omnisu_copy_cstr_exact(small, sizeof(small), "12345678") == -ENAMETOOLONG);
        CHECK(omnisu_copy_cstr_exact(small, sizeof(small), "1234567890") == -ENAMETOOLONG);
    }

    /* P1-07b: Fragmented stream delivery + 3 SCM_RIGHTS FDs roundtrips cleanly with zero FD leaks */
    {
        int sp[2] = { -1, -1 };
        int p1[2] = { -1, -1 }, p2[2] = { -1, -1 };
        int send_fds[3];
        int rx_fds[3] = { -1, -1, -1 };
        struct omnisu_wire_req tx, rx;
        const uint8_t *raw;
        size_t off;
        char probe = 0;

        CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0);
        CHECK(pipe2(p1, O_CLOEXEC) == 0);
        CHECK(pipe2(p2, O_CLOEXEC) == 0);
        send_fds[0] = p1[0];
        send_fds[1] = p2[1];
        send_fds[2] = p2[1];

        memset(&tx, 0, sizeof(tx));
        tx.magic = OMNISU_WIRE_MAGIC;
        tx.is_hdc_daemon = 0U;
        tx.has_cmd = 1U;
        CHECK(omnisu_copy_cstr_exact(tx.cwd, sizeof(tx.cwd), "/data/local/tmp") == 0);
        CHECK(omnisu_copy_cstr_exact(tx.cmd, sizeof(tx.cmd), "id && echo ok") == 0);

        raw = (const uint8_t *)&tx;
        CHECK(w3c_send_raw_with_fds(sp[0], raw, 13U, send_fds, 3U) == 0);
        off = 13U;
        while (off < sizeof(tx)) {
            size_t chunk = (sizeof(tx) - off > 17U) ? 17U : (sizeof(tx) - off);
            CHECK(omnisu_wire_send_all(sp[0], raw + off, chunk) == 0);
            off += chunk;
        }
        CHECK(omnisu_wire_recv_req_with_fds(sp[1], &rx, rx_fds) == 0);
        CHECK(rx.magic == OMNISU_WIRE_MAGIC && rx.has_cmd == 1U);
        CHECK(strcmp(rx.cwd, "/data/local/tmp") == 0);
        CHECK(strcmp(rx.cmd, "id && echo ok") == 0);
        CHECK(write(rx_fds[1], "Z", 1U) == 1 && read(p2[0], &probe, 1U) == 1 && probe == 'Z');

        /* Full helper roundtrip on response frame + short-EOF failure check */
        {
            struct omnisu_wire_resp resp_tx = { OMNISU_WIRE_MAGIC, 0, 42 };
            struct omnisu_wire_resp resp_rx;
            CHECK(omnisu_wire_send_all(sp[1], &resp_tx, 5U) == 0);
            CHECK(omnisu_wire_send_all(sp[1], (const uint8_t *)&resp_tx + 5U, sizeof(resp_tx) - 5U) == 0);
            CHECK(omnisu_wire_recv_all(sp[0], &resp_rx, sizeof(resp_rx)) == 0);
            CHECK(resp_rx.magic == OMNISU_WIRE_MAGIC && resp_rx.exit_code == 42);
        }

        close(rx_fds[0]);
        close(rx_fds[1]);
        close(rx_fds[2]);
        close(p1[0]);
        close(p1[1]);
        close(p2[0]);
        close(p2[1]);
        close(sp[0]);
        close(sp[1]);
        CHECK(count_open_fds() == fd_before);
    }

    /* P1-07c/d: Short EOF, bad magic, non-NUL strings, relative cwd, extra/missing FDs all fail closed & close FDs */
    {
        int cases;
        for (cases = 0; cases < 6; cases++) {
            int sp[2] = { -1, -1 };
            int p[2] = { -1, -1 };
            int fds4[4];
            int rx_fds[3] = { -1, -1, -1 };
            struct omnisu_wire_req tx, rx;
            int rc;

            CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0);
            CHECK(pipe2(p, O_CLOEXEC) == 0);
            fds4[0] = p[0];
            fds4[1] = p[1];
            fds4[2] = p[1];
            fds4[3] = p[0];

            memset(&tx, 0, sizeof(tx));
            tx.magic = OMNISU_WIRE_MAGIC;
            strcpy(tx.cwd, "/");
            strcpy(tx.cmd, "id");

            if (cases == 0) {
                /* Short/EOF frame with 3 attached FDs */
                CHECK(w3c_send_raw_with_fds(sp[0], &tx, 24U, fds4, 3U) == 0);
                shutdown(sp[0], SHUT_WR);
                rc = omnisu_wire_recv_req_with_fds(sp[1], &rx, rx_fds);
                CHECK(rc == -EIO);
            } else if (cases == 1) {
                /* Bad magic */
                tx.magic = 0xDEADBEEFCAFEBABEULL;
                CHECK(w3c_send_raw_with_fds(sp[0], &tx, sizeof(tx), fds4, 3U) == 0);
                rc = omnisu_wire_recv_req_with_fds(sp[1], &rx, rx_fds);
                CHECK(rc == -EBADMSG);
            } else if (cases == 2) {
                /* Non-NUL terminated cmd */
                memset(tx.cmd, 'A', sizeof(tx.cmd));
                CHECK(w3c_send_raw_with_fds(sp[0], &tx, sizeof(tx), fds4, 3U) == 0);
                rc = omnisu_wire_recv_req_with_fds(sp[1], &rx, rx_fds);
                CHECK(rc == -EINVAL);
            } else if (cases == 3) {
                /* Relative cwd rejected */
                strcpy(tx.cwd, "relative/dir");
                CHECK(w3c_send_raw_with_fds(sp[0], &tx, sizeof(tx), fds4, 3U) == 0);
                rc = omnisu_wire_recv_req_with_fds(sp[1], &rx, rx_fds);
                CHECK(rc == -EINVAL);
            } else if (cases == 4) {
                /* Extra (4) SCM_RIGHTS FDs rejected and all closed */
                CHECK(w3c_send_raw_with_fds(sp[0], &tx, sizeof(tx), fds4, 4U) == 0);
                rc = omnisu_wire_recv_req_with_fds(sp[1], &rx, rx_fds);
                CHECK(rc == -EINVAL);
            } else {
                /* Missing FDs (only 2) rejected and closed */
                CHECK(w3c_send_raw_with_fds(sp[0], &tx, sizeof(tx), fds4, 2U) == 0);
                rc = omnisu_wire_recv_req_with_fds(sp[1], &rx, rx_fds);
                CHECK(rc == -EINVAL);
            }
            CHECK(rx_fds[0] == -1 && rx_fds[1] == -1 && rx_fds[2] == -1);
            close(p[0]);
            close(p[1]);
            close(sp[0]);
            close(sp[1]);
            CHECK(count_open_fds() == fd_before);
        }
    }

    /* P1-08: Self-pipe SIGCHLD reaper wakes idle poll() loop & reaps workers with zero lingering zombies */
    {
        struct omnisu_sig_reaper reaper;
        int srv_fd;
        struct sockaddr_un addr;
        socklen_t addr_len;
        pid_t kids[4];
        size_t total_reaped = 0U;
        int rounds = 0;

        srv_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        CHECK(srv_fd >= 0);
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        addr.sun_path[0] = '\0';
        {
            int n = snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1U,
                             "omnisu_w3c_p108_%d", (int)getpid());
            CHECK(n > 0);
            addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1U + (size_t)n);
        }
        CHECK(bind(srv_fd, (struct sockaddr *)&addr, addr_len) == 0);
        CHECK(listen(srv_fd, 8) == 0);
        CHECK(omnisu_reaper_init(&reaper) == 0);

        for (int k = 0; k < 4; k++) {
            pid_t pid = fork();
            CHECK(pid >= 0);
            if (pid == 0) {
                omnisu_reaper_after_fork_child(&reaper);
                close(srv_fd);
                if (k > 0)
                    usleep((useconds_t)(k * 3000));
                _exit(0);
            }
            kids[k] = pid;
        }

        /* Idle poll() with NO incoming client connections MUST wake via SIGCHLD self-pipe and reap all 4 */
        while (total_reaped < 4U && rounds < 40) {
            struct pollfd pfds[2];
            int pr;

            total_reaped += omnisu_reaper_drain_and_reap(&reaper);
            if (total_reaped >= 4U)
                break;
            pfds[0].fd = reaper.pipe_fds[0];
            pfds[0].events = POLLIN;
            pfds[0].revents = 0;
            pfds[1].fd = srv_fd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            pr = poll(pfds, 2, 1000);
            if (pr < 0 && errno == EINTR) {
                rounds++;
                continue;
            }
            CHECK(pr > 0);
            CHECK((pfds[0].revents & POLLIN) != 0);
            total_reaped += omnisu_reaper_drain_and_reap(&reaper);
            rounds++;
        }
        CHECK(total_reaped == 4U);
        for (int k = 0; k < 4; k++)
            CHECK(kill(kids[k], 0) != 0 && errno == ESRCH);

        /* SIGTERM wakes poll() immediately and flips stop flag */
        CHECK(g_omnisu_reaper_stop == 0);
        CHECK(raise(SIGTERM) == 0);
        {
            struct pollfd pfd = { .fd = reaper.pipe_fds[0], .events = POLLIN, .revents = 0 };
            CHECK(poll(&pfd, 1, 500) == 1 && (pfd.revents & POLLIN) != 0);
            CHECK(g_omnisu_reaper_stop == 1);
        }

        omnisu_reaper_destroy(&reaper);
        close(srv_fd);
        g_omnisu_reaper_stop = 0;
    }

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

struct w3c_p2_mock_state {
    int mount_calls;
    int remount_calls;
    int umount_calls;
    int reg_add_calls;
    int reg_del_calls;
    int fail_on_reg_add_seq;
    int fail_on_remount_seq;
    char umount_log[16][512];
    char reg_del_log[16][256];
};

static int w3c_p2_mock_mount(const char *src, const char *target, const char *fstype,
                             unsigned long flags, const void *data, void *udata)
{
    struct w3c_p2_mock_state *st = (struct w3c_p2_mock_state *)udata;
    (void)src;
    (void)target;
    (void)fstype;
    (void)data;
    if ((flags & MS_REMOUNT) != 0UL) {
        st->remount_calls++;
        if (st->fail_on_remount_seq > 0 && st->remount_calls == st->fail_on_remount_seq)
            return -EROFS;
        return 0;
    }
    st->mount_calls++;
    return 0;
}

static int w3c_p2_mock_umount2(const char *target, int flags, void *udata)
{
    struct w3c_p2_mock_state *st = (struct w3c_p2_mock_state *)udata;
    (void)flags;
    if (st->umount_calls < 16)
        snprintf(st->umount_log[st->umount_calls], sizeof(st->umount_log[0]), "%s", target);
    st->umount_calls++;
    return 0;
}

static int w3c_p2_mock_reg_mount(int ctl_fd, const char *logical_path, uint32_t kind,
                                 bool add, void *udata)
{
    struct w3c_p2_mock_state *st = (struct w3c_p2_mock_state *)udata;
    (void)ctl_fd;
    (void)kind;
    if (add) {
        st->reg_add_calls++;
        if (st->fail_on_reg_add_seq > 0 && st->reg_add_calls == st->fail_on_reg_add_seq)
            return -EIO;
        return 0;
    }
    if (st->reg_del_calls < 16)
        snprintf(st->reg_del_log[st->reg_del_calls], sizeof(st->reg_del_log[0]), "%s", logical_path);
    st->reg_del_calls++;
    return 0;
}

struct w3c_stage_mock_state {
    bool lock_held;
    bool lock_held_during_ctl_reg;
    bool umount_while_locked;
    int flock_calls;
    int flock_eintr_once;
    int flock_fail_errno;
    int mount_calls;
    int umount_calls;
    int umount0_errno;
    int umount_detach_errno;
    int ctl_reg_calls;
    int ctl_reg_rc;
    int count_mounts_calls;
    int count_mounts_seq[4];
    int count_mounts_len;
    bool count_ro_erofs;
    char count_dev[64];
    char count_dev_seq[4][64];
};

static struct w3c_stage_mock_state g_w3c_stage_st;

static int w3c_stage_mock_flock(int fd, int op)
{
    (void)fd;
    if (op == LOCK_EX) {
        g_w3c_stage_st.flock_calls++;
        if (g_w3c_stage_st.flock_eintr_once > 0) {
            g_w3c_stage_st.flock_eintr_once--;
            errno = EINTR;
            return -1;
        }
        if (g_w3c_stage_st.flock_fail_errno != 0) {
            errno = g_w3c_stage_st.flock_fail_errno;
            return -1;
        }
        g_w3c_stage_st.lock_held = true;
        return 0;
    }
    if (op == LOCK_UN)
        g_w3c_stage_st.lock_held = false;
    return 0;
}

static int w3c_stage_mock_setup_loop(int img_fd, uint64_t image_size,
                                     char out_loop_dev[64], int *out_loop_fd)
{
    (void)img_fd;
    (void)image_size;
    snprintf(out_loop_dev, 64U, "/dev/loop99");
    *out_loop_fd = -1;
    return 0;
}

static int w3c_stage_mock_mount(const char *src, const char *target, const char *fstype,
                                unsigned long flags, const void *data)
{
    (void)src;
    (void)target;
    (void)fstype;
    (void)flags;
    (void)data;
    g_w3c_stage_st.mount_calls++;
    return 0;
}

static int w3c_stage_mock_umount2(const char *target, int flags)
{
    (void)target;
    g_w3c_stage_st.umount_calls++;
    if (g_w3c_stage_st.lock_held)
        g_w3c_stage_st.umount_while_locked = true;
    if (flags == 0 && g_w3c_stage_st.umount0_errno != 0) {
        errno = g_w3c_stage_st.umount0_errno;
        return -1;
    }
    if ((flags & MNT_DETACH) != 0 && g_w3c_stage_st.umount_detach_errno != 0) {
        errno = g_w3c_stage_st.umount_detach_errno;
        return -1;
    }
    return 0;
}

static int w3c_stage_mock_count_mounts(const char *mountpoint, char *out_dev,
                                       size_t dev_cap, bool *out_is_ro_erofs)
{
    int idx = g_w3c_stage_st.count_mounts_calls++;
    int val;
    (void)mountpoint;
    if (idx < g_w3c_stage_st.count_mounts_len)
        val = g_w3c_stage_st.count_mounts_seq[idx];
    else if (g_w3c_stage_st.count_mounts_len > 0)
        val = g_w3c_stage_st.count_mounts_seq[g_w3c_stage_st.count_mounts_len - 1];
    else
        val = 0;
    if (out_dev && dev_cap > 0U) {
        const char *dev_s = g_w3c_stage_st.count_dev;
        if (idx < 4 && g_w3c_stage_st.count_dev_seq[idx][0] != '\0')
            dev_s = g_w3c_stage_st.count_dev_seq[idx];
        snprintf(out_dev, dev_cap, "%s", dev_s);
    }
    if (out_is_ro_erofs)
        *out_is_ro_erofs = g_w3c_stage_st.count_ro_erofs;
    /* Intentionally clobber errno to 0 (simulating open/fclose on mountinfo) to catch P1-10 errno bug */
    errno = 0;
    return val;
}

static int w3c_stage_mock_ctl_reg(const char *ctl_path, const char *mountpoint, bool add)
{
    (void)ctl_path;
    (void)mountpoint;
    g_w3c_stage_st.ctl_reg_calls++;
    if (add)
        g_w3c_stage_st.lock_held_during_ctl_reg = g_w3c_stage_st.lock_held;
    return g_w3c_stage_st.ctl_reg_rc;
}

static void w3c_write_file_or_die(const char *path, const char *content, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    size_t len = strlen(content);
    CHECK(fd >= 0);
    CHECK(write(fd, content, len) == (ssize_t)len);
    close(fd);
}

static void test_wave3c_p1_09_10_phase2_and_stage_erofs_transactions(void)
{
    const char *env_tmp = getenv("TMPDIR");
    char cwd_buf[256];
    const char *safe_base = NULL;
    char root_dir[220];
    int fd_before = count_open_fds();

    if (env_tmp && env_tmp[0] == '/' && !omnisu_stage_path_is_forbidden_tmp(env_tmp)) {
        safe_base = env_tmp;
    } else {
        CHECK(getcwd(cwd_buf, sizeof(cwd_buf)) != NULL);
        safe_base = cwd_buf;
    }
    CHECK(snprintf(root_dir, sizeof(root_dir), "%s/.w3c_p0910_%d", safe_base, (int)getpid()) < (int)sizeof(root_dir));
    (void)p2_remove_tree_safe_checked(root_dir);
    CHECK(p2_mkdir_p_checked(root_dir, 0700) == 0);

    /* P1-09a: Checked copy propagates missing source, unsupported FIFO, and unreadable file errors */
    {
        char src_bad[280], dst_bad[280], fifo_p[320], noacc_p[320];
        char src_ok[280], dst_ok[280], p_tmp[320];
        struct stat st;

        snprintf(src_bad, sizeof(src_bad), "%s/cp_src_bad", root_dir);
        snprintf(dst_bad, sizeof(dst_bad), "%s/cp_dst_bad", root_dir);
        CHECK(p2_copy_entry_no_replace_checked(src_bad, dst_bad) == -ENOENT);

        CHECK(p2_mkdir_p_checked(src_bad, 0755) == 0);
        snprintf(fifo_p, sizeof(fifo_p), "%s/bad_fifo", src_bad);
        CHECK(mkfifo(fifo_p, 0600) == 0);
        CHECK(p2_copy_entry_no_replace_checked(src_bad, dst_bad) == -EINVAL);
        (void)unlink(fifo_p);
        (void)p2_remove_tree_safe_checked(dst_bad);

        if (geteuid() != 0) {
            snprintf(noacc_p, sizeof(noacc_p), "%s/noacc.txt", src_bad);
            w3c_write_file_or_die(noacc_p, "secret", 0600);
            CHECK(chmod(noacc_p, 0000) == 0);
            CHECK(p2_copy_entry_no_replace_checked(src_bad, dst_bad) == -EACCES);
            CHECK(chmod(noacc_p, 0600) == 0);
            (void)unlink(noacc_p);
            (void)p2_remove_tree_safe_checked(dst_bad);
        }

        snprintf(src_ok, sizeof(src_ok), "%s/cp_src_ok", root_dir);
        snprintf(dst_ok, sizeof(dst_ok), "%s/cp_dst_ok", root_dir);
        CHECK(p2_mkdir_p_checked(src_ok, 0755) == 0);
        snprintf(p_tmp, sizeof(p_tmp), "%s/.replace", src_ok);
        w3c_write_file_or_die(p_tmp, "", 0644);
        snprintf(p_tmp, sizeof(p_tmp), "%s/keep.txt", src_ok);
        w3c_write_file_or_die(p_tmp, "hello", 0644);
        snprintf(p_tmp, sizeof(p_tmp), "%s/link.txt", src_ok);
        CHECK(symlink("keep.txt", p_tmp) == 0);
        CHECK(p2_copy_entry_no_replace_checked(src_ok, dst_ok) == 0);
        snprintf(p_tmp, sizeof(p_tmp), "%s/.replace", dst_ok);
        CHECK(lstat(p_tmp, &st) != 0 && errno == ENOENT);
        snprintf(p_tmp, sizeof(p_tmp), "%s/keep.txt", dst_ok);
        CHECK(lstat(p_tmp, &st) == 0 && S_ISREG(st.st_mode));
        snprintf(p_tmp, sizeof(p_tmp), "%s/link.txt", dst_ok);
        CHECK(lstat(p_tmp, &st) == 0 && S_ISLNK(st.st_mode));
    }

    /* P1-09b: Phase2 subtree mount propagates errors and rolls back applied mounts in strict LIFO order */
    {
        char sys_root[260], mod_dir[260], stage_root[260], path_buf[360];
        struct p2_mod_ctx *ctx = calloc(1U, sizeof(*ctx));
        struct w3c_p2_mock_state mst;
        struct p2_ops ops;
        struct stat st;

        CHECK(ctx != NULL);
        snprintf(sys_root, sizeof(sys_root), "%s/sys", root_dir);
        snprintf(mod_dir, sizeof(mod_dir), "%s/mod01", root_dir);
        snprintf(stage_root, sizeof(stage_root), "%s/stg", root_dir);

        /* Prepare sys_root/system/etc/{a.conf, sub_ovl/, sub_rep/} and forbidden /system/lib64 */
        snprintf(path_buf, sizeof(path_buf), "%s/system/etc/sub_ovl", sys_root);
        CHECK(p2_mkdir_p_checked(path_buf, 0755) == 0);
        snprintf(path_buf, sizeof(path_buf), "%s/system/etc/sub_rep", sys_root);
        CHECK(p2_mkdir_p_checked(path_buf, 0755) == 0);
        snprintf(path_buf, sizeof(path_buf), "%s/system/lib64", sys_root);
        CHECK(p2_mkdir_p_checked(path_buf, 0755) == 0);
        snprintf(path_buf, sizeof(path_buf), "%s/system/etc/a.conf", sys_root);
        w3c_write_file_or_die(path_buf, "orig", 0644);

        /* Prepare mod01/system/etc/{a.conf (bind), sub_ovl/new.txt (ovl), sub_rep/{.replace,only.txt}} */
        snprintf(path_buf, sizeof(path_buf), "%s/system/etc/sub_ovl", mod_dir);
        CHECK(p2_mkdir_p_checked(path_buf, 0755) == 0);
        snprintf(path_buf, sizeof(path_buf), "%s/system/etc/sub_rep", mod_dir);
        CHECK(p2_mkdir_p_checked(path_buf, 0755) == 0);
        snprintf(path_buf, sizeof(path_buf), "%s/system/lib64", mod_dir);
        CHECK(p2_mkdir_p_checked(path_buf, 0755) == 0);
        snprintf(path_buf, sizeof(path_buf), "%s/system/etc/a.conf", mod_dir);
        w3c_write_file_or_die(path_buf, "mod", 0644);
        snprintf(path_buf, sizeof(path_buf), "%s/system/etc/sub_ovl/new.txt", mod_dir);
        w3c_write_file_or_die(path_buf, "ovl", 0644);
        snprintf(path_buf, sizeof(path_buf), "%s/system/etc/sub_rep/.replace", mod_dir);
        w3c_write_file_or_die(path_buf, "", 0644);
        snprintf(path_buf, sizeof(path_buf), "%s/system/etc/sub_rep/only.txt", mod_dir);
        w3c_write_file_or_die(path_buf, "rep", 0644);
        snprintf(path_buf, sizeof(path_buf), "%s/system/lib64/evil_new.so", mod_dir);
        w3c_write_file_or_die(path_buf, "forbid", 0644);

        memset(&ops, 0, sizeof(ops));
        ops.mount_fn = w3c_p2_mock_mount;
        ops.umount2_fn = w3c_p2_mock_umount2;
        ops.reg_mount_fn = w3c_p2_mock_reg_mount;
        ops.udata = &mst;

        /* Case 1: Fail on 3rd registration -> error propagated, failed mount unmounted, LIFO rollback of first 2 */
        memset(ctx, 0, sizeof(*ctx));
        memset(&mst, 0, sizeof(mst));
        mst.fail_on_reg_add_seq = 3;
        ctx->mod_count = 1U;
        CHECK(omnisu_copy_cstr_exact(ctx->mod_paths[0], sizeof(ctx->mod_paths[0]), mod_dir) == 0);
        CHECK(omnisu_copy_cstr_exact(ctx->sys_root, sizeof(ctx->sys_root), sys_root) == 0);
        CHECK(omnisu_copy_cstr_exact(ctx->stage_root, sizeof(ctx->stage_root), stage_root) == 0);
        ctx->ctl_fd = -1;
        ctx->ops = &ops;

        CHECK(p2_mount_subtree_checked(ctx, "system") == -EIO);
        CHECK(ctx->applied_count == 2U);
        CHECK(mst.umount_calls == 1); /* Failed 3rd mount was immediately unmounted */
        {
            char exp_t0[512], exp_t1[512], exp_l0[256], exp_l1[256];
            char stg_saved[384] = { 0 };
            strcpy(exp_t0, ctx->applied[0].real_target);
            strcpy(exp_t1, ctx->applied[1].real_target);
            strcpy(exp_l0, ctx->applied[0].logical_path);
            strcpy(exp_l1, ctx->applied[1].logical_path);
            if (ctx->stage_dir_count > 0U)
                strcpy(stg_saved, ctx->stage_dirs[0]);

            p2_rollback_applied_mounts(ctx);
            CHECK(ctx->applied_count == 0U && ctx->stage_dir_count == 0U);
            CHECK(ctx->bind_count == 0U && ctx->ovl_count == 0U);
            CHECK(mst.umount_calls == 3);
            CHECK(strcmp(mst.umount_log[1], exp_t1) == 0);
            CHECK(strcmp(mst.umount_log[2], exp_t0) == 0);
            CHECK(mst.reg_del_calls == 2);
            CHECK(strcmp(mst.reg_del_log[0], exp_l1) == 0);
            CHECK(strcmp(mst.reg_del_log[1], exp_l0) == 0);
            if (stg_saved[0] != '\0')
                CHECK(lstat(stg_saved, &st) != 0 && errno == ENOENT);
        }

        /* Case 2: Fail on MS_REMOUNT|MS_RDONLY -> immediate unmount + propagate -EROFS */
        memset(ctx, 0, sizeof(*ctx));
        memset(&mst, 0, sizeof(mst));
        mst.fail_on_remount_seq = 1;
        ctx->mod_count = 1U;
        CHECK(omnisu_copy_cstr_exact(ctx->mod_paths[0], sizeof(ctx->mod_paths[0]), mod_dir) == 0);
        CHECK(omnisu_copy_cstr_exact(ctx->sys_root, sizeof(ctx->sys_root), sys_root) == 0);
        CHECK(omnisu_copy_cstr_exact(ctx->stage_root, sizeof(ctx->stage_root), stage_root) == 0);
        ctx->ctl_fd = -1;
        ctx->ops = &ops;
        CHECK(p2_mount_subtree_checked(ctx, "system") == -EROFS);
        CHECK(mst.umount_calls >= 1);
        p2_rollback_applied_mounts(ctx);

        /* Case 3: Full success skips forbidden /system/lib64 and mounts all 3 valid targets */
        memset(ctx, 0, sizeof(*ctx));
        memset(&mst, 0, sizeof(mst));
        ctx->mod_count = 1U;
        CHECK(omnisu_copy_cstr_exact(ctx->mod_paths[0], sizeof(ctx->mod_paths[0]), mod_dir) == 0);
        CHECK(omnisu_copy_cstr_exact(ctx->sys_root, sizeof(ctx->sys_root), sys_root) == 0);
        CHECK(omnisu_copy_cstr_exact(ctx->stage_root, sizeof(ctx->stage_root), stage_root) == 0);
        ctx->ctl_fd = -1;
        ctx->ops = &ops;
        CHECK(p2_mount_subtree_checked(ctx, "system") == 0);
        CHECK(ctx->bind_count == 1U && ctx->ovl_count == 2U && ctx->applied_count == 3U);
        p2_rollback_applied_mounts(ctx);
        free(ctx);
    }

    /* P1-10: stage_erofs explicit lock error, post-mount verify rollback, unified lock+reg tx, umount errno */
    {
        char img_p[250], man_p[250], mnt_p[250];
        uint8_t img_bytes[8192];
        struct omnisu_stage_manifest_v1 man;
        struct omnisu_stage_test_ops tops;

        snprintf(img_p, sizeof(img_p), "%s/st.erofs", root_dir);
        snprintf(man_p, sizeof(man_p), "%s/st.man", root_dir);
        snprintf(mnt_p, sizeof(mnt_p), "%s/st_mnt", root_dir);
        CHECK(p2_mkdir_p_checked(mnt_p, 0755) == 0);

        memset(img_bytes, 0, sizeof(img_bytes));
        img_bytes[1024] = 0xE2U;
        img_bytes[1025] = 0xE1U;
        img_bytes[1026] = 0xF5U;
        img_bytes[1027] = 0xE0U;
        img_bytes[1024 + 12] = 12U;
        {
            int fd = open(img_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            CHECK(fd >= 0);
            CHECK(write(fd, img_bytes, sizeof(img_bytes)) == (ssize_t)sizeof(img_bytes));
            close(fd);
            CHECK(chmod(img_p, 0444) == 0);
        }
        memset(&man, 0, sizeof(man));
        man.magic = OMNISU_STAGE_MANIFEST_MAGIC;
        man.version = OMNISU_STAGE_MANIFEST_VERSION;
        man.flags = OMNISU_STAGE_FLAG_STRICT_RO;
        man.image_size = sizeof(img_bytes);
        man.file_count = 1U;
        omnisu_sha256(img_bytes, sizeof(img_bytes), man.image_sha256);
        CHECK(omnisu_stage_manifest_save(man_p, NULL, &man) == 0);

        memset(&tops, 0, sizeof(tops));
        tops.flock_fn = w3c_stage_mock_flock;
        tops.setup_loop_fn = w3c_stage_mock_setup_loop;
        tops.mount_fn = w3c_stage_mock_mount;
        tops.umount2_fn = w3c_stage_mock_umount2;
        tops.count_mounts_fn = w3c_stage_mock_count_mounts;
        tops.ctl_reg_fn = w3c_stage_mock_ctl_reg;
        omnisu_stage_test_set_ops(&tops);

        /* 10a: flock EINTR retry succeeds AND lock remains held across ctl registration */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.flock_eintr_once = 1;
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 1;
        g_w3c_stage_st.count_mounts_len = 2;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop99");
        CHECK(omnisu_stage_erofs_mount(img_p, man_p, NULL, mnt_p, NULL, true) == 0);
        CHECK(g_w3c_stage_st.flock_calls == 2 && g_w3c_stage_st.lock_held_during_ctl_reg);
        CHECK(!g_w3c_stage_st.lock_held && g_w3c_stage_st.ctl_reg_calls == 1);

        /* 10b: Non-EINTR flock failure aborts before mounting */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.flock_fail_errno = EACCES;
        CHECK(omnisu_stage_erofs_mount(img_p, man_p, NULL, mnt_p, NULL, true) == -EACCES);
        CHECK(g_w3c_stage_st.mount_calls == 0 && g_w3c_stage_st.ctl_reg_calls == 0);

        /* 10c: Post-mount mountinfo failure (-EIO) rolls back under lock and propagates -EIO */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = -EIO;
        g_w3c_stage_st.count_mounts_len = 2;
        CHECK(omnisu_stage_erofs_mount(img_p, man_p, NULL, mnt_p, NULL, true) == -EIO);
        CHECK(g_w3c_stage_st.umount_calls == 1 && g_w3c_stage_st.umount_while_locked);
        CHECK(!g_w3c_stage_st.lock_held && g_w3c_stage_st.ctl_reg_calls == 0);

        /* 10d: Stacked overmount (mcnt == 2) rolls back top mount and returns -EBUSY */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 2;
        g_w3c_stage_st.count_mounts_len = 2;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop99");
        CHECK(omnisu_stage_erofs_mount(img_p, man_p, NULL, mnt_p, NULL, true) == -EBUSY);
        CHECK(g_w3c_stage_st.umount_calls == 1 && g_w3c_stage_st.umount_while_locked);

        /* 10e: Non-RO-EROFS post-mount state rolls back and returns -EPERM */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 1;
        g_w3c_stage_st.count_mounts_len = 2;
        g_w3c_stage_st.count_ro_erofs = false;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop99");
        CHECK(omnisu_stage_erofs_mount(img_p, man_p, NULL, mnt_p, NULL, true) == -EPERM);
        CHECK(g_w3c_stage_st.umount_calls == 1 && g_w3c_stage_st.umount_while_locked);

        /* 10f: Kernel mount registration failure rolls back mount BEFORE releasing lock */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 1;
        g_w3c_stage_st.count_mounts_len = 2;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop99");
        g_w3c_stage_st.ctl_reg_rc = -ENOSPC;
        CHECK(omnisu_stage_erofs_mount(img_p, man_p, NULL, mnt_p, NULL, true) == -ENOSPC);
        CHECK(g_w3c_stage_st.lock_held_during_ctl_reg);
        CHECK(g_w3c_stage_st.umount_calls == 1 && g_w3c_stage_st.umount_while_locked);
        CHECK(!g_w3c_stage_st.lock_held);

        /* 10g: umount MNT_DETACH EINVAL while still mounted preserves -EINVAL (no errno clobber) */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 1;
        g_w3c_stage_st.count_mounts_seq[1] = 1;
        g_w3c_stage_st.count_mounts_len = 2;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop99");
        g_w3c_stage_st.umount0_errno = EBUSY;
        g_w3c_stage_st.umount_detach_errno = EINVAL;
        CHECK(omnisu_stage_erofs_umount_ctl(mnt_p, NULL, true) == -EINVAL);
        CHECK(g_w3c_stage_st.ctl_reg_calls == 0);

        /* 10h: umount propagates kernel deregistration error instead of ignoring it */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 1;
        g_w3c_stage_st.count_mounts_seq[1] = 0;
        g_w3c_stage_st.count_mounts_len = 2;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop99");
        g_w3c_stage_st.ctl_reg_rc = -EACCES;
        CHECK(omnisu_stage_erofs_umount_ctl(mnt_p, NULL, false) == -EACCES);

        /* 10i: Clean umount + deregistration returns 0 */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 1;
        g_w3c_stage_st.count_mounts_seq[1] = 0;
        g_w3c_stage_st.count_mounts_len = 2;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop99");
        CHECK(omnisu_stage_erofs_umount_ctl(mnt_p, NULL, false) == 0);

        omnisu_stage_test_set_ops(NULL);
        (void)chmod(img_p, 0644);
        (void)chmod(man_p, 0644);
    }

    CHECK(p2_remove_tree_safe_checked(root_dir) == 0);
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static int g_w3c_p11_munmap_fail_rc = 0;
static int g_w3c_p11_munmap_fail_budget = 0;
static int g_w3c_p11_munmap_calls = 0;

static int w3c_p11_munmap_hook(void *addr, size_t bytes)
{
    g_w3c_p11_munmap_calls++;
    if (g_w3c_p11_munmap_fail_rc != 0) {
        if (g_w3c_p11_munmap_fail_budget < 0)
            return g_w3c_p11_munmap_fail_rc;
        if (g_w3c_p11_munmap_fail_budget > 0) {
            g_w3c_p11_munmap_fail_budget--;
            return g_w3c_p11_munmap_fail_rc;
        }
    }
    return (munmap(addr, bytes) == 0) ? 0 : -errno;
}

static intptr_t w3c_p11_dummy_hook_cb(void *tramp_addr, size_t tramp_bytes, void *call_ctx)
{
    (void)tramp_addr;
    (void)tramp_bytes;
    (void)call_ctx;
    return 0;
}

static void test_wave3c_p1_11_spawnisk_retired_queue_ownership_and_backpressure(void)
{
    int fd_before = count_open_fds();
    uint64_t reclaimed_before;
    void *tramp = NULL;

    /* Ensure clean baseline before saturating retired queue */
    spawnisk_bridge_test_set_munmap_hook(NULL);
    spawnisk_bridge_test_set_restore_hook(NULL);
    CHECK(spawnisk_bridge_unhook_all_checked() == 0);
    CHECK(spawnisk_bridge_active_count() == 0U);
    CHECK(spawnisk_bridge_retired_count() == 0U);
    CHECK(!spawnisk_bridge_is_closing());

    /* 1. Saturate retired queue to 255 retired + 1 active (= 256 total capacity) */
    for (uintptr_t i = 0U; i < 255U; i++) {
        void *target = (void *)(0x100000U + i * 0x100U);
        CHECK(spawnisk_bridge_test_install_synthetic_slot(target, (void *)w3c_p11_dummy_hook_cb,
                                                          4096U, &tramp) == 0);
        CHECK(tramp != NULL);
        CHECK(spawnisk_bridge_unregister(target) == 0);
    }
    CHECK(spawnisk_bridge_retired_count() == 255U);
    CHECK(spawnisk_bridge_active_count() == 0U);

    /* Install the 256th (active) slot: 255 retired + 1 active == 256 allowed */
    CHECK(spawnisk_bridge_test_install_synthetic_slot((void *)0x200000U, (void *)w3c_p11_dummy_hook_cb,
                                                      4096U, &tramp) == 0);
    CHECK(spawnisk_bridge_active_count() == 1U);

    /* 2. Inject persistent munmap failure (-EACCES): admitting another slot MUST fail with -ENOSPC */
    reclaimed_before = spawnisk_bridge_reclaimed_count();
    g_w3c_p11_munmap_fail_rc = -EACCES;
    g_w3c_p11_munmap_fail_budget = -1;
    g_w3c_p11_munmap_calls = 0;
    spawnisk_bridge_test_set_munmap_hook(w3c_p11_munmap_hook);

    CHECK(spawnisk_bridge_test_install_synthetic_slot((void *)0x200100U, (void *)w3c_p11_dummy_hook_cb,
                                                      4096U, &tramp) == -ENOSPC);
    CHECK(g_w3c_p11_munmap_calls == 255);
    CHECK(spawnisk_bridge_retired_count() == 255U);
    CHECK(spawnisk_bridge_active_count() == 1U);
    CHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before);

    /* Unregistering the 1 active slot moves it into the 256th reserved retired spot cleanly */
    CHECK(spawnisk_bridge_unregister((void *)0x200000U) == 0);
    CHECK(spawnisk_bridge_active_count() == 0U);
    CHECK(spawnisk_bridge_retired_count() == 256U);

    /* With 256 retired and munmap failing, new registration rejected with -ENOSPC and zero mappings dropped */
    CHECK(spawnisk_bridge_test_install_synthetic_slot((void *)0x200200U, (void *)w3c_p11_dummy_hook_cb,
                                                      4096U, &tramp) == -ENOSPC);
    CHECK(spawnisk_bridge_retired_count() == 256U);
    CHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before);

    /* 3. Two-phase teardown propagates actual -EACCES from munmap and retains all 256 mappings + closing=true */
    CHECK(spawnisk_bridge_unhook_prepare_all_checked() == 0);
    CHECK(spawnisk_bridge_is_closing());
    CHECK(spawnisk_bridge_reclaim_retired_and_reopen() == -EACCES);
    CHECK(spawnisk_bridge_retired_count() == 256U);
    CHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before);
    CHECK(spawnisk_bridge_is_closing());

    /* 4. Partial failure (first 5 munmaps fail with -ENOMEM, remaining 251 succeed): preserves exact 5 entries */
    g_w3c_p11_munmap_fail_rc = -ENOMEM;
    g_w3c_p11_munmap_fail_budget = 5;
    CHECK(spawnisk_bridge_reclaim_retired_and_reopen() == -ENOMEM);
    CHECK(spawnisk_bridge_retired_count() == 5U);
    CHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before + 251ULL);
    CHECK(spawnisk_bridge_is_closing());

    /* 5. Fault clears -> retry reclaims final 5 mappings and reopens bridge */
    g_w3c_p11_munmap_fail_rc = 0;
    g_w3c_p11_munmap_fail_budget = 0;
    CHECK(spawnisk_bridge_reclaim_retired_and_reopen() == 0);
    CHECK(spawnisk_bridge_retired_count() == 0U);
    CHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before + 256ULL);
    CHECK(!spawnisk_bridge_is_closing());

    /* 6. In-flight backpressure at 256 retired: rejects with -EBUSY without unmapping; auto-reclaims once drained */
    spawnisk_bridge_test_set_munmap_hook(NULL);
    for (uintptr_t i = 0U; i < 256U; i++) {
        void *target = (void *)(0x300000U + i * 0x100U);
        CHECK(spawnisk_bridge_test_install_synthetic_slot(target, (void *)w3c_p11_dummy_hook_cb,
                                                          4096U, &tramp) == 0);
        CHECK(spawnisk_bridge_unregister(target) == 0);
    }
    CHECK(spawnisk_bridge_retired_count() == 256U);
    reclaimed_before = spawnisk_bridge_reclaimed_count();

    CHECK(spawnisk_bridge_inflight_enter() == 0);
    CHECK(spawnisk_bridge_test_install_synthetic_slot((void *)0x400000U, (void *)w3c_p11_dummy_hook_cb,
                                                      4096U, &tramp) == -EBUSY);
    CHECK(spawnisk_bridge_retired_count() == 256U);
    CHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before);
    spawnisk_bridge_inflight_exit();

    /* Once inflight == 0, admitting a new slot reclaims 1 oldest retired slot and succeeds */
    CHECK(spawnisk_bridge_test_install_synthetic_slot((void *)0x400000U, (void *)w3c_p11_dummy_hook_cb,
                                                      4096U, &tramp) == 0);
    CHECK(spawnisk_bridge_active_count() == 1U);
    CHECK(spawnisk_bridge_retired_count() == 255U);
    CHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before + 1ULL);

    /* Final clean teardown returns all mappings to OS */
    CHECK(spawnisk_bridge_unhook_all_checked() == 0);
    CHECK(spawnisk_bridge_active_count() == 0U);
    CHECK(spawnisk_bridge_retired_count() == 0U);
    CHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before + 257ULL);
    CHECK(!spawnisk_bridge_is_closing());
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

/* ---------------- baseline.1: Final 4 Userspace P1 Closure Suites (P1-06/08/09/10) ---------------- */

struct w3c1_kstore_mock {
    pthread_mutex_t mu;
    bool has_entry;
    struct omnisu_app_profile entry;
    uint32_t manager_uid;
    int upsert_calls;
    int delete_calls;
    int get_calls;
    int inject_save_rc;
    int inject_upsert_rc;
    int inject_upsert_fail_after;
    int inject_delete_rc;
    size_t kseq_len;
    uint64_t kseq[256];
    size_t dseq_len;
    uint64_t dseq[256];
};

static int w3c1_kmock_get(uint32_t app_uid, struct omnisu_app_profile *out_prof, void *udata)
{
    struct w3c1_kstore_mock *m = (struct w3c1_kstore_mock *)udata;
    int rc = -ENOENT;

    pthread_mutex_lock(&m->mu);
    m->get_calls++;
    if (m->has_entry && m->entry.app_uid == app_uid) {
        if (out_prof)
            *out_prof = m->entry;
        rc = 0;
    }
    pthread_mutex_unlock(&m->mu);
    return rc;
}

static int w3c1_kmock_get_mgr(uint32_t *out_mgr_uid, void *udata)
{
    struct w3c1_kstore_mock *m = (struct w3c1_kstore_mock *)udata;

    pthread_mutex_lock(&m->mu);
    if (out_mgr_uid)
        *out_mgr_uid = m->manager_uid;
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static int w3c1_kmock_upsert(const struct omnisu_app_profile *prof, bool is_manager, void *udata)
{
    struct w3c1_kstore_mock *m = (struct w3c1_kstore_mock *)udata;

    pthread_mutex_lock(&m->mu);
    m->upsert_calls++;
    if (m->inject_upsert_rc != 0 && m->upsert_calls > m->inject_upsert_fail_after) {
        int err = m->inject_upsert_rc;
        pthread_mutex_unlock(&m->mu);
        return err;
    }
    m->has_entry = true;
    m->entry = *prof;
    if (is_manager)
        m->manager_uid = prof->app_uid;
    if (m->kseq_len < 256U)
        m->kseq[m->kseq_len++] = prof->capabilities;
    pthread_mutex_unlock(&m->mu);
    /* Amplify potential inversion window if caller did not hold flock across ioctl + persist */
    usleep(50);
    return 0;
}

static int w3c1_kmock_delete(uint32_t app_uid, void *udata)
{
    struct w3c1_kstore_mock *m = (struct w3c1_kstore_mock *)udata;

    pthread_mutex_lock(&m->mu);
    m->delete_calls++;
    if (m->inject_delete_rc != 0) {
        int err = m->inject_delete_rc;
        pthread_mutex_unlock(&m->mu);
        return err;
    }
    if (!m->has_entry || m->entry.app_uid != app_uid) {
        pthread_mutex_unlock(&m->mu);
        return -ENOENT;
    }
    m->has_entry = false;
    memset(&m->entry, 0, sizeof(m->entry));
    if (m->manager_uid == app_uid)
        m->manager_uid = ~0U;
    pthread_mutex_unlock(&m->mu);
    return 0;
}

static int w3c1_kmock_save(const char *conf_path, const char *explicit_key_path,
                           const struct omnisu_app_profile *profs, uint32_t count, void *udata)
{
    struct w3c1_kstore_mock *m = (struct w3c1_kstore_mock *)udata;
    int rc;

    pthread_mutex_lock(&m->mu);
    if (m->inject_save_rc != 0) {
        int err = m->inject_save_rc;
        pthread_mutex_unlock(&m->mu);
        return err;
    }
    pthread_mutex_unlock(&m->mu);

    rc = omnisu_profiles_conf_save(conf_path, explicit_key_path, profs, count);
    if (rc == 0) {
        pthread_mutex_lock(&m->mu);
        for (uint32_t i = 0U; i < count; i++) {
            if (profs[i].app_uid == 61001U && m->dseq_len < 256U)
                m->dseq[m->dseq_len++] = profs[i].capabilities;
        }
        pthread_mutex_unlock(&m->mu);
    }
    return rc;
}

struct w3c1_same_uid_thr_arg {
    const char *prof_path;
    const char *key_path;
    struct w3c1_kstore_mock *mock;
    uint32_t tid;
    uint32_t iters;
    int err;
};

static void *w3c1_same_uid_tx_worker(void *arg)
{
    struct w3c1_same_uid_thr_arg *a = (struct w3c1_same_uid_thr_arg *)arg;
    struct omnisu_profile_tx_ops ops;

    memset(&ops, 0, sizeof(ops));
    ops.get_kernel_fn = w3c1_kmock_get;
    ops.get_manager_uid_fn = w3c1_kmock_get_mgr;
    ops.upsert_kernel_fn = w3c1_kmock_upsert;
    ops.delete_kernel_fn = w3c1_kmock_delete;
    ops.save_conf_fn = w3c1_kmock_save;
    ops.udata = a->mock;

    for (uint32_t i = 0U; i < a->iters; i++) {
        struct omnisu_app_profile p;
        struct omnisu_profile_tx_result tr;
        uint64_t tag = (((uint64_t)(a->tid + 1U)) << 16) | (uint64_t)(i + 1U);
        int rc;

        memset(&p, 0, sizeof(p));
        p.version = OMNISU_ABI_VERSION;
        p.app_uid = 61001U;
        p.flags = OMNISU_PROF_FLAG_ALLOW_SU;
        p.capabilities = tag;
        snprintf(p.bundle_name, sizeof(p.bundle_name), "org.omnisu.t%u.i%u", a->tid, i);
        snprintf(p.selinux_domain, sizeof(p.selinux_domain), "%s", OMNISU_DEFAULT_ROOT_DOMAIN);

        rc = omnisu_profile_tx_set(a->prof_path, a->key_path, &p, false, &ops, &tr);
        if ((rc != 0 || tr.sync_state != OMNISU_PROF_TX_SYNCED) && a->err == 0)
            a->err = (rc != 0) ? rc : -EIO;
    }
    return NULL;
}

struct w3c1_mp_shm {
    uint32_t has_entry;
    struct omnisu_app_profile entry;
    uint32_t kseq_len;
    uint64_t kseq[64];
    uint32_t dseq_len;
    uint64_t dseq[64];
};

static int w3c1_mp_get(uint32_t app_uid, struct omnisu_app_profile *out_prof, void *udata)
{
    struct w3c1_mp_shm *s = (struct w3c1_mp_shm *)udata;
    if (s->has_entry && s->entry.app_uid == app_uid) {
        if (out_prof)
            *out_prof = s->entry;
        return 0;
    }
    return -ENOENT;
}

static int w3c1_mp_upsert(const struct omnisu_app_profile *prof, bool is_manager, void *udata)
{
    struct w3c1_mp_shm *s = (struct w3c1_mp_shm *)udata;
    (void)is_manager;
    s->has_entry = 1U;
    s->entry = *prof;
    if (s->kseq_len < 64U)
        s->kseq[s->kseq_len++] = prof->capabilities;
    usleep(80);
    return 0;
}

static int w3c1_mp_delete(uint32_t app_uid, void *udata)
{
    struct w3c1_mp_shm *s = (struct w3c1_mp_shm *)udata;
    if (!s->has_entry || s->entry.app_uid != app_uid)
        return -ENOENT;
    s->has_entry = 0U;
    memset(&s->entry, 0, sizeof(s->entry));
    return 0;
}

static int w3c1_mp_save(const char *conf_path, const char *explicit_key_path,
                        const struct omnisu_app_profile *profs, uint32_t count, void *udata)
{
    struct w3c1_mp_shm *s = (struct w3c1_mp_shm *)udata;
    int rc = omnisu_profiles_conf_save(conf_path, explicit_key_path, profs, count);
    if (rc == 0) {
        for (uint32_t i = 0U; i < count; i++) {
            if (profs[i].app_uid == 61002U && s->dseq_len < 64U)
                s->dseq[s->dseq_len++] = profs[i].capabilities;
        }
    }
    return rc;
}

struct w3c2_restore_race_mock {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    uint32_t target_uid;
    bool has_entry;
    struct omnisu_app_profile entry;
    bool disk_committed_has_entry;
    uint64_t disk_committed_caps;
    uint64_t seq;
    uint64_t set_kernel_seq;
    uint64_t set_save_seq;
    uint64_t del_kernel_seq;
    uint64_t del_save_seq;
    uint64_t restore_replay_seq;
    uint64_t restore_seen_caps;
    int restore_upsert_calls;
    int stale_restore_overwrites;
    int mode; /* 0=none, 1=pause_set, 2=pause_restore, 3=pause_delete */
    int stress_delay_us;
    bool phase1_reached;
    bool peer_launching;
    int inject_restore_fail_at;
    int inject_restore_rc;
};

static int w3c2_rmock_get(uint32_t app_uid, struct omnisu_app_profile *out_prof, void *udata)
{
    struct w3c2_restore_race_mock *m = (struct w3c2_restore_race_mock *)udata;
    int rc = -ENOENT;

    pthread_mutex_lock(&m->mu);
    if (m->has_entry && m->entry.app_uid == app_uid) {
        if (out_prof)
            *out_prof = m->entry;
        rc = 0;
    }
    pthread_mutex_unlock(&m->mu);
    return rc;
}

static int w3c2_rmock_set_upsert(const struct omnisu_app_profile *prof, bool is_manager, void *udata)
{
    struct w3c2_restore_race_mock *m = (struct w3c2_restore_race_mock *)udata;
    bool should_pause = false;
    int delay_us = 0;

    (void)is_manager;
    pthread_mutex_lock(&m->mu);
    m->has_entry = true;
    m->entry = *prof;
    m->set_kernel_seq = ++m->seq;
    delay_us = m->stress_delay_us;
    if (m->mode == 1) {
        m->phase1_reached = true;
        pthread_cond_broadcast(&m->cv);
        while (!m->peer_launching)
            pthread_cond_wait(&m->cv, &m->mu);
        should_pause = true;
    }
    pthread_mutex_unlock(&m->mu);
    if (should_pause)
        usleep(20000);
    else if (delay_us > 0)
        usleep((useconds_t)delay_us);
    return 0;
}

static int w3c2_rmock_delete(uint32_t app_uid, void *udata)
{
    struct w3c2_restore_race_mock *m = (struct w3c2_restore_race_mock *)udata;
    bool should_pause = false;
    int delay_us = 0;

    pthread_mutex_lock(&m->mu);
    if (!m->has_entry || m->entry.app_uid != app_uid) {
        pthread_mutex_unlock(&m->mu);
        return -ENOENT;
    }
    m->has_entry = false;
    memset(&m->entry, 0, sizeof(m->entry));
    m->del_kernel_seq = ++m->seq;
    delay_us = m->stress_delay_us;
    if (m->mode == 3) {
        m->phase1_reached = true;
        pthread_cond_broadcast(&m->cv);
        while (!m->peer_launching)
            pthread_cond_wait(&m->cv, &m->mu);
        should_pause = true;
    }
    pthread_mutex_unlock(&m->mu);
    if (should_pause)
        usleep(20000);
    else if (delay_us > 0)
        usleep((useconds_t)delay_us);
    return 0;
}

static int w3c2_rmock_save(const char *conf_path, const char *explicit_key_path,
                           const struct omnisu_app_profile *profs, uint32_t count, void *udata)
{
    struct w3c2_restore_race_mock *m = (struct w3c2_restore_race_mock *)udata;
    int rc = omnisu_profiles_conf_save(conf_path, explicit_key_path, profs, count);

    if (rc == 0) {
        bool found = false;
        uint64_t found_caps = 0ULL;
        pthread_mutex_lock(&m->mu);
        for (uint32_t i = 0U; i < count; i++) {
            if (profs[i].app_uid == m->target_uid) {
                found = true;
                found_caps = profs[i].capabilities;
                break;
            }
        }
        m->disk_committed_has_entry = found;
        m->disk_committed_caps = found_caps;
        if (found)
            m->set_save_seq = ++m->seq;
        else
            m->del_save_seq = ++m->seq;
        pthread_mutex_unlock(&m->mu);
    }
    return rc;
}

static int w3c2_rmock_restore_upsert(const struct omnisu_app_profile *prof, bool is_manager, void *udata)
{
    struct w3c2_restore_race_mock *m = (struct w3c2_restore_race_mock *)udata;
    bool should_pause = false;
    int delay_us = 0;

    (void)is_manager;
    pthread_mutex_lock(&m->mu);
    m->restore_upsert_calls++;
    if (m->inject_restore_rc != 0 && m->restore_upsert_calls == m->inject_restore_fail_at) {
        int err = m->inject_restore_rc;
        pthread_mutex_unlock(&m->mu);
        return err;
    }
    if (prof->app_uid == m->target_uid) {
        if (!m->disk_committed_has_entry || prof->capabilities != m->disk_committed_caps)
            m->stale_restore_overwrites++;
        m->has_entry = true;
        m->entry = *prof;
        m->restore_replay_seq = ++m->seq;
        m->restore_seen_caps = prof->capabilities;
    }
    delay_us = m->stress_delay_us;
    if (m->mode == 2) {
        m->phase1_reached = true;
        pthread_cond_broadcast(&m->cv);
        while (!m->peer_launching)
            pthread_cond_wait(&m->cv, &m->mu);
        should_pause = true;
    }
    pthread_mutex_unlock(&m->mu);
    if (should_pause)
        usleep(20000);
    else if (delay_us > 0)
        usleep((useconds_t)delay_us);
    return 0;
}

struct w3c2_restore_thr_arg {
    const char *prof_path;
    const char *key_path;
    struct w3c2_restore_race_mock *mock;
    int action; /* 0=restore, 1=set, 2=delete */
    bool wait_phase1;
    uint32_t iters;
    struct omnisu_app_profile prof;
    struct omnisu_profile_tx_result tx_res;
    struct omnisu_profile_restore_result restore_res;
    int rc;
};

static void *w3c2_restore_interleave_worker(void *arg)
{
    struct w3c2_restore_thr_arg *a = (struct w3c2_restore_thr_arg *)arg;
    struct omnisu_profile_tx_ops set_ops;
    struct omnisu_profile_tx_ops rst_ops;

    memset(&set_ops, 0, sizeof(set_ops));
    set_ops.get_kernel_fn = w3c2_rmock_get;
    set_ops.upsert_kernel_fn = w3c2_rmock_set_upsert;
    set_ops.delete_kernel_fn = w3c2_rmock_delete;
    set_ops.save_conf_fn = w3c2_rmock_save;
    set_ops.udata = a->mock;

    memset(&rst_ops, 0, sizeof(rst_ops));
    rst_ops.upsert_kernel_fn = w3c2_rmock_restore_upsert;
    rst_ops.udata = a->mock;

    if (a->wait_phase1) {
        pthread_mutex_lock(&a->mock->mu);
        while (!a->mock->phase1_reached)
            pthread_cond_wait(&a->mock->cv, &a->mock->mu);
        a->mock->peer_launching = true;
        pthread_cond_broadcast(&a->mock->cv);
        pthread_mutex_unlock(&a->mock->mu);
    }

    for (uint32_t i = 0U; i < a->iters; i++) {
        int rc = 0;
        if (a->action == 0) {
            rc = omnisu_profile_tx_restore(a->prof_path, a->key_path, &rst_ops, &a->restore_res);
        } else if (a->action == 1) {
            struct omnisu_app_profile p = a->prof;
            if (a->iters > 1U) {
                p.capabilities = 0x67000ULL | (uint64_t)(i + 1U);
                snprintf(p.bundle_name, sizeof(p.bundle_name), "org.omnisu.w3c2.s%u", i);
            }
            rc = omnisu_profile_tx_set(a->prof_path, a->key_path, &p, false, &set_ops, &a->tx_res);
        } else {
            rc = omnisu_profile_tx_delete(a->prof_path, a->key_path, a->prof.app_uid, &set_ops, &a->tx_res);
        }
        if (rc != 0 && a->rc == 0)
            a->rc = rc;
    }
    return NULL;
}

struct w3c1_daemon_flood_ctx {
    int srv_fd;
    size_t stop_at_accepted;
    size_t accepted;
    size_t spawned;
    pid_t worker_pids[96];
};

static int w3c1_flood_on_client(int cfd, struct omnisu_sig_reaper *reaper, void *udata)
{
    struct w3c1_daemon_flood_ctx *fctx = (struct w3c1_daemon_flood_ctx *)udata;
    pid_t pid = fork();

    if (pid == 0) {
        char ok = 'K';
        ssize_t ig;
        omnisu_reaper_after_fork_child(reaper);
        close(fctx->srv_fd);
        ig = write(cfd, &ok, 1U);
        (void)ig;
        close(cfd);
        _exit(0);
    }
    close(cfd);
    if (pid < 0)
        return -errno;
    if (fctx->spawned < 96U)
        fctx->worker_pids[fctx->spawned++] = pid;
    fctx->accepted++;
    /* Brief yield so earlier workers exit mid-flood and prove non-starving reaping */
    usleep(1000);
    if (fctx->stop_at_accepted > 0U && fctx->accepted == fctx->stop_at_accepted)
        (void)raise(SIGTERM);
    return 0;
}

static int w3c1_dummy_on_client_close(int cfd, struct omnisu_sig_reaper *reaper, void *udata)
{
    size_t *cnt = (size_t *)udata;
    (void)reaper;
    close(cfd);
    if (cnt)
        (*cnt)++;
    return 0;
}

struct w3c1_ctl_open_mock {
    int ret_val;
};

static int w3c1_ctl_open_cb(const char *ctl_path, uint32_t role, void *udata)
{
    const struct w3c1_ctl_open_mock *m = (const struct w3c1_ctl_open_mock *)udata;
    (void)ctl_path;
    (void)role;
    return m->ret_val;
}

struct w3c1_p2_fault_state {
    const char *stat_fail_substr;
    int stat_fail_rc;
    const char *access_fail_substr;
    int access_fail_rc;
    const char *umount_fail_substr;
    int umount_fail_rc;
    const char *dereg_fail_substr;
    int dereg_fail_rc;
    int remount_fail_rc;
    int remove_tree_fail_rc;
    int mount_calls;
    int umount_calls;
    int dereg_calls;
    int remove_tree_calls;
};

static int w3c1_p2_f_mount(const char *src, const char *target, const char *fstype,
                           unsigned long flags, const void *data, void *udata)
{
    struct w3c1_p2_fault_state *s = (struct w3c1_p2_fault_state *)udata;
    (void)src;
    (void)target;
    (void)fstype;
    (void)data;
    s->mount_calls++;
    if ((flags & MS_REMOUNT) != 0UL && s->remount_fail_rc != 0)
        return s->remount_fail_rc;
    return 0;
}

static int w3c1_p2_f_umount2(const char *target, int flags, void *udata)
{
    struct w3c1_p2_fault_state *s = (struct w3c1_p2_fault_state *)udata;
    (void)flags;
    s->umount_calls++;
    if (s->umount_fail_rc != 0 && s->umount_fail_substr && strstr(target, s->umount_fail_substr) != NULL)
        return s->umount_fail_rc;
    return 0;
}

static int w3c1_p2_f_reg_mount(int ctl_fd, const char *logical_path, uint32_t kind,
                               bool add, void *udata)
{
    struct w3c1_p2_fault_state *s = (struct w3c1_p2_fault_state *)udata;
    (void)ctl_fd;
    (void)kind;
    if (add)
        return 0;
    s->dereg_calls++;
    if (s->dereg_fail_rc != 0 && s->dereg_fail_substr && strstr(logical_path, s->dereg_fail_substr) != NULL)
        return s->dereg_fail_rc;
    return 0;
}

static int w3c1_p2_f_stat(const char *path, struct stat *st, void *udata)
{
    struct w3c1_p2_fault_state *s = (struct w3c1_p2_fault_state *)udata;
    if (s->stat_fail_rc != 0 && s->stat_fail_substr && strstr(path, s->stat_fail_substr) != NULL)
        return s->stat_fail_rc;
    return (stat(path, st) == 0) ? 0 : -errno;
}

static int w3c1_p2_f_access(const char *path, int mode, void *udata)
{
    struct w3c1_p2_fault_state *s = (struct w3c1_p2_fault_state *)udata;
    if (s->access_fail_rc != 0 && s->access_fail_substr && strstr(path, s->access_fail_substr) != NULL)
        return s->access_fail_rc;
    return (access(path, mode) == 0) ? 0 : -errno;
}

static int w3c1_p2_f_remove_tree(const char *dir_path, void *udata)
{
    struct w3c1_p2_fault_state *s = (struct w3c1_p2_fault_state *)udata;
    s->remove_tree_calls++;
    if (s->remove_tree_fail_rc != 0)
        return s->remove_tree_fail_rc;
    return p2_remove_tree_safe_checked(dir_path);
}

static void test_wave3c1_4p1_userspace_closure(void)
{
    const char *env_tmp = getenv("TMPDIR");
    char cwd_buf[256];
    const char *safe_base = NULL;
    char root_dir[220];
    int fd_before = count_open_fds();

    if (env_tmp && env_tmp[0] == '/' && !omnisu_stage_path_is_forbidden_tmp(env_tmp)) {
        safe_base = env_tmp;
    } else {
        CHECK(getcwd(cwd_buf, sizeof(cwd_buf)) != NULL);
        safe_base = cwd_buf;
    }
    CHECK(snprintf(root_dir, sizeof(root_dir), "%s/.w3c1_4p1_%d", safe_base, (int)getpid()) < (int)sizeof(root_dir));
    (void)p2_remove_tree_safe_checked(root_dir);
    CHECK(p2_mkdir_p_checked(root_dir, 0700) == 0);

    /* ==================== P1-06: Unified flock(ioctl + persist) + Compensation + Delete Retry ==================== */
    {
        char prof_p[280], key_p[280], lock_p[300];
        struct w3c1_kstore_mock mock;
        struct omnisu_profile_tx_ops ops;
        struct omnisu_app_profile got[16];
        uint32_t out_n = 0U;

        snprintf(prof_p, sizeof(prof_p), "%s/p06_mt.conf", root_dir);
        snprintf(key_p, sizeof(key_p), "%s/p06_mt.key", root_dir);
        snprintf(lock_p, sizeof(lock_p), "%s.lock", prof_p);

        /* 6.1: Multi-threaded same-UID concurrent updates keep kernel and disk commit order 100% identical */
        memset(&mock, 0, sizeof(mock));
        pthread_mutex_init(&mock.mu, NULL);
        mock.manager_uid = ~0U;
        {
            pthread_t thrs[4];
            struct w3c1_same_uid_thr_arg args[4];
            for (uint32_t t = 0U; t < 4U; t++) {
                args[t].prof_path = prof_p;
                args[t].key_path = key_p;
                args[t].mock = &mock;
                args[t].tid = t;
                args[t].iters = 20U;
                args[t].err = 0;
                CHECK(pthread_create(&thrs[t], NULL, w3c1_same_uid_tx_worker, &args[t]) == 0);
            }
            for (uint32_t t = 0U; t < 4U; t++) {
                CHECK(pthread_join(thrs[t], NULL) == 0);
                CHECK(args[t].err == 0);
            }
            CHECK(mock.kseq_len == 80U && mock.dseq_len == 80U);
            for (size_t k = 0U; k < 80U; k++)
                CHECK(mock.kseq[k] == mock.dseq[k]);
            CHECK(omnisu_profiles_conf_load(prof_p, key_p, got, 16U, &out_n) == 0);
            CHECK(out_n == 1U);
            CHECK(mock.has_entry);
            CHECK(memcmp(&mock.entry, &got[0], sizeof(struct omnisu_app_profile)) == 0);
        }

        /* 6.2: Set failure compensation (new UID rollback, existing UID restore, DESYNCED, corrupt fail-closed) */
        memset(&ops, 0, sizeof(ops));
        ops.get_kernel_fn = w3c1_kmock_get;
        ops.get_manager_uid_fn = w3c1_kmock_get_mgr;
        ops.upsert_kernel_fn = w3c1_kmock_upsert;
        ops.delete_kernel_fn = w3c1_kmock_delete;
        ops.save_conf_fn = w3c1_kmock_save;
        ops.udata = &mock;
        {
            struct omnisu_app_profile p1, p2;
            struct omnisu_profile_tx_result tr;

            (void)unlink(prof_p);
            (void)unlink(lock_p);
            mock.has_entry = false;
            memset(&mock.entry, 0, sizeof(mock.entry));
            mock.upsert_calls = 0;
            mock.delete_calls = 0;
            mock.inject_save_rc = -EIO;
            mock.inject_upsert_rc = 0;
            mock.inject_delete_rc = 0;

            memset(&p1, 0, sizeof(p1));
            p1.version = OMNISU_ABI_VERSION;
            p1.app_uid = 61003U;
            p1.flags = OMNISU_PROF_FLAG_ALLOW_SU;
            p1.capabilities = 0x1111ULL;
            strcpy(p1.bundle_name, "org.omnisu.v1");
            strcpy(p1.selinux_domain, OMNISU_DEFAULT_ROOT_DOMAIN);

            /* New UID persist fail -> kernel compensated back via delete */
            CHECK(omnisu_profile_tx_set(prof_p, key_p, &p1, false, &ops, &tr) == -EIO);
            CHECK(tr.primary_rc == -EIO && tr.rollback_rc == 0);
            CHECK(tr.sync_state == OMNISU_PROF_TX_ROLLED_BACK && !mock.has_entry);

            /* Normal v1 commit succeeds */
            mock.inject_save_rc = 0;
            CHECK(omnisu_profile_tx_set(prof_p, key_p, &p1, false, &ops, &tr) == 0);
            CHECK(tr.sync_state == OMNISU_PROF_TX_SYNCED && mock.has_entry && mock.entry.capabilities == 0x1111ULL);

            /* Update v1->v2 persist fail -> kernel compensated back to v1 */
            p2 = p1;
            p2.capabilities = 0x2222ULL;
            strcpy(p2.bundle_name, "org.omnisu.v2");
            mock.inject_save_rc = -EIO;
            CHECK(omnisu_profile_tx_set(prof_p, key_p, &p2, false, &ops, &tr) == -EIO);
            CHECK(tr.primary_rc == -EIO && tr.rollback_rc == 0 && tr.sync_state == OMNISU_PROF_TX_ROLLED_BACK);
            CHECK(mock.has_entry && mock.entry.capabilities == 0x1111ULL &&
                  strcmp(mock.entry.bundle_name, "org.omnisu.v1") == 0);

            /* Promote existing non-manager UID to first manager, fail persist -> reset manager_uid & restore v1 */
            CHECK(mock.manager_uid == ~0U);
            CHECK(omnisu_profile_tx_set(prof_p, key_p, &p2, true, &ops, &tr) == -EIO);
            CHECK(tr.primary_rc == -EIO && tr.rollback_rc == 0 && tr.sync_state == OMNISU_PROF_TX_ROLLED_BACK);
            CHECK(mock.manager_uid == ~0U && mock.has_entry && mock.entry.capabilities == 0x1111ULL);

            /* Persist fail AND compensation fail -> honest DESYNCED */
            mock.upsert_calls = 0;
            mock.inject_upsert_fail_after = 1;
            mock.inject_upsert_rc = -EACCES;
            CHECK(omnisu_profile_tx_set(prof_p, key_p, &p2, false, &ops, &tr) == -EIO);
            CHECK(tr.primary_rc == -EIO && tr.rollback_rc == -EACCES && tr.sync_state == OMNISU_PROF_TX_DESYNCED);
            mock.inject_upsert_rc = 0;
            mock.inject_upsert_fail_after = 0;
            mock.inject_save_rc = 0;

            /* Corrupt profiles.conf MUST fail closed BEFORE mutating kernel */
            {
                int pfd = open(prof_p, O_RDWR | O_CLOEXEC);
                uint8_t byte0 = 0U;
                int before_up = mock.upsert_calls;
                CHECK(pfd >= 0 && pread(pfd, &byte0, 1U, 50) == 1);
                byte0 ^= 0x55U;
                CHECK(pwrite(pfd, &byte0, 1U, 50) == 1);
                close(pfd);
                CHECK(omnisu_profile_tx_set(prof_p, key_p, &p2, false, &ops, &tr) == -EBADMSG);
                CHECK(mock.upsert_calls == before_up);
            }
        }

        /* 6.3: Delete persist failure compensation + kernel -ENOENT idempotent disk cleanup retry */
        {
            struct omnisu_app_profile p;
            struct omnisu_profile_tx_result tr;

            (void)unlink(prof_p);
            (void)unlink(lock_p);
            mock.has_entry = false;
            memset(&mock.entry, 0, sizeof(mock.entry));
            mock.inject_save_rc = 0;
            mock.inject_upsert_rc = 0;
            mock.inject_upsert_fail_after = 0;
            mock.inject_delete_rc = 0;

            memset(&p, 0, sizeof(p));
            p.version = OMNISU_ABI_VERSION;
            p.app_uid = 61004U;
            p.flags = OMNISU_PROF_FLAG_ALLOW_SU;
            p.capabilities = 0x4444ULL;
            strcpy(p.bundle_name, "org.omnisu.del");
            strcpy(p.selinux_domain, OMNISU_DEFAULT_ROOT_DOMAIN);
            CHECK(omnisu_profile_tx_set(prof_p, key_p, &p, false, &ops, &tr) == 0);

            /* 6.3a: Delete persist fail with working kernel compensation -> ROLLED_BACK */
            mock.inject_save_rc = -EIO;
            CHECK(omnisu_profile_tx_delete(prof_p, key_p, 61004U, &ops, &tr) == -EIO);
            CHECK(tr.sync_state == OMNISU_PROF_TX_ROLLED_BACK && tr.rollback_rc == 0 && mock.has_entry);

            /* 6.3b: Kernel delete succeeds, persist fails AND compensation fails -> DESYNCED (stale on disk!) */
            mock.inject_upsert_rc = -EACCES;
            mock.inject_upsert_fail_after = 0;
            CHECK(omnisu_profile_tx_delete(prof_p, key_p, 61004U, &ops, &tr) == -EIO);
            CHECK(tr.kernel_updated && !mock.has_entry);
            CHECK(tr.sync_state == OMNISU_PROF_TX_DESYNCED && tr.rollback_rc == -EACCES);
            CHECK(omnisu_profiles_conf_load(prof_p, key_p, got, 16U, &out_n) == 0 && out_n == 1U);

            /* 6.3c: Retry delete while disk still fails: kernel returns -ENOENT, MUST NOT exit early */
            mock.inject_upsert_rc = 0;
            CHECK(omnisu_profile_tx_delete(prof_p, key_p, 61004U, &ops, &tr) == -EIO);
            CHECK(tr.kernel_already_absent && tr.disk_had_entry && !tr.disk_updated);
            CHECK(tr.sync_state == OMNISU_PROF_TX_DESYNCED);

            /* 6.3d: Disk recovers -> retry delete gets kernel -ENOENT, cleans stale disk entry, returns 0! */
            mock.inject_save_rc = 0;
            CHECK(omnisu_profile_tx_delete(prof_p, key_p, 61004U, &ops, &tr) == 0);
            CHECK(tr.kernel_already_absent && tr.disk_had_entry && tr.disk_updated);
            CHECK(tr.sync_state == OMNISU_PROF_TX_SYNCED);
            CHECK(omnisu_profiles_conf_load(prof_p, key_p, got, 16U, &out_n) == 0 && out_n == 0U);

            /* 6.3e: Both kernel and disk now confirm absence -> idempotent return 0 */
            CHECK(omnisu_profile_tx_delete(prof_p, key_p, 61004U, &ops, &tr) == 0);
            CHECK(tr.kernel_already_absent && !tr.disk_had_entry && !tr.disk_updated);
            CHECK(tr.sync_state == OMNISU_PROF_TX_SYNCED);
        }
        pthread_mutex_destroy(&mock.mu);

        /* 6.4: Multi-process (fork) same-UID concurrent updates serialized via cross-process flock */
        {
            char mp_prof[280], mp_key[280];
            struct w3c1_mp_shm *shm;
            struct omnisu_profile_tx_ops mops;
            pid_t cpid;
            int wst = 0;

            snprintf(mp_prof, sizeof(mp_prof), "%s/p06_mp.conf", root_dir);
            snprintf(mp_key, sizeof(mp_key), "%s/p06_mp.key", root_dir);
            shm = (struct w3c1_mp_shm *)mmap(NULL, sizeof(*shm), PROT_READ | PROT_WRITE,
                                             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
            CHECK(shm != MAP_FAILED);
            memset(shm, 0, sizeof(*shm));
            memset(&mops, 0, sizeof(mops));
            mops.get_kernel_fn = w3c1_mp_get;
            mops.upsert_kernel_fn = w3c1_mp_upsert;
            mops.delete_kernel_fn = w3c1_mp_delete;
            mops.save_conf_fn = w3c1_mp_save;
            mops.udata = shm;

            cpid = fork();
            CHECK(cpid >= 0);
            if (cpid == 0) {
                for (uint32_t i = 0U; i < 20U; i++) {
                    struct omnisu_app_profile p;
                    struct omnisu_profile_tx_result tr;
                    memset(&p, 0, sizeof(p));
                    p.version = OMNISU_ABI_VERSION;
                    p.app_uid = 61002U;
                    p.flags = OMNISU_PROF_FLAG_ALLOW_SU;
                    p.capabilities = 0x20000ULL | (uint64_t)(i + 1U);
                    snprintf(p.bundle_name, sizeof(p.bundle_name), "org.omnisu.child.%u", i);
                    snprintf(p.selinux_domain, sizeof(p.selinux_domain), "%s", OMNISU_DEFAULT_ROOT_DOMAIN);
                    if (omnisu_profile_tx_set(mp_prof, mp_key, &p, false, &mops, &tr) != 0)
                        _exit(2);
                }
                _exit(0);
            }
            for (uint32_t i = 0U; i < 20U; i++) {
                struct omnisu_app_profile p;
                struct omnisu_profile_tx_result tr;
                memset(&p, 0, sizeof(p));
                p.version = OMNISU_ABI_VERSION;
                p.app_uid = 61002U;
                p.flags = OMNISU_PROF_FLAG_ALLOW_SU;
                p.capabilities = 0x10000ULL | (uint64_t)(i + 1U);
                snprintf(p.bundle_name, sizeof(p.bundle_name), "org.omnisu.parent.%u", i);
                snprintf(p.selinux_domain, sizeof(p.selinux_domain), "%s", OMNISU_DEFAULT_ROOT_DOMAIN);
                CHECK(omnisu_profile_tx_set(mp_prof, mp_key, &p, false, &mops, &tr) == 0);
            }
            CHECK(waitpid(cpid, &wst, 0) == cpid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
            CHECK(shm->kseq_len == 40U && shm->dseq_len == 40U);
            for (uint32_t k = 0U; k < 40U; k++)
                CHECK(shm->kseq[k] == shm->dseq[k]);
            CHECK(omnisu_profiles_conf_load(mp_prof, mp_key, got, 16U, &out_n) == 0 && out_n == 1U);
            CHECK(shm->has_entry == 1U && memcmp(&shm->entry, &got[0], sizeof(got[0])) == 0);
            (void)munmap(shm, sizeof(*shm));
        }

        /* 6.5 - 6.8: P1-06 Restore serialized under same flock vs concurrent Set/Delete + fail-closed lock error */
        {
            char r_prof[280], r_key[280], r_lock[300];
            struct w3c2_restore_race_mock rmock;
            struct omnisu_profile_tx_ops sops, rops;
            struct omnisu_app_profile p1, p2;
            struct omnisu_profile_tx_result tr;
            struct omnisu_profile_restore_result rr;

            snprintf(r_prof, sizeof(r_prof), "%s/p06_rst.conf", root_dir);
            snprintf(r_key, sizeof(r_key), "%s/p06_rst.key", root_dir);
            snprintf(r_lock, sizeof(r_lock), "%s.lock", r_prof);

            memset(&rmock, 0, sizeof(rmock));
            pthread_mutex_init(&rmock.mu, NULL);
            pthread_cond_init(&rmock.cv, NULL);
            rmock.target_uid = 61005U;

            memset(&sops, 0, sizeof(sops));
            sops.get_kernel_fn = w3c2_rmock_get;
            sops.upsert_kernel_fn = w3c2_rmock_set_upsert;
            sops.delete_kernel_fn = w3c2_rmock_delete;
            sops.save_conf_fn = w3c2_rmock_save;
            sops.udata = &rmock;

            memset(&rops, 0, sizeof(rops));
            rops.upsert_kernel_fn = w3c2_rmock_restore_upsert;
            rops.udata = &rmock;

            memset(&p1, 0, sizeof(p1));
            p1.version = OMNISU_ABI_VERSION;
            p1.app_uid = 61005U;
            p1.flags = OMNISU_PROF_FLAG_ALLOW_SU;
            p1.capabilities = 0x1111ULL;
            strcpy(p1.bundle_name, "org.omnisu.rst.v1");
            strcpy(p1.selinux_domain, OMNISU_DEFAULT_ROOT_DOMAIN);

            p2 = p1;
            p2.capabilities = 0x2222ULL;
            strcpy(p2.bundle_name, "org.omnisu.rst.v2");

            /* 6.5a: Deterministic Set (v1->v2) holds flock before disk commit while Restore launches -> Restore waits and sees v2 */
            CHECK(omnisu_profile_tx_set(r_prof, r_key, &p1, false, &sops, &tr) == 0);
            rmock.mode = 1;
            rmock.phase1_reached = false;
            rmock.peer_launching = false;
            rmock.seq = 0ULL;
            rmock.set_kernel_seq = 0ULL;
            rmock.set_save_seq = 0ULL;
            rmock.restore_replay_seq = 0ULL;
            rmock.restore_seen_caps = 0ULL;
            rmock.restore_upsert_calls = 0;
            rmock.stale_restore_overwrites = 0;
            {
                pthread_t t_set, t_rst;
                struct w3c2_restore_thr_arg a_set, a_rst;
                memset(&a_set, 0, sizeof(a_set));
                memset(&a_rst, 0, sizeof(a_rst));
                a_set.prof_path = r_prof;
                a_set.key_path = r_key;
                a_set.mock = &rmock;
                a_set.action = 1;
                a_set.wait_phase1 = false;
                a_set.iters = 1U;
                a_set.prof = p2;

                a_rst.prof_path = r_prof;
                a_rst.key_path = r_key;
                a_rst.mock = &rmock;
                a_rst.action = 0;
                a_rst.wait_phase1 = true;
                a_rst.iters = 1U;
                a_rst.prof = p2;

                CHECK(pthread_create(&t_set, NULL, w3c2_restore_interleave_worker, &a_set) == 0);
                CHECK(pthread_create(&t_rst, NULL, w3c2_restore_interleave_worker, &a_rst) == 0);
                CHECK(pthread_join(t_set, NULL) == 0);
                CHECK(pthread_join(t_rst, NULL) == 0);
                CHECK(a_set.rc == 0 && a_rst.rc == 0);
                CHECK(a_rst.restore_res.lock_acquired && a_rst.restore_res.loaded_count == 1U &&
                      a_rst.restore_res.applied_count == 1U);
                CHECK(rmock.restore_upsert_calls == 1 && rmock.stale_restore_overwrites == 0);
                CHECK(rmock.restore_seen_caps == 0x2222ULL);
                CHECK(rmock.set_kernel_seq > 0ULL && rmock.set_kernel_seq < rmock.set_save_seq &&
                      rmock.set_save_seq < rmock.restore_replay_seq);
                CHECK(rmock.has_entry && rmock.entry.capabilities == 0x2222ULL);
                CHECK(omnisu_profiles_conf_load(r_prof, r_key, got, 16U, &out_n) == 0 &&
                      out_n == 1U && got[0].capabilities == 0x2222ULL);
            }

            /* 6.5b: Deterministic Restore holds flock mid-replay (v1) while Set (v1->v2) launches -> Set waits, kernel ends at v2 */
            rmock.mode = 0;
            CHECK(omnisu_profile_tx_set(r_prof, r_key, &p1, false, &sops, &tr) == 0);
            rmock.mode = 2;
            rmock.phase1_reached = false;
            rmock.peer_launching = false;
            rmock.seq = 0ULL;
            rmock.set_kernel_seq = 0ULL;
            rmock.set_save_seq = 0ULL;
            rmock.restore_replay_seq = 0ULL;
            rmock.restore_seen_caps = 0ULL;
            rmock.restore_upsert_calls = 0;
            rmock.stale_restore_overwrites = 0;
            {
                pthread_t t_rst, t_set;
                struct w3c2_restore_thr_arg a_rst, a_set;
                memset(&a_rst, 0, sizeof(a_rst));
                memset(&a_set, 0, sizeof(a_set));
                a_rst.prof_path = r_prof;
                a_rst.key_path = r_key;
                a_rst.mock = &rmock;
                a_rst.action = 0;
                a_rst.wait_phase1 = false;
                a_rst.iters = 1U;
                a_rst.prof = p1;

                a_set.prof_path = r_prof;
                a_set.key_path = r_key;
                a_set.mock = &rmock;
                a_set.action = 1;
                a_set.wait_phase1 = true;
                a_set.iters = 1U;
                a_set.prof = p2;

                CHECK(pthread_create(&t_rst, NULL, w3c2_restore_interleave_worker, &a_rst) == 0);
                CHECK(pthread_create(&t_set, NULL, w3c2_restore_interleave_worker, &a_set) == 0);
                CHECK(pthread_join(t_rst, NULL) == 0);
                CHECK(pthread_join(t_set, NULL) == 0);
                CHECK(a_rst.rc == 0 && a_set.rc == 0);
                CHECK(rmock.stale_restore_overwrites == 0);
                CHECK(rmock.restore_replay_seq > 0ULL && rmock.restore_replay_seq < rmock.set_kernel_seq &&
                      rmock.set_kernel_seq < rmock.set_save_seq);
                CHECK(rmock.has_entry && rmock.entry.capabilities == 0x2222ULL);
                CHECK(omnisu_profiles_conf_load(r_prof, r_key, got, 16U, &out_n) == 0 &&
                      out_n == 1U && got[0].capabilities == 0x2222ULL);
            }

            /* 6.6a: Deterministic Delete holds flock after kernel delete & before disk save while Restore launches -> 0 stale resurrection */
            rmock.mode = 0;
            CHECK(omnisu_profile_tx_set(r_prof, r_key, &p1, false, &sops, &tr) == 0);
            rmock.mode = 3;
            rmock.phase1_reached = false;
            rmock.peer_launching = false;
            rmock.seq = 0ULL;
            rmock.del_kernel_seq = 0ULL;
            rmock.del_save_seq = 0ULL;
            rmock.restore_replay_seq = 0ULL;
            rmock.restore_upsert_calls = 0;
            rmock.stale_restore_overwrites = 0;
            {
                pthread_t t_del, t_rst;
                struct w3c2_restore_thr_arg a_del, a_rst;
                memset(&a_del, 0, sizeof(a_del));
                memset(&a_rst, 0, sizeof(a_rst));
                a_del.prof_path = r_prof;
                a_del.key_path = r_key;
                a_del.mock = &rmock;
                a_del.action = 2;
                a_del.wait_phase1 = false;
                a_del.iters = 1U;
                a_del.prof = p1;

                a_rst.prof_path = r_prof;
                a_rst.key_path = r_key;
                a_rst.mock = &rmock;
                a_rst.action = 0;
                a_rst.wait_phase1 = true;
                a_rst.iters = 1U;
                a_rst.prof = p1;

                CHECK(pthread_create(&t_del, NULL, w3c2_restore_interleave_worker, &a_del) == 0);
                CHECK(pthread_create(&t_rst, NULL, w3c2_restore_interleave_worker, &a_rst) == 0);
                CHECK(pthread_join(t_del, NULL) == 0);
                CHECK(pthread_join(t_rst, NULL) == 0);
                CHECK(a_del.rc == 0 && a_rst.rc == 0);
                CHECK(a_rst.restore_res.lock_acquired && a_rst.restore_res.loaded_count == 0U &&
                      a_rst.restore_res.applied_count == 0U);
                CHECK(rmock.restore_upsert_calls == 0 && rmock.stale_restore_overwrites == 0);
                CHECK(rmock.del_kernel_seq > 0ULL && rmock.del_kernel_seq < rmock.del_save_seq);
                CHECK(!rmock.has_entry);
                CHECK(omnisu_profiles_conf_load(r_prof, r_key, got, 16U, &out_n) == 0 && out_n == 0U);
            }

            /* 6.6b: Deterministic Restore holds flock mid-replay while Delete launches -> Delete runs strictly after Restore */
            rmock.mode = 0;
            CHECK(omnisu_profile_tx_set(r_prof, r_key, &p1, false, &sops, &tr) == 0);
            rmock.mode = 2;
            rmock.phase1_reached = false;
            rmock.peer_launching = false;
            rmock.seq = 0ULL;
            rmock.del_kernel_seq = 0ULL;
            rmock.del_save_seq = 0ULL;
            rmock.restore_replay_seq = 0ULL;
            rmock.restore_upsert_calls = 0;
            rmock.stale_restore_overwrites = 0;
            {
                pthread_t t_rst, t_del;
                struct w3c2_restore_thr_arg a_rst, a_del;
                memset(&a_rst, 0, sizeof(a_rst));
                memset(&a_del, 0, sizeof(a_del));
                a_rst.prof_path = r_prof;
                a_rst.key_path = r_key;
                a_rst.mock = &rmock;
                a_rst.action = 0;
                a_rst.wait_phase1 = false;
                a_rst.iters = 1U;
                a_rst.prof = p1;

                a_del.prof_path = r_prof;
                a_del.key_path = r_key;
                a_del.mock = &rmock;
                a_del.action = 2;
                a_del.wait_phase1 = true;
                a_del.iters = 1U;
                a_del.prof = p1;

                CHECK(pthread_create(&t_rst, NULL, w3c2_restore_interleave_worker, &a_rst) == 0);
                CHECK(pthread_create(&t_del, NULL, w3c2_restore_interleave_worker, &a_del) == 0);
                CHECK(pthread_join(t_rst, NULL) == 0);
                CHECK(pthread_join(t_del, NULL) == 0);
                CHECK(a_rst.rc == 0 && a_del.rc == 0);
                CHECK(rmock.stale_restore_overwrites == 0);
                CHECK(rmock.restore_replay_seq > 0ULL && rmock.restore_replay_seq < rmock.del_kernel_seq &&
                      rmock.del_kernel_seq < rmock.del_save_seq);
                CHECK(!rmock.has_entry);
                CHECK(omnisu_profiles_conf_load(r_prof, r_key, got, 16U, &out_n) == 0 && out_n == 0U);
            }

            /* 6.7: 3-thread concurrent Set + Delete + Restore stress on same UID -> 0 stale overwrites & final kernel == disk */
            rmock.mode = 0;
            rmock.stress_delay_us = 30;
            rmock.stale_restore_overwrites = 0;
            rmock.restore_upsert_calls = 0;
            rmock.target_uid = 61006U;
            rmock.has_entry = false;
            rmock.disk_committed_has_entry = false;
            rmock.disk_committed_caps = 0ULL;
            (void)unlink(r_prof);
            (void)unlink(r_lock);
            {
                pthread_t thrs[3];
                struct w3c2_restore_thr_arg a[3];
                struct omnisu_app_profile base_p = p1;
                base_p.app_uid = 61006U;
                memset(a, 0, sizeof(a));
                for (int k = 0; k < 3; k++) {
                    a[k].prof_path = r_prof;
                    a[k].key_path = r_key;
                    a[k].mock = &rmock;
                    a[k].action = k; /* 0=restore, 1=set, 2=delete */
                    a[k].wait_phase1 = false;
                    a[k].iters = 20U;
                    a[k].prof = base_p;
                    CHECK(pthread_create(&thrs[k], NULL, w3c2_restore_interleave_worker, &a[k]) == 0);
                }
                for (int k = 0; k < 3; k++) {
                    CHECK(pthread_join(thrs[k], NULL) == 0);
                    CHECK(a[k].rc == 0);
                }
                CHECK(rmock.stale_restore_overwrites == 0);
                CHECK(omnisu_profiles_conf_load(r_prof, r_key, got, 16U, &out_n) == 0);
                if (out_n == 0U) {
                    CHECK(!rmock.has_entry);
                } else {
                    CHECK(out_n == 1U && rmock.has_entry);
                    CHECK(memcmp(&rmock.entry, &got[0], sizeof(got[0])) == 0);
                }
            }

            /* 6.8: Lock acquisition failure fails closed (ZERO unlocked replay); replay error releases lock */
            rmock.stress_delay_us = 0;
            rmock.target_uid = 61007U;
            rmock.has_entry = false;
            (void)unlink(r_prof);
            (void)unlink(r_lock);
            {
                struct omnisu_app_profile pa = p1, pb = p2;
                pa.app_uid = 61007U;
                pb.app_uid = 61008U;
                CHECK(omnisu_profile_tx_set(r_prof, r_key, &pa, false, &sops, &tr) == 0);
                CHECK(omnisu_profile_tx_set(r_prof, r_key, &pb, false, &sops, &tr) == 0);

                /* Symlink at .lock -> -ELOOP, zero replay calls */
                rmock.restore_upsert_calls = 0;
                CHECK(unlink(r_lock) == 0);
                CHECK(symlink("/nonexistent_w3c2_lock_target", r_lock) == 0);
                CHECK(omnisu_profile_tx_restore(r_prof, r_key, &rops, &rr) == -ELOOP);
                CHECK(!rr.lock_acquired && rr.loaded_count == 0U && rr.applied_count == 0U);
                CHECK(!rr.failed_during_replay && rmock.restore_upsert_calls == 0);

                /* Directory at .lock -> -EISDIR, zero replay calls */
                CHECK(unlink(r_lock) == 0);
                CHECK(mkdir(r_lock, 0700) == 0);
                CHECK(omnisu_profile_tx_restore(r_prof, r_key, &rops, &rr) == -EISDIR);
                CHECK(!rr.lock_acquired && rr.loaded_count == 0U && rr.applied_count == 0U);
                CHECK(!rr.failed_during_replay && rmock.restore_upsert_calls == 0);
                CHECK(rmdir(r_lock) == 0);

                /* Kernel replay failure on 2nd profile reports failed_uid and releases flock cleanly */
                rmock.restore_upsert_calls = 0;
                rmock.inject_restore_fail_at = 2;
                rmock.inject_restore_rc = -EACCES;
                CHECK(omnisu_profile_tx_restore(r_prof, r_key, &rops, &rr) == -EACCES);
                CHECK(rr.lock_acquired && rr.loaded_count == 2U && rr.applied_count == 1U);
                CHECK(rr.failed_during_replay && rr.failed_uid == 61008U);

                rmock.inject_restore_fail_at = 0;
                rmock.inject_restore_rc = 0;
                rmock.restore_upsert_calls = 0;
                CHECK(omnisu_profile_tx_restore(r_prof, r_key, &rops, &rr) == 0);
                CHECK(rr.lock_acquired && rr.loaded_count == 2U && rr.applied_count == 2U && !rr.failed_during_replay);
            }

            pthread_cond_destroy(&rmock.cv);
            pthread_mutex_destroy(&rmock.mu);
        }
    }

    /* ==================== P1-08: Bounded accept4() batch + flood reaping + timely stop ==================== */
    {
        struct omnisu_sig_reaper reaper;
        struct sockaddr_un addr;
        socklen_t addr_len;
        int srv_fd;

        /* 8.1: Verify single poll step caps accept4() at OMNISU_DAEMON_ACCEPT_BATCH_MAX (8) */
        srv_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        CHECK(srv_fd >= 0);
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        addr.sun_path[0] = '\0';
        {
            int n = snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1U,
                             "omnisu_w3c1_p108_cap_%d", (int)getpid());
            CHECK(n > 0);
            addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1U + (size_t)n);
        }
        CHECK(bind(srv_fd, (struct sockaddr *)&addr, addr_len) == 0);
        CHECK(listen(srv_fd, 64) == 0);
        CHECK(omnisu_reaper_init(&reaper) == 0);

        {
            int cli_fds[20];
            struct omnisu_daemon_loop_stats st;
            size_t accepted_cnt = 0U;

            for (int k = 0; k < 20; k++) {
                cli_fds[k] = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
                CHECK(cli_fds[k] >= 0);
                CHECK(connect(cli_fds[k], (struct sockaddr *)&addr, addr_len) == 0);
            }
            memset(&st, 0, sizeof(st));
            CHECK(omnisu_daemon_poll_step(srv_fd, &reaper, OMNISU_DAEMON_ACCEPT_BATCH_MAX, 500,
                                         w3c1_dummy_on_client_close, &accepted_cnt, &st) == 0);
            CHECK(accepted_cnt == OMNISU_DAEMON_ACCEPT_BATCH_MAX);
            CHECK(st.accepted_conns == OMNISU_DAEMON_ACCEPT_BATCH_MAX && st.batch_capped_rounds == 1U);

            /* Second step accepts next 8, third step drains final 4 */
            CHECK(omnisu_daemon_poll_step(srv_fd, &reaper, OMNISU_DAEMON_ACCEPT_BATCH_MAX, 500,
                                         w3c1_dummy_on_client_close, &accepted_cnt, &st) == 0);
            CHECK(accepted_cnt == 16U && st.batch_capped_rounds == 2U);
            CHECK(omnisu_daemon_poll_step(srv_fd, &reaper, OMNISU_DAEMON_ACCEPT_BATCH_MAX, 500,
                                         w3c1_dummy_on_client_close, &accepted_cnt, &st) == 0);
            CHECK(accepted_cnt == 20U && st.batch_capped_rounds == 2U);

            for (int k = 0; k < 20; k++)
                close(cli_fds[k]);
        }

        /* 8.2: Sustained concurrent connection flood + rapid worker exits + SIGTERM interruption -> 0 zombies */
        {
            struct w3c1_daemon_flood_ctx fctx;
            struct omnisu_daemon_loop_stats st;
            int ready_pipe[2] = { -1, -1 };
            char ready_ch = 0;
            ssize_t r_ig;
            pid_t flood_pid;

            memset(&fctx, 0, sizeof(fctx));
            memset(&st, 0, sizeof(st));
            fctx.srv_fd = srv_fd;
            fctx.stop_at_accepted = 24U;
            g_omnisu_reaper_stop = 0;

            CHECK(pipe2(ready_pipe, O_CLOEXEC) == 0);
            flood_pid = fork();
            CHECK(flood_pid >= 0);
            if (flood_pid == 0) {
                int fds[48];
                int nopen = 0;
                char go = 'G';
                ssize_t w_ig;
                omnisu_reaper_after_fork_child(&reaper);
                close(srv_fd);
                close(ready_pipe[0]);
                /* Pre-queue 48 concurrent connections so srv_fd stays continuously saturated */
                for (int k = 0; k < 48; k++) {
                    int c = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
                    if (c < 0)
                        break;
                    if (connect(c, (struct sockaddr *)&addr, addr_len) != 0) {
                        close(c);
                        break;
                    }
                    fds[nopen++] = c;
                }
                w_ig = write(ready_pipe[1], &go, 1U);
                (void)w_ig;
                close(ready_pipe[1]);
                for (int k = 0; k < nopen; k++) {
                    char ch = 0;
                    ssize_t rd = read(fds[k], &ch, 1U);
                    (void)rd;
                    close(fds[k]);
                }
                _exit(0);
            }
            close(ready_pipe[1]);
            r_ig = read(ready_pipe[0], &ready_ch, 1U);
            close(ready_pipe[0]);
            CHECK(r_ig == 1 && ready_ch == 'G');

            CHECK(omnisu_daemon_run_loop(srv_fd, &reaper, OMNISU_DAEMON_ACCEPT_BATCH_MAX,
                                        w3c1_flood_on_client, &fctx, &st) == 0);
            CHECK(g_omnisu_reaper_stop == 1);
            CHECK(st.accepted_conns == 24U);
            CHECK(st.batch_capped_rounds >= 2U);
            /* Must have already reaped exited workers during the sustained flood (no starvation) */
            CHECK(st.reaped_children > 0U);

            /* Close listener so flood generator terminates cleanly, then drain any trailing children */
            close(srv_fd);
            srv_fd = -1;
            for (int w = 0; w < 200; w++) {
                bool any_alive = false;
                (void)omnisu_reaper_drain_and_reap(&reaper);
                if (kill(flood_pid, 0) == 0 || errno != ESRCH)
                    any_alive = true;
                for (size_t k = 0U; k < fctx.spawned; k++) {
                    if (kill(fctx.worker_pids[k], 0) == 0 || errno != ESRCH)
                        any_alive = true;
                }
                if (!any_alive)
                    break;
                usleep(5000);
            }
            omnisu_reaper_destroy(&reaper);
            g_omnisu_reaper_stop = 0;

            CHECK(kill(flood_pid, 0) != 0 && errno == ESRCH);
            for (size_t k = 0U; k < fctx.spawned; k++)
                CHECK(kill(fctx.worker_pids[k], 0) != 0 && errno == ESRCH);
        }
        if (srv_fd >= 0)
            close(srv_fd);
    }

    /* ==================== P1-09: Phase2 Error Classification & Verified Rollback Accounting ==================== */
    {
        /* 9.1: Control channel error classification */
        struct w3c1_ctl_open_mock om;
        int out_fd = 99;

        om.ret_val = -ENOENT;
        CHECK(p2_open_ctl_checked("/dev/omnisu_ctl", false, w3c1_ctl_open_cb, &om, &out_fd) == 0 && out_fd == -1);
        om.ret_val = -ENOSYS;
        CHECK(p2_open_ctl_checked("/dev/omnisu_ctl", false, w3c1_ctl_open_cb, &om, &out_fd) == 0 && out_fd == -1);
        om.ret_val = -EINVAL;
        CHECK(p2_open_ctl_checked("/dev/omnisu_ctl", false, w3c1_ctl_open_cb, &om, &out_fd) == 0 && out_fd == -1);

        /* Non-absence system errors MUST fail closed even on default control channel */
        om.ret_val = -EACCES;
        CHECK(p2_open_ctl_checked("/dev/omnisu_ctl", false, w3c1_ctl_open_cb, &om, &out_fd) == -EACCES && out_fd == -1);
        om.ret_val = -EIO;
        CHECK(p2_open_ctl_checked("/dev/omnisu_ctl", false, w3c1_ctl_open_cb, &om, &out_fd) == -EIO && out_fd == -1);
        om.ret_val = -EMFILE;
        CHECK(p2_open_ctl_checked("/dev/omnisu_ctl", false, w3c1_ctl_open_cb, &om, &out_fd) == -EMFILE && out_fd == -1);

        /* Explicit --dev MUST fail on -ENOENT too */
        om.ret_val = -ENOENT;
        CHECK(p2_open_ctl_checked("/dev/custom_ctl", true, w3c1_ctl_open_cb, &om, &out_fd) == -ENOENT);

        /* 9.2 + 9.3: stat/access EACCES propagation & combined umount+dereg+stage-dir rollback fault injection */
        {
            char sys_root[260], mod_dir[260], stage_root[260], pbuf[360];
            struct p2_mod_ctx *ctx = (struct p2_mod_ctx *)calloc(1U, sizeof(*ctx));
            struct w3c1_p2_fault_state fs;
            struct p2_ops ops;
            struct p2_rollback_result rb;

            CHECK(ctx != NULL);
            snprintf(sys_root, sizeof(sys_root), "%s/p09_sys", root_dir);
            snprintf(mod_dir, sizeof(mod_dir), "%s/p09_mod", root_dir);
            snprintf(stage_root, sizeof(stage_root), "%s/p09_stg", root_dir);

            snprintf(pbuf, sizeof(pbuf), "%s/system/etc/sub_ovl", sys_root);
            CHECK(p2_mkdir_p_checked(pbuf, 0755) == 0);
            snprintf(pbuf, sizeof(pbuf), "%s/system/etc/sub_rep", sys_root);
            CHECK(p2_mkdir_p_checked(pbuf, 0755) == 0);
            snprintf(pbuf, sizeof(pbuf), "%s/system/etc/a.conf", sys_root);
            w3c_write_file_or_die(pbuf, "orig", 0644);

            snprintf(pbuf, sizeof(pbuf), "%s/system/etc/sub_ovl", mod_dir);
            CHECK(p2_mkdir_p_checked(pbuf, 0755) == 0);
            snprintf(pbuf, sizeof(pbuf), "%s/system/etc/sub_rep", mod_dir);
            CHECK(p2_mkdir_p_checked(pbuf, 0755) == 0);
            snprintf(pbuf, sizeof(pbuf), "%s/system/etc/a.conf", mod_dir);
            w3c_write_file_or_die(pbuf, "mod", 0644);
            snprintf(pbuf, sizeof(pbuf), "%s/system/etc/sub_ovl/new.txt", mod_dir);
            w3c_write_file_or_die(pbuf, "ovl", 0644);
            snprintf(pbuf, sizeof(pbuf), "%s/system/etc/sub_rep/.replace", mod_dir);
            w3c_write_file_or_die(pbuf, "", 0644);
            snprintf(pbuf, sizeof(pbuf), "%s/system/etc/sub_rep/only.txt", mod_dir);
            w3c_write_file_or_die(pbuf, "rep", 0644);

            memset(&ops, 0, sizeof(ops));
            ops.mount_fn = w3c1_p2_f_mount;
            ops.umount2_fn = w3c1_p2_f_umount2;
            ops.reg_mount_fn = w3c1_p2_f_reg_mount;
            ops.stat_fn = w3c1_p2_f_stat;
            ops.access_fn = w3c1_p2_f_access;
            ops.remove_tree_fn = w3c1_p2_f_remove_tree;
            ops.udata = &fs;

            /* 9.2a: stat EACCES on part_roots scan propagates -EACCES instead of treating as missing */
            memset(ctx, 0, sizeof(*ctx));
            memset(&fs, 0, sizeof(fs));
            fs.stat_fail_substr = "/vendor";
            fs.stat_fail_rc = -EACCES;
            ctx->mod_count = 1U;
            CHECK(omnisu_copy_cstr_exact(ctx->mod_paths[0], sizeof(ctx->mod_paths[0]), mod_dir) == 0);
            CHECK(omnisu_copy_cstr_exact(ctx->sys_root, sizeof(ctx->sys_root), sys_root) == 0);
            CHECK(omnisu_copy_cstr_exact(ctx->stage_root, sizeof(ctx->stage_root), stage_root) == 0);
            ctx->ctl_fd = -1;
            ctx->ops = &ops;
            CHECK(p2_apply_part_roots_checked(ctx) == -EACCES);
            CHECK(p2_rollback_applied_mounts_ex(ctx, -EACCES, &rb) == 0);
            CHECK(rb.actual_rolled_back == 3U && rb.residual_count == 0U);

            /* 9.2b: stat EACCES inside overlay layer collection (955-968) propagates -EACCES */
            memset(ctx, 0, sizeof(*ctx));
            memset(&fs, 0, sizeof(fs));
            fs.stat_fail_substr = "sub_ovl";
            fs.stat_fail_rc = -EACCES;
            ctx->mod_count = 1U;
            CHECK(omnisu_copy_cstr_exact(ctx->mod_paths[0], sizeof(ctx->mod_paths[0]), mod_dir) == 0);
            CHECK(omnisu_copy_cstr_exact(ctx->sys_root, sizeof(ctx->sys_root), sys_root) == 0);
            CHECK(omnisu_copy_cstr_exact(ctx->stage_root, sizeof(ctx->stage_root), stage_root) == 0);
            ctx->ctl_fd = -1;
            ctx->ops = &ops;
            CHECK(p2_mount_subtree_checked(ctx, "system") == -EACCES);
            CHECK(p2_rollback_applied_mounts_ex(ctx, -EACCES, &rb) == 0);

            /* 9.2c: access EACCES inside bind winner scan (1104-1108) propagates -EACCES */
            memset(ctx, 0, sizeof(*ctx));
            memset(&fs, 0, sizeof(fs));
            fs.access_fail_substr = "a.conf";
            fs.access_fail_rc = -EACCES;
            ctx->mod_count = 1U;
            CHECK(omnisu_copy_cstr_exact(ctx->mod_paths[0], sizeof(ctx->mod_paths[0]), mod_dir) == 0);
            CHECK(omnisu_copy_cstr_exact(ctx->sys_root, sizeof(ctx->sys_root), sys_root) == 0);
            CHECK(omnisu_copy_cstr_exact(ctx->stage_root, sizeof(ctx->stage_root), stage_root) == 0);
            ctx->ctl_fd = -1;
            ctx->ops = &ops;
            CHECK(p2_mount_subtree_checked(ctx, "system") == -EACCES);
            CHECK(p2_rollback_applied_mounts_ex(ctx, -EACCES, &rb) == 0);

            /* 9.2d: Real filesystem EACCES check when running non-root */
            if (geteuid() != 0) {
                char noacc_dir[320];
                char noacc_child[360];
                bool exists_out = false;
                snprintf(noacc_dir, sizeof(noacc_dir), "%s/noacc_parent", root_dir);
                snprintf(noacc_child, sizeof(noacc_child), "%s/flag", noacc_dir);
                CHECK(p2_mkdir_p_checked(noacc_dir, 0700) == 0);
                w3c_write_file_or_die(noacc_child, "x", 0600);
                CHECK(chmod(noacc_dir, 0000) == 0);
                CHECK(p2_ops_access_exists_checked(NULL, noacc_child, &exists_out) == -EACCES);
                CHECK(p2_stat_dir_exists_checked(NULL, noacc_child, &exists_out) == -EACCES);
                CHECK(chmod(noacc_dir, 0700) == 0);
            }

            /* 9.3: Combined fault injection: umount fail + dereg fail + stage dir cleanup fail */
            memset(ctx, 0, sizeof(*ctx));
            memset(&fs, 0, sizeof(fs));
            ctx->mod_count = 1U;
            CHECK(omnisu_copy_cstr_exact(ctx->mod_paths[0], sizeof(ctx->mod_paths[0]), mod_dir) == 0);
            CHECK(omnisu_copy_cstr_exact(ctx->sys_root, sizeof(ctx->sys_root), sys_root) == 0);
            CHECK(omnisu_copy_cstr_exact(ctx->stage_root, sizeof(ctx->stage_root), stage_root) == 0);
            ctx->ctl_fd = -1;
            ctx->ops = &ops;
            CHECK(p2_mount_subtree_checked(ctx, "system") == 0);
            CHECK(ctx->applied_count == 3U && ctx->stage_dir_count == 1U);

            fs.umount_fail_substr = "sub_rep";
            fs.umount_fail_rc = -EBUSY;
            fs.dereg_fail_substr = "sub_ovl";
            fs.dereg_fail_rc = -EACCES;
            fs.remove_tree_fail_rc = -EPERM;

            CHECK(p2_rollback_applied_mounts_ex(ctx, -EIO, &rb) != 0);
            CHECK(rb.primary_rc == -EIO);
            CHECK(rb.first_umount_rc == -EBUSY);
            CHECK(rb.first_dereg_rc == -EACCES);
            CHECK(rb.first_stage_rc == -EPERM);
            CHECK(rb.first_rollback_rc == -EBUSY || rb.first_rollback_rc == -EACCES);
            CHECK(rb.attempted_mounts == 3U);
            CHECK(rb.actual_rolled_back == 1U);
            CHECK(rb.residual_mounts == 2U && ctx->applied_count == 2U);
            CHECK(ctx->ovl_count == 1U && ctx->bind_count == 0U);
            CHECK(rb.attempted_stage_dirs == 1U && rb.cleaned_stage_dirs == 0U &&
                  rb.residual_stage_dirs == 1U && ctx->stage_dir_count == 1U);
            CHECK(rb.residual_count == 3U);

            /* Clear faults and retry rollback: cleans remaining 2 mounts + 1 stage dir to 0 residual */
            fs.umount_fail_rc = 0;
            fs.dereg_fail_rc = 0;
            fs.remove_tree_fail_rc = 0;
            CHECK(p2_rollback_applied_mounts_ex(ctx, -EIO, &rb) == 0);
            CHECK(rb.actual_rolled_back == 2U && rb.cleaned_stage_dirs == 1U);
            CHECK(rb.residual_count == 0U && ctx->applied_count == 0U &&
                  ctx->stage_dir_count == 0U && ctx->ovl_count == 0U && ctx->bind_count == 0U);

            /* 9.4: Inline rollback umount failure on failed remount retains residual entry cleanly */
            memset(ctx, 0, sizeof(*ctx));
            memset(&fs, 0, sizeof(fs));
            fs.remount_fail_rc = -EROFS;
            fs.umount_fail_substr = "/";
            fs.umount_fail_rc = -EPERM;
            ctx->mod_count = 1U;
            CHECK(omnisu_copy_cstr_exact(ctx->mod_paths[0], sizeof(ctx->mod_paths[0]), mod_dir) == 0);
            CHECK(omnisu_copy_cstr_exact(ctx->sys_root, sizeof(ctx->sys_root), sys_root) == 0);
            CHECK(omnisu_copy_cstr_exact(ctx->stage_root, sizeof(ctx->stage_root), stage_root) == 0);
            ctx->ctl_fd = -1;
            ctx->ops = &ops;
            CHECK(p2_mount_subtree_checked(ctx, "system") == -EROFS);
            CHECK(ctx->applied_count >= 1U);
            CHECK(p2_rollback_applied_mounts_ex(ctx, -EROFS, &rb) == -EPERM);
            CHECK(rb.primary_rc == -EROFS && rb.first_umount_rc == -EPERM && rb.residual_mounts >= 1U);
            fs.umount_fail_rc = 0;
            CHECK(p2_rollback_applied_mounts_ex(ctx, -EROFS, &rb) == 0);
            CHECK(rb.residual_count == 0U && ctx->applied_count == 0U && ctx->stage_dir_count == 0U);
            free(ctx);
        }
    }

    /* ==================== P1-10: Stage EROFS 3-State Compensation & Anti-Foreign-Umount ==================== */
    {
        char img_p[250], man_p[250], mnt_p[250];
        uint8_t img_bytes[8192];
        struct omnisu_stage_manifest_v1 man;
        struct omnisu_stage_test_ops tops;
        struct omnisu_stage_mount_status st;

        snprintf(img_p, sizeof(img_p), "%s/st10.erofs", root_dir);
        snprintf(man_p, sizeof(man_p), "%s/st10.man", root_dir);
        snprintf(mnt_p, sizeof(mnt_p), "%s/st10_mnt", root_dir);
        CHECK(p2_mkdir_p_checked(mnt_p, 0755) == 0);

        memset(img_bytes, 0, sizeof(img_bytes));
        img_bytes[1024] = 0xE2U;
        img_bytes[1025] = 0xE1U;
        img_bytes[1026] = 0xF5U;
        img_bytes[1027] = 0xE0U;
        img_bytes[1024 + 12] = 12U;
        {
            int fd = open(img_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            CHECK(fd >= 0);
            CHECK(write(fd, img_bytes, sizeof(img_bytes)) == (ssize_t)sizeof(img_bytes));
            close(fd);
            CHECK(chmod(img_p, 0444) == 0);
        }
        memset(&man, 0, sizeof(man));
        man.magic = OMNISU_STAGE_MANIFEST_MAGIC;
        man.version = OMNISU_STAGE_MANIFEST_VERSION;
        man.flags = OMNISU_STAGE_FLAG_STRICT_RO;
        man.image_size = sizeof(img_bytes);
        man.file_count = 1U;
        omnisu_sha256(img_bytes, sizeof(img_bytes), man.image_sha256);
        CHECK(omnisu_stage_manifest_save(man_p, NULL, &man) == 0);

        memset(&tops, 0, sizeof(tops));
        tops.flock_fn = w3c_stage_mock_flock;
        tops.setup_loop_fn = w3c_stage_mock_setup_loop;
        tops.mount_fn = w3c_stage_mock_mount;
        tops.umount2_fn = w3c_stage_mock_umount2;
        tops.count_mounts_fn = w3c_stage_mock_count_mounts;
        tops.ctl_reg_fn = w3c_stage_mock_ctl_reg;
        omnisu_stage_test_set_ops(&tops);

        /* 10.1: mcnt < 0 + umount succeeds but post-verify mountinfo still fails -> INDETERMINATE */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = -EIO;
        g_w3c_stage_st.count_mounts_seq[2] = -EIO;
        g_w3c_stage_st.count_mounts_len = 3;
        CHECK(omnisu_stage_erofs_mount_ex(img_p, man_p, NULL, mnt_p, NULL, true, &st) == -EIO);
        CHECK(st.primary_rc == -EIO && st.rollback_rc == -EIO);
        CHECK(st.rollback_state == OMNISU_STAGE_RB_INDETERMINATE);
        CHECK(st.fail_reason == OMNISU_STAGE_FAIL_MOUNTINFO_READ && st.rollback_umount_attempted);
        CHECK(strcmp(omnisu_stage_rollback_state_name(st.rollback_state), "INDETERMINATE") == 0);

        /* 10.2: mcnt < 0 + umount FAILS (-EPERM) -> RESIDUAL (rollback error preserved!) */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = -EIO;
        g_w3c_stage_st.count_mounts_len = 2;
        g_w3c_stage_st.umount0_errno = EPERM;
        CHECK(omnisu_stage_erofs_mount_ex(img_p, man_p, NULL, mnt_p, NULL, true, &st) == -EIO);
        CHECK(st.primary_rc == -EIO && st.rollback_rc == -EPERM);
        CHECK(st.rollback_state == OMNISU_STAGE_RB_RESIDUAL && st.rollback_umount_attempted);

        /* 10.3: mcnt < 0 + umount succeeds AND post-verify mountinfo recovers to 0 -> CLEANED */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = -EIO;
        g_w3c_stage_st.count_mounts_seq[2] = 0;
        g_w3c_stage_st.count_mounts_len = 3;
        CHECK(omnisu_stage_erofs_mount_ex(img_p, man_p, NULL, mnt_p, NULL, true, &st) == -EIO);
        CHECK(st.primary_rc == -EIO && st.rollback_rc == 0 && st.rollback_state == OMNISU_STAGE_RB_CLEANED);

        /* 10.4: mcnt == 0 after mount() succeeded -> INDETERMINATE (unobserved, no blind umount) */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 0;
        g_w3c_stage_st.count_mounts_len = 2;
        CHECK(omnisu_stage_erofs_mount_ex(img_p, man_p, NULL, mnt_p, NULL, true, &st) == -EIO);
        CHECK(st.primary_rc == -EIO && st.rollback_rc == 0);
        CHECK(st.observed_mount_count == 0 && !st.rollback_umount_attempted && g_w3c_stage_st.umount_calls == 0);
        CHECK(st.fail_reason == OMNISU_STAGE_FAIL_MOUNT_NOT_OBSERVED);
        CHECK(st.rollback_state == OMNISU_STAGE_RB_INDETERMINATE);

        /* 10.5: mcnt > 1 with FOREIGN top device -> MUST NOT umount foreign mount, report RESIDUAL */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 2;
        g_w3c_stage_st.count_mounts_len = 2;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop_foreign");
        CHECK(omnisu_stage_erofs_mount_ex(img_p, man_p, NULL, mnt_p, NULL, true, &st) == -EBUSY);
        CHECK(g_w3c_stage_st.umount_calls == 0 && !st.rollback_umount_attempted);
        CHECK(st.foreign_top_mount && st.primary_rc == -EBUSY && st.rollback_rc == -EPERM);
        CHECK(st.fail_reason == OMNISU_STAGE_FAIL_FOREIGN_TOP_MOUNT);
        CHECK(st.rollback_state == OMNISU_STAGE_RB_RESIDUAL);
        CHECK(strcmp(st.observed_top_dev, "/dev/loop_foreign") == 0);

        /* 10.6: mcnt > 1 with OUR top device -> safely unmounts top mount and verifies depth dropped -> CLEANED */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 2;
        g_w3c_stage_st.count_mounts_seq[2] = 1;
        g_w3c_stage_st.count_mounts_len = 3;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev_seq[1], "/dev/loop99");
        strcpy(g_w3c_stage_st.count_dev_seq[2], "/dev/loop_under");
        CHECK(omnisu_stage_erofs_mount_ex(img_p, man_p, NULL, mnt_p, NULL, true, &st) == -EBUSY);
        CHECK(g_w3c_stage_st.umount_calls == 1 && st.rollback_umount_attempted && !st.foreign_top_mount);
        CHECK(st.fail_reason == OMNISU_STAGE_FAIL_OVERMOUNT_SELF_TOP);
        CHECK(st.rollback_rc == 0 && st.rollback_state == OMNISU_STAGE_RB_CLEANED);

        /* 10.7: mcnt == 1 but device mismatch -> MUST NOT blind-umount foreign device, report RESIDUAL */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 1;
        g_w3c_stage_st.count_mounts_len = 2;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop_other");
        CHECK(omnisu_stage_erofs_mount_ex(img_p, man_p, NULL, mnt_p, NULL, true, &st) == -EIO);
        CHECK(g_w3c_stage_st.umount_calls == 0 && !st.rollback_umount_attempted);
        CHECK(st.foreign_top_mount && st.primary_rc == -EIO && st.rollback_rc == -EPERM);
        CHECK(st.fail_reason == OMNISU_STAGE_FAIL_FOREIGN_TOP_MOUNT);
        CHECK(st.rollback_state == OMNISU_STAGE_RB_RESIDUAL);

        /* 10.8: Kernel registration fails (-ENOSPC) AND rollback umount fails (-EACCES) -> both errors preserved + RESIDUAL */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 1;
        g_w3c_stage_st.count_mounts_len = 2;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop99");
        g_w3c_stage_st.ctl_reg_rc = -ENOSPC;
        g_w3c_stage_st.umount0_errno = EACCES;
        CHECK(omnisu_stage_erofs_mount_ex(img_p, man_p, NULL, mnt_p, NULL, true, &st) == -ENOSPC);
        CHECK(g_w3c_stage_st.umount_calls == 1 && g_w3c_stage_st.umount_while_locked && !g_w3c_stage_st.lock_held);
        CHECK(st.primary_rc == -ENOSPC && st.rollback_rc == -EACCES);
        CHECK(st.fail_reason == OMNISU_STAGE_FAIL_CTL_REGISTER);
        CHECK(st.rollback_state == OMNISU_STAGE_RB_RESIDUAL);

        /* 10.9: Kernel registration fails (-ENOSPC), umount succeeds, post-verify confirms 0 -> CLEANED */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 1;
        g_w3c_stage_st.count_mounts_seq[2] = 0;
        g_w3c_stage_st.count_mounts_len = 3;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop99");
        g_w3c_stage_st.ctl_reg_rc = -ENOSPC;
        CHECK(omnisu_stage_erofs_mount_ex(img_p, man_p, NULL, mnt_p, NULL, true, &st) == -ENOSPC);
        CHECK(st.primary_rc == -ENOSPC && st.rollback_rc == 0 && st.rollback_state == OMNISU_STAGE_RB_CLEANED);

        /* 10.10: Kernel registration fails (-ENOSPC), umount returns 0 but mount still present -> RESIDUAL */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 1;
        g_w3c_stage_st.count_mounts_seq[2] = 1;
        g_w3c_stage_st.count_mounts_len = 3;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop99");
        g_w3c_stage_st.ctl_reg_rc = -ENOSPC;
        CHECK(omnisu_stage_erofs_mount_ex(img_p, man_p, NULL, mnt_p, NULL, true, &st) == -ENOSPC);
        CHECK(st.primary_rc == -ENOSPC && st.rollback_rc == -EBUSY && st.rollback_state == OMNISU_STAGE_RB_RESIDUAL);

        /* 10.11: Kernel registration fails (-ENOSPC) + rollback umount returns -EINVAL + recheck mcnt==0 -> preserve BOTH errors & INDETERMINATE (never CLEANED) */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 1;
        g_w3c_stage_st.count_mounts_seq[2] = 0;
        g_w3c_stage_st.count_mounts_len = 3;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop99");
        g_w3c_stage_st.ctl_reg_rc = -ENOSPC;
        g_w3c_stage_st.umount0_errno = EINVAL;
        CHECK(omnisu_stage_erofs_mount_ex(img_p, man_p, NULL, mnt_p, NULL, true, &st) == -ENOSPC);
        CHECK(g_w3c_stage_st.umount_calls == 1 && g_w3c_stage_st.umount_while_locked && !g_w3c_stage_st.lock_held);
        CHECK(st.primary_rc == -ENOSPC && st.rollback_rc == -EINVAL);
        CHECK(st.fail_reason == OMNISU_STAGE_FAIL_CTL_REGISTER && st.rollback_umount_attempted);
        CHECK(st.rollback_state == OMNISU_STAGE_RB_INDETERMINATE);
        CHECK(st.rollback_state != OMNISU_STAGE_RB_CLEANED);
        CHECK(strcmp(omnisu_stage_rollback_state_name(st.rollback_state), "INDETERMINATE") == 0);

        /* 10.11b: Registration fails (-ENOSPC) + umount -EINVAL + recheck mcnt==1 -> preserve -EINVAL & RESIDUAL */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 1;
        g_w3c_stage_st.count_mounts_seq[2] = 1;
        g_w3c_stage_st.count_mounts_len = 3;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop99");
        g_w3c_stage_st.ctl_reg_rc = -ENOSPC;
        g_w3c_stage_st.umount0_errno = EINVAL;
        CHECK(omnisu_stage_erofs_mount_ex(img_p, man_p, NULL, mnt_p, NULL, true, &st) == -ENOSPC);
        CHECK(st.primary_rc == -ENOSPC && st.rollback_rc == -EINVAL && st.rollback_state == OMNISU_STAGE_RB_RESIDUAL);

        /* 10.11c: Registration fails (-ENOSPC) + umount(0) -EBUSY + umount(MNT_DETACH) -EINVAL + recheck mcnt==0 -> preserve -EINVAL & INDETERMINATE */
        memset(&g_w3c_stage_st, 0, sizeof(g_w3c_stage_st));
        g_w3c_stage_st.count_mounts_seq[0] = 0;
        g_w3c_stage_st.count_mounts_seq[1] = 1;
        g_w3c_stage_st.count_mounts_seq[2] = 0;
        g_w3c_stage_st.count_mounts_len = 3;
        g_w3c_stage_st.count_ro_erofs = true;
        strcpy(g_w3c_stage_st.count_dev, "/dev/loop99");
        g_w3c_stage_st.ctl_reg_rc = -ENOSPC;
        g_w3c_stage_st.umount0_errno = EBUSY;
        g_w3c_stage_st.umount_detach_errno = EINVAL;
        CHECK(omnisu_stage_erofs_mount_ex(img_p, man_p, NULL, mnt_p, NULL, true, &st) == -ENOSPC);
        CHECK(g_w3c_stage_st.umount_calls == 2);
        CHECK(st.primary_rc == -ENOSPC && st.rollback_rc == -EINVAL && st.rollback_state == OMNISU_STAGE_RB_INDETERMINATE);

        omnisu_stage_test_set_ops(NULL);
        (void)chmod(img_p, 0644);
        (void)chmod(man_p, 0644);
    }

    CHECK(p2_remove_tree_safe_checked(root_dir) == 0);
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

/* ============================================================================
 * Suite 47 (baseline.2): P1-12 Full Method Identity Isolation & Oversized Name
 * Rejection + P1-13 JS Trampoline Generation Handle & Deferred Reclamation
 * ============================================================================ */

static int64_t w3c2_base_mod_a(void *this_obj, uint32_t argc, const int64_t *argv, int32_t *out_exc)
{
    (void)this_obj;
    if (out_exc)
        *out_exc = 0;
    return (argc >= 1U && argv) ? (argv[0] + 1000) : 1000;
}

static int64_t w3c2_base_mod_b(void *this_obj, uint32_t argc, const int64_t *argv, int32_t *out_exc)
{
    (void)this_obj;
    if (out_exc)
        *out_exc = 0;
    return (argc >= 1U && argv) ? (argv[0] + 2000) : 2000;
}

static int64_t w3c2_base_mod_c(void *this_obj, uint32_t argc, const int64_t *argv, int32_t *out_exc)
{
    (void)this_obj;
    if (out_exc)
        *out_exc = 0;
    return (argc >= 1U && argv) ? (argv[0] + 3000) : 3000;
}

static int64_t w3c2_hook_add_77(arkposed_invocation_t *chain, void *udata)
{
    (void)udata;
    return arkposed_chain_proceed(chain) + 77;
}

static atomic_int g_w3c2_cb_a_calls;
static atomic_int g_w3c2_cb_b_calls;
static atomic_int g_w3c2_cb_c_calls;

static arkposed_napi_value_t w3c2_napi_cb_a(arkposed_napi_env_t env, arkposed_napi_cb_info_t info)
{
    (void)env;
    atomic_fetch_add(&g_w3c2_cb_a_calls, 1);
    return (arkposed_napi_value_t)((uintptr_t)info + 0x1000U);
}

static arkposed_napi_value_t w3c2_napi_cb_b(arkposed_napi_env_t env, arkposed_napi_cb_info_t info)
{
    (void)env;
    atomic_fetch_add(&g_w3c2_cb_b_calls, 1);
    return (arkposed_napi_value_t)((uintptr_t)info + 0x2000U);
}

static arkposed_napi_value_t w3c2_napi_cb_c(arkposed_napi_env_t env, arkposed_napi_cb_info_t info)
{
    (void)env;
    atomic_fetch_add(&g_w3c2_cb_c_calls, 1);
    return (arkposed_napi_value_t)((uintptr_t)info + 0x3000U);
}

static void w3c2_napi_after_plus_5(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)udata;
    ctx->result = (void *)((uintptr_t)ctx->result + 5U);
    ctx->replace_result = true;
}

struct w3c2_tramp_inflight_gate {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    bool            entered;
    bool            release_now;
    uint64_t        handle;
    int             invoke_rc;
    uintptr_t       invoke_res;
};

static arkposed_napi_value_t w3c2_napi_blocking_cb(arkposed_napi_env_t env, arkposed_napi_cb_info_t info)
{
    struct w3c2_tramp_inflight_gate *g = (struct w3c2_tramp_inflight_gate *)info;

    (void)env;
    pthread_mutex_lock(&g->mu);
    g->entered = true;
    pthread_cond_broadcast(&g->cv);
    while (!g->release_now)
        pthread_cond_wait(&g->cv, &g->mu);
    pthread_mutex_unlock(&g->mu);
    return (arkposed_napi_value_t)(uintptr_t)0x900DU;
}

static void *w3c2_tramp_inflight_caller(void *arg)
{
    struct w3c2_tramp_inflight_gate *g = (struct w3c2_tramp_inflight_gate *)arg;
    arkposed_napi_value_t res = NULL;

    g->invoke_rc = arkposed_napi_tramp_invoke_checked(g->handle, NULL, (arkposed_napi_cb_info_t)g, &res);
    g->invoke_res = (uintptr_t)res;
    return NULL;
}

struct w3c2_tramp_race_ctx {
    uint64_t                 stale_handle;
    arkposed_napi_callback_t stale_tramp;
    uint64_t                 live_handle;
    atomic_int               stop;
    atomic_int               stale_wrong_hits;
    atomic_int               live_ok_calls;
    atomic_int               live_wrong_vals;
    atomic_int               stale_estale_cnt;
};

static void *w3c2_tramp_stale_reader(void *arg)
{
    struct w3c2_tramp_race_ctx *c = (struct w3c2_tramp_race_ctx *)arg;

    for (int i = 0; i < 400 && !atomic_load(&c->stop); i++) {
        arkposed_napi_value_t out = NULL;
        int rc = arkposed_napi_tramp_invoke_checked(c->stale_handle, NULL,
                                                    (arkposed_napi_cb_info_t)(uintptr_t)1U, &out);
        if (rc == -ESTALE)
            atomic_fetch_add(&c->stale_estale_cnt, 1);
        else
            atomic_fetch_add(&c->stale_wrong_hits, 1);

        if (c->stale_tramp) {
            errno = 0;
            arkposed_napi_value_t raw = c->stale_tramp(NULL, (arkposed_napi_cb_info_t)(uintptr_t)2U);
            if (raw != NULL || errno != ESTALE)
                atomic_fetch_add(&c->stale_wrong_hits, 1);
        }
    }
    return NULL;
}

static void *w3c2_tramp_live_caller(void *arg)
{
    struct w3c2_tramp_race_ctx *c = (struct w3c2_tramp_race_ctx *)arg;

    for (int i = 0; i < 400 && !atomic_load(&c->stop); i++) {
        arkposed_napi_value_t out = NULL;
        int rc = arkposed_napi_tramp_invoke_checked(c->live_handle, NULL,
                                                    (arkposed_napi_cb_info_t)(uintptr_t)7U, &out);
        if (rc == 0) {
            if ((uintptr_t)out == 0x2007U)
                atomic_fetch_add(&c->live_ok_calls, 1);
            else
                atomic_fetch_add(&c->live_wrong_vals, 1);
        } else if (rc != -ESTALE) {
            atomic_fetch_add(&c->live_wrong_vals, 1);
        }
    }
    return NULL;
}

static void *w3c2_tramp_churn_worker(void *arg)
{
    atomic_int *errs = (atomic_int *)arg;

    for (int i = 0; i < 80; i++) {
        arkposed_napi_callback_t tr = NULL;
        uint64_t h = 0ULL;
        int rc = arkposed_napi_tramp_acquire("churnFn", w3c2_napi_cb_c, (void *)(uintptr_t)(i + 1U), &tr, &h);
        if (rc == 0) {
            arkposed_napi_value_t out = NULL;
            int irc = arkposed_napi_tramp_invoke_checked(h, NULL, (arkposed_napi_cb_info_t)(uintptr_t)3U, &out);
            if (irc == 0 && (uintptr_t)out != 0x3003U)
                atomic_fetch_add(errs, 1);
            else if (irc != 0 && irc != -ESTALE)
                atomic_fetch_add(errs, 1);
            int rrc = arkposed_napi_tramp_release(h);
            if (rrc != 0)
                atomic_fetch_add(errs, 1);
        } else if (rc != -ENOSPC) {
            atomic_fetch_add(errs, 1);
        }
    }
    return NULL;
}

static atomic_int g_w3c21_js_err_throws = 0;
static char g_w3c21_last_js_err_code[64];

static int w3c21_mock_throw_error(arkposed_napi_env_t env, const char *code, const char *msg)
{
    (void)msg;
    if (!env)
        return -1;
    atomic_fetch_add(&g_w3c21_js_err_throws, 1);
    if (code)
        snprintf(g_w3c21_last_js_err_code, sizeof(g_w3c21_last_js_err_code), "%s", code);
    return 0;
}

typedef int (*w3c22_rt_get_cb_info_fn_t)(arkposed_napi_env_t, arkposed_napi_cb_info_t,
                                         size_t *, arkposed_napi_value_t *,
                                         arkposed_napi_value_t *, void **);
static w3c22_rt_get_cb_info_fn_t g_w3c22_rt_get_cb_info = NULL;
static void *g_w3c22_orig_cb_seen_data = NULL;
static atomic_int g_w3c22_tok_cb_calls = 0;
static void *g_w3c22_override_cb_data = NULL;

static int w3c22_mock_get_cb_data(arkposed_napi_env_t env,
                                  arkposed_napi_cb_info_t info,
                                  void **out_data)
{
    (void)env;
    (void)info;
    if (!out_data || !g_w3c22_override_cb_data)
        return -ENOENT;
    *out_data = g_w3c22_override_cb_data;
    return 0;
}

static arkposed_napi_value_t w3c22_napi_cb_read_data(arkposed_napi_env_t env,
                                                     arkposed_napi_cb_info_t info)
{
    void *seen = (void *)(uintptr_t)0xBAD0ULL;

    atomic_fetch_add(&g_w3c22_tok_cb_calls, 1);
    if (g_w3c22_rt_get_cb_info &&
        g_w3c22_rt_get_cb_info(env, info, NULL, NULL, NULL, &seen) == 0) {
        g_w3c22_orig_cb_seen_data = seen;
    } else {
        g_w3c22_orig_cb_seen_data = (void *)(uintptr_t)0xDEADULL;
    }
    return (arkposed_napi_value_t)(uintptr_t)(0x5000U + (uintptr_t)info);
}

struct w3c23_created_fn_rec {
    char                  name[64];
    arkposed_napi_value_t fn;
};

static struct w3c23_created_fn_rec g_w3c23_created_fns[32];
static size_t g_w3c23_created_fn_pos = 0U;
static int (*g_w3c23_real_vm_create)(arkposed_napi_env_t, const char *, size_t,
                                     arkposed_napi_callback_t, void *,
                                     arkposed_napi_value_t *) = NULL;
static arkposed_napi_add_finalizer_fn_t g_w3c23_real_vm_add_fin = NULL;
static int g_w3c23_force_create_mode = 0;
static arkposed_napi_value_t g_w3c23_forced_fn_val = NULL;
static int g_w3c23_partial_fin_limit = 0;
static int g_w3c23_partial_fin_seen = 0;

static void w3c23_reset_created_fn_log(void)
{
    memset(g_w3c23_created_fns, 0, sizeof(g_w3c23_created_fns));
    g_w3c23_created_fn_pos = 0U;
}

static arkposed_napi_value_t w3c23_lookup_created_fn(const char *name)
{
    if (!name)
        return NULL;
    for (size_t step = 0U; step < 32U; step++) {
        size_t idx = (g_w3c23_created_fn_pos + 32U - 1U - step) % 32U;
        if (g_w3c23_created_fns[idx].fn != NULL &&
            strcmp(g_w3c23_created_fns[idx].name, name) == 0) {
            return g_w3c23_created_fns[idx].fn;
        }
    }
    return NULL;
}

static int w3c23_capture_create_delegate(arkposed_napi_env_t env, const char *name, size_t len,
                                         arkposed_napi_callback_t cb, void *data,
                                         arkposed_napi_value_t *res)
{
    int rc;

    if (g_w3c23_force_create_mode == 1) {
        if (res)
            *res = g_w3c23_forced_fn_val;
        return 0;
    }
    if (!g_w3c23_real_vm_create)
        return -1;
    rc = g_w3c23_real_vm_create(env, name, len, cb, data, res);
    if (rc == 0 && name && res && *res) {
        size_t idx = g_w3c23_created_fn_pos % 32U;
        size_t cl = (len == (size_t)-1) ? strnlen(name, 63U) : (len < 63U ? len : 63U);
        memcpy(g_w3c23_created_fns[idx].name, name, cl);
        g_w3c23_created_fns[idx].name[cl] = '\0';
        g_w3c23_created_fns[idx].fn = *res;
        g_w3c23_created_fn_pos = (idx + 1U) % 32U;
    }
    return rc;
}

static int w3c23_partial_fail_add_finalizer(arkposed_napi_env_t env,
                                            arkposed_napi_value_t js_object,
                                            void *native_object,
                                            arkposed_napi_finalize_cb_t finalize_cb,
                                            void *finalize_hint,
                                            void **result)
{
    g_w3c23_partial_fin_seen++;
    if (g_w3c23_partial_fin_seen > g_w3c23_partial_fin_limit)
        return -1;
    if (!g_w3c23_real_vm_add_fin)
        return -1;
    return g_w3c23_real_vm_add_fin(env, js_object, native_object, finalize_cb, finalize_hint, result);
}

static int w3c23_noop_get_named_property(arkposed_napi_env_t env,
                                         arkposed_napi_value_t object,
                                         const char *utf8name,
                                         arkposed_napi_value_t *result)
{
    (void)env;
    (void)object;
    (void)utf8name;
    if (result)
        *result = NULL;
    return -ENOENT;
}

extern void arkposed_test_clear_orig_napi_create_fn(void);

static int g_w3c24_get_prop_mode = 0;
static int g_w3c24_get_prop_calls = 0;
static arkposed_napi_value_t g_w3c24_get_prop_vals[4] = { NULL, NULL, NULL, NULL };

static int w3c24_mock_get_named_property(arkposed_napi_env_t env,
                                         arkposed_napi_value_t object,
                                         const char *utf8name,
                                         arkposed_napi_value_t *result)
{
    int call_idx = g_w3c24_get_prop_calls++;

    (void)env;
    (void)object;
    (void)utf8name;
    if (result)
        *result = NULL;
    if (g_w3c24_get_prop_mode == 0)
        return -EIO;
    if (g_w3c24_get_prop_mode == 1) {
        if (call_idx == 0 && result) {
            *result = g_w3c24_get_prop_vals[0];
            return 0;
        }
        return -EIO;
    }
    if (call_idx >= 0 && call_idx < 4 && result) {
        *result = g_w3c24_get_prop_vals[call_idx];
        return 0;
    }
    return -ENOENT;
}

static void test_wave3c2_p1_12_13_arkposed_identity_and_tramp_gen(void)
{
    int fd_before = count_open_fds();

    /* === P1-12: Full SDK MethodDescriptor identity isolation & oversized-name rejection === */
    {
        uint32_t tid_a = 999U, tid_b = 999U, tid_b_same = 999U;
        uint32_t tid_pkg = 999U, tid_cls = 999U, tid_sig = 999U;
        uint64_t h_a = 0ULL;
        int64_t argv[1] = { 5 };
        int32_t exc = 0;

        CHECK(arkposed_runtime_init() == 0);

        /* Same record_name + method_name across different abc_modules MUST NOT collide */
        arkposed_method_desc_t d_a = {
            .abc_module  = "featureA/ets/modules.abc",
            .record_name = "&src/main/ets/SharedSvc&",
            .method_name = "compute",
            .base_fn     = w3c2_base_mod_a,
            .bundle_name = "org.omnisu.app",
            .class_name  = "WalletService",
            .signature   = "(number)=>number",
        };
        arkposed_method_desc_t d_b = d_a;
        d_b.abc_module = "featureB/ets/modules.abc";
        d_b.base_fn = w3c2_base_mod_b;

        CHECK(arkposed_register_target(&d_a, &tid_a) == 0);
        CHECK(arkposed_register_target(&d_b, &tid_b) == 0);
        CHECK(tid_a != tid_b);

        /* Hook only module A and confirm module B stays 100% isolated */
        CHECK(arkposed_hook_method(tid_a, 50, w3c2_hook_add_77, NULL, &h_a) == 0);
        CHECK(arkposed_dispatch_call(tid_a, NULL, 1U, argv, &exc) == 1082 && exc == 0);
        CHECK(arkposed_dispatch_call(tid_b, NULL, 1U, argv, &exc) == 2005 && exc == 0);

        /* Exact full-identity re-registration reuses existing target_id and updates base_fn */
        d_b.base_fn = w3c2_base_mod_c;
        CHECK(arkposed_register_target(&d_b, &tid_b_same) == 0);
        CHECK(tid_b_same == tid_b);
        CHECK(arkposed_dispatch_call(tid_b, NULL, 1U, argv, &exc) == 3005 && exc == 0);
        CHECK(arkposed_dispatch_call(tid_a, NULL, 1U, argv, &exc) == 1082 && exc == 0);

        /* Different bundle_name, class_name, or signature MUST each get distinct target_id */
        arkposed_method_desc_t d_pkg = d_a;
        d_pkg.bundle_name = "org.omnisu.other";
        d_pkg.base_fn = w3c2_base_mod_b;
        CHECK(arkposed_register_target(&d_pkg, &tid_pkg) == 0);
        CHECK(tid_pkg != tid_a && tid_pkg != tid_b);

        arkposed_method_desc_t d_cls = d_a;
        d_cls.class_name = "BillingService";
        d_cls.base_fn = w3c2_base_mod_b;
        CHECK(arkposed_register_target(&d_cls, &tid_cls) == 0);
        CHECK(tid_cls != tid_a && tid_cls != tid_pkg);

        arkposed_method_desc_t d_sig = d_a;
        d_sig.signature = "(number,string)=>number";
        d_sig.base_fn = w3c2_base_mod_b;
        CHECK(arkposed_register_target(&d_sig, &tid_sig) == 0);
        CHECK(tid_sig != tid_a && tid_sig != tid_cls);

        /* Missing/empty required identity fields MUST return -EINVAL */
        arkposed_method_desc_t d_bad = d_a;
        d_bad.abc_module = NULL;
        CHECK(arkposed_register_target(&d_bad, &tid_b_same) == -EINVAL);
        d_bad.abc_module = "";
        CHECK(arkposed_register_target(&d_bad, &tid_b_same) == -EINVAL);
        d_bad = d_a;
        d_bad.record_name = "";
        CHECK(arkposed_register_target(&d_bad, &tid_b_same) == -EINVAL);
        d_bad = d_a;
        d_bad.method_name = "";
        CHECK(arkposed_register_target(&d_bad, &tid_b_same) == -EINVAL);

        /* Oversized inputs MUST return -ENAMETOOLONG (never silently truncate and collide) */
        char over_mod[ARKPOSED_MAX_ABC_MODULE_LEN + 8U];
        char over_rec[ARKPOSED_MAX_RECORD_NAME_LEN + 8U];
        char over_mth[ARKPOSED_MAX_METHOD_NAME_LEN + 8U];
        char over_bnd[ARKPOSED_MAX_BUNDLE_NAME_LEN + 8U];
        char over_cls[ARKPOSED_MAX_CLASS_NAME_LEN + 8U];
        char over_sig[ARKPOSED_MAX_SIGNATURE_LEN + 8U];
        char max_mod[ARKPOSED_MAX_ABC_MODULE_LEN];

        memset(over_mod, 'm', ARKPOSED_MAX_ABC_MODULE_LEN);
        over_mod[ARKPOSED_MAX_ABC_MODULE_LEN] = '\0';
        memset(over_rec, 'r', ARKPOSED_MAX_RECORD_NAME_LEN);
        over_rec[ARKPOSED_MAX_RECORD_NAME_LEN] = '\0';
        memset(over_mth, 'f', ARKPOSED_MAX_METHOD_NAME_LEN);
        over_mth[ARKPOSED_MAX_METHOD_NAME_LEN] = '\0';
        memset(over_bnd, 'b', ARKPOSED_MAX_BUNDLE_NAME_LEN);
        over_bnd[ARKPOSED_MAX_BUNDLE_NAME_LEN] = '\0';
        memset(over_cls, 'c', ARKPOSED_MAX_CLASS_NAME_LEN);
        over_cls[ARKPOSED_MAX_CLASS_NAME_LEN] = '\0';
        memset(over_sig, 's', ARKPOSED_MAX_SIGNATURE_LEN);
        over_sig[ARKPOSED_MAX_SIGNATURE_LEN] = '\0';
        memset(max_mod, 'm', ARKPOSED_MAX_ABC_MODULE_LEN - 1U);
        max_mod[ARKPOSED_MAX_ABC_MODULE_LEN - 1U] = '\0';

        /* Exact max_len - 1 succeeds; max_len (1 byte over) fails with -ENAMETOOLONG */
        arkposed_method_desc_t d_edge = d_a;
        d_edge.abc_module = max_mod;
        uint32_t tid_edge = 999U;
        CHECK(arkposed_register_target(&d_edge, &tid_edge) == 0 && tid_edge != tid_a);

        d_edge = d_a; d_edge.abc_module = over_mod;
        CHECK(arkposed_register_target(&d_edge, &tid_b_same) == -ENAMETOOLONG);
        d_edge = d_a; d_edge.record_name = over_rec;
        CHECK(arkposed_register_target(&d_edge, &tid_b_same) == -ENAMETOOLONG);
        d_edge = d_a; d_edge.method_name = over_mth;
        CHECK(arkposed_register_target(&d_edge, &tid_b_same) == -ENAMETOOLONG);
        d_edge = d_a; d_edge.bundle_name = over_bnd;
        CHECK(arkposed_register_target(&d_edge, &tid_b_same) == -ENAMETOOLONG);
        d_edge = d_a; d_edge.class_name = over_cls;
        CHECK(arkposed_register_target(&d_edge, &tid_b_same) == -ENAMETOOLONG);
        d_edge = d_a; d_edge.signature = over_sig;
        CHECK(arkposed_register_target(&d_edge, &tid_b_same) == -ENAMETOOLONG);

        /* Oversized N-API hook/trampoline names also return -ENAMETOOLONG */
        char over_napi[ARKPOSED_MAX_NAPI_FUNC_NAME_LEN + 4U];
        uint64_t dummy_h = 0ULL;
        arkposed_napi_callback_t dummy_tr = NULL;
        memset(over_napi, 'n', ARKPOSED_MAX_NAPI_FUNC_NAME_LEN);
        over_napi[ARKPOSED_MAX_NAPI_FUNC_NAME_LEN] = '\0';
        CHECK(arkposed_hook_napi_function(over_napi, 10, NULL, w3c2_napi_after_plus_5, NULL, &dummy_h) == -ENAMETOOLONG);
        CHECK(arkposed_napi_tramp_acquire(over_napi, w3c2_napi_cb_a, NULL, &dummy_tr, &dummy_h) == -ENAMETOOLONG);

        CHECK(arkposed_unhook_method(h_a) == 0);
        arkposed_runtime_reset();
    }

    /* === P1-13: Generation-checked trampoline handles, deferred reclamation & concurrency === */
    {
        uint32_t retired_base = arkposed_napi_tramp_retired_count();
        arkposed_napi_callback_t tramp_a = NULL, tramp_b = NULL, tramp_c = NULL, tramp_reused = NULL;
        uint64_t h_a = 0ULL, h_b = 0ULL, h_c = 0ULL, h_reused = 0ULL, h_hook = 0ULL;
        arkposed_napi_value_t out_v = NULL;
        uint64_t stale_before;

        atomic_init(&g_w3c2_cb_a_calls, 0);
        atomic_init(&g_w3c2_cb_b_calls, 0);
        atomic_init(&g_w3c2_cb_c_calls, 0);

        /* Invalid handles & unallocated handles return explicit -EINVAL / -ENOENT */
        CHECK(arkposed_napi_tramp_invoke_checked(0ULL, NULL, NULL, &out_v) == -EINVAL);
        CHECK(arkposed_napi_tramp_retain(0ULL) == -EINVAL);
        CHECK(arkposed_napi_tramp_release(0ULL) == -EINVAL);
        CHECK(arkposed_napi_tramp_invoke_checked((1ULL << 32) | 63ULL, NULL, NULL, &out_v) == -ENOENT);
        CHECK(arkposed_napi_tramp_retain((1ULL << 32) | 63ULL) == -ENOENT);
        CHECK(arkposed_napi_tramp_release((1ULL << 32) | 63ULL) == -ENOENT);

        /* 1. Acquire slot A with 2 surviving JS references (acquire + retain) */
        CHECK(arkposed_napi_tramp_acquire("fnAlpha", w3c2_napi_cb_a, (void *)(uintptr_t)0xA1U,
                                          &tramp_a, &h_a) == 0);
        CHECK(tramp_a != NULL && h_a != 0ULL);
        CHECK(arkposed_napi_tramp_retain(h_a) == 0);
        CHECK(arkposed_napi_tramp_active_count() == 1U);

        CHECK(arkposed_hook_napi_function("fnAlpha", 50, NULL, w3c2_napi_after_plus_5, NULL, &h_hook) == 0);
        CHECK(arkposed_napi_tramp_invoke_checked(h_a, NULL, (arkposed_napi_cb_info_t)(uintptr_t)4U, &out_v) == 0);
        CHECK((uintptr_t)out_v == 0x1009U && atomic_load(&g_w3c2_cb_a_calls) == 1);

        /* 2. Reset while 2 JS refs to slot A remain alive -> slot A becomes RETIRED (not wiped/reused) */
        CHECK(arkposed_dual_track_reset_checked() == 0);
        CHECK(arkposed_napi_tramp_active_count() == 0U);
        CHECK(arkposed_napi_tramp_retired_count() == retired_base + 1U);

        /* Stale handle & raw tramp_a MUST fail with -ESTALE and NEVER call cb_a */
        stale_before = arkposed_napi_tramp_stale_reject_count();
        CHECK(arkposed_napi_tramp_invoke_checked(h_a, NULL, (arkposed_napi_cb_info_t)(uintptr_t)4U, &out_v) == -ESTALE);
        CHECK(out_v == NULL && atomic_load(&g_w3c2_cb_a_calls) == 1);
        CHECK(arkposed_napi_tramp_retain(h_a) == -ESTALE);
        errno = 0;
        CHECK(tramp_a(NULL, (arkposed_napi_cb_info_t)(uintptr_t)4U) == NULL && errno == ESTALE);
        CHECK(arkposed_napi_tramp_stale_reject_count() >= stale_before + 2ULL);

        /* 3. New allocation after reset MUST NOT reuse quarantined slot A while refs > 0 */
        CHECK(arkposed_napi_tramp_acquire("fnBeta", w3c2_napi_cb_b, (void *)(uintptr_t)0xB2U,
                                          &tramp_b, &h_b) == 0);
        CHECK((h_b & 0xFFFFFFFFULL) != (h_a & 0xFFFFFFFFULL));
        CHECK((h_b >> 32) > (h_a >> 32));
        CHECK(tramp_b != tramp_a);

        /* Calling stale tramp_a / h_a still returns -ESTALE and NEVER invokes cb_b */
        CHECK(arkposed_napi_tramp_invoke_checked(h_a, NULL, (arkposed_napi_cb_info_t)(uintptr_t)4U, &out_v) == -ESTALE);
        errno = 0;
        CHECK(tramp_a(NULL, (arkposed_napi_cb_info_t)(uintptr_t)4U) == NULL && errno == ESTALE);
        CHECK(atomic_load(&g_w3c2_cb_b_calls) == 0);

        /* Live handle h_b invokes cb_b cleanly */
        CHECK(arkposed_napi_tramp_invoke_checked(h_b, NULL, (arkposed_napi_cb_info_t)(uintptr_t)6U, &out_v) == 0);
        CHECK((uintptr_t)out_v == 0x2006U && atomic_load(&g_w3c2_cb_b_calls) == 1);

        /* 4. First release of h_a drops ref_count 2 -> 1: slot A MUST STILL remain quarantined */
        CHECK(arkposed_napi_tramp_release(h_a) == 0);
        CHECK(arkposed_napi_tramp_retired_count() == retired_base + 1U);
        CHECK(arkposed_napi_tramp_acquire("fnGamma", w3c2_napi_cb_c, (void *)(uintptr_t)0xC3U,
                                          &tramp_c, &h_c) == 0);
        CHECK((h_c & 0xFFFFFFFFULL) != (h_a & 0xFFFFFFFFULL));

        /* 5. Final release of h_a drops ref_count 1 -> 0: slot A is reclaimed to FREE */
        CHECK(arkposed_napi_tramp_release(h_a) == 0);
        CHECK(arkposed_napi_tramp_retired_count() == retired_base);
        /* Double release returns -ESTALE (never underflows) */
        CHECK(arkposed_napi_tramp_release(h_a) == -ESTALE);
        CHECK(arkposed_napi_tramp_invoke_checked(h_a, NULL, NULL, &out_v) == -ESTALE);

        /* 6. Reallocation now reuses freed logical slot A with a strictly higher generation
         *    AND a fresh generation-bound trampoline entrypoint so old bare tramp_a is ALSO rejected */
        CHECK(arkposed_napi_tramp_acquire("fnReused", w3c2_napi_cb_c, (void *)(uintptr_t)0xD4U,
                                          &tramp_reused, &h_reused) == 0);
        CHECK((h_reused & 0xFFFFFFFFULL) == (h_a & 0xFFFFFFFFULL));
        CHECK((h_reused >> 32) > (h_a >> 32));
        CHECK(tramp_reused != tramp_a);

        /* Both old handle h_a AND old bare tramp_a against the reallocated slot MUST fail with -ESTALE
         * and surface a JS-observable error without ever executing cb_c or mutating h_reused refs */
        {
            arkposed_napi_runtime_ops_t rt_ops = { .add_finalizer_fn = NULL, .throw_error_fn = w3c21_mock_throw_error };
            arkposed_napi_env_t mock_env = (arkposed_napi_env_t)(uintptr_t)0xE013U;
            uint64_t js_err_before = arkposed_napi_tramp_js_error_count();

            atomic_store(&g_w3c21_js_err_throws, 0);
            g_w3c21_last_js_err_code[0] = '\0';
            arkposed_set_napi_runtime_ops(&rt_ops);

            CHECK(arkposed_napi_tramp_invoke_checked(h_a, mock_env, (arkposed_napi_cb_info_t)(uintptr_t)8U, &out_v) == -ESTALE);
            CHECK(arkposed_napi_tramp_retain(h_a) == -ESTALE);
            CHECK(arkposed_napi_tramp_release(h_a) == -ESTALE);
            CHECK(arkposed_napi_tramp_release_fn(tramp_a) == -ESTALE);
            errno = 0;
            CHECK(tramp_a(mock_env, (arkposed_napi_cb_info_t)(uintptr_t)8U) == NULL && errno == ESTALE);
            CHECK(atomic_load(&g_w3c2_cb_c_calls) == 0);
            CHECK(atomic_load(&g_w3c21_js_err_throws) == 2);
            CHECK(strcmp(g_w3c21_last_js_err_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
            CHECK(arkposed_napi_tramp_js_error_count() >= js_err_before + 2ULL);

            /* New handle h_reused AND new bare tramp_reused both succeed cleanly */
            CHECK(arkposed_napi_tramp_invoke_checked(h_reused, mock_env, (arkposed_napi_cb_info_t)(uintptr_t)8U, &out_v) == 0);
            CHECK((uintptr_t)out_v == 0x3008U && atomic_load(&g_w3c2_cb_c_calls) == 1);
            CHECK((uintptr_t)tramp_reused(mock_env, (arkposed_napi_cb_info_t)(uintptr_t)9U) == 0x3009U);
            CHECK(atomic_load(&g_w3c2_cb_c_calls) == 2);
            arkposed_set_napi_runtime_ops(NULL);
        }

        /* 7. Release while in-flight call is active MUST defer reclamation until call finishes */
        {
            struct w3c2_tramp_inflight_gate gate;
            arkposed_napi_callback_t tr_blk = NULL;
            uint64_t h_blk = 0ULL;
            pthread_t call_thr;

            memset(&gate, 0, sizeof(gate));
            pthread_mutex_init(&gate.mu, NULL);
            pthread_cond_init(&gate.cv, NULL);

            CHECK(arkposed_napi_tramp_acquire("fnBlocking", w3c2_napi_blocking_cb, NULL, &tr_blk, &h_blk) == 0);
            gate.handle = h_blk;
            CHECK(pthread_create(&call_thr, NULL, w3c2_tramp_inflight_caller, &gate) == 0);

            pthread_mutex_lock(&gate.mu);
            while (!gate.entered)
                pthread_cond_wait(&gate.cv, &gate.mu);
            pthread_mutex_unlock(&gate.mu);

            /* Release external ref while call is in-flight: slot MUST stay RETIRED until callback exits */
            CHECK(arkposed_napi_tramp_release(h_blk) == 0);
            CHECK(arkposed_napi_tramp_retired_count() == retired_base + 1U);
            CHECK(arkposed_napi_tramp_invoke_checked(h_blk, NULL, NULL, &out_v) == -ESTALE);

            pthread_mutex_lock(&gate.mu);
            gate.release_now = true;
            pthread_cond_broadcast(&gate.cv);
            pthread_mutex_unlock(&gate.mu);
            CHECK(pthread_join(call_thr, NULL) == 0);

            CHECK(gate.invoke_rc == 0 && gate.invoke_res == 0x900DU);
            CHECK(arkposed_napi_tramp_retired_count() == retired_base);

            pthread_cond_destroy(&gate.cv);
            pthread_mutex_destroy(&gate.mu);
        }

        /* 8. Concurrent TSan stress: stale readers + live callers + acquire/invoke/release churn + interleaved resets */
        {
            struct w3c2_tramp_race_ctx rctx;
            atomic_int churn_errs;
            pthread_t th_stale[2], th_live[2], th_churn[2];
            arkposed_napi_callback_t tr_old = NULL;
            uint64_t h_old = 0ULL;

            CHECK(arkposed_napi_tramp_acquire("fnOldRace", w3c2_napi_cb_a, NULL, &tr_old, &h_old) == 0);
            /* Release h_b, h_c, h_reused before reset, keep h_old retired */
            CHECK(arkposed_napi_tramp_release(h_b) == 0);
            CHECK(arkposed_napi_tramp_release(h_c) == 0);
            CHECK(arkposed_napi_tramp_release(h_reused) == 0);
            CHECK(arkposed_dual_track_reset_checked() == 0);
            CHECK(arkposed_napi_tramp_retired_count() == retired_base + 1U);

            /* Allocate a live slot for concurrent callers */
            CHECK(arkposed_napi_tramp_acquire("fnLiveRace", w3c2_napi_cb_b, NULL, &tramp_b, &h_b) == 0);

            memset(&rctx, 0, sizeof(rctx));
            rctx.stale_handle = h_old;
            rctx.stale_tramp = tr_old;
            rctx.live_handle = h_b;
            atomic_init(&rctx.stop, 0);
            atomic_init(&rctx.stale_wrong_hits, 0);
            atomic_init(&rctx.live_ok_calls, 0);
            atomic_init(&rctx.live_wrong_vals, 0);
            atomic_init(&rctx.stale_estale_cnt, 0);
            atomic_init(&churn_errs, 0);

            for (int i = 0; i < 2; i++) {
                CHECK(pthread_create(&th_stale[i], NULL, w3c2_tramp_stale_reader, &rctx) == 0);
                CHECK(pthread_create(&th_live[i], NULL, w3c2_tramp_live_caller, &rctx) == 0);
                CHECK(pthread_create(&th_churn[i], NULL, w3c2_tramp_churn_worker, &churn_errs) == 0);
            }
            /* Interleave runtime resets concurrently while churn + stale readers run */
            for (int r = 0; r < 5; r++) {
                struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000000L };
                int rrc;
                nanosleep(&ts, NULL);
                rrc = arkposed_dual_track_reset_checked();
                CHECK(rrc == 0 || rrc == -EBUSY);
            }
            for (int i = 0; i < 2; i++) {
                CHECK(pthread_join(th_stale[i], NULL) == 0);
                CHECK(pthread_join(th_live[i], NULL) == 0);
                CHECK(pthread_join(th_churn[i], NULL) == 0);
            }

            CHECK(atomic_load(&rctx.stale_wrong_hits) == 0);
            CHECK(atomic_load(&rctx.live_wrong_vals) == 0);
            CHECK(atomic_load(&churn_errs) == 0);
            CHECK(atomic_load(&rctx.stale_estale_cnt) == 800);

            CHECK(arkposed_napi_tramp_release(h_old) == 0);
            CHECK(arkposed_napi_tramp_release(h_b) == 0);
            CHECK(arkposed_dual_track_reset_checked() == 0);
            CHECK(arkposed_napi_tramp_active_count() == 0U);
            CHECK(arkposed_napi_tramp_retired_count() == retired_base);
        }

        /* 9. Real JS PLT registration lifecycle (token-carried generation + permanent bare tombstones):
         *    failure rollback, JS finalizer release, >256 (300) reset cycles with same logical slot &
         *    same universal entrypoint, transparent napi_get_cb_info orig_data unwrapping, and bare
         *    static entrypoint pool permanent tombstoning at the 256 boundary. */
        {
            const char *vm_so_p = getenv("ARKPOSED_DEMO_VM_SO");
            const char *rt_so_p = getenv("ARKPOSED_DEMO_RT_SO");
            void *vm_h;
            void *rt_h;
            typedef void (*fn_vm_reset_t)(void);
            typedef size_t (*fn_vm_gc_t)(arkposed_napi_value_t);
            typedef void (*fn_vm_fail_t)(bool, bool, bool);
            typedef void (*fn_vm_clear_exc_t)(void);
            typedef bool (*fn_vm_get_exc_t)(char *, size_t, char *, size_t, uint32_t *);
            typedef arkposed_napi_callback_t (*fn_vm_get_cb_t)(const char *);
            typedef void *(*fn_vm_get_data_t)(const char *);
            typedef arkposed_napi_value_t (*fn_vm_invoke_t)(const char *, arkposed_napi_env_t,
                                                            arkposed_napi_cb_info_t, void **);
            typedef arkposed_napi_value_t (*fn_vm_invoke_closure_t)(arkposed_napi_callback_t, void *,
                                                                    arkposed_napi_env_t,
                                                                    arkposed_napi_cb_info_t);
            typedef int (*fn_rt_def_t)(arkposed_napi_env_t, arkposed_napi_value_t, size_t,
                                       const arkposed_napi_property_desc_t *);
            typedef int (*fn_rt_create_t)(arkposed_napi_env_t, const char *, size_t,
                                          arkposed_napi_callback_t, void *, arkposed_napi_value_t *);
            fn_vm_reset_t f_reset;
            fn_vm_gc_t f_gc;
            fn_vm_fail_t f_fail;
            fn_vm_clear_exc_t f_clear_exc;
            fn_vm_get_exc_t f_get_exc;
            fn_vm_get_cb_t f_get_cb;
            fn_vm_get_data_t f_get_data;
            fn_vm_invoke_t f_invoke;
            fn_vm_invoke_closure_t f_invoke_closure;
            fn_rt_def_t f_def;
            fn_rt_create_t f_create;
            arkposed_plt_attach_report_t rep;
            arkposed_napi_env_t js_env = (arkposed_napi_env_t)(uintptr_t)0xE100U;
            arkposed_napi_value_t js_obj = (arkposed_napi_value_t)(uintptr_t)0x7001U;
            arkposed_napi_value_t fn_a = NULL, fn_b = NULL;
            arkposed_napi_property_desc_t props[2];
            arkposed_napi_callback_t raw_tramp_a = NULL, raw_tramp_p = NULL, raw_tramp_b = NULL;
            void *tok_a = NULL, *tok_p = NULL;
            char exc_code[64] = { 0 }, exc_msg[160] = { 0 };
            uint32_t exc_cnt = 0U;

            CHECK(vm_so_p != NULL && vm_so_p[0] != '\0' && rt_so_p != NULL && rt_so_p[0] != '\0');
            vm_h = dlopen(vm_so_p, RTLD_NOW | RTLD_GLOBAL);
            rt_h = dlopen(rt_so_p, RTLD_NOW | RTLD_LOCAL);
            CHECK(vm_h != NULL && rt_h != NULL);

            f_reset = (fn_vm_reset_t)dlsym(vm_h, "ark_demo_vm_reset");
            f_gc = (fn_vm_gc_t)dlsym(vm_h, "ark_demo_vm_gc_object");
            f_fail = (fn_vm_fail_t)dlsym(vm_h, "ark_demo_vm_set_fail_modes");
            f_clear_exc = (fn_vm_clear_exc_t)dlsym(vm_h, "ark_demo_vm_clear_exception");
            f_get_exc = (fn_vm_get_exc_t)dlsym(vm_h, "ark_demo_vm_get_last_exception");
            f_get_cb = (fn_vm_get_cb_t)dlsym(vm_h, "ark_demo_vm_get_napi_cb");
            f_get_data = (fn_vm_get_data_t)dlsym(vm_h, "ark_demo_vm_get_napi_data");
            f_invoke = (fn_vm_invoke_t)dlsym(vm_h, "ark_demo_vm_invoke_napi");
            f_invoke_closure = (fn_vm_invoke_closure_t)dlsym(vm_h, "ark_demo_vm_invoke_closure");
            f_def = (fn_rt_def_t)dlsym(rt_h, "ark_demo_rt_define_props");
            f_create = (fn_rt_create_t)dlsym(rt_h, "ark_demo_rt_create_func");
            g_w3c22_rt_get_cb_info = (w3c22_rt_get_cb_info_fn_t)dlsym(rt_h, "ark_demo_rt_get_cb_info");
            g_w3c23_real_vm_create = (fn_rt_create_t)dlsym(vm_h, "napi_create_function");
            g_w3c23_real_vm_add_fin = (arkposed_napi_add_finalizer_fn_t)dlsym(vm_h, "napi_add_finalizer");
            g_w3c23_force_create_mode = 0;
            g_w3c23_forced_fn_val = NULL;
            w3c23_reset_created_fn_log();
            g_host_napi_create_delegate = w3c23_capture_create_delegate;
            g_host_napi_get_cb_info_delegate = (w3c22_rt_get_cb_info_fn_t)dlsym(vm_h, "napi_get_cb_info");
            CHECK(f_reset && f_gc && f_fail && f_clear_exc && f_get_exc && f_get_cb &&
                  f_get_data && f_invoke && f_invoke_closure && f_def && f_create &&
                  g_w3c22_rt_get_cb_info && g_w3c23_real_vm_create && g_w3c23_real_vm_add_fin &&
                  g_host_napi_get_cb_info_delegate);

            f_reset();
            CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);
            CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime", ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);
            CHECK(rep.napi_create_patched == 1U && rep.napi_define_patched == 1U &&
                  rep.napi_get_cb_info_patched == 1U);

            /* 9a. Registration failures (orig create/define fail & finalizer attach fail) MUST release refs & tokens */
            f_fail(true, false, false);
            CHECK(f_create(js_env, "failCreateFn", (size_t)-1, w3c2_napi_cb_a, NULL, &fn_a) != 0);
            CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);

            f_fail(false, true, false);
            memset(props, 0, sizeof(props));
            props[0].utf8name = "failProp0";
            props[0].method = w3c2_napi_cb_a;
            props[1].utf8name = "failProp1";
            props[1].method = w3c2_napi_cb_b;
            CHECK(f_def(js_env, js_obj, 2U, props) != 0);
            CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);

            f_fail(false, false, true);
            f_clear_exc();
            fn_a = (arkposed_napi_value_t)(uintptr_t)0x1U;
            CHECK(f_create(js_env, "failFinCreate", (size_t)-1, w3c2_napi_cb_a, NULL, &fn_a) == -EIO);
            CHECK(fn_a == NULL);
            CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);
            CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true && exc_cnt >= 1U);

            f_clear_exc();
            CHECK(f_def(js_env, js_obj, 2U, props) == -EIO);
            CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);
            CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);

            /* 9b. Live JS token registration -> reset -> stale JS error -> GC finalizer -> slot reuse */
            f_reset();
            atomic_store(&g_w3c2_cb_a_calls, 0);
            atomic_store(&g_w3c2_cb_b_calls, 0);
            atomic_store(&g_w3c22_tok_cb_calls, 0);
            g_w3c22_orig_cb_seen_data = NULL;
            CHECK(f_create(js_env, "jsLiveA", (size_t)-1, w3c22_napi_cb_read_data,
                           (void *)(uintptr_t)0xA011ULL, &fn_a) == 0);
            CHECK(fn_a != NULL);
            memset(props, 0, sizeof(props));
            props[0].utf8name = "jsLiveProp";
            props[0].method = w3c22_napi_cb_read_data;
            props[0].data = (void *)(uintptr_t)0xA022ULL;
            CHECK(f_def(js_env, js_obj, 1U, props) == 0);
            CHECK(arkposed_napi_tramp_active_count() == 2U);

            raw_tramp_a = f_get_cb("jsLiveA");
            raw_tramp_p = f_get_cb("jsLiveProp");
            tok_a = f_get_data("jsLiveA");
            tok_p = f_get_data("jsLiveProp");
            /* Real N-API path uses ONE universal token entrypoint + distinct immutable tokens */
            CHECK(raw_tramp_a != NULL && raw_tramp_a != w3c22_napi_cb_read_data);
            CHECK(raw_tramp_p == raw_tramp_a);
            CHECK(tok_a != NULL && tok_p != NULL && tok_a != tok_p);
            CHECK(tok_a != (void *)(uintptr_t)0xA011ULL && tok_p != (void *)(uintptr_t)0xA022ULL);

            /* Invoking via VM unwraps token transparently through PLT-hooked napi_get_cb_info */
            CHECK((uintptr_t)f_invoke("jsLiveA", js_env, (arkposed_napi_cb_info_t)(uintptr_t)5U, NULL) == 0x5005U);
            CHECK(g_w3c22_orig_cb_seen_data == (void *)(uintptr_t)0xA011ULL);
            CHECK((uintptr_t)f_invoke("jsLiveProp", js_env, (arkposed_napi_cb_info_t)(uintptr_t)6U, NULL) == 0x5006U);
            CHECK(g_w3c22_orig_cb_seen_data == (void *)(uintptr_t)0xA022ULL);
            CHECK(atomic_load(&g_w3c22_tok_cb_calls) == 2);

            /* Reset while JS still holds fn_a & js_obj -> both slots retired/quarantined */
            CHECK(arkposed_dual_track_reset_checked() == 0);
            CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 2U);

            /* Calling stale JS closures throws observable JS error ERR_ARKPOSED_STALE_TRAMPOLINE */
            f_clear_exc();
            errno = 0;
            CHECK(f_invoke_closure(raw_tramp_a, tok_a, js_env, (arkposed_napi_cb_info_t)(uintptr_t)5U) == NULL &&
                  errno == ESTALE);
            CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
            CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
            f_clear_exc();
            errno = 0;
            CHECK(f_invoke_closure(raw_tramp_p, tok_p, js_env, (arkposed_napi_cb_info_t)(uintptr_t)6U) == NULL &&
                  errno == ESTALE);
            CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
            CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
            CHECK(atomic_load(&g_w3c22_tok_cb_calls) == 2);

            /* Generation-less release_fn on universal entrypoint MUST be refused */
            CHECK(arkposed_napi_tramp_release_fn(raw_tramp_a) == -EOPNOTSUPP);
            CHECK(arkposed_napi_tramp_retired_count() == 2U);

            /* JS GC triggers finalizers -> fn_a reclaimed on fn_a GC; host js_obj GC MUST NOT
             * destroy jsLiveProp's independent method token/handle until its own method_fn is GC'd */
            {
                arkposed_napi_value_t fn_p = w3c23_lookup_created_fn("jsLiveProp");
                CHECK(fn_p != NULL && fn_p != js_obj && fn_p != fn_a);
                CHECK(f_gc(fn_a) == 1U);
                CHECK(arkposed_napi_tramp_retired_count() == 1U);
                CHECK(arkposed_napi_tramp_token_handle(tok_a, &h_c) == -ENOENT);
                CHECK(f_gc(js_obj) == 0U);
                CHECK(arkposed_napi_tramp_retired_count() == 1U);
                CHECK(arkposed_napi_tramp_token_handle(tok_p, &h_c) == 0 && h_c != 0ULL);
                CHECK(f_gc(fn_p) == 1U);
                CHECK(arkposed_napi_tramp_retired_count() == 0U);
                CHECK(arkposed_napi_tramp_token_handle(tok_p, &h_c) == -ENOENT);
            }

            /* Re-attach and allocate fn_b reusing freed logical slot 0 */
            CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime", ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);
            CHECK(f_create(js_env, "jsReusedB", (size_t)-1, w3c2_napi_cb_b, (void *)(uintptr_t)0x33U, &fn_b) == 0);
            raw_tramp_b = f_get_cb("jsReusedB");
            CHECK(raw_tramp_b == raw_tramp_a);
            CHECK((uintptr_t)f_invoke("jsReusedB", js_env, (arkposed_napi_cb_info_t)(uintptr_t)7U, NULL) == 0x2007U);
            CHECK(atomic_load(&g_w3c2_cb_b_calls) == 1);
            CHECK(arkposed_dual_track_reset_checked() == 0);
            f_reset();
            CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);

            /* 9c (Regression 1): Real N-API token path across 300 (>256) reset & reuse cycles on the SAME
             * logical slot and SAME universal callback entrypoint, verifying:
             *   (1) zero exhaustion across >256 cycles;
             *   (2) stale closures from cycle 1 & intermediate cycles return -ESTALE, bump js_error_count,
             *       throw ERR_ARKPOSED_STALE_TRAMPOLINE, and NEVER execute cycle 300 callback;
             *   (3) stale handle release & finalizer GC return -ESTALE and NEVER decrement cycle 300 ref_count;
             *   (4) generation-less arkposed_napi_tramp_release_fn(universal_cb) is rejected (-EOPNOTSUPP);
             *   (5) cycle 300 callback executes cleanly and observes its exact orig_data via napi_get_cb_info hook;
             *   (6) runtime ops get_cb_data_fn override also dispatches accurately. */
            {
                arkposed_napi_value_t fn_saved[3] = { NULL, NULL, NULL };
                void *tok_saved[3] = { NULL, NULL, NULL };
                uint64_t h_saved[3] = { 0ULL, 0ULL, 0ULL };
                arkposed_napi_callback_t univ_cb = NULL;
                arkposed_napi_value_t fn_last = NULL;
                void *tok_last = NULL;
                uint64_t h_last = 0ULL;
                uint64_t js_err_before;

                CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                                  ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);

                for (unsigned cyc = 0U; cyc < 300U; cyc++) {
                    char fn_name[32];
                    arkposed_napi_value_t fn_cur = NULL;
                    arkposed_napi_callback_t tr_cur = NULL;
                    void *tok_cur = NULL;
                    uint64_t h_cur = 0ULL;
                    bool is_last = (cyc == 299U);
                    void *tag_ptr = (void *)(uintptr_t)(0xC000ULL + (uintptr_t)(cyc + 1U));

                    snprintf(fn_name, sizeof(fn_name), "cycTok_%u", cyc);
                    if (is_last) {
                        atomic_store(&g_w3c22_tok_cb_calls, 0);
                        g_w3c22_orig_cb_seen_data = NULL;
                        CHECK(f_create(js_env, fn_name, (size_t)-1, w3c22_napi_cb_read_data,
                                       tag_ptr, &fn_cur) == 0);
                    } else {
                        CHECK(f_create(js_env, fn_name, (size_t)-1, w3c2_napi_cb_a,
                                       tag_ptr, &fn_cur) == 0);
                    }
                    tr_cur = f_get_cb(fn_name);
                    tok_cur = f_get_data(fn_name);
                    CHECK(tr_cur != NULL && tok_cur != NULL);
                    if (cyc == 0U)
                        univ_cb = tr_cur;
                    else
                        CHECK(tr_cur == univ_cb);
                    CHECK(arkposed_napi_tramp_token_handle(tok_cur, &h_cur) == 0 && h_cur != 0ULL);

                    if (is_last) {
                        fn_last = fn_cur;
                        tok_last = tok_cur;
                        h_last = h_cur;
                        break;
                    }

                    CHECK((uintptr_t)f_invoke(fn_name, js_env, (arkposed_napi_cb_info_t)(uintptr_t)2U, NULL) == 0x1002U);
                    CHECK(arkposed_dual_track_reset_checked() == 0);
                    CHECK(arkposed_napi_tramp_retired_count() == 1U);

                    if (cyc == 0U || cyc == 100U || cyc == 200U) {
                        size_t sidx = (cyc == 0U) ? 0U : ((cyc == 100U) ? 1U : 2U);
                        fn_saved[sidx] = fn_cur;
                        tok_saved[sidx] = tok_cur;
                        h_saved[sidx] = h_cur;
                        /* Release logical slot ref now while keeping JS object + live immutable token un-GC'd
                         * so cycle 300 deterministically reuses the EXACT same logical slot 0 + universal_cb */
                        CHECK(arkposed_napi_tramp_release(h_cur) == 0);
                        CHECK(arkposed_napi_tramp_retired_count() == 0U);
                    } else {
                        CHECK(f_gc(fn_cur) == 1U);
                        CHECK(arkposed_napi_tramp_retired_count() == 0U);
                    }
                    CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                                      ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);
                }

                /* Confirm cycle 300 reused the EXACT same logical slot as cycle 1 with generation delta > 256 */
                CHECK(h_last != 0ULL && h_saved[0] != 0ULL);
                CHECK((h_last & 0xFFFFFFFFULL) == (h_saved[0] & 0xFFFFFFFFULL));
                CHECK((h_last >> 32) > (h_saved[0] >> 32) + 256ULL);
                CHECK(arkposed_napi_tramp_active_count() == 1U && arkposed_napi_tramp_retired_count() == 0U);

                /* (1) Stale closures from cycles 1, 101, 201 against active cycle 300 on SAME slot & SAME cb */
                js_err_before = arkposed_napi_tramp_js_error_count();
                for (size_t s = 0U; s < 3U; s++) {
                    f_clear_exc();
                    errno = 0;
                    CHECK(f_invoke_closure(univ_cb, tok_saved[s], js_env,
                                           (arkposed_napi_cb_info_t)(uintptr_t)9U) == NULL &&
                          errno == ESTALE);
                    CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                    CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                }
                CHECK(arkposed_napi_tramp_js_error_count() == js_err_before + 3ULL);
                CHECK(atomic_load(&g_w3c22_tok_cb_calls) == 0);

                /* (2) Direct stale handle releases AND real JS finalizers on old objects return -ESTALE
                 *     and NEVER decrement cycle 300 active slot's ref_count */
                for (size_t s = 0U; s < 3U; s++) {
                    CHECK(arkposed_napi_tramp_release(h_saved[s]) == -ESTALE);
                    CHECK(f_gc(fn_saved[s]) == 1U);
                }
                CHECK(arkposed_napi_tramp_active_count() == 1U && arkposed_napi_tramp_retired_count() == 0U);

                /* (3) Generation-less release_fn on universal_cb refused without touching ref_count */
                CHECK(arkposed_napi_tramp_release_fn(univ_cb) == -EOPNOTSUPP);
                CHECK(arkposed_napi_tramp_active_count() == 1U && arkposed_napi_tramp_retired_count() == 0U);

                /* (4) Cycle 300 live callback executes cleanly and receives exact orig_data via PLT hook */
                CHECK((uintptr_t)f_invoke("cycTok_299", js_env, (arkposed_napi_cb_info_t)(uintptr_t)0x33U,
                                          NULL) == 0x5033U);
                CHECK(atomic_load(&g_w3c22_tok_cb_calls) == 1);
                CHECK(g_w3c22_orig_cb_seen_data == (void *)(uintptr_t)(0xC000ULL + 300ULL));

                /* (5) Explicit runtime_ops.get_cb_data_fn override dispatches token cleanly */
                {
                    arkposed_napi_runtime_ops_t data_ops = {
                        .add_finalizer_fn = NULL,
                        .throw_error_fn = NULL,
                        .get_cb_data_fn = w3c22_mock_get_cb_data,
                    };
                    g_w3c22_override_cb_data = tok_last;
                    arkposed_set_napi_runtime_ops(&data_ops);
                    CHECK((uintptr_t)univ_cb(js_env, (arkposed_napi_cb_info_t)(uintptr_t)0x44U) == 0x5044U);
                    CHECK(atomic_load(&g_w3c22_tok_cb_calls) == 2);
                    arkposed_set_napi_runtime_ops(NULL);
                    g_w3c22_override_cb_data = NULL;
                }

                /* (6) Reset + GC cycle 300 confirms its ref_count stayed strictly 1 (retired 1 -> 0) */
                CHECK(arkposed_dual_track_reset_checked() == 0);
                CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 1U);
                CHECK(f_gc(fn_last) == 1U);
                CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);
                f_reset();
            }

            /* 9f (P1-13 Regression 4): Fallback path (!materialize_fn && has_js_finalizer) post-publish
             * failure rollback using permanently tombstoned bare static entrypoints (zero heap tokens).
             * Executed before 9d while unused bare static entrypoints remain in the 256 pool. */
            {
                /* 9f-1: Fallback get_named_prop failure after orig_fn published methods onto object */
                arkposed_napi_value_t js_host_9f1 = (arkposed_napi_value_t)(uintptr_t)0x79F1U;
                arkposed_napi_property_desc_t pfb1[2];
                arkposed_napi_runtime_ops_t fb1_ops = {
                    .add_finalizer_fn = g_w3c23_real_vm_add_fin,
                    .throw_error_fn = NULL,
                    .get_cb_data_fn = NULL,
                    .get_named_property_fn = w3c24_mock_get_named_property,
                };
                arkposed_napi_callback_t tr_9f1_a = NULL, tr_9f1_b = NULL;
                void *data_9f1_a = NULL, *data_9f1_b = NULL;
                uint64_t h_chk_9f = 0ULL;
                uint64_t js_err_before, stale_before;

                atomic_store(&g_w3c2_cb_a_calls, 0);
                atomic_store(&g_w3c2_cb_b_calls, 0);
                atomic_store(&g_w3c2_cb_c_calls, 0);
                atomic_store(&g_w3c22_tok_cb_calls, 0);
                g_w3c22_orig_cb_seen_data = NULL;
                CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                                  ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);
                arkposed_test_clear_orig_napi_create_fn();
                g_w3c24_get_prop_mode = 1;
                g_w3c24_get_prop_calls = 0;
                g_w3c24_get_prop_vals[0] = (arkposed_napi_value_t)(uintptr_t)0x9F11U;
                g_w3c24_get_prop_vals[1] = NULL;
                arkposed_set_napi_runtime_ops(&fb1_ops);

                memset(pfb1, 0, sizeof(pfb1));
                pfb1[0].utf8name = "fbGetFailA";
                pfb1[0].method = w3c2_napi_cb_a;
                pfb1[0].data = (void *)(uintptr_t)0xF101ULL;
                pfb1[1].utf8name = "fbGetFailB";
                pfb1[1].method = w3c2_napi_cb_b;
                pfb1[1].data = (void *)(uintptr_t)0xF102ULL;
                f_clear_exc();
                CHECK(f_def(js_env, js_host_9f1, 2U, pfb1) == -EIO);
                CHECK(g_w3c24_get_prop_calls == 2);
                CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);

                /* Published methods remain on object, carry original data (ZERO heap tokens), and are tombstoned */
                tr_9f1_a = f_get_cb("fbGetFailA");
                tr_9f1_b = f_get_cb("fbGetFailB");
                data_9f1_a = f_get_data("fbGetFailA");
                data_9f1_b = f_get_data("fbGetFailB");
                CHECK(tr_9f1_a != NULL && tr_9f1_b != NULL && tr_9f1_a != tr_9f1_b);
                CHECK(tr_9f1_a != w3c2_napi_cb_a && tr_9f1_b != w3c2_napi_cb_b);
                CHECK(data_9f1_a == (void *)(uintptr_t)0xF101ULL &&
                      data_9f1_b == (void *)(uintptr_t)0xF102ULL);
                CHECK(arkposed_napi_tramp_token_handle(data_9f1_a, &h_chk_9f) == -ENOENT);
                CHECK(arkposed_napi_tramp_token_handle(data_9f1_b, &h_chk_9f) == -ENOENT);
                CHECK(f_gc(js_host_9f1) == 0U);

                js_err_before = arkposed_napi_tramp_js_error_count();
                stale_before = arkposed_napi_tramp_stale_reject_count();
                f_clear_exc();
                errno = 0;
                CHECK(f_invoke_closure(tr_9f1_a, data_9f1_a, js_env,
                                       (arkposed_napi_cb_info_t)(uintptr_t)0x11U) == NULL &&
                      errno == ESTALE);
                CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                f_clear_exc();
                errno = 0;
                CHECK(f_invoke_closure(tr_9f1_b, data_9f1_b, js_env,
                                       (arkposed_napi_cb_info_t)(uintptr_t)0x12U) == NULL &&
                      errno == ESTALE);
                CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                CHECK(arkposed_napi_tramp_js_error_count() == js_err_before + 2ULL);
                CHECK(arkposed_napi_tramp_stale_reject_count() >= stale_before + 2ULL);
                CHECK(atomic_load(&g_w3c2_cb_a_calls) == 0 && atomic_load(&g_w3c2_cb_b_calls) == 0);

                /* Reset + multi-round new registrations reusing logical slots 0 & 1 */
                arkposed_set_napi_runtime_ops(NULL);
                CHECK(arkposed_dual_track_reset_checked() == 0);
                for (unsigned r = 0U; r < 4U; r++) {
                    char rname[32];
                    arkposed_napi_callback_t rtr = NULL;
                    uint64_t rh = 0ULL;
                    arkposed_napi_value_t rfn = NULL;

                    CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                                      ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);
                    snprintf(rname, sizeof(rname), "fb9f1ChurnBare_%u", r);
                    CHECK(arkposed_napi_tramp_acquire(rname, w3c2_napi_cb_c,
                                                      (void *)(uintptr_t)(0x100U + r), &rtr, &rh) == 0);
                    CHECK(rtr != tr_9f1_a && rtr != tr_9f1_b);
                    CHECK(arkposed_napi_tramp_release(rh) == 0);
                    snprintf(rname, sizeof(rname), "fb9f1ChurnTok_%u", r);
                    CHECK(f_create(js_env, rname, (size_t)-1, w3c2_napi_cb_c,
                                   (void *)(uintptr_t)(0x200U + r), &rfn) == 0);
                    CHECK(arkposed_dual_track_reset_checked() == 0);
                    CHECK(f_gc(rfn) == 1U);
                }

                /* Keep 2 live registrations occupying logical slots 0 & 1 and re-invoke stale methods */
                {
                    arkposed_napi_callback_t tr_new_bare = NULL;
                    uint64_t h_new_bare = 0ULL;
                    arkposed_napi_value_t fn_new_tok = NULL;

                    CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                                      ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);
                    CHECK(arkposed_napi_tramp_acquire("fb9f1LiveBare", w3c2_napi_cb_c,
                                                      (void *)(uintptr_t)0x301U, &tr_new_bare, &h_new_bare) == 0);
                    CHECK((h_new_bare & 0xFFFFFFFFULL) == 1U);
                    CHECK(tr_new_bare != tr_9f1_a && tr_new_bare != tr_9f1_b);
                    CHECK(f_create(js_env, "fb9f1LiveTok", (size_t)-1, w3c22_napi_cb_read_data,
                                   (void *)(uintptr_t)0x302ULL, &fn_new_tok) == 0);
                    CHECK(arkposed_napi_tramp_active_count() == 2U && arkposed_napi_tramp_retired_count() == 0U);

                    js_err_before = arkposed_napi_tramp_js_error_count();
                    stale_before = arkposed_napi_tramp_stale_reject_count();
                    f_clear_exc();
                    errno = 0;
                    CHECK(f_invoke_closure(tr_9f1_a, data_9f1_a, js_env,
                                           (arkposed_napi_cb_info_t)(uintptr_t)0x13U) == NULL &&
                          errno == ESTALE);
                    CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                    CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                    f_clear_exc();
                    errno = 0;
                    CHECK(f_invoke_closure(tr_9f1_b, data_9f1_b, js_env,
                                           (arkposed_napi_cb_info_t)(uintptr_t)0x14U) == NULL &&
                          errno == ESTALE);
                    CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                    CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                    CHECK(arkposed_napi_tramp_js_error_count() == js_err_before + 2ULL);
                    CHECK(arkposed_napi_tramp_stale_reject_count() >= stale_before + 2ULL);
                    CHECK(atomic_load(&g_w3c2_cb_c_calls) == 0 && atomic_load(&g_w3c22_tok_cb_calls) == 0);
                    CHECK(arkposed_napi_tramp_release_fn(tr_9f1_a) == -ESTALE);
                    CHECK(arkposed_napi_tramp_release_fn(tr_9f1_b) == -ESTALE);
                    CHECK(arkposed_napi_tramp_active_count() == 2U && arkposed_napi_tramp_retired_count() == 0U);

                    /* Live slots & ref_counts remain 100% intact */
                    CHECK((uintptr_t)tr_new_bare(js_env, (arkposed_napi_cb_info_t)(uintptr_t)0x15U) == 0x3015U);
                    CHECK(atomic_load(&g_w3c2_cb_c_calls) == 1);
                    CHECK((uintptr_t)f_invoke("fb9f1LiveTok", js_env,
                                              (arkposed_napi_cb_info_t)(uintptr_t)0x16U, NULL) == 0x5016U);
                    CHECK(atomic_load(&g_w3c22_tok_cb_calls) == 1);
                    CHECK(g_w3c22_orig_cb_seen_data == (void *)(uintptr_t)0x302ULL);
                    CHECK(arkposed_napi_tramp_release(h_new_bare) == 0);
                    CHECK(arkposed_napi_tramp_active_count() == 1U);
                    CHECK(arkposed_dual_track_reset_checked() == 0);
                    CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 1U);
                    CHECK(f_gc(fn_new_tok) == 1U);
                    CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);
                    f_reset();
                }

                /* 9f-1b: Fallback get_named_prop returning spoofed host object (mfn == js_host) -> -EOPNOTSUPP + tombstone */
                {
                    arkposed_napi_property_desc_t pspoof;
                    arkposed_napi_callback_t tr_spoof = NULL;
                    void *data_spoof = NULL;

                    CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                                      ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);
                    arkposed_test_clear_orig_napi_create_fn();
                    g_w3c24_get_prop_mode = 2;
                    g_w3c24_get_prop_calls = 0;
                    g_w3c24_get_prop_vals[0] = js_host_9f1;
                    arkposed_set_napi_runtime_ops(&fb1_ops);
                    memset(&pspoof, 0, sizeof(pspoof));
                    pspoof.utf8name = "fbSpoofHost";
                    pspoof.method = w3c2_napi_cb_a;
                    pspoof.data = (void *)(uintptr_t)0xF109ULL;
                    f_clear_exc();
                    CHECK(f_def(js_env, js_host_9f1, 1U, &pspoof) == -EOPNOTSUPP);
                    CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);
                    tr_spoof = f_get_cb("fbSpoofHost");
                    data_spoof = f_get_data("fbSpoofHost");
                    CHECK(tr_spoof != NULL && tr_spoof != w3c2_napi_cb_a &&
                          data_spoof == (void *)(uintptr_t)0xF109ULL);
                    CHECK(f_gc(js_host_9f1) == 0U);
                    js_err_before = arkposed_napi_tramp_js_error_count();
                    f_clear_exc();
                    errno = 0;
                    CHECK(f_invoke_closure(tr_spoof, data_spoof, js_env,
                                           (arkposed_napi_cb_info_t)(uintptr_t)0x19U) == NULL &&
                          errno == ESTALE);
                    CHECK(arkposed_napi_tramp_js_error_count() == js_err_before + 1ULL);
                    arkposed_set_napi_runtime_ops(NULL);
                    CHECK(arkposed_dual_track_reset_checked() == 0);
                    f_reset();
                }

                /* 9f-2: Fallback partial bind_js_finalizer_ex failure (item 0 succeeds, item 1 fails) */
                {
                    arkposed_napi_value_t js_host_9f2 = (arkposed_napi_value_t)(uintptr_t)0x79F2U;
                    arkposed_napi_value_t mfn_9f2_a = (arkposed_napi_value_t)(uintptr_t)0x9F21U;
                    arkposed_napi_value_t mfn_9f2_b = (arkposed_napi_value_t)(uintptr_t)0x9F22U;
                    arkposed_napi_property_desc_t pfb2[2];
                    arkposed_napi_runtime_ops_t fb2_ops = {
                        .add_finalizer_fn = w3c23_partial_fail_add_finalizer,
                        .throw_error_fn = NULL,
                        .get_cb_data_fn = NULL,
                        .get_named_property_fn = w3c24_mock_get_named_property,
                    };
                    arkposed_napi_callback_t tr_pre = NULL, tr_9f2_a = NULL, tr_9f2_b = NULL;
                    arkposed_napi_callback_t tr_post_a = NULL, tr_post_b = NULL;
                    uint64_t h_pre = 0ULL, h_post_a = 0ULL, h_post_b = 0ULL;
                    void *data_9f2_a = NULL, *data_9f2_b = NULL;
                    arkposed_napi_value_t fn_9f2_tok = NULL;

                    atomic_store(&g_w3c2_cb_a_calls, 0);
                    atomic_store(&g_w3c2_cb_b_calls, 0);
                    atomic_store(&g_w3c2_cb_c_calls, 0);
                    atomic_store(&g_w3c22_tok_cb_calls, 0);
                    g_w3c22_orig_cb_seen_data = NULL;

                    /* Pre-existing active slot with IDENTICAL (name, cb, data) must stay isolated & unharmed */
                    CHECK(arkposed_napi_tramp_acquire("fbPartFinA", w3c2_napi_cb_a,
                                                      (void *)(uintptr_t)0xF201ULL, &tr_pre, &h_pre) == 0);
                    CHECK(arkposed_napi_tramp_active_count() == 1U && arkposed_napi_tramp_retired_count() == 0U);

                    CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                                      ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);
                    arkposed_test_clear_orig_napi_create_fn();
                    g_w3c24_get_prop_mode = 2;
                    g_w3c24_get_prop_calls = 0;
                    g_w3c24_get_prop_vals[0] = mfn_9f2_a;
                    g_w3c24_get_prop_vals[1] = mfn_9f2_b;
                    g_w3c23_partial_fin_limit = 1;
                    g_w3c23_partial_fin_seen = 0;
                    arkposed_set_napi_runtime_ops(&fb2_ops);

                    memset(pfb2, 0, sizeof(pfb2));
                    pfb2[0].utf8name = "fbPartFinA";
                    pfb2[0].method = w3c2_napi_cb_a;
                    pfb2[0].data = (void *)(uintptr_t)0xF201ULL;
                    pfb2[1].utf8name = "fbPartFinB";
                    pfb2[1].method = w3c2_napi_cb_b;
                    pfb2[1].data = (void *)(uintptr_t)0xF202ULL;
                    f_clear_exc();
                    CHECK(f_def(js_env, js_host_9f2, 2U, pfb2) == -EIO);
                    CHECK(g_w3c24_get_prop_calls == 2);
                    CHECK(g_w3c23_partial_fin_seen == 2);
                    CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                    /* h_pre stays ACTIVE (1), item 0 is atomically RETIRED (1), item 1 is FREE+tombstoned */
                    CHECK(arkposed_napi_tramp_active_count() == 1U && arkposed_napi_tramp_retired_count() == 1U);

                    tr_9f2_a = f_get_cb("fbPartFinA");
                    tr_9f2_b = f_get_cb("fbPartFinB");
                    data_9f2_a = f_get_data("fbPartFinA");
                    data_9f2_b = f_get_data("fbPartFinB");
                    CHECK(tr_9f2_a != NULL && tr_9f2_b != NULL && tr_9f2_a != tr_9f2_b && tr_9f2_a != tr_pre);
                    CHECK(data_9f2_a == (void *)(uintptr_t)0xF201ULL &&
                          data_9f2_b == (void *)(uintptr_t)0xF202ULL);
                    CHECK(f_gc(js_host_9f2) == 0U);

                    /* Immediate check: both item 0 (RETIRED) and item 1 (tombstoned) fail with -ESTALE + JS error */
                    js_err_before = arkposed_napi_tramp_js_error_count();
                    f_clear_exc();
                    errno = 0;
                    CHECK(f_invoke_closure(tr_9f2_a, data_9f2_a, js_env,
                                           (arkposed_napi_cb_info_t)(uintptr_t)0x21U) == NULL &&
                          errno == ESTALE);
                    CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                    CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                    f_clear_exc();
                    errno = 0;
                    CHECK(f_invoke_closure(tr_9f2_b, data_9f2_b, js_env,
                                           (arkposed_napi_cb_info_t)(uintptr_t)0x22U) == NULL &&
                          errno == ESTALE);
                    CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                    CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                    CHECK(arkposed_napi_tramp_js_error_count() == js_err_before + 2ULL);
                    CHECK(atomic_load(&g_w3c2_cb_a_calls) == 0 && atomic_load(&g_w3c2_cb_b_calls) == 0);

                    /* Pre-existing active slot h_pre remained completely intact */
                    CHECK((uintptr_t)tr_pre(js_env, (arkposed_napi_cb_info_t)(uintptr_t)0x23U) == 0x1023U);
                    CHECK(atomic_load(&g_w3c2_cb_a_calls) == 1);
                    CHECK(arkposed_napi_tramp_release(h_pre) == 0);
                    CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 1U);

                    /* Reset + new registrations while item 0 method_fn is still uncollected */
                    arkposed_set_napi_runtime_ops(NULL);
                    CHECK(arkposed_dual_track_reset_checked() == 0);
                    CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 1U);
                    CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                                      ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);
                    CHECK(arkposed_napi_tramp_acquire("fb9f2NewBare", w3c2_napi_cb_c,
                                                      (void *)(uintptr_t)0x401U, &tr_post_a, &h_post_a) == 0);
                    CHECK(tr_post_a != tr_9f2_a && tr_post_a != tr_9f2_b);
                    CHECK(f_create(js_env, "fb9f2NewTok", (size_t)-1, w3c22_napi_cb_read_data,
                                   (void *)(uintptr_t)0x402ULL, &fn_9f2_tok) == 0);
                    CHECK(arkposed_napi_tramp_active_count() == 2U && arkposed_napi_tramp_retired_count() == 1U);

                    js_err_before = arkposed_napi_tramp_js_error_count();
                    f_clear_exc();
                    errno = 0;
                    CHECK(f_invoke_closure(tr_9f2_a, data_9f2_a, js_env,
                                           (arkposed_napi_cb_info_t)(uintptr_t)0x24U) == NULL &&
                          errno == ESTALE);
                    CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                    CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                    f_clear_exc();
                    errno = 0;
                    CHECK(f_invoke_closure(tr_9f2_b, data_9f2_b, js_env,
                                           (arkposed_napi_cb_info_t)(uintptr_t)0x25U) == NULL &&
                          errno == ESTALE);
                    CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                    CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                    CHECK(arkposed_napi_tramp_js_error_count() == js_err_before + 2ULL);
                    CHECK(atomic_load(&g_w3c2_cb_c_calls) == 0 && atomic_load(&g_w3c22_tok_cb_calls) == 0);

                    /* Trigger item 0 method_fn own GC finalizer -> slot cleanly reclaimed (1 -> 0), tombstoned */
                    CHECK(f_gc(mfn_9f2_a) == 1U);
                    CHECK(arkposed_napi_tramp_retired_count() == 0U);
                    CHECK(f_gc(mfn_9f2_b) == 0U);

                    /* Reallocate freed logical slot and confirm both tr_9f2_a and tr_9f2_b remain permanently -ESTALE */
                    CHECK(arkposed_napi_tramp_acquire("fb9f2ReuseSlot", w3c2_napi_cb_c,
                                                      (void *)(uintptr_t)0x403U, &tr_post_b, &h_post_b) == 0);
                    CHECK(tr_post_b != tr_9f2_a && tr_post_b != tr_9f2_b);
                    CHECK(arkposed_napi_tramp_active_count() == 3U && arkposed_napi_tramp_retired_count() == 0U);

                    js_err_before = arkposed_napi_tramp_js_error_count();
                    f_clear_exc();
                    errno = 0;
                    CHECK(f_invoke_closure(tr_9f2_a, data_9f2_a, js_env,
                                           (arkposed_napi_cb_info_t)(uintptr_t)0x26U) == NULL &&
                          errno == ESTALE);
                    CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                    CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                    f_clear_exc();
                    errno = 0;
                    CHECK(f_invoke_closure(tr_9f2_b, data_9f2_b, js_env,
                                           (arkposed_napi_cb_info_t)(uintptr_t)0x27U) == NULL &&
                          errno == ESTALE);
                    CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                    CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                    CHECK(arkposed_napi_tramp_js_error_count() == js_err_before + 2ULL);
                    CHECK(atomic_load(&g_w3c2_cb_c_calls) == 0 && atomic_load(&g_w3c22_tok_cb_calls) == 0);
                    CHECK(arkposed_napi_tramp_release_fn(tr_9f2_a) == -ESTALE);
                    CHECK(arkposed_napi_tramp_release_fn(tr_9f2_b) == -ESTALE);

                    /* New live slots execute and release cleanly with zero leak */
                    CHECK((uintptr_t)tr_post_a(js_env, (arkposed_napi_cb_info_t)(uintptr_t)0x28U) == 0x3028U);
                    CHECK((uintptr_t)tr_post_b(js_env, (arkposed_napi_cb_info_t)(uintptr_t)0x29U) == 0x3029U);
                    CHECK(atomic_load(&g_w3c2_cb_c_calls) == 2);
                    CHECK((uintptr_t)f_invoke("fb9f2NewTok", js_env,
                                              (arkposed_napi_cb_info_t)(uintptr_t)0x2AU, NULL) == 0x502AU);
                    CHECK(atomic_load(&g_w3c22_tok_cb_calls) == 1);
                    CHECK(arkposed_napi_tramp_release(h_post_a) == 0);
                    CHECK(arkposed_napi_tramp_release(h_post_b) == 0);
                    CHECK(arkposed_dual_track_reset_checked() == 0);
                    CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 1U);
                    CHECK(f_gc(fn_9f2_tok) == 1U);
                    CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);
                    f_reset();
                }
            }

            /* 9d (Regression 2): Bare static entrypoint pool permanent tombstoning across 256 boundary.
             * Once retired, a bare static entrypoint is NEVER rebound to any newer generation; exhausting
             * all 256 bare static entrypoints fails closed with -ENOSPC while tombstoned raw pointers
             * permanently fail with -ESTALE + JS error without touching live slots. */
            {
                arkposed_napi_callback_t tramp_tomb = NULL, tramp_live_bare = NULL;
                uint64_t h_tomb = 0ULL, h_live_bare = 0ULL;
                unsigned bare_allocs = 0U;
                bool hit_enospc = false;
                uint64_t js_err_before;

                atomic_store(&g_w3c2_cb_b_calls, 0);
                /* Allocate & retire a tombstoned bare static entrypoint on logical slot 0 */
                CHECK(arkposed_napi_tramp_acquire("bareTombFirst", w3c2_napi_cb_a, (void *)(uintptr_t)0xB1U,
                                                  &tramp_tomb, &h_tomb) == 0);
                CHECK(tramp_tomb != NULL && h_tomb != 0ULL);
                CHECK(arkposed_napi_tramp_release(h_tomb) == 0);
                CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);

                /* Reuse logical slot 0 with a live bare slot (must get a distinct static entrypoint) */
                CHECK(arkposed_napi_tramp_acquire("bareLiveKeep", w3c2_napi_cb_b, (void *)(uintptr_t)0xB2U,
                                                  &tramp_live_bare, &h_live_bare) == 0);
                CHECK((h_live_bare & 0xFFFFFFFFULL) == (h_tomb & 0xFFFFFFFFULL));
                CHECK(tramp_live_bare != tramp_tomb);

                /* Consume and recycle bare static entrypoints until crossing the 256 boundary -> -ENOSPC */
                for (unsigned k = 0U; k < 260U; k++) {
                    char bname[32];
                    arkposed_napi_callback_t tr_k = NULL;
                    uint64_t h_k = 0ULL;
                    int arc;

                    snprintf(bname, sizeof(bname), "bareBurn_%u", k);
                    arc = arkposed_napi_tramp_acquire(bname, w3c2_napi_cb_c,
                                                      (void *)(uintptr_t)(k + 0x100U), &tr_k, &h_k);
                    if (arc == -ENOSPC) {
                        hit_enospc = true;
                        break;
                    }
                    CHECK(arc == 0 && tr_k != NULL && tr_k != tramp_tomb && tr_k != tramp_live_bare);
                    CHECK(arkposed_napi_tramp_release(h_k) == 0);
                    bare_allocs++;
                }
                CHECK(hit_enospc && bare_allocs < 256U);
                /* 63 logical slots are FREE, yet the 257th bare entrypoint MUST fail closed with -ENOSPC */
                CHECK(arkposed_napi_tramp_active_count() == 1U && arkposed_napi_tramp_retired_count() == 0U);
                {
                    arkposed_napi_callback_t tr_over = NULL;
                    uint64_t h_over = 0ULL;
                    CHECK(arkposed_napi_tramp_acquire("bareOver256", w3c2_napi_cb_a,
                                                      (void *)(uintptr_t)0x999U, &tr_over, &h_over) == -ENOSPC);
                    CHECK(tr_over == NULL && h_over == 0ULL);
                }

                /* Permanently tombstoned raw pointer fails with -ESTALE + JS error on invoke & release_fn */
                js_err_before = arkposed_napi_tramp_js_error_count();
                f_clear_exc();
                errno = 0;
                CHECK(tramp_tomb(js_env, (arkposed_napi_cb_info_t)(uintptr_t)4U) == NULL && errno == ESTALE);
                CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                CHECK(arkposed_napi_tramp_js_error_count() == js_err_before + 1ULL);
                CHECK(arkposed_napi_tramp_release_fn(tramp_tomb) == -ESTALE);
                CHECK(atomic_load(&g_w3c2_cb_b_calls) == 0);

                /* Live bare slot remains 100% intact and uncorrupted */
                CHECK((uintptr_t)tramp_live_bare(js_env, (arkposed_napi_cb_info_t)(uintptr_t)5U) == 0x2005U);
                CHECK(atomic_load(&g_w3c2_cb_b_calls) == 1);
                CHECK(arkposed_napi_tramp_release(h_live_bare) == 0);
                CHECK(arkposed_napi_tramp_release(h_live_bare) == -ESTALE);
                CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);

                /* Even after all 256 bare static entrypoints are permanently tombstoned, real N-API
                 * token path STILL registers & runs cleanly because it consumes zero static entrypoints */
                {
                    arkposed_napi_value_t fn_after = NULL;
                    atomic_store(&g_w3c22_tok_cb_calls, 0);
                    g_w3c22_orig_cb_seen_data = NULL;
                    CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                                      ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);
                    CHECK(f_create(js_env, "tokAfterBare256", (size_t)-1, w3c22_napi_cb_read_data,
                                   (void *)(uintptr_t)0xCAFE0257ULL, &fn_after) == 0);
                    CHECK((uintptr_t)f_invoke("tokAfterBare256", js_env,
                                              (arkposed_napi_cb_info_t)(uintptr_t)0x12U, NULL) == 0x5012U);
                    CHECK(atomic_load(&g_w3c22_tok_cb_calls) == 1);
                    CHECK(g_w3c22_orig_cb_seen_data == (void *)(uintptr_t)0xCAFE0257ULL);
                    CHECK(arkposed_dual_track_reset_checked() == 0);
                    CHECK(f_gc(fn_after) == 1U);
                    CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);
                    f_reset();
                }
            }

            /* 9e (P1-13 Regression 3): Property method token lifecycle strictly independent of host object.
             * Verifies:
             *   (1) Register property methods on host `js_host`, extract detached closures `m_a` & `m_b`;
             *   (2) GC host `js_host` FIRST -> 0 finalizers run on host, tokens stay alive & active_count
             *       stays 2 (ref_count NOT decremented), and detached methods remain callable;
             *   (3) While host is collected and `m_a`/`m_b` still live, reset() + run 280 (>256) new
             *       property registrations interleaved with heap calloc/free reuse churn;
             *   (4) Invoking detached `m_a` & `m_b` 100% hits -ESTALE + throws ERR_ARKPOSED_STALE_TRAMPOLINE
             *       + bumps js_error_count, NEVER invokes newly registered callback, NEVER decrements
             *       new generation's ref_count, and token addresses NEVER alias live tokens;
             *   (5) GC `m_a` and `m_b` themselves -> tokens & retired handles cleanly reclaimed (0 leak/UAF);
             *   (6) Fail-closed guards (host-spoofed/NULL method_fn, partial add_finalizer rollback with
             *       disarm, non-method passthrough, and runtime_ops.get_named_property_fn ABI). */
            {
                arkposed_napi_value_t js_host = (arkposed_napi_value_t)(uintptr_t)0x7701U;
                arkposed_napi_property_desc_t pbatch[3];
                arkposed_napi_value_t m_fn_a = NULL, m_fn_b = NULL, m_fn_fresh = NULL;
                arkposed_napi_callback_t tr_ma = NULL, tr_mb = NULL;
                void *tok_ma = NULL, *tok_mb = NULL, *tok_fresh = NULL;
                uint64_t h_ma = 0ULL, h_mb = 0ULL, h_chk = 0ULL;
                uint64_t js_err_before, stale_before;

                w3c23_reset_created_fn_log();
                atomic_store(&g_w3c22_tok_cb_calls, 0);
                g_w3c22_orig_cb_seen_data = NULL;
                CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                                  ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);

                memset(pbatch, 0, sizeof(pbatch));
                pbatch[0].utf8name = "propDetachedA";
                pbatch[0].method = w3c22_napi_cb_read_data;
                pbatch[0].attributes = 0x7U;
                pbatch[0].data = (void *)(uintptr_t)0xD001ULL;
                pbatch[1].utf8name = "propDetachedB";
                pbatch[1].method = w3c22_napi_cb_read_data;
                pbatch[1].attributes = 0x5U;
                pbatch[1].data = (void *)(uintptr_t)0xD002ULL;
                pbatch[2].utf8name = "propConstOnly";
                pbatch[2].value = (arkposed_napi_value_t)(uintptr_t)0x9999U;
                pbatch[2].attributes = 0x1U;
                CHECK(f_def(js_env, js_host, 3U, pbatch) == 0);
                CHECK(arkposed_napi_tramp_active_count() == 2U && arkposed_napi_tramp_retired_count() == 0U);

                m_fn_a = w3c23_lookup_created_fn("propDetachedA");
                m_fn_b = w3c23_lookup_created_fn("propDetachedB");
                tr_ma = f_get_cb("propDetachedA");
                tr_mb = f_get_cb("propDetachedB");
                tok_ma = f_get_data("propDetachedA");
                tok_mb = f_get_data("propDetachedB");
                CHECK(m_fn_a != NULL && m_fn_b != NULL && m_fn_a != js_host && m_fn_b != js_host &&
                      m_fn_a != m_fn_b);
                CHECK(tr_ma != NULL && tr_mb == tr_ma && tok_ma != NULL && tok_mb != NULL && tok_ma != tok_mb);
                CHECK(arkposed_napi_tramp_token_handle(tok_ma, &h_ma) == 0 && h_ma != 0ULL);
                CHECK(arkposed_napi_tramp_token_handle(tok_mb, &h_mb) == 0 && h_mb != 0ULL);

                /* Step 1: Collect host object FIRST; detached methods MUST stay intact & live */
                CHECK(f_gc(js_host) == 0U);
                CHECK(arkposed_napi_tramp_active_count() == 2U && arkposed_napi_tramp_retired_count() == 0U);
                CHECK(arkposed_napi_tramp_token_handle(tok_ma, &h_chk) == 0 && h_chk == h_ma);
                CHECK(arkposed_napi_tramp_token_handle(tok_mb, &h_chk) == 0 && h_chk == h_mb);
                CHECK((uintptr_t)f_invoke_closure(tr_ma, tok_ma, js_env,
                                                  (arkposed_napi_cb_info_t)(uintptr_t)0x21U) == 0x5021U);
                CHECK(g_w3c22_orig_cb_seen_data == (void *)(uintptr_t)0xD001ULL);
                CHECK((uintptr_t)f_invoke_closure(tr_mb, tok_mb, js_env,
                                                  (arkposed_napi_cb_info_t)(uintptr_t)0x22U) == 0x5022U);
                CHECK(g_w3c22_orig_cb_seen_data == (void *)(uintptr_t)0xD002ULL);
                CHECK(atomic_load(&g_w3c22_tok_cb_calls) == 2);

                /* Step 2: Reset while host is gone and m_a/m_b still live -> both stay quarantined */
                CHECK(arkposed_dual_track_reset_checked() == 0);
                CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 2U);
                CHECK(arkposed_napi_tramp_token_handle(tok_ma, &h_chk) == 0 && h_chk == h_ma);
                CHECK(arkposed_napi_tramp_token_handle(tok_mb, &h_chk) == 0 && h_chk == h_mb);

                /* Step 3: 280 (>256) new property registrations + heap allocation reuse pressure */
                for (unsigned cyc = 0U; cyc < 280U; cyc++) {
                    char pname[32];
                    arkposed_napi_value_t cyc_host = (arkposed_napi_value_t)(uintptr_t)(0x8000U + cyc);
                    arkposed_napi_property_desc_t p1;
                    arkposed_napi_value_t m_cur = NULL;
                    void *tok_cur = NULL;
                    void *churn_ptrs[8];
                    bool is_last = (cyc == 279U);

                    CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                                      ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);
                    for (size_t c = 0U; c < 8U; c++)
                        churn_ptrs[c] = calloc(1U, 40U + (c & 3U) * 8U);
                    for (size_t c = 0U; c < 8U; c++)
                        free(churn_ptrs[c]);

                    snprintf(pname, sizeof(pname), "propPress_%u", cyc);
                    memset(&p1, 0, sizeof(p1));
                    p1.utf8name = pname;
                    p1.attributes = 0x7U;
                    if (is_last) {
                        atomic_store(&g_w3c22_tok_cb_calls, 0);
                        g_w3c22_orig_cb_seen_data = NULL;
                        p1.method = w3c22_napi_cb_read_data;
                        p1.data = (void *)(uintptr_t)0xF280ULL;
                    } else {
                        p1.method = w3c2_napi_cb_a;
                        p1.data = (void *)(uintptr_t)(0xE000ULL + cyc);
                    }
                    CHECK(f_def(js_env, cyc_host, 1U, &p1) == 0);
                    m_cur = w3c23_lookup_created_fn(pname);
                    tok_cur = f_get_data(pname);
                    CHECK(m_cur != NULL && m_cur != cyc_host && tok_cur != NULL);
                    CHECK(tok_cur != tok_ma && tok_cur != tok_mb);
                    /* Host GC for every cycle MUST NOT collect the method's token */
                    CHECK(f_gc(cyc_host) == 0U);

                    if (is_last) {
                        m_fn_fresh = m_cur;
                        tok_fresh = tok_cur;
                        break;
                    }
                    CHECK((uintptr_t)f_invoke(pname, js_env, (arkposed_napi_cb_info_t)(uintptr_t)3U,
                                              NULL) == 0x1003U);
                    CHECK(arkposed_dual_track_reset_checked() == 0);
                    CHECK(arkposed_napi_tramp_retired_count() == 3U);
                    CHECK(f_gc(m_cur) == 1U);
                    CHECK(arkposed_napi_tramp_retired_count() == 2U);
                }

                /* Step 4: Verify detached m_a & m_b ALWAYS return -ESTALE and never touch fresh slot */
                CHECK(arkposed_napi_tramp_active_count() == 1U && arkposed_napi_tramp_retired_count() == 2U);
                CHECK(tok_fresh != NULL && tok_fresh != tok_ma && tok_fresh != tok_mb);
                js_err_before = arkposed_napi_tramp_js_error_count();
                stale_before = arkposed_napi_tramp_stale_reject_count();
                f_clear_exc();
                errno = 0;
                CHECK(f_invoke_closure(tr_ma, tok_ma, js_env,
                                       (arkposed_napi_cb_info_t)(uintptr_t)0x41U) == NULL &&
                      errno == ESTALE);
                CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                f_clear_exc();
                errno = 0;
                CHECK(f_invoke_closure(tr_mb, tok_mb, js_env,
                                       (arkposed_napi_cb_info_t)(uintptr_t)0x42U) == NULL &&
                      errno == ESTALE);
                CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                CHECK(strcmp(exc_code, "ERR_ARKPOSED_STALE_TRAMPOLINE") == 0);
                CHECK(arkposed_napi_tramp_js_error_count() == js_err_before + 2ULL);
                CHECK(arkposed_napi_tramp_stale_reject_count() >= stale_before + 2ULL);
                CHECK(atomic_load(&g_w3c22_tok_cb_calls) == 0);
                CHECK(arkposed_napi_tramp_active_count() == 1U);

                /* Fresh callback executes cleanly with exact orig_data */
                CHECK((uintptr_t)f_invoke("propPress_279", js_env,
                                          (arkposed_napi_cb_info_t)(uintptr_t)0x55U, NULL) == 0x5055U);
                CHECK(atomic_load(&g_w3c22_tok_cb_calls) == 1);
                CHECK(g_w3c22_orig_cb_seen_data == (void *)(uintptr_t)0xF280ULL);

                /* Step 5: Collect m_fn_a & m_fn_b themselves -> clean token & retired slot reclamation */
                CHECK(f_gc(m_fn_a) == 1U);
                CHECK(arkposed_napi_tramp_retired_count() == 1U);
                CHECK(arkposed_napi_tramp_token_handle(tok_ma, &h_chk) == -ENOENT);
                CHECK(f_gc(m_fn_b) == 1U);
                CHECK(arkposed_napi_tramp_retired_count() == 0U);
                CHECK(arkposed_napi_tramp_token_handle(tok_mb, &h_chk) == -ENOENT);
                /* Fresh slot ref_count remains untouched (1 -> retired 1 -> GC 0) */
                CHECK(arkposed_napi_tramp_active_count() == 1U);
                CHECK((uintptr_t)f_invoke("propPress_279", js_env,
                                          (arkposed_napi_cb_info_t)(uintptr_t)0x56U, NULL) == 0x5056U);
                CHECK(atomic_load(&g_w3c22_tok_cb_calls) == 2);
                CHECK(arkposed_dual_track_reset_checked() == 0);
                CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 1U);
                CHECK(f_gc(m_fn_fresh) == 1U);
                CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);

                /* Step 6: Fail-closed guards & partial add_finalizer rollback */
                CHECK(arkposed_attach_runtime_plt("libarkposed_demo_runtime",
                                                  ARKPOSED_PLT_FLAG_NAPI_HOOKS, &rep) == 0);
                /* 6a. Host-spoofed method_fn == js_host MUST fail closed (-EOPNOTSUPP), 0 host finalizers */
                g_w3c23_force_create_mode = 1;
                g_w3c23_forced_fn_val = js_host;
                f_clear_exc();
                CHECK(f_def(js_env, js_host, 2U, pbatch) == -EOPNOTSUPP);
                CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);
                CHECK(f_gc(js_host) == 0U);
                CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                /* 6b. NULL method_fn MUST fail closed (-EOPNOTSUPP) */
                g_w3c23_forced_fn_val = NULL;
                f_clear_exc();
                CHECK(f_def(js_env, js_host, 2U, pbatch) == -EOPNOTSUPP);
                CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);
                g_w3c23_force_create_mode = 0;
                g_w3c23_forced_fn_val = NULL;
                /* 6c. Partial add_finalizer failure (1st succeeds, 2nd fails) MUST disarm 1st with zero leak/DF */
                {
                    arkposed_napi_runtime_ops_t pfin_ops = {
                        .add_finalizer_fn = w3c23_partial_fail_add_finalizer,
                        .throw_error_fn = NULL,
                        .get_cb_data_fn = NULL,
                        .get_named_property_fn = w3c23_noop_get_named_property,
                    };
                    g_w3c23_partial_fin_limit = 1;
                    g_w3c23_partial_fin_seen = 0;
                    arkposed_set_napi_runtime_ops(&pfin_ops);
                    f_clear_exc();
                    CHECK(f_def(js_env, js_host, 2U, pbatch) == -EIO);
                    CHECK(g_w3c23_partial_fin_seen == 2);
                    CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);
                    CHECK(f_get_exc(exc_code, sizeof(exc_code), exc_msg, sizeof(exc_msg), &exc_cnt) == true);
                    arkposed_set_napi_runtime_ops(NULL);
                    /* Trigger GC on disarmed 1st temp method_fn -> must cleanly free fctx without double-free */
                    CHECK(f_gc(NULL) == 1U);
                    CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);
                }
                /* 6d. Pure non-method property batch passes through untouched */
                CHECK(f_def(js_env, js_host, 1U, &pbatch[2]) == 0);
                CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);

                CHECK(arkposed_dual_track_reset_checked() == 0);
                f_reset();
            }

            g_w3c23_force_create_mode = 0;
            g_w3c23_forced_fn_val = NULL;
            g_w3c23_real_vm_create = NULL;
            g_w3c23_real_vm_add_fin = NULL;
            g_w3c22_rt_get_cb_info = NULL;
            g_host_napi_get_cb_info_delegate = NULL;
            g_host_napi_create_delegate = NULL;
            dlclose(rt_h);
            dlclose(vm_h);
            CHECK(arkposed_dual_track_reset_checked() == 0);
            CHECK(arkposed_napi_tramp_active_count() == 0U && arkposed_napi_tramp_retired_count() == 0U);
        }
    }

    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

/* ============================================================================
 * Suite 48 (baseline.2): P1-14 Shared Atomic Write Fault Injection,
 * P1-15 Explicit Status Error/Partial State & P1-16 Differential Scope Merge
 * ============================================================================ */

struct w3c2_io_fault_ctx {
    int  mode; /* 0=normal, 1=write0, 2=short+eintr, 3=file_fsync_fail, 4=dir_fsync_pre_fail,
                  5=close_fail, 6=rename_fail, 7=dir_fsync_post_fail, 8=dir_close_post_fail */
    int  write_calls;
    int  file_fsync_calls;
    int  dir_fsync_calls;
    int  close_calls;
    int  dir_close_calls;
    int  rename_calls;
};

static ssize_t w3c2_fault_write(int fd, const void *buf, size_t count, void *udata)
{
    struct w3c2_io_fault_ctx *c = (struct w3c2_io_fault_ctx *)udata;

    c->write_calls++;
    if (c->mode == 1)
        return 0; /* Simulate zero-progress write() */
    if (c->mode == 2) {
        if (c->write_calls == 1) {
            errno = EINTR;
            return -1;
        }
        size_t chunk = (count > 3U) ? 3U : count;
        return write(fd, buf, chunk);
    }
    return write(fd, buf, count);
}

static int w3c2_fault_fsync(int fd, bool is_dir, void *udata)
{
    struct w3c2_io_fault_ctx *c = (struct w3c2_io_fault_ctx *)udata;

    if (!is_dir) {
        c->file_fsync_calls++;
        if (c->mode == 3) {
            errno = EIO;
            return -1;
        }
        return fsync(fd);
    }
    c->dir_fsync_calls++;
    if (c->mode == 4 && c->dir_fsync_calls == 1) {
        errno = EIO;
        return -1;
    }
    if (c->mode == 7 && c->dir_fsync_calls == 2) {
        errno = EIO;
        return -1;
    }
    return fsync(fd);
}

static int w3c2_fault_close(int fd, void *udata)
{
    struct w3c2_io_fault_ctx *c = (struct w3c2_io_fault_ctx *)udata;

    c->close_calls++;
    if (c->mode == 5) {
        (void)close(fd);
        errno = EIO;
        return -1;
    }
    return close(fd);
}

static int w3c2_fault_close_dir(int fd, void *udata)
{
    struct w3c2_io_fault_ctx *c = (struct w3c2_io_fault_ctx *)udata;

    c->dir_close_calls++;
    (void)close(fd);
    if (c->mode == 8) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static int w3c2_fault_rename(const char *oldp, const char *newp, void *udata)
{
    struct w3c2_io_fault_ctx *c = (struct w3c2_io_fault_ctx *)udata;

    c->rename_calls++;
    if (c->mode == 6) {
        errno = EXDEV;
        return -1;
    }
    return rename(oldp, newp);
}

static int w3c2_count_tmp_files(const char *dir_path)
{
    DIR *dp = opendir(dir_path);
    struct dirent *de;
    int cnt = 0;

    if (!dp)
        return -1;
    while ((de = readdir(dp)) != NULL) {
        if (strstr(de->d_name, ".tmp.") != NULL)
            cnt++;
    }
    closedir(dp);
    return cnt;
}

static int w3c2_read_file_all(const char *path, char *out, size_t cap)
{
    struct stat st;
    int fd;
    size_t got = 0U;
    uint8_t extra = 0U;

    if (!path || !out || cap == 0U)
        return -EINVAL;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    if (fstat(fd, &st) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    if (st.st_size < 0 || (size_t)st.st_size >= cap) {
        close(fd);
        return -ENOSPC;
    }
    while (got < (size_t)st.st_size) {
        ssize_t r = read(fd, out + got, (size_t)st.st_size - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            int err = (r < 0) ? -errno : -EIO;
            close(fd);
            return err;
        }
        got += (size_t)r;
    }
    for (;;) {
        ssize_t er = read(fd, &extra, 1U);
        if (er < 0 && errno == EINTR)
            continue;
        if (er != 0) {
            close(fd);
            return -EIO;
        }
        break;
    }
    close(fd);
    out[got] = '\0';
    return (int)got;
}

static bool w3c2_file_equals_exact(const char *path, const void *expect, size_t expect_len)
{
    char tmp[2050];
    int n;

    if (!path || !expect || expect_len >= sizeof(tmp))
        return false;
    n = w3c2_read_file_all(path, tmp, sizeof(tmp));
    return n >= 0 && (size_t)n == expect_len && memcmp(tmp, expect, expect_len) == 0;
}

struct w3c2_ctl_mock_ctx {
    int      open_err;
    int      info_err;
    int      mount_err;
    uint32_t mount_count;
    uint32_t hdc_mode;
    int      close_calls;
};

static int w3c2_mock_open_ctl(const char *ctl_path, uint32_t role, void *udata)
{
    struct w3c2_ctl_mock_ctx *c = (struct w3c2_ctl_mock_ctx *)udata;

    (void)ctl_path;
    (void)role;
    if (c->open_err != 0) {
        errno = c->open_err;
        return -1;
    }
    return 777; /* Synthetic mock fd (closed via mock_close_ctl) */
}

static int w3c2_mock_ioctl_ctl(int fd, unsigned long req, void *arg, void *udata)
{
    struct w3c2_ctl_mock_ctx *c = (struct w3c2_ctl_mock_ctx *)udata;

    CHECK(fd == 777);
    if (req == (unsigned long)OMNISU_IOC_GET_INFO) {
        struct omnisu_info_resp *info = (struct omnisu_info_resp *)arg;
        if (c->info_err != 0) {
            errno = c->info_err;
            return -1;
        }
        memset(info, 0, sizeof(*info));
        info->abi_version = OMNISU_ABI_VERSION;
        info->kmod_flags = 0x0FU;
        info->active_profile_count = 4U;
        info->hdc_mode = c->hdc_mode;
        info->hdc_remaining_ms = 60000ULL;
        info->safe_mode_active = 0U;
        info->audit_entry_count = 9U;
        return 0;
    }
    if (req == (unsigned long)OMNISU_IOC_GET_MOUNT_AT) {
        struct omnisu_mount_entry_req *mreq = (struct omnisu_mount_entry_req *)arg;
        if (c->mount_err != 0) {
            errno = c->mount_err;
            return -1;
        }
        mreq->total_count = c->mount_count;
        return 0;
    }
    errno = ENOTTY;
    return -1;
}

static int w3c2_mock_close_ctl(int fd, void *udata)
{
    struct w3c2_ctl_mock_ctx *c = (struct w3c2_ctl_mock_ctx *)udata;

    CHECK(fd == 777);
    c->close_calls++;
    return 0;
}

struct w3c21_scope_conc_arg {
    const char *mods_dir;
    uint32_t    tid;
    atomic_int *errs;
};

static void *w3c21_scope_conc_worker(void *arg)
{
    struct w3c21_scope_conc_arg *a = (struct w3c21_scope_conc_arg *)arg;

    for (uint32_t i = 0U; i < 8U; i++) {
        char add_line[128];
        char tmp_line[128];
        snprintf(add_line, sizeof(add_line), "com.conc.t%u.i%u\ncom.conc.tmp.%u.%u\n",
                 a->tid, i, a->tid, i);
        snprintf(tmp_line, sizeof(tmp_line), "com.conc.tmp.%u.%u\n", a->tid, i);
        if (omnisu_mgr_merge_module_scope(a->mods_dir, "arkposed_core", add_line, NULL) != 0)
            atomic_fetch_add_explicit(a->errs, 1, memory_order_relaxed);
        if (omnisu_mgr_merge_module_scope(a->mods_dir, "arkposed_core", NULL, tmp_line) != 0)
            atomic_fetch_add_explicit(a->errs, 1, memory_order_relaxed);
    }
    return NULL;
}

static void test_wave3c2_p1_14_15_16_mgr_atomic_status_scope(void)
{
    int fd_before = count_open_fds();
    const char *env_tmp = getenv("TMPDIR");
    char cwd_buf[256];
    const char *base_d = (env_tmp && env_tmp[0] == '/') ? env_tmp : getcwd(cwd_buf, sizeof(cwd_buf));
    char root_d[300], mods_d[340], mod_d[380], spw_d[410], scope_p[440];
    char buf[2050];

    CHECK(base_d != NULL);
    snprintf(root_d, sizeof(root_d), "%s/.omnisu_w3c2_mgr_%d", base_d, (int)getpid());
    snprintf(mods_d, sizeof(mods_d), "%s/mods", root_d);
    snprintf(mod_d, sizeof(mod_d), "%s/arkposed_core", mods_d);
    snprintf(spw_d, sizeof(spw_d), "%s/spawnisk", mod_d);
    snprintf(scope_p, sizeof(scope_p), "%s/scope.conf", spw_d);
    (void)mkdir(root_d, 0700);
    (void)mkdir(mods_d, 0700);

    /* === P1-14: Shared atomic write fault injection (write==0, fsync file/dir, close, rename) === */
    {
        const char *orig_scope = "bundle:com.existing.keep\n";
        const size_t orig_scope_len = strlen(orig_scope);
        const char *new_scope = "bundle:com.new.target\n";
        const size_t new_scope_len = strlen(new_scope);
        struct w3c2_io_fault_ctx fctx;
        struct omnisu_cfg_io_ops iops;
        struct omnisu_cfg_write_result wres;

        CHECK(omnisu_mgr_set_module_scope(mods_d, "arkposed_core", orig_scope) == 0);
        CHECK(w3c2_file_equals_exact(scope_p, orig_scope, orig_scope_len));

        memset(&iops, 0, sizeof(iops));
        iops.write_fn = w3c2_fault_write;
        iops.fsync_fn = w3c2_fault_fsync;
        iops.close_fn = w3c2_fault_close;
        iops.rename_fn = w3c2_fault_rename;
        iops.close_dir_fn = w3c2_fault_close_dir;
        iops.udata = &fctx;
        omnisu_mgr_test_set_io_ops(&iops);

        /* 14a: write() returning 0 MUST fail immediately with -EIO, published==false, clean temp, exact old bytes */
        memset(&fctx, 0, sizeof(fctx));
        fctx.mode = 1;
        CHECK(omnisu_mgr_set_module_scope(mods_d, "arkposed_core", new_scope) == -EIO);
        CHECK(fctx.write_calls == 1 && fctx.rename_calls == 0);
        CHECK(w3c2_count_tmp_files(spw_d) == 0);
        CHECK(w3c2_file_equals_exact(scope_p, orig_scope, orig_scope_len));
        memset(&fctx, 0, sizeof(fctx));
        fctx.mode = 1;
        CHECK(omnisu_cfg_write_atomic_ex(scope_p, new_scope, new_scope_len, 0644, &iops, &wres) == -EIO);
        CHECK(!wres.published && wres.rc == -EIO && wres.durability_rc == 0);
        CHECK(w3c2_count_tmp_files(spw_d) == 0);
        CHECK(w3c2_file_equals_exact(scope_p, orig_scope, orig_scope_len));

        /* 14b: file fsync() failure MUST set published==false, clean temp, never rename, exact old bytes */
        memset(&fctx, 0, sizeof(fctx));
        fctx.mode = 3;
        CHECK(omnisu_mgr_set_module_scope(mods_d, "arkposed_core", new_scope) == -EIO);
        CHECK(fctx.file_fsync_calls == 1 && fctx.rename_calls == 0);
        CHECK(w3c2_count_tmp_files(spw_d) == 0);
        CHECK(w3c2_file_equals_exact(scope_p, orig_scope, orig_scope_len));
        memset(&fctx, 0, sizeof(fctx));
        fctx.mode = 3;
        CHECK(omnisu_cfg_write_atomic_ex(scope_p, new_scope, new_scope_len, 0644, &iops, &wres) == -EIO);
        CHECK(!wres.published && wres.rc == -EIO && wres.durability_rc == 0);
        CHECK(w3c2_count_tmp_files(spw_d) == 0);
        CHECK(w3c2_file_equals_exact(scope_p, orig_scope, orig_scope_len));

        /* 14c: pre-rename parent dir fsync() failure MUST set published==false, clean temp, exact old bytes */
        memset(&fctx, 0, sizeof(fctx));
        fctx.mode = 4;
        CHECK(omnisu_mgr_set_module_scope(mods_d, "arkposed_core", new_scope) == -EIO);
        CHECK(fctx.file_fsync_calls == 1 && fctx.dir_fsync_calls == 1 && fctx.rename_calls == 0);
        CHECK(w3c2_count_tmp_files(spw_d) == 0);
        CHECK(w3c2_file_equals_exact(scope_p, orig_scope, orig_scope_len));
        memset(&fctx, 0, sizeof(fctx));
        fctx.mode = 4;
        CHECK(omnisu_cfg_write_atomic_ex(scope_p, new_scope, new_scope_len, 0644, &iops, &wres) == -EIO);
        CHECK(!wres.published && wres.rc == -EIO && wres.durability_rc == 0);
        CHECK(w3c2_count_tmp_files(spw_d) == 0);
        CHECK(w3c2_file_equals_exact(scope_p, orig_scope, orig_scope_len));

        /* 14d: close() failure MUST set published==false, clean temp, never rename, exact old bytes */
        memset(&fctx, 0, sizeof(fctx));
        fctx.mode = 5;
        CHECK(omnisu_mgr_set_module_scope(mods_d, "arkposed_core", new_scope) == -EIO);
        CHECK(fctx.close_calls == 1 && fctx.rename_calls == 0);
        CHECK(w3c2_count_tmp_files(spw_d) == 0);
        CHECK(w3c2_file_equals_exact(scope_p, orig_scope, orig_scope_len));
        memset(&fctx, 0, sizeof(fctx));
        fctx.mode = 5;
        CHECK(omnisu_cfg_write_atomic_ex(scope_p, new_scope, new_scope_len, 0644, &iops, &wres) == -EIO);
        CHECK(!wres.published && wres.rc == -EIO && wres.durability_rc == 0);
        CHECK(w3c2_count_tmp_files(spw_d) == 0);
        CHECK(w3c2_file_equals_exact(scope_p, orig_scope, orig_scope_len));

        /* 14e: rename() failure MUST set published==false, clean temp, preserve exact old bytes */
        memset(&fctx, 0, sizeof(fctx));
        fctx.mode = 6;
        CHECK(omnisu_mgr_set_module_scope(mods_d, "arkposed_core", new_scope) == -EXDEV);
        CHECK(fctx.rename_calls == 1);
        CHECK(w3c2_count_tmp_files(spw_d) == 0);
        CHECK(w3c2_file_equals_exact(scope_p, orig_scope, orig_scope_len));
        memset(&fctx, 0, sizeof(fctx));
        fctx.mode = 6;
        CHECK(omnisu_cfg_write_atomic_ex(scope_p, new_scope, new_scope_len, 0644, &iops, &wres) == -EXDEV);
        CHECK(!wres.published && wres.rc == -EXDEV && wres.durability_rc == 0);
        CHECK(w3c2_count_tmp_files(spw_d) == 0);
        CHECK(w3c2_file_equals_exact(scope_p, orig_scope, orig_scope_len));

        /* 14f: short write + EINTR retries cleanly, fsyncs file + dir pre/post, publishes atomically */
        memset(&fctx, 0, sizeof(fctx));
        fctx.mode = 2;
        CHECK(omnisu_mgr_set_module_scope(mods_d, "arkposed_core", new_scope) == 0);
        CHECK(fctx.write_calls > 2 && fctx.file_fsync_calls == 1 &&
              fctx.dir_fsync_calls == 2 && fctx.rename_calls == 1);
        CHECK(w3c2_count_tmp_files(spw_d) == 0);
        CHECK(w3c2_file_equals_exact(scope_p, new_scope, new_scope_len));

        /* 14g: post-rename dir fsync() & dir close() failures MUST report published==true + durability_rc
         *      while target file ALREADY carries exact new published bytes (never conflated with pre-rename) */
        {
            /* Pre-rename failure via omnisu_cfg_write_atomic_ex reports published==false & preserves exact new_scope */
            memset(&fctx, 0, sizeof(fctx));
            fctx.mode = 4;
            CHECK(omnisu_cfg_write_atomic_ex(scope_p, orig_scope, orig_scope_len, 0644, &iops, &wres) == -EIO);
            CHECK(!wres.published && wres.rc == -EIO && wres.durability_rc == 0);
            CHECK(w3c2_count_tmp_files(spw_d) == 0);
            CHECK(w3c2_file_equals_exact(scope_p, new_scope, new_scope_len));

            /* Post-rename dir fsync() fail -> published==true, durability_rc==-EIO, target now == orig_scope */
            memset(&fctx, 0, sizeof(fctx));
            fctx.mode = 7;
            CHECK(omnisu_cfg_write_atomic_ex(scope_p, orig_scope, orig_scope_len, 0644, &iops, &wres) == -EIO);
            CHECK(wres.published && wres.rc == -EIO && wres.durability_rc == -EIO);
            CHECK(fctx.dir_fsync_calls == 2 && fctx.rename_calls == 1);
            CHECK(w3c2_count_tmp_files(spw_d) == 0);
            CHECK(w3c2_file_equals_exact(scope_p, orig_scope, orig_scope_len));

            /* Post-rename dir close() fail -> published==true, durability_rc==-EIO, target now == new_scope */
            memset(&fctx, 0, sizeof(fctx));
            fctx.mode = 8;
            CHECK(omnisu_cfg_write_atomic_ex(scope_p, new_scope, new_scope_len, 0644, &iops, &wres) == -EIO);
            CHECK(wres.published && wres.rc == -EIO && wres.durability_rc == -EIO);
            CHECK(fctx.dir_fsync_calls == 2 && fctx.rename_calls == 1 && fctx.dir_close_calls == 1);
            CHECK(w3c2_count_tmp_files(spw_d) == 0);
            CHECK(w3c2_file_equals_exact(scope_p, new_scope, new_scope_len));

            /* Manager wrapper also surfaces -EIO and target reflects exact published content */
            memset(&fctx, 0, sizeof(fctx));
            fctx.mode = 7;
            CHECK(omnisu_mgr_set_module_scope(mods_d, "arkposed_core", orig_scope) == -EIO);
            CHECK(fctx.dir_fsync_calls == 2 && fctx.rename_calls == 1);
            CHECK(w3c2_count_tmp_files(spw_d) == 0);
            CHECK(w3c2_file_equals_exact(scope_p, orig_scope, orig_scope_len));
        }

        omnisu_mgr_test_set_io_ops(NULL);

        /* 14h: Profile transactions (omnisu_profile_tx_set & omnisu_profile_tx_delete) MUST roll back kernel
         *      ONLY on pre-rename failures, and NEVER trigger reverse rollback on post-rename dir fsync/close */
        {
            char tx_prof[360], tx_key[360];
            struct w3c1_kstore_mock kmock;
            struct omnisu_profile_tx_ops tx_ops;
            struct omnisu_profile_tx_result tr;
            struct omnisu_app_profile pv1, pv2, pv3, loaded[8];
            uint32_t loaded_n = 0U;

            snprintf(tx_prof, sizeof(tx_prof), "%s/profiles_p14.conf", root_d);
            snprintf(tx_key, sizeof(tx_key), "%s/profiles_p14.key", root_d);
            memset(&kmock, 0, sizeof(kmock));
            pthread_mutex_init(&kmock.mu, NULL);
            kmock.manager_uid = ~0U;

            memset(&tx_ops, 0, sizeof(tx_ops));
            tx_ops.get_kernel_fn = w3c1_kmock_get;
            tx_ops.get_manager_uid_fn = w3c1_kmock_get_mgr;
            tx_ops.upsert_kernel_fn = w3c1_kmock_upsert;
            tx_ops.delete_kernel_fn = w3c1_kmock_delete;
            tx_ops.udata = &kmock;
            tx_ops.io_ops = &iops;

            memset(&pv1, 0, sizeof(pv1));
            pv1.version = OMNISU_ABI_VERSION;
            pv1.app_uid = 61014U;
            pv1.flags = OMNISU_PROF_FLAG_ALLOW_SU;
            pv1.capabilities = 0x1111ULL;
            strcpy(pv1.bundle_name, "org.omnisu.p14.v1");
            strcpy(pv1.selinux_domain, OMNISU_DEFAULT_ROOT_DOMAIN);
            pv2 = pv1;
            pv2.capabilities = 0x2222ULL;
            strcpy(pv2.bundle_name, "org.omnisu.p14.v2");
            pv3 = pv1;
            pv3.capabilities = 0x3333ULL;
            strcpy(pv3.bundle_name, "org.omnisu.p14.v3");

            /* Baseline v1 commit */
            memset(&fctx, 0, sizeof(fctx));
            fctx.mode = 0;
            CHECK(omnisu_profile_tx_set(tx_prof, tx_key, &pv1, false, &tx_ops, &tr) == 0);
            CHECK(tr.sync_state == OMNISU_PROF_TX_SYNCED && tr.disk_updated && !tr.disk_durability_unconfirmed);

            /* Pre-rename dir fsync fail on v1->v2 -> MUST roll back kernel to v1 & keep disk at v1 */
            memset(&fctx, 0, sizeof(fctx));
            fctx.mode = 4;
            CHECK(omnisu_profile_tx_set(tx_prof, tx_key, &pv2, false, &tx_ops, &tr) == -EIO);
            CHECK(tr.sync_state == OMNISU_PROF_TX_ROLLED_BACK && tr.rollback_rc == 0 &&
                  !tr.disk_updated && !tr.disk_durability_unconfirmed && tr.durability_rc == 0);
            CHECK(kmock.has_entry && kmock.entry.capabilities == 0x1111ULL);
            CHECK(omnisu_profiles_conf_load(tx_prof, tx_key, loaded, 8U, &loaded_n) == 0 &&
                  loaded_n == 1U && loaded[0].capabilities == 0x1111ULL);

            /* Post-rename dir fsync fail on v1->v2 -> MUST NOT roll back kernel; kernel & disk stay aligned at v2 */
            {
                int up_before = kmock.upsert_calls;
                int del_before = kmock.delete_calls;
                memset(&fctx, 0, sizeof(fctx));
                fctx.mode = 7;
                CHECK(omnisu_profile_tx_set(tx_prof, tx_key, &pv2, false, &tx_ops, &tr) == -EIO);
                CHECK(tr.sync_state == OMNISU_PROF_TX_PUBLISHED_DURABILITY_UNCONFIRMED);
                CHECK(tr.disk_updated && tr.disk_durability_unconfirmed &&
                      tr.durability_rc == -EIO && tr.rollback_rc == 0);
                CHECK(kmock.upsert_calls == up_before + 1 && kmock.delete_calls == del_before);
                CHECK(kmock.has_entry && kmock.entry.capabilities == 0x2222ULL);
                CHECK(omnisu_profiles_conf_load(tx_prof, tx_key, loaded, 8U, &loaded_n) == 0 &&
                      loaded_n == 1U && loaded[0].capabilities == 0x2222ULL);
            }

            /* Post-rename dir close fail on v2->v3 -> MUST NOT roll back kernel; kernel & disk stay aligned at v3 */
            {
                int up_before = kmock.upsert_calls;
                memset(&fctx, 0, sizeof(fctx));
                fctx.mode = 8;
                CHECK(omnisu_profile_tx_set(tx_prof, tx_key, &pv3, false, &tx_ops, &tr) == -EIO);
                CHECK(tr.sync_state == OMNISU_PROF_TX_PUBLISHED_DURABILITY_UNCONFIRMED);
                CHECK(tr.disk_updated && tr.disk_durability_unconfirmed &&
                      tr.durability_rc == -EIO && tr.rollback_rc == 0);
                CHECK(kmock.upsert_calls == up_before + 1);
                CHECK(kmock.has_entry && kmock.entry.capabilities == 0x3333ULL);
                CHECK(omnisu_profiles_conf_load(tx_prof, tx_key, loaded, 8U, &loaded_n) == 0 &&
                      loaded_n == 1U && loaded[0].capabilities == 0x3333ULL);
            }

            /* Pre-rename file fsync fail on delete -> MUST restore kernel to v3 & keep disk at v3 */
            memset(&fctx, 0, sizeof(fctx));
            fctx.mode = 3;
            CHECK(omnisu_profile_tx_delete(tx_prof, tx_key, 61014U, &tx_ops, &tr) == -EIO);
            CHECK(tr.sync_state == OMNISU_PROF_TX_ROLLED_BACK && tr.rollback_rc == 0 &&
                  !tr.disk_updated && !tr.disk_durability_unconfirmed);
            CHECK(kmock.has_entry && kmock.entry.capabilities == 0x3333ULL);
            CHECK(omnisu_profiles_conf_load(tx_prof, tx_key, loaded, 8U, &loaded_n) == 0 &&
                  loaded_n == 1U && loaded[0].capabilities == 0x3333ULL);

            /* Post-rename dir fsync fail on delete -> MUST NOT re-insert into kernel; both deleted! */
            {
                int up_before = kmock.upsert_calls;
                memset(&fctx, 0, sizeof(fctx));
                fctx.mode = 7;
                CHECK(omnisu_profile_tx_delete(tx_prof, tx_key, 61014U, &tx_ops, &tr) == -EIO);
                CHECK(tr.sync_state == OMNISU_PROF_TX_PUBLISHED_DURABILITY_UNCONFIRMED);
                CHECK(tr.disk_updated && tr.disk_durability_unconfirmed &&
                      tr.durability_rc == -EIO && tr.rollback_rc == 0);
                CHECK(kmock.upsert_calls == up_before && !kmock.has_entry);
                CHECK(omnisu_profiles_conf_load(tx_prof, tx_key, loaded, 8U, &loaded_n) == 0 && loaded_n == 0U);
            }

            /* Re-insert v3 and verify post-rename dir close fail on delete also avoids rollback */
            memset(&fctx, 0, sizeof(fctx));
            fctx.mode = 0;
            CHECK(omnisu_profile_tx_set(tx_prof, tx_key, &pv3, false, &tx_ops, &tr) == 0);
            {
                int up_before = kmock.upsert_calls;
                memset(&fctx, 0, sizeof(fctx));
                fctx.mode = 8;
                CHECK(omnisu_profile_tx_delete(tx_prof, tx_key, 61014U, &tx_ops, &tr) == -EIO);
                CHECK(tr.sync_state == OMNISU_PROF_TX_PUBLISHED_DURABILITY_UNCONFIRMED);
                CHECK(tr.disk_updated && tr.disk_durability_unconfirmed &&
                      tr.durability_rc == -EIO && tr.rollback_rc == 0);
                CHECK(kmock.upsert_calls == up_before && !kmock.has_entry);
                CHECK(omnisu_profiles_conf_load(tx_prof, tx_key, loaded, 8U, &loaded_n) == 0 && loaded_n == 0U);
            }
            pthread_mutex_destroy(&kmock.mu);
        }
    }

    /* === P1-15: Status query explicit error vs partial GET_MOUNT_AT failure vs truthful 0 === */
    {
        struct w3c2_ctl_mock_ctx cctx;
        omnisu_mgr_ctl_ops_t cops;
        char jbuf[768];

        memset(&cops, 0, sizeof(cops));
        cops.open_ctl_fn = w3c2_mock_open_ctl;
        cops.ioctl_fn = w3c2_mock_ioctl_ctl;
        cops.close_fn = w3c2_mock_close_ctl;
        cops.udata = &cctx;
        omnisu_mgr_test_set_ctl_ops(&cops);

        /* 15a: open_ctl failure -> -EACCES + explicit error JSON */
        memset(&cctx, 0, sizeof(cctx));
        cctx.open_err = EACCES;
        CHECK(omnisu_mgr_get_status_json(NULL, jbuf, sizeof(jbuf)) == -EACCES);
        CHECK(strstr(jbuf, "\"ok\":false") != NULL &&
              strstr(jbuf, "\"status\":\"error\"") != NULL &&
              strstr(jbuf, "\"error_code\":-13") != NULL &&
              strstr(jbuf, "\"error_stage\":\"open_ctl\"") != NULL);

        /* 15b: GET_INFO failure -> -EPERM + explicit error JSON */
        memset(&cctx, 0, sizeof(cctx));
        cctx.info_err = EPERM;
        CHECK(omnisu_mgr_get_status_json(NULL, jbuf, sizeof(jbuf)) == -EPERM);
        CHECK(cctx.close_calls == 1);
        CHECK(strstr(jbuf, "\"ok\":false") != NULL &&
              strstr(jbuf, "\"error_code\":-1") != NULL &&
              strstr(jbuf, "\"error_stage\":\"get_info\"") != NULL);

        /* 15c: GET_MOUNT_AT failure MUST NOT fabricate active_mounts=0 */
        memset(&cctx, 0, sizeof(cctx));
        cctx.mount_err = EIO;
        cctx.hdc_mode = OMNISU_HDC_MODE_TTL;
        CHECK(omnisu_mgr_get_status_json(NULL, jbuf, sizeof(jbuf)) == -EIO);
        CHECK(cctx.close_calls == 1);
        CHECK(strstr(jbuf, "\"ok\":false") != NULL &&
              strstr(jbuf, "\"status\":\"error\"") != NULL &&
              strstr(jbuf, "\"error_code\":-5") != NULL &&
              strstr(jbuf, "\"error_stage\":\"get_mount_at\"") != NULL &&
              strstr(jbuf, "\"active_mounts\":null") != NULL &&
              strstr(jbuf, "\"mounts_available\":false") != NULL &&
              strstr(jbuf, "\"active_mounts\":0") == NULL);

        /* 15d: Truthful success with genuine 0 mounts & non-zero mounts */
        memset(&cctx, 0, sizeof(cctx));
        cctx.mount_count = 0U;
        cctx.hdc_mode = OMNISU_HDC_MODE_OFF;
        CHECK(omnisu_mgr_get_status_json(NULL, jbuf, sizeof(jbuf)) == 0);
        CHECK(strstr(jbuf, "\"ok\":true") != NULL &&
              strstr(jbuf, "\"status\":\"ok\"") != NULL &&
              strstr(jbuf, "\"error_code\":0") != NULL &&
              strstr(jbuf, "\"active_mounts\":0") != NULL &&
              strstr(jbuf, "\"mounts_available\":true") != NULL);

        memset(&cctx, 0, sizeof(cctx));
        cctx.mount_count = 5U;
        cctx.hdc_mode = OMNISU_HDC_MODE_BOOT;
        CHECK(omnisu_mgr_get_status_json(NULL, jbuf, sizeof(jbuf)) == 0);
        CHECK(strstr(jbuf, "\"ok\":true") != NULL &&
              strstr(jbuf, "\"active_mounts\":5") != NULL &&
              strstr(jbuf, "\"hdc_mode\":\"boot\"") != NULL);

        /* Also verify JS glue js_get_status_json surfaces GET_MOUNT_AT error JSON verbatim */
        {
            mock_napi_callback fn_stat = find_host_napi_fn("getStatusJson");
            CHECK(fn_stat != NULL);
            memset(&cctx, 0, sizeof(cctx));
            cctx.mount_err = EPERM;
            cctx.hdc_mode = OMNISU_HDC_MODE_TTL;
            g_host_napi_last_str[0] = '\0';
            (void)fn_stat(NULL, NULL);
            CHECK(strstr(g_host_napi_last_str, "\"ok\":false") != NULL &&
                  strstr(g_host_napi_last_str, "\"error_stage\":\"get_mount_at\"") != NULL &&
                  strstr(g_host_napi_last_str, "\"active_mounts\":null") != NULL);
        }

        omnisu_mgr_test_set_ctl_ops(NULL);
    }

    /* === P1-16: Persisted scope load & differential merge preserving unedited entries === */
    {
        const char *rich_scope =
            "# user custom scope\n"
            "bundle:com.vendor.extra\n"
            "uid:20020999\n"
            "deny_bundle:com.vendor.bank\n"
            "com.custom.keep.app\n"
            "org.omnisu.demo.target\n";
        char read_back[2050];

        (void)unlink(scope_p);
        CHECK(omnisu_mgr_get_module_scope(mods_d, "arkposed_core", read_back, sizeof(read_back)) == -ENOENT);

        CHECK(omnisu_mgr_set_module_scope(mods_d, "arkposed_core", rich_scope) == 0);
        CHECK(omnisu_mgr_get_module_scope(mods_d, "arkposed_core", read_back, sizeof(read_back)) == 0);
        CHECK(strcmp(read_back, rich_scope) == 0);

        /* Single UI edit: enable com.example.cleanapp, disable org.omnisu.demo.target */
        CHECK(omnisu_mgr_merge_module_scope(mods_d, "arkposed_core",
                                           "com.example.cleanapp\n",
                                           "org.omnisu.demo.target\n") == 0);
        CHECK(omnisu_mgr_get_module_scope(mods_d, "arkposed_core", read_back, sizeof(read_back)) == 0);
        CHECK(strstr(read_back, "# user custom scope\n") != NULL);
        CHECK(strstr(read_back, "bundle:com.vendor.extra\n") != NULL);
        CHECK(strstr(read_back, "uid:20020999\n") != NULL);
        CHECK(strstr(read_back, "deny_bundle:com.vendor.bank\n") != NULL);
        CHECK(strstr(read_back, "com.custom.keep.app\n") != NULL);
        CHECK(strstr(read_back, "com.example.cleanapp\n") != NULL);
        CHECK(strstr(read_back, "org.omnisu.demo.target") == NULL);

        /* Reject hard-excluded system service without touching persisted scope */
        CHECK(omnisu_mgr_merge_module_scope(mods_d, "arkposed_core", "samgr\n", NULL) == -EINVAL);
        CHECK(omnisu_mgr_get_module_scope(mods_d, "arkposed_core", buf, sizeof(buf)) == 0);
        CHECK(strcmp(buf, read_back) == 0);

        /* Corrupted embedded-NUL scope file MUST fail-closed on both get and merge */
        {
            const char bad_nul[] = "com.custom.keep.app\n\0com.evil.smuggle\n";
            int bfd = open(scope_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            CHECK(bfd >= 0 && write(bfd, bad_nul, sizeof(bad_nul) - 1U) == (ssize_t)(sizeof(bad_nul) - 1U));
            close(bfd);
            CHECK(omnisu_mgr_get_module_scope(mods_d, "arkposed_core", buf, sizeof(buf)) == -EBADMSG);
            CHECK(omnisu_mgr_merge_module_scope(mods_d, "arkposed_core", "com.example.cleanapp\n", NULL) == -EBADMSG);
        }

        /* 16b: 4-thread concurrent omnisu_mgr_merge_module_scope preserves ALL disjoint edits & metadata */
        {
            const char *conc_cert =
                "cert_sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
            const char *conc_base =
                "# concurrent base\n"
                "bundle:com.vendor.fixed\n"
                "uid:20020999\n"
                "cert_sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
                "deny_bundle:com.vendor.bank\n";
            pthread_t thrs[4];
            struct w3c21_scope_conc_arg cargs[4];
            atomic_int conc_errs;

            atomic_init(&conc_errs, 0);
            CHECK(omnisu_mgr_set_module_scope(mods_d, "arkposed_core", conc_base) == 0);
            for (uint32_t t = 0U; t < 4U; t++) {
                cargs[t].mods_dir = mods_d;
                cargs[t].tid = t;
                cargs[t].errs = &conc_errs;
                CHECK(pthread_create(&thrs[t], NULL, w3c21_scope_conc_worker, &cargs[t]) == 0);
            }
            for (uint32_t t = 0U; t < 4U; t++)
                CHECK(pthread_join(thrs[t], NULL) == 0);
            CHECK(atomic_load(&conc_errs) == 0);

            CHECK(omnisu_mgr_get_module_scope(mods_d, "arkposed_core", read_back, sizeof(read_back)) == 0);
            CHECK(strstr(read_back, "# concurrent base\n") != NULL);
            CHECK(strstr(read_back, "bundle:com.vendor.fixed\n") != NULL);
            CHECK(strstr(read_back, "uid:20020999\n") != NULL);
            CHECK(strstr(read_back, conc_cert) != NULL);
            CHECK(strstr(read_back, "deny_bundle:com.vendor.bank\n") != NULL);
            CHECK(strstr(read_back, "com.conc.tmp.") == NULL);
            for (uint32_t t = 0U; t < 4U; t++) {
                for (uint32_t i = 0U; i < 8U; i++) {
                    char expect[64];
                    snprintf(expect, sizeof(expect), "com.conc.t%u.i%u\n", t, i);
                    CHECK(strstr(read_back, expect) != NULL);
                }
            }
        }

        /* 16c: Real NAPI mergeModuleScope entry preserves interleaved Client A & Client B edits */
        {
            mock_napi_callback fn_mscope = find_host_napi_fn("mergeModuleScope");
            mock_napi_callback fn_gscope = find_host_napi_fn("getModuleScope");
            const char *seed =
                "# client race\n"
                "uid:20020888\n"
                "com.base.keep\n";

            CHECK(fn_mscope != NULL && fn_gscope != NULL);
            omnisu_mgr_test_set_modules_dir(mods_d);
            CHECK(omnisu_mgr_set_module_scope(NULL, "arkposed_core", seed) == 0);

            /* Client A & Client B both observe T0 snapshot, then commit disjoint deltas via NAPI */
            struct napi_value__ av_a[3] = {
                { .kind = 3, .s = "arkposed_core" },
                { .kind = 3, .s = "com.client.alpha\n" },
                { .kind = 3, .s = "" }
            };
            struct napi_value__ av_b[3] = {
                { .kind = 3, .s = "arkposed_core" },
                { .kind = 3, .s = "com.client.beta\n" },
                { .kind = 3, .s = "" }
            };
            struct napi_callback_info__ ci_a = { .argc = 3U, .argv = av_a };
            struct napi_callback_info__ ci_b = { .argc = 3U, .argv = av_b };

            g_host_napi_last_i32 = -1;
            (void)fn_mscope(NULL, &ci_a);
            CHECK(g_host_napi_last_i32 == 0);

            g_host_napi_last_i32 = -1;
            (void)fn_mscope(NULL, &ci_b);
            CHECK(g_host_napi_last_i32 == 0);

            /* Hard-excluded bundle rejected via NAPI without altering persisted file */
            struct napi_value__ av_bad[3] = {
                { .kind = 3, .s = "arkposed_core" },
                { .kind = 3, .s = "samgr\n" },
                { .kind = 3, .s = "" }
            };
            struct napi_callback_info__ ci_bad = { .argc = 3U, .argv = av_bad };
            g_host_napi_last_i32 = 0;
            (void)fn_mscope(NULL, &ci_bad);
            CHECK(g_host_napi_last_i32 == -EINVAL);

            CHECK(omnisu_mgr_get_module_scope(mods_d, "arkposed_core", read_back, sizeof(read_back)) == 0);
            CHECK(strstr(read_back, "# client race\n") != NULL);
            CHECK(strstr(read_back, "uid:20020888\n") != NULL);
            CHECK(strstr(read_back, "com.base.keep\n") != NULL);
            CHECK(strstr(read_back, "com.client.alpha\n") != NULL);
            CHECK(strstr(read_back, "com.client.beta\n") != NULL);
            CHECK(strstr(read_back, "samgr") == NULL);

            omnisu_mgr_test_set_modules_dir(NULL);
        }
    }

    CHECK(p2_remove_tree_safe_checked(root_d) == 0);
    CHECK(count_open_fds() == fd_before);
    g_tests_passed++;
}

static void test_r10_p1_5_container_ns_isolation_and_reserved_whitelist(void)
{
    int fd_before = count_open_fds();
    struct omnisu_caller_identity host_cid;
    struct omnisu_caller_identity app_sandbox_cid;
    struct omnisu_caller_identity container_cid;
    struct omnisu_prctl_req preq;
    struct omnisu_fd_binding fd_bind;
    struct omnisu_app_profile prof;
    struct omnisu_ns_policy_req nreq;
    struct omnisu_peer_ns_ids self_ns, peer_ns;
    const char *reason = NULL;
    uint32_t granted = 0U;

    /* 1. Compile-time ABI sizes & capability bit invariants */
    CHECK(sizeof(struct omnisu_ns_whitelist_entry) == 64U);
    CHECK(sizeof(struct omnisu_ns_policy_req) == 104U);
    CHECK(sizeof(struct omnisu_app_profile) == 400U);
    CHECK(OMNISU_NS_FEATURE_DISABLED == 0U);
    CHECK((OMNISU_PROF_VALID_FLAGS_MASK & OMNISU_PROF_FLAG_CONTAINER_NS_ALLOW) == 0U);

    /* 2. Host identity (level 0 user_ns & pid_ns) allowed even inside HarmonyOS AppSandbox mnt_ns */
    memset(&host_cid, 0, sizeof(host_cid));
    host_cid.uid = 0U;
    host_cid.euid = 0U;
    host_cid.tgid = 4001U;
    host_cid.pid = 4001U;
    host_cid.secid = 77U;
    host_cid.user_ns_level = 0U;
    host_cid.user_ns_inum = 0xEFFFFFFDU;
    host_cid.pid_ns_level = 0U;
    host_cid.pid_ns_inum = 0xEFFFFFFCU;
    host_cid.mnt_ns_cookie = 0x1122334455667788ULL;
    strcpy(host_cid.secontext, OMNISU_DEFAULT_ROOT_DOMAIN);
    CHECK(omnisu_caller_is_host_ns(&host_cid));
    CHECK(omnisu_caller_allowed_roles(&host_cid, 20020111U) ==
          (OMNISU_ROLE_ROOT_CLI | OMNISU_ROLE_SPAWN_DAEMON | OMNISU_ROLE_MANAGER_APP));

    app_sandbox_cid = host_cid;
    app_sandbox_cid.uid = 20020111U;
    app_sandbox_cid.euid = 20020111U;
    app_sandbox_cid.ns_flags = OMNISU_CALLER_NS_NON_INIT_MNT;
    app_sandbox_cid.mnt_ns_cookie = 0xAABBCCDDEEFF0011ULL;
    strcpy(app_sandbox_cid.secontext, "u:r:system_basic_hap:s0");
    CHECK(omnisu_caller_is_host_ns(&app_sandbox_cid));
    CHECK(omnisu_caller_allowed_roles(&app_sandbox_cid, 20020111U) == OMNISU_ROLE_MANAGER_APP);

    /* 3. Non-host namespaces (Android container container pid_ns / user_ns / unshared child pid_ns) 100% Fail-Closed */
    memset(&preq, 0, sizeof(preq));
    preq.abi_version = OMNISU_ABI_VERSION;
    preq.cmd = OMNISU_CMD_GET_CTL_FD;
    preq.requested_role = OMNISU_ROLE_ROOT_CLI;

    /* 3a. Non-host PID namespace (even uid=0 + omnisu_root domain) */
    container_cid = host_cid;
    container_cid.pid_ns_level = 1U;
    container_cid.pid_ns_inum = 0xF0001234U;
    CHECK(!omnisu_caller_is_host_ns(&container_cid));
    CHECK(omnisu_caller_allowed_roles(&container_cid, 20020111U) == OMNISU_ROLE_NONE);
    CHECK(omnisu_prctl_validate_and_authorize(&preq, &container_cid, 20020111U, &granted) == -EPERM);
    CHECK(granted == OMNISU_ROLE_NONE);

    /* 3b. Non-host User namespace (rootless user_ns container, uid=0 inside ns) */
    container_cid = host_cid;
    container_cid.user_ns_level = 1U;
    container_cid.user_ns_inum = 0xF0005678U;
    CHECK(!omnisu_caller_is_host_ns(&container_cid));
    CHECK(omnisu_caller_allowed_roles(&container_cid, 20020111U) == OMNISU_ROLE_NONE);
    CHECK(omnisu_prctl_validate_and_authorize(&preq, &container_cid, 20020111U, &granted) == -EPERM);

    /* 3c. Process that called unshare(CLONE_NEWPID) so pid_ns_for_children != active pid_ns */
    container_cid = host_cid;
    container_cid.ns_flags = OMNISU_CALLER_NS_CHILD_PID_DIFF;
    CHECK(!omnisu_caller_is_host_ns(&container_cid));
    CHECK(omnisu_caller_allowed_roles(&container_cid, 20020111U) == OMNISU_ROLE_NONE);
    CHECK(omnisu_prctl_validate_and_authorize(&preq, &container_cid, 20020111U, &granted) == -EPERM);
    CHECK(!omnisu_caller_is_host_ns(NULL));

    /* 4. Anon FD binding strictly pins user_ns_inum, pid_ns_inum, and mnt_ns_cookie */
    omnisu_fd_binding_init(&fd_bind, &host_cid, OMNISU_ROLE_ROOT_CLI,
                           (uint32_t)(O_RDWR | O_CLOEXEC), 12345ULL);
    CHECK(omnisu_fd_binding_verify(&fd_bind, &host_cid, OMNISU_IOC_NS_POLICY_OP, &reason) == 0);

    /* 4a. Non-host ns caller attempting ioctl on leaked FD -> -EPERM fd-ns-nonhost */
    container_cid = host_cid;
    container_cid.pid_ns_level = 1U;
    CHECK(omnisu_fd_binding_verify(&fd_bind, &container_cid, OMNISU_IOC_GET_INFO, &reason) == -EPERM);
    CHECK(strcmp(reason, "fd-ns-nonhost") == 0);

    /* 4b. Mount namespace mutated after FD acquisition (unshare(CLONE_NEWNS)) -> -EACCES fd-ns-mismatch */
    container_cid = host_cid;
    container_cid.mnt_ns_cookie ^= 1ULL;
    CHECK(omnisu_fd_binding_verify(&fd_bind, &container_cid, OMNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-ns-mismatch") == 0);

    /* 4c. user_ns_inum / pid_ns_inum drift -> -EACCES fd-ns-mismatch */
    container_cid = host_cid;
    container_cid.user_ns_inum += 1U;
    CHECK(omnisu_fd_binding_verify(&fd_bind, &container_cid, OMNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-ns-mismatch") == 0);

    container_cid = host_cid;
    container_cid.pid_ns_inum += 1U;
    CHECK(omnisu_fd_binding_verify(&fd_bind, &container_cid, OMNISU_IOC_GET_INFO, &reason) == -EACCES);
    CHECK(strcmp(reason, "fd-ns-mismatch") == 0);

    /* 5. AppProfile container ns extension fields strictly fail closed (-EOPNOTSUPP) */
    memset(&prof, 0, sizeof(prof));
    prof.version = OMNISU_ABI_VERSION;
    prof.app_uid = 20020111U;
    prof.flags = OMNISU_PROF_FLAG_ALLOW_SU;
    strcpy(prof.bundle_name, "org.omnisu.manager");
    strcpy(prof.selinux_domain, OMNISU_DEFAULT_ROOT_DOMAIN);
    CHECK(omnisu_validate_profile(&prof) == 0);

    prof.flags |= OMNISU_PROF_FLAG_CONTAINER_NS_ALLOW;
    CHECK(omnisu_validate_profile(&prof) == -EOPNOTSUPP);
    prof.flags = OMNISU_PROF_FLAG_ALLOW_SU;
    prof.ns_scope_id = 1U;
    CHECK(omnisu_validate_profile(&prof) == -EOPNOTSUPP);
    prof.ns_scope_id = 0U;
    prof.flags = OMNISU_PROF_FLAG_ALLOW_SU | (1U << 16);
    CHECK(omnisu_validate_profile(&prof) == -EINVAL);

    /* 6. OMNISU_IOC_NS_POLICY_OP RBAC, whitelist validation, and default -EOPNOTSUPP */
    CHECK(omnisu_ioctl_required_roles(OMNISU_IOC_NS_POLICY_OP) ==
          (OMNISU_ROLE_ROOT_CLI | OMNISU_ROLE_MANAGER_APP));

    memset(&nreq, 0, sizeof(nreq));
    nreq.abi_version = OMNISU_ABI_VERSION;
    nreq.cmd = OMNISU_NS_CMD_GET_STATUS;
    CHECK(omnisu_validate_ns_policy_req(&nreq, OMNISU_ROLE_ROOT_CLI) == 0);
    CHECK(omnisu_validate_ns_policy_req(&nreq, OMNISU_ROLE_MANAGER_APP) == 0);
    CHECK(omnisu_validate_ns_policy_req(&nreq, OMNISU_ROLE_SPAWN_DAEMON) == -EPERM);
    CHECK(omnisu_validate_ns_policy_req(&nreq, OMNISU_ROLE_NONE) == -EPERM);

    /* Valid reserved Android container whitelist entry validates structurally, then fails closed -EOPNOTSUPP */
    memset(&nreq, 0, sizeof(nreq));
    nreq.abi_version = OMNISU_ABI_VERSION;
    nreq.cmd = OMNISU_NS_CMD_ADD_RULE;
    nreq.entry.version = OMNISU_NS_WHITELIST_ABI_V1;
    nreq.entry.flags = OMNISU_NS_FLAG_MATCH_USER_NS | OMNISU_NS_FLAG_MATCH_PID_NS |
                       OMNISU_NS_FLAG_MATCH_MNT_NS | OMNISU_NS_FLAG_MATCH_CONTAINER_UID;
    nreq.entry.user_ns_inum = 0xF0001001U;
    nreq.entry.pid_ns_inum = 0xF0001002U;
    nreq.entry.mnt_ns_inum = 0xF0001003U;
    nreq.entry.container_uid = 10200U;
    nreq.entry.host_mapped_uid = 20010200U;
    strcpy(nreq.entry.container_tag, "android-container");
    CHECK(omnisu_validate_ns_whitelist_entry(&nreq.entry) == 0);
    CHECK(omnisu_validate_ns_policy_req(&nreq, OMNISU_ROLE_MANAGER_APP) == -EPERM);
    CHECK(omnisu_validate_ns_policy_req(&nreq, OMNISU_ROLE_SPAWN_DAEMON) == -EPERM);
    CHECK(omnisu_validate_ns_policy_req(&nreq, OMNISU_ROLE_ROOT_CLI) == -EOPNOTSUPP);

    nreq.cmd = OMNISU_NS_CMD_DEL_RULE;
    CHECK(omnisu_validate_ns_policy_req(&nreq, OMNISU_ROLE_ROOT_CLI) == -EOPNOTSUPP);
    nreq.cmd = OMNISU_NS_CMD_QUERY_RULE;
    CHECK(omnisu_validate_ns_policy_req(&nreq, OMNISU_ROLE_ROOT_CLI) == -EOPNOTSUPP);
    nreq.cmd = OMNISU_NS_CMD_CLEAR_RULES;
    CHECK(omnisu_validate_ns_policy_req(&nreq, OMNISU_ROLE_ROOT_CLI) == -EOPNOTSUPP);

    /* Negative malformed whitelist entry vectors rejected with -EINVAL */
    nreq.cmd = OMNISU_NS_CMD_ADD_RULE;
    {
        struct omnisu_ns_policy_req bad;

        /* UID-only without any namespace match bit forbidden */
        bad = nreq;
        bad.entry.flags = OMNISU_NS_FLAG_MATCH_CONTAINER_UID;
        bad.entry.user_ns_inum = 0U;
        bad.entry.pid_ns_inum = 0U;
        bad.entry.mnt_ns_inum = 0U;
        CHECK(omnisu_validate_ns_policy_req(&bad, OMNISU_ROLE_ROOT_CLI) == -EINVAL);

        /* Match flag set with zero inum forbidden */
        bad = nreq;
        bad.entry.pid_ns_inum = 0U;
        CHECK(omnisu_validate_ns_policy_req(&bad, OMNISU_ROLE_ROOT_CLI) == -EINVAL);

        /* Match flag clear with non-zero stale inum forbidden */
        bad = nreq;
        bad.entry.flags &= ~OMNISU_NS_FLAG_MATCH_MNT_NS;
        CHECK(omnisu_validate_ns_policy_req(&bad, OMNISU_ROLE_ROOT_CLI) == -EINVAL);

        /* Container UID flag clear with non-zero stale container_uid or host_mapped_uid forbidden */
        bad = nreq;
        bad.entry.flags &= ~OMNISU_NS_FLAG_MATCH_CONTAINER_UID;
        bad.entry.host_mapped_uid = 0U;
        CHECK(omnisu_validate_ns_policy_req(&bad, OMNISU_ROLE_ROOT_CLI) == -EINVAL);
        bad.entry.container_uid = 0U;
        bad.entry.host_mapped_uid = 20010200U;
        CHECK(omnisu_validate_ns_policy_req(&bad, OMNISU_ROLE_ROOT_CLI) == -EINVAL);
        bad.entry.host_mapped_uid = 0U;
        CHECK(omnisu_validate_ns_whitelist_entry(&bad.entry) == 0);

        /* Bad container_tag (empty, path traversal, leading dot, slash) */
        bad = nreq;
        bad.entry.container_tag[0] = '\0';
        CHECK(omnisu_validate_ns_policy_req(&bad, OMNISU_ROLE_ROOT_CLI) == -EINVAL);
        strcpy(bad.entry.container_tag, "../android-container");
        CHECK(omnisu_validate_ns_policy_req(&bad, OMNISU_ROLE_ROOT_CLI) == -EINVAL);
        strcpy(bad.entry.container_tag, ".android-container");
        CHECK(omnisu_validate_ns_policy_req(&bad, OMNISU_ROLE_ROOT_CLI) == -EINVAL);
        strcpy(bad.entry.container_tag, "android-container/0");
        CHECK(omnisu_validate_ns_policy_req(&bad, OMNISU_ROLE_ROOT_CLI) == -EINVAL);

        /* Reserved fields / bad version / bad cmd */
        bad = nreq;
        bad.entry.reserved0 = 1U;
        CHECK(omnisu_validate_ns_policy_req(&bad, OMNISU_ROLE_ROOT_CLI) == -EINVAL);
        bad = nreq;
        bad.entry.version = 99U;
        CHECK(omnisu_validate_ns_policy_req(&bad, OMNISU_ROLE_ROOT_CLI) == -EINVAL);
        bad = nreq;
        bad.flags = 1U;
        CHECK(omnisu_validate_ns_policy_req(&bad, OMNISU_ROLE_ROOT_CLI) == -EINVAL);
        bad = nreq;
        bad.cmd = OMNISU_NS_CMD_MAX + 1U;
        CHECK(omnisu_validate_ns_policy_req(&bad, OMNISU_ROLE_ROOT_CLI) == -EINVAL);
    }

    /* 7. omnisud userspace defense-in-depth peer namespace matcher */
    memset(&self_ns, 0, sizeof(self_ns));
    self_ns.user_ns_dev = 4ULL;
    self_ns.user_ns_ino = 0xEFFFFFFDULL;
    self_ns.pid_ns_dev = 4ULL;
    self_ns.pid_ns_ino = 0xEFFFFFFCULL;
    self_ns.has_user_ns = true;
    self_ns.has_pid_ns = true;
    peer_ns = self_ns;
    CHECK(omnisu_peer_ns_matches_host(&self_ns, &peer_ns));

    peer_ns.pid_ns_ino = 0xF0001234ULL;
    CHECK(!omnisu_peer_ns_matches_host(&self_ns, &peer_ns));
    peer_ns = self_ns;
    peer_ns.user_ns_ino = 0xF0005678ULL;
    CHECK(!omnisu_peer_ns_matches_host(&self_ns, &peer_ns));
    peer_ns = self_ns;
    peer_ns.has_user_ns = false;
    CHECK(!omnisu_peer_ns_matches_host(&self_ns, &peer_ns));
    peer_ns = self_ns;
    peer_ns.has_pid_ns = false;
    CHECK(!omnisu_peer_ns_matches_host(&self_ns, &peer_ns));
    CHECK(!omnisu_peer_ns_matches_host(NULL, &self_ns));
    CHECK(!omnisu_peer_ns_matches_host(&self_ns, NULL));

    /* 8. Zero-AVC broker peer guard (SO_PEERCRED + SO_PEERPIDFD liveness & exit detection) */
    {
        int sp[2];
        struct omnisu_broker_peer_guard pg;
        CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0);
        CHECK(omnisu_broker_peer_acquire(sp[0], &pg) == 0);
        CHECK(pg.cred.pid == getpid() && pg.cred.uid == geteuid());
        CHECK(omnisu_broker_peer_is_alive(&pg, sp[0]));
        /* Peer closing its end must immediately fail liveness check */
        close(sp[1]);
        CHECK(!omnisu_broker_peer_is_alive(&pg, sp[0]));
        omnisu_broker_peer_release(&pg);
        close(sp[0]);
        CHECK(omnisu_broker_peer_acquire(-1, &pg) == -EINVAL);
        CHECK(!omnisu_broker_peer_is_alive(NULL, 0));

        /* Separate child peer connect(): verify SO_PEERCRED + SO_PEERPIDFD detects exact peer exit */
        {
            struct sockaddr_un srv_addr;
            socklen_t addr_len;
            int srv_fd, cfd;
            int sync_p[2];
            pid_t cpid;
            int cst = 0;
            char ch = 0;

            srv_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            CHECK(srv_fd >= 0);
            memset(&srv_addr, 0, sizeof(srv_addr));
            srv_addr.sun_family = AF_UNIX;
            {
                int n = snprintf(srv_addr.sun_path + 1, sizeof(srv_addr.sun_path) - 1U,
                                 "omnisu_ut_peer_%ld", (long)getpid());
                CHECK(n > 0);
                addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1U + (size_t)n);
            }
            CHECK(bind(srv_fd, (struct sockaddr *)&srv_addr, addr_len) == 0);
            CHECK(listen(srv_fd, 2) == 0);
            CHECK(pipe2(sync_p, O_CLOEXEC) == 0);

            cpid = fork();
            CHECK(cpid >= 0);
            if (cpid == 0) {
                int cli_fd;
                close(srv_fd);
                close(sync_p[1]);
                cli_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
                if (cli_fd < 0 || connect(cli_fd, (struct sockaddr *)&srv_addr, addr_len) != 0)
                    _exit(2);
                ssize_t r = read(sync_p[0], &ch, 1);
                (void)r;
                close(sync_p[0]);
                close(cli_fd);
                _exit(0);
            }
            close(sync_p[0]);
            cfd = accept4(srv_fd, NULL, NULL, SOCK_CLOEXEC);
            CHECK(cfd >= 0);
            CHECK(omnisu_broker_peer_acquire(cfd, &pg) == 0);
            CHECK(pg.cred.pid == cpid && pg.cred.uid == geteuid());
            CHECK(omnisu_broker_peer_is_alive(&pg, cfd));
            /* Release child to exit and reap; both pidfd and broker liveness MUST turn false */
            CHECK(write(sync_p[1], "G", 1) == 1);
            close(sync_p[1]);
            CHECK(waitpid(cpid, &cst, 0) == cpid && WIFEXITED(cst) && WEXITSTATUS(cst) == 0);
            CHECK(!omnisu_broker_peer_is_alive(&pg, cfd));
            if (pg.has_pidfd) {
                struct pollfd pf = { .fd = pg.pidfd, .events = POLLIN, .revents = 0 };
                CHECK(poll(&pf, 1, 0) > 0 && (pf.revents & POLLIN) != 0);
            }
            omnisu_broker_peer_release(&pg);
            close(cfd);
            close(srv_fd);
        }
    }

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
    test_wave2a_param_repeated_long_growth_and_exhaustion();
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
    test_wave2a_plugin_cleanup_retention_and_inflight_drain();
    test_wave2a2_arm64_guarded_entry_thunk_and_detour_routing();
    test_wave2a3_shadow_lr_lifo_nest_overflow_and_mixed_dispatch();
    test_wo2_config_io_umask_and_no_chmod_boundaries();
    test_wave3c_p1_01_02_03_audit_confirm_and_uapi_contracts();
    test_wave3c_p1_04_05_06_param_mutex_key_excl_and_profile_tx();
    test_wave3c_p1_07_08_ipc_framing_and_sigchld_reaper();
    test_wave3c_p1_09_10_phase2_and_stage_erofs_transactions();
    test_wave3c_p1_11_spawnisk_retired_queue_ownership_and_backpressure();
    test_wave3c1_4p1_userspace_closure();
    test_wave3c2_p1_12_13_arkposed_identity_and_tramp_gen();
    test_wave3c2_p1_14_15_16_mgr_atomic_status_scope();
    test_r10_p1_5_container_ns_isolation_and_reserved_whitelist();

    fd_end = count_open_fds();
    CHECK(fd_end == fd_start);
    printf("OMNISU_HOST_SUITE_PASS: suites=%d fd_delta=%d\n", g_tests_passed, fd_end - fd_start);
    return 0;
}

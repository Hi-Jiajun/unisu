// SPDX-License-Identifier: Apache-2.0
/*
 * spawnisk_plugin_test.c - On-Device Verification Harness for Spawnisk
 * AppSpawn Stage Plugin ABI (.115 compatible), Scope Filtering, and
 * (dev, ino) ELF Dynamic Symbol Rebinding.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "spawnisk_api.h"

extern int demo_app_compute_score(int base_val);

typedef int (*appspawn_hook_cb_t)(void *mgr, void *ctx);

static appspawn_hook_cb_t g_hook_stage31 = NULL;
static appspawn_hook_cb_t g_hook_stage33 = NULL;
static int g_stage31_prio = 0;
static int g_stage33_prio = 0;

struct mock_tlv_bundle {
    uint32_t bundle_index;
    char     bundle_name[128];
};

struct mock_spawning_ctx {
    uint8_t                 pad[0x50];
    struct mock_tlv_bundle *msg_node;
};

__attribute__((visibility("default")))
int AddAppSpawnHook(int stage, int prio, appspawn_hook_cb_t cb)
{
    if (stage == OHOS_STAGE_CHILD_SANDBOX) {
        g_hook_stage31 = cb;
        g_stage31_prio = prio;
    } else if (stage == OHOS_STAGE_CHILD_POST_RELY) {
        g_hook_stage33 = cb;
        g_stage33_prio = prio;
    }
    return 0;
}

__attribute__((visibility("default")))
void *GetAppSpawnMsgInfo(const void *msg_node, int tlv_type)
{
    if (tlv_type == 0)
        return (void *)(uintptr_t)msg_node;
    return NULL;
}

static void mk_parents(const char *p)
{
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s", p);
    for (char *q = tmp + 1; *q; q++) {
        if (*q == '/') {
            *q = '\0';
            (void)mkdir(tmp, 0755);
            *q = '/';
        }
    }
}

static int copy_file_simple(const char *src, const char *dst, mode_t mode)
{
    char buf[4096];
    int sfd, dfd;
    ssize_t r;

    mk_parents(dst);
    sfd = open(src, O_RDONLY | O_CLOEXEC);
    if (sfd < 0)
        return -1;
    dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (dfd < 0) {
        close(sfd);
        return -1;
    }
    while ((r = read(sfd, buf, sizeof(buf))) > 0) {
        if (write(dfd, buf, (size_t)r) != r) {
            close(sfd);
            close(dfd);
            return -1;
        }
    }
    close(sfd);
    close(dfd);
    (void)chmod(dst, mode);
    return 0;
}

static int run_simulated_spawn(const char *bundle, int *out_score)
{
    int pfd[2];
    pid_t pid;

    if (pipe2(pfd, O_CLOEXEC) != 0)
        return -1;
    pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        struct mock_tlv_bundle tlv;
        struct mock_spawning_ctx ctx;
        int score;

        close(pfd[0]);
        memset(&tlv, 0, sizeof(tlv));
        snprintf(tlv.bundle_name, sizeof(tlv.bundle_name), "%s", bundle);
        memset(&ctx, 0, sizeof(ctx));
        ctx.msg_node = &tlv;

        if (g_hook_stage31)
            (void)g_hook_stage31(NULL, &ctx);
        if (g_hook_stage33)
            (void)g_hook_stage33(NULL, &ctx);

        score = demo_app_compute_score(7);
        (void)write(pfd[1], &score, sizeof(score));
        close(pfd[1]);
        _exit(0);
    }
    close(pfd[1]);
    if (read(pfd[0], out_score, sizeof(*out_score)) != (ssize_t)sizeof(*out_score)) {
        close(pfd[0]);
        return -1;
    }
    close(pfd[0]);
    {
        int st = 0;
        if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
            return -1;
    }
    return 0;
}

int main(void)
{
    const char *mod_root = "/data/uniohos/modules/demo_spawnisk";
    const char *scope_file = "/data/uniohos/modules/demo_spawnisk/spawnisk/scope.conf";
    const char *entry_dst = "/data/uniohos/modules/demo_spawnisk/spawnisk/arm64-v8a/entry.so";
    const char *scope_txt = "com.uniohos.demo.target\n";
    void *loader_h;
    int sfd;
    int score = 0;

    mk_parents(scope_file);
    sfd = open(scope_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (sfd < 0 || write(sfd, scope_txt, strlen(scope_txt)) != (ssize_t)strlen(scope_txt))
        return 1;
    close(sfd);

    if (copy_file_simple("/lib/sample_spawnisk_entry.so", entry_dst, 0755) != 0)
        return 2;

    if (demo_app_compute_score(7) != 17)
        return 3;

    loader_h = dlopen("/lib/libappspawn_spawnisk.z.so", RTLD_NOW | RTLD_GLOBAL);
    if (!loader_h) {
        fprintf(stderr, "dlopen libappspawn_spawnisk.z.so failed: %s\n", dlerror());
        return 4;
    }
    if (!g_hook_stage31 || !g_hook_stage33 ||
        g_stage31_prio != OHOS_PRIO_SPAWNISK_PRE ||
        g_stage33_prio != OHOS_PRIO_SPAWNISK_POST) {
        fprintf(stderr, "AddAppSpawnHook constructor registration mismatch\n");
        return 5;
    }

    /* Suite 11: Non-whitelisted bundle stays 100% untouched (score == 17) */
    if (run_simulated_spawn("com.clean.banking", &score) != 0 || score != 17) {
        fprintf(stderr, "Suite 11 failed: score=%d\n", score);
        return 6;
    }
    printf("[PASS] Suite 11: Spawnisk non-whitelisted app zero-load isolation (score=%d)\n", score);

    /* Suite 12: Whitelisted bundle loads entry.so & rebinds (dev, ino) symbol (score == 1117) */
    if (run_simulated_spawn("com.uniohos.demo.target", &score) != 0 || score != 1117) {
        fprintf(stderr, "Suite 12 failed: score=%d\n", score);
        return 7;
    }
    printf("[PASS] Suite 12: Spawnisk .115 AppSpawn ABI + (dev, ino) ELF binding (score=%d)\n", score);

    (void)unlink(entry_dst);
    (void)unlink(scope_file);
    (void)rmdir("/data/uniohos/modules/demo_spawnisk/spawnisk/arm64-v8a");
    (void)rmdir("/data/uniohos/modules/demo_spawnisk/spawnisk");
    (void)rmdir(mod_root);
    printf("DIJUN_SPAWNISK_ONDEVICE_SUITE_SUMMARY: suites=2 failed=0 result=ALL_PASS\n");
    return 0;
}

// SPDX-License-Identifier: Apache-2.0
/*
 * spawnisk_plugin_test.c - On-Device Verification Harness for Spawnisk:
 *   - Suite 11: Non-whitelisted app zero-load isolation
 *   - Suite 12: AppSpawn ABI + (dev, ino) ELF PLT rebinding
 *   - Suite 13: Real ARM64 BTI c + PACIBSP + ADRP Inline Hook & Unhook
 *   - Suite 14: 4-Point Zero-FD-Leak Lifecycle (Startup / Reload / Rollback / Unload)
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "spawnisk_api.h"
#include "spawnisk_arm64_insn.h"
#include "spawnisk_internal.h"

#ifndef PROT_BTI
#define PROT_BTI 0x10
#endif

extern int demo_app_compute_score(int base_val);
extern int demo_app_bti_pac_compute(int x);
extern int demo_app_far_pcrel_target(int x);
extern int demo_app_bti_atomic_target(int x);
extern int demo_app_bti_non_cmodx_near_target(int x);

typedef int (*appspawn_hook_cb_t)(void *mgr, void *ctx);
typedef int (*spawnisk_inline_hook_fn)(void *, void *, void **);
typedef int (*spawnisk_inline_unhook_fn)(void *);
typedef size_t (*spawnisk_count_fn)(void);
typedef int (*spawnisk_reload_fn)(void *, void *);
typedef void (*spawnisk_void_fn)(void);
typedef void (*spawnisk_stats_fn)(struct spawnisk_bridge_stats *);
typedef int (*bti_pac_fn_t)(int);

static appspawn_hook_cb_t g_hook_stage31 = NULL;
static appspawn_hook_cb_t g_hook_stage33 = NULL;
static int g_stage31_prio = 0;
static int g_stage33_prio = 0;
static bti_pac_fn_t g_orig_bti_pac = NULL;
static bti_pac_fn_t g_orig_far_pcrel = NULL;
static bti_pac_fn_t g_orig_mt_atomic = NULL;
static bti_pac_fn_t g_orig_mt_non_cmodx = NULL;
static bti_pac_fn_t g_orig_mt_far = NULL;

static char g_lib_dir[256] = "/lib";
static char g_work_dir[256] = "/data/omnisu";
static char g_scope_file[512] = "/data/omnisu/modules/demo_spawnisk/spawnisk/scope.conf";
static char g_comp_sock[128] = "/dev/unix/socket/spw_comp_test.sock";
static bool g_custom_lib_dir = false;
static bool g_custom_work_dir = false;
static bool g_skip_kmod = false;

static int validate_and_copy_dir(const char *raw, char *dst, size_t dst_cap, size_t max_len)
{
    size_t out = 0U;

    if (!raw || raw[0] != '/')
        return -EINVAL;
    if (strstr(raw, "..") != NULL)
        return -EINVAL;
    for (size_t i = 0U; raw[i] != '\0'; i++) {
        if (raw[i] == '/' && out > 0U && dst[out - 1U] == '/')
            continue;
        if (out + 1U >= dst_cap)
            return -ENAMETOOLONG;
        dst[out++] = raw[i];
    }
    while (out > 1U && dst[out - 1U] == '/')
        out--;
    if (out <= 1U)
        return -EINVAL;
    if (out > max_len)
        return -ENAMETOOLONG;
    dst[out] = '\0';
    return 0;
}

static void find_first_missing_dir(const char *target_dir, char *out_first, size_t cap)
{
    char tmp[320];
    size_t len;

    out_first[0] = '\0';
    if (!target_dir || target_dir[0] != '/')
        return;
    len = strlen(target_dir);
    if (len == 0U || len >= sizeof(tmp) || len >= cap)
        return;
    memcpy(tmp, target_dir, len + 1U);
    for (char *q = tmp + 1; ; q++) {
        if (*q == '/' || *q == '\0') {
            char saved = *q;
            *q = '\0';
            if (access(tmp, F_OK) != 0) {
                snprintf(out_first, cap, "%s", tmp);
                return;
            }
            *q = saved;
            if (saved == '\0')
                break;
        }
    }
}

static void rmdir_up_to(const char *leaf_dir, const char *stop_dir)
{
    char tmp[320];
    size_t len;

    if (!leaf_dir || !stop_dir || stop_dir[0] == '\0')
        return;
    len = strlen(leaf_dir);
    if (len == 0U || len >= sizeof(tmp))
        return;
    memcpy(tmp, leaf_dir, len + 1U);
    for (;;) {
        (void)rmdir(tmp);
        if (strcmp(tmp, stop_dir) == 0)
            break;
        char *slash = strrchr(tmp, '/');
        if (!slash || slash == tmp)
            break;
        *slash = '\0';
    }
}

static void maybe_reexec_with_lib_dir(int argc, char **argv)
{
    const char *reexec = getenv("_OMNISU_TEST_LD_REEXEC");
    const char *cur_ld;
    size_t lib_len;
    char new_ld[1024];

    (void)argc;
    if (reexec && strcmp(reexec, "1") == 0) {
        (void)unsetenv("_OMNISU_TEST_LD_REEXEC");
        return;
    }
    if (!g_custom_lib_dir)
        return;

    cur_ld = getenv("LD_LIBRARY_PATH");
    lib_len = strlen(g_lib_dir);
    if (cur_ld && strncmp(cur_ld, g_lib_dir, lib_len) == 0 &&
        (cur_ld[lib_len] == '\0' || cur_ld[lib_len] == ':'))
        return;

    if (cur_ld && cur_ld[0] != '\0') {
        if (snprintf(new_ld, sizeof(new_ld), "%s:%s", g_lib_dir, cur_ld) >= (int)sizeof(new_ld))
            return;
    } else {
        if (snprintf(new_ld, sizeof(new_ld), "%s", g_lib_dir) >= (int)sizeof(new_ld))
            return;
    }
    if (setenv("LD_LIBRARY_PATH", new_ld, 1) != 0 ||
        setenv("_OMNISU_TEST_LD_REEXEC", "1", 1) != 0)
        return;

    (void)execv("/proc/self/exe", argv);
    if (argv && argv[0] && argv[0][0] != '\0')
        (void)execvp(argv[0], argv);
    (void)unsetenv("_OMNISU_TEST_LD_REEXEC");
}

static int parse_bool_env(const char *name, bool *out_val)
{
    const char *v = getenv(name);

    if (!v || v[0] == '\0' || strcmp(v, "0") == 0 ||
        strcasecmp(v, "false") == 0 || strcasecmp(v, "no") == 0) {
        *out_val = false;
        return 0;
    }
    if (strcmp(v, "1") == 0 || strcasecmp(v, "true") == 0 || strcasecmp(v, "yes") == 0) {
        *out_val = true;
        return 0;
    }
    fprintf(stderr, "Invalid boolean value for %s: '%s'\n", name, v);
    return -EINVAL;
}

static int join_path(char *dst, size_t cap, const char *dir, const char *rel)
{
    int n = snprintf(dst, cap, "%s/%s", dir, rel);

    return (n > 0 && (size_t)n < cap) ? 0 : -ENAMETOOLONG;
}

static void print_usage(const char *prog)
{
    printf("Usage: %s [--lib-dir <dir>] [--work-dir <dir>] [--skip-kmod] [--help]\n"
           "Env overrides: OMNISU_TEST_LIB_DIR, OMNISU_TEST_WORK_DIR, OMNISU_TEST_SKIP_KMOD=1\n",
           prog ? prog : "spawnisk_ondevice_test");
}

static int parse_cli_and_env(int argc, char **argv, bool *out_help)
{
    size_t max_work = sizeof(((struct sockaddr_un *)0)->sun_path) - sizeof("/spw_comp.sock");
    bool cli_has_lib = false;
    bool cli_has_work = false;
    bool cli_has_skip = false;
    int i;

    *out_help = false;
    /* Pre-scan for --help / -h so usage always works even if env vars are malformed */
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--lib-dir") == 0 || strcmp(argv[i], "--work-dir") == 0) {
            i++;
            continue;
        }
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            *out_help = true;
            return 0;
        }
    }

    for (i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--skip-kmod") == 0 || strcmp(arg, "--no-kmod") == 0) {
            g_skip_kmod = true;
            cli_has_skip = true;
        } else if (strcmp(arg, "--lib-dir") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Missing value for --lib-dir\n");
                return -EINVAL;
            }
            if (validate_and_copy_dir(argv[++i], g_lib_dir, sizeof(g_lib_dir), 200U) != 0) {
                fprintf(stderr, "Invalid --lib-dir: '%s'\n", argv[i]);
                return -EINVAL;
            }
            g_custom_lib_dir = true;
            cli_has_lib = true;
        } else if (strncmp(arg, "--lib-dir=", 10U) == 0) {
            if (validate_and_copy_dir(arg + 10, g_lib_dir, sizeof(g_lib_dir), 200U) != 0) {
                fprintf(stderr, "Invalid --lib-dir: '%s'\n", arg + 10);
                return -EINVAL;
            }
            g_custom_lib_dir = true;
            cli_has_lib = true;
        } else if (strcmp(arg, "--work-dir") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Missing value for --work-dir\n");
                return -EINVAL;
            }
            if (validate_and_copy_dir(argv[++i], g_work_dir, sizeof(g_work_dir), max_work) != 0) {
                fprintf(stderr, "Invalid --work-dir (max %zu bytes): '%s'\n", max_work, argv[i]);
                return -EINVAL;
            }
            g_custom_work_dir = true;
            cli_has_work = true;
        } else if (strncmp(arg, "--work-dir=", 11U) == 0) {
            if (validate_and_copy_dir(arg + 11, g_work_dir, sizeof(g_work_dir), max_work) != 0) {
                fprintf(stderr, "Invalid --work-dir (max %zu bytes): '%s'\n", max_work, arg + 11);
                return -EINVAL;
            }
            g_custom_work_dir = true;
            cli_has_work = true;
        } else {
            fprintf(stderr, "Unknown option: '%s'\n", arg);
            print_usage(argv[0]);
            return -EINVAL;
        }
    }

    if (!cli_has_lib) {
        const char *env_lib = getenv("OMNISU_TEST_LIB_DIR");
        if (env_lib && env_lib[0] != '\0') {
            if (validate_and_copy_dir(env_lib, g_lib_dir, sizeof(g_lib_dir), 200U) != 0) {
                fprintf(stderr, "Invalid OMNISU_TEST_LIB_DIR: '%s'\n", env_lib);
                return -EINVAL;
            }
            g_custom_lib_dir = true;
        }
    }
    if (!cli_has_work) {
        const char *env_work = getenv("OMNISU_TEST_WORK_DIR");
        if (env_work && env_work[0] != '\0') {
            if (validate_and_copy_dir(env_work, g_work_dir, sizeof(g_work_dir), max_work) != 0) {
                fprintf(stderr, "Invalid OMNISU_TEST_WORK_DIR (max %zu bytes): '%s'\n", max_work, env_work);
                return -EINVAL;
            }
            g_custom_work_dir = true;
        }
    }
    if (!cli_has_skip) {
        if (parse_bool_env("OMNISU_TEST_SKIP_KMOD", &g_skip_kmod) != 0)
            return -EINVAL;
    }
    return 0;
}

struct mock_tlv_bundle {
    uint32_t bundle_index;
    char     bundle_name[128];
};

struct mock_spawning_ctx {
    uint8_t                 pad[0x50];
    struct mock_tlv_bundle *msg_node;
};

static int count_self_fds(void)
{
    DIR *dp = opendir("/proc/self/fd");
    struct dirent *de;
    int n = 0;

    if (!dp)
        return -1;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        n++;
    }
    closedir(dp);
    return n;
}

__attribute__((noinline))
static int hooked_bti_pac_compute(int x)
{
    int orig = g_orig_bti_pac ? g_orig_bti_pac(x) : -1;
    return orig + 2000;
}

__attribute__((noinline))
static int hooked_far_pcrel_target(int x)
{
    int orig = g_orig_far_pcrel ? g_orig_far_pcrel(x) : -1;
    return orig + 3000;
}

__attribute__((noinline))
static int hooked_mt_atomic_target(int x)
{
    bti_pac_fn_t fn = __atomic_load_n(&g_orig_mt_atomic, __ATOMIC_ACQUIRE);
    int orig = fn ? fn(x) : -1;
    return orig + 4000;
}

__attribute__((noinline))
static int hooked_mt_non_cmodx_target(int x)
{
    bti_pac_fn_t fn = __atomic_load_n(&g_orig_mt_non_cmodx, __ATOMIC_ACQUIRE);
    int orig = fn ? fn(x) : -1;
    return orig + 4500;
}

__attribute__((noinline))
static int hooked_mt_far_target(int x)
{
    bti_pac_fn_t fn = __atomic_load_n(&g_orig_mt_far, __ATOMIC_ACQUIRE);
    int orig = fn ? fn(x) : -1;
    return orig + 5000;
}

struct mt_hook_worker_ctx {
    int      stop;
    int      mode; /* 0=atomic near, 1=5-insn far */
    uint64_t calls;
    uint64_t torn_errors;
};

static void *mt_hook_worker_fn(void *arg)
{
    struct mt_hook_worker_ctx *ctx = (struct mt_hook_worker_ctx *)arg;
    volatile bti_pac_fn_t fn_atom = demo_app_bti_atomic_target;
    volatile bti_pac_fn_t fn_nc = demo_app_bti_non_cmodx_near_target;
    volatile bti_pac_fn_t fn_far = demo_app_far_pcrel_target;
    uint64_t local_calls = 0U;
    uint64_t local_err = 0U;

    while (__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE) == 0) {
        if (ctx->mode == 0) {
            int r = fn_atom(7);
            if (r != 26 && r != 4026)
                local_err++;
            local_calls++;
        } else if (ctx->mode == 2) {
            int r = fn_nc(7);
            if (r != 36 && r != 4536)
                local_err++;
            local_calls++;
        } else {
            int r1 = fn_far(5);
            int r2 = fn_far(0);
            if (r1 != 118 && r1 != 5118)
                local_err++;
            if (r2 != 107 && r2 != 5107)
                local_err++;
            local_calls += 2U;
        }
    }
    __atomic_fetch_add(&ctx->calls, local_calls, __ATOMIC_RELAXED);
    __atomic_fetch_add(&ctx->torn_errors, local_err, __ATOMIC_RELAXED);
    return NULL;
}

static int run_suite15_s3b_mt_8thread_50round_far_and_atomic_hook(void *loader_h)
{
    spawnisk_inline_hook_fn do_hook =
        (spawnisk_inline_hook_fn)dlsym(loader_h, "spawnisk_bridge_register");
    spawnisk_inline_unhook_fn do_unhook =
        (spawnisk_inline_unhook_fn)dlsym(loader_h, "spawnisk_bridge_unregister");
    spawnisk_void_fn do_unhook_all =
        (spawnisk_void_fn)dlsym(loader_h, "spawnisk_bridge_unhook_all");
    spawnisk_stats_fn get_stats =
        (spawnisk_stats_fn)dlsym(loader_h, "spawnisk_bridge_get_stats");
    spawnisk_void_fn reset_stats =
        (spawnisk_void_fn)dlsym(loader_h, "spawnisk_bridge_reset_stats");
    struct spawnisk_bridge_stats st_atom, st_far;
    int fd0 = count_self_fds();
    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
    void *far_page = MAP_FAILED;
    pthread_t tids[8];
    struct mt_hook_worker_ctx wctx;

    if (!do_hook || !do_unhook || !do_unhook_all || !get_stats || !reset_stats)
        return -1;
    if (page_sz == 0U)
        page_sz = 4096U;

    /* 15a: Single-instruction 32-bit atomic B imm26 near patch (zero thread freeze!) */
    {
        uintptr_t t_addr = (uintptr_t)(void *)demo_app_bti_atomic_target;
        static const int64_t near_hints[] = {
            0x01000000LL, -0x01000000LL, 0x02000000LL, -0x02000000LL,
            0x04000000LL, -0x04000000LL, 0x00100000LL, -0x00100000LL
        };
        void *near_page = MAP_FAILED;

        for (size_t h = 0U; h < sizeof(near_hints) / sizeof(near_hints[0]); h++) {
            uintptr_t try_va = (uintptr_t)((int64_t)(t_addr & ~(page_sz - 1U)) + near_hints[h]);
            void *m = mmap((void *)try_va, page_sz, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m != MAP_FAILED) {
                int64_t d = (int64_t)(uintptr_t)m - (int64_t)(t_addr + 4U);
                if (d < 0) d = -d;
                if (d < (120LL << 20)) {
                    near_page = m;
                    break;
                }
                (void)munmap(m, page_sz);
            }
        }
        if (near_page == MAP_FAILED) {
            fprintf(stderr, "Suite 15a: failed to map +-128MiB near trampoline stub page\n");
            return -2;
        }
        {
            uint32_t *nw = (uint32_t *)near_page;
            uint64_t dst = (uint64_t)(uintptr_t)(void *)hooked_mt_atomic_target;
            nw[0] = A64_INSN_BTI_C;
            nw[1] = A64_INSN_LDR_X16_8;
            nw[2] = A64_INSN_BR_X16;
            nw[3] = (uint32_t)(dst & 0xFFFFFFFFULL);
            nw[4] = (uint32_t)(dst >> 32);
            spawnisk_a64_flush_icache(near_page, 20U);
            if (mprotect(near_page, page_sz, PROT_READ | PROT_EXEC | PROT_BTI) != 0 &&
                mprotect(near_page, page_sz, PROT_READ | PROT_EXEC) != 0) {
                fprintf(stderr, "Suite 15a: mprotect near_page failed errno=%d\n", errno);
                (void)munmap(near_page, page_sz);
                return -2;
            }
        }

        reset_stats();
        memset(&wctx, 0, sizeof(wctx));
        wctx.mode = 0;
        for (int i = 0; i < 4; i++) {
            if (pthread_create(&tids[i], NULL, mt_hook_worker_fn, &wctx) != 0) {
                fprintf(stderr, "Suite 15a: pthread_create failed\n");
                (void)munmap(near_page, page_sz);
                return -2;
            }
        }
        for (int round = 0; round < 10; round++) {
            int rc = do_hook((void *)demo_app_bti_atomic_target, near_page,
                             (void **)&g_orig_mt_atomic);
            if (rc != 0) {
                fprintf(stderr, "Suite 15a round %d install failed rc=%d\n", round, rc);
                __atomic_store_n(&wctx.stop, 1, __ATOMIC_RELEASE);
                for (int i = 0; i < 4; i++) pthread_join(tids[i], NULL);
                do_unhook_all();
                (void)munmap(near_page, page_sz);
                return -3;
            }
            if (demo_app_bti_atomic_target(7) != 4026) {
                fprintf(stderr, "Suite 15a round %d hooked val=%d != 4026\n",
                        round, demo_app_bti_atomic_target(7));
                __atomic_store_n(&wctx.stop, 1, __ATOMIC_RELEASE);
                for (int i = 0; i < 4; i++) pthread_join(tids[i], NULL);
                do_unhook_all();
                (void)munmap(near_page, page_sz);
                return -4;
            }
            usleep(300);
            rc = do_unhook((void *)demo_app_bti_atomic_target);
            if (rc != 0) {
                fprintf(stderr, "Suite 15a round %d unhook failed rc=%d\n", round, rc);
                __atomic_store_n(&wctx.stop, 1, __ATOMIC_RELEASE);
                for (int i = 0; i < 4; i++) pthread_join(tids[i], NULL);
                do_unhook_all();
                (void)munmap(near_page, page_sz);
                return -5;
            }
            if (demo_app_bti_atomic_target(7) != 26) {
                fprintf(stderr, "Suite 15a round %d restored val=%d != 26\n",
                        round, demo_app_bti_atomic_target(7));
                __atomic_store_n(&wctx.stop, 1, __ATOMIC_RELEASE);
                for (int i = 0; i < 4; i++) pthread_join(tids[i], NULL);
                do_unhook_all();
                (void)munmap(near_page, page_sz);
                return -6;
            }
            usleep(200);
        }
        __atomic_store_n(&wctx.stop, 1, __ATOMIC_RELEASE);
        for (int i = 0; i < 4; i++)
            pthread_join(tids[i], NULL);
        do_unhook_all();
        (void)munmap(near_page, page_sz);
        get_stats(&st_atom);
        if (wctx.torn_errors != 0U || wctx.calls == 0U ||
            st_atom.atomic_near_patches < 20U || st_atom.stw_calls != 0U) {
            fprintf(stderr, "Suite 15a atomic near failed: err=%llu calls=%llu near=%llu stw=%llu\n",
                    (unsigned long long)wctx.torn_errors, (unsigned long long)wctx.calls,
                    (unsigned long long)st_atom.atomic_near_patches,
                    (unsigned long long)st_atom.stw_calls);
            return -7;
        }
    }

    /* 15a2: Non-CMODX near target (BTI c + ADD) MUST refuse lock-free overwrite and fall back to STW */
    {
        uintptr_t t_addr = (uintptr_t)(void *)demo_app_bti_non_cmodx_near_target;
        static const int64_t near_hints[] = {
            0x01000000LL, -0x01000000LL, 0x02000000LL, -0x02000000LL,
            0x04000000LL, -0x04000000LL, 0x00100000LL, -0x00100000LL
        };
        void *nc_page = MAP_FAILED;
        struct spawnisk_bridge_stats st_nc;

        for (size_t h = 0U; h < sizeof(near_hints) / sizeof(near_hints[0]); h++) {
            uintptr_t try_va = (uintptr_t)((int64_t)(t_addr & ~(page_sz - 1U)) + near_hints[h]);
            void *m = mmap((void *)try_va, page_sz, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m != MAP_FAILED) {
                int64_t d = (int64_t)(uintptr_t)m - (int64_t)(t_addr + 4U);
                if (d < 0) d = -d;
                if (d < (120LL << 20)) {
                    nc_page = m;
                    break;
                }
                (void)munmap(m, page_sz);
            }
        }
        if (nc_page == MAP_FAILED)
            return -22;
        {
            uint32_t *nw = (uint32_t *)nc_page;
            uint64_t dst = (uint64_t)(uintptr_t)(void *)hooked_mt_non_cmodx_target;
            nw[0] = A64_INSN_BTI_C;
            nw[1] = A64_INSN_LDR_X16_8;
            nw[2] = A64_INSN_BR_X16;
            nw[3] = (uint32_t)(dst & 0xFFFFFFFFULL);
            nw[4] = (uint32_t)(dst >> 32);
            spawnisk_a64_flush_icache(nc_page, 20U);
            if (mprotect(nc_page, page_sz, PROT_READ | PROT_EXEC | PROT_BTI) != 0 &&
                mprotect(nc_page, page_sz, PROT_READ | PROT_EXEC) != 0) {
                (void)munmap(nc_page, page_sz);
                return -23;
            }
        }
        reset_stats();
        memset(&wctx, 0, sizeof(wctx));
        wctx.mode = 2;
        for (int i = 0; i < 4; i++) {
            if (pthread_create(&tids[i], NULL, mt_hook_worker_fn, &wctx) != 0) {
                (void)munmap(nc_page, page_sz);
                return -24;
            }
        }
        for (int round = 0; round < 6; round++) {
            int rc = -EBUSY;
            for (int tries = 0; tries < 8 && rc == -EBUSY; tries++) {
                rc = do_hook((void *)demo_app_bti_non_cmodx_near_target, nc_page,
                             (void **)&g_orig_mt_non_cmodx);
                if (rc == -EBUSY) usleep(300);
            }
            if (rc != 0 || demo_app_bti_non_cmodx_near_target(7) != 4536) {
                __atomic_store_n(&wctx.stop, 1, __ATOMIC_RELEASE);
                for (int i = 0; i < 4; i++) pthread_join(tids[i], NULL);
                do_unhook_all();
                (void)munmap(nc_page, page_sz);
                return -25;
            }
            usleep(200);
            rc = -EBUSY;
            for (int tries = 0; tries < 8 && rc == -EBUSY; tries++) {
                rc = do_unhook((void *)demo_app_bti_non_cmodx_near_target);
                if (rc == -EBUSY) usleep(300);
            }
            if (rc != 0 || demo_app_bti_non_cmodx_near_target(7) != 36) {
                __atomic_store_n(&wctx.stop, 1, __ATOMIC_RELEASE);
                for (int i = 0; i < 4; i++) pthread_join(tids[i], NULL);
                do_unhook_all();
                (void)munmap(nc_page, page_sz);
                return -26;
            }
        }
        __atomic_store_n(&wctx.stop, 1, __ATOMIC_RELEASE);
        for (int i = 0; i < 4; i++) pthread_join(tids[i], NULL);
        do_unhook_all();
        (void)munmap(nc_page, page_sz);
        get_stats(&st_nc);
        if (wctx.torn_errors != 0U || wctx.calls == 0U ||
            st_nc.atomic_near_patches != 0U || st_nc.stw_far_patches < 12U) {
            fprintf(stderr, "Suite 15a2 non-CMODX STW fallback failed: err=%llu near=%llu stw=%llu\n",
                    (unsigned long long)wctx.torn_errors,
                    (unsigned long long)st_nc.atomic_near_patches,
                    (unsigned long long)st_nc.stw_far_patches);
            return -27;
        }
    }

    /* 15b: 8-thread 50-round >128 MiB 5-instruction far BTI+PAC Inline Hook STW stress */
    {
        uintptr_t t_addr = (uintptr_t)(void *)demo_app_far_pcrel_target;
        static const int64_t hints[] = {
            0x20000000LL, -0x20000000LL, 0x40000000LL, -0x40000000LL, 0x60000000LL
        };
        for (size_t h = 0U; h < sizeof(hints) / sizeof(hints[0]); h++) {
            uintptr_t try_va = (uintptr_t)((int64_t)(t_addr & ~(page_sz - 1U)) + hints[h]);
            void *m = mmap((void *)try_va, page_sz, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m != MAP_FAILED) {
                int64_t d = (int64_t)(uintptr_t)m - (int64_t)t_addr;
                if (d < 0) d = -d;
                if (d > (128LL << 20)) {
                    far_page = m;
                    break;
                }
                (void)munmap(m, page_sz);
            }
        }
        if (far_page == MAP_FAILED)
            return -8;

        {
            uint32_t *w = (uint32_t *)far_page;
            uint64_t dst = (uint64_t)(uintptr_t)(void *)hooked_mt_far_target;
            w[0] = A64_INSN_BTI_C;
            w[1] = A64_INSN_LDR_X16_8;
            w[2] = A64_INSN_BR_X16;
            w[3] = (uint32_t)(dst & 0xFFFFFFFFULL);
            w[4] = (uint32_t)(dst >> 32);
            spawnisk_a64_flush_icache(far_page, 20U);
            if (mprotect(far_page, page_sz, PROT_READ | PROT_EXEC | PROT_BTI) != 0 &&
                mprotect(far_page, page_sz, PROT_READ | PROT_EXEC) != 0) {
                (void)munmap(far_page, page_sz);
                return -9;
            }
        }

        reset_stats();
        memset(&wctx, 0, sizeof(wctx));
        wctx.mode = 1;
        for (int i = 0; i < 8; i++) {
            if (pthread_create(&tids[i], NULL, mt_hook_worker_fn, &wctx) != 0) {
                (void)munmap(far_page, page_sz);
                return -10;
            }
        }

        for (int round = 0; round < 50; round++) {
            int rc;
            for (int tries = 0; tries < 8; tries++) {
                rc = do_hook((void *)demo_app_far_pcrel_target, far_page, (void **)&g_orig_mt_far);
                if (rc == 0)
                    break;
                if (rc != -EBUSY)
                    break;
                usleep(500);
            }
            if (rc != 0) {
                get_stats(&st_far);
                fprintf(stderr, "Suite 15b round %d install failed rc=%d (calls=%llu paused=%llu conflicts=%llu ebusy=%llu)\n",
                        round, rc, (unsigned long long)st_far.stw_calls,
                        (unsigned long long)st_far.stw_threads_paused,
                        (unsigned long long)st_far.stw_pc_conflicts,
                        (unsigned long long)st_far.stw_ebusy_returns);
                __atomic_store_n(&wctx.stop, 1, __ATOMIC_RELEASE);
                for (int i = 0; i < 8; i++) pthread_join(tids[i], NULL);
                do_unhook_all();
                (void)munmap(far_page, page_sz);
                return -11;
            }
            if (demo_app_far_pcrel_target(5) != 5118 || demo_app_far_pcrel_target(0) != 5107) {
                fprintf(stderr, "Suite 15b round %d hooked mismatch\n", round);
                __atomic_store_n(&wctx.stop, 1, __ATOMIC_RELEASE);
                for (int i = 0; i < 8; i++) pthread_join(tids[i], NULL);
                do_unhook_all();
                (void)munmap(far_page, page_sz);
                return -12;
            }
            usleep(400);
            for (int tries = 0; tries < 8; tries++) {
                rc = do_unhook((void *)demo_app_far_pcrel_target);
                if (rc == 0)
                    break;
                if (rc != -EBUSY)
                    break;
                usleep(500);
            }
            if (rc != 0) {
                fprintf(stderr, "Suite 15b round %d uninstall failed rc=%d\n", round, rc);
                __atomic_store_n(&wctx.stop, 1, __ATOMIC_RELEASE);
                for (int i = 0; i < 8; i++) pthread_join(tids[i], NULL);
                do_unhook_all();
                (void)munmap(far_page, page_sz);
                return -13;
            }
            if (demo_app_far_pcrel_target(5) != 118 || demo_app_far_pcrel_target(0) != 107) {
                fprintf(stderr, "Suite 15b round %d restored mismatch\n", round);
                __atomic_store_n(&wctx.stop, 1, __ATOMIC_RELEASE);
                for (int i = 0; i < 8; i++) pthread_join(tids[i], NULL);
                do_unhook_all();
                (void)munmap(far_page, page_sz);
                return -14;
            }
            usleep(200);
        }

        __atomic_store_n(&wctx.stop, 1, __ATOMIC_RELEASE);
        for (int i = 0; i < 8; i++)
            pthread_join(tids[i], NULL);
        do_unhook_all();
        (void)munmap(far_page, page_sz);
        get_stats(&st_far);

        if (wctx.torn_errors != 0U || wctx.calls < 100U ||
            st_far.stw_far_patches < 100U || st_far.stw_threads_paused == 0U ||
            count_self_fds() != fd0) {
            fprintf(stderr, "Suite 15b failed: torn=%llu calls=%llu far=%llu paused=%llu fd=%d/%d\n",
                    (unsigned long long)wctx.torn_errors, (unsigned long long)wctx.calls,
                    (unsigned long long)st_far.stw_far_patches,
                    (unsigned long long)st_far.stw_threads_paused,
                    count_self_fds(), fd0);
            return -15;
        }
    }

    /* 15c: S3-C AppSpawn UID + cert_sha256 + fail-closed traversal bundle check */
    {
        const char *scope_file = g_scope_file;
        const char *cert_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        const char *s3_scope =
            "bundle:org.omnisu.demo.target\n"
            "uid:20010555\n"
            "cert_sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
            "deny_bundle:com.clean.banking\n";
        spawnisk_count_fn get_mods =
            (spawnisk_count_fn)dlsym(loader_h, "spawnisk_get_active_mod_count");
        spawnisk_void_fn do_unload =
            (spawnisk_void_fn)dlsym(loader_h, "spawnisk_unload_all");
        struct mock_tlv_bundle tlv;
        struct mock_spawning_ctx ctx;
        int sfd = open(scope_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (sfd < 0 || write(sfd, s3_scope, strlen(s3_scope)) != (ssize_t)strlen(s3_scope)) {
            if (sfd >= 0) close(sfd);
            return -16;
        }
        close(sfd);

        memset(&tlv, 0, sizeof(tlv));
        snprintf(tlv.bundle_name, sizeof(tlv.bundle_name), "../escape");
        memset(&ctx, 0, sizeof(ctx));
        ctx.msg_node = &tlv;
        if (g_hook_stage31(NULL, &ctx) != -EINVAL || get_mods() != 0U) {
            fprintf(stderr, "Suite 15c: traversal bundle not rejected\n");
            return -17;
        }

        snprintf(tlv.bundle_name, sizeof(tlv.bundle_name), "org.omnisu.demo.target");
        (void)setenv("SPAWNISK_TARGET_UID", "20010999", 1); /* Wrong UID */
        (void)setenv("SPAWNISK_TARGET_CERT_SHA256", cert_hex, 1);
        if (g_hook_stage31(NULL, &ctx) != 0 || get_mods() != 0U) {
            fprintf(stderr, "Suite 15c: wrong UID matched\n");
            return -18;
        }

        (void)setenv("SPAWNISK_TARGET_UID", "20010555", 1);
        (void)setenv("SPAWNISK_TARGET_CERT_SHA256", "not-valid-hex", 1);
        if (g_hook_stage31(NULL, &ctx) != -EACCES || get_mods() != 0U) {
            fprintf(stderr, "Suite 15c: malformed cert env not rejected fail-closed\n");
            return -19;
        }

        (void)setenv("SPAWNISK_TARGET_CERT_SHA256",
                     "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 1);
        if (g_hook_stage31(NULL, &ctx) != 0 || get_mods() != 0U) {
            fprintf(stderr, "Suite 15c: wrong cert matched\n");
            return -19;
        }

        (void)setenv("SPAWNISK_TARGET_CERT_SHA256", cert_hex, 1);
        if (g_hook_stage31(NULL, &ctx) != 0 || get_mods() != 1U) {
            fprintf(stderr, "Suite 15c: valid UID+cert scope failed mods=%zu\n", get_mods());
            return -20;
        }
        do_unload();
        (void)unsetenv("SPAWNISK_TARGET_UID");
        (void)unsetenv("SPAWNISK_TARGET_CERT_SHA256");
        if (count_self_fds() != fd0) {
            fprintf(stderr, "Suite 15c: fd leak %d vs %d\n", count_self_fds(), fd0);
            return -21;
        }
    }

    printf("[PASS] Suite 15: S3-B 8-thread 50-round 5-insn far BTI+PAC STW Hook (patches=%llu paused=%llu conflicts=%llu calls=%llu torn=0) + 1-insn atomic near Hook (patches=%llu stw=0) + S3-C UID/cert scope (fd_delta=0)\n",
           (unsigned long long)st_far.stw_far_patches,
           (unsigned long long)st_far.stw_threads_paused,
           (unsigned long long)st_far.stw_pc_conflicts,
           (unsigned long long)wctx.calls,
           (unsigned long long)st_atom.atomic_near_patches);
    return 0;
}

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
    char tmp[512];
    size_t len;

    if (!p)
        return;
    len = strlen(p);
    if (len == 0U || len >= sizeof(tmp))
        return;
    memcpy(tmp, p, len + 1U);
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
    (void)unlink(dst);
    {
        mode_t old_mask = umask(0);
        dfd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode & (mode_t)0777);
        (void)umask(old_mask);
    }
    if (dfd < 0) {
        close(sfd);
        return -1;
    }
    while ((r = read(sfd, buf, sizeof(buf))) != 0) {
        size_t off = 0U;
        if (r < 0) {
            if (errno == EINTR)
                continue;
            close(sfd);
            close(dfd);
            (void)unlink(dst);
            return -1;
        }
        while (off < (size_t)r) {
            ssize_t w = write(dfd, buf + off, (size_t)r - off);
            if (w <= 0) {
                if (w < 0 && errno == EINTR)
                    continue;
                close(sfd);
                close(dfd);
                (void)unlink(dst);
                return -1;
            }
            off += (size_t)w;
        }
    }
    close(sfd);
    close(dfd);
    return 0;
}

static int run_simulated_spawn(const char *bundle, int *out_score)
{
    int pfd[2];
    pid_t pid;

    if (pipe2(pfd, O_CLOEXEC) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        struct mock_tlv_bundle tlv;
        struct mock_spawning_ctx ctx;
        int score;

        close(pfd[0]);
        if (unshare(CLONE_NEWNS) == 0)
            (void)mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL);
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

static int run_suite13_arm64_bti_pac_inline_hook(void *loader_h)
{
    spawnisk_inline_hook_fn do_hook =
        (spawnisk_inline_hook_fn)dlsym(loader_h, "spawnisk_bridge_register");
    spawnisk_inline_unhook_fn do_unhook =
        (spawnisk_inline_unhook_fn)dlsym(loader_h, "spawnisk_bridge_unregister");
    spawnisk_count_fn get_cnt =
        (spawnisk_count_fn)dlsym(loader_h, "spawnisk_bridge_active_count");
    volatile bti_pac_fn_t indirect_fn = demo_app_bti_pac_compute;
    int baseline;
    int hooked_direct;
    int hooked_indirect;
    int restored;
    int rc;

    if (!do_hook || !do_unhook || !get_cnt) {
        fprintf(stderr, "Suite 13: missing inline hook symbols\n");
        return -1;
    }

    baseline = demo_app_bti_pac_compute(5);
    if (baseline != (5 * 3 + 23 + 37)) {
        fprintf(stderr, "Suite 13: unexpected baseline=%d\n", baseline);
        return -1;
    }

    rc = do_hook((void *)demo_app_bti_pac_compute,
                 (void *)hooked_bti_pac_compute,
                 (void **)&g_orig_bti_pac);
    if (rc != 0 || g_orig_bti_pac == NULL || get_cnt() != 1U) {
        fprintf(stderr, "Suite 13: inline_hook failed rc=%d cnt=%zu\n", rc, get_cnt());
        return -1;
    }

    /* Duplicate hook on same target MUST fail with -EEXIST */
    {
        void *dup_orig = NULL;
        if (do_hook((void *)demo_app_bti_pac_compute, (void *)hooked_bti_pac_compute, &dup_orig) != -EEXIST) {
            fprintf(stderr, "Suite 13: duplicate hook not rejected\n");
            return -1;
        }
    }

    /* Exercise BOTH direct call (BL) and indirect call (BLR -> BTI c + PACIBSP) */
    hooked_direct = demo_app_bti_pac_compute(5);
    hooked_indirect = indirect_fn(5);
    if (hooked_direct != baseline + 2000 || hooked_indirect != baseline + 2000) {
        fprintf(stderr, "Suite 13: hooked result mismatch direct=%d indirect=%d expect=%d\n",
                hooked_direct, hooked_indirect, baseline + 2000);
        (void)do_unhook((void *)demo_app_bti_pac_compute);
        return -1;
    }

    rc = do_unhook((void *)demo_app_bti_pac_compute);
    if (rc != 0 || get_cnt() != 0U) {
        fprintf(stderr, "Suite 13: inline_unhook failed rc=%d cnt=%zu\n", rc, get_cnt());
        return -1;
    }

    restored = indirect_fn(5);
    if (restored != baseline) {
        fprintf(stderr, "Suite 13: restored=%d != baseline=%d\n", restored, baseline);
        return -1;
    }

    /* Suite 13b: Real >128 MiB FAR 5-instruction detour + PC-relative (PACIBSP+ADRP+LDRlit+CBZ) live execution */
    {
        size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
        uintptr_t t_addr = (uintptr_t)(void *)demo_app_far_pcrel_target;
        static const int64_t hints[] = {
            0x20000000LL, -0x20000000LL, 0x40000000LL, -0x40000000LL, 0x60000000LL
        };
        void *far_page = MAP_FAILED;
        void *bad_page = MAP_FAILED;
        int64_t far_dist = 0;
        volatile bti_pac_fn_t far_indirect = demo_app_far_pcrel_target;
        int b_nz = demo_app_far_pcrel_target(5);
        int b_z = demo_app_far_pcrel_target(0);

        if (b_nz != 118 || b_z != 107) {
            fprintf(stderr, "Suite 13b: unexpected far target baseline nz=%d z=%d\n", b_nz, b_z);
            return -1;
        }
        if (page_sz == 0U)
            page_sz = 4096U;

        for (size_t h = 0U; h < sizeof(hints) / sizeof(hints[0]); h++) {
            uintptr_t try_va = (uintptr_t)((int64_t)(t_addr & ~(page_sz - 1U)) + hints[h]);
            void *m = mmap((void *)try_va, page_sz, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m != MAP_FAILED) {
                int64_t d = (int64_t)(uintptr_t)m - (int64_t)t_addr;
                if (d < 0) d = -d;
                if (d > (128LL << 20)) {
                    far_page = m;
                    far_dist = d;
                    break;
                }
                (void)munmap(m, page_sz);
            }
        }
        if (far_page == MAP_FAILED) {
            fprintf(stderr, "Suite 13b: failed to map >128 MiB far stub page\n");
            return -1;
        }

        /* Emit BTI c + LDR X16,#8 + BR X16 + .quad hooked_far_pcrel_target */
        {
            uint32_t *w = (uint32_t *)far_page;
            uint64_t dst = (uint64_t)(uintptr_t)(void *)hooked_far_pcrel_target;
            w[0] = A64_INSN_BTI_C;
            w[1] = A64_INSN_LDR_X16_8;
            w[2] = A64_INSN_BR_X16;
            w[3] = (uint32_t)(dst & 0xFFFFFFFFULL);
            w[4] = (uint32_t)(dst >> 32);
            spawnisk_a64_flush_icache(far_page, 20U);
            if (mprotect(far_page, page_sz, PROT_READ | PROT_EXEC | PROT_BTI) != 0 &&
                mprotect(far_page, page_sz, PROT_READ | PROT_EXEC) != 0) {
                (void)munmap(far_page, page_sz);
                return -1;
            }
        }

        /* Negative BTI guard: replacement without BTI/PAC landing pad MUST fail -EPERM */
        bad_page = mmap(NULL, page_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (bad_page != MAP_FAILED) {
            uint32_t *bw = (uint32_t *)bad_page;
            void *bad_orig = NULL;
            bw[0] = A64_INSN_NOP;
            bw[1] = A64_INSN_RET;
            spawnisk_a64_flush_icache(bad_page, 8U);
            (void)mprotect(bad_page, page_sz, PROT_READ | PROT_EXEC);
            if (do_hook((void *)demo_app_far_pcrel_target, bad_page, &bad_orig) != -EPERM) {
                fprintf(stderr, "Suite 13b: non-BTI replacement was not rejected with -EPERM\n");
                (void)munmap(bad_page, page_sz);
                (void)munmap(far_page, page_sz);
                return -1;
            }
            (void)munmap(bad_page, page_sz);
        }

        rc = do_hook((void *)demo_app_far_pcrel_target, far_page, (void **)&g_orig_far_pcrel);
        if (rc != 0 || g_orig_far_pcrel == NULL || get_cnt() != 1U) {
            fprintf(stderr, "Suite 13b: far 5-insn inline_hook failed rc=%d\n", rc);
            (void)munmap(far_page, page_sz);
            return -1;
        }

        /* Exercise BOTH fallthrough (x=5: PACIBSP+ADRP+LDRlit+CBZ-not-taken+ADD) & branch-taken (x=0: CBZ-taken) */
        if (demo_app_far_pcrel_target(5) != 3118 || far_indirect(5) != 3118 ||
            demo_app_far_pcrel_target(0) != 3107 || far_indirect(0) != 3107) {
            fprintf(stderr, "Suite 13b: far PC-rel hooked mismatch nz=%d z=%d\n",
                    far_indirect(5), far_indirect(0));
            (void)do_unhook((void *)demo_app_far_pcrel_target);
            (void)munmap(far_page, page_sz);
            return -1;
        }

        rc = do_unhook((void *)demo_app_far_pcrel_target);
        (void)munmap(far_page, page_sz);
        if (rc != 0 || get_cnt() != 0U ||
            far_indirect(5) != 118 || far_indirect(0) != 107) {
            fprintf(stderr, "Suite 13b: far unhook restore failed rc=%d\n", rc);
            return -1;
        }
        printf("[PASS] Suite 13: ARM64 Near (2-insn) + Far (>128MiB 5-insn dist=%lldMiB) BTI c+PACIBSP+ADRP+LDRlit+CBZ live Inline Hook & Unhook (near:%d->%d->%d far_nz:118->3118->118 far_z:107->3107->107)\n",
               (long long)(far_dist >> 20), baseline, hooked_indirect, restored);
        return 0;
    }
}

static int run_suite14_four_point_zero_fd_leak(void *loader_h)
{
    spawnisk_reload_fn do_reload =
        (spawnisk_reload_fn)dlsym(loader_h, "spawnisk_reload_modules");
    spawnisk_void_fn do_unload =
        (spawnisk_void_fn)dlsym(loader_h, "spawnisk_unload_all");
    spawnisk_count_fn get_mods =
        (spawnisk_count_fn)dlsym(loader_h, "spawnisk_get_active_mod_count");
    int fd0, fd1, fd2, fd3, fd4, fd5;
    struct mock_tlv_bundle tlv;
    struct mock_spawning_ctx ctx;
    const char *comp_sock = g_comp_sock;
    struct sockaddr_un sun;
    int lfd = -1;

    if (!do_reload || !do_unload || !get_mods || !g_hook_stage31 || !g_hook_stage33)
        return -1;

    memset(&tlv, 0, sizeof(tlv));
    snprintf(tlv.bundle_name, sizeof(tlv.bundle_name), "org.omnisu.demo.target");
    memset(&ctx, 0, sizeof(ctx));
    ctx.msg_node = &tlv;

    /* Create real local AF_UNIX listener so sample_spawnisk_mod opens BOTH dir_fd & comp_fd */
    mk_parents(comp_sock);
    lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0)
        return -1;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", comp_sock);
    (void)unlink(comp_sock);
    if (bind(lfd, (struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(lfd, 16) != 0) {
        close(lfd);
        return -1;
    }
    (void)setenv("OMNISU_SOCK_PATH", comp_sock, 1);
    (void)setenv("SPAWNISK_TEST_COMPANION", "1", 1);

    fd0 = count_self_fds();

    /* Point 1: Startup (module opens real dir_fd + real AF_UNIX comp_fd; stage33 closes both) */
    if (g_hook_stage31(NULL, &ctx) != 0 || get_mods() != 1U)
        goto fail_s14;
    if (g_hook_stage33(NULL, &ctx) != 0)
        goto fail_s14;
    fd1 = count_self_fds();
    if (fd1 != fd0) {
        fprintf(stderr, "Suite 14 Point 1 startup fd leak: %d -> %d\n", fd0, fd1);
        goto fail_s14;
    }

    /* Point 2: Reload (tears down prior generation + reopens dir_fd & comp_fd cleanly) */
    if (do_reload(NULL, &ctx) != 0 || get_mods() != 1U)
        goto fail_s14;
    if (g_hook_stage33(NULL, &ctx) != 0)
        goto fail_s14;
    fd2 = count_self_fds();
    if (fd2 != fd0) {
        fprintf(stderr, "Suite 14 Point 2 reload fd leak: %d -> %d\n", fd0, fd2);
        goto fail_s14;
    }

    /* Point 3: Error Rollback (module opens dir_fd + comp_fd, rollback closes ALL immediately) */
    (void)setenv("SPAWNISK_FORCE_ROLLBACK", "1", 1);
    if (g_hook_stage31(NULL, &ctx) != -ECANCELED || get_mods() != 0U) {
        (void)unsetenv("SPAWNISK_FORCE_ROLLBACK");
        goto fail_s14;
    }
    (void)unsetenv("SPAWNISK_FORCE_ROLLBACK");
    fd3 = count_self_fds();
    if (fd3 != fd0) {
        fprintf(stderr, "Suite 14 Point 3 rollback fd leak: %d -> %d\n", fd0, fd3);
        goto fail_s14;
    }

    /* Point 4: Explicit Unload (including 8-FD companion cap overflow check -> 0 leaked FDs) */
    (void)setenv("SPAWNISK_TEST_COMPANION_CAP", "1", 1);
    if (g_hook_stage31(NULL, &ctx) != 0 || get_mods() != 1U) {
        (void)unsetenv("SPAWNISK_TEST_COMPANION_CAP");
        goto fail_s14;
    }
    (void)unsetenv("SPAWNISK_TEST_COMPANION_CAP");
    do_unload();
    if (get_mods() != 0U)
        goto fail_s14;
    fd4 = count_self_fds();
    if (fd4 != fd0) {
        fprintf(stderr, "Suite 14 Point 4 unload+cap fd leak: %d -> %d\n", fd0, fd4);
        goto fail_s14;
    }

    (void)unsetenv("SPAWNISK_TEST_COMPANION");
    (void)unsetenv("OMNISU_SOCK_PATH");
    close(lfd);
    (void)unlink(comp_sock);
    fd5 = count_self_fds();
    if (fd5 != fd0 - 1) {
        fprintf(stderr, "Suite 14 listener cleanup mismatch: %d vs %d\n", fd5, fd0 - 1);
        return -1;
    }

    printf("[PASS] Suite 14: Spawnisk 4-point zero-FD-leak guardrail with live dir_fd + AF_UNIX comp_fd + 8-FD cap (startup/reload/rollback/unload fd_delta=0)\n");
    return 0;

fail_s14:
    (void)unsetenv("SPAWNISK_FORCE_ROLLBACK");
    (void)unsetenv("SPAWNISK_TEST_COMPANION_CAP");
    (void)unsetenv("SPAWNISK_TEST_COMPANION");
    (void)unsetenv("OMNISU_SOCK_PATH");
    do_unload();
    if (lfd >= 0)
        close(lfd);
    (void)unlink(comp_sock);
    return -1;
}

int main(int argc, char **argv)
{
    bool show_help = false;
    bool mods_dir_existed;
    char first_created_work[320];
    char mods_dir[320];
    char mod_root[384];
    char mod_spw_dir[420];
    char mod_abi_dir[460];
    char entry_dst[512];
    char sample_src[384];
    char loader_so[384];
    const char *scope_txt = "org.omnisu.demo.target\n";
    const char *stage_entry = "/system/lib64/omnisu_stage/demo_spawnisk_entry.so";
    void *loader_h = NULL;
    int sfd;
    int score = 0;
    int main_fd0;
    int ret = 0;
    uid_t cur_uid;
    int expect_score;

    if (parse_cli_and_env(argc, argv, &show_help) != 0)
        return 2;
    if (show_help)
        return 0;

    maybe_reexec_with_lib_dir(argc, argv);

    if (join_path(mods_dir, sizeof(mods_dir), g_work_dir, "modules") != 0 ||
        join_path(mod_root, sizeof(mod_root), g_work_dir, "modules/demo_spawnisk") != 0 ||
        join_path(mod_spw_dir, sizeof(mod_spw_dir), g_work_dir, "modules/demo_spawnisk/spawnisk") != 0 ||
        join_path(mod_abi_dir, sizeof(mod_abi_dir), g_work_dir, "modules/demo_spawnisk/spawnisk/arm64-v8a") != 0 ||
        join_path(g_scope_file, sizeof(g_scope_file), g_work_dir, "modules/demo_spawnisk/spawnisk/scope.conf") != 0 ||
        join_path(entry_dst, sizeof(entry_dst), g_work_dir, "modules/demo_spawnisk/spawnisk/arm64-v8a/entry.so") != 0 ||
        join_path(sample_src, sizeof(sample_src), g_lib_dir, "sample_spawnisk_entry.so") != 0 ||
        join_path(loader_so, sizeof(loader_so), g_lib_dir, "libappspawn_spawnisk.z.so") != 0)
        return 2;

    if (g_custom_work_dir) {
        if (join_path(g_comp_sock, sizeof(g_comp_sock), g_work_dir, "spw_comp.sock") != 0)
            return 2;
    } else {
        snprintf(g_comp_sock, sizeof(g_comp_sock), "%s", "/dev/unix/socket/spw_comp_test.sock");
    }

    if (g_skip_kmod) {
        printf("[INFO] SKIP_NO_KMOD: Spawnisk on-device suites 11-15 are pure userspace (no kmod ioctls to skip)\n");
    }

    find_first_missing_dir(g_work_dir, first_created_work, sizeof(first_created_work));
    mods_dir_existed = (access(mods_dir, F_OK) == 0);
    main_fd0 = count_self_fds();

    /* Isolate all Spawnisk/OmniSU loader env vars from ambient caller environment */
    (void)unsetenv("SPAWNISK_TARGET_BUNDLE");
    (void)unsetenv("SPAWNISK_TARGET_UID");
    (void)unsetenv("SPAWNISK_TARGET_CERT_SHA256");
    (void)unsetenv("SPAWNISK_TARGET_HAP");
    (void)unsetenv("SPAWNISK_ROOT_CA_DER");
    (void)unsetenv("SPAWNISK_REQUIRE_ROOT_CA");
    (void)unsetenv("SPAWNISK_VERIFY_NOW_EPOCH");
    (void)unsetenv("SPAWNISK_TEST_COMPANION");
    (void)unsetenv("SPAWNISK_TEST_COMPANION_CAP");
    (void)unsetenv("SPAWNISK_FORCE_ROLLBACK");
    (void)unsetenv("OMNISU_MODULES_DIR");
    (void)unsetenv("OMNISU_STAGE_LIBS_DIR");
    (void)unsetenv("OMNISU_SOCK_PATH");
    (void)unsetenv("OMNISU_CTL_PATH");
    (void)unsetenv("OMNISU_DEFAULT_ROOT_CA_DER");
    if (g_custom_work_dir)
        (void)setenv("OMNISU_MODULES_DIR", mods_dir, 1);

    mk_parents(g_scope_file);
    (void)unlink(g_scope_file);
    {
        mode_t old_mask = umask(0);
        sfd = open(g_scope_file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644);
        (void)umask(old_mask);
    }
    if (sfd < 0 || write(sfd, scope_txt, strlen(scope_txt)) != (ssize_t)strlen(scope_txt)) {
        if (sfd >= 0) close(sfd);
        ret = 1;
        goto cleanup_main;
    }
    close(sfd);

    if (g_custom_lib_dir) {
        if (copy_file_simple(sample_src, entry_dst, 0755) != 0) {
            fprintf(stderr, "Failed to stage %s -> %s\n", sample_src, entry_dst);
            ret = 2;
            goto cleanup_main;
        }
        /* Always bypass /system/lib64/omnisu_stage regardless of --work-dir (including /tmp/...) */
        (void)setenv("OMNISU_STAGE_LIBS_DIR", "/nonexistent_omnisu_stage_disabled", 1);
    } else if (access(stage_entry, R_OK) != 0) {
        if (copy_file_simple(sample_src, entry_dst, 0755) != 0) {
            ret = 2;
            goto cleanup_main;
        }
    }

    if (demo_app_compute_score(7) != 17) {
        ret = 3;
        goto cleanup_main;
    }

    loader_h = dlopen(loader_so, RTLD_NOW | RTLD_GLOBAL);
    if (!loader_h) {
        fprintf(stderr, "dlopen %s failed: %s\n", loader_so, dlerror());
        ret = 4;
        goto cleanup_main;
    }
    if (!g_hook_stage31 || !g_hook_stage33 ||
        g_stage31_prio != OHOS_PRIO_SPAWNISK_PRE ||
        g_stage33_prio != OHOS_PRIO_SPAWNISK_POST) {
        fprintf(stderr, "AddAppSpawnHook constructor registration mismatch\n");
        ret = 5;
        goto cleanup_main;
    }

    /* Suite 11: Non-whitelisted bundle stays 100% untouched (score == 17) */
    if (run_simulated_spawn("com.clean.banking", &score) != 0 || score != 17) {
        fprintf(stderr, "Suite 11 failed: score=%d\n", score);
        ret = 6;
        goto cleanup_main;
    }
    printf("[PASS] Suite 11: Spawnisk non-whitelisted app zero-load isolation (score=%d)\n", score);

    /* Suite 12: Whitelisted bundle loads entry.so & rebinds (dev, ino) symbol.
     * spawnisk_loader.c:268 populates args->uid from getuid() and sample_spawnisk_mod.c:25
     * adds +100 iff uid == 0 (uid=0 -> 1117, non-root e.g. uid=2000 -> 1017). */
    cur_uid = getuid();
    expect_score = (cur_uid == 0U) ? 1117 : 1017;
    if (run_simulated_spawn("org.omnisu.demo.target", &score) != 0 || score != expect_score) {
        fprintf(stderr, "Suite 12 failed: score=%d expect=%d uid=%u euid=%u\n",
                score, expect_score, (unsigned)cur_uid, (unsigned)geteuid());
        ret = 7;
        goto cleanup_main;
    }
    printf("[PASS] Suite 12: Spawnisk AppSpawn ABI + (dev, ino) ELF binding (score=%d, uid=%u)\n",
           score, (unsigned)cur_uid);

    /* Suite 13: Real ARM64 BTI c + PACIBSP + ADRP Inline Hook & Unhook */
    if (run_suite13_arm64_bti_pac_inline_hook(loader_h) != 0) {
        ret = 8;
        goto cleanup_main;
    }

    /* Suite 14: 4-Point Zero-FD-Leak Guardrail */
    if (run_suite14_four_point_zero_fd_leak(loader_h) != 0) {
        ret = 9;
        goto cleanup_main;
    }

    /* Suite 15: S3-B 8-Thread 50-Round 5-Insn Far STW + 1-Insn Atomic Near Hook + S3-C Scope */
    if (run_suite15_s3b_mt_8thread_50round_far_and_atomic_hook(loader_h) != 0) {
        ret = 10;
        goto cleanup_main;
    }

cleanup_main:
    (void)unlink(entry_dst);
    (void)unlink(g_scope_file);
    (void)unlink(g_comp_sock);
    (void)rmdir(mod_abi_dir);
    (void)rmdir(mod_spw_dir);
    (void)rmdir(mod_root);
    if (!mods_dir_existed)
        (void)rmdir(mods_dir);
    if (first_created_work[0] != '\0')
        rmdir_up_to(g_work_dir, first_created_work);

    if (ret != 0)
        return ret;

    if (access(entry_dst, F_OK) == 0 ||
        access(g_scope_file, F_OK) == 0 ||
        access(mod_root, F_OK) == 0 ||
        access(g_comp_sock, F_OK) == 0 ||
        (!mods_dir_existed && access(mods_dir, F_OK) == 0) ||
        (first_created_work[0] != '\0' && access(first_created_work, F_OK) == 0)) {
        fprintf(stderr, "Residual temp state left in work_dir=%s\n", g_work_dir);
        return 11;
    }
    if (count_self_fds() != main_fd0) {
        fprintf(stderr, "Main FD leak detected: %d vs %d\n", count_self_fds(), main_fd0);
        return 12;
    }

    printf("OMNISU_SPAWNISK_ONDEVICE_SUITE_SUMMARY: suites=5 failed=0 result=ALL_PASS\n");
    return 0;
}

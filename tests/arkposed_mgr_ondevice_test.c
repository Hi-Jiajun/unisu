// SPDX-License-Identifier: Apache-2.0
/*
 * arkposed_mgr_ondevice_test.c - Live AArch64 OHOS Musl Verification Harness
 * for Phase 4:
 *   Suite 13: libarkposed_core.z.so Onion Interceptor Chain + Spawnisk v1 Bridge
 *   Suite 14: libomnisu_mgr_napi.z.so N-API Constructor + Live Kernel Governance
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "arkposed_api.h"
#include "spawnisk_api.h"
#include "omnisu_config_io.h"
#include "omnisu_ctl_client.h"
#include "omnisu_uapi.h"
#include "omnisu_test_hap_builder.h"

struct mock_napi_module {
    int          nm_version;
    unsigned int nm_flags;
    const char  *nm_filename;
    void        *nm_register_func;
    const char  *nm_modname;
    void        *nm_priv;
    void        *reserved[4];
};

static char g_registered_napi_name[64];

__attribute__((visibility("default")))
void napi_module_register(struct mock_napi_module *mod)
{
    if (mod && mod->nm_modname)
        snprintf(g_registered_napi_name, sizeof(g_registered_napi_name), "%s", mod->nm_modname);
}

typedef int (*fn_ark_init_t)(void);
typedef int (*fn_ark_reg_t)(const arkposed_method_desc_t *, uint32_t *);
typedef int (*fn_ark_hook_t)(uint32_t, int32_t, arkposed_interceptor_fn_t, void *, uint64_t *);
typedef int (*fn_ark_unhook_t)(uint64_t);
typedef int64_t (*fn_ark_proceed_t)(arkposed_invocation_t *);
typedef int64_t (*fn_ark_dispatch_t)(uint32_t, void *, uint32_t, const int64_t *, int32_t *);
typedef const spawnisk_module_abi_t *(*fn_spw_entry_t)(void);

typedef int (*fn_mgr_status_t)(const char *, char *, size_t);
typedef int (*fn_mgr_hdc_t)(const char *, const char *, uint32_t, uint32_t, uint32_t);
typedef int (*fn_mgr_prof_t)(const char *, uint32_t, const char *, bool, bool, uint64_t);
typedef int (*fn_mgr_mod_t)(const char *, const char *, bool);
typedef int (*fn_mgr_scope_t)(const char *, const char *, const char *);
typedef int (*fn_mgr_verify_hap_t)(const char *, const char *, char *, size_t);
typedef int (*fn_mgr_verify_hap_opts_t)(const char *, const char *, bool, int64_t, char *, size_t);

typedef int (*fn_ark_attach_plt_t)(const char *, uint32_t, arkposed_plt_attach_report_t *);
typedef int (*fn_ark_detach_plt_t)(void);
typedef int (*fn_ark_hook_napi_t)(const char *, int32_t, arkposed_native_hook_fn_t,
                                  arkposed_native_hook_fn_t, void *, uint64_t *);
typedef int (*fn_ark_hook_fnref_t)(void *, int32_t, arkposed_native_hook_fn_t,
                                   arkposed_native_hook_fn_t, void *, uint64_t *);
typedef int (*fn_ark_unhook_nat_t)(uint64_t);
typedef int (*fn_ark_abc_val_t)(const uint8_t *, size_t, arkposed_abc_header_t *);
typedef int (*fn_ark_abc_build_t)(const uint8_t[4], const uint8_t *, size_t, uint32_t,
                                  uint8_t *, size_t, size_t *);
typedef int (*fn_ark_abc_splice_t)(const uint8_t *, size_t, const uint8_t *, size_t,
                                   uint8_t *, size_t, size_t *);
typedef int (*fn_ark_hook_merge_t)(const char *, int32_t, arkposed_merge_abc_cb_t, void *, uint64_t *);
typedef int (*fn_ark_unhook_merge_t)(uint64_t);

static fn_ark_abc_splice_t g_live_splice_fn = NULL;

static char g_lib_dir[256] = "/lib";
static char g_work_dir[256] = "/data/omnisu";
static bool g_custom_lib_dir = false;
static bool g_custom_work_dir = false;
static bool g_skip_kmod = false;

static void mk_parents(const char *path)
{
    char tmp[512];
    size_t len;

    if (!path)
        return;
    len = strlen(path);
    if (len == 0U || len >= sizeof(tmp))
        return;
    memcpy(tmp, path, len + 1U);
    for (char *q = tmp + 1; *q; q++) {
        if (*q == '/') {
            *q = '\0';
            (void)mkdir(tmp, 0755);
            *q = '/';
        }
    }
}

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

static int resolve_stage_asset(const char *filename, char *dst, size_t cap)
{
    if (g_custom_lib_dir) {
        if (join_path(dst, cap, g_lib_dir, filename) == 0 && access(dst, R_OK) == 0)
            return 0;
    }
    return join_path(dst, cap, "/data/service/el1/public/omnisu", filename);
}

static void print_usage(const char *prog)
{
    printf("Usage: %s [--lib-dir <dir>] [--work-dir <dir>] [--skip-kmod] [--help]\n"
           "Env overrides: OMNISU_TEST_LIB_DIR, OMNISU_TEST_WORK_DIR, OMNISU_TEST_SKIP_KMOD=1\n",
           prog ? prog : "arkposed_mgr_ondevice_test");
}

static int parse_cli_and_env(int argc, char **argv, bool *out_help)
{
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
            if (validate_and_copy_dir(argv[++i], g_work_dir, sizeof(g_work_dir), 180U) != 0) {
                fprintf(stderr, "Invalid --work-dir: '%s'\n", argv[i]);
                return -EINVAL;
            }
            g_custom_work_dir = true;
            cli_has_work = true;
        } else if (strncmp(arg, "--work-dir=", 11U) == 0) {
            if (validate_and_copy_dir(arg + 11, g_work_dir, sizeof(g_work_dir), 180U) != 0) {
                fprintf(stderr, "Invalid --work-dir: '%s'\n", arg + 11);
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
            if (validate_and_copy_dir(env_work, g_work_dir, sizeof(g_work_dir), 180U) != 0) {
                fprintf(stderr, "Invalid OMNISU_TEST_WORK_DIR: '%s'\n", env_work);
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

static int count_self_fds_local(void)
{
    DIR *dp = opendir("/proc/self/fd");
    struct dirent *de;
    int n = 0;

    if (!dp)
        return -1;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] != '.')
            n++;
    }
    closedir(dp);
    return n;
}

static arkposed_napi_value_t live_napi_base(arkposed_napi_env_t env, arkposed_napi_cb_info_t info)
{
    (void)env;
    return (arkposed_napi_value_t)((uintptr_t)info + 7U);
}

static void live_napi_after_mul(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)udata;
    ctx->result = (void *)((uintptr_t)ctx->result * 10U);
    ctx->replace_result = true;
}

static void live_fnref_before_add(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)udata;
    if (ctx->argv && ctx->argc >= 1)
        ctx->argv[0] = (void *)((intptr_t)ctx->argv[0] + 20);
}

static void live_fnref_after_add(arkposed_native_call_ctx_t *ctx, void *udata)
{
    (void)udata;
    ctx->result = (void *)((intptr_t)ctx->result + 300);
    ctx->replace_result = true;
}

struct live_merge_udata {
    const uint8_t *patch;
    size_t         patch_len;
};

static void live_merge_cb(arkposed_merge_abc_ctx_t *ctx, void *udata)
{
    struct live_merge_udata *u = (struct live_merge_udata *)udata;
    size_t cap = ctx->orig_len + u->patch_len + 256U;
    uint8_t *out = (uint8_t *)malloc(cap);
    size_t olen = 0U;

    if (out && g_live_splice_fn &&
        g_live_splice_fn(ctx->orig_abc, ctx->orig_len, u->patch, u->patch_len, out, cap, &olen) == 0) {
        ctx->out_abc = out;
        ctx->out_len = olen;
        ctx->replaced = true;
    } else {
        free(out);
    }
}

static fn_ark_proceed_t g_proceed_fn = NULL;

static int64_t live_demo_quote_price(void *this_obj, uint32_t argc, const int64_t *argv, int32_t *out_exc)
{
    (void)this_obj;
    if (out_exc)
        *out_exc = 0;
    return (argc >= 2U) ? (argv[0] * 100 + argv[1]) : 0;
}

static int64_t live_outer_p80(arkposed_invocation_t *chain, void *udata)
{
    (void)udata;
    chain->argv[0] += 1;
    return g_proceed_fn(chain) + 5000;
}

static int64_t live_inner_p20(arkposed_invocation_t *chain, void *udata)
{
    (void)udata;
    return g_proceed_fn(chain) * 2;
}

static int run_suite13_arkposed_live(void)
{
    int fd0 = count_self_fds_local();
    char core_so[384];
    void *h;
    fn_ark_init_t f_init;
    fn_ark_reg_t f_reg;
    fn_ark_hook_t f_hook;
    fn_ark_unhook_t f_unhook;
    fn_ark_dispatch_t f_disp;
    fn_spw_entry_t f_spw;
    arkposed_method_desc_t desc;
    uint32_t tid = 0U;
    uint64_t h1 = 0ULL, h2 = 0ULL;
    int64_t args[2] = { 3, 25 };
    int32_t exc = 0;
    int64_t val;

    if (join_path(core_so, sizeof(core_so), g_lib_dir, "libarkposed_core.z.so") != 0)
        return -1;
    h = dlopen(core_so, RTLD_NOW);
    if (!h) {
        fprintf(stderr, "Suite 13 dlopen %s failed: %s\n", core_so, dlerror());
        return -1;
    }
    f_init = (fn_ark_init_t)dlsym(h, "arkposed_runtime_init");
    f_reg = (fn_ark_reg_t)dlsym(h, "arkposed_register_target");
    f_hook = (fn_ark_hook_t)dlsym(h, "arkposed_hook_method");
    f_unhook = (fn_ark_unhook_t)dlsym(h, "arkposed_unhook_method");
    g_proceed_fn = (fn_ark_proceed_t)dlsym(h, "arkposed_chain_proceed");
    f_disp = (fn_ark_dispatch_t)dlsym(h, "arkposed_dispatch_call");
    f_spw = (fn_spw_entry_t)dlsym(h, "spawnisk_module_entry");

    if (!f_init || !f_reg || !f_hook || !f_unhook || !g_proceed_fn || !f_disp || !f_spw)
        return -2;
    if (!f_spw() || f_spw()->abi_version != SPAWNISK_API_VERSION)
        return -3;
    if (f_init() != 0)
        return -4;

    memset(&desc, 0, sizeof(desc));
    desc.abc_module = "entry/ets/modules.abc";
    desc.record_name = "&entry/src/main/ets/QuoteEngine&";
    desc.method_name = "quotePrice";
    desc.base_fn = live_demo_quote_price;
    if (f_reg(&desc, &tid) != 0)
        return -5;

    if (f_hook(tid, 20, live_inner_p20, NULL, &h1) != 0)
        return -6;
    if (f_hook(tid, 80, live_outer_p80, NULL, &h2) != 0)
        return -7;

    /* ((3 + 1) * 100 + 25) * 2 + 5000 = 850 + 5000 = 5850 */
    val = f_disp(tid, NULL, 2U, args, &exc);
    if (val != 5850 || exc != 0) {
        fprintf(stderr, "Suite 13 onion mismatch: val=%lld exc=%d\n", (long long)val, exc);
        return -8;
    }

    if (f_unhook(h1) != 0 || f_unhook(h2) != 0)
        return -9;
    val = f_disp(tid, NULL, 2U, args, &exc);
    if (val != 325 || exc != 0)
        return -10;
    if (count_self_fds_local() != fd0)
        return -11;

    printf("[PASS] Suite 13: ArkPosed Onion Interceptor Chain + Spawnisk v1 Bridge live (val=5850->325)\n");
    return 0;
}

static int run_suite14_mgr_napi_live(bool hmac_key_existed)
{
    int fd0 = count_self_fds_local();
    char mgr_so[384];
    char tmp_conf[384];
    char hmac_key_p[384];
    char mods_dir[320];
    char mod_dir[384];
    char mod_dis[420];
    char mod_spw_dir[420];
    char mod_scope[460];
    char hap_p[384];
    char ca_p[384];
    void *h;
    fn_mgr_status_t f_status;
    fn_mgr_hdc_t f_hdc;
    fn_mgr_prof_t f_prof;
    fn_mgr_mod_t f_mod;
    fn_mgr_scope_t f_scope;
    fn_mgr_verify_hap_t f_vhap;
    char json_buf[512];
    uint32_t demo_uid = 20020888U;
    int cfd;
    int rc = 0;
    bool hdc_dirty = false;
    bool prof_dirty = false;

    if (join_path(mgr_so, sizeof(mgr_so), g_lib_dir, "libomnisu_mgr_napi.so") != 0 ||
        join_path(tmp_conf, sizeof(tmp_conf), g_work_dir, "omnisu/config/mgr_test_hdc.conf") != 0 ||
        join_path(hmac_key_p, sizeof(hmac_key_p), g_work_dir, "omnisu/config/.hmac.key") != 0 ||
        join_path(mods_dir, sizeof(mods_dir), g_work_dir, "modules") != 0 ||
        join_path(mod_dir, sizeof(mod_dir), g_work_dir, "modules/mgr_demo_mod") != 0 ||
        join_path(mod_dis, sizeof(mod_dis), g_work_dir, "modules/mgr_demo_mod/disable") != 0 ||
        join_path(mod_spw_dir, sizeof(mod_spw_dir), g_work_dir, "modules/mgr_demo_mod/spawnisk") != 0 ||
        join_path(mod_scope, sizeof(mod_scope), g_work_dir, "modules/mgr_demo_mod/spawnisk/scope.conf") != 0 ||
        join_path(hap_p, sizeof(hap_p), g_work_dir, "omnisu/config/mgr_s3_test.hap") != 0 ||
        join_path(ca_p, sizeof(ca_p), g_work_dir, "omnisu/config/mgr_s3_ca.der") != 0)
        return -1;

    g_registered_napi_name[0] = '\0';
    h = dlopen(mgr_so, RTLD_NOW);
    if (!h) {
        fprintf(stderr, "Suite 14 dlopen %s failed: %s\n", mgr_so, dlerror());
        return -1;
    }
    if (strcmp(g_registered_napi_name, "omnisu_mgr_napi") != 0) {
        fprintf(stderr, "Suite 14 N-API constructor did not register module: '%s'\n", g_registered_napi_name);
        return -2;
    }

    f_status = (fn_mgr_status_t)dlsym(h, "omnisu_mgr_get_status_json");
    f_hdc = (fn_mgr_hdc_t)dlsym(h, "omnisu_mgr_set_hdc_mode");
    f_prof = (fn_mgr_prof_t)dlsym(h, "omnisu_mgr_upsert_profile");
    f_mod = (fn_mgr_mod_t)dlsym(h, "omnisu_mgr_set_module_enabled");
    f_scope = (fn_mgr_scope_t)dlsym(h, "omnisu_mgr_set_module_scope");
    f_vhap = (fn_mgr_verify_hap_t)dlsym(h, "omnisu_mgr_verify_hap_json");
    if (!f_status || !f_hdc || !f_prof || !f_mod)
        return -3;
    if (!f_scope || !f_vhap)
        return -15;

    if (g_skip_kmod) {
        printf("[SKIP_NO_KMOD] Suite 14-K: kernel governance ioctl skipped (--skip-kmod)\n");
    } else {
        int krc = f_hdc(NULL, tmp_conf, OMNISU_HDC_MODE_TTL, 45U, 2U);
        if (krc != 0) {
            fprintf(stderr, "Suite 14-K f_hdc(TTL) failed rc=%d\n", krc);
            rc = -4;
            goto cleanup_s14;
        }
        hdc_dirty = true;
        krc = f_prof(NULL, demo_uid, "org.omnisu.mgr.demo", false, true, 0ULL);
        if (krc != 0) {
            fprintf(stderr, "Suite 14-K f_prof failed rc=%d\n", krc);
            rc = -5;
            goto cleanup_s14;
        }
        prof_dirty = true;
        if (f_status(NULL, json_buf, sizeof(json_buf)) != 0) {
            rc = -6;
            goto cleanup_s14;
        }
        if (!strstr(json_buf, "\"abi_version\":2") || !strstr(json_buf, "\"hdc_mode\":\"ttl\"")) {
            fprintf(stderr, "Suite 14 unexpected status JSON: %s\n", json_buf);
            rc = -7;
            goto cleanup_s14;
        }

        /* Verify cross-compatibility: Manager N-API persisted PERMANENT HMAC-SHA256 config readable by CLI */
        if (f_hdc(NULL, tmp_conf, OMNISU_HDC_MODE_PERMANENT, 0U, 0U) != 0) {
            rc = -8;
            goto cleanup_s14;
        }
        {
            bool perm_loaded = false;
            if (omnisu_hdc_conf_load(tmp_conf, NULL, &perm_loaded) != 0 || !perm_loaded) {
                rc = -14;
                goto cleanup_s14;
            }
        }
        /* Restore HDC mode to OFF and delete temporary profile */
        if (f_hdc(NULL, tmp_conf, OMNISU_HDC_MODE_OFF, 0U, 0U) != 0) {
            rc = -8;
            goto cleanup_s14;
        }
        hdc_dirty = false;
        (void)unlink(tmp_conf);
        cfd = omnisu_open_ctl_fd(NULL, OMNISU_ROLE_ROOT_CLI);
        if (cfd >= 0) {
            (void)ioctl(cfd, OMNISU_IOC_DELETE_PROFILE, &demo_uid);
            close(cfd);
            prof_dirty = false;
        }
    }

    /* Verify module disable/enable marker lifecycle + path-traversal rejection */
    if (f_mod(mods_dir, "../bad", false) != -EINVAL) {
        rc = -9;
        goto cleanup_s14;
    }
    if (f_mod(mods_dir, "mgr_demo_mod", false) != 0) {
        rc = -10;
        goto cleanup_s14;
    }
    if (access(mod_dis, F_OK) != 0) {
        rc = -11;
        goto cleanup_s14;
    }
    if (f_mod(mods_dir, "mgr_demo_mod", true) != 0) {
        rc = -12;
        goto cleanup_s14;
    }
    if (access(mod_dis, F_OK) == 0) {
        rc = -13;
        goto cleanup_s14;
    }
    /* Verify S3-C Manager N-API setModuleScope & verifyHap (genuine + tampered HAP v3) */
    {
        uint8_t hap_buf[8192], ca_buf[1280], leaf_sha[32];
        size_t hap_len, ca_len = 0U;
        int hfd;

        if (f_scope(mods_dir, "mgr_demo_mod", "bogus:directive\n") != -EINVAL) {
            rc = -16;
            goto cleanup_s14;
        }
        if (f_scope(mods_dir, "mgr_demo_mod",
                    "bundle:org.omnisu.mgr.demo\nuid:20020888\n") != 0) {
            rc = -17;
            goto cleanup_s14;
        }
        (void)unlink(mod_scope);
        (void)rmdir(mod_spw_dir);
        (void)rmdir(mod_dir);

        hap_len = test_build_signed_hap_container(3U, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                                  0x71U, false, hap_buf, sizeof(hap_buf),
                                                  leaf_sha, ca_buf, &ca_len);
        if (hap_len == 0U || ca_len == 0U) {
            rc = -18;
            goto cleanup_s14;
        }
        mk_parents(hap_p);
        hfd = open(hap_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (hfd < 0 || write(hfd, hap_buf, hap_len) != (ssize_t)hap_len) {
            if (hfd >= 0) close(hfd);
            rc = -19;
            goto cleanup_s14;
        }
        close(hfd);
        hfd = open(ca_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (hfd < 0 || write(hfd, ca_buf, ca_len) != (ssize_t)ca_len) {
            if (hfd >= 0) close(hfd);
            rc = -20;
            goto cleanup_s14;
        }
        close(hfd);

        if (f_vhap(hap_p, ca_p, json_buf, sizeof(json_buf)) != 0 ||
            !strstr(json_buf, "\"ok\":true") ||
            !strstr(json_buf, "\"sig_verified\":true") ||
            !strstr(json_buf, "\"merkle_verified\":true")) {
            fprintf(stderr, "Suite 14 verifyHap failed: %s\n", json_buf);
            rc = -21;
            goto cleanup_s14;
        }
        /* Tamper 1 byte inside ZIP payload -> must reject fail-closed */
        hap_buf[45] ^= 0x01U;
        hfd = open(hap_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (hfd >= 0) {
            (void)write(hfd, hap_buf, hap_len);
            close(hfd);
        }
        if (f_vhap(hap_p, ca_p, json_buf, sizeof(json_buf)) != -EBADMSG) {
            rc = -22;
            goto cleanup_s14;
        }
    }

cleanup_s14:
    if (hdc_dirty)
        (void)f_hdc(NULL, tmp_conf, OMNISU_HDC_MODE_OFF, 0U, 0U);
    if (prof_dirty) {
        cfd = omnisu_open_ctl_fd(NULL, OMNISU_ROLE_ROOT_CLI);
        if (cfd >= 0) {
            (void)ioctl(cfd, OMNISU_IOC_DELETE_PROFILE, &demo_uid);
            close(cfd);
        }
    }
    (void)unlink(tmp_conf);
    if (!hmac_key_existed)
        (void)unlink(hmac_key_p);
    (void)unlink(mod_dis);
    (void)unlink(mod_scope);
    (void)rmdir(mod_spw_dir);
    (void)rmdir(mod_dir);
    (void)unlink(hap_p);
    (void)unlink(ca_p);
    if (rc != 0)
        return rc;
    if (count_self_fds_local() != fd0)
        return -23;

    if (g_skip_kmod) {
        printf("[PASS] Suite 14-U: OmniSU Manager N-API Bridge constructor + S3-C verifyHap/setModuleScope userspace (fd_delta=0)\n");
    } else {
        printf("[PASS] Suite 14: OmniSU Manager N-API Bridge constructor + live kernel governance + S3-C verifyHap/setModuleScope\n");
    }
    return 0;
}

static int run_suite15_s4a_arkposed_dual_track_live(void)
{
    int fd0 = count_self_fds_local();
    char ark_so[384], vm_so[384], rt_so[384];
    void *h_ark;
    void *h_vm;
    void *h_rt;
    fn_ark_init_t f_init;
    fn_ark_attach_plt_t f_attach;
    fn_ark_detach_plt_t f_detach;
    fn_ark_hook_napi_t f_hnapi;
    fn_ark_hook_fnref_t f_hfnref;
    fn_ark_unhook_nat_t f_unnat;
    fn_ark_abc_val_t f_abc_val;
    fn_ark_abc_build_t f_abc_bld;
    fn_ark_hook_merge_t f_hmerge;
    fn_ark_unhook_merge_t f_unmerge;
    arkposed_plt_attach_report_t rep;

    typedef void (*fn_vm_reset_t)(void);
    typedef arkposed_napi_value_t (*fn_vm_inv_t)(const char *, arkposed_napi_env_t,
                                                 arkposed_napi_cb_info_t, void **);
    typedef void (*fn_vm_stats_t)(uint32_t *, uint32_t *, uint32_t *, uint32_t *, uint32_t *);
    typedef int (*fn_rt_def_t)(arkposed_napi_env_t, arkposed_napi_value_t, size_t,
                               const arkposed_napi_property_desc_t *);
    typedef int (*fn_rt_create_t)(arkposed_napi_env_t, const char *, size_t,
                                  arkposed_napi_callback_t, void *, arkposed_napi_value_t *);
    typedef void *(*fn_rt_fnref_t)(void *, const void *, void *, void *const *, int32_t);
    typedef void *(*fn_rt_fnref_call_t)(void *, const void *, void *, void *const *, int32_t, bool);
    typedef bool (*fn_rt_ohm_t)(void *, uint8_t *, int32_t, const void *, const void *);

    fn_vm_reset_t f_vm_reset;
    fn_vm_inv_t f_vm_inv;
    fn_vm_stats_t f_vm_stats;
    fn_rt_def_t f_rt_def;
    fn_rt_create_t f_rt_create;
    fn_rt_fnref_t f_rt_fnref;
    fn_rt_fnref_t f_rt_fnref_got;
    fn_rt_fnref_call_t f_rt_fnref_call;
    fn_rt_ohm_t f_rt_ohm;

    if (join_path(ark_so, sizeof(ark_so), g_lib_dir, "libarkposed_core.z.so") != 0 ||
        join_path(vm_so, sizeof(vm_so), g_lib_dir, "libarkposed_demo_vm.z.so") != 0 ||
        join_path(rt_so, sizeof(rt_so), g_lib_dir, "libarkposed_demo_runtime.z.so") != 0)
        return -1;
    h_ark = dlopen(ark_so, RTLD_NOW);
    h_vm = dlopen(vm_so, RTLD_NOW | RTLD_GLOBAL);
    h_rt = dlopen(rt_so, RTLD_NOW | RTLD_LOCAL);
    if (!h_ark || !h_vm || !h_rt) {
        fprintf(stderr, "Suite 15 dlopen failed (%s): %s\n", g_lib_dir, dlerror());
        return -1;
    }

    f_init = (fn_ark_init_t)dlsym(h_ark, "arkposed_runtime_init");
    f_attach = (fn_ark_attach_plt_t)dlsym(h_ark, "arkposed_attach_runtime_plt");
    f_detach = (fn_ark_detach_plt_t)dlsym(h_ark, "arkposed_detach_runtime_plt");
    f_hnapi = (fn_ark_hook_napi_t)dlsym(h_ark, "arkposed_hook_napi_function");
    f_hfnref = (fn_ark_hook_fnref_t)dlsym(h_ark, "arkposed_hook_function_ref");
    f_unnat = (fn_ark_unhook_nat_t)dlsym(h_ark, "arkposed_unhook_native");
    f_abc_val = (fn_ark_abc_val_t)dlsym(h_ark, "arkposed_abc_validate");
    f_abc_bld = (fn_ark_abc_build_t)dlsym(h_ark, "arkposed_abc_build_synthetic");
    g_live_splice_fn = (fn_ark_abc_splice_t)dlsym(h_ark, "arkposed_merge_abc_splice");
    f_hmerge = (fn_ark_hook_merge_t)dlsym(h_ark, "arkposed_hook_merge_abc");
    f_unmerge = (fn_ark_unhook_merge_t)dlsym(h_ark, "arkposed_unhook_merge_abc");

    f_vm_reset = (fn_vm_reset_t)dlsym(h_vm, "ark_demo_vm_reset");
    f_vm_inv = (fn_vm_inv_t)dlsym(h_vm, "ark_demo_vm_invoke_napi");
    f_vm_stats = (fn_vm_stats_t)dlsym(h_vm, "ark_demo_vm_get_abc_stats");
    f_rt_def = (fn_rt_def_t)dlsym(h_rt, "ark_demo_rt_define_props");
    f_rt_create = (fn_rt_create_t)dlsym(h_rt, "ark_demo_rt_create_func");
    f_rt_fnref = (fn_rt_fnref_t)dlsym(h_rt, "ark_demo_rt_call_fnref");
    f_rt_fnref_got = (fn_rt_fnref_t)dlsym(h_rt, "ark_demo_rt_call_fnref_via_got");
    f_rt_fnref_call = (fn_rt_fnref_call_t)dlsym(h_rt, "ark_demo_rt_call_fnref_call");
    f_rt_ohm = (fn_rt_ohm_t)dlsym(h_rt, "ark_demo_rt_exec_ohmurl");

    if (!f_init || !f_attach || !f_detach || !f_hnapi || !f_hfnref || !f_unnat ||
        !f_abc_val || !f_abc_bld || !g_live_splice_fn || !f_hmerge || !f_unmerge ||
        !f_vm_reset || !f_vm_inv || !f_vm_stats || !f_rt_def || !f_rt_create ||
        !f_rt_fnref || !f_rt_fnref_got || !f_rt_fnref_call || !f_rt_ohm)
        return -2;

    if (f_init() != 0)
        return -3;
    /* Fail-closed on absent DSO */
    if (f_attach("libmissing_ark_999.z.so", ARKPOSED_PLT_FLAG_ALL, &rep) != -ENOENT)
        return -4;

    bool plt_attached = false;
    uint64_t hn = 0ULL, hf = 0ULL, hm = 0ULL;
    int s15_rc = 0;

    if (f_attach("libarkposed_demo_runtime", ARKPOSED_PLT_FLAG_ALL, &rep) != 0 ||
        rep.slots_patched < 7U || rep.fnref_call_napi_patched < 1U || rep.fnref_call_patched != 1U) {
        fprintf(stderr, "Suite 15 PLT attach failed: slots=%u fnref_napi=%u fnref_call=%u\n",
                rep.slots_patched, rep.fnref_call_napi_patched, rep.fnref_call_patched);
        return -5;
    }
    plt_attached = true;

    /* Track 1: ARM64 BTI+PAC N-API PLT + FunctionRef::CallForNapi PLT */
    {
        arkposed_napi_property_desc_t p;
        void *orig_d = (void *)(uintptr_t)0x55AAU;
        void *got_d = NULL;
        void *fr_id = (void *)(uintptr_t)0x8888U;
        void *fr_argv[1] = { (void *)(intptr_t)5 };

        f_vm_reset();
        memset(&p, 0, sizeof(p));
        p.utf8name = "liveAdd";
        p.method = live_napi_base;
        p.data = orig_d;
        if (f_rt_def(NULL, NULL, 1U, &p) != 0) {
            s15_rc = -6;
            goto cleanup_s15;
        }
        {
            arkposed_napi_value_t fn_out = NULL;
            if (f_rt_create(NULL, "liveCreate", 10U, live_napi_base, orig_d, &fn_out) != 0 || !fn_out) {
                s15_rc = -22;
                goto cleanup_s15;
            }
        }
        if (f_hnapi("liveAdd", 50, NULL, live_napi_after_mul, NULL, &hn) != 0) {
            s15_rc = -7;
            goto cleanup_s15;
        }
        /* (13 + 7) * 10 = 200 */
        if ((uintptr_t)f_vm_inv("liveAdd", NULL, (arkposed_napi_cb_info_t)(uintptr_t)13U, &got_d) != 200U ||
            got_d != orig_d) {
            s15_rc = -8;
            goto cleanup_s15;
        }
        if (f_unnat(hn) != 0) {
            s15_rc = -9;
            goto cleanup_s15;
        }
        hn = 0ULL;
        if (f_hnapi("liveCreate", 50, NULL, live_napi_after_mul, NULL, &hn) != 0) {
            s15_rc = -23;
            goto cleanup_s15;
        }
        /* (5 + 7) * 10 = 120 */
        if ((uintptr_t)f_vm_inv("liveCreate", NULL, (arkposed_napi_cb_info_t)(uintptr_t)5U, &got_d) != 120U ||
            got_d != orig_d) {
            s15_rc = -24;
            goto cleanup_s15;
        }
        if (f_unnat(hn) != 0) {
            s15_rc = -25;
            goto cleanup_s15;
        }
        hn = 0ULL;

        if (f_hfnref(fr_id, 50, live_fnref_before_add, live_fnref_after_add, NULL, &hf) != 0) {
            s15_rc = -10;
            goto cleanup_s15;
        }
        /* JUMP_SLOT: this(10) + (5 + 20) + base(100) + after(300) = 435 */
        if ((intptr_t)f_rt_fnref(fr_id, NULL, (void *)(intptr_t)10, fr_argv, 1) != 435) {
            s15_rc = -11;
            goto cleanup_s15;
        }
        /* DT_ANDROID_RELA (APS2) R_AARCH64_GLOB_DAT path: MUST ALSO hit hook = 435 */
        if ((intptr_t)f_rt_fnref_got(fr_id, NULL, (void *)(intptr_t)10, fr_argv, 1) != 435) {
            s15_rc = -26;
            goto cleanup_s15;
        }
        /* FunctionRef::Call JUMP_SLOT path: 10 + 25 + 200 + 300 = 535 */
        if ((intptr_t)f_rt_fnref_call(fr_id, NULL, (void *)(intptr_t)10, fr_argv, 1, false) != 535) {
            s15_rc = -27;
            goto cleanup_s15;
        }
        if (f_unnat(hf) != 0) {
            s15_rc = -12;
            goto cleanup_s15;
        }
        hf = 0ULL;
        if ((intptr_t)f_rt_fnref_got(fr_id, NULL, (void *)(intptr_t)10, fr_argv, 1) != 115) {
            s15_rc = -28;
            goto cleanup_s15;
        }
    }

    /* Track 2: Panda .abc validation + safe splice + mergeAbc PLT interception + tamper reject */
    {
        uint8_t base_abc[1024], patch_abc[1024], bad_abc[1024];
        size_t base_len = 0U, patch_len = 0U;
        const uint8_t ver24[4] = { 24U, 0U, 0U, 0U };
        const uint8_t pay1[] = "Lcom/omnisu/LiveA;\0Lcom/omnisu/LiveB;\0";
        const uint8_t pay2[] = "Lcom/omnisu/LivePatch;\0";
        struct live_merge_udata ud;
        uint32_t ec = 0U, pc = 0U, ll = 0U, lc = 0U, lcs = 0U;

        if (f_abc_bld(ver24, pay1, sizeof(pay1), 2U, base_abc, sizeof(base_abc), &base_len) != 0 ||
            f_abc_bld(ver24, pay2, sizeof(pay2), 1U, patch_abc, sizeof(patch_abc), &patch_len) != 0) {
            s15_rc = -13;
            goto cleanup_s15;
        }
        ud.patch = patch_abc;
        ud.patch_len = patch_len;
        if (f_hmerge("*", 100, live_merge_cb, &ud, &hm) != 0) {
            s15_rc = -14;
            goto cleanup_s15;
        }

        f_vm_reset();
        if (!f_rt_ohm(NULL, base_abc, (int32_t)base_len, NULL, NULL)) {
            s15_rc = -15;
            goto cleanup_s15;
        }
        f_vm_stats(&ec, &pc, &ll, &lc, &lcs);
        if (ec != 1U || lc != 3U || ll <= base_len) {
            s15_rc = -16;
            goto cleanup_s15;
        }

        /* Tampered 1-bit Adler-32 .abc rejected fail-closed */
        memcpy(bad_abc, base_abc, base_len);
        bad_abc[base_len - 2U] ^= 0x01U;
        if (f_abc_val(bad_abc, base_len, NULL) != -EBADMSG) {
            s15_rc = -17;
            goto cleanup_s15;
        }
        if (f_rt_ohm(NULL, bad_abc, (int32_t)base_len, NULL, NULL)) {
            s15_rc = -18;
            goto cleanup_s15;
        }

        if (f_unmerge(hm) != 0) {
            s15_rc = -19;
            goto cleanup_s15;
        }
        hm = 0ULL;
    }

cleanup_s15:
    if (hn != 0ULL)
        (void)f_unnat(hn);
    if (hf != 0ULL)
        (void)f_unnat(hf);
    if (hm != 0ULL)
        (void)f_unmerge(hm);
    if (plt_attached) {
        int det = f_detach();
        if (s15_rc == 0 && det != (int)rep.slots_patched)
            return -20;
    }
    if (s15_rc != 0)
        return s15_rc;
    if (count_self_fds_local() != fd0)
        return -21;

    printf("[PASS] Suite 15: S4-A ArkPosed ARM64 BTI+PAC PLT+APS2-GLOB_DAT (slots=%u) + FunctionRef/N-API + Panda .abc/mergeAbc (fd_delta=0)\n",
           rep.slots_patched);
    return 0;
}

static int run_suite16_s4bc_manager_hap_and_strict_anchor_live(void)
{
    char hap_p[384];
    char ca_p[384];
    char tamper_p[384];
    char mgr_so[384];
    int fd0 = count_self_fds_local();
    void *h_mgr;
    fn_mgr_verify_hap_opts_t f_vopts;
    char json_buf[512];
    struct stat st;
    uint8_t *raw;
    int fd;

    if (resolve_stage_asset("OmniSUManager.hap", hap_p, sizeof(hap_p)) != 0 ||
        resolve_stage_asset("omnisu_root_ca.der", ca_p, sizeof(ca_p)) != 0 ||
        join_path(tamper_p, sizeof(tamper_p), g_work_dir, "omnisu/config/s4_tampered_mgr.hap") != 0 ||
        join_path(mgr_so, sizeof(mgr_so), g_lib_dir, "libomnisu_mgr_napi.so") != 0)
        return -1;

    if (access(hap_p, R_OK) != 0 || access(ca_p, R_OK) != 0) {
        fprintf(stderr, "Suite 16 missing staged OmniSUManager.hap (%s) or root CA (%s)\n", hap_p, ca_p);
        return -1;
    }
    h_mgr = dlopen(mgr_so, RTLD_NOW);
    if (!h_mgr)
        return -2;
    f_vopts = (fn_mgr_verify_hap_opts_t)dlsym(h_mgr, "omnisu_mgr_verify_hap_opts_json");
    if (!f_vopts)
        return -3;

    /* 1. Strict require_root_ca without CA -> -EACCES (isolate from any installed default CA) */
    {
        const char *old_def_ca = getenv("OMNISU_DEFAULT_ROOT_CA_DER");
        char saved_def_ca[384];
        bool had_def_ca = false;
        char missing_ca[384];
        int no_ca_rc;

        if (old_def_ca && old_def_ca[0] != '\0') {
            snprintf(saved_def_ca, sizeof(saved_def_ca), "%s", old_def_ca);
            had_def_ca = true;
        }
        if (join_path(missing_ca, sizeof(missing_ca), g_work_dir,
                      "omnisu/config/.nonexistent_missing_root_ca.der") != 0)
            return -4;
        (void)setenv("OMNISU_DEFAULT_ROOT_CA_DER", missing_ca, 1);
        no_ca_rc = f_vopts(hap_p, NULL, true, 1796515200LL, json_buf, sizeof(json_buf));
        if (had_def_ca)
            (void)setenv("OMNISU_DEFAULT_ROOT_CA_DER", saved_def_ca, 1);
        else
            (void)unsetenv("OMNISU_DEFAULT_ROOT_CA_DER");
        if (no_ca_rc != -EACCES) {
            fprintf(stderr, "Suite 16 missing-CA check expected -EACCES, got %d\n", no_ca_rc);
            return -4;
        }
    }

    /* 2. Strict require_root_ca + expired wall-clock -> -EKEYEXPIRED */
    if (f_vopts(hap_p, ca_p, true, 2200000000LL, json_buf, sizeof(json_buf)) != -EKEYEXPIRED)
        return -5;

    /* 3. Strict require_root_ca + valid wall-clock -> FULL PASS */
    if (f_vopts(hap_p, ca_p, true, 1796515200LL, json_buf, sizeof(json_buf)) != 0 ||
        !strstr(json_buf, "\"ok\":true") ||
        !strstr(json_buf, "\"chain_depth\":3") ||
        !strstr(json_buf, "\"merkle_verified\":true") ||
        !strstr(json_buf, "\"anchor_verified\":true") ||
        !strstr(json_buf, "\"validity_checked\":true")) {
        fprintf(stderr, "Suite 16 OmniSUManager.hap verify failed: %s\n", json_buf);
        return -6;
    }

    /* 4. Flip 1 byte inside OmniSUManager.hap payload (offset 8200 = inside 4KiB-aligned libomnisu_mgr_napi.so) -> -EBADMSG */
    if (stat(hap_p, &st) != 0 || st.st_size < 16384)
        return -7;
    raw = (uint8_t *)malloc((size_t)st.st_size);
    if (!raw)
        return -8;
    fd = open(hap_p, O_RDONLY | O_CLOEXEC);
    if (fd < 0 || read(fd, raw, (size_t)st.st_size) != st.st_size) {
        if (fd >= 0) close(fd);
        free(raw);
        return -9;
    }
    close(fd);
    /* 4. Locate 4 KiB-aligned STORED libomnisu_mgr_napi.so (\x7fELF) inside OmniSUManager.hap and flip 1 byte -> -EBADMSG */
    {
        size_t elf_off = 0U;
        for (size_t off = 4096U; off + 64U < (size_t)st.st_size; off += 4096U) {
            if (raw[off] == 0x7FU && raw[off + 1U] == 'E' &&
                raw[off + 2U] == 'L' && raw[off + 3U] == 'F') {
                elf_off = off;
                break;
            }
        }
        if (elf_off == 0U) {
            free(raw);
            return -13;
        }
        raw[elf_off + 16U] ^= 0x01U;
    }
    mk_parents(tamper_p);
    fd = open(tamper_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0 || write(fd, raw, (size_t)st.st_size) != st.st_size) {
        if (fd >= 0) close(fd);
        (void)unlink(tamper_p);
        free(raw);
        return -10;
    }
    close(fd);
    free(raw);

    if (f_vopts(tamper_p, ca_p, true, 1796515200LL, json_buf, sizeof(json_buf)) != -EBADMSG) {
        (void)unlink(tamper_p);
        return -11;
    }
    (void)unlink(tamper_p);

    if (count_self_fds_local() != fd0)
        return -12;

    printf("[PASS] Suite 16: S4-B/C OmniSUManager.hap 3-level ECDSA+Merkle+Anchor+Validity + 1-byte tamper -EBADMSG (fd_delta=0)\n");
    return 0;
}

int main(int argc, char **argv)
{
    bool show_help = false;
    bool omnisu_dir_existed, cfg_dir_existed, mods_dir_existed, hmac_key_existed;
    char first_created_work[320];
    char omnisu_dir[320], cfg_dir[360], mods_dir[320], hmac_key_p[384], mod_dir[384];
    char tmp_conf[384], hap_p[384], ca_p[384], tamper_p[384];
    int main_fd0;
    int rc = 0;

    if (parse_cli_and_env(argc, argv, &show_help) != 0)
        return 2;
    if (show_help)
        return 0;

    maybe_reexec_with_lib_dir(argc, argv);

    if (join_path(omnisu_dir, sizeof(omnisu_dir), g_work_dir, "omnisu") != 0 ||
        join_path(cfg_dir, sizeof(cfg_dir), g_work_dir, "omnisu/config") != 0 ||
        join_path(mods_dir, sizeof(mods_dir), g_work_dir, "modules") != 0 ||
        join_path(hmac_key_p, sizeof(hmac_key_p), g_work_dir, "omnisu/config/.hmac.key") != 0 ||
        join_path(mod_dir, sizeof(mod_dir), g_work_dir, "modules/mgr_demo_mod") != 0 ||
        join_path(tmp_conf, sizeof(tmp_conf), g_work_dir, "omnisu/config/mgr_test_hdc.conf") != 0 ||
        join_path(hap_p, sizeof(hap_p), g_work_dir, "omnisu/config/mgr_s3_test.hap") != 0 ||
        join_path(ca_p, sizeof(ca_p), g_work_dir, "omnisu/config/mgr_s3_ca.der") != 0 ||
        join_path(tamper_p, sizeof(tamper_p), g_work_dir, "omnisu/config/s4_tampered_mgr.hap") != 0)
        return 2;

    find_first_missing_dir(g_work_dir, first_created_work, sizeof(first_created_work));
    omnisu_dir_existed = (access(omnisu_dir, F_OK) == 0);
    cfg_dir_existed = (access(cfg_dir, F_OK) == 0);
    mods_dir_existed = (access(mods_dir, F_OK) == 0);
    hmac_key_existed = (access(hmac_key_p, F_OK) == 0);
    main_fd0 = count_self_fds_local();

    if (run_suite13_arkposed_live() != 0) {
        rc = 13;
        goto cleanup_main;
    }
    if (run_suite14_mgr_napi_live(hmac_key_existed) != 0) {
        rc = 14;
        goto cleanup_main;
    }
    if (run_suite15_s4a_arkposed_dual_track_live() != 0) {
        rc = 15;
        goto cleanup_main;
    }
    if (run_suite16_s4bc_manager_hap_and_strict_anchor_live() != 0) {
        rc = 16;
        goto cleanup_main;
    }

cleanup_main:
    if (!cfg_dir_existed)
        (void)rmdir(cfg_dir);
    if (!omnisu_dir_existed)
        (void)rmdir(omnisu_dir);
    if (!mods_dir_existed)
        (void)rmdir(mods_dir);
    if (first_created_work[0] != '\0')
        rmdir_up_to(g_work_dir, first_created_work);

    if (rc != 0)
        return rc;

    if (access(mod_dir, F_OK) == 0 ||
        access(tmp_conf, F_OK) == 0 ||
        access(hap_p, F_OK) == 0 ||
        access(ca_p, F_OK) == 0 ||
        access(tamper_p, F_OK) == 0 ||
        (!hmac_key_existed && access(hmac_key_p, F_OK) == 0) ||
        (!cfg_dir_existed && access(cfg_dir, F_OK) == 0) ||
        (!omnisu_dir_existed && access(omnisu_dir, F_OK) == 0) ||
        (!mods_dir_existed && access(mods_dir, F_OK) == 0) ||
        (first_created_work[0] != '\0' && access(first_created_work, F_OK) == 0)) {
        fprintf(stderr, "Residual temp state left in work_dir=%s\n", g_work_dir);
        return 17;
    }
    if (count_self_fds_local() != main_fd0) {
        fprintf(stderr, "Main FD leak detected: %d vs %d\n", count_self_fds_local(), main_fd0);
        return 18;
    }

    if (g_skip_kmod) {
        printf("OMNISU_ARKPOSED_MGR_ONDEVICE_SUITE_SUMMARY: suites=4 failed=0 result=ALL_PASS (mode=skip_kmod,SKIP_NO_KMOD,fd_delta=0)\n");
    } else {
        printf("OMNISU_ARKPOSED_MGR_ONDEVICE_SUITE_SUMMARY: suites=4 failed=0 result=ALL_PASS\n");
    }
    return 0;
}

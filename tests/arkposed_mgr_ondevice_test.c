// SPDX-License-Identifier: Apache-2.0
/*
 * arkposed_mgr_ondevice_test.c - Live AArch64 OHOS Musl Verification Harness
 * for Phase 4:
 *   Suite 13: libarkposed_core.z.so Onion Interceptor Chain + Spawnisk v1 Bridge
 *   Suite 14: libunisu_mgr_napi.z.so N-API Constructor + Live Kernel Governance
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "arkposed_api.h"
#include "spawnisk_api.h"
#include "unisu_config_io.h"
#include "unisu_uapi.h"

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
    void *h = dlopen("/lib/libarkposed_core.z.so", RTLD_NOW);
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

    if (!h) {
        fprintf(stderr, "Suite 13 dlopen libarkposed_core.z.so failed: %s\n", dlerror());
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

    printf("[PASS] Suite 13: ArkPosed Onion Interceptor Chain + Spawnisk v1 Bridge live (val=5850->325)\n");
    return 0;
}

static int run_suite14_mgr_napi_live(void)
{
    const char *tmp_conf = "/data/uniohos/unisu/config/mgr_test_hdc.conf";
    void *h;
    fn_mgr_status_t f_status;
    fn_mgr_hdc_t f_hdc;
    fn_mgr_prof_t f_prof;
    fn_mgr_mod_t f_mod;
    char json_buf[512];
    uint32_t demo_uid = 20020888U;
    int cfd;

    g_registered_napi_name[0] = '\0';
    h = dlopen("/lib/libunisu_mgr_napi.so", RTLD_NOW);
    if (!h) {
        fprintf(stderr, "Suite 14 dlopen libunisu_mgr_napi.so failed: %s\n", dlerror());
        return -1;
    }
    if (strcmp(g_registered_napi_name, "unisu_mgr_napi") != 0) {
        fprintf(stderr, "Suite 14 N-API constructor did not register module: '%s'\n", g_registered_napi_name);
        return -2;
    }

    f_status = (fn_mgr_status_t)dlsym(h, "unisu_mgr_get_status_json");
    f_hdc = (fn_mgr_hdc_t)dlsym(h, "unisu_mgr_set_hdc_mode");
    f_prof = (fn_mgr_prof_t)dlsym(h, "unisu_mgr_upsert_profile");
    f_mod = (fn_mgr_mod_t)dlsym(h, "unisu_mgr_set_module_enabled");
    if (!f_status || !f_hdc || !f_prof || !f_mod)
        return -3;

    if (f_hdc("/dev/unisu_ctl", tmp_conf, UNISU_HDC_MODE_TTL, 45U, 2U) != 0)
        return -4;
    if (f_prof("/dev/unisu_ctl", demo_uid, "com.uniohos.mgr.demo", false, true, 0ULL) != 0)
        return -5;
    if (f_status("/dev/unisu_ctl", json_buf, sizeof(json_buf)) != 0)
        return -6;
    if (!strstr(json_buf, "\"abi_version\":2") || !strstr(json_buf, "\"hdc_mode\":\"ttl\"")) {
        fprintf(stderr, "Suite 14 unexpected status JSON: %s\n", json_buf);
        return -7;
    }

    /* Verify cross-compatibility: Manager N-API persisted PERMANENT HMAC-SHA256 config readable by CLI */
    if (f_hdc("/dev/unisu_ctl", tmp_conf, UNISU_HDC_MODE_PERMANENT, 0U, 0U) != 0)
        return -8;
    {
        bool perm_loaded = false;
        if (unisu_hdc_conf_load(tmp_conf, NULL, &perm_loaded) != 0 || !perm_loaded)
            return -14;
    }
    /* Restore HDC mode to OFF and delete temporary profile */
    if (f_hdc("/dev/unisu_ctl", tmp_conf, UNISU_HDC_MODE_OFF, 0U, 0U) != 0)
        return -8;
    (void)unlink(tmp_conf);
    cfd = open("/dev/unisu_ctl", O_RDWR | O_CLOEXEC);
    if (cfd >= 0) {
        (void)ioctl(cfd, UNISU_IOC_DELETE_PROFILE, &demo_uid);
        close(cfd);
    }

    /* Verify module disable/enable marker lifecycle + path-traversal rejection */
    if (f_mod("/data/uniohos/modules", "../bad", false) != -EINVAL)
        return -9;
    if (f_mod("/data/uniohos/modules", "mgr_demo_mod", false) != 0)
        return -10;
    if (access("/data/uniohos/modules/mgr_demo_mod/disable", F_OK) != 0)
        return -11;
    if (f_mod("/data/uniohos/modules", "mgr_demo_mod", true) != 0)
        return -12;
    if (access("/data/uniohos/modules/mgr_demo_mod/disable", F_OK) == 0)
        return -13;
    (void)rmdir("/data/uniohos/modules/mgr_demo_mod");

    printf("[PASS] Suite 14: UniSU Manager N-API Bridge constructor + live kernel governance\n");
    return 0;
}

int main(void)
{
    if (run_suite13_arkposed_live() != 0)
        return 13;
    if (run_suite14_mgr_napi_live() != 0)
        return 14;
    printf("UNISU_ARKPOSED_MGR_ONDEVICE_SUITE_SUMMARY: suites=2 failed=0 result=ALL_PASS\n");
    return 0;
}

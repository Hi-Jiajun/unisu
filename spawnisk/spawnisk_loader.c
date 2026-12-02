// SPDX-License-Identifier: Apache-2.0
/*
 * spawnisk_loader.c - HarmonyOS NEXT AppSpawn & NWebSpawn Stage Plugin Loader
 * (libappspawn_spawnisk.z.so).
 *
 * Hooks into libappspawn_module_engine.so via AddAppSpawnHook:
 *   - Stage 31, Priority 3500 (after sandbox creation @ 3000, before UID/SELinux drop @ 4000):
 *     Evaluates module scopes under /data/uniohos/modules/<id>/spawnisk/scope.conf.
 *     Non-whitelisted apps get automatic Systemless MNT_DETACH and zero module loading.
 *     Whitelisted apps load entry.so and run on_load + pre_app_specialize.
 *   - Stage 33, Priority 900 (post-UID drop, pre-MainThread execute):
 *     Runs post_app_specialize and honors SPAWNISK_OPT_DLCLOSE_MODULE.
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
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "spawnisk_internal.h"
#include "unisu_uapi.h"

#define SPAWNISK_MAX_LOADED_MODS 32U
#define OHOS_TLV_BUNDLE_INFO     0

typedef int (*ohos_add_appspawn_hook_fn)(int stage, int prio, int (*cb)(void *, void *));
typedef void *(*ohos_get_msg_info_fn)(const void *msg_node, int tlv_type);

struct spawnisk_mod_slot {
    bool                        active;
    bool                        opt_force_unmount;
    bool                        opt_dlclose;
    void                       *dl_handle;
    int                         dir_fd;
    char                        mod_path[256];
    const spawnisk_module_abi_t *abi;
};

static struct spawnisk_mod_slot g_mod_slots[SPAWNISK_MAX_LOADED_MODS];
static size_t g_mod_slot_count = 0U;
static spawnisk_specialize_args_t g_cached_args;
static char g_cached_bundle[UNISU_MAX_BUNDLE_NAME];
static char g_cached_sandbox[256];

static int api_connect_companion(void *mod_handle)
{
    const char *sock_path = getenv("UNISU_SOCK_PATH");
    struct sockaddr_un addr;
    int sfd;

    (void)mod_handle;
    if (!sock_path || sock_path[0] == '\0')
        sock_path = "/dev/unisu_sock";

    sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sfd < 0)
        return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1U);
    if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sfd);
        return -1;
    }
    return sfd;
}

static int api_get_module_dir(void *mod_handle)
{
    struct spawnisk_mod_slot *slot = (struct spawnisk_mod_slot *)mod_handle;

    if (!slot || !slot->active)
        return -1;
    if (slot->dir_fd < 0)
        slot->dir_fd = open(slot->mod_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return slot->dir_fd;
}

static void api_set_option(void *mod_handle, spawnisk_option_t opt)
{
    struct spawnisk_mod_slot *slot = (struct spawnisk_mod_slot *)mod_handle;

    if (!slot || !slot->active)
        return;
    if (opt == SPAWNISK_OPT_FORCE_DENYLIST_UNMOUNT)
        slot->opt_force_unmount = true;
    else if (opt == SPAWNISK_OPT_DLCLOSE_MODULE)
        slot->opt_dlclose = true;
}

static const spawnisk_api_table_t g_api_table = {
    .api_version       = SPAWNISK_API_VERSION,
    .connect_companion = api_connect_companion,
    .get_module_dir    = api_get_module_dir,
    .set_option        = api_set_option,
    .plt_hook_register = spawnisk_plt_register,
    .plt_hook_commit   = spawnisk_plt_commit,
    .inline_hook       = spawnisk_bridge_register,
    .inline_unhook     = spawnisk_bridge_unregister,
};

static void detach_all_unisu_mounts(void)
{
    const char *ctl_path = getenv("UNISU_CTL_PATH");
    struct unisu_mount_entry_req req;
    int fd;

    if (!ctl_path || ctl_path[0] == '\0')
        ctl_path = "/dev/unisu_ctl";
    fd = open(ctl_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;

    memset(&req, 0, sizeof(req));
    req.index = 0U;
    if (ioctl(fd, UNISU_IOC_GET_MOUNT_AT, &req) == 0 && req.total_count > 0U) {
        for (uint32_t rev = req.total_count; rev > 0U; rev--) {
            struct unisu_mount_entry_req item;
            memset(&item, 0, sizeof(item));
            item.index = rev - 1U;
            if (ioctl(fd, UNISU_IOC_GET_MOUNT_AT, &item) == 0 && item.target_path[0] == '/')
                (void)umount2(item.target_path, MNT_DETACH);
        }
    }
    close(fd);
}

static bool extract_bundle_from_spawning_ctx(void *spawning_ctx, char *out_bundle, size_t cap)
{
    const char *env_override = getenv("SPAWNISK_TARGET_BUNDLE");
    ohos_get_msg_info_fn get_info;

    out_bundle[0] = '\0';
    if (spawning_ctx != NULL) {
        /* Verified on .115 libappspawn_asan.z.so: *(void **)((char *)ctx + 0x50) is AppSpawnMsgNode* */
        const void *msg_node = *(const void *const *)((const char *)spawning_ctx + 0x50);
        get_info = (ohos_get_msg_info_fn)dlsym(RTLD_DEFAULT, "GetAppSpawnMsgInfo");
        if (msg_node && get_info) {
            const char *tlv = (const char *)get_info(msg_node, OHOS_TLV_BUNDLE_INFO);
            if (tlv) {
                /* TLV_BUNDLE_INFO: uint32_t bundleIndex (+0x0), char bundleName[] (+0x4) */
                snprintf(out_bundle, cap, "%s", tlv + 4);
                if (out_bundle[0] != '\0')
                    return true;
            }
        }
    }
    if (env_override && env_override[0] != '\0') {
        snprintf(out_bundle, cap, "%s", env_override);
        return true;
    }
    return false;
}

static bool is_safe_mode_enabled(void)
{
    const char *ctl_path = getenv("UNISU_CTL_PATH");
    struct unisu_info_resp info;
    int fd;

    if (!ctl_path || ctl_path[0] == '\0')
        ctl_path = "/dev/unisu_ctl";
    fd = open(ctl_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    memset(&info, 0, sizeof(info));
    if (ioctl(fd, UNISU_IOC_GET_INFO, &info) != 0) {
        close(fd);
        return false;
    }
    close(fd);
    return info.safe_mode_active != 0U;
}

int spawnisk_on_stage31_pre(void *mgr, void *spawning_ctx)
{
    const char *mods_root = getenv("UNISU_MODULES_DIR");
    DIR *dp;
    struct dirent *de;
    bool any_matched = false;
    bool force_unmount = false;

    (void)mgr;
    g_mod_slot_count = 0U;
    memset(g_mod_slots, 0, sizeof(g_mod_slots));

    if (!extract_bundle_from_spawning_ctx(spawning_ctx, g_cached_bundle, sizeof(g_cached_bundle)))
        return 0;

    if (is_safe_mode_enabled()) {
        detach_all_unisu_mounts();
        return 0;
    }

    if (!mods_root || mods_root[0] == '\0')
        mods_root = UNISU_DEFAULT_MODULES_DIR;

    memset(&g_cached_args, 0, sizeof(g_cached_args));
    g_cached_args.struct_size = sizeof(g_cached_args);
    g_cached_args.proc_kind = SPAWNISK_PROC_APPSPAWN;
    g_cached_args.uid = (uint32_t)getuid();
    g_cached_args.gid = (uint32_t)getgid();
    g_cached_args.bundle_name = g_cached_bundle;
    g_cached_args.process_name = g_cached_bundle;
    g_cached_args.apl = "normal";
    snprintf(g_cached_sandbox, sizeof(g_cached_sandbox), "/mnt/sandbox/100/%s", g_cached_bundle);
    g_cached_args.sandbox_root = g_cached_sandbox;
    g_cached_args.seinfo = "default";

    dp = opendir(mods_root);
    if (dp) {
        while ((de = readdir(dp)) != NULL && g_mod_slot_count < SPAWNISK_MAX_LOADED_MODS) {
            char mod_path[256];
            char disable_p[300];
            char scope_p[300];
            char so_p[320];
            char scope_buf[2048];
            int sfd;
            ssize_t sr;

            if (de->d_name[0] == '.')
                continue;
            if (snprintf(mod_path, sizeof(mod_path), "%s/%s", mods_root, de->d_name) >= (int)sizeof(mod_path))
                continue;
            snprintf(disable_p, sizeof(disable_p), "%s/disable", mod_path);
            if (access(disable_p, F_OK) == 0)
                continue;

            snprintf(scope_p, sizeof(scope_p), "%s/spawnisk/scope.conf", mod_path);
            snprintf(so_p, sizeof(so_p), "%s/spawnisk/arm64-v8a/entry.so", mod_path);
            if (access(so_p, R_OK) != 0)
                continue;

            sfd = open(scope_p, O_RDONLY | O_CLOEXEC);
            if (sfd < 0)
                continue;
            sr = read(sfd, scope_buf, sizeof(scope_buf) - 1U);
            close(sfd);
            if (sr <= 0)
                continue;
            scope_buf[sr] = '\0';

            if (!spawnisk_scope_matches(scope_buf, g_cached_bundle))
                continue;

            {
                void *dlh = dlopen(so_p, RTLD_NOW | RTLD_LOCAL);
                spawnisk_entry_fn_t entry_fn;
                const spawnisk_module_abi_t *abi;
                struct spawnisk_mod_slot *slot;

                if (!dlh)
                    continue;
                entry_fn = (spawnisk_entry_fn_t)dlsym(dlh, SPAWNISK_ENTRY_SYMBOL_NAME);
                abi = entry_fn ? entry_fn() : NULL;
                if (!abi || abi->abi_version != SPAWNISK_API_VERSION) {
                    dlclose(dlh);
                    continue;
                }

                slot = &g_mod_slots[g_mod_slot_count++];
                slot->active = true;
                slot->dl_handle = dlh;
                slot->dir_fd = -1;
                snprintf(slot->mod_path, sizeof(slot->mod_path), "%s", mod_path);
                slot->abi = abi;
                any_matched = true;

                if (abi->on_load)
                    abi->on_load(slot, &g_api_table);
                if (abi->pre_app_specialize)
                    abi->pre_app_specialize(slot, &g_cached_args);
                if (slot->opt_force_unmount)
                    force_unmount = true;
            }
        }
        closedir(dp);
    }

    if (!any_matched || force_unmount)
        detach_all_unisu_mounts();

    return 0;
}

int spawnisk_on_stage33_post(void *mgr, void *spawning_ctx)
{
    (void)mgr;
    (void)spawning_ctx;

    g_cached_args.uid = (uint32_t)getuid();
    g_cached_args.gid = (uint32_t)getgid();

    for (size_t i = 0U; i < g_mod_slot_count; i++) {
        struct spawnisk_mod_slot *slot = &g_mod_slots[i];
        if (!slot->active)
            continue;
        if (slot->abi && slot->abi->post_app_specialize)
            slot->abi->post_app_specialize(slot, &g_cached_args);
        if (slot->dir_fd >= 0) {
            close(slot->dir_fd);
            slot->dir_fd = -1;
        }
        if (slot->opt_dlclose && slot->dl_handle) {
            dlclose(slot->dl_handle);
            slot->dl_handle = NULL;
            slot->active = false;
        }
    }
    return 0;
}

__attribute__((constructor))
static void spawnisk_plugin_register_hooks(void)
{
    ohos_add_appspawn_hook_fn add_hook =
        (ohos_add_appspawn_hook_fn)dlsym(RTLD_DEFAULT, "AddAppSpawnHook");

    if (add_hook) {
        (void)add_hook(OHOS_STAGE_CHILD_SANDBOX, OHOS_PRIO_SPAWNISK_PRE, spawnisk_on_stage31_pre);
        (void)add_hook(OHOS_STAGE_CHILD_POST_RELY, OHOS_PRIO_SPAWNISK_POST, spawnisk_on_stage33_post);
    }
}

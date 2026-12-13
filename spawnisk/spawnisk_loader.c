// SPDX-License-Identifier: Apache-2.0
/*
 * spawnisk_loader.c - HarmonyOS NEXT AppSpawn & NWebSpawn Stage Plugin Loader
 * (libappspawn_spawnisk.z.so) with 4-Point Zero-FD-Leak Lifecycle Guardrail:
 *   Point 1 (Startup)       : O_CLOEXEC/O_NOFOLLOW everywhere, idempotent clean state
 *   Point 2 (Reload)        : Full teardown of prior generation before re-scan
 *   Point 3 (Error Rollback): Immediate FD/dlhandle/hook cleanup on any failure path
 *   Point 4 (Unload)        : Stage-33 FD sweep + explicit unload & destructor cleanup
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
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "spawnisk_internal.h"
#include "unisu_ctl_client.h"
#include "unisu_hap_cms.h"
#include "unisu_uapi.h"

#define SPAWNISK_MAX_LOADED_MODS     32U
#define SPAWNISK_MAX_TRACKED_COMP_FD 8U
#define OHOS_TLV_BUNDLE_INFO         0
#define OHOS_TLV_ACCESS_TOKEN_INFO   2
#define OHOS_TLV_DAC_INFO            4

typedef int (*ohos_add_appspawn_hook_fn)(int stage, int prio, int (*cb)(void *, void *));
typedef void *(*ohos_get_msg_info_fn)(const void *msg_node, int tlv_type);

struct spawnisk_mod_slot {
    bool                         active;
    bool                         opt_force_unmount;
    bool                         opt_dlclose;
    void                        *dl_handle;
    int                          dir_fd;
    dev_t                        dir_dev;
    ino_t                        dir_ino;
    int                          comp_fds[SPAWNISK_MAX_TRACKED_COMP_FD];
    dev_t                        comp_devs[SPAWNISK_MAX_TRACKED_COMP_FD];
    ino_t                        comp_inos[SPAWNISK_MAX_TRACKED_COMP_FD];
    size_t                       comp_fd_count;
    char                         mod_path[256];
    const spawnisk_module_abi_t *abi;
};

static struct spawnisk_mod_slot g_mod_slots[SPAWNISK_MAX_LOADED_MODS];
static size_t g_mod_slot_count = 0U;
static spawnisk_specialize_args_t g_cached_args;
static char g_cached_bundle[UNISU_MAX_BUNDLE_NAME];
static char g_cached_sandbox[256];

static void close_fd_if_same_identity(int fd, dev_t want_dev, ino_t want_ino, bool expect_sock)
{
    struct stat st;

    if (fd < 0)
        return;
    if (fstat(fd, &st) != 0)
        return; /* Already closed by module */
    if (expect_sock ? !S_ISSOCK(st.st_mode) : !S_ISDIR(st.st_mode))
        return; /* FD number was reused for a different object kind */
    if (st.st_dev != want_dev || st.st_ino != want_ino)
        return; /* FD number was reused for a different inode */
    close(fd);
}

static void close_slot_fds(struct spawnisk_mod_slot *slot)
{
    if (!slot)
        return;
    if (slot->dir_fd >= 0) {
        close_fd_if_same_identity(slot->dir_fd, slot->dir_dev, slot->dir_ino, false);
        slot->dir_fd = -1;
        slot->dir_dev = 0;
        slot->dir_ino = 0;
    }
    for (size_t k = 0U; k < slot->comp_fd_count && k < SPAWNISK_MAX_TRACKED_COMP_FD; k++) {
        if (slot->comp_fds[k] >= 0) {
            close_fd_if_same_identity(slot->comp_fds[k], slot->comp_devs[k], slot->comp_inos[k], true);
            slot->comp_fds[k] = -1;
            slot->comp_devs[k] = 0;
            slot->comp_inos[k] = 0;
        }
    }
    slot->comp_fd_count = 0U;
}

static void teardown_slot(struct spawnisk_mod_slot *slot, bool do_dlclose)
{
    if (!slot)
        return;
    close_slot_fds(slot);
    if (do_dlclose && slot->dl_handle) {
        dlclose(slot->dl_handle);
        slot->dl_handle = NULL;
    }
    slot->active = false;
    slot->opt_force_unmount = false;
    slot->opt_dlclose = false;
    slot->abi = NULL;
    slot->mod_path[0] = '\0';
}

/* Open directory strictly with O_CLOEXEC | O_DIRECTORY */
static DIR *opendir_cloexec(const char *path)
{
    int dfd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *dp;

    if (dfd < 0)
        return NULL;
    dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        return NULL;
    }
    return dp;
}

static int api_connect_companion(void *mod_handle)
{
    struct spawnisk_mod_slot *slot = (struct spawnisk_mod_slot *)mod_handle;
    const char *sock_path = getenv("UNISU_SOCK_PATH");
    struct sockaddr_un addr;
    int sfd;

    if (!slot || !slot->active || slot->comp_fd_count >= SPAWNISK_MAX_TRACKED_COMP_FD)
        return -1;
    if (!sock_path || sock_path[0] == '\0')
        sock_path = "/dev/unix/socket/unisu_sock";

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
    {
        struct stat sst;
        if (fstat(sfd, &sst) != 0) {
            close(sfd);
            return -1;
        }
        slot->comp_fds[slot->comp_fd_count] = sfd;
        slot->comp_devs[slot->comp_fd_count] = sst.st_dev;
        slot->comp_inos[slot->comp_fd_count] = sst.st_ino;
        slot->comp_fd_count++;
    }
    return sfd;
}

static int api_get_module_dir(void *mod_handle)
{
    struct spawnisk_mod_slot *slot = (struct spawnisk_mod_slot *)mod_handle;

    if (!slot || !slot->active)
        return -1;
    if (slot->dir_fd < 0) {
        struct stat dst;
        int dfd = open(slot->mod_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (dfd < 0)
            return -1;
        if (fstat(dfd, &dst) != 0) {
            close(dfd);
            return -1;
        }
        slot->dir_fd = dfd;
        slot->dir_dev = dst.st_dev;
        slot->dir_ino = dst.st_ino;
    }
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

static bool in_isolated_mnt_ns(void)
{
    char self_ns[96] = { 0 };
    char init_ns[96] = { 0 };
    ssize_t n1 = readlink("/proc/self/ns/mnt", self_ns, sizeof(self_ns) - 1U);
    ssize_t n2 = readlink("/proc/1/ns/mnt", init_ns, sizeof(init_ns) - 1U);

    if (n1 <= 0 || n2 <= 0)
        return false;
    self_ns[n1] = '\0';
    init_ns[n2] = '\0';
    return strcmp(self_ns, init_ns) != 0;
}

static void detach_all_unisu_mounts(void)
{
    const char *ctl_path = getenv("UNISU_CTL_PATH");
    struct unisu_mount_entry_req req;
    int fd;

    /* Never detach global system mounts if caller is still in init mount namespace */
    if (!in_isolated_mnt_ns())
        return;

    fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_SPAWN_DAEMON);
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

static bool extract_spawning_identity(void *spawning_ctx, char *out_bundle, size_t cap,
                                      uint32_t *out_uid, uint32_t *out_gid,
                                      uint64_t *out_access_token)
{
    const char *env_override = getenv("SPAWNISK_TARGET_BUNDLE");
    const char *uid_override = getenv("SPAWNISK_TARGET_UID");
    ohos_get_msg_info_fn get_info;
    bool got_bundle = false;
    bool got_dac = false;

    out_bundle[0] = '\0';
    *out_uid = (uint32_t)getuid();
    *out_gid = (uint32_t)getgid();
    *out_access_token = 0ULL;

    if (spawning_ctx != NULL) {
        /* AppSpawnMsgNode* at offset +0x50 in spawning context */
        const void *msg_node = *(const void *const *)((const char *)spawning_ctx + 0x50);
        get_info = (ohos_get_msg_info_fn)dlsym(RTLD_DEFAULT, "GetAppSpawnMsgInfo");
        if (msg_node && get_info) {
            const char *tlv = (const char *)get_info(msg_node, OHOS_TLV_BUNDLE_INFO);
            const uint32_t *dac = (const uint32_t *)get_info(msg_node, OHOS_TLV_DAC_INFO);
            const uint64_t *atok = (const uint64_t *)get_info(msg_node, OHOS_TLV_ACCESS_TOKEN_INFO);

            if (tlv) {
                /* TLV_BUNDLE_INFO: uint32_t bundleIndex (+0x0), char bundleName[] (+0x4) */
                snprintf(out_bundle, cap, "%s", tlv + 4);
                if (out_bundle[0] != '\0')
                    got_bundle = true;
            }
            if (dac) {
                *out_uid = dac[0];
                *out_gid = dac[1];
                got_dac = true;
            }
            if (atok)
                *out_access_token = *atok;
        }
    }
    if (!got_bundle && env_override && env_override[0] != '\0') {
        snprintf(out_bundle, cap, "%s", env_override);
        got_bundle = true;
    }
    if (!got_dac && uid_override && uid_override[0] != '\0') {
        uint32_t parsed = 0U;
        if (spawnisk_parse_u32_exact(uid_override, strlen(uid_override), &parsed))
            *out_uid = parsed;
    }
    return got_bundle;
}

static bool parse_epoch_env(const char *s, int64_t *out_epoch)
{
    int64_t v = 0;

    if (!s || s[0] == '\0') {
        *out_epoch = 0;
        return true;
    }
    if (strcmp(s, "auto") == 0) {
        time_t now_t = time(NULL);
        if (now_t <= 0)
            return false;
        *out_epoch = (int64_t)now_t;
        return true;
    }
    for (size_t i = 0U; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        if (v > (INT64_MAX - 9) / 10)
            return false;
        v = v * 10 + (int64_t)(s[i] - '0');
    }
    if (v <= 0)
        return false;
    *out_epoch = v;
    return true;
}

static bool spw_env_flag_fail_closed(const char *s)
{
    if (!s || s[0] == '\0')
        return false;
    if (strcmp(s, "0") == 0 || strcasecmp(s, "false") == 0 || strcasecmp(s, "no") == 0)
        return false;
    return true;
}

static int resolve_target_cert_sha256(char out_hex[65])
{
    const char *hap_path = getenv("SPAWNISK_TARGET_HAP");
    const char *ca_path = getenv("SPAWNISK_ROOT_CA_DER");
    const char *req_ca_env = getenv("SPAWNISK_REQUIRE_ROOT_CA");
    const char *epoch_env = getenv("SPAWNISK_VERIFY_NOW_EPOCH");
    const char *cert_env = getenv("SPAWNISK_TARGET_CERT_SHA256");
    bool require_root_ca = spw_env_flag_fail_closed(req_ca_env);
    int64_t now_epoch = 0;
    uint8_t env_raw[32];
    bool has_env_cert = false;

    out_hex[0] = '\0';

    if (!parse_epoch_env(epoch_env, &now_epoch))
        return -EACCES;

    /* Always fail closed if SPAWNISK_TARGET_CERT_SHA256 is set with malformed hex */
    if (cert_env && cert_env[0] != '\0') {
        if (unisu_hap_parse_hex_sha256(cert_env, env_raw) != 0)
            return -EACCES;
        has_env_cert = true;
    }

    if (hap_path && hap_path[0] != '\0') {
        struct stat st;
        struct unisu_cms_verify_result res;
        struct unisu_cms_verify_opts vopts;
        uint8_t *anchor = NULL;
        size_t anchor_len = 0U;
        const char *effective_ca = (ca_path && ca_path[0] != '\0') ? ca_path : NULL;
        void *mapped;
        int fd;
        int rc;

        if (hap_path[0] != '/' || strstr(hap_path, "..") != NULL)
            return -EACCES;
        if (!effective_ca && require_root_ca) {
            const char *def_ca = getenv("UNISU_DEFAULT_ROOT_CA_DER");
            effective_ca = (def_ca && def_ca[0] != '\0') ? def_ca : UNISU_DEFAULT_ROOT_CA_DER;
        }
        if (effective_ca) {
            struct stat ast;
            size_t aoff = 0U;
            int afd;
            if (effective_ca[0] != '/' || strstr(effective_ca, "..") != NULL)
                return -EACCES;
            afd = open(effective_ca, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            if (afd < 0)
                return -EACCES;
            if (fstat(afd, &ast) != 0 || !S_ISREG(ast.st_mode) || ast.st_size <= 0 ||
                (size_t)ast.st_size > UNISU_CMS_MAX_DER_LEN) {
                close(afd);
                return -EACCES;
            }
            anchor = (uint8_t *)malloc((size_t)ast.st_size);
            if (!anchor) {
                close(afd);
                return -ENOMEM;
            }
            while (aoff < (size_t)ast.st_size) {
                ssize_t r = read(afd, anchor + aoff, (size_t)ast.st_size - aoff);
                if (r < 0 && errno == EINTR)
                    continue;
                if (r <= 0) {
                    free(anchor);
                    close(afd);
                    return -EACCES;
                }
                aoff += (size_t)r;
            }
            {
                uint8_t extra_ca = 0U;
                if (read(afd, &extra_ca, 1U) != 0) {
                    free(anchor);
                    close(afd);
                    return -EACCES;
                }
            }
            close(afd);
            anchor_len = aoff;
        } else if (require_root_ca) {
            return -EACCES;
        }
        fd = open(hap_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) {
            free(anchor);
            return -EACCES;
        }
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
            st.st_size > (off_t)(256LL * 1024LL * 1024LL)) {
            free(anchor);
            close(fd);
            return -EACCES;
        }
        mapped = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (mapped == MAP_FAILED) {
            free(anchor);
            return -EACCES;
        }
        memset(&vopts, 0, sizeof(vopts));
        vopts.trust_anchor_der = anchor;
        vopts.trust_anchor_len = anchor_len;
        vopts.now_epoch = (__s64)now_epoch;
        if (require_root_ca)
            vopts.flags |= UNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR;
        rc = unisu_hap_parse_and_verify_opts((const uint8_t *)mapped, (size_t)st.st_size,
                                             &vopts, &res);
        (void)munmap(mapped, (size_t)st.st_size);
        free(anchor);
        if (rc != 0 || !res.sig_verified || !res.chain_verified || !res.merkle_verified ||
            (require_root_ca && !res.anchor_verified))
            return -EACCES; /* Fail-closed: tampered, expired, or unanchored HAP refuses injection */
        if (has_env_cert && !unisu_hap_ct_memeq(res.leaf_cert_sha256, env_raw, 32U))
            return -EACCES; /* Fail-closed: HAP cert disagrees with explicit cert pin */
        unisu_hap_format_hex_sha256(res.leaf_cert_sha256, out_hex);
        return 0;
    }

    /* Fail closed if strict trust-anchor policy is demanded without a verified HAP */
    if (require_root_ca)
        return -EACCES;

    if (has_env_cert)
        unisu_hap_format_hex_sha256(env_raw, out_hex);
    return 0;
}

static bool is_safe_mode_enabled(void)
{
    const char *ctl_path = getenv("UNISU_CTL_PATH");
    struct unisu_info_resp info;
    int fd;

    fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_SPAWN_DAEMON);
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

/* Point 3 & 4 shared cleanup: release all open FDs, hooks, PLT slots & queue, and module handles */
static void cleanup_all_slots_internal(bool unhook_inline)
{
    if (unhook_inline)
        spawnisk_bridge_unhook_all();
    (void)spawnisk_plt_restore_all();
    spawnisk_plt_reset();

    for (size_t i = 0U; i < g_mod_slot_count && i < SPAWNISK_MAX_LOADED_MODS; i++)
        teardown_slot(&g_mod_slots[i], true);
    g_mod_slot_count = 0U;
    memset(g_mod_slots, 0, sizeof(g_mod_slots));
    for (size_t i = 0U; i < SPAWNISK_MAX_LOADED_MODS; i++) {
        g_mod_slots[i].dir_fd = -1;
        for (size_t k = 0U; k < SPAWNISK_MAX_TRACKED_COMP_FD; k++)
            g_mod_slots[i].comp_fds[k] = -1;
    }
}

__attribute__((visibility("default")))
void spawnisk_rollback_all(void)
{
    cleanup_all_slots_internal(true);
}

__attribute__((visibility("default")))
void spawnisk_unload_all(void)
{
    cleanup_all_slots_internal(true);
}

__attribute__((visibility("default")))
size_t spawnisk_get_active_mod_count(void)
{
    size_t cnt = 0U;

    for (size_t i = 0U; i < g_mod_slot_count && i < SPAWNISK_MAX_LOADED_MODS; i++) {
        if (g_mod_slots[i].active)
            cnt++;
    }
    return cnt;
}

static bool stage_dir_is_safe(const char *d)
{
    if (!d || d[0] != '/')
        return false;
    if (strstr(d, "..") != NULL)
        return false;
    if (strncmp(d, "/tmp", 4U) == 0 ||
        strncmp(d, "/var/tmp", 8U) == 0 ||
        strncmp(d, "/dev/shm", 8U) == 0)
        return false;
    return true;
}

/* Point 1 (Startup) & Point 2 (Reload): tear down any stale generation cleanly before scan */
__attribute__((visibility("default")))
int spawnisk_on_stage31_pre(void *mgr, void *spawning_ctx)
{
    const char *mods_root = getenv("UNISU_MODULES_DIR");
    const char *stage_env = getenv("UNISU_STAGE_LIBS_DIR");
    const char *stage_dir = stage_dir_is_safe(stage_env) ? stage_env : UNISU_STAGE_LIBS_MNT;
    DIR *dp;
    struct dirent *de;
    bool any_matched = false;
    bool force_unmount = false;
    bool rollback_requested = false;

    char target_cert_hex[65];
    uint32_t target_uid = 0U;
    uint32_t target_gid = 0U;
    uint64_t target_atok = 0ULL;

    (void)mgr;
    /* Guardrail Point 2: ALWAYS unhook inline hooks before dlclose() of prior generation */
    cleanup_all_slots_internal(true);

    if (!extract_spawning_identity(spawning_ctx, g_cached_bundle, sizeof(g_cached_bundle),
                                   &target_uid, &target_gid, &target_atok))
        return 0;

    /* Fail-closed AppSpawn sandbox boundary: reject malformed or path-traversal bundle names */
    if (!spawnisk_bundle_name_valid(g_cached_bundle)) {
        detach_all_unisu_mounts();
        return -EINVAL;
    }

    if (is_safe_mode_enabled()) {
        detach_all_unisu_mounts();
        return 0;
    }

    if (resolve_target_cert_sha256(target_cert_hex) != 0) {
        detach_all_unisu_mounts();
        return -EACCES;
    }

    if (!mods_root || mods_root[0] == '\0')
        mods_root = UNISU_DEFAULT_MODULES_DIR;
    if (mods_root[0] != '/' || strstr(mods_root, "..") != NULL) {
        detach_all_unisu_mounts();
        return -EINVAL;
    }

    memset(&g_cached_args, 0, sizeof(g_cached_args));
    g_cached_args.struct_size = sizeof(g_cached_args);
    g_cached_args.proc_kind = SPAWNISK_PROC_APPSPAWN;
    g_cached_args.uid = target_uid;
    g_cached_args.gid = target_gid;
    g_cached_args.access_token_id = target_atok;
    g_cached_args.bundle_name = g_cached_bundle;
    g_cached_args.process_name = g_cached_bundle;
    g_cached_args.apl = "normal";
    snprintf(g_cached_sandbox, sizeof(g_cached_sandbox), "/mnt/sandbox/100/%s", g_cached_bundle);
    g_cached_args.sandbox_root = g_cached_sandbox;
    g_cached_args.seinfo = "default";

    dp = opendir_cloexec(mods_root);
    if (dp) {
        while ((de = readdir(dp)) != NULL && g_mod_slot_count < SPAWNISK_MAX_LOADED_MODS) {
            char mod_path[256];
            char disable_p[300];
            char scope_p[300];
            char so_p[320];
            char scope_buf[2049];
            struct stat sst;
            int sfd;
            size_t total_sr = 0U;
            char extra_b = 0;
            bool scope_bad = false;

            if (de->d_name[0] == '.')
                continue;
            if (snprintf(mod_path, sizeof(mod_path), "%s/%s", mods_root, de->d_name) >= (int)sizeof(mod_path))
                continue;
            if (snprintf(disable_p, sizeof(disable_p), "%s/disable", mod_path) >= (int)sizeof(disable_p))
                continue;
            if (access(disable_p, F_OK) == 0)
                continue;

            if (snprintf(scope_p, sizeof(scope_p), "%s/spawnisk/scope.conf", mod_path) >= (int)sizeof(scope_p))
                continue;

            /* Read scope.conf strictly with O_CLOEXEC | O_NOFOLLOW (<=2048 B, zero truncation, zero NUL) */
            sfd = open(scope_p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            if (sfd < 0)
                continue;
            if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode) ||
                (sst.st_mode & 0002) != 0 || sst.st_size <= 0 || sst.st_size > 2048) {
                close(sfd);
                continue;
            }
            while (total_sr < (size_t)sst.st_size) {
                ssize_t sr = read(sfd, scope_buf + total_sr, (size_t)sst.st_size - total_sr);
                if (sr < 0) {
                    if (errno == EINTR)
                        continue;
                    scope_bad = true;
                    break;
                }
                if (sr == 0) {
                    scope_bad = true;
                    break;
                }
                total_sr += (size_t)sr;
            }
            /* Reject file that grew past fstat size or contains embedded NUL bytes */
            if (!scope_bad && read(sfd, &extra_b, 1U) != 0)
                scope_bad = true;
            close(sfd);
            if (scope_bad || total_sr == 0U || memchr(scope_buf, '\0', total_sr) != NULL)
                continue;
            scope_buf[total_sr] = '\0';

            if (!spawnisk_scope_eval_ex(scope_buf, g_cached_bundle, g_cached_args.uid,
                                        target_cert_hex[0] ? target_cert_hex : NULL))
                continue;

            /* Prefer read-only staged EROFS library dir, then module arm64-v8a/entry.so */
            if (snprintf(so_p, sizeof(so_p), "%s/%s_entry.so", stage_dir, de->d_name) >= (int)sizeof(so_p) ||
                access(so_p, R_OK) != 0) {
                if (snprintf(so_p, sizeof(so_p), "%s/%s/entry.so", stage_dir, de->d_name) >= (int)sizeof(so_p) ||
                    access(so_p, R_OK) != 0) {
                    if (snprintf(so_p, sizeof(so_p), "%s/spawnisk/arm64-v8a/entry.so", mod_path) >= (int)sizeof(so_p))
                        continue;
                }
            }
            if (access(so_p, R_OK) != 0)
                continue;

            /* Refuse loading module entry via symlink or world-writable file */
            if (lstat(so_p, &sst) != 0 || !S_ISREG(sst.st_mode) || (sst.st_mode & 0002) != 0)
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
                    /* Point 3 (Error Rollback): release invalid module handle immediately */
                    dlclose(dlh);
                    continue;
                }

                slot = &g_mod_slots[g_mod_slot_count++];
                slot->active = true;
                slot->opt_force_unmount = false;
                slot->opt_dlclose = false;
                slot->dl_handle = dlh;
                slot->dir_fd = -1;
                slot->comp_fd_count = 0U;
                snprintf(slot->mod_path, sizeof(slot->mod_path), "%s", mod_path);
                slot->abi = abi;
                any_matched = true;

                if (abi->on_load)
                    abi->on_load(slot, &g_api_table);
                if (abi->pre_app_specialize)
                    abi->pre_app_specialize(slot, &g_cached_args);
                if (slot->opt_force_unmount)
                    force_unmount = true;

                /* Optional explicit fail-test rollback sentinel for 4-point zero-FD verification */
                {
                    const char *rb_env = getenv("SPAWNISK_FORCE_ROLLBACK");
                    if (rb_env && strcmp(rb_env, "1") == 0) {
                        rollback_requested = true;
                        break;
                    }
                }
            }
        }
        closedir(dp);
    }

    if (rollback_requested) {
        /* Point 3 (Error Rollback): guarantee 0 leaked FDs/handles on abort */
        spawnisk_rollback_all();
        detach_all_unisu_mounts();
        return -ECANCELED;
    }

    if (!any_matched || force_unmount)
        detach_all_unisu_mounts();

    return 0;
}

/* Point 2 (Reload): clean teardown + fresh Stage-31 scan with fd_delta == 0 */
__attribute__((visibility("default")))
int spawnisk_reload_modules(void *mgr, void *spawning_ctx)
{
    cleanup_all_slots_internal(true);
    return spawnisk_on_stage31_pre(mgr, spawning_ctx);
}

/* Point 4 (Unload / post-specialize): close all module dir_fds & honor dlclose */
__attribute__((visibility("default")))
int spawnisk_on_stage33_post(void *mgr, void *spawning_ctx)
{
    (void)mgr;
    (void)spawning_ctx;

    g_cached_args.uid = (uint32_t)getuid();
    g_cached_args.gid = (uint32_t)getgid();

    for (size_t i = 0U; i < g_mod_slot_count && i < SPAWNISK_MAX_LOADED_MODS; i++) {
        struct spawnisk_mod_slot *slot = &g_mod_slots[i];
        if (!slot->active)
            continue;
        if (slot->abi && slot->abi->post_app_specialize)
            slot->abi->post_app_specialize(slot, &g_cached_args);
        close_slot_fds(slot);
        if (slot->opt_dlclose)
            teardown_slot(slot, true);
    }
    return 0;
}

__attribute__((constructor))
static void spawnisk_plugin_register_hooks(void)
{
    ohos_add_appspawn_hook_fn add_hook =
        (ohos_add_appspawn_hook_fn)dlsym(RTLD_DEFAULT, "AddAppSpawnHook");

    for (size_t i = 0U; i < SPAWNISK_MAX_LOADED_MODS; i++) {
        g_mod_slots[i].dir_fd = -1;
        for (size_t k = 0U; k < SPAWNISK_MAX_TRACKED_COMP_FD; k++)
            g_mod_slots[i].comp_fds[k] = -1;
    }

    if (add_hook) {
        (void)add_hook(OHOS_STAGE_CHILD_SANDBOX, OHOS_PRIO_SPAWNISK_PRE, spawnisk_on_stage31_pre);
        (void)add_hook(OHOS_STAGE_CHILD_POST_RELY, OHOS_PRIO_SPAWNISK_POST, spawnisk_on_stage33_post);
    }
}

__attribute__((destructor))
static void spawnisk_plugin_destructor(void)
{
    spawnisk_unload_all();
}

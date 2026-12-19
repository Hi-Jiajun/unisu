// SPDX-License-Identifier: Apache-2.0
/*
 * omnisu_phase2.c - Phase 2 Systemless Minimal Leaf-Subtree Engine, 3-Tier
 * Anti-Bootloop Safe-Mode Fuse, HarmonyOS /dev/__parameters__ resetprop,
 * Auto-Umount Namespace Detacher, and OmniKPM Telemetry CLI.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "omnisu_config_io.h"
#include "omnisu_core_logic.h"
#include "omnisu_ctl_client.h"
#include "omnisu_ohos_param.h"
#include "omnisu_phase2_ops.h"

#define OMNISU_MAX_MODULES OMNISU_P2_MAX_MODULES

static int p2_mkdir_p(const char *dir_path, mode_t mode)
{
    return p2_mkdir_p_checked(dir_path, mode);
}

static int p2_write_atomic(const char *path, const void *data, size_t len, mode_t mode)
{
    return omnisu_cfg_write_atomic(path, data, len, mode);
}

static uint32_t p2_read_u32_file(const char *path)
{
    char buf[32] = { 0 };
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0U;
    if (read(fd, buf, sizeof(buf) - 1U) <= 0) {
        close(fd);
        return 0U;
    }
    close(fd);
    return (uint32_t)strtoul(buf, NULL, 10);
}

static int p2_remove_tree_safe(const char *dir_path)
{
    return p2_remove_tree_safe_checked(dir_path);
}

/* Detach all registered Systemless mounts in reverse order inside isolated CLONE_NEWNS */
int omnisu_detach_registered_mounts(const char *ctl_path)
{
    struct omnisu_mount_entry_req req;
    int fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
    uint32_t total;

    if (fd < 0)
        return -errno;

    memset(&req, 0, sizeof(req));
    req.index = 0U;
    if (ioctl(fd, OMNISU_IOC_GET_MOUNT_AT, &req) != 0 || req.total_count == 0U) {
        close(fd);
        return 0;
    }

    total = req.total_count;
    for (uint32_t rev = total; rev > 0U; rev--) {
        memset(&req, 0, sizeof(req));
        req.index = rev - 1U;
        if (ioctl(fd, OMNISU_IOC_GET_MOUNT_AT, &req) == 0 && req.target_path[0] == '/')
            (void)umount2(req.target_path, MNT_DETACH);
    }
    close(fd);
    return 0;
}

static int p2_open_ctl_real_cb(const char *ctl_path, uint32_t role, void *udata)
{
    int fd;

    (void)udata;
    errno = 0;
    fd = omnisu_open_ctl_fd(ctl_path, role);
    if (fd >= 0)
        return fd;
    return (errno != 0) ? -errno : -EACCES;
}

static int cmp_str_ptr(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

int omnisu_cmd_post_fs_data(int argc, char **argv)
{
    const char *ctl_path = "/dev/omnisu_ctl";
    const char *root_dir = OMNISU_DEFAULT_ROOT_DIR;
    const char *mod_dir = OMNISU_DEFAULT_MODULES_DIR;
    const char *sys_root = "";
    char boot_cnt_path[320];
    char safe_flag_path[320];
    char disable_all_path[320];
    uint32_t prev_attempts;
    bool safe_exists = false;
    bool disable_all_exists = false;
    bool manual_safe;
    struct p2_mod_ctx *ctx;
    DIR *mdp;
    struct dirent *de;

    bool explicit_dev = false;
    int mount_rc = 0;
    int ctl_rc;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            ctl_path = argv[++i];
            explicit_dev = true;
        } else if (strcmp(argv[i], "--root-dir") == 0 && i + 1 < argc)
            root_dir = argv[++i];
        else if (strcmp(argv[i], "--modules-dir") == 0 && i + 1 < argc)
            mod_dir = argv[++i];
        else if (strcmp(argv[i], "--sys-root") == 0 && i + 1 < argc)
            sys_root = argv[++i];
    }

    if (p2_mkdir_p(root_dir, 0700) != 0 || p2_mkdir_p(mod_dir, 0755) != 0) {
        fprintf(stderr, "OMNISU_POST_FS_DATA_FAIL stage=mkdir\n");
        return 1;
    }
    if (snprintf(boot_cnt_path, sizeof(boot_cnt_path), "%s/boot_attempt", root_dir) >= (int)sizeof(boot_cnt_path) ||
        snprintf(safe_flag_path, sizeof(safe_flag_path), "%s/.safe_mode", root_dir) >= (int)sizeof(safe_flag_path) ||
        snprintf(disable_all_path, sizeof(disable_all_path), "%s/.disable_all", mod_dir) >= (int)sizeof(disable_all_path)) {
        fprintf(stderr, "OMNISU_POST_FS_DATA_FAIL stage=path_len\n");
        return 1;
    }

    prev_attempts = p2_read_u32_file(boot_cnt_path);
    {
        char cbuf[32];
        int clen = snprintf(cbuf, sizeof(cbuf), "%u\n", prev_attempts + 1U);
        if (clen <= 0 || p2_write_atomic(boot_cnt_path, cbuf, (size_t)clen, 0600) != 0) {
            fprintf(stderr, "OMNISU_POST_FS_DATA_FAIL stage=boot_cnt\n");
            return 1;
        }
    }

    {
        int frc = p2_ops_access_exists_checked(NULL, safe_flag_path, &safe_exists);
        if (frc == 0)
            frc = p2_ops_access_exists_checked(NULL, disable_all_path, &disable_all_exists);
        if (frc != 0) {
            fprintf(stderr, "OMNISU_POST_FS_DATA_FAIL stage=safe_flag rc=%d\n", frc);
            return 1;
        }
        manual_safe = safe_exists || disable_all_exists;
    }
    ctx = calloc(1U, sizeof(*ctx));
    if (!ctx)
        return 1;
    ctx->ctl_fd = -1;
    if (omnisu_copy_cstr_exact(ctx->sys_root, sizeof(ctx->sys_root), sys_root) != 0 ||
        snprintf(ctx->stage_root, sizeof(ctx->stage_root), "%s/.replace_stage", root_dir) >= (int)sizeof(ctx->stage_root)) {
        free(ctx);
        fprintf(stderr, "OMNISU_POST_FS_DATA_FAIL stage=ctx_path\n");
        return 1;
    }
    ctl_rc = p2_open_ctl_checked(ctl_path, explicit_dev, p2_open_ctl_real_cb, NULL, &ctx->ctl_fd);
    if (ctl_rc != 0) {
        fprintf(stderr, "OMNISU_POST_FS_DATA_FAIL stage=open_ctl rc=%d\n", ctl_rc);
        free(ctx);
        return 1;
    }
    if (ctx->ctl_fd >= 0 && ioctl(ctx->ctl_fd, OMNISU_IOC_CLEAR_MOUNTS) != 0) {
        fprintf(stderr, "OMNISU_POST_FS_DATA_FAIL stage=clear_mounts errno=%d\n", errno);
        close(ctx->ctl_fd);
        free(ctx);
        return 1;
    }

    if (omnisu_should_trigger_boot_fuse(prev_attempts, manual_safe)) {
        uint32_t sm_one = 1U;
        (void)p2_write_atomic(safe_flag_path, "1\n", 2U, 0600);
        if (ctx->ctl_fd >= 0)
            (void)ioctl(ctx->ctl_fd, OMNISU_IOC_SET_SAFE_MODE, &sm_one);

        mdp = opendir(mod_dir);
        if (mdp) {
            while ((de = readdir(mdp)) != NULL) {
                char dis_file[384];
                struct stat st;
                if (de->d_name[0] == '.')
                    continue;
                if (snprintf(dis_file, sizeof(dis_file), "%s/%s", mod_dir, de->d_name) < (int)sizeof(dis_file) &&
                    stat(dis_file, &st) == 0 && S_ISDIR(st.st_mode)) {
                    char df[400];
                    if (snprintf(df, sizeof(df), "%s/disable", dis_file) < (int)sizeof(df))
                        (void)p2_write_atomic(df, "safe_mode\n", 10U, 0644);
                }
            }
            closedir(mdp);
        }
        printf("OMNISU_SAFE_MODE_FUSE_TRIGGERED attempts=%u\n", prev_attempts + 1U);
        if (ctx->ctl_fd >= 0)
            close(ctx->ctl_fd);
        free(ctx);
        return 0;
    }

    mdp = opendir(mod_dir);
    if (!mdp) {
        fprintf(stderr, "OMNISU_POST_FS_DATA_FAIL stage=opendir_modules errno=%d\n", errno);
        if (ctx->ctl_fd >= 0)
            close(ctx->ctl_fd);
        free(ctx);
        return 1;
    }
    for (;;) {
        char mp[320];
        char flag_p[384];
        struct stat st;

        errno = 0;
        de = readdir(mdp);
        if (!de) {
            if (errno != 0)
                mount_rc = -errno;
            break;
        }
        if (de->d_name[0] == '.')
            continue;
        if (snprintf(mp, sizeof(mp), "%s/%s", mod_dir, de->d_name) >= (int)sizeof(mp)) {
            mount_rc = -ENAMETOOLONG;
            break;
        }
        if (lstat(mp, &st) != 0) {
            mount_rc = -errno;
            break;
        }
        if (!S_ISDIR(st.st_mode))
            continue;

        {
            bool flag_exists = false;
            if (snprintf(flag_p, sizeof(flag_p), "%s/remove", mp) >= (int)sizeof(flag_p)) {
                mount_rc = -ENAMETOOLONG;
                break;
            }
            mount_rc = p2_ops_access_exists_checked(ctx, flag_p, &flag_exists);
            if (mount_rc != 0)
                break;
            if (flag_exists) {
                mount_rc = p2_remove_tree_safe(mp);
                if (mount_rc != 0)
                    break;
                continue;
            }
            if (snprintf(flag_p, sizeof(flag_p), "%s/disable", mp) >= (int)sizeof(flag_p)) {
                mount_rc = -ENAMETOOLONG;
                break;
            }
            mount_rc = p2_ops_access_exists_checked(ctx, flag_p, &flag_exists);
            if (mount_rc != 0)
                break;
            if (flag_exists)
                continue;
            if (snprintf(flag_p, sizeof(flag_p), "%s/skip_mount", mp) >= (int)sizeof(flag_p)) {
                mount_rc = -ENAMETOOLONG;
                break;
            }
            mount_rc = p2_ops_access_exists_checked(ctx, flag_p, &flag_exists);
            if (mount_rc != 0)
                break;
            if (flag_exists)
                continue;
        }

        if (ctx->mod_count >= OMNISU_MAX_MODULES) {
            mount_rc = -ENOSPC;
            break;
        }
        snprintf(ctx->mod_paths[ctx->mod_count++], sizeof(ctx->mod_paths[0]), "%s", mp);
    }
    closedir(mdp);
    if (mount_rc != 0) {
        fprintf(stderr, "OMNISU_POST_FS_DATA_FAIL stage=scan_modules rc=%d\n", mount_rc);
        if (ctx->ctl_fd >= 0)
            close(ctx->ctl_fd);
        free(ctx);
        return 1;
    }

    if (ctx->mod_count > 1U)
        qsort(ctx->mod_paths, ctx->mod_count, sizeof(ctx->mod_paths[0]), cmp_str_ptr);

    mount_rc = p2_apply_part_roots_checked(ctx);
    if (mount_rc != 0) {
        struct p2_rollback_result rb;
        (void)p2_rollback_applied_mounts_ex(ctx, mount_rc, &rb);
        fprintf(stderr,
                "OMNISU_POST_FS_DATA_FAIL rc=%d rollback_rc=%d rolled_back=%zu "
                "residual=%zu residual_mounts=%zu residual_stage_dirs=%zu\n",
                rb.primary_rc, rb.first_rollback_rc, rb.actual_rolled_back,
                rb.residual_count, rb.residual_mounts, rb.residual_stage_dirs);
        if (ctx->ctl_fd >= 0)
            close(ctx->ctl_fd);
        free(ctx);
        return 1;
    }

    printf("OMNISU_POST_FS_DATA_OK modules=%zu bind_files=%u overlay_dirs=%u\n",
           ctx->mod_count, ctx->bind_count, ctx->ovl_count);
    if (ctx->ctl_fd >= 0)
        close(ctx->ctl_fd);
    free(ctx);
    return 0;
}

int omnisu_cmd_boot_completed(int argc, char **argv)
{
    const char *ctl_path = "/dev/omnisu_ctl";
    const char *root_dir = OMNISU_DEFAULT_ROOT_DIR;
    bool clear_safe = false;
    char boot_cnt_path[320];
    char safe_flag_path[320];

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc)
            ctl_path = argv[++i];
        else if (strcmp(argv[i], "--root-dir") == 0 && i + 1 < argc)
            root_dir = argv[++i];
        else if (strcmp(argv[i], "--clear-safe-mode") == 0)
            clear_safe = true;
    }

    snprintf(boot_cnt_path, sizeof(boot_cnt_path), "%s/boot_attempt", root_dir);
    snprintf(safe_flag_path, sizeof(safe_flag_path), "%s/.safe_mode", root_dir);
    if (p2_write_atomic(boot_cnt_path, "0\n", 2U, 0600) != 0)
        return 1;

    if (clear_safe) {
        uint32_t sm_zero = 0U;
        int fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
        (void)unlink(safe_flag_path);
        if (fd >= 0) {
            (void)ioctl(fd, OMNISU_IOC_SET_SAFE_MODE, &sm_zero);
            close(fd);
        }
    }
    printf("OMNISU_BOOT_COMPLETED_ACK attempts=0\n");
    return 0;
}

static int p2_flock_ex(int fd)
{
    for (;;) {
        if (flock(fd, LOCK_EX) == 0)
            return 0;
        if (errno == EINTR)
            continue;
        return -errno;
    }
}

static int p2_rw_single_ws(const char *ws_file, const char *key, const char *val,
                           bool create_if_missing, char *out_val, size_t out_cap)
{
    struct stat st;
    void *mem;
    int fd = open(ws_file, (val ? O_RDWR : O_RDONLY) | O_CLOEXEC | O_NOFOLLOW);
    int rc;

    if (fd < 0)
        return -errno;
    if (val) {
        rc = p2_flock_ex(fd);
        if (rc != 0) {
            close(fd);
            return rc;
        }
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= (off_t)sizeof(struct omnisu_ohos_trie_hdr)) {
        if (val)
            (void)flock(fd, LOCK_UN);
        close(fd);
        return -EINVAL;
    }
    mem = mmap(NULL, (size_t)st.st_size, val ? (PROT_READ | PROT_WRITE) : PROT_READ,
               MAP_SHARED, fd, 0);
    if (mem == MAP_FAILED) {
        rc = -errno;
        if (val)
            (void)flock(fd, LOCK_UN);
        close(fd);
        return rc;
    }

    if (val) {
        rc = omnisu_param_ws_set(mem, (size_t)st.st_size, key, val, create_if_missing);
        if (rc == 0 && msync(mem, (size_t)st.st_size, MS_SYNC) != 0)
            rc = -errno;
    } else {
        rc = omnisu_param_ws_get(mem, (size_t)st.st_size, key, out_val, out_cap);
    }
    (void)munmap(mem, (size_t)st.st_size);
    if (val)
        (void)flock(fd, LOCK_UN);
    close(fd);
    return rc;
}

int omnisu_cmd_resetprop(int argc, char **argv)
{
    const char *ws_dir = "/dev/__parameters__";
    const char *ws_file = NULL;
    const char *init_ws = NULL;
    uint32_t init_sz = 65536U;
    const char *pos_args[2] = { NULL, NULL };
    int npos = 0;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--ws-dir") == 0 && i + 1 < argc)
            ws_dir = argv[++i];
        else if (strcmp(argv[i], "--ws-file") == 0 && i + 1 < argc)
            ws_file = argv[++i];
        else if (strcmp(argv[i], "--init-ws") == 0 && i + 1 < argc)
            init_ws = argv[++i];
        else if (strcmp(argv[i], "--size") == 0 && i + 1 < argc)
            init_sz = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "-n") == 0)
            continue;
        else if (npos < 2)
            pos_args[npos++] = argv[i];
    }

    if (init_ws) {
        void *mem;
        int fd;
        int rc = 0;

        if (p2_mkdir_p(ws_dir, 0755) != 0)
            return 1;
        fd = open(init_ws, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0644);
        if (fd < 0)
            return 1;
        if (p2_flock_ex(fd) != 0) {
            close(fd);
            return 1;
        }
        if (ftruncate(fd, (off_t)init_sz) != 0) {
            (void)flock(fd, LOCK_UN);
            close(fd);
            return 1;
        }
        mem = mmap(NULL, init_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (mem == MAP_FAILED) {
            (void)flock(fd, LOCK_UN);
            close(fd);
            return 1;
        }
        rc = omnisu_param_ws_init(mem, init_sz);
        if (rc == 0 && msync(mem, init_sz, MS_SYNC) != 0)
            rc = -errno;
        (void)munmap(mem, init_sz);
        (void)flock(fd, LOCK_UN);
        close(fd);
        return (rc == 0) ? 0 : 1;
    }

    if (npos < 1) {
        fprintf(stderr, "Usage: omnisu resetprop [--ws-dir DIR|--ws-file FILE] <key> [value]\n");
        return 2;
    }

    if (ws_file) {
        char val_buf[OMNISU_PARAM_CONST_VALUE_MAX];
        int rc = p2_rw_single_ws(ws_file, pos_args[0], pos_args[1], true, val_buf, sizeof(val_buf));
        if (rc != 0)
            return 1;
        if (!pos_args[1])
            printf("%s\n", val_buf);
        return 0;
    }

    /* Scan /dev/__parameters__/u:object_r:* shards */
    {
        DIR *dp = opendir(ws_dir);
        struct dirent *de;
        char val_buf[OMNISU_PARAM_CONST_VALUE_MAX];
        char fallback_ws[384];

        if (!dp)
            return 1;
        while ((de = readdir(dp)) != NULL) {
            char fp[384];
            if (strncmp(de->d_name, "u:object_r:", 11U) != 0)
                continue;
            if (snprintf(fp, sizeof(fp), "%s/%s", ws_dir, de->d_name) >= (int)sizeof(fp))
                continue;
            if (p2_rw_single_ws(fp, pos_args[0], pos_args[1], false, val_buf, sizeof(val_buf)) == 0) {
                closedir(dp);
                if (!pos_args[1])
                    printf("%s\n", val_buf);
                return 0;
            }
        }
        closedir(dp);

        if (pos_args[1]) {
            snprintf(fallback_ws, sizeof(fallback_ws), "%s/u:object_r:default_param:s0", ws_dir);
            if (p2_rw_single_ws(fallback_ws, pos_args[0], pos_args[1], true, val_buf, sizeof(val_buf)) == 0)
                return 0;
        }
    }
    return 1;
}

int omnisu_cmd_mounts(int argc, char **argv)
{
    const char *ctl_path = "/dev/omnisu_ctl";
    struct omnisu_mount_entry_req req;
    int fd;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc)
            ctl_path = argv[++i];
    }
    fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
    if (fd < 0)
        return 1;

    memset(&req, 0, sizeof(req));
    req.index = 0U;
    if (ioctl(fd, OMNISU_IOC_GET_MOUNT_AT, &req) != 0) {
        close(fd);
        return 1;
    }
    if (req.total_count == 0U) {
        printf("mounts_total=0\n");
        close(fd);
        return 0;
    }

    for (uint32_t idx = 0U; idx < req.total_count; idx++) {
        struct omnisu_mount_entry_req item;
        memset(&item, 0, sizeof(item));
        item.index = idx;
        if (ioctl(fd, OMNISU_IOC_GET_MOUNT_AT, &item) == 0) {
            const char *kstr = "overlay_dir";
            if (item.mount_kind == OMNISU_MNT_BIND_FILE)
                kstr = "bind_file";
            else if (item.mount_kind == OMNISU_MNT_STAGE_EROFS)
                kstr = "stage_erofs";
            printf("idx=%u kind=%s target=%s\n", item.index, kstr, item.target_path);
        }
    }
    close(fd);
    return 0;
}

int omnisu_cmd_kpm(int argc, char **argv)
{
    const char *ctl_path = "/dev/omnisu_ctl";
    struct omnisu_kpm_info_req req;
    int fd;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc)
            ctl_path = argv[++i];
    }
    fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
    if (fd < 0)
        return 1;

    memset(&req, 0, sizeof(req));
    req.index = 0U;
    if (ioctl(fd, OMNISU_IOC_GET_KPM_INFO, &req) != 0) {
        close(fd);
        return 1;
    }
    printf("omnikpm_active=%u slot=0 name=%s version=%s abi=%u invokes=%" PRIu64 "\n",
           req.active_count, req.name, req.version, req.abi_version,
           (uint64_t)req.invoke_count);
    close(fd);
    return 0;
}

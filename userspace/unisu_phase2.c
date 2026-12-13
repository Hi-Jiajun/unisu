// SPDX-License-Identifier: Apache-2.0
/*
 * unisu_phase2.c - Phase 2 Systemless Minimal Leaf-Subtree Engine, 3-Tier
 * Anti-Bootloop Safe-Mode Fuse, HarmonyOS /dev/__parameters__ resetprop,
 * Auto-Umount Namespace Detacher, and UniKPM Telemetry CLI.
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
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "unisu_config_io.h"
#include "unisu_core_logic.h"
#include "unisu_ctl_client.h"
#include "unisu_ohos_param.h"
#include "unisu_phase2_ops.h"

#define UNISU_MAX_MODULES 64U

static void p2_mkdir_p(const char *dir_path, mode_t mode)
{
    char tmp[320];
    size_t len;
    size_t i;

    if (!dir_path)
        return;
    len = strlen(dir_path);
    if (len == 0U || len >= sizeof(tmp))
        return;
    memcpy(tmp, dir_path, len + 1U);
    for (i = 1U; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, mode);
            tmp[i] = '/';
        }
    }
    (void)mkdir(tmp, mode);
}

static int p2_write_atomic(const char *path, const void *data, size_t len, mode_t mode)
{
    return unisu_cfg_write_atomic(path, data, len, mode);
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
    DIR *dp = opendir(dir_path);
    struct dirent *de;

    if (!dp)
        return -errno;
    while ((de = readdir(dp)) != NULL) {
        char child[384];
        struct stat st;

        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name) >= (int)sizeof(child))
            continue;
        if (lstat(child, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode))
            (void)p2_remove_tree_safe(child);
        else
            (void)unlink(child);
    }
    closedir(dp);
    return rmdir(dir_path);
}

/* Detach all registered Systemless mounts in reverse order inside isolated CLONE_NEWNS */
int unisu_detach_registered_mounts(const char *ctl_path)
{
    struct unisu_mount_entry_req req;
    int fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);
    uint32_t total;

    if (fd < 0)
        return -errno;

    memset(&req, 0, sizeof(req));
    req.index = 0U;
    if (ioctl(fd, UNISU_IOC_GET_MOUNT_AT, &req) != 0 || req.total_count == 0U) {
        close(fd);
        return 0;
    }

    total = req.total_count;
    for (uint32_t rev = total; rev > 0U; rev--) {
        memset(&req, 0, sizeof(req));
        req.index = rev - 1U;
        if (ioctl(fd, UNISU_IOC_GET_MOUNT_AT, &req) == 0 && req.target_path[0] == '/')
            (void)umount2(req.target_path, MNT_DETACH);
    }
    close(fd);
    return 0;
}

static int p2_register_mount(int ctl_fd, const char *logical_path, uint32_t kind)
{
    struct unisu_mount_entry_req req;

    if (ctl_fd < 0)
        return 0;
    memset(&req, 0, sizeof(req));
    req.mount_kind = kind;
    snprintf(req.target_path, sizeof(req.target_path), "%s", logical_path);
    return (ioctl(ctl_fd, UNISU_IOC_ADD_MOUNT_PATH, &req) == 0) ? 0 : -errno;
}

struct p2_mod_ctx {
    size_t mod_count;
    char   mod_paths[UNISU_MAX_MODULES][256];
    char   sys_root[128];   /* "" for real "/", or prefix like "/mnt/test_sysroot" */
    char   stage_root[256]; /* Clean staging area for .replace masked directories */
    int    ctl_fd;
    uint32_t bind_count;
    uint32_t ovl_count;
    uint32_t replace_seq;
};

static int p2_copy_entry_no_replace(const char *src_dir, const char *dst_dir)
{
    DIR *dp = opendir(src_dir);
    struct dirent *de;
    mode_t old_mask;

    if (!dp)
        return -errno;
    /*
     * Preserve exact source mode bits (0755/0644/0444/0600) for .replace staged
     * system overlays without calling chmod()/fchmod(), even when the single-threaded
     * unisu CLI runs under a restrictive umask such as 0077.
     */
    old_mask = umask(0);
    p2_mkdir_p(dst_dir, 0755);

    while ((de = readdir(dp)) != NULL) {
        char sp[448];
        char dp_out[448];
        struct stat st;

        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
            strcmp(de->d_name, ".replace") == 0)
            continue;
        if (snprintf(sp, sizeof(sp), "%s/%s", src_dir, de->d_name) >= (int)sizeof(sp) ||
            snprintf(dp_out, sizeof(dp_out), "%s/%s", dst_dir, de->d_name) >= (int)sizeof(dp_out))
            continue;
        if (lstat(sp, &st) != 0)
            continue;

        if (S_ISDIR(st.st_mode)) {
            (void)p2_copy_entry_no_replace(sp, dp_out);
        } else if (S_ISLNK(st.st_mode)) {
            char lbuf[384];
            ssize_t ln = readlink(sp, lbuf, sizeof(lbuf) - 1U);
            if (ln > 0) {
                lbuf[ln] = '\0';
                (void)unlink(dp_out);
                if (symlink(lbuf, dp_out) != 0) {
                    /* Best-effort overlay symlink staging; continue remaining entries. */
                }
            }
        } else if (S_ISREG(st.st_mode)) {
            int sfd = open(sp, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
            struct stat fst;
            int dfd;
            char buf[4096];
            ssize_t r;
            bool copy_ok = true;
            if (sfd < 0)
                continue;
            if (fstat(sfd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
                close(sfd);
                continue;
            }
            (void)unlink(dp_out);
            dfd = open(dp_out, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                       fst.st_mode & (mode_t)0777);
            if (dfd >= 0) {
                while ((r = read(sfd, buf, sizeof(buf))) != 0) {
                    size_t off = 0U;
                    if (r < 0) {
                        if (errno == EINTR)
                            continue;
                        copy_ok = false;
                        break;
                    }
                    while (off < (size_t)r) {
                        ssize_t w = write(dfd, buf + off, (size_t)r - off);
                        if (w <= 0) {
                            if (w < 0 && errno == EINTR)
                                continue;
                            copy_ok = false;
                            break;
                        }
                        off += (size_t)w;
                    }
                    if (!copy_ok)
                        break;
                }
                close(dfd);
                if (!copy_ok)
                    (void)unlink(dp_out);
            }
            close(sfd);
        }
    }
    closedir(dp);
    (void)umask(old_mask);
    return 0;
}

static void p2_join_sys(const struct p2_mod_ctx *ctx, const char *logical_path,
                        char *out, size_t cap)
{
    if (ctx->sys_root[0] == '\0' || strcmp(ctx->sys_root, "/") == 0)
        snprintf(out, cap, "%s", logical_path);
    else
        snprintf(out, cap, "%s%s", ctx->sys_root, logical_path);
}

static bool p2_dir_needs_leaf_overlay(const struct p2_mod_ctx *ctx, const char *rel_no_slash,
                                      bool *out_has_replace)
{
    char real_target_dir[384];
    char logical[256];
    bool need_ovl = false;

    *out_has_replace = false;
    snprintf(logical, sizeof(logical), "/%s", rel_no_slash);
    p2_join_sys(ctx, logical, real_target_dir, sizeof(real_target_dir));

    for (size_t m = 0U; m < ctx->mod_count; m++) {
        char mdir[384];
        char rep_flag[400];
        DIR *dp;
        struct dirent *de;

        if (snprintf(mdir, sizeof(mdir), "%s/%s", ctx->mod_paths[m], rel_no_slash) >= (int)sizeof(mdir))
            continue;
        dp = opendir(mdir);
        if (!dp)
            continue;

        if (snprintf(rep_flag, sizeof(rep_flag), "%s/.replace", mdir) < (int)sizeof(rep_flag) &&
            access(rep_flag, F_OK) == 0) {
            *out_has_replace = true;
            need_ovl = true;
            closedir(dp);
            return true;
        }

        while ((de = readdir(dp)) != NULL) {
            char mchild[448];
            char orig_child[448];
            struct stat mst;
            struct stat ost;

            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                continue;
            if (snprintf(mchild, sizeof(mchild), "%s/%s", mdir, de->d_name) < (int)sizeof(mchild) &&
                lstat(mchild, &mst) == 0 && S_ISLNK(mst.st_mode)) {
                need_ovl = true;
                break;
            }
            if (snprintf(orig_child, sizeof(orig_child), "%s/%s", real_target_dir, de->d_name) < (int)sizeof(orig_child)) {
                if (lstat(orig_child, &ost) != 0 || S_ISLNK(ost.st_mode)) {
                    need_ovl = true;
                    break;
                }
            }
        }
        closedir(dp);
        if (need_ovl)
            return true;
    }
    return false;
}

static int p2_mount_subtree(struct p2_mod_ctx *ctx, const char *rel_no_slash)
{
    char logical[256];
    char real_target[384];
    bool has_replace = false;

    if (snprintf(logical, sizeof(logical), "/%s", rel_no_slash) >= (int)sizeof(logical))
        return -ENAMETOOLONG;
    p2_join_sys(ctx, logical, real_target, sizeof(real_target));

    /* Check if this directory requires a leaf OverlayFS (new filenames, symlinks, or .replace) */
    if (p2_dir_needs_leaf_overlay(ctx, rel_no_slash, &has_replace)) {
        char mdirs[UNISU_MAX_MODULES][384];
        const char *mod_ptrs[UNISU_MAX_MODULES];
        size_t layers = 0U;

        /* Enforce : never mount OverlayFS on top-level roots or Tier-0 64KB hot library dirs */
        if (unisu_validate_mount_target(logical, sizeof(logical), UNISU_MNT_OVERLAY_DIR) != 0) {
            fprintf(stderr, "unisu post-fs-data: skipped forbidden Tier-0/top-level overlay on %s\n", logical);
            return 0;
        }

        /* Higher-index modules take precedence; stop collecting once a .replace layer is reached */
        for (size_t r = ctx->mod_count; r > 0U; r--) {
            struct stat st;
            char rep_flag[400];
            if (snprintf(mdirs[layers], sizeof(mdirs[layers]), "%s/%s",
                         ctx->mod_paths[r - 1U], rel_no_slash) < (int)sizeof(mdirs[layers]) &&
                stat(mdirs[layers], &st) == 0 && S_ISDIR(st.st_mode)) {
                mod_ptrs[layers] = mdirs[layers];
                layers++;
                if (has_replace &&
                    snprintf(rep_flag, sizeof(rep_flag), "%s/.replace", mdirs[layers - 1U]) < (int)sizeof(rep_flag) &&
                    access(rep_flag, F_OK) == 0)
                    break;
            }
        }
        if (layers == 0U)
            return 0;

        if (has_replace) {
            /* Mask original real_target and hide .replace sentinel via clean read-only staged dir */
            char stage_dir[320];
            if (snprintf(stage_dir, sizeof(stage_dir), "%s/rep_%u",
                         ctx->stage_root, ctx->replace_seq++) >= (int)sizeof(stage_dir))
                return -ENAMETOOLONG;
            (void)p2_remove_tree_safe(stage_dir);
            {
                mode_t stg_old_mask = umask(0022);
                p2_mkdir_p(stage_dir, 0755);
                (void)umask(stg_old_mask);
            }
            for (size_t k = layers; k > 0U; k--)
                (void)p2_copy_entry_no_replace(mod_ptrs[k - 1U], stage_dir);
            if (mount(stage_dir, real_target, NULL, MS_BIND, NULL) == 0) {
                (void)mount(NULL, real_target, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL);
                (void)p2_register_mount(ctx->ctl_fd, logical, UNISU_MNT_OVERLAY_DIR);
                ctx->ovl_count++;
            }
            return 0;
        }

        {
            char lower_opt[2048];
            if (unisu_build_overlay_lowerdir(lower_opt, sizeof(lower_opt),
                                             mod_ptrs, layers, real_target, false) != 0)
                return -ENAMETOOLONG;
            if (mount("overlay", real_target, "overlay", MS_RDONLY, lower_opt) == 0) {
                (void)p2_register_mount(ctx->ctl_fd, logical, UNISU_MNT_OVERLAY_DIR);
                ctx->ovl_count++;
            }
        }
        return 0;
    }

    /* Otherwise all module entries already exist in real_target:
     * bind-mount modified regular files individually and recurse into subdirectories! */
    {
        DIR *tdp = opendir(real_target);
        struct dirent *tde;
        if (!tdp)
            return 0;

        while ((tde = readdir(tdp)) != NULL) {
            char child_rel[320];
            char child_real[448];
            char child_logical[256];
            struct stat tst;
            int winner = -1;

            if (strcmp(tde->d_name, ".") == 0 || strcmp(tde->d_name, "..") == 0)
                continue;
            if (snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_no_slash, tde->d_name) >= (int)sizeof(child_rel))
                continue;
            if (snprintf(child_logical, sizeof(child_logical), "/%s", child_rel) >= (int)sizeof(child_logical))
                continue;
            p2_join_sys(ctx, child_logical, child_real, sizeof(child_real));
            if (lstat(child_real, &tst) != 0)
                continue;

            for (size_t m = 0U; m < ctx->mod_count; m++) {
                char mc[448];
                if (snprintf(mc, sizeof(mc), "%s/%s", ctx->mod_paths[m], child_rel) < (int)sizeof(mc) &&
                    access(mc, F_OK) == 0)
                    winner = (int)m;
            }
            if (winner < 0)
                continue;

            if (S_ISDIR(tst.st_mode)) {
                (void)p2_mount_subtree(ctx, child_rel);
            } else if (S_ISREG(tst.st_mode)) {
                char win_file[448];
                if (unisu_validate_mount_target(child_logical, sizeof(child_logical), UNISU_MNT_BIND_FILE) != 0)
                    continue;
                snprintf(win_file, sizeof(win_file), "%s/%s", ctx->mod_paths[winner], child_rel);
                if (mount(win_file, child_real, NULL, MS_BIND, NULL) == 0) {
                    (void)mount(NULL, child_real, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL);
                    (void)p2_register_mount(ctx->ctl_fd, child_logical, UNISU_MNT_BIND_FILE);
                    ctx->bind_count++;
                }
            }
        }
        closedir(tdp);
    }
    return 0;
}

static int cmp_str_ptr(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

int unisu_cmd_post_fs_data(int argc, char **argv)
{
    static const char *const part_roots[] = { "system", "vendor", "sys_prod", "chip_prod" };
    const char *ctl_path = "/dev/unisu_ctl";
    const char *root_dir = UNISU_DEFAULT_ROOT_DIR;
    const char *mod_dir = UNISU_DEFAULT_MODULES_DIR;
    const char *sys_root = "";
    char boot_cnt_path[320];
    char safe_flag_path[320];
    char disable_all_path[320];
    uint32_t prev_attempts;
    bool manual_safe;
    struct p2_mod_ctx *ctx;
    DIR *mdp;
    struct dirent *de;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc)
            ctl_path = argv[++i];
        else if (strcmp(argv[i], "--root-dir") == 0 && i + 1 < argc)
            root_dir = argv[++i];
        else if (strcmp(argv[i], "--modules-dir") == 0 && i + 1 < argc)
            mod_dir = argv[++i];
        else if (strcmp(argv[i], "--sys-root") == 0 && i + 1 < argc)
            sys_root = argv[++i];
    }

    p2_mkdir_p(root_dir, 0700);
    p2_mkdir_p(mod_dir, 0755);
    snprintf(boot_cnt_path, sizeof(boot_cnt_path), "%s/boot_attempt", root_dir);
    snprintf(safe_flag_path, sizeof(safe_flag_path), "%s/.safe_mode", root_dir);
    snprintf(disable_all_path, sizeof(disable_all_path), "%s/.disable_all", mod_dir);

    prev_attempts = p2_read_u32_file(boot_cnt_path);
    {
        char cbuf[32];
        int clen = snprintf(cbuf, sizeof(cbuf), "%u\n", prev_attempts + 1U);
        if (clen > 0)
            (void)p2_write_atomic(boot_cnt_path, cbuf, (size_t)clen, 0600);
    }

    manual_safe = (access(safe_flag_path, F_OK) == 0) || (access(disable_all_path, F_OK) == 0);
    ctx = calloc(1U, sizeof(*ctx));
    if (!ctx)
        return 1;
    snprintf(ctx->sys_root, sizeof(ctx->sys_root), "%s", sys_root);
    snprintf(ctx->stage_root, sizeof(ctx->stage_root), "%s/.replace_stage", root_dir);
    ctx->ctl_fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);
    if (ctx->ctl_fd >= 0)
        (void)ioctl(ctx->ctl_fd, UNISU_IOC_CLEAR_MOUNTS);

    if (unisu_should_trigger_boot_fuse(prev_attempts, manual_safe)) {
        uint32_t sm_one = 1U;
        (void)p2_write_atomic(safe_flag_path, "1\n", 2U, 0600);
        if (ctx->ctl_fd >= 0)
            (void)ioctl(ctx->ctl_fd, UNISU_IOC_SET_SAFE_MODE, &sm_one);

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
        printf("UNISU_SAFE_MODE_FUSE_TRIGGERED attempts=%u\n", prev_attempts + 1U);
        if (ctx->ctl_fd >= 0)
            close(ctx->ctl_fd);
        free(ctx);
        return 0;
    }

    mdp = opendir(mod_dir);
    if (mdp) {
        while ((de = readdir(mdp)) != NULL && ctx->mod_count < UNISU_MAX_MODULES) {
            char mp[256];
            char flag_p[300];
            struct stat st;

            if (de->d_name[0] == '.')
                continue;
            if (snprintf(mp, sizeof(mp), "%s/%s", mod_dir, de->d_name) >= (int)sizeof(mp))
                continue;
            if (lstat(mp, &st) != 0 || !S_ISDIR(st.st_mode))
                continue;

            snprintf(flag_p, sizeof(flag_p), "%s/remove", mp);
            if (access(flag_p, F_OK) == 0) {
                (void)p2_remove_tree_safe(mp);
                continue;
            }
            snprintf(flag_p, sizeof(flag_p), "%s/disable", mp);
            if (access(flag_p, F_OK) == 0)
                continue;
            snprintf(flag_p, sizeof(flag_p), "%s/skip_mount", mp);
            if (access(flag_p, F_OK) == 0)
                continue;

            snprintf(ctx->mod_paths[ctx->mod_count++], sizeof(ctx->mod_paths[0]), "%s", mp);
        }
        closedir(mdp);
    }

    if (ctx->mod_count > 1U)
        qsort(ctx->mod_paths, ctx->mod_count, sizeof(ctx->mod_paths[0]), cmp_str_ptr);

    for (size_t p = 0U; p < sizeof(part_roots) / sizeof(part_roots[0]); p++) {
        bool any_has = false;
        for (size_t m = 0U; m < ctx->mod_count; m++) {
            char sub[320];
            struct stat st;
            if (snprintf(sub, sizeof(sub), "%s/%s", ctx->mod_paths[m], part_roots[p]) < (int)sizeof(sub) &&
                stat(sub, &st) == 0 && S_ISDIR(st.st_mode)) {
                any_has = true;
                break;
            }
        }
        if (any_has)
            (void)p2_mount_subtree(ctx, part_roots[p]);
    }

    printf("UNISU_POST_FS_DATA_OK modules=%zu bind_files=%u overlay_dirs=%u\n",
           ctx->mod_count, ctx->bind_count, ctx->ovl_count);
    if (ctx->ctl_fd >= 0)
        close(ctx->ctl_fd);
    free(ctx);
    return 0;
}

int unisu_cmd_boot_completed(int argc, char **argv)
{
    const char *ctl_path = "/dev/unisu_ctl";
    const char *root_dir = UNISU_DEFAULT_ROOT_DIR;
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
        int fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);
        (void)unlink(safe_flag_path);
        if (fd >= 0) {
            (void)ioctl(fd, UNISU_IOC_SET_SAFE_MODE, &sm_zero);
            close(fd);
        }
    }
    printf("UNISU_BOOT_COMPLETED_ACK attempts=0\n");
    return 0;
}

static int p2_rw_single_ws(const char *ws_file, const char *key, const char *val,
                           bool create_if_missing, char *out_val, size_t out_cap)
{
    struct stat st;
    void *mem;
    int fd = open(ws_file, (val ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    int rc;

    if (fd < 0)
        return -errno;
    if (fstat(fd, &st) != 0 || st.st_size <= (off_t)sizeof(struct unisu_ohos_trie_hdr)) {
        close(fd);
        return -EINVAL;
    }
    mem = mmap(NULL, (size_t)st.st_size, val ? (PROT_READ | PROT_WRITE) : PROT_READ,
               MAP_SHARED, fd, 0);
    close(fd);
    if (mem == MAP_FAILED)
        return -errno;

    if (val) {
        rc = unisu_param_ws_set(mem, (size_t)st.st_size, key, val, create_if_missing);
        if (rc == 0)
            (void)msync(mem, (size_t)st.st_size, MS_SYNC);
    } else {
        rc = unisu_param_ws_get(mem, (size_t)st.st_size, key, out_val, out_cap);
    }
    (void)munmap(mem, (size_t)st.st_size);
    return rc;
}

int unisu_cmd_resetprop(int argc, char **argv)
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
        p2_mkdir_p(ws_dir, 0755);
        fd = open(init_ws, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd < 0)
            return 1;
        if (ftruncate(fd, (off_t)init_sz) != 0) {
            close(fd);
            return 1;
        }
        mem = mmap(NULL, init_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        close(fd);
        if (mem == MAP_FAILED)
            return 1;
        if (unisu_param_ws_init(mem, init_sz) != 0) {
            (void)munmap(mem, init_sz);
            return 1;
        }
        (void)msync(mem, init_sz, MS_SYNC);
        (void)munmap(mem, init_sz);
        return 0;
    }

    if (npos < 1) {
        fprintf(stderr, "Usage: unisu resetprop [--ws-dir DIR|--ws-file FILE] <key> [value]\n");
        return 2;
    }

    if (ws_file) {
        char val_buf[UNISU_PARAM_CONST_VALUE_MAX];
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
        char val_buf[UNISU_PARAM_CONST_VALUE_MAX];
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

int unisu_cmd_mounts(int argc, char **argv)
{
    const char *ctl_path = "/dev/unisu_ctl";
    struct unisu_mount_entry_req req;
    int fd;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc)
            ctl_path = argv[++i];
    }
    fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);
    if (fd < 0)
        return 1;

    memset(&req, 0, sizeof(req));
    req.index = 0U;
    if (ioctl(fd, UNISU_IOC_GET_MOUNT_AT, &req) != 0) {
        close(fd);
        return 1;
    }
    if (req.total_count == 0U) {
        printf("mounts_total=0\n");
        close(fd);
        return 0;
    }

    for (uint32_t idx = 0U; idx < req.total_count; idx++) {
        struct unisu_mount_entry_req item;
        memset(&item, 0, sizeof(item));
        item.index = idx;
        if (ioctl(fd, UNISU_IOC_GET_MOUNT_AT, &item) == 0) {
            const char *kstr = "overlay_dir";
            if (item.mount_kind == UNISU_MNT_BIND_FILE)
                kstr = "bind_file";
            else if (item.mount_kind == UNISU_MNT_STAGE_EROFS)
                kstr = "stage_erofs";
            printf("idx=%u kind=%s target=%s\n", item.index, kstr, item.target_path);
        }
    }
    close(fd);
    return 0;
}

int unisu_cmd_kpm(int argc, char **argv)
{
    const char *ctl_path = "/dev/unisu_ctl";
    struct unisu_kpm_info_req req;
    int fd;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc)
            ctl_path = argv[++i];
    }
    fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);
    if (fd < 0)
        return 1;

    memset(&req, 0, sizeof(req));
    req.index = 0U;
    if (ioctl(fd, UNISU_IOC_GET_KPM_INFO, &req) != 0) {
        close(fd);
        return 1;
    }
    printf("unikpm_active=%u slot=0 name=%s version=%s abi=%u invokes=%" PRIu64 "\n",
           req.active_count, req.name, req.version, req.abi_version,
           (uint64_t)req.invoke_count);
    close(fd);
    return 0;
}

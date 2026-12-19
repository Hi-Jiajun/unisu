// SPDX-License-Identifier: Apache-2.0
/*
 * omnisu_stage_erofs.c - Integrity-Verified, Zero-/tmp, Read-Only Loop-Mounted
 * stage_libs.erofs Injection Base Implementation.
 *
 * Security invariants:
 *   1. Zero /tmp, /var/tmp, /dev/shm paths accepted for image, manifest, or mountpoint.
 *   2. Single-FD TOCTOU-free verification: O_RDONLY | O_CLOEXEC | O_NOFOLLOW open once,
 *      then fstat + strict read-only mode check + EROFS superblock magic/blkszbits check +
 *      full streaming FIPS 180-4 SHA-256 verification + LOOP_CONFIGURE/LOOP_SET_FD on that
 *      exact open file descriptor.
 *   3. Read-only decoupled loop mount with LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR and
 *      MS_RDONLY | MS_NODEV | MS_NOSUID, closing loop_fd and img_fd immediately (fd_delta=0).
 *   4. Clean rollback on any failure (LOOP_CLR_FD + close) and verified unmount closure.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/loop.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "omnisu_config_io.h"
#include "omnisu_core_logic.h"
#include "omnisu_crypto.h"
#include "omnisu_ctl_client.h"
#include "omnisu_stage_erofs.h"

#ifndef LOOP_CONFIGURE
#define LOOP_CONFIGURE 0x4C0A
#endif

static const struct omnisu_stage_test_ops *g_stage_test_ops = NULL;

void omnisu_stage_test_set_ops(const struct omnisu_stage_test_ops *ops)
{
    g_stage_test_ops = ops;
}

static int stage_call_flock(int fd, int op)
{
    if (g_stage_test_ops && g_stage_test_ops->flock_fn)
        return g_stage_test_ops->flock_fn(fd, op);
    return flock(fd, op);
}

static int stage_flock_ex(int fd)
{
    for (;;) {
        if (stage_call_flock(fd, LOCK_EX) == 0)
            return 0;
        if (errno == EINTR)
            continue;
        return -errno;
    }
}

static int stage_call_mount(const char *src, const char *target, const char *fstype,
                            unsigned long flags, const void *data)
{
    if (g_stage_test_ops && g_stage_test_ops->mount_fn)
        return g_stage_test_ops->mount_fn(src, target, fstype, flags, data);
    return mount(src, target, fstype, flags, data);
}

static int stage_call_umount2(const char *target, int flags)
{
    if (g_stage_test_ops && g_stage_test_ops->umount2_fn)
        return g_stage_test_ops->umount2_fn(target, flags);
    return umount2(target, flags);
}

static bool path_has_prefix_boundary(const char *path, const char *prefix)
{
    size_t plen = strlen(prefix);
    return strncmp(path, prefix, plen) == 0 && (path[plen] == '\0' || path[plen] == '/');
}

bool omnisu_stage_path_is_forbidden_tmp(const char *path)
{
    if (!path || path[0] != '/' || path[1] == '\0')
        return true;
    if (strstr(path, "..") != NULL || strstr(path, "//") != NULL)
        return true;
    if (path_has_prefix_boundary(path, "/tmp") ||
        path_has_prefix_boundary(path, "/var/tmp") ||
        path_has_prefix_boundary(path, "/dev/shm"))
        return true;
    return false;
}

int omnisu_stage_validate_mountpoint(const char *mountpoint)
{
    static const char *const forbidden_exact[] = {
        "/",
        "/system",
        "/system/lib64",
        "/system/lib64/platformsdk",
        "/system/lib64/chipset-sdk",
        "/system/lib64/chipset-pub-sdk",
        "/system/lib64/ndk",
        "/system/lib64/module",
        "/system/bin",
        "/vendor",
        "/vendor/lib64",
        "/vendor/bin",
        "/sys_prod",
        "/chip_prod",
        "/data",
        "/dev",
        "/proc",
        "/sys",
    };
    size_t len;

    if (omnisu_stage_path_is_forbidden_tmp(mountpoint))
        return -EPERM;
    if (path_has_prefix_boundary(mountpoint, "/dev") ||
        path_has_prefix_boundary(mountpoint, "/proc") ||
        path_has_prefix_boundary(mountpoint, "/sys"))
        return -EPERM;
    len = strlen(mountpoint);
    if (len >= OMNISU_MAX_MOUNT_TARGET || mountpoint[len - 1U] == '/')
        return -EINVAL;
    for (size_t i = 0U; i < sizeof(forbidden_exact) / sizeof(forbidden_exact[0]); i++) {
        if (strcmp(mountpoint, forbidden_exact[i]) == 0)
            return -EPERM;
    }
    return 0;
}

static int validate_manifest_fields(const struct omnisu_stage_manifest_v1 *m)
{
    if (!m)
        return -EINVAL;
    if (m->magic != OMNISU_STAGE_MANIFEST_MAGIC || m->version != OMNISU_STAGE_MANIFEST_VERSION)
        return -EINVAL;
    if ((m->flags & ~OMNISU_STAGE_VALID_FLAGS_MASK) != 0U)
        return -EINVAL;
    if (m->image_size < OMNISU_STAGE_MIN_IMAGE_BYTES || m->image_size > OMNISU_STAGE_MAX_IMAGE_BYTES)
        return -EINVAL;
    if (m->file_count == 0U || m->file_count > 1024U)
        return -EINVAL;
    if (m->reserved0 != 0U)
        return -EINVAL;
    return 0;
}

int omnisu_stage_manifest_save(const char *manifest_path,
                              const char *hmac_key_path,
                              const struct omnisu_stage_manifest_v1 *in_manifest)
{
    struct omnisu_stage_manifest_v1 m;
    int rc;

    if (!manifest_path || omnisu_stage_path_is_forbidden_tmp(manifest_path))
        return -EPERM;
    rc = validate_manifest_fields(in_manifest);
    if (rc != 0)
        return rc;

    m = *in_manifest;
    if ((m.flags & OMNISU_STAGE_FLAG_HMAC_PRESENT) != 0U) {
        char key_path[320];
        uint8_t key[OMNISU_HMAC_KEY_BYTES];
        omnisu_cfg_derive_key_path(manifest_path, hmac_key_path, key_path, sizeof(key_path));
        if (omnisu_stage_path_is_forbidden_tmp(key_path))
            return -EPERM;
        rc = omnisu_cfg_load_or_create_key(key_path, true, key);
        if (rc != 0)
            return rc;
        omnisu_hmac_sha256(key, sizeof(key), &m,
                          offsetof(struct omnisu_stage_manifest_v1, manifest_hmac),
                          m.manifest_hmac);
        omnisu_memzero_explicit(key, sizeof(key));
    } else {
        memset(m.manifest_hmac, 0, sizeof(m.manifest_hmac));
    }

    return omnisu_cfg_write_atomic(manifest_path, &m, sizeof(m), 0444);
}

int omnisu_stage_manifest_load(const char *manifest_path,
                              const char *hmac_key_path,
                              struct omnisu_stage_manifest_v1 *out_manifest)
{
    struct omnisu_stage_manifest_v1 m;
    struct stat st;
    int fd;
    size_t got = 0U;
    int rc;

    if (!manifest_path || !out_manifest)
        return -EINVAL;
    if (omnisu_stage_path_is_forbidden_tmp(manifest_path))
        return -EPERM;

    fd = open(manifest_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -errno;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != (off_t)sizeof(m)) {
        close(fd);
        return -EBADMSG;
    }
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        close(fd);
        return -EPERM;
    }
    while (got < sizeof(m)) {
        ssize_t r = read(fd, (uint8_t *)&m + got, sizeof(m) - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            int err = -errno;
            close(fd);
            return err;
        }
        if (r == 0) {
            close(fd);
            return -EIO;
        }
        got += (size_t)r;
    }
    close(fd);

    rc = validate_manifest_fields(&m);
    if (rc != 0)
        return rc;

    /* Fail-closed anti-downgrade: if caller requires HMAC via hmac_key_path, manifest MUST carry HMAC */
    if (hmac_key_path && hmac_key_path[0] != '\0' &&
        (m.flags & OMNISU_STAGE_FLAG_HMAC_PRESENT) == 0U)
        return -EBADMSG;

    if ((m.flags & OMNISU_STAGE_FLAG_HMAC_PRESENT) != 0U) {
        char key_path[320];
        uint8_t key[OMNISU_HMAC_KEY_BYTES];
        uint8_t expected[OMNISU_HMAC_TAG_BYTES];
        omnisu_cfg_derive_key_path(manifest_path, hmac_key_path, key_path, sizeof(key_path));
        if (omnisu_stage_path_is_forbidden_tmp(key_path))
            return -EPERM;
        rc = omnisu_cfg_load_or_create_key(key_path, false, key);
        if (rc != 0)
            return -EBADMSG;
        omnisu_hmac_sha256(key, sizeof(key), &m,
                          offsetof(struct omnisu_stage_manifest_v1, manifest_hmac),
                          expected);
        omnisu_memzero_explicit(key, sizeof(key));
        if (!omnisu_ct_memeq(m.manifest_hmac, expected, sizeof(expected)))
            return -EBADMSG;
    } else if (!omnisu_ct_is_all_zero(m.manifest_hmac, sizeof(m.manifest_hmac))) {
        return -EBADMSG;
    }

    *out_manifest = m;
    return 0;
}

static uint32_t load_le32(const uint8_t p[4])
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static ssize_t pread_full(int fd, void *buf, size_t len, off_t off)
{
    size_t got = 0U;

    while (got < len) {
        ssize_t r = pread(fd, (uint8_t *)buf + got, len - got, off + (off_t)got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (r == 0)
            break;
        got += (size_t)r;
    }
    return (ssize_t)got;
}

int omnisu_stage_verify_image_fd(int img_fd,
                                const struct omnisu_stage_manifest_v1 *manifest,
                                bool require_strict_ro_mode,
                                uint8_t out_sha256[32])
{
    struct stat st;
    uint8_t sb_hdr[64];
    uint8_t io_buf[16384];
    uint8_t digest[32];
    struct omnisu_sha256_ctx sha;
    uint64_t off = 0ULL;
    uint32_t magic;
    uint8_t blkszbits;
    ssize_t r;
    int rc;

    if (img_fd < 0 || !manifest)
        return -EINVAL;
    rc = validate_manifest_fields(manifest);
    if (rc != 0)
        return rc;

    if (fstat(img_fd, &st) != 0)
        return -errno;
    if (!S_ISREG(st.st_mode))
        return -EINVAL;
    if (require_strict_ro_mode || (manifest->flags & OMNISU_STAGE_FLAG_STRICT_RO) != 0U) {
        if ((st.st_mode & (S_IWUSR | S_IWGRP | S_IWOTH)) != 0)
            return -EPERM;
    } else {
        if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0)
            return -EPERM;
    }
    if (st.st_size < (off_t)OMNISU_STAGE_MIN_IMAGE_BYTES ||
        st.st_size > (off_t)OMNISU_STAGE_MAX_IMAGE_BYTES ||
        (uint64_t)st.st_size != manifest->image_size)
        return -EBADMSG;

    /* Verify EROFS superblock magic and block size bits at offset 1024 */
    r = pread_full(img_fd, sb_hdr, sizeof(sb_hdr), (off_t)OMNISU_EROFS_SUPER_OFFSET);
    if (r != (ssize_t)sizeof(sb_hdr))
        return -EBADMSG;
    magic = load_le32(sb_hdr);
    blkszbits = sb_hdr[12];
    if (magic != OMNISU_EROFS_SUPER_MAGIC_LE)
        return -EBADMSG;
    if (blkszbits < 9U || blkszbits > 12U)
        return -EBADMSG;

    /* Stream full image via pread (zero heap alloc, zero /tmp spill, preserves FD offset) */
    omnisu_sha256_init(&sha);
    while (off < manifest->image_size) {
        uint64_t rem = manifest->image_size - off;
        size_t want = (rem < sizeof(io_buf)) ? (size_t)rem : sizeof(io_buf);
        r = pread(img_fd, io_buf, want, (off_t)off);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (r == 0)
            return -EBADMSG;
        omnisu_sha256_update(&sha, io_buf, (size_t)r);
        off += (uint64_t)r;
    }

    /* Confirm no extra bytes were appended concurrently past manifest->image_size */
    {
        uint8_t extra = 0U;
        ssize_t er = pread_full(img_fd, &extra, 1U, (off_t)off);
        if (er != 0)
            return -EBADMSG;
    }

    omnisu_sha256_final(&sha, digest);
    if (out_sha256)
        memcpy(out_sha256, digest, sizeof(digest));
    if (!omnisu_ct_memeq(digest, manifest->image_sha256, sizeof(digest)))
        return -EBADMSG;

    return 0;
}

int omnisu_stage_verify_image_file(const char *img_path,
                                  const char *manifest_path,
                                  const char *hmac_key_path,
                                  bool require_strict_ro_mode,
                                  uint8_t out_sha256[32])
{
    struct omnisu_stage_manifest_v1 manifest;
    int fd;
    int rc;

    if (!img_path || !manifest_path)
        return -EINVAL;
    if (omnisu_stage_path_is_forbidden_tmp(img_path) ||
        omnisu_stage_path_is_forbidden_tmp(manifest_path))
        return -EPERM;

    rc = omnisu_stage_manifest_load(manifest_path, hmac_key_path, &manifest);
    if (rc != 0)
        return rc;

    fd = open(img_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -errno;
    rc = omnisu_stage_verify_image_fd(fd, &manifest, require_strict_ro_mode, out_sha256);
    close(fd);
    return rc;
}

static bool has_ro_option(const char *opts)
{
    const char *p = opts;
    if (!opts)
        return false;
    while (*p != '\0') {
        if (strncmp(p, "ro", 2U) == 0 && (p[2] == ',' || p[2] == '\0'))
            return true;
        p = strchr(p, ',');
        if (!p)
            break;
        p++;
    }
    return false;
}

static int stage_count_mounts(const char *mountpoint,
                              char *out_dev,
                              size_t dev_cap,
                              bool *out_is_ro_erofs)
{
    int fd;
    FILE *fp;
    char line[4096];
    int found = 0;

    if (out_dev && dev_cap > 0U)
        out_dev[0] = '\0';
    if (out_is_ro_erofs)
        *out_is_ro_erofs = false;
    if (!mountpoint || mountpoint[0] != '/')
        return -EINVAL;

    fd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    fp = fdopen(fd, "r");
    if (!fp) {
        int err = -errno;
        close(fd);
        return err;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        char *sep = strstr(line, " - ");
        char *save = NULL;
        char *tok;
        char *mp = NULL;
        char *mopts = NULL;
        char *fstype = NULL;
        char *msrc = NULL;
        int field = 0;

        if (!sep)
            continue;
        *sep = '\0';
        for (tok = strtok_r(line, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
            if (field == 4)
                mp = tok;
            else if (field == 5)
                mopts = tok;
            field++;
        }
        if (!mp || strcmp(mp, mountpoint) != 0)
            continue;

        save = NULL;
        fstype = strtok_r(sep + 3, " \t\r\n", &save);
        msrc = strtok_r(NULL, " \t\r\n", &save);
        found++;
        if (out_dev && dev_cap > 0U && msrc)
            snprintf(out_dev, dev_cap, "%s", msrc);
        if (out_is_ro_erofs)
            *out_is_ro_erofs = (fstype && strcmp(fstype, "erofs") == 0 && has_ro_option(mopts));
        /* Keep scanning so the top-most mount at mountpoint wins */
    }

    if (ferror(fp)) {
        fclose(fp);
        return -EIO;
    }
    fclose(fp);
    return found;
}

static int stage_call_count_mounts(const char *mountpoint,
                                   char *out_dev,
                                   size_t dev_cap,
                                   bool *out_is_ro_erofs)
{
    if (g_stage_test_ops && g_stage_test_ops->count_mounts_fn)
        return g_stage_test_ops->count_mounts_fn(mountpoint, out_dev, dev_cap, out_is_ro_erofs);
    return stage_count_mounts(mountpoint, out_dev, dev_cap, out_is_ro_erofs);
}

int omnisu_stage_is_mounted(const char *mountpoint,
                           char *out_dev,
                           size_t dev_cap,
                           bool *out_is_ro_erofs)
{
    int cnt = stage_call_count_mounts(mountpoint, out_dev, dev_cap, out_is_ro_erofs);
    if (cnt < 0)
        return cnt;
    return (cnt > 0) ? 1 : 0;
}

static int setup_ro_autoclear_loop(int img_fd, uint64_t image_size,
                                   char out_loop_dev[64], int *out_loop_fd)
{
    int last_err = -EBUSY;

    out_loop_dev[0] = '\0';
    *out_loop_fd = -1;

    /* Retry boundedly with backoff on EBUSY/EAGAIN/ENOENT (SMP loop race, Lo_rundown, or ueventd lag) */
    for (int attempt = 0; attempt < 16; attempt++) {
        int ctrl_fd;
        int loop_num;
        int loop_fd;
        struct loop_info64 li;

        ctrl_fd = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
        if (ctrl_fd < 0)
            return -errno;
        loop_num = ioctl(ctrl_fd, LOOP_CTL_GET_FREE);
        if (loop_num < 0) {
            int err = -errno;
            close(ctrl_fd);
            if ((err == -EBUSY || err == -EAGAIN) && attempt + 1 < 16) {
                usleep(5000);
                continue;
            }
            return err;
        }
        close(ctrl_fd);

        if (snprintf(out_loop_dev, 64U, "/dev/loop%d", loop_num) >= 64)
            return -ENAMETOOLONG;
        if (access(out_loop_dev, F_OK) != 0)
            snprintf(out_loop_dev, 64U, "/dev/block/loop%d", loop_num);

        loop_fd = open(out_loop_dev, O_RDONLY | O_CLOEXEC);
        if (loop_fd < 0) {
            last_err = -errno;
            if ((last_err == -ENOENT || last_err == -EBUSY || last_err == -EAGAIN) && attempt + 1 < 16) {
                usleep(5000);
                continue;
            }
            return last_err;
        }

        /* Prefer atomic LOOP_CONFIGURE (0x4C0A), fall back to LOOP_SET_FD + LOOP_SET_STATUS64 */
        {
            struct loop_config cfg;
            memset(&cfg, 0, sizeof(cfg));
            cfg.fd = (__u32)img_fd;
            cfg.block_size = 4096U;
            cfg.info.lo_flags = LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR;
            cfg.info.lo_sizelimit = image_size;
            snprintf((char *)cfg.info.lo_file_name, sizeof(cfg.info.lo_file_name), "omnisu_stage_libs.erofs");
            if (ioctl(loop_fd, LOOP_CONFIGURE, &cfg) == 0) {
                *out_loop_fd = loop_fd;
                return 0;
            }
            if (errno == EBUSY || errno == EAGAIN) {
                last_err = -errno;
                close(loop_fd);
                usleep(5000);
                continue;
            }
        }

        if (ioctl(loop_fd, LOOP_SET_FD, img_fd) != 0) {
            last_err = -errno;
            close(loop_fd);
            if (last_err == -EBUSY || last_err == -EAGAIN) {
                usleep(5000);
                continue;
            }
            return last_err;
        }

        memset(&li, 0, sizeof(li));
        li.lo_flags = LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR;
        li.lo_sizelimit = image_size;
        snprintf((char *)li.lo_file_name, sizeof(li.lo_file_name), "omnisu_stage_libs.erofs");
        if (ioctl(loop_fd, LOOP_SET_STATUS64, &li) != 0) {
            int err = -errno;
            (void)ioctl(loop_fd, LOOP_CLR_FD, 0);
            close(loop_fd);
            if (err == -EBUSY || err == -EAGAIN) {
                last_err = err;
                usleep(5000);
                continue;
            }
            return err;
        }

        *out_loop_fd = loop_fd;
        return 0;
    }

    return last_err;
}

static void stage_clear_loop_if_stage(const char *dev_path)
{
    if (!dev_path)
        return;
    if (strncmp(dev_path, "/dev/loop", 9U) != 0 && strncmp(dev_path, "/dev/block/loop", 15U) != 0)
        return;

    const char *loop_name = strrchr(dev_path, '/');
    bool need_clr = false;
    bool sysfs_checked = false;

    if (loop_name && loop_name[1] != '\0') {
        char sys_blk[128];
        char sys_bf[160];
        loop_name++;
        if (snprintf(sys_blk, sizeof(sys_blk), "/sys/block/%s", loop_name) < (int)sizeof(sys_blk) &&
            access(sys_blk, F_OK) == 0) {
            sysfs_checked = true;
            if (snprintf(sys_bf, sizeof(sys_bf), "/sys/block/%s/loop/backing_file", loop_name) < (int)sizeof(sys_bf)) {
                int bfd = open(sys_bf, O_RDONLY | O_CLOEXEC);
                if (bfd >= 0) {
                    char bbuf[256] = { 0 };
                    ssize_t br = read(bfd, bbuf, sizeof(bbuf) - 1U);
                    close(bfd);
                    if (br > 0 && strstr(bbuf, "stage_libs") != NULL)
                        need_clr = true;
                }
            }
        }
    }

    if (need_clr) {
        int lfd = open(dev_path, O_RDONLY | O_CLOEXEC);
        if (lfd >= 0) {
            (void)ioctl(lfd, LOOP_CLR_FD, 0);
            close(lfd);
        }
    } else if (!sysfs_checked) {
        int lfd = open(dev_path, O_RDONLY | O_CLOEXEC);
        if (lfd >= 0) {
            struct loop_info64 li;
            memset(&li, 0, sizeof(li));
            if (ioctl(lfd, LOOP_GET_STATUS64, &li) == 0) {
                li.lo_file_name[LO_NAME_SIZE - 1] = '\0';
                if (strcmp((const char *)li.lo_file_name, "omnisu_stage_libs.erofs") == 0)
                    (void)ioctl(lfd, LOOP_CLR_FD, 0);
            }
            close(lfd);
        }
    }
}

const char *omnisu_stage_rollback_state_name(enum omnisu_stage_rollback_state state)
{
    switch (state) {
    case OMNISU_STAGE_RB_NONE:          return "NONE";
    case OMNISU_STAGE_RB_CLEANED:       return "CLEANED";
    case OMNISU_STAGE_RB_INDETERMINATE: return "INDETERMINATE";
    case OMNISU_STAGE_RB_RESIDUAL:      return "RESIDUAL";
    default:                           return "UNKNOWN";
    }
}

static int stage_rollback_unmount_checked(const char *mountpoint, const char *loop_dev)
{
    int rc = 0;

    if (stage_call_umount2(mountpoint, 0) != 0) {
        int err0 = (errno != 0) ? errno : EIO;
        if (err0 == EBUSY) {
            if (stage_call_umount2(mountpoint, MNT_DETACH) != 0) {
                int err1 = (errno != 0) ? errno : EIO;
                rc = -err1;
            }
        } else {
            rc = -err0;
        }
    }
    if (rc == 0 && !g_stage_test_ops)
        stage_clear_loop_if_stage(loop_dev);
    return rc;
}

static void stage_verify_rollback_outcome(const char *mountpoint,
                                          const char *loop_dev,
                                          int prev_mcnt,
                                          int umount_rc,
                                          struct omnisu_stage_mount_status *st)
{
    char after_dev[128] = { 0 };
    int after_cnt;

    st->rollback_umount_attempted = true;
    st->rollback_rc = umount_rc;

    if (umount_rc != 0) {
        /*
         * Never clear a non-zero umount2() error or mark CLEANED when rollback
         * umount2() itself failed. For -EINVAL, re-check mountinfo only to
         * distinguish a confirmed remaining mount (>0 -> RESIDUAL) from
         * unverifiable absence or unreadable mountinfo (<=0 -> INDETERMINATE),
         * strictly preserving rollback_rc == -EINVAL alongside primary_rc.
         * Any other umount error (EPERM/EACCES/EBUSY/EIO) confirms RESIDUAL.
         */
        if (umount_rc == -EINVAL) {
            after_cnt = stage_call_count_mounts(mountpoint, after_dev, sizeof(after_dev), NULL);
            if (after_cnt > 0)
                st->rollback_state = OMNISU_STAGE_RB_RESIDUAL;
            else
                st->rollback_state = OMNISU_STAGE_RB_INDETERMINATE;
        } else {
            st->rollback_state = OMNISU_STAGE_RB_RESIDUAL;
        }
        return;
    }

    after_cnt = stage_call_count_mounts(mountpoint, after_dev, sizeof(after_dev), NULL);
    if (after_cnt < 0) {
        st->rollback_rc = after_cnt;
        st->rollback_state = OMNISU_STAGE_RB_INDETERMINATE;
        return;
    }
    if (prev_mcnt > 1) {
        /* Top mount was our loop_dev; expect stack depth to drop and top_dev != loop_dev */
        if (after_cnt < prev_mcnt && strcmp(after_dev, loop_dev) != 0) {
            st->rollback_state = OMNISU_STAGE_RB_CLEANED;
        } else {
            st->rollback_rc = -EBUSY;
            st->rollback_state = OMNISU_STAGE_RB_RESIDUAL;
        }
        return;
    }
    if (after_cnt == 0) {
        st->rollback_state = OMNISU_STAGE_RB_CLEANED;
    } else {
        st->rollback_rc = -EBUSY;
        st->rollback_state = OMNISU_STAGE_RB_RESIDUAL;
    }
}

static int stage_ctl_register_mount(const char *ctl_path, const char *mountpoint, bool add)
{
    bool explicit_ctl = (ctl_path != NULL && ctl_path[0] != '\0');
    int ctl_fd;
    struct omnisu_mount_entry_req mreq;

    if (g_stage_test_ops && g_stage_test_ops->ctl_reg_fn)
        return g_stage_test_ops->ctl_reg_fn(ctl_path, mountpoint, add);

    ctl_fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
    if (ctl_fd < 0) {
        int err = (errno != 0) ? -errno : -EACCES;
        if (!explicit_ctl && (err == -ENOSYS || err == -ENOENT || err == -EINVAL))
            return 0; /* Standalone host/offline environment without kmod loaded */
        return err;
    }

    memset(&mreq, 0, sizeof(mreq));
    mreq.mount_kind = OMNISU_MNT_STAGE_EROFS;
    if (snprintf(mreq.target_path, sizeof(mreq.target_path), "%s", mountpoint) >=
        (int)sizeof(mreq.target_path)) {
        close(ctl_fd);
        return -ENAMETOOLONG;
    }
    if (ioctl(ctl_fd, add ? OMNISU_IOC_ADD_MOUNT_PATH : OMNISU_IOC_DEL_MOUNT_PATH, &mreq) != 0) {
        int err = -errno;
        close(ctl_fd);
        if (!add && err == -ENOENT)
            return 0; /* Already deregistered */
        return err;
    }
    close(ctl_fd);
    return 0;
}

int omnisu_stage_erofs_mount_ex(const char *img_path,
                               const char *manifest_path,
                               const char *hmac_key_path,
                               const char *mountpoint,
                               const char *ctl_path,
                               bool require_strict_ro_mode,
                               struct omnisu_stage_mount_status *out_status)
{
    struct omnisu_stage_mount_status st;
    struct omnisu_stage_manifest_v1 manifest;
    struct stat mp_st;
    struct stat lock_st;
    char loop_dev[64];
    int lock_fd = -1;
    int img_fd = -1;
    int loop_fd = -1;
    int mnt_check;
    int rc;

    memset(&st, 0, sizeof(st));
    st.rollback_state = OMNISU_STAGE_RB_NONE;
    st.fail_reason = OMNISU_STAGE_FAIL_NONE;

    if (!img_path || !manifest_path || !mountpoint) {
        rc = -EINVAL;
        goto fail_precheck;
    }
    if (omnisu_stage_path_is_forbidden_tmp(img_path) ||
        omnisu_stage_path_is_forbidden_tmp(manifest_path)) {
        rc = -EPERM;
        goto fail_precheck;
    }
    rc = omnisu_stage_validate_mountpoint(mountpoint);
    if (rc != 0)
        goto fail_precheck;

    if (lstat(mountpoint, &mp_st) != 0) {
        rc = -errno;
        goto fail_precheck;
    }
    if (!S_ISDIR(mp_st.st_mode)) {
        rc = -ENOTDIR;
        goto fail_precheck;
    }

    /* Serialize concurrent mount + verify + kernel registration transactions under manifest flock */
    lock_fd = open(manifest_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (lock_fd < 0) {
        rc = -errno;
        goto fail_precheck;
    }
    if (fstat(lock_fd, &lock_st) != 0 || !S_ISREG(lock_st.st_mode)) {
        close(lock_fd);
        rc = -EBADMSG;
        goto fail_precheck;
    }
    rc = stage_flock_ex(lock_fd);
    if (rc != 0) {
        close(lock_fd);
        goto fail_precheck;
    }

    mnt_check = omnisu_stage_is_mounted(mountpoint, NULL, 0U, NULL);
    if (mnt_check < 0) {
        (void)stage_call_flock(lock_fd, LOCK_UN);
        close(lock_fd);
        rc = mnt_check;
        goto fail_precheck;
    }
    if (mnt_check > 0) {
        (void)stage_call_flock(lock_fd, LOCK_UN);
        close(lock_fd);
        rc = -EBUSY;
        goto fail_precheck;
    }

    rc = omnisu_stage_manifest_load(manifest_path, hmac_key_path, &manifest);
    if (rc != 0) {
        (void)stage_call_flock(lock_fd, LOCK_UN);
        close(lock_fd);
        goto fail_precheck;
    }

    /* Single-FD TOCTOU-free open -> verify -> loop bind */
    img_fd = open(img_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (img_fd < 0) {
        rc = -errno;
        (void)stage_call_flock(lock_fd, LOCK_UN);
        close(lock_fd);
        goto fail_precheck;
    }

    rc = omnisu_stage_verify_image_fd(img_fd, &manifest, require_strict_ro_mode, NULL);
    if (rc != 0) {
        close(img_fd);
        (void)stage_call_flock(lock_fd, LOCK_UN);
        close(lock_fd);
        goto fail_precheck;
    }

    if (g_stage_test_ops && g_stage_test_ops->setup_loop_fn)
        rc = g_stage_test_ops->setup_loop_fn(img_fd, manifest.image_size, loop_dev, &loop_fd);
    else
        rc = setup_ro_autoclear_loop(img_fd, manifest.image_size, loop_dev, &loop_fd);
    if (rc != 0) {
        close(img_fd);
        (void)stage_call_flock(lock_fd, LOCK_UN);
        close(lock_fd);
        goto fail_precheck;
    }
    snprintf(st.expected_dev, sizeof(st.expected_dev), "%s", loop_dev);

    /* Mount read-only EROFS with MS_RDONLY | MS_NODEV | MS_NOSUID */
    if (stage_call_mount(loop_dev, mountpoint, "erofs", MS_RDONLY | MS_NODEV | MS_NOSUID, NULL) != 0) {
        rc = -errno;
        if (loop_fd >= 0) {
            (void)ioctl(loop_fd, LOOP_CLR_FD, 0);
            close(loop_fd);
        }
        close(img_fd);
        (void)stage_call_flock(lock_fd, LOCK_UN);
        close(lock_fd);
        goto fail_precheck;
    }
    st.mount_attempted = true;

    /* Decouple immediately: LO_FLAGS_AUTOCLEAR keeps loop alive until umount, zero FD held! */
    if (loop_fd >= 0)
        close(loop_fd);
    close(img_fd);

    /*
     * Post-mount verification with honest 3-state compensation semantics:
     *   CLEANED       - rollback umount succeeded and mountinfo confirmed removal
     *   INDETERMINATE - mountinfo unreadable, mount unobserved, or rollback umount
     *                   returned -EINVAL without a remaining mount (cannot confirm clean)
     *   RESIDUAL      - rollback umount failed with remaining mount or non-EINVAL error,
     *                   mount remained after umount, or foreign top mount preserved
     */
    {
        char top_dev[128] = { 0 };
        bool top_ro_erofs = false;
        int mcnt = stage_call_count_mounts(mountpoint, top_dev, sizeof(top_dev), &top_ro_erofs);

        st.observed_mount_count = mcnt;
        snprintf(st.observed_top_dev, sizeof(st.observed_top_dev), "%s", top_dev);

        if (mcnt < 0) {
            int um_rc = stage_rollback_unmount_checked(mountpoint, loop_dev);
            st.primary_rc = mcnt;
            st.fail_reason = OMNISU_STAGE_FAIL_MOUNTINFO_READ;
            stage_verify_rollback_outcome(mountpoint, loop_dev, mcnt, um_rc, &st);
            (void)stage_call_flock(lock_fd, LOCK_UN);
            close(lock_fd);
            if (out_status)
                *out_status = st;
            return mcnt;
        }
        if (mcnt == 0) {
            if (!g_stage_test_ops)
                stage_clear_loop_if_stage(loop_dev);
            st.primary_rc = -EIO;
            st.rollback_rc = 0;
            st.rollback_umount_attempted = false;
            st.fail_reason = OMNISU_STAGE_FAIL_MOUNT_NOT_OBSERVED;
            st.rollback_state = OMNISU_STAGE_RB_INDETERMINATE;
            (void)stage_call_flock(lock_fd, LOCK_UN);
            close(lock_fd);
            if (out_status)
                *out_status = st;
            return -EIO;
        }
        if (mcnt > 1) {
            st.primary_rc = -EBUSY;
            if (strcmp(top_dev, loop_dev) == 0) {
                int um_rc = stage_rollback_unmount_checked(mountpoint, loop_dev);
                st.fail_reason = OMNISU_STAGE_FAIL_OVERMOUNT_SELF_TOP;
                stage_verify_rollback_outcome(mountpoint, loop_dev, mcnt, um_rc, &st);
            } else {
                /* Refuse blind umount2() so we never detach an unrelated top-most mount */
                st.foreign_top_mount = true;
                st.rollback_umount_attempted = false;
                st.rollback_rc = -EPERM;
                st.fail_reason = OMNISU_STAGE_FAIL_FOREIGN_TOP_MOUNT;
                st.rollback_state = OMNISU_STAGE_RB_RESIDUAL;
            }
            (void)stage_call_flock(lock_fd, LOCK_UN);
            close(lock_fd);
            if (out_status)
                *out_status = st;
            return -EBUSY;
        }
        if (strcmp(top_dev, loop_dev) != 0) {
            /* Single mount observed but belongs to another device: never blind-umount */
            st.primary_rc = -EIO;
            st.foreign_top_mount = true;
            st.rollback_umount_attempted = false;
            st.rollback_rc = -EPERM;
            st.fail_reason = OMNISU_STAGE_FAIL_FOREIGN_TOP_MOUNT;
            st.rollback_state = OMNISU_STAGE_RB_RESIDUAL;
            (void)stage_call_flock(lock_fd, LOCK_UN);
            close(lock_fd);
            if (out_status)
                *out_status = st;
            return -EIO;
        }
        if (!top_ro_erofs) {
            int um_rc = stage_rollback_unmount_checked(mountpoint, loop_dev);
            st.primary_rc = -EPERM;
            st.fail_reason = OMNISU_STAGE_FAIL_NON_RO_EROFS;
            stage_verify_rollback_outcome(mountpoint, loop_dev, mcnt, um_rc, &st);
            (void)stage_call_flock(lock_fd, LOCK_UN);
            close(lock_fd);
            if (out_status)
                *out_status = st;
            return -EPERM;
        }
    }

    /* Register in kernel RCU mount registry BEFORE releasing serialization lock; check rollback on error */
    rc = stage_ctl_register_mount(ctl_path, mountpoint, true);
    if (rc != 0) {
        int um_rc = stage_rollback_unmount_checked(mountpoint, loop_dev);
        st.primary_rc = rc;
        st.fail_reason = OMNISU_STAGE_FAIL_CTL_REGISTER;
        stage_verify_rollback_outcome(mountpoint, loop_dev, 1, um_rc, &st);
        (void)stage_call_flock(lock_fd, LOCK_UN);
        close(lock_fd);
        if (out_status)
            *out_status = st;
        return rc;
    }

    (void)stage_call_flock(lock_fd, LOCK_UN);
    close(lock_fd);
    st.primary_rc = 0;
    st.rollback_rc = 0;
    st.rollback_state = OMNISU_STAGE_RB_NONE;
    st.fail_reason = OMNISU_STAGE_FAIL_NONE;
    if (out_status)
        *out_status = st;
    return 0;

fail_precheck:
    st.primary_rc = rc;
    st.rollback_state = OMNISU_STAGE_RB_NONE;
    st.fail_reason = OMNISU_STAGE_FAIL_PRECHECK;
    if (out_status)
        *out_status = st;
    return rc;
}

int omnisu_stage_erofs_mount(const char *img_path,
                            const char *manifest_path,
                            const char *hmac_key_path,
                            const char *mountpoint,
                            const char *ctl_path,
                            bool require_strict_ro_mode)
{
    return omnisu_stage_erofs_mount_ex(img_path, manifest_path, hmac_key_path,
                                      mountpoint, ctl_path, require_strict_ro_mode, NULL);
}

int omnisu_stage_erofs_umount_ctl(const char *mountpoint,
                                 const char *ctl_path,
                                 bool allow_detach_fallback)
{
    char dev_path[128] = { 0 };
    bool is_ro_erofs = false;
    int mounted;
    int rc;

    if (!mountpoint)
        return -EINVAL;
    rc = omnisu_stage_validate_mountpoint(mountpoint);
    if (rc != 0)
        return rc;

    mounted = omnisu_stage_is_mounted(mountpoint, dev_path, sizeof(dev_path), &is_ro_erofs);
    if (mounted < 0)
        return mounted;
    if (mounted == 0)
        return stage_ctl_register_mount(ctl_path, mountpoint, false);
    /* Refuse to unmount unrelated non-EROFS or writable mounts */
    if (!is_ro_erofs)
        return -EPERM;

    if (stage_call_umount2(mountpoint, 0) != 0) {
        int saved = errno;
        if (saved == EINVAL) {
            int chk = omnisu_stage_is_mounted(mountpoint, NULL, 0U, NULL);
            if (chk < 0)
                return chk;
            if (chk > 0)
                return -EINVAL;
            /* Concurrent unmount already detached this mountpoint */
        } else if (saved == EBUSY && allow_detach_fallback) {
            if (stage_call_umount2(mountpoint, MNT_DETACH) != 0) {
                int det_err = errno;
                if (det_err == EINVAL) {
                    int chk = omnisu_stage_is_mounted(mountpoint, NULL, 0U, NULL);
                    if (chk < 0)
                        return chk;
                    if (chk > 0)
                        return -EINVAL;
                } else {
                    return -det_err;
                }
            }
        } else {
            return -saved;
        }
    }

    /* Confirm zero residual mountpoint in /proc/self/mountinfo before deregistering */
    mounted = omnisu_stage_is_mounted(mountpoint, NULL, 0U, NULL);
    if (mounted < 0)
        return mounted;
    if (mounted > 0)
        return -EBUSY;

    if (!g_stage_test_ops)
        stage_clear_loop_if_stage(dev_path);

    return stage_ctl_register_mount(ctl_path, mountpoint, false);
}

int omnisu_stage_erofs_umount(const char *mountpoint, bool allow_detach_fallback)
{
    return omnisu_stage_erofs_umount_ctl(mountpoint, NULL, allow_detach_fallback);
}

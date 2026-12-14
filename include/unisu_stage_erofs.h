/* SPDX-License-Identifier: Apache-2.0 */
/*
 * unisu_stage_erofs.h - Integrity-Verified, Zero-/tmp, Read-Only Loop-Mounted
 * stage_libs.erofs Injection Base Contract & Lifecycle API.
 */
#ifndef UNISU_PUB_STAGE_EROFS_H
#define UNISU_PUB_STAGE_EROFS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "unisu_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define UNISU_STAGE_MANIFEST_MAGIC   0x554E535447455231ULL /* "UNSTGER1" */
#define UNISU_STAGE_MANIFEST_VERSION 1U

#define UNISU_STAGE_FLAG_HMAC_PRESENT (1U << 0)
#define UNISU_STAGE_FLAG_STRICT_RO    (1U << 1)
#define UNISU_STAGE_VALID_FLAGS_MASK  0x00000003U

#define UNISU_EROFS_SUPER_OFFSET      1024U
#define UNISU_EROFS_SUPER_MAGIC_LE    0xE0F5E1E2U
#define UNISU_STAGE_MIN_IMAGE_BYTES   4096U
#define UNISU_STAGE_MAX_IMAGE_BYTES   (64U * 1024U * 1024U)

struct unisu_stage_manifest_v1 {
    __u64 magic;
    __u32 version;
    __u32 flags;
    __u64 image_size;
    __u32 file_count;
    __u32 reserved0;
    __u8  image_sha256[32];
    __u8  manifest_hmac[32];
};

_Static_assert(sizeof(struct unisu_stage_manifest_v1) == 96, "unisu_stage_manifest_v1 size drift");

bool unisu_stage_path_is_forbidden_tmp(const char *path);
int  unisu_stage_validate_mountpoint(const char *mountpoint);

int unisu_stage_manifest_save(const char *manifest_path,
                              const char *hmac_key_path,
                              const struct unisu_stage_manifest_v1 *in_manifest);

int unisu_stage_manifest_load(const char *manifest_path,
                              const char *hmac_key_path,
                              struct unisu_stage_manifest_v1 *out_manifest);

int unisu_stage_verify_image_fd(int img_fd,
                                const struct unisu_stage_manifest_v1 *manifest,
                                bool require_strict_ro_mode,
                                uint8_t out_sha256[32]);

int unisu_stage_verify_image_file(const char *img_path,
                                  const char *manifest_path,
                                  const char *hmac_key_path,
                                  bool require_strict_ro_mode,
                                  uint8_t out_sha256[32]);

int unisu_stage_is_mounted(const char *mountpoint,
                           char *out_dev,
                           size_t dev_cap,
                           bool *out_is_ro_erofs);

enum unisu_stage_rollback_state {
    UNISU_STAGE_RB_NONE = 0,
    UNISU_STAGE_RB_CLEANED = 1,
    UNISU_STAGE_RB_INDETERMINATE = 2,
    UNISU_STAGE_RB_RESIDUAL = 3,
};

enum unisu_stage_failure_reason {
    UNISU_STAGE_FAIL_NONE = 0,
    UNISU_STAGE_FAIL_PRECHECK = 1,
    UNISU_STAGE_FAIL_MOUNTINFO_READ = 2,
    UNISU_STAGE_FAIL_MOUNT_NOT_OBSERVED = 3,
    UNISU_STAGE_FAIL_OVERMOUNT_SELF_TOP = 4,
    UNISU_STAGE_FAIL_FOREIGN_TOP_MOUNT = 5,
    UNISU_STAGE_FAIL_NON_RO_EROFS = 6,
    UNISU_STAGE_FAIL_CTL_REGISTER = 7,
};

struct unisu_stage_mount_status {
    int primary_rc;
    int rollback_rc;
    enum unisu_stage_rollback_state rollback_state;
    enum unisu_stage_failure_reason fail_reason;
    int observed_mount_count;
    bool mount_attempted;
    bool rollback_umount_attempted;
    bool foreign_top_mount;
    char expected_dev[64];
    char observed_top_dev[128];
};

const char *unisu_stage_rollback_state_name(enum unisu_stage_rollback_state state);

int unisu_stage_erofs_mount_ex(const char *img_path,
                               const char *manifest_path,
                               const char *hmac_key_path,
                               const char *mountpoint,
                               const char *ctl_path,
                               bool require_strict_ro_mode,
                               struct unisu_stage_mount_status *out_status);

int unisu_stage_erofs_mount(const char *img_path,
                            const char *manifest_path,
                            const char *hmac_key_path,
                            const char *mountpoint,
                            const char *ctl_path,
                            bool require_strict_ro_mode);

int unisu_stage_erofs_umount_ctl(const char *mountpoint,
                                 const char *ctl_path,
                                 bool allow_detach_fallback);

int unisu_stage_erofs_umount(const char *mountpoint, bool allow_detach_fallback);

struct unisu_stage_test_ops {
    int (*flock_fn)(int fd, int op);
    int (*setup_loop_fn)(int img_fd, uint64_t image_size, char out_loop_dev[64], int *out_loop_fd);
    int (*mount_fn)(const char *src, const char *target, const char *fstype,
                    unsigned long flags, const void *data);
    int (*umount2_fn)(const char *target, int flags);
    int (*count_mounts_fn)(const char *mountpoint, char *out_dev, size_t dev_cap,
                           bool *out_is_ro_erofs);
    int (*ctl_reg_fn)(const char *ctl_path, const char *mountpoint, bool add);
};

void unisu_stage_test_set_ops(const struct unisu_stage_test_ops *ops);

#ifdef __cplusplus
}
#endif

#endif /* UNISU_PUB_STAGE_EROFS_H */

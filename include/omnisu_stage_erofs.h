/* SPDX-License-Identifier: Apache-2.0 */
/*
 * omnisu_stage_erofs.h - Integrity-Verified, Zero-/tmp, Read-Only Loop-Mounted
 * stage_libs.erofs Injection Base Contract & Lifecycle API.
 */
#ifndef OMNISU_STAGE_EROFS_H
#define OMNISU_STAGE_EROFS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "omnisu_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define OMNISU_STAGE_MANIFEST_MAGIC   0x4F4D535447455231ULL /* "OMSTGER1" */
#define OMNISU_STAGE_MANIFEST_VERSION 1U

#define OMNISU_STAGE_FLAG_HMAC_PRESENT (1U << 0)
#define OMNISU_STAGE_FLAG_STRICT_RO    (1U << 1)
#define OMNISU_STAGE_VALID_FLAGS_MASK  0x00000003U

#define OMNISU_EROFS_SUPER_OFFSET      1024U
#define OMNISU_EROFS_SUPER_MAGIC_LE    0xE0F5E1E2U
#define OMNISU_STAGE_MIN_IMAGE_BYTES   4096U
#define OMNISU_STAGE_MAX_IMAGE_BYTES   (64U * 1024U * 1024U)

struct omnisu_stage_manifest_v1 {
    __u64 magic;
    __u32 version;
    __u32 flags;
    __u64 image_size;
    __u32 file_count;
    __u32 reserved0;
    __u8  image_sha256[32];
    __u8  manifest_hmac[32];
};

_Static_assert(sizeof(struct omnisu_stage_manifest_v1) == 96, "omnisu_stage_manifest_v1 size drift");

bool omnisu_stage_path_is_forbidden_tmp(const char *path);
int  omnisu_stage_validate_mountpoint(const char *mountpoint);

int omnisu_stage_manifest_save(const char *manifest_path,
                              const char *hmac_key_path,
                              const struct omnisu_stage_manifest_v1 *in_manifest);

int omnisu_stage_manifest_load(const char *manifest_path,
                              const char *hmac_key_path,
                              struct omnisu_stage_manifest_v1 *out_manifest);

int omnisu_stage_verify_image_fd(int img_fd,
                                const struct omnisu_stage_manifest_v1 *manifest,
                                bool require_strict_ro_mode,
                                uint8_t out_sha256[32]);

int omnisu_stage_verify_image_file(const char *img_path,
                                  const char *manifest_path,
                                  const char *hmac_key_path,
                                  bool require_strict_ro_mode,
                                  uint8_t out_sha256[32]);

int omnisu_stage_is_mounted(const char *mountpoint,
                           char *out_dev,
                           size_t dev_cap,
                           bool *out_is_ro_erofs);

enum omnisu_stage_rollback_state {
    OMNISU_STAGE_RB_NONE = 0,
    OMNISU_STAGE_RB_CLEANED = 1,
    OMNISU_STAGE_RB_INDETERMINATE = 2,
    OMNISU_STAGE_RB_RESIDUAL = 3,
};

enum omnisu_stage_failure_reason {
    OMNISU_STAGE_FAIL_NONE = 0,
    OMNISU_STAGE_FAIL_PRECHECK = 1,
    OMNISU_STAGE_FAIL_MOUNTINFO_READ = 2,
    OMNISU_STAGE_FAIL_MOUNT_NOT_OBSERVED = 3,
    OMNISU_STAGE_FAIL_OVERMOUNT_SELF_TOP = 4,
    OMNISU_STAGE_FAIL_FOREIGN_TOP_MOUNT = 5,
    OMNISU_STAGE_FAIL_NON_RO_EROFS = 6,
    OMNISU_STAGE_FAIL_CTL_REGISTER = 7,
};

struct omnisu_stage_mount_status {
    int primary_rc;
    int rollback_rc;
    enum omnisu_stage_rollback_state rollback_state;
    enum omnisu_stage_failure_reason fail_reason;
    int observed_mount_count;
    bool mount_attempted;
    bool rollback_umount_attempted;
    bool foreign_top_mount;
    char expected_dev[64];
    char observed_top_dev[128];
};

const char *omnisu_stage_rollback_state_name(enum omnisu_stage_rollback_state state);

int omnisu_stage_erofs_mount_ex(const char *img_path,
                               const char *manifest_path,
                               const char *hmac_key_path,
                               const char *mountpoint,
                               const char *ctl_path,
                               bool require_strict_ro_mode,
                               struct omnisu_stage_mount_status *out_status);

int omnisu_stage_erofs_mount(const char *img_path,
                            const char *manifest_path,
                            const char *hmac_key_path,
                            const char *mountpoint,
                            const char *ctl_path,
                            bool require_strict_ro_mode);

int omnisu_stage_erofs_umount_ctl(const char *mountpoint,
                                 const char *ctl_path,
                                 bool allow_detach_fallback);

int omnisu_stage_erofs_umount(const char *mountpoint, bool allow_detach_fallback);

struct omnisu_stage_test_ops {
    int (*flock_fn)(int fd, int op);
    int (*setup_loop_fn)(int img_fd, uint64_t image_size, char out_loop_dev[64], int *out_loop_fd);
    int (*mount_fn)(const char *src, const char *target, const char *fstype,
                    unsigned long flags, const void *data);
    int (*umount2_fn)(const char *target, int flags);
    int (*count_mounts_fn)(const char *mountpoint, char *out_dev, size_t dev_cap,
                           bool *out_is_ro_erofs);
    int (*ctl_reg_fn)(const char *ctl_path, const char *mountpoint, bool add);
};

void omnisu_stage_test_set_ops(const struct omnisu_stage_test_ops *ops);

#ifdef __cplusplus
}
#endif

#endif /* OMNISU_STAGE_EROFS_H */

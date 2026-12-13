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

#ifdef __cplusplus
}
#endif

#endif /* UNISU_PUB_STAGE_EROFS_H */

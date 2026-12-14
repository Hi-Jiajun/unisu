/* SPDX-License-Identifier: Apache-2.0 */
#ifndef UNISU_PUB_MGR_NAPI_H
#define UNISU_PUB_MGR_NAPI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct unisu_cfg_io_ops;

typedef struct unisu_mgr_ctl_ops {
    int (*open_ctl_fn)(const char *ctl_path, uint32_t role, void *udata);
    int (*ioctl_fn)(int fd, unsigned long req, void *arg, void *udata);
    int (*close_fn)(int fd, void *udata);
    void *udata;
} unisu_mgr_ctl_ops_t;

int unisu_mgr_get_status_json(const char *ctl_path, char *out_json, size_t cap);
int unisu_mgr_set_hdc_mode(const char *ctl_path, const char *conf_path,
                           uint32_t mode, uint32_t ttl_sec, uint32_t max_sessions);
int unisu_mgr_upsert_profile(const char *ctl_path, uint32_t app_uid, const char *bundle_name,
                             bool allow_su, bool unmount_modules, uint64_t caps);
int unisu_mgr_upsert_profile_cert(const char *ctl_path, uint32_t app_uid, const char *bundle_name,
                                  bool allow_su, bool unmount_modules, uint64_t caps,
                                  const char *cert_sha256_hex);
int unisu_mgr_set_module_enabled(const char *modules_dir, const char *module_id, bool enabled);
int unisu_mgr_get_module_scope(const char *modules_dir, const char *module_id,
                               char *out_text, size_t cap);
int unisu_mgr_set_module_scope(const char *modules_dir, const char *module_id, const char *scope_text);
/* Locked read + delta merge (enable/disable) + atomic commit on spawnisk/scope.conf */
int unisu_mgr_merge_module_scope(const char *modules_dir, const char *module_id,
                                 const char *enable_bundles, const char *disable_bundles);
int unisu_mgr_verify_hap_json(const char *hap_path, const char *root_ca_path,
                              char *out_json, size_t cap);
int unisu_mgr_verify_hap_opts_json(const char *hap_path, const char *root_ca_path,
                                   bool require_root_ca, int64_t now_epoch,
                                   char *out_json, size_t cap);

/* Host fault-injection test controls */
void unisu_mgr_test_set_io_ops(const struct unisu_cfg_io_ops *ops);
void unisu_mgr_test_set_ctl_ops(const unisu_mgr_ctl_ops_t *ops);
void unisu_mgr_test_set_modules_dir(const char *modules_dir);

#ifdef __cplusplus
}
#endif

#endif /* UNISU_PUB_MGR_NAPI_H */

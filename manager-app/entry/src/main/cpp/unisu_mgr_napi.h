/* SPDX-License-Identifier: Apache-2.0 */
#ifndef UNISU_PUB_MGR_NAPI_H
#define UNISU_PUB_MGR_NAPI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int unisu_mgr_get_status_json(const char *ctl_path, char *out_json, size_t cap);
int unisu_mgr_set_hdc_mode(const char *ctl_path, const char *conf_path,
                           uint32_t mode, uint32_t ttl_sec, uint32_t max_sessions);
int unisu_mgr_upsert_profile(const char *ctl_path, uint32_t app_uid, const char *bundle_name,
                             bool allow_su, bool unmount_modules, uint64_t caps);
int unisu_mgr_upsert_profile_cert(const char *ctl_path, uint32_t app_uid, const char *bundle_name,
                                  bool allow_su, bool unmount_modules, uint64_t caps,
                                  const char *cert_sha256_hex);
int unisu_mgr_set_module_enabled(const char *modules_dir, const char *module_id, bool enabled);
int unisu_mgr_set_module_scope(const char *modules_dir, const char *module_id, const char *scope_text);
int unisu_mgr_verify_hap_json(const char *hap_path, const char *root_ca_path,
                              char *out_json, size_t cap);
int unisu_mgr_verify_hap_opts_json(const char *hap_path, const char *root_ca_path,
                                   bool require_root_ca, int64_t now_epoch,
                                   char *out_json, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* UNISU_PUB_MGR_NAPI_H */

// SPDX-License-Identifier: Apache-2.0
/*
 * unisu_mgr_napi.c - Native N-API Bridge & Policy Controller for UniSU Manager
 * (com.uniohos.unisu, libunisu_mgr_napi.so).
 *
 * Directly links unversioned OpenHarmony N-API symbols from libace_napi.z.so
 * when built for OHOS (or with UNISU_MGR_DIRECT_NAPI=1) so registration works
 * inside isolated app linker namespaces (moduleNs_default). Falls back to
 * dlsym(RTLD_DEFAULT, ...) only for standalone non-OHOS host C tooling/tests.
 */
#define _GNU_SOURCE
#ifndef UNISU_MGR_DIRECT_NAPI
#if defined(__OHOS__)
#define UNISU_MGR_DIRECT_NAPI 1
#else
#define UNISU_MGR_DIRECT_NAPI 0
#endif
#endif
#if !UNISU_MGR_DIRECT_NAPI
#include <dlfcn.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "spawnisk_api.h"
#include "unisu_config_io.h"
#include "unisu_core_logic.h"
#include "unisu_ctl_client.h"
#include "unisu_hap_cms.h"
#include "unisu_mgr_napi.h"

/* Minimal OpenHarmony N-API ABI structures for dynamic registration */
typedef struct napi_env__ *napi_env;
typedef struct napi_value__ *napi_value;
typedef struct napi_callback_info__ *napi_callback_info;
typedef napi_value (*napi_addon_register_func)(napi_env env, napi_value exports);
typedef napi_value (*napi_callback)(napi_env env, napi_callback_info info);

typedef struct napi_module {
    int nm_version;
    unsigned int nm_flags;
    const char *nm_filename;
    napi_addon_register_func nm_register_func;
    const char *nm_modname;
    void *nm_priv;
    void *reserved[4];
} napi_module;

typedef void (*ohos_napi_module_register_fn)(napi_module *mod);
typedef int (*ohos_napi_create_string_utf8_fn)(napi_env env, const char *str, size_t len, napi_value *res);
typedef int (*ohos_napi_create_int32_fn)(napi_env env, int32_t val, napi_value *res);
typedef int (*ohos_napi_create_function_fn)(napi_env env, const char *name, size_t len,
                                            napi_callback cb, void *data, napi_value *res);
typedef int (*ohos_napi_set_named_property_fn)(napi_env env, napi_value obj, const char *name, napi_value val);
typedef int (*ohos_napi_get_cb_info_fn)(napi_env env, napi_callback_info info, size_t *argc,
                                        napi_value *argv, napi_value *this_arg, void **data);
typedef int (*ohos_napi_get_value_uint32_fn)(napi_env env, napi_value val, uint32_t *res);
typedef int (*ohos_napi_get_value_int64_fn)(napi_env env, napi_value val, int64_t *res);
typedef int (*ohos_napi_get_value_bool_fn)(napi_env env, napi_value val, bool *res);
typedef int (*ohos_napi_get_value_string_utf8_fn)(napi_env env, napi_value val, char *buf,
                                                  size_t bufsize, size_t *res);

#if UNISU_MGR_DIRECT_NAPI
/*
 * Direct unversioned PLT linkage against libace_napi.z.so (matching OHOS
 * napi/native_api.h). In isolated app namespaces, dlsym(RTLD_DEFAULT, ...)
 * returns NULL unless libace_napi.z.so is a DT_NEEDED dependency.
 */
extern void napi_module_register(napi_module *mod);
extern int napi_create_string_utf8(napi_env env, const char *str, size_t len, napi_value *res);
extern int napi_create_int32(napi_env env, int32_t val, napi_value *res);
extern int napi_create_function(napi_env env, const char *name, size_t len,
                                napi_callback cb, void *data, napi_value *res);
extern int napi_set_named_property(napi_env env, napi_value obj, const char *name, napi_value val);
extern int napi_get_cb_info(napi_env env, napi_callback_info info, size_t *argc,
                            napi_value *argv, napi_value *this_arg, void **data);
extern int napi_get_value_uint32(napi_env env, napi_value val, uint32_t *res);
extern int napi_get_value_int64(napi_env env, napi_value val, int64_t *res);
extern int napi_get_value_bool(napi_env env, napi_value val, bool *res);
extern int napi_get_value_string_utf8(napi_env env, napi_value val, char *buf,
                                      size_t bufsize, size_t *res);

#define MGR_RESOLVE_NAPI(fn_type, sym_name) (sym_name)
#else
#define MGR_RESOLVE_NAPI(fn_type, sym_name) ((fn_type)dlsym(RTLD_DEFAULT, #sym_name))
#endif

static const char *mgr_hdc_mode_str(uint32_t m)
{
    switch (m) {
    case UNISU_HDC_MODE_OFF:       return "off";
    case UNISU_HDC_MODE_TTL:       return "ttl";
    case UNISU_HDC_MODE_BOOT:      return "boot";
    case UNISU_HDC_MODE_PERMANENT: return "permanent";
    default:                       return "unknown";
    }
}

static void mgr_mkdir_parents(const char *file_path)
{
    char tmp[280];
    size_t len = strlen(file_path);

    if (len == 0U || len >= sizeof(tmp))
        return;
    memcpy(tmp, file_path, len + 1U);
    for (size_t i = 1U; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, 0700);
            tmp[i] = '/';
        }
    }
}

static uint64_t g_mgr_tmp_seq = 0ULL;

static int mgr_atomic_write(const char *path, const void *buf, size_t len, mode_t mode)
{
    char tmp[320];
    uint64_t seq;
    int fd;
    size_t off = 0U;

    seq = __atomic_fetch_add(&g_mgr_tmp_seq, 1ULL, __ATOMIC_RELAXED) + 1ULL;
    if (snprintf(tmp, sizeof(tmp), "%s.tmp.%d.%" PRIu64, path, (int)getpid(), seq) >= (int)sizeof(tmp))
        return -ENAMETOOLONG;
    mgr_mkdir_parents(path);
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode);
    if (fd < 0)
        return -errno;
    while (off < len) {
        ssize_t w = write(fd, (const uint8_t *)buf + off, len - off);
        if (w < 0) {
            int err = errno;
            if (err == EINTR)
                continue;
            close(fd);
            (void)unlink(tmp);
            return -err;
        }
        off += (size_t)w;
    }
    (void)fsync(fd);
    close(fd);
    if (rename(tmp, path) != 0) {
        int err = -errno;
        (void)unlink(tmp);
        return err;
    }
    return 0;
}

static bool mgr_parse_u64_strict(const char *s, uint64_t *out)
{
    char *end = NULL;
    unsigned long long val;

    if (!s || !out || s[0] == '\0' || s[0] == '-' || s[0] == '+' || s[0] == ' ' || s[0] == '\t')
        return false;
    errno = 0;
    val = strtoull(s, &end, 0);
    if (errno == ERANGE || !end || end == s || *end != '\0')
        return false;
    *out = (uint64_t)val;
    return true;
}

static bool napi_read_utf8_exact(ohos_napi_get_value_string_utf8_fn get_str,
                                 napi_env env, napi_value val,
                                 char *buf, size_t cap)
{
    size_t need = 0U;
    size_t got = 0U;

    if (!get_str || !buf || cap == 0U)
        return false;
    buf[0] = '\0';
    if (get_str(env, val, NULL, 0U, &need) != 0)
        return false;
    if (need >= cap)
        return false; /* Reject oversized input rather than silently truncating */
    if (get_str(env, val, buf, cap, &got) != 0 || got != need)
        return false;
    buf[got] = '\0';
    return true;
}

__attribute__((visibility("default")))
int unisu_mgr_get_status_json(const char *ctl_path, char *out_json, size_t cap)
{
    struct unisu_info_resp info;
    struct unisu_mount_entry_req mreq;
    int fd;
    int n;

    if (!out_json || cap == 0U)
        return -EINVAL;
    out_json[0] = '\0';

    fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_MANAGER_APP);
    if (fd < 0)
        return -errno;
    if (ioctl(fd, UNISU_IOC_GET_INFO, &info) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    memset(&mreq, 0, sizeof(mreq));
    (void)ioctl(fd, UNISU_IOC_GET_MOUNT_AT, &mreq);
    close(fd);

    n = snprintf(out_json, cap,
                 "{\"abi_version\":%u,\"kmod_flags\":%u,\"active_profiles\":%u,"
                 "\"active_mounts\":%u,\"hdc_mode\":\"%s\",\"hdc_remaining_ms\":%" PRIu64 ","
                 "\"safe_mode\":%u,\"audit_count\":%u}",
                 info.abi_version, info.kmod_flags, info.active_profile_count,
                 mreq.total_count, mgr_hdc_mode_str(info.hdc_mode),
                 (uint64_t)info.hdc_remaining_ms, info.safe_mode_active,
                 info.audit_entry_count);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENOSPC;
}

__attribute__((visibility("default")))
int unisu_mgr_set_hdc_mode(const char *ctl_path, const char *conf_path,
                           uint32_t mode, uint32_t ttl_sec, uint32_t max_sessions)
{
    const char *cfg_p = (conf_path && conf_path[0]) ? conf_path : UNISU_DEFAULT_HDC_CONF;
    struct unisu_hdc_mode_req req;
    int fd;

    memset(&req, 0, sizeof(req));
    req.mode = mode;
    req.ttl_seconds = ttl_sec;
    req.max_sessions = max_sessions;
    req.persist_flag = (mode == UNISU_HDC_MODE_PERMANENT) ? 1U : 0U;

    fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_MANAGER_APP);
    if (fd < 0)
        return -errno;
    if (ioctl(fd, UNISU_IOC_SET_HDC_MODE, &req) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    close(fd);

    return unisu_hdc_conf_save(cfg_p, NULL, mode == UNISU_HDC_MODE_PERMANENT);
}

__attribute__((visibility("default")))
int unisu_mgr_upsert_profile_cert(const char *ctl_path, uint32_t app_uid, const char *bundle_name,
                                  bool allow_su, bool unmount_modules, uint64_t caps,
                                  const char *cert_sha256_hex)
{
    struct unisu_app_profile prof;
    int fd;
    int rc = 0;

    if (!spawnisk_bundle_name_valid(bundle_name))
        return -EINVAL;

    memset(&prof, 0, sizeof(prof));
    prof.version = UNISU_ABI_VERSION;
    prof.app_uid = app_uid;
    if (allow_su)
        prof.flags |= UNISU_PROF_FLAG_ALLOW_SU;
    if (unmount_modules)
        prof.flags |= UNISU_PROF_FLAG_UNMOUNT_MODULES;
    else
        prof.flags |= UNISU_PROF_FLAG_GLOBAL_MNT_NS;
    if (cert_sha256_hex && cert_sha256_hex[0] != '\0') {
        if (unisu_hap_parse_hex_sha256(cert_sha256_hex, prof.cert_sha256) != 0)
            return -EINVAL;
        prof.flags |= UNISU_PROF_FLAG_VERIFY_CERT_SHA256;
    }
    prof.target_uid = 0U;
    prof.target_gid = 0U;
    prof.capabilities = caps ? caps : UNISU_CAP_FULL_SET;
    prof.token_mode = UNISU_TOKEN_BIND_SYSTEM_CORE;
    snprintf(prof.bundle_name, sizeof(prof.bundle_name), "%s", bundle_name);
    snprintf(prof.selinux_domain, sizeof(prof.selinux_domain), "%s", UNISU_DEFAULT_ROOT_DOMAIN);

    fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_MANAGER_APP);
    if (fd < 0)
        return -errno;
    if (ioctl(fd, UNISU_IOC_UPSERT_PROFILE, &prof) != 0)
        rc = -errno;
    close(fd);
    return rc;
}

__attribute__((visibility("default")))
int unisu_mgr_upsert_profile(const char *ctl_path, uint32_t app_uid, const char *bundle_name,
                             bool allow_su, bool unmount_modules, uint64_t caps)
{
    return unisu_mgr_upsert_profile_cert(ctl_path, app_uid, bundle_name,
                                         allow_su, unmount_modules, caps, NULL);
}

static bool mgr_module_id_valid(const char *module_id)
{
    size_t len;

    if (!module_id || module_id[0] == '\0')
        return false;
    len = strlen(module_id);
    if (len >= 96U || module_id[0] == '.')
        return false;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)module_id[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok)
            return false;
        if (c == '.' && i + 1U < len && module_id[i + 1U] == '.')
            return false;
    }
    return true;
}

__attribute__((visibility("default")))
int unisu_mgr_set_module_enabled(const char *modules_dir, const char *module_id, bool enabled)
{
    const char *mroot = (modules_dir && modules_dir[0]) ? modules_dir : UNISU_DEFAULT_MODULES_DIR;
    char dis_path[320];

    if (!mgr_module_id_valid(module_id))
        return -EINVAL;
    if (mroot[0] != '/' || strstr(mroot, "..") != NULL)
        return -EINVAL;

    if (snprintf(dis_path, sizeof(dis_path), "%s/%s/disable", mroot, module_id) >= (int)sizeof(dis_path))
        return -ENAMETOOLONG;

    if (enabled) {
        if (unlink(dis_path) != 0 && errno != ENOENT)
            return -errno;
        return 0;
    }
    return mgr_atomic_write(dis_path, "disabled_by_manager\n", 20U, 0644);
}

__attribute__((visibility("default")))
int unisu_mgr_set_module_scope(const char *modules_dir, const char *module_id, const char *scope_text)
{
    const char *mroot = (modules_dir && modules_dir[0]) ? modules_dir : UNISU_DEFAULT_MODULES_DIR;
    char scope_path[320];

    if (!mgr_module_id_valid(module_id) || !spawnisk_scope_text_valid(scope_text))
        return -EINVAL;
    if (mroot[0] != '/' || strstr(mroot, "..") != NULL)
        return -EINVAL;
    if (snprintf(scope_path, sizeof(scope_path), "%s/%s/spawnisk/scope.conf", mroot, module_id) >=
        (int)sizeof(scope_path))
        return -ENAMETOOLONG;

    return mgr_atomic_write(scope_path, scope_text, strlen(scope_text), 0644);
}

__attribute__((visibility("default")))
int unisu_mgr_verify_hap_opts_json(const char *hap_path, const char *root_ca_path,
                                   bool require_root_ca, int64_t now_epoch,
                                   char *out_json, size_t cap)
{
    struct stat st;
    struct unisu_cms_verify_result res;
    struct unisu_cms_verify_opts vopts;
    uint8_t *anchor = NULL;
    size_t anchor_len = 0U;
    const char *effective_ca = (root_ca_path && root_ca_path[0] != '\0') ? root_ca_path : NULL;
    void *mapped;
    char hex_leaf[65];
    int fd;
    int rc;
    int n;

    if (!hap_path || !out_json || cap == 0U || now_epoch < 0 ||
        hap_path[0] != '/' || strstr(hap_path, "..") != NULL)
        return -EINVAL;
    out_json[0] = '\0';

    if (!effective_ca && require_root_ca) {
        const char *def_ca = getenv("UNISU_DEFAULT_ROOT_CA_DER");
        effective_ca = (def_ca && def_ca[0] != '\0') ? def_ca : UNISU_DEFAULT_ROOT_CA_DER;
    }

    if (effective_ca) {
        struct stat ast;
        size_t off = 0U;
        int afd;

        if (effective_ca[0] != '/' || strstr(effective_ca, "..") != NULL)
            return -EINVAL;
        afd = open(effective_ca, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (afd < 0)
            return require_root_ca ? -EACCES : -errno;
        if (fstat(afd, &ast) != 0 || !S_ISREG(ast.st_mode) || ast.st_size <= 0 ||
            (size_t)ast.st_size > UNISU_CMS_MAX_DER_LEN) {
            close(afd);
            return -EINVAL;
        }
        anchor = (uint8_t *)malloc((size_t)ast.st_size);
        if (!anchor) {
            close(afd);
            return -ENOMEM;
        }
        while (off < (size_t)ast.st_size) {
            ssize_t r = read(afd, anchor + off, (size_t)ast.st_size - off);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0) {
                int err = (r < 0) ? -errno : -EIO;
                free(anchor);
                close(afd);
                return err;
            }
            off += (size_t)r;
        }
        {
            uint8_t extra_ca = 0U;
            if (read(afd, &extra_ca, 1U) != 0) {
                free(anchor);
                close(afd);
                return -EIO;
            }
        }
        close(afd);
        anchor_len = off;
    } else if (require_root_ca) {
        return -EACCES;
    }

    fd = open(hap_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        free(anchor);
        return -errno;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        st.st_size > (off_t)(256LL * 1024LL * 1024LL)) {
        free(anchor);
        close(fd);
        return -EINVAL;
    }

    mapped = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mapped == MAP_FAILED) {
        free(anchor);
        return -errno;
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
    if (rc != 0)
        return rc;

    unisu_hap_format_hex_sha256(res.leaf_cert_sha256, hex_leaf);
    n = snprintf(out_json, cap,
                 "{\"ok\":true,\"hap_version\":%u,\"certs\":%u,\"chain_depth\":%u,"
                 "\"sig_verified\":%s,\"chain_verified\":%s,\"merkle_verified\":%s,"
                 "\"anchor_verified\":%s,\"validity_checked\":%s,"
                 "\"leaf_sha256\":\"%s\"}",
                 res.hap_version, res.cert_count, res.chain_depth,
                 res.sig_verified ? "true" : "false",
                 res.chain_verified ? "true" : "false",
                 res.merkle_verified ? "true" : "false",
                 res.anchor_verified ? "true" : "false",
                 res.validity_checked ? "true" : "false",
                 hex_leaf);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENOSPC;
}

static bool mgr_env_flag_fail_closed(const char *s)
{
    if (!s || s[0] == '\0')
        return false;
    if (strcmp(s, "0") == 0 || strcasecmp(s, "false") == 0 || strcasecmp(s, "no") == 0)
        return false;
    return true;
}

__attribute__((visibility("default")))
int unisu_mgr_verify_hap_json(const char *hap_path, const char *root_ca_path,
                              char *out_json, size_t cap)
{
    bool req_ca = mgr_env_flag_fail_closed(getenv("UNISU_REQUIRE_ROOT_CA"));

    return unisu_mgr_verify_hap_opts_json(hap_path, root_ca_path, req_ca, 0, out_json, cap);
}

static napi_value js_get_status_json(napi_env env, napi_callback_info info)
{
    char buf[512];
    napi_value out = NULL;
    ohos_napi_create_string_utf8_fn create_str =
        MGR_RESOLVE_NAPI(ohos_napi_create_string_utf8_fn, napi_create_string_utf8);

    (void)info;
    if (unisu_mgr_get_status_json(NULL, buf, sizeof(buf)) != 0)
        snprintf(buf, sizeof(buf), "{}");
    if (create_str)
        (void)create_str(env, buf, strlen(buf), &out);
    return out;
}

static napi_value js_set_hdc_mode(napi_env env, napi_callback_info info)
{
    size_t argc = 3U;
    napi_value argv[3] = { NULL, NULL, NULL };
    uint32_t mode = 0U, ttl = 0U, max_s = 0U;
    int rc = -ENOSYS;
    napi_value out = NULL;
    ohos_napi_get_cb_info_fn get_cb =
        MGR_RESOLVE_NAPI(ohos_napi_get_cb_info_fn, napi_get_cb_info);
    ohos_napi_get_value_uint32_fn get_u32 =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_uint32_fn, napi_get_value_uint32);
    ohos_napi_create_int32_fn create_i32 =
        MGR_RESOLVE_NAPI(ohos_napi_create_int32_fn, napi_create_int32);

    if (get_cb && get_u32 && get_cb(env, info, &argc, argv, NULL, NULL) == 0 && argc >= 3U) {
        if (get_u32(env, argv[0], &mode) != 0 ||
            get_u32(env, argv[1], &ttl) != 0 ||
            get_u32(env, argv[2], &max_s) != 0)
            rc = -EINVAL;
        else
            rc = unisu_mgr_set_hdc_mode(NULL, NULL, mode, ttl, max_s);
    } else if (get_cb) {
        rc = -EINVAL;
    }
    if (create_i32)
        (void)create_i32(env, rc, &out);
    return out;
}

static napi_value js_upsert_profile(napi_env env, napi_callback_info info)
{
    size_t argc = 5U;
    napi_value argv[5] = { NULL, NULL, NULL, NULL, NULL };
    uint32_t uid = 0U;
    bool allow_su = false, umount_mod = true;
    char bundle[128] = { 0 };
    char caps_hex[32] = { 0 };
    uint64_t caps_val = 0ULL;
    int rc = -ENOSYS;
    napi_value out = NULL;
    ohos_napi_get_cb_info_fn get_cb =
        MGR_RESOLVE_NAPI(ohos_napi_get_cb_info_fn, napi_get_cb_info);
    ohos_napi_get_value_uint32_fn get_u32 =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_uint32_fn, napi_get_value_uint32);
    ohos_napi_get_value_bool_fn get_bool =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_bool_fn, napi_get_value_bool);
    ohos_napi_get_value_string_utf8_fn get_str =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_string_utf8_fn, napi_get_value_string_utf8);
    ohos_napi_create_int32_fn create_i32 =
        MGR_RESOLVE_NAPI(ohos_napi_create_int32_fn, napi_create_int32);

    if (get_cb && get_u32 && get_bool && get_str &&
        get_cb(env, info, &argc, argv, NULL, NULL) == 0 && argc >= 5U) {
        if (get_u32(env, argv[0], &uid) != 0 ||
            !napi_read_utf8_exact(get_str, env, argv[1], bundle, sizeof(bundle)) ||
            get_bool(env, argv[2], &allow_su) != 0 ||
            get_bool(env, argv[3], &umount_mod) != 0 ||
            !napi_read_utf8_exact(get_str, env, argv[4], caps_hex, sizeof(caps_hex)) ||
            !mgr_parse_u64_strict(caps_hex, &caps_val)) {
            rc = -EINVAL;
        } else {
            rc = unisu_mgr_upsert_profile(NULL, uid, bundle, allow_su, umount_mod, caps_val);
        }
    } else if (get_cb) {
        rc = -EINVAL;
    }
    if (create_i32)
        (void)create_i32(env, rc, &out);
    return out;
}

static napi_value js_set_module_enabled(napi_env env, napi_callback_info info)
{
    size_t argc = 2U;
    napi_value argv[2] = { NULL, NULL };
    char mod_id[96] = { 0 };
    bool enabled = false;
    int rc = -ENOSYS;
    napi_value out = NULL;
    ohos_napi_get_cb_info_fn get_cb =
        MGR_RESOLVE_NAPI(ohos_napi_get_cb_info_fn, napi_get_cb_info);
    ohos_napi_get_value_string_utf8_fn get_str =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_string_utf8_fn, napi_get_value_string_utf8);
    ohos_napi_get_value_bool_fn get_bool =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_bool_fn, napi_get_value_bool);
    ohos_napi_create_int32_fn create_i32 =
        MGR_RESOLVE_NAPI(ohos_napi_create_int32_fn, napi_create_int32);

    if (get_cb && get_str && get_bool &&
        get_cb(env, info, &argc, argv, NULL, NULL) == 0 && argc >= 2U) {
        if (!napi_read_utf8_exact(get_str, env, argv[0], mod_id, sizeof(mod_id)) ||
            get_bool(env, argv[1], &enabled) != 0)
            rc = -EINVAL;
        else
            rc = unisu_mgr_set_module_enabled(NULL, mod_id, enabled);
    } else if (get_cb) {
        rc = -EINVAL;
    }
    if (create_i32)
        (void)create_i32(env, rc, &out);
    return out;
}

static napi_value js_upsert_profile_cert(napi_env env, napi_callback_info info)
{
    size_t argc = 6U;
    napi_value argv[6] = { NULL, NULL, NULL, NULL, NULL, NULL };
    uint32_t uid = 0U;
    bool allow_su = false, umount_mod = true;
    char bundle[128] = { 0 };
    char caps_hex[32] = { 0 };
    char cert_hex[72] = { 0 };
    uint64_t caps_val = 0ULL;
    int rc = -ENOSYS;
    napi_value out = NULL;
    ohos_napi_get_cb_info_fn get_cb =
        MGR_RESOLVE_NAPI(ohos_napi_get_cb_info_fn, napi_get_cb_info);
    ohos_napi_get_value_uint32_fn get_u32 =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_uint32_fn, napi_get_value_uint32);
    ohos_napi_get_value_bool_fn get_bool =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_bool_fn, napi_get_value_bool);
    ohos_napi_get_value_string_utf8_fn get_str =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_string_utf8_fn, napi_get_value_string_utf8);
    ohos_napi_create_int32_fn create_i32 =
        MGR_RESOLVE_NAPI(ohos_napi_create_int32_fn, napi_create_int32);

    if (get_cb && get_u32 && get_bool && get_str &&
        get_cb(env, info, &argc, argv, NULL, NULL) == 0 && argc >= 6U) {
        if (get_u32(env, argv[0], &uid) != 0 ||
            !napi_read_utf8_exact(get_str, env, argv[1], bundle, sizeof(bundle)) ||
            get_bool(env, argv[2], &allow_su) != 0 ||
            get_bool(env, argv[3], &umount_mod) != 0 ||
            !napi_read_utf8_exact(get_str, env, argv[4], caps_hex, sizeof(caps_hex)) ||
            !mgr_parse_u64_strict(caps_hex, &caps_val) ||
            !napi_read_utf8_exact(get_str, env, argv[5], cert_hex, sizeof(cert_hex))) {
            rc = -EINVAL;
        } else {
            rc = unisu_mgr_upsert_profile_cert(NULL, uid, bundle, allow_su, umount_mod,
                                               caps_val, cert_hex[0] ? cert_hex : NULL);
        }
    } else if (get_cb) {
        rc = -EINVAL;
    }
    if (create_i32)
        (void)create_i32(env, rc, &out);
    return out;
}

static napi_value js_set_module_scope(napi_env env, napi_callback_info info)
{
    size_t argc = 2U;
    napi_value argv[2] = { NULL, NULL };
    char mod_id[96] = { 0 };
    char scope_txt[2050] = { 0 };
    int rc = -ENOSYS;
    napi_value out = NULL;
    ohos_napi_get_cb_info_fn get_cb =
        MGR_RESOLVE_NAPI(ohos_napi_get_cb_info_fn, napi_get_cb_info);
    ohos_napi_get_value_string_utf8_fn get_str =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_string_utf8_fn, napi_get_value_string_utf8);
    ohos_napi_create_int32_fn create_i32 =
        MGR_RESOLVE_NAPI(ohos_napi_create_int32_fn, napi_create_int32);

    if (get_cb && get_str && get_cb(env, info, &argc, argv, NULL, NULL) == 0 && argc >= 2U) {
        if (!napi_read_utf8_exact(get_str, env, argv[0], mod_id, sizeof(mod_id)) ||
            !napi_read_utf8_exact(get_str, env, argv[1], scope_txt, sizeof(scope_txt)))
            rc = -EINVAL;
        else
            rc = unisu_mgr_set_module_scope(NULL, mod_id, scope_txt);
    } else if (get_cb) {
        rc = -EINVAL;
    }
    if (create_i32)
        (void)create_i32(env, rc, &out);
    return out;
}

static napi_value js_verify_hap(napi_env env, napi_callback_info info)
{
    size_t argc = 4U;
    napi_value argv[4] = { NULL, NULL, NULL, NULL };
    char hap_path[256] = { 0 };
    char ca_path[256] = { 0 };
    char buf[512];
    bool req_ca = mgr_env_flag_fail_closed(getenv("UNISU_REQUIRE_ROOT_CA"));
    int64_t now_epoch = 0;
    napi_value out = NULL;
    ohos_napi_get_cb_info_fn get_cb =
        MGR_RESOLVE_NAPI(ohos_napi_get_cb_info_fn, napi_get_cb_info);
    ohos_napi_get_value_string_utf8_fn get_str =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_string_utf8_fn, napi_get_value_string_utf8);
    ohos_napi_get_value_bool_fn get_bool =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_bool_fn, napi_get_value_bool);
    ohos_napi_get_value_int64_fn get_i64 =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_int64_fn, napi_get_value_int64);
    ohos_napi_get_value_uint32_fn get_u32 =
        MGR_RESOLVE_NAPI(ohos_napi_get_value_uint32_fn, napi_get_value_uint32);
    ohos_napi_create_string_utf8_fn create_str =
        MGR_RESOLVE_NAPI(ohos_napi_create_string_utf8_fn, napi_create_string_utf8);

    snprintf(buf, sizeof(buf), "{\"ok\":false}");
    if (get_cb && get_str && get_cb(env, info, &argc, argv, NULL, NULL) == 0 && argc >= 1U) {
        bool ok = napi_read_utf8_exact(get_str, env, argv[0], hap_path, sizeof(hap_path));
        if (ok && argc >= 2U && argv[1])
            ok = napi_read_utf8_exact(get_str, env, argv[1], ca_path, sizeof(ca_path));
        if (ok && argc >= 3U && argv[2]) {
            bool arg_req = false;
            if (!get_bool || get_bool(env, argv[2], &arg_req) != 0)
                ok = false;
            else
                req_ca = req_ca || arg_req; /* Never weaken env-enforced UNISU_REQUIRE_ROOT_CA */
        }
        if (ok && argc >= 4U && argv[3]) {
            if (get_i64 && get_i64(env, argv[3], &now_epoch) == 0) {
                if (now_epoch < 0)
                    ok = false;
            } else if (get_u32) {
                uint32_t u32_ep = 0U;
                if (get_u32(env, argv[3], &u32_ep) == 0)
                    now_epoch = (int64_t)u32_ep;
                else
                    ok = false;
            } else {
                ok = false;
            }
        }
        if (!ok ||
            unisu_mgr_verify_hap_opts_json(hap_path, ca_path[0] ? ca_path : NULL,
                                           req_ca, now_epoch, buf, sizeof(buf)) != 0)
            snprintf(buf, sizeof(buf), "{\"ok\":false}");
    }
    if (create_str)
        (void)create_str(env, buf, strlen(buf), &out);
    return out;
}

static napi_value mgr_napi_init(napi_env env, napi_value exports)
{
    static const struct {
        const char   *name;
        napi_callback cb;
    } funcs[] = {
        { "getStatusJson",     js_get_status_json     },
        { "setHdcMode",        js_set_hdc_mode        },
        { "upsertProfile",     js_upsert_profile      },
        { "upsertProfileCert", js_upsert_profile_cert },
        { "setModuleEnabled",  js_set_module_enabled  },
        { "setModuleScope",    js_set_module_scope    },
        { "verifyHap",         js_verify_hap          },
    };
    ohos_napi_create_string_utf8_fn create_str =
        MGR_RESOLVE_NAPI(ohos_napi_create_string_utf8_fn, napi_create_string_utf8);
    ohos_napi_create_function_fn create_fn =
        MGR_RESOLVE_NAPI(ohos_napi_create_function_fn, napi_create_function);
    ohos_napi_set_named_property_fn set_prop =
        MGR_RESOLVE_NAPI(ohos_napi_set_named_property_fn, napi_set_named_property);

    if (create_str && set_prop) {
        napi_value ver_val = NULL;
        if (create_str(env, "3.0.0", 5U, &ver_val) == 0 && ver_val)
            (void)set_prop(env, exports, "bridgeVersion", ver_val);
    }
    if (create_fn && set_prop) {
        for (size_t i = 0U; i < sizeof(funcs) / sizeof(funcs[0]); i++) {
            napi_value fn_val = NULL;
            if (create_fn(env, funcs[i].name, strlen(funcs[i].name), funcs[i].cb, NULL, &fn_val) == 0 && fn_val)
                (void)set_prop(env, exports, funcs[i].name, fn_val);
        }
    }
    return exports;
}

static napi_module g_unisu_mgr_module = {
    .nm_version       = 1,
    .nm_flags         = 0U,
    .nm_filename      = NULL,
    .nm_register_func = mgr_napi_init,
    .nm_modname       = "unisu_mgr_napi",
    .nm_priv          = NULL,
    .reserved         = { 0 },
};

__attribute__((constructor))
static void register_unisu_mgr_napi_module(void)
{
#if UNISU_MGR_DIRECT_NAPI
    napi_module_register(&g_unisu_mgr_module);
#else
    ohos_napi_module_register_fn reg_fn =
        MGR_RESOLVE_NAPI(ohos_napi_module_register_fn, napi_module_register);
    if (reg_fn)
        reg_fn(&g_unisu_mgr_module);
#endif
}

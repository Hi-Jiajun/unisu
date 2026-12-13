/* SPDX-License-Identifier: Apache-2.0 */
/*
 * unisu_config_io.h - Shared Atomic HMAC-SHA256 Persisted Configuration I/O
 * for both `unisu` CLI/daemon and `libunisu_mgr_napi.so` (single source of truth).
 */
#ifndef UNISU_PUB_CONFIG_IO_H
#define UNISU_PUB_CONFIG_IO_H

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "unisu_core_logic.h"
#include "unisu_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

static inline void unisu_cfg_mkdir_parents(const char *file_path, mode_t dir_mode)
{
    char tmp[384];
    size_t len;

    if (!file_path)
        return;
    len = strlen(file_path);
    if (len == 0U || len >= sizeof(tmp))
        return;
    memcpy(tmp, file_path, len + 1U);
    for (size_t i = 1U; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, dir_mode);
            tmp[i] = '/';
        }
    }
}

static inline int unisu_cfg_write_atomic(const char *path, const void *buf, size_t len, mode_t mode)
{
    static volatile unsigned int s_tmp_seq = 0U;
    char tmp_path[384];
    long tid = (long)syscall(SYS_gettid);
    unsigned int seq = __atomic_add_fetch(&s_tmp_seq, 1U, __ATOMIC_RELAXED);
    mode_t req_mode = mode & (mode_t)0777;
    struct stat st;
    int fd;
    size_t off = 0U;

    if (!path || path[0] == '\0' || !buf)
        return -EINVAL;
    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d.%ld.%u",
                 path, (int)getpid(), tid, seq) >= (int)sizeof(tmp_path))
        return -ENAMETOOLONG;

    unisu_cfg_mkdir_parents(path, 0700);
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, req_mode);
    if (fd < 0)
        return -errno;
    if (fstat(fd, &st) != 0) {
        int err = -errno;
        close(fd);
        (void)unlink(tmp_path);
        return err;
    }
    /*
     * Enforce least-privilege without calling chmod()/fchmod()/fchmodat()
     * (forbidden under OHOS Enforcing=1 setattr rules and ELF symbol gates)
     * and without mutating process-global umask() in a shared header linked
     * into multi-threaded processes such as libunisu_mgr_napi.so.
     * open(O_CREAT|O_EXCL|O_NOFOLLOW, req_mode) yields (req_mode & ~umask),
     * so fail closed if unexpected bits are set (e.g. default ACL widening)
     * or if a pathological umask strips requested owner-read permission.
     */
    if (!S_ISREG(st.st_mode) ||
        ((st.st_mode & (mode_t)07777) & ~req_mode) != 0 ||
        ((req_mode & S_IRUSR) != 0 && (st.st_mode & S_IRUSR) == 0)) {
        close(fd);
        (void)unlink(tmp_path);
        return -EPERM;
    }
    while (off < len) {
        ssize_t w = write(fd, (const uint8_t *)buf + off, len - off);
        if (w <= 0) {
            int err;
            if (w < 0 && errno == EINTR)
                continue;
            err = (w < 0) ? -errno : -EIO;
            close(fd);
            (void)unlink(tmp_path);
            return err;
        }
        off += (size_t)w;
    }
    if (fsync(fd) != 0) {
        int err = -errno;
        close(fd);
        (void)unlink(tmp_path);
        return err;
    }
    close(fd);
    if (rename(tmp_path, path) != 0) {
        int err = -errno;
        (void)unlink(tmp_path);
        return err;
    }
    return 0;
}

static inline void unisu_cfg_derive_key_path(const char *conf_path, const char *explicit_key_path,
                                             char *out, size_t cap)
{
    if (explicit_key_path && explicit_key_path[0] != '\0') {
        snprintf(out, cap, "%s", explicit_key_path);
        return;
    }
    if (conf_path && conf_path[0] != '\0') {
        const char *slash = strrchr(conf_path, '/');
        if (slash && (size_t)(slash - conf_path) + 12U < cap) {
            size_t dlen = (size_t)(slash - conf_path);
            memcpy(out, conf_path, dlen);
            snprintf(out + dlen, cap - dlen, "/.hmac.key");
            return;
        }
    }
    snprintf(out, cap, "%s", UNISU_DEFAULT_HMAC_KEY);
}

static inline int unisu_cfg_load_or_create_key(const char *key_path, bool create_if_missing,
                                               uint8_t out_key[UNISU_HMAC_KEY_BYTES])
{
    int fd = open(key_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
        struct stat st;
        ssize_t r;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
            (st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
            close(fd);
            return -EPERM;
        }
        r = read(fd, out_key, UNISU_HMAC_KEY_BYTES);
        close(fd);
        if (r == (ssize_t)UNISU_HMAC_KEY_BYTES)
            return 0;
        unisu_memzero_explicit(out_key, UNISU_HMAC_KEY_BYTES);
        return -EIO;
    }
    if (!create_if_missing)
        return -errno;

    {
        size_t got = 0U;
#ifdef SYS_getrandom
        while (got < UNISU_HMAC_KEY_BYTES) {
            long r = syscall(SYS_getrandom, out_key + got, UNISU_HMAC_KEY_BYTES - got, 0);
            if (r < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            if (r == 0)
                break;
            got += (size_t)r;
        }
#endif
        if (got < UNISU_HMAC_KEY_BYTES) {
            int rfd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
            if (rfd < 0)
                return -errno;
            while (got < UNISU_HMAC_KEY_BYTES) {
                ssize_t r = read(rfd, out_key + got, UNISU_HMAC_KEY_BYTES - got);
                if (r <= 0) {
                    int err = (r < 0) ? -errno : -EIO;
                    close(rfd);
                    return err;
                }
                got += (size_t)r;
            }
            close(rfd);
        }
    }
    return unisu_cfg_write_atomic(key_path, out_key, UNISU_HMAC_KEY_BYTES, 0600);
}

static inline int unisu_hdc_conf_save(const char *conf_path, const char *explicit_key_path,
                                      bool permanent_enabled)
{
    struct unisu_persisted_hdc_v2 cfg;
    char key_path[320];
    uint8_t key[UNISU_HMAC_KEY_BYTES];
    int rc;

    unisu_cfg_derive_key_path(conf_path, explicit_key_path, key_path, sizeof(key_path));
    rc = unisu_cfg_load_or_create_key(key_path, true, key);
    if (rc != 0)
        return rc;

    memset(&cfg, 0, sizeof(cfg));
    cfg.magic = UNISU_PERSIST_HDC_MAGIC;
    cfg.version = UNISU_ABI_VERSION;
    cfg.permanent_enabled = permanent_enabled ? 1U : 0U;
    unisu_hmac_sha256(key, sizeof(key), &cfg, offsetof(struct unisu_persisted_hdc_v2, hmac_sha256),
                      cfg.hmac_sha256);
    unisu_memzero_explicit(key, sizeof(key));
    return unisu_cfg_write_atomic(conf_path, &cfg, sizeof(cfg), 0600);
}

static inline int unisu_hdc_conf_load(const char *conf_path, const char *explicit_key_path,
                                      bool *out_permanent)
{
    struct unisu_persisted_hdc_v2 cfg;
    char key_path[320];
    uint8_t key[UNISU_HMAC_KEY_BYTES];
    uint8_t expected[UNISU_HMAC_TAG_BYTES];
    ssize_t r;
    int fd;
    int rc;

    if (!conf_path || !out_permanent)
        return -EINVAL;
    *out_permanent = false;

    fd = open(conf_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return (errno == ENOENT) ? 0 : -errno;
    r = read(fd, &cfg, sizeof(cfg));
    close(fd);
    if (r != (ssize_t)sizeof(cfg))
        return -EIO;
    if (cfg.magic != UNISU_PERSIST_HDC_MAGIC || cfg.version != UNISU_ABI_VERSION)
        return -EINVAL;

    unisu_cfg_derive_key_path(conf_path, explicit_key_path, key_path, sizeof(key_path));
    rc = unisu_cfg_load_or_create_key(key_path, false, key);
    if (rc != 0)
        return -EBADMSG;

    unisu_hmac_sha256(key, sizeof(key), &cfg, offsetof(struct unisu_persisted_hdc_v2, hmac_sha256),
                      expected);
    unisu_memzero_explicit(key, sizeof(key));
    if (!unisu_ct_memeq(cfg.hmac_sha256, expected, sizeof(expected)))
        return -EBADMSG;

    *out_permanent = (cfg.permanent_enabled == 1U);
    return 0;
}

static inline int unisu_profiles_conf_save(const char *conf_path, const char *explicit_key_path,
                                           const struct unisu_app_profile *profs, uint32_t count)
{
    struct unisu_persisted_profiles_hdr hdr;
    char key_path[320];
    uint8_t key[UNISU_HMAC_KEY_BYTES];
    size_t body_bytes;
    size_t total_bytes;
    uint8_t *blob;
    uint8_t *mac_buf;
    size_t mac_len;
    int rc;

    if (!conf_path || count > UNISU_MAX_PERSIST_PROFS || (count > 0U && !profs))
        return -EINVAL;

    unisu_cfg_derive_key_path(conf_path, explicit_key_path, key_path, sizeof(key_path));
    rc = unisu_cfg_load_or_create_key(key_path, true, key);
    if (rc != 0)
        return rc;

    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = UNISU_PERSIST_PROF_MAGIC;
    hdr.version = UNISU_ABI_VERSION;
    hdr.count = count;

    body_bytes = (size_t)count * sizeof(struct unisu_app_profile);
    mac_len = offsetof(struct unisu_persisted_profiles_hdr, hmac_sha256) + body_bytes;
    mac_buf = (uint8_t *)malloc(mac_len);
    total_bytes = sizeof(hdr) + body_bytes;
    blob = (uint8_t *)malloc(total_bytes);
    if (!mac_buf || !blob) {
        free(mac_buf);
        free(blob);
        unisu_memzero_explicit(key, sizeof(key));
        return -ENOMEM;
    }

    memcpy(mac_buf, &hdr, offsetof(struct unisu_persisted_profiles_hdr, hmac_sha256));
    if (body_bytes > 0U)
        memcpy(mac_buf + offsetof(struct unisu_persisted_profiles_hdr, hmac_sha256), profs, body_bytes);
    unisu_hmac_sha256(key, sizeof(key), mac_buf, mac_len, hdr.hmac_sha256);
    unisu_memzero_explicit(key, sizeof(key));
    free(mac_buf);

    memcpy(blob, &hdr, sizeof(hdr));
    if (body_bytes > 0U)
        memcpy(blob + sizeof(hdr), profs, body_bytes);
    rc = unisu_cfg_write_atomic(conf_path, blob, total_bytes, 0600);
    free(blob);
    return rc;
}

static inline int unisu_profiles_conf_load(const char *conf_path, const char *explicit_key_path,
                                           struct unisu_app_profile *out_profs, uint32_t max_count,
                                           uint32_t *out_count)
{
    struct unisu_persisted_profiles_hdr hdr;
    char key_path[320];
    uint8_t key[UNISU_HMAC_KEY_BYTES];
    uint8_t expected[UNISU_HMAC_TAG_BYTES];
    size_t body_bytes;
    size_t mac_len;
    uint8_t *mac_buf;
    int fd;
    int rc;

    if (!conf_path || !out_count)
        return -EINVAL;
    *out_count = 0U;

    fd = open(conf_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return (errno == ENOENT) ? 0 : -errno;

    if (read(fd, &hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr)) {
        close(fd);
        return -EIO;
    }
    if (hdr.magic != UNISU_PERSIST_PROF_MAGIC || hdr.version != UNISU_ABI_VERSION ||
        hdr.count > UNISU_MAX_PERSIST_PROFS || hdr.count > max_count) {
        close(fd);
        return -EINVAL;
    }

    body_bytes = (size_t)hdr.count * sizeof(struct unisu_app_profile);
    if (body_bytes > 0U) {
        size_t got = 0U;
        while (got < body_bytes) {
            ssize_t r = read(fd, (uint8_t *)out_profs + got, body_bytes - got);
            if (r <= 0) {
                close(fd);
                return -EIO;
            }
            got += (size_t)r;
        }
    }
    close(fd);

    unisu_cfg_derive_key_path(conf_path, explicit_key_path, key_path, sizeof(key_path));
    rc = unisu_cfg_load_or_create_key(key_path, false, key);
    if (rc != 0)
        return -EBADMSG;

    mac_len = offsetof(struct unisu_persisted_profiles_hdr, hmac_sha256) + body_bytes;
    mac_buf = (uint8_t *)malloc(mac_len);
    if (!mac_buf) {
        unisu_memzero_explicit(key, sizeof(key));
        return -ENOMEM;
    }
    memcpy(mac_buf, &hdr, offsetof(struct unisu_persisted_profiles_hdr, hmac_sha256));
    if (body_bytes > 0U)
        memcpy(mac_buf + offsetof(struct unisu_persisted_profiles_hdr, hmac_sha256), out_profs, body_bytes);
    unisu_hmac_sha256(key, sizeof(key), mac_buf, mac_len, expected);
    unisu_memzero_explicit(key, sizeof(key));
    free(mac_buf);

    if (!unisu_ct_memeq(hdr.hmac_sha256, expected, sizeof(expected)))
        return -EBADMSG;

    for (uint32_t i = 0U; i < hdr.count; i++) {
        if (unisu_validate_profile(&out_profs[i]) != 0)
            return -EINVAL;
    }
    *out_count = hdr.count;
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* UNISU_PUB_CONFIG_IO_H */

/* SPDX-License-Identifier: Apache-2.0 */
/*
 * omnisu_config_io.h - Shared Atomic HMAC-SHA256 Persisted Configuration I/O
 * for both `omnisu` CLI/daemon and `libomnisu_mgr_napi.so` (single source of truth).
 */
#ifndef OMNISU_CONFIG_IO_H
#define OMNISU_CONFIG_IO_H

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1U
#endif

#include "omnisu_core_logic.h"
#include "omnisu_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

static inline void omnisu_cfg_mkdir_parents(const char *file_path, mode_t dir_mode)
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

static inline int omnisu_cfg_read_exact_eof(int fd, void *buf, size_t len)
{
    size_t got = 0U;
    uint8_t extra = 0U;

    while (got < len) {
        ssize_t r = read(fd, (uint8_t *)buf + got, len - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (r == 0)
            return -EIO;
        got += (size_t)r;
    }
    for (;;) {
        ssize_t er = read(fd, &extra, 1U);
        if (er < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (er != 0)
            return -EIO;
        break;
    }
    return 0;
}

struct omnisu_cfg_io_ops {
    ssize_t (*write_fn)(int fd, const void *buf, size_t count, void *udata);
    int     (*fsync_fn)(int fd, bool is_dir, void *udata);
    int     (*close_fn)(int fd, void *udata);
    int     (*rename_fn)(const char *oldpath, const char *newpath, void *udata);
    int     (*open_dir_fn)(const char *dir_path, void *udata);
    void   *udata;
    /* Optional hook for closing parent dirfd; NULL uses close() */
    int     (*close_dir_fn)(int fd, void *udata);
};

/*
 * P1-14: Explicit phase result for atomic configuration writes.
 *   - published == false (rc < 0): pre-rename failure; temp file cleaned up,
 *     existing target file is untouched byte-for-byte.
 *   - published == true && rc == 0: rename() succeeded AND parent dir fsync/close succeeded.
 *   - published == true && rc < 0 (durability_rc < 0): rename() ALREADY published the new
 *     target on disk, and only post-rename parent-directory fsync/close failed. Callers
 *     MUST NOT mistake this for an unpublished write or roll back companion kernel state.
 */
struct omnisu_cfg_write_result {
    int  rc;
    int  durability_rc;
    bool published;
};

static inline int omnisu_cfg_parent_dir(const char *path, char *out_dir, size_t cap)
{
    const char *slash;
    size_t dlen;

    if (!path || path[0] == '\0' || !out_dir || cap < 2U)
        return -EINVAL;
    slash = strrchr(path, '/');
    if (!slash) {
        out_dir[0] = '.';
        out_dir[1] = '\0';
        return 0;
    }
    if (slash == path) {
        out_dir[0] = '/';
        out_dir[1] = '\0';
        return 0;
    }
    dlen = (size_t)(slash - path);
    if (dlen >= cap)
        return -ENAMETOOLONG;
    memcpy(out_dir, path, dlen);
    out_dir[dlen] = '\0';
    return 0;
}

static inline int omnisu_cfg_write_temp_file_ops(const char *path, const void *buf, size_t len,
                                                mode_t mode, char *tmp_path, size_t tmp_cap,
                                                const struct omnisu_cfg_io_ops *ops)
{
    static volatile unsigned int s_tmp_seq = 0U;
    long tid = (long)syscall(SYS_gettid);
    unsigned int seq = __atomic_add_fetch(&s_tmp_seq, 1U, __ATOMIC_RELAXED);
    mode_t req_mode = mode & (mode_t)0777;
    struct stat st;
    int fd;
    size_t off = 0U;

    if (!path || path[0] == '\0' || (!buf && len > 0U) || !tmp_path || tmp_cap == 0U)
        return -EINVAL;
    if (snprintf(tmp_path, tmp_cap, "%s.tmp.%d.%ld.%u",
                 path, (int)getpid(), tid, seq) >= (int)tmp_cap)
        return -ENAMETOOLONG;

    omnisu_cfg_mkdir_parents(path, 0700);
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, req_mode);
    if (fd < 0)
        return -errno;
    if (fstat(fd, &st) != 0) {
        int err = -errno;
        (void)close(fd);
        (void)unlink(tmp_path);
        return err;
    }
    /*
     * Enforce least-privilege without calling chmod()/fchmod()/fchmodat()
     * (forbidden under OHOS Enforcing=1 setattr rules and ELF symbol gates)
     * and without mutating process-global umask() in a shared header linked
     * into multi-threaded processes such as libomnisu_mgr_napi.so.
     * open(O_CREAT|O_EXCL|O_NOFOLLOW, req_mode) yields (req_mode & ~umask),
     * so fail closed if unexpected bits are set (e.g. default ACL widening)
     * or if a pathological umask strips requested owner-read permission.
     */
    if (!S_ISREG(st.st_mode) ||
        ((st.st_mode & (mode_t)07777) & ~req_mode) != 0 ||
        ((req_mode & S_IRUSR) != 0 && (st.st_mode & S_IRUSR) == 0)) {
        (void)close(fd);
        (void)unlink(tmp_path);
        return -EPERM;
    }
    while (off < len) {
        ssize_t w;
        errno = 0;
        w = (ops && ops->write_fn)
                ? ops->write_fn(fd, (const uint8_t *)buf + off, len - off, ops->udata)
                : write(fd, (const uint8_t *)buf + off, len - off);
        if (w <= 0) {
            int err;
            if (w < 0 && errno == EINTR)
                continue;
            err = (w < 0) ? ((errno != 0) ? -errno : -EIO) : -EIO;
            (void)close(fd);
            (void)unlink(tmp_path);
            return err;
        }
        off += (size_t)w;
    }
    errno = 0;
    if (((ops && ops->fsync_fn) ? ops->fsync_fn(fd, false, ops->udata) : fsync(fd)) != 0) {
        int err = (errno != 0) ? -errno : -EIO;
        (void)close(fd);
        (void)unlink(tmp_path);
        return err;
    }
    errno = 0;
    if (((ops && ops->close_fn) ? ops->close_fn(fd, ops->udata) : close(fd)) != 0) {
        int err = (errno != 0) ? -errno : -EIO;
        (void)unlink(tmp_path);
        return err;
    }
    return 0;
}

static inline int omnisu_cfg_write_temp_file(const char *path, const void *buf, size_t len,
                                            mode_t mode, char *tmp_path, size_t tmp_cap)
{
    return omnisu_cfg_write_temp_file_ops(path, buf, len, mode, tmp_path, tmp_cap, NULL);
}

static inline int omnisu_cfg_write_atomic_ex(const char *path, const void *buf, size_t len,
                                            mode_t mode, const struct omnisu_cfg_io_ops *ops,
                                            struct omnisu_cfg_write_result *out_res)
{
    struct omnisu_cfg_write_result res;
    char tmp_path[384];
    char dir_path[384];
    int dirfd;
    int rc;

    memset(&res, 0, sizeof(res));
    if (!path || path[0] == '\0' || (!buf && len > 0U)) {
        res.rc = -EINVAL;
        if (out_res)
            *out_res = res;
        return -EINVAL;
    }
    rc = omnisu_cfg_write_temp_file_ops(path, buf, len, mode, tmp_path, sizeof(tmp_path), ops);
    if (rc != 0) {
        res.rc = rc;
        if (out_res)
            *out_res = res;
        return rc;
    }
    rc = omnisu_cfg_parent_dir(path, dir_path, sizeof(dir_path));
    if (rc != 0) {
        (void)unlink(tmp_path);
        res.rc = rc;
        if (out_res)
            *out_res = res;
        return rc;
    }
    errno = 0;
    dirfd = (ops && ops->open_dir_fn)
                ? ops->open_dir_fn(dir_path, ops->udata)
                : open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        int err = (errno != 0) ? -errno : -EIO;
        (void)unlink(tmp_path);
        res.rc = err;
        if (out_res)
            *out_res = res;
        return err;
    }
    /* Verify parent directory fsync succeeds before publishing via rename() */
    errno = 0;
    if (((ops && ops->fsync_fn) ? ops->fsync_fn(dirfd, true, ops->udata) : fsync(dirfd)) != 0) {
        int err = (errno != 0) ? -errno : -EIO;
        if (ops && ops->close_dir_fn)
            (void)ops->close_dir_fn(dirfd, ops->udata);
        else
            (void)close(dirfd);
        (void)unlink(tmp_path);
        res.rc = err;
        if (out_res)
            *out_res = res;
        return err;
    }
    errno = 0;
    if (((ops && ops->rename_fn) ? ops->rename_fn(tmp_path, path, ops->udata)
                                 : rename(tmp_path, path)) != 0) {
        int err = (errno != 0) ? -errno : -EIO;
        if (ops && ops->close_dir_fn)
            (void)ops->close_dir_fn(dirfd, ops->udata);
        else
            (void)close(dirfd);
        (void)unlink(tmp_path);
        res.rc = err;
        if (out_res)
            *out_res = res;
        return err;
    }

    /* rename() succeeded: new target content is now published on disk */
    res.published = true;

    errno = 0;
    if (((ops && ops->fsync_fn) ? ops->fsync_fn(dirfd, true, ops->udata) : fsync(dirfd)) != 0) {
        int err = (errno != 0) ? -errno : -EIO;
        if (ops && ops->close_dir_fn)
            (void)ops->close_dir_fn(dirfd, ops->udata);
        else
            (void)close(dirfd);
        res.durability_rc = err;
        res.rc = err;
        if (out_res)
            *out_res = res;
        return err;
    }
    errno = 0;
    if (((ops && ops->close_dir_fn) ? ops->close_dir_fn(dirfd, ops->udata) : close(dirfd)) != 0) {
        int err = (errno != 0) ? -errno : -EIO;
        res.durability_rc = err;
        res.rc = err;
        if (out_res)
            *out_res = res;
        return err;
    }
    res.rc = 0;
    res.durability_rc = 0;
    if (out_res)
        *out_res = res;
    return 0;
}

static inline int omnisu_cfg_write_atomic_ops(const char *path, const void *buf, size_t len,
                                             mode_t mode, const struct omnisu_cfg_io_ops *ops)
{
    return omnisu_cfg_write_atomic_ex(path, buf, len, mode, ops, NULL);
}

static inline int omnisu_cfg_write_atomic(const char *path, const void *buf, size_t len, mode_t mode)
{
    if (!buf)
        return -EINVAL;
    return omnisu_cfg_write_atomic_ops(path, buf, len, mode, NULL);
}

/*
 * Non-overwriting atomic publish for first-time initialization:
 * writes complete fsync'd temp file then publishes via renameat2(RENAME_NOREPLACE)
 * (or POSIX link() fallback), returning -EEXIST without touching existing target.
 */
static inline int omnisu_cfg_write_atomic_excl(const char *path, const void *buf, size_t len, mode_t mode)
{
    char tmp_path[384];
    int rc;

    if (!path || path[0] == '\0' || !buf)
        return -EINVAL;
    rc = omnisu_cfg_write_temp_file(path, buf, len, mode, tmp_path, sizeof(tmp_path));
    if (rc != 0)
        return rc;

#ifdef SYS_renameat2
    if (syscall(SYS_renameat2, AT_FDCWD, tmp_path, AT_FDCWD, path, (unsigned int)RENAME_NOREPLACE) == 0)
        return 0;
    {
        int err = errno;
        if (err != ENOSYS && err != EINVAL && err != EOPNOTSUPP) {
            (void)unlink(tmp_path);
            return -err;
        }
    }
#endif
    if (link(tmp_path, path) == 0) {
        (void)unlink(tmp_path);
        return 0;
    }
    {
        int err = errno;
        (void)unlink(tmp_path);
        return -err;
    }
}

static inline void omnisu_cfg_derive_key_path(const char *conf_path, const char *explicit_key_path,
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
    snprintf(out, cap, "%s", OMNISU_DEFAULT_HMAC_KEY);
}

static inline int omnisu_cfg_read_key_existing(const char *key_path,
                                              uint8_t out_key[OMNISU_HMAC_KEY_BYTES])
{
    struct stat st;
    int fd;
    int rc;

    if (!key_path || key_path[0] == '\0' || !out_key)
        return -EINVAL;

    fd = open(key_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -errno;
    if (fstat(fd, &st) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    if (!S_ISREG(st.st_mode) || (st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        close(fd);
        return -EPERM;
    }
    if (st.st_size != (off_t)OMNISU_HMAC_KEY_BYTES) {
        close(fd);
        return -EIO;
    }
    rc = omnisu_cfg_read_exact_eof(fd, out_key, OMNISU_HMAC_KEY_BYTES);
    close(fd);
    if (rc != 0) {
        omnisu_memzero_explicit(out_key, OMNISU_HMAC_KEY_BYTES);
        return rc;
    }
    return 0;
}

static inline int omnisu_cfg_load_or_create_key(const char *key_path, bool create_if_missing,
                                               uint8_t out_key[OMNISU_HMAC_KEY_BYTES])
{
    uint8_t gen_key[OMNISU_HMAC_KEY_BYTES];
    int rc;

    if (!key_path || key_path[0] == '\0' || !out_key)
        return -EINVAL;

    rc = omnisu_cfg_read_key_existing(key_path, out_key);
    if (rc == 0)
        return 0;
    /* Never recreate or overwrite on any error other than explicit ENOENT */
    if (rc != -ENOENT || !create_if_missing) {
        omnisu_memzero_explicit(out_key, OMNISU_HMAC_KEY_BYTES);
        return rc;
    }

    {
        size_t got = 0U;
#ifdef SYS_getrandom
        while (got < OMNISU_HMAC_KEY_BYTES) {
            long r = syscall(SYS_getrandom, gen_key + got, OMNISU_HMAC_KEY_BYTES - got, 0);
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
        if (got < OMNISU_HMAC_KEY_BYTES) {
            int rfd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
            if (rfd < 0) {
                omnisu_memzero_explicit(gen_key, sizeof(gen_key));
                return -errno;
            }
            while (got < OMNISU_HMAC_KEY_BYTES) {
                ssize_t r = read(rfd, gen_key + got, OMNISU_HMAC_KEY_BYTES - got);
                if (r < 0 && errno == EINTR)
                    continue;
                if (r <= 0) {
                    int err = (r < 0) ? -errno : -EIO;
                    close(rfd);
                    omnisu_memzero_explicit(gen_key, sizeof(gen_key));
                    return err;
                }
                got += (size_t)r;
            }
            close(rfd);
        }
    }

    rc = omnisu_cfg_write_atomic_excl(key_path, gen_key, OMNISU_HMAC_KEY_BYTES, 0600);
    if (rc == 0) {
        memcpy(out_key, gen_key, OMNISU_HMAC_KEY_BYTES);
        omnisu_memzero_explicit(gen_key, sizeof(gen_key));
        return 0;
    }
    omnisu_memzero_explicit(gen_key, sizeof(gen_key));
    if (rc == -EEXIST) {
        /* Lost concurrent first-time initialization race: read the winning key without overwriting */
        return omnisu_cfg_read_key_existing(key_path, out_key);
    }
    return rc;
}

static inline int omnisu_hdc_conf_save(const char *conf_path, const char *explicit_key_path,
                                      bool permanent_enabled)
{
    struct omnisu_persisted_hdc_v2 cfg;
    char key_path[320];
    uint8_t key[OMNISU_HMAC_KEY_BYTES];
    int rc;

    omnisu_cfg_derive_key_path(conf_path, explicit_key_path, key_path, sizeof(key_path));
    rc = omnisu_cfg_load_or_create_key(key_path, true, key);
    if (rc != 0)
        return rc;

    memset(&cfg, 0, sizeof(cfg));
    cfg.magic = OMNISU_PERSIST_HDC_MAGIC;
    cfg.version = OMNISU_ABI_VERSION;
    cfg.permanent_enabled = permanent_enabled ? 1U : 0U;
    omnisu_hmac_sha256(key, sizeof(key), &cfg, offsetof(struct omnisu_persisted_hdc_v2, hmac_sha256),
                      cfg.hmac_sha256);
    omnisu_memzero_explicit(key, sizeof(key));
    return omnisu_cfg_write_atomic(conf_path, &cfg, sizeof(cfg), 0600);
}

static inline int omnisu_hdc_conf_load(const char *conf_path, const char *explicit_key_path,
                                      bool *out_permanent)
{
    struct omnisu_persisted_hdc_v2 cfg;
    char key_path[320];
    uint8_t key[OMNISU_HMAC_KEY_BYTES];
    uint8_t expected[OMNISU_HMAC_TAG_BYTES];
    struct stat st;
    int fd;
    int rc;

    if (!conf_path || !out_permanent)
        return -EINVAL;
    *out_permanent = false;

    fd = open(conf_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return (errno == ENOENT) ? 0 : -errno;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EIO;
    }
    rc = omnisu_cfg_read_exact_eof(fd, &cfg, sizeof(cfg));
    close(fd);
    if (rc != 0)
        return -EIO;
    if (cfg.magic != OMNISU_PERSIST_HDC_MAGIC || cfg.version != OMNISU_ABI_VERSION)
        return -EINVAL;

    omnisu_cfg_derive_key_path(conf_path, explicit_key_path, key_path, sizeof(key_path));
    rc = omnisu_cfg_load_or_create_key(key_path, false, key);
    if (rc != 0)
        return -EBADMSG;

    omnisu_hmac_sha256(key, sizeof(key), &cfg, offsetof(struct omnisu_persisted_hdc_v2, hmac_sha256),
                      expected);
    omnisu_memzero_explicit(key, sizeof(key));
    if (!omnisu_ct_memeq(cfg.hmac_sha256, expected, sizeof(expected)))
        return -EBADMSG;

    *out_permanent = (cfg.permanent_enabled == 1U);
    return 0;
}

static inline int omnisu_profiles_conf_save_ops(const char *conf_path,
                                               const char *explicit_key_path,
                                               const struct omnisu_app_profile *profs,
                                               uint32_t count,
                                               const struct omnisu_cfg_io_ops *io_ops,
                                               struct omnisu_cfg_write_result *out_wres)
{
    struct omnisu_persisted_profiles_hdr hdr;
    char key_path[320];
    uint8_t key[OMNISU_HMAC_KEY_BYTES];
    size_t body_bytes;
    size_t total_bytes;
    uint8_t *blob;
    uint8_t *mac_buf;
    size_t mac_len;
    int rc;

    if (out_wres)
        memset(out_wres, 0, sizeof(*out_wres));
    if (!conf_path || count > OMNISU_MAX_PERSIST_PROFS || (count > 0U && !profs)) {
        if (out_wres)
            out_wres->rc = -EINVAL;
        return -EINVAL;
    }

    omnisu_cfg_derive_key_path(conf_path, explicit_key_path, key_path, sizeof(key_path));
    rc = omnisu_cfg_load_or_create_key(key_path, true, key);
    if (rc != 0) {
        if (out_wres)
            out_wres->rc = rc;
        return rc;
    }

    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = OMNISU_PERSIST_PROF_MAGIC;
    hdr.version = OMNISU_ABI_VERSION;
    hdr.count = count;

    body_bytes = (size_t)count * sizeof(struct omnisu_app_profile);
    mac_len = offsetof(struct omnisu_persisted_profiles_hdr, hmac_sha256) + body_bytes;
    mac_buf = (uint8_t *)malloc(mac_len);
    total_bytes = sizeof(hdr) + body_bytes;
    blob = (uint8_t *)malloc(total_bytes);
    if (!mac_buf || !blob) {
        free(mac_buf);
        free(blob);
        omnisu_memzero_explicit(key, sizeof(key));
        if (out_wres)
            out_wres->rc = -ENOMEM;
        return -ENOMEM;
    }

    memcpy(mac_buf, &hdr, offsetof(struct omnisu_persisted_profiles_hdr, hmac_sha256));
    if (body_bytes > 0U)
        memcpy(mac_buf + offsetof(struct omnisu_persisted_profiles_hdr, hmac_sha256), profs, body_bytes);
    omnisu_hmac_sha256(key, sizeof(key), mac_buf, mac_len, hdr.hmac_sha256);
    omnisu_memzero_explicit(key, sizeof(key));
    free(mac_buf);

    memcpy(blob, &hdr, sizeof(hdr));
    if (body_bytes > 0U)
        memcpy(blob + sizeof(hdr), profs, body_bytes);
    rc = omnisu_cfg_write_atomic_ex(conf_path, blob, total_bytes, 0600, io_ops, out_wres);
    free(blob);
    return rc;
}

static inline int omnisu_profiles_conf_save(const char *conf_path, const char *explicit_key_path,
                                           const struct omnisu_app_profile *profs, uint32_t count)
{
    return omnisu_profiles_conf_save_ops(conf_path, explicit_key_path, profs, count, NULL, NULL);
}

static inline int omnisu_profiles_conf_load_ex(const char *conf_path, const char *explicit_key_path,
                                              struct omnisu_app_profile *out_profs, uint32_t max_count,
                                              uint32_t *out_count, bool *out_existed)
{
    struct omnisu_persisted_profiles_hdr hdr;
    struct stat st;
    char key_path[320];
    uint8_t key[OMNISU_HMAC_KEY_BYTES];
    uint8_t expected[OMNISU_HMAC_TAG_BYTES];
    size_t body_bytes;
    size_t mac_len;
    size_t got;
    uint8_t *mac_buf;
    int fd;
    int rc;

    if (!conf_path || !out_count)
        return -EINVAL;
    *out_count = 0U;
    if (out_existed)
        *out_existed = false;

    fd = open(conf_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return (errno == ENOENT) ? 0 : -errno;
    if (out_existed)
        *out_existed = true;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EIO;
    }

    got = 0U;
    while (got < sizeof(hdr)) {
        ssize_t r = read(fd, (uint8_t *)&hdr + got, sizeof(hdr) - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            rc = -errno;
            close(fd);
            return rc;
        }
        if (r == 0) {
            close(fd);
            return -EIO;
        }
        got += (size_t)r;
    }
    if (hdr.magic != OMNISU_PERSIST_PROF_MAGIC || hdr.version != OMNISU_ABI_VERSION ||
        hdr.count > OMNISU_MAX_PERSIST_PROFS || hdr.count > max_count) {
        close(fd);
        return -EINVAL;
    }

    body_bytes = (size_t)hdr.count * sizeof(struct omnisu_app_profile);
    if (body_bytes > 0U && !out_profs) {
        close(fd);
        return -EINVAL;
    }
    rc = omnisu_cfg_read_exact_eof(fd, out_profs, body_bytes);
    close(fd);
    if (rc != 0)
        return -EIO;

    omnisu_cfg_derive_key_path(conf_path, explicit_key_path, key_path, sizeof(key_path));
    rc = omnisu_cfg_load_or_create_key(key_path, false, key);
    if (rc != 0)
        return -EBADMSG;

    mac_len = offsetof(struct omnisu_persisted_profiles_hdr, hmac_sha256) + body_bytes;
    mac_buf = (uint8_t *)malloc(mac_len);
    if (!mac_buf) {
        omnisu_memzero_explicit(key, sizeof(key));
        return -ENOMEM;
    }
    memcpy(mac_buf, &hdr, offsetof(struct omnisu_persisted_profiles_hdr, hmac_sha256));
    if (body_bytes > 0U)
        memcpy(mac_buf + offsetof(struct omnisu_persisted_profiles_hdr, hmac_sha256), out_profs, body_bytes);
    omnisu_hmac_sha256(key, sizeof(key), mac_buf, mac_len, expected);
    omnisu_memzero_explicit(key, sizeof(key));
    free(mac_buf);

    if (!omnisu_ct_memeq(hdr.hmac_sha256, expected, sizeof(expected)))
        return -EBADMSG;

    for (uint32_t i = 0U; i < hdr.count; i++) {
        if (omnisu_validate_profile(&out_profs[i]) != 0)
            return -EINVAL;
    }
    *out_count = hdr.count;
    return 0;
}

static inline int omnisu_profiles_conf_load(const char *conf_path, const char *explicit_key_path,
                                           struct omnisu_app_profile *out_profs, uint32_t max_count,
                                           uint32_t *out_count)
{
    return omnisu_profiles_conf_load_ex(conf_path, explicit_key_path, out_profs, max_count,
                                       out_count, NULL);
}

static inline int omnisu_cfg_lock_acquire(const char *conf_path, int *out_lock_fd)
{
    char lock_path[384];
    struct stat st;
    int fd;

    if (!conf_path || conf_path[0] == '\0' || !out_lock_fd)
        return -EINVAL;
    *out_lock_fd = -1;
    if (snprintf(lock_path, sizeof(lock_path), "%s.lock", conf_path) >= (int)sizeof(lock_path))
        return -ENAMETOOLONG;

    omnisu_cfg_mkdir_parents(lock_path, 0700);
    fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -errno;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EPERM;
    }
    for (;;) {
        if (flock(fd, LOCK_EX) == 0) {
            *out_lock_fd = fd;
            return 0;
        }
        if (errno == EINTR)
            continue;
        {
            int err = -errno;
            close(fd);
            return err;
        }
    }
}

static inline void omnisu_cfg_lock_release(int lock_fd)
{
    if (lock_fd >= 0) {
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
    }
}

static inline int omnisu_profiles_conf_upsert_locked(const char *conf_path,
                                                    const char *explicit_key_path,
                                                    const struct omnisu_app_profile *prof)
{
    struct omnisu_app_profile *arr;
    uint32_t count = 0U;
    bool existed = false;
    bool replaced = false;
    int rc;

    arr = (struct omnisu_app_profile *)calloc(OMNISU_MAX_PERSIST_PROFS, sizeof(*arr));
    if (!arr)
        return -ENOMEM;

    /* Strict distinction: missing file (ENOENT -> rc==0, existed==false) vs read/tamper failure (rc<0) */
    rc = omnisu_profiles_conf_load_ex(conf_path, explicit_key_path, arr, OMNISU_MAX_PERSIST_PROFS,
                                     &count, &existed);
    if (rc != 0) {
        free(arr);
        return rc;
    }
    (void)existed;

    for (uint32_t i = 0U; i < count; i++) {
        if (arr[i].app_uid == prof->app_uid) {
            arr[i] = *prof;
            replaced = true;
            break;
        }
    }
    if (!replaced) {
        if (count >= OMNISU_MAX_PERSIST_PROFS) {
            free(arr);
            return -ENOSPC;
        }
        arr[count++] = *prof;
    }

    rc = omnisu_profiles_conf_save(conf_path, explicit_key_path, arr, count);
    free(arr);
    return rc;
}

static inline int omnisu_profiles_conf_upsert_atomic(const char *conf_path,
                                                    const char *explicit_key_path,
                                                    const struct omnisu_app_profile *prof)
{
    int lock_fd = -1;
    int rc;

    if (!conf_path || !prof)
        return -EINVAL;
    rc = omnisu_validate_profile(prof);
    if (rc != 0)
        return rc;

    rc = omnisu_cfg_lock_acquire(conf_path, &lock_fd);
    if (rc != 0)
        return rc;

    rc = omnisu_profiles_conf_upsert_locked(conf_path, explicit_key_path, prof);
    omnisu_cfg_lock_release(lock_fd);
    return rc;
}

static inline int omnisu_profiles_conf_delete_locked(const char *conf_path,
                                                    const char *explicit_key_path,
                                                    uint32_t app_uid,
                                                    bool *out_had_entry,
                                                    bool *out_disk_updated)
{
    struct omnisu_app_profile *arr;
    uint32_t count = 0U;
    uint32_t out_n = 0U;
    bool existed = false;
    int rc;

    if (out_had_entry)
        *out_had_entry = false;
    if (out_disk_updated)
        *out_disk_updated = false;

    arr = (struct omnisu_app_profile *)calloc(OMNISU_MAX_PERSIST_PROFS, sizeof(*arr));
    if (!arr)
        return -ENOMEM;

    rc = omnisu_profiles_conf_load_ex(conf_path, explicit_key_path, arr, OMNISU_MAX_PERSIST_PROFS,
                                     &count, &existed);
    if (rc != 0) {
        free(arr);
        return rc;
    }
    if (!existed) {
        free(arr);
        return 0;
    }

    for (uint32_t i = 0U; i < count; i++) {
        if (arr[i].app_uid != app_uid)
            arr[out_n++] = arr[i];
    }
    if (out_n != count) {
        if (out_had_entry)
            *out_had_entry = true;
        rc = omnisu_profiles_conf_save(conf_path, explicit_key_path, arr, out_n);
        if (rc == 0 && out_disk_updated)
            *out_disk_updated = true;
    }

    free(arr);
    return rc;
}

static inline int omnisu_profiles_conf_delete_atomic(const char *conf_path,
                                                    const char *explicit_key_path,
                                                    uint32_t app_uid)
{
    int lock_fd = -1;
    int rc;

    if (!conf_path)
        return -EINVAL;

    rc = omnisu_cfg_lock_acquire(conf_path, &lock_fd);
    if (rc != 0)
        return rc;

    rc = omnisu_profiles_conf_delete_locked(conf_path, explicit_key_path, app_uid, NULL, NULL);
    omnisu_cfg_lock_release(lock_fd);
    return rc;
}

/*
 * P1-06: Unified kernel-ioctl + disk-persistence serialized transaction layer.
 * Holds the profile config flock across:
 *   1. Read and validate existing persisted snapshot (fail closed before kernel mutation)
 *   2. Snapshot previous kernel entry / manager state for compensation
 *   3. Apply kernel mutation
 *   4. Commit persisted config atomically
 *   5. Compensate kernel state on persistence failure (or report DESYNCED honestly)
 * For delete transactions, kernel -ENOENT never short-circuits disk cleanup so
 * retrying after a previous persist failure deterministically removes stale entries.
 */
enum omnisu_profile_tx_sync_state {
    OMNISU_PROF_TX_SYNCED = 0,
    OMNISU_PROF_TX_ROLLED_BACK = 1,
    OMNISU_PROF_TX_DESYNCED = 2,
    /* New disk file was atomically published by rename(); only parent-dir durability sync failed */
    OMNISU_PROF_TX_PUBLISHED_DURABILITY_UNCONFIRMED = 3,
};

struct omnisu_profile_tx_ops {
    int (*get_kernel_fn)(uint32_t app_uid, struct omnisu_app_profile *out_prof, void *udata);
    int (*get_manager_uid_fn)(uint32_t *out_mgr_uid, void *udata);
    int (*upsert_kernel_fn)(const struct omnisu_app_profile *prof, bool is_manager, void *udata);
    int (*delete_kernel_fn)(uint32_t app_uid, void *udata);
    /* Optional override for fault injection; NULL uses real omnisu_profiles_conf_save_ops() */
    int (*save_conf_fn)(const char *conf_path, const char *explicit_key_path,
                        const struct omnisu_app_profile *profs, uint32_t count, void *udata);
    void *udata;
    /* Optional detailed save hook / I/O ops preserving published vs pre-rename failure phase */
    int (*save_conf_ex_fn)(const char *conf_path, const char *explicit_key_path,
                           const struct omnisu_app_profile *profs, uint32_t count,
                           struct omnisu_cfg_write_result *out_wres, void *udata);
    const struct omnisu_cfg_io_ops *io_ops;
};

struct omnisu_profile_tx_result {
    int primary_rc;
    int rollback_rc;
    enum omnisu_profile_tx_sync_state sync_state;
    bool kernel_updated;
    bool kernel_already_absent;
    bool disk_updated;
    bool disk_had_entry;
    int durability_rc;
    bool disk_durability_unconfirmed;
};

static inline int omnisu_profile_tx_save_dispatch(const struct omnisu_profile_tx_ops *ops,
                                                 const char *conf_path,
                                                 const char *explicit_key_path,
                                                 const struct omnisu_app_profile *profs,
                                                 uint32_t count,
                                                 struct omnisu_cfg_write_result *out_wres)
{
    struct omnisu_cfg_write_result wres;
    int rc;

    memset(&wres, 0, sizeof(wres));
    if (ops && ops->save_conf_ex_fn) {
        rc = ops->save_conf_ex_fn(conf_path, explicit_key_path, profs, count, &wres, ops->udata);
        if (wres.rc == 0 && rc != 0)
            wres.rc = rc;
        if (out_wres)
            *out_wres = wres;
        return rc;
    }
    if (ops && ops->save_conf_fn) {
        rc = ops->save_conf_fn(conf_path, explicit_key_path, profs, count, ops->udata);
        wres.rc = rc;
        wres.published = (rc == 0);
        if (out_wres)
            *out_wres = wres;
        return rc;
    }
    rc = omnisu_profiles_conf_save_ops(conf_path, explicit_key_path, profs, count,
                                      ops ? ops->io_ops : NULL, &wres);
    if (out_wres)
        *out_wres = wres;
    return rc;
}

static inline int omnisu_profile_tx_set(const char *conf_path,
                                       const char *explicit_key_path,
                                       const struct omnisu_app_profile *prof,
                                       bool is_manager,
                                       const struct omnisu_profile_tx_ops *ops,
                                       struct omnisu_profile_tx_result *out_res)
{
    struct omnisu_profile_tx_result res;
    struct omnisu_app_profile *arr = NULL;
    struct omnisu_app_profile prev_kprof;
    uint32_t count = 0U;
    uint32_t prev_mgr_uid = ~0U;
    bool prev_mgr_known = false;
    bool had_prev_kernel = false;
    bool prev_kernel_known = false;
    bool existed = false;
    bool replaced = false;
    int lock_fd = -1;
    int rc;

    memset(&res, 0, sizeof(res));
    memset(&prev_kprof, 0, sizeof(prev_kprof));
    res.sync_state = OMNISU_PROF_TX_SYNCED;

    if (!conf_path || !prof || !ops || !ops->upsert_kernel_fn) {
        res.primary_rc = -EINVAL;
        if (out_res)
            *out_res = res;
        return -EINVAL;
    }
    rc = omnisu_validate_profile(prof);
    if (rc != 0) {
        res.primary_rc = rc;
        if (out_res)
            *out_res = res;
        return rc;
    }

    rc = omnisu_cfg_lock_acquire(conf_path, &lock_fd);
    if (rc != 0) {
        res.primary_rc = rc;
        if (out_res)
            *out_res = res;
        return rc;
    }

    arr = (struct omnisu_app_profile *)calloc(OMNISU_MAX_PERSIST_PROFS, sizeof(*arr));
    if (!arr) {
        omnisu_cfg_lock_release(lock_fd);
        res.primary_rc = -ENOMEM;
        if (out_res)
            *out_res = res;
        return -ENOMEM;
    }

    /* 1. Read & verify existing disk snapshot BEFORE mutating kernel state */
    rc = omnisu_profiles_conf_load_ex(conf_path, explicit_key_path, arr, OMNISU_MAX_PERSIST_PROFS,
                                     &count, &existed);
    if (rc != 0) {
        free(arr);
        omnisu_cfg_lock_release(lock_fd);
        res.primary_rc = rc;
        if (out_res)
            *out_res = res;
        return rc;
    }
    (void)existed;

    for (uint32_t i = 0U; i < count; i++) {
        if (arr[i].app_uid == prof->app_uid) {
            arr[i] = *prof;
            replaced = true;
            res.disk_had_entry = true;
            break;
        }
    }
    if (!replaced) {
        if (count >= OMNISU_MAX_PERSIST_PROFS) {
            free(arr);
            omnisu_cfg_lock_release(lock_fd);
            res.primary_rc = -ENOSPC;
            if (out_res)
                *out_res = res;
            return -ENOSPC;
        }
        arr[count++] = *prof;
    }

    /* 2. Capture previous kernel snapshot under the same config lock */
    if (ops->get_manager_uid_fn && ops->get_manager_uid_fn(&prev_mgr_uid, ops->udata) == 0)
        prev_mgr_known = true;
    if (ops->get_kernel_fn) {
        int grc = ops->get_kernel_fn(prof->app_uid, &prev_kprof, ops->udata);
        if (grc == 0) {
            had_prev_kernel = true;
            prev_kernel_known = true;
        } else if (grc == -ENOENT) {
            had_prev_kernel = false;
            prev_kernel_known = true;
        }
    }

    /* 3. Apply kernel update under flock so kernel and disk commit order cannot invert */
    rc = ops->upsert_kernel_fn(prof, is_manager, ops->udata);
    if (rc != 0) {
        free(arr);
        omnisu_cfg_lock_release(lock_fd);
        res.primary_rc = rc;
        if (out_res)
            *out_res = res;
        return rc;
    }
    res.kernel_updated = true;

    /* 4. Commit updated config atomically under the same flock */
    {
        struct omnisu_cfg_write_result wres;
        memset(&wres, 0, sizeof(wres));
        rc = omnisu_profile_tx_save_dispatch(ops, conf_path, explicit_key_path, arr, count, &wres);
        free(arr);
        if (rc == 0) {
            res.disk_updated = true;
            res.sync_state = OMNISU_PROF_TX_SYNCED;
            omnisu_cfg_lock_release(lock_fd);
            if (out_res)
                *out_res = res;
            return 0;
        }
        if (wres.published) {
            /*
             * P1-14: rename() already published the new config on disk and only
             * parent-directory durability sync/close failed. Keep kernel aligned
             * with published disk state instead of performing reverse rollback.
             */
            res.primary_rc = rc;
            res.durability_rc = (wres.durability_rc != 0) ? wres.durability_rc : rc;
            res.rollback_rc = 0;
            res.disk_updated = true;
            res.disk_durability_unconfirmed = true;
            res.sync_state = OMNISU_PROF_TX_PUBLISHED_DURABILITY_UNCONFIRMED;
            omnisu_cfg_lock_release(lock_fd);
            if (out_res)
                *out_res = res;
            return rc;
        }
    }

    /* 5. Pre-rename persistence failure (disk untouched): compensate kernel state */
    res.primary_rc = rc;
    {
        bool prev_was_mgr = prev_mgr_known && (prev_mgr_uid == prof->app_uid);
        bool mgr_overwrote_other = is_manager && (!prev_mgr_known || (prev_mgr_uid != ~0U && prev_mgr_uid != prof->app_uid));
        bool prev_mgr_pinned = prev_was_mgr &&
                               ((prev_kprof.flags & OMNISU_PROF_FLAG_VERIFY_CERT_SHA256) != 0U);
        int comp_rc = -EOPNOTSUPP;

        if (!prev_kernel_known || mgr_overwrote_other || (is_manager && prev_mgr_pinned)) {
            res.sync_state = OMNISU_PROF_TX_DESYNCED;
            res.rollback_rc = -EOPNOTSUPP;
        } else if (had_prev_kernel) {
            if (is_manager && !prev_was_mgr) {
                /* Promoting a non-manager UID to first manager mutated g_manager_uid: delete to reset, then restore */
                if (!ops->delete_kernel_fn) {
                    res.sync_state = OMNISU_PROF_TX_DESYNCED;
                    res.rollback_rc = -EOPNOTSUPP;
                } else {
                    comp_rc = ops->delete_kernel_fn(prof->app_uid, ops->udata);
                    if (comp_rc == 0)
                        comp_rc = ops->upsert_kernel_fn(&prev_kprof, false, ops->udata);
                    res.rollback_rc = comp_rc;
                    res.sync_state = (comp_rc == 0) ? OMNISU_PROF_TX_ROLLED_BACK : OMNISU_PROF_TX_DESYNCED;
                }
            } else {
                bool restore_as_mgr = is_manager && prev_was_mgr;
                comp_rc = ops->upsert_kernel_fn(&prev_kprof, restore_as_mgr, ops->udata);
                res.rollback_rc = comp_rc;
                res.sync_state = (comp_rc == 0) ? OMNISU_PROF_TX_ROLLED_BACK : OMNISU_PROF_TX_DESYNCED;
            }
        } else if (ops->delete_kernel_fn) {
            comp_rc = ops->delete_kernel_fn(prof->app_uid, ops->udata);
            res.rollback_rc = comp_rc;
            res.sync_state = (comp_rc == 0) ? OMNISU_PROF_TX_ROLLED_BACK : OMNISU_PROF_TX_DESYNCED;
        } else {
            res.sync_state = OMNISU_PROF_TX_DESYNCED;
            res.rollback_rc = -EOPNOTSUPP;
        }
    }

    omnisu_cfg_lock_release(lock_fd);
    if (out_res)
        *out_res = res;
    return rc;
}

static inline int omnisu_profile_tx_delete(const char *conf_path,
                                          const char *explicit_key_path,
                                          uint32_t app_uid,
                                          const struct omnisu_profile_tx_ops *ops,
                                          struct omnisu_profile_tx_result *out_res)
{
    struct omnisu_profile_tx_result res;
    struct omnisu_app_profile *arr = NULL;
    struct omnisu_app_profile prev_kprof;
    uint32_t count = 0U;
    uint32_t out_n = 0U;
    uint32_t prev_mgr_uid = ~0U;
    bool prev_mgr_known = false;
    bool had_prev_kernel = false;
    bool existed = false;
    int lock_fd = -1;
    int krc;
    int prc;

    memset(&res, 0, sizeof(res));
    memset(&prev_kprof, 0, sizeof(prev_kprof));
    res.sync_state = OMNISU_PROF_TX_SYNCED;

    if (!conf_path || !ops || !ops->delete_kernel_fn) {
        res.primary_rc = -EINVAL;
        if (out_res)
            *out_res = res;
        return -EINVAL;
    }

    krc = omnisu_cfg_lock_acquire(conf_path, &lock_fd);
    if (krc != 0) {
        res.primary_rc = krc;
        if (out_res)
            *out_res = res;
        return krc;
    }

    arr = (struct omnisu_app_profile *)calloc(OMNISU_MAX_PERSIST_PROFS, sizeof(*arr));
    if (!arr) {
        omnisu_cfg_lock_release(lock_fd);
        res.primary_rc = -ENOMEM;
        if (out_res)
            *out_res = res;
        return -ENOMEM;
    }

    /* 1. Read & verify existing disk snapshot BEFORE mutating kernel state */
    prc = omnisu_profiles_conf_load_ex(conf_path, explicit_key_path, arr, OMNISU_MAX_PERSIST_PROFS,
                                      &count, &existed);
    if (prc != 0) {
        free(arr);
        omnisu_cfg_lock_release(lock_fd);
        res.primary_rc = prc;
        if (out_res)
            *out_res = res;
        return prc;
    }

    if (existed) {
        for (uint32_t i = 0U; i < count; i++) {
            if (arr[i].app_uid != app_uid)
                arr[out_n++] = arr[i];
        }
        res.disk_had_entry = (out_n != count);
    }

    /* 2. Capture kernel snapshot prior to deletion for possible rollback compensation */
    if (ops->get_manager_uid_fn && ops->get_manager_uid_fn(&prev_mgr_uid, ops->udata) == 0)
        prev_mgr_known = true;
    if (ops->get_kernel_fn && ops->get_kernel_fn(app_uid, &prev_kprof, ops->udata) == 0)
        had_prev_kernel = true;

    /* 3. Execute kernel deletion under flock; treat -ENOENT as already absent and continue to disk cleanup */
    krc = ops->delete_kernel_fn(app_uid, ops->udata);
    if (krc == 0) {
        res.kernel_updated = true;
    } else if (krc == -ENOENT) {
        res.kernel_already_absent = true;
    } else {
        free(arr);
        omnisu_cfg_lock_release(lock_fd);
        res.primary_rc = krc;
        if (out_res)
            *out_res = res;
        return krc;
    }

    /* 4. If disk has no matching entry, both kernel and disk now confirm absence */
    if (!res.disk_had_entry) {
        free(arr);
        omnisu_cfg_lock_release(lock_fd);
        res.sync_state = OMNISU_PROF_TX_SYNCED;
        if (out_res)
            *out_res = res;
        return 0;
    }

    /* 5. Persist removal from profiles.conf */
    {
        struct omnisu_cfg_write_result wres;
        memset(&wres, 0, sizeof(wres));
        prc = omnisu_profile_tx_save_dispatch(ops, conf_path, explicit_key_path, arr, out_n, &wres);
        free(arr);
        if (prc == 0) {
            res.disk_updated = true;
            res.sync_state = OMNISU_PROF_TX_SYNCED;
            omnisu_cfg_lock_release(lock_fd);
            if (out_res)
                *out_res = res;
            return 0;
        }
        if (wres.published) {
            /*
             * P1-14: rename() already published the updated profiles.conf on disk;
             * keep kernel deletion aligned with disk instead of re-inserting into kernel.
             */
            res.primary_rc = prc;
            res.durability_rc = (wres.durability_rc != 0) ? wres.durability_rc : prc;
            res.rollback_rc = 0;
            res.disk_updated = true;
            res.disk_durability_unconfirmed = true;
            res.sync_state = OMNISU_PROF_TX_PUBLISHED_DURABILITY_UNCONFIRMED;
            omnisu_cfg_lock_release(lock_fd);
            if (out_res)
                *out_res = res;
            return prc;
        }
    }

    /* 6. Pre-rename disk persistence failure (disk untouched): attempt kernel compensation */
    res.primary_rc = prc;
    if (res.kernel_updated && had_prev_kernel && ops->upsert_kernel_fn) {
        bool was_mgr = prev_mgr_known && (prev_mgr_uid == app_uid);
        bool mgr_unknown_pinned = (!prev_mgr_known && ops->get_manager_uid_fn != NULL &&
                                   ((prev_kprof.flags & OMNISU_PROF_FLAG_VERIFY_CERT_SHA256) != 0U));
        bool mgr_pinned = was_mgr &&
                          ((prev_kprof.flags & OMNISU_PROF_FLAG_VERIFY_CERT_SHA256) != 0U);
        if (mgr_pinned || mgr_unknown_pinned) {
            /* Restoring a cert-pinned manager resets runtime verified state; report DESYNCED honestly */
            res.rollback_rc = -EOPNOTSUPP;
            res.sync_state = OMNISU_PROF_TX_DESYNCED;
        } else {
            int comp_rc = ops->upsert_kernel_fn(&prev_kprof, was_mgr, ops->udata);
            res.rollback_rc = comp_rc;
            res.sync_state = (comp_rc == 0) ? OMNISU_PROF_TX_ROLLED_BACK : OMNISU_PROF_TX_DESYNCED;
        }
    } else {
        /* Kernel was already absent (-ENOENT) or no snapshot/upsert callback available */
        res.rollback_rc = res.kernel_already_absent ? 0 : -EOPNOTSUPP;
        res.sync_state = OMNISU_PROF_TX_DESYNCED;
    }

    omnisu_cfg_lock_release(lock_fd);
    if (out_res)
        *out_res = res;
    return prc;
}

struct omnisu_profile_restore_result {
    int primary_rc;
    uint32_t loaded_count;
    uint32_t applied_count;
    uint32_t failed_uid;
    bool lock_acquired;
    bool failed_during_replay;
};

/*
 * P1-06: Replay persisted profiles into the kernel under the exact same
 * profile config transaction flock used by omnisu_profile_tx_set/delete.
 * Holds flock across reading profiles.conf and replaying every entry to
 * the kernel so concurrent Set/Delete transactions cannot invert order.
 * Fails closed immediately if lock acquisition fails (never replays unlocked).
 */
static inline int omnisu_profile_tx_restore(const char *conf_path,
                                           const char *explicit_key_path,
                                           const struct omnisu_profile_tx_ops *ops,
                                           struct omnisu_profile_restore_result *out_res)
{
    struct omnisu_profile_restore_result res;
    struct omnisu_app_profile *arr = NULL;
    uint32_t count = 0U;
    int lock_fd = -1;
    int rc;

    memset(&res, 0, sizeof(res));
    if (!conf_path || conf_path[0] == '\0' || !ops || !ops->upsert_kernel_fn) {
        res.primary_rc = -EINVAL;
        if (out_res)
            *out_res = res;
        return -EINVAL;
    }

    rc = omnisu_cfg_lock_acquire(conf_path, &lock_fd);
    if (rc != 0) {
        res.primary_rc = rc;
        if (out_res)
            *out_res = res;
        return rc;
    }
    res.lock_acquired = true;

    arr = (struct omnisu_app_profile *)calloc(OMNISU_MAX_PERSIST_PROFS, sizeof(*arr));
    if (!arr) {
        omnisu_cfg_lock_release(lock_fd);
        res.primary_rc = -ENOMEM;
        if (out_res)
            *out_res = res;
        return -ENOMEM;
    }

    rc = omnisu_profiles_conf_load_ex(conf_path, explicit_key_path, arr, OMNISU_MAX_PERSIST_PROFS,
                                     &count, NULL);
    if (rc != 0) {
        free(arr);
        omnisu_cfg_lock_release(lock_fd);
        res.primary_rc = rc;
        if (out_res)
            *out_res = res;
        return rc;
    }
    res.loaded_count = count;

    for (uint32_t i = 0U; i < count; i++) {
        rc = ops->upsert_kernel_fn(&arr[i], false, ops->udata);
        if (rc != 0) {
            res.primary_rc = rc;
            res.applied_count = i;
            res.failed_uid = arr[i].app_uid;
            res.failed_during_replay = true;
            free(arr);
            omnisu_cfg_lock_release(lock_fd);
            if (out_res)
                *out_res = res;
            return rc;
        }
    }

    res.applied_count = count;
    free(arr);
    omnisu_cfg_lock_release(lock_fd);
    if (out_res)
        *out_res = res;
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* OMNISU_CONFIG_IO_H */

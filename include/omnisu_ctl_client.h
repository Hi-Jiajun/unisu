/* SPDX-License-Identifier: Apache-2.0 */
/*
 * omnisu_ctl_client.h - Stealth prctl(167) -> anon_inode_getfd Control Channel
 * Client Shared by omnisu CLI/daemon, Spawnisk Loader, and OmniSU Manager N-API.
 */
#ifndef OMNISU_CTL_CLIENT_H
#define OMNISU_CTL_CLIENT_H

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "omnisu_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

static inline int omnisu_prctl_exchange(struct omnisu_prctl_req *req)
{
    long rc;

    if (!req)
        return -EINVAL;

    /* Always arm fail-closed sentinel outputs so absent kmod never returns false 0 */
    req->granted_role = OMNISU_ROLE_NONE;
    req->status = -ENOSYS;
    req->result_fd = -1;

    errno = 0;
    rc = syscall(SYS_prctl, (unsigned long)OMNISU_PRCTL_OPTION,
                 (unsigned long)req, (unsigned long)sizeof(*req), 0UL, 0UL);
    if (req->status == 0)
        return 0;
    if (req->status < 0 && req->status != -ENOSYS)
        return req->status;
    if (rc < 0 && errno != 0)
        return -errno;
    return -ENOSYS;
}

static inline int omnisu_prctl_ping(uint32_t requested_role, struct omnisu_prctl_req *out_req)
{
    struct omnisu_prctl_req req;
    int rc;

    memset(&req, 0, sizeof(req));
    req.abi_version = OMNISU_ABI_VERSION;
    req.cmd = OMNISU_CMD_PING_VERSION;
    req.requested_role = requested_role;
    req.status = -ENOSYS;
    req.result_fd = -1;

    rc = omnisu_prctl_exchange(&req);
    if (out_req)
        *out_req = req;
    return rc;
}

static inline int omnisu_prctl_get_ctl_fd(uint32_t requested_role, uint32_t *out_granted_role)
{
    struct omnisu_prctl_req req;
    int rc;
    int fd_flags;

    memset(&req, 0, sizeof(req));
    req.abi_version = OMNISU_ABI_VERSION;
    req.cmd = OMNISU_CMD_GET_CTL_FD;
    req.requested_role = requested_role;
    req.status = -ENOSYS;
    req.result_fd = -1;

    rc = omnisu_prctl_exchange(&req);
    if (rc != 0 || req.result_fd < 0) {
        if (req.result_fd >= 0)
            close(req.result_fd);
        return (rc < 0) ? rc : -EACCES;
    }

    fd_flags = fcntl(req.result_fd, F_GETFD);
    if (fd_flags < 0 || (fd_flags & FD_CLOEXEC) == 0) {
        close(req.result_fd);
        return -EPERM;
    }

    if (out_granted_role)
        *out_granted_role = req.granted_role;
    return req.result_fd;
}

/*
 * Acquire a control handle using stealth prctl(167) -> anon_inode_getfd by
 * default. Explicit non-default paths (for legacy mock device tests only) fall
 * back to open(O_RDWR|O_CLOEXEC) only when explicitly specified.
 */
static inline int omnisu_open_ctl_fd(const char *ctl_path, uint32_t requested_role)
{
    bool use_prctl_primary = (!ctl_path || ctl_path[0] == '\0' ||
                              strcmp(ctl_path, "prctl") == 0 ||
                              strcmp(ctl_path, "/dev/omnisu_ctl") == 0);

    if (use_prctl_primary) {
        int fd = omnisu_prctl_get_ctl_fd(requested_role, NULL);
        if (fd >= 0)
            return fd;
        errno = (fd < 0) ? -fd : EACCES;
        return -1;
    }

    /* Explicit custom device path: refuse symlinks, non-blocking open, require S_ISCHR */
    {
        struct stat st;
        int lfd = open(ctl_path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (lfd < 0)
            return -1;
        if (fstat(lfd, &st) != 0 || !S_ISCHR(st.st_mode)) {
            close(lfd);
            errno = ENODEV;
            return -1;
        }
        return lfd;
    }
}

#ifdef __cplusplus
}
#endif

#endif /* OMNISU_CTL_CLIENT_H */

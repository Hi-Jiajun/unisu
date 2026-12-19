/* SPDX-License-Identifier: Apache-2.0 */
#ifndef OMNISU_PHASE2_OPS_H
#define OMNISU_PHASE2_OPS_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "omnisu_core_logic.h"

int omnisu_detach_registered_mounts(const char *ctl_path);
int omnisu_cmd_resetprop(int argc, char **argv);
int omnisu_cmd_post_fs_data(int argc, char **argv);
int omnisu_cmd_boot_completed(int argc, char **argv);
int omnisu_cmd_mounts(int argc, char **argv);
int omnisu_cmd_kpm(int argc, char **argv);

/* ---------------- P1-07: Streaming IPC wire framing & exact string helpers ---------------- */

#define OMNISU_WIRE_MAGIC 0x4F4D535557495231ULL /* "OMSUWIR1" */

struct omnisu_wire_req {
    uint64_t magic;
    uint32_t is_hdc_daemon;
    uint32_t has_cmd;
    char     cwd[256];
    char     cmd[512];
};

struct omnisu_wire_resp {
    uint64_t magic;
    int32_t  decision_errno;
    int32_t  exit_code;
};

/* Linux 6.5+ AF_UNIX SO_PEERPIDFD (asm-generic/socket.h) for zero-AVC PID pinning */
#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif

struct omnisu_broker_peer_guard {
    struct ucred cred;
    int          pidfd;
    bool         has_pidfd;
};

static inline int omnisu_broker_peer_acquire(int client_fd,
                                             struct omnisu_broker_peer_guard *out)
{
    socklen_t cred_len = (socklen_t)sizeof(out->cred);
    socklen_t pfd_len = (socklen_t)sizeof(int);
    int pfd = -1;

    if (client_fd < 0 || !out)
        return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->pidfd = -1;

    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &out->cred, &cred_len) != 0)
        return -errno;
    if (cred_len != (socklen_t)sizeof(out->cred) ||
        out->cred.pid <= 0 ||
        out->cred.uid == (uid_t)-1 ||
        out->cred.gid == (gid_t)-1)
        return -EACCES;

    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERPIDFD, &pfd, &pfd_len) == 0) {
        if (pfd < 0 || pfd_len != (socklen_t)sizeof(int)) {
            if (pfd >= 0)
                close(pfd);
            return -EACCES;
        }
        (void)fcntl(pfd, F_SETFD, FD_CLOEXEC);
        out->pidfd = pfd;
        out->has_pidfd = true;
    } else if (errno != ENOPROTOOPT && errno != EOPNOTSUPP) {
        return -EACCES;
    }
    return 0;
}

static inline bool omnisu_broker_peer_is_alive(const struct omnisu_broker_peer_guard *guard,
                                               int client_fd)
{
    struct pollfd pfds[2];
    nfds_t nfds = 0U;
    int pr;

    if (!guard || guard->cred.pid <= 0 || client_fd < 0)
        return false;
    pfds[nfds].fd = client_fd;
    pfds[nfds].events = POLLERR | POLLHUP;
    pfds[nfds].revents = 0;
    nfds++;
    if (guard->has_pidfd && guard->pidfd >= 0) {
        pfds[nfds].fd = guard->pidfd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
    }
    for (;;) {
        pr = poll(pfds, nfds, 0);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        break;
    }
    if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0)
        return false;
    if (nfds == 2U && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0)
        return false;
    return true;
}

static inline void omnisu_broker_peer_release(struct omnisu_broker_peer_guard *guard)
{
    if (!guard)
        return;
    if (guard->pidfd >= 0) {
        close(guard->pidfd);
        guard->pidfd = -1;
    }
    guard->has_pidfd = false;
}

/* Defense-in-depth peer host-namespace verifier helper */
struct omnisu_peer_ns_ids {
    uint64_t user_ns_dev;
    uint64_t user_ns_ino;
    uint64_t pid_ns_dev;
    uint64_t pid_ns_ino;
    bool     has_user_ns;
    bool     has_pid_ns;
};

static inline bool omnisu_peer_ns_matches_host(const struct omnisu_peer_ns_ids *self_ns,
                                               const struct omnisu_peer_ns_ids *peer_ns)
{
    if (!self_ns || !peer_ns)
        return false;
    if (!self_ns->has_pid_ns || !peer_ns->has_pid_ns)
        return false;
    if (self_ns->pid_ns_ino == 0ULL || peer_ns->pid_ns_ino == 0ULL)
        return false;
    if (self_ns->pid_ns_dev != peer_ns->pid_ns_dev ||
        self_ns->pid_ns_ino != peer_ns->pid_ns_ino)
        return false;
    if (self_ns->has_user_ns) {
        if (!peer_ns->has_user_ns || self_ns->user_ns_ino == 0ULL || peer_ns->user_ns_ino == 0ULL)
            return false;
        if (self_ns->user_ns_dev != peer_ns->user_ns_dev ||
            self_ns->user_ns_ino != peer_ns->user_ns_ino)
            return false;
    }
    return true;
}

static inline int omnisu_copy_cstr_exact(char *dst, size_t cap, const char *src)
{
    size_t len;

    if (!dst || !src || cap == 0U)
        return -EINVAL;
    len = strlen(src);
    if (len >= cap)
        return -ENAMETOOLONG;
    memcpy(dst, src, len + 1U);
    return 0;
}

static inline int omnisu_wire_validate_req(const struct omnisu_wire_req *req)
{
    if (!req)
        return -EINVAL;
    if (req->magic != OMNISU_WIRE_MAGIC)
        return -EBADMSG;
    if (req->is_hdc_daemon > 1U || req->has_cmd > 1U)
        return -EINVAL;
    if (!omnisu_str_is_terminated(req->cwd, sizeof(req->cwd)))
        return -EINVAL;
    if (!omnisu_str_is_terminated(req->cmd, sizeof(req->cmd)))
        return -EINVAL;
    if (req->cwd[0] != '\0' && req->cwd[0] != '/')
        return -EINVAL;
    return 0;
}

static inline int omnisu_wire_send_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;

    if (fd < 0 || (!buf && len > 0U))
        return -EINVAL;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (n == 0)
            return -EIO;
        off += (size_t)n;
    }
    return 0;
}

static inline int omnisu_wire_recv_all(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0U;

    if (fd < 0 || (!buf && len > 0U))
        return -EINVAL;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (n == 0)
            return -EIO;
        got += (size_t)n;
    }
    return 0;
}

static inline int omnisu_wire_send_req_with_fds(int sock_fd,
                                               const struct omnisu_wire_req *req,
                                               const int fds[3])
{
    struct msghdr msg;
    struct iovec iov;
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int) * 3)];
    } cmsg_u;
    struct cmsghdr *cmsg;
    ssize_t n;
    int vrc;

    if (sock_fd < 0 || !req || !fds || fds[0] < 0 || fds[1] < 0 || fds[2] < 0)
        return -EINVAL;
    vrc = omnisu_wire_validate_req(req);
    if (vrc != 0)
        return vrc;

    memset(&msg, 0, sizeof(msg));
    memset(&cmsg_u, 0, sizeof(cmsg_u));
    iov.iov_base = (void *)req;
    iov.iov_len = sizeof(*req);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int) * 3U);
    memcpy(CMSG_DATA(cmsg), fds, sizeof(int) * 3U);

    for (;;) {
        n = sendmsg(sock_fd, &msg, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (n == 0)
            return -EIO;
        break;
    }

    if ((size_t)n < sizeof(*req))
        return omnisu_wire_send_all(sock_fd, (const uint8_t *)req + (size_t)n,
                                   sizeof(*req) - (size_t)n);
    return 0;
}

static inline struct cmsghdr *omnisu_cmsg_nxthdr(struct msghdr *mhdr, struct cmsghdr *cmsg)
{
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-compare"
#endif
    struct cmsghdr *nxt = CMSG_NXTHDR(mhdr, cmsg);
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
    return nxt;
}

static inline int omnisu_wire_recv_req_with_fds(int client_fd,
                                               struct omnisu_wire_req *out_req,
                                               int out_fds[3])
{
    int got_fds[3] = { -1, -1, -1 };
    size_t got_fd_cnt = 0U;
    size_t got_bytes = 0U;
    int cmsg_err = 0;

    if (out_fds) {
        out_fds[0] = -1;
        out_fds[1] = -1;
        out_fds[2] = -1;
    }
    if (client_fd < 0 || !out_req || !out_fds)
        return -EINVAL;

    memset(out_req, 0, sizeof(*out_req));
    while (got_bytes < sizeof(*out_req)) {
        struct msghdr msg;
        struct iovec iov;
        union {
            struct cmsghdr align;
            char buf[CMSG_SPACE(sizeof(int) * 8)];
        } cmsg_u;
        struct cmsghdr *cmsg;
        ssize_t n;

        memset(&msg, 0, sizeof(msg));
        memset(&cmsg_u, 0, sizeof(cmsg_u));
        iov.iov_base = (uint8_t *)out_req + got_bytes;
        iov.iov_len = sizeof(*out_req) - got_bytes;
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_u.buf;
        msg.msg_controllen = sizeof(cmsg_u.buf);

        n = recvmsg(client_fd, &msg, MSG_CMSG_CLOEXEC);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            {
                int err = -errno;
                for (size_t k = 0U; k < got_fd_cnt; k++) {
                    if (got_fds[k] >= 0)
                        close(got_fds[k]);
                }
                return err;
            }
        }

        for (cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = omnisu_cmsg_nxthdr(&msg, cmsg)) {
            if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
                cmsg->cmsg_len >= CMSG_LEN(0)) {
                size_t data_bytes = cmsg->cmsg_len - CMSG_LEN(0);
                size_t rx_n = data_bytes / sizeof(int);
                for (size_t k = 0U; k < rx_n; k++) {
                    int rx_fd = -1;
                    memcpy(&rx_fd, CMSG_DATA(cmsg) + k * sizeof(int), sizeof(int));
                    if (cmsg_err == 0 && got_fd_cnt < 3U && rx_fd >= 0) {
                        got_fds[got_fd_cnt++] = rx_fd;
                    } else {
                        if (rx_fd >= 0)
                            close(rx_fd);
                        if (cmsg_err == 0)
                            cmsg_err = -EINVAL;
                    }
                }
            }
        }
        if ((msg.msg_flags & MSG_CTRUNC) != 0 && cmsg_err == 0)
            cmsg_err = -EMSGSIZE;

        if (n == 0) {
            for (size_t k = 0U; k < got_fd_cnt; k++) {
                if (got_fds[k] >= 0)
                    close(got_fds[k]);
            }
            return -EIO;
        }
        got_bytes += (size_t)n;
    }

    {
        int vrc = omnisu_wire_validate_req(out_req);
        if (cmsg_err != 0 || got_fd_cnt != 3U || vrc != 0) {
            for (size_t k = 0U; k < got_fd_cnt; k++) {
                if (got_fds[k] >= 0)
                    close(got_fds[k]);
            }
            if (vrc != 0)
                return vrc;
            if (cmsg_err != 0)
                return cmsg_err;
            return -EINVAL;
        }
    }

    memcpy(out_fds, got_fds, sizeof(got_fds));
    return 0;
}

/* ---------------- P1-08: Self-pipe SIGCHLD + stop-signal daemon reaper ---------------- */

struct omnisu_sig_reaper {
    int pipe_fds[2];
    struct sigaction old_chld;
    struct sigaction old_term;
    struct sigaction old_int;
    bool installed;
};

__attribute__((unused)) static volatile sig_atomic_t g_omnisu_reaper_stop = 0;
__attribute__((unused)) static volatile sig_atomic_t g_omnisu_reaper_wake_fd = -1;

static inline void omnisu_reaper_write_wake(char tag)
{
    int saved = errno;
    int wfd = (int)g_omnisu_reaper_wake_fd;

    if (wfd >= 0) {
        ssize_t ig = write(wfd, &tag, 1U);
        (void)ig;
    }
    errno = saved;
}

__attribute__((unused))
static void omnisu_reaper_on_stop(int sig)
{
    (void)sig;
    g_omnisu_reaper_stop = 1;
    omnisu_reaper_write_wake('T');
}

__attribute__((unused))
static void omnisu_reaper_on_chld(int sig)
{
    (void)sig;
    omnisu_reaper_write_wake('C');
}

static inline int omnisu_reaper_init(struct omnisu_sig_reaper *r)
{
    struct sigaction sa_stop;
    struct sigaction sa_chld;

    if (!r)
        return -EINVAL;
    memset(r, 0, sizeof(*r));
    r->pipe_fds[0] = -1;
    r->pipe_fds[1] = -1;

    if (pipe2(r->pipe_fds, O_CLOEXEC | O_NONBLOCK) != 0)
        return -errno;

    g_omnisu_reaper_stop = 0;
    g_omnisu_reaper_wake_fd = r->pipe_fds[1];

    memset(&sa_stop, 0, sizeof(sa_stop));
    sa_stop.sa_handler = omnisu_reaper_on_stop;
    sigemptyset(&sa_stop.sa_mask);
    sa_stop.sa_flags = 0;

    memset(&sa_chld, 0, sizeof(sa_chld));
    sa_chld.sa_handler = omnisu_reaper_on_chld;
    sigemptyset(&sa_chld.sa_mask);
    sa_chld.sa_flags = SA_NOCLDSTOP;

    if (sigaction(SIGCHLD, &sa_chld, &r->old_chld) != 0) {
        int err = -errno;
        g_omnisu_reaper_wake_fd = -1;
        close(r->pipe_fds[0]);
        close(r->pipe_fds[1]);
        r->pipe_fds[0] = -1;
        r->pipe_fds[1] = -1;
        return err;
    }
    if (sigaction(SIGTERM, &sa_stop, &r->old_term) != 0) {
        int err = -errno;
        (void)sigaction(SIGCHLD, &r->old_chld, NULL);
        g_omnisu_reaper_wake_fd = -1;
        close(r->pipe_fds[0]);
        close(r->pipe_fds[1]);
        r->pipe_fds[0] = -1;
        r->pipe_fds[1] = -1;
        return err;
    }
    if (sigaction(SIGINT, &sa_stop, &r->old_int) != 0) {
        int err = -errno;
        (void)sigaction(SIGTERM, &r->old_term, NULL);
        (void)sigaction(SIGCHLD, &r->old_chld, NULL);
        g_omnisu_reaper_wake_fd = -1;
        close(r->pipe_fds[0]);
        close(r->pipe_fds[1]);
        r->pipe_fds[0] = -1;
        r->pipe_fds[1] = -1;
        return err;
    }
    r->installed = true;
    return 0;
}

static inline void omnisu_reaper_after_fork_child(struct omnisu_sig_reaper *r)
{
    g_omnisu_reaper_wake_fd = -1;
    g_omnisu_reaper_stop = 0;
    if (r) {
        if (r->pipe_fds[0] >= 0) {
            close(r->pipe_fds[0]);
            r->pipe_fds[0] = -1;
        }
        if (r->pipe_fds[1] >= 0) {
            close(r->pipe_fds[1]);
            r->pipe_fds[1] = -1;
        }
        r->installed = false;
    }
    signal(SIGCHLD, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
}

static inline size_t omnisu_reaper_drain_and_reap(struct omnisu_sig_reaper *r)
{
    size_t reaped = 0U;

    if (r && r->pipe_fds[0] >= 0) {
        char drain[64];
        for (;;) {
            ssize_t n = read(r->pipe_fds[0], drain, sizeof(drain));
            if (n > 0)
                continue;
            if (n < 0 && errno == EINTR)
                continue;
            break;
        }
    }
    for (;;) {
        pid_t pid = waitpid(-1, NULL, WNOHANG);
        if (pid > 0) {
            reaped++;
            continue;
        }
        if (pid < 0 && errno == EINTR)
            continue;
        break;
    }
    return reaped;
}

static inline void omnisu_reaper_destroy(struct omnisu_sig_reaper *r)
{
    if (!r)
        return;
    if (r->installed) {
        (void)sigaction(SIGINT, &r->old_int, NULL);
        (void)sigaction(SIGTERM, &r->old_term, NULL);
        (void)sigaction(SIGCHLD, &r->old_chld, NULL);
        r->installed = false;
    }
    g_omnisu_reaper_wake_fd = -1;
    (void)omnisu_reaper_drain_and_reap(r);
    if (r->pipe_fds[0] >= 0) {
        close(r->pipe_fds[0]);
        r->pipe_fds[0] = -1;
    }
    if (r->pipe_fds[1] >= 0) {
        close(r->pipe_fds[1]);
        r->pipe_fds[1] = -1;
    }
}

#define OMNISU_DAEMON_ACCEPT_BATCH_MAX 8U

struct omnisu_daemon_loop_stats {
    size_t poll_iters;
    size_t accepted_conns;
    size_t reaped_children;
    size_t batch_capped_rounds;
};

typedef int (*omnisu_daemon_accept_cb)(int client_fd, struct omnisu_sig_reaper *reaper, void *udata);

/*
 * P1-08: Bounded accept4() batch so sustained connection floods can never starve
 * SIGCHLD reaping or stop-signal shutdown. Checks stop flag before/after each
 * accept and immediately drains self-pipe + reaps children at batch end.
 */
static inline int omnisu_daemon_accept_batch(int srv_fd,
                                            struct omnisu_sig_reaper *reaper,
                                            size_t max_batch,
                                            omnisu_daemon_accept_cb on_client,
                                            void *udata,
                                            struct omnisu_daemon_loop_stats *stats)
{
    size_t limit = (max_batch > 0U) ? max_batch : OMNISU_DAEMON_ACCEPT_BATCH_MAX;
    size_t accepted = 0U;
    size_t reaped;
    int fatal_rc = 0;

    if (srv_fd < 0 || !on_client)
        return -EINVAL;

    while (accepted < limit) {
        int cfd;
        int cb_rc;

        if (g_omnisu_reaper_stop)
            break;

        cfd = accept4(srv_fd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            int err = errno;
            if (err == EINTR)
                break; /* Return promptly so caller drains self-pipe, reaps children, and checks stop */
            if (err == EAGAIN || err == EWOULDBLOCK || err == ECONNABORTED)
                break;
            if (err == EMFILE || err == ENFILE || err == ENOMEM || err == ENOBUFS)
                break; /* Back off temporarily so reaping/GC can reclaim resources */
            g_omnisu_reaper_stop = 1;
            fatal_rc = -err;
            break;
        }

        cb_rc = on_client(cfd, reaper, udata);
        accepted++;
        if (stats)
            stats->accepted_conns++;
        if (g_omnisu_reaper_stop || cb_rc < 0)
            break;
    }

    if (accepted >= limit && stats)
        stats->batch_capped_rounds++;

    reaped = omnisu_reaper_drain_and_reap(reaper);
    if (stats)
        stats->reaped_children += reaped;

    return fatal_rc;
}

/*
 * Single poll iteration of the daemon main loop.
 * Returns:
 *   0  - iteration completed, continue running
 *   1  - stop requested (g_omnisu_reaper_stop set)
 *  <0  - fatal socket/poll error
 */
static inline int omnisu_daemon_poll_step(int srv_fd,
                                         struct omnisu_sig_reaper *reaper,
                                         size_t max_batch,
                                         int timeout_ms,
                                         omnisu_daemon_accept_cb on_client,
                                         void *udata,
                                         struct omnisu_daemon_loop_stats *stats)
{
    struct pollfd pfds[2];
    size_t reaped;
    int pr;

    if (srv_fd < 0 || !reaper || !on_client)
        return -EINVAL;

    reaped = omnisu_reaper_drain_and_reap(reaper);
    if (stats)
        stats->reaped_children += reaped;
    if (g_omnisu_reaper_stop)
        return 1;

    pfds[0].fd = reaper->pipe_fds[0];
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    pfds[1].fd = srv_fd;
    pfds[1].events = POLLIN;
    pfds[1].revents = 0;

    pr = poll(pfds, 2, timeout_ms);
    if (stats)
        stats->poll_iters++;
    if (pr < 0) {
        if (errno == EINTR) {
            reaped = omnisu_reaper_drain_and_reap(reaper);
            if (stats)
                stats->reaped_children += reaped;
            return g_omnisu_reaper_stop ? 1 : 0;
        }
        return -errno;
    }
    if (pr == 0)
        return g_omnisu_reaper_stop ? 1 : 0;

    if ((pfds[0].revents & (POLLIN | POLLERR | POLLHUP)) != 0) {
        reaped = omnisu_reaper_drain_and_reap(reaper);
        if (stats)
            stats->reaped_children += reaped;
        if (g_omnisu_reaper_stop)
            return 1;
    }
    if ((pfds[1].revents & (POLLERR | POLLNVAL)) != 0)
        return -EIO;
    if ((pfds[1].revents & POLLIN) != 0) {
        int brc = omnisu_daemon_accept_batch(srv_fd, reaper, max_batch, on_client, udata, stats);
        if (brc < 0)
            return brc;
        if (g_omnisu_reaper_stop)
            return 1;
    }
    return 0;
}

static inline int omnisu_daemon_run_loop(int srv_fd,
                                        struct omnisu_sig_reaper *reaper,
                                        size_t max_batch,
                                        omnisu_daemon_accept_cb on_client,
                                        void *udata,
                                        struct omnisu_daemon_loop_stats *stats)
{
    while (!g_omnisu_reaper_stop) {
        int step_rc = omnisu_daemon_poll_step(srv_fd, reaper, max_batch, -1, on_client, udata, stats);
        if (step_rc != 0)
            return (step_rc > 0) ? 0 : step_rc;
    }
    return 0;
}

/* ---------------- P1-09: Transactional Phase2 copy/mount/rollback engine ---------------- */

#define OMNISU_P2_MAX_MODULES 64U

struct p2_applied_mount {
    char     real_target[512];
    char     logical_path[256];
    uint32_t kind;
    bool     mounted;
    bool     registered_in_ctl;
    int      last_umount_rc;
    int      last_dereg_rc;
};

struct p2_rollback_result {
    int    primary_rc;
    int    first_rollback_rc;
    int    first_umount_rc;
    int    first_dereg_rc;
    int    first_stage_rc;
    size_t attempted_mounts;
    size_t actual_rolled_back;
    size_t residual_mounts;
    size_t attempted_stage_dirs;
    size_t cleaned_stage_dirs;
    size_t residual_stage_dirs;
    size_t residual_count;
};

struct p2_ops {
    int (*mount_fn)(const char *src, const char *target, const char *fstype,
                    unsigned long flags, const void *data, void *udata);
    int (*umount2_fn)(const char *target, int flags, void *udata);
    int (*reg_mount_fn)(int ctl_fd, const char *logical_path, uint32_t kind, bool add, void *udata);
    int (*stat_fn)(const char *path, struct stat *st, void *udata);
    int (*lstat_fn)(const char *path, struct stat *st, void *udata);
    int (*access_fn)(const char *path, int mode, void *udata);
    int (*remove_tree_fn)(const char *dir_path, void *udata);
    void *udata;
};

typedef int (*p2_open_ctl_fn)(const char *ctl_path, uint32_t role, void *udata);

struct p2_mod_ctx {
    size_t   mod_count;
    char     mod_paths[OMNISU_P2_MAX_MODULES][320];
    char     sys_root[256];
    char     stage_root[320];
    int      ctl_fd;
    uint32_t bind_count;
    uint32_t ovl_count;
    uint32_t replace_seq;
    size_t   applied_count;
    struct p2_applied_mount applied[OMNISU_MAX_MOUNT_ENTRIES];
    size_t   stage_dir_count;
    char     stage_dirs[OMNISU_MAX_MOUNT_ENTRIES][384];
    size_t   untracked_residual_mounts;
    int      inline_cleanup_err;
    const struct p2_ops *ops;
};

/*
 * Strict control-channel error classification:
 *   - Explicit --dev path: every failure (including ENOENT/ENOSYS/EINVAL) is fatal.
 *   - Default control channel: only normal offline kernel-module absence
 *     (-ENOENT, -ENOSYS, -EINVAL from prctl on stock host kernels) falls back to
 *     ctl_fd = -1; system/permission/resource errors (e.g. -EACCES, -EPERM, -EIO,
 *     -EMFILE) MUST fail closed and never silently skip kernel registration.
 */
static inline int p2_classify_ctl_open_error(bool explicit_dev, int err_neg)
{
    if (err_neg >= 0)
        return 0;
    if (!explicit_dev &&
        (err_neg == -ENOENT || err_neg == -ENOSYS || err_neg == -EINVAL))
        return 0;
    return err_neg;
}

static inline int p2_open_ctl_checked(const char *ctl_path,
                                      bool explicit_dev,
                                      p2_open_ctl_fn open_fn,
                                      void *udata,
                                      int *out_ctl_fd)
{
    int fd_or_err;
    int cls;

    if (!open_fn || !out_ctl_fd)
        return -EINVAL;
    *out_ctl_fd = -1;
    fd_or_err = open_fn(ctl_path, OMNISU_ROLE_ROOT_CLI, udata);
    if (fd_or_err >= 0) {
        *out_ctl_fd = fd_or_err;
        return 0;
    }
    cls = p2_classify_ctl_open_error(explicit_dev, fd_or_err);
    return cls;
}

static inline int p2_mkdir_p_checked(const char *dir_path, mode_t mode)
{
    char tmp[512];
    size_t len;
    struct stat st;

    if (!dir_path)
        return -EINVAL;
    len = strlen(dir_path);
    if (len == 0U)
        return -EINVAL;
    if (len >= sizeof(tmp))
        return -ENAMETOOLONG;
    memcpy(tmp, dir_path, len + 1U);
    for (size_t i = 1U; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, mode) != 0) {
                int err = errno;
                if (err != EEXIST)
                    return -err;
                if (stat(tmp, &st) != 0)
                    return -errno;
                if (!S_ISDIR(st.st_mode))
                    return -ENOTDIR;
            }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, mode) != 0) {
        int err = errno;
        if (err != EEXIST)
            return -err;
        if (stat(tmp, &st) != 0)
            return -errno;
        if (!S_ISDIR(st.st_mode))
            return -ENOTDIR;
    }
    return 0;
}

static inline int p2_remove_tree_safe_checked(const char *dir_path)
{
    DIR *dp = opendir(dir_path);
    struct dirent *de;
    int first_err = 0;

    if (!dp)
        return (errno == ENOENT) ? 0 : -errno;
    for (;;) {
        char child[512];
        struct stat st;

        errno = 0;
        de = readdir(dp);
        if (!de) {
            if (errno != 0 && first_err == 0)
                first_err = -errno;
            break;
        }
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name) >= (int)sizeof(child)) {
            if (first_err == 0)
                first_err = -ENAMETOOLONG;
            continue;
        }
        if (lstat(child, &st) != 0) {
            if (errno != ENOENT && first_err == 0)
                first_err = -errno;
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            int rrc = p2_remove_tree_safe_checked(child);
            if (rrc != 0 && first_err == 0)
                first_err = rrc;
        } else if (unlink(child) != 0 && errno != ENOENT && first_err == 0) {
            first_err = -errno;
        }
    }
    closedir(dp);
    if (rmdir(dir_path) != 0 && errno != ENOENT && first_err == 0)
        first_err = -errno;
    return first_err;
}

static inline int p2_copy_entry_no_replace_checked(const char *src_dir, const char *dst_dir)
{
    DIR *dp = opendir(src_dir);
    struct dirent *de;
    mode_t old_mask;
    int rc;

    if (!dp)
        return -errno;
    /*
     * Preserve exact source mode bits (0755/0644/0444/0600) for .replace staged
     * system overlays without calling chmod()/fchmod(), even when the single-threaded
     * omnisu CLI runs under a restrictive umask such as 0077.
     */
    old_mask = umask(0);
    rc = p2_mkdir_p_checked(dst_dir, 0755);
    if (rc != 0) {
        (void)umask(old_mask);
        closedir(dp);
        return rc;
    }

    for (;;) {
        char sp[512];
        char dp_out[512];
        struct stat st;

        errno = 0;
        de = readdir(dp);
        if (!de) {
            if (errno != 0)
                rc = -errno;
            break;
        }

        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
            strcmp(de->d_name, ".replace") == 0)
            continue;
        if (snprintf(sp, sizeof(sp), "%s/%s", src_dir, de->d_name) >= (int)sizeof(sp) ||
            snprintf(dp_out, sizeof(dp_out), "%s/%s", dst_dir, de->d_name) >= (int)sizeof(dp_out)) {
            rc = -ENAMETOOLONG;
            break;
        }
        if (lstat(sp, &st) != 0) {
            rc = -errno;
            break;
        }

        if (S_ISDIR(st.st_mode)) {
            rc = p2_copy_entry_no_replace_checked(sp, dp_out);
            if (rc != 0)
                break;
        } else if (S_ISLNK(st.st_mode)) {
            char lbuf[384];
            ssize_t ln = readlink(sp, lbuf, sizeof(lbuf));
            if (ln < 0) {
                rc = -errno;
                break;
            }
            if ((size_t)ln >= sizeof(lbuf)) {
                rc = -ENAMETOOLONG;
                break;
            }
            lbuf[ln] = '\0';
            if (unlink(dp_out) != 0 && errno != ENOENT) {
                rc = -errno;
                break;
            }
            if (symlink(lbuf, dp_out) != 0) {
                rc = -errno;
                break;
            }
        } else if (S_ISREG(st.st_mode)) {
            int sfd = open(sp, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
            struct stat fst;
            int dfd;
            char buf[4096];
            ssize_t r;
            int copy_err = 0;

            if (sfd < 0) {
                rc = -errno;
                break;
            }
            if (fstat(sfd, &fst) != 0) {
                rc = -errno;
                close(sfd);
                break;
            }
            if (!S_ISREG(fst.st_mode)) {
                close(sfd);
                rc = -EINVAL;
                break;
            }
            if (unlink(dp_out) != 0 && errno != ENOENT) {
                rc = -errno;
                close(sfd);
                break;
            }
            dfd = open(dp_out, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                       fst.st_mode & (mode_t)0777);
            if (dfd < 0) {
                rc = -errno;
                close(sfd);
                break;
            }
            while ((r = read(sfd, buf, sizeof(buf))) != 0) {
                size_t off = 0U;
                if (r < 0) {
                    if (errno == EINTR)
                        continue;
                    copy_err = -errno;
                    break;
                }
                while (off < (size_t)r) {
                    ssize_t w = write(dfd, buf + off, (size_t)r - off);
                    if (w <= 0) {
                        if (w < 0 && errno == EINTR)
                            continue;
                        copy_err = (w < 0) ? -errno : -EIO;
                        break;
                    }
                    off += (size_t)w;
                }
                if (copy_err != 0)
                    break;
            }
            if (close(dfd) != 0 && copy_err == 0)
                copy_err = -errno;
            close(sfd);
            if (copy_err != 0) {
                (void)unlink(dp_out);
                rc = copy_err;
                break;
            }
        } else {
            rc = -EINVAL;
            break;
        }
    }

    closedir(dp);
    (void)umask(old_mask);
    return rc;
}

static inline int p2_ops_mount(const struct p2_mod_ctx *ctx, const char *src,
                               const char *target, const char *fstype,
                               unsigned long flags, const void *data)
{
    if (ctx && ctx->ops && ctx->ops->mount_fn)
        return ctx->ops->mount_fn(src, target, fstype, flags, data, ctx->ops->udata);
    return (mount(src, target, fstype, flags, data) == 0) ? 0 : -errno;
}

static inline int p2_ops_umount2(const struct p2_mod_ctx *ctx, const char *target, int flags)
{
    if (ctx && ctx->ops && ctx->ops->umount2_fn)
        return ctx->ops->umount2_fn(target, flags, ctx->ops->udata);
    return (umount2(target, flags) == 0) ? 0 : -errno;
}

static inline int p2_ops_reg_mount(const struct p2_mod_ctx *ctx, const char *logical_path,
                                   uint32_t kind, bool add)
{
    struct omnisu_mount_entry_req req;

    if (ctx && ctx->ops && ctx->ops->reg_mount_fn)
        return ctx->ops->reg_mount_fn(ctx->ctl_fd, logical_path, kind, add, ctx->ops->udata);
    if (!ctx || ctx->ctl_fd < 0)
        return 0;
    memset(&req, 0, sizeof(req));
    req.mount_kind = kind;
    if (omnisu_copy_cstr_exact(req.target_path, sizeof(req.target_path), logical_path) != 0)
        return -ENAMETOOLONG;
    if (ioctl(ctx->ctl_fd, add ? OMNISU_IOC_ADD_MOUNT_PATH : OMNISU_IOC_DEL_MOUNT_PATH, &req) != 0)
        return -errno;
    return 0;
}

static inline int p2_ops_stat(const struct p2_mod_ctx *ctx, const char *path, struct stat *st)
{
    if (ctx && ctx->ops && ctx->ops->stat_fn)
        return ctx->ops->stat_fn(path, st, ctx->ops->udata);
    return (stat(path, st) == 0) ? 0 : -errno;
}

static inline int p2_ops_lstat(const struct p2_mod_ctx *ctx, const char *path, struct stat *st)
{
    if (ctx && ctx->ops && ctx->ops->lstat_fn)
        return ctx->ops->lstat_fn(path, st, ctx->ops->udata);
    return (lstat(path, st) == 0) ? 0 : -errno;
}

static inline int p2_ops_access(const struct p2_mod_ctx *ctx, const char *path, int mode)
{
    if (ctx && ctx->ops && ctx->ops->access_fn)
        return ctx->ops->access_fn(path, mode, ctx->ops->udata);
    return (access(path, mode) == 0) ? 0 : -errno;
}

static inline int p2_ops_remove_tree(const struct p2_mod_ctx *ctx, const char *dir_path)
{
    if (ctx && ctx->ops && ctx->ops->remove_tree_fn)
        return ctx->ops->remove_tree_fn(dir_path, ctx->ops->udata);
    return p2_remove_tree_safe_checked(dir_path);
}

static inline int p2_ops_access_exists_checked(const struct p2_mod_ctx *ctx,
                                               const char *path,
                                               bool *out_exists)
{
    int rc;

    if (!path || !out_exists)
        return -EINVAL;
    *out_exists = false;
    rc = p2_ops_access(ctx, path, F_OK);
    if (rc == 0) {
        *out_exists = true;
        return 0;
    }
    if (rc == -ENOENT || rc == -ENOTDIR)
        return 0;
    return rc;
}

static inline int p2_stat_dir_exists_checked(const struct p2_mod_ctx *ctx,
                                             const char *path,
                                             bool *out_is_dir)
{
    struct stat st;
    int rc;

    if (!path || !out_is_dir)
        return -EINVAL;
    *out_is_dir = false;
    rc = p2_ops_stat(ctx, path, &st);
    if (rc == 0) {
        *out_is_dir = S_ISDIR(st.st_mode);
        return 0;
    }
    if (rc == -ENOENT || rc == -ENOTDIR)
        return 0;
    return rc;
}

static inline int p2_umount_checked(const struct p2_mod_ctx *ctx, const char *real_target)
{
    int rc = p2_ops_umount2(ctx, real_target, 0);
    if (rc == -EBUSY)
        rc = p2_ops_umount2(ctx, real_target, MNT_DETACH);
    return rc;
}

static inline void p2_record_inline_residual(struct p2_mod_ctx *ctx,
                                             const char *real_target,
                                             const char *logical,
                                             uint32_t kind,
                                             bool still_mounted,
                                             bool still_registered,
                                             int umount_err,
                                             int dereg_err)
{
    int first = (umount_err != 0) ? umount_err : dereg_err;

    if (!ctx || (!still_mounted && !still_registered))
        return;
    if (ctx->applied_count < OMNISU_MAX_MOUNT_ENTRIES) {
        struct p2_applied_mount *slot = &ctx->applied[ctx->applied_count];
        if (omnisu_copy_cstr_exact(slot->real_target, sizeof(slot->real_target), real_target) == 0 &&
            omnisu_copy_cstr_exact(slot->logical_path, sizeof(slot->logical_path), logical) == 0) {
            slot->kind = kind;
            slot->mounted = still_mounted;
            slot->registered_in_ctl = still_registered;
            slot->last_umount_rc = umount_err;
            slot->last_dereg_rc = dereg_err;
            ctx->applied_count++;
            return;
        }
    }
    if (first != 0 && ctx->inline_cleanup_err == 0)
        ctx->inline_cleanup_err = first;
    ctx->untracked_residual_mounts++;
}

static inline int p2_rollback_applied_mounts_ex(struct p2_mod_ctx *ctx,
                                                int primary_rc,
                                                struct p2_rollback_result *out_res)
{
    struct p2_rollback_result res;
    size_t kept_mounts = 0U;
    size_t kept_stages = 0U;
    uint32_t rem_binds = 0U;
    uint32_t rem_ovls = 0U;

    memset(&res, 0, sizeof(res));
    res.primary_rc = primary_rc;

    if (!ctx) {
        if (out_res)
            *out_res = res;
        return 0;
    }

    if (ctx->inline_cleanup_err != 0)
        res.first_rollback_rc = ctx->inline_cleanup_err;

    res.attempted_mounts = ctx->applied_count;
    res.attempted_stage_dirs = ctx->stage_dir_count;

    /* LIFO rollback of applied mounts: verify every umount and kernel deregistration */
    for (size_t i = ctx->applied_count; i > 0U; i--) {
        struct p2_applied_mount *m = &ctx->applied[i - 1U];

        if (m->mounted) {
            int urc = p2_umount_checked(ctx, m->real_target);
            if (urc == 0) {
                m->mounted = false;
                m->last_umount_rc = 0;
            } else {
                m->last_umount_rc = urc;
                if (res.first_umount_rc == 0)
                    res.first_umount_rc = urc;
                if (res.first_rollback_rc == 0)
                    res.first_rollback_rc = urc;
            }
        }
        if (m->registered_in_ctl) {
            int drc = p2_ops_reg_mount(ctx, m->logical_path, m->kind, false);
            if (drc == 0) {
                m->registered_in_ctl = false;
                m->last_dereg_rc = 0;
            } else {
                m->last_dereg_rc = drc;
                if (res.first_dereg_rc == 0)
                    res.first_dereg_rc = drc;
                if (res.first_rollback_rc == 0)
                    res.first_rollback_rc = drc;
            }
        }
        if (!m->mounted && !m->registered_in_ctl)
            res.actual_rolled_back++;
    }

    /* Compact ctx->applied[] keeping ONLY entries that still have residual mount/registration state */
    for (size_t i = 0U; i < ctx->applied_count; i++) {
        struct p2_applied_mount *m = &ctx->applied[i];
        if (m->mounted || m->registered_in_ctl) {
            if (kept_mounts != i)
                ctx->applied[kept_mounts] = *m;
            if (m->mounted) {
                if (m->kind == OMNISU_MNT_BIND_FILE)
                    rem_binds++;
                else if (m->kind == OMNISU_MNT_OVERLAY_DIR)
                    rem_ovls++;
            }
            kept_mounts++;
        }
    }
    ctx->applied_count = kept_mounts;
    ctx->bind_count = rem_binds;
    ctx->ovl_count = rem_ovls;
    res.residual_mounts = kept_mounts + ctx->untracked_residual_mounts;

    /* LIFO cleanup of temporary .replace stage directories; preserve any failed paths */
    {
        bool stage_failed[OMNISU_MAX_MOUNT_ENTRIES];
        memset(stage_failed, 0, sizeof(stage_failed));

        for (size_t i = ctx->stage_dir_count; i > 0U; i--) {
            int rrc = p2_ops_remove_tree(ctx, ctx->stage_dirs[i - 1U]);
            if (rrc == 0) {
                res.cleaned_stage_dirs++;
            } else {
                stage_failed[i - 1U] = true;
                if (res.first_stage_rc == 0)
                    res.first_stage_rc = rrc;
                if (res.first_rollback_rc == 0)
                    res.first_rollback_rc = rrc;
            }
        }
        for (size_t i = 0U; i < ctx->stage_dir_count; i++) {
            if (stage_failed[i]) {
                if (kept_stages != i)
                    memmove(ctx->stage_dirs[kept_stages], ctx->stage_dirs[i],
                            sizeof(ctx->stage_dirs[0]));
                kept_stages++;
            }
        }
        ctx->stage_dir_count = kept_stages;
        res.residual_stage_dirs = kept_stages;
    }

    res.residual_count = res.residual_mounts + res.residual_stage_dirs;
    if (out_res)
        *out_res = res;
    return res.first_rollback_rc;
}

static inline int p2_rollback_applied_mounts(struct p2_mod_ctx *ctx)
{
    return p2_rollback_applied_mounts_ex(ctx, 0, NULL);
}

static inline int p2_join_sys_checked(const struct p2_mod_ctx *ctx, const char *logical_path,
                                      char *out, size_t cap)
{
    int n;

    if (!ctx || !logical_path || !out || cap == 0U)
        return -EINVAL;
    if (ctx->sys_root[0] == '\0' || strcmp(ctx->sys_root, "/") == 0)
        n = snprintf(out, cap, "%s", logical_path);
    else
        n = snprintf(out, cap, "%s%s", ctx->sys_root, logical_path);
    if (n < 0 || (size_t)n >= cap)
        return -ENAMETOOLONG;
    return 0;
}

static inline int p2_dir_needs_leaf_overlay_checked(const struct p2_mod_ctx *ctx,
                                                    const char *rel_no_slash,
                                                    bool *out_has_replace)
{
    char real_target_dir[512];
    char logical[256];
    int rc;

    if (!ctx || !rel_no_slash || !out_has_replace)
        return -EINVAL;
    *out_has_replace = false;
    if (snprintf(logical, sizeof(logical), "/%s", rel_no_slash) >= (int)sizeof(logical))
        return -ENAMETOOLONG;
    rc = p2_join_sys_checked(ctx, logical, real_target_dir, sizeof(real_target_dir));
    if (rc != 0)
        return rc;

    for (size_t m = 0U; m < ctx->mod_count; m++) {
        char mdir[512];
        char rep_flag[544];
        DIR *dp;
        struct dirent *de;

        if (snprintf(mdir, sizeof(mdir), "%s/%s", ctx->mod_paths[m], rel_no_slash) >= (int)sizeof(mdir))
            return -ENAMETOOLONG;
        dp = opendir(mdir);
        if (!dp) {
            if (errno == ENOENT || errno == ENOTDIR)
                continue;
            return -errno;
        }

        if (snprintf(rep_flag, sizeof(rep_flag), "%s/.replace", mdir) >= (int)sizeof(rep_flag)) {
            closedir(dp);
            return -ENAMETOOLONG;
        }
        {
            bool has_rep = false;
            int arc = p2_ops_access_exists_checked(ctx, rep_flag, &has_rep);
            if (arc != 0) {
                closedir(dp);
                return arc;
            }
            if (has_rep) {
                *out_has_replace = true;
                closedir(dp);
                return 1;
            }
        }

        for (;;) {
            char mchild[576];
            char orig_child[576];
            struct stat mst;
            struct stat ost;

            errno = 0;
            de = readdir(dp);
            if (!de) {
                if (errno != 0) {
                    int err = -errno;
                    closedir(dp);
                    return err;
                }
                break;
            }
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                continue;
            if (snprintf(mchild, sizeof(mchild), "%s/%s", mdir, de->d_name) >= (int)sizeof(mchild) ||
                snprintf(orig_child, sizeof(orig_child), "%s/%s", real_target_dir, de->d_name) >= (int)sizeof(orig_child)) {
                closedir(dp);
                return -ENAMETOOLONG;
            }
            rc = p2_ops_lstat(ctx, mchild, &mst);
            if (rc != 0) {
                closedir(dp);
                return rc;
            }
            if (S_ISLNK(mst.st_mode)) {
                closedir(dp);
                return 1;
            }
            rc = p2_ops_lstat(ctx, orig_child, &ost);
            if (rc != 0) {
                if (rc == -ENOENT || rc == -ENOTDIR) {
                    closedir(dp);
                    return 1;
                }
                closedir(dp);
                return rc;
            }
            if (S_ISLNK(ost.st_mode)) {
                closedir(dp);
                return 1;
            }
        }
        closedir(dp);
    }
    return 0;
}

static inline int p2_record_applied_mount(struct p2_mod_ctx *ctx, const char *real_target,
                                          const char *logical, uint32_t kind, bool registered)
{
    struct p2_applied_mount *slot;

    if (ctx->applied_count >= OMNISU_MAX_MOUNT_ENTRIES)
        return -ENOSPC;
    slot = &ctx->applied[ctx->applied_count];
    if (omnisu_copy_cstr_exact(slot->real_target, sizeof(slot->real_target), real_target) != 0 ||
        omnisu_copy_cstr_exact(slot->logical_path, sizeof(slot->logical_path), logical) != 0)
        return -ENAMETOOLONG;
    slot->kind = kind;
    slot->mounted = true;
    slot->registered_in_ctl = registered;
    slot->last_umount_rc = 0;
    slot->last_dereg_rc = 0;
    ctx->applied_count++;
    return 0;
}

static inline int p2_mount_subtree_checked(struct p2_mod_ctx *ctx, const char *rel_no_slash)
{
    char logical[256];
    char real_target[512];
    bool has_replace = false;
    int ovl_chk;
    int rc;

    if (!ctx || !rel_no_slash)
        return -EINVAL;
    if (snprintf(logical, sizeof(logical), "/%s", rel_no_slash) >= (int)sizeof(logical))
        return -ENAMETOOLONG;
    rc = p2_join_sys_checked(ctx, logical, real_target, sizeof(real_target));
    if (rc != 0)
        return rc;

    ovl_chk = p2_dir_needs_leaf_overlay_checked(ctx, rel_no_slash, &has_replace);
    if (ovl_chk < 0)
        return ovl_chk;

    if (ovl_chk > 0) {
        char mdirs[OMNISU_P2_MAX_MODULES][512];
        const char *mod_ptrs[OMNISU_P2_MAX_MODULES];
        size_t layers = 0U;

        /* Enforce : skip forbidden Tier-0/top-level overlays without aborting sibling subtrees */
        if (omnisu_validate_mount_target(logical, sizeof(logical), OMNISU_MNT_OVERLAY_DIR) != 0) {
            if (!ctx->ops)
                fprintf(stderr, "omnisu post-fs-data: skipped forbidden Tier-0/top-level overlay on %s\n", logical);
            return 0;
        }

        for (size_t r = ctx->mod_count; r > 0U; r--) {
            char rep_flag[544];
            bool is_dir = false;
            if (snprintf(mdirs[layers], sizeof(mdirs[layers]), "%s/%s",
                         ctx->mod_paths[r - 1U], rel_no_slash) >= (int)sizeof(mdirs[layers]))
                return -ENAMETOOLONG;
            rc = p2_stat_dir_exists_checked(ctx, mdirs[layers], &is_dir);
            if (rc != 0)
                return rc;
            if (is_dir) {
                mod_ptrs[layers] = mdirs[layers];
                layers++;
                if (has_replace) {
                    bool rep_exists = false;
                    if (snprintf(rep_flag, sizeof(rep_flag), "%s/.replace",
                                 mdirs[layers - 1U]) >= (int)sizeof(rep_flag))
                        return -ENAMETOOLONG;
                    rc = p2_ops_access_exists_checked(ctx, rep_flag, &rep_exists);
                    if (rc != 0)
                        return rc;
                    if (rep_exists)
                        break;
                }
            }
        }
        if (layers == 0U)
            return 0;
        if (ctx->applied_count >= OMNISU_MAX_MOUNT_ENTRIES)
            return -ENOSPC;

        if (has_replace) {
            char stage_dir[384];
            mode_t stg_old_mask;
            bool need_reg = (ctx->ctl_fd >= 0) || (ctx->ops && ctx->ops->reg_mount_fn != NULL);

            if (ctx->stage_dir_count >= OMNISU_MAX_MOUNT_ENTRIES)
                return -ENOSPC;
            if (snprintf(stage_dir, sizeof(stage_dir), "%s/rep_%u",
                         ctx->stage_root, ctx->replace_seq++) >= (int)sizeof(stage_dir))
                return -ENAMETOOLONG;
            rc = p2_ops_remove_tree(ctx, stage_dir);
            if (rc != 0)
                return rc;
            stg_old_mask = umask(0022);
            rc = p2_mkdir_p_checked(stage_dir, 0755);
            (void)umask(stg_old_mask);
            if (rc != 0)
                return rc;
            if (omnisu_copy_cstr_exact(ctx->stage_dirs[ctx->stage_dir_count],
                                      sizeof(ctx->stage_dirs[0]), stage_dir) != 0)
                return -ENAMETOOLONG;
            ctx->stage_dir_count++;

            for (size_t k = layers; k > 0U; k--) {
                rc = p2_copy_entry_no_replace_checked(mod_ptrs[k - 1U], stage_dir);
                if (rc != 0)
                    return rc;
            }
            rc = p2_ops_mount(ctx, stage_dir, real_target, NULL, MS_BIND, NULL);
            if (rc != 0)
                return rc;
            rc = p2_ops_mount(ctx, NULL, real_target, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL);
            if (rc != 0) {
                int urc = p2_umount_checked(ctx, real_target);
                if (urc != 0)
                    p2_record_inline_residual(ctx, real_target, logical, OMNISU_MNT_OVERLAY_DIR,
                                              true, false, urc, 0);
                return rc;
            }
            if (need_reg) {
                rc = p2_ops_reg_mount(ctx, logical, OMNISU_MNT_OVERLAY_DIR, true);
                if (rc != 0) {
                    int urc = p2_umount_checked(ctx, real_target);
                    if (urc != 0)
                        p2_record_inline_residual(ctx, real_target, logical, OMNISU_MNT_OVERLAY_DIR,
                                                  true, false, urc, 0);
                    return rc;
                }
            }
            rc = p2_record_applied_mount(ctx, real_target, logical, OMNISU_MNT_OVERLAY_DIR, need_reg);
            if (rc != 0) {
                int urc = p2_umount_checked(ctx, real_target);
                int drc = need_reg ? p2_ops_reg_mount(ctx, logical, OMNISU_MNT_OVERLAY_DIR, false) : 0;
                p2_record_inline_residual(ctx, real_target, logical, OMNISU_MNT_OVERLAY_DIR,
                                          urc != 0, need_reg && (drc != 0), urc, drc);
                return rc;
            }
            ctx->ovl_count++;
            return 0;
        }

        {
            char lower_opt[2048];
            bool need_reg = (ctx->ctl_fd >= 0) || (ctx->ops && ctx->ops->reg_mount_fn != NULL);

            rc = omnisu_build_overlay_lowerdir(lower_opt, sizeof(lower_opt),
                                              mod_ptrs, layers, real_target, false);
            if (rc != 0)
                return rc;
            rc = p2_ops_mount(ctx, "overlay", real_target, "overlay", MS_RDONLY, lower_opt);
            if (rc != 0)
                return rc;
            if (need_reg) {
                rc = p2_ops_reg_mount(ctx, logical, OMNISU_MNT_OVERLAY_DIR, true);
                if (rc != 0) {
                    int urc = p2_umount_checked(ctx, real_target);
                    if (urc != 0)
                        p2_record_inline_residual(ctx, real_target, logical, OMNISU_MNT_OVERLAY_DIR,
                                                  true, false, urc, 0);
                    return rc;
                }
            }
            rc = p2_record_applied_mount(ctx, real_target, logical, OMNISU_MNT_OVERLAY_DIR, need_reg);
            if (rc != 0) {
                int urc = p2_umount_checked(ctx, real_target);
                int drc = need_reg ? p2_ops_reg_mount(ctx, logical, OMNISU_MNT_OVERLAY_DIR, false) : 0;
                p2_record_inline_residual(ctx, real_target, logical, OMNISU_MNT_OVERLAY_DIR,
                                          urc != 0, need_reg && (drc != 0), urc, drc);
                return rc;
            }
            ctx->ovl_count++;
            return 0;
        }
    }

    {
        DIR *tdp = opendir(real_target);
        struct dirent *tde;

        if (!tdp)
            return -errno;

        for (;;) {
            char child_rel[320];
            char child_real[576];
            char child_logical[256];
            struct stat tst;
            int winner = -1;

            errno = 0;
            tde = readdir(tdp);
            if (!tde) {
                if (errno != 0) {
                    int err = -errno;
                    closedir(tdp);
                    return err;
                }
                break;
            }
            if (strcmp(tde->d_name, ".") == 0 || strcmp(tde->d_name, "..") == 0)
                continue;
            if (snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_no_slash, tde->d_name) >= (int)sizeof(child_rel) ||
                snprintf(child_logical, sizeof(child_logical), "/%s", child_rel) >= (int)sizeof(child_logical)) {
                closedir(tdp);
                return -ENAMETOOLONG;
            }
            rc = p2_join_sys_checked(ctx, child_logical, child_real, sizeof(child_real));
            if (rc != 0) {
                closedir(tdp);
                return rc;
            }
            rc = p2_ops_lstat(ctx, child_real, &tst);
            if (rc != 0) {
                closedir(tdp);
                return rc;
            }

            for (size_t m = 0U; m < ctx->mod_count; m++) {
                char mc[576];
                bool mc_exists = false;
                if (snprintf(mc, sizeof(mc), "%s/%s", ctx->mod_paths[m], child_rel) >= (int)sizeof(mc)) {
                    closedir(tdp);
                    return -ENAMETOOLONG;
                }
                rc = p2_ops_access_exists_checked(ctx, mc, &mc_exists);
                if (rc != 0) {
                    closedir(tdp);
                    return rc;
                }
                if (mc_exists)
                    winner = (int)m;
            }
            if (winner < 0)
                continue;

            if (S_ISDIR(tst.st_mode)) {
                rc = p2_mount_subtree_checked(ctx, child_rel);
                if (rc != 0) {
                    closedir(tdp);
                    return rc;
                }
            } else if (S_ISREG(tst.st_mode)) {
                char win_file[576];
                bool need_reg = (ctx->ctl_fd >= 0) || (ctx->ops && ctx->ops->reg_mount_fn != NULL);

                rc = omnisu_validate_mount_target(child_logical, sizeof(child_logical), OMNISU_MNT_BIND_FILE);
                if (rc != 0) {
                    closedir(tdp);
                    return rc;
                }
                if (ctx->applied_count >= OMNISU_MAX_MOUNT_ENTRIES) {
                    closedir(tdp);
                    return -ENOSPC;
                }
                if (snprintf(win_file, sizeof(win_file), "%s/%s",
                             ctx->mod_paths[winner], child_rel) >= (int)sizeof(win_file)) {
                    closedir(tdp);
                    return -ENAMETOOLONG;
                }
                rc = p2_ops_mount(ctx, win_file, child_real, NULL, MS_BIND, NULL);
                if (rc != 0) {
                    closedir(tdp);
                    return rc;
                }
                rc = p2_ops_mount(ctx, NULL, child_real, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL);
                if (rc != 0) {
                    int urc = p2_umount_checked(ctx, child_real);
                    if (urc != 0)
                        p2_record_inline_residual(ctx, child_real, child_logical, OMNISU_MNT_BIND_FILE,
                                                  true, false, urc, 0);
                    closedir(tdp);
                    return rc;
                }
                if (need_reg) {
                    rc = p2_ops_reg_mount(ctx, child_logical, OMNISU_MNT_BIND_FILE, true);
                    if (rc != 0) {
                        int urc = p2_umount_checked(ctx, child_real);
                        if (urc != 0)
                            p2_record_inline_residual(ctx, child_real, child_logical, OMNISU_MNT_BIND_FILE,
                                                      true, false, urc, 0);
                        closedir(tdp);
                        return rc;
                    }
                }
                rc = p2_record_applied_mount(ctx, child_real, child_logical, OMNISU_MNT_BIND_FILE, need_reg);
                if (rc != 0) {
                    int urc = p2_umount_checked(ctx, child_real);
                    int drc = need_reg ? p2_ops_reg_mount(ctx, child_logical, OMNISU_MNT_BIND_FILE, false) : 0;
                    p2_record_inline_residual(ctx, child_real, child_logical, OMNISU_MNT_BIND_FILE,
                                              urc != 0, need_reg && (drc != 0), urc, drc);
                    closedir(tdp);
                    return rc;
                }
                ctx->bind_count++;
            }
        }
        closedir(tdp);
    }
    return 0;
}

static inline int p2_apply_part_roots_checked(struct p2_mod_ctx *ctx)
{
    static const char *const part_roots[] = { "system", "vendor", "sys_prod", "chip_prod" };

    if (!ctx)
        return -EINVAL;

    for (size_t p = 0U; p < sizeof(part_roots) / sizeof(part_roots[0]); p++) {
        bool any_has = false;
        for (size_t m = 0U; m < ctx->mod_count; m++) {
            char sub[384];
            bool is_dir = false;
            int rc;

            if (snprintf(sub, sizeof(sub), "%s/%s", ctx->mod_paths[m], part_roots[p]) >= (int)sizeof(sub))
                return -ENAMETOOLONG;
            rc = p2_stat_dir_exists_checked(ctx, sub, &is_dir);
            if (rc != 0)
                return rc;
            if (is_dir) {
                any_has = true;
                break;
            }
        }
        if (any_has) {
            int rc = p2_mount_subtree_checked(ctx, part_roots[p]);
            if (rc != 0)
                return rc;
        }
    }
    return 0;
}

#endif /* OMNISU_PHASE2_OPS_H */

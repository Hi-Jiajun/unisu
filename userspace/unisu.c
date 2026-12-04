// SPDX-License-Identifier: Apache-2.0
/*
 * unisu.c - HarmonyOS NEXT Native Credential Broker (unisud) & Multi-Call CLI
 *
 * Subcommands:
 *   unisu daemon [--sock PATH] [--dev PATH] [--conf-dir DIR]
 *   unisu su [-c CMD] [-- ARGS...]
 *   unisu hdc-shell [--strict] [-c CMD] [-- ARGS...]
 *   unisu status [--dev PATH] [--json]
 *   unisu hdc-root {--off|--ttl SEC [--max-sessions N]|--boot [--max-sessions N]|--permanent|--apply-persist}
 *   unisu profile {set|get|del} ...
 *   unisu audit [--dev PATH]
 *   unisu id-probe
 *   unisu --selftest
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "unisu_config_io.h"
#include "unisu_core_logic.h"
#include "unisu_phase2_ops.h"

#define UNISU_DEFAULT_CTL_DEV   "/dev/unisu_ctl"
#define UNISU_DEFAULT_SOCK_PATH "/dev/unisu_sock"
#define UNISU_DEFAULT_PID_PATH  "/dev/unisu.pid"
#define UNISU_CONF_MAGIC        0x554E535543464731ULL /* "UNSUCFG1" */
#define UNISU_WIRE_MAGIC        0x554E535557495231ULL /* "UNSUWIR1" */

/* Linux capability v3 UAPI layout (ABI frozen in linux/capability.h) */
#define UNISU_LINUX_CAP_V3      0x20080522U
#ifndef PR_CAPBSET_DROP
#define PR_CAPBSET_DROP         24
#endif
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT          47
#define PR_CAP_AMBIENT_RAISE    2
#endif

/* HarmonyOS /dev/access_token_id ioctl contract */
#define HMOS_ATOKEN_IOCTL_BASE  'A'
#define HMOS_ATOKEN_SET_ID      _IOW(HMOS_ATOKEN_IOCTL_BASE, 2, uint64_t)

struct unisu_cap_hdr {
    uint32_t version;
    int      pid;
};

struct unisu_cap_data {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
};

struct unisu_persisted_hdc {
    uint64_t magic;
    uint32_t version;
    uint32_t permanent_enabled; /* 1 only when UNISU_HDC_MODE_PERMANENT is active */
    uint64_t fnv1a_tag;
};

struct unisu_wire_req {
    uint64_t magic;
    uint32_t is_hdc_daemon;
    uint32_t has_cmd;
    char     cwd[256];
    char     cmd[512];
};

struct unisu_wire_resp {
    uint64_t magic;
    int32_t  decision_errno;
    int32_t  exit_code;
};

static volatile sig_atomic_t g_daemon_stop = 0;

static void on_sigterm(int sig)
{
    (void)sig;
    g_daemon_stop = 1;
}

static const char *hdc_mode_name(uint32_t mode)
{
    switch (mode) {
    case UNISU_HDC_MODE_OFF:       return "off";
    case UNISU_HDC_MODE_TTL:       return "ttl";
    case UNISU_HDC_MODE_BOOT:      return "boot";
    case UNISU_HDC_MODE_PERMANENT: return "permanent";
    default:                       return "unknown";
    }
}

static void mkdir_parents(const char *file_path, mode_t dir_mode)
{
    char tmp[256];
    size_t len;
    size_t i;

    if (!file_path)
        return;
    len = strlen(file_path);
    if (len == 0U || len >= sizeof(tmp))
        return;
    memcpy(tmp, file_path, len + 1U);
    for (i = 1U; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, dir_mode);
            tmp[i] = '/';
        }
    }
}

static int write_atomic_file(const char *path, const void *buf, size_t len, mode_t mode)
{
    char tmp_path[280];
    int fd;
    size_t off = 0U;

    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", path, (int)getpid()) >= (int)sizeof(tmp_path))
        return -ENAMETOOLONG;

    mkdir_parents(path, 0700);
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0)
        return -errno;

    while (off < len) {
        ssize_t w = write(fd, (const uint8_t *)buf + off, len - off);
        if (w < 0) {
            int err = -errno;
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
    (void)chmod(tmp_path, mode);
    if (rename(tmp_path, path) != 0) {
        int err = -errno;
        (void)unlink(tmp_path);
        return err;
    }
    return 0;
}

static int persist_hdc_config(const char *conf_path, bool permanent_enabled)
{
    return unisu_hdc_conf_save(conf_path, NULL, permanent_enabled);
}

static int load_hdc_config(const char *conf_path, bool *out_permanent)
{
    return unisu_hdc_conf_load(conf_path, NULL, out_permanent);
}

static int persist_profile_upsert(const char *prof_conf, const struct unisu_app_profile *prof)
{
    struct unisu_app_profile *arr = calloc(UNISU_MAX_PERSIST_PROFS, sizeof(*arr));
    uint32_t count = 0U;
    bool replaced = false;
    int rc;

    if (!arr)
        return -ENOMEM;
    rc = unisu_profiles_conf_load(prof_conf, NULL, arr, UNISU_MAX_PERSIST_PROFS, &count);
    if (rc != 0)
        count = 0U; /* Recover cleanly if config did not exist or was corrupted */

    for (uint32_t i = 0U; i < count; i++) {
        if (arr[i].app_uid == prof->app_uid) {
            arr[i] = *prof;
            replaced = true;
            break;
        }
    }
    if (!replaced) {
        if (count >= UNISU_MAX_PERSIST_PROFS) {
            free(arr);
            return -ENOSPC;
        }
        arr[count++] = *prof;
    }
    rc = unisu_profiles_conf_save(prof_conf, NULL, arr, count);
    free(arr);
    return rc;
}

static int persist_profile_delete(const char *prof_conf, uint32_t app_uid)
{
    struct unisu_app_profile *arr = calloc(UNISU_MAX_PERSIST_PROFS, sizeof(*arr));
    uint32_t count = 0U;
    uint32_t out_n = 0U;
    int rc;

    if (!arr)
        return -ENOMEM;
    rc = unisu_profiles_conf_load(prof_conf, NULL, arr, UNISU_MAX_PERSIST_PROFS, &count);
    if (rc != 0) {
        free(arr);
        return 0;
    }
    for (uint32_t i = 0U; i < count; i++) {
        if (arr[i].app_uid != app_uid)
            arr[out_n++] = arr[i];
    }
    rc = unisu_profiles_conf_save(prof_conf, NULL, arr, out_n);
    free(arr);
    return rc;
}

static int apply_persisted_profiles(int ctl_fd, const char *prof_conf)
{
    struct unisu_app_profile *arr = calloc(UNISU_MAX_PERSIST_PROFS, sizeof(*arr));
    uint32_t count = 0U;
    int rc;

    if (!arr)
        return -ENOMEM;
    rc = unisu_profiles_conf_load(prof_conf, NULL, arr, UNISU_MAX_PERSIST_PROFS, &count);
    if (rc != 0) {
        free(arr);
        return rc;
    }
    for (uint32_t i = 0U; i < count; i++)
        (void)ioctl(ctl_fd, UNISU_IOC_UPSERT_PROFILE, &arr[i]);
    free(arr);
    return 0;
}

static int apply_4d_profile_in_child(const struct unisu_app_profile *prof)
{
    struct unisu_cap_hdr hdr;
    struct unisu_cap_data data[2];
    gid_t gids[UNISU_MAX_GROUPS];
    uint64_t caps = prof->capabilities;
    uint32_t i;

    /* Dimension 1: Mount namespace isolation + automatic Systemless module MNT_DETACH */
    if ((prof->flags & UNISU_PROF_FLAG_UNMOUNT_MODULES) != 0U) {
        if (unshare(CLONE_NEWNS) == 0) {
            (void)mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
            (void)unisu_detach_registered_mounts(UNISU_DEFAULT_CTL_DEV);
        }
    } else if ((prof->flags & UNISU_PROF_FLAG_GLOBAL_MNT_NS) != 0U) {
        int ns_fd = open("/proc/1/ns/mnt", O_RDONLY | O_CLOEXEC);
        if (ns_fd >= 0) {
            (void)setns(ns_fd, CLONE_NEWNS);
            close(ns_fd);
        }
    }

    /* Dimension 2: HarmonyOS AccessToken synchronization (best-effort when present) */
    if (prof->token_mode != UNISU_TOKEN_KEEP_CALLER) {
        int at_fd = open("/dev/access_token_id", O_RDWR | O_CLOEXEC);
        if (at_fd >= 0) {
            uint64_t tok = prof->custom_access_token_id;
            if (prof->token_mode == UNISU_TOKEN_BIND_SYSTEM_CORE && tok == 0ULL) {
                int p1_at = open("/proc/1/access_token_id", O_RDONLY | O_CLOEXEC);
                if (p1_at >= 0)
                    close(p1_at);
            }
            if (tok != 0ULL)
                (void)ioctl(at_fd, HMOS_ATOKEN_SET_ID, &tok);
            close(at_fd);
        }
    }

    /* Dimension 3: SELinux exec domain label (best-effort when policy allows transition) */
    if (prof->selinux_domain[0] != '\0') {
        int attr_fd = open("/proc/self/attr/exec", O_WRONLY | O_CLOEXEC);
        if (attr_fd >= 0) {
            ssize_t ig = write(attr_fd, prof->selinux_domain, strlen(prof->selinux_domain));
            (void)ig;
            close(attr_fd);
        }
    }

    /* Dimension 4: Linux GID, Supplemental Groups, Capabilities, and UID */
    for (i = 0U; i < prof->ngroups && i < UNISU_MAX_GROUPS; i++)
        gids[i] = (gid_t)prof->groups[i];
    if (setgroups(prof->ngroups, prof->ngroups > 0U ? gids : NULL) != 0)
        return -errno;

    if (setresgid((gid_t)prof->target_gid, (gid_t)prof->target_gid, (gid_t)prof->target_gid) != 0)
        return -errno;

    /* Drop capability bounding set bits outside profile mask */
    for (i = 0U; i < 64U; i++) {
        if (((caps >> i) & 1ULL) == 0ULL) {
            if (prctl(PR_CAPBSET_DROP, (unsigned long)i, 0UL, 0UL, 0UL) != 0 && errno == EINVAL)
                break;
        }
    }

    if (prof->target_uid != 0U && caps != 0ULL)
        (void)prctl(PR_SET_KEEPCAPS, 1UL, 0UL, 0UL, 0UL);

    if (setresuid((uid_t)prof->target_uid, (uid_t)prof->target_uid, (uid_t)prof->target_uid) != 0)
        return -errno;

    memset(&hdr, 0, sizeof(hdr));
    memset(data, 0, sizeof(data));
    hdr.version = UNISU_LINUX_CAP_V3;
    hdr.pid = 0;
    data[0].effective   = (uint32_t)(caps & 0xFFFFFFFFULL);
    data[0].permitted   = (uint32_t)(caps & 0xFFFFFFFFULL);
    data[0].inheritable = (uint32_t)(caps & 0xFFFFFFFFULL);
    data[1].effective   = (uint32_t)((caps >> 32) & 0xFFFFFFFFULL);
    data[1].permitted   = (uint32_t)((caps >> 32) & 0xFFFFFFFFULL);
    data[1].inheritable = (uint32_t)((caps >> 32) & 0xFFFFFFFFULL);
    if (syscall(SYS_capset, &hdr, data) != 0)
        return -errno;

    for (i = 0U; i < 64U; i++) {
        if (((caps >> i) & 1ULL) != 0ULL)
            (void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, (unsigned long)i, 0UL, 0UL);
    }
    return 0;
}

static int send_req_with_stdio(int sock_fd, const struct unisu_wire_req *req)
{
    struct msghdr msg;
    struct iovec iov;
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int) * 3)];
    } cmsg_u;
    struct cmsghdr *cmsg;
    int fds[3] = { STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO };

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
    cmsg->cmsg_len = CMSG_LEN(sizeof(fds));
    memcpy(CMSG_DATA(cmsg), fds, sizeof(fds));

    if (sendmsg(sock_fd, &msg, MSG_NOSIGNAL) != (ssize_t)sizeof(*req))
        return -errno;
    return 0;
}

static int recv_req_with_stdio(int client_fd, struct unisu_wire_req *out_req, int out_fds[3])
{
    struct msghdr msg;
    struct iovec iov;
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int) * 3)];
    } cmsg_u;
    struct cmsghdr *cmsg;
    ssize_t n;

    out_fds[0] = -1;
    out_fds[1] = -1;
    out_fds[2] = -1;
    memset(&msg, 0, sizeof(msg));
    memset(&cmsg_u, 0, sizeof(cmsg_u));
    iov.iov_base = out_req;
    iov.iov_len = sizeof(*out_req);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    n = recvmsg(client_fd, &msg, MSG_CMSG_CLOEXEC);
    if (n != (ssize_t)sizeof(*out_req))
        return -EIO;
    if (out_req->magic != UNISU_WIRE_MAGIC)
        return -EBADMSG;

    cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len < CMSG_LEN(sizeof(int) * 3))
        return -EINVAL;

    memcpy(out_fds, CMSG_DATA(cmsg), sizeof(int) * 3);
    return 0;
}

static void handle_broker_client(int ctl_fd, int client_fd)
{
    struct ucred peer;
    socklen_t peer_len = sizeof(peer);
    struct unisu_wire_req wreq;
    struct unisu_wire_resp wresp;
    struct unisu_eval_req eval;
    int stdio_fds[3] = { -1, -1, -1 };
    int rc;

    memset(&wresp, 0, sizeof(wresp));
    wresp.magic = UNISU_WIRE_MAGIC;

    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_len) != 0) {
        wresp.decision_errno = -EACCES;
        wresp.exit_code = 13;
        (void)send(client_fd, &wresp, sizeof(wresp), MSG_NOSIGNAL);
        return;
    }

    rc = recv_req_with_stdio(client_fd, &wreq, stdio_fds);
    if (rc != 0) {
        wresp.decision_errno = rc;
        wresp.exit_code = 1;
        (void)send(client_fd, &wresp, sizeof(wresp), MSG_NOSIGNAL);
        return;
    }

    memset(&eval, 0, sizeof(eval));
    eval.caller_pid = (uint32_t)peer.pid;
    eval.caller_uid = (uint32_t)peer.uid;
    eval.is_hdc_daemon = wreq.is_hdc_daemon ? 1U : 0U;

    if (ioctl(ctl_fd, UNISU_IOC_EVAL_SESSION, &eval) != 0) {
        wresp.decision_errno = -errno;
        wresp.exit_code = 13;
    } else if (eval.decision_errno != 0) {
        wresp.decision_errno = eval.decision_errno;
        wresp.exit_code = 13;
    } else {
        pid_t pid = fork();
        if (pid < 0) {
            wresp.decision_errno = -errno;
            wresp.exit_code = 1;
        } else if (pid == 0) {
            const char *sh_bin = "/bin/sh";
            if (access(sh_bin, X_OK) != 0 && access("/system/bin/sh", X_OK) == 0)
                sh_bin = "/system/bin/sh";

            (void)setpgid(0, 0);
            close(client_fd);
            close(ctl_fd);
            (void)dup2(stdio_fds[0], STDIN_FILENO);
            (void)dup2(stdio_fds[1], STDOUT_FILENO);
            (void)dup2(stdio_fds[2], STDERR_FILENO);
            if (stdio_fds[0] > 2) close(stdio_fds[0]);
            if (stdio_fds[1] > 2) close(stdio_fds[1]);
            if (stdio_fds[2] > 2) close(stdio_fds[2]);

            if (wreq.cwd[0] == '/')
                (void)chdir(wreq.cwd);

            if (apply_4d_profile_in_child(&eval.resolved_profile) != 0)
                _exit(126);

            if (wreq.has_cmd) {
                /* Support direct binary execution when cmd has no shell metacharacters/spaces,
                 * plus standard /bin/sh -c when available. */
                if (access(sh_bin, X_OK) == 0) {
                    char *const argv_sh[] = { (char *)sh_bin, (char *)"-c", wreq.cmd, NULL };
                    execv(sh_bin, argv_sh);
                }
                {
                    char *argv_direct[16];
                    size_t idx = 0U;
                    char *save = NULL;
                    char *tok = strtok_r(wreq.cmd, " \t", &save);
                    while (tok && idx < 15U) {
                        argv_direct[idx++] = tok;
                        tok = strtok_r(NULL, " \t", &save);
                    }
                    argv_direct[idx] = NULL;
                    if (idx > 0U)
                        execv(argv_direct[0], argv_direct);
                }
            } else {
                char *const argv_sh[] = { (char *)sh_bin, NULL };
                execv(sh_bin, argv_sh);
            }
            _exit(127);
        } else {
            int wstatus = 0;
            bool reaped = false;
            bool killed_on_hup = false;

            while (!reaped) {
                pid_t wr = waitpid(pid, &wstatus, WNOHANG);
                if (wr == pid) {
                    reaped = true;
                    break;
                }
                if (wr < 0) {
                    wresp.decision_errno = -ECHILD;
                    wresp.exit_code = 1;
                    reaped = true;
                    break;
                }
                {
                    struct pollfd pfd = { .fd = client_fd, .events = POLLERR | POLLHUP };
                    int pr = poll(&pfd, 1, 20);
                    if (pr > 0 && (pfd.revents & (POLLHUP | POLLERR)) && !killed_on_hup) {
                        /* Client terminated (e.g., Ctrl+C): terminate child process group cleanly */
                        (void)kill(-pid, SIGHUP);
                        (void)kill(-pid, SIGTERM);
                        killed_on_hup = true;
                    }
                }
            }
            if (wresp.decision_errno == 0) {
                if (WIFEXITED(wstatus))
                    wresp.exit_code = WEXITSTATUS(wstatus);
                else if (WIFSIGNALED(wstatus))
                    wresp.exit_code = 128 + WTERMSIG(wstatus);
            }
        }
    }

    if (stdio_fds[0] >= 0) close(stdio_fds[0]);
    if (stdio_fds[1] >= 0) close(stdio_fds[1]);
    if (stdio_fds[2] >= 0) close(stdio_fds[2]);
    (void)send(client_fd, &wresp, sizeof(wresp), MSG_NOSIGNAL);
}

static int cmd_daemon(int argc, char **argv)
{
    const char *ctl_path = UNISU_DEFAULT_CTL_DEV;
    const char *sock_path = UNISU_DEFAULT_SOCK_PATH;
    const char *pid_path = UNISU_DEFAULT_PID_PATH;
    const char *hdc_conf = UNISU_DEFAULT_HDC_CONF;
    const char *prof_conf = UNISU_DEFAULT_PROF_CONF;
    bool background = false;
    bool perm_hdc = false;
    struct sockaddr_un addr;
    struct sigaction sa;
    int ctl_fd;
    int srv_fd;
    int i;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc)
            ctl_path = argv[++i];
        else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc)
            sock_path = argv[++i];
        else if (strcmp(argv[i], "--pidfile") == 0 && i + 1 < argc)
            pid_path = argv[++i];
        else if (strcmp(argv[i], "--hdc-conf") == 0 && i + 1 < argc)
            hdc_conf = argv[++i];
        else if (strcmp(argv[i], "--prof-conf") == 0 && i + 1 < argc)
            prof_conf = argv[++i];
        else if (strcmp(argv[i], "--background") == 0)
            background = true;
    }

    mkdir_parents(hdc_conf, 0700);
    (void)mkdir(UNISU_DEFAULT_MODULES_DIR, 0755);

    ctl_fd = open(ctl_path, O_RDWR | O_CLOEXEC);
    if (ctl_fd < 0) {
        fprintf(stderr, "unisud: open %s failed: %s\n", ctl_path, strerror(errno));
        return 1;
    }

    /* Restore HMAC-SHA256 verified persisted App Profiles & Permanent HDC mode */
    (void)apply_persisted_profiles(ctl_fd, prof_conf);
    if (load_hdc_config(hdc_conf, &perm_hdc) == 0 && perm_hdc) {
        struct unisu_hdc_mode_req hreq = {
            .mode = UNISU_HDC_MODE_PERMANENT,
            .ttl_seconds = 0U,
            .max_sessions = 0U,
            .persist_flag = 1U,
        };
        (void)ioctl(ctl_fd, UNISU_IOC_SET_HDC_MODE, &hreq);
    }

    srv_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (srv_fd < 0) {
        close(ctl_fd);
        return 1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1U);
    (void)unlink(sock_path);
    if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "unisud: bind %s failed: %s\n", sock_path, strerror(errno));
        close(srv_fd);
        close(ctl_fd);
        return 1;
    }
    (void)chmod(sock_path, 0666);
    if (listen(srv_fd, 16) != 0) {
        close(srv_fd);
        close(ctl_fd);
        return 1;
    }

    if (background) {
        pid_t bg = fork();
        if (bg < 0) {
            close(srv_fd);
            close(ctl_fd);
            return 1;
        }
        if (bg > 0) {
            char pbuf[32];
            int plen = snprintf(pbuf, sizeof(pbuf), "%d\n", (int)bg);
            if (plen > 0)
                (void)write_atomic_file(pid_path, pbuf, (size_t)plen, 0600);
            close(srv_fd);
            close(ctl_fd);
            return 0;
        }
        (void)setsid();
        {
            int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
            if (devnull >= 0) {
                (void)dup2(devnull, STDIN_FILENO);
                (void)dup2(devnull, STDOUT_FILENO);
                (void)dup2(devnull, STDERR_FILENO);
                if (devnull > 2)
                    close(devnull);
            } else {
                close(STDIN_FILENO);
                close(STDOUT_FILENO);
                close(STDERR_FILENO);
            }
        }
    } else {
        char pbuf[32];
        int plen = snprintf(pbuf, sizeof(pbuf), "%d\n", (int)getpid());
        if (plen > 0)
            (void)write_atomic_file(pid_path, pbuf, (size_t)plen, 0600);
    }

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigterm;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* No SA_RESTART so accept4 wakes immediately on SIGTERM */
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    while (!g_daemon_stop) {
        int cfd;
        pid_t worker;

        while (waitpid(-1, NULL, WNOHANG) > 0) { }
        cfd = accept4(srv_fd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        worker = fork();
        if (worker == 0) {
            close(srv_fd);
            handle_broker_client(ctl_fd, cfd);
            close(cfd);
            close(ctl_fd);
            _exit(0);
        }
        close(cfd);
        if (worker < 0)
            continue;
    }

    while (waitpid(-1, NULL, WNOHANG) > 0) { }

    close(srv_fd);
    (void)unlink(sock_path);
    (void)unlink(pid_path);
    close(ctl_fd);
    return 0;
}

static int cmd_client_session(int argc, char **argv, bool is_hdc_daemon, int start_idx)
{
    const char *sock_path = getenv("UNISU_SOCK_PATH");
    bool strict_hdc = false;
    struct unisu_wire_req req;
    struct unisu_wire_resp resp;
    struct sockaddr_un addr;
    int sfd;
    int i;

    if (!sock_path || sock_path[0] == '\0')
        sock_path = UNISU_DEFAULT_SOCK_PATH;

    memset(&req, 0, sizeof(req));
    req.magic = UNISU_WIRE_MAGIC;
    req.is_hdc_daemon = is_hdc_daemon ? 1U : 0U;
    if (!getcwd(req.cwd, sizeof(req.cwd)))
        strcpy(req.cwd, "/");

    for (i = start_idx; i < argc; i++) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--strict") == 0) {
            strict_hdc = true;
        } else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            req.has_cmd = 1U;
            snprintf(req.cmd, sizeof(req.cmd), "%s", argv[++i]);
        }
    }

    sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sfd < 0)
        return 1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1U);

    if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sfd);
        if (is_hdc_daemon && !strict_hdc)
            goto fallback_unpriv_shell;
        fprintf(stderr, "unisu: broker unavailable (%s)\n", sock_path);
        return 13;
    }

    if (send_req_with_stdio(sfd, &req) != 0 ||
        recv(sfd, &resp, sizeof(resp), 0) != (ssize_t)sizeof(resp) ||
        resp.magic != UNISU_WIRE_MAGIC) {
        close(sfd);
        return 1;
    }
    close(sfd);

    if (resp.decision_errno != 0) {
        if (is_hdc_daemon && !strict_hdc)
            goto fallback_unpriv_shell;
        fprintf(stderr, "unisu: permission denied (errno=%d)\n", -resp.decision_errno);
        return 13;
    }
    return resp.exit_code;

fallback_unpriv_shell:
    {
        const char *sh_bin = access("/bin/sh", X_OK) == 0 ? "/bin/sh" : "/system/bin/sh";
        if (req.has_cmd) {
            char *const sh_argv[] = { (char *)sh_bin, (char *)"-c", req.cmd, NULL };
            execv(sh_bin, sh_argv);
        } else {
            char *const sh_argv[] = { (char *)sh_bin, NULL };
            execv(sh_bin, sh_argv);
        }
        return 127;
    }
}

static int cmd_status(int argc, char **argv)
{
    const char *ctl_path = UNISU_DEFAULT_CTL_DEV;
    bool as_json = false;
    struct unisu_info_resp info;
    int fd;
    int i;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc)
            ctl_path = argv[++i];
        else if (strcmp(argv[i], "--json") == 0)
            as_json = true;
    }
    fd = open(ctl_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "unisu status: open %s failed: %s\n", ctl_path, strerror(errno));
        return 1;
    }
    if (ioctl(fd, UNISU_IOC_GET_INFO, &info) != 0) {
        fprintf(stderr, "unisu status: ioctl failed: %s\n", strerror(errno));
        close(fd);
        return 1;
    }
    close(fd);

    if (as_json) {
        printf("{\"abi_version\":%u,\"active_profiles\":%u,\"hdc_mode\":\"%s\","
               "\"hdc_remaining_sessions\":%u,\"hdc_remaining_ms\":%" PRIu64 ","
               "\"manager_uid\":%u,\"safe_mode\":%u,\"audit_count\":%u,\"su_bin_path\":\"%s\"}\n",
               info.abi_version, info.active_profile_count, hdc_mode_name(info.hdc_mode),
               info.hdc_remaining_sessions, (uint64_t)info.hdc_remaining_ms,
               info.manager_uid, info.safe_mode_active, info.audit_entry_count,
               info.su_bin_path);
    } else {
        printf("abi_version=%u profiles=%u hdc_mode=%s hdc_rem_sessions=%u hdc_rem_ms=%" PRIu64
               " manager_uid=%u safe_mode=%u audit_count=%u bin=%s\n",
               info.abi_version, info.active_profile_count, hdc_mode_name(info.hdc_mode),
               info.hdc_remaining_sessions, (uint64_t)info.hdc_remaining_ms,
               info.manager_uid, info.safe_mode_active, info.audit_entry_count,
               info.su_bin_path);
    }
    return 0;
}

static int cmd_hdc_root(int argc, char **argv)
{
    const char *ctl_path = UNISU_DEFAULT_CTL_DEV;
    const char *conf_path = UNISU_DEFAULT_HDC_CONF;
    struct unisu_hdc_mode_req req;
    bool apply_persist = false;
    bool mode_chosen = false;
    int fd;
    int i;

    memset(&req, 0, sizeof(req));
    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            ctl_path = argv[++i];
        } else if (strcmp(argv[i], "--conf") == 0 && i + 1 < argc) {
            conf_path = argv[++i];
        } else if (strcmp(argv[i], "--off") == 0) {
            req.mode = UNISU_HDC_MODE_OFF;
            mode_chosen = true;
        } else if (strcmp(argv[i], "--ttl") == 0 && i + 1 < argc) {
            req.mode = UNISU_HDC_MODE_TTL;
            req.ttl_seconds = (uint32_t)strtoul(argv[++i], NULL, 10);
            mode_chosen = true;
        } else if (strcmp(argv[i], "--boot") == 0) {
            req.mode = UNISU_HDC_MODE_BOOT;
            mode_chosen = true;
        } else if (strcmp(argv[i], "--permanent") == 0) {
            req.mode = UNISU_HDC_MODE_PERMANENT;
            req.persist_flag = 1U;
            mode_chosen = true;
        } else if (strcmp(argv[i], "--max-sessions") == 0 && i + 1 < argc) {
            req.max_sessions = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--apply-persist") == 0) {
            apply_persist = true;
        }
    }

    fd = open(ctl_path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "unisu hdc-root: open %s failed: %s\n", ctl_path, strerror(errno));
        return 1;
    }

    if (apply_persist) {
        bool perm = false;
        int lrc = load_hdc_config(conf_path, &perm);
        if (lrc != 0) {
            fprintf(stderr, "unisu hdc-root: corrupt config (%d), keeping OFF\n", -lrc);
            close(fd);
            return 1;
        }
        if (perm) {
            req.mode = UNISU_HDC_MODE_PERMANENT;
            req.persist_flag = 1U;
            if (ioctl(fd, UNISU_IOC_SET_HDC_MODE, &req) != 0) {
                close(fd);
                return 1;
            }
        }
        close(fd);
        return 0;
    }

    if (!mode_chosen) {
        close(fd);
        fprintf(stderr, "unisu hdc-root: specify --off, --ttl <sec>, --boot, or --permanent\n");
        return 2;
    }

    if (ioctl(fd, UNISU_IOC_SET_HDC_MODE, &req) != 0) {
        fprintf(stderr, "unisu hdc-root: ioctl failed: %s\n", strerror(errno));
        close(fd);
        return 1;
    }
    close(fd);

    /* Update persisted state so --permanent survives reboot while --off/--ttl/--boot clear it */
    if (persist_hdc_config(conf_path, req.mode == UNISU_HDC_MODE_PERMANENT) != 0) {
        fprintf(stderr, "unisu hdc-root: warning: failed to update %s\n", conf_path);
        return 1;
    }
    return 0;
}

static int cmd_profile(int argc, char **argv)
{
    const char *ctl_path = UNISU_DEFAULT_CTL_DEV;
    const char *prof_conf = UNISU_DEFAULT_PROF_CONF;
    const char *op;
    struct unisu_app_profile prof;
    bool set_mgr = false;
    bool uid_given = false;
    int fd;
    int i;

    if (argc < 3)
        return 2;
    op = argv[2];

    memset(&prof, 0, sizeof(prof));
    prof.version = UNISU_ABI_VERSION;
    prof.flags = UNISU_PROF_FLAG_ALLOW_SU | UNISU_PROF_FLAG_GLOBAL_MNT_NS;
    prof.target_uid = 0U;
    prof.target_gid = 0U;
    prof.capabilities = UNISU_CAP_FULL_SET;
    prof.token_mode = UNISU_TOKEN_BIND_SYSTEM_CORE;
    snprintf(prof.bundle_name, sizeof(prof.bundle_name), "%s", "com.uniohos.custom");
    snprintf(prof.selinux_domain, sizeof(prof.selinux_domain), "%s", UNISU_DEFAULT_ROOT_DOMAIN);

    for (i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            ctl_path = argv[++i];
        } else if (strcmp(argv[i], "--prof-conf") == 0 && i + 1 < argc) {
            prof_conf = argv[++i];
        } else if (strcmp(argv[i], "--uid") == 0 && i + 1 < argc) {
            prof.app_uid = (uint32_t)strtoul(argv[++i], NULL, 10);
            uid_given = true;
        } else if (strcmp(argv[i], "--target-uid") == 0 && i + 1 < argc) {
            prof.target_uid = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--target-gid") == 0 && i + 1 < argc) {
            prof.target_gid = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--caps") == 0 && i + 1 < argc) {
            prof.capabilities = strtoull(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--bundle") == 0 && i + 1 < argc) {
            snprintf(prof.bundle_name, sizeof(prof.bundle_name), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc) {
            snprintf(prof.selinux_domain, sizeof(prof.selinux_domain), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--allow-su") == 0 && i + 1 < argc) {
            if (atoi(argv[++i]) == 0)
                prof.flags &= ~UNISU_PROF_FLAG_ALLOW_SU;
            else
                prof.flags |= UNISU_PROF_FLAG_ALLOW_SU;
        } else if (strcmp(argv[i], "--unmount") == 0 && i + 1 < argc) {
            if (atoi(argv[++i]) != 0) {
                prof.flags |= UNISU_PROF_FLAG_UNMOUNT_MODULES;
                prof.flags &= ~UNISU_PROF_FLAG_GLOBAL_MNT_NS;
            }
        } else if (strcmp(argv[i], "--manager") == 0) {
            set_mgr = true;
        }
    }

    if (strcmp(op, "apply-persist") == 0) {
        int rc;
        fd = open(ctl_path, O_RDWR | O_CLOEXEC);
        if (fd < 0)
            return 1;
        rc = apply_persisted_profiles(fd, prof_conf);
        close(fd);
        return (rc == 0) ? 0 : 1;
    }

    if (!uid_given)
        return 2;

    fd = open(ctl_path, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return 1;

    if (strcmp(op, "set") == 0) {
        unsigned long ic = set_mgr ? UNISU_IOC_SET_MANAGER : UNISU_IOC_UPSERT_PROFILE;
        if (ioctl(fd, ic, &prof) != 0) {
            close(fd);
            return 1;
        }
        (void)persist_profile_upsert(prof_conf, &prof);
    } else if (strcmp(op, "del") == 0) {
        if (ioctl(fd, UNISU_IOC_DELETE_PROFILE, &prof.app_uid) != 0) {
            close(fd);
            return 1;
        }
        (void)persist_profile_delete(prof_conf, prof.app_uid);
    } else if (strcmp(op, "get") == 0) {
        if (ioctl(fd, UNISU_IOC_GET_PROFILE, &prof) != 0) {
            close(fd);
            return 1;
        }
        printf("uid=%u target_uid=%u target_gid=%u flags=0x%x caps=0x%" PRIx64 " bundle=%s domain=%s\n",
               prof.app_uid, prof.target_uid, prof.target_gid, prof.flags,
               (uint64_t)prof.capabilities, prof.bundle_name, prof.selinux_domain);
    } else {
        close(fd);
        return 2;
    }

    close(fd);
    return 0;
}

static int cmd_audit(int argc, char **argv)
{
    const char *ctl_path = UNISU_DEFAULT_CTL_DEV;
    struct unisu_audit_record rec;
    int fd;
    int i;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc)
            ctl_path = argv[++i];
    }
    fd = open(ctl_path, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return 1;
    while (ioctl(fd, UNISU_IOC_POP_AUDIT, &rec) == 0) {
        printf("ts_ns=%" PRIu64 " pid=%u uid=%u->%u rc=%d comm=%s detail=%s\n",
               (uint64_t)rec.boottime_ns, rec.caller_pid, rec.caller_uid,
               rec.target_uid, rec.result_errno, rec.comm, rec.detail);
    }
    close(fd);
    return 0;
}

static int cmd_id_probe(void)
{
    char status_buf[4096];
    char mnt_link[128] = "unknown";
    uint64_t cap_eff = 0ULL;
    uint64_t cap_prm = 0ULL;
    ssize_t n;
    int fd;

    n = readlink("/proc/self/ns/mnt", mnt_link, sizeof(mnt_link) - 1U);
    if (n > 0)
        mnt_link[n] = '\0';

    fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t r = read(fd, status_buf, sizeof(status_buf) - 1U);
        close(fd);
        if (r > 0) {
            char *p;
            status_buf[r] = '\0';
            p = strstr(status_buf, "CapEff:\t");
            if (p)
                cap_eff = strtoull(p + 8, NULL, 16);
            p = strstr(status_buf, "CapPrm:\t");
            if (p)
                cap_prm = strtoull(p + 8, NULL, 16);
        }
    }

    printf("UNISU_ID_PROBE uid=%u euid=%u gid=%u egid=%u cap_eff=0x%016" PRIx64
           " cap_prm=0x%016" PRIx64 " mnt_ns=%s\n",
           (unsigned)getuid(), (unsigned)geteuid(),
           (unsigned)getgid(), (unsigned)getegid(),
           cap_eff, cap_prm, mnt_link);
    fflush(stdout);
    return 0;
}

static int cmd_file_probe(int argc, char **argv)
{
    for (int i = 2; i < argc; i++) {
        char buf[128] = { 0 };
        int fd = open(argv[i], O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            printf("PROBE path=%s exists=0\n", argv[i]);
        } else {
            ssize_t r = read(fd, buf, sizeof(buf) - 1U);
            close(fd);
            if (r > 0) {
                for (ssize_t k = 0; k < r; k++) {
                    if (buf[k] == '\n' || buf[k] == '\r')
                        buf[k] = ' ';
                }
                buf[r] = '\0';
            }
            printf("PROBE path=%s exists=1 data=%s\n", argv[i], buf);
        }
    }
    fflush(stdout);
    return 0;
}

static int cmd_selftest(void)
{
    struct unisu_app_profile p;
    struct unisu_hdc_state st;
    struct unisu_hdc_mode_req r = { .mode = UNISU_HDC_MODE_PERMANENT };

    memset(&p, 0, sizeof(p));
    p.version = UNISU_ABI_VERSION;
    p.flags = UNISU_PROF_FLAG_ALLOW_SU;
    strcpy(p.bundle_name, "com.uniohos.selftest");
    strcpy(p.selinux_domain, UNISU_DEFAULT_ROOT_DOMAIN);
    if (unisu_validate_profile(&p) != 0)
        return 1;
    memset(&st, 0, sizeof(st));
    if (unisu_hdc_apply_req_locked(&st, &r, 100ULL) != 0)
        return 1;
    if (!unisu_hdc_try_consume_locked(&st, 200ULL))
        return 1;
    printf("UNISU_CLI_SELFTEST=PASS abi=%u\n", UNISU_ABI_VERSION);
    return 0;
}

int main(int argc, char **argv)
{
    const char *prog = (argc > 0 && argv[0]) ? argv[0] : "unisu";
    const char *base = strrchr(prog, '/');

    base = base ? (base + 1) : prog;
    if (strcmp(base, "su") == 0)
        return cmd_client_session(argc, argv, false, 1);

    if (argc < 2) {
        fprintf(stderr, "Usage: unisu {daemon|su|hdc-shell|status|hdc-root|profile|audit|"
                        "resetprop|post-fs-data|boot-completed|mounts|kpm|--selftest}\n");
        return 2;
    }

    if (strcmp(argv[1], "--selftest") == 0)
        return cmd_selftest();
    if (strcmp(argv[1], "daemon") == 0)
        return cmd_daemon(argc, argv);
    if (strcmp(argv[1], "su") == 0)
        return cmd_client_session(argc, argv, false, 2);
    if (strcmp(argv[1], "hdc-shell") == 0)
        return cmd_client_session(argc, argv, true, 2);
    if (strcmp(argv[1], "status") == 0)
        return cmd_status(argc, argv);
    if (strcmp(argv[1], "hdc-root") == 0)
        return cmd_hdc_root(argc, argv);
    if (strcmp(argv[1], "profile") == 0)
        return cmd_profile(argc, argv);
    if (strcmp(argv[1], "audit") == 0)
        return cmd_audit(argc, argv);
    if (strcmp(argv[1], "resetprop") == 0)
        return unisu_cmd_resetprop(argc, argv);
    if (strcmp(argv[1], "post-fs-data") == 0)
        return unisu_cmd_post_fs_data(argc, argv);
    if (strcmp(argv[1], "boot-completed") == 0)
        return unisu_cmd_boot_completed(argc, argv);
    if (strcmp(argv[1], "mounts") == 0)
        return unisu_cmd_mounts(argc, argv);
    if (strcmp(argv[1], "kpm") == 0)
        return unisu_cmd_kpm(argc, argv);
    if (strcmp(argv[1], "id-probe") == 0)
        return cmd_id_probe();
    if (strcmp(argv[1], "file-probe") == 0)
        return cmd_file_probe(argc, argv);

    fprintf(stderr, "unisu: unknown command '%s'\n", argv[1]);
    return 2;
}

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
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "unisu_config_io.h"
#include "unisu_core_logic.h"
#include "unisu_ctl_client.h"
#include "unisu_hap_cms.h"
#include "unisu_phase2_ops.h"
#include "unisu_stage_erofs.h"

#define UNISU_DEFAULT_CTL_DEV   "/dev/unisu_ctl"
#define UNISU_DEFAULT_SOCK_PATH "/dev/unix/socket/unisu_sock"
#define UNISU_DEFAULT_PID_PATH  "/data/uniohos/unisu/unisu.pid"
#define UNISU_CONF_MAGIC        0x554E535543464731ULL /* "UNSUCFG1" */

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
            struct stat st;
            tmp[i] = '\0';
            if (stat(tmp, &st) != 0)
                (void)mkdir(tmp, dir_mode);
            tmp[i] = '/';
        }
    }
}

static int write_atomic_file(const char *path, const void *buf, size_t len, mode_t mode)
{
    return unisu_cfg_write_atomic(path, buf, len, mode);
}

static int persist_hdc_config(const char *conf_path, bool permanent_enabled)
{
    return unisu_hdc_conf_save(conf_path, NULL, permanent_enabled);
}

static int load_hdc_config(const char *conf_path, bool *out_permanent)
{
    return unisu_hdc_conf_load(conf_path, NULL, out_permanent);
}

static int cli_prof_get_kernel(uint32_t app_uid, struct unisu_app_profile *out_prof, void *udata)
{
    int fd = *(const int *)udata;
    struct unisu_app_profile req;

    memset(&req, 0, sizeof(req));
    req.app_uid = app_uid;
    if (ioctl(fd, UNISU_IOC_GET_PROFILE, &req) != 0)
        return -errno;
    if (out_prof)
        *out_prof = req;
    return 0;
}

static int cli_prof_get_manager_uid(uint32_t *out_mgr_uid, void *udata)
{
    int fd = *(const int *)udata;
    struct unisu_info_resp info;

    memset(&info, 0, sizeof(info));
    if (ioctl(fd, UNISU_IOC_GET_INFO, &info) != 0)
        return -errno;
    if (out_mgr_uid)
        *out_mgr_uid = info.manager_uid;
    return 0;
}

static int cli_prof_upsert_kernel(const struct unisu_app_profile *prof, bool is_manager, void *udata)
{
    int fd = *(const int *)udata;
    struct unisu_app_profile copy = *prof;
    unsigned long ic = is_manager ? UNISU_IOC_SET_MANAGER : UNISU_IOC_UPSERT_PROFILE;

    if (ioctl(fd, ic, &copy) != 0)
        return -errno;
    return 0;
}

static int cli_prof_delete_kernel(uint32_t app_uid, void *udata)
{
    int fd = *(const int *)udata;
    uint32_t uid_arg = app_uid;

    if (ioctl(fd, UNISU_IOC_DELETE_PROFILE, &uid_arg) != 0)
        return -errno;
    return 0;
}

static const char *prof_tx_sync_name(enum unisu_profile_tx_sync_state st)
{
    switch (st) {
    case UNISU_PROF_TX_SYNCED:      return "synced";
    case UNISU_PROF_TX_ROLLED_BACK: return "rolled_back";
    case UNISU_PROF_TX_DESYNCED:    return "desynced";
    default:                        return "unknown";
    }
}

static int apply_persisted_profiles(int ctl_fd, const char *prof_conf)
{
    struct unisu_profile_tx_ops tx_ops = {
        .get_kernel_fn = NULL,
        .get_manager_uid_fn = NULL,
        .upsert_kernel_fn = cli_prof_upsert_kernel,
        .delete_kernel_fn = NULL,
        .save_conf_fn = NULL,
        .udata = &ctl_fd,
    };
    struct unisu_profile_restore_result rres;
    int rc = unisu_profile_tx_restore(prof_conf, NULL, &tx_ops, &rres);

    if (rc != 0) {
        if (rres.failed_during_replay) {
            fprintf(stderr, "unisu: failed to restore profile uid=%u: %s\n",
                    rres.failed_uid, strerror(-rc));
        } else if (!rres.lock_acquired) {
            fprintf(stderr, "unisu: failed to lock profile config (%s): %s\n",
                    prof_conf, strerror(-rc));
        }
    }
    return rc;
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
    int fds[3] = { STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO };
    return unisu_wire_send_req_with_fds(sock_fd, req, fds);
}

static int recv_req_with_stdio(int client_fd, struct unisu_wire_req *out_req, int out_fds[3])
{
    return unisu_wire_recv_req_with_fds(client_fd, out_req, out_fds);
}

static void handle_broker_client(const char *ctl_path, int client_fd)
{
    struct ucred peer;
    socklen_t peer_len = sizeof(peer);
    struct unisu_wire_req wreq;
    struct unisu_wire_resp wresp;
    struct unisu_eval_req eval;
    int stdio_fds[3] = { -1, -1, -1 };
    int ctl_fd;
    int rc;

    memset(&wresp, 0, sizeof(wresp));
    wresp.magic = UNISU_WIRE_MAGIC;

    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_len) != 0) {
        wresp.decision_errno = -EACCES;
        wresp.exit_code = 13;
        (void)unisu_wire_send_all(client_fd, &wresp, sizeof(wresp));
        return;
    }

    rc = recv_req_with_stdio(client_fd, &wreq, stdio_fds);
    if (rc != 0) {
        wresp.decision_errno = rc;
        wresp.exit_code = 1;
        (void)unisu_wire_send_all(client_fd, &wresp, sizeof(wresp));
        return;
    }

    memset(&eval, 0, sizeof(eval));
    eval.caller_pid = (uint32_t)peer.pid;
    eval.caller_uid = (uint32_t)peer.uid;
    eval.is_hdc_daemon = wreq.is_hdc_daemon ? 1U : 0U;

    /* Acquire worker-private PID-bound anon_inode FD and close immediately after eval */
    ctl_fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);
    if (ctl_fd < 0) {
        wresp.decision_errno = -errno;
        wresp.exit_code = 13;
    } else if (ioctl(ctl_fd, UNISU_IOC_EVAL_SESSION, &eval) != 0) {
        wresp.decision_errno = -errno;
        wresp.exit_code = 13;
        close(ctl_fd);
    } else {
        close(ctl_fd);
        if (eval.decision_errno != 0) {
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
                if (dup2(stdio_fds[0], STDIN_FILENO) < 0 ||
                    dup2(stdio_fds[1], STDOUT_FILENO) < 0 ||
                    dup2(stdio_fds[2], STDERR_FILENO) < 0)
                    _exit(126);
                if (stdio_fds[0] > 2) close(stdio_fds[0]);
                if (stdio_fds[1] > 2) close(stdio_fds[1]);
                if (stdio_fds[2] > 2) close(stdio_fds[2]);

                if (wreq.cwd[0] == '/' && chdir(wreq.cwd) != 0) {
                    if (chdir("/") != 0)
                        _exit(126);
                }

                if (apply_4d_profile_in_child(&eval.resolved_profile) != 0)
                    _exit(126);

                if (wreq.has_cmd) {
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
                        if (tok != NULL)
                            _exit(126); /* Reject oversized argument vector rather than truncating */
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
                int hup_waits = 0;

                /* Race-free process group assignment in both parent and child */
                (void)setpgid(pid, pid);

                while (!reaped) {
                    pid_t wr = waitpid(pid, &wstatus, WNOHANG);
                    if (wr == pid) {
                        reaped = true;
                        break;
                    }
                    if (wr < 0) {
                        if (errno == EINTR)
                            continue;
                        wresp.decision_errno = -ECHILD;
                        wresp.exit_code = 1;
                        reaped = true;
                        break;
                    }
                    if (!killed_on_hup) {
                        struct pollfd pfd = { .fd = client_fd, .events = POLLERR | POLLHUP };
                        int pr = poll(&pfd, 1, 20);
                        if (pr > 0 && (pfd.revents & (POLLHUP | POLLERR))) {
                            /* Client terminated (e.g., Ctrl+C): terminate child process group cleanly */
                            (void)kill(-pid, SIGHUP);
                            (void)kill(-pid, SIGTERM);
                            killed_on_hup = true;
                        }
                    } else {
                        usleep(10000);
                        hup_waits++;
                        if (hup_waits == 25 || (hup_waits > 25 && (hup_waits % 25) == 0)) {
                            (void)kill(-pid, SIGKILL);
                            (void)kill(pid, SIGKILL);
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
    }

    if (stdio_fds[0] >= 0) close(stdio_fds[0]);
    if (stdio_fds[1] >= 0) close(stdio_fds[1]);
    if (stdio_fds[2] >= 0) close(stdio_fds[2]);
    (void)unisu_wire_send_all(client_fd, &wresp, sizeof(wresp));
}

struct daemon_accept_ctx {
    const char *ctl_path;
    int srv_fd;
};

static int daemon_on_client_accept(int cfd, struct unisu_sig_reaper *reaper, void *udata)
{
    const struct daemon_accept_ctx *dctx = (const struct daemon_accept_ctx *)udata;
    pid_t worker = fork();

    if (worker == 0) {
        unisu_reaper_after_fork_child(reaper);
        close(dctx->srv_fd);
        handle_broker_client(dctx->ctl_path, cfd);
        close(cfd);
        _exit(0);
    }
    close(cfd);
    return (worker < 0) ? -errno : 0;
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
    struct unisu_sig_reaper reaper;
    int ctl_fd;
    int srv_fd;
    int i;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisud: missing value for --dev\n"); return 2; }
            ctl_path = argv[++i];
        } else if (strcmp(argv[i], "--sock") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisud: missing value for --sock\n"); return 2; }
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--pidfile") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisud: missing value for --pidfile\n"); return 2; }
            pid_path = argv[++i];
        } else if (strcmp(argv[i], "--hdc-conf") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisud: missing value for --hdc-conf\n"); return 2; }
            hdc_conf = argv[++i];
        } else if (strcmp(argv[i], "--prof-conf") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisud: missing value for --prof-conf\n"); return 2; }
            prof_conf = argv[++i];
        } else if (strcmp(argv[i], "--background") == 0) {
            background = true;
        }
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (unisu_copy_cstr_exact(addr.sun_path, sizeof(addr.sun_path), sock_path) != 0) {
        fprintf(stderr, "unisud: socket path too long (%zu >= %zu)\n",
                strlen(sock_path), sizeof(addr.sun_path));
        return 2;
    }

    mkdir_parents(hdc_conf, 0700);
    {
        /*
         * Keep public socket parent directory and modules root traversable (0755)
         * even if unisud starts under a restrictive umask such as 0077 (single-threaded
         * startup prior to fork(), zero chmod/fchmod syscalls).
         */
        mode_t dir_old_mask = umask(0022);
        struct stat mst;
        mkdir_parents(sock_path, 0755);
        if (stat(UNISU_DEFAULT_MODULES_DIR, &mst) != 0)
            (void)mkdir(UNISU_DEFAULT_MODULES_DIR, 0755);
        (void)umask(dir_old_mask);
    }
    mkdir_parents(pid_path, 0700);

    ctl_fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);
    if (ctl_fd < 0) {
        fprintf(stderr, "unisud: open control channel (%s) failed: %s\n", ctl_path, strerror(errno));
        return 1;
    }

    /* Restore HMAC-SHA256 verified persisted App Profiles & Permanent HDC mode fail-closed */
    {
        int rrc = apply_persisted_profiles(ctl_fd, prof_conf);
        if (rrc != 0) {
            fprintf(stderr, "unisud: failed to restore persisted profiles (%s): %s\n",
                    prof_conf, strerror(-rrc));
            close(ctl_fd);
            return 1;
        }
        rrc = load_hdc_config(hdc_conf, &perm_hdc);
        if (rrc != 0) {
            fprintf(stderr, "unisud: failed to load persisted hdc config (%s): %s\n",
                    hdc_conf, strerror(-rrc));
            close(ctl_fd);
            return 1;
        }
        if (perm_hdc) {
            struct unisu_hdc_mode_req hreq = {
                .mode = UNISU_HDC_MODE_PERMANENT,
                .ttl_seconds = 0U,
                .max_sessions = 0U,
                .persist_flag = 1U,
            };
            if (ioctl(ctl_fd, UNISU_IOC_SET_HDC_MODE, &hreq) != 0) {
                fprintf(stderr, "unisud: failed to apply persisted permanent hdc mode: %s\n",
                        strerror(errno));
                close(ctl_fd);
                return 1;
            }
        }
    }
    /* Close initial PID-bound anon_inode FD before daemon fork; workers open fresh per-PID FDs */
    close(ctl_fd);
    ctl_fd = -1;

    srv_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (srv_fd < 0)
        return 1;

    (void)unlink(sock_path);
    {
        /*
         * Daemon startup is single-threaded prior to fork(): atomically bind
         * with umask(0111) so the UNIX socket inode is created at 0666
         * (0777 & ~0111) without chmod()/fchmod() or a 0755->0666 TOCTOU window.
         */
        mode_t old_mask = umask(0111);
        int bind_rc = bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr));
        int bind_errno = errno;
        (void)umask(old_mask);
        if (bind_rc != 0) {
            fprintf(stderr, "unisud: bind %s failed: %s\n", sock_path, strerror(bind_errno));
            close(srv_fd);
            return 1;
        }
    }
    if (listen(srv_fd, 16) != 0) {
        close(srv_fd);
        (void)unlink(sock_path);
        return 1;
    }

    if (background) {
        pid_t bg = fork();
        if (bg < 0) {
            close(srv_fd);
            return 1;
        }
        if (bg > 0) {
            char pbuf[32];
            int plen = snprintf(pbuf, sizeof(pbuf), "%d\n", (int)bg);
            if (plen > 0)
                (void)write_atomic_file(pid_path, pbuf, (size_t)plen, 0600);
            close(srv_fd);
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

    if (unisu_reaper_init(&reaper) != 0) {
        fprintf(stderr, "unisud: failed to initialize SIGCHLD self-pipe reaper: %s\n", strerror(errno));
        close(srv_fd);
        (void)unlink(sock_path);
        (void)unlink(pid_path);
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);

    {
        struct daemon_accept_ctx dctx = {
            .ctl_path = ctl_path,
            .srv_fd = srv_fd,
        };
        (void)unisu_daemon_run_loop(srv_fd, &reaper, UNISU_DAEMON_ACCEPT_BATCH_MAX,
                                    daemon_on_client_accept, &dctx, NULL);
    }

    unisu_reaper_destroy(&reaper);
    close(srv_fd);
    (void)unlink(sock_path);
    (void)unlink(pid_path);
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
    if (!getcwd(req.cwd, sizeof(req.cwd))) {
        if (errno == ERANGE) {
            fprintf(stderr, "unisu: current working directory path exceeds %zu bytes\n",
                    sizeof(req.cwd) - 1U);
            return 2;
        }
        strcpy(req.cwd, "/");
    }

    for (i = start_idx; i < argc; i++) {
        if (strcmp(argv[i], "--sock") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "unisu: missing value for --sock\n");
                return 2;
            }
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--strict") == 0) {
            strict_hdc = true;
        } else if (strcmp(argv[i], "-c") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "unisu: missing value for -c\n");
                return 2;
            }
            req.has_cmd = 1U;
            if (unisu_copy_cstr_exact(req.cmd, sizeof(req.cmd), argv[++i]) != 0) {
                fprintf(stderr, "unisu: command exceeds maximum %zu bytes\n", sizeof(req.cmd) - 1U);
                return 2;
            }
        }
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (unisu_copy_cstr_exact(addr.sun_path, sizeof(addr.sun_path), sock_path) != 0) {
        fprintf(stderr, "unisu: socket path exceeds maximum %zu bytes\n", sizeof(addr.sun_path) - 1U);
        return 2;
    }

    sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sfd < 0)
        return 1;

    if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sfd);
        if (is_hdc_daemon && !strict_hdc)
            goto fallback_unpriv_shell;
        fprintf(stderr, "unisu: broker unavailable (%s)\n", sock_path);
        return 13;
    }

    if (send_req_with_stdio(sfd, &req) != 0 ||
        unisu_wire_recv_all(sfd, &resp, sizeof(resp)) != 0 ||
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
    fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);
    if (fd < 0) {
        fprintf(stderr, "unisu status: open control channel (%s) failed: %s\n", ctl_path, strerror(errno));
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

    fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);
    if (fd < 0) {
        fprintf(stderr, "unisu hdc-root: open control channel (%s) failed: %s\n", ctl_path, strerror(errno));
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

static int read_small_der_file(const char *path, uint8_t **out_buf, size_t *out_len)
{
    struct stat st;
    uint8_t *buf;
    size_t off = 0U;
    int fd;

    if (!path || !out_buf || !out_len)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0U;
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -errno;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (size_t)st.st_size > UNISU_CMS_MAX_DER_LEN) {
        close(fd);
        return -EINVAL;
    }
    buf = (uint8_t *)malloc((size_t)st.st_size);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }
    while (off < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + off, (size_t)st.st_size - off);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            int err = (r < 0) ? -errno : -EIO;
            free(buf);
            close(fd);
            return err;
        }
        off += (size_t)r;
    }
    {
        uint8_t extra_b = 0U;
        if (read(fd, &extra_b, 1U) != 0) {
            free(buf);
            close(fd);
            return -EIO;
        }
    }
    close(fd);
    *out_buf = buf;
    *out_len = off;
    return 0;
}

static const char *resolve_default_root_ca_path(void)
{
    const char *env_ca = getenv("UNISU_DEFAULT_ROOT_CA_DER");

    if (env_ca && env_ca[0] == '/' && strstr(env_ca, "..") == NULL)
        return env_ca;
    return UNISU_DEFAULT_ROOT_CA_DER;
}

static bool env_flag_enabled(const char *name)
{
    const char *v = getenv(name);

    if (!v || v[0] == '\0')
        return false;
    if (strcmp(v, "0") == 0 || strcasecmp(v, "false") == 0 || strcasecmp(v, "no") == 0)
        return false;
    return true;
}

static bool parse_u32_exact(const char *s, uint32_t *out)
{
    uint64_t v = 0ULL;

    if (!s || !out || s[0] == '\0')
        return false;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        v = v * 10ULL + (uint64_t)(s[i] - '0');
        if (v > (uint64_t)UINT32_MAX)
            return false;
    }
    *out = (uint32_t)v;
    return true;
}

static bool parse_positive_i64_exact(const char *s, int64_t *out)
{
    int64_t v = 0;

    if (!s || !out || s[0] == '\0')
        return false;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        if (v > (INT64_MAX - 9) / 10)
            return false;
        v = v * 10 + (int64_t)(s[i] - '0');
    }
    if (v <= 0)
        return false;
    *out = v;
    return true;
}

static int verify_hap_or_cms_file(const char *path, bool cms_raw,
                                  const char *root_ca_path,
                                  bool require_root_ca, int64_t now_epoch,
                                  struct unisu_cms_verify_result *out_res,
                                  uint8_t **out_kbuf, size_t *out_klen, bool *out_kbuf_is_hap)
{
    struct stat st;
    struct unisu_cms_verify_opts vopts;
    uint8_t *anchor_buf = NULL;
    size_t anchor_len = 0U;
    const char *effective_ca = root_ca_path;
    int fd;
    void *mapped;
    int rc;

    if (!path || !out_res || now_epoch < 0)
        return -EINVAL;
    if (out_kbuf)
        *out_kbuf = NULL;
    if (out_klen)
        *out_klen = 0U;
    if (out_kbuf_is_hap)
        *out_kbuf_is_hap = false;

    if (!effective_ca && require_root_ca)
        effective_ca = resolve_default_root_ca_path();

    if (effective_ca) {
        if (effective_ca[0] == '\0' || strstr(effective_ca, "..") != NULL)
            return -EINVAL;
        rc = read_small_der_file(effective_ca, &anchor_buf, &anchor_len);
        if (rc != 0)
            return require_root_ca ? -EACCES : rc;
    } else if (require_root_ca) {
        return -EACCES;
    }

    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        free(anchor_buf);
        return -errno;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        st.st_size > (off_t)(256LL * 1024LL * 1024LL)) {
        free(anchor_buf);
        close(fd);
        return -EINVAL;
    }

    mapped = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mapped == MAP_FAILED) {
        free(anchor_buf);
        return -errno;
    }

    memset(&vopts, 0, sizeof(vopts));
    vopts.trust_anchor_der = anchor_buf;
    vopts.trust_anchor_len = anchor_len;
    vopts.now_epoch = (__s64)now_epoch;
    if (require_root_ca)
        vopts.flags |= UNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR;

    if (cms_raw)
        rc = unisu_cms_parse_signed_data_opts((const uint8_t *)mapped, (size_t)st.st_size,
                                              &vopts, out_res);
    else
        rc = unisu_hap_parse_and_verify_opts((const uint8_t *)mapped, (size_t)st.st_size,
                                             &vopts, out_res);
    free(anchor_buf);

    if (rc == 0 && out_kbuf && out_klen) {
        bool send_hap = (!cms_raw && (size_t)st.st_size <= UNISU_MAX_CMS_VERIFY_BYTES);
        size_t copy_off = send_hap ? 0U : out_res->cms_off;
        size_t copy_len = send_hap ? (size_t)st.st_size : out_res->cms_len;

        if (copy_len == 0U || copy_len > UNISU_MAX_CMS_VERIFY_BYTES) {
            rc = -E2BIG;
        } else {
            uint8_t *buf = (uint8_t *)malloc(copy_len);
            if (!buf) {
                rc = -ENOMEM;
            } else {
                memcpy(buf, (const uint8_t *)mapped + copy_off, copy_len);
                *out_kbuf = buf;
                *out_klen = copy_len;
                if (out_kbuf_is_hap)
                    *out_kbuf_is_hap = send_hap;
            }
        }
    }

    (void)munmap(mapped, (size_t)st.st_size);
    return rc;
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

    const char *hap_path_arg = NULL;
    const char *env_root_ca = getenv("UNISU_ROOT_CA_DER");
    const char *hap_root_ca_arg = (env_root_ca && env_root_ca[0] != '\0') ? env_root_ca : NULL;
    bool hap_req_ca = env_flag_enabled("UNISU_REQUIRE_ROOT_CA");
    int64_t hap_now_epoch = 0;

    for (i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisu profile: missing value for --dev\n"); return 2; }
            ctl_path = argv[++i];
        } else if (strcmp(argv[i], "--prof-conf") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisu profile: missing value for --prof-conf\n"); return 2; }
            prof_conf = argv[++i];
        } else if (strcmp(argv[i], "--uid") == 0) {
            if (i + 1 >= argc || !parse_u32_exact(argv[++i], &prof.app_uid)) {
                fprintf(stderr, "unisu profile: invalid --uid\n");
                return 2;
            }
            uid_given = true;
        } else if (strcmp(argv[i], "--target-uid") == 0) {
            if (i + 1 >= argc || !parse_u32_exact(argv[++i], &prof.target_uid)) {
                fprintf(stderr, "unisu profile: invalid --target-uid\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--target-gid") == 0) {
            if (i + 1 >= argc || !parse_u32_exact(argv[++i], &prof.target_gid)) {
                fprintf(stderr, "unisu profile: invalid --target-gid\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--caps") == 0) {
            char *end = NULL;
            unsigned long long v;
            if (i + 1 >= argc || argv[i + 1][0] == '\0' || argv[i + 1][0] == '-') {
                fprintf(stderr, "unisu profile: invalid --caps\n");
                return 2;
            }
            errno = 0;
            v = strtoull(argv[++i], &end, 0);
            if (errno == ERANGE || !end || *end != '\0') {
                fprintf(stderr, "unisu profile: invalid --caps\n");
                return 2;
            }
            prof.capabilities = (uint64_t)v;
        } else if (strcmp(argv[i], "--bundle") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisu profile: missing value for --bundle\n"); return 2; }
            if (unisu_copy_cstr_exact(prof.bundle_name, sizeof(prof.bundle_name), argv[++i]) != 0) {
                fprintf(stderr, "unisu profile: --bundle exceeds maximum length\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--domain") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisu profile: missing value for --domain\n"); return 2; }
            if (unisu_copy_cstr_exact(prof.selinux_domain, sizeof(prof.selinux_domain), argv[++i]) != 0) {
                fprintf(stderr, "unisu profile: --domain exceeds maximum length\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--allow-su") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisu profile: missing value for --allow-su\n"); return 2; }
            if (atoi(argv[++i]) == 0)
                prof.flags &= ~UNISU_PROF_FLAG_ALLOW_SU;
            else
                prof.flags |= UNISU_PROF_FLAG_ALLOW_SU;
        } else if (strcmp(argv[i], "--unmount") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisu profile: missing value for --unmount\n"); return 2; }
            if (atoi(argv[++i]) != 0) {
                prof.flags |= UNISU_PROF_FLAG_UNMOUNT_MODULES;
                prof.flags &= ~UNISU_PROF_FLAG_GLOBAL_MNT_NS;
            }
        } else if (strcmp(argv[i], "--manager") == 0) {
            set_mgr = true;
        } else if (strcmp(argv[i], "--cert-sha256") == 0) {
            if (i + 1 >= argc || unisu_hap_parse_hex_sha256(argv[++i], prof.cert_sha256) != 0) {
                fprintf(stderr, "unisu profile: invalid --cert-sha256 (expect 64 hex chars)\n");
                return 2;
            }
            prof.flags |= UNISU_PROF_FLAG_VERIFY_CERT_SHA256;
        } else if (strcmp(argv[i], "--hap") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisu profile: missing value for --hap\n"); return 2; }
            hap_path_arg = argv[++i];
        } else if (strcmp(argv[i], "--root-ca") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisu profile: missing value for --root-ca\n"); return 2; }
            hap_root_ca_arg = argv[++i];
        } else if (strcmp(argv[i], "--require-root-ca") == 0) {
            hap_req_ca = true;
        } else if (strcmp(argv[i], "--check-time") == 0) {
            time_t now_t = time(NULL);
            if (now_t <= 0) {
                fprintf(stderr, "unisu profile: wall-clock unavailable for --check-time\n");
                return 1;
            }
            hap_now_epoch = (int64_t)now_t;
        } else if (strcmp(argv[i], "--now-epoch") == 0) {
            if (i + 1 >= argc || !parse_positive_i64_exact(argv[++i], &hap_now_epoch)) {
                fprintf(stderr, "unisu profile: invalid --now-epoch\n");
                return 2;
            }
        } else {
            fprintf(stderr, "unisu profile: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (hap_path_arg) {
        struct unisu_cms_verify_result hres;
        if (verify_hap_or_cms_file(hap_path_arg, false, hap_root_ca_arg, hap_req_ca,
                                   hap_now_epoch, &hres, NULL, NULL, NULL) != 0) {
            fprintf(stderr, "unisu profile: --hap cryptographic verification failed\n");
            return 1;
        }
        memcpy(prof.cert_sha256, hres.leaf_cert_sha256, UNISU_SHA256_BYTES);
        prof.flags |= UNISU_PROF_FLAG_VERIFY_CERT_SHA256;
    }

    if (strcmp(op, "apply-persist") == 0) {
        int rc;
        fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);
        if (fd < 0)
            return 1;
        rc = apply_persisted_profiles(fd, prof_conf);
        if (rc != 0) {
            fprintf(stderr, "unisu profile apply-persist: failed (%s): %s\n",
                    prof_conf, strerror(-rc));
        }
        close(fd);
        return (rc == 0) ? 0 : 1;
    }

    if (!uid_given)
        return 2;

    fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);
    if (fd < 0)
        return 1;

    if (strcmp(op, "set") == 0) {
        struct unisu_profile_tx_ops tx_ops = {
            .get_kernel_fn = cli_prof_get_kernel,
            .get_manager_uid_fn = cli_prof_get_manager_uid,
            .upsert_kernel_fn = cli_prof_upsert_kernel,
            .delete_kernel_fn = cli_prof_delete_kernel,
            .save_conf_fn = NULL,
            .udata = &fd,
        };
        struct unisu_profile_tx_result tx_res;
        int trc = unisu_profile_tx_set(prof_conf, NULL, &prof, set_mgr, &tx_ops, &tx_res);
        if (trc != 0) {
            fprintf(stderr,
                    "unisu profile set: failed (%s) rc=%d sync=%s rollback_rc=%d\n",
                    prof_conf, trc, prof_tx_sync_name(tx_res.sync_state), tx_res.rollback_rc);
            close(fd);
            return 1;
        }
    } else if (strcmp(op, "del") == 0) {
        struct unisu_profile_tx_ops tx_ops = {
            .get_kernel_fn = cli_prof_get_kernel,
            .get_manager_uid_fn = cli_prof_get_manager_uid,
            .upsert_kernel_fn = cli_prof_upsert_kernel,
            .delete_kernel_fn = cli_prof_delete_kernel,
            .save_conf_fn = NULL,
            .udata = &fd,
        };
        struct unisu_profile_tx_result tx_res;
        int trc = unisu_profile_tx_delete(prof_conf, NULL, prof.app_uid, &tx_ops, &tx_res);
        if (trc != 0) {
            fprintf(stderr,
                    "unisu profile del: failed (%s) rc=%d sync=%s rollback_rc=%d "
                    "kernel_absent=%d disk_had_entry=%d\n",
                    prof_conf, trc, prof_tx_sync_name(tx_res.sync_state), tx_res.rollback_rc,
                    tx_res.kernel_already_absent ? 1 : 0, tx_res.disk_had_entry ? 1 : 0);
            close(fd);
            return 1;
        }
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
    fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);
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

static int cmd_stage_libs(int argc, char **argv)
{
    const char *img_path = UNISU_STAGE_LIBS_IMG;
    const char *manifest_path = UNISU_STAGE_LIBS_MANIFEST;
    const char *hmac_key = NULL;
    const char *mountpoint = UNISU_STAGE_LIBS_MNT;
    const char *ctl_path = NULL;
    bool strict_ro = true;
    bool detach_fallback = false;
    const char *op;

    if (argc < 3) {
        fprintf(stderr, "Usage: unisu stage-libs {verify|mount|umount|status} [opts]\n");
        return 2;
    }
    op = argv[2];
    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--image") == 0 && i + 1 < argc)
            img_path = argv[++i];
        else if (strcmp(argv[i], "--manifest") == 0 && i + 1 < argc)
            manifest_path = argv[++i];
        else if (strcmp(argv[i], "--hmac-key") == 0 && i + 1 < argc)
            hmac_key = argv[++i];
        else if (strcmp(argv[i], "--mountpoint") == 0 && i + 1 < argc)
            mountpoint = argv[++i];
        else if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc)
            ctl_path = argv[++i];
        else if (strcmp(argv[i], "--allow-writable") == 0)
            strict_ro = false;
        else if (strcmp(argv[i], "--detach") == 0)
            detach_fallback = true;
    }

    if (strcmp(op, "verify") == 0) {
        uint8_t digest[32];
        int rc = unisu_stage_verify_image_file(img_path, manifest_path, hmac_key, strict_ro, digest);
        if (rc != 0) {
            fprintf(stderr, "unisu stage-libs verify failed: rc=%d\n", rc);
            return 1;
        }
        printf("UNISU_STAGE_LIBS_VERIFY=OK sha256=");
        for (size_t k = 0U; k < sizeof(digest); k++)
            printf("%02x", (unsigned)digest[k]);
        printf("\n");
        return 0;
    }
    if (strcmp(op, "mount") == 0) {
        struct unisu_stage_mount_status mst;
        int rc = unisu_stage_erofs_mount_ex(img_path, manifest_path, hmac_key,
                                            mountpoint, ctl_path, strict_ro, &mst);
        if (rc != 0) {
            fprintf(stderr,
                    "unisu stage-libs mount failed: rc=%d rollback_rc=%d state=%s "
                    "reason=%u mcnt=%d foreign_top=%d\n",
                    mst.primary_rc, mst.rollback_rc,
                    unisu_stage_rollback_state_name(mst.rollback_state),
                    (unsigned)mst.fail_reason, mst.observed_mount_count,
                    mst.foreign_top_mount ? 1 : 0);
            return 1;
        }
        printf("UNISU_STAGE_LIBS_MOUNT=OK target=%s\n", mountpoint);
        return 0;
    }
    if (strcmp(op, "umount") == 0) {
        int rc = unisu_stage_erofs_umount_ctl(mountpoint, ctl_path, detach_fallback);
        if (rc != 0) {
            fprintf(stderr, "unisu stage-libs umount failed: rc=%d\n", rc);
            return 1;
        }
        printf("UNISU_STAGE_LIBS_UMOUNT=OK target=%s\n", mountpoint);
        return 0;
    }
    if (strcmp(op, "status") == 0) {
        char dev[128] = { 0 };
        bool is_ro_erofs = false;
        int mounted = unisu_stage_is_mounted(mountpoint, dev, sizeof(dev), &is_ro_erofs);
        if (mounted < 0)
            return 1;
        printf("mounted=%d ro_erofs=%d dev=%s target=%s\n",
               mounted, is_ro_erofs ? 1 : 0, dev[0] ? dev : "none", mountpoint);
        return 0;
    }

    fprintf(stderr, "unisu stage-libs: unknown subcommand '%s'\n", op);
    return 2;
}

static int cmd_hap_verify(int argc, char **argv)
{
    const char *file_path = NULL;
    const char *env_root_ca = getenv("UNISU_ROOT_CA_DER");
    const char *root_ca_path = (env_root_ca && env_root_ca[0] != '\0') ? env_root_ca : NULL;
    const char *expect_hex = NULL;
    const char *ctl_path = UNISU_DEFAULT_CTL_DEV;
    bool cms_raw = false;
    bool bind_mgr = false;
    bool require_root_ca = env_flag_enabled("UNISU_REQUIRE_ROOT_CA");
    int64_t now_epoch = 0;
    uint32_t bind_uid = 0U;
    struct unisu_cms_verify_result res;
    uint8_t expect_sha[32];
    uint8_t *kbuf = NULL;
    size_t klen = 0U;
    bool kbuf_is_hap = false;
    char hex_out[65];
    int rc;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--file") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisu hap-verify: missing value for --file\n"); return 2; }
            file_path = argv[++i];
        } else if (strcmp(argv[i], "--root-ca") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisu hap-verify: missing value for --root-ca\n"); return 2; }
            root_ca_path = argv[++i];
        } else if (strcmp(argv[i], "--require-root-ca") == 0) {
            require_root_ca = true;
        } else if (strcmp(argv[i], "--check-time") == 0) {
            time_t now_t = time(NULL);
            if (now_t <= 0) {
                fprintf(stderr, "unisu hap-verify: wall-clock unavailable for --check-time\n");
                return 1;
            }
            now_epoch = (int64_t)now_t;
        } else if (strcmp(argv[i], "--now-epoch") == 0) {
            if (i + 1 >= argc || !parse_positive_i64_exact(argv[++i], &now_epoch)) {
                fprintf(stderr, "unisu hap-verify: invalid --now-epoch\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--cms-raw") == 0) {
            cms_raw = true;
        } else if (strcmp(argv[i], "--expect-sha256") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisu hap-verify: missing value for --expect-sha256\n"); return 2; }
            expect_hex = argv[++i];
        } else if (strcmp(argv[i], "--bind-manager-uid") == 0) {
            if (i + 1 >= argc || !parse_u32_exact(argv[++i], &bind_uid)) {
                fprintf(stderr, "unisu hap-verify: invalid --bind-manager-uid\n");
                return 2;
            }
            bind_mgr = true;
        } else if (strcmp(argv[i], "--dev") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "unisu hap-verify: missing value for --dev\n"); return 2; }
            ctl_path = argv[++i];
        } else {
            fprintf(stderr, "unisu hap-verify: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!file_path) {
        fprintf(stderr, "Usage: unisu hap-verify --file <path> [--root-ca DER] [--require-root-ca] [--check-time|--now-epoch SEC] [--cms-raw] [--expect-sha256 HEX] [--bind-manager-uid UID]\n");
        return 2;
    }
    memset(expect_sha, 0, sizeof(expect_sha));
    if (expect_hex && unisu_hap_parse_hex_sha256(expect_hex, expect_sha) != 0) {
        fprintf(stderr, "unisu hap-verify: invalid --expect-sha256\n");
        return 2;
    }

    rc = verify_hap_or_cms_file(file_path, cms_raw, root_ca_path,
                                require_root_ca, now_epoch, &res,
                                bind_mgr ? &kbuf : NULL,
                                bind_mgr ? &klen : NULL,
                                bind_mgr ? &kbuf_is_hap : NULL);
    if (rc != 0) {
        fprintf(stderr, "unisu hap-verify: rejected rc=%d%s\n", rc,
                (rc == -EACCES && require_root_ca) ? " (trusted --root-ca anchor required/mismatch)"
                : (rc == -EKEYEXPIRED) ? " (certificate expired or not yet valid)" : "");
        free(kbuf);
        return 1;
    }

    if (expect_hex && !unisu_hap_ct_memeq(res.leaf_cert_sha256, expect_sha, 32U)) {
        fprintf(stderr, "unisu hap-verify: leaf cert SHA-256 mismatch\n");
        free(kbuf);
        return 1;
    }

    if (bind_mgr) {
        struct unisu_cert_verify_req creq;
        int fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);

        if (fd < 0) {
            fprintf(stderr, "unisu hap-verify: open ctl failed: %s\n", strerror(errno));
            free(kbuf);
            return 1;
        }
        memset(&creq, 0, sizeof(creq));
        creq.abi_version = UNISU_ABI_VERSION;
        creq.flags = UNISU_CERT_VERIFY_FLAG_BIND_MANAGER |
                     (kbuf_is_hap ? UNISU_CERT_VERIFY_FLAG_INPUT_IS_HAP : 0U);
        creq.target_uid = bind_uid;
        creq.payload_len = (uint32_t)klen;
        creq.payload_ptr = (uint64_t)(uintptr_t)kbuf;
        if (expect_hex)
            memcpy(creq.expected_sha256, expect_sha, 32U);
        if (ioctl(fd, UNISU_IOC_VERIFY_MANAGER_CERT, &creq) != 0 ||
            creq.verify_errno != 0 ||
            !unisu_hap_ct_memeq(creq.extracted_sha256, res.leaf_cert_sha256, 32U)) {
            fprintf(stderr, "unisu hap-verify: kernel bind failed (errno=%d verify=%d)\n",
                    errno, creq.verify_errno);
            close(fd);
            free(kbuf);
            return 1;
        }
        close(fd);
    }

    free(kbuf);
    unisu_hap_format_hex_sha256(res.leaf_cert_sha256, hex_out);
    printf("UNISU_HAP_VERIFY=OK mode=%s certs=%u signers=%u econtent_digest=%s sig=%s chain=%s chain_depth=%u merkle=%s anchor=%s time=%s leaf_sha256=%s kernel_bound=%d\n",
           cms_raw ? "cms" : (res.hap_version == 3U ? "hap_v3" : "hap_v2"),
           res.cert_count, res.signer_count,
           res.econtent_digest_ok ? "ok" : "none",
           res.sig_verified ? "ok" : "fail",
           res.chain_verified ? "ok" : "fail",
           res.chain_depth,
           res.merkle_verified ? "ok" : "none",
           res.anchor_verified ? "ok" : "none",
           res.validity_checked ? "ok" : "skip",
           hex_out, bind_mgr ? 1 : 0);
    return 0;
}

static int cmd_sepolicy(int argc, char **argv)
{
    const char *ctl_path = UNISU_DEFAULT_CTL_DEV;
    const char *op;
    struct unisu_sepol_req req;
    bool require_live = false;
    const char *pos[4] = { NULL, NULL, NULL, NULL };
    int npos = 0;
    int fd;

    if (argc < 3) {
        fprintf(stderr, "Usage: unisu sepolicy {status|check-domain CTX|add SRC TGT CLASS PERM|del SRC TGT CLASS PERM|list|export-cil}\n");
        return 2;
    }
    op = argv[2];
    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc)
            ctl_path = argv[++i];
        else if (strcmp(argv[i], "--require-live") == 0)
            require_live = true;
        else if (npos < 4)
            pos[npos++] = argv[i];
    }

    fd = unisu_open_ctl_fd(ctl_path, UNISU_ROLE_ROOT_CLI);
    if (fd < 0) {
        fprintf(stderr, "unisu sepolicy: open ctl failed: %s\n", strerror(errno));
        return 1;
    }

    memset(&req, 0, sizeof(req));
    req.abi_version = UNISU_ABI_VERSION;
    if (require_live)
        req.flags |= UNISU_SEPOL_FLAG_REQUIRE_LIVE_CTX;

    if (strcmp(op, "status") == 0) {
        req.cmd = UNISU_SEPOL_CMD_GET_STATUS;
        if (ioctl(fd, UNISU_IOC_SEPOLICY_OP, &req) != 0) {
            close(fd);
            return 1;
        }
        printf("sepol_resolver=%u unisu_root_live=%u unisu_root_secid=%u rules=%u\n",
               (req.status_flags & UNISU_SEPOL_STATUS_RESOLVER_READY) ? 1U : 0U,
               (req.status_flags & UNISU_SEPOL_STATUS_UNISU_ROOT_LIVE) ? 1U : 0U,
               req.resolved_secid, req.total_rules);
        close(fd);
        return 0;
    }

    if (strcmp(op, "check-domain") == 0) {
        if (npos < 1) {
            close(fd);
            return 2;
        }
        req.cmd = UNISU_SEPOL_CMD_CHECK_DOMAIN;
        if (unisu_copy_cstr_exact(req.src_domain, sizeof(req.src_domain), pos[0]) != 0) {
            fprintf(stderr, "unisu sepolicy: domain exceeds maximum length\n");
            close(fd);
            return 2;
        }
        if (ioctl(fd, UNISU_IOC_SEPOLICY_OP, &req) != 0) {
            fprintf(stderr, "unisu sepolicy: domain '%s' not live (errno=%d)\n", pos[0], errno);
            close(fd);
            return 1;
        }
        printf("UNISU_SEPOL_DOMAIN_LIVE=1 ctx=%s secid=%u\n", pos[0], req.resolved_secid);
        close(fd);
        return 0;
    }

    if (strcmp(op, "add") == 0 || strcmp(op, "del") == 0) {
        if (npos < 4) {
            close(fd);
            return 2;
        }
        req.cmd = (strcmp(op, "add") == 0) ? UNISU_SEPOL_CMD_ADD_RULE : UNISU_SEPOL_CMD_DEL_RULE;
        req.rule_op = UNISU_SEPOL_RULE_ALLOW;
        if (unisu_copy_cstr_exact(req.src_domain, sizeof(req.src_domain), pos[0]) != 0 ||
            unisu_copy_cstr_exact(req.tgt_type, sizeof(req.tgt_type), pos[1]) != 0 ||
            unisu_copy_cstr_exact(req.tclass, sizeof(req.tclass), pos[2]) != 0 ||
            unisu_copy_cstr_exact(req.perm, sizeof(req.perm), pos[3]) != 0) {
            fprintf(stderr, "unisu sepolicy %s: argument exceeds maximum length\n", op);
            close(fd);
            return 2;
        }
        if (ioctl(fd, UNISU_IOC_SEPOLICY_OP, &req) != 0) {
            fprintf(stderr, "unisu sepolicy %s failed: errno=%d\n", op, errno);
            close(fd);
            return 1;
        }
        printf("UNISU_SEPOL_%s=OK total_rules=%u\n",
               strcmp(op, "add") == 0 ? "ADD" : "DEL", req.total_rules);
        close(fd);
        return 0;
    }

    if (strcmp(op, "list") == 0 || strcmp(op, "export-cil") == 0) {
        bool as_cil = (strcmp(op, "export-cil") == 0);
        req.cmd = UNISU_SEPOL_CMD_GET_RULE_AT;
        req.index = 0U;
        if (ioctl(fd, UNISU_IOC_SEPOLICY_OP, &req) != 0) {
            close(fd);
            return 1;
        }
        for (uint32_t idx = 0U; idx < req.total_rules; idx++) {
            struct unisu_sepol_req item;
            memset(&item, 0, sizeof(item));
            item.abi_version = UNISU_ABI_VERSION;
            item.cmd = UNISU_SEPOL_CMD_GET_RULE_AT;
            item.index = idx;
            if (ioctl(fd, UNISU_IOC_SEPOLICY_OP, &item) == 0) {
                if (as_cil && item.rule_op == UNISU_SEPOL_RULE_ALLOW)
                    printf("(allow %s %s (%s (%s)))\n",
                           item.src_domain, item.tgt_type, item.tclass, item.perm);
                else
                    printf("idx=%u op=%u src=%s tgt=%s class=%s perm=%s\n",
                           idx, item.rule_op, item.src_domain, item.tgt_type,
                           item.tclass, item.perm);
            }
        }
        close(fd);
        return 0;
    }

    close(fd);
    return 2;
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
                        "resetprop|post-fs-data|boot-completed|mounts|kpm|stage-libs|"
                        "hap-verify|sepolicy|--selftest}\n");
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
    if (strcmp(argv[1], "stage-libs") == 0)
        return cmd_stage_libs(argc, argv);
    if (strcmp(argv[1], "hap-verify") == 0)
        return cmd_hap_verify(argc, argv);
    if (strcmp(argv[1], "sepolicy") == 0)
        return cmd_sepolicy(argc, argv);
    if (strcmp(argv[1], "id-probe") == 0)
        return cmd_id_probe();
    if (strcmp(argv[1], "file-probe") == 0)
        return cmd_file_probe(argc, argv);

    fprintf(stderr, "unisu: unknown command '%s'\n", argv[1]);
    return 2;
}

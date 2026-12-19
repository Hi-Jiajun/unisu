// SPDX-License-Identifier: Apache-2.0
/*
 * omnisu.c - HarmonyOS NEXT Native Credential Broker (omnisud) & Multi-Call CLI
 *
 * Subcommands:
 *   omnisu daemon [--sock PATH] [--dev PATH] [--conf-dir DIR]
 *   omnisu su [-c CMD] [-- ARGS...]
 *   omnisu hdc-shell [--strict] [-c CMD] [-- ARGS...]
 *   omnisu status [--dev PATH] [--json]
 *   omnisu hdc-root {--off|--ttl SEC [--max-sessions N]|--boot [--max-sessions N]|--permanent|--apply-persist}
 *   omnisu profile {set|get|del} ...
 *   omnisu audit [--dev PATH]
 *   omnisu id-probe
 *   omnisu --selftest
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

#include "omnisu_config_io.h"
#include "omnisu_core_logic.h"
#include "omnisu_ctl_client.h"
#include "omnisu_hap_cms.h"
#include "omnisu_phase2_ops.h"
#include "omnisu_stage_erofs.h"

#define OMNISU_DEFAULT_CTL_DEV   "/dev/omnisu_ctl"
#define OMNISU_DEFAULT_SOCK_PATH "/dev/unix/socket/omnisu_sock"
#define OMNISU_DEFAULT_PID_PATH  "/data/omnisu/omnisu.pid"
#define OMNISU_CONF_MAGIC        0x4F4D535543464731ULL /* "OMSUCFG1" */

/* Linux capability v3 UAPI layout (ABI frozen in linux/capability.h) */
#define OMNISU_LINUX_CAP_V3      0x20080522U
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

struct omnisu_cap_hdr {
    uint32_t version;
    int      pid;
};

struct omnisu_cap_data {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
};

struct omnisu_persisted_hdc {
    uint64_t magic;
    uint32_t version;
    uint32_t permanent_enabled; /* 1 only when OMNISU_HDC_MODE_PERMANENT is active */
    uint64_t fnv1a_tag;
};

static const char *hdc_mode_name(uint32_t mode)
{
    switch (mode) {
    case OMNISU_HDC_MODE_OFF:       return "off";
    case OMNISU_HDC_MODE_TTL:       return "ttl";
    case OMNISU_HDC_MODE_BOOT:      return "boot";
    case OMNISU_HDC_MODE_PERMANENT: return "permanent";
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
    return omnisu_cfg_write_atomic(path, buf, len, mode);
}

static int persist_hdc_config(const char *conf_path, bool permanent_enabled)
{
    return omnisu_hdc_conf_save(conf_path, NULL, permanent_enabled);
}

static int load_hdc_config(const char *conf_path, bool *out_permanent)
{
    return omnisu_hdc_conf_load(conf_path, NULL, out_permanent);
}

static int cli_prof_get_kernel(uint32_t app_uid, struct omnisu_app_profile *out_prof, void *udata)
{
    int fd = *(const int *)udata;
    struct omnisu_app_profile req;

    memset(&req, 0, sizeof(req));
    req.app_uid = app_uid;
    if (ioctl(fd, OMNISU_IOC_GET_PROFILE, &req) != 0)
        return -errno;
    if (out_prof)
        *out_prof = req;
    return 0;
}

static int cli_prof_get_manager_uid(uint32_t *out_mgr_uid, void *udata)
{
    int fd = *(const int *)udata;
    struct omnisu_info_resp info;

    memset(&info, 0, sizeof(info));
    if (ioctl(fd, OMNISU_IOC_GET_INFO, &info) != 0)
        return -errno;
    if (out_mgr_uid)
        *out_mgr_uid = info.manager_uid;
    return 0;
}

static int cli_prof_upsert_kernel(const struct omnisu_app_profile *prof, bool is_manager, void *udata)
{
    int fd = *(const int *)udata;
    struct omnisu_app_profile copy = *prof;
    unsigned long ic = is_manager ? OMNISU_IOC_SET_MANAGER : OMNISU_IOC_UPSERT_PROFILE;

    if (ioctl(fd, ic, &copy) != 0)
        return -errno;
    return 0;
}

static int cli_prof_delete_kernel(uint32_t app_uid, void *udata)
{
    int fd = *(const int *)udata;
    uint32_t uid_arg = app_uid;

    if (ioctl(fd, OMNISU_IOC_DELETE_PROFILE, &uid_arg) != 0)
        return -errno;
    return 0;
}

static const char *prof_tx_sync_name(enum omnisu_profile_tx_sync_state st)
{
    switch (st) {
    case OMNISU_PROF_TX_SYNCED:      return "synced";
    case OMNISU_PROF_TX_ROLLED_BACK: return "rolled_back";
    case OMNISU_PROF_TX_DESYNCED:    return "desynced";
    default:                        return "unknown";
    }
}

static int apply_persisted_profiles(int ctl_fd, const char *prof_conf)
{
    struct omnisu_profile_tx_ops tx_ops = {
        .get_kernel_fn = NULL,
        .get_manager_uid_fn = NULL,
        .upsert_kernel_fn = cli_prof_upsert_kernel,
        .delete_kernel_fn = NULL,
        .save_conf_fn = NULL,
        .udata = &ctl_fd,
    };
    struct omnisu_profile_restore_result rres;
    int rc = omnisu_profile_tx_restore(prof_conf, NULL, &tx_ops, &rres);

    if (rc != 0) {
        if (rres.failed_during_replay) {
            fprintf(stderr, "omnisu: failed to restore profile uid=%u: %s\n",
                    rres.failed_uid, strerror(-rc));
        } else if (!rres.lock_acquired) {
            fprintf(stderr, "omnisu: failed to lock profile config (%s): %s\n",
                    prof_conf, strerror(-rc));
        }
    }
    return rc;
}

static int apply_4d_profile_in_child(const struct omnisu_app_profile *prof)
{
    struct omnisu_cap_hdr hdr;
    struct omnisu_cap_data data[2];
    gid_t gids[OMNISU_MAX_GROUPS];
    uint64_t caps = prof->capabilities;
    uint32_t i;

    /* Dimension 1: Mount namespace isolation + automatic Systemless module MNT_DETACH */
    if ((prof->flags & OMNISU_PROF_FLAG_UNMOUNT_MODULES) != 0U) {
        if (unshare(CLONE_NEWNS) == 0) {
            (void)mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
            (void)omnisu_detach_registered_mounts(OMNISU_DEFAULT_CTL_DEV);
        }
    } else if ((prof->flags & OMNISU_PROF_FLAG_GLOBAL_MNT_NS) != 0U) {
        int ns_fd = open("/proc/1/ns/mnt", O_RDONLY | O_CLOEXEC);
        if (ns_fd >= 0) {
            (void)setns(ns_fd, CLONE_NEWNS);
            close(ns_fd);
        }
    }

    /* Dimension 2: HarmonyOS AccessToken synchronization (best-effort when present) */
    if (prof->token_mode != OMNISU_TOKEN_KEEP_CALLER) {
        int at_fd = open("/dev/access_token_id", O_RDWR | O_CLOEXEC);
        if (at_fd >= 0) {
            uint64_t tok = prof->custom_access_token_id;
            if (prof->token_mode == OMNISU_TOKEN_BIND_SYSTEM_CORE && tok == 0ULL) {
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
    for (i = 0U; i < prof->ngroups && i < OMNISU_MAX_GROUPS; i++)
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
    hdr.version = OMNISU_LINUX_CAP_V3;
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

static int send_req_with_stdio(int sock_fd, const struct omnisu_wire_req *req)
{
    int fds[3] = { STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO };
    return omnisu_wire_send_req_with_fds(sock_fd, req, fds);
}

static int recv_req_with_stdio(int client_fd, struct omnisu_wire_req *out_req, int out_fds[3])
{
    return omnisu_wire_recv_req_with_fds(client_fd, out_req, out_fds);
}

static void handle_broker_client(const char *ctl_path, int client_fd)
{
    struct omnisu_broker_peer_guard peer_guard;
    struct omnisu_wire_req wreq;
    struct omnisu_wire_resp wresp;
    struct omnisu_eval_req eval;
    int stdio_fds[3] = { -1, -1, -1 };
    int ctl_fd;
    int rc;

    memset(&wresp, 0, sizeof(wresp));
    wresp.magic = OMNISU_WIRE_MAGIC;

    /*
     * Pin peer credentials + struct pid via zero-AVC SO_PEERCRED + SO_PEERPIDFD.
     * Avoid /proc/<peer.pid>/ns/ probing in Enforcing=1 (nsfs/ptrace AVC);
     * omnisu.ko OMNISU_IOC_EVAL_SESSION authoritatively enforces host user_ns+pid_ns.
     */
    if (omnisu_broker_peer_acquire(client_fd, &peer_guard) != 0 ||
        !omnisu_broker_peer_is_alive(&peer_guard, client_fd)) {
        omnisu_broker_peer_release(&peer_guard);
        wresp.decision_errno = -EACCES;
        wresp.exit_code = 13;
        (void)omnisu_wire_send_all(client_fd, &wresp, sizeof(wresp));
        return;
    }

    rc = recv_req_with_stdio(client_fd, &wreq, stdio_fds);
    if (rc != 0) {
        omnisu_broker_peer_release(&peer_guard);
        wresp.decision_errno = rc;
        wresp.exit_code = 1;
        (void)omnisu_wire_send_all(client_fd, &wresp, sizeof(wresp));
        return;
    }

    memset(&eval, 0, sizeof(eval));
    eval.caller_pid = (uint32_t)peer_guard.cred.pid;
    eval.caller_uid = (uint32_t)peer_guard.cred.uid;
    eval.is_hdc_daemon = wreq.is_hdc_daemon ? 1U : 0U;

    /* Acquire worker-private PID-bound anon_inode FD and close immediately after eval */
    ctl_fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
    if (ctl_fd < 0) {
        omnisu_broker_peer_release(&peer_guard);
        wresp.decision_errno = -errno;
        wresp.exit_code = 13;
    } else if (ioctl(ctl_fd, OMNISU_IOC_EVAL_SESSION, &eval) != 0) {
        wresp.decision_errno = -errno;
        wresp.exit_code = 13;
        close(ctl_fd);
        omnisu_broker_peer_release(&peer_guard);
    } else {
        /* Confirm pinned peer stayed alive across kernel eval (eliminates PID-reuse TOCTOU) */
        bool peer_still_alive = omnisu_broker_peer_is_alive(&peer_guard, client_fd);
        close(ctl_fd);
        omnisu_broker_peer_release(&peer_guard);
        if (!peer_still_alive) {
            wresp.decision_errno = -EACCES;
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
    (void)omnisu_wire_send_all(client_fd, &wresp, sizeof(wresp));
}

struct daemon_accept_ctx {
    const char *ctl_path;
    int srv_fd;
};

static int daemon_on_client_accept(int cfd, struct omnisu_sig_reaper *reaper, void *udata)
{
    const struct daemon_accept_ctx *dctx = (const struct daemon_accept_ctx *)udata;
    pid_t worker = fork();

    if (worker == 0) {
        omnisu_reaper_after_fork_child(reaper);
        close(dctx->srv_fd);
        handle_broker_client(dctx->ctl_path, cfd);
        close(cfd);
        _exit(0);
    }
    close(cfd);
    return (worker < 0) ? -errno : 0;
}

static int cmd_daemon(int argc, char **argv, int first_arg)
{
    const char *ctl_path = OMNISU_DEFAULT_CTL_DEV;
    const char *sock_path = OMNISU_DEFAULT_SOCK_PATH;
    const char *pid_path = OMNISU_DEFAULT_PID_PATH;
    const char *hdc_conf = OMNISU_DEFAULT_HDC_CONF;
    const char *prof_conf = OMNISU_DEFAULT_PROF_CONF;
    bool background = false;
    bool perm_hdc = false;
    struct sockaddr_un addr;
    struct omnisu_sig_reaper reaper;
    int ctl_fd;
    int srv_fd;
    int i;

    for (i = first_arg; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisud: missing value for --dev\n"); return 2; }
            ctl_path = argv[++i];
        } else if (strcmp(argv[i], "--sock") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisud: missing value for --sock\n"); return 2; }
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--pidfile") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisud: missing value for --pidfile\n"); return 2; }
            pid_path = argv[++i];
        } else if (strcmp(argv[i], "--hdc-conf") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisud: missing value for --hdc-conf\n"); return 2; }
            hdc_conf = argv[++i];
        } else if (strcmp(argv[i], "--prof-conf") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisud: missing value for --prof-conf\n"); return 2; }
            prof_conf = argv[++i];
        } else if (strcmp(argv[i], "--background") == 0) {
            background = true;
        } else if (strcmp(argv[i], "--allow-container-ns") == 0 ||
                   strncmp(argv[i], "--allow-container-ns=", 21U) == 0) {
            fprintf(stderr, "omnisud: container namespace root is disabled by policy "
                            "(Android container stays pure non-root, service.adb.root=0); refusing --allow-container-ns\n");
            return 1;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: omnisud [--dev PATH] [--sock PATH] [--pidfile PATH] "
                   "[--hdc-conf PATH] [--prof-conf PATH] [--background]\n");
            return 0;
        } else {
            fprintf(stderr, "omnisud: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (omnisu_copy_cstr_exact(addr.sun_path, sizeof(addr.sun_path), sock_path) != 0) {
        fprintf(stderr, "omnisud: socket path too long (%zu >= %zu)\n",
                strlen(sock_path), sizeof(addr.sun_path));
        return 2;
    }

    mkdir_parents(hdc_conf, 0700);
    {
        /*
         * Keep public socket parent directory and modules root traversable (0755)
         * even if omnisud starts under a restrictive umask such as 0077 (single-threaded
         * startup prior to fork(), zero chmod/fchmod syscalls).
         */
        mode_t dir_old_mask = umask(0022);
        struct stat mst;
        mkdir_parents(sock_path, 0755);
        if (stat(OMNISU_DEFAULT_MODULES_DIR, &mst) != 0)
            (void)mkdir(OMNISU_DEFAULT_MODULES_DIR, 0755);
        (void)umask(dir_old_mask);
    }
    mkdir_parents(pid_path, 0700);

    ctl_fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
    if (ctl_fd < 0) {
        fprintf(stderr, "omnisud: open control channel (%s) failed: %s\n", ctl_path, strerror(errno));
        return 1;
    }

    /* Restore HMAC-SHA256 verified persisted App Profiles & Permanent HDC mode fail-closed */
    {
        int rrc = apply_persisted_profiles(ctl_fd, prof_conf);
        if (rrc != 0) {
            fprintf(stderr, "omnisud: failed to restore persisted profiles (%s): %s\n",
                    prof_conf, strerror(-rrc));
            close(ctl_fd);
            return 1;
        }
        rrc = load_hdc_config(hdc_conf, &perm_hdc);
        if (rrc != 0) {
            fprintf(stderr, "omnisud: failed to load persisted hdc config (%s): %s\n",
                    hdc_conf, strerror(-rrc));
            close(ctl_fd);
            return 1;
        }
        if (perm_hdc) {
            struct omnisu_hdc_mode_req hreq = {
                .mode = OMNISU_HDC_MODE_PERMANENT,
                .ttl_seconds = 0U,
                .max_sessions = 0U,
                .persist_flag = 1U,
            };
            if (ioctl(ctl_fd, OMNISU_IOC_SET_HDC_MODE, &hreq) != 0) {
                fprintf(stderr, "omnisud: failed to apply persisted permanent hdc mode: %s\n",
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
            fprintf(stderr, "omnisud: bind %s failed: %s\n", sock_path, strerror(bind_errno));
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

    if (omnisu_reaper_init(&reaper) != 0) {
        fprintf(stderr, "omnisud: failed to initialize SIGCHLD self-pipe reaper: %s\n", strerror(errno));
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
        (void)omnisu_daemon_run_loop(srv_fd, &reaper, OMNISU_DAEMON_ACCEPT_BATCH_MAX,
                                    daemon_on_client_accept, &dctx, NULL);
    }

    omnisu_reaper_destroy(&reaper);
    close(srv_fd);
    (void)unlink(sock_path);
    (void)unlink(pid_path);
    return 0;
}

static int cmd_client_session(int argc, char **argv, bool is_hdc_daemon, int start_idx)
{
    const char *sock_path = getenv("OMNISU_SOCK_PATH");
    bool strict_hdc = false;
    struct omnisu_wire_req req;
    struct omnisu_wire_resp resp;
    struct sockaddr_un addr;
    int sfd;
    int i;

    if (!sock_path || sock_path[0] == '\0')
        sock_path = OMNISU_DEFAULT_SOCK_PATH;

    memset(&req, 0, sizeof(req));
    req.magic = OMNISU_WIRE_MAGIC;
    req.is_hdc_daemon = is_hdc_daemon ? 1U : 0U;
    if (!getcwd(req.cwd, sizeof(req.cwd))) {
        if (errno == ERANGE) {
            fprintf(stderr, "omnisu: current working directory path exceeds %zu bytes\n",
                    sizeof(req.cwd) - 1U);
            return 2;
        }
        strcpy(req.cwd, "/");
    }

    for (i = start_idx; i < argc; i++) {
        if (strcmp(argv[i], "--sock") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "omnisu: missing value for --sock\n");
                return 2;
            }
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--strict") == 0) {
            strict_hdc = true;
        } else if (strcmp(argv[i], "-c") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "omnisu: missing value for -c\n");
                return 2;
            }
            req.has_cmd = 1U;
            if (omnisu_copy_cstr_exact(req.cmd, sizeof(req.cmd), argv[++i]) != 0) {
                fprintf(stderr, "omnisu: command exceeds maximum %zu bytes\n", sizeof(req.cmd) - 1U);
                return 2;
            }
        }
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (omnisu_copy_cstr_exact(addr.sun_path, sizeof(addr.sun_path), sock_path) != 0) {
        fprintf(stderr, "omnisu: socket path exceeds maximum %zu bytes\n", sizeof(addr.sun_path) - 1U);
        return 2;
    }

    sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sfd < 0)
        return 1;

    if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sfd);
        if (is_hdc_daemon && !strict_hdc)
            goto fallback_unpriv_shell;
        fprintf(stderr, "omnisu: broker unavailable (%s)\n", sock_path);
        return 13;
    }

    if (send_req_with_stdio(sfd, &req) != 0 ||
        omnisu_wire_recv_all(sfd, &resp, sizeof(resp)) != 0 ||
        resp.magic != OMNISU_WIRE_MAGIC) {
        close(sfd);
        return 1;
    }
    close(sfd);

    if (resp.decision_errno != 0) {
        if (is_hdc_daemon && !strict_hdc)
            goto fallback_unpriv_shell;
        fprintf(stderr, "omnisu: permission denied (errno=%d)\n", -resp.decision_errno);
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
    const char *ctl_path = OMNISU_DEFAULT_CTL_DEV;
    bool as_json = false;
    struct omnisu_info_resp info;
    int fd;
    int i;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc)
            ctl_path = argv[++i];
        else if (strcmp(argv[i], "--json") == 0)
            as_json = true;
    }
    fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
    if (fd < 0) {
        fprintf(stderr, "omnisu status: open control channel (%s) failed: %s\n", ctl_path, strerror(errno));
        return 1;
    }
    if (ioctl(fd, OMNISU_IOC_GET_INFO, &info) != 0) {
        fprintf(stderr, "omnisu status: ioctl failed: %s\n", strerror(errno));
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
    const char *ctl_path = OMNISU_DEFAULT_CTL_DEV;
    const char *conf_path = OMNISU_DEFAULT_HDC_CONF;
    struct omnisu_hdc_mode_req req;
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
            req.mode = OMNISU_HDC_MODE_OFF;
            mode_chosen = true;
        } else if (strcmp(argv[i], "--ttl") == 0 && i + 1 < argc) {
            req.mode = OMNISU_HDC_MODE_TTL;
            req.ttl_seconds = (uint32_t)strtoul(argv[++i], NULL, 10);
            mode_chosen = true;
        } else if (strcmp(argv[i], "--boot") == 0) {
            req.mode = OMNISU_HDC_MODE_BOOT;
            mode_chosen = true;
        } else if (strcmp(argv[i], "--permanent") == 0) {
            req.mode = OMNISU_HDC_MODE_PERMANENT;
            req.persist_flag = 1U;
            mode_chosen = true;
        } else if (strcmp(argv[i], "--max-sessions") == 0 && i + 1 < argc) {
            req.max_sessions = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--apply-persist") == 0) {
            apply_persist = true;
        }
    }

    fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
    if (fd < 0) {
        fprintf(stderr, "omnisu hdc-root: open control channel (%s) failed: %s\n", ctl_path, strerror(errno));
        return 1;
    }

    if (apply_persist) {
        bool perm = false;
        int lrc = load_hdc_config(conf_path, &perm);
        if (lrc != 0) {
            fprintf(stderr, "omnisu hdc-root: corrupt config (%d), keeping OFF\n", -lrc);
            close(fd);
            return 1;
        }
        if (perm) {
            req.mode = OMNISU_HDC_MODE_PERMANENT;
            req.persist_flag = 1U;
            if (ioctl(fd, OMNISU_IOC_SET_HDC_MODE, &req) != 0) {
                close(fd);
                return 1;
            }
        }
        close(fd);
        return 0;
    }

    if (!mode_chosen) {
        close(fd);
        fprintf(stderr, "omnisu hdc-root: specify --off, --ttl <sec>, --boot, or --permanent\n");
        return 2;
    }

    if (ioctl(fd, OMNISU_IOC_SET_HDC_MODE, &req) != 0) {
        fprintf(stderr, "omnisu hdc-root: ioctl failed: %s\n", strerror(errno));
        close(fd);
        return 1;
    }
    close(fd);

    /* Update persisted state so --permanent survives reboot while --off/--ttl/--boot clear it */
    if (persist_hdc_config(conf_path, req.mode == OMNISU_HDC_MODE_PERMANENT) != 0) {
        fprintf(stderr, "omnisu hdc-root: warning: failed to update %s\n", conf_path);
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
        (size_t)st.st_size > OMNISU_CMS_MAX_DER_LEN) {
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
    const char *env_ca = getenv("OMNISU_DEFAULT_ROOT_CA_DER");

    if (env_ca && env_ca[0] == '/' && strstr(env_ca, "..") == NULL)
        return env_ca;
    return OMNISU_DEFAULT_ROOT_CA_DER;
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
                                  struct omnisu_cms_verify_result *out_res,
                                  uint8_t **out_kbuf, size_t *out_klen, bool *out_kbuf_is_hap)
{
    struct stat st;
    struct omnisu_cms_verify_opts vopts;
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
        vopts.flags |= OMNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR;

    if (cms_raw)
        rc = omnisu_cms_parse_signed_data_opts((const uint8_t *)mapped, (size_t)st.st_size,
                                              &vopts, out_res);
    else
        rc = omnisu_hap_parse_and_verify_opts((const uint8_t *)mapped, (size_t)st.st_size,
                                             &vopts, out_res);
    free(anchor_buf);

    if (rc == 0 && out_kbuf && out_klen) {
        bool send_hap = (!cms_raw && (size_t)st.st_size <= OMNISU_MAX_CMS_VERIFY_BYTES);
        size_t copy_off = send_hap ? 0U : out_res->cms_off;
        size_t copy_len = send_hap ? (size_t)st.st_size : out_res->cms_len;

        if (copy_len == 0U || copy_len > OMNISU_MAX_CMS_VERIFY_BYTES) {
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
    const char *ctl_path = OMNISU_DEFAULT_CTL_DEV;
    const char *prof_conf = OMNISU_DEFAULT_PROF_CONF;
    const char *op;
    struct omnisu_app_profile prof;
    bool set_mgr = false;
    bool uid_given = false;
    int fd;
    int i;

    if (argc < 3)
        return 2;
    op = argv[2];

    memset(&prof, 0, sizeof(prof));
    prof.version = OMNISU_ABI_VERSION;
    prof.flags = OMNISU_PROF_FLAG_ALLOW_SU | OMNISU_PROF_FLAG_GLOBAL_MNT_NS;
    prof.target_uid = 0U;
    prof.target_gid = 0U;
    prof.capabilities = OMNISU_CAP_FULL_SET;
    prof.token_mode = OMNISU_TOKEN_BIND_SYSTEM_CORE;
    snprintf(prof.bundle_name, sizeof(prof.bundle_name), "%s", "org.omnisu.custom");
    snprintf(prof.selinux_domain, sizeof(prof.selinux_domain), "%s", OMNISU_DEFAULT_ROOT_DOMAIN);

    const char *hap_path_arg = NULL;
    const char *env_root_ca = getenv("OMNISU_ROOT_CA_DER");
    const char *hap_root_ca_arg = (env_root_ca && env_root_ca[0] != '\0') ? env_root_ca : NULL;
    bool hap_req_ca = env_flag_enabled("OMNISU_REQUIRE_ROOT_CA");
    int64_t hap_now_epoch = 0;

    for (i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu profile: missing value for --dev\n"); return 2; }
            ctl_path = argv[++i];
        } else if (strcmp(argv[i], "--prof-conf") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu profile: missing value for --prof-conf\n"); return 2; }
            prof_conf = argv[++i];
        } else if (strcmp(argv[i], "--uid") == 0) {
            if (i + 1 >= argc || !parse_u32_exact(argv[++i], &prof.app_uid)) {
                fprintf(stderr, "omnisu profile: invalid --uid\n");
                return 2;
            }
            uid_given = true;
        } else if (strcmp(argv[i], "--target-uid") == 0) {
            if (i + 1 >= argc || !parse_u32_exact(argv[++i], &prof.target_uid)) {
                fprintf(stderr, "omnisu profile: invalid --target-uid\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--target-gid") == 0) {
            if (i + 1 >= argc || !parse_u32_exact(argv[++i], &prof.target_gid)) {
                fprintf(stderr, "omnisu profile: invalid --target-gid\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--caps") == 0) {
            char *end = NULL;
            unsigned long long v;
            if (i + 1 >= argc || argv[i + 1][0] == '\0' || argv[i + 1][0] == '-') {
                fprintf(stderr, "omnisu profile: invalid --caps\n");
                return 2;
            }
            errno = 0;
            v = strtoull(argv[++i], &end, 0);
            if (errno == ERANGE || !end || *end != '\0') {
                fprintf(stderr, "omnisu profile: invalid --caps\n");
                return 2;
            }
            prof.capabilities = (uint64_t)v;
        } else if (strcmp(argv[i], "--bundle") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu profile: missing value for --bundle\n"); return 2; }
            if (omnisu_copy_cstr_exact(prof.bundle_name, sizeof(prof.bundle_name), argv[++i]) != 0) {
                fprintf(stderr, "omnisu profile: --bundle exceeds maximum length\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--domain") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu profile: missing value for --domain\n"); return 2; }
            if (omnisu_copy_cstr_exact(prof.selinux_domain, sizeof(prof.selinux_domain), argv[++i]) != 0) {
                fprintf(stderr, "omnisu profile: --domain exceeds maximum length\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--allow-su") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu profile: missing value for --allow-su\n"); return 2; }
            if (atoi(argv[++i]) == 0)
                prof.flags &= ~OMNISU_PROF_FLAG_ALLOW_SU;
            else
                prof.flags |= OMNISU_PROF_FLAG_ALLOW_SU;
        } else if (strcmp(argv[i], "--unmount") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu profile: missing value for --unmount\n"); return 2; }
            if (atoi(argv[++i]) != 0) {
                prof.flags |= OMNISU_PROF_FLAG_UNMOUNT_MODULES;
                prof.flags &= ~OMNISU_PROF_FLAG_GLOBAL_MNT_NS;
            }
        } else if (strcmp(argv[i], "--manager") == 0) {
            set_mgr = true;
        } else if (strcmp(argv[i], "--cert-sha256") == 0) {
            if (i + 1 >= argc || omnisu_hap_parse_hex_sha256(argv[++i], prof.cert_sha256) != 0) {
                fprintf(stderr, "omnisu profile: invalid --cert-sha256 (expect 64 hex chars)\n");
                return 2;
            }
            prof.flags |= OMNISU_PROF_FLAG_VERIFY_CERT_SHA256;
        } else if (strcmp(argv[i], "--hap") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu profile: missing value for --hap\n"); return 2; }
            hap_path_arg = argv[++i];
        } else if (strcmp(argv[i], "--root-ca") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu profile: missing value for --root-ca\n"); return 2; }
            hap_root_ca_arg = argv[++i];
        } else if (strcmp(argv[i], "--require-root-ca") == 0) {
            hap_req_ca = true;
        } else if (strcmp(argv[i], "--check-time") == 0) {
            time_t now_t = time(NULL);
            if (now_t <= 0) {
                fprintf(stderr, "omnisu profile: wall-clock unavailable for --check-time\n");
                return 1;
            }
            hap_now_epoch = (int64_t)now_t;
        } else if (strcmp(argv[i], "--now-epoch") == 0) {
            if (i + 1 >= argc || !parse_positive_i64_exact(argv[++i], &hap_now_epoch)) {
                fprintf(stderr, "omnisu profile: invalid --now-epoch\n");
                return 2;
            }
        } else {
            fprintf(stderr, "omnisu profile: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (hap_path_arg) {
        struct omnisu_cms_verify_result hres;
        if (verify_hap_or_cms_file(hap_path_arg, false, hap_root_ca_arg, hap_req_ca,
                                   hap_now_epoch, &hres, NULL, NULL, NULL) != 0) {
            fprintf(stderr, "omnisu profile: --hap cryptographic verification failed\n");
            return 1;
        }
        memcpy(prof.cert_sha256, hres.leaf_cert_sha256, OMNISU_SHA256_BYTES);
        prof.flags |= OMNISU_PROF_FLAG_VERIFY_CERT_SHA256;
    }

    if (strcmp(op, "apply-persist") == 0) {
        int rc;
        fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
        if (fd < 0)
            return 1;
        rc = apply_persisted_profiles(fd, prof_conf);
        if (rc != 0) {
            fprintf(stderr, "omnisu profile apply-persist: failed (%s): %s\n",
                    prof_conf, strerror(-rc));
        }
        close(fd);
        return (rc == 0) ? 0 : 1;
    }

    if (!uid_given)
        return 2;

    fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
    if (fd < 0)
        return 1;

    if (strcmp(op, "set") == 0) {
        struct omnisu_profile_tx_ops tx_ops = {
            .get_kernel_fn = cli_prof_get_kernel,
            .get_manager_uid_fn = cli_prof_get_manager_uid,
            .upsert_kernel_fn = cli_prof_upsert_kernel,
            .delete_kernel_fn = cli_prof_delete_kernel,
            .save_conf_fn = NULL,
            .udata = &fd,
        };
        struct omnisu_profile_tx_result tx_res;
        int trc = omnisu_profile_tx_set(prof_conf, NULL, &prof, set_mgr, &tx_ops, &tx_res);
        if (trc != 0) {
            fprintf(stderr,
                    "omnisu profile set: failed (%s) rc=%d sync=%s rollback_rc=%d\n",
                    prof_conf, trc, prof_tx_sync_name(tx_res.sync_state), tx_res.rollback_rc);
            close(fd);
            return 1;
        }
    } else if (strcmp(op, "del") == 0) {
        struct omnisu_profile_tx_ops tx_ops = {
            .get_kernel_fn = cli_prof_get_kernel,
            .get_manager_uid_fn = cli_prof_get_manager_uid,
            .upsert_kernel_fn = cli_prof_upsert_kernel,
            .delete_kernel_fn = cli_prof_delete_kernel,
            .save_conf_fn = NULL,
            .udata = &fd,
        };
        struct omnisu_profile_tx_result tx_res;
        int trc = omnisu_profile_tx_delete(prof_conf, NULL, prof.app_uid, &tx_ops, &tx_res);
        if (trc != 0) {
            fprintf(stderr,
                    "omnisu profile del: failed (%s) rc=%d sync=%s rollback_rc=%d "
                    "kernel_absent=%d disk_had_entry=%d\n",
                    prof_conf, trc, prof_tx_sync_name(tx_res.sync_state), tx_res.rollback_rc,
                    tx_res.kernel_already_absent ? 1 : 0, tx_res.disk_had_entry ? 1 : 0);
            close(fd);
            return 1;
        }
    } else if (strcmp(op, "get") == 0) {
        if (ioctl(fd, OMNISU_IOC_GET_PROFILE, &prof) != 0) {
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
    const char *ctl_path = OMNISU_DEFAULT_CTL_DEV;
    struct omnisu_audit_record rec;
    int fd;
    int i;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc)
            ctl_path = argv[++i];
    }
    fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
    if (fd < 0)
        return 1;
    while (ioctl(fd, OMNISU_IOC_POP_AUDIT, &rec) == 0) {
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

    printf("OMNISU_ID_PROBE uid=%u euid=%u gid=%u egid=%u cap_eff=0x%016" PRIx64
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
    const char *img_path = OMNISU_STAGE_LIBS_IMG;
    const char *manifest_path = OMNISU_STAGE_LIBS_MANIFEST;
    const char *hmac_key = NULL;
    const char *mountpoint = OMNISU_STAGE_LIBS_MNT;
    const char *ctl_path = NULL;
    bool strict_ro = true;
    bool detach_fallback = false;
    const char *op;

    if (argc < 3) {
        fprintf(stderr, "Usage: omnisu stage-libs {verify|mount|umount|status} [opts]\n");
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
        int rc = omnisu_stage_verify_image_file(img_path, manifest_path, hmac_key, strict_ro, digest);
        if (rc != 0) {
            fprintf(stderr, "omnisu stage-libs verify failed: rc=%d\n", rc);
            return 1;
        }
        printf("OMNISU_STAGE_LIBS_VERIFY=OK sha256=");
        for (size_t k = 0U; k < sizeof(digest); k++)
            printf("%02x", (unsigned)digest[k]);
        printf("\n");
        return 0;
    }
    if (strcmp(op, "mount") == 0) {
        struct omnisu_stage_mount_status mst;
        int rc = omnisu_stage_erofs_mount_ex(img_path, manifest_path, hmac_key,
                                            mountpoint, ctl_path, strict_ro, &mst);
        if (rc != 0) {
            fprintf(stderr,
                    "omnisu stage-libs mount failed: rc=%d rollback_rc=%d state=%s "
                    "reason=%u mcnt=%d foreign_top=%d\n",
                    mst.primary_rc, mst.rollback_rc,
                    omnisu_stage_rollback_state_name(mst.rollback_state),
                    (unsigned)mst.fail_reason, mst.observed_mount_count,
                    mst.foreign_top_mount ? 1 : 0);
            return 1;
        }
        printf("OMNISU_STAGE_LIBS_MOUNT=OK target=%s\n", mountpoint);
        return 0;
    }
    if (strcmp(op, "umount") == 0) {
        int rc = omnisu_stage_erofs_umount_ctl(mountpoint, ctl_path, detach_fallback);
        if (rc != 0) {
            fprintf(stderr, "omnisu stage-libs umount failed: rc=%d\n", rc);
            return 1;
        }
        printf("OMNISU_STAGE_LIBS_UMOUNT=OK target=%s\n", mountpoint);
        return 0;
    }
    if (strcmp(op, "status") == 0) {
        char dev[128] = { 0 };
        bool is_ro_erofs = false;
        int mounted = omnisu_stage_is_mounted(mountpoint, dev, sizeof(dev), &is_ro_erofs);
        if (mounted < 0)
            return 1;
        printf("mounted=%d ro_erofs=%d dev=%s target=%s\n",
               mounted, is_ro_erofs ? 1 : 0, dev[0] ? dev : "none", mountpoint);
        return 0;
    }

    fprintf(stderr, "omnisu stage-libs: unknown subcommand '%s'\n", op);
    return 2;
}

static int cmd_hap_verify(int argc, char **argv)
{
    const char *file_path = NULL;
    const char *env_root_ca = getenv("OMNISU_ROOT_CA_DER");
    const char *root_ca_path = (env_root_ca && env_root_ca[0] != '\0') ? env_root_ca : NULL;
    const char *expect_hex = NULL;
    const char *ctl_path = OMNISU_DEFAULT_CTL_DEV;
    bool cms_raw = false;
    bool bind_mgr = false;
    bool require_root_ca = env_flag_enabled("OMNISU_REQUIRE_ROOT_CA");
    int64_t now_epoch = 0;
    uint32_t bind_uid = 0U;
    struct omnisu_cms_verify_result res;
    uint8_t expect_sha[32];
    uint8_t *kbuf = NULL;
    size_t klen = 0U;
    bool kbuf_is_hap = false;
    char hex_out[65];
    int rc;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--file") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu hap-verify: missing value for --file\n"); return 2; }
            file_path = argv[++i];
        } else if (strcmp(argv[i], "--root-ca") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu hap-verify: missing value for --root-ca\n"); return 2; }
            root_ca_path = argv[++i];
        } else if (strcmp(argv[i], "--require-root-ca") == 0) {
            require_root_ca = true;
        } else if (strcmp(argv[i], "--check-time") == 0) {
            time_t now_t = time(NULL);
            if (now_t <= 0) {
                fprintf(stderr, "omnisu hap-verify: wall-clock unavailable for --check-time\n");
                return 1;
            }
            now_epoch = (int64_t)now_t;
        } else if (strcmp(argv[i], "--now-epoch") == 0) {
            if (i + 1 >= argc || !parse_positive_i64_exact(argv[++i], &now_epoch)) {
                fprintf(stderr, "omnisu hap-verify: invalid --now-epoch\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--cms-raw") == 0) {
            cms_raw = true;
        } else if (strcmp(argv[i], "--expect-sha256") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu hap-verify: missing value for --expect-sha256\n"); return 2; }
            expect_hex = argv[++i];
        } else if (strcmp(argv[i], "--bind-manager-uid") == 0) {
            if (i + 1 >= argc || !parse_u32_exact(argv[++i], &bind_uid)) {
                fprintf(stderr, "omnisu hap-verify: invalid --bind-manager-uid\n");
                return 2;
            }
            bind_mgr = true;
        } else if (strcmp(argv[i], "--dev") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu hap-verify: missing value for --dev\n"); return 2; }
            ctl_path = argv[++i];
        } else {
            fprintf(stderr, "omnisu hap-verify: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!file_path) {
        fprintf(stderr, "Usage: omnisu hap-verify --file <path> [--root-ca DER] [--require-root-ca] [--check-time|--now-epoch SEC] [--cms-raw] [--expect-sha256 HEX] [--bind-manager-uid UID]\n");
        return 2;
    }
    memset(expect_sha, 0, sizeof(expect_sha));
    if (expect_hex && omnisu_hap_parse_hex_sha256(expect_hex, expect_sha) != 0) {
        fprintf(stderr, "omnisu hap-verify: invalid --expect-sha256\n");
        return 2;
    }

    rc = verify_hap_or_cms_file(file_path, cms_raw, root_ca_path,
                                require_root_ca, now_epoch, &res,
                                bind_mgr ? &kbuf : NULL,
                                bind_mgr ? &klen : NULL,
                                bind_mgr ? &kbuf_is_hap : NULL);
    if (rc != 0) {
        fprintf(stderr, "omnisu hap-verify: rejected rc=%d%s\n", rc,
                (rc == -EACCES && require_root_ca) ? " (trusted --root-ca anchor required/mismatch)"
                : (rc == -EKEYEXPIRED) ? " (certificate expired or not yet valid)" : "");
        free(kbuf);
        return 1;
    }

    if (expect_hex && !omnisu_hap_ct_memeq(res.leaf_cert_sha256, expect_sha, 32U)) {
        fprintf(stderr, "omnisu hap-verify: leaf cert SHA-256 mismatch\n");
        free(kbuf);
        return 1;
    }

    if (bind_mgr) {
        struct omnisu_cert_verify_req creq;
        int fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);

        if (fd < 0) {
            fprintf(stderr, "omnisu hap-verify: open ctl failed: %s\n", strerror(errno));
            free(kbuf);
            return 1;
        }
        memset(&creq, 0, sizeof(creq));
        creq.abi_version = OMNISU_ABI_VERSION;
        creq.flags = OMNISU_CERT_VERIFY_FLAG_BIND_MANAGER |
                     (kbuf_is_hap ? OMNISU_CERT_VERIFY_FLAG_INPUT_IS_HAP : 0U);
        creq.target_uid = bind_uid;
        creq.payload_len = (uint32_t)klen;
        creq.payload_ptr = (uint64_t)(uintptr_t)kbuf;
        if (expect_hex)
            memcpy(creq.expected_sha256, expect_sha, 32U);
        if (ioctl(fd, OMNISU_IOC_VERIFY_MANAGER_CERT, &creq) != 0 ||
            creq.verify_errno != 0 ||
            !omnisu_hap_ct_memeq(creq.extracted_sha256, res.leaf_cert_sha256, 32U)) {
            fprintf(stderr, "omnisu hap-verify: kernel bind failed (errno=%d verify=%d)\n",
                    errno, creq.verify_errno);
            close(fd);
            free(kbuf);
            return 1;
        }
        close(fd);
    }

    free(kbuf);
    omnisu_hap_format_hex_sha256(res.leaf_cert_sha256, hex_out);
    printf("OMNISU_HAP_VERIFY=OK mode=%s certs=%u signers=%u econtent_digest=%s sig=%s chain=%s chain_depth=%u merkle=%s anchor=%s time=%s leaf_sha256=%s kernel_bound=%d\n",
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
    const char *ctl_path = OMNISU_DEFAULT_CTL_DEV;
    const char *op;
    struct omnisu_sepol_req req;
    bool require_live = false;
    const char *pos[4] = { NULL, NULL, NULL, NULL };
    int npos = 0;
    int fd;

    if (argc < 3) {
        fprintf(stderr, "Usage: omnisu sepolicy {status|check-domain CTX|add SRC TGT CLASS PERM|del SRC TGT CLASS PERM|list|export-cil}\n");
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

    fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
    if (fd < 0) {
        fprintf(stderr, "omnisu sepolicy: open ctl failed: %s\n", strerror(errno));
        return 1;
    }

    memset(&req, 0, sizeof(req));
    req.abi_version = OMNISU_ABI_VERSION;
    if (require_live)
        req.flags |= OMNISU_SEPOL_FLAG_REQUIRE_LIVE_CTX;

    if (strcmp(op, "status") == 0) {
        req.cmd = OMNISU_SEPOL_CMD_GET_STATUS;
        if (ioctl(fd, OMNISU_IOC_SEPOLICY_OP, &req) != 0) {
            close(fd);
            return 1;
        }
        printf("sepol_resolver=%u omnisu_root_live=%u omnisu_root_secid=%u rules=%u\n",
               (req.status_flags & OMNISU_SEPOL_STATUS_RESOLVER_READY) ? 1U : 0U,
               (req.status_flags & OMNISU_SEPOL_STATUS_OMNISU_ROOT_LIVE) ? 1U : 0U,
               req.resolved_secid, req.total_rules);
        close(fd);
        return 0;
    }

    if (strcmp(op, "check-domain") == 0) {
        if (npos < 1) {
            close(fd);
            return 2;
        }
        req.cmd = OMNISU_SEPOL_CMD_CHECK_DOMAIN;
        if (omnisu_copy_cstr_exact(req.src_domain, sizeof(req.src_domain), pos[0]) != 0) {
            fprintf(stderr, "omnisu sepolicy: domain exceeds maximum length\n");
            close(fd);
            return 2;
        }
        if (ioctl(fd, OMNISU_IOC_SEPOLICY_OP, &req) != 0) {
            fprintf(stderr, "omnisu sepolicy: domain '%s' not live (errno=%d)\n", pos[0], errno);
            close(fd);
            return 1;
        }
        printf("OMNISU_SEPOL_DOMAIN_LIVE=1 ctx=%s secid=%u\n", pos[0], req.resolved_secid);
        close(fd);
        return 0;
    }

    if (strcmp(op, "add") == 0 || strcmp(op, "del") == 0) {
        if (npos < 4) {
            close(fd);
            return 2;
        }
        req.cmd = (strcmp(op, "add") == 0) ? OMNISU_SEPOL_CMD_ADD_RULE : OMNISU_SEPOL_CMD_DEL_RULE;
        req.rule_op = OMNISU_SEPOL_RULE_ALLOW;
        if (omnisu_copy_cstr_exact(req.src_domain, sizeof(req.src_domain), pos[0]) != 0 ||
            omnisu_copy_cstr_exact(req.tgt_type, sizeof(req.tgt_type), pos[1]) != 0 ||
            omnisu_copy_cstr_exact(req.tclass, sizeof(req.tclass), pos[2]) != 0 ||
            omnisu_copy_cstr_exact(req.perm, sizeof(req.perm), pos[3]) != 0) {
            fprintf(stderr, "omnisu sepolicy %s: argument exceeds maximum length\n", op);
            close(fd);
            return 2;
        }
        if (ioctl(fd, OMNISU_IOC_SEPOLICY_OP, &req) != 0) {
            fprintf(stderr, "omnisu sepolicy %s failed: errno=%d\n", op, errno);
            close(fd);
            return 1;
        }
        printf("OMNISU_SEPOL_%s=OK total_rules=%u\n",
               strcmp(op, "add") == 0 ? "ADD" : "DEL", req.total_rules);
        close(fd);
        return 0;
    }

    if (strcmp(op, "list") == 0 || strcmp(op, "export-cil") == 0) {
        bool as_cil = (strcmp(op, "export-cil") == 0);
        req.cmd = OMNISU_SEPOL_CMD_GET_RULE_AT;
        req.index = 0U;
        if (ioctl(fd, OMNISU_IOC_SEPOLICY_OP, &req) != 0) {
            close(fd);
            return 1;
        }
        for (uint32_t idx = 0U; idx < req.total_rules; idx++) {
            struct omnisu_sepol_req item;
            memset(&item, 0, sizeof(item));
            item.abi_version = OMNISU_ABI_VERSION;
            item.cmd = OMNISU_SEPOL_CMD_GET_RULE_AT;
            item.index = idx;
            if (ioctl(fd, OMNISU_IOC_SEPOLICY_OP, &item) == 0) {
                if (as_cil && item.rule_op == OMNISU_SEPOL_RULE_ALLOW)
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

static int parse_strict_u32_anybase(const char *s, uint32_t *out)
{
    char *end = NULL;
    unsigned long v;

    if (!s || !out || s[0] == '\0' || s[0] == '-' || s[0] == '+' || s[0] == ' ' || s[0] == '\t')
        return -EINVAL;
    errno = 0;
    v = strtoul(s, &end, 0);
    if (errno != 0 || !end || end == s || *end != '\0' || v > (unsigned long)UINT32_MAX)
        return -EINVAL;
    *out = (uint32_t)v;
    return 0;
}

static int cmd_ns_policy(int argc, char **argv)
{
    const char *ctl_path = OMNISU_DEFAULT_CTL_DEV;
    const char *op;
    struct omnisu_ns_policy_req req;
    int fd;

    if (argc < 3) {
        fprintf(stderr, "Usage: omnisu ns-policy {status|add|del|query|clear} [--dev PATH] "
                        "[--tag NAME] [--user-ns INO] [--pid-ns INO] [--mnt-ns INO] "
                        "[--uid UID] [--host-uid UID]\n");
        return 2;
    }
    op = argv[2];
    memset(&req, 0, sizeof(req));
    req.abi_version = OMNISU_ABI_VERSION;
    req.entry.version = OMNISU_NS_WHITELIST_ABI_V1;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--dev") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu ns-policy: missing value for --dev\n"); return 2; }
            ctl_path = argv[++i];
        } else if (strcmp(argv[i], "--tag") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "omnisu ns-policy: missing value for --tag\n"); return 2; }
            if (omnisu_copy_cstr_exact(req.entry.container_tag, sizeof(req.entry.container_tag), argv[++i]) != 0) {
                fprintf(stderr, "omnisu ns-policy: --tag too long\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--user-ns") == 0) {
            if (i + 1 >= argc || parse_strict_u32_anybase(argv[++i], &req.entry.user_ns_inum) != 0) {
                fprintf(stderr, "omnisu ns-policy: invalid --user-ns value\n");
                return 2;
            }
            req.entry.flags |= OMNISU_NS_FLAG_MATCH_USER_NS;
        } else if (strcmp(argv[i], "--pid-ns") == 0) {
            if (i + 1 >= argc || parse_strict_u32_anybase(argv[++i], &req.entry.pid_ns_inum) != 0) {
                fprintf(stderr, "omnisu ns-policy: invalid --pid-ns value\n");
                return 2;
            }
            req.entry.flags |= OMNISU_NS_FLAG_MATCH_PID_NS;
        } else if (strcmp(argv[i], "--mnt-ns") == 0) {
            if (i + 1 >= argc || parse_strict_u32_anybase(argv[++i], &req.entry.mnt_ns_inum) != 0) {
                fprintf(stderr, "omnisu ns-policy: invalid --mnt-ns value\n");
                return 2;
            }
            req.entry.flags |= OMNISU_NS_FLAG_MATCH_MNT_NS;
        } else if (strcmp(argv[i], "--uid") == 0) {
            if (i + 1 >= argc || parse_strict_u32_anybase(argv[++i], &req.entry.container_uid) != 0) {
                fprintf(stderr, "omnisu ns-policy: invalid --uid value\n");
                return 2;
            }
            req.entry.flags |= OMNISU_NS_FLAG_MATCH_CONTAINER_UID;
        } else if (strcmp(argv[i], "--host-uid") == 0) {
            if (i + 1 >= argc || parse_strict_u32_anybase(argv[++i], &req.entry.host_mapped_uid) != 0) {
                fprintf(stderr, "omnisu ns-policy: invalid --host-uid value\n");
                return 2;
            }
            req.entry.flags |= OMNISU_NS_FLAG_MATCH_CONTAINER_UID;
        } else {
            fprintf(stderr, "omnisu ns-policy: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (strcmp(op, "status") == 0) {
        req.cmd = OMNISU_NS_CMD_GET_STATUS;
    } else if (strcmp(op, "add") == 0) {
        req.cmd = OMNISU_NS_CMD_ADD_RULE;
    } else if (strcmp(op, "del") == 0) {
        req.cmd = OMNISU_NS_CMD_DEL_RULE;
    } else if (strcmp(op, "query") == 0) {
        req.cmd = OMNISU_NS_CMD_QUERY_RULE;
    } else if (strcmp(op, "clear") == 0) {
        req.cmd = OMNISU_NS_CMD_CLEAR_RULES;
    } else {
        fprintf(stderr, "omnisu ns-policy: unknown op '%s'\n", op);
        return 2;
    }

    fd = omnisu_open_ctl_fd(ctl_path, OMNISU_ROLE_ROOT_CLI);
    if (fd < 0) {
        fprintf(stderr, "omnisu ns-policy: open ctl failed: %s\n", strerror(errno));
        return 1;
    }
    if (ioctl(fd, OMNISU_IOC_NS_POLICY_OP, &req) != 0) {
        int err = errno;
        fprintf(stderr, "omnisu ns-policy %s rejected: %s (errno=%d)\n", op, strerror(err), err);
        close(fd);
        return 1;
    }
    close(fd);
    printf("OMNISU_NS_POLICY feature_enabled=%u active_rules=%u host_user_ns=%u host_pid_ns=%u rejected_non_host=%" PRIu64 "\n",
           req.feature_enabled, req.active_rule_count,
           req.host_user_ns_inum, req.host_pid_ns_inum,
           (uint64_t)req.rejected_non_host_count);
    return 0;
}

static int cmd_selftest(void)
{
    struct omnisu_app_profile p;
    struct omnisu_hdc_state st;
    struct omnisu_hdc_mode_req r = { .mode = OMNISU_HDC_MODE_PERMANENT };
    struct omnisu_caller_identity cid;
    struct omnisu_ns_policy_req nreq;

    memset(&p, 0, sizeof(p));
    p.version = OMNISU_ABI_VERSION;
    p.flags = OMNISU_PROF_FLAG_ALLOW_SU;
    strcpy(p.bundle_name, "org.omnisu.selftest");
    strcpy(p.selinux_domain, OMNISU_DEFAULT_ROOT_DOMAIN);
    if (omnisu_validate_profile(&p) != 0)
        return 1;
    p.flags |= OMNISU_PROF_FLAG_CONTAINER_NS_ALLOW;
    if (omnisu_validate_profile(&p) != -EOPNOTSUPP)
        return 1;

    memset(&cid, 0, sizeof(cid));
    cid.uid = 0U;
    cid.euid = 0U;
    cid.tgid = 100U;
    cid.secid = 1U;
    strcpy(cid.secontext, OMNISU_DEFAULT_ROOT_DOMAIN);
    if (!omnisu_caller_is_host_ns(&cid) || omnisu_caller_allowed_roles(&cid, ~0U) == OMNISU_ROLE_NONE)
        return 1;
    cid.pid_ns_level = 1U;
    if (omnisu_caller_is_host_ns(&cid) || omnisu_caller_allowed_roles(&cid, ~0U) != OMNISU_ROLE_NONE)
        return 1;

    memset(&nreq, 0, sizeof(nreq));
    nreq.abi_version = OMNISU_ABI_VERSION;
    nreq.cmd = OMNISU_NS_CMD_GET_STATUS;
    if (omnisu_validate_ns_policy_req(&nreq, OMNISU_ROLE_ROOT_CLI) != 0)
        return 1;
    nreq.cmd = OMNISU_NS_CMD_CLEAR_RULES;
    if (omnisu_validate_ns_policy_req(&nreq, OMNISU_ROLE_ROOT_CLI) != -EOPNOTSUPP)
        return 1;

    memset(&st, 0, sizeof(st));
    if (omnisu_hdc_apply_req_locked(&st, &r, 100ULL) != 0)
        return 1;
    if (!omnisu_hdc_try_consume_locked(&st, 200ULL))
        return 1;
    printf("OMNISU_CLI_SELFTEST=PASS abi=%u ns_isolation=fail_closed\n", OMNISU_ABI_VERSION);
    return 0;
}

int main(int argc, char **argv)
{
    const char *prog = (argc > 0 && argv[0]) ? argv[0] : "omnisu";
    const char *base = strrchr(prog, '/');

    base = base ? (base + 1) : prog;
#ifdef OMNISU_BIN_IS_DAEMON
    if (argc >= 2 && strcmp(argv[1], "--selftest") == 0)
        return cmd_selftest();
    return cmd_daemon(argc, argv, 1);
#endif
    if (strcmp(base, "omnisud") == 0) {
        if (argc >= 2 && strcmp(argv[1], "--selftest") == 0)
            return cmd_selftest();
        return cmd_daemon(argc, argv, 1);
    }
    if (strcmp(base, "su") == 0)
        return cmd_client_session(argc, argv, false, 1);

    if (argc < 2) {
        fprintf(stderr, "Usage: omnisu {daemon|su|hdc-shell|status|hdc-root|profile|audit|"
                        "resetprop|post-fs-data|boot-completed|mounts|kpm|stage-libs|"
                        "hap-verify|sepolicy|ns-policy|--selftest}\n");
        return 2;
    }

    if (strcmp(argv[1], "--selftest") == 0)
        return cmd_selftest();
    if (strcmp(argv[1], "daemon") == 0)
        return cmd_daemon(argc, argv, 2);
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
        return omnisu_cmd_resetprop(argc, argv);
    if (strcmp(argv[1], "post-fs-data") == 0)
        return omnisu_cmd_post_fs_data(argc, argv);
    if (strcmp(argv[1], "boot-completed") == 0)
        return omnisu_cmd_boot_completed(argc, argv);
    if (strcmp(argv[1], "mounts") == 0)
        return omnisu_cmd_mounts(argc, argv);
    if (strcmp(argv[1], "kpm") == 0)
        return omnisu_cmd_kpm(argc, argv);
    if (strcmp(argv[1], "stage-libs") == 0)
        return cmd_stage_libs(argc, argv);
    if (strcmp(argv[1], "hap-verify") == 0)
        return cmd_hap_verify(argc, argv);
    if (strcmp(argv[1], "sepolicy") == 0)
        return cmd_sepolicy(argc, argv);
    if (strcmp(argv[1], "ns-policy") == 0)
        return cmd_ns_policy(argc, argv);
    if (strcmp(argv[1], "id-probe") == 0)
        return cmd_id_probe();
    if (strcmp(argv[1], "file-probe") == 0)
        return cmd_file_probe(argc, argv);

    fprintf(stderr, "omnisu: unknown command '%s'\n", argv[1]);
    return 2;
}

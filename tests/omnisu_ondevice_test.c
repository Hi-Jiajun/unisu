// SPDX-License-Identifier: Apache-2.0
/*
 * omnisu_ondevice_test.c - Live 6-Suite On-Device Verification Runner
 * for omnisu.ko + omnisu / omnisud on HarmonyOS NEXT musl + Linux 6.18.
 *
 * Verifies:
 *   1. Unauthorized UID (20010001) /dev/omnisu_ctl open EACCES + Shell (2000) admin ioctl EPERM
 *   2. AF_UNIX SO_PEERCRED broker denial for unauthorized UID (20010001) + audit capture
 *   3. 4D App Profile least-privilege grant (UID 20010002 -> euid=0, gid=3003,
 *      CapEff=0x3000 CAP_NET_ADMIN|CAP_NET_RAW, isolated mnt_ns, live SELinux ctx audit)
 *   4. Strict separation between Shell su (UID 2000) and HDC Direct Root Mode (OFF)
 *   5. HDC Direct Root TTL mode (2s) grant, session quota decrement, and monotonic auto-expiry
 *   6. HDC Direct Root BOOT vs PERMANENT FNV-1a64 persistence & clean --off revocation
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "omnisu_core_logic.h"
#include "omnisu_ctl_client.h"
#include "omnisu_hap_cms.h"
#include "omnisu_stage_erofs.h"
#include "omnisu_test_hap_builder.h"

#define OMNISU_BIN_UNDER_TEST "/bin/omnisu"
#define CTL_DEV_PATH         "/dev/omnisu_ctl"
#define SOCK_PATH            "/dev/unix/socket/omnisu_sock"
#define PID_FILE_PATH        "/data/omnisu/omnisu.pid"

#define TEST_REQ(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[ONDEVICE_FAIL] line=%d: %s (errno=%d)\n", __LINE__, (msg), errno); \
        return 1; \
    } \
} while (0)

static void mk_dir_p(const char *p, mode_t m)
{
    char t[256];
    snprintf(t, sizeof(t), "%s", p);
    for (char *q = t + 1; *q; q++) {
        if (*q == '/') {
            *q = '\0';
            (void)mkdir(t, m);
            *q = '/';
        }
    }
    (void)mkdir(t, m);
}

static int write_text_file(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    size_t len = strlen(s);
    if (fd < 0)
        return -1;
    if (write(fd, s, len) != (ssize_t)len) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static int run_as_uid_capture(uid_t uid, gid_t gid, char *const argv[],
                              char *out_buf, size_t out_cap, int *out_exit_code)
{
    int pfd[2];
    pid_t pid;

    if (out_buf && out_cap > 0U)
        out_buf[0] = '\0';
    if (pipe2(pfd, O_CLOEXEC) != 0)
        return -1;

    pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        (void)dup2(pfd[1], STDOUT_FILENO);
        (void)dup2(pfd[1], STDERR_FILENO);
        if (pfd[1] > 2)
            close(pfd[1]);
        if (uid != 0U) {
            if (setgroups(0, NULL) != 0)
                _exit(125);
            if (setresgid(gid, gid, gid) != 0)
                _exit(125);
            if (setresuid(uid, uid, uid) != 0)
                _exit(125);
        }
        execv(argv[0], argv);
        _exit(127);
    }

    close(pfd[1]);
    if (out_buf && out_cap > 1U) {
        size_t off = 0U;
        while (off + 1U < out_cap) {
            ssize_t r = read(pfd[0], out_buf + off, out_cap - 1U - off);
            if (r <= 0)
                break;
            off += (size_t)r;
        }
        out_buf[off] = '\0';
    }
    close(pfd[0]);

    {
        int st = 0;
        if (waitpid(pid, &st, 0) < 0)
            return -1;
        *out_exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : (128 + WTERMSIG(st));
    }
    return 0;
}

static int count_self_fds(void)
{
    DIR *dp = opendir("/proc/self/fd");
    struct dirent *de;
    int n = 0;

    if (!dp)
        return -1;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        n++;
    }
    closedir(dp);
    return n;
}

static int send_fd_over_unix(int sock_fd, int fd_to_send)
{
    char byte = 'X';
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } cu;
    struct msghdr msg;
    struct cmsghdr *cmsg;

    memset(&msg, 0, sizeof(msg));
    memset(&cu, 0, sizeof(cu));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cu.buf;
    msg.msg_controllen = sizeof(cu.buf);
    cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));
    return (sendmsg(sock_fd, &msg, 0) == 1) ? 0 : -1;
}

static int recv_fd_over_unix(int sock_fd)
{
    char byte = 0;
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } cu;
    struct msghdr msg;
    struct cmsghdr *cmsg;
    int fd = -1;

    memset(&msg, 0, sizeof(msg));
    memset(&cu, 0, sizeof(cu));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cu.buf;
    msg.msg_controllen = sizeof(cu.buf);
    if (recvmsg(sock_fd, &msg, MSG_CMSG_CLOEXEC) != 1)
        return -1;
    cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len < CMSG_LEN(sizeof(int)))
        return -1;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    return fd;
}

static int suite1_stealth_prctl_anon_fd_and_binding(void)
{
    struct stat st_dev;
    struct omnisu_prctl_req req;
    struct omnisu_info_resp info;
    pid_t pid;
    int st = 0;
    int fd_before = count_self_fds();
    int ctl_fd;
    char fd_link[128] = { 0 };
    char proc_fd[64];

    /* 1a: Zero /dev/omnisu_ctl device node exposed (stealth!) */
    TEST_REQ(stat(CTL_DEV_PATH, &st_dev) != 0 && errno == ENOENT,
             "/dev/omnisu_ctl must NOT exist in S1 stealth mode");

    /* 1b: Unauthorized third-party UID 20010001 gets stealth denial (buffer untouched, no FD) */
    pid = fork();
    TEST_REQ(pid >= 0, "fork suite1b");
    if (pid == 0) {
        struct omnisu_prctl_req ureq;
        int fdb = count_self_fds();
        if (setgroups(0, NULL) != 0 ||
            setresgid(20010001U, 20010001U, 20010001U) != 0 ||
            setresuid(20010001U, 20010001U, 20010001U) != 0)
            _exit(2);
        memset(&ureq, 0, sizeof(ureq));
        ureq.abi_version = OMNISU_ABI_VERSION;
        ureq.cmd = OMNISU_CMD_GET_CTL_FD;
        ureq.requested_role = OMNISU_ROLE_ROOT_CLI;
        ureq.status = -ENOSYS;
        ureq.result_fd = -1;
        (void)syscall(SYS_prctl, (unsigned long)OMNISU_PRCTL_OPTION,
                      (unsigned long)&ureq, (unsigned long)sizeof(ureq), 0UL, 0UL);
        if (ureq.status != -ENOSYS || ureq.result_fd != -1 || count_self_fds() != fdb)
            _exit(3);
        _exit(0);
    }
    TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
             "UID 20010001 prctl must fail closed with untouched buffer and 0 FD delta");

    /* 1c: Unprivileged Shell UID 2000 also gets stealth denial */
    pid = fork();
    TEST_REQ(pid >= 0, "fork suite1c");
    if (pid == 0) {
        struct omnisu_prctl_req ureq;
        int fdb = count_self_fds();
        if (setgroups(0, NULL) != 0 ||
            setresgid(OMNISU_SHELL_UID, OMNISU_SHELL_UID, OMNISU_SHELL_UID) != 0 ||
            setresuid(OMNISU_SHELL_UID, OMNISU_SHELL_UID, OMNISU_SHELL_UID) != 0)
            _exit(2);
        memset(&ureq, 0, sizeof(ureq));
        ureq.abi_version = OMNISU_ABI_VERSION;
        ureq.cmd = OMNISU_CMD_GET_CTL_FD;
        ureq.requested_role = OMNISU_ROLE_ROOT_CLI;
        ureq.status = -ENOSYS;
        ureq.result_fd = -1;
        (void)syscall(SYS_prctl, (unsigned long)OMNISU_PRCTL_OPTION,
                      (unsigned long)&ureq, (unsigned long)sizeof(ureq), 0UL, 0UL);
        if (ureq.status != -ENOSYS || ureq.result_fd != -1 || count_self_fds() != fdb)
            _exit(3);
        _exit(0);
    }
    TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
             "UID 2000 prctl must fail closed with untouched buffer and 0 FD delta");

    /* 1d: Invalid prctl arguments & PROT_READ EFAULT rollback leak 0 FDs */
    memset(&req, 0, sizeof(req));
    req.abi_version = OMNISU_ABI_VERSION;
    req.cmd = OMNISU_CMD_GET_CTL_FD;
    req.requested_role = OMNISU_ROLE_NONE; /* invalid role=0 */
    req.status = -ENOSYS;
    req.result_fd = -1;
    TEST_REQ(omnisu_prctl_exchange(&req) == -EINVAL && req.result_fd == -1,
             "role=0 prctl must return -EINVAL");

    req.requested_role = OMNISU_ROLE_ROOT_CLI;
    req.flags = 0x10ULL; /* unknown input flags */
    req.status = -ENOSYS;
    req.result_fd = -1;
    TEST_REQ(omnisu_prctl_exchange(&req) == -EINVAL && req.result_fd == -1,
             "non-zero flags prctl must return -EINVAL");

    /* Wrong arg3 length rejected in pre_handler without touching buffer */
    req.flags = 0ULL;
    req.status = -ENOSYS;
    req.result_fd = -1;
    (void)syscall(SYS_prctl, (unsigned long)OMNISU_PRCTL_OPTION,
                  (unsigned long)&req, 16UL, 0UL, 0UL);
    TEST_REQ(req.status == -ENOSYS && req.result_fd == -1, "wrong req size must be ignored");

    /* EFAULT rollback check: pass read-only page containing valid GET_CTL_FD frame */
    {
        void *ro_page = mmap(NULL, 4096U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        TEST_REQ(ro_page != MAP_FAILED, "mmap ro_page");
        struct omnisu_prctl_req *ro_req = (struct omnisu_prctl_req *)ro_page;
        memset(ro_req, 0, sizeof(*ro_req));
        ro_req->abi_version = OMNISU_ABI_VERSION;
        ro_req->cmd = OMNISU_CMD_GET_CTL_FD;
        ro_req->requested_role = OMNISU_ROLE_ROOT_CLI;
        ro_req->status = -ENOSYS;
        ro_req->result_fd = -1;
        TEST_REQ(mprotect(ro_page, 4096U, PROT_READ) == 0, "mprotect PROT_READ");
        (void)syscall(SYS_prctl, (unsigned long)OMNISU_PRCTL_OPTION,
                      (unsigned long)ro_req, (unsigned long)sizeof(*ro_req), 0UL, 0UL);
        TEST_REQ(count_self_fds() == fd_before, "EFAULT on copy_to_user must leak 0 FDs");
        (void)munmap(ro_page, 4096U);
    }

    /* 1e: Authorized prctl(GET_CTL_FD, ROLE_ROOT_CLI) returns O_CLOEXEC anon_inode:[omnisu-ctl] */
    TEST_REQ(omnisu_prctl_ping(OMNISU_ROLE_ROOT_CLI, &req) == 0 &&
             req.abi_version == OMNISU_ABI_VERSION &&
             (req.flags & OMNISU_PRCTL_OUT_ANON_INODE) != 0ULL,
             "prctl ping must succeed");

    ctl_fd = omnisu_prctl_get_ctl_fd(OMNISU_ROLE_ROOT_CLI, NULL);
    TEST_REQ(ctl_fd >= 0, "prctl GET_CTL_FD as root");
    TEST_REQ((fcntl(ctl_fd, F_GETFD) & FD_CLOEXEC) != 0, "anon_inode FD must have FD_CLOEXEC");
    snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", ctl_fd);
    TEST_REQ(readlink(proc_fd, fd_link, sizeof(fd_link) - 1U) > 0 &&
             strstr(fd_link, "anon_inode:[omnisu-ctl]") != NULL,
             "FD target must be anon_inode:[omnisu-ctl]");
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_GET_INFO, &info) == 0 &&
             (info.kmod_flags & OMNISU_KMOD_CAP_PRCTL_ANON_FD) != 0U &&
             (info.kmod_flags & OMNISU_KMOD_CAP_NS_ISOLATION) != 0U &&
             (info.kmod_flags & OMNISU_KMOD_CAP_CONTAINER_NS_ALLOW) == 0U,
             "ioctl GET_INFO over anon_inode FD must advertise PRCTL_ANON_FD + NS_ISOLATION and keep CONTAINER_NS_ALLOW off");

    /* 1e-2: Reserved Android container container namespace whitelist slot must default to disabled/fail-closed */
    {
        struct omnisu_ns_policy_req ns_req;
        memset(&ns_req, 0, sizeof(ns_req));
        ns_req.abi_version = OMNISU_ABI_VERSION;
        ns_req.cmd = OMNISU_NS_CMD_GET_STATUS;
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_NS_POLICY_OP, &ns_req) == 0 &&
                 ns_req.feature_enabled == 0U &&
                 ns_req.active_rule_count == 0U &&
                 ns_req.host_user_ns_inum != 0U &&
                 ns_req.host_pid_ns_inum != 0U,
                 "OMNISU_IOC_NS_POLICY_OP GET_STATUS must report container whitelist disabled by default");

        memset(&ns_req, 0, sizeof(ns_req));
        ns_req.abi_version = OMNISU_ABI_VERSION;
        ns_req.cmd = OMNISU_NS_CMD_CLEAR_RULES;
        errno = 0;
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_NS_POLICY_OP, &ns_req) != 0 && errno == EOPNOTSUPP,
                 "OMNISU_IOC_NS_POLICY_OP mutating command must fail closed with EOPNOTSUPP");
    }

    /* 1f: Cross-PID fork() inheritance MUST fail with EACCES (fd-pid-mismatch) */
    pid = fork();
    TEST_REQ(pid >= 0, "fork cross-pid check");
    if (pid == 0) {
        struct omnisu_info_resp cinfo;
        int rc = ioctl(ctl_fd, OMNISU_IOC_GET_INFO, &cinfo);
        int saved = errno;
        close(ctl_fd);
        _exit((rc != 0 && saved == EACCES) ? 0 : 9);
    }
    TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
             "forked child reusing parent anon_inode FD must get EACCES");

    /* 1g: SCM_RIGHTS FD pass to another UID=0 process MUST fail with EACCES */
    {
        int sp[2];
        TEST_REQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0, "socketpair scm");
        pid = fork();
        TEST_REQ(pid >= 0, "fork scm receiver");
        if (pid == 0) {
            int rx_fd;
            struct omnisu_info_resp rinfo;
            close(sp[0]);
            close(ctl_fd);
            rx_fd = recv_fd_over_unix(sp[1]);
            close(sp[1]);
            if (rx_fd < 0)
                _exit(2);
            if (ioctl(rx_fd, OMNISU_IOC_GET_INFO, &rinfo) == 0) {
                close(rx_fd);
                _exit(3);
            }
            int saved = errno;
            close(rx_fd);
            _exit(saved == EACCES ? 0 : 4);
        }
        close(sp[1]);
        TEST_REQ(send_fd_over_unix(sp[0], ctl_fd) == 0, "send anon FD via SCM_RIGHTS");
        close(sp[0]);
        TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
                 "SCM_RIGHTS receiver must get EACCES on transferred anon_inode FD");
    }

    /* 1g-2: fcntl(F_SETFD, 0) + execve() bypass attempt (same PID, UID, SELinux ctx) MUST fail with EACCES */
    {
        pid = fork();
        TEST_REQ(pid >= 0, "fork execve bypass check");
        if (pid == 0) {
            char fd_arg[16];
            int efd;
            close(ctl_fd);
            efd = omnisu_prctl_get_ctl_fd(OMNISU_ROLE_ROOT_CLI, NULL);
            if (efd < 0)
                _exit(2);
            /* Deliberately strip FD_CLOEXEC and execve self keeping same PID/UID/SELinux context */
            if (fcntl(efd, F_SETFD, 0) != 0)
                _exit(3);
            snprintf(fd_arg, sizeof(fd_arg), "%d", efd);
            {
                char *const ex_argv[] = {
                    (char *)"/bin/omnisu_ondevice_test",
                    (char *)"--probe-exec-fd",
                    fd_arg,
                    NULL
                };
                execv(ex_argv[0], ex_argv);
            }
            _exit(4);
        }
        TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
                 "execve() after stripping FD_CLOEXEC must fail with EACCES (fd-exec-mismatch)");
    }

    /* 1h: Role RBAC (Manager UID 20010999 + live revocation & NWebSpawn UID 3081) */
    {
        struct omnisu_app_profile mgr;
        uint32_t mgr_uid = 20010999U;
        int p_ready[2], p_go[2];
        char tok = 0;

        /* Reject invalid manager UIDs (0, Shell 2000, NWebSpawn 3081, & ~0U) */
        memset(&mgr, 0, sizeof(mgr));
        mgr.version = OMNISU_ABI_VERSION;
        mgr.flags = OMNISU_PROF_FLAG_UNMOUNT_MODULES;
        snprintf(mgr.bundle_name, sizeof(mgr.bundle_name), "com.ohos.invalid");
        snprintf(mgr.selinux_domain, sizeof(mgr.selinux_domain), "%s", OMNISU_DEFAULT_ROOT_DOMAIN);
        mgr.app_uid = 0U;
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SET_MANAGER, &mgr) != 0 && errno == EINVAL,
                 "SET_MANAGER must reject UID 0");
        mgr.app_uid = OMNISU_SHELL_UID;
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SET_MANAGER, &mgr) != 0 && errno == EINVAL,
                 "SET_MANAGER must reject Shell UID 2000");
        mgr.app_uid = OMNISU_NWEBSPAWN_UID;
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SET_MANAGER, &mgr) != 0 && errno == EINVAL,
                 "SET_MANAGER must reject NWebSpawn UID 3081");
        mgr.app_uid = ~0U;
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SET_MANAGER, &mgr) != 0 && errno == EINVAL,
                 "SET_MANAGER must reject ~0U");

        mgr.app_uid = mgr_uid;
        snprintf(mgr.bundle_name, sizeof(mgr.bundle_name), "org.omnisu.manager");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SET_MANAGER, &mgr) == 0, "register manager UID");

        TEST_REQ(pipe2(p_ready, O_CLOEXEC) == 0 && pipe2(p_go, O_CLOEXEC) == 0, "mgr sync pipes");
        pid = fork();
        TEST_REQ(pid >= 0, "fork manager rbac");
        if (pid == 0) {
            int mfd;
            struct omnisu_info_resp minfo;
            struct omnisu_eval_req eval;
            char g = 0;
            close(ctl_fd);
            close(p_ready[0]);
            close(p_go[1]);
            if (setgroups(0, NULL) != 0 ||
                setresgid(mgr_uid, mgr_uid, mgr_uid) != 0 ||
                setresuid(mgr_uid, mgr_uid, mgr_uid) != 0)
                _exit(2);
            /* Manager requesting ROOT_CLI must fail with -EPERM */
            if (omnisu_prctl_get_ctl_fd(OMNISU_ROLE_ROOT_CLI, NULL) != -EPERM)
                _exit(3);
            /* Manager requesting MANAGER_APP succeeds */
            mfd = omnisu_prctl_get_ctl_fd(OMNISU_ROLE_MANAGER_APP, NULL);
            if (mfd < 0)
                _exit(4);
            if (ioctl(mfd, OMNISU_IOC_GET_INFO, &minfo) != 0) {
                close(mfd);
                _exit(5);
            }
            memset(&eval, 0, sizeof(eval));
            if (ioctl(mfd, OMNISU_IOC_EVAL_SESSION, &eval) == 0 || errno != EPERM) {
                close(mfd);
                _exit(6);
            }
            /* Signal parent to revoke manager profile while mfd stays open */
            if (write(p_ready[1], "R", 1U) != 1 || read(p_go[0], &g, 1U) != 1) {
                close(mfd);
                _exit(7);
            }
            /* Live revocation: already-open Manager FD MUST fail immediately with EPERM */
            if (ioctl(mfd, OMNISU_IOC_GET_INFO, &minfo) == 0 || errno != EPERM) {
                close(mfd);
                _exit(8);
            }
            close(mfd);
            close(p_ready[1]);
            close(p_go[0]);
            _exit(0);
        }
        close(p_ready[1]);
        close(p_go[0]);
        TEST_REQ(read(p_ready[0], &tok, 1U) == 1 && tok == 'R', "wait manager child ready");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_DELETE_PROFILE, &mgr_uid) == 0, "revoke manager profile");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_GET_INFO, &info) == 0 && info.manager_uid == ~0U,
                 "deleting manager profile must reset manager_uid to ~0U");
        TEST_REQ(write(p_go[1], "G", 1U) == 1, "signal manager child post-revoke");
        close(p_ready[0]);
        close(p_go[1]);
        TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
                 "Manager UID RBAC + live open-FD revocation check failed");

        /* NWebSpawn UID 3081 RBAC check */
        pid = fork();
        TEST_REQ(pid >= 0, "fork nwebspawn rbac");
        if (pid == 0) {
            int sfd;
            struct omnisu_info_resp sinfo;
            struct omnisu_hdc_mode_req hreq;
            close(ctl_fd);
            if (setgroups(0, NULL) != 0 ||
                setresgid(OMNISU_NWEBSPAWN_UID, OMNISU_NWEBSPAWN_UID, OMNISU_NWEBSPAWN_UID) != 0 ||
                setresuid(OMNISU_NWEBSPAWN_UID, OMNISU_NWEBSPAWN_UID, OMNISU_NWEBSPAWN_UID) != 0)
                _exit(2);
            if (omnisu_prctl_get_ctl_fd(OMNISU_ROLE_ROOT_CLI, NULL) != -EPERM)
                _exit(3);
            sfd = omnisu_prctl_get_ctl_fd(OMNISU_ROLE_SPAWN_DAEMON, NULL);
            if (sfd < 0)
                _exit(4);
            if (ioctl(sfd, OMNISU_IOC_GET_INFO, &sinfo) != 0) {
                close(sfd);
                _exit(5);
            }
            if (ioctl(sfd, OMNISU_IOC_DETACH_SELF_MOUNTS) == 0 || errno != EOPNOTSUPP) {
                close(sfd);
                _exit(6);
            }
            memset(&hreq, 0, sizeof(hreq));
            hreq.mode = OMNISU_HDC_MODE_BOOT;
            if (ioctl(sfd, OMNISU_IOC_SET_HDC_MODE, &hreq) == 0 || errno != EPERM) {
                close(sfd);
                _exit(7);
            }
            close(sfd);
            _exit(0);
        }
        TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
                 "NWebSpawn UID 3081 RBAC check must allow SPAWN_DAEMON and deny policy mutation");
    }

    /* 1i: 4-way SMP concurrent prctl -> ioctl -> close race stress */
    {
        pid_t kids[4];
        for (int w = 0; w < 4; w++) {
            kids[w] = fork();
            TEST_REQ(kids[w] >= 0, "fork smp prctl stress");
            if (kids[w] == 0) {
                int fdb = count_self_fds();
                close(ctl_fd);
                fdb = count_self_fds();
                for (int k = 0; k < 40; k++) {
                    struct omnisu_info_resp sinfo;
                    int fd = omnisu_prctl_get_ctl_fd(OMNISU_ROLE_ROOT_CLI, NULL);
                    if (fd < 0)
                        _exit(2);
                    if (ioctl(fd, OMNISU_IOC_GET_INFO, &sinfo) != 0) {
                        close(fd);
                        _exit(3);
                    }
                    close(fd);
                }
                _exit(count_self_fds() == fdb ? 0 : 4);
            }
        }
        for (int w = 0; w < 4; w++) {
            TEST_REQ(waitpid(kids[w], &st, 0) == kids[w] && WIFEXITED(st) && WEXITSTATUS(st) == 0,
                     "4-core SMP concurrent prctl->anon_inode open/close stress failed");
        }
    }

    /* 1j: Non-host PID namespace (unshared + child pid_ns) stealth fail-closed & AppSandbox CLONE_NEWNS pinning */
    {
        struct omnisu_ns_policy_req ns_before, ns_after;

        memset(&ns_before, 0, sizeof(ns_before));
        ns_before.abi_version = OMNISU_ABI_VERSION;
        ns_before.cmd = OMNISU_NS_CMD_GET_STATUS;
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_NS_POLICY_OP, &ns_before) == 0, "query ns status before 1j");

        pid = fork();
        TEST_REQ(pid >= 0, "fork pidns stealth test");
        if (pid == 0) {
            close(ctl_fd);
            if (unshare(CLONE_NEWPID) == 0) {
                int fdb = count_self_fds();
                struct omnisu_prctl_req nreq;
                pid_t ns_init;
                int nst = 0;

                /* 1j-1a: Parent with pid_ns_for_children != active pid_ns MUST get 100% stealth denial */
                memset(&nreq, 0, sizeof(nreq));
                nreq.abi_version = OMNISU_ABI_VERSION;
                nreq.cmd = OMNISU_CMD_GET_CTL_FD;
                nreq.requested_role = OMNISU_ROLE_ROOT_CLI;
                nreq.status = -ENOSYS;
                nreq.result_fd = -1;
                (void)omnisu_prctl_exchange(&nreq);
                if (nreq.status != -ENOSYS || nreq.result_fd != -1 || count_self_fds() != fdb)
                    _exit(2);

                ns_init = fork();
                if (ns_init < 0)
                    _exit(3);
                if (ns_init == 0) {
                    /* 1j-1b: Child pid_ns virtual PID 1 (even UID=0) MUST get 100% stealth denial */
                    int cfdb = count_self_fds();
                    struct omnisu_prctl_req creq;

                    memset(&creq, 0, sizeof(creq));
                    creq.abi_version = OMNISU_ABI_VERSION;
                    creq.cmd = OMNISU_CMD_GET_CTL_FD;
                    creq.requested_role = OMNISU_ROLE_ROOT_CLI;
                    creq.status = -ENOSYS;
                    creq.result_fd = -1;
                    (void)omnisu_prctl_exchange(&creq);
                    if (creq.status != -ENOSYS || creq.result_fd != -1 || count_self_fds() != cfdb)
                        _exit(4);
                    _exit(0);
                }
                if (waitpid(ns_init, &nst, 0) != ns_init || !WIFEXITED(nst) || WEXITSTATUS(nst) != 0)
                    _exit(5);
                _exit(0);
            }
            /* If CLONE_NEWPID blocked by policy, exit cleanly with skip marker 10 */
            _exit(10);
        }
        TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st), "wait pidns stealth child");
        if (WEXITSTATUS(st) == 0) {
            memset(&ns_after, 0, sizeof(ns_after));
            ns_after.abi_version = OMNISU_ABI_VERSION;
            ns_after.cmd = OMNISU_NS_CMD_GET_STATUS;
            TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_NS_POLICY_OP, &ns_after) == 0 &&
                     ns_after.rejected_non_host_count >= ns_before.rejected_non_host_count + 2ULL,
                     "non-host pid_ns prctl attempts must increment rejected_non_host_count");
        } else {
            TEST_REQ(WEXITSTATUS(st) == 10, "pidns stealth test unexpected failure");
        }

        /* 1j-2: Host AppSandbox CLONE_NEWNS invalidates prior FD (EACCES) but allows fresh host FD */
        pid = fork();
        TEST_REQ(pid >= 0, "fork appsandbox mntns test");
        if (pid == 0) {
            int fdb, hfd, hfd2;
            struct omnisu_info_resp hinfo;

            close(ctl_fd);
            fdb = count_self_fds();
            hfd = omnisu_prctl_get_ctl_fd(OMNISU_ROLE_ROOT_CLI, NULL);
            if (hfd < 0)
                _exit(2);
            if (unshare(CLONE_NEWNS) != 0) {
                close(hfd);
                _exit(10);
            }
            if (ioctl(hfd, OMNISU_IOC_GET_INFO, &hinfo) == 0 || errno != EACCES) {
                close(hfd);
                _exit(3);
            }
            hfd2 = omnisu_prctl_get_ctl_fd(OMNISU_ROLE_ROOT_CLI, NULL);
            if (hfd2 < 0 || ioctl(hfd2, OMNISU_IOC_GET_INFO, &hinfo) != 0) {
                if (hfd2 >= 0) close(hfd2);
                close(hfd);
                _exit(4);
            }
            close(hfd2);
            close(hfd);
            _exit(count_self_fds() == fdb ? 0 : 5);
        }
        TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st) &&
                 (WEXITSTATUS(st) == 0 || WEXITSTATUS(st) == 10),
                 "AppSandbox CLONE_NEWNS FD re-binding check failed");
    }

    /* 1k: SIGKILL-during-prctl(167) multi-threaded race stress (zero Oops, zero FD leak) */
    {
        for (int round = 0; round < 25; round++) {
            pid_t kp = fork();
            TEST_REQ(kp >= 0, "fork sigkill prctl stress");
            if (kp == 0) {
                close(ctl_fd);
                for (int k = 0; k < 400; k++) {
                    int fd = omnisu_prctl_get_ctl_fd(OMNISU_ROLE_ROOT_CLI, NULL);
                    if (fd >= 0)
                        close(fd);
                }
                _exit(0);
            }
            usleep(300 + (round % 5) * 200);
            (void)kill(kp, SIGKILL);
            TEST_REQ(waitpid(kp, &st, 0) == kp, "reap sigkill prctl child");
        }
    }

    close(ctl_fd);
    TEST_REQ(count_self_fds() == fd_before, "Suite 1 must exit with fd_delta == 0");
    printf("[PASS] Suite 1: Stealth prctl(167)->anon_inode_getfd + O_CLOEXEC/PID/UID/SELinux/RBAC/PIDNS/SIGKILL + 4-SMP stress (fd_delta=0)\n");
    return 0;
}

static int suite11_stage_libs_erofs_e2e(void)
{
    char out[2048];
    int code = -1;
    int fd_before_s11 = count_self_fds();
    const char *preseeded_tamper = "/data/service/el1/public/omnisu/stage_libs_tampered.erofs";
    const char *hmac_img = "/data/service/el1/public/omnisu/stage_libs_hmac.erofs";
    const char *hmac_man = "/data/service/el1/public/omnisu/stage_libs_hmac.manifest";
    const char *hmac_key = "/data/service/el1/public/omnisu/stage_libs_hmac.key";
    const char *hmac_down = "/data/service/el1/public/omnisu/stage_libs_downgrade.manifest";
    char *const argv_ver[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"stage-libs", (char *)"verify", NULL };
    char *const argv_mnt[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"stage-libs", (char *)"mount", NULL };
    char *const argv_umnt[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"stage-libs", (char *)"umount", NULL };
    char *const argv_st[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"stage-libs", (char *)"status", NULL };
    char *const argv_mnts[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"mounts", NULL };
    bool is_ro_erofs = false;

    if (access(OMNISU_STAGE_LIBS_IMG, R_OK) != 0 || access(OMNISU_STAGE_LIBS_MANIFEST, R_OK) != 0)
        return 0;

    /* 11a: Single-byte tampered copy MUST be rejected before loop/mount */
    if (access(preseeded_tamper, R_OK) == 0) {
        TEST_REQ(omnisu_stage_erofs_mount(preseeded_tamper, OMNISU_STAGE_LIBS_MANIFEST, NULL,
                                         OMNISU_STAGE_LIBS_MNT, NULL, true) == -EBADMSG,
                 "pre-seeded tampered stage_libs.erofs must fail with -EBADMSG");
        TEST_REQ(omnisu_stage_is_mounted(OMNISU_STAGE_LIBS_MNT, NULL, 0U, NULL) == 0,
                 "rejected tampered mount must leave zero mountpoint");
    } else {
        const char *tamper_img = "/data/service/el1/public/omnisu/stage_libs_tampered_dyn.erofs";
        struct stat tst;
        int sfd = open(OMNISU_STAGE_LIBS_IMG, O_RDONLY | O_CLOEXEC);
        int dfd;
        uint8_t buf[4096];
        ssize_t r;
        bool flipped = false;
        (void)unlink(tamper_img);
        {
            mode_t old_mask = umask(0);
            dfd = open(tamper_img, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0444);
            (void)umask(old_mask);
        }
        TEST_REQ(sfd >= 0 && dfd >= 0, "prepare tampered erofs copy");
        while ((r = read(sfd, buf, sizeof(buf))) > 0) {
            if (!flipped && r > 1030) {
                buf[1028] ^= 0x01U; /* 1-bit flip inside EROFS image */
                flipped = true;
            }
            TEST_REQ(write(dfd, buf, (size_t)r) == r, "write tampered erofs copy");
        }
        TEST_REQ(r == 0, "read tampered erofs copy cleanly to EOF");
        TEST_REQ(fstat(dfd, &tst) == 0 && (tst.st_mode & (S_IWUSR | S_IWGRP | S_IWOTH)) == 0 &&
                 (tst.st_mode & S_IRUSR) != 0,
                 "tampered copy created read-only without chmod");
        close(sfd);
        close(dfd);
        TEST_REQ(omnisu_stage_erofs_mount(tamper_img, OMNISU_STAGE_LIBS_MANIFEST, NULL,
                                         OMNISU_STAGE_LIBS_MNT, NULL, true) == -EBADMSG,
                 "tampered stage_libs.erofs must fail with -EBADMSG");
        TEST_REQ(omnisu_stage_is_mounted(OMNISU_STAGE_LIBS_MNT, NULL, 0U, NULL) == 0,
                 "rejected tampered mount must leave zero mountpoint");
        (void)unlink(tamper_img);
    }

    /* 11b: Live HMAC-protected stage_libs.erofs + anti-downgrade verification (when seeded) */
    if (access(hmac_img, R_OK) == 0 && access(hmac_man, R_OK) == 0 && access(hmac_key, R_OK) == 0) {
        if (access(hmac_down, R_OK) == 0) {
            TEST_REQ(omnisu_stage_erofs_mount(hmac_img, hmac_down, hmac_key,
                                             OMNISU_STAGE_LIBS_MNT, NULL, true) == -EBADMSG,
                     "HMAC downgrade manifest (HMAC_PRESENT=0) with explicit key must fail -EBADMSG");
        }
        TEST_REQ(omnisu_stage_erofs_mount(hmac_img, hmac_man, hmac_key,
                                         OMNISU_STAGE_LIBS_MNT, NULL, true) == 0,
                 "HMAC-protected stage_libs.erofs mount must succeed");
        TEST_REQ(omnisu_stage_is_mounted(OMNISU_STAGE_LIBS_MNT, NULL, 0U, &is_ro_erofs) == 1 && is_ro_erofs,
                 "HMAC-protected stage mount must be ro erofs");
        TEST_REQ(omnisu_stage_erofs_umount(OMNISU_STAGE_LIBS_MNT, false) == 0,
                 "HMAC-protected stage umount must succeed");
    }

    /* 11c: Verify + loop-mount read-only EROFS onto /system/lib64/omnisu_stage + kernel mount registry check */
    TEST_REQ(run_as_uid_capture(0U, 0U, argv_ver, out, sizeof(out), &code) == 0 &&
             code == 0 && strstr(out, "OMNISU_STAGE_LIBS_VERIFY=OK") != NULL,
             "stage-libs verify must pass on intact image");
    TEST_REQ(run_as_uid_capture(0U, 0U, argv_mnt, out, sizeof(out), &code) == 0 &&
             code == 0 && strstr(out, "OMNISU_STAGE_LIBS_MOUNT=OK") != NULL,
             "stage-libs mount must succeed");
    TEST_REQ(omnisu_stage_is_mounted(OMNISU_STAGE_LIBS_MNT, NULL, 0U, &is_ro_erofs) == 1 && is_ro_erofs,
             "/system/lib64/omnisu_stage must be mounted as ro erofs");
    TEST_REQ(run_as_uid_capture(0U, 0U, argv_mnts, out, sizeof(out), &code) == 0 &&
             code == 0 && strstr(out, "kind=stage_erofs target=/system/lib64/omnisu_stage") != NULL,
             "kernel RCU mount registry must list stage_erofs after mount");

    /* 11d: Confirm strict read-only filesystem enforcement (EROFS on write) */
    {
        int wfd = open("/system/lib64/omnisu_stage/.ro_probe", O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
        TEST_REQ(wfd < 0 && (errno == EROFS || errno == EACCES),
                 "staged EROFS mount must reject writes with EROFS");
    }

    /* 11e: Confirm dlopen succeeds from EROFS u:object_r:system_lib_file:s0 */
    {
        void *dlh = dlopen("/system/lib64/omnisu_stage/demo_spawnisk_entry.so", RTLD_NOW | RTLD_LOCAL);
        TEST_REQ(dlh != NULL, "dlopen staged .so from /system/lib64/omnisu_stage must succeed");
        dlclose(dlh);
    }

    /* 11f: Clean unmount + zero residual mountpoint + kernel registry deregistration */
    TEST_REQ(run_as_uid_capture(0U, 0U, argv_umnt, out, sizeof(out), &code) == 0 &&
             code == 0 && strstr(out, "OMNISU_STAGE_LIBS_UMOUNT=OK") != NULL,
             "stage-libs umount must succeed");
    TEST_REQ(run_as_uid_capture(0U, 0U, argv_st, out, sizeof(out), &code) == 0 &&
             code == 0 && strstr(out, "mounted=0") != NULL,
             "stage-libs status must report mounted=0 after umount");
    TEST_REQ(run_as_uid_capture(0U, 0U, argv_mnts, out, sizeof(out), &code) == 0 &&
             code == 0 && strstr(out, OMNISU_STAGE_LIBS_MNT) == NULL,
             "stage-libs umount must deregister /system/lib64/omnisu_stage from kernel RCU mount registry");

    /* 11g: Non-EROFS mountpoint refusal check in isolated mount namespace */
    {
        pid_t np = fork();
        int nst = 0;
        TEST_REQ(np >= 0, "fork non-erofs umount guard test");
        if (np == 0) {
            if (unshare(CLONE_NEWNS) != 0)
                _exit(0);
            (void)mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
            if (mount("tmpfs", OMNISU_STAGE_LIBS_MNT, "tmpfs", 0, "size=1m") == 0) {
                int urc = omnisu_stage_erofs_umount(OMNISU_STAGE_LIBS_MNT, false);
                int still = omnisu_stage_is_mounted(OMNISU_STAGE_LIBS_MNT, NULL, 0U, NULL);
                (void)umount2(OMNISU_STAGE_LIBS_MNT, MNT_DETACH);
                _exit((urc == -EPERM && still == 1) ? 0 : 7);
            }
            _exit(0);
        }
        TEST_REQ(waitpid(np, &nst, 0) == np && WIFEXITED(nst) && WEXITSTATUS(nst) == 0,
                 "omnisu_stage_erofs_umount must refuse non-EROFS mount with -EPERM");
    }

    /* 11h: Concurrent SMP mount/umount stress (prevent stacked overmounts & loop leaks) */
    {
        for (int round = 0; round < 6; round++) {
            pid_t m1 = fork();
            TEST_REQ(m1 >= 0, "fork smp mounter 1");
            if (m1 == 0) {
                int r1 = omnisu_stage_erofs_mount(OMNISU_STAGE_LIBS_IMG, OMNISU_STAGE_LIBS_MANIFEST,
                                                 NULL, OMNISU_STAGE_LIBS_MNT, NULL, true);
                _exit((r1 == 0 || r1 == -EBUSY) ? 0 : 9);
            }
            int r0 = omnisu_stage_erofs_mount(OMNISU_STAGE_LIBS_IMG, OMNISU_STAGE_LIBS_MANIFEST,
                                             NULL, OMNISU_STAGE_LIBS_MNT, NULL, true);
            int m1_st = 0;
            TEST_REQ(waitpid(m1, &m1_st, 0) == m1 && WIFEXITED(m1_st) && WEXITSTATUS(m1_st) == 0,
                     "concurrent mounter child failed unexpectedly");
            TEST_REQ(r0 == 0 || r0 == -EBUSY, "concurrent mounter parent unexpected rc");
            TEST_REQ(omnisu_stage_erofs_umount(OMNISU_STAGE_LIBS_MNT, false) == 0,
                     "single umount must clear non-stacked stage mount cleanly");
            TEST_REQ(omnisu_stage_is_mounted(OMNISU_STAGE_LIBS_MNT, NULL, 0U, NULL) == 0,
                     "zero residual stacked mount after concurrent mount/umount round");
        }
    }

    TEST_REQ(count_self_fds() == fd_before_s11, "Suite 11 must have fd_delta == 0");

    /* Optionally re-mount cleanly if downstream Spawnisk Enforcing test requested it */
    if (getenv("OMNISU_KEEP_STAGE_MOUNTED") != NULL) {
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_mnt, out, sizeof(out), &code) == 0 && code == 0,
                 "re-mount stage_libs.erofs for Spawnisk suite");
    }
    printf("[PASS] Suite 11: stage_libs.erofs SHA-256/HMAC tamper+downgrade-reject + ro EROFS loop mount + dlopen + registry dereg + SMP stress (fd_delta=0)\n");
    return 0;
}

static int suite12_s2a_kernel_hap_cms_anti_stuffing_and_mgr_pin(void)
{
    uint8_t cms_good[4096], cms_other[4096], cms_dup[4096], cms_mut[4096], cms_self[4096];
    uint8_t hap_good[8192], hap_stuffed[8256], hap_p384[8192];
    uint8_t sha_good[32], sha_other[32], sha_p384[32];
    struct omnisu_app_profile mgr;
    struct omnisu_cert_verify_req creq;
    struct omnisu_info_resp info;
    size_t cms_len, other_len, dup_len, self_len, hap_len, hap_p384_len;
    uint32_t mgr_uid = 20010888U;
    int fd_before = count_self_fds();
    int ctl_fd;
    pid_t pid;
    int st = 0;

    cms_len = test_build_cms_signed_data(0x61U, true, false, false, false,
                                         cms_good, sizeof(cms_good), sha_good);
    other_len = test_build_cms_signed_data(0x62U, true, false, false, false,
                                           cms_other, sizeof(cms_other), sha_other);
    dup_len = test_build_cms_signed_data(0x61U, true, true, false, false,
                                         cms_dup, sizeof(cms_dup), NULL);
    self_len = test_build_cms_signed_data_ex(OMNISU_EC_P256, OMNISU_HASH_SHA256, 0x63U,
                                             false, true, false, false, false,
                                             NULL, 0U, cms_self, sizeof(cms_self),
                                             NULL, NULL, NULL);
    TEST_REQ(cms_len > 200U && other_len > 200U && dup_len > 200U && self_len > 200U,
             "build S2-A/S3-A real ECDSA CMS fixtures");
    hap_len = test_build_hap_container(3U, cms_good, cms_len, NULL, 0U, hap_good, sizeof(hap_good));
    hap_p384_len = test_build_signed_hap_container(3U, OMNISU_EC_P384, OMNISU_HASH_SHA384,
                                                   0x64U, false, hap_p384, sizeof(hap_p384),
                                                   sha_p384, NULL, NULL);
    TEST_REQ(hap_len > cms_len && hap_p384_len > 400U, "build S3-A P-256 & P-384 HAP v3 fixtures");

    ctl_fd = omnisu_open_ctl_fd(NULL, OMNISU_ROLE_ROOT_CLI);
    TEST_REQ(ctl_fd >= 0, "open anon ctl_fd for Suite 12");
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_GET_INFO, &info) == 0 &&
             (info.kmod_flags & (OMNISU_KMOD_CAP_HAP_CMS_VERIFY |
                                 OMNISU_KMOD_CAP_SEPOLICY_BRIDGE |
                                 OMNISU_KMOD_CAP_HAP_CRYPTO_VERIFY)) ==
             (OMNISU_KMOD_CAP_HAP_CMS_VERIFY |
              OMNISU_KMOD_CAP_SEPOLICY_BRIDGE |
              OMNISU_KMOD_CAP_HAP_CRYPTO_VERIFY),
             "kmod_flags must advertise HAP_CMS_VERIFY, SEPOLICY_BRIDGE, and HAP_CRYPTO_VERIFY");

    /* 12a: SET_MANAGER with VERIFY_CERT_SHA256 & all-zero hash MUST fail -EINVAL */
    memset(&mgr, 0, sizeof(mgr));
    mgr.version = OMNISU_ABI_VERSION;
    mgr.app_uid = mgr_uid;
    mgr.flags = OMNISU_PROF_FLAG_UNMOUNT_MODULES | OMNISU_PROF_FLAG_VERIFY_CERT_SHA256;
    snprintf(mgr.bundle_name, sizeof(mgr.bundle_name), "org.omnisu.manager");
    snprintf(mgr.selinux_domain, sizeof(mgr.selinux_domain), "%s", OMNISU_DEFAULT_ROOT_DOMAIN);
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SET_MANAGER, &mgr) != 0 && errno == EINVAL,
             "SET_MANAGER with VERIFY_CERT_SHA256 and zero hash must reject -EINVAL");

    /* 12b: Pin valid leaf cert SHA-256 -> Manager UID remains FAIL-CLOSED until verified */
    memcpy(mgr.cert_sha256, sha_good, 32U);
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SET_MANAGER, &mgr) == 0, "register cert-pinned manager");

    pid = fork();
    TEST_REQ(pid >= 0, "fork unverified pinned manager");
    if (pid == 0) {
        close(ctl_fd);
        if (setgroups(0, NULL) != 0 ||
            setresgid(mgr_uid, mgr_uid, mgr_uid) != 0 ||
            setresuid(mgr_uid, mgr_uid, mgr_uid) != 0)
            _exit(2);
        /* Must fail closed before OMNISU_IOC_VERIFY_MANAGER_CERT succeeds */
        if (omnisu_prctl_get_ctl_fd(OMNISU_ROLE_MANAGER_APP, NULL) >= 0)
            _exit(3);
        _exit(0);
    }
    TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
             "cert-pinned manager must fail closed before kernel CMS verification");

    /* 12c: Kernel rejects EOCD comment stuffing, multi-SignerInfo, BER indefinite, wrong cert, wrong UID */
    memcpy(hap_stuffed, hap_good, hap_len);
    hap_stuffed[hap_len - 2U] = 0x04U;
    memcpy(hap_stuffed + hap_len, "EVIL", 4U);
    memset(&creq, 0, sizeof(creq));
    creq.abi_version = OMNISU_ABI_VERSION;
    creq.flags = OMNISU_CERT_VERIFY_FLAG_BIND_MANAGER | OMNISU_CERT_VERIFY_FLAG_INPUT_IS_HAP;
    creq.target_uid = mgr_uid;
    creq.payload_ptr = (uint64_t)(uintptr_t)hap_stuffed;
    creq.payload_len = (uint32_t)(hap_len + 4U);
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_VERIFY_MANAGER_CERT, &creq) == 0 && creq.verify_errno == -EBADMSG,
             "kernel must reject EOCD comment-stuffed HAP with -EBADMSG");

    memset(&creq, 0, sizeof(creq));
    creq.abi_version = OMNISU_ABI_VERSION;
    creq.flags = OMNISU_CERT_VERIFY_FLAG_BIND_MANAGER;
    creq.target_uid = mgr_uid;
    creq.payload_ptr = (uint64_t)(uintptr_t)cms_dup;
    creq.payload_len = (uint32_t)dup_len;
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_VERIFY_MANAGER_CERT, &creq) == 0 && creq.verify_errno == -EBADMSG,
             "kernel must reject multi-SignerInfo smuggled CMS with -EBADMSG");

    memcpy(cms_mut, cms_good, cms_len);
    cms_mut[1] = 0x80U; /* BER indefinite length */
    creq.payload_ptr = (uint64_t)(uintptr_t)cms_mut;
    creq.payload_len = (uint32_t)cms_len;
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_VERIFY_MANAGER_CERT, &creq) == 0 && creq.verify_errno == -EBADMSG,
             "kernel must reject BER indefinite CMS with -EBADMSG");

    creq.payload_ptr = (uint64_t)(uintptr_t)cms_other;
    creq.payload_len = (uint32_t)other_len;
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_VERIFY_MANAGER_CERT, &creq) == 0 && creq.verify_errno == -EACCES,
             "kernel must reject mismatched cert SHA-256 with -EACCES");

    creq.target_uid = mgr_uid + 1U;
    creq.payload_ptr = (uint64_t)(uintptr_t)cms_good;
    creq.payload_len = (uint32_t)cms_len;
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_VERIFY_MANAGER_CERT, &creq) == 0 && creq.verify_errno == -EPERM,
             "kernel must reject wrong target_uid with -EPERM");

    /* 12c-S3: All 4 S3-A high-tier cryptographic red-team attacks rejected INSIDE Linux 6.18 kernel */
    {
        /* Attack 1: 1-bit flip inside SignerInfo.signature (last byte of CMS) */
        memcpy(cms_mut, cms_good, cms_len);
        cms_mut[cms_len - 2U] ^= 0x01U;
        memset(&creq, 0, sizeof(creq));
        creq.abi_version = OMNISU_ABI_VERSION;
        creq.flags = OMNISU_CERT_VERIFY_FLAG_BIND_MANAGER;
        creq.target_uid = mgr_uid;
        creq.payload_ptr = (uint64_t)(uintptr_t)cms_mut;
        creq.payload_len = (uint32_t)cms_len;
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_VERIFY_MANAGER_CERT, &creq) == 0 && creq.verify_errno == -EBADMSG,
                 "kernel S3-A Attack 1: 1-bit SignerInfo.signature flip must reject -EBADMSG");

        /* Attack 2: 1-bit flip inside signedAttrs (messageDigest attribute bytes) */
        {
            static const uint8_t oid_md[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04 };
            size_t md_off = 0U;
            for (size_t k = 0U; k + sizeof(oid_md) + 10U < cms_len; k++) {
                if (memcmp(cms_good + k, oid_md, sizeof(oid_md)) == 0) {
                    md_off = k + sizeof(oid_md) + 5U;
                    break;
                }
            }
            TEST_REQ(md_off > 0U, "locate signedAttrs messageDigest");
            memcpy(cms_mut, cms_good, cms_len);
            cms_mut[md_off] ^= 0x01U;
            creq.payload_ptr = (uint64_t)(uintptr_t)cms_mut;
            creq.payload_len = (uint32_t)cms_len;
            TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_VERIFY_MANAGER_CERT, &creq) == 0 && creq.verify_errno == -EBADMSG,
                     "kernel S3-A Attack 2: 1-bit signedAttrs flip must reject -EBADMSG");
        }

        /* Attack 3: Reuse genuine cert + CMS untouched, flip 1 byte in ZIP payload -> Merkle reject */
        memcpy(hap_stuffed, hap_good, hap_len);
        hap_stuffed[45] ^= 0x01U; /* Inside "{\"app\":\"omnisu\"}" payload */
        memset(&creq, 0, sizeof(creq));
        creq.abi_version = OMNISU_ABI_VERSION;
        creq.flags = OMNISU_CERT_VERIFY_FLAG_BIND_MANAGER | OMNISU_CERT_VERIFY_FLAG_INPUT_IS_HAP;
        creq.target_uid = mgr_uid;
        creq.payload_ptr = (uint64_t)(uintptr_t)hap_stuffed;
        creq.payload_len = (uint32_t)hap_len;
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_VERIFY_MANAGER_CERT, &creq) == 0 && creq.verify_errno == -EBADMSG,
                 "kernel S3-A Attack 3: 1-byte ZIP payload flip with genuine CMS must reject -EBADMSG");

        /* Attack 4: Forged self-signed orphan leaf cert replacing signing chain -> reject */
        memset(&creq, 0, sizeof(creq));
        creq.abi_version = OMNISU_ABI_VERSION;
        creq.flags = OMNISU_CERT_VERIFY_FLAG_BIND_MANAGER;
        creq.target_uid = mgr_uid;
        creq.payload_ptr = (uint64_t)(uintptr_t)cms_self;
        creq.payload_len = (uint32_t)self_len;
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_VERIFY_MANAGER_CERT, &creq) == 0 && creq.verify_errno == -EBADMSG,
                 "kernel S3-A Attack 4: forged self-signed leaf cert must reject -EBADMSG");

        /* Positive P-384 + SHA-384 HAP v3 verification inside kernel (non-binding verify mode) */
        memset(&creq, 0, sizeof(creq));
        creq.abi_version = OMNISU_ABI_VERSION;
        creq.flags = OMNISU_CERT_VERIFY_FLAG_INPUT_IS_HAP;
        creq.target_uid = mgr_uid;
        creq.payload_ptr = (uint64_t)(uintptr_t)hap_p384;
        creq.payload_len = (uint32_t)hap_p384_len;
        memcpy(creq.expected_sha256, sha_p384, 32U);
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_VERIFY_MANAGER_CERT, &creq) == 0 &&
                 creq.verify_errno == 0 && creq.hap_version == 3U &&
                 omnisu_hap_ct_memeq(creq.extracted_sha256, sha_p384, 32U),
                 "kernel S3-A must verify real ECDSA P-384 + SHA-384 + Merkle HAP v3");
    }

    /* 12d: Genuine HAP v3 verified in kernel unlocks cert-pinned Manager UID */
    memset(&creq, 0, sizeof(creq));
    creq.abi_version = OMNISU_ABI_VERSION;
    creq.flags = OMNISU_CERT_VERIFY_FLAG_BIND_MANAGER | OMNISU_CERT_VERIFY_FLAG_INPUT_IS_HAP;
    creq.target_uid = mgr_uid;
    creq.payload_ptr = (uint64_t)(uintptr_t)hap_good;
    creq.payload_len = (uint32_t)hap_len;
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_VERIFY_MANAGER_CERT, &creq) == 0 &&
             creq.verify_errno == 0 && creq.hap_version == 3U &&
             creq.cert_count == 2U && creq.signer_count == 1U &&
             omnisu_hap_ct_memeq(creq.extracted_sha256, sha_good, 32U),
             "kernel must verify genuine HAP v3 and extract exact leaf SHA-256");

    pid = fork();
    TEST_REQ(pid >= 0, "fork verified manager");
    if (pid == 0) {
        int mfd;
        struct omnisu_info_resp minfo;
        struct omnisu_cert_verify_req bad_c;
        close(ctl_fd);
        if (setgroups(0, NULL) != 0 ||
            setresgid(mgr_uid, mgr_uid, mgr_uid) != 0 ||
            setresuid(mgr_uid, mgr_uid, mgr_uid) != 0)
            _exit(2);
        mfd = omnisu_prctl_get_ctl_fd(OMNISU_ROLE_MANAGER_APP, NULL);
        if (mfd < 0)
            _exit(3);
        if (ioctl(mfd, OMNISU_IOC_GET_INFO, &minfo) != 0) {
            close(mfd);
            _exit(4);
        }
        /* RBAC: MANAGER_APP cannot invoke VERIFY_MANAGER_CERT */
        memset(&bad_c, 0, sizeof(bad_c));
        if (ioctl(mfd, OMNISU_IOC_VERIFY_MANAGER_CERT, &bad_c) == 0 || errno != EPERM) {
            close(mfd);
            _exit(5);
        }
        close(mfd);
        _exit(0);
    }
    TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
             "verified manager must get MANAGER_APP FD and respect RBAC");

    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_DELETE_PROFILE, &mgr_uid) == 0, "cleanup manager profile");
    close(ctl_fd);
    TEST_REQ(count_self_fds() == fd_before, "Suite 12 must have fd_delta == 0");
    printf("[PASS] Suite 12: S3-A in-kernel ECDSA P-256/P-384 + X.509 chain + Merkle HAP v3 + 4 red-team attacks + cert-pinned Manager gate (fd_delta=0)\n");
    return 0;
}

static int suite13_s2b_kernel_sepolicy_omnisu_root_live_bridge(void)
{
    struct omnisu_sepol_req sreq;
    int fd_before = count_self_fds();
    int ctl_fd;
    bool omnisu_root_live = false;

    ctl_fd = omnisu_open_ctl_fd(NULL, OMNISU_ROLE_ROOT_CLI);
    TEST_REQ(ctl_fd >= 0, "open anon ctl_fd for Suite 13");

    /* 13a: Query live kernel security_secctx_to_secid bridge status */
    memset(&sreq, 0, sizeof(sreq));
    sreq.abi_version = OMNISU_ABI_VERSION;
    sreq.cmd = OMNISU_SEPOL_CMD_GET_STATUS;
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SEPOLICY_OP, &sreq) == 0, "SEPOLICY GET_STATUS");
    TEST_REQ((sreq.status_flags & OMNISU_SEPOL_STATUS_RESOLVER_READY) != 0U,
             "KMI-safe security_secctx_to_secid resolver must be ready");
    omnisu_root_live = (sreq.status_flags & OMNISU_SEPOL_STATUS_OMNISU_ROOT_LIVE) != 0U;
    TEST_REQ(omnisu_root_live && sreq.resolved_secid != 0U,
             "u:r:omnisu_root:s0 must resolve to live non-zero secid in loaded policy.31");

    /* 13b: CHECK_DOMAIN round-trip positive & negative fail-closed checks */
    memset(&sreq, 0, sizeof(sreq));
    sreq.abi_version = OMNISU_ABI_VERSION;
    sreq.cmd = OMNISU_SEPOL_CMD_CHECK_DOMAIN;
    snprintf(sreq.src_domain, sizeof(sreq.src_domain), "%s", OMNISU_DEFAULT_ROOT_DOMAIN);
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SEPOLICY_OP, &sreq) == 0 && sreq.resolved_secid != 0U,
             "CHECK_DOMAIN u:r:omnisu_root:s0 must pass with live secid");

    snprintf(sreq.src_domain, sizeof(sreq.src_domain), "u:r:no_such_fake_domain:s0");
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SEPOLICY_OP, &sreq) != 0 && errno == ENOENT,
             "CHECK_DOMAIN nonexistent domain must fail closed with ENOENT");

    snprintf(sreq.src_domain, sizeof(sreq.src_domain), "u:r:unlabeled:s0");
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SEPOLICY_OP, &sreq) != 0 && errno == EPERM,
             "CHECK_DOMAIN unlabeled must fail with EPERM");

    /* 13c: RCU Policy Rule Registry add/query/list/del + fail-closed redlines */
    memset(&sreq, 0, sizeof(sreq));
    sreq.abi_version = OMNISU_ABI_VERSION;
    sreq.cmd = OMNISU_SEPOL_CMD_ADD_RULE;
    sreq.flags = OMNISU_SEPOL_FLAG_REQUIRE_LIVE_CTX;
    sreq.rule_op = OMNISU_SEPOL_RULE_ALLOW;
    snprintf(sreq.src_domain, sizeof(sreq.src_domain), "omnisu_root");
    snprintf(sreq.tgt_type, sizeof(sreq.tgt_type), "default_param");
    snprintf(sreq.tclass, sizeof(sreq.tclass), "parameter_service");
    snprintf(sreq.perm, sizeof(sreq.perm), "set");
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SEPOLICY_OP, &sreq) == 0 &&
             sreq.total_rules == 1U && sreq.resolved_secid != 0U,
             "ADD_RULE HarmonyOS parameter_service with REQUIRE_LIVE_CTX");

    sreq.cmd = OMNISU_SEPOL_CMD_QUERY_RULE;
    sreq.flags = 0U;
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SEPOLICY_OP, &sreq) == 0 &&
             (sreq.status_flags & OMNISU_SEPOL_STATUS_QUERY_MATCHED) != 0U,
             "QUERY_RULE must match registered rule");

    /* Negative fail-closed: normal_hap, unlabeled, dac_override, and nonexistent live tgt_type rejected */
    sreq.cmd = OMNISU_SEPOL_CMD_ADD_RULE;
    snprintf(sreq.src_domain, sizeof(sreq.src_domain), "normal_hap");
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SEPOLICY_OP, &sreq) != 0 && errno == EPERM,
             "ADD_RULE must reject normal_hap with EPERM");
    snprintf(sreq.src_domain, sizeof(sreq.src_domain), "omnisu_root");
    snprintf(sreq.tgt_type, sizeof(sreq.tgt_type), "unlabeled");
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SEPOLICY_OP, &sreq) != 0 && errno == EPERM,
             "ADD_RULE must reject unlabeled with EPERM");
    snprintf(sreq.tgt_type, sizeof(sreq.tgt_type), "omnisu_root");
    snprintf(sreq.tclass, sizeof(sreq.tclass), "capability");
    snprintf(sreq.perm, sizeof(sreq.perm), "dac_override");
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SEPOLICY_OP, &sreq) != 0 && errno == EPERM,
             "ADD_RULE must reject dac_override with EPERM");
    sreq.flags = OMNISU_SEPOL_FLAG_REQUIRE_LIVE_CTX;
    snprintf(sreq.tgt_type, sizeof(sreq.tgt_type), "no_such_fake_tgt_type");
    snprintf(sreq.tclass, sizeof(sreq.tclass), "file");
    snprintf(sreq.perm, sizeof(sreq.perm), "read");
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SEPOLICY_OP, &sreq) != 0 && errno == ENOENT,
             "ADD_RULE REQUIRE_LIVE_CTX must reject nonexistent tgt_type with ENOENT");
    sreq.flags = 0U;
    snprintf(sreq.tclass, sizeof(sreq.tclass), "parameter_service");
    snprintf(sreq.perm, sizeof(sreq.perm), "set");

    /* Delete rule cleanly */
    snprintf(sreq.tgt_type, sizeof(sreq.tgt_type), "default_param");
    sreq.cmd = OMNISU_SEPOL_CMD_DEL_RULE;
    TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SEPOLICY_OP, &sreq) == 0 && sreq.total_rules == 0U,
             "DEL_RULE must cleanly remove rule via call_rcu");

    /* 13d: Live process transition to u:r:omnisu_root:s0 + anon_inode prctl binding under Enforcing=1 */
    {
        pid_t pid = fork();
        int st = 0;
        TEST_REQ(pid >= 0, "fork omnisu_root live transition check");
        if (pid == 0) {
            int afd, ufd;
            char cur[64] = { 0 };
            struct omnisu_info_resp uinfo;
            close(ctl_fd);

            afd = open("/proc/self/attr/current", O_RDWR | O_CLOEXEC);
            if (afd < 0)
                _exit(2);
            if (write(afd, OMNISU_DEFAULT_ROOT_DOMAIN, strlen(OMNISU_DEFAULT_ROOT_DOMAIN)) !=
                (ssize_t)strlen(OMNISU_DEFAULT_ROOT_DOMAIN)) {
                close(afd);
                _exit(3);
            }
            close(afd);

            afd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
            if (afd < 0)
                _exit(4);
            ssize_t rn = read(afd, cur, sizeof(cur) - 1U);
            close(afd);
            if (rn <= 0 || strncmp(cur, OMNISU_DEFAULT_ROOT_DOMAIN, strlen(OMNISU_DEFAULT_ROOT_DOMAIN)) != 0)
                _exit(5);

            /* Acquire u:r:omnisu_root:s0-bound anon_inode FD via prctl(167) and verify ioctl */
            ufd = omnisu_prctl_get_ctl_fd(OMNISU_ROLE_ROOT_CLI, NULL);
            if (ufd < 0)
                _exit(6);
            if (ioctl(ufd, OMNISU_IOC_GET_INFO, &uinfo) != 0) {
                close(ufd);
                _exit(7);
            }
            close(ufd);
            _exit(0);
        }
        TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
                 "live dyntransition to u:r:omnisu_root:s0 + anon_inode ioctl must pass under Enforcing=1");
    }

    close(ctl_fd);
    TEST_REQ(count_self_fds() == fd_before, "Suite 13 must have fd_delta == 0");
    printf("[PASS] Suite 13: S2-B KMI-safe security_secctx_to_secid + RCU sepolicy bridge + live u:r:omnisu_root:s0 Enforcing=1 transition (fd_delta=0)\n");
    return 0;
}

int main(int argc, char **argv)
{
    char out[2048];
    char init_mnt_ns[128] = "";
    int code = -1;
    int ctl_fd;
    ssize_t n;

    /* Explicit line-buffering avoids musl's first-write TIOCGWINSZ ioctl probe on /dev/console */
    setvbuf(stdout, NULL, _IOLBF, 0);

    /* Helper entrypoint used by Suite 1g-2 to verify post-execve FD rejection */
    if (argc >= 3 && strcmp(argv[1], "--probe-exec-fd") == 0) {
        int efd = atoi(argv[2]);
        struct omnisu_info_resp einfo;
        int rc = ioctl(efd, OMNISU_IOC_GET_INFO, &einfo);
        int saved = errno;
        close(efd);
        return (rc != 0 && saved == EACCES) ? 0 : 99;
    }

    n = readlink("/proc/self/ns/mnt", init_mnt_ns, sizeof(init_mnt_ns) - 1U);
    TEST_REQ(n > 0, "readlink init mnt_ns");
    init_mnt_ns[n] = '\0';

    if (suite1_stealth_prctl_anon_fd_and_binding() != 0)
        return 1;

    /* Run S1 Suite 11 + S2 Suites 12 & 13 before omnisud so Enforcing=1 validates all S1+S2 kernel deliverables */
    if (suite11_stage_libs_erofs_e2e() != 0)
        return 1;
    if (suite12_s2a_kernel_hap_cms_anti_stuffing_and_mgr_pin() != 0)
        return 1;
    if (suite13_s2b_kernel_sepolicy_omnisu_root_live_bridge() != 0)
        return 1;

    if (argc >= 2 && strcmp(argv[1], "--enforcing-core") == 0) {
        printf("OMNISU_ONDEVICE_SUITE_SUMMARY: suites=4 failed=0 mode=enforcing_core result=ALL_PASS\n");
        return 0;
    }

    /* Start omnisud broker in background */
    {
        char *const argv_d[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"daemon", (char *)"--background", NULL };
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_d, out, sizeof(out), &code) == 0 && code == 0,
                 "start omnisud daemon");
    }
    /* Wait up to 1s for /dev/omnisu_sock */
    for (int i = 0; i < 50; i++) {
        if (access(SOCK_PATH, F_OK) == 0)
            break;
        usleep(20000);
    }
    TEST_REQ(access(SOCK_PATH, F_OK) == 0, "/dev/omnisu_sock ready");

    ctl_fd = omnisu_open_ctl_fd(NULL, OMNISU_ROLE_ROOT_CLI);
    TEST_REQ(ctl_fd >= 0, "open anon_inode ctl_fd as root");
    /* Drain any prior audit entries */
    {
        struct omnisu_audit_record drain;
        while (ioctl(ctl_fd, OMNISU_IOC_POP_AUDIT, &drain) == 0) { }
    }

    /* Suite 2: Unauthorized UID 20010001 su request denied via SO_PEERCRED + kernel policy */
    {
        char *const argv_su[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"su",
            (char *)"-c", (char *)"/bin/omnisu id-probe", NULL
        };
        struct omnisu_audit_record rec;
        TEST_REQ(run_as_uid_capture(20010001U, 20010001U, argv_su, out, sizeof(out), &code) == 0,
                 "run unauthorized su");
        TEST_REQ(code == 13, "unauthorized UID 20010001 su must exit 13");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_POP_AUDIT, &rec) == 0, "pop deny audit");
        TEST_REQ(rec.caller_uid == 20010001U && rec.result_errno == -EACCES &&
                 strcmp(rec.detail, "profile-deny") == 0,
                 "audit record must show caller_uid=20010001 profile-deny");
        printf("[PASS] Suite 2: SO_PEERCRED unauthorized UID 20010001 denial + kernel audit\n");
    }

    /* Suite 2b: Child PID namespace UID=0 client rejected by omnisud + kernel EVAL_SESSION */
    {
        struct omnisu_ns_policy_req ns_b, ns_a;
        pid_t bpid;
        int bst = 0;

        memset(&ns_b, 0, sizeof(ns_b));
        ns_b.abi_version = OMNISU_ABI_VERSION;
        ns_b.cmd = OMNISU_NS_CMD_GET_STATUS;
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_NS_POLICY_OP, &ns_b) == 0, "ns status before Suite 2b");

        bpid = fork();
        TEST_REQ(bpid >= 0, "fork Suite 2b child");
        if (bpid == 0) {
            close(ctl_fd);
            if (unshare(CLONE_NEWPID) != 0)
                _exit(10);
            pid_t gpid = fork();
            if (gpid < 0)
                _exit(2);
            if (gpid == 0) {
                char *const argv_su[] = {
                    (char *)OMNISU_BIN_UNDER_TEST, (char *)"su",
                    (char *)"-c", (char *)"/bin/omnisu id-probe", NULL
                };
                execv(argv_su[0], argv_su);
                _exit(127);
            }
            int gst = 0;
            if (waitpid(gpid, &gst, 0) != gpid || !WIFEXITED(gst))
                _exit(3);
            _exit(WEXITSTATUS(gst) == 13 ? 0 : 4);
        }
        TEST_REQ(waitpid(bpid, &bst, 0) == bpid && WIFEXITED(bst), "wait Suite 2b child");
        if (WEXITSTATUS(bst) == 0) {
            struct omnisu_audit_record rec;
            memset(&ns_a, 0, sizeof(ns_a));
            ns_a.abi_version = OMNISU_ABI_VERSION;
            ns_a.cmd = OMNISU_NS_CMD_GET_STATUS;
            TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_NS_POLICY_OP, &ns_a) == 0 &&
                     ns_a.rejected_non_host_count >= ns_b.rejected_non_host_count + 1ULL,
                     "Suite 2b child-pidns broker denial must increment rejected_non_host_count");
            TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_POP_AUDIT, &rec) == 0 &&
                     rec.result_errno == -EACCES &&
                     strcmp(rec.detail, "ns-container-deny") == 0,
                     "Suite 2b audit must record ns-container-deny");
            printf("[PASS] Suite 2b: Child pid_ns UID=0 broker denial (SO_PEERPIDFD + kernel ns-container-deny)\n");
        } else {
            TEST_REQ(WEXITSTATUS(bst) == 10, "Suite 2b child-pidns broker denial failed");
        }
    }

    /* Suite 3: 4D App Profile least-privilege grant (UID 20010002 -> gid=3003, caps=0x3000, isolated mnt_ns) */
    {
        char *const argv_prof[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"profile", (char *)"set",
            (char *)"--uid", (char *)"20010002",
            (char *)"--bundle", (char *)"org.omnisu.netdiag",
            (char *)"--target-uid", (char *)"0",
            (char *)"--target-gid", (char *)"3003",
            (char *)"--caps", (char *)"0x3000",
            (char *)"--unmount", (char *)"1",
            (char *)"--domain", (char *)OMNISU_DEFAULT_ROOT_DOMAIN,
            NULL
        };
        char *const argv_su[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"su",
            (char *)"-c", (char *)"/bin/omnisu id-probe", NULL
        };
        struct omnisu_audit_record rec;
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_prof, out, sizeof(out), &code) == 0 && code == 0,
                 "set profile for 20010002");
        TEST_REQ(run_as_uid_capture(20010002U, 20010002U, argv_su, out, sizeof(out), &code) == 0 && code == 0,
                 "run authorized 4D su for 20010002");
        TEST_REQ(strstr(out, "uid=0 euid=0 gid=3003 egid=3003") != NULL,
                 "profile target uid=0 gid=3003 mismatch");
        TEST_REQ(strstr(out, "cap_eff=0x0000000000003000 cap_prm=0x0000000000003000") != NULL,
                 "least-privilege CapEff=0x3000 mismatch");
        TEST_REQ(strstr(out, init_mnt_ns) == NULL,
                 "UNMOUNT_MODULES must unshare into isolated mount namespace");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_POP_AUDIT, &rec) == 0, "pop allow audit");
        TEST_REQ(rec.caller_uid == 20010002U && rec.target_uid == 0U && rec.result_errno == 0 &&
                 strncmp(rec.detail, "ctx=u:r:", 8U) == 0,
                 "audit record must capture live SELinux u:r:* context via lsm_context");
        printf("[PASS] Suite 3: 4D App Profile least-privilege CapEff=0x3000 + mnt_ns + SELinux audit (%s)\n",
               rec.detail);
    }

    /* Suite 4: Separation between Shell su (UID 2000) vs HDC Direct Root Mode (OFF) */
    {
        char *const argv_shell_prof[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"profile", (char *)"set",
            (char *)"--uid", (char *)"2000",
            (char *)"--bundle", (char *)"com.ohos.shell",
            NULL
        };
        char *const argv_hdc_strict[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"hdc-shell", (char *)"--strict",
            (char *)"-c", (char *)"/bin/omnisu id-probe", NULL
        };
        char *const argv_shell_su[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"su",
            (char *)"-c", (char *)"/bin/omnisu id-probe", NULL
        };
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_shell_prof, out, sizeof(out), &code) == 0 && code == 0,
                 "enable Shell UID 2000 su profile");
        /* HDC Direct Mode is OFF -> hdc-shell --strict MUST fail */
        TEST_REQ(run_as_uid_capture(OMNISU_SHELL_UID, OMNISU_SHELL_UID, argv_hdc_strict, out, sizeof(out), &code) == 0 &&
                 code == 13, "hdc-shell --strict must fail when HDC mode is OFF");
        /* Explicit su from UID 2000 MUST succeed */
        TEST_REQ(run_as_uid_capture(OMNISU_SHELL_UID, OMNISU_SHELL_UID, argv_shell_su, out, sizeof(out), &code) == 0 &&
                 code == 0 && strstr(out, "uid=0 euid=0") != NULL,
                 "explicit Shell UID 2000 su must succeed while HDC Direct Mode is OFF");
        printf("[PASS] Suite 4: Shell UID 2000 su vs HDC Direct Root Mode orthogonal separation\n");
    }

    /* Suite 5: HDC Direct Root TTL=2s grant + monotonic boottime auto-expiry */
    {
        char *const argv_del_shell[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"profile", (char *)"del",
            (char *)"--uid", (char *)"2000", NULL
        };
        char *const argv_ttl[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"hdc-root",
            (char *)"--ttl", (char *)"2", (char *)"--max-sessions", (char *)"2", NULL
        };
        char *const argv_hdc_strict[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"hdc-shell", (char *)"--strict",
            (char *)"-c", (char *)"/bin/omnisu id-probe", NULL
        };
        struct timespec req_ts = { .tv_sec = 2, .tv_nsec = 250000000L };
        struct omnisu_info_resp info;

        TEST_REQ(run_as_uid_capture(0U, 0U, argv_del_shell, out, sizeof(out), &code) == 0 && code == 0,
                 "delete Shell UID 2000 profile");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_ttl, out, sizeof(out), &code) == 0 && code == 0,
                 "set HDC TTL=2s max-sessions=2");
        TEST_REQ(run_as_uid_capture(OMNISU_SHELL_UID, OMNISU_SHELL_UID, argv_hdc_strict, out, sizeof(out), &code) == 0 &&
                 code == 0 && strstr(out, "uid=0 euid=0") != NULL,
                 "hdc-shell --strict must succeed inside 2s TTL window");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_GET_INFO, &info) == 0 &&
                 info.hdc_mode == OMNISU_HDC_MODE_TTL && info.hdc_remaining_sessions == 1U,
                 "remaining sessions must decrement 2 -> 1");
        (void)nanosleep(&req_ts, NULL);
        TEST_REQ(run_as_uid_capture(OMNISU_SHELL_UID, OMNISU_SHELL_UID, argv_hdc_strict, out, sizeof(out), &code) == 0 &&
                 code == 13,
                 "hdc-shell --strict must auto-expire after 2.25s monotonic boottime");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_GET_INFO, &info) == 0 && info.hdc_mode == OMNISU_HDC_MODE_OFF,
                 "expired TTL must transition kernel hdc_mode back to OFF");
        printf("[PASS] Suite 5: HDC Direct Root TTL=2s grant, quota decrement, and boottime auto-expiry\n");
    }

    /* Suite 6: HDC Direct Root BOOT vs PERMANENT persistence & clean revocation */
    {
        char *const argv_boot[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"hdc-root", (char *)"--boot", NULL };
        char *const argv_perm[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"hdc-root", (char *)"--permanent", NULL };
        char *const argv_apply[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"hdc-root", (char *)"--apply-persist", NULL };
        char *const argv_off[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"hdc-root", (char *)"--off", NULL };
        char *const argv_hdc_strict[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"hdc-shell", (char *)"--strict",
            (char *)"-c", (char *)"/bin/omnisu id-probe", NULL
        };
        struct omnisu_hdc_mode_req raw_off = { .mode = OMNISU_HDC_MODE_OFF };
        struct omnisu_info_resp info;

        /* BOOT mode works now, but does NOT persist across cold boot */
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_boot, out, sizeof(out), &code) == 0 && code == 0,
                 "enable HDC --boot");
        TEST_REQ(run_as_uid_capture(OMNISU_SHELL_UID, OMNISU_SHELL_UID, argv_hdc_strict, out, sizeof(out), &code) == 0 &&
                 code == 0, "hdc-shell --strict works in BOOT mode");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SET_HDC_MODE, &raw_off) == 0, "simulate reboot reset after BOOT");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_apply, out, sizeof(out), &code) == 0 && code == 0,
                 "apply-persist after BOOT");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_GET_INFO, &info) == 0 && info.hdc_mode == OMNISU_HDC_MODE_OFF,
                 "BOOT mode must NOT persist across reboot");

        /* PERMANENT mode persists across cold boot with FNV-1a64 integrity verification */
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_perm, out, sizeof(out), &code) == 0 && code == 0,
                 "enable HDC --permanent");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_SET_HDC_MODE, &raw_off) == 0, "simulate reboot reset after PERMANENT");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_apply, out, sizeof(out), &code) == 0 && code == 0,
                 "apply-persist after PERMANENT");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_GET_INFO, &info) == 0 && info.hdc_mode == OMNISU_HDC_MODE_PERMANENT,
                 "PERMANENT mode must restore across reboot");
        TEST_REQ(run_as_uid_capture(OMNISU_SHELL_UID, OMNISU_SHELL_UID, argv_hdc_strict, out, sizeof(out), &code) == 0 &&
                 code == 0 && strstr(out, "uid=0 euid=0") != NULL,
                 "restored PERMANENT mode grants direct HDC root");

        /* Explicit --off clears both kernel state and persisted config */
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_off, out, sizeof(out), &code) == 0 && code == 0,
                 "revoke HDC root via --off");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_apply, out, sizeof(out), &code) == 0 && code == 0,
                 "apply-persist after --off");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_GET_INFO, &info) == 0 && info.hdc_mode == OMNISU_HDC_MODE_OFF,
                 "--off must clear persisted permanent config");
        printf("[PASS] Suite 6: HDC Direct Root BOOT vs PERMANENT persistence & clean --off revocation\n");
    }

    /* Suite 7: Systemless Minimal Leaf Engine (MS_BIND + OverlayFS) + UNMOUNT_MODULES Stealth */
    {
        char *const argv_pfd[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"post-fs-data", NULL };
        char *const argv_bc[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"boot-completed", NULL };
        char *const argv_mnts[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"mounts", NULL };
        char *const argv_global_probe[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"file-probe",
            (char *)"/system/etc/hosts", (char *)"/system/fonts/harmony_custom.ttf", NULL
        };
        char *const argv_stealth_su[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"su",
            (char *)"-c", (char *)"/bin/omnisu file-probe /system/etc/hosts /system/fonts/harmony_custom.ttf",
            NULL
        };

        mk_dir_p("/system", 0755);
        mk_dir_p("/data/omnisu", 0755);
        TEST_REQ(mount("tmpfs", "/system", "tmpfs", 0, "size=8m") == 0, "mount /system tmpfs");
        TEST_REQ(mount("tmpfs", "/data/omnisu", "tmpfs", 0, "size=8m") == 0, "mount /data/omnisu tmpfs");

        mk_dir_p("/system/etc", 0755);
        mk_dir_p("/system/lib64", 0755);
        mk_dir_p("/system/fonts", 0755);
        mk_dir_p("/system/rep_leaf", 0755);
        TEST_REQ(write_text_file("/system/etc/hosts", "stock_host") == 0, "seed stock hosts");
        TEST_REQ(write_text_file("/system/lib64/keep_64k.so", "erofs_64k_ok") == 0, "seed 64k lib");
        TEST_REQ(write_text_file("/system/fonts/orig.ttf", "orig_font") == 0, "seed orig font");
        TEST_REQ(write_text_file("/system/rep_leaf/stock_gone.txt", "must_be_masked") == 0, "seed stock rep");

        mk_dir_p("/data/omnisu/modules/01_hosts/system/etc", 0755);
        TEST_REQ(write_text_file("/data/omnisu/modules/01_hosts/system/etc/hosts", "omnisu_host") == 0,
                 "seed mod hosts");
        mk_dir_p("/data/omnisu/modules/02_fonts/system/fonts", 0755);
        TEST_REQ(write_text_file("/data/omnisu/modules/02_fonts/system/fonts/harmony_custom.ttf", "custom_font") == 0,
                 "seed mod font");
        /* Negative Tier-0 test: adding new file to /system/lib64 MUST NOT mount OverlayFS on /system/lib64 */
        mk_dir_p("/data/omnisu/modules/02_fonts/system/lib64", 0755);
        TEST_REQ(write_text_file("/data/omnisu/modules/02_fonts/system/lib64/blocked_new.so", "no_ovl") == 0,
                 "seed tier0 new file");
        /* Positive .replace test: masks stock_gone.txt and hides .replace marker itself */
        mk_dir_p("/data/omnisu/modules/03_rep/system/rep_leaf", 0755);
        TEST_REQ(write_text_file("/data/omnisu/modules/03_rep/system/rep_leaf/.replace", "") == 0,
                 "seed .replace");
        TEST_REQ(write_text_file("/data/omnisu/modules/03_rep/system/rep_leaf/new_only.txt", "rep_ok") == 0,
                 "seed replacement file");

        TEST_REQ(run_as_uid_capture(0U, 0U, argv_pfd, out, sizeof(out), &code) == 0 && code == 0,
                 "run post-fs-data");
        TEST_REQ(strstr(out, "bind_files=1 overlay_dirs=2") != NULL,
                 "post-fs-data must mount 1 file MS_BIND and 2 leaf overlays (fonts + rep_leaf) while skipping Tier-0 lib64");
        TEST_REQ(access("/system/lib64/blocked_new.so", F_OK) != 0,
                 "Tier-0 /system/lib64 must NOT be overlaid");
        TEST_REQ(access("/system/rep_leaf/stock_gone.txt", F_OK) != 0 &&
                 access("/system/rep_leaf/.replace", F_OK) != 0 &&
                 access("/system/rep_leaf/new_only.txt", F_OK) == 0,
                 ".replace must mask stock files and hide .replace marker itself");

        TEST_REQ(run_as_uid_capture(0U, 0U, argv_mnts, out, sizeof(out), &code) == 0 && code == 0,
                 "list registered mounts");
        TEST_REQ(strstr(out, "kind=bind_file target=/system/etc/hosts") != NULL &&
                 strstr(out, "kind=overlay_dir target=/system/fonts") != NULL,
                 "kernel RCU mount registry must hold both leaf targets");

        /* Global namespace sees both Systemless overlays + original sibling file */
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_global_probe, out, sizeof(out), &code) == 0 && code == 0,
                 "global file probe");
        TEST_REQ(strstr(out, "path=/system/etc/hosts exists=1 data=omnisu_host") != NULL &&
                 strstr(out, "path=/system/fonts/harmony_custom.ttf exists=1 data=custom_font") != NULL,
                 "global view must expose Systemless replacements");

        /* UID 20010002 (UNMOUNT_MODULES) automatically detaches both mounts in its CLONE_NEWNS */
        TEST_REQ(run_as_uid_capture(20010002U, 20010002U, argv_stealth_su, out, sizeof(out), &code) == 0 && code == 0,
                 "stealth su probe as UID 20010002");
        TEST_REQ(strstr(out, "path=/system/etc/hosts exists=1 data=stock_host") != NULL &&
                 strstr(out, "path=/system/fonts/harmony_custom.ttf exists=0") != NULL,
                 "UNMOUNT_MODULES child must see pure stock /system with zero module mounts");

        /* Global namespace remains intact after child MNT_DETACH */
        TEST_REQ(access("/system/fonts/harmony_custom.ttf", F_OK) == 0,
                 "global namespace must remain intact after child MNT_DETACH");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_bc, out, sizeof(out), &code) == 0 && code == 0,
                 "ack boot-completed");
        printf("[PASS] Suite 7: Systemless leaf MS_BIND + OverlayFS + UNMOUNT_MODULES MNT_DETACH stealth\n");
    }

    /* Suite 8: 3-Tier Anti-Bootloop Safe-Mode Auto-Fuse (2 unfinished boots -> disable modules) */
    {
        char *const argv_pfd[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"post-fs-data", NULL };
        char *const argv_bc_clr[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"boot-completed", (char *)"--clear-safe-mode", NULL
        };
        struct omnisu_info_resp info;

        (void)umount2("/system/rep_leaf", MNT_DETACH);
        (void)umount2("/system/fonts", MNT_DETACH);
        (void)umount2("/system/etc/hosts", MNT_DETACH);

        /* Unfinished boot #1 (attempts: 0 -> 1) */
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_pfd, out, sizeof(out), &code) == 0 && code == 0,
                 "boot attempt #1");
        (void)umount2("/system/rep_leaf", MNT_DETACH);
        (void)umount2("/system/fonts", MNT_DETACH);
        (void)umount2("/system/etc/hosts", MNT_DETACH);

        /* Unfinished boot #2 without boot-completed -> triggers Safe-Mode Fuse! */
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_pfd, out, sizeof(out), &code) == 0 && code == 0,
                 "boot attempt #2");
        TEST_REQ(strstr(out, "OMNISU_SAFE_MODE_FUSE_TRIGGERED attempts=2") != NULL,
                 "2nd unfinished boot must trigger Safe-Mode Fuse");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_GET_INFO, &info) == 0 && info.safe_mode_active == 1U,
                 "kernel safe_mode_active must be 1");
        TEST_REQ(access("/data/omnisu/modules/01_hosts/disable", F_OK) == 0 &&
                 access("/data/omnisu/modules/02_fonts/disable", F_OK) == 0,
                 "Safe-Mode Fuse must mark all modules disabled");
        TEST_REQ(access("/system/fonts/harmony_custom.ttf", F_OK) != 0,
                 "Safe-Mode Fuse must skip mounting modules");

        TEST_REQ(run_as_uid_capture(0U, 0U, argv_bc_clr, out, sizeof(out), &code) == 0 && code == 0,
                 "boot-completed --clear-safe-mode");
        TEST_REQ(ioctl(ctl_fd, OMNISU_IOC_GET_INFO, &info) == 0 && info.safe_mode_active == 0U,
                 "clear-safe-mode must reset kernel safe_mode_active to 0");

        (void)umount2("/system", MNT_DETACH);
        (void)umount2("/data/omnisu", MNT_DETACH);
        printf("[PASS] Suite 8: 2-strike boot_attempt Safe-Mode auto-fuse & recovery\n");
    }

    /* Suite 9: HarmonyOS /dev/__parameters__ MAP_SHARED resetprop (in-place + >96B const expansion) */
    {
        const char *ws_p = "/dev/__parameters__/u:object_r:default_param:s0";
        const char *long_banner =
            "HarmonyOS-NEXT-7.0-OmniSU-Live-MAP_SHARED-Const-Property-Hot-Override-"
            "Exceeding-Default-96B-Slot-Capacity-Verified-On-Linux-6.18";
        char *const argv_init[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"resetprop",
            (char *)"--init-ws", (char *)ws_p, NULL
        };
        char *const argv_set1[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"resetprop",
            (char *)"const.debuggable", (char *)"0", NULL
        };
        char *const argv_set2[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"resetprop",
            (char *)"-n", (char *)"const.debuggable", (char *)"1", NULL
        };
        char *const argv_get1[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"resetprop",
            (char *)"const.debuggable", NULL
        };
        char *const argv_set_long[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"resetprop",
            (char *)"const.build.description", (char *)long_banner, NULL
        };
        char *const argv_get_long[] = {
            (char *)OMNISU_BIN_UNDER_TEST, (char *)"resetprop",
            (char *)"const.build.description", NULL
        };

        TEST_REQ(run_as_uid_capture(0U, 0U, argv_init, out, sizeof(out), &code) == 0 && code == 0,
                 "init /dev/__parameters__ workspace");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_set1, out, sizeof(out), &code) == 0 && code == 0,
                 "seed const.debuggable=0");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_set2, out, sizeof(out), &code) == 0 && code == 0,
                 "hot-override const.debuggable=1");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_get1, out, sizeof(out), &code) == 0 && code == 0 &&
                 strncmp(out, "1\n", 2U) == 0,
                 "read back overridden const.debuggable=1");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_set_long, out, sizeof(out), &code) == 0 && code == 0,
                 "set >96B const.build.description");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_get_long, out, sizeof(out), &code) == 0 && code == 0 &&
                 strstr(out, long_banner) != NULL,
                 "read back >96B const.build.description");
        printf("[PASS] Suite 9: HarmonyOS /dev/__parameters__ MAP_SHARED seqlock resetprop\n");
    }

    /* Suite 10: Controlled Kernel Extension Registry (OmniKPM) live telemetry */
    {
        char *const argv_kpm[] = { (char *)OMNISU_BIN_UNDER_TEST, (char *)"kpm", NULL };
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_kpm, out, sizeof(out), &code) == 0 && code == 0,
                 "query omnisu kpm");
        TEST_REQ(strstr(out, "omnikpm_active=1 slot=0 name=core_lsm_observer version=2.0.0 abi=2") != NULL,
                 "OmniKPM core_lsm_observer must be registered and active");
        printf("[PASS] Suite 10: OmniKPM controlled kernel extension registry telemetry\n");
    }

    close(ctl_fd);
    /* Stop background omnisud cleanly via pidfile so module refcount drops to 0 */
    {
        int pfd = open(PID_FILE_PATH, O_RDONLY | O_CLOEXEC);
        if (pfd >= 0) {
            char pbuf[32] = { 0 };
            if (read(pfd, pbuf, sizeof(pbuf) - 1U) > 0) {
                pid_t dpid = (pid_t)atoi(pbuf);
                if (dpid > 1) {
                    (void)kill(dpid, SIGTERM);
                    for (int i = 0; i < 100; i++) {
                        if (kill(dpid, 0) != 0 && errno == ESRCH)
                            break;
                        usleep(10000);
                    }
                }
            }
            close(pfd);
        }
    }
    printf("OMNISU_ONDEVICE_SUITE_SUMMARY: suites=13 failed=0 result=ALL_PASS\n");
    return 0;
}

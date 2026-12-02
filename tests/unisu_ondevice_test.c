// SPDX-License-Identifier: Apache-2.0
/*
 * unisu_ondevice_test.c - Live 6-Suite On-Device Verification Runner
 * for unisu_kmod.ko + unisu / unisud on HarmonyOS NEXT musl + Linux 6.18.32-4k.
 *
 * Verifies:
 *   1. Unauthorized UID (20010001) /dev/unisu_ctl open EACCES + Shell (2000) admin ioctl EPERM
 *   2. AF_UNIX SO_PEERCRED broker denial for unauthorized UID (20010001) + audit capture
 *   3. 4D App Profile least-privilege grant (UID 20010002 -> euid=0, gid=3003,
 *      CapEff=0x3000 CAP_NET_ADMIN|CAP_NET_RAW, isolated mnt_ns, live SELinux ctx audit)
 *   4. Strict separation between Shell su (UID 2000) and HDC Direct Root Mode (OFF)
 *   5. HDC Direct Root TTL mode (2s) grant, session quota decrement, and monotonic auto-expiry
 *   6. HDC Direct Root BOOT vs PERMANENT FNV-1a64 persistence & clean --off revocation
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "unisu_core_logic.h"

#define UNISU_BIN_UNDER_TEST "/bin/unisu"
#define CTL_DEV_PATH         "/dev/unisu_ctl"
#define SOCK_PATH            "/dev/unisu_sock"

#define TEST_REQ(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[ONDEVICE_FAIL] line=%d: %s (errno=%d)\n", __LINE__, (msg), errno); \
        return 1; \
    } \
} while (0)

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

static int suite1_devnode_access_control(void)
{
    pid_t pid;
    int st = 0;

    /* 1a: Sandbox app UID 20010001 cannot open /dev/unisu_ctl */
    pid = fork();
    TEST_REQ(pid >= 0, "fork suite1a");
    if (pid == 0) {
        int fd;
        if (setgroups(0, NULL) != 0 ||
            setresgid(20010001U, 20010001U, 20010001U) != 0 ||
            setresuid(20010001U, 20010001U, 20010001U) != 0)
            _exit(2);
        fd = open(CTL_DEV_PATH, O_RDWR | O_CLOEXEC);
        if (fd >= 0) {
            close(fd);
            _exit(3);
        }
        _exit(errno == EACCES ? 0 : 4);
    }
    TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
             "UID 20010001 must get EACCES on /dev/unisu_ctl");

    /* 1b: Shell UID 2000 can read status but gets EPERM on admin ioctls */
    pid = fork();
    TEST_REQ(pid >= 0, "fork suite1b");
    if (pid == 0) {
        struct unisu_info_resp info;
        struct unisu_hdc_mode_req hreq = { .mode = UNISU_HDC_MODE_PERMANENT };
        int fd;
        if (setgroups(0, NULL) != 0 ||
            setresgid(UNISU_SHELL_UID, UNISU_SHELL_UID, UNISU_SHELL_UID) != 0 ||
            setresuid(UNISU_SHELL_UID, UNISU_SHELL_UID, UNISU_SHELL_UID) != 0)
            _exit(2);
        fd = open(CTL_DEV_PATH, O_RDWR | O_CLOEXEC);
        if (fd < 0)
            _exit(3);
        if (ioctl(fd, UNISU_IOC_GET_INFO, &info) != 0 || info.abi_version != UNISU_ABI_VERSION)
            _exit(4);
        if (ioctl(fd, UNISU_IOC_SET_HDC_MODE, &hreq) == 0 || errno != EPERM)
            _exit(5);
        close(fd);
        _exit(0);
    }
    TEST_REQ(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
             "UID 2000 must read GET_INFO and get EPERM on SET_HDC_MODE");
    printf("[PASS] Suite 1: /dev/unisu_ctl DAC + UID-gated open/ioctl enforcement\n");
    return 0;
}

int main(void)
{
    char out[2048];
    char init_mnt_ns[128] = "";
    int code = -1;
    int ctl_fd;
    ssize_t n;

    n = readlink("/proc/self/ns/mnt", init_mnt_ns, sizeof(init_mnt_ns) - 1U);
    TEST_REQ(n > 0, "readlink init mnt_ns");
    init_mnt_ns[n] = '\0';

    if (suite1_devnode_access_control() != 0)
        return 1;

    /* Start unisud broker in background */
    {
        char *const argv_d[] = { (char *)UNISU_BIN_UNDER_TEST, (char *)"daemon", (char *)"--background", NULL };
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_d, out, sizeof(out), &code) == 0 && code == 0,
                 "start unisud daemon");
    }
    /* Wait up to 1s for /dev/unisu_sock */
    for (int i = 0; i < 50; i++) {
        if (access(SOCK_PATH, F_OK) == 0)
            break;
        usleep(20000);
    }
    TEST_REQ(access(SOCK_PATH, F_OK) == 0, "/dev/unisu_sock ready");

    ctl_fd = open(CTL_DEV_PATH, O_RDWR | O_CLOEXEC);
    TEST_REQ(ctl_fd >= 0, "open /dev/unisu_ctl as root");
    /* Drain any prior audit entries */
    {
        struct unisu_audit_record drain;
        while (ioctl(ctl_fd, UNISU_IOC_POP_AUDIT, &drain) == 0) { }
    }

    /* Suite 2: Unauthorized UID 20010001 su request denied via SO_PEERCRED + kernel policy */
    {
        char *const argv_su[] = {
            (char *)UNISU_BIN_UNDER_TEST, (char *)"su",
            (char *)"-c", (char *)"/bin/unisu id-probe", NULL
        };
        struct unisu_audit_record rec;
        TEST_REQ(run_as_uid_capture(20010001U, 20010001U, argv_su, out, sizeof(out), &code) == 0,
                 "run unauthorized su");
        TEST_REQ(code == 13, "unauthorized UID 20010001 su must exit 13");
        TEST_REQ(ioctl(ctl_fd, UNISU_IOC_POP_AUDIT, &rec) == 0, "pop deny audit");
        TEST_REQ(rec.caller_uid == 20010001U && rec.result_errno == -EACCES &&
                 strcmp(rec.detail, "profile-deny") == 0,
                 "audit record must show caller_uid=20010001 profile-deny");
        printf("[PASS] Suite 2: SO_PEERCRED unauthorized UID 20010001 denial + kernel audit\n");
    }

    /* Suite 3: 4D App Profile least-privilege grant (UID 20010002 -> gid=3003, caps=0x3000, isolated mnt_ns) */
    {
        char *const argv_prof[] = {
            (char *)UNISU_BIN_UNDER_TEST, (char *)"profile", (char *)"set",
            (char *)"--uid", (char *)"20010002",
            (char *)"--bundle", (char *)"com.uniohos.netdiag",
            (char *)"--target-uid", (char *)"0",
            (char *)"--target-gid", (char *)"3003",
            (char *)"--caps", (char *)"0x3000",
            (char *)"--unmount", (char *)"1",
            (char *)"--domain", (char *)"u:r:init:s0",
            NULL
        };
        char *const argv_su[] = {
            (char *)UNISU_BIN_UNDER_TEST, (char *)"su",
            (char *)"-c", (char *)"/bin/unisu id-probe", NULL
        };
        struct unisu_audit_record rec;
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
        TEST_REQ(ioctl(ctl_fd, UNISU_IOC_POP_AUDIT, &rec) == 0, "pop allow audit");
        TEST_REQ(rec.caller_uid == 20010002U && rec.target_uid == 0U && rec.result_errno == 0 &&
                 strncmp(rec.detail, "ctx=u:r:", 8U) == 0,
                 "audit record must capture live SELinux u:r:* context via lsm_context");
        printf("[PASS] Suite 3: 4D App Profile least-privilege CapEff=0x3000 + mnt_ns + SELinux audit (%s)\n",
               rec.detail);
    }

    /* Suite 4: Separation between Shell su (UID 2000) vs HDC Direct Root Mode (OFF) */
    {
        char *const argv_shell_prof[] = {
            (char *)UNISU_BIN_UNDER_TEST, (char *)"profile", (char *)"set",
            (char *)"--uid", (char *)"2000",
            (char *)"--bundle", (char *)"com.ohos.shell",
            NULL
        };
        char *const argv_hdc_strict[] = {
            (char *)UNISU_BIN_UNDER_TEST, (char *)"hdc-shell", (char *)"--strict",
            (char *)"-c", (char *)"/bin/unisu id-probe", NULL
        };
        char *const argv_shell_su[] = {
            (char *)UNISU_BIN_UNDER_TEST, (char *)"su",
            (char *)"-c", (char *)"/bin/unisu id-probe", NULL
        };
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_shell_prof, out, sizeof(out), &code) == 0 && code == 0,
                 "enable Shell UID 2000 su profile");
        /* HDC Direct Mode is OFF -> hdc-shell --strict MUST fail */
        TEST_REQ(run_as_uid_capture(UNISU_SHELL_UID, UNISU_SHELL_UID, argv_hdc_strict, out, sizeof(out), &code) == 0 &&
                 code == 13, "hdc-shell --strict must fail when HDC mode is OFF");
        /* Explicit su from UID 2000 MUST succeed */
        TEST_REQ(run_as_uid_capture(UNISU_SHELL_UID, UNISU_SHELL_UID, argv_shell_su, out, sizeof(out), &code) == 0 &&
                 code == 0 && strstr(out, "uid=0 euid=0") != NULL,
                 "explicit Shell UID 2000 su must succeed while HDC Direct Mode is OFF");
        printf("[PASS] Suite 4: Shell UID 2000 su vs HDC Direct Root Mode orthogonal separation\n");
    }

    /* Suite 5: HDC Direct Root TTL=2s grant + monotonic boottime auto-expiry */
    {
        char *const argv_del_shell[] = {
            (char *)UNISU_BIN_UNDER_TEST, (char *)"profile", (char *)"del",
            (char *)"--uid", (char *)"2000", NULL
        };
        char *const argv_ttl[] = {
            (char *)UNISU_BIN_UNDER_TEST, (char *)"hdc-root",
            (char *)"--ttl", (char *)"2", (char *)"--max-sessions", (char *)"2", NULL
        };
        char *const argv_hdc_strict[] = {
            (char *)UNISU_BIN_UNDER_TEST, (char *)"hdc-shell", (char *)"--strict",
            (char *)"-c", (char *)"/bin/unisu id-probe", NULL
        };
        struct timespec req_ts = { .tv_sec = 2, .tv_nsec = 250000000L };
        struct unisu_info_resp info;

        TEST_REQ(run_as_uid_capture(0U, 0U, argv_del_shell, out, sizeof(out), &code) == 0 && code == 0,
                 "delete Shell UID 2000 profile");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_ttl, out, sizeof(out), &code) == 0 && code == 0,
                 "set HDC TTL=2s max-sessions=2");
        TEST_REQ(run_as_uid_capture(UNISU_SHELL_UID, UNISU_SHELL_UID, argv_hdc_strict, out, sizeof(out), &code) == 0 &&
                 code == 0 && strstr(out, "uid=0 euid=0") != NULL,
                 "hdc-shell --strict must succeed inside 2s TTL window");
        TEST_REQ(ioctl(ctl_fd, UNISU_IOC_GET_INFO, &info) == 0 &&
                 info.hdc_mode == UNISU_HDC_MODE_TTL && info.hdc_remaining_sessions == 1U,
                 "remaining sessions must decrement 2 -> 1");
        (void)nanosleep(&req_ts, NULL);
        TEST_REQ(run_as_uid_capture(UNISU_SHELL_UID, UNISU_SHELL_UID, argv_hdc_strict, out, sizeof(out), &code) == 0 &&
                 code == 13,
                 "hdc-shell --strict must auto-expire after 2.25s monotonic boottime");
        TEST_REQ(ioctl(ctl_fd, UNISU_IOC_GET_INFO, &info) == 0 && info.hdc_mode == UNISU_HDC_MODE_OFF,
                 "expired TTL must transition kernel hdc_mode back to OFF");
        printf("[PASS] Suite 5: HDC Direct Root TTL=2s grant, quota decrement, and boottime auto-expiry\n");
    }

    /* Suite 6: HDC Direct Root BOOT vs PERMANENT persistence & clean revocation */
    {
        char *const argv_boot[] = { (char *)UNISU_BIN_UNDER_TEST, (char *)"hdc-root", (char *)"--boot", NULL };
        char *const argv_perm[] = { (char *)UNISU_BIN_UNDER_TEST, (char *)"hdc-root", (char *)"--permanent", NULL };
        char *const argv_apply[] = { (char *)UNISU_BIN_UNDER_TEST, (char *)"hdc-root", (char *)"--apply-persist", NULL };
        char *const argv_off[] = { (char *)UNISU_BIN_UNDER_TEST, (char *)"hdc-root", (char *)"--off", NULL };
        char *const argv_hdc_strict[] = {
            (char *)UNISU_BIN_UNDER_TEST, (char *)"hdc-shell", (char *)"--strict",
            (char *)"-c", (char *)"/bin/unisu id-probe", NULL
        };
        struct unisu_hdc_mode_req raw_off = { .mode = UNISU_HDC_MODE_OFF };
        struct unisu_info_resp info;

        /* BOOT mode works now, but does NOT persist across cold boot */
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_boot, out, sizeof(out), &code) == 0 && code == 0,
                 "enable HDC --boot");
        TEST_REQ(run_as_uid_capture(UNISU_SHELL_UID, UNISU_SHELL_UID, argv_hdc_strict, out, sizeof(out), &code) == 0 &&
                 code == 0, "hdc-shell --strict works in BOOT mode");
        TEST_REQ(ioctl(ctl_fd, UNISU_IOC_SET_HDC_MODE, &raw_off) == 0, "simulate reboot reset after BOOT");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_apply, out, sizeof(out), &code) == 0 && code == 0,
                 "apply-persist after BOOT");
        TEST_REQ(ioctl(ctl_fd, UNISU_IOC_GET_INFO, &info) == 0 && info.hdc_mode == UNISU_HDC_MODE_OFF,
                 "BOOT mode must NOT persist across reboot");

        /* PERMANENT mode persists across cold boot with FNV-1a64 integrity verification */
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_perm, out, sizeof(out), &code) == 0 && code == 0,
                 "enable HDC --permanent");
        TEST_REQ(ioctl(ctl_fd, UNISU_IOC_SET_HDC_MODE, &raw_off) == 0, "simulate reboot reset after PERMANENT");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_apply, out, sizeof(out), &code) == 0 && code == 0,
                 "apply-persist after PERMANENT");
        TEST_REQ(ioctl(ctl_fd, UNISU_IOC_GET_INFO, &info) == 0 && info.hdc_mode == UNISU_HDC_MODE_PERMANENT,
                 "PERMANENT mode must restore across reboot");
        TEST_REQ(run_as_uid_capture(UNISU_SHELL_UID, UNISU_SHELL_UID, argv_hdc_strict, out, sizeof(out), &code) == 0 &&
                 code == 0 && strstr(out, "uid=0 euid=0") != NULL,
                 "restored PERMANENT mode grants direct HDC root");

        /* Explicit --off clears both kernel state and persisted config */
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_off, out, sizeof(out), &code) == 0 && code == 0,
                 "revoke HDC root via --off");
        TEST_REQ(run_as_uid_capture(0U, 0U, argv_apply, out, sizeof(out), &code) == 0 && code == 0,
                 "apply-persist after --off");
        TEST_REQ(ioctl(ctl_fd, UNISU_IOC_GET_INFO, &info) == 0 && info.hdc_mode == UNISU_HDC_MODE_OFF,
                 "--off must clear persisted permanent config");
        printf("[PASS] Suite 6: HDC Direct Root BOOT vs PERMANENT persistence & clean --off revocation\n");
    }

    close(ctl_fd);
    /* Stop background unisud cleanly via pidfile so /dev/unisu_ctl refcount drops to 0 */
    {
        int pfd = open("/dev/unisu.pid", O_RDONLY | O_CLOEXEC);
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
    printf("UNISU_PUB_ONDEVICE_SUITE_SUMMARY: suites=6 failed=0 result=ALL_PASS\n");
    return 0;
}

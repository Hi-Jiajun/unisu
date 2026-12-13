// SPDX-License-Identifier: Apache-2.0
/*
 * spawnisk_arm64_bridge.c - Thread-Safe ARM64 (A64) BTI c + PACIBSP Inline
 * Hook Trampoline Engine (S3-B):
 *   1. Single-instruction 32-bit atomic near patch (B imm26 via /proc/self/mem
 *      + DC CVAU / IC IVAU, ARMv8 B2.2.5 CMODX safe, zero thread freeze, zero
 *      PROT_EXEC removal).
 *   2. Multi-threaded Stop-The-World (STW) safe 2-insn / 5-insn far patch path:
 *      - Fixpoint /proc/self/task sibling enumeration (O_CLOEXEC, fd_delta=0)
 *      - Self-deadlock mask + coord_tid guard + dynamic free RT signal probe
 *      - 100% POSIX async-signal-safe handler (errno preserved, __atomic_* +
 *        select(), zero libc locks/heap)
 *      - ucontext PC conflict detection over [target, target+patch_bytes) and
 *        trampoline window on unhook, with exponential backoff retry & -EBUSY
 *      - Concurrent thread exit (ESRCH) tolerance + deferred trampoline
 *        retirement ring eliminating unhook-vs-in-flight trampoline UAF
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#include "spawnisk_arm64_insn.h"
#include "spawnisk_internal.h"

#ifndef PROT_BTI
#define PROT_BTI 0x10
#endif

#ifndef MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE
#define MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE          (1 << 5)
#define MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE (1 << 6)
#endif

#define SPAWNISK_MAX_INLINE_SLOTS    16U
#define SPAWNISK_MAX_RETIRED_TRAMPS  256U
#define SPAWNISK_STW_MAX_THREADS     256U
#define SPAWNISK_STW_MAX_RETRIES     36U
#define SPAWNISK_STW_PARK_TIMEOUT_US 80000U
#define SPAWNISK_STW_SIGBLK_WAIT_US  4000U

#if defined(__SANITIZE_THREAD__)
#define SPAWNISK_UNDER_TSAN 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define SPAWNISK_UNDER_TSAN 1
#else
#define SPAWNISK_UNDER_TSAN 0
#endif
#else
#define SPAWNISK_UNDER_TSAN 0
#endif

struct spawnisk_inline_slot {
    bool     active;
    bool     target_has_bti;
    bool     used_atomic_near;
    void    *target_addr;
    void    *new_func;
    void    *tramp_addr;
    size_t   tramp_page_bytes;
    uint32_t patch_off_insns;
    uint32_t patch_insns;
    uint32_t orig_insns[SPAWNISK_A64_FAR_DETOUR_INSNS];
    uint32_t tramp_insns;
};

struct spawnisk_retired_tramp {
    void  *addr;
    size_t bytes;
};

struct spawnisk_stw_slot {
    pid_t     tid;
    uint32_t  state; /* 0=unused, 1=signaled, 2=parked, 3=exited(ESRCH), 4=tsan_bg_exempt */
    uintptr_t pc;
    uintptr_t lr;
    uintptr_t sp;
};

static pthread_mutex_t g_inline_lock = PTHREAD_MUTEX_INITIALIZER;
static struct spawnisk_inline_slot g_slots[SPAWNISK_MAX_INLINE_SLOTS];
static struct spawnisk_retired_tramp g_retired_tramps[SPAWNISK_MAX_RETIRED_TRAMPS];
static size_t g_retired_count = 0U;
static struct spawnisk_bridge_stats g_mt_stats;

/* Shared generation-numbered STW coordination state (writer serialized by g_inline_lock) */
static struct spawnisk_stw_slot g_stw_slots[SPAWNISK_STW_MAX_THREADS];
static uint32_t g_stw_slot_count = 0U;
static uint64_t g_stw_epoch = 0U;
static uint64_t g_stw_release_epoch = 0U;
static uint32_t g_stw_in_handler = 0U;
static pid_t    g_stw_coord_tid = 0;
static int      g_stw_installed_sig = -1;
static struct sigaction g_stw_old_sa;

static pid_t spawnisk_gettid(void)
{
    return (pid_t)syscall(SYS_gettid);
}

static int spawnisk_tgkill(pid_t pid, pid_t tid, int sig)
{
    return (int)syscall(SYS_tgkill, pid, tid, sig);
}

static void spawnisk_sleep_us(unsigned usec)
{
    struct timeval tv;
    tv.tv_sec = (time_t)(usec / 1000000U);
    tv.tv_usec = (suseconds_t)(usec % 1000000U);
    (void)select(0, NULL, NULL, NULL, &tv);
}

static uintptr_t stw_extract_pc(const void *uctx, uintptr_t *out_sp, uintptr_t *out_lr)
{
    const ucontext_t *uc = (const ucontext_t *)uctx;

    if (!uc) {
        if (out_sp)
            *out_sp = 0U;
        if (out_lr)
            *out_lr = 0U;
        return 0U;
    }
#if defined(__aarch64__)
    if (out_sp)
        *out_sp = (uintptr_t)uc->uc_mcontext.sp;
    if (out_lr)
        *out_lr = (uintptr_t)uc->uc_mcontext.regs[30];
    return (uintptr_t)uc->uc_mcontext.pc;
#elif defined(__x86_64__)
    if (out_sp)
        *out_sp = (uintptr_t)uc->uc_mcontext.gregs[REG_RSP];
    if (out_lr)
        *out_lr = 0U;
    return (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
#else
    if (out_sp)
        *out_sp = 0U;
    if (out_lr)
        *out_lr = 0U;
    return 0U;
#endif
}

/*
 * 100% POSIX async-signal-safe Stop-The-World parking handler:
 *   - Saves & restores errno on every exit path.
 *   - Uses ONLY __atomic_* primitives, raw SYS_gettid, ucontext read, and
 *     POSIX async-signal-safe select() with fresh per-iteration timeval.
 *   - Never touches heap, stdio, or pthread mutexes.
 */
static void spawnisk_stw_sig_handler(int signo, siginfo_t *si, void *uctx)
{
    int saved_errno = errno;
    uint64_t my_epoch;
    pid_t my_tid;
    uint32_t cnt, i;

    (void)signo;
    (void)si;

    __atomic_fetch_add(&g_stw_in_handler, 1U, __ATOMIC_ACQ_REL);

    my_epoch = __atomic_load_n(&g_stw_epoch, __ATOMIC_ACQUIRE);
    if (my_epoch == 0U ||
        __atomic_load_n(&g_stw_release_epoch, __ATOMIC_ACQUIRE) >= my_epoch) {
        __atomic_fetch_sub(&g_stw_in_handler, 1U, __ATOMIC_ACQ_REL);
        errno = saved_errno;
        return;
    }

    my_tid = (pid_t)syscall(SYS_gettid);
    if (my_tid == __atomic_load_n(&g_stw_coord_tid, __ATOMIC_ACQUIRE)) {
        __atomic_fetch_sub(&g_stw_in_handler, 1U, __ATOMIC_ACQ_REL);
        errno = saved_errno;
        return;
    }

    cnt = __atomic_load_n(&g_stw_slot_count, __ATOMIC_ACQUIRE);
    if (cnt > SPAWNISK_STW_MAX_THREADS)
        cnt = SPAWNISK_STW_MAX_THREADS;

    for (i = 0U; i < cnt; i++) {
        if (__atomic_load_n(&g_stw_slots[i].tid, __ATOMIC_RELAXED) == my_tid) {
            if (__atomic_load_n(&g_stw_slots[i].state, __ATOMIC_ACQUIRE) == 1U) {
                uintptr_t sp = 0U, lr = 0U;
                uintptr_t pc = stw_extract_pc(uctx, &sp, &lr);

                __atomic_store_n(&g_stw_slots[i].pc, pc, __ATOMIC_RELAXED);
                __atomic_store_n(&g_stw_slots[i].lr, lr, __ATOMIC_RELAXED);
                __atomic_store_n(&g_stw_slots[i].sp, sp, __ATOMIC_RELAXED);
                __atomic_store_n(&g_stw_slots[i].state, 2U, __ATOMIC_RELEASE);

                while (__atomic_load_n(&g_stw_release_epoch, __ATOMIC_ACQUIRE) < my_epoch) {
                    struct timeval tv;
                    tv.tv_sec = 0;
                    tv.tv_usec = 50;
                    (void)select(0, NULL, NULL, NULL, &tv);
                }
#if defined(__aarch64__)
                /* Synchronize pipeline with freshly patched instructions before resume */
                __asm__ __volatile__("isb" : : : "memory");
#endif
            }
            break;
        }
    }

    __atomic_fetch_sub(&g_stw_in_handler, 1U, __ATOMIC_ACQ_REL);
    errno = saved_errno;
}

static int parse_positive_tid(const char *name, pid_t *out_tid)
{
    uint64_t v = 0U;
    size_t i;

    if (!name || name[0] < '1' || name[0] > '9')
        return -1;
    for (i = 0U; name[i] != '\0'; i++) {
        if (name[i] < '0' || name[i] > '9')
            return -1;
        v = v * 10U + (uint64_t)(name[i] - '0');
        if (v > 0x7FFFFFFFULL)
            return -1;
    }
    *out_tid = (pid_t)v;
    return 0;
}

struct task_proc_info {
    char      state_ch;
    uint64_t  sigpnd;
    uint64_t  sigblk;
    bool      have_syscall_pc;
    long      syscall_nr;
    uintptr_t syscall_pc;
};

static int read_task_proc_info(pid_t tid, struct task_proc_info *out)
{
    char path[64];
    char buf[2048];
    int fd;
    ssize_t n;
    char *p;

    memset(out, 0, sizeof(*out));
    snprintf(path, sizeof(path), "/proc/self/task/%d/status", (int)tid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return (errno == ENOENT) ? -ESRCH : -errno;
    n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0)
        return -ESRCH;
    buf[n] = '\0';

    p = strstr(buf, "State:\t");
    if (p)
        out->state_ch = p[7];
    p = strstr(buf, "SigPnd:\t");
    if (p)
        out->sigpnd = strtoull(p + 8, NULL, 16);
    p = strstr(buf, "SigBlk:\t");
    if (p)
        out->sigblk = strtoull(p + 8, NULL, 16);

    snprintf(path, sizeof(path), "/proc/self/task/%d/syscall", (int)tid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        n = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            if (strncmp(buf, "running", 7U) != 0) {
                char *last = strrchr(buf, ' ');
                out->syscall_nr = strtol(buf, NULL, 10);
                if (last && strncmp(last + 1, "0x", 2U) == 0) {
                    out->syscall_pc = (uintptr_t)strtoull(last + 1, NULL, 16);
                    out->have_syscall_pc = true;
                }
            }
        }
    }
    return 0;
}

#if SPAWNISK_UNDER_TSAN
static bool stw_pc_in_forbidden_windows(uintptr_t pc,
                                        uintptr_t f1_start, uintptr_t f1_end,
                                        uintptr_t f2_start, uintptr_t f2_end,
                                        bool expand_to_page)
{
    if (f1_end > f1_start) {
        uintptr_t lo = f1_start;
        uintptr_t hi = f1_end;
        if (expand_to_page) {
            lo &= ~(uintptr_t)4095U;
            hi = (hi + 4095U) & ~(uintptr_t)4095U;
        }
        if (pc >= lo && pc < hi)
            return true;
    }
    if (f2_end > f2_start) {
        uintptr_t lo = f2_start;
        uintptr_t hi = f2_end;
        if (expand_to_page) {
            lo &= ~(uintptr_t)4095U;
            hi = (hi + 4095U) & ~(uintptr_t)4095U;
        }
        if (pc >= lo && pc < hi)
            return true;
    }
    return false;
}

static bool is_tsan_background_thread_exempt(const struct task_proc_info *tinfo,
                                             uintptr_t forbid_start, uintptr_t forbid_end,
                                             uintptr_t forbid2_start, uintptr_t forbid2_end)
{
    /* Only Clang TSan's own internal BackgroundThread sleeps in raw SYS_nanosleep
     * (nr 35 on x86_64, nr 101 on arm64) while masking all RT signals; glibc
     * usleep/nanosleep use SYS_clock_nanosleep (nr 230/115) so user threads
     * blocking signals and sleeping are NEVER exempted even under TSan. */
    if (!tinfo || tinfo->state_ch != 'S' || !tinfo->have_syscall_pc)
        return false;
#ifdef SYS_nanosleep
    if (tinfo->syscall_nr != (long)SYS_nanosleep)
        return false;
#else
    return false;
#endif
    return !stw_pc_in_forbidden_windows(tinfo->syscall_pc,
                                        forbid_start, forbid_end,
                                        forbid2_start, forbid2_end, true);
}
#endif

static int choose_free_stw_signal(int *out_sig, struct sigaction *out_old_sa)
{
    int lo = SIGRTMIN + 2;
    int hi = SIGRTMAX;
    int cands[3];

    if (hi - 4 >= lo) {
        cands[0] = hi - 2;
        cands[1] = hi - 3;
        cands[2] = hi - 4;
    } else {
        cands[0] = SIGUSR2;
        cands[1] = SIGUSR1;
        cands[2] = -1;
    }

    for (size_t i = 0U; i < 3U; i++) {
        struct sigaction cur;
        if (cands[i] <= 0)
            continue;
        memset(&cur, 0, sizeof(cur));
        if (sigaction(cands[i], NULL, &cur) == 0 &&
            (cur.sa_flags & SA_SIGINFO) == 0 &&
            cur.sa_handler == SIG_DFL) {
            *out_sig = cands[i];
            *out_old_sa = cur;
            return 0;
        }
    }
    return -EBUSY;
}

static bool process_has_sibling_threads(void)
{
    pid_t self_tid = spawnisk_gettid();
    int dfd = open("/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *dp;
    struct dirent *de;
    bool has_sib = false;

    if (dfd < 0)
        return true; /* Fail-safe: assume multi-threaded if /proc unreadable */
    dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        return true;
    }
    while ((de = readdir(dp)) != NULL) {
        pid_t tid = 0;
        if (parse_positive_tid(de->d_name, &tid) == 0 && tid != self_tid) {
            has_sib = true;
            break;
        }
    }
    closedir(dp);
    return has_sib;
}

/*
 * Install STW signal handler ONCE per process lifetime (under g_inline_lock).
 * Keeping the idle-no-op handler installed eliminates any lethal SIG_DFL race
 * if a pending RT signal arrives late on a sibling thread after timeout abort.
 */
static int ensure_stw_signal_installed_locked(int *out_sig)
{
    struct sigaction new_sa;
    int sig = 0;

    if (g_stw_installed_sig > 0) {
        *out_sig = g_stw_installed_sig;
        return 0;
    }
    if (choose_free_stw_signal(&sig, &g_stw_old_sa) != 0)
        return -EBUSY;

    memset(&new_sa, 0, sizeof(new_sa));
    new_sa.sa_sigaction = spawnisk_stw_sig_handler;
    sigfillset(&new_sa.sa_mask);
    new_sa.sa_flags = SA_SIGINFO | SA_RESTART;
    if (sigaction(sig, &new_sa, NULL) != 0)
        return -errno;

    g_stw_installed_sig = sig;
    *out_sig = sig;
    return 0;
}

/*
 * Caller MUST hold g_inline_lock.
 * Suspends all sibling threads via fixpoint /proc/self/task scan, validates
 * zero PC conflict inside [forbid_start, forbid_end) and [forbid2_start, forbid2_end),
 * runs cb(ctx), and safely resumes all threads.
 */
static int spawnisk_stw_execute_locked(uintptr_t forbid_start, uintptr_t forbid_end,
                                       uintptr_t forbid2_start, uintptr_t forbid2_end,
                                       int (*cb)(void *ctx), void *ctx)
{
    pid_t self_pid = getpid();
    pid_t self_tid = spawnisk_gettid();
    int sig = 0;
    int attempt;
    int irc;

    if (!cb)
        return -EINVAL;

    irc = ensure_stw_signal_installed_locked(&sig);
    if (irc != 0)
        return irc;

    g_mt_stats.stw_calls++;

    for (attempt = 0; attempt < (int)SPAWNISK_STW_MAX_RETRIES; attempt++) {
        sigset_t block_set, old_mask;
        uint64_t epoch;
        bool aborted = false;
        bool fixpoint = false;
        bool pc_conflict = false;
        int cb_rc = 0;
        uint32_t total_slots = 0U;
        int scan_pass;

        /* Self-deadlock protection: block STW signal on coordinator thread */
        sigemptyset(&block_set);
        sigaddset(&block_set, sig);
        if (pthread_sigmask(SIG_BLOCK, &block_set, &old_mask) != 0)
            return -errno;

        /* Wait for any prior handler exit before mutating shared slot array */
        while (__atomic_load_n(&g_stw_in_handler, __ATOMIC_ACQUIRE) != 0U)
            spawnisk_sleep_us(50U);

        epoch = __atomic_load_n(&g_stw_epoch, __ATOMIC_RELAXED) + 1U;
        if (epoch == 0U)
            epoch = 1U;
        __atomic_store_n(&g_stw_coord_tid, self_tid, __ATOMIC_RELEASE);
        __atomic_store_n(&g_stw_release_epoch, epoch - 1U, __ATOMIC_RELEASE);
        __atomic_store_n(&g_stw_slot_count, 0U, __ATOMIC_RELEASE);
        memset(g_stw_slots, 0, sizeof(g_stw_slots));
        __atomic_store_n(&g_stw_epoch, epoch, __ATOMIC_RELEASE);

        /* Fixpoint enumeration of /proc/self/task to catch concurrently spawned threads.
         * Two-phase per pass: pre-check ALL newly discovered threads BEFORE calling tgkill
         * on any of them so a running signal-blocked thread (e.g. mid-pthread_create)
         * is waited out cleanly (100us Nyquist polling) with zero wasted/queued RT signals. */
        bool sent_any_signal = false;
        unsigned sigblk_waited_us = 0U;
        for (scan_pass = 0; scan_pass < 8 && !aborted; scan_pass++) {
            pid_t batch_tids[SPAWNISK_STW_MAX_THREADS];
            struct task_proc_info batch_info[SPAWNISK_STW_MAX_THREADS];
            uint32_t batch_cnt = 0U;
            uint32_t new_found = 0U;
            bool need_sigblk_wait = false;

        rescan_phase1:
            batch_cnt = 0U;
            need_sigblk_wait = false;
            {
                int dfd = open("/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                DIR *dp;
                struct dirent *de;

                if (dfd < 0) {
                    aborted = true;
                    cb_rc = -errno;
                    break;
                }
                dp = fdopendir(dfd);
                if (!dp) {
                    cb_rc = -errno;
                    close(dfd);
                    aborted = true;
                    break;
                }

                /* Phase 1: enumerate & inspect without signaling */
                while ((de = readdir(dp)) != NULL) {
                    struct task_proc_info tinfo;
                    pid_t tid = 0;
                    bool known = false;
                    bool sig_blocked = false;
                    uint32_t k;
                    int trc;

                    if (parse_positive_tid(de->d_name, &tid) != 0 || tid == self_tid)
                        continue;
                    for (k = 0U; k < total_slots; k++) {
                        if (g_stw_slots[k].tid == tid) {
                            known = true;
                            break;
                        }
                    }
                    if (known)
                        continue;
                    if (total_slots + batch_cnt >= SPAWNISK_STW_MAX_THREADS) {
                        aborted = true;
                        cb_rc = -EBUSY;
                        break;
                    }

                    /* Pre-check State & SigBlk BEFORE tgkill:
                     *  - Skip dead/zombie threads (State Z/X still exist in /proc until joined,
                     *    cannot deliver signals, and will never execute user code again).
                     *  - Never queue a pending signal to a thread masking sig. */
                    trc = read_task_proc_info(tid, &tinfo);
                    if (trc == -ESRCH || (trc == 0 && (tinfo.state_ch == 'Z' || tinfo.state_ch == 'X'))) {
                        g_mt_stats.stw_esrch_skipped++;
                        continue;
                    }
                    if (trc == 0 && sig > 0 && sig <= 64)
                        sig_blocked = ((tinfo.sigblk >> (unsigned)(sig - 1)) & 1ULL) != 0ULL;

                    if (sig_blocked) {
                        bool tsan_exempt = false;
#if SPAWNISK_UNDER_TSAN
                        tsan_exempt = is_tsan_background_thread_exempt(
                            &tinfo, forbid_start, forbid_end, forbid2_start, forbid2_end);
#endif
                        /* Fail-closed: NEVER skip an unparked user thread (even if currently
                         * State:S, it may wake up mid-patch into mprotect(RW) or torn code!).
                         * Only poll briefly for transient pthread_create signal masking before
                         * parking anyone; if still masked, fail closed with -EBUSY. */
                        if (!tsan_exempt) {
                            unsigned sigblk_budget = (attempt == 0) ? SPAWNISK_STW_SIGBLK_WAIT_US : 1000U;
                            if (!sent_any_signal && sigblk_waited_us < sigblk_budget) {
                                need_sigblk_wait = true;
                                break;
                            }
                            aborted = true;
                            cb_rc = -EBUSY;
                            break;
                        }
                    }
                    batch_tids[batch_cnt] = tid;
                    batch_info[batch_cnt] = tinfo;
                    batch_cnt++;
                }
                closedir(dp);
            }

            if (need_sigblk_wait) {
                spawnisk_sleep_us(100U);
                sigblk_waited_us += 100U;
                goto rescan_phase1;
            }

            if (aborted)
                break;

            /* Phase 2: register slots & signal only unblocked threads in the verified batch */
            for (uint32_t b = 0U; b < batch_cnt; b++) {
                pid_t tid = batch_tids[b];
                bool sig_blocked = (sig > 0 && sig <= 64) &&
                                   (((batch_info[b].sigblk >> (unsigned)(sig - 1)) & 1ULL) != 0ULL);

                if (sig_blocked) {
                    __atomic_store_n(&g_stw_slots[total_slots].tid, tid, __ATOMIC_RELAXED);
                    __atomic_store_n(&g_stw_slots[total_slots].pc, batch_info[b].syscall_pc, __ATOMIC_RELAXED);
                    __atomic_store_n(&g_stw_slots[total_slots].sp, 0U, __ATOMIC_RELAXED);
                    __atomic_store_n(&g_stw_slots[total_slots].state, 4U, __ATOMIC_RELEASE);
                    total_slots++;
                    __atomic_store_n(&g_stw_slot_count, total_slots, __ATOMIC_RELEASE);
                    continue;
                }

                __atomic_store_n(&g_stw_slots[total_slots].tid, tid, __ATOMIC_RELAXED);
                __atomic_store_n(&g_stw_slots[total_slots].pc, 0U, __ATOMIC_RELAXED);
                __atomic_store_n(&g_stw_slots[total_slots].sp, 0U, __ATOMIC_RELAXED);
                __atomic_store_n(&g_stw_slots[total_slots].state, 1U, __ATOMIC_RELEASE);
                total_slots++;
                __atomic_store_n(&g_stw_slot_count, total_slots, __ATOMIC_RELEASE);
                new_found++;

                sent_any_signal = true;
                if (spawnisk_tgkill(self_pid, tid, sig) != 0) {
                    if (errno == ESRCH) {
                        __atomic_store_n(&g_stw_slots[total_slots - 1U].state, 3U, __ATOMIC_RELEASE);
                        g_mt_stats.stw_esrch_skipped++;
                    } else {
                        aborted = true;
                        cb_rc = -errno;
                        break;
                    }
                }
            }

            if (aborted)
                break;

            if (new_found == 0U) {
                fixpoint = true;
                break; /* Fixpoint proven: zero newly spawned sibling threads */
            }

            /* Wait until every signaled thread enters parked state (2) or exits (ESRCH -> 3) */
            {
                unsigned waited_us = 0U;
                while (waited_us < SPAWNISK_STW_PARK_TIMEOUT_US) {
                    uint32_t pending = 0U;
                    uint32_t k;

                    for (k = 0U; k < total_slots; k++) {
                        uint32_t st = __atomic_load_n(&g_stw_slots[k].state, __ATOMIC_ACQUIRE);
                        if (st == 1U) {
                            struct task_proc_info pi;
                            int prc = read_task_proc_info(g_stw_slots[k].tid, &pi);
                            if (prc == -ESRCH ||
                                (prc == 0 && (pi.state_ch == 'Z' || pi.state_ch == 'X')) ||
                                (spawnisk_tgkill(self_pid, g_stw_slots[k].tid, 0) != 0 && errno == ESRCH)) {
                                __atomic_store_n(&g_stw_slots[k].state, 3U, __ATOMIC_RELEASE);
                                g_mt_stats.stw_esrch_skipped++;
                            } else {
                                pending++;
                            }
                        }
                    }
                    if (pending == 0U)
                        break;
                    spawnisk_sleep_us(50U);
                    waited_us += 50U;
                }

                for (uint32_t k = 0U; k < total_slots; k++) {
                    if (__atomic_load_n(&g_stw_slots[k].state, __ATOMIC_ACQUIRE) == 1U) {
                        struct task_proc_info pi;
                        int prc = read_task_proc_info(g_stw_slots[k].tid, &pi);
                        if (prc == -ESRCH ||
                            (prc == 0 && (pi.state_ch == 'Z' || pi.state_ch == 'X')) ||
                            (spawnisk_tgkill(self_pid, g_stw_slots[k].tid, 0) != 0 && errno == ESRCH)) {
                            __atomic_store_n(&g_stw_slots[k].state, 3U, __ATOMIC_RELEASE);
                            g_mt_stats.stw_esrch_skipped++;
                        } else {
                            aborted = true;
                            cb_rc = -EBUSY;
                            break;
                        }
                    }
                }
            }
        }

        if (!aborted && !fixpoint) {
            aborted = true;
            cb_rc = -EBUSY;
        }

        /* Verify every parked thread's PC and return address (LR) are strictly outside forbidden windows */
        if (!aborted) {
            uint64_t paused_this_round = 0U;
            for (uint32_t k = 0U; k < total_slots; k++) {
                if (__atomic_load_n(&g_stw_slots[k].state, __ATOMIC_ACQUIRE) == 2U) {
                    uintptr_t pc = __atomic_load_n(&g_stw_slots[k].pc, __ATOMIC_RELAXED);
                    uintptr_t lr = __atomic_load_n(&g_stw_slots[k].lr, __ATOMIC_RELAXED);
                    bool hit1 = (forbid_end > forbid_start) &&
                                ((pc >= forbid_start && pc < forbid_end) ||
                                 (lr >= forbid_start && lr < forbid_end));
                    bool hit2 = (forbid2_end > forbid2_start) &&
                                ((pc >= forbid2_start && pc < forbid2_end) ||
                                 (lr >= forbid2_start && lr < forbid2_end));
                    paused_this_round++;
                    if (hit1 || hit2) {
                        pc_conflict = true;
                        break;
                    }
                }
            }
            g_mt_stats.stw_threads_paused += paused_this_round;

            if (!pc_conflict)
                cb_rc = cb(ctx);
        }

        /* Release all parked sibling threads and wait until EVERY handler has exited */
        __atomic_store_n(&g_stw_release_epoch, epoch, __ATOMIC_RELEASE);
        {
            unsigned drain_us = 0U;
            while (__atomic_load_n(&g_stw_in_handler, __ATOMIC_ACQUIRE) != 0U &&
                   drain_us < 200000U) {
                spawnisk_sleep_us(50U);
                drain_us += 50U;
            }
            /* If we aborted after signaling, wait briefly for any in-flight RT signal to drain */
            if (aborted && sent_any_signal && sig > 0 && sig <= 64) {
                unsigned pnd_us = 0U;
                while (pnd_us < 5000U) {
                    bool any_pnd = false;
                    for (uint32_t k = 0U; k < total_slots; k++) {
                        uint32_t st = __atomic_load_n(&g_stw_slots[k].state, __ATOMIC_ACQUIRE);
                        if (st == 1U) {
                            struct task_proc_info pi;
                            if (read_task_proc_info(g_stw_slots[k].tid, &pi) == 0 &&
                                pi.state_ch != 'Z' && pi.state_ch != 'X' &&
                                (((pi.sigpnd >> (unsigned)(sig - 1)) & 1ULL) != 0ULL)) {
                                any_pnd = true;
                                break;
                            }
                        }
                    }
                    if (!any_pnd && __atomic_load_n(&g_stw_in_handler, __ATOMIC_ACQUIRE) == 0U)
                        break;
                    spawnisk_sleep_us(50U);
                    pnd_us += 50U;
                }
            }
        }

        (void)pthread_sigmask(SIG_SETMASK, &old_mask, NULL);

        if (pc_conflict) {
            unsigned delay_us;
            g_mt_stats.stw_pc_conflicts++;
            if (attempt < 8) {
                delay_us = 100U + (((unsigned)attempt * 73U) & 255U);
            } else {
                delay_us = 500U + (unsigned)(attempt - 8) * 150U + (((unsigned)attempt * 73U) & 255U);
                if (delay_us > 2500U)
                    delay_us = 2500U;
            }
            spawnisk_sleep_us(delay_us);
            continue;
        }
        if (aborted && cb_rc == -EBUSY) {
            /* Transient busy (e.g., sibling thread mid-pthread_create or exiting rt_sigreturn):
             * jittered backoff crossing CFS slices on overcommitted CPUs. */
            unsigned delay_us = 150U + (unsigned)attempt * 75U + (((unsigned)attempt * 73U) & 255U);
            if (delay_us > 2500U)
                delay_us = 2500U;
            spawnisk_sleep_us(delay_us);
            continue;
        }
        return cb_rc;
    }

    g_mt_stats.stw_ebusy_returns++;
    return -EBUSY;
}

#if defined(__aarch64__)
static void spawnisk_sync_all_cores_icache(void)
{
#ifdef SYS_membarrier
    static int s_mb_reg = 0;
    if (__atomic_load_n(&s_mb_reg, __ATOMIC_ACQUIRE) == 0) {
        int rc = (int)syscall(SYS_membarrier,
                              MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0);
        __atomic_store_n(&s_mb_reg, (rc == 0) ? 1 : -1, __ATOMIC_RELEASE);
    }
    if (__atomic_load_n(&s_mb_reg, __ATOMIC_ACQUIRE) == 1)
        (void)syscall(SYS_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0);
#endif
}

static bool page_has_bti_flag(uintptr_t addr, bool fallback)
{
    int fd = open("/proc/self/smaps", O_RDONLY | O_CLOEXEC);
    FILE *fp;
    char line[512];
    bool in_vma = false;
    bool result = fallback;

    if (fd < 0)
        return fallback;
    fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return fallback;
    }
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        char *dash = strchr(line, '-');
        if (dash && line[0] != 'V' && ((line[0] >= '0' && line[0] <= '9') ||
            (line[0] >= 'a' && line[0] <= 'f'))) {
            unsigned long long lo = strtoull(line, NULL, 16);
            unsigned long long hi = strtoull(dash + 1, NULL, 16);
            in_vma = ((uint64_t)addr >= (uint64_t)lo && (uint64_t)addr < (uint64_t)hi);
            continue;
        }
        if (in_vma && strncmp(line, "VmFlags:", 8U) == 0) {
            result = (strstr(line, " bt") != NULL);
            break;
        }
    }
    fclose(fp);
    return result;
}

static int set_rx_protect(void *addr, size_t len, bool want_bti)
{
    if (want_bti && mprotect(addr, len, PROT_READ | PROT_EXEC | PROT_BTI) == 0)
        return 0;
    if (mprotect(addr, len, PROT_READ | PROT_EXEC) == 0)
        return 0;
    return -errno;
}

static int patch_single_word_atomic(void *patch_addr, uint32_t word, bool want_bti);
static int patch_target_words_raw(void *target_addr, const uint32_t *words,
                                  uint32_t count, bool restore_bti);
static int stw_patch_callback(void *arg);
static int patch_target_words_stw_locked(void *target_addr, const uint32_t *words,
                                         uint32_t count, bool restore_bti,
                                         uintptr_t extra_forbid_start,
                                         uintptr_t extra_forbid_end);

static bool target_overlaps_bridge_pages(uintptr_t p_base, size_t p_len, size_t page_sz)
{
    uintptr_t guard_addrs[10];

    guard_addrs[0] = ((uintptr_t)(void *)&set_rx_protect) & ~(page_sz - 1U);
    guard_addrs[1] = ((uintptr_t)(void *)&patch_single_word_atomic) & ~(page_sz - 1U);
    guard_addrs[2] = ((uintptr_t)(void *)&patch_target_words_raw) & ~(page_sz - 1U);
    guard_addrs[3] = ((uintptr_t)(void *)&stw_patch_callback) & ~(page_sz - 1U);
    guard_addrs[4] = ((uintptr_t)(void *)&patch_target_words_stw_locked) & ~(page_sz - 1U);
    guard_addrs[5] = ((uintptr_t)(void *)&spawnisk_bridge_register) & ~(page_sz - 1U);
    guard_addrs[6] = ((uintptr_t)(void *)&spawnisk_bridge_unregister) & ~(page_sz - 1U);
    guard_addrs[7] = ((uintptr_t)(void *)&spawnisk_stw_sig_handler) & ~(page_sz - 1U);
    guard_addrs[8] = ((uintptr_t)(void *)&spawnisk_stw_execute_locked) & ~(page_sz - 1U);
    guard_addrs[9] = ((uintptr_t)(void *)&spawnisk_bridge_unhook_all) & ~(page_sz - 1U);
    for (size_t g = 0U; g < 10U; g++) {
        if (guard_addrs[g] >= p_base && guard_addrs[g] < p_base + p_len)
            return true;
    }
    return false;
}

/*
 * Single-instruction 32-bit atomic patch (ARMv8 B2.2.5 CMODX B imm26 safe):
 *   1. First tries /proc/self/mem COW write (zero mprotect on kernels with
 *      CONFIG_PROC_MEM_ALWAYS_FORCE=y).
 *   2. On Linux 6.12+/6.18 GKI kernels with CONFIG_PROC_MEM_FORCE_PTRACE=y,
 *      keeps PROT_EXEC(+PROT_BTI) continuously set via transient RWX ->
 *      single 32-bit atomic store -> DC CVAU / IC IVAU + ISB -> RX(+BTI),
 *      so sibling threads never lose PROT_EXEC and never require STW freeze.
 *   3. If execmem/mprotect is denied, caller transparently falls back to STW.
 */
static int patch_single_word_atomic(void *patch_addr, uint32_t word, bool want_bti)
{
    int mfd;
    ssize_t wr;
    off_t off = (off_t)((uintptr_t)patch_addr & 0x00FFFFFFFFFFFFFFULL);

    if (!patch_addr || (((uintptr_t)patch_addr) & 3ULL) != 0ULL)
        return -EINVAL;

    mfd = open("/proc/self/mem", O_RDWR | O_CLOEXEC);
    if (mfd >= 0) {
        wr = pwrite(mfd, &word, sizeof(word), off);
        close(mfd);
        if (wr == (ssize_t)sizeof(word)) {
            spawnisk_a64_flush_icache(patch_addr, sizeof(word));
            __asm__ __volatile__("isb" : : : "memory");
            spawnisk_sync_all_cores_icache();
            if (__atomic_load_n((const uint32_t *)patch_addr, __ATOMIC_ACQUIRE) == word) {
                g_mt_stats.atomic_near_patches++;
                return 0;
            }
        }
    }

    {
        size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
        uintptr_t p_base;
        int rwx_prot = PROT_READ | PROT_WRITE | PROT_EXEC;
        int rx_rc;

        if (page_sz == 0U)
            page_sz = 4096U;
        p_base = ((uintptr_t)patch_addr) & ~(page_sz - 1U);
        if (target_overlaps_bridge_pages(p_base, page_sz, page_sz))
            return -EINVAL;

        if (want_bti) {
            if (mprotect((void *)p_base, page_sz, rwx_prot | PROT_BTI) != 0 &&
                mprotect((void *)p_base, page_sz, rwx_prot) != 0)
                return -errno;
        } else if (mprotect((void *)p_base, page_sz, rwx_prot) != 0) {
            return -errno;
        }

        __atomic_store_n((uint32_t *)patch_addr, word, __ATOMIC_RELEASE);
        spawnisk_a64_flush_icache(patch_addr, sizeof(word));
        rx_rc = set_rx_protect((void *)p_base, page_sz, want_bti);
        __asm__ __volatile__("isb" : : : "memory");
        spawnisk_sync_all_cores_icache();
        if (rx_rc != 0)
            return rx_rc;
        if (__atomic_load_n((const uint32_t *)patch_addr, __ATOMIC_ACQUIRE) != word)
            return -EIO;
        g_mt_stats.atomic_near_patches++;
        return 0;
    }
}

static int patch_target_words_raw(void *target_addr, const uint32_t *words,
                                  uint32_t count, bool restore_bti)
{
    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
    size_t total_bytes = (size_t)count * 4U;
    uintptr_t t_start = (uintptr_t)target_addr;
    uintptr_t t_end = t_start + total_bytes;
    uintptr_t p_base;
    size_t p_len;
    int rx_rc;

    if (page_sz == 0U)
        page_sz = 4096U;
    p_base = t_start & ~(page_sz - 1U);
    p_len = ((t_end - p_base) + page_sz - 1U) & ~(page_sz - 1U);

    /* Never strip PROT_EXEC from any page hosting patching/STW helpers */
    if (target_overlaps_bridge_pages(p_base, p_len, page_sz))
        return -EINVAL;

    /* Prefer /proc/self/mem COW write under STW: keeps PROT_EXEC continuously set (strict W^X) */
    {
        int mfd = open("/proc/self/mem", O_RDWR | O_CLOEXEC);
        if (mfd >= 0) {
            off_t off = (off_t)(t_start & 0x00FFFFFFFFFFFFFFULL);
            ssize_t wr = pwrite(mfd, words, total_bytes, off);
            close(mfd);
            if (wr == (ssize_t)total_bytes) {
                spawnisk_a64_flush_icache(target_addr, total_bytes);
                __asm__ __volatile__("isb" : : : "memory");
                if (memcmp(target_addr, words, total_bytes) == 0)
                    return 0;
            }
        }
    }

    if (mprotect((void *)p_base, p_len, PROT_READ | PROT_WRITE) != 0)
        return -errno;

    if (count == SPAWNISK_A64_NEAR_DETOUR_INSNS && ((t_start & 7ULL) == 0ULL)) {
        uint64_t pair = (uint64_t)words[0] | ((uint64_t)words[1] << 32);
        __atomic_store_n((uint64_t *)target_addr, pair, __ATOMIC_RELEASE);
    } else {
        uint32_t *dst = (uint32_t *)target_addr;
        for (uint32_t i = count; i > 0U; i--)
            __atomic_store_n(&dst[i - 1U], words[i - 1U], __ATOMIC_RELEASE);
    }

    /* Flush D-cache & I-cache BEFORE re-enabling PROT_EXEC so SMP cores never fetch stale code */
    spawnisk_a64_flush_icache(target_addr, total_bytes);
    rx_rc = set_rx_protect((void *)p_base, p_len, restore_bti);
    __asm__ __volatile__("isb" : : : "memory");
    return rx_rc;
}

struct stw_patch_ctx {
    void           *target_addr;
    const uint32_t *words;
    uint32_t        count;
    bool            restore_bti;
};

static int stw_patch_callback(void *arg)
{
    struct stw_patch_ctx *p = (struct stw_patch_ctx *)arg;
    return patch_target_words_raw(p->target_addr, p->words, p->count, p->restore_bti);
}

static int patch_target_words_stw_locked(void *target_addr, const uint32_t *words,
                                         uint32_t count, bool restore_bti,
                                         uintptr_t extra_forbid_start,
                                         uintptr_t extra_forbid_end)
{
    struct stw_patch_ctx pctx;
    uintptr_t f_start = (uintptr_t)target_addr;
    uintptr_t f_end = f_start + (size_t)count * 4U;
    int rc;

    pctx.target_addr = target_addr;
    pctx.words = words;
    pctx.count = count;
    pctx.restore_bti = restore_bti;

    rc = spawnisk_stw_execute_locked(f_start, f_end, extra_forbid_start, extra_forbid_end,
                                     stw_patch_callback, &pctx);
    if (rc == 0)
        g_mt_stats.stw_far_patches++;
    return rc;
}

static int stw_munmap_callback(void *arg)
{
    struct spawnisk_retired_tramp *rt = (struct spawnisk_retired_tramp *)arg;
    if (rt && rt->addr && rt->bytes > 0U)
        (void)munmap(rt->addr, rt->bytes);
    return 0;
}

static int safe_munmap_tramp_locked(void *addr, size_t bytes)
{
    if (!addr || bytes == 0U)
        return 0;
    if (!process_has_sibling_threads()) {
        (void)munmap(addr, bytes);
        return 0;
    }
    {
        struct spawnisk_retired_tramp rt = { .addr = addr, .bytes = bytes };
        uintptr_t lo = (uintptr_t)addr;
        uintptr_t hi = lo + bytes;
        return spawnisk_stw_execute_locked(lo, hi, 0U, 0U, stw_munmap_callback, &rt);
    }
}

static void retire_trampoline_locked(void *tramp_addr, size_t tramp_bytes)
{
    if (!tramp_addr || tramp_bytes == 0U)
        return;
    if (g_retired_count < SPAWNISK_MAX_RETIRED_TRAMPS) {
        g_retired_tramps[g_retired_count].addr = tramp_addr;
        g_retired_tramps[g_retired_count].bytes = tramp_bytes;
        g_retired_count++;
        return;
    }
    /* Ring full: STW-verified reclamation of oldest safely unmappable slot (never UAF) */
    for (size_t idx = 0U; idx < g_retired_count; idx++) {
        if (safe_munmap_tramp_locked(g_retired_tramps[idx].addr,
                                     g_retired_tramps[idx].bytes) == 0) {
            if (idx + 1U < g_retired_count) {
                memmove(&g_retired_tramps[idx], &g_retired_tramps[idx + 1U],
                        (g_retired_count - 1U - idx) * sizeof(g_retired_tramps[0]));
            }
            g_retired_tramps[g_retired_count - 1U].addr = tramp_addr;
            g_retired_tramps[g_retired_count - 1U].bytes = tramp_bytes;
            return;
        }
    }
    /* All 256 retired slots currently busy: try safe munmap of incoming slot; if still busy, keep mapped safely */
    (void)safe_munmap_tramp_locked(tramp_addr, tramp_bytes);
}

/* Allocate a dedicated per-slot RW page (one-way RW -> RX+BTI sealing, zero cross-slot W^X race) */
static uint8_t *alloc_tramp_page(size_t *out_bytes)
{
    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
    size_t min_bytes = SPAWNISK_A64_MAX_TRAMP_INSNS * 4U;
    size_t want_bytes;
    void *mem;

    if (page_sz == 0U)
        page_sz = 4096U;
    want_bytes = (min_bytes + page_sz - 1U) & ~(page_sz - 1U);

    mem = mmap(NULL, want_bytes, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED)
        return NULL;
    *out_bytes = want_bytes;
    return (uint8_t *)mem;
}
#endif

static void reclaim_all_retired_tramps_locked(void)
{
    size_t keep = 0U;

    for (size_t i = 0U; i < g_retired_count; i++) {
        if (g_retired_tramps[i].addr && g_retired_tramps[i].bytes > 0U) {
#if defined(__aarch64__)
            if (safe_munmap_tramp_locked(g_retired_tramps[i].addr, g_retired_tramps[i].bytes) != 0) {
                g_retired_tramps[keep++] = g_retired_tramps[i];
            }
#else
            (void)munmap(g_retired_tramps[i].addr, g_retired_tramps[i].bytes);
#endif
        }
    }
    if (keep < SPAWNISK_MAX_RETIRED_TRAMPS)
        memset(&g_retired_tramps[keep], 0,
               (SPAWNISK_MAX_RETIRED_TRAMPS - keep) * sizeof(g_retired_tramps[0]));
    g_retired_count = keep;
}

__attribute__((visibility("default")))
void spawnisk_bridge_get_stats(struct spawnisk_bridge_stats *out)
{
    if (!out)
        return;
    pthread_mutex_lock(&g_inline_lock);
    *out = g_mt_stats;
    pthread_mutex_unlock(&g_inline_lock);
}

__attribute__((visibility("default")))
void spawnisk_bridge_reset_stats(void)
{
    pthread_mutex_lock(&g_inline_lock);
    memset(&g_mt_stats, 0, sizeof(g_mt_stats));
    pthread_mutex_unlock(&g_inline_lock);
}

__attribute__((visibility("default")))
int spawnisk_bridge_stw_run(uintptr_t forbid_start, uintptr_t forbid_end,
                            uintptr_t forbid2_start, uintptr_t forbid2_end,
                            int (*cb)(void *ctx), void *ctx)
{
    int rc;

    pthread_mutex_lock(&g_inline_lock);
    rc = spawnisk_stw_execute_locked(forbid_start, forbid_end, forbid2_start, forbid2_end,
                                     cb, ctx);
    pthread_mutex_unlock(&g_inline_lock);
    return rc;
}

__attribute__((visibility("default")))
int spawnisk_bridge_register(void *target_addr, void *new_func, void **orig_out)
{
    if (!target_addr || !new_func || !orig_out)
        return -EINVAL;
    if ((((uintptr_t)target_addr | (uintptr_t)new_func) & 3ULL) != 0ULL)
        return -EINVAL;
    if (target_addr == new_func)
        return -EINVAL;

#if defined(__aarch64__)
    {
        uint32_t detour[SPAWNISK_A64_FAR_DETOUR_INSNS];
        uint32_t patch_insns = 0U;
        uint32_t patch_off_insns = 0U;
        uint32_t atomic_b_insn = 0U;
        bool use_atomic_near = false;
        uint32_t orig_copy[SPAWNISK_A64_FAR_DETOUR_INSNS];
        uint32_t tramp_buf[SPAWNISK_A64_MAX_TRAMP_INSNS];
        size_t tramp_insns = 0U;
        struct spawnisk_a64_prologue_info pinfo;
        int free_idx = -1;
        uint8_t *slot_mem;
        size_t slot_page_bytes = 0U;
        uint32_t first_insn;
        bool target_has_bti;
        int rc;

        pthread_mutex_lock(&g_inline_lock);

        for (size_t i = 0U; i < SPAWNISK_MAX_INLINE_SLOTS; i++) {
            if (g_slots[i].active && g_slots[i].target_addr == target_addr) {
                pthread_mutex_unlock(&g_inline_lock);
                return -EEXIST;
            }
            if (!g_slots[i].active && free_idx < 0)
                free_idx = (int)i;
        }
        if (free_idx < 0) {
            pthread_mutex_unlock(&g_inline_lock);
            return -ENOSPC;
        }

        first_insn = ((const uint32_t *)target_addr)[0];
        uint32_t second_insn = ((const uint32_t *)target_addr)[1];
        target_has_bti = page_has_bti_flag((uintptr_t)target_addr,
                                           spawnisk_a64_is_bti(first_insn) ||
                                           spawnisk_a64_is_pac_sign(first_insn));

        /* Fast Path: single-instruction 32-bit atomic B imm26 (strict ARMv8 B2.2.5 CMODX) */
        if (spawnisk_a64_build_atomic_near_detour((uint64_t)(uintptr_t)target_addr,
                                                  (uint64_t)(uintptr_t)new_func,
                                                  first_insn, second_insn, target_has_bti,
                                                  &patch_off_insns, &patch_insns,
                                                  &atomic_b_insn) == 0) {
            use_atomic_near = true;
        } else {
            rc = spawnisk_a64_build_detour((uint64_t)(uintptr_t)target_addr,
                                           (uint64_t)(uintptr_t)new_func,
                                           detour, &patch_insns);
            if (rc != 0) {
                pthread_mutex_unlock(&g_inline_lock);
                return rc;
            }
        }

        slot_mem = alloc_tramp_page(&slot_page_bytes);
        if (!slot_mem) {
            rc = -errno;
            pthread_mutex_unlock(&g_inline_lock);
            return rc;
        }

        memset(orig_copy, 0, sizeof(orig_copy));
        memcpy(orig_copy, target_addr, (size_t)patch_insns * 4U);
        if (!use_atomic_near && orig_copy[0] == A64_INSN_BTI_JC)
            detour[0] = A64_INSN_BTI_JC; /* Preserve BTI jc landing compatibility */

        rc = spawnisk_a64_build_trampoline(orig_copy, patch_insns,
                                           (uint64_t)(uintptr_t)target_addr,
                                           (uint64_t)(uintptr_t)slot_mem,
                                           tramp_buf, SPAWNISK_A64_MAX_TRAMP_INSNS,
                                           &tramp_insns, &pinfo);
        if (rc != 0) {
            (void)munmap(slot_mem, slot_page_bytes);
            pthread_mutex_unlock(&g_inline_lock);
            return rc;
        }

        {
            bool rep_needs_pad = pinfo.has_bti || pinfo.has_pac || target_has_bti ||
                                 (!use_atomic_near && patch_insns == SPAWNISK_A64_FAR_DETOUR_INSNS);

            /* Strict BTI/PAC hygiene: replacement MUST open with a valid call landing pad */
            if (rep_needs_pad) {
                uint32_t rep_first = *(const uint32_t *)new_func;
                if (!spawnisk_a64_is_call_landing_pad(rep_first)) {
                    (void)munmap(slot_mem, slot_page_bytes);
                    pthread_mutex_unlock(&g_inline_lock);
                    return -EPERM;
                }
            }

            /* Write trampoline once under RW, flush caches, seal one-way to RX(+BTI) (strict W^X) */
            memcpy(slot_mem, tramp_buf, tramp_insns * 4U);
            spawnisk_a64_flush_icache(slot_mem, tramp_insns * 4U);
            rc = set_rx_protect(slot_mem, slot_page_bytes, true);
            if (rc != 0) {
                (void)munmap(slot_mem, slot_page_bytes);
                pthread_mutex_unlock(&g_inline_lock);
                return rc;
            }
            __asm__ __volatile__("isb" : : : "memory");

            /* Publish orig_out with RELEASE BEFORE patching target (never clobber with NULL
             * across re-hook so in-flight callers from a prior atomic near generation never see NULL) */
            void *prev_orig = __atomic_load_n(orig_out, __ATOMIC_RELAXED);
            __atomic_store_n(orig_out, (void *)slot_mem, __ATOMIC_RELEASE);

            if (use_atomic_near) {
                void *patch_word_addr = (void *)((uint32_t *)target_addr + patch_off_insns);
                rc = patch_single_word_atomic(patch_word_addr, atomic_b_insn, target_has_bti);
                if (rc != 0) {
                    /* Transparent STW fallback if execmem/atomic write is restricted */
                    use_atomic_near = false;
                    rc = patch_target_words_stw_locked(patch_word_addr, &atomic_b_insn, 1U,
                                                       target_has_bti, 0U, 0U);
                }
            } else {
                rc = patch_target_words_stw_locked(target_addr, detour, patch_insns,
                                                   target_has_bti, 0U, 0U);
            }

            if (rc != 0) {
                __atomic_store_n(orig_out, prev_orig, __ATOMIC_RELEASE);
                (void)munmap(slot_mem, slot_page_bytes);
                pthread_mutex_unlock(&g_inline_lock);
                return rc;
            }

            g_slots[free_idx].active = true;
            g_slots[free_idx].target_has_bti = target_has_bti;
            g_slots[free_idx].used_atomic_near = use_atomic_near;
            g_slots[free_idx].target_addr = target_addr;
            g_slots[free_idx].new_func = new_func;
            g_slots[free_idx].tramp_addr = (void *)slot_mem;
            g_slots[free_idx].tramp_page_bytes = slot_page_bytes;
            g_slots[free_idx].patch_off_insns = patch_off_insns;
            g_slots[free_idx].patch_insns = patch_insns;
            memcpy(g_slots[free_idx].orig_insns, orig_copy, (size_t)patch_insns * 4U);
            g_slots[free_idx].tramp_insns = (uint32_t)tramp_insns;
        }

        pthread_mutex_unlock(&g_inline_lock);
        return 0;
    }
#else
    /* Non-AArch64 hosts test instruction analysis/relocation + STW suspension engine directly */
    return -EOPNOTSUPP;
#endif
}

__attribute__((visibility("default")))
int spawnisk_bridge_unregister(void *target_addr)
{
    if (!target_addr)
        return -EINVAL;

    pthread_mutex_lock(&g_inline_lock);
    for (size_t i = 0U; i < SPAWNISK_MAX_INLINE_SLOTS; i++) {
        if (g_slots[i].active && g_slots[i].target_addr == target_addr) {
#if defined(__aarch64__)
            int rc;
            uintptr_t t_start = (uintptr_t)g_slots[i].tramp_addr;
            uintptr_t t_end = t_start + (size_t)g_slots[i].tramp_insns * 4U;

            if (g_slots[i].used_atomic_near) {
                void *patch_word_addr = (void *)((uint32_t *)g_slots[i].target_addr +
                                                 g_slots[i].patch_off_insns);
                uint32_t orig_w = g_slots[i].orig_insns[g_slots[i].patch_off_insns];
                rc = patch_single_word_atomic(patch_word_addr, orig_w, g_slots[i].target_has_bti);
                if (rc != 0) {
                    rc = patch_target_words_stw_locked(patch_word_addr, &orig_w, 1U,
                                                       g_slots[i].target_has_bti,
                                                       t_start, t_end);
                }
            } else {
                rc = patch_target_words_stw_locked(g_slots[i].target_addr,
                                                   g_slots[i].orig_insns,
                                                   g_slots[i].patch_insns,
                                                   g_slots[i].target_has_bti,
                                                   t_start, t_end);
            }
            if (rc != 0) {
                pthread_mutex_unlock(&g_inline_lock);
                return rc;
            }
            /* Defer munmap to retired ring so in-flight callers of orig_fn never fault */
            retire_trampoline_locked(g_slots[i].tramp_addr, g_slots[i].tramp_page_bytes);
#endif
            memset(&g_slots[i], 0, sizeof(g_slots[i]));
            pthread_mutex_unlock(&g_inline_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_inline_lock);
    return -ENOENT;
}

__attribute__((visibility("default")))
void spawnisk_bridge_unhook_all(void)
{
    pthread_mutex_lock(&g_inline_lock);
    for (size_t i = 0U; i < SPAWNISK_MAX_INLINE_SLOTS; i++) {
        if (!g_slots[i].active)
            continue;
#if defined(__aarch64__)
        {
            uintptr_t t_start = (uintptr_t)g_slots[i].tramp_addr;
            uintptr_t t_end = t_start + (size_t)g_slots[i].tramp_insns * 4U;
            int urc = -EBUSY;

            for (int tries = 0; tries < 8; tries++) {
                if (g_slots[i].used_atomic_near) {
                    void *patch_word_addr = (void *)((uint32_t *)g_slots[i].target_addr +
                                                     g_slots[i].patch_off_insns);
                    uint32_t orig_w = g_slots[i].orig_insns[g_slots[i].patch_off_insns];
                    urc = patch_single_word_atomic(patch_word_addr, orig_w, g_slots[i].target_has_bti);
                    if (urc != 0) {
                        urc = patch_target_words_stw_locked(patch_word_addr, &orig_w, 1U,
                                                            g_slots[i].target_has_bti,
                                                            t_start, t_end);
                    }
                } else {
                    urc = patch_target_words_stw_locked(g_slots[i].target_addr,
                                                        g_slots[i].orig_insns,
                                                        g_slots[i].patch_insns,
                                                        g_slots[i].target_has_bti,
                                                        t_start, t_end);
                }
                if (urc == 0 || urc != -EBUSY)
                    break;
                spawnisk_sleep_us(200U);
            }
            if (urc != 0) {
                /* Fail-safe: NEVER unmap a trampoline or drop slot while target still detours */
                continue;
            }
            if (safe_munmap_tramp_locked(g_slots[i].tramp_addr, g_slots[i].tramp_page_bytes) != 0)
                retire_trampoline_locked(g_slots[i].tramp_addr, g_slots[i].tramp_page_bytes);
        }
#else
        if (g_slots[i].tramp_addr && g_slots[i].tramp_page_bytes > 0U)
            (void)munmap(g_slots[i].tramp_addr, g_slots[i].tramp_page_bytes);
#endif
        memset(&g_slots[i], 0, sizeof(g_slots[i]));
    }
    reclaim_all_retired_tramps_locked();
    pthread_mutex_unlock(&g_inline_lock);
}

__attribute__((visibility("default")))
size_t spawnisk_bridge_active_count(void)
{
    size_t n = 0U;

    pthread_mutex_lock(&g_inline_lock);
    for (size_t i = 0U; i < SPAWNISK_MAX_INLINE_SLOTS; i++) {
        if (g_slots[i].active)
            n++;
    }
    pthread_mutex_unlock(&g_inline_lock);
    return n;
}

__attribute__((destructor))
static void spawnisk_bridge_fini(void)
{
    pthread_mutex_lock(&g_inline_lock);
    if (g_stw_installed_sig > 0 &&
        __atomic_load_n(&g_stw_in_handler, __ATOMIC_ACQUIRE) == 0U &&
        !process_has_sibling_threads()) {
        (void)sigaction(g_stw_installed_sig, &g_stw_old_sa, NULL);
        g_stw_installed_sig = -1;
    }
    pthread_mutex_unlock(&g_inline_lock);
}

// SPDX-License-Identifier: Apache-2.0
/*
 * test_spawnisk_arm64_qemu_drain.c - Real ARM64 (AArch64) end-to-end concurrent
 * inline hook regression executed under qemu-aarch64:
 *   - Zero manual calls to spawnisk_bridge_dispatch / enter / exit!
 *   - Registers real hooks via spawnisk_bridge_register() and invokes the hot-patched
 *     target functions directly across threads:
 *       1. Full AAPCS64 ABI preservation (x0..x7, stack args s0..s1, d0..d3, double ret)
 *          plus *orig_out chain invocation & non-direct detour verification.
 *       2. 1-instruction atomic CMODX near detour (BTI c + NOP -> B guarded_entry_thunk).
 *       3. Recursive reentrancy + *orig_out chain AND 65-level overflow fallback
 *          (-EOVERFLOW -> orig_tramp with exact Shadow-LR LIFO unwind).
 *       4. Blocking hook holds spawnisk_bridge_inflight_count() == 1 while concurrent
 *          teardown blocks waiting for drain, holds retired mappings un-reclaimed, and
 *          concurrent calls during closing state execute guarded_entry_thunk fallback
 *          directly to orig_tramp with zero new_func invocations and zero crashes.
 *       5. Unlimited stack arguments (zero SP offset): 17-arg uint64_t (72B stack args,
 *          17th arg at SP+0x40) AND 24-arg uint64_t (16 stack args = 128B at SP+0x00..0x78)
 *          + 8 doubles + >16B x8 indirect struct return + nested hook call + *orig_out
 *          pass-through + closing-state 24-arg fallback verification.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "spawnisk_arm64_insn.h"
#include "spawnisk_internal.h"

#if !defined(__aarch64__)
#error "test_spawnisk_arm64_qemu_drain.c must be compiled for AArch64"
#endif

/*
 * Test-harness-only linker wrap (-Wl,--wrap=readdir) for user-mode qemu-aarch64:
 * Linux-user QEMU exposes its own host x86_64 internal "call_rcu" helper thread inside
 * /proc/self/task with all RT signals masked. Rather than adding any exemption to
 * production spawnisk_arm64_bridge.c (which stays 100% strict Fail-Closed), this test
 * wrapper hides ONLY QEMU's non-guest host "call_rcu" thread while preserving every
 * real AArch64 guest pthread for unmodified STW signal parking and PC conflict checks.
 */
extern struct dirent *__real_readdir(DIR *dirp);

static bool qemu_test_is_host_call_rcu_tid(const char *name)
{
    static int s_under_qemu = -1;
    char path[96];
    char comm[32];
    int fd;
    ssize_t n;
    pid_t self_tid;
    long tid_val;
    char *endp = NULL;

    if (!name || name[0] < '1' || name[0] > '9')
        return false;
    tid_val = strtol(name, &endp, 10);
    if (!endp || *endp != '\0' || tid_val <= 0L)
        return false;

    if (__atomic_load_n(&s_under_qemu, __ATOMIC_ACQUIRE) < 0) {
        int cfd = open("/proc/self/comm", O_RDONLY | O_CLOEXEC);
        int is_q = 0;
        if (cfd >= 0) {
            char sc[32];
            ssize_t cn = read(cfd, sc, sizeof(sc) - 1U);
            close(cfd);
            if (cn > 0) {
                sc[cn] = '\0';
                if (strncmp(sc, "qemu-", 5U) == 0)
                    is_q = 1;
            }
        }
        __atomic_store_n(&s_under_qemu, is_q, __ATOMIC_RELEASE);
    }
    if (__atomic_load_n(&s_under_qemu, __ATOMIC_ACQUIRE) != 1)
        return false;

    self_tid = (pid_t)syscall(SYS_gettid);
    if ((pid_t)tid_val == self_tid)
        return false;

    snprintf(path, sizeof(path), "/proc/self/task/%ld/comm", tid_val);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    n = read(fd, comm, sizeof(comm) - 1U);
    close(fd);
    if (n <= 0)
        return false;
    comm[n] = '\0';
    return (strcmp(comm, "call_rcu\n") == 0 || strcmp(comm, "call_rcu") == 0);
}

struct dirent *__wrap_readdir(DIR *dirp)
{
    for (;;) {
        struct dirent *de = __real_readdir(dirp);
        if (!de)
            return NULL;
        if (qemu_test_is_host_call_rcu_tid(de->d_name))
            continue;
        return de;
    }
}

#define QCHECK(cond)                                                                      \
    do {                                                                                  \
        if (!(cond)) {                                                                    \
            fprintf(stderr, "QEMU_ARM64_TEST_FAIL:%d: %s\n", __LINE__, #cond);            \
            exit(1);                                                                      \
        }                                                                                 \
    } while (0)

static int count_open_fds(void)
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

/* Isolate hot-patched target functions in their own 4 KiB-aligned executable section
 * completely separate from .text (where spawnisk_arm64_bridge.o lives). */
__asm__(
    ".section .qemu_targets_text,\"ax\",@progbits\n"
    ".p2align 12\n"
    ".global arm64_target_atomic_cmodx\n"
    ".type arm64_target_atomic_cmodx, %function\n"
    "arm64_target_atomic_cmodx:\n"
    "  bti c\n"
    "  nop\n"
    "  add x0, x0, #19\n"
    "  nop\n"
    "  nop\n"
    "  ret\n"
    ".size arm64_target_atomic_cmodx, . - arm64_target_atomic_cmodx\n"
    ".p2align 6\n"
    ".text\n"
);

extern int64_t arm64_target_atomic_cmodx(int64_t x);

__attribute__((section(".qemu_targets_text"), noinline, used))
static double arm64_target_multi_abi(int64_t a0, int64_t a1, int64_t a2, int64_t a3,
                                     int64_t a4, int64_t a5, int64_t a6, int64_t a7,
                                     int64_t s0, int64_t s1,
                                     double d0, double d1, double d2, double d3)
{
    volatile int64_t isum = a0 + a1 * 2 + a2 * 3 + a3 * 4 + a4 * 5 + a5 * 6 +
                            a6 * 7 + a7 * 8 + s0 * 9 + s1 * 10;
    volatile double dsum = d0 + d1 * 2.0 + d2 * 3.0 + d3 * 4.0;
    return (double)isum + dsum;
}

__attribute__((section(".qemu_targets_text"), noinline, used))
static int64_t arm64_target_reentrant(int64_t depth)
{
    volatile int64_t v = depth * 10 + 7;
    return v;
}

__attribute__((section(".qemu_targets_text"), noinline, used))
static double arm64_target_blocking(int64_t x, double scale)
{
    volatile double r = (double)x * scale + 3.25;
    return r;
}

struct abi_ret32 {
    uint64_t w0;
    uint64_t w1;
    uint64_t w2;
    uint64_t w3;
};

static const uint64_t g_sentinel_17[17] = {
    0x1010000000000001ULL, 0x1020000000000002ULL, 0x1030000000000003ULL, 0x1040000000000004ULL,
    0x1050000000000005ULL, 0x1060000000000006ULL, 0x1070000000000007ULL, 0x1080000000000008ULL,
    0x2090000000000009ULL, 0x20A000000000000AULL, 0x20B000000000000BULL, 0x20C000000000000CULL,
    0x20D000000000000DULL, 0x20E000000000000EULL, 0x20F000000000000FULL, 0x2100000000000010ULL,
    0xCAFEBABE00000011ULL /* 17th arg at SP+0x40 (>64B boundary!) */
};

static const uint64_t g_sentinel_24[24] = {
    0xA100000000000001ULL, 0xA200000000000002ULL, 0xA300000000000003ULL, 0xA400000000000004ULL,
    0xA500000000000005ULL, 0xA600000000000006ULL, 0xA700000000000007ULL, 0xA800000000000008ULL,
    0xB090000000000009ULL, 0xB0A000000000000AULL, 0xB0B000000000000BULL, 0xB0C000000000000CULL,
    0xB0D000000000000DULL, 0xB0E000000000000EULL, 0xB0F000000000000FULL, 0xB100000000000010ULL,
    0xC110000000000011ULL, 0xC120000000000012ULL, 0xC130000000000013ULL, 0xC140000000000014ULL,
    0xC150000000000015ULL, 0xC160000000000016ULL, 0xC170000000000017ULL, 0xDEADBEEF00000018ULL
};

static const double g_sentinel_d8[8] = {
    1.125, 2.25, 3.375, 4.5, 5.625, 6.75, 7.875, 9.0
};

static uint64_t g_hook_17_calls = 0ULL;
static uint64_t g_hook_17_mismatches = 0ULL;
static uint64_t g_target_17_mismatches = 0ULL;
static uint64_t g_hook_24_calls = 0ULL;
static uint64_t g_hook_24_mismatches = 0ULL;
static uint64_t g_target_24_mismatches = 0ULL;
static uint32_t g_hook_24_nested_inflight = 0U;

__attribute__((section(".qemu_targets_text"), noinline, used))
static uint64_t arm64_target_17args(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                                    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
                                    uint64_t s0, uint64_t s1, uint64_t s2, uint64_t s3,
                                    uint64_t s4, uint64_t s5, uint64_t s6, uint64_t s7,
                                    uint64_t s8)
{
    const uint64_t got[17] = {
        a0, a1, a2, a3, a4, a5, a6, a7,
        s0, s1, s2, s3, s4, s5, s6, s7, s8
    };
    uint64_t acc = 0ULL;
    for (size_t i = 0U; i < 17U; i++) {
        if (got[i] != g_sentinel_17[i])
            __atomic_fetch_add(&g_target_17_mismatches, 1ULL, __ATOMIC_RELAXED);
        acc ^= (got[i] * (uint64_t)(i + 1U));
    }
    return acc;
}

__attribute__((section(".qemu_targets_text"), noinline, used))
static struct abi_ret32 arm64_target_24args(
    uint64_t a0,  uint64_t a1,  uint64_t a2,  uint64_t a3,
    uint64_t a4,  uint64_t a5,  uint64_t a6,  uint64_t a7,
    uint64_t s0,  uint64_t s1,  uint64_t s2,  uint64_t s3,
    uint64_t s4,  uint64_t s5,  uint64_t s6,  uint64_t s7,
    uint64_t s8,  uint64_t s9,  uint64_t s10, uint64_t s11,
    uint64_t s12, uint64_t s13, uint64_t s14, uint64_t s15,
    double d0, double d1, double d2, double d3,
    double d4, double d5, double d6, double d7)
{
    const uint64_t got_u[24] = {
        a0, a1, a2, a3, a4, a5, a6, a7,
        s0, s1, s2, s3, s4, s5, s6, s7,
        s8, s9, s10, s11, s12, s13, s14, s15
    };
    const double got_d[8] = { d0, d1, d2, d3, d4, d5, d6, d7 };
    struct abi_ret32 out = { 0ULL, 0ULL, 0ULL, 0ULL };
    double dsum = 0.0;

    for (size_t i = 0U; i < 24U; i++) {
        if (got_u[i] != g_sentinel_24[i])
            __atomic_fetch_add(&g_target_24_mismatches, 1ULL, __ATOMIC_RELAXED);
        if (i < 8U)
            out.w0 ^= got_u[i];
        else if (i < 16U)
            out.w1 ^= got_u[i];
        else
            out.w2 ^= got_u[i];
    }
    for (size_t i = 0U; i < 8U; i++) {
        if (fabs(got_d[i] - g_sentinel_d8[i]) > 1e-12)
            __atomic_fetch_add(&g_target_24_mismatches, 1ULL, __ATOMIC_RELAXED);
        dsum += got_d[i] * (double)(i + 1U);
    }
    out.w3 = (uint64_t)(dsum * 8.0);
    return out;
}

__asm__(
    ".section .qemu_targets_guard,\"ax\",@progbits\n"
    ".p2align 12\n"
    ".space 4096, 0x1f\n"
    ".text\n"
);

typedef double  (*multi_abi_fn_t)(int64_t, int64_t, int64_t, int64_t,
                                  int64_t, int64_t, int64_t, int64_t,
                                  int64_t, int64_t,
                                  double, double, double, double);
typedef int64_t (*atomic_fn_t)(int64_t);
typedef int64_t (*reentrant_fn_t)(int64_t);
typedef double  (*blocking_fn_t)(int64_t, double);
typedef uint64_t (*args17_fn_t)(uint64_t, uint64_t, uint64_t, uint64_t,
                                uint64_t, uint64_t, uint64_t, uint64_t,
                                uint64_t, uint64_t, uint64_t, uint64_t,
                                uint64_t, uint64_t, uint64_t, uint64_t,
                                uint64_t);
typedef struct abi_ret32 (*args24_fn_t)(
    uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
    double, double, double, double, double, double, double, double);

static multi_abi_fn_t  g_orig_multi_abi  = NULL;
static atomic_fn_t     g_orig_atomic     = NULL;
static reentrant_fn_t  g_orig_reentrant  = NULL;
static blocking_fn_t   g_orig_blocking   = NULL;
static args17_fn_t     g_orig_17args     = NULL;
static args24_fn_t     g_orig_24args     = NULL;

static uint64_t g_hook_multi_calls = 0ULL;
static uint32_t g_hook_multi_observed_inflight = 0U;
static uint32_t g_hook_atomic_observed_inflight = 0U;
static uint32_t g_reentrant_max_inflight = 0U;

struct blocking_gate {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    bool            entered;
    bool            release;
    uint32_t        observed_inflight;
    uint64_t        hook_calls;
    double          worker_result;
};

static struct blocking_gate g_blk_gate = {
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .cv = PTHREAD_COND_INITIALIZER,
    .entered = false,
    .release = false,
    .observed_inflight = 0U,
    .hook_calls = 0ULL,
    .worker_result = 0.0,
};

__attribute__((noinline))
static double arm64_hook_multi_abi(int64_t a0, int64_t a1, int64_t a2, int64_t a3,
                                   int64_t a4, int64_t a5, int64_t a6, int64_t a7,
                                   int64_t s0, int64_t s1,
                                   double d0, double d1, double d2, double d3)
{
    uint32_t cur = spawnisk_bridge_inflight_count();
    multi_abi_fn_t orig = __atomic_load_n(&g_orig_multi_abi, __ATOMIC_ACQUIRE);

    __atomic_fetch_add(&g_hook_multi_calls, 1ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_hook_multi_observed_inflight, cur, __ATOMIC_RELEASE);
    return orig(a0, a1, a2, a3, a4, a5, a6, a7, s0, s1, d0, d1, d2, d3) + 1000.5;
}

__attribute__((noinline))
static int64_t arm64_hook_atomic_cmodx(int64_t x)
{
    atomic_fn_t orig = __atomic_load_n(&g_orig_atomic, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_hook_atomic_observed_inflight, spawnisk_bridge_inflight_count(),
                     __ATOMIC_RELEASE);
    return orig(x) + 5000;
}

__attribute__((noinline))
static int64_t arm64_hook_reentrant(int64_t depth)
{
    uint32_t cur = spawnisk_bridge_inflight_count();
    uint32_t prev = __atomic_load_n(&g_reentrant_max_inflight, __ATOMIC_RELAXED);
    while (cur > prev &&
           !__atomic_compare_exchange_n(&g_reentrant_max_inflight, &prev, cur, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
    }
    if (depth > 0) {
        volatile reentrant_fn_t self_target = arm64_target_reentrant;
        return self_target(depth - 1) + 100;
    }
    {
        reentrant_fn_t orig = __atomic_load_n(&g_orig_reentrant, __ATOMIC_ACQUIRE);
        return orig(0) + 100;
    }
}

__attribute__((noinline))
static double arm64_hook_blocking(int64_t x, double scale)
{
    blocking_fn_t orig = __atomic_load_n(&g_orig_blocking, __ATOMIC_ACQUIRE);

    pthread_mutex_lock(&g_blk_gate.mu);
    g_blk_gate.hook_calls++;
    g_blk_gate.observed_inflight = spawnisk_bridge_inflight_count();
    g_blk_gate.entered = true;
    pthread_cond_broadcast(&g_blk_gate.cv);
    while (!g_blk_gate.release)
        pthread_cond_wait(&g_blk_gate.cv, &g_blk_gate.mu);
    pthread_mutex_unlock(&g_blk_gate.mu);

    return orig(x, scale) + 7000.5;
}

__attribute__((noinline))
static uint64_t arm64_hook_17args(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                                  uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
                                  uint64_t s0, uint64_t s1, uint64_t s2, uint64_t s3,
                                  uint64_t s4, uint64_t s5, uint64_t s6, uint64_t s7,
                                  uint64_t s8)
{
    const uint64_t got[17] = {
        a0, a1, a2, a3, a4, a5, a6, a7,
        s0, s1, s2, s3, s4, s5, s6, s7, s8
    };
    args17_fn_t orig = __atomic_load_n(&g_orig_17args, __ATOMIC_ACQUIRE);
    uint32_t cur = spawnisk_bridge_inflight_count();

    __atomic_fetch_add(&g_hook_17_calls, 1ULL, __ATOMIC_RELAXED);
    if (cur > __atomic_load_n(&g_hook_24_nested_inflight, __ATOMIC_RELAXED))
        __atomic_store_n(&g_hook_24_nested_inflight, cur, __ATOMIC_RELEASE);
    for (size_t i = 0U; i < 17U; i++) {
        if (got[i] != g_sentinel_17[i])
            __atomic_fetch_add(&g_hook_17_mismatches, 1ULL, __ATOMIC_RELAXED);
    }
    return orig(a0, a1, a2, a3, a4, a5, a6, a7,
                s0, s1, s2, s3, s4, s5, s6, s7, s8) ^ 0x17001700ULL;
}

__attribute__((noinline))
static struct abi_ret32 arm64_hook_24args(
    uint64_t a0,  uint64_t a1,  uint64_t a2,  uint64_t a3,
    uint64_t a4,  uint64_t a5,  uint64_t a6,  uint64_t a7,
    uint64_t s0,  uint64_t s1,  uint64_t s2,  uint64_t s3,
    uint64_t s4,  uint64_t s5,  uint64_t s6,  uint64_t s7,
    uint64_t s8,  uint64_t s9,  uint64_t s10, uint64_t s11,
    uint64_t s12, uint64_t s13, uint64_t s14, uint64_t s15,
    double d0, double d1, double d2, double d3,
    double d4, double d5, double d6, double d7)
{
    const uint64_t got_u[24] = {
        a0, a1, a2, a3, a4, a5, a6, a7,
        s0, s1, s2, s3, s4, s5, s6, s7,
        s8, s9, s10, s11, s12, s13, s14, s15
    };
    const double got_d[8] = { d0, d1, d2, d3, d4, d5, d6, d7 };
    args24_fn_t orig = __atomic_load_n(&g_orig_24args, __ATOMIC_ACQUIRE);
    volatile args17_fn_t nested_17 = arm64_target_17args;
    struct abi_ret32 rv;

    __atomic_fetch_add(&g_hook_24_calls, 1ULL, __ATOMIC_RELAXED);
    for (size_t i = 0U; i < 24U; i++) {
        if (got_u[i] != g_sentinel_24[i])
            __atomic_fetch_add(&g_hook_24_mismatches, 1ULL, __ATOMIC_RELAXED);
    }
    for (size_t i = 0U; i < 8U; i++) {
        if (fabs(got_d[i] - g_sentinel_d8[i]) > 1e-12)
            __atomic_fetch_add(&g_hook_24_mismatches, 1ULL, __ATOMIC_RELAXED);
    }

    /* Nested hook invocation from inside 24-arg hook -> proves Shadow-LR depth 2 with 128B+72B stack args */
    (void)nested_17(g_sentinel_17[0], g_sentinel_17[1], g_sentinel_17[2], g_sentinel_17[3],
                    g_sentinel_17[4], g_sentinel_17[5], g_sentinel_17[6], g_sentinel_17[7],
                    g_sentinel_17[8], g_sentinel_17[9], g_sentinel_17[10], g_sentinel_17[11],
                    g_sentinel_17[12], g_sentinel_17[13], g_sentinel_17[14], g_sentinel_17[15],
                    g_sentinel_17[16]);

    rv = orig(a0, a1, a2, a3, a4, a5, a6, a7,
              s0, s1, s2, s3, s4, s5, s6, s7,
              s8, s9, s10, s11, s12, s13, s14, s15,
              d0, d1, d2, d3, d4, d5, d6, d7);
    rv.w2 ^= 0x24002400ULL;
    return rv;
}

static int fail_restore_ebusy_cb(void *target_addr, void *tramp_addr, size_t tramp_bytes)
{
    (void)target_addr;
    (void)tramp_addr;
    (void)tramp_bytes;
    return -EBUSY;
}

static void *blocking_worker_fn(void *arg)
{
    volatile blocking_fn_t target = arm64_target_blocking;
    (void)arg;
    g_blk_gate.worker_result = target(42, 2.5);
    return NULL;
}

struct closing_caller_ctx {
    double   expected;
    int      iters;
    uint64_t mismatches;
};

static void *closing_fallback_caller_fn(void *arg)
{
    struct closing_caller_ctx *c = (struct closing_caller_ctx *)arg;
    volatile multi_abi_fn_t target = arm64_target_multi_abi;

    for (int i = 0; i < c->iters; i++) {
        double r = target(1, 2, 3, 4, 5, 6, 7, 8, 100, 200, 1.5, 2.25, 3.5, 4.75);
        if (fabs(r - c->expected) > 1e-9)
            __atomic_fetch_add(&c->mismatches, 1ULL, __ATOMIC_RELAXED);
    }
    return NULL;
}

struct unload_thread_ctx {
    int  done;
    int  rc;
};

static void *unload_thread_fn(void *arg)
{
    struct unload_thread_ctx *u = (struct unload_thread_ctx *)arg;
    u->rc = spawnisk_unload_all_checked();
    __atomic_store_n(&u->done, 1, __ATOMIC_RELEASE);
    return NULL;
}

int main(void)
{
    int fd0 = count_open_fds();
    volatile multi_abi_fn_t  fn_multi  = arm64_target_multi_abi;
    volatile atomic_fn_t     fn_atomic = arm64_target_atomic_cmodx;
    volatile reentrant_fn_t  fn_reent  = arm64_target_reentrant;
    volatile blocking_fn_t   fn_blk    = arm64_target_blocking;
    volatile args17_fn_t     fn_17     = arm64_target_17args;
    volatile args24_fn_t     fn_24     = arm64_target_24args;
    double base_multi;
    double base_blk;
    uint64_t base_17;
    struct abi_ret32 base_24;

    QCHECK(fd0 >= 0);

    /* Under linux-user qemu-aarch64, host QEMU reserves RT signals 61..64 (tgkill -> EINVAL).
     * Marking SIGRTMAX-2/-3 as SIG_IGN lets unmodified choose_free_stw_signal() select SIGRTMAX-4 (60). */
    if (SIGRTMAX - 4 >= SIGRTMIN + 2) {
        struct sigaction ign;
        memset(&ign, 0, sizeof(ign));
        ign.sa_handler = SIG_IGN;
        (void)sigaction(SIGRTMAX - 2, &ign, NULL);
        (void)sigaction(SIGRTMAX - 3, &ign, NULL);
    }

    /* Baseline unhooked return values */
    base_multi = fn_multi(1, 2, 3, 4, 5, 6, 7, 8, 100, 200, 1.5, 2.25, 3.5, 4.75);
    /* isum = 1+4+9+16+25+36+49+64+900+2000 = 3104; dsum = 1.5+4.5+10.5+19.0 = 35.5; total = 3139.5 */
    QCHECK(fabs(base_multi - 3139.5) < 1e-9);
    QCHECK(fn_atomic(23) == 42);
    QCHECK(fn_reent(0) == 7);
    base_blk = fn_blk(42, 2.5);
    QCHECK(fabs(base_blk - 108.25) < 1e-9);
    base_17 = fn_17(g_sentinel_17[0], g_sentinel_17[1], g_sentinel_17[2], g_sentinel_17[3],
                    g_sentinel_17[4], g_sentinel_17[5], g_sentinel_17[6], g_sentinel_17[7],
                    g_sentinel_17[8], g_sentinel_17[9], g_sentinel_17[10], g_sentinel_17[11],
                    g_sentinel_17[12], g_sentinel_17[13], g_sentinel_17[14], g_sentinel_17[15],
                    g_sentinel_17[16]);
    QCHECK(__atomic_load_n(&g_target_17_mismatches, __ATOMIC_ACQUIRE) == 0ULL);
    base_24 = fn_24(g_sentinel_24[0],  g_sentinel_24[1],  g_sentinel_24[2],  g_sentinel_24[3],
                    g_sentinel_24[4],  g_sentinel_24[5],  g_sentinel_24[6],  g_sentinel_24[7],
                    g_sentinel_24[8],  g_sentinel_24[9],  g_sentinel_24[10], g_sentinel_24[11],
                    g_sentinel_24[12], g_sentinel_24[13], g_sentinel_24[14], g_sentinel_24[15],
                    g_sentinel_24[16], g_sentinel_24[17], g_sentinel_24[18], g_sentinel_24[19],
                    g_sentinel_24[20], g_sentinel_24[21], g_sentinel_24[22], g_sentinel_24[23],
                    g_sentinel_d8[0], g_sentinel_d8[1], g_sentinel_d8[2], g_sentinel_d8[3],
                    g_sentinel_d8[4], g_sentinel_d8[5], g_sentinel_d8[6], g_sentinel_d8[7]);
    QCHECK(__atomic_load_n(&g_target_24_mismatches, __ATOMIC_ACQUIRE) == 0ULL);

    /* 1. Register real inline hook on multi-arg integer+stack+FP function */
    QCHECK(spawnisk_bridge_register((void *)arm64_target_multi_abi,
                                    (void *)arm64_hook_multi_abi,
                                    (void **)&g_orig_multi_abi) == 0);
    QCHECK(g_orig_multi_abi != NULL);
    /* Verify patched entry at target does NOT jump directly to arm64_hook_multi_abi */
    {
        const uint32_t *tw = (const uint32_t *)(const void *)arm64_target_multi_abi;
        uint64_t detour_dst = 0ULL;
        if (tw[1] == A64_INSN_LDR_X16_8 && tw[2] == A64_INSN_BR_X16) {
            detour_dst = (uint64_t)tw[3] | ((uint64_t)tw[4] << 32);
        } else {
            QCHECK(spawnisk_a64_decode_pc_rel_target(tw[1],
                                                     (uint64_t)(uintptr_t)&tw[1],
                                                     &detour_dst));
        }
        QCHECK(detour_dst != (uint64_t)(uintptr_t)arm64_hook_multi_abi);
        QCHECK(detour_dst == (uint64_t)(uintptr_t)g_orig_multi_abi + SPAWNISK_A64_GUARDED_THUNK_OFFSET);
        QCHECK(*(const uint32_t *)(uintptr_t)detour_dst == A64_INSN_BTI_JC);
        printf("[INFO] QEMU-ARM64 Case 1 detour: target=%p -> guarded_thunk=0x%llx (bti_jc=0x%08x) != new_func=%p (mode=%s)\n",
               (void *)arm64_target_multi_abi,
               (unsigned long long)detour_dst,
               *(const uint32_t *)(uintptr_t)detour_dst,
               (void *)arm64_hook_multi_abi,
               (tw[1] == A64_INSN_LDR_X16_8) ? "5-insn-far" : "2-insn-near");
    }
    {
        double rv = fn_multi(1, 2, 3, 4, 5, 6, 7, 8, 100, 200, 1.5, 2.25, 3.5, 4.75);
        QCHECK(fabs(rv - (base_multi + 1000.5)) < 1e-9);
        QCHECK(__atomic_load_n(&g_hook_multi_observed_inflight, __ATOMIC_ACQUIRE) == 1U);
        QCHECK(__atomic_load_n(&g_hook_multi_calls, __ATOMIC_ACQUIRE) == 1ULL);
        QCHECK(spawnisk_bridge_inflight_count() == 0U);
    }
    printf("[PASS] QEMU-ARM64 Case 1: Full AAPCS64 ABI (x0..x7+stack+d0..d3+double ret) routed via guarded_entry_thunk (inflight 0->1->0)\n");

    /* 2. Register 1-insn atomic near CMODX hook (zero STW) and verify guarded_entry_thunk barrier */
    {
        struct spawnisk_bridge_stats st;
        spawnisk_bridge_reset_stats();
        QCHECK(spawnisk_bridge_register((void *)arm64_target_atomic_cmodx,
                                        (void *)arm64_hook_atomic_cmodx,
                                        (void **)&g_orig_atomic) == 0);
        spawnisk_bridge_get_stats(&st);
        QCHECK(st.atomic_near_patches >= 1ULL && st.stw_calls == 0ULL);
        QCHECK(fn_atomic(23) == 5042);
        QCHECK(__atomic_load_n(&g_hook_atomic_observed_inflight, __ATOMIC_ACQUIRE) == 1U);
        QCHECK(spawnisk_bridge_inflight_count() == 0U);
        QCHECK(spawnisk_bridge_unregister((void *)arm64_target_atomic_cmodx) == 0);
        QCHECK(fn_atomic(23) == 42);
    }
    printf("[PASS] QEMU-ARM64 Case 2: 1-insn atomic near CMODX (stw=0) routed via guarded_entry_thunk (inflight 0->1->0)\n");

    /* 3. Recursive reentrancy + *orig_out chain (depth 3 -> 307; depth 65 -> 64 active + 65th overflow fallback = 6407) */
    {
        QCHECK(spawnisk_bridge_register((void *)arm64_target_reentrant,
                                        (void *)arm64_hook_reentrant,
                                        (void **)&g_orig_reentrant) == 0);
        QCHECK(fn_reent(2) == 307);
        QCHECK(__atomic_load_n(&g_reentrant_max_inflight, __ATOMIC_ACQUIRE) == 3U);
        QCHECK(spawnisk_bridge_inflight_count() == 0U);

        /* Depth 65 exceeds SPAWNISK_BRIDGE_MAX_NEST_DEPTH (64): 64 frames push Shadow-LR,
         * 65th frame hits -EOVERFLOW -> .L_fallback -> orig_tramp(0)==7, then clean LIFO unwind -> 6407! */
        __atomic_store_n(&g_reentrant_max_inflight, 0U, __ATOMIC_RELEASE);
        QCHECK(fn_reent(SPAWNISK_BRIDGE_MAX_NEST_DEPTH) ==
               (int64_t)SPAWNISK_BRIDGE_MAX_NEST_DEPTH * 100 + 7);
        QCHECK(__atomic_load_n(&g_reentrant_max_inflight, __ATOMIC_ACQUIRE) ==
               SPAWNISK_BRIDGE_MAX_NEST_DEPTH);
        QCHECK(spawnisk_bridge_inflight_count() == 0U);

        QCHECK(spawnisk_bridge_unregister((void *)arm64_target_reentrant) == 0);
        QCHECK(fn_reent(2) == 27);
    }
    printf("[PASS] QEMU-ARM64 Case 3: Recursive reentrancy + 65-deep Shadow-LR overflow fallback (max_inflight=3 & 64 -> 0, zero deadlock)\n");

    /* 5 (executed pre-drain so 24-arg target ALSO verifies closing-state fallback in Case 4a!):
     * Unlimited stack arguments (zero SP offset): 17-arg (72B stack args, SP+0x40) +
     * 24-arg (16 stack args = 128B, SP+0x00..0x78) + 8 doubles + >16B x8 struct return + nested hook */
    {
        uint64_t r17;
        struct abi_ret32 r24;

        QCHECK(spawnisk_bridge_register((void *)arm64_target_17args,
                                        (void *)arm64_hook_17args,
                                        (void **)&g_orig_17args) == 0);
        QCHECK(spawnisk_bridge_register((void *)arm64_target_24args,
                                        (void *)arm64_hook_24args,
                                        (void **)&g_orig_24args) == 0);

        /* 5a: Exact Codex 17-arg counterexample (17th arg at SP+0x40, > 64B old limit) */
        r17 = fn_17(g_sentinel_17[0], g_sentinel_17[1], g_sentinel_17[2], g_sentinel_17[3],
                    g_sentinel_17[4], g_sentinel_17[5], g_sentinel_17[6], g_sentinel_17[7],
                    g_sentinel_17[8], g_sentinel_17[9], g_sentinel_17[10], g_sentinel_17[11],
                    g_sentinel_17[12], g_sentinel_17[13], g_sentinel_17[14], g_sentinel_17[15],
                    g_sentinel_17[16]);
        QCHECK(r17 == (base_17 ^ 0x17001700ULL));
        QCHECK(__atomic_load_n(&g_hook_17_calls, __ATOMIC_ACQUIRE) == 1ULL);
        QCHECK(__atomic_load_n(&g_hook_17_mismatches, __ATOMIC_ACQUIRE) == 0ULL);
        QCHECK(__atomic_load_n(&g_target_17_mismatches, __ATOMIC_ACQUIRE) == 0ULL);
        QCHECK(spawnisk_bridge_inflight_count() == 0U);

        /* 5b: 24-arg (16 stack args = 128B) + 8 doubles + 32B x8 indirect struct return + nested 17-arg hook */
        r24 = fn_24(g_sentinel_24[0],  g_sentinel_24[1],  g_sentinel_24[2],  g_sentinel_24[3],
                    g_sentinel_24[4],  g_sentinel_24[5],  g_sentinel_24[6],  g_sentinel_24[7],
                    g_sentinel_24[8],  g_sentinel_24[9],  g_sentinel_24[10], g_sentinel_24[11],
                    g_sentinel_24[12], g_sentinel_24[13], g_sentinel_24[14], g_sentinel_24[15],
                    g_sentinel_24[16], g_sentinel_24[17], g_sentinel_24[18], g_sentinel_24[19],
                    g_sentinel_24[20], g_sentinel_24[21], g_sentinel_24[22], g_sentinel_24[23],
                    g_sentinel_d8[0], g_sentinel_d8[1], g_sentinel_d8[2], g_sentinel_d8[3],
                    g_sentinel_d8[4], g_sentinel_d8[5], g_sentinel_d8[6], g_sentinel_d8[7]);
        QCHECK(r24.w0 == base_24.w0 && r24.w1 == base_24.w1 &&
               r24.w2 == (base_24.w2 ^ 0x24002400ULL) && r24.w3 == base_24.w3);
        QCHECK(__atomic_load_n(&g_hook_24_calls, __ATOMIC_ACQUIRE) == 1ULL);
        QCHECK(__atomic_load_n(&g_hook_17_calls, __ATOMIC_ACQUIRE) == 2ULL);
        QCHECK(__atomic_load_n(&g_hook_24_nested_inflight, __ATOMIC_ACQUIRE) == 2U);
        QCHECK(__atomic_load_n(&g_hook_24_mismatches, __ATOMIC_ACQUIRE) == 0ULL);
        QCHECK(__atomic_load_n(&g_target_24_mismatches, __ATOMIC_ACQUIRE) == 0ULL);
        QCHECK(__atomic_load_n(&g_hook_17_mismatches, __ATOMIC_ACQUIRE) == 0ULL);
        QCHECK(__atomic_load_n(&g_target_17_mismatches, __ATOMIC_ACQUIRE) == 0ULL);
        QCHECK(spawnisk_bridge_inflight_count() == 0U);
    }
    printf("[PASS] QEMU-ARM64 Case 5: Zero-SP-offset Shadow-LR 17-arg (72B stack) & 24-arg (128B stack + 8 double + 32B x8 ret + nested hook) exact match (mismatches=0, nested_inflight=2 -> 0)\n");

    /* 4. Concurrent in-flight blocking hook + closing-state guarded_entry_thunk fallback -> orig_tramp + drain */
    {
        pthread_t blk_thr, c1_thr, c2_thr, unl_thr;
        struct closing_caller_ctx cctx = { .expected = base_multi, .iters = 64, .mismatches = 0ULL };
        struct unload_thread_ctx uctx = { .done = 0, .rc = -999 };
        uint64_t multi_calls_before;
        uint64_t reclaimed_before;
        struct timespec slp = { .tv_sec = 0, .tv_nsec = 60 * 1000 * 1000L };

        QCHECK(spawnisk_bridge_register((void *)arm64_target_blocking,
                                        (void *)arm64_hook_blocking,
                                        (void **)&g_orig_blocking) == 0);

        /* Spawn worker that calls hot-patched arm64_target_blocking() directly and blocks inside hook */
        QCHECK(pthread_create(&blk_thr, NULL, blocking_worker_fn, NULL) == 0);
        pthread_mutex_lock(&g_blk_gate.mu);
        while (!g_blk_gate.entered)
            pthread_cond_wait(&g_blk_gate.cv, &g_blk_gate.mu);
        QCHECK(g_blk_gate.observed_inflight == 1U);
        pthread_mutex_unlock(&g_blk_gate.mu);

        QCHECK(spawnisk_bridge_inflight_count() == 1U);

        /* 4a: Force closing state while arm64_target_multi_abi STILL physically detours to guarded_entry_thunk!
         * Concurrent callers MUST hit guarded_entry_thunk -> trampoline_enter()==-ESHUTDOWN -> BR orig_tramp! */
        multi_calls_before = __atomic_load_n(&g_hook_multi_calls, __ATOMIC_ACQUIRE);
        reclaimed_before = spawnisk_bridge_reclaimed_count();
        spawnisk_bridge_test_set_restore_hook(fail_restore_ebusy_cb);
        QCHECK(spawnisk_bridge_unhook_prepare_all_checked() == -EBUSY);
        QCHECK(spawnisk_bridge_is_closing());
        QCHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before);
        QCHECK(spawnisk_bridge_active_count() == 4U); /* All 4 targets remain patched -> guarded_entry_thunk */

        QCHECK(pthread_create(&c1_thr, NULL, closing_fallback_caller_fn, &cctx) == 0);
        QCHECK(pthread_create(&c2_thr, NULL, closing_fallback_caller_fn, &cctx) == 0);
        for (int i = 0; i < 32; i++) {
            double r = fn_multi(1, 2, 3, 4, 5, 6, 7, 8, 100, 200, 1.5, 2.25, 3.5, 4.75);
            QCHECK(fabs(r - base_multi) < 1e-9);
        }
        QCHECK(pthread_join(c1_thr, NULL) == 0);
        QCHECK(pthread_join(c2_thr, NULL) == 0);
        QCHECK(cctx.mismatches == 0ULL);
        QCHECK(__atomic_load_n(&g_hook_multi_calls, __ATOMIC_ACQUIRE) == multi_calls_before);
        /* Also invoke 24-arg (128B stack) & blocking targets while closing: MUST bypass hooks -> orig_tramp */
        {
            uint64_t calls24_before = __atomic_load_n(&g_hook_24_calls, __ATOMIC_ACQUIRE);
            struct abi_ret32 fb24 = fn_24(
                g_sentinel_24[0],  g_sentinel_24[1],  g_sentinel_24[2],  g_sentinel_24[3],
                g_sentinel_24[4],  g_sentinel_24[5],  g_sentinel_24[6],  g_sentinel_24[7],
                g_sentinel_24[8],  g_sentinel_24[9],  g_sentinel_24[10], g_sentinel_24[11],
                g_sentinel_24[12], g_sentinel_24[13], g_sentinel_24[14], g_sentinel_24[15],
                g_sentinel_24[16], g_sentinel_24[17], g_sentinel_24[18], g_sentinel_24[19],
                g_sentinel_24[20], g_sentinel_24[21], g_sentinel_24[22], g_sentinel_24[23],
                g_sentinel_d8[0], g_sentinel_d8[1], g_sentinel_d8[2], g_sentinel_d8[3],
                g_sentinel_d8[4], g_sentinel_d8[5], g_sentinel_d8[6], g_sentinel_d8[7]);
            QCHECK(fb24.w0 == base_24.w0 && fb24.w1 == base_24.w1 &&
                   fb24.w2 == base_24.w2 && fb24.w3 == base_24.w3);
            QCHECK(__atomic_load_n(&g_hook_24_calls, __ATOMIC_ACQUIRE) == calls24_before);
            QCHECK(__atomic_load_n(&g_target_24_mismatches, __ATOMIC_ACQUIRE) == 0ULL);
        }
        QCHECK(fabs(fn_blk(10, 3.0) - 33.25) < 1e-9);
        pthread_mutex_lock(&g_blk_gate.mu);
        QCHECK(g_blk_gate.hook_calls == 1ULL);
        pthread_mutex_unlock(&g_blk_gate.mu);
        printf("[PASS] QEMU-ARM64 Case 4a: Closing-state concurrent calls (160 iters + 24-arg 128B stack fallback) executed guarded_entry_thunk -> orig_tramp (hook_calls_delta=0, mismatches=0)\n");

        /* 4b: Clear restore fault and launch concurrent unload: MUST block until blocked hook finishes! */
        spawnisk_bridge_test_set_restore_hook(NULL);
        spawnisk_bridge_test_set_drain_timeout_ms(3000U);
        spawnisk_loader_test_set_drain_timeout_ms(3000U);

        QCHECK(pthread_create(&unl_thr, NULL, unload_thread_fn, &uctx) == 0);
        {
            struct timespec rem = { 0, 0 };
            while (nanosleep(&slp, &rem) == -1 && errno == EINTR)
                slp = rem;
        }
        QCHECK(__atomic_load_n(&uctx.done, __ATOMIC_ACQUIRE) == 0);
        QCHECK(spawnisk_bridge_inflight_count() == 1U);
        QCHECK(spawnisk_bridge_reclaimed_count() == reclaimed_before);

        /* Release blocked hook -> drains to 0 -> unload reclaims retired pages & reopens cleanly */
        pthread_mutex_lock(&g_blk_gate.mu);
        g_blk_gate.release = true;
        pthread_cond_broadcast(&g_blk_gate.cv);
        pthread_mutex_unlock(&g_blk_gate.mu);

        QCHECK(pthread_join(blk_thr, NULL) == 0);
        QCHECK(pthread_join(unl_thr, NULL) == 0);
        QCHECK(uctx.rc == 0);
        QCHECK(fabs(g_blk_gate.worker_result - (base_blk + 7000.5)) < 1e-9);
        QCHECK(spawnisk_bridge_inflight_count() == 0U);
        QCHECK(!spawnisk_bridge_is_closing());
        QCHECK(!spawnisk_loader_is_closing());
        QCHECK(spawnisk_bridge_retained_count() == 0U);
        QCHECK(spawnisk_bridge_reclaimed_count() > reclaimed_before);

        /* Post-unload calls run restored original functions cleanly */
        QCHECK(fabs(fn_multi(1, 2, 3, 4, 5, 6, 7, 8, 100, 200, 1.5, 2.25, 3.5, 4.75) - base_multi) < 1e-9);
        QCHECK(fabs(fn_blk(42, 2.5) - base_blk) < 1e-9);
        QCHECK(fn_17(g_sentinel_17[0], g_sentinel_17[1], g_sentinel_17[2], g_sentinel_17[3],
                     g_sentinel_17[4], g_sentinel_17[5], g_sentinel_17[6], g_sentinel_17[7],
                     g_sentinel_17[8], g_sentinel_17[9], g_sentinel_17[10], g_sentinel_17[11],
                     g_sentinel_17[12], g_sentinel_17[13], g_sentinel_17[14], g_sentinel_17[15],
                     g_sentinel_17[16]) == base_17);
        {
            struct abi_ret32 post24 = fn_24(
                g_sentinel_24[0],  g_sentinel_24[1],  g_sentinel_24[2],  g_sentinel_24[3],
                g_sentinel_24[4],  g_sentinel_24[5],  g_sentinel_24[6],  g_sentinel_24[7],
                g_sentinel_24[8],  g_sentinel_24[9],  g_sentinel_24[10], g_sentinel_24[11],
                g_sentinel_24[12], g_sentinel_24[13], g_sentinel_24[14], g_sentinel_24[15],
                g_sentinel_24[16], g_sentinel_24[17], g_sentinel_24[18], g_sentinel_24[19],
                g_sentinel_24[20], g_sentinel_24[21], g_sentinel_24[22], g_sentinel_24[23],
                g_sentinel_d8[0], g_sentinel_d8[1], g_sentinel_d8[2], g_sentinel_d8[3],
                g_sentinel_d8[4], g_sentinel_d8[5], g_sentinel_d8[6], g_sentinel_d8[7]);
            QCHECK(post24.w0 == base_24.w0 && post24.w1 == base_24.w1 &&
                   post24.w2 == base_24.w2 && post24.w3 == base_24.w3);
        }
        printf("[PASS] QEMU-ARM64 Case 4b: Concurrent unload blocked while inflight==1, reclaimed %llu retired pages after drain==0, restored targets cleanly\n",
               (unsigned long long)(spawnisk_bridge_reclaimed_count() - reclaimed_before));
    }

    QCHECK(count_open_fds() == fd0);
    printf("QEMU_ARM64_REAL_INLINE_HOOK_DRAIN_PASS: cases=5 fd_delta=0\n");
    return 0;
}

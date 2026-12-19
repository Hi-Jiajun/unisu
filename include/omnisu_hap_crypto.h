/* SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0 */
/*
 * omnisu_hap_crypto.h - Dependency-Free, Constant-Time, Kernel & Userspace
 * Shared Cryptographic Primitives for OmniSU S3 HAP/CMS Signature Verification.
 *
 * Implements:
 *   1. Streaming FIPS 180-4 SHA-256, SHA-384, and SHA-512 (rolling 16-word state).
 *   2. Constant-time 32-bit-limb CIOS Montgomery modular arithmetic (zero
 *      __int128 division / compiler-rt helpers; heap workspace for tiny kernel stack).
 *   3. Constant-time ECDSA verification over NIST P-256 (secp256r1) and NIST P-384
 *      (secp384r1) using Renes-Costello-Batina (2015) complete projective formulas
 *      for a = -3 curves, with full FIPS 186-4 digest truncation / zero-extension.
 *   4. Constant-time RSA (2048..4096-bit) verification for both RSASSA-PKCS1-v1_5
 *      (canonical DigestInfo re-encoding + CT memeq, Bleichenbacher-proof) and
 *      RSASSA-PSS (RFC 8017 MGF1 + SHA-256 / SHA-384 / SHA-512, rejecting SHA-1).
 */
#ifndef OMNISU_HAP_CRYPTO_H
#define OMNISU_HAP_CRYPTO_H

#include "omnisu_uapi.h"

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define OMNISU_EC_MAX_LIMBS   12U  /* Up to 384-bit NIST P-384 */
#define OMNISU_RSA_MIN_BYTES  256U /* Minimum 2048-bit RSA modulus */
#define OMNISU_RSA_MAX_BYTES  512U /* Maximum 4096-bit RSA modulus */
#define OMNISU_RSA_MAX_LIMBS  128U /* 4096 / 32 */

enum omnisu_cms_hash_alg {
    OMNISU_HASH_NONE   = 0,
    OMNISU_HASH_SHA256 = 1,
    OMNISU_HASH_SHA384 = 2,
    OMNISU_HASH_SHA512 = 3,
};

enum omnisu_ec_curve {
    OMNISU_EC_NONE = 0,
    OMNISU_EC_P256 = 1,
    OMNISU_EC_P384 = 2,
};

struct omnisu_hap_sha256_state {
    __u32 state[8];
    __u64 bitcount;
    __u8  buf[64];
    __u32 buflen;
};

struct omnisu_hap_sha512_state {
    __u64 state[8];
    __u64 bitcount_lo;
    __u64 bitcount_hi;
    __u8  buf[128];
    __u32 buflen;
    bool  is_sha384;
};

struct omnisu_ec_point {
    __u32 x[OMNISU_EC_MAX_LIMBS];
    __u32 y[OMNISU_EC_MAX_LIMBS];
    __u32 z[OMNISU_EC_MAX_LIMBS];
};

/* Heap-allocated scratch workspace keeps Linux 6.18 kmod stack frames < 1,024 B */
struct omnisu_crypto_ws {
    /* Shared big-int scratch (reused across ECDSA and RSA) */
    __u32 mont_t[OMNISU_RSA_MAX_LIMBS + 2U];
    __u32 sub_tmp[OMNISU_RSA_MAX_LIMBS];
    __u32 rsa_mod[OMNISU_RSA_MAX_LIMBS];
    __u32 rsa_r2[OMNISU_RSA_MAX_LIMBS];
    __u32 rsa_base[OMNISU_RSA_MAX_LIMBS];
    __u32 rsa_acc[OMNISU_RSA_MAX_LIMBS];
    __u32 rsa_tmp[OMNISU_RSA_MAX_LIMBS];
    __u8  rsa_em[OMNISU_RSA_MAX_BYTES];
    __u8  rsa_expected[OMNISU_RSA_MAX_BYTES];
    __u8  rsa_db[OMNISU_RSA_MAX_BYTES];
    /* ECDSA projective & scalar scratch (zero stack pressure in Linux 6.18 kmod) */
    __u32 ec_t0[OMNISU_EC_MAX_LIMBS];
    __u32 ec_t1[OMNISU_EC_MAX_LIMBS];
    __u32 ec_t2[OMNISU_EC_MAX_LIMBS];
    __u32 ec_t3[OMNISU_EC_MAX_LIMBS];
    __u32 ec_t4[OMNISU_EC_MAX_LIMBS];
    __u32 ec_x3[OMNISU_EC_MAX_LIMBS];
    __u32 ec_y3[OMNISU_EC_MAX_LIMBS];
    __u32 ec_z3[OMNISU_EC_MAX_LIMBS];
    __u32 ec_pow_acc[OMNISU_EC_MAX_LIMBS];
    __u32 ec_pow_cur[OMNISU_EC_MAX_LIMBS];
    __u32 ec_pow_prod[OMNISU_EC_MAX_LIMBS];
    __u32 ec_v_r[OMNISU_EC_MAX_LIMBS];
    __u32 ec_v_s[OMNISU_EC_MAX_LIMBS];
    __u32 ec_v_z[OMNISU_EC_MAX_LIMBS];
    __u32 ec_v_w[OMNISU_EC_MAX_LIMBS];
    __u32 ec_v_u1[OMNISU_EC_MAX_LIMBS];
    __u32 ec_v_u2[OMNISU_EC_MAX_LIMBS];
    __u32 ec_v_tmp1[OMNISU_EC_MAX_LIMBS];
    __u32 ec_v_tmp2[OMNISU_EC_MAX_LIMBS];
    __u32 ec_v_one[OMNISU_EC_MAX_LIMBS];
    struct omnisu_ec_point ec_p1;
    struct omnisu_ec_point ec_p2;
    struct omnisu_ec_point ec_r;
    struct omnisu_ec_point ec_g;
    struct omnisu_ec_point ec_q;
    struct omnisu_ec_point ec_acc;
    struct omnisu_ec_point ec_tmp_pt;
};

static inline void omnisu_crypto_memzero(void *ptr, size_t len)
{
#ifdef __KERNEL__
    memzero_explicit(ptr, len);
#else
    volatile __u8 *p = (volatile __u8 *)ptr;
    size_t i;

    if (!p)
        return;
    for (i = 0U; i < len; i++)
        p[i] = 0U;
#endif
}

static inline struct omnisu_crypto_ws *omnisu_crypto_ws_alloc(void)
{
#ifdef __KERNEL__
    return (struct omnisu_crypto_ws *)kvzalloc(sizeof(struct omnisu_crypto_ws), GFP_KERNEL);
#else
    return (struct omnisu_crypto_ws *)calloc(1U, sizeof(struct omnisu_crypto_ws));
#endif
}

static inline void omnisu_crypto_ws_free(struct omnisu_crypto_ws *ws)
{
    if (!ws)
        return;
    omnisu_crypto_memzero(ws, sizeof(*ws));
#ifdef __KERNEL__
    kvfree(ws);
#else
    free(ws);
#endif
}

static inline __u16 omnisu_hap_le16(const __u8 *p)
{
    return (__u16)((__u16)p[0] | ((__u16)p[1] << 8));
}

static inline __u32 omnisu_hap_le32(const __u8 *p)
{
    return (__u32)p[0] | ((__u32)p[1] << 8) | ((__u32)p[2] << 16) | ((__u32)p[3] << 24);
}

static inline __u64 omnisu_hap_le64(const __u8 *p)
{
    return (__u64)omnisu_hap_le32(p) | ((__u64)omnisu_hap_le32(p + 4U) << 32);
}

static inline __u32 omnisu_hap_be32(const __u8 *p)
{
    return ((__u32)p[0] << 24) | ((__u32)p[1] << 16) | ((__u32)p[2] << 8) | (__u32)p[3];
}

static inline __u64 omnisu_hap_be64(const __u8 *p)
{
    return ((__u64)omnisu_hap_be32(p) << 32) | (__u64)omnisu_hap_be32(p + 4U);
}

static inline void omnisu_hap_store_le32(__u8 *p, __u32 v)
{
    p[0] = (__u8)(v & 0xFFU);
    p[1] = (__u8)((v >> 8) & 0xFFU);
    p[2] = (__u8)((v >> 16) & 0xFFU);
    p[3] = (__u8)((v >> 24) & 0xFFU);
}

static inline void omnisu_hap_store_be32(__u8 *p, __u32 v)
{
    p[0] = (__u8)(v >> 24);
    p[1] = (__u8)((v >> 16) & 0xFFU);
    p[2] = (__u8)((v >> 8) & 0xFFU);
    p[3] = (__u8)(v & 0xFFU);
}

static inline void omnisu_hap_store_be64(__u8 *p, __u64 v)
{
    omnisu_hap_store_be32(p, (__u32)(v >> 32));
    omnisu_hap_store_be32(p + 4U, (__u32)(v & 0xFFFFFFFFULL));
}

static inline __u32 omnisu_hap_rotr32(__u32 x, __u32 n)
{
    return (x >> n) | (x << (32U - n));
}

static inline __u64 omnisu_hap_rotr64(__u64 x, __u32 n)
{
    return (x >> n) | (x << (64U - n));
}

static inline bool omnisu_hap_ct_memeq(const void *a, const void *b, size_t len)
{
    const volatile __u8 *pa = (const volatile __u8 *)a;
    const volatile __u8 *pb = (const volatile __u8 *)b;
    __u8 diff = 0U;
    size_t i;

    if (!pa || !pb)
        return false;
    for (i = 0U; i < len; i++)
        diff |= (__u8)(pa[i] ^ pb[i]);
    return diff == 0U;
}

static inline bool omnisu_hap_ct_is_zero(const void *buf, size_t len)
{
    const volatile __u8 *p = (const volatile __u8 *)buf;
    __u8 acc = 0U;
    size_t i;

    if (!p)
        return true;
    for (i = 0U; i < len; i++)
        acc |= p[i];
    return acc == 0U;
}

/* ==================== FIPS 180-4 SHA-256 (Streaming) ==================== */

static inline void omnisu_hap_sha256_transform(struct omnisu_hap_sha256_state *ctx,
                                              const __u8 *blk)
{
    static const __u32 k[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };
    __u32 w[16];
    __u32 a, b, c, d, e, f, g, h;
    size_t i;

    for (i = 0U; i < 16U; i++)
        w[i] = omnisu_hap_be32(blk + i * 4U);

    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];

    for (i = 0U; i < 64U; i++) {
        __u32 wi;
        __u32 S1, ch, temp1, S0, maj, temp2;

        if (i < 16U) {
            wi = w[i];
        } else {
            __u32 w15 = w[(i + 1U) & 15U];
            __u32 w2  = w[(i + 14U) & 15U];
            __u32 s0  = omnisu_hap_rotr32(w15, 7U) ^ omnisu_hap_rotr32(w15, 18U) ^ (w15 >> 3U);
            __u32 s1  = omnisu_hap_rotr32(w2, 17U) ^ omnisu_hap_rotr32(w2, 19U) ^ (w2 >> 10U);
            w[i & 15U] = w[i & 15U] + s0 + w[(i + 9U) & 15U] + s1;
            wi = w[i & 15U];
        }
        S1 = omnisu_hap_rotr32(e, 6U) ^ omnisu_hap_rotr32(e, 11U) ^ omnisu_hap_rotr32(e, 25U);
        ch = (e & f) ^ ((~e) & g);
        temp1 = h + S1 + ch + k[i] + wi;
        S0 = omnisu_hap_rotr32(a, 2U) ^ omnisu_hap_rotr32(a, 13U) ^ omnisu_hap_rotr32(a, 22U);
        maj = (a & b) ^ (a & c) ^ (b & c);
        temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static inline void omnisu_hap_sha256_init(struct omnisu_hap_sha256_state *ctx)
{
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
    ctx->bitcount = 0ULL;
    ctx->buflen = 0U;
}

static inline void omnisu_hap_sha256_update(struct omnisu_hap_sha256_state *ctx,
                                           const void *data, size_t len)
{
    const __u8 *p = (const __u8 *)data;
    size_t i = 0U;

    if (!p || len == 0U)
        return;
    ctx->bitcount += (__u64)len * 8ULL;

    if (ctx->buflen > 0U) {
        size_t need = 64U - (size_t)ctx->buflen;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buflen, p, take);
        ctx->buflen += (__u32)take;
        i += take;
        if (ctx->buflen == 64U) {
            omnisu_hap_sha256_transform(ctx, ctx->buf);
            ctx->buflen = 0U;
        }
    }
    while (i + 64U <= len) {
        omnisu_hap_sha256_transform(ctx, p + i);
        i += 64U;
    }
    if (i < len) {
        size_t rem = len - i;
        memcpy(ctx->buf, p + i, rem);
        ctx->buflen = (__u32)rem;
    }
}

static inline void omnisu_hap_sha256_final(struct omnisu_hap_sha256_state *ctx, __u8 out[32])
{
    size_t i;

    ctx->buf[ctx->buflen++] = 0x80U;
    if (ctx->buflen > 56U) {
        memset(ctx->buf + ctx->buflen, 0, 64U - (size_t)ctx->buflen);
        omnisu_hap_sha256_transform(ctx, ctx->buf);
        ctx->buflen = 0U;
    }
    memset(ctx->buf + ctx->buflen, 0, 56U - (size_t)ctx->buflen);
    omnisu_hap_store_be32(ctx->buf + 56U, (__u32)(ctx->bitcount >> 32));
    omnisu_hap_store_be32(ctx->buf + 60U, (__u32)(ctx->bitcount & 0xFFFFFFFFULL));
    omnisu_hap_sha256_transform(ctx, ctx->buf);
    for (i = 0U; i < 8U; i++)
        omnisu_hap_store_be32(out + i * 4U, ctx->state[i]);
}

static inline void omnisu_hap_sha256(const void *data, size_t len, __u8 out[32])
{
    struct omnisu_hap_sha256_state ctx;

    omnisu_hap_sha256_init(&ctx);
    omnisu_hap_sha256_update(&ctx, data, len);
    omnisu_hap_sha256_final(&ctx, out);
}

/* ================= FIPS 180-4 SHA-384 / SHA-512 (Streaming) ================= */

static inline void omnisu_hap_sha512_transform(struct omnisu_hap_sha512_state *ctx,
                                              const __u8 *blk)
{
    static const __u64 k[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
    };
    __u64 w[16];
    __u64 a, b, c, d, e, f, g, h;
    size_t i;

    for (i = 0U; i < 16U; i++)
        w[i] = omnisu_hap_be64(blk + i * 8U);

    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];

    for (i = 0U; i < 80U; i++) {
        __u64 wi;
        __u64 S1, ch, temp1, S0, maj, temp2;

        if (i < 16U) {
            wi = w[i];
        } else {
            __u64 w15 = w[(i + 1U) & 15U];
            __u64 w2  = w[(i + 14U) & 15U];
            __u64 s0  = omnisu_hap_rotr64(w15, 1U) ^ omnisu_hap_rotr64(w15, 8U) ^ (w15 >> 7U);
            __u64 s1  = omnisu_hap_rotr64(w2, 19U) ^ omnisu_hap_rotr64(w2, 61U) ^ (w2 >> 6U);
            w[i & 15U] = w[i & 15U] + s0 + w[(i + 9U) & 15U] + s1;
            wi = w[i & 15U];
        }
        S1 = omnisu_hap_rotr64(e, 14U) ^ omnisu_hap_rotr64(e, 18U) ^ omnisu_hap_rotr64(e, 41U);
        ch = (e & f) ^ ((~e) & g);
        temp1 = h + S1 + ch + k[i] + wi;
        S0 = omnisu_hap_rotr64(a, 28U) ^ omnisu_hap_rotr64(a, 34U) ^ omnisu_hap_rotr64(a, 39U);
        maj = (a & b) ^ (a & c) ^ (b & c);
        temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static inline void omnisu_hap_sha512_init(struct omnisu_hap_sha512_state *ctx, bool is_sha384)
{
    if (is_sha384) {
        ctx->state[0] = 0xcbbb9d5dc1059ed8ULL; ctx->state[1] = 0x629a292a367cd507ULL;
        ctx->state[2] = 0x9159015a3070dd17ULL; ctx->state[3] = 0x152fecd8f70e5939ULL;
        ctx->state[4] = 0x67332667ffc00b31ULL; ctx->state[5] = 0x8eb44a8768581511ULL;
        ctx->state[6] = 0xdb0c2e0d64f98fa7ULL; ctx->state[7] = 0x47b5481dbefa4fa4ULL;
    } else {
        ctx->state[0] = 0x6a09e667f3bcc908ULL; ctx->state[1] = 0xbb67ae8584caa73bULL;
        ctx->state[2] = 0x3c6ef372fe94f82bULL; ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
        ctx->state[4] = 0x510e527fade682d1ULL; ctx->state[5] = 0x9b05688c2b3e6c1fULL;
        ctx->state[6] = 0x1f83d9abfb41bd6bULL; ctx->state[7] = 0x5be0cd19137e2179ULL;
    }
    ctx->bitcount_lo = 0ULL;
    ctx->bitcount_hi = 0ULL;
    ctx->buflen = 0U;
    ctx->is_sha384 = is_sha384;
}

static inline void omnisu_hap_sha512_update(struct omnisu_hap_sha512_state *ctx,
                                           const void *data, size_t len)
{
    const __u8 *p = (const __u8 *)data;
    size_t i = 0U;
    __u64 add_lo, old_lo;

    if (!p || len == 0U)
        return;
    add_lo = (__u64)len << 3;
    old_lo = ctx->bitcount_lo;
    ctx->bitcount_lo += add_lo;
    if (ctx->bitcount_lo < old_lo)
        ctx->bitcount_hi++;
    ctx->bitcount_hi += ((__u64)len >> 61);

    if (ctx->buflen > 0U) {
        size_t need = 128U - (size_t)ctx->buflen;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buflen, p, take);
        ctx->buflen += (__u32)take;
        i += take;
        if (ctx->buflen == 128U) {
            omnisu_hap_sha512_transform(ctx, ctx->buf);
            ctx->buflen = 0U;
        }
    }
    while (i + 128U <= len) {
        omnisu_hap_sha512_transform(ctx, p + i);
        i += 128U;
    }
    if (i < len) {
        size_t rem = len - i;
        memcpy(ctx->buf, p + i, rem);
        ctx->buflen = (__u32)rem;
    }
}

static inline void omnisu_hap_sha512_final(struct omnisu_hap_sha512_state *ctx, __u8 *out)
{
    size_t out_words = ctx->is_sha384 ? 6U : 8U;
    size_t i;

    ctx->buf[ctx->buflen++] = 0x80U;
    if (ctx->buflen > 112U) {
        memset(ctx->buf + ctx->buflen, 0, 128U - (size_t)ctx->buflen);
        omnisu_hap_sha512_transform(ctx, ctx->buf);
        ctx->buflen = 0U;
    }
    memset(ctx->buf + ctx->buflen, 0, 112U - (size_t)ctx->buflen);
    omnisu_hap_store_be64(ctx->buf + 112U, ctx->bitcount_hi);
    omnisu_hap_store_be64(ctx->buf + 120U, ctx->bitcount_lo);
    omnisu_hap_sha512_transform(ctx, ctx->buf);

    for (i = 0U; i < out_words; i++)
        omnisu_hap_store_be64(out + i * 8U, ctx->state[i]);
}

static inline void omnisu_hap_sha512_variant(const void *data, size_t len,
                                            bool is_sha384, __u8 *out)
{
    struct omnisu_hap_sha512_state ctx;

    omnisu_hap_sha512_init(&ctx, is_sha384);
    omnisu_hap_sha512_update(&ctx, data, len);
    omnisu_hap_sha512_final(&ctx, out);
}

/* Unified streaming hash helper over SHA-256 / SHA-384 / SHA-512 */
struct omnisu_hap_hash_ctx {
    enum omnisu_cms_hash_alg alg;
    union {
        struct omnisu_hap_sha256_state s256;
        struct omnisu_hap_sha512_state s512;
    } u;
};

static inline size_t omnisu_hash_alg_len(enum omnisu_cms_hash_alg alg)
{
    if (alg == OMNISU_HASH_SHA256) return 32U;
    if (alg == OMNISU_HASH_SHA384) return 48U;
    if (alg == OMNISU_HASH_SHA512) return 64U;
    return 0U;
}

static inline int omnisu_hap_hash_init(struct omnisu_hap_hash_ctx *ctx,
                                      enum omnisu_cms_hash_alg alg)
{
    if (!ctx)
        return -EINVAL;
    ctx->alg = alg;
    if (alg == OMNISU_HASH_SHA256) {
        omnisu_hap_sha256_init(&ctx->u.s256);
        return 0;
    }
    if (alg == OMNISU_HASH_SHA384 || alg == OMNISU_HASH_SHA512) {
        omnisu_hap_sha512_init(&ctx->u.s512, alg == OMNISU_HASH_SHA384);
        return 0;
    }
    return -EINVAL;
}

static inline void omnisu_hap_hash_update(struct omnisu_hap_hash_ctx *ctx,
                                         const void *data, size_t len)
{
    if (!ctx || !data || len == 0U)
        return;
    if (ctx->alg == OMNISU_HASH_SHA256)
        omnisu_hap_sha256_update(&ctx->u.s256, data, len);
    else if (ctx->alg == OMNISU_HASH_SHA384 || ctx->alg == OMNISU_HASH_SHA512)
        omnisu_hap_sha512_update(&ctx->u.s512, data, len);
}

static inline void omnisu_hap_hash_final(struct omnisu_hap_hash_ctx *ctx, __u8 out[64])
{
    if (!ctx || !out)
        return;
    if (ctx->alg == OMNISU_HASH_SHA256)
        omnisu_hap_sha256_final(&ctx->u.s256, out);
    else if (ctx->alg == OMNISU_HASH_SHA384 || ctx->alg == OMNISU_HASH_SHA512)
        omnisu_hap_sha512_final(&ctx->u.s512, out);
}

static inline int omnisu_hap_hash_oneshot(enum omnisu_cms_hash_alg alg,
                                         const void *data, size_t len, __u8 out[64])
{
    struct omnisu_hap_hash_ctx ctx;
    int rc = omnisu_hap_hash_init(&ctx, alg);

    if (rc != 0)
        return rc;
    omnisu_hap_hash_update(&ctx, data, len);
    omnisu_hap_hash_final(&ctx, out);
    return 0;
}

/* ============ Constant-Time Multi-Limb CIOS Montgomery Arithmetic ============ */

static inline __u32 omnisu_bn_ct_is_zero(const __u32 *a, size_t n)
{
    __u32 acc = 0U;
    size_t i;

    for (i = 0U; i < n; i++)
        acc |= a[i];
    /* Returns 1 if acc == 0, else 0 without branching */
    return ((acc | (0U - acc)) >> 31) ^ 1U;
}

static inline __u32 omnisu_bn_ct_eq(const __u32 *a, const __u32 *b, size_t n)
{
    __u32 diff = 0U;
    size_t i;

    for (i = 0U; i < n; i++)
        diff |= (a[i] ^ b[i]);
    return ((diff | (0U - diff)) >> 31) ^ 1U;
}

static inline void omnisu_bn_ct_select(__u32 *dst, const __u32 *a, const __u32 *b,
                                      size_t n, __u32 choose_b_mask)
{
    size_t i;

    for (i = 0U; i < n; i++)
        dst[i] = (a[i] & ~choose_b_mask) | (b[i] & choose_b_mask);
}

static inline __u32 omnisu_bn_add_raw(__u32 *r, const __u32 *a, const __u32 *b, size_t n)
{
    __u64 carry = 0ULL;
    size_t i;

    for (i = 0U; i < n; i++) {
        __u64 s = (__u64)a[i] + (__u64)b[i] + carry;
        r[i] = (__u32)s;
        carry = s >> 32;
    }
    return (__u32)carry;
}

static inline __u32 omnisu_bn_sub_raw(__u32 *r, const __u32 *a, const __u32 *b, size_t n)
{
    __u64 borrow = 0ULL;
    size_t i;

    for (i = 0U; i < n; i++) {
        __u64 av = (__u64)a[i];
        __u64 bv = (__u64)b[i] + borrow;
        __u64 diff = av - bv;
        r[i] = (__u32)diff;
        borrow = (diff >> 63) & 1ULL;
    }
    return (__u32)borrow;
}

/* Constant-time returns 1 if a >= b, else 0 */
static inline __u32 omnisu_bn_ct_gte(const __u32 *a, const __u32 *b, size_t n)
{
    __u64 borrow = 0ULL;
    size_t i;

    for (i = 0U; i < n; i++) {
        __u64 diff = (__u64)a[i] - ((__u64)b[i] + borrow);
        borrow = (diff >> 63) & 1ULL;
    }
    return (__u32)(borrow ^ 1ULL);
}

static inline void omnisu_bn_add_mod(__u32 *r, const __u32 *a, const __u32 *b,
                                    const __u32 *m, __u32 *tmp, size_t n)
{
    __u32 carry = omnisu_bn_add_raw(r, a, b, n);
    __u32 borrow = omnisu_bn_sub_raw(tmp, r, m, n);
    __u32 use_sub = 0U - ((carry | (borrow ^ 1U)) & 1U);

    omnisu_bn_ct_select(r, r, tmp, n, use_sub);
}

static inline void omnisu_bn_sub_mod(__u32 *r, const __u32 *a, const __u32 *b,
                                    const __u32 *m, __u32 *tmp, size_t n)
{
    __u32 borrow = omnisu_bn_sub_raw(r, a, b, n);
    __u32 use_add = 0U - (borrow & 1U);

    (void)omnisu_bn_add_raw(tmp, r, m, n);
    omnisu_bn_ct_select(r, r, tmp, n, use_add);
}

/* Constant-time n0inv = -m0^(-1) mod 2^32 (requires odd m0) */
static inline __u32 omnisu_bn_mont_n0inv(__u32 m0)
{
    __u32 inv = 1U;
    int i;

    for (i = 0; i < 5; i++)
        inv *= 2U - m0 * inv;
    return 0U - inv;
}

/* Constant-time CIOS Montgomery multiplication: r = a * b * R^(-1) mod m */
static inline void omnisu_bn_mont_mul(__u32 *r, const __u32 *a, const __u32 *b,
                                     const __u32 *m, size_t n, __u32 n0inv,
                                     __u32 *t, __u32 *tmp)
{
    size_t i, j;
    __u32 borrow, use_sub;

    memset(t, 0, (n + 2U) * sizeof(__u32));
    for (i = 0U; i < n; i++) {
        __u64 carry = 0ULL;
        __u64 ai = (__u64)a[i];
        __u32 q;
        __u64 mcarry;

        for (j = 0U; j < n; j++) {
            __u64 prod = ai * (__u64)b[j] + (__u64)t[j] + carry;
            t[j] = (__u32)prod;
            carry = prod >> 32;
        }
        {
            __u64 s = (__u64)t[n] + carry;
            t[n] = (__u32)s;
            t[n + 1U] = (__u32)(s >> 32);
        }

        q = t[0] * n0inv;
        mcarry = ((__u64)q * (__u64)m[0] + (__u64)t[0]) >> 32;
        for (j = 1U; j < n; j++) {
            __u64 prod = (__u64)q * (__u64)m[j] + (__u64)t[j] + mcarry;
            t[j - 1U] = (__u32)prod;
            mcarry = prod >> 32;
        }
        {
            __u64 s = (__u64)t[n] + mcarry;
            t[n - 1U] = (__u32)s;
            t[n] = (__u32)((__u64)t[n + 1U] + (s >> 32));
            t[n + 1U] = 0U;
        }
    }

    borrow = omnisu_bn_sub_raw(tmp, t, m, n);
    use_sub = 0U - ((((t[n] | (0U - t[n])) >> 31) | (borrow ^ 1U)) & 1U);
    omnisu_bn_ct_select(r, t, tmp, n, use_sub);
}

static inline void omnisu_bn_from_be(__u32 *dst, size_t nlimbs,
                                    const __u8 *be, size_t be_len)
{
    size_t i;

    memset(dst, 0, nlimbs * sizeof(__u32));
    for (i = 0U; i < be_len; i++) {
        size_t rev = be_len - 1U - i;
        size_t limb = rev >> 2;
        unsigned shift = (unsigned)((rev & 3U) << 3);
        if (limb < nlimbs)
            dst[limb] |= ((__u32)be[i]) << shift;
    }
}

static inline void omnisu_bn_to_be(const __u32 *src, size_t nlimbs,
                                  __u8 *be, size_t be_len)
{
    size_t i;

    for (i = 0U; i < be_len; i++) {
        size_t rev = be_len - 1U - i;
        size_t limb = rev >> 2;
        unsigned shift = (unsigned)((rev & 3U) << 3);
        be[i] = (limb < nlimbs) ? (__u8)((src[limb] >> shift) & 0xFFU) : 0U;
    }
}

/* ==================== NIST P-256 & P-384 Curve Parameters ==================== */

struct omnisu_ec_curve_params {
    size_t nlimbs;
    size_t coord_bytes;
    __u32  p_n0inv;
    __u32  n_n0inv;
    __u32  p[OMNISU_EC_MAX_LIMBS];
    __u32  p_r1[OMNISU_EC_MAX_LIMBS];
    __u32  p_r2[OMNISU_EC_MAX_LIMBS];
    __u32  p_m2[OMNISU_EC_MAX_LIMBS];
    __u32  n[OMNISU_EC_MAX_LIMBS];
    __u32  n_r1[OMNISU_EC_MAX_LIMBS];
    __u32  n_r2[OMNISU_EC_MAX_LIMBS];
    __u32  n_m2[OMNISU_EC_MAX_LIMBS];
    __u32  b_mont[OMNISU_EC_MAX_LIMBS];
    __u32  gx_mont[OMNISU_EC_MAX_LIMBS];
    __u32  gy_mont[OMNISU_EC_MAX_LIMBS];
};

static inline const struct omnisu_ec_curve_params *omnisu_ec_get_params(enum omnisu_ec_curve curve)
{
    static const struct omnisu_ec_curve_params p256 = {
        .nlimbs = 8U,
        .coord_bytes = 32U,
        .p_n0inv = 0x00000001U,
        .n_n0inv = 0xee00bc4fU,
        .p = {
            0xffffffffU, 0xffffffffU, 0xffffffffU, 0x00000000U,
            0x00000000U, 0x00000000U, 0x00000001U, 0xffffffffU
        },
        .p_r1 = {
            0x00000001U, 0x00000000U, 0x00000000U, 0xffffffffU,
            0xffffffffU, 0xffffffffU, 0xfffffffeU, 0x00000000U
        },
        .p_r2 = {
            0x00000003U, 0x00000000U, 0xffffffffU, 0xfffffffbU,
            0xfffffffeU, 0xffffffffU, 0xfffffffdU, 0x00000004U
        },
        .p_m2 = {
            0xfffffffdU, 0xffffffffU, 0xffffffffU, 0x00000000U,
            0x00000000U, 0x00000000U, 0x00000001U, 0xffffffffU
        },
        .n = {
            0xfc632551U, 0xf3b9cac2U, 0xa7179e84U, 0xbce6faadU,
            0xffffffffU, 0xffffffffU, 0x00000000U, 0xffffffffU
        },
        .n_r1 = {
            0x039cdaafU, 0x0c46353dU, 0x58e8617bU, 0x43190552U,
            0x00000000U, 0x00000000U, 0xffffffffU, 0x00000000U
        },
        .n_r2 = {
            0xbe79eea2U, 0x83244c95U, 0x49bd6fa6U, 0x4699799cU,
            0x2b6bec59U, 0x2845b239U, 0xf3d95620U, 0x66e12d94U
        },
        .n_m2 = {
            0xfc63254fU, 0xf3b9cac2U, 0xa7179e84U, 0xbce6faadU,
            0xffffffffU, 0xffffffffU, 0x00000000U, 0xffffffffU
        },
        .b_mont = {
            0x29c4bddfU, 0xd89cdf62U, 0x78843090U, 0xacf005cdU,
            0xf7212ed6U, 0xe5a220abU, 0x04874834U, 0xdc30061dU
        },
        .gx_mont = {
            0x18a9143cU, 0x79e730d4U, 0x5fedb601U, 0x75ba95fcU,
            0x77622510U, 0x79fb732bU, 0xa53755c6U, 0x18905f76U
        },
        .gy_mont = {
            0xce95560aU, 0xddf25357U, 0xba19e45cU, 0x8b4ab8e4U,
            0xdd21f325U, 0xd2e88688U, 0x25885d85U, 0x8571ff18U
        },
    };
    static const struct omnisu_ec_curve_params p384 = {
        .nlimbs = 12U,
        .coord_bytes = 48U,
        .p_n0inv = 0x00000001U,
        .n_n0inv = 0xe88fdc45U,
        .p = {
            0xffffffffU, 0x00000000U, 0x00000000U, 0xffffffffU,
            0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
            0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU
        },
        .p_r1 = {
            0x00000001U, 0xffffffffU, 0xffffffffU, 0x00000000U,
            0x00000001U, 0x00000000U, 0x00000000U, 0x00000000U,
            0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U
        },
        .p_r2 = {
            0x00000001U, 0xfffffffeU, 0x00000000U, 0x00000002U,
            0x00000000U, 0xfffffffeU, 0x00000000U, 0x00000002U,
            0x00000001U, 0x00000000U, 0x00000000U, 0x00000000U
        },
        .p_m2 = {
            0xfffffffdU, 0x00000000U, 0x00000000U, 0xffffffffU,
            0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
            0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU
        },
        .n = {
            0xccc52973U, 0xecec196aU, 0x48b0a77aU, 0x581a0db2U,
            0xf4372ddfU, 0xc7634d81U, 0xffffffffU, 0xffffffffU,
            0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU
        },
        .n_r1 = {
            0x333ad68dU, 0x1313e695U, 0xb74f5885U, 0xa7e5f24dU,
            0x0bc8d220U, 0x389cb27eU, 0x00000000U, 0x00000000U,
            0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U
        },
        .n_r2 = {
            0x19b409a9U, 0x2d319b24U, 0xdf1aa419U, 0xff3d81e5U,
            0xfcb82947U, 0xbc3e483aU, 0x4aab1cc5U, 0xd40d4917U,
            0x28266895U, 0x3fb05b7aU, 0x2b39bf21U, 0x0c84ee01U
        },
        .n_m2 = {
            0xccc52971U, 0xecec196aU, 0x48b0a77aU, 0x581a0db2U,
            0xf4372ddfU, 0xc7634d81U, 0xffffffffU, 0xffffffffU,
            0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU
        },
        .b_mont = {
            0x9d412dccU, 0x08118871U, 0x7a4c32ecU, 0xf729add8U,
            0x1920022eU, 0x77f2209bU, 0x94938ae2U, 0xe3374beeU,
            0x1f022094U, 0xb62b21f4U, 0x604fbff9U, 0xcd08114bU
        },
        .gx_mont = {
            0x49c0b528U, 0x3dd07566U, 0xa0d6ce38U, 0x20e378e2U,
            0x541b4d6eU, 0x879c3afcU, 0x59a30effU, 0x64548684U,
            0x614ede2bU, 0x812ff723U, 0x299e1513U, 0x4d3aadc2U
        },
        .gy_mont = {
            0x4b03a4feU, 0x23043dadU, 0x7bb4a9acU, 0xa1bfa8bfU,
            0x2e83b050U, 0x8bade756U, 0x68f4ffd9U, 0xc6c35219U,
            0x3969a840U, 0xdd800226U, 0x5a15c5e9U, 0x2b78abc2U
        },
    };

    if (curve == OMNISU_EC_P256)
        return &p256;
    if (curve == OMNISU_EC_P384)
        return &p384;
    return NULL;
}

#if !defined(__KERNEL__)
#if defined(__SANITIZE_THREAD__)
#define OMNISU_CRYPTO_TSAN_ACTIVE 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define OMNISU_CRYPTO_TSAN_ACTIVE 1
#endif
#endif
#endif

#ifdef OMNISU_CRYPTO_TSAN_ACTIVE
/*
 * Under ThreadSanitizer, 16+ concurrent ECDSA verifiers reading the same static
 * const curve table through const pointers trigger heavy MESI cache-line
 * bouncing on TSan's 4-slot shadow cells (~9x CPU inflation). Copying the
 * immutable parameters once per call onto the thread's stack keeps full TSan
 * instrumentation active while preserving identical kernel/OHOS production code.
 */
static inline const struct omnisu_ec_curve_params *
omnisu_ec_bind_params_tsan(enum omnisu_ec_curve curve, struct omnisu_ec_curve_params *local_copy)
{
    const struct omnisu_ec_curve_params *ro = omnisu_ec_get_params(curve);
    if (!ro)
        return NULL;
    memcpy(local_copy, ro, sizeof(*local_copy));
    return local_copy;
}
#endif

/* Constant-time Montgomery modular exponentiation: r = base^exp mod m (Montgomery domain) */
static inline void omnisu_ec_mont_pow(__u32 *r, const __u32 *base_mont, const __u32 *exp,
                                     const __u32 *m, const __u32 *r1, size_t nlimbs,
                                     __u32 n0inv, struct omnisu_crypto_ws *ws)
{
    __u32 *acc = ws->ec_pow_acc;
    __u32 *cur = ws->ec_pow_cur;
    __u32 *prod = ws->ec_pow_prod;
    size_t bit, total_bits = nlimbs * 32U;

    memcpy(acc, r1, nlimbs * sizeof(__u32));
    memcpy(cur, base_mont, nlimbs * sizeof(__u32));

    for (bit = 0U; bit < total_bits; bit++) {
        __u32 b = (exp[bit >> 5] >> (bit & 31U)) & 1U;
        __u32 mask = 0U - b;

        omnisu_bn_mont_mul(prod, acc, cur, m, nlimbs, n0inv, ws->mont_t, ws->sub_tmp);
        omnisu_bn_ct_select(acc, acc, prod, nlimbs, mask);
        if (bit + 1U < total_bits)
            omnisu_bn_mont_mul(cur, cur, cur, m, nlimbs, n0inv, ws->mont_t, ws->sub_tmp);
    }
    memcpy(r, acc, nlimbs * sizeof(__u32));
}

/* Complete projective point addition (Renes-Costello-Batina 2015 Alg. 4, a = -3) */
static inline void omnisu_ec_rcb_add(struct omnisu_ec_point *out,
                                    const struct omnisu_ec_point *p1,
                                    const struct omnisu_ec_point *p2,
                                    const struct omnisu_ec_curve_params *c,
                                    struct omnisu_crypto_ws *ws)
{
    size_t n = c->nlimbs;
    const __u32 *p = c->p;
    __u32 inv = c->p_n0inv;
    __u32 *t0 = ws->ec_t0, *t1 = ws->ec_t1, *t2 = ws->ec_t2;
    __u32 *t3 = ws->ec_t3, *t4 = ws->ec_t4;
    __u32 *x3 = ws->ec_x3, *y3 = ws->ec_y3, *z3 = ws->ec_z3;
    __u32 *mt = ws->mont_t, *st = ws->sub_tmp;

    omnisu_bn_mont_mul(t0, p1->x, p2->x, p, n, inv, mt, st);
    omnisu_bn_mont_mul(t1, p1->y, p2->y, p, n, inv, mt, st);
    omnisu_bn_mont_mul(t2, p1->z, p2->z, p, n, inv, mt, st);
    omnisu_bn_add_mod(t3, p1->x, p1->y, p, st, n);
    omnisu_bn_add_mod(t4, p2->x, p2->y, p, st, n);
    omnisu_bn_mont_mul(t3, t3, t4, p, n, inv, mt, st);
    omnisu_bn_add_mod(t4, t0, t1, p, st, n);
    omnisu_bn_sub_mod(t3, t3, t4, p, st, n);
    omnisu_bn_add_mod(t4, p1->y, p1->z, p, st, n);
    omnisu_bn_add_mod(x3, p2->y, p2->z, p, st, n);
    omnisu_bn_mont_mul(t4, t4, x3, p, n, inv, mt, st);
    omnisu_bn_add_mod(x3, t1, t2, p, st, n);
    omnisu_bn_sub_mod(t4, t4, x3, p, st, n);
    omnisu_bn_add_mod(x3, p1->x, p1->z, p, st, n);
    omnisu_bn_add_mod(y3, p2->x, p2->z, p, st, n);
    omnisu_bn_mont_mul(x3, x3, y3, p, n, inv, mt, st);
    omnisu_bn_add_mod(y3, t0, t2, p, st, n);
    omnisu_bn_sub_mod(y3, x3, y3, p, st, n);
    omnisu_bn_mont_mul(z3, c->b_mont, t2, p, n, inv, mt, st);
    omnisu_bn_sub_mod(x3, y3, z3, p, st, n);
    omnisu_bn_add_mod(z3, x3, x3, p, st, n);
    omnisu_bn_add_mod(x3, x3, z3, p, st, n);
    omnisu_bn_sub_mod(z3, t1, x3, p, st, n);
    omnisu_bn_add_mod(x3, t1, x3, p, st, n);
    omnisu_bn_mont_mul(y3, c->b_mont, y3, p, n, inv, mt, st);
    omnisu_bn_add_mod(t1, t2, t2, p, st, n);
    omnisu_bn_add_mod(t2, t1, t2, p, st, n);
    omnisu_bn_sub_mod(y3, y3, t2, p, st, n);
    omnisu_bn_sub_mod(y3, y3, t0, p, st, n);
    omnisu_bn_add_mod(t1, y3, y3, p, st, n);
    omnisu_bn_add_mod(y3, t1, y3, p, st, n);
    omnisu_bn_add_mod(t1, t0, t0, p, st, n);
    omnisu_bn_add_mod(t0, t1, t0, p, st, n);
    omnisu_bn_sub_mod(t0, t0, t2, p, st, n);
    omnisu_bn_mont_mul(t1, t4, y3, p, n, inv, mt, st);
    omnisu_bn_mont_mul(t2, t0, y3, p, n, inv, mt, st);
    omnisu_bn_mont_mul(y3, x3, z3, p, n, inv, mt, st);
    omnisu_bn_add_mod(y3, y3, t2, p, st, n);
    omnisu_bn_mont_mul(x3, t3, x3, p, n, inv, mt, st);
    omnisu_bn_sub_mod(x3, x3, t1, p, st, n);
    omnisu_bn_mont_mul(z3, t4, z3, p, n, inv, mt, st);
    omnisu_bn_mont_mul(t1, t3, t0, p, n, inv, mt, st);
    omnisu_bn_add_mod(z3, z3, t1, p, st, n);

    memcpy(out->x, x3, n * sizeof(__u32));
    memcpy(out->y, y3, n * sizeof(__u32));
    memcpy(out->z, z3, n * sizeof(__u32));
}

/* Complete projective point doubling (Renes-Costello-Batina 2015 Alg. 6, a = -3) */
static inline void omnisu_ec_rcb_dbl(struct omnisu_ec_point *out,
                                    const struct omnisu_ec_point *pt,
                                    const struct omnisu_ec_curve_params *c,
                                    struct omnisu_crypto_ws *ws)
{
    size_t n = c->nlimbs;
    const __u32 *p = c->p;
    __u32 inv = c->p_n0inv;
    __u32 *t0 = ws->ec_t0, *t1 = ws->ec_t1, *t2 = ws->ec_t2, *t3 = ws->ec_t3;
    __u32 *x3 = ws->ec_x3, *y3 = ws->ec_y3, *z3 = ws->ec_z3;
    __u32 *mt = ws->mont_t, *st = ws->sub_tmp;

    omnisu_bn_mont_mul(t0, pt->x, pt->x, p, n, inv, mt, st);
    omnisu_bn_mont_mul(t1, pt->y, pt->y, p, n, inv, mt, st);
    omnisu_bn_mont_mul(t2, pt->z, pt->z, p, n, inv, mt, st);
    omnisu_bn_mont_mul(t3, pt->x, pt->y, p, n, inv, mt, st);
    omnisu_bn_add_mod(t3, t3, t3, p, st, n);
    omnisu_bn_mont_mul(z3, pt->x, pt->z, p, n, inv, mt, st);
    omnisu_bn_add_mod(z3, z3, z3, p, st, n);
    omnisu_bn_mont_mul(y3, c->b_mont, t2, p, n, inv, mt, st);
    omnisu_bn_sub_mod(y3, y3, z3, p, st, n);
    omnisu_bn_add_mod(x3, y3, y3, p, st, n);
    omnisu_bn_add_mod(y3, x3, y3, p, st, n);
    omnisu_bn_sub_mod(x3, t1, y3, p, st, n);
    omnisu_bn_add_mod(y3, t1, y3, p, st, n);
    omnisu_bn_mont_mul(y3, x3, y3, p, n, inv, mt, st);
    omnisu_bn_mont_mul(x3, x3, t3, p, n, inv, mt, st);
    omnisu_bn_add_mod(t3, t2, t2, p, st, n);
    omnisu_bn_add_mod(t2, t2, t3, p, st, n);
    omnisu_bn_mont_mul(z3, c->b_mont, z3, p, n, inv, mt, st);
    omnisu_bn_sub_mod(z3, z3, t2, p, st, n);
    omnisu_bn_sub_mod(z3, z3, t0, p, st, n);
    omnisu_bn_add_mod(t3, z3, z3, p, st, n);
    omnisu_bn_add_mod(z3, z3, t3, p, st, n);
    omnisu_bn_add_mod(t3, t0, t0, p, st, n);
    omnisu_bn_add_mod(t0, t3, t0, p, st, n);
    omnisu_bn_sub_mod(t0, t0, t2, p, st, n);
    omnisu_bn_mont_mul(t0, t0, z3, p, n, inv, mt, st);
    omnisu_bn_add_mod(y3, y3, t0, p, st, n);
    omnisu_bn_mont_mul(t0, pt->y, pt->z, p, n, inv, mt, st);
    omnisu_bn_add_mod(t0, t0, t0, p, st, n);
    omnisu_bn_mont_mul(z3, t0, z3, p, n, inv, mt, st);
    omnisu_bn_sub_mod(x3, x3, z3, p, st, n);
    omnisu_bn_mont_mul(z3, t0, t1, p, n, inv, mt, st);
    omnisu_bn_add_mod(z3, z3, z3, p, st, n);
    omnisu_bn_add_mod(z3, z3, z3, p, st, n);

    memcpy(out->x, x3, n * sizeof(__u32));
    memcpy(out->y, y3, n * sizeof(__u32));
    memcpy(out->z, z3, n * sizeof(__u32));
}

/* Constant-time scalar multiplication: out = k * base (complete, zero secret branches) */
static inline void omnisu_ec_scalar_mul(struct omnisu_ec_point *out,
                                       const __u32 *k,
                                       const struct omnisu_ec_point *base,
                                       const struct omnisu_ec_curve_params *c,
                                       struct omnisu_crypto_ws *ws)
{
    size_t n = c->nlimbs;
    size_t total_bits = n * 32U;
    size_t idx;

    memset(&ws->ec_acc, 0, sizeof(ws->ec_acc));
    memcpy(ws->ec_acc.y, c->p_r1, n * sizeof(__u32)); /* O = (0 : 1 : 0) in Mont */

    for (idx = total_bits; idx > 0U; idx--) {
        size_t bit = idx - 1U;
        __u32 b = (k[bit >> 5] >> (bit & 31U)) & 1U;
        __u32 mask = 0U - b;

        omnisu_ec_rcb_dbl(&ws->ec_acc, &ws->ec_acc, c, ws);
        omnisu_ec_rcb_add(&ws->ec_tmp_pt, &ws->ec_acc, base, c, ws);
        omnisu_bn_ct_select(ws->ec_acc.x, ws->ec_acc.x, ws->ec_tmp_pt.x, n, mask);
        omnisu_bn_ct_select(ws->ec_acc.y, ws->ec_acc.y, ws->ec_tmp_pt.y, n, mask);
        omnisu_bn_ct_select(ws->ec_acc.z, ws->ec_acc.z, ws->ec_tmp_pt.z, n, mask);
    }
    *out = ws->ec_acc;
}

/* Verify uncompressed EC point (0x04 || X || Y) lies strictly on NIST P-256 / P-384 */
static inline int omnisu_ec_load_and_validate_pubkey(enum omnisu_ec_curve curve,
                                                    const __u8 *pub_uncomp, size_t pub_len,
                                                    struct omnisu_ec_point *q_mont,
                                                    struct omnisu_crypto_ws *ws)
{
#ifdef OMNISU_CRYPTO_TSAN_ACTIVE
    struct omnisu_ec_curve_params c_local;
    const struct omnisu_ec_curve_params *c = omnisu_ec_bind_params_tsan(curve, &c_local);
#else
    const struct omnisu_ec_curve_params *c = omnisu_ec_get_params(curve);
#endif
    __u32 *x_raw = ws->ec_t0;
    __u32 *y_raw = ws->ec_t1;
    __u32 *lhs = ws->ec_t2;
    __u32 *rhs = ws->ec_t3;
    __u32 *x2 = ws->ec_t4;
    __u32 *three_x = ws->ec_x3;
    size_t n;

    if (!c || !pub_uncomp || !q_mont || !ws)
        return -EINVAL;
    if (pub_len != 1U + 2U * c->coord_bytes || pub_uncomp[0] != 0x04U)
        return -EBADMSG;

    n = c->nlimbs;
    omnisu_bn_from_be(x_raw, n, pub_uncomp + 1U, c->coord_bytes);
    omnisu_bn_from_be(y_raw, n, pub_uncomp + 1U + c->coord_bytes, c->coord_bytes);

    /* Strict range check: 0 <= x < p and 0 <= y < p */
    if (omnisu_bn_ct_gte(x_raw, c->p, n) || omnisu_bn_ct_gte(y_raw, c->p, n))
        return -EBADMSG;

    /* Convert to Montgomery domain */
    omnisu_bn_mont_mul(q_mont->x, x_raw, c->p_r2, c->p, n, c->p_n0inv, ws->mont_t, ws->sub_tmp);
    omnisu_bn_mont_mul(q_mont->y, y_raw, c->p_r2, c->p, n, c->p_n0inv, ws->mont_t, ws->sub_tmp);
    memcpy(q_mont->z, c->p_r1, n * sizeof(__u32));

    /* Check curve equation y^2 == x^3 - 3*x + b (mod p) in Montgomery domain */
    omnisu_bn_mont_mul(lhs, q_mont->y, q_mont->y, c->p, n, c->p_n0inv, ws->mont_t, ws->sub_tmp);
    omnisu_bn_mont_mul(x2, q_mont->x, q_mont->x, c->p, n, c->p_n0inv, ws->mont_t, ws->sub_tmp);
    omnisu_bn_mont_mul(rhs, x2, q_mont->x, c->p, n, c->p_n0inv, ws->mont_t, ws->sub_tmp);
    omnisu_bn_add_mod(three_x, q_mont->x, q_mont->x, c->p, ws->sub_tmp, n);
    omnisu_bn_add_mod(three_x, three_x, q_mont->x, c->p, ws->sub_tmp, n);
    omnisu_bn_sub_mod(rhs, rhs, three_x, c->p, ws->sub_tmp, n);
    omnisu_bn_add_mod(rhs, rhs, c->b_mont, c->p, ws->sub_tmp, n);

    return omnisu_bn_ct_eq(lhs, rhs, n) ? 0 : -EBADMSG;
}

/*
 * Constant-time ECDSA verification over NIST P-256 / P-384 given big-endian
 * unsigned (r_be, r_len) and (s_be, s_len) extracted from strict DER SEQUENCE.
 * Implements FIPS 186-4 digest truncation (hash_len > n_bytes) and left
 * zero-extension (hash_len < n_bytes, e.g. SHA-256 with P-384).
 */
static inline int omnisu_ecdsa_verify_raw_rs(enum omnisu_ec_curve curve,
                                            const __u8 *pub_uncomp, size_t pub_len,
                                            const __u8 *digest, size_t digest_len,
                                            const __u8 *r_be, size_t r_len,
                                            const __u8 *s_be, size_t s_len,
                                            struct omnisu_crypto_ws *ws)
{
#ifdef OMNISU_CRYPTO_TSAN_ACTIVE
    struct omnisu_ec_curve_params c_local;
    const struct omnisu_ec_curve_params *c = omnisu_ec_bind_params_tsan(curve, &c_local);
#else
    const struct omnisu_ec_curve_params *c = omnisu_ec_get_params(curve);
#endif
    __u32 *r, *s, *z, *w_m, *u1, *u2, *tmp1, *tmp2, *one;
    __u8  z_pad[48];
    size_t n;
    int rc;

    if (!c || !digest || !r_be || !s_be || !ws)
        return -EINVAL;
    if (digest_len != 32U && digest_len != 48U && digest_len != 64U)
        return -EINVAL;
    if (r_len == 0U || r_len > c->coord_bytes || s_len == 0U || s_len > c->coord_bytes)
        return -EBADMSG;

    r = ws->ec_v_r;
    s = ws->ec_v_s;
    z = ws->ec_v_z;
    w_m = ws->ec_v_w;
    u1 = ws->ec_v_u1;
    u2 = ws->ec_v_u2;
    tmp1 = ws->ec_v_tmp1;
    tmp2 = ws->ec_v_tmp2;
    one = ws->ec_v_one;

    n = c->nlimbs;
    rc = omnisu_ec_load_and_validate_pubkey(curve, pub_uncomp, pub_len, &ws->ec_q, ws);
    if (rc != 0)
        return rc;

    omnisu_bn_from_be(r, n, r_be, r_len);
    omnisu_bn_from_be(s, n, s_be, s_len);
    if (omnisu_bn_ct_is_zero(r, n) || omnisu_bn_ct_gte(r, c->n, n))
        return -EBADMSG;
    if (omnisu_bn_ct_is_zero(s, n) || omnisu_bn_ct_gte(s, c->n, n))
        return -EBADMSG;

    /* FIPS 186-4 z derivation */
    memset(z_pad, 0, sizeof(z_pad));
    if (digest_len >= c->coord_bytes) {
        memcpy(z_pad, digest, c->coord_bytes);
    } else {
        memcpy(z_pad + (c->coord_bytes - digest_len), digest, digest_len);
    }
    omnisu_bn_from_be(z, n, z_pad, c->coord_bytes);
    /* Reduce z mod n in constant time (z < 2^bits < 2*n for both P-256 and P-384) */
    {
        __u32 borrow = omnisu_bn_sub_raw(ws->sub_tmp, z, c->n, n);
        omnisu_bn_ct_select(z, z, ws->sub_tmp, n, 0U - ((borrow ^ 1U) & 1U));
    }

    memset(one, 0, n * sizeof(__u32));
    one[0] = 1U;

    /* w = s^(-1) = s^(n-2) mod n via Montgomery arithmetic mod n */
    omnisu_bn_mont_mul(tmp1, s, c->n_r2, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);
    omnisu_ec_mont_pow(w_m, tmp1, c->n_m2, c->n, c->n_r1, n, c->n_n0inv, ws);

    /* u1 = z * w mod n, u2 = r * w mod n */
    omnisu_bn_mont_mul(tmp1, z, c->n_r2, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);
    omnisu_bn_mont_mul(tmp2, tmp1, w_m, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);
    omnisu_bn_mont_mul(u1, tmp2, one, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);

    omnisu_bn_mont_mul(tmp1, r, c->n_r2, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);
    omnisu_bn_mont_mul(tmp2, tmp1, w_m, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);
    omnisu_bn_mont_mul(u2, tmp2, one, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);

    /* G in Montgomery projective coordinates */
    memcpy(ws->ec_g.x, c->gx_mont, n * sizeof(__u32));
    memcpy(ws->ec_g.y, c->gy_mont, n * sizeof(__u32));
    memcpy(ws->ec_g.z, c->p_r1, n * sizeof(__u32));

    /* R = u1*G + u2*Q */
    omnisu_ec_scalar_mul(&ws->ec_p1, u1, &ws->ec_g, c, ws);
    omnisu_ec_scalar_mul(&ws->ec_p2, u2, &ws->ec_q, c, ws);
    omnisu_ec_rcb_add(&ws->ec_r, &ws->ec_p1, &ws->ec_p2, c, ws);

    if (omnisu_bn_ct_is_zero(ws->ec_r.z, n))
        return -EBADMSG; /* Point at infinity -> invalid signature */

    /* Affine x_R = X * Z^(-1) mod p */
    omnisu_ec_mont_pow(tmp1, ws->ec_r.z, c->p_m2, c->p, c->p_r1, n, c->p_n0inv, ws);
    omnisu_bn_mont_mul(tmp2, ws->ec_r.x, tmp1, c->p, n, c->p_n0inv, ws->mont_t, ws->sub_tmp);
    omnisu_bn_mont_mul(tmp1, tmp2, one, c->p, n, c->p_n0inv, ws->mont_t, ws->sub_tmp);

    /* Reduce rx mod n (p < 2*n for both P-256 and P-384) */
    {
        __u32 borrow = omnisu_bn_sub_raw(ws->sub_tmp, tmp1, c->n, n);
        omnisu_bn_ct_select(tmp1, tmp1, ws->sub_tmp, n, 0U - ((borrow ^ 1U) & 1U));
    }

    return omnisu_bn_ct_eq(tmp1, r, n) ? 0 : -EBADMSG;
}

/* ==================== Constant-Time RSA (2048..4096-bit) ==================== */

/* Compute m = sig^e mod N (all big-endian exact k = mod_len bytes, 256 <= k <= 512) */
static inline int omnisu_rsa_pub_modexp(const __u8 *mod_be, size_t mod_len,
                                       __u32 pub_exp,
                                       const __u8 *sig_be, size_t sig_len,
                                       __u8 *em_out,
                                       struct omnisu_crypto_ws *ws)
{
    size_t nlimbs;
    __u32 n0inv;
    size_t total_r2_bits, i;
    int top_bit;

    if (!mod_be || !sig_be || !em_out || !ws)
        return -EINVAL;
    if (mod_len < OMNISU_RSA_MIN_BYTES || mod_len > OMNISU_RSA_MAX_BYTES)
        return -EBADMSG;
    if (sig_len != mod_len)
        return -EBADMSG;
    /* Reject even modulus, leading zero byte, < 2048-bit modulus, or weak/even exponent */
    if (mod_be[0] == 0x00U || (mod_be[mod_len - 1U] & 1U) == 0U)
        return -EBADMSG;
    if (mod_len == OMNISU_RSA_MIN_BYTES && (mod_be[0] & 0x80U) == 0U)
        return -EBADMSG;
    if (pub_exp < 3U || (pub_exp & 1U) == 0U)
        return -EBADMSG;

    nlimbs = (mod_len + 3U) >> 2;
    if (nlimbs > OMNISU_RSA_MAX_LIMBS)
        return -EBADMSG;

    omnisu_bn_from_be(ws->rsa_mod, nlimbs, mod_be, mod_len);
    omnisu_bn_from_be(ws->rsa_base, nlimbs, sig_be, sig_len);

    /* Strict RFC 8017 s5.2.2 range check: 0 <= s < n */
    if (omnisu_bn_ct_gte(ws->rsa_base, ws->rsa_mod, nlimbs))
        return -EBADMSG;

    n0inv = omnisu_bn_mont_n0inv(ws->rsa_mod[0]);

    /* Compute R^2 mod N = 2^(64 * nlimbs) mod N via constant-time modular doubling */
    memset(ws->rsa_r2, 0, nlimbs * sizeof(__u32));
    ws->rsa_r2[0] = 1U;
    total_r2_bits = nlimbs * 64U;
    for (i = 0U; i < total_r2_bits; i++)
        omnisu_bn_add_mod(ws->rsa_r2, ws->rsa_r2, ws->rsa_r2, ws->rsa_mod, ws->sub_tmp, nlimbs);

    /* Convert sig -> Mont(sig) = sig * R mod N */
    omnisu_bn_mont_mul(ws->rsa_base, ws->rsa_base, ws->rsa_r2,
                      ws->rsa_mod, nlimbs, n0inv, ws->mont_t, ws->sub_tmp);

    /* Compute acc = R mod N = 1 * R^2 * R^(-1) mod N */
    memset(ws->rsa_tmp, 0, nlimbs * sizeof(__u32));
    ws->rsa_tmp[0] = 1U;
    omnisu_bn_mont_mul(ws->rsa_acc, ws->rsa_tmp, ws->rsa_r2,
                      ws->rsa_mod, nlimbs, n0inv, ws->mont_t, ws->sub_tmp);

    /* Public exponent binary square-and-multiply (MSB to LSB) */
    top_bit = 31;
    while (top_bit > 0 && ((pub_exp >> (unsigned)top_bit) & 1U) == 0U)
        top_bit--;
    for (; top_bit >= 0; top_bit--) {
        omnisu_bn_mont_mul(ws->rsa_acc, ws->rsa_acc, ws->rsa_acc,
                          ws->rsa_mod, nlimbs, n0inv, ws->mont_t, ws->sub_tmp);
        if (((pub_exp >> (unsigned)top_bit) & 1U) != 0U) {
            omnisu_bn_mont_mul(ws->rsa_acc, ws->rsa_acc, ws->rsa_base,
                              ws->rsa_mod, nlimbs, n0inv, ws->mont_t, ws->sub_tmp);
        }
    }

    /* Convert out of Montgomery domain: m = acc * 1 * R^(-1) mod N */
    memset(ws->rsa_tmp, 0, nlimbs * sizeof(__u32));
    ws->rsa_tmp[0] = 1U;
    omnisu_bn_mont_mul(ws->rsa_acc, ws->rsa_acc, ws->rsa_tmp,
                      ws->rsa_mod, nlimbs, n0inv, ws->mont_t, ws->sub_tmp);

    omnisu_bn_to_be(ws->rsa_acc, nlimbs, em_out, mod_len);
    return 0;
}

/* Constant-time Bleichenbacher-proof RSASSA-PKCS1-v1_5 Verify (RFC 8017 s8.2.2) */
static inline int omnisu_rsa_pkcs1v15_verify(const __u8 *mod_be, size_t mod_len,
                                            __u32 pub_exp,
                                            enum omnisu_cms_hash_alg hash_alg,
                                            const __u8 *digest, size_t digest_len,
                                            const __u8 *sig_be, size_t sig_len,
                                            struct omnisu_crypto_ws *ws)
{
    /* Canonical RFC 8017 s9.2 DigestInfo DER prefixes (with DER NULL 05 00) */
    static const __u8 di_sha256[19] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };
    static const __u8 di_sha384[19] = {
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30
    };
    static const __u8 di_sha512[19] = {
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40
    };
    const __u8 *prefix;
    size_t hlen = omnisu_hash_alg_len(hash_alg);
    size_t t_len, ps_len;
    int rc;

    if (!digest || !ws || hlen == 0U || digest_len != hlen)
        return -EINVAL;
    if (hash_alg == OMNISU_HASH_SHA256) prefix = di_sha256;
    else if (hash_alg == OMNISU_HASH_SHA384) prefix = di_sha384;
    else if (hash_alg == OMNISU_HASH_SHA512) prefix = di_sha512;
    else return -EINVAL;

    rc = omnisu_rsa_pub_modexp(mod_be, mod_len, pub_exp, sig_be, sig_len, ws->rsa_em, ws);
    if (rc != 0)
        return rc;

    t_len = 19U + hlen;
    if (mod_len < t_len + 11U)
        return -EBADMSG;
    ps_len = mod_len - t_len - 3U;

    /* Construct exact canonical EM = 0x00 || 0x01 || 0xFF*ps_len || 0x00 || DigestInfo */
    ws->rsa_expected[0] = 0x00U;
    ws->rsa_expected[1] = 0x01U;
    memset(ws->rsa_expected + 2U, 0xFF, ps_len);
    ws->rsa_expected[2U + ps_len] = 0x00U;
    memcpy(ws->rsa_expected + 3U + ps_len, prefix, 19U);
    memcpy(ws->rsa_expected + 3U + ps_len + 19U, digest, hlen);

    return omnisu_hap_ct_memeq(ws->rsa_em, ws->rsa_expected, mod_len) ? 0 : -EBADMSG;
}

/* MGF1 XOR mask application (RFC 8017 Appendix B.2.1) */
static inline int omnisu_rsa_mgf1_xor(enum omnisu_cms_hash_alg mgf_hash,
                                     const __u8 *seed, size_t seed_len,
                                     __u8 *dst, size_t dst_len)
{
    size_t hlen = omnisu_hash_alg_len(mgf_hash);
    __u32 counter = 0U;
    size_t off = 0U;

    if (hlen == 0U || !seed || !dst)
        return -EINVAL;

    while (off < dst_len) {
        struct omnisu_hap_hash_ctx hctx;
        __u8 ctr_be[4];
        __u8 blk[64];
        size_t take, i;

        if (omnisu_hap_hash_init(&hctx, mgf_hash) != 0)
            return -EINVAL;
        omnisu_hap_store_be32(ctr_be, counter);
        omnisu_hap_hash_update(&hctx, seed, seed_len);
        omnisu_hap_hash_update(&hctx, ctr_be, 4U);
        omnisu_hap_hash_final(&hctx, blk);

        take = (dst_len - off < hlen) ? (dst_len - off) : hlen;
        for (i = 0U; i < take; i++)
            dst[off + i] ^= blk[i];
        off += take;
        counter++;
    }
    return 0;
}

/* Constant-time RSASSA-PSS Verify (RFC 8017 s8.1.2 / s9.1.2, SHA-256/384/512 only) */
static inline int omnisu_rsa_pss_verify(const __u8 *mod_be, size_t mod_len,
                                       __u32 pub_exp,
                                       enum omnisu_cms_hash_alg hash_alg,
                                       enum omnisu_cms_hash_alg mgf_hash,
                                       size_t salt_len,
                                       const __u8 *digest, size_t digest_len,
                                       const __u8 *sig_be, size_t sig_len,
                                       struct omnisu_crypto_ws *ws)
{
    size_t hlen = omnisu_hash_alg_len(hash_alg);
    size_t mod_bits, em_bits, em_len, db_len, ps_len, i;
    __u8 top_mask;
    __u8 bad = 0U;
    __u8 h_prime[64];
    __u8 zeros8[8] = { 0 };
    struct omnisu_hap_hash_ctx hctx;
    int rc;

    if (!digest || !ws || hlen == 0U || digest_len != hlen ||
        omnisu_hash_alg_len(mgf_hash) == 0U)
        return -EINVAL;

    rc = omnisu_rsa_pub_modexp(mod_be, mod_len, pub_exp, sig_be, sig_len, ws->rsa_em, ws);
    if (rc != 0)
        return rc;

    /* Compute exact modulus bit length from non-zero mod_be[0] */
    {
        unsigned msb = 0U;
        __u8 b0 = mod_be[0];
        while (b0 != 0U) {
            msb++;
            b0 >>= 1;
        }
        mod_bits = (mod_len - 1U) * 8U + (size_t)msb;
    }
    if (mod_bits < 2048U)
        return -EBADMSG;
    em_bits = mod_bits - 1U;
    em_len = (em_bits + 7U) >> 3;
    if (em_len > mod_len || salt_len > em_len || (em_len - salt_len) < (hlen + 2U))
        return -EBADMSG;

    /* If em_len < mod_len, leading byte of EM must be 0x00 */
    {
        const __u8 *em = ws->rsa_em + (mod_len - em_len);
        if (em_len < mod_len && ws->rsa_em[0] != 0x00U)
            return -EBADMSG;
        if (em[em_len - 1U] != 0xBCU)
            return -EBADMSG;

        db_len = em_len - hlen - 1U;
        top_mask = (__u8)(0xFFU >> ((em_len * 8U) - em_bits));
        if ((em[0] & (__u8)(~top_mask)) != 0U)
            return -EBADMSG;

        memcpy(ws->rsa_db, em, db_len);
        if (omnisu_rsa_mgf1_xor(mgf_hash, em + db_len, hlen, ws->rsa_db, db_len) != 0)
            return -EBADMSG;
        ws->rsa_db[0] &= top_mask;

        ps_len = db_len - salt_len - 1U;
        for (i = 0U; i < ps_len; i++)
            bad |= ws->rsa_db[i];
        bad |= (__u8)(ws->rsa_db[ps_len] ^ 0x01U);

        if (omnisu_hap_hash_init(&hctx, hash_alg) != 0)
            return -EBADMSG;
        omnisu_hap_hash_update(&hctx, zeros8, 8U);
        omnisu_hap_hash_update(&hctx, digest, hlen);
        if (salt_len > 0U)
            omnisu_hap_hash_update(&hctx, ws->rsa_db + ps_len + 1U, salt_len);
        omnisu_hap_hash_final(&hctx, h_prime);

        if (!omnisu_hap_ct_memeq(h_prime, em + db_len, hlen))
            bad |= 1U;
    }

    return bad == 0U ? 0 : -EBADMSG;
}

#ifdef __cplusplus
}
#endif

#endif /* OMNISU_HAP_CRYPTO_H */

/* ==================== Test-Only Deterministic ECDSA Signer ==================== */
#if !defined(__KERNEL__) && defined(OMNISU_ENABLE_TEST_SIGNER) && !defined(OMNISU_HAP_CRYPTO_TEST_SIGNER_H)
#define OMNISU_HAP_CRYPTO_TEST_SIGNER_H
#ifdef __cplusplus
extern "C" {
#endif
static inline void omnisu_test_hmac_sha256(const __u8 *key, size_t klen,
                                          const __u8 *msg, size_t mlen,
                                          __u8 out[32])
{
    __u8 kpad[64], ipad[64], opad[64], inner[32];
    struct omnisu_hap_sha256_state ctx;
    size_t i;

    memset(kpad, 0, sizeof(kpad));
    if (klen > 64U)
        omnisu_hap_sha256(key, klen, kpad);
    else if (klen > 0U)
        memcpy(kpad, key, klen);
    for (i = 0U; i < 64U; i++) {
        ipad[i] = (__u8)(kpad[i] ^ 0x36U);
        opad[i] = (__u8)(kpad[i] ^ 0x5CU);
    }
    omnisu_hap_sha256_init(&ctx);
    omnisu_hap_sha256_update(&ctx, ipad, 64U);
    omnisu_hap_sha256_update(&ctx, msg, mlen);
    omnisu_hap_sha256_final(&ctx, inner);

    omnisu_hap_sha256_init(&ctx);
    omnisu_hap_sha256_update(&ctx, opad, 64U);
    omnisu_hap_sha256_update(&ctx, inner, 32U);
    omnisu_hap_sha256_final(&ctx, out);
}

static inline int omnisu_test_ec_derive_pubkey(enum omnisu_ec_curve curve,
                                              const __u8 *priv_be, size_t priv_len,
                                              __u8 *pub_uncomp_out)
{
    const struct omnisu_ec_curve_params *c = omnisu_ec_get_params(curve);
    struct omnisu_crypto_ws *ws;
    __u32 d[OMNISU_EC_MAX_LIMBS], one[OMNISU_EC_MAX_LIMBS];
    __u32 z_inv[OMNISU_EC_MAX_LIMBS], ax_m[OMNISU_EC_MAX_LIMBS], ay_m[OMNISU_EC_MAX_LIMBS];
    __u32 ax[OMNISU_EC_MAX_LIMBS], ay[OMNISU_EC_MAX_LIMBS];
    size_t n;

    if (!c || !priv_be || !pub_uncomp_out || priv_len != c->coord_bytes)
        return -EINVAL;
    n = c->nlimbs;
    omnisu_bn_from_be(d, n, priv_be, priv_len);
    if (omnisu_bn_ct_is_zero(d, n) || omnisu_bn_ct_gte(d, c->n, n))
        return -EINVAL;

    ws = omnisu_crypto_ws_alloc();
    if (!ws)
        return -ENOMEM;

    memcpy(ws->ec_g.x, c->gx_mont, n * sizeof(__u32));
    memcpy(ws->ec_g.y, c->gy_mont, n * sizeof(__u32));
    memcpy(ws->ec_g.z, c->p_r1, n * sizeof(__u32));
    omnisu_ec_scalar_mul(&ws->ec_q, d, &ws->ec_g, c, ws);
    if (omnisu_bn_ct_is_zero(ws->ec_q.z, n)) {
        omnisu_crypto_ws_free(ws);
        return -EINVAL;
    }

    memset(one, 0, sizeof(one));
    one[0] = 1U;
    omnisu_ec_mont_pow(z_inv, ws->ec_q.z, c->p_m2, c->p, c->p_r1, n, c->p_n0inv, ws);
    omnisu_bn_mont_mul(ax_m, ws->ec_q.x, z_inv, c->p, n, c->p_n0inv, ws->mont_t, ws->sub_tmp);
    omnisu_bn_mont_mul(ay_m, ws->ec_q.y, z_inv, c->p, n, c->p_n0inv, ws->mont_t, ws->sub_tmp);
    omnisu_bn_mont_mul(ax, ax_m, one, c->p, n, c->p_n0inv, ws->mont_t, ws->sub_tmp);
    omnisu_bn_mont_mul(ay, ay_m, one, c->p, n, c->p_n0inv, ws->mont_t, ws->sub_tmp);

    pub_uncomp_out[0] = 0x04U;
    omnisu_bn_to_be(ax, n, pub_uncomp_out + 1U, c->coord_bytes);
    omnisu_bn_to_be(ay, n, pub_uncomp_out + 1U + c->coord_bytes, c->coord_bytes);
    omnisu_crypto_ws_free(ws);
    return 0;
}

static inline size_t omnisu_test_der_encode_uint(const __u8 *be, size_t len, __u8 *out)
{
    size_t i = 0U, n, pos = 2U;
    bool need_zero;

    while (i + 1U < len && be[i] == 0U)
        i++;
    n = len - i;
    need_zero = (be[i] & 0x80U) != 0U;
    out[0] = 0x02U;
    out[1] = (__u8)(n + (need_zero ? 1U : 0U));
    if (need_zero)
        out[pos++] = 0x00U;
    memcpy(out + pos, be + i, n);
    return pos + n;
}

/* Deterministic ECDSA P-256 / P-384 signer for unit/red-team test fixtures */
static inline int omnisu_test_ecdsa_sign_der(enum omnisu_ec_curve curve,
                                            const __u8 *priv_be, size_t priv_len,
                                            const __u8 *digest, size_t digest_len,
                                            __u8 *sig_der_out, size_t *sig_len_out)
{
    const struct omnisu_ec_curve_params *c = omnisu_ec_get_params(curve);
    struct omnisu_crypto_ws *ws;
    __u32 d[OMNISU_EC_MAX_LIMBS], z[OMNISU_EC_MAX_LIMBS], k[OMNISU_EC_MAX_LIMBS];
    __u32 one[OMNISU_EC_MAX_LIMBS];
    __u8  z_pad[48], k_be[48], seed[144];
    __u8  V[32], K[32];
    size_t n;
    int attempt;

    if (!c || !priv_be || !digest || !sig_der_out || !sig_len_out ||
        priv_len != c->coord_bytes)
        return -EINVAL;

    n = c->nlimbs;
    omnisu_bn_from_be(d, n, priv_be, priv_len);
    if (omnisu_bn_ct_is_zero(d, n) || omnisu_bn_ct_gte(d, c->n, n))
        return -EINVAL;

    memset(z_pad, 0, sizeof(z_pad));
    if (digest_len >= c->coord_bytes)
        memcpy(z_pad, digest, c->coord_bytes);
    else
        memcpy(z_pad + (c->coord_bytes - digest_len), digest, digest_len);
    omnisu_bn_from_be(z, n, z_pad, c->coord_bytes);
    {
        __u32 b_tmp[OMNISU_EC_MAX_LIMBS];
        __u32 borrow = omnisu_bn_sub_raw(b_tmp, z, c->n, n);
        omnisu_bn_ct_select(z, z, b_tmp, n, 0U - ((borrow ^ 1U) & 1U));
    }

    ws = omnisu_crypto_ws_alloc();
    if (!ws)
        return -ENOMEM;

    memset(V, 0x01, sizeof(V));
    memset(K, 0x00, sizeof(K));
    memcpy(seed, V, 32U);
    seed[32] = 0x00U;
    memcpy(seed + 33U, priv_be, c->coord_bytes);
    memcpy(seed + 33U + c->coord_bytes, z_pad, c->coord_bytes);
    omnisu_test_hmac_sha256(K, 32U, seed, 33U + 2U * c->coord_bytes, K);
    omnisu_test_hmac_sha256(K, 32U, V, 32U, V);
    memcpy(seed, V, 32U);
    seed[32] = 0x01U;
    omnisu_test_hmac_sha256(K, 32U, seed, 33U + 2U * c->coord_bytes, K);
    omnisu_test_hmac_sha256(K, 32U, V, 32U, V);

    memset(one, 0, sizeof(one));
    one[0] = 1U;
    memcpy(ws->ec_g.x, c->gx_mont, n * sizeof(__u32));
    memcpy(ws->ec_g.y, c->gy_mont, n * sizeof(__u32));
    memcpy(ws->ec_g.z, c->p_r1, n * sizeof(__u32));

    for (attempt = 0; attempt < 64; attempt++) {
        omnisu_test_hmac_sha256(K, 32U, V, 32U, V);
        memcpy(k_be, V, 32U);
        if (c->coord_bytes == 48U) {
            omnisu_test_hmac_sha256(K, 32U, V, 32U, V);
            memcpy(k_be + 32U, V, 16U);
        }
        omnisu_bn_from_be(k, n, k_be, c->coord_bytes);
        if (!omnisu_bn_ct_is_zero(k, n) && !omnisu_bn_ct_gte(k, c->n, n)) {
            __u32 z_inv[OMNISU_EC_MAX_LIMBS], rx_m[OMNISU_EC_MAX_LIMBS], r[OMNISU_EC_MAX_LIMBS];
            __u32 k_m[OMNISU_EC_MAX_LIMBS], kinv_m[OMNISU_EC_MAX_LIMBS];
            __u32 r_m[OMNISU_EC_MAX_LIMBS], d_m[OMNISU_EC_MAX_LIMBS], rd_m[OMNISU_EC_MAX_LIMBS];
            __u32 z_m[OMNISU_EC_MAX_LIMBS], zrd_m[OMNISU_EC_MAX_LIMBS];
            __u32 s_m[OMNISU_EC_MAX_LIMBS], s[OMNISU_EC_MAX_LIMBS];

            omnisu_ec_scalar_mul(&ws->ec_r, k, &ws->ec_g, c, ws);
            if (!omnisu_bn_ct_is_zero(ws->ec_r.z, n)) {
                omnisu_ec_mont_pow(z_inv, ws->ec_r.z, c->p_m2, c->p, c->p_r1, n, c->p_n0inv, ws);
                omnisu_bn_mont_mul(rx_m, ws->ec_r.x, z_inv, c->p, n, c->p_n0inv, ws->mont_t, ws->sub_tmp);
                omnisu_bn_mont_mul(r, rx_m, one, c->p, n, c->p_n0inv, ws->mont_t, ws->sub_tmp);
                {
                    __u32 borrow = omnisu_bn_sub_raw(ws->sub_tmp, r, c->n, n);
                    omnisu_bn_ct_select(r, r, ws->sub_tmp, n, 0U - ((borrow ^ 1U) & 1U));
                }
                if (!omnisu_bn_ct_is_zero(r, n)) {
                    omnisu_bn_mont_mul(r_m, r, c->n_r2, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);
                    omnisu_bn_mont_mul(d_m, d, c->n_r2, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);
                    omnisu_bn_mont_mul(z_m, z, c->n_r2, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);
                    omnisu_bn_mont_mul(rd_m, r_m, d_m, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);
                    omnisu_bn_add_mod(zrd_m, z_m, rd_m, c->n, ws->sub_tmp, n);
                    omnisu_bn_mont_mul(k_m, k, c->n_r2, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);
                    omnisu_ec_mont_pow(kinv_m, k_m, c->n_m2, c->n, c->n_r1, n, c->n_n0inv, ws);
                    omnisu_bn_mont_mul(s_m, kinv_m, zrd_m, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);
                    omnisu_bn_mont_mul(s, s_m, one, c->n, n, c->n_n0inv, ws->mont_t, ws->sub_tmp);
                    if (!omnisu_bn_ct_is_zero(s, n)) {
                        __u8 r_be[48], s_be[48], r_der[52], s_der[52];
                        size_t rl, sl;

                        omnisu_bn_to_be(r, n, r_be, c->coord_bytes);
                        omnisu_bn_to_be(s, n, s_be, c->coord_bytes);
                        rl = omnisu_test_der_encode_uint(r_be, c->coord_bytes, r_der);
                        sl = omnisu_test_der_encode_uint(s_be, c->coord_bytes, s_der);
                        sig_der_out[0] = 0x30U;
                        sig_der_out[1] = (__u8)(rl + sl);
                        memcpy(sig_der_out + 2U, r_der, rl);
                        memcpy(sig_der_out + 2U + rl, s_der, sl);
                        *sig_len_out = 2U + rl + sl;
                        omnisu_crypto_ws_free(ws);
                        return 0;
                    }
                }
            }
        }
        {
            __u8 retry[33];
            memcpy(retry, V, 32U);
            retry[32] = 0x00U;
            omnisu_test_hmac_sha256(K, 32U, retry, 33U, K);
            omnisu_test_hmac_sha256(K, 32U, V, 32U, V);
        }
    }

    omnisu_crypto_ws_free(ws);
    return -EIO;
}
#ifdef __cplusplus
}
#endif
#endif /* !__KERNEL__ && OMNISU_ENABLE_TEST_SIGNER */

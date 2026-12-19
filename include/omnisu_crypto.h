/* SPDX-License-Identifier: Apache-2.0 */
/*
 * omnisu_crypto.h - Dependency-Free FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256
 * with Constant-Time Verification for Persisted OmniSU Config & Profile Integrity.
 */
#ifndef OMNISU_CRYPTO_H
#define OMNISU_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OMNISU_HMAC_KEY_BYTES 32U
#define OMNISU_HMAC_TAG_BYTES 32U

struct omnisu_sha256_ctx {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buf[64];
    size_t   buflen;
};

static inline uint32_t omnisu_rotr32(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32U - n));
}

static inline uint32_t omnisu_load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline void omnisu_store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFFU);
}

static inline void omnisu_sha256_transform(struct omnisu_sha256_ctx *ctx, const uint8_t *blk)
{
    static const uint32_t k[64] = {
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
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;

    for (size_t i = 0U; i < 16U; i++)
        w[i] = omnisu_load_be32(blk + i * 4U);
    for (size_t i = 16U; i < 64U; i++) {
        uint32_t s0 = omnisu_rotr32(w[i - 15U], 7U) ^ omnisu_rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
        uint32_t s1 = omnisu_rotr32(w[i - 2U], 17U) ^ omnisu_rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];

    for (size_t i = 0U; i < 64U; i++) {
        uint32_t S1 = omnisu_rotr32(e, 6U) ^ omnisu_rotr32(e, 11U) ^ omnisu_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = omnisu_rotr32(a, 2U) ^ omnisu_rotr32(a, 13U) ^ omnisu_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static inline void omnisu_sha256_init(struct omnisu_sha256_ctx *ctx)
{
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
    ctx->bitcount = 0ULL;
    ctx->buflen = 0U;
}

static inline void omnisu_sha256_update(struct omnisu_sha256_ctx *ctx, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    size_t i = 0U;

    if (!p || len == 0U)
        return;
    ctx->bitcount += (uint64_t)len * 8ULL;

    if (ctx->buflen > 0U) {
        size_t need = 64U - ctx->buflen;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buflen, p, take);
        ctx->buflen += take;
        i += take;
        if (ctx->buflen == 64U) {
            omnisu_sha256_transform(ctx, ctx->buf);
            ctx->buflen = 0U;
        }
    }
    while (i + 64U <= len) {
        omnisu_sha256_transform(ctx, p + i);
        i += 64U;
    }
    if (i < len) {
        size_t rem = len - i;
        memcpy(ctx->buf, p + i, rem);
        ctx->buflen = rem;
    }
}

static inline void omnisu_sha256_final(struct omnisu_sha256_ctx *ctx, uint8_t out[32])
{
    ctx->buf[ctx->buflen++] = 0x80U;
    if (ctx->buflen > 56U) {
        memset(ctx->buf + ctx->buflen, 0, 64U - ctx->buflen);
        omnisu_sha256_transform(ctx, ctx->buf);
        ctx->buflen = 0U;
    }
    memset(ctx->buf + ctx->buflen, 0, 56U - ctx->buflen);
    omnisu_store_be32(ctx->buf + 56U, (uint32_t)(ctx->bitcount >> 32));
    omnisu_store_be32(ctx->buf + 60U, (uint32_t)(ctx->bitcount & 0xFFFFFFFFULL));
    omnisu_sha256_transform(ctx, ctx->buf);
    for (size_t i = 0U; i < 8U; i++)
        omnisu_store_be32(out + i * 4U, ctx->state[i]);
}

static inline void omnisu_sha256(const void *data, size_t len, uint8_t out[32])
{
    struct omnisu_sha256_ctx ctx;
    omnisu_sha256_init(&ctx);
    omnisu_sha256_update(&ctx, data, len);
    omnisu_sha256_final(&ctx, out);
}

static inline void omnisu_memzero_explicit(void *buf, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)buf;

    if (!p)
        return;
    for (size_t i = 0U; i < len; i++)
        p[i] = 0U;
    __asm__ __volatile__("" : : "r"(p) : "memory");
}

static inline bool omnisu_ct_is_all_zero(const void *buf, size_t len)
{
    const volatile uint8_t *p = (const volatile uint8_t *)buf;
    uint8_t acc = 0U;

    if (!p)
        return false;
    for (size_t i = 0U; i < len; i++)
        acc |= p[i];
    return acc == 0U;
}

static inline void omnisu_hmac_sha256(const void *key, size_t key_len,
                                     const void *data, size_t data_len,
                                     uint8_t out[32])
{
    uint8_t kblock[64];
    uint8_t pad[64];
    uint8_t inner_hash[32];
    struct omnisu_sha256_ctx ctx;

    memset(kblock, 0, sizeof(kblock));
    if (key && key_len > 64U) {
        omnisu_sha256(key, key_len, kblock);
    } else if (key && key_len > 0U) {
        memcpy(kblock, key, key_len);
    }

    for (size_t i = 0U; i < 64U; i++)
        pad[i] = kblock[i] ^ 0x36U;
    omnisu_sha256_init(&ctx);
    omnisu_sha256_update(&ctx, pad, sizeof(pad));
    omnisu_sha256_update(&ctx, data, data_len);
    omnisu_sha256_final(&ctx, inner_hash);

    for (size_t i = 0U; i < 64U; i++)
        pad[i] = kblock[i] ^ 0x5CU;
    omnisu_sha256_init(&ctx);
    omnisu_sha256_update(&ctx, pad, sizeof(pad));
    omnisu_sha256_update(&ctx, inner_hash, sizeof(inner_hash));
    omnisu_sha256_final(&ctx, out);

    omnisu_memzero_explicit(kblock, sizeof(kblock));
    omnisu_memzero_explicit(pad, sizeof(pad));
    omnisu_memzero_explicit(inner_hash, sizeof(inner_hash));
    omnisu_memzero_explicit(&ctx, sizeof(ctx));
}

static inline bool omnisu_ct_memeq(const void *a, const void *b, size_t len)
{
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0U;

    for (size_t i = 0U; i < len; i++)
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    return diff == 0U;
}

#ifdef __cplusplus
}
#endif

#endif /* OMNISU_CRYPTO_H */

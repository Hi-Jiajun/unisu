/* SPDX-License-Identifier: Apache-2.0 */
/*
 * omnisu_test_hap_builder.h - Deterministic Pure-C Cryptographic X.509 Chain,
 * CMS SignedData (real ECDSA P-256 / P-384 signatures over canonical 0x31 SET
 * OF signedAttrs), and HarmonyOS HAP v2/v3 Merkle-Bound Test Fixture Builder.
 */
#ifndef OMNISU_TEST_HAP_BUILDER_H
#define OMNISU_TEST_HAP_BUILDER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef OMNISU_ENABLE_TEST_SIGNER
#define OMNISU_ENABLE_TEST_SIGNER 1
#endif
#include "omnisu_hap_crypto.h"
#include "omnisu_hap_cms.h"

struct test_der_buf {
    uint8_t *data;
    size_t   len;
    size_t   cap;
    bool     err;
};

static inline void tdb_init(struct test_der_buf *b, uint8_t *backing, size_t cap)
{
    b->data = backing;
    b->len = 0U;
    b->cap = cap;
    b->err = false;
}

static inline void tdb_put(struct test_der_buf *b, const void *src, size_t n)
{
    if (b->err || n > b->cap - b->len) {
        b->err = true;
        return;
    }
    if (n > 0U) {
        memcpy(b->data + b->len, src, n);
        b->len += n;
    }
}

static inline void tdb_put_u8(struct test_der_buf *b, uint8_t v)
{
    tdb_put(b, &v, 1U);
}

static inline void tdb_put_le16(struct test_der_buf *b, uint16_t v)
{
    uint8_t le[2] = { (uint8_t)(v & 0xFFU), (uint8_t)(v >> 8) };
    tdb_put(b, le, 2U);
}

static inline void tdb_put_le32(struct test_der_buf *b, uint32_t v)
{
    uint8_t le[4] = {
        (uint8_t)(v & 0xFFU), (uint8_t)((v >> 8) & 0xFFU),
        (uint8_t)((v >> 16) & 0xFFU), (uint8_t)(v >> 24)
    };
    tdb_put(b, le, 4U);
}

static inline void tdb_put_le64(struct test_der_buf *b, uint64_t v)
{
    tdb_put_le32(b, (uint32_t)(v & 0xFFFFFFFFULL));
    tdb_put_le32(b, (uint32_t)(v >> 32));
}

static inline void tdb_put_tlv(struct test_der_buf *b, uint8_t tag,
                               const void *val, size_t vlen)
{
    tdb_put_u8(b, tag);
    if (vlen < 0x80U) {
        tdb_put_u8(b, (uint8_t)vlen);
    } else if (vlen <= 0xFFU) {
        tdb_put_u8(b, 0x81U);
        tdb_put_u8(b, (uint8_t)vlen);
    } else if (vlen <= 0xFFFFU) {
        tdb_put_u8(b, 0x82U);
        tdb_put_u8(b, (uint8_t)(vlen >> 8));
        tdb_put_u8(b, (uint8_t)(vlen & 0xFFU));
    } else {
        b->err = true;
        return;
    }
    tdb_put(b, val, vlen);
}

/* Deterministic test-only scalar derivation (zero secret material, always 1 <= d < n) */
static inline size_t test_derive_ec_priv(enum omnisu_ec_curve curve, uint8_t tag_byte,
                                         uint8_t seed_byte, uint8_t out_priv[48])
{
    uint8_t inp[16];
    size_t klen = (curve == OMNISU_EC_P384) ? 48U : 32U;

    memcpy(inp, "OMNISU_S3_KEY", 12U);
    inp[12] = (uint8_t)curve;
    inp[13] = tag_byte;
    inp[14] = seed_byte;
    inp[15] = 0x5AU;
    if (curve == OMNISU_EC_P384)
        omnisu_hap_sha512_variant(inp, sizeof(inp), true, out_priv);
    else
        omnisu_hap_sha256(inp, sizeof(inp), out_priv);
    /* Clamp top byte strictly below curve order n's MSB */
    out_priv[0] &= 0x3FU;
    if (out_priv[klen - 1U] == 0U)
        out_priv[klen - 1U] = 1U;
    return klen;
}

/* Build a strict-DER X.509 v3 Name SEQUENCE { SET { SEQUENCE { CN OID, UTF8String } } } */
static inline size_t test_build_x509_name(const char *cn, uint8_t *out, size_t cap)
{
    static const uint8_t oid_cn[] = { 0x55, 0x04, 0x03 }; /* 2.5.4.3 commonName */
    uint8_t b1[128], b2[144], b3[160];
    struct test_der_buf a, rdn, name;

    tdb_init(&a, b1, sizeof(b1));
    tdb_put_tlv(&a, 0x06U, oid_cn, sizeof(oid_cn));
    tdb_put_tlv(&a, 0x0CU, cn, strlen(cn));

    tdb_init(&rdn, b2, sizeof(b2));
    tdb_put_tlv(&rdn, 0x30U, a.data, a.len);

    tdb_init(&name, b3, sizeof(b3));
    tdb_put_tlv(&name, 0x31U, rdn.data, rdn.len);

    {
        struct test_der_buf res;
        tdb_init(&res, out, cap);
        tdb_put_tlv(&res, 0x30U, name.data, name.len);
        return res.err ? 0U : res.len;
    }
}

/*
 * Build a cryptographically signed strict-DER X.509 v3 certificate with real
 * ECDSA P-256 / P-384 keys, BasicConstraints, KeyUsage, optional pathLen, and SKI.
 */
static inline size_t test_build_x509_cert_signed_validity(
    enum omnisu_ec_curve subj_curve,
    enum omnisu_ec_curve iss_curve,
    enum omnisu_cms_hash_alg sig_hash,
    uint8_t serial_byte,
    const char *issuer_cn,
    const char *subject_cn,
    uint8_t nb_tag, const char *nb_str,
    uint8_t na_tag, const char *na_str,
    bool is_ca,
    bool has_pathlen,
    uint32_t pathlen,
    bool include_ku,
    uint8_t ku_byte,
    uint8_t ku_unused_bits,
    const uint8_t *ski16,
    const uint8_t *subj_priv,
    const uint8_t *iss_priv,
    uint8_t *out, size_t cap)
{
    static const uint8_t oid_ecdsa_sha256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    static const uint8_t oid_ecdsa_sha384[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
    static const uint8_t oid_ec_pubkey[]    = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
    static const uint8_t oid_p256[]         = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
    static const uint8_t oid_p384[]         = { 0x2B, 0x81, 0x04, 0x00, 0x22 };
    static const uint8_t oid_ski[]          = { 0x55, 0x1D, 0x0E };
    static const uint8_t oid_ku[]           = { 0x55, 0x1D, 0x0F };
    static const uint8_t oid_bc[]           = { 0x55, 0x1D, 0x13 };
    uint8_t ver_int[8], ver_ctx[16], alg_b[32], spki_alg[48], spki_b[160];
    uint8_t iss_b[160], sub_b[160], tbs_b[1024], tbs_tlv[1056], cert_b[1280];
    uint8_t pub_uncomp[97], pubkey_bs[98];
    uint8_t tbs_digest[64], sig_der[128], sig_bs[130];
    size_t pub_len = (subj_curve == OMNISU_EC_P384) ? 97U : 65U;
    size_t subj_priv_len = (subj_curve == OMNISU_EC_P384) ? 48U : 32U;
    size_t iss_priv_len = (iss_curve == OMNISU_EC_P384) ? 48U : 32U;
    size_t iss_len, sub_len, alg_len, spki_len, sig_der_len = 0U;
    struct test_der_buf tmp, tbs, tbs_wrap, cert;

    if (omnisu_test_ec_derive_pubkey(subj_curve, subj_priv, subj_priv_len, pub_uncomp) != 0)
        return 0U;

    /* [0] EXPLICIT INTEGER 2 (X.509 v3) */
    {
        uint8_t v2 = 2U;
        struct test_der_buf vc;
        tdb_init(&tmp, ver_int, sizeof(ver_int));
        tdb_put_tlv(&tmp, 0x02U, &v2, 1U);
        tdb_init(&vc, ver_ctx, sizeof(ver_ctx));
        tdb_put_tlv(&vc, 0xA0U, tmp.data, tmp.len);
    }

    /* AlgorithmIdentifier */
    {
        uint8_t inner[24];
        struct test_der_buf ti, ta;
        tdb_init(&ti, inner, sizeof(inner));
        if (sig_hash == OMNISU_HASH_SHA384)
            tdb_put_tlv(&ti, 0x06U, oid_ecdsa_sha384, sizeof(oid_ecdsa_sha384));
        else
            tdb_put_tlv(&ti, 0x06U, oid_ecdsa_sha256, sizeof(oid_ecdsa_sha256));
        tdb_init(&ta, alg_b, sizeof(alg_b));
        tdb_put_tlv(&ta, 0x30U, ti.data, ti.len);
        alg_len = ta.len;
    }

    iss_len = test_build_x509_name(issuer_cn, iss_b, sizeof(iss_b));
    sub_len = test_build_x509_name(subject_cn, sub_b, sizeof(sub_b));
    if (iss_len == 0U || sub_len == 0U)
        return 0U;

    /* SubjectPublicKeyInfo */
    {
        struct test_der_buf pa, sp;
        uint8_t pa_raw[32], sp_raw[144];
        tdb_init(&pa, pa_raw, sizeof(pa_raw));
        tdb_put_tlv(&pa, 0x06U, oid_ec_pubkey, sizeof(oid_ec_pubkey));
        if (subj_curve == OMNISU_EC_P384)
            tdb_put_tlv(&pa, 0x06U, oid_p384, sizeof(oid_p384));
        else
            tdb_put_tlv(&pa, 0x06U, oid_p256, sizeof(oid_p256));
        tdb_init(&sp, spki_alg, sizeof(spki_alg));
        tdb_put_tlv(&sp, 0x30U, pa.data, pa.len);

        pubkey_bs[0] = 0x00U;
        memcpy(pubkey_bs + 1U, pub_uncomp, pub_len);

        tdb_init(&pa, sp_raw, sizeof(sp_raw));
        tdb_put(&pa, sp.data, sp.len);
        tdb_put_tlv(&pa, 0x03U, pubkey_bs, 1U + pub_len);

        tdb_init(&sp, spki_b, sizeof(spki_b));
        tdb_put_tlv(&sp, 0x30U, pa.data, pa.len);
        spki_len = sp.len;
    }

    /* Assemble tbsCertificate */
    tdb_init(&tbs, tbs_b, sizeof(tbs_b));
    tdb_put(&tbs, ver_ctx, 5U);
    {
        uint8_t ser[2] = { 0x20U, serial_byte };
        tdb_put_tlv(&tbs, 0x02U, ser, 2U);
    }
    tdb_put(&tbs, alg_b, alg_len);
    tdb_put(&tbs, iss_b, iss_len);
    {
        uint8_t v_inner[64];
        struct test_der_buf vi;
        const char *nb = nb_str ? nb_str : "260101000000Z";
        const char *na = na_str ? na_str : "360101000000Z";
        tdb_init(&vi, v_inner, sizeof(v_inner));
        tdb_put_tlv(&vi, nb_tag ? nb_tag : 0x17U, nb, strlen(nb));
        tdb_put_tlv(&vi, na_tag ? na_tag : 0x17U, na, strlen(na));
        tdb_put_tlv(&tbs, 0x30U, vi.data, vi.len);
    }
    tdb_put(&tbs, sub_b, sub_len);
    tdb_put(&tbs, spki_b, spki_len);

    /* Extensions [3] EXPLICIT SEQUENCE { BasicConstraints, optional KeyUsage, optional SKI } */
    {
        uint8_t exts_raw[256], exts_seq[280];
        struct test_der_buf exts, eseq;
        tdb_init(&exts, exts_raw, sizeof(exts_raw));

        /* BasicConstraints */
        {
            uint8_t bc_in[16], bc_seq[24], e_in[48];
            struct test_der_buf b1, b2, b3;
            uint8_t b_true = 0xFFU;
            tdb_init(&b1, bc_in, sizeof(bc_in));
            if (is_ca) {
                tdb_put_tlv(&b1, 0x01U, &b_true, 1U);
                if (has_pathlen) {
                    uint8_t pl = (uint8_t)(pathlen & 0x7FU);
                    tdb_put_tlv(&b1, 0x02U, &pl, 1U);
                }
            }
            tdb_init(&b2, bc_seq, sizeof(bc_seq));
            tdb_put_tlv(&b2, 0x30U, b1.data, b1.len);

            tdb_init(&b3, e_in, sizeof(e_in));
            tdb_put_tlv(&b3, 0x06U, oid_bc, sizeof(oid_bc));
            tdb_put_tlv(&b3, 0x01U, &b_true, 1U); /* critical = TRUE */
            tdb_put_tlv(&b3, 0x04U, b2.data, b2.len);
            tdb_put_tlv(&exts, 0x30U, b3.data, b3.len);
        }

        /* KeyUsage */
        if (include_ku) {
            uint8_t ku_bs[4], ku_tlv[8], e_in[32];
            struct test_der_buf b1, b2;
            uint8_t b_true = 0xFFU;
            ku_bs[0] = ku_unused_bits;
            ku_bs[1] = ku_byte;
            tdb_init(&b1, ku_tlv, sizeof(ku_tlv));
            tdb_put_tlv(&b1, 0x03U, ku_bs, 2U);
            tdb_init(&b2, e_in, sizeof(e_in));
            tdb_put_tlv(&b2, 0x06U, oid_ku, sizeof(oid_ku));
            tdb_put_tlv(&b2, 0x01U, &b_true, 1U);
            tdb_put_tlv(&b2, 0x04U, b1.data, b1.len);
            tdb_put_tlv(&exts, 0x30U, b2.data, b2.len);
        }

        /* Optional SKI */
        if (ski16) {
            uint8_t o1[24], o2[40];
            struct test_der_buf b1, b2;
            tdb_init(&b1, o1, sizeof(o1));
            tdb_put_tlv(&b1, 0x04U, ski16, 16U);
            tdb_init(&b2, o2, sizeof(o2));
            tdb_put_tlv(&b2, 0x06U, oid_ski, sizeof(oid_ski));
            tdb_put_tlv(&b2, 0x04U, b1.data, b1.len);
            tdb_put_tlv(&exts, 0x30U, b2.data, b2.len);
        }

        tdb_init(&eseq, exts_seq, sizeof(exts_seq));
        tdb_put_tlv(&eseq, 0x30U, exts.data, exts.len);
        tdb_put_tlv(&tbs, 0xA3U, eseq.data, eseq.len);
    }

    tdb_init(&tbs_wrap, tbs_tlv, sizeof(tbs_tlv));
    tdb_put_tlv(&tbs_wrap, 0x30U, tbs.data, tbs.len);
    if (tbs.err || tbs_wrap.err)
        return 0U;

    /* Sign tbs_tlv cryptographically with issuer private key */
    if (omnisu_hap_hash_oneshot(sig_hash, tbs_wrap.data, tbs_wrap.len, tbs_digest) != 0)
        return 0U;
    if (omnisu_test_ecdsa_sign_der(iss_curve, iss_priv, iss_priv_len,
                                  tbs_digest, omnisu_hash_alg_len(sig_hash),
                                  sig_der, &sig_der_len) != 0)
        return 0U;

    sig_bs[0] = 0x00U;
    memcpy(sig_bs + 1U, sig_der, sig_der_len);

    tdb_init(&cert, cert_b, sizeof(cert_b));
    tdb_put(&cert, tbs_wrap.data, tbs_wrap.len);
    tdb_put(&cert, alg_b, alg_len);
    tdb_put_tlv(&cert, 0x03U, sig_bs, 1U + sig_der_len);

    {
        struct test_der_buf final_b;
        tdb_init(&final_b, out, cap);
        tdb_put_tlv(&final_b, 0x30U, cert.data, cert.len);
        return final_b.err ? 0U : final_b.len;
    }
}

static inline size_t test_build_x509_cert_signed(enum omnisu_ec_curve subj_curve,
                                                 enum omnisu_ec_curve iss_curve,
                                                 enum omnisu_cms_hash_alg sig_hash,
                                                 uint8_t serial_byte,
                                                 const char *issuer_cn,
                                                 const char *subject_cn,
                                                 bool is_ca,
                                                 bool has_pathlen,
                                                 uint32_t pathlen,
                                                 bool include_ku,
                                                 uint8_t ku_byte,
                                                 uint8_t ku_unused_bits,
                                                 const uint8_t *ski16,
                                                 const uint8_t *subj_priv,
                                                 const uint8_t *iss_priv,
                                                 uint8_t *out, size_t cap)
{
    return test_build_x509_cert_signed_validity(subj_curve, iss_curve, sig_hash,
                                                serial_byte, issuer_cn, subject_cn,
                                                0x17U, "260101000000Z",
                                                0x17U, "360101000000Z",
                                                is_ca, has_pathlen, pathlen,
                                                include_ku, ku_byte, ku_unused_bits,
                                                ski16, subj_priv, iss_priv, out, cap);
}

/* Backward-compatible wrapper building a real P-256 signed leaf X.509 certificate */
static inline size_t test_build_x509_cert(uint8_t serial_byte, const char *issuer_cn,
                                          const char *subject_cn, const uint8_t *ski16,
                                          uint8_t *out, size_t cap)
{
    uint8_t leaf_priv[48], ca_priv[48];
    (void)test_derive_ec_priv(OMNISU_EC_P256, 0x11U, serial_byte, leaf_priv);
    (void)test_derive_ec_priv(OMNISU_EC_P256, 0x22U, serial_byte, ca_priv);
    return test_build_x509_cert_signed(OMNISU_EC_P256, OMNISU_EC_P256, OMNISU_HASH_SHA256,
                                       serial_byte, issuer_cn, subject_cn,
                                       false, false, 0U, true, 0x80U, 7U,
                                       ski16, leaf_priv, ca_priv, out, cap);
}

/* Compute exact HarmonyOS HAP v2/v3 1 MiB chunk Merkle ContentDigestBlock for standard test ZIP */
static inline size_t test_build_hap_merkle_econtent(uint32_t sb_version,
                                                    const uint8_t *profile_cms, size_t profile_len,
                                                    enum omnisu_cms_hash_alg hash_alg,
                                                    uint8_t out_ec[96])
{
    static const char fname[] = "module.json";
    static const char fdata[] = "{\"app\":\"omnisu\"}";
    uint8_t lfh_buf[128], cd_buf[128], mod_eocd[22];
    struct test_der_buf b_lfh, b_cd, b_eocd;
    struct omnisu_hap_hash_ctx outer;
    uint8_t top_hdr[5], root_dig[64];
    uint32_t sign_alg = (hash_alg == OMNISU_HASH_SHA384) ? 0x0202U : 0x0201U;
    uint32_t dlen = (uint32_t)omnisu_hash_alg_len(hash_alg);
    uint32_t total_chunks;

    tdb_init(&b_lfh, lfh_buf, sizeof(lfh_buf));
    tdb_put_le32(&b_lfh, 0x04034B50U);
    tdb_put_le16(&b_lfh, 20U);
    tdb_put_le16(&b_lfh, 0U);
    tdb_put_le16(&b_lfh, 0U);
    tdb_put_le16(&b_lfh, 0U);
    tdb_put_le16(&b_lfh, 0U);
    tdb_put_le32(&b_lfh, 0x12345678U);
    tdb_put_le32(&b_lfh, (uint32_t)(sizeof(fdata) - 1U));
    tdb_put_le32(&b_lfh, (uint32_t)(sizeof(fdata) - 1U));
    tdb_put_le16(&b_lfh, (uint16_t)(sizeof(fname) - 1U));
    tdb_put_le16(&b_lfh, 0U);
    tdb_put(&b_lfh, fname, sizeof(fname) - 1U);
    tdb_put(&b_lfh, fdata, sizeof(fdata) - 1U);

    tdb_init(&b_cd, cd_buf, sizeof(cd_buf));
    tdb_put_le32(&b_cd, 0x02014B50U);
    tdb_put_le16(&b_cd, 20U);
    tdb_put_le16(&b_cd, 20U);
    tdb_put_le16(&b_cd, 0U);
    tdb_put_le16(&b_cd, 0U);
    tdb_put_le16(&b_cd, 0U);
    tdb_put_le16(&b_cd, 0U);
    tdb_put_le32(&b_cd, 0x12345678U);
    tdb_put_le32(&b_cd, (uint32_t)(sizeof(fdata) - 1U));
    tdb_put_le32(&b_cd, (uint32_t)(sizeof(fdata) - 1U));
    tdb_put_le16(&b_cd, (uint16_t)(sizeof(fname) - 1U));
    tdb_put_le16(&b_cd, 0U);
    tdb_put_le16(&b_cd, 0U);
    tdb_put_le16(&b_cd, 0U);
    tdb_put_le16(&b_cd, 0U);
    tdb_put_le32(&b_cd, 0U);
    tdb_put_le32(&b_cd, 0U);
    tdb_put(&b_cd, fname, sizeof(fname) - 1U);

    tdb_init(&b_eocd, mod_eocd, sizeof(mod_eocd));
    tdb_put_le32(&b_eocd, 0x06054B50U);
    tdb_put_le16(&b_eocd, 0U);
    tdb_put_le16(&b_eocd, 0U);
    tdb_put_le16(&b_eocd, 1U);
    tdb_put_le16(&b_eocd, 1U);
    tdb_put_le32(&b_eocd, (uint32_t)b_cd.len);
    tdb_put_le32(&b_eocd, (uint32_t)b_lfh.len); /* cd_off patched to sb_start = lfh_len */
    tdb_put_le16(&b_eocd, 0U);

    total_chunks = omnisu_hap_count_chunks(b_lfh.len) +
                   omnisu_hap_count_chunks(b_cd.len) +
                   omnisu_hap_count_chunks(sizeof(mod_eocd));
    top_hdr[0] = 0x5AU;
    omnisu_hap_store_le32(top_hdr + 1U, total_chunks);
    if (omnisu_hap_hash_init(&outer, hash_alg) != 0)
        return 0U;
    omnisu_hap_hash_update(&outer, top_hdr, 5U);
    if (omnisu_hap_merkle_feed_segment(&outer, hash_alg, b_lfh.data, b_lfh.len) != 0 ||
        omnisu_hap_merkle_feed_segment(&outer, hash_alg, b_cd.data, b_cd.len) != 0 ||
        omnisu_hap_merkle_feed_segment(&outer, hash_alg, mod_eocd, sizeof(mod_eocd)) != 0)
        return 0U;
    if (profile_cms && profile_len > 0U)
        omnisu_hap_hash_update(&outer, profile_cms, profile_len);
    omnisu_hap_hash_final(&outer, root_dig);

    omnisu_hap_store_le32(out_ec + 0U, sb_version);
    omnisu_hap_store_le32(out_ec + 4U, 1U);
    omnisu_hap_store_le32(out_ec + 8U, 8U + dlen);
    omnisu_hap_store_le32(out_ec + 12U, sign_alg);
    omnisu_hap_store_le32(out_ec + 16U, dlen);
    memcpy(out_ec + 20U, root_dig, dlen);
    return 20U + (size_t)dlen;
}

/*
 * Build a cryptographically signed strict-DER CMS SignedData block with:
 *   - Real ECDSA P-256 or P-384 leaf + CA certificate chain (or self-signed leaf for red-team)
 *   - Real eContent + canonical 0x31 SET OF signedAttrs ECDSA signature
 *   - Optional trust anchor DER output
 */
static inline size_t test_build_cms_signed_data_ex(enum omnisu_ec_curve curve,
                                                   enum omnisu_cms_hash_alg hash_alg,
                                                   uint8_t leaf_serial,
                                                   bool include_ca_cert,
                                                   bool self_signed_leaf,
                                                   bool duplicate_signer,
                                                   bool weak_sha1_oid,
                                                   bool use_ski_v3,
                                                   const uint8_t *custom_econtent,
                                                   size_t custom_econtent_len,
                                                   uint8_t *out, size_t cap,
                                                   uint8_t out_leaf_sha256[32],
                                                   uint8_t *out_ca_der,
                                                   size_t *out_ca_len)
{
    static const uint8_t oid_signed_data[]  = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02 };
    static const uint8_t oid_id_data[]      = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01 };
    static const uint8_t oid_sha256[]       = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
    static const uint8_t oid_sha384[]       = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
    static const uint8_t oid_sha1[]         = { 0x2B, 0x0E, 0x03, 0x02, 0x1A };
    static const uint8_t oid_ecdsa_sha256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    static const uint8_t oid_ecdsa_sha384[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
    static const uint8_t oid_attr_ct[]      = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03 };
    static const uint8_t oid_attr_md[]      = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04 };
    uint8_t ski[16];
    uint8_t leaf_priv[48], ca_priv[48];
    uint8_t leaf_cert[1280], ca_cert[1280];
    size_t leaf_len, ca_len = 0U, priv_len;
    uint8_t default_ec[96];
    const uint8_t *ec_ptr;
    size_t ec_len;
    uint8_t ec_digest[64];
    size_t hlen = omnisu_hash_alg_len(hash_alg);
    uint8_t dig_alg[32], sig_alg[32];
    size_t dig_alg_len, sig_alg_len;
    uint8_t si_b[640], sd_b[3800], ci_b[4096];
    struct test_der_buf b, sd, ci;

    for (size_t i = 0U; i < sizeof(ski); i++)
        ski[i] = (uint8_t)(0xA0U + i + leaf_serial);

    priv_len = test_derive_ec_priv(curve, 0x11U, leaf_serial, leaf_priv);
    (void)test_derive_ec_priv(curve, 0x22U, leaf_serial, ca_priv);

    if (self_signed_leaf) {
        leaf_len = test_build_x509_cert_signed(curve, curve, hash_alg, leaf_serial,
                                               "OmniSU-Forged-Self", "OmniSU-Forged-Self",
                                               false, false, 0U, true, 0x80U, 7U,
                                               use_ski_v3 ? ski : NULL,
                                               leaf_priv, leaf_priv,
                                               leaf_cert, sizeof(leaf_cert));
    } else {
        leaf_len = test_build_x509_cert_signed(curve, curve, hash_alg, leaf_serial,
                                               "OmniSU-Root-CA", "OmniSU-Manager-App",
                                               false, false, 0U, true, 0x80U, 7U,
                                               use_ski_v3 ? ski : NULL,
                                               leaf_priv, ca_priv,
                                               leaf_cert, sizeof(leaf_cert));
    }
    if (leaf_len == 0U)
        return 0U;
    if (out_leaf_sha256)
        omnisu_hap_sha256(leaf_cert, leaf_len, out_leaf_sha256);

    if (include_ca_cert || out_ca_der) {
        ca_len = test_build_x509_cert_signed(curve, curve, hash_alg, (uint8_t)(leaf_serial + 10U),
                                             "OmniSU-Root-CA", "OmniSU-Root-CA",
                                             true, true, 1U, true, 0x06U, 1U,
                                             NULL, ca_priv, ca_priv,
                                             ca_cert, sizeof(ca_cert));
        if (ca_len == 0U)
            return 0U;
        if (out_ca_der && out_ca_len) {
            memcpy(out_ca_der, ca_cert, ca_len);
            *out_ca_len = ca_len;
        }
    }

    if (custom_econtent && custom_econtent_len > 0U) {
        ec_ptr = custom_econtent;
        ec_len = custom_econtent_len;
    } else {
        ec_len = test_build_hap_merkle_econtent(3U, NULL, 0U, hash_alg, default_ec);
        if (ec_len == 0U)
            return 0U;
        ec_ptr = default_ec;
    }
    if (omnisu_hap_hash_oneshot(hash_alg, ec_ptr, ec_len, ec_digest) != 0)
        return 0U;

    /* digestAlgorithm AlgorithmIdentifier */
    {
        uint8_t tmp[24];
        struct test_der_buf t;
        tdb_init(&t, tmp, sizeof(tmp));
        if (weak_sha1_oid)
            tdb_put_tlv(&t, 0x06U, oid_sha1, sizeof(oid_sha1));
        else if (hash_alg == OMNISU_HASH_SHA384)
            tdb_put_tlv(&t, 0x06U, oid_sha384, sizeof(oid_sha384));
        else
            tdb_put_tlv(&t, 0x06U, oid_sha256, sizeof(oid_sha256));
        tdb_init(&b, dig_alg, sizeof(dig_alg));
        tdb_put_tlv(&b, 0x30U, t.data, t.len);
        dig_alg_len = b.len;
    }

    /* signatureAlgorithm AlgorithmIdentifier */
    {
        uint8_t tmp[24];
        struct test_der_buf t;
        tdb_init(&t, tmp, sizeof(tmp));
        if (hash_alg == OMNISU_HASH_SHA384)
            tdb_put_tlv(&t, 0x06U, oid_ecdsa_sha384, sizeof(oid_ecdsa_sha384));
        else
            tdb_put_tlv(&t, 0x06U, oid_ecdsa_sha256, sizeof(oid_ecdsa_sha256));
        tdb_init(&b, sig_alg, sizeof(sig_alg));
        tdb_put_tlv(&b, 0x30U, t.data, t.len);
        sig_alg_len = b.len;
    }

    /* SignerInfo with REAL ECDSA signature over canonical DER EXPLICIT SET OF (0x31) */
    {
        uint8_t si_inner[576], sid_b[200], sa_b[200], sa_set[216], sa_dig[64], sig_der[128];
        struct test_der_buf si, sb, sa, sa_explicit;
        size_t sig_der_len = 0U;
        uint8_t ver = use_ski_v3 ? 3U : 1U;

        tdb_init(&si, si_inner, sizeof(si_inner));
        tdb_put_tlv(&si, 0x02U, &ver, 1U);

        if (use_ski_v3) {
            tdb_put_tlv(&si, 0x80U, ski, sizeof(ski));
        } else {
            uint8_t iss[160];
            size_t il = test_build_x509_name(self_signed_leaf ? "OmniSU-Forged-Self" : "OmniSU-Root-CA",
                                             iss, sizeof(iss));
            uint8_t ser[2] = { 0x20U, leaf_serial };
            tdb_init(&sb, sid_b, sizeof(sid_b));
            tdb_put(&sb, iss, il);
            tdb_put_tlv(&sb, 0x02U, ser, 2U);
            tdb_put_tlv(&si, 0x30U, sb.data, sb.len);
        }

        tdb_put(&si, dig_alg, dig_alg_len);

        /* signedAttrs [0] IMPLICIT -> canonical 0x31 EXPLICIT SET for signing */
        {
            uint8_t a1_v[24], a1_s[32], a1_i[48], a2_v[72], a2_s[80], a2_i[96];
            struct test_der_buf t1, t2, t3;

            tdb_init(&t1, a1_v, sizeof(a1_v));
            tdb_put_tlv(&t1, 0x06U, oid_id_data, sizeof(oid_id_data));
            tdb_init(&t2, a1_s, sizeof(a1_s));
            tdb_put_tlv(&t2, 0x31U, t1.data, t1.len);
            tdb_init(&t3, a1_i, sizeof(a1_i));
            tdb_put_tlv(&t3, 0x06U, oid_attr_ct, sizeof(oid_attr_ct));
            tdb_put(&t3, t2.data, t2.len);

            tdb_init(&sa, sa_b, sizeof(sa_b));
            tdb_put_tlv(&sa, 0x30U, t3.data, t3.len);

            tdb_init(&t1, a2_v, sizeof(a2_v));
            tdb_put_tlv(&t1, 0x04U, ec_digest, hlen);
            tdb_init(&t2, a2_s, sizeof(a2_s));
            tdb_put_tlv(&t2, 0x31U, t1.data, t1.len);
            tdb_init(&t3, a2_i, sizeof(a2_i));
            tdb_put_tlv(&t3, 0x06U, oid_attr_md, sizeof(oid_attr_md));
            tdb_put(&t3, t2.data, t2.len);
            tdb_put_tlv(&sa, 0x30U, t3.data, t3.len);

            tdb_put_tlv(&si, 0xA0U, sa.data, sa.len);

            /* RFC 5652 s5.4: Sign EXPLICIT 0x31 SET OF signedAttrs */
            tdb_init(&sa_explicit, sa_set, sizeof(sa_set));
            tdb_put_tlv(&sa_explicit, 0x31U, sa.data, sa.len);
            if (omnisu_hap_hash_oneshot(hash_alg, sa_explicit.data, sa_explicit.len, sa_dig) != 0)
                return 0U;
            if (omnisu_test_ecdsa_sign_der(curve, leaf_priv, priv_len, sa_dig, hlen,
                                          sig_der, &sig_der_len) != 0)
                return 0U;
        }

        tdb_put(&si, sig_alg, sig_alg_len);
        tdb_put_tlv(&si, 0x04U, sig_der, sig_der_len);

        tdb_init(&b, si_b, sizeof(si_b));
        tdb_put_tlv(&b, 0x30U, si.data, si.len);
    }

    /* SignedData */
    tdb_init(&sd, sd_b, sizeof(sd_b));
    {
        uint8_t v = use_ski_v3 ? 3U : 1U;
        tdb_put_tlv(&sd, 0x02U, &v, 1U);
    }
    tdb_put_tlv(&sd, 0x31U, dig_alg, dig_alg_len);

    /* encapContentInfo */
    {
        uint8_t eo[112], ex[120], ec_in[144];
        struct test_der_buf t1, t2, t3;
        tdb_init(&t1, eo, sizeof(eo));
        tdb_put_tlv(&t1, 0x04U, ec_ptr, ec_len);
        tdb_init(&t2, ex, sizeof(ex));
        tdb_put_tlv(&t2, 0xA0U, t1.data, t1.len);
        tdb_init(&t3, ec_in, sizeof(ec_in));
        tdb_put_tlv(&t3, 0x06U, oid_id_data, sizeof(oid_id_data));
        tdb_put(&t3, t2.data, t2.len);
        tdb_put_tlv(&sd, 0x30U, t3.data, t3.len);
    }

    /* [0] IMPLICIT certificates */
    {
        uint8_t cset[2600];
        struct test_der_buf cs;
        tdb_init(&cs, cset, sizeof(cset));
        tdb_put(&cs, leaf_cert, leaf_len);
        if (include_ca_cert)
            tdb_put(&cs, ca_cert, ca_len);
        tdb_put_tlv(&sd, 0xA0U, cs.data, cs.len);
    }

    /* signerInfos SET */
    {
        uint8_t sset[1400];
        struct test_der_buf ss;
        tdb_init(&ss, sset, sizeof(sset));
        tdb_put(&ss, b.data, b.len);
        if (duplicate_signer)
            tdb_put(&ss, b.data, b.len);
        tdb_put_tlv(&sd, 0x31U, ss.data, ss.len);
    }

    /* ContentInfo */
    {
        uint8_t sd_seq[3900], ci_ctx[4000];
        struct test_der_buf t1, t2;
        tdb_init(&t1, sd_seq, sizeof(sd_seq));
        tdb_put_tlv(&t1, 0x30U, sd.data, sd.len);
        tdb_init(&t2, ci_ctx, sizeof(ci_ctx));
        tdb_put_tlv(&t2, 0xA0U, t1.data, t1.len);

        tdb_init(&ci, ci_b, sizeof(ci_b));
        tdb_put_tlv(&ci, 0x06U, oid_signed_data, sizeof(oid_signed_data));
        tdb_put(&ci, t2.data, t2.len);
    }

    {
        struct test_der_buf fin;
        tdb_init(&fin, out, cap);
        tdb_put_tlv(&fin, 0x30U, ci.data, ci.len);
        return fin.err ? 0U : fin.len;
    }
}

static inline size_t test_build_cms_signed_data(uint8_t leaf_serial,
                                                bool include_ca_cert,
                                                bool duplicate_signer,
                                                bool weak_sha1_oid,
                                                bool use_ski_v3,
                                                uint8_t *out, size_t cap,
                                                uint8_t out_leaf_sha256[32])
{
    return test_build_cms_signed_data_ex(OMNISU_EC_P256, OMNISU_HASH_SHA256, leaf_serial,
                                         include_ca_cert, false, duplicate_signer,
                                         weak_sha1_oid, use_ski_v3, NULL, 0U,
                                         out, cap, out_leaf_sha256, NULL, NULL);
}

/* Build a compact HarmonyOS HAP v2 or v3 container wrapping AppSig CMS (+ optional Profile CMS) */
static inline size_t test_build_hap_container(uint32_t sb_version,
                                              const uint8_t *appsig_cms, size_t appsig_len,
                                              const uint8_t *profile_cms, size_t profile_len,
                                              uint8_t *out, size_t cap)
{
    static const char fname[] = "module.json";
    static const char fdata[] = "{\"app\":\"omnisu\"}";
    static const char magic_v3[17] = "<hap sign block>";
    static const char magic_v2[17] = "HAP Sig Block 42";
    struct test_der_buf b;
    uint32_t blk_cnt = profile_cms ? 2U : 1U;
    uint32_t tbl_len = blk_cnt * 12U;
    uint64_t sb_size = (uint64_t)tbl_len + (uint64_t)appsig_len + (uint64_t)profile_len + 32ULL;
    size_t cd_off, cd_size;

    tdb_init(&b, out, cap);

    /* 1. ZIP Local File Header ("PK\x03\x04", 30B + fname + fdata) */
    tdb_put_le32(&b, 0x04034B50U);
    tdb_put_le16(&b, 20U);
    tdb_put_le16(&b, 0U);
    tdb_put_le16(&b, 0U);
    tdb_put_le16(&b, 0U);
    tdb_put_le16(&b, 0U);
    tdb_put_le32(&b, 0x12345678U);
    tdb_put_le32(&b, (uint32_t)(sizeof(fdata) - 1U));
    tdb_put_le32(&b, (uint32_t)(sizeof(fdata) - 1U));
    tdb_put_le16(&b, (uint16_t)(sizeof(fname) - 1U));
    tdb_put_le16(&b, 0U);
    tdb_put(&b, fname, sizeof(fname) - 1U);
    tdb_put(&b, fdata, sizeof(fdata) - 1U);

    /* 2. HAP Signing Block v2/v3: descriptors -> payloads -> 32B footer header */
    if (profile_cms) {
        tdb_put_le32(&b, OMNISU_HAP_SUBBLOCK_PROFILE);
        tdb_put_le32(&b, (uint32_t)profile_len);
        tdb_put_le32(&b, tbl_len);
        tdb_put_le32(&b, OMNISU_HAP_SUBBLOCK_APP_SIG);
        tdb_put_le32(&b, (uint32_t)appsig_len);
        tdb_put_le32(&b, tbl_len + (uint32_t)profile_len);
        tdb_put(&b, profile_cms, profile_len);
        tdb_put(&b, appsig_cms, appsig_len);
    } else {
        tdb_put_le32(&b, OMNISU_HAP_SUBBLOCK_APP_SIG);
        tdb_put_le32(&b, (uint32_t)appsig_len);
        tdb_put_le32(&b, tbl_len);
        tdb_put(&b, appsig_cms, appsig_len);
    }
    tdb_put_le32(&b, blk_cnt);
    tdb_put_le64(&b, sb_size);
    tdb_put(&b, (sb_version == 2U) ? magic_v2 : magic_v3, 16U);
    tdb_put_le32(&b, sb_version);

    /* 3. ZIP Central Directory ("PK\x01\x02", 46B + fname) */
    cd_off = b.len;
    tdb_put_le32(&b, 0x02014B50U);
    tdb_put_le16(&b, 20U);
    tdb_put_le16(&b, 20U);
    tdb_put_le16(&b, 0U);
    tdb_put_le16(&b, 0U);
    tdb_put_le16(&b, 0U);
    tdb_put_le16(&b, 0U);
    tdb_put_le32(&b, 0x12345678U);
    tdb_put_le32(&b, (uint32_t)(sizeof(fdata) - 1U));
    tdb_put_le32(&b, (uint32_t)(sizeof(fdata) - 1U));
    tdb_put_le16(&b, (uint16_t)(sizeof(fname) - 1U));
    tdb_put_le16(&b, 0U);
    tdb_put_le16(&b, 0U);
    tdb_put_le16(&b, 0U);
    tdb_put_le16(&b, 0U);
    tdb_put_le32(&b, 0U);
    tdb_put_le32(&b, 0U);
    tdb_put(&b, fname, sizeof(fname) - 1U);
    cd_size = b.len - cd_off;

    /* 4. ZIP EOCD ("PK\x05\x06", 22B, comment_len=0) */
    tdb_put_le32(&b, 0x06054B50U);
    tdb_put_le16(&b, 0U);
    tdb_put_le16(&b, 0U);
    tdb_put_le16(&b, 1U);
    tdb_put_le16(&b, 1U);
    tdb_put_le32(&b, (uint32_t)cd_size);
    tdb_put_le32(&b, (uint32_t)cd_off);
    tdb_put_le16(&b, 0U);

    return b.err ? 0U : b.len;
}

/* End-to-end cryptographically signed & Merkle-bound HAP v2/v3 container builder */
static inline size_t test_build_signed_hap_container(uint32_t sb_version,
                                                     enum omnisu_ec_curve curve,
                                                     enum omnisu_cms_hash_alg hash_alg,
                                                     uint8_t leaf_serial,
                                                     bool include_profile,
                                                     uint8_t *out, size_t cap,
                                                     uint8_t out_leaf_sha256[32],
                                                     uint8_t *out_ca_der,
                                                     size_t *out_ca_len)
{
    uint8_t prof_cms[4096], app_cms[4096], ec_buf[96];
    size_t prof_len = 0U, app_len, ec_len;

    if (include_profile) {
        static const uint8_t prof_json[] = "{\"version-name\":\"1.0.0\",\"bundle-name\":\"org.omnisu.manager\"}";
        prof_len = test_build_cms_signed_data_ex(curve, hash_alg, (uint8_t)(leaf_serial + 0x20U),
                                                 true, false, false, false, false,
                                                 prof_json, sizeof(prof_json) - 1U,
                                                 prof_cms, sizeof(prof_cms),
                                                 NULL, NULL, NULL);
        if (prof_len == 0U)
            return 0U;
    }

    ec_len = test_build_hap_merkle_econtent(sb_version,
                                            include_profile ? prof_cms : NULL, prof_len,
                                            hash_alg, ec_buf);
    if (ec_len == 0U)
        return 0U;

    app_len = test_build_cms_signed_data_ex(curve, hash_alg, leaf_serial,
                                            true, false, false, false, false,
                                            ec_buf, ec_len,
                                            app_cms, sizeof(app_cms),
                                            out_leaf_sha256, out_ca_der, out_ca_len);
    if (app_len == 0U)
        return 0U;

    return test_build_hap_container(sb_version, app_cms, app_len,
                                    include_profile ? prof_cms : NULL, prof_len,
                                    out, cap);
}

#endif /* OMNISU_TEST_HAP_BUILDER_H */

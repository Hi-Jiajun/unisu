/* SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0 */
/*
 * omnisu_hap_cms.h - Dependency-Free, Kernel & Userspace Shared Anti-Stuffing
 * HarmonyOS .hap Signing Block (v2/v3), Strict DER CMS/PKCS#7, Complete
 * Asymmetric Public-Key (ECDSA P-256/P-384 & RSA PKCS#1v1.5/PSS), X.509 Chain,
 * and Streaming 1 MiB Chunk Merkle Verifier.
 *
 * Security invariants enforced fail-closed:
 *   1. Zero external dependencies (pure C99/C11, heap work struct for low stack
 *      in Linux 6.18 kmod well below 1,536 B).
 *   2. Strict X.690 DER only: rejects BER indefinite lengths (0x80), non-minimal
 *      long-form lengths, leading-zero length octets, >4-octet lengths, integer
 *      overflows, overlong/high-tag numbers, non-minimal DER integers/OIDs, and
 *      recursively validates all nested constructed DER containers (depth<=16).
 *   3. Anti-stuffing at every layer:
 *      - Walks every ZIP Central Directory entry and Local File Header, enforcing
 *        exact zero-gap sequential LFH coverage from offset 0 to sb_start, exact
 *        LFH/CD filename parity, zero CD trailing slack, and comment_len == 0.
 *      - Rejects HAP Signing Block v2/v3 magic/version mismatch, unknown subblock
 *        types outside {0x20000000..0x20000003}, duplicate subblock types,
 *        overlapping subblocks, and any slack bytes inside the signing block.
 *      - Rejects leading/trailing garbage at every ASN.1 nesting boundary.
 *      - Enforces X.509 outer/inner signatureAlgorithm equality, canonical DER
 *        version/time/BasicConstraints/KeyUsage encoding, and rejects duplicate
 *        SKI/BasicConstraints/KeyUsage extensions.
 *      - Rejects multi-SignerInfo smuggling (strictly signer_count == 1),
 *        duplicate digestAlgorithms, and stuffed digest AlgorithmIdentifier params.
 *      - Uniquely binds SignerInfo.sid to exactly 1 leaf certificate.
 *   4. S3-A Complete Cryptographic & Container Integrity Binding:
 *      - Verifies eContent digest (SHA-256 / SHA-384 / SHA-512) against
 *        signedAttrs.messageDigest in constant time.
 *      - Verifies SignerInfo.signature cryptographically over canonical DER
 *        SET OF signedAttrs (implicit tag 0xA0 re-encoded as EXPLICIT 0x31)
 *        using constant-time ECDSA P-256 / P-384 or RSA PKCS#1v1.5 / PSS.
 *      - Walks and cryptographically verifies full X.509 certificate chain
 *        (leaf -> intermediate -> [root / optional trust anchor]), enforcing
 *        BasicConstraints (leaf !cA, issuer cA=TRUE + pathLenConstraint),
 *        KeyUsage (leaf digitalSignature, issuer keyCertSign), TBSCertificate
 *        signatures, zero orphan/stuffed certs, and forbidding self-signed
 *        orphan leaf certificates.
 *      - Parses HarmonyOS HAP v2/v3 eContent ContentDigestBlock and verifies
 *        streaming 1 MiB chunk Merkle root over ZIP entries + CD + modified
 *        EOCD + all non-AppSig signing subblocks in constant time.
 */
#ifndef OMNISU_HAP_CMS_H
#define OMNISU_HAP_CMS_H

#include "omnisu_hap_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define OMNISU_HAP_SUBBLOCK_APP_SIG   0x20000000U
#define OMNISU_HAP_SUBBLOCK_PROPERTY  0x20000001U
#define OMNISU_HAP_SUBBLOCK_PROFILE   0x20000002U
#define OMNISU_HAP_SUBBLOCK_CODESIGN  0x20000003U
#define OMNISU_HAP_MAX_SUBBLOCKS      16U
#define OMNISU_CMS_MAX_CERTS          8U
#define OMNISU_CMS_MAX_DER_LEN        (256U * 1024U)
#define OMNISU_DER_MAX_NEST_DEPTH     16U
#define OMNISU_HAP_SB_HEADER_LEN      32U
#define OMNISU_HAP_ZIP_EOCD_MIN_LEN   22U
#define OMNISU_HAP_MERKLE_CHUNK_BYTES (1024U * 1024U)

/* S4-C: Mandatory trust-anchor & default trusted root CA policy constants */
#define OMNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR (1U << 0)
#define OMNISU_DEFAULT_ROOT_CA_DER           "/data/omnisu/config/trusted_root_ca.der"

struct omnisu_cms_verify_opts {
    const __u8 *trust_anchor_der;
    size_t      trust_anchor_len;
    __s64       now_epoch; /* 0 = skip wall-clock check; >0 = enforce notBefore <= now <= notAfter */
    __u32       flags;     /* OMNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR */
};

enum omnisu_pubkey_kind {
    OMNISU_PUBKEY_NONE    = 0,
    OMNISU_PUBKEY_EC_P256 = 1,
    OMNISU_PUBKEY_EC_P384 = 2,
    OMNISU_PUBKEY_RSA     = 3,
    OMNISU_PUBKEY_RSA_PSS = 4,
};

enum omnisu_sigalg_kind {
    OMNISU_SIGALG_NONE        = 0,
    OMNISU_SIGALG_ECDSA       = 1,
    OMNISU_SIGALG_RSA_PKCS1   = 2,
    OMNISU_SIGALG_RSA_PSS     = 3,
};

struct omnisu_sigalg_spec {
    enum omnisu_sigalg_kind  kind;
    enum omnisu_cms_hash_alg hash_alg;      /* OMNISU_HASH_NONE only for bare CMS key OID */
    enum omnisu_cms_hash_alg mgf_hash;      /* RSA-PSS only */
    enum omnisu_ec_curve     ec_hint_curve; /* Optional namedCurve param on bare ecPublicKey */
    __u32                   salt_len;      /* RSA-PSS only */
};

/* Compact 32-bit offsets keep struct sizes minimal */
struct omnisu_der_tlv {
    __u32 tlv_off;
    __u32 tlv_len;
    __u32 val_off;
    __u32 val_len;
    __u32 next_off;
    __u8  tag;
    __u8  pad[3];
};

struct omnisu_cms_cert_ref {
    __u32 cert_off;
    __u32 cert_len;
    __u32 tbs_off;
    __u32 tbs_len;
    __u32 sig_val_off;
    __u32 sig_val_len;
    __u32 issuer_off;
    __u32 issuer_len;
    __u32 subject_off;
    __u32 subject_len;
    __u32 serial_off;
    __u32 serial_len;
    __u32 ski_off;
    __u32 ski_len;
    __u32 aki_off;
    __u32 aki_len;
    __u32 pubkey_off;
    __u32 pubkey_len;
    __u32 rsa_pub_exp;
    __u32 pathlen;
    enum omnisu_pubkey_kind pubkey_kind;
    struct omnisu_sigalg_spec sig_alg;
    struct omnisu_sigalg_spec spki_pss_params;
    bool  has_spki_pss_params;
    bool  has_aki;
    bool  has_bc;
    bool  bc_is_ca;
    bool  has_pathlen;
    bool  has_ku;
    bool  ku_digital_sig;
    bool  ku_key_cert_sign;
    __s64 not_before_epoch;
    __s64 not_after_epoch;
    __u8  sha256[32];
};

struct omnisu_cms_verify_result {
    __u32  cert_count;
    __u32  signer_count;
    __u32  leaf_cert_index;
    __u32  hap_version;          /* 0 = raw CMS, 2 = HAP v2, 3 = HAP v3 */
    __u32  chain_depth;          /* Number of certs in verified chain (>= 2) */
    bool   econtent_present;
    bool   econtent_digest_ok;
    bool   sig_verified;         /* S3-A: SignerInfo.signature cryptographically verified */
    bool   chain_verified;       /* S3-A: X.509 leaf->CA chain cryptographically verified */
    bool   merkle_verified;      /* S3-A: HAP v2/v3 1 MiB chunk Merkle root verified */
    bool   anchor_verified;      /* S4-C: Chain terminated at pinned trust anchor */
    bool   validity_checked;     /* S4-C: Wall-clock notBefore<=now<=notAfter verified */
    __s64  leaf_not_before;      /* S4-C: Leaf cert notBefore UTC epoch seconds */
    __s64  leaf_not_after;       /* S4-C: Leaf cert notAfter UTC epoch seconds */
    size_t leaf_cert_off;        /* offset within CMS buffer */
    size_t leaf_cert_len;
    size_t cms_off;              /* offset within input buffer (0 for raw CMS) */
    size_t cms_len;
    size_t econtent_off;         /* offset within CMS buffer */
    size_t econtent_len;
    __u8   leaf_cert_sha256[32];
    __u8   top_ca_sha256[32];
};

/* Heap-allocated CMS work context keeps Linux 6.18 kernel stack well under 1,024 B */
struct omnisu_cms_work {
    struct omnisu_cms_cert_ref certs[OMNISU_CMS_MAX_CERTS];
    struct omnisu_cms_cert_ref anchor;
    struct omnisu_crypto_ws    crypto;
    struct omnisu_hap_hash_ctx hash_ctx;
    struct omnisu_der_tlv      seen_attr_oids[16];
    __u8                      md_expected[64];
    __u8                      sa_digest[64];
    __u8                      computed_digest[64];
};

static inline struct omnisu_cms_work *omnisu_cms_work_alloc(void)
{
#ifdef __KERNEL__
    return (struct omnisu_cms_work *)kvzalloc(sizeof(struct omnisu_cms_work), GFP_KERNEL);
#else
    return (struct omnisu_cms_work *)calloc(1U, sizeof(struct omnisu_cms_work));
#endif
}

static inline void omnisu_cms_work_free(struct omnisu_cms_work *w)
{
    if (!w)
        return;
    omnisu_crypto_memzero(w, sizeof(*w));
#ifdef __KERNEL__
    kvfree(w);
#else
    free(w);
#endif
}

/* Strict X.690 DER TLV parser: rejects BER indefinite, non-minimal lengths, and overflows */
static inline int omnisu_der_read_tlv(const __u8 *buf, size_t pos, size_t end,
                                     struct omnisu_der_tlv *out)
{
    __u8 tag;
    __u8 lbyte;
    size_t cur;
    size_t val_len = 0U;

    if (!buf || !out || pos >= end || end > OMNISU_CMS_MAX_DER_LEN)
        return -EBADMSG;

    cur = pos;
    tag = buf[cur++];
    /* Reject high-tag-number form (multi-byte tag smuggling) */
    if ((tag & 0x1FU) == 0x1FU)
        return -EBADMSG;
    if (cur >= end)
        return -EBADMSG;

    lbyte = buf[cur++];
    if (lbyte == 0x80U || lbyte == 0xFFU)
        return -EBADMSG; /* Reject BER indefinite length & reserved 0xFF */

    if ((lbyte & 0x80U) == 0U) {
        val_len = (size_t)lbyte;
    } else {
        size_t n_octets = (size_t)(lbyte & 0x7FU);
        size_t i;

        if (n_octets == 0U || n_octets > 4U)
            return -EBADMSG;
        if (n_octets > (end - cur))
            return -EBADMSG;
        /* Strict DER: reject non-minimal leading zero length octet */
        if (buf[cur] == 0x00U)
            return -EBADMSG;
        for (i = 0U; i < n_octets; i++)
            val_len = (val_len << 8) | (size_t)buf[cur++];
        /* Strict DER: values < 128 MUST use short form */
        if (val_len < 0x80U)
            return -EBADMSG;
    }

    if (val_len > (end - cur) || val_len > OMNISU_CMS_MAX_DER_LEN)
        return -EBADMSG;

    out->tag = tag;
    out->pad[0] = 0U;
    out->pad[1] = 0U;
    out->pad[2] = 0U;
    out->tlv_off = (__u32)pos;
    out->val_off = (__u32)cur;
    out->val_len = (__u32)val_len;
    out->next_off = (__u32)(cur + val_len);
    out->tlv_len = out->next_off - out->tlv_off;
    return 0;
}

/* Iterative, bounded-depth strict DER tree validator for constructed TLVs */
static inline int omnisu_der_validate_tree_strict(const __u8 *buf,
                                                 const struct omnisu_der_tlv *root)
{
    __u32 stack_pos[OMNISU_DER_MAX_NEST_DEPTH];
    __u32 stack_end[OMNISU_DER_MAX_NEST_DEPTH];
    size_t sp = 0U;

    if (!buf || !root)
        return -EBADMSG;
    if ((root->tag & 0x20U) == 0U)
        return 0;

    stack_pos[sp] = root->val_off;
    stack_end[sp] = root->next_off;
    sp++;

    while (sp > 0U) {
        size_t cur = (size_t)stack_pos[sp - 1U];
        size_t end = (size_t)stack_end[sp - 1U];
        struct omnisu_der_tlv child;

        if (cur == end) {
            sp--;
            continue;
        }
        if (omnisu_der_read_tlv(buf, cur, end, &child) != 0)
            return -EBADMSG;
        stack_pos[sp - 1U] = child.next_off;
        if ((child.tag & 0x20U) != 0U) {
            if (sp >= OMNISU_DER_MAX_NEST_DEPTH)
                return -EBADMSG;
            stack_pos[sp] = child.val_off;
            stack_end[sp] = child.next_off;
            sp++;
        }
    }
    return 0;
}

static inline int omnisu_der_validate_integer(const __u8 *buf, const struct omnisu_der_tlv *tlv,
                                             bool require_non_negative)
{
    const __u8 *v;

    if (!buf || !tlv || tlv->tag != 0x02U || tlv->val_len == 0U)
        return -EBADMSG;
    v = buf + tlv->val_off;
    if (tlv->val_len >= 2U) {
        if (v[0] == 0x00U && (v[1] & 0x80U) == 0U)
            return -EBADMSG;
        if (v[0] == 0xFFU && (v[1] & 0x80U) != 0U)
            return -EBADMSG;
    }
    if (require_non_negative && (v[0] & 0x80U) != 0U)
        return -EBADMSG;
    return 0;
}

static inline int omnisu_der_read_u32(const __u8 *buf, const struct omnisu_der_tlv *tlv,
                                     __u32 *out_val)
{
    const __u8 *v;
    size_t len, i;
    __u32 acc = 0U;

    if (omnisu_der_validate_integer(buf, tlv, true) != 0 || !out_val)
        return -EBADMSG;
    v = buf + tlv->val_off;
    len = tlv->val_len;
    if (len > 1U && v[0] == 0x00U) {
        v++;
        len--;
    }
    if (len == 0U || len > 4U)
        return -EBADMSG;
    for (i = 0U; i < len; i++)
        acc = (acc << 8) | (__u32)v[i];
    *out_val = acc;
    return 0;
}

static inline int omnisu_der_validate_oid(const __u8 *buf, const struct omnisu_der_tlv *tlv)
{
    const __u8 *v;
    size_t i;
    bool subid_start = true;

    if (!buf || !tlv || tlv->tag != 0x06U || tlv->val_len == 0U || tlv->val_len > 64U)
        return -EBADMSG;
    v = buf + tlv->val_off;
    for (i = 0U; i < (size_t)tlv->val_len; i++) {
        if (subid_start && v[i] == 0x80U)
            return -EBADMSG;
        subid_start = ((v[i] & 0x80U) == 0U);
    }
    if (!subid_start)
        return -EBADMSG;
    return 0;
}

static inline bool omnisu_der_oid_equals(const __u8 *buf, const struct omnisu_der_tlv *tlv,
                                        const __u8 *oid_bytes, size_t oid_len)
{
    return tlv && tlv->tag == 0x06U && (size_t)tlv->val_len == oid_len &&
           memcmp(buf + tlv->val_off, oid_bytes, oid_len) == 0;
}

/* Allowed cryptographically verified digest OIDs: SHA-256 (32), SHA-384 (48), SHA-512 (64) */
static inline int omnisu_cms_digest_oid_len(const __u8 *buf, const struct omnisu_der_tlv *oid_tlv,
                                           enum omnisu_cms_hash_alg *out_alg)
{
    static const __u8 oid_sha256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
    static const __u8 oid_sha384[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
    static const __u8 oid_sha512[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 };

    if (out_alg)
        *out_alg = OMNISU_HASH_NONE;
    if (omnisu_der_validate_oid(buf, oid_tlv) != 0)
        return -EBADMSG;
    if (omnisu_der_oid_equals(buf, oid_tlv, oid_sha256, sizeof(oid_sha256))) {
        if (out_alg)
            *out_alg = OMNISU_HASH_SHA256;
        return 32;
    }
    if (omnisu_der_oid_equals(buf, oid_tlv, oid_sha384, sizeof(oid_sha384))) {
        if (out_alg)
            *out_alg = OMNISU_HASH_SHA384;
        return 48;
    }
    if (omnisu_der_oid_equals(buf, oid_tlv, oid_sha512, sizeof(oid_sha512))) {
        if (out_alg)
            *out_alg = OMNISU_HASH_SHA512;
        return 64;
    }
    return -EBADMSG;
}

static inline int omnisu_der_validate_alg_id_ex(const __u8 *buf,
                                               const struct omnisu_der_tlv *seq_tlv,
                                               struct omnisu_der_tlv *out_oid,
                                               bool digest_params_only)
{
    struct omnisu_der_tlv oid_tlv;
    struct omnisu_der_tlv param_tlv;

    if (!buf || !seq_tlv || seq_tlv->tag != 0x30U)
        return -EBADMSG;
    if (omnisu_der_read_tlv(buf, seq_tlv->val_off, seq_tlv->next_off, &oid_tlv) != 0)
        return -EBADMSG;
    if (omnisu_der_validate_oid(buf, &oid_tlv) != 0)
        return -EBADMSG;
    if (oid_tlv.next_off < seq_tlv->next_off) {
        if (omnisu_der_read_tlv(buf, oid_tlv.next_off, seq_tlv->next_off, &param_tlv) != 0)
            return -EBADMSG;
        if (param_tlv.next_off != seq_tlv->next_off)
            return -EBADMSG;
        if (digest_params_only) {
            if (param_tlv.tag != 0x05U || param_tlv.val_len != 0U)
                return -EBADMSG;
        } else {
            if (omnisu_der_validate_tree_strict(buf, &param_tlv) != 0)
                return -EBADMSG;
        }
    }
    if (out_oid)
        *out_oid = oid_tlv;
    return 0;
}

static inline int omnisu_der_validate_alg_id(const __u8 *buf, const struct omnisu_der_tlv *seq_tlv,
                                            struct omnisu_der_tlv *out_oid)
{
    return omnisu_der_validate_alg_id_ex(buf, seq_tlv, out_oid, false);
}

/* Parse strict RFC 4055 / RFC 8017 RSASSA-PSS-params SEQUENCE (rejects SHA-1 defaults) */
static inline int omnisu_der_parse_pss_params(const __u8 *buf,
                                             const struct omnisu_der_tlv *param_tlv,
                                             struct omnisu_sigalg_spec *out)
{
    static const __u8 oid_rsa_mgf1[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08 };
    size_t ppos;
    __u8 last_tag = 0U;
    enum omnisu_cms_hash_alg h_alg = OMNISU_HASH_NONE;
    enum omnisu_cms_hash_alg m_alg = OMNISU_HASH_NONE;
    __u32 s_len = 20U;

    if (!buf || !param_tlv || !out || param_tlv->tag != 0x30U)
        return -EBADMSG;
    ppos = param_tlv->val_off;
    while (ppos < param_tlv->next_off) {
        struct omnisu_der_tlv f, inner;
        if (omnisu_der_read_tlv(buf, ppos, param_tlv->next_off, &f) != 0)
            return -EBADMSG;
        if (f.tag <= last_tag)
            return -EBADMSG;
        last_tag = f.tag;

        if (f.tag == 0xA0U) {
            struct omnisu_der_tlv hoid;
            if (omnisu_der_read_tlv(buf, f.val_off, f.next_off, &inner) != 0 ||
                inner.next_off != f.next_off ||
                omnisu_der_validate_alg_id_ex(buf, &inner, &hoid, true) != 0 ||
                omnisu_cms_digest_oid_len(buf, &hoid, &h_alg) < 0)
                return -EBADMSG;
        } else if (f.tag == 0xA1U) {
            struct omnisu_der_tlv moid, mh_seq, mh_oid;
            if (omnisu_der_read_tlv(buf, f.val_off, f.next_off, &inner) != 0 ||
                inner.next_off != f.next_off || inner.tag != 0x30U)
                return -EBADMSG;
            if (omnisu_der_read_tlv(buf, inner.val_off, inner.next_off, &moid) != 0 ||
                !omnisu_der_oid_equals(buf, &moid, oid_rsa_mgf1, sizeof(oid_rsa_mgf1)))
                return -EBADMSG;
            if (omnisu_der_read_tlv(buf, moid.next_off, inner.next_off, &mh_seq) != 0 ||
                mh_seq.next_off != inner.next_off ||
                omnisu_der_validate_alg_id_ex(buf, &mh_seq, &mh_oid, true) != 0 ||
                omnisu_cms_digest_oid_len(buf, &mh_oid, &m_alg) < 0)
                return -EBADMSG;
        } else if (f.tag == 0xA2U) {
            if (omnisu_der_read_tlv(buf, f.val_off, f.next_off, &inner) != 0 ||
                inner.next_off != f.next_off ||
                omnisu_der_read_u32(buf, &inner, &s_len) != 0 || s_len > 512U)
                return -EBADMSG;
        } else if (f.tag == 0xA3U) {
            __u32 tr = 0U;
            if (omnisu_der_read_tlv(buf, f.val_off, f.next_off, &inner) != 0 ||
                inner.next_off != f.next_off ||
                omnisu_der_read_u32(buf, &inner, &tr) != 0 || tr != 1U)
                return -EBADMSG;
        } else {
            return -EBADMSG;
        }
        ppos = f.next_off;
    }
    /* Reject RFC 4055 SHA-1 defaults: explicit strong SHA-256/384/512 required */
    if (h_alg == OMNISU_HASH_NONE || m_alg == OMNISU_HASH_NONE)
        return -EBADMSG;
    out->kind = OMNISU_SIGALG_RSA_PSS;
    out->hash_alg = h_alg;
    out->mgf_hash = m_alg;
    out->ec_hint_curve = OMNISU_EC_NONE;
    out->salt_len = s_len;
    return 0;
}

/* Parse strict Signature AlgorithmIdentifier (ECDSA / RSA PKCS#1v1.5 / RSASSA-PSS) */
static inline int omnisu_der_parse_sig_alg(const __u8 *buf,
                                          const struct omnisu_der_tlv *seq_tlv,
                                          bool allow_bare_key_oid,
                                          struct omnisu_sigalg_spec *out)
{
    static const __u8 oid_ecdsa_sha256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    static const __u8 oid_ecdsa_sha384[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
    static const __u8 oid_ecdsa_sha512[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04 };
    static const __u8 oid_ec_pubkey[]    = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
    static const __u8 oid_p256[]         = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
    static const __u8 oid_p384[]         = { 0x2B, 0x81, 0x04, 0x00, 0x22 };
    static const __u8 oid_rsa_enc[]      = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
    static const __u8 oid_rsa_pss[]      = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A };
    static const __u8 oid_rsa_sha256[]   = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B };
    static const __u8 oid_rsa_sha384[]   = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C };
    static const __u8 oid_rsa_sha512[]   = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D };
    struct omnisu_der_tlv oid_tlv, param_tlv;
    bool has_param = false;

    if (!buf || !seq_tlv || !out || seq_tlv->tag != 0x30U)
        return -EBADMSG;
    memset(out, 0, sizeof(*out));
    if (omnisu_der_validate_alg_id(buf, seq_tlv, &oid_tlv) != 0)
        return -EBADMSG;
    if (oid_tlv.next_off < seq_tlv->next_off) {
        if (omnisu_der_read_tlv(buf, oid_tlv.next_off, seq_tlv->next_off, &param_tlv) != 0 ||
            param_tlv.next_off != seq_tlv->next_off)
            return -EBADMSG;
        has_param = true;
    }

    if (omnisu_der_oid_equals(buf, &oid_tlv, oid_ecdsa_sha256, sizeof(oid_ecdsa_sha256))) {
        if (has_param) return -EBADMSG;
        out->kind = OMNISU_SIGALG_ECDSA;
        out->hash_alg = OMNISU_HASH_SHA256;
        return 0;
    }
    if (omnisu_der_oid_equals(buf, &oid_tlv, oid_ecdsa_sha384, sizeof(oid_ecdsa_sha384))) {
        if (has_param) return -EBADMSG;
        out->kind = OMNISU_SIGALG_ECDSA;
        out->hash_alg = OMNISU_HASH_SHA384;
        return 0;
    }
    if (omnisu_der_oid_equals(buf, &oid_tlv, oid_ecdsa_sha512, sizeof(oid_ecdsa_sha512))) {
        if (has_param) return -EBADMSG;
        out->kind = OMNISU_SIGALG_ECDSA;
        out->hash_alg = OMNISU_HASH_SHA512;
        return 0;
    }
    if (allow_bare_key_oid &&
        omnisu_der_oid_equals(buf, &oid_tlv, oid_ec_pubkey, sizeof(oid_ec_pubkey))) {
        if (has_param) {
            if (param_tlv.tag == 0x05U && param_tlv.val_len == 0U) {
                /* Optional DER NULL */
            } else if (omnisu_der_oid_equals(buf, &param_tlv, oid_p256, sizeof(oid_p256))) {
                out->ec_hint_curve = OMNISU_EC_P256;
            } else if (omnisu_der_oid_equals(buf, &param_tlv, oid_p384, sizeof(oid_p384))) {
                out->ec_hint_curve = OMNISU_EC_P384;
            } else {
                return -EBADMSG; /* Reject arbitrary stuffed parameters */
            }
        }
        out->kind = OMNISU_SIGALG_ECDSA;
        out->hash_alg = OMNISU_HASH_NONE;
        return 0;
    }

    if (omnisu_der_oid_equals(buf, &oid_tlv, oid_rsa_sha256, sizeof(oid_rsa_sha256))) {
        if (has_param && (param_tlv.tag != 0x05U || param_tlv.val_len != 0U))
            return -EBADMSG;
        out->kind = OMNISU_SIGALG_RSA_PKCS1;
        out->hash_alg = OMNISU_HASH_SHA256;
        return 0;
    }
    if (omnisu_der_oid_equals(buf, &oid_tlv, oid_rsa_sha384, sizeof(oid_rsa_sha384))) {
        if (has_param && (param_tlv.tag != 0x05U || param_tlv.val_len != 0U))
            return -EBADMSG;
        out->kind = OMNISU_SIGALG_RSA_PKCS1;
        out->hash_alg = OMNISU_HASH_SHA384;
        return 0;
    }
    if (omnisu_der_oid_equals(buf, &oid_tlv, oid_rsa_sha512, sizeof(oid_rsa_sha512))) {
        if (has_param && (param_tlv.tag != 0x05U || param_tlv.val_len != 0U))
            return -EBADMSG;
        out->kind = OMNISU_SIGALG_RSA_PKCS1;
        out->hash_alg = OMNISU_HASH_SHA512;
        return 0;
    }
    if (allow_bare_key_oid &&
        omnisu_der_oid_equals(buf, &oid_tlv, oid_rsa_enc, sizeof(oid_rsa_enc))) {
        if (has_param && (param_tlv.tag != 0x05U || param_tlv.val_len != 0U))
            return -EBADMSG;
        out->kind = OMNISU_SIGALG_RSA_PKCS1;
        out->hash_alg = OMNISU_HASH_NONE;
        return 0;
    }

    if (omnisu_der_oid_equals(buf, &oid_tlv, oid_rsa_pss, sizeof(oid_rsa_pss))) {
        if (!has_param)
            return -EBADMSG;
        return omnisu_der_parse_pss_params(buf, &param_tlv, out);
    }

    return -EBADMSG;
}

static inline bool omnisu_is_leap_year(__s64 y)
{
    return ((y % 4 == 0) && (y % 100 != 0)) || (y % 400 == 0);
}

static inline unsigned int omnisu_days_in_month(__s64 y, unsigned int m)
{
    static const unsigned int mdays[12] = {
        31U, 28U, 31U, 30U, 31U, 30U, 31U, 31U, 30U, 31U, 30U, 31U
    };
    if (m < 1U || m > 12U)
        return 0U;
    if (m == 2U && omnisu_is_leap_year(y))
        return 29U;
    return mdays[m - 1U];
}

/* Howard Hinnant O(1) civil-to-Unix-days algorithm (64-bit signed, immune to Y2038/Y2050) */
static inline __s64 omnisu_days_from_civil(__s64 y, unsigned int m, unsigned int d)
{
    __s64 era, yoe, doy, doe;

    if (m <= 2U)
        y -= 1;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = y - era * 400;
    doy = (153 * ((__s64)m + (m > 2U ? -3 : 9)) + 2) / 5 + (__s64)d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

static inline int omnisu_parse_2digits(const __u8 *p, unsigned int *out)
{
    if (p[0] < '0' || p[0] > '9' || p[1] < '0' || p[1] > '9')
        return -EBADMSG;
    *out = (unsigned int)(p[0] - '0') * 10U + (unsigned int)(p[1] - '0');
    return 0;
}

/* Strict RFC 5280 s4.1.2.5 UTCTime / GeneralizedTime parser -> signed 64-bit UTC Unix epoch */
static inline int omnisu_der_parse_time_epoch(const __u8 *buf, const struct omnisu_der_tlv *t,
                                             __s64 *out_epoch)
{
    const __u8 *v;
    __s64 year = 0;
    unsigned int mon = 0U, day = 0U, hr = 0U, mn = 0U, sc = 0U;
    unsigned int max_day;
    size_t off;
    __s64 days;

    if (!buf || !t)
        return -EBADMSG;
    v = buf + t->val_off;
    if (t->tag == 0x17U) {
        unsigned int yy = 0U;
        if (t->val_len != 13U || v[12] != 'Z')
            return -EBADMSG;
        if (omnisu_parse_2digits(v, &yy) != 0)
            return -EBADMSG;
        /* RFC 5280 s4.1.2.5.1: YY >= 50 -> 1950..1999; YY < 50 -> 2000..2049 */
        year = (yy >= 50U) ? (1900 + (__s64)yy) : (2000 + (__s64)yy);
        off = 2U;
    } else if (t->tag == 0x18U) {
        unsigned int y_hi = 0U, y_lo = 0U;
        /* RFC 5280 s4.1.2.5.2: exact YYYYMMDDhhmmssZ (15 octets, no fractional seconds) */
        if (t->val_len != 15U || v[14] != 'Z')
            return -EBADMSG;
        if (omnisu_parse_2digits(v, &y_hi) != 0 || omnisu_parse_2digits(v + 2U, &y_lo) != 0)
            return -EBADMSG;
        year = (__s64)y_hi * 100 + (__s64)y_lo;
        if (year < 1950 || year > 9999)
            return -EBADMSG;
        off = 4U;
    } else {
        return -EBADMSG;
    }

    if (omnisu_parse_2digits(v + off + 0U, &mon) != 0 ||
        omnisu_parse_2digits(v + off + 2U, &day) != 0 ||
        omnisu_parse_2digits(v + off + 4U, &hr) != 0 ||
        omnisu_parse_2digits(v + off + 6U, &mn) != 0 ||
        omnisu_parse_2digits(v + off + 8U, &sc) != 0)
        return -EBADMSG;

    max_day = omnisu_days_in_month(year, mon);
    if (max_day == 0U || day < 1U || day > max_day || hr > 23U || mn > 59U || sc > 59U)
        return -EBADMSG;

    days = omnisu_days_from_civil(year, mon, day);
    if (out_epoch)
        *out_epoch = days * 86400LL + (__s64)hr * 3600LL + (__s64)mn * 60LL + (__s64)sc;
    return 0;
}

static inline int omnisu_der_validate_time(const __u8 *buf, const struct omnisu_der_tlv *t)
{
    return omnisu_der_parse_time_epoch(buf, t, NULL);
}

static inline int omnisu_der_validate_dn_value(const __u8 *buf, const struct omnisu_der_tlv *aval)
{
    const __u8 *v;
    size_t i, n;

    if (!buf || !aval || aval->val_len == 0U)
        return -EBADMSG;
    v = buf + aval->val_off;
    n = (size_t)aval->val_len;

    if (aval->tag == 0x0CU) { /* UTF8String: strict RFC 3629 UTF-8, no control chars */
        i = 0U;
        while (i < n) {
            __u8 b0 = v[i];
            if (b0 < 0x80U) {
                if (b0 < 0x20U || b0 == 0x7FU)
                    return -EBADMSG;
                i++;
            } else if (b0 >= 0xC2U && b0 <= 0xDFU) {
                if (i + 1U >= n || (v[i + 1U] & 0xC0U) != 0x80U)
                    return -EBADMSG;
                i += 2U;
            } else if (b0 >= 0xE0U && b0 <= 0xEFU) {
                if (i + 2U >= n || (v[i + 1U] & 0xC0U) != 0x80U || (v[i + 2U] & 0xC0U) != 0x80U)
                    return -EBADMSG;
                if (b0 == 0xE0U && v[i + 1U] < 0xA0U)
                    return -EBADMSG;
                if (b0 == 0xEDU && v[i + 1U] >= 0xA0U)
                    return -EBADMSG;
                i += 3U;
            } else if (b0 >= 0xF0U && b0 <= 0xF4U) {
                if (i + 3U >= n || (v[i + 1U] & 0xC0U) != 0x80U ||
                    (v[i + 2U] & 0xC0U) != 0x80U || (v[i + 3U] & 0xC0U) != 0x80U)
                    return -EBADMSG;
                if (b0 == 0xF0U && v[i + 1U] < 0x90U)
                    return -EBADMSG;
                if (b0 == 0xF4U && v[i + 1U] > 0x8FU)
                    return -EBADMSG;
                i += 4U;
            } else {
                return -EBADMSG;
            }
        }
        return 0;
    }
    if (aval->tag == 0x13U || aval->tag == 0x16U || aval->tag == 0x12U) {
        /* PrintableString / IA5String / NumericString: printable ASCII only */
        for (i = 0U; i < n; i++) {
            if (v[i] < 0x20U || v[i] >= 0x7FU)
                return -EBADMSG;
        }
        return 0;
    }
    if (aval->tag == 0x14U) { /* TeletexString */
        for (i = 0U; i < n; i++) {
            if (v[i] == 0x00U)
                return -EBADMSG;
        }
        return 0;
    }
    if (aval->tag == 0x1EU) /* BMPString */
        return ((n & 1U) == 0U) ? 0 : -EBADMSG;
    if (aval->tag == 0x1CU) /* UniversalString */
        return ((n & 3U) == 0U) ? 0 : -EBADMSG;
    return -EBADMSG;
}

static inline int omnisu_der_validate_name(const __u8 *buf, const struct omnisu_der_tlv *name_tlv)
{
    size_t pos;

    if (!buf || !name_tlv || name_tlv->tag != 0x30U || name_tlv->val_len == 0U)
        return -EBADMSG;
    pos = name_tlv->val_off;
    while (pos < name_tlv->next_off) {
        struct omnisu_der_tlv rdn;
        size_t rpos;

        if (omnisu_der_read_tlv(buf, pos, name_tlv->next_off, &rdn) != 0 ||
            rdn.tag != 0x31U || rdn.val_len == 0U)
            return -EBADMSG;
        rpos = rdn.val_off;
        while (rpos < rdn.next_off) {
            struct omnisu_der_tlv atv, aoid, aval;
            if (omnisu_der_read_tlv(buf, rpos, rdn.next_off, &atv) != 0 || atv.tag != 0x30U)
                return -EBADMSG;
            if (omnisu_der_read_tlv(buf, atv.val_off, atv.next_off, &aoid) != 0 ||
                omnisu_der_validate_oid(buf, &aoid) != 0)
                return -EBADMSG;
            if (omnisu_der_read_tlv(buf, aoid.next_off, atv.next_off, &aval) != 0 ||
                aval.next_off != atv.next_off ||
                omnisu_der_validate_dn_value(buf, &aval) != 0)
                return -EBADMSG;
            rpos = atv.next_off;
        }
        pos = rdn.next_off;
    }
    return 0;
}

/* Strictly validate an X.509 DER Certificate and extract SPKI, extensions, TBS, sig & SHA-256 */
static inline int omnisu_x509_parse_cert_strict(const __u8 *buf,
                                               const struct omnisu_der_tlv *cert_tlv,
                                               struct omnisu_cms_cert_ref *out)
{
    static const __u8 oid_ec_pubkey[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
    static const __u8 oid_p256[]      = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
    static const __u8 oid_p384[]      = { 0x2B, 0x81, 0x04, 0x00, 0x22 };
    static const __u8 oid_rsa_enc[]   = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
    static const __u8 oid_rsa_pss[]   = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A };
    static const __u8 oid_ski[]       = { 0x55, 0x1D, 0x0E }; /* 2.5.29.14 */
    static const __u8 oid_ku[]        = { 0x55, 0x1D, 0x0F }; /* 2.5.29.15 */
    static const __u8 oid_bc[]        = { 0x55, 0x1D, 0x13 }; /* 2.5.29.19 */
    static const __u8 oid_aki[]       = { 0x55, 0x1D, 0x23 }; /* 2.5.29.35 */
    struct omnisu_der_tlv tbs, sig_alg, sig_val;
    struct omnisu_der_tlv fld;
    size_t pos;
    __u8 ver_num = 0U;
    __u8 last_opt_tag = 0U;
    bool seen_ski = false;

    if (!buf || !cert_tlv || !out || cert_tlv->tag != 0x30U)
        return -EBADMSG;
    memset(out, 0, sizeof(*out));

    /* Exact 3 top-level elements: tbsCertificate, signatureAlgorithm, signatureValue */
    if (omnisu_der_read_tlv(buf, cert_tlv->val_off, cert_tlv->next_off, &tbs) != 0 ||
        tbs.tag != 0x30U)
        return -EBADMSG;
    out->tbs_off = tbs.tlv_off;
    out->tbs_len = tbs.tlv_len;

    if (omnisu_der_read_tlv(buf, tbs.next_off, cert_tlv->next_off, &sig_alg) != 0 ||
        omnisu_der_parse_sig_alg(buf, &sig_alg, false, &out->sig_alg) != 0)
        return -EBADMSG;
    if (omnisu_der_read_tlv(buf, sig_alg.next_off, cert_tlv->next_off, &sig_val) != 0 ||
        sig_val.tag != 0x03U || sig_val.val_len < 2U || buf[sig_val.val_off] != 0x00U ||
        sig_val.next_off != cert_tlv->next_off)
        return -EBADMSG;
    out->sig_val_off = sig_val.val_off + 1U;
    out->sig_val_len = sig_val.val_len - 1U;

    pos = tbs.val_off;
    /* 1. Optional [0] EXPLICIT version (strict DER omits default v1=0) */
    if (omnisu_der_read_tlv(buf, pos, tbs.next_off, &fld) != 0)
        return -EBADMSG;
    if (fld.tag == 0xA0U) {
        struct omnisu_der_tlv ver;
        if (omnisu_der_read_tlv(buf, fld.val_off, fld.next_off, &ver) != 0 ||
            ver.next_off != fld.next_off ||
            omnisu_der_validate_integer(buf, &ver, true) != 0 ||
            ver.val_len != 1U ||
            (buf[ver.val_off] != 1U && buf[ver.val_off] != 2U))
            return -EBADMSG;
        ver_num = buf[ver.val_off];
        pos = fld.next_off;
        if (omnisu_der_read_tlv(buf, pos, tbs.next_off, &fld) != 0)
            return -EBADMSG;
    }

    /* 2. serialNumber (INTEGER) */
    if (omnisu_der_validate_integer(buf, &fld, false) != 0 || fld.val_len > 32U)
        return -EBADMSG;
    out->serial_off = fld.tlv_off;
    out->serial_len = fld.tlv_len;
    pos = fld.next_off;

    /* 3. signature AlgorithmIdentifier (RFC 5280: MUST match outer Certificate.signatureAlgorithm) */
    if (omnisu_der_read_tlv(buf, pos, tbs.next_off, &fld) != 0 ||
        fld.tlv_len != sig_alg.tlv_len ||
        memcmp(buf + fld.tlv_off, buf + sig_alg.tlv_off, fld.tlv_len) != 0)
        return -EBADMSG;
    pos = fld.next_off;

    /* 4. issuer Name */
    if (omnisu_der_read_tlv(buf, pos, tbs.next_off, &fld) != 0 ||
        omnisu_der_validate_name(buf, &fld) != 0)
        return -EBADMSG;
    out->issuer_off = fld.tlv_off;
    out->issuer_len = fld.tlv_len;
    pos = fld.next_off;

    /* 5. validity SEQUENCE { notBefore, notAfter } */
    if (omnisu_der_read_tlv(buf, pos, tbs.next_off, &fld) != 0 || fld.tag != 0x30U)
        return -EBADMSG;
    {
        struct omnisu_der_tlv t1, t2;
        if (omnisu_der_read_tlv(buf, fld.val_off, fld.next_off, &t1) != 0 ||
            omnisu_der_parse_time_epoch(buf, &t1, &out->not_before_epoch) != 0)
            return -EBADMSG;
        if (omnisu_der_read_tlv(buf, t1.next_off, fld.next_off, &t2) != 0 ||
            omnisu_der_parse_time_epoch(buf, &t2, &out->not_after_epoch) != 0 ||
            t2.next_off != fld.next_off)
            return -EBADMSG;
        if (out->not_before_epoch > out->not_after_epoch)
            return -EBADMSG; /* Reject inverted validity window */
    }
    pos = fld.next_off;

    /* 6. subject Name */
    if (omnisu_der_read_tlv(buf, pos, tbs.next_off, &fld) != 0 ||
        omnisu_der_validate_name(buf, &fld) != 0)
        return -EBADMSG;
    out->subject_off = fld.tlv_off;
    out->subject_len = fld.tlv_len;
    pos = fld.next_off;

    /* 7. subjectPublicKeyInfo SEQUENCE { AlgorithmIdentifier, BIT STRING } */
    if (omnisu_der_read_tlv(buf, pos, tbs.next_off, &fld) != 0 || fld.tag != 0x30U)
        return -EBADMSG;
    {
        struct omnisu_der_tlv spki_alg, spki_oid, spki_param, spki_key;
        bool has_spki_param = false;

        if (omnisu_der_read_tlv(buf, fld.val_off, fld.next_off, &spki_alg) != 0 ||
            omnisu_der_validate_alg_id(buf, &spki_alg, &spki_oid) != 0)
            return -EBADMSG;
        if (spki_oid.next_off < spki_alg.next_off) {
            if (omnisu_der_read_tlv(buf, spki_oid.next_off, spki_alg.next_off, &spki_param) != 0 ||
                spki_param.next_off != spki_alg.next_off)
                return -EBADMSG;
            has_spki_param = true;
        }
        if (omnisu_der_read_tlv(buf, spki_alg.next_off, fld.next_off, &spki_key) != 0 ||
            spki_key.tag != 0x03U || spki_key.val_len < 2U || buf[spki_key.val_off] != 0x00U ||
            spki_key.next_off != fld.next_off)
            return -EBADMSG;

        if (omnisu_der_oid_equals(buf, &spki_oid, oid_ec_pubkey, sizeof(oid_ec_pubkey))) {
            size_t raw_off = (size_t)spki_key.val_off + 1U;
            size_t raw_len = (size_t)spki_key.val_len - 1U;

            if (!has_spki_param)
                return -EBADMSG;
            if (omnisu_der_oid_equals(buf, &spki_param, oid_p256, sizeof(oid_p256))) {
                if (raw_len != 65U || buf[raw_off] != 0x04U)
                    return -EBADMSG;
                out->pubkey_kind = OMNISU_PUBKEY_EC_P256;
            } else if (omnisu_der_oid_equals(buf, &spki_param, oid_p384, sizeof(oid_p384))) {
                if (raw_len != 97U || buf[raw_off] != 0x04U)
                    return -EBADMSG;
                out->pubkey_kind = OMNISU_PUBKEY_EC_P384;
            } else {
                return -EBADMSG;
            }
            out->pubkey_off = (__u32)raw_off;
            out->pubkey_len = (__u32)raw_len;
        } else if (omnisu_der_oid_equals(buf, &spki_oid, oid_rsa_enc, sizeof(oid_rsa_enc)) ||
                   omnisu_der_oid_equals(buf, &spki_oid, oid_rsa_pss, sizeof(oid_rsa_pss))) {
            struct omnisu_der_tlv rsa_seq, rsa_n, rsa_e;
            bool is_pss_spki = omnisu_der_oid_equals(buf, &spki_oid, oid_rsa_pss, sizeof(oid_rsa_pss));
            size_t n_off, n_len;
            __u32 e_val = 0U;

            if (!is_pss_spki) {
                if (has_spki_param && (spki_param.tag != 0x05U || spki_param.val_len != 0U))
                    return -EBADMSG;
            } else if (has_spki_param) {
                if (omnisu_der_parse_pss_params(buf, &spki_param, &out->spki_pss_params) != 0)
                    return -EBADMSG;
                out->has_spki_pss_params = true;
            }
            if (omnisu_der_read_tlv(buf, (size_t)spki_key.val_off + 1U, spki_key.next_off, &rsa_seq) != 0 ||
                rsa_seq.tag != 0x30U || rsa_seq.next_off != spki_key.next_off)
                return -EBADMSG;
            if (omnisu_der_read_tlv(buf, rsa_seq.val_off, rsa_seq.next_off, &rsa_n) != 0 ||
                omnisu_der_validate_integer(buf, &rsa_n, true) != 0)
                return -EBADMSG;
            if (omnisu_der_read_tlv(buf, rsa_n.next_off, rsa_seq.next_off, &rsa_e) != 0 ||
                rsa_e.next_off != rsa_seq.next_off ||
                omnisu_der_read_u32(buf, &rsa_e, &e_val) != 0 ||
                e_val < 3U || (e_val & 1U) == 0U)
                return -EBADMSG;

            n_off = rsa_n.val_off;
            n_len = rsa_n.val_len;
            if (n_len > 1U && buf[n_off] == 0x00U) {
                n_off++;
                n_len--;
            }
            /* Strict >= 2048-bit modulus (reject 2041..2047-bit moduli with top bit 0) */
            if (n_len < OMNISU_RSA_MIN_BYTES || n_len > OMNISU_RSA_MAX_BYTES ||
                buf[n_off] == 0x00U || (buf[n_off + n_len - 1U] & 1U) == 0U ||
                (n_len == OMNISU_RSA_MIN_BYTES && (buf[n_off] & 0x80U) == 0U))
                return -EBADMSG;
            out->pubkey_kind = is_pss_spki ? OMNISU_PUBKEY_RSA_PSS : OMNISU_PUBKEY_RSA;
            out->pubkey_off = (__u32)n_off;
            out->pubkey_len = (__u32)n_len;
            out->rsa_pub_exp = e_val;
        } else {
            return -EBADMSG;
        }
    }
    pos = fld.next_off;

    /* 8. Optional [1] issuerUniqueID (0x81), [2] subjectUniqueID (0x82), [3] extensions (0xA3) */
    while (pos < tbs.next_off) {
        if (omnisu_der_read_tlv(buf, pos, tbs.next_off, &fld) != 0)
            return -EBADMSG;
        if (fld.tag != 0x81U && fld.tag != 0x82U && fld.tag != 0xA3U)
            return -EBADMSG;
        if (fld.tag <= last_opt_tag)
            return -EBADMSG;
        last_opt_tag = fld.tag;

        if (fld.tag == 0x81U || fld.tag == 0x82U) {
            if (ver_num < 1U || fld.val_len < 1U || buf[fld.val_off] > 7U)
                return -EBADMSG;
        } else if (fld.tag == 0xA3U) {
            struct omnisu_der_tlv ext_seq;
            size_t epos;

            if (ver_num != 2U)
                return -EBADMSG;
            if (omnisu_der_read_tlv(buf, fld.val_off, fld.next_off, &ext_seq) != 0 ||
                ext_seq.tag != 0x30U || ext_seq.next_off != fld.next_off)
                return -EBADMSG;
            epos = ext_seq.val_off;
            while (epos < ext_seq.next_off) {
                struct omnisu_der_tlv ext, eoid, eitem;

                if (omnisu_der_read_tlv(buf, epos, ext_seq.next_off, &ext) != 0 || ext.tag != 0x30U)
                    return -EBADMSG;
                if (omnisu_der_read_tlv(buf, ext.val_off, ext.next_off, &eoid) != 0 ||
                    omnisu_der_validate_oid(buf, &eoid) != 0)
                    return -EBADMSG;
                if (omnisu_der_read_tlv(buf, eoid.next_off, ext.next_off, &eitem) != 0)
                    return -EBADMSG;
                if (eitem.tag == 0x01U) {
                    if (eitem.val_len != 1U ||
                        (buf[eitem.val_off] != 0x00U && buf[eitem.val_off] != 0xFFU))
                        return -EBADMSG;
                    if (omnisu_der_read_tlv(buf, eitem.next_off, ext.next_off, &eitem) != 0)
                        return -EBADMSG;
                }
                if (eitem.tag != 0x04U || eitem.next_off != ext.next_off)
                    return -EBADMSG;

                if (omnisu_der_oid_equals(buf, &eoid, oid_ski, sizeof(oid_ski))) {
                    struct omnisu_der_tlv ski_oct;
                    if (seen_ski)
                        return -EBADMSG;
                    seen_ski = true;
                    if (omnisu_der_read_tlv(buf, eitem.val_off, eitem.next_off, &ski_oct) != 0 ||
                        ski_oct.tag != 0x04U || ski_oct.next_off != eitem.next_off ||
                        ski_oct.val_len == 0U)
                        return -EBADMSG;
                    out->ski_off = ski_oct.val_off;
                    out->ski_len = ski_oct.val_len;
                } else if (omnisu_der_oid_equals(buf, &eoid, oid_bc, sizeof(oid_bc))) {
                    struct omnisu_der_tlv bc_seq, bc_f;
                    size_t bpos;

                    if (out->has_bc)
                        return -EBADMSG; /* Reject duplicate BasicConstraints smuggling */
                    out->has_bc = true;
                    if (omnisu_der_read_tlv(buf, eitem.val_off, eitem.next_off, &bc_seq) != 0 ||
                        bc_seq.tag != 0x30U || bc_seq.next_off != eitem.next_off)
                        return -EBADMSG;
                    bpos = bc_seq.val_off;
                    if (bpos < bc_seq.next_off) {
                        if (omnisu_der_read_tlv(buf, bpos, bc_seq.next_off, &bc_f) != 0)
                            return -EBADMSG;
                        if (bc_f.tag == 0x01U) {
                            if (bc_f.val_len != 1U ||
                                (buf[bc_f.val_off] != 0x00U && buf[bc_f.val_off] != 0xFFU))
                                return -EBADMSG;
                            out->bc_is_ca = (buf[bc_f.val_off] == 0xFFU);
                            bpos = bc_f.next_off;
                            if (bpos < bc_seq.next_off) {
                                if (!out->bc_is_ca)
                                    return -EBADMSG;
                                if (omnisu_der_read_tlv(buf, bpos, bc_seq.next_off, &bc_f) != 0 ||
                                    bc_f.next_off != bc_seq.next_off ||
                                    omnisu_der_read_u32(buf, &bc_f, &out->pathlen) != 0 ||
                                    out->pathlen > 16U)
                                    return -EBADMSG;
                                out->has_pathlen = true;
                            }
                        } else {
                            return -EBADMSG;
                        }
                    }
                } else if (omnisu_der_oid_equals(buf, &eoid, oid_ku, sizeof(oid_ku))) {
                    struct omnisu_der_tlv ku_bs;
                    __u8 unused, last_b, b0;

                    if (out->has_ku)
                        return -EBADMSG; /* Reject duplicate KeyUsage smuggling */
                    out->has_ku = true;
                    if (omnisu_der_read_tlv(buf, eitem.val_off, eitem.next_off, &ku_bs) != 0 ||
                        ku_bs.tag != 0x03U || ku_bs.next_off != eitem.next_off ||
                        ku_bs.val_len < 2U || ku_bs.val_len > 3U)
                        return -EBADMSG;
                    unused = buf[ku_bs.val_off];
                    if (unused > 7U)
                        return -EBADMSG;
                    last_b = buf[ku_bs.val_off + ku_bs.val_len - 1U];
                    if (unused > 0U && (last_b & ((1U << unused) - 1U)) != 0U)
                        return -EBADMSG; /* Strict DER: unused trailing bits must be 0 */
                    b0 = buf[ku_bs.val_off + 1U];
                    out->ku_digital_sig = ((b0 & 0x80U) != 0U);
                    out->ku_key_cert_sign = ((b0 & 0x04U) != 0U);
                } else if (omnisu_der_oid_equals(buf, &eoid, oid_aki, sizeof(oid_aki))) {
                    struct omnisu_der_tlv aki_seq, aki_f;
                    size_t apos2;

                    if (out->has_aki)
                        return -EBADMSG; /* Reject duplicate AKI smuggling */
                    out->has_aki = true;
                    if (omnisu_der_read_tlv(buf, eitem.val_off, eitem.next_off, &aki_seq) != 0 ||
                        aki_seq.tag != 0x30U || aki_seq.next_off != eitem.next_off)
                        return -EBADMSG;
                    apos2 = aki_seq.val_off;
                    while (apos2 < aki_seq.next_off) {
                        if (omnisu_der_read_tlv(buf, apos2, aki_seq.next_off, &aki_f) != 0 ||
                            omnisu_der_validate_tree_strict(buf, &aki_f) != 0)
                            return -EBADMSG;
                        if (aki_f.tag == 0x80U && aki_f.val_len > 0U && out->aki_len == 0U) {
                            out->aki_off = aki_f.val_off;
                            out->aki_len = aki_f.val_len;
                        }
                        apos2 = aki_f.next_off;
                    }
                }
                epos = ext.next_off;
            }
        }
        pos = fld.next_off;
    }

    out->cert_off = cert_tlv->tlv_off;
    out->cert_len = cert_tlv->tlv_len;
    omnisu_hap_sha256(buf + out->cert_off, out->cert_len, out->sha256);
    return 0;
}

/* Verify asymmetric signature over pre-hashed digest using parsed X.509 issuer/signer cert */
static inline int omnisu_verify_digest_with_cert(const __u8 *cert_buf,
                                                const struct omnisu_cms_cert_ref *signer,
                                                const struct omnisu_sigalg_spec *sig_alg,
                                                enum omnisu_cms_hash_alg hash_alg,
                                                const __u8 *digest, size_t digest_len,
                                                const __u8 *sig_bytes, size_t sig_len,
                                                struct omnisu_crypto_ws *ws)
{
    if (!cert_buf || !signer || !sig_alg || !digest || !sig_bytes || !ws || sig_len == 0U)
        return -EBADMSG;

    if (sig_alg->kind == OMNISU_SIGALG_ECDSA) {
        enum omnisu_ec_curve curve = OMNISU_EC_NONE;
        struct omnisu_der_tlv seq, r_tlv, s_tlv;
        const __u8 *r_p, *s_p;
        size_t r_l, s_l;

        if (signer->pubkey_kind == OMNISU_PUBKEY_EC_P256)
            curve = OMNISU_EC_P256;
        else if (signer->pubkey_kind == OMNISU_PUBKEY_EC_P384)
            curve = OMNISU_EC_P384;
        else
            return -EBADMSG;
        if (sig_alg->ec_hint_curve != OMNISU_EC_NONE && sig_alg->ec_hint_curve != curve)
            return -EBADMSG;

        if (sig_len > 160U)
            return -EBADMSG;
        if (omnisu_der_read_tlv(sig_bytes, 0U, sig_len, &seq) != 0 ||
            seq.tag != 0x30U || (size_t)seq.next_off != sig_len)
            return -EBADMSG;
        if (omnisu_der_read_tlv(sig_bytes, seq.val_off, seq.next_off, &r_tlv) != 0 ||
            omnisu_der_validate_integer(sig_bytes, &r_tlv, true) != 0)
            return -EBADMSG;
        if (omnisu_der_read_tlv(sig_bytes, r_tlv.next_off, seq.next_off, &s_tlv) != 0 ||
            s_tlv.next_off != seq.next_off ||
            omnisu_der_validate_integer(sig_bytes, &s_tlv, true) != 0)
            return -EBADMSG;

        r_p = sig_bytes + r_tlv.val_off;
        r_l = r_tlv.val_len;
        if (r_l > 1U && r_p[0] == 0x00U) { r_p++; r_l--; }
        s_p = sig_bytes + s_tlv.val_off;
        s_l = s_tlv.val_len;
        if (s_l > 1U && s_p[0] == 0x00U) { s_p++; s_l--; }

        return omnisu_ecdsa_verify_raw_rs(curve,
                                         cert_buf + signer->pubkey_off, signer->pubkey_len,
                                         digest, digest_len, r_p, r_l, s_p, s_l, ws);
    }

    if (signer->pubkey_kind != OMNISU_PUBKEY_RSA && signer->pubkey_kind != OMNISU_PUBKEY_RSA_PSS)
        return -EBADMSG;

    if (sig_alg->kind == OMNISU_SIGALG_RSA_PKCS1) {
        /* RFC 4055 s3.1 / RFC 5756: id-RSASSA-PSS keys MUST NOT verify PKCS#1 v1.5 */
        if (signer->pubkey_kind == OMNISU_PUBKEY_RSA_PSS)
            return -EBADMSG;
        return omnisu_rsa_pkcs1v15_verify(cert_buf + signer->pubkey_off, signer->pubkey_len,
                                         signer->rsa_pub_exp, hash_alg,
                                         digest, digest_len, sig_bytes, sig_len, ws);
    }
    if (sig_alg->kind == OMNISU_SIGALG_RSA_PSS) {
        if (signer->pubkey_kind == OMNISU_PUBKEY_RSA_PSS && signer->has_spki_pss_params) {
            if (hash_alg != signer->spki_pss_params.hash_alg ||
                sig_alg->mgf_hash != signer->spki_pss_params.mgf_hash ||
                sig_alg->salt_len < signer->spki_pss_params.salt_len)
                return -EBADMSG;
        }
        return omnisu_rsa_pss_verify(cert_buf + signer->pubkey_off, signer->pubkey_len,
                                    signer->rsa_pub_exp, hash_alg,
                                    sig_alg->mgf_hash, sig_alg->salt_len,
                                    digest, digest_len, sig_bytes, sig_len, ws);
    }
    return -EBADMSG;
}

static inline int omnisu_verify_cert_tbs_by_issuer(const __u8 *child_buf,
                                                  const struct omnisu_cms_cert_ref *child,
                                                  const __u8 *issuer_buf,
                                                  const struct omnisu_cms_cert_ref *issuer,
                                                  struct omnisu_crypto_ws *ws)
{
    __u8 tbs_digest[64];
    size_t hlen = omnisu_hash_alg_len(child->sig_alg.hash_alg);

    if (hlen == 0U)
        return -EBADMSG;
    if (omnisu_hap_hash_oneshot(child->sig_alg.hash_alg,
                               child_buf + child->tbs_off, child->tbs_len,
                               tbs_digest) != 0)
        return -EBADMSG;
    return omnisu_verify_digest_with_cert(issuer_buf, issuer, &child->sig_alg,
                                         child->sig_alg.hash_alg,
                                         tbs_digest, hlen,
                                         child_buf + child->sig_val_off, child->sig_val_len,
                                         ws);
}

static inline bool omnisu_cert_name_eq(const __u8 *b1, __u32 o1, __u32 l1,
                                      const __u8 *b2, __u32 o2, __u32 l2)
{
    return l1 == l2 && l1 > 0U && memcmp(b1 + o1, b2 + o2, l1) == 0;
}

static inline int omnisu_cert_check_validity(const struct omnisu_cms_cert_ref *cert,
                                            __s64 now_epoch)
{
    if (now_epoch <= 0)
        return 0;
    if (!cert)
        return -EBADMSG;
    if (now_epoch < cert->not_before_epoch || now_epoch > cert->not_after_epoch)
        return -EKEYEXPIRED;
    return 0;
}

/*
 * Complete X.509 Certificate Chain Verification (leaf -> intermediate -> [root/anchor]):
 *   - Forbids self-signed orphan leaf certs (leaf MUST be signed by a distinct CA).
 *   - Enforces BasicConstraints (leaf !cA; CA cA=TRUE + pathLenConstraint).
 *   - Enforces KeyUsage (leaf digitalSignature if present; CA keyCertSign required).
 *   - Cryptographically verifies every TBSCertificate signature along the chain
 *     (and root CA self-signature when a self-signed root is included).
 *   - Enforces wall-clock validity (notBefore <= now <= notAfter) across every cert
 *     in the chain and anchor whenever now_epoch > 0.
 *   - Rejects orphan/unused certificates stuffed into CertificateSet.
 *   - Enforces mandatory trust-anchor termination when require_anchor is true.
 */
static inline int omnisu_cms_verify_cert_chain_ex(const __u8 *cms_der,
                                                 const struct omnisu_cms_cert_ref *certs,
                                                 size_t cert_cnt, size_t leaf_idx,
                                                 const __u8 *anchor_der,
                                                 const struct omnisu_cms_cert_ref *anchor_cert,
                                                 __s64 now_epoch, bool require_anchor,
                                                 struct omnisu_crypto_ws *ws,
                                                 __u32 *out_chain_depth,
                                                 bool *out_reached_anchor,
                                                 __u8 out_top_ca_sha256[32])
{
    const struct omnisu_cms_cert_ref *cur;
    __u32 visited_mask = 0U;
    __u32 visited_cnt = 0U;
    __u32 verified_links = 0U;
    __u32 interm_cas = 0U;
    bool reached_anchor = false;
    size_t step;

    if (out_reached_anchor)
        *out_reached_anchor = false;
    if (!cms_der || !certs || cert_cnt == 0U || leaf_idx >= cert_cnt || !ws)
        return -EBADMSG;
    if (require_anchor && (!anchor_der || !anchor_cert))
        return -EACCES;
    if (anchor_der && anchor_cert && omnisu_cert_check_validity(anchor_cert, now_epoch) != 0)
        return -EKEYEXPIRED;

    cur = &certs[leaf_idx];
    /* Leaf end-entity checks */
    if (cur->bc_is_ca)
        return -EBADMSG; /* Leaf signing cert must not assert BasicConstraints CA:TRUE */
    if (cur->has_ku && !cur->ku_digital_sig)
        return -EBADMSG; /* Leaf KeyUsage present without digitalSignature */
    if (omnisu_cert_name_eq(cms_der, cur->issuer_off, cur->issuer_len,
                           cms_der, cur->subject_off, cur->subject_len))
        return -EBADMSG; /* Reject self-signed orphan leaf certificate bypass */
    if (omnisu_cert_check_validity(cur, now_epoch) != 0)
        return -EKEYEXPIRED;

    visited_mask = (1U << leaf_idx);
    visited_cnt = 1U;
    memcpy(out_top_ca_sha256, cur->sha256, 32U);

    for (step = 0U; step < OMNISU_CMS_MAX_CERTS; step++) {
        size_t j, match_parent = 0U, parent_hits = 0U;
        const struct omnisu_cms_cert_ref *parent;

        for (j = 0U; j < cert_cnt; j++) {
            if (omnisu_cert_name_eq(cms_der, cur->issuer_off, cur->issuer_len,
                                   cms_der, certs[j].subject_off, certs[j].subject_len)) {
                if ((visited_mask & (1U << j)) != 0U)
                    return -EBADMSG; /* Reject cyclic certificate chain (A -> B -> A) */
                match_parent = j;
                parent_hits++;
            }
        }

        if (parent_hits > 1U)
            return -EBADMSG; /* Reject ambiguous duplicate-subject issuer smuggling */

        if (parent_hits == 0U) {
            if (anchor_der && anchor_cert &&
                omnisu_cert_name_eq(cms_der, cur->issuer_off, cur->issuer_len,
                                   anchor_der, anchor_cert->subject_off, anchor_cert->subject_len)) {
                if (!anchor_cert->has_bc || !anchor_cert->bc_is_ca ||
                    !anchor_cert->has_ku || !anchor_cert->ku_key_cert_sign)
                    return -EBADMSG;
                if (anchor_cert->has_pathlen && interm_cas > anchor_cert->pathlen)
                    return -EBADMSG;
                if (omnisu_verify_cert_tbs_by_issuer(cms_der, cur, anchor_der, anchor_cert, ws) != 0)
                    return -EBADMSG;
                verified_links++;
                reached_anchor = true;
                memcpy(out_top_ca_sha256, anchor_cert->sha256, 32U);
            }
            break;
        }

        parent = &certs[match_parent];
        if (!parent->has_bc || !parent->bc_is_ca)
            return -EBADMSG; /* Issuer lacks BasicConstraints CA:TRUE */
        if (!parent->has_ku || !parent->ku_key_cert_sign)
            return -EBADMSG; /* Issuer lacks KeyUsage keyCertSign */
        if (parent->has_pathlen && interm_cas > parent->pathlen)
            return -EBADMSG; /* pathLenConstraint exceeded */
        if (omnisu_cert_check_validity(parent, now_epoch) != 0)
            return -EKEYEXPIRED;

        if (omnisu_verify_cert_tbs_by_issuer(cms_der, cur, cms_der, parent, ws) != 0)
            return -EBADMSG;

        visited_mask |= (1U << match_parent);
        visited_cnt++;
        verified_links++;
        memcpy(out_top_ca_sha256, parent->sha256, 32U);

        if (anchor_der && anchor_cert &&
            omnisu_hap_ct_memeq(parent->sha256, anchor_cert->sha256, 32U))
            reached_anchor = true;

        if (omnisu_cert_name_eq(cms_der, parent->issuer_off, parent->issuer_len,
                               cms_der, parent->subject_off, parent->subject_len) ||
            (parent->has_aki && parent->aki_len > 0U && parent->ski_len == parent->aki_len &&
             memcmp(cms_der + parent->aki_off, cms_der + parent->ski_off, parent->aki_len) == 0)) {
            /* Self-signed root CA inside CMS (by DN or AKI==SKI): verify its own self-signature too */
            if (!omnisu_cert_name_eq(cms_der, parent->issuer_off, parent->issuer_len,
                                    cms_der, parent->subject_off, parent->subject_len))
                return -EBADMSG; /* Reject tampered issuer DN on AKI==SKI self-issued cert */
            if (omnisu_verify_cert_tbs_by_issuer(cms_der, parent, cms_der, parent, ws) != 0)
                return -EBADMSG;
            if ((anchor_der && anchor_cert && !reached_anchor) || (require_anchor && !reached_anchor))
                return -EACCES;
            break;
        }

        interm_cas++;
        cur = parent;
    }

    if (verified_links < 1U)
        return -EBADMSG; /* Leaf was never cryptographically verified by a CA */
    if (visited_cnt != cert_cnt)
        return -EBADMSG; /* Reject orphan/stuffed certificates outside the verified chain */
    if ((anchor_der && anchor_cert && !reached_anchor) || (require_anchor && !reached_anchor))
        return -EACCES;  /* Chain did not terminate at pinned trust anchor */

    if (out_reached_anchor)
        *out_reached_anchor = reached_anchor;
    *out_chain_depth = verified_links + 1U;
    return 0;
}

static inline int omnisu_cms_verify_cert_chain(const __u8 *cms_der,
                                              const struct omnisu_cms_cert_ref *certs,
                                              size_t cert_cnt, size_t leaf_idx,
                                              const __u8 *anchor_der,
                                              const struct omnisu_cms_cert_ref *anchor_cert,
                                              struct omnisu_crypto_ws *ws,
                                              __u32 *out_chain_depth,
                                              __u8 out_top_ca_sha256[32])
{
    return omnisu_cms_verify_cert_chain_ex(cms_der, certs, cert_cnt, leaf_idx,
                                          anchor_der, anchor_cert, 0, false,
                                          ws, out_chain_depth, NULL, out_top_ca_sha256);
}

/* Strict Anti-Stuffing + Complete Cryptographic CMS/PKCS#7 SignedData Verifier (with S4-C opts) */
static inline int omnisu_cms_parse_signed_data_opts(const __u8 *cms_der, size_t cms_len,
                                                   const struct omnisu_cms_verify_opts *opts,
                                                   struct omnisu_cms_verify_result *out)
{
    static const __u8 oid_signed_data[]  = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02 };
    static const __u8 oid_id_data[]      = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01 };
    static const __u8 oid_attr_ctype[]   = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03 };
    static const __u8 oid_attr_mdigest[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04 };
    const __u8 *trust_anchor_der = opts ? opts->trust_anchor_der : NULL;
    size_t trust_anchor_len = opts ? opts->trust_anchor_len : 0U;
    __s64 now_epoch = opts ? opts->now_epoch : 0;
    bool require_anchor = opts && ((opts->flags & OMNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR) != 0U);
    struct omnisu_cms_work *work = NULL;
    struct omnisu_der_tlv ci, ct_oid, ci_ctx, sd;
    struct omnisu_der_tlv sd_ver, dig_set, eci, fld;
    struct omnisu_der_tlv dig_oids[4];
    size_t dig_oid_cnt = 0U;
    size_t cert_cnt = 0U;
    size_t pos;
    __u8 sd_version = 0U;
    bool has_econtent = false;
    __u32 econtent_off = 0U;
    __u32 econtent_len = 0U;
    bool has_certs = false;
    bool has_crls = false;
    bool has_signers = false;
    bool has_anchor = false;
    int rc = -EBADMSG;

    if (!cms_der || !out || cms_len < 32U || cms_len > OMNISU_CMS_MAX_DER_LEN)
        return -EBADMSG;
    memset(out, 0, sizeof(*out));
    if (opts && (opts->flags & ~OMNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR) != 0U)
        return -EINVAL;
    if (now_epoch < 0)
        return -EINVAL;
    if (require_anchor && (!trust_anchor_der || trust_anchor_len == 0U))
        return -EACCES;

    work = omnisu_cms_work_alloc();
    if (!work)
        return -ENOMEM;

    if (trust_anchor_der && trust_anchor_len > 0U) {
        struct omnisu_der_tlv a_tlv;
        if (trust_anchor_len > OMNISU_CMS_MAX_DER_LEN ||
            omnisu_der_read_tlv(trust_anchor_der, 0U, trust_anchor_len, &a_tlv) != 0 ||
            (size_t)a_tlv.next_off != trust_anchor_len ||
            omnisu_x509_parse_cert_strict(trust_anchor_der, &a_tlv, &work->anchor) != 0) {
            rc = -EBADMSG;
            goto cleanup;
        }
        has_anchor = true;
    }

    /* 1. Outer ContentInfo: exact zero-slack coverage */
    if (omnisu_der_read_tlv(cms_der, 0U, cms_len, &ci) != 0 ||
        ci.tag != 0x30U || (size_t)ci.next_off != cms_len)
        goto cleanup;
    if (omnisu_der_read_tlv(cms_der, ci.val_off, ci.next_off, &ct_oid) != 0 ||
        !omnisu_der_oid_equals(cms_der, &ct_oid, oid_signed_data, sizeof(oid_signed_data)))
        goto cleanup;
    if (omnisu_der_read_tlv(cms_der, ct_oid.next_off, ci.next_off, &ci_ctx) != 0 ||
        ci_ctx.tag != 0xA0U || ci_ctx.next_off != ci.next_off)
        goto cleanup;

    /* 2. SignedData SEQUENCE */
    if (omnisu_der_read_tlv(cms_der, ci_ctx.val_off, ci_ctx.next_off, &sd) != 0 ||
        sd.tag != 0x30U || sd.next_off != ci_ctx.next_off)
        goto cleanup;

    /* 2a. version (1 or 3) */
    if (omnisu_der_read_tlv(cms_der, sd.val_off, sd.next_off, &sd_ver) != 0 ||
        omnisu_der_validate_integer(cms_der, &sd_ver, true) != 0 ||
        sd_ver.val_len != 1U ||
        (cms_der[sd_ver.val_off] != 1U && cms_der[sd_ver.val_off] != 3U))
        goto cleanup;
    sd_version = cms_der[sd_ver.val_off];

    /* 2b. digestAlgorithms SET */
    if (omnisu_der_read_tlv(cms_der, sd_ver.next_off, sd.next_off, &dig_set) != 0 ||
        dig_set.tag != 0x31U || dig_set.val_len == 0U)
        goto cleanup;
    pos = dig_set.val_off;
    while (pos < dig_set.next_off) {
        struct omnisu_der_tlv dalg, doid;
        size_t prev;
        if (dig_oid_cnt >= 4U)
            goto cleanup;
        if (omnisu_der_read_tlv(cms_der, pos, dig_set.next_off, &dalg) != 0 ||
            omnisu_der_validate_alg_id_ex(cms_der, &dalg, &doid, true) != 0 ||
            omnisu_cms_digest_oid_len(cms_der, &doid, NULL) < 0)
            goto cleanup;
        for (prev = 0U; prev < dig_oid_cnt; prev++) {
            if (dig_oids[prev].val_len == doid.val_len &&
                memcmp(cms_der + dig_oids[prev].val_off, cms_der + doid.val_off, doid.val_len) == 0)
                goto cleanup;
        }
        dig_oids[dig_oid_cnt++] = doid;
        pos = dalg.next_off;
    }
    if (dig_oid_cnt == 0U)
        goto cleanup;

    /* 2c. encapContentInfo SEQUENCE */
    if (omnisu_der_read_tlv(cms_der, dig_set.next_off, sd.next_off, &eci) != 0 ||
        eci.tag != 0x30U)
        goto cleanup;
    {
        struct omnisu_der_tlv eoid, ectx, eoct;
        if (omnisu_der_read_tlv(cms_der, eci.val_off, eci.next_off, &eoid) != 0 ||
            !omnisu_der_oid_equals(cms_der, &eoid, oid_id_data, sizeof(oid_id_data)))
            goto cleanup;
        if (eoid.next_off < eci.next_off) {
            if (omnisu_der_read_tlv(cms_der, eoid.next_off, eci.next_off, &ectx) != 0 ||
                ectx.tag != 0xA0U || ectx.next_off != eci.next_off)
                goto cleanup;
            if (omnisu_der_read_tlv(cms_der, ectx.val_off, ectx.next_off, &eoct) != 0 ||
                eoct.tag != 0x04U || eoct.next_off != ectx.next_off)
                goto cleanup;
            has_econtent = true;
            econtent_off = eoct.val_off;
            econtent_len = eoct.val_len;
        }
    }

    pos = eci.next_off;
    /* 2d. [0] IMPLICIT certificates, optional [1] crls, SET signerInfos */
    while (pos < sd.next_off) {
        if (omnisu_der_read_tlv(cms_der, pos, sd.next_off, &fld) != 0)
            goto cleanup;

        if (fld.tag == 0xA0U) {
            size_t cpos;
            if (has_certs || has_signers || fld.val_len == 0U)
                goto cleanup;
            has_certs = true;
            cpos = fld.val_off;
            while (cpos < fld.next_off) {
                struct omnisu_der_tlv cert_tlv;
                size_t prev;
                if (cert_cnt >= OMNISU_CMS_MAX_CERTS)
                    goto cleanup;
                if (omnisu_der_read_tlv(cms_der, cpos, fld.next_off, &cert_tlv) != 0 ||
                    omnisu_x509_parse_cert_strict(cms_der, &cert_tlv, &work->certs[cert_cnt]) != 0)
                    goto cleanup;
                for (prev = 0U; prev < cert_cnt; prev++) {
                    if (omnisu_hap_ct_memeq(work->certs[prev].sha256, work->certs[cert_cnt].sha256, 32U))
                        goto cleanup;
                }
                cert_cnt++;
                cpos = cert_tlv.next_off;
            }
        } else if (fld.tag == 0xA1U) {
            size_t rpos = fld.val_off;
            if (has_crls || has_signers)
                goto cleanup;
            has_crls = true;
            while (rpos < fld.next_off) {
                struct omnisu_der_tlv crl_tlv;
                if (omnisu_der_read_tlv(cms_der, rpos, fld.next_off, &crl_tlv) != 0 ||
                    omnisu_der_validate_tree_strict(cms_der, &crl_tlv) != 0)
                    goto cleanup;
                rpos = crl_tlv.next_off;
            }
        } else if (fld.tag == 0x31U) {
            struct omnisu_der_tlv si, si_ver, sid, si_dalg, si_doid, si_sa, si_salg, si_sig;
            struct omnisu_sigalg_spec si_spec;
            size_t spos;
            int expected_dig_len;
            enum omnisu_cms_hash_alg hash_alg = OMNISU_HASH_NONE;
            bool dig_in_set = false;
            bool seen_signed_attrs = false;
            bool seen_ctype = false;
            bool seen_mdigest = false;
            __u32 md_len = 0U;
            size_t attr_oid_cnt = 0U;
            size_t match_cnt = 0U;
            size_t match_idx = 0U;
            size_t j;
            __u32 chain_depth = 0U;
            __u8 top_ca_sha[32];

            if (has_signers || !has_certs || cert_cnt == 0U || fld.next_off != sd.next_off)
                goto cleanup;
            has_signers = true;

            if (omnisu_der_read_tlv(cms_der, fld.val_off, fld.next_off, &si) != 0 ||
                si.tag != 0x30U || si.next_off != fld.next_off)
                goto cleanup;

            if (omnisu_der_read_tlv(cms_der, si.val_off, si.next_off, &si_ver) != 0 ||
                omnisu_der_validate_integer(cms_der, &si_ver, true) != 0 ||
                si_ver.val_len != 1U ||
                (cms_der[si_ver.val_off] != 1U && cms_der[si_ver.val_off] != 3U))
                goto cleanup;
            if (cms_der[si_ver.val_off] == 3U && sd_version != 3U)
                goto cleanup;

            if (omnisu_der_read_tlv(cms_der, si_ver.next_off, si.next_off, &sid) != 0)
                goto cleanup;
            if (cms_der[si_ver.val_off] == 1U) {
                struct omnisu_der_tlv sid_iss, sid_ser;
                if (sid.tag != 0x30U)
                    goto cleanup;
                if (omnisu_der_read_tlv(cms_der, sid.val_off, sid.next_off, &sid_iss) != 0 ||
                    omnisu_der_validate_name(cms_der, &sid_iss) != 0)
                    goto cleanup;
                if (omnisu_der_read_tlv(cms_der, sid_iss.next_off, sid.next_off, &sid_ser) != 0 ||
                    omnisu_der_validate_integer(cms_der, &sid_ser, false) != 0 ||
                    sid_ser.next_off != sid.next_off)
                    goto cleanup;
                for (j = 0U; j < cert_cnt; j++) {
                    if (work->certs[j].issuer_len == sid_iss.tlv_len &&
                        work->certs[j].serial_len == sid_ser.tlv_len &&
                        memcmp(cms_der + work->certs[j].issuer_off, cms_der + sid_iss.tlv_off, sid_iss.tlv_len) == 0 &&
                        memcmp(cms_der + work->certs[j].serial_off, cms_der + sid_ser.tlv_off, sid_ser.tlv_len) == 0) {
                        match_idx = j;
                        match_cnt++;
                    }
                }
            } else {
                if (sid.tag != 0x80U || sid.val_len == 0U || sid.val_len > 64U)
                    goto cleanup;
                for (j = 0U; j < cert_cnt; j++) {
                    if (work->certs[j].ski_len == sid.val_len &&
                        memcmp(cms_der + work->certs[j].ski_off, cms_der + sid.val_off, sid.val_len) == 0) {
                        match_idx = j;
                        match_cnt++;
                    }
                }
            }
            if (match_cnt != 1U)
                goto cleanup;

            if (omnisu_der_read_tlv(cms_der, sid.next_off, si.next_off, &si_dalg) != 0 ||
                omnisu_der_validate_alg_id_ex(cms_der, &si_dalg, &si_doid, true) != 0)
                goto cleanup;
            expected_dig_len = omnisu_cms_digest_oid_len(cms_der, &si_doid, &hash_alg);
            if (expected_dig_len < 0 || hash_alg == OMNISU_HASH_NONE)
                goto cleanup;
            for (j = 0U; j < dig_oid_cnt; j++) {
                if (dig_oids[j].val_len == si_doid.val_len &&
                    memcmp(cms_der + dig_oids[j].val_off, cms_der + si_doid.val_off, si_doid.val_len) == 0) {
                    dig_in_set = true;
                    break;
                }
            }
            if (!dig_in_set)
                goto cleanup;

            spos = si_dalg.next_off;
            if (omnisu_der_read_tlv(cms_der, spos, si.next_off, &si_salg) != 0)
                goto cleanup;

            if (si_salg.tag == 0xA0U) {
                size_t apos = si_salg.val_off;
                __u32 prev_attr_off = 0U;
                __u32 prev_attr_len = 0U;
                si_sa = si_salg;
                seen_signed_attrs = true;
                if (si_sa.val_len == 0U)
                    goto cleanup;
                while (apos < si_sa.next_off) {
                    struct omnisu_der_tlv attr, aoid, aset;
                    if (omnisu_der_read_tlv(cms_der, apos, si_sa.next_off, &attr) != 0 ||
                        attr.tag != 0x30U)
                        goto cleanup;
                    /* X.690 s11.6: DER SET OF signedAttrs MUST be strictly ascending in octet order */
                    if (prev_attr_len > 0U) {
                        size_t min_l = (prev_attr_len < attr.tlv_len) ? (size_t)prev_attr_len : (size_t)attr.tlv_len;
                        int cmp = memcmp(cms_der + prev_attr_off, cms_der + attr.tlv_off, min_l);
                        if (cmp > 0 || (cmp == 0 && prev_attr_len >= attr.tlv_len))
                            goto cleanup;
                    }
                    prev_attr_off = attr.tlv_off;
                    prev_attr_len = attr.tlv_len;
                    if (omnisu_der_read_tlv(cms_der, attr.val_off, attr.next_off, &aoid) != 0 ||
                        omnisu_der_validate_oid(cms_der, &aoid) != 0)
                        goto cleanup;
                    if (omnisu_der_read_tlv(cms_der, aoid.next_off, attr.next_off, &aset) != 0 ||
                        aset.tag != 0x31U || aset.val_len == 0U || aset.next_off != attr.next_off)
                        goto cleanup;

                    /* RFC 5652 s5.3: signedAttrs MUST NOT contain duplicate attribute OIDs */
                    if (attr_oid_cnt >= 16U)
                        goto cleanup;
                    for (j = 0U; j < attr_oid_cnt; j++) {
                        if (work->seen_attr_oids[j].val_len == aoid.val_len &&
                            memcmp(cms_der + work->seen_attr_oids[j].val_off,
                                   cms_der + aoid.val_off, aoid.val_len) == 0)
                            goto cleanup;
                    }
                    work->seen_attr_oids[attr_oid_cnt++] = aoid;

                    if (omnisu_der_oid_equals(cms_der, &aoid, oid_attr_ctype, sizeof(oid_attr_ctype))) {
                        struct omnisu_der_tlv cval;
                        if (seen_ctype)
                            goto cleanup;
                        seen_ctype = true;
                        if (omnisu_der_read_tlv(cms_der, aset.val_off, aset.next_off, &cval) != 0 ||
                            cval.next_off != aset.next_off ||
                            !omnisu_der_oid_equals(cms_der, &cval, oid_id_data, sizeof(oid_id_data)))
                            goto cleanup;
                    } else if (omnisu_der_oid_equals(cms_der, &aoid, oid_attr_mdigest, sizeof(oid_attr_mdigest))) {
                        struct omnisu_der_tlv dval;
                        if (seen_mdigest)
                            goto cleanup;
                        seen_mdigest = true;
                        if (omnisu_der_read_tlv(cms_der, aset.val_off, aset.next_off, &dval) != 0 ||
                            dval.tag != 0x04U || dval.next_off != aset.next_off ||
                            dval.val_len != (__u32)expected_dig_len)
                            goto cleanup;
                        memcpy(work->md_expected, cms_der + dval.val_off, dval.val_len);
                        md_len = dval.val_len;
                    } else {
                        size_t vpos = aset.val_off;
                        while (vpos < aset.next_off) {
                            struct omnisu_der_tlv vitem;
                            if (omnisu_der_read_tlv(cms_der, vpos, aset.next_off, &vitem) != 0 ||
                                omnisu_der_validate_tree_strict(cms_der, &vitem) != 0)
                                goto cleanup;
                            vpos = vitem.next_off;
                        }
                    }
                    apos = attr.next_off;
                }
                if (!seen_ctype || !seen_mdigest)
                    goto cleanup;
                if (omnisu_der_read_tlv(cms_der, si_sa.next_off, si.next_off, &si_salg) != 0)
                    goto cleanup;
            }

            /* Require signedAttrs for complete authenticated CMS binding */
            if (!seen_signed_attrs)
                goto cleanup;

            if (omnisu_der_parse_sig_alg(cms_der, &si_salg, true, &si_spec) != 0)
                goto cleanup;
            if (si_spec.hash_alg != OMNISU_HASH_NONE && si_spec.hash_alg != hash_alg)
                goto cleanup; /* Reject digestAlgorithm vs signatureAlgorithm mismatch */

            if (omnisu_der_read_tlv(cms_der, si_salg.next_off, si.next_off, &si_sig) != 0 ||
                si_sig.tag != 0x04U || si_sig.val_len < 32U || si_sig.val_len > 1024U)
                goto cleanup;
            if (si_sig.next_off < si.next_off) {
                struct omnisu_der_tlv uattr;
                size_t upos;
                if (omnisu_der_read_tlv(cms_der, si_sig.next_off, si.next_off, &uattr) != 0 ||
                    uattr.tag != 0xA1U || uattr.next_off != si.next_off)
                    goto cleanup;
                upos = uattr.val_off;
                while (upos < uattr.next_off) {
                    struct omnisu_der_tlv uitem;
                    if (omnisu_der_read_tlv(cms_der, upos, uattr.next_off, &uitem) != 0 ||
                        omnisu_der_validate_tree_strict(cms_der, &uitem) != 0)
                        goto cleanup;
                    upos = uitem.next_off;
                }
            }

            /* 1) Fail-closed eContent digest check against signedAttrs.messageDigest */
            if (has_econtent) {
                if (!seen_mdigest || md_len != (__u32)expected_dig_len)
                    goto cleanup;
                if (omnisu_hap_hash_oneshot(hash_alg, cms_der + econtent_off, econtent_len,
                                           work->computed_digest) != 0)
                    goto cleanup;
                if (!omnisu_hap_ct_memeq(work->computed_digest, work->md_expected, md_len))
                    goto cleanup;
                out->econtent_digest_ok = true;
            }

            /*
             * 2) S3-A RFC 5652 s5.4: Re-encode signedAttrs implicit [0] (0xA0) as
             *    canonical DER EXPLICIT SET OF (0x31), hash streamingly, and verify
             *    SignerInfo.signature mathematically under leaf cert's public key!
             */
            {
                const __u8 set_tag = 0x31U;
                size_t len_bytes_n = (size_t)(si_sa.val_off - (si_sa.tlv_off + 1U));

                if (omnisu_hap_hash_init(&work->hash_ctx, hash_alg) != 0)
                    goto cleanup;
                omnisu_hap_hash_update(&work->hash_ctx, &set_tag, 1U);
                omnisu_hap_hash_update(&work->hash_ctx, cms_der + si_sa.tlv_off + 1U, len_bytes_n);
                omnisu_hap_hash_update(&work->hash_ctx, cms_der + si_sa.val_off, si_sa.val_len);
                omnisu_hap_hash_final(&work->hash_ctx, work->sa_digest);
            }
            if (omnisu_verify_digest_with_cert(cms_der, &work->certs[match_idx], &si_spec,
                                              hash_alg, work->sa_digest, (size_t)expected_dig_len,
                                              cms_der + si_sig.val_off, si_sig.val_len,
                                              &work->crypto) != 0)
                goto cleanup;
            out->sig_verified = true;

            /* 3) S3-A / S4-C Complete X.509 certificate chain + validity + trust-anchor verification */
            {
                bool reached_anchor = false;
                rc = omnisu_cms_verify_cert_chain_ex(cms_der, work->certs, cert_cnt, match_idx,
                                                    has_anchor ? trust_anchor_der : NULL,
                                                    has_anchor ? &work->anchor : NULL,
                                                    now_epoch, require_anchor,
                                                    &work->crypto, &chain_depth,
                                                    &reached_anchor, top_ca_sha);
                if (rc != 0)
                    goto cleanup;
                out->anchor_verified = reached_anchor;
                out->validity_checked = (now_epoch > 0);
            }
            out->chain_verified = true;
            out->chain_depth = chain_depth;
            memcpy(out->top_ca_sha256, top_ca_sha, 32U);

            out->cert_count = (__u32)cert_cnt;
            out->signer_count = 1U;
            out->leaf_cert_index = (__u32)match_idx;
            out->leaf_not_before = work->certs[match_idx].not_before_epoch;
            out->leaf_not_after = work->certs[match_idx].not_after_epoch;
            out->econtent_present = has_econtent;
            out->econtent_off = econtent_off;
            out->econtent_len = econtent_len;
            out->leaf_cert_off = work->certs[match_idx].cert_off;
            out->leaf_cert_len = work->certs[match_idx].cert_len;
            out->cms_off = 0U;
            out->cms_len = cms_len;
            memcpy(out->leaf_cert_sha256, work->certs[match_idx].sha256, 32U);
        } else {
            goto cleanup;
        }

        pos = fld.next_off;
    }

    if (!has_certs || !has_signers || !out->sig_verified || !out->chain_verified) {
        rc = -EBADMSG;
        goto cleanup;
    }
    rc = 0;

cleanup:
    omnisu_cms_work_free(work);
    if (rc != 0)
        memset(out, 0, sizeof(*out));
    return rc;
}

static inline int omnisu_cms_parse_signed_data_ex(const __u8 *cms_der, size_t cms_len,
                                                 const __u8 *trust_anchor_der,
                                                 size_t trust_anchor_len,
                                                 struct omnisu_cms_verify_result *out)
{
    struct omnisu_cms_verify_opts opts;

    memset(&opts, 0, sizeof(opts));
    opts.trust_anchor_der = trust_anchor_der;
    opts.trust_anchor_len = trust_anchor_len;
    return omnisu_cms_parse_signed_data_opts(cms_der, cms_len, &opts, out);
}

static inline int omnisu_cms_parse_signed_data(const __u8 *cms_der, size_t cms_len,
                                              struct omnisu_cms_verify_result *out)
{
    return omnisu_cms_parse_signed_data_opts(cms_der, cms_len, NULL, out);
}

static inline bool omnisu_hap_subblock_type_allowed(__u32 stype)
{
    return stype == OMNISU_HAP_SUBBLOCK_APP_SIG ||
           stype == OMNISU_HAP_SUBBLOCK_PROPERTY ||
           stype == OMNISU_HAP_SUBBLOCK_PROFILE ||
           stype == OMNISU_HAP_SUBBLOCK_CODESIGN;
}

/* Streaming 1 MiB chunk helper for HarmonyOS HAP v2/v3 Merkle root (zero heap alloc) */
static inline int omnisu_hap_merkle_feed_segment(struct omnisu_hap_hash_ctx *outer,
                                                enum omnisu_cms_hash_alg alg,
                                                const __u8 *seg, size_t seg_len)
{
    size_t hlen = omnisu_hash_alg_len(alg);
    size_t off = 0U;

    if (hlen == 0U)
        return -EINVAL;
    while (off < seg_len) {
        size_t rem = seg_len - off;
        size_t clen = (rem > OMNISU_HAP_MERKLE_CHUNK_BYTES) ? OMNISU_HAP_MERKLE_CHUNK_BYTES : rem;
        struct omnisu_hap_hash_ctx chunk_ctx;
        __u8 chdr[5];
        __u8 cdig[64];

        chdr[0] = 0xA5U;
        omnisu_hap_store_le32(chdr + 1U, (__u32)clen);
        if (omnisu_hap_hash_init(&chunk_ctx, alg) != 0)
            return -EINVAL;
        omnisu_hap_hash_update(&chunk_ctx, chdr, 5U);
        omnisu_hap_hash_update(&chunk_ctx, seg + off, clen);
        omnisu_hap_hash_final(&chunk_ctx, cdig);
        omnisu_hap_hash_update(outer, cdig, hlen);
        off += clen;
    }
    return 0;
}

static inline __u32 omnisu_hap_count_chunks(size_t len)
{
    if (len == 0U)
        return 0U;
    return (__u32)((len + OMNISU_HAP_MERKLE_CHUNK_BYTES - 1U) / OMNISU_HAP_MERKLE_CHUNK_BYTES);
}

static inline int omnisu_hap_sign_alg_to_hash(__u32 sign_alg,
                                             enum omnisu_cms_hash_alg *out_alg,
                                             __u32 *out_dlen)
{
    switch (sign_alg) {
    case 0x0001U: /* SHA256withRSA */
    case 0x0101U: /* SHA256withRSA/PSS */
    case 0x0201U: /* SHA256withECDSA */
        *out_alg = OMNISU_HASH_SHA256;
        *out_dlen = 32U;
        return 0;
    case 0x0002U: /* SHA384withRSA */
    case 0x0102U: /* SHA384withRSA/PSS */
    case 0x0202U: /* SHA384withECDSA */
        *out_alg = OMNISU_HASH_SHA384;
        *out_dlen = 48U;
        return 0;
    case 0x0003U: /* SHA512withRSA */
    case 0x0103U: /* SHA512withRSA/PSS */
    case 0x0203U: /* SHA512withECDSA */
        *out_alg = OMNISU_HASH_SHA512;
        *out_dlen = 64U;
        return 0;
    default:
        return -EBADMSG;
    }
}

/* Verify HarmonyOS HAP v2/v3 ContentDigestBlock inside AppSig eContent against entire HAP */
static inline int omnisu_hap_verify_merkle_econtent(const __u8 *hap_buf,
                                                   size_t sb_start, size_t cd_off,
                                                   size_t eocd_off,
                                                   const __u32 *types, const __u32 *offs,
                                                   const __u32 *lens, __u32 blk_cnt,
                                                   const __u8 *econtent, size_t econtent_len)
{
    __u32 ver, cnt, sz;
    size_t pos;
    __u32 idx;
    __u8 mod_eocd[OMNISU_HAP_ZIP_EOCD_MIN_LEN];
    __u32 total_chunks;
    __u32 seen_algs[4];

    if (!hap_buf || !econtent || econtent_len < 12U)
        return -EBADMSG;
    ver = omnisu_hap_le32(econtent + 0U);
    cnt = omnisu_hap_le32(econtent + 4U);
    sz  = omnisu_hap_le32(econtent + 8U);
    if ((ver != 2U && ver != 3U) || cnt == 0U || cnt > 4U ||
        (size_t)sz != econtent_len - 12U)
        return -EBADMSG;

    memcpy(mod_eocd, hap_buf + eocd_off, OMNISU_HAP_ZIP_EOCD_MIN_LEN);
    omnisu_hap_store_le32(mod_eocd + 16U, (__u32)sb_start);
    total_chunks = omnisu_hap_count_chunks(sb_start) +
                   omnisu_hap_count_chunks(eocd_off - cd_off) +
                   omnisu_hap_count_chunks(OMNISU_HAP_ZIP_EOCD_MIN_LEN);

    pos = 12U;
    for (idx = 0U; idx < cnt; idx++) {
        __u32 sign_alg, dlen, exp_dlen = 0U, prev_i;
        enum omnisu_cms_hash_alg alg = OMNISU_HASH_NONE;
        struct omnisu_hap_hash_ctx outer;
        __u8 top_hdr[5];
        __u8 computed[64];
        __u32 si;

        if (econtent_len - pos < 8U)
            return -EBADMSG;
        sign_alg = omnisu_hap_le32(econtent + pos);
        dlen = omnisu_hap_le32(econtent + pos + 4U);
        pos += 8U;
        for (prev_i = 0U; prev_i < idx; prev_i++) {
            if (seen_algs[prev_i] == sign_alg)
                return -EBADMSG; /* Reject duplicate sign_alg stuffing */
        }
        seen_algs[idx] = sign_alg;
        if (omnisu_hap_sign_alg_to_hash(sign_alg, &alg, &exp_dlen) != 0 ||
            dlen != exp_dlen || dlen > econtent_len - pos)
            return -EBADMSG;

        top_hdr[0] = 0x5AU;
        omnisu_hap_store_le32(top_hdr + 1U, total_chunks);
        if (omnisu_hap_hash_init(&outer, alg) != 0)
            return -EBADMSG;
        omnisu_hap_hash_update(&outer, top_hdr, 5U);

        if (omnisu_hap_merkle_feed_segment(&outer, alg, hap_buf, sb_start) != 0 ||
            omnisu_hap_merkle_feed_segment(&outer, alg, hap_buf + cd_off, eocd_off - cd_off) != 0 ||
            omnisu_hap_merkle_feed_segment(&outer, alg, mod_eocd, OMNISU_HAP_ZIP_EOCD_MIN_LEN) != 0)
            return -EBADMSG;

        for (si = 0U; si < blk_cnt; si++) {
            if (types[si] == OMNISU_HAP_SUBBLOCK_APP_SIG)
                continue;
            omnisu_hap_hash_update(&outer, hap_buf + sb_start + (size_t)offs[si], (size_t)lens[si]);
        }

        omnisu_hap_hash_final(&outer, computed);
        if (!omnisu_hap_ct_memeq(computed, econtent + pos, dlen))
            return -EBADMSG;
        pos += dlen;
    }

    if (pos != econtent_len)
        return -EBADMSG; /* Reject trailing garbage inside eContent */
    return 0;
}

/*
 * Strict Anti-Stuffing + Complete Cryptographic HarmonyOS .hap Container
 * (ZIP LFH + CD + EOCD + HAP Signing Block v2/v3 + CMS Crypto + Cert Chain +
 * Optional Trust Anchor & Wall-Clock Validity + 1 MiB Chunk Merkle Root) Verifier.
 */
static inline int omnisu_hap_parse_and_verify_opts(const __u8 *hap_buf, size_t hap_len,
                                                  const struct omnisu_cms_verify_opts *opts,
                                                  struct omnisu_cms_verify_result *out)
{
    static const char magic_v3[17] = "<hap sign block>";
    static const char magic_v2[17] = "HAP Sig Block 42";
    bool require_anchor = opts && ((opts->flags & OMNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR) != 0U);
    size_t eocd_off;
    __u16 disk_no, cd_disk, ent_disk, ent_tot, comment_len;
    __u32 cd_size, cd_off;
    __u32 blk_cnt, sb_ver;
    __u64 blk_sz64;
    size_t blk_sz, sb_start, table_bytes;
    __u32 types[OMNISU_HAP_MAX_SUBBLOCKS];
    __u32 offs[OMNISU_HAP_MAX_SUBBLOCKS];
    __u32 lens[OMNISU_HAP_MAX_SUBBLOCKS];
    __u64 payload_sum = 0ULL;
    bool found_app_sig = false;
    size_t app_sig_abs_off = 0U;
    size_t app_sig_len = 0U;
    bool found_profile = false;
    size_t profile_abs_off = 0U;
    size_t profile_len = 0U;
    __u32 i, j;
    int rc;

    if (!hap_buf || !out || hap_len < OMNISU_HAP_ZIP_EOCD_MIN_LEN + OMNISU_HAP_SB_HEADER_LEN + 30U)
        return -EBADMSG;
    memset(out, 0, sizeof(*out));
    if (opts && (opts->flags & ~OMNISU_CMS_VERIFY_OPT_REQUIRE_ANCHOR) != 0U)
        return -EINVAL;
    if (opts && opts->now_epoch < 0)
        return -EINVAL;
    if (require_anchor && (!opts->trust_anchor_der || opts->trust_anchor_len == 0U))
        return -EACCES;

    /* 1. Anti-stuffing: reject prepended garbage before ZIP LFH ("PK\x03\x04") */
    if (omnisu_hap_le32(hap_buf) != 0x04034B50U)
        return -EBADMSG;

    /* 2. Anti-stuffing: EOCD MUST sit at exact end-22 with comment_len == 0 */
    eocd_off = hap_len - OMNISU_HAP_ZIP_EOCD_MIN_LEN;
    if (omnisu_hap_le32(hap_buf + eocd_off) != 0x06054B50U)
        return -EBADMSG;
    disk_no     = omnisu_hap_le16(hap_buf + eocd_off + 4U);
    cd_disk     = omnisu_hap_le16(hap_buf + eocd_off + 6U);
    ent_disk    = omnisu_hap_le16(hap_buf + eocd_off + 8U);
    ent_tot     = omnisu_hap_le16(hap_buf + eocd_off + 10U);
    cd_size     = omnisu_hap_le32(hap_buf + eocd_off + 12U);
    cd_off      = omnisu_hap_le32(hap_buf + eocd_off + 16U);
    comment_len = omnisu_hap_le16(hap_buf + eocd_off + 20U);

    if (comment_len != 0U || disk_no != 0U || cd_disk != 0U ||
        ent_disk != ent_tot || ent_tot == 0U)
        return -EBADMSG;

    if ((size_t)cd_off > eocd_off || (size_t)cd_size < 46U ||
        (size_t)cd_size != (eocd_off - (size_t)cd_off))
        return -EBADMSG;
    if (omnisu_hap_le32(hap_buf + cd_off) != 0x02014B50U)
        return -EBADMSG;

    /* 3. Strict 32-byte HAP Signing Block v2/v3 header immediately preceding CD */
    if ((size_t)cd_off < OMNISU_HAP_SB_HEADER_LEN + 30U)
        return -EBADMSG;
    {
        const __u8 *hdr = hap_buf + ((size_t)cd_off - OMNISU_HAP_SB_HEADER_LEN);
        blk_cnt  = omnisu_hap_le32(hdr + 0U);
        blk_sz64 = omnisu_hap_le64(hdr + 4U);
        sb_ver   = omnisu_hap_le32(hdr + 28U);

        if (sb_ver == 3U) {
            if (memcmp(hdr + 12U, magic_v3, 16U) != 0)
                return -EBADMSG;
        } else if (sb_ver == 2U) {
            if (memcmp(hdr + 12U, magic_v2, 16U) != 0)
                return -EBADMSG;
        } else {
            return -EBADMSG;
        }
    }

    if (blk_cnt == 0U || blk_cnt > OMNISU_HAP_MAX_SUBBLOCKS)
        return -EBADMSG;
    table_bytes = (size_t)blk_cnt * 12U;
    if (blk_sz64 < (__u64)(table_bytes + OMNISU_HAP_SB_HEADER_LEN) ||
        blk_sz64 > (__u64)cd_off)
        return -EBADMSG;
    blk_sz = (size_t)blk_sz64;
    sb_start = (size_t)cd_off - blk_sz;
    if (sb_start < 30U)
        return -EBADMSG;

    /* 4. Strict ZIP Central Directory & Local File Header full anti-stuffing walk */
    {
        size_t cd_pos = (size_t)cd_off;
        size_t expect_lfh = 0U;
        __u32 ent_idx;

        for (ent_idx = 0U; ent_idx < (__u32)ent_tot; ent_idx++) {
            const __u8 *cd, *lfh;
            __u32 comp_sz, lfh_off;
            __u16 cd_fn, cd_ex, cd_cm, l_flags, l_fn, l_ex;
            size_t cd_ent_len, lfh_ent_len;

            if (cd_pos > eocd_off || eocd_off - cd_pos < 46U)
                return -EBADMSG;
            cd = hap_buf + cd_pos;
            if (omnisu_hap_le32(cd) != 0x02014B50U)
                return -EBADMSG;
            comp_sz = omnisu_hap_le32(cd + 20U);
            cd_fn   = omnisu_hap_le16(cd + 28U);
            cd_ex   = omnisu_hap_le16(cd + 30U);
            cd_cm   = omnisu_hap_le16(cd + 32U);
            lfh_off = omnisu_hap_le32(cd + 42U);

            cd_ent_len = 46U + (size_t)cd_fn + (size_t)cd_ex + (size_t)cd_cm;
            if (cd_ent_len > eocd_off - cd_pos)
                return -EBADMSG;

            if ((size_t)lfh_off != expect_lfh || expect_lfh > sb_start ||
                sb_start - expect_lfh < 30U)
                return -EBADMSG;
            lfh = hap_buf + expect_lfh;
            if (omnisu_hap_le32(lfh) != 0x04034B50U)
                return -EBADMSG;
            l_flags = omnisu_hap_le16(lfh + 6U);
            l_fn    = omnisu_hap_le16(lfh + 26U);
            l_ex    = omnisu_hap_le16(lfh + 28U);
            if (l_fn != cd_fn)
                return -EBADMSG;

            lfh_ent_len = 30U + (size_t)l_fn + (size_t)l_ex;
            if (lfh_ent_len > sb_start - expect_lfh)
                return -EBADMSG;
            if (cd_fn > 0U && memcmp(lfh + 30U, cd + 46U, cd_fn) != 0)
                return -EBADMSG;
            if ((size_t)comp_sz > (sb_start - expect_lfh) - lfh_ent_len)
                return -EBADMSG;
            lfh_ent_len += (size_t)comp_sz;

            if ((l_flags & 0x0008U) != 0U) {
                size_t rem = (sb_start - expect_lfh) - lfh_ent_len;
                if (rem >= 16U && omnisu_hap_le32(lfh + lfh_ent_len) == 0x08074B50U)
                    lfh_ent_len += 16U;
                else if (rem >= 12U)
                    lfh_ent_len += 12U;
                else
                    return -EBADMSG;
            }

            expect_lfh += lfh_ent_len;
            cd_pos += cd_ent_len;
        }
        if (cd_pos != eocd_off || expect_lfh != sb_start)
            return -EBADMSG;
    }

    /* 5. Strict subblock descriptor table */
    for (i = 0U; i < blk_cnt; i++) {
        const __u8 *desc = hap_buf + sb_start + (size_t)i * 12U;
        __u32 stype = omnisu_hap_le32(desc + 0U);
        __u32 slen  = omnisu_hap_le32(desc + 4U);
        __u32 soff  = omnisu_hap_le32(desc + 8U);
        size_t payload_limit = blk_sz - OMNISU_HAP_SB_HEADER_LEN;

        if (!omnisu_hap_subblock_type_allowed(stype) || slen == 0U)
            return -EBADMSG;
        if ((size_t)soff < table_bytes || (size_t)soff > payload_limit ||
            (size_t)slen > payload_limit - (size_t)soff)
            return -EBADMSG;

        for (j = 0U; j < i; j++) {
            __u64 a0 = (__u64)offs[j], a1 = a0 + (__u64)lens[j];
            __u64 b0 = (__u64)soff,    b1 = b0 + (__u64)slen;
            if (types[j] == stype)
                return -EBADMSG;
            if (!(a1 <= b0 || b1 <= a0))
                return -EBADMSG;
        }

        types[i] = stype;
        offs[i]  = soff;
        lens[i]  = slen;
        payload_sum += (__u64)slen;

        if (stype == OMNISU_HAP_SUBBLOCK_APP_SIG) {
            found_app_sig = true;
            app_sig_abs_off = sb_start + (size_t)soff;
            app_sig_len = (size_t)slen;
        } else if (stype == OMNISU_HAP_SUBBLOCK_PROFILE) {
            found_profile = true;
            profile_abs_off = sb_start + (size_t)soff;
            profile_len = (size_t)slen;
        }
    }

    if (payload_sum + (__u64)table_bytes + (__u64)OMNISU_HAP_SB_HEADER_LEN != blk_sz64)
        return -EBADMSG;
    if (!found_app_sig || app_sig_len > OMNISU_CMS_MAX_DER_LEN)
        return -EBADMSG;

    /* 6. If Profile block (0x20000002) exists, verify its CMS crypto + X.509 chain + validity
     *    (Profile CA may differ from AppSig trust anchor; AppSig enforces trust_anchor_der). */
    if (found_profile) {
        struct omnisu_cms_verify_result prof_res;
        struct omnisu_cms_verify_opts prof_opts;
        if (profile_len > OMNISU_CMS_MAX_DER_LEN)
            return -EBADMSG;
        memset(&prof_opts, 0, sizeof(prof_opts));
        prof_opts.now_epoch = opts ? opts->now_epoch : 0;
        rc = omnisu_cms_parse_signed_data_opts(hap_buf + profile_abs_off, profile_len,
                                              &prof_opts, &prof_res);
        if (rc != 0 || !prof_res.econtent_present || !prof_res.econtent_digest_ok ||
            !prof_res.sig_verified || !prof_res.chain_verified)
            return (rc == -ENOMEM || rc == -EKEYEXPIRED || rc == -EINVAL) ? rc : -EBADMSG;
    }

    /* 7. Verify AppSig CMS (0x20000000): strict DER + eContent + crypto sig + cert chain + opts */
    rc = omnisu_cms_parse_signed_data_opts(hap_buf + app_sig_abs_off, app_sig_len, opts, out);
    if (rc != 0 || !out->econtent_present || !out->econtent_digest_ok ||
        !out->sig_verified || !out->chain_verified) {
        memset(out, 0, sizeof(*out));
        return (rc == -EACCES || rc == -ENOMEM || rc == -EKEYEXPIRED || rc == -EINVAL)
                   ? rc : -EBADMSG;
    }

    /* 8. S3-A Verify HAP v2/v3 1 MiB chunk Merkle root binds entire ZIP + subblocks */
    rc = omnisu_hap_verify_merkle_econtent(hap_buf, sb_start, (size_t)cd_off, eocd_off,
                                          types, offs, lens, blk_cnt,
                                          hap_buf + app_sig_abs_off + out->econtent_off,
                                          out->econtent_len);
    if (rc != 0) {
        memset(out, 0, sizeof(*out));
        return -EBADMSG;
    }

    out->merkle_verified = true;
    out->hap_version = sb_ver;
    out->cms_off = app_sig_abs_off;
    out->cms_len = app_sig_len;
    return 0;
}

static inline int omnisu_hap_parse_and_verify_ex(const __u8 *hap_buf, size_t hap_len,
                                                const __u8 *trust_anchor_der,
                                                size_t trust_anchor_len,
                                                struct omnisu_cms_verify_result *out)
{
    struct omnisu_cms_verify_opts opts;

    memset(&opts, 0, sizeof(opts));
    opts.trust_anchor_der = trust_anchor_der;
    opts.trust_anchor_len = trust_anchor_len;
    return omnisu_hap_parse_and_verify_opts(hap_buf, hap_len, &opts, out);
}

static inline int omnisu_hap_parse_and_verify(const __u8 *hap_buf, size_t hap_len,
                                             struct omnisu_cms_verify_result *out)
{
    return omnisu_hap_parse_and_verify_opts(hap_buf, hap_len, NULL, out);
}

static inline int omnisu_hap_parse_hex_sha256(const char *hex, __u8 out[32])
{
    size_t i;

    if (!hex || !out)
        return -EINVAL;
    for (i = 0U; i < 64U; i++) {
        if (hex[i] == '\0')
            return -EINVAL;
    }
    if (hex[64] != '\0')
        return -EINVAL;

    for (i = 0U; i < 32U; i++) {
        __u8 hi, lo;
        char c0 = hex[i * 2U];
        char c1 = hex[i * 2U + 1U];

        if (c0 >= '0' && c0 <= '9') hi = (__u8)(c0 - '0');
        else if (c0 >= 'a' && c0 <= 'f') hi = (__u8)(c0 - 'a' + 10);
        else if (c0 >= 'A' && c0 <= 'F') hi = (__u8)(c0 - 'A' + 10);
        else return -EINVAL;

        if (c1 >= '0' && c1 <= '9') lo = (__u8)(c1 - '0');
        else if (c1 >= 'a' && c1 <= 'f') lo = (__u8)(c1 - 'a' + 10);
        else if (c1 >= 'A' && c1 <= 'F') lo = (__u8)(c1 - 'A' + 10);
        else return -EINVAL;

        out[i] = (__u8)((hi << 4) | lo);
    }
    return 0;
}

static inline void omnisu_hap_format_hex_sha256(const __u8 digest[32], char out_hex[65])
{
    static const char lut[] = "0123456789abcdef";
    size_t i;

    for (i = 0U; i < 32U; i++) {
        out_hex[i * 2U]      = lut[(digest[i] >> 4) & 0x0FU];
        out_hex[i * 2U + 1U] = lut[digest[i] & 0x0FU];
    }
    out_hex[64] = '\0';
}

#ifdef __cplusplus
}
#endif

#endif /* OMNISU_HAP_CMS_H */

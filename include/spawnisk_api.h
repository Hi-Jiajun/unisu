/* SPDX-License-Identifier: Apache-2.0 */
/*
 * spawnisk_api.h - Standard C ABI v1 for HarmonyOS NEXT / OpenHarmony
 * AppSpawn & NWebSpawn Runtime Extension Modules (Spawnisk).
 */
#ifndef UNISU_PUB_SPAWNISK_API_H
#define UNISU_PUB_SPAWNISK_API_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SPAWNISK_API_VERSION        1U
#define SPAWNISK_ENTRY_SYMBOL_NAME  "spawnisk_module_entry"

/* Verified HarmonyOS NEXT 7.0 AppSpawn stage & priority constants */
#define OHOS_STAGE_PARENT_PRE_FORK  20
#define OHOS_STAGE_CHILD_PRE_COLDBOOT 30
#define OHOS_STAGE_CHILD_SANDBOX    31
#define OHOS_STAGE_CHILD_POST_RELY  33
#define OHOS_STAGE_CHILD_EXECUTE    34

#define OHOS_PRIO_SANDBOX_MOUNT     3000
#define OHOS_PRIO_SPAWNISK_PRE      3500 /* After sandbox mount (3000), before UID/SELinux drop (4000) */
#define OHOS_PRIO_UID_SELINUX_DROP  4000
#define OHOS_PRIO_SPAWNISK_POST     900

typedef enum {
    SPAWNISK_PROC_APPSPAWN    = 0,
    SPAWNISK_PROC_NWEBSPAWN   = 1,
    SPAWNISK_PROC_CJAPPSPAWN  = 2,
    SPAWNISK_PROC_NATIVESPAWN = 3,
} spawnisk_proc_kind_t;

typedef enum {
    SPAWNISK_OPT_FORCE_DENYLIST_UNMOUNT = 1,
    SPAWNISK_OPT_DLCLOSE_MODULE         = 2,
    SPAWNISK_OPT_KEEP_COMPANION_PRIV    = 3,
} spawnisk_option_t;

typedef struct {
    uint32_t struct_size;
    spawnisk_proc_kind_t proc_kind;
    uint32_t uid;
    uint32_t gid;
    uint64_t access_token_id;
    const char *bundle_name;
    const char *process_name;
    const char *apl;
    const char *sandbox_root;
    const char *seinfo;
    uint32_t app_flags;
} spawnisk_specialize_args_t;

typedef struct {
    uint32_t api_version;
    int (*connect_companion)(void *mod_handle);
    int (*get_module_dir)(void *mod_handle);
    void (*set_option)(void *mod_handle, spawnisk_option_t opt);
    int (*plt_hook_register)(dev_t dev, ino_t ino, const char *symbol,
                             void *new_func, void **old_func);
    int (*plt_hook_commit)(void);
    int (*inline_hook)(void *target_addr, void *new_func, void **orig_trampoline);
    int (*inline_unhook)(void *target_addr);
} spawnisk_api_table_t;

typedef struct {
    uint32_t abi_version;
    void (*on_load)(void *mod_handle, const spawnisk_api_table_t *api);
    void (*pre_app_specialize)(void *mod_handle, spawnisk_specialize_args_t *args);
    void (*post_app_specialize)(void *mod_handle, const spawnisk_specialize_args_t *args);
} spawnisk_module_abi_t;

typedef const spawnisk_module_abi_t *(*spawnisk_entry_fn_t)(void);

/* Strict fail-closed HarmonyOS bundle name validator (no path traversal / whitespace / NUL) */
static inline bool spawnisk_bundle_name_valid_n(const char *name, size_t len)
{
    size_t i;

    if (!name || len == 0U || len >= 128U)
        return false;
    if (name[0] == '.' || name[len - 1U] == '.')
        return false;
    for (i = 0U; i < len; i++) {
        unsigned char ch = (unsigned char)name[i];
        bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
        if (!ok)
            return false;
        if (ch == '.' && i + 1U < len && name[i + 1U] == '.')
            return false;
    }
    return true;
}

static inline bool spawnisk_bundle_name_valid(const char *bundle_name)
{
    if (!bundle_name)
        return false;
    return spawnisk_bundle_name_valid_n(bundle_name, strlen(bundle_name));
}

static inline bool spawnisk_is_hex_char(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static inline unsigned char spawnisk_hex_fold(char c)
{
    if (c >= 'A' && c <= 'F')
        return (unsigned char)(c - 'A' + 'a');
    return (unsigned char)c;
}

static inline bool spawnisk_is_hex64_n(const char *s, size_t len)
{
    size_t i;

    if (!s || len != 64U)
        return false;
    for (i = 0U; i < 64U; i++) {
        if (!spawnisk_is_hex_char(s[i]))
            return false;
    }
    return true;
}

static inline bool spawnisk_ct_hex64_eq(const char *a, const char *b)
{
    unsigned char diff = 0U;
    size_t i;

    if (!a || !b)
        return false;
    for (i = 0U; i < 64U; i++) {
        if (a[i] == '\0' || b[i] == '\0' ||
            !spawnisk_is_hex_char(a[i]) || !spawnisk_is_hex_char(b[i]))
            return false;
        diff |= (unsigned char)(spawnisk_hex_fold(a[i]) ^ spawnisk_hex_fold(b[i]));
    }
    if (b[64] != '\0')
        return false;
    return diff == 0U;
}

static inline bool spawnisk_parse_u32_exact(const char *s, size_t len, uint32_t *out)
{
    uint64_t v = 0ULL;
    size_t i;

    if (!s || !out || len == 0U || len > 10U)
        return false;
    for (i = 0U; i < len; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        v = v * 10ULL + (uint64_t)(s[i] - '0');
        if (v > 0xFFFFFFFFULL)
            return false;
    }
    *out = (uint32_t)v;
    return true;
}

/*
 * S3-C Fail-Closed Extended AppSpawn Scope Evaluator:
 * Supports backward-compatible bare bundle names / '*' PLUS:
 *   - bundle:<name>        (positive bundle match)
 *   - uid:<u32>            (positive app UID match)
 *   - cert_sha256:<64hex>  (constant-time leaf cert SHA-256 match)
 *   - deny_bundle:<name>   (explicit deny, always wins)
 *   - deny_uid:<u32>       (explicit UID deny, always wins)
 * Any malformed rule, unknown directive, or missing required selector fails closed (false).
 */
static inline bool spawnisk_scope_eval_ex(const char *scope_text,
                                          const char *bundle_name,
                                          uint32_t app_uid,
                                          const char *cert_sha256_hex)
{
    const char *p;
    size_t blen;
    bool has_bundle_rule = false, matched_bundle = false;
    bool has_uid_rule = false, matched_uid = false;
    bool has_cert_rule = false, matched_cert = false;

    if (!scope_text || !spawnisk_bundle_name_valid(bundle_name))
        return false;
    blen = strlen(bundle_name);
    p = scope_text;

    while (*p != '\0') {
        const char *eol;
        const char *tok_start;
        const char *tok_end;
        size_t tlen;

        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            p++;
        if (*p == '\0')
            break;
        eol = strchr(p, '\n');
        if (!eol)
            eol = p + strlen(p);
        if (*p != '#') {
            tok_start = p;
            tok_end = eol;
            while (tok_end > tok_start &&
                   (tok_end[-1] == ' ' || tok_end[-1] == '\t' || tok_end[-1] == '\r'))
                tok_end--;
            tlen = (size_t)(tok_end - tok_start);

            if (tlen > 12U && memcmp(tok_start, "deny_bundle:", 12U) == 0) {
                const char *v = tok_start + 12U;
                size_t vl = tlen - 12U;
                if (!spawnisk_bundle_name_valid_n(v, vl))
                    return false;
                if (vl == blen && memcmp(v, bundle_name, blen) == 0)
                    return false;
            } else if (tlen > 9U && memcmp(tok_start, "deny_uid:", 9U) == 0) {
                uint32_t duid = 0U;
                if (!spawnisk_parse_u32_exact(tok_start + 9U, tlen - 9U, &duid))
                    return false;
                if (duid == app_uid)
                    return false;
            } else if (tlen > 7U && memcmp(tok_start, "bundle:", 7U) == 0) {
                const char *v = tok_start + 7U;
                size_t vl = tlen - 7U;
                has_bundle_rule = true;
                if (vl == 1U && v[0] == '*') {
                    matched_bundle = true;
                } else {
                    if (!spawnisk_bundle_name_valid_n(v, vl))
                        return false;
                    if (vl == blen && memcmp(v, bundle_name, blen) == 0)
                        matched_bundle = true;
                }
            } else if (tlen > 4U && memcmp(tok_start, "uid:", 4U) == 0) {
                uint32_t want_uid = 0U;
                if (!spawnisk_parse_u32_exact(tok_start + 4U, tlen - 4U, &want_uid))
                    return false;
                has_uid_rule = true;
                if (want_uid == app_uid)
                    matched_uid = true;
            } else if (tlen > 12U && memcmp(tok_start, "cert_sha256:", 12U) == 0) {
                const char *v = tok_start + 12U;
                size_t vl = tlen - 12U;
                if (!spawnisk_is_hex64_n(v, vl))
                    return false;
                has_cert_rule = true;
                if (cert_sha256_hex && spawnisk_ct_hex64_eq(v, cert_sha256_hex))
                    matched_cert = true;
            } else if (memchr(tok_start, ':', tlen) != NULL) {
                return false; /* Unknown directive: fail closed */
            } else if (tlen == 1U && tok_start[0] == '*') {
                has_bundle_rule = true;
                matched_bundle = true;
            } else if (spawnisk_bundle_name_valid_n(tok_start, tlen)) {
                has_bundle_rule = true;
                if (tlen == blen && memcmp(tok_start, bundle_name, blen) == 0)
                    matched_bundle = true;
            } else {
                return false; /* Malformed scope token: fail closed */
            }
        }
        p = (*eol == '\n') ? (eol + 1) : eol;
    }

    if (!(has_bundle_rule || has_uid_rule || has_cert_rule))
        return false;
    if (has_bundle_rule && !matched_bundle)
        return false;
    if (has_uid_rule && !matched_uid)
        return false;
    if (has_cert_rule && !matched_cert)
        return false;
    return true;
}

/* Validate scope.conf text syntax before persisting from Manager N-API */
static inline bool spawnisk_scope_text_valid(const char *scope_text)
{
    const char *p;
    size_t total_len;
    bool has_positive = false;

    if (!scope_text)
        return false;
    total_len = strlen(scope_text);
    if (total_len == 0U || total_len > 2048U)
        return false;

    p = scope_text;
    while (*p != '\0') {
        const char *eol;
        const char *tok_start;
        const char *tok_end;
        size_t tlen;

        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            p++;
        if (*p == '\0')
            break;
        eol = strchr(p, '\n');
        if (!eol)
            eol = p + strlen(p);
        if (*p != '#') {
            tok_start = p;
            tok_end = eol;
            while (tok_end > tok_start &&
                   (tok_end[-1] == ' ' || tok_end[-1] == '\t' || tok_end[-1] == '\r'))
                tok_end--;
            tlen = (size_t)(tok_end - tok_start);
            if (tlen > 12U && memcmp(tok_start, "deny_bundle:", 12U) == 0) {
                if (!spawnisk_bundle_name_valid_n(tok_start + 12U, tlen - 12U))
                    return false;
            } else if (tlen > 9U && memcmp(tok_start, "deny_uid:", 9U) == 0) {
                uint32_t u = 0U;
                if (!spawnisk_parse_u32_exact(tok_start + 9U, tlen - 9U, &u))
                    return false;
            } else if (tlen > 7U && memcmp(tok_start, "bundle:", 7U) == 0) {
                const char *v = tok_start + 7U;
                size_t vl = tlen - 7U;
                if (!(vl == 1U && v[0] == '*') && !spawnisk_bundle_name_valid_n(v, vl))
                    return false;
                has_positive = true;
            } else if (tlen > 4U && memcmp(tok_start, "uid:", 4U) == 0) {
                uint32_t u = 0U;
                if (!spawnisk_parse_u32_exact(tok_start + 4U, tlen - 4U, &u))
                    return false;
                has_positive = true;
            } else if (tlen > 12U && memcmp(tok_start, "cert_sha256:", 12U) == 0) {
                if (!spawnisk_is_hex64_n(tok_start + 12U, tlen - 12U))
                    return false;
                has_positive = true;
            } else if (memchr(tok_start, ':', tlen) != NULL) {
                return false;
            } else if (tlen == 1U && tok_start[0] == '*') {
                has_positive = true;
            } else if (spawnisk_bundle_name_valid_n(tok_start, tlen)) {
                has_positive = true;
            } else {
                return false;
            }
        }
        p = (*eol == '\n') ? (eol + 1) : eol;
    }
    return has_positive;
}

/* Pure scope-matching helper shared with host unit tests (backward-compatible) */
static inline bool spawnisk_scope_matches(const char *scope_text, const char *bundle_name)
{
    return spawnisk_scope_eval_ex(scope_text, bundle_name, 0U, NULL);
}

#ifdef __cplusplus
}
#endif

#endif /* UNISU_PUB_SPAWNISK_API_H */

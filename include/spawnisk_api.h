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

/* Pure scope-matching helper shared with host unit tests */
static inline bool spawnisk_scope_matches(const char *scope_text, const char *bundle_name)
{
    const char *p;
    size_t blen;

    if (!scope_text || !bundle_name || bundle_name[0] == '\0')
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
            if (tlen == 1U && tok_start[0] == '*')
                return true;
            if (tlen == blen && memcmp(tok_start, bundle_name, blen) == 0)
                return true;
        }
        p = (*eol == '\n') ? (eol + 1) : eol;
    }
    return false;
}

#ifdef __cplusplus
}
#endif

#endif /* UNISU_PUB_SPAWNISK_API_H */

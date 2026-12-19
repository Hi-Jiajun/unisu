// SPDX-License-Identifier: Apache-2.0
/*
 * spawnisk_elf_plt.c - Standard ELF64 PT_DYNAMIC symbol resolution &
 * (dev, ino)-scoped relocation table rebinding for Spawnisk modules.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <link.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "spawnisk_internal.h"
#include "omnisu_elf_aps2.h"

#ifndef R_AARCH64_GLOB_DAT
#define R_AARCH64_GLOB_DAT  1025U
#endif
#ifndef R_AARCH64_JUMP_SLOT
#define R_AARCH64_JUMP_SLOT 1026U
#endif
#ifndef R_X86_64_GLOB_DAT
#define R_X86_64_GLOB_DAT   6U
#endif
#ifndef R_X86_64_JUMP_SLOT
#define R_X86_64_JUMP_SLOT  7U
#endif

#if defined(__x86_64__)
#define SPAWNISK_R_GLOB_DAT  R_X86_64_GLOB_DAT
#define SPAWNISK_R_JUMP_SLOT R_X86_64_JUMP_SLOT
#else
#define SPAWNISK_R_GLOB_DAT  R_AARCH64_GLOB_DAT
#define SPAWNISK_R_JUMP_SLOT R_AARCH64_JUMP_SLOT
#endif

#define SPAWNISK_MAX_PLT_REQS    128U
#define SPAWNISK_MAX_PLT_PATCHED 256U

struct spawnisk_plt_req {
    dev_t       dev;
    ino_t       ino;
    char        symbol[192];
    void       *new_func;
    void      **old_func;
    bool        applied;
};

struct spawnisk_plt_patched_slot {
    uintptr_t   slot_addr;
    uintptr_t   dlpi_base;
    void       *orig_val;
    void       *new_func;
    bool        is_relro;
};

typedef int (*spw_mprotect_fn_t)(void *addr, size_t len, int prot);

static pthread_mutex_t g_plt_lock = PTHREAD_MUTEX_INITIALIZER;
static struct spawnisk_plt_req g_plt_reqs[SPAWNISK_MAX_PLT_REQS];
static size_t g_plt_req_count = 0U;
static struct spawnisk_plt_patched_slot g_plt_patched[SPAWNISK_MAX_PLT_PATCHED];
static size_t g_plt_patched_count = 0U;
static spw_mprotect_fn_t g_plt_mprotect_fn = mprotect;

static int spw_mprotect_call(void *addr, size_t len, int prot)
{
    spw_mprotect_fn_t fn = __atomic_load_n(&g_plt_mprotect_fn, __ATOMIC_ACQUIRE);
    return (fn ? fn : mprotect)(addr, len, prot);
}

void spawnisk_plt_test_set_mprotect_fn(int (*fn)(void *addr, size_t len, int prot))
{
    __atomic_store_n(&g_plt_mprotect_fn, fn ? fn : mprotect, __ATOMIC_RELEASE);
}

static bool spw_phdr_contains_addr(const struct dl_phdr_info *info, uintptr_t addr)
{
    uintptr_t base = (uintptr_t)info->dlpi_addr;

    for (Elf64_Half i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type != PT_LOAD)
            continue;
        uintptr_t lo = base + info->dlpi_phdr[i].p_vaddr;
        uintptr_t hi = lo + info->dlpi_phdr[i].p_memsz;
        if (addr >= lo && addr < hi)
            return true;
    }
    return false;
}

static bool spw_page_is_full_relro(uintptr_t slot_addr, uintptr_t relro_lo, uintptr_t relro_hi)
{
    size_t page_sz;
    uintptr_t pbase;

    if (relro_lo == 0U || relro_hi <= relro_lo)
        return false;
    page_sz = (size_t)sysconf(_SC_PAGESIZE);
    if (page_sz == 0U)
        page_sz = 4096U;
    pbase = slot_addr & ~(page_sz - 1U);
    return pbase >= (relro_lo & ~(page_sz - 1U)) && (pbase + page_sz) <= relro_hi;
}

struct spw_live_check_ctx {
    uintptr_t addr;
    uintptr_t expected_base;
    bool      alive;
};

static int spw_live_check_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    struct spw_live_check_ctx *c = (struct spw_live_check_ctx *)data;
    (void)size;
    if (!info || !info->dlpi_phdr)
        return 0;
    if ((uintptr_t)info->dlpi_addr == c->expected_base &&
        spw_phdr_contains_addr(info, c->addr)) {
        c->alive = true;
        return 1;
    }
    return 0;
}

static bool spw_slot_mapping_is_live(uintptr_t slot_addr, uintptr_t expected_base)
{
    struct spw_live_check_ctx c = { slot_addr, expected_base, false };
    (void)dl_iterate_phdr(spw_live_check_cb, &c);
    return c.alive;
}

int spawnisk_plt_register(dev_t dev, ino_t ino, const char *symbol,
                          void *new_func, void **old_func)
{
    struct spawnisk_plt_req *r;

    if (!symbol || symbol[0] == '\0' || strlen(symbol) >= sizeof(r->symbol) || !new_func)
        return -EINVAL;

    pthread_mutex_lock(&g_plt_lock);
    if (g_plt_req_count >= SPAWNISK_MAX_PLT_REQS) {
        pthread_mutex_unlock(&g_plt_lock);
        return -ENOSPC;
    }

    r = &g_plt_reqs[g_plt_req_count++];
    r->dev = dev;
    r->ino = ino;
    snprintf(r->symbol, sizeof(r->symbol), "%s", symbol);
    r->new_func = new_func;
    r->old_func = old_func;
    r->applied = false;
    pthread_mutex_unlock(&g_plt_lock);
    return 0;
}

static bool resolve_phdr_dev_ino(const struct dl_phdr_info *info, dev_t *out_dev, ino_t *out_ino)
{
    struct stat st;

    *out_dev = 0;
    *out_ino = 0;
    if (info->dlpi_name && strstr(info->dlpi_name, "linux-vdso") != NULL)
        return false;
    if (info->dlpi_name && info->dlpi_name[0] == '/') {
        if (stat(info->dlpi_name, &st) == 0) {
            *out_dev = st.st_dev;
            *out_ino = st.st_ino;
            return true;
        }
    } else if (!info->dlpi_name || info->dlpi_name[0] == '\0') {
        /* Main executable */
        if (stat("/proc/self/exe", &st) == 0) {
            *out_dev = st.st_dev;
            *out_ino = st.st_ino;
            return true;
        }
    } else {
        /* Relative soname (allow wildcard requests while keeping (dev,ino) zero) */
        if (stat(info->dlpi_name, &st) == 0) {
            *out_dev = st.st_dev;
            *out_ino = st.st_ino;
        }
        return true;
    }
    return false;
}

static bool record_patched_slot_locked(uintptr_t slot_addr, uintptr_t dlpi_base,
                                       void *orig_val, void *new_func, bool is_relro)
{
    for (size_t i = 0U; i < g_plt_patched_count; i++) {
        if (g_plt_patched[i].slot_addr == slot_addr) {
            g_plt_patched[i].new_func = new_func;
            return true;
        }
    }
    if (g_plt_patched_count >= SPAWNISK_MAX_PLT_PATCHED)
        return false;
    g_plt_patched[g_plt_patched_count].slot_addr = slot_addr;
    g_plt_patched[g_plt_patched_count].dlpi_base = dlpi_base;
    g_plt_patched[g_plt_patched_count].orig_val = orig_val;
    g_plt_patched[g_plt_patched_count].new_func = new_func;
    g_plt_patched[g_plt_patched_count].is_relro = is_relro;
    g_plt_patched_count++;
    return true;
}

static int update_got_slot_locked(const struct dl_phdr_info *info,
                                  uintptr_t slot_addr, bool is_relro,
                                  const char *symbol, void *new_fn, void **old_fn)
{
    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
    uintptr_t page_base;
    void **slot = (void **)slot_addr;
    void *cur_val;
    void *resolved_orig;

    if (page_sz == 0U)
        page_sz = 4096U;
    page_base = slot_addr & ~(page_sz - 1U);

    if (spw_mprotect_call((void *)page_base, page_sz, PROT_READ | PROT_WRITE) != 0)
        return -errno;

    cur_val = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (cur_val == new_fn) {
        if (is_relro)
            (void)spw_mprotect_call((void *)page_base, page_sz, PROT_READ);
        return 0;
    }

    /* Guard against lazy-binding PLT stubs pointing inside the caller DSO itself */
    resolved_orig = cur_val;
    if (spw_phdr_contains_addr(info, (uintptr_t)cur_val)) {
        void *sym_addr = dlsym(RTLD_DEFAULT, symbol);
        if (!sym_addr || sym_addr == new_fn) {
            if (is_relro)
                (void)spw_mprotect_call((void *)page_base, page_sz, PROT_READ);
            return -ENOENT;
        }
        resolved_orig = sym_addr;
    }

    if (!record_patched_slot_locked(slot_addr, (uintptr_t)info->dlpi_addr,
                                    cur_val, new_fn, is_relro)) {
        if (is_relro)
            (void)spw_mprotect_call((void *)page_base, page_sz, PROT_READ);
        return -ENOSPC;
    }
    if (old_fn && __atomic_load_n(old_fn, __ATOMIC_ACQUIRE) == NULL)
        __atomic_store_n(old_fn, resolved_orig, __ATOMIC_RELEASE);
    __atomic_store_n(slot, new_fn, __ATOMIC_RELEASE);
    /* Preserve Full RELRO hardening on PT_GNU_RELRO-covered GOT pages */
    if (is_relro)
        (void)spw_mprotect_call((void *)page_base, page_sz, PROT_READ);
    return 0;
}

struct spw_reloc_ctx {
    const struct dl_phdr_info *info;
    uintptr_t                  base;
    uintptr_t                  relro_lo;
    uintptr_t                  relro_hi;
    const Elf64_Sym           *symtab;
    const char                *strtab;
    dev_t                      obj_dev;
    ino_t                      obj_ino;
    int                       *patched_out;
};

static void process_one_reloc_locked(uint64_t r_offset, uint64_t r_info,
                                     int64_t r_addend, void *vctx)
{
    struct spw_reloc_ctx *rc = (struct spw_reloc_ctx *)vctx;
    uint32_t r_type = (uint32_t)ELF64_R_TYPE(r_info);
    uint32_t sym_idx = (uint32_t)ELF64_R_SYM(r_info);
    const char *sname;
    uintptr_t slot_addr;
    bool is_relro;

    (void)r_addend;
    if (r_type != SPAWNISK_R_JUMP_SLOT && r_type != SPAWNISK_R_GLOB_DAT)
        return;
    if (sym_idx == 0U)
        return;
    sname = rc->strtab + rc->symtab[sym_idx].st_name;
    if (!sname || sname[0] == '\0')
        return;

    slot_addr = rc->base + (uintptr_t)r_offset;
    is_relro = spw_page_is_full_relro(slot_addr, rc->relro_lo, rc->relro_hi);

    for (size_t r = 0U; r < g_plt_req_count; r++) {
        struct spawnisk_plt_req *req = &g_plt_reqs[r];
        bool dev_ino_match = (req->dev == 0 && req->ino == 0) ||
                             (rc->obj_dev != 0 && rc->obj_ino != 0 &&
                              req->dev == rc->obj_dev && req->ino == rc->obj_ino);
        if (!dev_ino_match)
            continue;
        if (strcmp(sname, req->symbol) == 0) {
            if (update_got_slot_locked(rc->info, slot_addr, is_relro, sname,
                                       req->new_func, req->old_func) == 0) {
                req->applied = true;
                (*rc->patched_out)++;
            }
        }
    }
}

static void scan_rela_table(const Elf64_Rela *rela, size_t rela_bytes,
                            struct spw_reloc_ctx *rc)
{
    size_t count = rela_bytes / sizeof(Elf64_Rela);

    for (size_t i = 0U; i < count; i++)
        process_one_reloc_locked(rela[i].r_offset, rela[i].r_info, rela[i].r_addend, rc);
}

static int phdr_iter_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    int *patched_total = (int *)data;
    const Elf64_Dyn *dyn = NULL;
    const Elf64_Sym *symtab = NULL;
    const char *strtab = NULL;
    const Elf64_Rela *jmprel = NULL;
    const Elf64_Rela *rela = NULL;
    const uint8_t *android_rela = NULL;
    size_t pltrelsz = 0U;
    size_t relasz = 0U;
    size_t android_relasz = 0U;
    uint64_t pltrel_type = 0ULL;
    uintptr_t relro_lo = 0U;
    uintptr_t relro_hi = 0U;
    dev_t obj_dev = 0;
    ino_t obj_ino = 0;
    uintptr_t base = (uintptr_t)info->dlpi_addr;
    uintptr_t self_addr = (uintptr_t)(void *)&spawnisk_plt_commit;

    (void)size;
    if (!info || !info->dlpi_phdr)
        return 0;
    /* Never self-patch libappspawn_spawnisk.z.so shared library */
    if (info->dlpi_name && info->dlpi_name[0] != '\0' && spw_phdr_contains_addr(info, self_addr))
        return 0;
    if (!resolve_phdr_dev_ino(info, &obj_dev, &obj_ino))
        return 0;

    for (Elf64_Half i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = (const Elf64_Dyn *)(base + info->dlpi_phdr[i].p_vaddr);
        } else if (info->dlpi_phdr[i].p_type == PT_GNU_RELRO) {
            relro_lo = base + info->dlpi_phdr[i].p_vaddr;
            relro_hi = relro_lo + info->dlpi_phdr[i].p_memsz;
        }
    }
    if (!dyn)
        return 0;

    for (; dyn->d_tag != DT_NULL; dyn++) {
        uintptr_t ptr_val = (uintptr_t)dyn->d_un.d_ptr;
        /* Handle both pre-relocated and base-relative DT pointers across musl/glibc */
        if (ptr_val != 0U && ptr_val < base)
            ptr_val += base;

        switch (dyn->d_tag) {
        case DT_SYMTAB:
            symtab = (const Elf64_Sym *)ptr_val;
            break;
        case DT_STRTAB:
            strtab = (const char *)ptr_val;
            break;
        case DT_JMPREL:
            jmprel = (const Elf64_Rela *)ptr_val;
            break;
        case DT_PLTRELSZ:
            pltrelsz = (size_t)dyn->d_un.d_val;
            break;
        case DT_PLTREL:
            pltrel_type = (uint64_t)dyn->d_un.d_val;
            break;
        case DT_RELA:
            rela = (const Elf64_Rela *)ptr_val;
            break;
        case DT_RELASZ:
            relasz = (size_t)dyn->d_un.d_val;
            break;
        case DT_ANDROID_RELA:
            android_rela = (const uint8_t *)ptr_val;
            break;
        case DT_ANDROID_RELASZ:
            android_relasz = (size_t)dyn->d_un.d_val;
            break;
        default:
            break;
        }
    }

    if (!symtab || !strtab)
        return 0;
    {
        struct spw_reloc_ctx rc = {
            .info        = info,
            .base        = base,
            .relro_lo    = relro_lo,
            .relro_hi    = relro_hi,
            .symtab      = symtab,
            .strtab      = strtab,
            .obj_dev     = obj_dev,
            .obj_ino     = obj_ino,
            .patched_out = patched_total,
        };
        if (jmprel && pltrelsz > 0U && (pltrel_type == 0ULL || pltrel_type == DT_RELA))
            scan_rela_table(jmprel, pltrelsz, &rc);
        if (rela && relasz > 0U)
            scan_rela_table(rela, relasz, &rc);
        if (android_rela && android_relasz >= 6U)
            (void)omnisu_aps2_decode_rela(android_rela, android_relasz, process_one_reloc_locked, &rc);
    }

    return 0;
}

int spawnisk_plt_commit(void)
{
    int patched = 0;

    pthread_mutex_lock(&g_plt_lock);
    if (g_plt_req_count == 0U) {
        pthread_mutex_unlock(&g_plt_lock);
        return 0;
    }
    (void)dl_iterate_phdr(phdr_iter_cb, &patched);
    g_plt_req_count = 0U;
    pthread_mutex_unlock(&g_plt_lock);
    return patched;
}

int spawnisk_plt_restore_all(void)
{
    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
    int restored = 0;
    int first_err = 0;
    size_t keep = 0U;

    if (page_sz == 0U)
        page_sz = 4096U;

    pthread_mutex_lock(&g_plt_lock);
    for (size_t i = 0U; i < g_plt_patched_count; i++) {
        uintptr_t addr = g_plt_patched[i].slot_addr;
        uintptr_t page_base = addr & ~(page_sz - 1U);
        if (addr == 0U)
            continue;
        /* Never touch slots belonging to DSOs that have already been dlclose()'d */
        if (!spw_slot_mapping_is_live(addr, g_plt_patched[i].dlpi_base))
            continue;
        if (spw_mprotect_call((void *)page_base, page_sz, PROT_READ | PROT_WRITE) == 0) {
            __atomic_store_n((void **)addr, g_plt_patched[i].orig_val, __ATOMIC_RELEASE);
            if (g_plt_patched[i].is_relro)
                (void)spw_mprotect_call((void *)page_base, page_sz, PROT_READ);
            restored++;
        } else {
            int err = (errno != 0) ? -errno : -EACCES;
            if (first_err == 0)
                first_err = err;
            /* Retain unrestored live slot so caller knows target GOT still points to hook */
            if (keep != i)
                g_plt_patched[keep] = g_plt_patched[i];
            keep++;
        }
    }
    if (keep < g_plt_patched_count) {
        memset(&g_plt_patched[keep], 0,
               (g_plt_patched_count - keep) * sizeof(g_plt_patched[0]));
    }
    g_plt_patched_count = keep;
    pthread_mutex_unlock(&g_plt_lock);
    if (keep > 0U)
        return (first_err < 0) ? first_err : -EIO;
    return restored;
}

size_t spawnisk_plt_retained_count(void)
{
    size_t n;

    pthread_mutex_lock(&g_plt_lock);
    n = g_plt_patched_count;
    pthread_mutex_unlock(&g_plt_lock);
    return n;
}

struct spw_dso_ref_ctx {
    uintptr_t member_addr;
    uintptr_t candidate_addrs[SPAWNISK_MAX_PLT_PATCHED];
    size_t    candidate_count;
    bool      matched;
};

static int spw_dso_ref_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    struct spw_dso_ref_ctx *c = (struct spw_dso_ref_ctx *)data;
    (void)size;
    if (!info || !info->dlpi_phdr)
        return 0;
    if (!spw_phdr_contains_addr(info, c->member_addr))
        return 0;
    for (size_t i = 0U; i < c->candidate_count; i++) {
        if (c->candidate_addrs[i] != 0U &&
            spw_phdr_contains_addr(info, c->candidate_addrs[i])) {
            c->matched = true;
            return 1;
        }
    }
    return 1;
}

bool spawnisk_plt_has_live_refs_in_dso(uintptr_t dso_member_addr)
{
    struct spw_dso_ref_ctx ctx;

    if (dso_member_addr == 0U)
        return false;
    memset(&ctx, 0, sizeof(ctx));
    ctx.member_addr = dso_member_addr;

    pthread_mutex_lock(&g_plt_lock);
    for (size_t i = 0U; i < g_plt_patched_count && ctx.candidate_count < SPAWNISK_MAX_PLT_PATCHED; i++) {
        if (g_plt_patched[i].slot_addr != 0U && g_plt_patched[i].new_func != NULL) {
            ctx.candidate_addrs[ctx.candidate_count++] = (uintptr_t)g_plt_patched[i].new_func;
        }
    }
    pthread_mutex_unlock(&g_plt_lock);

    if (ctx.candidate_count == 0U)
        return false;
    (void)dl_iterate_phdr(spw_dso_ref_cb, &ctx);
    return ctx.matched;
}

void spawnisk_plt_reset(void)
{
    pthread_mutex_lock(&g_plt_lock);
    memset(g_plt_reqs, 0, sizeof(g_plt_reqs));
    g_plt_req_count = 0U;
    pthread_mutex_unlock(&g_plt_lock);
}

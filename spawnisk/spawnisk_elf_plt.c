// SPDX-License-Identifier: Apache-2.0
/*
 * spawnisk_elf_plt.c - Standard ELF64 PT_DYNAMIC symbol resolution &
 * (dev, ino)-scoped relocation table rebinding for Spawnisk modules.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <link.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "spawnisk_internal.h"

#ifndef R_AARCH64_GLOB_DAT
#define R_AARCH64_GLOB_DAT  1025U
#endif
#ifndef R_AARCH64_JUMP_SLOT
#define R_AARCH64_JUMP_SLOT 1026U
#endif

#define SPAWNISK_MAX_PLT_REQS 128U

struct spawnisk_plt_req {
    dev_t       dev;
    ino_t       ino;
    char        symbol[128];
    void       *new_func;
    void      **old_func;
    bool        applied;
};

static struct spawnisk_plt_req g_plt_reqs[SPAWNISK_MAX_PLT_REQS];
static size_t g_plt_req_count = 0U;

int spawnisk_plt_register(dev_t dev, ino_t ino, const char *symbol,
                          void *new_func, void **old_func)
{
    struct spawnisk_plt_req *r;

    if (!symbol || symbol[0] == '\0' || !new_func)
        return -EINVAL;
    if (g_plt_req_count >= SPAWNISK_MAX_PLT_REQS)
        return -ENOSPC;

    r = &g_plt_reqs[g_plt_req_count++];
    r->dev = dev;
    r->ino = ino;
    snprintf(r->symbol, sizeof(r->symbol), "%s", symbol);
    r->new_func = new_func;
    r->old_func = old_func;
    r->applied = false;
    return 0;
}

static bool resolve_phdr_dev_ino(const struct dl_phdr_info *info, dev_t *out_dev, ino_t *out_ino)
{
    struct stat st;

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
    }
    return false;
}

static int update_got_slot(uintptr_t slot_addr, void *new_fn, void **old_fn)
{
    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
    uintptr_t page_base;
    void **slot = (void **)slot_addr;

    if (page_sz == 0U)
        page_sz = 4096U;
    page_base = slot_addr & ~(page_sz - 1U);

    if (mprotect((void *)page_base, page_sz, PROT_READ | PROT_WRITE) != 0)
        return -errno;

    if (old_fn && *old_fn == NULL)
        *old_fn = *slot;
    __atomic_store_n(slot, new_fn, __ATOMIC_RELEASE);

    /* Keep page readable/writable (standard GOT.PLT) or restore if needed */
    return 0;
}

static void scan_rela_table(uintptr_t base, const Elf64_Rela *rela, size_t rela_bytes,
                            const Elf64_Sym *symtab, const char *strtab,
                            dev_t obj_dev, ino_t obj_ino, int *patched_out)
{
    size_t count = rela_bytes / sizeof(Elf64_Rela);

    for (size_t i = 0U; i < count; i++) {
        uint32_t r_type = ELF64_R_TYPE(rela[i].r_info);
        uint32_t sym_idx = ELF64_R_SYM(rela[i].r_info);
        const char *sname;

        if (r_type != R_AARCH64_JUMP_SLOT && r_type != R_AARCH64_GLOB_DAT)
            continue;
        if (sym_idx == 0U)
            continue;
        sname = strtab + symtab[sym_idx].st_name;
        if (!sname || sname[0] == '\0')
            continue;

        for (size_t r = 0U; r < g_plt_req_count; r++) {
            struct spawnisk_plt_req *req = &g_plt_reqs[r];
            bool dev_ino_match = (req->dev == 0 && req->ino == 0) ||
                                 (req->dev == obj_dev && req->ino == obj_ino);
            if (!dev_ino_match)
                continue;
            if (strcmp(sname, req->symbol) == 0) {
                if (update_got_slot(base + rela[i].r_offset, req->new_func, req->old_func) == 0) {
                    req->applied = true;
                    (*patched_out)++;
                }
            }
        }
    }
}

static int phdr_iter_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    int *patched_total = (int *)data;
    const Elf64_Dyn *dyn = NULL;
    const Elf64_Sym *symtab = NULL;
    const char *strtab = NULL;
    const Elf64_Rela *jmprel = NULL;
    const Elf64_Rela *rela = NULL;
    size_t pltrelsz = 0U;
    size_t relasz = 0U;
    dev_t obj_dev = 0;
    ino_t obj_ino = 0;
    uintptr_t base = (uintptr_t)info->dlpi_addr;

    (void)size;
    if (!resolve_phdr_dev_ino(info, &obj_dev, &obj_ino))
        return 0;

    for (Elf64_Half i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = (const Elf64_Dyn *)(base + info->dlpi_phdr[i].p_vaddr);
            break;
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
        case DT_RELA:
            rela = (const Elf64_Rela *)ptr_val;
            break;
        case DT_RELASZ:
            relasz = (size_t)dyn->d_un.d_val;
            break;
        default:
            break;
        }
    }

    if (!symtab || !strtab)
        return 0;
    if (jmprel && pltrelsz > 0U)
        scan_rela_table(base, jmprel, pltrelsz, symtab, strtab, obj_dev, obj_ino, patched_total);
    if (rela && relasz > 0U)
        scan_rela_table(base, rela, relasz, symtab, strtab, obj_dev, obj_ino, patched_total);

    return 0;
}

int spawnisk_plt_commit(void)
{
    int patched = 0;

    if (g_plt_req_count == 0U)
        return 0;
    (void)dl_iterate_phdr(phdr_iter_cb, &patched);
    g_plt_req_count = 0U;
    return patched;
}

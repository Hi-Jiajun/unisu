#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic out-of-tree Linux 6.18 kernel module builder and ELF gate."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

BASELINE_PRESETS: dict[str, dict[str, object]] = {
    "6.18.32-4k": {
        "kernel_version": "6.18.32",
        "kmi_generation": 0,
        "localversion": "-4k",
        "krelease": "6.18.32-4k",
        "vermagic": "6.18.32-4k SMP preempt mod_unload modversions aarch64",
        "clang_version": "r584948c",
        "expect_this_module_size": 0x680,
        "expected_module_layout_crc": "0x60801db3",
        "kmi_tag": "6.18.32-4k",
    },
    "6.18-lts": {
        "kernel_version": "6.18.67",
        "kmi_generation": 6,
        "localversion": "-4k",
        "krelease": "6.18.67-4k",
        "vermagic": "6.18.67-4k SMP preempt mod_unload modversions aarch64",
        "clang_version": "r596125",
        "expect_this_module_size": 0x680,
        "expected_module_layout_crc": "",
        "kmi_tag": "android17-6.18-lts-kmi6",
    },
}

SKIP_MOD_DIRS = frozenset({".git", ".tmp_versions", "__pycache__", ".build_tmp", "out", "dist"})
SKIP_MOD_SUFFIXES = (
    ".ko",
    ".o",
    ".o.d",
    ".o.cmd",
    ".mod",
    ".mod.c",
    ".mod.cmd",
    ".a",
    ".order",
    ".symvers",
)
SKIP_MOD_NAMES = frozenset({"Module.symvers", "modules.order"})
SIG_TRAILER = b"~Module signature appended~\n"

READINESS_PREPARE_ONLY = "prepare-only"
READINESS_PENDING_SYMVERS = "pending-symvers-validation"
READINESS_MODULE_BUILD_READY = "module-build-ready"
READINESS_BLOCKED_SYMVERS = "blocked-missing-symvers"

SYMVERS_LINE_RE = re.compile(
    r"^(0x[0-9a-fA-F]{8})\t([^\t\r\n]+)\t([^\t\r\n]+)\t(EXPORT_SYMBOL(?:_GPL)?)\t([^\t\r\n]*)$"
)
KCONFIG_VAL_RE = re.compile(r"^(CONFIG_[A-Z0-9_]+)=(.+)$")
KCONFIG_UNSET_RE = re.compile(r"^#\s+(CONFIG_[A-Z0-9_]+)\s+is not set$")
PATH_KVER_RE = re.compile(r"(?<![0-9.])(6\.18\.\d+)(?![0-9.])")
PATH_KMI_RE = re.compile(r"(?<![A-Za-z0-9])kmi[-_]?(\d+)(?![A-Za-z0-9])", re.IGNORECASE)

REQUIRED_CORE_SYMS = (
    "anon_inode_getfile",
    "fd_install",
    "get_unused_fd_flags",
    "init_task",
    "init_user_ns",
    "put_unused_fd",
    "synchronize_rcu",
    "security_cred_getsecid",
    "security_secid_to_secctx",
    "security_release_secctx",
    "task_active_pid_ns",
)
REQUIRED_KPROBE_BRANCH_SYMS = (
    "register_kprobe",
    "unregister_kprobe",
    "task_work_add",
)
REQUIRED_PRCTL_HOOK_BRANCH_SYMS = (
    "omnisu_register_prctl_hook",
    "omnisu_unregister_prctl_hook",
)

# Canonical same-signature vmlinux KCFI reference symbols for module kernel callbacks.
# Clang ThinLTO emits 4-byte KCFI typeid preambles immediately preceding each address-taken
# function instead of ABS __kcfi_typeid_* symbols for module-local callbacks.
KO_CALLBACK_KCFI_SIGNATURE_REFS: dict[str, tuple[str, ...]] = {
    "init_module": ("__kcfi_typeid_dm_interface_init", "__kcfi_typeid_bpf_lsm_uring_allowed"),
    "cleanup_module": ("__kcfi_typeid__cpu_resume", "__kcfi_typeid_bpf_lsm_initramfs_populated"),
    "omnisu_anon_ioctl": ("__kcfi_typeid_blkdev_ioctl", "__kcfi_typeid_compat_ptr_ioctl"),
    "omnisu_anon_compat_ioctl": ("__kcfi_typeid_compat_blkdev_ioctl", "__kcfi_typeid_compat_ptr_ioctl"),
    "omnisu_anon_release": ("__kcfi_typeid_generic_file_open", "__kcfi_typeid_nonseekable_open"),
    "free_prof_rcu": ("__kcfi_typeid___put_task_struct_rcu_cb", "__kcfi_typeid_audit_free_rule_rcu"),
    "free_mount_rcu": ("__kcfi_typeid___put_task_struct_rcu_cb", "__kcfi_typeid_audit_free_rule_rcu"),
    "free_sepol_rule_rcu": ("__kcfi_typeid___put_task_struct_rcu_cb", "__kcfi_typeid_audit_free_rule_rcu"),
    "omnisu_prctl_task_work": ("__kcfi_typeid___put_task_struct_rcu_cb", "__kcfi_typeid_audit_free_rule_rcu"),
}


def parse_kconfig_flags(config_path: Path) -> dict[str, str]:
    """Parse key=val and '# CONFIG_X is not set' entries from a kernel .config."""
    if not config_path.is_file():
        raise FileNotFoundError(f"Kernel .config file not found: {config_path}")
    flags: dict[str, str] = {}
    for raw in config_path.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = raw.strip()
        if not ln:
            continue
        m_unset = KCONFIG_UNSET_RE.match(ln)
        if m_unset:
            flags[m_unset.group(1)] = "n"
            continue
        m_val = KCONFIG_VAL_RE.match(ln)
        if m_val:
            val = m_val.group(2).strip()
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = val[1:-1]
            flags[m_val.group(1)] = val
    return flags


def _normalize_crc_hex(raw: str, label: str) -> str:
    val = raw.strip()
    if not val:
        return ""
    try:
        num = int(val, 0)
    except ValueError as exc:
        raise ValueError(f"Invalid {label} CRC value {raw!r}: expected 32-bit hex") from exc
    if num < 0 or num > 0xFFFFFFFF:
        raise ValueError(f"Out-of-range {label} CRC value {raw!r}: expected 32-bit uint")
    return f"0x{num:08x}"


def _extract_symvers_header_meta(lines: list[str]) -> dict[str, str]:
    meta: dict[str, str] = {}
    for raw in lines[:32]:
        s = raw.strip()
        if not s:
            continue
        if not s.startswith("#"):
            break
        body = s.lstrip("#").strip()
        for key in ("baseline", "kernel.release", "kernel_version", "kmi_generation", "localversion"):
            m = re.search(rf"\b{re.escape(key)}\s*[:=]\s*([A-Za-z0-9._+-]+)", body, re.IGNORECASE)
            if m:
                meta[key.lower()] = m.group(1)
    return meta


def validate_module_symvers(
    symvers_path: Path,
    *,
    baseline: str,
    kernel_version: str,
    krelease: str,
    kmi_generation: int,
    modversions_enabled: bool,
    prctl_hook_enabled: bool,
    expect_module_layout_crc: str = "",
    allow_release_mismatch: bool = False,
    extra_symvers: list[Path] | None = None,
) -> dict[str, object]:
    """Fail-closed preflight verification of Module.symvers presence, format, CRCs, and baseline ownership."""
    if not symvers_path.is_file():
        raise FileNotFoundError(
            f"Module.symvers preflight failed (build_readiness={READINESS_PREPARE_ONLY}): "
            f"missing {symvers_path}. Supply --vmlinux-symvers <path> for baseline {baseline!r} "
            f"({krelease}), use a module-build-ready --kbuild-out, or pass --prepare-only."
        )
    if symvers_path.stat().st_size == 0:
        raise ValueError(
            f"Module.symvers preflight failed (build_readiness={READINESS_PREPARE_ONLY}): "
            f"{symvers_path} is empty (0 bytes). Cannot proceed to MODPOST with CONFIG_MODVERSIONS=y."
        )

    raw_text = symvers_path.read_text(encoding="utf-8", errors="replace")
    lines = raw_text.splitlines()
    hdr_meta = _extract_symvers_header_meta(lines)

    # 1. Explicit ownership / version consistency checks (header metadata, sibling release, path markers)
    verified_provenance: list[str] = []
    if not allow_release_mismatch:
        if "baseline" in hdr_meta and hdr_meta["baseline"] != baseline:
            raise ValueError(
                f"Module.symvers baseline ownership mismatch in {symvers_path}: "
                f"header declares baseline={hdr_meta['baseline']!r}, target is {baseline!r}"
            )
        if "kernel.release" in hdr_meta and hdr_meta["kernel.release"] != krelease:
            raise ValueError(
                f"Module.symvers kernel.release mismatch in {symvers_path}: "
                f"header declares kernel.release={hdr_meta['kernel.release']!r}, target is {krelease!r}"
            )
        if "kernel_version" in hdr_meta and hdr_meta["kernel_version"] != kernel_version:
            raise ValueError(
                f"Module.symvers kernel_version mismatch in {symvers_path}: "
                f"header declares kernel_version={hdr_meta['kernel_version']!r}, target is {kernel_version!r}"
            )
        if "kmi_generation" in hdr_meta and kmi_generation > 0:
            if hdr_meta["kmi_generation"] != str(kmi_generation):
                raise ValueError(
                    f"Module.symvers kmi_generation mismatch in {symvers_path}: "
                    f"header declares kmi_generation={hdr_meta['kmi_generation']!r}, target is {kmi_generation}"
                )

        sibling_krel = symvers_path.parent / "include/config/kernel.release"
        if sibling_krel.is_file():
            sib_rel = sibling_krel.read_text(encoding="utf-8", errors="replace").strip()
            if not sib_rel:
                raise ValueError(
                    f"Module.symvers sibling kernel.release at {sibling_krel} is empty"
                )
            if sib_rel != krelease:
                raise ValueError(
                    f"Module.symvers sibling kernel.release mismatch for {symvers_path}: "
                    f"tree is {sib_rel!r}, target is {krelease!r}"
                )
            verified_provenance.append("sibling-kernel-release")
        sibling_cfg = symvers_path.parent / ".config"
        if sibling_cfg.is_file():
            sib_flags = parse_kconfig_flags(sibling_cfg)
            sib_mv = sib_flags.get("CONFIG_MODVERSIONS") == "y"
            if modversions_enabled and not sib_mv:
                raise ValueError(
                    f"Module.symvers sibling .config at {sibling_cfg} has CONFIG_MODVERSIONS!=y, "
                    f"incompatible with target CONFIG_MODVERSIONS=y"
                )

        path_scope = "/".join(symvers_path.parts[-3:])
        path_kvers = sorted(set(PATH_KVER_RE.findall(path_scope)))
        if path_kvers and kernel_version not in path_kvers:
            raise ValueError(
                f"Module.symvers path version mismatch for {symvers_path}: "
                f"path references {path_kvers}, target baseline {baseline!r} requires {kernel_version!r}"
            )
        path_kmis = sorted(set(PATH_KMI_RE.findall(path_scope)))
        if path_kmis and kmi_generation > 0 and str(kmi_generation) not in path_kmis:
            raise ValueError(
                f"Module.symvers path KMI mismatch for {symvers_path}: "
                f"path references kmi={path_kmis}, target baseline {baseline!r} requires kmi={kmi_generation}"
            )

    # 2. Strictly parse 5-column Linux 6.18 symbol table entries (zero malformed lines tolerated)
    entries: dict[str, tuple[str, str, str]] = {}
    vmlinux_count = 0
    malformed_lines: list[int] = []
    for lineno, raw_ln in enumerate(lines, 1):
        stripped = raw_ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = SYMVERS_LINE_RE.match(raw_ln.rstrip("\r\n"))
        if not m:
            malformed_lines.append(lineno)
            continue
        crc_hex = m.group(1).lower()
        sym = m.group(2)
        owner = m.group(3)
        exp_kind = m.group(4)
        entries[sym] = (crc_hex, owner, exp_kind)
        if owner == "vmlinux":
            vmlinux_count += 1

    if malformed_lines:
        sample = ", ".join(str(n) for n in malformed_lines[:5])
        raise ValueError(
            f"Module.symvers format invalid in {symvers_path}: "
            f"{len(malformed_lines)} malformed line(s) not matching strict 5-column Linux 6.18 tab format "
            f"(lines: {sample})"
        )
    if not entries:
        raise ValueError(
            f"Module.symvers preflight failed: {symvers_path} contains zero symbol entries"
        )
    if vmlinux_count == 0:
        raise ValueError(
            f"Module.symvers preflight failed: {symvers_path} has 0 vmlinux exports "
            "(appears to be an out-of-tree module symvers rather than vmlinux baseline Module.symvers)"
        )

    for extra_p in extra_symvers or []:
        if not extra_p.is_file():
            raise FileNotFoundError(f"Extra symvers missing: {extra_p}")
        extra_malformed: list[int] = []
        for lineno, raw_ln in enumerate(extra_p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            stripped = raw_ln.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = SYMVERS_LINE_RE.match(raw_ln.rstrip("\r\n"))
            if not m:
                extra_malformed.append(lineno)
                continue
            if m.group(2) not in entries:
                entries[m.group(2)] = (m.group(1).lower(), m.group(3), m.group(4))
        if extra_malformed:
            sample = ", ".join(str(n) for n in extra_malformed[:5])
            raise ValueError(
                f"Extra Module.symvers format invalid in {extra_p}: "
                f"{len(extra_malformed)} malformed line(s) not matching strict 5-column Linux 6.18 tab format "
                f"(lines: {sample})"
            )

    # 3. Validate CONFIG_MODVERSIONS CRC validity, verifiable baseline provenance, and required symbol closure
    module_layout_crc = ""
    if modversions_enabled:
        if "module_layout" not in entries:
            raise ValueError(
                f"Module.symvers configuration mismatch in {symvers_path}: "
                "CONFIG_MODVERSIONS=y requires vmlinux 'module_layout' entry"
            )
        ml_crc, ml_owner, _ = entries["module_layout"]
        if ml_owner != "vmlinux":
            raise ValueError(
                f"Module.symvers ownership mismatch in {symvers_path}: "
                f"'module_layout' owner is {ml_owner!r}, expected 'vmlinux'"
            )
        if ml_crc == "0x00000000":
            raise ValueError(
                f"Module.symvers configuration mismatch in {symvers_path}: "
                "'module_layout' has zero CRC 0x00000000 (generated without CONFIG_MODVERSIONS=y)"
            )
        module_layout_crc = ml_crc
        if expect_module_layout_crc:
            want_crc = _normalize_crc_hex(expect_module_layout_crc, "--expect-module-layout-crc")
            if ml_crc != want_crc:
                raise ValueError(
                    f"Module.symvers baseline mismatch in {symvers_path}: "
                    f"module_layout CRC={ml_crc} != expected {want_crc}"
                )
            verified_provenance.append("explicit-module-layout-crc")
        else:
            preset_info = BASELINE_PRESETS.get(baseline, {})
            preset_crc = str(preset_info.get("expected_module_layout_crc", "")).lower()
            preset_krel = str(preset_info.get("krelease", ""))
            if preset_crc and krelease == preset_krel:
                if ml_crc == preset_crc:
                    verified_provenance.append("baseline-known-module-layout-crc")
                elif "sibling-kernel-release" not in verified_provenance and not allow_release_mismatch:
                    raise ValueError(
                        f"Module.symvers baseline provenance mismatch in {symvers_path}: "
                        f"module_layout CRC={ml_crc} != known baseline {baseline!r} CRC {preset_crc}, "
                        "and no matching sibling include/config/kernel.release was found "
                        "(pass --expect-module-layout-crc to pin a custom kernel build)"
                    )

        if not allow_release_mismatch and not verified_provenance:
            raise ValueError(
                f"Module.symvers baseline provenance unverified for {symvers_path}: "
                f"module_layout CRC={ml_crc} has no matching known baseline CRC for {baseline!r}, "
                "no explicit --expect-module-layout-crc, and no matching sibling "
                f"include/config/kernel.release for target {krelease!r}"
            )

    branch_syms = REQUIRED_PRCTL_HOOK_BRANCH_SYMS if prctl_hook_enabled else REQUIRED_KPROBE_BRANCH_SYMS
    req_syms = REQUIRED_CORE_SYMS + branch_syms
    missing_syms = [s for s in req_syms if s not in entries]
    if missing_syms:
        branch_tag = "CONFIG_OMNISU_PRCTL_HOOK=y" if prctl_hook_enabled else "kprobe (CONFIG_OMNISU_PRCTL_HOOK=n)"
        raise ValueError(
            f"Module.symvers configuration/baseline mismatch in {symvers_path} for {branch_tag}: "
            f"missing required kernel exports {missing_syms}. "
            "Verify the symvers matches target baseline config and UNUSED_KSYMS_WHITELIST."
        )
    if modversions_enabled:
        zero_crc_syms = [s for s in req_syms if entries[s][0] == "0x00000000"]
        if zero_crc_syms:
            raise ValueError(
                f"Module.symvers configuration mismatch in {symvers_path}: "
                f"required exports have zero CRC 0x00000000 under CONFIG_MODVERSIONS=y: {zero_crc_syms}"
            )

    return {
        "status": READINESS_MODULE_BUILD_READY,
        "path": str(symvers_path),
        "sha256": _sha256_file(symvers_path),
        "entry_count": len(entries),
        "vmlinux_entry_count": vmlinux_count,
        "module_layout_crc": module_layout_crc,
        "provenance": verified_provenance,
        "modversions_enabled": modversions_enabled,
        "prctl_hook_enabled": prctl_hook_enabled,
        "baseline": baseline,
        "krelease": krelease,
    }


def _reject_mem_tmp(path_val: Path, label: str) -> None:
    resolved = path_val.resolve()
    if resolved == Path("/tmp") or str(resolved).startswith("/tmp/"):
        raise ValueError(f"{label} must stay on NVMe disk, refusing /tmp: {resolved}")
    if resolved == Path("/dev/shm") or str(resolved).startswith("/dev/shm/"):
        raise ValueError(f"{label} must stay on NVMe disk, refusing /dev/shm: {resolved}")


def _resolve_clang_bin(raw: str | None) -> str:
    if not raw:
        return ""
    p = Path(raw).expanduser()
    if p.name == "bin":
        return str(p)
    if (p / "bin").is_dir():
        return str(p / "bin")
    return str(p)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_build_config(args: argparse.Namespace) -> dict[str, object]:
    preset = dict(BASELINE_PRESETS[args.baseline])
    repo_root = Path(args.repo_root).expanduser().resolve() if args.repo_root else Path(__file__).resolve().parent.parent

    localversion = args.localversion if args.localversion is not None else str(preset["localversion"])
    if args.krelease is not None:
        krelease = args.krelease
    elif args.localversion is not None:
        krelease = f"{preset['kernel_version']}{localversion}"
    else:
        krelease = str(preset["krelease"])

    if args.expect_vermagic is not None:
        expect_vermagic = args.expect_vermagic
    elif krelease != str(preset["krelease"]):
        expect_vermagic = f"{krelease} SMP preempt mod_unload modversions aarch64"
    else:
        expect_vermagic = str(preset["vermagic"])

    clang_raw = args.clang_dir or os.environ.get("CLANG_BIN") or os.environ.get("OMNISU_LLVM_ROOT") or ""
    clang_bin = _resolve_clang_bin(clang_raw)
    kernel_src = args.kernel_src or os.environ.get("OMNISU_KSRC") or ""
    kbuild_out = args.kbuild_out or os.environ.get("OMNISU_KBUILD_OUT") or ""
    base_config = args.base_config or os.environ.get("OMNISU_BASE_CONFIG") or ""
    ksym_whitelist = args.ksym_whitelist or os.environ.get("OMNISU_KSYM_WHITELIST") or ""
    vmlinux_symvers = args.vmlinux_symvers or os.environ.get("OMNISU_VMLINUX_SYMVERS") or ""
    vmlinux_kcfi_typeids = args.vmlinux_kcfi_typeids or os.environ.get("OMNISU_VMLINUX_KCFI_TYPEIDS") or ""
    expect_ml_crc_raw = (
        args.expect_module_layout_crc
        if args.expect_module_layout_crc is not None
        else os.environ.get("OMNISU_EXPECT_MODULE_LAYOUT_CRC", "")
    )
    expect_ml_crc = _normalize_crc_hex(expect_ml_crc_raw, "--expect-module-layout-crc") if expect_ml_crc_raw else ""

    if args.expect_this_module_size is not None:
        expect_tm_sz = int(str(args.expect_this_module_size), 0)
    else:
        expect_tm_sz = int(preset["expect_this_module_size"])

    work_dir = args.work_dir or str(repo_root / ".build_tmp/kmod_build")
    out_dir = args.out_dir or str(repo_root / ".build_tmp/kmod_out")
    _reject_mem_tmp(Path(work_dir), "--work-dir")
    _reject_mem_tmp(Path(out_dir), "--out-dir")
    if kbuild_out:
        _reject_mem_tmp(Path(kbuild_out), "--kbuild-out")

    if args.prepare_only:
        planned_readiness = READINESS_PREPARE_ONLY
    elif vmlinux_symvers or (kbuild_out and (Path(kbuild_out).expanduser() / "Module.symvers").is_file()):
        # Never claim module-build-ready before Module.symvers is actually parsed and verified
        planned_readiness = READINESS_PENDING_SYMVERS
    elif base_config or kbuild_out:
        planned_readiness = READINESS_BLOCKED_SYMVERS
    else:
        planned_readiness = READINESS_PREPARE_ONLY

    return {
        "baseline": args.baseline,
        "kernel_version": str(preset["kernel_version"]),
        "kmi_generation": int(preset["kmi_generation"]),
        "kmi_tag": str(preset["kmi_tag"]),
        "clang_version_expected": str(preset["clang_version"]),
        "localversion": localversion,
        "krelease": krelease,
        "expect_vermagic": expect_vermagic,
        "expect_module_layout_crc": expect_ml_crc,
        "allow_release_mismatch": bool(args.allow_release_mismatch),
        "prepare_only": bool(args.prepare_only),
        "build_readiness": planned_readiness,
        "repo_root": str(repo_root),
        "kmod_name": args.kmod_name,
        "kernel_src": kernel_src,
        "kbuild_out": kbuild_out,
        "base_config": base_config,
        "ksym_whitelist": ksym_whitelist,
        "vmlinux_symvers": vmlinux_symvers,
        "vmlinux_kcfi_typeids": vmlinux_kcfi_typeids,
        "extra_symvers": list(args.extra_symvers or []),
        "clang_bin": clang_bin,
        "work_dir": work_dir,
        "out_dir": out_dir,
        "expect_this_module_size": expect_tm_sz,
        "max_stack_frame": int(args.max_stack_frame),
        "kcflags": args.kcflags,
        "jobs": int(args.jobs),
        "single_pass": bool(args.single_pass),
        "sign_key": args.sign_key or "",
        "sign_cert": args.sign_cert or "",
        "sig_hash": args.sig_hash,
    }


def _run(cmd: list[str], *, env: dict[str, str], cwd: Path | None = None) -> str:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"command failed (rc={proc.returncode}): {' '.join(cmd)}\n{proc.stdout}")
    return proc.stdout


def _copy_kmod_sources(repo_root: Path, dst_mod: Path) -> None:
    if dst_mod.exists():
        shutil.rmtree(dst_mod)
    dst_mod.mkdir(parents=True, exist_ok=True)
    for top_file in ("Kbuild", "Makefile"):
        src_f = repo_root / top_file
        if src_f.is_file():
            shutil.copy2(src_f, dst_mod / top_file)
    for sub in ("kmod", "include"):
        src_sub = repo_root / sub
        if not src_sub.is_dir():
            raise FileNotFoundError(f"Missing required directory in repo root: {src_sub}")
        for cur_root, dirnames, filenames in os.walk(src_sub):
            dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_MOD_DIRS and d != "patches"]
            rel = Path(cur_root).relative_to(repo_root)
            out_dir = dst_mod / rel
            out_dir.mkdir(parents=True, exist_ok=True)
            for fn in sorted(filenames):
                if fn in SKIP_MOD_NAMES or (fn.startswith(".") and fn.endswith(".cmd")) or fn.endswith(SKIP_MOD_SUFFIXES):
                    continue
                shutil.copy2(Path(cur_root) / fn, out_dir / fn)


def _rewrite_kbuild_output_makefile(pass_kout: Path, ksrc: Path) -> None:
    mf = pass_kout / "Makefile"
    if mf.is_file():
        lines: list[str] = []
        for ln in mf.read_text(encoding="utf-8").splitlines(keepends=True):
            if ln.startswith("export KBUILD_OUTPUT ="):
                lines.append(f"export KBUILD_OUTPUT = {pass_kout}\n")
            elif ln.startswith("MAKEARGS := -C "):
                lines.append(f"MAKEARGS := -C {ksrc}\n")
            else:
                lines.append(ln)
        mf.write_text("".join(lines), encoding="utf-8")
    src_link = pass_kout / "source"
    if src_link.is_symlink() or src_link.exists():
        src_link.unlink()
    src_link.symlink_to(ksrc)


def _prepare_kout_from_config(
    ksrc: Path,
    base_config: Path,
    ksym_whitelist: Path | None,
    pass_kout: Path,
    localversion: str,
    jobs: int,
    need_sign_file: bool,
    env: dict[str, str],
) -> None:
    if pass_kout.exists():
        shutil.rmtree(pass_kout)
    pass_kout.mkdir(parents=True, exist_ok=True)
    shutil.copy2(base_config, pass_kout / ".config")
    cfg_cmd = [
        str(ksrc / "scripts/config"),
        "--file", str(pass_kout / ".config"),
        "--set-str", "LOCALVERSION", localversion,
        "--disable", "LOCALVERSION_AUTO",
        "--disable", "RUST",
        "--disable", "ANDROID_BINDER_IPC_RUST",
        "--disable", "MODULE_SCMVERSION",
    ]
    raw_cfg = (pass_kout / ".config").read_text(encoding="utf-8", errors="replace")
    m_prot = re.search(r'^CONFIG_MODULE_SIG_PROTECT_LIST="([^"]*)"', raw_cfg, re.MULTILINE)
    if m_prot and m_prot.group(1) and not (ksrc / m_prot.group(1)).is_file() and not (pass_kout / m_prot.group(1)).is_file():
        cfg_cmd.extend(["--set-str", "MODULE_SIG_PROTECT_LIST", "", "--disable", "MODULE_SIG_PROTECT"])
    if ksym_whitelist is not None:
        cfg_cmd.extend(["--set-str", "UNUSED_KSYMS_WHITELIST", str(ksym_whitelist.resolve())])
    _run(cfg_cmd, env=env)
    _run([
        "make", "-C", str(ksrc), f"O={pass_kout}",
        "ARCH=arm64", "LLVM=1", "LOCALVERSION=", f"-j{jobs}", "olddefconfig",
    ], env=env)
    _run([
        "make", "-C", str(ksrc), f"O={pass_kout}",
        "ARCH=arm64", "LLVM=1", "LOCALVERSION=", f"-j{jobs}", "modules_prepare",
    ], env=env)
    if need_sign_file and not os.access(pass_kout / "scripts/sign-file", os.X_OK):
        _run([
            "make", "-C", str(ksrc), f"O={pass_kout}",
            "ARCH=arm64", "LLVM=1", "LOCALVERSION=", f"-j{jobs}", "scripts",
        ], env=env)


def _extract_modinfo_kv(ko_path: Path) -> list[tuple[str, str]]:
    blob = ko_path.read_bytes()
    if len(blob) < 64:
        raise RuntimeError(f"ELF too small: {ko_path}")
    import struct

    e_shoff = struct.unpack_from("<Q", blob, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", blob, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off, shstr_sz = shdrs[e_shstrndx][4], shdrs[e_shstrndx][5]
    shstr = blob[shstr_off:shstr_off + shstr_sz]
    out: list[tuple[str, str]] = []
    for sh in shdrs:
        end = shstr.find(b"\0", sh[0])
        sname = shstr[sh[0]:end].decode("ascii", "replace")
        if sname == ".modinfo":
            raw = blob[sh[4]:sh[4] + sh[5]]
            for item in raw.split(b"\0"):
                if b"=" in item:
                    k, v = item.decode("utf-8", "replace").split("=", 1)
                    out.append((k, v))
            return out
    raise RuntimeError(f".modinfo section missing in {ko_path}")


def _parse_kcfi_typeids_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        cols = s.split()
        if len(cols) >= 2 and cols[0].startswith("__kcfi_typeid_"):
            out[cols[0]] = _normalize_crc_hex(cols[1], "vmlinux_kcfi_typeids")
    return out


def _extract_versions_crcs(ko_path: Path) -> dict[str, str]:
    import struct

    blob = ko_path.read_bytes()
    if len(blob) < 64:
        return {}
    e_shoff = struct.unpack_from("<Q", blob, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", blob, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off, shstr_sz = shdrs[e_shstrndx][4], shdrs[e_shstrndx][5]
    shstr = blob[shstr_off:shstr_off + shstr_sz]
    out: dict[str, str] = {}
    for sh in shdrs:
        end = shstr.find(b"\0", sh[0])
        sname = shstr[sh[0]:end].decode("ascii", "replace")
        if sname == "__versions":
            raw = blob[sh[4]:sh[4] + sh[5]]
            for off in range(0, len(raw) - 63, 64):
                crc = struct.unpack_from("<Q", raw, off)[0] & 0xFFFFFFFF
                name = raw[off + 8:off + 64].split(b"\0", 1)[0].decode("ascii", "replace")
                if name:
                    out[name] = f"0x{crc:08x}"
            return out
    return out


def _extract_ko_func_kcfi_preambles(ko_path: Path) -> dict[str, str]:
    """Extract 4-byte ARM64 KCFI preamble words immediately before STT_FUNC symbols."""
    import struct

    blob = ko_path.read_bytes()
    if len(blob) < 64 or blob[:4] != b"\x7fELF" or blob[4] != 2 or blob[5] != 1:
        return {}
    e_shoff = struct.unpack_from("<Q", blob, 40)[0]
    e_shentsize, e_shnum, _e_shstrndx = struct.unpack_from("<HHH", blob, 58)
    if e_shoff == 0 or e_shentsize < 64 or e_shnum == 0:
        return {}
    if e_shoff + e_shnum * e_shentsize > len(blob):
        return {}

    shdrs = [struct.unpack_from("<IIQQQQIIQQ", blob, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    symtab_sh = next((sh for sh in shdrs if sh[1] == 2), None)  # SHT_SYMTAB
    if symtab_sh is None:
        return {}
    str_idx = symtab_sh[6]
    if str_idx <= 0 or str_idx >= e_shnum:
        return {}
    str_sh = shdrs[str_idx]
    if str_sh[4] + str_sh[5] > len(blob) or symtab_sh[4] + symtab_sh[5] > len(blob):
        return {}
    strtab = blob[str_sh[4]:str_sh[4] + str_sh[5]]
    symraw = blob[symtab_sh[4]:symtab_sh[4] + symtab_sh[5]]
    entsize = symtab_sh[9] if symtab_sh[9] >= 24 else 24

    out: dict[str, str] = {}
    for off in range(0, len(symraw) - entsize + 1, entsize):
        st_name, st_info, _st_other, st_shndx, st_value, _st_size = struct.unpack_from("<IBBHQQ", symraw, off)
        if (st_info & 0xF) != 2:  # STT_FUNC
            continue
        if st_shndx == 0 or st_shndx >= e_shnum or st_value < 4:
            continue
        sec = shdrs[st_shndx]
        if (sec[2] & 0x4) == 0:  # SHF_EXECINSTR
            continue
        pre_pos = sec[4] + st_value - 4
        if pre_pos < sec[4] or pre_pos + 4 > len(blob):
            continue
        if st_name >= len(strtab):
            continue
        end = strtab.find(b"\0", st_name)
        name = strtab[st_name:(end if end != -1 else len(strtab))].decode("ascii", "replace")
        if name:
            word = struct.unpack_from("<I", blob, pre_pos)[0]
            out[name] = f"0x{word:08x}"
    return out


def audit_ko_elf(
    ko_path: Path,
    clang_bin: Path,
    expect_vermagic: str,
    expect_tm_sz: int,
    max_stack_frame: int,
    env: dict[str, str],
    *,
    vmlinux_kcfi_map: dict[str, str] | None = None,
    expect_module_layout_crc: str = "",
) -> dict[str, object]:
    modinfo = _extract_modinfo_kv(ko_path)
    vermagics = [v for k, v in modinfo if k == "vermagic"]
    if not vermagics or vermagics[0] != expect_vermagic:
        raise RuntimeError(f"vermagic mismatch in {ko_path.name}: got={vermagics} expected={expect_vermagic!r}")

    readelf = clang_bin / "llvm-readelf"
    objdump = clang_bin / "llvm-objdump"
    relocs = _run([str(readelf), "-r", str(ko_path)], env=env)
    got_lines = [ln for ln in relocs.splitlines() if "GOT" in ln]
    if got_lines:
        raise RuntimeError(f"Forbidden GOT relocations found in {ko_path.name}: {got_lines[:5]}")

    secs = _run([str(readelf), "-SW", str(ko_path)], env=env)
    m_tm = re.search(
        r"\.gnu\.linkonce\.this_module\s+\S+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)",
        secs,
    )
    if m_tm is None:
        raise RuntimeError(f".gnu.linkonce.this_module section missing in {ko_path.name}")
    tm_sz = int(m_tm.group(1), 16)
    if expect_tm_sz > 0 and tm_sz != expect_tm_sz:
        raise RuntimeError(
            f".gnu.linkonce.this_module size mismatch: got=0x{tm_sz:x} expected=0x{expect_tm_sz:x}"
        )

    syms = _run([str(readelf), "--elf-output-style=GNU", "-s", str(ko_path)], env=env)
    weak_undef: list[str] = []
    undef_syms: list[str] = []
    ko_kcfi_ids: dict[str, str] = {}
    for ln in syms.splitlines():
        cols = ln.split()
        if len(cols) >= 8 and cols[6] == "UND":
            bind = cols[4]
            name = cols[7]
            undef_syms.append(name)
            if bind == "WEAK":
                weak_undef.append(name)
        elif len(cols) >= 8 and cols[6] == "ABS" and cols[7].startswith("__kcfi_typeid_"):
            ko_kcfi_ids[cols[7]] = f"0x{int(cols[1], 16) & 0xFFFFFFFF:08x}"
    if weak_undef:
        raise RuntimeError(f"Weak undefined symbols not permitted: {weak_undef}")

    kcfi_mismatches: list[str] = []
    kcfi_preamble_checks: dict[str, dict[str, str]] = {}
    if vmlinux_kcfi_map is not None:
        for sym, val in sorted(ko_kcfi_ids.items()):
            if sym in vmlinux_kcfi_map and vmlinux_kcfi_map[sym] != val:
                kcfi_mismatches.append(f"{sym}: ko={val} != vmlinux={vmlinux_kcfi_map[sym]}")
        ko_preambles = _extract_ko_func_kcfi_preambles(ko_path)
        for cb_name, ref_syms in sorted(KO_CALLBACK_KCFI_SIGNATURE_REFS.items()):
            if cb_name not in ko_preambles:
                continue
            ref_sym = next((r for r in ref_syms if r in vmlinux_kcfi_map), None)
            if ref_sym is None:
                continue
            got = ko_preambles[cb_name]
            want = vmlinux_kcfi_map[ref_sym]
            kcfi_preamble_checks[cb_name] = {
                "preamble": got,
                "vmlinux_ref": ref_sym,
                "expected": want,
            }
            if got != want:
                kcfi_mismatches.append(f"preamble:{cb_name}: ko={got} != {ref_sym}={want}")
        if kcfi_mismatches:
            raise RuntimeError(f"KCFI typeid mismatches in {ko_path.name}: {kcfi_mismatches[:5]}")
        if len(ko_kcfi_ids) + len(kcfi_preamble_checks) == 0:
            raise RuntimeError(
                f"KCFI verification enabled for {ko_path.name} but verified 0 ABS typeids and 0 callback preambles"
            )

    ver_crcs = _extract_versions_crcs(ko_path)
    ko_ml_crc = ver_crcs.get("module_layout", "")
    if expect_module_layout_crc:
        want_ml = _normalize_crc_hex(expect_module_layout_crc, "expect_module_layout_crc")
        if ko_ml_crc != want_ml:
            raise RuntimeError(
                f"__versions module_layout CRC mismatch in {ko_path.name}: got={ko_ml_crc!r} expected={want_ml!r}"
            )

    dis = _run([str(objdump), "-d", str(ko_path)], env=env)
    cur_fn = "<unknown>"
    max_frame = 0
    max_fn = "<none>"
    for ln in dis.splitlines():
        m_fn = re.match(r"^[0-9a-fA-F]+\s+<([^>]+)>:", ln)
        if m_fn:
            cur_fn = m_fn.group(1)
            continue
        m_sub = re.search(r"\bsub\s+sp,\s*sp,\s*#(0x[0-9a-fA-F]+|\d+)(?:,\s*lsl\s*)?", ln)
        if m_sub:
            val = int(m_sub.group(1), 0)
            if "lsl " in ln:
                val <<= 12
            if val > max_frame:
                max_frame = val
                max_fn = cur_fn
    if max_frame > max_stack_frame:
        raise RuntimeError(f"Stack frame budget exceeded: {max_fn} uses {max_frame} B > {max_stack_frame} B")

    return {
        "vermagic": vermagics[0],
        "this_module_size_hex": f"0x{tm_sz:x}",
        "got_relocation_count": 0,
        "weak_undef_symbols": weak_undef,
        "undef_symbol_count": len(undef_syms),
        "undef_symbols": sorted(set(undef_syms)),
        "module_layout_crc_in_ko": ko_ml_crc,
        "versions_entry_count": len(ver_crcs),
        "kcfi_checked": vmlinux_kcfi_map is not None,
        "kcfi_typeid_count": len(ko_kcfi_ids) + len(kcfi_preamble_checks),
        "kcfi_abs_typeid_count": len(ko_kcfi_ids),
        "kcfi_preamble_verified_count": len(kcfi_preamble_checks),
        "kcfi_preamble_checks": kcfi_preamble_checks,
        "kcfi_mismatches": kcfi_mismatches,
        "max_stack_frame_bytes": max_frame,
        "max_stack_frame_func": max_fn,
    }


def build_and_verify(cfg: dict[str, object]) -> dict[str, object]:
    repo_root = Path(str(cfg["repo_root"]))
    ksrc = Path(str(cfg["kernel_src"])).expanduser().resolve()
    clang_bin = Path(str(cfg["clang_bin"])).expanduser().resolve()
    work_dir = Path(str(cfg["work_dir"])).expanduser().resolve()
    out_dir = Path(str(cfg["out_dir"])).expanduser().resolve()
    kmod_name = str(cfg["kmod_name"])
    sign_key = str(cfg["sign_key"])
    sign_cert = str(cfg["sign_cert"])

    if not ksrc.is_dir():
        raise FileNotFoundError(f"Kernel source directory not found: {ksrc}")
    if not (clang_bin / "clang").is_file():
        raise FileNotFoundError(f"clang binary not found under --clang-dir: {clang_bin}")
    if bool(sign_key) != bool(sign_cert):
        raise ValueError("--sign-key and --sign-cert must be provided together")
    if sign_key and (not Path(sign_key).is_file() or not Path(sign_cert).is_file()):
        raise FileNotFoundError("--sign-key and --sign-cert must point to readable files")

    kbuild_out_raw = str(cfg["kbuild_out"])
    base_config_raw = str(cfg["base_config"])
    prepare_only = bool(cfg.get("prepare_only", False))
    expect_ml_crc = str(cfg.get("expect_module_layout_crc", ""))
    if not kbuild_out_raw and not base_config_raw:
        raise ValueError("Provide either --kbuild-out (prepared tree) or --base-config")

    env = dict(os.environ)
    env["PATH"] = f"{clang_bin}:{env.get('PATH', '')}"
    env["LIBCLANG_PATH"] = str(clang_bin.parent / "lib")
    env["KBUILD_BUILD_USER"] = env.get("KBUILD_BUILD_USER", "builder")
    env["KBUILD_BUILD_HOST"] = env.get("KBUILD_BUILD_HOST", "omnisu-build")
    env["KBUILD_BUILD_TIMESTAMP"] = env.get("KBUILD_BUILD_TIMESTAMP", "Thu Jan  1 00:00:00 UTC 1970")
    env["KBUILD_BUILD_VERSION"] = env.get("KBUILD_BUILD_VERSION", "1")
    env["SOURCE_DATE_EPOCH"] = env.get("SOURCE_DATE_EPOCH", "1764547200")
    env["ZERO_AR_DATE"] = "1"
    env["KBUILD_GENDWARFKSYMS_STABLE"] = "1"
    env["LC_ALL"] = "C"

    extra_symvers = [str(Path(s).expanduser().resolve()) for s in cfg["extra_symvers"]]  # type: ignore[index]
    extra_symvers_paths = [Path(s) for s in extra_symvers]
    for s in extra_symvers_paths:
        if not s.is_file():
            raise FileNotFoundError(f"Extra symvers missing: {s}")
    vmlinux_symvers = Path(str(cfg["vmlinux_symvers"])).expanduser().resolve() if cfg["vmlinux_symvers"] else None
    if vmlinux_symvers and not vmlinux_symvers.is_file():
        raise FileNotFoundError(f"vmlinux symvers missing: {vmlinux_symvers}")
    vmlinux_kcfi_path = (
        Path(str(cfg["vmlinux_kcfi_typeids"])).expanduser().resolve()
        if cfg.get("vmlinux_kcfi_typeids")
        else None
    )
    if vmlinux_kcfi_path and not vmlinux_kcfi_path.is_file():
        raise FileNotFoundError(f"vmlinux KCFI typeids missing: {vmlinux_kcfi_path}")
    vmlinux_kcfi_map = _parse_kcfi_typeids_file(vmlinux_kcfi_path) if vmlinux_kcfi_path else None

    # Mandatory fail-closed preflight BEFORE running make modules_prepare / MODPOST
    preflight_cfg_path = (
        (Path(kbuild_out_raw).expanduser().resolve() / ".config")
        if kbuild_out_raw
        else Path(base_config_raw).expanduser().resolve()
    )
    preflight_flags = parse_kconfig_flags(preflight_cfg_path)
    preflight_modversions = preflight_flags.get("CONFIG_MODVERSIONS") == "y"
    preflight_prctl_hook = preflight_flags.get("CONFIG_OMNISU_PRCTL_HOOK") == "y"
    symvers_gate: dict[str, object] = {
        "status": READINESS_PREPARE_ONLY,
        "modversions_enabled": preflight_modversions,
        "prctl_hook_enabled": preflight_prctl_hook,
    }

    if not prepare_only and preflight_modversions:
        if kbuild_out_raw:
            effective_symvers = vmlinux_symvers or (Path(kbuild_out_raw).expanduser().resolve() / "Module.symvers")
        else:
            if vmlinux_symvers is None:
                raise ValueError(
                    f"Fail-Closed preflight (build_readiness={READINESS_PREPARE_ONLY}): "
                    f"--base-config {preflight_cfg_path} enables CONFIG_MODVERSIONS=y, but clean "
                    "modules_prepare does NOT produce Module.symvers. Provide a matching baseline "
                    "--vmlinux-symvers <Module.symvers> to reach module-build-ready, supply a "
                    "pre-built --kbuild-out containing Module.symvers, or pass --prepare-only."
                )
            effective_symvers = vmlinux_symvers
        symvers_gate = validate_module_symvers(
            effective_symvers,
            baseline=str(cfg["baseline"]),
            kernel_version=str(cfg["kernel_version"]),
            krelease=str(cfg["krelease"]),
            kmi_generation=int(cfg["kmi_generation"]),
            modversions_enabled=preflight_modversions,
            prctl_hook_enabled=preflight_prctl_hook,
            expect_module_layout_crc=expect_ml_crc,
            allow_release_mismatch=bool(cfg["allow_release_mismatch"]),
            extra_symvers=extra_symvers_paths,
        )

    work_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    passes = (1,) if (cfg["single_pass"] or prepare_only) else (1, 2)
    pass_hashes: list[str] = []
    elf_gate: dict[str, object] = {}
    final_ko: Path | None = None
    final_kout: Path | None = None
    observed_krel = ""

    for r_idx in passes:
        pdir = work_dir / f"r{r_idx}"
        if pdir.exists():
            shutil.rmtree(pdir)
        pass_kout = pdir / "kbuild_o"
        pass_mod = pdir / "mod_src"

        if kbuild_out_raw:
            shutil.copytree(Path(kbuild_out_raw).expanduser().resolve(), pass_kout, symlinks=True)
            _rewrite_kbuild_output_makefile(pass_kout, ksrc)
            if sign_key and not os.access(pass_kout / "scripts/sign-file", os.X_OK):
                _run([
                    "make", "-C", str(ksrc), f"O={pass_kout}",
                    "ARCH=arm64", "LLVM=1", "LOCALVERSION=", f"-j{cfg['jobs']}", "scripts",
                ], env=env)
        else:
            ksym_wl = Path(str(cfg["ksym_whitelist"])).expanduser().resolve() if cfg["ksym_whitelist"] else None
            _prepare_kout_from_config(
                ksrc,
                Path(base_config_raw).expanduser().resolve(),
                ksym_wl,
                pass_kout,
                str(cfg["localversion"]),
                int(cfg["jobs"]),
                bool(sign_key),
                env,
            )

        krel_file = pass_kout / "include/config/kernel.release"
        if not krel_file.is_file():
            raise FileNotFoundError(f"Prepared tree missing kernel.release: {krel_file}")
        observed_krel = krel_file.read_text(encoding="utf-8").strip()
        if not cfg["allow_release_mismatch"] and observed_krel != str(cfg["krelease"]):
            raise RuntimeError(
                f"kernel.release={observed_krel!r} != expected {cfg['krelease']!r}"
            )

        # Re-check effective post-olddefconfig .config flags before proceeding to module compilation
        eff_flags = parse_kconfig_flags(pass_kout / ".config")
        eff_modversions = eff_flags.get("CONFIG_MODVERSIONS") == "y"
        eff_prctl_hook = eff_flags.get("CONFIG_OMNISU_PRCTL_HOOK") == "y"

        if prepare_only:
            if vmlinux_symvers is not None:
                sym_dst = pass_kout / "Module.symvers"
                if sym_dst.exists():
                    sym_dst.chmod(0o644)
                shutil.copy2(vmlinux_symvers, sym_dst)
                sym_dst.chmod(0o444)
            cand_sym = pass_kout / "Module.symvers"
            symvers_present = cand_sym.is_file() and cand_sym.stat().st_size > 0
            final_kout = pass_kout
            symvers_gate = {
                "status": READINESS_PREPARE_ONLY,
                "modversions_enabled": eff_modversions,
                "prctl_hook_enabled": eff_prctl_hook,
                "symvers_present": symvers_present,
            }
            break

        if eff_modversions:
            # Validate original vmlinux_symvers provenance BEFORE copying into pass_kout so freshly
            # prepared pass_kout/include/config/kernel.release cannot launder an unverified file.
            eff_symvers_src = vmlinux_symvers if vmlinux_symvers is not None else (pass_kout / "Module.symvers")
            symvers_gate = validate_module_symvers(
                eff_symvers_src,
                baseline=str(cfg["baseline"]),
                kernel_version=str(cfg["kernel_version"]),
                krelease=observed_krel if cfg["allow_release_mismatch"] else str(cfg["krelease"]),
                kmi_generation=int(cfg["kmi_generation"]),
                modversions_enabled=eff_modversions,
                prctl_hook_enabled=eff_prctl_hook,
                expect_module_layout_crc=expect_ml_crc,
                allow_release_mismatch=bool(cfg["allow_release_mismatch"]),
                extra_symvers=extra_symvers_paths,
            )
            if vmlinux_symvers is not None:
                sym_dst = pass_kout / "Module.symvers"
                if sym_dst.exists():
                    sym_dst.chmod(0o644)
                shutil.copy2(vmlinux_symvers, sym_dst)
                sym_dst.chmod(0o444)
        else:
            if vmlinux_symvers is not None:
                sym_dst = pass_kout / "Module.symvers"
                if sym_dst.exists():
                    sym_dst.chmod(0o644)
                shutil.copy2(vmlinux_symvers, sym_dst)
                sym_dst.chmod(0o444)
            symvers_gate = {
                "status": READINESS_MODULE_BUILD_READY,
                "modversions_enabled": False,
                "prctl_hook_enabled": eff_prctl_hook,
                "symvers_present": (pass_kout / "Module.symvers").is_file(),
            }

        _copy_kmod_sources(repo_root, pass_mod)

        make_cmd = [
            "make", "-C", str(ksrc), f"O={pass_kout}",
            "ARCH=arm64", "LLVM=1", "LOCALVERSION=", "KBUILD_GENDWARFKSYMS_STABLE=1",
            "KBUILD_MODPOST_WARN=",
            f"M={pass_mod}",
        ]
        if extra_symvers:
            make_cmd.append(f"KBUILD_EXTRA_SYMBOLS={' '.join(extra_symvers)}")
        make_cmd.append(f"KCFLAGS={cfg['kcflags']}")
        make_cmd.extend([f"-j{cfg['jobs']}", "modules"])
        mod_out = _run(make_cmd, env=env)
        modpost_bad = [
            ln for ln in mod_out.splitlines()
            if ("modpost:" in ln.lower() and ("undefined!" in ln.lower() or "warning:" in ln.lower()))
        ]
        if modpost_bad:
            raise RuntimeError(f"MODPOST reported undefined/warning symbols under strict gate: {modpost_bad[:5]}")

        built_kos = sorted(pass_mod.rglob(f"{kmod_name}.ko"))
        if len(built_kos) != 1:
            raise RuntimeError(f"Expected 1 {kmod_name}.ko under {pass_mod}, found {built_kos}")
        ko = built_kos[0]
        elf_gate = audit_ko_elf(
            ko,
            clang_bin,
            str(cfg["expect_vermagic"]),
            int(cfg["expect_this_module_size"]),
            int(cfg["max_stack_frame"]),
            env,
            vmlinux_kcfi_map=vmlinux_kcfi_map,
            expect_module_layout_crc=str(symvers_gate.get("module_layout_crc", "") or expect_ml_crc),
        )
        pass_hashes.append(_sha256_file(ko))
        final_ko = ko
        final_kout = pass_kout

    if prepare_only:
        if final_kout is None:
            raise RuntimeError("Internal error: prepare-only pass produced no kbuild output tree")
        report: dict[str, object] = {
            "passed": True,
            "build_readiness": READINESS_PREPARE_ONLY,
            "module_built": False,
            "baseline": cfg["baseline"],
            "observed_kernel_release": observed_krel,
            "prepared_kbuild_out": str(final_kout),
            "symvers_gate": symvers_gate,
        }
        (out_dir / "kmod-build-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return report

    if len(pass_hashes) == 2 and pass_hashes[0] != pass_hashes[1]:
        raise RuntimeError(f"Non-deterministic {kmod_name}.ko build: R1={pass_hashes[0]} != R2={pass_hashes[1]}")

    if final_ko is None or final_kout is None:
        raise RuntimeError("Internal error: module build loop completed without producing output .ko")
    out_ko = out_dir / f"{kmod_name}.ko"
    shutil.copy2(final_ko, out_ko)
    signed = False
    if sign_key:
        _run([
            str(final_kout / "scripts/sign-file"),
            str(cfg["sig_hash"]),
            sign_key,
            sign_cert,
            str(out_ko),
        ], env=env)
        tail = out_ko.read_bytes()[-len(SIG_TRAILER):]
        if tail != SIG_TRAILER:
            raise RuntimeError(f"Signed {out_ko.name} missing module signature trailer")
        signed = True

    report = {
        "passed": True,
        "build_readiness": READINESS_MODULE_BUILD_READY,
        "module_built": True,
        "baseline": cfg["baseline"],
        "observed_kernel_release": observed_krel,
        "unsigned_r1_sha256": pass_hashes[0],
        "unsigned_r2_sha256": pass_hashes[-1],
        "reproducible_r1_eq_r2": len(pass_hashes) == 2 and pass_hashes[0] == pass_hashes[-1],
        "signed": signed,
        "out_ko": str(out_ko),
        "out_ko_sha256": _sha256_file(out_ko),
        "symvers_gate": symvers_gate,
        "elf_gate": elf_gate,
    }
    (out_dir / "kmod-build-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Build and gate the OmniSU out-of-tree Linux 6.18 module.")
    ap.add_argument("--repo-root", default=None, help="Path to OmniSU repository root.")
    ap.add_argument("--baseline", choices=sorted(BASELINE_PRESETS.keys()), default="6.18.32-4k",
                    help="Target kernel/KMI baseline preset (default: 6.18.32-4k).")
    ap.add_argument("--kernel-src", default=None, help="Read-only Linux 6.18 kernel source tree.")
    ap.add_argument("--kbuild-out", default=None, help="Prepared kernel build tree O=... (alternative to --base-config).")
    ap.add_argument("--base-config", default=None, help="Base kernel .config if preparing kbuild tree cleanly.")
    ap.add_argument("--ksym-whitelist", default=None, help="Optional UNUSED_KSYMS_WHITELIST file.")
    ap.add_argument("--vmlinux-symvers", default=None, help="Optional vmlinux Module.symvers override.")
    ap.add_argument("--vmlinux-kcfi-typeids", default=None, help="Optional vmlinux KCFI typeid table for 0-mismatch verification.")
    ap.add_argument("--extra-symvers", action="append", default=[], help="Additional Module.symvers files.")
    ap.add_argument("--clang-dir", default=None, help="Clang/LLVM toolchain root or bin directory.")
    ap.add_argument("--krelease", default=None, help="Expected kernel.release string (e.g. 6.18.67-4k).")
    ap.add_argument("--localversion", default=None, help="Override CONFIG_LOCALVERSION (default preset -4k).")
    ap.add_argument("--kmod-name", default="omnisu", help="Module filename stem without .ko.")
    ap.add_argument("--expect-vermagic", default=None, help="Exact expected .modinfo vermagic string.")
    ap.add_argument("--expect-module-layout-crc", "--expected-module-layout-crc", dest="expect_module_layout_crc", default=None,
                    help="Optional expected 32-bit hex CRC for vmlinux module_layout (or OMNISU_EXPECT_MODULE_LAYOUT_CRC).")
    ap.add_argument("--expect-this-module-size", default=None, help="Exact .gnu.linkonce.this_module size (0 disables).")
    ap.add_argument("--prepare-only", action="store_true",
                    help="Only prepare kernel output tree (olddefconfig + modules_prepare) without building modules.")
    ap.add_argument("--max-stack-frame", type=int, default=1536, help="Max allowed ARM64 function stack frame bytes.")
    ap.add_argument(
        "--kcflags",
        default="-Werror -Wmissing-prototypes -Wunused-function -Wunused-variable -Wunused-but-set-variable -Wframe-larger-than=1536 -fno-ident -g0",
        help="KCFLAGS passed to Kbuild.",
    )
    ap.add_argument("--work-dir", default=None, help="NVMe scratch directory (never /tmp or /dev/shm).")
    ap.add_argument("--out-dir", default=None, help="Output directory for built .ko and JSON report.")
    ap.add_argument("--sign-key", default=None, help="Optional module signing private key PEM.")
    ap.add_argument("--sign-cert", default=None, help="Optional module signing X.509 certificate.")
    ap.add_argument("--sig-hash", default="sha512", choices=["sha256", "sha512"], help="Module signature hash algorithm.")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 8, help="Parallel make jobs.")
    ap.add_argument("--single-pass", action="store_true", help="Skip second reproducibility verification pass.")
    ap.add_argument("--allow-release-mismatch", action="store_true", help="Skip strict kernel.release check.")
    ap.add_argument("--print-config", action="store_true", help="Print resolved JSON configuration and exit.")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    cfg = resolve_build_config(args)
    if args.print_config:
        print(json.dumps(cfg, indent=2, sort_keys=True))
        return 0
    report = build_and_verify(cfg)
    if report.get("build_readiness") == READINESS_PREPARE_ONLY:
        print(
            f"OMNISU_KMOD_PREPARE_PASS readiness={report['build_readiness']} "
            f"baseline={report['baseline']} krel={report['observed_kernel_release']} "
            f"kout={report['prepared_kbuild_out']}"
        )
        return 0
    eg = report["elf_gate"]
    print(
        f"OMNISU_KMOD_BUILD_PASS readiness={report['build_readiness']} "
        f"baseline={report['baseline']} "
        f"krel={report['observed_kernel_release']} r1_eq_r2={report['reproducible_r1_eq_r2']} "
        f"tm={eg['this_module_size_hex']} max_stack={eg['max_stack_frame_bytes']}B "  # type: ignore[index]
        f"signed={report['signed']} sha256={report['out_ko_sha256']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

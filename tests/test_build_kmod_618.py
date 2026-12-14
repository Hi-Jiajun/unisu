#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Positive and negative unit tests for scripts/build_kmod_618.py Module.symvers preflight."""
from __future__ import annotations

import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_kmod_builder():
    spec = importlib.util.spec_from_file_location("unisu_build_kmod_618", REPO_ROOT / "scripts/build_kmod_618.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to load scripts/build_kmod_618.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bk = _load_kmod_builder()


def _make_symvers_text(
    *,
    module_layout_crc: str = "0x60801db3",
    include_module_layout: bool = True,
    include_kprobe_syms: bool = True,
    include_prctl_hook_syms: bool = False,
    omit_syms: set[str] | None = None,
    zero_crc_syms: set[str] | None = None,
    header_comments: list[str] | None = None,
    owner: str = "vmlinux",
) -> str:
    omit = omit_syms or set()
    zeros = zero_crc_syms or set()
    lines: list[str] = list(header_comments or [])
    if include_module_layout and "module_layout" not in omit:
        crc = "0x00000000" if "module_layout" in zeros else module_layout_crc
        lines.append(f"{crc}\tmodule_layout\t{owner}\tEXPORT_SYMBOL\t")
    syms = list(bk.REQUIRED_CORE_SYMS)
    if include_kprobe_syms:
        syms.extend(bk.REQUIRED_KPROBE_BRANCH_SYMS)
    if include_prctl_hook_syms:
        syms.extend(bk.REQUIRED_PRCTL_HOOK_BRANCH_SYMS)
    for idx, sym in enumerate(syms, 1):
        if sym in omit:
            continue
        crc = "0x00000000" if sym in zeros else f"0x{0x10000000 + idx:08x}"
        exp = "EXPORT_SYMBOL_GPL" if sym.startswith("unisu_") or sym == "register_kprobe" else "EXPORT_SYMBOL"
        lines.append(f"{crc}\t{sym}\t{owner}\t{exp}\t")
    return "\n".join(lines) + "\n"


class TestBuildKmod618SymversPreflight(unittest.TestCase):
    def setUp(self) -> None:
        scratch = REPO_ROOT / ".build_tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        self.td = Path(tempfile.mkdtemp(prefix="unisu_kmod_symvers_ut_", dir=str(scratch)))
        self.ksrc = self.td / "ksrc"
        self.ksrc.mkdir()
        self.clang_bin = self.td / "clang/bin"
        self.clang_bin.mkdir(parents=True)
        (self.clang_bin / "clang").write_text("#!/bin/sh\n", encoding="utf-8")
        self.base_cfg = self.td / "base.config"
        self.base_cfg.write_text(
            "CONFIG_MODULES=y\n"
            "CONFIG_MODVERSIONS=y\n"
            "# CONFIG_UNISU_PRCTL_HOOK is not set\n",
            encoding="utf-8",
        )
        self.work_dir = self.td / "work"
        self.out_dir = self.td / "out"

    def tearDown(self) -> None:
        if self.td.exists():
            shutil.rmtree(self.td)

    def _cfg(self, extra_argv: list[str]) -> dict[str, object]:
        argv = [
            "--baseline", "6.18.32-4k",
            "--kernel-src", str(self.ksrc),
            "--clang-dir", str(self.clang_bin),
            "--work-dir", str(self.work_dir),
            "--out-dir", str(self.out_dir),
            *extra_argv,
        ]
        return bk.resolve_build_config(bk.parse_args(argv))

    def test_base_config_without_symvers_fails_closed_before_prepare(self) -> None:
        cfg = self._cfg(["--base-config", str(self.base_cfg)])
        self.assertEqual(cfg["build_readiness"], bk.READINESS_BLOCKED_SYMVERS)
        with mock.patch.object(bk, "_prepare_kout_from_config") as m_prep:
            with self.assertRaisesRegex(ValueError, "prepare-only|CONFIG_MODVERSIONS=y"):
                bk.build_and_verify(cfg)
            m_prep.assert_not_called()

    def test_kbuild_out_missing_or_empty_symvers_fails_closed(self) -> None:
        kout = self.td / "kbuild_o_prepare_only"
        kout.mkdir()
        (kout / ".config").write_text("CONFIG_MODVERSIONS=y\n", encoding="utf-8")

        cfg = self._cfg(["--kbuild-out", str(kout)])
        with self.assertRaisesRegex(FileNotFoundError, "Module.symvers preflight failed"):
            bk.build_and_verify(cfg)

        (kout / "Module.symvers").write_text("", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "empty"):
            bk.build_and_verify(cfg)

    def test_empty_malformed_and_zero_crc_symvers_rejected(self) -> None:
        empty_f = self.td / "empty.symvers"
        empty_f.write_text("   \n# comment only\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "zero symbol entries"):
            bk.validate_module_symvers(
                empty_f,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        bad_fmt = self.td / "badfmt.symvers"
        bad_fmt.write_text("not a symvers line\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "format invalid"):
            bk.validate_module_symvers(
                bad_fmt,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        zero_ml = self.td / "zero_crc.symvers"
        zero_ml.write_text(_make_symvers_text(zero_crc_syms={"module_layout"}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "zero CRC 0x00000000"):
            bk.validate_module_symvers(
                zero_ml,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        mod_only = self.td / "mod_only.symvers"
        mod_only.write_text(_make_symvers_text(owner="drivers/foo/bar"), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "0 vmlinux exports"):
            bk.validate_module_symvers(
                mod_only,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

    def test_wrong_baseline_version_header_sibling_and_crc_rejected(self) -> None:
        # 1. Path references 6.18.67 while target is 6.18.32-4k
        wrong_ver_dir = self.td / "6.18.67-kmi6"
        wrong_ver_dir.mkdir()
        wrong_ver_sym = wrong_ver_dir / "Module.symvers"
        wrong_ver_sym.write_text(_make_symvers_text(), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "path version mismatch"):
            bk.validate_module_symvers(
                wrong_ver_sym,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        # 2. Path references kmi5 while target is 6.18-lts (kmi6)
        wrong_kmi_dir = self.td / "6.18.67-kmi5"
        wrong_kmi_dir.mkdir()
        wrong_kmi_sym = wrong_kmi_dir / "Module.symvers"
        wrong_kmi_sym.write_text(_make_symvers_text(), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "path KMI mismatch"):
            bk.validate_module_symvers(
                wrong_kmi_sym,
                baseline="6.18-lts",
                kernel_version="6.18.67",
                krelease="6.18.67-4k",
                kmi_generation=6,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        # 3. Header metadata declares different kernel.release
        hdr_mismatch = self.td / "hdr_mismatch.symvers"
        hdr_mismatch.write_text(
            _make_symvers_text(header_comments=["# kernel.release=6.18.67-4k"]),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "kernel.release mismatch"):
            bk.validate_module_symvers(
                hdr_mismatch,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        # 4. Sibling prepared tree kernel.release mismatch
        sib_dir = self.td / "other_kout"
        (sib_dir / "include/config").mkdir(parents=True)
        (sib_dir / "include/config/kernel.release").write_text("6.18.67-4k\n", encoding="utf-8")
        sib_sym = sib_dir / "Module.symvers"
        sib_sym.write_text(_make_symvers_text(), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "sibling kernel.release mismatch"):
            bk.validate_module_symvers(
                sib_sym,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        # 5. Expected module_layout CRC mismatch
        good_sym = self.td / "vmlinux-6.18.32.symvers"
        good_sym.write_text(_make_symvers_text(module_layout_crc="0x60801db3"), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "module_layout CRC=0x60801db3 != expected 0xdeadbeef"):
            bk.validate_module_symvers(
                good_sym,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
                expect_module_layout_crc="0xdeadbeef",
            )

        # 6. Missing required branch exports (e.g. task_work_add trimmed, or in-tree hook missing)
        no_twa = self.td / "no_twa.symvers"
        no_twa.write_text(_make_symvers_text(omit_syms={"task_work_add"}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "task_work_add"):
            bk.validate_module_symvers(
                no_twa,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        no_prctl = self.td / "no_prctl.symvers"
        no_prctl.write_text(
            _make_symvers_text(include_kprobe_syms=False, include_prctl_hook_syms=False),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "unisu_register_prctl_hook"):
            bk.validate_module_symvers(
                no_prctl,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=True,
            )

    def test_valid_symvers_passes_and_distinguishes_prepare_only_vs_module_build_ready(self) -> None:
        # 1. Valid 6.18.32 kprobe symvers -> module-build-ready
        good_sym = self.td / "vmlinux-6.18.32.symvers"
        good_sym.write_text(
            _make_symvers_text(
                module_layout_crc="0x60801db3",
                header_comments=["# baseline=6.18.32-4k", "# kernel.release=6.18.32-4k"],
            ),
            encoding="utf-8",
        )
        res = bk.validate_module_symvers(
            good_sym,
            baseline="6.18.32-4k",
            kernel_version="6.18.32",
            krelease="6.18.32-4k",
            kmi_generation=0,
            modversions_enabled=True,
            prctl_hook_enabled=False,
            expect_module_layout_crc="0x60801db3",
        )
        self.assertEqual(res["status"], bk.READINESS_MODULE_BUILD_READY)
        self.assertEqual(res["module_layout_crc"], "0x60801db3")
        self.assertGreaterEqual(int(res["vmlinux_entry_count"]), 12)  # type: ignore[arg-type]

        # 2. Valid 6.18-lts in-tree prctl hook symvers -> module-build-ready
        lts_dir = self.td / "6.18.67-kmi6"
        lts_dir.mkdir()
        lts_sym = lts_dir / "Module.symvers"
        lts_sym.write_text(
            _make_symvers_text(
                module_layout_crc="0x11223344",
                include_kprobe_syms=False,
                include_prctl_hook_syms=True,
                header_comments=["# baseline=6.18-lts", "# kmi_generation=6"],
            ),
            encoding="utf-8",
        )
        res_lts = bk.validate_module_symvers(
            lts_sym,
            baseline="6.18-lts",
            kernel_version="6.18.67",
            krelease="6.18.67-4k",
            kmi_generation=6,
            modversions_enabled=True,
            prctl_hook_enabled=True,
            expect_module_layout_crc="0x11223344",
        )
        self.assertEqual(res_lts["status"], bk.READINESS_MODULE_BUILD_READY)
        self.assertTrue(res_lts["prctl_hook_enabled"])

        # 3. --prepare-only succeeds without Module.symvers and reports prepare-only readiness
        prep_cfg = self._cfg(["--base-config", str(self.base_cfg), "--prepare-only"])
        self.assertEqual(prep_cfg["build_readiness"], bk.READINESS_PREPARE_ONLY)

        def fake_prepare(_ksrc, _bcfg, _wl, pass_kout, _lv, _jobs, _sign, _env):
            (pass_kout / "include/config").mkdir(parents=True, exist_ok=True)
            (pass_kout / "include/config/kernel.release").write_text("6.18.32-4k\n", encoding="utf-8")
            (pass_kout / ".config").write_text("CONFIG_MODVERSIONS=y\n", encoding="utf-8")

        with mock.patch.object(bk, "_prepare_kout_from_config", side_effect=fake_prepare) as m_prep:
            with mock.patch.object(bk, "_run") as m_run:
                rep = bk.build_and_verify(prep_cfg)
                m_prep.assert_called_once()
                m_run.assert_not_called()
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["build_readiness"], bk.READINESS_PREPARE_ONLY)
        self.assertFalse(rep["module_built"])
        self.assertEqual(rep["symvers_gate"]["status"], bk.READINESS_PREPARE_ONLY)  # type: ignore[index]

    def test_b2_strict_5col_zero_bad_lines_provenance_and_pending_readiness(self) -> None:
        # 1. Unverified standalone symvers with arbitrary non-zero CRC (0x11223344) MUST be rejected
        forged_32 = self.td / "arbitrary_forged.symvers"
        forged_32.write_text(_make_symvers_text(module_layout_crc="0x11223344"), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "provenance|known baseline"):
            bk.validate_module_symvers(
                forged_32,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        # Self-claimed header comments without verifiable CRC/tree provenance MUST NOT bypass gate
        forged_hdr = self.td / "vmlinux-6.18.32-forged.symvers"
        forged_hdr.write_text(
            _make_symvers_text(
                module_layout_crc="0x11223344",
                header_comments=["# baseline=6.18.32-4k", "# kernel.release=6.18.32-4k"],
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "provenance|known baseline"):
            bk.validate_module_symvers(
                forged_hdr,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        # Unknown-CRC baseline (6.18-lts) without sibling kernel.release OR explicit CRC MUST fail closed
        forged_lts_dir = self.td / "6.18.67-kmi6-unverified"
        forged_lts_dir.mkdir()
        forged_lts = forged_lts_dir / "Module.symvers"
        forged_lts.write_text(_make_symvers_text(module_layout_crc="0x11223344"), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "provenance unverified"):
            bk.validate_module_symvers(
                forged_lts,
                baseline="6.18-lts",
                kernel_version="6.18.67",
                krelease="6.18.67-4k",
                kmi_generation=6,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        # Positive provenance controls: matching sibling include/config/kernel.release passes for 6.18-lts
        (forged_lts_dir / "include/config").mkdir(parents=True)
        (forged_lts_dir / "include/config/kernel.release").write_text("6.18.67-4k\n", encoding="utf-8")
        (forged_lts_dir / ".config").write_text("CONFIG_MODVERSIONS=y\n", encoding="utf-8")
        res_sib = bk.validate_module_symvers(
            forged_lts,
            baseline="6.18-lts",
            kernel_version="6.18.67",
            krelease="6.18.67-4k",
            kmi_generation=6,
            modversions_enabled=True,
            prctl_hook_enabled=False,
        )
        self.assertEqual(res_sib["status"], bk.READINESS_MODULE_BUILD_READY)
        self.assertIn("sibling-kernel-release", res_sib["provenance"])  # type: ignore[operator]

        # Positive provenance control: standalone 6.18.32-4k matching known baseline CRC 0x60801db3 passes
        known_32 = self.td / "standalone_61832.symvers"
        known_32.write_text(_make_symvers_text(module_layout_crc="0x60801db3"), encoding="utf-8")
        res_known = bk.validate_module_symvers(
            known_32,
            baseline="6.18.32-4k",
            kernel_version="6.18.32",
            krelease="6.18.32-4k",
            kmi_generation=0,
            modversions_enabled=True,
            prctl_hook_enabled=False,
        )
        self.assertEqual(res_known["status"], bk.READINESS_MODULE_BUILD_READY)
        self.assertIn("baseline-known-module-layout-crc", res_known["provenance"])  # type: ignore[operator]

        # 2. Missing 5th column (4-column truncated record without trailing tab) MUST be rejected
        four_col = self.td / "four_col.symvers"
        four_col_text = "\n".join(
            ln.rstrip("\t") for ln in _make_symvers_text(module_layout_crc="0x60801db3").splitlines()
        ) + "\n"
        four_col.write_text(four_col_text, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "strict 5-column"):
            bk.validate_module_symvers(
                four_col,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        # 3. Valid 5-column records mixed with a corrupted or 4-column line MUST be rejected (zero tolerance)
        mixed_corrupt = self.td / "mixed_corrupt.symvers"
        mixed_corrupt.write_text(
            _make_symvers_text(module_layout_crc="0x60801db3") + "corrupted garbage line\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "malformed line"):
            bk.validate_module_symvers(
                mixed_corrupt,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        mixed_4col = self.td / "mixed_4col.symvers"
        mixed_4col.write_text(
            _make_symvers_text(module_layout_crc="0x60801db3")
            + "0x12345678\textra_sym\tvmlinux\tEXPORT_SYMBOL\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "strict 5-column"):
            bk.validate_module_symvers(
                mixed_4col,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
            )

        bad_extra = self.td / "bad_extra.symvers"
        bad_extra.write_text("0x12345678\textra_sym\tdrivers/foo\tEXPORT_SYMBOL\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Extra Module.symvers format invalid"):
            bk.validate_module_symvers(
                known_32,
                baseline="6.18.32-4k",
                kernel_version="6.18.32",
                krelease="6.18.32-4k",
                kmi_generation=0,
                modversions_enabled=True,
                prctl_hook_enabled=False,
                extra_symvers=[bad_extra],
            )

        # 4. Pre-validation config display MUST NEVER claim module-build-ready before symvers verification
        cfg_with_sym = self._cfg(["--base-config", str(self.base_cfg), "--vmlinux-symvers", str(known_32)])
        self.assertEqual(cfg_with_sym["build_readiness"], bk.READINESS_PENDING_SYMVERS)
        self.assertNotEqual(cfg_with_sym["build_readiness"], bk.READINESS_MODULE_BUILD_READY)

        kout_with_sym = self.td / "kout_unverified"
        kout_with_sym.mkdir()
        (kout_with_sym / "Module.symvers").write_text("invalid\n", encoding="utf-8")
        cfg_kout = self._cfg(["--kbuild-out", str(kout_with_sym)])
        self.assertEqual(cfg_kout["build_readiness"], bk.READINESS_PENDING_SYMVERS)
        self.assertNotEqual(cfg_kout["build_readiness"], bk.READINESS_MODULE_BUILD_READY)

        # Verify --expected-module-layout-crc alias resolves cleanly as well
        cfg_alias = self._cfg([
            "--base-config", str(self.base_cfg),
            "--vmlinux-symvers", str(known_32),
            "--expected-module-layout-crc", "0x60801db3",
        ])
        self.assertEqual(cfg_alias["expect_module_layout_crc"], "0x60801db3")
        self.assertEqual(cfg_alias["build_readiness"], bk.READINESS_PENDING_SYMVERS)


if __name__ == "__main__":
    unittest.main(verbosity=2)

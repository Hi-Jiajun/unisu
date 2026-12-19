#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Automated verification suite for real es2abc + restool OmniSUManager.hap build,
R1==R2 determinism, Panda .abc disassembly closure, HarmonyOS bm install & HAP v3.2
CodeSign (0x20000003) structure, omnisu hap-verify --require-root-ca, tamper rejection,
and missing-es2abc / missing-restool / stub-abc fail-closed enforcement.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib
from pathlib import Path

sys.dont_write_bytecode = True


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(
    cmd: list[str | Path],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    allow_rc: tuple[int, ...] = (0,),
) -> subprocess.CompletedProcess[str]:
    argv = [str(x) for x in cmd]
    proc = subprocess.run(
        argv,
        env=env,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if proc.returncode not in allow_rc:
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(argv)}\n{proc.stdout}")
    return proc


def build_host_omnisu(repo_root: Path, out_bin: Path, cc: str) -> None:
    srcs = [
        repo_root / "userspace/omnisu_stage_erofs.c",
        repo_root / "userspace/omnisu_phase2.c",
        repo_root / "userspace/omnisu.c",
    ]
    run_cmd([
        cc, "-std=c11", "-O2", "-D_FORTIFY_SOURCE=3", "-Wall", "-Wextra", "-Werror",
        "-pthread", f"-I{repo_root / 'include'}", f"-I{repo_root / 'userspace'}",
        *srcs, "-o", out_bin,
    ])


def compute_fsverity_44(data: bytes) -> bytes:
    if not data:
        root = b"\x00" * 32
    else:
        level = []
        for off in range(0, len(data), 4096):
            blk = data[off : off + 4096]
            if len(blk) < 4096:
                blk += b"\x00" * (4096 - len(blk))
            level.append(hashlib.sha256(blk).digest())
        while len(level) > 1:
            joined = b"".join(level)
            nxt = []
            for off in range(0, len(joined), 4096):
                blk = joined[off : off + 4096]
                if len(blk) < 4096:
                    blk += b"\x00" * (4096 - len(blk))
                nxt.append(hashlib.sha256(blk).digest())
            level = nxt
        root = level[0]
    desc = bytearray(256)
    desc[0] = 1
    desc[1] = 1
    desc[2] = 12
    struct.pack_into("<Q", desc, 8, len(data))
    desc[16:48] = root
    return b"FSVerity" + struct.pack("<HH", 1, 32) + hashlib.sha256(bytes(desc)).digest()


def parse_hap_subblocks(hap_bytes: bytes) -> tuple[int, dict[int, bytes]]:
    eocd_off = len(hap_bytes) - 22
    if not (hap_bytes[eocd_off : eocd_off + 4] == b"PK\x05\x06"):
        raise AssertionError('Check failed: hap_bytes[eocd_off : eocd_off + 4] == b"PK\\x05\\x06"')
    cd_off = struct.unpack_from("<I", hap_bytes, eocd_off + 16)[0]
    sb_cnt, sb_sz, sb_magic, sb_ver = struct.unpack_from("<IQ16sI", hap_bytes, cd_off - 32)
    if not (sb_magic == b"<hap sign block>" and sb_ver == 3):
        raise AssertionError('Check failed: sb_magic == b"<hap sign block>" and sb_ver == 3')
    sb_start = cd_off - sb_sz
    subs: dict[int, bytes] = {}
    for idx in range(sb_cnt):
        btype, blen, boff = struct.unpack_from("<III", hap_bytes, sb_start + idx * 12)
        subs[btype] = hap_bytes[sb_start + boff : sb_start + boff + blen]
    return sb_start, subs


def extract_codesign_cms_blobs(cs_block: bytes) -> tuple[bytes, dict[str, bytes]]:
    tlv_type, csb_len, _ = struct.unpack_from("<III", cs_block, 0)
    if not (tlv_type == 0x30000001 and csb_len == len(cs_block) - 12):
        raise AssertionError('Check failed: tlv_type == 0x30000001 and csb_len == len(cs_block) - 12')
    csb = cs_block[12:]
    magic, ver, total_sz, seg_num, flags, _ = struct.unpack_from("<QIIIIQ", csb, 0)
    if not (magic == 0xE046C8C65389FCCD and ver == 1 and total_sz == csb_len and seg_num == 3):
        raise AssertionError('Check failed: magic == 0xE046C8C65389FCCD and ver == 1 and total_sz == csb_len and seg_num == 3')
    if not ((flags & 0x2) != 0):
        raise AssertionError('Check failed: (flags & 0x2) != 0')
    _, s1_off, _ = struct.unpack_from("<III", csb, 44)
    _, s2_off, s2_sz = struct.unpack_from("<III", csb, 56)

    if not (struct.unpack_from("<I", csb, s1_off)[0] == 0xC1B5CC66):
        raise AssertionError('Check failed: struct.unpack_from("<I", csb, s1_off)[0] == 0xC1B5CC66')
    hap_sig_sz = struct.unpack_from("<I", csb, s1_off + 8)[0]
    hap_cms = csb[s1_off + 64 : s1_off + 64 + hap_sig_sz]

    s2 = csb[s2_off : s2_off + s2_sz]
    n_magic, n_sz, n_cnt = struct.unpack_from("<III", s2, 0)
    if not (n_magic == 0x0ED2E720 and n_sz == s2_sz and n_cnt >= 1):
        raise AssertionError('Check failed: n_magic == 0x0ED2E720 and n_sz == s2_sz and n_cnt >= 1')
    libs_cms: dict[str, bytes] = {}
    for i in range(n_cnt):
        fn_off, fn_sz, si_off, si_sz = struct.unpack_from("<IIII", s2, 12 + i * 16)
        fname = s2[fn_off : fn_off + fn_sz].decode("utf-8")
        so_sig_sz = struct.unpack_from("<I", s2, si_off + 4)[0]
        if not (60 + so_sig_sz <= si_sz):
            raise AssertionError('Check failed: 60 + so_sig_sz <= si_sz')
        libs_cms[fname] = s2[si_off + 60 : si_off + 60 + so_sig_sz]
    return hap_cms, libs_cms


def verify_all_4_cms_with_openssl(
    openssl_bin: str,
    hap_path: Path,
    ca_pem: Path,
    expected_app_id: str,
    attime_epoch: int,
    scratch: Path,
    *,
    expect_debug: bool = False,
) -> dict[str, object]:
    """Verify Profile (0x20000002), AppSig (0x20000000), and 2/2 CodeSign FSVerity CMS blobs via OpenSSL."""
    scratch.mkdir(parents=True, exist_ok=True)
    hap_bytes = hap_path.read_bytes()
    sb_start, subs = parse_hap_subblocks(hap_bytes)
    if not (set(subs.keys()) == {0x20000003, 0x20000002, 0x20000000}):
        raise AssertionError('Check failed: set(subs.keys()) == {0x20000003, 0x20000002, 0x20000000}')

    with zipfile.ZipFile(hap_path, "r") as zf:
        so_raw = zf.read("libs/arm64-v8a/libomnisu_mgr_napi.so")

    prof_p = scratch / "cms_profile.der"
    prof_out = scratch / "cms_profile.json"
    prof_p.write_bytes(subs[0x20000002])
    run_cmd([
        openssl_bin, "cms", "-verify", "-binary",
        "-inform", "DER", "-in", prof_p,
        "-CAfile", ca_pem, "-purpose", "any", "-attime", str(attime_epoch), "-out", prof_out,
    ])
    prof_j = json.loads(prof_out.read_text(encoding="utf-8"))
    if not (prof_j["version-code"] == 2 and prof_j["version-name"] == "2.0.0"):
        raise AssertionError('Check failed: prof_j["version-code"] == 2 and prof_j["version-name"] == "2.0.0"')
    if not (prof_j["bundle-info"]["developer-id"]):
        raise AssertionError('Check failed: prof_j["bundle-info"]["developer-id"]')
    if not (prof_j["bundle-info"]["app-identifier"] == expected_app_id):
        raise AssertionError('Check failed: prof_j["bundle-info"]["app-identifier"] == expected_app_id')
    if not ("ohos.permission.ACCESS_BIOMETRIC" in prof_j["permissions"]["restricted-permissions"]):
        raise AssertionError('Check failed: "ohos.permission.ACCESS_BIOMETRIC" in prof_j["permissions"]["restricted-permissions"]')
    if not ("ohos.permission.ACCESS_BIOMETRIC" in prof_j["acls"]["allowed-acls"]):
        raise AssertionError('Check failed: "ohos.permission.ACCESS_BIOMETRIC" in prof_j["acls"]["allowed-acls"]')
    if not (prof_j["issuer"]):
        raise AssertionError('Check failed: prof_j["issuer"]')
    if expect_debug:
        if not (prof_j["type"] == "debug"):
            raise AssertionError('Check failed: prof_j["type"] == "debug"')
        if not ("development-certificate" in prof_j["bundle-info"]):
            raise AssertionError('Check failed: "development-certificate" in prof_j["bundle-info"]')
        if not ("debug-info" in prof_j):
            raise AssertionError('Check failed: "debug-info" in prof_j')
    else:
        if not (prof_j["type"] == "release"):
            raise AssertionError('Check failed: prof_j["type"] == "release"')
        if not ("distribution-certificate" in prof_j["bundle-info"]):
            raise AssertionError('Check failed: "distribution-certificate" in prof_j["bundle-info"]')

    app_p = scratch / "cms_appsig.der"
    app_out = scratch / "cms_appsig.bin"
    app_p.write_bytes(subs[0x20000000])
    run_cmd([
        openssl_bin, "cms", "-verify", "-binary",
        "-inform", "DER", "-in", app_p,
        "-CAfile", ca_pem, "-purpose", "any", "-attime", str(attime_epoch), "-out", app_out,
    ])
    ec_bin = app_out.read_bytes()
    if not (len(ec_bin) == 52):
        raise AssertionError('Check failed: len(ec_bin) == 52')
    ec_ver, ec_cnt, ec_sz, ec_alg, ec_dlen = struct.unpack_from("<IIIII", ec_bin, 0)
    if not ((ec_ver, ec_cnt, ec_sz, ec_alg, ec_dlen) == (2, 1, 40, 0x0201, 32)):
        raise AssertionError('Check failed: (ec_ver, ec_cnt, ec_sz, ec_alg, ec_dlen) == (2, 1, 40, 0x0201, 32)')

    hap_cs_cms, libs_cs_cms = extract_codesign_cms_blobs(subs[0x20000003])
    if not ("libs/arm64-v8a/libomnisu_mgr_napi.so" in libs_cs_cms):
        raise AssertionError('Check failed: "libs/arm64-v8a/libomnisu_mgr_napi.so" in libs_cs_cms')
    owner_oid_der = bytes.fromhex("2b060104018f5b028278010401")
    if not (owner_oid_der in hap_cs_cms and owner_oid_der in libs_cs_cms["libs/arm64-v8a/libomnisu_mgr_napi.so"]):
        raise AssertionError('Check failed: owner_oid_der in hap_cs_cms and owner_oid_der in libs_cs_cms["libs/arm64-v8a/libomnisu_mgr_nap...')

    hap_fsv_p = scratch / "hap_fsv.bin"
    hap_fsv_p.write_bytes(compute_fsverity_44(hap_bytes[:sb_start]))
    hap_cs_p = scratch / "cs_hap.der"
    hap_cs_p.write_bytes(hap_cs_cms)
    run_cmd([
        openssl_bin, "cms", "-verify", "-binary",
        "-inform", "DER", "-in", hap_cs_p, "-content", hap_fsv_p,
        "-CAfile", ca_pem, "-purpose", "any", "-attime", str(attime_epoch), "-out", scratch / "cs_hap.out",
    ])

    so_fsv_p = scratch / "so_fsv.bin"
    so_fsv_p.write_bytes(compute_fsverity_44(so_raw))
    so_cs_p = scratch / "cs_so.der"
    so_cs_p.write_bytes(libs_cs_cms["libs/arm64-v8a/libomnisu_mgr_napi.so"])
    run_cmd([
        openssl_bin, "cms", "-verify", "-binary",
        "-inform", "DER", "-in", so_cs_p, "-content", so_fsv_p,
        "-CAfile", ca_pem, "-purpose", "any", "-attime", str(attime_epoch), "-out", scratch / "cs_so.out",
    ])
    return prof_j


def generate_ephemeral_p256_chain(
    openssl_bin: str,
    out_dir: Path,
    prefix: str,
    org: str,
    tag: str,
    *,
    use_sec1: bool = False,
) -> dict[str, Path]:
    """Generate an ephemeral 3-level ECDSA P-256 chain (Root -> SubCA -> App + Profile) + trust JSONs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp_d = out_dir / "_gen_tmp"
    tmp_d.mkdir(parents=True, exist_ok=True)
    pfx = f"{prefix}_" if prefix else ""

    def gen_key(dst: Path) -> None:
        sec1 = tmp_d / f"{dst.name}.sec1"
        run_cmd([openssl_bin, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", sec1])
        if use_sec1:
            shutil.copyfile(sec1, dst)
        else:
            run_cmd([openssl_bin, "pkcs8", "-topk8", "-nocrypt", "-in", sec1, "-out", dst])
        sec1.unlink()

    root_key = out_dir / f"{pfx}root_ca.key.pem"
    root_cert = out_dir / f"{pfx}root_ca.cert.pem"
    sub_key = out_dir / f"{pfx}sub_ca.key.pem"
    sub_cert = out_dir / f"{pfx}sub_ca.cert.pem"
    app_key = out_dir / f"{pfx}app_signing.key.pem"
    app_cert = out_dir / f"{pfx}app_signing.cert.pem"
    prof_key = out_dir / f"{pfx}profile_signing.key.pem"
    prof_cert = out_dir / f"{pfx}profile_signing.cert.pem"

    root_ext = tmp_d / "root.ext"
    root_ext.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n"
        f"[dn]\nC=CN\nO={org}\nOU=Trust Anchor {tag}\nCN=UnitTest Root CA {tag}\n"
        "[v3_ca]\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always,issuer\n"
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,cRLSign,keyCertSign\n",
        encoding="utf-8",
    )
    gen_key(root_key)
    run_cmd([
        openssl_bin, "req", "-new", "-x509", "-sha256", "-days", "3650",
        "-key", root_key, "-config", root_ext, "-extensions", "v3_ca", "-out", root_cert,
    ])

    def sign_cert(kpath: Path, subj: str, ext_txt: str, ca_c: Path, ca_k: Path, out_c: Path, serial: str) -> None:
        gen_key(kpath)
        csr = tmp_d / f"{out_c.name}.csr"
        ext = tmp_d / f"{out_c.name}.ext"
        ext.write_text(ext_txt, encoding="utf-8")
        run_cmd([openssl_bin, "req", "-new", "-sha256", "-key", kpath, "-subj", subj, "-out", csr])
        run_cmd([
            openssl_bin, "x509", "-req", "-sha256", "-days", "3650",
            "-in", csr, "-CA", ca_c, "-CAkey", ca_k, "-set_serial", serial,
            "-extfile", ext, "-out", out_c,
        ])

    sign_cert(
        sub_key,
        f"/C=CN/O={org}/OU=Signing Service {tag}/CN=UnitTest Sub CA {tag}",
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always,issuer\n"
        "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,digitalSignature,cRLSign,keyCertSign\n",
        root_cert, root_key, sub_cert, "0x1001",
    )
    sign_cert(
        app_key,
        f"/C=CN/O={org}/OU=App Dist {tag}/CN=UnitTest App Signing {tag}",
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always,issuer\n"
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n",
        sub_cert, sub_key, app_cert, "0x2001",
    )
    sign_cert(
        prof_key,
        f"/C=CN/O={org}/OU=Profile Prov {tag}/CN=UnitTest Profile Signing {tag}",
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always,issuer\n"
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n",
        sub_cert, sub_key, prof_cert, "0x2002",
    )
    shutil.rmtree(tmp_d)

    root_dn = f"C=CN, O={org}, OU=Trust Anchor {tag}, CN=UnitTest Root CA {tag}"
    sub_dn = f"C=CN, O={org}, OU=Signing Service {tag}, CN=UnitTest Sub CA {tag}"
    app_dn = f"C=CN, O={org}, OU=App Dist {tag}, CN=UnitTest App Signing {tag}"
    prof_dn = f"C=CN, O={org}, OU=Profile Prov {tag}, CN=UnitTest Profile Signing {tag}"

    trust_root_json = out_dir / "trusted_root_ca.json"
    trust_root_json.write_text(
        json.dumps({root_dn: root_cert.read_text(encoding="utf-8")}, indent=2) + "\n",
        encoding="utf-8",
    )
    trust_sources_json = out_dir / "trusted_apps_sources.json"
    trust_sources_json.write_text(
        json.dumps({
            "version": "1.0.1",
            "release-time": "2026-12-06 00:00:00",
            "trust-app-source": [
                {
                    "name": f"UnitTest Sovereign Dist {tag}",
                    "app-signing-cert": app_dn,
                    "profile-signing-certificate": prof_dn,
                    "profile-debug-signing-certificate": prof_dn,
                    "issuer-ca": sub_dn,
                    "root-ca": root_dn,
                    "max-certs-path": 3,
                    "critialcal-cert-extension": ["keyusage"],
                }
            ],
        }, indent=2) + "\n",
        encoding="utf-8",
    )

    return {
        "dir": out_dir,
        "root_cert": root_cert,
        "root_key": root_key,
        "sub_cert": sub_cert,
        "app_cert": app_cert,
        "app_key": app_key,
        "prof_cert": prof_cert,
        "prof_key": prof_key,
        "trusted_root_ca_json": trust_root_json,
        "trusted_apps_sources_json": trust_sources_json,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify real es2abc OmniSUManager.hap build and fail-closed gates.")
    ap.add_argument("--repo-root", help="Path to OmniSU repository root.")
    ap.add_argument("--napi-so", required=True, help="Path to compiled ARM64 libomnisu_mgr_napi.so.")
    ap.add_argument("--es2abc", required=True, help="Path to real es2abc binary.")
    ap.add_argument("--restool", required=True, help="Path to real restool binary.")
    ap.add_argument("--ark-disasm", help="Optional path to real ark_disasm binary.")
    ap.add_argument("--signer-v32", help="Optional path to external HAP v3.2 verifier binary.")
    ap.add_argument("--signer-v32-ca-name", default="root_ca.cert.pem",
                    help="Filename for PEM root CA inside temporary cert dir passed to --signer-v32.")
    ap.add_argument("--device-trusted-key-dir", help="Optional external trusted key/cert dir for E2E device-trusted test.")
    ap.add_argument("--device-trusted-root-json", help="Optional device trusted_root_ca.json for E2E test.")
    ap.add_argument("--device-trusted-sources-json", help="Optional device trusted_apps_sources.json for E2E test.")
    ap.add_argument("--host-omnisu", help="Optional prebuilt host omnisu binary for hap-verify.")
    ap.add_argument("--work-dir", required=True, help="NVMe scratch directory (never /tmp).")
    ap.add_argument("--out-json", help="Optional JSON summary output path.")
    args = ap.parse_args()

    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parent.parent
    napi_so = Path(args.napi_so).resolve()
    es2abc = Path(args.es2abc).resolve()
    restool = Path(args.restool).resolve()
    ark_disasm = Path(args.ark_disasm).resolve() if args.ark_disasm else None
    signer_v32 = Path(args.signer_v32).resolve() if args.signer_v32 else None
    work_dir = Path(args.work_dir).resolve()

    for bad in ("/tmp", "/var/tmp", "/dev/shm"):
        if str(work_dir) == bad or str(work_dir).startswith(bad + "/"):
            raise ValueError(f"--work-dir must not reside under {bad}: {work_dir}")
    work_dir.mkdir(parents=True, exist_ok=True)

    td = Path(tempfile.mkdtemp(prefix="omnisu_hap_ut_", dir=str(work_dir)))
    builder_py = repo_root / "scripts/build_manager_hap.py"
    summary: dict[str, object] = {}

    try:
        # 1. Host omnisu binary for real hap-verify --require-root-ca verification
        if args.host_omnisu:
            host_omnisu = Path(args.host_omnisu).resolve()
        else:
            cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
            if not (cc):
                raise AssertionError("Host C compiler not found")
            host_omnisu = td / "host_omnisu"
            build_host_omnisu(repo_root, host_omnisu, cc)

        # 2. Build real OmniSUManager.hap twice independently (R1 & R2)
        def invoke_build(tag: str) -> tuple[Path, Path, dict]:
            bd = td / f"build_{tag}"
            hap_p = bd / "OmniSUManager.hap"
            ca_p = bd / "omnisu_root_ca.der"
            rep_p = bd / "report.json"
            cmd: list[str | Path] = [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", napi_so,
                "--out-hap", hap_p,
                "--out-root-ca", ca_p,
                "--out-report", rep_p,
                "--work-dir", bd / "scratch",
                "--es2abc", es2abc,
                "--restool", restool,
            ]
            if ark_disasm is not None:
                cmd.extend(["--ark-disasm", ark_disasm])
            run_cmd(cmd)
            return hap_p, ca_p, json.loads(rep_p.read_text(encoding="utf-8"))

        hap1, ca1, rep1 = invoke_build("r1")
        hap2, ca2, rep2 = invoke_build("r2")
        h1, h2 = sha256_file(hap1), sha256_file(hap2)
        c1, c2 = sha256_file(ca1), sha256_file(ca2)
        if not (h1 == h2):
            raise AssertionError(f"Independent R1 != R2 HAP: {h1} != {h2}")
        if not (c1 == c2):
            raise AssertionError(f"Independent R1 != R2 Root CA: {c1} != {c2}")
        if not (rep1["r1_eq_r2"] is True and rep2["r1_eq_r2"] is True):
            raise AssertionError('Check failed: rep1["r1_eq_r2"] is True and rep2["r1_eq_r2"] is True')
        if not (rep1["abc_compiler"] == "es2abc"):
            raise AssertionError('Check failed: rep1["abc_compiler"] == "es2abc"')
        if not (rep1["resources_compiler"] == "restool"):
            raise AssertionError('Check failed: rep1["resources_compiler"] == "restool"')
        if not (rep1["signing"]["subblock_count"] == 3):
            raise AssertionError('Check failed: rep1["signing"]["subblock_count"] == 3')
        if not (rep1["signing"]["econtent_digest_version"] == 2):
            raise AssertionError('Check failed: rep1["signing"]["econtent_digest_version"] == 2')
        print(f"[PASS] Case 1: Independent Clean R1 == R2 HAP v3.2 ({hap1.stat().st_size} B, sha256={h1[:16]})")

        # 3. Inspect real ets/modules.abc, bm install structure, restool dump, & HAP v3.2 subblocks
        hap_bytes = hap1.read_bytes()
        with zipfile.ZipFile(hap1, "r") as zf:
            if not (zf.testzip() is None):
                raise AssertionError('Check failed: zf.testzip() is None')
            names = set(zf.namelist())
            for req in (
                "ets/modules.abc",
                "libs/arm64-v8a/libomnisu_mgr_napi.so",
                "module.json",
                "pack.info",
                "resources.index",
                "resources/base/media/app_icon.png",
                "resources/base/media/startIcon.png",
                "resources/base/profile/main_pages.json",
            ):
                if not (req in names):
                    raise AssertionError(f"Missing required entry: {req}")

            abc_raw = zf.read("ets/modules.abc")
            so_raw = zf.read("libs/arm64-v8a/libomnisu_mgr_napi.so")
            if not (len(abc_raw) >= 4096):
                raise AssertionError(f"ets/modules.abc unexpectedly small ({len(abc_raw)} B)")
            if not (abc_raw[:8] == b"PANDA\x00\x00\x00"):
                raise AssertionError('Check failed: abc_raw[:8] == b"PANDA\\x00\\x00\\x00"')
            if not (list(abc_raw[12:16]) == [12, 0, 2, 0]):
                raise AssertionError('Check failed: list(abc_raw[12:16]) == [12, 0, 2, 0]')
            stored_adler, _, hdr_fsz = struct.unpack_from("<I4sI", abc_raw, 8)
            if not (hdr_fsz == len(abc_raw)):
                raise AssertionError('Check failed: hdr_fsz == len(abc_raw)')
            if not ((zlib.adler32(abc_raw[12:]) & 0xFFFFFFFF) == stored_adler):
                raise AssertionError('Check failed: (zlib.adler32(abc_raw[12:]) & 0xFFFFFFFF) == stored_adler')
            if not (b"/home/" not in abc_raw):
                raise AssertionError('Check failed: b"/home/" not in abc_raw')
            if not ("napi_so" in rep1 and rep1["napi_so"]["napi_direct_link"] is True):
                raise AssertionError('Check failed: "napi_so" in rep1 and rep1["napi_so"]["napi_direct_link"] is True')
            if not (rep1["napi_so"]["dt_needed"] == ["libace_napi.z.so", "libc.so"]):
                raise AssertionError('Check failed: rep1["napi_so"]["dt_needed"] == ["libace_napi.z.so", "libc.so"]')
            if not (rep1["napi_so"]["napi_sym_count"] == 10):
                raise AssertionError('Check failed: rep1["napi_so"]["napi_sym_count"] == 10')
            if not (rep1["napi_so"]["sha256"] == hashlib.sha256(so_raw).hexdigest()):
                raise AssertionError('Check failed: rep1["napi_so"]["sha256"] == hashlib.sha256(so_raw).hexdigest()')
            if not (b"libace_napi.z.so\x00" in so_raw and b"napi_module_register\x00" in so_raw):
                raise AssertionError('Check failed: b"libace_napi.z.so\\x00" in so_raw and b"napi_module_register\\x00" in so_raw')

            mod_j = json.loads(zf.read("module.json").decode("utf-8"))
            if not (mod_j["app"]["bundleName"] == "org.omnisu.manager"):
                raise AssertionError('Check failed: mod_j["app"]["bundleName"] == "org.omnisu.manager"')
            if not (mod_j["module"]["mainElement"] == "EntryAbility"):
                raise AssertionError('Check failed: mod_j["module"]["mainElement"] == "EntryAbility"')
            if not (mod_j["module"]["compileMode"] == "esmodule"):
                raise AssertionError('Check failed: mod_j["module"]["compileMode"] == "esmodule"')
            if not (mod_j["module"]["virtualMachine"] == "ark12.0.2.0"):
                raise AssertionError('Check failed: mod_j["module"]["virtualMachine"] == "ark12.0.2.0"')
            ab0 = mod_j["module"]["abilities"][0]
            if not (ab0["name"] == "EntryAbility"):
                raise AssertionError('Check failed: ab0["name"] == "EntryAbility"')
            if not (ab0["srcEntry"] == "./ets/entryability/EntryAbility.ets"):
                raise AssertionError('Check failed: ab0["srcEntry"] == "./ets/entryability/EntryAbility.ets"')
            if not (isinstance(mod_j["app"].get("iconId"), int)):
                raise AssertionError('Check failed: isinstance(mod_j["app"].get("iconId"), int)')
            if not (isinstance(mod_j["app"].get("labelId"), int)):
                raise AssertionError('Check failed: isinstance(mod_j["app"].get("labelId"), int)')
            if not (isinstance(ab0.get("startWindowIconId"), int)):
                raise AssertionError('Check failed: isinstance(ab0.get("startWindowIconId"), int)')
            if not (isinstance(ab0.get("startWindowBackgroundId"), int)):
                raise AssertionError('Check failed: isinstance(ab0.get("startWindowBackgroundId"), int)')
            if not (isinstance(mod_j["module"]["requestPermissions"][0].get("reasonId"), int)):
                raise AssertionError('Check failed: isinstance(mod_j["module"]["requestPermissions"][0].get("reasonId"), int)')

            pi_j = json.loads(zf.read("pack.info").decode("utf-8"))
            if not (pi_j["summary"]["app"]["bundleName"] == "org.omnisu.manager"):
                raise AssertionError('Check failed: pi_j["summary"]["app"]["bundleName"] == "org.omnisu.manager"')
            if not (pi_j["summary"]["modules"][0]["abilities"][0]["visible"] is True):
                raise AssertionError('Check failed: pi_j["summary"]["modules"][0]["abilities"][0]["visible"] is True')

        # Verify compiled resources.index parses cleanly via official restool dump
        rd_env = dict(os.environ)
        rd_env["LD_LIBRARY_PATH"] = str(restool.parent)
        r_dump = run_cmd([restool, "dump", hap1], env=rd_env)
        dump_j = json.loads(r_dump.stdout)
        if not (dump_j["bundleName"] == "org.omnisu.manager" and len(dump_j["resource"]) >= 9):
            raise AssertionError('Check failed: dump_j["bundleName"] == "org.omnisu.manager" and len(dump_j["resource"]) >= 9')

        # Verify 3-block HAP v3.2 signing block & mandatory Profile tags
        sb_start, subs = parse_hap_subblocks(hap_bytes)
        if not (set(subs.keys()) == {0x20000003, 0x20000002, 0x20000000}):
            raise AssertionError('Check failed: set(subs.keys()) == {0x20000003, 0x20000002, 0x20000000}')
        if ark_disasm is not None:
            if not (rep1["ark_disasm_closure"]["verified"] is True):
                raise AssertionError('Check failed: rep1["ark_disasm_closure"]["verified"] is True')
            if not (rep1["ark_disasm_closure"]["missing_import_count"] == 0):
                raise AssertionError('Check failed: rep1["ark_disasm_closure"]["missing_import_count"] == 0')
            if not (rep1["ark_disasm_closure"]["missing_napi_lib_count"] == 0):
                raise AssertionError('Check failed: rep1["ark_disasm_closure"]["missing_napi_lib_count"] == 0')
            if not (rep1["ark_disasm_closure"]["module_count"] >= 4):
                raise AssertionError('Check failed: rep1["ark_disasm_closure"]["module_count"] >= 4')
        print(
            f"[PASS] Case 2: Real Panda ets/modules.abc ({len(abc_raw)} B, classes={rep1['abc']['num_classes']}, "
            f"restool dump resources={len(dump_j['resource'])}, blocks=3)"
        )

        # 4. omnisu hap-verify --require-root-ca positive & negative checks
        ok_v = run_cmd([
            host_omnisu, "hap-verify",
            "--file", hap1,
            "--require-root-ca",
            "--root-ca", ca1,
            "--check-time",
            "--now-epoch", "1796515200",
        ]).stdout.strip()
        if not (
            "OMNISU_HAP_VERIFY=OK" in ok_v
            and "chain_depth=3" in ok_v
            and "merkle=ok" in ok_v
            and "anchor=ok" in ok_v
            and "time=ok" in ok_v
        ):
            raise AssertionError(ok_v)

        # Missing root CA with --require-root-ca -> fail-closed
        no_ca_env = dict(os.environ)
        no_ca_env["OMNISU_DEFAULT_ROOT_CA_DER"] = str(td / "nonexistent_ca.der")
        r_noca = run_cmd(
            [host_omnisu, "hap-verify", "--file", hap1, "--require-root-ca"],
            env=no_ca_env,
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_noca.returncode != 0):
            raise AssertionError('Check failed: r_noca.returncode != 0')

        # Expired wall-clock -> fail-closed
        r_exp = run_cmd(
            [
                host_omnisu, "hap-verify",
                "--file", hap1,
                "--require-root-ca", "--root-ca", ca1,
                "--check-time", "--now-epoch", "2200000000",
            ],
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_exp.returncode != 0):
            raise AssertionError('Check failed: r_exp.returncode != 0')

        # Wrong trust anchor (different key seed) -> fail-closed
        wrong_bd = td / "wrong_seed"
        run_cmd([
            sys.executable, "-B", builder_py,
            "--manager-app-dir", repo_root / "manager-app",
            "--napi-so", napi_so,
            "--out-hap", wrong_bd / "other.hap",
            "--out-root-ca", wrong_bd / "wrong_ca.der",
            "--work-dir", wrong_bd / "scratch",
            "--es2abc", es2abc,
            "--restool", restool,
            "--key-seed", "wrong-anchor-seed-v2",
        ])
        r_wca = run_cmd(
            [
                host_omnisu, "hap-verify",
                "--file", hap1,
                "--require-root-ca", "--root-ca", wrong_bd / "wrong_ca.der",
            ],
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_wca.returncode != 0):
            raise AssertionError('Check failed: r_wca.returncode != 0')
        print("[PASS] Case 3: omnisu hap-verify --require-root-ca positive + missing/expired/wrong-CA reject")

        # 5. Anti-tamper rejection (5 vectors: modules.abc, .so, module.json, CodeSign 0x20000003, trailing bytes)
        tamper_count = 0
        with zipfile.ZipFile(hap1, "r") as zf:
            for entry_name in ("ets/modules.abc", "libs/arm64-v8a/libomnisu_mgr_napi.so", "module.json"):
                zi = zf.getinfo(entry_name)
                fn_len, ex_len = struct.unpack_from("<HH", hap_bytes, zi.header_offset + 26)
                data_pos = zi.header_offset + 30 + fn_len + ex_len + 8
                mut = bytearray(hap_bytes)
                mut[data_pos] ^= 0xFF
                tp = td / f"tamper_{Path(entry_name).name}.hap"
                tp.write_bytes(mut)
                rt = run_cmd(
                    [
                        host_omnisu, "hap-verify",
                        "--file", tp,
                        "--require-root-ca", "--root-ca", ca1,
                    ],
                    allow_rc=tuple(range(1, 256)),
                )
                if not (rt.returncode != 0):
                    raise AssertionError(f"Tamper not rejected for {entry_name}")
                tamper_count += 1

        # Flip 1 byte inside 0x20000003 CodeSign block -> Merkle digest mismatch
        mut_cs = bytearray(hap_bytes)
        mut_cs[sb_start + 36 + 20] ^= 0x55
        tp_cs = td / "tamper_codesign.hap"
        tp_cs.write_bytes(mut_cs)
        rt_cs = run_cmd(
            [host_omnisu, "hap-verify", "--file", tp_cs, "--require-root-ca", "--root-ca", ca1],
            allow_rc=tuple(range(1, 256)),
        )
        if not (rt_cs.returncode != 0):
            raise AssertionError("CodeSign subblock tamper not rejected")
        tamper_count += 1

        tp_trail = td / "tamper_trailing.hap"
        tp_trail.write_bytes(hap_bytes + b"JUNK")
        rt_trail = run_cmd(
            [host_omnisu, "hap-verify", "--file", tp_trail, "--require-root-ca", "--root-ca", ca1],
            allow_rc=tuple(range(1, 256)),
        )
        if not (rt_trail.returncode != 0):
            raise AssertionError("Trailing bytes smuggling not rejected")
        tamper_count += 1
        print(f"[PASS] Case 4: Anti-tamper verification ({tamper_count}/5 vectors rejected)")

        # 6. Fail-closed compiler, stub, restool, and stem-collision gates (9 vectors)
        fc_count = 0

        # 6a. Explicit nonexistent --es2abc
        fc_dir = td / "failclosed_explicit"
        r_fc1 = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", napi_so,
                "--out-hap", fc_dir / "should_not_exist.hap",
                "--out-root-ca", fc_dir / "should_not_exist.der",
                "--work-dir", fc_dir / "scratch",
                "--es2abc", td / "nonexistent_es2abc_bin",
            ],
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc1.returncode != 0 and not (fc_dir / "should_not_exist.hap").exists()):
            raise AssertionError('Check failed: r_fc1.returncode != 0 and not (fc_dir / "should_not_exist.hap").exists()')
        fc_count += 1

        # 6b. Environment override OMNISU_ES2ABC pointing to nonexistent path
        fc_env = dict(os.environ)
        fc_env["OMNISU_ES2ABC"] = str(td / "missing_env_es2abc")
        fc_dir2 = td / "failclosed_env"
        r_fc2 = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", napi_so,
                "--out-hap", fc_dir2 / "should_not_exist.hap",
                "--out-root-ca", fc_dir2 / "should_not_exist.der",
                "--work-dir", fc_dir2 / "scratch",
            ],
            env=fc_env,
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc2.returncode != 0 and not (fc_dir2 / "should_not_exist.hap").exists()):
            raise AssertionError('Check failed: r_fc2.returncode != 0 and not (fc_dir2 / "should_not_exist.hap").exists()')
        fc_count += 1

        # 6c. Non-executable --es2abc
        iso_dir = td / "isolated_no_tools"
        iso_scripts = iso_dir / "scripts"
        iso_scripts.mkdir(parents=True, exist_ok=True)
        shutil.copy2(builder_py, iso_scripts / "build_manager_hap.py")
        shutil.copytree(repo_root / "manager-app", iso_dir / "manager-app")
        bare_env = {
            "PATH": "/nonexistent_bin_dir",
            "LC_ALL": "C",
            "LANG": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
            "OMNISU_NO_AUTO_TOOL_SEARCH": "1",
        }
        nonexec_fake = td / "nonexec_es2abc"
        nonexec_fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        nonexec_fake.chmod(0o644)
        r_fc3 = run_cmd(
            [
                sys.executable, "-B", iso_scripts / "build_manager_hap.py",
                "--manager-app-dir", iso_dir / "manager-app",
                "--napi-so", napi_so,
                "--out-hap", iso_dir / "out.hap",
                "--out-root-ca", iso_dir / "out.der",
                "--work-dir", iso_dir / "scratch",
                "--es2abc", nonexec_fake,
            ],
            env=bare_env,
            cwd=iso_dir,
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc3.returncode != 0 and not (iso_dir / "out.hap").exists()):
            raise AssertionError('Check failed: r_fc3.returncode != 0 and not (iso_dir / "out.hap").exists()')
        fc_count += 1

        # 6d. Failing executable es2abc stub
        fail_stub = td / "fail_es2abc"
        fail_stub.write_text("#!/bin/sh\necho simulated_es2abc_error >&2\nexit 42\n", encoding="utf-8")
        fail_stub.chmod(0o755)
        r_fc4 = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", napi_so,
                "--out-hap", td / "fc4.hap",
                "--out-root-ca", td / "fc4.der",
                "--work-dir", td / "fc4_scratch",
                "--es2abc", fail_stub,
                "--restool", restool,
            ],
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc4.returncode != 0 and not (td / "fc4.hap").exists()):
            raise AssertionError('Check failed: r_fc4.returncode != 0 and not (td / "fc4.hap").exists()')
        fc_count += 1

        # 6e. Explicit empty --tools-dir
        empty_tdir = td / "empty_tools_dir"
        empty_tdir.mkdir(parents=True, exist_ok=True)
        r_fc5 = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", napi_so,
                "--out-hap", td / "fc5.hap",
                "--out-root-ca", td / "fc5.der",
                "--work-dir", td / "fc5_scratch",
                "--tools-dir", empty_tdir,
            ],
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc5.returncode != 0 and not (td / "fc5.hap").exists()):
            raise AssertionError('Check failed: r_fc5.returncode != 0 and not (td / "fc5.hap").exists()')
        fc_count += 1

        # 6f. Omitted --es2abc with bare PATH and auto-search disabled
        r_fc6 = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", napi_so,
                "--out-hap", td / "fc6.hap",
                "--out-root-ca", td / "fc6.der",
                "--work-dir", td / "fc6_scratch",
            ],
            env=bare_env,
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc6.returncode != 0 and not (td / "fc6.hap").exists()):
            raise AssertionError('Check failed: r_fc6.returncode != 0 and not (td / "fc6.hap").exists()')
        fc_count += 1

        # 6g. Fake 1024B valid-header Panda .abc stub lacking UI/auth symbols MUST be rejected
        stub_es = td / "fake_stub_es2abc.py"
        stub_es.write_text(
            "#!/usr/bin/env python3\n"
            "import sys, struct, zlib\n"
            "from pathlib import Path\n"
            "out = Path(sys.argv[sys.argv.index('--output') + 1])\n"
            "payload = b'FAKE_STUB_ONLY' + b'\\x00' * 920\n"
            "nc = 4\n"
            "cls_off = 60\n"
            "idx_off = cls_off + nc * 4\n"
            "pay_off = idx_off + 40\n"
            "tot = pay_off + len(payload)\n"
            "cls_tbl = struct.pack('<4I', pay_off, pay_off + 4, pay_off + 8, pay_off + 12)\n"
            "idx_hdr = struct.pack('<10I', pay_off, tot, nc, cls_off, *([0xFFFFFFFF] * 6))\n"
            "body = bytes([12, 0, 2, 0]) + struct.pack('<11I', tot, 0, 0, nc, cls_off, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 1, idx_off) + cls_tbl + idx_hdr + payload\n"
            "adler = zlib.adler32(body) & 0xFFFFFFFF\n"
            "out.write_bytes(b'PANDA\\x00\\x00\\x00' + struct.pack('<I', adler) + body)\n",
            encoding="utf-8",
        )
        stub_es.chmod(0o755)
        r_fc7 = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", napi_so,
                "--out-hap", td / "fc7.hap",
                "--out-root-ca", td / "fc7.der",
                "--work-dir", td / "fc7_scratch",
                "--es2abc", stub_es,
                "--restool", restool,
            ],
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc7.returncode != 0 and not (td / "fc7.hap").exists()):
            raise AssertionError('Check failed: r_fc7.returncode != 0 and not (td / "fc7.hap").exists()')
        fc_count += 1

        # 6h. Missing restool MUST fail-closed by default (no silent broken fallback_minimal)
        solo_es = td / "solo_es2abc"
        solo_es.mkdir(parents=True, exist_ok=True)
        shutil.copy2(es2abc, solo_es / "es2abc")
        r_fc8 = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", napi_so,
                "--out-hap", td / "fc8.hap",
                "--out-root-ca", td / "fc8.der",
                "--work-dir", td / "fc8_scratch",
                "--es2abc", solo_es / "es2abc",
            ],
            env=bare_env,
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc8.returncode != 0 and not (td / "fc8.hap").exists()):
            raise AssertionError('Check failed: r_fc8.returncode != 0 and not (td / "fc8.hap").exists()')
        fc_count += 1

        # 6i. Duplicate .ets / .ts module record stem collision MUST fail-closed
        dup_app = td / "dup_stem_app"
        shutil.copytree(repo_root / "manager-app", dup_app)
        (dup_app / "entry/src/main/ets/pages/Index.ts").write_text("export const dup = 1;\n", encoding="utf-8")
        r_fc9 = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", dup_app,
                "--napi-so", napi_so,
                "--out-hap", td / "fc9.hap",
                "--out-root-ca", td / "fc9.der",
                "--work-dir", td / "fc9_scratch",
                "--es2abc", es2abc,
                "--restool", restool,
            ],
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc9.returncode != 0 and not (td / "fc9.hap").exists()):
            raise AssertionError('Check failed: r_fc9.returncode != 0 and not (td / "fc9.hap").exists()')
        fc_count += 1

        # 6j. Non-ELF --napi-so MUST fail-closed
        bad_so_nonelf = td / "bad_nonelf.so"
        bad_so_nonelf.write_bytes(b"NOT_AN_ELF_BINARY" * 8)
        r_fc10 = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", bad_so_nonelf,
                "--out-hap", td / "fc10.hap",
                "--out-root-ca", td / "fc10.der",
                "--work-dir", td / "fc10_scratch",
                "--es2abc", es2abc,
                "--restool", restool,
            ],
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc10.returncode != 0 and not (td / "fc10.hap").exists()):
            raise AssertionError('Check failed: r_fc10.returncode != 0 and not (td / "fc10.hap").exists()')
        fc_count += 1

        # 6k. AArch64 ET_DYN missing DT_NEEDED libace_napi.z.so (legacy dlsym regression) MUST fail-closed
        bad_so_missing_napi = td / "bad_missing_napi.so"
        patched_missing = napi_so.read_bytes().replace(b"libace_napi.z.so\x00", b"libxxx_napi.z.so\x00", 1)
        if not (patched_missing != napi_so.read_bytes() and len(patched_missing) == napi_so.stat().st_size):
            raise AssertionError('Check failed: patched_missing != napi_so.read_bytes() and len(patched_missing) == napi_so.stat().st_size')
        bad_so_missing_napi.write_bytes(patched_missing)
        r_fc11 = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", bad_so_missing_napi,
                "--out-hap", td / "fc11.hap",
                "--out-root-ca", td / "fc11.der",
                "--work-dir", td / "fc11_scratch",
                "--es2abc", es2abc,
                "--restool", restool,
            ],
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc11.returncode != 0 and not (td / "fc11.hap").exists()):
            raise AssertionError('Check failed: r_fc11.returncode != 0 and not (td / "fc11.hap").exists()')
        if not ("libace_napi.z.so" in r_fc11.stdout):
            raise AssertionError(r_fc11.stdout)
        fc_count += 1

        # 6l. AArch64 ET_DYN missing UND napi_module_register MUST fail-closed
        bad_so_missing_reg = td / "bad_missing_reg.so"
        patched_reg = napi_so.read_bytes().replace(b"napi_module_register\x00", b"napi_module_registeX\x00", 1)
        if not (patched_reg != napi_so.read_bytes() and len(patched_reg) == napi_so.stat().st_size):
            raise AssertionError('Check failed: patched_reg != napi_so.read_bytes() and len(patched_reg) == napi_so.stat().st_size')
        bad_so_missing_reg.write_bytes(patched_reg)
        r_fc12 = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", bad_so_missing_reg,
                "--out-hap", td / "fc12.hap",
                "--out-root-ca", td / "fc12.der",
                "--work-dir", td / "fc12_scratch",
                "--es2abc", es2abc,
                "--restool", restool,
            ],
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc12.returncode != 0 and not (td / "fc12.hap").exists()):
            raise AssertionError('Check failed: r_fc12.returncode != 0 and not (td / "fc12.hap").exists()')
        if not ("napi_module_register" in r_fc12.stdout):
            raise AssertionError(r_fc12.stdout)
        fc_count += 1

        # 6m. AArch64 ET_DYN carrying forbidden UND dlsym MUST fail-closed
        bad_so_dlsym = td / "bad_dlsym.so"
        patched_dlsym = napi_so.read_bytes().replace(b"strcasecmp\x00", b"dlsym\x00asep\x00", 1)
        if not (patched_dlsym != napi_so.read_bytes() and len(patched_dlsym) == napi_so.stat().st_size):
            raise AssertionError('Check failed: patched_dlsym != napi_so.read_bytes() and len(patched_dlsym) == napi_so.stat().st_size')
        bad_so_dlsym.write_bytes(patched_dlsym)
        r_fc13 = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", bad_so_dlsym,
                "--out-hap", td / "fc13.hap",
                "--out-root-ca", td / "fc13.der",
                "--work-dir", td / "fc13_scratch",
                "--es2abc", es2abc,
                "--restool", restool,
            ],
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc13.returncode != 0 and not (td / "fc13.hap").exists()):
            raise AssertionError('Check failed: r_fc13.returncode != 0 and not (td / "fc13.hap").exists()')
        if not ("dlsym" in r_fc13.stdout):
            raise AssertionError(r_fc13.stdout)
        fc_count += 1

        # 6n. --resign-in-hap carrying a legacy libomnisu_mgr_napi.so without libace_napi.z.so MUST fail-closed
        bad_legacy_hap = td / "bad_legacy_resign.hap"
        with zipfile.ZipFile(hap1, "r") as zin, zipfile.ZipFile(bad_legacy_hap, "w") as zout:
            for info in zin.infolist():
                payload = zin.read(info.filename)
                if info.filename == "libs/arm64-v8a/libomnisu_mgr_napi.so":
                    payload = patched_missing
                zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                zi.compress_type = info.compress_type
                zi.extra = info.extra
                zout.writestr(zi, payload)
        r_fc14 = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--resign-in-hap", bad_legacy_hap,
                "--out-hap", td / "fc14.hap",
                "--out-root-ca", td / "fc14.der",
                "--work-dir", td / "fc14_scratch",
            ],
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc14.returncode != 0 and not (td / "fc14.hap").exists()):
            raise AssertionError('Check failed: r_fc14.returncode != 0 and not (td / "fc14.hap").exists()')
        if not ("libace_napi.z.so" in r_fc14.stdout):
            raise AssertionError(r_fc14.stdout)
        fc_count += 1

        # 6o..6ab. Hardened ELF64 Fail-Closed bypass regressions (W+X without R, missing GNU_STACK,
        # weak/object napi_*, dlvsym, abort, missing SONAME, extra DT_NEEDED, DT_RUNPATH, truncated
        # versym, verneed without versym, bad sh_entsize, PT_DYNAMIC mismatch, missing BTI+PAC note)
        good_so_bytes = napi_so.read_bytes()
        e_phoff, e_shoff = struct.unpack_from("<QQ", good_so_bytes, 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", good_so_bytes, 54)

        def _mut_wx() -> bytes:
            mb = bytearray(good_so_bytes)
            for pi in range(e_phnum):
                pt, pf = struct.unpack_from("<II", mb, e_phoff + pi * e_phentsize)
                if pt == 1 and pf == 5:
                    struct.pack_into("<I", mb, e_phoff + pi * e_phentsize + 4, 3)
                    break
            return bytes(mb)

        def _mut_sym_info(new_info: int) -> bytes:
            mb = bytearray(good_so_bytes)
            for si in range(e_shnum):
                sb = e_shoff + si * e_shentsize
                if struct.unpack_from("<I", mb, sb + 4)[0] == 11:
                    so_o, so_sz = struct.unpack_from("<QQ", mb, sb + 24)
                    slk = struct.unpack_from("<I", mb, sb + 40)[0]
                    sto = struct.unpack_from("<Q", mb, e_shoff + slk * e_shentsize + 24)[0]
                    for j in range(so_sz // 24):
                        sn = struct.unpack_from("<I", mb, so_o + j * 24)[0]
                        end = mb.find(b"\x00", sto + sn)
                        if mb[sto + sn : end] == b"napi_module_register":
                            mb[so_o + j * 24 + 4] = new_info
            return bytes(mb)

        def _mut_dyn_tag(old_tag: int, new_tag: int) -> bytes:
            mb = bytearray(good_so_bytes)
            for si in range(e_shnum):
                sb = e_shoff + si * e_shentsize
                if struct.unpack_from("<I", mb, sb + 4)[0] == 6:
                    do_o, do_sz = struct.unpack_from("<QQ", mb, sb + 24)
                    for o in range(do_o, do_o + do_sz, 16):
                        if struct.unpack_from("<q", mb, o)[0] == old_tag:
                            struct.pack_into("<q", mb, o, new_tag)
                            break
            return bytes(mb)

        def _mut_comment_sec(new_type: int, new_size: int | None = None) -> bytes:
            mb = bytearray(good_so_bytes)
            for si in range(e_shnum):
                sb = e_shoff + si * e_shentsize
                st_t = struct.unpack_from("<I", mb, sb + 4)[0]
                st_f = struct.unpack_from("<Q", mb, sb + 8)[0]
                if st_t == 1 and st_f == 0x30:
                    struct.pack_into("<I", mb, sb + 4, new_type)
                    if new_size is not None:
                        struct.pack_into("<Q", mb, sb + 32, new_size)
                    break
            return bytes(mb)

        def _mut_pt(target_pt: int, *, new_pt: int | None = None, new_off: int | None = None) -> bytes:
            mb = bytearray(good_so_bytes)
            for pi in range(e_phnum):
                pb = e_phoff + pi * e_phentsize
                if struct.unpack_from("<I", mb, pb)[0] == target_pt:
                    if new_pt is not None:
                        struct.pack_into("<I", mb, pb, new_pt)
                    if new_off is not None:
                        struct.pack_into("<Q", mb, pb + 8, new_off)
                    break
            return bytes(mb)

        def _mut_dynsym_entsize() -> bytes:
            mb = bytearray(good_so_bytes)
            for si in range(e_shnum):
                sb = e_shoff + si * e_shentsize
                if struct.unpack_from("<I", mb, sb + 4)[0] == 11:
                    struct.pack_into("<Q", mb, sb + 56, 8)
                    break
            return bytes(mb)

        extra_elf_muts = [
            ("wx_no_r", _mut_wx(), "W+X"),
            ("no_gnu_stack", _mut_pt(0x6474E551, new_pt=0), "PT_GNU_STACK"),
            ("weak_napi", _mut_sym_info((2 << 4) | 2), "STB_GLOBAL+STT_FUNC"),
            ("obj_napi", _mut_sym_info((1 << 4) | 1), "STB_GLOBAL+STT_FUNC"),
            ("und_dlvsym", good_so_bytes.replace(b"strcasecmp\x00", b"dlvsym\x00xxx\x00", 1), "dlvsym"),
            ("und_abort", good_so_bytes.replace(b"strcasecmp\x00", b"abort\x00xxxx\x00", 1), "abort"),
            ("missing_soname", _mut_dyn_tag(14, 1), "DT_SONAME"),
            ("extra_needed", _mut_dyn_tag(0x70000001, 1), "DT_NEEDED"),
            ("dt_runpath", _mut_dyn_tag(14, 29), "DT_RUNPATH"),
            ("trunc_versym", _mut_comment_sec(0x6FFFFFFF, 2), "truncated SHT_GNU_versym"),
            ("verneed_no_vsym", _mut_comment_sec(0x6FFFFFFE), "verneed without SHT_GNU_versym"),
            ("bad_entsize", _mut_dynsym_entsize(), "SHT_DYNSYM"),
            ("pt_dyn_mismatch", _mut_pt(2, new_off=0), "PT_DYNAMIC"),
            ("no_bti_pac", _mut_pt(0x6474E553, new_pt=0), "BTI+PAC"),
        ]
        sys.path.insert(0, str(repo_root / "scripts"))
        import build_manager_hap as _bmh_gate
        for mname, mblob, mneedle in extra_elf_muts:
            if not (len(mblob) == len(good_so_bytes)):
                raise AssertionError(mname)
            try:
                _bmh_gate.validate_ohos_napi_so(mblob, "libs/arm64-v8a/libomnisu_mgr_napi.so")
                raise AssertionError(f"Expected validate_ohos_napi_so to reject {mname}")
            except ValueError as ve:
                if not (mneedle in str(ve)):
                    raise AssertionError(f"{mname}: expected {mneedle!r} in {ve}")
            fc_count += 1
        # Also verify end-to-end CLI rejection on W+X mutation
        bad_wx_so = td / "bad_wx.so"
        bad_wx_so.write_bytes(_mut_wx())
        r_fc_wx = run_cmd(
            [
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", bad_wx_so,
                "--out-hap", td / "fc_wx.hap",
                "--out-root-ca", td / "fc_wx.der",
                "--work-dir", td / "fc_wx_scratch",
                "--es2abc", es2abc,
                "--restool", restool,
            ],
            allow_rc=tuple(range(1, 256)),
        )
        if not (r_fc_wx.returncode != 0 and not (td / "fc_wx.hap").exists()):
            raise AssertionError('Check failed: r_fc_wx.returncode != 0 and not (td / "fc_wx.hap").exists()')
        if not ("W+X" in r_fc_wx.stdout):
            raise AssertionError(r_fc_wx.stdout)
        print(f"[PASS] Case 5: Fail-closed compiler/stub/restool/collision/napi-elf gates ({fc_count}/28 rejected, 0 stubs)")

        # 7. Cross-validate real es2abc modules.abc with in-repo C arkposed_abc_validate() + omnisu_mgr_verify_hap_opts_json()
        cc_bin = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
        c_cross_ok = False
        if cc_bin:
            abc_file = td / "real_modules.abc"
            abc_file.write_bytes(abc_raw)
            c_chk_src = td / "c_cross_verify.c"
            c_chk_src.write_text(
                "#include <stdio.h>\n"
                "#include <stdlib.h>\n"
                "#include <stdint.h>\n"
                "#include <string.h>\n"
                "#include \"arkposed_api.h\"\n"
                "#include \"omnisu_mgr_napi.h\"\n"
                "int main(int argc, char **argv) {\n"
                "    if (argc < 4) return 1;\n"
                "    FILE *f = fopen(argv[1], \"rb\");\n"
                "    if (!f) return 2;\n"
                "    fseek(f, 0, SEEK_END);\n"
                "    long sz = ftell(f);\n"
                "    fseek(f, 0, SEEK_SET);\n"
                "    uint8_t *buf = (uint8_t *)malloc((size_t)sz);\n"
                "    if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) { fclose(f); free(buf); return 3; }\n"
                "    fclose(f);\n"
                "    arkposed_abc_header_t hdr;\n"
                "    int rc_abc = arkposed_abc_validate(buf, (size_t)sz, &hdr);\n"
                "    free(buf);\n"
                "    if (rc_abc != 0 || hdr.num_classes < 4U) return 4;\n"
                "    char jbuf[512];\n"
                "    int rc_hap = omnisu_mgr_verify_hap_opts_json(argv[2], argv[3], true, 1796515200LL, jbuf, sizeof(jbuf));\n"
                "    if (rc_hap != 0 || !strstr(jbuf, \"\\\"ok\\\":true\") || !strstr(jbuf, \"\\\"anchor_verified\\\":true\")) return 5;\n"
                "    printf(\"C_CROSS_VERIFY_OK classes=%u indexes=%u ver=%u.%u.%u.%u\\n\", hdr.num_classes, hdr.num_indexes, hdr.version[0], hdr.version[1], hdr.version[2], hdr.version[3]);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            c_chk_bin = td / "c_cross_verify"
            run_cmd([
                cc_bin, "-std=c11", "-O2", "-D_FORTIFY_SOURCE=3", "-Wall", "-Wextra", "-Werror",
                f"-I{repo_root / 'include'}",
                f"-I{repo_root / 'manager-app/entry/src/main/cpp'}",
                c_chk_src,
                repo_root / "arkposed/arkposed_dual_track.c",
                repo_root / "manager-app/entry/src/main/cpp/omnisu_mgr_napi.c",
                "-pthread", "-ldl", "-o", c_chk_bin,
            ])
            r_cx = run_cmd([c_chk_bin, abc_file, hap1, ca1]).stdout.strip()
            if not ("C_CROSS_VERIFY_OK" in r_cx):
                raise AssertionError(r_cx)
            c_cross_ok = True
            print(f"[PASS] Case 6: In-repo C arkposed_abc_validate() + omnisu_mgr_verify_hap_opts_json() ({r_cx})")

        # 8. External OpenSSL CMS cross-verification on ALL 4 CMS blobs (Profile + AppSig + 2 detached CodeSign)
        openssl_bin = shutil.which("openssl")
        openssl_ok = False
        if openssl_bin:
            ca_pem = td / "root_ca.pem"
            run_cmd([openssl_bin, "x509", "-inform", "DER", "-in", ca1, "-out", ca_pem])

            # 8a. Profile (0x20000002) + verify HarmonyOS mandatory profile JSON tags
            prof_p = td / "cms_profile.der"
            prof_out = td / "cms_profile.json"
            prof_p.write_bytes(subs[0x20000002])
            run_cmd([
                openssl_bin, "cms", "-verify", "-binary",
                "-inform", "DER", "-in", prof_p,
                "-CAfile", ca_pem, "-attime", "1796515200", "-out", prof_out,
            ])
            prof_j = json.loads(prof_out.read_text(encoding="utf-8"))
            if not (prof_j["version-code"] == 2 and prof_j["version-name"] == "2.0.0"):
                raise AssertionError('Check failed: prof_j["version-code"] == 2 and prof_j["version-name"] == "2.0.0"')
            if not (prof_j["bundle-info"]["developer-id"]):
                raise AssertionError('Check failed: prof_j["bundle-info"]["developer-id"]')
            if not (prof_j["bundle-info"]["app-identifier"] == rep1["signing"]["app_identifier"]):
                raise AssertionError('Check failed: prof_j["bundle-info"]["app-identifier"] == rep1["signing"]["app_identifier"]')
            if not ("ohos.permission.ACCESS_BIOMETRIC" in prof_j["permissions"]["restricted-permissions"]):
                raise AssertionError('Check failed: "ohos.permission.ACCESS_BIOMETRIC" in prof_j["permissions"]["restricted-permissions"]')
            if not ("ohos.permission.ACCESS_BIOMETRIC" in prof_j["acls"]["allowed-acls"]):
                raise AssertionError('Check failed: "ohos.permission.ACCESS_BIOMETRIC" in prof_j["acls"]["allowed-acls"]')
            if not (prof_j["issuer"]):
                raise AssertionError('Check failed: prof_j["issuer"]')

            # 8b. AppSig (0x20000000) + verify standard 52B ContentDigestBlock v2 header
            app_p = td / "cms_appsig.der"
            app_out = td / "cms_appsig.bin"
            app_p.write_bytes(subs[0x20000000])
            run_cmd([
                openssl_bin, "cms", "-verify", "-binary",
                "-inform", "DER", "-in", app_p,
                "-CAfile", ca_pem, "-attime", "1796515200", "-out", app_out,
            ])
            ec_bin = app_out.read_bytes()
            if not (len(ec_bin) == 52):
                raise AssertionError('Check failed: len(ec_bin) == 52')
            ec_ver, ec_cnt, ec_sz, ec_alg, ec_dlen = struct.unpack_from("<IIIII", ec_bin, 0)
            if not ((ec_ver, ec_cnt, ec_sz, ec_alg, ec_dlen) == (2, 1, 40, 0x0201, 32)):
                raise AssertionError('Check failed: (ec_ver, ec_cnt, ec_sz, ec_alg, ec_dlen) == (2, 1, 40, 0x0201, 32)')

            # 8c. CodeSign (0x20000003) detached CMS signatures for HAP + libomnisu_mgr_napi.so
            hap_cs_cms, libs_cs_cms = extract_codesign_cms_blobs(subs[0x20000003])
            if not ("libs/arm64-v8a/libomnisu_mgr_napi.so" in libs_cs_cms):
                raise AssertionError('Check failed: "libs/arm64-v8a/libomnisu_mgr_napi.so" in libs_cs_cms')
            owner_oid_der = bytes.fromhex("2b060104018f5b028278010401")
            if not (owner_oid_der in hap_cs_cms and owner_oid_der in libs_cs_cms["libs/arm64-v8a/libomnisu_mgr_napi.so"]):
                raise AssertionError('Check failed: owner_oid_der in hap_cs_cms and owner_oid_der in libs_cs_cms["libs/arm64-v8a/libomnisu_mgr_nap...')

            hap_fsv_p = td / "hap_fsv.bin"
            hap_fsv_p.write_bytes(compute_fsverity_44(hap_bytes[:sb_start]))
            hap_cs_p = td / "cs_hap.der"
            hap_cs_p.write_bytes(hap_cs_cms)
            run_cmd([
                openssl_bin, "cms", "-verify", "-binary",
                "-inform", "DER", "-in", hap_cs_p, "-content", hap_fsv_p,
                "-CAfile", ca_pem, "-attime", "1796515200", "-out", td / "cs_hap.out",
            ])

            so_fsv_p = td / "so_fsv.bin"
            so_fsv_p.write_bytes(compute_fsverity_44(so_raw))
            so_cs_p = td / "cs_so.der"
            so_cs_p.write_bytes(libs_cs_cms["libs/arm64-v8a/libomnisu_mgr_napi.so"])
            run_cmd([
                openssl_bin, "cms", "-verify", "-binary",
                "-inform", "DER", "-in", so_cs_p, "-content", so_fsv_p,
                "-CAfile", ca_pem, "-attime", "1796515200", "-out", td / "cs_so.out",
            ])

            openssl_ok = True
            print("[PASS] Case 7: External OpenSSL CMS -verify passed for Profile, AppSig, & 2/2 CodeSign FSVerity blocks")

        # 9. Optional external HAP v3.2 verifier (--verify-only --require-owner-id + struct check)
        v32_line = ""
        if signer_v32 is not None and openssl_bin:
            cert_dir = td / "v32_certs"
            cert_dir.mkdir(parents=True, exist_ok=True)
            run_cmd([openssl_bin, "x509", "-inform", "DER", "-in", ca1, "-out", cert_dir / args.signer_v32_ca_name])
            r_v32 = run_cmd([
                signer_v32, "--verify-only", "--require-owner-id",
                "--cert-dir", cert_dir, "--in", hap1,
            ])
            v32_line = r_v32.stdout.strip()
            exp_oid = f"owner_id={rep1['signing']['app_identifier']}"
            if not ("VERIFY_OK ver=3 blocks=3" in v32_line and "codesign=1" in v32_line and exp_oid in v32_line):
                raise AssertionError(v32_line)
            r_cs_s = run_cmd([signer_v32, "--verify-codesign-struct-only", "--in", hap1])
            if not ("VERIFY_CS_STRUCT_OK ver=3 blocks=3" in r_cs_s.stdout):
                raise AssertionError('Check failed: "VERIFY_CS_STRUCT_OK ver=3 blocks=3" in r_cs_s.stdout')
            print(f"[PASS] Case 8: External HAP v3.2 verifier passed ({v32_line})")

        # 10. Case 9 & 10: device-trusted external key injection, --resign-in-hap parity,
        #     preinstall manifest, SEC1 keys, debug profile, 1-bit tamper reject, & 12 Fail-Closed gates
        dev_trusted_summary: dict[str, object] = {}
        dev_trusted_fc = 0
        onebit_tamper_rejected = 0
        if openssl_bin:
            now_ep = int(time.time()) + 120
            chain_a = generate_ephemeral_p256_chain(openssl_bin, td / "ext_chain_a", "device", "OmniSU Test", "A")
            chain_b = generate_ephemeral_p256_chain(openssl_bin, td / "ext_chain_b", "device", "OmniSU Other", "B")
            chain_sec1 = generate_ephemeral_p256_chain(
                openssl_bin, td / "ext_chain_sec1", "", "OmniSU SEC1", "S1", use_sec1=True
            )

            # 9a. Build twice independently via env-var + CLI device-trusted mode
            dt_r1_hap = td / "dt_r1/OmniSUManager_trusted.hap"
            dt_r1_ca = td / "dt_r1/root.der"
            dt_r1_pre = td / "dt_r1/preinstall.json"
            dt_r1_rep = td / "dt_r1/report.json"
            env_dt = dict(os.environ)
            env_dt["OMNISU_SIGNING_MODE"] = "device-trusted"
            env_dt["OMNISU_SIGNING_KEY_DIR"] = str(chain_a["dir"])
            env_dt["OMNISU_TRUSTED_ROOT_CA_JSON"] = str(chain_a["trusted_root_ca_json"])
            env_dt["OMNISU_TRUSTED_APPS_SOURCES_JSON"] = str(chain_a["trusted_apps_sources_json"])
            run_cmd([
                sys.executable, "-B", builder_py,
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", napi_so,
                "--out-hap", dt_r1_hap,
                "--out-root-ca", dt_r1_ca,
                "--out-preinstall-config", dt_r1_pre,
                "--out-report", dt_r1_rep,
                "--work-dir", td / "dt_r1/scratch",
                "--es2abc", es2abc,
                "--restool", restool,
                *(["--ark-disasm", ark_disasm] if ark_disasm is not None else []),
            ], env=env_dt)

            dt_r2_hap = td / "dt_r2/OmniSUManager_trusted.hap"
            dt_r2_ca = td / "dt_r2/root.der"
            run_cmd([
                sys.executable, "-B", builder_py,
                "--signing-mode", "device-trusted",
                "--signing-key-dir", chain_a["dir"],
                "--trusted-root-ca-json", chain_a["trusted_root_ca_json"],
                "--trusted-apps-sources-json", chain_a["trusted_apps_sources_json"],
                "--manager-app-dir", repo_root / "manager-app",
                "--napi-so", napi_so,
                "--out-hap", dt_r2_hap,
                "--out-root-ca", dt_r2_ca,
                "--work-dir", td / "dt_r2/scratch",
                "--es2abc", es2abc,
                "--restool", restool,
                *(["--ark-disasm", ark_disasm] if ark_disasm is not None else []),
            ])
            dt_h1, dt_h2 = sha256_file(dt_r1_hap), sha256_file(dt_r2_hap)
            if not (dt_h1 == dt_h2):
                raise AssertionError(f"device-trusted R1 != R2: {dt_h1} != {dt_h2}")
            if not (dt_h1 != h1):
                raise AssertionError("device-trusted HAP unexpectedly identical to dev-ca HAP")
            if not (sha256_file(dt_r1_ca) == sha256_file(dt_r2_ca)):
                raise AssertionError('Check failed: sha256_file(dt_r1_ca) == sha256_file(dt_r2_ca)')
            dt_rep = json.loads(dt_r1_rep.read_text(encoding="utf-8"))
            if not (dt_rep["signing_mode"] == "device-trusted"):
                raise AssertionError('Check failed: dt_rep["signing_mode"] == "device-trusted"')
            if not (dt_rep["signing"]["trust_store_checks"]["trusted_root_ca_json"]["verified"] is True):
                raise AssertionError('Check failed: dt_rep["signing"]["trust_store_checks"]["trusted_root_ca_json"]["verified"] is True')
            if not (dt_rep["signing"]["trust_store_checks"]["trusted_apps_sources_json"]["verified"] is True):
                raise AssertionError('Check failed: dt_rep["signing"]["trust_store_checks"]["trusted_apps_sources_json"]["verified"] is True')

            # 9b. --resign-in-hap from dev-ca HAP MUST be byte-identical to from-scratch device-trusted build
            dt_rs_hap = td / "dt_resign/OmniSUManager_trusted.hap"
            dt_rs_ca = td / "dt_resign/root.der"
            run_cmd([
                sys.executable, "-B", builder_py,
                "--signing-mode", "device-trusted",
                "--signing-key-dir", chain_a["dir"],
                "--trusted-root-ca-json", chain_a["trusted_root_ca_json"],
                "--trusted-apps-sources-json", chain_a["trusted_apps_sources_json"],
                "--resign-in-hap", hap1,
                "--out-hap", dt_rs_hap,
                "--out-root-ca", dt_rs_ca,
                "--work-dir", td / "dt_resign/scratch",
            ])
            if not (sha256_file(dt_rs_hap) == dt_h1):
                raise AssertionError("resign-in-hap output differs from clean device-trusted build")

            # 9c. host_omnisu hap-verify --require-root-ca positive + cross-anchor reject (dev-ca root MUST reject!)
            dt_ok_v = run_cmd([
                host_omnisu, "hap-verify",
                "--file", dt_r1_hap,
                "--require-root-ca", "--root-ca", dt_r1_ca,
                "--check-time", "--now-epoch", str(now_ep),
            ]).stdout.strip()
            if not ("OMNISU_HAP_VERIFY=OK" in dt_ok_v and "anchor=ok" in dt_ok_v and "time=ok" in dt_ok_v):
                raise AssertionError(dt_ok_v)
            r_xca = run_cmd(
                [host_omnisu, "hap-verify", "--file", dt_r1_hap, "--require-root-ca", "--root-ca", ca1],
                allow_rc=tuple(range(1, 256)),
            )
            if not (r_xca.returncode != 0):
                raise AssertionError("dev-ca root unexpectedly accepted device-trusted HAP")

            # 9d. OpenSSL CMS 4/4 verify + preinstall manifest validation + external signer_v32 verify
            verify_all_4_cms_with_openssl(
                openssl_bin, dt_r1_hap, chain_a["root_cert"],
                str(dt_rep["signing"]["app_identifier"]), now_ep, td / "dt_ossl",
            )
            pre_j = json.loads(dt_r1_pre.read_text(encoding="utf-8"))
            if not (pre_j["target_hap_path"] == "/system/app/OmniSUManager/OmniSUManager.hap"):
                raise AssertionError('Check failed: pre_j["target_hap_path"] == "/system/app/OmniSUManager/OmniSUManager.hap"')
            if not (pre_j["install_list_entry"] == {"app_dir": "/system/app/OmniSUManager", "removable": False}):
                raise AssertionError('Check failed: pre_j["install_list_entry"] == {"app_dir": "/system/app/OmniSUManager", "removable": False}')
            if not (pre_j["target_files"]["install_list_entry"]["json_root_type"] == "object"):
                raise AssertionError('Check failed: pre_j["target_files"]["install_list_entry"]["json_root_type"] == "object"')
            if not (pre_j["target_files"]["install_list_capability_entry"]["json_root_type"] == "object"):
                raise AssertionError('Check failed: pre_j["target_files"]["install_list_capability_entry"]["json_root_type"] == "object"')
            if not (pre_j["target_files"]["install_list_permissions_entry"]["json_root_type"] == "array"):
                raise AssertionError('Check failed: pre_j["target_files"]["install_list_permissions_entry"]["json_root_type"] == "array"')
            if not (pre_j["target_files"]["install_list_permissions_entry"]["array_key"] is None):
                raise AssertionError('Check failed: pre_j["target_files"]["install_list_permissions_entry"]["array_key"] is None')
            spki_raw = run_cmd([openssl_bin, "x509", "-in", chain_a["app_cert"], "-pubkey", "-noout"]).stdout.encode("ascii")
            spki_der_p = subprocess.check_output([openssl_bin, "pkey", "-pubin", "-outform", "DER"], input=spki_raw)
            leaf_der_p = subprocess.check_output([openssl_bin, "x509", "-in", chain_a["app_cert"], "-outform", "DER"])
            exp_sig = [
                f"org.omnisu.manager_{base64.b64encode(spki_der_p).decode('ascii')}",
                hashlib.sha256(leaf_der_p).hexdigest().upper(),
                str(dt_rep["signing"]["app_identifier"]),
            ]
            if not (pre_j["install_list_capability_entry"]["app_signature"] == exp_sig):
                raise AssertionError('Check failed: pre_j["install_list_capability_entry"]["app_signature"] == exp_sig')
            if not (pre_j["install_list_permissions_entry"]["app_signature"] == exp_sig):
                raise AssertionError('Check failed: pre_j["install_list_permissions_entry"]["app_signature"] == exp_sig')
            if not (
                pre_j["install_list_permissions_entry"]["permissions"] == [
                {"name": "ohos.permission.ACCESS_BIOMETRIC", "userCancellable": False}
            ]
            ):
                raise AssertionError('Check failed: pre_j["install_list_permissions_entry"]["permissions"] == [ {"name": "ohos.permission.ACCESS_...')

            if signer_v32 is not None:
                dt_v32_dir = td / "dt_v32_ca"
                dt_v32_dir.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(chain_a["root_cert"], dt_v32_dir / args.signer_v32_ca_name)
                r_dt_v32 = run_cmd([
                    signer_v32, "--verify-only", "--require-owner-id",
                    "--cert-dir", dt_v32_dir, "--in", dt_r1_hap,
                ])
                if not ("VERIFY_OK ver=3 blocks=3" in r_dt_v32.stdout):
                    raise AssertionError('Check failed: "VERIFY_OK ver=3 blocks=3" in r_dt_v32.stdout')
                if not (f"owner_id={dt_rep['signing']['app_identifier']}" in r_dt_v32.stdout):
                    raise AssertionError('Check failed: f"owner_id={dt_rep[\'signing\'][\'app_identifier\']}" in r_dt_v32.stdout')

            # 9e. 1-bit tamper rejection on device-trusted HAP (4 vectors: abc, so, module.json, CodeSign 0x20000003)
            dt_bytes = dt_r1_hap.read_bytes()
            dt_sb_start, _ = parse_hap_subblocks(dt_bytes)
            with zipfile.ZipFile(dt_r1_hap, "r") as zf:
                for entry_name in ("ets/modules.abc", "libs/arm64-v8a/libomnisu_mgr_napi.so", "module.json"):
                    zi = zf.getinfo(entry_name)
                    fn_len, ex_len = struct.unpack_from("<HH", dt_bytes, zi.header_offset + 26)
                    data_pos = zi.header_offset + 30 + fn_len + ex_len + 12
                    mut = bytearray(dt_bytes)
                    mut[data_pos] ^= 0x01  # strict 1-bit flip
                    tp = td / f"dt_1bit_{Path(entry_name).name}.hap"
                    tp.write_bytes(mut)
                    rt = run_cmd(
                        [host_omnisu, "hap-verify", "--file", tp, "--require-root-ca", "--root-ca", dt_r1_ca],
                        allow_rc=tuple(range(1, 256)),
                    )
                    if not (rt.returncode != 0):
                        raise AssertionError(f"1-bit tamper not rejected for {entry_name}")
                    if signer_v32 is not None:
                        rv = run_cmd(
                            [signer_v32, "--verify-only", "--require-owner-id", "--cert-dir", dt_v32_dir, "--in", tp],
                            allow_rc=tuple(range(1, 256)),
                        )
                        if not (rv.returncode != 0):
                            raise AssertionError(f"signer_v32 missed 1-bit tamper for {entry_name}")
                    onebit_tamper_rejected += 1
            mut_cs1 = bytearray(dt_bytes)
            mut_cs1[dt_sb_start + 36 + 24] ^= 0x01  # strict 1-bit flip inside 0x20000003
            tp_cs1 = td / "dt_1bit_codesign.hap"
            tp_cs1.write_bytes(mut_cs1)
            if not (
                run_cmd(
                [host_omnisu, "hap-verify", "--file", tp_cs1, "--require-root-ca", "--root-ca", dt_r1_ca],
                allow_rc=tuple(range(1, 256)),
            ).returncode != 0
            ):
                raise AssertionError('Check failed: run_cmd( [host_omnisu, "hap-verify", "--file", tp_cs1, "--require-root-ca", "--root-ca", dt_r1...')
            if signer_v32 is not None:
                if not (
                    run_cmd(
                    [signer_v32, "--verify-only", "--require-owner-id", "--cert-dir", dt_v32_dir, "--in", tp_cs1],
                    allow_rc=tuple(range(1, 256)),
                ).returncode != 0
                ):
                    raise AssertionError('Check failed: run_cmd( [signer_v32, "--verify-only", "--require-owner-id", "--cert-dir", dt_v32_dir, "--in"...')
            onebit_tamper_rejected += 1

            # 9f. SEC1 key format + debug profile mode under device-trusted
            sec1_hap = td / "dt_sec1/OmniSUManager_sec1.hap"
            sec1_ca = td / "dt_sec1/root.der"
            run_cmd([
                sys.executable, "-B", builder_py,
                "--signing-mode", "device-trusted",
                "--signing-key-dir", chain_sec1["dir"],
                "--trusted-root-ca-json", chain_sec1["trusted_root_ca_json"],
                "--trusted-apps-sources-json", chain_sec1["trusted_apps_sources_json"],
                "--profile-type", "debug",
                "--dist-type", "enterprise_normal",
                "--resign-in-hap", hap1,
                "--out-hap", sec1_hap,
                "--out-root-ca", sec1_ca,
                "--work-dir", td / "dt_sec1/scratch",
            ])
            verify_all_4_cms_with_openssl(
                openssl_bin, sec1_hap, chain_sec1["root_cert"],
                str(dt_rep["signing"]["app_identifier"]), now_ep, td / "dt_sec1_ossl", expect_debug=True,
            )
            if not (
                "OMNISU_HAP_VERIFY=OK" in run_cmd([
                host_omnisu, "hap-verify", "--file", sec1_hap,
                "--require-root-ca", "--root-ca", sec1_ca,
                "--check-time", "--now-epoch", str(now_ep),
            ]).stdout
            ):
                raise AssertionError('Check failed: "OMNISU_HAP_VERIFY=OK" in run_cmd([ host_omnisu, "hap-verify", "--file", sec1_hap, "--require-r...')

            # 9g. Explicit --signing-mode dev-ca ignores ambient OMNISU_SIGNING_KEY_DIR (zero mixing)
            #     + --out-preinstall-config in dev-ca mode + 2050+ GeneralizedTime E2E
            clean_env_9g = {
                k: v for k, v in os.environ.items()
                if k not in (
                    "OMNISU_SIGNING_MODE", "OMNISU_SIGNING_KEY_DIR", "OMNISU_TRUSTED_CERT_DIR",
                    "OMNISU_SIGNING_CERT_PREFIX", "OMNISU_TRUSTED_ROOT_CA_JSON",
                    "OMNISU_TRUSTED_APPS_SOURCES_JSON", "OMNISU_EXTERNAL_HAP_SIGNER",
                )
            }
            amb_devca_env = dict(clean_env_9g)
            amb_devca_env["OMNISU_SIGNING_KEY_DIR"] = str(chain_a["dir"])
            amb_devca_env["OMNISU_EXTERNAL_HAP_SIGNER"] = "/nonexistent/should_not_be_used"
            devca_iso_hap = td / "devca_iso/OmniSUManager.hap"
            devca_iso_ca = td / "devca_iso/root.der"
            devca_iso_pre = td / "devca_iso/pre.json"
            run_cmd([
                sys.executable, "-B", builder_py,
                "--signing-mode", "dev-ca",
                "--resign-in-hap", hap1,
                "--out-hap", devca_iso_hap,
                "--out-root-ca", devca_iso_ca,
                "--out-preinstall-config", devca_iso_pre,
                "--work-dir", td / "devca_iso/scratch",
            ], env=amb_devca_env)
            if not (sha256_file(devca_iso_hap) == h1):
                raise AssertionError("explicit dev-ca mixed ambient external key env!")
            devca_pre_j = json.loads(devca_iso_pre.read_text(encoding="utf-8"))
            if not (devca_pre_j["trust_chain_summary"]["signing_mode"] == "dev-ca"):
                raise AssertionError('Check failed: devca_pre_j["trust_chain_summary"]["signing_mode"] == "dev-ca"')

            y2050_hap = td / "y2050/OmniSUManager.hap"
            y2050_ca = td / "y2050/root.der"
            run_cmd([
                sys.executable, "-B", builder_py,
                "--signing-mode", "dev-ca",
                "--not-before", "20500101000000Z",
                "--not-after", "20600101000000Z",
                "--signing-time", "20550601120000Z",
                "--resign-in-hap", hap1,
                "--out-hap", y2050_hap,
                "--out-root-ca", y2050_ca,
                "--work-dir", td / "y2050/scratch",
            ], env=clean_env_9g)
            if not (
                "OMNISU_HAP_VERIFY=OK" in run_cmd([
                host_omnisu, "hap-verify", "--file", y2050_hap,
                "--require-root-ca", "--root-ca", y2050_ca,
                "--check-time", "--now-epoch", "2695464000",
            ]).stdout
            ):
                raise AssertionError('Check failed: "OMNISU_HAP_VERIFY=OK" in run_cmd([ host_omnisu, "hap-verify", "--file", y2050_hap, "--require-...')

            print(
                f"[PASS] Case 9: device-trusted external PEM chain (R1==R2, resign parity, preinstall config, "
                f"SEC1+debug, dev-ca env isolation, 2050+ GeneralizedTime, 1-bit tamper {onebit_tamper_rejected}/4 rejected)"
            )

            # 10. Case 10: 12 Fail-Closed negative tests for device-trusted signing
            clean_env = {
                k: v for k, v in os.environ.items()
                if k not in (
                    "OMNISU_SIGNING_MODE", "OMNISU_SIGNING_KEY_DIR", "OMNISU_TRUSTED_CERT_DIR",
                    "OMNISU_SIGNING_CERT_PREFIX", "OMNISU_TRUSTED_ROOT_CA_JSON",
                    "OMNISU_TRUSTED_APPS_SOURCES_JSON", "OMNISU_EXTERNAL_HAP_SIGNER",
                )
            }

            def assert_fc(tag: str, extra_args: list[str | Path], env_ov: dict[str, str] | None = None) -> str:
                nonlocal dev_trusted_fc
                out_p = td / f"dt_fc_{tag}/should_not_exist.hap"
                ca_p = td / f"dt_fc_{tag}/should_not_exist.der"
                r = run_cmd(
                    [
                        sys.executable, "-B", builder_py,
                        "--resign-in-hap", hap1,
                        "--out-hap", out_p,
                        "--out-root-ca", ca_p,
                        "--work-dir", td / f"dt_fc_{tag}/scratch",
                        *extra_args,
                    ],
                    env=env_ov if env_ov is not None else clean_env,
                    allow_rc=tuple(range(1, 256)),
                )
                if not (r.returncode != 0 and not out_p.exists()):
                    raise AssertionError(f"Fail-Closed vector {tag} unexpectedly succeeded!")
                dev_trusted_fc += 1
                return r.stdout

            # 10.1 Missing --signing-key-dir and env var
            assert_fc("no_key_dir", ["--signing-mode", "device-trusted"])
            # 10.2 Nonexistent --signing-key-dir
            assert_fc("nonexistent_dir", ["--signing-mode", "device-trusted", "--signing-key-dir", td / "does_not_exist"])
            # 10.3 Missing 1 of 6 PEM files (profile_signing.key.pem)
            miss_dir = td / "bad_missing_prof_key"
            shutil.copytree(chain_a["dir"], miss_dir)
            (miss_dir / "device_profile_signing.key.pem").unlink()
            assert_fc("missing_prof_key", ["--signing-mode", "device-trusted", "--signing-key-dir", miss_dir])
            # 10.4 Swapped private key (key-to-cert pubkey mismatch)
            swap_dir = td / "bad_swapped_key"
            shutil.copytree(chain_a["dir"], swap_dir)
            shutil.copyfile(chain_a["prof_key"], swap_dir / "device_app_signing.key.pem")
            assert_fc("swapped_key", ["--signing-mode", "device-trusted", "--signing-key-dir", swap_dir])
            # 10.5 Broken leaf -> SubCA signature (leaf from chain_b inside chain_a)
            bad_leaf_dir = td / "bad_leaf_chain"
            shutil.copytree(chain_a["dir"], bad_leaf_dir)
            shutil.copyfile(chain_b["app_cert"], bad_leaf_dir / "device_app_signing.cert.pem")
            shutil.copyfile(chain_b["app_key"], bad_leaf_dir / "device_app_signing.key.pem")
            assert_fc("broken_leaf_chain", ["--signing-mode", "device-trusted", "--signing-key-dir", bad_leaf_dir])
            # 10.6 Broken SubCA -> RootCA signature (root from chain_b inside chain_a)
            bad_root_dir = td / "bad_root_chain"
            shutil.copytree(chain_a["dir"], bad_root_dir)
            shutil.copyfile(chain_b["root_cert"], bad_root_dir / "device_root_ca.cert.pem")
            assert_fc("broken_root_chain", ["--signing-mode", "device-trusted", "--signing-key-dir", bad_root_dir])
            # 10.7 Untrusted Root CA against trusted_root_ca.json (simulating GetCertsChain:322)
            assert_fc("untrusted_root_json", [
                "--signing-mode", "device-trusted",
                "--signing-key-dir", chain_a["dir"],
                "--trusted-root-ca-json", chain_b["trusted_root_ca_json"],
            ])
            # 10.8 Untrusted DN against trusted_apps_sources.json
            assert_fc("untrusted_sources_json", [
                "--signing-mode", "device-trusted",
                "--signing-key-dir", chain_a["dir"],
                "--trusted-root-ca-json", chain_a["trusted_root_ca_json"],
                "--trusted-apps-sources-json", chain_b["trusted_apps_sources_json"],
            ])
            # 10.9 dev-ca rejected when --trusted-root-ca-json enforces device root
            assert_fc("devca_rejected_by_trust_json", [
                "--signing-mode", "dev-ca",
                "--trusted-root-ca-json", chain_a["trusted_root_ca_json"],
            ])
            # 10.10 Conflicting flags: --signing-mode dev-ca with --signing-key-dir
            assert_fc("conflicting_mode_flags", [
                "--signing-mode", "dev-ca",
                "--signing-key-dir", chain_a["dir"],
            ])
            # 10.11 Encrypted/corrupt key PEM (and verify stderr leaks zero secret tokens)
            enc_dir = td / "bad_encrypted_key"
            shutil.copytree(chain_a["dir"], enc_dir)
            secret_canary = "OMNISU_NEVER_LEAK_CANARY_9981"
            enc_hdr = "-----" + "BEGIN ENCRYPTED " + "PRIVATE KEY-----"
            enc_ftr = "-----" + "END ENCRYPTED " + "PRIVATE KEY-----"
            (enc_dir / "device_app_signing.key.pem").write_text(
                f"{enc_hdr}\n{secret_canary}\n{enc_ftr}\n", encoding="utf-8"
            )
            enc_out = assert_fc("encrypted_key", ["--signing-mode", "device-trusted", "--signing-key-dir", enc_dir])
            if not (secret_canary not in enc_out):
                raise AssertionError("Key file contents leaked in error output!")
            # 10.12 Ambiguous multi-prefix directory without --cert-prefix
            amb_dir = td / "bad_ambiguous_prefix"
            shutil.copytree(chain_a["dir"], amb_dir)
            shutil.copyfile(chain_b["root_cert"], amb_dir / "second_root_ca.cert.pem")
            assert_fc("ambiguous_prefix", ["--signing-mode", "device-trusted", "--signing-key-dir", amb_dir])

            # 10.13 Confused-deputy --external-signer emitting chain_b HAP while builder validated chain_a
            chain_b_hap = td / "dt_chain_b/OmniSUManager_b.hap"
            chain_b_ca = td / "dt_chain_b/root.der"
            run_cmd([
                sys.executable, "-B", builder_py,
                "--signing-mode", "device-trusted",
                "--signing-key-dir", chain_b["dir"],
                "--resign-in-hap", hap1,
                "--out-hap", chain_b_hap,
                "--out-root-ca", chain_b_ca,
                "--work-dir", td / "dt_chain_b/scratch",
            ], env=clean_env)
            mock_bad_signer = td / "mock_confused_signer.py"
            mock_bad_signer.write_text(
                f"#!{sys.executable}\n"
                "import shutil, sys\n"
                f"src = {str(chain_b_hap)!r}\n"
                "if '--verify-only' in sys.argv:\n"
                f"    print('VERIFY_OK ver=3 blocks=3 sb_bytes=6000 codesign=1 cs_bytes=2600 cs_libs=1 owner_id={dt_rep['signing']['app_identifier']} digest=00')\n"
                "    sys.exit(0)\n"
                "out = sys.argv[sys.argv.index('--out') + 1]\n"
                "shutil.copyfile(src, out)\n"
                "print('SIGN_OK')\n",
                encoding="utf-8",
            )
            mock_bad_signer.chmod(0o755)
            assert_fc("external_signer_confused_deputy", [
                "--signing-mode", "device-trusted",
                "--signing-key-dir", chain_a["dir"],
                "--external-signer", mock_bad_signer,
            ])

            # 10.14 --external-signer combined with --developer-id / --profile-issuer MUST fail-closed
            assert_fc("external_signer_dev_id_conflict", [
                "--signing-mode", "device-trusted",
                "--signing-key-dir", chain_a["dir"],
                "--external-signer", mock_bad_signer,
                "--developer-id", "custom-dev-id",
            ])

            # 10.15 --resign-in-hap combined with from-source --napi-so MUST fail-closed
            assert_fc("resign_with_napi_so_conflict", [
                "--signing-mode", "dev-ca",
                "--napi-so", napi_so,
            ])

            # 10.16 Ambient OMNISU_SIGNING_KEY_DIR without --signing-mode MUST fail-closed (no silent downgrade)
            env_ambient = dict(clean_env)
            env_ambient["OMNISU_SIGNING_KEY_DIR"] = str(chain_a["dir"])
            assert_fc("ambient_key_dir_without_mode", [], env_ov=env_ambient)

            # 10.17..10.24 Direct strict X.509 / DER / PKCS#8 / DN / strip_hap_signing_block hardening gates
            if str(repo_root / "scripts") not in sys.path:
                sys.path.insert(0, str(repo_root / "scripts"))
            import build_manager_hap as bmh

            d_r = bmh._derive_scalar(b"ut_der_fc", b"root")
            d_s = bmh._derive_scalar(b"ut_der_fc", b"sub")
            d_l = bmh._derive_scalar(b"ut_der_fc", b"leaf")
            dn_r = bmh.build_x509_name("OmniSU UT", "DER Root")
            dn_s = bmh.build_x509_name("OmniSU UT", "DER Sub")
            dn_l = bmh.build_x509_name("OmniSU UT", "DER Leaf")
            sa_ok = bmh.der_tlv(0x30, bmh.der_oid(bmh.OID_ECDSA_SHA256))

            def mk_raw_cert(ser_tlv: bytes, sa_tlv: bytes, val_tlv: bytes, exts_tlv: bytes,
                            ds: int, di: int, idn: bytes, sdn: bytes) -> bytes:
                px, py = bmh._ec_mul(ds)
                pub_u = b"\x04" + px.to_bytes(32, "big") + py.to_bytes(32, "big")
                spki = bmh.der_tlv(
                    0x30,
                    bmh.der_tlv(0x30, bmh.der_oid(bmh.OID_EC_PUBKEY) + bmh.der_oid(bmh.OID_P256))
                    + bmh.der_bitstring(pub_u, 0),
                )
                tbs = bmh.der_tlv(
                    0x30,
                    bmh.der_tlv(0xA0, bmh.der_int(2)) + ser_tlv + sa_tlv + idn + val_tlv + sdn + spki + exts_tlv,
                )
                return bmh.der_tlv(0x30, tbs + sa_tlv + bmh.der_bitstring(bmh.ecdsa_p256_sign_der(di, tbs), 0))

            ca_exts = bmh.der_tlv(0xA3, bmh.der_tlv(0x30,
                bmh.der_tlv(0x30, bmh.der_oid(bmh.OID_EXT_BC) + bmh.der_tlv(0x01, b"\xFF")
                            + bmh.der_tlv(0x04, bmh.der_tlv(0x30, bmh.der_tlv(0x01, b"\xFF"))))
                + bmh.der_tlv(0x30, bmh.der_oid(bmh.OID_EXT_KU) + bmh.der_tlv(0x01, b"\xFF")
                              + bmh.der_tlv(0x04, bmh.der_bitstring(b"\x06", 1)))
            ))
            val_ok = bmh.der_tlv(0x30, bmh.der_time("260101000000Z") + bmh.der_time("360101000000Z"))

            def assert_val_err(label: str, fn) -> None:
                try:
                    fn()
                except ValueError:
                    return
                raise AssertionError(f"Expected ValueError for {label}")

            # 10.17 Non-critical KeyUsage rejected when trusted_apps_sources requires critialcal-cert-extension=[keyusage]
            r_c, r_ski = bmh.build_x509_cert_v3(1, dn_r, dn_r, "260101000000Z", "360101000000Z", d_r, d_r, True, 1, 0x06, 1, None)
            s_c, s_ski = bmh.build_x509_cert_v3(2, dn_r, dn_s, "260101000000Z", "360101000000Z", d_s, d_r, True, 0, 0x06, 1, r_ski)
            nc_exts = bmh.der_tlv(0xA3, bmh.der_tlv(0x30,
                bmh.der_tlv(0x30, bmh.der_oid(bmh.OID_EXT_BC) + bmh.der_tlv(0x04, bmh.der_tlv(0x30, b"")))
                + bmh.der_tlv(0x30, bmh.der_oid(bmh.OID_EXT_KU) + bmh.der_tlv(0x04, bmh.der_bitstring(b"\x80", 7)))
            ))
            nc_leaf = mk_raw_cert(bmh.der_int(4), sa_ok, val_ok, nc_exts, d_l, d_s, dn_s, dn_l)
            px_l, py_l = bmh._ec_mul(d_l)
            pub_l_u = b"\x04" + px_l.to_bytes(32, "big") + py_l.to_bytes(32, "big")
            sec1_l = bmh.der_tlv(0x30, bmh.der_int(1) + bmh.der_tlv(0x04, d_l.to_bytes(32, "big"))
                                 + bmh.der_tlv(0xA0, bmh.der_oid(bmh.OID_P256)) + bmh.der_tlv(0xA1, bmh.der_bitstring(pub_l_u, 0)))
            ec_hdr = "-----" + "BEGIN EC " + "PRIVATE KEY-----"
            ec_ftr = "-----" + "END EC " + "PRIVATE KEY-----"
            sec1_l_pem = f"{ec_hdr}\n{base64.b64encode(sec1_l).decode('ascii')}\n{ec_ftr}\n"
            nc_dir = td / "bad_noncrit_ku"
            nc_dir.mkdir(parents=True, exist_ok=True)
            (nc_dir / "root_ca.cert.pem").write_text(bmh.cert_der_to_pem(r_c), encoding="utf-8")
            (nc_dir / "sub_ca.cert.pem").write_text(bmh.cert_der_to_pem(s_c), encoding="utf-8")
            (nc_dir / "app_signing.cert.pem").write_text(bmh.cert_der_to_pem(nc_leaf), encoding="utf-8")
            (nc_dir / "profile_signing.cert.pem").write_text(bmh.cert_der_to_pem(nc_leaf), encoding="utf-8")
            (nc_dir / "app_signing.key.pem").write_text(sec1_l_pem, encoding="utf-8")
            (nc_dir / "profile_signing.key.pem").write_text(sec1_l_pem, encoding="utf-8")
            nc_ts = nc_dir / "ts.json"
            nc_ts.write_text(json.dumps({"trust-app-source": [{
                "name": "CritKU",
                "root-ca": "O=OmniSU UT, CN=DER Root",
                "issuer-ca": "O=OmniSU UT, CN=DER Sub",
                "app-signing-cert": "O=OmniSU UT, CN=DER Leaf",
                "profile-signing-certificate": "O=OmniSU UT, CN=DER Leaf",
                "max-certs-path": 3,
                "critialcal-cert-extension": ["keyusage"],
            }]}), encoding="utf-8")
            assert_fc("noncrit_ku_vs_trusted_sources", [
                "--signing-mode", "device-trusted",
                "--signing-key-dir", nc_dir,
                "--trusted-apps-sources-json", nc_ts,
            ])

            # 10.18 Leaf cert with CA:FALSE + KeyUsage keyCertSign MUST fail-closed
            kcs_leaf, _ = bmh.build_x509_cert_v3(3, dn_s, dn_l, "260101000000Z", "360101000000Z", d_l, d_s, False, None, 0x84, 2, s_ski)
            kcs_dir = td / "bad_leaf_keycertsign"
            shutil.copytree(nc_dir, kcs_dir)
            (kcs_dir / "app_signing.cert.pem").write_text(bmh.cert_der_to_pem(kcs_leaf), encoding="utf-8")
            assert_fc("leaf_keycertsign", ["--signing-mode", "device-trusted", "--signing-key-dir", kcs_dir])

            # 10.19 DER time tag mismatch & pre-2050 GeneralizedTime
            assert_val_err("tag0x17_gen", lambda: bmh.parse_x509_cert_der(
                mk_raw_cert(bmh.der_int(1), sa_ok, bmh.der_tlv(0x30, bmh.der_tlv(0x17, b"20510101000000Z") + bmh.der_tlv(0x18, b"20600101000000Z")), ca_exts, d_r, d_r, dn_r, dn_r), "t17"))
            assert_val_err("tag0x18_utc", lambda: bmh.parse_x509_cert_der(
                mk_raw_cert(bmh.der_int(1), sa_ok, bmh.der_tlv(0x30, bmh.der_tlv(0x18, b"260101000000Z") + bmh.der_tlv(0x17, b"360101000000Z")), ca_exts, d_r, d_r, dn_r, dn_r), "t18"))
            assert_val_err("pre2050_gen", lambda: bmh.parse_der_time_epoch("20261206160000Z"))
            dev_trusted_fc += 1

            # 10.20 serialNumber == 0 & trailing NULL in signatureAlgorithm
            assert_val_err("serial0", lambda: bmh.parse_x509_cert_der(
                mk_raw_cert(bmh.der_int(0), sa_ok, val_ok, ca_exts, d_r, d_r, dn_r, dn_r), "ser0"))
            assert_val_err("sa_trailing_null", lambda: bmh.parse_x509_cert_der(
                mk_raw_cert(bmh.der_int(1), bmh.der_tlv(0x30, bmh.der_oid(bmh.OID_ECDSA_SHA256) + bmh.der_tlv(0x05, b"")), val_ok, ca_exts, d_r, d_r, dn_r, dn_r), "sa_null"))
            dev_trusted_fc += 1

            # 10.21 BasicConstraints cA=FALSE+pathLen, non-canonical BOOLEAN 0x01, dup 0xA3, KU trailing zeros
            assert_val_err("bc_false_pathlen", lambda: bmh.parse_x509_cert_der(
                mk_raw_cert(bmh.der_int(1), sa_ok, val_ok, bmh.der_tlv(0xA3, bmh.der_tlv(0x30, bmh.der_tlv(0x30, bmh.der_oid(bmh.OID_EXT_BC) + bmh.der_tlv(0x01, b"\xFF") + bmh.der_tlv(0x04, bmh.der_tlv(0x30, bmh.der_int(0)))))), d_r, d_r, dn_r, dn_r), "bc_pl"))
            assert_val_err("noncanon_bool", lambda: bmh.parse_x509_cert_der(
                mk_raw_cert(bmh.der_int(1), sa_ok, val_ok, bmh.der_tlv(0xA3, bmh.der_tlv(0x30, bmh.der_tlv(0x30, bmh.der_oid(bmh.OID_EXT_BC) + bmh.der_tlv(0x01, b"\x01") + bmh.der_tlv(0x04, bmh.der_tlv(0x30, bmh.der_tlv(0x01, b"\xFF")))))), d_r, d_r, dn_r, dn_r), "bool01"))
            assert_val_err("dup_a3", lambda: bmh.parse_x509_cert_der(
                mk_raw_cert(bmh.der_int(1), sa_ok, val_ok, ca_exts + ca_exts, d_r, d_r, dn_r, dn_r), "dupa3"))
            assert_val_err("ku_trailing_zeros", lambda: bmh.parse_x509_cert_der(
                mk_raw_cert(bmh.der_int(1), sa_ok, val_ok, bmh.der_tlv(0xA3, bmh.der_tlv(0x30, bmh.der_tlv(0x30, bmh.der_oid(bmh.OID_EXT_KU) + bmh.der_tlv(0x01, b"\xFF") + bmh.der_tlv(0x04, bmh.der_bitstring(b"\x80", 0))))), d_r, d_r, dn_r, dn_r), "kutrail"))
            dev_trusted_fc += 1

            # 10.22 PKCS#8 trailing garbage TLV
            _, p8_der = bmh.pem_to_der(chain_a["app_key"].read_text(encoding="ascii"), ("PRIVATE KEY",), "p8")
            _, p8_s, p8_e, _ = bmh.der_read_tlv(p8_der, 0, len(p8_der))
            p8_bad = bmh.der_tlv(0x30, p8_der[p8_s:p8_e] + bmh.der_tlv(0x05, b""))
            p8_hdr = "-----" + "BEGIN " + "PRIVATE KEY-----"
            p8_ftr = "-----" + "END " + "PRIVATE KEY-----"
            p8_bad_p = td / "bad_p8_trail.key.pem"
            p8_bad_p.write_text(f"{p8_hdr}\n{base64.b64encode(p8_bad).decode('ascii')}\n{p8_ftr}\n", encoding="utf-8")
            assert_val_err("pkcs8_trailing", lambda: bmh.load_ec_p256_private_key_pem(p8_bad_p))
            dev_trusted_fc += 1

            # 10.23 Multi-valued RDN renders with '+' (not ', ') and empty RDN rejected
            m_rdn = bmh.der_tlv(0x30, bmh.der_tlv(0x31,
                bmh.der_tlv(0x30, bmh.der_oid(bmh.OID_O) + bmh.der_tlv(0x0C, b"Foo"))
                + bmh.der_tlv(0x30, bmh.der_oid(bmh.OID_CN) + bmh.der_tlv(0x0C, b"Bar"))
            ))
            dn_mv, _ = bmh.parse_x509_dn(m_rdn)
            if not (dn_mv == "O=Foo+CN=Bar"):
                raise AssertionError(f"Multi-valued RDN spoof risk: {dn_mv!r}")
            assert_val_err("empty_rdn", lambda: bmh.parse_x509_dn(bmh.der_tlv(0x30, bmh.der_tlv(0x31, b""))))
            dev_trusted_fc += 1

            # 10.24 Corrupt signing block (sb_cnt=0) rejected by strip_hap_signing_block
            mut_sb0 = bytearray(hap1.read_bytes())
            eocd0 = len(mut_sb0) - 22
            cd0 = struct.unpack_from("<I", mut_sb0, eocd0 + 16)[0]
            struct.pack_into("<I", mut_sb0, cd0 - 32, 0)
            assert_val_err("strip_sb_cnt0", lambda: bmh.strip_hap_signing_block(bytes(mut_sb0)))
            dev_trusted_fc += 1

            print(f"[PASS] Case 10: device-trusted Fail-Closed negative gates ({dev_trusted_fc}/24 rejected, 0 key leaks)")

            dev_trusted_summary = {
                "synthetic_hap_bytes": dt_r1_hap.stat().st_size,
                "synthetic_hap_sha256": dt_h1,
                "synthetic_r1_eq_r2": True,
                "resign_parity": True,
                "preinstall_config_verified": True,
                "sec1_and_debug_verified": True,
                "onebit_tamper_rejected": f"{onebit_tamper_rejected}/4",
                "fail_closed_negative_gates": f"{dev_trusted_fc}/24",
            }

            # 11. Optional Case 11: Real external device-trusted chain E2E (native + optional external signer)
            if args.device_trusted_key_dir:
                real_kdir = Path(args.device_trusted_key_dir).resolve()
                real_extra: list[str | Path] = [
                    "--signing-mode", "device-trusted",
                    "--signing-key-dir", real_kdir,
                ]
                if args.device_trusted_root_json:
                    real_extra.extend(["--trusted-root-ca-json", Path(args.device_trusted_root_json).resolve()])
                if args.device_trusted_sources_json:
                    real_extra.extend(["--trusted-apps-sources-json", Path(args.device_trusted_sources_json).resolve()])

                real_nat_hap = td / "real_dt_native/OmniSUManager_trusted.hap"
                real_nat_ca = td / "real_dt_native/root.der"
                real_nat_rep = td / "real_dt_native/report.json"
                run_cmd([
                    sys.executable, "-B", builder_py,
                    *real_extra,
                    "--manager-app-dir", repo_root / "manager-app",
                    "--napi-so", napi_so,
                    "--out-hap", real_nat_hap,
                    "--out-root-ca", real_nat_ca,
                    "--out-report", real_nat_rep,
                    "--work-dir", td / "real_dt_native/scratch",
                    "--es2abc", es2abc,
                    "--restool", restool,
                    *(["--ark-disasm", ark_disasm] if ark_disasm is not None else []),
                ])
                real_nat_j = json.loads(real_nat_rep.read_text(encoding="utf-8"))
                real_ca_pem = td / "real_dt_native/root.pem"
                run_cmd([openssl_bin, "x509", "-inform", "DER", "-in", real_nat_ca, "-out", real_ca_pem])
                verify_all_4_cms_with_openssl(
                    openssl_bin, real_nat_hap, real_ca_pem,
                    str(real_nat_j["signing"]["app_identifier"]), 1796572800, td / "real_nat_ossl",
                )
                if not (
                    "OMNISU_HAP_VERIFY=OK" in run_cmd([
                    host_omnisu, "hap-verify", "--file", real_nat_hap,
                    "--require-root-ca", "--root-ca", real_nat_ca,
                    "--check-time", "--now-epoch", "1796572800",
                ]).stdout
                ):
                    raise AssertionError('Check failed: "OMNISU_HAP_VERIFY=OK" in run_cmd([ host_omnisu, "hap-verify", "--file", real_nat_hap, "--requi...')

                real_ext_sha = ""
                if signer_v32 is not None:
                    r_rn_v32 = run_cmd([
                        signer_v32, "--verify-only", "--require-owner-id",
                        "--cert-dir", real_kdir, "--in", real_nat_hap,
                    ]).stdout.strip()
                    if not ("VERIFY_OK ver=3 blocks=3" in r_rn_v32):
                        raise AssertionError('Check failed: "VERIFY_OK ver=3 blocks=3" in r_rn_v32')
                    real_ext_hap = td / "real_dt_ext/OmniSUManager_trusted.hap"
                    real_ext_ca = td / "real_dt_ext/root.der"
                    run_cmd([
                        sys.executable, "-B", builder_py,
                        *real_extra,
                        "--external-signer", signer_v32,
                        "--manager-app-dir", repo_root / "manager-app",
                        "--napi-so", napi_so,
                        "--out-hap", real_ext_hap,
                        "--out-root-ca", real_ext_ca,
                        "--work-dir", td / "real_dt_ext/scratch",
                        "--es2abc", es2abc,
                        "--restool", restool,
                        *(["--ark-disasm", ark_disasm] if ark_disasm is not None else []),
                    ])
                    verify_all_4_cms_with_openssl(
                        openssl_bin, real_ext_hap, real_ca_pem,
                        str(real_nat_j["signing"]["app_identifier"]), 1796572800, td / "real_ext_ossl",
                    )
                    if not (
                        "OMNISU_HAP_VERIFY=OK" in run_cmd([
                        host_omnisu, "hap-verify", "--file", real_ext_hap,
                        "--require-root-ca", "--root-ca", real_ext_ca,
                        "--check-time", "--now-epoch", "1796572800",
                    ]).stdout
                    ):
                        raise AssertionError('Check failed: "OMNISU_HAP_VERIFY=OK" in run_cmd([ host_omnisu, "hap-verify", "--file", real_ext_hap, "--requi...')
                    real_ext_sha = sha256_file(real_ext_hap)

                    # Real external signer confused-deputy test (multi-prefix dir with --cert-prefix custom)
                    if args.signer_v32_ca_name.endswith("_root_ca.cert.pem"):
                        ext_pfx = args.signer_v32_ca_name[: -len("_root_ca.cert.pem")]
                        cd_multi = td / "real_ext_multi_pfx"
                        generate_ephemeral_p256_chain(openssl_bin, cd_multi, ext_pfx, "UT SignerPfx", "P1")
                        c_other = generate_ephemeral_p256_chain(openssl_bin, cd_multi, "other", "UT OtherPfx", "P2")
                        cd_out_hap = td / "real_ext_cd/should_not_exist.hap"
                        r_cd = run_cmd([
                            sys.executable, "-B", builder_py,
                            "--signing-mode", "device-trusted",
                            "--signing-key-dir", cd_multi,
                            "--cert-prefix", "other",
                            "--trusted-root-ca-json", c_other["trusted_root_ca_json"],
                            "--trusted-apps-sources-json", c_other["trusted_apps_sources_json"],
                            "--external-signer", signer_v32,
                            "--resign-in-hap", hap1,
                            "--out-hap", cd_out_hap,
                            "--out-root-ca", td / "real_ext_cd/should_not_exist.der",
                            "--work-dir", td / "real_ext_cd/scratch",
                        ], env=clean_env, allow_rc=tuple(range(1, 256)))
                        if not (r_cd.returncode != 0 and not cd_out_hap.exists()):
                            raise AssertionError("Real external signer confused-deputy bypass was NOT rejected!")

                dev_trusted_summary["real_external_chain"] = {
                    "native_hap_sha256": sha256_file(real_nat_hap),
                    "external_signer_hap_sha256": real_ext_sha,
                    "root_ca_subject_dn": real_nat_j["signing"]["root_ca_subject_dn"],
                    "trust_store_checks": real_nat_j["signing"]["trust_store_checks"],
                }
                print(
                    f"[PASS] Case 11: Real external device-trusted chain E2E passed "
                    f"(native={sha256_file(real_nat_hap)[:16]}, ext={real_ext_sha[:16] if real_ext_sha else 'skip'})"
                )

        summary = {
            "passed": True,
            "hap_bytes": hap1.stat().st_size,
            "hap_sha256": h1,
            "root_ca_sha256": c1,
            "r1_eq_r2": True,
            "abc_bytes": len(abc_raw),
            "abc_sha256": rep1["abc"]["sha256"],
            "abc_num_classes": rep1["abc"]["num_classes"],
            "resources_compiler": rep1["resources_compiler"],
            "restool_dump_resources": len(dump_j["resource"]),
            "signing": rep1["signing"],
            "ark_disasm_closure": rep1["ark_disasm_closure"],
            "host_omnisu_verify": ok_v,
            "signer_v32_verify": v32_line,
            "tamper_rejected": f"{tamper_count}/5",
            "fail_closed_gates": f"{fc_count}/28",
            "c_cross_verify": c_cross_ok,
            "openssl_cms_verify": openssl_ok,
            "device_trusted": dev_trusted_summary,
        }
        if args.out_json:
            op = Path(args.out_json).resolve()
            op.parent.mkdir(parents=True, exist_ok=True)
            op.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print("OMNISU_MANAGER_HAP_BUILD_TEST_ALL_PASS=1")
        return 0
    finally:
        if td.exists():
            shutil.rmtree(td)


if __name__ == "__main__":
    raise SystemExit(main())

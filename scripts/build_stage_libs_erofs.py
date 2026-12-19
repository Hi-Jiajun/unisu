#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic stage_libs.erofs builder with embedded SELinux xattrs,
double-pass R1 == R2 check, fsck.erofs verification, strict 0444 mode,
and binary SHA-256 / HMAC-SHA256 manifest generation (zero /tmp spill).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import uuid
from pathlib import Path

sys.dont_write_bytecode = True

STAGE_MANIFEST_MAGIC = 0x4F4D535447455231  # "OMSTGER1"
STAGE_MANIFEST_VERSION = 1
STAGE_FLAG_HMAC_PRESENT = 1 << 0
STAGE_FLAG_STRICT_RO = 1 << 1

FIXED_EPOCH = 1764547200
STAGE_UUID_NAMESPACE = uuid.UUID("776f726b-756e-5375-8001-737461676531")
SELINUX_SYSTEM_LIB_CTX = "u:object_r:system_lib_file:s0\x00"


def ensure_not_tmp(path: Path, label: str) -> None:
    for cand in (str(path), str(path.resolve())):
        for bad in ("/tmp", "/var/tmp", "/dev/shm"):
            if cand == bad or cand.startswith(bad + "/"):
                raise ValueError(f"{label} must NOT reside under {bad}: {cand}")


def reject_symlink_path(raw_path: Path, label: str) -> None:
    if raw_path.is_symlink():
        raise ValueError(f"{label} must NOT be a symlink: {raw_path}")


def resolve_erofs_tool(name: str, explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit).resolve()
        if not p.is_file():
            raise FileNotFoundError(f"{name} not found at {p}")
        return p
    here = Path(__file__).resolve()
    for parent in here.parents:
        cand = parent / "tools/erofs-utils-1.9.4" / name
        if cand.is_file():
            return cand
    found = shutil.which(name)
    if found:
        return Path(found)
    raise FileNotFoundError(f"Could not locate {name}; pass --{name.replace('.', '-')}")


def sha256_file(path: Path) -> bytes:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.digest()


def build_pax_tar(entries: list[tuple[str, Path]], tar_path: Path) -> None:
    dirs: set[str] = {"."}
    for rel, _ in entries:
        parts = Path(rel).parts
        for i in range(1, len(parts)):
            dirs.add("/".join(parts[:i]))

    with tarfile.open(tar_path, "w", format=tarfile.PAX_FORMAT) as tf:
        for d in sorted(dirs):
            ti = tarfile.TarInfo(d)
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o755
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = FIXED_EPOCH
            ti.pax_headers = {"SCHILY.xattr.security.selinux": SELINUX_SYSTEM_LIB_CTX}
            tf.addfile(ti)

        for rel, src in sorted(entries, key=lambda x: x[0]):
            raw = src.read_bytes()
            ti = tarfile.TarInfo(rel)
            ti.type = tarfile.REGTYPE
            ti.size = len(raw)
            ti.mode = 0o755
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = FIXED_EPOCH
            ti.pax_headers = {"SCHILY.xattr.security.selinux": SELINUX_SYSTEM_LIB_CTX}
            tf.addfile(ti, io.BytesIO(raw))


def build_once(
    mkfs_bin: Path,
    fsck_bin: Path,
    entries: list[tuple[str, Path]],
    work_dir: Path,
    img_out: Path,
    fs_uuid: str,
) -> tuple[bytes, int]:
    work_dir.mkdir(parents=True, exist_ok=True)
    tar_path = work_dir / "stage_libs.pax.tar"
    build_pax_tar(entries, tar_path)

    if img_out.exists():
        img_out.chmod(0o644)
        img_out.unlink()

    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    env["SOURCE_DATE_EPOCH"] = str(FIXED_EPOCH)
    env["TMPDIR"] = str(work_dir)

    subprocess.run(
        [
            str(mkfs_bin),
            "--tar=f",
            "-b4096",
            f"-T{FIXED_EPOCH}",
            f"-U{fs_uuid}",
            "-Lomnisu_stage",
            "--all-root",
            "--quiet",
            str(img_out),
            str(tar_path),
        ],
        env=env,
        check=True,
    )

    subprocess.run(
        [str(fsck_bin), "--extract", str(img_out)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=True,
    )

    # Verify embedded SELinux xattr string is present inside the EROFS image
    raw = img_out.read_bytes()
    if b"u:object_r:system_lib_file:s0" not in raw:
        raise RuntimeError("Built EROFS image is missing u:object_r:system_lib_file:s0 xattr")
    if struct.unpack_from("<I", raw, 1024)[0] != 0xE0F5E1E2:
        raise RuntimeError("Built EROFS image has invalid superblock magic at offset 1024")

    tar_path.unlink()
    return sha256_file(img_out), len(raw)


def atomic_write_mode(dst: Path, data: bytes, mode: int) -> None:
    reject_symlink_path(dst, "output path")
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        fd, name = tempfile.mkstemp(prefix=f".{dst.name}.tmp.", dir=str(dst.parent))
        tmp_path = Path(name)
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        tmp_path.chmod(mode)
        os.replace(tmp_path, dst)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.chmod(0o600)
                tmp_path.unlink()
            except OSError:
                pass


def atomic_write_ro(dst: Path, data: bytes) -> None:
    atomic_write_mode(dst, data, 0o444)


def write_manifest(
    manifest_path: Path,
    img_size: int,
    file_count: int,
    img_sha: bytes,
    hmac_key_path: Path | None,
) -> None:
    flags = STAGE_FLAG_STRICT_RO
    hmac_tag = b"\x00" * 32
    if hmac_key_path is not None:
        reject_symlink_path(hmac_key_path, "--hmac-key")
        ensure_not_tmp(hmac_key_path, "--hmac-key")
        if hmac_key_path.is_file():
            key = hmac_key_path.read_bytes()
        else:
            key = os.urandom(32)
            atomic_write_mode(hmac_key_path, key, 0o600)
        if len(key) != 32:
            raise ValueError(f"HMAC key must be exactly 32 bytes: {hmac_key_path}")
        flags |= STAGE_FLAG_HMAC_PRESENT
        body = struct.pack(
            "<QIIQII32s",
            STAGE_MANIFEST_MAGIC,
            STAGE_MANIFEST_VERSION,
            flags,
            img_size,
            file_count,
            0,
            img_sha,
        )
        hmac_tag = hmac.new(key, body, hashlib.sha256).digest()
    else:
        body = struct.pack(
            "<QIIQII32s",
            STAGE_MANIFEST_MAGIC,
            STAGE_MANIFEST_VERSION,
            flags,
            img_size,
            file_count,
            0,
            img_sha,
        )

    blob = body + hmac_tag
    if len(blob) != 96:
        raise RuntimeError(f"Internal error: stage manifest blob size {len(blob)} != 96")
    atomic_write_ro(manifest_path, blob)


def parse_file_specs(specs: list[str], require_aarch64_elf: bool = True) -> list[tuple[str, Path]]:
    entries: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for spec in specs:
        if "=" in spec:
            rel, src_s = spec.split("=", 1)
        else:
            src_s = spec
            rel = Path(spec).name
        rel = rel.lstrip("/")
        if not rel or ".." in Path(rel).parts:
            raise ValueError(f"Invalid target relative path in spec: {spec}")
        raw_src = Path(src_s)
        reject_symlink_path(raw_src, f"--file input ({spec})")
        src = raw_src.resolve()
        if not src.is_file():
            raise FileNotFoundError(f"Missing stage library input: {src}")
        hdr = src.read_bytes()[:20]
        if len(hdr) < 20:
            raise ValueError(f"Input file too small / empty: {src}")
        is_so = rel.endswith(".so") or ".so." in Path(rel).name
        if require_aarch64_elf and is_so:
            e_type, e_machine = struct.unpack_from("<HH", hdr, 16)
            if hdr[:6] != b"\x7fELF\x02\x01" or e_type != 3 or e_machine != 183:
                raise ValueError(f"Staged .so is not AArch64 64-bit LE ET_DYN ELF: {src}")
        if rel in seen:
            raise ValueError(f"Duplicate target relative path: {rel}")
        seen.add(rel)
        entries.append((rel, src))
    if not entries:
        raise ValueError("At least one --file [rel=]src.so entry is required")
    return entries


def main() -> int:
    ap = argparse.ArgumentParser(description="Build deterministic stage_libs.erofs + manifest (R1 == R2).")
    ap.add_argument("--file", action="append", default=[], help="Input library spec: [rel/path=]host/path.so")
    ap.add_argument("--out-image", required=True, help="Output stage_libs.erofs path.")
    ap.add_argument("--out-manifest", required=True, help="Output stage_libs.manifest path.")
    ap.add_argument("--hmac-key", help="Optional 32-byte HMAC key path (generated 0600 if absent).")
    ap.add_argument("--work-dir", required=True, help="NVMe scratch directory (must NOT be /tmp or /dev/shm).")
    ap.add_argument("--mkfs-erofs", help="Path to mkfs.erofs binary.")
    ap.add_argument("--fsck-erofs", help="Path to fsck.erofs binary.")
    args = ap.parse_args()

    raw_out_img = Path(args.out_image)
    raw_out_man = Path(args.out_manifest)
    raw_work_dir = Path(args.work_dir)
    raw_hmac_key = Path(args.hmac_key) if args.hmac_key else None

    reject_symlink_path(raw_out_img, "--out-image")
    reject_symlink_path(raw_out_man, "--out-manifest")
    reject_symlink_path(raw_work_dir, "--work-dir")
    if raw_hmac_key is not None:
        reject_symlink_path(raw_hmac_key, "--hmac-key")

    out_img = raw_out_img.resolve()
    out_man = raw_out_man.resolve()
    work_dir = raw_work_dir.resolve()
    hmac_key = raw_hmac_key.resolve() if raw_hmac_key else None

    ensure_not_tmp(raw_out_img, "--out-image")
    ensure_not_tmp(raw_out_man, "--out-manifest")
    ensure_not_tmp(raw_work_dir, "--work-dir")

    mkfs_bin = resolve_erofs_tool("mkfs.erofs", args.mkfs_erofs)
    fsck_bin = resolve_erofs_tool("fsck.erofs", args.fsck_erofs)
    entries = parse_file_specs(args.file)

    uuid_seed = "|".join(f"{rel}:{sha256_file(src).hex()}" for rel, src in sorted(entries))
    fs_uuid = str(uuid.uuid5(STAGE_UUID_NAMESPACE, uuid_seed))

    r1_dir = work_dir / "erofs_r1"
    r2_dir = work_dir / "erofs_r2"
    img_r1 = r1_dir / "stage_libs.erofs"
    img_r2 = r2_dir / "stage_libs.erofs"

    try:
        sha1, sz1 = build_once(mkfs_bin, fsck_bin, entries, r1_dir, img_r1, fs_uuid)
        sha2, sz2 = build_once(mkfs_bin, fsck_bin, entries, r2_dir, img_r2, fs_uuid)
        if sha1 != sha2 or sz1 != sz2:
            raise RuntimeError(f"stage_libs.erofs R1 != R2: {sha1.hex()} vs {sha2.hex()}")

        atomic_write_ro(out_img, img_r2.read_bytes())

        write_manifest(out_man, sz2, len(entries), sha2, hmac_key)
        sha_txt = out_img.with_suffix(out_img.suffix + ".sha256")
        atomic_write_ro(sha_txt, f"{sha2.hex()}  {out_img.name}\n".encode("utf-8"))

        summary = {
            "passed": True,
            "r1_eq_r2": True,
            "image": str(out_img),
            "manifest": str(out_man),
            "bytes": sz2,
            "file_count": len(entries),
            "uuid": fs_uuid,
            "sha256": sha2.hex(),
            "selinux_xattr": "u:object_r:system_lib_file:s0",
            "mode_octal": "0444",
            "hmac_protected": hmac_key is not None,
        }
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        for d in (r1_dir, r2_dir):
            if d.exists():
                shutil.rmtree(d)


if __name__ == "__main__":
    raise SystemExit(main())

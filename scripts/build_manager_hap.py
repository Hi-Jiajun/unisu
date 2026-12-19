#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic HarmonyOS NEXT OmniSUManager.hap builder (real es2abc + restool) & HAP v3.2 signer.

Features:
  - Compiles real ArkTS/ViewPU Stage UI sources under manager-app/entry/src/main/ets/
    into a real Panda bytecode ets/modules.abc via OpenHarmony es2abc (fail-closed if
    es2abc is missing or outputs stub bytecode; never falls back to a synthetic stub).
  - Compiles resources.index, resources/, and resource-ID-resolved module.json via
    OpenHarmony restool across both AppScope and entry/src/main (fail-closed by default
    so broken fallback resources.index / missing *Id fields can never slip into a HAP).
  - Optional ark_disasm static Panda .abc import/export closure & N-API library check.
  - Clean R1 == Clean R2 byte-identical packaging and RFC 6979 deterministic ECDSA
    NIST P-256 X.509 v3 3-level chain + CMS/PKCS#7 SignedData (with signingTime) +
    full HAP v3.2 Signing Block (0x20000003 FSVerity CodeSign for HAP & native .so +
    0x20000002 Profile + 0x20000000 AppSig with standard ContentDigestBlock v2).
  - Strict 4 KiB page-aligned STORED entries for libs/arm64-v8a/libomnisu_mgr_napi.so
    and ets/modules.abc, 4-byte aligned STORED resources.index, deterministic 192x192
    RGBA PNG icons, and anti-stuffing compliant ZIP layout (0xD935 alignment TLV).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import posixpath
import re
import shutil
import stat
import struct
import subprocess
import sys
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

FIXED_ZIP_TIME = (2026, 12, 6, 0, 0, 0)
DEFAULT_NOT_BEFORE = "260101000000Z"
DEFAULT_NOT_AFTER = "360101000000Z"
DEFAULT_SIGNING_TIME = "261206160000Z"
DEFAULT_TARGET_API_VERSION = 12
MIN_REAL_ABC_BYTES = 1024

# HarmonyOS HAP v3.2 CodeSign Block (0x20000003) constants
CSB_TLV_TYPE_CODESIGN = 0x30000001
CSB_HEADER_MAGIC = 0xE046C8C65389FCCD
CSB_VERSION_1 = 1
CSB_FLAG_NATIVE_LIB = 0x2
CSB_SEG_FSVERITY = 1
CSB_SEG_HAP_INFO = 2
CSB_SEG_NATIVE_LIB = 3
CSB_FSVERITY_MAGIC = 0x1E3831AB
CSB_HAP_INFO_MAGIC = 0xC1B5CC66
CSB_NATIVE_LIB_MAGIC = 0x0ED2E720

REQUIRED_RAW_ABC_BYTE_MARKERS = (
    b"EntryAbility",
    b"BiometricGate",
    b"SafeAreaBus",
    b"Index",
    b"ViewPU",
    b"omnisu_mgr_napi",
)

# NIST P-256 (secp256r1) curve constants
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

SUPPORTED_SIGNING_MODES = ("dev-ca", "device-trusted")
SUPPORTED_APLS = ("normal", "system_basic", "system_core")
SUPPORTED_PROFILE_TYPES = ("release", "debug")
DEFAULT_DEVELOPER_ID = "omnisu-dev"
EXTERNAL_SIGNING_ENV_VARS = (
    "OMNISU_SIGNING_KEY_DIR",
    "OMNISU_TRUSTED_CERT_DIR",
    "OMNISU_SIGNING_CERT_PREFIX",
    "OMNISU_EXTERNAL_HAP_SIGNER",
)
PEM_BLOCK_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END ([A-Z0-9 ]+)-----"
)

REQUIRED_UI_DISASM_MARKERS = (
    "EntryAbility",
    "onWindowStageCreate",
    "loadContent",
    "BiometricGate",
    "authenticateForPrivilegedAction",
    "@ohos:userIAM.userAuth",
    "@app:org.omnisu.manager/entry/omnisu_mgr_napi",
    "Index",
    "ViewPU",
    "ObservedPropertySimplePU",
    "initialRender",
    "registerNamedRoute",
    "switchHdcMode",
    "applyProfile",
    "toggleModule",
    "syncArkPosedScope",
    "setHdcMode",
    "upsertProfile",
    "setModuleEnabled",
    "getModuleScope",
    "mergeModuleScope",
)

LIT_HDR_RE = re.compile(r"^\d+\s+(0x[0-9a-fA-F]+)\s+\{\s*\d+\s*\[")
LOCAL_EXP_RE = re.compile(r"ModuleTag:\s*LOCAL_EXPORT,\s*local_name:\s*([^,]+),\s*export_name:\s*([^;]+);")
INDIRECT_EXP_RE = re.compile(
    r"ModuleTag:\s*INDIRECT_EXPORT,\s*export_name:\s*([^,]+),\s*import_name:\s*([^,]+),\s*module_request:\s*([^;]+);"
)
STAR_EXP_RE = re.compile(r"ModuleTag:\s*STAR_EXPORT,\s*module_request:\s*([^;]+);")
REG_IMP_RE = re.compile(
    r"ModuleTag:\s*REGULAR_IMPORT,\s*local_name:\s*([^,]+),\s*import_name:\s*([^,]+),\s*module_request:\s*([^;]+);"
)
NS_IMP_RE = re.compile(r"ModuleTag:\s*NAMESPACE_IMPORT,\s*local_name:\s*([^,]+),\s*module_request:\s*([^;]+);")
RECORD_HDR_RE = re.compile(r"^\.record\s+([^\s{]+)\s*\{")
MOD_IDX_RE = re.compile(r"moduleRecordIdx\s*=\s*(0x[0-9a-fA-F]+)")
APP_NAPI_RE = re.compile(r"^@app:([^/]+)/([^/]+)/([^/]+)$")


def _ec_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None
        lam = ((3 * x1 * x1 + P256_A) * pow((2 * y1) % P256_P, P256_P - 2, P256_P)) % P256_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % P256_P, P256_P - 2, P256_P)) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return (x3, y3)


def _ec_mul(k: int, pt: tuple[int, int] = (P256_GX, P256_GY)) -> tuple[int, int]:
    res = None
    addend: tuple[int, int] | None = pt
    n = k % P256_N
    while n > 0:
        if n & 1:
            res = _ec_add(res, addend)
        addend = _ec_add(addend, addend)
        n >>= 1
    if res is None:
        raise ValueError("EC scalar multiplication produced point at infinity")
    return res


def _derive_scalar(seed: bytes, label: bytes) -> int:
    for ctr in range(1, 256):
        h = hashlib.sha256(seed + b"|" + label + b"|" + bytes([ctr])).digest()
        d = int.from_bytes(h, "big")
        if 1 <= d < P256_N - 1:
            return d
    raise RuntimeError("Failed to derive valid P-256 scalar")


def _rfc6979_k(priv_d: int, msg_hash: bytes) -> int:
    qlen = 256
    rlen = 32
    x = priv_d.to_bytes(rlen, "big")
    h1_int = int.from_bytes(msg_hash, "big") % P256_N
    h1 = h1_int.to_bytes(rlen, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < P256_N and qlen == 256:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def ecdsa_p256_sign_der(priv_d: int, msg_bytes: bytes) -> bytes:
    h = hashlib.sha256(msg_bytes).digest()
    z = int.from_bytes(h, "big")
    k = _rfc6979_k(priv_d, h)
    rx, _ = _ec_mul(k)
    r = rx % P256_N
    if r == 0:
        raise RuntimeError("ECDSA P-256 signing produced invalid zero r")
    s = (pow(k, P256_N - 2, P256_N) * (z + r * priv_d)) % P256_N
    if s == 0:
        raise RuntimeError("ECDSA P-256 signing produced invalid zero s")
    if s > P256_N // 2:
        s = P256_N - s
    return der_tlv(0x30, der_int(r) + der_int(s))


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + der_len(len(val)) + val


def der_int(val: int) -> bytes:
    if val < 0:
        raise ValueError(f"DER integer must be non-negative, got {val}")
    if val == 0:
        return der_tlv(0x02, b"\x00")
    b = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return der_tlv(0x02, b)


def der_oid(raw_oid_bytes: bytes) -> bytes:
    return der_tlv(0x06, raw_oid_bytes)


def der_bitstring(data: bytes, unused_bits: int = 0) -> bytes:
    return der_tlv(0x03, bytes([unused_bits]) + data)


def parse_der_time_epoch(ts: str, *, expected_tag: int | None = None) -> int:
    """Strictly parse RFC 5280/5652 UTCTime (0x17, 1950..2049) or GeneralizedTime (0x18, 2050..9999)."""
    try:
        raw = ts.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Non-ASCII DER time string: {ts!r}") from exc
    if not raw.endswith(b"Z"):
        raise ValueError(f"DER time must end with 'Z': {ts!r}")
    digits = ts[:-1]
    if not digits.isdigit():
        raise ValueError(f"DER time contains non-digit characters: {ts!r}")
    if len(ts) == 13:
        if expected_tag is not None and expected_tag != 0x17:
            raise ValueError(f"DER time tag mismatch: expected UTCTime (0x17), got {expected_tag:#x} for {ts!r}")
        yy = int(digits[0:2])
        year = (1900 + yy) if yy >= 50 else (2000 + yy)
        mo, da, hh, mi, se = (
            int(digits[2:4]), int(digits[4:6]),
            int(digits[6:8]), int(digits[8:10]), int(digits[10:12]),
        )
    elif len(ts) == 15:
        if expected_tag is not None and expected_tag != 0x18:
            raise ValueError(
                f"DER time tag mismatch: expected GeneralizedTime (0x18), got {expected_tag:#x} for {ts!r}"
            )
        year = int(digits[0:4])
        if year < 2050 or year > 9999:
            raise ValueError(
                f"RFC 5280 GeneralizedTime year must be >= 2050 (got {year} in {ts!r}; use 13-char UTCTime for 1950..2049)"
            )
        mo, da, hh, mi, se = (
            int(digits[4:6]), int(digits[6:8]),
            int(digits[8:10]), int(digits[10:12]), int(digits[12:14]),
        )
    else:
        raise ValueError(f"Unsupported DER time format: {ts!r}")
    dt = datetime(year, mo, da, hh, mi, se, tzinfo=timezone.utc)
    delta = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return delta.days * 86400 + delta.seconds


def der_time(ts: str) -> bytes:
    _ = parse_der_time_epoch(ts)
    raw = ts.encode("ascii")
    if len(raw) == 13:
        return der_tlv(0x17, raw)
    return der_tlv(0x18, raw)


def cert_der_to_pem(cert_der: bytes) -> str:
    b64 = base64.b64encode(cert_der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


# Standard OID byte payloads
OID_CN = bytes([0x55, 0x04, 0x03])
OID_C = bytes([0x55, 0x04, 0x06])
OID_L = bytes([0x55, 0x04, 0x07])
OID_ST = bytes([0x55, 0x04, 0x08])
OID_O = bytes([0x55, 0x04, 0x0A])
OID_OU = bytes([0x55, 0x04, 0x0B])
OID_EMAIL = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01])
OID_DN_NAMES = {
    OID_C: "C",
    OID_O: "O",
    OID_OU: "OU",
    OID_CN: "CN",
    OID_ST: "ST",
    OID_L: "L",
    OID_EMAIL: "emailAddress",
}
OID_EC_PUBKEY = bytes([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01])
OID_P256 = bytes([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])
OID_ECDSA_SHA256 = bytes([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])
OID_SHA256 = bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])
OID_SIGNED_DATA = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02])
OID_ID_DATA = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01])
OID_ATTR_CTYPE = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03])
OID_ATTR_MDIGEST = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04])
OID_ATTR_SIGNING_TIME = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05])
OID_ATTR_OWNER_ID = bytes.fromhex("2b060104018f5b028278010401")
OID_EXT_SKI = bytes([0x55, 0x1D, 0x0E])
OID_EXT_KU = bytes([0x55, 0x1D, 0x0F])
OID_EXT_BC = bytes([0x55, 0x1D, 0x13])
OID_EXT_AKI = bytes([0x55, 0x1D, 0x23])


def der_read_tlv(buf: bytes, pos: int, end: int) -> tuple[int, int, int, int]:
    """Strict X.690 DER TLV decoder rejecting indefinite/non-minimal lengths and overflows."""
    if pos >= end:
        raise ValueError("Truncated DER TLV")
    tag = buf[pos]
    if (tag & 0x1F) == 0x1F:
        raise ValueError(f"Unsupported high-tag DER value: {tag:#x}")
    cur = pos + 1
    if cur >= end:
        raise ValueError("Truncated DER length")
    lb = buf[cur]
    cur += 1
    if lb in (0x80, 0xFF):
        raise ValueError(f"Forbidden DER length byte: {lb:#x}")
    if (lb & 0x80) == 0:
        vlen = lb
    else:
        n_oct = lb & 0x7F
        if n_oct == 0 or n_oct > 4 or cur + n_oct > end:
            raise ValueError("Invalid DER long-form length")
        if buf[cur] == 0x00:
            raise ValueError("Non-minimal DER length encoding")
        vlen = int.from_bytes(buf[cur : cur + n_oct], "big")
        cur += n_oct
        if vlen < 0x80:
            raise ValueError("Non-canonical DER long-form length (< 128)")
    val_end = cur + vlen
    if val_end > end:
        raise ValueError("DER TLV length exceeds container boundary")
    return tag, cur, val_end, val_end


def der_read_nonneg_int(buf: bytes, val_start: int, val_end: int) -> int:
    raw = buf[val_start:val_end]
    if not raw:
        raise ValueError("Empty DER INTEGER")
    if (raw[0] & 0x80) != 0:
        raise ValueError("Negative DER INTEGER where non-negative expected")
    if len(raw) > 1 and raw[0] == 0x00 and (raw[1] & 0x80) == 0:
        raise ValueError("Non-minimal DER INTEGER leading zero")
    return int.from_bytes(raw, "big")


def der_read_strict_bool(buf: bytes, val_start: int, val_end: int, desc: str) -> bool:
    """Strict X.690 DER BOOLEAN decoder accepting only 0x00 (FALSE) or 0xFF (TRUE)."""
    if val_end - val_start != 1:
        raise ValueError(f"Fail-Closed: malformed DER BOOLEAN length in {desc}")
    b = buf[val_start]
    if b == 0xFF:
        return True
    if b == 0x00:
        return False
    raise ValueError(f"Fail-Closed: non-canonical DER BOOLEAN byte {b:#x} in {desc}")


def _p256_point_on_curve(pt: tuple[int, int]) -> bool:
    x, y = pt
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    return (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P == 0


def ecdsa_p256_verify_der(pub_uncomp: bytes, msg_bytes: bytes, sig_der: bytes) -> bool:
    """Strict NIST P-256 ECDSA-with-SHA256 verification over DER SEQUENCE{r, s}."""
    if len(pub_uncomp) != 65 or pub_uncomp[0] != 0x04:
        return False
    qx = int.from_bytes(pub_uncomp[1:33], "big")
    qy = int.from_bytes(pub_uncomp[33:65], "big")
    if not _p256_point_on_curve((qx, qy)):
        return False
    try:
        tag, vs, ve, nxt = der_read_tlv(sig_der, 0, len(sig_der))
        if tag != 0x30 or nxt != len(sig_der):
            return False
        t1, r_s, r_e, p2 = der_read_tlv(sig_der, vs, ve)
        t2, s_s, s_e, p3 = der_read_tlv(sig_der, p2, ve)
        if t1 != 0x02 or t2 != 0x02 or p3 != ve:
            return False
        r = der_read_nonneg_int(sig_der, r_s, r_e)
        s = der_read_nonneg_int(sig_der, s_s, s_e)
    except ValueError:
        return False
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    z = int.from_bytes(hashlib.sha256(msg_bytes).digest(), "big")
    w = pow(s, P256_N - 2, P256_N)
    u1 = (z * w) % P256_N
    u2 = (r * w) % P256_N
    p1 = _ec_mul(u1) if u1 != 0 else None
    p2_pt = _ec_mul(u2, (qx, qy)) if u2 != 0 else None
    pt = _ec_add(p1, p2_pt)
    return pt is not None and (pt[0] % P256_N) == r


def pem_to_der(pem_text: str, allowed_labels: tuple[str, ...], source_desc: str) -> tuple[str, bytes]:
    """Strictly decode a single PEM block into DER bytes without leaking key material."""
    if "ENCRYPTED" in pem_text or "DEK-Info:" in pem_text:
        raise ValueError(f"Fail-Closed: encrypted PEM not supported for {source_desc}")
    matches = list(PEM_BLOCK_RE.finditer(pem_text))
    if len(matches) != 1:
        raise ValueError(
            f"Fail-Closed: expected exactly 1 PEM block in {source_desc} (found {len(matches)})"
        )
    m = matches[0]
    b_lbl, body, e_lbl = m.group(1).strip(), m.group(2), m.group(3).strip()
    if b_lbl != e_lbl:
        raise ValueError(f"Fail-Closed: mismatched PEM header/footer labels in {source_desc}")
    if b_lbl not in allowed_labels:
        raise ValueError(
            f"Fail-Closed: unexpected PEM label {b_lbl!r} in {source_desc} (expected one of {allowed_labels})"
        )
    compact = "".join(body.split())
    try:
        der = base64.b64decode(compact, validate=True)
    except Exception:
        raise ValueError(f"Fail-Closed: invalid base64 payload in {source_desc}") from None
    if not der:
        raise ValueError(f"Fail-Closed: empty DER payload in {source_desc}")
    return b_lbl, der


def _parse_sec1_ec_p256_priv_der(ec_der: bytes, source_desc: str, curve_checked: bool) -> int:
    tag, vs, ve, nxt = der_read_tlv(ec_der, 0, len(ec_der))
    if tag != 0x30 or nxt != len(ec_der):
        raise ValueError(f"Fail-Closed: malformed EC key SEQUENCE in {source_desc}")
    tv, v_s, v_e, pos = der_read_tlv(ec_der, vs, ve)
    if tv != 0x02 or der_read_nonneg_int(ec_der, v_s, v_e) != 1:
        raise ValueError(f"Fail-Closed: unsupported EC key version in {source_desc}")
    tk, k_s, k_e, pos = der_read_tlv(ec_der, pos, ve)
    if tk != 0x04:
        raise ValueError(f"Fail-Closed: missing EC key scalar OCTET STRING in {source_desc}")
    priv_raw = ec_der[k_s:k_e]
    if not (1 <= len(priv_raw) <= 32):
        raise ValueError(f"Fail-Closed: unexpected EC P-256 scalar length in {source_desc}")
    d = int.from_bytes(priv_raw, "big")
    if not (1 <= d < P256_N):
        raise ValueError(f"Fail-Closed: EC P-256 scalar out of range in {source_desc}")
    saw_curve = curve_checked
    seen_opt_curve = False
    seen_opt_pub = False
    emb_pub: bytes | None = None
    while pos < ve:
        ot, o_s, o_e, pos = der_read_tlv(ec_der, pos, ve)
        if ot == 0xA0:
            if seen_opt_curve or seen_opt_pub:
                raise ValueError(f"Fail-Closed: duplicate or out-of-order EC key [0] parameters in {source_desc}")
            seen_opt_curve = True
            ct, c_s, c_e, cn = der_read_tlv(ec_der, o_s, o_e)
            if ct != 0x06 or cn != o_e or ec_der[c_s:c_e] != OID_P256:
                raise ValueError(f"Fail-Closed: EC key curve is not NIST P-256 in {source_desc}")
            saw_curve = True
        elif ot == 0xA1:
            if seen_opt_pub:
                raise ValueError(f"Fail-Closed: duplicate EC key [1] publicKey in {source_desc}")
            seen_opt_pub = True
            pt, p_s, p_e, pn = der_read_tlv(ec_der, o_s, o_e)
            if pt != 0x03 or pn != o_e or p_e - p_s < 2 or ec_der[p_s] != 0:
                raise ValueError(f"Fail-Closed: malformed embedded EC public key in {source_desc}")
            emb_pub = ec_der[p_s + 1 : p_e]
        else:
            raise ValueError(f"Fail-Closed: unexpected EC key optional tag {ot:#x} in {source_desc}")
    if not saw_curve:
        raise ValueError(f"Fail-Closed: EC key missing prime256v1 curve parameter in {source_desc}")
    if emb_pub is not None:
        px, py = _ec_mul(d)
        exp_pub = b"\x04" + px.to_bytes(32, "big") + py.to_bytes(32, "big")
        if emb_pub != exp_pub:
            raise ValueError(f"Fail-Closed: EC private/public key inconsistency in {source_desc}")
    return d


def load_ec_p256_private_key_pem(key_path: Path) -> int:
    """Load an unencrypted PKCS#8 or SEC1 NIST P-256 private key PEM (fail-closed, zero key leak)."""
    if not key_path.is_file():
        raise FileNotFoundError(f"Fail-Closed: signing key file not found: {key_path}")
    st = key_path.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Fail-Closed: signing key path is not a regular file: {key_path}")
    sz = st.st_size
    if sz <= 0 or sz > 65536:
        raise ValueError(f"Fail-Closed: invalid signing key file size ({sz} B): {key_path}")
    try:
        pem_text = key_path.read_text(encoding="ascii")
    except Exception:
        raise ValueError(f"Fail-Closed: signing key is not valid ASCII PEM: {key_path}") from None
    lbl, der = pem_to_der(pem_text, ("PRIVATE KEY", "EC PRIVATE KEY"), str(key_path))
    if lbl == "EC PRIVATE KEY":
        return _parse_sec1_ec_p256_priv_der(der, str(key_path), curve_checked=False)
    # PKCS#8 PrivateKeyInfo
    tag, vs, ve, nxt = der_read_tlv(der, 0, len(der))
    if tag != 0x30 or nxt != len(der):
        raise ValueError(f"Fail-Closed: malformed PKCS#8 container in {key_path}")
    tv, v_s, v_e, pos = der_read_tlv(der, vs, ve)
    if tv != 0x02 or der_read_nonneg_int(der, v_s, v_e) != 0:
        raise ValueError(f"Fail-Closed: unsupported PKCS#8 version in {key_path}")
    ta, a_s, a_e, pos = der_read_tlv(der, pos, ve)
    if ta != 0x30:
        raise ValueError(f"Fail-Closed: missing PKCS#8 AlgorithmIdentifier in {key_path}")
    to1, o1_s, o1_e, ap = der_read_tlv(der, a_s, a_e)
    to2, o2_s, o2_e, ap2 = der_read_tlv(der, ap, a_e)
    if to1 != 0x06 or der[o1_s:o1_e] != OID_EC_PUBKEY or to2 != 0x06 or der[o2_s:o2_e] != OID_P256 or ap2 != a_e:
        raise ValueError(f"Fail-Closed: PKCS#8 key algorithm is not EC NIST P-256 in {key_path}")
    tk, k_s, k_e, pos = der_read_tlv(der, pos, ve)
    if tk != 0x04:
        raise ValueError(f"Fail-Closed: missing PKCS#8 privateKey OCTET STRING in {key_path}")
    if pos < ve:
        at_tag, _, _, pos = der_read_tlv(der, pos, ve)
        if at_tag != 0xA0 or pos != ve:
            raise ValueError(f"Fail-Closed: unexpected trailing data in PKCS#8 PrivateKeyInfo in {key_path}")
    return _parse_sec1_ec_p256_priv_der(der[k_s:k_e], str(key_path), curve_checked=True)


def parse_x509_dn(dn_der: bytes) -> tuple[str, dict[str, str]]:
    """Parse DER X.501 Name into canonical forward-order DN string (C=..., O=..., OU=..., CN=...)."""
    tag, vs, ve, nxt = der_read_tlv(dn_der, 0, len(dn_der))
    if tag != 0x30 or nxt != len(dn_der) or vs == ve:
        raise ValueError("Malformed or empty X.509 Name SEQUENCE")
    parts: list[str] = []
    attrs: dict[str, str] = {}
    pos = vs
    while pos < ve:
        st, s_s, s_e, pos = der_read_tlv(dn_der, pos, ve)
        if st != 0x31 or s_s == s_e:
            raise ValueError("Malformed or empty X.509 RDN SET")
        rpos = s_s
        rdn_items: list[str] = []
        while rpos < s_e:
            at, a_s, a_e, rpos = der_read_tlv(dn_der, rpos, s_e)
            if at != 0x30:
                raise ValueError("Malformed X.509 AttributeTypeAndValue")
            ot, o_s, o_e, ap = der_read_tlv(dn_der, a_s, a_e)
            vt, v_s, v_e, ap2 = der_read_tlv(dn_der, ap, a_e)
            if ot != 0x06 or ap2 != a_e:
                raise ValueError("Malformed X.509 RDN OID/value")
            if vt not in (0x0C, 0x13, 0x14, 0x16, 0x1E):
                raise ValueError(f"Unsupported X.509 RDN string tag: {vt:#x}")
            oid_bytes = dn_der[o_s:o_e]
            key = OID_DN_NAMES.get(oid_bytes, "OID." + oid_bytes.hex())
            val_raw = dn_der[v_s:v_e]
            if vt in (0x13, 0x16):
                val = val_raw.decode("ascii", errors="strict")
            elif vt == 0x1E:
                val = val_raw.decode("utf-16-be", errors="strict")
            else:
                val = val_raw.decode("utf-8", errors="strict")
            if "\x00" in val:
                raise ValueError("Forbidden NUL byte in X.509 RDN value")
            rdn_items.append(f"{key}={val}")
            attrs[key] = val
        parts.append("+".join(rdn_items))
    return ", ".join(parts), attrs


def parse_x509_cert_der(cert_der: bytes, source_desc: str) -> dict[str, object]:
    """Strictly parse X.509 v3 ECDSA-SHA256 P-256 certificate DER."""
    tag, vs, ve, nxt = der_read_tlv(cert_der, 0, len(cert_der))
    if tag != 0x30 or nxt != len(cert_der):
        raise ValueError(f"Fail-Closed: malformed X.509 Certificate in {source_desc}")
    tbs_start = vs
    tt, tbs_s, tbs_e, pos = der_read_tlv(cert_der, vs, ve)
    if tt != 0x30:
        raise ValueError(f"Fail-Closed: missing TBSCertificate in {source_desc}")
    tbs_der = cert_der[tbs_start:pos]

    sa_t, sa_s, sa_e, pos = der_read_tlv(cert_der, pos, ve)
    sv_t, sv_s, sv_e, pos2 = der_read_tlv(cert_der, pos, ve)
    if sa_t != 0x30 or sv_t != 0x03 or pos2 != ve or sv_e - sv_s < 2 or cert_der[sv_s] != 0:
        raise ValueError(f"Fail-Closed: malformed outer signature in {source_desc}")
    outer_sa_der = cert_der[sa_s:sa_e]
    sig_der = cert_der[sv_s + 1 : sv_e]

    # Parse TBSCertificate
    tpos = tbs_s
    vt, v_s, v_e, tpos = der_read_tlv(cert_der, tpos, tbs_e)
    if vt != 0xA0:
        raise ValueError(f"Fail-Closed: X.509 certificate must be v3 in {source_desc}")
    vi_t, vi_s, vi_e, vi_n = der_read_tlv(cert_der, v_s, v_e)
    if vi_t != 0x02 or vi_n != v_e or der_read_nonneg_int(cert_der, vi_s, vi_e) != 2:
        raise ValueError(f"Fail-Closed: X.509 version must be v3 (2) in {source_desc}")

    ser_start = tpos
    ser_t, ser_s, ser_e, tpos = der_read_tlv(cert_der, tpos, tbs_e)
    if ser_t != 0x02:
        raise ValueError(f"Fail-Closed: missing X.509 serialNumber in {source_desc}")
    serial_int = der_read_nonneg_int(cert_der, ser_s, ser_e)
    if serial_int <= 0 or (ser_e - ser_s) > 21 or len(cert_der[ser_s:ser_e].lstrip(b"\x00")) > 20:
        raise ValueError(
            f"Fail-Closed: X.509 serialNumber must be a positive <=20-octet integer in {source_desc}"
        )
    serial_tlv = cert_der[ser_start:tpos]

    isa_t, isa_s, isa_e, tpos = der_read_tlv(cert_der, tpos, tbs_e)
    if isa_t != 0x30 or cert_der[isa_s:isa_e] != outer_sa_der:
        raise ValueError(f"Fail-Closed: inner/outer signatureAlgorithm mismatch in {source_desc}")
    sao_t, sao_s, sao_e, sao_next = der_read_tlv(cert_der, isa_s, isa_e)
    if sao_t != 0x06 or cert_der[sao_s:sao_e] != OID_ECDSA_SHA256 or sao_next != isa_e:
        raise ValueError(
            f"Fail-Closed: certificate signatureAlgorithm must be bare ecdsa-with-SHA256 in {source_desc}"
        )

    iss_start = tpos
    iss_t, _, _, tpos = der_read_tlv(cert_der, tpos, tbs_e)
    if iss_t != 0x30:
        raise ValueError(f"Fail-Closed: missing X.509 issuer in {source_desc}")
    issuer_der = cert_der[iss_start:tpos]
    issuer_dn, issuer_attrs = parse_x509_dn(issuer_der)

    val_t, val_s, val_e, tpos = der_read_tlv(cert_der, tpos, tbs_e)
    if val_t != 0x30:
        raise ValueError(f"Fail-Closed: missing X.509 validity in {source_desc}")
    nb_t, nb_s, nb_e, vp = der_read_tlv(cert_der, val_s, val_e)
    na_t, na_s, na_e, vp2 = der_read_tlv(cert_der, vp, val_e)
    if nb_t not in (0x17, 0x18) or na_t not in (0x17, 0x18) or vp2 != val_e:
        raise ValueError(f"Fail-Closed: malformed X.509 validity times in {source_desc}")
    nb_str = cert_der[nb_s:nb_e].decode("ascii")
    na_str = cert_der[na_s:na_e].decode("ascii")
    nb_epoch = parse_der_time_epoch(nb_str, expected_tag=nb_t)
    na_epoch = parse_der_time_epoch(na_str, expected_tag=na_t)
    if nb_epoch > na_epoch:
        raise ValueError(f"Fail-Closed: inverted X.509 validity window in {source_desc}")

    sub_start = tpos
    sub_t, _, _, tpos = der_read_tlv(cert_der, tpos, tbs_e)
    if sub_t != 0x30:
        raise ValueError(f"Fail-Closed: missing X.509 subject in {source_desc}")
    subject_der = cert_der[sub_start:tpos]
    subject_dn, subject_attrs = parse_x509_dn(subject_der)

    spki_start = tpos
    spki_t, spki_s, spki_e, tpos = der_read_tlv(cert_der, tpos, tbs_e)
    if spki_t != 0x30:
        raise ValueError(f"Fail-Closed: missing X.509 SubjectPublicKeyInfo in {source_desc}")
    spki_der = cert_der[spki_start:tpos]
    pa_t, pa_s, pa_e, pp = der_read_tlv(cert_der, spki_s, spki_e)
    pk_t, pk_s, pk_e, pp2 = der_read_tlv(cert_der, pp, spki_e)
    if pa_t != 0x30 or pk_t != 0x03 or pp2 != spki_e or pk_e - pk_s != 66 or cert_der[pk_s] != 0:
        raise ValueError(f"Fail-Closed: SPKI is not uncompressed EC P-256 in {source_desc}")
    po1_t, po1_s, po1_e, pap = der_read_tlv(cert_der, pa_s, pa_e)
    po2_t, po2_s, po2_e, pap2 = der_read_tlv(cert_der, pap, pa_e)
    if po1_t != 0x06 or cert_der[po1_s:po1_e] != OID_EC_PUBKEY or po2_t != 0x06 or cert_der[po2_s:po2_e] != OID_P256 or pap2 != pa_e:
        raise ValueError(f"Fail-Closed: SPKI algorithm is not EC prime256v1 in {source_desc}")
    pub_uncomp = cert_der[pk_s + 1 : pk_e]
    if pub_uncomp[0] != 0x04:
        raise ValueError(f"Fail-Closed: EC public key is not uncompressed point in {source_desc}")
    pub_xy = (int.from_bytes(pub_uncomp[1:33], "big"), int.from_bytes(pub_uncomp[33:65], "big"))
    if not _p256_point_on_curve(pub_xy):
        raise ValueError(f"Fail-Closed: EC public key point not on P-256 curve in {source_desc}")

    is_ca = False
    pathlen: int | None = None
    ku_digital_sig = False
    ku_key_cert_sign = False
    has_bc = False
    bc_critical = False
    has_ku = False
    ku_critical = False
    tbs_opt_stage = 0
    seen_ext_oids: set[bytes] = set()

    while tpos < tbs_e:
        ft, f_s, f_e, tpos = der_read_tlv(cert_der, tpos, tbs_e)
        if ft == 0x81:
            if tbs_opt_stage >= 1:
                raise ValueError(f"Fail-Closed: duplicate or out-of-order issuerUniqueID in {source_desc}")
            tbs_opt_stage = 1
            continue
        if ft == 0x82:
            if tbs_opt_stage >= 2:
                raise ValueError(f"Fail-Closed: duplicate or out-of-order subjectUniqueID in {source_desc}")
            tbs_opt_stage = 2
            continue
        if ft != 0xA3 or tbs_opt_stage >= 3:
            raise ValueError(f"Fail-Closed: unexpected or duplicate TBSCertificate tag {ft:#x} in {source_desc}")
        tbs_opt_stage = 3
        es_t, es_s, es_e, es_n = der_read_tlv(cert_der, f_s, f_e)
        if es_t != 0x30 or es_n != f_e or es_s == es_e:
            raise ValueError(f"Fail-Closed: malformed or empty X.509 extensions in {source_desc}")
        epos = es_s
        while epos < es_e:
            et, e_s, e_e, epos = der_read_tlv(cert_der, epos, es_e)
            if et != 0x30:
                raise ValueError(f"Fail-Closed: malformed X.509 Extension in {source_desc}")
            oid_t, oid_s, oid_e, xp = der_read_tlv(cert_der, e_s, e_e)
            if oid_t != 0x06:
                raise ValueError(f"Fail-Closed: missing Extension OID in {source_desc}")
            ext_oid = cert_der[oid_s:oid_e]
            if ext_oid in seen_ext_oids:
                raise ValueError(f"Fail-Closed: duplicate X.509 extension OID {ext_oid.hex()} in {source_desc}")
            seen_ext_oids.add(ext_oid)
            nt, n_s, n_e, xp = der_read_tlv(cert_der, xp, e_e)
            ext_critical = False
            if nt == 0x01:
                ext_critical = der_read_strict_bool(cert_der, n_s, n_e, f"Extension critical in {source_desc}")
                if not ext_critical:
                    raise ValueError(
                        f"Fail-Closed: non-canonical explicit FALSE for Extension critical in {source_desc}"
                    )
                nt, n_s, n_e, xp = der_read_tlv(cert_der, xp, e_e)
            if nt != 0x04 or xp != e_e:
                raise ValueError(f"Fail-Closed: malformed Extension extnValue in {source_desc}")
            ext_val = cert_der[n_s:n_e]
            if ext_oid == OID_EXT_BC:
                has_bc = True
                bc_critical = ext_critical
                bt, b_s, b_e, bn = der_read_tlv(ext_val, 0, len(ext_val))
                if bt != 0x30 or bn != len(ext_val):
                    raise ValueError(f"Fail-Closed: malformed BasicConstraints in {source_desc}")
                bp = b_s
                if bp < b_e:
                    ct, c_s, c_e, bp2 = der_read_tlv(ext_val, bp, b_e)
                    if ct == 0x01:
                        is_ca = der_read_strict_bool(ext_val, c_s, c_e, f"BasicConstraints.cA in {source_desc}")
                        if not is_ca:
                            raise ValueError(
                                f"Fail-Closed: non-canonical explicit FALSE for BasicConstraints.cA in {source_desc}"
                            )
                        bp = bp2
                if bp < b_e:
                    if not is_ca:
                        raise ValueError(
                            f"Fail-Closed: BasicConstraints pathLenConstraint present when cA=FALSE in {source_desc}"
                        )
                    pt2, p2_s, p2_e, bp3 = der_read_tlv(ext_val, bp, b_e)
                    if pt2 != 0x02 or bp3 != b_e:
                        raise ValueError(f"Fail-Closed: malformed BasicConstraints pathLen in {source_desc}")
                    pathlen = der_read_nonneg_int(ext_val, p2_s, p2_e)
            elif ext_oid == OID_EXT_KU:
                has_ku = True
                ku_critical = ext_critical
                kt, k_s, k_e, kn = der_read_tlv(ext_val, 0, len(ext_val))
                if kt != 0x03 or kn != len(ext_val) or k_e - k_s < 2:
                    raise ValueError(f"Fail-Closed: malformed KeyUsage BIT STRING in {source_desc}")
                unused = ext_val[k_s]
                if unused > 7:
                    raise ValueError(f"Fail-Closed: invalid KeyUsage unused bits in {source_desc}")
                last_b = ext_val[k_e - 1]
                if unused > 0 and (last_b & ((1 << unused) - 1)) != 0:
                    raise ValueError(f"Fail-Closed: non-zero KeyUsage unused padding bits in {source_desc}")
                if (last_b & (1 << unused)) == 0:
                    raise ValueError(
                        f"Fail-Closed: non-canonical or empty KeyUsage BIT STRING (trailing zero bits) in {source_desc}"
                    )
                kb0 = ext_val[k_s + 1]
                if k_e - k_s == 2 and unused > 0:
                    kb0 &= (0xFF << unused) & 0xFF
                ku_digital_sig = bool(kb0 & 0x80)
                ku_key_cert_sign = bool(kb0 & 0x04)

    sha_hex = hashlib.sha256(cert_der).hexdigest()
    return {
        "cert_der": cert_der,
        "cert_pem": cert_der_to_pem(cert_der),
        "tbs_der": tbs_der,
        "sig_der": sig_der,
        "serial_int": serial_int,
        "serial_tlv": serial_tlv,
        "issuer_der": issuer_der,
        "issuer_dn": issuer_dn,
        "issuer_attrs": issuer_attrs,
        "subject_der": subject_der,
        "subject_dn": subject_dn,
        "subject_attrs": subject_attrs,
        "not_before_str": nb_str,
        "not_after_str": na_str,
        "not_before_epoch": nb_epoch,
        "not_after_epoch": na_epoch,
        "spki_der": spki_der,
        "pubkey_uncomp": pub_uncomp,
        "pub_xy": pub_xy,
        "is_ca": is_ca,
        "pathlen": pathlen,
        "has_bc": has_bc,
        "bc_critical": bc_critical,
        "has_ku": has_ku,
        "ku_critical": ku_critical,
        "ku_digital_sig": ku_digital_sig,
        "ku_key_cert_sign": ku_key_cert_sign,
        "sha256": sha_hex,
        "sha256_upper": sha_hex.upper(),
    }


def load_x509_cert_pem(cert_path: Path) -> dict[str, object]:
    if not cert_path.is_file():
        raise FileNotFoundError(f"Fail-Closed: certificate file not found: {cert_path}")
    sz = cert_path.stat().st_size
    if sz <= 0 or sz > 65536:
        raise ValueError(f"Fail-Closed: invalid certificate file size ({sz} B): {cert_path}")
    try:
        pem_text = cert_path.read_text(encoding="ascii")
    except Exception:
        raise ValueError(f"Fail-Closed: certificate is not valid ASCII PEM: {cert_path}") from None
    _, der = pem_to_der(pem_text, ("CERTIFICATE",), str(cert_path))
    return parse_x509_cert_der(der, str(cert_path))


def verify_against_trusted_root_ca_json(root_cert: dict[str, object], json_path: Path) -> dict[str, object]:
    """Mirror HarmonyOS TrustedRootCa::FindMatchedRoot lookup against trusted_root_ca.json."""
    if not json_path.is_file():
        raise FileNotFoundError(f"Fail-Closed: trusted_root_ca.json not found: {json_path}")
    obj = json.loads(json_path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict) or not obj:
        raise ValueError(f"Fail-Closed: invalid trusted_root_ca.json structure: {json_path}")
    root_dn = str(root_cert["subject_dn"])
    if root_dn not in obj:
        raise ValueError(
            f"Fail-Closed: root CA Subject DN {root_dn!r} not present in {json_path} "
            "(would trigger GetCertsChain:322 untrusted root on device)"
        )
    pem_val = obj[root_dn]
    if not isinstance(pem_val, str):
        raise ValueError(f"Fail-Closed: trusted_root_ca.json entry for {root_dn!r} is not a PEM string")
    _, entry_der = pem_to_der(pem_val, ("CERTIFICATE",), f"{json_path}[{root_dn}]")
    if entry_der != root_cert["cert_der"]:
        raise ValueError(
            f"Fail-Closed: root CA DER certificate mismatch against {json_path}[{root_dn!r}]"
        )
    return {
        "verified": True,
        "matched_root_dn": root_dn,
        "trusted_roots_total": len(obj),
        "root_ca_sha256": root_cert["sha256"],
    }


def verify_against_trusted_apps_sources_json(
    root_cert: dict[str, object],
    sub_cert: dict[str, object],
    app_cert: dict[str, object],
    prof_cert: dict[str, object],
    profile_type: str,
    json_path: Path,
) -> dict[str, object]:
    """Mirror HarmonyOS TrustedSourceManager::IsTrustedSource lookup against trusted_apps_sources.json."""
    if not json_path.is_file():
        raise FileNotFoundError(f"Fail-Closed: trusted_apps_sources.json not found: {json_path}")
    obj = json.loads(json_path.read_text(encoding="utf-8"))
    arr = obj.get("trust-app-source") if isinstance(obj, dict) else None
    if not isinstance(arr, list) or not arr:
        raise ValueError(f"Fail-Closed: invalid trusted_apps_sources.json structure: {json_path}")
    prof_key = (
        "profile-debug-signing-certificate"
        if profile_type == "debug"
        else "profile-signing-certificate"
    )
    want = (
        str(root_cert["subject_dn"]),
        str(sub_cert["subject_dn"]),
        str(app_cert["subject_dn"]),
        str(prof_cert["subject_dn"]),
    )
    for item in arr:
        if not isinstance(item, dict):
            continue
        got = (
            item.get("root-ca"),
            item.get("issuer-ca"),
            item.get("app-signing-cert"),
            item.get(prof_key),
        )
        mcp = item.get("max-certs-path")
        if got == want and isinstance(mcp, int) and not isinstance(mcp, bool) and mcp >= 3:
            crit_raw = item.get("critialcal-cert-extension")
            if crit_raw is None:
                crit_raw = item.get("critical-cert-extension")
            crit_exts = (
                [str(x).lower() for x in crit_raw if isinstance(x, str)]
                if isinstance(crit_raw, list)
                else []
            )
            if "keyusage" in crit_exts:
                for role_name, cert_obj in (
                    ("root_ca", root_cert),
                    ("sub_ca", sub_cert),
                    ("app_signing", app_cert),
                    ("profile_signing", prof_cert),
                ):
                    if not (cert_obj.get("has_ku") and cert_obj.get("ku_critical")):
                        raise ValueError(
                            f"Fail-Closed: {role_name} certificate lacks critical KeyUsage required by "
                            f"{json_path} source {item.get('name', '')!r}"
                        )
            return {
                "verified": True,
                "matched_source_name": str(item.get("name", "")),
                "max_certs_path": mcp,
                "critical_extensions_checked": crit_exts,
                "trusted_sources_total": len(arr),
            }
    raise ValueError(
        f"Fail-Closed: signing certificate chain DNs do not match any trusted entry in {json_path} "
        f"(root={want[0]!r}, sub={want[1]!r}, app={want[2]!r}, profile={want[3]!r})"
    )


def resolve_external_key_paths(
    signing_key_dir: str | None,
    cert_prefix: str | None,
    *,
    root_ca_cert: str | None = None,
    sub_ca_cert: str | None = None,
    app_cert: str | None = None,
    app_key: str | None = None,
    profile_cert: str | None = None,
    profile_key: str | None = None,
) -> tuple[dict[str, Path], Path | None, str]:
    """Strictly resolve external device-trusted signing certs/keys with fail-closed checks."""
    eff_dir_str = signing_key_dir
    if eff_dir_str is None:
        for ek in ("OMNISU_SIGNING_KEY_DIR", "OMNISU_TRUSTED_CERT_DIR"):
            if ek in os.environ:
                val = os.environ.get(ek, "").strip()
                if not val:
                    raise ValueError(f"Fail-Closed: environment variable {ek} is set but empty")
                eff_dir_str = val
                break

    eff_prefix = cert_prefix
    if eff_prefix is None and "OMNISU_SIGNING_CERT_PREFIX" in os.environ:
        eff_prefix = os.environ.get("OMNISU_SIGNING_CERT_PREFIX", "").strip()

    explicit_map = {
        "root_ca_cert": root_ca_cert,
        "sub_ca_cert": sub_ca_cert,
        "app_cert": app_cert,
        "app_key": app_key,
        "profile_cert": profile_cert,
        "profile_key": profile_key,
    }
    for k, v in explicit_map.items():
        if v is not None and not v.strip():
            raise ValueError(f"Fail-Closed: explicit --{k.replace('_', '-')} must not be empty")

    resolved_dir: Path | None = None
    detected_prefix = ""
    base_map: dict[str, Path] = {}

    if eff_dir_str is not None:
        if not eff_dir_str.strip():
            raise ValueError("Fail-Closed: --signing-key-dir must not be empty")
        resolved_dir = Path(eff_dir_str.strip()).expanduser().resolve()
        if not resolved_dir.is_dir():
            raise FileNotFoundError(
                f"Fail-Closed: external signing key directory does not exist: {resolved_dir}"
            )
        if eff_prefix:
            detected_prefix = eff_prefix.rstrip("_")
            pfx = f"{detected_prefix}_"
        else:
            unprefixed_root = resolved_dir / "root_ca.cert.pem"
            prefixed_roots = sorted(
                p for p in resolved_dir.glob("*_root_ca.cert.pem") if p.is_file()
            )
            if unprefixed_root.is_file() and not prefixed_roots:
                pfx = ""
            elif len(prefixed_roots) == 1 and not unprefixed_root.is_file():
                detected_prefix = prefixed_roots[0].name[: -len("_root_ca.cert.pem")]
                pfx = f"{detected_prefix}_"
            elif not unprefixed_root.is_file() and not prefixed_roots:
                raise FileNotFoundError(
                    f"Fail-Closed: no root_ca.cert.pem or *_root_ca.cert.pem found in {resolved_dir}"
                )
            else:
                raise ValueError(
                    f"Fail-Closed: ambiguous multiple *_root_ca.cert.pem files in {resolved_dir}; "
                    "specify --cert-prefix explicitly"
                )
        base_map = {
            "root_ca_cert": resolved_dir / f"{pfx}root_ca.cert.pem",
            "sub_ca_cert": resolved_dir / f"{pfx}sub_ca.cert.pem",
            "app_cert": resolved_dir / f"{pfx}app_signing.cert.pem",
            "app_key": resolved_dir / f"{pfx}app_signing.key.pem",
            "profile_cert": resolved_dir / f"{pfx}profile_signing.cert.pem",
            "profile_key": resolved_dir / f"{pfx}profile_signing.key.pem",
        }

    final_paths: dict[str, Path] = {}
    for role in ("root_ca_cert", "sub_ca_cert", "app_cert", "app_key", "profile_cert", "profile_key"):
        ov = explicit_map[role]
        if ov is not None:
            p = Path(ov.strip()).expanduser().resolve()
        elif role in base_map:
            p = base_map[role]
        else:
            raise FileNotFoundError(
                f"Fail-Closed: device-trusted signing requires --signing-key-dir (or OMNISU_SIGNING_KEY_DIR) "
                f"or all 6 explicit cert/key paths (missing {role})"
            )
        if not p.is_file():
            raise FileNotFoundError(f"Fail-Closed: missing required external signing file ({role}): {p}")
        final_paths[role] = p

    return final_paths, resolved_dir, detected_prefix


def load_and_validate_external_chain(
    key_paths: dict[str, Path],
    profile_type: str,
    signing_time: str | None,
    *,
    trusted_root_ca_json: Path | None = None,
    trusted_apps_sources_json: Path | None = None,
) -> dict[str, object]:
    """Load and cryptographically validate external 3-level ECDSA P-256 chain & key pairs."""
    root_cert = load_x509_cert_pem(key_paths["root_ca_cert"])
    sub_cert = load_x509_cert_pem(key_paths["sub_ca_cert"])
    app_cert = load_x509_cert_pem(key_paths["app_cert"])
    prof_cert = load_x509_cert_pem(key_paths["profile_cert"])
    app_priv = load_ec_p256_private_key_pem(key_paths["app_key"])
    prof_priv = load_ec_p256_private_key_pem(key_paths["profile_key"])

    # 1. Root CA checks
    if not root_cert["is_ca"] or not root_cert["ku_key_cert_sign"]:
        raise ValueError("Fail-Closed: external root CA certificate lacks CA:TRUE or keyCertSign")
    if root_cert["issuer_der"] != root_cert["subject_der"]:
        raise ValueError("Fail-Closed: external root CA certificate is not self-issued")
    if root_cert["pathlen"] is not None and int(root_cert["pathlen"]) < 1:
        raise ValueError("Fail-Closed: external root CA pathLenConstraint < 1 cannot sign SubCA")
    if not ecdsa_p256_verify_der(
        bytes(root_cert["pubkey_uncomp"]), bytes(root_cert["tbs_der"]), bytes(root_cert["sig_der"])
    ):
        raise ValueError("Fail-Closed: external root CA self-signature verification failed")

    # 2. Sub CA checks
    if not sub_cert["is_ca"] or not sub_cert["ku_key_cert_sign"]:
        raise ValueError("Fail-Closed: external SubCA certificate lacks CA:TRUE or keyCertSign")
    if sub_cert["cert_der"] == root_cert["cert_der"] or sub_cert["subject_der"] == root_cert["subject_der"]:
        raise ValueError("Fail-Closed: external SubCA must be distinct from Root CA")
    if sub_cert["issuer_der"] != root_cert["subject_der"]:
        raise ValueError("Fail-Closed: external SubCA issuer DN does not match Root CA subject DN")
    if not ecdsa_p256_verify_der(
        bytes(root_cert["pubkey_uncomp"]), bytes(sub_cert["tbs_der"]), bytes(sub_cert["sig_der"])
    ):
        raise ValueError("Fail-Closed: external SubCA signature by Root CA verification failed")

    # 3. Leaf certificates (App + Profile) checks
    for role, leaf_c, leaf_priv in (
        ("app_signing", app_cert, app_priv),
        ("profile_signing", prof_cert, prof_priv),
    ):
        if leaf_c["is_ca"]:
            raise ValueError(f"Fail-Closed: {role} leaf certificate must have CA:FALSE")
        if not leaf_c["ku_digital_sig"]:
            raise ValueError(f"Fail-Closed: {role} leaf certificate lacks KeyUsage digitalSignature")
        if leaf_c["ku_key_cert_sign"]:
            raise ValueError(f"Fail-Closed: {role} leaf certificate must not assert KeyUsage keyCertSign")
        if leaf_c["subject_der"] == sub_cert["subject_der"] or leaf_c["subject_der"] == root_cert["subject_der"]:
            raise ValueError(f"Fail-Closed: {role} leaf subject DN must be distinct from CA DNs")
        if leaf_c["issuer_der"] != sub_cert["subject_der"]:
            raise ValueError(f"Fail-Closed: {role} leaf issuer DN does not match SubCA subject DN")
        if not ecdsa_p256_verify_der(
            bytes(sub_cert["pubkey_uncomp"]), bytes(leaf_c["tbs_der"]), bytes(leaf_c["sig_der"])
        ):
            raise ValueError(f"Fail-Closed: {role} leaf certificate signature by SubCA verification failed")
        if _ec_mul(leaf_priv) != leaf_c["pub_xy"]:
            raise ValueError(f"Fail-Closed: {role} private key does not match leaf certificate public key")

    # 4. Effective validity window across full chain
    eff_nb = max(
        int(root_cert["not_before_epoch"]),
        int(sub_cert["not_before_epoch"]),
        int(app_cert["not_before_epoch"]),
        int(prof_cert["not_before_epoch"]),
    )
    eff_na = min(
        int(root_cert["not_after_epoch"]),
        int(sub_cert["not_after_epoch"]),
        int(app_cert["not_after_epoch"]),
        int(prof_cert["not_after_epoch"]),
    )
    if eff_nb > eff_na:
        raise ValueError("Fail-Closed: external certificate chain has empty validity overlap")

    if signing_time is not None:
        st_ep = parse_der_time_epoch(signing_time)
        if st_ep < eff_nb or st_ep > eff_na:
            raise ValueError(
                f"Fail-Closed: --signing-time ({signing_time}) is outside external chain validity [{eff_nb}, {eff_na}]"
            )
        eff_signing_time = signing_time
    else:
        def_ep = parse_der_time_epoch(DEFAULT_SIGNING_TIME)
        if eff_nb <= def_ep <= eff_na:
            eff_signing_time = DEFAULT_SIGNING_TIME
        else:
            dt = datetime.fromtimestamp(eff_nb, tz=timezone.utc)
            eff_signing_time = (
                dt.strftime("%y%m%d%H%M%SZ") if 1950 <= dt.year < 2050 else dt.strftime("%Y%m%d%H%M%SZ")
            )

    trust_checks: dict[str, object] = {}
    if trusted_root_ca_json is not None:
        trust_checks["trusted_root_ca_json"] = verify_against_trusted_root_ca_json(
            root_cert, trusted_root_ca_json
        )
    if trusted_apps_sources_json is not None:
        trust_checks["trusted_apps_sources_json"] = verify_against_trusted_apps_sources_json(
            root_cert, sub_cert, app_cert, prof_cert, profile_type, trusted_apps_sources_json
        )

    return {
        "root": root_cert,
        "sub": sub_cert,
        "app": app_cert,
        "profile": prof_cert,
        "app_priv": app_priv,
        "profile_priv": prof_priv,
        "eff_nb": eff_nb,
        "eff_na": eff_na,
        "eff_signing_time": eff_signing_time,
        "trust_store_checks": trust_checks,
    }


def build_x509_name(org: str, cn: str) -> bytes:
    rdn_o = der_tlv(0x31, der_tlv(0x30, der_oid(OID_O) + der_tlv(0x0C, org.encode("utf-8"))))
    rdn_cn = der_tlv(0x31, der_tlv(0x30, der_oid(OID_CN) + der_tlv(0x0C, cn.encode("utf-8"))))
    return der_tlv(0x30, rdn_o + rdn_cn)


def build_x509_cert_v3(
    serial: int,
    issuer_dn: bytes,
    subject_dn: bytes,
    not_before: str,
    not_after: str,
    subj_priv: int,
    issuer_priv: int,
    is_ca: bool,
    pathlen: int | None,
    ku_byte: int,
    ku_unused: int,
    issuer_ski: bytes | None,
) -> tuple[bytes, bytes]:
    px, py = _ec_mul(subj_priv)
    pub_uncomp = b"\x04" + px.to_bytes(32, "big") + py.to_bytes(32, "big")
    ski = hashlib.sha256(pub_uncomp).digest()[:20]

    ver_tlv = der_tlv(0xA0, der_int(2))
    sig_alg = der_tlv(0x30, der_oid(OID_ECDSA_SHA256))
    validity = der_tlv(0x30, der_time(not_before) + der_time(not_after))
    spki = der_tlv(
        0x30,
        der_tlv(0x30, der_oid(OID_EC_PUBKEY) + der_oid(OID_P256))
        + der_bitstring(pub_uncomp, 0),
    )

    bc_inner = b""
    if is_ca:
        bc_inner += der_tlv(0x01, b"\xFF")
        if pathlen is not None:
            bc_inner += der_int(pathlen)
    ext_bc = der_tlv(
        0x30,
        der_oid(OID_EXT_BC) + der_tlv(0x01, b"\xFF") + der_tlv(0x04, der_tlv(0x30, bc_inner)),
    )
    ext_ku = der_tlv(
        0x30,
        der_oid(OID_EXT_KU)
        + der_tlv(0x01, b"\xFF")
        + der_tlv(0x04, der_bitstring(bytes([ku_byte]), ku_unused)),
    )
    ext_ski = der_tlv(
        0x30,
        der_oid(OID_EXT_SKI) + der_tlv(0x04, der_tlv(0x04, ski)),
    )
    exts = ext_bc + ext_ku + ext_ski
    if issuer_ski is not None:
        ext_aki = der_tlv(
            0x30,
            der_oid(OID_EXT_AKI) + der_tlv(0x04, der_tlv(0x30, der_tlv(0x80, issuer_ski))),
        )
        exts += ext_aki

    tbs = der_tlv(
        0x30,
        ver_tlv
        + der_int(serial)
        + sig_alg
        + issuer_dn
        + validity
        + subject_dn
        + spki
        + der_tlv(0xA3, der_tlv(0x30, exts)),
    )
    sig_der = ecdsa_p256_sign_der(issuer_priv, tbs)
    cert_der = der_tlv(0x30, tbs + sig_alg + der_bitstring(sig_der, 0))
    return cert_der, ski


def build_cms_signed_data(
    econtent: bytes,
    leaf_priv: int,
    leaf_serial: int,
    leaf_issuer_dn: bytes,
    certs_der: list[bytes],
    *,
    detached: bool = False,
    signing_time: str = DEFAULT_SIGNING_TIME,
    owner_id: str | None = None,
    leaf_serial_tlv: bytes | None = None,
) -> bytes:
    alg_sha256 = der_tlv(0x30, der_oid(OID_SHA256) + der_tlv(0x05, b""))
    alg_ecdsa_sha256 = der_tlv(0x30, der_oid(OID_ECDSA_SHA256))
    ec_digest = hashlib.sha256(econtent).digest()

    attr_ctype = der_tlv(0x30, der_oid(OID_ATTR_CTYPE) + der_tlv(0x31, der_oid(OID_ID_DATA)))
    attr_stime = der_tlv(0x30, der_oid(OID_ATTR_SIGNING_TIME) + der_tlv(0x31, der_time(signing_time)))
    attr_mdig = der_tlv(0x30, der_oid(OID_ATTR_MDIGEST) + der_tlv(0x31, der_tlv(0x04, ec_digest)))
    sa_list = [attr_ctype, attr_stime, attr_mdig]
    if owner_id:
        attr_owner = der_tlv(
            0x30,
            der_oid(OID_ATTR_OWNER_ID) + der_tlv(0x31, der_tlv(0x0C, owner_id.encode("utf-8"))),
        )
        sa_list.append(attr_owner)
    # X.690 s11.6 strict ascending DER octet order for SET OF signedAttrs
    sa_items = sorted(sa_list)
    sa_body = b"".join(sa_items)

    # RFC 5652 s5.4: signature computed over EXPLICIT SET OF (0x31) encoding
    sa_for_sig = der_tlv(0x31, sa_body)
    sig_der = ecdsa_p256_sign_der(leaf_priv, sa_for_sig)

    ser_encoded = leaf_serial_tlv if leaf_serial_tlv is not None else der_int(leaf_serial)
    sid = der_tlv(0x30, leaf_issuer_dn + ser_encoded)
    signer_info = der_tlv(
        0x30,
        der_int(1)
        + sid
        + alg_sha256
        + der_tlv(0xA0, sa_body)
        + alg_ecdsa_sha256
        + der_tlv(0x04, sig_der),
    )

    if detached:
        encap = der_tlv(0x30, der_oid(OID_ID_DATA))
    else:
        encap = der_tlv(
            0x30,
            der_oid(OID_ID_DATA) + der_tlv(0xA0, der_tlv(0x04, econtent)),
        )
    signed_data = der_tlv(
        0x30,
        der_int(1)
        + der_tlv(0x31, alg_sha256)
        + encap
        + der_tlv(0xA0, b"".join(certs_der))
        + der_tlv(0x31, signer_info),
    )
    return der_tlv(0x30, der_oid(OID_SIGNED_DATA) + der_tlv(0xA0, signed_data))


def generate_deterministic_icon_png(size: int = 192) -> bytes:
    rows = bytearray()
    c = size // 2
    r_outer = (size * 3) // 8
    r_inner = (size * 2) // 9
    for y in range(size):
        rows.append(0)
        for x in range(size):
            dx, dy = x - c, y - c
            d2 = dx * dx + dy * dy
            if d2 <= r_inner * r_inner:
                rows.extend((242, 245, 250, 255))
            elif d2 <= r_outer * r_outer:
                rows.extend((59, 130, 246, 255))
            else:
                rows.extend((10, 12, 16, 255))

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), 9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def build_resources_index_fallback(strings: dict[str, str]) -> bytes:
    """Minimal RestoolV2-structured fallback resources.index when external restool is unavailable."""
    ver_field = b"RestoolV2 6.1.0.003".ljust(128, b"\x00")
    entries_blob = bytearray()
    res_id = 0x01000001
    for key in sorted(strings.keys()):
        val = strings[key].encode("utf-8") + b"\x00"
        k_raw = key.encode("utf-8") + b"\x00"
        entries_blob += struct.pack("<IHH", res_id, len(k_raw), len(val)) + k_raw + val
        res_id += 1
    keys_chunk = b"KEYS" + struct.pack("<II", len(strings), len(entries_blob)) + bytes(entries_blob)
    idss_chunk = b"IDSS" + struct.pack("<I", len(strings))
    total_size = 128 + 12 + len(keys_chunk) + len(idss_chunk)
    header = ver_field + struct.pack("<III", total_size, 1, 128 + 12)
    return header + keys_chunk + idss_chunk


def _is_executable_file(p: Path) -> bool:
    return p.is_file() and os.access(p, os.X_OK)


def _search_ancestor_ohos_tool(start_dirs: list[Path], tool_name: str) -> Path | None:
    seen: set[Path] = set()
    for base in start_dirs:
        cur = base.resolve()
        for _ in range(5):
            if cur in seen:
                break
            seen.add(cur)
            for pattern in (
                f"ohos_tools/{tool_name}",
                f"tools/ohos_tools/{tool_name}",
                f"outputs/*/hotbind-*/build_tmp/ohos_tools/{tool_name}",
                f"outputs/*/*/build_tmp/ohos_tools/{tool_name}",
            ):
                for cand in sorted(cur.glob(pattern)):
                    if _is_executable_file(cand):
                        return cand.resolve()
            if cur.parent == cur:
                break
            cur = cur.parent
    return None


def resolve_es2abc(
    explicit_path: str | None,
    tools_dir: str | None,
    search_roots: list[Path],
) -> Path:
    """Strictly locate real es2abc binary. Fail-closed if missing or non-executable."""
    if explicit_path is not None:
        if explicit_path.strip() == "":
            raise ValueError("Fail-Closed: explicit --es2abc must not be empty")
        p = Path(explicit_path).expanduser().resolve()
        if not _is_executable_file(p):
            raise FileNotFoundError(
                f"Fail-Closed: explicit --es2abc is missing or not executable: {p}"
            )
        return p

    for env_key in ("OMNISU_ES2ABC", "ES2ABC"):
        if env_key in os.environ:
            val = os.environ.get(env_key, "").strip()
            if not val:
                raise ValueError(f"Fail-Closed: environment variable {env_key} is set but empty")
            p = Path(val).expanduser().resolve()
            if not _is_executable_file(p):
                raise FileNotFoundError(
                    f"Fail-Closed: {env_key} points to missing or non-executable es2abc: {p}"
                )
            return p

    if tools_dir is not None:
        if tools_dir.strip() == "":
            raise ValueError("Fail-Closed: explicit --tools-dir must not be empty")
        cand = Path(tools_dir.strip()).expanduser().resolve() / "es2abc"
        if not _is_executable_file(cand):
            raise FileNotFoundError(
                f"Fail-Closed: es2abc missing or not executable under explicit --tools-dir: {cand}"
            )
        return cand

    for td_env in ("OMNISU_OHOS_TOOLS_DIR", "OHOS_SDK_TOOLS_DIR"):
        if td_env in os.environ:
            val = os.environ.get(td_env, "").strip()
            if not val:
                raise ValueError(f"Fail-Closed: environment variable {td_env} is set but empty")
            cand = Path(val).expanduser().resolve() / "es2abc"
            if not _is_executable_file(cand):
                raise FileNotFoundError(
                    f"Fail-Closed: es2abc missing or not executable under {td_env}: {cand}"
                )
            return cand

    in_path = shutil.which("es2abc")
    if in_path:
        p = Path(in_path).resolve()
        if _is_executable_file(p):
            return p

    if os.environ.get("OMNISU_NO_AUTO_TOOL_SEARCH", "").strip() not in ("1", "true", "TRUE", "yes", "YES"):
        found = _search_ancestor_ohos_tool(search_roots, "es2abc")
        if found is not None:
            return found

    raise FileNotFoundError(
        "Fail-Closed: real OpenHarmony 'es2abc' compiler not found (refusing synthetic .abc stub). "
        "Provide --es2abc <path>, OMNISU_ES2ABC, ES2ABC, or OMNISU_OHOS_TOOLS_DIR."
    )


def resolve_optional_tool(
    tool_name: str,
    explicit_path: str | None,
    env_keys: tuple[str, ...],
    tools_dir: str | None,
    es2abc_path: Path,
    search_roots: list[Path],
    required: bool = False,
) -> Path | None:
    if explicit_path is not None:
        if explicit_path.strip() == "":
            raise ValueError(f"Fail-Closed: explicit --{tool_name.replace('_', '-')} must not be empty")
        p = Path(explicit_path).expanduser().resolve()
        if not _is_executable_file(p):
            raise FileNotFoundError(
                f"Fail-Closed: explicit --{tool_name.replace('_', '-')} is missing or not executable: {p}"
            )
        return p

    for ek in env_keys:
        if ek in os.environ:
            val = os.environ.get(ek, "").strip()
            if not val:
                raise ValueError(f"Fail-Closed: environment variable {ek} is set but empty")
            p = Path(val).expanduser().resolve()
            if not _is_executable_file(p):
                raise FileNotFoundError(
                    f"Fail-Closed: {ek} points to missing or non-executable {tool_name}: {p}"
                )
            return p

    candidates: list[Path] = [es2abc_path.parent / tool_name]
    for td_raw in (
        tools_dir,
        os.environ.get("OMNISU_OHOS_TOOLS_DIR", ""),
        os.environ.get("OHOS_SDK_TOOLS_DIR", ""),
    ):
        if td_raw and td_raw.strip():
            candidates.append(Path(td_raw.strip()).expanduser().resolve() / tool_name)

    for c in candidates:
        if _is_executable_file(c):
            return c.resolve()

    in_path = shutil.which(tool_name)
    if in_path:
        p = Path(in_path).resolve()
        if _is_executable_file(p):
            return p

    if os.environ.get("OMNISU_NO_AUTO_TOOL_SEARCH", "").strip() not in ("1", "true", "TRUE", "yes", "YES"):
        found = _search_ancestor_ohos_tool(search_roots, tool_name)
        if found is not None:
            return found

    if required:
        raise FileNotFoundError(
            f"Fail-Closed: required OpenHarmony tool '{tool_name}' not found."
        )
    return None


def _det_tool_env(tool_dirs: list[Path], tmp_dir: Path) -> dict[str, str]:
    tmp_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["TZ"] = "UTC"
    env["TMPDIR"] = str(tmp_dir)
    env["SOURCE_DATE_EPOCH"] = "1764979200"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    ld_parts = [str(d) for d in tool_dirs if d.is_dir()]
    prev_ld = env.get("LD_LIBRARY_PATH", "")
    if prev_ld:
        ld_parts.append(prev_ld)
    if ld_parts:
        env["LD_LIBRARY_PATH"] = ":".join(dict.fromkeys(ld_parts))
    return env


def _collect_ets_sources(ets_root: Path) -> list[Path]:
    if not ets_root.is_dir():
        raise FileNotFoundError(f"Missing ArkTS source directory: {ets_root}")
    raw_files = [
        p for p in ets_root.rglob("*")
        if p.is_file()
        and p.suffix in (".ets", ".ts")
        and not p.name.endswith(".d.ts")
        and not p.name.endswith(".d.ets")
    ]
    if not raw_files:
        raise RuntimeError(f"No .ets/.ts source files found under {ets_root}")

    layer_order = {"model": 0, "security": 1, "entryability": 2, "extension": 3, "pages": 4}

    def sort_key(p: Path) -> tuple[int, str]:
        rel = p.relative_to(ets_root)
        top = rel.parts[0] if rel.parts else ""
        return (layer_order.get(top, 50), rel.as_posix())

    return sorted(raw_files, key=sort_key)


def validate_real_panda_abc(abc_bytes: bytes, min_modules: int) -> dict[str, object]:
    if len(abc_bytes) < MIN_REAL_ABC_BYTES:
        raise RuntimeError(
            f"Compiled ets/modules.abc too small ({len(abc_bytes)} B < {MIN_REAL_ABC_BYTES} B); "
            "rejecting stub/corrupt bytecode."
        )
    if abc_bytes[:8] != b"PANDA\x00\x00\x00":
        raise RuntimeError("ets/modules.abc has invalid PANDA magic")
    stored_adler = struct.unpack_from("<I", abc_bytes, 8)[0]
    abc_ver = list(abc_bytes[12:16])
    file_size = struct.unpack_from("<I", abc_bytes, 16)[0]
    num_classes = struct.unpack_from("<I", abc_bytes, 28)[0]
    calc_adler = zlib.adler32(abc_bytes[12:]) & 0xFFFFFFFF
    if stored_adler != calc_adler:
        raise RuntimeError(f"ets/modules.abc Adler-32 mismatch ({stored_adler:#x} != {calc_adler:#x})")
    if file_size != len(abc_bytes):
        raise RuntimeError(f"ets/modules.abc header file_size ({file_size}) != actual ({len(abc_bytes)})")
    if abc_ver[0] < 12 or abc_ver[0] > 64:
        raise RuntimeError(f"ets/modules.abc unexpected Panda bytecode version {abc_ver}")
    if num_classes < min_modules:
        raise RuntimeError(
            f"ets/modules.abc num_classes ({num_classes}) < compiled modules ({min_modules})"
        )
    if re.search(rb"/home/[A-Za-z0-9._-]+/", abc_bytes):
        raise RuntimeError("ets/modules.abc leaked absolute host path")
    missing_raw = [m.decode("ascii") for m in REQUIRED_RAW_ABC_BYTE_MARKERS if m not in abc_bytes]
    if missing_raw:
        raise RuntimeError(
            f"Compiled ets/modules.abc missing core ArkTS UI/auth symbols (stub rejected): {missing_raw}"
        )
    return {
        "bytes": len(abc_bytes),
        "sha256": hashlib.sha256(abc_bytes).hexdigest(),
        "version": abc_ver,
        "adler32": f"0x{stored_adler:08x}",
        "num_classes": num_classes,
    }


def compile_arkts_modules_abc(
    manager_app_dir: Path,
    bundle_name: str,
    module_name: str,
    es2abc_path: Path,
    target_api_version: int,
    work_dir: Path,
) -> tuple[bytes, list[str], dict[str, object]]:
    """Compile all real ArkTS/TS files under manager-app/entry/src/main/ets/ with real es2abc."""
    ets_root = manager_app_dir / "entry/src/main/ets"
    src_files = _collect_ets_sources(ets_root)

    stage_root = work_dir / "ets_stage_src"
    if stage_root.exists():
        shutil.rmtree(stage_root)
    stage_root.mkdir(parents=True, exist_ok=True)

    finfo_lines: list[str] = []
    compiled_rels: list[str] = []
    seen_records: dict[str, str] = {}
    for src_p in src_files:
        rel = src_p.relative_to(ets_root)
        rel_posix = rel.as_posix()
        rec_stem = rel.with_suffix("").as_posix()
        rec_name = f"{bundle_name}/{module_name}/ets/{rec_stem}"
        if rec_name in seen_records:
            raise RuntimeError(
                f"Duplicate ArkTS/TS module record stem collision: {seen_records[rec_name]} vs {rel_posix}"
            )
        seen_records[rec_name] = rel_posix
        compiled_rels.append(rel_posix)

        # Stage under relative ets/... with .ts suffix so es2abc enables strict TS parser
        staged_rel = Path("ets") / rel.with_suffix(".ts")
        staged_p = stage_root / staged_rel
        staged_p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_p, staged_p)

        finfo_lines.append(
            f"{staged_rel.as_posix()};{rec_name};module;{bundle_name}/{module_name};{module_name};ts\n"
        )

    finfo_path = work_dir / "filesInfo.txt"
    finfo_path.write_text("".join(finfo_lines), encoding="utf-8")
    out_abc = work_dir / "modules.abc"

    cmd = [
        str(es2abc_path),
        "--module",
        "--merge-abc",
        "--target-api-version",
        str(target_api_version),
        "--output",
        str(out_abc),
        f"@{finfo_path}",
    ]
    env = _det_tool_env([es2abc_path.parent], work_dir / "es2abc_tmp")
    proc = subprocess.run(
        cmd,
        cwd=str(stage_root),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if proc.returncode != 0 or not out_abc.is_file():
        raise RuntimeError(
            f"es2abc compilation failed (rc={proc.returncode}): {' '.join(cmd)}\n{proc.stdout}"
        )

    abc_bytes = out_abc.read_bytes()
    abc_meta = validate_real_panda_abc(abc_bytes, len(src_files))
    return abc_bytes, compiled_rels, abc_meta


def _normalize_hex(h: str) -> str:
    return hex(int(h, 16))


def _resolve_module_req(importer_rec: str, req: str, all_records: set[str]) -> str | None:
    req = req.strip()
    if req.startswith(("@ohos:", "@system:", "@hms:", "@app:", "@arkui-x:", "@native:")):
        return None
    if req.startswith("./") or req.startswith("../"):
        clean = req
        for ext in (".ets", ".ts", ".js", ".d.ts", ".d.ets"):
            if clean.endswith(ext):
                clean = clean[: -len(ext)]
                break
        parts = importer_rec.split(".")
        base_dir = "/" + "/".join(parts[:-1])
        norm = posixpath.normpath(base_dir + "/" + clean)
        return norm.lstrip("/").replace("/", ".")
    if req in all_records:
        return req
    slash_to_dot = req.lstrip("/").replace("/", ".")
    if slash_to_dot in all_records:
        return slash_to_dot
    return req


def verify_abc_with_ark_disasm(
    abc_bytes: bytes,
    ark_disasm_path: Path,
    hap_so_entries: set[str],
    expected_module_count: int,
    work_dir: Path,
) -> dict[str, object]:
    """Disassemble real modules.abc via ark_disasm and verify import/export closure + UI symbols."""
    d_dir = work_dir / "disasm_check"
    d_dir.mkdir(parents=True, exist_ok=True)
    abc_p = d_dir / "modules.abc"
    pa_p = d_dir / "modules.pa"
    abc_p.write_bytes(abc_bytes)

    env = _det_tool_env([ark_disasm_path.parent], d_dir / "tmp")
    proc = subprocess.run(
        [str(ark_disasm_path), str(abc_p), str(pa_p)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if proc.returncode != 0 or not pa_p.is_file():
        raise RuntimeError(f"ark_disasm failed (rc={proc.returncode}): {proc.stdout}")

    pa_text = pa_p.read_text(encoding="utf-8", errors="ignore")
    missing_markers = [mk for mk in REQUIRED_UI_DISASM_MARKERS if mk not in pa_text]
    if missing_markers:
        raise RuntimeError(f"Compiled modules.abc missing required UI/auth markers: {missing_markers}")

    literals: dict[str, dict[str, list[dict[str, str]]]] = {}
    records: dict[str, str] = {}
    section = ""
    cur_lit: str | None = None
    cur_rec: str | None = None

    for raw_line in pa_text.splitlines():
        st = raw_line.strip()
        if st == "# LITERALS":
            section = "LITERALS"
            continue
        if st == "# RECORDS":
            section = "RECORDS"
            cur_lit = None
            continue
        if st.startswith("# ") and section in ("LITERALS", "RECORDS"):
            section = ""
            cur_lit = None
            cur_rec = None
            continue

        if section == "LITERALS":
            mh = LIT_HDR_RE.match(st)
            if mh:
                cur_lit = _normalize_hex(mh.group(1))
                literals[cur_lit] = {
                    "local_exports": [],
                    "indirect_exports": [],
                    "star_exports": [],
                    "regular_imports": [],
                    "namespace_imports": [],
                }
                continue
            if cur_lit is not None:
                if st == "]}":
                    cur_lit = None
                    continue
                if "ModuleTag:" in st:
                    m = REG_IMP_RE.search(st)
                    if m:
                        literals[cur_lit]["regular_imports"].append({
                            "import_name": m.group(2).strip(),
                            "module_request": m.group(3).strip(),
                        })
                        continue
                    m = NS_IMP_RE.search(st)
                    if m:
                        literals[cur_lit]["namespace_imports"].append({
                            "module_request": m.group(2).strip(),
                        })
                        continue
                    m = LOCAL_EXP_RE.search(st)
                    if m:
                        literals[cur_lit]["local_exports"].append({
                            "export_name": m.group(2).strip(),
                        })
                        continue
                    m = INDIRECT_EXP_RE.search(st)
                    if m:
                        literals[cur_lit]["indirect_exports"].append({
                            "export_name": m.group(1).strip(),
                            "import_name": m.group(2).strip(),
                            "module_request": m.group(3).strip(),
                        })
                        continue
                    m = STAR_EXP_RE.search(st)
                    if m:
                        literals[cur_lit]["star_exports"].append({
                            "module_request": m.group(1).strip(),
                        })
        elif section == "RECORDS":
            mr = RECORD_HDR_RE.match(st)
            if mr:
                cur_rec = mr.group(1)
                continue
            if cur_rec is not None:
                if st == "}":
                    cur_rec = None
                    continue
                mi = MOD_IDX_RE.search(st)
                if mi:
                    records[cur_rec] = _normalize_hex(mi.group(1))

    if len(records) < expected_module_count:
        raise RuntimeError(
            f"ark_disasm found only {len(records)} module records, expected >= {expected_module_count}"
        )

    all_recs = set(records.keys())
    mod_info = {rec: literals[idx] for rec, idx in records.items() if idx in literals}

    def collect_exports(mod: str, visiting: set[str] | None = None) -> set[str]:
        if visiting is None:
            visiting = set()
        if mod in visiting or mod not in mod_info:
            return set()
        visiting.add(mod)
        lit = mod_info[mod]
        exps = {e["export_name"] for e in lit["local_exports"]}
        for ie in lit["indirect_exports"]:
            exps.add(ie["export_name"])
        for se in lit["star_exports"]:
            tgt = _resolve_module_req(mod, se["module_request"], all_recs)
            if tgt and tgt in mod_info:
                exps |= collect_exports(tgt, visiting)
        visiting.remove(mod)
        return exps

    exp_cache = {r: collect_exports(r) for r in mod_info}
    checked_internal = 0
    checked_napi = 0
    missing_imports: list[str] = []
    missing_napi: list[str] = []

    for rec, lit in sorted(mod_info.items()):
        for imp in lit["regular_imports"]:
            req = imp["module_request"]
            m_app = APP_NAPI_RE.match(req)
            if m_app:
                checked_napi += 1
                exp_so = f"libs/arm64-v8a/lib{m_app.group(3)}.so"
                if exp_so not in hap_so_entries:
                    missing_napi.append(f"{rec}->{exp_so}")
                continue
            tgt = _resolve_module_req(rec, req, all_recs)
            if tgt is None:
                continue
            checked_internal += 1
            if tgt not in mod_info or imp["import_name"] not in exp_cache[tgt]:
                missing_imports.append(f"{rec}:{imp['import_name']}@{req}->{tgt}")

        for ns in lit["namespace_imports"]:
            tgt = _resolve_module_req(rec, ns["module_request"], all_recs)
            if tgt is not None:
                checked_internal += 1
                if tgt not in mod_info:
                    missing_imports.append(f"{rec}:*@{ns['module_request']}->{tgt}")

    if missing_imports or missing_napi:
        raise RuntimeError(
            f"Panda .abc closure gate failed: missing_imports={missing_imports} missing_napi={missing_napi}"
        )

    return {
        "verified": True,
        "module_records": sorted(mod_info.keys()),
        "module_count": len(mod_info),
        "checked_internal_imports": checked_internal,
        "checked_napi_imports": checked_napi,
        "missing_import_count": 0,
        "missing_napi_lib_count": 0,
        "required_markers_matched": len(REQUIRED_UI_DISASM_MARKERS),
    }


def make_alignment_extra(cur_pos: int, fname_bytes: bytes, align: int) -> bytes:
    """Build standard Android/HarmonyOS 0xD935 TLV alignment extra field (6-byte header + zero pad)."""
    hdr_len = 30 + len(fname_bytes)
    pad = (align - ((cur_pos + hdr_len) % align)) % align
    if pad == 0:
        return b""
    while pad < 6:
        pad += align
    return struct.pack("<HHH", 0xD935, pad - 4, align) + (b"\x00" * (pad - 6))


def _compile_resources_with_restool(
    manager_app_dir: Path,
    merged_module: dict,
    bundle_name: str,
    icon_png: bytes,
    restool_path: Path,
    work_dir: Path,
) -> tuple[bytes, bytes, dict[str, bytes]]:
    """Compile resources.index, resources/, and ID-resolved module.json using OpenHarmony restool."""
    res_work = work_dir / "restool_work"
    if res_work.exists():
        shutil.rmtree(res_work)
    proj_copy = res_work / "proj"
    res_out = res_work / "out"
    shutil.copytree(manager_app_dir, proj_copy)
    res_out.mkdir(parents=True, exist_ok=True)

    # AppScope owns app_icon.png (and app_name); entry/src/main owns startIcon.png & module strings
    for icon_rel in (
        "AppScope/resources/base/media/app_icon.png",
        "entry/src/main/resources/base/media/startIcon.png",
    ):
        ip = proj_copy / icon_rel
        ip.parent.mkdir(parents=True, exist_ok=True)
        ip.write_bytes(icon_png)

    merged_in = res_work / "module.json"
    merged_in.write_text(
        json.dumps(merged_module, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    cmd = [
        str(restool_path),
        "-i", str(proj_copy / "AppScope"),
        "-i", str(proj_copy / "entry/src/main"),
        "-j", str(merged_in),
        "-p", bundle_name,
        "-o", str(res_out),
        "-r", str(res_out / "ResourceTable.txt"),
        "-f",
        "--ids", str(res_out),
    ]
    env = _det_tool_env([restool_path.parent], res_work / "tmp")
    proc = subprocess.run(
        cmd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"restool compilation failed (rc={proc.returncode}): {proc.stdout}")

    compiled_mod_p = res_out / "module.json"
    res_idx_p = res_out / "resources.index"
    if not compiled_mod_p.is_file() or not res_idx_p.is_file():
        raise RuntimeError("restool did not produce module.json and resources.index")

    compiled_mod_obj = json.loads(compiled_mod_p.read_text(encoding="utf-8"))
    for req_app_id in ("iconId", "labelId"):
        if req_app_id not in compiled_mod_obj.get("app", {}):
            raise RuntimeError(f"restool output module.json missing app.{req_app_id}")

    module_json_bytes = (
        json.dumps(compiled_mod_obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    res_index_bytes = res_idx_p.read_bytes()

    res_files: dict[str, bytes] = {}
    res_tree = res_out / "resources"
    if res_tree.is_dir():
        for fp in sorted(res_tree.rglob("*")):
            if fp.is_file():
                rel = "resources/" + fp.relative_to(res_tree).as_posix()
                res_files[rel] = fp.read_bytes()

    return module_json_bytes, res_index_bytes, res_files


REQUIRED_OHOS_NAPI_SYMS = (
    "napi_module_register",
    "napi_create_string_utf8",
    "napi_create_int32",
    "napi_create_function",
    "napi_set_named_property",
    "napi_get_cb_info",
    "napi_get_value_uint32",
    "napi_get_value_int64",
    "napi_get_value_bool",
    "napi_get_value_string_utf8",
)


def _read_cstr(blob: bytes, off: int, label: str) -> str:
    if off < 0 or off >= len(blob):
        raise ValueError(f"Fail-Closed: {label} string offset out of bounds: {off}")
    end = blob.find(b"\x00", off)
    if end < 0:
        raise ValueError(f"Fail-Closed: unterminated string in {label} at {off}")
    return blob[off:end].decode("utf-8", errors="strict")


FORBIDDEN_OHOS_NAPI_UNDEF_SYMS = frozenset({
    "dlsym",
    "dlvsym",
    "abort",
    "__assert_fail",
    "__assert_rtn",
    "chmod",
    "fchmod",
    "fchmodat",
    "fchmodat2",
    "__emutls_get_address",
})


def _has_aarch64_bti_pac_property(note_blob: bytes) -> bool:
    """Return True iff an ELF64 GNU property note declares both AArch64 BTI and PAC."""
    off = 0
    nlen = len(note_blob)
    while off + 12 <= nlen:
        namesz, descsz, ntype = struct.unpack_from("<III", note_blob, off)
        name_start = off + 12
        name_end = name_start + namesz
        desc_start = (name_end + 7) & ~7
        desc_end = desc_start + descsz
        if desc_end > nlen:
            break
        if ntype == 5 and note_blob[name_start:name_end] == b"GNU\x00":
            poff = desc_start
            while poff + 8 <= desc_end:
                pr_type, pr_datasz = struct.unpack_from("<II", note_blob, poff)
                pdata_start = poff + 8
                pdata_end = pdata_start + pr_datasz
                if pdata_end > desc_end:
                    break
                if pr_type == 0xC0000000 and pr_datasz >= 4:
                    feats = struct.unpack_from("<I", note_blob, pdata_start)[0]
                    if (feats & 0x3) == 0x3:
                        return True
                poff = (pdata_end + 7) & ~7
        off = (desc_end + 7) & ~7
    return False


def validate_ohos_napi_so(
    data: bytes,
    label: str = "libs/arm64-v8a/libomnisu_mgr_napi.so",
    *,
    expected_soname: str = "libomnisu_mgr_napi.so",
) -> dict[str, object]:
    """Fail-closed pure-Python ELF64 AArch64 check ensuring direct libace_napi.z.so linkage."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError(f"Fail-Closed: {label} is not a valid ELF binary")
    if data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise ValueError(f"Fail-Closed: {label} must be ELF64 little-endian v1")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_type != 3:
        raise ValueError(f"Fail-Closed: {label} must be ET_DYN shared object (got e_type={e_type})")
    if e_machine != 183:
        raise ValueError(f"Fail-Closed: {label} must be EM_AARCH64 (got e_machine={e_machine})")
    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 54)
    if e_phentsize < 56 or e_phnum == 0 or e_phoff + e_phentsize * e_phnum > len(data):
        raise ValueError(f"Fail-Closed: {label} has truncated program header table")
    if e_shentsize < 64 or e_shnum == 0 or e_shoff + e_shentsize * e_shnum > len(data):
        raise ValueError(f"Fail-Closed: {label} has missing/truncated section header table")

    has_relro = False
    has_gnu_stack = False
    has_bti_pac = False
    pt_dynamic: tuple[int, int] | None = None
    for i in range(e_phnum):
        pbase = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, pbase)
        p_offset = struct.unpack_from("<Q", data, pbase + 8)[0]
        p_filesz = struct.unpack_from("<Q", data, pbase + 32)[0]
        if p_type == 1 and (p_flags & 3) == 3:
            raise ValueError(f"Fail-Closed: {label} contains W+X PT_LOAD segment (p_flags={p_flags:#x})")
        if p_type == 2:
            if p_offset + p_filesz > len(data):
                raise ValueError(f"Fail-Closed: {label} PT_DYNAMIC out of bounds")
            pt_dynamic = (p_offset, p_filesz)
        if p_type == 0x6474E551:
            if (p_flags & 1) != 0:
                raise ValueError(f"Fail-Closed: {label} has executable PT_GNU_STACK")
            has_gnu_stack = True
        if p_type == 0x6474E552:
            has_relro = True
        if p_type == 0x6474E553:
            if p_offset + p_filesz > len(data):
                raise ValueError(f"Fail-Closed: {label} PT_GNU_PROPERTY out of bounds")
            if _has_aarch64_bti_pac_property(data[p_offset : p_offset + p_filesz]):
                has_bti_pac = True
    if not has_relro:
        raise ValueError(f"Fail-Closed: {label} is missing PT_GNU_RELRO")
    if not has_gnu_stack:
        raise ValueError(f"Fail-Closed: {label} is missing non-executable PT_GNU_STACK")
    if not has_bti_pac:
        raise ValueError(f"Fail-Closed: {label} is missing AArch64 BTI+PAC GNU_PROPERTY note")
    if pt_dynamic is None:
        raise ValueError(f"Fail-Closed: {label} is missing PT_DYNAMIC segment")

    shdrs: list[tuple[int, int, int, int, int]] = []
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_type = struct.unpack_from("<I", data, base + 4)[0]
        sh_offset, sh_size = struct.unpack_from("<QQ", data, base + 24)
        sh_link = struct.unpack_from("<I", data, base + 40)[0]
        sh_entsize = struct.unpack_from("<Q", data, base + 56)[0]
        if sh_type != 8 and sh_offset + sh_size > len(data):
            raise ValueError(f"Fail-Closed: {label} section {i} out of bounds")
        shdrs.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))

    dyn_sec = next((s for s in shdrs if s[0] == 6), None)
    dynsym_sec = next((s for s in shdrs if s[0] == 11), None)
    versym_sec = next((s for s in shdrs if s[0] == 0x6FFFFFFF), None)
    verneed_sec = next((s for s in shdrs if s[0] == 0x6FFFFFFE), None)
    if dyn_sec is None or dynsym_sec is None:
        raise ValueError(f"Fail-Closed: {label} missing SHT_DYNAMIC or SHT_DYNSYM")

    _, dyn_off, dyn_sz, dyn_link, dyn_ent = dyn_sec
    if (dyn_off, dyn_sz) != pt_dynamic:
        raise ValueError(
            f"Fail-Closed: {label} PT_DYNAMIC {pt_dynamic} does not match SHT_DYNAMIC {(dyn_off, dyn_sz)}"
        )
    if dyn_ent != 16 or dyn_sz < 16 or (dyn_sz % 16) != 0:
        raise ValueError(f"Fail-Closed: {label} invalid SHT_DYNAMIC entry/section size ({dyn_ent}/{dyn_sz})")
    if dyn_link >= len(shdrs) or shdrs[dyn_link][0] != 3:
        raise ValueError(f"Fail-Closed: {label} invalid .dynamic string table link")
    dynstr = data[shdrs[dyn_link][1] : shdrs[dyn_link][1] + shdrs[dyn_link][2]]
    dt_needed: list[str] = []
    dt_soname: str | None = None
    has_dt_verneed = False
    has_bind_now = False
    has_init_array = False
    init_arraysz = 0
    for off in range(dyn_off, dyn_off + dyn_sz, 16):
        d_tag, d_val = struct.unpack_from("<qQ", data, off)
        if d_tag == 0:
            break
        if d_tag == 1:
            dt_needed.append(_read_cstr(dynstr, int(d_val), f"{label}:DT_NEEDED"))
        elif d_tag == 14:
            dt_soname = _read_cstr(dynstr, int(d_val), f"{label}:DT_SONAME")
        elif d_tag in (15, 29):
            raise ValueError(f"Fail-Closed: {label} contains forbidden DT_RPATH/DT_RUNPATH (tag={d_tag})")
        elif d_tag == 22 or (d_tag == 30 and (d_val & 0x4) != 0):
            raise ValueError(f"Fail-Closed: {label} contains forbidden TEXTREL")
        elif d_tag == 24 or (d_tag == 30 and (d_val & 0x8) != 0) or (d_tag == 0x6FFFFFFB and (d_val & 0x1) != 0):
            has_bind_now = True
        elif d_tag == 25:
            has_init_array = True
        elif d_tag == 27:
            init_arraysz = int(d_val)
        elif d_tag == 0x6FFFFFFE:
            has_dt_verneed = True

    if not has_bind_now:
        raise ValueError(f"Fail-Closed: {label} is missing BIND_NOW")
    if not has_init_array or init_arraysz < 8 or (init_arraysz % 8) != 0:
        raise ValueError(f"Fail-Closed: {label} is missing valid DT_INIT_ARRAY constructor entry")
    if dt_soname != expected_soname:
        raise ValueError(f"Fail-Closed: {label} unexpected DT_SONAME={dt_soname!r} (expected {expected_soname!r})")
    if len(dt_needed) != 2 or set(dt_needed) != {"libace_napi.z.so", "libc.so"}:
        raise ValueError(
            f"Fail-Closed: {label} DT_NEEDED={dt_needed} must be exactly {{libace_napi.z.so, libc.so}} "
            "(missing libace_napi.z.so breaks N-API module registration inside isolated app namespaces)"
        )

    _, sym_off, sym_sz, sym_link, sym_ent = dynsym_sec
    if sym_ent != 24 or sym_sz < 24 or (sym_sz % 24) != 0:
        raise ValueError(f"Fail-Closed: {label} invalid SHT_DYNSYM entry/section size ({sym_ent}/{sym_sz})")
    if sym_link >= len(shdrs) or shdrs[sym_link][0] != 3:
        raise ValueError(f"Fail-Closed: {label} invalid .dynsym string table link")
    symstr = data[shdrs[sym_link][1] : shdrs[sym_link][1] + shdrs[sym_link][2]]
    sym_cnt = sym_sz // 24
    if (verneed_sec is not None or has_dt_verneed) and versym_sec is None:
        raise ValueError(f"Fail-Closed: {label} has GNU verneed without SHT_GNU_versym")
    versym_data = b""
    if versym_sec is not None:
        _, vo, vsz, _, _ = versym_sec
        if vsz < sym_cnt * 2:
            raise ValueError(
                f"Fail-Closed: {label} truncated SHT_GNU_versym ({vsz} < {sym_cnt * 2})"
            )
        versym_data = data[vo : vo + sym_cnt * 2]

    undef_syms: set[str] = set()
    napi_undef_meta: dict[str, tuple[int, int]] = {}
    versioned_napi: list[str] = []
    for idx in range(sym_cnt):
        st_name, st_info, _, st_shndx = struct.unpack_from("<IBBH", data, sym_off + idx * 24)
        if st_shndx == 0 and st_name != 0:
            sname = _read_cstr(symstr, st_name, f"{label}:dynsym")
            undef_syms.add(sname)
            if sname in REQUIRED_OHOS_NAPI_SYMS:
                napi_undef_meta[sname] = (st_info >> 4, st_info & 0xF)
                if versym_data:
                    ver_idx = struct.unpack_from("<H", versym_data, idx * 2)[0] & 0x7FFF
                    if ver_idx > 1:
                        versioned_napi.append(f"{sname}@ver{ver_idx}")

    bad_undef = sorted(undef_syms & FORBIDDEN_OHOS_NAPI_UNDEF_SYMS)
    if bad_undef:
        raise ValueError(
            f"Fail-Closed: {label} has forbidden UND symbols {bad_undef} "
            "(must use direct libace_napi.z.so PLT linkage without dlsym/dlvsym/abort/emutls)"
        )
    missing_napi = [s for s in REQUIRED_OHOS_NAPI_SYMS if s not in napi_undef_meta]
    if missing_napi:
        raise ValueError(f"Fail-Closed: {label} missing required direct N-API UND symbols: {missing_napi}")
    bad_napi_info = [
        f"{s}(bind={b},type={t})"
        for s in REQUIRED_OHOS_NAPI_SYMS
        for b, t in (napi_undef_meta[s],)
        if b != 1 or t != 2
    ]
    if bad_napi_info:
        raise ValueError(
            f"Fail-Closed: {label} required N-API UND symbols must be STB_GLOBAL+STT_FUNC: {bad_napi_info}"
        )
    if versioned_napi:
        raise ValueError(f"Fail-Closed: {label} has versioned N-API UND symbols: {versioned_napi}")
    if b"/home/" in data:
        raise ValueError(f"Fail-Closed: {label} leaks host /home/ path")

    return {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "soname": dt_soname,
        "dt_needed": dt_needed,
        "napi_direct_link": True,
        "napi_sym_count": len(REQUIRED_OHOS_NAPI_SYMS),
        "init_arraysz": init_arraysz,
        "bti_pac": True,
        "full_relro": True,
        "bind_now": True,
    }


def build_deterministic_unsigned_hap(
    manager_app_dir: Path,
    napi_so_path: Path,
    out_unsigned: Path,
    es2abc_path: Path,
    restool_path: Path | None,
    ark_disasm_path: Path | None,
    target_api_version: int,
    work_dir: Path,
) -> tuple[dict[str, int], dict[str, object]]:
    app_j = json.loads((manager_app_dir / "AppScope/app.json5").read_text(encoding="utf-8"))
    mod_j = json.loads((manager_app_dir / "entry/src/main/module.json5").read_text(encoding="utf-8"))
    app_str_p = manager_app_dir / "AppScope/resources/base/element/string.json"
    app_str_j = json.loads(app_str_p.read_text(encoding="utf-8")) if app_str_p.is_file() else {"string": []}
    str_j = json.loads(
        (manager_app_dir / "entry/src/main/resources/base/element/string.json").read_text(encoding="utf-8")
    )
    col_j = json.loads(
        (manager_app_dir / "entry/src/main/resources/base/element/color.json").read_text(encoding="utf-8")
    )
    pages_raw = (manager_app_dir / "entry/src/main/resources/base/profile/main_pages.json").read_bytes()
    pack_info_raw = (manager_app_dir / "pack.info").read_bytes()

    bundle_name = app_j["app"]["bundleName"]
    module_name = mod_j["module"]["name"]
    merged_module = {
        "app": {
            **app_j["app"],
            "bundleType": app_j["app"].get("bundleType", "app"),
            "apiReleaseType": app_j["app"].get("apiReleaseType", "Release"),
            "compileSdkVersion": "7.0.0.115",
            "compileSdkType": "HarmonyOS",
            "minAPIVersion": app_j["app"].get("minAPIVersion", 12),
            "targetAPIVersion": app_j["app"].get("targetAPIVersion", 26),
        },
        "module": {
            **mod_j["module"],
            "packageName": mod_j["module"].get("packageName", module_name),
            "compileMode": mod_j["module"].get("compileMode", "esmodule"),
            "virtualMachine": mod_j["module"].get("virtualMachine", "ark12.0.2.0"),
        },
    }

    icon_png = generate_deterministic_icon_png(192)
    abc_bytes, compiled_ets_rels, abc_meta = compile_arkts_modules_abc(
        manager_app_dir,
        bundle_name,
        module_name,
        es2abc_path,
        target_api_version,
        work_dir,
    )
    napi_so_bytes = napi_so_path.read_bytes()
    napi_so_meta = validate_ohos_napi_so(napi_so_bytes, "libs/arm64-v8a/libomnisu_mgr_napi.so")

    if restool_path is not None:
        module_json_bytes, res_index_bytes, res_files = _compile_resources_with_restool(
            manager_app_dir,
            merged_module,
            bundle_name,
            icon_png,
            restool_path,
            work_dir,
        )
        res_compiler = "restool"
    else:
        module_json_bytes = (
            json.dumps(merged_module, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        ).encode("utf-8")
        str_map = {item["name"]: item["value"] for item in app_str_j.get("string", [])}
        for item in str_j.get("string", []):
            str_map[item["name"]] = item["value"]
        for item in col_j["color"]:
            str_map[f"color:{item['name']}"] = item["value"]
        res_index_bytes = build_resources_index_fallback(str_map)
        res_files = {
            "resources/base/media/app_icon.png": icon_png,
            "resources/base/media/startIcon.png": icon_png,
            "resources/base/profile/main_pages.json": pages_raw,
        }
        res_compiler = "fallback_minimal"

    # Ensure required media & profile assets are always present
    res_files.setdefault("resources/base/media/app_icon.png", icon_png)
    res_files.setdefault("resources/base/media/startIcon.png", icon_png)
    res_files.setdefault("resources/base/profile/main_pages.json", pages_raw)

    # Deterministic sorted entries; .so and modules.abc stored 4 KiB page-aligned;
    # metadata JSONs stored uncompressed matching HarmonyOS Settings.hap & app_packing_tool.jar
    raw_entries: list[tuple[str, bytes, int, int]] = [
        ("ets/modules.abc", abc_bytes, zipfile.ZIP_STORED, 4096),
        ("libs/arm64-v8a/libomnisu_mgr_napi.so", napi_so_bytes, zipfile.ZIP_STORED, 4096),
        ("module.json", module_json_bytes, zipfile.ZIP_STORED, 1),
        ("pack.info", pack_info_raw, zipfile.ZIP_STORED, 1),
        ("resources.index", res_index_bytes, zipfile.ZIP_STORED, 4),
    ]
    for rpath, rbytes in sorted(res_files.items()):
        if rpath.endswith((".png", ".jpg", ".jpeg", ".webp")):
            raw_entries.append((rpath, rbytes, zipfile.ZIP_STORED, 4))
        else:
            raw_entries.append((rpath, rbytes, zipfile.ZIP_STORED, 1))
    raw_entries.sort(key=lambda x: x[0])

    disasm_report: dict[str, object] = {"verified": False}
    if ark_disasm_path is not None:
        hap_so_entries = {e[0] for e in raw_entries if e[0].startswith("libs/") and e[0].endswith(".so")}
        disasm_report = verify_abc_with_ark_disasm(
            abc_bytes,
            ark_disasm_path,
            hap_so_entries,
            len(compiled_ets_rels),
            work_dir,
        )

    data_offsets: dict[str, int] = {}
    with zipfile.ZipFile(out_unsigned, "w") as zout:
        for fname, payload, ctype, align in raw_entries:
            zi = zipfile.ZipInfo(fname, date_time=FIXED_ZIP_TIME)
            zi.compress_type = ctype
            zi.create_system = 3
            zi.external_attr = 0o100644 << 16
            cur_pos = zout.fp.tell()
            fn_bytes = fname.encode("utf-8")
            if align > 1:
                zi.extra = make_alignment_extra(cur_pos, fn_bytes, align)
            data_off = cur_pos + 30 + len(fn_bytes) + len(zi.extra)
            if align > 1:
                if data_off % align != 0:
                    raise RuntimeError(f"Alignment failure for {fname}: {data_off} % {align}")
            data_offsets[fname] = data_off
            zout.writestr(zi, payload, compress_type=ctype, compresslevel=9 if ctype == zipfile.ZIP_DEFLATED else None)

    build_meta: dict[str, object] = {
        "abc": abc_meta,
        "napi_so": napi_so_meta,
        "ets_sources": compiled_ets_rels,
        "resources_compiler": res_compiler,
        "ark_disasm_closure": disasm_report,
    }
    return data_offsets, build_meta


def _merkle_chunks(seg: bytes) -> tuple[int, bytes]:
    chunk_sz = 1024 * 1024
    if not seg:
        return 0, b""
    out = bytearray()
    n = 0
    off = 0
    while off < len(seg):
        part = seg[off : off + chunk_sz]
        out += hashlib.sha256(b"\xA5" + struct.pack("<I", len(part)) + part).digest()
        off += len(part)
        n += 1
    return n, bytes(out)


def _align4(v: int) -> int:
    return (v + 3) & ~3


def _fsverity_hash_level(data: bytes) -> tuple[bytes, int]:
    nblocks = (len(data) + 4095) // 4096
    out = bytearray()
    for i in range(nblocks):
        chunk = data[i * 4096 : (i + 1) * 4096]
        if len(chunk) < 4096:
            chunk = chunk + (b"\x00" * (4096 - len(chunk)))
        out += hashlib.sha256(chunk).digest()
    return bytes(out), nblocks


def compute_fsverity_formatted_digest(data: bytes) -> bytes:
    """Compute Linux fs-verity SHA-256 (4096B block) 44-byte formatted digest."""
    if not data:
        root_hash = b"\x00" * 32
    else:
        cur, count = _fsverity_hash_level(data)
        while count > 1:
            cur, count = _fsverity_hash_level(cur)
        root_hash = cur[:32]
    desc = bytearray(256)
    desc[0] = 1   # version = 1
    desc[1] = 1   # hash_algorithm = FS_VERITY_HASH_ALG_SHA256
    desc[2] = 12  # log_blocksize = 12 (4096B)
    desc[3] = 0   # salt_size = 0
    struct.pack_into("<Q", desc, 8, len(data))
    desc[16:48] = root_hash
    desc_digest = hashlib.sha256(bytes(desc)).digest()
    return b"FSVerity" + struct.pack("<HH", 1, 32) + desc_digest


def _pack_codesign_sign_info(data_size: int, sig_der: bytes) -> bytes:
    padded_sig = _align4(len(sig_der))
    total = 60 + padded_sig
    buf = bytearray(total)
    struct.pack_into("<IIIQ", buf, 0, 0, len(sig_der), 0, data_size)
    struct.pack_into("<II", buf, 52, 0, total)
    buf[60 : 60 + len(sig_der)] = sig_der
    return bytes(buf)


def build_codesign_block_v1(
    zip_entries: bytes,
    native_libs: list[tuple[str, bytes]],
    csb_file_off_hint: int,
    app_priv: int,
    app_serial: int,
    sub_dn: bytes,
    certs_der: list[bytes],
    signing_time: str,
    owner_id: str,
    *,
    app_serial_tlv: bytes | None = None,
) -> bytes:
    """Build HarmonyOS HAP v3.2 0x20000003 CODE_SIGN_BLOCK (12B TLV + Header + 3 Segments)."""
    hap_fsv = compute_fsverity_formatted_digest(zip_entries)
    hap_sig = build_cms_signed_data(
        hap_fsv, app_priv, app_serial, sub_dn, certs_der,
        detached=True, signing_time=signing_time, owner_id=owner_id,
        leaf_serial_tlv=app_serial_tlv,
    )

    signed_libs: list[tuple[bytes, int, bytes]] = []
    for name, so_bytes in sorted(native_libs, key=lambda x: x[0]):
        so_fsv = compute_fsverity_formatted_digest(so_bytes)
        so_sig = build_cms_signed_data(
            so_fsv, app_priv, app_serial, sub_dn, certs_der,
            detached=True, signing_time=signing_time, owner_id=owner_id,
            leaf_serial_tlv=app_serial_tlv,
        )
        signed_libs.append((name.encode("utf-8"), len(so_bytes), so_sig))

    nlibs = len(signed_libs)
    csb_hdr_size = 32 + 3 * 12  # 68B
    seg0_off = csb_hdr_size
    seg0_size = 64

    seg1_off = seg0_off + seg0_size
    hap_si = _pack_codesign_sign_info(len(zip_entries), hap_sig)
    seg1_size = 4 + len(hap_si)

    seg2_off = seg1_off + seg1_size
    seg2_names_off = 12 + nlibs * 16
    seg2_names_bytes = sum(len(nb) for nb, _, _ in signed_libs)
    seg2_si_base = _align4(seg2_names_off + seg2_names_bytes)
    lib_sis = [_pack_codesign_sign_info(sz, sig) for _, sz, sig in signed_libs]
    seg2_si_bytes = sum(len(si) for si in lib_sis)
    seg2_size = 12 if nlibs == 0 else (seg2_si_base + seg2_si_bytes)

    csb_total = seg2_off + seg2_size
    buf = bytearray(12 + csb_total)

    # Outer 12B PropertyBlobHeader (0x30000001)
    struct.pack_into("<III", buf, 0, CSB_TLV_TYPE_CODESIGN, csb_total, csb_file_off_hint)

    # CodeSignBlockHeader (32B)
    csb_base = 12
    struct.pack_into(
        "<QIIIIQ",
        buf,
        csb_base,
        CSB_HEADER_MAGIC,
        CSB_VERSION_1,
        csb_total,
        3,
        CSB_FLAG_NATIVE_LIB if nlibs > 0 else 0,
        0,
    )

    # 3 SegmentHeaders (36B)
    struct.pack_into("<III", buf, csb_base + 32, CSB_SEG_FSVERITY, seg0_off, seg0_size)
    struct.pack_into("<III", buf, csb_base + 44, CSB_SEG_HAP_INFO, seg1_off, seg1_size)
    struct.pack_into("<III", buf, csb_base + 56, CSB_SEG_NATIVE_LIB, seg2_off, seg2_size)

    # Segment 0: FsVerityInfoSegment (64B)
    s0 = csb_base + seg0_off
    struct.pack_into("<IBBB", buf, s0, CSB_FSVERITY_MAGIC, 1, 1, 12)

    # Segment 1: HapInfoSegment
    s1 = csb_base + seg1_off
    struct.pack_into("<I", buf, s1, CSB_HAP_INFO_MAGIC)
    buf[s1 + 4 : s1 + 4 + len(hap_si)] = hap_si

    # Segment 2: NativeLibInfoSegment
    s2 = csb_base + seg2_off
    struct.pack_into("<III", buf, s2, CSB_NATIVE_LIB_MAGIC, seg2_size, nlibs)
    cur_fn = seg2_names_off
    cur_si = seg2_si_base
    for idx, ((name_b, _, _), si_b) in enumerate(zip(signed_libs, lib_sis)):
        struct.pack_into("<IIII", buf, s2 + 12 + idx * 16, cur_fn, len(name_b), cur_si, len(si_b))
        buf[s2 + cur_fn : s2 + cur_fn + len(name_b)] = name_b
        buf[s2 + cur_si : s2 + cur_si + len(si_b)] = si_b
        cur_fn += len(name_b)
        cur_si += len(si_b)

    return bytes(buf)


def _derive_bundle_identity(bundle_name: str) -> tuple[str, str]:
    bn_hash = hashlib.sha256(bundle_name.encode("utf-8")).digest()
    app_id_num = int.from_bytes(bn_hash[:8], "big") | 0x1000000000000000
    profile_uuid = (
        f"{bn_hash[0]:02x}{bn_hash[1]:02x}{bn_hash[2]:02x}{bn_hash[3]:02x}-"
        f"{bn_hash[4]:02x}{bn_hash[5]:02x}-"
        f"4{bn_hash[6] & 0x0f:x}{bn_hash[7]:02x}-"
        f"{0x8 | (bn_hash[8] & 0x03):x}{bn_hash[9] & 0x0f:x}{bn_hash[10]:02x}-"
        f"{bn_hash[11]:02x}{bn_hash[12]:02x}{bn_hash[13]:02x}{bn_hash[14]:02x}{bn_hash[15]:02x}{bn_hash[0]:02x}"
    )
    return str(app_id_num), profile_uuid


def _default_app_feature(apl: str) -> str:
    return "hos_normal_app" if apl == "normal" else "hos_system_app"


def build_provision_profile_json(
    bundle_name: str,
    app_cert_pem: str,
    nb_epoch: int,
    na_epoch: int,
    *,
    requested_permissions: list[str] | None = None,
    apl: str = "system_basic",
    profile_type: str = "release",
    dist_type: str = "os_integration",
    app_feature: str | None = None,
    developer_id: str = "omnisu-dev",
    profile_issuer: str = "OmniSU Test CA",
) -> tuple[bytes, str, str]:
    if apl not in SUPPORTED_APLS:
        raise ValueError(f"Unsupported --apl {apl!r}; expected one of {SUPPORTED_APLS}")
    if profile_type not in SUPPORTED_PROFILE_TYPES:
        raise ValueError(
            f"Unsupported --profile-type {profile_type!r}; expected one of {SUPPORTED_PROFILE_TYPES}"
        )
    if not dist_type or not dist_type.strip():
        raise ValueError("--dist-type must not be empty")

    app_id_str, profile_uuid = _derive_bundle_identity(bundle_name)
    is_debug = profile_type == "debug"
    eff_dist = "none" if (is_debug and dist_type == "enterprise_normal") else dist_type
    eff_feature = app_feature if app_feature else _default_app_feature(apl)
    perms_sorted = sorted(set(requested_permissions or []))
    cert_field = "development-certificate" if is_debug else "distribution-certificate"

    profile_obj: dict[str, object] = {
        "version-code": 2,
        "version-name": "2.0.0",
        "uuid": profile_uuid,
        "type": profile_type,
        "app-distribution-type": eff_dist,
        "validity": {
            "not-before": nb_epoch,
            "not-after": na_epoch,
        },
        "bundle-info": {
            "developer-id": developer_id,
            "bundle-name": bundle_name,
            "apl": apl,
            "app-feature": eff_feature,
            "app-identifier": app_id_str,
            cert_field: app_cert_pem,
        },
        "permissions": {
            "restricted-permissions": perms_sorted,
        },
        "acls": {
            "allowed-acls": perms_sorted,
        },
        "issuer": profile_issuer,
    }
    if is_debug:
        profile_obj["debug-info"] = {
            "device-id-type": "udid",
            "device-ids": ["0" * 64],
        }
    owner_id = "DEBUG_LIB_ID" if is_debug else app_id_str
    profile_json = json.dumps(profile_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return profile_json, app_id_str, owner_id


def _assemble_hap_v32_container(
    unsigned_hap_bytes: bytes,
    profile_json: bytes,
    native_libs: list[tuple[str, bytes]],
    *,
    app_priv: int,
    app_serial: int,
    app_serial_tlv: bytes | None,
    app_der: bytes,
    prof_priv: int,
    prof_serial: int,
    prof_serial_tlv: bytes | None,
    prof_der: bytes,
    sub_dn: bytes,
    sub_der: bytes,
    eff_signing_time: str,
    owner_id: str,
) -> tuple[bytes, dict[str, int]]:
    eocd_off = len(unsigned_hap_bytes) - 22
    if eocd_off < 0 or unsigned_hap_bytes[eocd_off : eocd_off + 4] != b"PK\x05\x06":
        raise ValueError("Unsigned HAP missing valid 22-byte EOCD (comment must be empty)")
    cd_size, cd_off = struct.unpack_from("<II", unsigned_hap_bytes, eocd_off + 12)
    if cd_off + cd_size != eocd_off:
        raise ValueError("Unsigned HAP Central Directory does not end cleanly at EOCD")
    zip_entries = unsigned_hap_bytes[:cd_off]
    cd_bytes = unsigned_hap_bytes[cd_off:eocd_off]
    mod_eocd = bytearray(unsigned_hap_bytes[eocd_off:])
    struct.pack_into("<I", mod_eocd, 16, cd_off)

    prof_cms = build_cms_signed_data(
        profile_json, prof_priv, prof_serial, sub_dn, [prof_der, sub_der],
        detached=False, signing_time=eff_signing_time, leaf_serial_tlv=prof_serial_tlv,
    )

    tbl_len = 3 * 12
    csb_file_off_hint = cd_off + tbl_len + 12
    cs_bytes = build_codesign_block_v1(
        zip_entries,
        native_libs,
        csb_file_off_hint,
        app_priv,
        app_serial,
        sub_dn,
        [app_der, sub_der],
        eff_signing_time,
        owner_id,
        app_serial_tlv=app_serial_tlv,
    )

    n1, d1 = _merkle_chunks(zip_entries)
    n2, d2 = _merkle_chunks(cd_bytes)
    n3, d3 = _merkle_chunks(bytes(mod_eocd))
    total_chunks = n1 + n2 + n3
    root_digest = hashlib.sha256(
        b"\x5A" + struct.pack("<I", total_chunks) + d1 + d2 + d3 + cs_bytes + prof_cms
    ).digest()

    # Standard HarmonyOS 52-byte ContentDigestBlock header (version=2 even inside HAP v3 signing block)
    econtent = struct.pack("<IIIII", 2, 1, 8 + len(root_digest), 0x0201, len(root_digest)) + root_digest
    app_cms = build_cms_signed_data(
        econtent, app_priv, app_serial, sub_dn, [app_der, sub_der],
        detached=False, signing_time=eff_signing_time, leaf_serial_tlv=app_serial_tlv,
    )

    sb_table = (
        struct.pack("<III", 0x20000003, len(cs_bytes), tbl_len)
        + struct.pack("<III", 0x20000002, len(prof_cms), tbl_len + len(cs_bytes))
        + struct.pack("<III", 0x20000000, len(app_cms), tbl_len + len(cs_bytes) + len(prof_cms))
    )
    sb_total_len = tbl_len + len(cs_bytes) + len(prof_cms) + len(app_cms) + 32
    sb_hdr = struct.pack("<IQ16sI", 3, sb_total_len, b"<hap sign block>", 3)
    sb_bytes = sb_table + cs_bytes + prof_cms + app_cms + sb_hdr
    if len(sb_bytes) != sb_total_len:
        raise RuntimeError(
            f"HAP signing block length mismatch: actual={len(sb_bytes)} expected={sb_total_len}"
        )

    final_eocd = bytearray(unsigned_hap_bytes[eocd_off:])
    struct.pack_into("<I", final_eocd, 16, cd_off + sb_total_len)
    signed_hap = zip_entries + sb_bytes + cd_bytes + bytes(final_eocd)
    sizes = {
        "codesign_block_bytes": len(cs_bytes),
        "profile_cms_bytes": len(prof_cms),
        "appsig_cms_bytes": len(app_cms),
        "sb_total_bytes": sb_total_len,
    }
    return signed_hap, sizes


def sign_hap_v3_deterministic(
    unsigned_hap_bytes: bytes,
    bundle_name: str,
    key_seed: bytes,
    not_before: str,
    not_after: str,
    *,
    requested_permissions: list[str] | None = None,
    native_libs: list[tuple[str, bytes]] | None = None,
    signing_time: str | None = None,
    apl: str = "system_basic",
    profile_type: str = "release",
    dist_type: str = "os_integration",
    app_feature: str | None = None,
    developer_id: str = "omnisu-dev",
    profile_issuer: str = "OmniSU Test CA",
) -> tuple[bytes, bytes, str, dict[str, object]]:
    nb_epoch = parse_der_time_epoch(not_before)
    na_epoch = parse_der_time_epoch(not_after)
    if nb_epoch > na_epoch:
        raise ValueError(
            f"Invalid certificate validity window: not_before ({not_before}) > not_after ({not_after})"
        )
    if signing_time is not None:
        st_epoch = parse_der_time_epoch(signing_time)
        if st_epoch < nb_epoch or st_epoch > na_epoch:
            raise ValueError(
                f"Invalid --signing-time ({signing_time}): outside [{not_before}, {not_after}]"
            )
        eff_signing_time = signing_time
    else:
        def_ep = parse_der_time_epoch(DEFAULT_SIGNING_TIME)
        eff_signing_time = DEFAULT_SIGNING_TIME if (nb_epoch <= def_ep <= na_epoch) else not_before

    # Derive deterministic 3-level ECDSA P-256 chain: Root CA -> SubCA -> AppSig/Profile Leaf
    d_root = _derive_scalar(key_seed, b"root_ca")
    d_sub = _derive_scalar(key_seed, b"sub_ca")
    d_app = _derive_scalar(key_seed, b"app_leaf")
    d_prof = _derive_scalar(key_seed, b"prof_leaf")

    dn_root = build_x509_name("OmniSU", "OmniSU Root CA")
    dn_sub = build_x509_name("OmniSU", "OmniSU Signing SubCA")
    dn_app = build_x509_name("OmniSU", f"{bundle_name} App Release")
    dn_prof = build_x509_name("OmniSU", f"{bundle_name} Profile Release")

    root_der, root_ski = build_x509_cert_v3(
        0x1001, dn_root, dn_root, not_before, not_after,
        d_root, d_root, True, 1, 0x06, 1, None,
    )
    sub_der, sub_ski = build_x509_cert_v3(
        0x1002, dn_root, dn_sub, not_before, not_after,
        d_sub, d_root, True, 0, 0x06, 1, root_ski,
    )
    app_der, _ = build_x509_cert_v3(
        0x2001, dn_sub, dn_app, not_before, not_after,
        d_app, d_sub, False, None, 0x80, 7, sub_ski,
    )
    prof_der, _ = build_x509_cert_v3(
        0x2002, dn_sub, dn_prof, not_before, not_after,
        d_prof, d_sub, False, None, 0x80, 7, sub_ski,
    )

    profile_json, app_id_str, owner_id = build_provision_profile_json(
        bundle_name,
        cert_der_to_pem(app_der),
        nb_epoch,
        na_epoch,
        requested_permissions=requested_permissions,
        apl=apl,
        profile_type=profile_type,
        dist_type=dist_type,
        app_feature=app_feature,
        developer_id=developer_id,
        profile_issuer=profile_issuer,
    )

    signed_hap, sizes = _assemble_hap_v32_container(
        unsigned_hap_bytes,
        profile_json,
        native_libs or [],
        app_priv=d_app,
        app_serial=0x2001,
        app_serial_tlv=None,
        app_der=app_der,
        prof_priv=d_prof,
        prof_serial=0x2002,
        prof_serial_tlv=None,
        prof_der=prof_der,
        sub_dn=dn_sub,
        sub_der=sub_der,
        eff_signing_time=eff_signing_time,
        owner_id=owner_id,
    )
    leaf_sha256 = hashlib.sha256(app_der).hexdigest()
    sign_meta: dict[str, object] = {
        "signing_mode": "dev-ca",
        "signing_engine": "builtin_python_p256",
        "hap_sign_block_version": 3,
        "subblock_count": 3,
        "codesign_block_bytes": sizes["codesign_block_bytes"],
        "codesign_native_libs": len(native_libs or []),
        "profile_cms_bytes": sizes["profile_cms_bytes"],
        "appsig_cms_bytes": sizes["appsig_cms_bytes"],
        "econtent_digest_version": 2,
        "signing_time": eff_signing_time,
        "app_identifier": app_id_str,
        "owner_id": owner_id,
        "apl": apl,
        "profile_type": profile_type,
        "dist_type": "none" if (profile_type == "debug" and dist_type == "enterprise_normal") else dist_type,
        "app_feature": app_feature if app_feature else _default_app_feature(apl),
        "root_ca_subject_dn": "O=OmniSU, CN=OmniSU Root CA",
        "leaf_cert_subject_dn": f"O=OmniSU, CN={bundle_name} App Release",
    }
    return signed_hap, root_der, leaf_sha256, sign_meta


def sign_hap_v3_with_external_chain(
    unsigned_hap_bytes: bytes,
    bundle_name: str,
    chain_bundle: dict[str, object],
    *,
    requested_permissions: list[str] | None = None,
    native_libs: list[tuple[str, bytes]] | None = None,
    apl: str = "system_basic",
    profile_type: str = "release",
    dist_type: str = "os_integration",
    app_feature: str | None = None,
    developer_id: str = "omnisu-dev",
    profile_issuer: str | None = None,
) -> tuple[bytes, bytes, str, dict[str, object]]:
    """Sign HAP v3.2 deterministically using a validated external device-trusted ECDSA P-256 chain."""
    root_cert = chain_bundle["root"]
    sub_cert = chain_bundle["sub"]
    app_cert = chain_bundle["app"]
    prof_cert = chain_bundle["profile"]
    if not (isinstance(root_cert, dict) and isinstance(sub_cert, dict)):
        raise TypeError("chain_bundle root/sub entries must be dicts")
    if not (isinstance(app_cert, dict) and isinstance(prof_cert, dict)):
        raise TypeError("chain_bundle app/profile entries must be dicts")

    eff_issuer = profile_issuer
    if not eff_issuer:
        root_attrs = root_cert.get("subject_attrs", {})
        eff_issuer = (
            str(root_attrs["CN"])
            if isinstance(root_attrs, dict) and root_attrs.get("CN")
            else "device-trusted-ca"
        )

    eff_signing_time = str(chain_bundle["eff_signing_time"])
    profile_json, app_id_str, owner_id = build_provision_profile_json(
        bundle_name,
        str(app_cert["cert_pem"]),
        int(app_cert["not_before_epoch"]),
        int(app_cert["not_after_epoch"]),
        requested_permissions=requested_permissions,
        apl=apl,
        profile_type=profile_type,
        dist_type=dist_type,
        app_feature=app_feature,
        developer_id=developer_id,
        profile_issuer=eff_issuer,
    )

    signed_hap, sizes = _assemble_hap_v32_container(
        unsigned_hap_bytes,
        profile_json,
        native_libs or [],
        app_priv=int(chain_bundle["app_priv"]),
        app_serial=int(app_cert["serial_int"]),
        app_serial_tlv=bytes(app_cert["serial_tlv"]),
        app_der=bytes(app_cert["cert_der"]),
        prof_priv=int(chain_bundle["profile_priv"]),
        prof_serial=int(prof_cert["serial_int"]),
        prof_serial_tlv=bytes(prof_cert["serial_tlv"]),
        prof_der=bytes(prof_cert["cert_der"]),
        sub_dn=bytes(sub_cert["subject_der"]),
        sub_der=bytes(sub_cert["cert_der"]),
        eff_signing_time=eff_signing_time,
        owner_id=owner_id,
    )

    root_der = bytes(root_cert["cert_der"])
    leaf_sha256 = str(app_cert["sha256"])
    sign_meta: dict[str, object] = {
        "signing_mode": "device-trusted",
        "signing_engine": "builtin_python_external_pem_p256",
        "hap_sign_block_version": 3,
        "subblock_count": 3,
        "codesign_block_bytes": sizes["codesign_block_bytes"],
        "codesign_native_libs": len(native_libs or []),
        "profile_cms_bytes": sizes["profile_cms_bytes"],
        "appsig_cms_bytes": sizes["appsig_cms_bytes"],
        "econtent_digest_version": 2,
        "signing_time": eff_signing_time,
        "app_identifier": app_id_str,
        "owner_id": owner_id,
        "apl": apl,
        "profile_type": profile_type,
        "dist_type": "none" if (profile_type == "debug" and dist_type == "enterprise_normal") else dist_type,
        "app_feature": app_feature if app_feature else _default_app_feature(apl),
        "root_ca_subject_dn": str(root_cert["subject_dn"]),
        "sub_ca_subject_dn": str(sub_cert["subject_dn"]),
        "leaf_cert_subject_dn": str(app_cert["subject_dn"]),
        "profile_cert_subject_dn": str(prof_cert["subject_dn"]),
        "trust_store_checks": chain_bundle["trust_store_checks"],
    }
    return signed_hap, root_der, leaf_sha256, sign_meta


def parse_cms_signed_data_certs_and_econtent(
    cms_der: bytes, source_desc: str
) -> tuple[list[bytes], bytes | None]:
    """Strictly parse CMS SignedData DER to extract embedded X.509 certificates and optional eContent."""
    t_ci, ci_s, ci_e, ci_n = der_read_tlv(cms_der, 0, len(cms_der))
    if t_ci != 0x30 or ci_n != len(cms_der):
        raise ValueError(f"Fail-Closed: malformed CMS ContentInfo in {source_desc}")
    t_oid, o_s, o_e, p = der_read_tlv(cms_der, ci_s, ci_e)
    if t_oid != 0x06 or cms_der[o_s:o_e] != OID_SIGNED_DATA:
        raise ValueError(f"Fail-Closed: CMS ContentInfo is not SignedData in {source_desc}")
    t_sd0, sd0_s, sd0_e, p2 = der_read_tlv(cms_der, p, ci_e)
    if t_sd0 != 0xA0 or p2 != ci_e:
        raise ValueError(f"Fail-Closed: malformed CMS [0] SignedData wrapper in {source_desc}")
    t_sd, sd_s, sd_e, sd_n = der_read_tlv(cms_der, sd0_s, sd0_e)
    if t_sd != 0x30 or sd_n != sd0_e:
        raise ValueError(f"Fail-Closed: malformed CMS SignedData SEQUENCE in {source_desc}")

    t_v, _, _, sp = der_read_tlv(cms_der, sd_s, sd_e)
    if t_v != 0x02:
        raise ValueError(f"Fail-Closed: missing CMS SignedData version in {source_desc}")
    t_da, _, _, sp = der_read_tlv(cms_der, sp, sd_e)
    if t_da != 0x31:
        raise ValueError(f"Fail-Closed: missing CMS digestAlgorithms SET in {source_desc}")
    t_ec, ec_s, ec_e, sp = der_read_tlv(cms_der, sp, sd_e)
    if t_ec != 0x30:
        raise ValueError(f"Fail-Closed: missing CMS encapContentInfo in {source_desc}")
    t_et, et_s, et_e, ep = der_read_tlv(cms_der, ec_s, ec_e)
    if t_et != 0x06 or cms_der[et_s:et_e] != OID_ID_DATA:
        raise ValueError(f"Fail-Closed: unexpected CMS eContentType in {source_desc}")
    econtent: bytes | None = None
    if ep < ec_e:
        t_ec0, ec0_s, ec0_e, ep2 = der_read_tlv(cms_der, ep, ec_e)
        if t_ec0 != 0xA0 or ep2 != ec_e:
            raise ValueError(f"Fail-Closed: malformed CMS encapContentInfo [0] in {source_desc}")
        t_oct, oct_s, oct_e, oct_n = der_read_tlv(cms_der, ec0_s, ec0_e)
        if t_oct != 0x04 or oct_n != ec0_e:
            raise ValueError(f"Fail-Closed: malformed CMS eContent OCTET STRING in {source_desc}")
        econtent = cms_der[oct_s:oct_e]

    certs: list[bytes] = []
    if sp < sd_e:
        nxt_t, nxt_s, nxt_e, sp_after = der_read_tlv(cms_der, sp, sd_e)
        if nxt_t == 0xA0:
            cpos = nxt_s
            while cpos < nxt_e:
                c_start = cpos
                ct, _, _, cpos = der_read_tlv(cms_der, cpos, nxt_e)
                if ct != 0x30:
                    raise ValueError(f"Fail-Closed: non-X.509 entry inside CMS certificates in {source_desc}")
                certs.append(cms_der[c_start:cpos])
            sp = sp_after
    if sp < sd_e:
        nxt_t, _, _, sp_after = der_read_tlv(cms_der, sp, sd_e)
        if nxt_t == 0xA1:  # optional crls
            sp = sp_after
    t_si, _, _, sp_end = der_read_tlv(cms_der, sp, sd_e)
    if t_si != 0x31 or sp_end != sd_e:
        raise ValueError(f"Fail-Closed: missing or trailing data after CMS signerInfos in {source_desc}")
    return certs, econtent


def _extract_codesign_cms_blobs_strict(cs_block: bytes) -> tuple[bytes, dict[str, bytes]]:
    if len(cs_block) < 12 + 68:
        raise ValueError("Fail-Closed: truncated CodeSign block (0x20000003)")
    tlv_type, csb_len, _ = struct.unpack_from("<III", cs_block, 0)
    if tlv_type != CSB_TLV_TYPE_CODESIGN or csb_len != len(cs_block) - 12:
        raise ValueError("Fail-Closed: invalid CodeSign PropertyBlobHeader")
    csb = cs_block[12:]
    magic, ver, total_sz, seg_num, _, _ = struct.unpack_from("<QIIIIQ", csb, 0)
    if magic != CSB_HEADER_MAGIC or ver != CSB_VERSION_1 or total_sz != csb_len or seg_num != 3:
        raise ValueError("Fail-Closed: invalid CodeSignBlockHeader")
    s1_type, s1_off, s1_sz = struct.unpack_from("<III", csb, 44)
    s2_type, s2_off, s2_sz = struct.unpack_from("<III", csb, 56)
    if s1_type != CSB_SEG_HAP_INFO or s2_type != CSB_SEG_NATIVE_LIB:
        raise ValueError("Fail-Closed: unexpected CodeSign segment types")
    if s1_off + s1_sz > len(csb) or s2_off + s2_sz > len(csb) or s1_sz < 64 or s2_sz < 12:
        raise ValueError("Fail-Closed: CodeSign segment out of bounds")
    if struct.unpack_from("<I", csb, s1_off)[0] != CSB_HAP_INFO_MAGIC:
        raise ValueError("Fail-Closed: invalid CodeSign HapInfoSegment magic")
    hap_sig_sz = struct.unpack_from("<I", csb, s1_off + 8)[0]
    if 64 + hap_sig_sz > s1_sz:
        raise ValueError("Fail-Closed: truncated CodeSign HAP CMS signature")
    hap_cms = csb[s1_off + 64 : s1_off + 64 + hap_sig_sz]

    s2 = csb[s2_off : s2_off + s2_sz]
    n_magic, n_sz, n_cnt = struct.unpack_from("<III", s2, 0)
    if n_magic != CSB_NATIVE_LIB_MAGIC or n_sz != s2_sz or 12 + n_cnt * 16 > s2_sz:
        raise ValueError("Fail-Closed: invalid CodeSign NativeLibInfoSegment")
    libs_cms: dict[str, bytes] = {}
    for i in range(n_cnt):
        fn_off, fn_sz, si_off, si_sz = struct.unpack_from("<IIII", s2, 12 + i * 16)
        if fn_off + fn_sz > s2_sz or si_off + si_sz > s2_sz or si_sz < 60:
            raise ValueError("Fail-Closed: CodeSign native lib entry out of bounds")
        fname = s2[fn_off : fn_off + fn_sz].decode("utf-8")
        so_sig_sz = struct.unpack_from("<I", s2, si_off + 4)[0]
        if 60 + so_sig_sz > si_sz:
            raise ValueError(f"Fail-Closed: truncated CodeSign CMS for native lib {fname}")
        libs_cms[fname] = s2[si_off + 60 : si_off + 60 + so_sig_sz]
    return hap_cms, libs_cms


def _verify_external_signer_cert_binding(
    signed_hap: bytes,
    bundle_name: str,
    profile_type: str,
    app_id_str: str,
    native_lib_count: int,
    chain_bundle: dict[str, object],
) -> dict[int, int]:
    """Cryptographically bind external signer output back to the preflight-validated chain_bundle."""
    if len(signed_hap) < 54:
        raise RuntimeError("Fail-Closed: external signer output too small for HAP v3 container")
    eocd_off = len(signed_hap) - 22
    if signed_hap[eocd_off : eocd_off + 4] != b"PK\x05\x06":
        raise RuntimeError("Fail-Closed: external signer output missing clean 22-byte EOCD")
    cd_size, cd_off = struct.unpack_from("<II", signed_hap, eocd_off + 12)
    if cd_off + cd_size != eocd_off or cd_off < 32:
        raise RuntimeError("Fail-Closed: external signer output has invalid Central Directory layout")
    sb_cnt, sb_sz, sb_magic, sb_ver = struct.unpack_from("<IQ16sI", signed_hap, cd_off - 32)
    if sb_magic != b"<hap sign block>" or sb_ver != 3 or sb_cnt != 3 or sb_sz < 32 + 36 or sb_sz > cd_off:
        raise RuntimeError("Fail-Closed: external signer did not produce a valid 3-block HAP v3 signing block")
    sb_start = cd_off - sb_sz
    sub_blobs: dict[int, bytes] = {}
    sub_lens: dict[int, int] = {}
    for idx in range(sb_cnt):
        btype, blen, boff = struct.unpack_from("<III", signed_hap, sb_start + idx * 12)
        if boff < sb_cnt * 12 or boff + blen > sb_sz - 32:
            raise RuntimeError(f"Fail-Closed: external signer subblock {btype:#x} out of bounds")
        sub_blobs[btype] = signed_hap[sb_start + boff : sb_start + boff + blen]
        sub_lens[btype] = blen
    if set(sub_blobs.keys()) != {0x20000003, 0x20000002, 0x20000000}:
        raise RuntimeError(f"Fail-Closed: external signer missing required subblocks: {sorted(sub_blobs.keys())}")

    sub_der = bytes(chain_bundle["sub"]["cert_der"])
    app_der = bytes(chain_bundle["app"]["cert_der"])
    prof_der = bytes(chain_bundle["profile"]["cert_der"])

    # 1. Profile CMS certs + Profile JSON leaf cert/metadata binding
    prof_certs, prof_ec = parse_cms_signed_data_certs_and_econtent(sub_blobs[0x20000002], "external_signer Profile")
    if len(prof_certs) != 2 or set(prof_certs) != {prof_der, sub_der}:
        raise RuntimeError(
            "Fail-Closed: external signer Profile CMS certificate chain does not match validated --signing-key-dir / --cert-prefix "
            "(refusing confused-deputy key mismatch)"
        )
    if not prof_ec:
        raise RuntimeError("Fail-Closed: external signer Profile CMS missing encapsulated JSON")
    prof_j = json.loads(prof_ec.decode("utf-8"))
    bi = prof_j.get("bundle-info", {})
    if bi.get("bundle-name") != bundle_name or bi.get("app-identifier") != app_id_str or prof_j.get("type") != profile_type:
        raise RuntimeError("Fail-Closed: external signer Profile JSON metadata disagrees with requested signing parameters")
    cert_field = "development-certificate" if profile_type == "debug" else "distribution-certificate"
    prof_app_pem = bi.get(cert_field)
    if not isinstance(prof_app_pem, str):
        raise RuntimeError(f"Fail-Closed: external signer Profile JSON missing {cert_field}")
    _, prof_app_der = pem_to_der(prof_app_pem, ("CERTIFICATE",), f"external_signer Profile[{cert_field}]")
    if prof_app_der != app_der:
        raise RuntimeError(
            "Fail-Closed: external signer Profile JSON embedded leaf certificate does not match validated app cert"
        )

    # 2. AppSig CMS certs binding
    app_certs, _ = parse_cms_signed_data_certs_and_econtent(sub_blobs[0x20000000], "external_signer AppSig")
    if len(app_certs) != 2 or set(app_certs) != {app_der, sub_der}:
        raise RuntimeError(
            "Fail-Closed: external signer AppSig CMS certificate chain does not match validated app/sub certs"
        )

    # 3. CodeSign (0x20000003) HAP + all native libs CMS certs binding
    hap_cs_cms, libs_cs_cms = _extract_codesign_cms_blobs_strict(sub_blobs[0x20000003])
    if len(libs_cs_cms) != native_lib_count:
        raise RuntimeError(
            f"Fail-Closed: external signer CodeSign native lib count mismatch ({len(libs_cs_cms)} != {native_lib_count})"
        )
    hap_cs_certs, _ = parse_cms_signed_data_certs_and_econtent(hap_cs_cms, "external_signer CodeSign[HAP]")
    if len(hap_cs_certs) != 2 or set(hap_cs_certs) != {app_der, sub_der}:
        raise RuntimeError(
            "Fail-Closed: external signer CodeSign HAP CMS certificate chain does not match validated app/sub certs"
        )
    for lib_name, lib_cms in libs_cs_cms.items():
        lib_certs, _ = parse_cms_signed_data_certs_and_econtent(lib_cms, f"external_signer CodeSign[{lib_name}]")
        if len(lib_certs) != 2 or set(lib_certs) != {app_der, sub_der}:
            raise RuntimeError(
                f"Fail-Closed: external signer CodeSign[{lib_name}] certificate chain does not match validated app/sub certs"
            )
    return sub_lens


def sign_hap_v3_with_external_signer(
    unsigned_hap_path: Path,
    signed_hap_path: Path,
    bundle_name: str,
    chain_bundle: dict[str, object],
    external_signer: Path,
    cert_dir: Path,
    native_lib_count: int,
    *,
    apl: str = "system_basic",
    profile_type: str = "release",
    dist_type: str = "os_integration",
    app_feature: str | None = None,
) -> tuple[bytes, bytes, str, dict[str, object]]:
    """Sign HAP v3.2 via an external v3.2 host signer after full chain preflight & post-verify."""
    eff_signing_time = str(chain_bundle["eff_signing_time"])
    if len(eff_signing_time) != 13 or not eff_signing_time.endswith("Z"):
        raise ValueError(
            f"Fail-Closed: external signer requires 13-char UTCTime --signing-time, got {eff_signing_time!r}"
        )
    eff_feature = app_feature if app_feature else _default_app_feature(apl)
    sign_cmd = [
        str(external_signer),
        "--in", str(unsigned_hap_path),
        "--out", str(signed_hap_path),
        "--cert-dir", str(cert_dir),
        "--bundle-name", bundle_name,
        "--apl", apl,
        "--profile-type", profile_type,
        "--dist-type", dist_type,
        "--app-feature", eff_feature,
        "--signing-time", eff_signing_time,
    ]
    proc = subprocess.run(sign_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if proc.returncode != 0 or not signed_hap_path.is_file():
        raise RuntimeError(
            f"Fail-Closed: external HAP v3.2 signer failed (rc={proc.returncode}): {proc.stdout.strip()}"
        )

    ver_cmd = [
        str(external_signer),
        "--verify-only",
        "--require-owner-id",
        "--cert-dir", str(cert_dir),
        "--in", str(signed_hap_path),
    ]
    vproc = subprocess.run(ver_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    v_line = vproc.stdout.strip()
    if vproc.returncode != 0 or "VERIFY_OK ver=3 blocks=3" not in v_line:
        signed_hap_path.unlink(missing_ok=True)
        raise RuntimeError(
            f"Fail-Closed: external HAP v3.2 post-sign verify failed (rc={vproc.returncode}): {v_line}"
        )

    signed_hap = signed_hap_path.read_bytes()
    app_id_str, _ = _derive_bundle_identity(bundle_name)
    owner_id = "DEBUG_LIB_ID" if profile_type == "debug" else app_id_str
    if f"owner_id={owner_id}" not in v_line:
        signed_hap_path.unlink(missing_ok=True)
        raise RuntimeError(
            f"Fail-Closed: external signer owner_id mismatch (expected {owner_id}): {v_line}"
        )
    try:
        sub_lens = _verify_external_signer_cert_binding(
            signed_hap, bundle_name, profile_type, app_id_str, native_lib_count, chain_bundle
        )
    except Exception:
        signed_hap_path.unlink(missing_ok=True)
        raise

    root_cert = chain_bundle["root"]
    sub_cert = chain_bundle["sub"]
    app_cert = chain_bundle["app"]
    prof_cert = chain_bundle["profile"]
    if not (isinstance(root_cert, dict) and isinstance(sub_cert, dict)):
        raise TypeError("chain_bundle root/sub entries must be dicts")
    if not (isinstance(app_cert, dict) and isinstance(prof_cert, dict)):
        raise TypeError("chain_bundle app/profile entries must be dicts")

    sign_meta: dict[str, object] = {
        "signing_mode": "device-trusted",
        "signing_engine": "external_signer_v32",
        "external_signer_verify": v_line,
        "hap_sign_block_version": 3,
        "subblock_count": 3,
        "codesign_block_bytes": sub_lens.get(0x20000003, 0),
        "codesign_native_libs": native_lib_count,
        "profile_cms_bytes": sub_lens.get(0x20000002, 0),
        "appsig_cms_bytes": sub_lens.get(0x20000000, 0),
        "econtent_digest_version": 2,
        "signing_time": eff_signing_time,
        "app_identifier": app_id_str,
        "owner_id": owner_id,
        "apl": apl,
        "profile_type": profile_type,
        "dist_type": "none" if (profile_type == "debug" and dist_type == "enterprise_normal") else dist_type,
        "app_feature": eff_feature,
        "root_ca_subject_dn": str(root_cert["subject_dn"]),
        "sub_ca_subject_dn": str(sub_cert["subject_dn"]),
        "leaf_cert_subject_dn": str(app_cert["subject_dn"]),
        "profile_cert_subject_dn": str(prof_cert["subject_dn"]),
        "trust_store_checks": chain_bundle["trust_store_checks"],
    }
    return signed_hap, bytes(root_cert["cert_der"]), str(app_cert["sha256"]), sign_meta


def strip_hap_signing_block(hap_bytes: bytes) -> tuple[bytes, bool]:
    """Strip any existing HAP v2/v3 signing block from a HAP container, returning canonical unsigned ZIP."""
    if len(hap_bytes) < 22:
        raise ValueError("Input HAP too small for ZIP EOCD")
    eocd_off = len(hap_bytes) - 22
    if hap_bytes[eocd_off : eocd_off + 4] != b"PK\x05\x06":
        raise ValueError("Input HAP missing clean 22-byte EOCD (comment or trailing bytes forbidden)")
    cd_size, cd_off = struct.unpack_from("<II", hap_bytes, eocd_off + 12)
    if cd_off + cd_size != eocd_off:
        raise ValueError("Input HAP Central Directory offset/size mismatch")
    if cd_off >= 32:
        sb_magic = hap_bytes[cd_off - 20 : cd_off - 4]
        if sb_magic in (b"<hap sign block>", b"HAP Sig Block 42"):
            sb_cnt, sb_sz, _, sb_ver = struct.unpack_from("<IQ16sI", hap_bytes, cd_off - 32)
            expected_ver = 3 if sb_magic == b"<hap sign block>" else 2
            if (
                sb_ver != expected_ver
                or sb_cnt < 1
                or sb_cnt > 16
                or sb_sz < 32 + sb_cnt * 12
                or sb_sz > cd_off
            ):
                raise ValueError(
                    f"Corrupt HAP signing block header (ver={sb_ver}, cnt={sb_cnt}, sz={sb_sz})"
                )
            sb_start = cd_off - sb_sz
            for idx in range(sb_cnt):
                _, blen, boff = struct.unpack_from("<III", hap_bytes, sb_start + idx * 12)
                if boff < sb_cnt * 12 or boff + blen > sb_sz - 32:
                    raise ValueError(f"Corrupt HAP signing subblock descriptor #{idx} (off={boff}, len={blen})")
            restored_eocd = bytearray(hap_bytes[eocd_off:])
            struct.pack_into("<I", restored_eocd, 16, sb_start)
            return hap_bytes[:sb_start] + hap_bytes[cd_off:eocd_off] + bytes(restored_eocd), True
    return hap_bytes, False


def extract_hap_bundle_meta_and_libs(hap_path: Path) -> tuple[str, list[str], list[tuple[str, bytes]], dict[str, object]]:
    with zipfile.ZipFile(hap_path, "r") as zf:
        mod_j = json.loads(zf.read("module.json").decode("utf-8"))
        bundle_name = str(mod_j["app"]["bundleName"])
        req_perms = [
            p["name"]
            for p in mod_j.get("module", {}).get("requestPermissions", [])
            if isinstance(p, dict) and isinstance(p.get("name"), str) and p["name"]
        ]
        native_libs = [
            (zi.filename, zf.read(zi.filename))
            for zi in sorted(zf.infolist(), key=lambda z: z.filename)
            if zi.filename.startswith("libs/") and zi.filename.endswith(".so")
        ]
        abc_raw = zf.read("ets/modules.abc")
        abc_meta = validate_real_panda_abc(abc_raw, 1)
    return bundle_name, req_perms, native_libs, abc_meta


def build_preinstall_config(
    bundle_name: str,
    app_cert_info: dict[str, object],
    root_cert_info: dict[str, object],
    requested_permissions: list[str],
    sign_meta: dict[str, object],
    *,
    install_dir: str = "/system/app/OmniSUManager",
    hap_filename: str = "OmniSUManager.hap",
    removable: bool = False,
) -> dict[str, object]:
    """Generate minimal HarmonyOS BMS preinstall manifest entries from the signed HAP's leaf cert."""
    app_id = str(sign_meta["app_identifier"])
    spki_b64 = base64.b64encode(bytes(app_cert_info["spki_der"])).decode("ascii")
    leaf_sha256_upper = str(app_cert_info["sha256_upper"])
    app_signature = [
        f"{bundle_name}_{spki_b64}",
        leaf_sha256_upper,
        app_id,
    ]
    perms_entries = [
        {"name": p, "userCancellable": False}
        for p in sorted(set(requested_permissions))
    ]
    return {
        "schema": "omnisu.preinstall.manifest.v1",
        "bundleName": bundle_name,
        "target_hap_path": f"{install_dir.rstrip('/')}/{hap_filename}",
        "deployment": {
            "dir_path": install_dir.rstrip("/"),
            "dir_mode": "0755",
            "file_mode": "0644",
            "uid_gid": "0:0",
            "secon": "u:object_r:system_file:s0",
        },
        "trust_chain_summary": {
            "signing_mode": sign_meta.get("signing_mode"),
            "profile_type": sign_meta.get("profile_type"),
            "dist_type": sign_meta.get("dist_type"),
            "apl": sign_meta.get("apl"),
            "app_feature": sign_meta.get("app_feature"),
            "owner_id": sign_meta.get("owner_id"),
            "root_ca_subject_dn": str(root_cert_info["subject_dn"]),
            "root_ca_sha256": str(root_cert_info["sha256"]),
            "leaf_cert_subject_dn": str(app_cert_info["subject_dn"]),
            "leaf_cert_sha256": str(app_cert_info["sha256"]),
        },
        "target_files": {
            "install_list_entry": {
                "path": "/system/etc/app/install_list.json",
                "json_root_type": "object",
                "array_key": "install_list",
            },
            "install_list_capability_entry": {
                "path": "/system/etc/app/install_list_capability.json",
                "json_root_type": "object",
                "array_key": "install_list",
            },
            "install_list_permissions_entry": {
                "path": "/system/etc/app/install_list_permissions.json",
                "json_root_type": "array",
                "array_key": None,
            },
        },
        "install_list_entry": {
            "app_dir": install_dir.rstrip("/"),
            "removable": removable,
        },
        "install_list_capability_entry": {
            "bundleName": bundle_name,
            "app_signature": app_signature,
            "singleton": True,
            "removable": removable,
            "keepAlive": False,
        },
        "install_list_permissions_entry": {
            "bundleName": bundle_name,
            "app_signature": app_signature,
            "permissions": perms_entries,
        },
    }


def verify_zip_and_alignment(hap_path: Path) -> dict[str, int]:
    raw = hap_path.read_bytes()
    with zipfile.ZipFile(hap_path, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise RuntimeError(f"ZIP integrity failed on entry: {bad}")
        if zf.comment:
            raise RuntimeError("ZIP EOCD comment must be empty for anti-stuffing compliance")
        offsets: dict[str, int] = {}
        for zi in zf.infolist():
            if (zi.flag_bits & 0x08) != 0:
                raise RuntimeError(f"{zi.filename} uses forbidden data descriptor flag")
            if zi.comment:
                raise RuntimeError(f"{zi.filename} has non-empty entry comment")
            if raw[zi.header_offset:zi.header_offset + 4] != b"PK\x03\x04":
                raise RuntimeError(f"{zi.filename} missing LFH signature")
            fn_len, ex_len = struct.unpack_from("<HH", raw, zi.header_offset + 26)
            lfh_extra = raw[zi.header_offset + 30 + fn_len:zi.header_offset + 30 + fn_len + ex_len]
            if lfh_extra != zi.extra:
                raise RuntimeError(f"{zi.filename} LFH extra disagrees with Central Directory extra")
            data_off = zi.header_offset + 30 + fn_len + ex_len
            offsets[zi.filename] = data_off
            if zi.filename.endswith(".so") or zi.filename == "ets/modules.abc":
                if zi.compress_type != zipfile.ZIP_STORED:
                    raise RuntimeError(f"{zi.filename} must be STORED")
                if data_off % 4096 != 0:
                    raise RuntimeError(f"{zi.filename} not 4 KiB aligned (data_off={data_off})")
            if zi.filename == "resources.index":
                if zi.compress_type != zipfile.ZIP_STORED or data_off % 4 != 0:
                    raise RuntimeError(f"resources.index must be 4B-aligned STORED (off={data_off})")
            if zi.filename == "ets/modules.abc":
                abc_data = zf.read(zi.filename)
                validate_real_panda_abc(abc_data, 1)
            if zi.filename == "module.json":
                mod_in = json.loads(zf.read(zi.filename).decode("utf-8"))
                mod_sec = mod_in.get("module", {})
                if mod_sec.get("mainElement") != "EntryAbility":
                    raise RuntimeError("module.json mainElement must be EntryAbility")
                if mod_sec.get("compileMode") != "esmodule":
                    raise RuntimeError("module.json compileMode must be esmodule")
                abilities = mod_sec.get("abilities", [])
                if not any(
                    a.get("name") == "EntryAbility"
                    and a.get("srcEntry") == "./ets/entryability/EntryAbility.ets"
                    for a in abilities
                ):
                    raise RuntimeError("module.json EntryAbility srcEntry mismatch")
            if zi.filename == "pack.info":
                pi_in = json.loads(zf.read(zi.filename).decode("utf-8"))
                pi_app = pi_in.get("summary", {}).get("app", {})
                pi_mods = pi_in.get("summary", {}).get("modules", [])
                if not pi_app.get("bundleName") or not pi_mods:
                    raise RuntimeError("pack.info missing summary.app.bundleName or summary.modules")
                if pi_mods[0].get("mainAbility") != "EntryAbility":
                    raise RuntimeError("pack.info mainAbility must be EntryAbility")
        for req in (
            "module.json",
            "pack.info",
            "resources.index",
            "ets/modules.abc",
            "libs/arm64-v8a/libomnisu_mgr_napi.so",
            "resources/base/media/app_icon.png",
            "resources/base/media/startIcon.png",
            "resources/base/profile/main_pages.json",
        ):
            if req not in offsets:
                raise RuntimeError(f"Missing required HAP entry: {req}")
        mod_chk = json.loads(zf.read("module.json").decode("utf-8"))
        pi_chk = json.loads(zf.read("pack.info").decode("utf-8"))
        if pi_chk["summary"]["app"]["bundleName"] != mod_chk["app"]["bundleName"]:
            raise RuntimeError("pack.info bundleName disagrees with module.json")
        if pi_chk["summary"]["app"]["version"]["code"] != mod_chk["app"]["versionCode"]:
            raise RuntimeError("pack.info version.code disagrees with module.json")
        if pi_chk["summary"]["app"]["version"]["name"] != mod_chk["app"]["versionName"]:
            raise RuntimeError("pack.info version.name disagrees with module.json")
    return offsets


def build_and_sign_once(
    manager_app_dir: Path | None,
    napi_so: Path | None,
    work_dir: Path,
    key_seed: bytes,
    not_before: str,
    not_after: str,
    es2abc_path: Path | None,
    restool_path: Path | None,
    ark_disasm_path: Path | None,
    target_api_version: int,
    *,
    signing_mode: str = "dev-ca",
    signing_time: str | None = None,
    chain_bundle: dict[str, object] | None = None,
    external_signer: Path | None = None,
    external_cert_dir: Path | None = None,
    resign_in_hap: Path | None = None,
    apl: str = "system_basic",
    profile_type: str = "release",
    dist_type: str = "os_integration",
    app_feature: str | None = None,
    developer_id: str = "omnisu-dev",
    profile_issuer: str | None = None,
) -> tuple[bytes, bytes, str, dict[str, int], dict[str, object]]:
    work_dir.mkdir(parents=True, exist_ok=True)
    unsigned_p = work_dir / "OmniSUManager.unsigned.hap"

    if resign_in_hap is not None:
        raw_in = resign_in_hap.read_bytes()
        unsigned_bytes, stripped_sb = strip_hap_signing_block(raw_in)
        unsigned_p.write_bytes(unsigned_bytes)
        verify_zip_and_alignment(unsigned_p)
        bundle_name, req_perms, native_libs, abc_meta = extract_hap_bundle_meta_and_libs(unsigned_p)
        napi_lib_map = dict(native_libs)
        if "libs/arm64-v8a/libomnisu_mgr_napi.so" not in napi_lib_map:
            raise ValueError("Fail-Closed: --resign-in-hap missing libs/arm64-v8a/libomnisu_mgr_napi.so")
        resign_napi_meta = validate_ohos_napi_so(
            napi_lib_map["libs/arm64-v8a/libomnisu_mgr_napi.so"],
            "libs/arm64-v8a/libomnisu_mgr_napi.so",
        )
        build_meta: dict[str, object] = {
            "abc": abc_meta,
            "napi_so": resign_napi_meta,
            "ets_sources": [],
            "resources_compiler": "preserved_from_input_hap",
            "ark_disasm_closure": {"verified": False},
            "resign_source_had_signing_block": stripped_sb,
        }
        if ark_disasm_path is not None:
            with zipfile.ZipFile(unsigned_p, "r") as zf:
                abc_bytes = zf.read("ets/modules.abc")
                hap_so_entries = {
                    z.filename for z in zf.infolist()
                    if z.filename.startswith("libs/") and z.filename.endswith(".so")
                }
            build_meta["ark_disasm_closure"] = verify_abc_with_ark_disasm(
                abc_bytes, ark_disasm_path, hap_so_entries, 1, work_dir
            )
    else:
        if manager_app_dir is None or napi_so is None or es2abc_path is None:
            raise ValueError("manager_app_dir, napi_so, and es2abc_path are required in full build mode")
        _, build_meta = build_deterministic_unsigned_hap(
            manager_app_dir,
            napi_so,
            unsigned_p,
            es2abc_path,
            restool_path,
            ark_disasm_path,
            target_api_version,
            work_dir,
        )
        unsigned_bytes = unsigned_p.read_bytes()
        app_j = json.loads((manager_app_dir / "AppScope/app.json5").read_text(encoding="utf-8"))
        mod_j = json.loads((manager_app_dir / "entry/src/main/module.json5").read_text(encoding="utf-8"))
        bundle_name = app_j["app"]["bundleName"]
        req_perms = [
            p["name"]
            for p in mod_j.get("module", {}).get("requestPermissions", [])
            if isinstance(p, dict) and isinstance(p.get("name"), str) and p["name"]
        ]
        native_libs = [("libs/arm64-v8a/libomnisu_mgr_napi.so", napi_so.read_bytes())]

    signed_p = work_dir / "OmniSUManager.signed.hap"
    if signing_mode == "dev-ca":
        signed_bytes, root_der, leaf_sha, sign_meta = sign_hap_v3_deterministic(
            unsigned_bytes,
            bundle_name,
            key_seed,
            not_before,
            not_after,
            requested_permissions=req_perms,
            native_libs=native_libs,
            signing_time=signing_time,
            apl=apl,
            profile_type=profile_type,
            dist_type=dist_type,
            app_feature=app_feature,
            developer_id=developer_id,
            profile_issuer=profile_issuer or "OmniSU Test CA",
        )
        signed_p.write_bytes(signed_bytes)
    elif signing_mode == "device-trusted":
        if chain_bundle is None:
            raise ValueError("chain_bundle is required for device-trusted signing mode")
        if external_signer is not None:
            if external_cert_dir is None:
                raise ValueError("external_cert_dir is required when external_signer is configured")
            signed_bytes, root_der, leaf_sha, sign_meta = sign_hap_v3_with_external_signer(
                unsigned_p,
                signed_p,
                bundle_name,
                chain_bundle,
                external_signer,
                external_cert_dir,
                len(native_libs),
                apl=apl,
                profile_type=profile_type,
                dist_type=dist_type,
                app_feature=app_feature,
            )
        else:
            signed_bytes, root_der, leaf_sha, sign_meta = sign_hap_v3_with_external_chain(
                unsigned_bytes,
                bundle_name,
                chain_bundle,
                requested_permissions=req_perms,
                native_libs=native_libs,
                apl=apl,
                profile_type=profile_type,
                dist_type=dist_type,
                app_feature=app_feature,
                developer_id=developer_id,
                profile_issuer=profile_issuer,
            )
            signed_p.write_bytes(signed_bytes)
    else:
        raise ValueError(f"Unsupported signing mode: {signing_mode!r}")

    build_meta["bundle_name"] = bundle_name
    build_meta["requested_permissions"] = sorted(set(req_perms))
    build_meta["signing"] = sign_meta
    offsets = verify_zip_and_alignment(signed_p)
    return signed_bytes, root_der, leaf_sha, offsets, build_meta


def _resolve_signing_mode(cli_mode: str | None) -> str:
    if cli_mode is not None:
        if cli_mode not in SUPPORTED_SIGNING_MODES:
            raise ValueError(f"Fail-Closed: invalid --signing-mode {cli_mode!r}")
        return cli_mode
    env_mode = os.environ.get("OMNISU_SIGNING_MODE")
    if env_mode is not None:
        m = env_mode.strip()
        if m not in SUPPORTED_SIGNING_MODES:
            raise ValueError(
                f"Fail-Closed: invalid OMNISU_SIGNING_MODE={env_mode!r} "
                f"(expected one of {SUPPORTED_SIGNING_MODES})"
            )
        return m
    ambient_ext = [k for k in EXTERNAL_SIGNING_ENV_VARS if k in os.environ]
    if ambient_ext:
        raise ValueError(
            f"Fail-Closed: external signing env var(s) {', '.join(ambient_ext)} are set without "
            "--signing-mode or OMNISU_SIGNING_MODE (pass --signing-mode device-trusted or explicitly "
            "--signing-mode dev-ca to prevent silent downgrade)"
        )
    return "dev-ca"


def _resolve_optional_file_env(explicit: str | None, env_key: str, flag_name: str) -> Path | None:
    if explicit is not None:
        if not explicit.strip():
            raise ValueError(f"Fail-Closed: explicit {flag_name} must not be empty")
        p = Path(explicit.strip()).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Fail-Closed: {flag_name} file not found: {p}")
        return p
    if env_key in os.environ:
        val = os.environ.get(env_key, "").strip()
        if not val:
            raise ValueError(f"Fail-Closed: environment variable {env_key} is set but empty")
        p = Path(val).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Fail-Closed: {env_key} file not found: {p}")
        return p
    return None


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Deterministic OmniSUManager.hap builder (real es2abc + restool) & HAP v3.2 signer."
    )
    ap.add_argument("--manager-app-dir", help="Path to manager-app/ directory (defaults to repo manager-app).")
    ap.add_argument("--napi-so", help="Path to compiled ARM64 libomnisu_mgr_napi.so (required unless --resign-in-hap).")
    ap.add_argument("--resign-in-hap", help="Optional existing signed/unsigned HAP to strip and re-sign deterministically.")
    ap.add_argument("--out-hap", required=True, help="Output path for signed OmniSUManager.hap.")
    ap.add_argument("--out-root-ca", required=True, help="Output path for DER trust anchor root CA.")
    ap.add_argument("--out-report", help="Optional JSON build report path.")
    ap.add_argument("--out-preinstall-config", help="Optional JSON output for minimal BMS preinstall manifest entries.")
    ap.add_argument("--work-dir", required=True, help="Scratch work directory on NVMe (never /tmp).")
    ap.add_argument("--es2abc", help="Path to real OpenHarmony es2abc compiler (or OMNISU_ES2ABC / ES2ABC).")
    ap.add_argument("--restool", help="Path to real OpenHarmony restool (or OMNISU_RESTOOL / RESTOOL; required by default).")
    ap.add_argument("--ark-disasm", help="Optional path to OpenHarmony ark_disasm (or OMNISU_ARK_DISASM / ARK_DISASM).")
    ap.add_argument("--tools-dir", help="Optional OpenHarmony tools directory containing es2abc/restool.")
    ap.add_argument("--require-restool", action="store_true",
                    help="Explicitly require restool (default behavior; kept for CLI compatibility).")
    ap.add_argument("--allow-minimal-resources", action="store_true",
                    help="Opt-in escape hatch to permit minimal synthetic resources.index when restool is absent.")
    ap.add_argument("--target-api-version", type=int, default=DEFAULT_TARGET_API_VERSION,
                    help="Target API version passed to es2abc (default: 12 for ark12.0.2.0).")
    ap.add_argument("--signing-mode", choices=SUPPORTED_SIGNING_MODES, default=None,
                    help="Signing mode: 'dev-ca' (offline deterministic test CA) or 'device-trusted' (external key chain).")
    ap.add_argument("--signing-key-dir",
                    help="External trusted key/cert directory for --signing-mode device-trusted (or OMNISU_SIGNING_KEY_DIR).")
    ap.add_argument("--cert-prefix",
                    help="Optional filename prefix in --signing-key-dir (or OMNISU_SIGNING_CERT_PREFIX).")
    ap.add_argument("--root-ca-cert", help="Explicit external Root CA certificate PEM path.")
    ap.add_argument("--sub-ca-cert", help="Explicit external SubCA certificate PEM path.")
    ap.add_argument("--app-cert", help="Explicit external App Signing leaf certificate PEM path.")
    ap.add_argument("--app-key", help="Explicit external App Signing EC P-256 private key PEM path.")
    ap.add_argument("--profile-cert", help="Explicit external Profile Signing leaf certificate PEM path.")
    ap.add_argument("--profile-key", help="Explicit external Profile Signing EC P-256 private key PEM path.")
    ap.add_argument("--external-signer",
                    help="Optional external HAP v3.2 signer binary for --signing-mode device-trusted (or OMNISU_EXTERNAL_HAP_SIGNER).")
    ap.add_argument("--trusted-root-ca-json",
                    help="Optional device trusted_root_ca.json to enforce root CA match (or OMNISU_TRUSTED_ROOT_CA_JSON).")
    ap.add_argument("--trusted-apps-sources-json",
                    help="Optional device trusted_apps_sources.json to enforce full 4-DN match (or OMNISU_TRUSTED_APPS_SOURCES_JSON).")
    ap.add_argument("--apl", choices=SUPPORTED_APLS, default="system_basic",
                    help="Provisioning profile APL level (default: system_basic).")
    ap.add_argument("--profile-type", choices=SUPPORTED_PROFILE_TYPES, default="release",
                    help="Provisioning profile type: release or debug (default: release).")
    ap.add_argument("--dist-type", default="os_integration",
                    help="Provisioning profile app-distribution-type (default: os_integration).")
    ap.add_argument("--app-feature", help="Provisioning profile app-feature override (default: derived from --apl).")
    ap.add_argument("--developer-id", default=None,
                    help=f"Provisioning profile bundle-info.developer-id (default: {DEFAULT_DEVELOPER_ID}).")
    ap.add_argument("--profile-issuer", help="Provisioning profile issuer string override.")
    ap.add_argument("--key-seed", default=None,
                    help="Deterministic test key derivation seed (dev-ca mode only).")
    ap.add_argument("--not-before", default=None, help="DER UTCTime/GeneralizedTime notBefore (dev-ca mode only).")
    ap.add_argument("--not-after", default=None, help="DER UTCTime/GeneralizedTime notAfter (dev-ca mode only).")
    ap.add_argument("--signing-time", help="Optional deterministic CMS signingTime (YYMMDDHHMMSSZ).")
    args = ap.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    signing_mode = _resolve_signing_mode(args.signing_mode)
    out_hap = Path(args.out_hap).resolve()
    out_ca = Path(args.out_root_ca).resolve()
    work_dir = Path(args.work_dir).resolve()

    for bad in ("/tmp", "/var/tmp", "/dev/shm"):
        if str(work_dir) == bad or str(work_dir).startswith(bad + "/"):
            raise ValueError(f"--work-dir must not reside under {bad}: {work_dir}")

    resign_in_hap: Path | None = None
    mgr_dir: Path | None = None
    napi_so: Path | None = None
    if args.resign_in_hap is not None:
        if any(
            x is not None
            for x in (
                args.manager_app_dir,
                args.napi_so,
                args.es2abc,
                args.restool,
                args.tools_dir,
            )
        ) or args.require_restool or args.allow_minimal_resources:
            raise ValueError(
                "Fail-Closed: --resign-in-hap cannot be combined with from-source build options "
                "(--manager-app-dir/--napi-so/--es2abc/--restool/--tools-dir/--require-restool/--allow-minimal-resources)"
            )
        if not args.resign_in_hap.strip():
            raise ValueError("Fail-Closed: --resign-in-hap must not be empty")
        resign_in_hap = Path(args.resign_in_hap).expanduser().resolve()
        if not resign_in_hap.is_file():
            raise FileNotFoundError(f"Fail-Closed: --resign-in-hap not found: {resign_in_hap}")
    else:
        if not args.napi_so:
            raise ValueError("Fail-Closed: --napi-so is required unless --resign-in-hap is specified")
        mgr_dir = Path(args.manager_app_dir).resolve() if args.manager_app_dir else (repo_root / "manager-app")
        napi_so = Path(args.napi_so).resolve()
        if not napi_so.is_file():
            raise FileNotFoundError(f"libomnisu_mgr_napi.so not found: {napi_so}")

    has_ext_key_args = any(
        x is not None
        for x in (
            args.signing_key_dir,
            args.cert_prefix,
            args.root_ca_cert,
            args.sub_ca_cert,
            args.app_cert,
            args.app_key,
            args.profile_cert,
            args.profile_key,
            args.external_signer,
        )
    )
    if signing_mode == "dev-ca":
        if has_ext_key_args:
            raise ValueError(
                "Fail-Closed: external key/signer options require --signing-mode device-trusted "
                "(refusing silent fallback to dev-ca)"
            )
        eff_not_before = args.not_before if args.not_before is not None else DEFAULT_NOT_BEFORE
        eff_not_after = args.not_after if args.not_after is not None else DEFAULT_NOT_AFTER
        eff_key_seed = args.key_seed if args.key_seed is not None else "omnisu-manager-deterministic-s4-seed-v1"
        nb_ep = parse_der_time_epoch(eff_not_before)
        na_ep = parse_der_time_epoch(eff_not_after)
        if nb_ep > na_ep:
            raise ValueError(
                f"Invalid validity window: --not-before ({eff_not_before}) > --not-after ({eff_not_after})"
            )
        if args.signing_time is not None:
            st_ep = parse_der_time_epoch(args.signing_time)
            if st_ep < nb_ep or st_ep > na_ep:
                raise ValueError(
                    f"Invalid --signing-time ({args.signing_time}): outside [{eff_not_before}, {eff_not_after}]"
                )
        trusted_root_json = _resolve_optional_file_env(
            args.trusted_root_ca_json, "OMNISU_TRUSTED_ROOT_CA_JSON", "--trusted-root-ca-json"
        )
        trusted_sources_json = _resolve_optional_file_env(
            args.trusted_apps_sources_json, "OMNISU_TRUSTED_APPS_SOURCES_JSON", "--trusted-apps-sources-json"
        )
        if trusted_root_json is not None or trusted_sources_json is not None:
            # Synthesize dev-ca certs to verify against requested trust store (expected to fail-closed if untrusted)
            _d_root = _derive_scalar(eff_key_seed.encode("utf-8"), b"root_ca")
            _dn_root = build_x509_name("OmniSU", "OmniSU Root CA")
            _root_der, _ = build_x509_cert_v3(
                0x1001, _dn_root, _dn_root, eff_not_before, eff_not_after,
                _d_root, _d_root, True, 1, 0x06, 1, None,
            )
            _root_parsed = parse_x509_cert_der(_root_der, "dev_ca_root")
            if trusted_root_json is not None:
                verify_against_trusted_root_ca_json(_root_parsed, trusted_root_json)
            if trusted_sources_json is not None:
                raise ValueError(
                    "Fail-Closed: --trusted-apps-sources-json cannot match offline dev-ca certificates "
                    "(use --signing-mode device-trusted)"
                )
        chain_bundle = None
        external_signer_path = None
        external_cert_dir = None
    else:
        if args.key_seed is not None or args.not_before is not None or args.not_after is not None:
            raise ValueError(
                "Fail-Closed: --key-seed/--not-before/--not-after are only valid in --signing-mode dev-ca "
                "(external certificates define their own keys and validity)"
            )
        eff_not_before = DEFAULT_NOT_BEFORE
        eff_not_after = DEFAULT_NOT_AFTER
        eff_key_seed = ""
        key_paths, external_cert_dir, _ = resolve_external_key_paths(
            args.signing_key_dir,
            args.cert_prefix,
            root_ca_cert=args.root_ca_cert,
            sub_ca_cert=args.sub_ca_cert,
            app_cert=args.app_cert,
            app_key=args.app_key,
            profile_cert=args.profile_cert,
            profile_key=args.profile_key,
        )
        trusted_root_json = _resolve_optional_file_env(
            args.trusted_root_ca_json, "OMNISU_TRUSTED_ROOT_CA_JSON", "--trusted-root-ca-json"
        )
        trusted_sources_json = _resolve_optional_file_env(
            args.trusted_apps_sources_json, "OMNISU_TRUSTED_APPS_SOURCES_JSON", "--trusted-apps-sources-json"
        )
        chain_bundle = load_and_validate_external_chain(
            key_paths,
            args.profile_type,
            args.signing_time,
            trusted_root_ca_json=trusted_root_json,
            trusted_apps_sources_json=trusted_sources_json,
        )
        ext_signer_raw = args.external_signer
        if ext_signer_raw is None and "OMNISU_EXTERNAL_HAP_SIGNER" in os.environ:
            ev = os.environ.get("OMNISU_EXTERNAL_HAP_SIGNER", "").strip()
            if not ev:
                raise ValueError("Fail-Closed: OMNISU_EXTERNAL_HAP_SIGNER is set but empty")
            ext_signer_raw = ev
        external_signer_path = None
        if ext_signer_raw is not None:
            if not ext_signer_raw.strip():
                raise ValueError("Fail-Closed: --external-signer must not be empty")
            external_signer_path = Path(ext_signer_raw.strip()).expanduser().resolve()
            if not _is_executable_file(external_signer_path):
                raise FileNotFoundError(
                    f"Fail-Closed: --external-signer missing or not executable: {external_signer_path}"
                )
            if external_cert_dir is None or any(
                x is not None
                for x in (
                    args.root_ca_cert, args.sub_ca_cert, args.app_cert,
                    args.app_key, args.profile_cert, args.profile_key,
                )
            ):
                raise ValueError(
                    "Fail-Closed: --external-signer requires --signing-key-dir without per-file overrides"
                )
            if args.developer_id is not None or args.profile_issuer is not None:
                raise ValueError(
                    "Fail-Closed: --developer-id/--profile-issuer cannot be combined with --external-signer "
                    "(omit these overrides or use the built-in external PEM engine)"
                )

    eff_developer_id = args.developer_id if args.developer_id is not None else DEFAULT_DEVELOPER_ID

    search_roots = [repo_root, Path.cwd()]
    es2abc_path: Path | None = None
    restool_path: Path | None = None
    ark_disasm_path: Path | None = None
    if resign_in_hap is None:
        es2abc_path = resolve_es2abc(args.es2abc, args.tools_dir, search_roots)
        require_restool = args.require_restool or (not args.allow_minimal_resources)
        restool_path = resolve_optional_tool(
            "restool",
            args.restool,
            ("OMNISU_RESTOOL", "RESTOOL"),
            args.tools_dir,
            es2abc_path,
            search_roots,
            required=require_restool,
        )
        ark_disasm_path = resolve_optional_tool(
            "ark_disasm",
            args.ark_disasm,
            ("OMNISU_ARK_DISASM", "ARK_DISASM"),
            args.tools_dir,
            es2abc_path,
            search_roots,
            required=False,
        )
    elif args.ark_disasm is not None:
        p = Path(args.ark_disasm).expanduser().resolve()
        if not _is_executable_file(p):
            raise FileNotFoundError(f"Fail-Closed: explicit --ark-disasm missing or not executable: {p}")
        ark_disasm_path = p

    seed = eff_key_seed.encode("utf-8")
    r1_dir = work_dir / "r1"
    r2_dir = work_dir / "r2"
    for d in (r1_dir, r2_dir):
        if d.exists():
            shutil.rmtree(d)

    try:
        hap1, ca1, leaf1, off1, meta1 = build_and_sign_once(
            mgr_dir, napi_so, r1_dir, seed, eff_not_before, eff_not_after,
            es2abc_path, restool_path, ark_disasm_path, args.target_api_version,
            signing_mode=signing_mode,
            signing_time=args.signing_time,
            chain_bundle=chain_bundle,
            external_signer=external_signer_path,
            external_cert_dir=external_cert_dir,
            resign_in_hap=resign_in_hap,
            apl=args.apl,
            profile_type=args.profile_type,
            dist_type=args.dist_type,
            app_feature=args.app_feature,
            developer_id=eff_developer_id,
            profile_issuer=args.profile_issuer,
        )
        hap2, ca2, leaf2, _, meta2 = build_and_sign_once(
            mgr_dir, napi_so, r2_dir, seed, eff_not_before, eff_not_after,
            es2abc_path, restool_path, ark_disasm_path, args.target_api_version,
            signing_mode=signing_mode,
            signing_time=args.signing_time,
            chain_bundle=chain_bundle,
            external_signer=external_signer_path,
            external_cert_dir=external_cert_dir,
            resign_in_hap=resign_in_hap,
            apl=args.apl,
            profile_type=args.profile_type,
            dist_type=args.dist_type,
            app_feature=args.app_feature,
            developer_id=eff_developer_id,
            profile_issuer=args.profile_issuer,
        )

        sha1 = hashlib.sha256(hap1).hexdigest()
        sha2 = hashlib.sha256(hap2).hexdigest()
        if sha1 != sha2 or hap1 != hap2:
            raise RuntimeError(f"Clean R1 != R2 for OmniSUManager.hap: {sha1} vs {sha2}")
        if ca1 != ca2 or leaf1 != leaf2:
            raise RuntimeError("Root CA or leaf cert non-deterministic!")
        if meta1["abc"] != meta2["abc"]:
            raise RuntimeError("Compiled ets/modules.abc non-deterministic between R1 and R2!")

        out_hap.parent.mkdir(parents=True, exist_ok=True)
        out_ca.parent.mkdir(parents=True, exist_ok=True)
        out_hap.write_bytes(hap2)
        out_ca.write_bytes(ca2)
        out_hap.chmod(0o644)
        out_ca.chmod(0o644)

        if signing_mode == "device-trusted":
            if chain_bundle is None:
                raise ValueError("chain_bundle is required for device-trusted report generation")
            rep_nb = str(chain_bundle["app"]["not_before_str"])
            rep_na = str(chain_bundle["app"]["not_after_str"])
            app_cert_info_for_pre = chain_bundle["app"]
            root_cert_info_for_pre = chain_bundle["root"]
        else:
            rep_nb = eff_not_before
            rep_na = eff_not_after
            # Extract leaf cert info from signed HAP AppSig or parse from dev-ca root/leaf if preinstall config requested
            app_cert_info_for_pre = None
            root_cert_info_for_pre = parse_x509_cert_der(ca2, "dev_ca_root_der")

        preinstall_cfg_path: str | None = None
        if args.out_preinstall_config:
            if app_cert_info_for_pre is None:
                # Extract leaf distribution/development cert PEM from Profile JSON inside signed HAP
                eocd_off = len(hap2) - 22
                cd_off = struct.unpack_from("<I", hap2, eocd_off + 16)[0]
                sb_cnt, sb_sz, _, _ = struct.unpack_from("<IQ16sI", hap2, cd_off - 32)
                sb_start = cd_off - sb_sz
                prof_cms_der = b""
                for idx in range(sb_cnt):
                    bt, bl, bo = struct.unpack_from("<III", hap2, sb_start + idx * 12)
                    if bt == 0x20000002:
                        prof_cms_der = hap2[sb_start + bo : sb_start + bo + bl]
                        break
                # Strictly parse leaf cert from CMS SignedData encapContentInfo -> profile JSON
                _, prof_ec = parse_cms_signed_data_certs_and_econtent(prof_cms_der, "signed_hap Profile")
                if not prof_ec:
                    raise RuntimeError("Fail-Closed: Profile CMS missing encapsulated profile JSON")
                prof_obj = json.loads(prof_ec.decode("utf-8"))
                bi = prof_obj["bundle-info"]
                leaf_pem = bi.get("distribution-certificate") or bi.get("development-certificate")
                _, leaf_der_bytes = pem_to_der(leaf_pem, ("CERTIFICATE",), "profile_leaf_cert")
                app_cert_info_for_pre = parse_x509_cert_der(leaf_der_bytes, "profile_leaf_cert")
            if not (isinstance(app_cert_info_for_pre, dict) and isinstance(root_cert_info_for_pre, dict)):
                raise TypeError("Preinstall config requires parsed app and root certificate dicts")
            pre_cfg = build_preinstall_config(
                str(meta2["bundle_name"]),
                app_cert_info_for_pre,
                root_cert_info_for_pre,
                list(meta2["requested_permissions"]),
                dict(meta2["signing"]),
            )
            pre_p = Path(args.out_preinstall_config).resolve()
            pre_p.parent.mkdir(parents=True, exist_ok=True)
            pre_p.write_text(json.dumps(pre_cfg, indent=2) + "\n", encoding="utf-8")
            pre_p.chmod(0o644)
            preinstall_cfg_path = str(pre_p)

        report = {
            "passed": True,
            "signing_mode": signing_mode,
            "resign_mode": resign_in_hap is not None,
            "hap_path": str(out_hap),
            "hap_bytes": len(hap2),
            "hap_sha256": sha2,
            "r1_eq_r2": True,
            "root_ca_sha256": hashlib.sha256(ca2).hexdigest(),
            "leaf_cert_sha256": leaf2,
            "not_before": rep_nb,
            "not_after": rep_na,
            "testzip_ok": True,
            "abc_compiler": "preserved_from_input_hap" if resign_in_hap is not None else "es2abc",
            "target_api_version": args.target_api_version,
            "resources_compiler": meta2["resources_compiler"],
            "ets_sources": meta2["ets_sources"],
            "abc": meta2["abc"],
            "napi_so": meta2["napi_so"],
            "signing": meta2["signing"],
            "ark_disasm_closure": meta2["ark_disasm_closure"],
            "preinstall_config_path": preinstall_cfg_path,
            "page_aligned_4k": {
                "libs/arm64-v8a/libomnisu_mgr_napi.so": {
                    "data_offset": off1["libs/arm64-v8a/libomnisu_mgr_napi.so"],
                    "mod_4096": off1["libs/arm64-v8a/libomnisu_mgr_napi.so"] % 4096,
                },
                "ets/modules.abc": {
                    "data_offset": off1["ets/modules.abc"],
                    "mod_4096": off1["ets/modules.abc"] % 4096,
                },
            },
        }
        if args.out_report:
            rep_p = Path(args.out_report).resolve()
            rep_p.parent.mkdir(parents=True, exist_ok=True)
            rep_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
        return 0
    finally:
        for d in (r1_dir, r2_dir):
            if d.exists():
                shutil.rmtree(d)


if __name__ == "__main__":
    raise SystemExit(main())

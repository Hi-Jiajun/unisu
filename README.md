**English** | [简体中文](README.zh-CN.md)

# UniSU: Native Kernel-Backed Policy & Runtime Extension Stack for OpenHarmony / HarmonyOS NEXT

[![CI](https://github.com/Hi-Jiajun/unisu/actions/workflows/ci.yml/badge.svg)](https://github.com/Hi-Jiajun/unisu/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/Hi-Jiajun/unisu?include_prereleases&label=Release)](https://github.com/Hi-Jiajun/unisu/releases) [![License: Multi-license](https://img.shields.io/badge/License-Multi--license-2563eb)](LICENSE) [![Docs Portal](https://img.shields.io/badge/Docs-UniOHOS_Portal-0A59F7)](https://uniohos.github.io/docs/architecture/security-and-power)

> **Official Documentation**: [Security, SELinux & Power Architecture — UniOHOS Docs Portal](https://uniohos.github.io/docs/architecture/security-and-power)  
> **Strict License Isolation**: Kernel components (`kmod/`) are `GPL-2.0-only`, while userspace components (`userspace/`, `spawnisk/`, `arkposed/`, `manager-app/`) are `Apache-2.0` communicating strictly over standard UAPI / sockets.

`UniSU` is an independent open-source privilege governance and runtime extension stack designed for unlocked ARM64 devices running Linux 6.x GKI kernels with OpenHarmony / HarmonyOS NEXT (`aarch64-linux-ohos` musl userland).

---

## 1. Repository Structure & License Isolation

| Directory | License | Role |
| :--- | :--- | :--- |
| [`kmod/`](kmod/) | `GPL-2.0-only` | Zero-GOT Linux 6.x KMI companion kernel module (`unisu_kmod.ko`), live SELinux domain resolver, pure-C HAP cryptographic verifier, RCU profile tables, and optional SRCU thin-hook patches. |
| [`include/`](include/) | Dual / `Linux-syscall-note` | Syscall UAPI (`unisu_uapi.h` under `GPL-2.0 WITH Linux-syscall-note`) and dual-licensed (`Apache-2.0 OR GPL-2.0-only`) portable HAP CMS/crypto/core headers. |
| [`userspace/`](userspace/) | `Apache-2.0` | Concurrent `AF_UNIX` `SO_PEERCRED` credential broker, minimal leaf-subtree Systemless engine, `stage_libs.erofs` runtime, and TSan-clean `/dev/__parameters__` seqlock `resetprop`. |
| [`spawnisk/`](spawnisk/) | `Apache-2.0` | Native OpenHarmony `AddAppSpawnHook` stage loader with per-bundle scope isolation, APS2 ELF decoder, and ARM64 `BTI c + PACIBSP` inline hook engine. |
| [`arkposed/`](arkposed/) & [`manager-app/`](manager-app/) | `Apache-2.0` | Dual-Track `ArkPosed` runtime (ELF PLT/GOT + Panda `.abc` bytecode splicing), `@uniohos/arkposed-api`, and deterministic Stage API 26 Manager HAP builder. |
| [`selinux/`](selinux/), [`tests/`](tests/) & [`scripts/`](scripts/) | `Apache-2.0` | Declarative `unisu_root.cil`, standalone CIL verifier (`verify_selinux_cil.py`), host test suites, and hygiene gate (`check_hygiene.py`). |

---

## 2. Architecture Overview

1. **Kernel Policy, SELinux Bridge & Mount Registry (`kmod/unisu_kmod.ko`, `GPL-2.0-only`)**:
   - Built strictly against standard exported Linux 6.x KMI symbols (`GOT relocations == 0`, compatible with Clang KCFI, ARM64 BTI, and Shadow Call Stack).
   - Provides a `prctl -> anon_inode_getfd` control channel, optional SRCU thin-hook kernel patch (`kmod/patches/`), declarative `selinux/unisu_root.cil` + live domain resolver (`kmod/unisu_sepolicy.c`), constant-time pure-C HAP v2/v3 CMS/X.509 cryptographic signature verifier (`include/unisu_hap_crypto.h`, `include/unisu_hap_cms.h`), RCU profile & mount tables, and monotonic boottime 4-mode `HDC Direct Root` state (`OFF` / `TTL` / `BOOT` / `PERMANENT`).
2. **Concurrent Credential Broker, Systemless Engine, `stage_libs.erofs` & Native `resetprop` (`userspace/unisu`, `Apache-2.0`)**:
   - Concurrent `fork()`-per-session `AF_UNIX` `SO_PEERCRED` broker with client-disconnect cleanup and `HMAC-SHA256` authenticated persistence (`hdc_mode.conf`, `profiles.conf`).
   - Minimal leaf-subtree Systemless engine protecting partition roots and `Tier-0` shared-library directories from OverlayFS, supporting `.replace` masking, symlinks, integrity-verified `stage_libs.erofs` lifecycle runtime, and 2-strike Safe-Mode fuse.
   - C11/TSan data-race-free `/dev/__parameters__` seqlock `resetprop` engine.
3. **`Spawnisk` AppSpawn Stage Plugin, `ArkPosed` Dual-Track Engine & Deterministic Manager HAP (`spawnisk/`, `arkposed/`, `manager-app/`, `Apache-2.0`)**:
   - Native OpenHarmony `AddAppSpawnHook` stage loader with per-bundle scope isolation, `(dev, ino)` ELF PLT/GOT + `DT_ANDROID_RELA` APS2 decoder (`include/unisu_elf_aps2.h`), and ARM64 `BTI c + PACIBSP` inline hook engine.
   - Dual-Track `ArkPosed` runtime (`arkposed/arkposed_runtime.c`, `arkposed/arkposed_dual_track.c`) supporting ELF PLT/GOT N-API/ArkCompiler interception, Panda `.abc` bytecode splicing, ArkTS SDK (`@uniohos/arkposed-api`), and deterministic Stage API 26 Manager HAP builder (`scripts/build_manager_hap.py`).

---

## 3. Quick Start (30-Second Host Verification)

```bash
make hygiene && make host-test
python3 -B scripts/verify_selinux_cil.py --cil selinux/unisu_root.cil --standalone
```

---

## 4. Upstream & Downstream Ecosystem

- **Official Documentation Portal**: [Security & Power Architecture](https://uniohos.github.io/docs/architecture/security-and-power)
- **UniOHOS Core & Silicon Kernel**: [`UniOHOS/core`](https://github.com/UniOHOS/core), [`UniOHOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/UniOHOS-Devices/xiaomi-xring-o1-kernel)
- **DeviceTree & GKI Verification**: [`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree) and [`UniOHOS/gki-sdk`](https://github.com/UniOHOS/gki-sdk)

---

## 5. License & Compliance

- `kmod/`: `GPL-2.0-only` ([`LICENSES/GPL-2.0-only.txt`](LICENSES/GPL-2.0-only.txt)); `include/unisu_uapi.h` under `GPL-2.0 WITH Linux-syscall-note`; `include/unisu_core_logic.h`, `include/unisu_hap_crypto.h`, `include/unisu_hap_cms.h` dual-licensed `Apache-2.0 OR GPL-2.0-only`.
- `userspace/`, `spawnisk/`, `arkposed/`, `manager-app/`, `selinux/`, `tests/`, `scripts/`, documentation: `Apache-2.0` ([`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt)); see [`LICENSE`](LICENSE).
- **Compliance & Contributing**: Source and configuration only (zero proprietary binaries); commits require DCO 1.1 sign-off (`git commit -s`). See [`LEGAL.md`](https://github.com/UniOHOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/UniOHOS/.github/blob/main/CONTRIBUTING.md).

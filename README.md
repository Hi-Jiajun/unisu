# UniSU: Native Kernel-Backed Policy & Runtime Extension Stack for OpenHarmony / HarmonyOS NEXT

[中文说明 (Chinese Documentation)](./README.zh-CN.md)

`UniSU` is a clean-room, native privilege governance and runtime extension stack designed for unlocked ARM64 devices running Linux 6.x GKI kernels with OpenHarmony / HarmonyOS NEXT (`aarch64-linux-ohos` musl userland).

> **Project Maturity & Honest Implementation Status (S0 Baseline)**
> This repository is actively progressing through an evidence-gated engineering queue (`S0 -> S4`):
> - **Implemented & Verified Offline (Host 3-Mode Sanitizers + 4-Core SMP QEMU Linux 6.x)**: `0-GOT` KMI-clean kernel policy store (`kmod/unisu_kmod.ko`), UAPI v2 (`prctl` + `anon_inode` contract definitions), FIPS 180-4 / RFC 2104 `HMAC-SHA256` persisted configuration (`hdc_mode.conf` & `profiles.conf`), concurrent `AF_UNIX` `SO_PEERCRED` broker (`userspace/unisu`), minimal leaf-subtree Systemless engine with `.replace` masking and `#00-C` `Tier-0` OverlayFS protection, C11/TSan data-race-free `/dev/__parameters__` seqlock `resetprop`, `Spawnisk` AppSpawn stage plugin loader & ELF GOT/PLT binding, and `ArkPosed` thread-safe retry-capable Onion Interceptor Chain (`ExceptionMode.PROTECTIVE` / `PASSTHROUGH`) + Stage API 26 Manager App sources (`com.uniohos.unisu`).
> - **In-Progress / Planned (`S1 -> S4`, Not Yet Real-Device Production Ready)**: In-kernel `prctl -> anon_inode` supercall with anti-stuffing CMS `.hap` certificate verification, in-memory SELinux `policydb` hot-injection for `Enforcing=1`, read-only loop EROFS `stage_libs.erofs` module staging, real `/system/bin/hdcd` direct elevation, `Spawnisk` 4-point zero-FD-leak lifecycle & ARM64 `bti c + pacibsp` Inline Hook, `ArkPosed` live `libruntime.z.so` PLT injection + `FunctionRef` / `mergeAbc` dual-track engine, and signed deterministic `.hap` packaging.

## Architecture Overview

1. **Kernel Policy & Mount Registry (`kmod/unisu_kmod.ko`, `GPL-2.0-only`)**:
   - Built strictly against standard exported Linux 6.x KMI symbols (`GOT relocations == 0`, compatible with Clang KCFI, ARM64 BTI, and Shadow Call Stack).
   - Enforces strict admin-only control access, isolated `u:r:unisu_root:s0` default domain, RCU profile & mount tables, and monotonic boottime 4-mode `HDC Direct Root` state (`OFF` / `TTL` / `BOOT` / `PERMANENT`).
2. **Concurrent Credential Broker, Systemless Engine & Native `resetprop` (`userspace/unisu`, `Apache-2.0`)**:
   - Concurrent `fork()`-per-session `AF_UNIX` `SO_PEERCRED` broker with client-disconnect cleanup (`SIGHUP`/`SIGTERM` to child process group) and `HMAC-SHA256` authenticated persistence (`hdc_mode.conf`, `profiles.conf`).
   - Leaf-subtree Systemless engine protecting partition roots and `Tier-0` shared-library directories from OverlayFS, supporting `.replace` clean masking, symlinks, and 2-strike Safe-Mode fuse.
   - C11/TSan data-race-free `/dev/__parameters__` seqlock `resetprop` engine.
3. **`Spawnisk` AppSpawn / NWebSpawn Stage Plugin & `ArkPosed` Onion Engine (`spawnisk/`, `arkposed/`, `manager-app/`, `Apache-2.0`)**:
   - Native OpenHarmony `AddAppSpawnHook` stage loader with per-bundle scope isolation and `(dev, ino)` ELF dynamic symbol rebinding.
   - Priority-ordered lock-free-snapshot Onion Interceptor Chain (`libarkposed_core.z.so`, API v101) supporting multi-call `proceed()` retries and `ARKPOSED_EXC_PROTECTIVE` fault isolation, paired with strict-mode ArkTS SDK (`@uniohos/arkposed-api`, `export type`) and Stage API 26 Manager App (`ATL3` biometric gate on all non-OFF HDC Root modes).

## Quick Verification

```bash
# Run 15-suite host unit tests (Normal / ASan+UBSan+LSan / TSan compatible)
cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -Iinclude tests/test_unisu_host_suite.c arkposed/arkposed_runtime.c -o test_unisu_host && ./test_unisu_host
```

## License

- `kmod/`: `GPL-2.0-only` (`include/unisu_uapi.h` under `GPL-2.0 WITH Linux-syscall-note`).
- `userspace/`, `spawnisk/`, `arkposed/`, `manager-app/`, `tests/`, `scripts/`, documentation: `Apache-2.0`.

**English** | [简体中文](README.zh-CN.md)

# UniSU: Native Kernel-Backed Policy & Runtime Extension Stack for OpenHarmony / HarmonyOS NEXT

`UniSU` is an independent open-source privilege governance and runtime extension stack designed for unlocked ARM64 devices running Linux 6.x GKI kernels with OpenHarmony / HarmonyOS NEXT (`aarch64-linux-ohos` musl userland).

## Architecture Overview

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

## Quick Verification

```bash
make hygiene && make host-test
python3 -B scripts/verify_selinux_cil.py --cil selinux/unisu_root.cil --standalone
```

## License

- `kmod/`: `GPL-2.0-only` ([`LICENSES/GPL-2.0-only.txt`](LICENSES/GPL-2.0-only.txt)); `include/unisu_uapi.h` under `GPL-2.0 WITH Linux-syscall-note`; `include/unisu_core_logic.h`, `include/unisu_hap_crypto.h`, `include/unisu_hap_cms.h` dual-licensed `Apache-2.0 OR GPL-2.0-only`.
- `userspace/`, `spawnisk/`, `arkposed/`, `manager-app/`, `selinux/`, `tests/`, `scripts/`, documentation: `Apache-2.0` ([`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt)).

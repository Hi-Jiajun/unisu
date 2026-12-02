# UniSU: Native Kernel-Backed Policy & Runtime Extension Stack for OpenHarmony / HarmonyOS NEXT

[中文说明 (Chinese Documentation)](./README.zh-CN.md)

`UniSU` is a clean-room, native privilege governance and runtime extension foundation designed for unlocked ARM64 devices running Linux 6.x GKI kernels with OpenHarmony / HarmonyOS NEXT (`aarch64-linux-ohos` musl userland).

## Key Capabilities (Complete Phase 1 - Phase 4 Stack)

1. **0-GOT KMI-Clean Kernel Policy, Mount Registry & UniKPM Gate (`kmod/unisu_kmod.ko`)**:
   - Built strictly against standard exported Linux 6.x KMI symbols (`misc_register`, RCU hash/list tables, `ktime_get_boottime_ns`, `find_vpid`, `pid_task`, `security_cred_getsecid`, `security_secid_to_secctx` with `struct lsm_context`).
   - Compatible with `CONFIG_CFI=y` (Clang KCFI), `CONFIG_ARM64_BTI_KERNEL=y`, and `CONFIG_SHADOW_CALL_STACK=y` (`GOT relocations == 0`).
2. **Four-Dimensional App Profile Enforcement & Auto-Umount Stealth (`userspace/unisu`)**:
   - Authenticates callers via kernel-enforced `AF_UNIX` `SO_PEERCRED` + `/dev/unisu_ctl` `UNISU_IOC_EVAL_SESSION`, passing standard streams over `SCM_RIGHTS` without requiring any SUID binary on `nosuid` partitions.
   - Applies least-privilege 4D profiles across Mount Namespaces (`CLONE_NEWNS` + automatic `MNT_DETACH` of registered Systemless mounts), AccessToken hooks, SELinux exec attributes, and exact 64-bit Linux capability bounding/ambient sets (`PR_CAPBSET_DROP` + `capset`).
3. **Minimal Leaf-Subtree Systemless Engine, Anti-Bootloop Fuse & Native `resetprop`**:
   - Never mounts `OverlayFS` on partition roots (`/`, `/system`, `/vendor`); automatically selects read-only single-file `MS_BIND` for file replacements and leaf-only `OverlayFS` when new filenames are introduced, paired with a 2-strike `boot_attempt` Safe-Mode fuse.
   - `unisu resetprop` performs C11/TSan data-race-free `MAP_SHARED` seqlock reads and hot-overrides directly on OpenHarmony `/dev/__parameters__` (`ParamTrieHeader` / `ParamTrieNode` / `ParamNode`), including >96-byte `const.*` / `ro.*` expansion.
4. **`Spawnisk` Native AppSpawn / NWebSpawn Stage Extension Engine (`spawnisk/`)**:
   - Registers directly with OpenHarmony `libappspawn_module_engine.so` (`AddAppSpawnHook` at `stage=31, prio=3500` post-sandbox/pre-UID-drop and `stage=33, prio=900` post-UID-drop).
   - Enforces per-bundle scope isolation (`spawnisk/scope.conf`), automatic `MNT_DETACH` for non-scoped apps, `(dev, ino)`-scoped ELF `DT_JMPREL`/`DT_RELA` symbol rebinding, and ARM64 `BTI/PAC`-compatible dispatch adapters.
5. **`ArkPosed` Onion Interceptor Engine & Stage Manager App (`arkposed/`, `manager-app/`)**:
   - Thread-safe priority-ordered Onion Interceptor Chain (`libarkposed_core.z.so`, API v101) with lock-free stack-snapshot `proceed()`, core system daemon hard-exclusion guardrails, Panda `.abc` RFC 1950 `Adler-32` checksum helper, and strict-mode ArkTS SDK (`@uniohos/arkposed-api`).
   - Native Stage Model Manager App (`com.uniohos.unisu`, API 26) backed by `libunisu_mgr_napi.z.so` and `@ohos.userIAM.userAuth` (`ATL3` biometric + PIN secondary verification).
6. **Orthogonal Two-Layer Debug Privilege Control**:
   - **Layer 1 (`Shell UID 2000 su` Profile)**: Keeps `hdcd` unprivileged (`uid=2000`), elevating only explicit `unisu su` invocations.
   - **Layer 2 (`HDC Direct Root Mode`, analogous to `adb root` / `hdc smode`)**: Controlled via `unisu hdc-root {--off | --ttl <sec> [--max-sessions <n>] | --boot | --permanent}`, with monotonic boottime auto-expiry and `FNV-1a64` integrity-checked persistence under `/data/uniohos/unisu/config/hdc_mode.conf`.

## Quick Verification

```bash
# Run 12-suite host unit tests (Normal / ASan+UBSan+LSan / TSan compatible)
cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -Iinclude tests/test_unisu_host_suite.c arkposed/arkposed_runtime.c -o test_unisu_host && ./test_unisu_host
```

## License

- `kmod/`: `GPL-2.0-only` (`include/unisu_uapi.h` under `GPL-2.0 WITH Linux-syscall-note`).
- `userspace/`, `spawnisk/`, `arkposed/`, `manager-app/`, `tests/`, `scripts/`, documentation: `Apache-2.0`.

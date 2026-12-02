# UniSU: Native Kernel-Backed Policy & Runtime Extension Stack for OpenHarmony / HarmonyOS NEXT

[中文说明 (Chinese Documentation)](./README.zh-CN.md)

`UniSU` is a clean-room, native privilege governance and runtime extension foundation designed for unlocked ARM64 devices running Linux 6.x GKI kernels with OpenHarmony / HarmonyOS NEXT (`aarch64-linux-ohos` musl userland).

## Key Capabilities (Phase 1 Foundation)

1. **0-GOT KMI-Clean Kernel Policy & Session Gate (`kmod/unisu_kmod.ko`)**:
   - Built strictly against standard exported Linux 6.x KMI symbols (`misc_register`, RCU hash tables, `ktime_get_boottime_ns`, `find_vpid`, `pid_task`, `security_cred_getsecid`, `security_secid_to_secctx` with `struct lsm_context`).
   - Compatible with `CONFIG_CFI=y` (Clang KCFI), `CONFIG_ARM64_BTI_KERNEL=y`, and `CONFIG_SHADOW_CALL_STACK=y` (`GOT relocations == 0`).
2. **Four-Dimensional App Profile Enforcement (`userspace/unisu`)**:
   - Authenticates callers via kernel-enforced `AF_UNIX` `SO_PEERCRED` + `/dev/unisu_ctl` `UNISU_IOC_EVAL_SESSION`, passing standard streams over `SCM_RIGHTS` without requiring any SUID binary on `nosuid` partitions.
   - Applies least-privilege 4D profiles across Mount Namespaces (`CLONE_NEWNS` / global NS), AccessToken hooks, SELinux exec attributes, and exact 64-bit Linux capability bounding/ambient sets (`PR_CAPBSET_DROP` + `capset`).
3. **Orthogonal Two-Layer Debug Privilege Control**:
   - **Layer 1 (`Shell UID 2000 su` Profile)**: Keeps `hdcd` unprivileged (`uid=2000`), elevating only explicit `unisu su` invocations.
   - **Layer 2 (`HDC Direct Root Mode`, analogous to `adb root` / `hdc smode`)**: Controlled via `unisu hdc-root {--off | --ttl <sec> [--max-sessions <n>] | --boot | --permanent}`, with monotonic boottime auto-expiry and `FNV-1a64` integrity-checked persistence under `/data/uniohos/unisu/config/hdc_mode.conf`.

## Quick Verification

```bash
# Run 3-mode host sanitizer unit tests (Normal / ASan+UBSan+LSan / TSan)
cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -Iinclude tests/test_unisu_host_suite.c -o test_unisu_host && ./test_unisu_host
```

## License

- `kmod/`: `GPL-2.0-only` (`include/unisu_uapi.h` under `GPL-2.0 WITH Linux-syscall-note`).
- `userspace/`, `tests/`, `scripts/`, documentation: `Apache-2.0`.

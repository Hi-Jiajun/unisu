[English](README.md) | **简体中文**

# UniSU：面向 OpenHarmony / HarmonyOS NEXT 的原生内核策略门禁与运行时扩展底座

`UniSU` 是一套面向已解锁 ARM64 设备（Linux 6.x GKI 内核 + `aarch64-linux-ohos` musl 用户态）独立开发的原生特权治理与可扩展运行时底座。

## 核心架构

1. **`0-GOT` 纯标准 KMI 伴侣内核模块与 SELinux 策略桥（`kmod/unisu_kmod.ko`，`GPL-2.0-only`）**：
   - 严守零 GOT 重定位与 KCFI / ARM64 BTI / Shadow Call Stack 兼容；提供 `prctl -> anon_inode_getfd` 控制通道、可选 SRCU 树内薄钩子补丁（`kmod/patches/`）、最小权限 `selinux/unisu_root.cil` 声明式策略及内核域解析桥（`kmod/unisu_sepolicy.c`）、内核与用户态同源纯 C 常量时间 HAP v2/v3 CMS/X.509 密码学验签器（`include/unisu_hap_crypto.h`、`include/unisu_hap_cms.h`），内置 RCU 策略表、Systemless 挂载注册表与四档 `HDC 直通 Root` 单调时钟状态机。
2. **并发凭证代理、最小叶子 Systemless 引擎、`stage_libs.erofs` 与原生 `resetprop`（`userspace/unisu`，`Apache-2.0`）**：
   - 基于内核 `AF_UNIX` `SO_PEERCRED` 身份核验，支持每会话并发 `fork()` 与断连回收进程组，配置采用 `HMAC-SHA256` 持久化；
   - Systemless 引擎禁止对顶层分区与 `Tier-0` 共享库目录覆挂 OverlayFS，支持单文件 `MS_BIND`、`.replace` 洁净遮蔽、只读校验 `stage_libs.erofs` 注入与 2 次防砖熔断。
3. **`Spawnisk` 孵化扩展、`ArkPosed` 双轨拦截引擎与确定性管理器打包（`spawnisk/`、`arkposed/`、`manager-app/`，`Apache-2.0`）**：
   - 原生对接 `AddAppSpawnHook` 阶段扩展与按包名作用域隔离，内置 `DT_ANDROID_RELA` APS2 解码器（`include/unisu_elf_aps2.h`）与 ARM64 `BTI c + PACIBSP` 动态 Inline Hook 引擎；
   - `ArkPosed` 双轨引擎（`arkposed/arkposed_runtime.c`、`arkposed/arkposed_dual_track.c`）支持 ELF PLT/GOT N-API/方舟拦截与 Panda `.abc` 字节码拼接，配套 `@uniohos/arkposed-api` 与确定性 `UniSUManager.hap` 打包工具（`scripts/build_manager_hap.py`）。

## 快速校验

```bash
make hygiene && make host-test
python3 -B scripts/verify_selinux_cil.py --cil selinux/unisu_root.cil --standalone
```

## 开源许可

- 内核模块目录 `kmod/` 采用 `GPL-2.0-only`（详见 [`LICENSES/GPL-2.0-only.txt`](LICENSES/GPL-2.0-only.txt)），`include/unisu_uapi.h` 附带 `Linux-syscall-note` 例外，`include/unisu_core_logic.h`、`include/unisu_hap_crypto.h` 与 `include/unisu_hap_cms.h` 采用 `Apache-2.0 OR GPL-2.0-only` 双许可；
- 用户态组件 `userspace/`、`spawnisk/`、`arkposed/`、`manager-app/`、`selinux/`、测试套件 `tests/`、构建脚本与文档采用 `Apache-2.0`（详见 [`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt)）。

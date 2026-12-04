# UniSU：面向 OpenHarmony / HarmonyOS NEXT 的原生内核策略门禁与运行时扩展底座

[English Documentation](./README.md)

`UniSU` 是一套面向已解锁 ARM64 设备（Linux 6.x GKI 内核 + `aarch64-linux-ohos` musl 用户态）从零构建的原生特权治理与可扩展运行时底座。

> **项目成熟度与当前实诚状态（S0 离线加固基线）**
> 本仓库按严格依赖队列（`S0 -> S4`）迭代推进，现如实区分“已实证实现”与“演进中能力”：
> - **已完成研发并过离线门禁（宿主机三模 15 套单测 + 4 核 SMP QEMU Linux 6.x）**：`0-GOT` 纯标准 KMI 内核策略与挂载表模块（`kmod/unisu_kmod.ko`）、UAPI v2（`prctl` + `anon_inode` 契约冻结）、FIPS 180-4 / RFC 2104 `HMAC-SHA256` 持久化配置（`hdc_mode.conf` 与 `profiles.conf`）、并发 `fork()` `AF_UNIX` `SO_PEERCRED` 代理（`userspace/unisu`）、带 `.replace` 洁净遮蔽与 `Tier-0` 保护的最小叶子 Systemless 引擎、C11/TSan 无竞态 `/dev/__parameters__` 顺序锁 `resetprop`、`Spawnisk` 孵化器插件与 ELF GOT/PLT 绑定、支持多次 `proceed()` 重试与 `ExceptionMode` 异常隔离的 `ArkPosed` 洋葱链核心（`libarkposed_core.z.so`）及 Stage API 26 管理器源码。
> - **待推进项（`S1 -> S4`，尚未进入真机生产就绪态）**：内核态 `prctl -> anon_inode` 与防证书填充 CMS `.hap` 验签、`Enforcing=1` 内存 `policydb` 热注入、只读环回 EROFS `stage_libs.erofs` 暂存管线、真实 `/system/bin/hdcd` 直通接管、`Spawnisk` 四点零 FD 泄漏与 ARM64 `bti c + pacibsp` 真 Inline Hook、`ArkPosed` 真实 `libruntime.z.so` PLT 注入与双轨引擎，以及签名 `.hap` 确定性出包。

## 核心架构

1. **`0-GOT` 纯标准 KMI 伴侣内核模块（`kmod/unisu_kmod.ko`，`GPL-2.0-only`）**：
   - 严守零 GOT 重定位与 KCFI / ARM64 BTI / Shadow Call Stack 兼容；采用严格管理员访问控制与独立默认特权域 `u:r:unisu_root:s0`，内置 RCU 策略表、Systemless 挂载注册表与四档 `HDC 直通 Root` 单调时钟状态机。
2. **并发凭证代理、最小叶子 Systemless 引擎与鸿蒙原生 `resetprop`（`userspace/unisu`，`Apache-2.0`）**：
   - 基于内核 `AF_UNIX` `SO_PEERCRED` 强身份核验，支持每会话并发 `fork()` 与客户端断连自动回收进程组，配置采用 `HMAC-SHA256` 防篡改持久化；
   - Systemless 引擎禁止对顶层分区与 `Tier-0` 64KB 共享库目录覆挂 OverlayFS，支持单文件 `MS_BIND`、`.replace` 洁净遮蔽、符号链接与 2 次未完成启动防砖熔断。
3. **`Spawnisk` 孵化扩展与 `ArkPosed` 洋葱拦截链（`spawnisk/`、`arkposed/`、`manager-app/`，`Apache-2.0`）**：
   - 原生对接 `AddAppSpawnHook` 阶段扩展与按包名作用域隔离；
   - `libarkposed_core.z.so`（API v101）支持无锁栈快照、多次 `proceed()` 重试与默认 `ARKPOSED_EXC_PROTECTIVE` 异常隔离；`@uniohos/arkposed-api` 采用 `export type` 适配 `es2abc` 严格模式；管理器全档非 OFF 模式均接入 `ATL3` 生物识别门禁。

## 开源许可

- 内核模块目录 `kmod/` 采用 `GPL-2.0-only`（共享协议头 `include/unisu_uapi.h` 附带 `Linux-syscall-note` 例外）；
- 用户态组件 `userspace/`、`spawnisk/`、`arkposed/`、`manager-app/`、测试套件 `tests/`、构建脚本与文档采用 `Apache-2.0`。

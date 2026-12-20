> **仓库已归档并迁移**：项目已统一迁移至公开单仓 **[`Hi-Jiajun/OmniSU`](https://github.com/Hi-Jiajun/OmniSU)**。
> 本仓库（`Hi-Jiajun/unisu`）仅作历史只读存档。后续源码更新、问题反馈与版本发布请前往 `https://github.com/Hi-Jiajun/OmniSU`。

---

[English](README.md) | **简体中文**

# OmniSU：面向 OpenHarmony / HarmonyOS NEXT 的原生内核策略门禁与运行时扩展框架

[![CI 状态](https://github.com/Hi-Jiajun/unisu/actions/workflows/ci.yml/badge.svg)](https://github.com/Hi-Jiajun/unisu/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/Hi-Jiajun/unisu?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/Hi-Jiajun/unisu/releases) [![开源许可证：Multi-license](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Multi--license-23644C)](LICENSE) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.github.io/docs/zh/architecture/security-and-power)

> **官方文档专题**：[安全架构、SELinux 与功耗控制：PaeoniaOS 文档站](https://paeoniaos.github.io/docs/zh/architecture/security-and-power)  
> **严格许可证物理隔离**：内核模块（`kmod/`）遵循 `GPL-2.0-only`，用户态组件（`userspace/`、`spawnisk/`、`arkposed/`、`manager-app/`）遵循 `Apache-2.0`，二者严格通过标准 UAPI 与 Socket 通信。

`OmniSU`（公开仓库名保持 `Hi-Jiajun/unisu`，原名 `UniSU`）是一套面向已解锁 ARM64 设备（Linux 6.x GKI 内核 + `aarch64-linux-ohos` musl 用户态）独立开发的原生特权治理与可扩展运行时框架。

---

## 1. 仓库目录结构与许可证边界

| 目录 | 开源许可证 | 核心职责 |
| :--- | :--- | :--- |
| [`kmod/`](kmod/) | `GPL-2.0-only` | 零 GOT Linux 6.x KMI 伴侣内核模块（`omnisu.ko`）、实时 SELinux 域解析桥、纯 C HAP 密码学验签器、RCU 策略表与可选 SRCU 薄钩子补丁。 |
| [`include/`](include/) | 双许可 / `Linux-syscall-note` | 系统调用 UAPI（`omnisu_uapi.h` 遵循 `GPL-2.0-only WITH Linux-syscall-note`）以及 `Apache-2.0 OR GPL-2.0-only` 双许可共享头文件。 |
| [`userspace/`](userspace/) | `Apache-2.0` | `AF_UNIX` `SO_PEERCRED` 并发凭证代理、最小叶子 Systemless 引擎、`stage_libs.erofs` 运行态与 TSan 零竞争 `/dev/__parameters__` seqlock `resetprop`。 |
| [`spawnisk/`](spawnisk/) | `Apache-2.0` | 原生 OpenHarmony `AddAppSpawnHook` 孵化插件、按包名作用域隔离、APS2 ELF 解码器与 ARM64 `BTI c + PACIBSP` 动态 Inline Hook 引擎。 |
| [`arkposed/`](arkposed/) 与 [`manager-app/`](manager-app/) | `Apache-2.0` | `ArkPosed` 双轨引擎（ELF PLT/GOT + Panda `.abc` 字节码拼接）、`@omnisu/arkposed-api` 与确定性 Stage API 26 管理器 HAP 打包工具。 |
| [`selinux/`](selinux/)、[`tests/`](tests/) 与 [`scripts/`](scripts/) | `Apache-2.0` | 声明式策略 `omnisu_root.cil`、离线 CIL 校验器（`verify_selinux_cil.py`）、宿主机单测套件与合规门禁（`check_hygiene.py`）。 |

---

## 2. 核心架构

1. **`0-GOT` 纯标准 KMI 伴侣内核模块与 SELinux 策略桥（`kmod/omnisu.ko`，`GPL-2.0-only`）**：
   - 严守零 GOT 重定位与 KCFI / ARM64 BTI / Shadow Call Stack 兼容；提供 `prctl -> anon_inode_getfd` 控制通道、可选 SRCU 树内薄钩子补丁（`kmod/patches/`）、最小权限 `selinux/omnisu_root.cil` 声明式策略及内核域解析桥（`kmod/omnisu_sepolicy.c`）、内核与用户态同源纯 C 常量时间 HAP v2/v3 CMS/X.509 密码学验签器（`include/omnisu_hap_crypto.h`、`include/omnisu_hap_cms.h`），内置 RCU 策略表、Systemless 挂载注册表与四档 `HDC 直通 Root` 单调时钟状态机。
2. **并发凭证代理、最小叶子 Systemless 引擎、`stage_libs.erofs` 与原生 `resetprop`（`userspace/omnisu.c`，`Apache-2.0`）**：
   - 基于内核 `AF_UNIX` `SO_PEERCRED` 身份核验，支持每会话并发 `fork()` 与断连回收进程组，配置采用 `HMAC-SHA256` 持久化；
   - Systemless 引擎禁止对顶层分区与 `Tier-0` 共享库目录覆挂 OverlayFS，支持单文件 `MS_BIND`、`.replace` 洁净遮蔽、只读校验 `stage_libs.erofs` 注入与 2 次防砖熔断。
3. **`Spawnisk` 孵化扩展、`ArkPosed` 双轨拦截引擎与确定性管理器打包（`spawnisk/`、`arkposed/`、`manager-app/`，`Apache-2.0`）**：
   - 原生对接 `AddAppSpawnHook` 阶段扩展与按包名作用域隔离，内置 `DT_ANDROID_RELA` APS2 解码器（`include/omnisu_elf_aps2.h`）与 ARM64 `BTI c + PACIBSP` 动态 Inline Hook 引擎；
   - `ArkPosed` 双轨引擎（`arkposed/arkposed_runtime.c`、`arkposed/arkposed_dual_track.c`）支持 ELF PLT/GOT N-API/方舟拦截与 Panda `.abc` 字节码拼接，配套 `@omnisu/arkposed-api` 与确定性 `OmniSUManager.hap` 打包工具（`scripts/build_manager_hap.py`）。

---

## 3. 快速上手（离线门禁与单测）

```bash
make hygiene && make host-test
python3 -B scripts/verify_selinux_cil.py --cil selinux/omnisu_root.cil --standalone
```

---

## 4. 相关仓库

- **官方文档站点**：[安全与功耗架构专题](https://paeoniaos.github.io/docs/zh/architecture/security-and-power)
- **PaeoniaOS 核心与芯片内核**：[`PaeoniaOS/core`](https://github.com/PaeoniaOS/core)、[`PaeoniaOS-Devices/xiaomi-xring-o1-kernel`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-kernel)
- **设备树与 GKI 校验工具**：[`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree) 与 [`PaeoniaOS/gki-sdk`](https://github.com/PaeoniaOS/gki-sdk)

---

## 5. 开源许可证与合规

- 内核模块目录 `kmod/` 采用 `GPL-2.0-only`（详见 [`LICENSES/GPL-2.0-only.txt`](LICENSES/GPL-2.0-only.txt)），`include/omnisu_uapi.h` 附带 `Linux-syscall-note` 例外，`include/omnisu_core_logic.h`、`include/omnisu_hap_crypto.h` 与 `include/omnisu_hap_cms.h` 采用 `Apache-2.0 OR GPL-2.0-only` 双许可；
- 用户态组件 `userspace/`、`spawnisk/`、`arkposed/`、`manager-app/`、`selinux/`、测试套件 `tests/`、构建脚本与文档采用 `Apache-2.0`（详见 [`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt) 与 [`LICENSE`](LICENSE)）。
- **开源合规与贡献**：仅接收纯文本源码与配置（不含任何闭源固件或编译二进制），提交须附带 DCO 1.1 签名（`git commit -s`），详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。

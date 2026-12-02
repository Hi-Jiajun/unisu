# UniSU：面向 OpenHarmony / HarmonyOS NEXT 的原生内核策略门禁与运行时扩展底座

[English Documentation](./README.md)

`UniSU` 是一套面向已解锁 ARM64 设备（Linux 6.x GKI 内核 + `aarch64-linux-ohos` musl 用户态）从零构建的原生特权治理与可扩展运行时底座。

## 核心特性（Phase 1 基础底座）

1. **`0-GOT` 纯标准 KMI 伴侣内核模块（`kmod/unisu_kmod.ko`）**：
   - 100% 采用标准导出内核符号构建，零 GOT 重定位，完整兼容 `CONFIG_CFI=y`（Clang KCFI）、`CONFIG_ARM64_BTI_KERNEL=y` 与影子调用栈。
2. **无磁盘 SUID 残留的四维最小权限代理（`userspace/unisu`）**：
   - 基于内核 `AF_UNIX` `SO_PEERCRED` 强身份凭据核验与 `SCM_RIGHTS` 描述符传递，支持按应用定制挂载命名空间、AccessToken、SELinux 域及 64 位 Linux 能力集裁剪。
3. **双层调试特权正交解耦**：
   - **第一层（`Shell UID 2000` 显式 `su` 授权）**：`hdcd` 保持普通 `uid=2000`，仅显式执行 `unisu su` 时提权；
   - **第二层（`HDC 直通 Root`，对标 `adb root` / `hdc smode`）**：支持 `--off`（默认关闭）、`--ttl <秒>`（单调时钟到期自动撤权）、`--boot`（单次开机有效）与 `--permanent`（带 `FNV-1a64` 校验跨重启持久启用）四档模式。

## 开源许可

- 内核模块目录 `kmod/` 采用 `GPL-2.0-only`（共享协议头 `include/unisu_uapi.h` 附带 `Linux-syscall-note` 例外）；
- 用户态组件 `userspace/`、测试套件 `tests/`、构建脚本与文档采用 `Apache-2.0`。

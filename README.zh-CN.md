# UniSU：面向 OpenHarmony / HarmonyOS NEXT 的原生内核策略门禁与运行时扩展底座

[English Documentation](./README.md)

`UniSU` 是一套面向已解锁 ARM64 设备（Linux 6.x GKI 内核 + `aarch64-linux-ohos` musl 用户态）从零构建的原生特权治理与可扩展运行时底座。

## 核心特性（Phase 1 至 Phase 4 全栈）

1. **`0-GOT` 纯标准 KMI 伴侣内核模块（`kmod/unisu_kmod.ko`）**：
   - 100% 采用标准导出内核符号构建，零 GOT 重定位，完整兼容 `CONFIG_CFI=y`（Clang KCFI）、`CONFIG_ARM64_BTI_KERNEL=y` 与影子调用栈；内置 RCU 策略表、Systemless 挂载点注册表与 `UniKPM` 受控扩展表。
2. **无磁盘 SUID 残留的四维最小权限代理与自动挂载剥离（`userspace/unisu`）**：
   - 基于内核 `AF_UNIX` `SO_PEERCRED` 强身份凭据核验与 `SCM_RIGHTS` 描述符传递，支持按应用定制挂载命名空间（自动 `MNT_DETACH` 剥离全部模块挂载痕迹）、AccessToken、SELinux 域及 64 位 Linux 能力集裁剪。
3. **最小叶子子树 Systemless 模块引擎、防砖熔断与鸿蒙原生 `resetprop`**：
   - 严禁在 `/system`、`/vendor` 顶层挂载 `OverlayFS`：纯替换现存文件自动走只读单文件 `MS_BIND`，仅新增文件名叶子目录挂载只读 `OverlayFS`，配合连续两次未完成启动自动进入 `.safe_mode` 防砖熔断；
   - `unisu resetprop` 基于 C11 无竞态顺序锁直接读写与热覆写 `/dev/__parameters__` 共享内存字典树（含超 96 字节 `const.*` / `ro.*` 属性尾部分配扩容）。
4. **`Spawnisk` 鸿蒙原生孵化器扩展层（`spawnisk/libappspawn_spawnisk.z.so`）**：
   - 原生对接 `AddAppSpawnHook`（`stage=31, prio=3500` 沙箱就绪后降权前窗口与 `stage=33, prio=900` 窗口）及 `GetAppSpawnMsgInfo` 二进制契约；
   - 按 `scope.conf` 严格过滤作用域，非目标应用零插件加载并自动剥离挂载痕迹，支持基于 `(dev, ino)` 的精确 ELF 动态重定位绑定与 ARM64 `BTI/PAC` 兼容分发桥。
5. **`ArkPosed` 洋葱拦截链运行时与 Stage 模型管理器（`arkposed/`、`manager-app/`）**：
   - 提供线程安全、按优先级有序且支持无锁栈快照 `proceed()` 的双运行时拦截器核心库 `libarkposed_core.z.so`（API v101）、系统核心守护硬排除护栏与 ArkTS 严格模式 SDK（`@uniohos/arkposed-api`）；
   - 配套 Stage 模型（API 26，`com.uniohos.unisu`）四页签原生管理器应用、N-API 控制桥 `libunisu_mgr_napi.z.so` 及 `@ohos.userIAM.userAuth`（`ATL3` 指纹 / PIN）二次鉴权门禁。
6. **双层调试特权正交解耦**：
   - **第一层（`Shell UID 2000` 显式 `su` 授权）**：`hdcd` 保持普通 `uid=2000`，仅显式执行 `unisu su` 时提权；
   - **第二层（`HDC 直通 Root`，对标 `adb root` / `hdc smode`）**：支持 `--off`（默认关闭）、`--ttl <秒>`（单调时钟到期自动撤权）、`--boot`（单次开机有效）与 `--permanent`（带 `FNV-1a64` 校验跨重启持久启用）四档模式。

## 开源许可

- 内核模块目录 `kmod/` 采用 `GPL-2.0-only`（共享协议头 `include/unisu_uapi.h` 附带 `Linux-syscall-note` 例外）；
- 用户态组件 `userspace/`、`spawnisk/`、`arkposed/`、`manager-app/`、测试套件 `tests/`、构建脚本与文档采用 `Apache-2.0`。

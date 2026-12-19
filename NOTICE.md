# NOTICE / 第三方与参考项目说明

## 许可证

- 本项目内核模块（`src/kmod`）fork 自 KernelSU 上游，采用 **GPL-2.0**，全文见 `LICENSE`。
- `src/cve_gate_direct/src/kernelsnitch/` 下的堆整形辅助头文件来自 KernelSnitch
  （Apache-2.0），保留其原始版权/许可声明；分发时请一并遵守 Apache-2.0。
- 其余自研源码（`src/cve_gate_direct` 业务代码、`src/userspace`、`src/tests`、`tools`、
  `release_sdcard` 脚本）随项目以 GPL-2.0 提供，除非文件头另有说明。

## 第三方二进制（不纳入 git，见 `.gitignore`）

`release_sdcard/` 一键包中附带以下第三方组件，仅用于本机研究环境，版权归各自作者所有，
请从官方渠道获取并遵守其许可证：

- KernelSU Manager APK（GPL-2.0，上游 KernelSU 项目）
- LSPosed Manager APK / LSPosed 模块（GPL-3.0，LSPosed 项目）
- ZygiskNext 模块（GPL-3.0，ZygiskNext 项目）
- Magic Mount-rs 模块（按其上游许可证）
- busybox / bootctl / ksud（KernelSU 上游及各自许可证）

## HBN-AL10 参考项目

- `docs/HBN偏差审计.md`、`docs/PORTING.md` 中引用了 HBN-AL10 KernelSU 项目
  （`seele0019/CVE-2026-43499-HBN-AL10-KernelSU`）作为对照与审计对象。
- 本仓库**不包含** HBN 项目的源码或二进制；相关兼容设计（策略托管、4 域位图、
  单次切域、常驻 RW 通道、guard 模式等）为在本项目架构上的独立实现/移植，
  发布前请自行确认参考项目的许可证与署名要求。

## 安全与合规

- 本项目仅面向持有合法所有权的测试设备进行本地内核机制研究，不用于未授权访问。
- 使用本方案会削弱设备安全边界；请在研究结束后运行 `clean.sh` 并重启恢复原厂状态。

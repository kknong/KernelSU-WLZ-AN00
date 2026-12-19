# NOTICE / 许可证与第三方归属说明

本仓库为**多许可组件聚合仓库**：不同目录适用不同许可证，请在再分发/修改前按目录确认。
根目录 `LICENSE` 为 **GPL-2.0** 全文（适用于 GPL-2.0 组件）；Apache-2.0 全文见
`LICENSES/Apache-2.0.txt`（与 `src/cve_gate_direct/LICENSE` 相同）。

## 1. 组件许可总览

| 目录 / 文件 | 许可证 | 说明 |
|---|---|---|
| `src/kmod/` | **GPL-2.0-only** | fork 自 KernelSU 上游 kernel 部分（GPL-2.0-only），并包含从 HBN-AL10 移植的 GPL-2.0 代码 |
| `src/userspace/` | **GPL-2.0-only** | `su_cli_parse.h` 直接移植自 HBN（SPDX: GPL-2.0）；`su.c` / `ksud_wrapper` 为 HBN 风格的 GPL-2.0 实现/修改 |
| `src/tests/`、`tools/`、`release_sdcard/` 脚本、`docs/` | **GPL-2.0-only** | 除非文件头另有说明（`src/tests/selinux_bitmap` 部分文件来自 HBN，GPL-2.0） |
| `src/cve_gate_direct/` | **Apache-2.0** | 派生自 IonStack-HW（Apache-2.0），含 KernelSnitch（Apache-2.0）头文件；详见其 `LICENSE` / `NOTICE` / `README.md` |
| `LICENSES/GPL-2.0.txt` | GPL-2.0 全文 | 与根目录 `LICENSE` 相同 |
| `LICENSES/Apache-2.0.txt` | Apache-2.0 全文 | 适用于 `src/cve_gate_direct/` |

**许可兼容性说明**：GPL-2.0-only 与 Apache-2.0 不能合并为同一许可作品。本仓库将
`src/cve_gate_direct/`（Apache-2.0 用户态载荷，通过 syscall/ioctl 与内核模块通信）与
`src/kmod/`（GPL-2.0 内核模块）作为**独立程序/聚合分发**，二者不互相包含源码、不进行
链接合并；Apache-2.0 代码**不**按 GPL-2.0 再许可。修改/再分发任一组件时请分别遵守其许可
（Apache-2.0：保留版权/NOTICE/许可全文并标注修改；GPL-2.0：提供对应源码并保留 GPL 声明）。

## 2. KernelSU 上游

- `src/kmod/` fork 自 [KernelSU](https://github.com/tiann/KernelSU) 的 **kernel 部分**，许可为
  **GPL-2.0-only**（见 `LICENSE` 与各文件 SPDX 头）。
- 注意 KernelSU 上游的许可划分：`kernel/` 与 `uapi/` 目录为 **GPL-2.0-only**（`uapi` 头附
  Linux-syscall-note）；其余部分（管理器/ksud 等 userspace 组件）为 **GPL-3.0-or-later**。
  本仓库只 fork 其 kernel 部分，不包含上游 userspace 源码；KernelSU 管理器 APK、`ksud`、
  `bootctl` 等第三方二进制不纳入 git，随 Release 分发时按其 GPL-3.0-or-later 处理。

## 3. HBN-AL10 KernelSU（作者 seele0019）

- 项目：[`seele0019/CVE-2026-43499-HBN-AL10-KernelSU`](https://github.com/seele0019/CVE-2026-43499-HBN-AL10-KernelSU)
- 许可：HBN README 声明 `kmod/` 与仓库工程脚本为 **GPL-2.0**；其 `userspace/` 文件头带
  `SPDX-License-Identifier: GPL-2.0`。与本仓库 GPL-2.0 组件兼容。
- 本仓库中源自/移植自 HBN 的部分（保留 GPL-2.0，并向作者致谢）：
  - `src/kmod/selinux/bitmap/*`（`policy_store.c`、`ksu_policy_bitmap.h` 等）、
    `src/kmod/selinux/su_domain_select.h`、`src/kmod/feature/ksu_hbn_fd.*`、
    `src/kmod/feature/su_redirect*`、`src/kmod/uapi/ksu_hbn_fd.h`，以及
    `selinux.c`、`policy/app_profile.c`、`supercall/dispatch.c` 等文件中的 HBN parity 适配；
  - `src/userspace/su_client/su_cli_parse.h`（直接移植）、`su.c`（CLI/prctl/policy 运维）、
    `src/userspace/ksud_wrapper/`（HBN 风格 fd 注入包装）；
  - `src/tests/selinux_bitmap/` 下的单测与头文件；
  - `release_sdcard` 的 guard / 策略运维设计参考了 HBN 的 guard 模式。
- HBN 的 `payload/`（`hbn-root`）**未**被复制到本仓库；本仓库的载荷来自 IonStack-HW。

## 4. IonStack-HW（作者 qwe28256）

- 项目：[`qwe28256/IonStack-HW`](https://github.com/qwe28256/IonStack-HW)
- 许可：**Apache License 2.0**（`LICENSES/Apache-2.0.txt` / `src/cve_gate_direct/LICENSE`）。
- 本仓库 `src/cve_gate_direct/` 派生自其 WLZ-AN00 target 并做了修改，完整上游 NOTICE 与修改
  说明见 `src/cve_gate_direct/NOTICE`，摘要如下：

```text
IonStack-HW
Copyright 2026 qwe28256 (https://github.com/qwe28256)

This product includes software developed by qwe28256

Portions of this software are based on:
- https://github.com/sarabpal-dev/IonStack-S22U
- NebuSec/CyberMeowfia — IonStack/CVE-2026-43499/exploit (Apache-2.0)
- BuSung-dev/CVE-2026-43499-S25U (Apache-2.0)
- F-19-F/IonStackQuest3
```

## 5. KernelSnitch

- `src/cve_gate_direct/src/kernelsnitch/` 为 KernelSnitch 项目的 vendored 头文件
  （Apache-2.0），保留原文件中的版权声明（Bob Jenkins、Jozsef Kadlecsik 等）；
  许可全文见 `src/cve_gate_direct/src/kernelsnitch/LICENSE`。

## 6. 第三方二进制（不纳入 git，见 `.gitignore`）

`release_sdcard/` 一键包运行时需要以下第三方组件，版权归各自作者所有；本仓库不提交它们，
公开 Release 归档也**不包含 ZygiskNext**，请从官方渠道获取并遵守其许可证：

- KernelSU Manager APK / ksud / bootctl（KernelSU 上游 userspace，**GPL-3.0-or-later**；
  内核模块部分为 GPL-2.0-only）
- LSPosed Manager APK / LSPosed 模块 2.2.3（GPL-3.0，LSPosed 项目）
- Magic Mount-rs 模块（GPL-3.0，按其上游文件头声明）
- busybox（GPL-2.0-only）
- **ZygiskNext 1.5.3 模块**：自 v4-0.9.2 起为 **All Rights Reserved**（Zygisk Next
  developers；禁止修改、再分发与抽取），**不随本仓库或公开 Release 归档分发**；
  请从官方发布页下载 `ZygiskNext-1.5.3.zip` 并放到 `release_sdcard/module/` 后使用。

## 7. 安全与合规

- 本项目仅面向持有合法所有权的测试设备进行本地内核机制研究，不用于未授权访问。
- 使用本方案会削弱设备安全边界；请在研究结束后运行 `clean.sh` 并重启恢复原厂状态。
- 再分发本仓库或一键包时，请同时保留 `LICENSE`、`LICENSES/`、`NOTICE.md` 以及
  `src/cve_gate_direct/{LICENSE,NOTICE}`。

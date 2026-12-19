# cve_gate_direct — WLZ-AN00 提权载荷与加载器

> 本目录是 [IonStack-HW](https://github.com/qwe28256/IonStack-HW)（Copyright 2026 qwe28256）
> WLZ-AN00 target 的派生/修改版本，并包含 KernelSnitch 的 vendored 头文件。
> 许可：**Apache License 2.0**，全文见本目录 `LICENSE`；上游 NOTICE 与修改说明见本目录 `NOTICE`。
> 本目录与仓库中 GPL-2.0 的 `src/kmod` 等组件是**独立程序/聚合分发**，不改变各自许可。

## 来源与修改

- 上游：`qwe28256/IonStack-HW`（Apache-2.0），其 NOTICE 列出的上游工作包括
  `sarabpal-dev/IonStack-S22U`、`NebuSec/CyberMeowfia`、`BuSung-dev/CVE-2026-43499-S25U`、
  `F-19-F/IonStackQuest3`。
- 本仓库在其 WLZ-AN00 target 基础上适配了直载链（`SVC_DIRECT_GATE`）、
  `release_sdcard` 一键包所需的嵌入载荷与构建脚本，并清理了不可用的 pipe phys-rw 路径。
- 所有修改文件的 SPDX 头为 `Apache-2.0`，并在文件顶部注明 "Modified from IonStack-HW ..."。
- `src/kernelsnitch/` 为 KernelSnitch（Apache-2.0）vendored 头文件，保留原文件版权声明；
  许可全文见 `src/kernelsnitch/LICENSE`。

## 构建

```bash
export ANDROID_NDK=/path/to/android-ndk/toolchains/llvm/prebuilt/linux-x86_64
bash build_embed.sh        # 可选：从源码重建 build/embed/{hu_arm64,cve_exp64_arm64}
bash build.sh direct       # 输出 build/out/cve_gate_direct.so
bash loader/build.sh       # 输出 loader/load_ko_bitmap
```

`build/embed/` 中的两个 arm64 二进制为嵌入载荷（`hu_arm64` 可由源码字节级复现；
`cve_exp64_arm64` 为静态可执行文件，重建产物可能因工具链选项略有差异）。

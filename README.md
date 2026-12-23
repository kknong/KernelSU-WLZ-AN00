# WLZ-AN00 KernelSU 适配（HarmonyOS 4.2.0.121 / Linux 5.10.43）

> 设备：HUAWEI nova 6 5G（WLZ-AN00，Kirin 990）/ HarmonyOS 4.2.0.121 / Linux 5.10.43 arm64
> 性质：本机内存级 KernelSU 方案（免解锁 Bootloader、不刷写分区，重启即恢复原厂状态）。
> 状态：最终基线已通过真机一键包全流程回归（clean → setup → verify → guard/rollback → clean）；
> 2026-12-23 真机复核 `SETUP_DONE` / `VERIFY_OK`，STP `stpinfo=896:0:1:0:setids`、
> `persist.sys.root.status=0`。

## 1. 当前能力

- **提权与加载链**：CVE-2026-43499 载荷（`cve_gate.so`）+ 定制内核模块（`kernelsu.ko`）
  + `load_ko` 加载器；UND 130 个符号全部为导出符号，保留真实 `__versions` CRC（131 条）。
- **syscall hook（对齐 HBN）**：仅使用 `sys_enter` tracepoint
  （`tracepoint_probe_register_prio(..., INT_MIN)`）完成管理器 fd 注入与 su 路径重定向，
  **不再改写 syscall 表槽位**；事件桥、LSM hook、`selinux_hide` 与 `__nocfi` wrapper 残留已移除，
  全树 `__nocfi` 仅剩 `do_execveat_common` 包装。
- **SETIDS 隐藏（对齐 HBN `f657713`）**：载荷在提权后（rootsvc worker 与 RW `priv su`）用
  configfs 内核写原语把 `checkroot_ref`（4×u32，16 字节）清零并回读校验，输出
  `checkroot_ref cleared addr=… bytes=16`；`setup.sh` / `publish_fdchan.sh` 以此为加载硬门禁，
  未确认即中止并自动重启。内核模块本身不含 checkroot 逻辑（与 HBN 一致）。
- **提权稳健性（WLZ）**：假 fops 载体改用备用 misc 设备 `/dev/uhid`
  （`UHID_MISC_FOPS`/`UHID_FOPS`），失败只影响 `/dev/uhid`，不再弄坏 `/dev/ashmem`；
  假页捕获缺失（step4 precheck ENOTTY）走安全重试（最多 4 次）。`setup.sh` 保留
  `/data/local/tmp/.cve_miscfops_poison` 同 boot 中毒标记，中毒或任意 exploit 失败时
  立即落盘日志尾部并自动重启回干净内核；同时忽略 `PIPE/HUP`，避免 ShizukuRunner
  管道断开导致安装半途终止。
- **真实 CFI/CRC**：按目标固件配置构建，`__cfi_check`、`.cfi_jt`（66 项）、
  `CONFIG_CFI_CLANG/LTO_CLANG_FULL/HKIP_CFI_HARDEN/MODVERSIONS` 姿态通过
  `tools/verify_ko.py --strict-cfi` 审计；`__nocfi` 仅用于 `do_execveat_common` 包装。
- **工具链 build 串**：与目标固件一致
  `Android (7485623, based on r416183b1) clang version 12.0.7 (... c935d99d...)`。
- **KernelSU 用户态**：原生 UAPI7 + 官方 KernelSU 管理器 v3.3.2；`su` 客户端支持
  `--info/--list/--allow/--deny/--audit`、`--policy-*`、`-Z/-cn/--context`、`-c/-s/-M/-p` 等。
- **管理器 seccomp（对齐 HBN）**：管理器 App 保持 zygote seccomp 过滤器（仅通过
  `ksu_seccomp_allow_cache()` 在 `action_cache` 放行 `__NR_reboot`，供
  `KSU_INSTALL_MAGIC` 获取 driver fd），管理器 UI 显示“过滤模式”；真正提权路径
  （`su`/`GRANT_ROOT`/ctx）仍按 HBN 语义 `disable_seccomp()`。
- **SELinux 策略托管**：
  - 4 域精准 permissive 位图（`init/toolbox/zygote/system_server`），全局保持 `Enforcing`；
  - 模块自管 `0x278` 字节 `selinux_policy` 副本（持久 `kzalloc`，RCU 发布，原生 AVC 恢复）；
  - `su --policy-status / --policy-rebind HEX / --policy-restore / --policy-avcback`；
  - 每次 root grant 自愈 `ksu_policy_store_refresh()`；`ksps_alert` 告警位
    （`ok` / `all_permissive` / `avc_drift` / `sidtab_drift`）与 dmesg `ALERT`；
  - `SET_SEPOLICY` 在 late-load / 位图托管下无条件 no-op（编译路径 `sepolicy_stub.c`，
    源码 `rules.c` 亦已加同样保护）；
  - 单次切域 `-Z/-cn/--context`：CTX1 prctl / `GRANT_ROOT_CTX` ioctl，
    `abort_creds()` 原子回滚，不修改全局活跃域；
  - per-cred 域收敛走导出 `security_*` API，`su_domain=auto` 候选回退
    `system_server → init → kernel → su`，清理 `PFA_NO_NEW_PRIVS` 与 seccomp。
- **常驻内核 RW 通道**：抽象套接字 `@wlz_rw_v1`（root-only SO_PEERCRED），
  支持 `info/read/write/task/priv su|perm|unperm|avcback|refresh|huoff/exec/help`；
  `priv su` 按 HBN 的 permissive 窗口 → HKIP 式 setuid 链 → 全 caps + 组 3009 →
  立即恢复原生 AVC → `exec sh -c` 流程执行（WLZ 受 `HARDENED_USERCOPY` 限制，
  用 `capget/capset` + ambient 等价实现，不直接读写 task/cred slab）。
- **guard 运维**：`--check`（严格零写入体检）、`--repair`（强制 rebind + avcback）、
  `--rollback`、`--sys-limit`（`%sys` 性能档）、holder 式 `rw priv su` 权限修复回退、
  `sig_enforce` 恢复、`/data/adb` 与 `/dev/ksu_hbn` 收敛、`huoff` 关闭旧 `@wlz_hu_v3`、
  安装 root-only `/data/adb/ksu/bin/hu_rw`。
- **UAPI 配对校验**：`setup.sh`/`verify.sh` 校验管理器 `versionCode=32767`（v3.3.2/UAPI7）
  与内核 `uapi_version=7`（`ksud --self-check`），禁止 UAPI6/7 混装。
- **模块生态**：Magic Mount-rs、ZygiskNext 1.5.3、LSPosed 2.2.3 真机可用；管理器 cache
  默认按安全权限 `0700/0700/0600` 维护（root profile 带完整 ambient caps，libsu root
  server 可读 `main.jar`；旧 `0711/0644` 兼容可用 `--legacy-manager-cache` 启用）。

## 2. 目录结构

```text
.
├── README.md                    本文件
├── LICENSE                      GPL-2.0（KernelSU 内核模块 fork 许可证）
├── NOTICE.md                    组件许可、HBN/IonStack-HW/KernelSU 归属与合规说明
├── LICENSES/                    GPL-2.0.txt、Apache-2.0.txt 许可全文
├── .gitignore                   构建/二进制/本地日志忽略规则
├── docs/
│   ├── 使用说明.md               设备端一键包操作与运维命令
│   ├── PORTING.md               移植/工程化说明与 HBN 对照
│   ├── HBN偏差审计.md            与 HBN-AL10 的逐项偏差审计及进展记录
│   ├── LSPosed试验记录.md        ZygiskNext/LSPosed/Vector 选型与历史弯路
│   └── 开发历程与弯路.md          从 UAPI5 到 step15 / LSPosed 2.2.3 的关键决策与踩坑总结
├── src/
│   ├── kmod/                    最终内核模块源码快照（含 selinux/bitmap、build_ko42.sh）
│   ├── cve_gate_direct/         提权载荷源码（src/、loader/、build.sh、embed 资产）
│   ├── userspace/               su 客户端与 ksud_wrapper 源码
│   └── tests/                   host 单测、UAPI 布局断言、ABI/CFI 审计入口
├── tools/
│   ├── guard_runtime.sh         设备端 guard 最终脚本
│   ├── verify_ko.py             ko ABI/CFI/CRC 离线审计工具
│   ├── publish_fdchan.sh / restore_runtime.sh   旧 host 推送流程参考脚本
│   ├── wlz_target.config / wlz_build.config     目标/构建 config
│   └── export_names.txt         目标导出符号名清单
├── bin/                         最终构建产物（cve_gate.so、ko、su_fdchan、load_ko、ksud*）
└── release_sdcard/              设备端 /sdcard/KernelSU 一键包（setup/verify/clean + 资产）
```

> 说明：`bin/`、`release_sdcard/bin|managers|module/` 及 `SHA256SUMS` 为本地最终产物/第三方二进制，
> 已通过 `.gitignore` 排除出 git；本地目录中保留完整一键包便于直接推送设备。
> 从 GitHub 克隆后如需直接使用设备端一键包，请使用 Releases 中的完整归档，或按 §4 自行构建
> `bin/` 与 `release_sdcard/bin/`，并从官方渠道获取 `release_sdcard/module|managers/` 第三方组件。

## 3. 快速开始（设备端一键包）

设备需已安装 KernelSU 管理器并启动过、Shizuku 已运行。将 `release_sdcard/` 内容推到
`/sdcard/KernelSU/` 后，在 uid=2000 shell 执行：

```sh
sh /sdcard/KernelSU/setup.sh     # 校验 SHA256SUMS → 提权 → 加载 ko → 安装 → guard → soft-reboot
sh /sdcard/KernelSU/verify.sh    # 软重启后检查（预期 VERIFY_OK）
sh /sdcard/KernelSU/clean.sh     # 临时 root 仍在时清理模块/root 运行时并重启
```

> **WLZ 兼容处理**：软重启前 `setup.sh` 会把 `/dev/.dd_done` 指向 `/dev/null`。WLZ 上
> zygote64 遇到继承的非白名单 fd 会在 `FileDescriptorTable::Create` 触发 `ZygoteFailure`
> 并导致 bootfail 重启；指向 allowlisted 的 `/dev/null` 可规避该问题。内核模块还会在
> init exec 子进程前把 dentry 为 `.dd_done` 的已打开 fd 标记 close-on-exec（覆盖
> ShizukuRunner 场景下 init 提前打开该 fd），并让 `KSU_IOCTL_SET_INIT_PGRP` 返回
> `-EOPNOTSUPP` 使 `ksud soft-reboot` 走 `setpgid(0,0)` fallback，修复从 KernelSU
> 管理器内点“软重启”时 daemon 随 app 进程组被 `stop` 杀掉导致的黑屏问题。
>
> **提权失败与中毒保护**：exploit 为概率性触发，失败时 `setup.sh` 会先把日志尾部写入
> `install.log`，随后自动重启回干净内核（不再停留等待）。若
> `/data/local/tmp/.cve_miscfops_poison` 记录的是当前 boot_id，`setup.sh` 会拒绝同 boot
> 重试并自动重启；重启后再运行 `setup.sh` 即可。

> **ZygiskNext 许可提示**：ZygiskNext 1.5.3 自 v4-0.9.2 起为 All Rights Reserved（禁止再分发），
> 公开 Release 归档不包含它；请从官方发布页获取 `ZygiskNext-1.5.3.zip` 放到
> `release_sdcard/module/` 后再使用。

详细命令（单次切域、策略运维、RW 通道、guard 模式）见 [docs/使用说明.md](docs/使用说明.md)。

## 4. 从源码构建

### 4.1 内核模块（`src/kmod`）

需要目标 HarmonyOS 4.2 内核源码树与已配置的输出树，以及 clang 12.0.7（r416183b1）：

```bash
KSRC=/path/to/kernel-source \
OUT=/path/to/kernel-out \
CLANG_BIN=/path/to/clang-r416183b1/bin \
FLASK_INC=/path/to/flaskinc \
bash src/kmod/build_ko42.sh
```

脚本会刷新 `CONFIG_CC_VERSION_TEXT`、清理旧对象并全量编译 `kernelsu.ko`
（`CONFIG_KSU=m CONFIG_KSU_TRACEPOINT_HOOK=y CONFIG_KSU_SELINUX_BITMAP=y`）。
目标配置与构建期额外宏见 `src/kmod/build_ko42.sh` 与 `tools/wlz_target.config`。
注意 kbuild 不接受含空格的 `KSRC` 路径；若源码目录路径带空格，可先
`mount --bind "<src>" /root/ksrc42` 再以 `KSRC=/root/ksrc42` 构建。
> 必须使用 `Kernel Source Code/LIO-AL00_HarmonyOS4.2.0_Opensource/Code_Opensource/kernel`
> 这份 4.2.0 源码树（与目标 ABI 一致，`struct mutex` 为 32 字节）；不要使用含
> `CONFIG_HW_VIP_THREAD` 字段的其它内核副本（`struct mutex` 40 字节，会导致
> task_work/su 授权在真机失效）。

### 4.2 提权载荷与加载器（`src/cve_gate_direct`）

```bash
export ANDROID_NDK=/path/to/android-ndk/toolchains/llvm/prebuilt/linux-x86_64
bash src/cve_gate_direct/build_embed.sh        # 可选：重建 build/embed/{hu_arm64,cve_exp64_arm64}
bash src/cve_gate_direct/build.sh direct       # 输出 build/out/cve_gate_direct.so
bash src/cve_gate_direct/loader/build.sh       # 输出 loader/load_ko_bitmap
```

`build/embed/hu_arm64`、`build/embed/cve_exp64_arm64` 为嵌入载荷（已随仓库提供）；
`build_embed.sh` 可从 `src/targets/WLZ-AN00/hu.c` 与 `exp64/` 重新生成，其中 `hu_arm64`
可字节级复现。如更新了 `bin/cve_gate.so`，可用 `python3 src/cve_gate_direct/extract_blobs.py`
重新提取。

### 4.3 `su` 客户端（`src/userspace/su_client`）

```bash
cd src/userspace/su_client
aarch64-linux-gnu-gcc -O2 -static -Wall -Wextra -I. su.c -o su_fdchan
```

### 4.4 单测与离线审计

```bash
bash src/tests/run_host_tests.sh        # 4 组 host 单测
bash src/tests/run_abi_audit.sh         # host 测试 + verify_ko.py ABI/CFI 审计
python3 tools/verify_ko.py bin/ksu_wlz_bitmap_fdchan.ko --strict-cfi \
  --kallsyms /path/to/kallsyms.txt
```

## 5. 与 HBN-AL10 的关系、弯路记录

- 逐项对比、偏差矩阵与收敛过程见 [docs/HBN偏差审计.md](docs/HBN偏差审计.md)；
  移植要点与可复用分级见 [docs/PORTING.md](docs/PORTING.md)。
- 关键弯路（UAPI6 降级死路、Vector→LSPosed、CFI 空桩→真实 CFI/CRC、非导出符号
  19→14→0、4 域位图与策略托管、`task_struct` usercopy 崩溃、`priv su` HKIP 适配、
  guard 模式补齐、exploit 概率性失败等）见 [docs/开发历程与弯路.md](docs/开发历程与弯路.md)。
- 结论：主链路（提权/加载/策略托管/单次切域/策略运维/常驻 RW/guard/工具链 build 串）
  已追平 HBN；差异主要在架构路线（完整 KernelSU fork vs 精简自定义 ko）与平台约束
  （WLZ 开启 `HARDENED_USERCOPY`，RW 通道不直接操作 task/cred slab）。

## 6. 完整性核验（2026-12-23 更新）

- 源码快照：`src/kmod` 92 个源文件/头文件（另有 `Kbuild`/`Kconfig`/`LICENSE`/构建脚本）
  与最终构建树一一对应，无缺失；`src/cve_gate_direct` 的 `build.sh` 输入（13 个源文件 +
  `build/embed/{hu_arm64,cve_exp64_arm64}`）与 `loader` 源文件齐全。
- host 单测：`bash src/tests/run_host_tests.sh` 4 组全部 PASS。
- ABI/CFI 审计：`python3 tools/verify_ko.py bin/ksu_wlz_bitmap_fdchan.ko --strict-cfi`
  [1]–[7] 全 PASS（imports=130、forbidden=0、exports=130/130、`__versions`=131、
  `__cfi_check` + `.cfi_jt` 66）。
- 最终产物哈希（`bin/` 与 `release_sdcard/bin/` 字节一致）：
  - `cve_gate.so` sha256 `b0401e0fd0d53455a81d566f722d1585c17c3cc0ae98199910c3303b837022c3`
  - `kernelsu.ko` sha256 `438858e4a3679dbb5db5ab6f10fc04218e7618afa77f616b2420edce29d22473`
  - `su_fdchan` sha256 `933cd22ae66a309348ab7ac509ea892170d45541e852a26e0dfae9ded421d4ee`
  - `load_ko` sha256 `731b63752d031da881ea3a1770ee5f2a1195f4cc263193e0757dfe7fbe50ce04`
  - `ksud_wrapper_fdchan` sha256 `fa1f7b57db6d2fe5011ecdd5ece49543521a484e546397511689cb57b1d55949`
  - `ksud_3.3.2_uapi7` sha256 `08f891d2a58e530458d9ee0554734a351449a9b9b5929fe30287fc728b133bc4`
  - `guard_runtime.sh`（`tools/` 与 `release_sdcard/bin/` 一致）sha256
    `093dfd63674b081becd8d1141d91277a984c59977e11f077fe3d9586439d220e`
  - `release_sdcard/setup.sh` sha256 `6863bc6b2ec49e1d1498122eb8d7f08bc37574f235108381dfa67aa8ef4e9df7`
  - `release_sdcard/verify.sh` sha256 `2745597edb3e18b0fc15108f6f237601a1e74b352c5db85d23c847a6ead1695a`
  - `module/LSPosed-2.2.3.zip` sha256 `1851c6e7a7decdb08620ee51377c2afc7051facfcd9a31d385bc7f8097190d31`
  - `managers/LSPosed-manager.apk` sha256 `76bc6f3ea3afc1e4165a5d1a5725a0160a7f9b99b39b84d96b0af6dbbc0701e2`
- 2026-12-19：LSPosed 由 2.2.2 (7954) 升级为 2.2.3 (7982)，真机 `VERIFY_OK`（详见
  `docs/LSPosed试验记录.md` 顶部更新）。
- 2026-12-22：提权载荷改用备用 `/dev/uhid` 假 fops 载体并加入假页缺失安全重试；
  `setup.sh` 增加同 boot 中毒守卫、失败自动重启与 `PIPE/HUP` 忽略；管理器 App 保持
  seccomp 过滤模式（`action_cache` 放行 `__NR_reboot`），`su` 提权仍清理 seccomp。
- 2026-12-23：syscall hook 切为纯 `sys_enter` tracepoint（不改 syscall 表）；载荷增加
  `checkroot_ref`（SETIDS）清零 + 回读，并在 `setup.sh` / `publish_fdchan.sh` 作为加载硬门禁；
  真机复核 `SETUP_DONE` / `VERIFY_OK`，`stpinfo=896:0:1:0:setids`、`persist.sys.root.status=0`，
  支付保护中心显示“手机未root”。
- `release_sdcard/SHA256SUMS` 全项 `sha256sum -c` 通过；仓库跟踪内容中无 `source/`、`evidence/`、
  截图、日志、构建中间产物等残留；本地最终产物 `bin/`、`release_sdcard/{bin,managers,module}`、
  `SHA256SUMS` 按 `.gitignore` 仅保留在磁盘、不入库。
- 清理状态：`6_Root/Source`、`6_Root/workdir` 已删除；step11 实验归档移至仓库外
  `方案/KernelSU_archive/hbn_step11_20261223`；仓库跟踪 185 个文件。

## 7. 安全声明与许可

- 本项目仅用于**自有设备的本地安全研究**；不提供任何绕过授权/攻击他人设备的能力。
- 内核级 root 会削弱系统安全边界；设备重启后模块消失，请按需 `clean.sh`。
- **许可按组件区分**（详见 [NOTICE.md](NOTICE.md) 与 `LICENSES/`）：
  - `src/kmod`、`src/userspace`、`src/tests`、`tools`、`release_sdcard` 脚本、`docs`：**GPL-2.0-only**
    （KernelSU 上游 kernel/uapi 部分为 GPL-2.0-only，其 userspace 为 GPL-3.0-or-later，本仓库只 fork
    其 kernel 部分；HBN 派生部分为 GPL-2.0）；
  - `src/cve_gate_direct`：**Apache-2.0**（派生自 `qwe28256/IonStack-HW`，含 KernelSnitch
    Apache-2.0 头文件；见该目录 `LICENSE` / `NOTICE` / `README.md`）；
  - 两类组件作为独立程序/聚合分发，Apache-2.0 代码**不**按 GPL-2.0 再许可。
- 归属：KernelSU 上游（GPL-2.0-only 内核部分 / GPL-3.0-or-later userspace）、
  HBN-AL10 KernelSU（`seele0019`，GPL-2.0）、IonStack-HW（`qwe28256`，Apache-2.0，
  含其 NOTICE 列出的上游项目）。第三方二进制与模块不纳入 git；公开 Release 归档
  不包含 ZygiskNext（All Rights Reserved，禁止再分发），请从官方发布页获取。

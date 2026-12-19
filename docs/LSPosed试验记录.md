# LSPosed 原生实现试验记录（WLZ-AN00 / KernelSU）

> 历史文档说明：本文记录 2026-12-04~12-15 的旧环境试验过程与弯路；其中“原生 LSPosed 判死 /
> Vector 是唯一可用方案”的结论仅适用于当时环境，已被 2026-12-15（2.2.2）与 2026-12-19
> （2.2.3）复验推翻。最终方案为 ZygiskNext 1.5.3 + LSPosed 2.2.3 (7982) + Magic Mount-rs，
> 详见 `README.md` / `使用说明.md` 与顶部更新。

> **2026-12-19 新版复验更新（LSPosed 2.2.3 / 7982）：** 用户提供官方
> `LSPosed-v2.2.3-7982-release.zip`（sha256 `1851c6e7…0d31`），已在一键包中替换
> 2.2.2 并真机回归通过：`ksud module install` 可直接安装该 XZ 压缩的官方 zip；
> 2.2.3 管理器签名与 2.2.2 不同，需先卸载旧管理器再安装（`root_setup.sh` 已按
> versionCode 7982 自动处理）。实测 `lspctl status`：`LSPosed 2.2.3 (7982)`、
> `API: 102`、`System server: connected`；管理器界面显示“已激活 / 2.2.3 (7982) /
> API 102 / Dex 优化器包装器 支持 (已挂载) / Xposed API 调用保护 已启用”；
> `lspd` 常驻，ZygiskNext `inject_state=1` 且 64/32 位均加载 `zygisk_lsposed`，
> 无 LSPosed 崩溃；`verify.sh` 输出 `VERIFY_OK`。详见交接 §11.42。
> 注：首次打开管理器会触发华为系统“风险提示/移入管控”弹窗，选择“继续使用/取消”
> 即可；2.2.3 还会提示“推荐使用寄生管理器”，可点“不再显示/确定”关闭。

> 设备：HUAWEI nova 6 5G（WLZ-AN00）/ HarmonyOS 4.2.0.121 / Kernel 5.10.43
> 试验时间：2026-12-04 ~ 2026-12-10
> 结论（旧环境历史结论）：原生 LSPosed 2.x 在当时的旧环境判死，Xposed 能力统一走 Vector 2.2。
> **2026-12-15 复验已推翻该结论对当前 step5 的适用性，见顶部更新和文末第九节。**
> 本文是过程留档；试验产生的临时文件已清理（见文末第八节）。

> **2026-12-15 18:40 复验更新（当前 step5 / UAPI7）：**
> 在当前 root 环境（boot ed3b115b…，UAPI7）重新安装 ZygiskNext 1.5.3 +
> 官方 LSPosed 2.2.2 (7954)，清理 `/data/adb/lspd` 后执行一次
> `ksud soft-reboot`，LSPosed 正常启动：`lspd` 常驻、`lspctl status` 显示
> `System server: connected`、管理器显示“已激活 2.2.2 (7954) API 102”，
> `system_server` maps 命中 `zygisk_lsposed/zygisk/arm64-v8a.so`。
> 旧 `free(0x5a)` bridge 崩溃在本轮**未复现**。
>
> 但本轮也发现一个集成阻断：**冷启动 one-click 在装 ZN 的情况下会卡在
> late-load module stage**（`ksud post-fs-data` 的 ZygiskNext daemon 继承 stdout
> 管道，命令替换等不到 EOF），本轮是通过再执行一次 `ksud soft-reboot` 恢复的。
> 因此当前只能确认“ZN + LSPosed 在该 root 环境可行”，不能确认
> “冷启动一键激活已经无人值守可用”。详见 `evidence/29_ZygiskNext_LSPosed_可行性验证.txt`
> 与 `source/zn_lsp_20261215/`。第三方 Xposed 模块的实际 hook 兼容性仍待逐项验证。

---

## 一、试验目标与背景

KernelSU 方案跑通后（官方管理器 + root/模块管理 + Vector），剩余的唯一诉求是：**能否让官方 LSPosed 本体（而非 Vector）在本机 KSU 环境运行**。为此按"先复现、再换版本、再挖根因、最后评估修复可行性"的顺序做了六轮试验，并附带评估了 HKIP/SELinux 绕过与混合模式两条支线。

所有试验均在真机进行，每轮结束后恢复到"KSU + ZN 1.5.3 + Vector 2.2 可用"状态。**未改动正式方案文件，未改动二进制，未重刷机。**

---

## 二、结论速览（历史，2026-12-04~12-10；已被后续复验推翻）

> 下表是旧环境（早期 UAPI5/旧 ko/Vector 时期）的试验结论；2026-12-15 起 LSPosed 2.2.2 已正常，
> 2026-12-19 起 2.2.3 已作为最终方案，Vector 已退役。下表仅作过程留档。

| 尝试方向 | 结果 | 定性 |
|---|---|---|
| LSPosed 2.2.2 标准启动（旧环境） | 崩 `free(0x5a)` / code 128 | 旧环境判死（后复验推翻） |
| 换 LSPosed 2.2.0（旧环境） | 崩 `fault 0x314` / `x0=0x5a` | 旧环境判死，且证实是环境性魔数 |
| 挖上游二进制根因 | 定位到 native hook 引擎代差 | 不改二进制无解（旧环境结论） |
| 借 Vector 文件修复 LSPosed | JNI 符号按包名绑定，ABI 不兼容 | 无需实测，判死 |
| 排查启动链更早问题 | 无更早阻断；推翻"未进 Java main"旧判断 | 排除 |
| `unshare -m` 受控复验 2.2.0 | 崩溃形态逐字节不变 | 排除方法学噪声 |
| HKIP / 宽容 SELinux 绕过 | 信任根在 EL2/EL3，源码只有调用端 | 命题不成立 |
| Magisk + KSU 混合 | 只能半混合，KSU 无法真正接管 | 维持现状更优 |

**旧环境一句话结论（已过时）**：当时两版官方 LSPosed 2.x 崩在 native 层，Vector 是唯一可用形态。
**当前结论（2026-12-19）**：LSPosed 2.2.3 (7982) 与 ZygiskNext 1.5.3 配合正常，
`System server: connected`、管理器已激活；Vector 路线退役。

---

## 三、试验时间线（逐轮，2026-12-04~12-10 历史过程）

> 以下各轮为旧环境过程留档，其中“判死/不必再试”的结论已被 2026-12-15（2.2.2）与
> 2026-12-19（2.2.3）复验推翻；最终方案见顶部更新。

### 轮次 0：LSPosed 2.2.2 崩溃基线（12-04 ~ 12-09）

- 纯净装 ZN 1.5.3 + LSPosed 2.2.2(7954) 标准 `service.sh`，ZN 完全正常（`zygote_states:2`、`inject_state:1`、`root_status:✅KernelSU`、`preloaded 1/1`），monitor 可用、未走 bind mount、sepolicy 未挡。
- 崩溃依旧：`LSPSystemServerService: starting new bridge` → `SIGSEGV code128 in tid(Thread-2)` → `#00 free+0` / `#01 libdaemon.so+0xcea54`，`x0=0x5a`，随后 `connect lspbridge-... Connection refused`。
- **根因**：`libdaemon.so` 在建立 system_server bridge 时向 `free()` 传非法指针 `0x5a`。与 ZN monitor、bind mount、sepolicy、运行域、ko 版本全部无关。
- 对照：同一 LSPosed 2.2.2 在 Magisk live 域下 bridge 正常 → 问题专属本机 KSU/bionic/HKIP 环境。
- 初期误把"monitor unavailable → bind mount → 崩溃"当因果链，后续纯净实验证明那是并行路径的表象，两条路径汇到同一个 `libdaemon.so`。

### 轮次 1：改换 LSPosed 2.2.0（12-10 09:35~09:43）

- 包来源：`6_Root/Magisk/packages/legacy-1.5.0-2.2.0/LSPosed-2.2.0.zip`（md5 `ef446994…`）。
- 实验前预期：2.2.0 的 `libdaemon.so`(arm64) 仅 822 KB，而 2.2.2 崩溃偏移 `0xcea54`(=846932) 已超出该库大小 → 崩溃点不存在于 2.2.0，可能存活。
- 组装成 ZN companion 模块（zygisk/arm64-v8a.so=libframework.so、lib/libpreload64.so、bin/dex2oat64），停 Vector、装 2.2.0、装 manager。
- **结果：也崩，且更早**：
  - `Cmdline: lspd, pid 4282, uid 0` → `SIGSEGV code 1 (SEGV_MAPERR) fault addr 0x314`
  - 寄存器 `x0=0x5a`、`x1=0xa5`、`x2=0xff`、`x3=0x60`、`x4=0xc5`、`x5=0x314`，`lr=sp=pc=0x314`，`Cause: null pointer dereference`，`#00 pc 0x314 <unknown>`
  - `lspd procs: 0`、`system_server lsp_maps=0`，bridge 未建立。
- **关键结论**：`0x5a` 在两版崩溃中都出现 → 这是本机环境传给 native 层的同一非法魔数，不是某版本特定偏移。原生 LSPosed 2.x 两版判死，不必再试其他 2.x 小版本。

### 轮次 2：上游二进制根因挖掘（12-10 09:50~10:00）

目标：找"不改二进制"就能规避的修复。

- **崩溃形态澄清**：本机两崩都是 lspd daemon 自身启动阶段，不同于上游著名的 system_server JIT 崩溃（5ec1cff 2024-06：`fault 0x1001f` / `JitCodeCache::IsMethodBeingCompiled`）。不能套用 JIT 结论。
- **`0x5a` 定性**：`0x5a/0xa5/0xff/0x60/0xc5` 是一组互补小整数，非 ART 魔数、非 dex2oat 混淆；是 native 层内存被错写后，小整数被当指针/堆块头使用（scudo 错误表无 `0x5a` 精确匹配）。`pc=lr=sp` 全 `0x314` 说明栈/PC 被整体污染。
- **三版库布局对比（Python 提取 ELF）**：

| 版本 | `libdaemon.so`(arm64) | hook 引擎结构 |
|---|---|---|
| 官方 2.2.0 | 822,352 B | 静态链入旧 LSPlant，几乎无 LSPlant 符号 |
| 官方 2.2.2 | 972,240 B | 同上 |
| Vector 2.2 | 553,176 B（瘦身 40%） | 外挂独立 `libdobby.so`(247KB)，保留 LSPlant 符号 |

- Vector 是 JingMatrix 分支 2026-11 把 LSPlant rebase 到 master `43fbc87` 的重构版（含 JIT/hook 时序修复）。
- **结论修正**：Vector 能活不只是"bridge 实现不同"，更是 **native hook 引擎换了一代**。上游确有 JIT 家族修复（LSPlant `jit.cxx`、5ec1cff 补丁、LSPosed 1.9.2 changelog），但都是 JIT 家族，对启动期崩溃帮助有限；上游无针对本机 lspd 启动崩溃的专门 issue/修复。
- **不改二进制的三条路全否**：① 升级 hook 引擎 = 换回 Vector；② 配置层规避（缩 scope、避高频 JIT 方法）只对 JIT 家族有效；③ 无现成上游修复。

### 轮次 3：借 Vector 文件修复 LSPosed（12-10 10:00）

问题：把 Vector 2.2 的 native 文件换进官方 2.2.x，让官方版活过来？用 Python 解析三方 `daemon.apk` 的 dex + arm64 `libdaemon.so`，**ABI 层判死，无需实测**：

1. **JNI 符号绑定不同 Java 包名**（硬性不兼容）：
   - Vector：`Java_org_matrix_vector_daemon_*`（6 个：`Dex2OatServer_doMountNative` / `getSockPath` / `setSockCreateContext`、`LogcatMonitor_runLogcat`、`ObfuscationManager_*`）
   - LSPosed 2.2.0：`Java_org_lsposed_lspd_service_*`（8 个：`Dex2OatService_*`、`LSPSystemServerService_nativeStartBridge`、`LogcatService_runLogcat`、`ObfuscationManager_*`）
   - 直接换 `.so` 会在 JNI 注册期 `UnsatisfiedLinkError`。
2. **bridge 机制本身不同**：LSPosed 崩溃入口 `nativeStartBridge`（dex+so 均在 2.2.0 出现，2.2.2 dex 有但 so 符号被 strip）在 Vector **完全不存在**；Vector 走 `org/matrix/vector/nativebridge/` + `VectorLegacyBridge`（Java 层 + nativebridge）。不是"同一个函数修好了"，是那条会崩的路径根本不在。
3. **库结构**：Vector `classes.dex` 669,312 B + `libdaemon.so` 553,176 B + `libdobby.so` 247,392 B；LSPosed 2.2.0 dex 389,228 B + so 822,352 B（无 dobby）；2.2.2 dex 610,628 B + so 972,240 B（含 riscv64）。

**结论**：借文件在概念上不成立；要"借"只能连 Java 层整体换成 Vector，等于直接用 Vector，绕回现状。

### 轮次 4：启动链更早问题排查（12-10 10:05）

目标：找比 `0x5a` 更早的阻断环节。用 su 读真机 `/data/tombstones/`（普通 pull 因属主 tombstoned 被拒）：

- `tombstone_02`（2.2.0）：`pid/tid 4282 name=main`、`uptime 0s`、`uid 0`、`SIGSEGV code 1 fault 0x314`、上述 poison 寄存器、`backtrace 仅 #00 0x314`；`x8/x9` 指向 `daemon.apk` 映射，`x10/x16` 指向 `[anon:dalvik-main space]` 全 0 区；崩溃现场内存出现 `../sepolicy.rule`、`../service.sh`、`../uninstall.sh`（daemon 正遍历模块目录）。
- `tombstone_01/00/31`（2.2.2）：`tid=Thread-2`、`free+0` / `libdaemon.so+0xcea54`、`x0=0x5a code 128`。
- 两份 open files 都有 `fd 4: /sys/kernel/tracing/trace_marker`（KSU supercall 通道），lspd 在 uid=0/shell 域运行。Vector 同样继承该 fd，故非充分原因。
- 当时提出 4 个候选：裸跑 daemon 未加 `unshare -m`（实验变量）、toybox 无 `--propagation`（service.sh 实际失败）、ART 初始化期崩溃、trace_marker 继承；并排除 dex2oat（崩溃前的 `dalvik.vm.dex2oat-flags=--inline-max-code-units=0` 与 Vector 成功环境一致）。
- **当时的"未进 Java main、死在 ART 初始化期"判断后来被轮次 5 推翻**（清日志后抓取时机/范围没覆盖到那一段）。

### 轮次 5：`unshare -m` 受控复验 2.2.0（12-10 10:12）

- 方法：`run_exp_unshare.sh` 基于 `run_exp.sh`，**唯一变量**是把 daemon 启动改为 `unshare -m /system/bin/sh .../daemon --force`（对齐 `deploy_vector.sh` 已验证成功路径），其余流程完全一致。实验前备份模块。
- **结果：崩溃形态完全没变**。`tombstone_03`（pid 15504，main 线程）：`SIGSEGV code 1 fault 0x314`、`x0..x5 = 0x5a/0xa5/0xff/0x60/0xc5/0x314`、`pc=lr=sp=0x314`、`backtrace 仅 #00 0x314`、`uptime 0s`——与上轮逐字节同构。`lsp_maps=0`。
- **关键认知修正**：本轮 verbose 日志明确记录 `START RuntimeInit` → `OpenDexFilesFromOat: fallback to load dex file from apk` → **`Calling main entry org.lsposed.lspd.Main`** → `Fatal signal 11`。即 2.2.0 **确实进了 Java main**，真实崩溃点在 **Java main 之后、bridge 之前的 native 层**；进程存活约 13 秒（`uptime 0s` 是 debuggerd 计时口径）。上一轮"死在 ART 初始化期"是误判。
- `OpenDexFilesFromOat fallback` 不是差异点（Vector 同样无 oat 却正常）；`lspctl` 缺失是实验组装模块未含该文件所致，非设备问题。
- **定论**：`unshare -m` 既不是解药也不是噪声源；两轮崩溃是同一稳定可复现的 native 层问题，发生在 Java main 之后。原生 LSPosed 2.x 判死结论不变，证据更干净。

---

## 四、关联支线一：HKIP / 宽容 SELinux 绕过评估（12-09 20:50）

- 源码位置：WSL `/root/wlz/Code_Opensource/kernel/`，HKIP 核心在 `security/selinux/ss/policydb_hkip.c`、`drivers/hhee/selinux_harden/selinux_harden.c`。
- **命题不成立**：HKIP 信任根在 EL2(HHEE) + EL3(TrustZone)，开源内核树只有 HVC 调用号（`HKIP_HVC_ROWM_SET_BIT=0xC6001050`、`HHEE_PERMISIVE=0xC9000004` 等），裁决逻辑在闭源固件，源码里研究不出来。
- 真机 config：`HKIP_SELINUX_PROT=y`；`SECURITY_SELINUX_DEVELOP` 与 `SECURITY_SELINUX_DISABLE` 均未设置（标准 permissive 开关被编译掉）；`HKIP_CFI_HARDEN=y`、`HKIP_XOM_CODE=y`、`HKIP_PRMEM=y`。
- 机制实证：permissive_map / symtab / avtab 全在 prmem 受保护池，由 HHEE stage-2 页表保护，普通内核写触发 `HHEE_EV_OS_DATA_OVERWRITE(0x202)` → SIGSEGV code128。`selinux_harden.c` 把 `avtab_destroy` 改为 `pfree(prmem)`，解释了 fake policy 浅拷后空指针 panic。
- 三条路径判死：① 伪造 permissive policydb（无 DEVELOP 入口 + avtab 写被 trap + 浅拷即 panic）；② HVC `HKIP_PERMISSIVE`（仅存在于 hkip_test 驱动，真机无该 config，需安全世界授权）；③ 改 stage-2 页表 / 劫持 HVC（EL1 权限低于 EL2）。
- **目标错配（最重要）**：即使宽容 SELinux 成功也救不了 LSPosed 的 native 崩溃，对当前 KSU+Vector 方案无增益。不投入。

## 五、关联支线二：Magisk + KSU 混合模式评估（12-09）

设想"用 Magisk 方案实现 LSPosed，root/模块授权交给 KernelSU"：结论是只能半混合，KSU 无法真正接管，Magisk 域与 KSU 授权链无法同时作为唯一 root 真源。**维持现状（KSU 管 root/模块 + Vector 跑 Xposed）更优。**

---

## 六、历史结论与建议（2026-12-04~12-10；已被 2026-12-15/12-19 复验推翻）

> 以下四条是旧环境结论，仅作弯路留档；当前最终方案见顶部 2026-12-19 更新与 §九。

1. 原生 LSPosed 2.2.0 / 2.2.2 在本机 KSU 环境均判死，崩溃是 native hook 引擎在本机 bionic/HKIP 环境下的启动期兼容问题，稳定可复现，与版本、sepolicy、bind mount、运行域、ko 版本、mount namespace 均无关。
2. 借 Vector 文件、改配置规避、绕 SELinux、混合装 Magisk 四条修复思路全部排除；上游无针对本机崩溃的现成二进制外修复。
3. **Vector 2.2 就是那个已完成的修复**——它把 native hook 引擎换成 dobby + 新 LSPlant，绕开了会崩的路径，是本机唯一验证可用的 Xposed 形态。
4. 不建议再投入 LSPosed 本体或其他 2.x 小版本；日常稳定方案 = 官方 KSU 管理器 + root/模块管理 + ZN 1.5.3 + Vector 2.2。

## 七、设备终态与恢复（历史，2026-12-10）

每轮试验后均全量重跑 `deploy_vector.sh` + `cli modules enable com.omarea.vtools` 恢复。最后一次（12-10 10:12）终态：

- root `uid=0`，ko 已加载，`vectord=24654` 常驻；
- `Framework 2.2 / API 102 / Enabled Modules: 1`，场景模块 `STATUS=enabled`；
- `vector in system_server maps: 3`，多 app 走 `VectorZygiskBridge`；
- 试验装的 LSPosed 模块已清除，无残留。

## 八、试验产物清理（历史路径，均已清理）

以下试验目录已移入项目内回收站（软删除，可恢复）：

| 目录 | 内容 | 原用途 |
|---|---|---|
| `_lsp220_test/` | 2.2.0 解压包、assembled 模块、run_exp / run_exp_unshare / restore / relaunch 脚本 | 轮次 1、4、5 |
| `_lsp222_test/` | 2.2.2 对比包 | 轮次 0 |
| `_vec_borrow/` | `daemon.apk` + JNI/ELF 符号扫描脚本 scan.py / scan2.py | 轮次 3 |
| `_bootchain_probe/` | tombstone 分析辅助目录 | 轮次 4 |
| `_lsp_experiment_20261209/` | （更早）LSPosed 源码副本、一次性实验脚本、中间截图等 | 管理器迁移期试验 |

正式方案文件（KSU `bin/`、`module/`、`source/`、`tools/`、`evidence/` 与各脚本）**未改动**。

## 九、2026-12-15 复验（当前 step5 / UAPI7）

环境：boot `ed3b115b-597b-412b-b044-f855556fb729`，KernelSU 3.3.2/UAPI7，
ZN 1.5.3，LSPosed 2.2.2 (7954)。

- **ZygiskNext + Vector 2.2**：安装后 `ksud soft-reboot`，ZN `inject_state=1`、
  `modules64/32=zygisk_vector`，Vector Framework 2.2/API102 正常，`vectord` 常驻。
- **ZygiskNext + 官方 LSPosed 2.2.2**：
  - 首次安装后的直接 soft reboot 出现 `lspd exited unexpectedly, code=1`
    （`open /data/adb/lspd/monitor` 失败 + 无法获取 lock），不是旧
    `free(0x5a)` 崩溃；清理 `/data/adb/lspd` 后再次 soft reboot：
    `lspd` 常驻、`lspctl status` 显示 `System server: connected`、
    管理器显示“已激活 2.2.2 (7954) / API 102”，
    `system_server` maps 命中 `zygisk_lsposed/zygisk/arm64-v8a.so`。
  - 不清理状态连续再 soft reboot 仍正常。
  - ZN 状态：`inject_state=1`，`modules64/32=zygisk_lsposed`。
- **仍存在的问题（历史记录；已解决）**：
  - 冷启动 one-click 在已装 ZN 时卡在
    `[modules] late-load module stages`：`publish_fdchan.sh` 的命令替换等待
    ZN daemon 继承的 stdout 管道，root 已加载但 publish 不返回；
    当前通过再执行 `ksud soft-reboot` 恢复。该问题需要改 module stage 的
    输出/守护进程处理，或把软重启纳入一键流程。
    → 设备端 `release_sdcard` 一键包已改为安装后主动 `ksud soft-reboot`，并持续回归通过。
  - 第三方 Xposed 模块的实际 hook A/B 未逐项验证；管理器当前只列出
    `核心破解`、`Scene5 Alpha` 两个 legacy 模块。
  - ZN/LSPosed 可用不代表 step5 的 CFI/CRC/sig_enforce 安全差距已解决。
    → 后续 step11–step15 已完成真实 CFI/CRC、sig_enforce 恢复、UAPI 配对与 guard 收敛。
- 证据：`evidence/29_ZygiskNext_LSPosed_可行性验证.txt`、
  `source/zn_lsp_20261215/`（历史路径，已在项目整理时删除）。

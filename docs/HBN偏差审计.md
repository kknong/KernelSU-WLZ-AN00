# HBN-AL10 ↔ WLZ-AN00 KernelSU 逐层偏差审计

> 历史文档说明：本文为 2026-12-14 起持续更新的对照/审计记录，文中 `/root/...`、`evidence/...`、`source/...` 为开发机历史路径；当前源码与文档布局见仓库 `README.md` 与 `src/`、`docs/`。
>
> **最终状态（2026-12-23）：** §4 六条建议与内联建议（C5/C6/R13 等）均已落实并真机验证，详见文末 step15 更新。当前基线：UAPI7 + 4 域位图策略托管 + 真实 CFI/CRC + 纯 `sys_enter` tracepoint（不再改写 syscall 表）+ 载荷 `checkroot_ref`（SETIDS）清零 + guard + `@wlz_rw_v1` 常驻通道 + ZygiskNext 1.5.3 + LSPosed 2.2.3。**下方 §0–§4 正文为 2026-12-14 审计时点快照，仅作历史对照**；各条“进展更新”与文末 step13/14/15 及 `docs/整理与开源说明.md` 的 2026-12-22/23 记录为最新结论。

> 审计对象：参考项目 `_ksu_hbn_eval`（HBN-AL10，作者 seele0019）与本项目 `方案/KernelSU`（WLZ-AN00）。
> 审计方式：静态代码/文档审阅 + 全仓检索 + WSL 实际编译树 `/root/ksuext` 交叉核对（本报告 2026-12-14 审计时点未在真机执行命令；2026-12-15 第一至第五步已由后续实施过程在真机逐项验证，见下方进展更新、交接 §11.18–§11.26 及 evidence/21–32）。
> 证据标注：`(已核实)` = 已读到对应代码/文档；`(推测)` = 基于代码路径的推断，尚未实机 A/B。

> **进展更新（2026-12-14 22:04）：** 本报告中的部分差距已补齐：B3 的 su `prctl` 提权回退（第一项）、B2 的每次提权 `refresh`/`avcback` 自愈、B5 的 su/ksud 暴露面 guard（第二项）均已实现并实机验证。B1 的运行期 `--policy-status/rebind/restore/avcback` CLI 仍未实现；完整 su CLI、`PFA_NO_NEW_PRIVS`、审计环等仍为差距。详见 `KernelSU_适配交接说明.md` §11.16/§11.17。以下矩阵/风险表保留 2026-12-14 13:00 审计时点内容，其中“无调用点/无 guard/无 prctl 回退”等历史表述不再代表最新状态。
>
> **进展更新（2026-12-15 10:35）：** 第一步（B1 策略运行期运维）与第二步已完成并实机验证：① POLICY_CTL ioctl/prctl + `su --policy-status/rebind/restore/avcback` + guard 策略健康/回滚（§11.18）；② `PFA_NO_NEW_PRIVS` 清理（C5/R17 已修，`nnp_probe` A/B `child_nnp 1→0`）、`su_domain=auto` 候选回退（system_server→init→kernel→su，B6）、每 cred 回读校验与 `su_domain_active/verified/grant_count/domain_switch_count/domain_switch_fail_count` 审计参数（§11.19）。仍为差距：完整审计环/`GET_AUDIT`/`su --audit`（B8）、完整 su CLI/一键激活/ABI-CFI 审计（B7）等。
>
> **进展更新（2026-12-15 12:15）：** 第三步已完成并实机验证（§11.20）：裸 su 路径重定向（B4 已移植）纳入标准发布/恢复参数（`su_domain=auto su_redirect_path=/data/adb/su sr_stat_redirect=1`），用户态 `enable_wd.sh`（10s、单实例 pidfile）由 `guard_runtime.sh` 安装并 setsid 拉起纳入标准流程；移除触发 `kernel/tracepoint.c:312 WARN` 且无恢复能力的内核 watchdog v6；新 ko `98d42767…`，标准 `publish_fdchan.sh` 全程验证通过（无 watchdog 告警、看门狗 enable 0→1、裸 su 5/5=0）。
>
> **进展更新（2026-12-16 22:05）：** CFI/CRC loader 下一步已实测（§11.27 / evidence 34）：loader 表补 `__ubsan_handle_cfi_check_fail_abort`/`__cfi_slowpath`（207 项）、默认保留 `__versions`、v8 选择性 UND（导出 import 交内核 `check_version` 真校验，非导出仍 ABS 旁路）；真机负对照（printk/module_layout CRC 篡改）被拒，`hello_lto`（cfi_selftest=0x486e）与 `ksu_probe`（su_grant_count=111）目标-config CFI 装载成功；生产旧 ko legacy 路径回归通过。未解决：3.0↔4.2 `struct module` 布局（`verify_ko [6]`）与 4.2 源码缺失、44 非导出 import 真实 CRC（结构限制）。
> **进展更新（2026-12-16 23:15）：** 完整 kernelsu.ko 已用目标 4.2.0.121 config（LTO/CFI/MODVERSIONS）与目标 Module.symvers 构建并整模块真机加载验证（§11.28）：修复 3.0/4.2 task_struct 偏移（`-DCONFIG_DETECT_HUAWEI_HUNG_TASK=1`，signal 0x850→0x840）；修复裸 su 在 fork 子进程上的 nofault 局限（COW/lazy 页）——execve 快速路径失败时改走 task_work + `do_execveat_common`（loader 符号表 207→210）；真机裸 su 3/3+5/5 成功、CFI failure 0、policy/manager 正常；新 ko md5 `9f6d6258…`。仍未解决：`verify_ko [6]` 的 4.2 struct module 布局（缺 4.2 源码/BTF）、精确 clang 7485623、生产包未切换 CFI ko。
>
> **进展更新（2026-12-15 12:49）：** 第四步（模块挂载闭环）已完成并实机验证（§11.21）：WLZ 运行期新建 loop 设备的块读持续 EIO（六组 A/B、无 AVC，底层原因未定位），改用无 loop 的 Magic Mount-rs v4.2.1（tmpfs + bind mount，上游 release SHA256 校验）后普通模块 `system/` 挂载成功，并传播到 zygote / system_server / systemui / 管理器进程；内核补 `EVENT_SERVICES`（首调返回 1、post-fs-data 重置），`publish_fdchan.sh`/`restore_runtime.sh` 在 guard1 后以 root 经 nsenter 自动执行 `ksud post-fs-data` 与 `ksud services`，`post-fs-data.sh`/`service.sh` 实机执行（uid=0、KSU_LATE_LOAD=1）；新 ko `ac445111…`，实机 boot `dc1e8364…`，证据 `evidence/23_step4_loop_IO_A_B_验证.txt`、`evidence/24_step4_模块挂载_EVENT_SERVICES_验证.txt`。R4 的“late-load 无模块挂载/服务”用户态闭环已补，但内核 `ksu_ksud_init()` 早启路径、`late-load.sh`/boot-completed 阶段仍未覆盖；本报告矩阵/风险表仍保留 2026-12-14 审计时点内容。
>
> **进展更新（2026-12-15 13:34；18:00 安全更正）：** 第五步功能面已实机验证（§11.22）：① HBN 风格 su CLI 补齐 `--info/--list/--allow/--deny/--audit` 与 `-M/-p/-m/-l/-c` 多参数等；管理动作先 grant_root 再打开 0600 `/dev/ksu_hbn`，policy 操作仍走 prctl、无需 root。② 内核新增 INFO/ALLOWLIST/AUDIT 三个 `/dev/ksu_hbn` ioctl（0x23/0x24/0x25）、16 条事件审计环、allowlist ADD/DEL/LIST/CHECK；`--allow/--deny` 复用 app_profile 并验证了异步落盘 `/data/adb/ksu/.allowlist`。③ 新增 `tools/activate_fdchan.ps1`（可 `-Rollback`/`-SkipChain`/`-Rounds`）与根目录 `.bat`，guard 新增 `--rollback`；在 boot `5b7eac9d…` 实测一键激活、guard 回滚、恢复 rebind、guard-only 均通过。④ 18:00 安全更正：真机目标（`/proc/config.gz`/boot config）启用 `CONFIG_CFI_CLANG=y`、`CONFIG_CFI_CLANG_SHADOW=y`、`CONFIG_LTO_CLANG_FULL=y`、`CONFIG_HKIP_CFI_HARDEN=y`、`CONFIG_MODVERSIONS=y`、`CONFIG_MODULE_SIG_FORCE=y`；模块是用关闭 LTO/CFI/HKIP_CFI_HARDEN 的构建 config（`wlz_build.config`）编出的空 `__cfi_check`（4 字节 `ret`）、无 `.cfi_jt`/typeid、`__versions` 0 条，按真机目标 config 的 `verify_ko.py` 现在 **FAIL**；loader 未恢复 `sig_enforce`（当前 N）；host/UAPI 单测仍通过；构建树/真机 `selinux_state` 三字段仍差 8 字节（0x50/0x58/0x60 vs 0x48/0x50/0x58）。原“目标 CFI/BTI/LTO 全未启用”是误用 `wlz_kernel.config`。证据：`evidence/25…`、`26…`、`27…`、`28…`；新 su `000da82a…`，新 ko `14839c72…`。
>
> **进展更新（2026-12-15 20:11；设备端 `/sdcard` 一键包与安全修复）：** 安全差距中与运行脚本相关的几项已修补并实测：① guard 在加载后恢复 `sig_enforce=Y`（干净安装实测 N→Y）；② enable_wd 看门狗每 10 秒把管理器写回的 `/data/adb/ksud` 实体恢复成 `/data/adb/ksu/bin/ksud` 软链，guard 会重启看门狗以加载更新（打开 manager 后 verify 实测恢复）；③ `setup.sh` 暂存文件 0700 并清理（含 loader_steps），`clean.sh` 清掉所有模块与旧调试物，保留包/管理器/Shizuku；④ setup/clean 运行前强制 `sha256sum -c SHA256SUMS`。**仍存差距**：CFI/LTO/HKIP_CFI_HARDEN/CRC 未修（目标 Module.symvers 缺失，`verify_ko.py` 仍 FAIL）、交互裸 su 仍失败、manager 会话期 main.jar 仍 0644、包仍在共享存储。详见交接 §11.25 与 `evidence/31`。
>
> **进展更新（2026-12-15 22:40；CFI/LTO/CRC 前置 spike）：** 从 `WLZ-AN00/boot/Image` 提取出目标 **12,565 条 Module.symvers 及真实 CRC**，用真机厂商模块 `__versions` 独立校验 99/99 + 2/2 命中；安装 clang/LLD 12.0.7（12.0.7 版本匹配，build 字符串为 dev，非目标 7485623）；用目标 4.2.0.121 config + LTO/CFI/MODVERSIONS 编译最小探针成功，`verify_ko.py` 的 `[7]` 真实 CFI/CRC 项通过。**当前卡点转移到 loader 与源/目标 ABI**：loader 硬编码表缺 `__ubsan_handle_cfi_check_fail_abort`/`__cfi_slowpath`，且装载前清零 `__versions`（运行期 CRC 会被去掉）；3.0 源 + 4.2 config 的 `this_module.init` 为 0x168，目标厂商为 0x160（loader 有重定位 workaround）；当前 kernelsu 还有 44 个非导出 import。生产 ko 未切换、真机未装载测试探针。详见交接 §11.26、`evidence/32`、`source/cfi_crc_spike_20261215/`。

> **进展更新（2026-12-22）：** 管理器 App 的 seccomp 处理改为与 HBN 语义对齐：HBN 仅在 `ksu_grant_current_root()` 调 `ksu_disable_seccomp()`，管理器 App 本身保留过滤器；本项目两处管理器路径不再 `disable_seccomp()`，改为 `ksu_seccomp_allow_cache()` 在 `action_cache` 放行 `__NR_reboot`（供 `KSU_INSTALL_MAGIC`），管理器 UI 显示“过滤模式”，`su`/`GRANT_ROOT`/ctx 提权路径仍清理 seccomp。其余 12-19 变更（`/dev/uhid` 假 fops 载体、假页安全重试、同 boot 中毒守卫、`/dev/.dd_done` 与 `SET_INIT_PGRP` 处理）属 WLZ 平台兼容，不改变 HBN 对齐面（详见交接 §11.44–§11.48）。
>
> **进展更新（2026-12-19 起持续）：** 设备端链路修复与稳健性改动见文末及交接 §11.44–§11.48：`/dev/.dd_done` 白名单/CLOEXEC 处理、`SET_INIT_PGRP` fallback、`/dev/uhid` 假 fops 靶点与安全重试、同 boot 中毒守卫与自动重启、管理器 seccomp 过滤模式保持。

## 0. 结论先行（2026-12-14 审计时点快照）

> **主代理复核（2026-12-14 13:00）**
> 1. **偏移结论已核实为真**：编译树 `selinux/bitmap/ksu_policy_bitmap.h:88-90` 确为
>    `KSPS_STATE_AVC_OFF 0x48` / `KSPS_STATE_POLICY_OFF 0x50` / `KSPS_STATE_MUTEX_OFF 0x58`，
>    且第 86 行明确写着"阶段 A 曾误判为 0x50/0x58/0x60"。交接文档里的旧值已按此更正。
> 2. **§1 矩阵第 10 项（模块闭环）已实机复现**：UAPI7 + v3.3.2 下模块页可打开但列表恒空；
>    根因是 `setup_selinux()` 在 `lio_fake_policy=1` 时永久跳过域切换，root 进程停在 app 域，
>    读不到 `/data/adb`（APP 自带 ksud 以 root 跑 `module list` 是正常的，以 app 身份才失败）。
>    详见 `source/selinux_bitmap/阶段D_位图启用.md` 第十八节 §18.3。
> 3. **§2.2-B3 的"直接 `/data/adb/su` 会失败"已实机确认**：`/dev/ksu_hbn` 是 0600，
>    非 root 直接 exec `/data/adb/su` 会在 `open()` 处被 DAC 拒绝；走 `/system/bin/su` + sucompat 才通。
> 4. 报告里"我们 UAPI7 与 HBN UAPI6 不等价""管理器签名校验强于 cmdline 绑定"等结论与我的实测一致。

1. **内核主链路已同构**：底板提权、UAPI 对接、sucompat 重定向、`/dev/ksu_hbn` fd 通道、`policy_store` + 4 域位图、AVC 自管恢复、`su_domain`、seccomp 清理，两边都有对应实现，当前 UAPI7 管理器可用、超级用户列表正常（按任务给定）。
2. **真正的差距不在主链路，而在“运维/兼容/收敛”层**：HBN 有**运行期策略状态查询/rebind/restore/avcback**、**每次 grant 的策略自愈与审计**、**完整 su CLI 与 prctl 提权回退**、**暴露面 guard 与 SELinux 标签收敛**；这些我们没有或只有一半。
3. **我们多了 UAPI7、完整上游 KernelSU 功能面和模块类 ioctl 的真实实现**，但 late-load 模式下模块“开机挂载闭环”和 HBN 一样没有真正打通；管理器模块页“能装/能看”不等于“开机能挂”。
4. **最需要立刻处理的三件事**：①补策略运行期 refresh/avcback/restore，否则 AVC 漂移或策略切换后只能重启；②补 `su` 的 prctl 提权回退/入口兼容（`/dev/ksu_hbn` 是 0600，非 root 直接跑 `/data/adb/su` 打不开节点）；③把 `main.jar` 的 0711/0644 当作**临时绕过**并追根因（HBN 在 cred 里设置了 `cap_ambient`，我们的上游路径没有，见 §3-R8/R9）。

### 0.1 两个必须先纠正的前提

- **偏移值（2026-12-15 step5 进一步更正）**：真机运行内核的 `selinux_state` avc/policy/mutex = **0x48/0x50/0x58**，`policy_store.c` 与 `ksu_policy_bitmap.h` 使用的就是这组实测值。但用当前 GKI 构建树头文件编译得到的字段偏移是 **0x50/0x58/0x60**（`layout_probe.log` 实测）；两者差 8 字节。故旧文档里的“0x50/0x58/0x60 是阶段 A 误判”只说明了真机值，没有区分构建树布局；绝不能把 `wlz_layout_assert.h` 的这三个字段断言简单改成真机值。step5 已删除这三个编译期断言并写明原因，继续用真机常量；`PORTING.md`/交接文档里的旧值说明随后统一修正。HBN 为 0x60/0x68/0x70（`_ksu_hbn_eval/kmod/ksu_policy_store.c:40-42`），两边差 0x18，不是简单平移关系。若照抄旧值会写错字段，可能导致 AVC/策略指针错位甚至重启。
- **当前运行态**：任务给定为 “UAPI7 ko + 管理器 v3.3.2”；交接文档记录的最后实测是 “uapi6 fdchan ko + 管理器 3.3.1-61（32741）”（`KernelSU_适配交接说明.md:29-31`）。两者不一致，说明**产物/部署脚本没有版本锁**。本报告按任务给定的 UAPI7+v3.3.2 分析代码能力，同时把该不一致列入 §2.4。

---

## 1. 能力矩阵对照

图例：**有** = 代码/文档中存在完整实现；**部分** = 有接口但运行闭环不完整，或 late-load 下失效；**无** = 未实现；**等价性**：等价 / 不完全等价 / 不等价（含“我们更强”）。

| # | 能力 | HBN-AL10 | 我们（WLZ-AN00） | 等价性 | 关键证据 |
|---|---|---|---|---|---|
| 1 | 底板提权 | **有**：`aln-root`（CVE-2026-43499，io_uring 栈窗口 + `.cfi_jt` 跳板 + HKIP 合规 cred） | **有**：`cve_gate.so` + `hu` root relay + `load_ko`（同 CVE） | 提权/装载**等价**；HBN 另有常驻 `@aln-rw` 内核 RW RPC，我们不需要，**不完全等价** | HBN `README.md:21-24`, `payload/exploit.c:1-2`, `payload/aln_rw.c:26-28`；我们 `setup.sh:123-138`, `tools/escalate_wlz.sh:4-7`, `阶段D_位图启用.md:339-384` |
| 2 | UAPI 版本 | **uapi6**（`KSU_KERNEL_VER_CODE=30301`） | **uapi7**（`KERNEL_SU_UAPI_VERSION=7`；另有 uapi6 构建脚本/产物） | **不等价**（版本与接口集不同） | HBN `kmod/ksu_uapi_v6.h:40-41`；我们 `/root/ksuext/uapi/supercall.h:13`、`/root/ksuext/uapi/supercall.h.bak_uapi6:13`、`tools/build_fdchan_uapi6.sh:1-5` |
| 3 | ioctl 覆盖 | **22 个命令号 / 25 个 case**；真实现 + 大量安全 no-op | **29 个 case**；大多为真实实现（模块操作、sulog、file wrapper 等） | **不完全等价**（我们覆盖更广；HBN 的部分命令我们返回 ENOTTY，反之亦然） | HBN `kmod/ksu_uapi_v6.h:327-354`, `kmod/ksu_uapi_v6.c:490-611`；我们 `tmp/fdchan_patch/supercall/dispatch.c:813-994` |
| 4 | sucompat / su 重定向 | **有**：sys_enter tracepoint 内改写路径；匹配 `su`、`./su` 及 `/system`、`/vendor`、`/product` 等系统前缀下的 `/su`；可关 stat 重定向 | **有**：syscall 表 hook；**只精确匹配 `/system/bin/su`**；匹配后内核先提权再 exec | **不完全等价**（HBN 覆盖更宽；我们提权时机不同） | HBN `kmod/ksu_prctl_hook.c:430-487`, `kmod/ksu_prctl_dispatch.h:203-257`, `:72-76`；我们 `tmp/fdchan_patch/feature/sucompat.c:31-38,97-255` |
| 5 | fd 通道 | **有**：`/dev/ksu_hbn`（0600）+ `GET_DRIVER_FD`；管理器 fd（GET_INFO/GET_VERSION）、ksud wrapper、su | **有**：同名节点（0600）+ `GET_DRIVER_FD`/`GRANT_ROOT` 两个私有 ioctl；GET_INFO + crown + wrapper | 核心**等价**；**协议不兼容**（magic/token/ioctl 号不同），必须成对部署 | HBN `kmod/ksu_hbn.c:430-450`, `kmod/ksu_hbn_uapi.h:66-72,137-143`；我们 `tmp/fdchan_patch/feature/ksu_hbn_fd.c:61-85,95-100`, `uapi/ksu_hbn_fd.h:17-32`, `supercall/supercall.c:83-96` |
| 6 | policy_store / 位图 | **有**：0x278 副本 + 16 节点 × 384 位（6144）；4 域；sidtab 反查 type | **有**：同结构/同 6144；4 域；**policydb 名字表**反查 type | 功能**等价**；实现**不等价**（见 §2.3-C1） | HBN `kmod/ksu_policy_store.c:311-464`, `kmod/ksu_policy_bitmap.h:114-186`；我们 `source/selinux_bitmap/policy_store.c:437-459,522-581,587-833` |
| 7 | AVC 自管恢复 | **有**：init 时恢复 + **每次 grant refresh 时恢复** + `--policy-avcback` | **有**：只在 init/发布时恢复；`refresh/avcback` 函数**无调用点** | **不完全等价**（我们是一次性，HBN 是持续自愈） | HBN `kmod/ksu_policy_store.c:146-169,515-545,686-697`, `kmod/ksu_selinux.c:284-285`；我们 `source/selinux_bitmap/policy_store.c:175-198,750,932-978`（全树仅定义，无调用） |
| 8 | su_domain | **有**：默认 `auto`，依次探测 system_server → init → kernel → su；每 cred 校验 + 审计环 | **有**：默认固定 `u:r:system_server:s0`；作为 root profile 的 domain 应用 | 结果**等价**（都落到 system_server）；灵活性/校验**不完全等价** | HBN `kmod/ksu_selinux.c:35-43,191-221,276-321`, `kmod/ksu_selinux_policy.h:92-131`；我们 `tmp/fdchan_patch/policy/allowlist.c:34-40,59-63` |
| 9 | seccomp 清理 | **有**：清 `PFA_NO_NEW_PRIVS`、`TIF_SECCOMP`、`seccomp.mode/filter/filter_count`（siglock 下） | **有**：上游 `disable_seccomp()` 清 `TIF_SECCOMP`/mode/filter/filter_count，**未清 `PFA_NO_NEW_PRIVS`**（全树无该符号引用） | **不完全等价**（主要差 NNP） | HBN `kmod/ksu_hbn.c:241-269,275-307`；我们 `/root/ksuext/policy/app_profile.c:80-140,204-206,213`, `tmp/fdchan_patch/feature/ksu_hbn_fd.c:72-76` |
| 10 | 模块支持（`/data/adb/ksud` 与 `modules`） | **部分**：有 `/data/adb/ksu` 布局、ksud/wrapper、`/data/adb/modules` 0700；但**内核侧模块操作全是 no-op/EOPNOTSUPP**，无开机 ksud 服务 | **部分**：内核模块操作是真实实现；但 late-load **跳过 `ksu_ksud_init()`**，无开机 ksud 服务，开机挂载未验证 | **不完全等价**（我们 API 更强；两边运行闭环都缺） | HBN `kmod/ksu_uapi_v6.c:585-608`, `activate/ksu/setup-ksu.sh:1-24`；我们 `tmp/fdchan_patch/supercall/dispatch.c:620-803`, `core/init.c:157-190,199` |
| 11 | 暴露面收敛 | **有**：guard 自动检查/修复 `/data/adb` 0711、`ksu/modules` 0700、`/dev` 0600、ksud 软链、su hash；并 `chcon` 标签 | **部分**：deploy 只做 chmod 与一次软链；**无 guard、无 chcon、无 su hash 回写** | **不等价** | HBN `activate/guard.ps1:212-246`, `activate/ksu/setup_su_redirect.sh:98-125`；我们 `tools/deploy_fdchan.sh:44-53` |
| 12 | 管理器加冕 / 身份 | **有**：按进程 cmdline `me.weishu.kernelsu` 绑定，首次绑定锁定 | **有**：APK v2 签名校验后由 `throne_tracker` 加冕；GET_INFO 再兜底装 fd | **不等价**（我们的签名校验更强；HBN 的 cmdline 绑定可被伪造 argv[0] 抢占，属其安全弱点） | HBN `kmod/ksu_prctl_hook.c:124-170`, `kmod/ksu_uapi_v6.c:105-122`；我们 `Kbuild:143-156`, `/root/ksuext/manager/throne_tracker.c:82,133`, `manager/apk_sign.c:144` |
| 13 | root shell 来源 | 管理器 root shell 由 APK 自带 `lib/arm64/libksud.so` 拉起（与我们的 ftrace 结论同构） | 同左；**不经过 `/system/bin/su`，也不经过 `/data/adb/su`** | **等价**（因此 sucompat/`su` 的差异主要影响第三方调用者，不影响管理器列表） | 我们 `阶段D_位图启用.md:504-514`（ftrace）；HBN 同为官方管理器/libsu 架构（推测） |
| 14 | 构建 / ABI 审计 | **强**：clang16/LLD16，7 项含 `__versions` CRC、KCFI typeid、`.cfi_jt`、BTI | **弱于 HBN**：clang12 + LTO，空 `__cfi_check`，`verify_ko.py` 适配为无 CRC/CFI typeid 的替代检查 | **不等价** | HBN `README.md:114-118`；我们 `PORTING.md:20,34-37`, `core/init.c:81-85`, `tools/verify_ko.py` |

**矩阵结论**：第 1、5、6、13 项可视为“等价或核心等价”；第 2、3、4、7、8、9、10、11、12、14 项均为“不完全等价/不等价”，其中 **7（策略自愈）**、**11（暴露面）**、**4（su 入口）** 是实际会咬人的差距；第 9 项的 NNP 差异是“可能咬人但尚未验证”。

---

## 2. 真实偏差清单

### 2.1 我们有、HBN 没有（多为能力增量，也有新暴露面）

**A1. UAPI7 及 23/24/25 三个新命令**（已核实）
- 我们：`KERNEL_SU_UAPI_VERSION=7`（`/root/ksuext/uapi/supercall.h:13`）；dispatch 注册 `CHECK_FASTBOOTD(23)`、`GET_UID_POLICY_SNAPSHOT(24)`、`GET_UID_POLICY_EVENT_FD(25)`（`tmp/fdchan_patch/supercall/dispatch.c:357-441,970-987`）。
- HBN：uapi6 头只定义到 `0x16`（`kmod/ksu_uapi_v6.h:327-354`），无 23–25。
- 判定：**我们更强**，但 24 的实现是“按 allowlist 现场拼 `allow_su=1/umount_modules=1`”，25 直接 `-ENOSYS`（`dispatch.c:395-400,433-441`）。管理器若把 snapshot 当权威数据，可能显示错误的 UMOUNT 状态；当前列表走 `getAppProfile`，影响有限**（推测）**。

**A2. 完整上游 KernelSU 功能面**（已核实）
- 持久化 allowlist（`/data/adb/ksu/.allowlist`）：`tmp/fdchan_patch/policy/allowlist.c:425-494`；HBN 只有 64 项 RAM 数组（`kmod/ksu_hbn.c:136-141`, `kmod/ksu_hbn_uapi.h:30`）。
- app_profile 支持 uid/gid/groups/caps/namespace/domain：`allowlist.c:178-264`；HBN 只有 64 个 `ksu_app_profile` 槽（`kmod/ksu_uapi_v6.c:78-82`），且 grant 时只用全局 `su_domain`。
- feature/sulog/file wrapper/kernel umount/adb root 等：`tmp/fdchan_patch/Kbuild:22-54`；HBN 的对应 feature 大多 `supported=0` 或直接 EOPNOTSUPP（`kmod/ksu_uapi_v6.c:416-488,585-588`）。
- 判定：**能力增量**；但 `GET_WRAPPER_FD` 在 late-load 因 `ksu_file_sid` 未 cache 会返回 `-EINVAL`（`dispatch.c:542-546` + `core/init.c:162` 跳过 `cache_sid`），实际也不可用，与 HBN 的 `-EOPNOTSUPP` 只是错误码不同。

**A3. 模块类 ioctl 是真实实现，不是 no-op**（已核实）
- 我们：`ADD_TRY_UMOUNT`（`dispatch.c:653-753`）、`SET_INIT_PGRP`（`:755-786`）、`NUKE_EXT4_SYSFS`（`:620-648`）、`MANAGE_MARK`（`:557-618`）、`GET_SULOG_FD`（`:788-803`）都落到真实内核操作。
- HBN：对应命令在 `kmod/ksu_uapi_v6.c:601-608` 统一 `return 0`（管理员校验后），`GET_WRAPPER_FD/GET_SULOG_FD` 在 `:585-588` 返回 `-EOPNOTSUPP`。
- 判定：**内核 API 层我们显著更完整**；但“API 完整”不等于“late-load 下模块能开机挂载”，见 §1 矩阵第 10 项与 §3-R4。

**A4. 管理器身份用 APK 签名校验，强于 HBN 的 cmdline 绑定**（已核实）
- 我们：`Kbuild:143-156` 写死官方 `EXPECTED_HASH/EXPECTED_SIZE`；`manager/apk_sign.c:144` 做 v2 签名块校验；`manager/throne_tracker.c:82,133` 只在签名通过后加冕。
- HBN：`ksu_v6_try_bind_manager_appid()` 只看 `mm->arg_start` 是否 `me.weishu.kernelsu`（`kmod/ksu_prctl_hook.c:124-170`, `kmod/ksu_uapi_v6.c:105-122`），任何应用 fork+exec 一个 `argv[0]="me.weishu.kernelsu"` 的进程都可能抢绑管理器身份（首次绑定后锁定，但可在模块加载后抢先）。
- 判定：**我们更安全**；HBN 这是实现差异中的安全弱点，不应照搬。

**A5. 双 UAPI 构建/降级产物**（已核实）
- 我们保留 uapi7 与 uapi6 两套 ko 构建脚本（`tools/build_fdchan.sh:21-29`, `tools/build_fdchan_uapi6.sh:1-5`），并有 `release_uapi6_downgrade/`；HBN 固定 uapi6。
- 判定：**工程灵活性增量**；但也是版本耦合风险的来源（见 §2.4-D3）。

**A6. 位图默认关闭与调试参数**（已核实）
- 我们：`ksu_bitmap_enabled` 默认 false、0400；另有 `ksu_bitmap_dryrun`、`ksu_bitmap_snapshot_only`、`ksps_brute_type` 等调试参数（`source/selinux_bitmap/policy_store.c:36,116-136`）。
- HBN：模块加载即发布策略，没有“默认休眠”开关（`kmod/ksu_policy_store.c:466-513`）。
- 判定：**安全默认值更好**；但生产 ko 里保留 dry-run/brute 代码与 `security_compute_av_user` 探针（`policy_store.c:337-515`）属于额外攻击面/日志噪声。

---

### 2.2 HBN 有、我们没有（真正需要补的）

**B1. 运行期策略控制：status / rebind / restore / avcback**（已核实，高优先）
- HBN：
  - `KSU_HBN_IOC_POLICY_CTL` 支持 `STATUS / REBIND_ORIG / RESTORE / AVCBACK`（`kmod/ksu_hbn.c:471-513`）；
  - 同样的操作还能走 `prctl(0xDEADBEEF, KSU_PRCTL_CMD_POLICY_CTL, ...)`（`kmod/ksu_prctl_hook.c:219-256`）；
  - 用户态 `su --policy-status / --policy-rebind / --policy-restore / --policy-avcback`（`userspace/su_client/su.c:176-202,397-404`），README 的验收命令就是 `su --policy-status`（`README.md:150`）。
- 我们：
  - `/dev/ksu_hbn` 只有 `GET_DRIVER_FD`/`GRANT_ROOT` 两个 ioctl（`tmp/fdchan_patch/feature/ksu_hbn_fd.c:61-85`），没有 POLICY_CTL；
  - 裁剪版 `policy_store.c` 只剩 `init / refresh / avcback / active / exit` 五个外部函数（`source/selinux_bitmap/policy_store.c:840,932,965,980,991`），**没有 `restore`、没有 `rebind_orig`**；`ksps_rebind_addr` 只是 insmod 参数（`policy_store.c:96-98`），0400 只读，运行期改不了。
- 影响：AVC/策略一旦漂移，或 `%sys` 升高，只能重启/重载；HBN 可以 `--policy-avcback` / `--policy-restore` 原地恢复。`permissive_domains` 虽然 0600 可写，但没有 refresh 调用，**改了也不生效**（见 B2）。

**B2. 每次 grant 的策略自愈、异常计数与审计环**（已核实，高优先）
- HBN：`ksu_selinux_apply_cred()` 在每次提权前调用 `ksu_policy_store_refresh()`（`kmod/ksu_selinux.c:284-285`）；refresh 会比较 clone/snapshot、发现漂移就重建并 `anomaly_cnt++`（`kmod/ksu_policy_store.c:515-545`）；status 里带 `sidtab_ok/avc_ok/reinstall_cnt/anomaly_cnt`（`:710-742`），还有 16 条审计环（`kmod/ksu_selinux.c:223-241,323-369`）。
- 我们：`ksu_policy_store_refresh()` 只有定义，**全树无调用点**；`ksu_policy_store_avcback()` 同样无调用点。`ksps_sidtab_ok` 在 publish 时置 1 后就不再更新（`policy_store.c:753,956`），并不是实时健康位。
- 影响：`ksps_avc_ok=1` 只代表“加载那一刻对”；之后 AVC 指针若被改回 fake/其他 avc，没有任何自愈。HBN 的 `--policy-avcback` 正是为 `%sys` 飙高准备的（`docs/AI_PORTING_AND_GUIDE.md:67-71`）。

**B3. `su` 的 CLI 完整性与 prctl 提权回退**（已核实，中高优先）
- HBN `su` 支持：`--info/--list/--allow/--deny/--audit/--policy-*`（`su_cli_parse.h:15-29,78-131`；`su.c:352-404`）；`-m/-p/--preserve-environment`（`su_cli_parse.h:170-174`）、`-cn/-Z/-g/-G`（`:187-198`）；`-M/-mm` 真的 `setns(/proc/1/ns/mnt)`（`su.c:256-264`）；`-c` 后多个参数会拼成完整命令（`su.c:298-321`）；提权先走 `prctl(KSU_PRCTL_CMD_GRANT_ROOT)`，失败再走 `/dev/ksu_hbn`（`su.c:225-254`）。
- 我们 `su`：只支持 `-c/-s/-l/-M/-v/-V/--`（`userspace/su_client/su.c:37-48,50-97`）；`-M` 直接忽略（`:72-74`）；`-c` 只取第一个参数，后续参数被当作 user 丢掉（`:60-64`）；提权**只走 `/dev/ksu_hbn` ioctl**（`:160-185`），没有 prctl 回退；没有 `--policy-*`/`--audit`/`--list`/`--allow`。
- 致命细节：`/dev/ksu_hbn` 是 **0600 root:root**（`tmp/fdchan_patch/feature/ksu_hbn_fd.c:95-100`），`su` 以 shell（uid 2000）身份直接运行时 `open()` 会被 DAC 拒绝（`su.c:169-174`）。也就是说：
  - 经 `/system/bin/su` → 内核 sucompat 先提权 → 再 exec `/data/adb/su` 的路径可用；
  - **直接 `adb shell /data/adb/su -c id` 不可用**（除非节点权限被改过）。HBN 因有 prctl 回退，直接 su 可用。
- 影响：`tools/deploy_fdchan.sh:59-60` 的自检 `adb shell '/data/adb/su -c "id; id -Z"'` 按当前实现很可能失败；第三方脚本若直接调 `/data/adb/su` 也失败。管理器 root shell 不受影响（走 APK 的 libksud.so，见 §2.3-C10）。

> **step5 进展（2026-12-15 13:34）：** B3 已关闭。`su` 已移植 HBN 解析器，支持 `--info/--list/--allow/--deny/--audit/--policy-*`、`-p/-m`、`-M` 真 setns、多参数 `-c`、`-s/--shell=` 等；提权为 prctl 优先 + ioctl 回退，因此直接 `/data/adb/su -c id` 已实机可用。管理动作与本机 0600 节点的适配方式是“先 grant_root 再 open 节点”；`--policy-*` 不需要 root。B3 的 CLI/入口差距已补齐；`-cn/-Z/-g/-G` 仍只解析不生效（与 HBN 一致）。

**B4. sucompat 路径匹配范围与 stat 开关**（已核实，中优先）
- HBN：匹配 `su`、`./su`、以及 `/system/ /vendor/ /product/ /system_ext/ /odm/ /apex/ /sbin/ /debug_ramdisk/ /bin/ /xbin/` 前缀下所有以 `/su` 结尾的路径；`faccessat/faccessat2/newfstatat` 还可由 `su_stat_redirect` 模块参数关闭（`kmod/ksu_prctl_dispatch.h:203-257`, `kmod/ksu_prctl_hook.c:72-76,430-487`）。
- 我们：只 `memcmp(path, "/system/bin/su", 12)`（`tmp/fdchan_patch/feature/sucompat.c:31-38,109-127,144-161,189-201`），裸 `su`、`./su`、`/vendor/bin/su` 等都不重定向；stat 重定向恒开、无开关。
- 影响：对普通 `execvp("su")`（libc 会先解析成绝对路径）多数场景仍命中 `/system/bin/su`；但静态链接/直接 `execve("su")`、或设备上存在 `/vendor/bin/su` 的调用者会漏。HBN 的覆盖更稳。

**B5. 暴露面 guard、SELinux 标签、su/ksud 反覆盖**（已核实，中高优先）
- HBN `guard.ps1` 检查并修复：`/data/adb` 0711、`/data/adb/ksu` 0700、`/data/adb/modules`/`post-fs-data.d`/`service.d` 0700、`/data/local/tmp/aln` 0700、`/dev/ksu_hbn` 0600、`/data/adb/ksud` 必须是软链、`/data/adb/su` 与 `/data/local/tmp/aln/su` 的 sha256 不一致就从可信副本回写（`activate/guard.ps1:212-246`）；并 `chcon u:object_r:system_data_file:s0 /data/adb`、`chcon u:object_r:system_file:s0 /data/adb/su`（`:244-245`，`activate/ksu/setup_su_redirect.sh:113-125`）。
- 我们：`tools/deploy_fdchan.sh:44-53` 只做一次 `chmod 0711/0700/0755/0600` 与 `ln -sfn`；**没有 guard、没有 chcon、没有 su hash 回写**；`/data/adb/modules` 也没收紧。阶段 D 自己把“暴露面收敛”列为未完成（`阶段D_位图启用.md:210-215`）。
- 影响：管理器启动后把实体 `ksud` 写回 `/data/adb/ksud`、或把 `/data/adb/su` 覆盖成官方版时，我们的 fd 注入/su 链路会静默失效（阶段 D §15.2 已实测到 `/data/adb/su` 被覆盖，`:403`；`/data/adb/ksud` 被覆写的风险见 `:185-186`）。HBN 的 guard 就是为这两个覆盖写的。

**B6. `su_domain=auto` 的候选回退与每 cred 校验**（已核实，低中优先）
- HBN：`auto` 依次探测 `u:r:system_server:s0`、`u:r:init:s0`、`u:r:kernel:s0`、`u:r:su:s0`（`kmod/ksu_selinux_policy.h:99-131`）；应用后重新 `security_cred_getsecid()` 验证，失败计入 `domain_switch_fail_count`（`kmod/ksu_selinux.c:298-315`）。
- 我们：默认值写死 `u:r:system_server:s0`（`tmp/fdchan_patch/policy/allowlist.c:36-40`），由上游 `setup_selinux(profile->selinux_domain, cred)` 应用（`/root/ksuext/policy/app_profile.c:208-213`），没有候选回退、没有应用后验证；`su_domain` 参数 0600 可写，但 `init_default_profiles()` 只在 init 拷贝一次（`allowlist.c:59-63`），运行期改参数不会更新默认 profile。
- 影响：当前设备 system_server 一定存在，结果等价；若未来策略移除该域/换机型，HBN 能退到 init/kernel，我们只能手工改参数并重载。

**B7. ABI/CFI 审计强度**（已核实，质量优先）
- HBN：clang16/LLD16，`verify_ko.py` 7 项含 bitcode、vermagic、`__versions` CRC、导出符号、`__cfi_check` + `bti c` + KCFI typeid + `.cfi_jt`、`this_module` 偏移（`README.md:114-118`）；模块内有大量 `static_assert` 锁死 `task_struct/module/cred/seccomp` 偏移（`kmod/ksu_hbn.c:41-131`）。
- 我们：真机目标也启用 `CONFIG_CFI_CLANG/LTO_CLANG_FULL/HKIP_CFI_HARDEN`，但当前模块是用关闭这些选项的构建配置（`wlz_build.config`）编出的，`core/init.c:81-85` 是**4 字节 `ret` 空 `__cfi_check`**；`tools/verify_ko.py` 原按构建 config 检查，18:00 起改用真机目标 config 并将 CFI/CRC 缺口判 FAIL。没有真实 CFI typeid/BTI/CRC。
- 影响：当前 ko 能加载。**真机目标不是 CFI 关闭**：目标 `/proc/config.gz` 显示 CFI_CLANG/CFI_CLANG_SHADOW/LTO_CLANG_FULL/HKIP_CFI_HARDEN 均开启（WLZ 目标 BTI/PAC 未启用，HBN 目标启用）；当前 ko 的空 `__cfi_check` 因此是绕过目标 CFI 检查的兼容桩，而不是“目标无 CFI 可检查”。HBN 的模块满足目标 CFI/CRC，本模块不满足，这是当前最重要的安全差距。

> **step5 进展（2026-12-15 13:34；18:00 更正）：** `tools/verify_ko.py` 已强化：默认用 loader 的 205 条导入白名单核对 193 个 UND；按本机 `struct module` 偏移（init@0x160 / cleanup@0x348）检查重定位；检查 17 个 modinfo 参数；18:00 起读取**真机目标** config（`wlz_target.config`），按目标 config 审计 [1]–[6] 通过、[7] 因“目标启用 CFI 而模块无 `.cfi_jt`/typeid”及“目标 `MODVERSIONS=y` 而 `__versions` 0 条”**FAIL**，不再把缺口标为 known gap。原“本机目标 config 全未启用 CFI”是误用 `wlz_build.config`；loader 还留下 `sig_enforce=N`。详见 `evidence/27`、`evidence/28`。

**B8. 策略审计环 / `--audit` / `GET_AUDIT`**（已核实，低优先）
- HBN：`KSU_HBN_IOC_GET_AUDIT` 返回 `policy_modified/domain_verified/lbs_cred_offset/target_secid/grant_count/domain_switch_*` 与 16 条 recent events（`kmod/ksu_hbn.c:451-470`, `kmod/ksu_uapi_v6.c` 外加上面的 `ksu_selinux.c:323-369`）；`su --audit` 可读。
- 我们：有 `sulog`（提权事件日志）与 sysfs 只读计数，但没有同形态的审计环/CLI；排查“某次提权到底切没切域”不如 HBN 直接。
- 影响：可观测性差距，非阻塞。

> **step5 进展（2026-12-15 13:34）：** 已补 `/dev/ksu_hbn` 的 `KSU_HBN_FD_IOC_AUDIT`（0x25），`selinux/selinux.c` 内新增 16 条事件的环形缓冲（每次提权记录成功/失败的域切换）与 `ksu_selinux_fill_audit_info()`；`su --audit` 已输出字段与 recent events（含 manager 的 libksud 与 su 提权事件），实机验证见 evidence/25。与 HBN 的差异是：命令号/结构名不同，audit 结构增加 `policy_store_active`，且 `lbs_cred_offset` 固定 0（本实现走 `selinux_cred()` 访问器）。B8 的审计环/CLI 差距已关闭。

---

### 2.3 做法不同：等价 / 不完全等价

**C1. type 解析：policydb 名字表 vs sidtab 遍历**（已核实）
- 我们：从 `policydb->sym_val_to_name[SYM_TYPES]` 按名字找 `toolbox/init/zygote/system_server`，返回 `index+1`（`source/selinux_bitmap/policy_store.c:437-459,522-581`），并因此得到 `829/1415/1467/1407`（`阶段D_位图启用.md:56-67`）。
- HBN：`security_secctx_to_secid()` 得 SID，再遍历真机 `sidtab` 树取 type（`kmod/ksu_policy_bitmap.h:114-186`, `kmod/ksu_policy_store.c:364-383`）。
- 判定：**在 WLZ 上等价且更稳**（HBN 的 sidtab 在 WLZ 给出 2467/1577/327 等错误值，阶段 D 已证），但我们的 `nprim@0x70`、`sym_val_to_name@0xf0` 是**硬编码且没有 static_assert 覆盖**（`wlz_layout_assert.h` 没被 `policy_store.c` include），一旦 policydb 布局漂移，解析失败会走 `fallback_to_all` → **全 6144 位 permissive**（`policy_store.c:643-670`）。HBN 的 sidtab 常量也没有针对 sidtab 偏移的 static_assert（只有 ebitmap 断言，`kmod/ksu_policy_bitmap.h:84-93`），所以**两边都需要补布局断言**；差别在于我们的失败模式会静默退化成全 permissive，更危险。

> **step5 进展（2026-12-15 13:34）：** `policy_store.c` 现已 include `wlz_layout_assert.h`（连同 ebitmap/context/sidtab/policydb/services/security/objsec 头文件）；新增 `nprim@0x70` 与 `sym_val_to_name[SYM_TYPES]@0xf0` 的编译期断言，`policy_store.c` 改用同名宏，layout_check 编译通过。`selinux_state` 三字段因构建树/真机 8 字节差异不能断言（见 §0.1）。这关闭了“未 include/无 policydb 断言”的代码质量缺口。

**C2. hook 机制：syscall 表补丁 + kprobe vs 纯 tracepoint**（已核实）
- 我们：`hook/arm64/syscall_hook.c:41-56` 直接 `ksu_patch_text(&ksu_syscall_table[nr], ...)` 改 syscall 表；`supercall/supercall.c:112-155` 用 reboot kprobe 装 fd；另有 LSM hook、tracepoint（`feature/lio_manager_fd.c`）。
- HBN：明确不改 syscall 表、不注册 kprobe，只用 `sys_enter` tracepoint + task_work（`kmod/ksu_prctl_hook.c:1-17,494-526`；`kmod/ksu_hbn.c:1-12`），原因是 HBN 内核 XOM/rodata 保护。
- 判定：**当前 WLZ 上功能等价**（我们已加载运行），但我们的实现**侵入性更大**：内核 text 补丁、更多 hook 点、更多可被 HKIP/完整性检测命中的面。若未来 WLZ 固件也上 XOM/CFI 硬化，HBN 的 tracepoint-only 路线更稳。

**C3. fd 注入触发：GET_INFO + crown vs GET_INFO/GET_VERSION + cmdline**（已核实）
- 我们：`do_get_info()` 里 `is_manager()` 就 `ksu_ensure_driver_fd(true)`（`tmp/fdchan_patch/supercall/dispatch.c:48-53,101-104`），另外 `core/init.c:166` 还调用 `lio_manager_fd_crown()`，按 `lio_manager_uid` 在 setresuid/exec 时注入（`tmp/inspect/feature_lio_manager_fd.c:118-128`）。
- HBN：管理器调 GET_INFO/GET_VERSION 时按需装（`kmod/ksu_prctl_hook.c:188-209`），ksud wrapper 走 GET_DRIVER_FD（`userspace/ksud_wrapper/ksud_wrapper.c:39-101`）。
- 判定：**结果等价**；我们多一条 crown 兜底，少一点时序脆弱，但多一个 `lio_manager_uid` 依赖（新装管理器/UID 变化要重启重跑）。HBN 的 cmdline 绑定更简单但可伪造（§2.1-A4）。

**C4. 底板：`cve_gate + hu` vs `aln-root + @aln-rw`**（已核实）
- 我们：`cve_gate.so` 作 LD_PRELOAD，`SVC_PERM=1` 安装 fake policy 后提权，留下 `/dev/.hagisk_dev/hu` root relay；`load_ko` 用 kallsyms 补 193 个 UND 符号（`阶段D_位图启用.md:339-384,386-396`；`tools/escalate_wlz.sh:4-7`）。
- HBN：`aln-root` 独立进程 + `@aln-rw` 抽象套接字，提供 `read/write/priv su/perm/avcback/task/exec`（`payload/aln_rw.c:26-28`；`docs/AI_PORTING_AND_GUIDE.md:84-96`），驻留 holder 不退出（`README.md:158-160`）。
- 判定：**加载期提权/装 ko 等价**；HBN 的常驻内核 RW RPC 能支撑运行期策略 rebind/avcback，而我们没有（也不需要，若补 B1 应走模块 ioctl 而不是 aln-rw）。**不完全等价**的是运维能力，不是提权本身。

**C5. seccomp 清理实现**（已核实）
- HBN 手写清位：`PFA_NO_NEW_PRIVS` + `TIF_SECCOMP` + mode/filter/filter_count（`kmod/ksu_hbn.c:241-269`）。
- 我们走上游 `disable_seccomp()`：清 `TIF_SECCOMP`/mode/filter/filter_count，释放旧 filter（`/root/ksuext/policy/app_profile.c:80-140`），`escape_with_root_profile()` 在 `:213` 调用，`GRANT_ROOT` 在 `feature/ksu_hbn_fd.c:72-76` 再调一次；**但不碰 `PFA_NO_NEW_PRIVS`**（全树 grep 无该符号）。
- 判定：**不完全等价**。NNP 残留会让 root shell 的 `execve` 不能通过 setuid/文件 capability 获得新权限，也会被部分 LSM/安全模块视为“受限 root”；HBN 专门清它，说明其在目标环境是必要的。建议在 `disable_seccomp()` 里补 `clear_bit(PFA_NO_NEW_PRIVS, &current->atomic_flags)`（对齐 HBN `ksu_hbn.c:246`），再做 su 下 `setuid`/`mount`/`setns` 回归。

**C6. SET_SEPOLICY：真实现 vs 无条件 no-op**（已核实）
- HBN：`KSU_IOCTL_SET_SEPOLICY` 无条件返回 0，不碰策略（`kmod/ksu_uapi_v6.c:517-528`）。
- 我们：`do_set_sepolicy()` 调 `handle_sepolicy()`（`dispatch.c:168-177`），但 `rules.c:445-453` 在 `lio_fake_policy_active()` 时直接返回 0；也就是说**只要加载时带了 `lio_fake_policy=1`，就等价于 HBN 的 no-op**。
- 风险：如果部署时漏传 `lio_fake_policy=1`，`handle_sepolicy()` 会走真实 `ksu_dup_sepolicy/policydb_write` 路径，而当前 `selinux_state.policy` 可能是 fake/位图副本，存在 panic 风险（`rules.c:445-453` 注释明确说这就是之前 SET_SEPOLICY 崩内核的原因）。这是**参数依赖的新风险**，建议把保护改成“late-load 或 bitmap active 就无条件 no-op”。

**C7. 设备节点协议：magic/token/ioctl 号不同**（已核实）
- HBN：`HBNKSU10` / `HBN-AL10-KSU-172` / `_IOWR('K',0x04,...)`（`kmod/ksu_hbn_uapi.h:26-30,137-143`）。
- 我们：`KSUHFD10` / `KSU-FDCHAN-2026` / `_IOWR('K',0x20/0x21,...)`（`tmp/fdchan_patch/uapi/ksu_hbn_fd.h:17-32`）。
- 判定：**成对部署时功能等价**；任何 HBN 的 `su`/`ksud_wrapper` 二进制都不能直接用于我们的节点，反之亦然。不要把两套用户态混用。

**C8. 每个 app 的 domain/caps：我们更灵活，HBN 更集中**（已核实）
- 我们 app_profile 支持 `rp_config.profile.selinux_domain`、groups、caps、namespace（`allowlist.c:178-264`；`/root/ksuext/policy/app_profile.c:204-213`）。
- HBN 的 `ksu_grant_current_root()` 只认全局 `su_domain` + 固定 full caps（`kmod/ksu_hbn.c:275-307`, `kmod/ksu_selinux.c:276-321`）。
- 判定：**我们更强**；但这也意味着我们的 profile 数据（`/data/adb/ksu/.allowlist`）一旦被篡改，能改变 root shell 的 caps/domain，需保证该文件 0600/0700（当前 `/data/adb/ksu` 0700，符合）。

**C9. 管理器身份：签名 vs cmdline**（已核实）
- 见 §2.1-A4。判定：**不等价，我们更安全**；不建议为了“对齐 HBN”而改成 cmdline 绑定。反过来，HBN 的 cmdline 绑定说明它的“管理器”概念天然弱于我们的签名校验。

**C10. root shell 来源：都不走 su，因此 sucompat 不是管理器列表的关键路径**（已核实/推测）
- 阶段 D 的 ftrace：`app → sh → APK 的 lib/arm64/libksud.so → exec /system/bin/sh → app_process64`（`阶段D_位图启用.md:504-514`）。我们 `su_fdchan` 的 `rewrite_rootserver_classpath()` 因此从未命中（`userspace/su_client/su.c:99-129`；交接文档 `:223-224` 明确作废）。
- HBN 同为官方管理器/libsu 架构，root shell 大概率同样由 APK 自带 `libksud.so` 拉起（**推测**，HBN 仓库未给 ftrace 证据）。
- 判定：**等价**；这也解释了为什么 HBN 的 su CLI 很完整、但它的 su 并不是管理器列表的必需路径——HBN 做 su CLI 更多是给第三方/手工使用。我们的 B3 差距因此**不影响管理器**，只影响直接 su 用户/脚本。

---

### 2.4 文档与产物偏差（会误导后续维护，必须一起修）

**D1. 偏移值三处文档残留旧值**（已核实）
- 旧值 0x50/0x58/0x60：`PORTING.md:60-75,102`、`KernelSU_适配交接说明.md:49`、`tools/selinux_bitmap/include/wlz_layout_assert.h:69-75` 的断言提示文字。
- 当前代码：0x48/0x50/0x58（`tools/selinux_bitmap/include/ksu_policy_bitmap.h:88-90`；`source/selinux_bitmap/policy_store.c:350-351`）。
- 风险：后续若按旧文档改 `policy_store.c`，会写错 `selinux_state` 字段；这是**最危险的一类文档偏差**。
- **step5 状态（2026-12-15）**：上述三处文档/断言文字已按新结论更新；新结论是“真机运行值 0x48/0x50/0x58，构建树头文件编译值 0x50/0x58/0x60，差 8 字节”，因此 `wlz_layout_assert.h` 删除这三个字段的断言并注明原因。D1 的文档残留风险已收口，但“当前构建树无法编译期证明真机 `selinux_state` 布局”的验证缺口仍在，见 §0.1 与 evidence/27。

**D2. 交接文档 §1.3 的能力表仍写“超级用户列表 ❌ 空”**（已核实）
- `KernelSU_适配交接说明.md:62-73` 的表格没有随 §0/§5 更新；§0 已说“全部打通”，§5 给了修复证据。读者若只看表格会误判。

**D3. 运行态/产物版本不一致**（已核实）
- 交接文档：当前设备 `uapi6 fdchan ko + 管理器 3.3.1-61`（`:29-31`）；任务给定：`UAPI7 + v3.3.2`。
- 部署脚本：`tools/deploy_fdchan.sh:19,26-29` 固定推 `ksud_3.3.2_uapi7`；`tools/build_fdchan.sh:21-29` 编 UAPI7，`build_fdchan_uapi6.sh` 编 UAPI6；`tools/restore_runtime.sh:26` 固定加载 `fdchan_kernelsu.ko`，**不校验 ko/manager 的 UAPI 配对**。
- 风险：用 UAPI7 ko 配 uapi6 管理器 → 红条+管理功能锁死（`PORTING.md:44-49` 已说明）；用 UAPI6 ko 配 v3.3.2 → 管理器要 UAPI7 能力，可能降级。建议部署脚本先读 APK 的 `getManagerUAPIVersion` 或至少校验产物名/SHA。

**D4. README/使用说明仍是 UAPI5 旧方案**（已核实）
- `README.md:11-17` 宣称“管理器管 root/模块 + ZN 1.5.3 + Vector 2.2 全绿”，那是 2026-12-09 的 UAPI5 方案；`setup.sh:167` 用 `ksu_wlz.ko` + `lio_fake_policy=1`，`:173-179` 用 `mnt_overlay` 把 `su_shim` 覆盖到 `/system/bin/su`，与当前 fdchan 的 sucompat 路径**并存且冲突**。
- 当前任务给定“暂未验证 ZygiskNext/LSPosed”，与 README 的“已全绿”矛盾；阶段 D 也把 ZN/LSPosed 列为未验证（`阶段D_位图启用.md:540-544`）。需要明确：**旧方案验证 ≠ 当前 UAPI7 位图方案验证**。

**D5. `release_fdchan/` 打包与 `tools/deploy_fdchan.sh` 文件名不匹配**（已核实）
- `release_fdchan/` 内是 `kernelsu.ko / su / ksud_wrapper / ksud.real`，但 `release_fdchan/deploy_fdchan.sh:16-19` 找的是 `ksu_wlz_bitmap_fdchan.ko / su_fdchan / ksud_wrapper_fdchan / ksud_3.3.2_uapi7`；只有在本项目目录内回落 `../bin` 才能跑（`:10-14`），单独拷走 release 目录会报“缺少产物”。
- 交接文档也承认 `release_fdchan/su` 是 09:37 旧版、`bin/su_fdchan` 才是 10:54 新版（`KernelSU_适配交接说明.md:135`）。

**D6. `deploy_fdchan.sh` 的自检命令按当前 0600 节点会失败**（已核实代码路径，设备行为高置信）
- `tools/deploy_fdchan.sh:59-60` 以 adb shell（uid 2000）直接跑 `/data/adb/su -c "id; id -Z"`；而 `su_fdchan` 只走 `/dev/ksu_hbn`（`userspace/su_client/su.c:160-185`），节点 0600（`tmp/fdchan_patch/feature/ksu_hbn_fd.c:95-100`），非 root 打不开。应改成经 `/system/bin/su` 触发 sucompat，或先 `adb root`/用 hu，或给 su 加 prctl 回退（见 B3）。

---

## 3. 风险排序

> 排序原则：先“会让当前 root/管理器失效或无法恢复”的，再“兼容性/暴露面”，最后“实现质量/文档”。每条标类型与证据等级。

### P0：功能性 / 可恢复性风险

| 编号 | 风险 | 类型 | 触发条件 | 影响 | 依据/等级 |
|---|---|---|---|---|---|
| R1 | **没有运行期策略 restore/rebind/avcback，refresh 无调用点** | 功能缺失 | AVC 指针漂移、策略被替换、`%sys` 升高、想改 `permissive_domains` | 只能重启/重载；`rmmod` 还会保留活跃 clone（`policy_store.c:1003-1009`），无法原地回原厂 Enforcing | B1/B2；`policy_store.c:840-1024`（已核实） |
| R2 | **`ksps_rebind_addr` 缺失/失败时，副本可能基于 fake policy 发布** | 功能/安全 | 重启后 `/data/local/tmp/wlz_orig_policy` 丢失、加载参数漏传、rebind 解析失败 | 可能得到“看似 4 域、实则基于全 permissive fake”的副本；`ksps_perm_types` 仍显示正常，难以发现 | `policy_store.c:880-923`、`restore_runtime.sh:22-23`（已核实路径；后果推测） |
| R3 | **SET_SEPOLICY 的保护依赖 `lio_fake_policy=1` 参数** | 新增风险 | 部署时漏传该参数，且管理器/模块触发 SET_SEPOLICY | `handle_sepolicy()` 会走真实 `policydb_write` 路径，可能 panic（`rules.c:445-453` 注释已说明历史崩溃） | C6；`dispatch.c:168-177`、`rules.c:445-453`（已核实 guard；触发条件推测） |
| R4 | **late-load 跳过 `ksu_ksud_init()`，模块无开机挂载服务** | 功能缺失 | 安装任何需要开机 `post-fs-data/service` 的模块（ZygiskNext/Vector/LSPosed 类） | 模块页可能能装/能列，但开机不会自动挂载；ZN/Vector 只能手工部署/启动 | §1 矩阵第 10 项；`core/init.c:157-199`（已核实 skip；运行影响推测/文档未验证） |

### P1：兼容性 / 暴露面 / 新增风险

| 编号 | 风险 | 类型 | 触发条件 | 影响 | 依据/等级 |
|---|---|---|---|---|---|
| R5 | **直接 `/data/adb/su` 非 root 不可用（0600 节点 + 无 prctl 回退）** | 功能缺失 | `adb shell /data/adb/su -c ...`、第三方脚本直接调 su | 提权失败；`deploy_fdchan.sh` 自检也会失败 | B3；`su.c:160-185`、`ksu_hbn_fd.c:95-100`、`deploy_fdchan.sh:59-60`（已核实代码；设备行为高置信） |
| R6 | **sucompat 只匹配 `/system/bin/su`，且 `su -M/-c` 多参数/CLI 不完整** | 兼容 | 裸 `su`/`./su`、`/vendor/bin/su`、`su -M`、`su -c "cmd" arg`、`su -p/-Z/-cn` | 重定向漏、mount namespace 不切、命令参数丢失、脚本报错 | B3/B4；`sucompat.c:31-38,189-201`、`su.c:60-97`（已核实） |
| R7 | **无暴露面 guard / 无 SELinux 标签 / 无 su、ksud 反覆盖** | 收敛/检测 | 管理器启动写回 `/data/adb/ksud`、ksud install 覆盖 `/data/adb/su`、银行/风控扫描 | fd 注入/su 链路静默失效；`/data/adb/su` exec 受标签限制（阶段 D 已实测 `ksu_file` 限制，`:185-186,403`） | B5；`deploy_fdchan.sh:44-53`、`阶段D:185-186,403`（已核实） |
| R8 | **`chmod 0711` app 私有目录 + `chmod 0644` main.jar 是临时绕过，且放宽沙箱** | 新增风险 | 任意能到达该路径的进程/域（SELinux 允许时） | 其他域可穿越/读取 libsu root server jar；若 jar 被同 uid/备份替换，root server 会以 root 加载；且问题会随 main.jar 重建复发 | `tools/fix_superuser_list.sh:33-47`、`阶段D:451-544`（已核实脚本；利用面推测） |
| R9 | **DAC 根因未修：HBN cred 有 `cap_ambient=CAP_FULL_SET`，我们的 `escape_with_root_profile()` 只设 effective/permitted/bset** | 实现差异 | root server 进程 exec 后丢失 DAC 覆盖能力 | 这很可能就是 main.jar 0600 读不到的根因（**推测**，需 A/B：给 profile 加 ambient 后以 0600 重测）。若成立，R8 可撤销 | HBN `ksu_hbn.c:295-300`；我们 `/root/ksuext/policy/app_profile.c:204-206`（已核实两边代码；因果推测） |
| R10 | **UAPI6/UAPI7 产物与管理器版本无锁** | 运维/兼容 | 跑 `restore_runtime.sh`/`deploy_fdchan.sh` 时 ko、ksud、manager 版本不配对 | 红条、管理功能锁死、列表异常 | D3/D5；`restore_runtime.sh:26`、`deploy_fdchan.sh:19,26-29`（已核实） |
| R11 | **`publish_fdchan.sh` 的 kallsyms slide 回退不可靠** | 运维/稳定 | 提权日志没有 `slide=` 时 | 取到 0/错误 slide → `errno=22`/加载失败（阶段 D §15.2 已实测） | `tools/publish_fdchan.sh:21-25`、`阶段D:404`（已核实） |

### P2：实现质量 / 长期风险

| 编号 | 风险 | 类型 | 触发条件 | 影响 | 依据/等级 |
|---|---|---|---|---|---|
| R12 | **空 `__cfi_check` + syscall 表补丁 + kprobe，比 HBN 的 tracepoint-only 侵入性大** | 实现差异/安全 | 目标/未来固件的 CFI/HKIP/BTI/完整性校验 | 当前目标已启用 CFI/HKIP_CFI_HARDEN，而本模块是空 `__cfi_check` 桩，已存在真实 CFI 绕过/安全缺口；未来固件可能进一步拒绝或触发保护 | B7/C2；`core/init.c:81-85`、`hook/arm64/syscall_hook.c:41-56`（已核实） |
| R13 | **type 解析硬编码 `nprim@0x70`、`sym_val_to_name@0xf0`，无 static_assert；失败会全 6144 位兜底** | 实现/安全 | policydb 布局随固件变化、名字表解析失败 | 静默全局 permissive（`getenforce` 仍 Enforcing，更难发现） | C1；`policy_store.c:437-459,643-670`（已核实代码；触发推测） |
| R14 | **UAPI7 24/25 语义是“拼出来”的** | 功能/兼容 | 管理器把 snapshot 当权威、或等待 event fd | UMOUNT 状态可能显示错误；事件通道永远 ENOSYS | A1；`dispatch.c:367-441`（已核实实现；管理器行为推测） |
| R15 | **ABI 审计弱于 HBN（无 CRC/CFI typeid/BTI）** | 质量 | 换 clang/换固件/重编 | 可能产出“能编译但加载即崩”的 ko，缺少 HBN 那种离线拦截 | B7；`PORTING.md:34-37`、`tools/verify_ko.py`（已核实） |
| R16 | **文档旧值/旧结论/旧产物** | 运维 | 后续按文档操作 | 改错偏移、装错版本、误判“列表已坏/已好” | D1/D2/D4（已核实） |
| R17 | **`PFA_NO_NEW_PRIVS` 未清（HBN 清）** | 实现差异/兼容 | root shell 从 zygote 继承 NNP；执行 setuid/文件 caps 二进制或部分 LSM 操作 | 可能无法通过 exec 获得新权限，或被安全模块视为“受限 root”；与 HBN 的 seccomp 语义不一致 | C5；HBN `ksu_hbn.c:246`；我们 `/root/ksuext/policy/app_profile.c:80-140`（已核实未清；影响推测） |

**风险小结**：当前没有发现“必然导致 UAPI7 管理器链路立即崩溃”的 P0 代码 bug；P0 都是**条件性但后果重**（无法恢复/参数漏传/模块不挂）。P1 里 R5/R7/R8 是日常最容易踩的；P2 里 R13 的“静默全 permissive 兜底”值得加一个启动告警。

---

## 4. 建议的补齐项（按性价比排序，最多 6 条；✅ 均已于 step5/13/14/15 完成）

> 性价比 = 收益（功能/安全/可维护性）÷（代码量 × 回归风险）。前三条建议在同一个 ko 周期内做，避免反复重启。

### 建议 1：补“策略运行期运维 + 自愈”（最高优先） ✅ 已完成
- **做什么**：
  1. 在 `escape_with_root_profile()` 或 `GRANT_ROOT` 成功后调用 `ksu_policy_store_refresh()`（对齐 HBN `ksu_selinux.c:284-285`）；
  2. 在 `/dev/ksu_hbn` 增加一个 `POLICY_CTL` ioctl（可复用 HBN 的 op 语义：STATUS/REBIND_ORIG/RESTORE/AVCBACK），或至少加 `AVCBACK/STATUS`；
  3. 重新引入 `ksu_policy_store_restore()`/`rebind_orig()`（可直接从 HBN `ksu_policy_store.c:547-697` 裁剪），支持“不重启回到原厂 Enforcing”；
  4. 若 `ksps_perm_types` 出现 `all(6144)` 或 `ksps_avc_ok=0`，在 dmesg/一个 sysfs 告警位明确报出。
- **补齐后得到**：AVC 漂移可原地恢复（解决 `%sys` 高）；`permissive_domains` 运行期可改；出问题能 `--policy-restore` 而不重启；与 HBN 的运维能力对齐。
- **成本/风险**：约 150–250 行（大量可复用 HBN 代码）+ 一次重编/重载；低风险（新增 ioctl，不改现有 ABI；restore 路径需在假 policy 下测试）。**性价比最高**。

### 建议 2：修 su 入口与 CLI 兼容（直接解决 R5/R6） ✅ 已完成
- **做什么**：
  1. 在内核加 `prctl(0xDEADBEEF, KSU_PRCTL_CMD_GRANT_ROOT, ...)` 分派（可照 HBN `ksu_prctl_hook.c:257-262` 的权限判断），让非 root 的允许 UID 不依赖 0600 节点也能提权；
  2. `su_fdchan` 增加 prctl 优先、ioctl 回退；补 `-m/-p`、`-M` 的 `setns(/proc/1/ns/mnt)`、`-c` 多参数拼接、`-cn/-Z/-g/-G` 至少安全拒绝/忽略；
  3. sucompat 的路径判断改成 HBN 的 `su`/`./su`/系统前缀集合（`ksu_prctl_dispatch.h:203-257`），并加 `su_stat_redirect` 开关；
  4. 增加 `--policy-status/--policy-avcback`（与建议 1 配套）。
- **补齐后得到**：`adb shell /data/adb/su -c id` 可用；第三方脚本/旧 App 的 su 调用兼容；`su -M` 语义正确；deploy 自检不再假失败。
- **成本/风险**：约 150–250 行用户态 + 50 行内核；中等风险（新增 prctl 超调用面，必须严格 uid/token 校验；建议只允许 uid 0/2000/manager/allowlist）。

### 建议 3：补暴露面 guard + SELinux 标签（低成本高收益） ✅ 已完成（标签经真机评估保留 system_file）
- **做什么**：把 HBN `guard.ps1:212-246` 的核心逻辑做成设备侧 `guard.sh`：
  - 校验/修复 `/data/adb` 0711、`/data/adb/ksu` 0700、`/data/adb/modules`/`post-fs-data.d`/`service.d` 0700、`/dev/ksu_hbn` 0600；
  - `/data/adb/ksud` 必须是软链，实体则回写 wrapper；
  - `/data/adb/su` 与可信副本 sha256 不一致则回写；
  - 评估后 `chcon u:object_r:system_data_file:s0 /data/adb`、`chcon u:object_r:system_file:s0 /data/adb/su`（先在 Enforcing + 位图关闭的场景验证 su exec，再默认开启；不要无条件照搬）。
- **补齐后得到**：管理器覆写 ksud/su 后能自动恢复；银行/风控常见检测项收敛；与 HBN 的 guard 对齐。
- **成本/风险**：约 1 个脚本 + 接到 `restore_runtime.sh`；低风险（只动 `/data/adb` 权限/标签，保留 rollback；chcon 需先在 Enforcing 下验证，避免把 su 锁死）。

### 建议 4：把 DAC 问题追到根因，撤销 0711/0644（解决 R8/R9） ✅ 已完成（guard 默认 0700/0600）
- **做什么**：先做 A/B：在 `escape_with_root_profile()` 的 caps 赋值处（`/root/ksuext/policy/app_profile.c:204-206`）补 `cred->cap_ambient = CAP_FULL_SET`（对齐 HBN `ksu_hbn.c:295-300`），或确保 root server 进程 `PR_SET_KEEPCAPS` + ambient；然后在 `main.jar` 保持 0600、cache 0700 的条件下重跑 RootServerMain，看是否还 `ClassNotFoundException`。
  - 若成功：删除 `fix_superuser_list.sh` 里的 0711/0644，恢复 app 私有目录默认权限；
  - 若失败：保留 chmod，但把范围缩到最小并在文档中明确这是 workaround，且加“main.jar 重建后自动重跑”的 guard。
- **补齐后得到**：去掉“放宽 app 私有目录”的安全回归；列表修复不再依赖文件权限；更接近 HBN 的 cred 行为。
- **成本/风险**：1 天以内；中等风险（ambient caps 会改变 root shell 的能力集，需确认不影响 HKIP/管理器；A/B 失败则回退 chmod）。

### 建议 5：模块开机挂载闭环，或明确“不支持” ✅ 已完成（Magic Mount-rs + soft-reboot）
- **做什么**（二选一）：
  - **A. 真支持**：在 late-load 后由 `restore_runtime.sh` 调 `ksud post-fs-data`/`services`（或加一个最小 late-load service），处理 mount namespace/SELinux，再验证一个空模块 + ZN 1.5.3；
  - **B. 明确边界**：在 README/使用说明写清“模块页可安装/列举，但开机不自动挂载；ZN/Vector 需手工部署”，避免用户按“模块管理正常”预期使用。
- **补齐后得到**：要么模块真正可用（含 ZN/LSPosed 前提），要么预期对齐、不产生“装了没用”的误判。
- **成本/风险**：A 约 2–4 天，中高风险（mount ns/SELinux/开机时序，可能 bootloop）；B 几乎零成本，但功能不增。建议先 B，再评估 A。

### 建议 6：文档/ABI/版本耦合清理（零风险，必须做） ✅ 已完成
- **做什么**：
  1. 把 `PORTING.md`、交接文档里的旧偏移说明统一到真机值 **0x48/0x50/0x58**，并注明构建树头文件布局为 0x50/0x58/0x60；`wlz_layout_assert.h` 不再对这三个字段做断言（见 §0.1 与 step5 更正）；
  2. 更新交接文档 §1.3 的“列表 ❌”表格，指向 §5 已修复；
  3. `deploy_fdchan.sh`/`restore_runtime.sh` 增加“ko UAPI 版本 ↔ 管理器 UAPI 版本”校验（至少读 APK 的 `getManagerUAPIVersion` 或按产物名校验），禁止 UAPI6/7 混装；
  4. 把 `wlz_layout_assert.h` 真正 include 进 `policy_store.c` 编译（当前未强制 include），并给 `nprim@0x70`/`sym_val_to_name@0xf0` 加 static_assert；
  5. 清理 `release_fdchan/` 文件名/旧 su，或在 README 标注“不要单独拷 release 目录”；
  6. 修正 `deploy_fdchan.sh` 的自检命令（走 `/system/bin/su` 或 hu）。
- **补齐后得到**：后来者不会照旧偏移改错、不会混装 UAPI、不会被旧 README 误导；构建期能挡住 policydb 布局漂移。
- **成本/风险**：0.5 天，纯文档/断言/脚本；**零内核风险**，性价比极高。

> **2026-12-15 step5 执行情况：** 第 4 项已做：`wlz_layout_assert.h` 进入 `policy_store.c` 编译，补了 `nprim@0x70`/`sym_val_to_name@0xf0` 断言并实测通过；第 1 项按上述新发现修正为“真机 0x48/0x50/0x58，构建树头文件 0x50/0x58/0x60，三字段不做编译期断言”，不再错误地要求把断言改成真机值；`release_fdchan/guard_runtime.sh` 与 `su` 已更新，新增 `kernelsu_step5.ko`；一键激活/回滚和 `su --allow/--deny/--audit` 已加入并实机验证（§11.22）。第 3/6 项的 UAPI 版本自动校验与 deploy 自检命令仍未做。

---

## 5. 审计边界与未验证项

1. **原审计时点未执行真机**：本报告 2026-12-14 的静态审计结论来自任务给定、`阶段D_位图启用.md`、交接文档与证据截图；2026-12-15 第一至第五步已由后续实施过程在真机逐项验证，新增证据见 evidence/21–28 与交接 §11.18–§11.22。
2. **HBN 的管理器列表可用性**：HBN 仓库未提供 `main.jar` DAC 修复/列表验证证据（全仓 grep 无 `main.jar`/`user_data_de` 处理），本报告不把“HBN 列表正常”当作已核实事实；只把 HBN 的**代码能力**作为对照。
3. **ZN/LSPosed**：README 的“已全绿”是 2026-12-09 UAPI5 旧方案；当前 UAPI7 位图/fdchan 配置未复验（阶段 D §11/§17.6、交接 §10），任务给定也为“暂未验证”。
4. **模块开机挂载**：审计时点未做真机模块安装/重启实验；“late-load 跳过 ksud”是代码事实，“模块不会自动挂载”是推断。2026-12-15 step4 已用 Magic Mount-rs + EVENT_SERVICES 补齐并实机验证，见交接 §11.21 与 evidence/23、24。
5. **CFI/HKIP 影响**：真机目标已启用 CFI_CLANG/LTO/HKIP_CFI_HARDEN；当前空 `__cfi_check` 可加载是事实，但它绕过目标 CFI 检查，是**当前已存在的安全缺口**；HBN 模块满足真实 CFI/CRC。未来固件是否进一步拒绝是推测。
6. **`permissive_mode=1` 全 6144 兜底**：代码路径存在，未实机触发；若触发，`getenforce` 仍显示 Enforcing，需靠 `ksps_perm_types=all(6144)` 识别。

---

## 6. 最终结论

- **架构层**：HBN 是“精简自定义 ko + tracepoint + 自管策略 + 运维 CLI”，我们是“完整上游 KernelSU fork + UAPI7 + fd 通道 + 位图 + 上游 hook 体系”。两者在**提权、fd、4 域位图、su_domain、seccomp 主体**上同构（seccomp 的 `PFA_NO_NEW_PRIVS` 有差异）；在**策略运维、su 入口/CLI、暴露面 guard、ABI/CFI 审计**上 HBN 更完整；在**UAPI7、模块 API、app_profile、持久化、管理器签名校验**上我们更强。
- **当前可用性**：按任务给定，UAPI7 管理器 + 列表正常；但**直接 su、模块开机挂载、策略回滚**是三个明确的短板。
- **最值得投入的顺序**：先做“策略运行期 refresh/avcback/restore”（解决可恢复性）→ 再补“su prctl 回退/入口兼容”（解决日常可用性）→ 同时做“暴露面 guard + 文档/版本清理”（低成本）→ 最后评估“DAC 根因”和“模块开机挂载”。
- **一句话**：**内核主链路已经追平；剩余差距主要是“出问题能不能救、脚本/旧 App 能不能用、痕迹收不收得干净”，而不是“root 有没有”。**

> **2026-12-15 step5 更新：** 第一至第五步的真实补齐情况见报告顶部进展更新与交接 §11.18–§11.22；上面的“最值得投入顺序”和“三个短板”是 2026-12-14 审计时点结论。当前剩余差距（真实 CFI/CRC 能力、loop 根因、late-load/boot-completed 阶段、交互裸 su 等）见交接 §11.22 F/G、§11.24–§11.25 与 evidence/27、evidence/28、evidence/31；`sig_enforce`、已安装态 ksud 软链和临时文件暴露已在 20:11 包中补上。
>
> **2026-12-18 step13 更新：** 审计中列出的四项 HBN 差距已按 HBN 最新 main 补齐并在真机回归通过（交接 §11.38，`source/hbn_step13/`）：①工具链精确 build 串对齐 `Android (7485623, based on r416183b1) clang version 12.0.7`（ko `.comment`/`CONFIG_CC_VERSION_TEXT` 无 dev 串）；②`su -Z/-cn/--context` 单次切域（CTX1 prctl/ioctl + `abort_creds()` 原子回滚，不改全局活跃域）；③`--policy-status/rebind/restore/avcback` 策略运维项恢复（prctl 101 + ioctl 0x22）；④常驻内核 RW 通道 `@wlz_rw_v1`（guard 保留、`hu --rw` 客户端、`huoff` 关闭旧 `@wlz_hu_v3`、policy 自愈/回滚回退）。真机验证含策略 restore 后热重激活、guard `--rollback` 与 `clean.sh` 后干净状态；`task` RPC 因 WLZ `CONFIG_HARDENED_USERCOPY` 改为 `/proc` 视图，避免读 `task_struct` slab 触发 usercopy_abort。
>
> **2026-12-18 step14 更新：** 上节列出的两项剩余差距已按 HBN 方法补齐并真机验证（交接 §11.39，`source/hbn_step14/`）：①`priv su` 对齐 HBN `hbn_priv_op/hbn_escalate_child_hkip`——permissive 窗口 → `setgroups(0,NULL)`/`setresgid(0)`/`setresuid(0)` → 全 caps（`0x1ffffffffff`）+ `setgroups(1,{3009})` 恢复 /proc 可见性 → 立即恢复原生 AVC → `exec sh -c`（因 WLZ `HARDENED_USERCOPY` 禁止直接读写 task/cred slab，用 `capget/capset`+ambient 等价实现）；②guard 增加 HBN 式 `--check`（严格零写入，exit 0/2/3/5）、`--repair`（强制 `--policy-rebind` + 无条件 avcback）、`--sys-limit` 与 `%sys` 性能档（告警 exit 2）、`--skip-perms-fix`、holder 式 `rw priv su` 修 `/data/adb` 权限并触发 rebind；`root_setup.sh` 接受 guard rc 0/2。真机验证 `priv su` 输出 `groups=0(root),3009(readproc)`、`CapEff=000001ffffffffff`、`restored avc`，guard check 前后策略状态零变化，repair/normal rc=0，rollback 后热重激活成功。
>
> **2026-12-19 step15 更新（§4 建议逐条落实）：** 本报告 §2–§4 列出的建议已逐项收口，并在真机回归验证（设备端 `release_sdcard` 一键包，boot 后 `VERIFY_OK`）：
>
> - **建议 1（策略运维 + 自愈）**：`ksu_policy_store_refresh()` 已在每次 root grant 调用（`policy/app_profile.c`）；`POLICY_CTL` prctl/ioctl 与 `--policy-status/rebind/restore/avcback` 已实现（step13）。本轮新增 `ksps_alert` sysfs 告警位（`ok/all_permissive/avc_drift/sidtab_drift`，0444）与状态变化 dmesg `ALERT`；仅在策略副本活跃时判定，restore/off 不误报；guard 常规与 `--check` 模式均读取。真机：`alert=ok`，`--policy-restore`（`active=0 clone=0x0`）后 `--policy-rebind 0x0`（`active=1`）恢复 root，告警位保持 `ok`。
> - **建议 2（su 入口与 CLI）**：prctl 优先 + ioctl 回退、`--info/--list/--allow/--deny/--audit`、`-m/-p/-M`、多参数 `-c`、`-Z/-cn/--context` 均已完成（step5/step13）；`sucompat` 已改为 HBN 式 `su`/`./su`/系统前缀集合 + `sr_stat_redirect` 开关（`feature/su_redirect.c`、`su_redirect_logic.h`）。真机：`-Z u:r:shell:s0` 落 `u:r:shell:s0`，非法 ctx 返回 1 且凭据回滚。
> - **建议 3（暴露面 guard + SELinux 标签）**：guard 已覆盖 `/data/adb`、`ksu/modules/modules_update/post-fs-data.d/service.d`、`/dev/ksu_hbn`、`/data/adb/su` 与可信副本 sha256、ksud 软链、`sig_enforce`、`huoff` 后门收敛。**chcon 评估**：WLZ 真机把 `/data/adb` 改为 HBN 的 `system_data_file` 后 shell 侧 `su` 仍可用，但华为 `chcon` 打印 `system_file lable set found!!!!!` 告警（平台期望 `system_file`）；因此保留 `/data/adb=system_file`、`/data/adb/su=system_file`（与 HBN 的 su 文件标签一致），不照搬 HBN 的目录标签。
> - **建议 4（DAC 根因，撤销 0711/0644）**：`escape_with_root_profile_impl()` 已补全 `cap_inheritable/cap_ambient`（HBN parity）。真机 A/B：把管理器目录/cache 设为 `0700`、`main.jar` 设为 `0600` 后启动管理器，`app_process64` 成功加载 `main.jar` 并 `Calling main entry ...RootServerMain`，`KsuService: getUserIds/getPackages` 与 `SuperUserRepository: load` 正常；与 `0711/0644` 基线日志一致。guard 默认改为强制 `0700/0700/0600`，保留 `--legacy-manager-cache` 作为旧兼容开关；`clean.sh` 亦恢复 `0700/0600`。R8/R9 关闭。
> - **建议 5（模块开机挂载闭环）**：按 A 路线完成（step4/step11–14）：Magic Mount-rs 无 loop 挂载 + `ksud soft-reboot` 触发 post-fs-data/services；真机 `verify.sh` 输出 `ZygiskNext: inject_state=1`、LSPosed 64/32 已加载、`System server: connected`、`VERIFY_OK`。
> - **建议 6（文档/ABI/版本耦合）**：`PORTING.md` 偏移表已标注真机值 `0x48/0x50/0x58`（构建树 `0x50/0x58/0x60`）；交接 §1.3 列表结论已更新；`release_sdcard/setup.sh` 与 `verify.sh` 新增 UAPI 配对校验（管理器 `versionCode=32767`、内核 `ksud --self-check` 的 `uapi_version=7`），真机输出 `uapi pairing: manager versionCode=32767 (UAPI7)` / `kernel uapi_version=7`；`wlz_layout_assert.h` 已 include 进 `policy_store.c` 并断言 `nprim@0x70`/`sym_val_to_name@0xf0`（step5）；`release_fdchan/` 等旧产物已删除；`deploy_fdchan.sh` 自检命令随旧发布目录一并移除。
> - **内联建议**：C5 `PFA_NO_NEW_PRIVS` 清理已在 `disable_seccomp()` 实现；C6/R3 `SET_SEPOLICY` 的编译路径为 `selinux/sepolicy_stub.c`（无条件 no-op，不依赖 `lio_fake_policy=1`），`selinux/rules.c` 也加了 `lio_fake_policy_active() || ksu_late_loaded || ksu_policy_store_active()` 保护以防未来重新启用；真机 `ksud sepolicy apply` 返回 0 且 dmesg 输出 `skip SET_SEPOLICY (in-kernel policydb modification disabled)`；R13 告警见建议 1。
> - **非建议项现状**：R14（UAPI7 24/25 snapshot/event fd 语义）与 R11（slide 回退）不在 §4 六条建议内，保持现状；当前设备端流程不依赖它们。

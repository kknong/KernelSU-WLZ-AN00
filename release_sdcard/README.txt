KernelSU one-click package (WLZ-AN00 / HarmonyOS 4.2.0.121 / Kernel 5.10.43)
==========================================================================

本目录即设备上的 /sdcard/KernelSU。由 shell 用户（uid=2000，ShizukuRunner /
aShell 等）执行脚本。所有脚本和二进制都在本目录；不需要 PC/ADB。

一、使用
--------
1. 前提：Shizuku 已运行；KernelSU 管理器（me.weishu.kernelsu）已安装并至少
   启动过一次。LSPosed 管理器可已安装（若缺失，setup 会在 root 阶段安装）。
   KernelSU 管理器的应用数据不要 pm clear（清理脚本也不会清理管理器）。

2. 一键提权并安装（在 shell 里执行）：
       sh /sdcard/KernelSU/setup.sh

   流程：
   - 用 SHA256SUMS 校验包完整性；
   - UAPI 配对检查：管理器必须是 v3.3.2（versionCode 32767，UAPI7），
     不匹配时拒绝运行，避免 UAPI6/7 混装；
   - 把 cve_gate.so / load_ko / kernelsu.ko / su 暂存到 /data/local/tmp
     （权限 0700），用 cve_gate 提权，late-load 内核模块；
   - 安装 KernelSU userspace、/data/adb/su、/data/adb/ksud 软链、guard 和
     看门狗；
   - 安装 Magic Mount-rs（metamodule）、ZygiskNext 1.5.3、LSPosed 2.2.3；
   - guard 立即把 sig_enforce 恢复为 Y，收敛 /data/adb 与后门暴露面，
     运行策略健康检查（avcback + %sys 判定），并保留常驻 RW 通道；
   - 安装 boot service.d 钩子（下一 boot 修正管理器 cache 目录权限并运行
     guard）；
   - 清理自己的暂存文件，把 `/dev/.dd_done` 指向 `/dev/null`（规避 WLZ zygote64
     非白名单 fd 继承崩溃），然后自动执行 `ksud soft-reboot`。设备用户态重启，
     内核临时 root 保留，ZN/LSPosed 随新用户态启动。
   - root 阶段完成后用 `ksud --self-check` 校验内核 uapi_version=7。

   提权稳健性：
   - 提权载荷使用备用 misc 设备 `/dev/uhid` 作为假 fops 载体，失败只影响
     `/dev/uhid`，不会弄坏 `/dev/ashmem`；假页捕获缺失会自动安全重试（最多 4 次）。
   - setup.sh 忽略 PIPE/HUP，ShizukuRunner 管道断开不会中断安装。
   - 提权成功率受漏洞触发概率影响。任意 exploit 失败时 setup 会先把日志尾部写入
     install.log，然后自动重启回干净内核（不再停留等待）；若
     /data/local/tmp/.cve_miscfops_poison 记录的是当前 boot_id（同 boot 已中毒），
     setup 会拒绝重试并自动重启。开机后重新执行 setup.sh 即可（每次最多内部尝试
     3 次）。成功后会看到 SETUP_DONE，并自动软重启。
   - 管理器 App 保持 zygote seccomp 过滤模式（仅放行 __NR_reboot 用于获取 driver
     fd），管理器界面 Seccomp 状态显示“过滤模式”；/data/adb/su 提权 shell 仍为
     Seccomp 0（与 HBN 语义一致）。
   - 载荷在提权后、加载模块前清零内核 checkroot_ref（SETIDS 计数，16 字节）并回读，
     输出 "checkroot_ref cleared addr=... bytes=16"；setup.sh 以此为加载硬门禁，
     未确认则中止并自动重启（对齐 HBN）。

3. 软重启后检查：
       sh /sdcard/KernelSU/verify.sh
   预期：temporary root uid=0；UAPI 配对 manager versionCode=32767 /
   kernel uapi_version=7；zygisksu/zygisk_lsposed/magic_mount_rs 模块存在；
   sig_enforce=Y；ZN inject_state=1 且 modules64/32 含 zygisk_lsposed；
   LSPosed: System server: connected；LSPosed 模块 v2.2.3、管理器 versionCode=7982；
   两个管理器存在；VERIFY_OK。

4. 日常 su / 运维：
       /data/adb/su -c "id"
       /data/adb/su -Z u:r:shell:s0 -c "id; cat /proc/self/attr/current"
       /data/adb/su --policy-status
       /data/adb/su --policy-avcback
       /data/adb/su --policy-rebind 0x0
       /data/adb/su --policy-restore
       /data/adb/ksu/bin/hu_rw --rw info
       /data/adb/ksu/bin/hu_rw --rw 'priv su id'

   guard 模式：
       sh /data/adb/ksu/bin/guard_runtime.sh            # 自动
       sh /data/adb/ksu/bin/guard_runtime.sh --check    # 严格只读体检
       sh /data/adb/ksu/bin/guard_runtime.sh --repair   # 强制重锚定 + avcback
       sh /data/adb/ksu/bin/guard_runtime.sh --rollback # 热回滚到原厂 Enforcing
       退出码：0 正常 / 2 告警 / 3 策略异常或修复失败 / 5 模块未加载。
   策略告警位：/sys/module/kernelsu/parameters/ksps_alert（ok /
   all_permissive / avc_drift / sidtab_drift），guard 会读取并在非 ok 时告警。

5. 用完后清理（必须在当前临时 root 仍加载时执行）：
       sh /sdcard/KernelSU/clean.sh
   - 删除 /data/adb 下所有 root/module 内容（所有已安装模块，含 ZN/LSPosed/
     Magic Mount-rs、KSU userspace、ZN/lspd 数据、service.d 钩子等）；
   - 删除 /data/local/tmp 下旧的 root/测试文件，只保留 Shizuku 运行所需的
     shizuku*、shizuku_starter、dalvik-cache；
   - 把 KernelSU 管理器的 cache 目录权限恢复为 0700、main.jar 恢复为 0600；
   - 保留 /sdcard/KernelSU 整个目录和所有管理器 App；
   - 普通 reboot 回到无 root、无模块环境。
   若已做过普通重启（临时 root 已消失），clean.sh 会拒绝 /data/adb 清理并
   提示先重新运行 setup.sh 取得临时 root，再运行 clean.sh。

二、文件
--------
setup.sh                     一键提权 + 安装
clean.sh                     清理并重启（需当前临时 root）
verify.sh                    安装后的只读检查
bin/cve_gate.so              提权载荷（CVE-2026-43499 直载链）
bin/load_ko                  内核模块加载器（保留真实 __versions CRC 校验）
bin/kernelsu.ko              最终内核模块（UAPI7、4 域位图、策略托管、
                             真实 CFI/CRC、工具链 build 串 7485623）
bin/su_fdchan                自编译 su 客户端（安装为 /data/adb/su）
bin/ksud、ksud.real          KernelSU 3.3.2 ksud wrapper/real
bin/guard_runtime.sh         guard（--check/--repair/--rollback/%sys/holder 修复/
                             --legacy-manager-cache）
bin/enable_wd.sh             用户态 tracepoint watchdog
bin/busybox、bootctl         KernelSU manager 辅助资产
bin/wlz_orig_policy          本机 policy rebind 记录（首次运行后更新）
module/ZygiskNext-1.5.3.zip
module/LSPosed-2.2.3.zip
module/magic_mount_rs-4.2.1-999-universal.zip
managers/KernelSU-manager.apk       v3.3.2 (32767)
managers/LSPosed-manager.apk        2.2.3 (7982)
internal/root_setup.sh        root 阶段安装逻辑
internal/root_clean.sh        root 阶段清理逻辑
internal/boot_fix_worker.sh   boot 后恢复管理器权限 + guard
internal/boot_fix_service.sh  service.d 启动器
install.log / clean.log       设备上的最近一次运行日志（运行后生成）
SHA256SUMS                    包内文件 SHA-256 清单

三、安全说明（重要）
-------------------
已完成的实际加固：
- setup.sh 与 clean.sh 运行前都会用 `sha256sum -c SHA256SUMS` 校验包内所有
  文件；可在 shell 里手动核对：
       cd /sdcard/KernelSU && sha256sum -c SHA256SUMS
- loader 只在下模块期间把 /sys/module/module/parameters/sig_enforce 关到 N；
  guard（安装阶段和每 boot 的钩子）会恢复为 Y。
- 最终 ko 按目标固件配置构建：真实 CFI（__cfi_check/.cfi_jt）、__versions
  131 条 CRC、UND 130 全为导出符号；工具链 build 串为官方 7485623。
- guard 会恢复 /data/adb/ksud 软链、收敛 /data/adb 与 /dev/ksu_hbn 权限、
  用 `huoff` 关闭旧 @wlz_hu_v3 命令通道并保留 root-only @wlz_rw_v1 通道；
  enable_wd 每 10 秒也检查并恢复 ksud 软链。
- 新的 setup.sh 只把提权文件暂存在 /data/local/tmp，权限 0700，并在完成/
  失败时删除；不再使用旧的 0666 暂存文件。
- 策略由模块托管（policy_store=active）：4 域位图 + 持久 clone + 原生 AVC；
  支持 --policy-status/rebind/restore/avcback 热运维与 guard --rollback。
  SET_SEPOLICY 在 late-load / 位图托管下无条件 no-op（编译路径为
  sepolicy_stub.c）；ksps_alert 在 avc/sidtab/permissive 异常时告警。
- 管理器 cache 默认按应用私有安全权限 0700/0700/0600 维护：root profile 带
  完整 cap_ambient/cap_effective（HBN 对齐），libsu root server 可以读取
  0600 的 main.jar（2026-12-19 真机 A/B 验证 RootServerMain 正常加载并
  返回 getUserIds/getPackages）。若个别管理器版本仍需旧的 0711/0644 兼容，
  可执行 `guard_runtime.sh --legacy-manager-cache`；clean.sh 恢复 0700/0600。

仍未修复/不能声称的部分：
- 交互式 adb shell 直接输入 su 仍有已知限制（请用 /data/adb/su -c 或临时
  exec su）；本包脚本不依赖裸 su。
- WLZ 开启 CONFIG_HARDENED_USERCOPY：RW 通道的 read/write 不能访问
  task_struct 等无 usercopy 白名单的专用 SLUB 缓存（task 命令改走 /proc）；
  kmalloc 对象（SELinux policy/sidtab）与内核静态数据可正常访问。
- WLZ 策略下 u:r:su:s0 域存在但不能 exec /system/bin/sh（返回 127）；单次
  切域请用 u:r:system_server:s0 / u:r:init:s0 / u:r:shell:s0 等可用域。
- /sdcard/KernelSU 位于共享存储，任何有存储读写权限的 App 都可能改动包内
  二进制。执行前请核对 SHA256SUMS，并只在可信设备上使用；不要让不可信
  App 修改本目录。
- 内核级 root 会削弱系统安全边界；临时 root 会话结束后请运行 clean.sh。

四、许可与归属
-------------
- 本包脚本（setup/clean/verify/internal/guard 等）与 kernelsu.ko 相关源码按 GPL-2.0 提供；
- 提权载荷 cve_gate.so / load_ko 派生自 qwe28256/IonStack-HW（Apache-2.0），
  按 Apache-2.0 分发（详见仓库 src/cve_gate_direct/LICENSE 与 NOTICE）；
- KernelSU 管理器/LSPosed/Magic Mount-rs/busybox 等第三方组件版权归各自作者所有，
  请遵守其许可证；完整归属与许可全文见仓库 NOTICE.md、LICENSE 与 LICENSES/。
- 注意：ZygiskNext 1.5.3 自 v4-0.9.2 起为 All Rights Reserved（禁止再分发），
  公开 Release 归档不包含它；请从官方发布页获取 ZygiskNext-1.5.3.zip 放入
  module/ 目录后再执行 setup.sh。

五、恢复/错误
-------------
- 提权失败：setup 通常已自动重启回干净内核；开机后重新执行 setup.sh。
  若提示 ashmem_misc.fops is poisoned in this boot，说明本次 boot 内已失败并写入
  中毒标记，不要同 boot 重试，等自动重启完成后再运行 setup.sh。
- 安装失败在 guard/模块阶段：查看 /sdcard/KernelSU/install.log；临时 root
  通常仍在，可再次执行 setup.sh（若提示 metamodule pending，先普通重启）。
- 清理时出现 “temporary root is not active”：普通重启后 root 已消失；先
  重新执行 setup.sh 取得临时 root，再运行 clean.sh。
- 本包只适配 WLZ-AN00 / HarmonyOS 4.2.0.121 / Kernel 5.10.43 及当前定制 ko，
  不要直接搬到其它机型。

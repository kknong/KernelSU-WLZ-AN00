# 移植与工程化说明（PORTING）

> 目标设备：HUAWEI nova 6 5G（WLZ-AN00）/ HarmonyOS 4.2.0.121 / Kernel 5.10.43（Kirin 990）
> 参考项目：HBN-AL10（`seele0019/CVE-2026-43499-HBN-AL10-KernelSU`，Kirin9010 / 5.10.43 / 172SP2C00）
> 许可与归属：本仓库按组件区分许可（`src/kmod`/`src/userspace` 等 GPL-2.0；
> `src/cve_gate_direct` Apache-2.0，派生自 `qwe28256/IonStack-HW`），详见仓库 `NOTICE.md`。
> 本文记录 HBN 方案的移植/适配结论与当前工程基线（2026-12-19）。早期阶段 A/B/C 评估（2026-12-13）
> 已被 step11–step15 推翻，旧文档 `阶段C_直载链评估.md` 已删除；过程留档见
> `开发历程与弯路.md` 与 `HBN偏差审计.md`。

---

## 一、当前基线与 HBN 对照

| 维度 | 本机方案（WLZ-AN00，当前基线） | HBN-AL10 方案 |
|---|---|---|
| 设备/内核 | WLZ-AN00 / 5.10.43 / Kirin990 / 4.2.0.121 | HBN-AL10 / 5.10.43 / Kirin9010 / 172SP2C00 |
| 提权层 | CVE-2026-43499（`cve_gate.so`，LD_PRELOAD + hu relay） | CVE-2026-43499（`aln-root`） |
| ko 架构 | 上游 KernelSU 完整 fork（UAPI7，保留模块/管理器生态） | 自研精简 ko（UAPI6） |
| 策略 | 4 域 permissive 位图（`0x278` 副本 + RCU + 原生 AVC 恢复）+ 导出 `security_*` per-cred 域收敛 | 4 域位图 + 直接操作 policydb/sidtab |
| 工具链 | 官方 `Android (7485623, based on r416183b1) clang 12.0.7`，真实 CFI/LTO/MODVERSIONS | clang16 + LLD16 |
| Xposed | ZygiskNext 1.5.3 + LSPosed 2.2.3 (7982) + Magic Mount-rs | 无 |
| 运维/通道 | `su --policy-*`、`-Z/-cn/--context`、`@wlz_rw_v1` 常驻 RW、guard `--check/--repair/--rollback` | `@hbn-rw`、guard Check/Repair/Rollback |

**结论**：主链路（提权/加载/策略托管/单次切域/策略运维/常驻 RW/guard/工具链 build 串/
UAPI 配对）已追平 HBN；差异主要是架构路线（完整 KernelSU fork vs 精简 ko）与平台约束
（WLZ 开启 `CONFIG_HARDENED_USERCOPY`，RW 通道不直接操作 task/cred slab）。

---

## 二、可复用与必须重算的内容

### 1. SELinux 布局常量（真机实测，不可照抄 HBN）

| 项目 | HBN 假设 | WLZ 构建树探针 | WLZ 真机运行值 / 结论 |
|---|---:|---:|---|
| `sizeof(sidtab_entry)` / `entry.type` / `entry.len` | 0x68 / 0x10 / 0x14 | 0x68 / 0x10 / 0x14 | 相同 |
| `sizeof(isid_entry)` / `isid.entry` | 0x70 / 0x08 | 0x70 / 0x08 | 相同 |
| `ebitmap_node` / `ebitmap` / `protectable` | 64 / 16 / +0x0c | 64 / 16 / +0x0c | 相同 |
| `sidtab.roots` / `sidtab.count` | 0x00 / 0x20 | 0x00 / 0x20 | 相同 |
| `KSPS_SECINITSID_NUM` | 27 | **10** | 需改（本机 flask.h 只有 10 个初始 SID） |
| `KSPS_SIDTAB_ISIDS_OFF` | 0x80 | **0x58** | 需改（本机有 SID2STR cache 字段） |
| `KSPS_STATE_AVC_OFF` | 0x60 | 0x50 | 真机 **0x48**（构建树值 0x50，差 8B） |
| `KSPS_STATE_POLICY_OFF` | 0x68 | 0x58 | 真机 **0x50**（构建树值 0x58，差 8B） |
| `KSPS_STATE_MUTEX_OFF` | 0x70 | 0x60 | 真机 **0x58**（构建树值 0x60，差 8B） |
| `sizeof(selinux_policy)` / `sidtab` / `permissive_map` / `latest_granting` | 0x278 / 0x00 / 0x238 / 0x270 | 同左 | 相同 |
| `task_security_struct` / `sid` | 24 / +0x04 | 24 / +0x04 | 相同 |
| `policydb.symtab[0]` / `symtab[SYM_TYPES]`（相对 policy） | 0x18 / 0x60 | 0x18 / 0x60 | 相同 |

- 使用位置：`src/kmod/selinux/bitmap/ksu_policy_bitmap.h`、`policy_store.c`。
- `selinux_state` 三字段不能用构建树头文件做编译期断言（与真机差 8 字节），
  `wlz_layout_assert.h` 仅断言其余稳定结构，三字段以真机运行值 + 运行时行为验证。
- **红线**：HKIP 对 PRMEM 受保护池写入会触发 `HHEE_EV_OS_DATA_OVERWRITE`；绝不在原厂
  policydb 上就地改写，始终使用 `kzalloc` 副本 + RCU 发布。

### 2. 符号、CFI 与 CRC

- 最终 ko 的 UND 130 个符号全部为内核导出符号，`__versions` 131 条真实 CRC；
  `__cfi_check` + `.cfi_jt`（66 项）按目标固件配置构建，`verify_ko.py --strict-cfi` 全 PASS。
- `selinux_state` / `selinux_avc` / `do_execveat_common` 等非导出符号通过
  `kallsyms_lookup_name()` 运行时解析（`infra/symbol_resolver.h`、`feature/su_redirect.c`）；
  `do_execveat_common` 仅用 `static __nocfi sr_call_do_execveat()` 包装避免跨模块 CFI type-id 不匹配。
- 审计入口：`python3 tools/verify_ko.py bin/ksu_wlz_bitmap_fdchan.ko --strict-cfi`。

### 3. 策略托管与 AVC

- `ksu_policy_store_init/refresh/rebind_orig/restore/avcback/get_status/active`；
  `policy_store=active/restored/off`；每次 root grant 调 `ksu_policy_store_refresh()`；
  `ksps_alert` 告警位（`ok/all_permissive/avc_drift/sidtab_drift`，仅活跃副本判定）。
- `SET_SEPOLICY` 在 late-load / 位图托管下无条件 no-op：当前编译路径为
  `src/kmod/selinux/sepolicy_stub.c`，`rules.c` 亦保留同样保护。
- `su --policy-status / --policy-rebind HEX / --policy-restore / --policy-avcback`；
  guard 自动修复 `active=0`、`real != orig`、`avc_ok=0`、`perm_mode=all`。

### 4. su / prctl / 常驻 RW / guard

- `su`：prctl 优先 + ioctl 回退；`--info/--list/--allow/--deny/--audit`；
  `-Z/-cn/--context` 单次切域（CTX1 prctl / `GRANT_ROOT_CTX` ioctl + `abort_creds()` 回滚，
  不改全局活跃域）；sucompat 采用 HBN 路径集合 + `sr_stat_redirect` 开关。
- `@wlz_rw_v1`：root-only 抽象套接字，`hu_rw --rw info/read/write/task/priv/exec/help`；
  `priv su` 按 HBN 流程（permissive 窗口 → setuid 链 → 全 caps + 组 3009 → 恢复 AVC → exec），
  因 `HARDENED_USERCOPY` 用 `capget/capset` + ambient caps 等价实现；`huoff` 关闭旧 `@wlz_hu_v3`。
- guard：`/data/adb` 0711 + `system_file`（WLZ 上华为 `chcon` 对 `system_data_file` 告警，
  不照搬 HBN 目录标签）；`/data/adb/su` 与可信副本 sha256；ksud 软链与看门狗；
  `sig_enforce=Y`；manager cache 默认安全权限 `0700/0700/0600`（root profile 带完整
  ambient caps，`--legacy-manager-cache` 可切回 0711/0644）；`--check` 零写入 /
  `--repair` / `--rollback` / `--sys-limit` / holder 式 `rw priv su` 权限修复。
- UAPI 配对：`setup.sh`/`verify.sh` 校验管理器 `versionCode=32767`（v3.3.2/UAPI7）与内核
  `ksud --self-check` 的 `uapi_version=7`。
- 管理器 App 保持 seccomp 过滤模式：`ksu_seccomp_allow_cache()` 在 `action_cache` 放行
  `__NR_reboot`（供 `KSU_INSTALL_MAGIC` 获取 driver fd），不再整块 `disable_seccomp()`；
  `su`/`GRANT_ROOT`/ctx 提权仍走 `disable_seccomp()`，与 HBN 的 `ksu_disable_seccomp()`
  语义一致。

### 5. 模块生态

- Magic Mount-rs（无 loop 挂载，metamodule）+ ZygiskNext 1.5.3 + LSPosed 2.2.3 (7982)。
- LSPosed 2.2.3 官方 zip 的大文件用 XZ 压缩，`ksud module install` 可直接安装；
  2.2.3 管理器签名与 2.2.2 不同，`root_setup.sh` 按 `versionCode=7982` 先卸载旧管理器再安装。
- 一键包在 root 阶段安装模块后执行 `ksud soft-reboot` 触发 post-fs-data/services；
  `verify.sh` 检查 ZN `inject_state=1`、LSPosed 64/32 加载、`System server: connected`、
  模块 `v2.2.3` 与管理器 `7982`。真机验证记录见 `LSPosed试验记录.md` 顶部与交接 §11.42。

### 6. WLZ 平台兼容补丁（不改变 HBN 对齐面）

- `setup.sh`：软重启前 `/dev/.dd_done -> /dev/null`；忽略 `PIPE/HUP`；保留同 boot
  `.cve_miscfops_poison` 守卫并在中毒/exploit 失败时自动重启。
- 内核模块：init exec 子进程前把 dentry 为 `.dd_done` 的 fd 置 close-on-exec；
  `KSU_IOCTL_SET_INIT_PGRP` 返回 `-EOPNOTSUPP` 让 `ksud soft-reboot` 走
  `setpgid(0,0)` fallback；管理器 App 保持 seccomp 过滤（仅放行 `__NR_reboot`）。
- 提权载荷：假 fops 载体改用备用 `/dev/uhid`（`UHID_MISC_FOPS`/`UHID_FOPS`），
  假页捕获缺失安全重试最多 4 次。

---

## 三、历史死路（保留结论，避免重踩）

1. **UAPI 降级**：不要为旧管理器降级 UAPI；保持 UAPI7 + 官方 v3.3.2 管理器。
2. **长期 fake policy / 全局 permissive**：已由 4 域位图 + 原生 AVC 恢复取代。
3. **阶段 C“原厂 policy + shell 域直接 insmod”**：当时实测确实被 SELinux `module_load` 拒绝
   （EPERM），因此旧评估给出“位图不启用、UAPI5+Vector 不变”；后续通过直载链改造 +
   `ksu_policy_store` 从记录的原厂地址重建副本已落地，该旧结论作废。
4. **原生 LSPosed 2.2.x 判死**：`free(0x5a)` 崩溃只出现在 2026-12-04~12-10 的旧环境；
   2026-12-15 复验 2.2.2、2026-12-19 复验 2.2.3 均正常，Vector 2.2 路线退役。
5. **借 Vector 文件修 LSPosed**（JNI 包名绑定不兼容）、**HKIP/SELinux 绕过**（信任根在
   EL2/EL3）、**Magisk+KSU 混合**、**照搬 HBN ko 二进制**（静态 VA/偏移/CFI/CRC 专属）
   均不可行。
6. **照抄 HBN 的 `/data/adb=system_data_file`**：WLZ 华为 `chcon` 会打印
   `system_file lable set found!!!!!`，保持 `system_file`。

---

## 四、构建与审计

完整步骤见 `README.md` §4，核心命令：

```bash
# 内核模块（KSRC 路径不能含空格；必要时 bind mount 到 /root/ksrc42）
KSRC=/root/ksrc42 OUT=/path/to/kernel-out CLANG_BIN=/path/to/clang-r416183b1/bin \
  bash src/kmod/build_ko42.sh
python3 tools/verify_ko.py bin/ksu_wlz_bitmap_fdchan.ko --strict-cfi

# 提权载荷 / 加载器 / su 客户端
ANDROID_NDK=/path/to/ndk bash src/cve_gate_direct/build.sh direct
ANDROID_NDK=/path/to/ndk bash src/cve_gate_direct/loader/build.sh
aarch64-linux-gnu-gcc -O2 -static -I src/userspace/su_client \
  src/userspace/su_client/su.c -o su_fdchan

# host 单测
bash src/tests/run_host_tests.sh
```

---

## 五、终态验收

```bash
sh /sdcard/KernelSU/setup.sh          # 期望 ROOT_SETUP_OK / SETUP_DONE
sh /sdcard/KernelSU/verify.sh         # 期望 VERIFY_OK（含 UAPI 配对、LSPosed 2.2.3/7982）
/data/adb/su -c "sh /data/adb/ksu/bin/guard_runtime.sh --check --sys-limit 1000"  # GUARD_CHECK_OK
/data/adb/su -c "/data/adb/ksu/bin/lspctl status"   # LSPosed 2.2.3 (7982) / System server: connected
/data/adb/su -c "/data/adb/ksu/bin/hu_rw --rw info" # rw_fd=...
/data/adb/su --policy-status          # active=1 ... avc_ok=1
sh /sdcard/KernelSU/clean.sh          # 清理并普通重启回无 root 环境
```

---

## 六、文档与历史

- 当前文档：`README.md`、`docs/使用说明.md`、`docs/开发历程与弯路.md`、
  `docs/HBN偏差审计.md`、`docs/LSPosed试验记录.md`、`docs/整理与开源说明.md`、本文件。
- `docs/阶段C_直载链评估.md` 已删除（整篇为已被推翻的阶段 C 结论）。
- 文中 `evidence/`、`source/`、`/root/...`、`D:/...` 仅作开发期历史引用；当前仓库布局以
  `README.md` 为准。

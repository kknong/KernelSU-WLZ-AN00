# SELinux 4 域位图 — 纯逻辑单测与编译期布局断言

> 目标设备：WLZ-AN00 / HarmonyOS 4.2.0.121 / Kernel 5.10.43（Kirin 990）
> 这些文件是最终实现（`src/kmod/selinux/bitmap/`）的离线单测与编译期断言资产，
> 不参与设备运行，也不会加载任何模块。

## 1. 常量（WLZ 真机实测值）

| 常量 | HBN | WLZ 真机运行值 | 说明 |
|---|---:|---:|---|
| `KSPS_SIDTAB_ISIDS_OFF` | 0x80 | **0x58** | 本机有 SID2STR cache 字段 |
| `KSPS_SECINITSID_NUM` | 27 | **10** | 本机 flask.h 只有 10 个初始 SID |
| `KSPS_STATE_AVC_OFF` | 0x60 | **0x48** | 构建树头文件值为 0x50（差 8B，不做编译期断言） |
| `KSPS_STATE_POLICY_OFF` | 0x68 | **0x50** | 构建树头文件值为 0x58（差 8B，不做编译期断言） |
| `KSPS_STATE_MUTEX_OFF` | 0x70 | **0x58** | 构建树头文件值为 0x60（差 8B，不做编译期断言） |

其余结构与 HBN 一致：`sidtab_entry=0x68` / `type@0x10` / `len@0x14`、
`isid=0x70`、`ebitmap_node=64` / `ebitmap=16` / `protectable@0xc`、
`selinux_policy=0x278` / `permissive_map@0x238`、`tsec=24` / `sid@4`。

## 2. 编译期偏移断言（`include/wlz_layout_assert.h`）

- 把常量与 WLZ 内核结构用 `static_assert(offsetof/sizeof == 常量)` 绑定：ebitmap、sidtab 树参数、
  sidtab_entry/isid、`selinux_policy`/policydb、`task_security_struct` 等；
- `selinux_state` 三字段因构建树（0x50/0x58/0x60）与真机（0x48/0x50/0x58）差 8 字节，
  不做编译期断言，以真机运行值 + 运行时行为验证（详见 `docs/PORTING.md`）；
- `layout_check.c` 无 `module_init/exit`，只参与编译校验，产物 `.o` 丢弃，**绝不 insmod**。

## 3. 运行

```bash
# host 纯逻辑单测（2 组，gcc）
bash src/tests/selinux_bitmap/run_stage_a.sh

# 可选：内核树编译期布局断言（需要已配置的 5.10 输出树与 clang12）
KSRC_OUT=/path/to/kernel-out \
CLANG_PREBUILTS_PATH=/path/to/clang-r416183b1/ \
FLASK_INC=/path/to/flaskinc \
bash src/tests/selinux_bitmap/run_stage_a.sh
```

`run_stage_a.sh` 先跑 host 单测；设置 `KSRC_OUT` + `CLANG_PREBUILTS_PATH` 后额外在临时目录
编译 `layout_check.o`，通过标志为 `[PASS] kernel layout assertions passed`。

## 4. 文件结构

```
selinux_bitmap/
├── README.md                       ← 本文
├── include/
│   ├── ksu_policy_bitmap.h         ← WLZ 常量版：位图/sidtab/域解析纯逻辑
│   ├── ksu_selinux_policy.h        ← 域选择/tsec 守卫纯逻辑
│   └── wlz_layout_assert.h         ← 编译期偏移断言
├── tests/
│   ├── test_policy_bitmap.c
│   └── test_selinux_convergence.c
├── layout_check.c                  ← 内核侧断言单元（无 init，不加载）
├── Makefile
└── run_stage_a.sh                  ← 一键验证
```

最终运行实现（策略副本、位图发布、AVC 恢复、`ksps_alert`）见
`src/kmod/selinux/bitmap/policy_store.c` 与 `docs/PORTING.md`。

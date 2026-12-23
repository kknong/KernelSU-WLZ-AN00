# Host / ABI 单测

## 纯 host C 单测

```bash
bash src/tests/run_host_tests.sh
```

包含：

- `src/tests/selinux_bitmap/tests/test_policy_bitmap.c`：WLZ 布局常量、sidtab、位图、域列表；
- `src/tests/selinux_bitmap/tests/test_selinux_convergence.c`：域选择/回退、tsec 边界；
- `src/tests/test_su_cli.c`：su CLI 参数解析（含 `-Z/-cn/--context`、`--policy-*`）与退出码透传；
- `src/tests/test_uapi_layout.c`：su 管理 UAPI 结构大小/偏移/ioctl 命令号（56B / 112B / 0xc0384b22 / 0x40704b26）。

## 布局断言 + ABI/CFI 审计

```bash
bash src/tests/run_abi_audit.sh
```

- 先跑 `src/tests/selinux_bitmap/run_stage_a.sh`（host 纯逻辑单测；若设置
  `KSRC_OUT` 与 `CLANG_PREBUILTS_PATH` 还会编译 `layout_check.o` 做内核布局断言）；
- 再跑 `tools/verify_ko.py bin/ksu_wlz_bitmap_fdchan.ko`。

`verify_ko.py` 的默认输入：

- 导入白名单：`src/cve_gate_direct/loader/ksu_syms.h`
- 真机目标 config：`tools/wlz_target.config`
- 导出符号名：`tools/export_names.txt`

当前最终 ko 已满足真机目标 CFI/CRC 姿态（`verify_ko.py --strict-cfi` 全 PASS；
`__versions` 131 条真实 CRC、`__cfi_check` + `.cfi_jt`（66 项）存在、UND 130 全为导出符号）。
`--kallsyms` 可额外对照目标 kallsyms 校验导出符号地址（需自行提供 kallsyms 文件）。

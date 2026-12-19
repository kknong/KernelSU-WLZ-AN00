#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WLZ-AN00 (5.10.43) kernelsu.ko ABI / CFI-posture offline auditor.

This is the step-5 hardened version of the earlier verifier. It checks the
actual ELF64 AArch64 module ABI against the WLZ loader import whitelist, the
true target kernel config, and the target's struct-module layout. A real
target-hardening gap is reported as a failure instead of being hidden behind
the locally downgraded module build config.

True target facts (WLZ-AN00 4.2.0.121, boot-image IKCONFIG):
  * kernel 5.10.43, clang 12.0.7 / LLD 12.0.7
  * CONFIG_LTO_CLANG_FULL=y, CONFIG_CFI_CLANG=y,
    CONFIG_CFI_CLANG_SHADOW=y, CONFIG_HKIP_CFI_HARDEN=y
  * CONFIG_MODVERSIONS=y, CONFIG_MODULE_SIG_FORCE=y,
    CONFIG_HKIP_SELINUX_PROT=y, CONFIG_KPROBES not set
  * target ARM64_BTI / ARM64_PTR_AUTH disabled (unlike the HBN-AL10 target)

Module production facts:
  * the loader currently uses source/cve_gate_direct/loader/ksu_syms.h
  * the module build tree intentionally disabled LTO/CFI/HKIP_CFI_HARDEN so
    the existing loader can load its non-LTO layout; __cfi_check is a 4-byte
    compatibility stub and __versions currently has no CRC entries

Exit status:
  0  all hard ABI and target-hardening checks passed
  1  hard ABI failure, real target CFI/CRC parity failure, or --strict-cfi failed
  2  usage / IO error
"""
import argparse
import os
import re
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))
DEFAULT_LOADER_SYMS = os.path.join(
    PROJECT_DIR, "src", "cve_gate_direct", "loader", "ksu_syms.h"
)
DEFAULT_KCONFIG = os.path.join(
    PROJECT_DIR, "tools", "wlz_target.config"
)
DEFAULT_EXPORTS = os.path.join(
    PROJECT_DIR, "tools", "export_names.txt"
)

EXPECTED_VERMAGIC = "5.10.43 SMP preempt mod_unload modversions aarch64"
EXPECTED_NAME = "kernelsu"
EXPECTED_LICENSE = "GPL"
REQUIRED_PARAMETERS = (
    "allow_shell",
    "lio_manager_uid",
    "lio_fake_policy",
    "su_path",
    "su_redirect_path",
    "sr_stat_redirect",
    "su_domain",
    "su_grant_count",
    "su_domain_switch_count",
    "su_domain_switch_fail_count",
    "su_domain_verified",
    "su_domain_active",
    "ksu_bitmap_enabled",
    "policy_store",
    "ksps_rebind_addr",
    "ksps_sidtab_ok",
    "ksps_avc_ok",
)
REQUIRED_STRINGS = (b"3.3.1", b"32680")
REQUIRED_SYMS = (
    "__cfi_check",
    "init_module",
    "cleanup_module",
    "lio_manager_fd_tracepoint",
)

# WLZ-AN00 struct module layout: name @ +0x18, init_module @ +0x160,
# cleanup_module @ +0x348, struct module size 0x380.
THIS_MODULE_SIZE = 0x380
THIS_MODULE_NAME_OFF = 0x18
THIS_MODULE_INIT_OFF = 0x160
THIS_MODULE_CLEANUP_OFF = 0x348

# Symbols that indicate a HKIP-incompatible dynamic hook or policy reload path.
FORBIDDEN_SUBSTR = (
    "register_kprobe",
    "register_ftrace",
    "sys_call_table",
    "security_load_policy",
    "sel_write_load",
    "selinux_policy_reload",
)


class Elf64:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        d = self.data
        if d[:4] != b"\x7fELF":
            raise AssertionError(f"{path}: not an ELF file")
        if d[4] != 2 or d[5] != 1:
            raise AssertionError(f"{path}: not ELF64 little-endian")
        (e_type, e_machine, _v, _e, _ph, shoff, _fl, _eh, _phes, _phn,
         shentsize, shnum, shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", d, 16)
        if e_type != 1 or e_machine != 183:
            raise AssertionError(
                f"{path}: not AArch64 ET_REL (type={e_type}, machine={e_machine})"
            )
        raw = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shentsize)
               for i in range(shnum)]
        shstr_sh = raw[shstrndx]
        shstr = d[shstr_sh[4]:shstr_sh[4] + shstr_sh[5]]
        self.sections = []
        self.by_name = {}
        for i, sh in enumerate(raw):
            no = sh[0]
            en = shstr.find(b"\x00", no)
            name = shstr[no:en].decode("ascii", "replace")
            info = {
                "index": i,
                "name": name,
                "sh_type": sh[1],
                "sh_flags": sh[2],
                "sh_addr": sh[3],
                "sh_offset": sh[4],
                "sh_size": sh[5],
                "sh_link": sh[6],
                "sh_info": sh[7],
                "sh_addralign": sh[8],
                "sh_entsize": sh[9],
                "data": d[sh[4]:sh[4] + sh[5]] if sh[1] != 8 else b"",
            }
            self.sections.append(info)
            self.by_name[name] = info
        self.symbols = self._parse_symtab()

    def _parse_symtab(self):
        sym = self.by_name.get(".symtab")
        if not sym:
            raise AssertionError("missing .symtab")
        strsec = self.sections[sym["sh_link"]]["data"]
        ent = sym["sh_entsize"] or 24
        out = []
        for i in range(sym["sh_size"] // ent):
            st_name, st_info, st_other, st_shndx, st_value, st_size = \
                struct.unpack_from("<IBBHQQ", sym["data"], i * ent)
            en = strsec.find(b"\x00", st_name)
            name = strsec[st_name:en].decode("ascii", "replace")
            out.append({
                "index": i,
                "name": name,
                "st_shndx": st_shndx,
                "st_value": st_value,
                "st_size": st_size,
                "st_bind": st_info >> 4,
                "st_type": st_info & 0xF,
            })
        return out

    def parse_rela_for_section(self, section_index):
        out = []
        for sec in self.sections:
            if sec["sh_type"] != 4 or sec["sh_info"] != section_index:
                continue
            ent = sec["sh_entsize"] or 24
            data = sec["data"]
            for i in range(sec["sh_size"] // ent):
                r_offset, r_info, r_addend = struct.unpack_from(
                    "<QQq", data, i * ent
                )
                sym_index = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                sym = self.symbols[sym_index] if sym_index < len(self.symbols) else None
                out.append({
                    "offset": r_offset,
                    "type": r_type,
                    "symbol_index": sym_index,
                    "symbol": sym["name"] if sym else None,
                    "addend": r_addend,
                })
        return out


def load_symbol_list(path):
    """Load symbol names from either kallsyms-style or plain symbol files."""
    if not path or not os.path.isfile(path):
        return None
    names = set()
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 3:
                names.add(parts[2])
            elif parts:
                names.add(parts[0])
    return names


def load_loader_whitelist(path):
    """Parse the exploit loader's `{"name"` symbol table entries."""
    if not path or not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        text = f.read()
    return set(re.findall(r'\{"([^"]+)"', text))


def load_kconfig(path):
    if not path or not os.path.isfile(path):
        return None
    cfg = {}
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            m = re.match(r"#\s+(CONFIG_[A-Za-z0-9_]+) is not set", line)
            if m:
                cfg[m.group(1)] = "n"
                continue
            if "=" in line and not line.startswith("#"):
                key, value = line.split("=", 1)
                cfg[key] = value.strip()
    return cfg


def config_flag(cfg, name):
    return bool(cfg and cfg.get(name) == "y")


def audit(args):
    ko_path = args.ko
    print("=" * 70)
    print(f" WLZ-AN00 ABI/CFI audit: {os.path.basename(ko_path)}")
    print("=" * 70)

    elf = Elf64(ko_path)
    failures = []
    warnings = []

    def check(condition, message):
        if not condition:
            failures.append(message)

    # 1. ELF shape / bitcode
    for banned in (".llvmbc", ".llvmcmd"):
        check(banned not in elf.by_name, f"found bitcode section {banned}")
    print(" [1] ELF64 AArch64 ET_REL, no .llvmbc/.llvmcmd ............ "
          + ("PASS" if not failures else "FAIL"))

    # 2. modinfo / vermagic / name / license / parameters
    mi = elf.by_name.get(".modinfo")
    if not mi:
        raise AssertionError("missing .modinfo")
    entries = [x.decode("utf-8", "replace") for x in mi["data"].split(b"\x00") if x]
    vermagics = [e.split("=", 1)[1] for e in entries if e.startswith("vermagic=")]
    check(vermagics == [EXPECTED_VERMAGIC],
          f"vermagic mismatch: {vermagics} != [{EXPECTED_VERMAGIC}]")
    names = [e.split("=", 1)[1] for e in entries if e.startswith("name=")]
    check(names == [EXPECTED_NAME], f"module name mismatch: {names}")
    licenses = [e.split("=", 1)[1] for e in entries if e.startswith("license=")]
    check(licenses == [EXPECTED_LICENSE], f"license mismatch: {licenses}")
    depends = [e.split("=", 1)[1] for e in entries if e.startswith("depends=")]
    check(depends == [""], f"unexpected module dependencies: {depends}")
    parms = set()
    for e in entries:
        if e.startswith("parm="):
            parms.add(e.split("=", 1)[1].split(":", 1)[0])
        elif e.startswith("parmtype="):
            parms.add(e.split("=", 1)[1].split(":", 1)[0])
    missing_params = [p for p in REQUIRED_PARAMETERS if p not in parms]
    check(not missing_params, f".modinfo missing parameters: {missing_params}")
    print(f" [2] vermagic / name / license / {len(REQUIRED_PARAMETERS)} params ... "
          + ("PASS" if not missing_params and vermagics == [EXPECTED_VERMAGIC] else "FAIL"))

    # 3. imports (UND) and forbidden hooks
    und = sorted({s["name"] for s in elf.symbols
                  if s["st_shndx"] == 0 and s["name"]})
    forbidden = [s for s in und if any(f in s for f in FORBIDDEN_SUBSTR)]
    check(not forbidden, f"forbidden hook/policy symbols: {forbidden}")
    print(f" [3] imports={len(und)}, forbidden={len(forbidden)} ................ "
          + ("PASS" if not forbidden else "FAIL"))

    # 4. import whitelists: loader table (hard requirement for this target)
    if args.skip_undef or os.environ.get("SKIP_UNDEF") == "1":
        print(f" [4] import whitelist check SKIPPED (uses {len(und)} imports)")
        loader = None
    else:
        loader = load_loader_whitelist(args.loader_syms)
        if loader is None:
            warnings.append(
                f"loader whitelist not found ({args.loader_syms}); import coverage unverified"
            )
            print(" [4] loader import whitelist .......................... SKIP")
        else:
            exports_und = load_symbol_list(args.exports) if args.exports else None
            missing = [s for s in und
                       if s not in loader and (exports_und is None or s not in exports_und)]
            check(not missing,
                  f"UND symbols not covered by loader whitelist or target exports: {missing[:20]}")
            print(f" [4] {len(und)} imports covered (loader={len(loader)}, "
                  f"exports={'n/a' if exports_und is None else len(exports_und)}) ... "
                  + ("PASS" if not missing else "FAIL"))

    if args.exports:
        exports = load_symbol_list(args.exports)
        if exports is None:
            warnings.append(f"exports file not found: {args.exports}")
            print("     external exports file ............................. SKIP")
        else:
            # Non-exported symbols are called directly and resolved by the
            # loader to SHN_ABS before init_module (kernel CALL26/PLT path).
            # They cannot appear in target exports; require loader coverage
            # and, when given, presence in the target kallsyms.
            exported_und = [s for s in und if s in exports]
            loader_only = [s for s in und if s not in exports]
            loader_set = load_loader_whitelist(args.loader_syms) or set()
            miss_loader = [s for s in loader_only if s not in loader_set]
            check(not miss_loader,
                  f"non-exported UND not in loader table: {miss_loader[:20]}")
            ks = load_symbol_list(args.kallsyms) if args.kallsyms else None
            miss_ks = []
            if ks is not None:
                miss_ks = [s for s in loader_only if s not in ks]
                check(not miss_ks,
                      f"loader-resolved symbols missing from target kallsyms: {miss_ks[:20]}")
            ok = not miss_loader and not miss_ks
            print(f"     exports={len(exported_und)}/{len(und)}, loader-resolved "
                  f"non-exported={len(loader_only)}"
                  + (f", kallsyms verified={'yes' if ks is not None else 'no'}")
                  + " ... " + ("PASS" if ok else "FAIL"))

    # 5. required symbols, version strings, text alignment and __cfi_check
    symmap = {s["name"]: s for s in elf.symbols if s["name"]}
    for req in REQUIRED_SYMS:
        check(req in symmap, f"missing required symbol {req}")
    text = elf.by_name.get(".text")
    if not text:
        raise AssertionError("missing .text")
    check(text["sh_addralign"] >= 4096, f".text alignment {text['sh_addralign']} < 4096")
    cfi = symmap.get("__cfi_check")
    if cfi:
        check(cfi["st_shndx"] == text["index"] and cfi["st_value"] == 0,
              "__cfi_check is not .text+0x0")
    for req in REQUIRED_STRINGS:
        check(req in elf.data, f"missing version string {req!r}")
    text_ok = (text["sh_addralign"] >= 4096 and all(r in symmap for r in REQUIRED_SYMS))
    print(f" [5] symbols/versions/.text alignment (4096) ............. "
          + ("PASS" if text_ok else "FAIL"))

    # 6. this_module layout (target-specific offsets)
    tm = elf.by_name.get(".gnu.linkonce.this_module")
    if not tm:
        raise AssertionError("missing .gnu.linkonce.this_module")
    check(tm["sh_size"] == THIS_MODULE_SIZE,
          f"this_module size 0x{tm['sh_size']:x} != 0x{THIS_MODULE_SIZE:x}")
    nm = tm["data"][THIS_MODULE_NAME_OFF:THIS_MODULE_NAME_OFF + 56].split(
        b"\x00", 1)[0].decode("ascii", "replace")
    check(nm == EXPECTED_NAME, f"this_module.name @ +0x18 = {nm!r}")
    relas = elf.parse_rela_for_section(tm["index"])
    init_rel = [r for r in relas if r["symbol"] == "init_module"]
    cleanup_rel = [r for r in relas if r["symbol"] == "cleanup_module"]
    check(bool(init_rel) and init_rel[0]["offset"] == THIS_MODULE_INIT_OFF,
          f"this_module.init relocation offset: {init_rel}")
    check(bool(cleanup_rel) and cleanup_rel[0]["offset"] == THIS_MODULE_CLEANUP_OFF,
          f"this_module.cleanup relocation offset: {cleanup_rel}")
    for rel, want in ((init_rel, "init_module"), (cleanup_rel, "cleanup_module")):
        if rel:
            check(rel[0]["type"] == 257,
                  f"this_module.{want} relocation type {rel[0]['type']} != 257")
    tm_ok = (tm["sh_size"] == THIS_MODULE_SIZE and nm == EXPECTED_NAME and
             bool(init_rel) and init_rel[0]["offset"] == THIS_MODULE_INIT_OFF and
             bool(cleanup_rel) and cleanup_rel[0]["offset"] == THIS_MODULE_CLEANUP_OFF)
    print(f" [6] this_module size/name/init@{THIS_MODULE_INIT_OFF:#x}/"
          f"cleanup@{THIS_MODULE_CLEANUP_OFF:#x} ........ "
          + ("PASS" if tm_ok else "FAIL"))

    # 7. target CFI / BTI / modversions posture
    cfg = load_kconfig(args.kernel_config)
    if cfg is None:
        warnings.append("kernel config not found; CFI/BTI/modversions posture unknown")
        cfi_target = False
        bti_target = False
        lto_target = False
        modversions = False
        module_sig_force = False
        hkip_selinux = False
        config_known = False
    else:
        config_known = True
        cfi_target = any(config_flag(cfg, k) for k in (
            "CONFIG_CFI_CLANG",
            "CONFIG_HUAWEI_CFI",
            "CONFIG_HKIP_CFI_HARDEN",
        ))
        bti_target = (config_flag(cfg, "CONFIG_ARM64_BTI") or
                      config_flag(cfg, "CONFIG_ARM64_BTI_KERNEL"))
        lto_target = any(config_flag(cfg, k) for k in (
            "CONFIG_LTO",
            "CONFIG_LTO_CLANG",
            "CONFIG_LTO_CLANG_FULL",
            "CONFIG_LTO_CLANG_THIN",
        ))
        modversions = config_flag(cfg, "CONFIG_MODVERSIONS")
        module_sig_force = config_flag(cfg, "CONFIG_MODULE_SIG_FORCE")
        hkip_selinux = config_flag(cfg, "CONFIG_HKIP_SELINUX_PROT")

    cfi_jt_syms = [s for s in symmap if "cfi_jt" in s]
    cfi_jt_sections = [n for n in elf.by_name if "cfi_jt" in n]
    versions_sec = elf.by_name.get("__versions")
    versions_count = 0
    if versions_sec:
        # arm64 struct modversion_info = 8-byte crc + 56-byte name
        versions_count = versions_sec["sh_size"] // 64

    if config_known:
        print(f" [7] target config: CFI_CLANG/HUAWEI_CFI/HKIP_CFI_HARDEN="
              f"{int(cfi_target)}, ARM64_BTI={int(bti_target)}, "
              f"LTO_CLANG={int(lto_target)}, MODVERSIONS={int(modversions)}, "
              f"MODULE_SIG_FORCE={int(module_sig_force)}, "
              f"HKIP_SELINUX_PROT={int(hkip_selinux)}")
    else:
        print(" [7] target config ....................................... UNKNOWN")
    print(f"     module CFI markers: __cfi_check="
          f"{'present' if cfi else 'missing'} @ .text+0x0, "
          f".cfi_jt symbols={len(cfi_jt_syms)}, sections={len(cfi_jt_sections)}")
    print(f"     __versions entries={versions_count} "
          f"(target MODVERSIONS={'y' if modversions else 'n'})")

    if cfi_target:
        if not cfi_jt_syms or not cfi_jt_sections:
            failures.append(
                "true target config enables CFI/LTO/HKIP_CFI_HARDEN but module has "
                "no real .cfi_jt/typeid jump table"
            )
        if bti_target and cfi:
            text_data = elf.by_name[".text"]["data"]
            stub = text_data[:4]
            # BTI c = 0xd503245f (little endian bytes 5f 24 03 d5)
            check(stub == b"\x5f\x24\x03\xd5",
                  "__cfi_check does not start with BTI C although target BTI is enabled")
    else:
        warnings.append(
            "target kernel has CFI/BTI disabled; module __cfi_check is a compatibility stub, "
            "not real KCFI"
        )
    if modversions and versions_count == 0:
        failures.append(
            "target CONFIG_MODVERSIONS=y but module __versions has no CRC entries"
        )

    if args.strict_cfi:
        if not cfi_target:
            failures.append("--strict-cfi requested but target CFI is disabled")
        if not cfi_jt_syms or not cfi_jt_sections:
            failures.append("--strict-cfi requested but module has no real CFI jump table")

    print("=" * 70)
    if failures:
        print(" ABI AUDIT FAILED")
        for item in failures:
            print(f"   FAIL: {item}")
        for item in warnings:
            print(f"   WARN: {item}")
        print("=" * 70)
        return 1

    print(" ABI checks passed.")
    for item in warnings:
        print(f"   KNOWN GAP / WARN: {item}")
    print(" Notes:")
    if cfi_target and (not cfi_jt_syms or not cfi_jt_sections):
        print("   - Target CFI is enabled but module lacks real CFI jump table; this is a gap.")
    if modversions and not versions_count:
        print("   - Target MODVERSIONS=y but module has no __versions CRC entries.")
    print("   - This tool audits ABI posture and target-format static properties; it does")
    print("     not prove runtime HKIP behavior or device-side functional correctness.")
    print("=" * 70)
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="WLZ-AN00 kernelsu.ko ABI/CFI-posture auditor"
    )
    parser.add_argument("ko", help="path to kernelsu.ko")
    parser.add_argument("exports", nargs="?", default=DEFAULT_EXPORTS,
                        help="optional external export-symbol list")
    parser.add_argument("--loader-syms", default=DEFAULT_LOADER_SYMS,
                        help="loader import whitelist (ksu_syms.h)")
    parser.add_argument("--kernel-config", default=DEFAULT_KCONFIG,
                        help="true target kernel .config (boot-image IKCONFIG); "
                             "not the locally downgraded module build .config")
    parser.add_argument("--strict-cfi", action="store_true",
                        help="fail unless the target and module have real CFI")
    parser.add_argument("--kallsyms", default=None,
                        help="optional target kallsyms dump to verify loader-resolved "
                             "non-exported direct-call symbols")
    parser.add_argument("--skip-undef", action="store_true",
                        help="skip the loader import-whitelist check")
    args = parser.parse_args()
    try:
        return audit(args)
    except (AssertionError, OSError) as exc:
        print(f" ABI AUDIT ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

#!/bin/bash
# Build kernelsu.ko for WLZ-AN00 / HarmonyOS 4.2.0.121 (5.10.43).
# Required env:
#   KSRC   path to the HarmonyOS 4.2 kernel source tree
#   OUT    path to a prepared kernel output tree (O=...)
# Optional env:
#   CLANG_BIN             clang prebuilt bin dir (default /root/toolchains/clang-r416183b1/bin)
#   CLANG_PREBUILTS_PATH  prebuilt root passed to kbuild (default parent of CLANG_BIN)
#   FLASK_INC             extra include dir (default /root/flaskinc)
#   KCFLAGS               override KCFLAGS entirely
set -e

CLANG_BIN="${CLANG_BIN:-/root/toolchains/clang-r416183b1/bin}"
export PATH="$CLANG_BIN:$PATH"
KSU="${KSU:-$(cd "$(dirname "$0")" && pwd)}"
KSRC="${KSRC:?set KSRC to the HarmonyOS 4.2 kernel source tree}"
OUT="${OUT:?set OUT to the prepared kernel output tree (O=...)}"
CL="${CLANG_PREBUILTS_PATH:-$(dirname "$CLANG_BIN")/}"
FLASK_INC="${FLASK_INC:-/root/flaskinc}"
KCFLAGS="${KCFLAGS:--DCONFIG_HW_RTG_SCHED=1 -DCONFIG_SCHED_STAT_YIELD=1 -DCONFIG_SECURITY_SELINUX_SIDTAB_HASH_BITS=9 -I$FLASK_INC}"

echo "=== clang ==="
clang --version
echo "=== lld ==="
ld.lld --version || true

cd "$KSU"

echo "=== olddefconfig (refresh CONFIG_CC_VERSION_TEXT) ==="
make -C "$KSRC" O="$OUT" \
  ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- LLVM=1 LLVM_IAS=1 \
  CLANG_PREBUILTS_PATH="$CL" HOSTCC=clang HOSTLD=ld.lld HOSTAR=llvm-ar HOSTNM=llvm-nm \
  olddefconfig

echo "=== syncconfig ==="
make -C "$KSRC" O="$OUT" \
  ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- LLVM=1 LLVM_IAS=1 \
  CLANG_PREBUILTS_PATH="$CL" HOSTCC=clang HOSTLD=ld.lld HOSTAR=llvm-ar HOSTNM=llvm-nm \
  syncconfig || true

grep -n "CONFIG_CC_VERSION_TEXT" "$OUT/.config" "$OUT/include/generated/autoconf.h"

echo "=== clean module objects ==="
find "$KSU" -maxdepth 3 \( -name '*.o' -o -name '*.cmd' -o -name '*.ko' -o -name '*.mod' -o -name '*.mod.c' -o -name 'Module.symvers' -o -name 'modules.order' -o -name '*.lto.o' \) -delete

echo "=== modules ==="
make -C "$KSRC" O="$OUT" M="$KSU" KSU_SRC="$KSU" KSU_LOCAL_VERSION=4594 \
  ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- LLVM=1 LLVM_IAS=1 \
  CLANG_PREBUILTS_PATH="$CL" HOSTCC=clang HOSTLD=ld.lld HOSTAR=llvm-ar HOSTNM=llvm-nm \
  KCFLAGS="$KCFLAGS" \
  CONFIG_KSU=m CONFIG_KSU_TRACEPOINT_HOOK=y CONFIG_KSU_SELINUX_BITMAP=y KBUILD_MODPOST_WARN=1 \
  modules -j8

echo "=== result ==="
ls -la "$KSU/kernelsu.ko"
strings -a "$KSU/kernelsu.ko" | grep "Android (" || true
